//! Propriétés (`proptest`) de la session CLI supervisée (WP516T, contrat WP501 §2.5).
//!
//! Le faux équipement est inventé ici : il rend des octets quelconques puis se tait. Aucun fichier
//! `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_connect::plugin_cli::{
    CliSessionRules, SessionCli, SupervisedCliSession, TransportCli, mask_line,
    clean_output,
};
use proptest::prelude::*;

struct Fixed {
    output: VecDeque<Vec<u8>>,
    written: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl TransportCli for Fixed {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        self.written
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(bytes.to_vec());
        Ok(())
    }

    fn read(&mut self, timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
        match self.output.pop_front() {
            Some(o) => Ok(o),
            None => Err(ConnectionError::TimeoutExceeded {
                operation: "cli".to_owned(),
                duration: timeout,
            }),
        }
    }
}

fn session(output: Vec<Vec<u8>>) -> (SupervisedCliSession, Arc<Mutex<Vec<Vec<u8>>>>) {
    let written = Arc::new(Mutex::new(Vec::new()));
    let t = Fixed {
        output: output.into(),
        written: Arc::clone(&written),
    };
    let mut rules = CliSessionRules::by_default("routeur#");
    rules.command_timeout = Duration::from_millis(50);
    (SupervisedCliSession::new_value(Box::new(t), rules), written)
}

fn own(s: &str) -> bool {
    s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t')
}

fn control() -> impl Strategy<Value = char> {
    prop_oneof![
        (0u8..32)
            .prop_filter("pas la tabulation", |b| *b != 9)
            .prop_map(char::from),
        Just('\x7f'),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-7
    #[test]
    fn s04_robustesse_caracteres_speciaux(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
        echappements in proptest::collection::vec(0u8..4, 0..8),
    ) {
        // Octets quelconques, plus des séquences ANSI et des contrôles injectés.
        let mut flow = bytes.clone();
        for e in echappements {
            match e {
                0 => flow.extend_from_slice(b"\x1b[31m"),
                1 => flow.extend_from_slice(b"\x1b]0;titre\x07"),
                2 => flow.extend_from_slice(b"\x1b"),
                _ => flow.extend_from_slice(b"\xff\xfe\x00\r"),
            }
        }
        let s = clean_output(&flow);
        prop_assert!(own(&s), "sortie non nettoyée : {:?}", s);
        prop_assert!(!s.contains('\x1b'));

        // Même flux lu par la session : jamais de panique, et une sortie rendue est propre.
        let mut avec_invite = flow.clone();
        avec_invite.extend_from_slice(b"\r\nrouteur#");
        let (mut sess, _) = session(vec![avec_invite]);
        match sess.send_line("afficher configuration") {
            Ok(output) => prop_assert!(own(&output), "sortie de session non nettoyée : {:?}", output),
            Err(e) => prop_assert!(!e.to_string().is_empty()),
        }
    }

    // exigence: BRIEF-TEST-7, BRIEF-SEC-1
    #[test]
    fn s04b_ligne_avec_controle_jamais_envoyee(
        prior in "[a-z ]{0,20}",
        c in control(),
        after in "[a-z ]{0,20}",
    ) {
        let line = format!("definir {prior}{c}{after}");
        let (mut sess, written) = session(Vec::new());
        let r = sess.send_line(&line);
        prop_assert!(matches!(r, Err(ConnectionError::DeniedOperation { .. })), "{:?}", r);
        prop_assert!(written.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
        prop_assert!(sess.log().is_empty());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn s04c_masquer_ligne_ne_laisse_pas_le_secret(
        path_prefix in "[a-z ]{0,12}",
        word in prop::sample::select(vec!["password", "PASSWORD", "Secret", "key", "community", "Token"]),
        secret in "Zq9[A-Za-z0-9]{6,16}",
        quelconque in any::<String>(),
    ) {
        let line = format!("{path_prefix} {word} {secret}");
        let masquee = mask_line(&line, &[]);
        prop_assert!(!masquee.contains(&secret), "{:?}", masquee);
        prop_assert!(masquee.contains("***"));
        // Une ligne quelconque ne fait jamais paniquer le masquage.
        let m = mask_line(&quelconque, &["enable".to_owned()]);
        prop_assert!(m.chars().count() <= quelconque.chars().count() + 3 || m.contains("***"));
    }
}
