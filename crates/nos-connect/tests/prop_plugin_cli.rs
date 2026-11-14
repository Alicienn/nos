//! Propriétés (`proptest`) de la session CLI supervisée (WP516T, contrat WP501 §2.5).
//!
//! Le faux équipement est inventé ici : il rend des octets quelconques puis se tait. Aucun fichier
//! `proptest-regressions/` : un cas de régression trouvé devient un test ordinaire.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::plugin_cli::{
    ReglesSessionCli, SessionCli, SessionCliSupervisee, TransportCli, masquer_ligne,
    nettoyer_sortie,
};
use proptest::prelude::*;

struct Fixe {
    sortie: VecDeque<Vec<u8>>,
    ecrit: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl TransportCli for Fixe {
    fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurConnexion> {
        self.ecrit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(octets.to_vec());
        Ok(())
    }

    fn lire(&mut self, delai: Duration) -> Result<Vec<u8>, ErreurConnexion> {
        match self.sortie.pop_front() {
            Some(o) => Ok(o),
            None => Err(ErreurConnexion::DelaiDepasse {
                operation: "cli".to_owned(),
                duree: delai,
            }),
        }
    }
}

fn session(sortie: Vec<Vec<u8>>) -> (SessionCliSupervisee, Arc<Mutex<Vec<Vec<u8>>>>) {
    let ecrit = Arc::new(Mutex::new(Vec::new()));
    let t = Fixe {
        sortie: sortie.into(),
        ecrit: Arc::clone(&ecrit),
    };
    let mut regles = ReglesSessionCli::par_defaut("routeur#");
    regles.delai_commande = Duration::from_millis(50);
    (SessionCliSupervisee::nouvelle(Box::new(t), regles), ecrit)
}

fn propre(s: &str) -> bool {
    s.chars().all(|c| !c.is_control() || c == '\n' || c == '\t')
}

fn controle() -> impl Strategy<Value = char> {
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
        octets in proptest::collection::vec(any::<u8>(), 0..512),
        echappements in proptest::collection::vec(0u8..4, 0..8),
    ) {
        // Octets quelconques, plus des séquences ANSI et des contrôles injectés.
        let mut flux = octets.clone();
        for e in echappements {
            match e {
                0 => flux.extend_from_slice(b"\x1b[31m"),
                1 => flux.extend_from_slice(b"\x1b]0;titre\x07"),
                2 => flux.extend_from_slice(b"\x1b"),
                _ => flux.extend_from_slice(b"\xff\xfe\x00\r"),
            }
        }
        let s = nettoyer_sortie(&flux);
        prop_assert!(propre(&s), "sortie non nettoyée : {:?}", s);
        prop_assert!(!s.contains('\x1b'));

        // Même flux lu par la session : jamais de panique, et une sortie rendue est propre.
        let mut avec_invite = flux.clone();
        avec_invite.extend_from_slice(b"\r\nrouteur#");
        let (mut sess, _) = session(vec![avec_invite]);
        match sess.envoyer_ligne("afficher configuration") {
            Ok(sortie) => prop_assert!(propre(&sortie), "sortie de session non nettoyée : {:?}", sortie),
            Err(e) => prop_assert!(!e.to_string().is_empty()),
        }
    }

    // exigence: BRIEF-TEST-7, BRIEF-SEC-1
    #[test]
    fn s04b_ligne_avec_controle_jamais_envoyee(
        avant in "[a-z ]{0,20}",
        c in controle(),
        apres in "[a-z ]{0,20}",
    ) {
        let ligne = format!("definir {avant}{c}{apres}");
        let (mut sess, ecrit) = session(Vec::new());
        let r = sess.envoyer_ligne(&ligne);
        prop_assert!(matches!(r, Err(ErreurConnexion::OperationRefusee { .. })), "{:?}", r);
        prop_assert!(ecrit.lock().unwrap_or_else(PoisonError::into_inner).is_empty());
        prop_assert!(sess.journal().is_empty());
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn s04c_masquer_ligne_ne_laisse_pas_le_secret(
        prefixe in "[a-z ]{0,12}",
        mot in prop::sample::select(vec!["password", "PASSWORD", "Secret", "key", "community", "Token"]),
        secret in "Zq9[A-Za-z0-9]{6,16}",
        quelconque in any::<String>(),
    ) {
        let ligne = format!("{prefixe} {mot} {secret}");
        let masquee = masquer_ligne(&ligne, &[]);
        prop_assert!(!masquee.contains(&secret), "{:?}", masquee);
        prop_assert!(masquee.contains("***"));
        // Une ligne quelconque ne fait jamais paniquer le masquage.
        let m = masquer_ligne(&quelconque, &["enable".to_owned()]);
        prop_assert!(m.chars().count() <= quelconque.chars().count() + 3 || m.contains("***"));
    }
}
