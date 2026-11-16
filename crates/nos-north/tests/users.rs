//! Tests d'acceptation verrouillés (WP425T) : base d'utilisateurs du serveur (`UserBase`) et
//! `LocalAuthenticator` de `nos-north` (contrat WP402, §2 et §7 ; `users.rs`).
//!
//! Écrits contre le CONTRAT FINAL (`src/users.rs`) : mots de passe `argon2id` (19 456 Kio,
//! 2 passes, parallélisme 1, sel de 16 octets, format PHC), nom inconnu = même calcul qu'un mot de
//! passe faux (`verification_count_argon2`), clés publiques SSH par empreinte `SHA256:...`, fichier
//! `0600` à rechargement par date et taille, cache d'identité à clé hachée.
//!
//! Règles de ces tests :
//! - aucun mot de passe écrit en dur : tous sont **générés dans le test** (`random_hex`) ;
//! - les clés publiques `ssh-ed25519` sont **fabriquées par le test** (format `authorized_keys`) à
//!   partir de deux points de courbe publics (vecteurs de test de la RFC 8032, aucun secret) ;
//! - le compteur `verification_count_argon2` est global au processus : **chaque test** prend le
//!   verrou `ARGON2` pour qu'aucun autre calcul ne fausse un compte ;
//! - aucun test de durée : seul le test du cache attend (1,6 s) l'échéance d'une durée de 1 s ;
//! - les paramètres `argon2id` du contrat sont fixes (aucun constructeur à paramètres réduits dans
//!   l'API de WP402) : les tests restent peu nombreux en calculs (la propriété fait 32 cas).

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::io::Write;
    use std::net::{IpAddr, Ipv4Addr};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex, MutexGuard, RwLock};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::errors::NorthError;
    use nos_north::tls::{Authenticator, Method, Listener};
    use nos_north::users::{
        ARGON2_ITERATIONS, ARGON2_MEMORY_KIO, ARGON2_PARALLELISM, LocalAuthenticator,
        UserBase, PASSWORD_MAX, verification_count_argon2,
    };
    use proptest::prelude::{ProptestConfig, prop_assert, prop_assume, proptest};
    use sha2::{Digest, Sha256};

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // ------------------------------------------------------------------ aides

    /// Verrou commun des tests : `verification_count_argon2` est un compteur global du processus ;
    /// un autre test qui calcule en même temps fausserait un compte exact.
    static ARGON2: Mutex<()> = Mutex::new(());

    fn lock_argon2() -> MutexGuard<'static, ()> {
        ARGON2.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Texte hexadécimal aléatoire de `n` caractères (horloge, processus, compteur, hasard du système).
    fn random_hex(n: usize) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let mut output = String::new();
        let mut turn = 0u64;
        while output.len() < n {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(COUNTER.fetch_add(1, Ordering::SeqCst));
            h.write_u64(turn);
            h.write_u32(std::process::id());
            h.write_u128(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
            );
            output.push_str(&format!("{:016x}", h.finish()));
            turn += 1;
        }
        output.truncate(n);
        output
    }

    /// Un mot de passe de test, différent à chaque appel.
    fn password(label: &str) -> String {
        format!("{label}-{}", random_hex(12))
    }

    /// Dossier temporaire unique, supprimé à la sortie.
    struct Folder {
        path: PathBuf,
    }

    impl Folder {
        fn new() -> Folder {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "nos-wp425t-{}-{}-{}",
                std::process::id(),
                random_hex(8),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Folder { path }
        }

        fn base(&self) -> PathBuf {
            self.path.join("utilisateurs")
        }

        /// Contenu de tous les fichiers du dossier (base, verrou, temporaires), concaténé.
        fn all_content(&self) -> Vec<u8> {
            let mut everything = Vec::new();
            for entry in std::fs::read_dir(&self.path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_file() {
                    everything.extend(std::fs::read(&path).unwrap());
                }
            }
            everything
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn contains(bytes: &[u8], pattern: &str) -> bool {
        let m = pattern.as_bytes();
        !m.is_empty() && bytes.windows(m.len()).any(|f| f == m)
    }

    fn fingerprint_of(base: &UserBase, name: &str) -> Option<String> {
        base.fingerprint(name)
    }

    /// Vérifie un mot de passe contre l'empreinte actuelle de `name` (inconnu : coût égal, faux).
    fn verified(base: &UserBase, name: &str, password: &str) -> bool {
        UserBase::verify_fingerprint(fingerprint_of(base, name).as_deref(), password)
    }

    fn base_with(name: &str, password: &str) -> UserBase {
        let mut base = UserBase::empty();
        base.create(name, password).unwrap();
        base
    }

    fn local_with_cache(
        password: &str,
        duration: Duration,
    ) -> (Arc<RwLock<UserBase>>, LocalAuthenticator) {
        let base = Arc::new(RwLock::new(UserBase::empty()));
        base.write().unwrap().create("alice", password).unwrap();
        let auth = LocalAuthenticator::new(base.clone(), Vec::new(), duration, 4);
        (base, auth)
    }

    fn local_without_cache(base: UserBase) -> LocalAuthenticator {
        LocalAuthenticator::new(Arc::new(RwLock::new(base)), Vec::new(), Duration::ZERO, 4)
    }

    // ---- clés publiques SSH fabriquées par le test (format `authorized_keys`, `ssh-ed25519`)

    /// Deux points de courbe publics (vecteurs de test 1 et 2 de la RFC 8032, aucun secret).
    const POINT_A: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const POINT_B: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    fn from_hex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn base64(bytes: &[u8], filling: bool) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for block in bytes.chunks(3) {
            let b = [
                block[0],
                block.get(1).copied().unwrap_or(0),
                block.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            s.push(char::from(T[(n >> 18) as usize & 63]));
            s.push(char::from(T[(n >> 12) as usize & 63]));
            if block.len() > 1 {
                s.push(char::from(T[(n >> 6) as usize & 63]));
            } else if filling {
                s.push('=');
            }
            if block.len() > 2 {
                s.push(char::from(T[n as usize & 63]));
            } else if filling {
                s.push('=');
            }
        }
        s
    }

    /// Le blob SSH d'une clé `ssh-ed25519` : chaîne « ssh-ed25519 » puis chaîne de 32 octets.
    fn blob_ed25519(point_hex: &str) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend(from_hex(point_hex));
        blob
    }

    /// Ligne `authorized_keys` sans commentaire.
    fn line_key(point_hex: &str) -> String {
        format!("ssh-ed25519 {}", base64(&blob_ed25519(point_hex), true))
    }

    /// Empreinte `SHA256:...` comme `ssh-keygen -l` (base64 sans remplissage).
    fn fingerprint_key(point_hex: &str) -> String {
        let hash = Sha256::digest(blob_ed25519(point_hex));
        format!("SHA256:{}", base64(&hash, false))
    }

    fn is_existing(r: &Result<(), NorthError>, name: &str) -> bool {
        matches!(r, Err(NorthError::ExistingUser { name: n }) if n == name)
    }

    fn is_unknown(r: &Result<(), NorthError>, name: &str) -> bool {
        matches!(r, Err(NorthError::UnknownUser { name: n }) if n == name)
    }

    fn invalid_reason(r: &Result<(), NorthError>) -> Option<String> {
        match r {
            Err(NorthError::InvalidUserName { reason }) => Some(reason.clone()),
            _ => None,
        }
    }

    // ------------------------------------------------------------------ U-01 à U-04

    #[test]
    fn user_create_then_verify() {
        // exigence: NSO-OPS-AAA-03
        // exigence: BRIEF-SEC-1
        let _lock = lock_argon2();
        let good = password("bon");
        let mut base = UserBase::empty();
        base.create("alice", &good).unwrap();
        assert_eq!(base.list_entries(), vec!["alice".to_owned()]);
        assert!(verified(&base, "alice", &good), "bon mot de passe refusé");
        assert!(!verified(&base, "alice", &password("faux")), "mauvais accepté");
        assert!(
            !verified(&base, "alice", &format!("{good}x")),
            "préfixe seulement : accepté"
        );
        assert!(
            !verified(&base, "alice", &good[..good.len() - 1]),
            "mot de passe tronqué accepté"
        );
        // Utilisateur inconnu : jamais accepté, même avec un mot de passe qui existe ailleurs.
        assert!(!verified(&base, "zoe", &good));
        assert!(!UserBase::verify_fingerprint(None, &good));
        // Une empreinte est propre à son mot de passe : celle d'alice ne valide pas le mot de passe
        // d'un autre utilisateur.
        let mut two = base_with("alice", &good);
        let other = password("autre");
        two.create("bob", &other).unwrap();
        assert!(verified(&two, "bob", &other));
        assert!(!verified(&two, "bob", &good));
        assert!(!verified(&two, "alice", &other));
    }

    #[test]
    fn user_unknown_same_computation_argon2() {
        // exigence: BRIEF-SEC-1
        let _lock = lock_argon2();
        let good = password("bon");
        let base = base_with("alice", &good);
        let fingerprint = base.fingerprint("alice").unwrap();

        // Fonction associée : empreinte factice (nom inconnu) ou vraie empreinte, même compte.
        let n0 = verification_count_argon2();
        assert!(!UserBase::verify_fingerprint(None, "x"));
        let n1 = verification_count_argon2();
        assert_eq!(n1, n0 + 1, "nom inconnu : un calcul argon2");
        assert!(!UserBase::verify_fingerprint(
            Some(&fingerprint),
            &password("faux")
        ));
        let n2 = verification_count_argon2();
        assert_eq!(n2, n1 + 1, "mot de passe faux : un calcul argon2");
        assert!(UserBase::verify_fingerprint(Some(&fingerprint), &good));
        assert_eq!(verification_count_argon2(), n2 + 1);

        // Par l'authentificateur : mêmes comptes, même refus (aucun indice sur le compte).
        let auth = local_without_cache(base);
        let prior = verification_count_argon2();
        let unknown = auth
            .verify_password("zoe", &password("faux"), LOCAL, Listener::Cli)
            .unwrap_err();
        let after_unknown = verification_count_argon2();
        assert_eq!(after_unknown, prior + 1, "nom inconnu : un calcul");
        let bogus = auth
            .verify_password("alice", &password("faux"), LOCAL, Listener::Cli)
            .unwrap_err();
        assert_eq!(
            verification_count_argon2(),
            after_unknown + 1,
            "mot de passe faux : un calcul"
        );
        assert!(matches!(unknown, NorthError::Authentication { .. }));
        assert!(matches!(bogus, NorthError::Authentication { .. }));
        assert_eq!(
            unknown.to_string(),
            bogus.to_string(),
            "le refus ne distingue pas le nom inconnu du mot de passe faux"
        );
    }

    #[test]
    fn user_fingerprint_phc_argon2id_and_salt() {
        // exigence: BRIEF-SEC-5
        // exigence: BRIEF-TECH-13
        let _lock = lock_argon2();
        let good = password("bon");
        let a = base_with("alice", &good);
        let b = base_with("alice", &good);
        let ea = a.fingerprint("alice").unwrap();
        let eb = b.fingerprint("alice").unwrap();
        assert!(ea.starts_with("$argon2id$v=19$"), "format PHC : {ea}");
        assert_ne!(ea, eb, "deux créations du même mot de passe : même sel");
        // `$argon2id$v=19$m=…,t=…,p=…$<salt>$<hash>` avec les paramètres fixés du contrat.
        let fields: Vec<&str> = ea.split('$').collect();
        assert_eq!(fields.len(), 6, "champs PHC : {fields:?}");
        assert_eq!(
            fields[3],
            format!("m={ARGON2_MEMORY_KIO},t={ARGON2_ITERATIONS},p={ARGON2_PARALLELISM}")
        );
        assert_eq!(
            (ARGON2_MEMORY_KIO, ARGON2_ITERATIONS, ARGON2_PARALLELISM),
            (19_456, 2, 1)
        );
        // Sel de 16 octets (22 caractères base64 sans remplissage), sortie de 32 octets (43).
        assert_eq!(fields[4].len(), 22, "sel : {}", fields[4]);
        assert_eq!(fields[5].len(), 43, "hachage : {}", fields[5]);
        // Le sel diffère aussi d'un utilisateur à l'autre dans la même base.
        let mut two = base_with("alice", &good);
        two.create("bob", &good).unwrap();
        assert_ne!(two.fingerprint("alice"), two.fingerprint("bob"));
        // Rien d'autre que l'empreinte : ni le mot de passe, ni un nom inconnu.
        assert!(!ea.contains(&good));
        assert!(two.fingerprint("zoe").is_none());
    }

    /// Tampon partagé où écrit le journal `tracing` d'un test.
    #[derive(Clone)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl Write for Buffer {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut g) = self.0.lock() {
                g.extend_from_slice(data);
            }
            Ok(data.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn user_no_plain_secret() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let folder = Folder::new();
        let (m1, m2, bogus, too_long) = (
            password("un"),
            password("deux"),
            password("faux"),
            format!("{}{}", "y".repeat(PASSWORD_MAX), random_hex(6)),
        );
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let subscriber = {
            let t = buffer.clone();
            tracing_subscriber::fmt()
                .with_writer(move || Buffer(t.clone()))
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish()
        };
        let mut messages = String::new();
        tracing::subscriber::with_default(subscriber, || {
            let mut base = UserBase::open(&folder.base()).unwrap();
            base.create("alice", &m1).unwrap();
            // Après un échec (doublon, mot de passe refusé, mot de passe faux), toujours rien en clair.
            for r in [
                base.create("alice", &m1),
                base.create("bob", &too_long),
                base.change_password("zoe", &bogus),
            ] {
                let e = r.unwrap_err();
                messages.push_str(&format!("{e} {e:?}\n"));
            }
            assert!(!verified(&base, "alice", &bogus));
            base.change_password("alice", &m2).unwrap();
            assert!(verified(&base, "alice", &m2));
            let auth = local_without_cache(base);
            let e = auth
                .verify_password("alice", &bogus, LOCAL, Listener::Cli)
                .unwrap_err();
            messages.push_str(&format!("{e} {e:?}\n"));
            let e = auth
                .verify_password("alice", &too_long, LOCAL, Listener::Cli)
                .unwrap_err();
            messages.push_str(&format!("{e} {e:?}\n{auth:?}\n"));
        });
        let trace = buffer.lock().map(|g| g.clone()).unwrap_or_default();
        let files = folder.all_content();
        assert!(!files.is_empty(), "la base devrait être écrite");
        for secret in [&m1, &m2, &bogus, &too_long] {
            assert!(!contains(&files, secret), "secret dans un fichier");
            assert!(!contains(&trace, secret), "secret dans une trace");
            assert!(
                !messages.contains(secret.as_str()),
                "secret dans une erreur"
            );
        }
    }

    // ------------------------------------------------------------------ U-05 à U-09

    #[test]
    fn user_name_duplicate() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let (m1, m2) = (password("un"), password("deux"));
        let mut base = base_with("alice", &m1);
        let r = base.create("alice", &m2);
        assert!(is_existing(&r, "alice"), "doublon : {r:?}");
        // Le doublon ne change rien : l'ancien mot de passe vaut toujours, le nouveau non.
        assert!(verified(&base, "alice", &m1));
        assert!(!verified(&base, "alice", &m2));
        assert_eq!(base.list_entries(), vec!["alice".to_owned()]);
        // Majuscules : un autre nom (les noms sont sensibles à la casse).
        base.create("Alice", &m2).unwrap();
        assert_eq!(base.list_entries(), vec!["Alice".to_owned(), "alice".to_owned()]);
    }

    #[test]
    fn user_name_invalid() {
        // exigence: NSO-OPS-AAA-02
        // exigence: RFC6242-3-MUST-1
        let _lock = lock_argon2();
        let m = password("mdp");
        let mut base = UserBase::empty();
        let case: Vec<(String, &str)> = vec![
            (String::new(), "vide"),
            ("a".repeat(65), "64"),
            ("-alice".to_owned(), "tiret"),
            ("a b".to_owned(), "caractère"),
            ("a/b".to_owned(), "caractère"),
            ("a<b".to_owned(), "caractère"),
            ("a&b".to_owned(), "caractère"),
            ("é".to_owned(), "caractère"),
            ("a\0b".to_owned(), "caractère"),
            ("a\nb".to_owned(), "caractère"),
        ];
        for (name, word) in &case {
            let r = base.create(name, &m);
            let reason = invalid_reason(&r);
            assert!(
                reason.as_deref().is_some_and(|x| x.contains(word)),
                "nom {name:?} : attendu NomUtilisateurInvalide citant « {word} », reçu {r:?}"
            );
            assert!(
                !reason.unwrap_or_default().contains(&m),
                "le mot de passe ne doit pas être recopié"
            );
        }
        assert!(base.list_entries().is_empty(), "aucun nom invalide n'est créé");
        // Les limites valides : 64 caractères, tout l'alphabet permis, `-` ailleurs qu'au début.
        for name in ["a".repeat(64), "Az09._-x".to_owned(), "_a".to_owned()] {
            base.create(&name, &m).unwrap();
        }
        assert_eq!(base.list_entries().len(), 3);
    }

    #[test]
    fn user_deletion() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let (m, point) = (password("mdp"), POINT_A);
        let mut base = base_with("alice", &m);
        let r = base.delete("zoe");
        assert!(is_unknown(&r, "zoe"), "absent : {r:?}");
        base.add_public_key("alice", &line_key(point))
            .unwrap();
        base.delete("alice").unwrap();
        assert!(base.list_entries().is_empty());
        assert!(base.fingerprint("alice").is_none());
        assert!(!verified(&base, "alice", &m), "supprimé mais se connecte");
        let r = base.delete("alice");
        assert!(is_unknown(&r, "alice"), "deuxième suppression : {r:?}");
        // Une clé de l'utilisateur supprimé ne sert plus ; recréé, il repart sans clé.
        assert!(!base.known_public_key("alice", &line_key(point)));
        assert!(matches!(
            base.public_keys("alice"),
            Err(NorthError::UnknownUser { .. })
        ));
        base.create("alice", &m).unwrap();
        assert_eq!(base.public_keys("alice").unwrap(), Vec::<String>::new());
        assert!(!base.known_public_key("alice", &line_key(point)));
        // Recréé, l utilisateur se connecte avec son nouveau mot de passe.
        let auth = local_without_cache(base);
        assert!(
            auth.verify_password("alice", &m, LOCAL, Listener::Cli)
                .is_ok()
        );
    }

    #[test]
    fn user_password_change() {
        // exigence: NSO-OPS-AAA-03
        let _lock = lock_argon2();
        let (old, new) = (password("ancien"), password("nouveau"));
        let mut base = base_with("alice", &old);
        let prior = base.fingerprint("alice").unwrap();
        base.change_password("alice", &new).unwrap();
        assert!(!verified(&base, "alice", &old), "l'ancien marche encore");
        assert!(verified(&base, "alice", &new), "le nouveau est refusé");
        assert_ne!(base.fingerprint("alice").unwrap(), prior);
        // Même mot de passe redonné : nouveau sel, donc nouvelle empreinte, et il vaut toujours.
        let middle = base.fingerprint("alice").unwrap();
        base.change_password("alice", &new).unwrap();
        assert_ne!(base.fingerprint("alice").unwrap(), middle, "sel réutilisé");
        assert!(verified(&base, "alice", &new));
        // Utilisateur absent, ou mot de passe refusé : rien ne change.
        let r = base.change_password("zoe", &new);
        assert!(is_unknown(&r, "zoe"), "absent : {r:?}");
        let r = base.change_password("alice", "");
        assert!(invalid_reason(&r).is_some(), "mot de passe vide : {r:?}");
        assert!(verified(&base, "alice", &new));
        assert_eq!(base.list_entries(), vec!["alice".to_owned()]);
    }

    #[test]
    fn user_password_empty_or_too_long() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let mut base = UserBase::empty();
        let r = base.create("alice", "");
        assert!(invalid_reason(&r).is_some(), "vide : {r:?}");
        let too_long = "z".repeat(PASSWORD_MAX + 1);
        let r = base.create("alice", &too_long);
        assert!(invalid_reason(&r).is_some(), "1 025 octets : {r:?}");
        assert!(
            !invalid_reason(&r).unwrap_or_default().contains(&too_long),
            "mot de passe recopié dans l'erreur"
        );
        assert!(base.list_entries().is_empty(), "rien n'est créé");
        // Au plus 1 024 octets : accepté (limite comptée en octets, pas en caractères).
        let limit = "z".repeat(PASSWORD_MAX);
        base.create("alice", &limit).unwrap();
        assert!(verified(&base, "alice", &limit));
        let accents = "é".repeat(PASSWORD_MAX / 2 + 1);
        assert!(accents.len() > PASSWORD_MAX && accents.chars().count() <= PASSWORD_MAX);
        let r = base.create("bob", &accents);
        assert!(invalid_reason(&r).is_some(), "octets, pas caractères");
        // Un mot de passe trop long est refusé AVANT tout hachage (pas de ralentissement possible).
        let prior = verification_count_argon2();
        let fingerprint = base.fingerprint("alice").unwrap();
        assert!(!UserBase::verify_fingerprint(
            Some(&fingerprint),
            &too_long
        ));
        assert!(!UserBase::verify_fingerprint(None, &too_long));
        assert_eq!(verification_count_argon2(), prior, "calcul avant refus");
        let auth = local_without_cache(base);
        let e = auth
            .verify_password("alice", &too_long, LOCAL, Listener::Cli)
            .unwrap_err();
        assert!(matches!(e, NorthError::Authentication { .. }), "{e:?}");
        assert_eq!(verification_count_argon2(), prior, "calcul avant refus");
        // Changement vers un mot de passe vide ou trop long : refusé aussi.
        let mut other = base_with("alice", &limit);
        let r = other.change_password("alice", &too_long);
        assert!(invalid_reason(&r).is_some(), "{r:?}");
        assert!(verified(&other, "alice", &limit));
    }

    // ------------------------------------------------------------------ U-10, U-11

    #[test]
    fn user_authenticator_identity() {
        // exigence: RFC6241-2.2-MUST-3
        // exigence: RFC8040-2.5-MUST-4
        let _lock = lock_argon2();
        let good = password("bon");
        let auth = local_without_cache(base_with("alice", &good));
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        for listener in [Listener::Restconf, Listener::Netconf, Listener::JsonRpc, Listener::Cli] {
            let identity = auth
                .verify_password("alice", &good, address, listener)
                .unwrap();
            assert_eq!(identity.name, "alice");
            assert_eq!(identity.method, Method::Password);
            assert_eq!(identity.address, address);
            assert_eq!(identity.listener, listener);
            assert_eq!(identity.session, None, "la session vient du registre");
            let display = format!("{identity:?}");
            assert!(!display.contains(&good), "mot de passe dans le Debug");
        }
        for (name, word) in [
            ("alice", password("faux")),
            ("zoe", good.clone()),
            ("", good.clone()),
        ] {
            let r = auth.verify_password(name, &word, address, Listener::Restconf);
            assert!(
                matches!(r, Err(NorthError::Authentication { .. })),
                "nom {name:?} : {r:?}"
            );
        }
        // Mot de passe vide : refusé (jamais d'identité).
        assert!(
            auth.verify_password("alice", "", address, Listener::Cli)
                .is_err()
        );
        // Un nom connu mais non représentable en XML ne passe pas non plus.
        assert!(
            auth.verify_password("a<b", &good, address, Listener::Netconf)
                .is_err()
        );
    }

    #[test]
    fn user_ssh_public_key() {
        // exigence: NSO-OPS-AAA-14
        let _lock = lock_argon2();
        let m = password("mdp");
        let mut base = base_with("alice", &m);
        base.create("bob", &password("bob")).unwrap();
        let (cle_a, cle_b) = (line_key(POINT_A), line_key(POINT_B));
        base.add_public_key("alice", &cle_a).unwrap();
        assert_eq!(
            base.public_keys("alice").unwrap(),
            vec![fingerprint_key(POINT_A)],
            "empreinte SHA-256 au format de `ssh-keygen -l`"
        );
        assert!(base.known_public_key("alice", &cle_a));
        assert!(!base.known_public_key("alice", &cle_b));
        assert!(!base.known_public_key("bob", &cle_a), "clé d'alice");
        assert!(!base.known_public_key("zoe", &cle_a));

        let auth = local_without_cache(base);
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let identity = auth
            .verify_public_key("alice", &cle_a, address, Listener::Netconf)
            .unwrap();
        assert_eq!(identity.name, "alice");
        assert_eq!(identity.method, Method::PublicKey);
        assert_eq!(identity.address, address);
        assert_eq!(identity.listener, Listener::Netconf);
        for (name, key) in [
            ("alice", cle_b.as_str()),
            ("bob", cle_a.as_str()),
            ("zoe", cle_a.as_str()),
            ("alice", "ssh-ed25519"),
            ("alice", ""),
        ] {
            let r = auth.verify_public_key(name, key, address, Listener::Cli);
            assert!(
                matches!(r, Err(NorthError::Authentication { .. })),
                "{name} / {key:?} : {r:?}"
            );
        }
    }

    #[test]
    fn user_keys_add_remove_list() {
        // exigence: NSO-OPS-AAA-14
        let _lock = lock_argon2();
        let mut base = base_with("alice", &password("mdp"));
        let (cle_a, cle_b) = (line_key(POINT_A), line_key(POINT_B));
        let r = base.add_public_key("zoe", &cle_a);
        assert!(is_unknown(&r, "zoe"), "{r:?}");
        for mal_ecrite in [
            "",
            "pas une clé",
            "ssh-ed25519",
            "ssh-ed25519 !!!!",
            "ssh-ed25519 AAAA",
        ] {
            let r = base.add_public_key("alice", mal_ecrite);
            assert!(
                matches!(r, Err(NorthError::Usage { .. })),
                "{mal_ecrite:?} : {r:?}"
            );
        }
        assert_eq!(base.public_keys("alice").unwrap().len(), 0);
        // Deux clés : la liste est triée par empreinte.
        base.add_public_key("alice", &cle_b).unwrap();
        base.add_public_key("alice", &cle_a).unwrap();
        let mut expected = vec![fingerprint_key(POINT_A), fingerprint_key(POINT_B)];
        expected.sort();
        assert_eq!(base.public_keys("alice").unwrap(), expected);
        // Retrait par empreinte : seule cette clé disparaît.
        base.delete_public_key("alice", &fingerprint_key(POINT_A))
            .unwrap();
        assert!(!base.known_public_key("alice", &cle_a));
        assert!(base.known_public_key("alice", &cle_b));
        assert_eq!(
            base.public_keys("alice").unwrap(),
            vec![fingerprint_key(POINT_B)]
        );
        let r = base.delete_public_key("alice", &fingerprint_key(POINT_A));
        assert!(matches!(r, Err(NorthError::Usage { .. })), "déjà retirée");
        let r = base.delete_public_key("zoe", &fingerprint_key(POINT_B));
        assert!(is_unknown(&r, "zoe"), "{r:?}");
    }

    // ------------------------------------------------------------------ U-12, fichier

    #[test]
    fn user_persistence_after_reopening() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let folder = Folder::new();
        let (m1, m2) = (password("un"), password("deux"));
        let (empreinte_alice, empreinte_bob);
        {
            let mut base = UserBase::open(&folder.base()).unwrap();
            assert!(base.list_entries().is_empty(), "fichier absent : base vide");
            base.create("alice", &m1).unwrap();
            base.create("bob", &m2).unwrap();
            base.add_public_key("alice", &line_key(POINT_A))
                .unwrap();
            base.add_public_key("alice", &line_key(POINT_B))
                .unwrap();
            empreinte_alice = base.fingerprint("alice").unwrap();
            empreinte_bob = base.fingerprint("bob").unwrap();
        }
        let base = UserBase::open(&folder.base()).unwrap();
        assert_eq!(base.list_entries(), vec!["alice".to_owned(), "bob".to_owned()]);
        assert_eq!(base.fingerprint("alice").unwrap(), empreinte_alice);
        assert_eq!(base.fingerprint("bob").unwrap(), empreinte_bob);
        assert!(verified(&base, "alice", &m1));
        assert!(verified(&base, "bob", &m2));
        assert!(!verified(&base, "alice", &m2));
        let mut expected = vec![fingerprint_key(POINT_A), fingerprint_key(POINT_B)];
        expected.sort();
        assert_eq!(base.public_keys("alice").unwrap(), expected);
        assert!(base.known_public_key("alice", &line_key(POINT_A)));
        assert!(base.public_keys("bob").unwrap().is_empty());
        // Un changement et une suppression sont eux aussi durables.
        let mut base = base;
        base.delete("bob").unwrap();
        base.change_password("alice", &m2).unwrap();
        let after = UserBase::open(&folder.base()).unwrap();
        assert_eq!(after.list_entries(), vec!["alice".to_owned()]);
        assert!(verified(&after, "alice", &m2));
        assert!(!verified(&after, "alice", &m1));
        // Droits du fichier : lui seul peut le lire (`0600`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(folder.base())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "droits du fichier : {mode:o}");
        }
    }

    #[test]
    fn user_reload_if_modified() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let folder = Folder::new();
        let m = password("mdp");
        let mut reader = UserBase::open(&folder.base()).unwrap();
        let mut writer = UserBase::open(&folder.base()).unwrap();
        assert!(!reader.reload_if_modified().unwrap(), "rien n'a changé");
        writer.create("alice", &m).unwrap();
        // Un autre processus a écrit : le lecteur le voit au rechargement, une seule fois.
        assert!(reader.reload_if_modified().unwrap());
        assert_eq!(reader.list_entries(), vec!["alice".to_owned()]);
        assert!(verified(&reader, "alice", &m));
        assert!(!reader.reload_if_modified().unwrap(), "déjà à jour");
        // Mot de passe changé ailleurs : l'ancien cesse de valoir après rechargement.
        let new = password("nouveau");
        writer.change_password("alice", &new).unwrap();
        assert!(reader.reload_if_modified().unwrap());
        assert!(!verified(&reader, "alice", &m));
        assert!(verified(&reader, "alice", &new));
        // Base en mémoire (sans fichier) : jamais de rechargement.
        assert!(!UserBase::empty().reload_if_modified().unwrap());
    }

    #[test]
    fn user_two_writers_lose_nothing() {
        // exigence: NSO-OPS-AAA-02
        let _lock = lock_argon2();
        let folder = Folder::new();
        let (m1, m2) = (password("un"), password("deux"));
        // Deux « processus » ouvrent la base, puis chacun écrit sans avoir rechargé : l'écriture
        // relit le fichier sous le verrou, donc aucun changement n'est perdu.
        let mut first = UserBase::open(&folder.base()).unwrap();
        let mut second = UserBase::open(&folder.base()).unwrap();
        first.create("alice", &m1).unwrap();
        second.create("bob", &m2).unwrap();
        let reread = UserBase::open(&folder.base()).unwrap();
        assert_eq!(reread.list_entries(), vec!["alice".to_owned(), "bob".to_owned()]);
        assert!(verified(&reread, "alice", &m1));
        assert!(verified(&reread, "bob", &m2));
        // Un doublon créé par l'autre « processus » est vu sous le verrou.
        let r = first.create("bob", &m1);
        assert!(is_existing(&r, "bob"), "doublon entre processus : {r:?}");
    }

    #[test]
    fn user_file_corrupted_without_content() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let folder = Folder::new();
        let marker = format!("MARQUEUR-{}", random_hex(10));
        std::fs::write(
            folder.base(),
            format!("{marker}\n\u{0}\u{1}pas une base\n"),
        )
        .unwrap();
        let r = UserBase::open(&folder.base());
        let Err(e) = r else {
            panic!("un fichier corrompu doit être refusé");
        };
        assert!(matches!(e, NorthError::Io { .. }), "{e:?}");
        assert!(!format!("{e} {e:?}").contains(&marker), "contenu recopié");
        // Un dossier à la place du fichier : Io aussi.
        let path: &Path = &folder.path;
        assert!(UserBase::open(path).is_err());
    }

    // ------------------------------------------------------------------ U-13

    #[test]
    fn user_debug_masked() {
        // exigence: BRIEF-SEC-5
        let _lock = lock_argon2();
        let m = password("mdp");
        let mut base = base_with("alice", &m);
        base.add_public_key("alice", &line_key(POINT_A))
            .unwrap();
        let fingerprint = base.fingerprint("alice").unwrap();
        let salt = fingerprint.split('$').nth(4).unwrap().to_owned();
        let display = format!("{base:?} {base:#?}");
        for interdit in [
            m.as_str(),
            fingerprint.as_str(),
            salt.as_str(),
            "$argon2",
            "SHA256:",
            "ssh-ed25519",
        ] {
            assert!(
                !display.contains(interdit),
                "Debug de la base contient {interdit}"
            );
        }
        let auth = LocalAuthenticator::new(
            Arc::new(RwLock::new(base)),
            Vec::new(),
            Duration::from_secs(60),
            4,
        );
        assert!(
            auth.verify_password("alice", &m, LOCAL, Listener::Cli)
                .is_ok()
        );
        let display = format!("{auth:?} {auth:#?}");
        for interdit in [m.as_str(), fingerprint.as_str(), "$argon2", "alice"] {
            assert!(
                !display.contains(interdit),
                "Debug de l'authentificateur contient {interdit}"
            );
        }
    }

    // ------------------------------------------------------------------ U-14

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn prop_utilisateur_verifie_seulement_le_bon_mot_de_passe(
            m in "[ -~]{1,40}",
            other in "[ -~]{1,40}",
        ) {
            // exigence: BRIEF-TEST-2
            let _lock = lock_argon2();
            prop_assume!(m != other);
            let base = base_with("alice", &m);
            prop_assert!(verified(&base, "alice", &m), "le bon mot de passe est refusé");
            prop_assert!(!verified(&base, "alice", &other), "un autre mot de passe est accepté");
        }
    }

    // ------------------------------------------------------------------ U-T22, U-T23 (cache d'identité)

    // exigence: RFC8040-2.5-MUST-1
    #[test]
    fn auth_cache_identity_invalidation() {
        let _lock = lock_argon2();
        let pw1 = format!("mdp1-{}", random_hex(8));
        let pw2 = format!("mdp2-{}", random_hex(8));
        let verify = |a: &LocalAuthenticator, password: &str| {
            a.verify_password("alice", password, LOCAL, Listener::Cli)
        };

        // Un mot de passe vérifié est mémorisé : la seconde vérification ne refait pas `argon2`.
        let (base, auth) = local_with_cache(&pw1, Duration::from_secs(60));
        let n0 = verification_count_argon2();
        let identity = verify(&auth, &pw1).unwrap();
        assert_eq!(identity.name, "alice");
        let n1 = verification_count_argon2();
        assert!(n1 > n0, "la première vérification calcule argon2");
        assert!(verify(&auth, &pw1).is_ok());
        assert_eq!(
            verification_count_argon2(),
            n1,
            "cache : pas de nouveau calcul"
        );
        // Un mauvais mot de passe n'est jamais servi par le cache.
        assert!(verify(&auth, &format!("{pw1}x")).is_err());
        assert!(verification_count_argon2() > n1);

        // Changement de mot de passe : l'ancien est refusé tout de suite, le nouveau accepté.
        base.write()
            .unwrap()
            .change_password("alice", &pw2)
            .unwrap();
        assert!(
            verify(&auth, &pw1).is_err(),
            "ancien mot de passe encore accepté"
        );
        assert!(verify(&auth, &pw2).is_ok());
        assert!(verify(&auth, &pw2).is_ok());

        // Suppression de l'utilisateur : refus immédiat, même avec une entrée de cache.
        base.write().unwrap().delete("alice").unwrap();
        assert!(
            verify(&auth, &pw2).is_err(),
            "utilisateur supprimé encore accepté"
        );

        // Après l'échéance, `argon2` est refait.
        let (_base, short) = local_with_cache(&pw1, Duration::from_secs(1));
        assert!(verify(&short, &pw1).is_ok());
        std::thread::sleep(Duration::from_millis(1_600));
        let prior = verification_count_argon2();
        assert!(verify(&short, &pw1).is_ok());
        assert!(
            verification_count_argon2() > prior,
            "après l'échéance, argon2 doit être refait"
        );

        // `cache_duration` = 0 : jamais de cache.
        let (_base, sans_cache) = local_with_cache(&pw1, Duration::ZERO);
        assert!(verify(&sans_cache, &pw1).is_ok());
        let prior = verification_count_argon2();
        assert!(verify(&sans_cache, &pw1).is_ok());
        assert!(verify(&sans_cache, &pw1).is_ok());
        assert_eq!(verification_count_argon2(), prior + 2);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn auth_cache_without_plain_secret() {
        let _lock = lock_argon2();
        let pw = format!("mdp-{}", random_hex(8));
        let (base, auth) = local_with_cache(&pw, Duration::from_secs(60));
        assert!(
            auth.verify_password("alice", &pw, LOCAL, Listener::Cli)
                .is_ok()
        );

        // Le `Debug` de l'authentificateur (cache plein) ne montre ni le mot de passe ni l'empreinte.
        let fingerprint = base.read().unwrap().fingerprint("alice").unwrap();
        let display = format!("{auth:?}");
        assert!(!display.contains(&pw), "mot de passe dans le Debug");
        assert!(
            !display.contains(&fingerprint),
            "empreinte argon2 dans le Debug"
        );
        assert!(!display.contains("$argon2"));
        let displayed_base = format!("{:?}", base.read().unwrap());
        assert!(!displayed_base.contains(&fingerprint) && !displayed_base.contains(&pw));

        // La clé du cache dépend du nom ET du mot de passe : l'entrée de `alice` ne sert ni à un
        // autre mot de passe, ni à un autre utilisateur, ni à un mot de passe qui n'en diffère que
        // par la fin (collision de concaténation).
        let prior = verification_count_argon2();
        assert!(
            auth.verify_password("alice", &format!("{pw}\0"), LOCAL, Listener::Cli)
                .is_err()
        );
        assert!(
            auth.verify_password("alice", &pw[..pw.len() - 1], LOCAL, Listener::Cli)
                .is_err()
        );
        assert!(
            auth.verify_password("bob", &pw, LOCAL, Listener::Cli)
                .is_err()
        );
        assert!(
            verification_count_argon2() >= prior + 3,
            "chaque tentative qui n'est pas dans le cache calcule argon2"
        );
        // Le mot de passe juste reste servi par le cache (aucun nouveau calcul).
        let after = verification_count_argon2();
        assert!(
            auth.verify_password("alice", &pw, LOCAL, Listener::Cli)
                .is_ok()
        );
        assert_eq!(verification_count_argon2(), after);
    }
}
