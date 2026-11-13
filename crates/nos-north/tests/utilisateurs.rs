//! Tests d'acceptation verrouillés (WP425T) : base d'utilisateurs du serveur (`BaseUtilisateurs`) et
//! `AuthentificateurLocal` de `nos-north` (contrat WP402, §2 et §7 ; `utilisateurs.rs`).
//!
//! Écrits contre le CONTRAT FINAL (`src/utilisateurs.rs`) : mots de passe `argon2id` (19 456 Kio,
//! 2 passes, parallélisme 1, sel de 16 octets, format PHC), nom inconnu = même calcul qu'un mot de
//! passe faux (`nombre_verifications_argon2`), clés publiques SSH par empreinte `SHA256:...`, fichier
//! `0600` à rechargement par date et taille, cache d'identité à clé hachée.
//!
//! Règles de ces tests :
//! - aucun mot de passe écrit en dur : tous sont **générés dans le test** (`alea_hex`) ;
//! - les clés publiques `ssh-ed25519` sont **fabriquées par le test** (format `authorized_keys`) à
//!   partir de deux points de courbe publics (vecteurs de test de la RFC 8032, aucun secret) ;
//! - le compteur `nombre_verifications_argon2` est global au processus : **chaque test** prend le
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

    use nos_north::erreurs::ErreurNord;
    use nos_north::tls::{Authentificateur, Methode, Porte};
    use nos_north::utilisateurs::{
        ARGON2_ITERATIONS, ARGON2_MEMOIRE_KIO, ARGON2_PARALLELISME, AuthentificateurLocal,
        BaseUtilisateurs, MOT_DE_PASSE_MAX, nombre_verifications_argon2,
    };
    use proptest::prelude::{ProptestConfig, prop_assert, prop_assume, proptest};
    use sha2::{Digest, Sha256};

    const LOCAL: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

    // ------------------------------------------------------------------ aides

    /// Verrou commun des tests : `nombre_verifications_argon2` est un compteur global du processus ;
    /// un autre test qui calcule en même temps fausserait un compte exact.
    static ARGON2: Mutex<()> = Mutex::new(());

    fn verrou_argon2() -> MutexGuard<'static, ()> {
        ARGON2.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Texte hexadécimal aléatoire de `n` caractères (horloge, processus, compteur, hasard du système).
    fn alea_hex(n: usize) -> String {
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let mut sortie = String::new();
        let mut tour = 0u64;
        while sortie.len() < n {
            let mut h = RandomState::new().build_hasher();
            h.write_u64(COMPTEUR.fetch_add(1, Ordering::SeqCst));
            h.write_u64(tour);
            h.write_u32(std::process::id());
            h.write_u128(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
            );
            sortie.push_str(&format!("{:016x}", h.finish()));
            tour += 1;
        }
        sortie.truncate(n);
        sortie
    }

    /// Un mot de passe de test, différent à chaque appel.
    fn mdp(etiquette: &str) -> String {
        format!("{etiquette}-{}", alea_hex(12))
    }

    /// Dossier temporaire unique, supprimé à la sortie.
    struct Dossier {
        chemin: PathBuf,
    }

    impl Dossier {
        fn nouveau() -> Dossier {
            static COMPTEUR: AtomicU64 = AtomicU64::new(0);
            let chemin = std::env::temp_dir().join(format!(
                "nos-wp425t-{}-{}-{}",
                std::process::id(),
                alea_hex(8),
                COMPTEUR.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&chemin).unwrap();
            Dossier { chemin }
        }

        fn base(&self) -> PathBuf {
            self.chemin.join("utilisateurs")
        }

        /// Contenu de tous les fichiers du dossier (base, verrou, temporaires), concaténé.
        fn tout_le_contenu(&self) -> Vec<u8> {
            let mut tout = Vec::new();
            for entree in std::fs::read_dir(&self.chemin).unwrap() {
                let chemin = entree.unwrap().path();
                if chemin.is_file() {
                    tout.extend(std::fs::read(&chemin).unwrap());
                }
            }
            tout
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.chemin);
        }
    }

    fn contient(octets: &[u8], motif: &str) -> bool {
        let m = motif.as_bytes();
        !m.is_empty() && octets.windows(m.len()).any(|f| f == m)
    }

    fn empreinte_de(base: &BaseUtilisateurs, nom: &str) -> Option<String> {
        base.empreinte(nom)
    }

    /// Vérifie un mot de passe contre l'empreinte actuelle de `nom` (inconnu : coût égal, faux).
    fn verifie(base: &BaseUtilisateurs, nom: &str, mot_de_passe: &str) -> bool {
        BaseUtilisateurs::verifier_empreinte(empreinte_de(base, nom).as_deref(), mot_de_passe)
    }

    fn base_avec(nom: &str, mot_de_passe: &str) -> BaseUtilisateurs {
        let mut base = BaseUtilisateurs::vide();
        base.creer(nom, mot_de_passe).unwrap();
        base
    }

    fn local_avec_cache(
        mot_de_passe: &str,
        duree: Duration,
    ) -> (Arc<RwLock<BaseUtilisateurs>>, AuthentificateurLocal) {
        let base = Arc::new(RwLock::new(BaseUtilisateurs::vide()));
        base.write().unwrap().creer("alice", mot_de_passe).unwrap();
        let auth = AuthentificateurLocal::nouveau(base.clone(), Vec::new(), duree, 4);
        (base, auth)
    }

    fn local_sans_cache(base: BaseUtilisateurs) -> AuthentificateurLocal {
        AuthentificateurLocal::nouveau(Arc::new(RwLock::new(base)), Vec::new(), Duration::ZERO, 4)
    }

    // ---- clés publiques SSH fabriquées par le test (format `authorized_keys`, `ssh-ed25519`)

    /// Deux points de courbe publics (vecteurs de test 1 et 2 de la RFC 8032, aucun secret).
    const POINT_A: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
    const POINT_B: &str = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c";

    fn depuis_hex(h: &str) -> Vec<u8> {
        (0..h.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
            .collect()
    }

    fn base64(octets: &[u8], remplissage: bool) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for bloc in octets.chunks(3) {
            let b = [
                bloc[0],
                bloc.get(1).copied().unwrap_or(0),
                bloc.get(2).copied().unwrap_or(0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            s.push(char::from(T[(n >> 18) as usize & 63]));
            s.push(char::from(T[(n >> 12) as usize & 63]));
            if bloc.len() > 1 {
                s.push(char::from(T[(n >> 6) as usize & 63]));
            } else if remplissage {
                s.push('=');
            }
            if bloc.len() > 2 {
                s.push(char::from(T[n as usize & 63]));
            } else if remplissage {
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
        blob.extend(depuis_hex(point_hex));
        blob
    }

    /// Ligne `authorized_keys` sans commentaire.
    fn ligne_cle(point_hex: &str) -> String {
        format!("ssh-ed25519 {}", base64(&blob_ed25519(point_hex), true))
    }

    /// Empreinte `SHA256:...` comme `ssh-keygen -l` (base64 sans remplissage).
    fn empreinte_cle(point_hex: &str) -> String {
        let hachage = Sha256::digest(blob_ed25519(point_hex));
        format!("SHA256:{}", base64(&hachage, false))
    }

    fn est_existant(r: &Result<(), ErreurNord>, nom: &str) -> bool {
        matches!(r, Err(ErreurNord::UtilisateurExistant { nom: n }) if n == nom)
    }

    fn est_inconnu(r: &Result<(), ErreurNord>, nom: &str) -> bool {
        matches!(r, Err(ErreurNord::UtilisateurInconnu { nom: n }) if n == nom)
    }

    fn raison_invalide(r: &Result<(), ErreurNord>) -> Option<String> {
        match r {
            Err(ErreurNord::NomUtilisateurInvalide { raison }) => Some(raison.clone()),
            _ => None,
        }
    }

    // ------------------------------------------------------------------ U-01 à U-04

    #[test]
    fn utilisateur_creer_puis_verifier() {
        // exigence: NSO-OPS-AAA-03
        // exigence: BRIEF-SEC-1
        let _verrou = verrou_argon2();
        let bon = mdp("bon");
        let mut base = BaseUtilisateurs::vide();
        base.creer("alice", &bon).unwrap();
        assert_eq!(base.lister(), vec!["alice".to_owned()]);
        assert!(verifie(&base, "alice", &bon), "bon mot de passe refusé");
        assert!(!verifie(&base, "alice", &mdp("faux")), "mauvais accepté");
        assert!(
            !verifie(&base, "alice", &format!("{bon}x")),
            "préfixe seulement : accepté"
        );
        assert!(
            !verifie(&base, "alice", &bon[..bon.len() - 1]),
            "mot de passe tronqué accepté"
        );
        // Utilisateur inconnu : jamais accepté, même avec un mot de passe qui existe ailleurs.
        assert!(!verifie(&base, "zoe", &bon));
        assert!(!BaseUtilisateurs::verifier_empreinte(None, &bon));
        // Une empreinte est propre à son mot de passe : celle d'alice ne valide pas le mot de passe
        // d'un autre utilisateur.
        let mut deux = base_avec("alice", &bon);
        let autre = mdp("autre");
        deux.creer("bob", &autre).unwrap();
        assert!(verifie(&deux, "bob", &autre));
        assert!(!verifie(&deux, "bob", &bon));
        assert!(!verifie(&deux, "alice", &autre));
    }

    #[test]
    fn utilisateur_inconnu_meme_calcul_argon2() {
        // exigence: BRIEF-SEC-1
        let _verrou = verrou_argon2();
        let bon = mdp("bon");
        let base = base_avec("alice", &bon);
        let empreinte = base.empreinte("alice").unwrap();

        // Fonction associée : empreinte factice (nom inconnu) ou vraie empreinte, même compte.
        let n0 = nombre_verifications_argon2();
        assert!(!BaseUtilisateurs::verifier_empreinte(None, "x"));
        let n1 = nombre_verifications_argon2();
        assert_eq!(n1, n0 + 1, "nom inconnu : un calcul argon2");
        assert!(!BaseUtilisateurs::verifier_empreinte(
            Some(&empreinte),
            &mdp("faux")
        ));
        let n2 = nombre_verifications_argon2();
        assert_eq!(n2, n1 + 1, "mot de passe faux : un calcul argon2");
        assert!(BaseUtilisateurs::verifier_empreinte(Some(&empreinte), &bon));
        assert_eq!(nombre_verifications_argon2(), n2 + 1);

        // Par l'authentificateur : mêmes comptes, même refus (aucun indice sur le compte).
        let auth = local_sans_cache(base);
        let avant = nombre_verifications_argon2();
        let inconnu = auth
            .verifier_mot_de_passe("zoe", &mdp("faux"), LOCAL, Porte::Cli)
            .unwrap_err();
        let apres_inconnu = nombre_verifications_argon2();
        assert_eq!(apres_inconnu, avant + 1, "nom inconnu : un calcul");
        let faux = auth
            .verifier_mot_de_passe("alice", &mdp("faux"), LOCAL, Porte::Cli)
            .unwrap_err();
        assert_eq!(
            nombre_verifications_argon2(),
            apres_inconnu + 1,
            "mot de passe faux : un calcul"
        );
        assert!(matches!(inconnu, ErreurNord::Authentification { .. }));
        assert!(matches!(faux, ErreurNord::Authentification { .. }));
        assert_eq!(
            inconnu.to_string(),
            faux.to_string(),
            "le refus ne distingue pas le nom inconnu du mot de passe faux"
        );
    }

    #[test]
    fn utilisateur_empreinte_phc_argon2id_et_sel() {
        // exigence: BRIEF-SEC-5
        // exigence: BRIEF-TECH-13
        let _verrou = verrou_argon2();
        let bon = mdp("bon");
        let a = base_avec("alice", &bon);
        let b = base_avec("alice", &bon);
        let ea = a.empreinte("alice").unwrap();
        let eb = b.empreinte("alice").unwrap();
        assert!(ea.starts_with("$argon2id$v=19$"), "format PHC : {ea}");
        assert_ne!(ea, eb, "deux créations du même mot de passe : même sel");
        // `$argon2id$v=19$m=…,t=…,p=…$<sel>$<hachage>` avec les paramètres fixés du contrat.
        let champs: Vec<&str> = ea.split('$').collect();
        assert_eq!(champs.len(), 6, "champs PHC : {champs:?}");
        assert_eq!(
            champs[3],
            format!("m={ARGON2_MEMOIRE_KIO},t={ARGON2_ITERATIONS},p={ARGON2_PARALLELISME}")
        );
        assert_eq!(
            (ARGON2_MEMOIRE_KIO, ARGON2_ITERATIONS, ARGON2_PARALLELISME),
            (19_456, 2, 1)
        );
        // Sel de 16 octets (22 caractères base64 sans remplissage), sortie de 32 octets (43).
        assert_eq!(champs[4].len(), 22, "sel : {}", champs[4]);
        assert_eq!(champs[5].len(), 43, "hachage : {}", champs[5]);
        // Le sel diffère aussi d'un utilisateur à l'autre dans la même base.
        let mut deux = base_avec("alice", &bon);
        deux.creer("bob", &bon).unwrap();
        assert_ne!(deux.empreinte("alice"), deux.empreinte("bob"));
        // Rien d'autre que l'empreinte : ni le mot de passe, ni un nom inconnu.
        assert!(!ea.contains(&bon));
        assert!(deux.empreinte("zoe").is_none());
    }

    /// Tampon partagé où écrit le journal `tracing` d'un test.
    #[derive(Clone)]
    struct Tampon(Arc<Mutex<Vec<u8>>>);

    impl Write for Tampon {
        fn write(&mut self, donnees: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut g) = self.0.lock() {
                g.extend_from_slice(donnees);
            }
            Ok(donnees.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn utilisateur_aucun_secret_en_clair() {
        // exigence: BRIEF-SEC-5
        let _verrou = verrou_argon2();
        let dossier = Dossier::nouveau();
        let (m1, m2, faux, trop_long) = (
            mdp("un"),
            mdp("deux"),
            mdp("faux"),
            format!("{}{}", "y".repeat(MOT_DE_PASSE_MAX), alea_hex(6)),
        );
        let tampon = Arc::new(Mutex::new(Vec::new()));
        let abonne = {
            let t = tampon.clone();
            tracing_subscriber::fmt()
                .with_writer(move || Tampon(t.clone()))
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish()
        };
        let mut messages = String::new();
        tracing::subscriber::with_default(abonne, || {
            let mut base = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
            base.creer("alice", &m1).unwrap();
            // Après un échec (doublon, mot de passe refusé, mot de passe faux), toujours rien en clair.
            for r in [
                base.creer("alice", &m1),
                base.creer("bob", &trop_long),
                base.changer_mot_de_passe("zoe", &faux),
            ] {
                let e = r.unwrap_err();
                messages.push_str(&format!("{e} {e:?}\n"));
            }
            assert!(!verifie(&base, "alice", &faux));
            base.changer_mot_de_passe("alice", &m2).unwrap();
            assert!(verifie(&base, "alice", &m2));
            let auth = local_sans_cache(base);
            let e = auth
                .verifier_mot_de_passe("alice", &faux, LOCAL, Porte::Cli)
                .unwrap_err();
            messages.push_str(&format!("{e} {e:?}\n"));
            let e = auth
                .verifier_mot_de_passe("alice", &trop_long, LOCAL, Porte::Cli)
                .unwrap_err();
            messages.push_str(&format!("{e} {e:?}\n{auth:?}\n"));
        });
        let trace = tampon.lock().map(|g| g.clone()).unwrap_or_default();
        let fichiers = dossier.tout_le_contenu();
        assert!(!fichiers.is_empty(), "la base devrait être écrite");
        for secret in [&m1, &m2, &faux, &trop_long] {
            assert!(!contient(&fichiers, secret), "secret dans un fichier");
            assert!(!contient(&trace, secret), "secret dans une trace");
            assert!(
                !messages.contains(secret.as_str()),
                "secret dans une erreur"
            );
        }
    }

    // ------------------------------------------------------------------ U-05 à U-09

    #[test]
    fn utilisateur_nom_en_double() {
        // exigence: NSO-OPS-AAA-02
        let _verrou = verrou_argon2();
        let (m1, m2) = (mdp("un"), mdp("deux"));
        let mut base = base_avec("alice", &m1);
        let r = base.creer("alice", &m2);
        assert!(est_existant(&r, "alice"), "doublon : {r:?}");
        // Le doublon ne change rien : l'ancien mot de passe vaut toujours, le nouveau non.
        assert!(verifie(&base, "alice", &m1));
        assert!(!verifie(&base, "alice", &m2));
        assert_eq!(base.lister(), vec!["alice".to_owned()]);
        // Majuscules : un autre nom (les noms sont sensibles à la casse).
        base.creer("Alice", &m2).unwrap();
        assert_eq!(base.lister(), vec!["Alice".to_owned(), "alice".to_owned()]);
    }

    #[test]
    fn utilisateur_nom_invalide() {
        // exigence: NSO-OPS-AAA-02
        // exigence: RFC6242-3-MUST-1
        let _verrou = verrou_argon2();
        let m = mdp("mdp");
        let mut base = BaseUtilisateurs::vide();
        let cas: Vec<(String, &str)> = vec![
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
        for (nom, mot) in &cas {
            let r = base.creer(nom, &m);
            let raison = raison_invalide(&r);
            assert!(
                raison.as_deref().is_some_and(|x| x.contains(mot)),
                "nom {nom:?} : attendu NomUtilisateurInvalide citant « {mot} », reçu {r:?}"
            );
            assert!(
                !raison.unwrap_or_default().contains(&m),
                "le mot de passe ne doit pas être recopié"
            );
        }
        assert!(base.lister().is_empty(), "aucun nom invalide n'est créé");
        // Les limites valides : 64 caractères, tout l'alphabet permis, `-` ailleurs qu'au début.
        for nom in ["a".repeat(64), "Az09._-x".to_owned(), "_a".to_owned()] {
            base.creer(&nom, &m).unwrap();
        }
        assert_eq!(base.lister().len(), 3);
    }

    #[test]
    fn utilisateur_suppression() {
        // exigence: NSO-OPS-AAA-02
        let _verrou = verrou_argon2();
        let (m, point) = (mdp("mdp"), POINT_A);
        let mut base = base_avec("alice", &m);
        let r = base.supprimer("zoe");
        assert!(est_inconnu(&r, "zoe"), "absent : {r:?}");
        base.ajouter_cle_publique("alice", &ligne_cle(point))
            .unwrap();
        base.supprimer("alice").unwrap();
        assert!(base.lister().is_empty());
        assert!(base.empreinte("alice").is_none());
        assert!(!verifie(&base, "alice", &m), "supprimé mais se connecte");
        let r = base.supprimer("alice");
        assert!(est_inconnu(&r, "alice"), "deuxième suppression : {r:?}");
        // Une clé de l'utilisateur supprimé ne sert plus ; recréé, il repart sans clé.
        assert!(!base.cle_publique_connue("alice", &ligne_cle(point)));
        assert!(matches!(
            base.cles_publiques("alice"),
            Err(ErreurNord::UtilisateurInconnu { .. })
        ));
        base.creer("alice", &m).unwrap();
        assert_eq!(base.cles_publiques("alice").unwrap(), Vec::<String>::new());
        assert!(!base.cle_publique_connue("alice", &ligne_cle(point)));
        // Recréé, l utilisateur se connecte avec son nouveau mot de passe.
        let auth = local_sans_cache(base);
        assert!(
            auth.verifier_mot_de_passe("alice", &m, LOCAL, Porte::Cli)
                .is_ok()
        );
    }

    #[test]
    fn utilisateur_changement_de_mot_de_passe() {
        // exigence: NSO-OPS-AAA-03
        let _verrou = verrou_argon2();
        let (ancien, nouveau) = (mdp("ancien"), mdp("nouveau"));
        let mut base = base_avec("alice", &ancien);
        let avant = base.empreinte("alice").unwrap();
        base.changer_mot_de_passe("alice", &nouveau).unwrap();
        assert!(!verifie(&base, "alice", &ancien), "l'ancien marche encore");
        assert!(verifie(&base, "alice", &nouveau), "le nouveau est refusé");
        assert_ne!(base.empreinte("alice").unwrap(), avant);
        // Même mot de passe redonné : nouveau sel, donc nouvelle empreinte, et il vaut toujours.
        let milieu = base.empreinte("alice").unwrap();
        base.changer_mot_de_passe("alice", &nouveau).unwrap();
        assert_ne!(base.empreinte("alice").unwrap(), milieu, "sel réutilisé");
        assert!(verifie(&base, "alice", &nouveau));
        // Utilisateur absent, ou mot de passe refusé : rien ne change.
        let r = base.changer_mot_de_passe("zoe", &nouveau);
        assert!(est_inconnu(&r, "zoe"), "absent : {r:?}");
        let r = base.changer_mot_de_passe("alice", "");
        assert!(raison_invalide(&r).is_some(), "mot de passe vide : {r:?}");
        assert!(verifie(&base, "alice", &nouveau));
        assert_eq!(base.lister(), vec!["alice".to_owned()]);
    }

    #[test]
    fn utilisateur_mot_de_passe_vide_ou_trop_long() {
        // exigence: BRIEF-SEC-5
        let _verrou = verrou_argon2();
        let mut base = BaseUtilisateurs::vide();
        let r = base.creer("alice", "");
        assert!(raison_invalide(&r).is_some(), "vide : {r:?}");
        let trop_long = "z".repeat(MOT_DE_PASSE_MAX + 1);
        let r = base.creer("alice", &trop_long);
        assert!(raison_invalide(&r).is_some(), "1 025 octets : {r:?}");
        assert!(
            !raison_invalide(&r).unwrap_or_default().contains(&trop_long),
            "mot de passe recopié dans l'erreur"
        );
        assert!(base.lister().is_empty(), "rien n'est créé");
        // Au plus 1 024 octets : accepté (limite comptée en octets, pas en caractères).
        let limite = "z".repeat(MOT_DE_PASSE_MAX);
        base.creer("alice", &limite).unwrap();
        assert!(verifie(&base, "alice", &limite));
        let accents = "é".repeat(MOT_DE_PASSE_MAX / 2 + 1);
        assert!(accents.len() > MOT_DE_PASSE_MAX && accents.chars().count() <= MOT_DE_PASSE_MAX);
        let r = base.creer("bob", &accents);
        assert!(raison_invalide(&r).is_some(), "octets, pas caractères");
        // Un mot de passe trop long est refusé AVANT tout hachage (pas de ralentissement possible).
        let avant = nombre_verifications_argon2();
        let empreinte = base.empreinte("alice").unwrap();
        assert!(!BaseUtilisateurs::verifier_empreinte(
            Some(&empreinte),
            &trop_long
        ));
        assert!(!BaseUtilisateurs::verifier_empreinte(None, &trop_long));
        assert_eq!(nombre_verifications_argon2(), avant, "calcul avant refus");
        let auth = local_sans_cache(base);
        let e = auth
            .verifier_mot_de_passe("alice", &trop_long, LOCAL, Porte::Cli)
            .unwrap_err();
        assert!(matches!(e, ErreurNord::Authentification { .. }), "{e:?}");
        assert_eq!(nombre_verifications_argon2(), avant, "calcul avant refus");
        // Changement vers un mot de passe vide ou trop long : refusé aussi.
        let mut autre = base_avec("alice", &limite);
        let r = autre.changer_mot_de_passe("alice", &trop_long);
        assert!(raison_invalide(&r).is_some(), "{r:?}");
        assert!(verifie(&autre, "alice", &limite));
    }

    // ------------------------------------------------------------------ U-10, U-11

    #[test]
    fn utilisateur_authentificateur_identite() {
        // exigence: RFC6241-2.2-MUST-3
        // exigence: RFC8040-2.5-MUST-4
        let _verrou = verrou_argon2();
        let bon = mdp("bon");
        let auth = local_sans_cache(base_avec("alice", &bon));
        let adresse = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
        for porte in [Porte::Restconf, Porte::Netconf, Porte::JsonRpc, Porte::Cli] {
            let identite = auth
                .verifier_mot_de_passe("alice", &bon, adresse, porte)
                .unwrap();
            assert_eq!(identite.nom, "alice");
            assert_eq!(identite.methode, Methode::MotDePasse);
            assert_eq!(identite.adresse, adresse);
            assert_eq!(identite.porte, porte);
            assert_eq!(identite.session, None, "la session vient du registre");
            let affichage = format!("{identite:?}");
            assert!(!affichage.contains(&bon), "mot de passe dans le Debug");
        }
        for (nom, mot) in [
            ("alice", mdp("faux")),
            ("zoe", bon.clone()),
            ("", bon.clone()),
        ] {
            let r = auth.verifier_mot_de_passe(nom, &mot, adresse, Porte::Restconf);
            assert!(
                matches!(r, Err(ErreurNord::Authentification { .. })),
                "nom {nom:?} : {r:?}"
            );
        }
        // Mot de passe vide : refusé (jamais d'identité).
        assert!(
            auth.verifier_mot_de_passe("alice", "", adresse, Porte::Cli)
                .is_err()
        );
        // Un nom connu mais non représentable en XML ne passe pas non plus.
        assert!(
            auth.verifier_mot_de_passe("a<b", &bon, adresse, Porte::Netconf)
                .is_err()
        );
    }

    #[test]
    fn utilisateur_cle_publique_ssh() {
        // exigence: NSO-OPS-AAA-14
        let _verrou = verrou_argon2();
        let m = mdp("mdp");
        let mut base = base_avec("alice", &m);
        base.creer("bob", &mdp("bob")).unwrap();
        let (cle_a, cle_b) = (ligne_cle(POINT_A), ligne_cle(POINT_B));
        base.ajouter_cle_publique("alice", &cle_a).unwrap();
        assert_eq!(
            base.cles_publiques("alice").unwrap(),
            vec![empreinte_cle(POINT_A)],
            "empreinte SHA-256 au format de `ssh-keygen -l`"
        );
        assert!(base.cle_publique_connue("alice", &cle_a));
        assert!(!base.cle_publique_connue("alice", &cle_b));
        assert!(!base.cle_publique_connue("bob", &cle_a), "clé d'alice");
        assert!(!base.cle_publique_connue("zoe", &cle_a));

        let auth = local_sans_cache(base);
        let adresse = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let identite = auth
            .verifier_cle_publique("alice", &cle_a, adresse, Porte::Netconf)
            .unwrap();
        assert_eq!(identite.nom, "alice");
        assert_eq!(identite.methode, Methode::ClePublique);
        assert_eq!(identite.adresse, adresse);
        assert_eq!(identite.porte, Porte::Netconf);
        for (nom, cle) in [
            ("alice", cle_b.as_str()),
            ("bob", cle_a.as_str()),
            ("zoe", cle_a.as_str()),
            ("alice", "ssh-ed25519"),
            ("alice", ""),
        ] {
            let r = auth.verifier_cle_publique(nom, cle, adresse, Porte::Cli);
            assert!(
                matches!(r, Err(ErreurNord::Authentification { .. })),
                "{nom} / {cle:?} : {r:?}"
            );
        }
    }

    #[test]
    fn utilisateur_cles_ajout_suppression_liste() {
        // exigence: NSO-OPS-AAA-14
        let _verrou = verrou_argon2();
        let mut base = base_avec("alice", &mdp("mdp"));
        let (cle_a, cle_b) = (ligne_cle(POINT_A), ligne_cle(POINT_B));
        let r = base.ajouter_cle_publique("zoe", &cle_a);
        assert!(est_inconnu(&r, "zoe"), "{r:?}");
        for mal_ecrite in [
            "",
            "pas une clé",
            "ssh-ed25519",
            "ssh-ed25519 !!!!",
            "ssh-ed25519 AAAA",
        ] {
            let r = base.ajouter_cle_publique("alice", mal_ecrite);
            assert!(
                matches!(r, Err(ErreurNord::Usage { .. })),
                "{mal_ecrite:?} : {r:?}"
            );
        }
        assert_eq!(base.cles_publiques("alice").unwrap().len(), 0);
        // Deux clés : la liste est triée par empreinte.
        base.ajouter_cle_publique("alice", &cle_b).unwrap();
        base.ajouter_cle_publique("alice", &cle_a).unwrap();
        let mut attendu = vec![empreinte_cle(POINT_A), empreinte_cle(POINT_B)];
        attendu.sort();
        assert_eq!(base.cles_publiques("alice").unwrap(), attendu);
        // Retrait par empreinte : seule cette clé disparaît.
        base.supprimer_cle_publique("alice", &empreinte_cle(POINT_A))
            .unwrap();
        assert!(!base.cle_publique_connue("alice", &cle_a));
        assert!(base.cle_publique_connue("alice", &cle_b));
        assert_eq!(
            base.cles_publiques("alice").unwrap(),
            vec![empreinte_cle(POINT_B)]
        );
        let r = base.supprimer_cle_publique("alice", &empreinte_cle(POINT_A));
        assert!(matches!(r, Err(ErreurNord::Usage { .. })), "déjà retirée");
        let r = base.supprimer_cle_publique("zoe", &empreinte_cle(POINT_B));
        assert!(est_inconnu(&r, "zoe"), "{r:?}");
    }

    // ------------------------------------------------------------------ U-12, fichier

    #[test]
    fn utilisateur_persistance_apres_reouverture() {
        // exigence: NSO-OPS-AAA-02
        let _verrou = verrou_argon2();
        let dossier = Dossier::nouveau();
        let (m1, m2) = (mdp("un"), mdp("deux"));
        let (empreinte_alice, empreinte_bob);
        {
            let mut base = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
            assert!(base.lister().is_empty(), "fichier absent : base vide");
            base.creer("alice", &m1).unwrap();
            base.creer("bob", &m2).unwrap();
            base.ajouter_cle_publique("alice", &ligne_cle(POINT_A))
                .unwrap();
            base.ajouter_cle_publique("alice", &ligne_cle(POINT_B))
                .unwrap();
            empreinte_alice = base.empreinte("alice").unwrap();
            empreinte_bob = base.empreinte("bob").unwrap();
        }
        let base = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        assert_eq!(base.lister(), vec!["alice".to_owned(), "bob".to_owned()]);
        assert_eq!(base.empreinte("alice").unwrap(), empreinte_alice);
        assert_eq!(base.empreinte("bob").unwrap(), empreinte_bob);
        assert!(verifie(&base, "alice", &m1));
        assert!(verifie(&base, "bob", &m2));
        assert!(!verifie(&base, "alice", &m2));
        let mut attendu = vec![empreinte_cle(POINT_A), empreinte_cle(POINT_B)];
        attendu.sort();
        assert_eq!(base.cles_publiques("alice").unwrap(), attendu);
        assert!(base.cle_publique_connue("alice", &ligne_cle(POINT_A)));
        assert!(base.cles_publiques("bob").unwrap().is_empty());
        // Un changement et une suppression sont eux aussi durables.
        let mut base = base;
        base.supprimer("bob").unwrap();
        base.changer_mot_de_passe("alice", &m2).unwrap();
        let apres = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        assert_eq!(apres.lister(), vec!["alice".to_owned()]);
        assert!(verifie(&apres, "alice", &m2));
        assert!(!verifie(&apres, "alice", &m1));
        // Droits du fichier : lui seul peut le lire (`0600`).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dossier.base())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600, "droits du fichier : {mode:o}");
        }
    }

    #[test]
    fn utilisateur_rechargement_si_modifie() {
        // exigence: NSO-OPS-AAA-02
        let _verrou = verrou_argon2();
        let dossier = Dossier::nouveau();
        let m = mdp("mdp");
        let mut lecteur = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        let mut ecrivain = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        assert!(!lecteur.recharger_si_modifie().unwrap(), "rien n'a changé");
        ecrivain.creer("alice", &m).unwrap();
        // Un autre processus a écrit : le lecteur le voit au rechargement, une seule fois.
        assert!(lecteur.recharger_si_modifie().unwrap());
        assert_eq!(lecteur.lister(), vec!["alice".to_owned()]);
        assert!(verifie(&lecteur, "alice", &m));
        assert!(!lecteur.recharger_si_modifie().unwrap(), "déjà à jour");
        // Mot de passe changé ailleurs : l'ancien cesse de valoir après rechargement.
        let nouveau = mdp("nouveau");
        ecrivain.changer_mot_de_passe("alice", &nouveau).unwrap();
        assert!(lecteur.recharger_si_modifie().unwrap());
        assert!(!verifie(&lecteur, "alice", &m));
        assert!(verifie(&lecteur, "alice", &nouveau));
        // Base en mémoire (sans fichier) : jamais de rechargement.
        assert!(!BaseUtilisateurs::vide().recharger_si_modifie().unwrap());
    }

    #[test]
    fn utilisateur_deux_ecrivains_ne_perdent_rien() {
        // exigence: NSO-OPS-AAA-02
        let _verrou = verrou_argon2();
        let dossier = Dossier::nouveau();
        let (m1, m2) = (mdp("un"), mdp("deux"));
        // Deux « processus » ouvrent la base, puis chacun écrit sans avoir rechargé : l'écriture
        // relit le fichier sous le verrou, donc aucun changement n'est perdu.
        let mut premier = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        let mut second = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        premier.creer("alice", &m1).unwrap();
        second.creer("bob", &m2).unwrap();
        let relu = BaseUtilisateurs::ouvrir(&dossier.base()).unwrap();
        assert_eq!(relu.lister(), vec!["alice".to_owned(), "bob".to_owned()]);
        assert!(verifie(&relu, "alice", &m1));
        assert!(verifie(&relu, "bob", &m2));
        // Un doublon créé par l'autre « processus » est vu sous le verrou.
        let r = premier.creer("bob", &m1);
        assert!(est_existant(&r, "bob"), "doublon entre processus : {r:?}");
    }

    #[test]
    fn utilisateur_fichier_corrompu_sans_contenu() {
        // exigence: BRIEF-SEC-5
        let _verrou = verrou_argon2();
        let dossier = Dossier::nouveau();
        let marqueur = format!("MARQUEUR-{}", alea_hex(10));
        std::fs::write(
            dossier.base(),
            format!("{marqueur}\n\u{0}\u{1}pas une base\n"),
        )
        .unwrap();
        let r = BaseUtilisateurs::ouvrir(&dossier.base());
        let Err(e) = r else {
            panic!("un fichier corrompu doit être refusé");
        };
        assert!(matches!(e, ErreurNord::Io { .. }), "{e:?}");
        assert!(!format!("{e} {e:?}").contains(&marqueur), "contenu recopié");
        // Un dossier à la place du fichier : Io aussi.
        let chemin: &Path = &dossier.chemin;
        assert!(BaseUtilisateurs::ouvrir(chemin).is_err());
    }

    // ------------------------------------------------------------------ U-13

    #[test]
    fn utilisateur_debug_masque() {
        // exigence: BRIEF-SEC-5
        let _verrou = verrou_argon2();
        let m = mdp("mdp");
        let mut base = base_avec("alice", &m);
        base.ajouter_cle_publique("alice", &ligne_cle(POINT_A))
            .unwrap();
        let empreinte = base.empreinte("alice").unwrap();
        let sel = empreinte.split('$').nth(4).unwrap().to_owned();
        let affichage = format!("{base:?} {base:#?}");
        for interdit in [
            m.as_str(),
            empreinte.as_str(),
            sel.as_str(),
            "$argon2",
            "SHA256:",
            "ssh-ed25519",
        ] {
            assert!(
                !affichage.contains(interdit),
                "Debug de la base contient {interdit}"
            );
        }
        let auth = AuthentificateurLocal::nouveau(
            Arc::new(RwLock::new(base)),
            Vec::new(),
            Duration::from_secs(60),
            4,
        );
        assert!(
            auth.verifier_mot_de_passe("alice", &m, LOCAL, Porte::Cli)
                .is_ok()
        );
        let affichage = format!("{auth:?} {auth:#?}");
        for interdit in [m.as_str(), empreinte.as_str(), "$argon2", "alice"] {
            assert!(
                !affichage.contains(interdit),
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
            autre in "[ -~]{1,40}",
        ) {
            // exigence: BRIEF-TEST-2
            let _verrou = verrou_argon2();
            prop_assume!(m != autre);
            let base = base_avec("alice", &m);
            prop_assert!(verifie(&base, "alice", &m), "le bon mot de passe est refusé");
            prop_assert!(!verifie(&base, "alice", &autre), "un autre mot de passe est accepté");
        }
    }

    // ------------------------------------------------------------------ U-T22, U-T23 (cache d'identité)

    // exigence: RFC8040-2.5-MUST-1
    #[test]
    fn auth_cache_identite_invalidation() {
        let _verrou = verrou_argon2();
        let pw1 = format!("mdp1-{}", alea_hex(8));
        let pw2 = format!("mdp2-{}", alea_hex(8));
        let verifier = |a: &AuthentificateurLocal, mdp: &str| {
            a.verifier_mot_de_passe("alice", mdp, LOCAL, Porte::Cli)
        };

        // Un mot de passe vérifié est mémorisé : la seconde vérification ne refait pas `argon2`.
        let (base, auth) = local_avec_cache(&pw1, Duration::from_secs(60));
        let n0 = nombre_verifications_argon2();
        let identite = verifier(&auth, &pw1).unwrap();
        assert_eq!(identite.nom, "alice");
        let n1 = nombre_verifications_argon2();
        assert!(n1 > n0, "la première vérification calcule argon2");
        assert!(verifier(&auth, &pw1).is_ok());
        assert_eq!(
            nombre_verifications_argon2(),
            n1,
            "cache : pas de nouveau calcul"
        );
        // Un mauvais mot de passe n'est jamais servi par le cache.
        assert!(verifier(&auth, &format!("{pw1}x")).is_err());
        assert!(nombre_verifications_argon2() > n1);

        // Changement de mot de passe : l'ancien est refusé tout de suite, le nouveau accepté.
        base.write()
            .unwrap()
            .changer_mot_de_passe("alice", &pw2)
            .unwrap();
        assert!(
            verifier(&auth, &pw1).is_err(),
            "ancien mot de passe encore accepté"
        );
        assert!(verifier(&auth, &pw2).is_ok());
        assert!(verifier(&auth, &pw2).is_ok());

        // Suppression de l'utilisateur : refus immédiat, même avec une entrée de cache.
        base.write().unwrap().supprimer("alice").unwrap();
        assert!(
            verifier(&auth, &pw2).is_err(),
            "utilisateur supprimé encore accepté"
        );

        // Après l'échéance, `argon2` est refait.
        let (_base, court) = local_avec_cache(&pw1, Duration::from_secs(1));
        assert!(verifier(&court, &pw1).is_ok());
        std::thread::sleep(Duration::from_millis(1_600));
        let avant = nombre_verifications_argon2();
        assert!(verifier(&court, &pw1).is_ok());
        assert!(
            nombre_verifications_argon2() > avant,
            "après l'échéance, argon2 doit être refait"
        );

        // `duree_cache` = 0 : jamais de cache.
        let (_base, sans_cache) = local_avec_cache(&pw1, Duration::ZERO);
        assert!(verifier(&sans_cache, &pw1).is_ok());
        let avant = nombre_verifications_argon2();
        assert!(verifier(&sans_cache, &pw1).is_ok());
        assert!(verifier(&sans_cache, &pw1).is_ok());
        assert_eq!(nombre_verifications_argon2(), avant + 2);
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn auth_cache_sans_secret_en_clair() {
        let _verrou = verrou_argon2();
        let pw = format!("mdp-{}", alea_hex(8));
        let (base, auth) = local_avec_cache(&pw, Duration::from_secs(60));
        assert!(
            auth.verifier_mot_de_passe("alice", &pw, LOCAL, Porte::Cli)
                .is_ok()
        );

        // Le `Debug` de l'authentificateur (cache plein) ne montre ni le mot de passe ni l'empreinte.
        let empreinte = base.read().unwrap().empreinte("alice").unwrap();
        let affichage = format!("{auth:?}");
        assert!(!affichage.contains(&pw), "mot de passe dans le Debug");
        assert!(
            !affichage.contains(&empreinte),
            "empreinte argon2 dans le Debug"
        );
        assert!(!affichage.contains("$argon2"));
        let base_affichee = format!("{:?}", base.read().unwrap());
        assert!(!base_affichee.contains(&empreinte) && !base_affichee.contains(&pw));

        // La clé du cache dépend du nom ET du mot de passe : l'entrée de `alice` ne sert ni à un
        // autre mot de passe, ni à un autre utilisateur, ni à un mot de passe qui n'en diffère que
        // par la fin (collision de concaténation).
        let avant = nombre_verifications_argon2();
        assert!(
            auth.verifier_mot_de_passe("alice", &format!("{pw}\0"), LOCAL, Porte::Cli)
                .is_err()
        );
        assert!(
            auth.verifier_mot_de_passe("alice", &pw[..pw.len() - 1], LOCAL, Porte::Cli)
                .is_err()
        );
        assert!(
            auth.verifier_mot_de_passe("bob", &pw, LOCAL, Porte::Cli)
                .is_err()
        );
        assert!(
            nombre_verifications_argon2() >= avant + 3,
            "chaque tentative qui n'est pas dans le cache calcule argon2"
        );
        // Le mot de passe juste reste servi par le cache (aucun nouveau calcul).
        let apres = nombre_verifications_argon2();
        assert!(
            auth.verifier_mot_de_passe("alice", &pw, LOCAL, Porte::Cli)
                .is_ok()
        );
        assert_eq!(nombre_verifications_argon2(), apres);
    }
}
