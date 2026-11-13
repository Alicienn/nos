//! Tests d'acceptation verrouillés (WP425T) : commandes `utilisateur ...` de J4 de `nos-north`.
//!
//! Écrits contre le CONTRAT FINAL WP402 (`src/commandes.rs`, section J4 : `executer_utilisateurs`,
//! `analyser_arguments_utilisateurs`, `aide_utilisateurs`, `MoteurUtilisateurs`). Les commandes passent
//! par `executer_utilisateurs` (arguments, entrée standard, sortie standard et sortie d'erreur en
//! paramètres), sans processus. Le moteur des tests (`MoteurTest`) implémente `MoteurUtilisateurs`
//! (donc `MoteurServices` et `Moteur`) au-dessus d'une VRAIE `BaseUtilisateurs` en mémoire : les
//! commandes sont donc vérifiées par l'état de la base (mot de passe reçu, clés, noms), pas seulement
//! par la sortie.
//!
//! Écarts avec la spec WP425T (le contrat final de `commandes.rs` fait foi, avertissement n° 1) :
//! - le mot de passe n'est PAS lu dans une variable d'environnement (`--var-mot-de-passe`) mais sur
//!   l'entrée standard (`--mot-de-passe-stdin`, première ligne) ou dans un fichier
//!   (`--mot-de-passe-fichier <f>`, droits `0600` exigés) ;
//! - la clé publique s'ajoute par `utilisateur ajouter-cle <nom> --fichier <f>` (et non par
//!   `ajouter --cle-publique`) ; `supprimer-cle` et `lister-cles` existent aussi ;
//! - la ligne d'aide de la spec (`--var-mot-de-passe`) devient les lignes de `aide_utilisateurs`.
//!
//! Aucun mot de passe en dur : tous sont générés dans le test. Les clés publiques de test sont
//! fabriquées ici (points publics des vecteurs de la RFC 8032, aucun secret).

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::io::Cursor;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_data::arbre::ArbreDonnees;
    use nos_devices::ecarts::RapportEcarts;
    use nos_devices::inventaire::{Equipement, SourceIdentifiants};
    use nos_devices::synchro::RapportSynchro;
    use nos_north::commandes::{
        CodeSortie, CommandeUtilisateur, DemandeService, ListeServices, Moteur, MoteurServices,
        MoteurUtilisateurs, ProjetService, RapportService, SourceMotDePasse, aide, aide_j2,
        aide_services, aide_utilisateurs, analyser_arguments_utilisateurs,
        est_commande_utilisateur, executer_utilisateurs,
    };
    use nos_north::erreurs::ErreurNord;
    use nos_north::utilisateurs::BaseUtilisateurs;
    use nos_services::previsualisation::{FormatModifications, FormatPrevisualisation};
    use nos_services::redeploiement::EtatSynchroService;
    use nos_store::erreurs::ErreurStockage;
    use nos_store::historique::{DetailCommit, ResumeCommit};
    use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
    use nos_txn::application::RapportApplication;
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
    use nos_txn::suivi::TransactionInachevee;
    use nos_yang::contexte::ContexteYang;
    use sha2::{Digest, Sha256};

    // ------------------------------------------------------------------ aides

    fn a(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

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

    fn usage(message: &str) -> ErreurNord {
        ErreurNord::Usage {
            message: message.to_owned(),
        }
    }

    fn non_prevu() -> ErreurNord {
        usage("appel non prévu par ces tests")
    }

    /// Dossier temporaire unique, supprimé à la sortie.
    struct Dossier {
        chemin: PathBuf,
    }

    impl Dossier {
        fn nouveau() -> Dossier {
            static COMPTEUR: AtomicU64 = AtomicU64::new(0);
            let chemin = std::env::temp_dir().join(format!(
                "nos-wp425t-cmd-{}-{}-{}",
                std::process::id(),
                alea_hex(8),
                COMPTEUR.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&chemin).unwrap();
            Dossier { chemin }
        }

        /// Écrit un fichier avec les droits `mode` (ignoré hors Unix).
        fn ecrire(&self, nom: &str, contenu: &str, mode: u32) -> PathBuf {
            let f = self.chemin.join(nom);
            std::fs::write(&f, contenu).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&f, std::fs::Permissions::from_mode(mode)).unwrap();
            }
            #[cfg(not(unix))]
            let _ = mode;
            f
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.chemin);
        }
    }

    fn texte(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    // ---- clés publiques SSH fabriquées par le test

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

    fn blob_ed25519(point_hex: &str) -> Vec<u8> {
        let mut blob = Vec::new();
        blob.extend_from_slice(&11u32.to_be_bytes());
        blob.extend_from_slice(b"ssh-ed25519");
        blob.extend_from_slice(&32u32.to_be_bytes());
        blob.extend(depuis_hex(point_hex));
        blob
    }

    fn ligne_cle(point_hex: &str) -> String {
        format!("ssh-ed25519 {}", base64(&blob_ed25519(point_hex), true))
    }

    fn empreinte_cle(point_hex: &str) -> String {
        let hachage = Sha256::digest(blob_ed25519(point_hex));
        format!("SHA256:{}", base64(&hachage, false))
    }

    // ------------------------------------------------------------------ le moteur de test

    struct MoteurTest {
        base: Mutex<BaseUtilisateurs>,
        /// Si vrai, toute opération sur la base rend une erreur du stockage (code 6).
        panne_stockage: bool,
        equipements: Vec<Equipement>,
        commits: Vec<ResumeCommit>,
    }

    impl MoteurTest {
        fn nouveau() -> MoteurTest {
            MoteurTest {
                base: Mutex::new(BaseUtilisateurs::vide()),
                panne_stockage: false,
                equipements: Vec::new(),
                commits: Vec::new(),
            }
        }

        fn en_panne() -> MoteurTest {
            let mut m = MoteurTest::nouveau();
            m.panne_stockage = true;
            m
        }

        fn avec_base<T>(
            &self,
            f: impl FnOnce(&mut BaseUtilisateurs) -> Result<T, ErreurNord>,
        ) -> Result<T, ErreurNord> {
            if self.panne_stockage {
                return Err(ErreurNord::Stockage(Box::new(ErreurStockage::Moteur {
                    message: "disque plein (test)".to_owned(),
                })));
            }
            let mut g = self
                .base
                .lock()
                .map_err(|_| usage("verrou de la base empoisonné"))?;
            f(&mut g)
        }

        /// Crée un utilisateur directement dans la base (préparation d'un test).
        fn creer(&self, nom: &str, mot_de_passe: &str) {
            self.avec_base(|b| b.creer(nom, mot_de_passe)).unwrap();
        }

        fn noms(&self) -> Vec<String> {
            self.avec_base(|b| Ok(b.lister())).unwrap()
        }

        /// Le mot de passe donné vaut-il pour `nom` ?
        fn verifie(&self, nom: &str, mot_de_passe: &str) -> bool {
            let empreinte = self.avec_base(|b| Ok(b.empreinte(nom))).unwrap();
            BaseUtilisateurs::verifier_empreinte(empreinte.as_deref(), mot_de_passe)
        }

        fn cles(&self, nom: &str) -> Vec<String> {
            self.avec_base(|b| b.cles_publiques(nom)).unwrap()
        }
    }

    impl Moteur for MoteurTest {
        fn auteur_par_defaut(&self) -> String {
            "operateur-test".to_owned()
        }

        async fn lister_equipements(&self) -> Result<Vec<Equipement>, ErreurNord> {
            Ok(self.equipements.clone())
        }

        async fn ajouter_equipement(
            &self,
            _equipement: Equipement,
            _auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            Err(non_prevu())
        }

        async fn retirer_equipement(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            Ok(NumeroCommit(7))
        }

        async fn charger_modeles(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
        ) -> Result<Arc<ContexteYang>, ErreurNord> {
            Err(non_prevu())
        }

        async fn modeles(&self, _id: &IdEquipement) -> Result<Arc<ContexteYang>, ErreurNord> {
            Err(non_prevu())
        }

        async fn synchroniser_depuis(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
        ) -> Result<RapportSynchro, ErreurNord> {
            Err(non_prevu())
        }

        async fn cloturer_transactions(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
            _raison: &str,
        ) -> Result<Vec<NumeroCommit>, ErreurNord> {
            Err(non_prevu())
        }

        async fn transactions_a_resoudre(
            &self,
            _id: &IdEquipement,
        ) -> Result<Vec<TransactionInachevee>, ErreurNord> {
            Ok(Vec::new())
        }

        async fn verifier_ecarts(&self, _id: &IdEquipement) -> Result<RapportEcarts, ErreurNord> {
            Err(non_prevu())
        }

        async fn lire_config(
            &self,
            _id: &IdEquipement,
            _version: Option<NumeroCommit>,
        ) -> Result<Option<ArbreDonnees>, ErreurNord> {
            Err(non_prevu())
        }

        async fn calculer_plan(
            &self,
            _id: &IdEquipement,
            _cible: CibleModification,
        ) -> Result<Plan, ErreurNord> {
            Err(non_prevu())
        }

        async fn appliquer_plan(
            &self,
            _plan: &Plan,
            _empreinte: Option<EmpreintePlan>,
            _message: &str,
            _auteur: &str,
        ) -> Result<RapportApplication, ErreurNord> {
            Err(non_prevu())
        }

        async fn journal(
            &self,
            equipement: Option<&IdEquipement>,
        ) -> Result<Vec<ResumeCommit>, ErreurNord> {
            Ok(self
                .commits
                .iter()
                .filter(|c| equipement.is_none_or(|e| c.equipements.contains(e)))
                .cloned()
                .collect())
        }

        async fn detail_commit(
            &self,
            _numero: NumeroCommit,
        ) -> Result<Option<DetailCommit>, ErreurNord> {
            Ok(None)
        }
    }

    impl MoteurServices for MoteurTest {
        async fn lister_services(&self) -> Result<ListeServices, ErreurNord> {
            Ok(ListeServices::default())
        }

        async fn calculer_service(
            &self,
            _demande: &DemandeService,
            _format: FormatPrevisualisation,
            _meta_donnees: bool,
        ) -> Result<ProjetService, ErreurNord> {
            Err(non_prevu())
        }

        async fn appliquer_service(
            &self,
            _demande: &DemandeService,
            _empreinte: Option<EmpreintePlan>,
            _message: &str,
            _auteur: &str,
        ) -> Result<RapportService, ErreurNord> {
            Err(non_prevu())
        }

        async fn verifier_synchro_service(
            &self,
            _point: &str,
            _cle: &str,
        ) -> Result<EtatSynchroService, ErreurNord> {
            Err(non_prevu())
        }

        async fn modifications_service(
            &self,
            _point: &str,
            _cle: &str,
            _inverse: bool,
            _format: FormatModifications,
        ) -> Result<String, ErreurNord> {
            Err(non_prevu())
        }
    }

    impl MoteurUtilisateurs for MoteurTest {
        async fn lister_utilisateurs(&self) -> Result<Vec<String>, ErreurNord> {
            self.avec_base(|b| Ok(b.lister()))
        }

        async fn ajouter_utilisateur(
            &self,
            nom: &str,
            mot_de_passe: &str,
        ) -> Result<(), ErreurNord> {
            self.avec_base(|b| b.creer(nom, mot_de_passe))
        }

        async fn supprimer_utilisateur(&self, nom: &str) -> Result<(), ErreurNord> {
            self.avec_base(|b| b.supprimer(nom))
        }

        async fn changer_mot_de_passe_utilisateur(
            &self,
            nom: &str,
            mot_de_passe: &str,
        ) -> Result<(), ErreurNord> {
            self.avec_base(|b| b.changer_mot_de_passe(nom, mot_de_passe))
        }

        async fn ajouter_cle_utilisateur(
            &self,
            nom: &str,
            cle_openssh: &str,
        ) -> Result<(), ErreurNord> {
            self.avec_base(|b| b.ajouter_cle_publique(nom, cle_openssh))
        }

        async fn supprimer_cle_utilisateur(
            &self,
            nom: &str,
            empreinte: &str,
        ) -> Result<(), ErreurNord> {
            self.avec_base(|b| b.supprimer_cle_publique(nom, empreinte))
        }

        async fn lister_cles_utilisateur(&self, nom: &str) -> Result<Vec<String>, ErreurNord> {
            self.avec_base(|b| b.cles_publiques(nom))
        }
    }

    /// Lance une commande avec `entree` comme entrée standard ; rend (code, sortie, erreurs) en octets.
    async fn lancer_octets(
        args: &[&str],
        entree: &str,
        moteur: &MoteurTest,
    ) -> (CodeSortie, Vec<u8>, Vec<u8>) {
        let mut stdin = Cursor::new(entree.as_bytes().to_vec());
        let mut sortie: Vec<u8> = Vec::new();
        let mut erreurs: Vec<u8> = Vec::new();
        let code =
            executer_utilisateurs(&a(args), moteur, &mut stdin, &mut sortie, &mut erreurs).await;
        (code, sortie, erreurs)
    }

    /// Comme `lancer_octets`, en texte ; rend (code, sortie standard, sortie d'erreur).
    async fn lancer(
        args: &[&str],
        entree: &str,
        moteur: &MoteurTest,
    ) -> (CodeSortie, String, String) {
        let (code, sortie, erreurs) = lancer_octets(args, entree, moteur).await;
        (
            code,
            String::from_utf8_lossy(&sortie).into_owned(),
            String::from_utf8_lossy(&erreurs).into_owned(),
        )
    }

    fn message_usage(r: Result<CommandeUtilisateur, ErreurNord>) -> Option<String> {
        match r {
            Err(ErreurNord::Usage { message }) => Some(message),
            _ => None,
        }
    }

    // ------------------------------------------------------------------ analyse (fonction pure)

    #[test]
    fn analyse_commandes_utilisateur() {
        // exigence: NSO-OPS-AAA-02
        let ok = |l: &[&str]| analyser_arguments_utilisateurs(&a(l)).unwrap();
        assert_eq!(ok(&["utilisateur", "lister"]), CommandeUtilisateur::Lister);
        assert_eq!(
            ok(&["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"]),
            CommandeUtilisateur::Ajouter {
                nom: "alice".to_owned(),
                source: SourceMotDePasse::Stdin
            }
        );
        assert_eq!(
            ok(&[
                "utilisateur",
                "ajouter",
                "alice",
                "--mot-de-passe-fichier",
                "/tmp/m"
            ]),
            CommandeUtilisateur::Ajouter {
                nom: "alice".to_owned(),
                source: SourceMotDePasse::Fichier(PathBuf::from("/tmp/m"))
            }
        );
        assert_eq!(
            ok(&["utilisateur", "supprimer", "alice"]),
            CommandeUtilisateur::Supprimer {
                nom: "alice".to_owned()
            }
        );
        assert_eq!(
            ok(&["utilisateur", "mot-de-passe", "bob", "--mot-de-passe-stdin"]),
            CommandeUtilisateur::MotDePasse {
                nom: "bob".to_owned(),
                source: SourceMotDePasse::Stdin
            }
        );
        assert_eq!(
            ok(&["utilisateur", "ajouter-cle", "bob", "--fichier", "k.pub"]),
            CommandeUtilisateur::AjouterCle {
                nom: "bob".to_owned(),
                fichier: PathBuf::from("k.pub")
            }
        );
        assert_eq!(
            ok(&[
                "utilisateur",
                "supprimer-cle",
                "bob",
                "--empreinte",
                "SHA256:abc"
            ]),
            CommandeUtilisateur::SupprimerCle {
                nom: "bob".to_owned(),
                empreinte: "SHA256:abc".to_owned()
            }
        );
        assert_eq!(
            ok(&["utilisateur", "lister-cles", "bob"]),
            CommandeUtilisateur::ListerCles {
                nom: "bob".to_owned()
            }
        );
        // Erreurs d'usage : exactement une source, pas d'argument en trop, option inconnue nommée.
        let mauvais: Vec<Vec<&str>> = vec![
            vec!["utilisateur"],
            vec!["utilisateur", "bidule"],
            vec!["utilisateur", "ajouter", "alice"],
            vec!["utilisateur", "ajouter"],
            vec![
                "utilisateur",
                "ajouter",
                "alice",
                "--mot-de-passe-stdin",
                "--mot-de-passe-fichier",
                "f",
            ],
            vec!["utilisateur", "ajouter", "alice", "--mot-de-passe-fichier"],
            vec!["utilisateur", "mot-de-passe", "alice"],
            vec!["utilisateur", "lister", "en-trop"],
            vec!["utilisateur", "supprimer"],
            vec!["utilisateur", "supprimer", "a", "b"],
            vec!["utilisateur", "supprimer", "a", "--mot-de-passe-stdin"],
            vec!["utilisateur", "ajouter-cle", "alice"],
            vec!["utilisateur", "supprimer-cle", "alice"],
            vec!["utilisateur", "lister-cles"],
        ];
        for args in mauvais {
            let r = analyser_arguments_utilisateurs(&a(&args));
            assert!(message_usage(r).is_some(), "{args:?} doit donner Usage");
        }
        // Un mot de passe en argument : option inconnue, nommée, sans sa valeur.
        let valeur = format!("zq{}", alea_hex(10));
        let r = analyser_arguments_utilisateurs(&a(&[
            "utilisateur",
            "ajouter",
            "alice",
            "--mot-de-passe",
            &valeur,
        ]));
        let m = message_usage(r).unwrap_or_default();
        assert!(m.contains("--mot-de-passe"), "message : {m}");
        assert!(!m.contains(&valeur), "valeur recopiée : {m}");
    }

    // ------------------------------------------------------------------ K-01 à K-04

    #[tokio::test]
    async fn commande_utilisateur_ajouter() {
        // exigence: NSO-OPS-AAA-02
        let dossier = Dossier::nouveau();
        let moteur = MoteurTest::nouveau();
        // Par l'entrée standard : première ligne, sans la fin de ligne ; le reste est ignoré.
        let m1 = mdp("un");
        let (code, sortie, erreurs) = lancer(
            &["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            &format!("{m1}\nligne ignorée\n"),
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "erreurs : {erreurs}");
        assert_eq!(sortie, "alice : ajouté\n");
        assert_eq!(erreurs, "");
        assert_eq!(moteur.noms(), vec!["alice".to_owned()]);
        assert!(
            moteur.verifie("alice", &m1),
            "mot de passe reçu par le moteur"
        );
        assert!(!moteur.verifie("alice", &format!("{m1}\n")));
        // Sans fin de ligne finale : accepté de même ; options globales avant la commande.
        let m2 = mdp("deux");
        let (code, sortie, _) = lancer(
            &[
                "--donnees",
                "d",
                "utilisateur",
                "ajouter",
                "bob",
                "--mot-de-passe-stdin",
            ],
            &m2,
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "bob : ajouté\n");
        assert!(moteur.verifie("bob", &m2));
        // Par un fichier de droits 0600 : première ligne du fichier.
        let m3 = mdp("trois");
        let fichier = dossier.ecrire("mdp-carol", &format!("{m3}\n"), 0o600);
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "ajouter",
                "carol",
                "--mot-de-passe-fichier",
                &texte(&fichier),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "erreurs : {erreurs}");
        assert_eq!(sortie, "carol : ajouté\n");
        assert!(moteur.verifie("carol", &m3));
        assert_eq!(
            moteur.noms(),
            vec!["alice".to_owned(), "bob".to_owned(), "carol".to_owned()]
        );
        for secret in [&m1, &m2, &m3] {
            assert!(!sortie.contains(secret.as_str()));
        }
    }

    #[tokio::test]
    async fn commande_utilisateur_lister_trie_sans_empreinte() {
        // exigence: NSO-OPS-AAA-02
        let moteur = MoteurTest::nouveau();
        // Aucun utilisateur : sortie vide, code 0.
        let (code, sortie, erreurs) = lancer(&["utilisateur", "lister"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!((sortie.as_str(), erreurs.as_str()), ("", ""));
        let m = mdp("mdp");
        for nom in ["carol", "alice", "bob"] {
            moteur.creer(nom, &m);
        }
        moteur
            .avec_base(|b| b.ajouter_cle_publique("bob", &ligne_cle(POINT_A)))
            .unwrap();
        let (code, sortie, erreurs) = lancer(&["utilisateur", "lister"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "alice\nbob\ncarol\n", "un nom par ligne, trié");
        assert_eq!(erreurs, "");
        // Ni empreinte de mot de passe, ni clé, ni empreinte de clé.
        for interdit in ["$argon2", "SHA256:", "ssh-ed25519", m.as_str()] {
            assert!(!sortie.contains(interdit), "{interdit} dans la liste");
        }
        let (_, avec_globales, _) =
            lancer(&["--donnees", "d", "utilisateur", "lister"], "", &moteur).await;
        assert_eq!(avec_globales, sortie);
    }

    #[tokio::test]
    async fn commande_utilisateur_supprimer() {
        // exigence: NSO-OPS-AAA-02
        let moteur = MoteurTest::nouveau();
        moteur.creer("alice", &mdp("mdp"));
        moteur.creer("bob", &mdp("mdp"));
        let (code, sortie, erreurs) =
            lancer(&["utilisateur", "supprimer", "alice"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes, "erreurs : {erreurs}");
        assert_eq!(sortie, "alice : supprimé\n");
        assert_eq!(erreurs, "");
        assert_eq!(moteur.noms(), vec!["bob".to_owned()]);
        // Absent : code 9, rien sur la sortie standard, erreur nommant l'utilisateur.
        let (code, sortie, erreurs) =
            lancer(&["utilisateur", "supprimer", "alice"], "", &moteur).await;
        assert_eq!(code, CodeSortie::EquipementInconnu);
        assert_eq!(code.valeur(), 9);
        assert_eq!(sortie, "");
        assert!(
            erreurs.starts_with("erreur : ") && erreurs.contains("alice"),
            "erreurs : {erreurs}"
        );
        assert_eq!(moteur.noms(), vec!["bob".to_owned()]);
    }

    #[tokio::test]
    async fn commande_utilisateur_mot_de_passe() {
        // exigence: NSO-OPS-AAA-03
        let dossier = Dossier::nouveau();
        let moteur = MoteurTest::nouveau();
        let (ancien, nouveau, encore) = (mdp("ancien"), mdp("nouveau"), mdp("encore"));
        moteur.creer("alice", &ancien);
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "mot-de-passe",
                "alice",
                "--mot-de-passe-stdin",
            ],
            &format!("{nouveau}\n"),
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "erreurs : {erreurs}");
        assert_eq!(sortie, "alice : mot de passe changé\n");
        assert_eq!(erreurs, "");
        assert!(!moteur.verifie("alice", &ancien), "l'ancien marche encore");
        assert!(moteur.verifie("alice", &nouveau));
        // Par un fichier.
        let fichier = dossier.ecrire("nouveau", &format!("{encore}\n"), 0o600);
        let (code, sortie, _) = lancer(
            &[
                "utilisateur",
                "mot-de-passe",
                "alice",
                "--mot-de-passe-fichier",
                &texte(&fichier),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "alice : mot de passe changé\n");
        assert!(moteur.verifie("alice", &encore));
        assert!(!moteur.verifie("alice", &nouveau));
        // Utilisateur absent : code 9, aucun mot de passe dans les sorties.
        let (code, sortie, erreurs) = lancer(
            &["utilisateur", "mot-de-passe", "zoe", "--mot-de-passe-stdin"],
            &format!("{nouveau}\n"),
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::EquipementInconnu);
        assert_eq!(sortie, "");
        assert!(
            erreurs.contains("zoe") && !erreurs.contains(&nouveau),
            "{erreurs}"
        );
    }

    // ------------------------------------------------------------------ K-05, K-06

    #[tokio::test]
    async fn commande_aucun_mot_de_passe_en_argument() {
        // exigence: BRIEF-SEC-5
        let dossier = Dossier::nouveau();
        let moteur = MoteurTest::nouveau();
        let valeur = format!("zq{}", alea_hex(10));
        // `--mot-de-passe <valeur>` : option inconnue, nommée sans sa valeur, rien n'est créé.
        for args in [
            vec!["utilisateur", "ajouter", "alice", "--mot-de-passe", &valeur],
            vec![
                "utilisateur",
                "mot-de-passe",
                "alice",
                "--mot-de-passe",
                &valeur,
            ],
        ] {
            let (code, sortie, erreurs) = lancer(&args, "", &moteur).await;
            assert_eq!(code, CodeSortie::Usage, "{args:?}");
            assert_eq!(sortie, "");
            assert!(erreurs.starts_with("erreur : "), "{erreurs}");
            assert!(erreurs.contains("--mot-de-passe"), "{erreurs}");
            assert!(!erreurs.contains(&valeur), "valeur recopiée : {erreurs}");
        }
        assert!(moteur.noms().is_empty());
        // Aucune source de mot de passe, ou deux : Usage, rien n'est créé.
        let (code, _, erreurs) = lancer(&["utilisateur", "ajouter", "alice"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Usage, "{erreurs}");
        let fichier = dossier.ecrire("mdp", &format!("{valeur}\n"), 0o600);
        let (code, _, erreurs) = lancer(
            &[
                "utilisateur",
                "ajouter",
                "alice",
                "--mot-de-passe-stdin",
                "--mot-de-passe-fichier",
                &texte(&fichier),
            ],
            &format!("{valeur}\n"),
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage);
        assert!(!erreurs.contains(&valeur), "{erreurs}");
        assert!(moteur.noms().is_empty());
        // Entrée standard vide : mot de passe vide refusé (code 2), rien n'est créé.
        let (code, sortie, erreurs) = lancer(
            &["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage, "{erreurs}");
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "));
        assert!(moteur.noms().is_empty());
        // Fichier de mot de passe absent : `Io`, code 2, rien n'est créé.
        let absent = dossier.chemin.join("absent");
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "ajouter",
                "alice",
                "--mot-de-passe-fichier",
                &texte(&absent),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage, "{erreurs}");
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "), "{erreurs}");
        assert!(moteur.noms().is_empty());
        // Fichier de mot de passe lisible par d'autres (0644) : refusé, jamais lu ni affiché.
        #[cfg(unix)]
        {
            let ouvert = dossier.ecrire("ouvert", &format!("{valeur}\n"), 0o644);
            let (code, sortie, erreurs) = lancer(
                &[
                    "utilisateur",
                    "ajouter",
                    "alice",
                    "--mot-de-passe-fichier",
                    &texte(&ouvert),
                ],
                "",
                &moteur,
            )
            .await;
            assert_ne!(code, CodeSortie::Succes, "fichier 0644 accepté");
            assert_eq!(sortie, "");
            assert!(!erreurs.contains(&valeur), "{erreurs}");
            assert!(moteur.noms().is_empty(), "utilisateur créé malgré 0644");
        }
    }

    #[tokio::test]
    async fn commande_codes_de_sortie() {
        // exigence: NSO-OPS-AAA-02
        let dossier = Dossier::nouveau();
        let moteur = MoteurTest::nouveau();
        let m = mdp("mdp");
        let entree = format!("{m}\n");
        // Nom invalide : 2 (sans écho du mot de passe).
        for nom in ["-alice", "a b", "a/b"] {
            let (code, sortie, erreurs) = lancer(
                &["utilisateur", "ajouter", nom, "--mot-de-passe-stdin"],
                &entree,
                &moteur,
            )
            .await;
            assert_eq!(code, CodeSortie::Usage, "nom {nom:?} : {erreurs}");
            assert_eq!(code.valeur(), 2);
            assert_eq!(sortie, "");
            assert!(
                erreurs.starts_with("erreur : ") && !erreurs.contains(&m),
                "{erreurs}"
            );
        }
        assert!(moteur.noms().is_empty());
        // Mot de passe trop long : 2.
        let trop_long = format!("{}\n", "y".repeat(1_025));
        let (code, _, erreurs) = lancer(
            &["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            &trop_long,
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage);
        assert!(!erreurs.contains(&"y".repeat(50)), "mot de passe recopié");
        // Doublon : 9.
        let (code, _, _) = lancer(
            &["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            &entree,
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        let (code, sortie, erreurs) = lancer(
            &["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            &entree,
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::EquipementInconnu, "doublon : {erreurs}");
        assert_eq!(code.valeur(), 9);
        assert_eq!(sortie, "");
        assert!(!erreurs.contains(&m), "{erreurs}");
        // Inconnu : 9, pour chaque commande qui vise un nom.
        let cle = dossier.ecrire("cle.pub", &format!("{}\n", ligne_cle(POINT_A)), 0o644);
        let inconnues: Vec<Vec<String>> = vec![
            a(&["utilisateur", "supprimer", "zoe"]),
            a(&["utilisateur", "mot-de-passe", "zoe", "--mot-de-passe-stdin"]),
            a(&[
                "utilisateur",
                "ajouter-cle",
                "zoe",
                "--fichier",
                &texte(&cle),
            ]),
            a(&[
                "utilisateur",
                "supprimer-cle",
                "zoe",
                "--empreinte",
                "SHA256:abc",
            ]),
            a(&["utilisateur", "lister-cles", "zoe"]),
        ];
        for args in &inconnues {
            let refs: Vec<&str> = args.iter().map(String::as_str).collect();
            let (code, sortie, erreurs) = lancer(&refs, &entree, &moteur).await;
            assert_eq!(code, CodeSortie::EquipementInconnu, "{args:?} : {erreurs}");
            assert_eq!(sortie, "");
            assert!(erreurs.contains("zoe"), "{erreurs}");
        }
        // Erreur du stockage : 6.
        let panne = MoteurTest::en_panne();
        for args in [
            vec!["utilisateur", "lister"],
            vec!["utilisateur", "supprimer", "alice"],
            vec!["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
        ] {
            let (code, sortie, erreurs) = lancer(&args, &entree, &panne).await;
            assert_eq!(code, CodeSortie::Stockage, "{args:?} : {erreurs}");
            assert_eq!(code.valeur(), 6);
            assert_eq!(sortie, "");
            assert!(
                erreurs.starts_with("erreur : ") && !erreurs.contains(&m),
                "{erreurs}"
            );
        }
    }

    // ------------------------------------------------------------------ K-07, K-08

    #[tokio::test]
    async fn commande_aide_liste_les_commandes_utilisateur() {
        // exigence: NSO-OPS-AAA-01
        // Le branchement de `nos-server` : `utilisateur` et l'aide vont à `executer_utilisateurs`.
        for args in [
            vec!["utilisateur", "lister"],
            vec!["aide"],
            vec!["--help"],
            vec!["-h"],
            vec!["--donnees", "d", "aide"],
        ] {
            assert!(est_commande_utilisateur(&a(&args)), "{args:?}");
        }
        for args in [
            vec!["equipements"],
            vec!["transaction", "appliquer"],
            vec!["retour"],
        ] {
            assert!(!est_commande_utilisateur(&a(&args)), "{args:?}");
        }
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) = lancer(&["aide"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        // L'aide de J4 est celle de J3 (donc de J2 et J1), suivie de `Commandes J4 :` et des 7 lignes.
        assert_eq!(sortie, aide_utilisateurs());
        assert!(sortie.starts_with(&aide_services()), "l'aide de J3 d'abord");
        assert!(sortie.starts_with(&aide_j2()));
        let apres = sortie.strip_prefix(&aide_services()).unwrap_or("");
        assert!(apres.contains("Commandes J4 :"), "reste : {apres}");
        let sept = [
            "nos-server [globales] utilisateur lister",
            "nos-server [globales] utilisateur ajouter <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <fichier>)",
            "nos-server [globales] utilisateur supprimer <nom>",
            "nos-server [globales] utilisateur mot-de-passe <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <fichier>)",
            "nos-server [globales] utilisateur ajouter-cle <nom> --fichier <cle-publique>",
            "nos-server [globales] utilisateur supprimer-cle <nom> --empreinte <SHA256:...>",
            "nos-server [globales] utilisateur lister-cles <nom>",
        ];
        let apres_titre = apres.split("Commandes J4 :").nth(1).unwrap_or("");
        for ligne in sept {
            assert!(
                apres_titre.lines().any(|l| l.trim() == ligne),
                "ligne manquante : {ligne}"
            );
        }
        // `--help` et `-h` rendent la même aide ; les commandes de J1 y restent.
        for option in ["--help", "-h"] {
            let (code, autre, _) = lancer(&[option], "", &moteur).await;
            assert_eq!(code, CodeSortie::Succes, "{option}");
            assert_eq!(autre, sortie, "{option}");
        }
        assert!(sortie.contains(aide().lines().next().unwrap_or("")));
        assert!(moteur.noms().is_empty());
    }

    #[tokio::test]
    async fn commande_sortie_stable() {
        // exigence: BRIEF-SEC-5
        let moteur = MoteurTest::nouveau();
        let m = mdp("mdp");
        let entree = format!("{m}\n");
        let cas: Vec<Vec<&str>> = vec![
            vec!["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            vec!["utilisateur", "lister"],
            vec![
                "utilisateur",
                "mot-de-passe",
                "alice",
                "--mot-de-passe-stdin",
            ],
            vec!["utilisateur", "ajouter", "alice", "--mot-de-passe-stdin"],
            vec!["utilisateur", "supprimer", "zoe"],
            vec!["utilisateur", "bidule"],
            vec!["utilisateur", "supprimer", "alice"],
        ];
        for args in cas {
            let (code, sortie, erreurs) = lancer_octets(&args, &entree, &moteur).await;
            let (sortie, erreurs) = (
                String::from_utf8(sortie).expect("sortie UTF-8"),
                String::from_utf8(erreurs).expect("erreurs UTF-8"),
            );
            // Sans couleur ni séquence d'échappement ; jamais le mot de passe ni une empreinte.
            for texte in [&sortie, &erreurs] {
                assert!(
                    !texte.contains('\u{1b}'),
                    "{args:?} : séquence d'échappement"
                );
                assert!(!texte.contains(&m), "{args:?} : mot de passe affiché");
                assert!(!texte.contains("$argon2"), "{args:?} : empreinte affichée");
            }
            if code == CodeSortie::Succes {
                assert_eq!(erreurs, "", "{args:?} : succès avec une erreur");
                assert!(sortie.ends_with('\n') || sortie.is_empty(), "{args:?}");
            } else {
                assert_eq!(sortie, "", "{args:?} : erreur avec un résultat");
                assert!(erreurs.starts_with("erreur : "), "{args:?} : {erreurs}");
                assert!(erreurs.ends_with('\n'), "{args:?} : {erreurs}");
            }
        }
        // Déterminisme : deux fois la même liste, mêmes octets.
        moteur.creer("bob", &mdp("mdp"));
        moteur.creer("carol", &mdp("mdp"));
        let un = lancer_octets(&["utilisateur", "lister"], "", &moteur).await;
        let deux = lancer_octets(&["utilisateur", "lister"], "", &moteur).await;
        assert_eq!(un, deux);
        assert_eq!(un.1, b"bob\ncarol\n".to_vec());
    }

    // ------------------------------------------------------------------ K-09

    #[tokio::test]
    async fn commande_cle_publique_depuis_un_fichier() {
        // exigence: NSO-OPS-AAA-14
        let dossier = Dossier::nouveau();
        let moteur = MoteurTest::nouveau();
        moteur.creer("alice", &mdp("mdp"));
        let (cle_a, cle_b) = (ligne_cle(POINT_A), ligne_cle(POINT_B));
        // Le fichier contient une ligne `authorized_keys` terminée par une fin de ligne.
        let fichier_a = dossier.ecrire("a.pub", &format!("{cle_a}\n"), 0o644);
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "ajouter-cle",
                "alice",
                "--fichier",
                &texte(&fichier_a),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "erreurs : {erreurs}");
        assert_eq!(erreurs, "");
        assert!(!sortie.contains(&cle_a), "la clé est affichée en entier");
        assert_eq!(moteur.cles("alice"), vec![empreinte_cle(POINT_A)]);
        let fichier_b = dossier.ecrire("b.pub", &format!("{cle_b}\n"), 0o644);
        let (code, _, _) = lancer(
            &[
                "utilisateur",
                "ajouter-cle",
                "alice",
                "--fichier",
                &texte(&fichier_b),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        // `lister-cles` : une empreinte par ligne, triées.
        let mut attendu = [empreinte_cle(POINT_A), empreinte_cle(POINT_B)];
        attendu.sort();
        let (code, sortie, erreurs) =
            lancer(&["utilisateur", "lister-cles", "alice"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        assert_eq!(sortie, format!("{}\n", attendu.join("\n")));
        // `supprimer-cle` par empreinte : seule cette clé disparaît ; une empreinte inconnue : Usage.
        let (code, _, erreurs) = lancer(
            &[
                "utilisateur",
                "supprimer-cle",
                "alice",
                "--empreinte",
                &empreinte_cle(POINT_A),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes, "{erreurs}");
        assert_eq!(moteur.cles("alice"), vec![empreinte_cle(POINT_B)]);
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "supprimer-cle",
                "alice",
                "--empreinte",
                &empreinte_cle(POINT_A),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage, "{erreurs}");
        assert_eq!(sortie, "");
        // Fichier illisible : `Io`, code 2, aucun contenu.
        let absent = dossier.chemin.join("absent.pub");
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "ajouter-cle",
                "alice",
                "--fichier",
                &texte(&absent),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage, "{erreurs}");
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "), "{erreurs}");
        // Clé mal formée : Usage (code 2), le contenu du fichier n'est jamais affiché.
        let marqueur = format!("MARQUEUR-{}", alea_hex(10));
        let mauvais = dossier.ecrire("mauvais.pub", &format!("{marqueur} pas une clé\n"), 0o644);
        let (code, sortie, erreurs) = lancer(
            &[
                "utilisateur",
                "ajouter-cle",
                "alice",
                "--fichier",
                &texte(&mauvais),
            ],
            "",
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage, "{erreurs}");
        assert_eq!(sortie, "");
        assert!(!erreurs.contains(&marqueur), "contenu affiché : {erreurs}");
        assert_eq!(moteur.cles("alice"), vec![empreinte_cle(POINT_B)]);
    }

    // ------------------------------------------------------------------ K-10

    #[tokio::test]
    async fn commandes_j1_a_j3_inchangees() {
        // exigence: BRIEF-TEST-1
        let id = |n: &str| IdEquipement::nouveau(n).unwrap();
        let eq = |nom: &str, hote: &str, port: u16, profil: &str| Equipement {
            id: id(nom),
            hote: hote.to_owned(),
            port,
            profil: profil.to_owned(),
            identifiants: SourceIdentifiants::Environnement {
                utilisateur: "NOS_TEST_U".to_owned(),
                mot_de_passe: "NOS_TEST_P".to_owned(),
            },
            empreinte_hote: "SHA256:test".to_owned(),
            capacites: Vec::new(),
        };
        let mut moteur = MoteurTest::nouveau();
        moteur.equipements = vec![
            eq("r1", "192.0.2.10", 830, "nokia-sros"),
            eq("r2", "2001:db8::2", 2022, "netopeer2"),
        ];
        moteur.commits = vec![
            ResumeCommit {
                numero: NumeroCommit(1),
                auteur: "alice".to_owned(),
                horodatage: Horodatage(1_700_000_000_000),
                message: "ajout r1".to_owned(),
                equipements: vec![id("r1")],
            },
            ResumeCommit {
                numero: NumeroCommit(2),
                auteur: "bob".to_owned(),
                horodatage: Horodatage(1_700_000_000_000),
                message: "ajout r2".to_owned(),
                equipements: vec![id("r2")],
            },
        ];
        // J1 : les commandes passent par `executer_utilisateurs`, qui les délègue sans les changer.
        let attendu = "r1  192.0.2.10:830  nokia-sros\nr2  [2001:db8::2]:2022  netopeer2\n";
        let (code, sortie, erreurs) = lancer(&["equipements"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, attendu);
        assert_eq!(erreurs, "");
        let (_, synonyme, _) = lancer(&["equipement", "lister"], "", &moteur).await;
        assert_eq!(synonyme, attendu);
        let (_, avec_globales, _) = lancer(&["--donnees", "d", "equipements"], "", &moteur).await;
        assert_eq!(avec_globales, attendu);
        let (code, sortie, _) = lancer(&["equipement", "r1", "retirer"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "r1 : retiré (commit 7)\n");
        let (code, sortie, _) = lancer(&["historique", "--equipement", "r1"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "1  2023-11-14T22:13:20Z  alice  r1  ajout r1\n");
        // J3 : `service lister` sans service ni paquet : sortie vide, code 0.
        let (code, sortie, erreurs) = lancer(&["service", "lister"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!((sortie.as_str(), erreurs.as_str()), ("", ""));
        // Erreurs d'usage de J1 : code 2, sur la sortie d'erreur.
        let (code, sortie, erreurs) = lancer(&["equipement"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Usage);
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
        let (code, _, erreurs) = lancer(&["commande-qui-n-existe-pas"], "", &moteur).await;
        assert_eq!(code, CodeSortie::Usage);
        assert!(erreurs.contains("commande-qui-n-existe-pas"), "{erreurs}");
        // Aucune de ces commandes ne touche la base d'utilisateurs.
        assert!(moteur.noms().is_empty());
    }
}
