//! Tests d'acceptation verrouillés (WP322T) : commandes de services de J3 de `nos-north`
//! (`service lister|creer|modifier|supprimer|re-deploy|check-sync|get-modifications`).
//!
//! Écrits contre le CONTRAT FINAL WP302 (§9 : grammaire, règles d'analyse, sorties, table des codes)
//! et son rapport. Les commandes passent par `executer_services` (arguments, sortie standard et
//! sortie d'erreur en paramètres), sans processus. Le moteur des tests (`MoteurTest`) implémente
//! `MoteurServices` (donc `Moteur` de J1) : il **note chaque appel** (type et arguments) et rend des
//! résultats préparés, ce qui permet de vérifier **quels** appels sont faits (`--plan` : aucun appel
//! d'application), avec **quels** arguments, et ce qui est écrit. Aucun réseau, aucun simulateur.
//!
//! Fichiers d'instance : écrits par la std dans un dossier temporaire unique, supprimé par une garde
//! `Drop`. Aucun secret n'est écrit dans ce fichier ni dans une sortie attendue.
//!
//! Écarts avec la spec WP322T (le contrat WP302 final fait foi) :
//! - `codes_de_sortie_des_erreurs_de_service` passe **par `executer_services`** (le moteur de test
//!   rend l'erreur, la commande la range sur la sortie d'erreur avec son code) : la table
//!   `ErreurService` -> code est déjà écrite dans `erreurs.rs` et serait verte seule. La variante
//!   `ConflitService` (ajoutée par la relecture) a le code 5 (`PlanPerime`) ;
//! - `est_commande_service` est vrai aussi pour `aide`, `--help`, `-h` (testé dans
//!   `aide_liste_les_commandes_de_service`, en plus de l'aide elle-même) ;
//! - les erreurs de fichier (illisible : `Io`, code 2, sans le contenu), de clé et de liste à
//!   plusieurs clés sont **rendues par le moteur** (contrat §9.2) : la commande doit les ranger sur la
//!   sortie d'erreur avec leur code (testées avec un moteur qui les rend) ;
//! - la clé affichée par `appliqué : service <point> <cle>` n'est connue de la commande que pour
//!   `modifier`, `supprimer` et `re-deploy` : pour `creer`, seul le préfixe `appliqué : service <point>`
//!   et la parenthèse `(version … ; … équipement(s))` sont figés par les tests (point ouvert).

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::erreurs::ErreurDonnees;
    use nos_devices::ecarts::RapportEcarts;
    use nos_devices::inventaire::{Equipement, SourceIdentifiants};
    use nos_devices::synchro::RapportSynchro;
    use nos_north::commandes::{
        CodeSortie, CommandeService, DemandeService, EtatPaquet, ListeServices, Moteur,
        MoteurServices, PointServiceListe, ProjetService, RapportService, aide, aide_j2,
        aide_services, analyser_arguments_services, est_commande_service, executer_services,
    };
    use nos_north::erreurs::{ErreurNord, code_sortie_transaction};
    use nos_services::erreurs::{ErreurService, ErreurTemplate, LimiteTemplate, PositionTemplate};
    use nos_services::memoire::IdInstance;
    use nos_services::previsualisation::{FormatModifications, FormatPrevisualisation};
    use nos_services::redeploiement::{EcartService, EtatSynchroService};
    use nos_store::historique::{DetailCommit, ResumeCommit};
    use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
    use nos_txn::application::RapportApplication;
    use nos_txn::erreurs::ErreurTxn;
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
    use nos_txn::suivi::TransactionInachevee;
    use nos_yang::contexte::ContexteYang;
    use proptest::prelude::{ProptestConfig, prop_assert, proptest};

    /// Contenu de test du fichier d'instance (sans secret).
    const DONNEES_V1: &str =
        "<vpn xmlns=\"urn:ex-svc\"><name>v1</name><endpoint>r1</endpoint><mtu>9000</mtu></vpn>";
    /// Plan « natif » rendu par le moteur de test.
    const TEXTE_NATIF: &str = "équipement : r1\n<conf xmlns=\"urn:ex\"><interface><nom>eth0</nom><mtu>9000</mtu></interface></conf>\néquipement : r2\n<conf xmlns=\"urn:ex\"/>\n";
    const MTU_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/mtu";
    const DESC_RACINE: &str = "/ex-conf:conf/description";

    // ------------------------------------------------------------------ aides : données

    fn a(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

    fn empreinte_de_test() -> EmpreintePlan {
        EmpreintePlan::depuis_octets([7; 32])
    }

    fn empreinte_donnee() -> EmpreintePlan {
        EmpreintePlan::depuis_octets([0xab; 32])
    }

    fn hex_donne() -> String {
        "ab".repeat(32)
    }

    fn projet(texte: &str) -> ProjetService {
        ProjetService {
            texte: texte.to_owned(),
            empreinte: Some(empreinte_de_test()),
            vide: false,
            memoire_modifiee: true,
        }
    }

    fn instance() -> IdInstance {
        let chemin = CheminDonnees::analyser("/vpn:vpn[name='v1']")
            .unwrap_or_else(|_| CheminDonnees::racine());
        IdInstance::depuis_chemin(&chemin)
    }

    fn chemin_ou_racine(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).unwrap_or_else(|_| CheminDonnees::racine())
    }

    fn position() -> PositionTemplate {
        PositionTemplate::nouvelle("t.xml", 12, 7)
    }

    fn usage(message: &str) -> ErreurNord {
        ErreurNord::Usage {
            message: message.to_owned(),
        }
    }

    fn non_prevu() -> ErreurNord {
        usage("appel non prévu par ces tests")
    }

    /// Texte rendu par `get-modifications` selon les options (préparé, distinct pour chaque cas).
    fn texte_modifs(inverse: bool, format: FormatModifications) -> String {
        match (inverse, format) {
            (false, FormatModifications::Cli) => "devices {\n    device r1 {\n        config {\n            ex:conf {\n                interface eth0 {\n                    mtu 9000;\n                }\n            }\n        }\n    }\n}\n".to_owned(),
            (true, FormatModifications::Cli) => "devices {\n    device r1 {\n        config {\n            ex:conf {\n                interface eth0 {\n                    - mtu 9000;\n                }\n            }\n        }\n    }\n}\n".to_owned(),
            (false, FormatModifications::Xml) => "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\"><interface><nom>eth0</nom><mtu operation=\"merge\">9000</mtu></interface></conf></config></edit-config>\n".to_owned(),
            (true, FormatModifications::Xml) => "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\"><interface><nom>eth0</nom><mtu operation=\"delete\"/></interface></conf></config></edit-config>\n".to_owned(),
        }
    }

    // ------------------------------------------------------------------ aides : fichiers

    /// Dossier temporaire unique, supprimé à la sortie.
    struct Dossier {
        chemin: PathBuf,
    }

    impl Dossier {
        fn nouveau() -> std::io::Result<Dossier> {
            static COMPTEUR: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let chemin = std::env::temp_dir().join(format!(
                "nos-wp322t-{}-{nanos}-{}",
                std::process::id(),
                COMPTEUR.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&chemin)?;
            Ok(Dossier { chemin })
        }

        fn ecrire(&self, nom: &str, contenu: &str) -> std::io::Result<PathBuf> {
            let f = self.chemin.join(nom);
            std::fs::write(&f, contenu)?;
            Ok(f)
        }
    }

    impl Drop for Dossier {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.chemin);
        }
    }

    fn texte_chemin(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    // ------------------------------------------------------------------ le moteur de test

    /// Un appel noté par le moteur de test.
    #[derive(Debug, Clone, PartialEq)]
    enum Appel {
        Lister,
        Calculer {
            demande: DemandeService,
            format: FormatPrevisualisation,
            meta: bool,
        },
        Appliquer {
            demande: DemandeService,
            empreinte: Option<EmpreintePlan>,
            message: String,
            auteur: String,
        },
        Synchro {
            point: String,
            cle: String,
        },
        Modifs {
            point: String,
            cle: String,
            inverse: bool,
            format: FormatModifications,
        },
    }

    type Fabrique = Box<dyn Fn() -> ErreurNord + Send + Sync>;
    type CasErreur = (&'static str, fn() -> ErreurNord, u8, &'static str);

    struct MoteurTest {
        appels: Mutex<Vec<Appel>>,
        liste: ListeServices,
        projet: ProjetService,
        rapport: RapportService,
        synchro: EtatSynchroService,
        /// Erreur rendue par `lister`, `calculer`, `verifier_synchro`, `modifications`.
        erreur: Option<Fabrique>,
        /// Erreur rendue par `appliquer`.
        erreur_application: Option<Fabrique>,
        equipements: Vec<Equipement>,
        commits: Vec<ResumeCommit>,
    }

    impl MoteurTest {
        fn nouveau() -> MoteurTest {
            MoteurTest {
                appels: Mutex::new(Vec::new()),
                liste: ListeServices::default(),
                projet: projet(TEXTE_NATIF),
                rapport: RapportService {
                    version: Some(NumeroCommit(14)),
                    equipements: Vec::new(),
                },
                synchro: EtatSynchroService::Synchronise,
                erreur: None,
                erreur_application: None,
                equipements: Vec::new(),
                commits: Vec::new(),
            }
        }

        fn avec_equipements_appliques(mut self, noms: &[&str]) -> MoteurTest {
            self.rapport.equipements = noms
                .iter()
                .filter_map(|n| IdEquipement::nouveau(n).ok())
                .collect();
            self
        }

        fn avec_erreur(mut self, f: impl Fn() -> ErreurNord + Send + Sync + 'static) -> MoteurTest {
            self.erreur = Some(Box::new(f));
            self
        }

        fn avec_erreur_application(
            mut self,
            f: impl Fn() -> ErreurNord + Send + Sync + 'static,
        ) -> MoteurTest {
            self.erreur_application = Some(Box::new(f));
            self
        }

        fn noter(&self, appel: Appel) {
            if let Ok(mut g) = self.appels.lock() {
                g.push(appel);
            }
        }

        fn appels(&self) -> Vec<Appel> {
            self.appels.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn nb_applications(&self) -> usize {
            self.appels()
                .iter()
                .filter(|x| matches!(x, Appel::Appliquer { .. }))
                .count()
        }

        fn nb_calculs(&self) -> usize {
            self.appels()
                .iter()
                .filter(|x| matches!(x, Appel::Calculer { .. }))
                .count()
        }

        fn echec(&self) -> Option<ErreurNord> {
            self.erreur.as_ref().map(|f| f())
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
            self.noter(Appel::Lister);
            if let Some(e) = self.echec() {
                return Err(e);
            }
            Ok(self.liste.clone())
        }

        async fn calculer_service(
            &self,
            demande: &DemandeService,
            format: FormatPrevisualisation,
            meta_donnees: bool,
        ) -> Result<ProjetService, ErreurNord> {
            self.noter(Appel::Calculer {
                demande: demande.clone(),
                format,
                meta: meta_donnees,
            });
            if let Some(e) = self.echec() {
                return Err(e);
            }
            Ok(self.projet.clone())
        }

        async fn appliquer_service(
            &self,
            demande: &DemandeService,
            empreinte: Option<EmpreintePlan>,
            message: &str,
            auteur: &str,
        ) -> Result<RapportService, ErreurNord> {
            self.noter(Appel::Appliquer {
                demande: demande.clone(),
                empreinte,
                message: message.to_owned(),
                auteur: auteur.to_owned(),
            });
            if let Some(f) = &self.erreur_application {
                return Err(f());
            }
            Ok(self.rapport.clone())
        }

        async fn verifier_synchro_service(
            &self,
            point: &str,
            cle: &str,
        ) -> Result<EtatSynchroService, ErreurNord> {
            self.noter(Appel::Synchro {
                point: point.to_owned(),
                cle: cle.to_owned(),
            });
            if let Some(e) = self.echec() {
                return Err(e);
            }
            Ok(self.synchro.clone())
        }

        async fn modifications_service(
            &self,
            point: &str,
            cle: &str,
            inverse: bool,
            format: FormatModifications,
        ) -> Result<String, ErreurNord> {
            self.noter(Appel::Modifs {
                point: point.to_owned(),
                cle: cle.to_owned(),
                inverse,
                format,
            });
            if let Some(e) = self.echec() {
                return Err(e);
            }
            Ok(texte_modifs(inverse, format))
        }
    }

    /// Lance une commande ; rend (code, sortie standard, sortie d'erreur).
    async fn lancer(args: &[&str], moteur: &MoteurTest) -> (CodeSortie, String, String) {
        let (code, sortie, erreurs) = lancer_octets(&a(args), moteur).await;
        (
            code,
            String::from_utf8_lossy(&sortie).into_owned(),
            String::from_utf8_lossy(&erreurs).into_owned(),
        )
    }

    async fn lancer_octets(args: &[String], moteur: &MoteurTest) -> (CodeSortie, Vec<u8>, Vec<u8>) {
        let mut sortie: Vec<u8> = Vec::new();
        let mut erreurs: Vec<u8> = Vec::new();
        let code = executer_services(args, moteur, &mut sortie, &mut erreurs).await;
        (code, sortie, erreurs)
    }

    fn message_usage(r: Result<CommandeService, ErreurNord>) -> Option<String> {
        match r {
            Err(ErreurNord::Usage { message }) => Some(message),
            _ => None,
        }
    }

    fn analyser(args: &[&str]) -> Result<CommandeService, ErreurNord> {
        analyser_arguments_services(&a(args))
    }

    fn deux_services() -> ListeServices {
        ListeServices {
            points: vec![
                PointServiceListe {
                    point: "vpn-p1".to_owned(),
                    instances: vec!["v2".to_owned(), "v1".to_owned()],
                },
                PointServiceListe {
                    point: "acl-p2".to_owned(),
                    instances: vec!["a1".to_owned()],
                },
            ],
            paquets: vec![
                EtatPaquet {
                    nom: "l3vpn".to_owned(),
                    erreur: None,
                },
                EtatPaquet {
                    nom: "casse".to_owned(),
                    erreur: Some("descripteur illisible".to_owned()),
                },
            ],
        }
    }

    // ------------------------------------------------------------------ analyse (fonction pure)

    #[test]
    fn analyse_service_lister() {
        // exigence: NSO-SERVICE-ACTION-01
        let r = analyser(&["service", "lister"]);
        assert!(matches!(r, Ok(CommandeService::Lister)));
        let avec_argument = analyser(&["service", "lister", "en-trop"]);
        assert!(matches!(avec_argument, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn analyse_creer_avec_fichier_et_options() {
        // exigence: NSO-CLI-COMMANDE-10
        let hex = hex_donne();
        let r = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--message",
            "m",
            "--auteur",
            "a",
            "--empreinte",
            &hex,
        ]);
        assert_eq!(
            r.ok(),
            Some(CommandeService::Creer {
                point: "p1".to_owned(),
                fichier: PathBuf::from("f.xml"),
                plan: false,
                format: FormatPrevisualisation::Natif,
                meta_donnees: false,
                empreinte: Some(empreinte_donnee()),
                message: Some("m".to_owned()),
                auteur: Some("a".to_owned()),
            })
        );
        // `--meta-donnees` est accepté avec ou sans `--plan`.
        let sans_plan = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--meta-donnees",
        ]);
        let avec_plan = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--plan",
            "--meta-donnees",
        ]);
        assert!(matches!(
            sans_plan,
            Ok(CommandeService::Creer {
                meta_donnees: true,
                plan: false,
                ..
            })
        ));
        assert!(matches!(
            avec_plan,
            Ok(CommandeService::Creer {
                meta_donnees: true,
                plan: true,
                ..
            })
        ));
        // Une empreinte mal formée : erreur de transaction (code 2, comme J1).
        let mauvaise = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--empreinte",
            "pas-hexadecimal",
        ]);
        assert!(matches!(
            mauvaise,
            Err(ErreurNord::Transaction(e)) if matches!(*e, ErreurTxn::EmpreinteInvalide { .. })
        ));
    }

    #[test]
    fn analyse_creer_plan_et_format() {
        // exigence: NSO-CLI-CONFIG-03, NSO-TXN-DRYRUN-02
        let defaut = analyser(&["service", "creer", "p1", "--fichier", "f.xml", "--plan"]);
        assert!(matches!(
            defaut,
            Ok(CommandeService::Creer {
                plan: true,
                format: FormatPrevisualisation::Natif,
                ..
            })
        ));
        let diff = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--plan",
            "--format",
            "diff",
        ]);
        assert!(matches!(
            diff,
            Ok(CommandeService::Creer {
                plan: true,
                format: FormatPrevisualisation::Diff,
                ..
            })
        ));
        let xml = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--plan",
            "--format",
            "xml",
        ]);
        assert!(matches!(
            xml,
            Ok(CommandeService::Creer {
                format: FormatPrevisualisation::Xml,
                ..
            })
        ));
        // Sans `--plan`, le format est `Natif` et vaut « pas de plan ».
        let sans = analyser(&["service", "creer", "p1", "--fichier", "f.xml"]);
        assert!(matches!(
            sans,
            Ok(CommandeService::Creer {
                plan: false,
                format: FormatPrevisualisation::Natif,
                ..
            })
        ));
        // `--format` sans `--plan` : usage « --format demande --plan ».
        let sans_plan = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--format",
            "xml",
        ]);
        let m = message_usage(sans_plan).unwrap_or_default();
        assert!(
            m.contains("--format") && m.contains("--plan"),
            "message : {m}"
        );
        // Format inconnu : usage qui cite les choix permis, jamais la valeur donnée.
        let inconnu = analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--plan",
            "--format",
            "zzz-inconnu",
        ]);
        let m = message_usage(inconnu).unwrap_or_default();
        assert!(
            m.contains("natif") && m.contains("xml") && m.contains("diff"),
            "message : {m}"
        );
        assert!(!m.contains("zzz-inconnu"), "valeur recopiée : {m}");
        // Les mêmes règles pour `modifier`, `supprimer` et `re-deploy`.
        for args in [
            vec![
                "service",
                "modifier",
                "p1",
                "c1",
                "--fichier",
                "f.xml",
                "--format",
                "diff",
            ],
            vec!["service", "supprimer", "p1", "c1", "--format", "diff"],
            vec!["service", "re-deploy", "p1", "c1", "--format", "diff"],
        ] {
            let m = message_usage(analyser(&args)).unwrap_or_default();
            assert!(m.contains("--plan"), "{args:?} : {m}");
        }
    }

    #[test]
    fn analyse_modifier() {
        // exigence: NSO-CLI-COMMANDE-10
        let r = analyser(&["service", "modifier", "p1", "c1", "--fichier", "f.xml"]);
        assert_eq!(
            r.ok(),
            Some(CommandeService::Modifier {
                point: "p1".to_owned(),
                cle: "c1".to_owned(),
                fichier: PathBuf::from("f.xml"),
                plan: false,
                format: FormatPrevisualisation::Natif,
                meta_donnees: false,
                empreinte: None,
                message: None,
                auteur: None,
            })
        );
        let sans_fichier = analyser(&["service", "modifier", "p1", "c1"]);
        let m = message_usage(sans_fichier).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        let sans_cle = analyser(&["service", "modifier", "p1", "--fichier", "f.xml"]);
        assert!(matches!(sans_cle, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn analyse_supprimer() {
        // exigence: NSO-CLI-COMMANDE-10
        let r = analyser(&["service", "supprimer", "p1", "c1"]);
        assert_eq!(
            r.ok(),
            Some(CommandeService::Supprimer {
                point: "p1".to_owned(),
                cle: "c1".to_owned(),
                plan: false,
                format: FormatPrevisualisation::Natif,
                meta_donnees: false,
                empreinte: None,
                message: None,
                auteur: None,
            })
        );
        // `--fichier` n'existe pas pour `supprimer`.
        let avec_fichier = analyser(&["service", "supprimer", "p1", "c1", "--fichier", "f.xml"]);
        let m = message_usage(avec_fichier).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        assert!(!m.contains("f.xml"), "valeur recopiée : {m}");
        let sans_cle = analyser(&["service", "supprimer", "p1"]);
        assert!(matches!(sans_cle, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn analyse_redeploy() {
        // exigence: NSO-SERVICE-REDEPLOY-04, NSO-SERVICE-REDEPLOY-06
        let r = analyser(&[
            "service",
            "re-deploy",
            "p1",
            "c1",
            "--plan",
            "--format",
            "xml",
            "--message",
            "m",
        ]);
        assert_eq!(
            r.ok(),
            Some(CommandeService::Redeployer {
                point: "p1".to_owned(),
                cle: "c1".to_owned(),
                plan: true,
                format: FormatPrevisualisation::Xml,
                meta_donnees: false,
                message: Some("m".to_owned()),
                auteur: None,
            })
        );
        let simple = analyser(&["service", "re-deploy", "p1", "c1"]);
        assert!(matches!(
            simple,
            Ok(CommandeService::Redeployer {
                plan: false,
                format: FormatPrevisualisation::Natif,
                ..
            })
        ));
        // Pas d'`--empreinte` ni de `--fichier` pour `re-deploy`.
        let hex = hex_donne();
        let empreinte = analyser(&["service", "re-deploy", "p1", "c1", "--empreinte", &hex]);
        let m = message_usage(empreinte).unwrap_or_default();
        assert!(m.contains("--empreinte"), "message : {m}");
        assert!(!m.contains(&hex), "valeur recopiée : {m}");
        let fichier = analyser(&["service", "re-deploy", "p1", "c1", "--fichier", "f.xml"]);
        assert!(matches!(fichier, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn analyse_check_sync() {
        // exigence: NSO-SERVICE-CHECKSYNC-02
        let r = analyser(&["service", "check-sync", "p1", "c1"]);
        assert_eq!(
            r.ok(),
            Some(CommandeService::VerifierSynchro {
                point: "p1".to_owned(),
                cle: "c1".to_owned(),
            })
        );
        let avec_plan = analyser(&["service", "check-sync", "p1", "c1", "--plan"]);
        assert!(matches!(avec_plan, Err(ErreurNord::Usage { .. })));
        let sans_cle = analyser(&["service", "check-sync", "p1"]);
        assert!(matches!(sans_cle, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn analyse_get_modifications_options() {
        // exigence: NSO-SERVICE-GETMODS-01, NSO-SERVICE-GETMODS-04
        let simple = analyser(&["service", "get-modifications", "p1", "c1"]);
        assert_eq!(
            simple.ok(),
            Some(CommandeService::Modifications {
                point: "p1".to_owned(),
                cle: "c1".to_owned(),
                inverse: false,
                format: FormatModifications::Cli,
            })
        );
        let r = analyser(&[
            "service",
            "get-modifications",
            "p1",
            "c1",
            "--inverse",
            "--format",
            "xml",
        ]);
        assert_eq!(
            r.ok(),
            Some(CommandeService::Modifications {
                point: "p1".to_owned(),
                cle: "c1".to_owned(),
                inverse: true,
                format: FormatModifications::Xml,
            })
        );
        // Format inconnu (`natif` et `diff` sont ceux de la prévisualisation, pas de celui-ci).
        let inconnu = analyser(&[
            "service",
            "get-modifications",
            "p1",
            "c1",
            "--format",
            "diff",
        ]);
        let m = message_usage(inconnu).unwrap_or_default();
        assert!(m.contains("cli") && m.contains("xml"), "message : {m}");
        // `--inverse` n'existe pas pour les autres commandes.
        let autre = analyser(&["service", "check-sync", "p1", "c1", "--inverse"]);
        let m = message_usage(autre).unwrap_or_default();
        assert!(m.contains("--inverse"), "message : {m}");
        // `--plan` n'existe pas pour `get-modifications`.
        let plan = analyser(&["service", "get-modifications", "p1", "c1", "--plan"]);
        assert!(matches!(plan, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn analyse_erreurs_d_usage() {
        // exigence: BRIEF-TEST-1
        // `service` seul : sous-commande manquante.
        let m = message_usage(analyser(&["service"])).unwrap_or_default();
        assert!(m.contains("sous-commande"), "message : {m}");
        // Sous-commande inconnue : cite le mot fautif.
        let m = message_usage(analyser(&["service", "bidule"])).unwrap_or_default();
        assert!(m.contains("bidule"), "message : {m}");
        // `creer` sans point, sans `--fichier`.
        assert!(matches!(
            analyser(&["service", "creer"]),
            Err(ErreurNord::Usage { .. })
        ));
        let m = message_usage(analyser(&["service", "creer", "p1"])).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        // Option inconnue : citée par son nom, sa valeur jamais recopiée.
        let m = message_usage(analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--bidon",
            "valeur-secrete",
        ]))
        .unwrap_or_default();
        assert!(m.contains("--bidon"), "message : {m}");
        assert!(!m.contains("valeur-secrete"), "valeur recopiée : {m}");
        // Option donnée deux fois : nommée, aucune des valeurs recopiée.
        let m = message_usage(analyser(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "premier.xml",
            "--fichier",
            "second.xml",
        ]))
        .unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        assert!(
            !m.contains("premier.xml") && !m.contains("second.xml"),
            "valeur recopiée : {m}"
        );
        // Valeur manquante.
        let m =
            message_usage(analyser(&["service", "creer", "p1", "--fichier"])).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        // Argument en trop.
        assert!(matches!(
            analyser(&["service", "supprimer", "p1", "c1", "en-trop"]),
            Err(ErreurNord::Usage { .. })
        ));
        assert!(matches!(
            analyser(&["service", "check-sync", "p1", "c1", "en-trop"]),
            Err(ErreurNord::Usage { .. })
        ));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn analyse_jamais_de_valeur_d_option_recopiee(valeur in "zq[a-z0-9]{8,14}") {
            // exigence: BRIEF-TEST-1
            let args = a(&["service", "supprimer", "p1", "c1", "--bidon", &valeur]);
            let m = message_usage(analyser_arguments_services(&args)).unwrap_or_default();
            prop_assert!(m.contains("--bidon"), "message : {}", m);
            prop_assert!(!m.contains(&valeur), "valeur recopiée : {}", m);
        }
    }

    // ------------------------------------------------------------------ commandes

    #[tokio::test]
    async fn commande_lister_services() {
        // exigence: NSO-SERVICE-ACTION-01
        let mut moteur = MoteurTest::nouveau();
        moteur.liste = deux_services();
        let (code, sortie, erreurs) = lancer(&["service", "lister"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(
            sortie,
            "point acl-p2\n  a1\npoint vpn-p1\n  v1\n  v2\npaquet casse : erreur : descripteur illisible\npaquet l3vpn : ok\n"
        );
        assert_eq!(erreurs, "");
        assert_eq!(moteur.appels(), vec![Appel::Lister]);
        // Les options globales de J1 précèdent la commande.
        let (code, avec_globales, _) =
            lancer(&["--donnees", "d", "service", "lister"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(avec_globales, sortie);
        // Aucun point ni paquet : sortie vide, code 0.
        let vide = MoteurTest::nouveau();
        let (code, sortie, erreurs) = lancer(&["service", "lister"], &vide).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!((sortie.as_str(), erreurs.as_str()), ("", ""));
    }

    #[tokio::test]
    async fn commande_creer_service_plan() {
        // exigence: NSO-CLI-CONFIG-03, BRIEF-SIG-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) = lancer(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--plan",
                "--format",
                "natif",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, TEXTE_NATIF);
        assert_eq!(erreurs, "");
        // Un seul calcul, aucune application ; le contenu du fichier part tel quel.
        assert_eq!(
            moteur.appels(),
            vec![Appel::Calculer {
                demande: DemandeService::Creer {
                    point: "vpn-p1".to_owned(),
                    donnees_xml: DONNEES_V1.to_owned(),
                },
                format: FormatPrevisualisation::Natif,
                meta: false,
            }]
        );
        // Sans `--format`, le format est `natif` ; `--meta-donnees` est transmis ; `diff` aussi.
        let moteur = MoteurTest::nouveau();
        let (code, _, _) = lancer(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--plan",
                "--meta-donnees",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(matches!(
            moteur.appels().as_slice(),
            [Appel::Calculer {
                format: FormatPrevisualisation::Natif,
                meta: true,
                ..
            }]
        ));
        let moteur = MoteurTest::nouveau();
        let (_, _, _) = lancer(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--plan",
                "--format",
                "diff",
            ],
            &moteur,
        )
        .await;
        assert!(matches!(
            moteur.appels().as_slice(),
            [Appel::Calculer {
                format: FormatPrevisualisation::Diff,
                ..
            }]
        ));
        assert_eq!(moteur.nb_applications(), 0);
    }

    #[tokio::test]
    async fn commande_creer_service_application() {
        // exigence: NSO-SERVICE-DRYRUN-01, BRIEF-SIG-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let moteur = MoteurTest::nouveau().avec_equipements_appliques(&["r1", "r2"]);
        let (code, sortie, erreurs) = lancer(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--message",
                "m",
                "--auteur",
                "alice",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        // Le plan d'abord, tel quel ; puis la ligne `appliqué : ...` et une ligne par équipement.
        let reste = sortie.strip_prefix(TEXTE_NATIF).unwrap_or("");
        let lignes: Vec<&str> = reste.lines().collect();
        assert_eq!(lignes.len(), 3, "sortie : {sortie}");
        assert!(
            lignes[0].starts_with("appliqué : service vpn-p1")
                && lignes[0].ends_with("(version 14 ; 2 équipement(s))"),
            "ligne : {}",
            lignes[0]
        );
        assert_eq!(lignes[1], "r1 : appliqué");
        assert_eq!(lignes[2], "r2 : appliqué");
        // Un calcul puis UNE application, avec l'empreinte du plan calculé, le message et l'auteur.
        let demande = DemandeService::Creer {
            point: "vpn-p1".to_owned(),
            donnees_xml: DONNEES_V1.to_owned(),
        };
        assert_eq!(
            moteur.appels(),
            vec![
                Appel::Calculer {
                    demande: demande.clone(),
                    format: FormatPrevisualisation::Natif,
                    meta: false,
                },
                Appel::Appliquer {
                    demande,
                    empreinte: Some(empreinte_de_test()),
                    message: "m".to_owned(),
                    auteur: "alice".to_owned(),
                },
            ]
        );
        // Sans `--message` ni `--auteur` : message vide, auteur par défaut du moteur.
        let moteur = MoteurTest::nouveau();
        let (code, _, _) = lancer(&["service", "creer", "vpn-p1", "--fichier", &f], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(matches!(
            moteur.appels().last(),
            Some(Appel::Appliquer { message, auteur, .. })
                if message.is_empty() && auteur == "operateur-test"
        ));
        // `--empreinte` remplace celle du plan calculé.
        let moteur = MoteurTest::nouveau();
        let hex = hex_donne();
        let (code, _, _) = lancer(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--empreinte",
                &hex,
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(matches!(
            moteur.appels().last(),
            Some(Appel::Appliquer { empreinte, .. }) if *empreinte == Some(empreinte_donnee())
        ));
    }

    #[tokio::test]
    async fn commande_application_sans_version_ni_equipement() {
        // exigence: BRIEF-SIG-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let mut moteur = MoteurTest::nouveau();
        moteur.rapport.version = None;
        let (code, sortie, _) =
            lancer(&["service", "creer", "vpn-p1", "--fichier", &f], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(
            sortie.contains("(aucune version ; 0 équipement(s))"),
            "sortie : {sortie}"
        );
        assert!(!sortie.contains(" : appliqué\n"), "sortie : {sortie}");
    }

    #[tokio::test]
    async fn commande_application_refusee_n_ecrit_pas_appliqué() {
        // exigence: BRIEF-SIG-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let moteur = MoteurTest::nouveau().avec_erreur_application(|| {
            ErreurNord::Transaction(Box::new(ErreurTxn::EmpreinteDifferente {
                attendue: empreinte_donnee(),
                calculee: empreinte_de_test(),
            }))
        });
        let (code, sortie, erreurs) =
            lancer(&["service", "creer", "vpn-p1", "--fichier", &f], &moteur).await;
        // Empreinte différente : code 5, rien n'est annoncé comme appliqué, le plan reste affiché.
        assert_eq!(code, CodeSortie::PlanPerime);
        assert_eq!(sortie, TEXTE_NATIF);
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
        assert!(!sortie.contains("appliqué"), "sortie : {sortie}");
    }

    #[tokio::test]
    async fn commande_modifier_service() {
        // exigence: NSO-CLI-COMMANDE-10
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let moteur = MoteurTest::nouveau().avec_equipements_appliques(&["r1"]);
        let (code, sortie, erreurs) = lancer(
            &[
                "service",
                "modifier",
                "vpn-p1",
                "v1",
                "--fichier",
                &f,
                "--message",
                "maj",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        assert_eq!(
            sortie,
            format!(
                "{TEXTE_NATIF}appliqué : service vpn-p1 v1 (version 14 ; 1 équipement(s))\nr1 : appliqué\n"
            )
        );
        let demande = DemandeService::Modifier {
            point: "vpn-p1".to_owned(),
            cle: "v1".to_owned(),
            donnees_xml: DONNEES_V1.to_owned(),
        };
        assert!(matches!(
            moteur.appels().as_slice(),
            [
                Appel::Calculer { demande: d1, .. },
                Appel::Appliquer { demande: d2, message, .. },
            ] if *d1 == demande && *d2 == demande && message == "maj"
        ));
        // Avec `--plan` : seul le plan rendu par le moteur est affiché.
        let moteur = MoteurTest::nouveau();
        let (code, sortie, _) = lancer(
            &[
                "service",
                "modifier",
                "vpn-p1",
                "v1",
                "--fichier",
                &f,
                "--plan",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, TEXTE_NATIF);
        assert_eq!(moteur.nb_applications(), 0);
    }

    #[tokio::test]
    async fn commande_supprimer_service() {
        // exigence: NSO-CLI-COMMANDE-10
        let moteur = MoteurTest::nouveau().avec_equipements_appliques(&["r1", "r2"]);
        let (code, sortie, erreurs) =
            lancer(&["service", "supprimer", "vpn-p1", "v1"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        assert_eq!(
            sortie,
            format!(
                "{TEXTE_NATIF}appliqué : service vpn-p1 v1 (version 14 ; 2 équipement(s))\nr1 : appliqué\nr2 : appliqué\n"
            )
        );
        let demande = DemandeService::Supprimer {
            point: "vpn-p1".to_owned(),
            cle: "v1".to_owned(),
        };
        assert!(matches!(
            moteur.appels().as_slice(),
            [
                Appel::Calculer { demande: d1, .. },
                Appel::Appliquer { demande: d2, .. },
            ] if *d1 == demande && *d2 == demande
        ));
        // Instance inconnue : code 9, rien sur la sortie standard, aucune application.
        let moteur = MoteurTest::nouveau().avec_erreur(|| {
            ErreurNord::Service(Box::new(ErreurService::InstanceInconnue {
                instance: instance(),
            }))
        });
        let (code, sortie, erreurs) =
            lancer(&["service", "supprimer", "vpn-p1", "v9"], &moteur).await;
        assert_eq!(code, CodeSortie::EquipementInconnu);
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
        assert_eq!(moteur.nb_applications(), 0);
    }

    #[tokio::test]
    async fn commande_redeployer_service() {
        // exigence: NSO-SERVICE-REDEPLOY-04, NSO-SERVICE-REDEPLOY-06
        let moteur = MoteurTest::nouveau().avec_equipements_appliques(&["r1"]);
        let (code, sortie, erreurs) = lancer(
            &[
                "service",
                "re-deploy",
                "vpn-p1",
                "v1",
                "--message",
                "relance",
                "--auteur",
                "bob",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        assert_eq!(
            sortie,
            format!(
                "{TEXTE_NATIF}appliqué : service vpn-p1 v1 (version 14 ; 1 équipement(s))\nr1 : appliqué\n"
            )
        );
        let demande = DemandeService::Redeployer {
            point: "vpn-p1".to_owned(),
            cle: "v1".to_owned(),
        };
        assert_eq!(
            moteur.appels(),
            vec![
                Appel::Calculer {
                    demande: demande.clone(),
                    format: FormatPrevisualisation::Natif,
                    meta: false,
                },
                Appel::Appliquer {
                    demande: demande.clone(),
                    empreinte: Some(empreinte_de_test()),
                    message: "relance".to_owned(),
                    auteur: "bob".to_owned(),
                },
            ]
        );
        // Avec `--plan` : calcul seul (format demandé), aucune application.
        let moteur = MoteurTest::nouveau();
        let (code, sortie, _) = lancer(
            &[
                "service",
                "re-deploy",
                "vpn-p1",
                "v1",
                "--plan",
                "--format",
                "xml",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, TEXTE_NATIF);
        assert_eq!(
            moteur.appels(),
            vec![Appel::Calculer {
                demande: demande.clone(),
                format: FormatPrevisualisation::Xml,
                meta: false,
            }]
        );
        // Plan vide (rien à faire) : la ligne de J1, aucune application, avec ou sans `--plan`.
        for args in [
            vec!["service", "re-deploy", "vpn-p1", "v1"],
            vec!["service", "re-deploy", "vpn-p1", "v1", "--plan"],
        ] {
            let mut moteur = MoteurTest::nouveau();
            moteur.projet = ProjetService {
                texte: "aucun changement\n".to_owned(),
                empreinte: None,
                vide: true,
                memoire_modifiee: false,
            };
            let (code, sortie, erreurs) = lancer(&args, &moteur).await;
            assert_eq!(code, CodeSortie::Succes, "{args:?}");
            assert_eq!(
                sortie, "aucun changement : rien n'a été envoyé\n",
                "{args:?}"
            );
            assert_eq!(erreurs, "");
            assert_eq!(moteur.nb_applications(), 0, "{args:?}");
        }
        // Plan vide mais mémoire de service modifiée : le plan est affiché et l'application a lieu.
        let mut moteur = MoteurTest::nouveau();
        moteur.projet = ProjetService {
            texte: "aucun changement\n".to_owned(),
            empreinte: None,
            vide: true,
            memoire_modifiee: true,
        };
        let (code, sortie, _) = lancer(&["service", "re-deploy", "vpn-p1", "v1"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert!(
            sortie.starts_with("aucun changement\n"),
            "sortie : {sortie}"
        );
        assert_eq!(moteur.nb_applications(), 1);
    }

    #[tokio::test]
    async fn commande_verifier_synchro_en_phase() {
        // exigence: NSO-SERVICE-CHECKSYNC-02
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) =
            lancer(&["service", "check-sync", "vpn-p1", "v1"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "synchronise\n");
        assert_eq!(erreurs, "");
        assert_eq!(
            moteur.appels(),
            vec![Appel::Synchro {
                point: "vpn-p1".to_owned(),
                cle: "v1".to_owned(),
            }]
        );
    }

    #[tokio::test]
    async fn commande_verifier_synchro_ecart() {
        // exigence: NSO-SERVICE-CHECKSYNC-04
        let mut moteur = MoteurTest::nouveau();
        // Écarts rendus dans le désordre : la commande les trie par (équipement, texte du chemin).
        moteur.synchro = EtatSynchroService::NonSynchronise {
            ecarts: vec![
                EcartService {
                    equipement: "r2".to_owned(),
                    chemin: chemin_ou_racine(DESC_RACINE),
                    attendu: Some("x".to_owned()),
                    trouve: None,
                },
                EcartService {
                    equipement: "r1".to_owned(),
                    chemin: chemin_ou_racine(MTU_ETH0),
                    attendu: Some("9000".to_owned()),
                    trouve: Some("1500".to_owned()),
                },
                EcartService {
                    equipement: "r1".to_owned(),
                    chemin: chemin_ou_racine(DESC_RACINE),
                    attendu: None,
                    trouve: Some("presente".to_owned()),
                },
            ],
        };
        let (code, sortie, erreurs) =
            lancer(&["service", "check-sync", "vpn-p1", "v1"], &moteur).await;
        // Écart : code 1, détail sur la sortie standard.
        assert_eq!(code, CodeSortie::Ecart);
        assert_eq!(
            sortie,
            "ecart\nr1  /ex-conf:conf/description  attendu absent  trouvé presente\nr1  /ex-conf:conf/interface[nom='eth0']/mtu  attendu 9000  trouvé 1500\nr2  /ex-conf:conf/description  attendu x  trouvé absent\n"
        );
        assert_eq!(erreurs, "");
    }

    #[tokio::test]
    async fn commande_get_modifications() {
        // exigence: NSO-SERVICE-GETMODS-01, NSO-SERVICE-GETMODS-02, NSO-SERVICE-GETMODS-04
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) =
            lancer(&["service", "get-modifications", "vpn-p1", "v1"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, texte_modifs(false, FormatModifications::Cli));
        assert_eq!(erreurs, "");
        let (code, inverse, _) = lancer(
            &["service", "get-modifications", "vpn-p1", "v1", "--inverse"],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(inverse, texte_modifs(true, FormatModifications::Cli));
        let (code, xml, _) = lancer(
            &[
                "service",
                "get-modifications",
                "vpn-p1",
                "v1",
                "--inverse",
                "--format",
                "xml",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(xml, texte_modifs(true, FormatModifications::Xml));
        let (_, xml_direct, _) = lancer(
            &[
                "service",
                "get-modifications",
                "vpn-p1",
                "v1",
                "--format",
                "xml",
            ],
            &moteur,
        )
        .await;
        assert_eq!(xml_direct, texte_modifs(false, FormatModifications::Xml));
        // Chaque appel transmet le point, la clé, `inverse` et le format.
        assert_eq!(
            moteur.appels(),
            vec![
                Appel::Modifs {
                    point: "vpn-p1".to_owned(),
                    cle: "v1".to_owned(),
                    inverse: false,
                    format: FormatModifications::Cli,
                },
                Appel::Modifs {
                    point: "vpn-p1".to_owned(),
                    cle: "v1".to_owned(),
                    inverse: true,
                    format: FormatModifications::Cli,
                },
                Appel::Modifs {
                    point: "vpn-p1".to_owned(),
                    cle: "v1".to_owned(),
                    inverse: true,
                    format: FormatModifications::Xml,
                },
                Appel::Modifs {
                    point: "vpn-p1".to_owned(),
                    cle: "v1".to_owned(),
                    inverse: false,
                    format: FormatModifications::Xml,
                },
            ]
        );
    }

    #[tokio::test]
    async fn commande_donnees_invalides_code_sept() {
        // exigence: BRIEF-TEST-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        // Erreur de template : la position est dans le message, code 7 (jamais 1).
        let moteur = MoteurTest::nouveau().avec_erreur(|| {
            ErreurNord::Service(Box::new(ErreurService::Template(Box::new(
                ErreurTemplate::InstructionInconnue {
                    position: position(),
                    nom: "frobnicate".to_owned(),
                },
            ))))
        });
        let (code, sortie, erreurs) = lancer(
            &["service", "modifier", "vpn-p1", "v1", "--fichier", &f],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::ValidationRefusee);
        assert_ne!(code, CodeSortie::Ecart);
        assert_eq!(sortie, "");
        assert!(erreurs.contains("t.xml:12:7"), "erreurs : {erreurs}");
        assert_eq!(moteur.nb_applications(), 0);
        // Donnée invalide : le chemin fautif est dans le message, code 7.
        let moteur = MoteurTest::nouveau().avec_erreur(|| {
            ErreurNord::Service(Box::new(ErreurService::Donnees(Box::new(
                ErreurDonnees::CheminInconnu {
                    chemin: chemin_ou_racine("/ex-conf:conf/inconnu"),
                },
            ))))
        });
        let (code, sortie, erreurs) =
            lancer(&["service", "creer", "vpn-p1", "--fichier", &f], &moteur).await;
        assert_eq!(code, CodeSortie::ValidationRefusee);
        assert_eq!(sortie, "");
        assert!(erreurs.contains("inconnu"), "erreurs : {erreurs}");
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
    }

    /// Les 16 variantes d'`ErreurService`, avec le code attendu (contrat §9.4).
    fn erreur_numero(n: usize) -> Option<(&'static str, ErreurNord, u8)> {
        let service = |e: ErreurService| ErreurNord::Service(Box::new(e));
        Some(match n {
            0 => (
                "Template",
                service(ErreurService::Template(Box::new(
                    ErreurTemplate::InstructionInconnue {
                        position: position(),
                        nom: "x".to_owned(),
                    },
                ))),
                7,
            ),
            1 => (
                "PointServiceInconnu",
                service(ErreurService::PointServiceInconnu {
                    point: "vpn-p1".to_owned(),
                }),
                9,
            ),
            2 => (
                "PointServiceDejaEnregistre",
                service(ErreurService::PointServiceDejaEnregistre {
                    point: "vpn-p1".to_owned(),
                }),
                2,
            ),
            3 => (
                "InstanceInconnue",
                service(ErreurService::InstanceInconnue {
                    instance: instance(),
                }),
                9,
            ),
            4 => (
                "InstanceDejaExistante",
                service(ErreurService::InstanceDejaExistante {
                    instance: instance(),
                }),
                9,
            ),
            5 => (
                "ConflitOperations",
                service(ErreurService::ConflitOperations {
                    instance: instance(),
                }),
                2,
            ),
            6 => (
                "Donnees",
                service(ErreurService::Donnees(Box::new(
                    ErreurDonnees::CheminInconnu {
                        chemin: chemin_ou_racine("/ex-conf:conf/inconnu"),
                    },
                ))),
                7,
            ),
            7 => (
                "Transaction",
                service(ErreurService::Transaction(Box::new(
                    ErreurTxn::TransactionVide,
                ))),
                code_sortie_transaction(&ErreurTxn::TransactionVide).valeur(),
            ),
            8 => (
                "MemoireCorrompue",
                service(ErreurService::MemoireCorrompue {
                    raison: "en-tête illisible".to_owned(),
                }),
                6,
            ),
            9 => (
                "SchemaEquipementAbsent",
                service(ErreurService::SchemaEquipementAbsent {
                    equipement: "r1".to_owned(),
                }),
                8,
            ),
            10 => (
                "RappelEchoue",
                service(ErreurService::RappelEchoue {
                    point: "vpn-p1".to_owned(),
                    raison: "refus".to_owned(),
                }),
                7,
            ),
            11 => (
                "FormatIndisponible",
                service(ErreurService::FormatIndisponible {
                    format: FormatPrevisualisation::Natif,
                }),
                2,
            ),
            12 => (
                "StockageMemoire",
                service(ErreurService::StockageMemoire {
                    raison: "disque plein".to_owned(),
                }),
                6,
            ),
            13 => (
                "LimiteDepassee",
                service(ErreurService::LimiteDepassee {
                    limite: LimiteTemplate::Effets,
                }),
                7,
            ),
            14 => (
                "EquipementInvalide",
                service(ErreurService::EquipementInvalide {
                    equipement: "r?".to_owned(),
                    raison: "nom".to_owned(),
                }),
                2,
            ),
            15 => (
                "ConflitService",
                service(ErreurService::ConflitService {
                    element: "service vpn-p1 v1".to_owned(),
                }),
                5,
            ),
            _ => return None,
        })
    }

    #[tokio::test]
    async fn codes_de_sortie_des_erreurs_de_service() {
        // exigence: BRIEF-TEST-1, BRIEF-PROD-9
        let mut vues = 0;
        for n in 0..16 {
            let Some((nom, _, attendu)) = erreur_numero(n) else {
                continue;
            };
            vues += 1;
            // Le moteur de test rend l'erreur ; la commande doit la ranger sur la sortie d'erreur et
            // sortir avec le code du contrat (§9.4), pour une commande qui calcule comme pour `lister`.
            let moteur = MoteurTest::nouveau()
                .avec_erreur(move || erreur_numero(n).map(|t| t.1).unwrap_or_else(non_prevu));
            let (code, sortie, erreurs) = lancer(&["service", "lister"], &moteur).await;
            assert_eq!(code.valeur(), attendu, "variante {nom} (lister)");
            assert_eq!(sortie, "", "variante {nom}");
            assert!(
                erreurs.starts_with("erreur : "),
                "variante {nom} : {erreurs}"
            );
            let moteur = MoteurTest::nouveau()
                .avec_erreur(move || erreur_numero(n).map(|t| t.1).unwrap_or_else(non_prevu));
            let (code, sortie, _) =
                lancer(&["service", "supprimer", "vpn-p1", "v1", "--plan"], &moteur).await;
            assert_eq!(code.valeur(), attendu, "variante {nom} (supprimer)");
            assert_eq!(sortie, "", "variante {nom}");
        }
        assert_eq!(vues, 16);
        assert!(erreur_numero(16).is_none());
        // `Transaction(e)` : le code de la table de `nos-txn` pour `e` (plan périmé : 5).
        let moteur = MoteurTest::nouveau().avec_erreur(|| {
            ErreurNord::Service(Box::new(ErreurService::Transaction(Box::new(
                ErreurTxn::EmpreinteDifferente {
                    attendue: empreinte_donnee(),
                    calculee: empreinte_de_test(),
                },
            ))))
        });
        let (code, _, _) = lancer(&["service", "lister"], &moteur).await;
        assert_eq!(code, CodeSortie::PlanPerime);
        // Erreur de lecture du fichier d'instance : `Io`, code 2.
        let moteur = MoteurTest::nouveau();
        let (code, _, _) = lancer(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                "/nos/inexistant/f.xml",
            ],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage);
    }

    #[tokio::test]
    async fn erreurs_de_fichier_et_de_cle() {
        // exigence: NSO-CLI-COMMANDE-10
        let dossier = Dossier::nouveau().unwrap();
        // Fichier illisible : `Io` (code 2), jamais de contenu, aucun appel au moteur.
        let absent = texte_chemin(&dossier.chemin.join("absent.xml"));
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) = lancer(
            &["service", "creer", "vpn-p1", "--fichier", &absent],
            &moteur,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage);
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
        assert!(erreurs.contains("absent.xml"), "erreurs : {erreurs}");
        assert_eq!(moteur.appels(), Vec::<Appel>::new());
        // Les trois cas du contrat §9.2 rendus par le moteur.
        let f = texte_chemin(&dossier.ecrire("v2.xml", DONNEES_V1).unwrap());
        let cas: [CasErreur; 3] = [
            (
                "cle",
                || usage("la clé du fichier ne correspond pas à c1"),
                2,
                "la clé du fichier ne correspond pas",
            ),
            (
                "xml",
                || {
                    ErreurNord::Service(Box::new(ErreurService::Donnees(Box::new(
                        ErreurDonnees::CheminInconnu {
                            chemin: chemin_ou_racine("/vpn:autre"),
                        },
                    ))))
                },
                7,
                "autre",
            ),
            (
                "plusieurs-cles",
                || usage("liste à plusieurs clés non prise en charge"),
                2,
                "plusieurs clés",
            ),
        ];
        for (nom, fabrique, attendu, extrait) in cas {
            let moteur = MoteurTest::nouveau().avec_erreur(fabrique);
            let (code, sortie, erreurs) = lancer(
                &["service", "modifier", "vpn-p1", "c1", "--fichier", &f],
                &moteur,
            )
            .await;
            assert_eq!(code.valeur(), attendu, "cas {nom}");
            assert_eq!(sortie, "", "cas {nom}");
            assert!(erreurs.starts_with("erreur : "), "cas {nom} : {erreurs}");
            assert!(erreurs.contains(extrait), "cas {nom} : {erreurs}");
            // Les données du fichier ne sont jamais recopiées.
            assert!(!erreurs.contains("<endpoint>"), "cas {nom} : {erreurs}");
            assert_eq!(moteur.nb_applications(), 0, "cas {nom}");
        }
    }

    #[tokio::test]
    async fn commande_erreur_de_template_cite_la_position() {
        // exigence: NSO-CLI-COMMANDE-10
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let moteur = MoteurTest::nouveau().avec_erreur(|| {
            ErreurNord::Service(Box::new(ErreurService::Template(Box::new(
                ErreurTemplate::InstructionInconnue {
                    position: position(),
                    nom: "frobnicate".to_owned(),
                },
            ))))
        });
        let (code, sortie, erreurs) =
            lancer(&["service", "creer", "vpn-p1", "--fichier", &f], &moteur).await;
        assert_eq!(code, CodeSortie::ValidationRefusee);
        assert_eq!(sortie, "");
        assert!(erreurs.contains("t.xml:12:7"), "erreurs : {erreurs}");
        assert!(erreurs.contains("frobnicate"), "erreurs : {erreurs}");
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
    }

    #[tokio::test]
    async fn commande_sortie_deterministe() {
        // exigence: BRIEF-TEST-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let mut moteur = MoteurTest::nouveau().avec_equipements_appliques(&["r1", "r2"]);
        moteur.liste = deux_services();
        moteur.synchro = EtatSynchroService::NonSynchronise {
            ecarts: vec![EcartService {
                equipement: "r1".to_owned(),
                chemin: chemin_ou_racine(MTU_ETH0),
                attendu: Some("9000".to_owned()),
                trouve: None,
            }],
        };
        let commandes: [Vec<String>; 5] = [
            a(&["service", "lister"]),
            a(&["service", "creer", "vpn-p1", "--fichier", &f]),
            a(&["service", "re-deploy", "vpn-p1", "v1", "--plan"]),
            a(&["service", "check-sync", "vpn-p1", "v1"]),
            a(&[
                "service",
                "get-modifications",
                "vpn-p1",
                "v1",
                "--format",
                "xml",
            ]),
        ];
        for args in &commandes {
            let (code1, sortie1, erreurs1) = lancer_octets(args, &moteur).await;
            let (code2, sortie2, erreurs2) = lancer_octets(args, &moteur).await;
            assert_eq!(code1, code2, "{args:?}");
            assert_eq!(sortie1, sortie2, "{args:?}");
            assert_eq!(erreurs1, erreurs2, "{args:?}");
            // UTF-8, sans couleur ni retour chariot.
            assert!(std::str::from_utf8(&sortie1).is_ok(), "{args:?}");
            assert!(
                !sortie1.contains(&0x1b) && !sortie1.contains(&b'\r'),
                "{args:?}"
            );
            assert!(!sortie1.is_empty(), "{args:?}");
        }
    }

    #[tokio::test]
    async fn commande_erreurs_sur_la_sortie_d_erreur() {
        // exigence: BRIEF-TEST-1
        let dossier = Dossier::nouveau().unwrap();
        let f = texte_chemin(&dossier.ecrire("v1.xml", DONNEES_V1).unwrap());
        let commandes: [Vec<String>; 6] = [
            a(&["service", "lister"]),
            a(&["service", "creer", "vpn-p1", "--fichier", &f, "--plan"]),
            a(&["service", "supprimer", "vpn-p1", "v1"]),
            a(&["service", "re-deploy", "vpn-p1", "v1"]),
            a(&["service", "check-sync", "vpn-p1", "v1"]),
            a(&["service", "get-modifications", "vpn-p1", "v1"]),
        ];
        for args in &commandes {
            let moteur = MoteurTest::nouveau().avec_erreur(|| {
                ErreurNord::Service(Box::new(ErreurService::InstanceInconnue {
                    instance: instance(),
                }))
            });
            let (code, sortie, erreurs) = lancer_octets(args, &moteur).await;
            assert_eq!(code, CodeSortie::EquipementInconnu, "{args:?}");
            assert!(sortie.is_empty(), "{args:?} : sortie standard non vide");
            let texte = String::from_utf8_lossy(&erreurs).into_owned();
            assert!(texte.starts_with("erreur : "), "{args:?} : {texte}");
            assert!(texte.ends_with('\n'), "{args:?} : {texte}");
            assert!(!texte.contains('\u{1b}'), "{args:?} : {texte}");
            assert_eq!(moteur.nb_applications(), 0, "{args:?}");
        }
        // Erreur d'usage : même chemin.
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) = lancer(&["service", "bidule"], &moteur).await;
        assert_eq!(code, CodeSortie::Usage);
        assert_eq!(sortie, "");
        assert!(
            erreurs.starts_with("erreur : ") && erreurs.contains("bidule"),
            "{erreurs}"
        );
        assert_eq!(moteur.appels(), Vec::<Appel>::new());
    }

    #[tokio::test]
    async fn aide_liste_les_commandes_de_service() {
        // exigence: NSO-CLI-COMMANDE-10
        // Le branchement de `nos-server` : `service` et l'aide vont à `executer_services`.
        for args in [
            vec!["service", "lister"],
            vec!["aide"],
            vec!["--help"],
            vec!["-h"],
            vec!["--donnees", "d", "aide"],
        ] {
            assert!(est_commande_service(&a(&args)), "{args:?}");
        }
        for args in [
            vec!["equipements"],
            vec!["transaction", "appliquer"],
            vec!["retour"],
        ] {
            assert!(!est_commande_service(&a(&args)), "{args:?}");
        }
        let moteur = MoteurTest::nouveau();
        let (code, sortie, erreurs) = lancer(&["aide"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(erreurs, "");
        // L'aide de J3 est celle de J2, suivie de `Commandes J3 :` et des sept lignes du contrat.
        assert_eq!(sortie, aide_services());
        assert!(
            sortie.starts_with(&aide_j2()),
            "l'aide de J2 doit venir d'abord"
        );
        let reste = sortie.strip_prefix(&aide_j2()).unwrap_or("");
        assert!(reste.contains("Commandes J3 :"), "reste : {reste}");
        let sept = [
            "nos-server [globales] service lister",
            "nos-server [globales] service creer <point> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service modifier <point> <cle> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service supprimer <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service re-deploy <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service check-sync <point> <cle>",
            "nos-server [globales] service get-modifications <point> <cle> [--inverse] [--format cli|xml]",
        ];
        let apres_titre = reste.split("Commandes J3 :").nth(1).unwrap_or("");
        for ligne in sept {
            assert!(
                apres_titre.lines().any(|l| l.trim() == ligne),
                "ligne manquante : {ligne}"
            );
        }
        // `--help` et `-h` rendent la même aide ; les commandes de J1 y restent.
        for option in ["--help", "-h"] {
            let (code, autre, _) = lancer(&[option], &moteur).await;
            assert_eq!(code, CodeSortie::Succes, "{option}");
            assert_eq!(autre, sortie, "{option}");
        }
        assert!(sortie.contains("equipement"));
        assert!(sortie.contains(aide().lines().next().unwrap_or("")));
        assert_eq!(moteur.appels(), Vec::<Appel>::new());
    }

    #[tokio::test]
    async fn non_regression_commandes_j1() {
        // exigence: BRIEF-PROD-9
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
        let attendu = "r1  192.0.2.10:830  nokia-sros\nr2  [2001:db8::2]:2022  netopeer2\n";
        let (code, sortie, erreurs) = lancer(&["equipements"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, attendu);
        assert_eq!(erreurs, "");
        let (_, synonyme, _) = lancer(&["equipement", "lister"], &moteur).await;
        assert_eq!(synonyme, attendu);
        let (_, avec_globales, _) = lancer(&["--donnees", "d", "equipements"], &moteur).await;
        assert_eq!(avec_globales, attendu);
        // `retirer` : une ligne, le numéro de commit du moteur.
        let (code, sortie, _) = lancer(&["equipement", "r1", "retirer"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "r1 : retiré (commit 7)\n");
        // `historique --equipement r1` ne montre que les commits qui touchent r1.
        let (code, sortie, _) = lancer(&["historique", "--equipement", "r1"], &moteur).await;
        assert_eq!(code, CodeSortie::Succes);
        assert_eq!(sortie, "1  2023-11-14T22:13:20Z  alice  r1  ajout r1\n");
        // Erreurs d'usage de J1 : code 2, sur la sortie d'erreur.
        let (code, sortie, erreurs) = lancer(&["equipement"], &moteur).await;
        assert_eq!(code, CodeSortie::Usage);
        assert_eq!(sortie, "");
        assert!(erreurs.starts_with("erreur : "), "erreurs : {erreurs}");
        let (code, _, erreurs) = lancer(&["commande-qui-n-existe-pas"], &moteur).await;
        assert_eq!(code, CodeSortie::Usage);
        assert!(
            erreurs.contains("commande-qui-n-existe-pas"),
            "erreurs : {erreurs}"
        );
        // Aucune commande de J1 n'appelle le moteur de services.
        assert_eq!(moteur.appels(), Vec::<Appel>::new());
        assert_eq!(moteur.nb_calculs(), 0);
    }
}
