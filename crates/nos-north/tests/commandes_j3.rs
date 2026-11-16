//! Tests d'acceptation verrouillés (WP322T) : commandes de services de J3 de `nos-north`
//! (`service list_entries|create|modify|delete|re-deploy|check-sync|get-modifications`).
//!
//! Écrits contre le CONTRAT FINAL WP302 (§9 : grammaire, règles d'analyse, sorties, table des codes)
//! et son rapport. Les commandes passent par `execute_services` (arguments, sortie standard et
//! sortie d'erreur en paramètres), sans processus. Le moteur des tests (`TestEngine`) implémente
//! `ServicesEngine` (donc `Engine` de J1) : il **note chaque appel** (type et arguments) et rend des
//! résultats préparés, ce qui permet de vérifier **quels** appels sont faits (`--plan` : aucun appel
//! d'application), avec **quels** arguments, et ce qui est écrit. Aucun réseau, aucun simulateur.
//!
//! Fichiers d'instance : écrits par la std dans un dossier temporaire unique, supprimé par une garde
//! `Drop`. Aucun secret n'est écrit dans ce fichier ni dans une sortie attendue.
//!
//! Écarts avec la spec WP322T (le contrat WP302 final fait foi) :
//! - `service_error_exit_codes` passe **par `execute_services`** (le moteur de test
//!   rend l'erreur, la commande la range sur la sortie d'erreur avec son code) : la table
//!   `ServiceError` -> code est déjà écrite dans `errors.rs` et serait verte seule. La variante
//!   `ServiceConflict` (ajoutée par la relecture) a le code 5 (`ExpiredPlan`) ;
//! - `is_service_command` est vrai aussi pour `help`, `--help`, `-h` (testé dans
//!   `help_lists_service_commands`, en plus de l'aide elle-même) ;
//! - les erreurs de fichier (illisible : `Io`, code 2, sans le contenu), de clé et de liste à
//!   plusieurs clés sont **rendues par le moteur** (contrat §9.2) : la commande doit les ranger sur la
//!   sortie d'erreur avec leur code (testées avec un moteur qui les rend) ;
//! - la clé affichée par `appliqué : service <point> <key>` n'est connue de la commande que pour
//!   `modify`, `delete` et `re-deploy` : pour `create`, seul le préfixe `appliqué : service <point>`
//!   et la parenthèse `(version … ; … équipement(s))` sont figés par les tests (point ouvert).

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::errors::DataError;
    use nos_devices::drifts::DriftReport;
    use nos_devices::inventory::{Device, CredentialsSource};
    use nos_devices::sync::SyncReport;
    use nos_north::commands::{
        ExitCode, ServiceCommand, ServiceRequest, PackageState, ServiceList, Engine,
        ServicesEngine, ServicePointList, ServiceProject, ServiceReport, help, help_j2,
        help_services, parse_arguments_services, is_service_command, execute_services,
    };
    use nos_north::errors::{NorthError, exit_code_transaction};
    use nos_services::errors::{ServiceError, TemplateError, TemplateLimit, PositionTemplate};
    use nos_services::memory::IdInstance;
    use nos_services::preview::{FormatModifications, PreviewFormat};
    use nos_services::redeployment::{ServiceDrift, ServiceSyncState};
    use nos_store::history_log::{DetailCommit, CommitSummary};
    use nos_store::engine::{Timestamp, DeviceId, CommitNumber};
    use nos_txn::application::ApplicationReport;
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan};
    use nos_txn::tracked::UnfinishedTransaction;
    use nos_yang::context::YangContext;
    use proptest::prelude::{ProptestConfig, prop_assert, proptest};

    /// Contenu de test du fichier d'instance (sans secret).
    const DATA_V1: &str =
        "<vpn xmlns=\"urn:ex-svc\"><name>v1</name><endpoint>r1</endpoint><mtu>9000</mtu></vpn>";
    /// Plan « natif » rendu par le moteur de test.
    const NATIVE_TEXT: &str = "équipement : r1\n<conf xmlns=\"urn:ex\"><interface><nom>eth0</nom><mtu>9000</mtu></interface></conf>\néquipement : r2\n<conf xmlns=\"urn:ex\"/>\n";
    const MTU_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/mtu";
    const DESC_ROOT: &str = "/ex-conf:conf/description";

    // ------------------------------------------------------------------ aides : données

    fn a(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

    fn fingerprint_test() -> PlanFingerprint {
        PlanFingerprint::from_bytes([7; 32])
    }

    fn fingerprint_data() -> PlanFingerprint {
        PlanFingerprint::from_bytes([0xab; 32])
    }

    fn hex_given() -> String {
        "ab".repeat(32)
    }

    fn project(text: &str) -> ServiceProject {
        ServiceProject {
            text: text.to_owned(),
            fingerprint: Some(fingerprint_test()),
            empty: false,
            memory_modified: true,
        }
    }

    fn instance() -> IdInstance {
        let path = DataPath::parse("/vpn:vpn[name='v1']")
            .unwrap_or_else(|_| DataPath::root());
        IdInstance::from_path(&path)
    }

    fn path_or_root(text: &str) -> DataPath {
        DataPath::parse(text).unwrap_or_else(|_| DataPath::root())
    }

    fn position() -> PositionTemplate {
        PositionTemplate::new_value("t.xml", 12, 7)
    }

    fn usage(message: &str) -> NorthError {
        NorthError::Usage {
            message: message.to_owned(),
        }
    }

    fn not_expected() -> NorthError {
        usage("appel non prévu par ces tests")
    }

    /// Texte rendu par `get-modifications` selon les options (préparé, distinct pour chaque cas).
    fn modifications_text(inverse: bool, format: FormatModifications) -> String {
        match (inverse, format) {
            (false, FormatModifications::Cli) => "devices {\n    device r1 {\n        config {\n            ex:conf {\n                interface eth0 {\n                    mtu 9000;\n                }\n            }\n        }\n    }\n}\n".to_owned(),
            (true, FormatModifications::Cli) => "devices {\n    device r1 {\n        config {\n            ex:conf {\n                interface eth0 {\n                    - mtu 9000;\n                }\n            }\n        }\n    }\n}\n".to_owned(),
            (false, FormatModifications::Xml) => "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\"><interface><nom>eth0</nom><mtu operation=\"merge\">9000</mtu></interface></conf></config></edit-config>\n".to_owned(),
            (true, FormatModifications::Xml) => "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\"><interface><nom>eth0</nom><mtu operation=\"delete\"/></interface></conf></config></edit-config>\n".to_owned(),
        }
    }

    // ------------------------------------------------------------------ aides : fichiers

    /// Dossier temporaire unique, supprimé à la sortie.
    struct Folder {
        path: PathBuf,
    }

    impl Folder {
        fn new() -> std::io::Result<Folder> {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "nos-wp322t-{}-{nanos}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::SeqCst)
            ));
            std::fs::create_dir_all(&path)?;
            Ok(Folder { path })
        }

        fn write(&self, name: &str, content: &str) -> std::io::Result<PathBuf> {
            let f = self.path.join(name);
            std::fs::write(&f, content)?;
            Ok(f)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn path_text(p: &Path) -> String {
        p.to_string_lossy().into_owned()
    }

    // ------------------------------------------------------------------ le moteur de test

    /// Un appel noté par le moteur de test.
    #[derive(Debug, Clone, PartialEq)]
    enum Call {
        Enumerate,
        Compute {
            request: ServiceRequest,
            format: PreviewFormat,
            meta: bool,
        },
        Apply {
            request: ServiceRequest,
            fingerprint: Option<PlanFingerprint>,
            message: String,
            author: String,
        },
        Sync {
            point: String,
            key: String,
        },
        Modifications {
            point: String,
            key: String,
            inverse: bool,
            format: FormatModifications,
        },
    }

    type Factory = Box<dyn Fn() -> NorthError + Send + Sync>;
    type ErrorCase = (&'static str, fn() -> NorthError, u8, &'static str);

    struct TestEngine {
        calls: Mutex<Vec<Call>>,
        list: ServiceList,
        project: ServiceProject,
        report: ServiceReport,
        sync: ServiceSyncState,
        /// Erreur rendue par `list_entries`, `compute`, `verify_sync`, `modifications`.
        error: Option<Factory>,
        /// Erreur rendue par `apply`.
        application_error: Option<Factory>,
        devices: Vec<Device>,
        commits: Vec<CommitSummary>,
    }

    impl TestEngine {
        fn new() -> TestEngine {
            TestEngine {
                calls: Mutex::new(Vec::new()),
                list: ServiceList::default(),
                project: project(NATIVE_TEXT),
                report: ServiceReport {
                    version: Some(CommitNumber(14)),
                    devices: Vec::new(),
                },
                sync: ServiceSyncState::Synced,
                error: None,
                application_error: None,
                devices: Vec::new(),
                commits: Vec::new(),
            }
        }

        fn with_applied_devices(mut self, names: &[&str]) -> TestEngine {
            self.report.devices = names
                .iter()
                .filter_map(|n| DeviceId::new(n).ok())
                .collect();
            self
        }

        fn with_error(mut self, f: impl Fn() -> NorthError + Send + Sync + 'static) -> TestEngine {
            self.error = Some(Box::new(f));
            self
        }

        fn with_application_error(
            mut self,
            f: impl Fn() -> NorthError + Send + Sync + 'static,
        ) -> TestEngine {
            self.application_error = Some(Box::new(f));
            self
        }

        fn note(&self, call: Call) {
            if let Ok(mut g) = self.calls.lock() {
                g.push(call);
            }
        }

        fn calls(&self) -> Vec<Call> {
            self.calls.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn applications_count(&self) -> usize {
            self.calls()
                .iter()
                .filter(|x| matches!(x, Call::Apply { .. }))
                .count()
        }

        fn computations_count(&self) -> usize {
            self.calls()
                .iter()
                .filter(|x| matches!(x, Call::Compute { .. }))
                .count()
        }

        fn failure(&self) -> Option<NorthError> {
            self.error.as_ref().map(|f| f())
        }
    }

    impl Engine for TestEngine {
        fn author_by_default(&self) -> String {
            "operateur-test".to_owned()
        }

        async fn list_devices(&self) -> Result<Vec<Device>, NorthError> {
            Ok(self.devices.clone())
        }

        async fn add_device(
            &self,
            _device: Device,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Err(not_expected())
        }

        async fn remove_device(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Ok(CommitNumber(7))
        }

        async fn load_models(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<Arc<YangContext>, NorthError> {
            Err(not_expected())
        }

        async fn models(&self, _id: &DeviceId) -> Result<Arc<YangContext>, NorthError> {
            Err(not_expected())
        }

        async fn sync_from(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<SyncReport, NorthError> {
            Err(not_expected())
        }

        async fn close_transactions(
            &self,
            _id: &DeviceId,
            _author: &str,
            _reason: &str,
        ) -> Result<Vec<CommitNumber>, NorthError> {
            Err(not_expected())
        }

        async fn transactions_to_resolve(
            &self,
            _id: &DeviceId,
        ) -> Result<Vec<UnfinishedTransaction>, NorthError> {
            Ok(Vec::new())
        }

        async fn verify_drifts(&self, _id: &DeviceId) -> Result<DriftReport, NorthError> {
            Err(not_expected())
        }

        async fn read_config(
            &self,
            _id: &DeviceId,
            _version: Option<CommitNumber>,
        ) -> Result<Option<DataTree>, NorthError> {
            Err(not_expected())
        }

        async fn compute_plan(
            &self,
            _id: &DeviceId,
            _target: ModificationTarget,
        ) -> Result<Plan, NorthError> {
            Err(not_expected())
        }

        async fn apply_plan(
            &self,
            _plan: &Plan,
            _fingerprint: Option<PlanFingerprint>,
            _message: &str,
            _author: &str,
        ) -> Result<ApplicationReport, NorthError> {
            Err(not_expected())
        }

        async fn log(
            &self,
            device: Option<&DeviceId>,
        ) -> Result<Vec<CommitSummary>, NorthError> {
            Ok(self
                .commits
                .iter()
                .filter(|c| device.is_none_or(|e| c.devices.contains(e)))
                .cloned()
                .collect())
        }

        async fn detail_commit(
            &self,
            _number: CommitNumber,
        ) -> Result<Option<DetailCommit>, NorthError> {
            Ok(None)
        }
    }

    impl ServicesEngine for TestEngine {
        async fn list_services(&self) -> Result<ServiceList, NorthError> {
            self.note(Call::Enumerate);
            if let Some(e) = self.failure() {
                return Err(e);
            }
            Ok(self.list.clone())
        }

        async fn compute_service(
            &self,
            request: &ServiceRequest,
            format: PreviewFormat,
            meta_data: bool,
        ) -> Result<ServiceProject, NorthError> {
            self.note(Call::Compute {
                request: request.clone(),
                format,
                meta: meta_data,
            });
            if let Some(e) = self.failure() {
                return Err(e);
            }
            Ok(self.project.clone())
        }

        async fn apply_service(
            &self,
            request: &ServiceRequest,
            fingerprint: Option<PlanFingerprint>,
            message: &str,
            author: &str,
        ) -> Result<ServiceReport, NorthError> {
            self.note(Call::Apply {
                request: request.clone(),
                fingerprint,
                message: message.to_owned(),
                author: author.to_owned(),
            });
            if let Some(f) = &self.application_error {
                return Err(f());
            }
            Ok(self.report.clone())
        }

        async fn verify_service_sync(
            &self,
            point: &str,
            key: &str,
        ) -> Result<ServiceSyncState, NorthError> {
            self.note(Call::Sync {
                point: point.to_owned(),
                key: key.to_owned(),
            });
            if let Some(e) = self.failure() {
                return Err(e);
            }
            Ok(self.sync.clone())
        }

        async fn modifications_service(
            &self,
            point: &str,
            key: &str,
            inverse: bool,
            format: FormatModifications,
        ) -> Result<String, NorthError> {
            self.note(Call::Modifications {
                point: point.to_owned(),
                key: key.to_owned(),
                inverse,
                format,
            });
            if let Some(e) = self.failure() {
                return Err(e);
            }
            Ok(modifications_text(inverse, format))
        }
    }

    /// Lance une commande ; rend (code, sortie standard, sortie d'erreur).
    async fn launch(args: &[&str], engine: &TestEngine) -> (ExitCode, String, String) {
        let (code, output, errors) = launch_bytes(&a(args), engine).await;
        (
            code,
            String::from_utf8_lossy(&output).into_owned(),
            String::from_utf8_lossy(&errors).into_owned(),
        )
    }

    async fn launch_bytes(args: &[String], engine: &TestEngine) -> (ExitCode, Vec<u8>, Vec<u8>) {
        let mut output: Vec<u8> = Vec::new();
        let mut errors: Vec<u8> = Vec::new();
        let code = execute_services(args, engine, &mut output, &mut errors).await;
        (code, output, errors)
    }

    fn message_usage(r: Result<ServiceCommand, NorthError>) -> Option<String> {
        match r {
            Err(NorthError::Usage { message }) => Some(message),
            _ => None,
        }
    }

    fn parse(args: &[&str]) -> Result<ServiceCommand, NorthError> {
        parse_arguments_services(&a(args))
    }

    fn two_services() -> ServiceList {
        ServiceList {
            points: vec![
                ServicePointList {
                    point: "vpn-p1".to_owned(),
                    instances: vec!["v2".to_owned(), "v1".to_owned()],
                },
                ServicePointList {
                    point: "acl-p2".to_owned(),
                    instances: vec!["a1".to_owned()],
                },
            ],
            packages: vec![
                PackageState {
                    name: "l3vpn".to_owned(),
                    error: None,
                },
                PackageState {
                    name: "casse".to_owned(),
                    error: Some("descripteur illisible".to_owned()),
                },
            ],
        }
    }

    // ------------------------------------------------------------------ analyse (fonction pure)

    #[test]
    fn parse_service_list() {
        // exigence: NSO-SERVICE-ACTION-01
        let r = parse(&["service", "lister"]);
        assert!(matches!(r, Ok(ServiceCommand::Enumerate)));
        let with_argument = parse(&["service", "lister", "en-trop"]);
        assert!(matches!(with_argument, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn parse_create_with_file_and_options() {
        // exigence: NSO-CLI-COMMANDE-10
        let hex = hex_given();
        let r = parse(&[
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
            Some(ServiceCommand::Create {
                point: "p1".to_owned(),
                file: PathBuf::from("f.xml"),
                plan: false,
                format: PreviewFormat::Native,
                meta_data: false,
                fingerprint: Some(fingerprint_data()),
                message: Some("m".to_owned()),
                author: Some("a".to_owned()),
            })
        );
        // `--meta-data` est accepté avec ou sans `--plan`.
        let without_plan = parse(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--meta-donnees",
        ]);
        let with_plan = parse(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--plan",
            "--meta-donnees",
        ]);
        assert!(matches!(
            without_plan,
            Ok(ServiceCommand::Create {
                meta_data: true,
                plan: false,
                ..
            })
        ));
        assert!(matches!(
            with_plan,
            Ok(ServiceCommand::Create {
                meta_data: true,
                plan: true,
                ..
            })
        ));
        // Une empreinte mal formée : erreur de transaction (code 2, comme J1).
        let bad_value = parse(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--empreinte",
            "pas-hexadecimal",
        ]);
        assert!(matches!(
            bad_value,
            Err(NorthError::Transaction(e)) if matches!(*e, TxnError::InvalidFingerprint { .. })
        ));
    }

    #[test]
    fn parse_create_plan_and_format() {
        // exigence: NSO-CLI-CONFIG-03, NSO-TXN-DRYRUN-02
        let default_value = parse(&["service", "creer", "p1", "--fichier", "f.xml", "--plan"]);
        assert!(matches!(
            default_value,
            Ok(ServiceCommand::Create {
                plan: true,
                format: PreviewFormat::Native,
                ..
            })
        ));
        let diff = parse(&[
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
            Ok(ServiceCommand::Create {
                plan: true,
                format: PreviewFormat::Diff,
                ..
            })
        ));
        let xml = parse(&[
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
            Ok(ServiceCommand::Create {
                format: PreviewFormat::Xml,
                ..
            })
        ));
        // Sans `--plan`, le format est `Native` et vaut « pas de plan ».
        let without = parse(&["service", "creer", "p1", "--fichier", "f.xml"]);
        assert!(matches!(
            without,
            Ok(ServiceCommand::Create {
                plan: false,
                format: PreviewFormat::Native,
                ..
            })
        ));
        // `--format` sans `--plan` : usage « --format demande --plan ».
        let without_plan = parse(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--format",
            "xml",
        ]);
        let m = message_usage(without_plan).unwrap_or_default();
        assert!(
            m.contains("--format") && m.contains("--plan"),
            "message : {m}"
        );
        // Format inconnu : usage qui cite les choix permis, jamais la valeur donnée.
        let unknown = parse(&[
            "service",
            "creer",
            "p1",
            "--fichier",
            "f.xml",
            "--plan",
            "--format",
            "zzz-inconnu",
        ]);
        let m = message_usage(unknown).unwrap_or_default();
        assert!(
            m.contains("natif") && m.contains("xml") && m.contains("diff"),
            "message : {m}"
        );
        assert!(!m.contains("zzz-inconnu"), "valeur recopiée : {m}");
        // Les mêmes règles pour `modify`, `delete` et `re-deploy`.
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
            vec!["service", "delete", "p1", "c1", "--format", "diff"],
            vec!["service", "re-deploy", "p1", "c1", "--format", "diff"],
        ] {
            let m = message_usage(parse(&args)).unwrap_or_default();
            assert!(m.contains("--plan"), "{args:?} : {m}");
        }
    }

    #[test]
    fn parse_modify() {
        // exigence: NSO-CLI-COMMANDE-10
        let r = parse(&["service", "modifier", "p1", "c1", "--fichier", "f.xml"]);
        assert_eq!(
            r.ok(),
            Some(ServiceCommand::Modify {
                point: "p1".to_owned(),
                key: "c1".to_owned(),
                file: PathBuf::from("f.xml"),
                plan: false,
                format: PreviewFormat::Native,
                meta_data: false,
                fingerprint: None,
                message: None,
                author: None,
            })
        );
        let without_file = parse(&["service", "modifier", "p1", "c1"]);
        let m = message_usage(without_file).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        let without_key = parse(&["service", "modifier", "p1", "--fichier", "f.xml"]);
        assert!(matches!(without_key, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn parse_delete() {
        // exigence: NSO-CLI-COMMANDE-10
        let r = parse(&["service", "delete", "p1", "c1"]);
        assert_eq!(
            r.ok(),
            Some(ServiceCommand::Delete {
                point: "p1".to_owned(),
                key: "c1".to_owned(),
                plan: false,
                format: PreviewFormat::Native,
                meta_data: false,
                fingerprint: None,
                message: None,
                author: None,
            })
        );
        // `--file` n'existe pas pour `delete`.
        let with_file = parse(&["service", "delete", "p1", "c1", "--fichier", "f.xml"]);
        let m = message_usage(with_file).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        assert!(!m.contains("f.xml"), "valeur recopiée : {m}");
        let without_key = parse(&["service", "delete", "p1"]);
        assert!(matches!(without_key, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn parse_redeploy() {
        // exigence: NSO-SERVICE-REDEPLOY-04, NSO-SERVICE-REDEPLOY-06
        let r = parse(&[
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
            Some(ServiceCommand::Redeploy {
                point: "p1".to_owned(),
                key: "c1".to_owned(),
                plan: true,
                format: PreviewFormat::Xml,
                meta_data: false,
                message: Some("m".to_owned()),
                author: None,
            })
        );
        let simple = parse(&["service", "re-deploy", "p1", "c1"]);
        assert!(matches!(
            simple,
            Ok(ServiceCommand::Redeploy {
                plan: false,
                format: PreviewFormat::Native,
                ..
            })
        ));
        // Pas d'`--fingerprint` ni de `--file` pour `re-deploy`.
        let hex = hex_given();
        let fingerprint = parse(&["service", "re-deploy", "p1", "c1", "--empreinte", &hex]);
        let m = message_usage(fingerprint).unwrap_or_default();
        assert!(m.contains("--empreinte"), "message : {m}");
        assert!(!m.contains(&hex), "valeur recopiée : {m}");
        let file = parse(&["service", "re-deploy", "p1", "c1", "--fichier", "f.xml"]);
        assert!(matches!(file, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn parse_check_sync() {
        // exigence: NSO-SERVICE-CHECKSYNC-02
        let r = parse(&["service", "check-sync", "p1", "c1"]);
        assert_eq!(
            r.ok(),
            Some(ServiceCommand::VerifySync {
                point: "p1".to_owned(),
                key: "c1".to_owned(),
            })
        );
        let with_plan = parse(&["service", "check-sync", "p1", "c1", "--plan"]);
        assert!(matches!(with_plan, Err(NorthError::Usage { .. })));
        let without_key = parse(&["service", "check-sync", "p1"]);
        assert!(matches!(without_key, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn parse_get_modification_options() {
        // exigence: NSO-SERVICE-GETMODS-01, NSO-SERVICE-GETMODS-04
        let simple = parse(&["service", "get-modifications", "p1", "c1"]);
        assert_eq!(
            simple.ok(),
            Some(ServiceCommand::Modifications {
                point: "p1".to_owned(),
                key: "c1".to_owned(),
                inverse: false,
                format: FormatModifications::Cli,
            })
        );
        let r = parse(&[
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
            Some(ServiceCommand::Modifications {
                point: "p1".to_owned(),
                key: "c1".to_owned(),
                inverse: true,
                format: FormatModifications::Xml,
            })
        );
        // Format inconnu (`native` et `diff` sont ceux de la prévisualisation, pas de celui-ci).
        let unknown = parse(&[
            "service",
            "get-modifications",
            "p1",
            "c1",
            "--format",
            "diff",
        ]);
        let m = message_usage(unknown).unwrap_or_default();
        assert!(m.contains("cli") && m.contains("xml"), "message : {m}");
        // `--inverse` n'existe pas pour les autres commandes.
        let other = parse(&["service", "check-sync", "p1", "c1", "--inverse"]);
        let m = message_usage(other).unwrap_or_default();
        assert!(m.contains("--inverse"), "message : {m}");
        // `--plan` n'existe pas pour `get-modifications`.
        let plan = parse(&["service", "get-modifications", "p1", "c1", "--plan"]);
        assert!(matches!(plan, Err(NorthError::Usage { .. })));
    }

    #[test]
    fn parse_usage_errors() {
        // exigence: BRIEF-TEST-1
        // `service` seul : sous-commande manquante.
        let m = message_usage(parse(&["service"])).unwrap_or_default();
        assert!(m.contains("sous-commande"), "message : {m}");
        // Sous-commande inconnue : cite le mot fautif.
        let m = message_usage(parse(&["service", "bidule"])).unwrap_or_default();
        assert!(m.contains("bidule"), "message : {m}");
        // `create` sans point, sans `--file`.
        assert!(matches!(
            parse(&["service", "creer"]),
            Err(NorthError::Usage { .. })
        ));
        let m = message_usage(parse(&["service", "creer", "p1"])).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        // Option inconnue : citée par son nom, sa valeur jamais recopiée.
        let m = message_usage(parse(&[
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
        let m = message_usage(parse(&[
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
            message_usage(parse(&["service", "creer", "p1", "--fichier"])).unwrap_or_default();
        assert!(m.contains("--fichier"), "message : {m}");
        // Argument en trop.
        assert!(matches!(
            parse(&["service", "delete", "p1", "c1", "en-trop"]),
            Err(NorthError::Usage { .. })
        ));
        assert!(matches!(
            parse(&["service", "check-sync", "p1", "c1", "en-trop"]),
            Err(NorthError::Usage { .. })
        ));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 32, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn analyse_jamais_de_valeur_d_option_recopiee(value in "zq[a-z0-9]{8,14}") {
            // exigence: BRIEF-TEST-1
            let args = a(&["service", "delete", "p1", "c1", "--bidon", &value]);
            let m = message_usage(parse_arguments_services(&args)).unwrap_or_default();
            prop_assert!(m.contains("--bidon"), "message : {}", m);
            prop_assert!(!m.contains(&value), "valeur recopiée : {}", m);
        }
    }

    // ------------------------------------------------------------------ commandes

    #[tokio::test]
    async fn command_list_services() {
        // exigence: NSO-SERVICE-ACTION-01
        let mut engine = TestEngine::new();
        engine.list = two_services();
        let (code, output, errors) = launch(&["service", "lister"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "point acl-p2\n  a1\npoint vpn-p1\n  v1\n  v2\npaquet casse : erreur : descripteur illisible\npaquet l3vpn : ok\n"
        );
        assert_eq!(errors, "");
        assert_eq!(engine.calls(), vec![Call::Enumerate]);
        // Les options globales de J1 précèdent la commande.
        let (code, avec_globales, _) =
            launch(&["--donnees", "d", "service", "lister"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(avec_globales, output);
        // Aucun point ni paquet : sortie vide, code 0.
        let empty = TestEngine::new();
        let (code, output, errors) = launch(&["service", "lister"], &empty).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!((output.as_str(), errors.as_str()), ("", ""));
    }

    #[tokio::test]
    async fn command_create_service_plan() {
        // exigence: NSO-CLI-CONFIG-03, BRIEF-SIG-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let engine = TestEngine::new();
        let (code, output, errors) = launch(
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
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, NATIVE_TEXT);
        assert_eq!(errors, "");
        // Un seul calcul, aucune application ; le contenu du fichier part tel quel.
        assert_eq!(
            engine.calls(),
            vec![Call::Compute {
                request: ServiceRequest::Create {
                    point: "vpn-p1".to_owned(),
                    data_xml: DATA_V1.to_owned(),
                },
                format: PreviewFormat::Native,
                meta: false,
            }]
        );
        // Sans `--format`, le format est `native` ; `--meta-data` est transmis ; `diff` aussi.
        let engine = TestEngine::new();
        let (code, _, _) = launch(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--plan",
                "--meta-donnees",
            ],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert!(matches!(
            engine.calls().as_slice(),
            [Call::Compute {
                format: PreviewFormat::Native,
                meta: true,
                ..
            }]
        ));
        let engine = TestEngine::new();
        let (_, _, _) = launch(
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
            &engine,
        )
        .await;
        assert!(matches!(
            engine.calls().as_slice(),
            [Call::Compute {
                format: PreviewFormat::Diff,
                ..
            }]
        ));
        assert_eq!(engine.applications_count(), 0);
    }

    #[tokio::test]
    async fn command_create_service_application() {
        // exigence: NSO-SERVICE-DRYRUN-01, BRIEF-SIG-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let engine = TestEngine::new().with_applied_devices(&["r1", "r2"]);
        let (code, output, errors) = launch(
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
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(errors, "");
        // Le plan d'abord, tel quel ; puis la ligne `appliqué : ...` et une ligne par équipement.
        let remains = output.strip_prefix(NATIVE_TEXT).unwrap_or("");
        let lines: Vec<&str> = remains.lines().collect();
        assert_eq!(lines.len(), 3, "sortie : {output}");
        assert!(
            lines[0].starts_with("appliqué : service vpn-p1")
                && lines[0].ends_with("(version 14 ; 2 équipement(s))"),
            "ligne : {}",
            lines[0]
        );
        assert_eq!(lines[1], "r1 : appliqué");
        assert_eq!(lines[2], "r2 : appliqué");
        // Un calcul puis UNE application, avec l'empreinte du plan calculé, le message et l'auteur.
        let request = ServiceRequest::Create {
            point: "vpn-p1".to_owned(),
            data_xml: DATA_V1.to_owned(),
        };
        assert_eq!(
            engine.calls(),
            vec![
                Call::Compute {
                    request: request.clone(),
                    format: PreviewFormat::Native,
                    meta: false,
                },
                Call::Apply {
                    request,
                    fingerprint: Some(fingerprint_test()),
                    message: "m".to_owned(),
                    author: "alice".to_owned(),
                },
            ]
        );
        // Sans `--message` ni `--author` : message vide, auteur par défaut du moteur.
        let engine = TestEngine::new();
        let (code, _, _) = launch(&["service", "creer", "vpn-p1", "--fichier", &f], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert!(matches!(
            engine.calls().last(),
            Some(Call::Apply { message, author, .. })
                if message.is_empty() && author == "operateur-test"
        ));
        // `--fingerprint` remplace celle du plan calculé.
        let engine = TestEngine::new();
        let hex = hex_given();
        let (code, _, _) = launch(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                &f,
                "--empreinte",
                &hex,
            ],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert!(matches!(
            engine.calls().last(),
            Some(Call::Apply { fingerprint, .. }) if *fingerprint == Some(fingerprint_data())
        ));
    }

    #[tokio::test]
    async fn command_application_without_version_nor_device() {
        // exigence: BRIEF-SIG-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let mut engine = TestEngine::new();
        engine.report.version = None;
        let (code, output, _) =
            launch(&["service", "creer", "vpn-p1", "--fichier", &f], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert!(
            output.contains("(aucune version ; 0 équipement(s))"),
            "sortie : {output}"
        );
        assert!(!output.contains(" : appliqué\n"), "sortie : {output}");
    }

    #[tokio::test]
    async fn commande_application_refusee_n_ecrit_pas_appliqué() {
        // exigence: BRIEF-SIG-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let engine = TestEngine::new().with_application_error(|| {
            NorthError::Transaction(Box::new(TxnError::DifferentFingerprint {
                expected_value: fingerprint_data(),
                computed: fingerprint_test(),
            }))
        });
        let (code, output, errors) =
            launch(&["service", "creer", "vpn-p1", "--fichier", &f], &engine).await;
        // Empreinte différente : code 5, rien n'est annoncé comme appliqué, le plan reste affiché.
        assert_eq!(code, ExitCode::ExpiredPlan);
        assert_eq!(output, NATIVE_TEXT);
        assert!(errors.starts_with("erreur : "), "erreurs : {errors}");
        assert!(!output.contains("appliqué"), "sortie : {output}");
    }

    #[tokio::test]
    async fn command_modify_service() {
        // exigence: NSO-CLI-COMMANDE-10
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let engine = TestEngine::new().with_applied_devices(&["r1"]);
        let (code, output, errors) = launch(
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
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(errors, "");
        assert_eq!(
            output,
            format!(
                "{NATIVE_TEXT}appliqué : service vpn-p1 v1 (version 14 ; 1 équipement(s))\nr1 : appliqué\n"
            )
        );
        let request = ServiceRequest::Modify {
            point: "vpn-p1".to_owned(),
            key: "v1".to_owned(),
            data_xml: DATA_V1.to_owned(),
        };
        assert!(matches!(
            engine.calls().as_slice(),
            [
                Call::Compute { request: d1, .. },
                Call::Apply { request: d2, message, .. },
            ] if *d1 == request && *d2 == request && message == "maj"
        ));
        // Avec `--plan` : seul le plan rendu par le moteur est affiché.
        let engine = TestEngine::new();
        let (code, output, _) = launch(
            &[
                "service",
                "modifier",
                "vpn-p1",
                "v1",
                "--fichier",
                &f,
                "--plan",
            ],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, NATIVE_TEXT);
        assert_eq!(engine.applications_count(), 0);
    }

    #[tokio::test]
    async fn command_delete_service() {
        // exigence: NSO-CLI-COMMANDE-10
        let engine = TestEngine::new().with_applied_devices(&["r1", "r2"]);
        let (code, output, errors) =
            launch(&["service", "delete", "vpn-p1", "v1"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(errors, "");
        assert_eq!(
            output,
            format!(
                "{NATIVE_TEXT}appliqué : service vpn-p1 v1 (version 14 ; 2 équipement(s))\nr1 : appliqué\nr2 : appliqué\n"
            )
        );
        let request = ServiceRequest::Delete {
            point: "vpn-p1".to_owned(),
            key: "v1".to_owned(),
        };
        assert!(matches!(
            engine.calls().as_slice(),
            [
                Call::Compute { request: d1, .. },
                Call::Apply { request: d2, .. },
            ] if *d1 == request && *d2 == request
        ));
        // Instance inconnue : code 9, rien sur la sortie standard, aucune application.
        let engine = TestEngine::new().with_error(|| {
            NorthError::Service(Box::new(ServiceError::InstanceUnknown {
                instance: instance(),
            }))
        });
        let (code, output, errors) =
            launch(&["service", "delete", "vpn-p1", "v9"], &engine).await;
        assert_eq!(code, ExitCode::UnknownDevice);
        assert_eq!(output, "");
        assert!(errors.starts_with("erreur : "), "erreurs : {errors}");
        assert_eq!(engine.applications_count(), 0);
    }

    #[tokio::test]
    async fn command_redeploy_service() {
        // exigence: NSO-SERVICE-REDEPLOY-04, NSO-SERVICE-REDEPLOY-06
        let engine = TestEngine::new().with_applied_devices(&["r1"]);
        let (code, output, errors) = launch(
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
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(errors, "");
        assert_eq!(
            output,
            format!(
                "{NATIVE_TEXT}appliqué : service vpn-p1 v1 (version 14 ; 1 équipement(s))\nr1 : appliqué\n"
            )
        );
        let request = ServiceRequest::Redeploy {
            point: "vpn-p1".to_owned(),
            key: "v1".to_owned(),
        };
        assert_eq!(
            engine.calls(),
            vec![
                Call::Compute {
                    request: request.clone(),
                    format: PreviewFormat::Native,
                    meta: false,
                },
                Call::Apply {
                    request: request.clone(),
                    fingerprint: Some(fingerprint_test()),
                    message: "relance".to_owned(),
                    author: "bob".to_owned(),
                },
            ]
        );
        // Avec `--plan` : calcul seul (format demandé), aucune application.
        let engine = TestEngine::new();
        let (code, output, _) = launch(
            &[
                "service",
                "re-deploy",
                "vpn-p1",
                "v1",
                "--plan",
                "--format",
                "xml",
            ],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, NATIVE_TEXT);
        assert_eq!(
            engine.calls(),
            vec![Call::Compute {
                request: request.clone(),
                format: PreviewFormat::Xml,
                meta: false,
            }]
        );
        // Plan vide (rien à faire) : la ligne de J1, aucune application, avec ou sans `--plan`.
        for args in [
            vec!["service", "re-deploy", "vpn-p1", "v1"],
            vec!["service", "re-deploy", "vpn-p1", "v1", "--plan"],
        ] {
            let mut engine = TestEngine::new();
            engine.project = ServiceProject {
                text: "aucun changement\n".to_owned(),
                fingerprint: None,
                empty: true,
                memory_modified: false,
            };
            let (code, output, errors) = launch(&args, &engine).await;
            assert_eq!(code, ExitCode::Success, "{args:?}");
            assert_eq!(
                output, "aucun changement : rien n'a été envoyé\n",
                "{args:?}"
            );
            assert_eq!(errors, "");
            assert_eq!(engine.applications_count(), 0, "{args:?}");
        }
        // Plan vide mais mémoire de service modifiée : le plan est affiché et l'application a lieu.
        let mut engine = TestEngine::new();
        engine.project = ServiceProject {
            text: "aucun changement\n".to_owned(),
            fingerprint: None,
            empty: true,
            memory_modified: true,
        };
        let (code, output, _) = launch(&["service", "re-deploy", "vpn-p1", "v1"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert!(
            output.starts_with("aucun changement\n"),
            "sortie : {output}"
        );
        assert_eq!(engine.applications_count(), 1);
    }

    #[tokio::test]
    async fn command_verify_sync_in_phase() {
        // exigence: NSO-SERVICE-CHECKSYNC-02
        let engine = TestEngine::new();
        let (code, output, errors) =
            launch(&["service", "check-sync", "vpn-p1", "v1"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, "synchronise\n");
        assert_eq!(errors, "");
        assert_eq!(
            engine.calls(),
            vec![Call::Sync {
                point: "vpn-p1".to_owned(),
                key: "v1".to_owned(),
            }]
        );
    }

    #[tokio::test]
    async fn command_verify_sync_drift() {
        // exigence: NSO-SERVICE-CHECKSYNC-04
        let mut engine = TestEngine::new();
        // Écarts rendus dans le désordre : la commande les trie par (équipement, texte du chemin).
        engine.sync = ServiceSyncState::NotSynced {
            drifts: vec![
                ServiceDrift {
                    device: "r2".to_owned(),
                    path: path_or_root(DESC_ROOT),
                    expected: Some("x".to_owned()),
                    found: None,
                },
                ServiceDrift {
                    device: "r1".to_owned(),
                    path: path_or_root(MTU_ETH0),
                    expected: Some("9000".to_owned()),
                    found: Some("1500".to_owned()),
                },
                ServiceDrift {
                    device: "r1".to_owned(),
                    path: path_or_root(DESC_ROOT),
                    expected: None,
                    found: Some("presente".to_owned()),
                },
            ],
        };
        let (code, output, errors) =
            launch(&["service", "check-sync", "vpn-p1", "v1"], &engine).await;
        // Écart : code 1, détail sur la sortie standard.
        assert_eq!(code, ExitCode::Drift);
        assert_eq!(
            output,
            "ecart\nr1  /ex-conf:conf/description  attendu absent  trouvé presente\nr1  /ex-conf:conf/interface[nom='eth0']/mtu  attendu 9000  trouvé 1500\nr2  /ex-conf:conf/description  attendu x  trouvé absent\n"
        );
        assert_eq!(errors, "");
    }

    #[tokio::test]
    async fn command_get_changes() {
        // exigence: NSO-SERVICE-GETMODS-01, NSO-SERVICE-GETMODS-02, NSO-SERVICE-GETMODS-04
        let engine = TestEngine::new();
        let (code, output, errors) =
            launch(&["service", "get-modifications", "vpn-p1", "v1"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, modifications_text(false, FormatModifications::Cli));
        assert_eq!(errors, "");
        let (code, inverse, _) = launch(
            &["service", "get-modifications", "vpn-p1", "v1", "--inverse"],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(inverse, modifications_text(true, FormatModifications::Cli));
        let (code, xml, _) = launch(
            &[
                "service",
                "get-modifications",
                "vpn-p1",
                "v1",
                "--inverse",
                "--format",
                "xml",
            ],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(xml, modifications_text(true, FormatModifications::Xml));
        let (_, xml_direct, _) = launch(
            &[
                "service",
                "get-modifications",
                "vpn-p1",
                "v1",
                "--format",
                "xml",
            ],
            &engine,
        )
        .await;
        assert_eq!(xml_direct, modifications_text(false, FormatModifications::Xml));
        // Chaque appel transmet le point, la clé, `inverse` et le format.
        assert_eq!(
            engine.calls(),
            vec![
                Call::Modifications {
                    point: "vpn-p1".to_owned(),
                    key: "v1".to_owned(),
                    inverse: false,
                    format: FormatModifications::Cli,
                },
                Call::Modifications {
                    point: "vpn-p1".to_owned(),
                    key: "v1".to_owned(),
                    inverse: true,
                    format: FormatModifications::Cli,
                },
                Call::Modifications {
                    point: "vpn-p1".to_owned(),
                    key: "v1".to_owned(),
                    inverse: true,
                    format: FormatModifications::Xml,
                },
                Call::Modifications {
                    point: "vpn-p1".to_owned(),
                    key: "v1".to_owned(),
                    inverse: false,
                    format: FormatModifications::Xml,
                },
            ]
        );
    }

    #[tokio::test]
    async fn command_data_invalid_code_seven() {
        // exigence: BRIEF-TEST-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        // Erreur de template : la position est dans le message, code 7 (jamais 1).
        let engine = TestEngine::new().with_error(|| {
            NorthError::Service(Box::new(ServiceError::Template(Box::new(
                TemplateError::UnknownInstruction {
                    position: position(),
                    name: "frobnicate".to_owned(),
                },
            ))))
        });
        let (code, output, errors) = launch(
            &["service", "modifier", "vpn-p1", "v1", "--fichier", &f],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::ValidationDenied);
        assert_ne!(code, ExitCode::Drift);
        assert_eq!(output, "");
        assert!(errors.contains("t.xml:12:7"), "erreurs : {errors}");
        assert_eq!(engine.applications_count(), 0);
        // Donnée invalide : le chemin fautif est dans le message, code 7.
        let engine = TestEngine::new().with_error(|| {
            NorthError::Service(Box::new(ServiceError::Data(Box::new(
                DataError::UnknownPath {
                    path: path_or_root("/ex-conf:conf/inconnu"),
                },
            ))))
        });
        let (code, output, errors) =
            launch(&["service", "creer", "vpn-p1", "--fichier", &f], &engine).await;
        assert_eq!(code, ExitCode::ValidationDenied);
        assert_eq!(output, "");
        assert!(errors.contains("inconnu"), "erreurs : {errors}");
        assert!(errors.starts_with("erreur : "), "erreurs : {errors}");
    }

    /// Les 16 variantes d'`ServiceError`, avec le code attendu (contrat §9.4).
    fn number_error(n: usize) -> Option<(&'static str, NorthError, u8)> {
        let service = |e: ServiceError| NorthError::Service(Box::new(e));
        Some(match n {
            0 => (
                "Template",
                service(ServiceError::Template(Box::new(
                    TemplateError::UnknownInstruction {
                        position: position(),
                        name: "x".to_owned(),
                    },
                ))),
                7,
            ),
            1 => (
                "PointServiceInconnu",
                service(ServiceError::UnknownServicePoint {
                    point: "vpn-p1".to_owned(),
                }),
                9,
            ),
            2 => (
                "PointServiceDejaEnregistre",
                service(ServiceError::ServicePointAlreadyRecorded {
                    point: "vpn-p1".to_owned(),
                }),
                2,
            ),
            3 => (
                "InstanceInconnue",
                service(ServiceError::InstanceUnknown {
                    instance: instance(),
                }),
                9,
            ),
            4 => (
                "InstanceDejaExistante",
                service(ServiceError::InstanceAlreadyExisting {
                    instance: instance(),
                }),
                9,
            ),
            5 => (
                "ConflitOperations",
                service(ServiceError::OperationsConflict {
                    instance: instance(),
                }),
                2,
            ),
            6 => (
                "Donnees",
                service(ServiceError::Data(Box::new(
                    DataError::UnknownPath {
                        path: path_or_root("/ex-conf:conf/inconnu"),
                    },
                ))),
                7,
            ),
            7 => (
                "Transaction",
                service(ServiceError::Transaction(Box::new(
                    TxnError::EmptyTransaction,
                ))),
                exit_code_transaction(&TxnError::EmptyTransaction).value(),
            ),
            8 => (
                "MemoireCorrompue",
                service(ServiceError::CorruptedMemory {
                    reason: "en-tête illisible".to_owned(),
                }),
                6,
            ),
            9 => (
                "SchemaEquipementAbsent",
                service(ServiceError::AbsentDeviceSchema {
                    device: "r1".to_owned(),
                }),
                8,
            ),
            10 => (
                "RappelEchoue",
                service(ServiceError::CallbackFailed {
                    point: "vpn-p1".to_owned(),
                    reason: "refus".to_owned(),
                }),
                7,
            ),
            11 => (
                "FormatIndisponible",
                service(ServiceError::UnavailableFormat {
                    format: PreviewFormat::Native,
                }),
                2,
            ),
            12 => (
                "StockageMemoire",
                service(ServiceError::MemoryStorage {
                    reason: "disque plein".to_owned(),
                }),
                6,
            ),
            13 => (
                "LimiteDepassee",
                service(ServiceError::LimitExceeded {
                    limit: TemplateLimit::Effects,
                }),
                7,
            ),
            14 => (
                "EquipementInvalide",
                service(ServiceError::InvalidDevice {
                    device: "r?".to_owned(),
                    reason: "nom".to_owned(),
                }),
                2,
            ),
            15 => (
                "ConflitService",
                service(ServiceError::ServiceConflict {
                    element: "service vpn-p1 v1".to_owned(),
                }),
                5,
            ),
            _ => return None,
        })
    }

    #[tokio::test]
    async fn service_error_exit_codes() {
        // exigence: BRIEF-TEST-1, BRIEF-PROD-9
        let mut views = 0;
        for n in 0..16 {
            let Some((name, _, expected)) = number_error(n) else {
                continue;
            };
            views += 1;
            // Le moteur de test rend l'erreur ; la commande doit la ranger sur la sortie d'erreur et
            // sortir avec le code du contrat (§9.4), pour une commande qui calcule comme pour `list_entries`.
            let engine = TestEngine::new()
                .with_error(move || number_error(n).map(|t| t.1).unwrap_or_else(not_expected));
            let (code, output, errors) = launch(&["service", "lister"], &engine).await;
            assert_eq!(code.value(), expected, "variante {name} (lister)");
            assert_eq!(output, "", "variante {name}");
            assert!(
                errors.starts_with("erreur : "),
                "variante {name} : {errors}"
            );
            let engine = TestEngine::new()
                .with_error(move || number_error(n).map(|t| t.1).unwrap_or_else(not_expected));
            let (code, output, _) =
                launch(&["service", "delete", "vpn-p1", "v1", "--plan"], &engine).await;
            assert_eq!(code.value(), expected, "variante {name} (delete)");
            assert_eq!(output, "", "variante {name}");
        }
        assert_eq!(views, 16);
        assert!(number_error(16).is_none());
        // `Transaction(e)` : le code de la table de `nos-txn` pour `e` (plan périmé : 5).
        let engine = TestEngine::new().with_error(|| {
            NorthError::Service(Box::new(ServiceError::Transaction(Box::new(
                TxnError::DifferentFingerprint {
                    expected_value: fingerprint_data(),
                    computed: fingerprint_test(),
                },
            ))))
        });
        let (code, _, _) = launch(&["service", "lister"], &engine).await;
        assert_eq!(code, ExitCode::ExpiredPlan);
        // Erreur de lecture du fichier d'instance : `Io`, code 2.
        let engine = TestEngine::new();
        let (code, _, _) = launch(
            &[
                "service",
                "creer",
                "vpn-p1",
                "--fichier",
                "/nos/inexistant/f.xml",
            ],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Usage);
    }

    #[tokio::test]
    async fn file_and_key_errors() {
        // exigence: NSO-CLI-COMMANDE-10
        let folder = Folder::new().unwrap();
        // Fichier illisible : `Io` (code 2), jamais de contenu, aucun appel au moteur.
        let absent = path_text(&folder.path.join("absent.xml"));
        let engine = TestEngine::new();
        let (code, output, errors) = launch(
            &["service", "creer", "vpn-p1", "--fichier", &absent],
            &engine,
        )
        .await;
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(output, "");
        assert!(errors.starts_with("erreur : "), "erreurs : {errors}");
        assert!(errors.contains("absent.xml"), "erreurs : {errors}");
        assert_eq!(engine.calls(), Vec::<Call>::new());
        // Les trois cas du contrat §9.2 rendus par le moteur.
        let f = path_text(&folder.write("v2.xml", DATA_V1).unwrap());
        let case: [ErrorCase; 3] = [
            (
                "cle",
                || usage("la clé du fichier ne correspond pas à c1"),
                2,
                "la clé du fichier ne correspond pas",
            ),
            (
                "xml",
                || {
                    NorthError::Service(Box::new(ServiceError::Data(Box::new(
                        DataError::UnknownPath {
                            path: path_or_root("/vpn:autre"),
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
        for (name, factory, expected, extracted) in case {
            let engine = TestEngine::new().with_error(factory);
            let (code, output, errors) = launch(
                &["service", "modifier", "vpn-p1", "c1", "--fichier", &f],
                &engine,
            )
            .await;
            assert_eq!(code.value(), expected, "cas {name}");
            assert_eq!(output, "", "cas {name}");
            assert!(errors.starts_with("erreur : "), "cas {name} : {errors}");
            assert!(errors.contains(extracted), "cas {name} : {errors}");
            // Les données du fichier ne sont jamais recopiées.
            assert!(!errors.contains("<endpoint>"), "cas {name} : {errors}");
            assert_eq!(engine.applications_count(), 0, "cas {name}");
        }
    }

    #[tokio::test]
    async fn command_error_template_cites_position() {
        // exigence: NSO-CLI-COMMANDE-10
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let engine = TestEngine::new().with_error(|| {
            NorthError::Service(Box::new(ServiceError::Template(Box::new(
                TemplateError::UnknownInstruction {
                    position: position(),
                    name: "frobnicate".to_owned(),
                },
            ))))
        });
        let (code, output, errors) =
            launch(&["service", "creer", "vpn-p1", "--fichier", &f], &engine).await;
        assert_eq!(code, ExitCode::ValidationDenied);
        assert_eq!(output, "");
        assert!(errors.contains("t.xml:12:7"), "erreurs : {errors}");
        assert!(errors.contains("frobnicate"), "erreurs : {errors}");
        assert!(errors.starts_with("erreur : "), "erreurs : {errors}");
    }

    #[tokio::test]
    async fn command_output_deterministic() {
        // exigence: BRIEF-TEST-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let mut engine = TestEngine::new().with_applied_devices(&["r1", "r2"]);
        engine.list = two_services();
        engine.sync = ServiceSyncState::NotSynced {
            drifts: vec![ServiceDrift {
                device: "r1".to_owned(),
                path: path_or_root(MTU_ETH0),
                expected: Some("9000".to_owned()),
                found: None,
            }],
        };
        let commands: [Vec<String>; 5] = [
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
        for args in &commands {
            let (code1, sortie1, erreurs1) = launch_bytes(args, &engine).await;
            let (code2, sortie2, erreurs2) = launch_bytes(args, &engine).await;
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
    async fn command_errors_on_error_output() {
        // exigence: BRIEF-TEST-1
        let folder = Folder::new().unwrap();
        let f = path_text(&folder.write("v1.xml", DATA_V1).unwrap());
        let commands: [Vec<String>; 6] = [
            a(&["service", "lister"]),
            a(&["service", "creer", "vpn-p1", "--fichier", &f, "--plan"]),
            a(&["service", "delete", "vpn-p1", "v1"]),
            a(&["service", "re-deploy", "vpn-p1", "v1"]),
            a(&["service", "check-sync", "vpn-p1", "v1"]),
            a(&["service", "get-modifications", "vpn-p1", "v1"]),
        ];
        for args in &commands {
            let engine = TestEngine::new().with_error(|| {
                NorthError::Service(Box::new(ServiceError::InstanceUnknown {
                    instance: instance(),
                }))
            });
            let (code, output, errors) = launch_bytes(args, &engine).await;
            assert_eq!(code, ExitCode::UnknownDevice, "{args:?}");
            assert!(output.is_empty(), "{args:?} : sortie standard non vide");
            let text = String::from_utf8_lossy(&errors).into_owned();
            assert!(text.starts_with("erreur : "), "{args:?} : {text}");
            assert!(text.ends_with('\n'), "{args:?} : {text}");
            assert!(!text.contains('\u{1b}'), "{args:?} : {text}");
            assert_eq!(engine.applications_count(), 0, "{args:?}");
        }
        // Erreur d'usage : même chemin.
        let engine = TestEngine::new();
        let (code, output, errors) = launch(&["service", "bidule"], &engine).await;
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(output, "");
        assert!(
            errors.starts_with("erreur : ") && errors.contains("bidule"),
            "{errors}"
        );
        assert_eq!(engine.calls(), Vec::<Call>::new());
    }

    #[tokio::test]
    async fn help_lists_service_commands() {
        // exigence: NSO-CLI-COMMANDE-10
        // Le branchement de `nos-server` : `service` et l'aide vont à `execute_services`.
        for args in [
            vec!["service", "lister"],
            vec!["aide"],
            vec!["--help"],
            vec!["-h"],
            vec!["--donnees", "d", "aide"],
        ] {
            assert!(is_service_command(&a(&args)), "{args:?}");
        }
        for args in [
            vec!["equipements"],
            vec!["transaction", "appliquer"],
            vec!["retour"],
        ] {
            assert!(!is_service_command(&a(&args)), "{args:?}");
        }
        let engine = TestEngine::new();
        let (code, output, errors) = launch(&["aide"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(errors, "");
        // L'aide de J3 est celle de J2, suivie de `Commandes J3 :` et des sept lignes du contrat.
        assert_eq!(output, help_services());
        assert!(
            output.starts_with(&help_j2()),
            "l'aide de J2 doit venir d'abord"
        );
        let remains = output.strip_prefix(&help_j2()).unwrap_or("");
        assert!(remains.contains("Commandes J3 :"), "reste : {remains}");
        let seven = [
            "nos-server [globales] service lister",
            "nos-server [globales] service creer <point> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service modifier <point> <cle> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service delete <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service re-deploy <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service check-sync <point> <cle>",
            "nos-server [globales] service get-modifications <point> <cle> [--inverse] [--format cli|xml]",
        ];
        let after_title = remains.split("Commandes J3 :").nth(1).unwrap_or("");
        for line in seven {
            assert!(
                after_title.lines().any(|l| l.trim() == line),
                "ligne manquante : {line}"
            );
        }
        // `--help` et `-h` rendent la même aide ; les commandes de J1 y restent.
        for option in ["--help", "-h"] {
            let (code, other, _) = launch(&[option], &engine).await;
            assert_eq!(code, ExitCode::Success, "{option}");
            assert_eq!(other, output, "{option}");
        }
        assert!(output.contains("equipement"));
        assert!(output.contains(help().lines().next().unwrap_or("")));
        assert_eq!(engine.calls(), Vec::<Call>::new());
    }

    #[tokio::test]
    async fn no_regression_commands_j1() {
        // exigence: BRIEF-PROD-9
        let id = |n: &str| DeviceId::new(n).unwrap();
        let eq = |name: &str, host: &str, port: u16, profile: &str| Device {
            id: id(name),
            host: host.to_owned(),
            port,
            profile: profile.to_owned(),
            identifiers: CredentialsSource::Environment {
                user: "NOS_TEST_U".to_owned(),
                password: "NOS_TEST_P".to_owned(),
            },
            fingerprint_host: "SHA256:test".to_owned(),
            capabilities: Vec::new(),
        };
        let mut engine = TestEngine::new();
        engine.devices = vec![
            eq("r1", "192.0.2.10", 830, "nokia-sros"),
            eq("r2", "2001:db8::2", 2022, "netopeer2"),
        ];
        engine.commits = vec![
            CommitSummary {
                number_value: CommitNumber(1),
                author: "alice".to_owned(),
                timestamp: Timestamp(1_700_000_000_000),
                message: "ajout r1".to_owned(),
                devices: vec![id("r1")],
            },
            CommitSummary {
                number_value: CommitNumber(2),
                author: "bob".to_owned(),
                timestamp: Timestamp(1_700_000_000_000),
                message: "ajout r2".to_owned(),
                devices: vec![id("r2")],
            },
        ];
        let expected = "r1  192.0.2.10:830  nokia-sros\nr2  [2001:db8::2]:2022  netopeer2\n";
        let (code, output, errors) = launch(&["equipements"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, expected);
        assert_eq!(errors, "");
        let (_, synonyme, _) = launch(&["equipement", "lister"], &engine).await;
        assert_eq!(synonyme, expected);
        let (_, avec_globales, _) = launch(&["--donnees", "d", "equipements"], &engine).await;
        assert_eq!(avec_globales, expected);
        // `remove` : une ligne, le numéro de commit du moteur.
        let (code, output, _) = launch(&["equipement", "r1", "retirer"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, "r1 : retiré (commit 7)\n");
        // `history_log --device r1` ne montre que les commits qui touchent r1.
        let (code, output, _) = launch(&["historique", "--equipement", "r1"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, "1  2023-11-14T22:13:20Z  alice  r1  ajout r1\n");
        // Erreurs d'usage de J1 : code 2, sur la sortie d'erreur.
        let (code, output, errors) = launch(&["equipement"], &engine).await;
        assert_eq!(code, ExitCode::Usage);
        assert_eq!(output, "");
        assert!(errors.starts_with("erreur : "), "erreurs : {errors}");
        let (code, _, errors) = launch(&["commande-qui-n-existe-pas"], &engine).await;
        assert_eq!(code, ExitCode::Usage);
        assert!(
            errors.contains("commande-qui-n-existe-pas"),
            "erreurs : {errors}"
        );
        // Aucune commande de J1 n'appelle le moteur de services.
        assert_eq!(engine.calls(), Vec::<Call>::new());
        assert_eq!(engine.computations_count(), 0);
    }
}
