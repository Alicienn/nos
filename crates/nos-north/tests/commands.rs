//! Tests d'acceptation verrouillés (WP125T) : interface en ligne de commande simple de J1.
//!
//! Écrits contre le contrat WP107 (`commands.rs`, `errors.rs`) et le simulateur `nos-testkit`,
//! joint par SSH. Les commandes passent par `execute` (arguments, sortie standard et sortie d'erreur
//! en paramètres), sans lancer de processus, sur un magasin en mémoire. Le `Engine` des tests est
//! assemblé ici avec les modules `nos-store`, `nos-devices`, `nos-txn` et `nos-connect` (le vrai
//! assemblage est celui de `nos-server`, WP127). Le module YANG de test est écrit dans ce fichier et
//! servi par `get-schema`.
//!
//! Identifiants : l'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`). Le simulateur accepte
//! donc, comme utilisateur et mot de passe, les **valeurs** de deux variables d'environnement déjà
//! présentes ; la fiche de l'équipement ne porte que leurs noms. Aucun secret n'est écrit dans ce
//! fichier.
//!
//! Les tests de la table des codes de sortie (`TxnError` -> code, `DeviceError` -> code) sont
//! verts dès le squelette (`errors.rs` est complet) : `rouge.sh` les rejetterait, ils ne sont donc
//! pas dans ce fichier.
//!
//! Choix de lecture (rien de non promis n'est figé) : les textes libres sont comparés par sous-chaînes
//! (sauf le natif du plan, identique aux octets) ; aucun test ne suppose une version `n + 1`.

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::future::Future;
    use std::hash::{BuildHasher, Hasher};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{
        Connector, NetconfConnector, ExchangeObserver, DeviceSession,
    };
    use nos_connect::netconf_transport::SshTarget;
    use nos_connect::profile::DeviceProfile;
    use nos_connect::schemas::CacheSchemas;
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::diff::Difference;
    use nos_devices::drifts::{DriftReport, verify_drifts as verifier_ecarts_equipement};
    use nos_devices::errors::DeviceError;
    use nos_devices::inventory::{Device, Inventory};
    use nos_devices::sync::{
        SyncReport, load_models as charger_modeles_equipement,
        sync_from as synchroniser_depuis_equipement,
    };
    use nos_north::commands::{ExitCode, Command, Engine, help, parse_arguments, execute};
    use nos_north::errors::NorthError;
    use nos_store::errors::StorageError;
    use nos_store::history_log::{DetailCommit, LogFilter, CommitSummary};
    use nos_store::engine::{
        DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    };
    use nos_testkit::sim_behaviors::{Trigger, Effect, Failure, Repetition};
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, ConfigSimulator, LogMessage, ModuleYang,
        SimulatorHandle, Direction, Simulator,
    };
    use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, TagError};
    use nos_txn::application::OptionsApplication;
    use nos_txn::application::{ApplicationReport, apply_plan as appliquer_plan_equipement};
    use nos_txn::errors::{EffectOnDevice, TxnError};
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan, prepare_plan};
    use nos_txn::tracked::{
        COMMIT_SCOPE, SEND_SCOPE, IdTransaction, UnfinishedTransaction,
        close_transactions_unfinished, start_message, failure_message, unfinished_transactions,
    };
    use nos_yang::context::YangContext;

    const NS: &str = "urn:example:conf";
    const MODULE: &str = "ex-conf";
    const PROFILE_NAME: &str = "profil-cli-test";
    const DESC_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/description";
    const ETH1: &str = "/ex-conf:conf/interface[nom='eth1']";
    const ETH1_ABSENT: &str = "/ex-conf:conf/interface[nom='zz']";

    const YANG: &str = r#"module ex-conf {
  yang-version 1.1;
  namespace "urn:example:conf";
  prefix ex;
  revision 2024-01-01;

  container conf {
    leaf description { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#;

    // ------------------------------------------------------------------ aides : données

    fn random() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    fn leaf(name: &str, value: &str) -> NodeXml {
        NodeXml::element(Some(NS), name).with_text(value)
    }

    fn interface(name: &str, description: &str, mtu: Option<&str>) -> NodeXml {
        let mut n = NodeXml::element(Some(NS), "interface")
            .with_child(leaf("nom", name))
            .with_child(leaf("description", description));
        if let Some(m) = mtu {
            n = n.with_child(leaf("mtu", m));
        }
        n
    }

    /// `<data>` : la description de `eth0` est le paramètre ; le reste est fixe.
    fn config_sim(description_eth0: &str) -> NodeXml {
        NodeXml::element(Some(NS_NETCONF_BASE), "data").with_child(
            NodeXml::element(Some(NS), "conf")
                .with_child(leaf("description", "initiale"))
                .with_child(interface("eth0", description_eth0, Some("1500")))
                .with_child(interface("eth1", "autre", None)),
        )
    }

    fn a(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

    fn set(path: &str, value: &str) -> String {
        format!("{path}={value}")
    }

    /// Premier nombre qui suit un mot donné (le dernier mot qui est suivi de chiffres).
    fn count_after(text: &str, word: &str) -> Option<u64> {
        let mut found = None;
        for (i, _) in text.match_indices(word) {
            let remains = &text[i + word.len()..];
            let digits: String = remains.chars().take_while(char::is_ascii_digit).collect();
            if let Ok(n) = digits.parse::<u64>() {
                found = Some(n);
            }
        }
        found
    }

    /// Valeur d'un champ `préfixed value` sur une ligne de la sortie (`fingerprint : ...`).
    fn field(text: &str, path_prefix: &str) -> Option<String> {
        text
            .lines()
            .find_map(|l| l.strip_prefix(path_prefix).map(|s| s.trim().to_owned()))
    }

    /// Numéros de commit des lignes de `history_log`, dans l'ordre d'affichage.
    fn number_list(output: &str) -> Vec<u64> {
        output
            .lines()
            .filter_map(|l| l.split("  ").next().and_then(|n| n.trim().parse().ok()))
            .collect()
    }

    // ------------------------------------------------------------------ aides : banc

    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// (variable utilisateur, valeur) et (variable mot de passe, valeur) : des variables présentes.
    fn two_variables() -> ((String, String), (String, String)) {
        let choose = |candidates: &[&str]| -> (String, String) {
            for name in candidates {
                if let Ok(v) = std::env::var(name)
                    && v.len() >= 4
                {
                    return ((*name).to_owned(), v);
                }
            }
            panic!("aucune variable d'environnement parmi {candidates:?}");
        };
        (
            choose(&["USER", "LOGNAME", "USERNAME"]),
            choose(&["PATH", "HOME", "PWD"]),
        )
    }

    fn yaml_profile(response_s: u32) -> String {
        format!(
            r#"name: {PROFILE_NAME}
brand: exemple
model: simulateur
family: test
support_level: simulateur
recognition:
  - "urn:ietf:params:netconf:base:1.1"
modules:
  source: get-schema
  departure: ["{MODULE}"]
target_datastore: candidate
read_filters:
  - '<conf xmlns="{NS}"/>'
timeouts:
  connection_s: 5
  response_s: {response_s}
defaults_mode: explicit
"#
        )
    }

    /// Connecteur qui compte les ouvertures de session.
    struct AccountConnector {
        internal: NetconfConnector,
        counter: Arc<AtomicUsize>,
    }

    impl Connector for AccountConnector {
        type Session = <NetconfConnector as Connector>::Session;

        fn open(
            &self,
            target: &SshTarget,
            observer: Option<Arc<dyn ExchangeObserver>>,
        ) -> impl Future<Output = Result<Self::Session, ConnectionError>> + Send {
            self.counter.fetch_add(1, Ordering::SeqCst);
            self.internal.open(target, observer)
        }
    }

    fn ee(e: DeviceError) -> NorthError {
        NorthError::Device(Box::new(e))
    }

    fn and(e: TxnError) -> NorthError {
        NorthError::Transaction(Box::new(e))
    }

    fn es(e: StorageError) -> NorthError {
        NorthError::Storage(Box::new(e))
    }

    /// Le `Engine` des tests : les vrais modules, un simulateur en face.
    struct BenchEngine {
        store: Store,
        connector: AccountConnector,
        profile: DeviceProfile,
        folder_cache: PathBuf,
        schema: Mutex<Option<Arc<YangContext>>>,
        clock: AtomicU64,
    }

    impl BenchEngine {
        fn now(&self) -> Timestamp {
            Timestamp(1_700_000_000_000 + 1_000 * self.clock.fetch_add(1, Ordering::SeqCst))
        }

        fn schema_load(&self) -> Option<Arc<YangContext>> {
            self.schema.lock().ok().and_then(|g| g.clone())
        }

        fn device(&self, id: &DeviceId) -> Result<Device, NorthError> {
            Inventory::on(&self.store)
                .obtain(id)
                .map_err(ee)?
                .ok_or_else(|| ee(DeviceError::UnknownDevice { id: id.clone() }))
        }

        fn connection(id: &DeviceId, e: ConnectionError) -> NorthError {
            ee(DeviceError::from_connection(id.clone(), e))
        }

        async fn schema_or_load(
            &self,
            id: &DeviceId,
            author: &str,
        ) -> Result<Arc<YangContext>, NorthError> {
            match self.schema_load() {
                Some(s) => Ok(s),
                None => self.load_models(id, author).await,
            }
        }

        fn version_config(&self, id: &DeviceId) -> Option<CommitNumber> {
            let schema = self.schema_load()?;
            self.store
                .read_config(id, &schema)
                .ok()
                .flatten()
                .map(|c| c.version)
        }

        /// Écrit un commit-marqueur de transaction (sans changement de config), comme `nos-txn`.
        fn write_marker(&self, id: &DeviceId, message: String) {
            let schema = self.schema_load().expect("modèles chargés");
            self.store
                .validate_commit(NewCommit {
                    author: "testeur".to_owned(),
                    message,
                    timestamp: self.now(),
                    changes: vec![DeviceChange::Config {
                        device: id.clone(),
                        base: self.version_config(id),
                        difference: Difference::empty(schema),
                    }],
                })
                .expect("commit-marqueur");
        }

        fn mark_start(&self, id: &DeviceId, n: u64) {
            let tx = IdTransaction::from_value(n);
            let fingerprint = PlanFingerprint::from_bytes([n as u8; 32]);
            self.write_marker(id, start_message(tx, id, &fingerprint));
        }

        fn mark_failure(&self, id: &DeviceId, n: u64, effect: EffectOnDevice) {
            self.mark_start(id, n);
            self.write_marker(id, failure_message(IdTransaction::from_value(n), effect));
        }
    }

    impl Engine for BenchEngine {
        fn author_by_default(&self) -> String {
            "testeur".to_owned()
        }

        async fn list_devices(&self) -> Result<Vec<Device>, NorthError> {
            Inventory::on(&self.store).list_entries().map_err(ee)
        }

        async fn add_device(
            &self,
            device: Device,
            author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Inventory::on(&self.store)
                .add(
                    device,
                    std::slice::from_ref(&self.profile.name),
                    author,
                    self.now(),
                )
                .map_err(ee)
        }

        async fn remove_device(
            &self,
            id: &DeviceId,
            author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Inventory::on(&self.store)
                .remove(id, author, self.now())
                .map_err(ee)
        }

        async fn load_models(
            &self,
            id: &DeviceId,
            author: &str,
        ) -> Result<Arc<YangContext>, NorthError> {
            let eq = self.device(id)?;
            let target = Inventory::ssh_target(&eq).map_err(ee)?;
            let mut session = self
                .connector
                .open(&target, None)
                .await
                .map_err(|e| Self::connection(id, e))?;
            let mut cache = CacheSchemas::new(self.folder_cache.clone())
                .map_err(|e| Self::connection(id, e))?;
            let schema =
                charger_modeles_equipement(id, &mut session, &self.profile, &mut cache).await;
            let capabilities = session.capabilities().all_of_them.clone();
            let _ = session.close().await;
            let schema = schema.map_err(ee)?;
            Inventory::on(&self.store)
                .memorize_capabilities(id, &capabilities, author, self.now())
                .map_err(ee)?;
            if let Ok(mut g) = self.schema.lock() {
                *g = Some(Arc::clone(&schema));
            }
            Ok(schema)
        }

        async fn models(&self, id: &DeviceId) -> Result<Arc<YangContext>, NorthError> {
            self.schema_load().ok_or_else(|| {
                ee(DeviceError::IncompatibleProfile {
                    device: id.clone(),
                    reason: "modèles non chargés : lancer sync-from ou charger-modeles".to_owned(),
                })
            })
        }

        async fn sync_from(
            &self,
            id: &DeviceId,
            author: &str,
        ) -> Result<SyncReport, NorthError> {
            let eq = self.device(id)?;
            let schema = self.schema_or_load(id, author).await?;
            synchroniser_depuis_equipement(
                &self.connector,
                &eq,
                None,
                &schema,
                &self.store,
                author,
                self.now(),
            )
            .await
            .map_err(ee)
        }

        async fn close_transactions(
            &self,
            id: &DeviceId,
            author: &str,
            reason: &str,
        ) -> Result<Vec<CommitNumber>, NorthError> {
            close_transactions_unfinished(&self.store, id, author, self.now(), reason)
                .map_err(and)
        }

        async fn transactions_to_resolve(
            &self,
            id: &DeviceId,
        ) -> Result<Vec<UnfinishedTransaction>, NorthError> {
            unfinished_transactions(&self.store, Some(id)).map_err(and)
        }

        async fn verify_drifts(&self, id: &DeviceId) -> Result<DriftReport, NorthError> {
            let eq = self.device(id)?;
            let schema = self.schema_or_load(id, "testeur").await?;
            verifier_ecarts_equipement(&self.connector, &eq, None, &schema, &self.store)
                .await
                .map_err(ee)
        }

        async fn read_config(
            &self,
            id: &DeviceId,
            version: Option<CommitNumber>,
        ) -> Result<Option<DataTree>, NorthError> {
            let schema = self.models(id).await?;
            match version {
                None => Ok(self
                    .store
                    .read_config(id, &schema)
                    .map_err(es)?
                    .map(|c| c.tree)),
                Some(n) => self.store.read_version(id, n, &schema).map_err(es),
            }
        }

        async fn compute_plan(
            &self,
            id: &DeviceId,
            target: ModificationTarget,
        ) -> Result<Plan, NorthError> {
            let eq = self.device(id)?;
            let schema = self.models(id).await?;
            let settings = eq
                .offline_settings(&self.profile)
                .map_err(|e| and(TxnError::Device(Box::new(e))))?;
            prepare_plan(
                id,
                target,
                &Inventory::on(&self.store),
                &self.store,
                &schema,
                &settings,
            )
            .map_err(and)
        }

        async fn apply_plan(
            &self,
            plan: &Plan,
            fingerprint: Option<PlanFingerprint>,
            message: &str,
            author: &str,
        ) -> Result<ApplicationReport, NorthError> {
            let eq = self.device(&plan.device)?;
            let schema = self.models(&plan.device).await?;
            let settings = eq
                .offline_settings(&self.profile)
                .map_err(|e| and(TxnError::Device(Box::new(e))))?;
            let mut options =
                OptionsApplication::new_items(author, message, self.now(), schema, settings);
            options.fingerprint_expected = fingerprint;
            appliquer_plan_equipement(plan, &self.connector, &eq, &self.store, &options)
                .await
                .map_err(and)
        }

        async fn log(
            &self,
            device: Option<&DeviceId>,
        ) -> Result<Vec<CommitSummary>, NorthError> {
            self.store
                .log(&LogFilter {
                    device: device.cloned(),
                    since: None,
                    limit: None,
                })
                .map_err(es)
        }

        async fn detail_commit(
            &self,
            number_value: CommitNumber,
        ) -> Result<Option<DetailCommit>, NorthError> {
            let schema = self.schema_load().ok_or_else(|| NorthError::Usage {
                message: "modèles non chargés".to_owned(),
            })?;
            self.store.detail_commit(number_value, &schema).map_err(es)
        }
    }

    /// Résultat d'une commande.
    struct Output {
        code: ExitCode,
        out: String,
        err: String,
    }

    struct Bench {
        sim: SimulatorHandle,
        engine: BenchEngine,
        counter: Arc<AtomicUsize>,
        id: DeviceId,
        /// Valeur du mot de passe du simulateur (lue dans l'environnement).
        secret: String,
        variable_user: String,
        variable_password: String,
        /// Version du commit de la première synchronisation (après `ready`).
        sync_version: u64,
        _cache: Folder,
    }

    impl Bench {
        /// Simulateur + moteur ; aucun équipement déclaré.
        async fn start(outages: Vec<Failure>, response_s: u32) -> Bench {
            let ((nom_u, val_u), (nom_p, val_p)) = two_variables();
            let mut config = ConfigSimulator::new_value(
                "sim-wp125t",
                AuthentificationSim::Password {
                    user: val_u,
                    password: val_p.clone(),
                },
            );
            config.modules = vec![ModuleYang {
                name: MODULE.to_owned(),
                revision: "2024-01-01".to_owned(),
                namespace_names: NS.to_owned(),
                text: YANG.to_owned(),
            }];
            config.capabilities_additional =
                vec![format!("{NS}?module={MODULE}&revision=2024-01-01")];
            config.config_initial = Some(Arc::new(config_sim("ancienne")));
            config.behaviors.outages = outages;
            let sim = Simulator::start(config).await.expect("simulateur");

            let profile = DeviceProfile::from_yaml(&yaml_profile(response_s)).expect("profil");
            let folder =
                Folder(std::env::temp_dir().join(format!("wp125t-cache-{}", random())));
            let counter = Arc::new(AtomicUsize::new(0));
            let engine = BenchEngine {
                store: Store::in_memory().expect("magasin"),
                connector: AccountConnector {
                    internal: NetconfConnector::per_profile(profile.clone()),
                    counter: Arc::clone(&counter),
                },
                profile,
                folder_cache: folder.0.clone(),
                schema: Mutex::new(None),
                clock: AtomicU64::new(0),
            };
            Bench {
                sim,
                engine,
                counter,
                id: DeviceId::new("r1").expect("identifiant"),
                secret: val_p,
                variable_user: nom_u,
                variable_password: nom_p,
                sync_version: 0,
                _cache: folder,
            }
        }

        async fn simple() -> Bench {
            Bench::start(Vec::new(), 10).await
        }

        /// Simulateur, équipement `r1` déclaré par la commande, première synchronisation faite.
        async fn ready_with(outages: Vec<Failure>, response_s: u32) -> Bench {
            let mut bench = Bench::start(outages, response_s).await;
            let s = bench.add_r1().await;
            assert_eq!(s.code, ExitCode::Success, "ajouter : {}", s.err);
            let s = bench.launch(&["equipement", "r1", "sync-from"]).await;
            assert_eq!(s.code, ExitCode::Success, "sync-from : {}", s.err);
            bench.sync_version = count_after(&s.out, "version ").expect("version de la synchro");
            bench
        }

        async fn ready() -> Bench {
            Bench::ready_with(Vec::new(), 10).await
        }

        async fn add_r1(&self) -> Output {
            let port = self.sim.address().port().to_string();
            let fingerprint = self.sim.fingerprint_host_key();
            self.launch(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                &port,
                "--profil",
                PROFILE_NAME,
                "--empreinte-hote",
                &fingerprint,
                "--var-utilisateur",
                &self.variable_user,
                "--var-mot-de-passe",
                &self.variable_password,
            ])
            .await
        }

        async fn launch(&self, l: &[&str]) -> Output {
            let args = a(l);
            let (mut out, mut err) = (Vec::new(), Vec::new());
            let code = execute(&args, &self.engine, &mut out, &mut err).await;
            Output {
                code,
                out: String::from_utf8_lossy(&out).into_owned(),
                err: String::from_utf8_lossy(&err).into_owned(),
            }
        }

        /// Change la config de l'équipement « hors de l'outil » (running et candidate).
        fn change_device(&self, description_eth0: &str) {
            self.sim
                .replace_config(Datastore::Running, config_sim(description_eth0));
            self.sim
                .replace_config(Datastore::Candidate, config_sim(description_eth0));
        }

        fn connections(&self) -> usize {
            self.counter.load(Ordering::SeqCst)
        }

        /// Messages d'écriture reçus par le simulateur (`lock`, `edit-config`, `commit`).
        fn writes_received(&self) -> Vec<LogMessage> {
            self.sim
                .log()
                .into_iter()
                .filter(|m| m.direction == Direction::Received && !m.xml.contains("<hello"))
                .filter(|m| {
                    ["lock>", "lock/>", "edit-config", "commit"]
                        .iter()
                        .any(|word| m.xml.contains(word))
                })
                .collect()
        }

        async fn to_resolve(&self) -> Vec<UnfinishedTransaction> {
            self.engine
                .transactions_to_resolve(&self.id)
                .await
                .expect("transactions à résoudre")
        }

        fn last_commit(&self) -> Option<CommitNumber> {
            self.engine
                .store
                .last_commit()
                .expect("dernier commit")
        }

        /// Plan calculé par l'API de `nos-txn` pour la description de `eth0` donnée.
        async fn plan_reference(&self, description: &str) -> Plan {
            let mut desired = self
                .engine
                .read_config(&self.id, None)
                .await
                .expect("lecture de la copie")
                .expect("copie présente");
            desired
                .define_text(
                    &DataPath::parse(DESC_ETH0).expect("chemin"),
                    description,
                )
                .expect("valeur");
            self.engine
                .compute_plan(&self.id, ModificationTarget::Wanted(desired))
                .await
                .expect("plan de référence")
        }
    }

    fn failure_commit_silent() -> Vec<Failure> {
        vec![Failure {
            trigger: Trigger::Operation("commit".to_owned()),
            effect: Effect::Silent,
            repetition: Repetition::Once,
        }]
    }

    fn failure_edit_config_refused() -> Vec<Failure> {
        vec![Failure {
            trigger: Trigger::Operation("edit-config".to_owned()),
            effect: Effect::RpcError {
                tag: TagError::InvalidValue,
                message: "refus du test".to_owned(),
            },
            repetition: Repetition::Always,
        }]
    }

    // ------------------------------------------------------------------ tests : usage

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cmd_help() {
        let bench = Bench::simple().await;
        let s = bench.launch(&["aide"]).await;
        assert_eq!(s.code, ExitCode::Success);
        for word in [
            "aide",
            "equipements",
            "ajouter",
            "retirer",
            "charger-modeles",
            "sync-from",
            "check-sync",
            "acquitter",
            "compare-config",
            "show-config",
            "plan",
            "appliquer",
            "historique",
            "equipement",
        ] {
            assert!(s.out.contains(word), "l'aide ne cite pas « {word} »");
        }
        assert!(s.err.is_empty());
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn cmd_unknown() {
        let bench = Bench::simple().await;
        let s = bench.launch(&["bidule"]).await;
        assert_eq!(s.code, ExitCode::Usage);
        assert!(s.err.contains("bidule"), "message : {}", s.err);
        assert!(!s.out.contains("bidule"));
        assert_eq!(bench.connections(), 0);
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn cmd_argument_missing() {
        let bench = Bench::simple().await;
        let s = bench.launch(&["equipement"]).await;
        assert_eq!(s.code, ExitCode::Usage);
        assert!(s.err.contains("<id>"), "message : {}", s.err);
        assert_eq!(bench.connections(), 0);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn cmd_device_add_without_plain_password() {
        let help_text = help();
        assert!(help_text.contains("--var-mot-de-passe"));
        for option in ["--mot-de-passe", "--password", "--secret", "--motdepasse"] {
            assert!(
                !help_text.contains(option),
                "l'aide présente une option qui prend un secret : {option}"
            );
        }
        let secret = format!("Zq9-{}-secret", random());
        let res = parse_arguments(&a(&[
            "equipement",
            "r1",
            "ajouter",
            "--hote",
            "192.0.2.10",
            "--profil",
            PROFILE_NAME,
            "--empreinte-hote",
            "SHA256:abc",
            "--var-utilisateur",
            "NOS_R1_U",
            "--mot-de-passe",
            &secret,
        ]));
        match res {
            Err(e @ NorthError::Usage { .. }) => {
                assert!(e.to_string().contains("--mot-de-passe"));
                assert!(!e.to_string().contains(&secret));
                assert!(!format!("{e:?}").contains(&secret));
            }
            Err(other) => panic!("une erreur d'utilisation était attendue : {other}"),
            Ok(c) => {
                assert!(
                    !format!("{c:?}").contains(&secret),
                    "la commande accepte l'option et recopie la valeur"
                );
                panic!("l'option --mot-de-passe ne doit pas exister");
            }
        }
        // La commande valide ne porte que des noms de variables, masqués dans `Debug`.
        let ok = parse_arguments(&a(&[
            "equipement",
            "r1",
            "ajouter",
            "--hote",
            "192.0.2.10",
            "--profil",
            PROFILE_NAME,
            "--empreinte-hote",
            "SHA256:abc",
            "--var-utilisateur",
            "NOS_R1_U",
            "--var-mot-de-passe",
            "NOS_R1_P",
        ]))
        .expect("commande valide");
        assert!(matches!(ok, Command::Add { .. }));
        assert!(!format!("{ok:?}").contains("NOS_R1_P"));
    }

    // ------------------------------------------------------------------ tests : équipements

    // exigence: NSO-CLI-AFFICHAGE-01
    #[tokio::test]
    async fn cmd_device_add_list() {
        let bench = Bench::simple().await;
        let s = bench.add_r1().await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("r1"));
        let l = bench.launch(&["equipements"]).await;
        assert_eq!(l.code, ExitCode::Success);
        assert!(l.out.contains("r1"));
        assert!(l.out.contains("127.0.0.1"));
        assert!(l.out.contains(&bench.sim.address().port().to_string()));
        assert!(l.out.contains(PROFILE_NAME));
        // Le synonyme donne la même liste ; l'ajout en double est une erreur (code 9).
        let l2 = bench.launch(&["equipement", "lister"]).await;
        assert_eq!(l2.out, l.out);
        let d = bench.add_r1().await;
        assert_eq!(d.code, ExitCode::UnknownDevice);
        assert_eq!(bench.connections(), 0);
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn cmd_sync() {
        let bench = Bench::simple().await;
        assert_eq!(bench.add_r1().await.code, ExitCode::Success);
        let s = bench.launch(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("r1"));
        assert!(s.out.contains("synchronisé"), "sortie : {}", s.out);
        let s2 = bench.launch(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s2.code, ExitCode::Success, "{}", s2.err);
        assert!(s2.out.contains("inchangé"), "sortie : {}", s2.out);
        assert!(!s2.out.contains("synchronisé"));
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn cmd_sync_unknown() {
        let bench = Bench::simple().await;
        let s = bench.launch(&["equipement", "r9", "sync-from"]).await;
        assert_eq!(s.code, ExitCode::UnknownDevice);
        assert!(s.err.contains("r9"), "message : {}", s.err);
        assert!(s.err.contains("inconnu"), "message : {}", s.err);
        assert!(s.out.is_empty());
        assert_eq!(bench.connections(), 0);
    }

    // ------------------------------------------------------------------ tests : show-config

    // exigence: NSO-CLI-AFFICHAGE-01
    #[tokio::test]
    async fn cmd_config_show() {
        let bench = Bench::ready().await;
        let prior = bench.connections();
        let s = bench.launch(&["equipement", "r1", "show-config"]).await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        for value in ["initiale", "eth0", "ancienne", "1500", "eth1", "autre"] {
            assert!(s.out.contains(value), "« {value} » absent : {}", s.out);
        }
        assert_eq!(bench.connections(), prior, "show-config ne se connecte pas");
    }

    // exigence: NSO-CLI-AFFICHAGE-01
    #[tokio::test]
    async fn cmd_config_show_path() {
        let bench = Bench::ready().await;
        let s = bench
            .launch(&["equipement", "r1", "show-config", ETH1])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("eth1"));
        assert!(s.out.contains("autre"));
        for absent in ["eth0", "ancienne", "initiale", "1500"] {
            assert!(
                !s.out.contains(absent),
                "« {absent} » ne doit pas apparaître"
            );
        }
        let unknown = bench
            .launch(&["equipement", "r1", "show-config", ETH1_ABSENT])
            .await;
        assert_eq!(unknown.code, ExitCode::Usage);
        assert!(unknown.out.is_empty());
        assert!(!unknown.err.is_empty());
    }

    // ------------------------------------------------------------------ tests : plan

    // exigence: NSO-TXN-DRYRUN-02
    // exigence: NSO-TXN-DRYRUN-03
    // exigence: NSO-CLI-CONFIG-03
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn cmd_plan_displayed_native_and_summary() {
        let bench = Bench::ready().await;
        let reference = bench.plan_reference("nouvelle").await;
        let native = String::from_utf8(reference.native().to_vec()).expect("natif en UTF-8");
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("r1"));
        assert!(
            s.out
                .contains(&format!("version de base : {}", reference.version_base)),
            "sortie : {}",
            s.out
        );
        assert_eq!(
            field(&s.out, "empreinte : "),
            Some(reference.fingerprint.to_string())
        );
        assert!(s.out.contains(&native), "natif absent : {}", s.out);
        for line in reference.summary().lines() {
            assert!(s.out.contains(line), "ligne du résumé absente : {line}");
        }
        assert!(s.out.contains("interface[nom='eth0']/description"));
        // Format xml : seulement les octets du natif.
        let x = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--format",
                "xml",
            ])
            .await;
        assert_eq!(x.code, ExitCode::Success, "{}", x.err);
        assert_eq!(x.out.as_bytes(), reference.native());
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn cmd_plan_empty() {
        let bench = Bench::ready().await;
        // La valeur demandée est celle qui existe déjà : aucun effet.
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "ancienne"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("aucun changement"), "sortie : {}", s.out);
        // `apply` d'un plan vide n'envoie rien et n'écrit rien.
        let prior = (bench.last_commit(), bench.connections());
        let ap = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "ancienne"),
            ])
            .await;
        assert_eq!(ap.code, ExitCode::Success, "{}", ap.err);
        assert!(ap.out.contains("aucun changement"));
        assert_eq!((bench.last_commit(), bench.connections()), prior);
    }

    // exigence: NSO-TXN-DRYRUN-01
    // exigence: NSO-CLI-CONFIG-03
    #[tokio::test]
    async fn cmd_plan_sends_nothing() {
        let bench = Bench::ready().await;
        bench.sim.clear_log();
        let prior = (bench.connections(), bench.last_commit());
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert_eq!(bench.connections(), prior.0, "plan ne se connecte pas");
        assert_eq!(bench.last_commit(), prior.1, "plan n'écrit rien");
        assert!(
            bench.writes_received().is_empty(),
            "le simulateur a reçu : {:?}",
            bench.writes_received()
        );
        assert!(s.out.contains("nouvelle"));
    }

    // ------------------------------------------------------------------ tests : appliquer

    // exigence: NSO-CLI-MODE-04
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn cmd_apply_with_fingerprint() {
        let bench = Bench::ready().await;
        let p = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        let fingerprint = field(&p.out, "empreinte : ").expect("empreinte affichée par plan");
        bench.sim.clear_log();
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &fingerprint,
                "--message",
                "creer-lo1",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("appliqué"), "sortie : {}", s.out);
        assert!(s.out.contains("r1"));
        let version = count_after(&s.out, "version ").expect("numéro de version");
        assert_eq!(bench.last_commit(), Some(CommitNumber(version)));
        assert!(
            !bench.writes_received().is_empty(),
            "l'équipement doit avoir reçu l'écriture"
        );
        let config = format!("{:?}", bench.sim.config(Datastore::Running));
        assert!(
            config.contains("nouvelle"),
            "config du simulateur : {config}"
        );
        let copy = bench.launch(&["equipement", "r1", "show-config"]).await;
        assert!(copy.out.contains("nouvelle"));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn cmd_apply_different_fingerprint() {
        let bench = Bench::ready().await;
        let p = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        let view = field(&p.out, "empreinte : ").expect("empreinte affichée par plan");
        // La copie change entre `plan` et `apply` : changement sur l'équipement, puis sync-from.
        bench.change_device("modifie hors outil");
        assert_eq!(
            bench.launch(&["equipement", "r1", "sync-from"]).await.code,
            ExitCode::Success
        );
        bench.sim.clear_log();
        let prior = (bench.connections(), bench.last_commit());
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &view,
            ])
            .await;
        assert_eq!(s.code, ExitCode::ExpiredPlan, "{}", s.err);
        assert_ne!(s.code, ExitCode::Success);
        assert!(s.err.contains(&view), "message : {}", s.err);
        assert_eq!(bench.connections(), prior.0, "rien n'est envoyé");
        assert_eq!(bench.last_commit(), prior.1);
        assert!(bench.writes_received().is_empty());
    }

    // exigence: NSO-CLI-CONFIG-04
    #[tokio::test]
    async fn cmd_apply_device_error() {
        let bench = Bench::ready_with(failure_edit_config_refused(), 10).await;
        let prior = bench.engine.version_config(&bench.id);
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::Device, "{}", s.err);
        assert!(s.err.contains("r1"), "message : {}", s.err);
        assert!(s.err.contains(SEND_SCOPE), "message : {}", s.err);
        assert!(s.err.contains("invalid-value"), "message : {}", s.err);
        assert!(!s.out.contains("appliqué"));
        assert_eq!(
            bench.engine.version_config(&bench.id),
            prior,
            "copie inchangée"
        );
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_apply_out_of_sync() {
        let bench = Bench::ready().await;
        bench.change_device("modifie hors outil");
        let p = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(p.code, ExitCode::Success, "{}", p.err);
        bench.sim.clear_log();
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::Drift, "{}", s.err);
        assert!(s.err.contains("r1"), "message : {}", s.err);
        assert!(s.err.contains("interface[nom='eth0']/description"));
        assert!(
            s.err
                .lines()
                .any(|l| l.starts_with("- ") && l.contains("ancienne"))
        );
        assert!(
            s.err
                .lines()
                .any(|l| l.starts_with("+ ") && l.contains("modifie hors outil"))
        );
        assert!(s.err.contains("sync-from"), "message : {}", s.err);
        for m in bench.writes_received() {
            assert!(
                !m.xml.contains("edit-config") && !m.xml.contains("commit"),
                "écriture reçue : {}",
                m.xml
            );
        }
        assert!(!s.out.contains("appliqué"));
    }

    // exigence: NSO-TXN-ATOMIQUE-03
    #[tokio::test]
    async fn cmd_apply_uncertain() {
        let bench = Bench::ready_with(failure_commit_silent(), 2).await;
        let prior = bench.engine.version_config(&bench.id);
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::UnknownEffect, "{}", s.err);
        assert_eq!(s.code.value(), 10);
        assert!(s.err.contains("r1"), "message : {}", s.err);
        assert!(s.err.contains(COMMIT_SCOPE), "message : {}", s.err);
        assert!(s.err.contains("check-sync"), "message : {}", s.err);
        assert_eq!(
            bench.engine.version_config(&bench.id),
            prior,
            "copie inchangée"
        );
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_apply_transaction_unfinished() {
        let bench = Bench::ready_with(failure_commit_silent(), 2).await;
        let first = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(first.code, ExitCode::UnknownEffect, "{}", first.err);
        let prior = (bench.connections(), bench.last_commit());
        bench.sim.clear_log();
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(s.code, ExitCode::ExpiredPlan, "{}", s.err);
        assert!(s.err.contains("effet incertain"), "message : {}", s.err);
        assert!(s.err.contains("sync-from"), "message : {}", s.err);
        assert!(s.err.contains("acquitter"), "message : {}", s.err);
        assert_eq!(bench.connections(), prior.0, "aucune connexion");
        assert_eq!(bench.last_commit(), prior.1);
        assert!(bench.writes_received().is_empty());
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_acknowledge() {
        let bench = Bench::ready_with(failure_commit_silent(), 2).await;
        let uncertain = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(
            uncertain.code,
            ExitCode::UnknownEffect,
            "{}",
            uncertain.err
        );
        let to_resolve = bench.to_resolve().await;
        assert_eq!(to_resolve.len(), 1);
        let id_tx = to_resolve[0].id.to_string();
        let connections = bench.connections();

        // Sans --confirmer : aperçu, code 2, rien n'est clos.
        let preview = bench.launch(&["equipement", "r1", "acquitter"]).await;
        assert_eq!(preview.code, ExitCode::Usage, "{}", preview.err);
        assert!(preview.out.contains(&id_tx), "sortie : {}", preview.out);
        assert_eq!(bench.to_resolve().await.len(), 1);
        // --raison seule, sans --confirmer : toujours un aperçu.
        let reason_only = bench
            .launch(&[
                "equipement",
                "r1",
                "acquitter",
                "--raison",
                "verifie a la main",
            ])
            .await;
        assert_eq!(reason_only.code, ExitCode::Usage);
        assert_eq!(bench.to_resolve().await.len(), 1);
        // --confirmer sans --raison : erreur d'utilisation, rien n'est clos.
        let without_reason = bench
            .launch(&["equipement", "r1", "acquitter", "--confirmer"])
            .await;
        assert_eq!(without_reason.code, ExitCode::Usage);
        assert_eq!(bench.to_resolve().await.len(), 1);

        // Avec --confirmer, --raison et --auteur : la transaction est close.
        let closed = bench
            .launch(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verifie a la main",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(closed.code, ExitCode::Success, "{}", closed.err);
        assert!(bench.to_resolve().await.is_empty());
        let history_view = bench.launch(&["historique", "--equipement", "r1"]).await;
        assert_eq!(history_view.code, ExitCode::Success);
        let line = history_view
            .out
            .lines()
            .find(|l| l.contains("clôture"))
            .expect("la clôture est dans l'historique");
        assert!(line.contains("alice"), "ligne : {line}");
        assert!(line.contains("verifie a la main"), "ligne : {line}");

        // Deuxième appel : rien à clore.
        let last = bench.last_commit();
        let still = bench
            .launch(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verifie a la main",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(still.code, ExitCode::Success, "{}", still.err);
        assert_eq!(bench.last_commit(), last, "aucun commit de plus");
        assert_eq!(bench.connections(), connections, "aucune connexion");

        // `apply` n'est plus refusé à cause de la transaction.
        let sequence = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_ne!(sequence.code, ExitCode::ExpiredPlan, "{}", sequence.err);
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_sync_from_closure_transactions() {
        let bench = Bench::ready().await;
        // Cas 1 : transaction à résoudre, puis sync-from avec écart.
        bench.engine
            .mark_failure(&bench.id, 0x11, EffectOnDevice::Uncertain);
        assert_eq!(bench.to_resolve().await.len(), 1);
        bench.change_device("modifie hors outil");
        let s = bench.launch(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("synchronisé"), "sortie : {}", s.out);
        assert!(bench.to_resolve().await.is_empty());
        assert_eq!(
            bench.launch(&["equipement", "r1", "check-sync"]).await.code,
            ExitCode::Success
        );

        // Cas 2 : nouvelle transaction à résoudre, sync-from « inchangé ».
        bench.engine.mark_start(&bench.id, 0x22);
        assert_eq!(bench.to_resolve().await.len(), 1);
        let s2 = bench.launch(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s2.code, ExitCode::Success, "{}", s2.err);
        assert!(s2.out.contains("inchangé"), "sortie : {}", s2.out);
        assert!(bench.to_resolve().await.is_empty());

        // La raison de la clôture est « sync-from r1 ».
        let history_view = bench.launch(&["historique", "--equipement", "r1"]).await;
        let closures: Vec<&str> = history_view
            .out
            .lines()
            .filter(|l| l.contains("clôture"))
            .collect();
        assert_eq!(closures.len(), 2, "historique : {}", history_view.out);
        for l in closures {
            assert!(l.contains("sync-from r1"), "ligne : {l}");
        }
        // `apply` redevient possible.
        let ap = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(ap.code, ExitCode::Success, "{}", ap.err);
    }

    // ------------------------------------------------------------------ tests : écarts

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn cmd_drift_in_phase() {
        let bench = Bench::ready().await;
        let s = bench.launch(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("en phase"), "sortie : {}", s.out);
        assert!(s.err.is_empty(), "sortie d'erreur : {}", s.err);
        let c = bench.launch(&["equipement", "r1", "compare-config"]).await;
        assert_eq!(c.code, ExitCode::Success);
        assert!(c.out.trim().is_empty());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn cmd_drift_detected() {
        let bench = Bench::ready().await;
        bench.change_device("modifie hors outil");
        let s = bench.launch(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(s.code, ExitCode::Drift, "{}", s.err);
        assert_ne!(s.code, ExitCode::Success);
        assert_ne!(s.code, ExitCode::Device);
        assert!(!s.out.contains("en phase"));
        let c = bench.launch(&["equipement", "r1", "compare-config"]).await;
        assert_eq!(c.code, ExitCode::Drift, "{}", c.err);
        assert!(c.out.contains("interface[nom='eth0']/description"));
        assert!(
            c.out
                .lines()
                .any(|l| l.starts_with("- ") && l.contains("ancienne")),
            "ligne « - » (copie) absente : {}",
            c.out
        );
        assert!(
            c.out
                .lines()
                .any(|l| l.starts_with("+ ") && l.contains("modifie hors outil")),
            "ligne « + » (équipement) absente : {}",
            c.out
        );
    }

    // ------------------------------------------------------------------ tests : historique

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn cmd_history_list() {
        let bench = Bench::ready().await;
        let ap = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--message",
                "creer-lo1",
                "--auteur",
                "alice",
            ])
            .await;
        assert_eq!(ap.code, ExitCode::Success, "{}", ap.err);
        let h = bench.launch(&["historique"]).await;
        assert_eq!(h.code, ExitCode::Success, "{}", h.err);
        let lines: Vec<&str> = h.out.lines().collect();
        let numbers_list = number_list(&h.out);
        assert_eq!(
            numbers_list.len(),
            lines.len(),
            "chaque ligne commence par un numéro"
        );
        assert!(
            numbers_list.windows(2).all(|w| w[0] > w[1]),
            "du plus récent au plus ancien : {numbers_list:?}"
        );
        // Les commits-marqueurs sont masqués.
        for l in &lines {
            assert!(
                !l.contains(" : début (")
                    && !l.contains(" : échec (")
                    && !l.contains(" : clôture ("),
                "marqueur visible : {l}"
            );
        }
        let line_application = lines
            .iter()
            .find(|l| l.contains("creer-lo1"))
            .expect("ligne de l'application");
        let fields: Vec<&str> = line_application.split("  ").collect();
        assert!(fields.len() >= 5, "ligne : {line_application}");
        assert!(
            fields[1].ends_with('Z') && fields[1].contains('T'),
            "heure : {}",
            fields[1]
        );
        assert_eq!(fields[2], "alice");
        assert!(fields[3].contains("r1"));
        let line_sync = lines
            .iter()
            .find(|l| l.contains("sync-from r1"))
            .expect("ligne de la synchronisation");
        let n_application: u64 = fields[0].trim().parse().expect("numéro");
        let n_sync = number_list(line_sync)[0];
        assert!(
            n_application > n_sync + 1,
            "le marqueur de début consomme un numéro : {n_sync} puis {n_application}"
        );
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn cmd_history_show_version() {
        let bench = Bench::ready().await;
        let ap = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(ap.code, ExitCode::Success, "{}", ap.err);
        let v_application = count_after(&ap.out, "version ").expect("version appliquée");
        let n = bench.sync_version.to_string();
        let former = bench.launch(&["historique", &n, "--equipement", "r1"]).await;
        assert_eq!(former.code, ExitCode::Success, "{}", former.err);
        assert!(former.out.contains("initiale"));
        assert!(former.out.contains("ancienne"));
        assert!(
            !former.out.contains("nouvelle"),
            "sortie : {}",
            former.out
        );
        let recent_alarm = bench
            .launch(&["historique", &v_application.to_string(), "--equipement", "r1"])
            .await;
        assert_eq!(recent_alarm.code, ExitCode::Success, "{}", recent_alarm.err);
        assert!(recent_alarm.out.contains("nouvelle"));
        // Numéro inconnu : erreur d'utilisation.
        let unknown = bench.launch(&["historique", "99999"]).await;
        assert_eq!(unknown.code, ExitCode::Usage);
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn cmd_history_masked_markers() {
        let bench = Bench::ready().await;
        let ap = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(ap.code, ExitCode::Success, "{}", ap.err);
        bench.engine
            .mark_failure(&bench.id, 0x33, EffectOnDevice::Modified);
        let closed = bench
            .launch(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verifie",
            ])
            .await;
        assert_eq!(closed.code, ExitCode::Success, "{}", closed.err);

        let markers = |text: &str| -> (bool, bool, bool) {
            (
                text.contains(" : début ("),
                text.contains(" : échec ("),
                text.contains(" : clôture ("),
            )
        };
        let masked = bench.launch(&["historique"]).await;
        assert_eq!(masked.code, ExitCode::Success);
        assert_eq!(
            markers(&masked.out),
            (false, false, false),
            "{}",
            masked.out
        );
        assert!(masked.out.contains("sync-from r1"));
        let with = bench.launch(&["historique", "--marqueurs"]).await;
        assert_eq!(markers(&with.out), (true, true, true), "{}", with.out);
        let device = bench.launch(&["historique", "--equipement", "r1"]).await;
        assert_eq!(
            markers(&device.out),
            (true, true, true),
            "{}",
            device.out
        );
    }

    // ------------------------------------------------------------------ tests : transactions à résoudre

    // exigence: NSO-DEVICE-CHECKSYNC-03
    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn cmd_check_sync_signaled_transaction_to_resolve() {
        let bench = Bench::ready().await;
        // Plus ancienne d'abord : Ouverte, puis EchecIncertain, puis EchecModifie.
        bench.engine.mark_start(&bench.id, 0xA1);
        bench.engine
            .mark_failure(&bench.id, 0xB2, EffectOnDevice::Uncertain);
        bench.engine
            .mark_failure(&bench.id, 0xC3, EffectOnDevice::Modified);
        let id_a = IdTransaction::from_value(0xA1).to_string();
        let id_b = IdTransaction::from_value(0xB2).to_string();
        let id_c = IdTransaction::from_value(0xC3).to_string();

        let s = bench.launch(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(s.code, ExitCode::Drift, "{}", s.err);
        assert!(s.err.contains(&id_a), "Ouverte non signalée : {}", s.err);
        assert!(
            s.err.contains(&id_c),
            "dernière à effet non signalée : {}",
            s.err
        );
        assert!(
            !s.err.contains(&id_b),
            "seule la dernière à effet est signalée : {}",
            s.err
        );
        assert!(s.err.contains("sync-from"), "remède absent : {}", s.err);
        assert!(
            s.out.contains("en phase"),
            "l'équipement est en phase : {}",
            s.out
        );

        // Après la clôture : plus rien, code 0.
        let sf = bench.launch(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(sf.code, ExitCode::Success, "{}", sf.err);
        let after = bench.launch(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(after.code, ExitCode::Success, "{}", after.err);
        assert!(after.out.contains("en phase"));
        assert!(after.err.is_empty(), "sortie d'erreur : {}", after.err);
    }

    // ------------------------------------------------------------------ tests : parcours et secrets

    // exigence: BRIEF-SIG-1
    // exigence: NSO-CLI-MODE-04
    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn cmd_traversal_complete() {
        let bench = Bench::simple().await;
        // ajouter
        let s = bench.add_r1().await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(bench.launch(&["equipements"]).await.out.contains("r1"));
        // synchroniser
        let s = bench.launch(&["equipement", "r1", "sync-from"]).await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(s.out.contains("synchronisé"));
        // plan
        let p = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        assert_eq!(p.code, ExitCode::Success, "{}", p.err);
        let fingerprint = field(&p.out, "empreinte : ").expect("empreinte");
        // appliquer
        let ap = bench
            .launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &fingerprint,
                "--message",
                "parcours",
            ])
            .await;
        assert_eq!(ap.code, ExitCode::Success, "{}", ap.err);
        assert!(ap.out.contains("appliqué"));
        // écarts : en phase
        let ph = bench.launch(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(ph.code, ExitCode::Success, "{}", ph.err);
        assert!(ph.out.contains("en phase"));
        // changement hors outil, puis écart
        bench.change_device("modifie hors outil");
        let ec = bench.launch(&["equipement", "r1", "check-sync"]).await;
        assert_eq!(ec.code, ExitCode::Drift, "{}", ec.err);
        let cmp = bench.launch(&["equipement", "r1", "compare-config"]).await;
        assert_eq!(cmp.code, ExitCode::Drift);
        assert!(cmp.out.contains("modifie hors outil"));
        // historique
        let h = bench.launch(&["historique"]).await;
        assert_eq!(h.code, ExitCode::Success);
        assert!(h.out.contains("parcours"));
        assert!(h.out.contains("sync-from r1"));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn cmd_output_without_secret() {
        let bench = Bench::simple().await;
        assert!(
            bench.secret.len() >= 4,
            "le mot de passe de test est trop court"
        );
        let mut everything = String::new();
        let mut note = |s: Output| {
            everything.push_str(&s.out);
            everything.push_str(&s.err);
            s.code
        };
        note(bench.launch(&["aide"]).await);
        note(bench.launch(&["bidule"]).await);
        assert_eq!(note(bench.add_r1().await), ExitCode::Success);
        note(bench.add_r1().await);
        note(bench.launch(&["equipements"]).await);
        note(bench.launch(&["equipement", "r9", "sync-from"]).await);
        note(bench.launch(&["equipement", "r1", "sync-from"]).await);
        note(bench.launch(&["equipement", "r1", "sync-from"]).await);
        note(bench.launch(&["equipement", "r1", "show-config"]).await);
        let plan = bench
            .launch(&[
                "equipement",
                "r1",
                "plan",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
            ])
            .await;
        let fingerprint = field(&plan.out, "empreinte : ").unwrap_or_default();
        note(plan);
        note(
            bench.launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "nouvelle"),
                "--empreinte",
                &fingerprint,
            ])
            .await,
        );
        note(
            bench.launch(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                &set(DESC_ETH0, "autre"),
                "--empreinte",
                &fingerprint,
            ])
            .await,
        );
        note(bench.launch(&["equipement", "r1", "check-sync"]).await);
        bench.change_device("modifie hors outil");
        note(bench.launch(&["equipement", "r1", "check-sync"]).await);
        note(bench.launch(&["equipement", "r1", "compare-config"]).await);
        note(bench.launch(&["equipement", "r1", "acquitter"]).await);
        note(bench.launch(&["historique"]).await);
        note(
            bench.launch(&["historique", "--equipement", "r1", "--marqueurs"])
                .await,
        );
        assert!(!everything.is_empty());
        assert!(
            !everything.contains(&bench.secret),
            "le mot de passe apparaît dans les sorties"
        );
    }
}
