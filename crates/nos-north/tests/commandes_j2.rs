//! Tests d'acceptation verrouillés (WP219T) : commandes de J2 de `nos-north` (transactions sur
//! plusieurs équipements, commit confirmé, inventaire modifiable, historique dans le temps, retour).
//!
//! Écrits contre le CONTRAT WP203 (`commands.rs`, proposition §7) et le simulateur J2 de
//! `nos-testkit`, joint par SSH. Les commandes passent par `execute_j2` (arguments, sortie standard
//! et sortie d'erreur en paramètres), sur un magasin en mémoire. Le moteur des tests
//! (`BenchEngineDay2`) assemble les vrais modules `nos-store`, `nos-devices`, `nos-txn` et `nos-connect`
//! (le vrai assemblage est celui de `nos-server`, WP221).
//!
//! Heure : une horloge de test unique (`TestClock`), fixe à `1700000000000` (2023-11-14T22:13:20Z),
//! que le banc fait avancer ensemble avec l'horloge manuelle des simulateurs. Aucun délai réel.
//!
//! Identifiants : l'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`). Les simulateurs
//! acceptent comme utilisateur et mot de passe les **valeurs** de deux variables d'environnement
//! déjà présentes ; les tests qui ont besoin de valeurs reconnaissables ou de la clé maîtresse se
//! relancent dans un **processus enfant** (`Command::env`, un seul test `--exact`), même méthode que
//! WP125T et WP215T. Aucun secret n'est écrit dans ce fichier.
//!
//! Les tests de la table des codes de sortie (`TxnError` -> code) sont verts dès le squelette
//! (`errors.rs` est complet) : `rouge.sh` les rejetterait, ils ne sont pas dans ce fichier.
//!
//! Écarts avec la spec WP219T (le contrat WP203 fait foi) : voir `agentwork/reports/wp219t.md`.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::collections::hash_map::RandomState;
    use std::future::Future;
    use std::hash::{BuildHasher, Hasher};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{
        Connector, NetconfConnector, ExchangeObserver, DeviceSession,
    };
    use nos_connect::netconf_transport::SshTarget;
    use nos_connect::profile::{DeviceProfile, EffectiveSettings};
    use nos_connect::schemas::CacheSchemas;
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::diff::{Difference, diff};
    use nos_devices::drifts::{DriftReport, verify_drifts as verifier_ecarts_equipement};
    use nos_devices::errors::DeviceError;
    use nos_devices::identifiers::{MasterKey, encrypt};
    use nos_devices::inventory::{
        Device, Inventory, DeviceModification, CredentialsSource, encode_record,
    };
    use nos_devices::sync::{
        SyncReport, load_models as charger_modeles_equipement,
        sync_from as synchroniser_depuis_equipement,
    };
    use nos_north::commands::{
        DeviceBlock, ExitCode, CommandJ2, ConfirmedTimeout, HistoryFilter, OutputFormat,
        LinePath, Modification, Engine, TransactionsEngine, ChangeNature, PreparedRollback,
        help, help_j2, parse_arguments, parse_arguments_j2, parse_instant,
        is_commit_marker, execute, execute_j2, format_timestamp, separate_globals_j2,
    };
    use nos_north::errors::NorthError;
    use nos_store::errors::StorageError;
    use nos_store::history_log::{
        DetailCommit, LogFilter, TimeFilter, ChangeNature as NatureChangementStore,
        CommitSummary,
    };
    use nos_store::engine::{
        DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    };
    use nos_store::returned::ReturnScope;
    use nos_testkit::sim_behaviors::{Trigger, Effect, Failure, Repetition};
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, HostKey, SharedHostKey, ConfigSimulator,
        LogMessage, ModuleYang, SimulatorHandle, Direction, Simulator,
    };
    use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml};
    use nos_txn::application::apply_plan as appliquer_plan_equipement;
    use nos_txn::application::{OptionsApplication, ApplicationReport};
    use nos_txn::confirmed::{
        ConfirmationInProgress, OptionsConfirmation, ConfirmationReport, cancel, confirm,
        confirmations_state,
    };
    use nos_txn::errors::TxnError;
    use nos_txn::plan::{ModificationTarget, PlanFingerprint, Plan, prepare_plan};
    use nos_txn::tracked::{
        IdTransaction, UnfinishedTransaction, close_transactions_unfinished,
        unfinished_transactions,
    };
    use nos_txn::transaction::{
        ReturnTarget as CibleRetourTxn, TransactionContext, DeviceProvider, Clock,
        OptionsTransaction, PlanTransaction, ResumptionReport, TransactionReport, Transaction,
        start_target_message, resume_transactions, multiple_unfinished_transactions,
    };
    use nos_txn::locks::LockManager;
    use nos_yang::context::YangContext;
    use proptest::prelude::{ProptestConfig, Strategy, prop_assert_eq, proptest};

    const NS: &str = "urn:example:conf";
    const MODULE: &str = "ex-conf";
    const PROFILE_NAME: &str = "profil-j2-test";
    const DESC_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/description";
    const MTU_ETH0: &str = "/ex-conf:conf/interface[nom='eth0']/mtu";
    const ETH1: &str = "/ex-conf:conf/interface[nom='eth1']";
    /// Heure de test : 2023-11-14T22:13:20Z.
    const T0: u64 = 1_700_000_000_000;
    const VAR_CHILD: &str = "NOS_J2_ENFANT";
    const VAR_KEY: &str = "NOS_CLE_MAITRESSE";
    const VAR_KEY_FILE: &str = "NOS_CLE_MAITRESSE_FICHIER";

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
      leaf mtu {
        type uint16;
        must ". >= 576" {
          error-message "mtu trop petit";
        }
      }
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

    fn desc_initial(device: &str) -> String {
        format!("ancienne-{device}")
    }

    /// `<data>` d'un équipement simulé : la description de `eth0` est le paramètre.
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

    fn id(name: &str) -> DeviceId {
        DeviceId::new(name).expect("identifiant d'équipement valide")
    }

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin valide")
    }

    /// Instant de test : `seconds` après `T0`, écrit en ISO 8601 avec `Z`.
    fn iso(seconds: u64) -> String {
        format_timestamp(Timestamp(T0 + 1_000 * seconds))
    }

    /// Premier nombre qui suit le dernier `word` suivi de chiffres.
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

    /// 64 chiffres hexadécimaux.
    fn is_hex64(text: &str) -> bool {
        text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit())
    }

    /// Identifiant (16 chiffres hexadécimaux) de la ligne `transaction <id> : ...` de la sortie.
    fn id_of_output(output: &str) -> String {
        for line in output.lines() {
            if let Some(remains) = line.strip_prefix("transaction ")
                && let Some(word) = remains.split_whitespace().next()
                && word.len() == 16
                && word.chars().all(|c| c.is_ascii_hexdigit())
            {
                return word.to_owned();
            }
        }
        String::new()
    }

    /// Version de la ligne `transaction <id> : appliquée (version <n> ; ...)`.
    fn applied_version(output: &str) -> u64 {
        output
            .lines()
            .find(|l| l.contains(" : appliquée (version "))
            .and_then(|l| count_after(l, "(version "))
            .unwrap_or(0)
    }

    fn base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut text = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let block = (b0 << 16) | (b1 << 8) | b2;
            for (i, offset) in [18, 12, 6, 0].into_iter().enumerate() {
                if i <= chunk.len() {
                    text.push(char::from(ALPHABET[((block >> offset) & 63) as usize]));
                } else {
                    text.push('=');
                }
            }
        }
        text
    }

    fn contains_bytes(millstone: &[u8], needle: &[u8]) -> bool {
        !needle.is_empty() && millstone.windows(needle.len()).any(|w| w == needle)
    }

    /// Arguments d'un bloc par équipement : `--device <name> --set <desc eth0>=<value>`.
    fn blocks(modifications: &[(&str, &str)]) -> Vec<String> {
        let mut v = Vec::new();
        for (name, value) in modifications {
            v.push("--equipement".to_owned());
            v.push((*name).to_owned());
            v.push("--set".to_owned());
            v.push(set(DESC_ETH0, value));
        }
        v
    }

    /// `path_prefix` + `blocks` + `extra`.
    fn cmd(path_prefix: &[&str], blocks: Vec<String>, extra: &[&str]) -> Vec<String> {
        let mut v = a(path_prefix);
        v.extend(blocks);
        v.extend(a(extra));
        v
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

    /// (variable utilisateur, valeur) et (variable mot de passe, valeur) : des variables présentes,
    /// ou, dans le processus enfant des tests de secrets, les deux variables posées par le parent.
    fn two_variables() -> ((String, String), (String, String)) {
        if let (Ok(u), Ok(p)) = (
            std::env::var("NOS_J2_SECRET_U"),
            std::env::var("NOS_J2_SECRET_P"),
        ) {
            return (
                ("NOS_J2_SECRET_U".to_owned(), u),
                ("NOS_J2_SECRET_P".to_owned(), p),
            );
        }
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

    // ------------------------------------------------------------------ aides : moteur

    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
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

    /// Horloge de test commune : fixe, réglée par le banc.
    struct TestClock {
        ms: AtomicU64,
    }

    impl Clock for TestClock {
        fn now(&self) -> Timestamp {
            Timestamp(self.ms.load(Ordering::SeqCst))
        }
    }

    /// Modèles et réglages des équipements du banc (un seul schéma, un seul profil).
    struct BenchProvider {
        schema: Arc<Mutex<Option<Arc<YangContext>>>>,
        profile: DeviceProfile,
    }

    impl DeviceProvider for BenchProvider {
        fn schema(&self, device: &Device) -> Result<Arc<YangContext>, TxnError> {
            let schema = self.schema.lock().ok().and_then(|g| g.clone());
            schema.ok_or_else(|| {
                TxnError::Device(Box::new(DeviceError::IncompatibleProfile {
                    device: device.id.clone(),
                    reason: "modèles non chargés : lancer sync-from ou charger-modeles".to_owned(),
                }))
            })
        }

        fn settings(&self, device: &Device) -> Result<EffectiveSettings, TxnError> {
            device
                .offline_settings(&self.profile)
                .map_err(|e| TxnError::Device(Box::new(e)))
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

    /// Une transaction planifiée avec le délai de confirmation et le jeton demandés.
    type ScheduledTransaction = (Transaction, Option<Duration>, Option<String>);

    /// Le moteur des tests : les vrais modules, une horloge de test, un connecteur qui compte.
    struct BenchEngineDay2 {
        store: Store,
        connector: AccountConnector,
        profile: DeviceProfile,
        folder_cache: PathBuf,
        schema: Arc<Mutex<Option<Arc<YangContext>>>>,
        clock: Arc<TestClock>,
        locks: LockManager,
        provider: BenchProvider,
        /// Transactions planifiées (entre `schedule_transaction` et `apply_transaction`).
        transactions: Mutex<BTreeMap<IdTransaction, ScheduledTransaction>>,
        /// Changement concurrent à écrire dans la copie juste avant l'application (conflit).
        concurrent: Mutex<Option<(DeviceId, String)>>,
        _cache: Folder,
    }

    impl BenchEngineDay2 {
        /// Moteur sans simulateur (le banc en ajoute) ; `counter` compte les connexions.
        fn new(counter: Arc<AtomicUsize>, response_s: u32) -> BenchEngineDay2 {
            let profile = DeviceProfile::from_yaml(&yaml_profile(response_s)).expect("profil");
            let folder =
                Folder(std::env::temp_dir().join(format!("wp219t-cache-{}", random())));
            let schema = Arc::new(Mutex::new(None));
            BenchEngineDay2 {
                store: Store::in_memory().expect("magasin"),
                connector: AccountConnector {
                    internal: NetconfConnector::per_profile(profile.clone()),
                    counter,
                },
                provider: BenchProvider {
                    schema: Arc::clone(&schema),
                    profile: profile.clone(),
                },
                profile,
                folder_cache: folder.0.clone(),
                schema,
                clock: Arc::new(TestClock {
                    ms: AtomicU64::new(T0),
                }),
                locks: LockManager::new(),
                transactions: Mutex::new(BTreeMap::new()),
                concurrent: Mutex::new(None),
                _cache: folder,
            }
        }

        fn now(&self) -> Timestamp {
            self.clock.now()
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

        fn ctx(&self) -> TransactionContext<'_, AccountConnector> {
            TransactionContext::new(
                &self.store,
                &self.connector,
                &self.locks,
                &self.provider,
                self.clock.as_ref(),
            )
        }

        /// Écrit, dans la copie de `id`, le changement d'un autre client (nouvelle description).
        fn write_concurrent(&self, id: &DeviceId, description: &str) {
            let schema = self.schema_load().expect("modèles chargés");
            let prior = self
                .store
                .read_config(id, &schema)
                .expect("lecture de la copie")
                .expect("copie présente");
            let mut after = prior.tree.clone();
            after
                .define_text(&path(DESC_ETH0), description)
                .expect("valeur");
            let difference = diff(&prior.tree, &after).expect("différence");
            self.store
                .validate_commit(NewCommit {
                    author: "autre".to_owned(),
                    message: "changement concurrent".to_owned(),
                    timestamp: self.now(),
                    changes: vec![DeviceChange::Config {
                        device: id.clone(),
                        base: Some(prior.version),
                        difference,
                    }],
                })
                .expect("commit concurrent");
        }

        /// Écrit un commit-marqueur de début (format J2) : une transaction ouverte, sans changement.
        fn mark_start_j2(&self, id: &DeviceId, n: u64) {
            let schema = self.schema_load().expect("modèles chargés");
            let base = self
                .store
                .read_config(id, &schema)
                .expect("lecture")
                .map(|c| c.version);
            let tx = IdTransaction::from_value(n);
            let message = start_target_message(
                tx,
                id,
                &PlanFingerprint::from_bytes([n as u8; 32]),
                &PlanFingerprint::from_bytes([(n as u8).wrapping_add(1); 32]),
            );
            self.store
                .validate_commit(NewCommit {
                    author: "testeur".to_owned(),
                    message,
                    timestamp: self.now(),
                    changes: vec![DeviceChange::Config {
                        device: id.clone(),
                        base,
                        difference: Difference::empty(schema),
                    }],
                })
                .expect("commit-marqueur");
        }
    }

    impl Engine for BenchEngineDay2 {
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

    impl TransactionsEngine for BenchEngineDay2 {
        async fn schedule_transaction(
            &self,
            targets: Vec<(DeviceId, ModificationTarget)>,
            confirmed: Option<Duration>,
            persist: Option<String>,
        ) -> Result<PlanTransaction, NorthError> {
            let mut transaction = Transaction::new_value();
            for (device, target) in targets {
                transaction.modify(device, target).map_err(and)?;
            }
            let mut options = OptionsTransaction::new_items(&self.author_by_default(), "");
            options.confirmed = confirmed;
            options.persist.clone_from(&persist);
            let plan = transaction.schedule(&self.ctx(), &options).map_err(and)?;
            if let Ok(mut m) = self.transactions.lock() {
                m.insert(plan.id, (transaction, confirmed, persist));
            }
            Ok(plan)
        }

        async fn apply_transaction(
            &self,
            plan: &PlanTransaction,
            fingerprint: Option<PlanFingerprint>,
            message: &str,
            author: &str,
        ) -> Result<TransactionReport, NorthError> {
            let entry = self
                .transactions
                .lock()
                .ok()
                .and_then(|mut m| m.remove(&plan.id));
            let (transaction, confirmed, persist) = entry.ok_or_else(|| NorthError::Usage {
                message: "plan inconnu du moteur de test".to_owned(),
            })?;
            let concurrent = self.concurrent.lock().ok().and_then(|mut g| g.take());
            if let Some((device, description)) = concurrent {
                self.write_concurrent(&device, &description);
            }
            let mut options = OptionsTransaction::new_items(author, message);
            options.fingerprint_expected = fingerprint;
            options.confirmed = confirmed;
            options.persist = persist;
            transaction
                .apply(&self.ctx(), plan, &options)
                .await
                .map_err(and)
        }

        async fn confirm_transaction(
            &self,
            id: Option<IdTransaction>,
            persist_id: Option<&str>,
            message: Option<&str>,
            author: &str,
        ) -> Result<ConfirmationReport, NorthError> {
            let mut options = OptionsConfirmation::new_items(author);
            options.message = message.map(str::to_owned);
            options.persist_id = persist_id.map(str::to_owned);
            confirm(&self.ctx(), id, &options).await.map_err(and)
        }

        async fn cancel_transaction(
            &self,
            id: Option<IdTransaction>,
            persist_id: Option<&str>,
            author: &str,
        ) -> Result<ConfirmationReport, NorthError> {
            let mut options = OptionsConfirmation::new_items(author);
            options.persist_id = persist_id.map(str::to_owned);
            cancel(&self.ctx(), id, &options).await.map_err(and)
        }

        async fn transaction_states(&self) -> Result<Vec<ConfirmationInProgress>, NorthError> {
            confirmations_state(&self.store, self.now()).map_err(and)
        }

        async fn resume_transactions(
            &self,
            author: &str,
            overwrite: bool,
        ) -> Result<ResumptionReport, NorthError> {
            resume_transactions(&self.ctx(), author, overwrite)
                .await
                .map_err(and)
        }

        async fn modify_device(
            &self,
            id: &DeviceId,
            modification: DeviceModification,
            author: &str,
        ) -> Result<Option<CommitNumber>, NorthError> {
            Inventory::on(&self.store)
                .modify(
                    id,
                    modification,
                    std::slice::from_ref(&self.profile.name),
                    author,
                    self.now(),
                )
                .map_err(ee)
        }

        async fn record_credentials(
            &self,
            id: &DeviceId,
            var_user: &str,
            var_password: &str,
            author: &str,
        ) -> Result<CommitNumber, NorthError> {
            let read = |variable: &str| -> Result<String, NorthError> {
                match std::env::var(variable) {
                    Ok(v) if !v.is_empty() => Ok(v),
                    _ => Err(ee(DeviceError::AbsentCredentials {
                        device: id.clone(),
                        variable: variable.to_owned(),
                    })),
                }
            };
            let user = read(var_user)?;
            let password = read(var_password)?;
            let key = MasterKey::from_environment().map_err(ee)?;
            let digits = encrypt(&user, &password, &key, id).map_err(ee)?;
            let modification = DeviceModification {
                identifiers: Some(CredentialsSource::Digits(digits)),
                ..DeviceModification::default()
            };
            let number_value = self.modify_device(id, modification, author).await?;
            number_value.ok_or_else(|| NorthError::Usage {
                message: "identifiants inchangés".to_owned(),
            })
        }

        async fn read_config_a(
            &self,
            id: &DeviceId,
            instant: Timestamp,
        ) -> Result<Option<DataTree>, NorthError> {
            self.device(id)?;
            let schema = self.models(id).await?;
            self.store
                .read_version_a(id, instant, &schema)
                .map_err(es)
        }

        async fn log_filter(
            &self,
            filter: &HistoryFilter,
        ) -> Result<Vec<CommitSummary>, NorthError> {
            self.store
                .versions_between(&TimeFilter {
                    since: filter.since,
                    until: filter.until,
                    device: filter.device.clone(),
                    author: filter.author.clone(),
                    ..TimeFilter::default()
                })
                .map_err(es)
        }

        async fn history_of_path(
            &self,
            filter: &HistoryFilter,
        ) -> Result<Vec<LinePath>, NorthError> {
            let (Some(device), Some(path)) = (&filter.device, &filter.path) else {
                return Err(NorthError::Usage {
                    message: "--chemin exige --equipement".to_owned(),
                });
            };
            let schema = self.models(device).await?;
            let (normalized, _) = path
                .resolve(&schema)
                .map_err(|e| NorthError::Data(Box::new(e)))?;
            let lines = self
                .store
                .history_path(
                    device,
                    &normalized,
                    &TimeFilter {
                        since: filter.since,
                        until: filter.until,
                        author: filter.author.clone(),
                        ..TimeFilter::default()
                    },
                    &schema,
                )
                .map_err(es)?;
            Ok(lines
                .into_iter()
                .map(|l| LinePath {
                    commit: l.commit,
                    nature: match l.nature {
                        NatureChangementStore::Creation => ChangeNature::Creation,
                        NatureChangementStore::Modification => ChangeNature::Modification,
                        NatureChangementStore::Deletion => ChangeNature::Deletion,
                    },
                })
                .collect())
        }

        async fn prepare_return(
            &self,
            target: CommitNumber,
            devices: &[DeviceId],
        ) -> Result<PreparedRollback, NorthError> {
            for device in devices {
                self.device(device)?;
            }
            let scope = if devices.is_empty() {
                ReturnScope::All
            } else {
                ReturnScope::Devices(devices.to_vec())
            };
            // Tous les équipements du banc partagent un seul schéma.
            let schema = self.schema_load().ok_or_else(|| NorthError::Usage {
                message: "modèles non chargés : lancer sync-from ou charger-modeles".to_owned(),
            })?;
            let preparation = match self.store.prepare_return(target, &scope, &schema) {
                Ok(p) => p,
                Err(StorageError::UnknownCommit { .. }) => {
                    return Err(NorthError::Usage {
                        message: format!("version {target} inconnue"),
                    });
                }
                Err(e) => return Err(es(e)),
            };
            Ok(PreparedRollback {
                target,
                blocks: preparation
                    .devices
                    .into_iter()
                    .map(|e| CibleRetourTxn {
                        device: e.device,
                        target: e.target,
                        base: e.current_version,
                    })
                    .collect(),
                ignored_fields: preparation
                    .ignored_fields
                    .into_iter()
                    .map(|i| {
                        (
                            i.device,
                            format!("pas de configuration à la version {target}"),
                        )
                    })
                    .collect(),
            })
        }
    }

    // ------------------------------------------------------------------ aides : banc

    /// Résultat d'une commande.
    struct Output {
        code: ExitCode,
        out: String,
        err: String,
    }

    async fn launch_on(engine: &BenchEngineDay2, args: &[String]) -> Output {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = execute_j2(args, engine, &mut out, &mut err).await;
        Output {
            code,
            out: String::from_utf8_lossy(&out).into_owned(),
            err: String::from_utf8_lossy(&err).into_owned(),
        }
    }

    struct Bench {
        sims: BTreeMap<String, SimulatorHandle>,
        engine: BenchEngineDay2,
        counter: Arc<AtomicUsize>,
        host_key: Arc<SharedHostKey>,
        /// Secondes écoulées depuis `T0` (horloge du moteur et horloges manuelles des simulateurs).
        elapsed: AtomicU64,
        variable_user: String,
        variable_password: String,
        value_user: String,
        value_password: String,
    }

    async fn start_sim(
        name: &str,
        key: &Arc<SharedHostKey>,
        user: &str,
        password: &str,
        outages: Vec<Failure>,
    ) -> SimulatorHandle {
        let mut config = ConfigSimulator::new_j2(
            &format!("sim-wp219t-{name}"),
            AuthentificationSim::Password {
                user: user.to_owned(),
                password: password.to_owned(),
            },
        );
        config.host_key = HostKey::Shared(Arc::clone(key));
        config.manual_clock = true;
        config.modules = vec![ModuleYang {
            name: MODULE.to_owned(),
            revision: "2024-01-01".to_owned(),
            namespace_names: NS.to_owned(),
            text: YANG.to_owned(),
        }];
        config.capabilities_additional =
            vec![format!("{NS}?module={MODULE}&revision=2024-01-01")];
        config.config_initial = Some(Arc::new(config_sim(&desc_initial(name))));
        config.behaviors.outages = outages;
        Simulator::start(config).await.expect("simulateur")
    }

    impl Bench {
        /// Simulateurs J2 pour les noms donnés ; aucun équipement n'est encore déclaré.
        async fn start(names: &[&str]) -> Bench {
            let ((nom_u, val_u), (nom_p, val_p)) = two_variables();
            let host_key = Arc::new(SharedHostKey::generate().expect("clé d'hôte"));
            let mut sims = BTreeMap::new();
            for name in names {
                let sim = start_sim(name, &host_key, &val_u, &val_p, Vec::new()).await;
                sims.insert((*name).to_owned(), sim);
            }
            let counter = Arc::new(AtomicUsize::new(0));
            Bench {
                sims,
                engine: BenchEngineDay2::new(Arc::clone(&counter), 10),
                counter,
                host_key,
                elapsed: AtomicU64::new(0),
                variable_user: nom_u,
                variable_password: nom_p,
                value_user: val_u,
                value_password: val_p,
            }
        }

        /// `r1` et `r2` déclarés et synchronisés.
        async fn ready() -> Bench {
            let bench = Bench::start(&["r1", "r2"]).await;
            bench.add("r1").await;
            bench.add("r2").await;
            bench
        }

        /// Déclare l'équipement (adresse de son simulateur) puis le synchronise ; rend la version de
        /// la synchronisation.
        async fn add(&self, name: &str) -> u64 {
            let sim = self.sim(name);
            let port = sim.address().port().to_string();
            let fingerprint = sim.fingerprint_host_key();
            let s = self
                .launch(&[
                    "equipement",
                    name,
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
                .await;
            assert_eq!(s.code, ExitCode::Success, "ajouter {name} : {}", s.err);
            let s = self.launch(&["equipement", name, "sync-from"]).await;
            assert_eq!(s.code, ExitCode::Success, "sync-from {name} : {}", s.err);
            count_after(&s.out, "version ").expect("version de la synchronisation")
        }

        fn sim(&self, name: &str) -> &SimulatorHandle {
            self.sims.get(name).expect("simulateur du banc")
        }

        async fn launch(&self, l: &[&str]) -> Output {
            launch_on(&self.engine, &a(l)).await
        }

        async fn launch_v(&self, args: Vec<String>) -> Output {
            launch_on(&self.engine, &args).await
        }

        /// Place l'horloge du moteur et celle des simulateurs à `T0` + `seconds` (jamais en arrière).
        fn set(&self, seconds: u64) {
            let prior = self.elapsed.swap(seconds, Ordering::SeqCst);
            self.engine
                .clock
                .ms
                .store(T0 + 1_000 * seconds, Ordering::SeqCst);
            if seconds > prior {
                for sim in self.sims.values() {
                    sim.advance(Duration::from_secs(seconds - prior));
                }
            }
        }

        fn connections(&self) -> usize {
            self.counter.load(Ordering::SeqCst)
        }

        fn last(&self) -> u64 {
            self.engine
                .store
                .last_commit()
                .expect("dernier commit")
                .map_or(0, |n| n.0)
        }

        /// Tout le journal, du plus récent au plus ancien.
        fn log(&self) -> Vec<CommitSummary> {
            self.engine
                .store
                .log(&LogFilter::default())
                .expect("journal")
        }

        /// Commits de config réels (message de succès avec identifiant de transaction) après `n`.
        fn commits_success_after(&self, n: u64) -> Vec<CommitSummary> {
            self.log()
                .into_iter()
                .filter(|c| c.number_value.0 > n && IdTransaction::from_message(&c.message).is_some())
                .collect()
        }

        /// Messages d'écriture reçus par les simulateurs (`lock`, `edit-config`, `commit`).
        fn writes_received(&self) -> Vec<LogMessage> {
            self.sims
                .values()
                .flat_map(SimulatorHandle::log)
                .filter(|m| m.direction == Direction::Received && !m.xml.contains("<hello"))
                .filter(|m| {
                    ["lock>", "lock/>", "edit-config", "commit"]
                        .iter()
                        .any(|word| m.xml.contains(word))
                })
                .collect()
        }

        /// Configuration `running` de l'équipement simulé, en XML.
        fn running(&self, name: &str) -> String {
            self.sim(name).config(Datastore::Running).serialize()
        }

        /// Plan de référence calculé par le moteur pour les descriptions données (config voulue).
        async fn plan_reference(&self, modifications: &[(&str, &str)]) -> PlanTransaction {
            let mut targets = Vec::new();
            for (name, description) in modifications {
                let identifier = id(name);
                let mut desired = self
                    .engine
                    .read_config(&identifier, None)
                    .await
                    .expect("lecture de la copie")
                    .expect("copie présente");
                desired
                    .define_text(&path(DESC_ETH0), description)
                    .expect("valeur");
                targets.push((identifier, ModificationTarget::Wanted(desired)));
            }
            self.engine
                .schedule_transaction(targets, None, None)
                .await
                .expect("plan de référence")
        }

        /// Fait pointer `name` vers un nouveau simulateur (même clé, mêmes identifiants) qui a les pannes
        /// données : la synchronisation de départ a été faite sur l'ancien, sans panne.
        async fn redirect_to_sim_on_failure(&mut self, name: &str, outages: Vec<Failure>) {
            let sim = start_sim(
                name,
                &self.host_key,
                &self.value_user,
                &self.value_password,
                outages,
            )
            .await;
            let port = sim.address().port().to_string();
            let s = self
                .launch(&["equipement", name, "modifier", "--port", &port])
                .await;
            assert_eq!(s.code, ExitCode::Success, "modifier {name} : {}", s.err);
            self.sims.insert(name.to_owned(), sim);
        }
    }

    fn failure_commit_cut_then_connections_refused() -> Vec<Failure> {
        vec![
            Failure {
                trigger: Trigger::Operation("commit".to_owned()),
                effect: Effect::CutConnection,
                repetition: Repetition::Once,
            },
            Failure {
                trigger: Trigger::AfterConnections(1),
                effect: Effect::RefuseConnection,
                repetition: Repetition::Always,
            },
        ]
    }

    // ------------------------------------------------------------------ aides : processus enfant

    /// Relance ce binaire de test sur un seul test (`--exact`), avec le mode et l'environnement donnés.
    fn launch_child(
        test: &str,
        mode: &str,
        env: &[(&str, &str)],
        without: &[&str],
    ) -> std::process::Output {
        let exe = std::env::current_exe().expect("chemin du binaire de test");
        let mut command = std::process::Command::new(exe);
        command
            .arg(format!("tests::{test}"))
            .args(["--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_CHILD, mode);
        for (name, value) in env {
            command.env(name, value);
        }
        for name in without {
            command.env_remove(name);
        }
        command.output().expect("lancement du processus enfant")
    }

    fn child_text(output: &std::process::Output) -> String {
        format!(
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    }

    /// Clé maîtresse de test (32 octets) en base 64, et valeurs secrètes reconnaissables.
    fn secrets_test() -> (String, String, String) {
        let hex = format!(
            "{}{}{}{}",
            random(),
            random(),
            random(),
            random()
        );
        let key = base64(&hex.as_bytes()[..32]);
        (
            key,
            format!("Zu9-{}-secret", random()),
            format!("Zp9-{}-secret", random()),
        )
    }

    fn contains_one_secret(text: &str, secrets: &[&str]) -> bool {
        secrets.iter().any(|s| !s.is_empty() && text.contains(s))
    }

    /// Corps exécuté dans le processus enfant : `device r1 identifiers` (voir le test parent).
    async fn child_credentials_body(mode: &str) {
        let counter = Arc::new(AtomicUsize::new(0));
        let engine = BenchEngineDay2::new(counter, 10);
        let addition = launch_on(
            &engine,
            &a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                "2022",
                "--profil",
                PROFILE_NAME,
                "--empreinte-hote",
                "SHA256:abc",
                "--var-utilisateur",
                "NOS_J2_ANC_U",
                "--var-mot-de-passe",
                "NOS_J2_ANC_P",
            ]),
        )
        .await;
        assert_eq!(addition.code, ExitCode::Success, "ajouter : {}", addition.err);
        let user = std::env::var("NOS_J2_V_U").unwrap_or_default();
        let password = std::env::var("NOS_J2_V_P").unwrap_or_default();
        let key = std::env::var(VAR_KEY).unwrap_or_default();
        let secrets = [user.as_str(), password.as_str(), key.as_str()];
        let prior = engine.store.last_commit().expect("dernier commit");
        let s = launch_on(
            &engine,
            &a(&[
                "equipement",
                "r1",
                "identifiants",
                "--var-utilisateur",
                "NOS_J2_V_U",
                "--var-mot-de-passe",
                "NOS_J2_V_P",
            ]),
        )
        .await;
        let list = launch_on(&engine, &a(&["equipements"])).await;
        let history_view = launch_on(&engine, &a(&["historique", "--equipement", "r1"])).await;
        let record = Inventory::on(&engine.store)
            .obtain(&id("r1"))
            .expect("lecture de la fiche")
            .expect("fiche présente");
        let after = engine.store.last_commit().expect("dernier commit");
        // Aucune sortie, aucune erreur, aucun `Debug` ni octet de la fiche ne contient un secret.
        for (name, text) in [
            ("sortie", &s.out),
            ("erreur", &s.err),
            ("equipements", &list.out),
            ("historique", &history_view.out),
            ("debug", &format!("{record:?}")),
        ] {
            assert!(
                !contains_one_secret(text, &secrets),
                "un secret apparaît dans : {name}"
            );
        }
        let bytes = encode_record(&record);
        for secret in secrets {
            assert!(
                !contains_bytes(&bytes, secret.as_bytes()),
                "un secret est dans les octets de la fiche"
            );
        }
        match mode {
            "ok" => {
                assert_eq!(s.code, ExitCode::Success, "identifiants : {}", s.err);
                assert_eq!(s.out, "r1 : identifiants enregistrés (chiffrés)\n");
                assert!(s.err.is_empty(), "erreur : {}", s.err);
                assert!(
                    matches!(record.identifiers, CredentialsSource::Digits(_)),
                    "la fiche doit porter des identifiants chiffrés"
                );
                assert_ne!(prior, after, "un commit d'inventaire était attendu");
            }
            "sans_cle" => {
                assert_eq!(s.code, ExitCode::Device, "erreur : {}", s.err);
                assert!(
                    s.err.contains(VAR_KEY),
                    "la variable de la clé n'est pas nommée : {}",
                    s.err
                );
                assert!(s.out.is_empty());
                assert_eq!(prior, after, "rien ne devait être écrit");
                assert!(matches!(
                    record.identifiers,
                    CredentialsSource::Environment { .. }
                ));
            }
            "sans_variable" => {
                assert_eq!(s.code, ExitCode::Device, "erreur : {}", s.err);
                assert!(
                    s.err.contains("NOS_J2_V_P"),
                    "la variable absente n'est pas nommée : {}",
                    s.err
                );
                assert!(s.out.is_empty());
                assert_eq!(prior, after, "rien ne devait être écrit");
                assert!(matches!(
                    record.identifiers,
                    CredentialsSource::Environment { .. }
                ));
            }
            other => panic!("mode d'enfant inconnu : {other}"),
        }
    }

    /// Corps exécuté dans le processus enfant : `devices` avant et après l'enregistrement.
    async fn child_devices_body() {
        let counter = Arc::new(AtomicUsize::new(0));
        let engine = BenchEngineDay2::new(counter, 10);
        let addition = launch_on(
            &engine,
            &a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "127.0.0.1",
                "--port",
                "2022",
                "--profil",
                PROFILE_NAME,
                "--empreinte-hote",
                "SHA256:abc",
                "--var-utilisateur",
                "NOS_J2_ANC_U",
                "--var-mot-de-passe",
                "NOS_J2_ANC_P",
            ]),
        )
        .await;
        assert_eq!(addition.code, ExitCode::Success, "ajouter : {}", addition.err);
        let prior = launch_on(&engine, &a(&["equipements"])).await;
        let ident = launch_on(
            &engine,
            &a(&[
                "equipement",
                "r1",
                "identifiants",
                "--var-utilisateur",
                "NOS_J2_V_U",
                "--var-mot-de-passe",
                "NOS_J2_V_P",
            ]),
        )
        .await;
        assert_eq!(
            ident.code,
            ExitCode::Success,
            "identifiants : {}",
            ident.err
        );
        let after = launch_on(&engine, &a(&["equipements"])).await;
        let line = format!("r1  127.0.0.1:2022  {PROFILE_NAME}\n");
        assert_eq!(prior.out, line);
        assert_eq!(after.out, line);
        let user = std::env::var("NOS_J2_V_U").unwrap_or_default();
        let password = std::env::var("NOS_J2_V_P").unwrap_or_default();
        for text in [&prior.out, &after.out, &prior.err, &after.err] {
            assert!(!text.contains("NOS_J2_"), "un nom de variable est affiché");
            assert!(
                !contains_one_secret(text, &[user.as_str(), password.as_str()]),
                "une valeur d'identifiant est affichée"
            );
        }
    }

    /// Applique une modification de `r1` seul (description de `eth0`).
    async fn apply_r1(bench: &Bench, description: &str, extra: &[&str]) -> Output {
        bench.launch_v(cmd(
            &["transaction", "appliquer"],
            blocks(&[("r1", description)]),
            extra,
        ))
        .await
    }

    /// `r1` et `r2` synchronisés (version `v1`), puis une transaction qui change les deux
    /// (`x1-r1`, `x1-r2`) à `T0` + 100 s, puis, si demandé, `r3` ajouté (donc sans configuration à
    /// `v1`). Rend le banc, `v1` et la version de la transaction.
    async fn bench_return(with_r3: bool) -> (Bench, u64, u64) {
        let bench = Bench::start(&["r1", "r2", "r3"]).await;
        bench.add("r1").await;
        bench.add("r2").await;
        let v1 = bench.last();
        bench.set(100);
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "x1-r1"), ("r2", "x1-r2")]),
                &["--message", "x1"],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "transaction : {}", s.err);
        let version = applied_version(&s.out);
        if with_r3 {
            bench.add("r3").await;
        }
        (bench, v1, version)
    }

    fn usage(res: Result<CommandJ2, NorthError>) -> String {
        match res {
            Err(NorthError::Usage { message }) => message,
            other => panic!("ErreurNord::Usage attendue, obtenu {other:?}"),
        }
    }

    // ------------------------------------------------------------------ tests : analyse

    // exigence: NSO-TXN-DRYRUN-01
    #[test]
    fn j2_parse_device_blocks() {
        let args = a(&[
            "transaction",
            "appliquer",
            "--equipement",
            "r1",
            "--set",
            &set(DESC_ETH0, "1"),
            "--equipement",
            "r2",
            "--delete",
            ETH1,
            "--message",
            "deploy",
        ]);
        match parse_arguments_j2(&args) {
            Ok(CommandJ2::TransactionApply {
                blocks: les_blocs,
                fingerprint,
                message,
                author,
                confirmed,
                persist,
            }) => {
                assert_eq!(les_blocs.len(), 2, "un bloc par --equipement");
                assert_eq!(
                    les_blocs[0],
                    DeviceBlock {
                        id: id("r1"),
                        modifications: vec![Modification::Define {
                            path: path(DESC_ETH0),
                            value: "1".to_owned()
                        }],
                    }
                );
                assert_eq!(
                    les_blocs[1],
                    DeviceBlock {
                        id: id("r2"),
                        modifications: vec![Modification::Delete {
                            path: path(ETH1)
                        }],
                    }
                );
                assert_eq!(message, Some("deploy".to_owned()));
                assert!(fingerprint.is_none() && author.is_none());
                assert!(confirmed.is_none() && persist.is_none());
            }
            other => panic!("transaction appliquer : {other:?}"),
        }
        // Plusieurs modifications d'un bloc gardent l'ordre de la ligne ; le même équipement dans
        // deux blocs donne deux blocs (c'est `Transaction::modify` qui le refuse).
        let args = a(&[
            "transaction",
            "plan",
            "--equipement",
            "r1",
            "--set",
            &set(DESC_ETH0, "a"),
            "--delete",
            ETH1,
            "--equipement",
            "r1",
            "--set",
            &set(MTU_ETH0, "1400"),
            "--format",
            "xml",
        ]);
        match parse_arguments_j2(&args) {
            Ok(CommandJ2::TransactionPlan {
                blocks: les_blocs,
                format,
            }) => {
                assert_eq!(les_blocs.len(), 2);
                assert_eq!(les_blocs[0].modifications.len(), 2);
                assert!(matches!(
                    les_blocs[0].modifications[1],
                    Modification::Delete { .. }
                ));
                assert_eq!(les_blocs[1].id, id("r1"));
                assert_eq!(format, OutputFormat::Xml);
            }
            other => panic!("transaction plan : {other:?}"),
        }
        // Options de `transaction apply`.
        let e = PlanFingerprint::from_bytes([7; 32]);
        let base = blocks(&[("r1", "a")]);
        let attempts: Vec<(Vec<&str>, Option<ConfirmedTimeout>)> = vec![
            (vec!["--confirme"], Some(ConfirmedTimeout::DefaultValue)),
            (vec!["--confirme", "90"], Some(ConfirmedTimeout::Seconds(90))),
            (
                vec!["--confirme", "--persist", "jeton-1"],
                Some(ConfirmedTimeout::DefaultValue),
            ),
            (vec!["--persist", "jeton-1"], None),
        ];
        for (extra, expected) in attempts {
            let mut v = cmd(&["transaction", "appliquer"], base.clone(), &extra);
            v.extend(a(&["--empreinte", &e.to_string(), "--auteur", "alice"]));
            match parse_arguments_j2(&v) {
                Ok(CommandJ2::TransactionApply {
                    confirmed,
                    persist,
                    fingerprint,
                    author,
                    ..
                }) => {
                    assert_eq!(confirmed, expected, "arguments {extra:?}");
                    assert_eq!(persist.is_some(), extra.contains(&"--persist"));
                    assert_eq!(fingerprint, Some(e));
                    assert_eq!(author, Some("alice".to_owned()));
                }
                other => panic!("transaction appliquer {extra:?} : {other:?}"),
            }
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn j2_parse_usage_errors() {
        let b = blocks(&[("r1", "a")]);
        let case: Vec<(Vec<String>, Vec<&str>)> = vec![
            (
                a(&["transaction", "appliquer", "--equipement", "r1"]),
                vec![],
            ),
            (
                a(&["transaction", "appliquer", "--set", &set(DESC_ETH0, "a")]),
                vec!["--set", "--equipement"],
            ),
            (
                cmd(
                    &["transaction", "appliquer"],
                    b.clone(),
                    &["--confirme", "abc"],
                ),
                vec!["--confirme"],
            ),
            (
                cmd(
                    &["transaction", "appliquer"],
                    b.clone(),
                    &["--confirme", "0"],
                ),
                vec!["--confirme"],
            ),
            (
                cmd(&["transaction", "plan"], b.clone(), &["--bidule"]),
                vec!["--bidule"],
            ),
            (
                cmd(&["transaction", "appliquer"], b.clone(), &["--message"]),
                vec!["--message"],
            ),
            (
                cmd(
                    &["transaction", "appliquer"],
                    b.clone(),
                    &["--persist", "a b"],
                ),
                vec!["--persist"],
            ),
            (
                cmd(&["transaction", "plan"], b.clone(), &["--format", "yaml"]),
                vec!["--format"],
            ),
            (a(&["transaction", "plan"]), vec![]),
            (a(&["transaction"]), vec![]),
            (a(&["transaction", "bidule"]), vec!["bidule"]),
            (a(&["retour"]), vec!["retour", "numéro", "numero"]),
            (a(&["retour", "0"]), vec!["retour", "numéro", "numero"]),
            (a(&["retour", "abc"]), vec!["retour", "numéro", "numero"]),
            (a(&["retour", "3", "--equipement"]), vec!["--equipement"]),
            (
                a(&["historique", "--chemin", DESC_ETH0]),
                vec!["--chemin", "--equipement"],
            ),
            (a(&["historique", "--depuis"]), vec!["--depuis"]),
            (a(&["equipement", "r1", "modifier"]), vec![]),
            (
                a(&["equipement", "r1", "modifier", "--port", "abc"]),
                vec!["--port"],
            ),
            (
                a(&[
                    "equipement",
                    "r1",
                    "identifiants",
                    "--var-utilisateur",
                    "VAR_U",
                ]),
                vec!["--var-mot-de-passe"],
            ),
            (
                a(&[
                    "equipement",
                    "r1",
                    "show-config",
                    "--a",
                    "2023-11-14T22:13:20Z",
                    "--version",
                    "3",
                ]),
                vec!["--a", "--version"],
            ),
        ];
        for (args, fragments) in case {
            let message = usage(parse_arguments_j2(&args));
            assert!(!message.is_empty(), "message vide pour {args:?}");
            assert!(
                fragments.is_empty() || fragments.iter().any(|f| message.contains(f)),
                "le message « {message} » ne nomme pas l'argument fautif de {args:?}"
            );
        }
        // Les options globales de J2 : entier >= 1, une seule fois ; `--timeout-lock 0` accepté.
        for args in [
            a(&["--parallelisme", "0", "transaction", "etat"]),
            a(&["--parallelisme", "2000", "transaction", "etat"]),
            a(&["--delai-decision", "abc", "transaction", "etat"]),
            a(&[
                "--delai-decision",
                "60",
                "--delai-decision",
                "70",
                "transaction",
                "etat",
            ]),
            a(&["--delai-preparation"]),
        ] {
            match separate_globals_j2(&args) {
                Err(NorthError::Usage { message }) => assert!(message.contains("--")),
                other => panic!(
                    "Usage attendue pour {args:?}, obtenu {:?}",
                    other.map(|_| ())
                ),
            }
        }
        let args = a(&[
            "--delai-verrou",
            "0",
            "--delai-preparation",
            "5",
            "--parallelisme",
            "8",
            "--metriques-fichier",
            "m.txt",
            "transaction",
            "etat",
        ]);
        match separate_globals_j2(&args) {
            Ok((globals, remains)) => {
                assert_eq!(globals.lock_timeout, Some(Duration::ZERO));
                assert_eq!(globals.prepare_timeout, Some(Duration::from_secs(5)));
                assert_eq!(globals.parallelism, Some(8));
                assert_eq!(globals.file_metrics, Some(PathBuf::from("m.txt")));
                assert_eq!(remains, &a(&["transaction", "etat"])[..]);
            }
            Err(e) => panic!("options globales valides refusées : {e}"),
        }
    }

    // exigence: NSO-CLI-AFFICHAGE-06
    #[test]
    fn j2_parse_iso8601_instants() {
        let t = Timestamp(T0);
        assert_eq!(parse_instant("2023-11-14T22:13:20Z").ok(), Some(t));
        assert_eq!(parse_instant("2023-11-14T23:13:20+01:00").ok(), Some(t));
        assert_eq!(parse_instant("2023-11-14T20:13:20-02:00").ok(), Some(t));
        assert_eq!(
            parse_instant("2023-11-14T22:13:20.250Z").ok(),
            Some(Timestamp(T0 + 250))
        );
        for bad in [
            "2023-11-14",
            "14/11/2023",
            "2023-13-01T00:00:00Z",
            "2023-11-14T22:13:20",
            "",
        ] {
            match parse_instant(bad) {
                Err(NorthError::Usage { message }) => assert!(
                    message.contains("AAAA-MM-JJThh:mm:ss"),
                    "le message ne cite pas la forme attendue : {message}"
                ),
                other => panic!("Usage attendue pour « {bad} », obtenu {other:?}"),
            }
        }
        // Les mêmes règles par les arguments : bornes de `history_log`, instant de `show-config`.
        let args = a(&[
            "historique",
            "--depuis",
            "2023-11-14T23:13:20+01:00",
            "--jusqu-a",
            "2023-11-14T22:13:20.250Z",
        ]);
        match parse_arguments_j2(&args) {
            Ok(CommandJ2::HistoryJ2 { filter }) => {
                assert_eq!(filter.since, Some(t));
                assert_eq!(filter.until, Some(Timestamp(T0 + 250)));
            }
            other => panic!("historique : {other:?}"),
        }
        let message = usage(parse_arguments_j2(&a(&[
            "historique",
            "--depuis",
            "2023-11-14",
        ])));
        assert!(
            message.contains("AAAA-MM-JJThh:mm:ss"),
            "message : {message}"
        );
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn j2_parse_options_without_copied_value() {
        let secret = format!("Zq9-{}-secret", random());
        let b = blocks(&[("r1", "a")]);
        let bad_items: Vec<Vec<String>> = vec![
            cmd(
                &["transaction", "appliquer"],
                b.clone(),
                &["--confirme", &secret],
            ),
            cmd(
                &["transaction", "appliquer"],
                b.clone(),
                &["--persist", &format!("{secret}!")],
            ),
            cmd(&["transaction", "plan"], b.clone(), &["--format", &secret]),
            cmd(&["transaction", "plan"], b.clone(), &["--bidule", &secret]),
            a(&["transaction", "confirmer", &secret]),
            a(&["transaction", "etat", &secret]),
            a(&["retour", &secret]),
            a(&["historique", "--depuis", &secret]),
            a(&["historique", "--jusqu-a", &secret]),
            a(&["historique", "--limite", &secret]),
            a(&["equipement", "r1", "modifier", "--port", &secret]),
            a(&["equipement", "r1", "show-config", "--a", &secret]),
            a(&["equipement", "r1", "show-config", "--version", &secret]),
            a(&["equipement", "r1", "identifiants", "--bidule", &secret]),
        ];
        for args in bad_items {
            match parse_arguments_j2(&args) {
                Err(e @ NorthError::Usage { .. }) => {
                    assert!(!e.to_string().contains(&secret), "valeur recopiée : {e}");
                    assert!(
                        !format!("{e:?}").contains(&secret),
                        "valeur recopiée dans Debug"
                    );
                }
                other => panic!("Usage attendue pour {args:?}, obtenu {other:?}"),
            }
        }
        let globals = a(&["--delai-preparation", &secret, "transaction", "etat"]);
        match separate_globals_j2(&globals) {
            Err(e) => assert!(!e.to_string().contains(&secret), "valeur recopiée : {e}"),
            Ok(_) => panic!("une valeur non numérique doit être refusée"),
        }
        // Une commande valide ne porte pas les valeurs dans son `Debug`.
        let ok = parse_arguments_j2(&cmd(
            &["transaction", "appliquer"],
            blocks(&[("r1", &secret)]),
            &["--message", &secret, "--auteur", &secret],
        ));
        match ok {
            Ok(c) => assert!(
                !format!("{c:?}").contains(&secret),
                "Debug recopie une valeur"
            ),
            Err(e) => panic!("commande valide refusée : {e}"),
        }
    }

    // exigence: NSO-CLI-CONFIG-09
    #[test]
    fn j2_help_contains_j2_commands() {
        let text = help_j2();
        for line in [
            "nos-server [globales] transaction plan <bloc>... [--format texte|xml]",
            "nos-server [globales] transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<secondes>]] [--persist <jeton>]",
            "nos-server [globales] transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]",
            "nos-server [globales] transaction etat [<id>]",
            "nos-server [globales] transaction reprendre [--auteur <nom>] [--ecraser]",
            "nos-server [globales] equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]",
            "nos-server [globales] equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]",
            "nos-server [globales] equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]",
            "nos-server [globales] historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--marqueurs]",
            "nos-server [globales] retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]",
            "<bloc> := --equipement <id> <modification>...",
        ] {
            assert!(
                text.contains(line),
                "ligne de grammaire absente : {line}"
            );
        }
        // Les lignes de J1 y sont toujours ; aucune option qui prend un secret.
        for line in help().lines().map(str::trim).filter(|l| !l.is_empty()) {
            assert!(text.contains(line), "ligne de J1 absente : {line}");
        }
        for option in ["--mot-de-passe", "--password", "--secret", "--otlp"] {
            assert!(
                !text.contains(option),
                "option inattendue dans l'aide : {option}"
            );
        }
    }

    // exigence: NSO-CLI-CONFIG-09
    #[test]
    fn j2_parse_simple_commands() {
        let tx = IdTransaction::from_value(0x67a1_c2d3);
        let case: Vec<(Vec<&str>, CommandJ2)> = vec![
            (
                vec![
                    "transaction",
                    "confirmer",
                    "0000000067a1c2d3",
                    "--persist-id",
                    "nos-x",
                    "--message",
                    "m",
                    "--auteur",
                    "bob",
                ],
                CommandJ2::TransactionConfirm {
                    id: Some(tx),
                    persist_id: Some("nos-x".to_owned()),
                    message: Some("m".to_owned()),
                    author: Some("bob".to_owned()),
                },
            ),
            (
                vec!["transaction", "confirmer"],
                CommandJ2::TransactionConfirm {
                    id: None,
                    persist_id: None,
                    message: None,
                    author: None,
                },
            ),
            (
                vec!["transaction", "annuler", "0000000067a1c2d3"],
                CommandJ2::TransactionCancel {
                    id: Some(tx),
                    persist_id: None,
                    author: None,
                },
            ),
            (
                vec!["transaction", "etat"],
                CommandJ2::TransactionState { id: None },
            ),
            (
                vec!["transaction", "etat", "0000000067a1c2d3"],
                CommandJ2::TransactionState { id: Some(tx) },
            ),
            (
                vec!["transaction", "reprendre", "--ecraser", "--auteur", "bob"],
                CommandJ2::TransactionResume {
                    author: Some("bob".to_owned()),
                    overwrite: true,
                },
            ),
            (
                vec![
                    "equipement",
                    "r1",
                    "modifier",
                    "--hote",
                    "h",
                    "--port",
                    "2022",
                    "--profil",
                    "p",
                    "--empreinte-hote",
                    "e",
                    "--auteur",
                    "a",
                ],
                CommandJ2::ModifyDevice {
                    id: id("r1"),
                    host: Some("h".to_owned()),
                    port: Some(2022),
                    profile: Some("p".to_owned()),
                    fingerprint_host: Some("e".to_owned()),
                    author: Some("a".to_owned()),
                },
            ),
            (
                vec![
                    "equipement",
                    "r1",
                    "identifiants",
                    "--var-utilisateur",
                    "VAR_U",
                    "--var-mot-de-passe",
                    "VAR_P",
                ],
                CommandJ2::DeviceCredentials {
                    id: id("r1"),
                    var_user: "VAR_U".to_owned(),
                    var_password: "VAR_P".to_owned(),
                    author: None,
                },
            ),
            (
                vec![
                    "equipement",
                    "r1",
                    "show-config",
                    "--a",
                    "2023-11-14T22:13:20Z",
                ],
                CommandJ2::ShowConfigJ2 {
                    id: id("r1"),
                    path: None,
                    a: Some(Timestamp(T0)),
                    version: None,
                },
            ),
            (
                vec!["equipement", "r1", "show-config", ETH1, "--version", "3"],
                CommandJ2::ShowConfigJ2 {
                    id: id("r1"),
                    path: Some(path(ETH1)),
                    a: None,
                    version: Some(CommitNumber(3)),
                },
            ),
            (
                vec![
                    "retour",
                    "3",
                    "--equipement",
                    "r1",
                    "--equipement",
                    "r2",
                    "--plan",
                    "--message",
                    "m",
                    "--auteur",
                    "a",
                ],
                CommandJ2::Back {
                    number_value: CommitNumber(3),
                    devices: vec![id("r1"), id("r2")],
                    plan: true,
                    message: Some("m".to_owned()),
                    author: Some("a".to_owned()),
                },
            ),
            (
                vec!["retour", "3"],
                CommandJ2::Back {
                    number_value: CommitNumber(3),
                    devices: vec![],
                    plan: false,
                    message: None,
                    author: None,
                },
            ),
            (
                vec![
                    "historique",
                    "--equipement",
                    "r1",
                    "--depuis",
                    "2023-11-14T22:13:20Z",
                    "--jusqu-a",
                    "2023-11-14T22:13:21Z",
                    "--auteur",
                    "bob",
                    "--chemin",
                    DESC_ETH0,
                    "--limite",
                    "5",
                    "--marqueurs",
                ],
                CommandJ2::HistoryJ2 {
                    filter: HistoryFilter {
                        since: Some(Timestamp(T0)),
                        until: Some(Timestamp(T0 + 1_000)),
                        device: Some(id("r1")),
                        author: Some("bob".to_owned()),
                        path: Some(path(DESC_ETH0)),
                        limit: Some(5),
                        markers: true,
                    },
                },
            ),
        ];
        for (args, expected) in case {
            match parse_arguments_j2(&a(&args)) {
                Ok(obtained) => assert_eq!(obtained, expected, "arguments {args:?}"),
                Err(e) => panic!("arguments {args:?} refusés : {e}"),
            }
        }
        // Une commande de J1 sans option J2 est rendue dans `CommandJ2::J1`.
        for args in [
            vec!["equipements"],
            vec!["equipement", "r1", "sync-from"],
            vec!["historique", "--equipement", "r1"],
        ] {
            let j1 = parse_arguments(&a(&args)).expect("commande de J1 valide");
            assert_eq!(
                parse_arguments_j2(&a(&args)).ok(),
                Some(CommandJ2::J1(j1))
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: NSO-CLI-AFFICHAGE-06
        #[test]
        fn j2_prop_instant_aller_retour(seconds in 0u64..4_000_000_000u64) {
            let timestamp = Timestamp(seconds * 1_000);
            let text = format_timestamp(timestamp);
            prop_assert_eq!(parse_instant(&text).ok(), Some(timestamp));
        }

        // exigence: BRIEF-TEST-7
        #[test]
        fn j2_prop_arguments_hostiles_sans_panique(
            args in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::sample::select(vec![
                        "transaction", "appliquer", "plan", "etat", "retour", "historique", "equipement",
                        "--equipement", "--set", "--delete", "--confirme", "--depuis", "--a", "--version",
                        "r1", "0", "-1", "99999999999999999999", "2023-11-14T22:13:20Z", "",
                    ])
                    .prop_map(str::to_owned),
                    "\\PC{0,10}",
                ],
                0..9,
            )
        ) {
            if let Err(e) = parse_arguments_j2(&args) {
                prop_assert_eq!(e.exit_code(), ExitCode::Usage);
            }
        }
    }

    // ------------------------------------------------------------------ tests : transaction

    // exigence: NSO-TXN-DRYRUN-01
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_transaction_plan_two_devices() {
        let bench = Bench::ready().await;
        let (prior, connections) = (bench.last(), bench.connections());
        let modifications = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        let reference = bench.plan_reference(&modifications).await;
        let s = bench
            .launch_v(cmd(&["transaction", "plan"], blocks(&modifications), &[]))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert_eq!(s.out.lines().next(), Some("transaction : 2 équipement(s)"));
        let fingerprint = field(&s.out, "empreinte : ").unwrap_or_default();
        assert!(is_hex64(&fingerprint), "empreinte : {fingerprint}");
        assert_eq!(fingerprint, reference.fingerprint.to_string());
        assert_eq!(s.out.lines().nth(2), Some(""), "ligne vide après l'en-tête");
        let (p1, p2) = (s.out.find("--- r1\n"), s.out.find("--- r2\n"));
        assert!(
            p1.is_some() && p2.is_some() && p1 < p2,
            "sections : {}",
            s.out
        );
        // Le texte est celui de `PlanTransaction::display` (natif compris : BRIEF-SIG-1).
        assert_eq!(s.out.trim_end(), reference.display().trim_end());
        assert!(s.out.contains("nouvelle-r1") && s.out.contains("nouvelle-r2"));
        // Rien n'a bougé : aucune connexion, aucun commit, aucun message d'écriture.
        assert_eq!(bench.connections(), connections, "plan ne se connecte pas");
        assert_eq!(bench.last(), prior, "plan n'écrit aucun commit");
        assert!(bench.writes_received().is_empty());
    }

    // exigence: NSO-CLI-CONFIG-06
    // exigence: BRIEF-SIG-1
    // exigence: NSO-TXN-PARAM-03
    #[tokio::test]
    async fn j2_transaction_apply_summary() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let modifications = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        let plan = bench
            .launch_v(cmd(&["transaction", "plan"], blocks(&modifications), &[]))
            .await;
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&modifications),
                &["--message", "deploy 1", "--auteur", "alice"],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        // Le plan affiché est celui de `plan` ; il précède le résumé.
        assert!(s.out.starts_with(plan.out.trim_end()), "sortie : {}", s.out);
        let ident = id_of_output(&s.out);
        assert_eq!(ident.len(), 16, "identifiant de transaction : {}", s.out);
        let version = applied_version(&s.out);
        assert!(version > prior, "version : {version}");
        let line =
            format!("transaction {ident} : appliquée (version {version} ; 2 équipement(s))");
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        assert!(
            s.out.lines().any(|l| l == "r1 : appliqué"),
            "sortie : {}",
            s.out
        );
        assert!(
            s.out.lines().any(|l| l == "r2 : appliqué"),
            "sortie : {}",
            s.out
        );
        // L'identifiant est celui du commit final (dernière ligne du message), son auteur et son
        // message sont ceux demandés.
        let log = bench.log();
        let last = log.first().expect("un commit");
        assert_eq!(last.number_value.0, version);
        assert_eq!(last.author, "alice");
        assert_eq!(last.message.lines().next(), Some("deploy 1"));
        assert_eq!(last.devices, vec![id("r1"), id("r2")]);
        assert_eq!(
            IdTransaction::from_message(&last.message).map(|i| i.to_string()),
            Some(ident)
        );
        // Les équipements ont la nouvelle config, la copie aussi.
        assert!(bench.running("r1").contains("nouvelle-r1"));
        assert!(bench.running("r2").contains("nouvelle-r2"));
        let r1 = bench.launch(&["equipement", "r1", "show-config"]).await;
        assert!(r1.out.contains("nouvelle-r1"), "copie de r1 : {}", r1.out);
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn j2_transaction_apply_empty_plan() {
        let bench = Bench::ready().await;
        let (prior, connections) = (bench.last(), bench.connections());
        // Les valeurs demandées sont celles qui existent déjà : aucun effet.
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "ancienne-r1"), ("r2", "ancienne-r2")]),
                &[],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert!(
            s.out.contains("aucun changement : rien n'a été envoyé"),
            "sortie : {}",
            s.out
        );
        assert_eq!(bench.connections(), connections, "aucune connexion");
        assert_eq!(bench.last(), prior, "aucun commit, pas même un marqueur");
        assert!(bench.writes_received().is_empty());
    }

    // exigence: NSO-TXN-DRYRUN-02
    #[tokio::test]
    async fn j2_transaction_denial_validation() {
        let bench = Bench::ready().await;
        let (prior, connections) = (bench.last(), bench.connections());
        let mut args = a(&["transaction", "appliquer"]);
        args.extend(blocks(&[("r1", "nouvelle-r1")]));
        args.extend(a(&["--equipement", "r2", "--set", &set(MTU_ETH0, "100")]));
        let s = bench.launch_v(args).await;
        assert_eq!(
            s.code,
            ExitCode::ValidationDenied,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.starts_with("erreur : "), "erreur : {}", s.err);
        assert!(
            s.err.contains("r2"),
            "l'équipement n'est pas nommé : {}",
            s.err
        );
        assert!(
            s.err.contains("interface[nom='eth0']/mtu"),
            "le chemin n'est pas nommé : {}",
            s.err
        );
        assert!(
            s.err.contains("mtu trop petit") || s.err.contains(". >= 576"),
            "la règle n'est pas nommée : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        assert_eq!(bench.connections(), connections, "aucune connexion");
        assert_eq!(bench.last(), prior, "aucun commit");
        assert!(bench.writes_received().is_empty());
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_transaction_conflict_code_5() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let modifications = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        // Un autre client change la copie de `r1` entre le plan et l'application.
        if let Ok(mut g) = bench.engine.concurrent.lock() {
            *g = Some((id("r1"), "concurrente".to_owned()));
        }
        let s = bench
            .launch_v(cmd(&["transaction", "appliquer"], blocks(&modifications), &[]))
            .await;
        assert_eq!(
            s.code,
            ExitCode::ExpiredPlan,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.starts_with("erreur : "), "erreur : {}", s.err);
        assert!(
            s.err.contains("r1"),
            "l'équipement en conflit n'est pas nommé : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        // Rien n'est parti vers les équipements ; le seul commit de plus est celui de l'autre client.
        assert!(
            bench.writes_received().is_empty(),
            "rien ne devait être envoyé"
        );
        assert!(
            bench.commits_success_after(prior).is_empty(),
            "aucun commit de transaction"
        );
        assert!(bench.running("r1").contains("ancienne-r1"));
    }

    // exigence: NSO-CLI-CONFIG-09
    #[tokio::test]
    async fn j2_transaction_abort_incomplete_code_10() {
        let mut bench = Bench::ready().await;
        // `r2` coupe la connexion au `commit`, puis refuse toute reconnexion : l'abandon ne peut pas
        // le ramener à la copie.
        bench.redirect_to_sim_on_failure("r2", failure_commit_cut_then_connections_refused())
            .await;
        let prior = bench.last();
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &[],
            ))
            .await;
        assert_eq!(
            s.code,
            ExitCode::UnknownEffect,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.contains("erreur : "), "erreur : {}", s.err);
        assert!(
            s.err.lines().any(|l| l
                == "r2 : à résoudre (lancer equipement r2 sync-from ou transaction reprendre)"),
            "équipement à résoudre non listé : {}",
            s.err
        );
        assert!(
            !s.err.contains("r1 : à résoudre"),
            "r1 est revenu à la copie : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        assert!(
            bench.commits_success_after(prior).is_empty(),
            "aucun commit de config"
        );
        // `r1` a été ramené à la copie.
        assert!(bench.running("r1").contains("ancienne-r1"));
        assert!(!bench.running("r1").contains("nouvelle-r1"));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_transaction_fingerprint_different() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let to_apply = [("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")];
        let other_plan = bench
            .launch_v(cmd(
                &["transaction", "plan"],
                blocks(&[("r1", "autre-r1"), ("r2", "autre-r2")]),
                &[],
            ))
            .await;
        let fingerprint_other = field(&other_plan.out, "empreinte : ").unwrap_or_default();
        let plan = bench
            .launch_v(cmd(&["transaction", "plan"], blocks(&to_apply), &[]))
            .await;
        let fingerprint_plan = field(&plan.out, "empreinte : ").unwrap_or_default();
        assert!(is_hex64(&fingerprint_other) && is_hex64(&fingerprint_plan));
        assert_ne!(fingerprint_other, fingerprint_plan);
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&to_apply),
                &["--empreinte", &fingerprint_other],
            ))
            .await;
        assert_eq!(
            s.code,
            ExitCode::ExpiredPlan,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(
            s.err.contains(&fingerprint_other),
            "empreinte attendue absente : {}",
            s.err
        );
        assert!(
            s.err.contains(&fingerprint_plan),
            "empreinte calculée absente : {}",
            s.err
        );
        assert!(!s.out.contains("appliquée"));
        assert!(
            bench.writes_received().is_empty(),
            "rien ne devait être envoyé"
        );
        assert_eq!(bench.last(), prior, "aucun commit");
        // La bonne empreinte passe.
        let correct = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&to_apply),
                &["--empreinte", &fingerprint_plan],
            ))
            .await;
        assert_eq!(correct.code, ExitCode::Success, "{}", correct.err);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_confirmed_pending() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        let ident = id_of_output(&s.out);
        assert_eq!(ident.len(), 16, "identifiant : {}", s.out);
        let line = format!(
            "transaction {ident} : en attente de confirmation jusqu'à 2023-11-14T22:14:50Z (jeton nos-{ident} ; 2 équipement(s))"
        );
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        assert!(!s.out.contains("appliquée"));
        // Pas de commit de config ; les équipements ont la config provisoire et attendent.
        assert!(
            bench.commits_success_after(prior).is_empty(),
            "aucun commit de config"
        );
        for name in ["r1", "r2"] {
            assert!(bench.running(name).contains(&format!("nouvelle-{name}")));
            assert!(
                bench.sim(name).confirmation_pending().is_some(),
                "{name} attend"
            );
        }
    }

    // exigence: NSO-CLI-CONFIG-07
    #[tokio::test]
    async fn j2_transaction_confirm() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        let ident = id_of_output(&s.out);
        let c = bench.launch(&["transaction", "confirmer", &ident]).await;
        assert_eq!(c.code, ExitCode::Success, "{}", c.err);
        let version = count_after(&c.out, "(version ").unwrap_or(0);
        assert_eq!(
            c.out,
            format!("transaction {ident} : confirmée (version {version})\n")
        );
        // Un seul commit de config pour les deux équipements, sous l'identifiant de la transaction.
        let commits = bench.commits_success_after(prior);
        assert_eq!(commits.len(), 1, "un commit de config exactement");
        assert_eq!(commits[0].number_value.0, version);
        assert_eq!(commits[0].devices, vec![id("r1"), id("r2")]);
        assert_eq!(
            IdTransaction::from_message(&commits[0].message).map(|i| i.to_string()),
            Some(ident)
        );
        // Les équipements gardent la config même après l'échéance.
        bench.set(200);
        for name in ["r1", "r2"] {
            assert!(bench.running(name).contains(&format!("nouvelle-{name}")));
            assert!(bench.sim(name).confirmation_pending().is_none());
        }
    }

    // exigence: NSO-CLI-CONFIG-07
    #[tokio::test]
    async fn j2_transaction_cancel() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        let ident = id_of_output(&s.out);
        let c = bench.launch(&["transaction", "annuler", &ident]).await;
        assert_eq!(c.code, ExitCode::Success, "{}", c.err);
        assert_eq!(c.out, format!("transaction {ident} : annulée\n"));
        for name in ["r1", "r2"] {
            assert!(
                bench.running(name).contains(&format!("ancienne-{name}")),
                "{name} est revenu"
            );
            assert!(bench.sim(name).confirmation_pending().is_none());
        }
        assert!(
            bench.commits_success_after(prior).is_empty(),
            "aucun commit de config"
        );
        // Une confirmation après l'annulation est une erreur et ne change rien.
        let late = bench.launch(&["transaction", "confirmer", &ident]).await;
        assert_ne!(late.code, ExitCode::Success, "sortie : {}", late.out);
        assert!(late.err.starts_with("erreur : "), "erreur : {}", late.err);
        assert!(bench.commits_success_after(prior).is_empty());
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_state() {
        let bench = Bench::start(&["r1", "r2", "r3"]).await;
        for name in ["r1", "r2", "r3"] {
            bench.add(name).await;
        }
        let empty = bench.launch(&["transaction", "etat"]).await;
        assert_eq!(empty.code, ExitCode::Success, "{}", empty.err);
        assert_eq!(empty.out, "aucune confirmation en attente\n");
        // A : r1 et r3, 30 s ; B : r2, 90 s. À 40 s, A est échue et B attend encore.
        let a_tx = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "a-r1"), ("r3", "a-r3")]),
                &["--confirme", "30"],
            ))
            .await;
        let b_tx = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r2", "b-r2")]),
                &["--confirme", "90"],
            ))
            .await;
        assert_eq!(a_tx.code, ExitCode::Success, "{}", a_tx.err);
        assert_eq!(b_tx.code, ExitCode::Success, "{}", b_tx.err);
        let (ida, idb) = (id_of_output(&a_tx.out), id_of_output(&b_tx.out));
        bench.set(40);
        let connections = bench.connections();
        let line_a = format!("{ida}  expirée  jusqu'à {}  r1,r3", iso(30));
        let line_b = format!("{idb}  en attente  jusqu'à {}  r2", iso(90));
        let s = bench.launch(&["transaction", "etat"]).await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert_eq!(
            s.out,
            format!("{line_a}\n{line_b}\n"),
            "triées par échéance"
        );
        let sole = bench.launch(&["transaction", "etat", &idb]).await;
        assert_eq!(sole.code, ExitCode::Success, "{}", sole.err);
        assert_eq!(sole.out, format!("{line_b}\n"));
        let unknown_entry = bench
            .launch(&["transaction", "etat", "00000000deadbeef"])
            .await;
        assert_eq!(
            unknown_entry.code,
            ExitCode::UnknownDevice,
            "{}",
            unknown_entry.out
        );
        assert_eq!(bench.connections(), connections, "etat ne se connecte pas");
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_resume() {
        let bench = Bench::ready().await;
        // Arrêt brutal simulé : deux marqueurs de début, sans fin, pour la même transaction.
        bench.engine.mark_start_j2(&id("r1"), 0x67a1_c2d9);
        bench.engine.mark_start_j2(&id("r2"), 0x67a1_c2d9);
        let opened_items =
            multiple_unfinished_transactions(&bench.engine.store).expect("lecture des marqueurs");
        assert!(!opened_items.is_empty(), "la transaction doit être ouverte");
        let s = bench.launch(&["transaction", "reprendre"]).await;
        assert_eq!(s.code, ExitCode::Success, "sortie : {} {}", s.out, s.err);
        let line = "transaction 0000000067a1c2d9 : reprise (retour à la copie : r1, r2)";
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        // Plus rien d'ouvert : `state` ne la montre pas, une deuxième reprise ne trouve rien.
        let state = bench.launch(&["transaction", "etat"]).await;
        assert!(
            !state.out.contains("0000000067a1c2d9"),
            "etat : {}",
            state.out
        );
        let still =
            multiple_unfinished_transactions(&bench.engine.store).expect("lecture des marqueurs");
        assert!(
            still.is_empty(),
            "la transaction doit être close : {still:?}"
        );
        let two = bench.launch(&["transaction", "reprendre"]).await;
        assert_eq!(two.code, ExitCode::Success, "{}", two.err);
        assert_eq!(two.out, "aucune transaction à reprendre\n");
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_persist_and_persist_id() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        let s = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &["--confirme", "90", "--persist", "mon-jeton.1"],
            ))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        let ident = id_of_output(&s.out);
        let line = format!(
            "transaction {ident} : en attente de confirmation jusqu'à 2023-11-14T22:14:50Z (jeton mon-jeton.1 ; 2 équipement(s))"
        );
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        // Un mauvais jeton est refusé (code 2), ne change rien et laisse l'attente valable.
        let bad = bench
            .launch(&[
                "transaction",
                "confirmer",
                &ident,
                "--persist-id",
                "autre-jeton",
            ])
            .await;
        assert_eq!(bad.code, ExitCode::Usage, "sortie : {}", bad.out);
        assert!(
            bad.err.starts_with("erreur : "),
            "erreur : {}",
            bad.err
        );
        assert!(
            !bad.err.contains("autre-jeton"),
            "la valeur du jeton est recopiée : {}",
            bad.err
        );
        assert!(
            bench.commits_success_after(prior).is_empty(),
            "aucun commit de config"
        );
        let state = bench.launch(&["transaction", "etat", &ident]).await;
        assert_eq!(state.code, ExitCode::Success, "{}", state.err);
        assert_eq!(
            state.out,
            format!(
                "{ident}  en attente  jusqu'à {}  r1,r2
",
                iso(90)
            )
        );
        // Le bon jeton confirme.
        let good = bench
            .launch(&[
                "transaction",
                "confirmer",
                &ident,
                "--persist-id",
                "mon-jeton.1",
            ])
            .await;
        assert_eq!(good.code, ExitCode::Success, "{}", good.err);
        assert!(
            good.out
                .starts_with(&format!("transaction {ident} : confirmée (version ")),
            "sortie : {}",
            good.out
        );
        assert_eq!(bench.commits_success_after(prior).len(), 1);
    }

    // exigence: BRIEF-PRUD-1
    #[tokio::test]
    async fn j2_transaction_resume_overwrite() {
        let bench = Bench::ready().await;
        // Transaction ouverte (arrêt brutal simulé) sur `r1`, dont la cible ne correspond à rien ;
        // puis un changement manuel sur l'équipement.
        bench.engine.mark_start_j2(&id("r1"), 0x67a1_c2e1);
        bench.sim("r1")
            .replace_config(Datastore::Running, config_sim("manuelle"));
        bench.sim("r1")
            .replace_config(Datastore::Candidate, config_sim("manuelle"));
        let s = bench.launch(&["transaction", "reprendre"]).await;
        assert_eq!(
            s.code,
            ExitCode::UnknownEffect,
            "sortie : {} {}",
            s.out,
            s.err
        );
        assert!(s.err.contains("r1"), "équipement non nommé : {}", s.err);
        assert!(
            s.err.contains("changement manuel"),
            "changement manuel non signalé : {}",
            s.err
        );
        // Rien n'est écrasé : l'équipement garde son changement, la transaction reste ouverte.
        assert!(bench.running("r1").contains("manuelle"));
        let opened_items =
            multiple_unfinished_transactions(&bench.engine.store).expect("lecture des marqueurs");
        assert!(!opened_items.is_empty(), "la transaction doit rester ouverte");
        // Avec `--overwrite` : retour à la copie, transaction close.
        let e = bench
            .launch(&["transaction", "reprendre", "--ecraser"])
            .await;
        assert_eq!(e.code, ExitCode::Success, "sortie : {} {}", e.out, e.err);
        assert!(
            e.out.contains("transaction 0000000067a1c2e1 : reprise"),
            "sortie : {}",
            e.out
        );
        assert!(bench.running("r1").contains("ancienne-r1"));
        assert!(!bench.running("r1").contains("manuelle"));
        let still =
            multiple_unfinished_transactions(&bench.engine.store).expect("lecture des marqueurs");
        assert!(
            still.is_empty(),
            "la transaction doit être close : {still:?}"
        );
    }

    // ------------------------------------------------------------------ tests : inventaire

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_device_modify() {
        let bench = Bench::ready().await;
        let (prior, connections) = (bench.last(), bench.connections());
        let s = bench
            .launch(&[
                "equipement",
                "r1",
                "modifier",
                "--hote",
                "192.0.2.99",
                "--port",
                "2022",
                "--auteur",
                "carol",
            ])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        let number_value = bench.last();
        assert!(number_value > prior, "un commit d'inventaire était attendu");
        assert_eq!(s.out, format!("r1 : modifié (commit {number_value})\n"));
        assert_eq!(
            bench.log().first().map(|c| c.author.as_str()),
            Some("carol")
        );
        let list = bench.launch(&["equipements"]).await;
        assert!(
            list
                .out
                .lines()
                .any(|l| l == format!("r1  192.0.2.99:2022  {PROFILE_NAME}")),
            "equipements : {}",
            list.out
        );
        // Sans changement : `inchangé`, aucun commit.
        let two = bench
            .launch(&["equipement", "r1", "modifier", "--port", "2022"])
            .await;
        assert_eq!(two.code, ExitCode::Success, "{}", two.err);
        assert_eq!(two.out, "r1 : inchangé\n");
        assert_eq!(bench.last(), number_value, "aucun commit");
        // Équipement inconnu : 9 ; port hors bornes : 2.
        let unknown = bench
            .launch(&["equipement", "r9", "modifier", "--port", "22"])
            .await;
        assert_eq!(
            unknown.code,
            ExitCode::UnknownDevice,
            "{}",
            unknown.err
        );
        let port = bench
            .launch(&["equipement", "r1", "modifier", "--port", "0"])
            .await;
        assert_eq!(port.code, ExitCode::Usage, "{}", port.err);
        assert_eq!(bench.connections(), connections, "modifier ne se connecte pas");
    }

    // exigence: BRIEF-SEC-2
    #[tokio::test]
    async fn j2_device_credentials_encrypted_without_display() {
        if let Ok(mode) = std::env::var(VAR_CHILD) {
            child_credentials_body(&mode).await;
            return;
        }
        let (key, user, password) = secrets_test();
        let env = [
            (VAR_KEY, key.as_str()),
            ("NOS_J2_V_U", user.as_str()),
            ("NOS_J2_V_P", password.as_str()),
        ];
        let case: [(&str, Vec<&str>); 3] = [
            ("ok", vec![VAR_KEY_FILE]),
            ("sans_cle", vec![VAR_KEY, VAR_KEY_FILE]),
            ("sans_variable", vec!["NOS_J2_V_P", VAR_KEY_FILE]),
        ];
        for (mode, without) in case {
            let output = launch_child(
                "j2_device_credentials_encrypted_without_display",
                mode,
                &env,
                &without,
            );
            let text = child_text(&output);
            assert!(
                output.status.success(),
                "le processus enfant (mode {mode}) a échoué : {text}"
            );
            assert!(
                text.contains("1 passed"),
                "le test enfant n'a pas tourné (mode {mode})"
            );
            assert!(
                !contains_one_secret(
                    &text,
                    &[key.as_str(), user.as_str(), password.as_str()]
                ),
                "un secret apparaît dans la sortie de l'enfant (mode {mode})"
            );
        }
    }

    // exigence: BRIEF-SEC-2
    #[tokio::test]
    async fn j2_devices_never_identifier() {
        if std::env::var(VAR_CHILD).is_ok() {
            child_devices_body().await;
            return;
        }
        let (key, user, password) = secrets_test();
        let env = [
            (VAR_KEY, key.as_str()),
            ("NOS_J2_V_U", user.as_str()),
            ("NOS_J2_V_P", password.as_str()),
        ];
        let output = launch_child(
            "j2_devices_never_identifier",
            "equipements",
            &env,
            &[VAR_KEY_FILE],
        );
        let text = child_text(&output);
        assert!(
            output.status.success(),
            "le processus enfant a échoué : {text}"
        );
        assert!(text.contains("1 passed"), "le test enfant n'a pas tourné");
        assert!(!contains_one_secret(
            &text,
            &[key.as_str(), user.as_str(), password.as_str()]
        ));
    }

    // ------------------------------------------------------------------ tests : historique

    // exigence: NSO-CLI-AFFICHAGE-06
    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_history_from_until() {
        let bench = Bench::ready().await;
        for (t, v) in [(100, "v1"), (200, "v2"), (300, "v3")] {
            bench.set(t);
            let s = apply_r1(&bench, v, &["--message", v]).await;
            assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        }
        // Lignes attendues : les commits de transaction de la fenêtre (marqueurs masqués), du plus
        // récent au plus ancien, au format de `line_history`.
        let expected = |since: u64, until: u64| -> String {
            bench.log()
                .iter()
                .filter(|c| {
                    c.timestamp.0 >= T0 + 1_000 * since
                        && c.timestamp.0 <= T0 + 1_000 * until
                        && IdTransaction::from_message(&c.message).is_some()
                })
                .map(|c| format!("{}\n", nos_north::commands::line_history(c)))
                .collect()
        };
        let window = bench
            .launch_v(a(&[
                "historique",
                "--depuis",
                &iso(150),
                "--jusqu-a",
                &iso(250),
            ]))
            .await;
        assert_eq!(window.code, ExitCode::Success, "{}", window.err);
        assert_eq!(window.out, expected(150, 250));
        assert_eq!(
            window.out.lines().count(),
            1,
            "seule la version v2 : {}",
            window.out
        );
        // Bornes incluses.
        let bound = bench
            .launch_v(a(&[
                "historique",
                "--depuis",
                &iso(200),
                "--jusqu-a",
                &iso(200),
            ]))
            .await;
        assert_eq!(bound.out, expected(200, 200));
        assert_eq!(
            bound.out.lines().count(),
            1,
            "bornes incluses : {}",
            bound.out
        );
        // Du plus récent au plus ancien.
        let everything = bench
            .launch_v(a(&["historique", "--depuis", &iso(100)]))
            .await;
        assert_eq!(everything.out, expected(100, 1_000));
        let n = number_list(&everything.out);
        assert_eq!(n.len(), 3, "trois transactions : {}", everything.out);
        assert!(n[0] > n[1] && n[1] > n[2], "ordre : {n:?}");
        // Fenêtre vide : sortie vide, code 0.
        let empty = bench
            .launch_v(a(&[
                "historique",
                "--depuis",
                &iso(210),
                "--jusqu-a",
                &iso(220),
            ]))
            .await;
        assert_eq!(empty.code, ExitCode::Success, "{}", empty.err);
        assert!(empty.out.is_empty(), "sortie : {}", empty.out);
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_history_author_and_path() {
        let bench = Bench::start(&["r1", "r2"]).await;
        let sync_r1 = bench.add("r1").await;
        bench.add("r2").await;
        bench.set(100);
        let t1 = apply_r1(&bench, "v1", &["--auteur", "alice"]).await;
        bench.set(200);
        let t2 = apply_r1(&bench, "v2", &["--auteur", "bob"]).await;
        bench.set(300);
        let t3 = bench
            .launch_v(a(&[
                "transaction",
                "appliquer",
                "--equipement",
                "r1",
                "--delete",
                DESC_ETH0,
                "--auteur",
                "carol",
            ]))
            .await;
        for t in [&t1, &t2, &t3] {
            assert_eq!(t.code, ExitCode::Success, "{}", t.err);
        }
        let (n1, n2, n3) = (
            applied_version(&t1.out),
            applied_version(&t2.out),
            applied_version(&t3.out),
        );
        // Seuls les commits de `bob`.
        let bob = bench.launch(&["historique", "--auteur", "bob"]).await;
        assert_eq!(bob.code, ExitCode::Success, "{}", bob.err);
        assert_eq!(number_list(&bob.out), vec![n2], "sortie : {}", bob.out);
        assert!(bob.out.contains("  bob  "), "sortie : {}", bob.out);
        // Une ligne par changement du chemin, du plus récent au plus ancien.
        let s = bench
            .launch(&["historique", "--equipement", "r1", "--chemin", DESC_ETH0])
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        let expected = format!(
            "commit {n3}  suppression  carol  {}\ncommit {n2}  modification  bob  {}\ncommit {n1}  modification  alice  {}\ncommit {sync_r1}  création  testeur  {}\n",
            iso(300),
            iso(200),
            iso(100),
            iso(0)
        );
        assert_eq!(s.out, expected);
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_history_masks_markers() {
        let bench = Bench::ready().await;
        let prior = bench.last();
        bench.set(100);
        let t = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r1", "nouvelle-r1"), ("r2", "nouvelle-r2")]),
                &[],
            ))
            .await;
        assert_eq!(t.code, ExitCode::Success, "{}", t.err);
        let version = applied_version(&t.out);
        // Marqueurs : les commits de la transaction qui ne sont pas le commit final.
        let markers: Vec<u64> = bench
            .log()
            .iter()
            .filter(|c| c.number_value.0 > prior && c.number_value.0 != version)
            .map(|c| c.number_value.0)
            .collect();
        assert!(
            markers.len() >= 2,
            "un marqueur de début par équipement : {markers:?}"
        );
        let masked = bench
            .launch_v(a(&["historique", "--depuis", &iso(50)]))
            .await;
        assert_eq!(masked.code, ExitCode::Success, "{}", masked.err);
        let n = number_list(&masked.out);
        assert!(n.contains(&version), "commit final absent : {}", masked.out);
        assert!(
            markers.iter().all(|m| !n.contains(m)),
            "marqueurs visibles : {}",
            masked.out
        );
        // Visibles avec `--markers`.
        let visible = bench
            .launch_v(a(&["historique", "--depuis", &iso(50), "--marqueurs"]))
            .await;
        let n = number_list(&visible.out);
        assert!(n.contains(&version));
        assert!(
            markers.iter().all(|m| n.contains(m)),
            "marqueurs absents : {}",
            visible.out
        );
        // Visibles aussi avec `--device` (règle de J1).
        let target_r1 = bench
            .launch_v(a(&[
                "historique",
                "--equipement",
                "r1",
                "--depuis",
                &iso(50),
            ]))
            .await;
        let n = number_list(&target_r1.out);
        for c in bench
            .log()
            .iter()
            .filter(|c| markers.contains(&c.number_value.0))
        {
            if c.devices.contains(&id("r1")) {
                assert!(
                    n.contains(&c.number_value.0),
                    "marqueur de r1 absent : {}",
                    target_r1.out
                );
            }
        }
        // Le texte de la ligne de commit final n'est pas un marqueur de J1.
        assert!(!is_commit_marker(
            &bench
                .log()
                .first()
                .map(|c| c.message.clone())
                .unwrap_or_default()
        ));
    }

    // ------------------------------------------------------------------ tests : show-config

    // exigence: NSO-CLI-AFFICHAGE-05
    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_show_config_at_instant() {
        let bench = Bench::ready().await;
        let x0 = bench.launch(&["equipement", "r1", "show-config"]).await;
        assert!(x0.out.contains("ancienne-r1"), "copie : {}", x0.out);
        bench.set(100);
        assert_eq!(
            apply_r1(&bench, "v1", &[]).await.code,
            ExitCode::Success
        );
        let x1 = bench.launch(&["equipement", "r1", "show-config"]).await;
        assert!(x1.out.contains("v1") && x1.out != x0.out);
        bench.set(200);
        assert_eq!(
            apply_r1(&bench, "v2", &[]).await.code,
            ExitCode::Success
        );
        let connections = bench.connections();
        // Entre la première et la deuxième transaction : la version `v1`, contenu exact.
        let s = bench
            .launch_v(a(&["equipement", "r1", "show-config", "--a", &iso(150)]))
            .await;
        assert_eq!(s.code, ExitCode::Success, "{}", s.err);
        assert_eq!(s.out, x1.out);
        // Avant la première : la config de départ.
        let t = bench
            .launch_v(a(&["equipement", "r1", "show-config", "--a", &iso(50)]))
            .await;
        assert_eq!(t.out, x0.out);
        // Après la dernière : la version courante.
        let u = bench
            .launch_v(a(&["equipement", "r1", "show-config", "--a", &iso(250)]))
            .await;
        assert!(u.out.contains("v2"), "sortie : {}", u.out);
        // Avant l'ajout de l'équipement : erreur claire, code 9.
        let before_add = bench
            .launch(&[
                "equipement",
                "r1",
                "show-config",
                "--a",
                "2023-01-01T00:00:00Z",
            ])
            .await;
        assert_eq!(
            before_add.code,
            ExitCode::UnknownDevice,
            "{}",
            before_add.out
        );
        assert!(
            before_add
                .err
                .contains("aucune configuration à l'instant 2023-01-01T00:00:00Z"),
            "erreur : {}",
            before_add.err
        );
        assert!(before_add.out.is_empty());
        assert_eq!(bench.connections(), connections, "aucune connexion");
    }

    // exigence: NSO-CLI-AFFICHAGE-05
    #[tokio::test]
    async fn j2_show_config_version() {
        let bench = Bench::start(&["r1", "r2"]).await;
        let v0 = bench.add("r1").await;
        bench.add("r2").await;
        let x0 = bench.launch(&["equipement", "r1", "show-config"]).await;
        bench.set(100);
        let t = apply_r1(&bench, "v1", &[]).await;
        assert_eq!(t.code, ExitCode::Success, "{}", t.err);
        let v1 = applied_version(&t.out);
        let x1 = bench.launch(&["equipement", "r1", "show-config"]).await;
        let connections = bench.connections();
        let a0 = bench
            .launch(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &v0.to_string(),
            ])
            .await;
        assert_eq!(a0.code, ExitCode::Success, "{}", a0.err);
        assert_eq!(a0.out, x0.out);
        let a1 = bench
            .launch(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &v1.to_string(),
            ])
            .await;
        assert_eq!(a1.out, x1.out);
        // Sous-arbre et version.
        let sub = bench
            .launch(&[
                "equipement",
                "r1",
                "show-config",
                ETH1,
                "--version",
                &v1.to_string(),
            ])
            .await;
        assert_eq!(sub.code, ExitCode::Success, "{}", sub.err);
        assert!(
            sub.out.contains("eth1") && !sub.out.contains("v1"),
            "sortie : {}",
            sub.out
        );
        // Version inconnue : Usage, le message cite la version.
        let unknown_entry = bench
            .launch(&["equipement", "r1", "show-config", "--version", "999999"])
            .await;
        assert_eq!(unknown_entry.code, ExitCode::Usage, "{}", unknown_entry.out);
        assert!(unknown_entry.err.contains("999999"), "erreur : {}", unknown_entry.err);
        assert!(unknown_entry.out.is_empty());
        assert_eq!(bench.connections(), connections, "aucune connexion");
    }

    // ------------------------------------------------------------------ tests : retour

    // exigence: NSO-TXN-ROLLBACK-05
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_return_plan_applied_nothing() {
        let (bench, v1, _) = bench_return(true).await;
        let (prior, connections) = (bench.last(), bench.connections());
        let (r1, r2, r3) = (bench.running("r1"), bench.running("r2"), bench.running("r3"));
        let s = bench
            .launch_v(a(&["retour", &v1.to_string(), "--plan"]))
            .await;
        assert_eq!(s.code, ExitCode::Success, "sortie : {} {}", s.out, s.err);
        // Le plan de transaction, comme `transaction plan`, puis les équipements ignorés.
        assert_eq!(s.out.lines().next(), Some("transaction : 2 équipement(s)"));
        assert!(
            s.out.contains("--- r1\n") && s.out.contains("--- r2\n"),
            "sortie : {}",
            s.out
        );
        for name in ["r1", "r2"] {
            assert!(
                s.out.contains(&format!("- {DESC_ETH0} = x1-{name}")),
                "ancienne valeur : {}",
                s.out
            );
            assert!(
                s.out.contains(&format!("+ {DESC_ETH0} = ancienne-{name}")),
                "valeur visée : {}",
                s.out
            );
        }
        assert!(!s.out.contains("--- r3"), "r3 n'a pas de plan : {}", s.out);
        let line = format!("r3 : ignoré (pas de configuration à la version {v1})");
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        // Rien n'a bougé.
        assert_eq!(
            bench.connections(),
            connections,
            "retour --plan ne se connecte pas"
        );
        assert_eq!(bench.last(), prior, "aucun commit");
        assert!(!s.out.contains("appliquée"));
        assert_eq!(
            (bench.running("r1"), bench.running("r2"), bench.running("r3")),
            (r1, r2, r3)
        );
    }

    // exigence: NSO-CLI-CONFIG-09
    #[tokio::test]
    async fn j2_return_applied_new_version() {
        let (bench, v1, version_tx) = bench_return(true).await;
        let prior = bench.last();
        let s = bench.launch_v(a(&["retour", &v1.to_string()])).await;
        assert_eq!(s.code, ExitCode::Success, "sortie : {} {}", s.out, s.err);
        let ident = id_of_output(&s.out);
        let version = applied_version(&s.out);
        assert!(version > prior, "une nouvelle version était attendue");
        let line =
            format!("transaction {ident} : appliquée (version {version} ; 2 équipement(s))");
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        let ignore = format!("r3 : ignoré (pas de configuration à la version {v1})");
        assert!(
            s.out.lines().any(|l| l == ignore),
            "ligne attendue « {ignore} » : {}",
            s.out
        );
        // Message par défaut ; configs des équipements = celles de la version visée.
        let last = bench.log().first().cloned().expect("un commit");
        assert_eq!(last.number_value.0, version);
        assert_eq!(
            last.message.lines().next(),
            Some(format!("retour vers la version {v1}").as_str())
        );
        assert!(
            bench.running("r1").contains("ancienne-r1") && !bench.running("r1").contains("x1-r1")
        );
        assert!(
            bench.running("r2").contains("ancienne-r2") && !bench.running("r2").contains("x1-r2")
        );
        // L'historique garde toutes les versions antérieures. Historique complet : `v1` est le
        // commit d'ajout de r2, qui ne touche pas r1 (`--device r1` ne le montre pas, WP107 § 4.11).
        let history_view = bench.launch(&["historique"]).await;
        let n = number_list(&history_view.out);
        assert!(
            n.contains(&version) && n.contains(&version_tx) && n.contains(&v1),
            "historique : {}",
            history_view.out
        );
        let former = bench
            .launch(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &version_tx.to_string(),
            ])
            .await;
        assert!(
            former.out.contains("x1-r1"),
            "version antérieure : {}",
            former.out
        );
        // Message donné : il remplace celui par défaut.
        let (banc2, w1, _) = bench_return(false).await;
        let m = banc2
            .launch_v(a(&[
                "retour",
                &w1.to_string(),
                "--message",
                "retour manuel",
            ]))
            .await;
        assert_eq!(m.code, ExitCode::Success, "{}", m.err);
        assert_eq!(
            banc2
                .log()
                .first()
                .and_then(|c| c.message.lines().next().map(str::to_owned)),
            Some("retour manuel".to_owned())
        );
    }

    // exigence: NSO-CLI-CONFIG-11
    #[tokio::test]
    async fn j2_return_partial_devices() {
        let (bench, v1, _) = bench_return(false).await;
        let r2_before = bench.running("r2");
        let s = bench
            .launch_v(a(&["retour", &v1.to_string(), "--equipement", "r1"]))
            .await;
        assert_eq!(s.code, ExitCode::Success, "sortie : {} {}", s.out, s.err);
        let version = applied_version(&s.out);
        let ident = id_of_output(&s.out);
        let line =
            format!("transaction {ident} : appliquée (version {version} ; 1 équipement(s))");
        assert!(
            s.out.lines().any(|l| l == line),
            "ligne attendue « {line} » : {}",
            s.out
        );
        // Seul `r1` revient ; `r2` garde sa config.
        assert!(bench.running("r1").contains("ancienne-r1"));
        assert_eq!(bench.running("r2"), r2_before);
        assert!(bench.running("r2").contains("x1-r2"));
        let last = bench.log().first().cloned().expect("un commit");
        assert_eq!(last.devices, vec![id("r1")]);
    }

    // exigence: NSO-CLI-CONFIG-11
    #[tokio::test]
    async fn j2_return_device_ignores_list() {
        let (bench, v1, _) = bench_return(true).await;
        let schema = bench.engine.schema_load().expect("modèles chargés");
        let copy_r3 = bench
            .engine
            .store
            .read_config(&id("r3"), &schema)
            .expect("lecture")
            .map(|c| c.version);
        assert!(copy_r3.is_some(), "r3 est synchronisé");
        let r3_before = bench.running("r3");
        let s = bench.launch_v(a(&["retour", &v1.to_string()])).await;
        assert_eq!(s.code, ExitCode::Success, "sortie : {} {}", s.out, s.err);
        let ignore = format!("r3 : ignoré (pas de configuration à la version {v1})");
        assert!(
            s.out.lines().any(|l| l == ignore),
            "ligne attendue « {ignore} » : {}",
            s.out
        );
        // Sa config n'est touchée ni sur l'équipement, ni dans la copie.
        assert_eq!(bench.running("r3"), r3_before);
        assert!(bench.running("r3").contains("ancienne-r3"));
        let copy_after = bench
            .engine
            .store
            .read_config(&id("r3"), &schema)
            .expect("lecture")
            .map(|c| c.version);
        assert_eq!(copy_after, copy_r3);
        // Viser explicitement l'équipement ignoré : erreur d'utilisation.
        let prior = bench.last();
        let e = bench
            .launch_v(a(&["retour", &v1.to_string(), "--equipement", "r3"]))
            .await;
        assert_eq!(e.code, ExitCode::Usage, "sortie : {} {}", e.out, e.err);
        assert!(e.err.contains("r3"), "erreur : {}", e.err);
        assert_eq!(bench.last(), prior, "aucun commit");
    }

    // exigence: NSO-CLI-CONFIG-09
    #[tokio::test]
    async fn j2_return_unknown_version() {
        let bench = Bench::ready().await;
        let (prior, connections) = (bench.last(), bench.connections());
        let s = bench.launch(&["retour", "999999"]).await;
        assert_eq!(s.code, ExitCode::Usage, "sortie : {} {}", s.out, s.err);
        assert!(
            s.err.contains("999999"),
            "le message ne cite pas la version : {}",
            s.err
        );
        assert!(s.out.is_empty());
        assert_eq!(bench.last(), prior, "aucun commit");
        assert_eq!(bench.connections(), connections, "aucune connexion");
    }

    // ------------------------------------------------------------------ tests : transversaux

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn j2_output_stable() {
        let (bench, v1, _) = bench_return(false).await;
        // Une attente en cours pour que `state` ait quelque chose à dire.
        let p = apply_r1(&bench, "attente-r1", &["--confirme", "90"]).await;
        assert_eq!(p.code, ExitCode::Success, "{}", p.err);
        let commands: Vec<Vec<String>> = vec![
            cmd(
                &["transaction", "plan"],
                blocks(&[("r2", "z-r2"), ("r1", "z-r1")]),
                &[],
            ),
            a(&["transaction", "etat"]),
            a(&["historique", "--depuis", &iso(0)]),
            a(&["historique", "--equipement", "r1", "--chemin", DESC_ETH0]),
            a(&["equipement", "r1", "show-config", "--a", &iso(150)]),
            a(&["retour", &v1.to_string(), "--plan"]),
        ];
        for c in commands {
            let one = bench.launch_v(c.clone()).await;
            let two = bench.launch_v(c.clone()).await;
            assert_eq!(one.code, ExitCode::Success, "{c:?} : {}", one.err);
            assert!(!one.out.is_empty(), "sortie vide pour {c:?}");
            assert_eq!(one.out, two.out, "sortie instable pour {c:?}");
            assert_eq!(one.err, two.err, "erreurs instables pour {c:?}");
            assert_eq!(one.code, two.code);
        }
    }

    /// Corps exécuté dans le processus enfant : toutes les commandes avec des identifiants
    /// reconnaissables ; aucune valeur d'identifiant ne doit apparaître.
    async fn child_secrets_body() {
        let user =
            std::env::var("NOS_J2_SECRET_U").expect("variable de l'utilisateur de test");
        let password =
            std::env::var("NOS_J2_SECRET_P").expect("variable du mot de passe de test");
        let bench = Bench::start(&["r1", "r2"]).await;
        bench.add("r1").await;
        bench.add("r2").await;
        let v1 = bench.last();
        let mut trace = String::new();
        let mut note = |s: &Output| {
            trace.push_str(&s.out);
            trace.push_str(&s.err);
        };
        let modifications = [("r1", "s1-r1"), ("r2", "s1-r2")];
        let plan = bench
            .launch_v(cmd(&["transaction", "plan"], blocks(&modifications), &[]))
            .await;
        note(&plan);
        let applied_one = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&modifications),
                &["--message", "s"],
            ))
            .await;
        note(&applied_one);
        bench.set(100);
        let waiting = apply_r1(&bench, "s2-r1", &["--confirme", "90"]).await;
        note(&waiting);
        let ident = id_of_output(&waiting.out);
        let state = bench.launch(&["transaction", "etat"]).await;
        note(&state);
        let confirmed_entry = bench.launch(&["transaction", "confirmer", &ident]).await;
        note(&confirmed_entry);
        let attente2 = bench
            .launch_v(cmd(
                &["transaction", "appliquer"],
                blocks(&[("r2", "s2-r2")]),
                &["--confirme", "60"],
            ))
            .await;
        note(&attente2);
        let cancelled = bench
            .launch(&["transaction", "annuler", &id_of_output(&attente2.out)])
            .await;
        note(&cancelled);
        let resumption = bench.launch(&["transaction", "reprendre"]).await;
        note(&resumption);
        for output in [
            &plan, &applied_one, &waiting, &state, &confirmed_entry, &attente2, &cancelled, &resumption,
        ] {
            assert_eq!(
                output.code,
                ExitCode::Success,
                "une commande a échoué : {}",
                output.err
            );
        }
        let reads: Vec<Vec<String>> = vec![
            a(&[
                "equipement",
                "r1",
                "modifier",
                "--profil",
                PROFILE_NAME,
                "--auteur",
                "x",
            ]),
            a(&["equipement", "r1", "show-config", "--a", &iso(150)]),
            a(&[
                "equipement",
                "r1",
                "show-config",
                "--version",
                &v1.to_string(),
            ]),
            a(&["historique", "--depuis", &iso(0), "--marqueurs"]),
            a(&["historique", "--equipement", "r1", "--chemin", DESC_ETH0]),
            a(&["retour", &v1.to_string(), "--plan"]),
            a(&["retour", &v1.to_string()]),
            a(&["equipements"]),
        ];
        for c in reads {
            let s = bench.launch_v(c.clone()).await;
            assert_eq!(s.code, ExitCode::Success, "{c:?} : {}", s.err);
            note(&s);
        }
        // Chemins d'erreur : connexion impossible (r1 pointe sur le port 1), version inconnue, usage.
        let port = bench
            .launch(&["equipement", "r1", "modifier", "--port", "1"])
            .await;
        assert_eq!(port.code, ExitCode::Success, "{}", port.err);
        note(&port);
        let errors: Vec<Vec<String>> = vec![
            a(&["equipement", "r1", "sync-from"]),
            cmd(&["transaction", "appliquer"], blocks(&[("r1", "e-r1")]), &[]),
            a(&["retour", "999999"]),
            a(&["transaction", "confirmer", "00000000deadbeef"]),
            a(&["transaction", "appliquer", "--equipement", "r2"]),
        ];
        for c in errors {
            let s = bench.launch_v(c.clone()).await;
            assert_ne!(
                s.code,
                ExitCode::Success,
                "{c:?} devait échouer : {}",
                s.out
            );
            note(&s);
        }
        assert!(!trace.is_empty());
        assert!(
            !contains_one_secret(&trace, &[user.as_str(), password.as_str()]),
            "une valeur d'identifiant apparaît dans une sortie ou une erreur"
        );
    }

    // exigence: BRIEF-SEC-5
    // exigence: BRIEF-SEC-2
    #[tokio::test]
    async fn j2_no_secret_in_outputs() {
        if std::env::var(VAR_CHILD).is_ok() {
            child_secrets_body().await;
            return;
        }
        let (_key, user, password) = secrets_test();
        let env = [
            ("NOS_J2_SECRET_U", user.as_str()),
            ("NOS_J2_SECRET_P", password.as_str()),
        ];
        let output = launch_child("j2_no_secret_in_outputs", "secrets", &env, &[]);
        let text = child_text(&output);
        assert!(
            output.status.success(),
            "le processus enfant a échoué : {text}"
        );
        assert!(text.contains("1 passed"), "le test enfant n'a pas tourné");
        assert!(
            !contains_one_secret(&text, &[user.as_str(), password.as_str()]),
            "un secret apparaît dans la sortie de l'enfant"
        );
    }

    // exigence: BRIEF-SIG-3
    #[tokio::test]
    async fn j2_regression_commands_j1() {
        let bench = Bench::ready().await;
        let modification = set(DESC_ETH0, "nouvelle-r1");
        let commands: Vec<Vec<String>> = vec![
            a(&["equipements"]),
            a(&["equipement", "r1", "sync-from"]),
            a(&["equipement", "r1", "show-config"]),
            a(&["equipement", "r1", "plan", "--set", &modification]),
            a(&["historique"]),
            a(&["historique", "--equipement", "r1", "--limite", "2"]),
        ];
        for c in commands {
            let (mut out_j1, mut err_j1) = (Vec::new(), Vec::new());
            let code_j1 = execute(&c, &bench.engine, &mut out_j1, &mut err_j1).await;
            let j2 = bench.launch_v(c.clone()).await;
            assert_eq!(j2.code, code_j1, "code de {c:?}");
            assert_eq!(j2.out.as_bytes(), out_j1.as_slice(), "sortie de {c:?}");
            assert_eq!(j2.err.as_bytes(), err_j1.as_slice(), "erreurs de {c:?}");
            assert_eq!(j2.code, ExitCode::Success, "{c:?} : {}", j2.err);
        }
        // Une commande inconnue : erreur d'utilisation.
        let unknown_entry = bench.launch(&["bidule"]).await;
        assert_eq!(unknown_entry.code, ExitCode::Usage);
        assert!(unknown_entry.err.contains("bidule"), "erreur : {}", unknown_entry.err);
        assert!(unknown_entry.out.is_empty());
    }
}
