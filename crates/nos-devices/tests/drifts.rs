//! Tests d'acceptation verrouillés (WP122T) : détection des écarts entre la copie gardée et
//! l'équipement (`check-sync`, `compare-config`), sans faux écart dû aux valeurs par défaut ni à
//! l'ordre des listes `ordered-by system`.
//!
//! Écrits contre le contrat `nos-devices` (WP105) et le simulateur `nos-testkit`, joint par SSH.
//! Le module YANG de test est écrit ici (chaîne) et servi par `get-schema`. Les changements « hors
//! de l'outil » se font directement sur le simulateur (`replace_config`) : le simulateur ne
//! connaît pas `with-defaults`, donc le test décide de ce que l'équipement renvoie.
//!
//! Identifiants : l'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`). Le simulateur
//! accepte donc, comme utilisateur et mot de passe, les **valeurs** de deux variables
//! d'environnement déjà présentes (et non secrètes) ; la fiche de l'équipement ne porte que leurs
//! noms. Aucun secret n'est écrit dans ce fichier.
//!
//! Choix de lecture (rien de non promis n'est figé) : les tests de listes ne comptent pas les
//! changements `Moved` (une inversion peut en donner un ou deux) ; ils exigent « au moins un » et
//! aucun autre genre.

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{SystemTime, UNIX_EPOCH};

    use nos_connect::netconf_client::{Connector, NetconfConnector, DeviceSession};
    use nos_connect::profile::DeviceProfile;
    use nos_connect::schemas::CacheSchemas;
    use nos_data::diff::ChangeKind;
    use nos_devices::drifts::{SyncState, DriftReport, verify_drifts};
    use nos_devices::errors::DeviceError;
    use nos_devices::inventory::{Device, Inventory, CredentialsSource};
    use nos_devices::sync::{load_models, sync_from};
    use nos_store::engine::{Timestamp, DeviceId, Store, CommitNumber};
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, ConfigSimulator, ModuleYang, SimulatorHandle,
        Simulator,
    };
    use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml};
    use nos_yang::context::YangContext;

    const NS: &str = "urn:nosopensource:test:ecarts";
    const ID: &str = "ecart-r1";
    const MODULE: &str = "ecarts-test";
    /// Préfixe des chemins affichés : le module n'est écrit qu'au premier pas.
    const ROOT: &str = "/ecarts-test:ecarts";

    const YANG: &str = r#"module ecarts-test {
  yang-version 1.1;
  namespace "urn:nosopensource:test:ecarts";
  prefix ec;
  revision 2024-01-01;

  container ecarts {
    leaf description { type string; }
    leaf mtu { type uint16; default 1500; }
    container options {
      presence "options actives";
      leaf niveau { type uint8; }
    }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf debit { type uint32; }
    }
    list etape {
      key "id";
      ordered-by user;
      leaf id { type string; }
      leaf action { type string; }
    }
  }

  container hors-profil {
    leaf note { type string; }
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

    fn interface(name: &str, throughput: &str) -> NodeXml {
        NodeXml::element(Some(NS), "interface")
            .with_child(leaf("nom", name))
            .with_child(leaf("debit", throughput))
    }

    fn step(id: &str, action: &str) -> NodeXml {
        NodeXml::element(Some(NS), "etape")
            .with_child(leaf("id", id))
            .with_child(leaf("action", action))
    }

    fn container(name: &str, children: Vec<NodeXml>) -> NodeXml {
        let mut n = NodeXml::element(Some(NS), name);
        for e in children {
            n = n.with_child(e);
        }
        n
    }

    /// `<data>` avec la racine `drifts` (les enfants donnés) et la racine hors profil `out-profile`.
    fn data(drifts: Vec<NodeXml>, note: &str) -> NodeXml {
        NodeXml::element(Some(NS_NETCONF_BASE), "data")
            .with_child(container("ecarts", drifts))
            .with_child(container("hors-profil", vec![leaf("note", note)]))
    }

    /// Config de base : une description, deux interfaces, deux étapes ordonnées par l'utilisateur.
    fn base_children() -> Vec<NodeXml> {
        vec![
            leaf("description", "initiale"),
            interface("e1", "100"),
            interface("e2", "200"),
            step("a", "ouvrir"),
            step("b", "fermer"),
        ]
    }

    fn base() -> NodeXml {
        data(base_children(), "n0")
    }

    // ------------------------------------------------------------------ aides : banc

    struct Folder(PathBuf);

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Deux variables d'environnement présentes, non vides et distinctes : (nom, valeur) chacune.
    fn two_variables() -> ((String, String), (String, String)) {
        let candidates = ["USER", "LOGNAME", "USERNAME", "HOME", "PATH", "PWD"];
        let mut found_items: Vec<(String, String)> = Vec::new();
        for name in candidates {
            if let Ok(v) = std::env::var(name)
                && !v.is_empty()
            {
                found_items.push((name.to_owned(), v));
            }
            if found_items.len() == 2 {
                break;
            }
        }
        assert!(
            found_items.len() == 2,
            "il faut deux variables d'environnement parmi {candidates:?} pour authentifier le simulateur"
        );
        let b = found_items.remove(1);
        let a = found_items.remove(0);
        (a, b)
    }

    fn yaml_profile(name: &str, mode: &str) -> String {
        format!(
            r#"name: {name}
brand: exemple
model: simulateur
family: test
support_level: simulateur
recognition:
  - "urn:ietf:params:netconf:base:1.1"
modules:
  source: get-schema
  departure: ["{MODULE}"]
target_datastore: running
read_filters:
  - '<ecarts xmlns="{NS}"/>'
timeouts:
  connection_s: 5
  response_s: 10
defaults_mode: {mode}
"#
        )
    }

    struct Bench {
        sim: Option<SimulatorHandle>,
        eq: Device,
        id: DeviceId,
        connector: NetconfConnector,
        store: Store,
        schema: Arc<YangContext>,
        /// Version du commit de la synchronisation (None si le banc n'a pas synchronisé).
        sync_version: Option<CommitNumber>,
        _cache: Folder,
    }

    impl Bench {
        /// Démarre un simulateur avec `initial`, déclare l'équipement, charge les modèles, puis
        /// synchronise si `syncing`. `mode` : valeur de `defaults_mode` du profil.
        async fn start(mode: &str, initial: NodeXml, syncing: bool) -> Bench {
            let ((nom_u, val_u), (nom_p, val_p)) = two_variables();
            let mut config = ConfigSimulator::new_value(
                "sim-wp122t",
                AuthentificationSim::Password {
                    user: val_u,
                    password: val_p,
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
            config.config_initial = Some(Arc::new(initial));
            let sim = Simulator::start(config).await.expect("simulateur");

            let profile_name = format!("ecarts-{mode}");
            let profile =
                DeviceProfile::from_yaml(&yaml_profile(&profile_name, mode)).expect("profil");
            let eq = Device::new(
                ID,
                "127.0.0.1",
                &profile_name,
                CredentialsSource::Environment {
                    user: nom_u,
                    password: nom_p,
                },
                &sim.fingerprint_host_key(),
            )
            .expect("équipement")
            .with_port(sim.address().port());
            let id = eq.id.clone();

            let store = Store::in_memory().expect("magasin");
            Inventory::on(&store)
                .add(
                    eq.clone(),
                    std::slice::from_ref(&profile_name),
                    "testeur",
                    Timestamp(1_700_000_000_000),
                )
                .expect("ajout à l'inventaire");

            let connector = NetconfConnector::per_profile(profile.clone());
            let folder =
                Folder(std::env::temp_dir().join(format!("wp122t-cache-{}", random())));
            let mut cache = CacheSchemas::new(folder.0.clone()).expect("cache");
            let target = Inventory::ssh_target(&eq).expect("cible SSH");
            let mut session = connector.open(&target, None).await.expect("session");
            let schema = load_models(&id, &mut session, &profile, &mut cache)
                .await
                .expect("modèles");
            session.close().await.expect("fermeture");

            let mut bench = Bench {
                sim: Some(sim),
                eq,
                id,
                connector,
                store,
                schema,
                sync_version: None,
                _cache: folder,
            };
            if syncing {
                let report = sync_from(
                    &bench.connector,
                    &bench.eq,
                    None,
                    &bench.schema,
                    &bench.store,
                    "testeur",
                    Timestamp(1_700_000_000_001),
                )
                .await
                .expect("synchronisation");
                bench.sync_version = report.version;
            }
            bench
        }

        fn sim(&self) -> &SimulatorHandle {
            self.sim.as_ref().expect("simulateur en marche")
        }

        /// Change la config de l'équipement « hors de l'outil ».
        fn change_device(&self, new_value: NodeXml) {
            self.sim().replace_config(Datastore::Running, new_value);
        }

        async fn verify(&self) -> Result<DriftReport, Box<DeviceError>> {
            verify_drifts(
                &self.connector,
                &self.eq,
                None,
                &self.schema,
                &self.store,
            )
            .await
            .map_err(Box::new)
        }

        async fn stop_simulator(&mut self) {
            if let Some(sim) = self.sim.take() {
                sim.stop().await;
            }
        }
    }

    fn paths(report: &DriftReport) -> Vec<String> {
        report
            .sorted_changes()
            .iter()
            .map(|c| c.path.to_string())
            .collect()
    }

    // ------------------------------------------------------------------ tests

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn drift_none_in_phase() {
        let bench = Bench::start("explicit", base(), true).await;
        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.in_phase());
        assert!(report.difference.is_empty());
        assert!(report.sorted_changes().is_empty());
        assert!(report.text().is_empty());
        assert!(bench.sync_version.is_some());
        assert_eq!(report.version_reference, bench.sync_version);
    }

    // exigence: NSO-DEVICE-COMPARE-01
    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn drift_leaf_modified() {
        let bench = Bench::start("explicit", base(), true).await;
        let mut children = base_children();
        children[0] = leaf("description", "changee");
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);
        assert!(!report.in_phase());
        let changes = report.sorted_changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].path.to_string(),
            format!("{ROOT}/description")
        );
        match &changes[0].kind {
            ChangeKind::ModifiedValue { prior, after } => {
                assert_eq!(prior.canonical_form(), "initiale");
                assert_eq!(after.canonical_form(), "changee");
            }
            _ => panic!("une valeur modifiée était attendue"),
        }
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn drift_node_added_on_device() {
        let bench = Bench::start("explicit", base(), true).await;
        let mut children = base_children();
        children.push(container("options", vec![leaf("niveau", "3")]));
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);
        let changes = report.sorted_changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].path.to_string(),
            format!("{ROOT}/options")
        );
        assert!(matches!(changes[0].kind, ChangeKind::Created { .. }));
        // `+` : présent sur l'équipement seulement.
        assert!(report.text().lines().all(|l| l.starts_with("+ ")));
        assert!(!report.text().is_empty());
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn drift_node_removed_on_device() {
        let bench = Bench::start("explicit", base(), true).await;
        let mut children = base_children();
        children.remove(0); // la feuille `description`
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);
        let changes = report.sorted_changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(
            changes[0].path.to_string(),
            format!("{ROOT}/description")
        );
        assert!(matches!(
            changes[0].kind,
            ChangeKind::Deleted { .. }
        ));
        // `-` : présent dans la copie seulement.
        assert!(report.text().lines().all(|l| l.starts_with("- ")));
        assert!(!report.text().is_empty());
    }

    // exigence: NSO-DEVICE-COMPARE-01
    #[tokio::test]
    async fn drift_list_entry() {
        let bench = Bench::start("explicit", base(), true).await;
        let mut children = base_children();
        children.remove(1); // interface e1
        children.push(interface("e3", "300"));
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);
        let summary = report.difference.summary();
        assert_eq!(summary.created_items, 1);
        assert_eq!(summary.deleted_items, 1);
        assert_eq!(summary.modifies, 0);
        assert_eq!(summary.moved, 0);
        assert_eq!(
            paths(&report),
            vec![
                format!("{ROOT}/interface[nom='e1']"),
                format!("{ROOT}/interface[nom='e3']"),
            ]
        );
    }

    // exigence: NSO-DEVICE-COMPARE-01
    #[tokio::test]
    async fn drift_multiple_differences_sorted() {
        let bench = Bench::start("explicit", base(), true).await;
        // Trois changements, écrits dans le désordre : mtu (créé), nouvelle interface, description.
        let mut children = base_children();
        children.insert(0, leaf("mtu", "9000"));
        children.push(interface("e9", "900"));
        children[1] = leaf("description", "changee");
        bench.change_device(data(children, "n0"));

        let first = bench.verify().await.expect("première vérification");
        let second = bench.verify().await.expect("seconde vérification");
        assert_eq!(first.state, SyncState::Drift);
        let list = first.sorted_changes();
        assert_eq!(list.len(), 3);
        assert!(list.windows(2).all(|w| w[0].path < w[1].path));
        assert_eq!(paths(&first), paths(&second));
        assert_eq!(first.text(), second.text());
        let mut expected_all = vec![
            format!("{ROOT}/description"),
            format!("{ROOT}/interface[nom='e9']"),
            format!("{ROOT}/mtu"),
        ];
        let mut obtained_items = paths(&first);
        expected_all.sort();
        obtained_items.sort();
        assert_eq!(obtained_items, expected_all);
    }

    // exigence: RFC7950-7.7.7.1-SHOULD-1
    #[tokio::test]
    async fn drift_order_system_ignored() {
        let bench = Bench::start("explicit", base(), true).await;
        // Mêmes entrées de la liste `interface` (ordered-by system), dans l'ordre inverse.
        let children = vec![
            leaf("description", "initiale"),
            interface("e2", "200"),
            interface("e1", "100"),
            step("a", "ouvrir"),
            step("b", "fermer"),
        ];
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.difference.is_empty());
        assert!(report.text().is_empty());
    }

    // exigence: RFC7950-7.8.5-MUST-1
    #[tokio::test]
    async fn drift_order_user_detected() {
        let bench = Bench::start("explicit", base(), true).await;
        // Mêmes entrées de la liste `step` (ordered-by user), inversées.
        let children = vec![
            leaf("description", "initiale"),
            interface("e1", "100"),
            interface("e2", "200"),
            step("b", "fermer"),
            step("a", "ouvrir"),
        ];
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);
        let summary = report.difference.summary();
        assert!(summary.moved >= 1);
        assert_eq!(summary.created_items, 0);
        assert_eq!(summary.deleted_items, 0);
        assert_eq!(summary.modifies, 0);
        assert!(
            report
                .sorted_changes()
                .iter()
                .all(|c| matches!(c.kind, ChangeKind::Moved { .. }))
        );
        assert!(report.text().lines().any(|l| l.starts_with("> ")));
    }

    // exigence: NSO-DEVICE-DEFAUTS-02
    // exigence: NSO-DEVICE-DEFAUTS-03
    // exigence: RFC6243-2.2-MUST-1
    // exigence: RFC6243-2.2.1-MUST-1
    // exigence: RFC6243-3.2-MUST-1
    #[tokio::test]
    async fn drift_default_trim_no_drift() {
        // La copie contient `mtu` à sa valeur par défaut (1500)...
        let mut children = base_children();
        children.insert(1, leaf("mtu", "1500"));
        let bench = Bench::start("trim", data(children, "n0"), true).await;
        // ... et l'équipement, en `trim`, ne la renvoie plus.
        bench.change_device(base());

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.difference.is_empty());
        assert!(report.text().is_empty());
    }

    // exigence: NSO-DEVICE-DEFAUTS-02
    // exigence: NSO-DEVICE-DEFAUTS-04
    // exigence: RFC6243-2.1.1-MUST-1
    // exigence: RFC6243-3.1-MUST-1
    #[tokio::test]
    async fn drift_default_report_all_no_drift() {
        // La copie n'a pas `mtu` ; l'équipement, en `report-all`, la renvoie à sa valeur par défaut.
        let bench = Bench::start("report-all", base(), true).await;
        let mut children = base_children();
        children.insert(1, leaf("mtu", "1500"));
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.difference.is_empty());
        assert!(report.text().is_empty());
    }

    // exigence: RFC6243-2.3-MUST-1
    // exigence: RFC6243-2.3.1-MUST-1
    #[tokio::test]
    async fn drift_default_explicit_drift() {
        // Mode `explicit` : la présence compte. `mtu` = 1500 est posée dans la copie, absente de
        // l'équipement : c'est un écart.
        let mut children = base_children();
        children.insert(1, leaf("mtu", "1500"));
        let bench = Bench::start("explicit", data(children, "n0"), true).await;
        bench.change_device(base());

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);
        let changes = report.sorted_changes();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].path.to_string(), format!("{ROOT}/mtu"));
        assert!(matches!(
            changes[0].kind,
            ChangeKind::Deleted { .. }
        ));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn drift_ignored_outside_roots() {
        let bench = Bench::start("explicit", base(), true).await;
        // Seule la racine `out-profile` change : elle n'est pas dans les racines du profil.
        bench.change_device(data(base_children(), "autre-note"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::InPhase);
        assert!(report.difference.is_empty());
        assert!(report.text().is_empty());
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn drift_copy_unchanged() {
        let bench = Bench::start("explicit", base(), true).await;
        let prior = bench
            .store
            .read_config(&bench.id, &bench.schema)
            .expect("lecture de la copie")
            .expect("copie présente");
        let commit_before = bench.store.last_commit().expect("dernier commit");
        let mut children = base_children();
        children[0] = leaf("description", "changee");
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        assert_eq!(report.state, SyncState::Drift);

        let after = bench
            .store
            .read_config(&bench.id, &bench.schema)
            .expect("lecture de la copie")
            .expect("copie présente");
        assert_eq!(after.version, prior.version);
        assert!(after.tree == prior.tree);
        assert_eq!(
            bench.store.last_commit().expect("dernier commit"),
            commit_before
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn drift_unreachable_device() {
        let mut bench = Bench::start("explicit", base(), true).await;
        bench.stop_simulator().await;

        let outcome = bench.verify().await;
        match outcome.map_err(|e| *e) {
            Err(DeviceError::Connection { device, .. }) => {
                assert_eq!(device.as_str(), ID);
            }
            Err(_) => panic!("une erreur de connexion était attendue"),
            Ok(_) => panic!("un équipement injoignable ne doit jamais être « en phase »"),
        }
    }

    // exigence: NSO-DEVICE-CHECKSYNC-04
    #[tokio::test]
    async fn drift_never_synced() {
        let bench = Bench::start("explicit", base(), false).await;
        bench.sim().clear_log();
        let commit_before = bench.store.last_commit().expect("dernier commit");

        let report = bench.verify().await.expect("l'état est rendu en Ok");
        assert_eq!(report.state, SyncState::NeverSynced);
        assert!(!report.in_phase());
        // Jamais un « écart » complet : la différence est vide.
        assert!(report.difference.is_empty());
        assert!(report.text().is_empty());
        assert!(report.version_reference.is_none());
        // Aucune connexion à l'équipement, aucun commit.
        assert!(bench.sim().log().is_empty());
        assert_eq!(
            bench.store.last_commit().expect("dernier commit"),
            commit_before
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-06
    #[tokio::test]
    async fn drift_unknown_device() {
        let bench = Bench::start("explicit", base(), true).await;
        bench.sim().clear_log();
        let mut unknown = bench.eq.clone();
        unknown.id = DeviceId::new("ecart-inconnu").expect("nom valide");

        let outcome = verify_drifts(
            &bench.connector,
            &unknown,
            None,
            &bench.schema,
            &bench.store,
        )
        .await;
        match outcome {
            Err(DeviceError::UnknownDevice { id }) => {
                assert_eq!(id.as_str(), "ecart-inconnu");
            }
            Err(_) => panic!("EquipementInconnu était attendue"),
            Ok(_) => panic!("un équipement hors inventaire ne peut pas avoir de rapport"),
        }
        assert!(bench.sim().log().is_empty());
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[tokio::test]
    async fn drift_result_readable() {
        let bench = Bench::start("explicit", base(), true).await;
        let mut children = base_children();
        children[0] = leaf("description", "changee");
        bench.change_device(data(children, "n0"));

        let report = bench.verify().await.expect("vérification");
        // `-` : valeur de la copie ; `+` : valeur de l'équipement, comme `compare-config`.
        assert_eq!(
            report.text(),
            format!("- {ROOT}/description = initiale\n+ {ROOT}/description = changee\n")
        );
    }
}
