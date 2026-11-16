//! Tests d'acceptation verrouillés (WP414T) : découverte RESTCONF (`discovery::process`) :
//! `host-meta`, ressource API, `yang-library-version`, `ietf-restconf-monitoring`, YANG library
//! (RFC 8525), `modules-state` (RFC 7895) et ressource de schéma.
//!
//! Écrits contre le CONTRAT FINAL de WP402 (§3 RESTCONF, « Découverte »). Banc en mémoire : un `Core`
//! de test dont le schéma du serveur est remplaçable (pour faire changer `content-id`) et dont
//! `source_module` refuse les modules « constructeur » (nom qui ne commence ni par `example-` ni par
//! `ietf-`). Modèles YANG d'exemple écrits par le projet.
//!
//! Choix d'interprétation (détaillés dans `agentwork/reports/wp414t.md`) :
//! - les entrées attendues sont **dérivées** de `YangContext::modules()` (jamais un compte figé :
//!   la liste peut contenir des modules de plus) ;
//! - la YANG library et `modules-state` sont lues par `discovery::process` sous
//!   `/restconf/data/ietf-yang-library:...` ; `GET /restconf/data` (R-10) est aussi appelé sur
//!   `discovery::process`, comme le dit la spec du paquet ;
//! - une entrée porte `schema` exactement quand `Core::source_module` sert le module ; l'URL de la
//!   feuille, relative ou absolue, est suivie par son chemin.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use nos_data::tree::DataTree;
    use nos_data::codec_json::OperationTree;
    use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
    use nos_north::restconf::discovery::{self, VERSION_YANG_LIBRARY};
    use nos_north::restconf::data::{RestconfResponse, RestconfRequest};
    use nos_north::restconf::request::HttpMethod;
    use nos_north::tls::{
        Authenticator, NorthboundTarget, Core, ListenersContext, Datastore, NorthConfirmationState,
        FutureCore, Identity, ListenerLimits, Method, NorthboundModification, NorthCommitOptions,
        NorthPlan, Listener, NorthboundCommitResult, NorthboundLock, ReadVersion,
    };
    use nos_store::history_log::CommitSummary;
    use nos_store::engine::DeviceId;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use serde_json::Value;

    // ------------------------------------------------------------------ modèles YANG du banc

    const YANG_OPS: &str = r#"
module ex-ops {
  yang-version 1.1;
  namespace "urn:nos:test:ex-ops";
  prefix ex;
  revision 2026-01-10;
  rpc reset { description "Sans entrée ni sortie."; }
  container top {
    list item {
      key "nom";
      leaf nom { type string; }
      leaf etat { type string; }
    }
  }
}
"#;

    const YANG_DEVIATION: &str = r#"
module ex-ops-deviation {
  yang-version 1.1;
  namespace "urn:nos:test:ex-ops-deviation";
  prefix exd;
  import ex-ops { prefix ex; }
  revision 2026-02-01;
  deviation "/ex:top/ex:item/ex:etat" {
    deviate add { default "inconnu"; }
  }
}
"#;

    /// Module « constructeur » : son texte ne doit jamais être servi.
    const YANG_VENDOR: &str = r#"
module acme-eq {
  yang-version 1.1;
  namespace "urn:nos:test:acme-eq";
  prefix aeq;
  revision 2026-03-01;
  // TEXTE-CONSTRUCTEUR-A-NE-JAMAIS-SERVIR
  container reglages { leaf x { type string; } }
}
"#;

    const YANG_EXTRA: &str = r#"
module ex-extra {
  yang-version 1.1;
  namespace "urn:nos:test:ex-extra";
  prefix exx;
  revision 2026-04-01;
  container extra { leaf y { type string; } }
}
"#;

    const VENDOR_BRAND: &str = "TEXTE-CONSTRUCTEUR-A-NE-JAMAIS-SERVIR";
    const JSON_JSON: &str = "application/yang-data+json";
    const JSON_XML: &str = "application/yang-data+xml";
    const BASE: &str = "/restconf/data/ietf-yang-library:";

    fn compile(texts: &[&str]) -> Arc<YangContext> {
        let mut c = ContextBuilder::new();
        for t in texts {
            c = c
                .add_module_text(t, FormatSource::Yang)
                .expect("module YANG du banc valide");
        }
        Arc::new(c.compile().expect("contexte YANG du banc"))
    }

    fn schema_base() -> Arc<YangContext> {
        compile(&[YANG_OPS, YANG_DEVIATION, YANG_VENDOR])
    }

    // ------------------------------------------------------------------ le cœur de test

    struct TestCore {
        server: Mutex<Arc<YangContext>>,
    }

    fn ready<T: Send + 'static>(r: Result<T, NorthError>) -> FutureCore<'static, T> {
        Box::pin(std::future::ready(r))
    }

    fn not_expected<T: Send + 'static>() -> FutureCore<'static, T> {
        ready(Err(NorthError::Usage {
            message: "appel non prévu par ces tests".to_owned(),
        }))
    }

    fn served_by_core(name: &str) -> bool {
        name.starts_with("ex-") || name.starts_with("ietf-")
    }

    impl TestCore {
        fn schema(&self) -> Arc<YangContext> {
            match self.server.lock() {
                Ok(g) => Arc::clone(&g),
                Err(e) => Arc::clone(&e.into_inner()),
            }
        }

        fn replace_schema(&self, new: Arc<YangContext>) {
            if let Ok(mut g) = self.server.lock() {
                *g = new;
            }
        }
    }

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            self.schema()
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            ready(Ok(self.schema()))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            ready(Ok(Vec::new()))
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            _target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            ready(Ok(None))
        }

        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            ready(Ok(None))
        }

        fn prepare_plan(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            not_expected()
        }

        fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
            not_expected()
        }

        fn apply_plan(
            &self,
            _identity: &Identity,
            _plan: &NorthPlan,
            _options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            not_expected()
        }

        fn modify_candidate(
            &self,
            _identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn set_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn release_lock(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
        ) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
            ready(Ok(()))
        }

        fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            ready(Ok(None))
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            ready(Ok(None))
        }

        fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn cancel_confirmation(
            &self,
            _identity: &Identity,
            _persist_id: Option<&str>,
        ) -> FutureCore<'_, ()> {
            not_expected()
        }

        fn execute_operation(
            &self,
            _identity: &Identity,
            _device: Option<&DeviceId>,
            _entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            not_expected()
        }

        fn source_module(&self, name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            if served_by_core(name) {
                ready(Ok(format!("module {name} {{ }}\n")))
            } else {
                ready(Err(NorthError::Protocol {
                    error_type: ErrorType::Application,
                    label: ErrorLabel::InvalidValue,
                    path: None,
                    message: "module non servi".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }))
            }
        }

        fn history_log(
            &self,
            _identity: &Identity,
            _limit: usize,
        ) -> FutureCore<'_, Vec<CommitSummary>> {
            not_expected()
        }
    }

    struct TestAuthenticator;

    fn denial() -> NorthError {
        NorthError::Authentication {
            reason: "non utilisé".to_owned(),
        }
    }

    impl Authenticator for TestAuthenticator {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(denial())
        }
    }

    // ------------------------------------------------------------------ aides

    struct Bench {
        core: Arc<TestCore>,
        context: ListenersContext,
    }

    fn bench_with(schema: Arc<YangContext>) -> Bench {
        let core = Arc::new(TestCore {
            server: Mutex::new(schema),
        });
        let context = ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(TestAuthenticator),
            ListenerLimits::default(),
        );
        Bench { core, context }
    }

    fn bench() -> Bench {
        bench_with(schema_base())
    }

    fn get(uri: &str, accept: &str) -> RestconfRequest {
        RestconfRequest {
            method: HttpMethod::Get,
            uri: uri.to_owned(),
            in_headers: vec![("Accept".to_owned(), accept.to_owned())],
            body: Vec::new(),
            identity: Identity::new_value(
                "alice",
                Method::Password,
                IpAddr::from([192, 0, 2, 7]),
                Listener::Restconf,
            ),
        }
    }

    async fn read(b: &Bench, uri: &str) -> RestconfResponse {
        discovery::process(&b.context, &get(uri, JSON_JSON)).await
    }

    fn in_header<'a>(r: &'a RestconfResponse, name: &str) -> Option<&'a str> {
        r.in_headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    fn json(r: &RestconfResponse) -> Value {
        serde_json::from_slice(&r.body).unwrap_or(Value::Null)
    }

    fn text(r: &RestconfResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    /// Toutes les chaînes d'un document JSON.
    fn chains(v: &Value, output: &mut Vec<String>) {
        match v {
            Value::String(s) => output.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| chains(x, output)),
            Value::Object(o) => o.values().for_each(|x| chains(x, output)),
            _ => {}
        }
    }

    /// Tous les noms de membres d'un document JSON.
    fn keys(v: &Value, output: &mut Vec<String>) {
        match v {
            Value::Array(a) => a.iter().for_each(|x| keys(x, output)),
            Value::Object(o) => {
                for (k, x) in o {
                    output.push(k.clone());
                    keys(x, output);
                }
            }
            _ => {}
        }
    }

    /// Les entrées de `modules-state/module`.
    async fn modules_state(b: &Bench) -> (Value, Vec<Value>) {
        let rep = read(b, &format!("{BASE}modules-state")).await;
        assert_eq!(rep.status, 200, "modules-state : {}", text(&rep));
        let v = json(&rep);
        let ms = v
            .get("ietf-yang-library:modules-state")
            .cloned()
            .expect("membre ietf-yang-library:modules-state");
        let modules = ms
            .get("module")
            .and_then(Value::as_array)
            .cloned()
            .expect("liste module");
        (ms, modules)
    }

    /// Le contenu de `ietf-yang-library:yang-library`.
    async fn yang_library(b: &Bench) -> Value {
        let rep = read(b, &format!("{BASE}yang-library")).await;
        assert_eq!(rep.status, 200, "yang-library : {}", text(&rep));
        json(&rep)
            .get("ietf-yang-library:yang-library")
            .cloned()
            .expect("membre ietf-yang-library:yang-library")
    }

    fn named_entry<'a>(modules: &'a [Value], name: &str) -> Option<&'a Value> {
        modules
            .iter()
            .find(|m| m.get("name").and_then(Value::as_str) == Some(name))
    }

    // ------------------------------------------------------------------ R-01 à R-03

    // exigence: RFC8040-3.1-MUST-2
    // exigence: NSO-NB-RCDECOUVERTE-01
    #[tokio::test]
    async fn discovery_host_meta() {
        let b = bench();
        let rep = discovery::process(
            &b.context,
            &get("/.well-known/host-meta", "application/xrd+xml"),
        )
        .await;
        assert_eq!(rep.status, 200);
        assert!(
            in_header(&rep, "Content-Type").is_some_and(|t| t.starts_with("application/xrd+xml")),
            "{:?}",
            in_header(&rep, "Content-Type")
        );
        let t = text(&rep);
        assert_eq!(
            t.matches("rel=\"restconf\"").count(),
            1,
            "un seul lien restconf : {t}"
        );
        assert!(t.contains("href=\"/restconf\""), "{t}");
        assert_eq!(t.matches("<Link ").count(), 1, "un seul lien : {t}");
    }

    // exigence: RFC8040-3.3-MUST-1
    // exigence: NSO-NB-RCRESSOURCE-05
    #[tokio::test]
    async fn discovery_resource_api() {
        let b = bench();
        let rep = read(&b, "/restconf").await;
        assert_eq!(rep.status, 200, "{}", text(&rep));
        let v = json(&rep);
        let api = v
            .get("ietf-restconf:restconf")
            .and_then(Value::as_object)
            .expect("nom de premier niveau ietf-restconf:restconf");
        assert!(api.contains_key("data"), "{api:?}");
        assert!(api.contains_key("operations"), "{api:?}");
        assert_eq!(
            api.get("yang-library-version"),
            Some(&Value::from(VERSION_YANG_LIBRARY))
        );

        let rep = discovery::process(&b.context, &get("/restconf", JSON_XML)).await;
        assert_eq!(rep.status, 200);
        let t = text(&rep);
        assert!(
            t.contains("<restconf xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\""),
            "{t}"
        );
        assert!(t.contains("<yang-library-version>"), "{t}");
    }

    // exigence: NSO-NB-RCRESSOURCE-05
    #[tokio::test]
    async fn discovery_yang_library_version() {
        let b = bench();
        let rep = read(&b, "/restconf/yang-library-version").await;
        assert_eq!(rep.status, 200, "{}", text(&rep));
        let v = json(&rep);
        let o = v.as_object().expect("objet JSON");
        assert_eq!(o.len(), 1, "{o:?}");
        let (name, value) = o.iter().next().expect("un membre");
        assert!(name.ends_with("yang-library-version"), "{name}");
        assert_eq!(value, &Value::from("2019-01-04"));
        assert_eq!(VERSION_YANG_LIBRARY, "2019-01-04");
    }

    // ------------------------------------------------------------------ R-04

    // exigence: RFC8040-9-MUST-1
    // exigence: RFC8040-9.1-MUST-1
    // exigence: RFC8040-9.1-MUST-2
    // exigence: RFC8040-9.1.2-MUST-1
    // exigence: NSO-NB-RCDECOUVERTE-02
    #[tokio::test]
    async fn discovery_capabilities_restconf_state() {
        let b = bench();
        let rep = read(
            &b,
            "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
        )
        .await;
        assert_eq!(rep.status, 200, "{}", text(&rep));
        let mut all_of_them = Vec::new();
        chains(&json(&rep), &mut all_of_them);
        for expected_value in [
            "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
            "urn:ietf:params:restconf:capability:depth:1.0",
            "urn:ietf:params:restconf:capability:fields:1.0",
            "urn:ietf:params:restconf:capability:with-defaults:1.0",
        ] {
            assert!(
                all_of_them.iter().any(|c| c == expected_value),
                "capacité {expected_value} absente : {all_of_them:?}"
            );
        }
        // Pas de capacité de J7 avant J7.
        assert!(
            all_of_them.iter().all(|c| !c.contains(":filter:")
                && !c.contains(":replay:")
                && !c.contains("start-time")),
            "{all_of_them:?}"
        );
    }

    // ------------------------------------------------------------------ R-05 à R-07

    // exigence: RFC8040-1.3-MUST-1
    // exigence: RFC8040-1.3-MUST-2
    // exigence: RFC8040-10-MUST-1
    // exigence: RFC8040-10.1-MUST-1
    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn discovery_modules_state() {
        let b = bench();
        let (ms, modules) = modules_state(&b).await;
        assert!(
            ms.get("module-set-id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            "module-set-id présent : {ms}"
        );
        let expected_all = b.core.schema().modules();
        assert!(expected_all.len() >= 3, "le banc charge au moins trois modules");
        for m in &expected_all {
            let revision = m.revision.clone().unwrap_or_default();
            let entries: Vec<&Value> = modules
                .iter()
                .filter(|e| {
                    e.get("name").and_then(Value::as_str) == Some(m.name.as_str())
                        && e.get("revision").and_then(Value::as_str).unwrap_or("") == revision
                })
                .collect();
            assert_eq!(
                entries.len(),
                1,
                "une entrée par module et révision : {} {revision}",
                m.name
            );
            let e = entries[0];
            assert_eq!(
                e.get("namespace").and_then(Value::as_str),
                Some(m.namespace.as_str()),
                "{}",
                m.name
            );
            let conformance = e.get("conformance-type").and_then(Value::as_str);
            let expected_value = if m.implemented { "implement" } else { "import" };
            assert_eq!(conformance, Some(expected_value), "{}", m.name);
            let sub: Vec<&str> = e
                .get("submodule")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.get("name").and_then(Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            let expected_sub: Vec<&str> = m.sub_modules.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(sub, expected_sub, "sous-modules de {}", m.name);
        }
        let names: BTreeSet<&str> = modules
            .iter()
            .filter_map(|e| e.get("name").and_then(Value::as_str))
            .collect();
        for name in ["ex-ops", "ex-ops-deviation", "acme-eq"] {
            assert!(names.contains(name), "{name} absent : {names:?}");
        }
    }

    // exigence: RFC8525-4-MUST-2
    #[tokio::test]
    async fn discovery_yang_library_datastores() {
        let b = bench();
        let yl = yang_library(&b).await;
        let sets = yl
            .get("module-set")
            .and_then(Value::as_array)
            .expect("module-set");
        assert_eq!(sets.len(), 1, "un module-set : {sets:?}");
        let schemas = yl.get("schema").and_then(Value::as_array).expect("schema");
        assert_eq!(schemas.len(), 1, "un schema : {schemas:?}");
        let schema_name = schemas[0]
            .get("name")
            .and_then(Value::as_str)
            .expect("nom du schema");
        let datastores = yl
            .get("datastore")
            .and_then(Value::as_array)
            .expect("datastore");
        let names: BTreeSet<&str> = datastores
            .iter()
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            names,
            BTreeSet::from(["ietf-datastores:candidate", "ietf-datastores:running"]),
            "une entrée par datastore pris en charge (pas de startup)"
        );
        assert_eq!(datastores.len(), 2);
        assert!(
            datastores
                .iter()
                .all(|d| d.get("schema").and_then(Value::as_str) == Some(schema_name)),
            "chaque datastore désigne le schema : {datastores:?}"
        );
    }

    // exigence: RFC8525-4-MUST-4
    #[tokio::test]
    async fn discovery_deviation_present() {
        let b = bench();
        let (_, modules) = modules_state(&b).await;
        let dev = named_entry(&modules, "ex-ops-deviation").expect("module de déviation listé");
        assert_eq!(
            dev.get("revision").and_then(Value::as_str),
            Some("2026-02-01")
        );

        // Le module dévié désigne sa déviation, avec nom et révision.
        let target = named_entry(&modules, "ex-ops").expect("module dévié listé");
        let deviations = target
            .get("deviation")
            .and_then(Value::as_array)
            .expect("liste deviation");
        assert!(
            deviations.iter().any(|d| {
                d.get("name").and_then(Value::as_str) == Some("ex-ops-deviation")
                    && d.get("revision").and_then(Value::as_str) == Some("2026-02-01")
            }),
            "{deviations:?}"
        );

        // Même chose dans la YANG library : le module de déviation est dans le module-set.
        let yl = yang_library(&b).await;
        let in_set = yl["module-set"][0]["module"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            named_entry(&in_set, "ex-ops-deviation").is_some(),
            "{in_set:?}"
        );
    }

    // exigence: RFC8525-4-MUST-1
    #[tokio::test]
    async fn discovery_deviation_without_self_reference() {
        let b = bench();
        let (_, modules) = modules_state(&b).await;
        for m in &modules {
            let name = m.get("name").and_then(Value::as_str).unwrap_or_default();
            let deviations = m
                .get("deviation")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert!(
                deviations
                    .iter()
                    .all(|d| d.get("name").and_then(Value::as_str) != Some(name)),
                "le module {name} ne se dévie pas lui-même : {deviations:?}"
            );
        }
        let yl = yang_library(&b).await;
        let in_set = yl["module-set"][0]["module"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for m in &in_set {
            let name = m.get("name").and_then(Value::as_str).unwrap_or_default();
            let deviations = m
                .get("deviation")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let names: Vec<&str> = deviations.iter().filter_map(|d| d.as_str()).collect();
            assert!(!names.contains(&name), "{name} : {deviations:?}");
        }
    }

    // ------------------------------------------------------------------ R-08

    // exigence: RFC8525-3-MUST-1
    // exigence: RFC8525-4-MUST-3
    #[tokio::test]
    async fn discovery_content_id_stable_and_changing() {
        let b = bench();
        let id = |yl: &Value| {
            yl.get("content-id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .expect("content-id")
        };
        let first = id(&yang_library(&b).await);
        assert!(!first.is_empty());
        assert_eq!(
            first,
            id(&yang_library(&b).await),
            "sans changement : identique"
        );

        // Un schéma recompilé avec les mêmes modules : même contenu, même identifiant.
        b.core.replace_schema(schema_base());
        assert_eq!(
            first,
            id(&yang_library(&b).await),
            "mêmes modules : identique"
        );

        // Un module de plus : l'identifiant change.
        b.core.replace_schema(compile(&[
            YANG_OPS,
            YANG_DEVIATION,
            YANG_VENDOR,
            YANG_EXTRA,
        ]));
        let after = id(&yang_library(&b).await);
        assert_ne!(first, after, "un module ajouté change content-id");
        assert_eq!(
            after,
            id(&yang_library(&b).await),
            "stable après le changement"
        );
    }

    // exigence: RFC7895-2.1.1-MUST-1
    #[tokio::test]
    async fn discovery_module_set_id() {
        let b = bench();
        let id = |ms: &Value| {
            ms.get("module-set-id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .expect("module-set-id")
        };
        let (ms1, _) = modules_state(&b).await;
        let (ms2, _) = modules_state(&b).await;
        assert_eq!(id(&ms1), id(&ms2), "sans changement : identique");

        b.core.replace_schema(compile(&[
            YANG_OPS,
            YANG_DEVIATION,
            YANG_VENDOR,
            YANG_EXTRA,
        ]));
        let (ms3, modules) = modules_state(&b).await;
        assert_ne!(id(&ms1), id(&ms3), "l'ensemble des modules a changé");
        assert!(
            named_entry(&modules, "ex-extra").is_some(),
            "le nouveau module est listé"
        );
    }

    // ------------------------------------------------------------------ R-09

    /// Chemin d'une URL de la feuille `schema` (relative ou absolue).
    fn url_path(url: &str) -> String {
        match url.find("://") {
            Some(i) => {
                let after = &url[i + 3..];
                match after.find('/') {
                    Some(j) => after[j..].to_owned(),
                    None => "/".to_owned(),
                }
            }
            None => url.to_owned(),
        }
    }

    // exigence: RFC8040-3.7-MUST-1
    #[tokio::test]
    async fn discovery_schema_served_iana_only() {
        let b = bench();
        let (_, modules) = modules_state(&b).await;

        // Module du projet : la feuille `schema` est présente et son URL rend le texte YANG.
        let ops = named_entry(&modules, "ex-ops").expect("ex-ops listé");
        let url = ops
            .get("schema")
            .and_then(Value::as_str)
            .expect("feuille schema de ex-ops");
        let rep =
            discovery::process(&b.context, &get(&url_path(url), "application/yang")).await;
        assert_eq!(rep.status, 200, "{url} : {}", text(&rep));
        assert!(
            in_header(&rep, "Content-Type").is_some_and(|t| t.starts_with("application/yang")),
            "{:?}",
            in_header(&rep, "Content-Type")
        );
        assert_eq!(
            text(&rep),
            "module ex-ops { }\n",
            "texte rendu par le cœur"
        );

        // Module constructeur : pas de feuille `schema`, texte jamais servi.
        let vendor = named_entry(&modules, "acme-eq").expect("acme-eq listé");
        assert!(
            vendor.get("schema").is_none(),
            "pas de schema pour un module constructeur : {vendor}"
        );
        let rep_ms = read(&b, &format!("{BASE}modules-state")).await;
        assert!(!text(&rep_ms).contains(VENDOR_BRAND));

        // Même URL en remplaçant le nom du module : refusée, sans le texte.
        let other = url_path(url).replace("ex-ops", "acme-eq");
        let rep = discovery::process(&b.context, &get(&other, "application/yang")).await;
        assert!(
            rep.status == 404 || rep.status == 403 || rep.status == 400,
            "{other} : {}",
            rep.status
        );
        assert!(!text(&rep).contains(VENDOR_BRAND));
    }

    // ------------------------------------------------------------------ R-10

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn discovery_yang_library_in_data() {
        let b = bench();
        let rep = read(&b, "/restconf/data").await;
        assert_eq!(rep.status, 200, "{}", text(&rep));
        let mut names = Vec::new();
        keys(&json(&rep), &mut names);
        assert!(
            names.iter().any(|n| n == "ietf-yang-library:yang-library"),
            "la YANG library figure dans les données : {names:?}"
        );
        assert!(
            names.iter().any(|n| n == "ietf-yang-library:modules-state"),
            "modules-state aussi (RFC 8040 §10) : {names:?}"
        );
    }
}
