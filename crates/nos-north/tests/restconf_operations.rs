//! Tests d'acceptation verrouillés (WP414T) : RPC et actions RESTCONF (`operations::process`,
//! `operations::execute_action`).
//!
//! Écrits contre le CONTRAT FINAL de WP402 (`agentwork/proposals/contrats/WP402-contrat-j4-north.md`,
//! §3 RESTCONF) et celui de WP401 (§5 : entrées et sorties d'opérations). Banc en mémoire : un `Core`
//! de test (`TestCore`) **note chaque appel** à `execute_operation` (équipement, chemin de
//! l'opération, nombre de nœuds d'entrée) et rend des résultats préparés ; les portes sont appelées
//! directement, sans le routeur de WP427. Aucun réseau, aucun simulateur.
//!
//! Modèles YANG d'exemple écrits par le projet (`example-ops`, `ncs` réduit, `example-dev`) : aucun contenu
//! d'un constructeur ni de NSO.
//!
//! Choix d'interprétation (détaillés dans `agentwork/reports/wp414t.md`) :
//! - une action est appelée par `execute_action(context, request, target)` avec la cible
//!   `NorthboundTarget::Server(path de l'action with les clusterés)` (contrat de `data::create`) ;
//! - une action sur une entrée de liste absente : le banc rend `None` à `read_config` pour cette entrée
//!   ET une erreur `invalid-value` à `execute_operation` ; le test exige `404` + `invalid-value` sans
//!   imposer lequel des deux chemins la porte en prend l'initiative ;
//! - la sortie XML est demandée par `Accept: application/yang-data+xml` avec une entrée JSON ;
//! - le test de `sync-from` utilise l'équipement simulé **du banc** (valeur gardée par le `TestCore`),
//!   pas `nos-testkit` : les portes ne parlent qu'à la façade `Core`.

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::codec_json::{
        OperationTree, JsonDecodingContext, JsonDecodingOptions, decoder_operation_json,
    };
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_north::errors::{NorthError, ErrorLabel, ErrorType};
    use nos_north::restconf::data::{self, RestconfResponse, RestconfRequest};
    use nos_north::restconf::operations;
    use nos_north::restconf::request::HttpMethod;
    use nos_north::tls::{
        Authenticator, NorthboundTarget, Core, ListenersContext, Datastore, NorthConfirmationState,
        FutureCore, Identity, ListenerLimits, Method, NorthboundModification, NorthCommitOptions,
        NorthPlan, Listener, NorthboundCommitResult, NorthboundLock, ReadVersion,
    };
    use nos_store::history_log::CommitSummary;
    use nos_store::engine::DeviceId;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use proptest::prelude::{
        Just, ProptestConfig, Strategy, TestCaseError, any, prop_assert, prop_oneof,
    };
    use proptest::proptest;
    use serde_json::Value;

    // ------------------------------------------------------------------ modèles YANG du banc

    const YANG_OPS: &str = r#"
module ex-ops {
  yang-version 1.1;
  namespace "urn:nos:test:ex-ops";
  prefix ex;
  revision 2026-01-10;

  rpc reset {
    description "Sans entrée ni sortie.";
  }
  rpc calculer {
    description "Entrée obligatoire et sortie.";
    input {
      leaf valeur { type uint8; mandatory true; }
      leaf etiquette { type string; }
    }
    output {
      leaf resultat { type uint16; }
      leaf texte { type string; }
    }
  }
  rpc echouer {
    description "Échoue toujours (operation-failed).";
  }
  rpc occuper {
    description "Échoue toujours (in-use).";
  }
  container top {
    list item {
      key "nom";
      leaf nom { type string; }
      leaf etat { type string; }
      action redemarrer {
        input {
          leaf delai { type uint8; mandatory true; }
        }
      }
    }
  }
}
"#;

    const YANG_NCS: &str = r#"
module ncs {
  yang-version 1.1;
  namespace "urn:nos:test:ncs";
  prefix ncs;
  revision 2026-01-10;

  container devices {
    list device {
      key "name";
      leaf name { type string; }
      container config {
        presence "configuration montée de l'équipement";
      }
      action sync-from {
        output {
          leaf result { type boolean; }
          leaf info { type string; }
        }
      }
    }
  }
}
"#;

    const YANG_DEV: &str = r#"
module ex-dev {
  yang-version 1.1;
  namespace "urn:nos:test:ex-dev";
  prefix dev;
  revision 2026-01-10;

  container systeme {
    leaf nom-hote { type string; }
  }
}
"#;

    const XML_OPS: &str = "<top xmlns=\"urn:nos:test:ex-ops\"><item><nom>a</nom><etat>actif</etat></item><item><nom>c</nom></item></top>";
    const XML_NCS: &str =
        "<devices xmlns=\"urn:nos:test:ncs\"><device><name>sim1</name></device></devices>";
    const SIMULATED_HOST_NAME: &str = "routeur-sim1";

    const JSON_JSON: &str = "application/yang-data+json";
    const JSON_XML: &str = "application/yang-data+xml";

    fn compile(texts: &[&str]) -> Arc<YangContext> {
        let mut c = ContextBuilder::new();
        for t in texts {
            c = c
                .add_module_text(t, FormatSource::Yang)
                .expect("module YANG du banc valide");
        }
        Arc::new(c.compile().expect("contexte YANG du banc"))
    }

    // ------------------------------------------------------------------ le cœur de test

    /// Un appel noté de `execute_operation`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct CoreCall {
        device: Option<String>,
        operation: String,
        nodes: usize,
    }

    struct TestCore {
        server: Arc<YangContext>,
        device: Arc<YangContext>,
        calls: Mutex<Vec<CoreCall>>,
        /// Copie enregistrée de l'équipement `sim1` : `None` tant que `sync-from` n'a pas tourné.
        copy_sim1: Mutex<Option<String>>,
    }

    fn ready<T: Send + 'static>(r: Result<T, NorthError>) -> FutureCore<'static, T> {
        Box::pin(std::future::ready(r))
    }

    fn not_expected<T: Send + 'static>() -> FutureCore<'static, T> {
        ready(Err(NorthError::Usage {
            message: "appel non prévu par ces tests".to_owned(),
        }))
    }

    fn protocol_error(label: ErrorLabel, message: &str) -> NorthError {
        NorthError::Protocol {
            error_type: ErrorType::Application,
            label,
            path: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        }
    }

    impl TestCore {
        fn new() -> Arc<TestCore> {
            Arc::new(TestCore {
                server: compile(&[YANG_OPS, YANG_NCS]),
                device: compile(&[YANG_DEV]),
                calls: Mutex::new(Vec::new()),
                copy_sim1: Mutex::new(None),
            })
        }

        fn calls(&self) -> Vec<CoreCall> {
            self.calls.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn output(
            &self,
            entry: &OperationTree,
            json: &str,
        ) -> Result<Option<OperationTree>, NorthError> {
            decoder_operation_json(
                &self.server,
                json.as_bytes(),
                &JsonDecodingContext::OperationOutput(entry.operation.clone()),
                &JsonDecodingOptions::default(),
            )
            .map(Some)
            .map_err(|e| NorthError::Data(Box::new(e)))
        }

        fn tree_server(
            &self,
            path: &DataPath,
        ) -> Result<Option<DataTree>, NorthError> {
            let mut c = path.clone();
            let is_action = c
                .last_step()
                .is_some_and(|e| e.name == "redemarrer" || e.name == "sync-from");
            if is_action {
                c = c.parent().unwrap_or_else(DataPath::root);
            }
            let first = c.steps().first().and_then(|e| e.module.clone());
            let xml = if first.as_deref() == Some("ncs") {
                XML_NCS
            } else {
                XML_OPS
            };
            let tree = decoder_xml(&self.server, xml.as_bytes(), &DecodingOptions::default())
                .map_err(|e| NorthError::Data(Box::new(e)))?;
            if c.is_root() || tree.obtain(&c).is_some() {
                Ok(Some(tree))
            } else {
                Ok(None)
            }
        }

        fn tree_device(
            &self,
            path: &DataPath,
        ) -> Result<Option<DataTree>, NorthError> {
            let copy = self
                .copy_sim1
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let Some(host_name) = copy else {
                return Ok(None);
            };
            let xml = format!(
                "<systeme xmlns=\"urn:nos:test:ex-dev\"><nom-hote>{host_name}</nom-hote></systeme>"
            );
            let tree = decoder_xml(
                &self.device,
                xml.as_bytes(),
                &DecodingOptions::default(),
            )
            .map_err(|e| NorthError::Data(Box::new(e)))?;
            if path.is_root() || tree.obtain(path).is_some() {
                Ok(Some(tree))
            } else {
                Ok(None)
            }
        }
    }

    impl Core for TestCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.server)
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            ready(Ok(Arc::clone(&self.device)))
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            ready(
                DeviceId::new("sim1")
                    .map(|i| vec![i])
                    .map_err(|e| NorthError::Storage(Box::new(e))),
            )
        }

        fn read_config(
            &self,
            _identity: &Identity,
            _datastore: Datastore,
            target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let r = match target {
                NorthboundTarget::Server(path) => self.tree_server(path),
                NorthboundTarget::Device { path, .. } => self.tree_device(path),
            };
            ready(r)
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
            device: Option<&DeviceId>,
            entry: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            let operation = entry.operation.to_string();
            if let Ok(mut g) = self.calls.lock() {
                g.push(CoreCall {
                    device: device.map(|e| format!("{e:?}")),
                    operation: operation.clone(),
                    nodes: entry.nodes.len(),
                });
            }
            let r = match operation.as_str() {
                "/ex-ops:reset" => Ok(None),
                "/ex-ops:calculer" => {
                    self.output(&entry, r#"{"ex-ops:output":{"resultat":42,"texte":"ok"}}"#)
                }
                "/ex-ops:echouer" => Err(protocol_error(
                    ErrorLabel::OperationFailed,
                    "panne simulée",
                )),
                "/ex-ops:occuper" => Err(protocol_error(
                    ErrorLabel::InUse,
                    "ressource occupée",
                )),
                "/ncs:devices/device[name='sim1']/sync-from" => {
                    if let Ok(mut g) = self.copy_sim1.lock() {
                        *g = Some(SIMULATED_HOST_NAME.to_owned());
                    }
                    self.output(&entry, r#"{"ncs:output":{"result":true}}"#)
                }
                s if s.ends_with("/redemarrer")
                    && (s.contains("[nom='a']") || s.contains("[nom='c']")) =>
                {
                    Ok(None)
                }
                _ => Err(protocol_error(
                    ErrorLabel::InvalidValue,
                    "ressource cible absente",
                )),
            };
            ready(r)
        }

        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            not_expected()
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

    impl Authenticator for TestAuthenticator {
        fn verify_password(
            &self,
            _name: &str,
            _password: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "non utilisé".to_owned(),
            })
        }

        fn verify_public_key(
            &self,
            _name: &str,
            _openssh_key: &str,
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "non utilisé".to_owned(),
            })
        }

        fn identity_from_certificate(
            &self,
            _der: &[u8],
            _address: IpAddr,
            _listener: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "non utilisé".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ aides

    struct Bench {
        core: Arc<TestCore>,
        context: ListenersContext,
    }

    fn bench() -> Bench {
        let core = TestCore::new();
        let context = ListenersContext::new(
            Arc::clone(&core) as Arc<dyn Core>,
            Arc::new(TestAuthenticator),
            ListenerLimits::default(),
        );
        Bench { core, context }
    }

    fn identity() -> Identity {
        Identity::new_value(
            "alice",
            Method::Password,
            IpAddr::from([192, 0, 2, 7]),
            Listener::Restconf,
        )
    }

    fn request(
        method: HttpMethod,
        uri: &str,
        in_headers: &[(&str, &str)],
        body: &[u8],
    ) -> RestconfRequest {
        RestconfRequest {
            method,
            uri: uri.to_owned(),
            in_headers: in_headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            body: body.to_vec(),
            identity: identity(),
        }
    }

    /// `POST` avec un corps JSON, réponse JSON demandée.
    fn post_json(uri: &str, body: &str) -> RestconfRequest {
        request(
            HttpMethod::Post,
            uri,
            &[("Content-Type", JSON_JSON), ("Accept", JSON_JSON)],
            body.as_bytes(),
        )
    }

    /// `POST` sans corps, réponse JSON demandée.
    fn post_without_body(uri: &str) -> RestconfRequest {
        request(HttpMethod::Post, uri, &[("Accept", JSON_JSON)], b"")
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

    /// `(error-type, error-tag)` de la première erreur du corps `ietf-restconf:errors`.
    fn error_of(r: &RestconfResponse) -> Option<(String, String)> {
        let v = json(r);
        let e = v.get("ietf-restconf:errors")?.get("error")?.get(0)?;
        Some((
            e.get("error-type")?.as_str()?.to_owned(),
            e.get("error-tag")?.as_str()?.to_owned(),
        ))
    }

    fn path(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin du banc valide")
    }

    // ------------------------------------------------------------------ O-01 à O-03

    // exigence: RFC8040-3.6-MUST-1
    // exigence: RFC8040-3.6-MUST-2
    #[tokio::test]
    async fn operation_without_entry_nor_output_204() {
        let b = bench();
        let rep = operations::process(
            &b.context,
            &post_without_body("/restconf/operations/ex-ops:reset"),
        )
        .await;
        assert_eq!(rep.status, 204, "RPC sans sortie : 204");
        assert!(rep.body.is_empty(), "RPC sans sortie : aucun corps");
        let calls = b.core.calls();
        assert_eq!(calls.len(), 1, "la RPC est exécutée une fois : {calls:?}");
        assert_eq!(calls[0].operation, "/ex-ops:reset");
        assert_eq!(
            calls[0].device, None,
            "RPC du serveur : aucun équipement"
        );
    }

    // exigence: RFC8040-3.6.1-MUST-2
    #[tokio::test]
    async fn operation_body_unnecessary_400() {
        let b = bench();
        let rep = operations::process(
            &b.context,
            &post_json(
                "/restconf/operations/ex-ops:reset",
                r#"{"ex-ops:input":{}}"#,
            ),
        )
        .await;
        assert_eq!(rep.status, 400, "RPC sans entrée avec un corps : 400");
        assert!(error_of(&rep).is_some(), "corps d'erreur RESTCONF attendu");
        assert!(
            b.core.calls().is_empty(),
            "la RPC ne doit pas être exécutée"
        );
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn operation_mandatory_entry_absent_400() {
        let b = bench();
        let rep = operations::process(
            &b.context,
            &post_without_body("/restconf/operations/ex-ops:calculer"),
        )
        .await;
        assert_eq!(rep.status, 400, "entrée obligatoire absente : 400");
        let (_, tag) = error_of(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "missing-element");
        assert!(
            b.core.calls().is_empty(),
            "la RPC ne doit pas être exécutée"
        );

        // Un corps présent mais sans la feuille obligatoire : même refus.
        let rep = operations::process(
            &b.context,
            &post_json(
                "/restconf/operations/ex-ops:calculer",
                r#"{"ex-ops:input":{"etiquette":"x"}}"#,
            ),
        )
        .await;
        assert_eq!(rep.status, 400);
        assert!(b.core.calls().is_empty());
    }

    // ------------------------------------------------------------------ O-04 à O-06

    // exigence: RFC8040-3.6.2-MUST-1
    #[tokio::test]
    async fn operation_entry_output_json_and_xml() {
        let b = bench();
        let body = r#"{"ex-ops:input":{"valeur":7,"etiquette":"t"}}"#;

        // JSON : `200` et `{"example-ops:output": {…}}`.
        let rep = operations::process(
            &b.context,
            &post_json("/restconf/operations/ex-ops:calculer", body),
        )
        .await;
        assert_eq!(rep.status, 200, "RPC avec sortie : 200 (pas 204)");
        assert!(
            in_header(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_JSON)),
            "type de contenu JSON : {:?}",
            in_header(&rep, "Content-Type")
        );
        let v = json(&rep);
        let output = v.get("ex-ops:output").expect("membre ex-ops:output");
        assert_eq!(output.get("resultat"), Some(&Value::from(42)));
        assert_eq!(output.get("texte"), Some(&Value::from("ok")));

        // XML : `<output xmlns="…">`.
        let request_xml = request(
            HttpMethod::Post,
            "/restconf/operations/ex-ops:calculer",
            &[("Content-Type", JSON_JSON), ("Accept", JSON_XML)],
            body.as_bytes(),
        );
        let rep = operations::process(&b.context, &request_xml).await;
        assert_eq!(rep.status, 200);
        assert!(
            in_header(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_XML)),
            "type de contenu XML : {:?}",
            in_header(&rep, "Content-Type")
        );
        let text = String::from_utf8_lossy(&rep.body).into_owned();
        assert!(
            text.contains("<output xmlns=\"urn:nos:test:ex-ops\""),
            "élément output dans l'espace de noms du module : {text}"
        );
        assert!(text.contains("<resultat>42</resultat>"), "{text}");
        assert!(text.contains("<texte>ok</texte>"), "{text}");

        // L'entrée a bien été décodée et transmise (un nœud : `value` ou `label`, ici deux).
        let calls = b.core.calls();
        assert_eq!(calls.len(), 2);
        assert!(
            calls
                .iter()
                .all(|a| a.operation == "/ex-ops:calculer" && a.nodes == 2),
            "{calls:?}"
        );
    }

    // exigence: RFC8040-3.6.3-MUST-1
    #[tokio::test]
    async fn operation_unknown_member_entry() {
        let b = bench();
        let rep = operations::process(
            &b.context,
            &post_json(
                "/restconf/operations/ex-ops:calculer",
                r#"{"ex-ops:input":{"valeur":7,"inconnu":1}}"#,
            ),
        )
        .await;
        assert_eq!(rep.status, 400);
        let (_, tag) = error_of(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "unknown-element");
        assert!(
            b.core.calls().is_empty(),
            "entrée refusée : rien n'est exécuté"
        );
    }

    // exigence: RFC8040-3.6.3-MUST-1
    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test]
    async fn operation_failure_status_from_error_tag() {
        let b = bench();

        let rep = operations::process(
            &b.context,
            &post_without_body("/restconf/operations/ex-ops:echouer"),
        )
        .await;
        assert_eq!(rep.status, 500, "operation-failed : 500");
        assert!(
            in_header(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_JSON)),
            "type de contenu de l'erreur : {:?}",
            in_header(&rep, "Content-Type")
        );
        let (error_type, tag) = error_of(&rep).expect("corps ietf-restconf:errors");
        assert_eq!(tag, "operation-failed");
        assert_eq!(error_type, "application");
        let message = json(&rep)["ietf-restconf:errors"]["error"][0]["error-message"].clone();
        assert_eq!(
            message,
            Value::from("panne simulée"),
            "le message du cœur est conservé"
        );

        // Un autre `error-tag` donne un autre statut : la table est celle de `status_http`.
        let rep = operations::process(
            &b.context,
            &post_without_body("/restconf/operations/ex-ops:occuper"),
        )
        .await;
        assert_eq!(rep.status, 409, "in-use : 409");
        assert_eq!(error_of(&rep).map(|(_, t)| t).as_deref(), Some("in-use"));

        // Même erreur en XML : type de contenu XML.
        let request_xml = request(
            HttpMethod::Post,
            "/restconf/operations/ex-ops:echouer",
            &[("Accept", JSON_XML)],
            b"",
        );
        let rep = operations::process(&b.context, &request_xml).await;
        assert_eq!(rep.status, 500);
        assert!(
            in_header(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_XML)),
            "{:?}",
            in_header(&rep, "Content-Type")
        );
        let text = String::from_utf8_lossy(&rep.body).into_owned();
        assert!(text.contains("<errors"), "{text}");
        assert!(text.contains("operation-failed"), "{text}");
    }

    // ------------------------------------------------------------------ O-07 et O-08

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn action_on_correct_entry() {
        let b = bench();
        let target_a = NorthboundTarget::Server(path("/ex-ops:top/item[nom='a']/redemarrer"));
        let request = post_json(
            "/restconf/data/ex-ops:top/item=a/redemarrer",
            r#"{"ex-ops:input":{"delai":5}}"#,
        );
        let rep = operations::execute_action(&b.context, &request, &target_a).await;
        assert_eq!(rep.status, 204, "action sans sortie : 204");
        assert!(rep.body.is_empty());
        let calls = b.core.calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].operation, "/ex-ops:top/item[nom='a']/redemarrer");
        assert_eq!(calls[0].nodes, 1, "l'entrée `delai` est transmise");

        // Une autre entrée : l'action est exécutée sur celle-là, pas sur la précédente.
        let target_c = NorthboundTarget::Server(path("/ex-ops:top/item[nom='c']/redemarrer"));
        let request = post_json(
            "/restconf/data/ex-ops:top/item=c/redemarrer",
            r#"{"ex-ops:input":{"delai":9}}"#,
        );
        let rep = operations::execute_action(&b.context, &request, &target_c).await;
        assert_eq!(rep.status, 204);
        let calls = b.core.calls();
        assert_eq!(calls.len(), 2, "{calls:?}");
        assert_eq!(calls[1].operation, "/ex-ops:top/item[nom='c']/redemarrer");

        // L'entrée obligatoire `timeout` manque : 400, rien n'est exécuté de plus.
        let without_entry = post_without_body("/restconf/data/ex-ops:top/item=a/redemarrer");
        let rep = operations::execute_action(&b.context, &without_entry, &target_a).await;
        assert_eq!(rep.status, 400);
        assert_eq!(b.core.calls().len(), 2);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn action_entry_absent_404() {
        let b = bench();
        let target = NorthboundTarget::Server(path("/ex-ops:top/item[nom='zz']/redemarrer"));
        let request = post_json(
            "/restconf/data/ex-ops:top/item=zz/redemarrer",
            r#"{"ex-ops:input":{"delai":5}}"#,
        );
        let rep = operations::execute_action(&b.context, &request, &target).await;
        assert_eq!(rep.status, 404, "entrée de liste absente : 404");
        let (_, tag) = error_of(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "invalid-value");
        assert!(
            b.core
                .calls()
                .iter()
                .all(|a| !a.operation.contains("[nom='a']") && !a.operation.contains("[nom='c']")),
            "aucune action ne doit toucher une entrée existante"
        );
    }

    // ------------------------------------------------------------------ O-09 à O-11

    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test]
    async fn operation_unknown_404() {
        let b = bench();
        for uri in [
            "/restconf/operations/ex-ops:nexiste-pas",
            "/restconf/operations/zz-inconnu:reset",
        ] {
            let rep = operations::process(&b.context, &post_without_body(uri)).await;
            assert_eq!(rep.status, 404, "{uri} : RPC inconnue");
            let (_, tag) = error_of(&rep).expect("corps d'erreur RESTCONF");
            assert_eq!(tag, "invalid-value", "{uri}");
        }
        assert!(
            b.core.calls().is_empty(),
            "une RPC inconnue n'atteint pas le cœur"
        );
    }

    // exigence: RFC8040-3.3.2-MUST-1
    // exigence: RFC8040-3.6-MUST-3
    #[tokio::test]
    async fn complete_operation_list() {
        let b = bench();
        let request = request(
            HttpMethod::Get,
            "/restconf/operations",
            &[("Accept", JSON_JSON)],
            b"",
        );
        let rep = operations::process(&b.context, &request).await;
        assert_eq!(rep.status, 200);
        let v = json(&rep);
        let operations = v
            .get("ietf-restconf:operations")
            .and_then(Value::as_object)
            .expect("objet ietf-restconf:operations");
        for rpc in [
            "ex-ops:reset",
            "ex-ops:calculer",
            "ex-ops:echouer",
            "ex-ops:occuper",
        ] {
            assert!(
                operations.contains_key(rpc),
                "RPC {rpc} absente de /operations : {operations:?}"
            );
        }
        // Les actions ne sont pas des opérations de premier niveau (RFC 8040 §3.3.2).
        assert!(
            operations
                .keys()
                .all(|k| !k.ends_with("redemarrer") && !k.ends_with("sync-from")),
            "une action ne figure pas sous /operations : {operations:?}"
        );
        assert!(b.core.calls().is_empty(), "lister n'exécute rien");
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn operation_method_forbidden_405() {
        let b = bench();
        for method in [HttpMethod::Put, HttpMethod::Delete, HttpMethod::Patch] {
            let request = request(
                method,
                "/restconf/operations/ex-ops:reset",
                &[("Content-Type", JSON_JSON), ("Accept", JSON_JSON)],
                br#"{"ex-ops:input":{}}"#,
            );
            let rep = operations::process(&b.context, &request).await;
            assert_eq!(rep.status, 405, "{method:?} sur une opération : 405");
            assert!(
                in_header(&rep, "Allow").is_some_and(|a| a.contains("POST")),
                "{method:?} : l'en-tête Allow annonce POST : {:?}",
                in_header(&rep, "Allow")
            );
            assert_eq!(
                error_of(&rep).map(|(_, t)| t).as_deref(),
                Some("operation-not-supported"),
                "{method:?}"
            );
        }
        assert!(
            b.core.calls().is_empty(),
            "méthode refusée : rien n'est exécuté"
        );
    }

    // ------------------------------------------------------------------ O-12

    // exigence: NSO-DEVICE-SYNCFROM-01
    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn action_sync_from_device() {
        let b = bench();
        let uri_copy = "/restconf/data/ncs:devices/device=sim1/config/ex-dev:systeme";
        let reading = request(HttpMethod::Get, uri_copy, &[("Accept", JSON_JSON)], b"");

        // Avant : la copie enregistrée de l'équipement n'existe pas.
        let prior = data::process(&b.context, &reading).await;
        assert_eq!(prior.status, 404, "copie absente avant sync-from");

        // `sync-from` : l'action du modèle `ncs` s'exécute sur le serveur (équipement `None`).
        let target = NorthboundTarget::Server(path("/ncs:devices/device[name='sim1']/sync-from"));
        let request = post_without_body("/restconf/data/ncs:devices/device=sim1/sync-from");
        let rep = operations::execute_action(&b.context, &request, &target).await;
        assert_eq!(rep.status, 200, "sync-from rend une sortie : 200");
        let v = json(&rep);
        assert_eq!(
            v["ncs:output"]["result"],
            Value::from(true),
            "résultat `true` : {v}"
        );
        let calls = b.core.calls();
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(
            calls[0].operation,
            "/ncs:devices/device[name='sim1']/sync-from"
        );
        assert_eq!(calls[0].device, None);

        // Après : une relecture par GET montre la copie mise à jour.
        let after = data::process(&b.context, &reading).await;
        assert_eq!(after.status, 200, "copie présente après sync-from");
        let text = String::from_utf8_lossy(&after.body).into_owned();
        assert!(text.contains(SIMULATED_HOST_NAME), "{text}");
    }

    // ------------------------------------------------------------------ O-14

    // exigence: NSO-NB-RCERREUR-01
    #[tokio::test]
    async fn operation_request_parameter_400() {
        let b = bench();
        let rep = operations::process(
            &b.context,
            &post_without_body("/restconf/operations/ex-ops:reset?depth=1"),
        )
        .await;
        assert_eq!(
            rep.status, 400,
            "paramètre de requête sur une opération : 400"
        );
        let (_, tag) = error_of(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "invalid-value");

        // Même refus avec une entrée valide : l'opération n'est pas exécutée.
        let rep = operations::process(
            &b.context,
            &post_json(
                "/restconf/operations/ex-ops:calculer?depth=1",
                r#"{"ex-ops:input":{"valeur":7}}"#,
            ),
        )
        .await;
        assert_eq!(rep.status, 400);
        assert_eq!(
            error_of(&rep).map(|(_, t)| t).as_deref(),
            Some("invalid-value")
        );
        assert!(
            b.core.calls().is_empty(),
            "l'opération ne doit pas être exécutée"
        );
    }

    // ------------------------------------------------------------------ O-13

    fn arbitrary_body() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..64),
            any::<String>().prop_map(String::into_bytes),
            (any::<i64>(), any::<bool>()).prop_map(|(n, avec_extra)| {
                let extra = if avec_extra { ",\"x\":null" } else { "" };
                format!("{{\"ex-ops:input\":{{\"valeur\":{n}{extra}}}}}").into_bytes()
            }),
            Just(b"{\"ex-ops:input\":".to_vec()),
            Just(b"[]".to_vec()),
            Just(b"{\"ex-ops:input\":{\"valeur\":3}}".to_vec()),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn operation_corps_aleatoires_sans_panique(body in arbitrary_body()) {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => return Err(TestCaseError::fail(format!("runtime : {e}"))),
            };
            let b = bench();
            let request = request(
                HttpMethod::Post,
                "/restconf/operations/ex-ops:calculer",
                &[("Content-Type", JSON_JSON), ("Accept", JSON_JSON)],
                &body,
            );
            let rep = rt.block_on(operations::process(&b.context, &request));
            prop_assert!(
                rep.status == 200 || rep.status == 400,
                "statut {} pour le corps {:?}",
                rep.status,
                String::from_utf8_lossy(&body)
            );
            if rep.status == 400 {
                prop_assert!(error_of(&rep).is_some(), "un 400 porte un corps d'erreur RESTCONF");
            }
        }
    }
}
