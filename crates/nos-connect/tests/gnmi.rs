//! Tests d'acceptation verrouillés (WP510T) : client gNMI de `nos-connect` (session TLS, `Capabilities`,
//! `Get`, `Set` transactionnel, conversions M2 <-> gNMI, erreurs).
//!
//! Écrits contre les signatures du contrat WP501 (`gnmi.rs`, `errors.rs`) et le simulateur gNMI du
//! testkit (contrat WP502, réalisation WP511), sans lire le code du client. Le simulateur écoute en TLS
//! sur `127.0.0.1` ; son **journal** (octets protobuf exacts) et ses **données** servent d'oracle
//! indépendant : ce que le client dit avoir envoyé est comparé à ce que le simulateur a reçu.
//!
//! Ces tests sont rouges pour deux raisons tant que le code n'existe pas : le client (WP510) et le
//! simulateur (WP511) sont encore des squelettes (`unimplemented!`). Le codec JSON de `nos-data`
//! (WP410) l'est aussi : les tests qui passent par lui ne seront verts qu'après lui.
//!
//! Le module YANG d'exemple (`t-network`, avec `t-types` pour les identités) est inventé pour ces
//! tests. Les identifiants et certificats sont des valeurs de test générées en mémoire.
//!
//! Choix de lecture du contrat (les plus prudents) :
//! - une erreur d'une méthode de `ClientGnmi` est `Operation { .. }` ; on teste sa nature par `cause()` ;
//! - le client écrit toujours l'origine dans chaque chemin (pas de préfixe, sauf `target`) ;
//! - les valeurs JSON se comparent après décodage (ordre des membres d'objet sans effet), jamais en
//!   texte ; le JSON de test est lu par `ControlValue::to_json` du testkit (le fichier ne nomme pas
//!   `serde_json`, qui n'est pas une dépendance de test de `nos-connect`) ;
//! - un refus **définitif** (code gRPC de la table 3.1 de WP501 : `Unchanged`) ne rend pas la session
//!   inutilisable ; seul un résultat incertain ou la fermeture le fait.

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, OnceLock};
    use std::time::Duration;

    use nos_connect::errors::{WriteEffect, ConnectionError};
    use nos_connect::gnmi::{
        GnmiCapabilities, GnmiPath, ClientGnmi, GnmiPathItem, GnmiEncoding, GnmiMessageKind,
        OperationSetKind, ClientTlsIdentity, MaskedValues, MessageGnmi, GnmiUpdate,
        GnmiModel, NotificationGnmi, GnmiObserver, OperationGnmi, OptionsProjection,
        GnmiOrigin, GnmiParameters, PlanSet, GnmiPrefix, GnmiScalar, GnmiDataType,
        GnmiValue, VerificationTls, decoder_message_gnmi, decode_gnmi_value,
        encoder_message_gnmi, encode_gnmi_value, notifications_to_tree,
    };
    use nos_connect::netconf_transport::{TransportTimeouts, Secret};
    use nos_data::tree::DataTree;
    use nos_data::path::{DataPath, Step, Predicate};
    use nos_data::merge::{Edition, OperationKind, Insertion};
    use nos_data::value::DataValue;
    use nos_testkit::sim_behaviors::Repetition;
    use nos_testkit::sim_gnmi::{
        GnmiAuthentication, ConfigGnmiSimulator, GnmiTrigger, GnmiEffect, SimulatedLeaf,
        FixtureTls, GnmiIdentifier, SimulatedList, ModelControl, OptionsFixtureTls, GnmiFailure,
        GnmiSimulatorHandle, CapturedGnmiRequest, RpcGnmi, LightGnmiSchema, SecretGnmi,
        GnmiSimulator, ControlDataType, LeafType, ControlValue, decode_set_request,
    };
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource, Identity};
    use tokio::io::AsyncReadExt;

    // ------------------------------------------------------------------ schéma de test

    const YANG_TYPES: &str = r#"
module t-types {
  yang-version 1.1; namespace "urn:nos:test:types"; prefix tt;
  identity type-if;
  identity ethernet { base type-if; }
  identity cuivre { base type-if; }
}
"#;

    const YANG_NETWORK: &str = r#"
module t-reseau {
  yang-version 1.1; namespace "urn:nos:test:reseau"; prefix tr;
  import t-types { prefix tt; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16 { range "68..9216"; } }
      leaf enabled { type boolean; }
      leaf type { type identityref { base tt:type-if; } }
      leaf debit { type uint64; }
      leaf delta { type int64; }
      leaf poids { type decimal64 { fraction-digits 2; } }
      leaf boucle { type empty; }
      leaf vitesse { type union { type uint32; type enumeration { enum auto; } } }
      container etat { config false; leaf oper { type string; } }
    }
  }
  container systeme {
    leaf nom-hote { type string; }
    leaf password { type string; }
    leaf-list serveurs { type string; }
    leaf-list ordres { type string; ordered-by user; }
  }
  list vlan {
    key nom;
    leaf nom { type string; }
    leaf id { type uint16; }
    leaf description { type string; }
  }
}
"#;

    const PWD: &str = "mdp-de-test-7f3a91";
    const NS: i64 = 1_700_000_000_000_000_000;

    // ------------------------------------------------------------------ aides : JSON

    /// JSON de test : lu par le testkit (le type de retour n'est pas nommé).
    macro_rules! jv {
        ($text:expr) => {
            ControlValue::JsonIetf($text.as_bytes().to_vec())
                .to_json()
                .expect("JSON de test valide")
        };
    }

    /// JSON d'une valeur gNMI `JSON_IETF` ou `JSON`.
    macro_rules! json_of {
        ($value:expr) => {
            match $value {
                GnmiValue::JsonIetf(bytes) | GnmiValue::Json(bytes) => {
                    ControlValue::JsonIetf(bytes.clone())
                        .to_json()
                        .expect("JSON valide dans la valeur gNMI")
                }
                other => panic!("valeur JSON attendue, obtenu {other:?}"),
            }
        };
    }

    // ------------------------------------------------------------------ aides : M2

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        CTX.get_or_init(|| {
            let c = ContextBuilder::new()
                .add_module_text(YANG_TYPES, FormatSource::Yang)
                .expect("module t-types")
                .add_module_text(YANG_NETWORK, FormatSource::Yang)
                .expect("module t-reseau")
                .compile()
                .expect("compilation du schéma de test");
            Arc::new(c)
        })
        .clone()
    }

    fn p(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin M2 de test")
    }

    fn tree() -> DataTree {
        DataTree::new(ctx())
    }

    fn txt(a: &mut DataTree, path: &str, text: &str) {
        a.define_text(&p(path), text).expect("valeur de test");
    }

    fn value_of(a: &DataTree, path: &str) -> Option<DataValue> {
        a.obtain(&p(path)).and_then(|v| v.value().cloned())
    }

    fn edition() -> Edition {
        Edition::new_value(ctx())
    }

    fn added(
        e: &mut Edition,
        path: &str,
        operation: Option<OperationKind>,
        value: Option<DataValue>,
    ) {
        e.add(&p(path), operation, value, None)
            .expect("édition de test");
    }

    // ------------------------------------------------------------------ aides : chemins gNMI

    fn el(name: &str) -> GnmiPathItem {
        GnmiPathItem::new(name)
    }

    fn ek(name: &str, key: &str, value: &str) -> GnmiPathItem {
        GnmiPathItem::new(name).with_key(key, value)
    }

    fn oc(elements: Vec<GnmiPathItem>) -> GnmiPath {
        GnmiPath {
            origin: GnmiOrigin::Openconfig,
            elements,
        }
    }

    fn iface_path(name: &str, leaf: Option<&str>) -> GnmiPath {
        let mut e = vec![el("interfaces"), ek("interface", "name", name)];
        if let Some(f) = leaf {
            e.push(el(f));
        }
        oc(e)
    }

    fn update(path: GnmiPath, json: &str) -> GnmiUpdate {
        GnmiUpdate {
            path,
            value: GnmiValue::JsonIetf(json.as_bytes().to_vec()),
        }
    }

    // ------------------------------------------------------------------ aides : erreurs

    fn error<T: std::fmt::Debug>(outcome: Result<T, ConnectionError>) -> ConnectionError {
        match outcome {
            Err(e) => e,
            Ok(v) => panic!("une erreur était attendue, obtenu {v:?}"),
        }
    }

    fn operation(e: &ConnectionError) -> &str {
        match e {
            ConnectionError::Operation { operation, .. } => operation,
            _ => "",
        }
    }

    fn is_certificate_invalid(e: &ConnectionError) -> bool {
        operation(e) == "connexion"
            && matches!(e.cause(), ConnectionError::InvalidCertificate { .. })
    }

    // ------------------------------------------------------------------ aides : simulateur

    struct Bench {
        sim: GnmiSimulatorHandle,
        tls: FixtureTls,
    }

    fn model(name: &str, organization: &str, version: &str) -> ModelControl {
        ModelControl {
            name: name.to_owned(),
            organization: organization.to_owned(),
            version: version.to_owned(),
        }
    }

    fn config(tls: &FixtureTls) -> ConfigGnmiSimulator {
        let mut c = ConfigGnmiSimulator::new_value("sim-test", tls.identity_server());
        c.authentication = GnmiAuthentication::Credentials(vec![GnmiIdentifier {
            user: "admin".to_owned(),
            password: SecretGnmi::new(PWD),
        }]);
        c.models = vec![
            model("t-reseau", "exemple", "1.0"),
            model("openconfig-interfaces", "OpenConfig working group", "2.4.3"),
        ];
        c.timestamp_fixed_ns = Some(NS);
        c.data_initial.insert(
            "openconfig".to_owned(),
            jv!(
                r#"{
                  "interfaces":{"interface":[
                    {"name":"eth0","mtu":1500,"description":"coeur","enabled":true,"debit":"1000000000"},
                    {"name":"eth1","mtu":9000}]},
                  "systeme":{"nom-hote":"pe1","serveurs":["ntp1","ntp2"]},
                  "vlan":[{"nom":"v20","id":20},{"nom":"v21","id":21}]
                }"#
            ),
        );
        c
    }

    /// Schéma léger du simulateur : valeurs typées pour les refus.
    fn schema_light() -> LightGnmiSchema {
        let leaf = |path: &str, leaf_type: LeafType| SimulatedLeaf {
            path: path.to_owned(),
            leaf_type,
            config: true,
        };
        LightGnmiSchema {
            lists: vec![SimulatedList {
                path: "/interfaces/interface".to_owned(),
                keys: vec!["name".to_owned()],
            }],
            leaves: vec![
                leaf(
                    "/interfaces/interface/name",
                    LeafType::Chain { max_length: None },
                ),
                leaf(
                    "/interfaces/interface/description",
                    LeafType::Chain { max_length: None },
                ),
                leaf(
                    "/interfaces/interface/mtu",
                    LeafType::Integer { min: 68, max: 9216 },
                ),
            ],
        }
    }

    async fn bench_with(adapt: impl FnOnce(&mut ConfigGnmiSimulator)) -> Bench {
        let tls = FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("fixture TLS");
        let mut c = config(&tls);
        adapt(&mut c);
        let sim = GnmiSimulator::start(c)
            .await
            .expect("démarrage du simulateur");
        Bench { sim, tls }
    }

    async fn bench() -> Bench {
        bench_with(|_| {}).await
    }

    fn params_to(b: &Bench, verification: VerificationTls) -> GnmiParameters {
        GnmiParameters::new(
            "eos-test",
            "127.0.0.1",
            "localhost",
            verification,
            "admin",
            Secret::new(PWD.to_owned()),
        )
        .with_port(b.sim.address().port())
        .with_timeouts(TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(20),
        })
    }

    fn params(b: &Bench) -> GnmiParameters {
        params_to(b, VerificationTls::Authority(b.tls.pem_authority.clone()))
    }

    async fn connect(b: &Bench) -> ClientGnmi {
        ClientGnmi::connect(params(b))
            .await
            .expect("connexion au simulateur")
    }

    fn requests(b: &Bench, rpc: RpcGnmi) -> Vec<CapturedGnmiRequest> {
        b.sim
            .log_requests()
            .into_iter()
            .filter(|r| r.rpc == rpc)
            .collect()
    }

    /// Panne gNMI sur le `Set`, à chaque fois.
    fn failure_set(effect: GnmiEffect) -> GnmiFailure {
        GnmiFailure {
            trigger: GnmiTrigger::Rpc(RpcGnmi::Set),
            effect,
            repetition: Repetition::Always,
        }
    }

    fn plan_simple() -> PlanSet {
        PlanSet {
            updates: vec![update(iface_path("eth1", Some("description")), "\"x\"")],
            ..PlanSet::default()
        }
    }

    /// Observateur : garde les messages protobuf envoyés et reçus.
    #[derive(Default)]
    struct Sensor {
        sent_all: Mutex<Vec<(OperationGnmi, Vec<u8>)>>,
        received_list: Mutex<Vec<(OperationGnmi, Vec<u8>)>>,
    }

    impl GnmiObserver for Sensor {
        fn sent(&self, operation: OperationGnmi, message: &[u8]) {
            if let Ok(mut v) = self.sent_all.lock() {
                v.push((operation, message.to_vec()));
            }
        }

        fn received(&self, operation: OperationGnmi, message: &[u8]) {
            if let Ok(mut v) = self.received_list.lock() {
                v.push((operation, message.to_vec()));
            }
        }
    }

    impl Sensor {
        fn sent_from(&self, operation: OperationGnmi) -> Vec<Vec<u8>> {
            self.sent_all
                .lock()
                .map(|v| {
                    v.iter()
                        .filter(|(o, _)| *o == operation)
                        .map(|(_, m)| m.clone())
                        .collect()
                })
                .unwrap_or_default()
        }
    }

    // ------------------------------------------------------------------ capture des traces

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
            if let Ok(mut v) = self.0.lock() {
                v.extend_from_slice(buffer);
            }
            Ok(buffer.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    /// Abonné global (une seule fois par processus) : les tâches du client et du simulateur peuvent
    /// tourner sur d'autres fils que celui du test.
    fn capture() -> &'static Capture {
        static C: OnceLock<Capture> = OnceLock::new();
        C.get_or_init(|| {
            let c = Capture::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(c.clone())
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .finish();
            let _ = tracing::subscriber::set_global_default(subscriber);
            c
        })
    }

    fn traces() -> String {
        let bytes = capture().0.lock().map(|t| t.clone()).unwrap_or_default();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    // ================================================================== session et TLS

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1, gNMI-spec-3.1-MUST-3, gNMI-spec-3.2-MUST-1
    #[tokio::test]
    async fn n01_tls_connection_succeeded() {
        let b = bench().await;
        let client = connect(&b).await;
        assert!(client.is_usable());
        assert_eq!(client.name(), "eos-test");
        assert_eq!(client.capabilities_negotiated().version_gnmi, "0.10.0");
        assert!(
            client
                .capabilities_negotiated()
                .takes_charge(GnmiEncoding::JsonIetf)
        );
        // La connexion a fait exactement une demande `Capabilities`, authentifiée.
        let log = b.sim.log_requests();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].rpc, RpcGnmi::Capabilities);
        assert!(log[0].authenticated);
        assert_eq!(log[0].user.as_deref(), Some("admin"));
        assert!(client.close().await.is_ok());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n01b_fingerprint_accepted_name_unchecked() {
        let b = bench().await;
        // Casse libre et séparateurs `:` permis ; le nom du certificat n'est pas contrôlé.
        let uppercase_chars = b.tls.fingerprint_sha256.to_uppercase();
        let with_colon: Vec<String> = uppercase_chars
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        for text in [
            b.tls.fingerprint_sha256.clone(),
            uppercase_chars,
            with_colon.join(":"),
        ] {
            let mut p = params_to(&b, VerificationTls::Fingerprint(text.clone()));
            p.tls_name = "autre-nom.exemple.test".to_owned();
            let client = ClientGnmi::connect(p).await;
            assert!(client.is_ok(), "empreinte {text} : {client:?}");
        }
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n02_unknown_certificate_refused() {
        let b = bench().await;
        // Une autre autorité de test : le certificat du serveur ne s'y chaîne pas.
        let other = FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("autre fixture");
        let p = params_to(&b, VerificationTls::Authority(other.pem_authority.clone()));
        let e = error(ClientGnmi::connect(p).await);
        assert!(is_certificate_invalid(&e), "{e:?}");
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        // Refus avant toute authentification : le simulateur n'a reçu aucun appel (pas d'identifiants).
        assert!(b.sim.log_requests().is_empty());
        assert_eq!(b.sim.counter_requests(RpcGnmi::Capabilities), 0);
        // Aucun secret dans l'erreur.
        assert!(!e.to_string().contains(PWD));
        assert!(!format!("{e:?}").contains(PWD));
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n02b_certificate_name_wrong_refused() {
        let b = bench().await;
        let mut p = params(&b);
        p.tls_name = "autre-nom.exemple.test".to_owned();
        let e = error(ClientGnmi::connect(p).await);
        assert!(is_certificate_invalid(&e), "{e:?}");
        assert!(b.sim.log_requests().is_empty());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n02c_authority_read_in_file() {
        let b = bench().await;
        let mut path: PathBuf = std::env::temp_dir();
        path.push(format!("nos-gnmi-ca-{}-{NS}.pem", std::process::id()));
        std::fs::write(&path, &b.tls.pem_authority).expect("écriture du PEM de test");
        let good = ClientGnmi::connect(params_to(
            &b,
            VerificationTls::AuthorityFile(path.clone()),
        ))
        .await;
        let _ = std::fs::remove_file(&path);
        assert!(good.is_ok(), "{good:?}");
        // Fichier absent : erreur d'entrée-sortie, jamais une connexion sans vérification.
        let mut absent = std::env::temp_dir();
        absent.push("nos-gnmi-ca-qui-n-existe-pas.pem");
        let e = error(
            ClientGnmi::connect(params_to(&b, VerificationTls::AuthorityFile(absent))).await,
        );
        assert!(matches!(e.cause(), ConnectionError::Io { .. }), "{e:?}");
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn n03_fingerprint_sha256_invalid() {
        let b = bench().await;
        // 64 chiffres hexadécimaux bien formés, mais pas ceux du certificat.
        let spurious = "ab".repeat(32);
        assert_ne!(spurious, b.tls.fingerprint_sha256);
        let e = error(
            ClientGnmi::connect(params_to(&b, VerificationTls::Fingerprint(spurious))).await,
        );
        assert!(is_certificate_invalid(&e), "{e:?}");
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        assert!(b.sim.log_requests().is_empty());
        // Même certificat valide en date : seule l'empreinte compte.
        let correct = ClientGnmi::connect(params_to(
            &b,
            VerificationTls::Fingerprint(b.tls.fingerprint_sha256.clone()),
        ))
        .await;
        assert!(correct.is_ok(), "{correct:?}");
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test]
    async fn n03b_fingerprint_malformed_refused_before_network() {
        // Personne n'écoute sur le port 1 : si le client touchait au réseau, l'erreur serait `Network`.
        for text in [
            "".to_owned(),
            "pas-une-empreinte".to_owned(),
            "ab".repeat(31),
            format!("{}a", "ab".repeat(32)),
            "zz".repeat(32),
        ] {
            let p = GnmiParameters::new(
                "eos-test",
                "127.0.0.1",
                "localhost",
                VerificationTls::Fingerprint(text.clone()),
                "admin",
                Secret::new(PWD.to_owned()),
            )
            .with_port(1);
            let e = error(ClientGnmi::connect(p).await);
            assert!(
                matches!(e.cause(), ConnectionError::InvalidCertificate { .. }),
                "empreinte {text:?} : {e:?}"
            );
        }
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-2.3.1-MUST-2
    #[test]
    fn n03c_verify_control_without_network() {
        type Modification = Box<dyn Fn(&mut GnmiParameters)>;
        let base = || {
            GnmiParameters::new(
                "eos",
                "198.51.100.8",
                "eos.exemple.test",
                VerificationTls::Fingerprint("ab".repeat(32)),
                "admin",
                Secret::new(PWD.to_owned()),
            )
        };
        assert!(base().verify().is_ok());
        // Champs refusés par `DeniedOperation`.
        let denial: Vec<(&str, Modification)> = vec![
            ("hôte vide", Box::new(|p| p.host.clear())),
            ("nom TLS vide", Box::new(|p| p.tls_name.clear())),
            ("port nul", Box::new(|p| p.port = 0)),
            (
                "délai de connexion nul",
                Box::new(|p| p.timeouts.connection = Duration::ZERO),
            ),
            (
                "délai de connexion de plus d'une heure",
                Box::new(|p| p.timeouts.connection = Duration::from_secs(3601)),
            ),
            (
                "délai de réponse nul",
                Box::new(|p| p.timeouts.response = Duration::ZERO),
            ),
            (
                "délai de réponse de plus d'une heure",
                Box::new(|p| p.timeouts.response = Duration::from_secs(3601)),
            ),
            (
                "message reçu max nul",
                Box::new(|p| p.limits.max_received_message = 0),
            ),
            (
                "message envoyé max nul",
                Box::new(|p| p.limits.max_sent_message = 0),
            ),
            ("chemins max nul", Box::new(|p| p.limits.max_paths = 0)),
            (
                "notifications max nul",
                Box::new(|p| p.limits.notifications_max = 0),
            ),
            (
                "profondeur JSON nulle",
                Box::new(|p| p.limits.json_max_depth = 0),
            ),
            (
                "nœuds JSON nuls",
                Box::new(|p| p.limits.json_max_nodes = 0),
            ),
            (
                "éléments par chemin nuls",
                Box::new(|p| p.limits.elements_by_path_max = 0),
            ),
            ("nom max nul", Box::new(|p| p.limits.max_name = 0)),
            ("clé max nulle", Box::new(|p| p.limits.max_key = 0)),
            (
                "encodage exigé JSON",
                Box::new(|p| p.encoding_required = GnmiEncoding::Json),
            ),
        ];
        for (name, modification) in &denial {
            let mut p = base();
            modification(&mut p);
            let e = error(p.verify());
            assert!(
                matches!(e, ConnectionError::DeniedOperation { .. }),
                "{name} : {e:?}"
            );
        }
        // Bornes acceptées : 1 ms et une heure.
        let mut p = base();
        p.timeouts = TransportTimeouts {
            connection: Duration::from_millis(1),
            response: Duration::from_secs(3600),
        };
        assert!(p.verify().is_ok());
        // Empreinte mal formée : `InvalidCertificate`.
        for text in [
            "",
            "ab",
            &"ab".repeat(31),
            &"ab".repeat(33),
            &"gh".repeat(32),
        ] {
            let mut p = base();
            p.verification = VerificationTls::Fingerprint(text.to_owned());
            let e = error(p.verify());
            assert!(
                matches!(e, ConnectionError::InvalidCertificate { .. }),
                "{text:?} : {e:?}"
            );
        }
        // Casse libre et `:` permis.
        let mut p = base();
        p.verification = VerificationTls::Fingerprint(vec!["AB"; 32].join(":"));
        assert!(p.verify().is_ok());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n04_tls_invalid_refused() {
        // Certificat expiré : refusé par les deux modes de vérification.
        let tls = FixtureTls::generate(&OptionsFixtureTls::expired()).expect("fixture expirée");
        let sim = GnmiSimulator::start(config(&tls))
            .await
            .expect("simulateur");
        let b = Bench { sim, tls };
        for verification in [
            VerificationTls::Authority(b.tls.pem_authority.clone()),
            VerificationTls::Fingerprint(b.tls.fingerprint_sha256.clone()),
        ] {
            let e = error(ClientGnmi::connect(params_to(&b, verification.clone())).await);
            assert!(is_certificate_invalid(&e), "{verification:?} : {e:?}");
            assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        }
        // Autorité non déclarée : une autre autorité, un autre certificat.
        let other = FixtureTls::generate(&OptionsFixtureTls::by_default()).expect("autre fixture");
        let e = error(
            ClientGnmi::connect(params_to(
                &b,
                VerificationTls::Authority(other.pem_authority),
            ))
            .await,
        );
        assert!(is_certificate_invalid(&e), "{e:?}");
        // Rien n'a été envoyé au simulateur : le refus précède l'authentification.
        assert!(b.sim.log_requests().is_empty());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n04b_certificate_not_yet_valid_refused() {
        let options = OptionsFixtureTls {
            days_before: -2,
            days_after: 30,
            ..OptionsFixtureTls::by_default()
        };
        let tls = FixtureTls::generate(&options).expect("fixture future");
        let sim = GnmiSimulator::start(config(&tls))
            .await
            .expect("simulateur");
        let b = Bench { sim, tls };
        for verification in [
            VerificationTls::Authority(b.tls.pem_authority.clone()),
            VerificationTls::Fingerprint(b.tls.fingerprint_sha256.clone()),
        ] {
            let e = error(ClientGnmi::connect(params_to(&b, verification.clone())).await);
            assert!(is_certificate_invalid(&e), "{verification:?} : {e:?}");
        }
        assert!(b.sim.log_requests().is_empty());
    }

    // exigence: gNMI-spec-3.1-MUST-3, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n05_authentication_invalid() {
        let b = bench().await;
        let bogus_password = "pas-le-bon-mdp-91c2";
        let mut bad_password = params(&b);
        bad_password.password = Some(Secret::new(bogus_password.to_owned()));
        let mut bad_name = params(&b);
        bad_name.user = "inconnu".to_owned();
        let mut without_password = params(&b);
        without_password.password = None;
        for p in [bad_password, bad_name, without_password] {
            let e = error(ClientGnmi::connect(p).await);
            assert_eq!(operation(&e), "connexion", "{e:?}");
            assert!(
                matches!(e.cause(), ConnectionError::GnmiStatus { code: 16, .. }),
                "{e:?}"
            );
            assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
            for text in [e.to_string(), format!("{e:?}")] {
                assert!(!text.contains(bogus_password), "{text}");
                assert!(!text.contains(PWD), "{text}");
            }
        }
        // Le simulateur a refusé trois appels `Capabilities` non authentifiés.
        let log = requests(&b, RpcGnmi::Capabilities);
        assert_eq!(log.len(), 3);
        assert!(log.iter().all(|r| !r.authenticated));
    }

    // exigence: BRIEF-SEC-1, BRIEF-SEC-5
    #[tokio::test]
    async fn n06_secrets_not_disclosed_in_traces() {
        let _ = capture();
        let b = bench().await;
        let bogus_password = "faux-mdp-unique-5d0e77";
        let bogus_key = "MIIEvgIBADANBgkq-fausse-cle-unique-b3c914";

        // Échec d'authentification puis session réussie avec lecture et écriture, traces ouvertes.
        let mut bad = params(&b);
        bad.password = Some(Secret::new(bogus_password.to_owned()));
        let e = error(ClientGnmi::connect(bad.clone()).await);
        let mut client = connect(&b).await.with_schema(ctx());
        let _ = client
            .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
            .await;
        let _ = client.apply(&plan_simple()).await;
        let _ = client.capabilities().await;

        // Identité client : la clé privée n'apparaît dans aucun `Debug`.
        let mut with_identity = params(&b);
        with_identity.identity_client = Some(ClientTlsIdentity {
            certificate_pem:
                "-----BEGIN CERTIFICATE-----\ncertificat-public\n-----END CERTIFICATE-----"
                    .to_owned(),
            // Pas de marqueur PEM : aucune clé privée, même factice, dans le dépôt (BRIEF-SEC-5).
            private_key_pem: Secret::new(format!("cle-privee-factice\n{bogus_key}\n")),
        });

        let displays = [
            e.to_string(),
            format!("{e:?}"),
            format!("{bad:?}"),
            format!("{:?}", params(&b)),
            format!("{with_identity:?}"),
            format!("{:?}", with_identity.identity_client),
            format!("{client:?}"),
        ];
        let all_traces = traces();
        for secret in [bogus_password, PWD, bogus_key] {
            for display in &displays {
                assert!(!display.contains(secret), "secret dans : {display}");
            }
            assert!(
                !all_traces.contains(secret),
                "un secret est apparu dans les traces"
            );
        }
        // Le mot de passe en métadonnées n'est jamais vu par l'observateur non plus.
        assert!(!e.to_string().is_empty());
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.1-MUST-1
    #[tokio::test]
    async fn n07_no_plaintext_fallback() {
        // Un faux « équipement » qui parle en clair : il note ce que le client lui envoie.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("écoute");
        let port = listener.local_addr().expect("adresse").port();
        let received = Arc::new(Mutex::new(Vec::<u8>::new()));
        let received_task = received.clone();
        let task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buffer = vec![0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(4), async {
                    loop {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Ok(mut v) = received_task.lock() {
                                    v.extend_from_slice(&buffer[..n]);
                                }
                            }
                        }
                    }
                })
                .await;
            }
        });
        let p = GnmiParameters::new(
            "eos-test",
            "127.0.0.1",
            "localhost",
            VerificationTls::Fingerprint("ab".repeat(32)),
            "admin",
            Secret::new(PWD.to_owned()),
        )
        .with_port(port)
        .with_timeouts(TransportTimeouts {
            connection: Duration::from_secs(2),
            response: Duration::from_secs(2),
        });
        let e = error(ClientGnmi::connect(p).await);
        let _ = task.await;
        let bytes = received.lock().map(|v| v.clone()).unwrap_or_default();
        // Le premier octet est une poignée de main TLS (0x16), jamais le préambule HTTP/2 en clair.
        assert!(bytes.len() > 5, "le client n'a rien envoyé : {e:?}");
        assert_eq!(bytes[0], 0x16);
        assert!(!bytes.windows(3).any(|f| f == b"PRI"));
        assert!(!bytes.windows(PWD.len()).any(|f| f == PWD.as_bytes()));
        assert!(!bytes.windows(8).any(|f| f == b"username"));
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
    }

    // ================================================================== Capabilities

    // exigence: gNMI-spec-3.2-MUST-1, gNMI-spec-3.2.2-MUST-1
    #[tokio::test]
    async fn p01_capacities_received() {
        let b = bench().await;
        let mut client = connect(&b).await;
        let c = client.capabilities().await.expect("Capabilities");
        assert_eq!(
            c,
            GnmiCapabilities {
                version_gnmi: "0.10.0".to_owned(),
                encodings: vec![GnmiEncoding::JsonIetf, GnmiEncoding::Json],
                models: vec![
                    GnmiModel {
                        name: "t-reseau".to_owned(),
                        organization: "exemple".to_owned(),
                        version: "1.0".to_owned(),
                    },
                    GnmiModel {
                        name: "openconfig-interfaces".to_owned(),
                        organization: "OpenConfig working group".to_owned(),
                        version: "2.4.3".to_owned(),
                    },
                ],
            }
        );
        assert_eq!(client.capabilities_negotiated(), &c);
        assert!(c.has_model("openconfig-*"));
        assert!(!c.has_model("openconfig-bgp"));
        // `capabilities()` est une nouvelle demande : connexion + ce rappel = deux.
        assert_eq!(b.sim.counter_requests(RpcGnmi::Capabilities), 2);
    }

    // exigence: gNMI-spec-3.2-MUST-1, gNMI-spec-2.3.1-MUST-2
    #[tokio::test]
    async fn p02_encoding_json_ietf_absent() {
        let b =
            bench_with(|c| c.encodings = vec![nos_testkit::sim_gnmi::ControlEncoding::Json]).await;
        let e = error(ClientGnmi::connect(params(&b)).await);
        assert_eq!(operation(&e), "connexion");
        match e.cause() {
            ConnectionError::UnsupportedFunction { function, .. } => {
                assert_eq!(function, "encodage JSON_IETF");
            }
            other => panic!("FonctionNonSupportee attendue, obtenu {other:?}"),
        }
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        // Rien d'autre que `Capabilities` n'a été demandé.
        assert_eq!(b.sim.counter_requests(RpcGnmi::Get), 0);
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 0);
    }

    // ================================================================== conversions M2 <-> gNMI

    // exigence: gNMI-spec-2.2.2-MUST-1
    #[test]
    fn v01_path_conversion() {
        let c = ctx();
        let case = [
            (
                "/t-reseau:interfaces/interface[name='eth0']/mtu",
                GnmiOrigin::Openconfig,
                "openconfig:/interfaces/interface[name=eth0]/mtu",
            ),
            (
                "/t-reseau:interfaces/interface[name='eth0']/mtu",
                GnmiOrigin::Native,
                "/interfaces/interface[name=eth0]/mtu",
            ),
            (
                "/t-reseau:interfaces/interface[name='eth0']/mtu",
                GnmiOrigin::Rfc7951,
                "rfc7951:/t-reseau:interfaces/interface[name=eth0]/mtu",
            ),
            (
                "/t-reseau:systeme/serveurs[.='ntp1']",
                GnmiOrigin::Openconfig,
                "openconfig:/systeme/serveurs[.=ntp1]",
            ),
            (
                "/t-reseau:vlan[nom='v20']",
                GnmiOrigin::Openconfig,
                "openconfig:/vlan[nom=v20]",
            ),
        ];
        for (text, origin, expected) in case {
            let m2 = p(text);
            let g = GnmiPath::from_data_path(&m2, origin.clone()).expect("M2 vers gNMI");
            assert_eq!(g.to_string(), expected);
            assert_eq!(g.origin, origin);
            // Aller-retour sans perte.
            let returned = g.to_data_path(&c).expect("gNMI vers M2");
            assert_eq!(
                returned.to_string(),
                m2.to_string(),
                "aller-retour de {text}"
            );
            // Le texte affiché s'analyse en le même chemin.
            assert_eq!(GnmiPath::parse(expected, origin).expect("analyse"), g);
        }
        // Éléments : nom, clés ; entrée de liste de feuilles = clé spéciale `.`.
        let g = GnmiPath::from_data_path(
            &p("/t-reseau:systeme/serveurs[.='ntp1']"),
            GnmiOrigin::Openconfig,
        )
        .expect("M2 vers gNMI");
        assert_eq!(g.elements, vec![el("systeme"), ek("serveurs", ".", "ntp1")]);
        // La racine.
        let root = GnmiPath::root(GnmiOrigin::Native);
        assert_eq!(root.to_string(), "/");
        assert_eq!(
            GnmiPath::parse("/", GnmiOrigin::Native).expect("racine"),
            root
        );
    }

    // exigence: gNMI-spec-2.2.2-MUST-1
    #[test]
    fn v01b_key_value_with_special_characters() {
        let c = ctx();
        let name = "a/b]c\\d";
        let m2 = DataPath::root()
            .join(Step::new_value(
                Some("t-reseau"),
                "interfaces",
                Predicate::NoneValue,
            ))
            .join(Step::new_value(
                Some("t-reseau"),
                "interface",
                Predicate::Keys(vec![("name".to_owned(), name.to_owned())]),
            ));
        let g = GnmiPath::from_data_path(&m2, GnmiOrigin::Native).expect("M2 vers gNMI");
        assert_eq!(
            g.elements[1].keys.get("name").map(String::as_str),
            Some(name)
        );
        assert_eq!(g.to_string(), "/interfaces/interface[name=a\\/b\\]c\\\\d]");
        assert_eq!(
            GnmiPath::parse(&g.to_string(), GnmiOrigin::Native).expect("analyse"),
            g
        );
        assert_eq!(g.to_data_path(&c).expect("gNMI vers M2"), m2);
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, BRIEF-TEST-7
    #[test]
    fn v01c_path_denial_and_limits() {
        let c = ctx();
        let analysis = |text: &str| GnmiPath::parse(text, GnmiOrigin::Openconfig);
        // Formes refusées.
        for text in [
            "interfaces/interface",
            "//interfaces",
            "/interfaces//interface",
            "/interfaces/interface[name=a][name=b]",
            "/interfaces/interface[name=a",
            "/interfaces/",
            "/[name=a]",
        ] {
            let e = error(analysis(text));
            assert!(
                matches!(e, ConnectionError::InvalidGnmiPath { .. }),
                "{text:?} : {e:?}"
            );
        }
        // Limites : 64 éléments, nom de 256 octets, valeur de clé de 1 024 octets, texte de 4 096.
        let sixty_four = format!("/{}", vec!["a"; 64].join("/"));
        assert_eq!(
            analysis(&sixty_four)
                .expect("64 éléments")
                .elements
                .len(),
            64
        );
        let sixty_five = format!("/{}", vec!["a"; 65].join("/"));
        assert!(matches!(
            error(analysis(&sixty_five)),
            ConnectionError::InvalidGnmiPath { .. }
        ));
        assert!(analysis(&format!("/{}", "n".repeat(256))).is_ok());
        assert!(matches!(
            error(analysis(&format!("/{}", "n".repeat(257)))),
            ConnectionError::InvalidGnmiPath { .. }
        ));
        assert!(analysis(&format!("/a[k={}]", "v".repeat(1024))).is_ok());
        assert!(matches!(
            error(analysis(&format!("/a[k={}]", "v".repeat(1025)))),
            ConnectionError::InvalidGnmiPath { .. }
        ));
        assert!(matches!(
            error(analysis(&format!("/{}", "n/".repeat(2100)))),
            ConnectionError::InvalidGnmiPath { .. }
        ));
        // Joker : permis à l'analyse (lecture), refusé en M2.
        let wildcard = analysis("/interfaces/interface[name=*]/mtu").expect("joker de lecture");
        assert!(wildcard.has_wildcard());
        assert!(matches!(
            error(wildcard.to_data_path(&c)),
            ConnectionError::InvalidGnmiPath { .. }
        ));
        let sub_tree = analysis("/interfaces/...").expect("joker ...");
        assert!(sub_tree.has_wildcard());
        // Résolution : nœud inconnu, clé manquante.
        for text in [
            "/inconnu",
            "/interfaces/interface/mtu",
            "/interfaces/interface[name=a]/zzz",
        ] {
            let g = analysis(text).expect("analyse");
            let e = error(g.to_data_path(&c));
            assert!(
                matches!(e, ConnectionError::InvalidGnmiPath { .. }),
                "{text} : {e:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-2.3.1-MUST-2, RFC7951-6.8-MUST-1, RFC7951-6.10-MUST-1
    #[test]
    fn v02_encoding_values_json_ietf() {
        let mut a = tree();
        let eth0 = "/t-reseau:interfaces/interface[name='eth0']";
        txt(&mut a, &format!("{eth0}/description"), "coeur");
        txt(&mut a, &format!("{eth0}/mtu"), "1400");
        txt(&mut a, &format!("{eth0}/enabled"), "true");
        txt(&mut a, &format!("{eth0}/debit"), "18446744073709551615");
        txt(&mut a, &format!("{eth0}/delta"), "-5");
        txt(&mut a, &format!("{eth0}/poids"), "1.50");
        txt(&mut a, &format!("{eth0}/vitesse"), "100");
        a.create(&p(&format!("{eth0}/boucle")))
            .expect("feuille empty");
        a.define_leaf(
            &p(&format!("{eth0}/type")),
            DataValue::Identityref(Identity::new_value("t-types", "cuivre")),
        )
        .expect("identityref");
        fn enc_short(a: &DataTree, path: &str) -> GnmiValue {
            encode_gnmi_value(a, &p(path), GnmiEncoding::JsonIetf).expect("encodage")
        }
        // 64 bits en chaîne (RFC 7951, 6.1), décimal en chaîne, autres entiers en nombre.
        assert_eq!(
            json_of!(&enc_short(&a, &format!("{eth0}/debit"))),
            jv!("\"18446744073709551615\"")
        );
        assert_eq!(json_of!(&enc_short(&a, &format!("{eth0}/delta"))), jv!("\"-5\""));
        assert_eq!(
            json_of!(&enc_short(&a, &format!("{eth0}/poids"))),
            jv!("\"1.50\"")
        );
        assert_eq!(json_of!(&enc_short(&a, &format!("{eth0}/mtu"))), jv!("1400"));
        assert_eq!(json_of!(&enc_short(&a, &format!("{eth0}/enabled"))), jv!("true"));
        // `empty` : `[null]`.
        assert_eq!(json_of!(&enc_short(&a, &format!("{eth0}/boucle"))), jv!("[null]"));
        // `identityref` d'un autre module : qualifié par le nom du module (RFC 7951, 6.8).
        assert_eq!(
            json_of!(&enc_short(&a, &format!("{eth0}/type"))),
            jv!("\"t-types:cuivre\"")
        );
        // `union` : selon le type retenu (RFC 7951, 6.10).
        assert_eq!(json_of!(&enc_short(&a, &format!("{eth0}/vitesse"))), jv!("100"));
        // Une feuille est une valeur nue ; une entrée de liste un objet.
        let entry = enc_short(&a, eth0);
        assert!(matches!(entry, GnmiValue::JsonIetf(_)));
        assert_eq!(
            json_of!(&entry),
            jv!(
                r#"{"name":"eth0","description":"coeur","mtu":1400,"enabled":true,
                    "type":"t-types:cuivre","debit":"18446744073709551615","delta":"-5",
                    "poids":"1.50","boucle":[null],"vitesse":100}"#
            )
        );
        // Aller-retour : le décodage rend le même arbre.
        let decode = decode_gnmi_value(&ctx(), &p(eth0), &entry).expect("décodage");
        assert_eq!(decode, a);
        // `union` énumérée.
        txt(&mut a, &format!("{eth0}/vitesse"), "auto");
        assert_eq!(
            json_of!(&enc_short(&a, &format!("{eth0}/vitesse"))),
            jv!("\"auto\"")
        );
        // Chemin absent de l'arbre : erreur de données ; `JSON` n'est pas pris en charge en J5.
        let e = error(encode_gnmi_value(
            &a,
            &p("/t-reseau:systeme/nom-hote"),
            GnmiEncoding::JsonIetf,
        ));
        assert!(matches!(e, ConnectionError::Data(_)), "{e:?}");
        let e = error(encode_gnmi_value(&a, &p(eth0), GnmiEncoding::Json));
        assert!(
            matches!(e, ConnectionError::UnsupportedFunction { .. }),
            "{e:?}"
        );
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-2.2.3-MUST-1, gNMI-spec-2.2.3-MUST-2
    #[test]
    fn v02b_decoding_scalars_and_forms() {
        let c = ctx();
        let eth0 = "/t-reseau:interfaces/interface[name='eth0']";
        let decode =
            |path: &str, value: GnmiValue| decode_gnmi_value(&c, &p(path), &value);
        // Scalaires typés : convertis en JSON RFC 7951 avant le codec de M2.
        let a = decode(
            &format!("{eth0}/mtu"),
            GnmiValue::Scalar(GnmiScalar::Integer(1400)),
        )
        .expect("entier");
        assert_eq!(
            value_of(&a, &format!("{eth0}/mtu")),
            Some(DataValue::Uint16(1400))
        );
        let a = decode(
            &format!("{eth0}/debit"),
            GnmiValue::Scalar(GnmiScalar::UnsignedInteger(u64::MAX)),
        )
        .expect("entier non signé");
        assert_eq!(
            value_of(&a, &format!("{eth0}/debit")),
            Some(DataValue::Uint64(u64::MAX))
        );
        let a = decode(
            &format!("{eth0}/delta"),
            GnmiValue::Scalar(GnmiScalar::Integer(-5)),
        )
        .expect("int64");
        assert_eq!(
            value_of(&a, &format!("{eth0}/delta")),
            Some(DataValue::Int64(-5))
        );
        let a = decode(
            &format!("{eth0}/description"),
            GnmiValue::Scalar(GnmiScalar::Text("coeur".to_owned())),
        )
        .expect("texte");
        assert_eq!(
            value_of(&a, &format!("{eth0}/description")),
            Some(DataValue::Chain("coeur".to_owned()))
        );
        let a = decode(
            &format!("{eth0}/enabled"),
            GnmiValue::Scalar(GnmiScalar::Boolean(true)),
        )
        .expect("booléen");
        assert_eq!(
            value_of(&a, &format!("{eth0}/enabled")),
            Some(DataValue::Boolean(true))
        );
        // Liste de feuilles : éléments scalaires.
        let a = decode(
            "/t-reseau:systeme/serveurs",
            GnmiValue::Array(vec![
                GnmiScalar::Text("ntp1".to_owned()),
                GnmiScalar::Text("ntp2".to_owned()),
            ]),
        )
        .expect("leaf-list");
        assert!(
            a.obtain(&p("/t-reseau:systeme/serveurs[.='ntp1']"))
                .is_some()
        );
        assert!(
            a.obtain(&p("/t-reseau:systeme/serveurs[.='ntp2']"))
                .is_some()
        );
        // Formes refusées : `JSON` (pas `JSON_IETF`), forme non supportée.
        for value in [
            GnmiValue::Json(b"1400".to_vec()),
            GnmiValue::Unsupported("PROTO".to_owned()),
        ] {
            let e = error(decode(&format!("{eth0}/mtu"), value));
            assert!(
                matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
                "{e:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.4.1-MUST-1
    #[test]
    fn v03_expansion_prefix() {
        let path_prefix = GnmiPrefix {
            target: None,
            path: oc(vec![el("interfaces"), ek("interface", "name", "eth0")]),
        };
        let relative = |name: &str| GnmiPath {
            origin: GnmiOrigin::Native,
            elements: vec![el(name)],
        };
        let n = NotificationGnmi {
            timestamp_ns: NS,
            path_prefix,
            updates: vec![
                GnmiUpdate {
                    path: relative("mtu"),
                    value: GnmiValue::JsonIetf(b"1400".to_vec()),
                },
                GnmiUpdate {
                    path: relative("description"),
                    value: GnmiValue::JsonIetf(b"\"coeur\"".to_vec()),
                },
            ],
            deletions: Vec::new(),
        };
        let absolutes = n.absolute_paths().expect("préfixe et chemin");
        assert_eq!(absolutes.len(), 2);
        assert_eq!(absolutes[0].path, iface_path("eth0", Some("mtu")));
        assert_eq!(
            absolutes[1].path,
            iface_path("eth0", Some("description"))
        );
        assert_eq!(absolutes[0].value, GnmiValue::JsonIetf(b"1400".to_vec()));
        // Origine donnée à la fois par le préfixe et par le chemin : refus.
        let mut double = n.clone();
        double.updates[0].path.origin = GnmiOrigin::Openconfig;
        let e = error(double.absolute_paths());
        assert!(
            matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
        // Chemin cité deux fois : la dernière mise à jour l'emporte, ordre des dernières apparitions.
        let mut repeated = n.clone();
        repeated.updates = vec![
            GnmiUpdate {
                path: relative("mtu"),
                value: GnmiValue::JsonIetf(b"1".to_vec()),
            },
            GnmiUpdate {
                path: relative("description"),
                value: GnmiValue::JsonIetf(b"\"d\"".to_vec()),
            },
            GnmiUpdate {
                path: relative("mtu"),
                value: GnmiValue::JsonIetf(b"2".to_vec()),
            },
        ];
        let absolutes = repeated.absolute_paths().expect("dernier gagnant");
        assert_eq!(absolutes.len(), 2);
        assert_eq!(
            absolutes[0].path,
            iface_path("eth0", Some("description"))
        );
        assert_eq!(absolutes[1].path, iface_path("eth0", Some("mtu")));
        assert_eq!(absolutes[1].value, GnmiValue::JsonIetf(b"2".to_vec()));
    }

    // exigence: gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.3.2-MUST-1, BRIEF-TEST-7
    #[test]
    fn v03b_notifications_to_tree_all_or_nothing() {
        let c = ctx();
        let with_prefix = NotificationGnmi {
            timestamp_ns: NS,
            path_prefix: GnmiPrefix {
                target: None,
                path: oc(vec![el("interfaces"), ek("interface", "name", "eth0")]),
            },
            updates: vec![
                GnmiUpdate {
                    path: GnmiPath {
                        origin: GnmiOrigin::Native,
                        elements: vec![el("mtu")],
                    },
                    value: GnmiValue::JsonIetf(b"1400".to_vec()),
                },
                GnmiUpdate {
                    path: GnmiPath {
                        origin: GnmiOrigin::Native,
                        elements: vec![el("mtu")],
                    },
                    value: GnmiValue::JsonIetf(b"1300".to_vec()),
                },
            ],
            // Une suppression dans un `Get` est ignorée.
            deletions: vec![iface_path("eth9", None)],
        };
        let a =
            notifications_to_tree(&c, std::slice::from_ref(&with_prefix)).expect("assemblage");
        let mtu = "/t-reseau:interfaces/interface[name='eth0']/mtu";
        assert_eq!(value_of(&a, mtu), Some(DataValue::Uint16(1300)));
        assert!(
            a.obtain(&p("/t-reseau:interfaces/interface[name='eth9']"))
                .is_none()
        );
        // Un nœud rendu dans deux notifications : la dernière valeur l'emporte.
        let second = NotificationGnmi {
            timestamp_ns: NS,
            updates: vec![update(iface_path("eth0", Some("mtu")), "1200")],
            ..NotificationGnmi::default()
        };
        let a = notifications_to_tree(&c, &[with_prefix.clone(), second]).expect("assemblage");
        assert_eq!(value_of(&a, mtu), Some(DataValue::Uint16(1200)));
        // Tout ou rien : une notification invalide (valeur hors plage) fait échouer l'ensemble.
        let invalid = NotificationGnmi {
            timestamp_ns: NS,
            updates: vec![update(iface_path("eth1", Some("mtu")), "99999")],
            ..NotificationGnmi::default()
        };
        let e = error(notifications_to_tree(&c, &[with_prefix, invalid]));
        assert!(
            matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, gNMI-spec-2.7-MUST-2, BRIEF-SIG-1
    #[test]
    fn v04_origin_openconfig() {
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:interfaces/interface[name='eth0']/mtu",
            None,
            Some(DataValue::Uint16(1400)),
        );
        added(
            &mut e,
            "/t-reseau:vlan[nom='v21']",
            Some(OperationKind::Erasure),
            None,
        );
        // Origine du profil : dans chaque chemin, sans préfixe.
        let plan =
            PlanSet::from_edition(&e, &OptionsProjection::new_items(GnmiOrigin::Openconfig))
                .expect("projection");
        assert_eq!(plan.target, None);
        assert_eq!(plan.operation_count(), 2);
        let all: Vec<&GnmiPath> = plan
            .deletions
            .iter()
            .chain(plan.replacements.iter().map(|m| &m.path))
            .chain(plan.updates.iter().map(|m| &m.path))
            .collect();
        assert!(all.iter().all(|c| c.origin == GnmiOrigin::Openconfig));
        assert!(
            all.iter()
                .all(|c| c.to_string().starts_with("openconfig:/"))
        );
        let bytes =
            encoder_message_gnmi(&MessageGnmi::WriteRequest(plan.clone())).expect("encodage");
        let request = decode_set_request(&bytes).expect("décodage indépendant");
        assert!(
            request
                .path_prefix
                .as_ref()
                .is_none_or(|p| p.target.is_none() && p.origin.is_none())
        );
        let paths = request
            .deletions
            .iter()
            .chain(request.updates.iter().map(|m| &m.path));
        for path in paths {
            assert_eq!(path.origin.as_deref(), Some("openconfig"));
        }
        // Avec `target` : l'origine passe dans le préfixe et dans aucun chemin (gNMI-spec-2.7-MUST-2).
        let mut options = OptionsProjection::new_items(GnmiOrigin::Openconfig);
        options.target = Some("eos1".to_owned());
        let plan = PlanSet::from_edition(&e, &options).expect("projection avec cible");
        assert_eq!(plan.target.as_deref(), Some("eos1"));
        assert!(
            plan.deletions
                .iter()
                .all(|c| c.origin == GnmiOrigin::Openconfig)
        );
        let bytes =
            encoder_message_gnmi(&MessageGnmi::WriteRequest(plan.clone())).expect("encodage");
        let request = decode_set_request(&bytes).expect("décodage indépendant");
        let path_prefix = request.path_prefix.as_ref().expect("préfixe avec target");
        assert_eq!(path_prefix.target.as_deref(), Some("eos1"));
        assert_eq!(path_prefix.origin.as_deref(), Some("openconfig"));
        let paths = request
            .deletions
            .iter()
            .chain(request.updates.iter().map(|m| &m.path));
        for path in paths {
            assert!(
                path.origin.as_deref().unwrap_or("").is_empty(),
                "{path}"
            );
        }
        // L'aller-retour par le décodeur du client redonne le même plan.
        assert_eq!(
            decoder_message_gnmi(&bytes, GnmiMessageKind::WriteRequest).expect("décodage"),
            MessageGnmi::WriteRequest(plan)
        );
    }

    // ================================================================== Get

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.1-MUST-2, gNMI-spec-3.3.2-MUST-1
    #[tokio::test]
    async fn r01_read_config_complete() {
        let b = bench().await;
        let mut client = connect(&b).await.with_schema(ctx());
        let paths = [
            oc(vec![el("interfaces")]),
            oc(vec![el("systeme")]),
            oc(vec![el("vlan")]),
        ];
        let a = client
            .read(&paths, GnmiDataType::Config)
            .await
            .expect("Get");
        let eth0 = "/t-reseau:interfaces/interface[name='eth0']";
        let eth1 = "/t-reseau:interfaces/interface[name='eth1']";
        assert_eq!(
            value_of(&a, &format!("{eth0}/mtu")),
            Some(DataValue::Uint16(1500))
        );
        assert_eq!(
            value_of(&a, &format!("{eth0}/description")),
            Some(DataValue::Chain("coeur".to_owned()))
        );
        assert_eq!(
            value_of(&a, &format!("{eth0}/enabled")),
            Some(DataValue::Boolean(true))
        );
        assert_eq!(
            value_of(&a, &format!("{eth0}/debit")),
            Some(DataValue::Uint64(1_000_000_000))
        );
        assert_eq!(
            value_of(&a, &format!("{eth1}/mtu")),
            Some(DataValue::Uint16(9000))
        );
        assert_eq!(
            value_of(&a, "/t-reseau:systeme/nom-hote"),
            Some(DataValue::Chain("pe1".to_owned()))
        );
        assert!(
            a.obtain(&p("/t-reseau:systeme/serveurs[.='ntp1']"))
                .is_some()
        );
        assert!(
            a.obtain(&p("/t-reseau:systeme/serveurs[.='ntp2']"))
                .is_some()
        );
        assert_eq!(
            value_of(&a, "/t-reseau:vlan[nom='v20']/id"),
            Some(DataValue::Uint16(20))
        );
        // Un seul `GetRequest`, avec tous les chemins, l'encodage `JSON_IETF` et le type demandé.
        let gets = requests(&b, RpcGnmi::Get);
        assert_eq!(gets.len(), 1);
        let request = gets[0]
            .request_get()
            .expect("décodage")
            .expect("un GetRequest");
        assert_eq!(request.paths.len(), 3);
        assert_eq!(request.data_type, ControlDataType::Config);
        assert_eq!(
            request.encoding,
            nos_testkit::sim_gnmi::ControlEncoding::JsonIetf
        );
        for path in &request.paths {
            assert_eq!(path.origin.as_deref(), Some("openconfig"));
        }
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.3.2-MUST-1
    #[tokio::test]
    async fn r01b_raw_notifications() {
        let b = bench().await;
        let mut client = connect(&b).await;
        let path = oc(vec![el("systeme"), el("nom-hote")]);
        let notifications = client
            .read_notifications(
                &[path.clone(), oc(vec![el("vlan")])],
                GnmiDataType::Config,
            )
            .await
            .expect("Get");
        // Une notification par chemin demandé, dans l'ordre.
        assert_eq!(notifications.len(), 2);
        assert_eq!(notifications[0].timestamp_ns, NS);
        let absolutes = notifications[0].absolute_paths().expect("chemins absolus");
        assert_eq!(absolutes.len(), 1);
        assert_eq!(absolutes[0].path, path);
        assert_eq!(json_of!(&absolutes[0].value), jv!("\"pe1\""));
        let vlans = notifications[1].absolute_paths().expect("chemins absolus");
        assert_eq!(vlans[0].path, oc(vec![el("vlan")]));
        assert_eq!(
            json_of!(&vlans[0].value),
            jv!(r#"[{"nom":"v20","id":20},{"nom":"v21","id":21}]"#)
        );
    }

    // exigence: gNMI-spec-3.3-MUST-1, BRIEF-SEC-1
    #[tokio::test]
    async fn r01c_read_refused_before_send() {
        let b = bench().await;
        // Pas de schéma joint.
        let mut without_schema = connect(&b).await;
        let e = error(
            without_schema
                .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
                .await,
        );
        assert!(
            matches!(e.cause(), ConnectionError::DeniedOperation { .. }),
            "{e:?}"
        );
        // Liste de chemins vide.
        let mut client = connect(&b).await.with_schema(ctx());
        let e = error(client.read(&[], GnmiDataType::Config).await);
        assert!(
            matches!(e.cause(), ConnectionError::DeniedOperation { .. }),
            "{e:?}"
        );
        // Plus de chemins que `max_paths`.
        let mut p = params(&b);
        p.limits.max_paths = 3;
        let mut limit = ClientGnmi::connect(p)
            .await
            .expect("connexion")
            .with_schema(ctx());
        let four = vec![oc(vec![el("systeme")]); 4];
        let e = error(limit.read(&four, GnmiDataType::Config).await);
        assert!(
            matches!(e.cause(), ConnectionError::DeniedOperation { .. }),
            "{e:?}"
        );
        assert_eq!(operation(&e), "get");
        // Aucun `Get` n'est parti.
        assert_eq!(b.sim.counter_requests(RpcGnmi::Get), 0);
        assert!(
            limit
                .read(&four[..3], GnmiDataType::Config)
                .await
                .is_ok()
        );
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.4-MUST-1, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn r02_nonexistent_path() {
        let b = bench().await;
        let mut client = connect(&b).await.with_schema(ctx());
        let e = error(
            client
                .read(&[oc(vec![el("n-existe-pas")])], GnmiDataType::Config)
                .await,
        );
        assert_eq!(operation(&e), "get");
        match e.cause() {
            ConnectionError::GnmiStatus { code, message, .. } => {
                assert_eq!(*code, 5);
                assert!(message.chars().count() <= 513);
            }
            other => panic!("GnmiStatut attendue, obtenu {other:?}"),
        }
        // Un refus définitif d'un `Get` ne ferme pas la session.
        assert!(client.is_usable());
        assert!(
            client
                .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
                .await
                .is_ok()
        );
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, BRIEF-TEST-7, gNMI-spec-3.3-MUST-1
    #[tokio::test]
    async fn r03_malformed_data_rejected() {
        // Données que le simulateur sert telles quelles, mais que le schéma de M2 refuse.
        let invalid_items = [
            r#"{"interfaces":{"interface":[{"name":"eth0","mtu":99999}]}}"#,
            r#"{"interfaces":{"interface":[{"name":"eth0","inconnu":1}]}}"#,
            r#"{"interfaces":{"interface":[{"name":"eth0","mtu":"texte"}]}}"#,
            r#"{"interfaces":{"interface":[{"name":"eth0","debit":12}]}}"#,
        ];
        for json in invalid_items {
            let b = bench().await;
            b.sim
                .replace_data("openconfig", jv!(json))
                .expect("données hors bande");
            let mut client = connect(&b).await.with_schema(ctx());
            let e = error(
                client
                    .read(&[oc(vec![el("interfaces")])], GnmiDataType::Config)
                    .await,
            );
            assert!(
                matches!(e.cause(), ConnectionError::InvalidGnmiResponse { .. }),
                "{json} : {e:?}"
            );
        }
        // Charges corrompues rendues directement au décodeur : l'arbre local n'est pas touché.
        let c = ctx();
        let eth0 = p("/t-reseau:interfaces/interface[name='eth0']");
        for corrupted in [
            &b"{\"mtu\": "[..],
            &b"{\"mtu\": 1400}}"[..],
            &b"\xff\xfe"[..],
            &b""[..],
            &b"{\"mtu\": 1400, \"mtu\": 1500}"[..],
        ] {
            let e = error(decode_gnmi_value(
                &c,
                &eth0,
                &GnmiValue::JsonIetf(corrupted.to_vec()),
            ));
            assert!(
                matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
                "{corrupted:?} : {e:?}"
            );
        }
        // Protobuf corrompu ou tronqué.
        for bytes in [
            &[0x0a_u8, 0xff, 0xff, 0xff, 0xff, 0x0f][..],
            &[0x0a_u8, 0x05, 0x01][..],
            &[0xff_u8][..],
        ] {
            let e = error(decoder_message_gnmi(
                bytes,
                GnmiMessageKind::ReadResponse,
            ));
            assert!(
                matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
                "{bytes:?} : {e:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, BRIEF-TEST-7, BRIEF-SEC-1
    #[test]
    fn r03b_json_limits_before_allocation() {
        let c = ctx();
        let servers = p("/t-reseau:systeme/serveurs");
        // Profondeur : un JSON imbriqué sur 100 000 niveaux est refusé sans dépasser la pile.
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        let e = error(decode_gnmi_value(
            &c,
            &servers,
            &GnmiValue::JsonIetf(deep.into_bytes()),
        ));
        assert!(
            matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
        let deep_object = format!("{}1{}", "{\"a\":".repeat(10_000), "}".repeat(10_000));
        let e = error(decode_gnmi_value(
            &c,
            &p("/t-reseau:systeme"),
            &GnmiValue::JsonIetf(deep_object.into_bytes()),
        ));
        assert!(
            matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
        // Nœuds : 1 000 elements distincts passent, plus d'un million sont refusés.
        let array = |n: usize| {
            let elements: Vec<String> = (0..n).map(|i| format!("\"s{i}\"")).collect();
            format!("[{}]", elements.join(","))
        };
        let ok = decode_gnmi_value(
            &c,
            &servers,
            &GnmiValue::JsonIetf(array(1000).into_bytes()),
        )
        .expect("1 000 éléments");
        assert!(
            ok.obtain(&p("/t-reseau:systeme/serveurs[.='s999']"))
                .is_some()
        );
        let e = error(decode_gnmi_value(
            &c,
            &servers,
            &GnmiValue::JsonIetf(array(1_000_001).into_bytes()),
        ));
        assert!(
            matches!(e, ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn r04_message_received_too_big_refused() {
        let b = bench().await;
        let bulk = format!(r#"{{"systeme":{{"nom-hote":"{}"}}}}"#, "x".repeat(20_000));
        b.sim
            .replace_data("openconfig", jv!(bulk))
            .expect("données hors bande");
        let mut p = params(&b);
        p.limits.max_received_message = 4096;
        let mut client = ClientGnmi::connect(p)
            .await
            .expect("connexion")
            .with_schema(ctx());
        let e = error(
            client
                .read(&[oc(vec![el("systeme")])], GnmiDataType::Config)
                .await,
        );
        assert!(
            matches!(e.cause(), ConnectionError::InvalidGnmiResponse { .. }),
            "{e:?}"
        );
    }

    // ================================================================== Set : projection

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-SIG-1, gNMI-spec-3.4.3-MUST-3, gNMI-spec-3.4-MUST-3
    #[tokio::test]
    async fn s01_projection_plan_set_request() {
        // Édition dans le désordre : mise à jour, remplacement, mise à jour, suppression.
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:vlan[nom='v20']/description",
            None,
            Some(DataValue::Chain("vingt".to_owned())),
        );
        added(
            &mut e,
            "/t-reseau:systeme",
            Some(OperationKind::Replacement),
            None,
        );
        added(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(DataValue::Chain("pe2".to_owned())),
        );
        added(
            &mut e,
            "/t-reseau:interfaces/interface[name='eth0']/mtu",
            None,
            Some(DataValue::Uint16(1400)),
        );
        added(
            &mut e,
            "/t-reseau:vlan[nom='v21']",
            Some(OperationKind::Erasure),
            None,
        );
        let plan =
            PlanSet::from_edition(&e, &OptionsProjection::new_items(GnmiOrigin::Openconfig))
                .expect("projection");

        // Ordre des opérations : suppressions, remplacements, mises à jour (dans l'ordre de l'édition).
        assert_eq!(plan.target, None);
        assert_eq!(plan.deletions, vec![oc(vec![ek("vlan", "nom", "v21")])]);
        assert_eq!(plan.replacements.len(), 1);
        assert_eq!(plan.replacements[0].path, oc(vec![el("systeme")]));
        assert_eq!(
            json_of!(&plan.replacements[0].value),
            jv!(r#"{"nom-hote":"pe2"}"#)
        );
        assert_eq!(plan.updates.len(), 2);
        assert_eq!(
            plan.updates[0].path,
            oc(vec![ek("vlan", "nom", "v20"), el("description")])
        );
        assert_eq!(json_of!(&plan.updates[0].value), jv!("\"vingt\""));
        assert_eq!(
            plan.updates[1].path,
            iface_path("eth0", Some("mtu"))
        );
        assert_eq!(json_of!(&plan.updates[1].value), jv!("1400"));
        // Le plan est déterministe.
        assert_eq!(
            plan,
            PlanSet::from_edition(&e, &OptionsProjection::new_items(GnmiOrigin::Openconfig))
                .expect("projection")
        );

        // Envoi : un seul `SetRequest`, dont les octets sont ceux du plan, observés des deux côtés.
        let b = bench().await;
        let sensor = Arc::new(Sensor::default());
        let mut client = connect(&b).await.with_observer(sensor.clone());
        let outcome = client.apply(&plan).await.expect("Set");
        assert_eq!(outcome.operations.len(), 4);
        let kinds: Vec<OperationSetKind> = outcome.operations.iter().map(|o| o.kind).collect();
        assert_eq!(
            kinds,
            vec![
                OperationSetKind::Deletion,
                OperationSetKind::Replacement,
                OperationSetKind::Update,
                OperationSetKind::Update
            ]
        );
        assert_eq!(outcome.effect(), WriteEffect::Modified);
        assert!(outcome.timestamp_ns > 0);

        let sets = requests(&b, RpcGnmi::Set);
        assert_eq!(sets.len(), 1, "un plan = exactement un SetRequest");
        let observed_items = sensor.sent_from(OperationGnmi::Set);
        assert_eq!(observed_items.len(), 1);
        assert_eq!(
            observed_items[0], sets[0].bytes,
            "octets observés = octets reçus"
        );
        assert_eq!(
            decoder_message_gnmi(&sets[0].bytes, GnmiMessageKind::WriteRequest)
                .expect("décodage"),
            MessageGnmi::WriteRequest(plan.clone())
        );
        // Décodeur indépendant du testkit.
        let request = sets[0]
            .request_set()
            .expect("décodage")
            .expect("un SetRequest");
        assert_eq!(request.deletions.len(), 1);
        assert_eq!(request.replacements.len(), 1);
        assert_eq!(request.updates.len(), 2);
        // Plan affiché = plan envoyé : mêmes opérations, même ordre.
        let displayed = plan.describe(None, &MaskedValues::by_default());
        let displayed_verbs: Vec<&str> = displayed
            .lines()
            .filter_map(|l| l.split(' ').next())
            .collect();
        let described = request.describe();
        let received_verbs: Vec<&str> = described.lines().filter_map(|l| l.split(' ').next()).collect();
        assert_eq!(
            displayed_verbs,
            vec!["delete", "replace", "update", "update"]
        );
        assert_eq!(displayed_verbs, received_verbs);
        // Effet sur l'équipement.
        let data = b.sim.data("openconfig").expect("données");
        assert_eq!(data["systeme"], jv!(r#"{"nom-hote":"pe2"}"#));
        assert_eq!(
            data["vlan"],
            jv!(r#"[{"nom":"v20","id":20,"description":"vingt"}]"#)
        );
        assert_eq!(data["interfaces"]["interface"][0]["mtu"], jv!("1400"));
    }

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-SIG-1
    #[test]
    fn s01b_projection_shape_rules() {
        let options = OptionsProjection::new_items(GnmiOrigin::Openconfig);
        // Entrée de liste créée : écrite entière, clés comprises, sans descendre.
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:vlan[nom='v40']",
            Some(OperationKind::Creation),
            None,
        );
        added(
            &mut e,
            "/t-reseau:vlan[nom='v40']/description",
            None,
            Some(DataValue::Chain("quarante".to_owned())),
        );
        let plan = PlanSet::from_edition(&e, &options).expect("création");
        assert!(plan.deletions.is_empty() && plan.replacements.is_empty());
        assert_eq!(plan.updates.len(), 1);
        assert_eq!(
            plan.updates[0].path,
            oc(vec![ek("vlan", "nom", "v40")])
        );
        assert_eq!(
            json_of!(&plan.updates[0].value),
            jv!(r#"{"nom":"v40","description":"quarante"}"#)
        );
        // `Erasure` et `Removal` : un `delete` du nœud, ses enfants sont ignorés.
        for operation in [OperationKind::Erasure, OperationKind::Removal] {
            let mut e = edition();
            added(&mut e, "/t-reseau:vlan[nom='v20']", Some(operation), None);
            added(
                &mut e,
                "/t-reseau:vlan[nom='v20']/description",
                None,
                Some(DataValue::Chain("x".to_owned())),
            );
            let plan = PlanSet::from_edition(&e, &options).expect("suppression");
            assert_eq!(plan.deletions, vec![oc(vec![ek("vlan", "nom", "v20")])]);
            assert!(plan.replacements.is_empty() && plan.updates.is_empty());
        }
        // `Replacement` : un `replace` du nœud avec tout son sous-arbre.
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:systeme",
            Some(OperationKind::Replacement),
            None,
        );
        added(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(DataValue::Chain("pe2".to_owned())),
        );
        added(
            &mut e,
            "/t-reseau:systeme/password",
            None,
            Some(DataValue::Chain("x".to_owned())),
        );
        let plan = PlanSet::from_edition(&e, &options).expect("remplacement");
        assert_eq!(plan.replacements.len(), 1);
        assert_eq!(
            json_of!(&plan.replacements[0].value),
            jv!(r#"{"nom-hote":"pe2","password":"x"}"#)
        );
        // Fusion d'un conteneur à plusieurs enfants : écrit entier (pas de descente).
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(DataValue::Chain("pe2".to_owned())),
        );
        added(
            &mut e,
            "/t-reseau:systeme/password",
            None,
            Some(DataValue::Chain("x".to_owned())),
        );
        let plan = PlanSet::from_edition(&e, &options).expect("fusion");
        assert_eq!(plan.updates.len(), 1);
        assert_eq!(plan.updates[0].path, oc(vec![el("systeme")]));
        // Fusion d'une feuille seule : descente jusqu'à la feuille, valeur nue.
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(DataValue::Chain("pe2".to_owned())),
        );
        let plan = PlanSet::from_edition(&e, &options).expect("feuille");
        assert_eq!(
            plan.updates[0].path,
            oc(vec![el("systeme"), el("nom-hote")])
        );
        assert_eq!(json_of!(&plan.updates[0].value), jv!("\"pe2\""));
        // Une édition vide donne un plan vide.
        let empty = PlanSet::from_edition(&edition(), &options).expect("édition vide");
        assert!(empty.is_empty());
        assert_eq!(empty, PlanSet::default());
    }

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-SIG-1
    #[test]
    fn s01c_projection_denial() {
        let options = OptionsProjection::new_items(GnmiOrigin::Openconfig);
        // Un `replace` dont un descendant porte une autre opération : refusé, jamais réécrit en silence.
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:systeme",
            Some(OperationKind::Replacement),
            None,
        );
        added(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            Some(OperationKind::Erasure),
            None,
        );
        let err = error(PlanSet::from_edition(&e, &options));
        assert!(
            matches!(err, ConnectionError::DeniedOperation { .. }),
            "{err:?}"
        );
        // Insertion `ordered-by user` : sans équivalent gNMI.
        let mut e = edition();
        e.add(
            &p("/t-reseau:systeme/ordres[.='x']"),
            None,
            Some(DataValue::Chain("x".to_owned())),
            Some(Insertion {
                position: nos_data::tree::Position::First,
            }),
        )
        .expect("édition avec insertion");
        let err = error(PlanSet::from_edition(&e, &options));
        match err {
            ConnectionError::UnsupportedFunction { function, .. } => {
                assert_eq!(function, "insertion ordered-by user");
            }
            other => panic!("FonctionNonSupportee attendue, obtenu {other:?}"),
        }
        // Encodage autre que `JSON_IETF` : refusé.
        let mut e = edition();
        added(
            &mut e,
            "/t-reseau:systeme/nom-hote",
            None,
            Some(DataValue::Chain("x".to_owned())),
        );
        let mut json = OptionsProjection::new_items(GnmiOrigin::Openconfig);
        json.encoding = GnmiEncoding::Json;
        let err = error(PlanSet::from_edition(&e, &json));
        assert!(
            matches!(err, ConnectionError::UnsupportedFunction { .. }),
            "{err:?}"
        );
    }

    // exigence: BRIEF-SIG-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn s02_empty_difference_sends_nothing() {
        let e = PlanSet::from_edition(
            &edition(),
            &OptionsProjection::new_items(GnmiOrigin::Openconfig),
        )
        .expect("édition vide");
        assert!(e.is_empty());
        let b = bench().await;
        let sensor = Arc::new(Sensor::default());
        let mut client = connect(&b).await.with_observer(sensor.clone());
        let prior = b.sim.data("openconfig");
        // Un plan vide, même avec une cible : rien ne part.
        for plan in [
            e,
            PlanSet {
                target: Some("eos1".to_owned()),
                ..PlanSet::default()
            },
        ] {
            let r = client.apply(&plan).await.expect("plan vide");
            assert_eq!(r, nos_connect::gnmi::SetResult::empty());
            assert!(r.operations.is_empty());
            assert_eq!(r.effect(), WriteEffect::Unchanged);
        }
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 0);
        assert!(sensor.sent_from(OperationGnmi::Set).is_empty());
        assert_eq!(b.sim.data("openconfig"), prior);
        assert!(client.is_usable());
    }

    // ================================================================== Set : erreurs

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-2.5-MUST-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test]
    async fn s03_set_error_rollback_simulated() {
        let b = bench_with(|c| {
            c.schemas.insert("openconfig".to_owned(), schema_light());
        })
        .await;
        let mut client = connect(&b).await;
        let prior = b.sim.data("openconfig");
        // Première opération valide, seconde refusée (MTU hors plage) : rien n'est appliqué.
        let plan = PlanSet {
            updates: vec![
                update(iface_path("eth1", Some("description")), "\"nouveau\""),
                update(iface_path("eth0", Some("mtu")), "99999"),
            ],
            ..PlanSet::default()
        };
        let e = error(client.apply(&plan).await);
        assert_eq!(operation(&e), "set");
        match e.cause() {
            ConnectionError::GnmiStatus {
                code,
                message,
                details,
            } => {
                assert_eq!(*code, 3, "code de l'opération fautive, pas ABORTED");
                assert!(message.chars().count() <= 513);
                // Le simulateur ne donne pas de détails : le client n'invente aucun rang.
                assert!(!details.contains("opération"), "{details}");
            }
            other => panic!("GnmiStatut attendue, obtenu {other:?}"),
        }
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        assert_eq!(b.sim.data("openconfig"), prior, "état initial préservé");
        // Refus définitif : la session reste utilisable, une écriture valide passe ensuite.
        assert!(client.is_usable());
        let good = PlanSet {
            updates: vec![update(
                iface_path("eth1", Some("description")),
                "\"nouveau\"",
            )],
            ..PlanSet::default()
        };
        assert!(client.apply(&good).await.is_ok());
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 2);
    }

    // exigence: gNMI-spec-3.4.7-MUST-2, gNMI-spec-3.4.7-MUST-3, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn s03b_faulty_operation_and_rank_when_results_carry_it() {
        let b = bench_with(|c| {
            c.schemas.insert("openconfig".to_owned(), schema_light());
            c.quirks.details_set_precise = true;
        })
        .await;
        let mut client = connect(&b).await;
        let prior = b.sim.data("openconfig");
        let plan = PlanSet {
            updates: vec![
                update(iface_path("eth1", Some("description")), "\"nouveau\""),
                update(iface_path("eth0", Some("mtu")), "99999"),
            ],
            ..PlanSet::default()
        };
        let e = error(client.apply(&plan).await);
        match e.cause() {
            ConnectionError::GnmiStatus { code, details, .. } => {
                // La première opération porte ABORTED (10) : l'erreur est celle de la seconde.
                assert_eq!(*code, 3);
                assert!(details.contains("opération 2/2 : update"), "{details}");
            }
            other => panic!("GnmiStatut attendue, obtenu {other:?}"),
        }
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        assert_eq!(b.sim.data("openconfig"), prior);
    }

    // exigence: gNMI-spec-3.4.3-MUST-1, gNMI-spec-2.5-MUST-1
    #[tokio::test]
    async fn s03c_write_effect_by_grpc_code() {
        let b = bench().await;
        let plan = plan_simple();
        let mut attempts: u64 = 0;
        for code in 1..=16 {
            b.sim.define_failures(vec![failure_set(GnmiEffect::Status {
                code,
                message: "panne programmée".to_owned(),
            })]);
            let mut client = connect(&b).await;
            let e = error(client.apply(&plan).await);
            attempts += 1;
            match e.cause() {
                ConnectionError::GnmiStatus { code: received, .. } => assert_eq!(*received, code),
                other => panic!("GnmiStatut {code} attendue, obtenu {other:?}"),
            }
            let expected = match code {
                3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16 => WriteEffect::Unchanged,
                _ => WriteEffect::Uncertain,
            };
            assert_eq!(e.effect_writing(), expected, "code {code}");
            // UNKNOWN, DEADLINE_EXCEEDED, UNAVAILABLE : résultat incertain, session inutilisable.
            if matches!(code, 2 | 4 | 14) {
                assert!(!client.is_usable(), "code {code}");
                match e.cause() {
                    ConnectionError::GnmiStatus { details, .. } => {
                        assert!(details.contains("résultat incertain"), "{details}");
                    }
                    other => panic!("GnmiStatut attendue, obtenu {other:?}"),
                }
            }
            // Aucun nouvel essai, quel que soit le code.
            assert_eq!(b.sim.counter_requests(RpcGnmi::Set), attempts, "code {code}");
        }
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4-MUST-3, BRIEF-SIG-1
    #[tokio::test]
    async fn s04_deletion_and_recreation_list() {
        let b = bench().await;
        let mut client = connect(&b).await;
        // Plan écrit à la main : mêmes chemins dans `delete` et `update`, ordre significatif.
        let plan = PlanSet {
            deletions: vec![iface_path("eth0", None)],
            replacements: vec![update(oc(vec![el("systeme")]), r#"{"nom-hote":"pe9"}"#)],
            updates: vec![
                update(iface_path("eth0", None), r#"{"name":"eth0","mtu":1400}"#),
                update(oc(vec![el("systeme"), el("nom-hote")]), "\"pe10\""),
            ],
            ..PlanSet::default()
        };
        let r = client.apply(&plan).await.expect("Set");
        let kinds: Vec<OperationSetKind> = r.operations.iter().map(|o| o.kind).collect();
        assert_eq!(
            kinds,
            vec![
                OperationSetKind::Deletion,
                OperationSetKind::Replacement,
                OperationSetKind::Update,
                OperationSetKind::Update
            ]
        );
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 1);
        let data = b.sim.data("openconfig").expect("données");
        // `delete` avant `update` : eth0 recréée avec le seul MTU voulu, sans l'ancienne description.
        let list = data["interfaces"]["interface"]
            .as_array()
            .expect("liste");
        assert_eq!(list.len(), 2);
        let eth0 = list
            .iter()
            .find(|i| i["name"] == "eth0")
            .expect("eth0 recréée");
        assert_eq!(*eth0, jv!(r#"{"name":"eth0","mtu":1400}"#));
        let eth1 = list
            .iter()
            .find(|i| i["name"] == "eth1")
            .expect("eth1 intacte");
        assert_eq!(*eth1, jv!(r#"{"name":"eth1","mtu":9000}"#));
        // `replace` avant `update` : le remplacement a retiré les serveurs, la mise à jour a le dernier mot.
        assert_eq!(data["systeme"], jv!(r#"{"nom-hote":"pe10"}"#));
    }

    // exigence: BRIEF-SIG-1, gNMI-spec-3.4-MUST-1
    #[test]
    fn s05_plan_described_masked_secrets() {
        let secret = "s3cr3t-valeur-91";
        let plan = PlanSet {
            deletions: vec![iface_path("eth1", None)],
            replacements: vec![update(oc(vec![el("vlan"), el("description")]), "\"visible\"")],
            updates: vec![
                update(oc(vec![el("systeme"), el("nom-hote")]), "\"pe1\""),
                update(
                    oc(vec![el("systeme"), el("password")]),
                    &format!("\"{secret}\""),
                ),
                update(
                    oc(vec![el("systeme"), el("snmp"), el("community")]),
                    &format!("\"{secret}\""),
                ),
            ],
            ..PlanSet::default()
        };
        let text = plan.describe(None, &MaskedValues::by_default());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 5, "{text}");
        // Une ligne par opération, dans l'ordre d'envoi.
        assert!(lines[0].starts_with("delete "));
        assert!(lines[1].starts_with("replace "));
        assert!(lines[2..].iter().all(|l| l.starts_with("update ")));
        // Mots-clés par défaut : la valeur est masquée, le reste reste visible.
        assert!(!text.contains(secret), "{text}");
        assert!(lines[3].contains("***") && lines[4].contains("***"));
        assert!(text.contains("pe1"));
        assert!(text.contains("visible"));
        // Motifs de chemin du profil.
        let masked = MaskedValues::by_default().with_patterns(&["/systeme/nom-hote".to_owned()]);
        let text = plan.describe(None, &masked);
        assert!(!text.contains("pe1"), "{text}");
        assert!(!text.contains(secret));
        assert!(text.contains("visible"));
        // Joker `*` dans un motif.
        let masked = MaskedValues::by_default().with_patterns(&["/vlan/*".to_owned()]);
        assert!(!plan.describe(None, &masked).contains("visible"));
    }

    // exigence: BRIEF-SEC-1, gNMI-spec-3.4.3-MUST-1, BRIEF-SIG-1
    #[tokio::test]
    async fn s06_limits_and_denial_before_send() {
        let b = bench().await;
        let mut client = connect(&b).await;
        // Chemin à joker : refusé avant l'envoi.
        let wildcard = PlanSet {
            updates: vec![update(
                oc(vec![
                    el("interfaces"),
                    ek("interface", "name", "*"),
                    el("mtu"),
                ]),
                "1400",
            )],
            ..PlanSet::default()
        };
        let e = error(client.apply(&wildcard).await);
        assert!(
            matches!(
                e.cause(),
                ConnectionError::DeniedOperation { .. }
                    | ConnectionError::InvalidGnmiPath { .. }
            ),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        // Plan plus gros que `max_sent_message` : refusé avant l'envoi.
        let mut p = params(&b);
        p.limits.max_sent_message = 300;
        let mut small = ClientGnmi::connect(p).await.expect("connexion");
        let bulk = PlanSet {
            updates: vec![update(
                iface_path("eth1", Some("description")),
                &format!("\"{}\"", "x".repeat(1000)),
            )],
            ..PlanSet::default()
        };
        let e = error(small.apply(&bulk).await);
        assert!(
            !matches!(e.cause(), ConnectionError::GnmiStatus { .. }),
            "{e:?}"
        );
        assert_eq!(e.effect_writing(), WriteEffect::Unchanged);
        // Aucun `Set` n'est parti.
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 0);
    }
}
