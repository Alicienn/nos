//! Tests d'acceptation verrouillés (WP511T) : simulateur gNMI du testkit et son client de contrôle.
//!
//! Écrits contre les signatures et les règles du contrat
//! `agentwork/proposals/contrats/WP502-contrat-j5-testkit.md` (section 2), sans aucune
//! dépendance vers `nos-connect` : le client est `GnmiControlClient`, les certificats viennent de
//! `FixtureTls`. Les octets de protobuf du journal sont fabriqués à la main (petit encodeur écrit
//! ici), pour ne rien emprunter au code testé.
//!
//! Jeu de données : une origine `openconfig` synthétique (interfaces et système), schéma léger
//! inventé, aucune donnée de constructeur. Les identifiants sont des valeurs de test.
//!
//! Les tests de temps utilisent des marges larges (machine chargée) : seules des bornes basses
//! strictes sont posées sur les délais voulus, les bornes hautes sont de plusieurs secondes.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Debug;
    use std::sync::{Arc, OnceLock};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use nos_testkit::sim_behaviors::{Latency, Repetition};
    use nos_testkit::sim_gnmi::{
        ControlSubscription, GnmiAuthentication, ControlCapabilities, ControlPath,
        GnmiControlClient, ConfigGnmiSimulator, SimulatedDecision, GnmiTrigger, GetRequest,
        SetRequest, SubscribeRequest, GnmiEffect, ControlItem, ControlEncoding,
        TestkitError, SubscribeEvent, SimulatedLeaf, FixtureTls, SubscriptionFlow,
        GnmiIdentifier, ServerTlsIdentity, SimulatedList, UpdateControl, ModeDatastore,
        FlowMode, SubscriptionMode, ModelControl, ControlNotification, SetControlOperation,
        OptionsFixtureTls, GnmiFailure, GnmiControlParameters, GnmiSimulatorHandle,
        ControlPrefix, GetControlResponse, CapturedGnmiRequest, ControlOperationResult,
        RpcGnmi, LightGnmiSchema, SecretGnmi, GnmiSimulator, ControlDataType, LeafType,
        ControlValue, TlsControlVerification, decode_set_request, encode_set_request,
    };
    use proptest::prelude::*;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const T0: i64 = 1_700_000_000_123_456_789;
    const PWD: &str = "mdp-de-test-7f3a91c2";

    // ------------------------------------------------------------------------------------
    // Fabriques : certificats, schéma, données, configuration
    // ------------------------------------------------------------------------------------

    fn fixture() -> FixtureTls {
        static F: OnceLock<FixtureTls> = OnceLock::new();
        F.get_or_init(|| FixtureTls::generate(&OptionsFixtureTls::by_default()).unwrap())
            .clone()
    }

    fn leaf(path: &str, leaf_type: LeafType, config: bool) -> SimulatedLeaf {
        SimulatedLeaf {
            path: path.to_string(),
            leaf_type,
            config,
        }
    }

    fn schema() -> LightGnmiSchema {
        let i = "/interfaces/interface";
        LightGnmiSchema {
            lists: vec![SimulatedList {
                path: i.to_string(),
                keys: vec!["name".to_string()],
            }],
            leaves: vec![
                leaf(
                    &format!("{i}/name"),
                    LeafType::Chain { max_length: None },
                    true,
                ),
                leaf(
                    &format!("{i}/config/name"),
                    LeafType::Chain { max_length: None },
                    true,
                ),
                leaf(
                    &format!("{i}/config/mtu"),
                    LeafType::Integer { min: 68, max: 9216 },
                    true,
                ),
                leaf(
                    &format!("{i}/config/description"),
                    LeafType::Chain {
                        max_length: Some(64),
                    },
                    true,
                ),
                leaf(&format!("{i}/config/enabled"), LeafType::Boolean, true),
                leaf(
                    &format!("{i}/config/type"),
                    LeafType::Enumeration(vec![
                        "ethernetCsmacd".to_string(),
                        "softwareLoopback".to_string(),
                    ]),
                    true,
                ),
                leaf(
                    &format!("{i}/config/speed"),
                    LeafType::Entier64 {
                        min: 0,
                        max: i64::MAX,
                    },
                    true,
                ),
                leaf(
                    &format!("{i}/state/oper-status"),
                    LeafType::Enumeration(vec!["UP".to_string(), "DOWN".to_string()]),
                    false,
                ),
                leaf(
                    &format!("{i}/state/counters/in-octets"),
                    LeafType::Entier64 {
                        min: 0,
                        max: i64::MAX,
                    },
                    false,
                ),
                leaf(
                    "/system/config/hostname",
                    LeafType::Chain {
                        max_length: Some(32),
                    },
                    true,
                ),
                leaf(
                    "/system/config/domain-name",
                    LeafType::Chain { max_length: None },
                    true,
                ),
            ],
        }
    }

    fn interface(name: &str, mtu: i64, description: &str, status: &str, bytes: &str) -> Value {
        json!({
            "name": name,
            "config": {"name": name, "mtu": mtu, "description": description, "enabled": true},
            "state": {"oper-status": status, "counters": {"in-octets": bytes}}
        })
    }

    fn data() -> Value {
        json!({
            "interfaces": {"interface": [
                interface("eth0", 1500, "uplink", "UP", "12345"),
                interface("eth1", 9000, "lien-b", "DOWN", "0"),
            ]},
            "system": {"config": {"hostname": "sim-1", "domain-name": "lab.example"}}
        })
    }

    fn data_n(n: usize) -> Value {
        let list: Vec<Value> = (0..n)
            .map(|k| {
                let name = format!("eth{k}");
                interface(&name, 1500, "x", "UP", "1")
            })
            .collect();
        json!({"interfaces": {"interface": list}})
    }

    fn config_base(f: &FixtureTls) -> ConfigGnmiSimulator {
        let mut c = ConfigGnmiSimulator::new_value("sim-test", f.identity_server());
        c.origin_by_default = "openconfig".to_string();
        c.schemas.insert("openconfig".to_string(), schema());
        c.data_initial
            .insert("openconfig".to_string(), data());
        c.timestamp_fixed_ns = Some(T0);
        c
    }

    fn identifiers() -> GnmiAuthentication {
        GnmiAuthentication::Credentials(vec![GnmiIdentifier {
            user: "alice".to_string(),
            password: SecretGnmi::new(PWD),
        }])
    }

    fn params(sim: &GnmiSimulatorHandle, f: &FixtureTls) -> GnmiControlParameters {
        GnmiControlParameters::new(
            sim.address(),
            "localhost",
            TlsControlVerification::Authority(f.pem_authority.clone()),
        )
    }

    /// Simulateur démarré et client de contrôle connecté (sans identifiants).
    struct Bench {
        sim: GnmiSimulatorHandle,
        client: GnmiControlClient,
        fixture: FixtureTls,
    }

    impl Bench {
        async fn new(modification: impl FnOnce(&mut ConfigGnmiSimulator)) -> Bench {
            let fixture = fixture();
            let mut config = config_base(&fixture);
            modification(&mut config);
            let sim = GnmiSimulator::start(config).await.unwrap();
            let client = GnmiControlClient::connect(params(&sim, &fixture))
                .await
                .unwrap();
            Bench {
                sim,
                client,
                fixture,
            }
        }

        async fn client_with(
            &self,
            modification: impl FnOnce(GnmiControlParameters) -> GnmiControlParameters,
        ) -> Result<GnmiControlClient, TestkitError> {
            GnmiControlClient::connect(modification(params(&self.sim, &self.fixture))).await
        }

        async fn client_alice(&self) -> GnmiControlClient {
            self.client_with(|p| p.with_credentials("alice", SecretGnmi::new(PWD)))
                .await
                .unwrap()
        }

        fn data(&self) -> Value {
            self.sim.data("openconfig").unwrap()
        }

        async fn end(self) {
            self.client.close().await;
            self.sim.stop().await;
        }
    }

    // ------------------------------------------------------------------------------------
    // Chemins, requêtes, lecture des réponses
    // ------------------------------------------------------------------------------------

    fn el(name: &str, keys: &[(&str, &str)]) -> ControlItem {
        ControlItem {
            name: name.to_string(),
            keys: keys
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    /// Éléments d'un texte `a/b[k=v]/c` (sans échappement : les tests n'en ont pas besoin).
    fn elements(text: &str) -> Vec<ControlItem> {
        text
            .split('/')
            .filter(|s| !s.is_empty())
            .map(|seg| match seg.find('[') {
                None => el(seg, &[]),
                Some(i) => {
                    let mut keys = BTreeMap::new();
                    for chunk in seg[i..].split(']').filter(|m| !m.is_empty()) {
                        if let Some((k, v)) = chunk.trim_start_matches('[').split_once('=') {
                            keys.insert(k.to_string(), v.to_string());
                        }
                    }
                    ControlItem {
                        name: seg[..i].to_string(),
                        keys,
                    }
                }
            })
            .collect()
    }

    fn path(origin: Option<&str>, text: &str) -> ControlPath {
        ControlPath {
            origin: origin.map(str::to_string),
            elements: elements(text),
        }
    }

    fn cur_path(text: &str) -> ControlPath {
        path(Some("openconfig"), text)
    }

    fn prefix_oc() -> ControlPrefix {
        ControlPrefix {
            origin: Some("openconfig".to_string()),
            target: None,
            elements: vec![],
        }
    }

    fn jv(v: &Value) -> ControlValue {
        ControlValue::json_ietf(v)
    }

    fn update(text: &str, v: &Value) -> UpdateControl {
        UpdateControl {
            path: cur_path(text),
            value: jv(v),
        }
    }

    fn set_update(text: &str, v: &Value) -> SetRequest {
        SetRequest {
            updates: vec![update(text, v)],
            ..SetRequest::default()
        }
    }

    fn get(paths: &[&str]) -> GetRequest {
        GetRequest {
            path_prefix: None,
            paths: paths.iter().map(|c| cur_path(c)).collect(),
            data_type: ControlDataType::All,
            encoding: ControlEncoding::JsonIetf,
        }
    }

    fn get_type(path: &str, data_type: ControlDataType) -> GetRequest {
        GetRequest {
            data_type,
            ..get(&[path])
        }
    }

    fn segment(e: &ControlItem) -> String {
        let mut s = e.name.clone();
        for (k, v) in &e.keys {
            s.push_str(&format!("[{k}={v}]"));
        }
        s
    }

    /// Segments du chemin absolu (préfixe puis chemin), sans l'origine.
    fn absolute(path_prefix: &Option<ControlPrefix>, c: &ControlPath) -> Vec<String> {
        let mut v: Vec<String> = path_prefix
            .iter()
            .flat_map(|p| p.elements.iter())
            .map(segment)
            .collect();
        v.extend(c.elements.iter().map(segment));
        v
    }

    fn flatten_value(base: Vec<String>, v: &Value, output: &mut BTreeMap<String, Value>) {
        match v {
            Value::Object(m) => {
                for (k, x) in m {
                    let mut b = base.clone();
                    b.push(k.clone());
                    flatten_value(b, x, output);
                }
            }
            Value::Array(a) => {
                for x in a {
                    let mut b = base.clone();
                    let key = ["name", "index"]
                        .iter()
                        .find_map(|n| x.get(*n).map(|c| (*n, c.clone())));
                    if let (Some((n, c)), Some(last)) = (key, b.last_mut()) {
                        let text = c.as_str().map_or_else(|| c.to_string(), str::to_string);
                        last.push_str(&format!("[{n}={text}]"));
                    }
                    flatten_value(b, x, output);
                }
            }
            other => {
                output.insert(format!("/{}", base.join("/")), other.clone());
            }
        }
    }

    /// Toutes les feuilles d'une notification, chemin absolu (sans origine) vers valeur JSON. Rend
    /// les tests indifférents au découpage en mises à jour (une feuille ou un sous-arbre).
    fn leaves(n: &ControlNotification) -> BTreeMap<String, Value> {
        let mut output = BTreeMap::new();
        for u in &n.updates {
            let base = absolute(&n.path_prefix, &u.path);
            flatten_value(base, &u.value.to_json().unwrap(), &mut output);
        }
        output
    }

    fn leaves_get(r: &GetControlResponse) -> BTreeMap<String, Value> {
        r.notifications.iter().flat_map(leaves).collect()
    }

    fn status<T: Debug>(
        r: Result<T, TestkitError>,
    ) -> (i32, String, Vec<ControlOperationResult>) {
        match r {
            Err(TestkitError::Status {
                code,
                message,
                set_results,
            }) => (code, message, set_results),
            other => (
                -1,
                format!("statut gRPC attendu, obtenu {other:?}"),
                Vec::new(),
            ),
        }
    }

    fn is_timeout<T: Debug>(r: &Result<T, TestkitError>, operation: &str) -> bool {
        matches!(r, Err(TestkitError::TimeoutExceeded { operation: o }) if o == operation)
    }

    async fn wait(mut condition: impl FnMut() -> bool, max: Duration) -> bool {
        let start = Instant::now();
        while start.elapsed() < max {
            if condition() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        condition()
    }

    fn now_ns() -> i64 {
        let d = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        i64::try_from(d.as_nanos()).unwrap()
    }

    fn entries_set(sim: &GnmiSimulatorHandle) -> Vec<CapturedGnmiRequest> {
        sim.log_requests()
            .into_iter()
            .filter(|r| r.rpc == RpcGnmi::Set)
            .collect()
    }

    // ------------------------------------------------------------------------------------
    // Subscribe : événements
    // ------------------------------------------------------------------------------------

    #[derive(Debug)]
    enum Occurrence {
        Notification(ControlNotification),
        Sync,
        End,
        Timeout,
        Error(TestkitError),
    }

    async fn event_item(flow: &mut SubscriptionFlow, ms: u64) -> Occurrence {
        match flow.next(Duration::from_millis(ms)).await {
            Ok(Some(SubscribeEvent::Notification(n))) => Occurrence::Notification(n),
            Ok(Some(SubscribeEvent::SyncTerminated)) => Occurrence::Sync,
            Ok(None) => Occurrence::End,
            Err(TestkitError::TimeoutExceeded { .. }) => Occurrence::Timeout,
            Err(e) => Occurrence::Error(e),
        }
    }

    /// Lit les notifications jusqu'au premier événement qui n'en est pas une.
    async fn initial_state(flow: &mut SubscriptionFlow) -> (Vec<ControlNotification>, Occurrence) {
        let mut notifs = Vec::new();
        for _ in 0..64 {
            match event_item(flow, 5000).await {
                Occurrence::Notification(n) => notifs.push(n),
                other => return (notifs, other),
            }
        }
        (notifs, Occurrence::Timeout)
    }

    /// Ouvre un flux et lit son premier événement ; une erreur à l'ouverture compte comme tel.
    async fn open(
        client: &GnmiControlClient,
        request: &SubscribeRequest,
    ) -> (Option<SubscriptionFlow>, Occurrence) {
        match client.subscribe_to(request).await {
            Err(e) => (None, Occurrence::Error(e)),
            Ok(mut flow) => {
                let first = event_item(&mut flow, 5000).await;
                (Some(flow), first)
            }
        }
    }

    fn sub(text: &str, mode: FlowMode) -> ControlSubscription {
        ControlSubscription {
            path: path(None, text),
            mode,
            interval_ns: 0,
            delete_redundant: false,
            heartbeat_ns: 0,
        }
    }

    fn list(mode: SubscriptionMode, subscriptions: Vec<ControlSubscription>) -> SubscribeRequest {
        SubscribeRequest {
            path_prefix: Some(prefix_oc()),
            subscriptions,
            mode,
            changes_only: false,
            encoding: ControlEncoding::JsonIetf,
        }
    }

    fn code_event(e: &Occurrence) -> i32 {
        match e {
            Occurrence::Error(TestkitError::Status { code, .. }) => *code,
            _ => -1,
        }
    }

    // ------------------------------------------------------------------------------------
    // Protobuf écrit à la main (indépendant du décodeur testé)
    // ------------------------------------------------------------------------------------

    fn problem_varint(mut n: u64) -> Vec<u8> {
        let mut v = Vec::new();
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                v.push(b);
                return v;
            }
            v.push(b | 0x80);
        }
    }

    fn problem_len(number_value: u32, content: &[u8]) -> Vec<u8> {
        let mut v = problem_varint((u64::from(number_value) << 3) | 2);
        v.extend(problem_varint(content.len() as u64));
        v.extend_from_slice(content);
        v
    }

    /// `Path` : origine (champ 2) puis `PathElem` (champ 3, nom en champ 1).
    fn problem_path(origin: &str, names: &[&str]) -> Vec<u8> {
        let mut v = problem_len(2, origin.as_bytes());
        for n in names {
            v.extend(problem_len(3, &problem_len(1, n.as_bytes())));
        }
        v
    }

    /// `Update` : chemin (champ 1) et `TypedValue.json_ietf_val` (champ 11) dans `val` (champ 3).
    fn problem_update(path: &[u8], json: &str) -> Vec<u8> {
        let mut v = problem_len(1, path);
        v.extend(problem_len(3, &problem_len(11, json.as_bytes())));
        v
    }

    // ------------------------------------------------------------------------------------
    // Session et sécurité
    // ------------------------------------------------------------------------------------

    /// Envoie des octets en clair et dit si le serveur a refusé (fermeture, alerte TLS) au lieu de
    /// répondre en clair.
    async fn refuse_in_plain(address: std::net::SocketAddr, bytes: &[u8]) -> (bool, Vec<u8>) {
        let mut tcp = TcpStream::connect(address).await.unwrap();
        let _ = tcp.write_all(bytes).await;
        let mut buffer = [0u8; 256];
        let lu = tokio::time::timeout(Duration::from_secs(6), tcp.read(&mut buffer)).await;
        match lu {
            Ok(Ok(0)) | Ok(Err(_)) => (true, Vec::new()),
            Ok(Ok(n)) => (buffer[0] == 0x15, buffer[..n].to_vec()),
            Err(_) => (false, Vec::new()),
        }
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g01_tls_session_mandatory() {
        let b = Bench::new(|_| {}).await;
        // Connexion TLS vérifiée : l'appel aboutit.
        let c = b.client.capabilities().await.unwrap();
        assert!(!c.version_gnmi.is_empty());

        // HTTP/2 en clair (préface de gRPC sans TLS) : refusé, jamais de réponse en clair.
        let (refused, received) =
            refuse_in_plain(b.sim.address(), b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await;
        assert!(refused, "le serveur a répondu en clair : {received:?}");
        // HTTP/1.1 en clair : idem.
        let (refused, received) =
            refuse_in_plain(b.sim.address(), b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
        assert!(refused, "le serveur a répondu en clair : {received:?}");
        assert!(!received.starts_with(b"HTTP"));

        // Le simulateur reste utilisable après ces essais, et ne garde que la connexion TLS.
        assert!(b.client.capabilities().await.is_ok());
        assert!(wait(|| b.sim.open_connections() == 1, Duration::from_secs(5)).await);
        b.end().await;
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g03_certificate_always_verified() {
        let b = Bench::new(|_| {}).await;
        // Autorité inconnue.
        let other = FixtureTls::generate(&OptionsFixtureTls::by_default()).unwrap();
        let bad_authority = GnmiControlClient::connect(GnmiControlParameters::new(
            b.sim.address(),
            "localhost",
            TlsControlVerification::Authority(other.pem_authority.clone()),
        ))
        .await;
        assert!(matches!(bad_authority, Err(TestkitError::Tls { .. })));
        // Nom qui ne figure pas dans le certificat.
        let bad_name = GnmiControlClient::connect(GnmiControlParameters::new(
            b.sim.address(),
            "autre.example",
            TlsControlVerification::Authority(b.fixture.pem_authority.clone()),
        ))
        .await;
        assert!(matches!(bad_name, Err(TestkitError::Tls { .. })));
        // Le nom `127.0.0.1` du certificat est accepté.
        let by_ip = GnmiControlClient::connect(GnmiControlParameters::new(
            b.sim.address(),
            "127.0.0.1",
            TlsControlVerification::Authority(b.fixture.pem_authority.clone()),
        ))
        .await
        .unwrap();
        assert!(by_ip.capabilities().await.is_ok());

        // Empreinte : la bonne passe (le nom n'est pas contrôlé), une autre est refusée.
        let correct = GnmiControlClient::connect(GnmiControlParameters::new(
            b.sim.address(),
            "nom-sans-importance",
            TlsControlVerification::Fingerprint(b.fixture.fingerprint_sha256.clone()),
        ))
        .await
        .unwrap();
        assert!(correct.capabilities().await.is_ok());
        let spurious = GnmiControlClient::connect(GnmiControlParameters::new(
            b.sim.address(),
            "localhost",
            TlsControlVerification::Fingerprint("0".repeat(64)),
        ))
        .await;
        assert!(matches!(spurious, Err(TestkitError::Tls { .. })));

        // L'empreinte annoncée par la poignée est celle de la fixture : 64 chiffres minuscules.
        let fingerprint = b.sim.fingerprint_certificate();
        assert_eq!(fingerprint, b.fixture.fingerprint_sha256);
        assert_eq!(fingerprint.len(), 64);
        assert!(
            fingerprint
                .chars()
                .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g04_expired_or_future_certificate_refused() {
        for options in [
            OptionsFixtureTls::expired(),
            OptionsFixtureTls {
                days_before: -5,
                days_after: 30,
                ..OptionsFixtureTls::by_default()
            },
        ] {
            let f = FixtureTls::generate(&options).unwrap();
            let sim = GnmiSimulator::start(ConfigGnmiSimulator::new_value(
                "sim-date",
                f.identity_server(),
            ))
            .await
            .unwrap();
            let by_authority = GnmiControlClient::connect(GnmiControlParameters::new(
                sim.address(),
                "localhost",
                TlsControlVerification::Authority(f.pem_authority.clone()),
            ))
            .await;
            assert!(matches!(by_authority, Err(TestkitError::Tls { .. })));
            // Les dates sont aussi contrôlées avec une empreinte exacte.
            let by_fingerprint = GnmiControlClient::connect(GnmiControlParameters::new(
                sim.address(),
                "localhost",
                TlsControlVerification::Fingerprint(f.fingerprint_sha256.clone()),
            ))
            .await;
            assert!(matches!(by_fingerprint, Err(TestkitError::Tls { .. })));
            sim.stop().await;
        }
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g05_mutual_tls_requires_client_certificate() {
        let f = fixture();
        let identity = ServerTlsIdentity {
            client_pem_authorities: Some(f.pem_authority.clone()),
            client_requires: true,
            ..f.identity_server()
        };
        let sim = GnmiSimulator::start(ConfigGnmiSimulator::new_value("sim-mtls", identity))
            .await
            .unwrap();
        // Le client de contrôle n'a pas de certificat : la connexion ou le premier appel échoue.
        let attempt = match GnmiControlClient::connect(params(&sim, &f)).await {
            Err(e) => Err(e),
            Ok(c) => c.capabilities().await.map(|_| ()),
        };
        assert!(attempt.is_err());
        sim.stop().await;
    }

    // exigence: gNMI-spec-3.1-MUST-1, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g06_tls_handshake_too_slow_cut() {
        let b = Bench::new(|c| c.limits.tls_handshake_timeout = Duration::from_millis(500)).await;
        // Une connexion TCP qui ne parle jamais est fermée par le serveur.
        let mut tcp = TcpStream::connect(b.sim.address()).await.unwrap();
        let mut buffer = [0u8; 16];
        let lu = tokio::time::timeout(Duration::from_secs(6), tcp.read(&mut buffer)).await;
        let closed = matches!(lu, Ok(Ok(0)) | Ok(Err(_)));
        assert!(closed, "la connexion muette n'a pas été fermée : {lu:?}");
        // Le service reste disponible.
        assert!(b.client.capabilities().await.is_ok());
        b.end().await;
    }

    // exigence: gNMI-spec-3.1-MUST-3, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g02_authentication_metadata() {
        let b = Bench::new(|c| c.authentication = identifiers()).await;
        // Identifiants conformes : acceptés.
        let good = b.client_alice().await;
        assert!(good.capabilities().await.is_ok());
        assert!(good.read(&get(&["system/config/hostname"])).await.is_ok());

        // Absents.
        let (c1, m_absent, _) = status(b.client.capabilities().await);
        assert_eq!(c1, 16, "{m_absent}");
        let (c2, _, _) = status(b.client.read(&get(&["system/config/hostname"])).await);
        assert_eq!(c2, 16);
        let (c3, _, _) = status(
            b.client
                .write(&set_update("system/config/domain-name", &json!("x.example")))
                .await,
        );
        assert_eq!(c3, 16);
        // Mauvais mot de passe, mauvais utilisateur : même code et même message (on ne dit pas
        // lequel des deux champs est faux).
        let wrong_password = b
            .client_with(|p| p.with_credentials("alice", SecretGnmi::new("pas-le-bon-mdp")))
            .await
            .unwrap();
        let (c4, m_mdp, _) = status(wrong_password.capabilities().await);
        let bad_name = b
            .client_with(|p| p.with_credentials("bob", SecretGnmi::new(PWD)))
            .await
            .unwrap();
        let (c5, m_nom, _) = status(bad_name.capabilities().await);
        assert_eq!((c4, c5), (16, 16));
        assert_eq!(m_mdp, m_nom);
        assert!(!m_mdp.contains(PWD) && !m_nom.contains(PWD));
        // Rien n'a été écrit par l'appel refusé.
        assert_eq!(b.data(), data());
        b.end().await;
    }

    // exigence: gNMI-spec-3.1-MUST-3, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn g07_authentication_before_failures() {
        let b = Bench::new(|c| {
            c.authentication = identifiers();
            c.behaviors.outages = vec![GnmiFailure {
                trigger: GnmiTrigger::Always,
                effect: GnmiEffect::Timeout(Duration::from_secs(4)),
                repetition: Repetition::Always,
            }];
        })
        .await;
        // Un client non authentifié n'attend pas : l'authentification passe avant la panne.
        let t = Instant::now();
        let (code, _, _) = status(b.client.capabilities().await);
        assert_eq!(code, 16);
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());

        // Il ne consomme pas non plus une panne « une fois ».
        b.sim.define_failures(vec![GnmiFailure {
            trigger: GnmiTrigger::Always,
            effect: GnmiEffect::Status {
                code: 14,
                message: "panne-unique".to_string(),
            },
            repetition: Repetition::Once,
        }]);
        let (code, _, _) = status(b.client.capabilities().await);
        assert_eq!(code, 16);
        let alice = b.client_alice().await;
        let (code, message, _) = status(alice.capabilities().await);
        assert_eq!(code, 14, "{message}");
        assert!(alice.capabilities().await.is_ok());
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Capabilities
    // ------------------------------------------------------------------------------------

    fn model(name: &str, organization: &str, version: &str) -> ModelControl {
        ModelControl {
            name: name.to_string(),
            organization: organization.to_string(),
            version: version.to_string(),
        }
    }

    // exigence: gNMI-spec-3.2-MUST-1, gNMI-spec-3.2.2-MUST-1, gNMI-spec-2.3.1-MUST-2, gNMI-spec-2.3.1-MUST-4
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c01_capabilities_conformant() {
        let models = vec![
            model("test-interfaces", "Organisation de test A", "1.2.3"),
            model("test-systeme", "Organisation de test B", "2024-01-15"),
        ];
        let b = Bench::new(|c| c.models = models.clone()).await;
        let capabilities: ControlCapabilities = b.client.capabilities().await.unwrap();
        assert_eq!(capabilities.version_gnmi, "0.10.0");
        assert!(capabilities.encodings.contains(&ControlEncoding::JsonIetf));
        assert!(capabilities.encodings.contains(&ControlEncoding::Json));
        assert_eq!(capabilities.models, models);
        b.end().await;
        // Par défaut, aucun modèle n'est inventé.
        let b = Bench::new(|_| {}).await;
        assert!(b.client.capabilities().await.unwrap().models.is_empty());
        b.end().await;
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-3.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn c02_capabilities_dynamic() {
        let models = vec![model("marque-x-routage", "Fabricant imaginaire", "0.9.1")];
        let b = Bench::new(|c| {
            c.models = models.clone();
            c.version_gnmi = "0.7.0".to_string();
            c.encodings = vec![ControlEncoding::Json];
        })
        .await;
        let capabilities = b.client.capabilities().await.unwrap();
        assert_eq!(capabilities.models, models);
        assert_eq!(capabilities.version_gnmi, "0.7.0");
        assert_eq!(capabilities.encodings, vec![ControlEncoding::Json]);
        // `define_failures` à chaud ne change pas les capacités ; l'encodage retiré est refusé.
        let (code, message, _) = status(b.client.read(&get(&["system/config/hostname"])).await);
        assert_eq!(code, 12, "{message}");
        assert!(message.to_lowercase().contains("encodage"), "{message}");
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Get
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-2.3.1-MUST-1, gNMI-spec-3.3.2-MUST-1, gNMI-spec-3.3.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r01_get_existing_node() {
        let b = Bench::new(|_| {}).await;
        let response = b
            .client
            .read(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        assert_eq!(response.notifications.len(), 1);
        let n = &response.notifications[0];
        assert_eq!(n.timestamp_ns, T0);
        assert_eq!(n.updates.len(), 1);
        let u = &n.updates[0];
        assert!(u.path.equivalent(&cur_path("system/config/hostname")));
        // Une feuille est une valeur JSON nue, dans la forme `json_ietf_val`.
        assert!(
            matches!(&u.value, ControlValue::JsonIetf(o) if serde_json::from_slice::<Value>(o).ok() == Some(json!("sim-1")))
        );
        // Un conteneur est un objet.
        let response = b
            .client
            .read(&get(&["interfaces/interface[name=eth0]/config"]))
            .await
            .unwrap();
        let v = response.notifications[0].updates[0]
            .value
            .to_json()
            .unwrap();
        assert_eq!(
            v,
            json!({"name": "eth0", "mtu": 1500, "description": "uplink", "enabled": true})
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.3.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r07_timestamp_system_clock() {
        let b = Bench::new(|c| c.timestamp_fixed_ns = None).await;
        let prior = now_ns();
        let response = b
            .client
            .read(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        let after = now_ns();
        let t = response.notifications[0].timestamp_ns;
        let margin = 5_000_000_000;
        assert!(
            t >= prior - margin && t <= after + margin,
            "{t} hors de {prior}..{after}"
        );
        assert!(t > 1_000_000_000_000_000_000, "pas en nanosecondes : {t}");
        b.end().await;
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, gNMI-spec-3.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r02_get_path_with_keys() {
        let b = Bench::new(|_| {}).await;
        let response = b
            .client
            .read(&get(&["interfaces/interface[name=eth1]"]))
            .await
            .unwrap();
        assert_eq!(response.notifications.len(), 1);
        let f = leaves_get(&response);
        let e1 = "/interfaces/interface[name=eth1]";
        assert_eq!(f.get(&format!("{e1}/config/mtu")), Some(&json!(9000)));
        assert_eq!(
            f.get(&format!("{e1}/config/description")),
            Some(&json!("lien-b"))
        );
        assert_eq!(f.get(&format!("{e1}/name")), Some(&json!("eth1")));
        assert!(f.keys().all(|k| k.starts_with(e1)), "{f:?}");

        // Une feuille sous l'entrée, par sa clé.
        let response = b
            .client
            .read(&get(&["interfaces/interface[name=eth1]/config/mtu"]))
            .await
            .unwrap();
        assert_eq!(response.notifications.len(), 1);
        let u = &response.notifications[0].updates;
        assert_eq!(u.len(), 1);
        assert_eq!(u[0].value.to_json().unwrap(), json!(9000));

        // Une liste entière est un tableau.
        let response = b
            .client
            .read(&get(&["interfaces/interface"]))
            .await
            .unwrap();
        let v = response.notifications[0].updates[0]
            .value
            .to_json()
            .unwrap();
        assert_eq!(v.as_array().map(Vec::len), Some(2));
        b.end().await;
    }

    // exigence: gNMI-spec-2.2.2-MUST-1, gNMI-spec-3.3.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r10_get_wildcards_and_one_notification_per_path() {
        let b = Bench::new(|_| {}).await;
        // Joker d'un niveau et joker de plusieurs niveaux désignent les deux MTU.
        for pattern in [
            "interfaces/interface[name=*]/config/mtu",
            "interfaces/.../mtu",
        ] {
            let response = b.client.read(&get(&[pattern])).await.unwrap();
            let f = leaves_get(&response);
            assert_eq!(f.len(), 2, "{pattern} : {f:?}");
            assert_eq!(
                f.get("/interfaces/interface[name=eth0]/config/mtu"),
                Some(&json!(1500))
            );
            assert_eq!(
                f.get("/interfaces/interface[name=eth1]/config/mtu"),
                Some(&json!(9000))
            );
        }
        // Une notification par chemin demandé, dans l'ordre de la requête.
        let response = b
            .client
            .read(&get(&[
                "system/config/hostname",
                "interfaces/interface[name=eth0]/config/mtu",
                "system/config/domain-name",
            ]))
            .await
            .unwrap();
        assert_eq!(response.notifications.len(), 3);
        let values: Vec<Value> = response
            .notifications
            .iter()
            .map(|n| n.updates[0].value.to_json().unwrap())
            .collect();
        assert_eq!(
            values,
            vec![json!("sim-1"), json!(1500), json!("lab.example")]
        );
        b.end().await;
    }

    // exigence: gNMI-spec-2.4.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r03_get_with_prefix() {
        let b = Bench::new(|_| {}).await;
        let path_prefix = ControlPrefix {
            origin: Some("openconfig".to_string()),
            target: None,
            elements: elements("interfaces/interface[name=eth1]"),
        };
        let request = GetRequest {
            path_prefix: Some(path_prefix.clone()),
            paths: vec![path(None, "config/mtu")],
            data_type: ControlDataType::All,
            encoding: ControlEncoding::JsonIetf,
        };
        let response = b.client.read(&request).await.unwrap();
        assert_eq!(response.notifications.len(), 1);
        let n = &response.notifications[0];
        // Le préfixe revient tel que reçu, le chemin reste relatif.
        assert_eq!(n.path_prefix, Some(path_prefix));
        assert_eq!(n.updates.len(), 1);
        assert!(
            n.updates[0]
                .path
                .equivalent(&path(None, "config/mtu"))
        );
        assert_eq!(n.updates[0].value.to_json().unwrap(), json!(9000));
        // Même résultat que le chemin absolu.
        let absolute_value = b
            .client
            .read(&get(&["interfaces/interface[name=eth1]/config/mtu"]))
            .await
            .unwrap();
        assert_eq!(leaves_get(&absolute_value), leaves_get(&response));
        b.end().await;
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.1-MUST-4, gNMI-spec-3.3.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r04_get_filtering_data_type() {
        let b = Bench::new(|_| {}).await;
        let e0 = "/interfaces/interface[name=eth0]";
        let entry = "interfaces/interface[name=eth0]";
        let config = b
            .client
            .read(&get_type(entry, ControlDataType::Config))
            .await
            .unwrap();
        let fc = leaves_get(&config);
        assert_eq!(fc.get(&format!("{e0}/config/mtu")), Some(&json!(1500)));
        assert!(fc.keys().all(|k| !k.contains("/state/")), "{fc:?}");

        let state = b
            .client
            .read(&get_type(entry, ControlDataType::State))
            .await
            .unwrap();
        let fe = leaves_get(&state);
        let expected_state: BTreeMap<String, Value> = BTreeMap::from([
            (format!("{e0}/state/oper-status"), json!("UP")),
            (format!("{e0}/state/counters/in-octets"), json!("12345")),
        ]);
        assert_eq!(fe, expected_state);

        // `Operational` se confond avec `State` (documenté dans le contrat).
        let oper = b
            .client
            .read(&get_type(entry, ControlDataType::Operational))
            .await
            .unwrap();
        assert_eq!(leaves_get(&oper), expected_state);

        // Sans type : tout, c'est-à-dire l'union des deux.
        let everything = b.client.read(&get(&[entry])).await.unwrap();
        let ft = leaves_get(&everything);
        let mut union = fc.clone();
        union.extend(fe);
        assert_eq!(ft, union);
        assert_eq!(
            GetRequest::default().data_type,
            ControlDataType::All
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.3-MUST-1, gNMI-spec-3.3.1-MUST-5
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r11_get_state_reflects_configuration() {
        let b = Bench::new(|c| c.mode_datastore = ModeDatastore::ReflectedState).await;
        b.client
            .write(&set_update(
                "interfaces/interface[name=eth0]/config/description",
                &json!("reflet"),
            ))
            .await
            .unwrap();
        let state = b
            .client
            .read(&get_type(
                "interfaces/interface[name=eth0]",
                ControlDataType::State,
            ))
            .await
            .unwrap();
        let f = leaves_get(&state);
        assert_eq!(
            f.get("/interfaces/interface[name=eth0]/config/description"),
            Some(&json!("reflet")),
            "{f:?}"
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.3.4-MUST-1, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r05_get_unknown_path() {
        let b = Bench::new(|_| {}).await;
        for unknown in [
            "interfaces/interface[name=eth9]",
            "interfaces/interface[name=eth0]/config/inexistant",
            "inconnu/tout-court",
            "interfaces/*/inexistant",
        ] {
            let (code, message, _) = status(b.client.read(&get(&[unknown])).await);
            assert_eq!(code, 5, "{unknown} : {message}");
        }
        // Un seul chemin fautif fait échouer tout le Get : pas de réponse partielle.
        let (code, _, _) = status(
            b.client
                .read(&get(&[
                    "system/config/hostname",
                    "interfaces/interface[name=eth9]",
                ]))
                .await,
        );
        assert_eq!(code, 5);
        b.end().await;
    }

    // exigence: gNMI-spec-3.3.4-MUST-1, gNMI-spec-2.7-MUST-2, gNMI-spec-2.2.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r06_get_invalid_syntax() {
        let b = Bench::new(|c| c.limits.max_paths = 4).await;
        let case: Vec<(&str, GetRequest)> = vec![
            (
                "élément sans nom",
                GetRequest {
                    paths: vec![ControlPath {
                        origin: Some("openconfig".to_string()),
                        elements: vec![el("interfaces", &[]), el("", &[])],
                    }],
                    ..GetRequest::default()
                },
            ),
            (
                "clé sans nom",
                GetRequest {
                    paths: vec![ControlPath {
                        origin: Some("openconfig".to_string()),
                        elements: vec![el("interfaces", &[]), el("interface", &[("", "eth0")])],
                    }],
                    ..GetRequest::default()
                },
            ),
            (
                "clé sans valeur",
                GetRequest {
                    paths: vec![ControlPath {
                        origin: Some("openconfig".to_string()),
                        elements: vec![el("interfaces", &[]), el("interface", &[("name", "")])],
                    }],
                    ..GetRequest::default()
                },
            ),
            (
                "origine dans le préfixe et dans le chemin",
                GetRequest {
                    path_prefix: Some(prefix_oc()),
                    paths: vec![cur_path("system/config/hostname")],
                    ..GetRequest::default()
                },
            ),
            (
                "cible dans un chemin qui n'est pas le préfixe",
                GetRequest {
                    paths: vec![cur_path("system/config/hostname")],
                    path_prefix: Some(ControlPrefix {
                        origin: None,
                        target: Some("la-cible".to_string()),
                        elements: vec![],
                    }),
                    ..GetRequest::default()
                },
            ),
        ];
        for (name, request) in &case[..3] {
            let (code, message, _) = status(b.client.read(request).await);
            assert_eq!(code, 3, "{name} : {message}");
        }
        let (code, message, _) = status(b.client.read(&case[3].1).await);
        assert_eq!(code, 3, "{} : {message}", case[3].0);
        // Une cible dans le préfixe est permise : la requête n'est pas rejetée pour cela.
        let response = b.client.read(&case[4].1).await;
        assert!(response.is_ok(), "{response:?}");
        // Plus de `max_paths` chemins.
        let too_much: Vec<&str> = vec!["system/config/hostname"; 5];
        let (code, _, _) = status(b.client.read(&get(&too_much)).await);
        assert_eq!(code, 3);
        b.end().await;
    }

    // exigence: gNMI-spec-2.3.1-MUST-2, gNMI-spec-2.3.1-MUST-3, gNMI-spec-3.3.1-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn r09_get_encodings_without_mix() {
        let b = Bench::new(|_| {}).await;
        let path_h = "system/config/hostname";
        let ietf = b.client.read(&get(&[path_h])).await.unwrap();
        let json_only = b
            .client
            .read(&GetRequest {
                encoding: ControlEncoding::Json,
                ..get(&[path_h])
            })
            .await
            .unwrap();
        let default_value = b
            .client
            .read(&GetRequest {
                paths: vec![cur_path(path_h)],
                ..GetRequest::default()
            })
            .await
            .unwrap();
        let v_ietf = &ietf.notifications[0].updates[0].value;
        let v_json = &json_only.notifications[0].updates[0].value;
        let v_default = &default_value.notifications[0].updates[0].value;
        assert!(matches!(v_ietf, ControlValue::JsonIetf(_)));
        assert!(matches!(v_json, ControlValue::Json(_)));
        // Sans encodage dans la requête : `JSON`.
        assert!(matches!(v_default, ControlValue::Json(_)));
        assert_eq!(v_ietf.to_json().unwrap(), v_json.to_json().unwrap());
        // Un encodage qui n'est pas pris en charge : UNIMPLEMENTED.
        for encoding in [
            ControlEncoding::Proto,
            ControlEncoding::Ascii,
            ControlEncoding::Bytes,
        ] {
            let (code, message, _) = status(
                b.client
                    .read(&GetRequest {
                        encoding,
                        ..get(&[path_h])
                    })
                    .await,
            );
            assert_eq!(code, 12, "{encoding:?} : {message}");
        }
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Set
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s01_set_update_leaf() {
        let b = Bench::new(|_| {}).await;
        let request = set_update("interfaces/interface[name=eth0]/config/mtu", &json!(1400));
        let response = b.client.write(&request).await.unwrap();
        assert_eq!(response.results.len(), 1);
        let r = &response.results[0];
        assert_eq!(r.operation, SetControlOperation::Update);
        assert_eq!(r.code, 0);
        assert!(
            r.path
                .equivalent(&cur_path("interfaces/interface[name=eth0]/config/mtu"))
        );
        assert_eq!(response.timestamp_ns, T0);
        // L'effet : lu par Get et dans le magasin, et seulement cette feuille a changé.
        let reread = b
            .client
            .read(&get(&["interfaces/interface[name=eth0]/config/mtu"]))
            .await
            .unwrap();
        assert_eq!(
            reread.notifications[0].updates[0]
                .value
                .to_json()
                .unwrap(),
            json!(1400)
        );
        let mut expected = data();
        expected["interfaces"]["interface"][0]["config"]["mtu"] = json!(1400);
        assert_eq!(b.data(), expected);
        b.end().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-2.2.3-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s07_set_scalars_on_leaf() {
        let b = Bench::new(|_| {}).await;
        let e0 = "interfaces/interface[name=eth0]";
        let request = SetRequest {
            updates: vec![
                UpdateControl {
                    path: cur_path(&format!("{e0}/config/description")),
                    value: ControlValue::Text("scalaire".to_string()),
                },
                UpdateControl {
                    path: cur_path(&format!("{e0}/config/enabled")),
                    value: ControlValue::Boolean(false),
                },
                UpdateControl {
                    path: cur_path(&format!("{e0}/config/speed")),
                    value: ControlValue::Integer(1_000_000),
                },
            ],
            ..SetRequest::default()
        };
        let response = b.client.write(&request).await.unwrap();
        assert_eq!(response.results.len(), 3);
        let cfg = b.data()["interfaces"]["interface"][0]["config"].clone();
        assert_eq!(cfg["description"], json!("scalaire"));
        assert_eq!(cfg["enabled"], json!(false));
        // Un entier de 64 bits est gardé en chaîne décimale (RFC 7951, 6.1).
        assert_eq!(cfg["speed"], json!("1000000"));

        // Un scalaire ne remplit pas un conteneur.
        let prior = b.data();
        let (code, message, _) = status(
            b.client
                .write(&SetRequest {
                    updates: vec![UpdateControl {
                        path: cur_path(&format!("{e0}/config")),
                        value: ControlValue::Text("pas un conteneur".to_string()),
                    }],
                    ..SetRequest::default()
                })
                .await,
        );
        assert_eq!(code, 3, "{message}");
        assert_eq!(b.data(), prior);
        b.end().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s02_set_replace_container() {
        let b = Bench::new(|_| {}).await;
        let request = SetRequest {
            replacements: vec![update(
                "interfaces/interface[name=eth0]/config",
                &json!({"name": "eth0", "mtu": 1280}),
            )],
            ..SetRequest::default()
        };
        let response = b.client.write(&request).await.unwrap();
        assert_eq!(response.results.len(), 1);
        assert_eq!(
            response.results[0].operation,
            SetControlOperation::Replace
        );
        assert_eq!(response.results[0].code, 0);
        // Les feuilles non mentionnées ont disparu, l'état et l'autre interface sont intacts.
        let mut expected = data();
        expected["interfaces"]["interface"][0]["config"] = json!({"name": "eth0", "mtu": 1280});
        assert_eq!(b.data(), expected);
        // Un `update` du même conteneur fusionne au contraire feuille par feuille.
        b.client
            .write(&set_update(
                "interfaces/interface[name=eth1]/config",
                &json!({"description": "fusion"}),
            ))
            .await
            .unwrap();
        let cfg = b.data()["interfaces"]["interface"][1]["config"].clone();
        assert_eq!(
            cfg,
            json!({"name": "eth1", "mtu": 9000, "description": "fusion", "enabled": true})
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.4.6-MUST-3, gNMI-spec-3.4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s03_set_delete_idempotent() {
        let b = Bench::new(|_| {}).await;
        let prior = b.data();
        // Un chemin absent, puis un chemin hors schéma : réussis, rien ne change.
        for absent in ["interfaces/interface[name=eth9]", "inconnu/hors/schema"] {
            let request = SetRequest {
                deletions: vec![cur_path(absent)],
                ..SetRequest::default()
            };
            let response = b.client.write(&request).await.unwrap();
            assert_eq!(response.results.len(), 1, "{absent}");
            assert_eq!(response.results[0].operation, SetControlOperation::Delete);
            assert_eq!(response.results[0].code, 0);
            assert_eq!(b.data(), prior);
        }
        // Supprimer deux fois la même chose réussit deux fois.
        let request = SetRequest {
            deletions: vec![cur_path("interfaces/interface[name=eth1]")],
            ..SetRequest::default()
        };
        assert!(b.client.write(&request).await.is_ok());
        let after_one = b.data();
        assert!(b.client.write(&request).await.is_ok());
        assert_eq!(b.data(), after_one);
        b.end().await;
    }

    // exigence: gNMI-spec-3.4.6-MUST-1, gNMI-spec-3.4.6-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s08_set_delete_recursive_and_wildcards() {
        let b = Bench::new(|_| {}).await;
        // Récursif : l'entrée disparaît avec tout ce qu'elle contient.
        let request = SetRequest {
            deletions: vec![cur_path("interfaces/interface[name=eth0]")],
            ..SetRequest::default()
        };
        b.client.write(&request).await.unwrap();
        let mut expected = data();
        expected["interfaces"]["interface"]
            .as_array_mut()
            .map(|a| a.remove(0));
        assert_eq!(b.data(), expected);
        b.end().await;

        // Les jokers d'un `delete` sont développés.
        let b = Bench::new(|_| {}).await;
        let request = SetRequest {
            deletions: vec![cur_path("interfaces/interface[name=*]/config/description")],
            ..SetRequest::default()
        };
        b.client.write(&request).await.unwrap();
        let after = b.data();
        for k in 0..2 {
            let cfg = &after["interfaces"]["interface"][k]["config"];
            assert!(cfg.get("description").is_none(), "{cfg}");
            assert!(cfg.get("mtu").is_some());
        }
        b.end().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s04_set_order_operations() {
        let b = Bench::new(|_| {}).await;
        let e0 = "interfaces/interface[name=eth0]";
        // Ordre canonique : delete, puis replace, puis update. Le résultat n'est obtenu dans aucun
        // autre ordre : un delete tardif effacerait « final », un replace tardif aussi.
        let request = SetRequest {
            path_prefix: None,
            deletions: vec![cur_path(&format!("{e0}/config/description"))],
            replacements: vec![update(
                &format!("{e0}/config"),
                &json!({"name": "eth0", "mtu": 1400}),
            )],
            updates: vec![update(&format!("{e0}/config/description"), &json!("final"))],
        };
        let response = b.client.write(&request).await.unwrap();
        let operations: Vec<SetControlOperation> =
            response.results.iter().map(|r| r.operation).collect();
        assert_eq!(
            operations,
            vec![
                SetControlOperation::Delete,
                SetControlOperation::Replace,
                SetControlOperation::Update
            ]
        );
        let cfg = b.data()["interfaces"]["interface"][0]["config"].clone();
        assert_eq!(
            cfg,
            json!({"name": "eth0", "mtu": 1400, "description": "final"})
        );
        // Un seul `SetRequest` est parti, avec les trois listes dans cet ordre.
        let sets = entries_set(&b.sim);
        assert_eq!(sets.len(), 1);
        assert_eq!(sets[0].request_set().unwrap(), Some(request));
        b.end().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s09_set_order_in_each_list() {
        let b = Bench::new(|_| {}).await;
        let m = "interfaces/interface[name=eth0]/config/mtu";
        let request = SetRequest {
            updates: vec![update(m, &json!(1400)), update(m, &json!(1450))],
            ..SetRequest::default()
        };
        let response = b.client.write(&request).await.unwrap();
        // Un résultat par opération, dans l'ordre de la requête ; la dernière valeur l'emporte.
        assert_eq!(response.results.len(), 2);
        assert!(response.results.iter().all(|r| r.code == 0));
        assert_eq!(
            b.data()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1450)
        );
        // Requête sans opération : réponse vide, rien d'appliqué.
        let prior = b.data();
        let empty = b.client.write(&SetRequest::default()).await.unwrap();
        assert!(empty.results.is_empty());
        assert_eq!(b.data(), prior);
        b.end().await;
    }

    // exigence: gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1, gNMI-spec-3.4.7-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s05_set_atomicity_rollback() {
        let b = Bench::new(|_| {}).await;
        let prior = b.data();
        let bytes_before = serde_json::to_vec(&prior).unwrap();
        let e0 = "interfaces/interface[name=eth0]";
        let e1 = "interfaces/interface[name=eth1]";

        // Une modification invalide au milieu d'un lot : rejet global, code de l'opération fautive.
        let request = SetRequest {
            path_prefix: None,
            deletions: vec![cur_path(&format!("{e1}/config/description"))],
            replacements: vec![update(
                &format!("{e0}/config"),
                &json!({"name": "eth0", "mtu": 1300}),
            )],
            updates: vec![
                update(&format!("{e0}/config/description"), &json!("valide")),
                update(&format!("{e1}/config/mtu"), &json!(99999)),
                update(&format!("{e0}/config/enabled"), &json!(false)),
            ],
        };
        let (code, message, details) = status(b.client.write(&request).await);
        assert_eq!(code, 3, "{message}");
        assert!(
            message.contains("mtu"),
            "le message nomme le chemin : {message}"
        );
        // Sans `details_set_precise`, aucun détail : le client ne doit pas inventer de rang.
        assert!(details.is_empty());
        assert!(!message.starts_with("opération"), "{message}");
        // Le magasin est identique à l'octet près.
        assert_eq!(b.data(), prior);
        assert_eq!(serde_json::to_vec(&b.data()).unwrap(), bytes_before);

        // Chemin d'écriture hors schéma : NOT_FOUND, et rien n'est appliqué.
        let request = SetRequest {
            updates: vec![
                update(&format!("{e0}/config/mtu"), &json!(1400)),
                update(&format!("{e0}/config/inexistant"), &json!(1)),
            ],
            ..SetRequest::default()
        };
        let (code, _, _) = status(b.client.write(&request).await);
        assert_eq!(code, 5);
        assert_eq!(b.data(), prior);
        b.end().await;
    }

    // exigence: gNMI-spec-3.4.7-MUST-2, gNMI-spec-3.4.7-MUST-3, gNMI-spec-3.4.7-SHOULD-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s10_set_precise_failure_details() {
        let b = Bench::new(|c| c.quirks.details_set_precise = true).await;
        let prior = b.data();
        let e0 = "interfaces/interface[name=eth0]";
        let e1 = "interfaces/interface[name=eth1]";
        let deletion = cur_path(&format!("{e1}/config/description"));
        let replacement = cur_path(&format!("{e0}/config"));
        let update = cur_path(&format!("{e1}/config/mtu"));

        // Opération fautive en 3e position (mise à jour).
        let request = SetRequest {
            path_prefix: None,
            deletions: vec![deletion.clone()],
            replacements: vec![UpdateControl {
                path: replacement.clone(),
                value: jv(&json!({"name": "eth0", "mtu": 1300})),
            }],
            updates: vec![UpdateControl {
                path: update.clone(),
                value: jv(&json!(99999)),
            }],
        };
        let (code, message, details) = status(b.client.write(&request).await);
        assert_eq!(code, 3, "{message}");
        assert!(message.starts_with("opération 3/3 : update "), "{message}");
        assert_eq!(details.len(), 3);
        let codes: Vec<i32> = details.iter().map(|d| d.code).collect();
        assert_eq!(codes, vec![10, 10, 3]);
        let operations: Vec<SetControlOperation> = details.iter().map(|d| d.operation).collect();
        assert_eq!(
            operations,
            vec![
                SetControlOperation::Delete,
                SetControlOperation::Replace,
                SetControlOperation::Update
            ]
        );
        assert!(details[0].path.equivalent(&deletion));
        assert!(details[1].path.equivalent(&replacement));
        assert!(details[2].path.equivalent(&update));
        assert_eq!(b.data(), prior);

        // Deux opérations fautives : la première dans l'ordre d'application (le remplacement,
        // rang 2) porte son code, toutes les autres `ABORTED`.
        let request = SetRequest {
            path_prefix: None,
            deletions: vec![deletion],
            replacements: vec![UpdateControl {
                path: replacement,
                value: jv(&json!({"name": "eth0", "mtu": 5})),
            }],
            updates: vec![UpdateControl {
                path: update,
                value: jv(&json!(99999)),
            }],
        };
        let (code, message, details) = status(b.client.write(&request).await);
        assert_eq!(code, 3, "{message}");
        assert!(message.starts_with("opération 2/3 : replace "), "{message}");
        let codes: Vec<i32> = details.iter().map(|d| d.code).collect();
        assert_eq!(codes, vec![10, 3, 10]);
        assert_eq!(b.data(), prior);
        b.end().await;
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-3.4.7-MUST-3, gNMI-spec-3.4.5-MUST-1, gNMI-spec-3.4.5-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s06_set_invalid_value_rejected() {
        let b = Bench::new(|_| {}).await;
        let prior = b.data();
        let e1 = "interfaces/interface[name=eth1]";
        let long = "x".repeat(65);
        let case: Vec<(&str, UpdateControl)> = vec![
            (
                "mauvais genre JSON",
                update(&format!("{e1}/config/mtu"), &json!("abc")),
            ),
            (
                "hors plage (trop bas)",
                update(&format!("{e1}/config/mtu"), &json!(10)),
            ),
            (
                "hors plage (trop haut)",
                update(&format!("{e1}/config/mtu"), &json!(99999)),
            ),
            (
                "chaîne trop longue",
                update(&format!("{e1}/config/description"), &json!(long)),
            ),
            (
                "énumération inconnue",
                update(&format!("{e1}/config/type"), &json!("bogus")),
            ),
            (
                "booléen invalide",
                update(&format!("{e1}/config/enabled"), &json!("oui")),
            ),
            (
                "entier 64 bits en nombre JSON",
                update(&format!("{e1}/config/speed"), &json!(1000)),
            ),
            (
                "charge JSON corrompue",
                UpdateControl {
                    path: cur_path(&format!("{e1}/config/mtu")),
                    value: ControlValue::JsonIetf(b"{pas du json".to_vec()),
                },
            ),
            (
                "feuille d'état en écriture",
                update(&format!("{e1}/state/oper-status"), &json!("UP")),
            ),
            (
                "clés de liste absentes du chemin",
                update("interfaces/interface/config/mtu", &json!(1400)),
            ),
            (
                "clé du chemin contredite par la valeur",
                update(e1, &json!({"name": "eth2"})),
            ),
            (
                "joker dans un update",
                update("interfaces/interface[name=*]/config/mtu", &json!(1400)),
            ),
            (
                "valeur invalide dans un conteneur",
                update(&format!("{e1}/config"), &json!({"mtu": "abc"})),
            ),
        ];
        for (name, update) in case {
            let request = SetRequest {
                updates: vec![update],
                ..SetRequest::default()
            };
            let (code, message, _) = status(b.client.write(&request).await);
            assert_eq!(code, 3, "{name} : {message}");
            assert!(!message.is_empty(), "{name}");
            assert_eq!(b.data(), prior, "{name} : le magasin a changé");
        }
        // Les valeurs valides du même genre passent (le refus ci-dessus vient bien de la valeur).
        let ok = SetRequest {
            updates: vec![
                update(&format!("{e1}/config/mtu"), &json!(9216)),
                update(&format!("{e1}/config/type"), &json!("softwareLoopback")),
                update(&format!("{e1}/config/speed"), &json!("40000000000")),
            ],
            ..SetRequest::default()
        };
        assert!(b.client.write(&ok).await.is_ok());
        assert_eq!(
            b.data()["interfaces"]["interface"][1]["config"]["speed"],
            json!("40000000000")
        );
        b.end().await;
    }

    // exigence: gNMI-spec-2.5-MUST-1, gNMI-spec-3.4.7-MUST-3, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s11_set_codes_per_mode_and_encoding() {
        // Équipement en lecture seule : PERMISSION_DENIED, Get toujours possible.
        let b = Bench::new(|c| c.mode_datastore = ModeDatastore::ReadOnly).await;
        let prior = b.data();
        let (code, message, _) = status(
            b.client
                .write(&set_update(
                    "system/config/domain-name",
                    &json!("autre.example"),
                ))
                .await,
        );
        assert_eq!(code, 7, "{message}");
        assert_eq!(b.data(), prior);
        assert!(
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.end().await;

        // Encodage `JSON_IETF` non annoncé : UNIMPLEMENTED ; `JSON` accepté.
        let b = Bench::new(|c| c.encodings = vec![ControlEncoding::Json]).await;
        let prior = b.data();
        let (code, _, _) = status(
            b.client
                .write(&set_update(
                    "system/config/domain-name",
                    &json!("autre.example"),
                ))
                .await,
        );
        assert_eq!(code, 12);
        assert_eq!(b.data(), prior);
        let request = SetRequest {
            updates: vec![UpdateControl {
                path: cur_path("system/config/domain-name"),
                value: ControlValue::Json(b"\"json.example\"".to_vec()),
            }],
            ..SetRequest::default()
        };
        assert!(b.client.write(&request).await.is_ok());
        assert_eq!(
            b.data()["system"]["config"]["domain-name"],
            json!("json.example")
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.4.3-MUST-1, gNMI-spec-3.4.3-MUST-3, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn s12_set_serialized_without_lost_update() {
        let b = Bench::new(|_| {}).await;
        let Bench { sim, client, .. } = b;
        let sim = Arc::new(sim);
        let client = Arc::new(client);
        let mut tasks = Vec::new();
        for k in 0..16 {
            let client = client.clone();
            tasks.push(tokio::spawn(async move {
                let name = format!("if{k}");
                let request = set_update(
                    &format!("interfaces/interface[name={name}]/config"),
                    &json!({"name": name, "mtu": 1500}),
                );
                client.write(&request).await.map(|_| ())
            }));
        }
        let mut out_of_band = Vec::new();
        for k in 0..16 {
            let sim = sim.clone();
            out_of_band.push(tokio::task::spawn_blocking(move || {
                let name = format!("oob{k}");
                sim.write_out_of_band(
                    &cur_path(&format!("interfaces/interface[name={name}]/config")),
                    json!({"name": name, "mtu": 1200}),
                )
            }));
        }
        for t in tasks {
            assert!(t.await.unwrap().is_ok());
        }
        for t in out_of_band {
            assert!(t.await.unwrap().is_ok());
        }
        // Rien n'est perdu : les deux interfaces d'origine, 16 écritures de Set, 16 hors bande.
        let data = sim.data("openconfig").unwrap();
        let names: Vec<String> = data["interfaces"]["interface"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(names.len(), 2 + 16 + 16, "{names:?}");
        for k in 0..16 {
            assert!(names.contains(&format!("if{k}")) && names.contains(&format!("oob{k}")));
        }
        assert_eq!(sim.counter_requests(RpcGnmi::Set), 16);
        if let Ok(client) = Arc::try_unwrap(client) {
            client.close().await;
        }
        if let Ok(sim) = Arc::try_unwrap(sim) {
            sim.stop().await;
        }
    }

    // exigence: gNMI-spec-3.4-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn s13_writes_out_of_band() {
        let b = Bench::new(|_| {}).await;
        b.sim
            .write_out_of_band(
                &cur_path("interfaces/interface[name=eth0]/config/mtu"),
                json!(1600),
            )
            .unwrap();
        assert_eq!(
            b.data()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1600)
        );
        // Le chemin est validé comme celui d'un `update`.
        let denial = b.sim.write_out_of_band(
            &cur_path("interfaces/interface[name=eth0]/config/mtu"),
            json!("abc"),
        );
        assert!(denial.is_err());
        assert_eq!(
            b.data()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1600)
        );
        // Suppression hors bande : sans erreur si le chemin est absent.
        b.sim
            .delete_out_of_band(&cur_path("interfaces/interface[name=eth1]"))
            .unwrap();
        b.sim
            .delete_out_of_band(&cur_path("interfaces/interface[name=eth1]"))
            .unwrap();
        assert_eq!(
            b.data()["interfaces"]["interface"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        // Remplacement complet : l'origine inconnue donne `None`.
        b.sim
            .replace_data(
                "openconfig",
                json!({"system": {"config": {"hostname": "autre"}}}),
            )
            .unwrap();
        assert_eq!(
            b.data(),
            json!({"system": {"config": {"hostname": "autre"}}})
        );
        assert!(b.sim.data("origine-inconnue").is_none());
        // Rien de cela n'est passé par un `Set` : le journal est vide.
        assert!(b.sim.log_requests().is_empty());
        let reread = b
            .client
            .read(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        assert_eq!(
            reread.notifications[0].updates[0]
                .value
                .to_json()
                .unwrap(),
            json!("autre")
        );
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Défauts volontaires
    // ------------------------------------------------------------------------------------

    fn set_batch_invalid() -> SetRequest {
        SetRequest {
            updates: vec![
                update("interfaces/interface[name=eth0]/config/mtu", &json!(1400)),
                update("interfaces/interface[name=eth1]/config/mtu", &json!(99999)),
            ],
            ..SetRequest::default()
        }
    }

    // exigence: gNMI-spec-3.4.3-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d01_default_set_non_atomic() {
        // Avec le défaut : l'opération invalide est refusée, mais celle qui la précède reste.
        let b = Bench::new(|c| c.defaults.set_non_atomic = true).await;
        let (code, _, _) = status(b.client.write(&set_batch_invalid()).await);
        assert_eq!(code, 3);
        let mut partial = data();
        partial["interfaces"]["interface"][0]["config"]["mtu"] = json!(1400);
        assert_eq!(b.data(), partial);
        // Un lot valide reste normal, même avec le défaut.
        let ok = SetRequest {
            updates: vec![update("system/config/domain-name", &json!("ok.example"))],
            ..SetRequest::default()
        };
        assert!(b.client.write(&ok).await.is_ok());
        b.end().await;

        // Sans le défaut : rien n'est appliqué (le défaut ne casse que ce qu'il annonce).
        let b = Bench::new(|_| {}).await;
        let (code, _, _) = status(b.client.write(&set_batch_invalid()).await);
        assert_eq!(code, 3);
        assert_eq!(b.data(), data());
        b.end().await;
    }

    // exigence: gNMI-spec-3.4.6-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d02_default_deletion_incomplete() {
        let deletion = SetRequest {
            deletions: vec![cur_path("interfaces/interface[name=eth1]")],
            ..SetRequest::default()
        };
        let mut without_entry = data();
        without_entry["interfaces"]["interface"]
            .as_array_mut()
            .map(|a| a.remove(1));

        // Sans le défaut : l'entrée disparaît complètement.
        let b = Bench::new(|_| {}).await;
        b.client.write(&deletion).await.unwrap();
        assert_eq!(b.data(), without_entry);
        b.end().await;

        // Avec le défaut : le Set réussit mais il reste des morceaux de l'entrée.
        let b = Bench::new(|c| c.defaults.incomplete_deletion = true).await;
        let response = b.client.write(&deletion).await.unwrap();
        assert_eq!(response.results[0].code, 0);
        assert_ne!(b.data(), without_entry);
        // La suppression d'une feuille n'est pas touchée par le défaut.
        let leaf = SetRequest {
            deletions: vec![cur_path("system/config/domain-name")],
            ..SetRequest::default()
        };
        let prior = b.data();
        b.client.write(&leaf).await.unwrap();
        let mut expected = prior;
        expected["system"]["config"]
            .as_object_mut()
            .map(|o| o.remove("domain-name"));
        assert_eq!(b.data(), expected);
        b.end().await;
    }

    async fn read_six_times(client: &GnmiControlClient) -> Vec<Vec<String>> {
        let mut orders = Vec::new();
        for _ in 0..6 {
            let r = client.read(&get(&["interfaces/interface"])).await.unwrap();
            orders.push(list_names(&r));
        }
        orders
    }

    fn list_names(response: &GetControlResponse) -> Vec<String> {
        response.notifications[0].updates[0]
            .value
            .to_json()
            .map(|v| {
                v.as_array()
                    .map(|a| {
                        a.iter()
                            .map(|e| e["name"].as_str().unwrap_or("?").to_string())
                            .collect()
                    })
                    .unwrap_or_default()
            })
            .unwrap_or_default()
    }

    // exigence: gNMI-spec-3.3-MUST-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn d03_default_read_reordered() {
        let expected: Vec<String> = (0..5).map(|k| format!("eth{k}")).collect();
        // Sans le défaut : toujours l'ordre du magasin.
        let b = Bench::new(|c| {
            c.data_initial
                .insert("openconfig".to_string(), data_n(5));
        })
        .await;
        let orders = read_six_times(&b.client).await;
        assert!(orders.iter().all(|o| *o == expected), "{orders:?}");
        b.end().await;

        // Avec le défaut : mêmes entrées, mais pas toujours dans le même ordre.
        let b = Bench::new(|c| {
            c.data_initial
                .insert("openconfig".to_string(), data_n(5));
            c.defaults.reading_reordered = true;
        })
        .await;
        let orders = read_six_times(&b.client).await;
        for o in &orders {
            let mut sorted = o.clone();
            sorted.sort();
            assert_eq!(
                sorted, expected,
                "les entrées ne doivent ni disparaître ni se répéter"
            );
        }
        let distinct_items: std::collections::BTreeSet<&Vec<String>> = orders.iter().collect();
        assert!(
            distinct_items.len() >= 2,
            "l'ordre n'a jamais changé : {orders:?}"
        );
        // Le magasin, lui, n'est pas réordonné.
        assert_eq!(b.data(), data_n(5));
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Latence, mutisme, pannes, particularités
    // ------------------------------------------------------------------------------------

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b01_latency_injection() {
        let b = Bench::new(|c| {
            c.behaviors.latency = Latency {
                fixed: Duration::from_millis(200),
                ..Latency::default()
            };
        })
        .await;
        let t = Instant::now();
        let reading = b.client.read(&get(&["system/config/hostname"])).await;
        let elapsed = t.elapsed();
        assert!(reading.is_ok());
        assert!(
            elapsed >= Duration::from_millis(190),
            "trop rapide : {elapsed:?}"
        );
        assert!(elapsed < Duration::from_secs(5), "trop lent : {elapsed:?}");
        // La latence s'ajoute à chaque RPC.
        let t = Instant::now();
        assert!(b.client.capabilities().await.is_ok());
        assert!(t.elapsed() >= Duration::from_millis(190));
        let t = Instant::now();
        assert!(
            b.client
                .write(&set_update(
                    "system/config/domain-name",
                    &json!("lent.example")
                ))
                .await
                .is_ok()
        );
        assert!(t.elapsed() >= Duration::from_millis(190));
        b.end().await;

        // Latence fixe plus gigue : jamais en dessous du délai fixe.
        let b = Bench::new(|c| {
            c.behaviors.latency = Latency {
                fixed: Duration::from_millis(100),
                jitter: Duration::from_millis(100),
                ..Latency::default()
            };
            c.behaviors.seed = 7;
        })
        .await;
        for _ in 0..4 {
            let t = Instant::now();
            assert!(b.client.capabilities().await.is_ok());
            assert!(t.elapsed() >= Duration::from_millis(95));
        }
        b.end().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b02_mutism_injection() {
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![GnmiFailure {
                trigger: GnmiTrigger::Always,
                effect: GnmiEffect::Silent,
                repetition: Repetition::Always,
            }];
        })
        .await;
        let impatient = b
            .client_with(|p| GnmiControlParameters {
                timeout: Duration::from_millis(700),
                ..p
            })
            .await
            .unwrap();
        let t = Instant::now();
        let reading = impatient.read(&get(&["system/config/hostname"])).await;
        assert!(is_timeout(&reading, "get"), "{reading:?}");
        assert!(t.elapsed() >= Duration::from_millis(600));
        let capabilities = impatient.capabilities().await;
        assert!(is_timeout(&capabilities, "capabilities"), "{capabilities:?}");
        let writing = impatient
            .write(&set_update(
                "system/config/domain-name",
                &json!("muet.example"),
            ))
            .await;
        assert!(is_timeout(&writing, "set"), "{writing:?}");
        // La connexion reste ouverte et rien n'a été appliqué.
        assert!(b.sim.open_connections() >= 1);
        assert_eq!(b.data(), data());
        let silenced = b
            .sim
            .log_requests()
            .into_iter()
            .filter(|r| r.decision == SimulatedDecision::Quiet)
            .count();
        assert!(silenced >= 3, "{silenced}");

        // Le mutisme se lève à chaud.
        b.sim.define_failures(vec![]);
        let new = b.client_with(|p| p).await.unwrap();
        assert!(new.read(&get(&["system/config/hostname"])).await.is_ok());
        b.end().await;
    }

    async fn read_hostname(c: &GnmiControlClient) -> Result<GetControlResponse, TestkitError> {
        c.read(&get(&["system/config/hostname"])).await
    }

    fn failure(trigger: GnmiTrigger, effect: GnmiEffect, repetition: Repetition) -> GnmiFailure {
        GnmiFailure {
            trigger,
            effect,
            repetition,
        }
    }

    fn status_effect(code: i32, message: &str) -> GnmiEffect {
        GnmiEffect::Status {
            code,
            message: message.to_string(),
        }
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b03_forced_error_on_path() {
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![failure(
                GnmiTrigger::Path {
                    rpc: Some(RpcGnmi::Get),
                    pattern: "/interfaces/interface[name=eth1]/*".to_string(),
                },
                status_effect(15, "panne-programmee"),
                Repetition::Always,
            )];
        })
        .await;
        // Le chemin visé reçoit le code programmé et le message.
        let (code, message, _) = status(
            b.client
                .read(&get(&["interfaces/interface[name=eth1]/config"]))
                .await,
        );
        assert_eq!(code, 15);
        assert!(message.contains("panne-programmee"), "{message}");
        // Un autre chemin, ou un autre RPC, n'est pas touché.
        assert!(
            b.client
                .read(&get(&["interfaces/interface[name=eth0]/config"]))
                .await
                .is_ok()
        );
        assert!(
            b.client
                .write(&set_update(
                    "interfaces/interface[name=eth1]/config/mtu",
                    &json!(1400)
                ))
                .await
                .is_ok()
        );
        // `*` remplace aussi une valeur de clé entière.
        b.sim.define_failures(vec![failure(
            GnmiTrigger::Path {
                rpc: None,
                pattern: "/interfaces/interface[name=*]/config/mtu".to_string(),
            },
            status_effect(14, "tous-rpc"),
            Repetition::Always,
        )]);
        let prior = b.data();
        let (code, _, _) = status(
            b.client
                .write(&set_update(
                    "interfaces/interface[name=eth0]/config/mtu",
                    &json!(1300),
                ))
                .await,
        );
        assert_eq!(code, 14);
        assert_eq!(b.data(), prior, "un statut forcé n'applique rien");
        let (code, _, _) = status(
            b.client
                .read(&get(&["interfaces/interface[name=eth0]/config/mtu"]))
                .await,
        );
        assert_eq!(code, 14);
        assert!(
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.end().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b05_failures_triggers_and_repetition() {
        let b = Bench::new(|_| {}).await;
        let read = || read_hostname(&b.client);
        // Sur un type de RPC.
        b.sim.define_failures(vec![failure(
            GnmiTrigger::Rpc(RpcGnmi::Set),
            status_effect(14, "sur-set"),
            Repetition::Always,
        )]);
        assert!(read().await.is_ok());
        let (code, _, _) = status(
            b.client
                .write(&set_update("system/config/domain-name", &json!("x.example")))
                .await,
        );
        assert_eq!(code, 14);

        // Après deux RPC normaux, une seule fois : le troisième échoue, le quatrième réussit.
        b.sim.define_failures(vec![failure(
            GnmiTrigger::AfterRequests(2),
            status_effect(14, "troisieme"),
            Repetition::Once,
        )]);
        assert!(read().await.is_ok());
        assert!(read().await.is_ok());
        let (code, message, _) = status(read().await);
        assert_eq!(code, 14, "{message}");
        assert!(read().await.is_ok());
        assert!(read().await.is_ok());

        // Toujours, avec deux pannes : la première de la liste l'emporte.
        b.sim.define_failures(vec![
            failure(
                GnmiTrigger::Always,
                status_effect(14, "premiere"),
                Repetition::Always,
            ),
            failure(
                GnmiTrigger::Always,
                status_effect(9, "seconde"),
                Repetition::Always,
            ),
        ]);
        for _ in 0..2 {
            let (code, _, _) = status(read().await);
            assert_eq!(code, 14);
        }
        // Une panne « une fois » s'épuise dès qu'elle se déclenche, puis la suivante prend le relais.
        b.sim.define_failures(vec![
            failure(
                GnmiTrigger::Always,
                status_effect(14, "premiere"),
                Repetition::Once,
            ),
            failure(
                GnmiTrigger::Always,
                status_effect(9, "seconde"),
                Repetition::Always,
            ),
        ]);
        let (c1, _, _) = status(read().await);
        let (c2, _, _) = status(read().await);
        assert_eq!((c1, c2), (14, 9));
        // Le journal garde le code rendu.
        let latest = b.sim.log_requests().pop().unwrap();
        assert_eq!(
            latest.decision,
            SimulatedDecision::Status {
                code: 9,
                applied_one: false
            }
        );
        // `define_failures` remet à zéro : le compteur de `AfterRequests` repart.
        b.sim.define_failures(vec![failure(
            GnmiTrigger::AfterRequests(1),
            status_effect(14, "deuxieme"),
            Repetition::Once,
        )]);
        assert!(read().await.is_ok());
        let (code, _, _) = status(read().await);
        assert_eq!(code, 14);
        b.end().await;
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-3.4.3-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b06_failures_after_application() {
        let m = "interfaces/interface[name=eth0]/config/mtu";
        // Mensonge volontaire : refus définitif annoncé, changement appliqué.
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![failure(
                GnmiTrigger::Rpc(RpcGnmi::Set),
                GnmiEffect::StatusAfterApplication {
                    code: 3,
                    message: "refuse-mais-applique".to_string(),
                },
                Repetition::Once,
            )];
        })
        .await;
        let (code, message, _) = status(b.client.write(&set_update(m, &json!(1400))).await);
        assert_eq!(code, 3);
        assert!(message.contains("refuse-mais-applique"), "{message}");
        assert_eq!(
            b.data()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1400)
        );
        let entry = entries_set(&b.sim).pop().unwrap();
        assert_eq!(
            entry.decision,
            SimulatedDecision::Status {
                code: 3,
                applied_one: true
            }
        );
        b.end().await;

        // Coupure après application : le client n'a pas de réponse, le magasin a changé.
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![failure(
                GnmiTrigger::Rpc(RpcGnmi::Set),
                GnmiEffect::CutAfterApply,
                Repetition::Once,
            )];
        })
        .await;
        let outcome = b.client.write(&set_update(m, &json!(1400))).await;
        assert!(
            matches!(
                outcome,
                Err(TestkitError::Transport { .. } | TestkitError::Status { .. })
            ),
            "{outcome:?}"
        );
        assert_eq!(
            b.data()["interfaces"]["interface"][0]["config"]["mtu"],
            json!(1400)
        );
        let entry = entries_set(&b.sim).pop().unwrap();
        assert_eq!(entry.decision, SimulatedDecision::Severed { applied_one: true });
        b.end().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b07_failures_outage_and_connection() {
        // Coupure avant tout traitement : rien n'est appliqué.
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![failure(
                GnmiTrigger::Rpc(RpcGnmi::Set),
                GnmiEffect::CutConnection,
                Repetition::Once,
            )];
        })
        .await;
        let outcome = b
            .client
            .write(&set_update(
                "interfaces/interface[name=eth0]/config/mtu",
                &json!(1400),
            ))
            .await;
        assert!(
            matches!(
                outcome,
                Err(TestkitError::Transport { .. } | TestkitError::Status { .. })
            ),
            "{outcome:?}"
        );
        assert_eq!(b.data(), data());
        let entry = entries_set(&b.sim).pop().unwrap();
        assert_eq!(
            entry.decision,
            SimulatedDecision::Severed { applied_one: false }
        );
        b.end().await;

        // Connexion refusée avant la poignée de main TLS, puis rétablie.
        let b = Bench::new(|_| {}).await;
        b.sim.define_failures(vec![failure(
            GnmiTrigger::Always,
            GnmiEffect::RefuseConnection,
            Repetition::Always,
        )]);
        assert!(b.client_with(|p| p).await.is_err());
        b.sim.define_failures(vec![]);
        let c = b.client_with(|p| p).await.unwrap();
        assert!(c.capabilities().await.is_ok());
        b.end().await;

        // Après `n` connexions : la `n+1`-ième est refusée.
        let b = Bench::new(|_| {}).await;
        b.sim.define_failures(vec![failure(
            GnmiTrigger::AfterConnections(2),
            GnmiEffect::RefuseConnection,
            Repetition::Once,
        )]);
        let one = b.client_with(|p| p).await.unwrap();
        assert!(one.capabilities().await.is_ok());
        assert!(b.client_with(|p| p).await.is_err());
        let other = b.client_with(|p| p).await.unwrap();
        assert!(other.capabilities().await.is_ok());
        b.end().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b08_failure_timeout_then_processing() {
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![failure(
                GnmiTrigger::Rpc(RpcGnmi::Get),
                GnmiEffect::Timeout(Duration::from_millis(300)),
                Repetition::Once,
            )];
        })
        .await;
        let t = Instant::now();
        let r = b.client.read(&get(&["system/config/hostname"])).await;
        assert!(
            t.elapsed() >= Duration::from_millis(280),
            "{:?}",
            t.elapsed()
        );
        // Après l'attente, la requête est traitée normalement.
        assert_eq!(
            r.unwrap().notifications[0].updates[0]
                .value
                .to_json()
                .unwrap(),
            json!("sim-1")
        );
        let t = Instant::now();
        assert!(
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        assert!(t.elapsed() < Duration::from_millis(280));
        b.end().await;
    }

    // exigence: BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn b04_quirk_arista() {
        let b = Bench::new(|c| c.quirks.origin_mandatory = true).await;
        let without_origin = GetRequest {
            paths: vec![path(None, "system/config/hostname")],
            ..get(&[])
        };
        let (code, message, _) = status(b.client.read(&without_origin).await);
        assert_eq!(code, 3, "{message}");
        // Origine dans le chemin, ou dans le préfixe : acceptée.
        assert!(
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        let by_prefix = GetRequest {
            path_prefix: Some(prefix_oc()),
            paths: vec![path(None, "system/config/hostname")],
            ..get(&[])
        };
        assert!(b.client.read(&by_prefix).await.is_ok());
        // Même règle pour Set : refusé sans origine, rien n'est appliqué.
        let request = SetRequest {
            updates: vec![UpdateControl {
                path: path(None, "system/config/domain-name"),
                value: jv(&json!("sans-origine.example")),
            }],
            ..SetRequest::default()
        };
        let (code, _, _) = status(b.client.write(&request).await);
        assert_eq!(code, 3);
        assert_eq!(b.data(), data());
        b.end().await;

        // Sans la particularité, l'origine par défaut s'applique.
        let b = Bench::new(|_| {}).await;
        assert!(b.client.read(&without_origin).await.is_ok());
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Subscribe
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-3.5.1.1-MUST-1, gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u01_subscribe_once() {
        let b = Bench::new(|_| {}).await;
        let request = list(
            SubscriptionMode::Once,
            vec![
                sub("system/config/hostname", FlowMode::ChosenByTarget),
                sub(
                    "interfaces/interface[name=eth1]/config",
                    FlowMode::ChosenByTarget,
                ),
            ],
        );
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        assert_eq!(flow.mode(), SubscriptionMode::Once);
        let (notifs, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        // Une notification par abonnement, avec le préfixe de la requête.
        assert_eq!(notifs.len(), 2);
        assert!(notifs.iter().all(|n| n.path_prefix == Some(prefix_oc())));
        assert!(notifs.iter().all(|n| n.timestamp_ns == T0));
        assert_eq!(
            leaves(&notifs[0]),
            BTreeMap::from([("/system/config/hostname".to_string(), json!("sim-1"))])
        );
        // Une mise à jour par feuille sous le chemin (pas un blob par sous-arbre).
        let n1 = &notifs[1];
        assert_eq!(n1.updates.len(), 4);
        for u in &n1.updates {
            let v = u.value.to_json().unwrap();
            assert!(!v.is_object() && !v.is_array(), "{v}");
        }
        let e1 = "/interfaces/interface[name=eth1]/config";
        assert_eq!(
            leaves(n1),
            BTreeMap::from([
                (format!("{e1}/name"), json!("eth1")),
                (format!("{e1}/mtu"), json!(9000)),
                (format!("{e1}/description"), json!("lien-b")),
                (format!("{e1}/enabled"), json!(true)),
            ])
        );
        // Puis le RPC se termine avec le statut OK.
        assert!(matches!(event_item(&mut flow, 5000).await, Occurrence::End));
        // Chaque message du flux est une entrée du journal.
        let log = b.sim.log_requests();
        assert_eq!(
            log
                .iter()
                .filter(|r| r.rpc == RpcGnmi::Subscribe)
                .count(),
            1
        );
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.1-MUST-3, gNMI-spec-3.5.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u02_subscribe_poll() {
        let b = Bench::new(|_| {}).await;
        let request = list(
            SubscriptionMode::Poll,
            vec![sub("system/config/hostname", FlowMode::ChosenByTarget)],
        );
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        assert_eq!(flow.mode(), SubscriptionMode::Poll);
        // Rien tant que le client n'interroge pas.
        assert!(matches!(event_item(&mut flow, 500).await, Occurrence::Timeout));
        flow.query().await.unwrap();
        let (notifs, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        assert_eq!(notifs.len(), 1);
        assert_eq!(
            leaves(&notifs[0]).get("/system/config/hostname"),
            Some(&json!("sim-1"))
        );
        // Le flux reste ouvert ; un changement hors bande se lit au prochain `Poll`.
        assert!(matches!(event_item(&mut flow, 300).await, Occurrence::Timeout));
        b.sim
            .write_out_of_band(&cur_path("system/config/hostname"), json!("sim-2"))
            .unwrap();
        flow.query().await.unwrap();
        let (notifs, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        assert_eq!(
            leaves(&notifs[0]).get("/system/config/hostname"),
            Some(&json!("sim-2"))
        );
        // Chaque message (liste, deux `Poll`) est une entrée du journal.
        assert_eq!(
            b.sim
                .log_requests()
                .iter()
                .filter(|r| r.rpc == RpcGnmi::Subscribe)
                .count(),
            3
        );
        assert_eq!(b.sim.counter_requests(RpcGnmi::Subscribe), 3);
        flow.close().await;
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.1-MUST-2, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u03_stream_sample() {
        let b = Bench::new(|_| {}).await;
        let state_path = "interfaces/interface[name=eth0]/state/oper-status";
        let key = "/interfaces/interface[name=eth0]/state/oper-status";
        let mut a = sub(state_path, FlowMode::Sample);
        a.interval_ns = 50_000_000;
        let request = list(SubscriptionMode::Stream, vec![a.clone()]);
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        assert_eq!(flow.mode(), SubscriptionMode::Stream);
        // État courant, puis `sync_response`, puis des échantillons réguliers.
        let (notifs, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        assert_eq!(notifs.len(), 1);
        assert_eq!(leaves(&notifs[0]).get(key), Some(&json!("UP")));
        for _ in 0..3 {
            match event_item(&mut flow, 5000).await {
                Occurrence::Notification(n) => assert_eq!(leaves(&n).get(key), Some(&json!("UP"))),
                other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
            }
        }
        flow.close().await;

        // `delete_redundant` : rien tant que rien ne change, puis le nouvel état.
        a.delete_redundant = true;
        let request = list(SubscriptionMode::Stream, vec![a.clone()]);
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        let (_, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        assert!(matches!(event_item(&mut flow, 700).await, Occurrence::Timeout));
        let mut new = data();
        new["interfaces"]["interface"][0]["state"]["oper-status"] = json!("DOWN");
        b.sim.replace_data("openconfig", new).unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => assert_eq!(leaves(&n).get(key), Some(&json!("DOWN"))),
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }
        flow.close().await;

        // Battement : même sans changement, une notification revient.
        a.heartbeat_ns = 300_000_000;
        let request = list(SubscriptionMode::Stream, vec![a]);
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        let (_, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        let mut seen = false;
        for _ in 0..3 {
            if let Occurrence::Notification(_) = event_item(&mut flow, 3000).await {
                seen = true;
                break;
            }
        }
        assert!(seen, "aucune notification de battement");
        flow.close().await;
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.2-MUST-2, gNMI-spec-3.4.3-MUST-2, gNMI-spec-3.5.1.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u04_stream_on_change() {
        let b = Bench::new(|_| {}).await;
        let request = list(
            SubscriptionMode::Stream,
            vec![
                sub(
                    "interfaces/interface[name=eth0]/config",
                    FlowMode::OnChange,
                ),
                sub(
                    "interfaces/interface[name=eth1]/config",
                    FlowMode::OnChange,
                ),
            ],
        );
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        let (notifs, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        assert_eq!(notifs.len(), 2);
        let c0 = "/interfaces/interface[name=eth0]/config";
        let c1 = "/interfaces/interface[name=eth1]/config";

        // Un `Set` accepté : une notification pour l'abonnement touché, avec la feuille modifiée.
        b.client
            .write(&set_update(
                "interfaces/interface[name=eth0]/config/mtu",
                &json!(1400),
            ))
            .await
            .unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => {
                assert_eq!(
                    leaves(&n),
                    BTreeMap::from([(format!("{c0}/mtu"), json!(1400))])
                );
                assert!(n.deletions.is_empty());
            }
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }
        // L'autre abonnement n'est pas touché : rien d'autre ne vient.
        assert!(matches!(event_item(&mut flow, 500).await, Occurrence::Timeout));

        // Un `Set` refusé ne produit aucune notification (`3.4.3-MUST-2`).
        let (code, _, _) = status(b.client.write(&set_batch_invalid()).await);
        assert_eq!(code, 3);
        assert!(matches!(event_item(&mut flow, 500).await, Occurrence::Timeout));

        // Une écriture hors bande notifie aussi.
        b.sim
            .write_out_of_band(
                &cur_path("interfaces/interface[name=eth1]/config/description"),
                json!("hors-bande"),
            )
            .unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => assert_eq!(
                leaves(&n),
                BTreeMap::from([(format!("{c1}/description"), json!("hors-bande"))])
            ),
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }

        // Une transaction qui touche les deux abonnements : une notification par abonnement.
        let request = SetRequest {
            updates: vec![
                update("interfaces/interface[name=eth0]/config/mtu", &json!(1410)),
                update("interfaces/interface[name=eth1]/config/mtu", &json!(9100)),
            ],
            ..SetRequest::default()
        };
        b.client.write(&request).await.unwrap();
        let mut views = BTreeMap::new();
        for _ in 0..2 {
            match event_item(&mut flow, 5000).await {
                Occurrence::Notification(n) => views.extend(leaves(&n)),
                other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
            }
        }
        assert_eq!(
            views,
            BTreeMap::from([
                (format!("{c0}/mtu"), json!(1410)),
                (format!("{c1}/mtu"), json!(9100)),
            ])
        );
        assert!(matches!(event_item(&mut flow, 500).await, Occurrence::Timeout));
        flow.close().await;
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.2-MUST-2, gNMI-spec-3.4.6-MUST-1, gNMI-spec-2.7-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u05_on_change_and_deletions() {
        let b = Bench::new(|_| {}).await;
        let request = list(
            SubscriptionMode::Stream,
            vec![sub("interfaces", FlowMode::OnChange)],
        );
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        let (_, end) = initial_state(&mut flow).await;
        assert!(matches!(end, Occurrence::Sync), "{end:?}");

        // Suppression d'une feuille : un chemin dans `deletions`, aucune mise à jour.
        let request = SetRequest {
            deletions: vec![cur_path("interfaces/interface[name=eth1]/config/description")],
            ..SetRequest::default()
        };
        b.client.write(&request).await.unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => {
                assert!(n.updates.is_empty(), "{n:?}");
                let paths: Vec<Vec<String>> = n
                    .deletions
                    .iter()
                    .map(|c| absolute(&n.path_prefix, c))
                    .collect();
                assert_eq!(
                    paths,
                    vec![vec![
                        "interfaces".to_string(),
                        "interface[name=eth1]".to_string(),
                        "config".to_string(),
                        "description".to_string()
                    ]]
                );
            }
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }

        // Suppression d'un nœud : seulement le plus haut chemin supprimé, pas chaque feuille.
        let request = SetRequest {
            deletions: vec![cur_path("interfaces/interface[name=eth0]")],
            ..SetRequest::default()
        };
        b.client.write(&request).await.unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => {
                assert!(n.updates.is_empty(), "{n:?}");
                let paths: Vec<Vec<String>> = n
                    .deletions
                    .iter()
                    .map(|c| absolute(&n.path_prefix, c))
                    .collect();
                assert_eq!(
                    paths,
                    vec![vec![
                        "interfaces".to_string(),
                        "interface[name=eth0]".to_string()
                    ]]
                );
            }
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }
        assert!(matches!(event_item(&mut flow, 500).await, Occurrence::Timeout));
        flow.close().await;
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.2-MUST-3, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u06_subscribe_changes_only() {
        let b = Bench::new(|_| {}).await;
        // STREAM : pas d'état initial, seulement `sync_response`, puis les changements.
        let mut request = list(
            SubscriptionMode::Stream,
            vec![sub("system/config", FlowMode::OnChange)],
        );
        request.changes_only = true;
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        assert!(matches!(event_item(&mut flow, 5000).await, Occurrence::Sync));
        assert!(matches!(event_item(&mut flow, 400).await, Occurrence::Timeout));
        b.client
            .write(&set_update(
                "system/config/domain-name",
                &json!("nouveau.example"),
            ))
            .await
            .unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => assert_eq!(
                leaves(&n),
                BTreeMap::from([(
                    "/system/config/domain-name".to_string(),
                    json!("nouveau.example")
                )])
            ),
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }
        flow.close().await;

        // ONCE : seulement `sync_response`, puis la fin.
        let mut request = list(
            SubscriptionMode::Once,
            vec![sub("system/config", FlowMode::ChosenByTarget)],
        );
        request.changes_only = true;
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        assert!(matches!(event_item(&mut flow, 5000).await, Occurrence::Sync));
        assert!(matches!(event_item(&mut flow, 5000).await, Occurrence::End));
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.3-MUST-1, gNMI-spec-3.5.1.2-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u07_subscribe_path_nonexistent_remains_open() {
        let b = Bench::new(|_| {}).await;
        let request = list(
            SubscriptionMode::Stream,
            vec![sub(
                "interfaces/interface[name=eth5]",
                FlowMode::OnChange,
            )],
        );
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        let (initial_items, end) = initial_state(&mut flow).await;
        // Le RPC n'est pas fermé : la synchronisation arrive quand même, sans valeur.
        assert!(matches!(end, Occurrence::Sync), "{end:?}");
        assert!(initial_items.iter().all(|n| n.updates.is_empty()));
        // Quand le chemin apparaît, la notification arrive.
        b.client
            .write(&set_update(
                "interfaces/interface[name=eth5]/config",
                &json!({"name": "eth5", "mtu": 1500}),
            ))
            .await
            .unwrap();
        match event_item(&mut flow, 5000).await {
            Occurrence::Notification(n) => assert_eq!(
                leaves(&n).get("/interfaces/interface[name=eth5]/config/mtu"),
                Some(&json!(1500))
            ),
            other => assert!(matches!(other, Occurrence::Notification(_)), "{other:?}"),
        }
        flow.close().await;
        b.end().await;
    }

    // exigence: gNMI-spec-3.5.1.1-MUST-3, gNMI-spec-3.5.1.1-MUST-4, gNMI-spec-3.5.1.2-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u08_subscribe_errors() {
        let b = Bench::new(|c| c.subscribe.on_change = false).await;
        // Liste vide.
        let (_, first) = open(&b.client, &list(SubscriptionMode::Stream, Vec::new())).await;
        assert_eq!(code_event(&first), 3, "{first:?}");
        // Intervalle d'échantillonnage sous le minimum du simulateur (10 ms par défaut).
        let mut too_short = sub("system/config/hostname", FlowMode::Sample);
        too_short.interval_ns = 1_000_000;
        let (_, first) = open(
            &b.client,
            &list(SubscriptionMode::Stream, vec![too_short]),
        )
        .await;
        assert_eq!(code_event(&first), 3, "{first:?}");
        // `ON_CHANGE` non pris en charge.
        let (_, first) = open(
            &b.client,
            &list(
                SubscriptionMode::Stream,
                vec![sub("system/config/hostname", FlowMode::OnChange)],
            ),
        )
        .await;
        assert_eq!(code_event(&first), 3, "{first:?}");
        // `Poll` sur un flux qui n'est pas `POLL`.
        let mut request = list(
            SubscriptionMode::Stream,
            vec![sub("system/config/hostname", FlowMode::Sample)],
        );
        request.changes_only = true;
        let (flow, first) = open(&b.client, &request).await;
        assert!(matches!(first, Occurrence::Sync), "{first:?}");
        let mut flow = flow.unwrap();
        let outcome = match flow.query().await {
            Err(e) => Occurrence::Error(e),
            Ok(()) => event_item(&mut flow, 5000).await,
        };
        assert_eq!(code_event(&outcome), 3, "{outcome:?}");
        // Les autres RPC ne sont pas touchés par ces erreurs.
        assert!(b.client.capabilities().await.is_ok());
        b.end().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-3.5.1.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u09_flow_max_and_flows_open() {
        let b = Bench::new(|c| c.limits.flow_max = 2).await;
        let mut request = list(
            SubscriptionMode::Stream,
            vec![sub("system/config/hostname", FlowMode::OnChange)],
        );
        request.changes_only = true;
        let (f1, p1) = open(&b.client, &request).await;
        let (f2, p2) = open(&b.client, &request).await;
        assert!(
            matches!(p1, Occurrence::Sync) && matches!(p2, Occurrence::Sync),
            "{p1:?} {p2:?}"
        );
        assert!(wait(|| b.sim.flows_open() == 2, Duration::from_secs(5)).await);
        // Au-delà de `flow_max` par connexion : RESOURCE_EXHAUSTED.
        let (_, p3) = open(&b.client, &request).await;
        assert_eq!(code_event(&p3), 8, "{p3:?}");
        // Fermer un flux en libère un.
        if let Some(f) = f1 {
            f.close().await;
        }
        assert!(wait(|| b.sim.flows_open() == 1, Duration::from_secs(5)).await);
        let (f4, p4) = open(&b.client, &request).await;
        assert!(matches!(p4, Occurrence::Sync), "{p4:?}");
        if let Some(f) = f2 {
            f.close().await;
        }
        if let Some(f) = f4 {
            f.close().await;
        }
        assert!(wait(|| b.sim.flows_open() == 0, Duration::from_secs(5)).await);
        b.end().await;
    }

    // exigence: BRIEF-BANC-2, gNMI-spec-3.5.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u10_failure_cut_flow_after_n_notifications() {
        let b = Bench::new(|c| {
            c.behaviors.outages = vec![failure(
                GnmiTrigger::Rpc(RpcGnmi::Subscribe),
                GnmiEffect::CutFlowAfter(1),
                Repetition::Always,
            )];
        })
        .await;
        let request = list(
            SubscriptionMode::Once,
            vec![
                sub("system/config/hostname", FlowMode::ChosenByTarget),
                sub("system/config/domain-name", FlowMode::ChosenByTarget),
                sub(
                    "interfaces/interface[name=eth0]/config",
                    FlowMode::ChosenByTarget,
                ),
            ],
        );
        let mut flow = b.client.subscribe_to(&request).await.unwrap();
        // Une notification passe, puis le flux est coupé : une erreur, ni `sync_response` ni fin OK.
        assert!(matches!(event_item(&mut flow, 5000).await, Occurrence::Notification(_)));
        let sequence = event_item(&mut flow, 5000).await;
        assert!(matches!(sequence, Occurrence::Error(_)), "{sequence:?}");
        b.end().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-3.5.1.1-MUST-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u11_flow_closed_by_client() {
        let b = Bench::new(|_| {}).await;
        let mut request = list(
            SubscriptionMode::Stream,
            vec![sub("system/config/hostname", FlowMode::OnChange)],
        );
        request.changes_only = true;
        let (flow, first) = open(&b.client, &request).await;
        assert!(matches!(first, Occurrence::Sync), "{first:?}");
        assert!(wait(|| b.sim.flows_open() == 1, Duration::from_secs(5)).await);
        flow.unwrap().close().await;
        // L'annulation par le client met fin à l'abonnement côté serveur.
        assert!(wait(|| b.sim.flows_open() == 0, Duration::from_secs(5)).await);
        // Fermer le client ferme aussi ses flux.
        let c2 = b.client_with(|p| p).await.unwrap();
        let (_f, first) = open(&c2, &request).await;
        assert!(matches!(first, Occurrence::Sync), "{first:?}");
        assert!(wait(|| b.sim.flows_open() == 1, Duration::from_secs(5)).await);
        c2.close().await;
        assert!(wait(|| b.sim.flows_open() == 0, Duration::from_secs(5)).await);
        b.end().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-3.5.1.1-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn u12_flow_queue_bounded_in_bytes() {
        let b = Bench::new(|c| c.limits.queue_flow_bytes_max = 64).await;
        // Les notifications de cet abonnement pèsent bien plus de 64 octets : le flux se termine
        // par RESOURCE_EXHAUSTED au lieu de grossir sans fin.
        let request = list(
            SubscriptionMode::Once,
            vec![sub("interfaces", FlowMode::ChosenByTarget)],
        );
        let (flow, first) = open(&b.client, &request).await;
        let mut last = first;
        if let Some(mut f) = flow {
            for _ in 0..16 {
                if matches!(last, Occurrence::Error(_) | Occurrence::End | Occurrence::Timeout) {
                    break;
                }
                last = event_item(&mut f, 5000).await;
            }
        }
        assert_eq!(code_event(&last), 8, "{last:?}");
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Journal des requêtes
    // ------------------------------------------------------------------------------------

    // exigence: BRIEF-SIG-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j01_log_exact_bytes() {
        let b = Bench::new(|_| {}).await;
        // Octets fabriqués à la main : `update` avant `delete` (ordre que personne ne ré-encode
        // ainsi) et un champ inconnu à la fin. Seul un codec brut les garde tels quels.
        let mut raw = problem_len(
            4,
            &problem_update(
                &problem_path("openconfig", &["system", "config", "hostname"]),
                "\"nouveau\"",
            ),
        );
        raw.extend(problem_len(
            2,
            &problem_path("openconfig", &["system", "config", "domain-name"]),
        ));
        raw.extend([0x78, 0x01]);
        let response = b.client.call_bytes(RpcGnmi::Set, &raw).await.unwrap();
        assert!(!response.is_empty());

        let log = b.sim.log_requests();
        assert_eq!(log.len(), 1);
        let e = &log[0];
        assert_eq!(e.bytes, raw);
        assert_eq!(e.rpc, RpcGnmi::Set);
        assert_eq!(e.number_value, 1);
        assert!(e.connection >= 1);
        assert!(e.authenticated);
        assert_eq!(e.user, None);
        assert_eq!(e.decision, SimulatedDecision::Processed);
        assert!((e.received_to_ns - now_ns()).abs() < 60_000_000_000);

        // Le même décodeur est utilisé partout : ce que le journal relit est ce qui a été appliqué.
        let expected = SetRequest {
            path_prefix: None,
            deletions: vec![cur_path("system/config/domain-name")],
            replacements: vec![],
            updates: vec![UpdateControl {
                path: cur_path("system/config/hostname"),
                value: ControlValue::JsonIetf(b"\"nouveau\"".to_vec()),
            }],
        };
        assert_eq!(e.request_set().unwrap(), Some(expected.clone()));
        assert_eq!(decode_set_request(&raw).unwrap(), expected);
        assert_eq!(e.request_get().unwrap(), None);
        let after = b.data();
        assert_eq!(after["system"]["config"]["hostname"], json!("nouveau"));
        assert!(after["system"]["config"].get("domain-name").is_none());
        b.end().await;
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j02_log_plan_equal_request() {
        let b = Bench::new(|_| {}).await;
        let request = SetRequest {
            path_prefix: Some(ControlPrefix {
                origin: Some("openconfig".to_string()),
                target: None,
                elements: elements("interfaces"),
            }),
            deletions: vec![path(None, "interface[name=eth1]/config/description")],
            replacements: vec![UpdateControl {
                path: path(None, "interface[name=eth0]/config"),
                value: jv(&json!({"name": "eth0", "mtu": 1300})),
            }],
            updates: vec![UpdateControl {
                path: path(None, "interface[name=eth0]/config/description"),
                value: jv(&json!("décrit")),
            }],
        };
        b.client.write(&request).await.unwrap();
        let entry = entries_set(&b.sim).pop().unwrap();
        // La requête relue est celle qui a été envoyée, et le plan en dit autant.
        assert_eq!(entry.request_set().unwrap(), Some(request.clone()));
        let abs = |text: &str| cur_path(&format!("interfaces/{text}")).to_string();
        let plan = request.describe();
        let lines: Vec<&str> = plan.lines().collect();
        assert_eq!(
            lines,
            vec![
                format!("delete {}", abs("interface[name=eth1]/config/description")),
                format!(
                    "replace {} {{\"mtu\":1300,\"name\":\"eth0\"}}",
                    abs("interface[name=eth0]/config")
                ),
                format!(
                    "update {} \"décrit\"",
                    abs("interface[name=eth0]/config/description")
                ),
            ]
        );
        // Une valeur qui n'est pas du JSON est écrite `<bytes N>`.
        let corrupted_entry = SetRequest {
            updates: vec![UpdateControl {
                path: cur_path("system/config/hostname"),
                value: ControlValue::JsonIetf(b"{pas du json".to_vec()),
            }],
            ..SetRequest::default()
        };
        assert!(corrupted_entry.describe().contains("<octets 12>"));
        b.end().await;
    }

    // exigence: BRIEF-SEC-5, BRIEF-SEC-1, gNMI-spec-3.1-MUST-3
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j03_log_without_secret() {
        let b = Bench::new(|c| c.authentication = identifiers()).await;
        let alice = b.client_alice().await;
        alice
            .write(&set_update(
                "system/config/domain-name",
                &json!("journal.example"),
            ))
            .await
            .unwrap();
        // Un appel refusé est journalisé comme tel.
        let (code, _, _) = status(b.client.capabilities().await);
        assert_eq!(code, 16);

        let log = b.sim.log_requests();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].user.as_deref(), Some("alice"));
        assert!(log[0].authenticated);
        assert!(!log[1].authenticated);
        assert_eq!(
            log[1].decision,
            SimulatedDecision::Status {
                code: 16,
                applied_one: false
            }
        );
        // Aucun mot de passe nulle part : ni dans les octets, ni dans le `Debug`.
        for e in &log {
            assert!(!format!("{e:?}").contains(PWD));
            assert!(!String::from_utf8_lossy(&e.bytes).contains(PWD));
        }
        // `Debug` d'une entrée ne montre que la taille : pas la configuration envoyée.
        assert!(!format!("{:?}", log[0]).contains("journal.example"));
        assert!(format!("{:?}", log[0]).contains("octets"));
        b.end().await;
    }

    // exigence: BRIEF-SIG-1, BRIEF-BANC-2
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j04_log_clear_and_counters() {
        let b = Bench::new(|_| {}).await;
        for _ in 0..2 {
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .unwrap();
        }
        b.client
            .write(&set_update("system/config/domain-name", &json!("a.example")))
            .await
            .unwrap();
        let log = b.sim.log_requests();
        let number_list: Vec<u64> = log.iter().map(|e| e.number_value).collect();
        assert_eq!(number_list, vec![1, 2, 3]);
        assert_eq!(log[0].rpc, RpcGnmi::Get);
        assert_eq!(
            log[0].request_get().unwrap().map(|d| d.paths.len()),
            Some(1)
        );
        assert_eq!(log[0].request_set().unwrap(), None);

        // Vider ne remet pas la numérotation à zéro ni les compteurs.
        b.sim.clear_log();
        assert!(b.sim.log_requests().is_empty());
        b.client
            .read(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        let after = b.sim.log_requests();
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].number_value, 4);
        assert_eq!(b.sim.counter_requests(RpcGnmi::Get), 3);
        assert_eq!(b.sim.counter_requests(RpcGnmi::Set), 1);
        assert_eq!(b.sim.counter_requests(RpcGnmi::Capabilities), 0);
        b.end().await;

        // Journal désactivé : rien n'est gardé, les compteurs comptent quand même.
        let b = Bench::new(|c| c.write_log = false).await;
        b.client
            .read(&get(&["system/config/hostname"]))
            .await
            .unwrap();
        assert!(b.sim.log_requests().is_empty());
        assert_eq!(b.sim.counter_requests(RpcGnmi::Get), 1);
        b.end().await;
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-7
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn j05_log_bounded_in_bytes() {
        let b = Bench::new(|c| c.limits.log_max_bytes = 4096).await;
        let long = "d".repeat(500);
        for _ in 0..30 {
            b.client
                .write(&set_update("system/config/domain-name", &json!(long)))
                .await
                .unwrap();
        }
        let log = b.sim.log_requests();
        let total: usize = log.iter().map(|e| e.bytes.len()).sum();
        assert!(total <= 4096, "{total} octets gardés");
        // Les plus anciennes sont oubliées, les plus récentes gardées, dans l'ordre.
        assert!(log.len() < 30);
        assert!(!log.is_empty());
        assert_eq!(log.last().map(|e| e.number_value), Some(30));
        assert!(log[0].number_value > 1);
        assert!(log.windows(2).all(|w| w[1].number_value == w[0].number_value + 1));
        b.end().await;
    }

    // ------------------------------------------------------------------------------------
    // Limites et configuration
    // ------------------------------------------------------------------------------------

    // exigence: BRIEF-TEST-7, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l01_request_limits() {
        let b = Bench::new(|c| {
            c.limits.message_max = 2048;
            c.limits.max_paths = 3;
            c.limits.json_max_depth = 8;
        })
        .await;
        let prior = b.data();
        // Trop d'opérations dans un Set.
        let m = "interfaces/interface[name=eth0]/config/mtu";
        let request = SetRequest {
            updates: vec![update(m, &json!(1400)); 4],
            ..SetRequest::default()
        };
        let (code, _, _) = status(b.client.write(&request).await);
        assert_eq!(code, 3);
        assert_eq!(b.data(), prior);
        // Valeur JSON trop profonde.
        let mut deep_nested = json!(1);
        for _ in 0..20 {
            deep_nested = json!({"a": deep_nested});
        }
        let (code, _, _) = status(
            b.client
                .write(&set_update(
                    "interfaces/interface[name=eth0]/config",
                    &deep_nested,
                ))
                .await,
        );
        assert!([3, 8].contains(&code), "{code}");
        assert_eq!(b.data(), prior);
        // Message plus gros que `message_max` : refusé avant décodage, sans effet.
        let bulk = problem_len(
            4,
            &problem_update(
                &problem_path("openconfig", &["system", "config", "domain-name"]),
                &format!("\"{}\"", "g".repeat(5000)),
            ),
        );
        let (code, _, _) = status(b.client.call_bytes(RpcGnmi::Set, &bulk).await);
        assert!([3, 8].contains(&code), "{code}");
        assert_eq!(b.data(), prior);
        // Un octet de moins que la limite ne gêne rien, le simulateur répond toujours.
        assert!(
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.end().await;
    }

    // exigence: BRIEF-TEST-7, gNMI-spec-2.5-MUST-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l02_corrupted_bytes_do_not_crash() {
        let b = Bench::new(|_| {}).await;
        let corrupted_items: [&[u8]; 4] = [
            &[
                0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
            ],
            &[0x0a, 0x7f, 0x01],
            &[0x22, 0x05, 0x01],
            b"pas du protobuf du tout \x00\x01\x02",
        ];
        for bytes in corrupted_items {
            for rpc in [RpcGnmi::Get, RpcGnmi::Set] {
                let r = b.client.call_bytes(rpc, bytes).await;
                // Soit une erreur d'argument, soit (champ inconnu) une réponse vide : jamais de panique.
                if let Err(e) = &r {
                    assert!(matches!(e, TestkitError::Status { .. }), "{rpc:?} {e:?}");
                }
            }
        }
        assert_eq!(b.data(), data());
        // Le simulateur répond toujours après ces essais.
        assert!(
            b.client
                .read(&get(&["system/config/hostname"]))
                .await
                .is_ok()
        );
        b.end().await;
    }

    // exigence: BRIEF-TEST-7, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn l03_connections_max_and_inactivity() {
        let b = Bench::new(|c| c.limits.max_connections = 2).await;
        // Le client du banc est la première connexion ; une deuxième passe, la troisième est fermée.
        let two = b.client_with(|p| p).await.unwrap();
        assert!(two.capabilities().await.is_ok());
        assert!(wait(|| b.sim.open_connections() == 2, Duration::from_secs(5)).await);
        let three = b.client_with(|p| p).await;
        let accepted = match three {
            Err(_) => false,
            Ok(c) => c.capabilities().await.is_ok(),
        };
        assert!(!accepted, "une 3e connexion a été acceptée");
        two.close().await;
        assert!(wait(|| b.sim.open_connections() == 1, Duration::from_secs(5)).await);
        let after = b.client_with(|p| p).await.unwrap();
        assert!(after.capabilities().await.is_ok());
        b.end().await;

        // Une connexion sans flux ouvert et sans activité est fermée.
        let b = Bench::new(|c| c.limits.inactivity_timeout = Duration::from_millis(500)).await;
        assert!(wait(|| b.sim.open_connections() == 0, Duration::from_secs(10)).await);
        b.end().await;
    }

    fn config_k() -> ConfigGnmiSimulator {
        config_base(&fixture())
    }

    // exigence: BRIEF-SEC-1, BRIEF-TEST-7
    #[test]
    fn k01_verify_configuration() {
        assert!(config_k().verify().is_ok());

        // Écoute hors loopback : refusée, sauf autorisation explicite.
        let mut c = config_k();
        c.listen = "192.0.2.10:0".parse().unwrap();
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Configuration { .. })
        ));
        c.authorize_listen_outside_loopback = true;
        assert!(c.verify().is_ok());
        let mut c = config_k();
        c.listen = "[::1]:0".parse().unwrap();
        assert!(c.verify().is_ok());

        // Incohérences.
        let mut c = config_k();
        c.encodings.clear();
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Configuration { .. })
        ));
        let mut c = config_k();
        c.limits.message_max = 0;
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Configuration { .. })
        ));
        let mut c = config_k();
        c.limits.tls_handshake_timeout = Duration::ZERO;
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Configuration { .. })
        ));
        let mut c = config_k();
        c.schemas.get_mut("openconfig").unwrap().lists[0]
            .keys
            .clear();
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Configuration { .. })
        ));
        let mut c = config_k();
        c.behaviors.outages = vec![failure(
            GnmiTrigger::Path {
                rpc: None,
                pattern: "/interfaces/interface[name=".to_string(),
            },
            status_effect(14, "x"),
            Repetition::Always,
        )];
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Configuration { .. })
        ));

        // Certificat ou clé illisible.
        let mut c = config_k();
        c.tls.chain_pem = "ceci n'est pas un PEM".to_string();
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Tls { .. } | TestkitError::Configuration { .. })
        ));
        let mut c = config_k();
        c.tls.private_key_pem = SecretGnmi::new("pas une clé");
        assert!(matches!(
            c.verify(),
            Err(TestkitError::Tls { .. } | TestkitError::Configuration { .. })
        ));
    }

    // exigence: BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn k02_listen_loopback_default() {
        // Port choisi par le système, sur loopback.
        let b = Bench::new(|_| {}).await;
        assert!(b.sim.address().ip().is_loopback());
        assert_ne!(b.sim.address().port(), 0);
        assert_eq!(b.sim.name(), "sim-test");

        // Une adresse qui n'est pas du loopback ne démarre pas.
        let mut c = config_k();
        c.listen = "192.0.2.10:0".parse().unwrap();
        let denial = GnmiSimulator::start(c).await;
        assert!(matches!(denial, Err(TestkitError::Configuration { .. })));

        // Port déjà pris : erreur d'écoute.
        let mut c = config_k();
        c.listen = b.sim.address();
        let taken = GnmiSimulator::start(c).await;
        assert!(matches!(taken, Err(TestkitError::Listen { .. })));
        // Une configuration invalide n'ouvre rien.
        let mut c = config_k();
        c.encodings.clear();
        assert!(GnmiSimulator::start(c).await.is_err());
        b.end().await;
    }

    // exigence: gNMI-spec-2.7-MUST-2, BRIEF-SEC-1
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn k03_stop_closed_listen_and_connections() {
        let b = Bench::new(|_| {}).await;
        let address = b.sim.address();
        let Bench { sim, client, .. } = b;
        assert!(client.capabilities().await.is_ok());
        sim.stop().await;
        // Plus d'écoute : la connexion TCP échoue, et le client existant n'obtient plus de réponse.
        let tcp = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(address)).await;
        assert!(matches!(tcp, Ok(Err(_))), "{tcp:?}");
        assert!(client.capabilities().await.is_err());
    }

    // ------------------------------------------------------------------------------------
    // Chemins, valeurs et protobuf : fonctions publiques
    // ------------------------------------------------------------------------------------

    // exigence: gNMI-spec-2.2.2-MUST-1, BRIEF-TEST-7
    #[test]
    fn p01_path_parse() {
        let c = ControlPath::parse("/interfaces/interface[name=eth1]/config").unwrap();
        assert_eq!(c.origin, None);
        assert_eq!(
            c.elements,
            elements("interfaces/interface[name=eth1]/config")
        );
        let c = ControlPath::parse("openconfig:/system/config").unwrap();
        assert_eq!(c.origin.as_deref(), Some("openconfig"));
        assert_eq!(c.elements.len(), 2);
        // La racine est une liste vide ; les jokers sont des éléments.
        assert!(ControlPath::parse("/").unwrap().elements.is_empty());
        let c = ControlPath::parse("/a/*/.../b").unwrap();
        let names: Vec<&str> = c.elements.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, vec!["a", "*", "...", "b"]);
        // Échappements dans une valeur de clé.
        let c = ControlPath::parse("/a[k=x\\]y\\/z\\\\w]").unwrap();
        assert_eq!(
            c.elements[0].keys.get("k").map(String::as_str),
            Some("x]y/z\\w")
        );
        // Aller-retour avec `Display`.
        assert_eq!(ControlPath::parse(&c.to_string()).unwrap(), c);
        // Textes non analysables : erreur typée, pas de panique.
        for bad in ["/a[b=c", "/a//b", "/a\\"] {
            let r = ControlPath::parse(bad);
            assert!(
                matches!(r, Err(TestkitError::Protocol { .. })),
                "{bad} : {r:?}"
            );
        }
    }

    // exigence: gNMI-spec-2.3.1-MUST-1, gNMI-spec-2.2.3-MUST-2
    #[test]
    fn p02_value_to_json() {
        assert_eq!(
            jv(&json!({"a": [1, 2]})).to_json().unwrap(),
            json!({"a": [1, 2]})
        );
        assert_eq!(
            ControlValue::Json(b"[true]".to_vec())
                .to_json()
                .unwrap(),
            json!([true])
        );
        assert_eq!(
            ControlValue::Text("t".to_string()).to_json().unwrap(),
            json!("t")
        );
        assert_eq!(
            ControlValue::Boolean(true).to_json().unwrap(),
            json!(true)
        );
        // Les entiers de 64 bits sont des chaînes décimales (RFC 7951, 6.1).
        assert_eq!(ControlValue::Integer(-5).to_json().unwrap(), json!("-5"));
        assert_eq!(
            ControlValue::UnsignedInteger(u64::MAX)
                .to_json()
                .unwrap(),
            json!("18446744073709551615")
        );
        for corrupted_entry in [
            ControlValue::JsonIetf(b"{pas du json".to_vec()),
            ControlValue::Json(Vec::new()),
        ] {
            assert!(matches!(
                corrupted_entry.to_json(),
                Err(TestkitError::Protocol { .. })
            ));
        }
    }

    // exigence: BRIEF-TEST-7, BRIEF-SIG-1
    #[test]
    fn p03_decoder_and_encoder_set() {
        let raw = problem_len(
            4,
            &problem_update(
                &problem_path("openconfig", &["system", "config", "hostname"]),
                "\"x\"",
            ),
        );
        let d = decode_set_request(&raw).unwrap();
        assert_eq!(d.updates.len(), 1);
        assert!(d.deletions.is_empty() && d.replacements.is_empty());
        assert_eq!(d.path_prefix, None);
        assert!(!d.is_empty());
        // L'encodeur est l'inverse du décodeur.
        let bytes = encode_set_request(&d).unwrap();
        assert_eq!(decode_set_request(&bytes).unwrap(), d);
        // Entrée vide : requête vide ; entrée illisible : erreur typée.
        assert!(decode_set_request(&[]).unwrap().is_empty());
        for bad in [&[0x0a, 0x7f][..], &[0xff, 0xff, 0xff][..], b"\x22\x05\x01"] {
            assert!(matches!(
                decode_set_request(bad),
                Err(TestkitError::Protocol { .. })
            ));
        }
    }

    fn strategy_name() -> impl Strategy<Value = String> {
        "[a-z][a-z0-9-]{0,7}"
    }

    fn element_strategy() -> impl Strategy<Value = ControlItem> {
        (
            strategy_name(),
            proptest::collection::btree_map(
                strategy_name(),
                "[a-zA-Z0-9 =/\\]\\[\\\\._:-]{1,8}",
                0..3,
            ),
        )
            .prop_map(|(name, keys)| ControlItem { name, keys })
    }

    fn strategy_path() -> impl Strategy<Value = ControlPath> {
        (
            proptest::option::of(Just("openconfig".to_string())),
            proptest::collection::vec(element_strategy(), 0..4),
        )
            .prop_map(|(origin, elements)| ControlPath { origin, elements })
    }

    fn value_strategy() -> impl Strategy<Value = ControlValue> {
        prop_oneof![
            any::<i32>().prop_map(|n| ControlValue::json_ietf(&json!(n))),
            "[a-z]{0,6}".prop_map(|t| ControlValue::Json(
                serde_json::to_vec(&json!(t)).unwrap_or_default()
            )),
            "[a-z]{0,6}".prop_map(ControlValue::Text),
            any::<i64>().prop_map(ControlValue::Integer),
            any::<u64>().prop_map(ControlValue::UnsignedInteger),
            any::<bool>().prop_map(ControlValue::Boolean),
        ]
    }

    fn update_strategy() -> impl Strategy<Value = UpdateControl> {
        (strategy_path(), value_strategy())
            .prop_map(|(path, value)| UpdateControl { path, value })
    }

    fn request_set_strategy() -> impl Strategy<Value = SetRequest> {
        (
            proptest::option::of((
                proptest::option::of(Just("openconfig".to_string())),
                proptest::option::of("[a-z]{1,5}"),
                proptest::collection::vec(element_strategy(), 0..3),
            )),
            proptest::collection::vec(strategy_path(), 0..3),
            proptest::collection::vec(update_strategy(), 0..3),
            proptest::collection::vec(update_strategy(), 0..3),
        )
            .prop_map(
                |(path_prefix, deletions, replacements, updates)| SetRequest {
                    path_prefix: path_prefix.map(|(origin, target, elements)| ControlPrefix {
                        origin,
                        target,
                        elements,
                    }),
                    deletions,
                    replacements,
                    updates,
                },
            )
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 64,
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        // exigence: BRIEF-TEST-7, gNMI-spec-2.2.2-MUST-1
        #[test]
        fn pp01_analyser_ne_panique_jamais(text in ".*") {
            let r = ControlPath::parse(&text);
            let conformant = r.is_ok() || matches!(r, Err(TestkitError::Protocol { .. }));
            prop_assert!(conformant);
        }

        // exigence: BRIEF-TEST-7, BRIEF-SIG-1
        #[test]
        fn pp02_decodeur_ne_panique_jamais(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let r = decode_set_request(&bytes);
            let conformant = r.is_ok() || matches!(r, Err(TestkitError::Protocol { .. }));
            prop_assert!(conformant);
        }

        // exigence: gNMI-spec-2.2.2-MUST-1
        #[test]
        fn pp03_chemin_affiche_puis_analyse(c in strategy_path()) {
            let reread = ControlPath::parse(&c.to_string());
            prop_assert_eq!(reread.ok(), Some(c));
        }

        // exigence: BRIEF-SIG-1, BRIEF-TEST-7
        #[test]
        fn pp04_set_encode_puis_decode(d in request_set_strategy()) {
            let bytes = encode_set_request(&d);
            prop_assert!(bytes.is_ok());
            let reread = decode_set_request(&bytes.unwrap_or_default());
            prop_assert_eq!(reread.ok(), Some(d));
        }

        // exigence: BRIEF-SIG-1, gNMI-spec-3.4-MUST-1
        #[test]
        fn pp05_decrire_une_ligne_par_operation(d in request_set_strategy()) {
            let plan = d.describe();
            let lines: Vec<&str> = plan.lines().collect();
            prop_assert_eq!(
                lines.len(),
                d.deletions.len() + d.replacements.len() + d.updates.len()
            );
            // Ordre d'application : delete, puis replace, puis update.
            let kinds: Vec<&str> = lines
                .iter()
                .map(|l| l.split(' ').next().unwrap_or(""))
                .collect();
            let mut expected_all = vec!["delete"; d.deletions.len()];
            expected_all.extend(vec!["replace"; d.replacements.len()]);
            expected_all.extend(vec!["update"; d.updates.len()]);
            prop_assert_eq!(kinds, expected_all);
        }
    }
}
