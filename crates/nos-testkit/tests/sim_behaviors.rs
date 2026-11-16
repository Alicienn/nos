//! Tests d'acceptation (WP016T) : réglages du simulateur (latence, pannes, particularités,
//! générateur de configuration) et effets observés par SSH sur un simulateur réel.
//!
//! Le client SSH ci-dessous est volontairement brut : sous-système `netconf`, trames `]]>]]>`
//! découpées par le test, sans `client_netconf` (WP017). Les identifiants sont générés à
//! l'exécution.

use std::collections::HashSet;
use std::error::Error;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_testkit::sim_behaviors::{
    Random, Behaviors, Trigger, Effect, BehaviorsError, FailuresState, ConfigGenerator,
    Latency, Failure, Quirks, Repetition,
};
use nos_testkit::sim_netconf::{
    Authentication, ConfigSimulator, SimulatorHandle, Simulator, VersionBase,
};
use nos_testkit::sim_store::{
    Datastore, SimulatedStore, NS_NETCONF_BASE, NodeXml, OperationDefault, ErrorOption, TagError,
};
use proptest::prelude::*;
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, client};

type Res<T> = Result<T, Box<dyn Error>>;

const NS: &str = "urn:nosopensource:testkit:exemple";
const NS_SYNTHETIC: &str = "urn:nosopensource:testkit:synthetique";
const BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";
const HELLO_CLIENT: &str = "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";

// ---------------------------------------------------------------- aides générales

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn random_hex_value() -> String {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let mut h = RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(nanos);
    format!("{:016x}", h.finish())
}

#[derive(Clone)]
struct Id {
    user: String,
    password: String,
}

fn identifiers() -> Id {
    Id {
        user: format!("u{}", random_hex_value()),
        password: format!("m{}{}", random_hex_value(), random_hex_value()),
    }
}

fn failure(trigger: Trigger, effect: Effect, repetition: Repetition) -> Failure {
    Failure {
        trigger,
        effect,
        repetition,
    }
}

fn behaviors_with(outages: Vec<Failure>) -> Behaviors {
    Behaviors {
        outages,
        ..Behaviors::default()
    }
}

fn config_initial() -> Res<NodeXml> {
    let text = format!(
        "<data xmlns=\"{NS_NETCONF_BASE}\"><systeme xmlns=\"{NS}\"><nom>initial</nom></systeme></data>"
    );
    Ok(NodeXml::parse(&text)?)
}

fn system_content(value: &str) -> String {
    format!("<systeme xmlns=\"{NS}\"><nom>{value}</nom></systeme>")
}

fn edit_config(target: &str, value: &str) -> String {
    format!(
        "<edit-config><target><{target}/></target><config>{}</config></edit-config>",
        system_content(value)
    )
}

fn system_name(data: &NodeXml) -> Option<String> {
    data.child(Some(NS), "systeme")?
        .child(Some(NS), "nom")?
        .text
        .clone()
}

fn configuration(name: &str, id: &Id, behaviors: Behaviors) -> Res<ConfigSimulator> {
    let mut config = ConfigSimulator::new_value(
        name,
        Authentication::Password {
            user: id.user.clone(),
            password: id.password.clone(),
        },
    );
    config.config_initial = Some(Arc::new(config_initial()?));
    config.behaviors = behaviors;
    Ok(config)
}

async fn start(behaviors: Behaviors) -> Res<(SimulatorHandle, Id)> {
    let id = identifiers();
    let config = configuration("sim-test", &id, behaviors)?;
    let sim = Simulator::start(config).await?;
    Ok((sim, id))
}

async fn wait_sessions(sim: &SimulatorHandle, expected: usize) -> bool {
    let limit = Instant::now() + Duration::from_secs(3);
    while Instant::now() < limit {
        if sim.sessions_open() == expected {
            return true;
        }
        tokio::time::sleep(ms(25)).await;
    }
    sim.sessions_open() == expected
}

// ---------------------------------------------------------------- réponses XML

fn parse(text: &str) -> Res<NodeXml> {
    Ok(NodeXml::parse(text)?)
}

fn identifier_message(response: &NodeXml) -> Option<&str> {
    response
        .attributes
        .iter()
        .find(|a| a.name == "message-id")
        .map(|a| a.value.as_str())
}

fn is_ok(response: &NodeXml) -> bool {
    response.name == "rpc-reply"
        && response.namespace_names.as_deref() == Some(NS_NETCONF_BASE)
        && response.child(Some(NS_NETCONF_BASE), "ok").is_some()
}

fn data(response: &NodeXml) -> Option<&NodeXml> {
    response.child(Some(NS_NETCONF_BASE), "data")
}

fn error(response: &NodeXml) -> Option<&NodeXml> {
    response.child(Some(NS_NETCONF_BASE), "rpc-error")
}

fn field<'a>(node: &'a NodeXml, name: &str) -> Option<&'a str> {
    node.child(Some(NS_NETCONF_BASE), name)?.text.as_deref()
}

fn verify_error(response: &NodeXml, tag: &str, message: &str, identifier: &str) -> Res<()> {
    assert_eq!(response.name, "rpc-reply");
    assert_eq!(identifier_message(response), Some(identifier));
    let e = error(response).ok_or("<rpc-error> attendue")?;
    assert_eq!(field(e, "error-type"), Some("protocol"));
    assert_eq!(field(e, "error-tag"), Some(tag));
    assert_eq!(field(e, "error-severity"), Some("error"));
    assert_eq!(field(e, "error-message"), Some(message));
    assert!(data(response).is_none() && !is_ok(response));
    Ok(())
}

// ---------------------------------------------------------------- client SSH brut

struct Host;

impl client::Handler for Host {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Debug)]
enum Read {
    Message(String),
    Closed,
    Silence,
}

struct Ssh {
    _handle: client::Handle<Host>,
    channel: Channel<client::Msg>,
    buffer: Vec<u8>,
    counter: u32,
}

fn extract(buffer: &mut Vec<u8>) -> Option<String> {
    let brand = b"]]>]]>";
    let position = buffer.windows(brand.len()).position(|f| f == brand)?;
    let remains = buffer.split_off(position + brand.len());
    let mut message = std::mem::replace(buffer, remains);
    message.truncate(position);
    Some(String::from_utf8_lossy(&message).into_owned())
}

impl Ssh {
    async fn connect_internal(address: SocketAddr, id: &Id) -> Res<Ssh> {
        let config = Arc::new(client::Config::default());
        let mut handle = client::connect(config, address, Host).await?;
        let auth = handle
            .authenticate_password(id.user.clone(), id.password.clone())
            .await?;
        if !auth.success() {
            return Err("authentification refusée".into());
        }
        let channel = handle.channel_open_session().await?;
        channel.request_subsystem(true, "netconf").await?;
        Ok(Ssh {
            _handle: handle,
            channel,
            buffer: Vec::new(),
            counter: 0,
        })
    }

    async fn connect(address: SocketAddr, id: &Id) -> Res<Ssh> {
        match tokio::time::timeout(
            Duration::from_secs(20),
            Self::connect_internal(address, id),
        )
        .await
        {
            Ok(outcome) => outcome,
            Err(_) => Err("délai de connexion SSH dépassé".into()),
        }
    }

    async fn send(&mut self, message: &str) -> Res<()> {
        let mut bytes = message.as_bytes().to_vec();
        bytes.extend_from_slice(b"]]>]]>");
        self.channel.data(&bytes[..]).await?;
        Ok(())
    }

    async fn read(&mut self, timeout: Duration) -> Read {
        let limit = Instant::now() + timeout;
        loop {
            if let Some(message) = extract(&mut self.buffer) {
                return Read::Message(message);
            }
            let remains = limit.saturating_duration_since(Instant::now());
            match tokio::time::timeout(remains, self.channel.wait()).await {
                Err(_) => return Read::Silence,
                Ok(None) => return Read::Closed,
                Ok(Some(ChannelMsg::Data { data })) => self.buffer.extend_from_slice(&data),
                Ok(Some(
                    ChannelMsg::Eof
                    | ChannelMsg::Close
                    | ChannelMsg::Failure
                    | ChannelMsg::OpenFailure(_),
                )) => return Read::Closed,
                Ok(Some(_)) => {}
            }
        }
    }

    /// Lit le `<hello>` du serveur, envoie celui du client (base 1.0 seulement) et renvoie
    /// le texte du `<hello>` du serveur.
    async fn hello(&mut self) -> Res<String> {
        let server = wait(
            self.read(Duration::from_secs(10)).await,
            "<hello> du serveur",
        )?;
        self.send(HELLO_CLIENT).await?;
        Ok(server)
    }

    /// Ouvre une session complète (SSH, sous-système, échange des `<hello>`).
    async fn open(address: SocketAddr, id: &Id) -> Res<Ssh> {
        let mut ssh = Self::connect(address, id).await?;
        ssh.hello().await?;
        Ok(ssh)
    }

    /// Envoie un `<rpc>` et renvoie son `message-id`.
    async fn send_rpc(&mut self, body: &str) -> Res<String> {
        self.counter += 1;
        let identifier = self.counter.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{identifier}\">{body}</rpc>");
        self.send(&message).await?;
        Ok(identifier)
    }

    async fn rpc(&mut self, body: &str, timeout: Duration) -> Res<(String, Read)> {
        let identifier = self.send_rpc(body).await?;
        Ok((identifier, self.read(timeout).await))
    }

    /// Envoie un `<rpc>` et exige une réponse analysée, dans un délai de 10 s.
    async fn rpc_response(&mut self, body: &str) -> Res<(String, NodeXml)> {
        let (identifier, reading) = self.rpc(body, Duration::from_secs(10)).await?;
        let text = wait(reading, body)?;
        Ok((identifier, parse(&text)?))
    }
}

fn wait(reading: Read, context: &str) -> Res<String> {
    match reading {
        Read::Message(m) => Ok(m),
        Read::Closed => Err(format!("canal fermé : {context}").into()),
        Read::Silence => Err(format!("aucune réponse : {context}").into()),
    }
}

fn capabilities_of_hello(hello: &str) -> Res<Vec<String>> {
    let node = parse(hello)?;
    assert_eq!(node.name, "hello");
    let capabilities = node
        .child(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or("<capabilities> attendu")?;
    Ok(capabilities
        .named_children(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.text.clone())
        .collect())
}

// ================================================================ réglages : défaut et YAML

// exigence: BRIEF-BANC-2
#[test]
fn behaviors_default_neutral() -> Res<()> {
    let c = Behaviors::default();
    assert_eq!(c.latency, Latency::default());
    assert_eq!(c.latency.fixed, Duration::ZERO);
    assert_eq!(c.latency.jitter, Duration::ZERO);
    assert_eq!(c.latency.by_kio, Duration::ZERO);
    assert!(c.outages.is_empty());
    assert_eq!(c.quirks, Quirks::default());
    assert!(c.quirks.capabilities.is_none());
    assert!(c.quirks.versions_base.is_none());
    assert!(c.quirks.with_candidate.is_none());
    assert!(c.quirks.running_modifiable.is_none());
    assert!(c.quirks.prefix_response.is_none());
    assert!(c.quirks.attributes_response.is_empty());
    assert_eq!(c.seed, 0);

    // La latence neutre ne retarde jamais, quelle que soit la taille.
    let mut random = Random::new(c.seed);
    assert_eq!(c.latency.compute(0, &mut random), Duration::ZERO);
    assert_eq!(
        c.latency.compute(10 * 1024 * 1024, &mut random),
        Duration::ZERO
    );

    // Aucune panne ne se déclenche.
    let mut state = FailuresState::new(&c.outages);
    for _ in 0..10 {
        assert_eq!(state.on_connection(), None);
        assert_eq!(state.on_message("commit"), None);
    }

    // Des particularités neutres ne changent rien à la configuration.
    let id = identifiers();
    let mut config = configuration("sim-neutre", &id, Behaviors::default())?;
    let prior = config.clone();
    c.quirks.apply(&mut config);
    assert_eq!(config.name, prior.name);
    assert_eq!(config.listen, prior.listen);
    assert_eq!(config.versions_base, prior.versions_base);
    assert_eq!(config.with_candidate, prior.with_candidate);
    assert_eq!(config.running_modifiable, prior.running_modifiable);
    assert_eq!(
        config.capabilities_additional,
        prior.capabilities_additional
    );
    Ok(())
}

const YAML_COMPLETE: &str = r#"
graine: 7
latence: {fixe_ms: 20, gigue_ms: 5, par_kio_ms: 1}
pannes:
  - declencheur: {apres_messages: 3}
    effet: muet
    repetition: une_fois
  - declencheur: {operation: commit}
    effet: {erreur_rpc: {tag: operation-failed, message: "échec simulé"}}
    repetition: toujours
quirks:
  capacites: ["urn:exemple:cap-a", "urn:exemple:cap-b"]
  versions_base: ["1.1", "1.0"]
  avec_candidate: false
  running_modifiable: false
  prefixe_reponse: nc
  attributs_reponse: [["xmlns:x", "urn:x"], ["x:y", "1"]]
"#;

// exigence: BRIEF-BANC-2
#[test]
fn yaml_complete() -> Res<()> {
    let expected = Behaviors {
        latency: Latency {
            fixed: ms(20),
            jitter: ms(5),
            by_kio: ms(1),
        },
        outages: vec![
            failure(
                Trigger::AfterMessages(3),
                Effect::Silent,
                Repetition::Once,
            ),
            failure(
                Trigger::Operation("commit".into()),
                Effect::RpcError {
                    tag: TagError::OperationFailed,
                    message: "échec simulé".into(),
                },
                Repetition::Always,
            ),
        ],
        quirks: Quirks {
            capabilities: Some(vec!["urn:exemple:cap-a".into(), "urn:exemple:cap-b".into()]),
            versions_base: Some(vec![VersionBase::V1_1, VersionBase::V1_0]),
            with_candidate: Some(false),
            running_modifiable: Some(false),
            prefix_response: Some("nc".into()),
            attributes_response: vec![
                ("xmlns:x".into(), "urn:x".into()),
                ("x:y".into(), "1".into()),
            ],
        },
        seed: 7,
    };
    assert_eq!(Behaviors::from_yaml(YAML_COMPLETE)?, expected);
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_all_triggers_and_effects() -> Res<()> {
    let text = r#"
pannes:
  - {declencheur: toujours, effet: couper_connexion, repetition: toujours}
  - {declencheur: {apres_messages: 5}, effet: muet, repetition: une_fois}
  - {declencheur: {operation: edit-config}, effet: {delai_ms: 1500}, repetition: toujours}
  - {declencheur: {apres_connexions: 2}, effet: refuser_connexion, repetition: une_fois}
  - {declencheur: toujours, effet: fermer_apres_reponse, repetition: une_fois}
  - {declencheur: {operation: commit}, effet: {erreur_rpc: {tag: in-use, message: "occupé"}}, repetition: toujours}
"#;
    let expected = vec![
        failure(
            Trigger::Always,
            Effect::CutConnection,
            Repetition::Always,
        ),
        failure(
            Trigger::AfterMessages(5),
            Effect::Silent,
            Repetition::Once,
        ),
        failure(
            Trigger::Operation("edit-config".into()),
            Effect::Timeout(ms(1500)),
            Repetition::Always,
        ),
        failure(
            Trigger::AfterConnections(2),
            Effect::RefuseConnection,
            Repetition::Once,
        ),
        failure(
            Trigger::Always,
            Effect::CloseAfterResponse,
            Repetition::Once,
        ),
        failure(
            Trigger::Operation("commit".into()),
            Effect::RpcError {
                tag: TagError::InUse,
                message: "occupé".into(),
            },
            Repetition::Always,
        ),
    ];
    let lu = Behaviors::from_yaml(text)?;
    assert_eq!(lu.outages, expected);
    // Les autres clés sont absentes : valeurs neutres.
    assert_eq!(lu.latency, Latency::default());
    assert_eq!(lu.quirks, Quirks::default());
    assert_eq!(lu.seed, 0);
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_error_tags_annex_a() -> Res<()> {
    let tags = [
        ("in-use", TagError::InUse),
        ("invalid-value", TagError::InvalidValue),
        ("too-big", TagError::TooBig),
        ("missing-attribute", TagError::MissingAttribute),
        ("bad-attribute", TagError::BadAttribute),
        ("unknown-attribute", TagError::UnknownAttribute),
        ("missing-element", TagError::MissingElement),
        ("bad-element", TagError::BadElement),
        ("unknown-element", TagError::UnknownElement),
        ("unknown-namespace", TagError::UnknownNamespace),
        ("access-denied", TagError::AccessDenied),
        ("lock-denied", TagError::LockDenied),
        ("resource-denied", TagError::ResourceDenied),
        ("rollback-failed", TagError::RollbackFailed),
        ("data-exists", TagError::DataExists),
        ("data-missing", TagError::DataMissing),
        ("operation-not-supported", TagError::OperationNotSupported),
        ("operation-failed", TagError::OperationFailed),
        ("partial-operation", TagError::PartialOperation),
        ("malformed-message", TagError::MalformedMessage),
    ];
    for (text, tag) in tags {
        let yaml = format!(
            "pannes:\n  - declencheur: toujours\n    effet:\n      erreur_rpc:\n        tag: {text}\n        message: m\n    repetition: toujours\n"
        );
        let lu = Behaviors::from_yaml(&yaml)?;
        assert_eq!(
            lu.outages,
            vec![failure(
                Trigger::Always,
                Effect::RpcError {
                    tag,
                    message: "m".into()
                },
                Repetition::Always
            )],
            "tag {text}"
        );
    }
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_absent_keys() -> Res<()> {
    assert_eq!(Behaviors::from_yaml("{}")?, Behaviors::default());
    assert_eq!(
        Behaviors::from_yaml("graine: 3\n")?,
        Behaviors {
            seed: 3,
            ..Behaviors::default()
        }
    );
    assert_eq!(
        Behaviors::from_yaml("latence:\n  par_kio_ms: 2\n")?,
        Behaviors {
            latency: Latency {
                by_kio: ms(2),
                ..Latency::default()
            },
            ..Behaviors::default()
        }
    );
    assert_eq!(
        Behaviors::from_yaml("quirks:\n  avec_candidate: false\n")?,
        Behaviors {
            quirks: Quirks {
                with_candidate: Some(false),
                ..Quirks::default()
            },
            ..Behaviors::default()
        }
    );
    Ok(())
}

// exigence: BRIEF-BANC-2
#[test]
fn yaml_invalid() {
    // YAML mal formé : variante `Yaml`.
    for text in [
        "graine: [1, 2\n",
        "latence: {fixe_ms: 20\n",
        "pannes: [\n  - {declencheur: toujours\n",
    ] {
        let r = Behaviors::from_yaml(text);
        assert!(
            matches!(r, Err(BehaviorsError::Yaml { .. })),
            "YAML mal formé accepté ou mal classé : {text:?} -> {r:?}"
        );
    }

    // Valeurs refusées : variante `DataValue`, avec le champ nommé.
    let values: [(&str, &str); 9] = [
        (
            "pannes:\n  - declencheur: toujours\n    effet:\n      erreur_rpc:\n        tag: frob\n        message: x\n    repetition: une_fois\n",
            "tag|erreur_rpc",
        ),
        ("latence:\n  fixe_ms: -5\n", "fixe"),
        ("latence:\n  gigue_ms: -1\n", "gigue"),
        ("latence:\n  par_kio_ms: -1\n", "par_kio"),
        (
            "pannes:\n  - declencheur: toujours\n    effet:\n      delai_ms: -1\n    repetition: toujours\n",
            "delai",
        ),
        (
            "quirks:\n  versions_base: [\"2.0\"]\n",
            "versions_base",
        ),
        (
            "pannes:\n  - declencheur: parfois\n    effet: muet\n    repetition: toujours\n",
            "declencheur",
        ),
        (
            "pannes:\n  - declencheur: toujours\n    effet: explose\n    repetition: toujours\n",
            "effet",
        ),
        (
            "pannes:\n  - declencheur: toujours\n    effet: muet\n    repetition: deux_fois\n",
            "repetition",
        ),
    ];
    for (text, fragment) in values {
        match Behaviors::from_yaml(text) {
            Err(BehaviorsError::DataValue { field, .. }) => assert!(
                fragment.split('|').any(|f| field.contains(f)),
                "le champ « {field} » devrait nommer « {fragment} » ({text:?})"
            ),
            other => panic!("Valeur attendue pour {text:?}, obtenu {other:?}"),
        }
    }
}

// ================================================================ Alea

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 64, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-2
    #[test]
    fn prop_alea_deterministe(seed in any::<u64>(), a in any::<u64>(), b in any::<u64>()) {
        let mut x = Random::new(seed);
        let mut y = Random::new(seed);
        for _ in 0..100 {
            prop_assert_eq!(x.next(), y.next());
        }

        let (min, max) = (a.min(b), a.max(b));
        let mut z = Random::new(seed);
        let mut w = Random::new(seed);
        for _ in 0..100 {
            let v = z.between(min, max);
            prop_assert!((min..=max).contains(&v), "{} hors de [{}, {}]", v, min, max);
            prop_assert_eq!(v, w.between(min, max));
        }

        // Bornes échangées : le résultat reste dans l'intervalle.
        let mut s = Random::new(seed);
        for _ in 0..20 {
            let v = s.between(max, min);
            prop_assert!((min..=max).contains(&v));
        }

        // Bornes égales.
        assert_eq!(Random::new(seed).between(a, a), a);
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn random_different_seeds() {
    let sequence = |seed: u64| -> Vec<u64> {
        let mut random = Random::new(seed);
        (0..100).map(|_| random.next()).collect()
    };
    let one = sequence(1);
    let two = sequence(2);
    assert_ne!(one, two);
    assert_ne!(one.first(), two.first());
    // Une suite qui varie vraiment (pas un générateur constant).
    assert!(one.iter().collect::<HashSet<_>>().len() >= 95);
    assert!(two.iter().collect::<HashSet<_>>().len() >= 95);
    // La graine 0 (celle de `Behaviors::default()`) ne bloque pas le générateur.
    assert!(sequence(0).iter().collect::<HashSet<_>>().len() >= 95);
    // Une même graine redonne la même suite.
    assert_eq!(one, sequence(1));
}

// ================================================================ Latence

// exigence: BRIEF-BANC-2
#[test]
fn fixed_latency() {
    let latency = Latency {
        fixed: ms(20),
        ..Latency::default()
    };
    let mut random = Random::new(5);
    assert_eq!(latency.compute(0, &mut random), ms(20));
    assert_eq!(latency.compute(5000, &mut random), ms(20));
    assert_eq!(latency.compute(1, &mut random), ms(20));
    // Sans gigue, l'aléa n'est pas consommé.
    assert_eq!(random.next(), Random::new(5).next());
}

// exigence: BRIEF-BANC-2
#[test]
fn latency_jitter() {
    let latency = Latency {
        fixed: ms(10),
        jitter: ms(30),
        ..Latency::default()
    };
    let draw = |seed: u64| -> Vec<Duration> {
        let mut random = Random::new(seed);
        (0..1000).map(|_| latency.compute(0, &mut random)).collect()
    };
    let durations = draw(3);
    assert_eq!(durations.len(), 1000);
    for d in &durations {
        assert!(
            *d >= ms(10) && *d <= ms(40),
            "latence {d:?} hors de [10 ms, 40 ms]"
        );
    }
    let distinct: HashSet<&Duration> = durations.iter().collect();
    assert!(
        distinct.len() >= 100,
        "gigue trop peu variée : {}",
        distinct.len()
    );
    // La gigue couvre l'intervalle, sans se limiter à un côté.
    assert!(durations.iter().any(|d| *d < ms(20)));
    assert!(durations.iter().any(|d| *d > ms(30)));
    // Déterministe pour une graine donnée.
    assert_eq!(durations, draw(3));
}

// exigence: BRIEF-BANC-2
#[test]
fn latency_size() {
    let latency = Latency {
        by_kio: ms(1),
        ..Latency::default()
    };
    let mut random = Random::new(9);
    assert_eq!(latency.compute(4096, &mut random), ms(4));
    assert_eq!(latency.compute(0, &mut random), Duration::ZERO);
    assert_eq!(latency.compute(1, &mut random), ms(1));
    assert_eq!(latency.compute(1024, &mut random), ms(1));
    // Chaque Kio entamé compte.
    assert_eq!(latency.compute(1025, &mut random), ms(2));
    assert_eq!(latency.compute(4097, &mut random), ms(5));
    // Avec un délai fixe, les deux s'additionnent.
    let with_fixed = Latency {
        fixed: ms(3),
        by_kio: ms(1),
        ..Latency::default()
    };
    assert_eq!(with_fixed.compute(4096, &mut random), ms(7));
}

// exigence: BRIEF-BANC-2
#[test]
fn latency_saturated() {
    let mut random = Random::new(1);
    let fixed_max = Latency {
        fixed: Duration::MAX,
        jitter: Duration::ZERO,
        by_kio: Duration::from_secs(1),
    };
    assert_eq!(fixed_max.compute(4096, &mut random), Duration::MAX);
    let by_kio_max = Latency {
        fixed: Duration::ZERO,
        jitter: Duration::ZERO,
        by_kio: Duration::MAX,
    };
    assert_eq!(by_kio_max.compute(2048, &mut random), Duration::MAX);
}

// ================================================================ Pannes

// exigence: BRIEF-BANC-2
#[test]
fn failure_after_messages_once() {
    let outages = [failure(
        Trigger::AfterMessages(2),
        Effect::Silent,
        Repetition::Once,
    )];
    let mut state = FailuresState::new(&outages);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("get-config"), Some(Effect::Silent));
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("get-config"), None);
}

// exigence: BRIEF-BANC-2
#[test]
fn failure_after_messages_always() {
    let outages = [failure(
        Trigger::AfterMessages(2),
        Effect::Silent,
        Repetition::Always,
    )];
    let mut state = FailuresState::new(&outages);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("get-config"), Some(Effect::Silent));
    assert_eq!(state.on_message("get-config"), Some(Effect::Silent));
    assert_eq!(state.on_message("commit"), Some(Effect::Silent));
}

// exigence: BRIEF-BANC-2
#[test]
fn failure_operation() {
    let effect = Effect::RpcError {
        tag: TagError::OperationFailed,
        message: "m".into(),
    };
    let always = [failure(
        Trigger::Operation("commit".into()),
        effect.clone(),
        Repetition::Always,
    )];
    let mut state = FailuresState::new(&always);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("edit-config"), None);
    assert_eq!(state.on_message("commit"), Some(effect.clone()));
    assert_eq!(state.on_message("discard-changes"), None);
    assert_eq!(state.on_message("commit"), Some(effect.clone()));
    assert_eq!(state.on_message("get-config"), None);

    // Une seule fois : la deuxième opération `commit` passe.
    let once = [failure(
        Trigger::Operation("commit".into()),
        effect.clone(),
        Repetition::Once,
    )];
    let mut state = FailuresState::new(&once);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_message("commit"), Some(effect));
    assert_eq!(state.on_message("commit"), None);
}

// exigence: BRIEF-BANC-2
#[test]
fn failure_connection() {
    // Une fois : la deuxième connexion est refusée, pas les suivantes.
    let once = [failure(
        Trigger::AfterConnections(1),
        Effect::RefuseConnection,
        Repetition::Once,
    )];
    let mut state = FailuresState::new(&once);
    assert_eq!(state.on_connection(), None);
    assert_eq!(state.on_connection(), Some(Effect::RefuseConnection));
    assert_eq!(state.on_connection(), None);

    // Toujours : la deuxième connexion et toutes les suivantes.
    let always = [failure(
        Trigger::AfterConnections(1),
        Effect::RefuseConnection,
        Repetition::Always,
    )];
    let mut state = FailuresState::new(&always);
    assert_eq!(state.on_connection(), None);
    assert_eq!(state.on_connection(), Some(Effect::RefuseConnection));
    assert_eq!(state.on_connection(), Some(Effect::RefuseConnection));

    // `Always` avec `RefuseConnection` : à chaque connexion, jamais à un message.
    let denial = [failure(
        Trigger::Always,
        Effect::RefuseConnection,
        Repetition::Always,
    )];
    let mut state = FailuresState::new(&denial);
    assert_eq!(state.on_message("get-config"), None);
    assert_eq!(state.on_connection(), Some(Effect::RefuseConnection));
    assert_eq!(state.on_connection(), Some(Effect::RefuseConnection));
    assert_eq!(state.on_message("get-config"), None);

    // Une panne de messages ne concerne pas les connexions.
    let messages = [failure(
        Trigger::AfterMessages(0),
        Effect::Silent,
        Repetition::Always,
    )];
    let mut state = FailuresState::new(&messages);
    assert_eq!(state.on_connection(), None);
    assert_eq!(state.on_connection(), None);
    assert_eq!(state.on_message("get-config"), Some(Effect::Silent));
}

// exigence: BRIEF-BANC-2
#[test]
fn failure_first_list() {
    let timeout = Effect::Timeout(Duration::from_secs(1));
    let outages = [
        failure(
            Trigger::Operation("commit".into()),
            Effect::Silent,
            Repetition::Once,
        ),
        failure(Trigger::Always, timeout.clone(), Repetition::Always),
    ];
    let mut state = FailuresState::new(&outages);
    // Les deux se déclenchent : la première de la liste l'emporte.
    assert_eq!(state.on_message("commit"), Some(Effect::Silent));
    // La première est épuisée : la seconde s'applique.
    assert_eq!(state.on_message("commit"), Some(timeout.clone()));
    assert_eq!(state.on_message("get-config"), Some(timeout));
}

// ================================================================ Particularités

// exigence: BRIEF-BANC-2
#[test]
fn quirks_apply() -> Res<()> {
    let id = identifiers();
    let mut config = configuration("sim-part", &id, Behaviors::default())?;
    config.capabilities_additional = vec!["urn:avant".into()];
    let initial = config.clone();

    // Tout est remplacé.
    let replaced = Quirks {
        capabilities: Some(vec!["urn:exemple:cap-a".into(), "urn:exemple:cap-b".into()]),
        versions_base: Some(vec![VersionBase::V1_0]),
        with_candidate: Some(false),
        running_modifiable: Some(false),
        ..Quirks::default()
    };
    replaced.apply(&mut config);
    assert_eq!(
        config.capabilities_additional,
        vec![
            "urn:exemple:cap-a".to_string(),
            "urn:exemple:cap-b".to_string()
        ]
    );
    assert_eq!(config.versions_base, vec![VersionBase::V1_0]);
    assert!(!config.with_candidate);
    assert!(!config.running_modifiable);
    assert_eq!(config.name, initial.name);
    assert_eq!(config.listen, initial.listen);

    // Les champs `None` ne changent rien : un seul champ remplacé à la fois.
    let mut config = initial.clone();
    Quirks {
        with_candidate: Some(false),
        ..Quirks::default()
    }
    .apply(&mut config);
    assert!(!config.with_candidate);
    assert_eq!(
        config.capabilities_additional,
        initial.capabilities_additional
    );
    assert_eq!(config.versions_base, initial.versions_base);
    assert_eq!(config.running_modifiable, initial.running_modifiable);

    let mut config = initial.clone();
    Quirks {
        running_modifiable: Some(false),
        ..Quirks::default()
    }
    .apply(&mut config);
    assert!(!config.running_modifiable);
    assert_eq!(config.with_candidate, initial.with_candidate);
    assert_eq!(config.versions_base, initial.versions_base);

    let mut config = initial.clone();
    Quirks {
        versions_base: Some(vec![VersionBase::V1_1]),
        ..Quirks::default()
    }
    .apply(&mut config);
    assert_eq!(config.versions_base, vec![VersionBase::V1_1]);
    assert_eq!(
        config.capabilities_additional,
        initial.capabilities_additional
    );

    // `Some(empty)` remplace aussi : plus aucune capacité supplémentaire.
    let mut config = initial.clone();
    Quirks {
        capabilities: Some(Vec::new()),
        ..Quirks::default()
    }
    .apply(&mut config);
    assert!(config.capabilities_additional.is_empty());
    assert_eq!(config.versions_base, initial.versions_base);
    assert_eq!(config.with_candidate, initial.with_candidate);
    Ok(())
}

// ================================================================ Générateur de configuration

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 48, ..ProptestConfig::default() })]

    // exigence: BRIEF-BANC-2
    #[test]
    fn prop_generateur_lignes(target in 10usize..=5000, seed in any::<u64>()) {
        let (config, _schema) = ConfigGenerator { target_lines: target, seed }.generate();
        let lines = config.serialize_indented().lines().count();
        prop_assert_eq!(config.name.as_str(), "data");
        prop_assert_eq!(config.namespace_names.as_deref(), Some(NS_NETCONF_BASE));
        assert!(
            (target..=target + 9).contains(&lines),
            "{lines} lignes pour une cible de {target}"
        );
    }
}

// exigence: BRIEF-BANC-2
#[test]
fn deterministic_generator() {
    let g = ConfigGenerator {
        target_lines: 200,
        seed: 11,
    };
    let (config_a, schema_a) = g.generate();
    let (config_b, schema_b) = g.generate();
    assert_eq!(config_a, config_b);
    assert_eq!(schema_a, schema_b);
    assert_eq!(config_a.serialize(), config_b.serialize());

    let (config_c, _) = ConfigGenerator {
        target_lines: 200,
        seed: 12,
    }
    .generate();
    assert_ne!(config_a, config_c);
}

fn nodes_on_path<'a>(
    root: &'a NodeXml,
    segments: &[(Option<String>, String)],
) -> Vec<&'a NodeXml> {
    let mut current_items = vec![root];
    for (space, name) in segments {
        current_items = current_items
            .into_iter()
            .flat_map(|n| n.children.iter())
            .filter(|e| e.namespace_names == *space && e.name == *name)
            .collect();
    }
    current_items
}

fn child_text<'a>(node: &'a NodeXml, name: &str) -> Option<&'a str> {
    node
        .children
        .iter()
        .find(|e| e.name == name)?
        .text
        .as_deref()
}

// exigence: BRIEF-BANC-2
#[test]
fn generator_schema() -> Res<()> {
    let (config, schema) = ConfigGenerator {
        target_lines: 300,
        seed: 4,
    }
    .generate();
    assert_eq!(config.name, "data");
    assert_eq!(config.namespace_names.as_deref(), Some(NS_NETCONF_BASE));
    assert!(!config.children.is_empty());
    for child in &config.children {
        assert_eq!(child.namespace_names.as_deref(), Some(NS_SYNTHETIC));
    }

    // La liste la moins profonde du schéma : ses ancêtres sont des conteneurs.
    let definition = schema
        .lists
        .iter()
        .min_by_key(|d| d.path.segments.len())
        .ok_or("le schéma généré ne décrit aucune liste")?;
    let segments = &definition.path.segments;
    let keys = &definition.keys;
    assert!(!keys.is_empty(), "une liste du schéma doit avoir une clé");

    let prior = nodes_on_path(&config, segments);
    let entry = prior
        .first()
        .ok_or("la configuration générée ne contient aucune entrée de cette liste")?;
    let entry_count = prior.len();
    let lines_before = config.serialize_indented().lines().count();

    // Édition : mêmes clés, une feuille hors clé changée (ou ajoutée s'il n'y en a pas).
    let new_value = format!("modifie-{}", random_hex_value());
    let existing_leaf = entry
        .children
        .iter()
        .find(|e| !keys.contains(&e.name) && e.children.is_empty() && e.text.is_some());
    let (nom_feuille, espace_feuille) = match existing_leaf {
        Some(f) => (f.name.clone(), f.namespace_names.clone()),
        None => ("marque-test".to_string(), entry.namespace_names.clone()),
    };
    let mut modified = NodeXml::element(entry.namespace_names.as_deref(), &entry.name);
    for key in keys {
        let key_node = entry
            .children
            .iter()
            .find(|e| &e.name == key)
            .ok_or("clé absente de l'entrée générée")?;
        modified = modified.with_child(key_node.clone());
    }
    modified = modified.with_child(
        NodeXml::element(espace_feuille.as_deref(), &nom_feuille).with_text(&new_value),
    );
    let mut current = modified;
    for (space, name) in segments[..segments.len() - 1].iter().rev() {
        current = NodeXml::element(space.as_deref(), name).with_child(current);
    }
    let edition = NodeXml::element(Some(NS_NETCONF_BASE), "config").with_child(current);

    let mut store =
        SimulatedStore::new(schema.clone(), Some(Arc::new(config.clone())), false)?;
    store
        .edit(
            1,
            Datastore::Running,
            &edition,
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .map_err(|e| format!("{e:?}"))?;

    let after = store.snapshot(Datastore::Running);
    let entries = nodes_on_path(&after, segments);
    assert_eq!(
        entries.len(),
        entry_count,
        "le merge d'une entrée existante ne doit pas la dupliquer"
    );
    let same_keys: Vec<&&NodeXml> = entries
        .iter()
        .filter(|e| {
            keys.iter().all(|k| {
                child_text(e, k).is_some() && child_text(e, k) == child_text(entry, k)
            })
        })
        .collect();
    assert_eq!(same_keys.len(), 1, "une seule entrée par jeu de clés");
    assert_eq!(
        child_text(same_keys[0], &nom_feuille),
        Some(new_value.as_str())
    );
    if existing_leaf.is_some() {
        assert_eq!(store.line_count(Datastore::Running), lines_before);
    }
    Ok(())
}

// ================================================================ Effets sur un simulateur réel

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_real_latency() -> Res<()> {
    let behaviors = Behaviors {
        latency: Latency {
            fixed: ms(200),
            ..Latency::default()
        },
        ..Behaviors::default()
    };
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    let start = Instant::now();
    let (identifier, reading) = ssh.rpc(GET_CONFIG, Duration::from_secs(10)).await?;
    let elapsed = start.elapsed();
    let response = parse(&wait(reading, "get-config")?)?;
    assert!(
        elapsed >= ms(200),
        "réponse en {elapsed:?}, avant les 200 ms demandées"
    );
    assert!(
        elapsed < ms(700),
        "réponse en {elapsed:?}, bien après les 200 ms demandées"
    );
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    let data = data(&response).ok_or("<data> attendu")?;
    assert_eq!(system_name(data).as_deref(), Some("initial"));
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_silent() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::AfterMessages(1),
        Effect::Silent,
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    // Premier RPC : réponse normale.
    let (identifier, response) = ssh.rpc_response(GET_CONFIG).await?;
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    assert!(data(&response).is_some());

    // Deuxième et troisième RPC : aucune réponse en 1 s, connexion toujours ouverte.
    for _ in 0..2 {
        let (_, reading) = ssh.rpc(GET_CONFIG, Duration::from_secs(1)).await?;
        assert!(
            matches!(reading, Read::Silence),
            "équipement muet : aucune réponse ni fermeture attendue, obtenu {reading:?}"
        );
    }
    assert_eq!(sim.sessions_open(), 1);
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_counter_by_simulator() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::AfterMessages(1),
        Effect::Silent,
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;

    let mut first_one = Ssh::open(sim.address(), &id).await?;
    let (_, response) = first_one.rpc_response(GET_CONFIG).await?;
    assert!(data(&response).is_some());

    // Le compteur est celui du simulateur, pas de la connexion : le premier RPC de la
    // deuxième session est déjà le deuxième du simulateur.
    let mut second = Ssh::open(sim.address(), &id).await?;
    let (_, reading) = second.rpc(GET_CONFIG, Duration::from_secs(1)).await?;
    assert!(matches!(reading, Read::Silence), "obtenu {reading:?}");
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_outage() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::Operation("edit-config".into()),
        Effect::CutConnection,
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    // Une opération non visée passe normalement.
    let (_, response) = ssh.rpc_response(GET_CONFIG).await?;
    assert!(data(&response).is_some());

    let (_, reading) = ssh
        .rpc(&edit_config("running", "coupe"), Duration::from_secs(5))
        .await?;
    assert!(
        matches!(reading, Read::Closed),
        "le canal doit se fermer sans réponse, obtenu {reading:?}"
    );
    assert_eq!(
        system_name(&sim.config(Datastore::Running)).as_deref(),
        Some("initial"),
        "la config ne doit pas être modifiée"
    );
    assert!(
        wait_sessions(&sim, 0).await,
        "la session doit être fermée"
    );
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_error_rpc() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::Operation("commit".into()),
        Effect::RpcError {
            tag: TagError::OperationFailed,
            message: "échec de commit simulé".into(),
        },
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    let (_, response) = ssh
        .rpc_response(&edit_config("candidate", "candidat"))
        .await?;
    assert!(
        is_ok(&response),
        "edit-config sur candidate : <ok/> attendu"
    );

    for _ in 0..2 {
        let (identifier, response) = ssh.rpc_response("<commit/>").await?;
        verify_error(
            &response,
            "operation-failed",
            "échec de commit simulé",
            &identifier,
        )?;
    }
    // `running` n'a pas changé, `candidate` garde sa modification.
    assert_eq!(
        system_name(&sim.config(Datastore::Running)).as_deref(),
        Some("initial")
    );
    assert_eq!(
        system_name(&sim.config(Datastore::Candidate)).as_deref(),
        Some("candidat")
    );
    // Une opération non visée reste normale.
    let (_, response) = ssh.rpc_response(GET_CONFIG).await?;
    assert!(data(&response).is_some() && error(&response).is_none());
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_timeout() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::Operation("get-config".into()),
        Effect::Timeout(ms(300)),
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    let start = Instant::now();
    let (identifier, reading) = ssh.rpc(GET_CONFIG, Duration::from_secs(10)).await?;
    let elapsed = start.elapsed();
    let response = parse(&wait(reading, "get-config")?)?;
    assert!(
        elapsed >= ms(300),
        "réponse en {elapsed:?}, avant les 300 ms du délai"
    );
    assert!(
        elapsed < ms(800),
        "réponse en {elapsed:?}, bien après les 300 ms du délai"
    );
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    assert!(data(&response).is_some());

    // Une opération non visée n'est pas retardée.
    let start = Instant::now();
    let (_, response) = ssh.rpc_response(&edit_config("running", "rapide")).await?;
    assert!(is_ok(&response));
    assert!(
        start.elapsed() < ms(300),
        "edit-config retardé : {:?}",
        start.elapsed()
    );
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_connection_denial() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::AfterConnections(0),
        Effect::RefuseConnection,
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;
    for attempt in 1..=2 {
        let r = Ssh::open(sim.address(), &id).await;
        assert!(r.is_err(), "la connexion {attempt} aurait dû être refusée");
    }
    assert!(
        wait_sessions(&sim, 0).await,
        "aucune session ne doit rester ouverte"
    );
    sim.stop().await;

    // Témoin : le même scénario sans panne réussit (les identifiants sont bons).
    let (probe, id) = start(Behaviors::default()).await?;
    let mut ssh = Ssh::open(probe.address(), &id).await?;
    let (_, response) = ssh.rpc_response(GET_CONFIG).await?;
    assert!(data(&response).is_some());
    probe.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn effect_close_after_response() -> Res<()> {
    let behaviors = behaviors_with(vec![failure(
        Trigger::Operation("get-config".into()),
        Effect::CloseAfterResponse,
        Repetition::Always,
    )]);
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    let (identifier, response) = ssh.rpc_response(GET_CONFIG).await?;
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    let data = data(&response).ok_or("<data> attendu avant la fermeture")?;
    assert_eq!(system_name(data).as_deref(), Some("initial"));

    let sequence = ssh.read(Duration::from_secs(5)).await;
    assert!(
        matches!(sequence, Read::Closed),
        "le canal doit se fermer après la réponse, obtenu {sequence:?}"
    );
    assert!(
        wait_sessions(&sim, 0).await,
        "la session doit être fermée"
    );
    sim.stop().await;
    Ok(())
}

// ================================================================ Particularités observées

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quirk_prefix() -> Res<()> {
    let behaviors = Behaviors {
        quirks: Quirks {
            prefix_response: Some("nc".into()),
            ..Quirks::default()
        },
        ..Behaviors::default()
    };
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    for body in [GET_CONFIG.to_string(), edit_config("running", "prefixe")] {
        let identifier = ssh.send_rpc(&body).await?;
        let text = wait(ssh.read(Duration::from_secs(10)).await, &body)?;
        let start = text.trim_start();
        assert!(start.starts_with("<nc:rpc-reply"), "réponse : {text}");
        assert!(
            text.contains("xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\""),
            "réponse : {text}"
        );
        assert!(
            text.trim_end().ends_with("</nc:rpc-reply>"),
            "réponse : {text}"
        );
        assert!(!text.contains("<rpc-reply"), "réponse : {text}");

        // Elle reste valide : le préfixe se résout dans l'espace de noms de base.
        let response = parse(&text)?;
        assert_eq!(response.name, "rpc-reply");
        assert_eq!(response.namespace_names.as_deref(), Some(NS_NETCONF_BASE));
        assert_eq!(identifier_message(&response), Some(identifier.as_str()));
        assert!(data(&response).is_some() || is_ok(&response));
    }
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quirk_attributes() -> Res<()> {
    let behaviors = Behaviors {
        quirks: Quirks {
            attributes_response: vec![
                ("xmlns:x".into(), "urn:x".into()),
                ("x:y".into(), "1".into()),
            ],
            ..Quirks::default()
        },
        ..Behaviors::default()
    };
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    for body in [
        GET_CONFIG.to_string(),
        "<get/>".to_string(),
        edit_config("running", "attributs"),
    ] {
        let (identifier, response) = ssh.rpc_response(&body).await?;
        assert_eq!(response.name, "rpc-reply");
        assert_eq!(identifier_message(&response), Some(identifier.as_str()));
        let present = response
            .attributes
            .iter()
            .any(|a| a.namespace_names.as_deref() == Some("urn:x") && a.name == "y" && a.value == "1");
        assert!(present, "attribut x:y=\"1\" absent de la réponse à {body}");
    }
    sim.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quirk_capabilities() -> Res<()> {
    let capabilities = vec![
        "urn:nosopensource:testkit:capacite-a".to_string(),
        "urn:nosopensource:testkit:capacite-b".to_string(),
    ];
    let behaviors = Behaviors {
        quirks: Quirks {
            capabilities: Some(capabilities.clone()),
            versions_base: Some(vec![VersionBase::V1_0]),
            with_candidate: Some(false),
            running_modifiable: Some(false),
            ..Quirks::default()
        },
        ..Behaviors::default()
    };
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::connect(sim.address(), &id).await?;
    let hello = ssh.hello().await?;

    let mut expected_values = vec![BASE_1_0.to_string()];
    expected_values.extend(capabilities);
    assert_eq!(capabilities_of_hello(&hello)?, expected_values);
    assert_eq!(sim.capabilities(), expected_values);
    sim.stop().await;
    Ok(())
}

// ================================================================ Injection d'erreur sur une opération

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn injection_error_chosen_operation() -> Res<()> {
    let behaviors = Behaviors::from_yaml(
        "pannes:\n  - {declencheur: {operation: commit}, effet: {erreur_rpc: {tag: operation-failed, message: x}}, repetition: une_fois}\n",
    )?;
    let (sim, id) = start(behaviors).await?;
    let mut ssh = Ssh::open(sim.address(), &id).await?;

    // `edit-config` : normal.
    let (identifier, response) = ssh
        .rpc_response(&edit_config("candidate", "injecte"))
        .await?;
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    assert!(is_ok(&response), "edit-config doit réussir");

    // Premier `commit` : erreur injectée, `running` inchangé.
    let (identifier, response) = ssh.rpc_response("<commit/>").await?;
    verify_error(&response, "operation-failed", "x", &identifier)?;
    assert_eq!(
        system_name(&sim.config(Datastore::Running)).as_deref(),
        Some("initial")
    );

    // Second `commit` : normal, la modification arrive dans `running`.
    let (identifier, response) = ssh.rpc_response("<commit/>").await?;
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    assert!(is_ok(&response), "le second commit doit réussir");
    assert_eq!(
        system_name(&sim.config(Datastore::Running)).as_deref(),
        Some("injecte")
    );
    sim.stop().await;
    Ok(())
}
