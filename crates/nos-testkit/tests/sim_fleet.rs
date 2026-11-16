//! Tests d'acceptation (WP016T) : flotte de simulateurs dans un seul processus (noms,
//! adresses, ports, surcharges, configuration partagée, mille équipements, mémoire bornée).
//!
//! Ces tests tournent sous Linux ou WSL2. Ils sont exécutés l'un après l'autre dans le
//! processus (verrou commun) pour que les mesures de mémoire et de durée ne se gênent pas.
//! Les mille équipements demandent une limite de descripteurs de fichiers d'au moins 4 096
//! (`ulimit -n 4096`) : `fleet_files_limit` le vérifie et échoue sinon.
//!
//! Le client SSH ci-dessous est volontairement brut : sous-système `netconf`, trames
//! `]]>]]>` découpées par le test, sans `client_netconf` (WP017). Les identifiants sont
//! générés à l'exécution.

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_testkit::sim_behaviors::{Behaviors, ConfigGenerator, Latency};
use nos_testkit::sim_fleet::{ConfigFleet, Fleet, FleetHandle, resident_memory_bytes};
use nos_testkit::sim_netconf::{Authentication, ConfigSimulator, SimulatorError};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NodeXml, LightSchema};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, client};

type Res<T> = Result<T, Box<dyn Error>>;

const NS: &str = "urn:nosopensource:testkit:exemple";
const BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";
const HELLO_CLIENT: &str = "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";
const MIB: u64 = 1024 * 1024;
const KIO: u64 = 1024;

/// Un seul test de ce fichier tourne à la fois dans le processus.
static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------- aides générales

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn random_pick() -> u64 {
    use std::hash::{BuildHasher, Hasher, RandomState};
    let mut h = RandomState::new().build_hasher();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(nanos);
    h.finish()
}

#[derive(Clone)]
struct Id {
    user: String,
    password: String,
}

fn identifiers() -> Id {
    Id {
        user: format!("u{:016x}", random_pick()),
        password: format!("m{:016x}{:016x}", random_pick(), random_pick()),
    }
}

fn config_initial() -> Res<NodeXml> {
    let text = format!(
        "<data xmlns=\"{NS_NETCONF_BASE}\"><systeme xmlns=\"{NS}\"><nom>initial</nom></systeme></data>"
    );
    Ok(NodeXml::parse(&text)?)
}

fn system_name(data: &NodeXml) -> Option<String> {
    data.child(Some(NS), "systeme")?
        .child(Some(NS), "nom")?
        .text
        .clone()
}

fn template(id: &Id, config: Arc<NodeXml>, schema: LightSchema) -> ConfigSimulator {
    let mut template = ConfigSimulator::new_value(
        "gabarit",
        Authentication::Password {
            user: id.user.clone(),
            password: id.password.clone(),
        },
    );
    template.config_initial = Some(config);
    template.schema = schema;
    template
}

fn config_fleet(
    count: usize,
    template: ConfigSimulator,
    port_base: u16,
    overloads: BTreeMap<usize, Behaviors>,
) -> ConfigFleet {
    ConfigFleet {
        prefix_name: "sim".into(),
        count,
        template,
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_base,
        overloads,
    }
}

/// Démarre une flotte de `count` équipements, config initiale d'une ligne de données.
async fn fleet_simple(count: usize) -> Res<(FleetHandle, Id, Arc<NodeXml>)> {
    let id = identifiers();
    let initial = Arc::new(config_initial()?);
    let g = template(&id, Arc::clone(&initial), LightSchema::empty());
    let fleet = Fleet::start(config_fleet(count, g, 0, BTreeMap::new())).await?;
    Ok((fleet, id, initial))
}

fn expected_names(count: usize) -> Vec<String> {
    (1..=count).map(|i| format!("sim{i:05}")).collect()
}

fn address_of(fleet: &FleetHandle, name: &str) -> Res<SocketAddr> {
    fleet
        .devices()
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, a)| a)
        .ok_or_else(|| format!("équipement {name} introuvable").into())
}

async fn accepts_one_connection(address: SocketAddr) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(address)
        )
        .await,
        Ok(Ok(_))
    )
}

fn memory() -> Res<u64> {
    resident_memory_bytes()
        .ok_or_else(|| "mémoire résidente indisponible (Linux ou WSL2 requis)".into())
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

fn wait(reading: Read, context: &str) -> Res<String> {
    match reading {
        Read::Message(m) => Ok(m),
        Read::Closed => Err(format!("canal fermé : {context}").into()),
        Read::Silence => Err(format!("aucune réponse : {context}").into()),
    }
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

    /// Envoie un `<rpc>` et renvoie son `message-id`.
    async fn send_rpc(&mut self, body: &str) -> Res<String> {
        self.counter += 1;
        let identifier = self.counter.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{identifier}\">{body}</rpc>");
        self.send(&message).await?;
        Ok(identifier)
    }

    /// Envoie un `<rpc>` et exige une réponse analysée, dans un délai de 10 s.
    async fn rpc_response(&mut self, body: &str) -> Res<(String, NodeXml)> {
        let identifier = self.send_rpc(body).await?;
        let text = wait(self.read(Duration::from_secs(10)).await, body)?;
        Ok((identifier, parse(&text)?))
    }
}

/// Se connecte à un équipement, échange les `<hello>` et vérifie un `get-config` normal.
/// Renvoie le temps mis par le `get-config`.
async fn query(
    address: SocketAddr,
    id: &Id,
    expected: &[NodeXml],
) -> Res<(Duration, Vec<NodeXml>)> {
    let mut ssh = Ssh::connect(address, id).await?;
    let hello = parse(&ssh.hello().await?)?;
    assert_eq!(hello.name, "hello");
    let session = hello
        .child(Some(NS_NETCONF_BASE), "session-id")
        .and_then(|s| s.text.as_deref())
        .and_then(|t| t.parse::<u32>().ok());
    assert!(
        session.is_some_and(|s| s > 0),
        "session-id attendu dans le <hello>"
    );
    let capabilities = hello
        .child(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or("<capabilities> attendu")?;
    assert!(
        capabilities
            .named_children(Some(NS_NETCONF_BASE), "capability")
            .iter()
            .any(|c| c.text.as_deref() == Some(BASE_1_0)),
        "la base 1.0 doit être annoncée"
    );

    let start = Instant::now();
    let (identifier, response) = ssh.rpc_response(GET_CONFIG).await?;
    let elapsed = start.elapsed();
    assert_eq!(response.name, "rpc-reply");
    assert_eq!(identifier_message(&response), Some(identifier.as_str()));
    let data = data(&response).ok_or("<data> attendu")?;
    assert_eq!(data.children, expected);
    Ok((elapsed, data.children.clone()))
}

// ================================================================ petites flottes

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_names_addresses() -> Res<()> {
    let _g = LOCK.lock().await;
    let (fleet, _id, _initiale) = fleet_simple(10).await?;
    assert_eq!(fleet.count(), 10);

    let devices = fleet.devices();
    let names: Vec<String> = devices.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(names, expected_names(10));
    assert_eq!(names.first().map(String::as_str), Some("sim00001"));
    assert_eq!(names.last().map(String::as_str), Some("sim00010"));

    let addresses: HashSet<SocketAddr> = devices.iter().map(|(_, a)| *a).collect();
    assert_eq!(addresses.len(), 10, "dix adresses distinctes");
    for (name, address) in &devices {
        assert_eq!(address.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(address.port(), 0);
        let sim = fleet
            .simulator(name)
            .ok_or_else(|| format!("simulateur {name} introuvable"))?;
        assert_eq!(sim.name(), name);
        assert_eq!(sim.address(), *address);
    }
    assert!(fleet.simulator("sim00011").is_none());
    assert!(fleet.simulator("sim00000").is_none());
    assert!(fleet.simulator("sim").is_none());
    fleet.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_responds() -> Res<()> {
    let _g = LOCK.lock().await;
    let (fleet, id, initial) = fleet_simple(10).await?;
    let devices = fleet.devices();
    // Trois équipements : le premier, un du milieu, le dernier.
    let mut queried = Vec::new();
    for position in [0, 4, 9] {
        let (name, address) = &devices[position];
        // `query` vérifie le <hello>, le message-id et le contenu exact du get-config.
        query(*address, &id, &initial.children)
            .await
            .map_err(|e| format!("{name} : {e}"))?;
        queried.push(name.clone());
    }
    assert_eq!(queried, vec!["sim00001", "sim00005", "sim00010"]);
    fleet.stop().await;
    Ok(())
}

fn free_range(size: u16) -> Res<u16> {
    for _ in 0..500 {
        let base = 20_000 + u16::try_from(random_pick() % 10_000)?;
        let mut listeners = Vec::new();
        for i in 0..size {
            match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, base + i)) {
                Ok(listener) => listeners.push(listener),
                Err(_) => break,
            }
        }
        if listeners.len() == usize::from(size) {
            return Ok(base);
        }
    }
    Err("aucune plage de ports libres trouvée".into())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_base_port() -> Res<()> {
    let _g = LOCK.lock().await;
    let base = free_range(5)?;
    let id = identifiers();
    let g = template(&id, Arc::new(config_initial()?), LightSchema::empty());
    let fleet = Fleet::start(config_fleet(5, g, base, BTreeMap::new())).await?;

    let devices = fleet.devices();
    assert_eq!(devices.len(), 5);
    let ports: Vec<u16> = devices.iter().map(|(_, a)| a.port()).collect();
    assert_eq!(ports, (base..base + 5).collect::<Vec<u16>>());
    let names: Vec<String> = devices.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(names, expected_names(5));
    for (_, address) in &devices {
        assert!(
            accepts_one_connection(*address).await,
            "{address} doit écouter"
        );
    }
    fleet.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_configuration_invalid() -> Res<()> {
    let _g = LOCK.lock().await;
    let id = identifiers();
    let g = template(&id, Arc::new(config_initial()?), LightSchema::empty());

    let zero = Fleet::start(config_fleet(0, g.clone(), 0, BTreeMap::new())).await;
    assert!(
        matches!(zero, Err(SimulatorError::Configuration { .. })),
        "zéro équipement : Configuration attendue"
    );

    // 65535 + 2 - 1 = 65536 : au-delà du dernier port.
    let too_high = Fleet::start(config_fleet(2, g, 65535, BTreeMap::new())).await;
    assert!(
        matches!(too_high, Err(SimulatorError::Configuration { .. })),
        "plage de ports hors limites : Configuration attendue"
    );
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_overload() -> Res<()> {
    let _g = LOCK.lock().await;
    let id = identifiers();
    let initial = Arc::new(config_initial()?);
    let g = template(&id, Arc::clone(&initial), LightSchema::empty());
    let mut overloads = BTreeMap::new();
    overloads.insert(
        3,
        Behaviors {
            latency: Latency {
                fixed: ms(300),
                ..Latency::default()
            },
            ..Behaviors::default()
        },
    );
    let fleet = Fleet::start(config_fleet(5, g, 0, overloads)).await?;

    let (sluggish, _) = query(address_of(&fleet, "sim00003")?, &id, &initial.children).await?;
    assert!(
        sluggish >= ms(300),
        "sim00003 a répondu en {sluggish:?}, avant 300 ms"
    );
    assert!(
        sluggish < ms(800),
        "sim00003 a répondu en {sluggish:?}, bien après 300 ms"
    );

    for neighbor in ["sim00002", "sim00004"] {
        let (fast, _) = query(address_of(&fleet, neighbor)?, &id, &initial.children).await?;
        assert!(
            fast < ms(300),
            "{neighbor} a répondu en {fast:?}, il n'est pas surchargé"
        );
    }
    fleet.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2, BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_config_shared_then_copied() -> Res<()> {
    let _g = LOCK.lock().await;
    let (fleet, id, initial) = fleet_simple(3).await?;
    let reference_copy = (*initial).clone();

    let mut ssh = Ssh::connect(address_of(&fleet, "sim00001")?, &id).await?;
    ssh.hello().await?;
    let body = format!(
        "<edit-config><target><running/></target><config><systeme xmlns=\"{NS}\"><nom>modifie</nom></systeme></config></edit-config>"
    );
    let (_, response) = ssh.rpc_response(&body).await?;
    assert!(is_ok(&response), "edit-config sur sim00001 : <ok/> attendu");

    let first = fleet
        .simulator("sim00001")
        .ok_or("sim00001 introuvable")?;
    assert_eq!(
        system_name(&first.config(Datastore::Running)).as_deref(),
        Some("modifie")
    );
    for other in ["sim00002", "sim00003"] {
        let sim = fleet.simulator(other).ok_or("équipement introuvable")?;
        assert_eq!(
            sim.config(Datastore::Running),
            reference_copy,
            "{other} doit garder la configuration initiale"
        );
    }
    // Vérifié aussi de bout en bout, par le réseau.
    query(
        address_of(&fleet, "sim00002")?,
        &id,
        &reference_copy.children,
    )
    .await?;

    // La configuration commune n'a pas été modifiée en place et reste partagée.
    assert_eq!(*initial, reference_copy);
    assert!(
        Arc::strong_count(&initial) >= 3,
        "la configuration initiale doit rester partagée par les équipements non modifiés \
         (références : {})",
        Arc::strong_count(&initial)
    );
    fleet.stop().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_stop() -> Res<()> {
    let _g = LOCK.lock().await;
    let (fleet, id, _initiale) = fleet_simple(5).await?;
    let devices = fleet.devices();
    assert_eq!(devices.len(), 5);
    for (_, address) in &devices {
        assert!(
            accepts_one_connection(*address).await,
            "{address} doit écouter avant l'arrêt"
        );
    }
    // Une session ouverte pendant l'arrêt est fermée.
    let mut ssh = Ssh::connect(devices[0].1, &id).await?;
    ssh.hello().await?;

    fleet.stop().await;

    for (name, address) in &devices {
        assert!(
            !accepts_one_connection(*address).await,
            "{name} ({address}) accepte encore des connexions après l'arrêt"
        );
    }
    let sequence = ssh.read(Duration::from_secs(5)).await;
    assert!(
        matches!(sequence, Read::Closed),
        "la session ouverte doit être fermée, obtenu {sequence:?}"
    );
    Ok(())
}

// ================================================================ mille équipements et mémoire

// exigence: BRIEF-BANC-2, BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_thousand() -> Res<()> {
    let _g = LOCK.lock().await;
    let id = identifiers();
    let (config, schema) = ConfigGenerator {
        target_lines: 200,
        seed: 1,
    }
    .generate();
    let initial_children = config.children.clone();
    let g = template(&id, Arc::new(config), schema);
    let configuration = config_fleet(1000, g, 0, BTreeMap::new());

    let prior = memory()?;
    let start = Instant::now();
    let fleet = Fleet::start(configuration).await?;
    let duration = start.elapsed();
    let after = memory()?;

    assert_eq!(fleet.count(), 1000);
    assert!(
        duration <= Duration::from_secs(10),
        "démarrage en {duration:?}, plus de 10 s"
    );
    let added = after.saturating_sub(prior);
    assert!(
        added <= 128 * MIB,
        "mémoire ajoutée : {} Mio, plus de 128 Mio",
        added / MIB
    );

    let devices = fleet.devices();
    assert_eq!(devices.len(), 1000);
    assert_eq!(
        devices
            .iter()
            .map(|(_, a)| *a)
            .collect::<HashSet<_>>()
            .len(),
        1000,
        "mille adresses distinctes"
    );
    assert_eq!(devices[0].0, "sim00001");
    assert_eq!(devices[999].0, "sim01000");

    // Vingt équipements tirés au hasard répondent.
    let mut drawn = HashSet::new();
    while drawn.len() < 20 {
        drawn.insert(usize::try_from(random_pick() % 1000)?);
    }
    for position in drawn {
        let (name, address) = &devices[position];
        query(*address, &id, &initial_children)
            .await
            .map_err(|e| format!("{name} : {e}"))?;
    }
    fleet.stop().await;
    Ok(())
}

// exigence: BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_memory_independent() -> Res<()> {
    let _g = LOCK.lock().await;
    let id = identifiers();
    // Configuration assez grande pour qu'une copie par équipement dépasse la borne.
    let (config, schema) = ConfigGenerator {
        target_lines: 4000,
        seed: 2,
    }
    .generate();
    let g = template(&id, Arc::new(config), schema);
    let bound = 128 * KIO;

    let m0 = memory()?;
    let small_value = Fleet::start(config_fleet(100, g.clone(), 0, BTreeMap::new())).await?;
    let m1 = memory()?;
    let large = Fleet::start(config_fleet(1000, g, 0, BTreeMap::new())).await?;
    let m2 = memory()?;
    assert_eq!(small_value.count(), 100);
    assert_eq!(large.count(), 1000);

    let by_device_100 = m1.saturating_sub(m0) / 100;
    let by_device_1000 = m2.saturating_sub(m1) / 1000;
    assert!(
        by_device_100 <= bound,
        "100 équipements : {} Kio par équipement, plus de 128 Kio",
        by_device_100 / KIO
    );
    assert!(
        by_device_1000 <= bound,
        "1 000 équipements en plus : {} Kio par équipement, plus de 128 Kio",
        by_device_1000 / KIO
    );
    large.stop().await;
    small_value.stop().await;
    Ok(())
}

// exigence: BRIEF-PERF-8
#[test]
fn memory_linux() {
    // Sous `cargo test` (threads), l'allocation de 64 Mio fausserait les autres mesures.
    let _g = LOCK.blocking_lock();
    if !cfg!(target_os = "linux") {
        assert_eq!(resident_memory_bytes(), None);
        return;
    }
    let Some(prior) = resident_memory_bytes() else {
        panic!("sous Linux, memoire_residente_octets() doit renvoyer Some(n)");
    };
    assert!(
        prior > MIB,
        "mémoire résidente invraisemblable : {prior} octets"
    );
    assert!(
        prior < 1024 * 1024 * MIB,
        "mémoire résidente invraisemblable : {prior} octets"
    );

    // C'est bien la mémoire résidente : 64 Mio touchés la font monter d'au moins 48 Mio.
    let block = std::hint::black_box(vec![1u8; usize::try_from(64 * MIB).unwrap_or(0)]);
    let during = resident_memory_bytes().unwrap_or(0);
    assert_eq!(block.len() as u64, 64 * MIB);
    assert!(
        during >= prior + 48 * MIB,
        "avant {prior}, pendant {during} : la mémoire résidente aurait dû monter d'au moins 48 Mio"
    );
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fleet_files_limit() -> Res<()> {
    let _g = LOCK.lock().await;
    let limits = std::fs::read_to_string("/proc/self/limits")?;
    let line = limits
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .ok_or("« Max open files » absent de /proc/self/limits")?;
    let flexible = line["Max open files".len()..]
        .split_whitespace()
        .next()
        .ok_or("limite souple illisible")?;
    let limit = if flexible == "unlimited" {
        u64::MAX
    } else {
        flexible.parse::<u64>()?
    };
    assert!(
        limit >= 4096,
        "augmenter ulimit -n à 4096 (limite actuelle : {limit}) : prérequis des flottes de mille équipements"
    );

    // Avec cette limite, une flotte démarre bien.
    let (fleet, _id, _initiale) = fleet_simple(8).await?;
    assert_eq!(fleet.count(), 8);
    fleet.stop().await;
    Ok(())
}
