//! Tests d'acceptation (WP017T) du client NETCONF de test (`client_netconf`).
//!
//! Le client est essayé contre le simulateur (WP015) et contre de faux serveurs SSH écrits
//! ici (`russh`) pour les cas que le simulateur ne sait pas produire : `<hello>` sans
//! `<session-id>`, mauvais `message-id`, serveur muet, trames découpées de façon hostile.
//!
//! Consigne du contrat (§13) : tant que les WP de code ne sont pas livrés, le `Debug` de
//! `Authentification`, de `Secret`, de `ParametresConnexion` et de `ConfigSimulateur`
//! panique. Aucun de ces types n'est formaté hors du test `secret_masque`.

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, ErreurClient, OptionsEdition, ParametresConnexion, PolitiqueCleHote, ReponseRpc,
    Secret, SessionNetconf,
};
use nos_testkit::sim_netconf::{
    Authentification, ConfigSimulateur, MessageJournal, PoigneeSimulateur, Sens, Simulateur,
    VersionBase,
};
use nos_testkit::sim_store::{
    Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger, Severite, TagErreur, TypeErreur,
};
use proptest::prelude::*;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};

const NS_IF: &str = "urn:nos:test:ifs";
const BASE_10: &str = "urn:ietf:params:netconf:base:1.0";
const BASE_11: &str = "urn:ietf:params:netconf:base:1.1";
const FIN_10: &[u8] = b"]]>]]>";

const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "listes:\n  - chemin: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    cles: [name]\n";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les fonctions
// d'aide d'un fichier de tests)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn some<T>(option: Option<T>, contexte: &str) -> T {
    option.unwrap_or_else(|| panic!("{contexte} : valeur absente"))
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Chaîne aléatoire (hexadécimale, 32 chiffres) précédée de `prefixe`, générée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

/// Graine de 32 octets pour une clé d'hôte éphémère.
fn graine() -> [u8; 32] {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COMPTEUR: AtomicU64 = AtomicU64::new(1 << 40);
    let mut octets = [0u8; 32];
    for morceau in octets.chunks_mut(8) {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        morceau.copy_from_slice(&h.finish().to_le_bytes());
    }
    octets
}

/// Un port TCP qui ne répond pas (libéré aussitôt après l'avoir réservé).
fn port_ferme() -> u16 {
    let ecoute = ok(
        std::net::TcpListener::bind(("127.0.0.1", 0)),
        "réservation d'un port",
    );
    ok(ecoute.local_addr(), "adresse locale").port()
}

/// Valeur d'un attribut sans espace de noms.
fn attribut(noeud: &NoeudXml, nom: &str) -> Option<String> {
    noeud
        .attributs
        .iter()
        .find(|a| a.nom == nom)
        .map(|a| a.valeur.clone())
}

/// Identifiant `message-id="..."` d'un message brut.
fn id_de(message: &str) -> String {
    let debut =
        some(message.find("message-id="), "message-id dans la requête") + "message-id=".len();
    let reste = &message[debut..];
    let guillemet = some(reste.chars().next(), "guillemet du message-id");
    let corps = &reste[guillemet.len_utf8()..];
    let fin = some(corps.find(guillemet), "fin du message-id");
    corps[..fin].to_string()
}

/// Interfaces (nom, mtu) d'une réponse à `get` / `get-config`, triées.
fn interfaces(reponse: &ReponseRpc) -> Vec<(String, String)> {
    let donnees = some(reponse.donnees.as_ref(), "élément <data> de la réponse");
    assert_eq!(donnees.nom, "data");
    let mut trouvees = Vec::new();
    if let Some(conteneur) = donnees.enfant(Some(NS_IF), "interfaces") {
        for interface in conteneur.enfants_nommes(Some(NS_IF), "interface") {
            let texte = |nom: &str| {
                interface
                    .enfant(Some(NS_IF), nom)
                    .and_then(|n| n.texte.clone())
                    .unwrap_or_default()
            };
            trouvees.push((texte("name"), texte("mtu")));
        }
    }
    trouvees.sort();
    trouvees
}

fn paires(valeurs: &[(&str, &str)]) -> Vec<(String, String)> {
    valeurs
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

fn interface_xml(nom: &str, mtu: u32) -> String {
    format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>{nom}</name><mtu>{mtu}</mtu></interface></interfaces>"
    )
}

fn parametres(port: u16, utilisateur: &str, mot_de_passe: &str) -> ParametresConnexion {
    ParametresConnexion {
        hote: "127.0.0.1".to_string(),
        port,
        utilisateur: utilisateur.to_string(),
        secret: Secret::MotDePasse(mot_de_passe.to_string()),
        cle_hote: PolitiqueCleHote::AccepterTout,
        delai: Duration::from_secs(10),
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    }
}

/// Messages du journal du simulateur qui ne sont pas des `<hello>`, reçus par l'équipement.
fn requetes_recues(sim: &PoigneeSimulateur) -> Vec<MessageJournal> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu && !m.xml.contains("hello"))
        .collect()
}

// ---------------------------------------------------------------------------------------
// SimTest : un simulateur avec des identifiants aléatoires
// ---------------------------------------------------------------------------------------

struct SimTest {
    sim: PoigneeSimulateur,
    utilisateur: String,
    mot_de_passe: String,
}

impl SimTest {
    async fn demarrer(reglage: impl FnOnce(&mut ConfigSimulateur)) -> SimTest {
        let utilisateur = aleatoire("u");
        let mot_de_passe = aleatoire("m");
        let mut config = ConfigSimulateur::nouvelle(
            "sim-00001",
            Authentification::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            },
        );
        config.schema = ok(SchemaLeger::depuis_yaml(SCHEMA), "schéma léger de test");
        config.config_initiale = Some(Arc::new(ok(
            NoeudXml::analyser(CONFIG_E1),
            "config de test",
        )));
        reglage(&mut config);
        let sim = ok(
            Simulateur::demarrer(config).await,
            "démarrage du simulateur",
        );
        SimTest {
            sim,
            utilisateur,
            mot_de_passe,
        }
    }

    fn params(&self) -> ParametresConnexion {
        parametres(
            self.sim.adresse().port(),
            &self.utilisateur,
            &self.mot_de_passe,
        )
    }

    async fn session(&self) -> SessionNetconf {
        ok(
            borne(ClientNetconf::connecter(self.params())).await,
            "connexion au simulateur",
        )
    }

    async fn arreter(self) {
        self.sim.arreter().await;
    }
}

/// Attend que le simulateur compte exactement `n` sessions ouvertes (au plus 5 s).
async fn attendre_sessions(sim: &PoigneeSimulateur, n: usize) {
    let debut = Instant::now();
    while sim.sessions_ouvertes() != n {
        assert!(
            debut.elapsed() < Duration::from_secs(5),
            "le simulateur compte {} session(s), {n} attendue(s)",
            sim.sessions_ouvertes()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------------------
// Faux serveur NETCONF sur SSH (russh)
// ---------------------------------------------------------------------------------------

/// Pour la requête numéro `i` (à partir de 0, hors `<hello>`), les écritures SSH à faire,
/// trames comprises. Une écriture = un message SSH distinct.
type Script = Arc<dyn Fn(usize, &str) -> Vec<Vec<u8>> + Send + Sync>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum QuandHello {
    /// Le faux serveur envoie son `<hello>` dès l'ouverture du sous-système.
    Immediat,
    /// Le faux serveur attend le `<hello>` du client.
    ApresClient,
}

#[derive(Clone)]
struct ConfigFaux {
    mot_de_passe: String,
    hello_serveur: String,
    quand: QuandHello,
    script: Script,
}

fn cadre_10(message: &str) -> Vec<u8> {
    let mut octets = message.as_bytes().to_vec();
    octets.extend_from_slice(FIN_10);
    octets
}

fn cadre_11(message: &str) -> Vec<u8> {
    format!("\n#{}\n{}\n##\n", message.len(), message).into_bytes()
}

/// Un bloc par octet, une écriture SSH par bloc, puis la fin de message.
fn cadre_11_blocs_de_un(message: &str) -> Vec<Vec<u8>> {
    let mut ecritures: Vec<Vec<u8>> = message
        .bytes()
        .map(|octet| {
            let mut bloc = b"\n#1\n".to_vec();
            bloc.push(octet);
            bloc
        })
        .collect();
    ecritures.push(b"\n##\n".to_vec());
    ecritures
}

/// Une écriture SSH par octet.
fn un_octet_par_ecriture(octets: Vec<u8>) -> Vec<Vec<u8>> {
    octets.into_iter().map(|o| vec![o]).collect()
}

fn hello_serveur(session_id: Option<u32>, bases: &[&str]) -> String {
    let capacites: String = bases
        .iter()
        .map(|b| format!("<capability>{b}</capability>"))
        .collect();
    let session = session_id
        .map(|s| format!("<session-id>{s}</session-id>"))
        .unwrap_or_default();
    format!(
        "<hello xmlns=\"{NS_NETCONF_BASE}\"><capabilities>{capacites}</capabilities>{session}</hello>"
    )
}

fn reponse_ok(id: &str) -> String {
    format!("<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\"><ok/></rpc-reply>")
}

/// Script de base : `<ok/>` avec le bon `message-id`, en trames 1.1.
fn script_ok() -> Script {
    Arc::new(|_, requete| vec![cadre_11(&reponse_ok(&id_de(requete)))])
}

/// Extrait un message complet du tampon (fin `]]>]]>`), s'il y en a un.
fn extraire_10(tampon: &mut Vec<u8>) -> Option<String> {
    let position = tampon.windows(FIN_10.len()).position(|w| w == FIN_10)?;
    let message = String::from_utf8_lossy(&tampon[..position]).into_owned();
    tampon.drain(..position + FIN_10.len());
    Some(message)
}

/// Extrait un message complet du tampon (blocs de RFC 6242 §4.2), s'il y en a un.
fn extraire_11(tampon: &mut Vec<u8>) -> Option<String> {
    let mut position = 0usize;
    let mut message: Vec<u8> = Vec::new();
    loop {
        if tampon.len() < position + 3 || &tampon[position..position + 2] != b"\n#" {
            return None;
        }
        if tampon[position + 2] == b'#' {
            if tampon.len() < position + 4 || tampon[position + 3] != b'\n' {
                return None;
            }
            tampon.drain(..position + 4);
            return Some(String::from_utf8_lossy(&message).into_owned());
        }
        let mut fin_taille = position + 2;
        while fin_taille < tampon.len() && tampon[fin_taille] != b'\n' {
            fin_taille += 1;
        }
        if fin_taille >= tampon.len() {
            return None;
        }
        let taille: usize = std::str::from_utf8(&tampon[position + 2..fin_taille])
            .ok()?
            .parse()
            .ok()?;
        let debut = fin_taille + 1;
        if tampon.len() < debut + taille {
            return None;
        }
        message.extend_from_slice(&tampon[debut..debut + taille]);
        position = debut + taille;
    }
}

#[derive(Clone)]
struct ServeurFaux {
    config: ConfigFaux,
    recus: Arc<Mutex<Vec<String>>>,
}

struct SessionFausse {
    config: ConfigFaux,
    recus: Arc<Mutex<Vec<String>>>,
    tampon: Vec<u8>,
    hello_recu: bool,
    en_blocs: bool,
    nombre_requetes: usize,
}

impl russh::server::Server for ServeurFaux {
    type Handler = SessionFausse;

    fn new_client(&mut self, _adresse: Option<std::net::SocketAddr>) -> SessionFausse {
        SessionFausse {
            config: self.config.clone(),
            recus: self.recus.clone(),
            tampon: Vec::new(),
            hello_recu: false,
            en_blocs: false,
            nombre_requetes: 0,
        }
    }
}

impl russh::server::Handler for SessionFausse {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        _utilisateur: &str,
        mot_de_passe: &str,
    ) -> Result<Auth, Self::Error> {
        if mot_de_passe == self.config.mot_de_passe {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _canal: Channel<Msg>,
        reponse: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reponse.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        canal: ChannelId,
        nom: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if nom != "netconf" {
            session.channel_failure(canal)?;
            return Ok(());
        }
        session.channel_success(canal)?;
        if self.config.quand == QuandHello::Immediat {
            session.data(canal, cadre_10(&self.config.hello_serveur))?;
        }
        Ok(())
    }

    async fn data(
        &mut self,
        canal: ChannelId,
        donnees: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.tampon.extend_from_slice(donnees);
        loop {
            let message = if self.en_blocs {
                extraire_11(&mut self.tampon)
            } else {
                extraire_10(&mut self.tampon)
            };
            let Some(message) = message else { break };
            if let Ok(mut recus) = self.recus.lock() {
                recus.push(message.clone());
            }
            if !self.hello_recu {
                self.hello_recu = true;
                self.en_blocs =
                    message.contains(BASE_11) && self.config.hello_serveur.contains(BASE_11);
                if self.config.quand == QuandHello::ApresClient {
                    session.data(canal, cadre_10(&self.config.hello_serveur))?;
                }
            } else {
                let rang = self.nombre_requetes;
                self.nombre_requetes += 1;
                for ecriture in (self.config.script)(rang, &message) {
                    session.data(canal, ecriture)?;
                }
            }
        }
        Ok(())
    }
}

/// Un faux serveur en marche ; il s'arrête quand l'objet est détruit.
struct Faux {
    port: u16,
    utilisateur: String,
    mot_de_passe: String,
    recus: Arc<Mutex<Vec<String>>>,
    tache: tokio::task::JoinHandle<()>,
}

impl Drop for Faux {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

impl Faux {
    async fn demarrer(hello: String, quand: QuandHello, script: Script) -> Faux {
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        let ecoute = ok(
            tokio::net::TcpListener::bind(("127.0.0.1", 0)).await,
            "écoute du faux serveur",
        );
        let port = ok(ecoute.local_addr(), "adresse du faux serveur").port();
        let cle = ok(
            russh::keys::PrivateKey::new(
                KeypairData::Ed25519(Ed25519Keypair::from_seed(&graine())),
                "",
            ),
            "clé d'hôte du faux serveur",
        );
        let configuration = Arc::new(russh::server::Config {
            keys: vec![cle],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let mot_de_passe = aleatoire("m");
        let recus = Arc::new(Mutex::new(Vec::new()));
        let mut serveur = ServeurFaux {
            config: ConfigFaux {
                mot_de_passe: mot_de_passe.clone(),
                hello_serveur: hello,
                quand,
                script,
            },
            recus: recus.clone(),
        };
        let tache = tokio::spawn(async move {
            let _ = serveur.run_on_socket(configuration, &ecoute).await;
        });
        Faux {
            port,
            utilisateur: aleatoire("u"),
            mot_de_passe,
            recus,
            tache,
        }
    }

    fn params(&self) -> ParametresConnexion {
        parametres(self.port, &self.utilisateur, &self.mot_de_passe)
    }

    fn messages_recus(&self) -> Vec<String> {
        self.recus.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------------------
// Négociation et trames, contre le simulateur
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.1-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connexion_base_11() {
    let banc = SimTest::demarrer(|_| {}).await;
    let session = banc.session().await;
    assert_eq!(session.version_base(), VersionBase::V1_1);
    assert!(session.id_session() > 0);
    let capacites = session.capacites_serveur();
    assert!(
        capacites.iter().any(|c| c == BASE_11),
        "base:1.1 absente des capacités du serveur"
    );
    assert!(
        capacites.iter().any(|c| c == BASE_10),
        "base:1.0 absente des capacités du serveur"
    );
    banc.arreter().await;
}

// exigence: RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connexion_base_10() {
    let banc = SimTest::demarrer(|config| config.versions_base = vec![VersionBase::V1_0]).await;
    let mut session = banc.session().await;
    assert_eq!(session.version_base(), VersionBase::V1_0);
    assert!(
        !session.capacites_serveur().iter().any(|c| c == BASE_11),
        "le serveur n'a pas annoncé base:1.1"
    );
    let reponse = ok(
        session.get_config(Datastore::Running, None).await,
        "get-config en 1.0",
    );
    assert!(reponse.ok);
    let requetes = requetes_recues(&banc.sim);
    let get_config: Vec<&MessageJournal> = requetes
        .iter()
        .filter(|m| m.xml.contains("get-config"))
        .collect();
    assert_eq!(get_config.len(), 1);
    assert!(
        get_config[0].octets.ends_with(FIN_10),
        "message client sans ]]>]]>"
    );
    assert!(
        !get_config[0].octets.starts_with(b"\n#"),
        "message client découpé en blocs alors que la base négociée est 1.0"
    );
    banc.arreter().await;
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trames_emises_base_11() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut session = banc.session().await;
    assert_eq!(session.version_base(), VersionBase::V1_1);
    let reponse = ok(
        session.get_config(Datastore::Running, None).await,
        "get-config en 1.1",
    );
    assert!(reponse.ok);
    let requetes = requetes_recues(&banc.sim);
    let get_config: Vec<&MessageJournal> = requetes
        .iter()
        .filter(|m| m.xml.contains("get-config"))
        .collect();
    assert_eq!(get_config.len(), 1);
    assert!(
        get_config[0].octets.starts_with(b"\n#"),
        "en-tête de bloc absent"
    );
    assert!(
        get_config[0].octets.ends_with(b"\n##\n"),
        "fin de message absente"
    );
    banc.arreter().await;
}

// exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-2, RFC6241-8.1-MUST-7, RFC6242-4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_client_conforme() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut session = banc.session().await;
    // un échange complet garantit que le simulateur a traité le <hello> du client
    let reponse = ok(
        session.get_config(Datastore::Running, None).await,
        "get-config",
    );
    assert!(reponse.ok);
    let recus: Vec<MessageJournal> = banc
        .sim
        .journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu)
        .collect();
    let premier = some(recus.first(), "premier message reçu par le simulateur");
    let hello = ok(NoeudXml::analyser(&premier.xml), "<hello> du client");
    assert_eq!(hello.nom, "hello");
    assert_eq!(hello.espace_noms.as_deref(), Some(NS_NETCONF_BASE));
    let capacites = some(
        hello.enfant(Some(NS_NETCONF_BASE), "capabilities"),
        "<capabilities>",
    );
    let urns: Vec<String> = capacites
        .enfants_nommes(Some(NS_NETCONF_BASE), "capability")
        .iter()
        .filter_map(|c| c.texte.clone())
        .collect();
    assert!(
        urns.iter().any(|u| u == BASE_11),
        "base:1.1 absente du <hello> du client"
    );
    assert!(
        urns.iter().any(|u| u == BASE_10),
        "base:1.0 absente du <hello> du client"
    );
    assert!(
        !premier.xml.contains("session-id"),
        "le <hello> du client porte un <session-id>"
    );
    assert!(
        premier.octets.ends_with(FIN_10),
        "le <hello> du client doit être suivi de ]]>]]> (RFC 6242 §4.1)"
    );
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Négociation, contre de faux serveurs
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.1-MUST-10
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_sans_attendre() {
    let faux = Faux::demarrer(
        hello_serveur(Some(77), &[BASE_10, BASE_11]),
        QuandHello::ApresClient,
        script_ok(),
    )
    .await;
    let session = ok(
        borne(ClientNetconf::connecter(faux.params())).await,
        "connexion à un serveur qui attend le <hello> du client",
    );
    assert_eq!(session.id_session(), 77);
    assert_eq!(session.version_base(), VersionBase::V1_1);
}

// exigence: RFC6241-8.1-MUST-9
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_serveur_sans_session_id() {
    let faux = Faux::demarrer(
        hello_serveur(None, &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        script_ok(),
    )
    .await;
    let resultat = borne(ClientNetconf::connecter(faux.params())).await;
    assert!(
        matches!(resultat.err(), Some(ErreurClient::Hello { .. })),
        "un <hello> sans <session-id> doit donner ErreurClient::Hello"
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    for message in faux.messages_recus() {
        assert!(
            !message.contains("close-session"),
            "le client ne doit pas envoyer de <close-session> : {message}"
        );
    }
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hello_sans_version_commune() {
    let faux = Faux::demarrer(
        hello_serveur(Some(5), &["urn:ietf:params:netconf:base:2.0"]),
        QuandHello::Immediat,
        script_ok(),
    )
    .await;
    let resultat = borne(ClientNetconf::connecter(faux.params())).await;
    assert!(
        matches!(resultat.err(), Some(ErreurClient::Hello { .. })),
        "aucune version commune doit donner ErreurClient::Hello"
    );
}

// ---------------------------------------------------------------------------------------
// message-id
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_id_croissant() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut session = banc.session().await;
    let mut identifiants = Vec::new();
    for _ in 0..3 {
        let reponse = ok(
            session
                .rpc("<get-config><source><running/></source></get-config>")
                .await,
            "rpc",
        );
        assert!(reponse.ok);
        assert!(reponse.erreurs.is_empty());
        identifiants.push(reponse.message_id);
    }
    let distincts: std::collections::BTreeSet<&String> = identifiants.iter().collect();
    assert_eq!(
        distincts.len(),
        3,
        "trois message-id distincts attendus : {identifiants:?}"
    );
    assert!(identifiants.iter().all(|i| !i.is_empty()));
    // les réponses sont associées aux requêtes réellement envoyées
    let envoyes: Vec<String> = session
        .journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Envoye && !m.xml.contains("hello"))
        .map(|m| {
            some(
                attribut(&ok(NoeudXml::analyser(&m.xml), "rpc envoyé"), "message-id"),
                "message-id envoyé",
            )
        })
        .collect();
    assert_eq!(envoyes, identifiants);
    banc.arreter().await;
}

// exigence: RFC6241-4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn message_id_incoherent() {
    let script: Script = Arc::new(|_, _| vec![cadre_11(&reponse_ok("zzz-autre"))]);
    let faux = Faux::demarrer(
        hello_serveur(Some(9), &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        script,
    )
    .await;
    let mut session = ok(
        borne(ClientNetconf::connecter(faux.params())).await,
        "connexion",
    );
    let resultat = borne(session.rpc("<get/>")).await;
    let envoye = id_de(&some(
        faux.messages_recus().get(1).cloned(),
        "requête reçue par le faux serveur",
    ));
    match resultat {
        Err(ErreurClient::MessageIdIncoherent { attendu, recu }) => {
            assert_eq!(attendu, envoye);
            assert_eq!(recu, "zzz-autre");
        }
        autre => panic!(
            "ErreurClient::MessageIdIncoherent attendue, obtenu ok={}",
            autre.is_ok()
        ),
    }
}

// ---------------------------------------------------------------------------------------
// Trames hostiles
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trames_hostiles() {
    let script: Script = Arc::new(|rang, requete| match rang {
        // réponse découpée en blocs d'un octet, un bloc par écriture
        0 => cadre_11_blocs_de_un(&reponse_ok(&id_de(requete))),
        // deux messages complets collés dans une seule écriture
        1 => {
            let mut collees = cadre_11(&reponse_ok("glue-1"));
            collees.extend(cadre_11(&reponse_ok("glue-2")));
            vec![collees]
        }
        // la réponse a déjà été envoyée avec la précédente
        2 => Vec::new(),
        // un octet par écriture, en-têtes de bloc compris
        _ => un_octet_par_ecriture(cadre_11(&reponse_ok(&id_de(requete)))),
    });
    let faux = Faux::demarrer(
        hello_serveur(Some(3), &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        script,
    )
    .await;
    let mut session = ok(
        borne(ClientNetconf::connecter(faux.params())).await,
        "connexion",
    );
    assert_eq!(session.version_base(), VersionBase::V1_1);

    let premiere = ok(
        borne(session.rpc("<get/>")).await,
        "réponse en blocs d'un octet",
    );
    assert!(premiere.ok);
    assert!(premiere.erreurs.is_empty());
    let envoye = id_de(&some(
        faux.messages_recus().get(1).cloned(),
        "première requête",
    ));
    assert_eq!(premiere.message_id, envoye);

    let requete =
        |id: &str| format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{id}\"><get/></rpc>");
    let deuxieme = ok(
        borne(session.rpc_brut(&requete("glue-1"))).await,
        "premier message collé",
    );
    assert!(
        deuxieme.contains("glue-1"),
        "réponse inattendue : {deuxieme}"
    );
    let troisieme = ok(
        borne(session.rpc_brut(&requete("glue-2"))).await,
        "second message collé",
    );
    assert!(
        troisieme.contains("glue-2"),
        "réponse inattendue : {troisieme}"
    );

    let derniere = ok(
        borne(session.rpc("<get/>")).await,
        "réponse octet par octet",
    );
    assert!(derniere.ok);
    assert!(derniere.erreurs.is_empty());
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trame_serveur_invalide() {
    let script: Script = Arc::new(|_, _| vec![b"\n#zz\n".to_vec()]);
    let faux = Faux::demarrer(
        hello_serveur(Some(4), &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        script,
    )
    .await;
    let mut session = ok(
        borne(ClientNetconf::connecter(faux.params())).await,
        "connexion",
    );
    let resultat = borne(session.rpc("<get/>")).await;
    assert!(
        matches!(resultat, Err(ErreurClient::Trame { .. })),
        "une trame invalide doit donner ErreurClient::Trame"
    );
}

// ---------------------------------------------------------------------------------------
// Contenu des réponses
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ok_avec_avertissement() {
    let script: Script = Arc::new(|_, requete| {
        let reponse = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{}\"><rpc-error><error-type>application</error-type><error-tag>operation-failed</error-tag><error-severity>warning</error-severity><error-message>attention</error-message></rpc-error><ok/></rpc-reply>",
            id_de(requete)
        );
        vec![cadre_11(&reponse)]
    });
    let faux = Faux::demarrer(
        hello_serveur(Some(6), &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        script,
    )
    .await;
    let mut session = ok(
        borne(ClientNetconf::connecter(faux.params())).await,
        "connexion",
    );
    let reponse = ok(borne(session.rpc("<get/>")).await, "rpc");
    assert!(reponse.ok, "un avertissement ne rend pas la réponse fausse");
    assert_eq!(reponse.erreurs.len(), 1);
    assert_eq!(reponse.erreurs[0].severite, Severite::Warning);
    assert_eq!(reponse.erreurs[0].tag, TagErreur::OperationFailed);
    assert_eq!(reponse.erreurs[0].type_erreur, TypeErreur::Application);
    assert_eq!(reponse.erreurs[0].message.as_deref(), Some("attention"));
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reponse_vide_est_ok() {
    let script: Script = Arc::new(|_, requete| {
        let reponse = format!(
            "<rpc-reply xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{}\"/>",
            id_de(requete)
        );
        vec![cadre_11(&reponse)]
    });
    let faux = Faux::demarrer(
        hello_serveur(Some(8), &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        script,
    )
    .await;
    let mut session = ok(
        borne(ClientNetconf::connecter(faux.params())).await,
        "connexion",
    );
    let reponse = ok(borne(session.rpc("<get/>")).await, "rpc");
    assert!(
        reponse.ok,
        "une réponse sans <rpc-error> est ok, même sans <ok/> ni <data>"
    );
    assert!(reponse.erreurs.is_empty());
    assert!(reponse.donnees.is_none());
    assert!(reponse.brut.contains("rpc-reply"));
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn operations_simulateur() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut s = banc.session().await;
    let defaut = OptionsEdition::default();

    let r = ok(s.get_config(Datastore::Running, None).await, "get-config");
    assert!(r.ok);
    assert!(r.erreurs.is_empty());
    assert_eq!(interfaces(&r), paires(&[("e1", "1500")]));

    let r = ok(s.get(None).await, "get");
    assert!(r.ok);
    assert_eq!(interfaces(&r), paires(&[("e1", "1500")]));

    let filtre_e1 = format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>e1</name></interface></interfaces>"
    );
    let r = ok(
        s.get_config(Datastore::Running, Some(&filtre_e1)).await,
        "get-config filtré",
    );
    assert!(r.ok);
    assert_eq!(interfaces(&r), paires(&[("e1", "1500")]));
    let filtre_absent = format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>zzz</name></interface></interfaces>"
    );
    let r = ok(
        s.get_config(Datastore::Running, Some(&filtre_absent)).await,
        "get-config filtré",
    );
    assert!(r.ok);
    assert!(
        interfaces(&r).is_empty(),
        "le filtre doit être transmis au serveur"
    );

    let r = ok(s.lock(Datastore::Candidate).await, "lock");
    assert!(r.ok);
    let r = ok(
        s.copy_config(Datastore::Candidate, "<running/>").await,
        "copy-config",
    );
    assert!(r.ok);
    let r = ok(
        s.edit_config(Datastore::Candidate, &interface_xml("e2", 9000), defaut)
            .await,
        "edit-config",
    );
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&r), paires(&[("e1", "1500"), ("e2", "9000")]));
    let r = ok(
        s.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(interfaces(&r), paires(&[("e1", "1500")]));

    let r = ok(s.commit().await, "commit");
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(interfaces(&r), paires(&[("e1", "1500"), ("e2", "9000")]));

    let r = ok(
        s.edit_config(Datastore::Candidate, &interface_xml("e3", 1), defaut)
            .await,
        "edit-config",
    );
    assert!(r.ok);
    let r = ok(s.discard_changes().await, "discard-changes");
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&r), paires(&[("e1", "1500"), ("e2", "9000")]));

    let r = ok(s.unlock(Datastore::Candidate).await, "unlock");
    assert!(r.ok);
    let r = ok(
        s.edit_config(Datastore::Running, &interface_xml("e4", 576), defaut)
            .await,
        "edit-config running",
    );
    assert!(r.ok);
    let r = ok(
        s.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(
        interfaces(&r),
        paires(&[("e1", "1500"), ("e2", "9000"), ("e4", "576")])
    );
    let r = ok(s.delete_config(Datastore::Candidate).await, "delete-config");
    assert!(r.ok);
    banc.arreter().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rpc_error_n_est_pas_erreur_client() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut premiere = banc.session().await;
    let mut seconde = banc.session().await;
    let r = ok(premiere.lock(Datastore::Running).await, "premier lock");
    assert!(r.ok);
    let r = ok(
        seconde.lock(Datastore::Running).await,
        "second lock : Ok(ReponseRpc), pas une ErreurClient",
    );
    assert!(!r.ok);
    assert_eq!(r.erreurs.len(), 1);
    let erreur = &r.erreurs[0];
    assert_eq!(erreur.tag, TagErreur::LockDenied);
    assert_eq!(erreur.type_erreur, TypeErreur::Protocol);
    assert_eq!(erreur.severite, Severite::Error);
    let detenteur = premiere.id_session().to_string();
    assert!(
        erreur
            .info
            .iter()
            .any(|e| e.nom == "session-id" && e.texte.as_deref() == Some(detenteur.as_str())),
        "error-info doit porter le session-id du détenteur du verrou"
    );
    banc.arreter().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_session() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut premiere = banc.session().await;
    let mut seconde = banc.session().await;
    attendre_sessions(&banc.sim, 2).await;
    let r = ok(
        seconde.kill_session(premiere.id_session()).await,
        "kill-session",
    );
    assert!(r.ok);
    attendre_sessions(&banc.sim, 1).await;
    let suite = borne(premiere.get_config(Datastore::Running, None)).await;
    assert!(
        matches!(suite, Err(ErreurClient::SessionFermee)),
        "la session tuée doit répondre ErreurClient::SessionFermee, ok={}",
        suite.is_ok()
    );
    banc.arreter().await;
}

// exigence: RFC6242-5-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_session() {
    let banc = SimTest::demarrer(|_| {}).await;
    let session = banc.session().await;
    attendre_sessions(&banc.sim, 1).await;
    let reponse = ok(borne(session.close_session()).await, "close-session");
    assert!(reponse.ok);
    let brut = ok(NoeudXml::analyser(&reponse.brut), "réponse brute");
    assert_eq!(brut.nom, "rpc-reply");
    assert!(
        brut.enfants.iter().any(|e| e.nom == "ok"),
        "<ok/> attendu : {}",
        reponse.brut
    );
    attendre_sessions(&banc.sim, 0).await;
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Connexion
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_refusee() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut params = banc.params();
    params.secret = Secret::MotDePasse(aleatoire("faux"));
    let resultat = borne(ClientNetconf::connecter(params)).await;
    match resultat {
        Err(ErreurClient::Authentification { utilisateur }) => {
            assert_eq!(utilisateur, banc.utilisateur);
        }
        autre => panic!(
            "ErreurClient::Authentification attendue, obtenu ok={}",
            autre.is_ok()
        ),
    }
    banc.arreter().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cle_hote_empreinte() {
    let banc = SimTest::demarrer(|_| {}).await;
    let vraie = banc.sim.empreinte_cle_hote();
    assert!(vraie.starts_with("SHA256:"));

    let mut params = banc.params();
    params.cle_hote = PolitiqueCleHote::Empreinte(vraie.clone());
    let session = ok(
        borne(ClientNetconf::connecter(params)).await,
        "empreinte correcte",
    );
    assert!(session.id_session() > 0);

    let fausse = format!("SHA256:{}", "A".repeat(43));
    assert_ne!(fausse, vraie);
    let mut params = banc.params();
    params.cle_hote = PolitiqueCleHote::Empreinte(fausse.clone());
    match borne(ClientNetconf::connecter(params)).await {
        Err(ErreurClient::CleHoteRefusee { attendue, recue }) => {
            assert_eq!(attendue, fausse);
            assert_eq!(recue, vraie);
        }
        autre => panic!(
            "ErreurClient::CleHoteRefusee attendue, obtenu ok={}",
            autre.is_ok()
        ),
    }
    banc.arreter().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connexion_impossible() {
    let port = port_ferme();
    let resultat = borne(ClientNetconf::connecter(parametres(port, "u", "m"))).await;
    match resultat {
        Err(ErreurClient::Connexion {
            hote,
            port: port_vise,
            ..
        }) => {
            assert_eq!(hote, "127.0.0.1");
            assert_eq!(port_vise, port);
        }
        autre => panic!(
            "ErreurClient::Connexion attendue, obtenu ok={}",
            autre.is_ok()
        ),
    }
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delai_depasse() {
    let muet: Script = Arc::new(|_, _| Vec::new());
    let faux = Faux::demarrer(
        hello_serveur(Some(11), &[BASE_10, BASE_11]),
        QuandHello::Immediat,
        muet,
    )
    .await;
    let mut params = faux.params();
    // 1 s : le délai s'applique séparément à la connexion et à chaque échange (contrat §15.7) ;
    // cette marge évite un faux échec de la connexion en debug, sous couverture ou mutation
    params.delai = Duration::from_secs(1);
    let mut session = ok(borne(ClientNetconf::connecter(params)).await, "connexion");
    let debut = Instant::now();
    let resultat = borne(session.rpc("<get/>")).await;
    let ecoule = debut.elapsed();
    match resultat {
        Err(ErreurClient::Delai { duree, .. }) => assert_eq!(duree, Duration::from_secs(1)),
        autre => panic!("ErreurClient::Delai attendue, obtenu ok={}", autre.is_ok()),
    }
    assert!(
        ecoule >= Duration::from_millis(900),
        "délai trop court : {ecoule:?}"
    );
    assert!(
        ecoule < Duration::from_secs(4),
        "délai trop long : {ecoule:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Journal et secrets
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn journal_client() {
    let banc = SimTest::demarrer(|_| {}).await;
    let mut session = banc.session().await;
    for _ in 0..2 {
        let r = ok(
            session
                .rpc("<get-config><source><running/></source></get-config>")
                .await,
            "rpc",
        );
        assert!(r.ok);
    }
    let echanges: Vec<MessageJournal> = session
        .journal()
        .into_iter()
        .filter(|m| !m.xml.contains("hello"))
        .collect();
    assert_eq!(echanges.len(), 4, "deux envoyés et deux reçus attendus");
    let sens: Vec<Sens> = echanges.iter().map(|m| m.sens).collect();
    // vue client : Envoye = envoyé par le client
    assert_eq!(
        sens,
        vec![Sens::Envoye, Sens::Recu, Sens::Envoye, Sens::Recu]
    );
    let racines: Vec<NoeudXml> = echanges
        .iter()
        .map(|m| ok(NoeudXml::analyser(&m.xml), "message du journal"))
        .collect();
    let noms: Vec<&str> = racines.iter().map(|r| r.nom.as_str()).collect();
    assert_eq!(noms, vec!["rpc", "rpc-reply", "rpc", "rpc-reply"]);
    let ids: Vec<String> = racines
        .iter()
        .map(|r| some(attribut(r, "message-id"), "message-id"))
        .collect();
    assert_eq!(ids[0], ids[1]);
    assert_eq!(ids[2], ids[3]);
    assert_ne!(ids[0], ids[2]);
    assert!(
        echanges
            .iter()
            .all(|m| m.session_id == session.id_session())
    );
    banc.arreter().await;
}

// exigence: BRIEF-SEC-5
#[test]
fn secret_masque() {
    let mot_de_passe = aleatoire("secret");
    let texte = format!("{:?}", Secret::MotDePasse(mot_de_passe.clone()));
    assert!(
        !texte.contains(&mot_de_passe),
        "le mot de passe apparaît dans Debug"
    );
    assert!(texte.contains("***"));

    let chemin = aleatoire("cle-privee-");
    let texte = format!("{:?}", Secret::ClePrivee(std::path::PathBuf::from(&chemin)));
    assert!(
        !texte.contains(&chemin),
        "le chemin de la clé privée apparaît dans Debug"
    );
    assert!(texte.contains("***"));

    let params = parametres(830, "utilisateur", &mot_de_passe);
    let texte = format!("{params:?}");
    assert!(
        !texte.contains(&mot_de_passe),
        "le mot de passe apparaît dans le Debug des paramètres"
    );
}

// ---------------------------------------------------------------------------------------
// Propriété : ce qui est envoyé est relu
// ---------------------------------------------------------------------------------------

fn normaliser(texte: &str) -> String {
    texte.split_whitespace().collect::<Vec<_>>().join(" ")
}

async fn aller_retour(interfaces_envoyees: BTreeMap<String, (u32, String)>) -> Result<(), String> {
    let banc = SimTest::demarrer(|config| config.config_initiale = None).await;
    let mut session = banc.session().await;
    let mut conteneur = NoeudXml::element(Some(NS_IF), "interfaces");
    for (nom, (mtu, description)) in &interfaces_envoyees {
        conteneur = conteneur.avec_enfant(
            NoeudXml::element(Some(NS_IF), "interface")
                .avec_enfant(NoeudXml::element(Some(NS_IF), "name").avec_texte(nom))
                .avec_enfant(NoeudXml::element(Some(NS_IF), "mtu").avec_texte(&mtu.to_string()))
                .avec_enfant(NoeudXml::element(Some(NS_IF), "description").avec_texte(description)),
        );
    }
    let envoi = borne(session.edit_config(
        Datastore::Running,
        &conteneur.serialiser(),
        OptionsEdition::default(),
    ))
    .await
    .map_err(|e| format!("edit-config : {e:?}"))?;
    if !envoi.ok {
        return Err(format!("edit-config refusé : {:?}", envoi.erreurs));
    }
    let relu = borne(session.get_config(Datastore::Running, None))
        .await
        .map_err(|e| format!("get-config : {e:?}"))?;
    let donnees = relu.donnees.ok_or("get-config sans <data>")?;
    let mut obtenu: BTreeMap<String, (u32, String)> = BTreeMap::new();
    if let Some(conteneur) = donnees.enfant(Some(NS_IF), "interfaces") {
        for interface in conteneur.enfants_nommes(Some(NS_IF), "interface") {
            let texte = |nom: &str| {
                interface
                    .enfant(Some(NS_IF), nom)
                    .and_then(|n| n.texte.clone())
                    .unwrap_or_default()
            };
            let mtu = texte("mtu")
                .parse::<u32>()
                .map_err(|e| format!("mtu : {e}"))?;
            obtenu.insert(texte("name"), (mtu, normaliser(&texte("description"))));
        }
    }
    banc.arreter().await;
    let attendu: BTreeMap<String, (u32, String)> = interfaces_envoyees
        .into_iter()
        .map(|(nom, (mtu, description))| (nom, (mtu, normaliser(&description))))
        .collect();
    if obtenu == attendu {
        Ok(())
    } else {
        Err(format!("relu {obtenu:?} au lieu de {attendu:?}"))
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 20,
        max_shrink_iters: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-4
    #[test]
    fn prop_messages_varies(
        interfaces_envoyees in proptest::collection::btree_map(
            "[a-z][a-z0-9]{0,5}",
            (64u32..9000, "[a-z&<>]{1,5}( [a-z&<>]{1,5}){0,2}"),
            1..4,
        )
    ) {
        let executeur = ok(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build(),
            "exécuteur tokio",
        );
        let resultat = executeur.block_on(aller_retour(interfaces_envoyees));
        prop_assert!(resultat.is_ok(), "{:?}", resultat);
    }
}
