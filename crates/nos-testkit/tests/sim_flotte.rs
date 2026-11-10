//! Tests d'acceptation (WP016T) : flotte de simulateurs dans un seul processus (noms,
//! adresses, ports, surcharges, configuration partagée, mille équipements, mémoire bornée).
//!
//! Ces tests tournent sous Linux ou WSL2. Ils sont exécutés l'un après l'autre dans le
//! processus (verrou commun) pour que les mesures de mémoire et de durée ne se gênent pas.
//! Les mille équipements demandent une limite de descripteurs de fichiers d'au moins 4 096
//! (`ulimit -n 4096`) : `flotte_limite_fichiers` le vérifie et échoue sinon.
//!
//! Le client SSH ci-dessous est volontairement brut : sous-système `netconf`, trames
//! `]]>]]>` découpées par le test, sans `client_netconf` (WP017). Les identifiants sont
//! générés à l'exécution.

use std::collections::{BTreeMap, HashSet};
use std::error::Error;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nos_testkit::sim_comportements::{Comportements, GenerateurConfig, Latence};
use nos_testkit::sim_flotte::{ConfigFlotte, Flotte, PoigneeFlotte, memoire_residente_octets};
use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, ErreurSimulateur};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger};
use russh::keys::PublicKeyOrCertificate;
use russh::{Channel, ChannelMsg, client};

type Res<T> = Result<T, Box<dyn Error>>;

const NS: &str = "urn:nosopensource:testkit:exemple";
const BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
const GET_CONFIG: &str = "<get-config><source><running/></source></get-config>";
const HELLO_CLIENT: &str = "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>";
const MIO: u64 = 1024 * 1024;
const KIO: u64 = 1024;

/// Un seul test de ce fichier tourne à la fois dans le processus.
static VERROU: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------- aides générales

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn hasard() -> u64 {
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
    utilisateur: String,
    mot_de_passe: String,
}

fn identifiants() -> Id {
    Id {
        utilisateur: format!("u{:016x}", hasard()),
        mot_de_passe: format!("m{:016x}{:016x}", hasard(), hasard()),
    }
}

fn config_initiale() -> Res<NoeudXml> {
    let texte = format!(
        "<data xmlns=\"{NS_NETCONF_BASE}\"><systeme xmlns=\"{NS}\"><nom>initial</nom></systeme></data>"
    );
    Ok(NoeudXml::analyser(&texte)?)
}

fn nom_systeme(data: &NoeudXml) -> Option<String> {
    data.enfant(Some(NS), "systeme")?
        .enfant(Some(NS), "nom")?
        .texte
        .clone()
}

fn gabarit(id: &Id, config: Arc<NoeudXml>, schema: SchemaLeger) -> ConfigSimulateur {
    let mut gabarit = ConfigSimulateur::nouvelle(
        "gabarit",
        Authentification::MotDePasse {
            utilisateur: id.utilisateur.clone(),
            mot_de_passe: id.mot_de_passe.clone(),
        },
    );
    gabarit.config_initiale = Some(config);
    gabarit.schema = schema;
    gabarit
}

fn config_flotte(
    nombre: usize,
    gabarit: ConfigSimulateur,
    port_base: u16,
    surcharges: BTreeMap<usize, Comportements>,
) -> ConfigFlotte {
    ConfigFlotte {
        prefixe_nom: "sim".into(),
        nombre,
        gabarit,
        ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        port_base,
        surcharges,
    }
}

/// Démarre une flotte de `nombre` équipements, config initiale d'une ligne de données.
async fn flotte_simple(nombre: usize) -> Res<(PoigneeFlotte, Id, Arc<NoeudXml>)> {
    let id = identifiants();
    let initiale = Arc::new(config_initiale()?);
    let g = gabarit(&id, Arc::clone(&initiale), SchemaLeger::vide());
    let flotte = Flotte::demarrer(config_flotte(nombre, g, 0, BTreeMap::new())).await?;
    Ok((flotte, id, initiale))
}

fn noms_attendus(nombre: usize) -> Vec<String> {
    (1..=nombre).map(|i| format!("sim{i:05}")).collect()
}

fn adresse_de(flotte: &PoigneeFlotte, nom: &str) -> Res<SocketAddr> {
    flotte
        .equipements()
        .into_iter()
        .find(|(n, _)| n == nom)
        .map(|(_, a)| a)
        .ok_or_else(|| format!("équipement {nom} introuvable").into())
}

async fn accepte_une_connexion(adresse: SocketAddr) -> bool {
    matches!(
        tokio::time::timeout(
            Duration::from_secs(2),
            tokio::net::TcpStream::connect(adresse)
        )
        .await,
        Ok(Ok(_))
    )
}

fn memoire() -> Res<u64> {
    memoire_residente_octets()
        .ok_or_else(|| "mémoire résidente indisponible (Linux ou WSL2 requis)".into())
}

// ---------------------------------------------------------------- réponses XML

fn analyser(texte: &str) -> Res<NoeudXml> {
    Ok(NoeudXml::analyser(texte)?)
}

fn identifiant_message(reponse: &NoeudXml) -> Option<&str> {
    reponse
        .attributs
        .iter()
        .find(|a| a.nom == "message-id")
        .map(|a| a.valeur.as_str())
}

fn est_ok(reponse: &NoeudXml) -> bool {
    reponse.nom == "rpc-reply"
        && reponse.espace_noms.as_deref() == Some(NS_NETCONF_BASE)
        && reponse.enfant(Some(NS_NETCONF_BASE), "ok").is_some()
}

fn donnees(reponse: &NoeudXml) -> Option<&NoeudXml> {
    reponse.enfant(Some(NS_NETCONF_BASE), "data")
}

// ---------------------------------------------------------------- client SSH brut

struct Hote;

impl client::Handler for Hote {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _cle: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Debug)]
enum Lecture {
    Message(String),
    Ferme,
    Silence,
}

struct Ssh {
    _handle: client::Handle<Hote>,
    canal: Channel<client::Msg>,
    tampon: Vec<u8>,
    compteur: u32,
}

fn extraire(tampon: &mut Vec<u8>) -> Option<String> {
    let marque = b"]]>]]>";
    let position = tampon.windows(marque.len()).position(|f| f == marque)?;
    let reste = tampon.split_off(position + marque.len());
    let mut message = std::mem::replace(tampon, reste);
    message.truncate(position);
    Some(String::from_utf8_lossy(&message).into_owned())
}

fn attendre(lecture: Lecture, contexte: &str) -> Res<String> {
    match lecture {
        Lecture::Message(m) => Ok(m),
        Lecture::Ferme => Err(format!("canal fermé : {contexte}").into()),
        Lecture::Silence => Err(format!("aucune réponse : {contexte}").into()),
    }
}

impl Ssh {
    async fn connecter_interne(adresse: SocketAddr, id: &Id) -> Res<Ssh> {
        let config = Arc::new(client::Config::default());
        let mut handle = client::connect(config, adresse, Hote).await?;
        let auth = handle
            .authenticate_password(id.utilisateur.clone(), id.mot_de_passe.clone())
            .await?;
        if !auth.success() {
            return Err("authentification refusée".into());
        }
        let canal = handle.channel_open_session().await?;
        canal.request_subsystem(true, "netconf").await?;
        Ok(Ssh {
            _handle: handle,
            canal,
            tampon: Vec::new(),
            compteur: 0,
        })
    }

    async fn connecter(adresse: SocketAddr, id: &Id) -> Res<Ssh> {
        match tokio::time::timeout(
            Duration::from_secs(20),
            Self::connecter_interne(adresse, id),
        )
        .await
        {
            Ok(resultat) => resultat,
            Err(_) => Err("délai de connexion SSH dépassé".into()),
        }
    }

    async fn envoyer(&mut self, message: &str) -> Res<()> {
        let mut octets = message.as_bytes().to_vec();
        octets.extend_from_slice(b"]]>]]>");
        self.canal.data(&octets[..]).await?;
        Ok(())
    }

    async fn lire(&mut self, delai: Duration) -> Lecture {
        let limite = Instant::now() + delai;
        loop {
            if let Some(message) = extraire(&mut self.tampon) {
                return Lecture::Message(message);
            }
            let reste = limite.saturating_duration_since(Instant::now());
            match tokio::time::timeout(reste, self.canal.wait()).await {
                Err(_) => return Lecture::Silence,
                Ok(None) => return Lecture::Ferme,
                Ok(Some(ChannelMsg::Data { data })) => self.tampon.extend_from_slice(&data),
                Ok(Some(
                    ChannelMsg::Eof
                    | ChannelMsg::Close
                    | ChannelMsg::Failure
                    | ChannelMsg::OpenFailure(_),
                )) => return Lecture::Ferme,
                Ok(Some(_)) => {}
            }
        }
    }

    /// Lit le `<hello>` du serveur, envoie celui du client (base 1.0 seulement) et renvoie
    /// le texte du `<hello>` du serveur.
    async fn hello(&mut self) -> Res<String> {
        let serveur = attendre(
            self.lire(Duration::from_secs(10)).await,
            "<hello> du serveur",
        )?;
        self.envoyer(HELLO_CLIENT).await?;
        Ok(serveur)
    }

    /// Envoie un `<rpc>` et renvoie son `message-id`.
    async fn envoyer_rpc(&mut self, corps: &str) -> Res<String> {
        self.compteur += 1;
        let identifiant = self.compteur.to_string();
        let message =
            format!("<rpc xmlns=\"{NS_NETCONF_BASE}\" message-id=\"{identifiant}\">{corps}</rpc>");
        self.envoyer(&message).await?;
        Ok(identifiant)
    }

    /// Envoie un `<rpc>` et exige une réponse analysée, dans un délai de 10 s.
    async fn rpc_reponse(&mut self, corps: &str) -> Res<(String, NoeudXml)> {
        let identifiant = self.envoyer_rpc(corps).await?;
        let texte = attendre(self.lire(Duration::from_secs(10)).await, corps)?;
        Ok((identifiant, analyser(&texte)?))
    }
}

/// Se connecte à un équipement, échange les `<hello>` et vérifie un `get-config` normal.
/// Renvoie le temps mis par le `get-config`.
async fn interroger(
    adresse: SocketAddr,
    id: &Id,
    attendu: &[NoeudXml],
) -> Res<(Duration, Vec<NoeudXml>)> {
    let mut ssh = Ssh::connecter(adresse, id).await?;
    let hello = analyser(&ssh.hello().await?)?;
    assert_eq!(hello.nom, "hello");
    let session = hello
        .enfant(Some(NS_NETCONF_BASE), "session-id")
        .and_then(|s| s.texte.as_deref())
        .and_then(|t| t.parse::<u32>().ok());
    assert!(
        session.is_some_and(|s| s > 0),
        "session-id attendu dans le <hello>"
    );
    let capacites = hello
        .enfant(Some(NS_NETCONF_BASE), "capabilities")
        .ok_or("<capabilities> attendu")?;
    assert!(
        capacites
            .enfants_nommes(Some(NS_NETCONF_BASE), "capability")
            .iter()
            .any(|c| c.texte.as_deref() == Some(BASE_1_0)),
        "la base 1.0 doit être annoncée"
    );

    let debut = Instant::now();
    let (identifiant, reponse) = ssh.rpc_reponse(GET_CONFIG).await?;
    let ecoule = debut.elapsed();
    assert_eq!(reponse.nom, "rpc-reply");
    assert_eq!(identifiant_message(&reponse), Some(identifiant.as_str()));
    let data = donnees(&reponse).ok_or("<data> attendu")?;
    assert_eq!(data.enfants, attendu);
    Ok((ecoule, data.enfants.clone()))
}

// ================================================================ petites flottes

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_noms_adresses() -> Res<()> {
    let _g = VERROU.lock().await;
    let (flotte, _id, _initiale) = flotte_simple(10).await?;
    assert_eq!(flotte.nombre(), 10);

    let equipements = flotte.equipements();
    let noms: Vec<String> = equipements.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(noms, noms_attendus(10));
    assert_eq!(noms.first().map(String::as_str), Some("sim00001"));
    assert_eq!(noms.last().map(String::as_str), Some("sim00010"));

    let adresses: HashSet<SocketAddr> = equipements.iter().map(|(_, a)| *a).collect();
    assert_eq!(adresses.len(), 10, "dix adresses distinctes");
    for (nom, adresse) in &equipements {
        assert_eq!(adresse.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(adresse.port(), 0);
        let sim = flotte
            .simulateur(nom)
            .ok_or_else(|| format!("simulateur {nom} introuvable"))?;
        assert_eq!(sim.nom(), nom);
        assert_eq!(sim.adresse(), *adresse);
    }
    assert!(flotte.simulateur("sim00011").is_none());
    assert!(flotte.simulateur("sim00000").is_none());
    assert!(flotte.simulateur("sim").is_none());
    flotte.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_repond() -> Res<()> {
    let _g = VERROU.lock().await;
    let (flotte, id, initiale) = flotte_simple(10).await?;
    let equipements = flotte.equipements();
    // Trois équipements : le premier, un du milieu, le dernier.
    let mut interroges = Vec::new();
    for position in [0, 4, 9] {
        let (nom, adresse) = &equipements[position];
        let (_, enfants) = interroger(*adresse, &id, &initiale.enfants)
            .await
            .map_err(|e| format!("{nom} : {e}"))?;
        assert_eq!(enfants, initiale.enfants, "{nom} : contenu de get-config");
        assert_eq!(
            nom_systeme(&NoeudXml {
                enfants: enfants.clone(),
                ..(*initiale).clone()
            })
            .as_deref(),
            Some("initial")
        );
        interroges.push(nom.clone());
    }
    assert_eq!(interroges, vec!["sim00001", "sim00005", "sim00010"]);
    flotte.arreter().await;
    Ok(())
}

fn plage_libre(taille: u16) -> Res<u16> {
    for _ in 0..500 {
        let base = 20_000 + u16::try_from(hasard() % 10_000)?;
        let mut ecouteurs = Vec::new();
        for i in 0..taille {
            match std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, base + i)) {
                Ok(ecouteur) => ecouteurs.push(ecouteur),
                Err(_) => break,
            }
        }
        if ecouteurs.len() == usize::from(taille) {
            return Ok(base);
        }
    }
    Err("aucune plage de ports libres trouvée".into())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_port_base() -> Res<()> {
    let _g = VERROU.lock().await;
    let base = plage_libre(5)?;
    let id = identifiants();
    let g = gabarit(&id, Arc::new(config_initiale()?), SchemaLeger::vide());
    let flotte = Flotte::demarrer(config_flotte(5, g, base, BTreeMap::new())).await?;

    let equipements = flotte.equipements();
    assert_eq!(equipements.len(), 5);
    let ports: Vec<u16> = equipements.iter().map(|(_, a)| a.port()).collect();
    assert_eq!(ports, (base..base + 5).collect::<Vec<u16>>());
    let noms: Vec<String> = equipements.iter().map(|(n, _)| n.clone()).collect();
    assert_eq!(noms, noms_attendus(5));
    for (_, adresse) in &equipements {
        assert!(
            accepte_une_connexion(*adresse).await,
            "{adresse} doit écouter"
        );
    }
    flotte.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_configuration_invalide() -> Res<()> {
    let _g = VERROU.lock().await;
    let id = identifiants();
    let g = gabarit(&id, Arc::new(config_initiale()?), SchemaLeger::vide());

    let zero = Flotte::demarrer(config_flotte(0, g.clone(), 0, BTreeMap::new())).await;
    assert!(
        matches!(zero, Err(ErreurSimulateur::Configuration { .. })),
        "zéro équipement : Configuration attendue"
    );

    // 65535 + 2 - 1 = 65536 : au-delà du dernier port.
    let trop_haut = Flotte::demarrer(config_flotte(2, g, 65535, BTreeMap::new())).await;
    assert!(
        matches!(trop_haut, Err(ErreurSimulateur::Configuration { .. })),
        "plage de ports hors limites : Configuration attendue"
    );
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_surcharge() -> Res<()> {
    let _g = VERROU.lock().await;
    let id = identifiants();
    let initiale = Arc::new(config_initiale()?);
    let g = gabarit(&id, Arc::clone(&initiale), SchemaLeger::vide());
    let mut surcharges = BTreeMap::new();
    surcharges.insert(
        3,
        Comportements {
            latence: Latence {
                fixe: ms(300),
                ..Latence::default()
            },
            ..Comportements::default()
        },
    );
    let flotte = Flotte::demarrer(config_flotte(5, g, 0, surcharges)).await?;

    let (lente, _) = interroger(adresse_de(&flotte, "sim00003")?, &id, &initiale.enfants).await?;
    assert!(
        lente >= ms(300),
        "sim00003 a répondu en {lente:?}, avant 300 ms"
    );
    assert!(
        lente < ms(800),
        "sim00003 a répondu en {lente:?}, bien après 300 ms"
    );

    for voisin in ["sim00002", "sim00004"] {
        let (rapide, _) = interroger(adresse_de(&flotte, voisin)?, &id, &initiale.enfants).await?;
        assert!(
            rapide < ms(300),
            "{voisin} a répondu en {rapide:?}, il n'est pas surchargé"
        );
    }
    flotte.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2, BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_config_partagee_puis_copiee() -> Res<()> {
    let _g = VERROU.lock().await;
    let (flotte, id, initiale) = flotte_simple(3).await?;
    let copie_de_reference = (*initiale).clone();

    let mut ssh = Ssh::connecter(adresse_de(&flotte, "sim00001")?, &id).await?;
    ssh.hello().await?;
    let corps = format!(
        "<edit-config><target><running/></target><config><systeme xmlns=\"{NS}\"><nom>modifie</nom></systeme></config></edit-config>"
    );
    let (_, reponse) = ssh.rpc_reponse(&corps).await?;
    assert!(est_ok(&reponse), "edit-config sur sim00001 : <ok/> attendu");

    let premier = flotte
        .simulateur("sim00001")
        .ok_or("sim00001 introuvable")?;
    assert_eq!(
        nom_systeme(&premier.config(Datastore::Running)).as_deref(),
        Some("modifie")
    );
    for autre in ["sim00002", "sim00003"] {
        let sim = flotte.simulateur(autre).ok_or("équipement introuvable")?;
        assert_eq!(
            sim.config(Datastore::Running),
            copie_de_reference,
            "{autre} doit garder la configuration initiale"
        );
    }
    // Vérifié aussi de bout en bout, par le réseau.
    interroger(
        adresse_de(&flotte, "sim00002")?,
        &id,
        &copie_de_reference.enfants,
    )
    .await?;

    // La configuration commune n'a pas été modifiée en place et reste partagée.
    assert_eq!(*initiale, copie_de_reference);
    assert!(
        Arc::strong_count(&initiale) >= 3,
        "la configuration initiale doit rester partagée par les équipements non modifiés \
         (références : {})",
        Arc::strong_count(&initiale)
    );
    flotte.arreter().await;
    Ok(())
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_arreter() -> Res<()> {
    let _g = VERROU.lock().await;
    let (flotte, id, _initiale) = flotte_simple(5).await?;
    let equipements = flotte.equipements();
    assert_eq!(equipements.len(), 5);
    for (_, adresse) in &equipements {
        assert!(
            accepte_une_connexion(*adresse).await,
            "{adresse} doit écouter avant l'arrêt"
        );
    }
    // Une session ouverte pendant l'arrêt est fermée.
    let mut ssh = Ssh::connecter(equipements[0].1, &id).await?;
    ssh.hello().await?;

    flotte.arreter().await;

    for (nom, adresse) in &equipements {
        assert!(
            !accepte_une_connexion(*adresse).await,
            "{nom} ({adresse}) accepte encore des connexions après l'arrêt"
        );
    }
    let suite = ssh.lire(Duration::from_secs(5)).await;
    assert!(
        matches!(suite, Lecture::Ferme),
        "la session ouverte doit être fermée, obtenu {suite:?}"
    );
    Ok(())
}

// ================================================================ mille équipements et mémoire

// exigence: BRIEF-BANC-2, BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_mille() -> Res<()> {
    let _g = VERROU.lock().await;
    let id = identifiants();
    let (config, schema) = GenerateurConfig {
        lignes_cible: 200,
        graine: 1,
    }
    .generer();
    let enfants_initiaux = config.enfants.clone();
    let g = gabarit(&id, Arc::new(config), schema);
    let configuration = config_flotte(1000, g, 0, BTreeMap::new());

    let avant = memoire()?;
    let debut = Instant::now();
    let flotte = Flotte::demarrer(configuration).await?;
    let duree = debut.elapsed();
    let apres = memoire()?;

    assert_eq!(flotte.nombre(), 1000);
    assert!(
        duree <= Duration::from_secs(10),
        "démarrage en {duree:?}, plus de 10 s"
    );
    let ajoute = apres.saturating_sub(avant);
    assert!(
        ajoute <= 128 * MIO,
        "mémoire ajoutée : {} Mio, plus de 128 Mio",
        ajoute / MIO
    );

    let equipements = flotte.equipements();
    assert_eq!(equipements.len(), 1000);
    assert_eq!(
        equipements
            .iter()
            .map(|(_, a)| *a)
            .collect::<HashSet<_>>()
            .len(),
        1000,
        "mille adresses distinctes"
    );
    assert_eq!(equipements[0].0, "sim00001");
    assert_eq!(equipements[999].0, "sim01000");

    // Vingt équipements tirés au hasard répondent.
    let mut tires = HashSet::new();
    while tires.len() < 20 {
        tires.insert(usize::try_from(hasard() % 1000)?);
    }
    for position in tires {
        let (nom, adresse) = &equipements[position];
        interroger(*adresse, &id, &enfants_initiaux)
            .await
            .map_err(|e| format!("{nom} : {e}"))?;
    }
    flotte.arreter().await;
    Ok(())
}

// exigence: BRIEF-PERF-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_memoire_independante() -> Res<()> {
    let _g = VERROU.lock().await;
    let id = identifiants();
    // Configuration assez grande pour qu'une copie par équipement dépasse la borne.
    let (config, schema) = GenerateurConfig {
        lignes_cible: 4000,
        graine: 2,
    }
    .generer();
    let g = gabarit(&id, Arc::new(config), schema);
    let borne = 128 * KIO;

    let m0 = memoire()?;
    let petite = Flotte::demarrer(config_flotte(100, g.clone(), 0, BTreeMap::new())).await?;
    let m1 = memoire()?;
    let grande = Flotte::demarrer(config_flotte(1000, g, 0, BTreeMap::new())).await?;
    let m2 = memoire()?;
    assert_eq!(petite.nombre(), 100);
    assert_eq!(grande.nombre(), 1000);

    let par_equipement_100 = m1.saturating_sub(m0) / 100;
    let par_equipement_1000 = m2.saturating_sub(m1) / 1000;
    assert!(
        par_equipement_100 <= borne,
        "100 équipements : {} Kio par équipement, plus de 128 Kio",
        par_equipement_100 / KIO
    );
    assert!(
        par_equipement_1000 <= borne,
        "1 000 équipements en plus : {} Kio par équipement, plus de 128 Kio",
        par_equipement_1000 / KIO
    );
    grande.arreter().await;
    petite.arreter().await;
    Ok(())
}

// exigence: BRIEF-PERF-8
#[test]
fn memoire_linux() {
    if !cfg!(target_os = "linux") {
        assert_eq!(memoire_residente_octets(), None);
        return;
    }
    let Some(avant) = memoire_residente_octets() else {
        panic!("sous Linux, memoire_residente_octets() doit renvoyer Some(n)");
    };
    assert!(
        avant > MIO,
        "mémoire résidente invraisemblable : {avant} octets"
    );
    assert!(
        avant < 1024 * 1024 * MIO,
        "mémoire résidente invraisemblable : {avant} octets"
    );

    // C'est bien la mémoire résidente : 64 Mio touchés la font monter d'au moins 48 Mio.
    let bloc = std::hint::black_box(vec![1u8; usize::try_from(64 * MIO).unwrap_or(0)]);
    let pendant = memoire_residente_octets().unwrap_or(0);
    assert_eq!(bloc.len() as u64, 64 * MIO);
    assert!(
        pendant >= avant + 48 * MIO,
        "avant {avant}, pendant {pendant} : la mémoire résidente aurait dû monter d'au moins 48 Mio"
    );
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flotte_limite_fichiers() -> Res<()> {
    let _g = VERROU.lock().await;
    let limites = std::fs::read_to_string("/proc/self/limits")?;
    let ligne = limites
        .lines()
        .find(|l| l.starts_with("Max open files"))
        .ok_or("« Max open files » absent de /proc/self/limits")?;
    let souple = ligne["Max open files".len()..]
        .split_whitespace()
        .next()
        .ok_or("limite souple illisible")?;
    let limite = if souple == "unlimited" {
        u64::MAX
    } else {
        souple.parse::<u64>()?
    };
    assert!(
        limite >= 4096,
        "augmenter ulimit -n à 4096 (limite actuelle : {limite}) : prérequis des flottes de mille équipements"
    );

    // Avec cette limite, une flotte démarre bien.
    let (flotte, _id, _initiale) = flotte_simple(8).await?;
    assert_eq!(flotte.nombre(), 8);
    flotte.arreter().await;
    Ok(())
}
