//! Tests d'acceptation verrouillés (WP415T) : serveur NETCONF au niveau session (SSH, `hello`,
//! trames 1.0 et 1.1, ordre des réponses, fermeture), jalon J4 de `nos-north`.
//!
//! Écrits contre le CONTRAT FINAL de WP402 (`netconf_serveur/session.rs`, `tls.rs`, `erreurs.rs` et
//! `agentwork/propositions/contrats/WP402-contrat-j4-north.md`, § 4). Le serveur de test est démarré
//! par `demarrer_serveur_ssh` sur 127.0.0.1, port libre, avec :
//! - un `Authentificateur` de test (mot de passe tiré au hasard à l'exécution, clés publiques
//!   générées par le test) qui note chaque appel ;
//! - un `TraitementRpc` de test, **volontairement bête** : il répond `<ok/>` à tout (en recopiant les
//!   attributs de `<rpc>`), note ce qu'il reçoit, tient un verrou unique (`<lock>`) libéré par
//!   `session_fermee`, et attend 300 ms sur `<slow/>`. Il ne valide rien : tout refus (XML mal formé,
//!   racine inconnue, `message-id` absent, DOCTYPE, trame fausse) vient donc de la couche session ;
//! - une clé d'hôte `ssh-ed25519` générée pendant le test (le serveur est restreint à cet
//!   algorithme par `AlgorithmesSsh::restreindre`, car `cles_hote` exige un fichier par algorithme).
//!
//! Deux clients indépendants du code testé : celui de `nos-testkit` (cas normaux) et un client SSH
//! brut (`russh`) avec son propre décodeur de trames, pour envoyer des octets choisis.
//!
//! Interprétations du contrat (voir `agentwork/reports/wp415t.md`) : les cas où la spec laisse le
//! choix (`rpc-error` ou fermeture) acceptent les deux ; ils exigent seulement que rien ne soit
//! traité (`<ok/>` absent, `TraitementRpc` non appelé) et, quand la RFC l'impose (`MUST` de fermeture),
//! que le canal se ferme.

use std::borrow::Cow;
use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_north::erreurs::{ErreurNord, EtiquetteErreur};
use nos_north::netconf_serveur::operations::capacites_annoncees;
use nos_north::netconf_serveur::session::{
    AlgorithmesSsh, CleHote, ConfigSsh, FuturRpc, Hello, LecteurTrames, ReponseRpc, ServeurSsh,
    SousSysteme, TraitementRpc, VersionBase, analyser_hello, construire_hello_serveur,
    demarrer_serveur_ssh, ecrire_trame, version_negociee,
};
use nos_north::tls::{
    Authentificateur, Identite, InfoSession, LimitesPortes, Methode, PORT_NETCONF, Porte,
    RegistreSessions,
};
use nos_testkit::client_netconf::{
    ClientNetconf, ParametresConnexion, PolitiqueCleHote, Secret, SessionNetconf,
};
use nos_testkit::sim_netconf::VersionBase as VersionClient;
use nos_testkit::sim_store::Datastore;
use proptest::prelude::*;
use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Preferred, cipher, client, kex};

const NS: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
const BASE10: &str = "urn:ietf:params:netconf:base:1.0";
const BASE11: &str = "urn:ietf:params:netconf:base:1.1";
const FIN_10: &[u8] = b"]]>]]>";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn some<T>(option: Option<T>, contexte: &str) -> T {
    option.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Prend un verrou même s'il est empoisonné.
fn verrou<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`, générée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos());
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

/// Graine de 32 octets pour une clé SSH de test.
fn graine() -> [u8; 32] {
    let mut octets = [0u8; 32];
    for (i, morceau) in octets.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u64(COMPTEUR_CLES.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos());
        morceau.copy_from_slice(&h.finish().to_le_bytes());
    }
    octets
}

static COMPTEUR_CLES: AtomicU64 = AtomicU64::new(0);

/// Une clé ed25519 neuve (jamais une vraie clé).
fn cle_ed25519() -> PrivateKey {
    ok(
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&graine())),
            "",
        ),
        "génération de clé de test",
    )
}

/// Attend (au plus 10 s) qu'une condition devienne vraie ; rend sa dernière valeur.
async fn attendre(condition: impl Fn() -> bool) -> bool {
    let fin = Instant::now() + Duration::from_secs(10);
    while Instant::now() < fin {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    condition()
}

fn trouver(botte: &[u8], aiguille: &[u8]) -> Option<usize> {
    if aiguille.is_empty() || botte.len() < aiguille.len() {
        return None;
    }
    botte.windows(aiguille.len()).position(|f| f == aiguille)
}

fn compter(botte: &[u8], aiguille: &[u8]) -> usize {
    if aiguille.is_empty() || botte.len() < aiguille.len() {
        return 0;
    }
    botte
        .windows(aiguille.len())
        .filter(|f| *f == aiguille)
        .count()
}

fn texte(octets: &[u8]) -> String {
    String::from_utf8_lossy(octets).into_owned()
}

/// Dossier temporaire unique, supprimé à la fin.
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Dossier {
        let chemin = std::env::temp_dir().join(aleatoire("nos-415t-"));
        ok(std::fs::create_dir_all(&chemin), "dossier temporaire");
        Dossier(chemin)
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------------------
// XML de test et décodeur de trames INDÉPENDANT du code testé
// ---------------------------------------------------------------------------------------

fn hello_client(capacites: &[&str], id_session: Option<u32>) -> String {
    let caps: String = capacites
        .iter()
        .map(|c| format!("<capability>{}</capability>", echapper_xml(c)))
        .collect();
    let sid = id_session
        .map(|i| format!("<session-id>{i}</session-id>"))
        .unwrap_or_default();
    format!("<hello xmlns=\"{NS}\"><capabilities>{caps}</capabilities>{sid}</hello>")
}

/// Texte d'élément XML : `&`, `<` et `>` échappés (RFC 6241 §3 : messages bien formés).
fn echapper_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Inverse de `echapper_xml` (entités prédéfinies seulement).
fn desechapper_xml(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn rpc(id: &str, corps: &str) -> String {
    format!("<rpc xmlns=\"{NS}\" message-id=\"{id}\">{corps}</rpc>")
}

/// Les `<capability>` d'un `hello`, dans l'ordre.
fn capacites_du_hello(xml: &str) -> Vec<String> {
    let mut sortie = Vec::new();
    let mut reste = xml;
    while let Some(d) = reste.find("<capability>") {
        let apres = &reste[d + "<capability>".len()..];
        let Some(f) = apres.find("</capability>") else {
            break;
        };
        sortie.push(desechapper_xml(&apres[..f]));
        reste = &apres[f + "</capability>".len()..];
    }
    sortie
}

fn session_id_du_hello(xml: &str) -> Option<u32> {
    let d = xml.find("<session-id>")? + "<session-id>".len();
    let f = xml[d..].find("</session-id>")?;
    xml[d..d + f].trim().parse().ok()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Cadrage {
    Fin,
    Morceaux,
}

/// Enveloppe un message (un seul morceau en 1.1).
fn cadrer(cadrage: Cadrage, message: &[u8]) -> Vec<u8> {
    let mut sortie = Vec::new();
    match cadrage {
        Cadrage::Fin => {
            sortie.extend_from_slice(message);
            sortie.extend_from_slice(FIN_10);
        }
        Cadrage::Morceaux => {
            sortie.extend_from_slice(format!("\n#{}\n", message.len()).as_bytes());
            sortie.extend_from_slice(message);
            sortie.extend_from_slice(b"\n##\n");
        }
    }
    sortie
}

/// Extrait un message complet du tampon (sans toucher au tampon s'il est incomplet).
fn extraire_trame(tampon: &mut Vec<u8>, cadrage: Cadrage) -> Option<Vec<u8>> {
    match cadrage {
        Cadrage::Fin => {
            let pos = trouver(tampon, FIN_10)?;
            let message = tampon[..pos].to_vec();
            tampon.drain(..pos + FIN_10.len());
            Some(message)
        }
        Cadrage::Morceaux => {
            let mut pos = 0;
            let mut message = Vec::new();
            loop {
                if tampon.len() < pos + 4 || &tampon[pos..pos + 2] != b"\n#" {
                    return None;
                }
                if tampon[pos + 2] == b'#' {
                    if tampon[pos + 3] != b'\n' {
                        return None;
                    }
                    tampon.drain(..pos + 4);
                    return Some(message);
                }
                let fin_nombre = tampon[pos + 2..].iter().position(|b| *b == b'\n')?;
                let n: usize = std::str::from_utf8(&tampon[pos + 2..pos + 2 + fin_nombre])
                    .ok()?
                    .parse()
                    .ok()?;
                let debut = pos + 2 + fin_nombre + 1;
                if tampon.len() < debut + n {
                    return None;
                }
                message.extend_from_slice(&tampon[debut..debut + n]);
                pos = debut + n;
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Authentificateur de test
// ---------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct AppelAuth {
    nom: String,
    methode: Methode,
    adresse: IpAddr,
    porte: Porte,
}

/// Accepte tout nom avec le bon mot de passe, ou une clé publique connue ; note chaque appel.
struct AuthTest {
    mot_de_passe: String,
    cles: Mutex<Vec<String>>,
    appels: Mutex<Vec<AppelAuth>>,
}

impl AuthTest {
    fn nouveau() -> AuthTest {
        AuthTest {
            mot_de_passe: aleatoire("mdp-"),
            cles: Mutex::new(Vec::new()),
            appels: Mutex::new(Vec::new()),
        }
    }

    /// Autorise une clé publique (deux premiers mots de la ligne `authorized_keys`).
    fn autoriser_cle(&self, cle: &PrivateKey) {
        let ligne = ok(cle.public_key().to_openssh(), "clé publique OpenSSH");
        verrou(&self.cles).push(deux_mots(&ligne));
    }

    fn appels(&self) -> Vec<AppelAuth> {
        verrou(&self.appels).clone()
    }
}

fn deux_mots(ligne: &str) -> String {
    ligne
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

impl Authentificateur for AuthTest {
    fn verifier_mot_de_passe(
        &self,
        nom: &str,
        mot_de_passe: &str,
        adresse: IpAddr,
        porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        verrou(&self.appels).push(AppelAuth {
            nom: nom.to_owned(),
            methode: Methode::MotDePasse,
            adresse,
            porte,
        });
        if mot_de_passe == self.mot_de_passe {
            Ok(Identite::nouvelle(nom, Methode::MotDePasse, adresse, porte))
        } else {
            Err(ErreurNord::Authentification {
                raison: "refusée".to_owned(),
            })
        }
    }

    fn verifier_cle_publique(
        &self,
        nom: &str,
        cle_openssh: &str,
        adresse: IpAddr,
        porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        verrou(&self.appels).push(AppelAuth {
            nom: nom.to_owned(),
            methode: Methode::ClePublique,
            adresse,
            porte,
        });
        if verrou(&self.cles).contains(&deux_mots(cle_openssh)) {
            Ok(Identite::nouvelle(
                nom,
                Methode::ClePublique,
                adresse,
                porte,
            ))
        } else {
            Err(ErreurNord::Authentification {
                raison: "refusée".to_owned(),
            })
        }
    }

    fn identite_depuis_certificat(
        &self,
        _der: &[u8],
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "pas de certificat sur SSH".to_owned(),
        })
    }
}

// ---------------------------------------------------------------------------------------
// TraitementRpc de test
// ---------------------------------------------------------------------------------------

#[derive(Clone)]
struct RpcRecu {
    octets: Vec<u8>,
    info: InfoSession,
}

#[derive(Default)]
struct TraitementTest {
    recus: Mutex<Vec<RpcRecu>>,
    fermees: Mutex<Vec<u32>>,
    verrou_unique: Mutex<Option<u32>>,
    evenements: Mutex<Vec<String>>,
}

impl TraitementTest {
    fn recus(&self) -> Vec<RpcRecu> {
        verrou(&self.recus).clone()
    }

    fn nombre_rpc(&self) -> usize {
        verrou(&self.recus).len()
    }

    fn fermees(&self) -> Vec<u32> {
        verrou(&self.fermees).clone()
    }

    fn evenements(&self) -> Vec<String> {
        verrou(&self.evenements).clone()
    }

    /// Corps de la réponse et drapeau de fermeture.
    fn decider(&self, message: &str, session: u32) -> (String, bool) {
        if message.contains("<close-session") {
            return ("<ok/>".to_owned(), true);
        }
        if message.contains("<lock>") {
            let mut tenu = verrou(&self.verrou_unique);
            return match *tenu {
                Some(autre) if autre != session => (
                    format!(
                        "<rpc-error><error-type>protocol</error-type><error-tag>lock-denied</error-tag><error-severity>error</error-severity><error-info><session-id>{autre}</session-id></error-info></rpc-error>"
                    ),
                    false,
                ),
                _ => {
                    *tenu = Some(session);
                    ("<ok/>".to_owned(), false)
                }
            };
        }
        ("<ok/>".to_owned(), false)
    }
}

/// Position du `>` qui ferme la balise ouvrante (les `>` entre guillemets sont ignorés).
fn fin_de_balise(s: &str) -> usize {
    let mut guillemet: Option<u8> = None;
    for (i, b) in s.bytes().enumerate() {
        match (guillemet, b) {
            (None, b'"' | b'\'') => guillemet = Some(b),
            (Some(g), c) if c == g => guillemet = None,
            (None, b'>') => return i,
            _ => {}
        }
    }
    s.len()
}

/// `<rpc-reply>` qui recopie tous les attributs de `<rpc>` autour de `corps`.
fn reponse_a(message: &str, corps: &str) -> String {
    let attributs = match message.find("<rpc") {
        Some(d) => {
            let apres = &message[d + 4..];
            apres[..fin_de_balise(apres)]
                .trim_end_matches('/')
                .to_owned()
        }
        None => String::new(),
    };
    format!("<rpc-reply{attributs}>{corps}</rpc-reply>")
}

fn id_du_message(message: &str) -> String {
    let Some(d) = message.find("message-id=\"") else {
        return String::new();
    };
    let apres = &message[d + "message-id=\"".len()..];
    apres.split('"').next().unwrap_or("").to_owned()
}

impl TraitementRpc for TraitementTest {
    fn traiter_rpc<'a>(&'a self, rpc: &'a [u8], session: &'a InfoSession) -> FuturRpc<'a> {
        Box::pin(async move {
            let message = texte(rpc);
            let id = id_du_message(&message);
            verrou(&self.recus).push(RpcRecu {
                octets: rpc.to_vec(),
                info: session.clone(),
            });
            verrou(&self.evenements).push(format!("debut {id}"));
            if message.contains("<slow/>") {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let (corps, fermer_session) = self.decider(&message, session.id);
            verrou(&self.evenements).push(format!("fin {id}"));
            ReponseRpc {
                xml: reponse_a(&message, &corps).into_bytes(),
                fermer_session,
            }
        })
    }

    fn session_fermee<'a>(
        &'a self,
        session: &'a InfoSession,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            verrou(&self.fermees).push(session.id);
            let mut tenu = verrou(&self.verrou_unique);
            if *tenu == Some(session.id) {
                *tenu = None;
            }
        })
    }
}

// ---------------------------------------------------------------------------------------
// Banc : le serveur de test
// ---------------------------------------------------------------------------------------

struct Banc {
    serveur: ServeurSsh,
    port: u16,
    auth: Arc<AuthTest>,
    traitement: Arc<TraitementTest>,
    registre: Arc<RegistreSessions>,
    _dossier: Dossier,
}

impl Banc {
    async fn demarrer() -> Banc {
        Banc::avec_limites(LimitesPortes::default()).await
    }

    async fn avec_limites(limites: LimitesPortes) -> Banc {
        ok(Banc::essayer(0, limites).await, "démarrage du serveur")
    }

    async fn essayer(port: u16, limites: LimitesPortes) -> Result<Banc, ErreurNord> {
        let dossier = Dossier::nouveau();
        let chemin = dossier.0.join("hote_ed25519");
        let cle = cle_ed25519();
        let pem = ok(
            cle.to_openssh(LineEnding::LF),
            "clé d'hôte au format OpenSSH",
        );
        ok(
            std::fs::write(&chemin, pem.as_bytes()),
            "écriture de la clé d'hôte",
        );
        let mut config = ConfigSsh::nouvelle(
            ([127, 0, 0, 1], port).into(),
            vec![CleHote {
                algorithme: "ssh-ed25519".to_owned(),
                chemin,
            }],
        );
        config.algorithmes = ok(
            AlgorithmesSsh::par_defaut().restreindre(
                None,
                None,
                Some(&["ssh-ed25519".to_owned()]),
                None,
            ),
            "restriction des algorithmes",
        );
        let auth = Arc::new(AuthTest::nouveau());
        let traitement = Arc::new(TraitementTest::default());
        let registre = Arc::new(RegistreSessions::nouveau(&limites));
        let serveur = demarrer_serveur_ssh(
            &config,
            auth.clone(),
            SousSysteme::Netconf(traitement.clone()),
            registre.clone(),
            &limites,
        )
        .await?;
        let port = serveur.adresse_locale().port();
        Ok(Banc {
            serveur,
            port,
            auth,
            traitement,
            registre,
            _dossier: dossier,
        })
    }

    fn mot_de_passe(&self) -> String {
        self.auth.mot_de_passe.clone()
    }

    async fn arreter(self) {
        let _ = tokio::time::timeout(Duration::from_secs(10), self.serveur.arreter()).await;
    }

    /// Session du client NETCONF de `nos-testkit` (utilisateur `alice`).
    async fn client(&self, versions: Vec<VersionClient>) -> SessionNetconf {
        ok(
            ClientNetconf::connecter(ParametresConnexion {
                hote: "127.0.0.1".to_owned(),
                port: self.port,
                utilisateur: "alice".to_owned(),
                secret: Secret::MotDePasse(self.mot_de_passe()),
                cle_hote: PolitiqueCleHote::AccepterTout,
                delai: Duration::from_secs(10),
                versions,
            })
            .await,
            "connexion du client de nos-testkit",
        )
    }

    async fn ssh(&self, nom: &str) -> Result<client::Handle<Poignee>, String> {
        ouvrir_ssh(
            self.port,
            nom,
            &Identifiant::MotDePasse(self.mot_de_passe()),
            None,
        )
        .await
    }

    /// Session brute après le `hello` (celui du client est envoyé avec `capacites`).
    async fn dialogue(&self, nom: &str, capacites: &[&str]) -> Dialogue {
        Dialogue::etablir(self, nom, capacites).await
    }
}

// ---------------------------------------------------------------------------------------
// Client SSH brut
// ---------------------------------------------------------------------------------------

struct Poignee;

impl client::Handler for Poignee {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _cle: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

#[derive(Clone)]
enum Identifiant {
    MotDePasse(String),
    Cle(Arc<PrivateKey>),
}

/// Connexion SSH authentifiée ; `Err` si la connexion ou l'authentification échoue.
async fn ouvrir_ssh(
    port: u16,
    nom: &str,
    identifiant: &Identifiant,
    preferred: Option<Preferred>,
) -> Result<client::Handle<Poignee>, String> {
    let config = Arc::new(client::Config {
        preferred: preferred.unwrap_or_default(),
        ..Default::default()
    });
    let connexion = tokio::time::timeout(
        Duration::from_secs(15),
        client::connect(config, ("127.0.0.1", port), Poignee),
    )
    .await
    .map_err(|_| "délai de connexion".to_owned())?;
    let mut handle = connexion.map_err(|e| format!("connexion : {e}"))?;
    let resultat = match identifiant {
        Identifiant::MotDePasse(mdp) => {
            tokio::time::timeout(
                Duration::from_secs(15),
                handle.authenticate_password(nom, mdp.clone()),
            )
            .await
        }
        Identifiant::Cle(cle) => {
            tokio::time::timeout(
                Duration::from_secs(15),
                handle.authenticate_publickey(nom, PrivateKeyWithHashAlg::new(cle.clone(), None)),
            )
            .await
        }
    };
    match resultat {
        Err(_) => Err("délai d'authentification".to_owned()),
        Ok(Err(e)) => Err(format!("authentification : {e}")),
        Ok(Ok(r)) if r.success() => Ok(handle),
        Ok(Ok(_)) => Err("authentification refusée".to_owned()),
    }
}

/// Un canal SSH et tout ce qui y est reçu.
struct Brut {
    _handle: client::Handle<Poignee>,
    canal: Channel<client::Msg>,
    /// Octets pas encore consommés par le décodeur de trames.
    tampon: Vec<u8>,
    /// Tous les octets reçus depuis l'ouverture.
    tout: Vec<u8>,
    fin: bool,
    succes: bool,
    echec: bool,
}

impl Brut {
    fn autour(handle: client::Handle<Poignee>, canal: Channel<client::Msg>) -> Brut {
        Brut {
            _handle: handle,
            canal,
            tampon: Vec::new(),
            tout: Vec::new(),
            fin: false,
            succes: false,
            echec: false,
        }
    }

    /// Ouvre un canal et demande le sous-système `netconf`.
    async fn sous_systeme_netconf(handle: client::Handle<Poignee>) -> Result<Brut, String> {
        let canal = handle
            .channel_open_session()
            .await
            .map_err(|e| format!("ouverture du canal : {e}"))?;
        canal
            .request_subsystem(true, "netconf")
            .await
            .map_err(|e| format!("sous-système : {e}"))?;
        Ok(Brut::autour(handle, canal))
    }

    /// Attend un message du canal (au plus `delai`) ; `false` après un délai sans rien.
    async fn pomper(&mut self, delai: Duration) -> bool {
        match tokio::time::timeout(delai, self.canal.wait()).await {
            Err(_) => false,
            Ok(None) => {
                self.fin = true;
                true
            }
            Ok(Some(message)) => {
                match message {
                    ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => {
                        self.tampon.extend_from_slice(&data);
                        self.tout.extend_from_slice(&data);
                    }
                    ChannelMsg::Eof | ChannelMsg::Close => self.fin = true,
                    ChannelMsg::Success => self.succes = true,
                    ChannelMsg::Failure => self.echec = true,
                    _ => {}
                }
                true
            }
        }
    }

    async fn envoyer(&self, octets: &[u8]) -> bool {
        self.canal.data(octets).await.is_ok()
    }

    /// Prochain message complet (au plus `delai`).
    async fn lire_trame(&mut self, cadrage: Cadrage, delai: Duration) -> Option<Vec<u8>> {
        let limite = Instant::now() + delai;
        loop {
            if let Some(m) = extraire_trame(&mut self.tampon, cadrage) {
                return Some(m);
            }
            if self.fin {
                return None;
            }
            let reste = limite.saturating_duration_since(Instant::now());
            if reste.is_zero() {
                return None;
            }
            self.pomper(reste).await;
        }
    }

    /// Attend la fin du canal (fermeture ou fin de flux) ; vrai si elle arrive avant `delai`.
    async fn attendre_fin(&mut self, delai: Duration) -> bool {
        let limite = Instant::now() + delai;
        while !self.fin {
            let reste = limite.saturating_duration_since(Instant::now());
            if reste.is_zero() {
                return false;
            }
            self.pomper(reste).await;
        }
        true
    }

    /// Lit tout ce qui arrive jusqu'à 1,5 s de silence ou la fin du canal ; vrai si le canal est fini.
    async fn observer(&mut self) -> bool {
        while !self.fin {
            if !self.pomper(Duration::from_millis(1500)).await {
                break;
            }
        }
        self.fin
    }

    /// Octets reçus depuis la position `marque` de `tout`, en texte.
    fn depuis(&self, marque: usize) -> String {
        texte(&self.tout[marque.min(self.tout.len())..])
    }
}

/// Session NETCONF brute : sous-système ouvert, `hello` échangés, version retenue.
struct Dialogue {
    brut: Brut,
    cadrage: Cadrage,
    id: u32,
    hello_serveur: String,
}

impl Dialogue {
    /// Ouvre la session et envoie le `hello` du client avec `capacites`.
    async fn etablir(banc: &Banc, nom: &str, capacites: &[&str]) -> Dialogue {
        let mut brut = Dialogue::sans_hello_client(banc, nom).await;
        let hello = some(
            brut.lire_trame(Cadrage::Fin, Duration::from_secs(10)).await,
            "hello du serveur",
        );
        let hello_serveur = texte(&hello);
        let id = some(session_id_du_hello(&hello_serveur), "session-id du serveur");
        let serveur_11 = capacites_du_hello(&hello_serveur)
            .iter()
            .any(|c| c == BASE11);
        let client_11 = capacites.contains(&BASE11);
        brut.envoyer(&cadrer(
            Cadrage::Fin,
            hello_client(capacites, None).as_bytes(),
        ))
        .await;
        Dialogue {
            brut,
            cadrage: if serveur_11 && client_11 {
                Cadrage::Morceaux
            } else {
                Cadrage::Fin
            },
            id,
            hello_serveur,
        }
    }

    /// Session ouverte jusqu'au sous-système, sans lire ni envoyer de `hello`.
    async fn sans_hello_client(banc: &Banc, nom: &str) -> Brut {
        let handle = ok(banc.ssh(nom).await, "connexion SSH");
        ok(
            Brut::sous_systeme_netconf(handle).await,
            "sous-système netconf",
        )
    }

    async fn envoyer_message(&self, message: &[u8]) {
        self.brut.envoyer(&cadrer(self.cadrage, message)).await;
    }

    /// Réponse suivante (5 s au plus).
    async fn lire_reponse(&mut self) -> Option<String> {
        self.brut
            .lire_trame(self.cadrage, Duration::from_secs(5))
            .await
            .map(|m| texte(&m))
    }

    /// Envoie `<rpc>` et lit sa réponse.
    async fn rpc(&mut self, id: &str, corps: &str) -> String {
        self.envoyer_message(rpc(id, corps).as_bytes()).await;
        some(self.lire_reponse().await, "réponse à la rpc")
    }

    /// Envoie des octets déjà cadrés ou volontairement faux, puis observe.
    async fn envoyer_brut_et_observer(&mut self, octets: &[u8]) -> (bool, String) {
        let marque = self.brut.tout.len();
        self.brut.envoyer(octets).await;
        let fin = self.brut.observer().await;
        (fin, self.brut.depuis(marque))
    }

    /// Ferme le canal proprement côté client.
    async fn fermer(self) {
        let _ = self.brut.canal.eof().await;
        let _ = self.brut.canal.close().await;
    }
}

const TOUTES: &[&str] = &[BASE10, BASE11];
const SEULEMENT_10: &[&str] = &[BASE10];

// ---------------------------------------------------------------------------------------
// SSH (RFC 6242 §3, §6 ; RFC 6241 §2)
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-3-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_port_par_defaut_830() {
    assert_eq!(PORT_NETCONF, 830);
    // Le port 830 est privilégié : sans droit d'écoute, on retombe sur un port libre (le serveur
    // fonctionne de la même façon).
    let banc = match Banc::essayer(PORT_NETCONF, LimitesPortes::default()).await {
        Ok(banc) => banc,
        Err(_) => Banc::avec_limites(LimitesPortes::default()).await,
    };
    assert_eq!(banc.serveur.adresse_locale().port(), banc.port);
    let session = banc
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    assert!(session.id_session() > 0);
    drop(session);
    banc.arreter().await;
}

// exigence: RFC6241-2.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_sous_systeme_netconf_ouvre_session() {
    let banc = Banc::demarrer().await;
    let mut session = banc
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    assert!(session.id_session() > 0);
    let reponse = ok(session.rpc("<get/>").await, "rpc sur la session");
    assert!(reponse.ok);
    assert_eq!(banc.registre.nombre(), 1);
    let fin = ok(session.close_session().await, "close-session");
    assert!(fin.ok);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_shell_exec_et_sous_systeme_inconnu_refuses() {
    let banc = Banc::demarrer().await;
    for demande in ["shell", "exec", "sftp"] {
        let handle = ok(banc.ssh("alice").await, "connexion SSH");
        let canal = ok(handle.channel_open_session().await, "ouverture du canal");
        match demande {
            "shell" => ok(canal.request_shell(true).await, "demande shell"),
            "exec" => ok(canal.exec(true, "show version").await, "demande exec"),
            _ => ok(canal.request_subsystem(true, "sftp").await, "demande sftp"),
        }
        let mut brut = Brut::autour(handle, canal);
        brut.attendre_fin(Duration::from_secs(8)).await;
        assert!(!brut.succes, "{demande} ne doit pas être accepté");
        assert!(
            brut.echec || brut.fin,
            "{demande} doit être refusé ou le canal fermé"
        );
        let recu = texte(&brut.tout);
        assert!(!recu.contains("<hello"), "{demande} : aucun hello NETCONF");
        assert!(!recu.contains("session-id"), "{demande} : aucune session");
    }
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    // Témoin : le sous-système netconf, lui, s'ouvre.
    let d = banc.dialogue("alice", TOUTES).await;
    assert!(d.id > 0);
    banc.arreter().await;
}

// exigence: RFC6242-6-MUST-2, RFC6241-2.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_mauvais_mot_de_passe() {
    let banc = Banc::demarrer().await;
    let faux = Identifiant::MotDePasse(aleatoire("faux-"));
    let resultat = ouvrir_ssh(banc.port, "alice", &faux, None).await;
    assert!(
        resultat.is_err(),
        "un mauvais mot de passe doit être refusé"
    );
    // Une connexion non authentifiée n'obtient aucune donnée NETCONF.
    let config = Arc::new(client::Config::default());
    let connexion = client::connect(config, ("127.0.0.1", banc.port), Poignee).await;
    let mut handle = ok(connexion, "connexion TCP/SSH sans authentification");
    let essai = handle
        .authenticate_password("alice", aleatoire("faux-"))
        .await;
    assert!(essai.map(|r| !r.success()).unwrap_or(true));
    if let Ok(canal) = handle.channel_open_session().await {
        let _ = canal.request_subsystem(true, "netconf").await;
        let mut brut = Brut::autour(handle, canal);
        brut.observer().await;
        assert!(
            brut.tout.is_empty(),
            "aucune donnée avant l'authentification"
        );
    }
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    assert_eq!(banc.registre.nombre(), 0);
    assert!(banc.auth.appels().iter().all(|a| a.porte == Porte::Netconf));
    // Témoin : le bon mot de passe passe.
    let d = banc.dialogue("alice", TOUTES).await;
    assert!(d.id > 0);
    banc.arreter().await;
}

// exigence: RFC6241-2.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_cle_publique_connue_et_inconnue() {
    let banc = Banc::demarrer().await;
    let connue = Arc::new(cle_ed25519());
    let inconnue = Arc::new(cle_ed25519());
    banc.auth.autoriser_cle(&connue);
    let refus = ouvrir_ssh(banc.port, "alice", &Identifiant::Cle(inconnue), None).await;
    assert!(refus.is_err(), "une clé inconnue doit être refusée");
    let handle = ok(
        ouvrir_ssh(banc.port, "alice", &Identifiant::Cle(connue), None).await,
        "clé connue",
    );
    let mut brut = ok(Brut::sous_systeme_netconf(handle).await, "sous-système");
    let hello = some(
        brut.lire_trame(Cadrage::Fin, Duration::from_secs(10)).await,
        "hello",
    );
    assert!(session_id_du_hello(&texte(&hello)).is_some());
    let appels = banc.auth.appels();
    assert!(
        appels
            .iter()
            .any(|a| a.methode == Methode::ClePublique && a.porte == Porte::Netconf)
    );
    banc.arreter().await;
}

// exigence: RFC6242-3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_nom_non_representable_en_xml() {
    let banc = Banc::demarrer().await;
    // Témoin : un nom ordinaire obtient son hello.
    let d = banc.dialogue("alice", TOUTES).await;
    assert!(d.id > 0);
    // Un octet de contrôle (0x01) et `<` ne sont pas représentables en XML (l'UTF-8 invalide ne
    // peut pas être envoyé par `russh`, dont les noms sont des `String`).
    for nom in ["ali\u{1}ce", "ali<ce", "\u{1}", "<"] {
        let mut hello_recu = false;
        if let Ok(handle) = banc.ssh(nom).await
            && let Ok(mut brut) = Brut::sous_systeme_netconf(handle).await
        {
            hello_recu = brut
                .lire_trame(Cadrage::Fin, Duration::from_secs(3))
                .await
                .is_some();
            let fin = brut.attendre_fin(Duration::from_secs(5)).await;
            assert!(fin, "la session de {nom:?} doit être coupée");
        }
        assert!(!hello_recu, "aucun hello pour le nom {nom:?}");
    }
    assert!(attendre(|| banc.registre.nombre() <= 1).await);
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    banc.arreter().await;
}

// exigence: RFC6241-2.2-MUST-3, RFC6241-2.2-MUST-4, RFC6241-2.2-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_identite_stable_pendant_la_session() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    for (i, corps) in ["<get/>", "<get-config/>", "<get/>"]
        .into_iter()
        .enumerate()
    {
        let reponse = d.rpc(&format!("{}", i + 1), corps).await;
        assert!(reponse.contains("<ok/>"));
    }
    let recus = banc.traitement.recus();
    assert_eq!(recus.len(), 3);
    for r in &recus {
        assert_eq!(r.info.id, d.id, "même session pour chaque rpc");
        assert_eq!(r.info.identite.nom, "alice");
        assert_eq!(r.info.identite.adresse, IpAddr::from([127, 0, 0, 1]));
        assert_eq!(r.info.identite.methode, Methode::MotDePasse);
        assert_eq!(r.info.identite.porte, Porte::Netconf);
        assert_eq!(r.info.identite.session, Some(d.id));
    }
    // Ce que l'authentificateur a vu est ce que le serveur utilise.
    let appels = banc.auth.appels();
    let appel = some(
        appels.iter().find(|a| a.nom == "alice"),
        "appel d'authentification",
    );
    assert_eq!(appel.adresse, IpAddr::from([127, 0, 0, 1]));
    assert_eq!(appel.porte, Porte::Netconf);
    // Le registre garde la même identité et compte les `rpc`.
    let sessions = banc.registre.lister();
    let info = some(
        sessions.iter().find(|s| s.id == d.id),
        "session du registre",
    );
    assert_eq!(info.identite.nom, "alice");
    assert_eq!(info.rpc_recus, 3);
    // Une autre session reçoit une autre identité et un autre numéro.
    let mut autre = banc.dialogue("bob", TOUTES).await;
    assert_ne!(autre.id, d.id);
    let _ = autre.rpc("1", "<get/>").await;
    let dernier = some(banc.traitement.recus().pop(), "dernière rpc");
    assert_eq!(dernier.info.identite.nom, "bob");
    assert_eq!(dernier.info.id, autre.id);
    banc.arreter().await;
}

// exigence: RFC6241-2.2-MUST-1, BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_algorithmes_faibles_refuses() {
    let banc = Banc::demarrer().await;
    let echange_faible = Preferred {
        kex: Cow::Owned(vec![
            kex::DH_G1_SHA1,
            kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
        ]),
        ..Preferred::default()
    };
    // `3des-cbc` n'est pas compilé dans `russh` ici (fonction `des` absente) : on propose deux
    // chiffrements hors de la liste du contrat (CBC, CTR) à la place.
    let chiffrement_cbc = Preferred {
        cipher: Cow::Owned(vec![cipher::AES_128_CBC]),
        ..Preferred::default()
    };
    let chiffrement_ctr = Preferred {
        cipher: Cow::Owned(vec![cipher::AES_256_CTR]),
        ..Preferred::default()
    };
    let mdp = Identifiant::MotDePasse(banc.mot_de_passe());
    for (nom, prefs) in [
        ("diffie-hellman-group1-sha1", echange_faible),
        ("aes128-cbc", chiffrement_cbc),
        ("aes256-ctr", chiffrement_ctr),
    ] {
        let resultat = ouvrir_ssh(banc.port, "alice", &mdp, Some(prefs)).await;
        assert!(resultat.is_err(), "{nom} doit être refusé");
    }
    assert!(
        banc.auth.appels().is_empty(),
        "la négociation refusée ne va pas jusqu'à l'authentification"
    );
    // Témoin : les algorithmes par défaut passent.
    assert!(ouvrir_ssh(banc.port, "alice", &mdp, None).await.is_ok());
    banc.arreter().await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_algorithmes_autorises_acceptes() {
    let banc = Banc::demarrer().await;
    let mdp = Identifiant::MotDePasse(banc.mot_de_passe());
    for echange in [kex::CURVE25519, kex::ECDH_SHA2_NISTP256] {
        let prefs = Preferred {
            kex: Cow::Owned(vec![echange, kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT]),
            ..Preferred::default()
        };
        let resultat = ouvrir_ssh(banc.port, "alice", &mdp, Some(prefs)).await;
        assert!(
            resultat.is_ok(),
            "échange de clés {echange:?} : {:?}",
            resultat.err()
        );
    }
    for chiffre in [
        cipher::CHACHA20_POLY1305,
        cipher::AES_256_GCM,
        cipher::AES_128_GCM,
    ] {
        let prefs = Preferred {
            cipher: Cow::Owned(vec![chiffre]),
            ..Preferred::default()
        };
        let resultat = ouvrir_ssh(banc.port, "alice", &mdp, Some(prefs)).await;
        assert!(
            resultat.is_ok(),
            "chiffrement {chiffre:?} : {:?}",
            resultat.err()
        );
    }
    banc.arreter().await;
}

// exigence: RFC6241-1.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_dix_sessions_simultanees() {
    let banc = Banc::demarrer().await;
    let mut sessions = Vec::new();
    for _ in 0..10 {
        sessions.push(
            banc.client(vec![VersionClient::V1_0, VersionClient::V1_1])
                .await,
        );
    }
    let mut ids: Vec<u32> = sessions.iter().map(SessionNetconf::id_session).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 10, "dix session-id distincts");
    assert!(ids.iter().all(|i| *i > 0));
    assert_eq!(banc.registre.nombre(), 10);
    for session in &mut sessions {
        let reponse = ok(session.rpc("<get/>").await, "rpc");
        assert!(reponse.ok);
    }
    drop(sessions);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: RFC6241-2.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ssh_coupure_brutale_libere_les_ressources() {
    let banc = Banc::demarrer().await;
    let mut a = banc.dialogue("alice", TOUTES).await;
    let reponse = a.rpc("1", "<lock><target><running/></target></lock>").await;
    assert!(reponse.contains("<ok/>"));
    let id_a = a.id;
    let mut b = banc
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    let refus = ok(b.lock(Datastore::Running).await, "lock de B");
    assert!(!refus.ok, "le verrou de A est tenu");
    // Coupure brutale : plus de close-session, la connexion est abandonnée.
    drop(a);
    let mut obtenu = false;
    let fin = Instant::now() + Duration::from_secs(10);
    while Instant::now() < fin && !obtenu {
        obtenu = ok(b.lock(Datastore::Running).await, "lock de B").ok;
        if !obtenu {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    assert!(obtenu, "le verrou doit être libéré à la coupure");
    assert!(banc.traitement.fermees().contains(&id_a));
    assert!(attendre(|| banc.registre.nombre() == 1).await);
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Échange hello (RFC 6241 §8.1, RFC 6242 §3.1, §4.1)
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.1-MUST-1, RFC6241-8.1-MUST-10
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_serveur_immediat() {
    let banc = Banc::demarrer().await;
    // Le client n'envoie rien : le serveur envoie quand même son hello.
    let mut brut = Dialogue::sans_hello_client(&banc, "alice").await;
    let hello = some(
        brut.lire_trame(Cadrage::Fin, Duration::from_secs(5)).await,
        "hello du serveur sans attendre le client",
    );
    assert!(texte(&hello).contains("<hello"));
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    banc.arreter().await;
}

// exigence: RFC6241-8.1-MUST-2, RFC6241-8.1-MUST-6, NSO-NB-NCCAPA-09
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_serveur_contenu() {
    let banc = Banc::demarrer().await;
    let d = banc.dialogue("alice", TOUTES).await;
    let hello = &d.hello_serveur;
    assert!(hello.contains(NS), "espace de noms de base");
    let capacites = capacites_du_hello(hello);
    assert!(capacites.iter().any(|c| c == BASE11), "base:1.1 annoncé");
    assert!(capacites.iter().any(|c| c == BASE10), "base:1.0 annoncé");
    assert_eq!(compter(hello.as_bytes(), b"<session-id>"), 1);
    let id = some(session_id_du_hello(hello), "session-id entier");
    assert!(id > 0);
    assert_eq!(id, d.id);
    // Les capacités du contrat (WP402) y sont toutes.
    for attendue in normaliser(capacites_annoncees("x")) {
        assert!(
            normaliser(capacites.clone()).contains(&attendue),
            "capacité manquante : {attendue}"
        );
    }
    banc.arreter().await;
}

/// Remplace le `content-id` de la YANG library par `*` (il dépend de l'état du serveur).
fn normaliser(capacites: Vec<String>) -> Vec<String> {
    capacites
        .into_iter()
        .map(|c| match c.find("content-id=") {
            Some(p) => format!("{}*", &c[..p + "content-id=".len()]),
            None => c,
        })
        .collect()
}

// exigence: RFC6241-8-MUST-2, RFC6241-3.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_capacites_en_uri_completes() {
    let banc = Banc::demarrer().await;
    let d = banc.dialogue("alice", TOUTES).await;
    let capacites = capacites_du_hello(&d.hello_serveur);
    assert!(!capacites.is_empty());
    for c in &capacites {
        assert!(
            c.starts_with("urn:ietf:params:"),
            "capacité qui n'est pas une URI complète : {c}"
        );
        assert!(!c.starts_with(':'), "forme courte interdite : {c}");
    }
    assert!(
        capacites
            .iter()
            .any(|c| c == "urn:ietf:params:netconf:capability:candidate:1.0")
    );
    banc.arreter().await;
}

// exigence: RFC6242-4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_suivi_de_la_marque_1_0() {
    let banc = Banc::demarrer().await;
    let mut brut = Dialogue::sans_hello_client(&banc, "alice").await;
    let limite = Instant::now() + Duration::from_secs(10);
    while trouver(&brut.tout, FIN_10).is_none() && Instant::now() < limite && !brut.fin {
        brut.pomper(Duration::from_secs(1)).await;
    }
    // Rien d'autre ne suit tant que le client se tait.
    brut.observer().await;
    let recu = brut.tout.clone();
    assert_eq!(compter(&recu, FIN_10), 1, "une seule marque de fin");
    assert!(recu.ends_with(FIN_10), "le hello finit par ]]>]]>");
    assert!(!recu.starts_with(b"\n#"), "le hello n'est pas en morceaux");
    let avant = texte(&recu[..recu.len() - FIN_10.len()]);
    assert!(avant.trim_end().ends_with("</hello>"));
    banc.arreter().await;
}

// exigence: RFC6241-8.1-MUST-8
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_client_avec_session_id_termine() {
    let banc = Banc::demarrer().await;
    let mut brut = Dialogue::sans_hello_client(&banc, "alice").await;
    let _ = brut.lire_trame(Cadrage::Fin, Duration::from_secs(10)).await;
    let faux = hello_client(TOUTES, Some(5));
    brut.envoyer(&cadrer(Cadrage::Fin, faux.as_bytes())).await;
    brut.envoyer(&cadrer(Cadrage::Fin, rpc("1", "<get/>").as_bytes()))
        .await;
    assert!(
        brut.attendre_fin(Duration::from_secs(8)).await,
        "la session doit se terminer"
    );
    assert!(!texte(&brut.tout).contains("<ok/>"));
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: RFC6241-8.1-MUST-3, RFC6241-8.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_sans_version_commune_termine() {
    let banc = Banc::demarrer().await;
    let cas: [&[&str]; 3] = [
        &["urn:ietf:params:netconf:base:2.0"],
        &["urn:ietf:params:netconf:capability:candidate:1.0"],
        &[],
    ];
    for capacites in cas {
        let mut brut = Dialogue::sans_hello_client(&banc, "alice").await;
        let _ = brut.lire_trame(Cadrage::Fin, Duration::from_secs(10)).await;
        brut.envoyer(&cadrer(
            Cadrage::Fin,
            hello_client(capacites, None).as_bytes(),
        ))
        .await;
        brut.envoyer(&cadrer(Cadrage::Fin, rpc("1", "<get/>").as_bytes()))
            .await;
        assert!(
            brut.attendre_fin(Duration::from_secs(8)).await,
            "session non terminée pour {capacites:?}"
        );
        assert!(!texte(&brut.tout).contains("<ok/>"));
    }
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: RFC6241-8.1-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_version_la_plus_haute() {
    let banc = Banc::demarrer().await;
    // 1.0 et 1.1 : trames en morceaux.
    let mut d = banc.dialogue("alice", TOUTES).await;
    assert_eq!(d.cadrage, Cadrage::Morceaux);
    let marque = d.brut.tout.len();
    let reponse = d.rpc("1", "<get/>").await;
    assert!(reponse.contains("<ok/>"));
    let brut = d.brut.tout[marque..].to_vec();
    assert!(
        brut.starts_with(b"\n#"),
        "réponse en morceaux : {}",
        texte(&brut)
    );
    assert!(brut.ends_with(b"\n##\n"));
    assert_eq!(compter(&brut, FIN_10), 0);
    // 1.0 seul : fin de message.
    let mut d = banc.dialogue("alice", SEULEMENT_10).await;
    assert_eq!(d.cadrage, Cadrage::Fin);
    let marque = d.brut.tout.len();
    let reponse = d.rpc("1", "<get/>").await;
    assert!(reponse.contains("<ok/>"));
    let brut = d.brut.tout[marque..].to_vec();
    assert!(brut.ends_with(FIN_10));
    assert!(!brut.starts_with(b"\n#"));
    // Le client de nos-testkit voit la même chose.
    let s11 = banc
        .client(vec![VersionClient::V1_0, VersionClient::V1_1])
        .await;
    assert_eq!(s11.version_base(), VersionClient::V1_1);
    let s10 = banc.client(vec![VersionClient::V1_0]).await;
    assert_eq!(s10.version_base(), VersionClient::V1_0);
    banc.arreter().await;
}

// exigence: RFC6241-8-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_capacite_inconnue_ignoree() {
    let banc = Banc::demarrer().await;
    let capacites = [
        BASE10,
        BASE11,
        "urn:example:capacite-inconnue:9.9",
        "urn:example:autre?x=1&y=2",
        "n'importe-quoi",
    ];
    let mut d = banc.dialogue("alice", &capacites).await;
    assert_eq!(d.cadrage, Cadrage::Morceaux);
    let reponse = d.rpc("1", "<get/>").await;
    assert!(reponse.contains("<ok/>"));
    assert_eq!(banc.traitement.nombre_rpc(), 1);
    banc.arreter().await;
}

// exigence: RFC6241-8.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rpc_avant_hello_termine() {
    let banc = Banc::demarrer().await;
    let mut brut = Dialogue::sans_hello_client(&banc, "alice").await;
    let _ = brut.lire_trame(Cadrage::Fin, Duration::from_secs(10)).await;
    let marque = brut.tout.len();
    brut.envoyer(&cadrer(Cadrage::Fin, rpc("1", "<get/>").as_bytes()))
        .await;
    brut.observer().await;
    assert!(
        !brut.depuis(marque).contains("<ok/>"),
        "une rpc avant le hello ne doit pas être traitée"
    );
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    banc.arreter().await;
}

// exigence: RFC6241-1.3-MUST-1, NSO-NB-NCCAPA-01, NSO-NB-NCCAPA-02, NSO-NB-NCCAPA-03, NSO-NB-NCCAPA-05
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hello_capacites_annoncees_liste_du_contrat() {
    let banc = Banc::demarrer().await;
    let d11 = banc.dialogue("alice", TOUTES).await;
    let d10 = banc.dialogue("bob", SEULEMENT_10).await;
    let recues = capacites_du_hello(&d11.hello_serveur);
    // Exactement la liste du contrat, dans son ordre (le content-id est libre).
    assert_eq!(
        normaliser(recues.clone()),
        normaliser(capacites_annoncees("x"))
    );
    let yang_library: Vec<&String> = recues
        .iter()
        .filter(|c| c.contains("yang-library"))
        .collect();
    assert_eq!(yang_library.len(), 1);
    let id_contenu = some(yang_library[0].split("content-id=").nth(1), "content-id");
    assert!(!id_contenu.is_empty());
    // Mêmes capacités quel que soit le client (1.0 ou 1.1).
    assert_eq!(
        normaliser(capacites_du_hello(&d10.hello_serveur)),
        normaliser(recues.clone())
    );
    let a = |fin: &str| {
        recues
            .iter()
            .any(|c| c == &format!("urn:ietf:params:netconf:{fin}"))
    };
    assert!(a("capability:writable-running:1.0"));
    assert!(a("capability:candidate:1.0"));
    assert!(a("capability:confirmed-commit:1.1"));
    assert!(a("capability:rollback-on-error:1.0"));
    assert!(a("capability:validate:1.0"));
    assert!(a("capability:validate:1.1"));
    assert!(a("capability:xpath:1.0"));
    assert!(
        recues
            .iter()
            .any(|c| c.contains("capability:with-defaults:1.0"))
    );
    assert!(recues.iter().any(|c| c.contains("ietf-netconf-monitoring")));
    for interdite in [":startup", ":url", ":notification", ":interleave"] {
        assert!(
            !recues.iter().any(|c| c.contains(interdite)),
            "{interdite} ne doit pas être annoncé"
        );
    }
    // `:confirmed-commit` suppose `:candidate`.
    if recues.iter().any(|c| c.contains("confirmed-commit")) {
        assert!(recues.iter().any(|c| c.contains("capability:candidate")));
    }
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Trames (RFC 6242 §4.2, §4.3)
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-4.3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trames_mode_1_0_fin_de_message() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", SEULEMENT_10).await;
    for id in ["1", "2"] {
        let marque = d.brut.tout.len();
        let reponse = d.rpc(id, "<get/>").await;
        assert!(reponse.contains("<ok/>"));
        let brut = d.brut.tout[marque..].to_vec();
        assert!(brut.ends_with(FIN_10), "chaque réponse finit par ]]>]]>");
        assert_eq!(compter(&brut, FIN_10), 1, "ni oubliée ni en double");
    }
    let avant = d.brut.tout.len();
    d.brut.observer().await;
    assert_eq!(d.brut.tout.len(), avant, "rien après la dernière marque");
    banc.arreter().await;
}

// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trames_mode_1_1_morceaux_reconstitues() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    assert_eq!(d.cadrage, Cadrage::Morceaux);
    let message = rpc("7", "<get-config><source><running/></source></get-config>");
    let octets = message.as_bytes();
    let (a, reste) = octets.split_at(10);
    let (b, c) = reste.split_at(25);
    let mut trame = Vec::new();
    for morceau in [a, b, c] {
        trame.extend_from_slice(format!("\n#{}\n", morceau.len()).as_bytes());
        trame.extend_from_slice(morceau);
    }
    trame.extend_from_slice(b"\n##\n");
    // En plusieurs écritures, coupées au milieu d'un en-tête de morceau.
    let coupure = trame.len() / 2;
    d.brut.envoyer(&trame[..3]).await;
    d.brut.envoyer(&trame[3..coupure]).await;
    d.brut.envoyer(&trame[coupure..]).await;
    let reponse = some(d.lire_reponse().await, "réponse");
    assert!(reponse.contains("message-id=\"7\""));
    assert!(reponse.contains("<ok/>"));
    let recus = banc.traitement.recus();
    assert_eq!(recus.len(), 1);
    assert_eq!(
        recus[0].octets, octets,
        "message reconstitué à l'octet près"
    );
    banc.arreter().await;
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trames_morceau_invalide_ferme_le_canal() {
    let banc = Banc::demarrer().await;
    let cas: [(&str, &[u8]); 7] = [
        ("taille 0", b"\n#0\n"),
        ("taille commençant par 0", b"\n#05\nabcde\n##\n"),
        ("taille > 4294967295", b"\n#4294967296\n"),
        ("en-tête sans retour final", b"\n#12x"),
        ("taille vide", b"\n#\n"),
        ("taille négative", b"\n#-5\n"),
        ("pas d'en-tête de morceau", b"<rpc/>"),
    ];
    for (nom, octets) in cas {
        let mut d = banc.dialogue("alice", TOUTES).await;
        assert_eq!(d.cadrage, Cadrage::Morceaux);
        d.brut.envoyer(octets).await;
        assert!(
            d.brut.attendre_fin(Duration::from_secs(8)).await,
            "{nom} : le canal doit se fermer"
        );
        assert!(!texte(&d.brut.tout).contains("<ok/>"), "{nom}");
    }
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trames_taille_annoncee_sans_les_octets() {
    // (a) Le client coupe après un début de morceau.
    let banc = Banc::demarrer().await;
    for annonce in ["1000", "4294967295"] {
        let d = banc.dialogue("alice", TOUTES).await;
        let id = d.id;
        d.brut
            .envoyer(format!("\n#{annonce}\n<rpc xmlns=\"{NS}\"").as_bytes())
            .await;
        d.fermer().await;
        assert!(
            attendre(|| banc.traitement.fermees().contains(&id)).await,
            "ressources de la session libérées (taille annoncée {annonce})"
        );
    }
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    banc.arreter().await;

    // (b) Le client se tait, connexion ouverte : le délai d'inactivité libère la session.
    let limites = LimitesPortes {
        inactivite_netconf: Some(Duration::from_secs(1)),
        ..LimitesPortes::default()
    };
    let banc = Banc::avec_limites(limites).await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    let id = d.id;
    d.brut.envoyer(b"\n#1000\n<rpc").await;
    assert!(
        d.brut.attendre_fin(Duration::from_secs(10)).await,
        "pas de blocage infini sur une trame incomplète"
    );
    assert!(attendre(|| banc.traitement.fermees().contains(&id)).await);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trames_message_trop_gros_borne() {
    const LIMITE: usize = 4096;
    let limites = LimitesPortes {
        taille_message_max: LIMITE,
        ..LimitesPortes::default()
    };
    let banc = Banc::avec_limites(limites).await;
    let bloc = vec![b'a'; 5000];
    for cas in [
        "un gros morceau",
        "beaucoup de morceaux",
        "taille maximale annoncée",
        "mode 1.0",
    ] {
        let capacites = if cas == "mode 1.0" {
            SEULEMENT_10
        } else {
            TOUTES
        };
        let mut d = banc.dialogue("alice", capacites).await;
        let marque = d.brut.tout.len();
        match cas {
            "un gros morceau" => {
                d.brut.envoyer(b"\n#100000\n").await;
                for _ in 0..20 {
                    if !d.brut.envoyer(&bloc).await {
                        break;
                    }
                }
            }
            "beaucoup de morceaux" => {
                for _ in 0..20 {
                    let mut morceau = b"\n#512\n".to_vec();
                    morceau.extend_from_slice(&bloc[..512]);
                    if !d.brut.envoyer(&morceau).await {
                        break;
                    }
                }
            }
            "taille maximale annoncée" => {
                d.brut.envoyer(b"\n#4294967295\n").await;
                d.brut.envoyer(&bloc).await;
                d.brut.envoyer(&bloc).await;
            }
            _ => {
                for _ in 0..5 {
                    if !d.brut.envoyer(&bloc).await {
                        break;
                    }
                }
            }
        }
        assert!(
            d.brut.attendre_fin(Duration::from_secs(10)).await,
            "{cas} : la session doit se fermer"
        );
        let recu = d.brut.depuis(marque);
        assert!(!recu.contains("<ok/>"), "{cas}");
        if recu.contains("rpc-error") {
            assert!(recu.contains("too-big"), "{cas} : {recu}");
        }
    }
    assert!(
        banc.traitement
            .recus()
            .iter()
            .all(|r| r.octets.len() <= LIMITE)
    );
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    banc.arreter().await;
}

// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trames_marque_1_0_dans_le_texte_1_1() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    assert_eq!(d.cadrage, Cadrage::Morceaux);
    // `]]>]]>` est permis dans une valeur d'attribut et dans un commentaire XML.
    let message = format!(
        "<rpc xmlns=\"{NS}\" message-id=\"5\" note=\"a]]>]]>b\"><get/><!-- ]]>]]> --></rpc>"
    );
    d.envoyer_message(message.as_bytes()).await;
    let reponse = some(d.lire_reponse().await, "réponse");
    assert!(reponse.contains("<ok/>"), "{reponse}");
    assert!(reponse.contains("note=\"a]]>]]>b\""));
    let recus = banc.traitement.recus();
    assert_eq!(recus.len(), 1);
    assert_eq!(recus[0].octets, message.as_bytes());
    // La session continue normalement.
    assert!(d.rpc("6", "<get/>").await.contains("<ok/>"));
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Messages (RFC 6241 §3, §4)
// ---------------------------------------------------------------------------------------

/// Envoie `octets` (cadrés par le test) sur une session neuve et vérifie que rien n'est traité :
/// ni `<ok/>`, ni appel du `TraitementRpc`. Rend (canal fermé, texte reçu).
async fn refus_de_message(banc: &Banc, capacites: &[&str], message: &[u8]) -> (bool, String) {
    let avant = banc.traitement.nombre_rpc();
    let mut d = banc.dialogue("alice", capacites).await;
    let trame = cadrer(d.cadrage, message);
    let (fin, recu) = d.envoyer_brut_et_observer(&trame).await;
    assert!(!recu.contains("<ok/>"), "message traité : {recu}");
    assert_eq!(banc.traitement.nombre_rpc(), avant, "TraitementRpc appelé");
    (fin, recu)
}

// exigence: RFC6241-3-MUST-1, RFC6241-3-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_xml_mal_forme() {
    let banc = Banc::demarrer().await;
    let cas = [
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get></rpc>"),
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\""),
        "ceci n'est pas du XML".to_owned(),
        "<".to_owned(),
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get/></rpc><rpc/>"),
    ];
    for message in &cas {
        let (fin, recu) = refus_de_message(&banc, TOUTES, message.as_bytes()).await;
        // Soit un rpc-error `malformed-message`, soit la fermeture de la session.
        assert!(
            fin || recu.contains("malformed-message"),
            "ni fermeture ni malformed-message pour {message:?} : {recu}"
        );
        if recu.contains("rpc-error") {
            assert!(recu.contains("malformed-message"), "{recu}");
        }
    }
    banc.arreter().await;
}

// exigence: RFC6241-3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_non_utf8() {
    let banc = Banc::demarrer().await;
    let mut cas: Vec<Vec<u8>> = Vec::new();
    let mut texte_faux = format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get/>").into_bytes();
    texte_faux.extend_from_slice(&[0xff, 0xfe]);
    texte_faux.extend_from_slice(b"</rpc>");
    cas.push(texte_faux);
    let mut attribut_faux = format!("<rpc xmlns=\"{NS}\" message-id=\"").into_bytes();
    attribut_faux.extend_from_slice(&[0xc3, 0x28]);
    attribut_faux.extend_from_slice(b"\"><get/></rpc>");
    cas.push(attribut_faux);
    for message in &cas {
        let (fin, recu) = refus_de_message(&banc, TOUTES, message).await;
        assert!(
            fin || recu.contains("malformed-message"),
            "UTF-8 invalide accepté : {recu}"
        );
    }
    banc.arreter().await;
}

// exigence: RFC6241-3.2-MUST-1, BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_doctype_refuse() {
    let banc = Banc::demarrer().await;
    let rires: String = (1..=9)
        .map(|n| {
            let precedent = format!("&lol{};", n - 1).repeat(10);
            format!("<!ENTITY lol{n} \"{precedent}\">")
        })
        .collect();
    let cas = [
        format!(
            "<?xml version=\"1.0\"?><!DOCTYPE rpc [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><rpc xmlns=\"{NS}\" message-id=\"1\"><get>&xxe;</get></rpc>"
        ),
        format!(
            "<?xml version=\"1.0\"?><!DOCTYPE rpc [<!ENTITY lol0 \"ha\">{rires}]><rpc xmlns=\"{NS}\" message-id=\"1\"><get>&lol9;</get></rpc>"
        ),
        format!("<!DOCTYPE rpc><rpc xmlns=\"{NS}\" message-id=\"1\"><get/></rpc>"),
    ];
    for message in &cas {
        let debut = Instant::now();
        let (_fin, recu) = refus_de_message(&banc, TOUTES, message.as_bytes()).await;
        assert!(!recu.contains("root:"), "fichier lu : {recu}");
        assert!(
            debut.elapsed() < Duration::from_secs(20),
            "entités développées ?"
        );
    }
    // Le même refus pour un `hello` de client : la session ne s'ouvre pas.
    let mut brut = Dialogue::sans_hello_client(&banc, "alice").await;
    let _ = brut.lire_trame(Cadrage::Fin, Duration::from_secs(10)).await;
    let hello = format!(
        "<!DOCTYPE hello [<!ENTITY a \"b\">]><hello xmlns=\"{NS}\"><capabilities><capability>{BASE10}</capability></capabilities></hello>"
    );
    brut.envoyer(&cadrer(Cadrage::Fin, hello.as_bytes())).await;
    brut.envoyer(&cadrer(Cadrage::Fin, rpc("1", "<get/>").as_bytes()))
        .await;
    brut.observer().await;
    assert!(!texte(&brut.tout).contains("<ok/>"));
    assert_eq!(banc.traitement.nombre_rpc(), 0);
    banc.arreter().await;
}

// exigence: RFC6241-4.1-MUST-2, RFC6241-4.2-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_attributs_du_rpc_rendus() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    let message = format!(
        "<rpc xmlns=\"{NS}\" xmlns:ex=\"urn:example:ex\" ex:trace=\"42\" message-id=\"9\"><get/></rpc>"
    );
    d.envoyer_message(message.as_bytes()).await;
    let reponse = some(d.lire_reponse().await, "réponse");
    let balise = &reponse[..fin_de_balise(&reponse)];
    assert!(balise.starts_with("<rpc-reply"), "{reponse}");
    assert!(balise.contains("message-id=\"9\""), "{balise}");
    assert!(balise.contains("ex:trace=\"42\""), "{balise}");
    assert!(balise.contains("xmlns:ex=\"urn:example:ex\""), "{balise}");
    // Le traitement a reçu la `rpc` avec tous ses attributs.
    let recus = banc.traitement.recus();
    assert_eq!(recus.len(), 1);
    assert!(texte(&recus[0].octets).contains("ex:trace=\"42\""));
    banc.arreter().await;
}

// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_sans_message_id() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    let message = format!("<rpc xmlns=\"{NS}\"><get/></rpc>");
    d.envoyer_message(message.as_bytes()).await;
    let reponse = some(d.lire_reponse().await, "réponse");
    assert!(!reponse.contains("<ok/>"), "{reponse}");
    assert!(
        reponse.contains("<rpc-error>") || reponse.contains("<rpc-error "),
        "{reponse}"
    );
    assert!(reponse.contains("missing-attribute"), "{reponse}");
    assert!(reponse.contains("bad-attribute"), "{reponse}");
    assert!(reponse.contains("message-id"), "{reponse}");
    banc.arreter().await;
}

// exigence: RFC6241-4.5-MUST-1, RFC6241-4.5-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_trois_rpc_dans_l_ordre() {
    let banc = Banc::demarrer().await;
    let mut d = banc.dialogue("alice", TOUTES).await;
    // Trois rpc d'un seul coup ; la première est lente (300 ms) : elle ne doit pas être doublée.
    let mut lot = Vec::new();
    lot.extend(cadrer(d.cadrage, rpc("30", "<slow/>").as_bytes()));
    lot.extend(cadrer(d.cadrage, rpc("20", "<get/>").as_bytes()));
    lot.extend(cadrer(d.cadrage, rpc("10", "<get/>").as_bytes()));
    d.brut.envoyer(&lot).await;
    for attendu in ["30", "20", "10"] {
        let reponse = some(d.lire_reponse().await, "réponse");
        assert!(
            reponse.contains(&format!("message-id=\"{attendu}\"")),
            "attendu {attendu}, reçu {reponse}"
        );
    }
    assert_eq!(
        banc.traitement.evenements(),
        [
            "debut 30", "fin 30", "debut 20", "fin 20", "debut 10", "fin 10"
        ]
    );
    banc.arreter().await;
}

// exigence: RFC6241-3-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_racine_inconnue() {
    let banc = Banc::demarrer().await;
    let message = format!("<foo xmlns=\"{NS}\" message-id=\"1\"><get/></foo>");
    let (fin, recu) = refus_de_message(&banc, TOUTES, message.as_bytes()).await;
    // `unknown-element` si une réponse est possible, sinon fermeture.
    assert!(fin || recu.contains("unknown-element"), "{recu}");
    banc.arreter().await;
}

// exigence: RFC6241-A-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn message_mal_forme_client_base_1_0() {
    let banc = Banc::demarrer().await;
    let message = format!("<rpc xmlns=\"{NS}\" message-id=\"1\"><get></rpc>");
    let (_fin, recu) = refus_de_message(&banc, SEULEMENT_10, message.as_bytes()).await;
    assert!(
        !recu.contains("malformed-message"),
        "malformed-message est nouveau en base:1.1 : {recu}"
    );
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Fermeture (RFC 6242 §5)
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-5-MUST-1, RFC6242-5-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn close_session_ok_puis_silence() {
    let banc = Banc::demarrer().await;
    for capacites in [SEULEMENT_10, TOUTES] {
        let avant = banc.traitement.nombre_rpc();
        let mut d = banc.dialogue("alice", capacites).await;
        let id = d.id;
        // close-session suivi d'une autre rpc dans la même écriture.
        let mut lot = cadrer(d.cadrage, rpc("1", "<close-session/>").as_bytes());
        lot.extend(cadrer(d.cadrage, rpc("2", "<get/>").as_bytes()));
        d.brut.envoyer(&lot).await;
        let reponse = some(d.lire_reponse().await, "réponse à close-session");
        assert!(reponse.contains("<ok/>"));
        assert!(reponse.contains("message-id=\"1\""));
        assert!(
            d.brut.attendre_fin(Duration::from_secs(8)).await,
            "le canal doit se fermer après close-session"
        );
        assert!(
            extraire_trame(&mut d.brut.tampon, d.cadrage).is_none(),
            "aucune autre réponse"
        );
        assert_eq!(
            banc.traitement.nombre_rpc(),
            avant + 1,
            "rien n'est traité après close-session"
        );
        assert!(attendre(|| banc.traitement.fermees().contains(&id)).await);
    }
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    banc.arreter().await;
}

// exigence: RFC6241-2.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inactivite_ferme_proprement() {
    let limites = LimitesPortes {
        inactivite_netconf: Some(Duration::from_secs(1)),
        ..LimitesPortes::default()
    };
    let banc = Banc::avec_limites(limites).await;
    let mut a = banc.dialogue("alice", TOUTES).await;
    let id_a = a.id;
    let reponse = a.rpc("1", "<lock><target><running/></target></lock>").await;
    assert!(reponse.contains("<ok/>"));
    // Silence : le serveur ferme la session.
    assert!(
        a.brut.attendre_fin(Duration::from_secs(15)).await,
        "la session inactive doit être fermée"
    );
    assert!(attendre(|| banc.traitement.fermees().contains(&id_a)).await);
    assert!(attendre(|| banc.registre.nombre() == 0).await);
    // Le verrou de la session fermée est libéré.
    let mut b = banc.dialogue("bob", TOUTES).await;
    assert!(
        b.rpc("1", "<lock><target><running/></target></lock>")
            .await
            .contains("<ok/>")
    );
    banc.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Fonctions pures du contrat : hello, version, lecteur de trames
// ---------------------------------------------------------------------------------------

fn caps(liste: &[&str]) -> Vec<String> {
    liste.iter().map(|c| (*c).to_owned()).collect()
}

// exigence: RFC6241-8.1-MUST-6, RFC6241-8-MUST-2
#[test]
fn hello_serveur_construit_avec_session_id_et_uri() {
    let capacites = caps(&[
        BASE10,
        BASE11,
        "urn:ietf:params:netconf:capability:candidate:1.0",
    ]);
    let xml = construire_hello_serveur(&capacites, 7);
    assert!(xml.contains("<session-id>7</session-id>"));
    assert!(xml.contains(NS));
    assert_eq!(capacites_du_hello(&xml), capacites);
    // Un `hello` de serveur (avec session-id) est refusé quand il vient d'un client.
    assert!(analyser_hello(xml.as_bytes()).is_err());
}

// exigence: RFC6241-8.1-MUST-8, RFC6241-8.1-MUST-3, RFC6241-8-MUST-1
#[test]
fn analyser_hello_accepte_et_refuse() {
    let bon = hello_client(&[BASE10, BASE11, "urn:example:inconnue"], None);
    let h = ok(analyser_hello(bon.as_bytes()), "hello valide");
    assert!(h.annonce(BASE10) && h.annonce(BASE11));
    assert!(h.annonce("urn:example:inconnue"));
    assert_eq!(h.id_session, None);
    // session-id : refusé en `malformed-message`.
    let refus = analyser_hello(hello_client(&[BASE10], Some(3)).as_bytes());
    assert!(matches!(
        refus,
        Err(ErreurNord::Protocole {
            etiquette: EtiquetteErreur::MalformedMessage,
            ..
        })
    ));
    // Aucune version de base, XML mal formé, racine autre que hello, DOCTYPE : refusés.
    for mauvais in [
        hello_client(&["urn:ietf:params:netconf:base:2.0"], None),
        hello_client(&[], None),
        "<hello><capabilities>".to_owned(),
        format!("<rpc xmlns=\"{NS}\" message-id=\"1\"/>"),
        format!(
            "<!DOCTYPE hello [<!ENTITY a \"b\">]><hello xmlns=\"{NS}\"><capabilities><capability>{BASE10}</capability></capabilities></hello>"
        ),
        String::new(),
    ] {
        assert!(
            analyser_hello(mauvais.as_bytes()).is_err(),
            "accepté à tort : {mauvais}"
        );
    }
    assert!(analyser_hello(&[0xff, 0xfe, b'<']).is_err());
}

// exigence: RFC6241-8.1-MUST-5
#[test]
fn version_negociee_selon_les_deux_cotes() {
    let serveur = caps(&[BASE10, BASE11]);
    let client = |c: &[&str]| Hello {
        capacites: caps(c),
        id_session: None,
    };
    assert_eq!(
        version_negociee(&client(&[BASE10, BASE11]), &serveur),
        VersionBase::V1_1
    );
    assert_eq!(
        version_negociee(&client(&[BASE10]), &serveur),
        VersionBase::V1_0
    );
    assert_eq!(
        version_negociee(&client(&[BASE11]), &serveur),
        VersionBase::V1_1
    );
    // Le serveur n'annonce que 1.0 : jamais 1.1.
    assert_eq!(
        version_negociee(&client(&[BASE10, BASE11]), &caps(&[BASE10])),
        VersionBase::V1_0
    );
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn lecteur_1_0_decoupe_en_paquets_quelconques() {
    let flux = b"<a/>]]>]]><b>]]&gt;</b>]]>]]>";
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 1024);
    let mut messages = Vec::new();
    for octet in flux {
        messages.extend(ok(lecteur.alimenter(&[*octet]), "octet par octet"));
    }
    assert_eq!(messages, vec![b"<a/>".to_vec(), b"<b>]]&gt;</b>".to_vec()]);
    let mut en_bloc = LecteurTrames::nouveau(VersionBase::V1_0, 1024);
    assert_eq!(ok(en_bloc.alimenter(flux), "en bloc"), messages);
}

// exigence: BRIEF-TEST-1
#[test]
fn lecteur_1_1_decoupe_en_paquets_quelconques() {
    let flux = b"\n#3\n<a/\n#1\n>\n##\n\n#4\n<b/>\n##\n";
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 1024);
    let mut messages = Vec::new();
    for octet in flux {
        messages.extend(ok(lecteur.alimenter(&[*octet]), "octet par octet"));
    }
    assert_eq!(messages, vec![b"<a/>".to_vec(), b"<b/>".to_vec()]);
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn lecteur_1_1_taille_invalide_refusee() {
    for flux in [
        &b"\n#0\n"[..],
        b"\n#05\nabcde\n##\n",
        b"\n#4294967296\n",
        b"\n#12x",
        b"\n#\n",
        b"\n#-5\n",
        b"abc",
    ] {
        let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 1 << 20);
        let resultat = lecteur.alimenter(flux);
        assert!(
            matches!(
                resultat,
                Err(ErreurNord::Protocole {
                    etiquette: EtiquetteErreur::MalformedMessage,
                    ..
                })
            ),
            "{:?} : {resultat:?}",
            texte(flux)
        );
    }
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn lecteur_taille_exacte_a_la_limite() {
    // 1.0 : 100 octets passent, 101 sont refusés (`too-big`).
    let mut message = vec![b'a'; 100];
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 100);
    message.extend_from_slice(FIN_10);
    assert_eq!(ok(lecteur.alimenter(&message), "100 octets").len(), 1);
    let mut trop = vec![b'a'; 101];
    trop.extend_from_slice(FIN_10);
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 100);
    assert!(matches!(
        lecteur.alimenter(&trop),
        Err(ErreurNord::Protocole {
            etiquette: EtiquetteErreur::TooBig,
            ..
        })
    ));
    // 1.1 : la limite porte sur la somme des morceaux.
    let deux_morceaux = |a: usize, b: usize| {
        let mut flux = format!("\n#{a}\n").into_bytes();
        flux.extend(vec![b'x'; a]);
        flux.extend(format!("\n#{b}\n").into_bytes());
        flux.extend(vec![b'y'; b]);
        flux.extend_from_slice(b"\n##\n");
        flux
    };
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 100);
    let messages = ok(lecteur.alimenter(&deux_morceaux(60, 40)), "60 + 40");
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].len(), 100);
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 100);
    assert!(matches!(
        lecteur.alimenter(&deux_morceaux(60, 41)),
        Err(ErreurNord::Protocole {
            etiquette: EtiquetteErreur::TooBig,
            ..
        })
    ));
    // Une taille annoncée au-delà de la limite est refusée sans attendre les octets.
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 100);
    assert!(matches!(
        lecteur.alimenter(b"\n#4294967295\nabc"),
        Err(ErreurNord::Protocole {
            etiquette: EtiquetteErreur::TooBig,
            ..
        })
    ));
}

// exigence: BRIEF-TEST-1
#[test]
fn lecteur_1_1_marque_1_0_est_du_texte() {
    let message = b"<a>]]>]]></a>";
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_1, 1024);
    let flux = ecrire_trame(VersionBase::V1_1, message);
    assert_eq!(
        ok(lecteur.alimenter(&flux), "trame"),
        vec![message.to_vec()]
    );
}

// exigence: BRIEF-TEST-1
#[test]
fn lecteur_changer_version_conserve_les_octets() {
    let mut lecteur = LecteurTrames::nouveau(VersionBase::V1_0, 1024);
    // Le hello et le début de la première requête en 1.1 arrivent dans le même paquet.
    let premiers = ok(
        lecteur.alimenter(b"<hello/>]]>]]>\n#4\n<a/>"),
        "hello et début de rpc",
    );
    assert_eq!(premiers, vec![b"<hello/>".to_vec()]);
    lecteur.changer_version(VersionBase::V1_1);
    let suite = ok(lecteur.alimenter(b"\n##\n"), "fin de la rpc");
    assert_eq!(suite, vec![b"<a/>".to_vec()]);
}

// ---------------------------------------------------------------------------------------
// Robustesse (fuzzing ciblé)
// ---------------------------------------------------------------------------------------

/// Morceaux de flux qui ressemblent à des trames, mêlés d'octets quelconques.
fn flux_de_trames() -> impl Strategy<Value = Vec<u8>> {
    let jeton = prop_oneof![
        Just(b"\n#".to_vec()),
        Just(b"\n##\n".to_vec()),
        Just(b"]]>]]>".to_vec()),
        Just(b"\n".to_vec()),
        Just(b"<a/>".to_vec()),
        "[0-9]{1,6}".prop_map(String::into_bytes),
        prop::collection::vec(any::<u8>(), 0..24),
    ];
    prop::collection::vec(jeton, 0..24).prop_map(|jetons| jetons.concat())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-7
    #[test]
    fn trames_octets_aleatoires_sans_panique(
        flux in prop_oneof![flux_de_trames(), prop::collection::vec(any::<u8>(), 0..400)],
        coupures in prop::collection::vec(any::<usize>(), 0..8),
        en_1_1 in any::<bool>(),
        limite in 1usize..300,
    ) {
        let version = if en_1_1 { VersionBase::V1_1 } else { VersionBase::V1_0 };
        let mut lecteur = LecteurTrames::nouveau(version, limite);
        let mut points: Vec<usize> = coupures.iter().map(|c| c % (flux.len() + 1)).collect();
        points.push(flux.len());
        points.sort_unstable();
        points.dedup();
        let mut debut = 0;
        'flux: for p in points {
            if p < debut {
                continue;
            }
            match lecteur.alimenter(&flux[debut..p]) {
                Ok(messages) => {
                    for m in messages {
                        prop_assert!(m.len() <= limite, "message de {} octets pour une limite de {}", m.len(), limite);
                    }
                }
                // Erreur typée : le lecteur est inutilisable, la session se ferme.
                Err(erreur) => {
                    let est_protocole = matches!(erreur, ErreurNord::Protocole { .. } | ErreurNord::Limite { .. });
                    prop_assert!(est_protocole, "erreur inattendue : {:?}", erreur);
                    break 'flux;
                }
            }
            debut = p;
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn hello_aleatoires_sans_panique(
        capacites in prop::collection::vec("[a-zA-Z0-9:._?=&,/ -]{0,40}", 0..6),
        id_session in prop::option::of(any::<u32>()),
        avec_10 in any::<bool>(),
        avec_11 in any::<bool>(),
        brut in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let mut liste: Vec<&str> = capacites.iter().map(String::as_str).collect();
        if avec_10 {
            liste.push(BASE10);
        }
        if avec_11 {
            liste.push(BASE11);
        }
        let xml = hello_client(&liste, id_session);
        let serveur = caps(&[BASE10, BASE11]);
        match analyser_hello(xml.as_bytes()) {
            Ok(h) => {
                prop_assert!(id_session.is_none(), "hello avec session-id accepté");
                prop_assert!(avec_10 || avec_11, "aucune version de base commune");
                let version = version_negociee(&h, &serveur);
                prop_assert_eq!(version == VersionBase::V1_1, avec_11);
            }
            Err(erreur) => {
                let est_protocole = matches!(erreur, ErreurNord::Protocole { .. });
                prop_assert!(est_protocole, "erreur inattendue : {:?}", erreur);
            }
        }
        // Octets quelconques : une erreur typée ou un `hello`, jamais de panique.
        let _ = analyser_hello(&brut);
    }
}
