//! Tests d'acceptation (WP426T) des étapes de `nos-scenario` pour les portes d'entrée :
//! `restconf`, `jsonrpc`, `cli_ssh` et `parallele`, plus `--verifier` et les secrets.
//!
//! Les faux serveurs sont écrits ici (oracle indépendant, aucun crate produit) :
//! - un serveur HTTPS (écouteur TCP, TLS `rustls` avec un certificat `rcgen` signé par une
//!   autorité de test, réponses HTTP/1.1 fixes, compteur de requêtes simultanées) ;
//! - un faux serveur JSON-RPC (cookie `sessionid`, erreurs à `type`) bâti sur le précédent ;
//! - un serveur SSH `russh` qui répond comme une CLI (invite, `configure`, écho des lignes).
//!
//! Certificats, clés et mots de passe sont tirés au hasard à chaque test. Le moteur est
//! appelé par `Scenario::analyser` puis `Scenario::executer` ; les variables passent par
//! `OptionsExecution.environnement`.
//!
//! **Interprétations** (le contrat ne les fixe pas, voir le rapport) : un échec d'attente
//! peut être rendu soit par un rapport (`StatutEtape::Echouee`), soit par
//! `ErreurScenario::Execution` : les tests acceptent les deux (`echec_de`). Les empreintes
//! (certificat et clé d'hôte) sont `SHA256:` suivi du SHA-256 en base64 sans remplissage.
//! Les répétitions d'une étape `parallele` se suivent ; les branches d'une répétition
//! partent ensemble.

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    ErreurScenario, OptionsExecution, Probleme, RapportScenario, Scenario, StatutEtape,
};
use proptest::prelude::*;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{
    Auth, ChannelOpenHandle, Config as ConfigSsh, Handler, Msg, Session, run_stream,
};
use russh::{Channel, ChannelId, Pty};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Nom de la variable qui porte le mot de passe (nom reconnu comme secret par le moteur).
const VAR_MDP: &str = "NOS_MOT_DE_PASSE";

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn some<T>(option: Option<T>, contexte: &str) -> T {
    option.unwrap_or_else(|| panic!("{contexte} : valeur absente"))
}

fn verrou<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Attend qu'une condition devienne vraie (au plus 8 s).
async fn attendre_jusque(contexte: &str, condition: impl Fn() -> bool) {
    let limite = Instant::now() + Duration::from_secs(8);
    while !condition() {
        assert!(
            Instant::now() < limite,
            "condition jamais atteinte : {contexte}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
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

/// Dossier temporaire supprimé à la fin du test.
struct Tmp(PathBuf);

impl Tmp {
    fn nouveau() -> Tmp {
        let chemin = std::env::temp_dir().join(aleatoire("portes-"));
        ok(
            std::fs::create_dir_all(&chemin),
            "création du dossier temporaire",
        );
        Tmp(chemin)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }

    fn ecrire(&self, nom: &str, contenu: &str) {
        ok(
            std::fs::write(self.0.join(nom), contenu),
            "écriture d'un fichier de test",
        );
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("scenario_portes")
}

/// Base64 standard (RFC 4648), avec ou sans remplissage.
fn b64(octets: &[u8], remplissage: bool) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut sortie = String::new();
    for bloc in octets.chunks(3) {
        let a = u32::from(bloc[0]);
        let b = u32::from(bloc.get(1).copied().unwrap_or(0));
        let c = u32::from(bloc.get(2).copied().unwrap_or(0));
        let n = (a << 16) | (b << 8) | c;
        let indices = [(n >> 18) & 63, (n >> 12) & 63, (n >> 6) & 63, n & 63];
        let utiles = bloc.len() + 1;
        for (i, indice) in indices.iter().enumerate() {
            if i < utiles {
                sortie.push(char::from(TABLE[*indice as usize]));
            } else if remplissage {
                sortie.push('=');
            }
        }
    }
    sortie
}

fn empreinte_octets(octets: &[u8]) -> String {
    let condense = Sha256::digest(octets);
    format!("SHA256:{}", b64(condense.as_slice(), false))
}

fn basic(utilisateur: &str, mot_de_passe: &str) -> String {
    format!(
        "Basic {}",
        b64(format!("{utilisateur}:{mot_de_passe}").as_bytes(), true)
    )
}

fn pourcent_decode(texte: &str) -> Option<String> {
    let octets = texte.as_bytes();
    let mut sortie = Vec::new();
    let mut i = 0;
    while i < octets.len() {
        if octets[i] == b'%' {
            let hex = std::str::from_utf8(octets.get(i + 1..i + 3)?).ok()?;
            sortie.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            sortie.push(octets[i]);
            i += 1;
        }
    }
    String::from_utf8(sortie).ok()
}

fn parametres_de(requete: &str) -> Vec<(String, String)> {
    requete
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (n, v) = p.split_once('=').unwrap_or((p, ""));
            (
                pourcent_decode(n).unwrap_or_default(),
                pourcent_decode(v).unwrap_or_default(),
            )
        })
        .collect()
}

// ---------------------------------------------------------------------------------------
// Exécution d'un scénario et lecture du résultat
// ---------------------------------------------------------------------------------------

type Resultat = Result<RapportScenario, ErreurScenario>;

fn options(captures: &Path, mdp: &str) -> OptionsExecution {
    OptionsExecution {
        dossier_captures: captures.to_path_buf(),
        environnement: BTreeMap::from([(VAR_MDP.to_string(), mdp.to_string())]),
        dossier_binaires: None,
    }
}

async fn jouer(texte: &str, dossier: &Path, captures: &Path, mdp: &str) -> Resultat {
    let scenario = ok(
        Scenario::analyser(texte, dossier),
        "analyse du scénario de test",
    );
    scenario.executer(&options(captures, mdp)).await
}

/// Premier échec d'un résultat : (nom de l'étape si connu, texte). `None` : tout a réussi.
fn echec_de(resultat: &Resultat) -> Option<(Option<String>, String)> {
    match resultat {
        Ok(rapport) => rapport.etapes.iter().find_map(|e| match &e.statut {
            StatutEtape::Echouee(m) => Some((Some(e.nom.clone()), m.clone())),
            _ => None,
        }),
        Err(ErreurScenario::Execution { etape, raison }) => {
            Some((Some(etape.clone()), raison.clone()))
        }
        Err(autre) => Some((None, autre.to_string())),
    }
}

fn exiger_reussite(resultat: &Resultat, contexte: &str) {
    if let Some((etape, texte)) = echec_de(resultat) {
        panic!("{contexte} : échec inattendu à l'étape {etape:?} : {texte}");
    }
}

/// Exige un échec à l'étape `etape` ; rend le texte du message.
fn exiger_echec(resultat: &Resultat, etape: &str, contexte: &str) -> String {
    match echec_de(resultat) {
        None => panic!("{contexte} : l'étape « {etape} » aurait dû échouer"),
        Some((nom, texte)) => {
            assert_eq!(
                nom.as_deref(),
                Some(etape),
                "{contexte} : l'échec doit nommer l'étape « {etape} » ({texte})"
            );
            texte
        }
    }
}

/// Tout ce que le résultat peut montrer : rapport YAML, `Debug`, messages d'erreur.
fn tout_texte(resultat: &Resultat) -> String {
    match resultat {
        Ok(rapport) => format!("{}\n{rapport:?}", rapport.vers_yaml()),
        Err(erreur) => format!("{erreur}\n{erreur:?}"),
    }
}

fn duree_de(resultat: &Resultat, etape: &str) -> u64 {
    let rapport = ok(resultat.as_ref(), "rapport attendu");
    some(
        rapport.etapes.iter().find(|e| e.nom == etape),
        "étape absente du rapport",
    )
    .duree_ms
}

fn sans_secret(texte: &str, secrets: &[&str], contexte: &str) {
    for secret in secrets {
        assert!(
            !texte.contains(secret),
            "{contexte} : le secret « {secret} » est visible dans : {texte}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Texte des scénarios
// ---------------------------------------------------------------------------------------

fn cible_http_yaml(port: u16, auth: &str) -> String {
    format!(
        "cibles:\n  nos:\n    type: http\n    hote: 127.0.0.1\n    port: {port}\n    utilisateur: admin\n    mot_de_passe: \"${{{VAR_MDP}}}\"\n    {auth}\n"
    )
}

fn cible_ssh_yaml(port: u16, empreinte: &str) -> String {
    format!(
        "cibles:\n  cli:\n    type: ssh\n    hote: 127.0.0.1\n    port: {port}\n    utilisateur: admin\n    mot_de_passe: \"${{{VAR_MDP}}}\"\n    empreinte: \"{empreinte}\"\n"
    )
}

fn scenario_texte(cibles: &str, etapes: &str) -> String {
    format!(
        "version: 1\nnom: portes\ndescription: scénario de test des portes\nexigences: [BRIEF-TEST-4]\n{cibles}etapes:\n{etapes}"
    )
}

/// Une étape `restconf` sur la cible `nos`. `attendu` vide : pas d'attendu.
fn etape_rc(nom: &str, action: &str, attendu: &str, extra: &str) -> String {
    let mut texte = format!("  - nom: {nom}\n    cible: nos\n    restconf: {action}\n");
    if !attendu.is_empty() {
        texte.push_str(&format!("    attendu: {attendu}\n"));
    }
    texte.push_str(extra);
    texte
}

fn get(chemin: &str) -> String {
    format!("{{\"methode\": \"GET\", \"chemin\": \"{chemin}\"}}")
}

/// Une étape `jsonrpc` sur la cible `nos`.
fn etape_rpc(
    nom: &str,
    session: &str,
    methode: &str,
    parametres: &str,
    attendu: &str,
    extra: &str,
) -> String {
    let mut texte = format!(
        "  - nom: {nom}\n    cible: nos\n    session: {session}\n    jsonrpc: {{\"methode\": \"{methode}\", \"parametres\": {parametres}}}\n"
    );
    if !attendu.is_empty() {
        texte.push_str(&format!("    attendu: {attendu}\n"));
    }
    texte.push_str(extra);
    texte
}

fn login_params() -> String {
    format!("{{\"user\": \"admin\", \"passwd\": \"${{{VAR_MDP}}}\"}}")
}

/// Une étape `cli_ssh` sur la cible `cli`.
fn etape_cli(nom: &str, session: &str, action: &str, attendu: &str, extra: &str) -> String {
    let mut texte =
        format!("  - nom: {nom}\n    cible: cli\n    session: {session}\n    cli_ssh: {action}\n");
    if !attendu.is_empty() {
        texte.push_str(&format!("    attendu: {attendu}\n"));
    }
    texte.push_str(extra);
    texte
}

/// Problèmes d'un texte de scénario : structurels (`analyser`) puis sémantiques (`verifier`).
fn problemes_texte(texte: &str, dossier: &Path) -> Vec<Probleme> {
    match Scenario::analyser(texte, dossier) {
        Ok(scenario) => scenario.verifier(),
        Err(ErreurScenario::Invalide { problemes, .. }) => problemes,
        Err(autre) => panic!("erreur inattendue (ni valide ni invalide) : {autre}"),
    }
}

fn cite(problemes: &[Probleme], fragment: &str) -> bool {
    let fragment = fragment.to_lowercase();
    problemes
        .iter()
        .any(|p| p.message.to_lowercase().contains(&fragment))
}

// ---------------------------------------------------------------------------------------
// Faux serveur HTTPS
// ---------------------------------------------------------------------------------------

/// Requête reçue par un faux serveur HTTP.
#[derive(Clone, Debug)]
struct Req {
    methode: String,
    cible: String,
    en_tetes: Vec<(String, String)>,
    corps: Vec<u8>,
}

impl Req {
    fn en_tete(&self, nom: &str) -> Option<String> {
        self.en_tetes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.clone())
    }

    fn chemin(&self) -> &str {
        self.cible.split('?').next().unwrap_or("")
    }

    fn requete(&self) -> &str {
        self.cible.split_once('?').map_or("", |(_, q)| q)
    }

    fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.corps).ok()
    }
}

/// Réponse d'un faux serveur HTTP.
struct Rep {
    statut: u16,
    en_tetes: Vec<(String, String)>,
    corps: Vec<u8>,
}

impl Rep {
    fn vide(statut: u16) -> Rep {
        Rep {
            statut,
            en_tetes: Vec::new(),
            corps: Vec::new(),
        }
    }

    fn brut(statut: u16, type_contenu: &str, corps: &str) -> Rep {
        Rep {
            statut,
            en_tetes: vec![("Content-Type".to_string(), type_contenu.to_string())],
            corps: corps.as_bytes().to_vec(),
        }
    }

    fn json(statut: u16, valeur: &serde_json::Value) -> Rep {
        Rep::brut(statut, "application/yang-data+json", &valeur.to_string())
    }

    fn avec(mut self, nom: &str, valeur: &str) -> Rep {
        self.en_tetes.push((nom.to_string(), valeur.to_string()));
        self
    }
}

type Gestionnaire = Arc<dyn Fn(&Req) -> Rep + Send + Sync>;

/// Réglages d'un faux serveur HTTPS.
#[derive(Clone, Copy)]
struct Reglages {
    /// Attente avant de répondre.
    attente: Duration,
    /// Ne jamais répondre (la connexion reste ouverte).
    muet: bool,
}

impl Reglages {
    const NORMAL: Reglages = Reglages {
        attente: Duration::ZERO,
        muet: false,
    };
}

struct EtatHttps {
    reglages: Reglages,
    gestionnaire: Gestionnaire,
    journal: Mutex<Vec<Req>>,
    en_cours: AtomicUsize,
    max_simultanees: AtomicUsize,
    terminees: AtomicUsize,
}

struct FauxHttps {
    port: u16,
    etat: Arc<EtatHttps>,
    tache: JoinHandle<()>,
}

impl Drop for FauxHttps {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

impl FauxHttps {
    fn journal(&self) -> Vec<Req> {
        verrou(&self.etat.journal).clone()
    }

    fn max_simultanees(&self) -> usize {
        self.etat.max_simultanees.load(Ordering::SeqCst)
    }

    fn terminees(&self) -> usize {
        self.etat.terminees.load(Ordering::SeqCst)
    }

    /// Nombre de requêtes reçues pour ce chemin.
    fn compte(&self, chemin: &str) -> usize {
        self.journal()
            .iter()
            .filter(|r| r.chemin() == chemin)
            .count()
    }
}

/// Autorité de test et certificat de serveur pour `127.0.0.1`, tirés au hasard.
struct Pki {
    ca_pem: String,
    cert: CertificateDer<'static>,
    cle: PrivateKeyDer<'static>,
}

impl Pki {
    fn nouvelle() -> Pki {
        let ca_cle = ok(KeyPair::generate(), "clé de l'autorité");
        let mut ca_params = ok(
            CertificateParams::new(Vec::<String>::new()),
            "paramètres de l'autorité",
        );
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params
            .distinguished_name
            .push(DnType::CommonName, aleatoire("autorite-de-test-"));
        let ca = ok(ca_params.self_signed(&ca_cle), "certificat de l'autorité");
        let emetteur = Issuer::from_params(&ca_params, &ca_cle);
        let cle = ok(KeyPair::generate(), "clé du serveur");
        let mut params = ok(
            CertificateParams::new(vec!["127.0.0.1".to_string()]),
            "paramètres du serveur",
        );
        params
            .distinguished_name
            .push(DnType::CommonName, aleatoire("serveur-de-test-"));
        let cert = ok(params.signed_by(&cle, &emetteur), "certificat du serveur");
        Pki {
            ca_pem: ca.pem(),
            cert: cert.der().clone(),
            cle: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cle.serialize_der())),
        }
    }

    fn empreinte(&self) -> String {
        empreinte_octets(self.cert.as_ref())
    }
}

fn trouver(foin: &[u8], aiguille: &[u8]) -> Option<usize> {
    foin.windows(aiguille.len()).position(|f| f == aiguille)
}

/// Décode un corps `chunked` complet ; `None` s'il manque des octets.
fn decoder_chunked(brut: &[u8]) -> Option<Vec<u8>> {
    let mut sortie = Vec::new();
    let mut position = 0;
    loop {
        let fin = trouver(brut.get(position..)?, b"\r\n")? + position;
        let ligne = std::str::from_utf8(&brut[position..fin]).ok()?;
        let taille = usize::from_str_radix(ligne.split(';').next()?.trim(), 16).ok()?;
        position = fin + 2;
        if taille == 0 {
            return Some(sortie);
        }
        if brut.len() < position + taille + 2 {
            return None;
        }
        sortie.extend_from_slice(&brut[position..position + taille]);
        position += taille + 2;
    }
}

async fn lire_requete<S: AsyncRead + Unpin>(flux: &mut S) -> Option<Req> {
    let mut tampon: Vec<u8> = Vec::new();
    let mut bloc = [0u8; 4096];
    let fin_entetes = loop {
        if let Some(p) = trouver(&tampon, b"\r\n\r\n") {
            break p;
        }
        let n = flux.read(&mut bloc).await.ok()?;
        if n == 0 || tampon.len() > (1 << 20) {
            return None;
        }
        tampon.extend_from_slice(&bloc[..n]);
    };
    let tete = String::from_utf8_lossy(&tampon[..fin_entetes]).into_owned();
    let mut lignes = tete.split("\r\n");
    let mut mots = lignes.next()?.split(' ');
    let methode = mots.next()?.to_string();
    let cible = mots.next()?.to_string();
    let en_tetes: Vec<(String, String)> = lignes
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    let mut corps = tampon[fin_entetes + 4..].to_vec();
    let valeur = |nom: &str| {
        en_tetes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.to_ascii_lowercase())
    };
    if valeur("transfer-encoding").is_some_and(|v| v.contains("chunked")) {
        loop {
            if let Some(decode) = decoder_chunked(&corps) {
                corps = decode;
                break;
            }
            let n = flux.read(&mut bloc).await.ok()?;
            if n == 0 {
                return None;
            }
            corps.extend_from_slice(&bloc[..n]);
        }
    } else {
        let longueur: usize = valeur("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        while corps.len() < longueur {
            let n = flux.read(&mut bloc).await.ok()?;
            if n == 0 {
                return None;
            }
            corps.extend_from_slice(&bloc[..n]);
        }
        corps.truncate(longueur);
    }
    Some(Req {
        methode,
        cible,
        en_tetes,
        corps,
    })
}

fn raison(statut: u16) -> &'static str {
    match statut {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        418 => "I'm a teapot",
        500 => "Internal Server Error",
        _ => "Status",
    }
}

async fn ecrire_reponse<S: AsyncWrite + Unpin>(flux: &mut S, reponse: &Rep) {
    let mut tete = format!("HTTP/1.1 {} {}\r\n", reponse.statut, raison(reponse.statut));
    for (nom, valeur) in &reponse.en_tetes {
        tete.push_str(&format!("{nom}: {valeur}\r\n"));
    }
    tete.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        reponse.corps.len()
    ));
    let _ = flux.write_all(tete.as_bytes()).await;
    let _ = flux.write_all(&reponse.corps).await;
    let _ = flux.flush().await;
}

async fn servir_https(flux: TcpStream, acceptation: TlsAcceptor, etat: Arc<EtatHttps>) {
    let Ok(mut tls) = acceptation.accept(flux).await else {
        return;
    };
    let Some(requete) = lire_requete(&mut tls).await else {
        return;
    };
    verrou(&etat.journal).push(requete.clone());
    let n = etat.en_cours.fetch_add(1, Ordering::SeqCst) + 1;
    etat.max_simultanees.fetch_max(n, Ordering::SeqCst);
    if etat.reglages.muet {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(etat.reglages.attente).await;
    let reponse = (etat.gestionnaire)(&requete);
    etat.en_cours.fetch_sub(1, Ordering::SeqCst);
    etat.terminees.fetch_add(1, Ordering::SeqCst);
    ecrire_reponse(&mut tls, &reponse).await;
    let _ = tls.shutdown().await;
}

async fn demarrer_https(pki: &Pki, reglages: Reglages, gestionnaire: Gestionnaire) -> FauxHttps {
    let ecouteur = ok(TcpListener::bind(("127.0.0.1", 0)).await, "écouteur HTTPS");
    let port = ok(ecouteur.local_addr(), "adresse de l'écouteur").port();
    let fournisseur = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ok(
        ok(
            rustls::ServerConfig::builder_with_provider(fournisseur)
                .with_safe_default_protocol_versions(),
            "versions TLS",
        )
        .with_no_client_auth()
        .with_single_cert(vec![pki.cert.clone()], pki.cle.clone_key()),
        "configuration TLS du faux serveur",
    );
    let acceptation = TlsAcceptor::from(Arc::new(config));
    let etat = Arc::new(EtatHttps {
        reglages,
        gestionnaire,
        journal: Mutex::new(Vec::new()),
        en_cours: AtomicUsize::new(0),
        max_simultanees: AtomicUsize::new(0),
        terminees: AtomicUsize::new(0),
    });
    let etat_tache = Arc::clone(&etat);
    let tache = tokio::spawn(async move {
        let mut connexions = JoinSet::new();
        while let Ok((flux, _)) = ecouteur.accept().await {
            connexions.spawn(servir_https(
                flux,
                acceptation.clone(),
                Arc::clone(&etat_tache),
            ));
        }
    });
    FauxHttps { port, etat, tache }
}

/// Un faux serveur HTTPS, son autorité, un mot de passe aléatoire et un dossier de travail.
struct Banc {
    tmp: Tmp,
    pki: Pki,
    mdp: String,
    serveur: FauxHttps,
    captures: PathBuf,
}

impl Banc {
    /// `construire` reçoit le mot de passe. Avec `basic`, toute requête sans l'en-tête
    /// `Authorization: Basic` attendu reçoit `401` avant d'atteindre le gestionnaire.
    async fn nouveau(
        reglages: Reglages,
        basic_exige: bool,
        construire: impl FnOnce(&str) -> Gestionnaire,
    ) -> Banc {
        let mdp = aleatoire("mdp-");
        let interne = construire(&mdp);
        let attendu = basic("admin", &mdp);
        let gestionnaire: Gestionnaire = Arc::new(move |requete: &Req| {
            if basic_exige && requete.en_tete("authorization").as_deref() != Some(attendu.as_str())
            {
                return Rep::vide(401);
            }
            interne(requete)
        });
        let pki = Pki::nouvelle();
        let serveur = demarrer_https(&pki, reglages, gestionnaire).await;
        let tmp = Tmp::nouveau();
        tmp.ecrire("ca.pem", &pki.ca_pem);
        let captures = tmp.chemin().join("captures");
        Banc {
            tmp,
            pki,
            mdp,
            serveur,
            captures,
        }
    }

    fn texte(&self, auth: &str, etapes: &str) -> String {
        scenario_texte(&cible_http_yaml(self.serveur.port, auth), etapes)
    }

    async fn jouer_avec(&self, auth: &str, etapes: &str) -> Resultat {
        jouer(
            &self.texte(auth, etapes),
            self.tmp.chemin(),
            &self.captures,
            &self.mdp,
        )
        .await
    }

    /// Joue les étapes avec l'autorité de test comme racine de confiance.
    async fn jouer(&self, etapes: &str) -> Resultat {
        self.jouer_avec("autorite: ca.pem", etapes).await
    }
}

// ---------------------------------------------------------------------------------------
// Faux serveur JSON-RPC (cookie de session, erreurs à type)
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Defaut {
    Aucun,
    IdFaux,
    SansVersion,
    VersionFausse,
}

struct EtatRpc {
    mdp: String,
    /// Attributs ajoutés au cookie (`; Secure; HttpOnly`, ou rien).
    attributs: String,
    defaut: Defaut,
    compteur: AtomicUsize,
    sessions: Mutex<Vec<String>>,
}

fn sessionid_de(requete: &Req) -> Option<String> {
    requete
        .en_tete("cookie")?
        .split(';')
        .filter_map(|c| c.trim().strip_prefix("sessionid="))
        .map(str::to_string)
        .next()
}

fn erreur_rpc(type_erreur: &str) -> (serde_json::Value, Option<String>) {
    (
        serde_json::json!({"error": {"code": -32000, "type": type_erreur, "message": "erreur de test"}}),
        None,
    )
}

fn gestionnaire_jsonrpc(etat: Arc<EtatRpc>) -> Gestionnaire {
    Arc::new(move |requete: &Req| {
        let Some(corps) = requete.json() else {
            return Rep::vide(400);
        };
        let methode = corps["method"].as_str().unwrap_or("").to_string();
        let params = corps["params"].clone();
        let (partie, cookie) = if methode == "login" {
            if params["user"] == "admin" && params["passwd"] == etat.mdp.as_str() {
                let n = etat.compteur.fetch_add(1, Ordering::SeqCst) + 1;
                let sid = format!("sid-{n}");
                verrou(&etat.sessions).push(sid.clone());
                (
                    serde_json::json!({"result": {"ok": true, "extra": {"n": 1}}}),
                    Some(format!("sessionid={sid}; Path=/{}", etat.attributs)),
                )
            } else {
                erreur_rpc("auth.failed")
            }
        } else {
            match sessionid_de(requete).filter(|s| verrou(&etat.sessions).contains(s)) {
                None => erreur_rpc("session.invalid_sessionid"),
                Some(sid) => match methode.as_str() {
                    "new_trans" => (serde_json::json!({"result": {"th": "t-42"}}), None),
                    "commit" | "get" | "get_system_setting" | "validate_commit" => (
                        serde_json::json!({"result": {"cookie": sid, "th_recu": params["th"]}}),
                        None,
                    ),
                    _ => erreur_rpc("rpc.method.not_found"),
                },
            }
        };
        let mut objet = serde_json::Map::new();
        match etat.defaut {
            Defaut::SansVersion => {}
            Defaut::VersionFausse => {
                objet.insert("jsonrpc".to_string(), "1.0".into());
            }
            _ => {
                objet.insert("jsonrpc".to_string(), "2.0".into());
            }
        }
        let id = if etat.defaut == Defaut::IdFaux {
            serde_json::json!(corps["id"].as_i64().unwrap_or(0) + 1000)
        } else {
            corps["id"].clone()
        };
        objet.insert("id".to_string(), id);
        if let serde_json::Value::Object(champs) = partie {
            objet.extend(champs);
        }
        let reponse = Rep::brut(
            200,
            "application/json",
            &serde_json::Value::Object(objet).to_string(),
        );
        match cookie {
            Some(valeur) => reponse.avec("Set-Cookie", &valeur),
            None => reponse,
        }
    })
}

async fn banc_jsonrpc(attributs: &str, defaut: Defaut) -> Banc {
    let attributs = attributs.to_string();
    Banc::nouveau(Reglages::NORMAL, false, move |mdp| {
        gestionnaire_jsonrpc(Arc::new(EtatRpc {
            mdp: mdp.to_string(),
            attributs,
            defaut,
            compteur: AtomicUsize::new(0),
            sessions: Mutex::new(Vec::new()),
        }))
    })
    .await
}

// ---------------------------------------------------------------------------------------
// Faux serveur SSH qui répond comme une CLI
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct ReglagesCli {
    /// Invites et sortie avec des séquences d'échappement ANSI.
    colore: bool,
    /// Défaut de la CLI : renvoie en écho le mot de passe saisi.
    echo_mot_de_passe: bool,
}

struct EtatCli {
    mdp: String,
    reglages: ReglagesCli,
    /// Lignes reçues, toutes sessions confondues, dans l'ordre.
    lignes: Mutex<Vec<String>>,
    /// Mots de passe présentés à l'authentification SSH.
    mdp_recus: Mutex<Vec<String>>,
    connexions: AtomicUsize,
    fermees: AtomicUsize,
    pty: AtomicBool,
    shell: AtomicBool,
    exec: AtomicBool,
}

struct FauxCli {
    port: u16,
    empreinte: String,
    etat: Arc<EtatCli>,
    tache: JoinHandle<()>,
}

impl Drop for FauxCli {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

impl FauxCli {
    fn lignes(&self) -> Vec<String> {
        verrou(&self.etat.lignes).clone()
    }

    fn connexions(&self) -> usize {
        self.etat.connexions.load(Ordering::SeqCst)
    }

    fn fermees(&self) -> usize {
        self.etat.fermees.load(Ordering::SeqCst)
    }
}

/// Clé privée Ed25519 tirée au hasard (générée par `rcgen`).
fn cle_ed25519() -> PrivateKey {
    let paire = ok(
        KeyPair::generate_for(&rcgen::PKCS_ED25519),
        "clé d'hôte de test",
    );
    ok(
        russh::keys::decode_secret_key(&paire.serialize_pem(), None),
        "décodage de la clé d'hôte",
    )
}

fn empreinte_cle(cle: &PrivateKey) -> String {
    cle.public_key().fingerprint(HashAlg::Sha256).to_string()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModeCli {
    Normal,
    Config,
}

struct GestionnaireCli {
    etat: Arc<EtatCli>,
    canaux: HashMap<ChannelId, Channel<Msg>>,
    tampon: Vec<u8>,
    dernier_cr: bool,
    mode: ModeCli,
    attend_mdp: bool,
}

impl GestionnaireCli {
    fn invite(&self) -> String {
        match (self.mode, self.etat.reglages.colore) {
            (ModeCli::Normal, false) => "nos#".to_string(),
            (ModeCli::Config, false) => "nos(config)#".to_string(),
            (ModeCli::Normal, true) => "\u{1b}[32mnos\u{1b}[0m#".to_string(),
            (ModeCli::Config, true) => "nos\u{1b}[1m(config)\u{1b}[0m#".to_string(),
        }
    }

    /// Réagit à une ligne ; `None` : ne rien répondre (CLI qui se bloque).
    fn traiter(&mut self, ligne: &str) -> Option<String> {
        verrou(&self.etat.lignes).push(ligne.to_string());
        if self.attend_mdp {
            self.attend_mdp = false;
            let mut sortie = String::new();
            if self.etat.reglages.echo_mot_de_passe {
                sortie.push_str(&format!("{ligne}\r\n"));
            }
            sortie.push_str(if ligne == self.etat.mdp {
                "Privileged mode\r\n"
            } else {
                "Bad password\r\n"
            });
            sortie.push_str(&self.invite());
            return Some(sortie);
        }
        let mut sortie = format!("{ligne}\r\n");
        match ligne {
            "configure" => {
                self.mode = ModeCli::Config;
                sortie.push_str("Entering configuration mode terminal\r\n");
            }
            "commit" if self.mode == ModeCli::Config => sortie.push_str("Commit complete.\r\n"),
            "exit" | "end" => self.mode = ModeCli::Normal,
            "enable" => {
                self.attend_mdp = true;
                sortie.push_str("Password: ");
                return Some(sortie);
            }
            "bloque" => return None,
            "show version" if self.etat.reglages.colore => {
                sortie
                    .push_str("\u{1b}]0;titre\u{7}\u{1b}[1;32mversion\u{1b}[0m 1.2.3\u{1b}[K\r\n");
            }
            "show version" => sortie.push_str("version 1.2.3\r\n"),
            l if l.starts_with("ex ") && self.mode == ModeCli::Config => {}
            _ => sortie.push_str("Unknown command\r\n"),
        }
        sortie.push_str(&self.invite());
        Some(sortie)
    }
}

impl Drop for GestionnaireCli {
    fn drop(&mut self) {
        self.etat.fermees.fetch_add(1, Ordering::SeqCst);
    }
}

impl Handler for GestionnaireCli {
    type Error = russh::Error;

    async fn auth_password(
        &mut self,
        utilisateur: &str,
        mot_de_passe: &str,
    ) -> Result<Auth, Self::Error> {
        verrou(&self.etat.mdp_recus).push(mot_de_passe.to_string());
        Ok(if utilisateur == "admin" && mot_de_passe == self.etat.mdp {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn channel_open_session(
        &mut self,
        canal: Channel<Msg>,
        reponse: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.canaux.insert(canal.id(), canal);
        reponse.accept().await;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        canal: ChannelId,
        _terminal: &str,
        _colonnes: u32,
        _lignes: u32,
        _largeur: u32,
        _hauteur: u32,
        _modes: &[(Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.etat.pty.store(true, Ordering::SeqCst);
        session.channel_success(canal)
    }

    async fn shell_request(
        &mut self,
        canal: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.etat.shell.store(true, Ordering::SeqCst);
        session.channel_success(canal)?;
        let accueil = format!("Bienvenue sur la CLI de test\r\n{}", self.invite());
        session.data(canal, accueil.into_bytes())
    }

    async fn exec_request(
        &mut self,
        canal: ChannelId,
        _commande: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.etat.exec.store(true, Ordering::SeqCst);
        session.channel_failure(canal)
    }

    async fn data(
        &mut self,
        canal: ChannelId,
        donnees: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        for &octet in donnees {
            if octet == b'\r' || octet == b'\n' {
                if octet == b'\n' && self.dernier_cr {
                    self.dernier_cr = false;
                    continue;
                }
                self.dernier_cr = octet == b'\r';
                let ligne = String::from_utf8_lossy(&self.tampon).into_owned();
                self.tampon.clear();
                if let Some(sortie) = self.traiter(&ligne) {
                    session.data(canal, sortie.into_bytes())?;
                }
            } else {
                self.dernier_cr = false;
                self.tampon.push(octet);
            }
        }
        Ok(())
    }
}

async fn demarrer_cli(mdp: &str, reglages: ReglagesCli) -> FauxCli {
    let cle = cle_ed25519();
    let empreinte = empreinte_cle(&cle);
    let ecouteur = ok(TcpListener::bind(("127.0.0.1", 0)).await, "écouteur SSH");
    let port = ok(ecouteur.local_addr(), "adresse de l'écouteur").port();
    let etat = Arc::new(EtatCli {
        mdp: mdp.to_string(),
        reglages,
        lignes: Mutex::new(Vec::new()),
        mdp_recus: Mutex::new(Vec::new()),
        connexions: AtomicUsize::new(0),
        fermees: AtomicUsize::new(0),
        pty: AtomicBool::new(false),
        shell: AtomicBool::new(false),
        exec: AtomicBool::new(false),
    });
    let config = Arc::new(ConfigSsh {
        keys: vec![cle],
        auth_rejection_time: Duration::from_millis(5),
        auth_rejection_time_initial: Some(Duration::ZERO),
        inactivity_timeout: None,
        ..ConfigSsh::default()
    });
    let etat_tache = Arc::clone(&etat);
    let tache = tokio::spawn(async move {
        let mut connexions = JoinSet::new();
        while let Ok((flux, _)) = ecouteur.accept().await {
            etat_tache.connexions.fetch_add(1, Ordering::SeqCst);
            let gestionnaire = GestionnaireCli {
                etat: Arc::clone(&etat_tache),
                canaux: HashMap::new(),
                tampon: Vec::new(),
                dernier_cr: false,
                mode: ModeCli::Normal,
                attend_mdp: false,
            };
            let config = Arc::clone(&config);
            connexions.spawn(async move {
                if let Ok(session) = run_stream(config, flux, gestionnaire).await {
                    let _ = session.await;
                }
            });
        }
    });
    FauxCli {
        port,
        empreinte,
        etat,
        tache,
    }
}

struct BancSsh {
    tmp: Tmp,
    mdp: String,
    serveur: FauxCli,
    captures: PathBuf,
}

impl BancSsh {
    async fn nouveau(reglages: ReglagesCli) -> BancSsh {
        let mdp = aleatoire("mdp-");
        let serveur = demarrer_cli(&mdp, reglages).await;
        let tmp = Tmp::nouveau();
        let captures = tmp.chemin().join("captures");
        BancSsh {
            tmp,
            mdp,
            serveur,
            captures,
        }
    }

    async fn normal() -> BancSsh {
        BancSsh::nouveau(ReglagesCli {
            colore: false,
            echo_mot_de_passe: false,
        })
        .await
    }

    async fn jouer_avec(&self, empreinte: &str, etapes: &str) -> Resultat {
        let texte = scenario_texte(&cible_ssh_yaml(self.serveur.port, empreinte), etapes);
        jouer(&texte, self.tmp.chemin(), &self.captures, &self.mdp).await
    }

    async fn jouer(&self, etapes: &str) -> Resultat {
        let empreinte = self.serveur.empreinte.clone();
        self.jouer_avec(&empreinte, etapes).await
    }
}

// ---------------------------------------------------------------------------------------
// Étape `restconf`
// ---------------------------------------------------------------------------------------

const TOP_JSON: &str = r#"{"ex:top": {"name": "R1", "valeur": 7}}"#;

fn json_de(texte: &str) -> serde_json::Value {
    ok(serde_json::from_str(texte), "JSON de test")
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_get_statut_et_corps() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|r: &Req| match (r.methode.as_str(), r.chemin()) {
                ("GET", "/restconf/data/ex:top") => Rep::json(200, &json_de(TOP_JSON)),
                _ => Rep::json(
                    404,
                    &serde_json::json!({"ietf-restconf:errors": {"error": []}}),
                ),
            })
        })
        .await;
        banc.tmp.ecrire("reference.json", TOP_JSON);
        banc.tmp
            .ecrire("autre.json", r#"{"ex:top": {"name": "R2"}}"#);

        // statut 200 et corps égal au fichier de référence : réussi, avec l'en-tête Basic envoyé
        let ok_ = banc
            .jouer(&etape_rc(
                "lire",
                &get("/restconf/data/ex:top"),
                r#"{"statut": 200, "corps_json_egal": "reference.json"}"#,
                "",
            ))
            .await;
        exiger_reussite(&ok_, "GET conforme");
        let journal = banc.serveur.journal();
        assert_eq!(journal.len(), 1, "une seule requête attendue");
        assert_eq!(journal[0].methode, "GET");
        assert_eq!(journal[0].chemin(), "/restconf/data/ex:top");
        assert_eq!(
            journal[0].en_tete("authorization"),
            Some(basic("admin", &banc.mdp)),
            "l'en-tête Basic doit être envoyé"
        );

        // écart de statut : l'échec nomme l'étape, l'attendu (200) et l'obtenu (404)
        let statut = banc
            .jouer(&etape_rc(
                "lire_absent",
                &get("/restconf/data/ex:absent"),
                r#"{"statut": 200}"#,
                "",
            ))
            .await;
        let texte = exiger_echec(&statut, "lire_absent", "écart de statut");
        assert!(
            texte.contains("200") && texte.contains("404"),
            "attendu et obtenu : {texte}"
        );
        sans_secret(
            &tout_texte(&statut),
            &[
                &banc.mdp,
                &b64(format!("admin:{}", banc.mdp).as_bytes(), true),
                "Authorization",
            ],
            "échec de statut",
        );

        // écart de corps
        let corps = banc
            .jouer(&etape_rc(
                "lire_autre",
                &get("/restconf/data/ex:top"),
                r#"{"statut": 200, "corps_json_egal": "autre.json"}"#,
                "",
            ))
            .await;
        exiger_echec(&corps, "lire_autre", "écart de corps");
        sans_secret(
            &tout_texte(&corps),
            &[
                &banc.mdp,
                &b64(format!("admin:{}", banc.mdp).as_bytes(), true),
                "Authorization",
            ],
            "échec de corps",
        );
    })
    .await;
}

// exigence: BRIEF-TEST-4
// exigence: RFC8040-5.2-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_put_corps_json_et_fichier() {
    borne(async {
        let attendu = json_de(r#"{"ex:top": {"name": "R2"}}"#);
        let banc = Banc::nouveau(Reglages::NORMAL, true, move |_| {
            Arc::new(move |r: &Req| {
                let bon_type = r.en_tete("content-type").as_deref() == Some("application/yang-data+json");
                let bon_corps = r.json().as_ref() == Some(&attendu);
                if r.methode == "PUT" && r.chemin() == "/restconf/data/ex:top" && bon_type && bon_corps {
                    Rep::vide(204)
                } else {
                    Rep::vide(400)
                }
            })
        })
        .await;
        banc.tmp.ecrire("corps.json", r#"{"ex:top": {"name": "R2"}}"#);
        let json_en_ligne = r#"{"methode": "PUT", "chemin": "/restconf/data/ex:top", "en_tetes": {"Content-Type": "application/yang-data+json"}, "corps": {"json": {"ex:top": {"name": "R2"}}}}"#;
        let fichier = r#"{"methode": "PUT", "chemin": "/restconf/data/ex:top", "en_tetes": {"Content-Type": "application/yang-data+json"}, "corps": {"fichier": "corps.json"}}"#;
        let etapes = format!(
            "{}{}",
            etape_rc("ecrire_json", json_en_ligne, r#"{"statut": 204}"#, ""),
            etape_rc("ecrire_fichier", fichier, r#"{"statut": 204}"#, "")
        );
        let resultat = banc.jouer(&etapes).await;
        exiger_reussite(&resultat, "PUT json puis fichier");
        let journal = banc.serveur.journal();
        assert_eq!(journal.len(), 2, "deux PUT attendus");
        for requete in &journal {
            assert_eq!(
                requete.en_tete("content-type").as_deref(),
                Some("application/yang-data+json"),
                "le Content-Type donné est celui envoyé (RFC 8040 §5.2)"
            );
            assert_eq!(requete.json(), Some(json_de(r#"{"ex:top": {"name": "R2"}}"#)));
        }
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_statut_parmi() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|r: &Req| match r.chemin() {
                "/restconf/data/ex:conflit" => Rep::vide(409),
                "/restconf/data/ex:panne" => Rep::vide(500),
                _ => Rep::vide(204),
            })
        })
        .await;
        let put = |chemin: &str| format!("{{\"methode\": \"DELETE\", \"chemin\": \"{chemin}\"}}");
        let parmi = r#"{"statut_parmi": [204, 409]}"#;
        let conflit = banc
            .jouer(&etape_rc(
                "supprimer",
                &put("/restconf/data/ex:conflit"),
                parmi,
                "",
            ))
            .await;
        exiger_reussite(&conflit, "409 fait partie de [204, 409]");
        let nominal = banc
            .jouer(&etape_rc(
                "supprimer",
                &put("/restconf/data/ex:ok"),
                parmi,
                "",
            ))
            .await;
        exiger_reussite(&nominal, "204 fait partie de [204, 409]");
        let panne = banc
            .jouer(&etape_rc(
                "supprimer",
                &put("/restconf/data/ex:panne"),
                parmi,
                "",
            ))
            .await;
        let texte = exiger_echec(&panne, "supprimer", "500 hors de [204, 409]");
        assert!(
            texte.contains("500"),
            "le statut obtenu doit figurer : {texte}"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_attendus_en_tetes_corps() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|r: &Req| match r.chemin() {
                "/restconf/data/ex:top" => Rep::json(
                    200,
                    &json_de(r#"{"ex:top": {"name": "R1", "valeur": 7, "autre": {"x": 1}}}"#),
                )
                .avec("Location", "/restconf/data/ex:top"),
                "/restconf/data/ex:vide" => Rep::vide(204),
                "/restconf/data/ex:xml" => Rep::brut(
                    200,
                    "application/yang-data+xml",
                    r#"<top xmlns="urn:ex"><name>R1</name></top>"#,
                ),
                _ => Rep::vide(404),
            })
        })
        .await;
        banc.tmp.ecrire(
            "attendu.xml",
            "<top xmlns=\"urn:ex\">\n  <name>R1</name>\n</top>\n",
        );
        banc.tmp.ecrire(
            "faux.xml",
            "<top xmlns=\"urn:ex\">\n  <name>R2</name>\n</top>\n",
        );

        let top = get("/restconf/data/ex:top");
        let positifs = [
            etape_rc(
                "en_tete",
                &top,
                r#"{"statut": 200, "en_tetes_contiennent": {"location": "/restconf/data/ex:top"}}"#,
                "",
            ),
            etape_rc(
                "sous_arbre",
                &top,
                r#"{"corps_json_contient": {"ex:top": {"name": "R1"}}}"#,
                "",
            ),
            etape_rc(
                "vide",
                &get("/restconf/data/ex:vide"),
                r#"{"statut": 204, "corps_vide": true}"#,
                "",
            ),
            etape_rc(
                "xml",
                &get("/restconf/data/ex:xml"),
                r#"{"egal_xml": "attendu.xml"}"#,
                "",
            ),
        ]
        .concat();
        exiger_reussite(&banc.jouer(&positifs).await, "attendus satisfaits");

        let xml = get("/restconf/data/ex:xml");
        let negatifs = [
            (
                "en-tête de valeur différente",
                top.clone(),
                r#"{"en_tetes_contiennent": {"location": "/autre"}}"#,
            ),
            (
                "en-tête absent",
                top.clone(),
                r#"{"en_tetes_contiennent": {"x-absent": "1"}}"#,
            ),
            (
                "valeur du sous-arbre différente",
                top.clone(),
                r#"{"corps_json_contient": {"ex:top": {"name": "R9"}}}"#,
            ),
            (
                "clé absente de la réponse",
                top.clone(),
                r#"{"corps_json_contient": {"ex:top": {"absent": 1}}}"#,
            ),
            ("corps non vide", top.clone(), r#"{"corps_vide": true}"#),
            ("XML différent", xml, r#"{"egal_xml": "faux.xml"}"#),
        ];
        for (cas, action, attendu) in &negatifs {
            let resultat = banc.jouer(&etape_rc("verifier", action, attendu, "")).await;
            exiger_echec(&resultat, "verifier", cas);
        }
        assert!(echec_de(&banc.jouer(&positifs).await).is_none());
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_parametres_encodes() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::json(200, &serde_json::json!({})))
        })
        .await;
        let valeur = "a&b=c%dé";
        let avec_parametres = format!(
            r#"{{"methode": "GET", "chemin": "/restconf/data/ex:top", "parametres": {{"fields": "{valeur}", "depth": "1"}}}}"#
        );
        let deja_encodes = get("/restconf/data/ex:top/liste=a%2Fb");
        let etapes = [
            etape_rc("avec_parametres", &avec_parametres, r#"{"statut": 200}"#, ""),
            etape_rc("deja_encode", &deja_encodes, r#"{"statut": 200}"#, ""),
        ]
        .concat();
        exiger_reussite(&banc.jouer(&etapes).await, "paramètres et chemin encodé");
        let journal = banc.serveur.journal();
        assert_eq!(journal.len(), 2);

        let brut = journal[0].requete();
        assert!(brut.is_ascii(), "la requête doit être encodée en %xx : {brut}");
        assert_eq!(journal[0].chemin(), "/restconf/data/ex:top");
        let mut parametres = parametres_de(brut);
        parametres.sort();
        assert_eq!(
            parametres,
            vec![
                ("depth".to_string(), "1".to_string()),
                ("fields".to_string(), valeur.to_string()),
            ],
            "valeurs décodées une seule fois ({brut})"
        );

        assert_eq!(
            journal[1].chemin(),
            "/restconf/data/ex:top/liste=a%2Fb",
            "un chemin déjà encodé n'est pas encodé deux fois"
        );
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_tls_toujours_verifie() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::vide(204))
        })
        .await;
        let etapes = etape_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"statut": 204}"#,
            "",
        );

        // contrôle : l'autorité qui a signé le certificat est acceptée
        exiger_reussite(&banc.jouer(&etapes).await, "autorité du certificat");

        // un certificat non signé par l'autorité donnée est refusé : erreur de connexion
        let autre = Pki::nouvelle();
        banc.tmp.ecrire("autre_ca.pem", &autre.ca_pem);
        let avant = banc.serveur.journal().len();
        let refuse = banc.jouer_avec("autorite: autre_ca.pem", &etapes).await;
        exiger_echec(&refuse, "lire", "autorité différente");
        assert_eq!(
            banc.serveur.journal().len(),
            avant,
            "aucune requête HTTP ne doit partir si la vérification TLS échoue"
        );

        // `verifier_tls: false` n'existe pas : refus par la vérification statique
        let sans = banc.texte("autorite: ca.pem", &etapes);
        assert!(
            problemes_texte(&sans, banc.tmp.chemin()).is_empty(),
            "le scénario de référence doit être valide"
        );
        let avec = banc.texte("autorite: ca.pem\n    verifier_tls: false", &etapes);
        let problemes = problemes_texte(&avec, banc.tmp.chemin());
        assert!(
            cite(&problemes, "verifier_tls"),
            "refus attendu : {problemes:?}"
        );
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_empreinte_du_certificat() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::vide(204))
        })
        .await;
        let etapes = etape_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"statut": 204}"#,
            "",
        );
        let empreinte = banc.pki.empreinte();
        let auth = |e: &str| format!("empreinte: \"{e}\"");

        exiger_reussite(
            &banc.jouer_avec(&auth(&empreinte), &etapes).await,
            "empreinte exacte du certificat",
        );
        let autre = Pki::nouvelle().empreinte();
        for (cas, fausse) in [
            ("empreinte d'un autre certificat", autre),
            (
                "préfixe de la bonne empreinte",
                empreinte[..empreinte.len() - 8].to_string(),
            ),
            (
                "bonne empreinte suivie d'un caractère",
                format!("{empreinte}A"),
            ),
        ] {
            let resultat = banc.jouer_avec(&auth(&fausse), &etapes).await;
            exiger_echec(&resultat, "lire", cas);
        }
        assert!(echec_de(&banc.jouer_avec(&auth(&empreinte), &etapes).await).is_none());
    })
    .await;
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_basic_sans_secret_dans_le_rapport() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|_: &Req| Rep::vide(204))
        })
        .await;
        let etapes = etape_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"statut": 204}"#,
            "",
        );

        let resultat = banc.jouer(&etapes).await;
        exiger_reussite(&resultat, "authentification Basic");
        assert_eq!(
            banc.serveur.journal()[0].en_tete("authorization"),
            Some(basic("admin", &banc.mdp))
        );
        let jeton = b64(format!("admin:{}", banc.mdp).as_bytes(), true);
        sans_secret(
            &tout_texte(&resultat),
            &[&banc.mdp, &jeton],
            "rapport de réussite",
        );

        // mot de passe faux : 401 et aucun secret dans le message d'échec
        let faux = aleatoire("faux-");
        let texte = banc.texte("autorite: ca.pem", &etapes);
        let scenario = ok(Scenario::analyser(&texte, banc.tmp.chemin()), "analyse");
        let refus = scenario.executer(&options(&banc.captures, &faux)).await;
        let message = exiger_echec(&refus, "lire", "mot de passe faux");
        assert!(message.contains("401"), "statut obtenu : {message}");
        let jeton_faux = b64(format!("admin:{faux}").as_bytes(), true);
        sans_secret(
            &tout_texte(&refus),
            &[&faux, &jeton_faux, &banc.mdp, "Basic "],
            "rapport d'échec",
        );

        // un mot de passe littéral est refusé par la vérification statique
        let litteral = texte.replace(
            &format!("\"${{{VAR_MDP}}}\""),
            "\"motdepasse-litteral-de-test\"",
        );
        assert_ne!(
            litteral, texte,
            "le remplacement doit viser le mot de passe"
        );
        let problemes = problemes_texte(&litteral, banc.tmp.chemin());
        assert!(
            cite(&problemes, "mot_de_passe"),
            "refus attendu : {problemes:?}"
        );
        assert!(
            problemes_texte(&texte, banc.tmp.chemin()).is_empty(),
            "la version avec ${{VAR}} doit être valide"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_capture_de_la_reponse() {
    borne(async {
        let banc = Banc::nouveau(Reglages::NORMAL, true, |_| {
            Arc::new(|r: &Req| match (r.methode.as_str(), r.chemin()) {
                ("GET", "/restconf/data/ex:top") => Rep::json(200, &json_de(TOP_JSON)),
                ("PUT", "/restconf/data/ex:copie") if r.json() == Some(json_de(TOP_JSON)) => Rep::vide(204),
                _ => Rep::vide(400),
            })
        })
        .await;
        let rejouer = r#"{"methode": "PUT", "chemin": "/restconf/data/ex:copie", "en_tetes": {"Content-Type": "application/yang-data+json"}, "corps": {"fichier": "capture:http/reponse.json"}}"#;
        let etapes = [
            etape_rc(
                "lire",
                &get("/restconf/data/ex:top"),
                r#"{"statut": 200}"#,
                "    capturer_sous: http/reponse.json\n",
            ),
            etape_rc("rejouer", rejouer, r#"{"statut": 204}"#, ""),
        ]
        .concat();
        let resultat = banc.jouer(&etapes).await;
        exiger_reussite(&resultat, "capture puis relecture");
        let capture = banc.captures.join("http").join("reponse.json");
        let contenu = ok(std::fs::read_to_string(&capture), "capture écrite dans le dossier de captures");
        assert_eq!(json_de(&contenu), json_de(TOP_JSON), "contenu de la capture");
        let rejoue = banc.serveur.journal();
        assert_eq!(rejoue.len(), 2);
        assert_eq!(rejoue[1].json(), Some(json_de(TOP_JSON)), "la capture est relue par l'étape suivante");
    })
    .await;
}

// exigence: BRIEF-PERF-3
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_duree_maximale_ms() {
    borne(async {
        let reglages = Reglages { attente: Duration::from_millis(300), muet: false };
        let banc = Banc::nouveau(reglages, true, |_| Arc::new(|_: &Req| Rep::vide(200))).await;
        let etape = |borne_ms: u64| {
            etape_rc(
                "lire",
                &get("/restconf/data/ex:top"),
                &format!("{{\"statut\": 200, \"duree_max_ms\": {borne_ms}}}"),
                "",
            )
        };

        // borne trop courte : échec
        let trop_court = banc.jouer(&etape(50)).await;
        let texte = exiger_echec(&trop_court, "lire", "borne de 50 ms");
        assert!(texte.contains("50"), "la borne doit figurer : {texte}");

        // borne large : réussi, et la durée mesurée est dans le rapport
        let large = banc.jouer(&etape(20_000)).await;
        exiger_reussite(&large, "borne de 20 s");
        let duree = duree_de(&large, "lire");
        assert!(
            (250..20_000).contains(&duree),
            "durée mesurée plausible (serveur lent de 300 ms) : {duree} ms"
        );
        let yaml = ok(large.as_ref(), "rapport").vers_yaml();
        assert!(yaml.contains("duree_ms"), "durée écrite dans le rapport : {yaml}");

        // groupe parallele : la borne vaut pour le groupe entier
        let branche = format!(
            "        - {{\"cible\": \"nos\", \"restconf\": {}, \"attendu\": {{\"statut\": 200}}}}\n",
            get("/restconf/data/ex:top")
        );
        let groupe = |borne_ms: u64| {
            format!(
                "  - nom: groupe\n    parallele:\n      repetitions: 2\n      branches:\n{branche}{branche}    attendu: {{\"duree_max_ms\": {borne_ms}}}\n"
            )
        };
        let groupe_court = banc.jouer(&groupe(100)).await;
        exiger_echec(&groupe_court, "groupe", "groupe de répétitions hors borne");
        let groupe_large = banc.jouer(&groupe(60_000)).await;
        exiger_reussite(&groupe_large, "groupe dans la borne");
        assert!(duree_de(&groupe_large, "groupe") >= 250, "durée du groupe mesurée");
    })
    .await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_restconf_serveur_muet() {
    borne(async {
        let reglages = Reglages {
            attente: Duration::ZERO,
            muet: true,
        };
        let banc = Banc::nouveau(reglages, true, |_| Arc::new(|_: &Req| Rep::vide(204))).await;
        let etapes = etape_rc(
            "lire",
            &get("/restconf/data/ex:top"),
            r#"{"statut": 204}"#,
            "    delai_s: 1\n",
        );
        let debut = Instant::now();
        let resultat = banc.jouer(&etapes).await;
        let ecoule = debut.elapsed();
        exiger_echec(&resultat, "lire", "serveur muet");
        assert!(
            ecoule < Duration::from_secs(15),
            "aucun blocage : {ecoule:?}"
        );
        assert_eq!(
            banc.serveur.journal().len(),
            1,
            "la requête est bien partie"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// Étape `jsonrpc`
// ---------------------------------------------------------------------------------------

// exigence: NSO-NB-JSONRPC-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_jsonrpc_cookie_de_session() {
    borne(async {
        let banc = banc_jsonrpc("", Defaut::Aucun).await;
        let etapes = [
            etape_rpc(
                "connexion_a",
                "principale",
                "login",
                &login_params(),
                "",
                "",
            ),
            etape_rpc("connexion_b", "autre", "login", &login_params(), "", ""),
            etape_rpc(
                "appel_a",
                "principale",
                "get_system_setting",
                r#"{"operation": "version"}"#,
                r#"{"resultat_contient": {"cookie": "sid-1"}}"#,
                "",
            ),
            etape_rpc(
                "appel_b",
                "autre",
                "get_system_setting",
                r#"{"operation": "version"}"#,
                r#"{"resultat_contient": {"cookie": "sid-2"}}"#,
                "",
            ),
        ]
        .concat();
        exiger_reussite(&banc.jouer(&etapes).await, "deux sessions, deux cookies");
        let journal = banc.serveur.journal();
        assert_eq!(journal.len(), 4);
        for requete in &journal {
            assert_eq!(requete.methode, "POST");
            assert!(
                requete
                    .en_tete("content-type")
                    .is_some_and(|t| t.starts_with("application/json")),
                "Content-Type JSON attendu : {:?}",
                requete.en_tete("content-type")
            );
            let corps = some(requete.json(), "corps JSON-RPC");
            assert_eq!(corps["jsonrpc"], "2.0");
            assert!(
                corps["id"].is_number() || corps["id"].is_string(),
                "id présent : {corps}"
            );
        }
        let cookies: Vec<Option<String>> = journal.iter().map(sessionid_de).collect();
        assert_eq!(
            cookies,
            vec![
                None,
                None,
                Some("sid-1".to_string()),
                Some("sid-2".to_string())
            ],
            "chaque session rejoue son propre cookie, jamais celui d'une autre"
        );
        assert_eq!(
            journal[0].json().map(|j| j["method"].clone()),
            Some(serde_json::json!("login"))
        );
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_jsonrpc_erreur_type() {
    borne(async {
        let banc = banc_jsonrpc("", Defaut::Aucun).await;
        let attendu = r#"{"erreur_type": "session.invalid_sessionid"}"#;

        // sans connexion : l'erreur de session est celle qui est attendue
        let sans_session = etape_rpc("echec", "principale", "commit", r#"{"th": 1}"#, attendu, "");
        exiger_reussite(&banc.jouer(&sans_session).await, "erreur du type attendu");

        // avec connexion : la réponse porte un résultat, l'attente d'une erreur échoue
        let avec_session = [
            etape_rpc("connexion", "principale", "login", &login_params(), "", ""),
            etape_rpc("echec", "principale", "get", r#"{"th": 1}"#, attendu, ""),
        ]
        .concat();
        exiger_echec(
            &banc.jouer(&avec_session).await,
            "echec",
            "résultat au lieu d'une erreur",
        );

        // une erreur d'un autre type n'est pas celle qui est attendue
        let autre_type = [
            etape_rpc("connexion", "principale", "login", &login_params(), "", ""),
            etape_rpc("echec", "principale", "inconnue", "{}", attendu, ""),
        ]
        .concat();
        let texte = exiger_echec(
            &banc.jouer(&autre_type).await,
            "echec",
            "erreur d'un autre type",
        );
        assert!(
            texte.contains("rpc.method.not_found") || texte.contains("session.invalid_sessionid"),
            "le message doit citer un type d'erreur : {texte}"
        );
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_jsonrpc_resultat_et_cookie_pose() {
    borne(async {
        let banc = banc_jsonrpc("", Defaut::Aucun).await;
        let login = |attendu: &str| {
            etape_rpc(
                "connexion",
                "principale",
                "login",
                &login_params(),
                attendu,
                "",
            )
        };

        exiger_reussite(
            &banc
                .jouer(&login(
                    r#"{"resultat_contient": {"extra": {"n": 1}}, "cookie_pose": true}"#,
                ))
                .await,
            "sous-arbre du résultat et cookie posé",
        );
        for (cas, attendu) in [
            (
                "valeur différente",
                r#"{"resultat_contient": {"ok": false}}"#,
            ),
            ("clé absente", r#"{"resultat_contient": {"inconnue": 1}}"#),
        ] {
            exiger_echec(&banc.jouer(&login(attendu)).await, "connexion", cas);
        }

        // un appel qui ne pose pas de cookie ne satisfait pas `cookie_pose`
        let sans_cookie = [
            etape_rpc("connexion", "principale", "login", &login_params(), "", ""),
            etape_rpc(
                "appel",
                "principale",
                "get",
                r#"{"th": 1}"#,
                r#"{"cookie_pose": true}"#,
                "",
            ),
        ]
        .concat();
        exiger_echec(
            &banc.jouer(&sans_cookie).await,
            "appel",
            "aucun Set-Cookie dans la réponse",
        );
        let echec = echec_de(&banc.jouer(&sans_cookie).await);
        assert_eq!(echec.and_then(|(nom, _)| nom).as_deref(), Some("appel"));
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_jsonrpc_retenir_une_variable() {
    borne(async {
        let banc = banc_jsonrpc("", Defaut::Aucun).await;
        let connexion = etape_rpc("connexion", "principale", "login", &login_params(), "", "");
        let garder = |selecteur: &str| {
            etape_rpc(
                "garder",
                "principale",
                "new_trans",
                r#"{"db": "running"}"#,
                "",
                &format!("    retenir: {{\"TH\": \"{selecteur}\"}}\n"),
            )
        };
        let utiliser = etape_rpc(
            "utiliser",
            "principale",
            "commit",
            r#"{"th": "${TH}"}"#,
            r#"{"resultat_contient": {"th_recu": "t-42"}}"#,
            "",
        );

        let bon = [connexion.clone(), garder("resultat.th"), utiliser.clone()].concat();
        exiger_reussite(&banc.jouer(&bon).await, "variable retenue puis utilisée");
        let derniere = some(banc.serveur.journal().last().cloned(), "dernière requête");
        assert_eq!(
            some(derniere.json(), "corps")["params"]["th"],
            "t-42",
            "${{TH}} est remplacée par la valeur retenue"
        );

        let absent = [connexion, garder("resultat.inexistant"), utiliser].concat();
        let texte = exiger_echec(
            &banc.jouer(&absent).await,
            "garder",
            "sélecteur absent de la réponse",
        );
        assert!(
            texte.contains("inexistant") || texte.contains("TH"),
            "l'échec doit nommer le sélecteur ou la variable : {texte}"
        );
    })
    .await;
}

// exigence: NSO-NB-JSONRPC-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_jsonrpc_id_ou_version_faux() {
    borne(async {
        let etapes = etape_rpc("connexion", "principale", "login", &login_params(), "", "");
        let banc = banc_jsonrpc("", Defaut::Aucun).await;
        exiger_reussite(&banc.jouer(&etapes).await, "réponse conforme");
        for (cas, defaut) in [
            ("id différent de celui de la requête", Defaut::IdFaux),
            ("champ jsonrpc absent", Defaut::SansVersion),
            ("jsonrpc différent de 2.0", Defaut::VersionFausse),
        ] {
            let banc = banc_jsonrpc("", defaut).await;
            exiger_echec(&banc.jouer(&etapes).await, "connexion", cas);
        }
        let banc = banc_jsonrpc("", Defaut::IdFaux).await;
        assert!(echec_de(&banc.jouer(&etapes).await).is_some());
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_jsonrpc_cookie_securise() {
    borne(async {
        let etapes = etape_rpc(
            "connexion",
            "principale",
            "login",
            &login_params(),
            r#"{"cookie_pose": true, "cookie_securise": true}"#,
            "",
        );
        let securise = banc_jsonrpc("; Secure; HttpOnly", Defaut::Aucun).await;
        exiger_reussite(&securise.jouer(&etapes).await, "cookie Secure et HttpOnly");

        let nu = banc_jsonrpc("", Defaut::Aucun).await;
        let texte = exiger_echec(
            &nu.jouer(&etapes).await,
            "connexion",
            "cookie sans Secure ni HttpOnly",
        );
        let bas = texte.to_lowercase();
        assert!(
            bas.contains("secure") || bas.contains("httponly"),
            "le message doit dire ce qui manque au cookie : {texte}"
        );
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// Étape `cli_ssh`
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_cli_ssh_lignes_et_invite() {
    borne(async {
        let banc = BancSsh::normal().await;
        let action = r#"{"lignes": ["configure", "ex top name R2", "commit"], "delai_s": 3}"#;
        let attendu = |contient: &str, invite: &str| {
            format!("{{\"sortie_contient\": {contient}, \"invite_finale\": \"{invite}\"}}")
        };

        let bon = etape_cli(
            "configurer",
            "principale",
            action,
            &attendu(
                r#"["Entering configuration mode", "Commit complete"]"#,
                "(config)#",
            ),
            "",
        );
        exiger_reussite(&banc.jouer(&bon).await, "lignes, sortie et invite");
        assert_eq!(
            banc.serveur.lignes(),
            vec!["configure", "ex top name R2", "commit"]
        );
        assert!(
            banc.serveur.etat.pty.load(Ordering::SeqCst),
            "pty-req attendu"
        );
        assert!(
            banc.serveur.etat.shell.load(Ordering::SeqCst),
            "shell attendu"
        );
        assert!(
            !banc.serveur.etat.exec.load(Ordering::SeqCst),
            "jamais de commande exec"
        );

        for (cas, contient, invite) in [
            (
                "sortie dans le mauvais ordre",
                r#"["Commit complete", "Entering configuration mode"]"#,
                "(config)#",
            ),
            (
                "texte absent de la sortie",
                r#"["introuvable"]"#,
                "(config)#",
            ),
            ("autre invite finale", r#"["Commit complete"]"#, "(oper)#"),
        ] {
            let etape = etape_cli(
                "configurer",
                "principale",
                action,
                &attendu(contient, invite),
                "",
            );
            exiger_echec(&banc.jouer(&etape).await, "configurer", cas);
        }
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_cli_ssh_sequences_ansi_retirees() {
    borne(async {
        let banc = BancSsh::nouveau(ReglagesCli {
            colore: true,
            echo_mot_de_passe: false,
        })
        .await;
        let etape = etape_cli(
            "afficher",
            "principale",
            r#"{"lignes": ["configure", "show version"], "delai_s": 3}"#,
            r#"{"sortie_contient": ["version 1.2.3"], "invite_finale": "(config)#"}"#,
            "",
        );
        exiger_reussite(
            &banc.jouer(&etape).await,
            "séquences ANSI (couleurs, titre, effacement) retirées avant comparaison",
        );
        assert!(echec_de(&banc.jouer(&etape).await).is_none());
    })
    .await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_cli_ssh_invite_non_recue() {
    borne(async {
        let banc = BancSsh::normal().await;
        let etape = etape_cli(
            "bloquer",
            "principale",
            r#"{"lignes": ["bloque"], "delai_s": 2}"#,
            r#"{"invite_finale": "(config)#"}"#,
            "",
        );
        let debut = Instant::now();
        let resultat = banc.jouer(&etape).await;
        let ecoule = debut.elapsed();
        exiger_echec(&resultat, "bloquer", "invite jamais reçue");
        assert!(
            ecoule < Duration::from_secs(20),
            "échec après delai_s, sans blocage : {ecoule:?}"
        );
        attendre_jusque("session SSH fermée après l'échec", || {
            banc.serveur.fermees() >= banc.serveur.connexions() && banc.serveur.connexions() >= 1
        })
        .await;
    })
    .await;
}

// exigence: BRIEF-SEC-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_cli_ssh_empreinte_de_la_cle_d_hote() {
    borne(async {
        let banc = BancSsh::normal().await;
        let etape = etape_cli(
            "afficher",
            "principale",
            r#"{"lignes": ["show version"], "delai_s": 3}"#,
            r#"{"sortie_contient": ["version 1.2.3"]}"#,
            "",
        );
        exiger_reussite(
            &banc.jouer(&etape).await,
            "empreinte exacte de la clé d'hôte",
        );
        let bonne = banc.serveur.empreinte.clone();
        assert!(
            bonne.starts_with("SHA256:"),
            "format de l'empreinte : {bonne}"
        );
        verrou(&banc.serveur.etat.mdp_recus).clear();

        let autre = empreinte_cle(&cle_ed25519());
        for (cas, fausse) in [
            ("clé d'hôte différente", autre),
            (
                "préfixe de la bonne empreinte",
                bonne[..bonne.len() - 8].to_string(),
            ),
            ("bonne empreinte suivie d'un caractère", format!("{bonne}A")),
        ] {
            let resultat = banc.jouer_avec(&fausse, &etape).await;
            exiger_echec(&resultat, "afficher", cas);
            assert!(
                verrou(&banc.serveur.etat.mdp_recus).is_empty(),
                "{cas} : le mot de passe ne doit jamais être envoyé à un hôte non vérifié"
            );
        }
    })
    .await;
}

// exigence: BRIEF-SEC-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_cli_ssh_mot_de_passe_jamais_ecrit() {
    borne(async {
        // une CLI défectueuse renvoie en écho le mot de passe saisi : le moteur le masque
        let banc = BancSsh::nouveau(ReglagesCli {
            colore: false,
            echo_mot_de_passe: true,
        })
        .await;
        let lignes =
            format!(r#"{{"lignes": ["enable", "${{{VAR_MDP}}}", "show version"], "delai_s": 3}}"#);
        let etape = etape_cli(
            "privilege",
            "principale",
            &lignes,
            r#"{"sortie_contient": ["Privileged mode"]}"#,
            "    capturer_sous: cli/sortie.txt\n",
        );
        let resultat = banc.jouer(&etape).await;
        exiger_reussite(&resultat, "mot de passe demandé par la CLI");
        assert_eq!(
            banc.serveur.lignes(),
            vec![
                "enable".to_string(),
                banc.mdp.clone(),
                "show version".to_string()
            ],
            "la CLI reçoit le vrai mot de passe"
        );
        assert_eq!(
            *verrou(&banc.serveur.etat.mdp_recus),
            vec![banc.mdp.clone()],
            "l'authentification SSH utilise le mot de passe de la cible"
        );
        sans_secret(&tout_texte(&resultat), &[&banc.mdp], "rapport");
        let capture = ok(
            std::fs::read_to_string(banc.captures.join("cli").join("sortie.txt")),
            "sortie capturée",
        );
        assert!(
            capture.contains("Privileged mode"),
            "la sortie est capturée : {capture}"
        );
        sans_secret(&capture, &[&banc.mdp], "sortie capturée");

        // un échec ne montre pas non plus le mot de passe
        let echec = etape_cli(
            "privilege",
            "principale",
            &lignes,
            r#"{"sortie_contient": ["texte-introuvable"]}"#,
            "",
        );
        let refus = banc.jouer(&echec).await;
        exiger_echec(&refus, "privilege", "texte absent de la sortie");
        sans_secret(&tout_texte(&refus), &[&banc.mdp], "message d'échec");
    })
    .await;
}

// exigence: BRIEF-TEST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_cli_ssh_session_gardee_entre_etapes() {
    borne(async {
        let banc = BancSsh::normal().await;
        let configurer = etape_cli(
            "configurer",
            "principale",
            r#"{"lignes": ["configure"], "delai_s": 3}"#,
            "",
            "",
        );
        let valider = etape_cli(
            "valider",
            "principale",
            r#"{"lignes": ["ex top name R2", "commit"], "delai_s": 3}"#,
            r#"{"sortie_contient": ["Commit complete"], "invite_finale": "(config)#"}"#,
            "",
        );

        // deux étapes, une session : le mode `configure` survit entre les deux
        exiger_reussite(
            &banc
                .jouer(&[configurer.clone(), valider.clone()].concat())
                .await,
            "session gardée",
        );
        assert_eq!(
            banc.serveur.connexions(),
            1,
            "une seule connexion SSH pour la session principale"
        );
        attendre_jusque("session fermée à la fin du scénario", || {
            banc.serveur.fermees() == 1
        })
        .await;

        // échec de la première étape : la session est fermée quand même
        let echec = etape_cli(
            "configurer",
            "principale",
            r#"{"lignes": ["configure"], "delai_s": 3}"#,
            r#"{"sortie_contient": ["texte-introuvable"]}"#,
            "",
        );
        let resultat = banc.jouer(&[echec, valider.clone()].concat()).await;
        exiger_echec(&resultat, "configurer", "échec en cours de scénario");
        attendre_jusque("session fermée malgré l'échec", || {
            banc.serveur.connexions() == 2 && banc.serveur.fermees() == 2
        })
        .await;

        // deux sessions nommées : deux connexions, chacune garde son état
        let a_cote = etape_cli(
            "a_cote",
            "autre",
            r#"{"lignes": ["show version"], "delai_s": 3}"#,
            "",
            "",
        );
        exiger_reussite(
            &banc.jouer(&[configurer, a_cote, valider].concat()).await,
            "session principale gardée pendant l'étape d'une autre session",
        );
        attendre_jusque("deux nouvelles connexions, toutes fermées", || {
            banc.serveur.connexions() == 4 && banc.serveur.fermees() == 4
        })
        .await;
    })
    .await;
}

// ---------------------------------------------------------------------------------------
// Étape `parallele`
// ---------------------------------------------------------------------------------------

/// Une branche de l'étape `parallele` sur la cible `nos`.
fn branche(action: &str, attendu: &str) -> String {
    format!("        - {{\"cible\": \"nos\", \"restconf\": {action}, \"attendu\": {attendu}}}\n")
}

fn parallele(repetitions: u32, branches: &[String], extra: &str) -> String {
    format!(
        "  - nom: concurrence\n    parallele:\n      repetitions: {repetitions}\n      branches:\n{}{extra}",
        branches.concat()
    )
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_parallele_branches_simultanees() {
    borne(async {
        let reglages = Reglages {
            attente: Duration::from_millis(100),
            muet: false,
        };
        let banc = Banc::nouveau(reglages, true, |_| Arc::new(|_: &Req| Rep::vide(200))).await;
        let etapes = parallele(
            20,
            &[
                branche(&get("/restconf/data/ex:a"), r#"{"statut": 200}"#),
                branche(&get("/restconf/data/ex:b"), r#"{"statut": 200}"#),
            ],
            "",
        );
        let resultat = banc.jouer(&etapes).await;
        exiger_reussite(&resultat, "deux branches, vingt répétitions");
        assert!(
            banc.serveur.max_simultanees() >= 2,
            "les branches doivent s'exécuter en même temps (maximum observé : {})",
            banc.serveur.max_simultanees()
        );
        assert_eq!(
            banc.serveur.compte("/restconf/data/ex:a"),
            20,
            "une requête par répétition (branche a)"
        );
        assert_eq!(
            banc.serveur.compte("/restconf/data/ex:b"),
            20,
            "une requête par répétition (branche b)"
        );
        assert_eq!(
            banc.serveur.terminees(),
            40,
            "l'étape finit quand toutes les branches ont fini"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_parallele_attendu_par_branche() {
    borne(async {
        let compteur = Arc::new(AtomicUsize::new(0));
        let pour_serveur = Arc::clone(&compteur);
        let banc = Banc::nouveau(Reglages::NORMAL, true, move |_| {
            Arc::new(move |r: &Req| match r.chemin() {
                "/restconf/data/ex:a" => {
                    if pour_serveur
                        .fetch_add(1, Ordering::SeqCst)
                        .is_multiple_of(2)
                    {
                        Rep::vide(204)
                    } else {
                        Rep::vide(409)
                    }
                }
                _ => Rep::vide(200),
            })
        })
        .await;
        let etapes = parallele(
            6,
            &[
                branche(
                    r#"{"methode": "DELETE", "chemin": "/restconf/data/ex:a"}"#,
                    r#"{"statut_parmi": [204, 409]}"#,
                ),
                branche(&get("/restconf/data/ex:b"), r#"{"statut": 200}"#),
            ],
            "",
        );
        exiger_reussite(
            &banc.jouer(&etapes).await,
            "chaque branche a son propre attendu",
        );
        assert_eq!(
            compteur.load(Ordering::SeqCst),
            6,
            "six requêtes pour la branche a"
        );
        assert_eq!(
            banc.serveur.compte("/restconf/data/ex:b"),
            6,
            "six requêtes pour la branche b"
        );
    })
    .await;
}

/// Un chiffre de `candidats` figure-t-il juste après un mot qui contient `mot` ?
fn chiffre_apres(texte: &str, mot: &str, candidats: &[char]) -> bool {
    let bas = texte.to_lowercase();
    bas.match_indices(mot).any(|(debut, trouve)| {
        bas[debut + trouve.len()..]
            .chars()
            .take(8)
            .any(|c| candidats.contains(&c))
    })
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn etape_parallele_echec_nomme_la_branche() {
    borne(async {
        let compteur = Arc::new(AtomicUsize::new(0));
        let pour_serveur = Arc::clone(&compteur);
        let banc = Banc::nouveau(Reglages::NORMAL, true, move |_| {
            Arc::new(move |r: &Req| {
                // la branche 4 (chemin ex:d) échoue à sa 7e répétition
                if r.chemin() == "/restconf/data/ex:d"
                    && pour_serveur.fetch_add(1, Ordering::SeqCst) + 1 == 7
                {
                    Rep::vide(500)
                } else {
                    Rep::vide(200)
                }
            })
        })
        .await;
        let ok200 = r#"{"statut": 200}"#;
        let etapes = parallele(
            8,
            &[
                branche(&get("/restconf/data/ex:a"), ok200),
                branche(&get("/restconf/data/ex:b"), ok200),
                branche(&get("/restconf/data/ex:c"), ok200),
                branche(&get("/restconf/data/ex:d"), ok200),
            ],
            "",
        );
        let resultat = banc.jouer(&etapes).await;
        let texte = exiger_echec(&resultat, "concurrence", "une branche hors de son attendu");
        let bas = texte.to_lowercase();
        assert!(
            bas.contains("branche"),
            "le message doit nommer la branche : {texte}"
        );
        assert!(
            chiffre_apres(&texte, "branche", &['4', '3']),
            "numéro de la branche fautive (4e, ou 3 si l'on compte depuis 0) : {texte}"
        );
        assert!(
            bas.contains("etition"),
            "le message doit nommer la répétition : {texte}"
        );
        assert!(
            chiffre_apres(&texte, "etition", &['7', '6']),
            "numéro de la répétition fautive (7e, ou 6 si l'on compte depuis 0) : {texte}"
        );
        assert!(
            texte.contains("200") && texte.contains("500"),
            "attendu et obtenu : {texte}"
        );
    })
    .await;
}

// exigence: BRIEF-TEST-7
#[test]
fn etape_parallele_limites_refusees_par_verifier() {
    let dossier = fixtures();
    let charger = |sous: &str, fichier: &str| -> Vec<Probleme> {
        let chemin = dossier.join(sous).join(fichier);
        match Scenario::charger(&chemin) {
            Ok(scenario) => scenario.verifier(),
            Err(ErreurScenario::Invalide { problemes, .. }) => problemes,
            Err(autre) => panic!("{fichier} : erreur inattendue : {autre}"),
        }
    };
    let limites = charger("valides", "parallele_limites.yaml");
    assert!(
        limites.is_empty(),
        "1 000 répétitions et 16 branches sont permis : {:?}",
        limites
            .iter()
            .map(|p| p.message.clone())
            .collect::<Vec<_>>()
    );

    let trop = charger("invalides", "parallele_trop_de_repetitions.yaml");
    assert!(
        trop.iter()
            .any(|p| p.etape.as_deref() == Some("concurrence"))
            && cite(&trop, "repetitions"),
        "1 001 répétitions : refus attendu avec l'étape et le champ : {trop:?}"
    );
    let branches = charger("invalides", "parallele_trop_de_branches.yaml");
    assert!(
        branches
            .iter()
            .any(|p| p.etape.as_deref() == Some("concurrence"))
            && cite(&branches, "branches"),
        "17 branches : refus attendu avec l'étape et le champ : {branches:?}"
    );

    // le binaire refuse aussi, avec le code 2
    let sortie = ok(
        Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
            .arg("--verifier")
            .arg(
                dossier
                    .join("invalides")
                    .join("parallele_trop_de_repetitions.yaml"),
            )
            .output(),
        "lancement de nos-scenario",
    );
    assert_eq!(sortie.status.code(), Some(2), "--verifier : code 2 attendu");
}

// ---------------------------------------------------------------------------------------
// `--verifier`
// ---------------------------------------------------------------------------------------

/// Lance `nos-scenario --verifier <chemin>` ; rend le code et les sorties.
fn verifier_binaire(chemin: &Path) -> (i32, String) {
    let sortie = ok(
        Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
            .arg("--verifier")
            .arg(chemin)
            .output(),
        "lancement de nos-scenario",
    );
    let mut texte = String::from_utf8_lossy(&sortie.stdout).into_owned();
    texte.push_str(&String::from_utf8_lossy(&sortie.stderr));
    (some(sortie.status.code(), "code de sortie"), texte)
}

fn problemes_fichier(sous: &str, fichier: &str) -> Vec<Probleme> {
    match Scenario::charger(&fixtures().join(sous).join(fichier)) {
        Ok(scenario) => scenario.verifier(),
        Err(ErreurScenario::Invalide { problemes, .. }) => problemes,
        Err(autre) => panic!("{fichier} : erreur inattendue (YAML ou lecture) : {autre}"),
    }
}

fn messages(problemes: &[Probleme]) -> Vec<String> {
    problemes
        .iter()
        .map(|p| format!("{:?} : {}", p.etape, p.message))
        .collect()
}

// exigence: BRIEF-TEST-4
#[test]
fn verifier_scenario_valide_accepte() {
    let valides = fixtures().join("valides");
    for fichier in [
        "portes_valides.yaml",
        "portes_retenir_et_sessions.yaml",
        "parallele_limites.yaml",
    ] {
        let problemes = problemes_fichier("valides", fichier);
        assert!(
            problemes.is_empty(),
            "{fichier} : problèmes inattendus {:?}",
            messages(&problemes)
        );
        let (code, texte) = verifier_binaire(&valides.join(fichier));
        assert_eq!(code, 0, "{fichier} : --verifier doit répondre 0 : {texte}");
    }
    let scenario = ok(
        Scenario::charger(&valides.join("portes_valides.yaml")),
        "chargement",
    );
    assert_eq!(scenario.cibles.len(), 2, "une cible http et une cible ssh");
    assert_eq!(scenario.etapes.len(), 9, "les neuf étapes sont lues");
    let (code, texte) = verifier_binaire(&valides);
    assert_eq!(code, 0, "dossier des scénarios valides : {texte}");
}

/// (fichier, étape fautive si le défaut est dans une étape, fragments dont l'un doit figurer).
const INVALIDES: &[(&str, Option<&str>, &[&str])] = &[
    ("etape_type_inconnu.yaml", Some("appeler"), &["ftp"]),
    ("restconf_sans_methode.yaml", Some("lire"), &["methode"]),
    ("restconf_sans_chemin.yaml", Some("lire"), &["chemin"]),
    ("cli_ssh_sans_lignes.yaml", Some("configurer"), &["lignes"]),
    ("mot_de_passe_litteral_http.yaml", None, &["mot_de_passe"]),
    ("mot_de_passe_litteral_ssh.yaml", None, &["mot_de_passe"]),
    ("verifier_tls_false.yaml", None, &["verifier_tls"]),
    (
        "capture_avant_creation.yaml",
        Some("rejouer"),
        &["capture", "http/top.json"],
    ),
    ("retenir_utilisee_avant.yaml", Some("valider"), &["TH"]),
];

// exigence: BRIEF-SEC-5
#[test]
fn verifier_refuse_les_scenarios_invalides() {
    let invalides = fixtures().join("invalides");
    for (fichier, etape, fragments) in INVALIDES {
        let problemes = problemes_fichier("invalides", fichier);
        assert!(!problemes.is_empty(), "{fichier} : aucun problème signalé");
        let cite_un = |p: &Probleme| {
            let bas = p.message.to_lowercase();
            fragments.iter().any(|f| bas.contains(&f.to_lowercase()))
        };
        let bon = match etape {
            Some(nom) => problemes
                .iter()
                .any(|p| p.etape.as_deref() == Some(nom) && cite_un(p)),
            None => problemes.iter().any(cite_un),
        };
        assert!(
            bon,
            "{fichier} : le problème doit viser {etape:?} et citer l'un de {fragments:?} : {:?}",
            messages(&problemes)
        );

        // le binaire refuse (code 2) et imprime une ligne qui cite le fichier et la faute
        let (code, texte) = verifier_binaire(&invalides.join(fichier));
        assert_eq!(code, 2, "{fichier} : code 2 attendu : {texte}");
        let repere = etape.unwrap_or(fragments[0]).to_lowercase();
        assert!(
            texte
                .lines()
                .any(|l| l.contains(fichier) && l.to_lowercase().contains(&repere)),
            "{fichier} : une ligne doit citer le fichier et « {repere} » : {texte}"
        );
        sans_secret(&texte, &["motdepasse-litteral"], "sortie de --verifier");
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn verifier_refuse_etape_sur_mauvaise_cible() {
    // le même scénario avec les étapes sur les bonnes cibles est valide
    assert!(problemes_fichier("valides", "portes_valides.yaml").is_empty());
    let invalides = fixtures().join("invalides");
    for (fichier, etape, cible) in [
        ("restconf_sur_cible_ssh.yaml", "lire", "routeur_cli"),
        ("cli_ssh_sur_cible_http.yaml", "configurer", "nos"),
    ] {
        let problemes = problemes_fichier("invalides", fichier);
        assert!(
            problemes
                .iter()
                .any(|p| p.etape.as_deref() == Some(etape) && cite(std::slice::from_ref(p), cible)),
            "{fichier} : le problème doit viser l'étape « {etape} » et citer la cible « {cible} » : {:?}",
            messages(&problemes)
        );
        let (code, texte) = verifier_binaire(&invalides.join(fichier));
        assert_eq!(code, 2, "{fichier} : {texte}");
        assert!(
            texte
                .lines()
                .any(|l| l.contains(fichier) && l.contains(etape)),
            "{fichier} : une ligne doit citer le fichier et l'étape : {texte}"
        );
    }
}

// exigence: BRIEF-TRACE-1
#[test]
fn verifier_refuse_exigences_en_groupe() {
    // témoin : avec des identifiants précis, le même contenu est valide
    assert!(problemes_fichier("valides", "portes_valides.yaml").is_empty());
    let invalides = fixtures().join("invalides");
    for (fichier, fragment) in [
        ("exigences_vide_portes.yaml", "exigences"),
        ("exigences_groupe_portes.yaml", "RFC8040"),
    ] {
        let problemes = problemes_fichier("invalides", fichier);
        assert!(
            cite(&problemes, fragment) || cite(&problemes, "exigences"),
            "{fichier} : refus attendu, avec le champ ou l'identifiant : {:?}",
            messages(&problemes)
        );
        let (code, texte) = verifier_binaire(&invalides.join(fichier));
        assert_eq!(code, 2, "{fichier} : {texte}");
    }
}

// ---------------------------------------------------------------------------------------
// Secrets et solidité
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-5
#[test]
fn debug_des_cibles_masque() {
    let reference = format!("\"${{{VAR_MDP}}}\"");
    let litteral = aleatoire("mdp-litteral-");
    let texte = |mot_de_passe: &str| {
        format!(
            "version: 1\nnom: cibles\ndescription: d\nexigences: [BRIEF-SEC-5]\ncibles:\n  nos:\n    type: http\n    hote: 127.0.0.1\n    port: 8888\n    utilisateur: admin\n    mot_de_passe: {mot_de_passe}\n    empreinte: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n  cli:\n    type: ssh\n    hote: 127.0.0.1\n    port: 2024\n    utilisateur: admin\n    mot_de_passe: {mot_de_passe}\n    empreinte: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\netapes:\n  - nom: lire\n    cible: nos\n    restconf: {{\"methode\": \"GET\", \"chemin\": \"/restconf/data/ex:top\"}}\n"
        )
    };
    let dossier = Path::new(".");
    let avec_reference = ok(
        Scenario::analyser(&texte(&reference), dossier),
        "analyse (référence)",
    );
    let avec_litteral = ok(
        Scenario::analyser(&texte(&format!("\"{litteral}\"")), dossier),
        "analyse (littéral)",
    );

    for (cas, scenario) in [("référence", &avec_reference), ("littéral", &avec_litteral)] {
        for nom in ["nos", "cli"] {
            let cible = some(scenario.cibles.get(nom), "cible");
            let sortie = format!("{cible:?}");
            assert!(
                sortie.contains("***"),
                "{cas}/{nom} : le mot de passe est remplacé par *** : {sortie}"
            );
            sans_secret(
                &sortie,
                &[&litteral, VAR_MDP],
                &format!("Debug de la cible {nom} ({cas})"),
            );
        }
        let tout = format!("{scenario:?}");
        sans_secret(
            &tout,
            &[&litteral, VAR_MDP],
            &format!("Debug du scénario ({cas})"),
        );
    }

    // comparaison sans Debug : `assert!(a == b)`
    let encore = ok(
        Scenario::analyser(&texte(&reference), dossier),
        "analyse (référence, bis)",
    );
    assert!(
        avec_reference.cibles == encore.cibles,
        "deux lectures du même texte sont égales"
    );
    assert!(
        avec_reference.cibles != avec_litteral.cibles,
        "un mot de passe différent donne une cible différente"
    );
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-7
    #[test]
    fn analyse_yaml_quelconque_sans_panique(
        brut in "[ -~\n]{0,400}",
        cle in "[a-z_]{1,12}",
        valeur in "[ -~]{0,200}",
        methode in prop::sample::select(vec!["GET", "PUT", "POST", "PATCH", "DELETE", "HEAD", "OPTIONS"]),
        mot in "[a-z][a-z0-9]{0,29}",
        repetitions in 1u32..=1000,
        longueur in 0usize..2000,
    ) {
        let typee = |r: &Result<Scenario, ErreurScenario>| {
            matches!(r, Ok(_) | Err(ErreurScenario::Yaml { .. }) | Err(ErreurScenario::Invalide { .. }))
        };
        let dossier = Path::new(".");

        // texte quelconque
        let resultat = Scenario::analyser(&brut, dossier);
        prop_assert!(typee(&resultat), "erreur non typée : {resultat:?}");

        // clés inconnues, types croisés, noms très longs
        let long = "a".repeat(longueur);
        let croise = format!(
            "version: 1\nnom: z\ndescription: d\nexigences: [BRIEF-TEST-4]\ncibles:\n  nos: {{type: http, hote: 127.0.0.1, port: [1], utilisateur: admin, mot_de_passe: \"${{V}}\", empreinte: 5}}\n  {long}: {{type: ssh, hote: {valeur:?}, port: \"x\"}}\netapes:\n  - nom: {long}b\n    cible: nos\n    restconf: {{methode: [GET], chemin: {{a: 1}}, {cle}: {valeur:?}}}\n    attendu: {{statut: \"x\", {cle}: {valeur:?}}}\n  - nom: c\n    cible: nos\n    parallele: {{repetitions: -1, branches: {valeur:?}}}\n"
        );
        let resultat = Scenario::analyser(&croise, dossier);
        prop_assert!(typee(&resultat), "erreur non typée : {resultat:?}");

        // un scénario bien formé avec les nouveaux types d'étapes est accepté
        let valide = format!(
            "version: 1\nnom: z\ndescription: d\nexigences: [BRIEF-TEST-4]\ncibles:\n  nos: {{type: http, hote: 127.0.0.1, port: 8888, utilisateur: admin, mot_de_passe: \"${{V}}\", empreinte: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}\n  cli: {{type: ssh, hote: 127.0.0.1, port: 2024, utilisateur: admin, mot_de_passe: \"${{V}}\", empreinte: \"SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"}}\netapes:\n  - nom: a\n    cible: nos\n    restconf: {{methode: {methode}, chemin: /restconf/data/{mot}}}\n    attendu: {{statut_parmi: [200, 204]}}\n  - nom: b\n    parallele: {{repetitions: {repetitions}, branches: [{{cible: nos, restconf: {{methode: GET, chemin: /restconf/data/{mot}}}}}]}}\n  - nom: c\n    cible: cli\n    cli_ssh: {{lignes: [{mot}], delai_s: 5}}\n"
        );
        let resultat = Scenario::analyser(&valide, dossier);
        prop_assert!(resultat.is_ok(), "scénario bien formé refusé : {resultat:?}");
    }
}
