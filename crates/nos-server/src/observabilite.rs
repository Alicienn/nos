//! Abonné `tracing` en texte lisible, réservé à la sortie d'erreur.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry_otlp::WithExportConfig as _;
use prometheus::{
    Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounterVec, Opts,
    Registry, TextEncoder,
};
use std::net::SocketAddr;
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

static ARRET_METRIQUES: OnceLock<tokio::sync::watch::Sender<bool>> = OnceLock::new();
static FOURNISSEUR_OTLP: OnceLock<opentelemetry_sdk::trace::SdkTracerProvider> = OnceLock::new();

#[derive(Default)]
struct MesuresJ8 {
    role: String,
    noeud: String,
    retard: std::collections::BTreeMap<String, u64>,
    elections: u64,
    elements: std::collections::BTreeMap<String, i64>,
    flotte_memoire: u64,
    flotte_connexions: i64,
    demarrage_secondes: f64,
}

fn mesures_j8() -> &'static Mutex<MesuresJ8> {
    static MESURES: OnceLock<Mutex<MesuresJ8>> = OnceLock::new();
    MESURES.get_or_init(|| Mutex::new(MesuresJ8::default()))
}

/// Met à jour le rôle courant de ce nœud de grappe.
pub fn observer_grappe_role(noeud: &str, role: &str) {
    let role = match role {
        "meneur" | "suiveur" | "candidat" | "apprenant" | "desactive" => role,
        _ => "inconnu",
    };
    let mut mesures = mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mesures.noeud = noeud
        .chars()
        .take(64)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    mesures.role = role.to_owned();
}

/// Enregistre le retard observé pour un pair, sans conserver son adresse.
pub fn observer_grappe_retard(pair: &str, entrees: u64) {
    let mut mesures = mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let etiquette = pair
        .chars()
        .take(64)
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .collect();
    if mesures.retard.len() < 5 || mesures.retard.contains_key(&etiquette) {
        mesures.retard.insert(etiquette, entrees);
    }
}

/// Compte une nouvelle élection Raft.
pub fn observer_grappe_election() {
    let mut mesures = mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mesures.elections = mesures.elections.saturating_add(1);
}

/// Met à jour le nombre d'éléments de file pour un état stable.
pub fn observer_file_elements(etat: &str, nombre: i64) {
    let etat = match etat {
        "en_attente" | "en_cours" | "termine" | "echec" | "verrouille" => etat,
        _ => "autre",
    };
    mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .elements
        .insert(etat.to_owned(), nombre.max(0));
}

/// Met à jour les ressources actuellement comptées de la flotte.
pub fn observer_flotte(memoire_octets: u64, connexions: i64) {
    let mut mesures = mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mesures.flotte_memoire = memoire_octets;
    mesures.flotte_connexions = connexions.max(0);
}

/// Enregistre la durée du démarrage du serveur.
pub fn observer_demarrage(duree: std::time::Duration) {
    mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .demarrage_secondes = duree.as_secs_f64();
}

/// Lit la mémoire résidente depuis `/proc/self/status`; les plateformes sans procfs rendent `None`.
pub fn memoire_residente_octets() -> Option<u64> {
    let contenu = std::fs::read_to_string("/proc/self/status").ok()?;
    let ligne = contenu.lines().find(|ligne| ligne.starts_with("VmRSS:"))?;
    let kilo_octets = ligne.split_ascii_whitespace().nth(1)?.parse::<u64>().ok()?;
    kilo_octets.checked_mul(1024)
}

/// Crée un span de proposition Raft sans donnée métier ni configuration.
pub fn span_grappe_proposer(transaction_id: &str) -> tracing::Span {
    tracing::info_span!("grappe.proposer", transaction_id = %transaction_id.chars().take(128).collect::<String>())
}

/// Crée un span de traitement d'un élément de file.
pub fn span_file_element(id: u64) -> tracing::Span {
    tracing::info_span!("file.element", id)
}

/// Crée un span de tâche de flotte avec une catégorie stable.
pub fn span_flotte_tache(categorie: &str) -> tracing::Span {
    let categorie = match categorie {
        "verifier_ecarts" | "synchroniser" | "personnalisee" => categorie,
        _ => "autre",
    };
    tracing::info_span!("flotte.tache", categorie)
}

/// Installe le tracing et active l'export OTLP si un endpoint est fourni.
pub fn installer_avec_otlp(endpoint: Option<&str>) -> Result<()> {
    let niveau = std::env::var("NOS_LOG").unwrap_or_else(|_| "info".to_owned());
    installer_niveau_otlp(&niveau, endpoint)
}

fn installer_niveau_otlp(niveau: &str, endpoint: Option<&str>) -> Result<()> {
    let filtre =
        niveau_filtre(niveau).with_context(|| format!("valeur NOS_LOG invalide : {niveau}"))?;
    let Some(endpoint) = endpoint else {
        tracing_subscriber::fmt()
            .with_max_level(filtre)
            .with_ansi(std::io::stderr().is_terminal())
            .with_writer(std::io::stderr)
            .with_span_events(evenements_span(filtre))
            .try_init()
            .map_err(|e| anyhow::anyhow!("impossible d'installer l'abonné tracing : {e}"))?;
        return Ok(());
    };
    let autorite = endpoint
        .strip_prefix("https://")
        .or_else(|| endpoint.strip_prefix("http://"))
        .and_then(|reste| reste.split('/').next())
        .unwrap_or_default();
    if autorite.is_empty() || autorite.contains('@') || endpoint.chars().any(char::is_control) {
        anyhow::bail!("endpoint OTLP invalide ou contenant des informations sensibles");
    }
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
        .map_err(|_| anyhow::anyhow!("initialisation de l'exporteur OTLP HTTP impossible"))?;
    let fournisseur = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        .with_batch_exporter(exporter)
        .build();
    let traceur = fournisseur.tracer("nos-server");
    opentelemetry::global::set_tracer_provider(fournisseur.clone());
    let couche_otel = tracing_opentelemetry::layer().with_tracer(traceur);
    use tracing_subscriber::prelude::*;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_ansi(std::io::stderr().is_terminal())
                .with_span_events(evenements_span(filtre))
                .with_filter(filtre),
        )
        .with(couche_otel)
        .try_init()
        .map_err(|e| anyhow::anyhow!("impossible d'installer l'abonné tracing OTLP : {e}"))?;
    let _ = FOURNISSEUR_OTLP.set(fournisseur);
    Ok(())
}

/// Vide les lots OTLP avant l'arrêt normal du binaire.
pub fn otlp_vidage_avant_sortie() -> Result<()> {
    if let Some(fournisseur) = FOURNISSEUR_OTLP.get() {
        fournisseur
            .force_flush()
            .context("vidage de l'exporteur OTLP avant arrêt")?;
        fournisseur
            .shutdown()
            .context("arrêt de l'exporteur OTLP")?;
    }
    Ok(())
}

/// Demande à l'exporteur local de cesser d'accepter des connexions et de vider sa tâche.
pub fn arreter_metriques() {
    if let Some(arret) = ARRET_METRIQUES.get() {
        arret.send_replace(true);
    }
}

#[derive(Default)]
struct MesuresJ2 {
    transactions_succes: u64,
    transactions_echec: u64,
    durees_transactions: std::collections::VecDeque<f64>,
    attentes_verrou: std::collections::VecDeque<f64>,
    durees_etapes: std::collections::VecDeque<f64>,
}

#[derive(Default)]
struct MesuresJ4 {
    requetes: std::collections::BTreeMap<(String, String), u64>,
    erreurs: std::collections::BTreeMap<(String, String), u64>,
    sessions: std::collections::BTreeMap<String, i64>,
    durees: std::collections::BTreeMap<String, std::collections::VecDeque<f64>>,
}

#[derive(Default)]
struct MesuresJ5 {
    transactions: std::collections::BTreeMap<(String, String, String), u64>,
    erreurs: std::collections::BTreeMap<(String, String), u64>,
    durees: std::collections::BTreeMap<(String, String), std::collections::VecDeque<f64>>,
}

#[derive(Default)]
struct MesuresJ6 {
    relances: std::collections::BTreeMap<String, u64>,
    rappels: std::collections::BTreeMap<String, std::collections::VecDeque<f64>>,
    paquets: std::collections::BTreeMap<(String, String), i64>,
}

#[derive(Default)]
struct MesuresJ7 {
    refus_nacm: std::collections::BTreeMap<String, u64>,
    alarmes_actives: std::collections::BTreeMap<String, i64>,
    audit_retard_secondes: f64,
    git_retard_commits: i64,
    abonnements: std::collections::BTreeMap<String, i64>,
    ecarts_detectes: u64,
    vagues_en_cours: i64,
}

fn mesures_j7() -> &'static Mutex<MesuresJ7> {
    static MESURES: OnceLock<Mutex<MesuresJ7>> = OnceLock::new();
    MESURES.get_or_init(|| Mutex::new(MesuresJ7::default()))
}

/// Compte un refus NACM sur une porte connue, sans conserver d'identité.
pub fn observer_refus_nacm(porte: &str) {
    let porte = porte_autorisee(porte).to_owned();
    let mut m = mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let compteur = m.refus_nacm.entry(porte).or_default();
    *compteur = compteur.saturating_add(1);
}

/// Met à jour le nombre d'alarmes actives par sévérité.
pub fn observer_alarmes_actives(gravite: &str, nombre: i64) {
    let gravite = match gravite {
        "indeterminate" | "warning" | "minor" | "major" | "critical" => gravite,
        _ => "other",
    };
    mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .alarmes_actives
        .insert(gravite.to_owned(), nombre.max(0));
}

/// Met à jour les retards du journal et de l'export Git.
pub fn observer_retards_j7(audit_secondes: f64, git_commits: i64) {
    let mut m = mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    m.audit_retard_secondes = if audit_secondes.is_finite() {
        audit_secondes.max(0.0)
    } else {
        0.0
    };
    m.git_retard_commits = git_commits.max(0);
}

/// Met à jour le nombre d'abonnements actifs pour un protocole.
pub fn observer_abonnements_actifs(protocole: &str, nombre: i64) {
    let protocole = match protocole {
        "netconf5277" | "netconf8639" | "restconf-sse" => protocole,
        _ => "autre",
    };
    mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .abonnements
        .insert(protocole.to_owned(), nombre.max(0));
}

/// Compte un écart détecté ou met à jour le nombre de vagues en cours.
pub fn observer_ecart_j7() {
    let mut m = mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    m.ecarts_detectes = m.ecarts_detectes.saturating_add(1);
}

/// Met à jour le nombre de vagues de déploiement en cours.
pub fn observer_vagues_en_cours(nombre: i64) {
    mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .vagues_en_cours = nombre.max(0);
}

fn mesures_j6() -> &'static Mutex<MesuresJ6> {
    static MESURES: OnceLock<Mutex<MesuresJ6>> = OnceLock::new();
    MESURES.get_or_init(|| Mutex::new(MesuresJ6::default()))
}

/// Ajoute une relance de VM Python sans enregistrer de jeton ni de chemin.
pub fn observer_relance_python(vm: &str) {
    let vm = etiquette_profil(vm);
    let mut mesures = mesures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let compteur = mesures.relances.entry(vm).or_default();
    *compteur = compteur.saturating_add(1);
}

/// Synchronise le compteur de relances Python avec la valeur du superviseur.
pub fn observer_relances_python(vm: &str, nombre: u64) {
    let vm = etiquette_profil(vm);
    let mut mesures = mesures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    mesures.relances.insert(vm, nombre);
}

/// Enregistre la durée d'un rappel Python par point de service.
pub fn observer_rappel_python(point: &str, duree: std::time::Duration) {
    let point = etiquette_profil(point);
    let mut mesures = mesures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    ajouter_echantillon(
        mesures.rappels.entry(point).or_default(),
        duree.as_secs_f64(),
    );
}

/// Met à jour l'état d'un paquet avec une étiquette d'état contrôlée.
pub fn observer_paquet_etat(paquet: &str, etat: &str) {
    let paquet = etiquette_profil(paquet);
    let etat = match etat {
        "actif" => "actif",
        "erreur" => "erreur",
        _ => "autre",
    }
    .to_owned();
    let mut mesures = mesures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *mesures.paquets.entry((paquet, etat)).or_default() = 1;
}

const FENETRE_ECHANTILLONS: usize = 4096;

fn ajouter_echantillon(echantillons: &mut std::collections::VecDeque<f64>, valeur: f64) {
    if echantillons.len() == FENETRE_ECHANTILLONS {
        echantillons.pop_front();
    }
    echantillons.push_back(valeur);
}

fn mesures_j2() -> &'static Mutex<MesuresJ2> {
    static MESURES: OnceLock<Mutex<MesuresJ2>> = OnceLock::new();
    MESURES.get_or_init(|| Mutex::new(MesuresJ2::default()))
}

fn mesures_j4() -> &'static Mutex<MesuresJ4> {
    static MESURES: OnceLock<Mutex<MesuresJ4>> = OnceLock::new();
    MESURES.get_or_init(|| Mutex::new(MesuresJ4::default()))
}

fn mesures_j5() -> &'static Mutex<MesuresJ5> {
    static MESURES: OnceLock<Mutex<MesuresJ5>> = OnceLock::new();
    MESURES.get_or_init(|| Mutex::new(MesuresJ5::default()))
}

fn etiquette_transport(transport: &str) -> &'static str {
    match transport {
        "netconf" => "netconf",
        "gnmi" => "gnmi",
        "cli" => "cli",
        _ => "autre",
    }
}

fn etiquette_profil(profil: &str) -> String {
    if profil.len() <= 128
        && profil
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
    {
        profil.to_owned()
    } else {
        "autre".to_owned()
    }
}

/// Enregistre le résultat et la durée d'une transaction d'équipement par profil et transport.
pub fn observer_transaction_j5(
    profil: &str,
    transport: &str,
    succes: bool,
    erreur_reseau: bool,
    duree: std::time::Duration,
) {
    let profil = etiquette_profil(profil);
    let transport = etiquette_transport(transport).to_owned();
    let resultat = if succes { "succes" } else { "erreur" }.to_owned();
    let mut mesures = mesures_j5()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let compte = mesures
        .transactions
        .entry((transport.clone(), profil.clone(), resultat))
        .or_default();
    *compte = compte.saturating_add(1);
    if erreur_reseau {
        let compte = mesures
            .erreurs
            .entry((transport.clone(), profil.clone()))
            .or_default();
        *compte = compte.saturating_add(1);
    }
    ajouter_echantillon(
        mesures.durees.entry((transport, profil)).or_default(),
        duree.as_secs_f64(),
    );
}

/// Crée un span de transaction J5 sans exposer le contenu de configuration ni d'identifiants.
pub fn span_transaction_j5(transaction_id: &str, profil: &str, transport: &str) -> tracing::Span {
    tracing::info_span!(
        "transaction_equipement",
        transaction_id = %transaction_id.chars().take(128).collect::<String>(),
        profil = %etiquette_profil(profil),
        transport = etiquette_transport(transport)
    )
}

/// Crée un span par requête sans y placer de corps ni d'identifiant d'authentification.
pub fn span_requete_j4(
    porte: &str,
    utilisateur: &str,
    adresse: &str,
    traceparent: Option<&str>,
) -> tracing::Span {
    let porte = porte_autorisee(porte);
    let traceparent = traceparent.filter(|v| v.len() <= 256).unwrap_or("");
    tracing::info_span!(
        "requete_nord",
        porte,
        utilisateur,
        adresse,
        traceparent,
        transaction_id = tracing::field::Empty
    )
}

/// Enregistre une requête par porte et résultat, avec un `error-tag` borné aux valeurs connues.
pub fn observer_requete_j4(
    porte: &str,
    succes: bool,
    error_tag: Option<&str>,
    duree: std::time::Duration,
) {
    let porte = porte_autorisee(porte).to_owned();
    let resultat = if succes { "succes" } else { "erreur" }.to_owned();
    let mut mesures = mesures_j4()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let compte = mesures
        .requetes
        .entry((porte.clone(), resultat))
        .or_default();
    *compte = compte.saturating_add(1);
    if let Some(tag) = error_tag.filter(|tag| {
        [
            "access-denied",
            "bad-element",
            "data-exists",
            "data-missing",
            "in-use",
            "invalid-value",
            "lock-denied",
            "malformed-message",
            "operation-failed",
            "operation-not-supported",
            "resource-denied",
            "rpc-error",
            "too-big",
            "unknown-element",
            "unknown-namespace",
        ]
        .contains(tag)
    }) {
        let compte = mesures
            .erreurs
            .entry((porte.clone(), tag.to_owned()))
            .or_default();
        *compte = compte.saturating_add(1);
    }
    mesures
        .durees
        .entry(porte)
        .or_default()
        .push_back(duree.as_secs_f64());
}

/// Modifie le nombre de sessions ouvertes pour l'une des quatre portes.
pub fn observer_session_j4(porte: &str, delta: i64) {
    let porte = porte_autorisee(porte).to_owned();
    let mut mesures = mesures_j4()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let nombre = mesures.sessions.entry(porte).or_default();
    *nombre = nombre.saturating_add(delta).max(0);
}

fn porte_autorisee(porte: &str) -> &'static str {
    match porte {
        "restconf" => "restconf",
        "jsonrpc" => "jsonrpc",
        "netconf" => "netconf",
        "cli" => "cli",
        _ => "autre",
    }
}

/// Enregistre une transaction J2 exécutée et sa durée de bout en bout.
pub fn observer_transaction_j2(succes: bool, duree: std::time::Duration) {
    let mut mesures = mesures_j2()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if succes {
        mesures.transactions_succes = mesures.transactions_succes.saturating_add(1);
    } else {
        mesures.transactions_echec = mesures.transactions_echec.saturating_add(1);
    }
    ajouter_echantillon(&mut mesures.durees_transactions, duree.as_secs_f64());
}

/// Enregistre le temps effectivement passé à attendre un verrou.
pub fn observer_attente_verrou(duree: std::time::Duration) {
    ajouter_echantillon(
        &mut mesures_j2()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .attentes_verrou,
        duree.as_secs_f64(),
    );
}

/// Enregistre la durée d'une étape réelle de planification ou d'application J2.
pub fn observer_etape_j2(duree: std::time::Duration) {
    ajouter_echantillon(
        &mut mesures_j2()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .durees_etapes,
        duree.as_secs_f64(),
    );
}

/// Émet un span pour une opération de service, sans enregistrer de données de configuration.
pub fn span_service(operation: &str, point: &str) -> tracing::Span {
    tracing::info_span!(
        "service",
        operation,
        transaction_id = tracing::field::Empty,
        point
    )
}

/// Installe l'abonné global en utilisant `NOS_LOG` (défaut `info`).
///
/// Entrée : aucune (lit `NOS_LOG` dans l'environnement).
/// Sortie : `Ok(())` si l'abonné est installé.
/// Erreurs : valeur de `NOS_LOG` invalide ou abonné déjà installé.
///
/// ```no_run
/// use nos_server::observabilite::installer;
///
/// let _ = installer();
/// ```
pub fn installer() -> Result<()> {
    let niveau = std::env::var("NOS_LOG").unwrap_or_else(|_| "info".to_owned());
    installer_avec_niveau(&niveau)
}

fn installer_avec_niveau(niveau: &str) -> Result<()> {
    let filtre =
        niveau_filtre(niveau).with_context(|| format!("valeur NOS_LOG invalide « {niveau} »"))?;
    tracing_subscriber::fmt()
        .with_max_level(filtre)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .with_span_events(evenements_span(filtre))
        .try_init()
        .map_err(|e| anyhow::anyhow!("impossible d'installer l'abonné tracing : {e}"))?;
    Ok(())
}

/// Vérifie une valeur de filtre sans installer l'abonné global.
///
/// Entrée : `niveau`, la chaîne issue de `NOS_LOG`.
/// Sortie : `Ok(())` si le niveau est reconnu.
/// Erreurs : niveau inconnu (cite la valeur fautive).
///
/// ```
/// use nos_server::observabilite::valider_niveau;
///
/// assert!(valider_niveau("debug").is_ok());
/// assert!(valider_niveau("[").is_err());
/// ```
pub fn valider_niveau(niveau: &str) -> Result<()> {
    niveau_filtre(niveau).map(|_| ())
}

fn evenements_span(filtre: LevelFilter) -> FmtSpan {
    if filtre >= LevelFilter::DEBUG {
        FmtSpan::CLOSE
    } else {
        FmtSpan::NONE
    }
}

fn niveau_filtre(niveau: &str) -> Result<LevelFilter> {
    match niveau {
        "trace" => Ok(LevelFilter::TRACE),
        "debug" => Ok(LevelFilter::DEBUG),
        "info" => Ok(LevelFilter::INFO),
        "warn" => Ok(LevelFilter::WARN),
        "error" => Ok(LevelFilter::ERROR),
        "off" => Ok(LevelFilter::OFF),
        _ => anyhow::bail!(
            "valeur NOS_LOG invalide « {niveau} » : niveaux acceptés : trace, debug, info, warn, error, off"
        ),
    }
}

/// Écrit un instantané Prometheus textfile sans étiquette contenant un secret ou un équipement.
pub fn ecrire_metriques(chemin: &Path) -> Result<()> {
    ecrire_metriques_services(chemin, &std::collections::BTreeMap::new())
}

/// Écrit les métriques J2 et le nombre réel d'instances service résolues par point.
pub fn ecrire_metriques_services(
    chemin: &Path,
    instances_par_point: &std::collections::BTreeMap<String, f64>,
) -> Result<()> {
    let registre = registre_metriques(instances_par_point)?;
    let mut sortie = Vec::new();
    TextEncoder::new()
        .encode(&registre.gather(), &mut sortie)
        .context("encodage des métriques Prometheus")?;
    std::fs::write(chemin, sortie)
        .with_context(|| format!("écriture des métriques dans {}", chemin.display()))
}

fn registre_metriques(
    instances_par_point: &std::collections::BTreeMap<String, f64>,
) -> Result<Registry> {
    let registre = Registry::new();
    let mesures_j5 = mesures_j5()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let transactions_j5 = IntCounterVec::new(
        Opts::new(
            "nos_equipement_transactions_total",
            "Transactions par équipement J5, profil et transport",
        ),
        &["transport", "profil", "resultat"],
    )?;
    let erreurs_j5 = IntCounterVec::new(
        Opts::new(
            "nos_equipement_erreurs_reseau_total",
            "Erreurs réseau par profil et transport J5",
        ),
        &["transport", "profil"],
    )?;
    let durees_j5 = HistogramVec::new(
        HistogramOpts::new(
            "nos_equipement_reponse_duree_secondes",
            "Durée des transactions par profil et transport J5",
        ),
        &["transport", "profil"],
    )?;
    for ((transport, profil, resultat), compte) in &mesures_j5.transactions {
        transactions_j5
            .with_label_values(&[transport, profil, resultat])
            .inc_by(*compte);
    }
    for ((transport, profil), compte) in &mesures_j5.erreurs {
        erreurs_j5
            .with_label_values(&[transport, profil])
            .inc_by(*compte);
    }
    for ((transport, profil), echantillons) in &mesures_j5.durees {
        for duree in echantillons {
            durees_j5
                .with_label_values(&[transport, profil])
                .observe(*duree);
        }
    }
    registre.register(Box::new(transactions_j5))?;
    registre.register(Box::new(erreurs_j5))?;
    registre.register(Box::new(durees_j5))?;
    drop(mesures_j5);
    let mesures_j6 = mesures_j6()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let relances_python = IntCounterVec::new(
        Opts::new("nos_python_vm_relances_total", "Relances des VM Python"),
        &["vm"],
    )?;
    relances_python.with_label_values(&["aucune"]);
    for (vm, compte) in &mesures_j6.relances {
        relances_python.with_label_values(&[vm]).inc_by(*compte);
    }
    let durees_rappel = HistogramVec::new(
        HistogramOpts::new(
            "nos_python_rappel_duree_secondes",
            "Durée des rappels Python par point de service",
        ),
        &["point"],
    )?;
    durees_rappel.with_label_values(&["aucun"]);
    for (point, durees) in &mesures_j6.rappels {
        for duree in durees {
            durees_rappel.with_label_values(&[point]).observe(*duree);
        }
    }
    let etat_paquets = GaugeVec::new(
        Opts::new("nos_paquets_etat", "État des paquets chargés"),
        &["paquet", "etat"],
    )?;
    etat_paquets
        .with_label_values(&["aucun", "inconnu"])
        .set(0.0);
    for ((paquet, etat), valeur) in &mesures_j6.paquets {
        etat_paquets
            .with_label_values(&[paquet, etat])
            .set(*valeur as f64);
    }
    registre.register(Box::new(relances_python))?;
    registre.register(Box::new(durees_rappel))?;
    registre.register(Box::new(etat_paquets))?;
    drop(mesures_j6);
    let mesures_j4 = mesures_j4()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let requetes_j4 = IntCounterVec::new(
        Opts::new(
            "nos_requetes_total",
            "Requêtes traitées par porte et résultat",
        ),
        &["porte", "resultat"],
    )?;
    let erreurs_j4 = IntCounterVec::new(
        Opts::new("nos_erreurs_total", "Erreurs des portes par error-tag"),
        &["porte", "error_tag"],
    )?;
    let sessions_j4 = GaugeVec::new(
        Opts::new(
            "nos_sessions_ouvertes",
            "Sessions actuellement ouvertes par porte",
        ),
        &["porte"],
    )?;
    let durees_j4 = HistogramVec::new(
        HistogramOpts::new("nos_requete_duree_secondes", "Durée des requêtes par porte"),
        &["porte"],
    )?;
    for porte in ["restconf", "jsonrpc", "netconf", "cli", "autre"] {
        for resultat in ["succes", "erreur"] {
            requetes_j4.with_label_values(&[porte, resultat]).inc_by(
                mesures_j4
                    .requetes
                    .get(&(porte.to_owned(), resultat.to_owned()))
                    .copied()
                    .unwrap_or(0),
            );
        }
        sessions_j4
            .with_label_values(&[porte])
            .set(mesures_j4.sessions.get(porte).copied().unwrap_or(0) as f64);
        for tag in [
            "access-denied",
            "bad-element",
            "data-exists",
            "data-missing",
            "in-use",
            "invalid-value",
            "lock-denied",
            "malformed-message",
            "operation-failed",
            "operation-not-supported",
            "resource-denied",
            "rpc-error",
            "too-big",
            "unknown-element",
            "unknown-namespace",
        ] {
            erreurs_j4.with_label_values(&[porte, tag]);
        }
        if let Some(echantillons) = mesures_j4.durees.get(porte) {
            for duree in echantillons {
                durees_j4.with_label_values(&[porte]).observe(*duree);
            }
        }
    }
    for ((porte, tag), nombre) in &mesures_j4.erreurs {
        erreurs_j4.with_label_values(&[porte, tag]).inc_by(*nombre);
    }
    registre.register(Box::new(requetes_j4))?;
    registre.register(Box::new(erreurs_j4))?;
    registre.register(Box::new(sessions_j4))?;
    registre.register(Box::new(durees_j4))?;
    drop(mesures_j4);
    let mesures = mesures_j2()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let transactions = IntCounterVec::new(
        Opts::new("nos_transactions_total", "Transactions J2 exécutées"),
        &["resultat"],
    )?;
    transactions.with_label_values(&["succes"]);
    transactions.with_label_values(&["echec"]);
    let duree_transaction = Histogram::with_opts(HistogramOpts::new(
        "nos_transaction_duree_secondes",
        "Durée de bout en bout des commandes de transaction J2",
    ))?;
    let attente_verrou = Histogram::with_opts(HistogramOpts::new(
        "nos_attente_verrou_secondes",
        "Durée réellement passée à attendre un verrou",
    ))?;
    let duree_etape = Histogram::with_opts(HistogramOpts::new(
        "nos_etape_duree_secondes",
        "Durée observée des étapes de transaction J2",
    ))?;
    transactions
        .with_label_values(&["succes"])
        .inc_by(mesures.transactions_succes);
    transactions
        .with_label_values(&["echec"])
        .inc_by(mesures.transactions_echec);
    for duree in &mesures.durees_transactions {
        duree_transaction.observe(*duree);
    }
    for duree in &mesures.attentes_verrou {
        attente_verrou.observe(*duree);
    }
    for duree in &mesures.durees_etapes {
        duree_etape.observe(*duree);
    }
    registre.register(Box::new(transactions))?;
    registre.register(Box::new(duree_transaction))?;
    registre.register(Box::new(duree_etape))?;
    registre.register(Box::new(attente_verrou))?;
    drop(mesures);
    if !instances_par_point.is_empty() {
        let actifs = GaugeVec::new(
            prometheus::Opts::new(
                "nos_services_instances_actives",
                "Nombre d'instances de service présentes dans le magasin, par point de service",
            ),
            &["point"],
        )?;
        for (point, nombre) in instances_par_point {
            actifs.with_label_values(&[point]).set(*nombre);
        }
        registre.register(Box::new(actifs))?;
    }
    let mesures_j7 = mesures_j7()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let refus = IntCounterVec::new(
        Opts::new("nos_nacm_refus_total", "Refus NACM par porte"),
        &["porte"],
    )?;
    for porte in ["netconf", "restconf", "jsonrpc", "cli", "autre"] {
        refus.with_label_values(&[porte]).inc_by(
            mesures_j7
                .refus_nacm
                .get(porte)
                .copied()
                .unwrap_or_default(),
        );
    }
    let alarmes = GaugeVec::new(
        Opts::new("nos_alarmes_actives", "Alarmes actives par gravité"),
        &["severite"],
    )?;
    for severite in [
        "indeterminate",
        "warning",
        "minor",
        "major",
        "critical",
        "other",
    ] {
        alarmes.with_label_values(&[severite]).set(
            mesures_j7
                .alarmes_actives
                .get(severite)
                .copied()
                .unwrap_or_default() as f64,
        );
    }
    let audit_retard = prometheus::Gauge::with_opts(Opts::new(
        "nos_audit_retard_secondes",
        "Retard avant écriture du journal d'audit",
    ))?;
    audit_retard.set(mesures_j7.audit_retard_secondes);
    let git_retard = prometheus::IntGauge::with_opts(Opts::new(
        "nos_git_retard_commits",
        "Nombre de commits en attente d'export Git",
    ))?;
    git_retard.set(mesures_j7.git_retard_commits);
    let abonnements = GaugeVec::new(
        Opts::new("nos_abonnements_actifs", "Abonnements actifs par protocole"),
        &["protocole"],
    )?;
    for protocole in ["netconf5277", "netconf8639", "restconf-sse", "autre"] {
        abonnements.with_label_values(&[protocole]).set(
            mesures_j7
                .abonnements
                .get(protocole)
                .copied()
                .unwrap_or_default() as f64,
        );
    }
    let ecarts = prometheus::IntCounter::with_opts(Opts::new(
        "nos_ecarts_detectes_total",
        "Écarts de configuration détectés en direct",
    ))?;
    ecarts.inc_by(mesures_j7.ecarts_detectes);
    let vagues = prometheus::IntGauge::with_opts(Opts::new(
        "nos_vagues_en_cours",
        "Déploiements par vagues en cours",
    ))?;
    vagues.set(mesures_j7.vagues_en_cours);
    registre.register(Box::new(refus))?;
    registre.register(Box::new(alarmes))?;
    registre.register(Box::new(audit_retard))?;
    registre.register(Box::new(git_retard))?;
    registre.register(Box::new(abonnements))?;
    registre.register(Box::new(ecarts))?;
    registre.register(Box::new(vagues))?;
    let mesures = mesures_j8()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let role = GaugeVec::new(
        Opts::new("nos_grappe_role", "Rôle Raft du nœud local"),
        &["noeud", "role"],
    )?;
    if !mesures.noeud.is_empty() && !mesures.role.is_empty() {
        role.with_label_values(&[&mesures.noeud, &mesures.role])
            .set(1.0);
    }
    let retard = GaugeVec::new(
        Opts::new(
            "nos_grappe_retard_entrees",
            "Retard du journal Raft par pair",
        ),
        &["pair"],
    )?;
    for (pair, compte) in &mesures.retard {
        retard.with_label_values(&[pair]).set(*compte as f64);
    }
    let elections = prometheus::IntCounter::with_opts(Opts::new(
        "nos_grappe_elections_total",
        "Élections Raft observées",
    ))?;
    elections.inc_by(mesures.elections);
    let elements = prometheus::IntGaugeVec::new(
        Opts::new("nos_file_commits_elements", "Éléments de file par état"),
        &["etat"],
    )?;
    for etat in [
        "en_attente",
        "en_cours",
        "termine",
        "echec",
        "verrouille",
        "autre",
    ] {
        elements
            .with_label_values(&[etat])
            .set(mesures.elements.get(etat).copied().unwrap_or_default());
    }
    let memoire_flotte = prometheus::IntGauge::with_opts(Opts::new(
        "nos_flotte_memoire_octets",
        "Mémoire réservée à la flotte en octets",
    ))?;
    memoire_flotte.set(i64::try_from(mesures.flotte_memoire).unwrap_or(i64::MAX));
    let connexions = prometheus::IntGauge::with_opts(Opts::new(
        "nos_flotte_connexions",
        "Connexions de flotte actuellement ouvertes",
    ))?;
    connexions.set(mesures.flotte_connexions);
    let demarrage = Gauge::with_opts(Opts::new(
        "nos_demarrage_secondes",
        "Durée du démarrage du serveur en secondes",
    ))?;
    demarrage.set(mesures.demarrage_secondes);
    let rss = prometheus::IntGauge::with_opts(Opts::new(
        "nos_memoire_residente_octets",
        "Mémoire résidente du processus en octets",
    ))?;
    rss.set(i64::try_from(memoire_residente_octets().unwrap_or_default()).unwrap_or(i64::MAX));
    registre.register(Box::new(role))?;
    registre.register(Box::new(retard))?;
    registre.register(Box::new(elections))?;
    registre.register(Box::new(elements))?;
    registre.register(Box::new(memoire_flotte))?;
    registre.register(Box::new(connexions))?;
    registre.register(Box::new(demarrage))?;
    registre.register(Box::new(rss))?;
    Ok(registre)
}

/// Démarre un endpoint Prometheus HTTP sur l'adresse déjà validée comme locale.
pub async fn servir_metriques(adresse: SocketAddr) -> Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(adresse)
        .await
        .with_context(|| format!("écoute des métriques sur {adresse}"))?;
    let connexions = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    let (arret, mut rx_arret) = tokio::sync::watch::channel(false);
    if let Some(precedent) = ARRET_METRIQUES.get() {
        precedent.send_replace(false);
    } else {
        let _ = ARRET_METRIQUES.set(arret);
    }
    Ok(tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = rx_arret.changed() => break,
                accepted = listener.accept() => accepted,
            };
            let accepted = match accepted {
                Ok(accepted) => accepted,
                Err(erreur) => {
                    tracing::warn!(%erreur, "erreur accept exporteur métriques");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let Ok(permit) = connexions.clone().try_acquire_owned() else {
                continue;
            };
            let (mut flux, _) = accepted;
            let registre = registre_metriques(&std::collections::BTreeMap::new());
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut requete = [0_u8; 1024];
                let _permit = permit;
                let _ = tokio::time::timeout(
                    std::time::Duration::from_secs(2),
                    flux.read(&mut requete),
                )
                .await;
                let corps = registre
                    .ok()
                    .and_then(|r| {
                        let mut b = Vec::new();
                        TextEncoder::new()
                            .encode(&r.gather(), &mut b)
                            .ok()
                            .map(|_| b)
                    })
                    .unwrap_or_default();
                let entete = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    corps.len()
                );
                let _ = flux.write_all(entete.as_bytes()).await;
                let _ = flux.write_all(&corps).await;
            });
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-SIG-4
    #[test]
    fn metriques_j6_existent_et_assainissent_les_etiquettes() {
        observer_relance_python("vm\nsecret");
        observer_rappel_python("point-1", std::time::Duration::from_millis(5));
        observer_paquet_etat("paquet-1", "actif");
        let registre = registre_metriques(&std::collections::BTreeMap::new())
            .expect("registre Prometheus construit");
        let mut contenu = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut contenu)
            .expect("métriques encodées");
        let texte = String::from_utf8(contenu).expect("métriques UTF-8");
        assert!(texte.contains("nos_python_vm_relances_total"));
        assert!(texte.contains("nos_python_rappel_duree_secondes"));
        assert!(texte.contains("nos_paquets_etat"));
        assert!(!texte.contains("vm\nsecret"));
    }

    #[test]
    fn metriques_j8_noms_et_etiquettes() {
        observer_grappe_role("noeud-1", "meneur");
        observer_grappe_retard("pair-2", 3);
        observer_file_elements("en_attente", 2);
        observer_flotte(4096, 2);
        let registre = registre_metriques(&std::collections::BTreeMap::new()).expect("registre");
        let noms = registre
            .gather()
            .into_iter()
            .map(|famille| famille.name().to_owned())
            .collect::<Vec<_>>();
        for nom in [
            "nos_grappe_role",
            "nos_grappe_retard_entrees",
            "nos_grappe_elections_total",
            "nos_file_commits_elements",
            "nos_flotte_memoire_octets",
            "nos_flotte_connexions",
            "nos_demarrage_secondes",
            "nos_memoire_residente_octets",
        ] {
            assert!(noms.iter().any(|nom_mesure| nom_mesure == nom));
        }
    }

    #[test]
    fn memoire_residente_lue_dans_proc() {
        let memoire = memoire_residente_octets();
        assert!(memoire.is_some_and(|octets| octets > 0));
    }
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct TamponPartage(Arc<Mutex<Vec<u8>>>);

    struct EcrivainTampon(Arc<Mutex<Vec<u8>>>);

    impl Write for EcrivainTampon {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TamponPartage {
        type Writer = EcrivainTampon;

        fn make_writer(&'a self) -> Self::Writer {
            EcrivainTampon(Arc::clone(&self.0))
        }
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn niveau_invalide_indique_la_valeur() {
        let erreur = valider_niveau("[").expect_err("filtre invalide attendu");
        assert!(erreur.to_string().contains("["));
        let erreur = installer_avec_niveau("[").expect_err("installation invalide refusée");
        assert!(erreur.to_string().contains("NOS_LOG"));
    }

    #[test]
    fn echantillons_j2_gardent_une_fenetre_bornee() {
        let mut echantillons = std::collections::VecDeque::new();
        for valeur in 0..FENETRE_ECHANTILLONS {
            ajouter_echantillon(&mut echantillons, valeur as f64);
        }
        ajouter_echantillon(&mut echantillons, FENETRE_ECHANTILLONS as f64);
        assert_eq!(echantillons.len(), FENETRE_ECHANTILLONS);
        assert_eq!(echantillons.front(), Some(&1.0));
        assert_eq!(echantillons.back(), Some(&(FENETRE_ECHANTILLONS as f64)));
    }

    #[test]
    fn transaction_en_echec_incremente_le_compteur_dedie() {
        let avant = mesures_j2()
            .lock()
            .expect("mesures accessibles")
            .transactions_echec;
        observer_transaction_j2(false, std::time::Duration::from_millis(2));
        let apres = mesures_j2()
            .lock()
            .expect("mesures accessibles")
            .transactions_echec;
        assert_eq!(apres, avant.saturating_add(1));
    }

    #[test]
    fn niveaux_valides_et_echec_ecriture_sont_couverts() {
        for niveau in ["trace", "debug", "info", "warn", "error", "off"] {
            assert!(valider_niveau(niveau).is_ok());
        }
        assert_eq!(evenements_span(LevelFilter::DEBUG), FmtSpan::CLOSE);
        assert_eq!(evenements_span(LevelFilter::INFO), FmtSpan::NONE);
        let chemin =
            std::env::temp_dir().join(format!("nos-wp323-missing-{}/metrics", std::process::id()));
        assert!(ecrire_metriques(&chemin).is_err());
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn spans_transaction_et_etapes_visibles_en_debug() {
        let filtre = niveau_filtre("debug").expect("niveau debug valide");
        let tampon = TamponPartage::default();
        let abonne = tracing_subscriber::fmt()
            .with_max_level(filtre)
            .with_ansi(false)
            .with_writer(tampon.clone())
            .with_span_events(evenements_span(filtre))
            .finish();

        tracing::subscriber::with_default(abonne, || {
            let span_tx = tracing::info_span!(
                "transaction",
                transaction_id = "0000000000000001",
                equipement = "r1"
            );
            let _garde_tx = span_tx.enter();
            let span_etape = tracing::info_span!("controle_plan");
            let _garde_etape = span_etape.enter();
        });

        let texte = String::from_utf8(tampon.0.lock().unwrap().clone()).expect("sortie UTF-8");
        assert!(texte.contains("transaction"));
        assert!(texte.contains("transaction_id"));
        assert!(texte.contains("0000000000000001"));
        assert!(texte.contains("controle_plan"));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn exposition_prometheus_declare_les_mesures_j2_sans_equipement() {
        let registre =
            registre_metriques(&std::collections::BTreeMap::new()).expect("registre créé");
        let mut octets = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut octets)
            .expect("encodage réussi");
        let texte = String::from_utf8(octets).expect("sortie UTF-8");
        assert!(texte.contains("nos_transactions_total"));
        assert!(texte.contains("nos_transaction_duree_secondes"));
        assert!(texte.contains("nos_attente_verrou_secondes"));
        assert!(texte.contains("nos_etape_duree_secondes"));
        assert!(!texte.contains("nos_services_instances_actives"));
        assert!(!texte.contains("nos_services_evaluation_template_secondes"));
        assert!(!texte.contains("nos_services_equipements_touches_total"));
        assert!(texte.contains("nos_requetes_total"));
        assert!(texte.contains("nos_erreurs_total"));
        assert!(texte.contains("nos_sessions_ouvertes"));
        assert!(!texte.contains("point=\"\""));
        assert!(!texte.contains("equipement="));
    }

    #[test]
    fn transactions_et_etapes_enregistrees_produisent_des_echantillons() {
        *mesures_j2().lock().expect("mesures J2 accessibles") = MesuresJ2::default();
        observer_transaction_j2(true, std::time::Duration::from_millis(7));
        observer_etape_j2(std::time::Duration::from_millis(3));
        observer_attente_verrou(std::time::Duration::from_millis(1));
        let registre =
            registre_metriques(&std::collections::BTreeMap::new()).expect("registre créé");
        let mut octets = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut octets)
            .expect("encodage réussi");
        let texte = String::from_utf8(octets).expect("sortie UTF-8");
        for nom in [
            "nos_transactions_total{resultat=\"succes\"}",
            "nos_transaction_duree_secondes_count",
            "nos_etape_duree_secondes_count",
            "nos_attente_verrou_secondes_count",
        ] {
            let valeur = texte
                .lines()
                .find_map(|ligne| {
                    ligne
                        .strip_prefix(nom)
                        .and_then(|suite| suite.trim().parse::<u64>().ok())
                })
                .expect("la métrique déclarée doit être présente");
            assert_eq!(valeur, 1, "{nom} doit exposer exactement un échantillon");
        }
    }

    #[test]
    fn jauge_service_est_calculee_avec_le_point_reel() {
        let chemin = std::env::temp_dir().join(format!("nos-metrics-point-{}", std::process::id()));
        let services = std::collections::BTreeMap::from([(String::from("pointB"), 2.0)]);
        ecrire_metriques_services(&chemin, &services).expect("métriques écrites");
        let texte = std::fs::read_to_string(&chemin).expect("métriques lisibles");
        assert!(texte.contains("nos_services_instances_actives{point=\"pointB\"} 2"));
        assert!(!texte.contains("point=\"\""));
        let _ = std::fs::remove_file(chemin);
    }

    #[tokio::test]
    async fn fichier_et_endpoint_ninventent_pas_de_mesures_de_services() {
        let chemin = std::env::temp_dir().join(format!("nos-metrics-wp323-{}", std::process::id()));
        ecrire_metriques(&chemin).expect("fichier de métriques écrit");
        let texte = std::fs::read_to_string(&chemin).expect("fichier lisible");
        assert!(!texte.contains("nos_services_instances_actives"));
        let _ = std::fs::remove_file(&chemin);

        let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("port local disponible");
        let adresse = socket.local_addr().expect("adresse lue");
        drop(socket);
        let serveur = servir_metriques(adresse).await.expect("endpoint démarré");
        let resultat = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut flux = tokio::net::TcpStream::connect(adresse).await?;
            flux.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut reponse = Vec::new();
            flux.read_to_end(&mut reponse).await?;
            std::io::Result::Ok(reponse)
        })
        .await
        .expect("requête réseau bornée")
        .expect("réponse reçue");
        serveur.abort();
        let texte = String::from_utf8(resultat).expect("réponse UTF-8");
        assert!(texte.contains("200 OK"));
        assert!(!texte.contains("nos_services_equipements_touches_total"));
    }

    #[tokio::test]
    async fn endpoint_refuse_une_adresse_deja_occupee() {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("port local réservé");
        let adresse = socket.local_addr().expect("adresse lue");
        let erreur = servir_metriques(adresse)
            .await
            .expect_err("un port occupé ne peut pas héberger les métriques");
        assert!(erreur.to_string().contains("écoute des métriques"));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn span_service_ne_prend_que_operation_transaction_et_point() {
        let span = span_service("creer", "vpn");
        assert_eq!(
            span.metadata().map(|metadata| metadata.name()),
            Some("service")
        );
    }

    #[test]
    fn span_service_accepte_lidentifiant_planifie() {
        let tampon = TamponPartage::default();
        let abonne = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(tampon.clone())
            .finish();
        tracing::subscriber::with_default(abonne, || {
            let span = span_service("modifier", "pointB");
            span.record("transaction_id", "plan-reel-42");
            let _garde = span.enter();
            tracing::info!("application du plan");
        });
        let texte = String::from_utf8(tampon.0.lock().unwrap().clone()).expect("sortie UTF-8");
        assert!(texte.contains("plan-reel-42"));
        assert!(texte.contains("pointB"));
    }

    #[test]
    fn suivi_j4_borne_les_labels_et_expose_les_durees() {
        *mesures_j4().lock().expect("mesures J4 accessibles") = MesuresJ4::default();
        observer_requete_j4(
            "porte-inconnue",
            false,
            Some("in-use"),
            std::time::Duration::from_millis(9),
        );
        observer_session_j4("netconf", 1);
        observer_session_j4("netconf", -1);
        let registre =
            registre_metriques(&std::collections::BTreeMap::new()).expect("registre créé");
        let mut sortie = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut sortie)
            .expect("métriques encodées");
        let texte = String::from_utf8(sortie).expect("sortie UTF-8");
        assert!(texte.contains("nos_requetes_total{porte=\"autre\",resultat=\"erreur\"} 1"));
        assert!(texte.contains("nos_erreurs_total{error_tag=\"in-use\",porte=\"autre\"} 1"));
        assert!(texte.contains("nos_requete_duree_secondes_count{porte=\"autre\"} 1"));
        assert!(texte.contains("nos_sessions_ouvertes{porte=\"netconf\"} 0"));
        let span = span_requete_j4("restconf", "alice", "127.0.0.1:1000", Some("00-abc"));
        assert_eq!(
            span.metadata().map(|meta| meta.name()),
            Some("requete_nord")
        );
    }

    #[test]
    fn mesures_j5_exposent_les_transactions_par_transport_et_profil() {
        let profil = format!("profil-j5-{}", std::process::id());
        observer_transaction_j5(
            &profil,
            "gnmi",
            false,
            true,
            std::time::Duration::from_millis(7),
        );
        let registre = registre_metriques(&std::collections::BTreeMap::new())
            .expect("registre de métriques créé");
        let mut sortie = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut sortie)
            .expect("métriques encodées");
        let texte = String::from_utf8(sortie).expect("sortie UTF-8");

        assert!(texte.contains(&format!(
            "nos_equipement_transactions_total{{profil=\"{profil}\",resultat=\"erreur\",transport=\"gnmi\"}} 1"
        )));
        assert!(texte.contains(&format!(
            "nos_equipement_erreurs_reseau_total{{profil=\"{profil}\",transport=\"gnmi\"}} 1"
        )));
        assert!(texte.contains(&format!(
            "nos_equipement_reponse_duree_secondes_count{{profil=\"{profil}\",transport=\"gnmi\"}} 1"
        )));
    }

    #[test]
    fn etiquettes_j5_bornent_les_transports_et_profils() {
        assert_eq!(etiquette_transport("gnmi"), "gnmi");
        assert_eq!(etiquette_transport("autre-secret"), "autre");
        assert_eq!(etiquette_profil("juniper-junos"), "juniper-junos");
        assert_eq!(etiquette_profil("profil avec espaces"), "autre");
        assert_eq!(etiquette_profil(&"x".repeat(129)), "autre");
    }

    #[test]
    fn metriques_j7_exposent_refus_et_jauges_sans_identite() {
        observer_refus_nacm("netconf");
        observer_alarmes_actives("critical", 3);
        observer_retards_j7(0.25, 4);
        observer_abonnements_actifs("restconf-sse", 2);
        observer_ecart_j7();
        observer_vagues_en_cours(1);
        let registre =
            registre_metriques(&std::collections::BTreeMap::new()).expect("registre J7 créé");
        let mut sortie = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut sortie)
            .expect("métriques encodées");
        let texte = String::from_utf8(sortie).expect("métriques UTF-8");
        assert!(texte.contains("nos_nacm_refus_total{porte=\"netconf\"} 1"));
        assert!(texte.contains("nos_alarmes_actives{severite=\"critical\"} 3"));
        assert!(texte.contains("nos_audit_retard_secondes 0.25"));
        assert!(texte.contains("nos_git_retard_commits 4"));
        assert!(texte.contains("nos_abonnements_actifs{protocole=\"restconf-sse\"} 2"));
        assert!(texte.contains("nos_ecarts_detectes_total 1"));
        assert!(texte.contains("nos_vagues_en_cours 1"));
    }
}
