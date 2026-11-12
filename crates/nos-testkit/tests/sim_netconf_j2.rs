//! Tests d'acceptation (WP223T) : extensions J2 du simulateur NETCONF (contrat WP203, § 8) :
//! `candidate` complet, commit confirmé 1.1 (`persist`, `persist-id`, `cancel-commit`), `validate`,
//! redémarrage et horloge manuelle.
//!
//! Le simulateur est un **oracle indépendant** : chaque test cite le MUST de RFC 6241 qu'il fixe.
//! Les sessions passent par la vraie session SSH du simulateur et le client de test (WP017,
//! `ClientNetconf`) ; les opérations que le client n'a pas en méthode (`commit` confirmé,
//! `cancel-commit`, `validate`) passent par `rpc`. Le temps est celui de l'horloge manuelle du
//! simulateur (`PoigneeSimulateur::avancer`) : aucun test n'attend un délai réel de commit confirmé.

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, OptionsEdition, ParametresConnexion, PolitiqueCleHote, ReponseRpc, Secret,
    SessionNetconf,
};
use nos_testkit::sim_netconf::{
    Authentification, ConfigSimulateur, PoigneeSimulateur, Simulateur, VersionBase,
    VersionCommitConfirme,
};
use nos_testkit::sim_store::{Datastore, NoeudXml, SchemaLeger, TagErreur};

const NS_IF: &str = "urn:nos:test:ifs";
const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
const CAP_CONFIRMED_10: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";

const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "listes:\n  - chemin: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    cles: [name]\n";

/// Configuration `candidate` avec une entrée **sans clé** : invalide pour le schéma léger. Posée par
/// `copy-config` (qui ne contrôle pas les clés), pas par `edit-config` (qui les exige).
const SOURCE_INVALIDE: &str = "<config><interfaces xmlns=\"urn:nos:test:ifs\"><interface><mtu>9000</mtu></interface></interfaces></config>";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Borne la durée d'un test : un blocage devient un échec.
async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`, générée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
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

fn secondes(n: u64) -> Duration {
    Duration::from_secs(n)
}

fn paires(valeurs: &[(&str, &str)]) -> Vec<(String, String)> {
    valeurs
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// Interfaces (nom, mtu) d'un élément `<data>`, triées.
fn interfaces_de(donnees: &NoeudXml) -> Vec<(String, String)> {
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

/// Interfaces (nom, mtu) d'une réponse à `get-config`.
fn interfaces(reponse: &ReponseRpc) -> Vec<(String, String)> {
    match reponse.donnees.as_ref() {
        Some(donnees) => interfaces_de(donnees),
        None => panic!("la réponse n'a pas d'élément <data> : {}", reponse.brut),
    }
}

/// Contenu de `<config>` : l'interface `nom` avec ce `mtu`.
fn interface_xml(nom: &str, mtu: u32) -> String {
    format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>{nom}</name><mtu>{mtu}</mtu></interface></interfaces>"
    )
}

/// `<commit><confirmed/>...</commit>`.
fn commit_confirme(delai: Option<u64>, persist: Option<&str>) -> String {
    let mut texte = String::from("<commit><confirmed/>");
    if let Some(d) = delai {
        texte.push_str(&format!("<confirm-timeout>{d}</confirm-timeout>"));
    }
    if let Some(p) = persist {
        texte.push_str(&format!("<persist>{p}</persist>"));
    }
    texte.push_str("</commit>");
    texte
}

fn commit_persist_id(jeton: &str) -> String {
    format!("<commit><persist-id>{jeton}</persist-id></commit>")
}

fn cancel_commit(jeton: Option<&str>) -> String {
    match jeton {
        Some(j) => format!("<cancel-commit><persist-id>{j}</persist-id></cancel-commit>"),
        None => "<cancel-commit/>".to_string(),
    }
}

const VALIDATE_CANDIDATE: &str = "<validate><source><candidate/></source></validate>";

/// Les `error-tag` d'une réponse, dans l'ordre.
fn tags(reponse: &ReponseRpc) -> Vec<TagErreur> {
    reponse.erreurs.iter().map(|e| e.tag).collect()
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
    /// Simulateur « par défaut de J2 » (`nouvelle_j2`) à horloge manuelle.
    async fn j2() -> SimTest {
        SimTest::demarrer(true, |c| c.horloge_manuelle = true).await
    }

    /// Simulateur qui n'annonce que `:confirmed-commit:1.0` (repli de M4), à horloge manuelle.
    async fn repli_1_0() -> SimTest {
        SimTest::demarrer(true, |c| {
            c.horloge_manuelle = true;
            *c = c.clone().avec_commit_confirme(VersionCommitConfirme::V1_0);
        })
        .await
    }

    /// Simulateur de J0/J1 (`nouvelle`), à horloge manuelle.
    async fn j0() -> SimTest {
        SimTest::demarrer(false, |c| c.horloge_manuelle = true).await
    }

    async fn demarrer(j2: bool, reglage: impl FnOnce(&mut ConfigSimulateur)) -> SimTest {
        let utilisateur = aleatoire("u");
        let mot_de_passe = aleatoire("m");
        let authentification = Authentification::MotDePasse {
            utilisateur: utilisateur.clone(),
            mot_de_passe: mot_de_passe.clone(),
        };
        let mut config = if j2 {
            ConfigSimulateur::nouvelle_j2("sim-00001", authentification)
        } else {
            ConfigSimulateur::nouvelle("sim-00001", authentification)
        };
        config.schema = ok(SchemaLeger::depuis_yaml(SCHEMA), "schéma léger de test");
        config.config_initiale = Some(Arc::new(ok(
            NoeudXml::analyser(CONFIG_E1),
            "configuration de test",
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

    async fn session(&self) -> SessionNetconf {
        let params = ParametresConnexion {
            hote: "127.0.0.1".to_string(),
            port: self.sim.adresse().port(),
            utilisateur: self.utilisateur.clone(),
            secret: Secret::MotDePasse(self.mot_de_passe.clone()),
            cle_hote: PolitiqueCleHote::AccepterTout,
            delai: Duration::from_secs(10),
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        };
        ok(
            borne(ClientNetconf::connecter(params)).await,
            "connexion au simulateur",
        )
    }

    /// Interfaces de `running` vues directement dans le simulateur.
    fn running(&self) -> Vec<(String, String)> {
        interfaces_de(&self.sim.config(Datastore::Running))
    }

    /// Interfaces de `candidate` vues directement dans le simulateur.
    fn candidate(&self) -> Vec<(String, String)> {
        interfaces_de(&self.sim.config(Datastore::Candidate))
    }

    /// Attend (au plus 5 s) que `running` prenne la valeur attendue et rend ce qu'il contient alors.
    /// Sert aux effets qui suivent la fermeture d'une session côté simulateur.
    async fn running_apres(&self, attendu: &[(String, String)]) -> Vec<(String, String)> {
        let debut = Instant::now();
        loop {
            let actuel = self.running();
            if actuel == attendu || debut.elapsed() > Duration::from_secs(5) {
                return actuel;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Attend (au plus 5 s) que le simulateur n'ait plus que `n` sessions ouvertes, puis laisse
    /// un court instant au simulateur pour finir de traiter ces fermetures.
    async fn attendre_sessions(&self, n: usize) -> usize {
        let debut = Instant::now();
        while self.sim.sessions_ouvertes() != n && debut.elapsed() < Duration::from_secs(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.sim.sessions_ouvertes()
    }

    async fn arreter(self) {
        self.sim.arreter().await;
    }
}

/// `edit-config` sur `candidate` : l'interface `e1` prend ce `mtu`.
async fn editer_candidate(session: &mut SessionNetconf, nom: &str, mtu: u32) -> ReponseRpc {
    ok(
        session
            .edit_config(
                Datastore::Candidate,
                &interface_xml(nom, mtu),
                OptionsEdition::default(),
            )
            .await,
        "edit-config sur candidate",
    )
}

async fn rpc(session: &mut SessionNetconf, contenu: &str) -> ReponseRpc {
    ok(session.rpc(contenu).await, contenu)
}

fn initial() -> Vec<(String, String)> {
    paires(&[("e1", "1500")])
}

// ---------------------------------------------------------------------------------------
// candidate
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_annoncee() {
    let t = SimTest::j2().await;
    let s = t.session().await;
    let caps = s.capacites_serveur().to_vec();
    for attendue in [CAP_CANDIDATE, CAP_CONFIRMED_11, CAP_VALIDATE_11] {
        assert!(
            caps.iter().any(|c| c == attendue),
            "capacité absente du <hello> : {attendue} ; annoncées : {caps:?}"
        );
    }
    assert!(t.sim.capacites().iter().any(|c| c == CAP_CONFIRMED_11));
    t.arreter().await;
}

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn candidate_isolee() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let r = editer_candidate(&mut a, "e1", 1600).await;
    assert!(r.ok, "edit-config sur candidate : {}", r.brut);
    let running = ok(
        a.get_config(Datastore::Running, None).await,
        "get-config running",
    );
    assert_eq!(interfaces(&running), initial());
    let candidate = ok(
        a.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&candidate), paires(&[("e1", "1600")]));
    assert_eq!(t.running(), initial());
    // Une édition de `candidate` ne lance aucun commit confirmé.
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_copie_candidate_dans_running() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(editer_candidate(&mut a, "e2", 1400).await.ok);
    let r = ok(a.commit().await, "commit");
    assert!(r.ok, "commit : {}", r.brut);
    assert_eq!(t.running(), paires(&[("e1", "1600"), ("e2", "1400")]));
    assert_eq!(t.running(), t.candidate());
    // Un commit simple ne laisse aucun commit confirmé en attente.
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.3.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_refuse_si_verrou_autre_session() {
    // Verrou de `running` tenu par B.
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let verrou = ok(b.lock(Datastore::Running).await, "lock running");
    assert!(verrou.ok, "lock running par B : {}", verrou.brut);
    let r = ok(a.commit().await, "commit de A");
    assert!(!r.ok, "le commit aurait dû être refusé : {}", r.brut);
    assert_eq!(tags(&r), vec![TagErreur::InUse]);
    assert_eq!(t.running(), initial());
    // Le commit confirmé est refusé de la même façon.
    let r = rpc(&mut a, &commit_confirme(Some(60), None)).await;
    assert_eq!(tags(&r), vec![TagErreur::InUse]);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    // Verrou levé : le commit passe.
    assert!(ok(b.unlock(Datastore::Running).await, "unlock").ok);
    assert!(ok(a.commit().await, "commit après unlock").ok);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;

    // Verrou de `candidate` tenu par B (candidate non modifiée : le verrou est accordé).
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(ok(b.lock(Datastore::Candidate).await, "lock candidate").ok);
    let r = ok(a.commit().await, "commit de A");
    assert_eq!(tags(&r), vec![TagErreur::InUse]);
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// exigence: RFC6241-8.3.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_refuse_candidate_invalide_running_intact() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let copie = ok(
        a.copy_config(Datastore::Candidate, SOURCE_INVALIDE).await,
        "copy-config vers candidate",
    );
    assert!(copie.ok, "copy-config : {}", copie.brut);
    let r = ok(a.commit().await, "commit");
    assert!(!r.ok, "un commit de candidate invalide doit échouer");
    assert!(!r.erreurs.is_empty());
    assert_eq!(t.running(), initial());
    // Un commit confirmé échoue de la même façon et ne laisse rien en attente.
    let r = rpc(&mut a, &commit_confirme(Some(60), None)).await;
    assert!(
        !r.ok,
        "un commit confirmé de candidate invalide doit échouer"
    );
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// commit confirmé 1.1
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_commit_annonce() {
    let t = SimTest::j2().await;
    let s = t.session().await;
    assert!(
        s.capacites_serveur().iter().any(|c| c == CAP_CONFIRMED_11),
        "capacités annoncées : {:?}",
        s.capacites_serveur()
    );
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn confirmed_commit_non_annonce_refuse() {
    // Comportement de J0/J1 conservé : `ConfigSimulateur::nouvelle` n'annonce pas `confirmed-commit`.
    let t = SimTest::j0().await;
    let mut a = t.session().await;
    assert!(
        !a.capacites_serveur()
            .iter()
            .any(|c| c.contains("confirmed-commit")),
        "capacités annoncées : {:?}",
        a.capacites_serveur()
    );
    assert!(
        !a.capacites_serveur().iter().any(|c| c == CAP_VALIDATE_11),
        "validate:1.1 ne doit pas être annoncée par `nouvelle`"
    );
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &commit_confirme(Some(30), None)).await;
    assert!(!r.ok, "commit confirmé non annoncé accepté : {}", r.brut);
    assert!(!r.erreurs.is_empty());
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_expire_retour() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &commit_confirme(Some(2), None)).await;
    assert!(r.ok, "commit confirmé : {}", r.brut);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert!(t.sim.confirmation_en_attente().is_some());
    // Avant l'échéance : rien ne bouge.
    t.sim.avancer(Duration::from_millis(1500));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    // Après l'échéance : retour à l'état d'avant le commit confirmé.
    t.sim.avancer(Duration::from_millis(1500));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    // La session reste utilisable et voit l'état restauré.
    let vue = ok(a.get_config(Datastore::Running, None).await, "get-config");
    assert_eq!(interfaces(&vue), initial());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_delai_par_defaut_600() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &commit_confirme(None, None)).await;
    assert!(r.ok, "commit confirmé sans délai : {}", r.brut);
    // L'échéance est à 600 s sur l'horloge (manuelle, partie de zéro).
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(attente.map(|c| c.echeance), Some(secondes(600)));
    t.sim.avancer(secondes(599));
    assert_eq!(
        t.running(),
        paires(&[("e1", "1600")]),
        "retour trop tôt (599 s)"
    );
    t.sim.avancer(secondes(2));
    assert_eq!(t.running(), initial(), "pas de retour à 601 s");
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_confirme_par_commit_simple() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(30), None)).await.ok);
    assert!(t.sim.confirmation_en_attente().is_some());
    t.sim.avancer(secondes(10));
    let r = ok(a.commit().await, "commit de confirmation");
    assert!(r.ok, "commit de confirmation : {}", r.brut);
    assert!(t.sim.confirmation_en_attente().is_none());
    // Au-delà de l'échéance initiale : le changement reste.
    t.sim.avancer(secondes(1000));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_fin_de_session_sans_persist() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(600), None)).await.ok);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    let r = ok(a.close_session().await, "close-session");
    assert!(r.ok, "close-session : {}", r.brut);
    // Retour immédiat (sans avancer l'horloge) : vu par une autre session.
    let attendu = initial();
    assert_eq!(t.running_apres(&attendu).await, attendu);
    let vue = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&vue), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-3, RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_persist_autre_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &commit_confirme(Some(600), Some("jeton")))
            .await
            .ok
    );
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(
        attente.and_then(|c| c.persist),
        Some("jeton".to_string()),
        "le jeton persist doit être gardé"
    );
    let r = ok(a.close_session().await, "close-session");
    assert!(r.ok);
    assert_eq!(t.attendre_sessions(1).await, 1);
    // Avec `persist`, la fin de session ne défait rien.
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    let vue = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&vue), paires(&[("e1", "1600")]));
    // Une autre session confirme avec le bon jeton.
    let r = rpc(&mut b, &commit_persist_id("jeton")).await;
    assert!(r.ok, "confirmation par persist-id : {}", r.brut);
    assert!(t.sim.confirmation_en_attente().is_none());
    t.sim.avancer(secondes(1000));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_mauvais_jeton() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &commit_confirme(Some(30), Some("jeton")))
            .await
            .ok
    );
    assert!(ok(a.close_session().await, "close-session").ok);
    assert_eq!(t.attendre_sessions(1).await, 1);
    let r = rpc(&mut b, &commit_persist_id("faux")).await;
    assert!(!r.ok, "mauvais persist-id accepté : {}", r.brut);
    assert_eq!(tags(&r), vec![TagErreur::InvalidValue]);
    // La confirmation en attente reste, avec son jeton.
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(attente.and_then(|c| c.persist), Some("jeton".to_string()));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    // Un commit simple de B (sans persist-id) ne confirme pas non plus : le jeton manque.
    let r = ok(b.commit().await, "commit simple de B");
    assert!(!r.ok, "commit sans persist-id accepté : {}", r.brut);
    assert!(t.sim.confirmation_en_attente().is_some());
    // L'expiration ramène l'état d'avant.
    t.sim.avancer(secondes(31));
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_sans_persist_autre_session_refuse() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(30), None)).await.ok);
    let r = ok(b.commit().await, "commit de B");
    assert!(
        !r.ok,
        "confirmation par une autre session acceptée : {}",
        r.brut
    );
    assert_eq!(tags(&r), vec![TagErreur::OperationFailed]);
    // `running` reste provisoire et la confirmation reste en attente.
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(attente.map(|c| c.persist), Some(None));
    // La session d'origine peut encore confirmer.
    assert!(ok(a.commit().await, "commit de A").ok);
    assert!(t.sim.confirmation_en_attente().is_none());
    t.sim.avancer(secondes(100));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_prolonge_par_un_nouveau_commit_confirme() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    // Premier commit confirmé à t = 0 (échéance 10 s).
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(10), None)).await.ok);
    // À t = 5 s : nouveaux changements et nouveau commit confirmé (échéance 15 s).
    t.sim.avancer(secondes(5));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert!(editer_candidate(&mut a, "e2", 1400).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(10), None)).await.ok);
    assert_eq!(t.running(), paires(&[("e1", "1600"), ("e2", "1400")]));
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(attente.map(|c| c.echeance), Some(secondes(15)));
    // À t = 12 s : l'échéance du premier est passée, pas celle du second : le délai a bien repris.
    t.sim.avancer(secondes(7));
    assert_eq!(
        t.running(),
        paires(&[("e1", "1600"), ("e2", "1400")]),
        "le délai n'a pas repris au nouveau commit confirmé"
    );
    // À t = 16 s : l'échéance est passée ; les changements des **deux** commits sont défaits.
    t.sim.avancer(secondes(4));
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// cancel-commit
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_commit_meme_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(600), None)).await.ok);
    // Une autre session ne peut pas annuler sans `persist-id`.
    let r = rpc(&mut b, &cancel_commit(None)).await;
    assert!(
        !r.ok,
        "cancel-commit par une autre session accepté : {}",
        r.brut
    );
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    // La même session annule : retour immédiat.
    let r = rpc(&mut a, &cancel_commit(None)).await;
    assert!(r.ok, "cancel-commit : {}", r.brut);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.4.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_commit_persist_id_autre_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &commit_confirme(Some(600), Some("jeton")))
            .await
            .ok
    );
    assert!(ok(a.close_session().await, "close-session").ok);
    assert_eq!(t.attendre_sessions(1).await, 1);
    // Mauvais jeton : refusé, rien n'est défait.
    let r = rpc(&mut b, &cancel_commit(Some("faux"))).await;
    assert!(!r.ok, "mauvais persist-id accepté : {}", r.brut);
    assert_eq!(tags(&r), vec![TagErreur::InvalidValue]);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert!(t.sim.confirmation_en_attente().is_some());
    // Bon jeton : retour immédiat.
    let r = rpc(&mut b, &cancel_commit(Some("jeton"))).await;
    assert!(r.ok, "cancel-commit avec le bon jeton : {}", r.brut);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.4.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_commit_sans_commit_en_attente() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let r = rpc(&mut a, &cancel_commit(None)).await;
    assert!(
        !r.ok,
        "cancel-commit sans commit en attente accepté : {}",
        r.brut
    );
    assert_eq!(tags(&r), vec![TagErreur::InvalidValue]);
    let r = rpc(&mut a, &cancel_commit(Some("jeton"))).await;
    assert!(!r.ok);
    assert_eq!(t.running(), initial());
    // Le simulateur n'a pas paniqué : la session répond encore.
    let vue = ok(a.get_config(Datastore::Running, None).await, "get-config");
    assert_eq!(interfaces(&vue), initial());
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// kill-session et redémarrage
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-7.9-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn kill_session_restaure() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(600), None)).await.ok);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    let r = ok(b.kill_session(a.id_session()).await, "kill-session");
    assert!(r.ok, "kill-session : {}", r.brut);
    let attendu = initial();
    assert_eq!(t.running_apres(&attendu).await, attendu);
    let vue = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&vue), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-5
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_confirme_redemarrage_restaure() {
    for persist in [None, Some("jeton")] {
        let t = SimTest::j2().await;
        let mut a = t.session().await;
        // A tient un verrou de `running`, puis lance un commit confirmé.
        assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
        assert!(ok(a.lock(Datastore::Running).await, "lock running").ok);
        assert!(rpc(&mut a, &commit_confirme(Some(600), persist)).await.ok);
        assert_eq!(t.running(), paires(&[("e1", "1600")]));
        t.sim.redemarrer();
        // `running` restauré ; `candidate` rendue égale à `running` ; commit en attente oublié.
        assert_eq!(t.running(), initial(), "persist = {persist:?}");
        assert_eq!(t.candidate(), initial(), "persist = {persist:?}");
        assert!(t.sim.confirmation_en_attente().is_none());
        // Les sessions ouvertes sont fermées.
        assert_eq!(t.attendre_sessions(0).await, 0);
        // Le verrou de A est oublié : une nouvelle session obtient celui de `running`.
        let mut c = t.session().await;
        let r = ok(
            c.lock(Datastore::Running).await,
            "lock running après redémarrage",
        );
        assert!(r.ok, "verrou non oublié : {}", r.brut);
        // Plus de retour automatique à attendre.
        t.sim.avancer(secondes(1000));
        assert_eq!(t.running(), initial());
        t.arreter().await;
    }
}

// ---------------------------------------------------------------------------------------
// validate
// ---------------------------------------------------------------------------------------

// RPC <validate> (RFC 6241 section 8.6) : aucun MUST extrait, test du comportement du simulateur.
// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_annonce_et_ok() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(
        a.capacites_serveur().iter().any(|c| c == CAP_VALIDATE_11),
        "capacités annoncées : {:?}",
        a.capacites_serveur()
    );
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, VALIDATE_CANDIDATE).await;
    assert!(r.ok, "validate d'une candidate valide : {}", r.brut);
    assert!(r.brut.contains("<ok"), "<ok/> attendu : {}", r.brut);
    // `validate` ne modifie rien.
    assert_eq!(t.running(), initial());
    assert_eq!(t.candidate(), paires(&[("e1", "1600")]));
    t.arreter().await;
}

// RPC <validate> (RFC 6241 section 8.6) : aucun MUST extrait, test du comportement du simulateur.
// exigence: BRIEF-TEST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn validate_candidate_invalide() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    assert!(
        ok(
            a.copy_config(Datastore::Candidate, SOURCE_INVALIDE).await,
            "copy-config"
        )
        .ok
    );
    let avant = t.sim.config(Datastore::Candidate);
    // Sur une candidate valide, le même `validate` réussit (la différence vient bien de la clé manquante).
    let mut b = t.session().await;
    assert!(ok(b.discard_changes().await, "discard-changes").ok);
    assert!(rpc(&mut b, VALIDATE_CANDIDATE).await.ok);
    assert!(
        ok(
            a.copy_config(Datastore::Candidate, SOURCE_INVALIDE).await,
            "copy-config"
        )
        .ok
    );
    let r = rpc(&mut a, VALIDATE_CANDIDATE).await;
    assert!(
        !r.ok,
        "validate d'une candidate invalide accepté : {}",
        r.brut
    );
    assert!(!r.erreurs.is_empty());
    // Ni `running` ni `candidate` ne changent.
    assert_eq!(t.running(), initial());
    assert_eq!(t.sim.config(Datastore::Candidate), avant);
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Non-régression de J0
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_regression_commit_simple_j0() {
    for j2 in [false, true] {
        let t = SimTest::demarrer(j2, |_| {}).await;
        let mut a = t.session().await;
        // `commit` simple : `running` = `candidate`.
        assert!(editer_candidate(&mut a, "e3", 1300).await.ok);
        assert_eq!(t.running(), initial(), "j2 = {j2}");
        let r = ok(a.commit().await, "commit");
        assert!(r.ok, "j2 = {j2} : {}", r.brut);
        assert_eq!(t.running(), paires(&[("e1", "1500"), ("e3", "1300")]));
        assert_eq!(t.running(), t.candidate());
        assert!(t.sim.confirmation_en_attente().is_none(), "j2 = {j2}");
        // `discard-changes` : `candidate` revient à `running`.
        assert!(editer_candidate(&mut a, "e4", 1200).await.ok);
        assert_ne!(t.candidate(), t.running());
        let r = ok(a.discard_changes().await, "discard-changes");
        assert!(r.ok, "j2 = {j2} : {}", r.brut);
        assert_eq!(t.candidate(), t.running());
        assert_eq!(t.running(), paires(&[("e1", "1500"), ("e3", "1300")]));
        // `lock` de `candidate` modifiée toujours refusé (RFC6241-7.5-MUST-4).
        assert!(editer_candidate(&mut a, "e5", 1100).await.ok);
        let mut b = t.session().await;
        let r = ok(b.lock(Datastore::Candidate).await, "lock candidate");
        assert!(!r.ok, "lock d'une candidate modifiée accordé (j2 = {j2})");
        t.arreter().await;
    }
}

// ---------------------------------------------------------------------------------------
// Repli confirmed-commit:1.0 (contrat WP203 § 8 : `avec_commit_confirme(V1_0)`)
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repli_1_0_annonce() {
    let t = SimTest::repli_1_0().await;
    let s = t.session().await;
    let caps = s.capacites_serveur().to_vec();
    assert!(
        caps.iter().any(|c| c == CAP_CONFIRMED_10),
        "confirmed-commit:1.0 absente : {caps:?}"
    );
    assert!(
        !caps.iter().any(|c| c == CAP_CONFIRMED_11),
        "confirmed-commit:1.1 ne doit pas être annoncée : {caps:?}"
    );
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repli_1_0_confirmation_meme_session() {
    let t = SimTest::repli_1_0().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = rpc(&mut a, &commit_confirme(Some(30), None)).await;
    assert!(r.ok, "commit confirmé 1.0 : {}", r.brut);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert!(t.sim.confirmation_en_attente().is_some());
    // Une autre session ne peut pas confirmer.
    let r = ok(b.commit().await, "commit de B");
    assert!(
        !r.ok,
        "confirmation par une autre session acceptée : {}",
        r.brut
    );
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    // La même session confirme.
    let r = ok(a.commit().await, "commit de A");
    assert!(r.ok, "confirmation : {}", r.brut);
    assert!(t.sim.confirmation_en_attente().is_none());
    t.sim.avancer(secondes(1000));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repli_1_0_refuse_persist_persist_id_cancel_commit() {
    let t = SimTest::repli_1_0().await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    // `<persist>` refusé : rien n'est appliqué.
    let r = rpc(&mut a, &commit_confirme(Some(30), Some("jeton"))).await;
    assert!(!r.ok, "persist accepté en 1.0 : {}", r.brut);
    assert_eq!(tags(&r), vec![TagErreur::OperationNotSupported]);
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    // Un commit confirmé sans `persist` passe.
    assert!(rpc(&mut a, &commit_confirme(Some(30), None)).await.ok);
    // `<persist-id>` et `<cancel-commit>` refusés ; l'attente reste.
    let r = rpc(&mut a, &commit_persist_id("jeton")).await;
    assert_eq!(tags(&r), vec![TagErreur::OperationNotSupported]);
    let r = rpc(&mut a, &cancel_commit(None)).await;
    assert_eq!(tags(&r), vec![TagErreur::OperationNotSupported]);
    let r = rpc(&mut a, &cancel_commit(Some("jeton"))).await;
    assert_eq!(tags(&r), vec![TagErreur::OperationNotSupported]);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert!(t.sim.confirmation_en_attente().is_some());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repli_1_0_retour_a_l_echeance() {
    let t = SimTest::repli_1_0().await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(2), None)).await.ok);
    t.sim.avancer(Duration::from_millis(1500));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.sim.avancer(Duration::from_millis(1500));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    // Délai par défaut de 600 s aussi en 1.0.
    assert!(editer_candidate(&mut a, "e1", 1700).await.ok);
    assert!(rpc(&mut a, &commit_confirme(None, None)).await.ok);
    t.sim.avancer(secondes(599));
    assert_eq!(t.running(), paires(&[("e1", "1700")]));
    t.sim.avancer(secondes(2));
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repli_1_0_fin_de_session_retour_immediat() {
    let t = SimTest::repli_1_0().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(600), None)).await.ok);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert!(ok(a.close_session().await, "close-session").ok);
    let attendu = initial();
    assert_eq!(t.running_apres(&attendu).await, attendu);
    let vue = ok(
        b.get_config(Datastore::Running, None).await,
        "get-config de B",
    );
    assert_eq!(interfaces(&vue), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Prolongation d'un commit confirmé (RFC 6241 §8.4.1 : nouveau `<commit><confirmed/>` pendant
// l'attente ; avec `persist`, `<persist-id>` ancien et éventuellement `<persist>` nouveau)
// ---------------------------------------------------------------------------------------

/// `<commit><confirmed/><confirm-timeout>..</confirm-timeout>[<persist>nouveau</persist>]<persist-id>ancien</persist-id></commit>`.
fn commit_prolonge(delai: u64, persist_id: Option<&str>, nouveau: Option<&str>) -> String {
    let mut texte = format!("<commit><confirmed/><confirm-timeout>{delai}</confirm-timeout>");
    if let Some(n) = nouveau {
        texte.push_str(&format!("<persist>{n}</persist>"));
    }
    if let Some(p) = persist_id {
        texte.push_str(&format!("<persist-id>{p}</persist-id>"));
    }
    texte.push_str("</commit>");
    texte
}

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prolongation_meme_session() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(rpc(&mut a, &commit_confirme(Some(10), None)).await.ok);
    t.sim.avancer(secondes(5));
    // Une autre session ne peut pas prolonger une attente sans `persist`.
    let r = rpc(&mut b, &commit_prolonge(10, None, None)).await;
    assert!(
        !r.ok,
        "prolongation par une autre session acceptée : {}",
        r.brut
    );
    assert_eq!(
        t.sim.confirmation_en_attente().map(|c| c.echeance),
        Some(secondes(10))
    );
    // La même session prolonge à t = 5 s : nouvelle échéance 15 s, l'attente reste.
    let r = rpc(&mut a, &commit_prolonge(10, None, None)).await;
    assert!(r.ok, "prolongation : {}", r.brut);
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(attente.as_ref().map(|c| c.echeance), Some(secondes(15)));
    assert_eq!(attente.map(|c| c.persist), Some(None));
    // Passé l'ancienne échéance (t = 12 s) : pas de retour.
    t.sim.avancer(secondes(7));
    assert_eq!(
        t.running(),
        paires(&[("e1", "1600")]),
        "retour à l'ancienne échéance malgré la prolongation"
    );
    assert!(t.sim.confirmation_en_attente().is_some());
    // Après la nouvelle (t = 16 s) : retour à l'état d'avant.
    t.sim.avancer(secondes(4));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prolongation_avec_persist_id_et_nouveau_jeton() {
    for confirmer in [true, false] {
        let t = SimTest::j2().await;
        let mut a = t.session().await;
        let mut b = t.session().await;
        assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
        assert!(
            rpc(&mut a, &commit_confirme(Some(10), Some("ancien")))
                .await
                .ok
        );
        assert!(ok(a.close_session().await, "close-session").ok);
        assert_eq!(t.attendre_sessions(1).await, 1);
        // Une autre session prolonge : `persist-id` ancien, `persist` nouveau, délai de 20 s.
        t.sim.avancer(secondes(5));
        let r = rpc(
            &mut b,
            &commit_prolonge(20, Some("ancien"), Some("nouveau")),
        )
        .await;
        assert!(r.ok, "prolongation : {}", r.brut);
        let attente = t.sim.confirmation_en_attente();
        assert_eq!(
            attente.as_ref().and_then(|c| c.persist.clone()),
            Some("nouveau".to_string())
        );
        assert_eq!(attente.map(|c| c.echeance), Some(secondes(25)));
        // L'ancien jeton ne sert plus (ni pour confirmer, ni pour annuler) ; l'attente reste.
        let r = rpc(&mut b, &commit_persist_id("ancien")).await;
        assert_eq!(tags(&r), vec![TagErreur::InvalidValue]);
        let r = rpc(&mut b, &cancel_commit(Some("ancien"))).await;
        assert_eq!(tags(&r), vec![TagErreur::InvalidValue]);
        assert_eq!(t.running(), paires(&[("e1", "1600")]));
        // Passé l'ancienne échéance (t = 15 s) : pas de retour.
        t.sim.avancer(secondes(10));
        assert_eq!(t.running(), paires(&[("e1", "1600")]));
        // Seul le nouveau jeton confirme ou annule.
        if confirmer {
            let r = rpc(&mut b, &commit_persist_id("nouveau")).await;
            assert!(r.ok, "confirmation avec le nouveau jeton : {}", r.brut);
            assert!(t.sim.confirmation_en_attente().is_none());
            t.sim.avancer(secondes(1000));
            assert_eq!(t.running(), paires(&[("e1", "1600")]));
        } else {
            let r = rpc(&mut b, &cancel_commit(Some("nouveau"))).await;
            assert!(r.ok, "annulation avec le nouveau jeton : {}", r.brut);
            assert_eq!(t.running(), initial());
            assert!(t.sim.confirmation_en_attente().is_none());
        }
        t.arreter().await;
    }
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prolongation_jeton_inconnu_refusee() {
    let t = SimTest::j2().await;
    let mut a = t.session().await;
    let mut b = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        rpc(&mut a, &commit_confirme(Some(30), Some("jeton")))
            .await
            .ok
    );
    assert!(ok(a.close_session().await, "close-session").ok);
    assert_eq!(t.attendre_sessions(1).await, 1);
    let avant = t.sim.confirmation_en_attente();
    let r = rpc(&mut b, &commit_prolonge(100, Some("faux"), Some("autre"))).await;
    assert!(
        !r.ok,
        "prolongation avec un jeton inconnu acceptée : {}",
        r.brut
    );
    assert_eq!(tags(&r), vec![TagErreur::InvalidValue]);
    // L'attente est inchangée : même jeton, même échéance.
    assert_eq!(t.sim.confirmation_en_attente(), avant);
    assert_eq!(
        avant.as_ref().map(|c| (c.persist.clone(), c.echeance)),
        Some((Some("jeton".to_string()), secondes(30)))
    );
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    // Pas prolongée : retour à l'échéance d'origine.
    t.sim.avancer(secondes(31));
    assert_eq!(t.running(), initial());
    t.arreter().await;
}
