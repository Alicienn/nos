//! Tests d'acceptation (WP223T) : pannes à une étape précise d'une opération (`Declencheur::Etape`),
//! horloge manuelle, lecture YAML des réglages J2 (contrat WP203, § 8).
//!
//! Les sessions passent par la vraie session SSH du simulateur et le client de test (WP017).
//! Le temps des commits confirmés est celui de l'horloge manuelle (`PoigneeSimulateur::avancer`).

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_testkit::client_netconf::{
    ClientNetconf, ErreurClient, OptionsEdition, ParametresConnexion, PolitiqueCleHote, ReponseRpc,
    Secret, SessionNetconf,
};
use nos_testkit::sim_comportements::{
    Comportements, Declencheur, Effet, ErreurComportements, EtapeOperation, EtatPannes, Panne,
    ParticularitesJ2, Repetition,
};
use nos_testkit::sim_netconf::{
    Authentification, ConfigSimulateur, PoigneeSimulateur, Simulateur, VersionBase,
};
use nos_testkit::sim_store::{Datastore, NoeudXml, SchemaLeger, TagErreur};

const NS_IF: &str = "urn:nos:test:ifs";
const CAP_CONFIRMED_11: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
const CAP_VALIDATE_11: &str = "urn:ietf:params:netconf:capability:validate:1.1";
const CONFIG_E1: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><interfaces xmlns="urn:nos:test:ifs"><interface><name>e1</name><mtu>1500</mtu></interface></interfaces></data>"#;
const SCHEMA: &str = "listes:\n  - chemin: /{urn:nos:test:ifs}interfaces/{urn:nos:test:ifs}interface\n    cles: [name]\n";

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect ; aucune assertion cachée)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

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

fn initial() -> Vec<(String, String)> {
    paires(&[("e1", "1500")])
}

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

fn interfaces(reponse: &ReponseRpc) -> Vec<(String, String)> {
    match reponse.donnees.as_ref() {
        Some(donnees) => interfaces_de(donnees),
        None => panic!("la réponse n'a pas d'élément <data> : {}", reponse.brut),
    }
}

fn interface_xml(nom: &str, mtu: u32) -> String {
    format!(
        "<interfaces xmlns=\"{NS_IF}\"><interface><name>{nom}</name><mtu>{mtu}</mtu></interface></interfaces>"
    )
}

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

fn panne(declencheur: Declencheur, effet: Effet, repetition: Repetition) -> Panne {
    Panne {
        declencheur,
        effet,
        repetition,
    }
}

fn etape(operation: &str, etape: EtapeOperation) -> Declencheur {
    Declencheur::Etape {
        operation: operation.to_string(),
        etape,
    }
}

fn avec_pannes(pannes: Vec<Panne>) -> Comportements {
    Comportements {
        pannes,
        ..Comportements::default()
    }
}

// ---------------------------------------------------------------------------------------
// SimTest
// ---------------------------------------------------------------------------------------

struct SimTest {
    sim: PoigneeSimulateur,
    utilisateur: String,
    mot_de_passe: String,
}

impl SimTest {
    /// Simulateur « par défaut de J2 », horloge manuelle, avec ces comportements.
    async fn j2(comportements: Comportements) -> SimTest {
        SimTest::demarrer(|c| {
            c.horloge_manuelle = true;
            c.comportements = comportements;
        })
        .await
    }

    async fn demarrer(reglage: impl FnOnce(&mut ConfigSimulateur)) -> SimTest {
        let utilisateur = aleatoire("u");
        let mot_de_passe = aleatoire("m");
        let mut config = ConfigSimulateur::nouvelle_j2(
            "sim-00001",
            Authentification::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            },
        );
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

    /// Session dont chaque échange a ce délai maximal.
    async fn session_delai(&self, delai: Duration) -> SessionNetconf {
        let params = ParametresConnexion {
            hote: "127.0.0.1".to_string(),
            port: self.sim.adresse().port(),
            utilisateur: self.utilisateur.clone(),
            secret: Secret::MotDePasse(self.mot_de_passe.clone()),
            cle_hote: PolitiqueCleHote::AccepterTout,
            delai,
            versions: vec![VersionBase::V1_0, VersionBase::V1_1],
        };
        ok(
            borne(ClientNetconf::connecter(params)).await,
            "connexion au simulateur",
        )
    }

    /// Session à délai court (2 s) : une panne `Muet` se voit vite.
    async fn session(&self) -> SessionNetconf {
        self.session_delai(secondes(2)).await
    }

    fn running(&self) -> Vec<(String, String)> {
        interfaces_de(&self.sim.config(Datastore::Running))
    }

    fn candidate(&self) -> Vec<(String, String)> {
        interfaces_de(&self.sim.config(Datastore::Candidate))
    }

    async fn running_apres(&self, attendu: &[(String, String)]) -> Vec<(String, String)> {
        let debut = Instant::now();
        loop {
            let actuel = self.running();
            if actuel == attendu || debut.elapsed() > secondes(5) {
                return actuel;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn attendre_sessions(&self, n: usize) -> usize {
        let debut = Instant::now();
        while self.sim.sessions_ouvertes() != n && debut.elapsed() < secondes(5) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        self.sim.sessions_ouvertes()
    }

    async fn arreter(self) {
        self.sim.arreter().await;
    }
}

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

fn est_delai<T>(resultat: &Result<T, ErreurClient>) -> bool {
    matches!(resultat, Err(ErreurClient::Delai { .. }))
}

fn est_coupure<T>(resultat: &Result<T, ErreurClient>) -> bool {
    matches!(resultat, Err(e) if !matches!(e, ErreurClient::Delai { .. }))
}

// ---------------------------------------------------------------------------------------
// Pannes à une étape (simulateur)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_recu_muet() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::Recu),
        Effet::Muet,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(est_delai(&r), "aucune réponse attendue, obtenu {r:?}");
    // `Recu` : rien n'est appliqué.
    assert_eq!(t.running(), initial());
    // La session est restée ouverte.
    assert_eq!(t.sim.sessions_ouvertes(), 1);
    t.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_applique_coupure() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::Applique),
        Effet::CouperConnexion,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(est_coupure(&r), "connexion coupée attendue, obtenu {r:?}");
    // `Applique` : `running` est modifié, la réponse n'est jamais arrivée.
    assert_eq!(
        t.running_apres(&paires(&[("e1", "1600")])).await,
        paires(&[("e1", "1600")])
    );
    assert_eq!(t.attendre_sessions(0).await, 0);
    t.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_avant_reponse() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::AvantReponse),
        Effet::Muet,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(est_delai(&r), "aucune réponse attendue, obtenu {r:?}");
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    assert_eq!(
        t.sim.sessions_ouvertes(),
        1,
        "la connexion doit rester ouverte"
    );
    t.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_une_fois_puis_normal() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::Applique),
        Effet::CouperConnexion,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(
        est_coupure(&r),
        "le premier commit doit subir la panne : {r:?}"
    );
    assert_eq!(
        t.running_apres(&paires(&[("e1", "1600")])).await,
        paires(&[("e1", "1600")])
    );
    // Autre session : le commit suivant est normal.
    let mut b = t.session().await;
    assert!(editer_candidate(&mut b, "e1", 1700).await.ok);
    let r = ok(b.commit().await, "second commit");
    assert!(r.ok, "le second commit doit être normal : {}", r.brut);
    assert_eq!(t.running(), paires(&[("e1", "1700")]));
    t.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_toujours() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::AvantReponse),
        Effet::Muet,
        Repetition::Toujours,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(est_delai(&a.commit().await));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    let mut b = t.session().await;
    assert!(editer_candidate(&mut b, "e1", 1700).await.ok);
    let r = b.commit().await;
    assert!(
        est_delai(&r),
        "le second commit doit aussi subir la panne : {r:?}"
    );
    assert_eq!(t.running(), paires(&[("e1", "1700")]));
    t.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_sur_edit_config() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("edit-config", EtapeOperation::Applique),
        Effet::CouperConnexion,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    let r = a
        .edit_config(
            Datastore::Candidate,
            &interface_xml("e1", 1600),
            OptionsEdition::default(),
        )
        .await;
    assert!(est_coupure(&r), "connexion coupée attendue, obtenu {r:?}");
    let mut b = t.session().await;
    let vue = ok(
        b.get_config(Datastore::Candidate, None).await,
        "get-config candidate",
    );
    assert_eq!(interfaces(&vue), paires(&[("e1", "1600")]));
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_etape_avec_delai() {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::AvantReponse),
        Effet::Delai(Duration::from_millis(300)),
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session_delai(secondes(10)).await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let debut = Instant::now();
    let attendu = paires(&[("e1", "1600")]);
    let (reponse, modifie_a) = tokio::join!(
        async {
            let r = a.commit().await;
            (r, debut.elapsed())
        },
        async {
            loop {
                if t.running() == attendu {
                    return Some(debut.elapsed());
                }
                if debut.elapsed() > secondes(5) {
                    return None;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
    );
    let (reponse, recue_a) = reponse;
    let reponse = ok(reponse, "commit");
    assert!(reponse.ok, "commit : {}", reponse.brut);
    assert!(
        recue_a >= Duration::from_millis(300),
        "réponse reçue après {recue_a:?}, au moins 300 ms attendues"
    );
    let modifie_a = modifie_a.unwrap_or(Duration::MAX);
    assert!(
        modifie_a < recue_a,
        "`running` doit être modifié avant la réponse ({modifie_a:?} contre {recue_a:?})"
    );
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// YAML
// ---------------------------------------------------------------------------------------

const YAML_ETAPE: &str = "pannes:\n  - declencheur: {etape: {operation: commit, etape: applique}}\n    effet: couper_connexion\n    repetition: une_fois\n";

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_yaml_etape() {
    let attendu = avec_pannes(vec![panne(
        etape("commit", EtapeOperation::Applique),
        Effet::CouperConnexion,
        Repetition::UneFois,
    )]);
    // `depuis_yaml` (J1) accepte le déclencheur `etape` à partir de WP223.
    let lu = ok(Comportements::depuis_yaml(YAML_ETAPE), "depuis_yaml");
    assert_eq!(lu, attendu);
    // `depuis_yaml_j2` rend le même comportement et des particularités J2 neutres.
    let (lu_j2, particularites) = ok(Comportements::depuis_yaml_j2(YAML_ETAPE), "depuis_yaml_j2");
    assert_eq!(lu_j2, attendu);
    assert_eq!(particularites, ParticularitesJ2::default());
    // Même effet que le réglage Rust : `running` modifié, connexion coupée.
    let t = SimTest::j2(lu).await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.commit().await;
    assert!(est_coupure(&r), "connexion coupée attendue, obtenu {r:?}");
    assert_eq!(
        t.running_apres(&paires(&[("e1", "1600")])).await,
        paires(&[("e1", "1600")])
    );
    t.arreter().await;
}

// exigence: BRIEF-BANC-2
#[test]
fn panne_yaml_etape_invalide() {
    let milieu = "pannes:\n  - declencheur: {etape: {operation: commit, etape: milieu}}\n    effet: muet\n    repetition: une_fois\n";
    let vide = "pannes:\n  - declencheur: {etape: {operation: \"\", etape: recu}}\n    effet: muet\n    repetition: une_fois\n";
    for (texte, fragment) in [(milieu, "etape"), (vide, "operation")] {
        for resultat in [
            Comportements::depuis_yaml(texte),
            Comportements::depuis_yaml_j2(texte).map(|(c, _)| c),
        ] {
            match resultat {
                Err(ErreurComportements::Valeur { champ, .. }) => assert!(
                    champ.contains(fragment),
                    "le champ « {champ} » devrait nommer « {fragment} » ({texte:?})"
                ),
                autre => panic!("Valeur attendue pour {texte:?}, obtenu {autre:?}"),
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Coupure de session pendant un commit confirmé
// ---------------------------------------------------------------------------------------

/// Commit confirmé (avec ou sans `persist`) dont la connexion est coupée juste après son application.
async fn commit_confirme_coupe(persist: Option<&str>) -> SimTest {
    let t = SimTest::j2(avec_pannes(vec![panne(
        etape("commit", EtapeOperation::Applique),
        Effet::CouperConnexion,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = a.rpc(&commit_confirme(Some(60), persist)).await;
    assert!(est_coupure(&r), "connexion coupée attendue, obtenu {r:?}");
    t
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_session_coupee_commit_confirme_avec_persist() {
    // Confirmé par une autre session avec le bon jeton : le changement reste.
    let t = commit_confirme_coupe(Some("jeton")).await;
    assert_eq!(t.attendre_sessions(0).await, 0);
    assert_eq!(
        t.running(),
        paires(&[("e1", "1600")]),
        "persist : pas de retour à la coupure"
    );
    let attente = t.sim.confirmation_en_attente();
    assert_eq!(attente.and_then(|c| c.persist), Some("jeton".to_string()));
    let mut b = t.session().await;
    let r = ok(
        b.rpc("<commit><persist-id>jeton</persist-id></commit>")
            .await,
        "confirmation",
    );
    assert!(r.ok, "confirmation par persist-id : {}", r.brut);
    t.sim.avancer(secondes(1000));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;

    // Non confirmé : retour à l'expiration seulement.
    let t = commit_confirme_coupe(Some("jeton")).await;
    assert_eq!(t.attendre_sessions(0).await, 0);
    t.sim.avancer(secondes(59));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.sim.avancer(secondes(2));
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// exigence: RFC6241-8.4.1-MUST-4
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panne_session_coupee_commit_confirme_sans_persist() {
    let t = commit_confirme_coupe(None).await;
    // Fin de session : retour à l'état d'avant, sans avancer l'horloge.
    let attendu = initial();
    assert_eq!(t.running_apres(&attendu).await, attendu);
    assert!(t.sim.confirmation_en_attente().is_none());
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// Horloge manuelle
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn horloge_manuelle_avancer() {
    let t = SimTest::j2(Comportements::default()).await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = ok(
        a.rpc(&commit_confirme(Some(1), None)).await,
        "commit confirmé",
    );
    assert!(r.ok);
    // Le temps réel ne fait rien avancer.
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(
        t.running(),
        paires(&[("e1", "1600")]),
        "l'horloge manuelle ne doit pas suivre le temps réel"
    );
    assert!(t.sim.confirmation_en_attente().is_some());
    // `avancer` fait bouger le minuteur, vite.
    let debut = Instant::now();
    t.sim.avancer(Duration::from_millis(900));
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.sim.avancer(Duration::from_millis(200));
    assert_eq!(t.running(), initial());
    assert!(t.sim.confirmation_en_attente().is_none());
    assert!(debut.elapsed() < secondes(1), "avancer doit être immédiat");
    // Sans commit en attente, `avancer` ne change rien.
    t.sim.avancer(secondes(10_000));
    assert_eq!(t.running(), initial());
    assert_eq!(t.candidate(), initial());
    t.arreter().await;
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn particularite_ignorer_minuteur() {
    let t = SimTest::demarrer(|c| {
        c.horloge_manuelle = true;
        c.ignorer_minuteur = true;
    })
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(
        ok(
            a.rpc(&commit_confirme(Some(2), None)).await,
            "commit confirmé"
        )
        .ok
    );
    t.sim.avancer(secondes(1000));
    assert_eq!(
        t.running(),
        paires(&[("e1", "1600")]),
        "le minuteur ne doit jamais revenir"
    );
    assert!(t.sim.confirmation_en_attente().is_some());
    t.arreter().await;

    // Même réglage par les particularités YAML.
    let (c, p) = ok(
        Comportements::depuis_yaml_j2("particularites:\n  ignorer_minuteur: true\n"),
        "depuis_yaml_j2",
    );
    assert_eq!(c, Comportements::default());
    assert_eq!(p.ignorer_minuteur, Some(true));
    let mut config = ConfigSimulateur::nouvelle_j2(
        "sim-x",
        Authentification::MotDePasse {
            utilisateur: "u".into(),
            mot_de_passe: "m".into(),
        },
    );
    assert!(!config.ignorer_minuteur);
    p.appliquer(&mut config);
    assert!(config.ignorer_minuteur);
    assert!(
        config.avec_confirmed_commit && config.avec_validate,
        "les `None` ne changent rien"
    );
}

// exigence: BRIEF-BANC-2
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn particularite_confirmed_commit_desactivee() {
    let texte = "particularites:\n  avec_confirmed_commit: false\n  avec_validate: false\n";
    let (comportements, particularites) =
        ok(Comportements::depuis_yaml_j2(texte), "depuis_yaml_j2");
    assert_eq!(
        particularites,
        ParticularitesJ2 {
            avec_confirmed_commit: Some(false),
            avec_validate: Some(false),
            ignorer_minuteur: None,
        }
    );
    // `depuis_yaml` de J1 refuse toujours les clés J2.
    assert!(Comportements::depuis_yaml(texte).is_err());

    let t = SimTest::demarrer(|c| {
        c.horloge_manuelle = true;
        c.comportements = comportements;
        particularites.appliquer(c);
    })
    .await;
    let mut a = t.session().await;
    for cap in [CAP_CONFIRMED_11, CAP_VALIDATE_11] {
        assert!(
            !a.capacites_serveur().iter().any(|c| c == cap),
            "capacité annoncée malgré la particularité : {cap}"
        );
    }
    let r = ok(
        a.rpc("<validate><source><candidate/></source></validate>")
            .await,
        "validate",
    );
    assert!(
        !r.ok,
        "validate accepté malgré la particularité : {}",
        r.brut
    );
    assert_eq!(
        r.erreurs.iter().map(|e| e.tag).collect::<Vec<_>>(),
        vec![TagErreur::OperationNotSupported]
    );
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = ok(
        a.rpc(&commit_confirme(Some(30), None)).await,
        "commit confirmé",
    );
    assert!(!r.ok, "commit confirmé accepté malgré la particularité");
    assert_eq!(t.running(), initial());
    t.arreter().await;
}

// ---------------------------------------------------------------------------------------
// EtatPannes::sur_etape (unitaire)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[test]
fn sur_etape_distingue_operation_et_etape() {
    let mut e = EtatPannes::nouveau(&[panne(
        etape("commit", EtapeOperation::Applique),
        Effet::CouperConnexion,
        Repetition::Toujours,
    )]);
    assert_eq!(e.sur_etape("commit", EtapeOperation::Recu), None);
    assert_eq!(e.sur_etape("commit", EtapeOperation::AvantReponse), None);
    assert_eq!(e.sur_etape("edit-config", EtapeOperation::Applique), None);
    assert_eq!(
        e.sur_etape("commit", EtapeOperation::Applique),
        Some(Effet::CouperConnexion)
    );
    // `Toujours` : se répète.
    assert_eq!(
        e.sur_etape("commit", EtapeOperation::Applique),
        Some(Effet::CouperConnexion)
    );
}

// exigence: BRIEF-TEST-6
#[test]
fn sur_etape_une_fois_s_epuise() {
    let mut e = EtatPannes::nouveau(&[panne(
        etape("commit", EtapeOperation::Recu),
        Effet::Muet,
        Repetition::UneFois,
    )]);
    assert_eq!(
        e.sur_etape("commit", EtapeOperation::Recu),
        Some(Effet::Muet)
    );
    assert_eq!(e.sur_etape("commit", EtapeOperation::Recu), None);
}

// exigence: BRIEF-TEST-6
#[test]
fn sur_etape_ne_compte_pas_les_messages() {
    let mut e = EtatPannes::nouveau(&[
        panne(
            Declencheur::ApresMessages(1),
            Effet::Muet,
            Repetition::UneFois,
        ),
        panne(
            etape("commit", EtapeOperation::Recu),
            Effet::CouperConnexion,
            Repetition::Toujours,
        ),
    ]);
    // `sur_etape` ne déclenche que les pannes `Etape`, et ne fait pas avancer le compteur.
    assert_eq!(
        e.sur_etape("commit", EtapeOperation::Recu),
        Some(Effet::CouperConnexion)
    );
    assert_eq!(e.sur_etape("autre", EtapeOperation::Recu), None);
    // `sur_message` ne déclenche jamais une panne `Etape` : le premier message est normal,
    // le deuxième (`avant >= 1`) déclenche `ApresMessages(1)`.
    assert_eq!(e.sur_message("commit"), None);
    assert_eq!(e.sur_message("commit"), Some(Effet::Muet));
    assert_eq!(e.sur_message("commit"), None);
}

// exigence: BRIEF-TEST-6
#[test]
fn sur_etape_ignore_les_autres_declencheurs() {
    let mut e = EtatPannes::nouveau(&[
        panne(Declencheur::Toujours, Effet::Muet, Repetition::Toujours),
        panne(
            Declencheur::Operation("commit".into()),
            Effet::CouperConnexion,
            Repetition::Toujours,
        ),
        panne(
            Declencheur::ApresMessages(0),
            Effet::Muet,
            Repetition::Toujours,
        ),
    ]);
    assert_eq!(e.sur_etape("commit", EtapeOperation::Applique), None);
    assert_eq!(e.sur_etape("commit", EtapeOperation::Recu), None);
}

// ---------------------------------------------------------------------------------------
// Non-régression des déclencheurs de J0
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_regression_declencheurs_j0() {
    // `Operation` : une erreur injectée sur `commit`, `running` inchangé, puis normal.
    // Un déclencheur `Operation` ne se déclenche jamais à une étape (`sur_etape`).
    let mut etat = EtatPannes::nouveau(&[panne(
        Declencheur::Operation("commit".into()),
        Effet::Muet,
        Repetition::Toujours,
    )]);
    assert_eq!(etat.sur_etape("commit", EtapeOperation::Recu), None);
    assert_eq!(etat.sur_message("commit"), Some(Effet::Muet));
    let t = SimTest::j2(avec_pannes(vec![panne(
        Declencheur::Operation("commit".into()),
        Effet::ErreurRpc {
            tag: TagErreur::OperationFailed,
            message: "échec simulé".into(),
        },
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    let r = ok(a.commit().await, "premier commit");
    assert!(!r.ok);
    assert_eq!(
        r.erreurs.iter().map(|e| e.tag).collect::<Vec<_>>(),
        vec![TagErreur::OperationFailed]
    );
    assert_eq!(t.running(), initial());
    let r = ok(a.commit().await, "second commit");
    assert!(r.ok, "second commit : {}", r.brut);
    assert_eq!(t.running(), paires(&[("e1", "1600")]));
    t.arreter().await;

    // `ApresMessages(2)` : le troisième RPC reste sans réponse.
    let t = SimTest::j2(avec_pannes(vec![panne(
        Declencheur::ApresMessages(2),
        Effet::Muet,
        Repetition::UneFois,
    )]))
    .await;
    let mut a = t.session().await;
    assert!(editer_candidate(&mut a, "e1", 1600).await.ok);
    assert!(ok(a.get_config(Datastore::Running, None).await, "get-config").ok);
    let r = a.get_config(Datastore::Running, None).await;
    assert!(est_delai(&r), "le troisième RPC devait rester muet : {r:?}");
    t.arreter().await;

    // `ApresConnexions(1)` + `RefuserConnexion` : la deuxième connexion est refusée.
    let t = SimTest::j2(avec_pannes(vec![panne(
        Declencheur::ApresConnexions(1),
        Effet::RefuserConnexion,
        Repetition::UneFois,
    )]))
    .await;
    let _a = t.session().await;
    let params = ParametresConnexion {
        hote: "127.0.0.1".to_string(),
        port: t.sim.adresse().port(),
        utilisateur: t.utilisateur.clone(),
        secret: Secret::MotDePasse(t.mot_de_passe.clone()),
        cle_hote: PolitiqueCleHote::AccepterTout,
        delai: secondes(3),
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    };
    let refusee = borne(ClientNetconf::connecter(params)).await;
    assert!(
        refusee.is_err(),
        "la deuxième connexion devait être refusée"
    );
    t.arreter().await;
}
