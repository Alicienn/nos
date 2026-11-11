//! Tests d'acceptation (WP121T) de la lecture de la config d'un équipement (`sync-from`) : la copie
//! enregistrée est remplacée par ce que l'équipement renvoie, avec une version dans l'historique.
//!
//! Écrits contre les signatures et la documentation du contrat `contrats/nos-devices/` (WP105),
//! sans lire `src/` au-delà des signatures publiques. Là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir `agentwork/reports/wp121t.md`).
//!
//! Équipement d'en face : le simulateur de `nos-testkit` (SSH réel, local). La plupart des tests
//! ouvrent la session eux-mêmes et appellent `synchroniser_sur_session` (les identifiants sont
//! alors passés directement à `CibleSsh`). `synchroniser_depuis` lit ses identifiants dans
//! l'environnement ; l'édition 2024 interdit `set_var` sans `unsafe` (`unsafe_code = "forbid"`),
//! donc les tests qui l'appellent relancent le binaire de test sur un seul test (`--exact`) avec
//! des variables posées par `Command::env` (valeurs aléatoires tirées par le parent). Le parent
//! vérifie que l'enfant a réussi ; l'enfant porte les vraies assertions.
//!
//! Le simulateur ne sait pas renvoyer un XML mal formé : `synchro_reponse_illisible` utilise une
//! doublure de `SessionEquipement` (le contrat prévoit `synchroniser_sur_session` pour elles).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, Filtre, OptionsEdition,
    SessionEquipement,
};
use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_connect::schemas::CacheSchemas;
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::diff::diff;
use nos_devices::erreurs::ErreurEquipement;
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants, decoder_fiche};
use nos_devices::synchro::{
    RapportSynchro, charger_modeles, synchroniser_depuis, synchroniser_sur_session,
};
use nos_store::erreurs::ErreurStockage;
use nos_store::format::ChangementEnregistre;
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const NS: &str = "urn:nos:wp121t";
const NOM_PROFIL: &str = "profil-wp121t";
const VAR_UTILISATEUR: &str = "NOS_WP121T_UTILISATEUR";
const VAR_MOT_DE_PASSE: &str = "NOS_WP121T_MOT_DE_PASSE";
const VAR_ENFANT: &str = "NOS_WP121T_ENFANT";

const MODULE_YANG: &str = r#"module nos-wp121t {
  yang-version 1.1;
  namespace "urn:nos:wp121t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf mtu { type uint32; }
    }
  }
  container autre {
    leaf x { type string; }
  }
}
"#;

/// Profil de test : une seule racine lue (`conf`), le module `nos-wp121t` comme point de départ.
const PROFIL_YAML: &str = r#"nom: profil-wp121t
marque: test
modele: simulateur
famille: test
niveau_support: simulateur
reconnaissance:
  - "urn:ietf:params:netconf:base:1.0"
modules:
  source: get-schema
  depart: ["nos-wp121t"]
datastore_cible: running
filtres_lecture:
  - '<conf xmlns="urn:nos:wp121t"/>'
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`, tirée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

/// Dossier temporaire supprimé à la fin du test.
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Dossier {
        let chemin = std::env::temp_dir().join(aleatoire("nos-wp121t-sync-"));
        ok(std::fs::create_dir_all(&chemin), "création du dossier");
        Dossier(chemin)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Identifiants posés par le processus parent dans l'environnement de l'enfant.
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// Dans l'enfant : rend les identifiants posés par le parent. Dans le parent : relance le binaire
/// de test sur `test` seul, avec deux variables aléatoires, et rend la sortie de l'enfant.
fn dans_enfant(test: &str) -> Result<Identifiants, Output> {
    if std::env::var(VAR_ENFANT).as_deref() == Ok(test) {
        return Ok(Identifiants {
            utilisateur: ok(std::env::var(VAR_UTILISATEUR), "variable utilisateur"),
            mot_de_passe: ok(std::env::var(VAR_MOT_DE_PASSE), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let sortie = Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(VAR_ENFANT, test)
        .env(VAR_UTILISATEUR, aleatoire("u"))
        .env(VAR_MOT_DE_PASSE, aleatoire("mdp"))
        .output();
    Err(ok(sortie, "lancement du test enfant"))
}

/// L'enfant a réussi et a bien exécuté exactement un test (un filtre qui ne trouve rien échoue).
fn reussi(sortie: &Output) -> bool {
    sortie.status.success() && String::from_utf8_lossy(&sortie.stdout).contains("1 passed")
}

/// Texte de diagnostic d'un enfant.
fn texte(sortie: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    )
}

// ---------------------------------------------------------------------------------------
// Données de test
// ---------------------------------------------------------------------------------------

fn element(nom: &str) -> NoeudXml {
    NoeudXml::element(Some(NS), nom)
}

fn interface(nom: &str, mtu: u32) -> NoeudXml {
    element("interface")
        .avec_enfant(element("nom").avec_texte(nom))
        .avec_enfant(element("mtu").avec_texte(&mtu.to_string()))
}

/// `<conf>` avec un nom et les interfaces données.
fn conf(nom: &str, interfaces: &[(&str, u32)]) -> NoeudXml {
    let mut c = element("conf").avec_enfant(element("nom").avec_texte(nom));
    for (n, mtu) in interfaces {
        c = c.avec_enfant(interface(n, *mtu));
    }
    c
}

/// Élément `<data>` d'un simulateur.
fn data(enfants: Vec<NoeudXml>) -> NoeudXml {
    let mut d = NoeudXml::element(Some(NS_NETCONF_BASE), "data");
    for e in enfants {
        d = d.avec_enfant(e);
    }
    d
}

/// Config de départ : une dizaine de nœuds.
fn config_a() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", 1500),
            ("eth1", 1500),
            ("eth2", 9000),
            ("eth3", 1400),
        ],
    )])
}

/// Autre config : `eth0` modifiée, `eth1` disparue, `eth4` ajoutée.
fn config_b() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", 9000),
            ("eth2", 9000),
            ("eth3", 1400),
            ("eth4", 1200),
        ],
    )])
}

fn schema() -> Arc<ContexteYang> {
    schema_de(MODULE_YANG)
}

fn schema_de(texte: &str) -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), "chemin")
}

/// Ce que doit contenir la copie : les racines `conf` de la config du simulateur, décodées.
fn attendu(schema: &Arc<ContexteYang>, sim: &PoigneeSimulateur) -> ArbreDonnees {
    let racine = sim.config(Datastore::Running);
    let xml: String = racine
        .enfants
        .iter()
        .filter(|e| e.nom == "conf" && e.espace_noms.as_deref() == Some(NS))
        .map(|e| e.serialiser())
        .collect();
    if xml.is_empty() {
        return ArbreDonnees::nouveau(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &OptionsDecodage::default()),
        "décodage de la config du simulateur",
    )
}

/// Nombre de messages `get-schema` reçus par le simulateur.
fn nb_get_schema(sim: &PoigneeSimulateur) -> usize {
    sim.journal()
        .iter()
        .filter(|m| matches!(m.sens, Sens::Recu) && m.xml.contains("get-schema"))
        .count()
}

/// Fichiers d'un dossier, récursivement.
fn fichiers(dossier: &Path, sortie: &mut Vec<PathBuf>) {
    if let Ok(entrees) = std::fs::read_dir(dossier) {
        for entree in entrees.flatten() {
            let chemin = entree.path();
            if chemin.is_dir() {
                fichiers(&chemin, sortie);
            } else {
                sortie.push(chemin);
            }
        }
    }
}

/// Octets des racines `conf` de la config courante du simulateur (réponse d'un `get-config`).
fn octets_conf(banc: &Banc) -> Vec<u8> {
    let racine = banc.sim.config(Datastore::Running);
    racine
        .enfants
        .iter()
        .filter(|e| e.nom == "conf")
        .map(|e| e.serialiser())
        .collect::<String>()
        .into_bytes()
}

/// État observable du magasin pour `r1`.
#[derive(Debug, PartialEq)]
struct Etat {
    dernier: Option<NumeroCommit>,
    commits: usize,
    copie: Option<(NumeroCommit, ArbreDonnees)>,
}

/// Simulateur, magasin, inventaire à un équipement `r1` et profil de test.
struct Banc {
    sim: PoigneeSimulateur,
    magasin: Magasin,
    schema: Arc<ContexteYang>,
    profil: ProfilEquipement,
    utilisateur: String,
    mot_de_passe: String,
    horloge: AtomicU64,
}

impl Banc {
    /// Banc avec des identifiants aléatoires.
    async fn nouveau(config: NoeudXml) -> Banc {
        Banc::avec(config, aleatoire("u"), aleatoire("mdp")).await
    }

    /// Banc avec ces identifiants, `r1` déclaré dans l'inventaire.
    async fn avec(config: NoeudXml, utilisateur: String, mot_de_passe: String) -> Banc {
        let mut cfg = ConfigSimulateur::nouvelle(
            "sim-wp121t",
            AuthSim::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            },
        );
        cfg.config_initiale = Some(Arc::new(config));
        cfg.modules = vec![ModuleYang {
            nom: "nos-wp121t".to_owned(),
            revision: "2024-01-10".to_owned(),
            espace_noms: NS.to_owned(),
            texte: MODULE_YANG.to_owned(),
        }];
        let sim = ok(Simulateur::demarrer(cfg).await, "démarrage du simulateur");
        let magasin = ok(Magasin::en_memoire(), "magasin");
        let profil = ok(ProfilEquipement::depuis_yaml(PROFIL_YAML), "profil de test");
        let r1 = ok(
            Equipement::nouveau(
                "r1",
                "127.0.0.1",
                NOM_PROFIL,
                SourceIdentifiants::Environnement {
                    utilisateur: VAR_UTILISATEUR.to_owned(),
                    mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
                },
                &sim.empreinte_cle_hote(),
            ),
            "équipement",
        )
        .avec_port(sim.adresse().port());
        ok(
            Inventaire::sur(&magasin).ajouter(
                r1,
                &[NOM_PROFIL.to_owned()],
                "alice",
                Horodatage(1_700_000_000_000),
            ),
            "déclaration de r1",
        );
        Banc {
            sim,
            magasin,
            schema: schema(),
            profil,
            utilisateur,
            mot_de_passe,
            horloge: AtomicU64::new(1),
        }
    }

    fn id(&self) -> IdEquipement {
        ok(IdEquipement::nouveau("r1"), "identifiant")
    }

    fn horodatage(&self) -> Horodatage {
        Horodatage(1_700_000_000_000 + self.horloge.fetch_add(1, Ordering::Relaxed))
    }

    /// Fiche courante de `r1`.
    fn equipement(&self) -> Equipement {
        present(
            ok(
                Inventaire::sur(&self.magasin).obtenir(&self.id()),
                "obtenir r1",
            ),
            "r1",
        )
    }

    fn connecteur(&self) -> ConnecteurNetconf {
        ConnecteurNetconf::pour_profil(self.profil.clone())
    }

    fn cible(&self) -> CibleSsh {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
            VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
        );
        cible.port = self.sim.adresse().port();
        cible
    }

    async fn session(&self) -> ClientNetconf {
        ok(
            self.connecteur().ouvrir(&self.cible(), None).await,
            "ouverture de la session",
        )
    }

    /// Réglages calculés d'après le `<hello>` du simulateur.
    fn reglages(&self) -> ReglagesEffectifs {
        let capacites = ok(
            Capacites::depuis_uris(&self.sim.capacites()),
            "capacités du simulateur",
        );
        ok(self.profil.reglages_effectifs(&capacites), "réglages")
    }

    /// `sync-from` de `r1` sur une session ouverte ici, fermée ensuite.
    async fn synchroniser_avec(
        &self,
        schema: &Arc<ContexteYang>,
        auteur: &str,
    ) -> Result<RapportSynchro, Box<ErreurEquipement>> {
        let mut session = self.session().await;
        let resultat = synchroniser_sur_session(
            &mut session,
            &self.equipement(),
            None,
            schema,
            &self.magasin,
            auteur,
            self.horodatage(),
        )
        .await;
        let _ = session.fermer().await;
        resultat.map_err(Box::new)
    }

    async fn synchroniser(&self, auteur: &str) -> Result<RapportSynchro, Box<ErreurEquipement>> {
        self.synchroniser_avec(&self.schema, auteur).await
    }

    fn etat(&self) -> Etat {
        let id = self.id();
        Etat {
            dernier: ok(self.magasin.dernier_commit(), "dernier commit"),
            commits: ok(self.magasin.journal(&FiltreJournal::default()), "journal").len(),
            copie: ok(
                self.magasin.lire_config(&id, &self.schema),
                "lire la config",
            )
            .map(|c| (c.version, c.arbre)),
        }
    }

    fn copie(&self) -> Option<ArbreDonnees> {
        self.etat().copie.map(|(_, arbre)| arbre)
    }
}

/// Doublure de session : renvoie une réponse imposée au `get-config`.
struct Doublure<'a> {
    capacites: Capacites,
    reponse: Result<Vec<u8>, ErreurConnexion>,
    filtres: Arc<Mutex<Vec<Option<Filtre>>>>,
    /// Action exécutée au `get-config`, avant la réponse (écriture concurrente dans le magasin).
    pendant_lecture: Option<Box<dyn Fn() + Send + 'a>>,
}

impl Doublure<'_> {
    fn nouvelle(banc: &Banc, reponse: Result<Vec<u8>, ErreurConnexion>) -> Doublure<'static> {
        Doublure {
            pendant_lecture: None,
            capacites: ok(
                Capacites::depuis_uris(&banc.sim.capacites()),
                "capacités du simulateur",
            ),
            reponse,
            filtres: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl SessionEquipement for Doublure<'_> {
    fn capacites(&self) -> &Capacites {
        &self.capacites
    }

    fn est_utilisable(&self) -> bool {
        true
    }

    fn reglages(&self) -> Option<&ReglagesEffectifs> {
        None
    }

    async fn lire_config(
        &mut self,
        _source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        if let Some(action) = &self.pendant_lecture {
            action();
        }
        if let Ok(mut filtres) = self.filtres.lock() {
            filtres.push(filtre.cloned());
        }
        self.reponse.clone()
    }

    async fn lire_etat(&mut self, _filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn obtenir_schema(
        &mut self,
        _identifiant: &str,
        _version: Option<&str>,
        _format: &str,
    ) -> Result<String, ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn editer(
        &mut self,
        _cible: IdDatastore,
        _config: &[u8],
        _options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::SessionFermee)
    }

    async fn fermer(self) -> Result<(), ErreurConnexion> {
        Ok(())
    }
}

/// Nombre de `close-session` reçus par le simulateur.
fn nb_close_session(sim: &PoigneeSimulateur) -> usize {
    sim.journal()
        .iter()
        .filter(|m| matches!(m.sens, Sens::Recu) && m.xml.contains("close-session"))
        .count()
}

/// Attend que le simulateur ait reçu au moins `n` `close-session`.
async fn attendre_close_session(sim: &PoigneeSimulateur, n: usize) -> bool {
    for _ in 0..100 {
        if nb_close_session(sim) >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    nb_close_session(sim) >= n
}

/// Attend que le simulateur n'ait plus de session ouverte (la fermeture arrive de façon asynchrone).
async fn attendre_fermeture(sim: &PoigneeSimulateur) -> bool {
    for _ in 0..100 {
        if sim.sessions_ouvertes() == 0 {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    sim.sessions_ouvertes() == 0
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_lit_et_enregistre() {
    let banc = Banc::nouveau(config_a()).await;
    assert!(
        banc.copie().is_none(),
        "pas de copie avant la synchronisation"
    );

    let rapport = ok(banc.synchroniser("alice").await, "synchronisation");
    let attendu = attendu(&banc.schema, &banc.sim);
    assert!(!attendu.est_vide());
    assert!(!rapport.inchange, "première synchronisation : changée");
    assert!(rapport.version.is_some());
    assert_eq!(rapport.taille, attendu.taille());
    assert!(rapport.changements.crees >= 1);
    let copie = present(banc.copie(), "copie enregistrée");
    assert!(copie == attendu, "la copie égale la config du simulateur");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_remplace_la_copie() {
    let banc = Banc::nouveau(config_a()).await;
    ok(banc.synchroniser("alice").await, "première synchronisation");
    let a = present(banc.copie(), "copie A");
    assert!(
        a.obtenir(&chemin("/nos-wp121t:conf/interface[nom='eth1']"))
            .is_some(),
        "eth1 est dans la copie A"
    );

    // modifié hors de l'outil
    banc.sim.remplacer_config(Datastore::Running, config_b());
    let rapport = ok(banc.synchroniser("alice").await, "seconde synchronisation");
    let b = present(banc.copie(), "copie B");
    assert!(b == attendu(&banc.schema, &banc.sim), "copie = B");
    assert!(b != a);
    assert!(
        b.obtenir(&chemin("/nos-wp121t:conf/interface[nom='eth1']"))
            .is_none(),
        "le nœud présent seulement dans A a disparu (remplacement, pas fusion)"
    );
    assert!(
        b.obtenir(&chemin("/nos-wp121t:conf/interface[nom='eth4']"))
            .is_some()
    );
    assert!(!rapport.inchange);
    assert!(rapport.changements.supprimes >= 1);
    assert!(rapport.changements.crees >= 1);
    assert!(rapport.changements.modifies >= 1);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_racines_du_profil() {
    let autre = element("autre").avec_enfant(element("x").avec_texte("hors profil"));
    let banc = Banc::nouveau(data(vec![conf("routeur", &[("eth0", 1500)]), autre])).await;
    ok(banc.synchroniser("alice").await, "synchronisation");

    let recus: Vec<String> = banc
        .sim
        .journal()
        .into_iter()
        .filter(|m| matches!(m.sens, Sens::Recu) && m.xml.contains("get-config"))
        .map(|m| m.xml)
        .collect();
    assert_eq!(recus.len(), 1, "un seul get-config : {recus:?}");
    let requete = &recus[0];
    assert!(requete.contains("filter"), "le get-config porte un filtre");
    assert!(requete.contains("subtree"));
    assert!(
        requete.contains("<conf xmlns=\"urn:nos:wp121t\""),
        "filtre sur la racine du profil"
    );
    assert!(
        !requete.contains("autre"),
        "la racine hors profil n'est pas demandée"
    );

    let copie = present(banc.copie(), "copie");
    assert!(
        copie.obtenir(&chemin("/nos-wp121t:autre")).is_none(),
        "la copie ne contient que la racine du profil"
    );
    assert!(copie == attendu(&banc.schema, &banc.sim));
    assert!(copie.obtenir(&chemin("/nos-wp121t:conf/nom")).is_some());
}

// exigence: BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn synchro_cree_une_version() {
    let banc = Banc::nouveau(config_a()).await;
    let avant = banc.etat();
    let rapport = ok(banc.synchroniser("alice").await, "synchronisation");
    let apres = banc.etat();
    let numero = present(rapport.version, "version créée");

    assert_eq!(apres.commits, avant.commits + 1, "une version de plus");
    assert_eq!(apres.dernier, Some(numero));
    let filtre = FiltreJournal {
        equipement: Some(banc.id()),
        ..FiltreJournal::default()
    };
    let journal = ok(banc.magasin.journal(&filtre), "journal de r1");
    let derniere = &journal[0];
    assert_eq!(derniere.numero, numero, "la plus récente d'abord");
    assert_eq!(derniere.auteur, "alice");
    assert!(derniere.equipements.contains(&banc.id()));
    assert!(
        derniere.message.contains("sync-from"),
        "message : {}",
        derniere.message
    );

    // la fiche (capacités du <hello>) et la config sont écrites dans le même commit
    let detail = present(
        ok(banc.magasin.detail_commit(numero, &banc.schema), "détail"),
        "détail du commit",
    );
    let fiche = detail.changements.iter().find_map(|c| match c {
        ChangementEnregistre::Fiche { fiche: Some(f), .. } => Some(f.clone()),
        _ => None,
    });
    let a_config = detail
        .changements
        .iter()
        .any(|c| matches!(c, ChangementEnregistre::Config { .. }));
    assert!(a_config, "la config est dans le commit");
    let fiche = present(fiche, "la fiche est dans le même commit");
    assert!(!rapport.capacites.is_empty());
    let relue = ok(decoder_fiche(&banc.id(), &fiche), "décodage de la fiche");
    assert_eq!(relue.capacites, rapport.capacites);
    assert_eq!(banc.equipement().capacites, rapport.capacites);
}

// exigence: BRIEF-SIG-3, NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn synchro_identique_sans_version() {
    let banc = Banc::nouveau(config_a()).await;
    let premier = ok(banc.synchroniser("alice").await, "première synchronisation");
    assert!(!premier.inchange);
    let avant = banc.etat();

    let second = ok(banc.synchroniser("alice").await, "seconde synchronisation");
    assert!(second.inchange, "résultat « inchangé »");
    assert_eq!(second.version, None, "aucune version créée");
    assert_eq!(second.changements.crees, 0);
    assert_eq!(second.changements.supprimes, 0);
    assert_eq!(second.changements.modifies, 0);
    assert_eq!(second.changements.deplaces, 0);
    let apres = banc.etat();
    assert_eq!(apres.commits, avant.commits, "nombre de versions inchangé");
    assert!(apres == avant);
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn synchro_equipement_injoignable() {
    let ids = match dans_enfant("synchro_equipement_injoignable") {
        Ok(ids) => ids,
        Err(sortie) => {
            assert!(reussi(&sortie), "{}", texte(&sortie));
            return;
        }
    };
    let banc = Banc::avec(config_a(), ids.utilisateur, ids.mot_de_passe).await;
    ok(banc.synchroniser("alice").await, "synchronisation initiale");
    let avant = banc.etat();
    let Banc {
        sim,
        magasin,
        schema,
        profil,
        ..
    } = banc;
    let eq = present(
        ok(
            Inventaire::sur(&magasin).obtenir(&ok(IdEquipement::nouveau("r1"), "id")),
            "obtenir",
        ),
        "r1",
    );
    sim.arreter().await; // l'équipement ne répond plus

    let connecteur = ConnecteurNetconf::pour_profil(profil);
    let resultat = synchroniser_depuis(
        &connecteur,
        &eq,
        None,
        &schema,
        &magasin,
        "alice",
        Horodatage(1_800_000_000_000),
    )
    .await;
    match resultat {
        Err(ErreurEquipement::Connexion {
            equipement, source, ..
        }) => {
            assert_eq!(equipement.as_str(), "r1");
            assert!(
                matches!(source.cause(), ErreurConnexion::Reseau { .. }),
                "cause : {source:?}"
            );
            let message = ErreurEquipement::Connexion { equipement, source }.to_string();
            assert!(message.contains("r1"), "le message nomme r1 : {message}");
        }
        autre => panic!("Connexion attendue, reçu {autre:?}"),
    }
    let id = ok(IdEquipement::nouveau("r1"), "id");
    let apres = Etat {
        dernier: ok(magasin.dernier_commit(), "dernier"),
        commits: ok(magasin.journal(&FiltreJournal::default()), "journal").len(),
        copie: ok(magasin.lire_config(&id, &schema), "config").map(|c| (c.version, c.arbre)),
    };
    assert!(apres == avant, "copie et historique inchangés");
}

// exigence: BRIEF-TEST-3
#[tokio::test(flavor = "multi_thread")]
async fn synchro_reponse_illisible() {
    let banc = Banc::nouveau(config_a()).await;
    ok(banc.synchroniser("alice").await, "synchronisation initiale");
    let avant = banc.etat();
    let reglages = banc.reglages();

    // 1. le client rend un fragment qui n'est pas du XML bien formé (la balise `conf` est fermée
    //    par `nom`) : le décodage échoue, `Donnees`
    let illisible = format!("<conf xmlns=\"{NS}\"><nom>x</conf>").into_bytes();
    let mut doublure = Doublure::nouvelle(&banc, Ok(illisible));
    let resultat = synchroniser_sur_session(
        &mut doublure,
        &banc.equipement(),
        Some(&reglages),
        &banc.schema,
        &banc.magasin,
        "alice",
        banc.horodatage(),
    )
    .await;
    match resultat {
        Err(ErreurEquipement::Donnees { equipement, .. }) => {
            assert_eq!(equipement.as_str(), "r1");
        }
        autre => panic!("Donnees attendue, reçu {autre:?}"),
    }
    assert!(banc.etat() == avant, "rien n'est écrit (XML mal formé)");

    // 2. le client signale lui-même une réponse illisible ou une trame cassée : `Connexion`
    let cassees = [
        ErreurConnexion::XmlInvalide {
            raison: "réponse sans <data>".to_owned(),
        },
        ErreurConnexion::TrameInvalide {
            raison: "taille de morceau nulle".to_owned(),
        },
    ];
    for cassee in cassees {
        let mut doublure = Doublure::nouvelle(&banc, Err(cassee.clone()));
        let resultat = synchroniser_sur_session(
            &mut doublure,
            &banc.equipement(),
            Some(&reglages),
            &banc.schema,
            &banc.magasin,
            "alice",
            banc.horodatage(),
        )
        .await;
        match resultat {
            Err(ErreurEquipement::Connexion { equipement, .. }) => {
                assert_eq!(equipement.as_str(), "r1", "cause : {cassee:?}");
            }
            autre => panic!("Connexion attendue pour {cassee:?}, reçu {autre:?}"),
        }
        assert!(banc.etat() == avant, "rien n'est écrit ({cassee:?})");
    }
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_base_obsolete() {
    let banc = Banc::nouveau(config_a()).await;
    ok(banc.synchroniser("alice").await, "synchronisation initiale");
    let (version, copie) = present(banc.etat().copie, "copie");
    let id = banc.id();

    // une autre écriture modifie la copie pendant la lecture de l'équipement
    let ecrit = AtomicU64::new(0);
    let ecriture = || {
        let mut modifiee = copie.clone();
        ok(
            modifiee.definir_texte(&chemin("/nos-wp121t:conf/nom"), "modifie-ailleurs"),
            "modification concurrente",
        );
        let difference = ok(diff(&copie, &modifiee), "différence");
        let numero = ok(
            banc.magasin.valider_commit(NouveauCommit {
                auteur: "bob".to_owned(),
                message: "écriture concurrente".to_owned(),
                horodatage: banc.horodatage(),
                changements: vec![ChangementEquipement::Config {
                    equipement: id.clone(),
                    base: Some(version),
                    difference,
                }],
            }),
            "commit concurrent",
        );
        ecrit.store(numero.0, Ordering::SeqCst);
    };
    // l'équipement a changé : un commit est tenté, sur une base devenue périmée
    banc.sim.remplacer_config(Datastore::Running, config_b());
    let octets = octets_conf(&banc);
    let mut doublure = Doublure::nouvelle(&banc, Ok(octets));
    doublure.pendant_lecture = Some(Box::new(ecriture));
    let reglages = banc.reglages();
    let avant = banc.etat();
    let resultat = synchroniser_sur_session(
        &mut doublure,
        &banc.equipement(),
        Some(&reglages),
        &banc.schema,
        &banc.magasin,
        "alice",
        banc.horodatage(),
    )
    .await;
    drop(doublure);
    match resultat {
        Err(ErreurEquipement::Stockage {
            equipement, source, ..
        }) => {
            assert_eq!(equipement.as_str(), "r1");
            assert!(
                matches!(source, ErreurStockage::BaseObsolete { .. }),
                "source : {source:?}"
            );
        }
        autre => panic!("Stockage(BaseObsolete) attendue, reçu {autre:?}"),
    }
    // le seul commit en plus est celui de l'écriture concurrente
    let apres = banc.etat();
    let numero = ecrit.load(Ordering::SeqCst);
    assert!(numero > 0, "l'écriture concurrente a eu lieu");
    assert_eq!(apres.dernier, Some(NumeroCommit(numero)));
    assert_eq!(apres.commits, avant.commits + 1);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_schema_incompatible() {
    let banc = Banc::nouveau(config_a()).await;
    // la copie est écrite avec un autre jeu de modèles (une feuille de plus et une autre révision :
    // l'empreinte de nos-yang dépend du nom et de la révision des modules, pas de leur texte)
    let autre_texte = MODULE_YANG
        .replace(
            "leaf nom { type string; }\n    list interface",
            "leaf nom { type string; }\n    leaf extra { type string; }\n    list interface",
        )
        .replace("revision 2024-01-10 {", "revision 2024-01-11 {");
    assert_ne!(autre_texte, MODULE_YANG);
    let autre = schema_de(&autre_texte);
    assert!(autre.empreinte() != banc.schema.empreinte());
    let vide = ArbreDonnees::nouveau(Arc::clone(&autre));
    let mut plein = ArbreDonnees::nouveau(Arc::clone(&autre));
    ok(
        plein.definir_texte(&chemin("/nos-wp121t:conf/nom"), "ancien"),
        "arbre de l'autre schéma",
    );
    ok(
        banc.magasin.valider_commit(NouveauCommit {
            auteur: "bob".to_owned(),
            message: "copie d'un autre jeu de modèles".to_owned(),
            horodatage: banc.horodatage(),
            changements: vec![ChangementEquipement::Config {
                equipement: banc.id(),
                base: None,
                difference: ok(diff(&vide, &plein), "différence"),
            }],
        }),
        "commit",
    );
    let dernier = ok(banc.magasin.dernier_commit(), "dernier");
    let commits = ok(banc.magasin.journal(&FiltreJournal::default()), "journal").len();

    match banc.synchroniser("alice").await.map_err(|e| *e) {
        Err(ErreurEquipement::Stockage {
            equipement, source, ..
        }) => {
            assert_eq!(equipement.as_str(), "r1");
            assert!(
                matches!(source, ErreurStockage::SchemaIncompatible { .. }),
                "source : {source:?}"
            );
        }
        autre => panic!("Stockage(SchemaIncompatible) attendue, reçu {autre:?}"),
    }
    // refus : rien n'est converti ni remplacé
    assert_eq!(ok(banc.magasin.dernier_commit(), "dernier"), dernier);
    assert_eq!(
        ok(banc.magasin.journal(&FiltreJournal::default()), "journal").len(),
        commits
    );
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn synchro_coupure_en_cours_de_lecture() {
    let banc = Banc::nouveau(config_a()).await;
    ok(banc.synchroniser("alice").await, "synchronisation initiale");
    let avant = banc.etat();

    let coupure = ErreurConnexion::Reseau {
        hote: "127.0.0.1".to_owned(),
        message: "connexion réinitialisée".to_owned(),
    };
    let mut doublure = Doublure::nouvelle(&banc, Err(coupure));
    let reglages = banc.reglages();
    let resultat = synchroniser_sur_session(
        &mut doublure,
        &banc.equipement(),
        Some(&reglages),
        &banc.schema,
        &banc.magasin,
        "alice",
        banc.horodatage(),
    )
    .await;
    match resultat {
        Err(ErreurEquipement::Connexion {
            equipement, source, ..
        }) => {
            assert_eq!(equipement.as_str(), "r1");
            assert!(matches!(source.cause(), ErreurConnexion::Reseau { .. }));
        }
        autre => panic!("Connexion attendue, reçu {autre:?}"),
    }
    assert!(
        banc.etat() == avant,
        "dernier commit et copie inchangés après la coupure"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn synchro_noeud_hors_schema() {
    let banc = Banc::nouveau(config_a()).await;
    ok(banc.synchroniser("alice").await, "synchronisation initiale");
    let avant = banc.etat();

    let inconnu = element("inconnu").avec_texte("1");
    banc.sim.remplacer_config(
        Datastore::Running,
        data(vec![
            conf("routeur", &[("eth0", 1500)]).avec_enfant(inconnu),
        ]),
    );
    match banc.synchroniser("alice").await.map_err(|e| *e) {
        Err(ErreurEquipement::Donnees {
            equipement, source, ..
        }) => {
            assert_eq!(equipement.as_str(), "r1");
            let chemin = present(source.chemin(), "chemin de l'élément hors schéma");
            let derniere = present(chemin.derniere_etape(), "dernière étape");
            assert_eq!(derniere.nom, "inconnu", "chemin : {chemin}");
        }
        autre => panic!("Donnees attendue, reçu {autre:?}"),
    }
    assert!(banc.etat() == avant, "copie inchangée");
}

// exigence: NSO-DEVICE-SYNCFROM-02
#[tokio::test(flavor = "multi_thread")]
async fn synchro_equipement_inconnu() {
    let banc = Banc::nouveau(config_a()).await;
    let avant = banc.etat();
    let r9 = ok(
        Equipement::nouveau(
            "r9",
            "127.0.0.1",
            NOM_PROFIL,
            SourceIdentifiants::Environnement {
                utilisateur: VAR_UTILISATEUR.to_owned(),
                mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
            },
            &banc.sim.empreinte_cle_hote(),
        ),
        "r9",
    )
    .avec_port(banc.sim.adresse().port());

    let resultat = synchroniser_depuis(
        &banc.connecteur(),
        &r9,
        None,
        &banc.schema,
        &banc.magasin,
        "alice",
        banc.horodatage(),
    )
    .await;
    match resultat {
        Err(ErreurEquipement::EquipementInconnu { id }) => assert_eq!(id.as_str(), "r9"),
        autre => panic!("EquipementInconnu attendue, reçu {autre:?}"),
    }
    assert!(
        banc.sim.journal().is_empty(),
        "aucun message échangé : pas de connexion"
    );
    assert!(banc.etat() == avant);
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_grande_config() {
    let mut c = element("conf").avec_enfant(element("nom").avec_texte("grand"));
    for i in 0..12_500u32 {
        c = c.avec_enfant(interface(&format!("if{i}"), 1500 + i % 1000));
    }
    let donnees = data(vec![c]);
    let lignes = donnees.serialiser_indente().lines().count();
    assert!(lignes >= 50_000, "{lignes} lignes");
    let banc = Banc::nouveau(donnees).await;

    let debut = Instant::now();
    let rapport = ok(banc.synchroniser("alice").await, "synchronisation");
    println!(
        "synchro_grande_config : {lignes} lignes, {} nœuds, durée du rapport {:?}, durée mesurée {:?}",
        rapport.taille,
        rapport.duree,
        debut.elapsed()
    );
    let attendu = attendu(&banc.schema, &banc.sim);
    assert_eq!(rapport.taille, attendu.taille());
    let copie = present(banc.copie(), "copie");
    assert!(copie == attendu, "copie égale à la config du simulateur");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_premiere_connexion_charge_modeles() {
    let banc = Banc::nouveau(config_a()).await;
    let dossier = Dossier::nouveau();
    let repertoire = dossier.chemin().join("cache");
    let mut cache = ok(
        CacheSchemas::nouveau(repertoire.clone()),
        "cache de modèles",
    );
    let id = banc.id();

    let mut session = banc.session().await;
    let schema = ok(
        charger_modeles(&id, &mut session, &banc.profil, &mut cache).await,
        "chargement des modèles",
    );
    assert!(
        nb_get_schema(&banc.sim) >= 1,
        "les modèles sont téléchargés par get-schema"
    );
    let mut dans_le_cache = Vec::new();
    fichiers(&repertoire, &mut dans_le_cache);
    assert!(
        dans_le_cache
            .iter()
            .any(|f| f.to_string_lossy().contains("nos-wp121t")),
        "le module est dans le cache donné : {dans_le_cache:?}"
    );

    // la config est décodée avec ces modèles
    let rapport = ok(
        synchroniser_sur_session(
            &mut session,
            &banc.equipement(),
            None,
            &schema,
            &banc.magasin,
            "alice",
            banc.horodatage(),
        )
        .await,
        "synchronisation",
    );
    let _ = session.fermer().await;
    assert!(rapport.version.is_some());
    let stockee = present(
        ok(banc.magasin.lire_config(&id, &schema), "lire la config"),
        "copie",
    );
    assert!(stockee.arbre == attendu(&schema, &banc.sim));

    // cache plein : aucun nouveau get-schema, même schéma
    banc.sim.vider_journal();
    let mut session = banc.session().await;
    let schema2 = ok(
        charger_modeles(&id, &mut session, &banc.profil, &mut cache).await,
        "second chargement",
    );
    let _ = session.fermer().await;
    assert_eq!(
        nb_get_schema(&banc.sim),
        0,
        "cache plein : aucun get-schema"
    );
    assert!(schema2.empreinte() == schema.empreinte());
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_config_vide_premiere_fois() {
    let banc = Banc::nouveau(data(Vec::new())).await;
    assert!(banc.copie().is_none());

    let rapport = ok(banc.synchroniser("alice").await, "synchronisation");
    let numero = present(
        rapport.version,
        "un commit est écrit même pour une config vide",
    );
    assert!(!rapport.inchange);
    let (version, arbre) = present(banc.etat().copie, "lire_config rend Some");
    assert!(arbre.est_vide(), "arbre vide");
    assert_eq!(version, numero);
    let equipements = ok(banc.magasin.equipements(), "équipements");
    assert!(equipements.contains(&banc.id()));
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread")]
async fn synchro_config_lue_vide_copie_remplie() {
    let banc = Banc::nouveau(config_a()).await;
    ok(banc.synchroniser("alice").await, "première synchronisation");
    assert!(!present(banc.copie(), "copie A").est_vide());

    // la vérité de l'équipement prime : la copie est vidée, le journal garde l'ancienne
    banc.sim
        .remplacer_config(Datastore::Running, data(Vec::new()));
    let avant = banc.etat();
    let rapport = ok(banc.synchroniser("alice").await, "seconde synchronisation");
    assert!(!rapport.inchange);
    assert!(rapport.changements.supprimes >= 1);
    let apres = banc.etat();
    assert_eq!(apres.commits, avant.commits + 1);
    assert!(present(apres.copie, "copie vide").1.est_vide());
}

// exigence: NSO-DEVICE-SYNCFROM-01, BRIEF-SIG-3
#[tokio::test(flavor = "multi_thread")]
async fn synchro_capacites_seules_commit_de_fiche() {
    let banc = Banc::nouveau(config_a()).await;
    let premier = ok(banc.synchroniser("alice").await, "première synchronisation");
    let (version_copie, _) = present(banc.etat().copie, "copie");

    // la fiche garde d'autres capacités que celles du <hello>
    let autres = vec!["urn:ietf:params:netconf:base:1.0".to_owned()];
    assert_ne!(autres, premier.capacites);
    ok(
        Inventaire::sur(&banc.magasin).memoriser_capacites(
            &banc.id(),
            &autres,
            "alice",
            banc.horodatage(),
        ),
        "mémoriser",
    );
    let avant = banc.etat();

    let rapport = ok(banc.synchroniser("alice").await, "seconde synchronisation");
    assert!(rapport.inchange, "la config n'a pas changé");
    let numero = present(rapport.version, "commit de fiche seul");
    let apres = banc.etat();
    assert_eq!(apres.dernier, Some(numero));
    assert_eq!(apres.commits, avant.commits + 1);
    let (version_apres, arbre_apres) = present(apres.copie, "copie");
    assert_eq!(version_apres, version_copie, "la copie n'est pas réécrite");
    assert!(Some(&arbre_apres) == avant.copie.as_ref().map(|(_, a)| a));
    assert_eq!(banc.equipement().capacites, rapport.capacites);
}

// exigence: NSO-DEVICE-SYNCFROM-01, NSO-DEVICE-SYNCFROM-03
#[tokio::test(flavor = "multi_thread")]
async fn synchro_ferme_la_session() {
    let ids = match dans_enfant("synchro_ferme_la_session") {
        Ok(ids) => ids,
        Err(sortie) => {
            assert!(reussi(&sortie), "{}", texte(&sortie));
            return;
        }
    };
    let banc = Banc::avec(config_a(), ids.utilisateur, ids.mot_de_passe).await;

    // succès : la session est fermée après le commit
    let rapport = ok(
        synchroniser_depuis(
            &banc.connecteur(),
            &banc.equipement(),
            None,
            &banc.schema,
            &banc.magasin,
            "alice",
            banc.horodatage(),
        )
        .await,
        "synchronisation",
    );
    assert!(rapport.version.is_some());
    assert!(
        attendre_fermeture(&banc.sim).await,
        "session fermée après le succès"
    );
    assert!(
        attendre_close_session(&banc.sim, 1).await,
        "close-session reçu après le succès"
    );
    assert!(present(banc.copie(), "copie") == attendu(&banc.schema, &banc.sim));

    // erreur : la session est aussi fermée
    banc.sim.remplacer_config(
        Datastore::Running,
        data(vec![conf("routeur", &[]).avec_enfant(element("inconnu"))]),
    );
    let resultat = synchroniser_depuis(
        &banc.connecteur(),
        &banc.equipement(),
        None,
        &banc.schema,
        &banc.magasin,
        "alice",
        banc.horodatage(),
    )
    .await;
    assert!(resultat.is_err(), "élément hors schéma : erreur");
    assert!(
        attendre_fermeture(&banc.sim).await,
        "session fermée après l'erreur"
    );
    assert!(
        attendre_close_session(&banc.sim, 2).await,
        "close-session reçu après l'erreur"
    );
}
