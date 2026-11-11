//! Tests d'acceptation (WP216T) des transactions tout ou rien sur plusieurs équipements (contrat
//! J2, WP203) : déroulé normal, messages NETCONF de chaque type d'équipement, refus, validations,
//! conflits, options, retour en arrière, marqueurs de suivi par équipement.
//!
//! Écrits contre les signatures et la documentation du contrat (`nos-txn`, proposition
//! `WP203-contrat-j2-txn-devices.md`, §2 à §5 et §9), sans lire d'implémentation. Équipements d'en
//! face : le simulateur J2 de `nos-testkit` (SSH réel, local).
//!
//! Notes de conception des tests :
//!
//! - Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
//!   `set_var` sans `unsafe` : chaque test relance le binaire de test sur lui seul (`--exact`) avec des
//!   variables posées par `Command::env` ; le parent vérifie que l'enfant a réussi, l'enfant porte les
//!   vraies assertions.
//! - Le « journal » d'un équipement est la liste de ses messages reçus (`PoigneeSimulateur::journal`).
//! - Les minuteurs de commit confirmé des simulateurs sont sur l'horloge manuelle du simulateur ;
//!   l'horloge du serveur est celle du test (`Horloge`), strictement croissante.
//! - Ordre entre équipements : le connecteur du banc peut retenir la connexion d'un équipement
//!   jusqu'à ce qu'un autre ait fini sa préparation ; aucun test ne dépend d'un délai réel, sauf le
//!   délai de préparation (500 ms) des tests d'équipement muet.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, ObservateurEchanges, SessionEquipement,
};
use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::erreurs::GenreValidation;
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_depuis;
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{
    ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_testkit::sim_comportements::{Declencheur, Effet, EtapeOperation, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
    VersionCommitConfirme,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
use nos_txn::plan::{CibleModification, EmpreintePlan};
use nos_txn::suivi::{
    EtatTransaction, GenreMarque, IdTransaction, TransactionInachevee, analyser_message,
    cloturer_transactions_inachevees, message_de_commit, message_debut, transactions_inachevees,
};
use nos_txn::transaction::{
    CibleRetour, ContexteTransaction, FournisseurEquipement, GenreMarqueEquipement, Horloge,
    MarqueEquipement, ModeProtection, OptionsTransaction, PlanTransaction, RapportTransaction,
    ReglagesTransaction, ResultatTransaction, Transaction, VerificateurRetour,
    analyser_message_equipement, cible_du_message, message_cloture_equipement, message_debut_cible,
    message_echec_equipement, mode_protection, transactions_multiples_inachevees,
};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

#[allow(dead_code)]
const NS: &str = "urn:nos:wp216t";
#[allow(dead_code)]
const NOM_MODULE: &str = "nos-wp216t";
#[allow(dead_code)]
const VAR_UTILISATEUR: &str = "NOS_WP216T_UTILISATEUR";
#[allow(dead_code)]
const VAR_MOT_DE_PASSE: &str = "NOS_WP216T_MOT_DE_PASSE";
#[allow(dead_code)]
const VAR_ENFANT: &str = "NOS_WP216T_ENFANT";
#[allow(dead_code)]
const URI_ROLLBACK: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
#[allow(dead_code)]
const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp216t}conf/{urn:nos:wp216t}interface\n    cles: [nom]\n";
#[allow(dead_code)]
const DEPART_MS: u64 = 1_700_000_000_000;

#[allow(dead_code)]
const MODULE_YANG: &str = r#"module nos-wp216t {
  yang-version 1.1;
  namespace "urn:nos:wp216t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint32; }
    }
  }
  container sonde {
    presence "sonde active";
    leaf seuil { type uint32; mandatory true; }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

#[allow(dead_code)]
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

#[allow(dead_code)]
fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`.
#[allow(dead_code)]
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

/// Garde la valeur pour toute la durée du processus (test seulement : les poignées sont partagées
/// avec des tâches).
#[allow(dead_code)]
fn fuite<T>(valeur: T) -> &'static T {
    Box::leak(Box::new(valeur))
}

#[allow(dead_code)]
fn contient_octets(meule: &[u8], aiguille: &[u8]) -> bool {
    !aiguille.is_empty() && meule.windows(aiguille.len()).any(|f| f == aiguille)
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
#[allow(dead_code)]
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
/// `set_var` sans `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées
/// par `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie
/// qu'il a réussi, rend `None`.
#[allow(dead_code)]
fn parent_ou_enfant(test: &str) -> Option<Identifiants> {
    if std::env::var(VAR_ENFANT).as_deref() == Ok(test) {
        return Some(Identifiants {
            utilisateur: ok(std::env::var(VAR_UTILISATEUR), "variable utilisateur"),
            mot_de_passe: ok(std::env::var(VAR_MOT_DE_PASSE), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let sortie: Output = ok(
        Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_ENFANT, test)
            .env(VAR_UTILISATEUR, aleatoire("u"))
            .env(VAR_MOT_DE_PASSE, aleatoire("mdp"))
            .output(),
        "lancement du test enfant",
    );
    let texte = format!(
        "{}\n{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    );
    assert!(
        sortie.status.success() && String::from_utf8_lossy(&sortie.stdout).contains("1 passed"),
        "le test enfant {test} a échoué :\n{texte}"
    );
    None
}

// ---------------------------------------------------------------------------------------
// Données de test
// ---------------------------------------------------------------------------------------

#[allow(dead_code)]
fn element(nom: &str) -> NoeudXml {
    NoeudXml::element(Some(NS), nom)
}

#[allow(dead_code)]
fn interface(nom: &str, description: &str, mtu: u32) -> NoeudXml {
    element("interface")
        .avec_enfant(element("nom").avec_texte(nom))
        .avec_enfant(element("description").avec_texte(description))
        .avec_enfant(element("mtu").avec_texte(&mtu.to_string()))
}

#[allow(dead_code)]
fn conf(nom: &str, interfaces: &[(&str, &str, u32)]) -> NoeudXml {
    let mut c = element("conf").avec_enfant(element("nom").avec_texte(nom));
    for (n, d, m) in interfaces {
        c = c.avec_enfant(interface(n, d, *m));
    }
    c
}

#[allow(dead_code)]
fn data(enfants: Vec<NoeudXml>) -> NoeudXml {
    let mut d = NoeudXml::element(Some(NS_NETCONF_BASE), "data");
    for e in enfants {
        d = d.avec_enfant(e);
    }
    d
}

/// Config de départ de chaque équipement.
#[allow(dead_code)]
fn config_depart() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config avec les descriptions données pour `eth0` et `eth1`.
#[allow(dead_code)]
fn config_desc(eth0: &str, eth1: &str) -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", eth0, 1500), ("eth1", eth1, 1500)],
    )])
}

/// Config voulue : la description d'`eth0` change.
#[allow(dead_code)]
fn config_de(description: &str) -> NoeudXml {
    config_desc(description, "fibre")
}

#[allow(dead_code)]
fn schema() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

/// Arbre de données des racines `conf` d'un `<data>`.
#[allow(dead_code)]
fn arbre_de(schema: &Arc<ContexteYang>, racine: &NoeudXml) -> ArbreDonnees {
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
        "décodage de la config",
    )
}

// ---------------------------------------------------------------------------------------
// Horloge, fournisseur d'équipements, connecteur du banc
// ---------------------------------------------------------------------------------------

/// Horloge de test : chaque lecture avance d'une seconde (heures de commit strictement croissantes).
#[allow(dead_code)]
struct HorlogeTest(AtomicU64);

#[allow(dead_code)]
impl HorlogeTest {
    fn nouvelle() -> HorlogeTest {
        HorlogeTest(AtomicU64::new(DEPART_MS))
    }
}

#[allow(dead_code)]
impl Horloge for HorlogeTest {
    fn maintenant(&self) -> Horodatage {
        Horodatage(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Un seul module de test ; les réglages viennent du profil de chaque équipement et de ses
/// capacités mémorisées (pas de connexion).
#[allow(dead_code)]
struct FournisseurBanc {
    schema: Arc<ContexteYang>,
    profils: BTreeMap<String, ProfilEquipement>,
}

#[allow(dead_code)]
impl FournisseurEquipement for FournisseurBanc {
    fn schema(&self, _equipement: &Equipement) -> Result<Arc<ContexteYang>, ErreurTxn> {
        Ok(Arc::clone(&self.schema))
    }

    fn reglages(&self, equipement: &Equipement) -> Result<ReglagesEffectifs, ErreurTxn> {
        let profil = self.profils.get(&equipement.profil);
        let capacites = Capacites::depuis_uris(&equipement.capacites);
        match (profil, capacites) {
            (Some(p), Ok(c)) => {
                p.reglages_effectifs(&c)
                    .map_err(|_| ErreurTxn::EquipementNonSynchronise {
                        equipement: equipement.id.clone(),
                    })
            }
            _ => Err(ErreurTxn::EquipementNonSynchronise {
                equipement: equipement.id.clone(),
            }),
        }
    }
}

#[allow(dead_code)]
type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Attend (au plus 10 s) qu'une condition devienne vraie ; sert à imposer un ordre aux équipements
/// (par exemple « `r2` ne se connecte qu'une fois `r1` prêt »).
#[allow(dead_code)]
async fn attendre(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Rendez-vous de connexion : chaque connexion attend que toutes les autres soient arrivées. Une
/// préparation séquentielle ne passe jamais le rendez-vous.
#[allow(dead_code)]
struct Porte {
    attendu: usize,
    arrives: AtomicUsize,
    notification: tokio::sync::Notify,
}

#[allow(dead_code)]
impl Porte {
    async fn arriver(&self) -> Result<(), ErreurConnexion> {
        self.arrives.fetch_add(1, Ordering::SeqCst);
        self.notification.notify_waiters();
        let rendez_vous = async {
            loop {
                let notifie = self.notification.notified();
                if self.arrives.load(Ordering::SeqCst) >= self.attendu {
                    return;
                }
                notifie.await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), rendez_vous)
            .await
            .map_err(|_| ErreurConnexion::DelaiDepasse {
                operation: "rendez-vous de test".to_owned(),
                duree: Duration::from_secs(10),
            })
    }
}

/// Connecteur du banc : une session réelle (simulateur) par équipement, avec le profil de
/// l'équipement (choisi par le port), plus des commandes de test : compter les connexions, retenir
/// une connexion jusqu'à une condition, refuser les connexions (équipement injoignable), rendez-vous.
#[allow(dead_code)]
struct ConnecteurBanc {
    par_port: BTreeMap<u16, ConnecteurNetconf>,
    ouvertures: AtomicUsize,
    retenues: Mutex<BTreeMap<u16, Condition>>,
    budgets: Mutex<BTreeMap<u16, usize>>,
    porte: Mutex<Option<Arc<Porte>>>,
}

#[allow(dead_code)]
impl Connecteur for ConnecteurBanc {
    type Session = ClientNetconf;

    async fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<ClientNetconf, ErreurConnexion> {
        self.ouvertures.fetch_add(1, Ordering::SeqCst);
        let retenue = self
            .retenues
            .lock()
            .ok()
            .and_then(|g| g.get(&cible.port).cloned());
        if let Some(condition) = retenue {
            attendre(&condition).await;
        }
        let porte = self.porte.lock().ok().and_then(|g| g.clone());
        if let Some(porte) = porte {
            porte.arriver().await?;
        }
        let refuse = match self.budgets.lock() {
            Ok(mut budgets) => match budgets.get_mut(&cible.port) {
                Some(0) => true,
                Some(reste) => {
                    *reste -= 1;
                    false
                }
                None => false,
            },
            Err(_) => false,
        };
        if refuse {
            return Err(ErreurConnexion::Reseau {
                hote: cible.hote.clone(),
                message: "équipement injoignable (test)".to_owned(),
            });
        }
        match self.par_port.get(&cible.port) {
            Some(connecteur) => connecteur.ouvrir(cible, observateur).await,
            None => Err(ErreurConnexion::Reseau {
                hote: cible.hote.clone(),
                message: "port inconnu du banc".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Banc : simulateurs, magasin, inventaire
// ---------------------------------------------------------------------------------------

/// Les types d'équipement du contrat (§2.3) : A = `candidate` + commit confirmé 1.1 + `validate` ;
/// B = `candidate` sans commit confirmé ; C = `running` inscriptible seul.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(dead_code)]
enum Genre {
    A,
    ASansValidate,
    B,
    C,
}

#[allow(dead_code)]
impl Genre {
    fn profil(self) -> &'static str {
        match self {
            Genre::A | Genre::B => "p-candidate-valide",
            Genre::ASansValidate => "p-candidate",
            Genre::C => "p-running",
        }
    }
}

#[allow(dead_code)]
fn profil_yaml(nom: &str, cible: &str, valider: bool) -> String {
    format!(
        "nom: {nom}\nmarque: test\nmodele: simulateur\nfamille: test\nniveau_support: simulateur\n\
         reconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  depart: [\"{NOM_MODULE}\"]\n\
         datastore_cible: {cible}\nverrouiller: true\nvalider_avant_commit: {valider}\n\
         filtres_lecture:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         delais:\n  connexion_s: 10\n  reponse_s: 30\n"
    )
}

/// Un équipement simulé à créer.
#[allow(dead_code)]
struct Spec {
    nom: String,
    genre: Genre,
    pannes: Vec<Panne>,
    rollback: bool,
    synchroniser: bool,
}

#[allow(dead_code)]
impl Spec {
    fn nouveau(nom: &str, genre: Genre) -> Spec {
        Spec {
            nom: nom.to_owned(),
            genre,
            pannes: Vec::new(),
            rollback: false,
            synchroniser: true,
        }
    }

    fn avec_pannes(mut self, pannes: Vec<Panne>) -> Spec {
        self.pannes = pannes;
        self
    }

    fn avec_rollback(mut self) -> Spec {
        self.rollback = true;
        self
    }

    fn non_synchronise(mut self) -> Spec {
        self.synchroniser = false;
        self
    }
}

/// `r1`, `r2`... de type A.
#[allow(dead_code)]
fn specs_a(n: usize) -> Vec<Spec> {
    (1..=n)
        .map(|i| Spec::nouveau(&format!("r{i}"), Genre::A))
        .collect()
}

#[allow(dead_code)]
async fn demarrer_sim(ids: &Identifiants, spec: &Spec) -> PoigneeSimulateur {
    let mut cfg = ConfigSimulateur::nouvelle_j2(
        &format!("sim-{}", spec.nom),
        AuthSim::MotDePasse {
            utilisateur: ids.utilisateur.clone(),
            mot_de_passe: ids.mot_de_passe.clone(),
        },
    );
    cfg.config_initiale = Some(Arc::new(config_depart()));
    cfg.schema = ok(SchemaLeger::depuis_yaml(SCHEMA_LEGER), "schéma léger");
    cfg.modules = vec![ModuleYang {
        nom: NOM_MODULE.to_owned(),
        revision: "2024-01-10".to_owned(),
        espace_noms: NS.to_owned(),
        texte: MODULE_YANG.to_owned(),
    }];
    cfg.horloge_manuelle = true;
    match spec.genre {
        Genre::A => {}
        Genre::ASansValidate => cfg.avec_validate = false,
        Genre::B => {
            cfg.avec_confirmed_commit = false;
            cfg.version_commit_confirme = VersionCommitConfirme::Aucune;
        }
        Genre::C => {
            cfg.avec_candidate = false;
            cfg.avec_confirmed_commit = false;
            cfg.version_commit_confirme = VersionCommitConfirme::Aucune;
            cfg.avec_validate = false;
        }
    }
    if spec.rollback {
        cfg.capacites_supplementaires.push(URI_ROLLBACK.to_owned());
    }
    cfg.comportements.pannes = spec.pannes.clone();
    ok(Simulateur::demarrer(cfg).await, "démarrage du simulateur")
}

/// Une panne à une étape précise, une seule fois.
#[allow(dead_code)]
fn panne_etape(operation: &str, etape: EtapeOperation, effet: Effet) -> Panne {
    Panne {
        declencheur: Declencheur::Etape {
            operation: operation.to_owned(),
            etape,
        },
        effet,
        repetition: Repetition::UneFois,
    }
}

/// Consomme le premier `commit` reçu (le commit confirmé provisoire) sans rien changer : la panne
/// suivante sur `commit` vise donc la confirmation.
#[allow(dead_code)]
fn ignorer_premier_commit() -> Panne {
    panne_etape("commit", EtapeOperation::Recu, Effet::Delai(Duration::ZERO))
}

/// `<rpc-error>` à chaque occurrence de l'opération (une seule fois).
#[allow(dead_code)]
fn panne_erreur_rpc(operation: &str, tag: TagErreur) -> Panne {
    Panne {
        declencheur: Declencheur::Operation(operation.to_owned()),
        effet: Effet::ErreurRpc {
            tag,
            message: "refusé pour le test".to_owned(),
        },
        repetition: Repetition::UneFois,
    }
}

/// Le magasin vu du test : dernier numéro de commit et commits écrits depuis le début du banc.
#[allow(dead_code)]
struct Banc {
    sims: BTreeMap<String, PoigneeSimulateur>,
    magasin: Magasin,
    schema: Arc<ContexteYang>,
    ids: Identifiants,
    connecteur: ConnecteurBanc,
    fournisseur: FournisseurBanc,
    verrous: GestionnaireVerrous,
    horloge: HorlogeTest,
    base: NumeroCommit,
}

#[allow(dead_code)]
impl Banc {
    /// Démarre les simulateurs, déclare les équipements et synchronise ceux qui doivent l'être.
    async fn creer(ids: Identifiants, specs: Vec<Spec>) -> &'static Banc {
        let magasin = ok(Magasin::en_memoire(), "magasin");
        let schema = schema();
        let mut profils = BTreeMap::new();
        for (nom, cible, valider) in [
            ("p-candidate-valide", "candidate", true),
            ("p-candidate", "candidate", false),
            ("p-running", "running", false),
        ] {
            profils.insert(
                nom.to_owned(),
                ok(
                    ProfilEquipement::depuis_yaml(&profil_yaml(nom, cible, valider)),
                    "profil",
                ),
            );
        }
        let noms_profils: Vec<String> = profils.keys().cloned().collect();
        let mut sims = BTreeMap::new();
        let mut par_port = BTreeMap::new();
        let mut equipements = Vec::new();
        for spec in &specs {
            let sim = demarrer_sim(&ids, spec).await;
            let port = sim.adresse().port();
            if let Some(profil) = profils.get(spec.genre.profil()) {
                par_port.insert(port, ConnecteurNetconf::pour_profil(profil.clone()));
            }
            let eq = ok(
                Equipement::nouveau(
                    &spec.nom,
                    "127.0.0.1",
                    spec.genre.profil(),
                    SourceIdentifiants::Environnement {
                        utilisateur: VAR_UTILISATEUR.to_owned(),
                        mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
                    },
                    &sim.empreinte_cle_hote(),
                ),
                "équipement",
            )
            .avec_port(port);
            ok(
                Inventaire::sur(&magasin).ajouter(
                    eq,
                    &noms_profils,
                    "alice",
                    Horodatage(DEPART_MS),
                ),
                "déclaration de l'équipement",
            );
            equipements.push((spec.nom.clone(), spec.synchroniser));
            sims.insert(spec.nom.clone(), sim);
        }
        let connecteur = ConnecteurBanc {
            par_port,
            ouvertures: AtomicUsize::new(0),
            retenues: Mutex::new(BTreeMap::new()),
            budgets: Mutex::new(BTreeMap::new()),
            porte: Mutex::new(None),
        };
        for (i, (nom, synchroniser)) in equipements.iter().enumerate() {
            if !*synchroniser {
                continue;
            }
            let id = ok(IdEquipement::nouveau(nom), "identifiant");
            let eq = present(
                ok(
                    Inventaire::sur(&magasin).obtenir(&id),
                    "obtenir l'équipement",
                ),
                "équipement déclaré",
            );
            ok(
                synchroniser_depuis(
                    &connecteur,
                    &eq,
                    None,
                    &schema,
                    &magasin,
                    "alice",
                    Horodatage(DEPART_MS + 1 + i as u64),
                )
                .await,
                "synchronisation initiale",
            );
        }
        for sim in sims.values() {
            sim.vider_journal();
        }
        connecteur.ouvertures.store(0, Ordering::SeqCst);
        let base = present(
            ok(magasin.dernier_commit(), "dernier commit"),
            "au moins un commit",
        );
        fuite(Banc {
            sims,
            magasin,
            schema: Arc::clone(&schema),
            ids,
            connecteur,
            fournisseur: FournisseurBanc { schema, profils },
            verrous: GestionnaireVerrous::nouveau(),
            horloge: HorlogeTest::nouvelle(),
            base,
        })
    }

    fn id(&self, nom: &str) -> IdEquipement {
        ok(IdEquipement::nouveau(nom), "identifiant")
    }

    fn sim(&self, nom: &str) -> &PoigneeSimulateur {
        match self.sims.get(nom) {
            Some(s) => s,
            None => panic!("simulateur {nom} inconnu"),
        }
    }

    /// Contexte de transaction avec les réglages par défaut.
    fn ctx(&self) -> ContexteTransaction<'_, ConnecteurBanc> {
        ContexteTransaction::nouveau(
            &self.magasin,
            &self.connecteur,
            &self.verrous,
            &self.fournisseur,
            &self.horloge,
        )
    }

    fn ctx_avec(&self, reglages: ReglagesTransaction) -> ContexteTransaction<'_, ConnecteurBanc> {
        self.ctx().avec_reglages(reglages)
    }

    /// Contexte d'un « nouveau processus » sur le même magasin : verrous fins neufs.
    fn ctx_neuf(&'static self) -> ContexteTransaction<'static, ConnecteurBanc> {
        let verrous = fuite(GestionnaireVerrous::nouveau());
        ContexteTransaction::nouveau(
            &self.magasin,
            &self.connecteur,
            verrous,
            &self.fournisseur,
            &self.horloge,
        )
    }

    fn arbre(&self, racine: &NoeudXml) -> ArbreDonnees {
        arbre_de(&self.schema, racine)
    }

    /// Transaction qui change une description par équipement (config voulue complète).
    fn transaction(&self, voulues: &[(&str, NoeudXml)]) -> Transaction {
        let mut t = Transaction::nouvelle();
        for (nom, voulue) in voulues {
            ok(
                t.modifier(self.id(nom), CibleModification::Voulue(self.arbre(voulue))),
                "modifier",
            );
        }
        t
    }

    /// Config voulue invalide : la copie de l'équipement plus le conteneur `sonde` sans sa feuille
    /// obligatoire `seuil`.
    fn config_invalide(&self, nom: &str) -> ArbreDonnees {
        let mut arbre = self.copie(nom).arbre.clone();
        let chemin = ok(
            CheminDonnees::analyser("/nos-wp216t:sonde"),
            "chemin de la sonde",
        );
        ok(arbre.creer(&chemin), "création de la sonde");
        arbre
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::nouvelles("alice", "deploy 1")
    }

    fn copie(&self, nom: &str) -> ConfigStockee {
        present(
            ok(
                self.magasin.lire_config(&self.id(nom), &self.schema),
                "lire la copie",
            ),
            "copie",
        )
    }

    /// Config actuelle (`running`) de l'équipement simulé, décodée.
    fn running(&self, nom: &str) -> ArbreDonnees {
        arbre_de(&self.schema, &self.sim(nom).config(Datastore::Running))
    }

    fn depart(&self) -> ArbreDonnees {
        self.arbre(&config_depart())
    }

    fn dernier_commit(&self) -> Option<NumeroCommit> {
        ok(self.magasin.dernier_commit(), "dernier commit")
    }

    fn journal(&self) -> Vec<ResumeCommit> {
        ok(self.magasin.journal(&FiltreJournal::default()), "journal")
    }

    /// Commits écrits depuis le début du banc, du plus ancien au plus récent.
    fn commits(&self) -> Vec<ResumeCommit> {
        let mut commits: Vec<ResumeCommit> = self
            .journal()
            .into_iter()
            .filter(|c| c.numero > self.base)
            .collect();
        commits.reverse();
        commits
    }

    /// Commits de **configuration** écrits depuis le début du banc (ceux qui touchent un équipement ;
    /// les marqueurs n'en touchent aucun).
    fn commits_config(&self) -> Vec<ResumeCommit> {
        self.commits()
            .into_iter()
            .filter(|c| !c.equipements.is_empty())
            .collect()
    }

    fn ouvertures(&self) -> usize {
        self.connecteur.ouvertures.load(Ordering::SeqCst)
    }

    /// `true` si aucun simulateur n'a reçu le moindre message.
    fn aucun_message(&self) -> bool {
        self.sims.values().all(|s| s.journal().is_empty())
    }

    fn retenir(&self, nom: &str, condition: Condition) {
        let port = self.sim(nom).adresse().port();
        if let Ok(mut g) = self.connecteur.retenues.lock() {
            g.insert(port, condition);
        }
    }

    /// Autorise `n` connexions de plus vers l'équipement, puis les refuse (injoignable).
    fn limiter_connexions(&self, nom: &str, n: usize) {
        let port = self.sim(nom).adresse().port();
        if let Ok(mut g) = self.connecteur.budgets.lock() {
            g.insert(port, n);
        }
    }

    fn rendre_joignable(&self, nom: &str) {
        let port = self.sim(nom).adresse().port();
        if let Ok(mut g) = self.connecteur.budgets.lock() {
            g.remove(&port);
        }
    }

    fn installer_porte(&self, attendu: usize) {
        if let Ok(mut g) = self.connecteur.porte.lock() {
            *g = Some(Arc::new(Porte {
                attendu,
                arrives: AtomicUsize::new(0),
                notification: tokio::sync::Notify::new(),
            }));
        }
    }

    /// Condition « l'équipement a fini sa préparation » : deux `get-config` reçus (contrôle de
    /// synchro et relecture).
    fn condition_prepare(&'static self, nom: &str) -> Condition {
        let sim = self.sim(nom);
        Arc::new(move || {
            ops_de(sim)
                .iter()
                .filter(|o| o.as_str() == "get-config:running")
                .count()
                >= 2
        })
    }

    /// Condition « l'équipement a reçu cette opération » (nom de `nom_operation`).
    fn condition_recu(&'static self, nom: &str, operation: &'static str) -> Condition {
        let sim = self.sim(nom);
        Arc::new(move || ops_de(sim).iter().any(|o| o == operation))
    }

    /// Session ordinaire du client de test (sans passer par les compteurs du banc).
    async fn session(&self, nom: &str) -> ClientNetconf {
        let sim = self.sim(nom);
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.ids.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.ids.mot_de_passe.clone())),
            VerificationHote::Empreinte(sim.empreinte_cle_hote()),
        );
        cible.port = sim.adresse().port();
        match self.connecteur.par_port.get(&cible.port) {
            Some(connecteur) => ok(
                connecteur.ouvrir(&cible, None).await,
                "ouverture d'une session de test",
            ),
            None => panic!("port inconnu"),
        }
    }

    /// Un autre client peut verrouiller `candidate` de l'équipement (les verrous sont rendus) ;
    /// quelques essais, car la fermeture d'une session coupée se constate côté équipement.
    async fn autre_client_verrouille(&self, nom: &str) -> bool {
        for _ in 0..300 {
            let mut session = self.session(nom).await;
            let verrouille = session.verrouiller(IdDatastore::Candidate).await.is_ok();
            if verrouille {
                let _ = session.deverrouiller(IdDatastore::Candidate).await;
            }
            let _ = session.fermer().await;
            if verrouille {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        false
    }

    /// Commit sans changement (marqueur fabriqué à la main).
    fn marqueur(&self, message: &str) -> NumeroCommit {
        ok(
            self.magasin.valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message.to_owned(),
                horodatage: Horodatage(DEPART_MS + 500_000),
                changements: Vec::new(),
            }),
            "marqueur",
        )
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore : `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit` (simple),
/// `commit-confirme` (`<confirmed/>`), `commit-confirmation` (`<persist-id>`), `cancel-commit`,
/// `cancel-commit:persist-id`, `discard-changes`, `unlock:running`, `close-session`.
#[allow(dead_code)]
fn nom_operation(xml: &str) -> String {
    let Ok(racine) = NoeudXml::analyser(xml) else {
        return "illisible".to_owned();
    };
    if racine.nom == "hello" {
        return "hello".to_owned();
    }
    let Some(op) = racine.enfants.first() else {
        return racine.nom;
    };
    let a_enfant = |nom: &str| op.enfants.iter().any(|e| e.nom == nom);
    let datastore = |conteneur: &str| {
        op.enfants
            .iter()
            .find(|e| e.nom == conteneur)
            .and_then(|c| c.enfants.first())
            .map(|d| d.nom.clone())
            .unwrap_or_default()
    };
    match op.nom.as_str() {
        "lock" | "unlock" | "edit-config" => format!("{}:{}", op.nom, datastore("target")),
        "get-config" | "validate" => format!("{}:{}", op.nom, datastore("source")),
        "commit" if a_enfant("persist-id") => "commit-confirmation".to_owned(),
        "commit" if a_enfant("confirmed") => "commit-confirme".to_owned(),
        "cancel-commit" if a_enfant("persist-id") => "cancel-commit:persist-id".to_owned(),
        autre => autre.to_owned(),
    }
}

/// Opérations reçues par le simulateur, dans l'ordre (le `<hello>` en premier).
#[allow(dead_code)]
fn ops_de(sim: &PoigneeSimulateur) -> Vec<String> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu)
        .map(|m| nom_operation(&m.xml))
        .collect()
}

/// Opérations reçues avec le numéro de session.
#[allow(dead_code)]
fn ops_par_session(sim: &PoigneeSimulateur) -> Vec<(u32, String)> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu)
        .map(|m| (m.session_id, nom_operation(&m.xml)))
        .collect()
}

/// Texte d'un enfant direct de l'opération du premier message reçu qui porte ce nom d'opération.
#[allow(dead_code)]
fn texte_de(sim: &PoigneeSimulateur, operation: &str, enfant: &str) -> Option<String> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu && nom_operation(&m.xml) == operation)
        .find_map(|m| {
            let racine = NoeudXml::analyser(&m.xml).ok()?;
            let op = racine.enfants.first()?;
            let e = op.enfants.iter().find(|e| e.nom == enfant)?;
            Some(e.texte.clone().unwrap_or_default())
        })
}

/// Octets du premier message reçu qui porte ce nom d'opération.
#[allow(dead_code)]
fn octets_de(sim: &PoigneeSimulateur, operation: &str) -> Option<Vec<u8>> {
    sim.journal()
        .into_iter()
        .find(|m| m.sens == Sens::Recu && nom_operation(&m.xml) == operation)
        .map(|m| m.octets)
}

#[allow(dead_code)]
fn en_chaines(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat §2.3) : 13 messages avec `validate`, 12 sans.
#[allow(dead_code)]
fn ops_type_a(validate: bool) -> Vec<String> {
    let mut ops = en_chaines(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
    ]);
    if validate {
        ops.push("validate:candidate".to_owned());
    }
    ops.extend(en_chaines(&[
        "commit-confirme",
        "get-config:running",
        "commit-confirmation",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ]));
    ops
}

/// Journal complet d'un équipement de type B : 12 messages avec `validate`, 11 sans.
#[allow(dead_code)]
fn ops_type_b(validate: bool) -> Vec<String> {
    let mut ops = en_chaines(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
    ]);
    if validate {
        ops.push("validate:candidate".to_owned());
    }
    ops.extend(en_chaines(&[
        "commit",
        "get-config:running",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ]));
    ops
}

/// Journal complet d'un équipement de type C : 7 messages.
#[allow(dead_code)]
fn ops_type_c() -> Vec<String> {
    en_chaines(&[
        "hello",
        "lock:running",
        "get-config:running",
        "edit-config:running",
        "get-config:running",
        "unlock:running",
        "close-session",
    ])
}

/// L'équipement a été défait comme l'exige le contrat (§2.6) : s'il a reçu un commit confirmé
/// provisoire, un `cancel-commit` avec `persist-id` ; s'il a reçu une édition sans commit, un
/// `discard-changes` après elle ; dans tous les cas la dernière session rend ses verrous
/// (`unlock:running` puis `unlock:candidate`, puis `close-session`).
#[allow(dead_code)]
fn verifier_defait(nom: &str, ops: &[String]) {
    let position = |cible: &str| ops.iter().position(|o| o == cible);
    if let Some(i) = position("commit-confirme") {
        assert!(
            ops.iter().skip(i).any(|o| o == "cancel-commit:persist-id"),
            "{nom} : commit confirmé sans cancel-commit après lui : {ops:?}"
        );
    } else if let Some(i) = position("edit-config:candidate") {
        assert!(
            ops.iter().skip(i).any(|o| o == "discard-changes"),
            "{nom} : édition de candidate sans discard-changes après elle : {ops:?}"
        );
    }
    assert!(
        ops.ends_with(&en_chaines(&[
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ])),
        "{nom} : les verrous ne sont pas rendus à la fin : {ops:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Marqueurs du magasin
// ---------------------------------------------------------------------------------------

/// Un marqueur de suivi lu dans l'historique.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
enum Marque {
    Debut {
        id: IdTransaction,
        equipement: String,
    },
    Succes {
        id: IdTransaction,
    },
    EchecEquipement {
        id: IdTransaction,
        equipement: String,
        effet: String,
    },
    ClotureEquipement {
        id: IdTransaction,
        equipement: String,
        raison: String,
    },
    EchecGlobal {
        id: IdTransaction,
        effet: String,
    },
    ClotureGlobale {
        id: IdTransaction,
        raison: String,
    },
}

#[allow(dead_code)]
fn marque_de(message: &str) -> Option<Marque> {
    if let Some(m) = analyser_message_equipement(message) {
        return Some(match m.genre {
            GenreMarqueEquipement::Echec { effet } => Marque::EchecEquipement {
                id: m.id,
                equipement: m.equipement.as_str().to_owned(),
                effet,
            },
            GenreMarqueEquipement::Cloture { raison } => Marque::ClotureEquipement {
                id: m.id,
                equipement: m.equipement.as_str().to_owned(),
                raison,
            },
        });
    }
    analyser_message(message).map(|m| match m.genre {
        GenreMarque::Debut { equipement, .. } => Marque::Debut {
            id: m.id,
            equipement,
        },
        GenreMarque::Succes => Marque::Succes { id: m.id },
        GenreMarque::Echec { effet } => Marque::EchecGlobal { id: m.id, effet },
        GenreMarque::Cloture { raison } => Marque::ClotureGlobale { id: m.id, raison },
    })
}

#[allow(dead_code)]
impl Banc {
    /// Marqueurs écrits depuis le début du banc, du plus ancien au plus récent.
    fn marques(&self) -> Vec<Marque> {
        self.commits()
            .iter()
            .filter_map(|c| marque_de(&c.message))
            .collect()
    }

    /// Lignes de vie à résoudre (par transaction et par équipement).
    fn inachevees(&self) -> Vec<TransactionInachevee> {
        ok(
            transactions_multiples_inachevees(&self.magasin),
            "transactions inachevées",
        )
    }

    /// Équipements à résoudre, triés.
    fn noms_inacheves(&self) -> Vec<String> {
        let mut noms: Vec<String> = self
            .inachevees()
            .iter()
            .map(|t| t.equipement.as_str().to_owned())
            .collect();
        noms.sort();
        noms.dedup();
        noms
    }

    /// Chaque équipement du plan a un seul marqueur de début.
    fn debuts_de(&self, id: IdTransaction) -> Vec<String> {
        let mut noms: Vec<String> = self
            .marques()
            .into_iter()
            .filter_map(|m| match m {
                Marque::Debut { id: i, equipement } if i == id => Some(equipement),
                _ => None,
            })
            .collect();
        noms.sort();
        noms
    }

    /// Marqueurs de fin par équipement (échec ou clôture) de la transaction.
    fn fins_de(&self, id: IdTransaction) -> Vec<Marque> {
        self.marques()
            .into_iter()
            .filter(|m| match m {
                Marque::EchecEquipement { id: i, .. } | Marque::ClotureEquipement { id: i, .. } => {
                    *i == id
                }
                _ => false,
            })
            .collect()
    }
}

/// Tous les marqueurs de début sont clos « échec (effet inchange) » (un par équipement donné).
#[allow(dead_code)]
fn assert_fins_inchange(banc: &Banc, id: IdTransaction, noms: &[&str]) {
    let fins = banc.fins_de(id);
    for nom in noms {
        assert!(
            fins.iter().any(|m| matches!(m,
                Marque::EchecEquipement { equipement, effet, .. }
                    if equipement == nom && effet == "inchange")),
            "{nom} : fin « échec (effet inchange) » absente : {fins:?}"
        );
    }
    assert!(banc.inachevees().is_empty(), "plus rien à résoudre");
}

/// État final d'une transaction qui a échoué proprement : tous les équipements et toutes les copies
/// sont à leur config de départ, le magasin n'a aucun commit de configuration de plus.
#[allow(dead_code)]
fn assert_tout_a_la_copie(banc: &Banc, noms: &[&str]) {
    for nom in noms {
        assert!(
            banc.running(nom) == banc.depart(),
            "{nom} : l'équipement n'est pas revenu à sa config de départ"
        );
        assert!(
            banc.copie(nom).arbre == banc.depart(),
            "{nom} : la copie a changé"
        );
    }
    assert!(
        banc.commits_config().is_empty(),
        "aucun commit de configuration attendu : {:?}",
        banc.commits_config()
    );
}

/// Le couple (erreur, étape) d'un `EchecEquipement`.
#[allow(dead_code)]
fn echec_equipement(e: &ErreurTxn) -> (&IdEquipement, &str) {
    match e {
        ErreurTxn::EchecEquipement {
            equipement, etape, ..
        } => (equipement, etape.as_str()),
        autre => panic!("EchecEquipement attendue, obtenu {autre:?}"),
    }
}

/// L'application doit échouer : rend l'erreur.
#[allow(dead_code)]
fn echec(resultat: Result<RapportTransaction, ErreurTxn>) -> ErreurTxn {
    match resultat {
        Err(e) => e,
        Ok(rapport) => panic!("un échec était attendu, reçu {rapport:?}"),
    }
}

/// L'application doit réussir : rend le rapport.
#[allow(dead_code)]
fn reussi(resultat: Result<RapportTransaction, ErreurTxn>) -> RapportTransaction {
    match resultat {
        Ok(rapport) => rapport,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
    }
}

#[allow(dead_code)]
fn version_de(rapport: &RapportTransaction) -> NumeroCommit {
    match &rapport.resultat {
        ResultatTransaction::Appliquee { version } => *version,
        autre => panic!("Appliquee attendue, obtenu {autre:?}"),
    }
}

#[allow(dead_code)]
fn noms_de(ids: &[IdEquipement]) -> Vec<String> {
    ids.iter().map(|i| i.as_str().to_owned()).collect()
}

// ---------------------------------------------------------------------------------------
// Capture des spans et des événements `tracing`
// ---------------------------------------------------------------------------------------

/// Un span vu par la capture.
#[derive(Clone, Debug)]
#[allow(dead_code)]
struct SpanVu {
    nom: String,
    parent: Option<u64>,
    champs: BTreeMap<String, String>,
}

/// Un événement vu par la capture ; `portee` : spans qui le contiennent, du plus proche à la racine.
#[derive(Clone, Debug)]
#[allow(dead_code)]
struct EvenementVu {
    niveau: tracing::Level,
    cible: String,
    champs: BTreeMap<String, String>,
    portee: Vec<u64>,
}

#[derive(Default)]
#[allow(dead_code)]
struct EtatCapture {
    spans: Mutex<BTreeMap<u64, SpanVu>>,
    evenements: Mutex<Vec<EvenementVu>>,
}

#[allow(dead_code)]
impl EtatCapture {
    fn evenements(&self) -> Vec<EvenementVu> {
        self.evenements
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }

    fn spans(&self) -> BTreeMap<u64, SpanVu> {
        self.spans.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

#[allow(dead_code)]
struct Visiteur<'a>(&'a mut BTreeMap<String, String>);

#[allow(dead_code)]
impl tracing::field::Visit for Visiteur<'_> {
    fn record_debug(&mut self, champ: &tracing::field::Field, valeur: &dyn std::fmt::Debug) {
        self.0
            .insert(champ.name().to_owned(), format!("{valeur:?}"));
    }

    fn record_str(&mut self, champ: &tracing::field::Field, valeur: &str) {
        self.0.insert(champ.name().to_owned(), valeur.to_owned());
    }
}

#[allow(dead_code)]
struct CaptureLayer(Arc<EtatCapture>);

#[allow(dead_code)]
impl<S> tracing_subscriber::Layer<S> for CaptureLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_new_span(
        &self,
        attributs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut champs = BTreeMap::new();
        attributs.record(&mut Visiteur(&mut champs));
        let parent = ctx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.id().into_u64());
        if let Ok(mut spans) = self.0.spans.lock() {
            spans.insert(
                id.into_u64(),
                SpanVu {
                    nom: attributs.metadata().name().to_owned(),
                    parent,
                    champs,
                },
            );
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        valeurs: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Ok(mut spans) = self.0.spans.lock()
            && let Some(span) = spans.get_mut(&id.into_u64())
        {
            valeurs.record(&mut Visiteur(&mut span.champs));
        }
    }

    fn on_event(
        &self,
        evenement: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut champs = BTreeMap::new();
        evenement.record(&mut Visiteur(&mut champs));
        let portee: Vec<u64> = ctx
            .event_scope(evenement)
            .map(|s| s.map(|sp| sp.id().into_u64()).collect())
            .unwrap_or_default();
        if let Ok(mut evenements) = self.0.evenements.lock() {
            evenements.push(EvenementVu {
                niveau: *evenement.metadata().level(),
                cible: evenement.metadata().target().to_owned(),
                champs,
                portee,
            });
        }
    }
}

/// Installe la capture pour le fil courant (les tests utilisent le moteur à un seul fil) ; elle
/// s'arrête quand la garde est détruite.
#[allow(dead_code)]
fn installer_capture() -> (Arc<EtatCapture>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let etat = Arc::new(EtatCapture::default());
    let abonne = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&etat)));
    (etat, tracing::subscriber::set_default(abonne))
}

// ---------------------------------------------------------------------------------------
// Transactions concurrentes et pannes engendrées
// ---------------------------------------------------------------------------------------

/// Lance en même temps une transaction par ensemble d'équipements (indices dans `noms`) ; la
/// transaction `k` met la description d'`eth0` à `t<k>`. Les plans sont tous calculés avant le
/// lancement. Rend, pour chaque transaction, son identifiant et son issue.
#[allow(dead_code)]
async fn lancer_concurrentes(
    banc: &'static Banc,
    noms: &[String],
    ensembles: &[Vec<usize>],
) -> Vec<(IdTransaction, Result<RapportTransaction, ErreurTxn>)> {
    let mut preparees = Vec::new();
    for (k, ensemble) in ensembles.iter().enumerate() {
        let voulue = config_de(&format!("t{k}"));
        let voulues: Vec<(&str, NoeudXml)> = ensemble
            .iter()
            .filter_map(|i| noms.get(*i))
            .map(|n| (n.as_str(), voulue.clone()))
            .collect();
        let txn = banc.transaction(&voulues);
        let options = banc.options();
        let plan = ok(txn.planifier(&banc.ctx(), &options), "plan concurrent");
        preparees.push((txn, plan, options));
    }
    let ids: Vec<IdTransaction> = preparees.iter().map(|(t, _, _)| t.id()).collect();
    let local = tokio::task::LocalSet::new();
    let sorties = local
        .run_until(async move {
            let mut ensemble_taches = tokio::task::JoinSet::new();
            for (k, (txn, plan, options)) in preparees.into_iter().enumerate() {
                ensemble_taches.spawn_local(async move {
                    let ctx = banc.ctx();
                    (k, txn.appliquer(&ctx, &plan, &options).await)
                });
            }
            let mut sorties = Vec::new();
            while let Some(fin) = ensemble_taches.join_next().await {
                sorties.push(ok(fin, "tâche de transaction"));
            }
            sorties
        })
        .await;
    let mut tries: Vec<(usize, Result<RapportTransaction, ErreurTxn>)> = sorties;
    tries.sort_by_key(|(k, _)| *k);
    tries
        .into_iter()
        .map(|(k, r)| {
            (
                ids.get(k).copied().unwrap_or_else(IdTransaction::nouveau),
                r,
            )
        })
        .collect()
}

/// Vérifie l'état final après des transactions concurrentes : chaque transaction a réussi ou a
/// échoué proprement (`ConflitTransaction`, `VerrouNonObtenu`) ; la config finale de chaque
/// équipement est celle de la dernière transaction réussie qui le touche (dans l'ordre des commits
/// du magasin) ; une seule version de config par succès ; rien de mélangé ; rien à résoudre ; verrous
/// rendus.
#[allow(dead_code)]
fn verifier_concurrentes(
    banc: &Banc,
    noms: &[String],
    ensembles: &[Vec<usize>],
    resultats: &[(IdTransaction, Result<RapportTransaction, ErreurTxn>)],
) -> Result<(), String> {
    let commits = banc.commits_config();
    let mut succes: Vec<(usize, NumeroCommit)> = Vec::new();
    for (k, (_, resultat)) in resultats.iter().enumerate() {
        match resultat {
            Ok(rapport) => match &rapport.resultat {
                ResultatTransaction::Appliquee { version } => succes.push((k, *version)),
                autre => return Err(format!("transaction {k} : résultat inattendu {autre:?}")),
            },
            Err(ErreurTxn::ConflitTransaction { .. } | ErreurTxn::VerrouNonObtenu { .. }) => {}
            Err(autre) => return Err(format!("transaction {k} : échec impropre {autre:?}")),
        }
    }
    if commits.len() != succes.len() {
        return Err(format!(
            "{} commit(s) de config pour {} succès",
            commits.len(),
            succes.len()
        ));
    }
    for (k, version) in &succes {
        let attendus: Vec<String> = ensembles
            .get(*k)
            .map(|e| e.iter().filter_map(|i| noms.get(*i).cloned()).collect())
            .unwrap_or_default();
        let Some(commit) = commits.iter().find(|c| c.numero == *version) else {
            return Err(format!("transaction {k} : commit {version:?} absent"));
        };
        let mut touches = noms_de(&commit.equipements);
        touches.sort();
        let mut attendus = attendus;
        attendus.sort();
        if touches != attendus {
            return Err(format!(
                "transaction {k} : le commit touche {touches:?}, attendu {attendus:?}"
            ));
        }
    }
    for (i, nom) in noms.iter().enumerate() {
        // dernière transaction réussie (dans l'ordre des commits) qui touche l'équipement
        let derniere = succes
            .iter()
            .filter(|(k, _)| ensembles.get(*k).is_some_and(|e| e.contains(&i)))
            .max_by_key(|(_, v)| *v)
            .map(|(k, _)| *k);
        let attendue = match derniere {
            Some(k) => banc.arbre(&config_de(&format!("t{k}"))),
            None => banc.depart(),
        };
        if banc.running(nom) != attendue {
            return Err(format!("{nom} : config de l'équipement mélangée"));
        }
        if banc.copie(nom).arbre != attendue {
            return Err(format!("{nom} : la copie diffère de l'équipement"));
        }
    }
    if !banc.verrous.etat().est_vide() {
        return Err("verrous fins non rendus".to_owned());
    }
    if !banc.inachevees().is_empty() {
        return Err("une transaction reste à résoudre".to_owned());
    }
    Ok(())
}

/// Les pannes engendrées : numéro 0 à 11. Rend les pannes de l'équipement visé, si la panne rend
/// l'équipement injoignable ensuite (`irrecuperable`), si l'équipement se tait (`muet`).
#[allow(dead_code)]
fn pannes_de(choix: usize) -> (Vec<Panne>, bool, bool) {
    let coupure = |operation: &str, etape: EtapeOperation| {
        panne_etape(operation, etape, Effet::CouperConnexion)
    };
    match choix % 12 {
        0 => (Vec::new(), false, false),
        1 => (
            vec![panne_erreur_rpc("lock", TagErreur::LockDenied)],
            false,
            false,
        ),
        2 => (
            vec![panne_erreur_rpc("edit-config", TagErreur::InvalidValue)],
            false,
            false,
        ),
        3 => (
            vec![panne_erreur_rpc("validate", TagErreur::InvalidValue)],
            false,
            false,
        ),
        4 => (
            vec![panne_erreur_rpc("commit", TagErreur::OperationFailed)],
            false,
            false,
        ),
        5 => (vec![coupure("lock", EtapeOperation::Recu)], false, false),
        6 => (
            vec![coupure("edit-config", EtapeOperation::Applique)],
            false,
            false,
        ),
        7 => (
            vec![coupure("commit", EtapeOperation::Applique)],
            false,
            false,
        ),
        8 => (
            vec![
                ignorer_premier_commit(),
                coupure("commit", EtapeOperation::Recu),
            ],
            false,
            false,
        ),
        9 => (
            vec![
                ignorer_premier_commit(),
                coupure("commit", EtapeOperation::Applique),
            ],
            false,
            false,
        ),
        10 => (
            vec![panne_etape("lock", EtapeOperation::Applique, Effet::Muet)],
            false,
            true,
        ),
        _ => (
            vec![coupure("commit", EtapeOperation::Applique)],
            true,
            false,
        ),
    }
}

/// Ce qu'une transaction à `n` équipements de type A (`r1`...) avec la panne `choix` sur l'équipement
/// d'indice `k % n` a laissé derrière elle.
#[allow(dead_code)]
struct Issue {
    banc: &'static Banc,
    noms: Vec<String>,
    visee: String,
    resultat: Result<RapportTransaction, ErreurTxn>,
}

#[allow(dead_code)]
async fn executer_defaut(ids: Identifiants, n: usize, choix: usize, k: usize) -> Issue {
    let (pannes, irrecuperable, muet) = pannes_de(choix);
    let noms: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
    let visee = noms.get(k % n).cloned().unwrap_or_default();
    let specs: Vec<Spec> = noms
        .iter()
        .map(|nom| {
            let spec = Spec::nouveau(nom, Genre::A);
            if *nom == visee {
                spec.avec_pannes(pannes.clone())
            } else {
                spec
            }
        })
        .collect();
    let banc = Banc::creer(ids, specs).await;
    if irrecuperable {
        banc.limiter_connexions(&visee, 1);
    }
    let voulues: Vec<(&str, NoeudXml)> = noms
        .iter()
        .map(|nom| (nom.as_str(), config_de(&format!("nouvelle-{nom}"))))
        .collect();
    let txn = banc.transaction(&voulues);
    let mut reglages = ReglagesTransaction::default();
    if muet {
        reglages.delai_preparation = Duration::from_millis(300);
    }
    let ctx = banc.ctx_avec(reglages);
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let resultat = txn.appliquer(&ctx, &plan, &options).await;
    Issue {
        banc,
        noms,
        visee,
        resultat,
    }
}

/// Invariant T1 : tout ou rien (`AbandonIncomplet` seulement si la panne a rendu l'équipement
/// injoignable).
#[allow(dead_code)]
fn verifier_tout_ou_rien(issue: &Issue, choix: usize) -> Result<(), String> {
    let banc = issue.banc;
    let commits = banc.commits_config();
    match &issue.resultat {
        Ok(_) => {
            if commits.len() != 1 {
                return Err(format!(
                    "{} commit(s) de config au lieu d'un",
                    commits.len()
                ));
            }
            for nom in &issue.noms {
                let voulue = banc.arbre(&config_de(&format!("nouvelle-{nom}")));
                if banc.running(nom) != voulue {
                    return Err(format!("{nom} : pas la config voulue"));
                }
                if banc.copie(nom).arbre != voulue {
                    return Err(format!("{nom} : la copie n'est pas la config voulue"));
                }
            }
            let touches = commits.first().map(|c| noms_de(&c.equipements));
            let mut touches = touches.unwrap_or_default();
            touches.sort();
            if touches != issue.noms {
                return Err(format!("le commit touche {touches:?}"));
            }
            Ok(())
        }
        Err(ErreurTxn::AbandonIncomplet { equipements, .. }) => {
            if choix % 12 != 11 {
                return Err(
                    "AbandonIncomplet alors que la reprise de connexion était possible".to_owned(),
                );
            }
            let liste = noms_de(equipements);
            if !liste.contains(&issue.visee) {
                return Err(format!("AbandonIncomplet ne liste pas {}", issue.visee));
            }
            if !commits.is_empty() {
                return Err("commit de config malgré l'abandon".to_owned());
            }
            for nom in issue.noms.iter().filter(|n| !liste.contains(n)) {
                if banc.running(nom) != banc.depart() || banc.copie(nom).arbre != banc.depart() {
                    return Err(format!("{nom} : non listé mais pas revenu à la copie"));
                }
            }
            Ok(())
        }
        Err(_) => {
            if !commits.is_empty() {
                return Err("commit de config malgré l'échec".to_owned());
            }
            for nom in &issue.noms {
                if banc.running(nom) != banc.depart() {
                    return Err(format!("{nom} : pas revenu à sa config de départ"));
                }
                if banc.copie(nom).arbre != banc.depart() {
                    return Err(format!("{nom} : la copie a changé"));
                }
            }
            Ok(())
        }
    }
}

// ---------------------------------------------------------------------------------------
// Aides propres à ces tests
// ---------------------------------------------------------------------------------------

/// Transaction `t1` sur `r1` et `r2` planifiée, puis une autre transaction change `r1` (branche
/// `eth0`) et se termine : `t1` est périmée. Rend `t1`, son plan et la version de base de `r1`.
async fn preparer_conflit(banc: &'static Banc) -> (Transaction, PlanTransaction, NumeroCommit) {
    let ctx = banc.ctx();
    let options = banc.options();
    let t1 = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let plan1 = ok(t1.planifier(&ctx, &options), "plan de t1");
    let base = present(plan1.plan_de(&banc.id("r1")), "plan de r1")
        .plan
        .version_base;
    let t2 = banc.transaction(&[("r1", config_de("autre"))]);
    let plan2 = ok(t2.planifier(&ctx, &options), "plan de t2");
    reussi(t2.appliquer(&ctx, &plan2, &options).await);
    (t1, plan1, base)
}

/// Écrit un commit sans changement dans un magasin.
fn ecrire_marqueur(magasin: &Magasin, message: &str, rang: u64) {
    ok(
        magasin.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: message.to_owned(),
            horodatage: Horodatage(DEPART_MS + rang),
            changements: Vec::new(),
        }),
        "marqueur",
    );
}

fn empreinte_de(octet: u8) -> EmpreintePlan {
    EmpreintePlan::depuis_octets([octet; 32])
}

/// Début de J2 pour `equipement` dans la transaction `id`.
fn debut_j2(id: IdTransaction, equipement: &str) -> String {
    message_debut_cible(
        id,
        &ok(IdEquipement::nouveau(equipement), "identifiant"),
        &empreinte_de(1),
        &empreinte_de(2),
    )
}

/// Vérificateur de retour du test : note les appels et si les verrous fins étaient tenus.
struct VerificateurTest<'a> {
    verrous: &'a GestionnaireVerrous,
    appels: AtomicUsize,
    verrous_tenus: Mutex<Vec<bool>>,
    refuser: bool,
    /// Cible recalculée rendue (config trouvée plus le retour).
    recalculee: ArbreDonnees,
    /// Version trouvée sous les verrous.
    version_trouvee: NumeroCommit,
}

impl VerificateurRetour for VerificateurTest<'_> {
    fn verifier_fraicheur(&self, retours: &[CibleRetour]) -> Result<Vec<CibleRetour>, ErreurTxn> {
        self.appels.fetch_add(1, Ordering::SeqCst);
        let etat = self.verrous.etat();
        let tenus = retours
            .iter()
            .all(|r| etat.detenteurs.contains_key(&r.equipement));
        if let Ok(mut v) = self.verrous_tenus.lock() {
            v.push(tenus);
        }
        match (self.refuser, retours.first()) {
            (true, Some(r)) => Err(ErreurTxn::ConflitTransaction {
                equipement: r.equipement.clone(),
                base: r.base,
                actuelle: Some(NumeroCommit(r.base.0 + 1)),
                branches: Vec::new(),
            }),
            // comme WP202 : `base` = version trouvée, `cible` = config trouvée plus le retour
            _ => Ok(retours
                .iter()
                .map(|r| CibleRetour {
                    equipement: r.equipement.clone(),
                    cible: self.recalculee.clone(),
                    base: self.version_trouvee,
                })
                .collect()),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Déroulé normal
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01, RFC6241-8.3.4.1-MUST-2, RFC6241-7.5-MUST-1, BRIEF-SIG-1
#[tokio::test]
async fn txn_deux_equipements_ordre_des_messages() {
    let Some(ids) = parent_ou_enfant("txn_deux_equipements_ordre_des_messages") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);

    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    assert_eq!(noms_de(&rapport.equipements), ["r1", "r2"]);
    let jeton = format!("nos-{}", txn.id());
    for nom in ["r1", "r2"] {
        let sim = banc.sim(nom);
        // le journal de chaque équipement suit l'ordre du contrat, le même pour tous
        assert_eq!(ops_de(sim), ops_type_a(true), "{nom} : messages reçus");
        // le contenu d'edit-config est le natif du plan de cet équipement
        let natif = present(plan.plan_de(&banc.id(nom)), "plan de l'équipement")
            .plan
            .natif()
            .to_vec();
        let edit = present(octets_de(sim, "edit-config:candidate"), "edit-config");
        assert!(contient_octets(&edit, &natif), "{nom} : natif du plan");
        // jeton persist et délai de décision du commit confirmé provisoire
        assert_eq!(
            texte_de(sim, "commit-confirme", "persist"),
            Some(jeton.clone())
        );
        assert_eq!(
            texte_de(sim, "commit-confirme", "confirm-timeout"),
            Some(plan.delai_decision.as_secs().to_string())
        );
        assert_eq!(
            texte_de(sim, "commit-confirmation", "persist-id"),
            Some(jeton.clone())
        );
    }
    let natif1 = present(plan.plan_de(&banc.id("r1")), "plan r1")
        .plan
        .natif();
    let natif2 = present(plan.plan_de(&banc.id("r2")), "plan r2")
        .plan
        .natif();
    assert_ne!(
        natif1, natif2,
        "les deux équipements ont des changements propres"
    );
}

// exigence: BRIEF-SIG-3, NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_un_seul_commit_de_config_pour_tous() {
    let Some(ids) = parent_ou_enfant("txn_un_seul_commit_de_config_pour_tous") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let avant = present(banc.dernier_commit(), "dernier commit");
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    let version = version_de(&rapport);

    // un seul commit de config, qui touche r1 et r2 ; sa version est le numéro rendu
    let commits = banc.commits_config();
    assert_eq!(commits.len(), 1, "un seul commit de config : {commits:?}");
    let commit = &commits[0];
    assert_eq!(commit.numero, version);
    let mut touches = noms_de(&commit.equipements);
    touches.sort();
    assert_eq!(touches, ["r1", "r2"]);
    // N marqueurs de début, puis le commit final : version = n + N + 1
    assert_eq!(version, NumeroCommit(avant.0 + 3));
    assert!(
        commit
            .message
            .ends_with(&format!("transaction {}", txn.id())),
        "message du commit : {}",
        commit.message
    );
    // les copies sont égales à la relecture des équipements
    for nom in ["r1", "r2"] {
        assert!(
            banc.copie(nom).arbre == banc.running(nom),
            "{nom} : copie = relecture"
        );
        assert_eq!(banc.copie(nom).version, version);
    }
    // un marqueur de début par équipement, aucune fin par équipement, un seul succès
    assert_eq!(banc.debuts_de(txn.id()), ["r1", "r2"]);
    assert!(banc.fins_de(txn.id()).is_empty());
    let succes = banc
        .marques()
        .into_iter()
        .filter(|m| matches!(m, Marque::Succes { id } if *id == txn.id()))
        .count();
    assert_eq!(succes, 1);
    assert!(banc.inachevees().is_empty());
}

// exigence: RFC6241-8.4.1-MUST-1, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn txn_sans_validate_pas_de_validate() {
    let Some(ids) = parent_ou_enfant("txn_sans_validate_pas_de_validate") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::ASansValidate),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    reussi(txn.appliquer(&ctx, &plan, &options).await);
    let ops1 = ops_de(banc.sim("r1"));
    let ops2 = ops_de(banc.sim("r2"));
    assert_eq!(
        ops1.iter().filter(|o| *o == "validate:candidate").count(),
        1
    );
    assert!(!ops2.iter().any(|o| o.starts_with("validate")), "{ops2:?}");
    assert_eq!(ops1, ops_type_a(true));
    assert_eq!(ops2, ops_type_a(false));
}

// exigence: NSO-TXN-CONFIRME-04
#[tokio::test]
async fn txn_candidate_sans_commit_confirme() {
    let Some(ids) = parent_ou_enfant("txn_candidate_sans_commit_confirme") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![Spec::nouveau("r1", Genre::B), Spec::nouveau("r2", Genre::A)],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert_eq!(
        present(plan.plan_de(&banc.id("r1")), "plan r1")
            .sequence
            .mode,
        ModeProtection::CandidateSimple
    );
    reussi(txn.appliquer(&ctx, &plan, &options).await);
    // commit simple, sans persist ni confirmation ; relecture après le commit
    assert_eq!(ops_de(banc.sim("r1")), ops_type_b(true));
    assert_eq!(ops_de(banc.sim("r2")), ops_type_a(true));
    assert!(banc.sim("r1").confirmation_en_attente().is_none());
    assert!(banc.running("r1") == banc.arbre(&config_de("nouvelle-r1")));
    assert!(banc.running("r2") == banc.arbre(&config_de("nouvelle-r2")));
}

// exigence: NSO-TXN-CONFIRME-04, NSO-TXN-ATOMIQUE-06
#[tokio::test]
async fn txn_running_seul_restauration() {
    let Some(ids) = parent_ou_enfant("txn_running_seul_restauration") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_erreur_rpc(
                "edit-config",
                TagErreur::InvalidValue,
            )]),
            Spec::nouveau("r3", Genre::C),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r3 prêt : r3 a donc édité running quand r2 échoue
    banc.retenir("r2", banc.condition_prepare("r3"));
    let txn = banc.transaction(&[
        ("r2", config_de("nouvelle-r2")),
        ("r3", config_de("nouvelle-r3")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert_eq!(
        present(plan.plan_de(&banc.id("r3")), "plan r3")
            .sequence
            .mode,
        ModeProtection::RunningSeul
    );
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    assert_eq!(echec_equipement(&e).0.as_str(), "r2");

    // r3 : edit-config direct sur running, relecture, puis le plan inverse (edit-config sur running)
    let ops3 = ops_de(banc.sim("r3"));
    let editions = ops3
        .iter()
        .filter(|o| o.as_str() == "edit-config:running")
        .count();
    assert_eq!(editions, 2, "édition directe puis plan inverse : {ops3:?}");
    assert!(ops3.ends_with(&en_chaines(&["unlock:running", "close-session"])));
    assert!(
        banc.running("r3") == banc.depart(),
        "r3 est revenu à la copie"
    );
    assert!(banc.running("r2") == banc.depart());
    assert!(banc.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Refus et pannes simples
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-VALIDATION-01, RFC7950-8.3.3-MUST-1
#[tokio::test]
async fn txn_validation_locale_refusee_rien_envoye() {
    let Some(ids) = parent_ou_enfant("txn_validation_locale_refusee_rien_envoye") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let avant = banc.dernier_commit();
    let mut txn = Transaction::nouvelle();
    ok(
        txn.modifier(
            banc.id("r1"),
            CibleModification::Voulue(banc.arbre(&config_de("nouvelle-r1"))),
        ),
        "modifier r1",
    );
    ok(
        txn.modifier(
            banc.id("r2"),
            CibleModification::Voulue(banc.config_invalide("r2")),
        ),
        "modifier r2",
    );
    let e = match txn.planifier(&banc.ctx(), &banc.options()) {
        Err(e) => e,
        Ok(plan) => panic!("la planification devait échouer : {plan:?}"),
    };
    match &e {
        ErreurTxn::ValidationRefuseeEquipement {
            equipement,
            rapport,
        } => {
            assert_eq!(equipement.as_str(), "r2", "l'erreur nomme l'équipement");
            assert!(
            rapport.erreurs.iter().any(|x| x.chemin.to_string().contains("sonde")
                && matches!(&x.genre, GenreValidation::ObligatoireManquant { nom } if nom == "seuil")),
            "le rapport nomme le chemin et la règle : {rapport:?}"
            );
        }
        autre => panic!("ValidationRefuseeEquipement attendue, obtenu {autre:?}"),
    }
    // aucun équipement n'a reçu de message (pas même <hello>), aucun commit (pas même un marqueur)
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert_eq!(banc.dernier_commit(), avant);
    assert!(banc.commits().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-21, NSO-TXN-ATOMIQUE-06, RFC6241-7.6-MUST-1
#[tokio::test]
async fn txn_refus_edit_config_deuxieme_equipement() {
    let Some(ids) = parent_ou_enfant("txn_refus_edit_config_deuxieme_equipement") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_erreur_rpc(
                "edit-config",
                TagErreur::InvalidValue,
            )]),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r1 prêt (commit provisoire fait) : r1 doit donc être défait
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);

    // le rapport donne l'error-tag, l'équipement et l'étape
    let (equipement, etape) = echec_equipement(&e);
    assert_eq!(equipement.as_str(), "r2");
    assert_eq!(etape, "envoi");
    assert_eq!(e.etiquette_rpc(), Some("invalid-value"));
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);

    // r1 avait commité : cancel-commit avec le persist-id, relecture, puis ses verrous
    let ops1 = ops_de(banc.sim("r1"));
    assert_eq!(
        ops1[..9],
        ops_type_a(true)[..9],
        "préparation complète de r1"
    );
    assert_eq!(
        ops1[9..],
        en_chaines(&[
            "cancel-commit:persist-id",
            "get-config:running",
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ]),
        "{ops1:?}"
    );
    assert_eq!(
        texte_de(banc.sim("r1"), "cancel-commit:persist-id", "persist-id"),
        Some(format!("nos-{}", txn.id()))
    );
    // r2 : édition refusée, donc discard-changes puis unlock
    let ops2 = ops_de(banc.sim("r2"));
    assert_eq!(ops2[5], "edit-config:candidate");
    assert_eq!(
        ops2[6..],
        en_chaines(&[
            "discard-changes",
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ]),
        "{ops2:?}"
    );
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
}

// exigence: RFC6241-7.5-MUST-1, NSO-TXN-VERROU-05
#[tokio::test]
async fn txn_verrou_netconf_refuse() {
    let Some(ids) = parent_ou_enfant("txn_verrou_netconf_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    // une autre session tient le verrou de candidate de r2
    let mut autre = banc.session("r2").await;
    ok(
        autre.verrouiller(IdDatastore::Candidate).await,
        "verrou du client de test",
    );
    banc.sim("r2").vider_journal();
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    let (equipement, etape) = echec_equipement(&e);
    assert_eq!(equipement.as_str(), "r2");
    assert_eq!(etape, "verrou");
    assert_eq!(e.etiquette_rpc(), Some("lock-denied"));
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
    // r1 est défait, r2 n'a rien reçu d'autre que le verrou refusé
    verifier_defait("r1", &ops_de(banc.sim("r1")));
    assert!(
        !ops_de(banc.sim("r2"))
            .iter()
            .any(|o| o.starts_with("edit-config"))
    );
    assert!(banc.running("r1") == banc.depart());
    assert!(banc.running("r2") == banc.depart());
    assert!(banc.commits_config().is_empty());
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
    let _ = autre.deverrouiller(IdDatastore::Candidate).await;
    let _ = autre.fermer().await;
}

// ---------------------------------------------------------------------------------------
// Conflits
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONCURRENCE-02, NSO-TXN-CONCURRENCE-04
#[tokio::test]
async fn txn_conflit_de_version_nomme_equipement_et_branches() {
    let Some(ids) = parent_ou_enfant("txn_conflit_de_version_nomme_equipement_et_branches") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let (t1, plan1, base) = preparer_conflit(banc).await;
    let e = echec(t1.appliquer(&banc.ctx(), &plan1, &banc.options()).await);
    match &e {
        ErreurTxn::ConflitTransaction {
            equipement,
            base: base_vue,
            actuelle,
            branches,
        } => {
            assert_eq!(equipement.as_str(), "r1");
            assert_eq!(*base_vue, base);
            assert_eq!(*actuelle, Some(banc.copie("r1").version));
            assert_ne!(Some(*base_vue), *actuelle);
            assert!(!branches.is_empty(), "les branches changées sont nommées");
            assert!(branches.iter().any(|b| b.to_string().contains("conf")));
        }
        autre => panic!("ConflitTransaction attendue, obtenu {autre:?}"),
    }
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
}

// exigence: NSO-TXN-CONCURRENCE-02
#[tokio::test]
async fn txn_conflit_aucun_message_envoye() {
    let Some(ids) = parent_ou_enfant("txn_conflit_aucun_message_envoye") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let (t1, plan1, _) = preparer_conflit(banc).await;
    for nom in ["r1", "r2"] {
        banc.sim(nom).vider_journal();
    }
    let avant = banc.dernier_commit();
    let ouvertures = banc.ouvertures();
    let e = echec(t1.appliquer(&banc.ctx(), &plan1, &banc.options()).await);
    assert!(matches!(e, ErreurTxn::ConflitTransaction { .. }), "{e:?}");
    // ni r1 ni r2 n'ont reçu quoi que ce soit ; aucun marqueur
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), ouvertures);
    assert_eq!(banc.dernier_commit(), avant);
    assert!(banc.debuts_de(t1.id()).is_empty());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn txn_plan_vide_aucun_message_ni_marqueur() {
    let Some(ids) = parent_ou_enfant("txn_plan_vide_aucun_message_ni_marqueur") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let txn = banc.transaction(&[("r1", config_depart()), ("r2", config_depart())]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert!(plan.est_vide());
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    assert_eq!(rapport.resultat, ResultatTransaction::RienAFaire);
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.commits().is_empty(), "ni commit ni marqueur");
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_plan_affiche_egal_aux_edit_config_recus() {
    let Some(ids) = parent_ou_enfant("txn_plan_affiche_egal_aux_edit_config_recus") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let voulues = [
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ];
    let txn = banc.transaction(&voulues);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    // l'empreinte est stable d'un appel à l'autre (et d'une transaction à l'autre)
    let encore = ok(txn.planifier(&ctx, &options), "second plan");
    assert_eq!(plan.empreinte, encore.empreinte);
    assert_eq!(plan.afficher(), encore.afficher());
    let autre_txn = banc.transaction(&voulues);
    let autre_plan = ok(
        autre_txn.planifier(&ctx, &options),
        "plan d'une autre transaction",
    );
    assert_eq!(plan.empreinte, autre_plan.empreinte);

    let texte = plan.afficher();
    assert!(
        texte.starts_with(&format!(
            "transaction : 2 équipement(s)\nempreinte : {}\n\n--- r1\n",
            plan.empreinte
        )),
        "en-tête : {texte}"
    );
    assert!(texte.contains("\n--- r2\n"));
    assert!(texte.contains("commit confirmé 120 s (persist)"));
    assert!(texte.contains("commit (persist-id)"));

    reussi(txn.appliquer(&ctx, &plan, &options).await);
    for nom in ["r1", "r2"] {
        let natif = present(plan.plan_de(&banc.id(nom)), "plan")
            .plan
            .natif()
            .to_vec();
        // le natif affiché est, octet pour octet, le contenu de <config> de l'edit-config reçu
        assert!(texte.contains(&String::from_utf8_lossy(&natif).into_owned()));
        let edit = present(
            octets_de(banc.sim(nom), "edit-config:candidate"),
            "edit-config",
        );
        assert!(contient_octets(&edit, &natif), "{nom} : natif envoyé");
        let editions = ops_de(banc.sim(nom))
            .iter()
            .filter(|o| o.starts_with("edit-config"))
            .count();
        assert_eq!(editions, 1, "{nom} : une seule édition");
    }
}

// exigence: BRIEF-SIG-4, NSO-TXN-PROGRESSION-03
#[tokio::test]
async fn txn_traces_meme_identifiant() {
    let Some(ids) = parent_ou_enfant("txn_traces_meme_identifiant") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let (capture, garde) = installer_capture();
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    drop(garde);
    let id = txn.id().to_string();

    let spans = capture.spans();
    let racines: Vec<(&u64, &SpanVu)> = spans
        .iter()
        .filter(|(_, s)| s.nom == "transaction")
        .collect();
    assert_eq!(racines.len(), 1, "un seul span racine `transaction`");
    let (id_racine, racine) = racines[0];
    assert!(racine.parent.is_none());
    assert!(
        racine
            .champs
            .get("transaction_id")
            .is_some_and(|v| v.contains(&id)),
        "champ transaction_id : {:?}",
        racine.champs
    );
    // chaque équipement a son span `equipement`, et ses spans d'étape lui sont rattachés
    let ancetres = |mut courant: Option<u64>| {
        let mut chaine = Vec::new();
        while let Some(c) = courant {
            chaine.push(c);
            courant = spans.get(&c).and_then(|s| s.parent);
        }
        chaine
    };
    for nom in ["r1", "r2"] {
        let equipements: Vec<u64> = spans
            .iter()
            .filter(|(_, s)| {
                s.nom == "equipement" && s.champs.get("equipement").is_some_and(|v| v.contains(nom))
            })
            .map(|(i, _)| *i)
            .collect();
        assert_eq!(equipements.len(), 1, "un span `equipement` pour {nom}");
        for etape in ["connexion", "verrou", "envoi"] {
            let rattache = spans
                .iter()
                .any(|(i, s)| s.nom == etape && ancetres(Some(*i)).contains(&equipements[0]));
            assert!(rattache, "{nom} : span `{etape}` rattaché à l'équipement");
        }
    }
    // tous les événements de nos-txn sont dans le span racine ; l'identifiant est celui du commit final
    for evenement in capture
        .evenements()
        .iter()
        .filter(|e| e.cible.starts_with("nos_txn"))
    {
        assert_eq!(
            evenement.portee.last(),
            Some(id_racine),
            "événement hors du span racine : {evenement:?}"
        );
    }
    let commit = &banc.commits_config()[0];
    assert_eq!(
        IdTransaction::depuis_message(&commit.message),
        Some(txn.id())
    );
    assert_eq!(rapport.id, txn.id());
    assert_eq!(plan.id, txn.id());
}

// exigence: NSO-TXN-ATOMIQUE-05
#[tokio::test]
async fn txn_parallelisme_trois_equipements_lents() {
    let Some(ids) = parent_ou_enfant("txn_parallelisme_trois_equipements_lents") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(3)).await;
    // chaque connexion attend les deux autres : une préparation séquentielle ne passe jamais le
    // rendez-vous (il échoue après 10 s), une préparation parallèle le passe tout de suite
    banc.installer_porte(3);
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
        ("r3", config_de("nouvelle-r3")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    for nom in ["r1", "r2", "r3"] {
        assert!(banc.running(nom) == banc.arbre(&config_de(&format!("nouvelle-{nom}"))));
    }
}

// exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn txn_relecture_differente_restaure() {
    let Some(ids) = parent_ou_enfant("txn_relecture_differente_restaure") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // la réponse au commit provisoire de r2 traîne : le test change running entre-temps
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "commit",
                EtapeOperation::AvantReponse,
                Effet::Delai(Duration::from_millis(400)),
            )]),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let sim2 = banc.sim("r2");
    // r2 « accepte mais ignore » le changement : sa running redevient celle d'avant
    let ignorer = async {
        let condition: Condition = Arc::new(move || {
            ops_de(sim2).iter().any(|o| o == "commit-confirme")
                && sim2.confirmation_en_attente().is_some()
        });
        attendre(&condition).await;
        sim2.remplacer_config(Datastore::Running, config_depart());
    };
    let (resultat, ()) = tokio::join!(txn.appliquer(&ctx, &plan, &options), ignorer);
    let e = echec(resultat);
    match &e {
        ErreurTxn::VerificationEchouee { equipement, .. } => assert_eq!(equipement.as_str(), "r2"),
        autre => panic!("VerificationEchouee attendue, obtenu {autre:?}"),
    }
    // `VerificationEchouee` est classée « modifié » depuis J1 (erreurs.rs, test application.rs) ;
    // le retour à la copie se lit dans les marqueurs de fin et l'état des simulateurs ci-dessous.
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Modifie);
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
    assert!(banc.sim("r2").confirmation_en_attente().is_none());
}

// ---------------------------------------------------------------------------------------
// Contrôles avant toute connexion
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_equipement_inconnu() {
    let Some(ids) = parent_ou_enfant("txn_equipement_inconnu") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(1)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r9", config_de("nouvelle-r9")),
    ]);
    match txn.planifier(&banc.ctx(), &banc.options()) {
        Err(ErreurTxn::EquipementInconnu { equipement }) => assert_eq!(equipement.as_str(), "r9"),
        autre => panic!("EquipementInconnu attendue, obtenu {autre:?}"),
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.commits().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_equipement_deux_fois_refuse() {
    let Some(ids) = parent_ou_enfant("txn_equipement_deux_fois_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let mut txn = Transaction::nouvelle();
    ok(
        txn.modifier(
            banc.id("r1"),
            CibleModification::Voulue(banc.arbre(&config_de("une"))),
        ),
        "première modification de r1",
    );
    let seconde = txn.modifier(
        banc.id("r1"),
        CibleModification::Voulue(banc.arbre(&config_de("deux"))),
    );
    match seconde {
        Err(ErreurTxn::EquipementDejaModifie { equipement }) => {
            assert_eq!(equipement.as_str(), "r1");
        }
        autre => panic!("EquipementDejaModifie attendue, obtenu {autre:?}"),
    }
    // r2 reste modifiable
    ok(
        txn.modifier(
            banc.id("r2"),
            CibleModification::Voulue(banc.arbre(&config_de("trois"))),
        ),
        "modification de r2",
    );
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_transaction_vide() {
    let Some(ids) = parent_ou_enfant("txn_transaction_vide") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let txn = Transaction::nouvelle();
    let e = match txn.planifier(&banc.ctx(), &banc.options()) {
        Err(e) => e,
        Ok(plan) => panic!("TransactionVide attendue, plan {plan:?}"),
    };
    assert!(matches!(e, ErreurTxn::TransactionVide), "{e:?}");
    assert!(banc.aucun_message());
    assert!(banc.commits().is_empty());
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn txn_equipement_non_synchronise() {
    let Some(ids) = parent_ou_enfant("txn_equipement_non_synchronise") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).non_synchronise(),
        ],
    )
    .await;
    let mut txn = Transaction::nouvelle();
    ok(
        txn.modifier(
            banc.id("r1"),
            CibleModification::Voulue(banc.arbre(&config_de("nouvelle-r1"))),
        ),
        "modifier r1",
    );
    ok(
        txn.modifier(
            banc.id("r2"),
            CibleModification::Voulue(banc.arbre(&config_de("nouvelle-r2"))),
        ),
        "modifier r2",
    );
    match txn.planifier(&banc.ctx(), &banc.options()) {
        Err(ErreurTxn::EquipementNonSynchronise { equipement }) => {
            assert_eq!(equipement.as_str(), "r2");
        }
        autre => panic!("EquipementNonSynchronise attendue, obtenu {autre:?}"),
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.commits().is_empty());
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn txn_transaction_inachevee_refusee_avant_connexion() {
    let Some(ids) = parent_ou_enfant("txn_transaction_inachevee_refusee_avant_connexion") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    // une transaction précédente a laissé un début sans fin sur r2
    let ancienne = IdTransaction::depuis_valeur(7);
    banc.marqueur(&message_debut(ancienne, &banc.id("r2"), &empreinte_de(1)));
    let avant = banc.dernier_commit();
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    match &e {
        ErreurTxn::TransactionInachevee {
            equipement,
            transaction,
            ..
        } => {
            assert_eq!(equipement.as_str(), "r2");
            assert_eq!(*transaction, ancienne);
        }
        autre => panic!("TransactionInachevee attendue, obtenu {autre:?}"),
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert_eq!(banc.dernier_commit(), avant, "aucun commit de plus");

    // la clôture explicite (J1) lève le refus
    let clotures = ok(
        cloturer_transactions_inachevees(
            &banc.magasin,
            &banc.id("r2"),
            "alice",
            Horodatage(DEPART_MS + 600_000),
            "sync-from r2",
        ),
        "clôture",
    );
    assert_eq!(clotures.len(), 1);
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
}

// exigence: NSO-TXN-HORSBANDE-03
#[tokio::test]
async fn txn_hors_synchro_n_envoie_rien() {
    let Some(ids) = parent_ou_enfant("txn_hors_synchro_n_envoie_rien") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    // r2 est modifié hors de l'outil (running et candidate, comme le commit d'une autre session)
    for ds in [Datastore::Running, Datastore::Candidate] {
        banc.sim("r2")
            .remplacer_config(ds, config_de("modifiee a la main"));
    }
    // r1 ne se connecte qu'une fois la différence de r2 constatée
    banc.retenir("r1", banc.condition_recu("r2", "get-config:running"));
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    match &e {
        ErreurTxn::HorsSynchro {
            equipement,
            difference,
        } => {
            assert_eq!(equipement.as_str(), "r2");
            assert!(!difference.changements().is_empty());
        }
        autre => panic!("HorsSynchro attendue, obtenu {autre:?}"),
    }
    // ni edit-config ni commit à personne ; les verrous sont rendus ; pas de contournement
    for nom in ["r1", "r2"] {
        let ops = ops_de(banc.sim(nom));
        assert!(
            !ops.iter()
                .any(|o| o.starts_with("edit-config") || o.starts_with("commit")),
            "{nom} : {ops:?}"
        );
        let verrous = ops.iter().filter(|o| o.starts_with("lock:")).count();
        let rendus = ops.iter().filter(|o| o.starts_with("unlock:")).count();
        assert_eq!(verrous, rendus, "{nom} : verrous rendus : {ops:?}");
    }
    assert_eq!(
        ops_de(banc.sim("r2")),
        en_chaines(&[
            "hello",
            "lock:candidate",
            "lock:running",
            "discard-changes",
            "get-config:running",
            "unlock:running",
            "unlock:candidate",
            "close-session"
        ])
    );
    assert!(banc.running("r1") == banc.depart());
    assert!(banc.commits_config().is_empty());
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_empreinte_attendue_differente() {
    let Some(ids) = parent_ou_enfant("txn_empreinte_attendue_differente") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let mut options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    options.empreinte_attendue = Some(empreinte_de(9));
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    match &e {
        ErreurTxn::EmpreinteDifferente { attendue, calculee } => {
            assert_eq!(*attendue, empreinte_de(9));
            assert_eq!(*calculee, plan.empreinte);
        }
        autre => panic!("EmpreinteDifferente attendue, obtenu {autre:?}"),
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.commits().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_un_equipement_cas_particulier() {
    let Some(ids) = parent_ou_enfant("txn_un_equipement_cas_particulier") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(1)).await;
    let avant = present(banc.dernier_commit(), "dernier commit");
    let txn = banc.transaction(&[("r1", config_de("nouvelle-r1"))]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    // mêmes messages qu'appliquer_plan de J1 (plus le commit confirmé de sécurité) ; version n + 2
    assert_eq!(ops_de(banc.sim("r1")), ops_type_a(true));
    assert_eq!(version_de(&rapport), NumeroCommit(avant.0 + 2));
    assert_eq!(banc.commits_config().len(), 1);
    assert_eq!(banc.debuts_de(txn.id()), ["r1"]);
    assert!(banc.running("r1") == banc.arbre(&config_de("nouvelle-r1")));
}

// exigence: NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn txn_delai_de_preparation_equipement_muet() {
    let Some(ids) = parent_ou_enfant("txn_delai_de_preparation_equipement_muet") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // r2 verrouille puis se tait
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "lock",
                EtapeOperation::Applique,
                Effet::Muet,
            )]),
        ],
    )
    .await;
    let reglages = ReglagesTransaction {
        delai_preparation: Duration::from_millis(500),
        ..ReglagesTransaction::default()
    };
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx_avec(reglages);
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    let (equipement, etape) = echec_equipement(&e);
    assert_eq!(equipement.as_str(), "r2");
    assert!(etape == "verrou" || etape == "envoi", "étape : {etape}");
    match &e {
        ErreurTxn::EchecEquipement { source, .. } => match source.cause() {
            ErreurConnexion::DelaiDepasse { duree, .. } => {
                assert_eq!(*duree, Duration::from_millis(500), "le délai est nommé");
            }
            autre => panic!("délai dépassé attendu, obtenu {autre:?}"),
        },
        autre => panic!("EchecEquipement attendue, obtenu {autre:?}"),
    }
    assert!(e.to_string().contains("r2"));
    // les autres sont défaits, rien dans le magasin de config
    let ops1 = ops_de(banc.sim("r1"));
    if !ops1.is_empty() {
        verifier_defait("r1", &ops1);
    }
    assert!(banc.running("r1") == banc.depart());
    assert!(banc.running("r2") == banc.depart());
    assert!(banc.commits_config().is_empty());
    assert!(banc.inachevees().is_empty());
}

// exigence: NSO-TXN-CONFIRME-02
#[tokio::test]
async fn txn_options_rollback_on_error_et_test_then_set() {
    let Some(ids) = parent_ou_enfant("txn_options_rollback_on_error_et_test_then_set") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A).avec_rollback(),
            Spec::nouveau("r2", Genre::ASansValidate),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    reussi(txn.appliquer(&ctx, &plan, &options).await);
    let sim1 = banc.sim("r1");
    let sim2 = banc.sim("r2");
    // avec la capacité : error-option rollback-on-error, et test-option test-then-set (validate annoncée)
    assert_eq!(
        texte_de(sim1, "edit-config:candidate", "error-option"),
        Some("rollback-on-error".to_owned())
    );
    assert_eq!(
        texte_de(sim1, "edit-config:candidate", "test-option"),
        Some("test-then-set".to_owned())
    );
    // sans la capacité : l'option est absente
    assert_eq!(
        texte_de(sim2, "edit-config:candidate", "error-option"),
        None
    );
    assert_eq!(texte_de(sim2, "edit-config:candidate", "test-option"), None);
    // le contenu de <config> reste le natif du plan
    for nom in ["r1", "r2"] {
        let natif = present(plan.plan_de(&banc.id(nom)), "plan")
            .plan
            .natif()
            .to_vec();
        let edit = present(
            octets_de(banc.sim(nom), "edit-config:candidate"),
            "edit-config",
        );
        assert!(contient_octets(&edit, &natif), "{nom} : natif du plan");
    }
}

// exigence: RFC6241-7.6-MUST-1
#[tokio::test]
async fn txn_verrous_rendus_sur_tous_les_chemins() {
    let Some(ids) = parent_ou_enfant("txn_verrous_rendus_sur_tous_les_chemins") else {
        return;
    };
    // succès
    let banc = Banc::creer(ids.clone(), specs_a(2)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let plan = ok(txn.planifier(&banc.ctx(), &banc.options()), "plan");
    reussi(txn.appliquer(&banc.ctx(), &plan, &banc.options()).await);
    verrous_rendus(banc, &["r1", "r2"]).await;

    // refus de validation (planification)
    let banc = Banc::creer(ids.clone(), specs_a(2)).await;
    let mut txn = Transaction::nouvelle();
    ok(
        txn.modifier(
            banc.id("r1"),
            CibleModification::Voulue(banc.config_invalide("r1")),
        ),
        "modifier r1",
    );
    assert!(matches!(
        txn.planifier(&banc.ctx(), &banc.options()),
        Err(ErreurTxn::ValidationRefuseeEquipement { .. })
    ));
    verrous_rendus(banc, &["r1", "r2"]).await;

    // refus d'équipement
    let banc = Banc::creer(
        ids.clone(),
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_erreur_rpc(
                "edit-config",
                TagErreur::InvalidValue,
            )]),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let plan = ok(txn.planifier(&banc.ctx(), &banc.options()), "plan");
    echec(txn.appliquer(&banc.ctx(), &plan, &banc.options()).await);
    verrous_rendus(banc, &["r1", "r2"]).await;

    // conflit
    let banc = Banc::creer(ids.clone(), specs_a(2)).await;
    let (t1, plan1, _) = preparer_conflit(banc).await;
    echec(t1.appliquer(&banc.ctx(), &plan1, &banc.options()).await);
    verrous_rendus(banc, &["r1", "r2"]).await;

    // délai de préparation dépassé
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "lock",
                EtapeOperation::Applique,
                Effet::Muet,
            )]),
        ],
    )
    .await;
    let reglages = ReglagesTransaction {
        delai_preparation: Duration::from_millis(500),
        ..ReglagesTransaction::default()
    };
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx_avec(reglages);
    let plan = ok(txn.planifier(&ctx, &banc.options()), "plan");
    echec(txn.appliquer(&ctx, &plan, &banc.options()).await);
    verrous_rendus(banc, &["r1", "r2"]).await;
}

/// Les verrous fins sont vides et un autre client NETCONF obtient le verrou de chaque équipement.
async fn verrous_rendus(banc: &'static Banc, noms: &[&str]) {
    assert!(banc.verrous.etat().est_vide(), "verrous fins vides");
    for nom in noms {
        assert!(
            banc.autre_client_verrouille(nom).await,
            "{nom} : un autre client doit pouvoir verrouiller candidate"
        );
    }
}

// exigence: BRIEF-SIG-4
#[tokio::test]
async fn txn_erreurs_sans_secret() {
    let Some(ids) = parent_ou_enfant("txn_erreurs_sans_secret") else {
        return;
    };
    let interdits = [
        "SECRET-VOULUE".to_owned(),
        "SECRET-HORS-BANDE".to_owned(),
        ids.mot_de_passe.clone(),
        ids.utilisateur.clone(),
    ];
    let verifier = |texte: &str, quoi: &str| {
        for interdit in &interdits {
            assert!(
                !texte.contains(interdit.as_str()),
                "{quoi} contient une valeur de config ou un secret : {texte}"
            );
        }
    };

    // succès : plan et rapport
    let banc = Banc::creer(ids.clone(), specs_a(2)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("SECRET-VOULUE-1")),
        ("r2", config_de("SECRET-VOULUE-2")),
    ]);
    let plan = ok(txn.planifier(&banc.ctx(), &banc.options()), "plan");
    verifier(&format!("{plan:?}"), "Debug du plan");
    // un conflit : une autre transaction passe avant
    let autre = banc.transaction(&[("r1", config_de("SECRET-VOULUE-AUTRE"))]);
    let plan_autre = ok(autre.planifier(&banc.ctx(), &banc.options()), "plan");
    let rapport = reussi(
        autre
            .appliquer(&banc.ctx(), &plan_autre, &banc.options())
            .await,
    );
    verifier(&format!("{rapport:?}"), "Debug du rapport");
    let e = echec(txn.appliquer(&banc.ctx(), &plan, &banc.options()).await);
    verifier(&format!("{e:?}"), "Debug du conflit");
    verifier(&e.to_string(), "Display du conflit");

    // hors synchro : la différence contient des valeurs de config
    let banc = Banc::creer(ids.clone(), specs_a(2)).await;
    for ds in [Datastore::Running, Datastore::Candidate] {
        banc.sim("r2")
            .remplacer_config(ds, config_de("SECRET-HORS-BANDE"));
    }
    let txn = banc.transaction(&[
        ("r1", config_de("SECRET-VOULUE-1")),
        ("r2", config_de("SECRET-VOULUE-2")),
    ]);
    let plan = ok(txn.planifier(&banc.ctx(), &banc.options()), "plan");
    let e = echec(txn.appliquer(&banc.ctx(), &plan, &banc.options()).await);
    assert!(matches!(e, ErreurTxn::HorsSynchro { .. }), "{e:?}");
    verifier(&format!("{e:?}"), "Debug de HorsSynchro");
    verifier(&e.to_string(), "Display de HorsSynchro");

    // refus d'un équipement
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_erreur_rpc(
                "edit-config",
                TagErreur::InvalidValue,
            )]),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("SECRET-VOULUE-1")),
        ("r2", config_de("SECRET-VOULUE-2")),
    ]);
    let plan = ok(txn.planifier(&banc.ctx(), &banc.options()), "plan");
    let e = echec(txn.appliquer(&banc.ctx(), &plan, &banc.options()).await);
    verifier(&format!("{e:?}"), "Debug du refus");
    verifier(&e.to_string(), "Display du refus");
}

// exigence: BRIEF-SIG-3
#[tokio::test]
async fn txn_message_et_auteur_dans_l_historique() {
    let Some(ids) = parent_ou_enfant("txn_message_et_auteur_dans_l_historique") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = OptionsTransaction::nouvelles("alice", "deploy 1");
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    let version = version_de(&rapport);
    let commits = banc.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].auteur, "alice");
    assert_eq!(
        commits[0].message,
        format!("deploy 1\n\ntransaction {}", txn.id())
    );
    assert_eq!(
        IdTransaction::depuis_message(&commits[0].message),
        Some(txn.id())
    );
    // l'historique par équipement montre ce commit pour r1 et pour r2
    for nom in ["r1", "r2"] {
        let historique = ok(
            banc.magasin.journal(&FiltreJournal {
                equipement: Some(banc.id(nom)),
                ..FiltreJournal::default()
            }),
            "historique",
        );
        assert!(
            historique.iter().any(|c| c.numero == version
                && c.message.ends_with(&format!("transaction {}", txn.id()))),
            "{nom} : le commit final est dans l'historique"
        );
    }
    // heures de commit strictement croissantes (horloge du contexte)
    let tous = banc.commits();
    assert!(
        tous.windows(2).all(|w| w[0].horodatage < w[1].horodatage),
        "heures croissantes : {:?}",
        tous.iter().map(|c| c.horodatage).collect::<Vec<_>>()
    );
    assert!(tous.iter().all(|c| c.auteur == "alice"));
}

// exigence: NSO-TXN-CONFIRME-05, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn txn_delai_decision_calcule_pour_n_equipements() {
    let Some(ids) = parent_ou_enfant("txn_delai_decision_calcule_pour_n_equipements") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(3)).await;
    let voulues = [
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
        ("r3", config_de("nouvelle-r3")),
    ];
    let options = banc.options();
    // un équipement à la fois : (3 + 1) × 30 s + 3 × 20 s = 180 s
    let sequentiel = ReglagesTransaction {
        delai_etape_decision: Duration::from_secs(20),
        parallelisme: 1,
        ..ReglagesTransaction::default()
    };
    let plan = ok(
        banc.transaction(&voulues)
            .planifier(&banc.ctx_avec(sequentiel), &options),
        "plan séquentiel",
    );
    assert_eq!(plan.delai_decision, Duration::from_secs(180));
    // tous en même temps : (1 + 1) × 30 s + 20 s = 80 s, donc le délai demandé (120 s) l'emporte
    let parallele = ReglagesTransaction {
        delai_etape_decision: Duration::from_secs(20),
        ..ReglagesTransaction::default()
    };
    let plan = ok(
        banc.transaction(&voulues)
            .planifier(&banc.ctx_avec(parallele), &options),
        "plan parallèle",
    );
    assert_eq!(plan.delai_decision, Duration::from_secs(120));
    // le délai calculé est celui du commit confirmé provisoire
    let txn = banc.transaction(&voulues);
    let ctx = banc.ctx_avec(ReglagesTransaction {
        delai_etape_decision: Duration::from_secs(20),
        parallelisme: 1,
        ..ReglagesTransaction::default()
    });
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    reussi(txn.appliquer(&ctx, &plan, &options).await);
    assert_eq!(
        texte_de(banc.sim("r1"), "commit-confirme", "confirm-timeout"),
        Some("180".to_owned())
    );
}

// ---------------------------------------------------------------------------------------
// Retour en arrière (CibleRetour) sous les verrous
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONCURRENCE-02, NSO-TXN-CONCURRENCE-04
#[tokio::test]
async fn txn_retour_verifie_sous_les_verrous() {
    let Some(ids) = parent_ou_enfant("txn_retour_verifie_sous_les_verrous") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(1)).await;
    let options = banc.options();
    // 1. une première transaction change eth0 ; la copie passe à la version v1
    let t0 = banc.transaction(&[("r1", config_de("nouvelle"))]);
    let plan0 = ok(t0.planifier(&banc.ctx(), &options), "plan 0");
    reussi(t0.appliquer(&banc.ctx(), &plan0, &options).await);
    let v1 = banc.copie("r1").version;
    // 2. le retour est préparé : revenir à la config de départ, vue à la version v1
    let mut retour = Transaction::nouvelle();
    ok(
        retour.modifier_retour(CibleRetour {
            equipement: banc.id("r1"),
            cible: banc.depart(),
            base: v1,
        }),
        "retour",
    );
    let plan = ok(retour.planifier(&banc.ctx(), &options), "plan du retour");
    // 3. une écriture faite ailleurs (autre branche : eth1) passe entre la préparation et l'application
    let autre = banc.transaction(&[("r1", config_desc("nouvelle", "autre"))]);
    let plan_autre = ok(autre.planifier(&banc.ctx(), &options), "plan de l'autre");
    reussi(autre.appliquer(&banc.ctx(), &plan_autre, &options).await);
    let v2 = banc.copie("r1").version;
    assert_ne!(v2, v1);
    // le vérificateur rend la cible recalculée : config trouvée plus le seul retour (eth0)
    let verificateur = VerificateurTest {
        verrous: &banc.verrous,
        appels: AtomicUsize::new(0),
        verrous_tenus: Mutex::new(Vec::new()),
        refuser: false,
        recalculee: banc.arbre(&config_desc("ancienne", "autre")),
        version_trouvee: v2,
    };
    let ctx = banc.ctx().avec_verificateur_retour(&verificateur);
    banc.sim("r1").vider_journal();
    // 4. le retour s'applique : fraîcheur contrôlée sous les verrous, écriture ailleurs conservée
    let rapport = reussi(retour.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    assert_eq!(verificateur.appels.load(Ordering::SeqCst), 1);
    assert_eq!(
        verificateur
            .verrous_tenus
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default(),
        [true],
        "verifier_fraicheur est appelé sous les verrous fins"
    );
    let attendue = banc.arbre(&config_desc("ancienne", "autre"));
    assert!(
        banc.running("r1") == attendue,
        "retour fait, écriture ailleurs conservée"
    );
    assert!(banc.copie("r1").arbre == attendue);
    // l'edit-config vient de la cible recalculée : il ne contient que le retour, pas l'écriture ailleurs
    let edit = present(
        octets_de(banc.sim("r1"), "edit-config:candidate"),
        "edit-config",
    );
    assert!(contient_octets(&edit, b"ancienne"));
    assert!(!contient_octets(&edit, b"autre"));
    // la version attendue du commit final est la version trouvée sous les verrous
    assert_eq!(
        banc.commits_config().last().map(|c| c.numero),
        Some(version_de(&rapport))
    );
}

// exigence: NSO-TXN-CONCURRENCE-02, NSO-TXN-CONCURRENCE-04
#[tokio::test]
async fn txn_retour_conflit_aucun_message() {
    let Some(ids) = parent_ou_enfant("txn_retour_conflit_aucun_message") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(1)).await;
    let options = banc.options();
    let t0 = banc.transaction(&[("r1", config_de("nouvelle"))]);
    let plan0 = ok(t0.planifier(&banc.ctx(), &options), "plan 0");
    reussi(t0.appliquer(&banc.ctx(), &plan0, &options).await);
    let v1 = banc.copie("r1").version;
    let verificateur = VerificateurTest {
        verrous: &banc.verrous,
        appels: AtomicUsize::new(0),
        verrous_tenus: Mutex::new(Vec::new()),
        refuser: true,
        recalculee: banc.depart(),
        version_trouvee: v1,
    };
    let ctx = banc.ctx().avec_verificateur_retour(&verificateur);
    let mut retour = Transaction::nouvelle();
    ok(
        retour.modifier_retour(CibleRetour {
            equipement: banc.id("r1"),
            cible: banc.depart(),
            base: v1,
        }),
        "retour",
    );
    let plan = ok(retour.planifier(&ctx, &options), "plan du retour");
    let autre = banc.transaction(&[("r1", config_desc("nouvelle", "autre"))]);
    let plan_autre = ok(autre.planifier(&banc.ctx(), &options), "plan de l'autre");
    reussi(autre.appliquer(&banc.ctx(), &plan_autre, &options).await);
    banc.sim("r1").vider_journal();
    let avant = banc.dernier_commit();
    let e = echec(retour.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(e, ErreurTxn::ConflitTransaction { .. }), "{e:?}");
    // rien n'est envoyé, rien n'est écrit, les verrous sont rendus
    assert!(banc.aucun_message());
    assert_eq!(banc.dernier_commit(), avant);
    assert!(banc.verrous.etat().est_vide());
    assert!(banc.running("r1") == banc.arbre(&config_desc("nouvelle", "autre")));
}

// ---------------------------------------------------------------------------------------
// Fonctions pures et marqueurs
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-22, NSO-TXN-ATOMIQUE-05
#[test]
fn txn_reglages_invalides() {
    assert!(ReglagesTransaction::default().verifier().is_ok());
    let invalide = |reglages: ReglagesTransaction| match reglages.verifier() {
        Err(ErreurTxn::ReglagesInvalides { champ, .. }) => champ,
        autre => panic!("ReglagesInvalides attendue, obtenu {autre:?}"),
    };
    let defaut = ReglagesTransaction::default;
    let c = invalide(ReglagesTransaction {
        delai_preparation: Duration::ZERO,
        ..defaut()
    });
    assert!(c.contains("preparation"), "champ : {c}");
    let c = invalide(ReglagesTransaction {
        delai_preparation: Duration::from_secs(25 * 3600),
        delai_decision: Duration::from_secs(26 * 3600),
        ..defaut()
    });
    assert!(c.contains("preparation"), "champ : {c}");
    let c = invalide(ReglagesTransaction {
        parallelisme: 0,
        ..defaut()
    });
    assert!(c.contains("parallelisme"), "champ : {c}");
    let c = invalide(ReglagesTransaction {
        parallelisme: 1025,
        ..defaut()
    });
    assert!(c.contains("parallelisme"), "champ : {c}");
    // le délai de décision doit couvrir 2 × préparation + une étape de décision
    let c = invalide(ReglagesTransaction {
        delai_decision: Duration::from_secs(10),
        ..defaut()
    });
    assert!(c.contains("decision"), "champ : {c}");
    let c = invalide(ReglagesTransaction {
        delai_confirmation: Duration::from_millis(500),
        ..defaut()
    });
    assert!(c.contains("confirmation"), "champ : {c}");
    assert!(
        ReglagesTransaction {
            delai_decision: Duration::from_secs(70),
            ..defaut()
        }
        .verifier()
        .is_ok(),
        "2 × 30 s + 10 s = 70 s est la borne"
    );
}

// exigence: NSO-TXN-CONFIRME-04, NSO-TXN-ATOMIQUE-13
#[test]
fn txn_mode_protection_selon_les_capacites() {
    let base = "urn:ietf:params:netconf:base:1.0";
    let candidate = "urn:ietf:params:netconf:capability:candidate:1.0";
    let confirme_1_1 = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
    let confirme_1_0 = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";
    let running = "urn:ietf:params:netconf:capability:writable-running:1.0";
    let mode = |profil: &str, cible: &str, caps: &[&str]| {
        let profil = ok(
            ProfilEquipement::depuis_yaml(&profil_yaml(profil, cible, false)),
            "profil",
        );
        let uris: Vec<String> = caps.iter().map(|c| (*c).to_owned()).collect();
        let equipement = ok(
            Equipement::nouveau(
                "r1",
                "127.0.0.1",
                &profil.nom,
                SourceIdentifiants::Environnement {
                    utilisateur: VAR_UTILISATEUR.to_owned(),
                    mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
                },
                "SHA256:AAAA",
            ),
            "équipement",
        )
        .avec_capacites(uris.clone());
        let reglages = ok(
            profil.reglages_effectifs(&ok(Capacites::depuis_uris(&uris), "capacités")),
            "réglages",
        );
        mode_protection(&equipement, &reglages)
    };
    assert_eq!(
        mode("p1", "candidate", &[base, candidate, confirme_1_1]),
        ModeProtection::CandidateConfirme { avec_persist: true }
    );
    assert_eq!(
        mode("p2", "candidate", &[base, candidate, confirme_1_0]),
        ModeProtection::CandidateConfirme {
            avec_persist: false
        }
    );
    assert_eq!(
        mode("p3", "candidate", &[base, candidate]),
        ModeProtection::CandidateSimple
    );
    assert_eq!(
        mode("p4", "running", &[base, running, candidate, confirme_1_1]),
        ModeProtection::RunningSeul
    );
}

// exigence: NSO-TXN-HORSBANDE-01, NSO-TXN-ATOMIQUE-13
#[test]
fn txn_formats_des_marqueurs_j2() {
    let id = IdTransaction::depuis_valeur(1);
    let r1 = ok(IdEquipement::nouveau("r1"), "identifiant");
    let echec_msg = message_echec_equipement(id, &r1, EffetSurEquipement::Inchange);
    assert_eq!(
        echec_msg,
        "transaction 0000000000000001 : équipement r1 : échec (effet inchange)"
    );
    let cloture = message_cloture_equipement(id, &r1, "annulée");
    assert_eq!(
        cloture,
        "transaction 0000000000000001 : équipement r1 : clôture (annulée)"
    );
    assert_eq!(
        message_cloture_equipement(id, &r1, "a\nb"),
        "transaction 0000000000000001 : équipement r1 : clôture (a b)"
    );
    // lecture : aller-retour, avec des lignes de message avant la dernière
    let lu = analyser_message_equipement(&format!("texte\n\n{cloture}"));
    assert_eq!(
        lu,
        Some(MarqueEquipement {
            id,
            equipement: r1.clone(),
            genre: GenreMarqueEquipement::Cloture {
                raison: "annulée".to_owned()
            },
        })
    );
    assert_eq!(
        analyser_message_equipement(&echec_msg).map(|m| m.genre),
        Some(GenreMarqueEquipement::Echec {
            effet: "inchange".to_owned()
        })
    );
    // J1 ne reconnaît pas ces formats, J2 ne reconnaît pas ceux de J1
    assert!(analyser_message(&echec_msg).is_none());
    assert!(analyser_message(&cloture).is_none());
    assert!(analyser_message_equipement("transaction 0000000000000001").is_none());
    assert!(analyser_message_equipement("n'importe quoi").is_none());
    assert!(analyser_message_equipement(&message_debut(id, &r1, &empreinte_de(1))).is_none());
    // marqueur de début de J2 : première ligne `cible`, dernière ligne lue par J1 sans changement
    let debut = message_debut_cible(id, &r1, &empreinte_de(1), &empreinte_de(2));
    assert_eq!(debut.lines().count(), 2);
    assert_eq!(
        debut.lines().next(),
        Some(format!("cible {}", empreinte_de(2)).as_str())
    );
    assert_eq!(cible_du_message(&debut), Some(empreinte_de(2)));
    assert_eq!(
        analyser_message(&debut),
        analyser_message(&message_debut(id, &r1, &empreinte_de(1)))
    );
    assert!(matches!(
        analyser_message(&debut).map(|m| m.genre),
        Some(GenreMarque::Debut { .. })
    ));
    assert!(cible_du_message(&message_debut(id, &r1, &empreinte_de(1))).is_none());
}

// exigence: NSO-TXN-HORSBANDE-01, NSO-TXN-ATOMIQUE-13
#[test]
fn txn_inachevees_plusieurs_equipements() {
    let id = IdTransaction::depuis_valeur(0x10);
    let r1 = ok(IdEquipement::nouveau("r1"), "identifiant");
    let r2 = ok(IdEquipement::nouveau("r2"), "identifiant");
    let noms = |t: &[TransactionInachevee]| {
        let mut n: Vec<String> = t.iter().map(|x| x.equipement.as_str().to_owned()).collect();
        n.sort();
        n
    };

    // deux débuts de la même transaction : les deux équipements sont à résoudre (bug de J1)
    let magasin = ok(Magasin::en_memoire(), "magasin");
    ecrire_marqueur(&magasin, &debut_j2(id, "r1"), 1);
    ecrire_marqueur(&magasin, &debut_j2(id, "r2"), 2);
    let multiples = ok(transactions_multiples_inachevees(&magasin), "lecteur J2");
    assert_eq!(noms(&multiples), ["r1", "r2"]);
    assert!(
        multiples
            .iter()
            .all(|t| t.id == id && t.etat == EtatTransaction::Ouverte)
    );
    let j1 = ok(transactions_inachevees(&magasin, None), "lecteur J1");
    assert_eq!(
        noms(&j1),
        ["r1", "r2"],
        "transactions_inachevees voit les deux équipements"
    );
    let j1_r2 = ok(
        transactions_inachevees(&magasin, Some(&r2)),
        "lecteur J1 limité",
    );
    assert_eq!(noms(&j1_r2), ["r2"]);

    // la fin de r1 ne ferme pas r2
    ecrire_marqueur(&magasin, &message_cloture_equipement(id, &r1, "annulée"), 3);
    let multiples = ok(transactions_multiples_inachevees(&magasin), "lecteur J2");
    assert_eq!(noms(&multiples), ["r2"]);
    assert_eq!(
        noms(&ok(transactions_inachevees(&magasin, None), "J1")),
        ["r2"]
    );
    // un échec d'effet incertain fixe l'état de r2 sans le fermer
    ecrire_marqueur(
        &magasin,
        &message_echec_equipement(id, &r2, EffetSurEquipement::Incertain),
        4,
    );
    let multiples = ok(transactions_multiples_inachevees(&magasin), "lecteur J2");
    assert_eq!(noms(&multiples), ["r2"]);
    assert_eq!(multiples[0].etat, EtatTransaction::EchecIncertain);
    // un échec d'effet inchangé le ferme
    ecrire_marqueur(
        &magasin,
        &message_echec_equipement(id, &r2, EffetSurEquipement::Inchange),
        5,
    );
    assert!(ok(transactions_multiples_inachevees(&magasin), "lecteur J2").is_empty());

    // le succès de l'identifiant ferme tout, et l'emporte sur un échec plus récent
    let magasin = ok(Magasin::en_memoire(), "magasin");
    ecrire_marqueur(&magasin, &debut_j2(id, "r1"), 1);
    ecrire_marqueur(&magasin, &debut_j2(id, "r2"), 2);
    ecrire_marqueur(&magasin, &message_de_commit("deploy", id), 3);
    ecrire_marqueur(
        &magasin,
        &message_echec_equipement(id, &r2, EffetSurEquipement::Incertain),
        4,
    );
    assert!(ok(transactions_multiples_inachevees(&magasin), "lecteur J2").is_empty());
    assert!(ok(transactions_inachevees(&magasin, None), "lecteur J1").is_empty());
}

// exigence: NSO-TXN-HORSBANDE-01
#[test]
fn txn_cloturer_inachevees_plusieurs_equipements() {
    let id = IdTransaction::depuis_valeur(0x20);
    let r1 = ok(IdEquipement::nouveau("r1"), "identifiant");
    let r2 = ok(IdEquipement::nouveau("r2"), "identifiant");
    let r3 = ok(IdEquipement::nouveau("r3"), "identifiant");
    let magasin = ok(Magasin::en_memoire(), "magasin");
    ecrire_marqueur(&magasin, &debut_j2(id, "r1"), 1);
    ecrire_marqueur(&magasin, &debut_j2(id, "r2"), 2);
    // transaction à un seul équipement : forme de J1 inchangée
    let seule = IdTransaction::depuis_valeur(0x21);
    ecrire_marqueur(&magasin, &message_debut(seule, &r3, &empreinte_de(3)), 3);

    let h = Horodatage(DEPART_MS + 100);
    let clotures = ok(
        cloturer_transactions_inachevees(&magasin, &r1, "alice", h, "sync-from r1"),
        "clôture de r1",
    );
    assert_eq!(clotures.len(), 1);
    let journal = ok(magasin.journal(&FiltreJournal::default()), "journal");
    assert_eq!(
        journal[0].message,
        "transaction 0000000000000020 : équipement r1 : clôture (sync-from r1)"
    );
    // r2 reste à résoudre, r1 non
    let restants = ok(transactions_multiples_inachevees(&magasin), "lecteur");
    let mut noms: Vec<&str> = restants.iter().map(|t| t.equipement.as_str()).collect();
    noms.sort();
    assert_eq!(noms, ["r2", "r3"]);
    // idempotente
    assert!(
        ok(
            cloturer_transactions_inachevees(&magasin, &r1, "alice", h, "sync-from r1"),
            "second appel"
        )
        .is_empty()
    );
    // r2 : même forme J2 ; r3 (un seul équipement) : forme de J1
    ok(
        cloturer_transactions_inachevees(&magasin, &r2, "alice", h, "sync-from r2"),
        "clôture de r2",
    );
    ok(
        cloturer_transactions_inachevees(&magasin, &r3, "alice", h, "sync-from r3"),
        "clôture de r3",
    );
    let journal = ok(magasin.journal(&FiltreJournal::default()), "journal");
    assert_eq!(
        journal[1].message,
        "transaction 0000000000000020 : équipement r2 : clôture (sync-from r2)"
    );
    assert_eq!(
        journal[0].message,
        "transaction 0000000000000021 : clôture (sync-from r3)"
    );
    assert!(ok(transactions_multiples_inachevees(&magasin), "lecteur").is_empty());
}
