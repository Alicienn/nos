//! Scénarios de panne (WP216T) des transactions tout ou rien sur plusieurs équipements : coupure
//! réseau, silence, refus, arrêt brutal du serveur puis reprise, accès concurrents, refus du magasin
//! au commit final. Chaque test vérifie l'état final de **chaque** équipement (config relue
//! directement dans le simulateur) et du magasin : aucun équipement modifié sans trace, jamais un
//! état non accepté dans le magasin, reprise toujours possible (contrat J2, WP203, §2.6 et §5).
//!
//! Écrits contre les signatures et la documentation du contrat, sans lire d'implémentation.
//!
//! Notes de conception des tests :
//!
//! - Les équipements lisent leurs identifiants dans l'environnement : chaque test relance son propre
//!   binaire (`--exact`) avec des variables posées par `Command::env` (le parent vérifie, l'enfant
//!   porte les assertions).
//! - Les pannes sont posées par les déclencheurs d'étape du simulateur (`recu`, `applique`,
//!   `avant_reponse`) ; la première panne `commit` « consomme » le commit confirmé provisoire pour que
//!   la suivante vise la confirmation. Les minuteurs de commit confirmé sont sur l'horloge manuelle du
//!   simulateur (`avancer`).
//! - « Arrêt brutal » : le futur d'`appliquer` est détruit (`abort`) à un point d'attente précis, sans
//!   fin propre ; un nouveau contexte (verrous neufs) sur le **même** magasin reprend.
//! - L'ordre entre équipements est imposé par le connecteur du banc (connexion retenue jusqu'à une
//!   condition), pas par un délai réel ; seuls les tests d'équipement muet attendent un délai de
//!   préparation de 500 ms.

use std::cell::RefCell;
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
use nos_data::diff::diff;
use nos_devices::ecarts::verifier_ecarts;
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_depuis;
use nos_store::erreurs::ErreurStockage;
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{
    ChangementEquipement, ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit,
    NumeroCommit, TransactionEcriture,
};
use nos_testkit::sim_comportements::{Declencheur, Effet, EtapeOperation, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
    VersionCommitConfirme,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
use nos_txn::plan::CibleModification;
use nos_txn::suivi::{
    EtatTransaction, GenreMarque, IdTransaction, TransactionInachevee, analyser_message,
};
use nos_txn::transaction::{
    ContexteTransaction, FournisseurEquipement, GenreMarqueEquipement, Horloge, IssueReprise,
    OptionsTransaction, RapportReprise, RapportTransaction, ReglagesTransaction,
    ResultatTransaction, Transaction, analyser_message_equipement, reprendre_transactions,
    transactions_multiples_inachevees,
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
// Aides propres aux scénarios de panne
// ---------------------------------------------------------------------------------------

thread_local! {
    /// Transaction d'écriture gardée ouverte par un test : tant qu'elle l'est, toute écriture du
    /// magasin faite dans ce fil échoue tout de suite (contrat M3, `Magasin::ecriture`).
    static BLOQUEUR: RefCell<Option<TransactionEcriture<'static>>> = const { RefCell::new(None) };
}

/// Pannes de l'équipement qui ne répond plus à la confirmation (le commit provisoire passe, la
/// confirmation est reçue puis jamais traitée).
fn confirmation_muette() -> Vec<Panne> {
    vec![
        ignorer_premier_commit(),
        panne_etape("commit", EtapeOperation::Recu, Effet::Muet),
    ]
}

/// L'équipement a reçu une confirmation (`commit` avec `persist-id`).
fn condition_confirmation_recue(banc: &'static Banc, noms: &[&str]) -> Condition {
    let sims: Vec<&'static PoigneeSimulateur> = noms.iter().map(|n| banc.sim(n)).collect();
    Arc::new(move || {
        sims.iter()
            .all(|s| ops_de(s).iter().any(|o| o == "commit-confirmation"))
    })
}

/// Lance la transaction dans une tâche, attend la condition, puis l'abandonne brutalement (sans fin
/// propre : le futur est détruit à son point d'attente, comme un processus qui meurt). Rend
/// l'identifiant de la transaction.
async fn arret_brutal(
    banc: &'static Banc,
    noms: &[&str],
    reglages: ReglagesTransaction,
    condition: Condition,
) -> IdTransaction {
    let voulues: Vec<(&str, NoeudXml)> = noms
        .iter()
        .map(|n| (*n, config_de(&format!("nouvelle-{n}"))))
        .collect();
    let txn = banc.transaction(&voulues);
    let id = txn.id();
    let options = banc.options();
    let plan = ok(
        txn.planifier(&banc.ctx_avec(reglages.clone()), &options),
        "plan",
    );
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let tache = tokio::task::spawn_local(async move {
                let ctx = banc.ctx_avec(reglages);
                let _ = txn.appliquer(&ctx, &plan, &options).await;
            });
            attendre(&condition).await;
            assert!(
                condition(),
                "la condition de l'arrêt brutal n'est jamais venue"
            );
            tache.abort();
            let _ = tache.await;
        })
        .await;
    id
}

/// Deux équipements de type A dont les confirmations restent sans réponse ; le serveur « meurt »
/// quand les deux ont reçu leur confirmation. Rend le banc et l'identifiant de la transaction.
async fn deux_equipements_interrompus(ids: Identifiants) -> (&'static Banc, IdTransaction) {
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A).avec_pannes(confirmation_muette()),
            Spec::nouveau("r2", Genre::A).avec_pannes(confirmation_muette()),
        ],
    )
    .await;
    let id = arret_brutal(
        banc,
        &["r1", "r2"],
        ReglagesTransaction::default(),
        condition_confirmation_recue(banc, &["r1", "r2"]),
    )
    .await;
    (banc, id)
}

/// Les équipements ramenés à leur copie, plus rien à résoudre, aucun commit de config.
fn assert_repris(banc: &Banc, noms: &[&str]) {
    for nom in noms {
        assert!(
            banc.running(nom) == banc.depart(),
            "{nom} : revenu à la copie"
        );
        assert!(
            banc.copie(nom).arbre == banc.depart(),
            "{nom} : copie inchangée"
        );
        assert!(
            banc.sim(nom).confirmation_en_attente().is_none(),
            "{nom} : plus de commit en attente"
        );
    }
    assert!(banc.inachevees().is_empty(), "plus rien à résoudre");
    assert!(banc.commits_config().is_empty());
}

fn issues(rapport: &RapportReprise, id: IdTransaction) -> Vec<(String, IssueReprise)> {
    rapport
        .transactions
        .iter()
        .find(|t| t.id == id)
        .map(|t| {
            t.equipements
                .iter()
                .map(|(e, i)| (e.as_str().to_owned(), *i))
                .collect()
        })
        .unwrap_or_default()
}

/// Équipements clos par la reprise, avec la raison écrite.
fn clotures_de_reprise(banc: &Banc, id: IdTransaction) -> Vec<(String, String)> {
    let mut clotures: Vec<(String, String)> = banc
        .fins_de(id)
        .into_iter()
        .filter_map(|m| match m {
            Marque::ClotureEquipement {
                equipement, raison, ..
            } => Some((equipement, raison)),
            _ => None,
        })
        .collect();
    clotures.sort();
    clotures
}

// ---------------------------------------------------------------------------------------
// Coupures pendant la transaction
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.4.1-MUST-2, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn panne_coupure_reseau_en_plein_commit() {
    let Some(ids) = parent_ou_enfant("panne_coupure_reseau_en_plein_commit") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // le commit provisoire de r2 est appliqué, la réponse n'arrive jamais
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "commit",
                EtapeOperation::Applique,
                Effet::CouperConnexion,
            )]),
        ],
    )
    .await;
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);

    // la transaction échoue en nommant r2 ; tout est revenu, donc pas d'AbandonIncomplet
    let (equipement, etape) = echec_equipement(&e);
    assert_eq!(equipement.as_str(), "r2");
    assert_eq!(etape, "commit");
    // nouvelle session vers r2 : cancel-commit avec le persist-id, puis relecture
    let par_session = ops_par_session(banc.sim("r2"));
    let session_commit = par_session
        .iter()
        .find(|(_, o)| o == "commit-confirme")
        .map(|(s, _)| *s);
    let session_annulation = par_session
        .iter()
        .find(|(_, o)| o == "cancel-commit:persist-id")
        .map(|(s, _)| *s);
    assert!(
        session_commit.is_some() && session_annulation.is_some(),
        "{par_session:?}"
    );
    assert_ne!(
        session_commit, session_annulation,
        "annulation par une nouvelle session"
    );
    assert_eq!(
        texte_de(banc.sim("r2"), "cancel-commit:persist-id", "persist-id"),
        Some(format!("nos-{}", txn.id()))
    );
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert!(banc.sim("r2").confirmation_en_attente().is_none());
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
    assert!(banc.verrous.etat().est_vide());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13, RFC6241-8.4.4.1-MUST-2
#[tokio::test]
async fn panne_coupure_en_plein_commit_reconnexion_impossible() {
    let Some(ids) = parent_ou_enfant("panne_coupure_en_plein_commit_reconnexion_impossible") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "commit",
                EtapeOperation::Applique,
                Effet::CouperConnexion,
            )]),
        ],
    )
    .await;
    banc.retenir("r2", banc.condition_prepare("r1"));
    // une seule connexion vers r2 : la reconnexion de l'abandon est refusée
    banc.limiter_connexions("r2", 1);
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    match &e {
        ErreurTxn::AbandonIncomplet {
            transaction,
            equipements,
            cause,
        } => {
            assert_eq!(*transaction, txn.id());
            assert_eq!(noms_de(equipements), ["r2"]);
            assert!(
                matches!(**cause, ErreurTxn::EchecEquipement { .. }),
                "cause : {cause:?}"
            );
        }
        autre => panic!("AbandonIncomplet attendue, obtenu {autre:?}"),
    }
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Incertain);
    // r2 reste « à résoudre », r1 est revenu, rien dans le magasin de config
    assert_eq!(banc.noms_inacheves(), ["r2"]);
    assert!(banc.running("r1") == banc.depart());
    assert!(banc.commits_config().is_empty());
    assert!(banc.verrous.etat().est_vide());
    // la reprise (r2 de nouveau joignable) le ramène à sa copie
    banc.rendre_joignable("r2");
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&rapport, txn.id()),
        [("r2".to_owned(), IssueReprise::Annulee)]
    );
    assert_repris(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-06
#[tokio::test]
async fn panne_coupure_pendant_la_confirmation_non_appliquee() {
    let Some(ids) = parent_ou_enfant("panne_coupure_pendant_la_confirmation_non_appliquee") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // la confirmation de r2 est coupée à la réception (non appliquée)
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![
                ignorer_premier_commit(),
                panne_etape("commit", EtapeOperation::Recu, Effet::CouperConnexion),
            ]),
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
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    // jamais un succès annoncé ; l'erreur nomme r2
    assert_eq!(echec_equipement(&e).0.as_str(), "r2");
    // r2 : reconnexion et cancel-commit avec le persist-id
    assert!(
        ops_de(banc.sim("r2"))
            .iter()
            .any(|o| o == "cancel-commit:persist-id"),
        "r2 : cancel-commit après la reconnexion"
    );
    // r1 (confirmé ou non au moment de la panne) est ramené à sa copie
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert!(banc.sim("r1").confirmation_en_attente().is_none());
    assert!(banc.sim("r2").confirmation_en_attente().is_none());
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn panne_coupure_pendant_la_confirmation_appliquee() {
    let Some(ids) = parent_ou_enfant("panne_coupure_pendant_la_confirmation_appliquee") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // la confirmation de r2 est appliquée, la réponse est perdue
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![
                // le commit provisoire consomme ce déclencheur « Applique » : la panne suivante
                // frappe bien la confirmation (chaque déclencheur ne regarde que son étape)
                panne_etape(
                    "commit",
                    EtapeOperation::Applique,
                    Effet::Delai(Duration::ZERO),
                ),
                panne_etape("commit", EtapeOperation::Applique, Effet::CouperConnexion),
            ]),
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
    // la relecture après reconnexion montre la config cible : la transaction réussit
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    let version = version_de(&rapport);
    assert_eq!(banc.commits_config().len(), 1);
    assert_eq!(banc.commits_config()[0].numero, version);
    for nom in ["r1", "r2"] {
        let voulue = banc.arbre(&config_de(&format!("nouvelle-{nom}")));
        assert!(banc.running(nom) == voulue, "{nom} : config voulue");
        assert!(banc.copie(nom).arbre == voulue, "{nom} : copie");
    }
    // r2 a été relu par une nouvelle session, sans nouvelle édition
    let par_session = ops_par_session(banc.sim("r2"));
    let premiere = par_session.first().map(|(s, _)| *s).unwrap_or_default();
    let relue = par_session
        .iter()
        .any(|(s, o)| *s != premiere && o == "get-config:running");
    assert!(relue, "relecture après reconnexion : {par_session:?}");
    assert_eq!(
        par_session
            .iter()
            .filter(|(_, o)| o == "edit-config:candidate")
            .count(),
        1,
        "aucune édition de plus"
    );
    assert!(banc.inachevees().is_empty());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn panne_equipement_muet_apres_lock() {
    let Some(ids) = parent_ou_enfant("panne_equipement_muet_apres_lock") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A),
            Spec::nouveau("r3", Genre::A).avec_pannes(vec![panne_etape(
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
        ("r3", config_de("nouvelle-r3")),
    ]);
    let ctx = banc.ctx_avec(reglages);
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    // l'erreur vient après le délai et nomme r3 et le délai
    assert_eq!(echec_equipement(&e).0.as_str(), "r3");
    match &e {
        ErreurTxn::EchecEquipement { source, .. } => match source.cause() {
            ErreurConnexion::DelaiDepasse { duree, .. } => {
                assert_eq!(*duree, Duration::from_millis(500));
            }
            autre => panic!("délai dépassé attendu, obtenu {autre:?}"),
        },
        autre => panic!("EchecEquipement attendue, obtenu {autre:?}"),
    }
    for nom in ["r1", "r2"] {
        let ops = ops_de(banc.sim(nom));
        if !ops.is_empty() {
            verifier_defait(nom, &ops);
        }
    }
    assert_tout_a_la_copie(banc, &["r1", "r2", "r3"]);
    assert!(banc.inachevees().is_empty());
    // r3 : sa session a été fermée, son verrou est rendu
    assert!(banc.autre_client_verrouille("r3").await);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn panne_deux_equipements_coupes() {
    let Some(ids) = parent_ou_enfant("panne_deux_equipements_coupes") else {
        return;
    };
    let coupure = || {
        vec![panne_etape(
            "commit",
            EtapeOperation::Applique,
            Effet::CouperConnexion,
        )]
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A).avec_pannes(coupure()),
            Spec::nouveau("r2", Genre::A).avec_pannes(coupure()),
            Spec::nouveau("r3", Genre::A),
        ],
    )
    .await;
    // r1 et r2 ne se reconnectent pas : leur état est incertain
    banc.limiter_connexions("r1", 1);
    banc.limiter_connexions("r2", 1);
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
        ("r3", config_de("nouvelle-r3")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    match &e {
        ErreurTxn::AbandonIncomplet {
            transaction,
            equipements,
            cause,
        } => {
            assert_eq!(*transaction, txn.id());
            let mut liste = noms_de(equipements);
            liste.sort();
            assert_eq!(liste, ["r1", "r2"], "l'erreur nomme les deux");
            assert!(
                matches!(**cause, ErreurTxn::EchecEquipement { .. }),
                "cause : {cause:?}"
            );
        }
        autre => panic!("AbandonIncomplet attendue, obtenu {autre:?}"),
    }
    // r3 est défait ; rien dans le magasin de config ; r1 et r2 restent à résoudre
    assert!(banc.running("r3") == banc.depart());
    assert!(banc.commits_config().is_empty());
    assert_eq!(banc.noms_inacheves(), ["r1", "r2"]);
    assert!(banc.inachevees().iter().all(|t| matches!(
        t.etat,
        EtatTransaction::EchecIncertain | EtatTransaction::EchecModifie
    )));
    assert!(banc.verrous.etat().est_vide());
    // la reprise est toujours possible une fois les équipements joignables
    banc.rendre_joignable("r1");
    banc.rendre_joignable("r2");
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&rapport, txn.id()),
        [
            ("r1".to_owned(), IssueReprise::Annulee),
            ("r2".to_owned(), IssueReprise::Annulee)
        ]
    );
    assert_repris(banc, &["r1", "r2", "r3"]);
}

// exigence: RFC6241-8.3.4.1-MUST-1, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn panne_commit_refuse_apres_validate_ok() {
    let Some(ids) = parent_ou_enfant("panne_commit_refuse_apres_validate_ok") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A)
                .avec_pannes(vec![panne_erreur_rpc("commit", TagErreur::OperationFailed)]),
        ],
    )
    .await;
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
    assert_eq!(etape, "commit");
    assert_eq!(e.etiquette_rpc(), Some("operation-failed"));
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
    // r2 a validé puis refusé le commit : running n'a pas bougé, candidate est abandonnée
    let ops2 = ops_de(banc.sim("r2"));
    let validate = ops2.iter().position(|o| o == "validate:candidate");
    let commit = ops2.iter().position(|o| o == "commit-confirme");
    assert!(
        validate.is_some() && commit.is_some() && validate < commit,
        "{ops2:?}"
    );
    assert!(
        ops2[commit.unwrap_or_default()..]
            .iter()
            .any(|o| o == "discard-changes")
    );
    verifier_defait("r1", &ops_de(banc.sim("r1")));
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Arrêt brutal et reprise
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn panne_arret_brutal_avant_confirmation_puis_reprise() {
    let Some(ids) = parent_ou_enfant("panne_arret_brutal_avant_confirmation_puis_reprise") else {
        return;
    };
    let (banc, id) = deux_equipements_interrompus(ids).await;
    // juste après l'arrêt : les deux équipements ont commité provisoirement, rien n'est confirmé
    assert!(banc.verrous.etat().est_vide(), "verrous fins rendus");
    assert_eq!(banc.noms_inacheves(), ["r1", "r2"]);
    assert!(banc.commits_config().is_empty());
    for nom in ["r1", "r2"] {
        assert!(banc.sim(nom).confirmation_en_attente().is_some());
        assert!(banc.running(nom) == banc.arbre(&config_de(&format!("nouvelle-{nom}"))));
    }
    // un nouveau contexte sur le même magasin : la reprise ramène tout à la copie
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    assert_eq!(rapport.transactions.len(), 1);
    assert_eq!(
        issues(&rapport, id),
        [
            ("r1".to_owned(), IssueReprise::Annulee),
            ("r2".to_owned(), IssueReprise::Annulee)
        ]
    );
    let t = &rapport.transactions[0];
    assert_eq!(t.raison, "reprise : retour à la copie");
    assert_eq!(t.clotures.len(), 2);
    assert!(rapport.en_attente.is_empty() && rapport.changements_manuels.is_empty());
    assert_eq!(
        clotures_de_reprise(banc, id),
        [
            ("r1".to_owned(), "reprise : retour à la copie".to_owned()),
            ("r2".to_owned(), "reprise : retour à la copie".to_owned())
        ]
    );
    assert_repris(banc, &["r1", "r2"]);
    // la copie et les équipements sont d'accord
    for nom in ["r1", "r2"] {
        let eq = present(
            ok(
                Inventaire::sur(&banc.magasin).obtenir(&banc.id(nom)),
                "obtenir",
            ),
            "équipement",
        );
        let ecarts = ok(
            verifier_ecarts(&banc.connecteur, &eq, None, &banc.schema, &banc.magasin).await,
            "vérification des écarts",
        );
        assert!(ecarts.en_phase(), "{nom} : en phase");
    }
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_arret_brutal_avant_commit_final_puis_reprise() {
    let Some(ids) = parent_ou_enfant("panne_arret_brutal_avant_commit_final_puis_reprise") else {
        return;
    };
    // les confirmations sont appliquées, mais leurs réponses n'arrivent jamais : le serveur meurt
    // avant d'avoir pu écrire le commit final
    let tard = || {
        vec![
            // le commit provisoire consomme ce déclencheur « AvantReponse » : la panne suivante
            // frappe bien la confirmation
            panne_etape(
                "commit",
                EtapeOperation::AvantReponse,
                Effet::Delai(Duration::ZERO),
            ),
            panne_etape("commit", EtapeOperation::AvantReponse, Effet::Muet),
        ]
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A).avec_pannes(tard()),
            Spec::nouveau("r2", Genre::A).avec_pannes(tard()),
        ],
    )
    .await;
    let recues = condition_confirmation_recue(banc, &["r1", "r2"]);
    let appliquees: Condition = {
        let (s1, s2) = (banc.sim("r1"), banc.sim("r2"));
        Arc::new(move || {
            recues()
                && s1.confirmation_en_attente().is_none()
                && s2.confirmation_en_attente().is_none()
        })
    };
    let id = arret_brutal(
        banc,
        &["r1", "r2"],
        ReglagesTransaction::default(),
        appliquees,
    )
    .await;
    // les deux équipements ont la config voulue, la copie ne l'a pas : pas de succès inventé
    assert!(banc.commits_config().is_empty());
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == banc.arbre(&config_de(&format!("nouvelle-{nom}"))));
        assert!(banc.copie(nom).arbre == banc.depart());
    }
    assert_eq!(banc.noms_inacheves(), ["r1", "r2"]);
    // règle « revenir à la copie » : restaurer_copie, jamais finir la transaction
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&rapport, id),
        [
            ("r1".to_owned(), IssueReprise::Restauree),
            ("r2".to_owned(), IssueReprise::Restauree)
        ]
    );
    assert_eq!(clotures_de_reprise(banc, id).len(), 2);
    assert_repris(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-13
#[tokio::test]
async fn panne_futur_abandonne_garde_drop() {
    let Some(ids) = parent_ou_enfant("panne_futur_abandonne_garde_drop") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // le commit provisoire de r2 reste sans réponse : le futur est abandonné à cet instant
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "commit",
                EtapeOperation::Recu,
                Effet::Muet,
            )]),
        ],
    )
    .await;
    let (capture, garde) = installer_capture();
    let recu: Condition = {
        let (s1, s2) = (banc.sim("r1"), banc.sim("r2"));
        Arc::new(move || {
            ops_de(s1).iter().any(|o| o == "commit-confirme")
                && ops_de(s2).iter().any(|o| o == "commit-confirme")
        })
    };
    let id = arret_brutal(banc, &["r1", "r2"], ReglagesTransaction::default(), recu).await;
    drop(garde);
    // verrous fins rendus, événement ERROR d'effet incertain, marqueurs encore ouverts, rien en config
    assert!(
        banc.verrous.etat().est_vide(),
        "verrous fins rendus au drop"
    );
    let erreurs: Vec<EvenementVu> = capture
        .evenements()
        .into_iter()
        .filter(|e| {
            e.niveau == tracing::Level::ERROR
                && e.champs
                    .get("effet")
                    .is_some_and(|v| v.contains("incertain"))
        })
        .collect();
    assert!(!erreurs.is_empty(), "événement ERROR avec effet=incertain");
    assert_eq!(banc.noms_inacheves(), ["r1", "r2"]);
    assert!(banc.commits_config().is_empty());
    // la reprise est toujours possible
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    let issues = issues(&rapport, id);
    assert_eq!(
        issues,
        [
            ("r1".to_owned(), IssueReprise::Annulee),
            ("r2".to_owned(), IssueReprise::DejaALaCopie)
        ]
    );
    assert_repris(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn panne_reprise_equipement_injoignable_reste_a_resoudre() {
    let Some(ids) = parent_ou_enfant("panne_reprise_equipement_injoignable_reste_a_resoudre")
    else {
        return;
    };
    let (banc, id) = deux_equipements_interrompus(ids).await;
    // à la reprise, r2 est éteint
    banc.limiter_connexions("r2", 0);
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "la reprise ne rend pas d'erreur pour un équipement injoignable",
    );
    assert_eq!(
        issues(&rapport, id),
        [
            ("r1".to_owned(), IssueReprise::Annulee),
            ("r2".to_owned(), IssueReprise::AResoudre)
        ]
    );
    // r1 est restauré et clos ; r2 reste « à résoudre », sans rien écrire pour lui
    assert_eq!(
        clotures_de_reprise(banc, id),
        [("r1".to_owned(), "reprise : retour à la copie".to_owned())]
    );
    assert_eq!(banc.noms_inacheves(), ["r2"]);
    assert!(banc.running("r1") == banc.depart());
    // un nouvel appliquer sur r2 est refusé
    let txn = banc.transaction(&[("r2", config_de("autre"))]);
    let plan = ok(txn.planifier(&banc.ctx(), &banc.options()), "plan");
    let e = echec(txn.appliquer(&banc.ctx(), &plan, &banc.options()).await);
    match &e {
        ErreurTxn::TransactionInachevee {
            equipement,
            transaction,
            ..
        } => {
            assert_eq!(equipement.as_str(), "r2");
            assert_eq!(*transaction, id);
        }
        autre => panic!("TransactionInachevee attendue, obtenu {autre:?}"),
    }
    // r2 de nouveau joignable : la reprise le résout
    banc.rendre_joignable("r2");
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "seconde reprise",
    );
    assert_eq!(
        issues(&rapport, id),
        [("r2".to_owned(), IssueReprise::Annulee)]
    );
    assert_repris(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn panne_reprise_idempotente() {
    let Some(ids) = parent_ou_enfant("panne_reprise_idempotente") else {
        return;
    };
    // zéro transaction ouverte : aucun message, aucune connexion, aucun commit
    let vide = Banc::creer(ids.clone(), specs_a(2)).await;
    let avant = vide.dernier_commit();
    let rapport = ok(
        reprendre_transactions(&vide.ctx_neuf(), "alice", false).await,
        "reprise à vide",
    );
    assert!(rapport.transactions.is_empty() && rapport.en_attente.is_empty());
    assert!(vide.aucun_message());
    assert_eq!(vide.ouvertures(), 0);
    assert_eq!(vide.dernier_commit(), avant);

    // après une vraie reprise, la seconde ne fait rien
    let (banc, id) = deux_equipements_interrompus(ids).await;
    let premiere = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "première reprise",
    );
    assert_eq!(premiere.transactions.len(), 1);
    assert_eq!(premiere.transactions[0].id, id);
    for nom in ["r1", "r2"] {
        banc.sim(nom).vider_journal();
    }
    let avant = banc.dernier_commit();
    let ouvertures = banc.ouvertures();
    let seconde = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "seconde reprise",
    );
    assert!(seconde.transactions.is_empty() && seconde.en_attente.is_empty());
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), ouvertures);
    assert_eq!(banc.dernier_commit(), avant);
    assert_repris(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, NSO-TXN-HORSBANDE-03, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_changement_manuel_refuse_puis_ecraser() {
    let Some(ids) = parent_ou_enfant("panne_changement_manuel_refuse_puis_ecraser") else {
        return;
    };
    let (banc, id) = deux_equipements_interrompus(ids).await;
    // r1 revient seul (minuteur du commit confirmé), puis quelqu'un le modifie à la main
    banc.sim("r1").avancer(Duration::from_secs(3600));
    for ds in [Datastore::Running, Datastore::Candidate] {
        banc.sim("r1").remplacer_config(ds, config_de("manuelle"));
    }
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    // la reprise refuse d'écraser le changement manuel : r1 reste à résoudre, la différence est donnée
    assert_eq!(
        issues(&rapport, id),
        [
            ("r1".to_owned(), IssueReprise::AResoudre),
            ("r2".to_owned(), IssueReprise::Annulee)
        ]
    );
    assert_eq!(rapport.changements_manuels.len(), 1);
    let (transaction, equipement, difference) = &rapport.changements_manuels[0];
    assert_eq!(*transaction, id);
    assert_eq!(equipement.as_str(), "r1");
    assert!(!difference.changements().is_empty());
    assert!(
        banc.running("r1") == banc.arbre(&config_de("manuelle")),
        "rien écrasé"
    );
    assert_eq!(banc.noms_inacheves(), ["r1"]);
    assert!(banc.commits_config().is_empty());
    // avec l'option explicite, retour à la copie
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", true).await,
        "reprise avec --ecraser",
    );
    assert_eq!(
        issues(&rapport, id),
        [("r1".to_owned(), IssueReprise::Restauree)]
    );
    assert!(rapport.changements_manuels.is_empty());
    assert_repris(banc, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Magasin refusé au commit final
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn panne_disque_plein_non_testable() {
    // exigence-na: BRIEF-TEST-6 disque plein, pas de point d'injection dans M3 (reporté)
    let Some(ids) = parent_ou_enfant("panne_disque_plein_non_testable") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            // la confirmation de r2 traîne : le temps d'écrire ailleurs dans la copie de r1
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![
                ignorer_premier_commit(),
                panne_etape(
                    "commit",
                    EtapeOperation::Recu,
                    Effet::Delai(Duration::from_millis(400)),
                ),
            ]),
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
    let ecrire_ailleurs = async {
        let condition: Condition =
            Arc::new(move || ops_de(sim2).iter().any(|o| o == "commit-confirmation"));
        attendre(&condition).await;
        let copie = banc.copie("r1");
        let concurrent = banc.arbre(&config_de("concurrent"));
        let difference = ok(diff(&copie.arbre, &concurrent), "différence");
        ok(
            banc.magasin.valider_commit(NouveauCommit {
                auteur: "bob".to_owned(),
                message: "concurrent".to_owned(),
                horodatage: Horodatage(DEPART_MS + 700_000),
                changements: vec![ChangementEquipement::Config {
                    equipement: banc.id("r1"),
                    base: Some(copie.version),
                    difference,
                }],
            }),
            "écriture concurrente",
        );
    };
    let (resultat, ()) = tokio::join!(txn.appliquer(&ctx, &plan, &options), ecrire_ailleurs);
    let e = echec(resultat);
    // le magasin refuse (base obsolète) : refus certain, donc restauration puis Stockage ; jamais un succès
    assert!(
        matches!(&e, ErreurTxn::Stockage(ErreurStockage::BaseObsolete { .. })),
        "Stockage(BaseObsolete) attendue, obtenu {e:?}"
    );
    // les équipements sont ramenés à leur copie
    assert!(banc.running("r2") == banc.depart());
    assert!(banc.copie("r2").arbre == banc.depart());
    assert!(
        banc.running("r1") == banc.copie("r1").arbre,
        "r1 est ramené à sa copie"
    );
    // seule l'écriture concurrente est dans le magasin de config
    let commits = banc.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].auteur, "bob");
    assert_fins_inchange(banc, txn.id(), &["r1", "r2"]);
    assert!(banc.sim("r1").confirmation_en_attente().is_none());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: BRIEF-TEST-6, NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_copie_non_enregistree_puis_reprise() {
    let Some(ids) = parent_ou_enfant("panne_copie_non_enregistree_puis_reprise") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![
                ignorer_premier_commit(),
                panne_etape(
                    "commit",
                    EtapeOperation::Recu,
                    Effet::Delai(Duration::from_millis(400)),
                ),
            ]),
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
    // pendant que la confirmation de r2 traîne, le magasin devient indisponible pour ce fil
    let bloquer_le_magasin = async {
        let condition: Condition =
            Arc::new(move || ops_de(sim2).iter().any(|o| o == "commit-confirmation"));
        attendre(&condition).await;
        BLOQUEUR.with(|b| *b.borrow_mut() = banc.magasin.ecriture().ok());
    };
    let (resultat, ()) = tokio::join!(txn.appliquer(&ctx, &plan, &options), bloquer_le_magasin);
    BLOQUEUR.with(|b| drop(b.borrow_mut().take()));
    let e = echec(resultat);
    // la copie a peut-être été écrite : erreur du moteur, équipements laissés tels quels, jamais un succès
    assert!(matches!(e, ErreurTxn::CopieNonEnregistree { .. }), "{e:?}");
    assert!(!e.copie_certainement_inchangee());
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == banc.arbre(&config_de(&format!("nouvelle-{nom}"))),
            "{nom} : laissé tel quel"
        );
        assert!(
            banc.copie(nom).arbre == banc.depart(),
            "{nom} : copie inchangée"
        );
    }
    assert!(banc.commits_config().is_empty());
    assert_eq!(
        banc.noms_inacheves(),
        ["r1", "r2"],
        "les deux restent à résoudre"
    );
    // remède : la reprise revient à la copie (la relecture est la cible : pas un changement manuel)
    let rapport = ok(
        reprendre_transactions(&banc.ctx_neuf(), "alice", false).await,
        "reprise",
    );
    assert_eq!(
        issues(&rapport, txn.id()),
        [
            ("r1".to_owned(), IssueReprise::Restauree),
            ("r2".to_owned(), IssueReprise::Restauree)
        ]
    );
    assert!(rapport.changements_manuels.is_empty());
    assert_repris(banc, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Accès concurrents
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, NSO-TXN-CONCURRENCE-02
#[tokio::test]
async fn panne_acces_concurrents_vingt_transactions_cinq_equipements() {
    let Some(ids) = parent_ou_enfant("panne_acces_concurrents_vingt_transactions_cinq_equipements")
    else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(5)).await;
    let noms: Vec<String> = (1..=5).map(|i| format!("r{i}")).collect();
    // 20 ensembles de 1 à 3 équipements, qui se chevauchent
    let ensembles: Vec<Vec<usize>> = (0..20)
        .map(|k| {
            let taille = 1 + k % 3;
            let debut = (k * 2) % 5;
            let mut e: Vec<usize> = (0..taille).map(|i| (debut + i) % 5).collect();
            e.sort();
            e.dedup();
            e
        })
        .collect();
    let resultats = lancer_concurrentes(banc, &noms, &ensembles).await;
    assert_eq!(resultats.len(), 20);
    let reussies = resultats.iter().filter(|(_, r)| r.is_ok()).count();
    assert!(reussies >= 1, "au moins une transaction passe");
    let verdict = verifier_concurrentes(banc, &noms, &ensembles, &resultats);
    assert!(verdict.is_ok(), "{verdict:?}");
}
