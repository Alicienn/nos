//! Tests d'acceptation (WP217T) du commit confirmé demandé par l'utilisateur sur plusieurs
//! équipements et du retour automatique (contrat J2, WP203, §4 et §5) : lancer avec un délai,
//! confirmer, annuler, prolonger, expirer, reprendre après un arrêt, refus des équipements sans
//! `:confirmed-commit:1.1`.
//!
//! Écrits contre les signatures et la documentation du contrat (`nos-txn::confirme`, proposition
//! `WP203-contrat-j2-txn-devices.md`, §4 et §5), sans lire d'implémentation. Équipements d'en face :
//! le simulateur J2 de `nos-testkit` (SSH réel, local).
//!
//! Notes de conception des tests :
//!
//! - Aucune attente réelle de 600 s : les minuteurs des simulateurs sont sur l'horloge **manuelle**
//!   du simulateur (`PoigneeSimulateur::avancer`) et l'horloge du serveur (`Horloge` du contexte) est
//!   une horloge de test réglée en parallèle (`Banc::avancer`). Le temps « en pause » de `tokio` n'est
//!   pas utilisé : les échanges SSH sont réels et un temps qui saute les romprait.
//! - Modèle de processus de J2 : la CLI sort après chaque commande ; « arrêt brutal » = le futur est
//!   abandonné, puis un **nouveau contexte** (`ctx_neuf`, verrous fins neufs) travaille sur le même
//!   magasin.
//! - Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
//!   `set_var` sans `unsafe` : chaque test relance le binaire de test sur lui seul (`--exact`) avec des
//!   variables posées par `Command::env` ; le parent vérifie que l'enfant a réussi, l'enfant porte les
//!   vraies assertions.
//! - Le contrat l'emporte sur la spec : `confirmer` après l'échéance rend `ConfirmationExpiree` ; un
//!   équipement injoignable à la reprise n'est pas une erreur (`IssueReprise::AResoudre`).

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
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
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
use nos_txn::confirme::{
    EtatConfirmation, MarqueAttente, OptionsConfirmation, analyser_message_attente,
    analyser_message_confirmation_en_cours, annuler, confirmer, etat_confirmations,
    message_attente, message_confirmation_en_cours, prolonger,
};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::suivi::{GenreMarque, IdTransaction, TransactionInachevee, analyser_message};
use nos_txn::transaction::{
    ContexteTransaction, FournisseurEquipement, GenreMarqueEquipement, Horloge, IssueReprise,
    OptionsTransaction, RapportTransaction, ResultatTransaction, Transaction,
    analyser_message_equipement, reprendre_transactions, transactions_multiples_inachevees,
};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

#[allow(dead_code)]
const NS: &str = "urn:nos:wp217t";
#[allow(dead_code)]
const NOM_MODULE: &str = "nos-wp217t";
#[allow(dead_code)]
const VAR_UTILISATEUR: &str = "NOS_WP217T_UTILISATEUR";
#[allow(dead_code)]
const VAR_MOT_DE_PASSE: &str = "NOS_WP217T_MOT_DE_PASSE";
#[allow(dead_code)]
const VAR_ENFANT: &str = "NOS_WP217T_ENFANT";
#[allow(dead_code)]
const URI_ROLLBACK: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
#[allow(dead_code)]
const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp217t}conf/{urn:nos:wp217t}interface\n    cles: [nom]\n";
#[allow(dead_code)]
const DEPART_MS: u64 = 1_700_000_000_000;

#[allow(dead_code)]
const MODULE_YANG: &str = r#"module nos-wp217t {
  yang-version 1.1;
  namespace "urn:nos:wp217t";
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

/// Horloge du serveur pour les tests : ne bouge que par `avancer` (aucune lecture ne la fait avancer),
/// réglée en parallèle de celle des simulateurs (`Banc::avancer`).
#[allow(dead_code)]
struct HorlogeTest(AtomicU64);

#[allow(dead_code)]
impl HorlogeTest {
    fn nouvelle() -> HorlogeTest {
        HorlogeTest(AtomicU64::new(DEPART_MS))
    }

    fn avancer(&self, duree: Duration) {
        self.0.fetch_add(duree.as_millis() as u64, Ordering::SeqCst);
    }
}

#[allow(dead_code)]
impl Horloge for HorlogeTest {
    fn maintenant(&self) -> Horodatage {
        Horodatage(self.0.load(Ordering::SeqCst))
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
    /// `candidate` et `:confirmed-commit:1.0` seul.
    V10,
}

#[allow(dead_code)]
impl Genre {
    fn profil(self) -> &'static str {
        match self {
            Genre::A | Genre::B | Genre::V10 => "p-candidate-valide",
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
    ignorer_minuteur: bool,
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
            ignorer_minuteur: false,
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

    fn sans_minuteur(mut self) -> Spec {
        self.ignorer_minuteur = true;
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
    cfg.ignorer_minuteur = spec.ignorer_minuteur;
    match spec.genre {
        Genre::A => {}
        Genre::ASansValidate => cfg.avec_validate = false,
        Genre::V10 => {
            cfg = cfg.avec_commit_confirme(VersionCommitConfirme::V1_0);
        }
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

    /// Fait avancer d'un même temps l'horloge du serveur et celle de chaque simulateur.
    fn avancer(&self, duree: Duration) {
        self.horloge.avancer(duree);
        for sim in self.sims.values() {
            sim.avancer(duree);
        }
    }

    fn maintenant(&self) -> Horodatage {
        self.horloge.maintenant()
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
        // `<confirmed/>` d'abord : une prolongation porte `<confirmed/>` ET `<persist-id>`
        // (RFC 6241 § 8.4.1) ; seule une confirmation a `<persist-id>` sans `<confirmed/>`
        "commit" if a_enfant("confirmed") => "commit-confirme".to_owned(),
        "commit" if a_enfant("persist-id") => "commit-confirmation".to_owned(),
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
// Aides propres au commit confirmé
// ---------------------------------------------------------------------------------------

/// Un commit confirmé lancé par l'utilisateur.
#[allow(dead_code)]
struct Lancement {
    id: IdTransaction,
    jeton: String,
    jusqu_a: Horodatage,
}

#[allow(dead_code)]
fn secondes(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// Config attendue de `nom` après un lancement par `lancer`.
#[allow(dead_code)]
fn nouvelle_config(banc: &Banc, nom: &str) -> ArbreDonnees {
    banc.arbre(&config_de(&format!("nouvelle-{nom}")))
}

/// Lance `appliquer` avec `--confirme` sur les équipements `noms` (une description par équipement).
/// Sans délai : celui des réglages (`delai_confirmation`).
#[allow(dead_code)]
async fn lancer(
    banc: &'static Banc,
    noms: &[&str],
    delai: Option<Duration>,
    persist: Option<&str>,
    message: &str,
) -> Lancement {
    let voulues: Vec<(&str, NoeudXml)> = noms
        .iter()
        .map(|n| (*n, config_de(&format!("nouvelle-{n}"))))
        .collect();
    let txn = banc.transaction(&voulues);
    let ctx = banc.ctx();
    let mut options = OptionsTransaction::nouvelles("alice", message);
    options.confirme = Some(delai.unwrap_or(ctx.reglages.delai_confirmation));
    options.persist = persist.map(str::to_owned);
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    match rapport.resultat {
        ResultatTransaction::EnAttente {
            jusqu_a,
            persist_id,
        } => Lancement {
            id: txn.id(),
            jeton: persist_id,
            jusqu_a,
        },
        autre => panic!("EnAttente attendue, obtenu {autre:?}"),
    }
}

#[allow(dead_code)]
fn options_conf(auteur: &str) -> OptionsConfirmation {
    OptionsConfirmation::nouvelles(auteur)
}

/// Les confirmations non terminées à l'heure du serveur.
#[allow(dead_code)]
fn etat(banc: &Banc) -> Vec<nos_txn::confirme::ConfirmationEnCours> {
    ok(
        etat_confirmations(&banc.magasin, banc.maintenant()),
        "état des confirmations",
    )
}

/// L'opération doit échouer : rend l'erreur.
#[allow(dead_code)]
fn erreur<T: std::fmt::Debug>(resultat: Result<T, ErreurTxn>) -> ErreurTxn {
    match resultat {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
}

/// Vide le journal de chaque simulateur et remet à zéro le compteur de connexions.
#[allow(dead_code)]
fn repartir_de_zero(banc: &Banc) {
    for sim in banc.sims.values() {
        sim.vider_journal();
    }
    banc.connecteur.ouvertures.store(0, Ordering::SeqCst);
}

/// Toutes les marques « clôture » d'un équipement pour la transaction, avec leur raison.
#[allow(dead_code)]
fn clotures_de(banc: &Banc, id: IdTransaction) -> Vec<(String, String)> {
    banc.fins_de(id)
        .into_iter()
        .filter_map(|m| match m {
            Marque::ClotureEquipement {
                equipement, raison, ..
            } => Some((equipement, raison)),
            _ => None,
        })
        .collect()
}

/// L'équipement a rendu ses verrous (quelques essais : la fermeture d'une session coupée est
/// constatée côté équipement).
#[allow(dead_code)]
async fn attendre_verrous_rendus(banc: &'static Banc, noms: &[&str]) {
    for nom in noms {
        assert!(
            banc.autre_client_verrouille(nom).await,
            "{nom} : verrou jamais rendu"
        );
    }
}

/// Dernier message de commit qui se lit comme un marqueur d'attente.
#[allow(dead_code)]
fn marqueurs_attente(banc: &Banc) -> Vec<(ResumeCommit, MarqueAttente)> {
    banc.commits()
        .into_iter()
        .filter_map(|c| analyser_message_attente(&c.message).map(|m| (c, m)))
        .collect()
}

// ---------------------------------------------------------------------------------------
// Lancement
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1, NSO-TXN-CONFIRME-02, NSO-TXN-CONFIRME-05
#[tokio::test]
async fn confirme_lancer_delai_par_defaut() {
    let Some(ids) = parent_ou_enfant("confirme_lancer_delai_par_defaut") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    assert_eq!(banc.ctx().reglages.delai_confirmation, secondes(600));
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    assert_eq!(l.jeton, format!("nos-{}", l.id));
    assert_eq!(l.jusqu_a, Horodatage(DEPART_MS + 600_000));
    for nom in ["r1", "r2"] {
        let sim = banc.sim(nom);
        assert_eq!(
            texte_de(sim, "commit-confirme", "confirm-timeout"),
            Some("600".to_owned()),
            "{nom} : délai"
        );
        assert_eq!(
            texte_de(sim, "commit-confirme", "persist"),
            Some(l.jeton.clone()),
            "{nom} : jeton"
        );
        assert!(
            banc.running(nom) == nouvelle_config(banc, nom),
            "{nom} : running montre la nouvelle config"
        );
        // pas de commit de confirmation : l'équipement attend
        assert!(!ops_de(sim).iter().any(|o| o == "commit-confirmation"));
    }
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].etat, EtatConfirmation::EnAttente);
    assert_eq!(attentes[0].marque.id, l.id);
    assert_eq!(attentes[0].marque.jeton, l.jeton);
    assert_eq!(attentes[0].marque.jusqu_a, l.jusqu_a);
    assert_eq!(attentes[0].auteur, "alice");
    assert_eq!(noms_de(&attentes[0].marque.equipements), ["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirme_delai_explicite_et_jeton_utilisateur() {
    let Some(ids) = parent_ou_enfant("confirme_delai_explicite_et_jeton_utilisateur") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(
        banc,
        &["r1", "r2"],
        Some(secondes(90)),
        Some("mon-jeton"),
        "",
    )
    .await;

    assert_eq!(l.jeton, "mon-jeton");
    assert_eq!(l.jusqu_a, Horodatage(DEPART_MS + 90_000));
    for nom in ["r1", "r2"] {
        let sim = banc.sim(nom);
        assert_eq!(
            texte_de(sim, "commit-confirme", "confirm-timeout"),
            Some("90".to_owned())
        );
        assert_eq!(
            texte_de(sim, "commit-confirme", "persist"),
            Some("mon-jeton".to_owned())
        );
    }
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].marque.jeton, "mon-jeton");
}

// exigence: NSO-TXN-CONFIRME-02, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_aucun_commit_de_config_avant_confirmation() {
    let Some(ids) = parent_ou_enfant("confirme_aucun_commit_de_config_avant_confirmation") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let versions: Vec<NumeroCommit> = ["r1", "r2"].iter().map(|n| banc.copie(n).version).collect();
    let l = lancer(banc, &["r1", "r2"], None, None, "deploy 3").await;

    // le magasin n'a que des marqueurs : un début par équipement, puis l'attente
    let commits = banc.commits();
    assert_eq!(commits.len(), 3, "2 débuts et 1 attente : {commits:?}");
    assert!(banc.commits_config().is_empty());
    assert_eq!(banc.debuts_de(l.id), ["r1", "r2"]);
    assert_eq!(marqueurs_attente(banc).len(), 1);
    for (i, nom) in ["r1", "r2"].iter().enumerate() {
        assert_eq!(
            banc.copie(nom).version,
            versions[i],
            "{nom} : copie inchangée"
        );
        assert!(banc.copie(nom).arbre == banc.depart());
    }
}

// exigence: RFC6241-8.4.1-MUST-1, BRIEF-TRACE-1
#[tokio::test]
async fn confirme_echeance_utc_enregistree() {
    let Some(ids) = parent_ou_enfant("confirme_echeance_utc_enregistree") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], Some(secondes(300)), None, "").await;

    let attendu = DEPART_MS + 300_000;
    assert_eq!(l.jusqu_a, Horodatage(attendu));
    let marqueurs = marqueurs_attente(banc);
    assert_eq!(marqueurs.len(), 1);
    assert_eq!(marqueurs[0].1.jusqu_a, Horodatage(attendu));
    assert!(
        marqueurs[0]
            .0
            .message
            .contains(&format!("jusqu'à {attendu},")),
        "millisecondes UTC dans le marqueur : {}",
        marqueurs[0].0.message
    );
    // l'horloge « murale » du serveur change : l'échéance enregistrée ne bouge pas
    banc.horloge.avancer(secondes(3600));
    let lu = ok(
        etat_confirmations(&banc.magasin, Horodatage(DEPART_MS + 7_200_000)),
        "état",
    );
    assert_eq!(lu.len(), 1);
    assert_eq!(lu[0].marque.jusqu_a, Horodatage(attendu));
}

// ---------------------------------------------------------------------------------------
// Marqueurs (fonctions pures)
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TRACE-1
#[test]
fn confirme_marqueur_attente_format() {
    let eq = |nom: &str| ok(IdEquipement::nouveau(nom), "identifiant");
    let id = IdTransaction::depuis_valeur(7);
    let mut marque = MarqueAttente {
        id,
        jusqu_a: Horodatage(1_700_000_090_000),
        jeton: "nos-0000000000000007".to_owned(),
        equipements: vec![eq("r1"), eq("r2")],
        message: "deploy 7\nsuite sur une deuxième ligne".to_owned(),
    };
    let derniere = "transaction 0000000000000007 : attente (jusqu'à 1700000090000, jeton nos-0000000000000007, équipements r1,r2)";
    let texte = message_attente(&marque);
    assert_eq!(
        texte,
        format!("deploy 7\nsuite sur une deuxième ligne\n\n{derniere}")
    );
    assert_eq!(analyser_message_attente(&texte), Some(marque.clone()));
    // J1 inchangé : il ne reconnaît pas ce marqueur
    assert!(analyser_message(&texte).is_none());
    assert!(analyser_message(derniere).is_none());

    // message vide : le marqueur seul
    marque.message = String::new();
    let seul = message_attente(&marque);
    assert_eq!(seul, derniere);
    assert_eq!(analyser_message_attente(&seul), Some(marque));

    // autres textes : jamais reconnus, jamais de panique
    for autre in [
        "",
        "rien",
        "transaction 0000000000000001",
        "transaction 0000000000000001 : début (équipement r1, empreinte aa)",
        "transaction 0000000000000001 : échec (effet inchange)",
        "transaction 0000000000000001 : attente (jusqu'à abc, jeton x, équipements r1)",
    ] {
        assert!(analyser_message_attente(autre).is_none(), "{autre:?}");
    }

    // marqueur « confirmation en cours »
    let en_cours = message_confirmation_en_cours(id, "nos-0000000000000007");
    assert_eq!(
        en_cours,
        "transaction 0000000000000007 : confirmation en cours (jeton nos-0000000000000007)"
    );
    assert_eq!(
        analyser_message_confirmation_en_cours(&en_cours),
        Some((id, "nos-0000000000000007".to_owned()))
    );
    assert!(analyser_message(&en_cours).is_none());
    assert!(analyser_message_attente(&en_cours).is_none());
    assert!(analyser_message_confirmation_en_cours(derniere).is_none());
}

// ---------------------------------------------------------------------------------------
// Expiration et reprise
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1, RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn confirme_expire_sans_confirmation() {
    let Some(ids) = parent_ou_enfant("confirme_expire_sans_confirmation") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(601));
    // retour fait par les équipements eux-mêmes
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == banc.depart(),
            "{nom} : retour automatique"
        );
    }
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].etat, EtatConfirmation::Expiree);

    // la commande suivante constate par relecture et clôt
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        rapport.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.raison, "expirée");
    assert!(
        t.equipements
            .iter()
            .all(|(_, issue)| *issue == IssueReprise::DejaALaCopie),
        "{:?}",
        t.equipements
    );
    let mut clotures = clotures_de(banc, l.id);
    clotures.sort();
    assert_eq!(
        clotures,
        [
            ("r1".to_owned(), "expirée".to_owned()),
            ("r2".to_owned(), "expirée".to_owned())
        ]
    );
    assert!(banc.inachevees().is_empty());
    assert!(etat(banc).is_empty());
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-5
#[tokio::test]
async fn confirme_arret_brutal_delai_passe() {
    let Some(ids) = parent_ou_enfant("confirme_arret_brutal_delai_passe") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    // arrêt brutal : plus rien du processus ; l'échéance passe pendant qu'il est arrêté
    banc.avancer(secondes(700));
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        rapport.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.raison, "expirée");
    let noms: Vec<String> = t
        .equipements
        .iter()
        .map(|(e, _)| e.as_str().to_owned())
        .collect();
    assert_eq!(noms, ["r1", "r2"]);
    assert_eq!(clotures_de(banc, l.id).len(), 2);
    assert!(banc.inachevees().is_empty());
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: NSO-TXN-CONFIRME-05, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_equipement_injoignable_au_constat() {
    let Some(ids) = parent_ou_enfant("confirme_equipement_injoignable_au_constat") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(601));
    banc.limiter_connexions("r2", 0);
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        rapport.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    let issue = |nom: &str| {
        t.equipements
            .iter()
            .find(|(e, _)| e.as_str() == nom)
            .map(|(_, i)| *i)
    };
    assert_eq!(issue("r1"), Some(IssueReprise::DejaALaCopie));
    assert_eq!(issue("r2"), Some(IssueReprise::AResoudre));
    // r1 est clos, r2 reste ouvert « à resynchroniser »
    assert_eq!(
        clotures_de(banc, l.id),
        [("r1".to_owned(), "expirée".to_owned())]
    );
    assert_eq!(banc.noms_inacheves(), ["r2"]);
    // et r2 refuse une autre transaction
    let autre = banc.transaction(&[("r2", config_de("autre"))]);
    let options = banc.options();
    let plan = ok(autre.planifier(&ctx, &options), "plan");
    let e = echec(autre.appliquer(&ctx, &plan, &options).await);
    assert!(
        matches!(&e, ErreurTxn::TransactionInachevee { equipement, transaction, .. }
            if equipement.as_str() == "r2" && *transaction == l.id),
        "{e:?}"
    );

    // l'équipement revient : une nouvelle reprise le clôt
    banc.rendre_joignable("r2");
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise 2",
    );
    assert!(rapport.transactions.iter().any(|t| t.id == l.id));
    assert!(banc.inachevees().is_empty());
    assert_eq!(clotures_de(banc, l.id).len(), 2);
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: BRIEF-PRUD-1
#[tokio::test]
async fn confirme_equipement_qui_ne_revient_pas_seul() {
    let Some(ids) = parent_ou_enfant("confirme_equipement_qui_ne_revient_pas_seul") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).sans_minuteur(),
        ],
    )
    .await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(601));
    assert!(banc.running("r1") == banc.depart(), "r1 revient seul");
    assert!(
        banc.running("r2") == nouvelle_config(banc, "r2"),
        "r2 ignore son minuteur"
    );
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        rapport.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    let issue = |nom: &str| {
        t.equipements
            .iter()
            .find(|(e, _)| e.as_str() == nom)
            .map(|(_, i)| *i)
    };
    assert_eq!(issue("r1"), Some(IssueReprise::DejaALaCopie));
    assert!(
        matches!(
            issue("r2"),
            Some(IssueReprise::Annulee | IssueReprise::Restauree)
        ),
        "r2 doit être ramené par la reprise : {:?}",
        issue("r2")
    );
    assert!(banc.inachevees().is_empty());
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-6
#[tokio::test]
async fn confirme_reprise_changement_manuel_refuse() {
    let Some(ids) = parent_ou_enfant("confirme_reprise_changement_manuel_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(601));
    // quelqu'un change r1 à la main après le retour automatique
    banc.sim("r1")
        .remplacer_config(Datastore::Running, config_de("manuelle"));
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    assert!(
        rapport
            .changements_manuels
            .iter()
            .any(|(id, eq, _)| *id == l.id && eq.as_str() == "r1"),
        "changement manuel signalé"
    );
    assert!(
        banc.running("r1") == banc.arbre(&config_de("manuelle")),
        "rien n'est écrasé sans --ecraser"
    );
    assert_eq!(banc.noms_inacheves(), ["r1"]);
    assert!(banc.running("r2") == banc.depart());

    // avec --ecraser : retour à la copie
    ok(
        reprendre_transactions(&ctx, "alice", true).await,
        "reprise --ecraser",
    );
    assert!(banc.running("r1") == banc.depart());
    assert!(banc.inachevees().is_empty());
    assert!(banc.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Confirmer
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-3, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn confirme_confirmer_avant_la_fin() {
    let Some(ids) = parent_ou_enfant("confirme_confirmer_avant_la_fin") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(100));
    repartir_de_zero(banc);
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        confirmer(&ctx, None, &options_conf("alice")).await,
        "confirmer",
    );
    let ResultatTransaction::Appliquee { version } = rapport.resultat else {
        panic!("Appliquee attendue : {:?}", rapport.resultat);
    };
    assert_eq!(rapport.id, l.id);
    assert_eq!(noms_de(&rapport.equipements), ["r1", "r2"]);

    for nom in ["r1", "r2"] {
        let ops = ops_de(banc.sim(nom));
        let conf = present(
            ops.iter().position(|o| o == "commit-confirmation"),
            "commit de confirmation",
        );
        let relecture = present(
            ops.iter().rposition(|o| o == "get-config:running"),
            "relecture",
        );
        assert!(
            conf < relecture,
            "{nom} : relecture après la confirmation : {ops:?}"
        );
        assert_eq!(
            texte_de(banc.sim(nom), "commit-confirmation", "persist-id"),
            Some(l.jeton.clone())
        );
        assert!(!ops.iter().any(|o| o.starts_with("cancel-commit")));
    }
    // un seul commit de config, pour tous ; marqueurs clos par le succès
    let commits = banc.commits_config();
    assert_eq!(commits.len(), 1, "{commits:?}");
    assert_eq!(commits[0].numero, version);
    assert_eq!(noms_de(&commits[0].equipements), ["r1", "r2"]);
    assert_eq!(Some(version), banc.dernier_commit());
    assert!(
        commits[0]
            .message
            .ends_with(&format!("transaction {}", l.id))
    );
    assert!(banc.inachevees().is_empty());
    assert!(etat(banc).is_empty());
    // avancer ensuite les horloges ne change plus rien
    banc.avancer(secondes(5000));
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == nouvelle_config(banc, nom), "{nom}");
        assert!(
            banc.copie(nom).arbre == nouvelle_config(banc, nom),
            "{nom} : copie"
        );
    }
}

// exigence: RFC6241-8.4.1-MUST-1
#[tokio::test]
async fn confirme_confirmer_apres_expiration_refuse() {
    let Some(ids) = parent_ou_enfant("confirme_confirmer_apres_expiration_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(700));
    repartir_de_zero(banc);
    let avant = banc.commits().len();
    let ctx = banc.ctx_neuf();
    let e = erreur(confirmer(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(
        matches!(&e, ErreurTxn::ConfirmationExpiree { transaction, jusqu_a }
            if *transaction == l.id && *jusqu_a == l.jusqu_a),
        "{e:?}"
    );
    // rien n'est envoyé, rien n'est écrit
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert_eq!(banc.commits().len(), avant);
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirme_jeton_invalide() {
    let Some(ids) = parent_ou_enfant("confirme_jeton_invalide") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    repartir_de_zero(banc);
    let avant = banc.commits().len();
    let ctx = banc.ctx_neuf();
    let mut options = options_conf("alice");
    options.persist_id = Some("faux-jeton".to_owned());
    let e = erreur(confirmer(&ctx, Some(l.id), &options).await);
    assert!(matches!(e, ErreurTxn::JetonInvalide { .. }), "{e:?}");
    assert!(
        !e.to_string().contains("faux-jeton"),
        "le jeton n'est pas recopié"
    );
    assert!(banc.aucun_message());
    assert_eq!(banc.commits().len(), avant);
    // l'attente reste valable
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].etat, EtatConfirmation::EnAttente);
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == nouvelle_config(banc, nom), "{nom}");
    }
    // le bon jeton réussit ensuite
    options.persist_id = Some(l.jeton.clone());
    let rapport = ok(confirmer(&ctx, Some(l.id), &options).await, "confirmer");
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    assert_eq!(banc.commits_config().len(), 1);
}

// exigence: NSO-CLI-CONFIG-07, BRIEF-TRACE-1
#[tokio::test]
async fn confirme_message_d_origine_conserve() {
    let Some(ids) = parent_ou_enfant("confirme_message_d_origine_conserve") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let t1 = lancer(banc, &["r1"], None, None, "deploy 7").await;
    let t2 = lancer(banc, &["r2"], None, None, "deploy 8").await;
    let ctx = banc.ctx_neuf();

    // sans message : celui du lancement, l'identifiant, l'auteur de la confirmation
    ok(
        confirmer(&ctx, Some(t1.id), &options_conf("bob")).await,
        "confirmer 1",
    );
    // avec message : c'est celui-là
    let mut options = options_conf("carole");
    options.message = Some("autre message".to_owned());
    ok(confirmer(&ctx, Some(t2.id), &options).await, "confirmer 2");

    let commits = banc.commits_config();
    assert_eq!(commits.len(), 2, "{commits:?}");
    let c1 = present(
        commits.iter().find(|c| noms_de(&c.equipements) == ["r1"]),
        "commit de t1",
    );
    assert!(c1.message.starts_with("deploy 7"), "{}", c1.message);
    assert!(c1.message.ends_with(&format!("transaction {}", t1.id)));
    assert_eq!(c1.auteur, "bob");
    let c2 = present(
        commits.iter().find(|c| noms_de(&c.equipements) == ["r2"]),
        "commit de t2",
    );
    assert!(c2.message.starts_with("autre message"), "{}", c2.message);
    assert!(!c2.message.contains("deploy 8"));
    assert!(c2.message.ends_with(&format!("transaction {}", t2.id)));
    assert_eq!(c2.auteur, "carole");
}

// exigence: RFC6241-8.4.1-MUST-3, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_ambigue_sans_identifiant() {
    let Some(ids) = parent_ou_enfant("confirme_ambigue_sans_identifiant") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let t1 = lancer(banc, &["r1"], Some(secondes(300)), None, "").await;
    let t2 = lancer(banc, &["r2"], Some(secondes(100)), None, "").await;

    repartir_de_zero(banc);
    let avant = banc.commits().len();
    let ctx = banc.ctx_neuf();
    for e in [
        erreur(confirmer(&ctx, None, &options_conf("alice")).await),
        erreur(annuler(&ctx, None, &options_conf("alice")).await),
    ] {
        // de la plus proche à la plus lointaine échéance
        assert!(
            matches!(&e, ErreurTxn::ConfirmationAmbigue { en_attente }
                if *en_attente == [t2.id, t1.id]),
            "{e:?}"
        );
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.commits().len(), avant);
}

// exigence: BRIEF-PRUD-1, NSO-TXN-CONFIRME-02
#[tokio::test]
async fn confirme_confirmation_verifie_la_config_relue() {
    let Some(ids) = parent_ou_enfant("confirme_confirmation_verifie_la_config_relue") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    // quelqu'un change r1 à la main pendant l'attente : la config relue n'est plus celle du plan
    banc.sim("r1")
        .remplacer_config(Datastore::Running, config_de("modif-manuelle"));
    banc.avancer(secondes(100));
    let ctx = banc.ctx_neuf();
    let e = erreur(confirmer(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(
        matches!(&e, ErreurTxn::VerificationEchouee { equipement, .. }
            if equipement.as_str() == "r1"),
        "{e:?}"
    );
    // retour à la copie de tous les équipements
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-5, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_equipement_redemarre_pendant_l_attente() {
    let Some(ids) = parent_ou_enfant("confirme_equipement_redemarre_pendant_l_attente") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    // r2 redémarre : il oublie le commit en attente et revient à l'état d'avant
    banc.sim("r2").redemarrer();
    banc.avancer(secondes(100));
    let ctx = banc.ctx_neuf();
    let e = erreur(confirmer(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(e.to_string().contains("r2"), "l'erreur nomme r2 : {e}");
    // r1, éventuellement déjà confirmé, est ramené à la copie ; aucun commit de config
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Annuler
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.4.1-MUST-2, NSO-CLI-CONFIG-07
#[tokio::test]
async fn confirme_annuler_explicite() {
    let Some(ids) = parent_ou_enfant("confirme_annuler_explicite") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    banc.avancer(secondes(100));
    repartir_de_zero(banc);
    let ctx = banc.ctx_neuf();
    let rapport = ok(annuler(&ctx, None, &options_conf("alice")).await, "annuler");
    assert_eq!(rapport.id, l.id);
    assert_eq!(rapport.resultat, ResultatTransaction::RienAFaire);
    assert_eq!(noms_de(&rapport.equipements), ["r1", "r2"]);
    assert_eq!(rapport.clotures.len(), 2);

    for nom in ["r1", "r2"] {
        let sim = banc.sim(nom);
        assert!(
            ops_de(sim).iter().any(|o| o == "cancel-commit:persist-id"),
            "{nom} : cancel-commit avec persist-id : {:?}",
            ops_de(sim)
        );
        assert_eq!(
            texte_de(sim, "cancel-commit:persist-id", "persist-id"),
            Some(l.jeton.clone())
        );
        // retour immédiat, vérifié par relecture
        assert!(ops_de(sim).iter().any(|o| o == "get-config:running"));
        assert!(banc.running(nom) == banc.depart());
    }
    let mut clotures = clotures_de(banc, l.id);
    clotures.sort();
    assert_eq!(
        clotures,
        [
            ("r1".to_owned(), "annulée".to_owned()),
            ("r2".to_owned(), "annulée".to_owned())
        ]
    );
    assert!(banc.inachevees().is_empty());
    assert!(etat(banc).is_empty());
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    // l'horloge qui passe l'ancienne échéance ne change rien
    banc.avancer(secondes(5000));
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.4.1-MUST-2
#[tokio::test]
async fn confirme_annuler_inconnue() {
    let Some(ids) = parent_ou_enfant("confirme_annuler_inconnue") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    repartir_de_zero(banc);
    let ctx = banc.ctx_neuf();

    // identifiant inconnu
    let inconnu = IdTransaction::depuis_valeur(999);
    let e = erreur(annuler(&ctx, Some(inconnu), &options_conf("alice")).await);
    assert!(
        matches!(&e, ErreurTxn::ConfirmationInconnue { transaction: Some(t) } if *t == inconnu),
        "{e:?}"
    );
    // aucune attente et pas d'identifiant
    let e = erreur(annuler(&ctx, None, &options_conf("alice")).await);
    assert!(
        matches!(e, ErreurTxn::ConfirmationInconnue { transaction: None }),
        "{e:?}"
    );
    assert!(banc.aucun_message());

    // déjà terminée : confirmée, puis demandes répétées
    let l = lancer(banc, &["r1"], None, None, "").await;
    ok(
        confirmer(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer",
    );
    repartir_de_zero(banc);
    let avant = banc.commits().len();
    let e = erreur(annuler(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(matches!(e, ErreurTxn::ConfirmationInconnue { .. }), "{e:?}");
    let e = erreur(confirmer(&ctx, Some(l.id), &options_conf("alice")).await);
    assert!(matches!(e, ErreurTxn::ConfirmationInconnue { .. }), "{e:?}");
    assert!(banc.aucun_message());
    assert_eq!(banc.commits().len(), avant);
    assert!(banc.running("r1") == nouvelle_config(banc, "r1"));
}

// ---------------------------------------------------------------------------------------
// Prolonger
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.4.1-MUST-1, RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirme_prolonger_nouveau_delai() {
    let Some(ids) = parent_ou_enfant("confirme_prolonger_nouveau_delai") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], Some(secondes(100)), None, "").await;

    banc.avancer(secondes(50));
    repartir_de_zero(banc);
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        prolonger(&ctx, None, secondes(120), &options_conf("alice")).await,
        "prolonger",
    );
    // « maintenant » relevé avant le premier commit : 50 s après le lancement
    let nouvelle = Horodatage(DEPART_MS + 50_000 + 120_000);
    assert_eq!(
        rapport.resultat,
        ResultatTransaction::EnAttente {
            jusqu_a: nouvelle,
            persist_id: l.jeton.clone()
        }
    );
    for nom in ["r1", "r2"] {
        let sim = banc.sim(nom);
        assert!(ops_de(sim).iter().any(|o| o == "commit-confirme"), "{nom}");
        assert_eq!(
            texte_de(sim, "commit-confirme", "persist"),
            Some(l.jeton.clone())
        );
        assert_eq!(
            texte_de(sim, "commit-confirme", "confirm-timeout"),
            Some("120".to_owned())
        );
    }
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].marque.jusqu_a, nouvelle);
    assert_eq!(attentes[0].marque.jeton, l.jeton);
    assert_eq!(attentes[0].etat, EtatConfirmation::EnAttente);

    // à l'ancienne échéance (100 s) rien ne revient
    banc.avancer(secondes(51));
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == nouvelle_config(banc, nom),
            "{nom} : avant la nouvelle échéance"
        );
    }
    assert_eq!(etat(banc)[0].etat, EtatConfirmation::EnAttente);
    // à la nouvelle (170 s) tout revient : 101 s + 70 s = 171 s
    banc.avancer(secondes(70));
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == banc.depart(),
            "{nom} : après la nouvelle échéance"
        );
    }
    assert_eq!(etat(banc)[0].etat, EtatConfirmation::Expiree);
    assert!(banc.commits_config().is_empty());
}

// ---------------------------------------------------------------------------------------
// Refus avant toute connexion
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-CONFIRME-04
#[tokio::test]
async fn confirme_refuse_equipement_sans_commit_confirme() {
    let Some(ids) = parent_ou_enfant("confirme_refuse_equipement_sans_commit_confirme") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![Spec::nouveau("r1", Genre::A), Spec::nouveau("r2", Genre::B)],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let mut options = banc.options();
    options.confirme = Some(secondes(600));
    let e = erreur(txn.planifier(&ctx, &options).map(|_| ()));
    assert!(
        matches!(&e, ErreurTxn::ConfirmationNonSupportee { equipements }
            if noms_de(equipements) == ["r2"]),
        "{e:?}"
    );
    assert_eq!(banc.ouvertures(), 0, "aucune connexion");
    assert!(banc.aucun_message());
    assert!(banc.commits().is_empty(), "aucun marqueur");
}

// exigence: NSO-TXN-CONFIRME-04, RFC6241-8.4.1-MUST-2
#[tokio::test]
async fn confirme_refuse_equipement_en_1_0_seulement() {
    let Some(ids) = parent_ou_enfant("confirme_refuse_equipement_en_1_0_seulement") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::V10),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let mut options = banc.options();
    options.confirme = Some(secondes(600));
    let e = erreur(txn.planifier(&ctx, &options).map(|_| ()));
    assert!(
        matches!(&e, ErreurTxn::ConfirmationNonSupportee { equipements }
            if noms_de(equipements) == ["r2"]),
        "{e:?}"
    );
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.commits().is_empty());
}

// exigence: RFC6241-8.4.1-MUST-4, RFC6241-7.9-MUST-1, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_repli_1_0_abandon_ferme_la_session() {
    let Some(ids) = parent_ou_enfant("confirme_repli_1_0_abandon_ferme_la_session") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::V10),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_erreur_rpc(
                "edit-config",
                TagErreur::InvalidValue,
            )]),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r1 prêt (commit confirmé 1.0 fait)
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");

    let ops1 = ops_de(banc.sim("r1"));
    assert!(ops1.iter().any(|o| o == "commit-confirme"), "{ops1:?}");
    assert_eq!(
        texte_de(banc.sim("r1"), "commit-confirme", "persist"),
        None,
        "1.0 : pas de persist"
    );
    // abandon = fermeture de la session ; jamais de cancel-commit vers un équipement sans 1.1
    assert!(
        !ops1.iter().any(|o| o.starts_with("cancel-commit")),
        "{ops1:?}"
    );
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// ---------------------------------------------------------------------------------------
// Équipements disjoints et verrouillage
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1
#[tokio::test]
async fn confirme_deux_attentes_sur_equipements_disjoints() {
    let Some(ids) = parent_ou_enfant("confirme_deux_attentes_sur_equipements_disjoints") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let t1 = lancer(banc, &["r1"], Some(secondes(100)), None, "").await;
    let t2 = lancer(banc, &["r2"], Some(secondes(300)), None, "").await;
    assert_ne!(t1.jeton, t2.jeton);
    assert_ne!(t1.jusqu_a, t2.jusqu_a);

    // confirmer T1 ne touche pas r2
    banc.avancer(secondes(50));
    repartir_de_zero(banc);
    let ctx = banc.ctx_neuf();
    ok(
        confirmer(&ctx, Some(t1.id), &options_conf("alice")).await,
        "confirmer t1",
    );
    assert!(banc.sim("r2").journal().is_empty(), "r2 n'a rien reçu");
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].marque.id, t2.id);
    assert_eq!(attentes[0].marque.jusqu_a, t2.jusqu_a);

    // T2 expire seule
    banc.avancer(secondes(260));
    assert!(banc.running("r2") == banc.depart(), "r2 est revenu");
    assert!(
        banc.running("r1") == nouvelle_config(banc, "r1"),
        "r1 est confirmé"
    );
    assert_eq!(etat(banc)[0].etat, EtatConfirmation::Expiree);
    assert_eq!(banc.commits_config().len(), 1);
}

// exigence: NSO-TXN-HORSBANDE-01, RFC6241-8.4.1-SHOULD-1
#[tokio::test]
async fn confirme_equipement_en_attente_refuse_une_autre_transaction() {
    let Some(ids) = parent_ou_enfant("confirme_equipement_en_attente_refuse_une_autre_transaction")
    else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(3)).await;
    let l = lancer(banc, &["r1"], None, None, "").await;
    repartir_de_zero(banc);
    let ctx = banc.ctx_neuf();

    // nouvelle transaction sur r1 : refusée sans connexion
    let autre = banc.transaction(&[("r1", config_de("autre-r1"))]);
    let options = banc.options();
    let plan = ok(autre.planifier(&ctx, &options), "plan");
    let e = echec(autre.appliquer(&ctx, &plan, &options).await);
    assert!(
        matches!(&e, ErreurTxn::TransactionInachevee { equipement, transaction, .. }
            if equipement.as_str() == "r1" && *transaction == l.id),
        "{e:?}"
    );
    assert_eq!(banc.ouvertures(), 0, "aucune connexion");
    assert!(banc.aucun_message());

    // une transaction sur r3 passe sans attendre
    let sur_r3 = banc.transaction(&[("r3", config_de("nouvelle-r3"))]);
    let plan = ok(sur_r3.planifier(&ctx, &options), "plan r3");
    let rapport = reussi(sur_r3.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    assert!(banc.running("r3") == nouvelle_config(banc, "r3"));
    // r1 attend toujours
    assert!(banc.running("r1") == nouvelle_config(banc, "r1"));
    assert_eq!(etat(banc).len(), 1);
}

// ---------------------------------------------------------------------------------------
// Arrêts brutaux
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-3
#[tokio::test]
async fn confirme_arret_brutal_attente_continue() {
    let Some(ids) = parent_ou_enfant("confirme_arret_brutal_attente_continue") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(2)).await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;

    // arrêt du processus : tout le contexte a disparu ; un nouveau contexte, même magasin
    banc.avancer(secondes(100));
    let ctx = banc.ctx_neuf();
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].etat, EtatConfirmation::EnAttente);
    assert_eq!(attentes[0].marque.id, l.id);
    assert_eq!(attentes[0].marque.jeton, l.jeton);
    assert_eq!(attentes[0].marque.jusqu_a, l.jusqu_a);

    let rapport = ok(
        confirmer(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer après redémarrage",
    );
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    assert_eq!(banc.commits_config().len(), 1);
    for nom in ["r1", "r2"] {
        assert!(banc.copie(nom).arbre == nouvelle_config(banc, nom), "{nom}");
    }
}

/// Arrêt brutal **pendant** `confirmer` : r2 ne répond pas à sa confirmation, le futur est abandonné
/// à ce moment. Rend le banc et le lancement.
#[allow(dead_code)]
async fn arret_pendant_la_confirmation(ids: Identifiants) -> (&'static Banc, Lancement) {
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![
                ignorer_premier_commit(),
                panne_etape("commit", EtapeOperation::Recu, Effet::Muet),
            ]),
        ],
    )
    .await;
    let l = lancer(banc, &["r1", "r2"], None, None, "").await;
    banc.avancer(secondes(100));
    let ctx = banc.ctx_neuf();
    let condition = banc.condition_recu("r2", "commit-confirmation");
    let opts = options_conf("alice");
    {
        let futur = confirmer(&ctx, Some(l.id), &opts);
        tokio::select! {
            r = futur => panic!("confirmer ne devait pas finir : {r:?}"),
            () = attendre(&condition) => {}
        }
    }
    assert!(condition(), "r2 a reçu sa confirmation");
    attendre_verrous_rendus(banc, &["r2"]).await;
    (banc, l)
}

// exigence: BRIEF-TEST-6, RFC6241-8.4.1-MUST-3, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_arret_pendant_la_confirmation_puis_rejouer() {
    let Some(ids) = parent_ou_enfant("confirme_arret_pendant_la_confirmation_puis_rejouer") else {
        return;
    };
    let (banc, l) = arret_pendant_la_confirmation(ids).await;

    // le marqueur « confirmation en cours » est écrit : ce n'est plus une attente
    let attentes = etat(banc);
    assert_eq!(attentes.len(), 1);
    assert_eq!(attentes[0].etat, EtatConfirmation::EnConfirmation);
    assert!(
        banc.commits()
            .iter()
            .any(|c| analyser_message_confirmation_en_cours(&c.message)
                == Some((l.id, l.jeton.clone()))),
        "marqueur « confirmation en cours »"
    );
    assert!(banc.commits_config().is_empty());

    // confirmer est rejouable : un équipement déjà confirmé est accepté si sa relecture est bonne
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        confirmer(&ctx, Some(l.id), &options_conf("alice")).await,
        "confirmer rejoué",
    );
    assert!(matches!(
        rapport.resultat,
        ResultatTransaction::Appliquee { .. }
    ));
    assert_eq!(banc.commits_config().len(), 1);
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == nouvelle_config(banc, nom), "{nom}");
        assert!(
            banc.copie(nom).arbre == nouvelle_config(banc, nom),
            "{nom} : copie"
        );
    }
    assert!(banc.inachevees().is_empty());
    assert!(etat(banc).is_empty());
}

// exigence: BRIEF-TEST-6, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_arret_pendant_la_confirmation_puis_reprendre() {
    let Some(ids) = parent_ou_enfant("confirme_arret_pendant_la_confirmation_puis_reprendre")
    else {
        return;
    };
    let (banc, l) = arret_pendant_la_confirmation(ids).await;

    // la reprise traite la confirmation interrompue comme une transaction interrompue : copie
    let ctx = banc.ctx_neuf();
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let t = present(
        rapport.transactions.iter().find(|t| t.id == l.id),
        "transaction reprise",
    );
    assert_eq!(t.raison, "reprise : retour à la copie");
    assert_eq!(t.equipements.len(), 2);
    assert!(
        t.equipements
            .iter()
            .all(|(_, issue)| *issue != IssueReprise::AResoudre),
        "{:?}",
        t.equipements
    );
    let clotures = clotures_de(banc, l.id);
    assert_eq!(clotures.len(), 2);
    assert!(
        clotures
            .iter()
            .all(|(_, raison)| raison == "reprise : retour à la copie")
    );
    assert!(banc.inachevees().is_empty());
    assert!(etat(banc).is_empty());
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: BRIEF-TEST-6, BRIEF-PRUD-1
#[tokio::test]
async fn confirme_arret_pendant_le_lancement_reprise() {
    let Some(ids) = parent_ou_enfant("confirme_arret_pendant_le_lancement_reprise") else {
        return;
    };
    // r2 ne répond pas à son commit confirmé : arrêt du processus à ce moment
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A),
            Spec::nouveau("r2", Genre::A).avec_pannes(vec![panne_etape(
                "commit",
                EtapeOperation::Recu,
                Effet::Muet,
            )]),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx_neuf();
    let mut options = banc.options();
    options.confirme = Some(secondes(600));
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let condition = banc.condition_recu("r2", "commit-confirme");
    {
        let futur = txn.appliquer(&ctx, &plan, &options);
        tokio::select! {
            r = futur => panic!("le lancement ne devait pas finir : {r:?}"),
            () = attendre(&condition) => {}
        }
    }
    assert!(condition());
    attendre_verrous_rendus(banc, &["r2"]).await;

    // le processus est reparti ; l'échéance passe ; la reprise ramène tout à la copie
    banc.avancer(secondes(601));
    let ctx = banc.ctx_neuf();
    ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    assert!(banc.inachevees().is_empty());
    assert!(etat(banc).is_empty());
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
}

// exigence: RFC6241-8.4.1-MUST-3, BRIEF-TRACE-1
#[tokio::test]
async fn confirme_marqueur_attente_ecrit_avant_le_premier_commit_confirme() {
    let Some(ids) =
        parent_ou_enfant("confirme_marqueur_attente_ecrit_avant_le_premier_commit_confirme")
    else {
        return;
    };
    // r1 coupe la connexion en recevant son commit confirmé : le lancement échoue, mais le marqueur
    // d'attente (avec le jeton de --persist) est déjà écrit
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1", Genre::A).avec_pannes(vec![panne_etape(
                "commit",
                EtapeOperation::Recu,
                Effet::CouperConnexion,
            )]),
            Spec::nouveau("r2", Genre::A),
        ],
    )
    .await;
    let txn = banc.transaction(&[
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ]);
    let ctx = banc.ctx();
    let mut options = banc.options();
    options.confirme = Some(secondes(600));
    options.persist = Some("mon-jeton".to_owned());
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let _ = echec(txn.appliquer(&ctx, &plan, &options).await);

    let marqueurs = marqueurs_attente(banc);
    assert_eq!(marqueurs.len(), 1, "marqueur d'attente déjà écrit");
    let (commit, marque) = &marqueurs[0];
    assert_eq!(marque.id, txn.id());
    assert_eq!(marque.jeton, "mon-jeton");
    assert_eq!(marque.jusqu_a, Horodatage(DEPART_MS + 600_000));
    assert_eq!(noms_de(&marque.equipements), ["r1", "r2"]);
    // l'auteur n'est pas dans le texte : c'est l'auteur du commit
    assert_eq!(commit.auteur, "alice");
    assert!(!commit.message.contains("alice"), "{}", commit.message);
    assert!(banc.commits_config().is_empty());
    assert!(banc.running("r1") == banc.depart());
}

// ---------------------------------------------------------------------------------------
// État
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PRUD-1, NSO-CLI-CONFIG-07
#[tokio::test]
async fn confirme_etat_trie_par_echeance() {
    let Some(ids) = parent_ou_enfant("confirme_etat_trie_par_echeance") else {
        return;
    };
    let banc = Banc::creer(ids, specs_a(3)).await;
    let t1 = lancer(banc, &["r1"], Some(secondes(300)), None, "").await;
    let t2 = lancer(banc, &["r2"], Some(secondes(100)), None, "").await;
    let t3 = lancer(banc, &["r3"], Some(secondes(200)), None, "").await;

    let ordre = |a: &[nos_txn::confirme::ConfirmationEnCours]| -> Vec<IdTransaction> {
        a.iter().map(|c| c.marque.id).collect()
    };
    let attentes = etat(banc);
    assert_eq!(ordre(&attentes), [t2.id, t3.id, t1.id]);
    assert!(
        attentes
            .iter()
            .all(|c| c.etat == EtatConfirmation::EnAttente)
    );

    // T2 est échue : signalée, sans rien modifier
    banc.avancer(secondes(150));
    repartir_de_zero(banc);
    let avant = banc.commits().len();
    let attentes = etat(banc);
    assert_eq!(ordre(&attentes), [t2.id, t3.id, t1.id]);
    assert_eq!(attentes[0].etat, EtatConfirmation::Expiree);
    assert_eq!(attentes[1].etat, EtatConfirmation::EnAttente);
    assert_eq!(attentes[2].etat, EtatConfirmation::EnAttente);
    assert!(
        banc.aucun_message(),
        "lecture seule du journal, aucune connexion"
    );
    assert_eq!(banc.ouvertures(), 0);
    assert_eq!(banc.commits().len(), avant);
}
