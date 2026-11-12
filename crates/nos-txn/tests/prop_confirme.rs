//! Propriétés (WP217T) du commit confirmé sur plusieurs équipements : une seule issue finale
//! cohérente, l'expiration ramène toujours à la copie, une issue terminale est définitive, jamais de
//! config mélangée pendant l'attente (contrat J2, WP203, §4 et §5).
//!
//! Écrites contre les signatures et la documentation du contrat, sans lire d'implémentation. Les
//! équipements sont des simulateurs en mémoire du processus (SSH réel, local) à horloge **manuelle** :
//! aucune attente réelle. Ils lisent leurs identifiants dans l'environnement : chaque propriété relance
//! le binaire de test sur elle seule (`--exact`) avec des variables posées par `Command::env` ; le
//! parent vérifie que l'enfant a réussi, l'enfant exécute `TestRunner` (`failure_persistence: None`,
//! 8 cas : chaque cas démarre des simulateurs et se connecte pour de bon ; un moteur `tokio` à un seul
//! fil par cas).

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
    EtatConfirmation, MarqueAttente, OptionsConfirmation, analyser_message_attente, annuler,
    confirmer, etat_confirmations,
};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::suivi::{GenreMarque, IdTransaction, TransactionInachevee, analyser_message};
use nos_txn::transaction::{
    ContexteTransaction, FournisseurEquipement, GenreMarqueEquipement, Horloge, OptionsTransaction,
    RapportTransaction, ResultatTransaction, Transaction, analyser_message_equipement,
    reprendre_transactions, transactions_multiples_inachevees,
};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::{ProptestConfig, prop_assert};
use proptest::test_runner::TestRunner;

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
// Moteur de propriétés
// ---------------------------------------------------------------------------------------

/// Un cas de propriété : un moteur `tokio` à un seul fil par cas.
fn bloquer<F: std::future::Future>(futur: F) -> F::Output {
    ok(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "moteur tokio",
    )
    .block_on(futur)
}

fn reglage() -> ProptestConfig {
    ProptestConfig {
        cases: 8,
        max_shrink_iters: 0,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

type Contexte = ContexteTransaction<'static, ConnecteurBanc>;

/// Événements engendrés après le lancement d'un commit confirmé.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Evenement {
    Confirmer,
    Annuler,
    Avancer(u64),
    Detruire,
    JetonFaux,
}

fn evenement_de(code: usize) -> Evenement {
    match code % 8 {
        0 => Evenement::Confirmer,
        1 => Evenement::Annuler,
        2 => Evenement::Avancer(100),
        3 => Evenement::Avancer(300),
        4 => Evenement::Avancer(700),
        5 => Evenement::Detruire,
        6 => Evenement::JetonFaux,
        _ => Evenement::Avancer(10),
    }
}

/// Joue un événement ; les erreurs sont attendues (échéance passée, issue déjà prise...) et ignorées :
/// c'est l'état final qui est jugé.
async fn jouer(banc: &'static Banc, ctx: &mut Contexte, id: IdTransaction, ev: Evenement) {
    match ev {
        Evenement::Confirmer => {
            let _ = confirmer(ctx, Some(id), &options_conf("alice")).await;
        }
        Evenement::Annuler => {
            let _ = annuler(ctx, Some(id), &options_conf("alice")).await;
        }
        Evenement::Avancer(s) => banc.avancer(secondes(s)),
        Evenement::Detruire => *ctx = banc.ctx_neuf(),
        Evenement::JetonFaux => {
            let mut options = options_conf("alice");
            options.persist_id = Some("jeton-faux".to_owned());
            let _ = confirmer(ctx, Some(id), &options).await;
        }
    }
}

/// Force la fin : l'échéance passe, puis la reprise constate et clôt ce qui reste.
async fn terminer(banc: &'static Banc, ctx: &Contexte) -> Result<(), String> {
    banc.avancer(secondes(5000));
    reprendre_transactions(ctx, "alice", false)
        .await
        .map(|_| ())
        .map_err(|e| format!("reprise : {e:?}"))
}

/// Issue finale cohérente : tous à la nouvelle config avec exactement un commit de config qui les
/// touche tous, ou tous à la copie sans commit de config ; plus rien à résoudre.
fn verifier_issue_finale(banc: &Banc, noms: &[String]) -> Result<(), String> {
    let configs = banc.commits_config();
    match configs.len() {
        1 => {
            let touches = noms_de(&configs[0].equipements);
            if touches != noms {
                return Err(format!("le commit touche {touches:?}, pas {noms:?}"));
            }
            for nom in noms {
                if banc.running(nom) != nouvelle_config(banc, nom) {
                    return Err(format!("{nom} : pas à la nouvelle config"));
                }
                if banc.copie(nom).arbre != nouvelle_config(banc, nom) {
                    return Err(format!("{nom} : copie pas à la nouvelle config"));
                }
            }
        }
        0 => {
            for nom in noms {
                if banc.running(nom) != banc.depart() {
                    return Err(format!("{nom} : pas revenu à la copie"));
                }
                if banc.copie(nom).arbre != banc.depart() {
                    return Err(format!("{nom} : la copie a changé"));
                }
            }
        }
        n => return Err(format!("{n} commits de config")),
    }
    if !banc.inachevees().is_empty() {
        return Err(format!("à résoudre : {:?}", banc.noms_inacheves()));
    }
    Ok(())
}

fn noms_n(n: usize) -> Vec<String> {
    (1..=n).map(|i| format!("r{i}")).collect()
}

fn refs(noms: &[String]) -> Vec<&str> {
    noms.iter().map(String::as_str).collect()
}

// ---------------------------------------------------------------------------------------
// Propriétés
// ---------------------------------------------------------------------------------------

async fn executer_issue_unique(
    ids: Identifiants,
    n: usize,
    codes: Vec<usize>,
) -> Result<(), String> {
    let banc = Banc::creer(ids, specs_a(n)).await;
    let noms = noms_n(n);
    let l = lancer(banc, &refs(&noms), None, None, "").await;
    let mut ctx = banc.ctx_neuf();
    for code in codes {
        jouer(banc, &mut ctx, l.id, evenement_de(code)).await;
    }
    terminer(banc, &ctx).await?;
    verifier_issue_finale(banc, &noms)
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-2
#[test]
fn prop_une_seule_issue_finale_coherente() {
    let Some(ids) = parent_ou_enfant("prop_une_seule_issue_finale_coherente") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = (2usize..=4, proptest::collection::vec(0usize..8, 0..6));
    let resultat = runner.run(&strategie, |(n, codes)| {
        let verdict = bloquer(executer_issue_unique(ids.clone(), n, codes.clone()));
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} (n = {n}, événements {codes:?})"
        );
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

async fn executer_expiration(
    ids: Identifiants,
    delai: u64,
    codes: Vec<usize>,
) -> Result<(), String> {
    let banc = Banc::creer(ids, specs_a(2)).await;
    let noms = noms_n(2);
    let l = lancer(banc, &refs(&noms), Some(secondes(delai)), None, "").await;
    let mut ctx = banc.ctx_neuf();
    for code in codes {
        // jamais de confirmation ni d'annulation : seulement du temps, des jetons faux, des arrêts
        let ev = match evenement_de(code) {
            Evenement::Confirmer | Evenement::Annuler => Evenement::JetonFaux,
            autre => autre,
        };
        jouer(banc, &mut ctx, l.id, ev).await;
    }
    // l'échéance est passée dans tous les cas
    banc.avancer(secondes(delai + 1));
    reprendre_transactions(&ctx, "alice", false)
        .await
        .map_err(|e| format!("reprise : {e:?}"))?;
    if !banc.commits_config().is_empty() {
        return Err("commit de config malgré l'expiration".to_owned());
    }
    verifier_issue_finale(banc, &noms)
}

// exigence: RFC6241-8.4.1-MUST-1, BRIEF-TEST-2
#[test]
fn prop_expiration_ramene_toujours_a_la_copie() {
    let Some(ids) = parent_ou_enfant("prop_expiration_ramene_toujours_a_la_copie") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = (0usize..3, proptest::collection::vec(0usize..8, 0..5));
    let resultat = runner.run(&strategie, |(d, codes)| {
        let delai = [30u64, 100, 600][d % 3];
        let verdict = bloquer(executer_expiration(ids.clone(), delai, codes.clone()));
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} (délai {delai} s, événements {codes:?})"
        );
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

async fn executer_terminale(
    ids: Identifiants,
    terminal: usize,
    demandes: Vec<usize>,
) -> Result<(), String> {
    let banc = Banc::creer(ids, specs_a(2)).await;
    let noms = noms_n(2);
    let l = lancer(banc, &refs(&noms), None, None, "").await;
    let mut ctx = banc.ctx_neuf();
    match terminal % 3 {
        0 => {
            confirmer(&ctx, Some(l.id), &options_conf("alice"))
                .await
                .map_err(|e| format!("confirmer : {e:?}"))?;
        }
        1 => {
            annuler(&ctx, Some(l.id), &options_conf("alice"))
                .await
                .map_err(|e| format!("annuler : {e:?}"))?;
        }
        _ => {
            banc.avancer(secondes(601));
            reprendre_transactions(&ctx, "alice", false)
                .await
                .map_err(|e| format!("reprise : {e:?}"))?;
        }
    }
    verifier_issue_finale(banc, &noms)?;

    // état figé après l'issue finale
    let commits = banc.commits().len();
    let configs: Vec<ArbreDonnees> = noms.iter().map(|n| banc.running(n)).collect();
    repartir_de_zero(banc);
    for code in demandes {
        if code % 5 == 4 {
            ctx = banc.ctx_neuf();
        }
        let id = if code % 2 == 0 { Some(l.id) } else { None };
        let options = options_conf("alice");
        let refuse = if code % 5 < 2 {
            confirmer(&ctx, id, &options).await.map(|_| ())
        } else {
            annuler(&ctx, id, &options).await.map(|_| ())
        };
        if refuse.is_ok() {
            return Err(format!("demande {code} acceptée après l'issue finale"));
        }
    }
    if banc.commits().len() != commits {
        return Err("le magasin a changé".to_owned());
    }
    if !banc.aucun_message() {
        return Err("un message a été envoyé à un équipement".to_owned());
    }
    for (i, nom) in noms.iter().enumerate() {
        if banc.running(nom) != configs[i] {
            return Err(format!("{nom} a changé"));
        }
    }
    Ok(())
}

// exigence: RFC6241-8.4.4.1-MUST-2, BRIEF-TEST-2
#[test]
fn prop_issue_terminale_definitive() {
    let Some(ids) = parent_ou_enfant("prop_issue_terminale_definitive") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = (0usize..3, proptest::collection::vec(0usize..10, 1..5));
    let resultat = runner.run(&strategie, |(terminal, demandes)| {
        let verdict = bloquer(executer_terminale(ids.clone(), terminal, demandes.clone()));
        prop_assert!(
            verdict.is_ok(),
            "{verdict:?} (issue {terminal}, demandes {demandes:?})"
        );
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

async fn executer_attente(ids: Identifiants, d: usize, pas: Vec<usize>) -> Result<(), String> {
    // délais jamais multiples de 10 s : un pas ne tombe jamais pile sur l'échéance
    let delai = [301u64, 355, 601][d % 3];
    let banc = Banc::creer(ids, specs_a(3)).await;
    let noms = noms_n(3);
    let l = lancer(banc, &refs(&noms), Some(secondes(delai)), None, "").await;
    let mut ecoule = 0u64;
    let mut instants = vec![0u64];
    for p in pas {
        ecoule += [0u64, 10, 200, 400][p % 4];
        instants.push(ecoule);
    }
    let mut passe = 0u64;
    for instant in instants {
        banc.avancer(secondes(instant - passe));
        passe = instant;
        let echue = instant > delai;
        for nom in &noms {
            let attendu = if echue {
                banc.depart()
            } else {
                nouvelle_config(banc, nom)
            };
            if banc.running(nom) != attendu {
                return Err(format!(
                    "{nom} à {instant} s (échéance {delai} s) : ni la config provisoire attendue ni la copie attendue"
                ));
            }
        }
        if !banc.commits_config().is_empty() {
            return Err(format!("commit de config à {instant} s"));
        }
        let attentes = etat_confirmations(&banc.magasin, banc.maintenant())
            .map_err(|e| format!("état : {e:?}"))?;
        let bon = attentes.len() == 1
            && attentes[0].marque.id == l.id
            && attentes[0].etat
                == if echue {
                    EtatConfirmation::Expiree
                } else {
                    EtatConfirmation::EnAttente
                };
        if !bon {
            return Err(format!("état incohérent à {instant} s : {attentes:?}"));
        }
    }
    Ok(())
}

// exigence: BRIEF-PRUD-1, BRIEF-TEST-2
#[test]
fn prop_jamais_de_config_melangee_pendant_l_attente() {
    let Some(ids) = parent_ou_enfant("prop_jamais_de_config_melangee_pendant_l_attente") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = (0usize..3, proptest::collection::vec(0usize..4, 1..5));
    let resultat = runner.run(&strategie, |(d, pas)| {
        let verdict = bloquer(executer_attente(ids.clone(), d, pas.clone()));
        prop_assert!(verdict.is_ok(), "{verdict:?} (délai {d}, pas {pas:?})");
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}
