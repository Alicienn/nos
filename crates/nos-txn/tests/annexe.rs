//! Tests d'acceptation (WP325T) : annexes de transaction (`nos-txn`). Une annexe est un jeu d'octets
//! opaque (la mémoire d'un service) écrit dans le **commit final unique** de la transaction, après les
//! configs, jamais envoyé à un équipement, jamais écrit si la transaction n'aboutit pas (contrat WP302
//! §5.3 et §12 ; spec WP325T).
//!
//! Écarts de forme avec la spec de WP325T, dus à des fichiers qu'on ne peut pas casser :
//!
//! - les annexes se déclarent sur la `Transaction` (`ecrire_annexe`, `retirer_annexe`) et non sur
//!   `OptionsTransaction` (littéral de structure dans `nos-server`) ;
//! - le refus de `confirme` avec une annexe est `ErreurTxn::ReglagesInvalides { champ: "confirme" }`
//!   (une nouvelle variante casserait le `match` exhaustif de `nos-north`) ;
//! - le contenu du commit final se lit par `detail_commit` (équipements) et `annexes_du_commit`
//!   (annexes, listées après les configs).
//!
//! Montage : celui de WP216T (simulateur J2 de `nos-testkit`, SSH réel local), réduit aux équipements
//! de type A. Chaque test relance le binaire sur lui seul pour poser les identifiants dans
//! l'environnement de l'enfant.

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::SessionEquipement;
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, ObservateurEchanges,
};
use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_depuis;
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_testkit::sim_comportements::{Declencheur, Effet, EtapeOperation, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::transaction::{
    ContexteTransaction, FournisseurEquipement, Horloge, OptionsTransaction, RapportTransaction,
    ResultatTransaction, Transaction,
};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const NS: &str = "urn:nos:wp325t";
const NOM_MODULE: &str = "nos-wp325t";
const VAR_UTILISATEUR: &str = "NOS_WP325T_UTILISATEUR";
const VAR_MOT_DE_PASSE: &str = "NOS_WP325T_MOT_DE_PASSE";
const VAR_ENFANT: &str = "NOS_WP325T_ENFANT";
const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp325t}conf/{urn:nos:wp325t}interface\n    cles: [nom]\n";
const DEPART_MS: u64 = 1_700_000_000_000;
const MODULE_YANG: &str = r#"module nos-wp325t {
  yang-version 1.1;
  namespace "urn:nos:wp325t";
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

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`.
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
fn fuite<T>(valeur: T) -> &'static T {
    Box::leak(Box::new(valeur))
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
/// `set_var` sans `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées
/// par `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie
/// qu'il a réussi, rend `None`.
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

fn element(nom: &str) -> NoeudXml {
    NoeudXml::element(Some(NS), nom)
}

fn interface(nom: &str, description: &str, mtu: u32) -> NoeudXml {
    element("interface")
        .avec_enfant(element("nom").avec_texte(nom))
        .avec_enfant(element("description").avec_texte(description))
        .avec_enfant(element("mtu").avec_texte(&mtu.to_string()))
}

fn conf(nom: &str, interfaces: &[(&str, &str, u32)]) -> NoeudXml {
    let mut c = element("conf").avec_enfant(element("nom").avec_texte(nom));
    for (n, d, m) in interfaces {
        c = c.avec_enfant(interface(n, d, *m));
    }
    c
}

fn data(enfants: Vec<NoeudXml>) -> NoeudXml {
    let mut d = NoeudXml::element(Some(NS_NETCONF_BASE), "data");
    for e in enfants {
        d = d.avec_enfant(e);
    }
    d
}

/// Config de départ de chaque équipement.
fn config_depart() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config voulue : la description d'`eth0` change.
fn config_de(description: &str) -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", description, 1500), ("eth1", "fibre", 1500)],
    )])
}

fn schema() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

/// Arbre de données des racines `conf` d'un `<data>`.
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
struct HorlogeTest(AtomicU64);

impl HorlogeTest {
    fn nouvelle() -> HorlogeTest {
        HorlogeTest(AtomicU64::new(DEPART_MS))
    }
}

impl Horloge for HorlogeTest {
    fn maintenant(&self) -> Horodatage {
        Horodatage(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Un seul module de test ; les réglages viennent du profil de chaque équipement et de ses
/// capacités mémorisées (pas de connexion).
struct FournisseurBanc {
    schema: Arc<ContexteYang>,
    profil: ProfilEquipement,
}

impl FournisseurEquipement for FournisseurBanc {
    fn schema(&self, _equipement: &Equipement) -> Result<Arc<ContexteYang>, ErreurTxn> {
        Ok(Arc::clone(&self.schema))
    }

    fn reglages(&self, equipement: &Equipement) -> Result<ReglagesEffectifs, ErreurTxn> {
        match Capacites::depuis_uris(&equipement.capacites) {
            Ok(c) => self.profil.reglages_effectifs(&c).map_err(|_| {
                ErreurTxn::EquipementNonSynchronise {
                    equipement: equipement.id.clone(),
                }
            }),
            Err(_) => Err(ErreurTxn::EquipementNonSynchronise {
                equipement: equipement.id.clone(),
            }),
        }
    }
}

type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Attend (au plus 10 s) qu'une condition devienne vraie ; sert à imposer un ordre aux équipements
/// (par exemple « `r2` ne se connecte qu'une fois `r1` prêt »).
async fn attendre(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Connecteur du banc : une session réelle (simulateur) par équipement, plus des commandes de test :
/// compter les connexions, retenir une connexion jusqu'à une condition.
struct ConnecteurBanc {
    par_port: BTreeMap<u16, ConnecteurNetconf>,
    ouvertures: AtomicUsize,
    retenues: Mutex<BTreeMap<u16, Condition>>,
}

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
// Banc : simulateurs, magasin, inventaire (équipements de type A : `candidate`, commit confirmé 1.1,
// `validate`)
// ---------------------------------------------------------------------------------------

const PROFIL: &str = "p-candidate-valide";

fn profil_yaml() -> String {
    format!(
        "nom: {PROFIL}\nmarque: test\nmodele: simulateur\nfamille: test\nniveau_support: simulateur\n\
         reconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  depart: [\"{NOM_MODULE}\"]\n\
         datastore_cible: candidate\nverrouiller: true\nvalider_avant_commit: true\n\
         filtres_lecture:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         delais:\n  connexion_s: 10\n  reponse_s: 30\n"
    )
}

/// Un équipement simulé à créer.
struct Spec {
    nom: String,
    pannes: Vec<Panne>,
}

impl Spec {
    fn nouveau(nom: &str) -> Spec {
        Spec {
            nom: nom.to_owned(),
            pannes: Vec::new(),
        }
    }

    fn avec_pannes(mut self, pannes: Vec<Panne>) -> Spec {
        self.pannes = pannes;
        self
    }
}

/// `r1`, `r2`... sans panne.
fn specs(n: usize) -> Vec<Spec> {
    (1..=n).map(|i| Spec::nouveau(&format!("r{i}"))).collect()
}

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
    cfg.comportements.pannes = spec.pannes.clone();
    ok(Simulateur::demarrer(cfg).await, "démarrage du simulateur")
}

/// Une panne à une étape précise, une seule fois. Le déclencheur ne regarde que **son** étape et se
/// consomme au premier passage.
fn etape_en_panne(operation: &str, etape: EtapeOperation, effet: Effet) -> Panne {
    Panne {
        declencheur: Declencheur::Etape {
            operation: operation.to_owned(),
            etape,
        },
        effet,
        repetition: Repetition::UneFois,
    }
}

/// Le magasin vu du test : dernier numéro de commit et commits écrits depuis le début du banc.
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

impl Banc {
    /// Démarre les simulateurs, déclare les équipements et les synchronise.
    async fn creer(ids: Identifiants, specs: Vec<Spec>) -> &'static Banc {
        let magasin = ok(Magasin::en_memoire(), "magasin");
        let schema = schema();
        let profil = ok(ProfilEquipement::depuis_yaml(&profil_yaml()), "profil");
        let noms_profils = vec![PROFIL.to_owned()];
        let mut sims = BTreeMap::new();
        let mut par_port = BTreeMap::new();
        for spec in &specs {
            let sim = demarrer_sim(&ids, spec).await;
            let port = sim.adresse().port();
            par_port.insert(port, ConnecteurNetconf::pour_profil(profil.clone()));
            let eq = ok(
                Equipement::nouveau(
                    &spec.nom,
                    "127.0.0.1",
                    PROFIL,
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
            sims.insert(spec.nom.clone(), sim);
        }
        let connecteur = ConnecteurBanc {
            par_port,
            ouvertures: AtomicUsize::new(0),
            retenues: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in specs.iter().enumerate() {
            let id = ok(IdEquipement::nouveau(&spec.nom), "identifiant");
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
            fournisseur: FournisseurBanc { schema, profil },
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

    fn arbre(&self, racine: &NoeudXml) -> ArbreDonnees {
        arbre_de(&self.schema, racine)
    }

    /// Transaction qui change une description par équipement (config voulue complète), avec des
    /// annexes (`Some` : écrite, `None` : retirée).
    fn transaction(
        &self,
        voulues: &[(&str, NoeudXml)],
        annexes: &[(&str, Option<&[u8]>)],
    ) -> Transaction {
        let mut t = Transaction::nouvelle();
        for (nom, voulue) in voulues {
            ok(
                t.modifier(self.id(nom), CibleModification::Voulue(self.arbre(voulue))),
                "modifier",
            );
        }
        for (cle, octets) in annexes {
            match octets {
                Some(o) => t.ecrire_annexe(cle, o.to_vec()),
                None => t.retirer_annexe(cle),
            }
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

    /// Commits écrits depuis le début du banc, du plus ancien au plus récent.
    fn commits(&self) -> Vec<ResumeCommit> {
        let mut commits: Vec<ResumeCommit> =
            ok(self.magasin.journal(&FiltreJournal::default()), "journal")
                .into_iter()
                .filter(|c| c.numero > self.base)
                .collect();
        commits.reverse();
        commits
    }

    /// Commits de **configuration** écrits depuis le début du banc (ceux qui touchent un équipement).
    fn commits_config(&self) -> Vec<ResumeCommit> {
        self.commits()
            .into_iter()
            .filter(|c| !c.equipements.is_empty())
            .collect()
    }

    /// Annexe lue dans le magasin.
    fn annexe(&self, cle: &str) -> Option<Vec<u8>> {
        ok(self.magasin.lire_annexe(cle), "lecture de l'annexe")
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

    /// Aucune annexe dans le magasin (toutes clés confondues).
    fn aucune_annexe(&self) -> bool {
        ok(self.magasin.cles_annexes(""), "clés des annexes").is_empty()
    }

    /// Nombre de commits de config écrits (au plus un : le commit final) et leurs annexes.
    fn annexes_du_commit(&self, numero: NumeroCommit) -> Vec<nos_store::format::AnnexeEnregistree> {
        present(
            ok(
                self.magasin.annexes_du_commit(numero, &self.schema),
                "annexes du commit",
            ),
            "commit présent",
        )
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore : `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit-confirme`, etc.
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
fn ops_de(sim: &PoigneeSimulateur) -> Vec<String> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu)
        .map(|m| nom_operation(&m.xml))
        .collect()
}

fn en_chaines(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat WP203 §2.3) : 13 messages.
fn ops_type_a() -> Vec<String> {
    en_chaines(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
        "validate:candidate",
        "commit-confirme",
        "get-config:running",
        "commit-confirmation",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ])
}

/// L'application doit échouer : rend l'erreur.
fn echec(resultat: Result<RapportTransaction, ErreurTxn>) -> ErreurTxn {
    match resultat {
        Err(e) => e,
        Ok(rapport) => panic!("un échec était attendu, reçu {rapport:?}"),
    }
}

/// L'application doit réussir : rend le rapport.
fn reussi(resultat: Result<RapportTransaction, ErreurTxn>) -> RapportTransaction {
    match resultat {
        Ok(rapport) => rapport,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
    }
}

fn version_de(rapport: &RapportTransaction) -> NumeroCommit {
    match &rapport.resultat {
        ResultatTransaction::Appliquee { version } => *version,
        autre => panic!("Appliquee attendue, obtenu {autre:?}"),
    }
}

/// État final d'une transaction qui a échoué proprement : tous les équipements et toutes les copies
/// sont à leur config de départ, le magasin n'a aucun commit de configuration de plus et **aucune
/// annexe**.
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
    assert!(banc.aucune_annexe(), "aucune annexe ne doit être écrite");
}

/// Octets d'annexe reconnaissables : ils ne doivent jamais apparaître dans un message d'équipement.
const SECRET: &[u8] = b"ANNEXE-NE-JAMAIS-ENVOYEE";

// ---------------------------------------------------------------------------------------
// Écriture dans le commit final
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-FASTMAP-02
#[tokio::test]
async fn txn_annexe_ecrite_dans_le_commit_final() {
    let Some(ids) = parent_ou_enfant("txn_annexe_ecrite_dans_le_commit_final") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let txn = banc.transaction(
        &[
            ("r1", config_de("nouvelle-r1")),
            ("r2", config_de("nouvelle-r2")),
        ],
        &[("services.memoire", Some(b"memoire"))],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    let version = version_de(&rapport);

    assert_eq!(banc.annexe("services.memoire"), Some(b"memoire".to_vec()));
    // un seul commit de config, celui qui écrit aussi l'annexe et les deux configs
    let commits = banc.commits_config();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].numero, version);
    assert_eq!(
        ok(
            banc.magasin.numero_commit_annexe("services.memoire"),
            "numéro de l'annexe"
        ),
        Some(version)
    );
    assert_eq!(banc.copie("r1").version, version);
    assert_eq!(banc.copie("r2").version, version);
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annexe_commit_final_ordre_config_puis_annexes() {
    let Some(ids) = parent_ou_enfant("txn_annexe_commit_final_ordre_config_puis_annexes") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let txn = banc.transaction(
        &[
            ("r2", config_de("nouvelle-r2")),
            ("r1", config_de("nouvelle-r1")),
        ],
        &[("b", Some(b"deux")), ("a", Some(b"un"))],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let version = version_de(&reussi(txn.appliquer(&ctx, &plan, &options).await));

    let detail = present(
        ok(banc.magasin.detail_commit(version, &banc.schema), "détail"),
        "commit final",
    );
    // les configs d'abord, par nom d'équipement ; les annexes ensuite, par clé
    let noms: Vec<String> = detail
        .changements
        .iter()
        .map(|c| c.equipement().as_str().to_owned())
        .collect();
    assert_eq!(noms, ["r1", "r2"]);
    let annexes = banc.annexes_du_commit(version);
    let attendu = |cle: &str, octets: &[u8]| nos_store::format::AnnexeEnregistree {
        cle: cle.to_owned(),
        octets: Some(octets.to_vec()),
    };
    assert_eq!(annexes, vec![attendu("a", b"un"), attendu("b", b"deux")]);
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_annexe_plan_vide_ecrit_seule() {
    let Some(ids) = parent_ou_enfant("txn_annexe_plan_vide_ecrit_seule") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    // la config voulue est celle de la copie : plan vide pour les deux équipements
    let txn = banc.transaction(
        &[("r1", config_depart()), ("r2", config_depart())],
        &[("services.memoire", Some(b"memoire"))],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert!(plan.est_vide(), "les annexes ne comptent pas dans est_vide");
    assert_eq!(plan.annexes(), [("services.memoire".to_owned(), Some(7))]);
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    let version = version_de(&rapport);

    assert!(banc.aucun_message(), "aucun équipement n'est contacté");
    assert_eq!(banc.ouvertures(), 0);
    let commits = banc.commits();
    assert_eq!(commits.len(), 1, "ni marqueur de début ni autre commit");
    assert_eq!(commits[0].numero, version);
    assert!(commits[0].equipements.is_empty());
    assert_eq!(banc.annexe("services.memoire"), Some(b"memoire".to_vec()));
    assert_eq!(banc.annexes_du_commit(version).len(), 1);
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_annexe_sans_equipement_ecrit_seule() {
    let Some(ids) = parent_ou_enfant("txn_annexe_sans_equipement_ecrit_seule") else {
        return;
    };
    let banc = Banc::creer(ids, specs(1)).await;
    // contrat WP302 §12.3 : aucune modification d'équipement, des annexes seulement
    let txn = banc.transaction(&[], &[("k1", Some(b"v1")), ("k2", None), ("k3", Some(b""))]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan sans équipement");
    assert!(plan.est_vide());
    assert_eq!(
        plan.annexes(),
        [
            ("k1".to_owned(), Some(2)),
            ("k2".to_owned(), None),
            ("k3".to_owned(), Some(0))
        ]
    );
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    let version = version_de(&rapport);
    assert!(rapport.equipements.is_empty());
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    let commits = banc.commits();
    assert_eq!(commits.len(), 1);
    assert_eq!(commits[0].numero, version);
    assert_eq!(banc.annexe("k1"), Some(b"v1".to_vec()));
    assert_eq!(banc.annexe("k2"), None);
    assert_eq!(banc.annexe("k3"), Some(Vec::new()));
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn txn_annexe_aucune_et_plan_vide_rien_a_faire() {
    let Some(ids) = parent_ou_enfant("txn_annexe_aucune_et_plan_vide_rien_a_faire") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let txn = banc.transaction(&[("r1", config_depart()), ("r2", config_depart())], &[]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert!(plan.est_vide());
    assert!(plan.annexes().is_empty());
    let rapport = reussi(txn.appliquer(&ctx, &plan, &options).await);
    assert_eq!(rapport.resultat, ResultatTransaction::RienAFaire);
    assert!(banc.commits().is_empty());
    assert!(banc.aucun_message());
}

// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn txn_annexe_refusee_avec_confirme() {
    let Some(ids) = parent_ou_enfant("txn_annexe_refusee_avec_confirme") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let txn = banc.transaction(
        &[
            ("r1", config_de("nouvelle-r1")),
            ("r2", config_de("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
    let mut options = banc.options();
    options.confirme = Some(Duration::from_secs(60));
    let e = match txn.planifier(&banc.ctx(), &options) {
        Err(e) => e,
        Ok(plan) => panic!("la planification devait échouer : {plan:?}"),
    };
    // écart avec la spec (variante AnnexeEtConfirmation) : voir le rapport de WP325T
    match &e {
        ErreurTxn::ReglagesInvalides { champ, raison } => {
            assert_eq!(champ, "confirme");
            assert!(raison.contains("annexe"), "{raison}");
        }
        autre => panic!("ReglagesInvalides attendue, obtenu {autre:?}"),
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.commits().is_empty());
    assert!(banc.aucune_annexe());
}

// exigence: BRIEF-TEST-7
#[tokio::test]
async fn txn_annexe_cle_invalide_avant_toute_connexion() {
    let Some(ids) = parent_ou_enfant("txn_annexe_cle_invalide_avant_toute_connexion") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    for cle in ["", "a\nb", "a\0b"] {
        let txn = banc.transaction(
            &[
                ("r1", config_de("nouvelle-r1")),
                ("r2", config_de("nouvelle-r2")),
            ],
            &[(cle, Some(b"v"))],
        );
        let e = match txn.planifier(&banc.ctx(), &banc.options()) {
            Err(e) => e,
            Ok(plan) => panic!("{cle:?} : la planification devait échouer : {plan:?}"),
        };
        assert!(
            matches!(
                &e,
                ErreurTxn::Stockage(nos_store::erreurs::ErreurStockage::IdentifiantInvalide { .. })
            ),
            "{cle:?} : {e:?}"
        );
    }
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.verrous.etat().est_vide(), "aucun verrou pris");
    assert!(banc.commits().is_empty());
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annexe_plusieurs_cles_et_remplacement() {
    let Some(ids) = parent_ou_enfant("txn_annexe_plusieurs_cles_et_remplacement") else {
        return;
    };
    let banc = Banc::creer(ids, specs(1)).await;
    let txn = banc.transaction(
        &[("r1", config_de("nouvelle-r1"))],
        &[
            ("k", Some(b"v1")),
            ("service_memoire//l3vpn:vpn[name='v1']", Some(b"x")),
            ("k", Some(b"valeur-2")),
        ],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    // une ligne par clé, triée par clé ; le dernier appel gagne
    assert_eq!(
        plan.annexes(),
        [
            ("k".to_owned(), Some(8)),
            ("service_memoire//l3vpn:vpn[name='v1']".to_owned(), Some(1))
        ]
    );
    reussi(txn.appliquer(&ctx, &plan, &options).await);
    assert_eq!(banc.annexe("k"), Some(b"valeur-2".to_vec()));
    assert_eq!(
        banc.annexe("service_memoire//l3vpn:vpn[name='v1']"),
        Some(b"x".to_vec())
    );
}

// exigence: NSO-SERVICE-FASTMAP-02
#[tokio::test]
async fn txn_annexe_retrait() {
    let Some(ids) = parent_ou_enfant("txn_annexe_retrait") else {
        return;
    };
    let banc = Banc::creer(ids, specs(1)).await;
    ok(
        banc.magasin
            .valider_commit(nos_store::moteur::NouveauCommit {
                auteur: "alice".to_owned(),
                message: "annexe de départ".to_owned(),
                horodatage: Horodatage(DEPART_MS + 10),
                changements: vec![nos_store::moteur::ChangementEquipement::Annexe {
                    cle: "k".to_owned(),
                    octets: Some(b"ancien".to_vec()),
                }],
            }),
        "annexe de départ",
    );
    assert_eq!(banc.annexe("k"), Some(b"ancien".to_vec()));
    let txn = banc.transaction(&[("r1", config_de("nouvelle-r1"))], &[("k", None)]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert_eq!(plan.annexes(), [("k".to_owned(), None)]);
    let version = version_de(&reussi(txn.appliquer(&ctx, &plan, &options).await));
    assert_eq!(banc.annexe("k"), None);
    assert_eq!(
        banc.annexes_du_commit(version),
        vec![nos_store::format::AnnexeEnregistree {
            cle: "k".to_owned(),
            octets: None
        }]
    );
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annexe_non_envoyee_aux_equipements() {
    let Some(ids) = parent_ou_enfant("txn_annexe_non_envoyee_aux_equipements") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let txn = banc.transaction(
        &[
            ("r1", config_de("nouvelle-r1")),
            ("r2", config_de("nouvelle-r2")),
        ],
        &[("k", Some(SECRET)), ("retire", None)],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    reussi(txn.appliquer(&ctx, &plan, &options).await);
    for nom in ["r1", "r2"] {
        let sim = banc.sim(nom);
        // exactement les messages d'une transaction sans annexe (déroulé du contrat WP203 §2.3)
        assert_eq!(ops_de(sim), ops_type_a(), "{nom} : messages reçus");
        for message in sim.journal() {
            assert!(
                !message
                    .octets
                    .windows(SECRET.len())
                    .any(|fenetre| fenetre == SECRET),
                "{nom} : une annexe est partie vers l'équipement"
            );
            assert!(
                !message.xml.contains("retire"),
                "{nom} : clé d'annexe envoyée"
            );
        }
    }
    assert_eq!(banc.annexe("k"), Some(SECRET.to_vec()));
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn txn_annexe_empreinte_du_plan_inchangee() {
    let Some(ids) = parent_ou_enfant("txn_annexe_empreinte_du_plan_inchangee") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let voulues = [
        ("r1", config_de("nouvelle-r1")),
        ("r2", config_de("nouvelle-r2")),
    ];
    let sans = banc.transaction(&voulues, &[]);
    let avec = banc.transaction(&voulues, &[("k", Some(b"v")), ("z", None)]);
    let plan_sans = ok(
        sans.planifier(&banc.ctx(), &banc.options()),
        "plan sans annexe",
    );
    let plan_avec = ok(
        avec.planifier(&banc.ctx(), &banc.options()),
        "plan avec annexes",
    );
    assert!(plan_sans.annexes().is_empty());
    assert_eq!(plan_avec.annexes().len(), 2);
    assert_eq!(plan_sans.empreinte, plan_avec.empreinte);
    assert_eq!(plan_sans.resume(), plan_avec.resume());
    assert!(!plan_avec.est_vide());
    assert!(banc.aucun_message());
}

// ---------------------------------------------------------------------------------------
// Aucune annexe quand la transaction n'aboutit pas
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn txn_annexe_absente_si_validation_locale_refusee() {
    let Some(ids) = parent_ou_enfant("txn_annexe_absente_si_validation_locale_refusee") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let mut txn = banc.transaction(&[("r1", config_de("nouvelle-r1"))], &[("k", Some(b"v"))]);
    // r2 : la copie plus le conteneur `sonde` sans sa feuille obligatoire `seuil`
    let mut invalide = banc.copie("r2").arbre.clone();
    let chemin = ok(
        CheminDonnees::analyser("/nos-wp325t:sonde"),
        "chemin de la sonde",
    );
    ok(invalide.creer(&chemin), "création de la sonde");
    ok(
        txn.modifier(banc.id("r2"), CibleModification::Voulue(invalide)),
        "modifier r2",
    );
    let e = match txn.planifier(&banc.ctx(), &banc.options()) {
        Err(e) => e,
        Ok(plan) => panic!("la planification devait échouer : {plan:?}"),
    };
    assert!(
        matches!(e, ErreurTxn::ValidationRefuseeEquipement { .. }),
        "{e:?}"
    );
    assert!(banc.aucun_message());
    assert!(banc.commits().is_empty());
    assert!(banc.aucune_annexe());
}

// exigence: NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn txn_annexe_absente_si_equipement_refuse() {
    let Some(ids) = parent_ou_enfant("txn_annexe_absente_si_equipement_refuse") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            Spec::nouveau("r2").avec_pannes(vec![Panne {
                declencheur: Declencheur::Operation("edit-config".to_owned()),
                effet: Effet::ErreurRpc {
                    tag: TagErreur::InvalidValue,
                    message: "refusé pour le test".to_owned(),
                },
                repetition: Repetition::UneFois,
            }]),
        ],
    )
    .await;
    // r2 ne se connecte qu'une fois r1 prêt (commit provisoire fait) : r1 doit donc être défait
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(
        &[
            ("r1", config_de("nouvelle-r1")),
            ("r2", config_de("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert_eq!(banc.annexe("k"), None);
}

// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn txn_annexe_absente_si_relecture_differente() {
    let Some(ids) = parent_ou_enfant("txn_annexe_absente_si_relecture_differente") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            // la réponse au commit provisoire de r2 traîne : le test change running entre-temps
            Spec::nouveau("r2").avec_pannes(vec![etape_en_panne(
                "commit",
                EtapeOperation::AvantReponse,
                Effet::Delai(Duration::from_millis(400)),
            )]),
        ],
    )
    .await;
    let txn = banc.transaction(
        &[
            ("r1", config_de("nouvelle-r1")),
            ("r2", config_de("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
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
    assert!(matches!(e, ErreurTxn::VerificationEchouee { .. }), "{e:?}");
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert_eq!(banc.annexe("k"), None);
}

// exigence: NSO-TXN-ATOMIQUE-21
#[tokio::test]
async fn txn_annexe_absente_si_verrou_refuse() {
    let Some(ids) = parent_ou_enfant("txn_annexe_absente_si_verrou_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    // une autre session tient le verrou de candidate de r2
    let mut autre = banc.session("r2").await;
    ok(
        autre.verrouiller(IdDatastore::Candidate).await,
        "verrou du client de test",
    );
    banc.sim("r2").vider_journal();
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(
        &[
            ("r1", config_de("nouvelle-r1")),
            ("r2", config_de("nouvelle-r2")),
        ],
        &[("k", Some(b"v"))],
    );
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");
    assert!(banc.running("r1") == banc.depart());
    assert!(banc.running("r2") == banc.depart());
    assert!(banc.commits_config().is_empty());
    assert_eq!(banc.annexe("k"), None);
    assert!(banc.aucune_annexe());
    let _ = autre.deverrouiller(IdDatastore::Candidate).await;
    let _ = autre.fermer().await;
}
