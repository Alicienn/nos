//! Pannes (WP325T) : annexes de transaction (`nos-txn`). Coupure réseau, équipement muet, arrêt brutal,
//! futur abandonné : le commit final n'a pas eu lieu, donc **aucune** annexe n'est écrite, ni dans un
//! commit de configuration ni dans un marqueur de suivi, et la config reste celle de la copie.
//! Deux transactions concurrentes sur la même clé d'annexe : la valeur finale est entière.
//!
//! Montage : celui de WP216T, réduit aux équipements de type A. Les déclencheurs de panne du
//! simulateur ne regardent que leur propre étape et se consomment au premier passage : pour viser la
//! confirmation (2e `commit`), un premier déclencheur consomme le commit provisoire.

use nos_txn::transaction::{
    IssueReprise, ReglagesTransaction, reprendre_transactions, transactions_multiples_inachevees,
};

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, ObservateurEchanges,
};
use nos_connect::netconf_transport::CibleSsh;
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::ArbreDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_depuis;
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_testkit::sim_comportements::{Declencheur, Effet, EtapeOperation, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::suivi::IdTransaction;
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

/// Annexe d'essai : jamais écrite si la transaction n'aboutit pas.
const CLE: &str = "services.memoire";
const OCTETS: &[u8] = b"memoire-de-service";

/// Aucun commit écrit depuis le début du banc (marqueurs de suivi compris) ne porte d'annexe.
fn assert_aucune_annexe_dans_les_commits(banc: &Banc) {
    assert!(banc.aucune_annexe(), "aucune annexe dans le magasin");
    assert_eq!(banc.annexe(CLE), None);
    for commit in banc.commits() {
        assert!(
            banc.annexes_du_commit(commit.numero).is_empty(),
            "le commit {} (marqueur ou config) ne doit porter aucune annexe",
            commit.numero
        );
    }
}

fn voulues_de<'a>(noms: &[&'a str]) -> Vec<(&'a str, NoeudXml)> {
    noms.iter()
        .map(|n| (*n, config_de(&format!("nouvelle-{n}"))))
        .collect()
}

/// L'équipement a reçu une confirmation (`commit` avec `persist-id`).
fn condition_confirmation_recue(banc: &'static Banc, noms: &[&str]) -> Condition {
    let sims: Vec<&'static PoigneeSimulateur> = noms.iter().map(|n| banc.sim(n)).collect();
    Arc::new(move || {
        sims.iter()
            .all(|s| ops_de(s).iter().any(|o| o == "commit-confirmation"))
    })
}

/// Lance la transaction (avec l'annexe d'essai) dans une tâche, attend la condition, puis l'abandonne
/// brutalement (sans fin propre : le futur est détruit à son point d'attente, comme un processus qui
/// meurt). Rend l'identifiant de la transaction.
async fn arret_brutal(banc: &'static Banc, noms: &[&str], condition: Condition) -> IdTransaction {
    let txn = banc.transaction(&voulues_de(noms), &[(CLE, Some(OCTETS))]);
    let id = txn.id();
    let options = banc.options();
    let plan = ok(txn.planifier(&banc.ctx(), &options), "plan");
    let local = tokio::task::LocalSet::new();
    local
        .run_until(async move {
            let tache = tokio::task::spawn_local(async move {
                let ctx = banc.ctx();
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

/// Équipements encore « à résoudre » (marqueur de début sans fin), triés.
fn noms_inacheves(banc: &Banc) -> Vec<String> {
    let mut noms: Vec<String> = ok(
        transactions_multiples_inachevees(&banc.magasin),
        "transactions inachevées",
    )
    .iter()
    .map(|t| t.equipement.as_str().to_owned())
    .collect();
    noms.sort();
    noms.dedup();
    noms
}

// ---------------------------------------------------------------------------------------
// Coupures et silences pendant la transaction
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn panne_coupure_reseau_en_plein_commit_aucune_annexe() {
    let Some(ids) = parent_ou_enfant("panne_coupure_reseau_en_plein_commit_aucune_annexe") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            // le commit provisoire de r2 est appliqué, la réponse n'arrive jamais
            Spec::nouveau("r2").avec_pannes(vec![etape_en_panne(
                "commit",
                EtapeOperation::Applique,
                Effet::CouperConnexion,
            )]),
        ],
    )
    .await;
    banc.retenir("r2", banc.condition_prepare("r1"));
    let txn = banc.transaction(&voulues_de(&["r1", "r2"]), &[(CLE, Some(OCTETS))]);
    let ctx = banc.ctx();
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    assert_eq!(plan.annexes(), [(CLE.to_owned(), Some(OCTETS.len()))]);
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");
    // abandon : tout est revenu, la copie est celle d'avant, aucune annexe nulle part
    assert_tout_a_la_copie(banc, &["r1", "r2"]);
    assert!(banc.sim("r2").confirmation_en_attente().is_none());
    assert_aucune_annexe_dans_les_commits(banc);
    assert!(banc.verrous.etat().est_vide());
}

// exigence: NSO-TXN-ATOMIQUE-22
#[tokio::test]
async fn panne_equipement_muet_aucune_annexe() {
    let Some(ids) = parent_ou_enfant("panne_equipement_muet_aucune_annexe") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            Spec::nouveau("r2"),
            Spec::nouveau("r3").avec_pannes(vec![etape_en_panne(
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
    let txn = banc.transaction(&voulues_de(&["r1", "r2", "r3"]), &[(CLE, Some(OCTETS))]);
    let ctx = banc.ctx().avec_reglages(reglages);
    let options = banc.options();
    let plan = ok(txn.planifier(&ctx, &options), "plan");
    let e = echec(txn.appliquer(&ctx, &plan, &options).await);
    match &e {
        ErreurTxn::EchecEquipement {
            equipement, source, ..
        } => {
            assert_eq!(equipement.as_str(), "r3");
            assert!(
                matches!(source.cause(), ErreurConnexion::DelaiDepasse { duree, .. }
                    if *duree == Duration::from_millis(500)),
                "{source:?}"
            );
        }
        autre => panic!("EchecEquipement attendue, obtenu {autre:?}"),
    }
    assert_tout_a_la_copie(banc, &["r1", "r2", "r3"]);
    assert_aucune_annexe_dans_les_commits(banc);
    assert!(banc.verrous.etat().est_vide());
}

// ---------------------------------------------------------------------------------------
// Arrêt brutal et futur abandonné
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn panne_arret_brutal_avant_commit_final_aucune_annexe() {
    let Some(ids) = parent_ou_enfant("panne_arret_brutal_avant_commit_final_aucune_annexe") else {
        return;
    };
    // les confirmations sont appliquées, mais leurs réponses n'arrivent jamais : le serveur meurt
    // avant d'avoir pu écrire le commit final (le premier déclencheur consomme le commit provisoire,
    // le second frappe la confirmation)
    let tard = || {
        vec![
            etape_en_panne(
                "commit",
                EtapeOperation::AvantReponse,
                Effet::Delai(Duration::ZERO),
            ),
            etape_en_panne("commit", EtapeOperation::AvantReponse, Effet::Muet),
        ]
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1").avec_pannes(tard()),
            Spec::nouveau("r2").avec_pannes(tard()),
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
    let id = arret_brutal(banc, &["r1", "r2"], appliquees).await;
    // les deux équipements ont la config voulue, la copie ne l'a pas : pas de commit final, donc
    // pas d'annexe
    assert!(banc.commits_config().is_empty());
    assert_aucune_annexe_dans_les_commits(banc);
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == banc.arbre(&config_de(&format!("nouvelle-{nom}"))));
        assert!(banc.copie(nom).arbre == banc.depart());
    }
    assert_eq!(noms_inacheves(banc), ["r1", "r2"]);
    // règle « revenir à la copie » : la reprise restaure, jamais ne finit la transaction
    let ctx = ContexteTransaction::nouveau(
        &banc.magasin,
        &banc.connecteur,
        fuite(GestionnaireVerrous::nouveau()),
        &banc.fournisseur,
        &banc.horloge,
    );
    let rapport = ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
    let issues: Vec<(String, IssueReprise)> = rapport
        .transactions
        .iter()
        .filter(|t| t.id == id)
        .flat_map(|t| {
            t.equipements
                .iter()
                .map(|(e, i)| (e.as_str().to_owned(), *i))
        })
        .collect();
    assert_eq!(
        issues,
        [
            ("r1".to_owned(), IssueReprise::Restauree),
            ("r2".to_owned(), IssueReprise::Restauree)
        ]
    );
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == banc.depart(),
            "{nom} : revenu à la copie"
        );
        assert!(
            banc.copie(nom).arbre == banc.depart(),
            "{nom} : copie inchangée"
        );
    }
    assert!(noms_inacheves(banc).is_empty(), "marqueurs clos");
    assert!(banc.commits_config().is_empty());
    assert_aucune_annexe_dans_les_commits(banc);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn panne_futur_abandonne_garde_drop_aucune_annexe() {
    let Some(ids) = parent_ou_enfant("panne_futur_abandonne_garde_drop_aucune_annexe") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            // le commit provisoire de r2 reste sans réponse : le futur est abandonné à cet instant
            Spec::nouveau("r2").avec_pannes(vec![etape_en_panne(
                "commit",
                EtapeOperation::Recu,
                Effet::Muet,
            )]),
        ],
    )
    .await;
    let recu: Condition = {
        let (s1, s2) = (banc.sim("r1"), banc.sim("r2"));
        Arc::new(move || {
            ops_de(s1).iter().any(|o| o == "commit-confirme")
                && ops_de(s2).iter().any(|o| o == "commit-confirme")
        })
    };
    arret_brutal(banc, &["r1", "r2"], recu).await;
    // verrous fins rendus, marqueurs encore ouverts, rien en config, aucune annexe
    assert!(banc.verrous.etat().est_vide(), "verrous rendus au drop");
    assert_eq!(noms_inacheves(banc), ["r1", "r2"]);
    assert!(banc.commits_config().is_empty());
    assert_aucune_annexe_dans_les_commits(banc);
}

// ---------------------------------------------------------------------------------------
// Concurrence
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn panne_deux_transactions_concurrentes_meme_cle() {
    let Some(ids) = parent_ou_enfant("panne_deux_transactions_concurrentes_meme_cle") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let valeur_1 = vec![0xAAu8; 4096];
    let valeur_2 = vec![0xBBu8; 4096];
    // équipements disjoints, même clé d'annexe
    let t1 = banc.transaction(&voulues_de(&["r1"]), &[(CLE, Some(&valeur_1))]);
    let t2 = banc.transaction(&voulues_de(&["r2"]), &[(CLE, Some(&valeur_2))]);
    let options = banc.options();
    let p1 = ok(t1.planifier(&banc.ctx(), &options), "plan 1");
    let p2 = ok(t2.planifier(&banc.ctx(), &options), "plan 2");
    let ctx1 = banc.ctx();
    let ctx2 = banc.ctx();
    let (r1, r2) = tokio::join!(
        t1.appliquer(&ctx1, &p1, &options),
        t2.appliquer(&ctx2, &p2, &options)
    );
    let v1 = version_de(&reussi(r1));
    let v2 = version_de(&reussi(r2));
    assert_ne!(v1, v2, "deux commits finaux distincts");
    // la valeur finale est celle d'une des deux, entière, et vient du commit le plus récent
    let finale = present(banc.annexe(CLE), "annexe finale");
    assert!(finale == valeur_1 || finale == valeur_2, "valeur mélangée");
    let dernier = v1.max(v2);
    assert_eq!(
        ok(banc.magasin.numero_commit_annexe(CLE), "numéro de l'annexe"),
        Some(dernier)
    );
    let annexes = banc.annexes_du_commit(dernier);
    assert_eq!(annexes.len(), 1);
    assert_eq!(annexes[0].octets.as_deref(), Some(finale.as_slice()));
    assert_eq!(banc.commits_config().len(), 2);
    assert!(banc.verrous.etat().est_vide());
}
