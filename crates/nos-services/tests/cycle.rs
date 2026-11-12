//! Tests verrouillés (WP316T) : cycle de vie d'un service (`CycleServices::calculer`, `planifier`,
//! `appliquer`) sur de vrais simulateurs d'équipements, pannes comprises (contrat WP302 §5).
//!
//! Montage : celui de `crates/nos-txn/tests/pannes_annexe.rs` (WP325T). Chaque test qui a besoin des
//! simulateurs relance le binaire sur lui seul (identifiants posés par `Command::env`). Les tests de
//! calcul pur (`calculer`) n'ouvrent aucun simulateur.
//!
//! Les déclencheurs de panne du simulateur ne regardent que leur propre étape et se consomment au premier
//! passage : pour viser la confirmation (2e `commit`), un premier déclencheur consomme le commit
//! provisoire.
//!
//! Le module `tailf-ncs` ci-dessous est une **écriture minimale inventée** (il ne définit que
//! l'extension `servicepoint`) ; aucun modèle de Cisco n'est lu ni versionné.
//!
//! Ces tests dépendent de WP316 (corps du cycle), de WP315 (mémoire), de WP313 / WP314 (templates), de
//! WP319 (registre), de WP310 (`point_de_service` de `nos-yang`) et de WP325 (annexes de transaction) :
//! ils échouent tant qu'un de ces corps est en `unimplemented!`.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, ObservateurEchanges,
};
use nos_connect::netconf_transport::CibleSsh;
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::valeur::Valeur;
use nos_devices::ecarts::{EtatSynchro, verifier_ecarts};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_depuis;
use nos_services::cycle::{
    AvertissementService, CycleServices, EntreeCycle, ExecuteurTransaction, OperationService,
    PlanService, ResultatService,
};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{
    AnnexesService, ChargementService, EtatEquipements, FraicheurService, IdInstance,
    MemoireService, PREFIXE_ANNEXE_DONNEES, PREFIXE_ANNEXE_MEMOIRE, StockageMemoire,
    annexes_du_plan,
};
use nos_services::servicepoint::{Implementation, RappelService, RegistreServicePoint};
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas,
};
use nos_services::template::{OperationTemplate, Template};
use nos_store::historique::{FiltreJournal, ResumeCommit};
use nos_store::moteur::{ConfigStockee, Horodatage, IdEquipement, Magasin, NumeroCommit};
use nos_testkit::sim_comportements::{Declencheur, Effet, EtapeOperation, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::suivi::IdTransaction;
use nos_txn::transaction::{
    ContexteTransaction, FournisseurEquipement, Horloge, OptionsTransaction, PlanTransaction,
    RapportTransaction, ReglagesTransaction, ResultatTransaction, Transaction,
    reprendre_transactions, transactions_multiples_inachevees,
};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const NS: &str = "urn:nos:wp316t";
const NS_SVC: &str = "urn:nos:wp316t:svc";
const NOM_MODULE: &str = "nos-wp316t";
const VAR_UTILISATEUR: &str = "NOS_WP316T_UTILISATEUR";
const VAR_MOT_DE_PASSE: &str = "NOS_WP316T_MOT_DE_PASSE";
const VAR_ENFANT: &str = "NOS_WP316T_ENFANT";
const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp316t}conf/{urn:nos:wp316t}interface\n    cles: [nom]\n";
const DEPART_MS: u64 = 1_700_000_000_000;
const PROFIL: &str = "p-candidate-valide";

/// Modèle des équipements : `mtu` ne dépasse pas 9000 (règle `must` vérifiée par `valider_complet`).
const MODULE_YANG: &str = r#"module nos-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu {
        type uint32;
        must ". <= 9000" { error-message "mtu trop grand"; }
      }
    }
  }
}
"#;

/// Écriture minimale inventée du module qui définit `servicepoint` (aucun modèle de Cisco).
const MODULE_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Modèle de service : `vpn` (template) et `cb` (rappel Rust).
const MODULE_SVC: &str = r#"module svc-wp316t {
  yang-version 1.1;
  namespace "urn:nos:wp316t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key "name";
    ncs:servicepoint "vpn-p1";
    leaf name { type string; }
    leaf desc { type string; }
    list ep {
      key "device";
      leaf device { type string; }
      leaf iface { type string; }
      leaf mtu { type uint32; }
    }
  }
  list cb {
    key "name";
    ncs:servicepoint "cb-p1";
    leaf name { type string; }
  }
}
"#;

/// Template du point `vpn-p1` : une interface par terminaison.
const TEMPLATE_VPN: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="vpn-p1">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <?foreach {ep}?>
    <device>
      <name>{device}</name>
      <config>
        <conf xmlns="urn:nos:wp316t">
          <interface>
            <nom>{iface}</nom>
            <description>{../desc}</description>
            <mtu>{mtu}</mtu>
          </interface>
        </conf>
      </config>
    </device>
    <?end?>
  </devices>
</config-template>
"#;

/// Config de départ de chaque équipement : (interface, description, mtu).
const DEPART: [(&str, &str, u32); 2] = [("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)];

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// L'opération doit échouer : rend l'erreur.
fn echec<T: std::fmt::Debug>(resultat: Result<T, ErreurService>) -> ErreurService {
    match resultat {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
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

/// Garde la valeur pour toute la durée du processus (test seulement).
fn fuite<T>(valeur: T) -> &'static T {
    Box::leak(Box::new(valeur))
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit `set_var`
/// sans `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées par
/// `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie qu'il a
/// réussi, rend `None`.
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

fn contient_octets(meule: &[u8], aiguille: &[u8]) -> bool {
    !aiguille.is_empty() && meule.windows(aiguille.len()).any(|f| f == aiguille)
}

// ---------------------------------------------------------------------------------------
// Modèles, données de service, configs d'équipements
// ---------------------------------------------------------------------------------------

fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
    let mut constructeur = ConstructeurContexte::nouveau();
    for texte in modules {
        constructeur = ok(
            constructeur.ajouter_module_texte(texte, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(ok(constructeur.compiler(), "compilation des modules"))
}

fn schema_equipement() -> Arc<ContexteYang> {
    compiler(&[MODULE_YANG])
}

fn schema_service() -> Arc<ContexteYang> {
    compiler(&[MODULE_NCS, MODULE_SVC])
}

fn decoder(schema: &Arc<ContexteYang>, xml: &str) -> ArbreDonnees {
    if xml.is_empty() {
        return ArbreDonnees::nouveau(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &OptionsDecodage::default()),
        "décodage",
    )
}

/// Config d'un équipement (texte XML) : une entrée par (interface, description, mtu).
fn arbre_conf(schema: &Arc<ContexteYang>, interfaces: &[(&str, &str, u32)]) -> ArbreDonnees {
    let mut xml = format!("<conf xmlns=\"{NS}\">");
    for (n, d, m) in interfaces {
        xml.push_str(&format!(
            "<interface><nom>{n}</nom><description>{d}</description><mtu>{m}</mtu></interface>"
        ));
    }
    xml.push_str("</conf>");
    decoder(schema, &xml)
}

/// Une instance de service `vpn` : nom, description, terminaisons (équipement, interface, mtu).
struct Vpn {
    nom: String,
    desc: String,
    eps: Vec<(String, String, u32)>,
}

fn vpn(nom: &str, desc: &str, eps: &[(&str, &str, u32)]) -> Vpn {
    Vpn {
        nom: nom.to_owned(),
        desc: desc.to_owned(),
        eps: eps
            .iter()
            .map(|(d, i, m)| ((*d).to_owned(), (*i).to_owned(), *m))
            .collect(),
    }
}

/// Vue de données de NSO qui contient ces instances.
fn donnees_vpn(schema: &Arc<ContexteYang>, vpns: &[Vpn]) -> ArbreDonnees {
    let mut xml = String::new();
    for v in vpns {
        xml.push_str(&format!(
            "<vpn xmlns=\"{NS_SVC}\"><name>{}</name><desc>{}</desc>",
            v.nom, v.desc
        ));
        for (d, i, m) in &v.eps {
            xml.push_str(&format!(
                "<ep><device>{d}</device><iface>{i}</iface><mtu>{m}</mtu></ep>"
            ));
        }
        xml.push_str("</vpn>");
    }
    decoder(schema, &xml)
}

/// Vue de données qui contient ces instances `cb` (point de service à rappel Rust).
fn donnees_cb(schema: &Arc<ContexteYang>, noms: &[&str]) -> ArbreDonnees {
    let xml: String = noms
        .iter()
        .map(|n| format!("<cb xmlns=\"{NS_SVC}\"><name>{n}</name></cb>"))
        .collect();
    decoder(schema, &xml)
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), "chemin")
}

fn id(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/svc-wp316t:vpn[name='{nom}']")))
}

fn id_cb(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/svc-wp316t:cb[name='{nom}']")))
}

fn creer(nom: &str) -> OperationService {
    OperationService::Creer {
        instance: id(nom),
        point: "vpn-p1".to_owned(),
    }
}

fn modifier(nom: &str) -> OperationService {
    OperationService::Modifier {
        instance: id(nom),
        point: "vpn-p1".to_owned(),
    }
}

fn supprimer(nom: &str) -> OperationService {
    OperationService::Supprimer { instance: id(nom) }
}

fn cle_memoire(nom: &str) -> String {
    format!("{PREFIXE_ANNEXE_MEMOIRE}{}", id(nom).texte())
}

fn cle_donnees(nom: &str) -> String {
    format!("{PREFIXE_ANNEXE_DONNEES}{}", id(nom).texte())
}

/// Chemin d'une interface dans la config d'un équipement.
fn chemin_interface(nom: &str) -> CheminDonnees {
    chemin(&format!("/nos-wp316t:conf/interface[nom='{nom}']"))
}

fn noms(liste: &[&str]) -> BTreeSet<String> {
    liste.iter().map(|n| (*n).to_owned()).collect()
}

/// Appliquer le plan à des configs, comme le ferait l'équipement : les cibles remplacent les copies.
fn avec_cibles(configs: &EtatEquipements, plan: &PlanService) -> EtatEquipements {
    let mut suite = configs.clone();
    for (equipement, cible) in plan.cibles() {
        suite.insert(equipement.clone(), cible.clone());
    }
    suite
}

// ---------------------------------------------------------------------------------------
// Schémas, registre, cycle
// ---------------------------------------------------------------------------------------

struct SchemasTest {
    schema: Arc<ContexteYang>,
    noms: Vec<String>,
}

impl SchemasTest {
    fn nouveau(noms: &[&str]) -> Arc<SchemasTest> {
        Arc::new(SchemasTest {
            schema: schema_equipement(),
            noms: noms.iter().map(|n| (*n).to_owned()).collect(),
        })
    }
}

impl FournisseurSchemas for SchemasTest {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.noms
            .iter()
            .any(|n| n == equipement)
            .then(|| Arc::clone(&self.schema))
    }

    fn profil(&self, equipement: &str) -> Option<String> {
        self.noms
            .iter()
            .any(|n| n == equipement)
            .then(|| PROFIL.to_owned())
    }

    fn equipements(&self) -> Vec<String> {
        self.noms.clone()
    }
}

fn registre_vpn() -> Arc<RegistreServicePoint> {
    let registre = RegistreServicePoint::nouveau();
    let template = ok(Template::analyser("vpn", TEMPLATE_VPN), "template vpn");
    ok(
        registre.enregistrer("vpn-p1", Implementation::TemplateSeul(Arc::new(template))),
        "enregistrement du point vpn-p1",
    );
    Arc::new(registre)
}

/// Rappel Rust de test : compte ses appels, note l'instance reçue, peut échouer.
struct RappelTest {
    appels: AtomicUsize,
    instances: Mutex<Vec<String>>,
    echec: AtomicBool,
}

impl RappelService for RappelTest {
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        self.appels.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut g) = self.instances.lock() {
            g.push(contexte.instance().to_string());
        }
        if self.echec.load(Ordering::SeqCst) {
            return Err(ErreurService::RappelEchoue {
                point: "cb-p1".to_owned(),
                raison: "refus de test".to_owned(),
            });
        }
        Ok(Effets::nouveau(vec![EffetEquipement {
            equipement: "r1".to_owned(),
            chemin: chemin("/nos-wp316t:conf/interface[nom='cb1']/mtu"),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Uint32(1234)),
            insertion: None,
        }]))
    }
}

/// Montage de calcul pur : aucun simulateur.
struct Pur {
    cycle: CycleServices,
    eq: Arc<ContexteYang>,
    svc: Arc<ContexteYang>,
    noms: Vec<String>,
}

fn pur(equipements: &[&str], registre: Arc<RegistreServicePoint>) -> Pur {
    let schemas: Arc<dyn FournisseurSchemas> = SchemasTest::nouveau(equipements);
    Pur {
        cycle: CycleServices::nouveau(registre, schemas),
        eq: schema_equipement(),
        svc: schema_service(),
        noms: equipements.iter().map(|n| (*n).to_owned()).collect(),
    }
}

impl Pur {
    /// Config de départ de chaque équipement.
    fn configs(&self) -> EtatEquipements {
        self.noms
            .iter()
            .map(|n| (n.clone(), arbre_conf(&self.eq, &DEPART)))
            .collect()
    }

    fn donnees(&self, vpns: &[Vpn]) -> ArbreDonnees {
        donnees_vpn(&self.svc, vpns)
    }

    fn calculer(
        &self,
        donnees: &ArbreDonnees,
        configs: &EtatEquipements,
        memoire: &MemoireService,
        operations: &[OperationService],
    ) -> Result<PlanService, ErreurService> {
        self.cycle.calculer(&EntreeCycle {
            donnees,
            configs,
            memoire,
            operations,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Horloge, fournisseur d'équipements, connecteur du banc
// ---------------------------------------------------------------------------------------

/// Horloge de test : chaque lecture avance d'une seconde.
struct HorlogeTest(AtomicU64);

impl Horloge for HorlogeTest {
    fn maintenant(&self) -> Horodatage {
        Horodatage(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Un seul module d'équipement ; réglages tirés du profil et des capacités mémorisées.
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

/// Attend (au plus 10 s) qu'une condition devienne vraie.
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

fn element(nom: &str) -> NoeudXml {
    NoeudXml::element(Some(NS), nom)
}

fn config_depart_xml() -> NoeudXml {
    let mut c = element("conf");
    for (n, d, m) in DEPART {
        c = c.avec_enfant(
            element("interface")
                .avec_enfant(element("nom").avec_texte(n))
                .avec_enfant(element("description").avec_texte(d))
                .avec_enfant(element("mtu").avec_texte(&m.to_string())),
        );
    }
    NoeudXml::element(Some(NS_NETCONF_BASE), "data").avec_enfant(c)
}

/// Arbre de données des racines `conf` d'un `<data>`.
fn arbre_de(schema: &Arc<ContexteYang>, racine: &NoeudXml) -> ArbreDonnees {
    let xml: String = racine
        .enfants
        .iter()
        .filter(|e| e.nom == "conf" && e.espace_noms.as_deref() == Some(NS))
        .map(|e| e.serialiser())
        .collect();
    decoder(schema, &xml)
}

async fn demarrer_sim(ids: &Identifiants, spec: &Spec) -> PoigneeSimulateur {
    let mut cfg = ConfigSimulateur::nouvelle_j2(
        &format!("sim-{}", spec.nom),
        AuthSim::MotDePasse {
            utilisateur: ids.utilisateur.clone(),
            mot_de_passe: ids.mot_de_passe.clone(),
        },
    );
    cfg.config_initiale = Some(Arc::new(config_depart_xml()));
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

struct Banc {
    sims: BTreeMap<String, PoigneeSimulateur>,
    magasin: Magasin,
    schema: Arc<ContexteYang>,
    schema_svc: Arc<ContexteYang>,
    schemas: Arc<SchemasTest>,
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
        let schema = schema_equipement();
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
        let noms: Vec<&str> = specs.iter().map(|s| s.nom.as_str()).collect();
        fuite(Banc {
            sims,
            magasin,
            schema: Arc::clone(&schema),
            schema_svc: schema_service(),
            schemas: SchemasTest::nouveau(&noms),
            connecteur,
            fournisseur: FournisseurBanc { schema, profil },
            verrous: GestionnaireVerrous::nouveau(),
            horloge: HorlogeTest(AtomicU64::new(DEPART_MS)),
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

    fn ctx(&self) -> ContexteTransaction<'_, ConnecteurBanc> {
        ContexteTransaction::nouveau(
            &self.magasin,
            &self.connecteur,
            &self.verrous,
            &self.fournisseur,
            &self.horloge,
        )
    }

    fn conf(&self, interfaces: &[(&str, &str, u32)]) -> ArbreDonnees {
        arbre_conf(&self.schema, interfaces)
    }

    fn depart(&self) -> ArbreDonnees {
        self.conf(&DEPART)
    }

    fn donnees(&self, vpns: &[Vpn]) -> ArbreDonnees {
        donnees_vpn(&self.schema_svc, vpns)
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

    /// Copies gardées de tous les équipements.
    fn configs(&self) -> EtatEquipements {
        self.sims
            .keys()
            .map(|n| (n.clone(), self.copie(n).arbre))
            .collect()
    }

    /// Fraîcheur vue par `calculer` : copies des équipements touchés, annexes de mémoire des instances
    /// connues ou visées.
    fn fraicheur(
        &self,
        memoire: &MemoireService,
        operations: &[OperationService],
        plan: &PlanService,
    ) -> FraicheurService {
        let mut f = FraicheurService::default();
        for nom in plan.equipements_touches() {
            f.copies.insert(nom.clone(), self.copie(&nom).version);
        }
        let mut instances: BTreeSet<IdInstance> = memoire.instances().into_iter().collect();
        for o in operations {
            instances.insert(o.instance().clone());
        }
        for i in instances {
            let cle = format!("{PREFIXE_ANNEXE_MEMOIRE}{}", i.texte());
            let numero = ok(self.magasin.numero_commit_annexe(&cle), "numéro d'annexe");
            f.annexes.insert(cle, numero);
        }
        f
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

    /// Commits de **configuration** (ceux qui touchent un équipement).
    fn commits_config(&self) -> Vec<ResumeCommit> {
        self.commits()
            .into_iter()
            .filter(|c| !c.equipements.is_empty())
            .collect()
    }

    fn annexe(&self, cle: &str) -> Option<Vec<u8>> {
        ok(self.magasin.lire_annexe(cle), "lecture de l'annexe")
    }

    /// Aucune annexe dans le magasin (toutes clés confondues).
    fn aucune_annexe(&self) -> bool {
        ok(self.magasin.cles_annexes(""), "clés des annexes").is_empty()
    }

    fn ouvertures(&self) -> usize {
        self.connecteur.ouvertures.load(Ordering::SeqCst)
    }

    /// `true` si aucun simulateur n'a reçu le moindre message.
    fn aucun_message(&self) -> bool {
        self.sims.values().all(|s| s.journal().is_empty())
    }

    fn vider_journaux(&self) {
        for sim in self.sims.values() {
            sim.vider_journal();
        }
        self.connecteur.ouvertures.store(0, Ordering::SeqCst);
    }

    fn retenir(&self, nom: &str, condition: Condition) {
        let port = self.sim(nom).adresse().port();
        if let Ok(mut g) = self.connecteur.retenues.lock() {
            g.insert(port, condition);
        }
    }

    /// Condition « l'équipement a fini sa préparation » : le contrôle de synchro est fait (une
    /// lecture `get-config` de `running` ; le journal est vidé après la synchronisation initiale,
    /// et la transaction attend tous les équipements avant d'écrire).
    fn condition_prepare(&'static self, nom: &str) -> Condition {
        let sim = self.sim(nom);
        Arc::new(move || {
            ops_de(sim)
                .iter()
                .any(|o| o.as_str() == "get-config:running")
        })
    }

    /// Un autre auteur (hors service) change la description de `eth1` sur `nom` : la copie de
    /// l'équipement avance, sans passer par le cycle de service.
    async fn ecriture_hors_service(&self, nom: &str, voulue: &[(&str, &str, u32)]) {
        let mut t = Transaction::nouvelle();
        ok(
            t.modifier(self.id(nom), CibleModification::Voulue(self.conf(voulue))),
            "modifier hors service",
        );
        let ctx = self.ctx();
        let options = OptionsTransaction::nouvelles("bob", "hors service");
        let plan = ok(t.planifier(&ctx, &options), "plan hors service");
        let rapport = ok(t.appliquer(&ctx, &plan, &options).await, "application");
        assert!(matches!(
            rapport.resultat,
            ResultatTransaction::Appliquee { .. }
        ));
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore.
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

/// Octets de chaque `edit-config` reçu par le simulateur.
fn editions_de(sim: &PoigneeSimulateur) -> Vec<Vec<u8>> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu && nom_operation(&m.xml).starts_with("edit-config"))
        .map(|m| m.octets)
        .collect()
}

// ---------------------------------------------------------------------------------------
// Atelier : le cycle, un exécuteur et un stockage au-dessus du banc
// ---------------------------------------------------------------------------------------

/// Stockage de la mémoire : les annexes du magasin. `enregistrer` prépare les annexes du plan
/// (`annexes_du_plan`) et note l'identifiant de transaction reçu ; un refus peut être demandé.
struct StockageBanc {
    banc: &'static Banc,
    refus: AtomicBool,
    ids: Mutex<Vec<IdTransaction>>,
}

fn stockage_erreur(e: impl std::fmt::Display) -> ErreurService {
    ErreurService::StockageMemoire {
        raison: e.to_string(),
    }
}

impl StockageBanc {
    fn identifiants(&self) -> Vec<IdTransaction> {
        self.ids.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl StockageMemoire for StockageBanc {
    async fn charger(&self) -> Result<ChargementService, ErreurService> {
        let magasin = &self.banc.magasin;
        let mut annexes = Vec::new();
        let mut fraicheur = FraicheurService::default();
        for cle in magasin
            .cles_annexes(PREFIXE_ANNEXE_MEMOIRE)
            .map_err(stockage_erreur)?
        {
            let octets = magasin
                .lire_annexe(&cle)
                .map_err(stockage_erreur)?
                .ok_or_else(|| stockage_erreur("annexe disparue"))?;
            let numero = magasin
                .numero_commit_annexe(&cle)
                .map_err(stockage_erreur)?;
            let texte = cle.trim_start_matches(PREFIXE_ANNEXE_MEMOIRE);
            let chemin =
                CheminDonnees::analyser(texte).map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            annexes.push((IdInstance::depuis_chemin(&chemin), octets));
            fraicheur.annexes.insert(cle, numero);
        }
        let memoire = MemoireService::depuis_annexes(&annexes)?;
        let mut donnees = BTreeMap::new();
        for cle in magasin
            .cles_annexes(PREFIXE_ANNEXE_DONNEES)
            .map_err(stockage_erreur)?
        {
            let octets = magasin
                .lire_annexe(&cle)
                .map_err(stockage_erreur)?
                .ok_or_else(|| stockage_erreur("annexe disparue"))?;
            let texte = cle.trim_start_matches(PREFIXE_ANNEXE_DONNEES);
            let chemin =
                CheminDonnees::analyser(texte).map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            donnees.insert(
                IdInstance::depuis_chemin(&chemin),
                String::from_utf8_lossy(&octets).into_owned(),
            );
        }
        Ok(ChargementService {
            memoire,
            donnees,
            fraicheur,
        })
    }

    async fn enregistrer(
        &self,
        plan: &PlanService,
        transaction: &IdTransaction,
    ) -> Result<AnnexesService, ErreurService> {
        if let Ok(mut g) = self.ids.lock() {
            g.push(*transaction);
        }
        if self.refus.load(Ordering::SeqCst) {
            return Err(ErreurService::StockageMemoire {
                raison: "disque refusé pour le test".to_owned(),
            });
        }
        annexes_du_plan(plan)
    }
}

/// Exécuteur au-dessus du banc (ce que `nos-server` réalise) : verrous d'instances (un verrou par clé,
/// pris dans l'ordre), planification, contrôle de fraîcheur puis application, annexe seule. Il note ce
/// qu'il reçoit.
struct ExecBanc {
    banc: &'static Banc,
    reglages: ReglagesTransaction,
    verrous: Mutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>,
    evenements: Mutex<Vec<String>>,
    ids: Mutex<Vec<IdTransaction>>,
    id_annexe_seule: Mutex<Option<IdTransaction>>,
}

fn en_service(e: ErreurTxn) -> ErreurService {
    ErreurService::Transaction(Box::new(e))
}

impl ExecBanc {
    fn note(&self, evenement: String) {
        if let Ok(mut g) = self.evenements.lock() {
            g.push(evenement);
        }
    }

    fn evenements(&self) -> Vec<String> {
        self.evenements
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn ids(&self) -> Vec<IdTransaction> {
        self.ids.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn id_annexe(&self) -> Option<IdTransaction> {
        self.id_annexe_seule.lock().map(|g| *g).unwrap_or_default()
    }

    fn ctx(&self) -> ContexteTransaction<'_, ConnecteurBanc> {
        self.banc.ctx().avec_reglages(self.reglages.clone())
    }

    /// Fraîcheur sous les verrous : copies des équipements et annexes lues par `calculer`.
    fn controler(&self, fraicheur: &FraicheurService) -> Result<(), ErreurService> {
        for (equipement, vu) in &fraicheur.copies {
            let id = IdEquipement::nouveau(equipement).map_err(|e| {
                ErreurService::EquipementInvalide {
                    equipement: equipement.clone(),
                    raison: e.to_string(),
                }
            })?;
            let courant = self
                .banc
                .magasin
                .lire_config(&id, &self.banc.schema)
                .map_err(stockage_erreur)?
                .map(|c| c.version);
            if courant != Some(*vu) {
                return Err(ErreurService::ConflitService {
                    element: format!("equipement {equipement}"),
                });
            }
        }
        for (cle, vu) in &fraicheur.annexes {
            let courant = self
                .banc
                .magasin
                .numero_commit_annexe(cle)
                .map_err(stockage_erreur)?;
            if courant != *vu {
                return Err(ErreurService::ConflitService {
                    element: format!("annexe {cle}"),
                });
            }
        }
        Ok(())
    }
}

impl ExecuteurTransaction for ExecBanc {
    type Garde = Vec<tokio::sync::OwnedMutexGuard<()>>;

    async fn verrouiller_instances(&self, cles: &[String]) -> Result<Self::Garde, ErreurService> {
        self.note(format!("verrous {}", cles.join(",")));
        let mut gardes = Vec::new();
        for cle in cles {
            let verrou = {
                let mut table = self.verrous.lock().unwrap_or_else(|e| e.into_inner());
                Arc::clone(table.entry(cle.clone()).or_default())
            };
            gardes.push(verrou.lock_owned().await);
        }
        Ok(gardes)
    }

    fn planifier(
        &self,
        transaction: &Transaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
    ) -> Result<PlanTransaction, ErreurTxn> {
        self.note("planifier".to_owned());
        if let Ok(mut g) = self.ids.lock() {
            g.push(transaction.id());
        }
        transaction.planifier(&self.ctx(), options)
    }

    async fn appliquer(
        &self,
        transaction: &Transaction,
        plan: &PlanTransaction,
        options: &OptionsTransaction,
        _annexes: &AnnexesService,
        fraicheur: &FraicheurService,
    ) -> Result<RapportTransaction, ErreurService> {
        self.note("appliquer".to_owned());
        if let Ok(mut g) = self.ids.lock() {
            g.push(transaction.id());
        }
        self.controler(fraicheur)?;
        let ctx = self.ctx();
        transaction
            .appliquer(&ctx, plan, options)
            .await
            .map_err(en_service)
    }

    async fn ecrire_annexe_seule(
        &self,
        id: IdTransaction,
        options: &OptionsTransaction,
        annexes: &AnnexesService,
        fraicheur: &FraicheurService,
    ) -> Result<RapportTransaction, ErreurService> {
        self.note("annexe_seule".to_owned());
        if let Ok(mut g) = self.id_annexe_seule.lock() {
            *g = Some(id);
        }
        self.controler(fraicheur)?;
        let mut t = Transaction::nouvelle();
        for a in &annexes.ecritures {
            t.ecrire_annexe(&a.cle, a.octets.clone());
        }
        for cle in &annexes.retraits {
            t.retirer_annexe(cle);
        }
        let ctx = self.ctx();
        let plan = t.planifier(&ctx, options).map_err(en_service)?;
        t.appliquer(&ctx, &plan, options).await.map_err(en_service)
    }
}

struct Atelier {
    banc: &'static Banc,
    cycle: CycleServices,
    exec: ExecBanc,
    stockage: StockageBanc,
}

impl Atelier {
    fn nouveau(banc: &'static Banc) -> Atelier {
        Atelier::avec_reglages(banc, ReglagesTransaction::default())
    }

    fn avec_reglages(banc: &'static Banc, reglages: ReglagesTransaction) -> Atelier {
        let schemas: Arc<dyn FournisseurSchemas> = Arc::clone(&banc.schemas) as _;
        Atelier {
            banc,
            cycle: CycleServices::nouveau(registre_vpn(), schemas),
            exec: ExecBanc {
                banc,
                reglages,
                verrous: Mutex::new(BTreeMap::new()),
                evenements: Mutex::new(Vec::new()),
                ids: Mutex::new(Vec::new()),
                id_annexe_seule: Mutex::new(None),
            },
            stockage: StockageBanc {
                banc,
                refus: AtomicBool::new(false),
                ids: Mutex::new(Vec::new()),
            },
        }
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::nouvelles("alice", "service vpn")
    }

    async fn memoire(&self) -> MemoireService {
        ok(self.stockage.charger().await, "chargement").memoire
    }

    /// Une opération complète, comme le ferait `nos-server` : verrous d'instances, chargement de la
    /// mémoire, copies, `calculer`, fraîcheur, `appliquer`. Les verrous restent tenus jusqu'à la fin.
    async fn operer(
        &self,
        operations: &[OperationService],
        donnees: &ArbreDonnees,
    ) -> Result<(PlanService, ResultatService), ErreurService> {
        let cles = self.cycle.cles_verrou(donnees, operations)?;
        let _garde = self.exec.verrouiller_instances(&cles).await?;
        let memoire = self.stockage.charger().await?.memoire;
        let configs = self.banc.configs();
        let plan = self.cycle.calculer(&EntreeCycle {
            donnees,
            configs: &configs,
            memoire: &memoire,
            operations,
        })?;
        let fraicheur = self.banc.fraicheur(&memoire, operations, &plan);
        let resultat = self
            .cycle
            .appliquer(
                &plan,
                &self.exec,
                self.options(),
                &self.stockage,
                &fraicheur,
            )
            .await?;
        Ok((plan, resultat))
    }

    /// Calcule seulement (copies et mémoire lues maintenant) : plan et fraîcheur vue.
    async fn calculer(
        &self,
        operations: &[OperationService],
        donnees: &ArbreDonnees,
    ) -> Result<(PlanService, FraicheurService), ErreurService> {
        let memoire = self.stockage.charger().await?.memoire;
        let configs = self.banc.configs();
        let plan = self.cycle.calculer(&EntreeCycle {
            donnees,
            configs: &configs,
            memoire: &memoire,
            operations,
        })?;
        let fraicheur = self.banc.fraicheur(&memoire, operations, &plan);
        Ok((plan, fraicheur))
    }
}

/// Un service `v1` sur `r1` et `r2`, interface `svc1`.
fn vpn_v1(mtu_r1: u32, mtu_r2: u32) -> Vpn {
    vpn(
        "v1",
        "vpn-a",
        &[("r1", "svc1", mtu_r1), ("r2", "svc1", mtu_r2)],
    )
}

fn depart_avec_svc1(mtu: u32) -> Vec<(&'static str, &'static str, u32)> {
    vec![DEPART[0], DEPART[1], ("svc1", "vpn-a", mtu)]
}

// ---------------------------------------------------------------------------------------
// Création, modification, suppression
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-CREATE-01
// exigence: NSO-SERVICE-MULTI-01
#[tokio::test]
async fn cycle_creation_deux_equipements() {
    let Some(ids) = parent_ou_enfant("cycle_creation_deux_equipements") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    let donnees = banc.donnees(&[vpn_v1(1400, 1400)]);
    let (plan, res) = ok(at.operer(&[creer("v1")], &donnees).await, "création");
    // deux différences, une seule transaction
    assert_eq!(plan.equipements_touches(), noms(&["r1", "r2"]));
    assert_eq!(plan.differences().len(), 2);
    assert!(matches!(
        res.transaction,
        ResultatTransaction::Appliquee { .. }
    ));
    assert_eq!(banc.commits_config().len(), 1, "un seul commit de config");
    assert_eq!(
        at.exec
            .evenements()
            .iter()
            .filter(|e| *e == "appliquer")
            .count(),
        1
    );
    // les deux équipements et leur copie ont la config
    let attendu = banc.conf(&depart_avec_svc1(1400));
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == attendu, "{nom} : running");
        assert!(banc.copie(nom).arbre == attendu, "{nom} : copie");
    }
    // la mémoire contient l'instance, dans le magasin et dans le résultat
    assert!(res.memoire.contient(&id("v1")));
    let relue = at.memoire().await;
    assert!(
        relue == res.memoire,
        "la mémoire relue est celle du résultat"
    );
    assert_eq!(relue.instances(), vec![id("v1")]);
    // les deux annexes de l'instance sont dans le magasin
    assert!(banc.annexe(&cle_memoire("v1")).is_some());
    assert!(banc.annexe(&cle_donnees("v1")).is_some());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: NSO-SERVICE-MODIFY-01
// exigence: NSO-SERVICE-MODIFY-02
// exigence: BRIEF-PERF-5
#[tokio::test]
async fn cycle_modification_delta_minimal() {
    let Some(ids) = parent_ou_enfant("cycle_modification_delta_minimal") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    ok(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    banc.vider_journaux();
    // le paramètre ne change que la terminaison de r2
    let apres = banc.donnees(&[vpn_v1(1400, 1450)]);
    let (plan, res) = ok(at.operer(&[modifier("v1")], &apres).await, "modification");
    assert_eq!(plan.equipements_touches(), noms(&["r2"]));
    assert!(matches!(
        res.transaction,
        ResultatTransaction::Appliquee { .. }
    ));
    // r1 : aucun message, aucun verrou, aucune connexion
    assert!(banc.sim("r1").journal().is_empty(), "r1 n'a rien reçu");
    assert_eq!(banc.ouvertures(), 1, "une seule connexion (r2)");
    // r2 : un seul edit-config, qui ne porte que la différence
    let editions = editions_de(banc.sim("r2"));
    assert_eq!(editions.len(), 1);
    assert!(contient_octets(&editions[0], b"1450"));
    for absent in ["vpn-a", "ancienne", "fibre", "eth1"] {
        assert!(
            !contient_octets(&editions[0], absent.as_bytes()),
            "l'edit-config ne doit pas contenir {absent}"
        );
    }
    // état final
    let attendu_r2 = banc.conf(&depart_avec_svc1(1450));
    assert!(banc.running("r2") == attendu_r2);
    assert!(banc.running("r1") == banc.conf(&depart_avec_svc1(1400)));
}

// exigence: NSO-SERVICE-MODIFY-03
#[tokio::test]
async fn cycle_modification_sans_changement_rien_a_faire() {
    let Some(ids) = parent_ou_enfant("cycle_modification_sans_changement_rien_a_faire") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    let donnees = banc.donnees(&[vpn_v1(1400, 1400)]);
    ok(at.operer(&[creer("v1")], &donnees).await, "création");
    banc.vider_journaux();
    let evenements_avant = at.exec.evenements().len();
    let nombre_commits = banc.commits().len();
    // mêmes données : plan vide, mémoire inchangée
    let (plan, res) = ok(at.operer(&[modifier("v1")], &donnees).await, "modification");
    assert!(plan.est_vide());
    assert!(!plan.memoire_modifiee());
    assert_eq!(res.transaction, ResultatTransaction::RienAFaire);
    assert!(res.rapport.is_none());
    // aucun appel à l'exécuteur après les verrous, aucun commit, rien envoyé
    assert_eq!(
        at.exec.evenements().len(),
        evenements_avant + 1,
        "les verrous seulement"
    );
    assert_eq!(banc.commits().len(), nombre_commits);
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
}

// exigence: NSO-SERVICE-DELETE-01
// exigence: NSO-SERVICE-DELETE-03
// exigence: NSO-SERVICE-FASTMAP-04
#[tokio::test]
async fn cycle_suppression_remise_etat() {
    let Some(ids) = parent_ou_enfant("cycle_suppression_remise_etat") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    ok(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    assert!(banc.running("r1") != banc.depart());
    let (plan, res) = ok(
        at.operer(&[supprimer("v1")], &banc.donnees(&[])).await,
        "suppression",
    );
    assert_eq!(plan.equipements_touches(), noms(&["r1", "r2"]));
    assert!(matches!(
        res.transaction,
        ResultatTransaction::Appliquee { .. }
    ));
    // exactement les configs d'avant la création
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == banc.depart(), "{nom} : running");
        assert!(banc.copie(nom).arbre == banc.depart(), "{nom} : copie");
    }
    // la mémoire et les deux annexes de l'instance ont disparu
    assert!(!res.memoire.contient(&id("v1")));
    assert!(at.memoire().await == MemoireService::nouvelle());
    assert!(
        banc.aucune_annexe(),
        "annexes de mémoire et de données retirées"
    );
}

// exigence: NSO-SERVICE-DELETE-01
#[test]
fn cycle_suppression_instance_encore_presente_acceptee() {
    let p = pur(&["r1", "r2"], registre_vpn());
    let configs = p.configs();
    let donnees = p.donnees(&[vpn_v1(1400, 1400)]);
    let creation = ok(
        p.calculer(
            &donnees,
            &configs,
            &MemoireService::nouvelle(),
            &[creer("v1")],
        ),
        "création",
    );
    let apres_creation = avec_cibles(&configs, &creation);
    // la donnée est encore dans la vue : Supprimer l'accepte quand même (la vue n'est pas consultée)
    let suppression = ok(
        p.calculer(
            &donnees,
            &apres_creation,
            creation.memoire_apres(),
            &[supprimer("v1")],
        ),
        "suppression",
    );
    assert_eq!(avec_cibles(&apres_creation, &suppression), configs);
    assert!(suppression.memoire_apres() == &MemoireService::nouvelle());
}

// exigence: NSO-SERVICE-CREATE-02
#[tokio::test]
async fn cycle_creation_identique_plan_vide() {
    let Some(ids) = parent_ou_enfant("cycle_creation_identique_plan_vide") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    let v1 = vpn("v1", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    ok(
        at.operer(&[creer("v1")], &banc.donnees(&[v1])).await,
        "création de v1",
    );
    banc.vider_journaux();
    let commits_avant = banc.commits().len();
    let config_avant = banc.commits_config().len();
    let ids_service_avant = at.stockage.identifiants().len();
    // v2 : mêmes effets que v1
    let v1 = vpn("v1", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    let v2 = vpn("v2", "vpn-a", &[("r1", "svc1", 1400), ("r2", "svc1", 1400)]);
    let donnees = banc.donnees(&[v1, v2]);
    let (plan, res) = ok(at.operer(&[creer("v2")], &donnees).await, "création de v2");
    // plan vide d'équipements, mémoire modifiée
    assert!(plan.est_vide());
    assert!(plan.equipements_touches().is_empty());
    assert!(plan.memoire_modifiee());
    // aucune transaction vers un équipement : ni connexion, ni message, ni commit de config
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.aucun_message());
    assert_eq!(banc.commits_config().len(), config_avant);
    // un seul commit de plus, qui ne contient que les annexes de v2
    let commits = banc.commits();
    assert_eq!(commits.len(), commits_avant + 1);
    assert!(commits[commits.len() - 1].equipements.is_empty());
    assert!(matches!(
        res.transaction,
        ResultatTransaction::Appliquee { .. }
    ));
    assert!(res.rapport.is_some());
    assert!(banc.annexe(&cle_memoire("v2")).is_some());
    assert!(banc.annexe(&cle_donnees("v2")).is_some());
    // identifiant de transaction neuf : celui du stockage, celui de l'exécuteur, celui du rapport
    let ids_stockage = at.stockage.identifiants();
    assert_eq!(ids_stockage.len(), ids_service_avant + 1);
    let neuf = ids_stockage[ids_stockage.len() - 1];
    assert_eq!(at.exec.id_annexe(), Some(neuf));
    assert!(
        !at.exec.ids().contains(&neuf),
        "ce n'est l'identifiant d'aucune Transaction construite"
    );
    // la mémoire contient les deux instances, le nœud partagé est compté deux fois
    let relue = at.memoire().await;
    assert!(relue == res.memoire);
    assert_eq!(relue.instances(), vec![id("v1"), id("v2")]);
    assert_eq!(relue.compteur("r1", &chemin_interface("svc1")), Some(2));
    assert_eq!(relue.compteur("r2", &chemin_interface("svc1")), Some(2));
}

// exigence: NSO-SERVICE-MODIFY-01
#[test]
fn cycle_conflit_modifier_et_supprimer() {
    let p = pur(&["r1", "r2"], registre_vpn());
    let configs = p.configs();
    let donnees = p.donnees(&[vpn_v1(1400, 1400)]);
    let creation = ok(
        p.calculer(
            &donnees,
            &configs,
            &MemoireService::nouvelle(),
            &[creer("v1")],
        ),
        "création",
    );
    let configs_apres = avec_cibles(&configs, &creation);
    let memoire = creation.memoire_apres().clone();
    for operations in [
        [modifier("v1"), supprimer("v1")],
        [supprimer("v1"), modifier("v1")],
    ] {
        let e = echec(p.calculer(&donnees, &configs_apres, &memoire, &operations));
        assert!(
            matches!(&e, ErreurService::ConflitOperations { instance } if *instance == id("v1")),
            "{e:?}"
        );
    }
    // rien n'a été calculé ni modifié
    assert!(memoire == *creation.memoire_apres());
    assert_eq!(configs_apres, avec_cibles(&configs, &creation));
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: NSO-SERVICE-CREATE-01
#[tokio::test]
async fn cycle_validation_locale_refuse_rien_envoye() {
    let Some(ids) = parent_ou_enfant("cycle_validation_locale_refuse_rien_envoye") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    let dernier = ok(banc.magasin.dernier_commit(), "dernier commit");
    // mtu 9100 de r2 viole le `must` du modèle d'équipement
    let donnees = banc.donnees(&[vpn_v1(1400, 9100)]);
    let e = echec(at.operer(&[creer("v1")], &donnees).await);
    match e {
        ErreurService::Transaction(t) => match *t {
            ErreurTxn::ValidationRefuseeEquipement { equipement, .. } => {
                assert_eq!(
                    equipement.as_str(),
                    "r2",
                    "l'erreur nomme l'équipement fautif"
                );
            }
            autre => panic!("ValidationRefuseeEquipement attendue, obtenu {autre:?}"),
        },
        autre => panic!("Transaction attendue, obtenu {autre:?}"),
    }
    // aucune connexion, aucun message, aucun commit, aucune annexe, mémoire inchangée
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.aucun_message());
    assert_eq!(ok(banc.magasin.dernier_commit(), "dernier commit"), dernier);
    assert!(banc.aucune_annexe());
    assert!(at.memoire().await == MemoireService::nouvelle());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: NSO-SERVICE-FASTMAP-03
#[test]
fn cycle_commutativite_creations() {
    let p = pur(&["r1", "r2"], registre_vpn());
    let configs = p.configs();
    // deux instances qui posent `mtu` différemment sur le même nœud
    let donnees = p.donnees(&[
        vpn("va", "d", &[("r1", "eth0", 1400)]),
        vpn("vb", "d", &[("r1", "eth0", 9000), ("r2", "svc1", 1300)]),
    ]);
    let memoire = MemoireService::nouvelle();
    let direct = ok(
        p.calculer(&donnees, &configs, &memoire, &[creer("va"), creer("vb")]),
        "ordre direct",
    );
    let inverse = ok(
        p.calculer(&donnees, &configs, &memoire, &[creer("vb"), creer("va")]),
        "ordre inverse",
    );
    assert_eq!(direct.operations(), inverse.operations());
    assert_eq!(direct.operations(), [creer("va"), creer("vb")]);
    assert_eq!(direct.cibles(), inverse.cibles());
    assert!(direct.memoire_apres() == inverse.memoire_apres());
    assert_eq!(direct.avertissements(), inverse.avertissements());
    assert_eq!(direct.equipements_touches(), inverse.equipements_touches());
    for (equipement, difference) in direct.differences() {
        let autre = present(inverse.differences().get(equipement), "différence");
        assert_eq!(difference.changements(), autre.changements());
    }
    // la dernière instance (ordre des identifiants) l'emporte
    let attendu = arbre_conf(&p.eq, &[("eth0", "d", 9000), DEPART[1]]);
    assert_eq!(direct.cibles().get("r1"), Some(&attendu));
}

// exigence: BRIEF-SIG-1
// exigence: NSO-SERVICE-FASTMAP-03
#[tokio::test]
async fn cycle_previsualisation_egale_envoi() {
    let Some(ids) = parent_ou_enfant("cycle_previsualisation_egale_envoi") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    let donnees = banc.donnees(&[vpn_v1(1400, 1400)]);
    let (plan, fraicheur) = ok(at.calculer(&[creer("v1")], &donnees).await, "calcul");
    let annexes = ok(annexes_du_plan(&plan), "annexes du plan");
    // l'aperçu : planifier deux fois donne la même empreinte et les mêmes charges
    let apercu = ok(
        at.cycle.planifier(&plan, &at.exec, &at.options(), &annexes),
        "aperçu",
    );
    let autre = ok(
        at.cycle.planifier(&plan, &at.exec, &at.options(), &annexes),
        "second aperçu",
    );
    assert_eq!(apercu.empreinte, autre.empreinte);
    assert_eq!(apercu.equipements.len(), 2);
    for (a, b) in apercu.equipements.iter().zip(&autre.equipements) {
        assert!(!a.plan.charge.is_empty());
        assert_eq!(a.plan.charge, b.plan.charge);
    }
    // les annexes sont portées dès la planification
    let mut cles: Vec<String> = annexes.ecritures.iter().map(|a| a.cle.clone()).collect();
    cles.sort();
    let portees: Vec<String> = apercu.annexes().into_iter().map(|(c, _)| c).collect();
    assert_eq!(portees, cles);
    assert_eq!(banc.ouvertures(), 0, "planifier ne se connecte à rien");
    assert!(banc.aucun_message());
    // une empreinte attendue différente est refusée avant toute connexion
    let (plan_autre, _) = ok(
        at.calculer(&[creer("v1")], &banc.donnees(&[vpn_v1(1500, 1500)]))
            .await,
        "autre plan",
    );
    let empreinte_autre = ok(
        at.cycle.planifier(
            &plan_autre,
            &at.exec,
            &at.options(),
            &ok(annexes_du_plan(&plan_autre), "annexes"),
        ),
        "autre aperçu",
    )
    .empreinte;
    let mut options = at.options();
    options.empreinte_attendue = Some(empreinte_autre);
    let e = echec(
        at.cycle
            .appliquer(&plan, &at.exec, options, &at.stockage, &fraicheur)
            .await,
    );
    assert!(
        matches!(&e, ErreurService::Transaction(t) if matches!(**t, ErreurTxn::EmpreinteDifferente { .. })),
        "{e:?}"
    );
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.aucun_message());
    // l'empreinte vue est acceptée ; ce qui part est exactement ce qui a été annoncé
    let mut options = at.options();
    options.empreinte_attendue = Some(apercu.empreinte);
    let res = ok(
        at.cycle
            .appliquer(&plan, &at.exec, options, &at.stockage, &fraicheur)
            .await,
        "application",
    );
    assert!(matches!(
        res.transaction,
        ResultatTransaction::Appliquee { .. }
    ));
    for annonce in &apercu.equipements {
        let nom = annonce.sequence.equipement.as_str();
        let editions = editions_de(banc.sim(nom));
        assert_eq!(editions.len(), 1, "{nom} : un seul edit-config");
        assert!(
            contient_octets(&editions[0], &annonce.plan.charge),
            "{nom} : la charge annoncée est celle qui est envoyée, octet pour octet"
        );
    }
}

// exigence: NSO-SERVICE-MODIFY-04
#[test]
fn cycle_ecriture_concurrente_avertissement() {
    let p = pur(&["r1", "r2"], registre_vpn());
    let configs = p.configs();
    let donnees = p.donnees(&[
        vpn("va", "d", &[("r1", "eth0", 1400)]),
        vpn("vb", "d", &[("r1", "eth0", 9000)]),
    ]);
    let plan = ok(
        p.calculer(
            &donnees,
            &configs,
            &MemoireService::nouvelle(),
            &[creer("vb"), creer("va")],
        ),
        "calcul",
    );
    // la dernière (ordre des identifiants) l'emporte
    let attendu = arbre_conf(&p.eq, &[("eth0", "d", 9000), DEPART[1]]);
    assert_eq!(plan.cibles().get("r1"), Some(&attendu));
    // un avertissement par nœud en conflit, avec les deux instances
    match plan.avertissements() {
        [
            AvertissementService::EcritureConcurrente {
                equipement,
                chemin,
                instances,
            },
        ] => {
            assert_eq!(equipement, "r1");
            assert!(chemin.to_string().ends_with("mtu"), "{chemin}");
            assert_eq!(instances, &vec![id("va"), id("vb")]);
        }
        autre => panic!("un seul avertissement attendu, obtenu {autre:?}"),
    }
}

// exigence: BRIEF-SIG-1
// exigence: NSO-SERVICE-FASTMAP-03
#[tokio::test]
async fn cycle_calcul_pur_sans_entree_sortie() {
    let Some(ids) = parent_ou_enfant("cycle_calcul_pur_sans_entree_sortie") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    let donnees = banc.donnees(&[vpn_v1(1400, 1400)]);
    let configs = banc.configs();
    let memoire = MemoireService::nouvelle();
    let dernier = ok(banc.magasin.dernier_commit(), "dernier commit");
    let avant = configs.clone();
    let operations = [creer("v1")];
    let plan = ok(
        at.cycle.calculer(&EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &operations,
        }),
        "calcul",
    );
    assert_eq!(plan.equipements_touches(), noms(&["r1", "r2"]));
    // ni connexion, ni message, ni écriture au magasin, entrées inchangées
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.aucun_message());
    assert_eq!(ok(banc.magasin.dernier_commit(), "dernier commit"), dernier);
    assert!(banc.aucune_annexe());
    assert_eq!(configs, avant);
    assert!(memoire == MemoireService::nouvelle());
    assert!(at.exec.evenements().is_empty());
    assert!(banc.running("r1") == banc.depart());
}

// exigence: NSO-SERVICE-MULTI-01
#[test]
fn cycle_equipement_inconnu() {
    // le template vise r9, absent de la vue des équipements
    let p = pur(&["r1"], registre_vpn());
    let configs = p.configs();
    let avant = configs.clone();
    let donnees = p.donnees(&[vpn(
        "v1",
        "vpn-a",
        &[("r1", "svc1", 1400), ("r9", "svc1", 1400)],
    )]);
    let memoire = MemoireService::nouvelle();
    let e = echec(p.calculer(&donnees, &configs, &memoire, &[creer("v1")]));
    assert!(
        matches!(&e, ErreurService::SchemaEquipementAbsent { equipement } if equipement == "r9"),
        "{e:?}"
    );
    // rien n'est gardé
    assert_eq!(configs, avant);
    assert!(memoire == MemoireService::nouvelle());
}

// exigence: NSO-SERVICE-MAPPING-06
// exigence: NSO-SERVICE-MAPPING-08
#[test]
fn cycle_rappel_rust_utilise() {
    let rappel = Arc::new(RappelTest {
        appels: AtomicUsize::new(0),
        instances: Mutex::new(Vec::new()),
        echec: AtomicBool::new(false),
    });
    let registre = RegistreServicePoint::nouveau();
    ok(
        registre.enregistrer("cb-p1", Implementation::Rappel(Arc::clone(&rappel) as _)),
        "enregistrement du rappel",
    );
    let p = pur(&["r1"], Arc::new(registre));
    let configs = p.configs();
    let donnees = donnees_cb(&p.svc, &["c1"]);
    let operation = OperationService::Creer {
        instance: id_cb("c1"),
        point: "cb-p1".to_owned(),
    };
    let memoire = MemoireService::nouvelle();
    // appelé une fois, avec le contexte de l'instance ; ses effets sont appliqués
    let plan = ok(
        p.calculer(
            &donnees,
            &configs,
            &memoire,
            std::slice::from_ref(&operation),
        ),
        "calcul",
    );
    assert_eq!(rappel.appels.load(Ordering::SeqCst), 1);
    let vues = rappel
        .instances
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    assert_eq!(vues, vec![id_cb("c1").texte().to_owned()]);
    assert_eq!(plan.equipements_touches(), noms(&["r1"]));
    let cible = present(plan.cibles().get("r1"), "cible de r1");
    let mtu = cible
        .obtenir(&chemin("/nos-wp316t:conf/interface[nom='cb1']/mtu"))
        .and_then(|v| v.valeur().cloned());
    assert_eq!(mtu, Some(Valeur::Uint32(1234)));
    // un rappel qui échoue : RappelEchoue, aucun effet, aucun plan
    rappel.echec.store(true, Ordering::SeqCst);
    let e = echec(p.calculer(&donnees, &configs, &memoire, &[operation]));
    assert!(
        matches!(&e, ErreurService::RappelEchoue { point, .. } if point == "cb-p1"),
        "{e:?}"
    );
    assert_eq!(rappel.appels.load(Ordering::SeqCst), 2);
    assert!(memoire == MemoireService::nouvelle());
}

// exigence: NSO-SERVICE-CREATE-01
// exigence: NSO-SERVICE-MODIFY-01
#[test]
fn cycle_point_de_service_et_cles_de_verrou() {
    let p = pur(&["r1"], registre_vpn());
    let donnees = p.donnees(&[vpn("va", "d", &[("r1", "svc1", 1400)])]);
    // clés triées, sans doublon, `service:<point>/<instance>` ; le point est celui du schéma
    let cles = ok(
        p.cycle.cles_verrou(
            &donnees,
            &[creer("vb"), creer("va"), supprimer("vc"), creer("va")],
        ),
        "clés de verrou",
    );
    let attendu: Vec<String> = ["va", "vb", "vc"]
        .iter()
        .map(|n| format!("service:vpn-p1/{}", id(n).texte()))
        .collect();
    assert_eq!(cles, attendu);
    // un point d'opération différent de celui du schéma : PointServiceInconnu, au verrou comme au calcul
    let autre_point = OperationService::Creer {
        instance: id("va"),
        point: "cb-p1".to_owned(),
    };
    let e = echec(
        p.cycle
            .cles_verrou(&donnees, std::slice::from_ref(&autre_point)),
    );
    assert!(
        matches!(&e, ErreurService::PointServiceInconnu { point } if point == "cb-p1"),
        "{e:?}"
    );
    let e = echec(p.calculer(
        &donnees,
        &p.configs(),
        &MemoireService::nouvelle(),
        &[autre_point],
    ));
    assert!(
        matches!(&e, ErreurService::PointServiceInconnu { point } if point == "cb-p1"),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Refus d'un équipement, copie périmée, opérations concurrentes
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-01
// exigence: NSO-SERVICE-MULTI-01
#[tokio::test]
async fn cycle_un_equipement_refuse_tout_restaure() {
    let Some(ids) = parent_ou_enfant("cycle_un_equipement_refuse_tout_restaure") else {
        return;
    };
    let refus = Panne {
        declencheur: Declencheur::Operation("edit-config".to_owned()),
        effet: Effet::ErreurRpc {
            tag: TagErreur::InvalidValue,
            message: "refusé pour le test".to_owned(),
        },
        repetition: Repetition::UneFois,
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            Spec::nouveau("r2").avec_pannes(vec![refus]),
        ],
    )
    .await;
    let at = Atelier::nouveau(banc);
    let e = echec(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
    );
    match e {
        ErreurService::Transaction(t) => match *t {
            ErreurTxn::EchecEquipement { equipement, .. } => {
                assert_eq!(equipement.as_str(), "r2");
            }
            autre => panic!("EchecEquipement attendue, obtenu {autre:?}"),
        },
        autre => panic!("Transaction attendue, obtenu {autre:?}"),
    }
    // r1 est revenu à sa config d'avant, r2 n'a rien gardé ; mémoire non enregistrée ; pas de commit
    for nom in ["r1", "r2"] {
        assert!(banc.running(nom) == banc.depart(), "{nom} : running");
        assert!(banc.copie(nom).arbre == banc.depart(), "{nom} : copie");
    }
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    assert!(at.memoire().await == MemoireService::nouvelle());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: BRIEF-TEST-1
#[tokio::test]
async fn cycle_copie_perimee_conflit_rien_ecrit() {
    let Some(ids) = parent_ou_enfant("cycle_copie_perimee_conflit_rien_ecrit") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    ok(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    // le plan de la modification est calculé sur les copies d'aujourd'hui
    let (plan, fraicheur) = ok(
        at.calculer(&[modifier("v1")], &banc.donnees(&[vpn_v1(1450, 1450)]))
            .await,
        "calcul",
    );
    assert_eq!(plan.equipements_touches(), noms(&["r1", "r2"]));
    // puis la copie de r1 change hors du cycle de service (synchronisation, retour en arrière...)
    banc.ecriture_hors_service(
        "r1",
        &[
            DEPART[0],
            ("eth1", "hors-bande", 1500),
            ("svc1", "vpn-a", 1400),
        ],
    )
    .await;
    let memoire_avant = at.memoire().await;
    let annexe_avant = ok(
        banc.magasin.numero_commit_annexe(&cle_memoire("v1")),
        "numéro",
    );
    let commits_avant = banc.commits().len();
    banc.vider_journaux();
    let e = echec(
        at.cycle
            .appliquer(&plan, &at.exec, at.options(), &at.stockage, &fraicheur)
            .await,
    );
    assert!(
        matches!(&e, ErreurService::ConflitService { element } if element.contains("r1")),
        "{e:?}"
    );
    // rien n'est écrit ni envoyé : ni commit, ni annexe, ni message
    assert_eq!(banc.commits().len(), commits_avant);
    assert!(banc.aucun_message());
    assert_eq!(banc.ouvertures(), 0);
    assert!(at.memoire().await == memoire_avant);
    assert_eq!(
        ok(
            banc.magasin.numero_commit_annexe(&cle_memoire("v1")),
            "numéro"
        ),
        annexe_avant
    );
    assert!(banc.running("r2") == banc.conf(&depart_avec_svc1(1400)));
    assert!(banc.verrous.etat().est_vide());
}

// exigence: NSO-TXN-ATOMIQUE-09
// exigence: NSO-SERVICE-MODIFY-01
#[tokio::test]
async fn cycle_deux_calculs_sans_verrou_le_second_est_refuse() {
    let Some(ids) = parent_ou_enfant("cycle_deux_calculs_sans_verrou_le_second_est_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    ok(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    // deux opérations sur la même instance calculées sur le même état, sans se sérialiser
    let (plan_a, fraicheur_a) = ok(
        at.calculer(&[modifier("v1")], &banc.donnees(&[vpn_v1(1450, 1450)]))
            .await,
        "calcul A",
    );
    let (plan_b, fraicheur_b) = ok(
        at.calculer(&[modifier("v1")], &banc.donnees(&[vpn_v1(1480, 1480)]))
            .await,
        "calcul B",
    );
    ok(
        at.cycle
            .appliquer(&plan_a, &at.exec, at.options(), &at.stockage, &fraicheur_a)
            .await,
        "application de A",
    );
    let commits_apres_a = banc.commits().len();
    let memoire_apres_a = at.memoire().await;
    let e = echec(
        at.cycle
            .appliquer(&plan_b, &at.exec, at.options(), &at.stockage, &fraicheur_b)
            .await,
    );
    assert!(matches!(e, ErreurService::ConflitService { .. }), "{e:?}");
    // l'état est celui de A, en entier
    assert_eq!(banc.commits().len(), commits_apres_a);
    assert!(at.memoire().await == memoire_apres_a);
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == banc.conf(&depart_avec_svc1(1450)),
            "{nom}"
        );
        assert!(
            banc.copie(nom).arbre == banc.conf(&depart_avec_svc1(1450)),
            "{nom}"
        );
    }
}

// exigence: NSO-SERVICE-MODIFY-01
// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn cycle_deux_operations_concurrentes_meme_instance_serialisees() {
    let Some(ids) =
        parent_ou_enfant("cycle_deux_operations_concurrentes_meme_instance_serialisees")
    else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    ok(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
        "création",
    );
    // deux modifications de la même instance en même temps : le verrou de l'instance les sérialise,
    // la seconde recalcule sur l'état de la première (pas de conflit de fraîcheur)
    let donnees_a = banc.donnees(&[vpn_v1(1450, 1450)]);
    let donnees_b = banc.donnees(&[vpn_v1(1480, 1480)]);
    let operations = [modifier("v1")];
    let (a, b) = tokio::join!(
        at.operer(&operations, &donnees_a),
        at.operer(&operations, &donnees_b)
    );
    ok(a, "opération A");
    ok(b, "opération B");
    // création + deux modifications, chacune en un commit de config
    assert_eq!(banc.commits_config().len(), 3);
    // l'état final est celui d'une des deux opérations, en entier, partout, mémoire cohérente
    let finale_a = banc.conf(&depart_avec_svc1(1450));
    let finale_b = banc.conf(&depart_avec_svc1(1480));
    let r1 = banc.running("r1");
    assert!(r1 == finale_a || r1 == finale_b, "valeur mélangée");
    assert!(banc.running("r2") == r1);
    assert!(banc.copie("r1").arbre == r1);
    assert!(banc.copie("r2").arbre == r1);
    let memoire = at.memoire().await;
    assert_eq!(memoire.instances(), vec![id("v1")]);
    assert_eq!(memoire.compteur("r1", &chemin_interface("svc1")), Some(1));
    // les deux opérations ont pris le même verrou fin d'instance
    let cle = format!("service:vpn-p1/{}", id("v1").texte());
    let verrous: Vec<String> = at
        .exec
        .evenements()
        .into_iter()
        .filter(|e| e.starts_with("verrous"))
        .collect();
    assert_eq!(verrous.len(), 3);
    assert!(verrous.iter().all(|v| *v == format!("verrous {cle}")));
    assert!(banc.verrous.etat().est_vide());
}

// ---------------------------------------------------------------------------------------
// Pannes
// ---------------------------------------------------------------------------------------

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

/// Lance la création de `v1` (r1 et r2) dans une tâche, attend la condition, puis l'abandonne
/// brutalement (sans fin propre, comme un processus qui meurt).
async fn arret_brutal_creation(banc: &'static Banc, condition: Condition) {
    let donnees = banc.donnees(&[vpn_v1(1400, 1400)]);
    let tache = tokio::spawn(async move {
        let at = Atelier::nouveau(banc);
        let _ = at.operer(&[creer("v1")], &donnees).await;
    });
    attendre(&condition).await;
    assert!(
        condition(),
        "la condition de l'arrêt brutal n'est jamais venue"
    );
    tache.abort();
    let _ = tache.await;
}

/// Nouveau contexte sur le même magasin (le processus a redémarré) : reprise des transactions.
async fn reprise(banc: &'static Banc) {
    let ctx = ContexteTransaction::nouveau(
        &banc.magasin,
        &banc.connecteur,
        fuite(GestionnaireVerrous::nouveau()),
        &banc.fournisseur,
        &banc.horloge,
    );
    ok(
        reprendre_transactions(&ctx, "alice", false).await,
        "reprise",
    );
}

/// Les équipements sont-ils « en phase » avec leur copie ?
async fn en_phase(banc: &'static Banc, nom: &str) -> bool {
    let eq = present(
        ok(
            Inventaire::sur(&banc.magasin).obtenir(&banc.id(nom)),
            "obtenir l'équipement",
        ),
        "équipement déclaré",
    );
    let rapport = ok(
        verifier_ecarts(&banc.connecteur, &eq, None, &banc.schema, &banc.magasin).await,
        "vérification des écarts",
    );
    rapport.etat == EtatSynchro::EnPhase
}

/// L'équipement et sa copie sont à la config de départ.
fn a_la_copie(banc: &Banc, nom: &str) -> bool {
    banc.running(nom) == banc.depart() && banc.copie(nom).arbre == banc.depart()
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_arret_brutal_pendant_creation_puis_reprise() {
    let Some(ids) = parent_ou_enfant("panne_arret_brutal_pendant_creation_puis_reprise") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            // le commit provisoire de r2 reste sans réponse : la tâche est abandonnée à cet instant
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
    arret_brutal_creation(banc, recu).await;
    // verrous fins rendus, marqueurs encore ouverts, rien en config, aucune mémoire
    assert!(banc.verrous.etat().est_vide(), "verrous rendus au drop");
    assert_eq!(noms_inacheves(banc), ["r1", "r2"]);
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    // nouveau contexte sur le même magasin, puis reprise : revenir à la copie
    reprise(banc).await;
    for nom in ["r1", "r2"] {
        assert!(a_la_copie(banc, nom), "{nom} : revenu à la copie");
        assert!(en_phase(banc, nom).await, "{nom} : en phase");
    }
    assert!(noms_inacheves(banc).is_empty(), "marqueurs clos");
    assert!(banc.commits_config().is_empty());
    assert!(
        banc.aucune_annexe(),
        "aucune mémoire d'instance enregistrée"
    );
    assert!(Atelier::nouveau(banc).memoire().await == MemoireService::nouvelle());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_arret_brutal_pendant_confirmation_puis_reprise() {
    let Some(ids) = parent_ou_enfant("panne_arret_brutal_pendant_confirmation_puis_reprise") else {
        return;
    };
    // les confirmations sont appliquées, mais leurs réponses n'arrivent jamais : le serveur meurt avant
    // d'avoir pu écrire le commit final (le premier déclencheur consomme le commit provisoire, le
    // second frappe la confirmation)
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
    let appliquees: Condition = {
        let (s1, s2) = (banc.sim("r1"), banc.sim("r2"));
        Arc::new(move || {
            [s1, s2].iter().all(|s| {
                ops_de(s).iter().any(|o| o == "commit-confirmation")
                    && s.confirmation_en_attente().is_none()
            })
        })
    };
    arret_brutal_creation(banc, appliquees).await;
    // les deux équipements ont la config voulue, la copie ne l'a pas : pas de commit final, pas d'annexe
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    for nom in ["r1", "r2"] {
        assert!(
            banc.running(nom) == banc.conf(&depart_avec_svc1(1400)),
            "{nom}"
        );
        assert!(
            banc.copie(nom).arbre == banc.depart(),
            "{nom} : copie inchangée"
        );
    }
    assert_eq!(noms_inacheves(banc), ["r1", "r2"]);
    reprise(banc).await;
    for nom in ["r1", "r2"] {
        assert!(a_la_copie(banc, nom), "{nom} : revenu à la copie");
        assert!(en_phase(banc, nom).await, "{nom} : en phase");
    }
    assert!(noms_inacheves(banc).is_empty(), "marqueurs clos");
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    assert!(Atelier::nouveau(banc).memoire().await == MemoireService::nouvelle());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_arret_brutal_pendant_preparation_puis_reprise() {
    let Some(ids) = parent_ou_enfant("panne_arret_brutal_pendant_preparation_puis_reprise") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    // r2 n'est pas encore connecté quand r1 a fini sa préparation : l'arrêt tombe entre les deux
    banc.retenir("r2", Arc::new(|| false));
    arret_brutal_creation(banc, banc.condition_prepare("r1")).await;
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    reprise(banc).await;
    for nom in ["r1", "r2"] {
        assert!(a_la_copie(banc, nom), "{nom} : rien n'a changé");
    }
    assert!(noms_inacheves(banc).is_empty());
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    assert!(Atelier::nouveau(banc).memoire().await == MemoireService::nouvelle());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test]
async fn panne_coupure_reseau_en_plein_commit() {
    let Some(ids) = parent_ou_enfant("panne_coupure_reseau_en_plein_commit") else {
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
    let at = Atelier::nouveau(banc);
    let e = echec(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
    );
    assert!(
        matches!(&e, ErreurService::Transaction(t) if matches!(**t, ErreurTxn::EchecEquipement { .. })),
        "{e:?}"
    );
    // abandon : tout est revenu, la copie est celle d'avant, aucune mémoire
    for nom in ["r1", "r2"] {
        assert!(a_la_copie(banc, nom), "{nom} : revenu à la copie");
    }
    assert!(banc.sim("r2").confirmation_en_attente().is_none());
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    assert!(at.memoire().await == MemoireService::nouvelle());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_equipement_muet_delai_abandon() {
    let Some(ids) = parent_ou_enfant("panne_equipement_muet_delai_abandon") else {
        return;
    };
    let banc = Banc::creer(
        ids,
        vec![
            Spec::nouveau("r1"),
            Spec::nouveau("r2").avec_pannes(vec![etape_en_panne(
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
    let at = Atelier::avec_reglages(banc, reglages);
    let e = echec(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
    );
    match e {
        ErreurService::Transaction(t) => match *t {
            ErreurTxn::EchecEquipement {
                equipement, source, ..
            } => {
                assert_eq!(
                    equipement.as_str(),
                    "r2",
                    "l'erreur nomme l'équipement muet"
                );
                assert!(
                    matches!(source.cause(), ErreurConnexion::DelaiDepasse { duree, .. }
                        if *duree == Duration::from_millis(500)),
                    "{source:?}"
                );
            }
            autre => panic!("EchecEquipement attendue, obtenu {autre:?}"),
        },
        autre => panic!("Transaction attendue, obtenu {autre:?}"),
    }
    for nom in ["r1", "r2"] {
        assert!(a_la_copie(banc, nom), "{nom} : revenu à la copie");
    }
    assert!(banc.commits_config().is_empty());
    assert!(banc.aucune_annexe());
    assert!(at.memoire().await == MemoireService::nouvelle());
    assert!(banc.verrous.etat().est_vide());
}

// exigence: BRIEF-TEST-6
// exigence: NSO-TXN-ATOMIQUE-09
#[tokio::test]
async fn panne_stockage_memoire_refuse_abandonne_tout() {
    let Some(ids) = parent_ou_enfant("panne_stockage_memoire_refuse_abandonne_tout") else {
        return;
    };
    let banc = Banc::creer(ids, specs(2)).await;
    let at = Atelier::nouveau(banc);
    at.stockage.refus.store(true, Ordering::SeqCst);
    let e = echec(
        at.operer(&[creer("v1")], &banc.donnees(&[vpn_v1(1400, 1400)]))
            .await,
    );
    assert!(matches!(e, ErreurService::StockageMemoire { .. }), "{e:?}");
    // le refus est rendu avant toute connexion : tous les équipements sont intacts, aucun commit
    assert_eq!(banc.ouvertures(), 0);
    assert!(banc.aucun_message());
    for nom in ["r1", "r2"] {
        assert!(a_la_copie(banc, nom), "{nom} : intact");
    }
    assert!(banc.commits_config().is_empty());
    assert!(banc.commits().is_empty());
    // la mémoire du stockage est celle d'avant
    assert!(banc.aucune_annexe());
    assert!(at.memoire().await == MemoireService::nouvelle());
    assert!(banc.verrous.etat().est_vide());
}
