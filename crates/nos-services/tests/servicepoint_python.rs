//! Tests d'acceptation verrouillés (WP616T) : un point de service servi par du code **externe** (le
//! Python, dans un processus séparé) suit exactement le cycle de vie d'un service de J3 (mémoire de
//! service, recalcul partiel, prévisualisation, bac à sable), selon le contrat WP601 § 5.
//!
//! Le « Python » est simulé par `Faux`, une implémentation de test de `RappelServiceExterne` : elle
//! écrit dans des équipements par `AccesTransactionService`, applique un template, échoue, attend,
//! renvoie des propriétés, compte ses appels. Aucun processus, aucune socket, aucun réseau : les
//! équipements sont des configs en mémoire (le « faux équipement » reçoit les configs cibles du plan).
//!
//! Le registre est celui de J3 (`RegistreServicePoint`), le cycle est `CycleServices::calculer`.
//!
//! **Exécution** : `calculer` est synchrone et l'adaptateur attend le futur externe par
//! `block_in_place` + `Handle::block_on` (contrat § 5.1.1). Ce couple exige un fil **de travail** du
//! runtime multi-fils : le fil principal d'un `#[tokio::test]` n'en est pas un. Chaque appel de
//! `calculer` passe donc par `tokio::spawn` (comme en production) ; les tests s'écrivent en
//! `#[tokio::test(flavor = "multi_thread")]`.
//!
//! Choix d'interprétation (contrat muet ou ambigu, le plus prudent est retenu ; voir le rapport) :
//!
//! - chemins de l'accès : forme du contrat (`/ncs:devices/device{r1}/config/<module>:conf/mtu`) ;
//! - les écritures sont validées sur le contenu des configs cibles et sur `MemoireService::modifications`
//!   (aucune API de J3 ne montre les données auxiliaires ni les propriétés : elles s'observent par leurs
//!   effets) ;
//! - un template appliqué par nom depuis un rappel est cherché dans le même registre (`enregistrer_template`,
//!   par `Template::nom()`) : le contrat ne dit pas où l'adaptateur trouve les templates ;
//! - un rappel retiré donne `PointServiceInconnu` ou `RappelEchoue` « aucun rappel » (les deux sont admis).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::diff::diff;
use nos_data::valeur::Valeur;
use nos_services::bac_a_sable::BacASable;
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::previsualisation::{
    FormatPrevisualisation, OptionsPrevisualisation, previsualiser,
};
use nos_services::recalcul::MoteurRecalcul;
use nos_services::redeploiement::redeployer;
use nos_services::servicepoint::{
    AccesTransactionService, CapacitesRappel, ContexteModification, ContexteRappel,
    ErreurRappelExterne, FuturRappel, Implementation, ParametresTemplate, Proprietes,
    RappelService, RappelServiceExterne, RegistreServicePoint, ResultatRappel,
};
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas,
};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const NS_EQ: &str = "urn:nos:wp616t:eq";
const NS_SVC: &str = "urn:nos:wp616t:svc";
const MOD_EQ: &str = "nos-wp616t-eq";
const MOD_SVC: &str = "svc-wp616t";

/// Écriture minimale inventée du module qui définit `servicepoint` (aucun modèle de Cisco).
const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}
"#;

/// Modèle des équipements (inventé) : cinq feuilles sous `conf`.
const YANG_EQ: &str = r#"module nos-wp616t-eq {
  yang-version 1.1;
  namespace "urn:nos:wp616t:eq";
  prefix e;
  container conf {
    leaf mtu { type uint32; }
    leaf description { type string; }
    leaf hote { type string; }
    leaf serveur { type string; }
    leaf vitesse { type uint32; }
  }
}
"#;

/// Modèle de service (inventé) : cinq points ; `masque` est une donnée auxiliaire (`config false`).
const YANG_SVC: &str = r#"module svc-wp616t {
  yang-version 1.1;
  namespace "urn:nos:wp616t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  container globaux { leaf valeur { type uint32; } }
  container reserve { leaf note { type string; } }
  list vpn {
    key name;
    ncs:servicepoint "vpn-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
    leaf masque { type string; config false; }
  }
  list lien {
    key name;
    ncs:servicepoint "lien-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list natif {
    key name;
    ncs:servicepoint "natif-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list partage {
    key name;
    ncs:servicepoint "partage-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
  list prive {
    key name;
    ncs:servicepoint "prive-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
}
"#;

/// Les feuilles de `conf`, dans l'ordre du modèle.
const FEUILLES: [&str; 5] = ["mtu", "description", "hote", "serveur", "vitesse"];
const EQUIPEMENTS: [&str; 4] = ["r1", "r2", "r3", "r4"];

// ---------------------------------------------------------------------------------------
// Aides générales (les assertions sont dans les tests)
// ---------------------------------------------------------------------------------------

fn ok<T, E: Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// L'opération doit échouer : rend l'erreur.
fn echec<T: Debug>(resultat: Result<T, ErreurService>) -> ErreurService {
    match resultat {
        Err(e) => e,
        Ok(v) => panic!("un échec était attendu, reçu {v:?}"),
    }
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), "chemin")
}

fn ens(elements: &[&str]) -> BTreeSet<String> {
    elements.iter().map(|e| (*e).to_owned()).collect()
}

fn paires(elements: &[(&str, &str)]) -> BTreeSet<(String, String)> {
    elements
        .iter()
        .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
        .collect()
}

/// Attend (au plus 20 s) qu'une condition devienne vraie.
async fn attendre_que(condition: impl Fn() -> bool) {
    for _ in 0..4000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("condition jamais atteinte");
}

fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
    let mut constructeur = ConstructeurContexte::nouveau();
    for texte in modules {
        constructeur = ok(
            constructeur.ajouter_module_texte(texte, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(ok(constructeur.compiler(), "compilation"))
}

fn schema_eq() -> Arc<ContexteYang> {
    static S: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compiler(&[YANG_EQ])))
}

fn schema_svc() -> Arc<ContexteYang> {
    static S: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(S.get_or_init(|| compiler(&[YANG_NCS, YANG_SVC])))
}

fn decoder(schema: &Arc<ContexteYang>, xml: &str) -> ArbreDonnees {
    ok(
        decoder_xml(schema, xml.as_bytes(), &OptionsDecodage::default()),
        "décodage",
    )
}

// ---------------------------------------------------------------------------------------
// Configs d'équipements : valeurs par feuille
// ---------------------------------------------------------------------------------------

/// Valeurs des feuilles de `conf`, par équipement.
type Valeurs = BTreeMap<String, BTreeMap<&'static str, String>>;

/// Config de départ : `description = base`, `vitesse = 100` sur chaque équipement.
fn depart() -> Valeurs {
    EQUIPEMENTS
        .iter()
        .map(|e| {
            let mut f = BTreeMap::new();
            f.insert("description", "base".to_owned());
            f.insert("vitesse", "100".to_owned());
            ((*e).to_owned(), f)
        })
        .collect()
}

/// `base` où les écritures (équipement, feuille, valeur) s'appliquent, la dernière l'emportant.
fn avec(mut base: Valeurs, ecritures: &[(&str, &str, &str)]) -> Valeurs {
    for (equipement, feuille, valeur) in ecritures {
        let nom = present(
            FEUILLES.iter().find(|f| **f == *feuille),
            "feuille connue du modèle",
        );
        base.entry((*equipement).to_owned())
            .or_default()
            .insert(nom, (*valeur).to_owned());
    }
    base
}

fn arbre_eq(valeurs: &BTreeMap<&'static str, String>) -> ArbreDonnees {
    let mut xml = format!("<conf xmlns=\"{NS_EQ}\">");
    for feuille in FEUILLES {
        if let Some(v) = valeurs.get(feuille) {
            xml.push_str(&format!("<{feuille}>{v}</{feuille}>"));
        }
    }
    xml.push_str("</conf>");
    decoder(&schema_eq(), &xml)
}

fn configs(valeurs: &Valeurs) -> EtatEquipements {
    valeurs
        .iter()
        .map(|(e, v)| (e.clone(), arbre_eq(v)))
        .collect()
}

/// Valeur d'une feuille de `conf` dans une config d'équipement.
fn feuille(arbre: &ArbreDonnees, nom: &str) -> Option<String> {
    arbre
        .obtenir(&chemin(&format!("/{MOD_EQ}:conf/{nom}")))
        .and_then(|v| v.valeur().map(|x| x.canonique()))
}

fn dernier_nom(c: &CheminDonnees) -> String {
    c.etapes().last().map(|e| e.nom.clone()).unwrap_or_default()
}

/// (équipement, feuille) écrits par l'instance, d'après la mémoire du plan.
fn modifs(plan: &PlanService, instance: &IdInstance) -> BTreeSet<(String, String)> {
    ok(
        plan.memoire_apres().modifications(instance),
        "modifications",
    )
    .iter()
    .map(|m| (m.equipement.clone(), dernier_nom(&m.chemin)))
    .filter(|(_, nom)| FEUILLES.contains(&nom.as_str()))
    .collect()
}

/// Les configs cibles du plan sont exactement `attendu` pour `touches`, et ne touchent rien d'autre.
fn verifier_plan(plan: &PlanService, attendu: &Valeurs, touches: &[&str]) {
    assert_eq!(
        plan.equipements_touches(),
        ens(touches),
        "équipements touchés"
    );
    for equipement in touches {
        let voulu = arbre_eq(present(attendu.get(*equipement), "valeurs attendues"));
        assert!(
            plan.cibles().get(*equipement) == Some(&voulu),
            "config cible de {equipement} inattendue"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Monde : schémas, registre, cycle ; données de service
// ---------------------------------------------------------------------------------------

struct Schemas;

impl FournisseurSchemas for Schemas {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        EQUIPEMENTS.contains(&equipement).then(schema_eq)
    }

    fn profil(&self, equipement: &str) -> Option<String> {
        EQUIPEMENTS
            .contains(&equipement)
            .then(|| "profil-wp616t".to_owned())
    }

    fn equipements(&self) -> Vec<String> {
        EQUIPEMENTS.iter().map(|e| (*e).to_owned()).collect()
    }
}

struct Monde {
    cycle: CycleServices,
    registre: Arc<RegistreServicePoint>,
}

fn monde() -> Arc<Monde> {
    let registre = Arc::new(RegistreServicePoint::nouveau());
    let schemas: Arc<dyn FournisseurSchemas> = Arc::new(Schemas);
    Arc::new(Monde {
        cycle: CycleServices::nouveau(Arc::clone(&registre), schemas),
        registre,
    })
}

fn point_de(liste: &str) -> &'static str {
    match liste {
        "vpn" => "vpn-ext-p",
        "lien" => "lien-ext-p",
        "natif" => "natif-p",
        "partage" => "partage-ext-p",
        "prive" => "prive-ext-p",
        autre => panic!("liste inconnue {autre}"),
    }
}

fn id(liste: &str, nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/{MOD_SVC}:{liste}[name='{nom}']")))
}

fn creer(liste: &str, nom: &str) -> OperationService {
    OperationService::Creer {
        instance: id(liste, nom),
        point: point_de(liste).to_owned(),
    }
}

fn modifier(liste: &str, nom: &str) -> OperationService {
    OperationService::Modifier {
        instance: id(liste, nom),
        point: point_de(liste).to_owned(),
    }
}

fn supprimer(liste: &str, nom: &str) -> OperationService {
    OperationService::Supprimer {
        instance: id(liste, nom),
    }
}

/// Vue de données de service : instances (liste, nom, débit) et, si donné, `/globaux/valeur`.
fn donnees_avec(elements: &[(&str, &str, u32)], globaux: Option<u32>) -> ArbreDonnees {
    let mut xml = String::new();
    if let Some(v) = globaux {
        xml.push_str(&format!(
            "<globaux xmlns=\"{NS_SVC}\"><valeur>{v}</valeur></globaux>"
        ));
    }
    for (liste, nom, debit) in elements {
        xml.push_str(&format!(
            "<{liste} xmlns=\"{NS_SVC}\"><name>{nom}</name><debit>{debit}</debit></{liste}>"
        ));
    }
    decoder(&schema_svc(), &xml)
}

fn donnees(elements: &[(&str, &str, u32)]) -> ArbreDonnees {
    donnees_avec(elements, None)
}

/// État du service entre deux opérations : données, configs des équipements, mémoire.
#[derive(Clone)]
struct Etat {
    donnees: ArbreDonnees,
    configs: EtatEquipements,
    memoire: MemoireService,
}

fn etat_initial(donnees: ArbreDonnees) -> Etat {
    Etat {
        donnees,
        configs: configs(&depart()),
        memoire: MemoireService::nouvelle(),
    }
}

/// État après application du plan (le faux équipement reçoit les configs cibles).
fn suivant(etat: &Etat, donnees: ArbreDonnees, plan: &PlanService) -> Etat {
    let mut configs = etat.configs.clone();
    for (equipement, cible) in plan.cibles() {
        configs.insert(equipement.clone(), cible.clone());
    }
    Etat {
        donnees,
        configs,
        memoire: plan.memoire_apres().clone(),
    }
}

/// `calculer` dans une tâche du runtime (fil de travail) : voir l'en-tête du fichier.
async fn calculer(
    m: &Arc<Monde>,
    etat: &Etat,
    operations: Vec<OperationService>,
) -> Result<PlanService, ErreurService> {
    let (m, e) = (Arc::clone(m), etat.clone());
    match tokio::spawn(async move {
        m.cycle.calculer(&EntreeCycle {
            donnees: &e.donnees,
            configs: &e.configs,
            memoire: &e.memoire,
            operations: &operations,
        })
    })
    .await
    {
        Ok(resultat) => resultat,
        Err(e) => panic!("la tâche de calcul a échoué : {e}"),
    }
}

async fn redeployer_instance(
    m: &Arc<Monde>,
    etat: &Etat,
    instance: &IdInstance,
) -> Result<PlanService, ErreurService> {
    let (m, e, i) = (Arc::clone(m), etat.clone(), instance.clone());
    match tokio::spawn(async move {
        redeployer(
            &m.cycle,
            &EntreeCycle {
                donnees: &e.donnees,
                configs: &e.configs,
                memoire: &e.memoire,
                operations: &[],
            },
            &i,
        )
    })
    .await
    {
        Ok(resultat) => resultat,
        Err(e) => panic!("la tâche de redéploiement a échoué : {e}"),
    }
}

// ---------------------------------------------------------------------------------------
// Le faux rappel externe
// ---------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Defaillance {
    Exception,
    Absent,
    Delai,
    VmMorte,
}

impl Defaillance {
    fn erreur(self) -> ErreurRappelExterne {
        match self {
            Defaillance::Exception => ErreurRappelExterne::Exception {
                classe: "ValueError".to_owned(),
                message: "mauvaise valeur".to_owned(),
                trace: "Traceback (test)".to_owned(),
            },
            Defaillance::Absent => ErreurRappelExterne::Absent,
            Defaillance::Delai => ErreurRappelExterne::DelaiDepasse { delai_ms: 100 },
            Defaillance::VmMorte => ErreurRappelExterne::VmMorte {
                vm: "vm-test".to_owned(),
            },
        }
    }
}

/// Point de passage de test : le rappel signale qu'il est entré, puis attend la libération.
struct Pause {
    entre: AtomicBool,
    libere: AtomicBool,
}

impl Pause {
    fn nouvelle() -> Arc<Pause> {
        Arc::new(Pause {
            entre: AtomicBool::new(false),
            libere: AtomicBool::new(false),
        })
    }

    async fn passer(&self) {
        self.entre.store(true, Ordering::SeqCst);
        for _ in 0..4000 {
            if self.libere.load(Ordering::SeqCst) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Rendez-vous : chaque rappel attend (au plus 8 s) que les autres soient entrés.
struct Rdv {
    arrives: AtomicUsize,
    attendus: usize,
    rejoint: AtomicBool,
}

impl Rdv {
    fn nouveau(attendus: usize) -> Arc<Rdv> {
        Arc::new(Rdv {
            arrives: AtomicUsize::new(0),
            attendus,
            rejoint: AtomicBool::new(false),
        })
    }

    async fn rejoindre(&self) {
        self.arrives.fetch_add(1, Ordering::SeqCst);
        for _ in 0..1600 {
            if self.arrives.load(Ordering::SeqCst) >= self.attendus {
                self.rejoint.store(true, Ordering::SeqCst);
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

/// Ce que le rappel a vu à son entrée.
#[derive(Clone, Debug)]
struct Vue {
    chemin_service: String,
    proprietes: Proprietes,
    existe: bool,
    debit: Option<String>,
    mtu_au_depart: Option<String>,
}

type Ecriture = (String, String, String);

fn ecriture(equipement: &str, feuille: &str, valeur: &str) -> Ecriture {
    (equipement.to_owned(), feuille.to_owned(), valeur.to_owned())
}

fn chemin_eq(equipement: &str, feuille: &str) -> String {
    format!("/ncs:devices/device{{{equipement}}}/config/{MOD_EQ}:conf/{feuille}")
}

fn service(e: ErreurService) -> ErreurRappelExterne {
    ErreurRappelExterne::Service(Box::new(e))
}

async fn ecrire_eq(
    acces: &Arc<dyn AccesTransactionService>,
    ecriture: &Ecriture,
) -> Result<(), ErreurRappelExterne> {
    acces
        .ecrire(&chemin_eq(&ecriture.0, &ecriture.1), &ecriture.2)
        .await
        .map_err(service)
}

/// Faux rappel « Python ». Par défaut, pour chaque équipement de `equipements` : `mtu` = débit du
/// service (lu dans sa transaction) et `description` = `marque`.
struct Faux {
    marque: &'static str,
    equipements: Vec<String>,
    /// Lire ce chemin absolu au lieu du `debit` du service.
    source_mtu: Option<String>,
    extras: Vec<Ecriture>,
    /// Écrites seulement par un appel qui échoue après ses écritures.
    fantomes: Vec<Ecriture>,
    ecritures_pre: Vec<Ecriture>,
    ecritures_post: Vec<Ecriture>,
    capacites: CapacitesRappel,
    dependances: Vec<String>,
    aux_masque: Option<String>,
    template: Option<ParametresTemplate>,
    latence: Duration,
    pause: Option<Arc<Pause>>,
    rdv: Option<Arc<Rdv>>,
    defaillance: Mutex<Option<Defaillance>>,
    apres_ecritures: AtomicBool,
    proprietes: Mutex<Proprietes>,
    appels: AtomicUsize,
    termine: AtomicBool,
    vues: Mutex<Vec<Vue>>,
    journal: Mutex<Vec<String>>,
}

impl Faux {
    fn nouveau(marque: &'static str, equipements: &[&str]) -> Faux {
        Faux {
            marque,
            equipements: equipements.iter().map(|e| (*e).to_owned()).collect(),
            source_mtu: None,
            extras: Vec::new(),
            fantomes: Vec::new(),
            ecritures_pre: Vec::new(),
            ecritures_post: Vec::new(),
            capacites: CapacitesRappel::default(),
            dependances: vec!["/".to_owned()],
            aux_masque: None,
            template: None,
            latence: Duration::ZERO,
            pause: None,
            rdv: None,
            defaillance: Mutex::new(None),
            apres_ecritures: AtomicBool::new(false),
            proprietes: Mutex::new(Vec::new()),
            appels: AtomicUsize::new(0),
            termine: AtomicBool::new(false),
            vues: Mutex::new(Vec::new()),
            journal: Mutex::new(Vec::new()),
        }
    }

    fn regler(&self, defaillance: Option<Defaillance>) {
        if let Ok(mut g) = self.defaillance.lock() {
            *g = defaillance;
        }
    }

    fn rendre_proprietes(&self, proprietes: &[(&str, &str)]) {
        if let Ok(mut g) = self.proprietes.lock() {
            *g = proprietes
                .iter()
                .map(|(a, b)| ((*a).to_owned(), (*b).to_owned()))
                .collect();
        }
    }

    fn appels(&self) -> usize {
        self.appels.load(Ordering::SeqCst)
    }

    fn vues(&self) -> Vec<Vue> {
        self.vues.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn journal(&self) -> Vec<String> {
        self.journal.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn noter(&self, evenement: &str) {
        if let Ok(mut g) = self.journal.lock() {
            g.push(evenement.to_owned());
        }
    }

    async fn executer(&self, ctx: &ContexteRappel) -> Result<ResultatRappel, ErreurRappelExterne> {
        self.appels.fetch_add(1, Ordering::SeqCst);
        self.noter("creer");
        let acces = &ctx.acces;
        let existe = acces.existe(&ctx.chemin_service).await.map_err(service)?;
        let debit = acces
            .lire(&format!("{}/debit", ctx.chemin_service))
            .await
            .map_err(service)?;
        let mtu_au_depart = match self.equipements.first() {
            Some(premier) => acces
                .lire(&chemin_eq(premier, "mtu"))
                .await
                .map_err(service)?,
            None => None,
        };
        if let Ok(mut g) = self.vues.lock() {
            g.push(Vue {
                chemin_service: ctx.chemin_service.clone(),
                proprietes: ctx.proprietes.clone(),
                existe,
                debit: debit.clone(),
                mtu_au_depart,
            });
        }
        if let Some(rdv) = &self.rdv {
            rdv.rejoindre().await;
        }
        let defaillance = self.defaillance.lock().ok().and_then(|g| *g);
        let apres = self.apres_ecritures.load(Ordering::SeqCst);
        if let Some(d) = defaillance
            && !apres
        {
            tokio::time::sleep(self.latence).await;
            return Err(d.erreur());
        }
        let valeur_mtu = match &self.source_mtu {
            Some(chemin_source) => acces.lire(chemin_source).await.map_err(service)?,
            None => debit,
        }
        .unwrap_or_else(|| "0".to_owned());
        for (i, equipement) in self.equipements.iter().enumerate() {
            ecrire_eq(acces, &ecriture(equipement, "mtu", &valeur_mtu)).await?;
            ecrire_eq(acces, &ecriture(equipement, "description", self.marque)).await?;
            if i == 0
                && let Some(pause) = &self.pause
            {
                pause.passer().await;
            }
        }
        for e in &self.extras {
            ecrire_eq(acces, e).await?;
        }
        if let Some(masque) = &self.aux_masque {
            acces
                .ecrire(&format!("{}/masque", ctx.chemin_service), masque)
                .await
                .map_err(service)?;
        }
        if let Some(parametres) = &self.template {
            acces
                .appliquer_template(parametres)
                .await
                .map_err(service)?;
        }
        if let Some(d) = defaillance {
            for e in &self.fantomes {
                ecrire_eq(acces, e).await?;
            }
            tokio::time::sleep(self.latence).await;
            return Err(d.erreur());
        }
        let proprietes = self
            .proprietes
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default();
        Ok(ResultatRappel { proprietes })
    }
}

impl RappelServiceExterne for Faux {
    fn creer(
        &self,
        contexte: ContexteRappel,
    ) -> FuturRappel<'_, Result<ResultatRappel, ErreurRappelExterne>> {
        Box::pin(async move {
            let resultat = self.executer(&contexte).await;
            self.termine.store(true, Ordering::SeqCst);
            resultat
        })
    }

    fn pre_modification(
        &self,
        contexte: ContexteModification,
    ) -> FuturRappel<'_, Result<(), ErreurRappelExterne>> {
        Box::pin(async move {
            self.noter(&format!("pre:{:?}", contexte.operation));
            for e in &self.ecritures_pre {
                ecrire_eq(&contexte.acces, e).await?;
            }
            Ok(())
        })
    }

    fn post_modification(
        &self,
        contexte: ContexteModification,
    ) -> FuturRappel<'_, Result<(), ErreurRappelExterne>> {
        Box::pin(async move {
            self.noter(&format!("post:{:?}", contexte.operation));
            for e in &self.ecritures_post {
                ecrire_eq(&contexte.acces, e).await?;
            }
            Ok(())
        })
    }

    fn capacites(&self) -> CapacitesRappel {
        self.capacites
    }

    fn dependances(&self) -> Vec<String> {
        self.dependances.clone()
    }
}

/// Enregistre un faux rappel sur un point.
fn enregistrer(m: &Monde, point: &str, faux: &Arc<Faux>) {
    let rappel: Arc<dyn RappelServiceExterne> = faux.clone();
    ok(
        m.registre.enregistrer_rappel_externe(point, rappel),
        "enregistrement du rappel externe",
    );
}

/// Faux rappel par défaut, prêt à enregistrer.
fn faux(marque: &'static str, equipements: &[&str]) -> Arc<Faux> {
    Arc::new(Faux::nouveau(marque, equipements))
}

// ---------------------------------------------------------------------------------------
// Rappel Rust de J3 (pour R19) et templates
// ---------------------------------------------------------------------------------------

struct RappelNatif {
    appels: AtomicUsize,
}

impl RappelService for RappelNatif {
    fn creer(&self, _contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        self.appels.fetch_add(1, Ordering::SeqCst);
        Ok(Effets::nouveau(vec![EffetEquipement {
            equipement: "r3".to_owned(),
            chemin: chemin(&format!("/{MOD_EQ}:conf/serveur")),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("natif".to_owned())),
            insertion: None,
        }]))
    }
}

/// Template d'un point : écrit `serveur = {masque}` sur `r1`.
fn source_template(point: &str) -> String {
    format!(
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" servicepoint="{point}">
  <devices xmlns="http://tail-f.com/ns/ncs">
    <device>
      <name>r1</name>
      <config>
        <conf xmlns="{NS_EQ}"><serveur>{{masque}}</serveur></conf>
      </config>
    </device>
  </devices>
</config-template>
"#
    )
}

fn template(nom: &str, point: &str) -> Template {
    ok(Template::analyser(nom, &source_template(point)), "template")
}

fn params_template(nom: &str) -> ParametresTemplate {
    ParametresTemplate {
        nom: nom.to_owned(),
        variables: Vec::new(),
        chemin_contexte: None,
        drapeaux: 0,
    }
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-07, NSO-SERVICE-CREATE-01, NSO-PYAPI-CBCREATE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r01_rappel_externe_appele_une_fois_a_la_creation() {
    let m = monde();
    let f = faux("a", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "création",
    );
    // appelé une fois, avec le nœud du service, la transaction (lecture) et des propriétés vides
    assert_eq!(f.appels(), 1);
    let vues = f.vues();
    assert_eq!(vues.len(), 1);
    assert!(vues[0].chemin_service.contains("vpn") && vues[0].chemin_service.contains("v1"));
    assert!(vues[0].proprietes.is_empty());
    assert!(
        vues[0].existe,
        "le nœud du service existe dans la transaction"
    );
    assert_eq!(vues[0].debit.as_deref(), Some("1400"));
    // la création est validée dans la transaction : la config voulue porte la valeur lue
    let attendu = avec(
        depart(),
        &[("r1", "mtu", "1400"), ("r1", "description", "a")],
    );
    verifier_plan(&plan, &attendu, &["r1"]);
    assert!(plan.memoire_apres().contient(&id("vpn", "v1")));
}

// exigence: NSO-SERVICE-FASTMAP-02, NSO-PYAPI-CBCREATE-01, BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r02_ecritures_dans_deux_equipements_vont_dans_la_memoire() {
    let m = monde();
    let f = faux("a", &["r1", "r2"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "création",
    );
    // le plan est exactement ce que le rappel a écrit, et rien d'autre
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1", "r2"]);
    assert!(plan.cibles().get("r3").is_none(), "r3 n'est pas touché");
    // les écritures sont dans la mémoire de service, par équipement, avec l'inverse
    let v1 = id("vpn", "v1");
    assert_eq!(
        modifs(&plan, &v1),
        paires(&[
            ("r1", "mtu"),
            ("r1", "description"),
            ("r2", "mtu"),
            ("r2", "description")
        ])
    );
    let inverses = ok(plan.memoire_apres().modifications_inverses(&v1), "inverse");
    assert_eq!(
        inverses.len(),
        ok(plan.memoire_apres().modifications(&v1), "directes").len()
    );
}

// exigence: NSO-TEMPLATE-API-03, NSO-SERVICE-DELETE-03, NSO-SERVICE-MAPPING-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r03_template_et_feuille_dans_la_meme_memoire() {
    let m = monde();
    // le template est enregistré dans le même registre, sous son propre point
    ok(
        m.registre
            .enregistrer_template(template("gabarits/masque", "gabarit-p")),
        "template",
    );
    let mut f = Faux::nouveau("a", &["r2"]);
    f.aux_masque = Some("255.255.255.0".to_owned());
    f.template = Some(params_template("gabarits/masque"));
    let f = Arc::new(f);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "création",
    );
    // le template voit la donnée auxiliaire écrite par le rappel
    let attendu = avec(
        depart(),
        &[
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
            ("r1", "serveur", "255.255.255.0"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1", "r2"]);
    // l'écriture directe du rappel et celle du template sont dans la même mémoire de service
    let v1 = id("vpn", "v1");
    let sources = modifs(&plan, &v1);
    assert!(
        sources.contains(&("r1".to_owned(), "serveur".to_owned())),
        "template"
    );
    assert!(
        sources.contains(&("r2".to_owned(), "mtu".to_owned())),
        "écriture directe"
    );
    // la suppression retire les deux
    let suite = suivant(&etat, donnees(&[("vpn", "v1", 1400)]), &plan);
    let apres = ok(
        calculer(&m, &suite, vec![supprimer("vpn", "v1")]).await,
        "suppression",
    );
    let fin = suivant(&suite, donnees(&[]), &apres);
    assert_eq!(fin.configs, etat.configs);
    assert!(!apres.memoire_apres().contient(&v1));
}

// exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-DELETE-03, NSO-SERVICE-REFCOUNT-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r04_suppression_ramene_la_config_a_l_etat_initial() {
    let m = monde();
    let mut f = Faux::nouveau("a", &["r1", "r2"]);
    f.extras = vec![ecriture("r1", "hote", "commun")];
    let f = Arc::new(f);
    enregistrer(&m, "vpn-ext-p", &f);
    enregistrer(&m, "lien-ext-p", &f);
    let avant = etat_initial(donnees(&[("vpn", "v1", 1400), ("lien", "l1", 1400)]));
    let plan = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1"), creer("lien", "l1")]).await,
        "créations",
    );
    let cree = suivant(
        &avant,
        donnees(&[("vpn", "v1", 1400), ("lien", "l1", 1400)]),
        &plan,
    );
    assert_eq!(f.appels(), 2);
    // supprimer la première instance : la ressource partagée reste, il n'y a rien à envoyer
    let p1 = ok(
        calculer(&m, &cree, vec![supprimer("vpn", "v1")]).await,
        "suppression 1",
    );
    assert!(
        p1.est_vide(),
        "la dernière instance garde la ressource partagée"
    );
    let milieu = suivant(&cree, donnees(&[("lien", "l1", 1400)]), &p1);
    assert!(!milieu.memoire.contient(&id("vpn", "v1")));
    assert_eq!(
        feuille(present(milieu.configs.get("r1"), "r1"), "hote").as_deref(),
        Some("commun")
    );
    // supprimer la dernière : la config revient exactement à l'état d'avant la création
    let p2 = ok(
        calculer(&m, &milieu, vec![supprimer("lien", "l1")]).await,
        "suppression 2",
    );
    let fin = suivant(&milieu, donnees(&[]), &p2);
    assert_eq!(fin.configs, avant.configs);
    assert!(fin.memoire.instances().is_empty());
}

// exigence: NSO-SERVICE-MODIFY-01, NSO-SERVICE-MODIFY-02, NSO-SERVICE-FASTMAP-04
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r05_modification_rappelle_create_de_zero_et_n_envoie_que_la_difference() {
    let m = monde();
    let mut f = Faux::nouveau("a", &["r1", "r2"]);
    f.extras = vec![ecriture("r1", "hote", "fixe")];
    let f = Arc::new(f);
    enregistrer(&m, "vpn-ext-p", &f);
    let avant = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let creation = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1")]).await,
        "création",
    );
    let cree = suivant(&avant, donnees(&[("vpn", "v1", 1400)]), &creation);
    // modification du seul paramètre
    let apres = donnees(&[("vpn", "v1", 1500)]);
    let nouvelle = Etat {
        donnees: apres.clone(),
        ..cree.clone()
    };
    let plan = ok(
        calculer(&m, &nouvelle, vec![modifier("vpn", "v1")]).await,
        "modification",
    );
    assert_eq!(f.appels(), 2, "create rappelé");
    // create repart d'une page blanche : il ne voit pas son propre effet précédent
    let vues = f.vues();
    assert_eq!(vues[0].mtu_au_depart, None);
    assert_eq!(vues[1].mtu_au_depart, None);
    assert_eq!(vues[1].debit.as_deref(), Some("1500"));
    // seule la différence est envoyée : la feuille `mtu` de chaque équipement
    assert_eq!(plan.equipements_touches(), ens(&["r1", "r2"]));
    for equipement in ["r1", "r2"] {
        let d = present(plan.differences().get(equipement), "différence");
        let noms: Vec<String> = d.chemins_touches().iter().map(dernier_nom).collect();
        assert_eq!(
            noms,
            vec!["mtu".to_owned()],
            "{equipement} : seule la feuille mtu change"
        );
    }
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1500"),
            ("r1", "description", "a"),
            ("r1", "hote", "fixe"),
            ("r2", "mtu", "1500"),
            ("r2", "description", "a"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1", "r2"]);
}

// exigence: NSO-SERVICE-REDEPLOY-01, NSO-SERVICE-REDEPLOY-05, NSO-SERVICE-CREATE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r06_redeploiement_sans_changement_plan_vide() {
    let m = monde();
    let f = faux("a", &["r1", "r2"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let avant = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let creation = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1")]).await,
        "création",
    );
    let cree = suivant(&avant, donnees(&[("vpn", "v1", 1400)]), &creation);
    // re-deploy : le code est relancé, rien à envoyer
    let plan = ok(
        redeployer_instance(&m, &cree, &id("vpn", "v1")).await,
        "re-deploy",
    );
    assert_eq!(f.appels(), 2, "create rappelé par le re-deploy");
    assert!(plan.est_vide());
    // idempotent : un second re-deploy donne le même résultat
    let encore = ok(
        redeployer_instance(&m, &cree, &id("vpn", "v1")).await,
        "re-deploy 2",
    );
    assert_eq!(f.appels(), 3);
    assert!(encore.est_vide());
    // modification sans changement de paramètre : même chose
    let modif = ok(
        calculer(&m, &cree, vec![modifier("vpn", "v1")]).await,
        "modification",
    );
    assert!(modif.est_vide());
    assert_eq!(f.appels(), 4);
}

// exigence: NSO-SERVICE-MAPPING-12, NSO-PYAPI-CBCREATE-02
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r07_proprietes_conservees_et_retransmises() {
    let m = monde();
    let f = faux("a", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &f);
    f.rendre_proprietes(&[("etat", "42"), ("clé", "é;=x")]);
    let d1 = donnees(&[("vpn", "v1", 1400)]);
    let e0 = etat_initial(d1.clone());
    let p1 = ok(
        calculer(&m, &e0, vec![creer("vpn", "v1")]).await,
        "création",
    );
    let e1 = suivant(&e0, d1, &p1);
    // la création ne reçoit aucune propriété
    assert!(f.vues()[0].proprietes.is_empty());
    // la modification suivante reçoit celles de la création, intactes
    let p2 = ok(
        calculer(&m, &e1, vec![modifier("vpn", "v1")]).await,
        "modification",
    );
    let attendues: Proprietes = vec![
        ("etat".to_owned(), "42".to_owned()),
        ("clé".to_owned(), "é;=x".to_owned()),
    ];
    assert_eq!(f.vues()[1].proprietes, attendues);
    // une autre instance n'hérite pas de celles de v1
    let d2 = donnees(&[("vpn", "v1", 1400), ("vpn", "v2", 1400)]);
    let e2 = Etat {
        donnees: d2.clone(),
        ..suivant(&e1, e1.donnees.clone(), &p2)
    };
    let p3 = ok(
        calculer(&m, &e2, vec![creer("vpn", "v2")]).await,
        "création de v2",
    );
    assert!(f.vues()[2].proprietes.is_empty());
    // le rappel change les propriétés : le re-deploy suivant les reçoit à son tour
    f.rendre_proprietes(&[("etat", "43")]);
    let e3 = suivant(&e2, d2, &p3);
    ok(
        redeployer_instance(&m, &e3, &id("vpn", "v1")).await,
        "re-deploy",
    );
    assert_eq!(f.vues()[3].proprietes, attendues);
    ok(
        redeployer_instance(&m, &e3, &id("vpn", "v1")).await,
        "re-deploy 2",
    );
    assert_eq!(
        f.vues()[4].proprietes,
        vec![("etat".to_owned(), "43".to_owned())]
    );
}

// exigence: NSO-SERVICE-MAPPING-09, NSO-SERVICE-MAPPING-10, NSO-SERVICE-DELETE-04, NSO-PYAPI-CBCREATE-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r08_pre_et_post_modification_hors_memoire() {
    let m = monde();
    let mut f = Faux::nouveau("a", &["r1"]);
    f.capacites = CapacitesRappel {
        pre_modification: true,
        post_modification: true,
    };
    f.ecritures_pre = vec![ecriture("r1", "hote", "pre")];
    f.ecritures_post = vec![ecriture("r1", "serveur", "post")];
    let f = Arc::new(f);
    enregistrer(&m, "vpn-ext-p", &f);
    let d1 = donnees(&[("vpn", "v1", 1400)]);
    let e0 = etat_initial(d1.clone());
    let plan = ok(
        calculer(&m, &e0, vec![creer("vpn", "v1")]).await,
        "création",
    );
    // avant puis après create ; les écritures de pre et de post sont dans le plan
    assert_eq!(f.journal(), vec!["pre:Creation", "creer", "post:Creation"]);
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r1", "hote", "pre"),
            ("r1", "serveur", "post"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1"]);
    // mais hors du périmètre suivi : la mémoire ne connaît que les écritures de create
    assert_eq!(
        modifs(&plan, &id("vpn", "v1")),
        paires(&[("r1", "mtu"), ("r1", "description")])
    );
    // modification : mêmes appels, avec l'opération `Modification`
    let e1 = suivant(&e0, d1, &plan);
    let d2 = donnees(&[("vpn", "v1", 1500)]);
    let e1b = Etat {
        donnees: d2.clone(),
        ..e1
    };
    let modif = ok(
        calculer(&m, &e1b, vec![modifier("vpn", "v1")]).await,
        "modification",
    );
    let journal = f.journal();
    assert_eq!(
        journal[3..],
        ["pre:Modification", "creer", "post:Modification"]
    );
    // suppression : la config de pre/post reste, celle de create disparaît
    let e2 = suivant(&e1b, d2, &modif);
    let suppression = ok(
        calculer(&m, &e2, vec![supprimer("vpn", "v1")]).await,
        "suppression",
    );
    let reste = avec(
        depart(),
        &[("r1", "hote", "pre"), ("r1", "serveur", "post")],
    );
    verifier_plan(&suppression, &reste, &["r1"]);
    // un create qui échoue : pas de post_modification, l'erreur remonte
    let mut g = Faux::nouveau("b", &["r2"]);
    g.capacites = f.capacites;
    let g = Arc::new(g);
    g.regler(Some(Defaillance::Exception));
    enregistrer(&m, "lien-ext-p", &g);
    let e3 = etat_initial(donnees(&[("lien", "l1", 1400)]));
    let erreur = echec(calculer(&m, &e3, vec![creer("lien", "l1")]).await);
    assert!(
        matches!(erreur, ErreurService::RappelEchoue { .. }),
        "{erreur:?}"
    );
    assert_eq!(g.journal(), vec!["pre:Creation", "creer"]);
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r09_point_sans_rappel_refuse() {
    let m = monde();
    let f = faux("a", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    // le rappel signale lui-même qu'il n'a rien d'enregistré : la transaction est refusée
    f.regler(Some(Defaillance::Absent));
    let e = echec(calculer(&m, &etat, vec![creer("vpn", "v1")]).await);
    assert!(
        matches!(&e, ErreurService::RappelEchoue { point, raison }
            if point == "vpn-ext-p" && raison.contains("aucun rappel")),
        "{e:?}"
    );
    // le rappel est retiré : plus rien n'est appelé et la transaction est refusée
    f.regler(None);
    ok(m.registre.retirer_rappel_externe("vpn-ext-p"), "retrait");
    assert!(m.registre.obtenir_rappel_externe("vpn-ext-p").is_none());
    let appels = f.appels();
    let e = echec(calculer(&m, &etat, vec![creer("vpn", "v1")]).await);
    assert!(
        matches!(&e, ErreurService::PointServiceInconnu { .. })
            || matches!(&e, ErreurService::RappelEchoue { raison, .. } if raison.contains("aucun rappel")),
        "{e:?}"
    );
    assert_eq!(f.appels(), appels, "le rappel retiré n'est plus appelé");
    // rien n'a été conservé : l'état de départ est intact et un nouveau rappel fonctionne
    let g = faux("n", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &g);
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "création",
    );
    assert_eq!(plan.equipements_touches(), ens(&["r1"]));
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r10_rappel_en_erreur_abandonne_toute_la_transaction() {
    let m = monde();
    let bon = faux("a", &["r1"]);
    let mauvais = faux("b", &["r2"]);
    enregistrer(&m, "vpn-ext-p", &bon);
    enregistrer(&m, "lien-ext-p", &mauvais);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400), ("lien", "l1", 1500)]));
    let cas = [
        (Defaillance::Exception, "ValueError"),
        (Defaillance::Absent, "aucun rappel"),
        (Defaillance::Delai, "délai dépassé"),
        (Defaillance::VmMorte, "vm-test"),
    ];
    for (defaillance, texte) in cas {
        mauvais.regler(Some(defaillance));
        // deux services dans la même transaction : l'échec de l'un abandonne tout
        let e = echec(calculer(&m, &etat, vec![creer("vpn", "v1"), creer("lien", "l1")]).await);
        match &e {
            ErreurService::RappelEchoue { point, raison } => {
                assert_eq!(point, "lien-ext-p", "l'erreur nomme le point de service");
                assert!(raison.contains(texte), "{defaillance:?} : {raison}");
            }
            autre => panic!("RappelEchoue attendu, reçu {autre:?}"),
        }
    }
    let exception = echec({
        mauvais.regler(Some(Defaillance::Exception));
        calculer(&m, &etat, vec![creer("lien", "l1")]).await
    });
    assert!(
        matches!(&exception, ErreurService::RappelEchoue { raison, .. }
            if raison.contains("ValueError") && raison.contains("mauvaise valeur")),
        "classe et message dans l'erreur : {exception:?}"
    );
    // la panne levée, la même transaction passe
    mauvais.regler(None);
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1"), creer("lien", "l1")]).await,
        "après la panne",
    );
    assert_eq!(plan.equipements_touches(), ens(&["r1", "r2"]));
}

// exigence: BRIEF-PROD-1, BRIEF-SIG-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r11_erreur_apres_ecritures_partielles_rien_n_est_garde() {
    let m = monde();
    let mut f = Faux::nouveau("a", &["r1", "r2"]);
    f.fantomes = vec![
        ecriture("r2", "hote", "fantome"),
        ecriture("r3", "serveur", "fantome"),
    ];
    let f = Arc::new(f);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    f.apres_ecritures.store(true, Ordering::SeqCst);
    f.regler(Some(Defaillance::Exception));
    let e = echec(calculer(&m, &etat, vec![creer("vpn", "v1")]).await);
    assert!(matches!(e, ErreurService::RappelEchoue { .. }), "{e:?}");
    assert_eq!(f.appels(), 1);
    // l'état d'entrée n'a pas bougé (configs et mémoire)
    assert_eq!(etat.configs, configs(&depart()));
    assert!(etat.memoire == MemoireService::nouvelle());
    // le rappel réussit ensuite : le plan ne contient aucune trace des écritures de l'échec
    f.regler(None);
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "nouvel essai",
    );
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1", "r2"]);
    assert_eq!(
        modifs(&plan, &id("vpn", "v1")),
        paires(&[
            ("r1", "mtu"),
            ("r1", "description"),
            ("r2", "mtu"),
            ("r2", "description")
        ])
    );
}

// exigence: BRIEF-PROD-1, BRIEF-TEST-6
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r12_delai_depasse_abandonne_et_les_autres_avancent() {
    let m = monde();
    let mut lent = Faux::nouveau("lent", &[]);
    lent.latence = Duration::from_millis(1500);
    let lent = Arc::new(lent);
    lent.regler(Some(Defaillance::Delai));
    let rapide = faux("rapide", &["r2"]);
    enregistrer(&m, "vpn-ext-p", &lent);
    enregistrer(&m, "lien-ext-p", &rapide);
    let e_lent = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let e_rapide = etat_initial(donnees(&[("lien", "l1", 1500)]));
    let tache = {
        let (m2, e2) = (Arc::clone(&m), e_lent.clone());
        tokio::spawn(async move { calculer(&m2, &e2, vec![creer("vpn", "v1")]).await })
    };
    attendre_que(|| lent.appels() == 1).await;
    // pendant l'attente du premier, une autre transaction sur un autre équipement avance
    let plan = ok(
        calculer(&m, &e_rapide, vec![creer("lien", "l1")]).await,
        "transaction rapide",
    );
    assert!(
        !lent.termine.load(Ordering::SeqCst),
        "l'autre transaction ne doit pas attendre le rappel en retard"
    );
    assert_eq!(plan.equipements_touches(), ens(&["r2"]));
    // le rappel en retard abandonne sa transaction, avec le délai dans l'erreur
    let resultat = ok(tache.await, "tâche lente");
    let e = echec(resultat);
    assert!(
        matches!(&e, ErreurService::RappelEchoue { point, raison }
            if point == "vpn-ext-p" && raison.contains("délai dépassé")),
        "{e:?}"
    );
}

// exigence: BRIEF-SIG-1, NSO-SERVICE-CREATE-04
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r13_previsualisation_egale_application() {
    let m = monde();
    let f = faux("a", &["r1", "r2"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    // dry-run : le rappel s'exécute et le plan est rendu, mais rien n'est appliqué ni conservé
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "dry-run",
    );
    assert_eq!(f.appels(), 1);
    assert!(!plan.est_vide());
    let texte = ok(
        previsualiser(
            &plan,
            None,
            FormatPrevisualisation::Diff,
            &OptionsPrevisualisation::default(),
        ),
        "prévisualisation",
    );
    assert!(texte.contains("mtu") && texte.contains("1400"), "{texte}");
    assert_eq!(etat.configs, configs(&depart()), "rien n'est appliqué");
    assert!(
        etat.memoire == MemoireService::nouvelle(),
        "rien n'est conservé"
    );
    // l'application qui suit envoie exactement le plan annoncé
    let reel = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1")]).await,
        "application",
    );
    assert_eq!(f.appels(), 2);
    assert_eq!(reel.cibles(), plan.cibles());
    assert!(reel.memoire_apres() == plan.memoire_apres());
    let texte_reel = ok(
        previsualiser(
            &reel,
            None,
            FormatPrevisualisation::Diff,
            &OptionsPrevisualisation::default(),
        ),
        "texte réel",
    );
    assert_eq!(texte_reel, texte);
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    verifier_plan(&reel, &attendu, &["r1", "r2"]);
}

// exigence: BRIEF-SIG-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r14_bac_a_sable_sans_equipement() {
    let m = monde();
    let f = faux("a", &["r1", "r2"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let eq = schema_eq();
    let mut bac = BacASable::avec_schema_donnees(Arc::clone(&m.registre), schema_svc());
    for equipement in ["r1", "r2"] {
        // l'arbre doit être bâti sur le schéma fourni au bac
        let config = decoder(
            &eq,
            &format!(
                "<conf xmlns=\"{NS_EQ}\"><description>base</description><vitesse>100</vitesse></conf>"
            ),
        );
        ok(
            bac.ajouter_equipement(equipement, "profil-wp616t", Arc::clone(&eq), config),
            "équipement virtuel",
        );
    }
    bac.charger_donnees(donnees(&[("vpn", "v1", 1400)]));
    // le bac tourne dans une tâche : le rappel externe est attendu comme en production
    let (bac, resultat) = ok(
        tokio::spawn(async move {
            let r = bac.executer(&[creer("vpn", "v1")]);
            (bac, r.map(|r| r.plan.equipements_touches()))
        })
        .await,
        "tâche du bac",
    );
    assert_eq!(ok(resultat, "exécution"), ens(&["r1", "r2"]));
    assert_eq!(f.appels(), 1);
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "a"),
        ],
    );
    for equipement in ["r1", "r2"] {
        let voulu = arbre_eq(present(attendu.get(equipement), "attendu"));
        assert!(
            bac.config(equipement) == Some(&voulu),
            "config de {equipement}"
        );
    }
    assert!(bac.memoire().contient(&id("vpn", "v1")));
}

// exigence: BRIEF-PERF-5
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r15_recalcul_partiel_trois_instances_sur_cinq_cents() {
    let m = monde();
    let mut partage = Faux::nouveau("p", &["r1", "r2", "r3"]);
    partage.source_mtu = Some(format!("/{MOD_SVC}:globaux/valeur"));
    partage.dependances = vec!["/globaux/valeur".to_owned()];
    let partage = Arc::new(partage);
    let mut prive = Faux::nouveau("q", &[]);
    prive.extras = vec![ecriture("r4", "hote", "commun")];
    prive.dependances = vec!["/reserve/note".to_owned()];
    let prive = Arc::new(prive);
    enregistrer(&m, "partage-ext-p", &partage);
    enregistrer(&m, "prive-ext-p", &prive);
    // 3 instances `partage` et 497 instances `prive`
    let noms_prives: Vec<String> = (0..497).map(|i| format!("q{i:03}")).collect();
    let mut elements: Vec<(&str, &str, u32)> = vec![
        ("partage", "p1", 1),
        ("partage", "p2", 1),
        ("partage", "p3", 1),
    ];
    elements.extend(noms_prives.iter().map(|n| ("prive", n.as_str(), 1)));
    let avant = donnees_avec(&elements, Some(10));
    let e0 = etat_initial(avant.clone());
    let operations: Vec<OperationService> = elements.iter().map(|(l, n, _)| creer(l, n)).collect();
    let creation = ok(
        calculer(&m, &e0, operations).await,
        "création des 500 instances",
    );
    assert_eq!(creation.memoire_apres().instances().len(), 500);
    assert_eq!((partage.appels(), prive.appels()), (3, 497));
    let e1 = suivant(&e0, avant.clone(), &creation);
    // index de recalcul : les dépendances viennent du rappel enregistré pour chaque point
    let mut moteur = MoteurRecalcul::nouveau();
    for (liste, nom, _) in &elements {
        let dependances = match ok(m.registre.obtenir(point_de(liste)), "point") {
            Implementation::Rappel(r) => r.dependances(),
            autre => panic!("rappel attendu, reçu {autre:?}"),
        };
        moteur.indexer(&id(liste, nom), &dependances);
    }
    // le paramètre partagé change : seules les 3 instances qui le lisent sont réévaluées
    let apres = donnees_avec(&elements, Some(20));
    let difference = ok(diff(&avant, &apres), "différence");
    let touchees = moteur.instances_touchees(&difference, &e1.memoire);
    assert_eq!(
        touchees,
        [
            id("partage", "p1"),
            id("partage", "p2"),
            id("partage", "p3")
        ]
        .into_iter()
        .collect::<BTreeSet<_>>()
    );
    let moteur = Arc::new(moteur);
    let plan = {
        let (m2, mo, e2, d2) = (
            Arc::clone(&m),
            Arc::clone(&moteur),
            e1.clone(),
            apres.clone(),
        );
        match tokio::spawn(async move {
            mo.recalculer(
                &m2.cycle,
                &EntreeCycle {
                    donnees: &d2,
                    configs: &e2.configs,
                    memoire: &e2.memoire,
                    operations: &[],
                },
                &difference,
            )
        })
        .await
        {
            Ok(r) => ok(r, "recalcul"),
            Err(e) => panic!("tâche de recalcul : {e}"),
        }
    };
    assert_eq!(partage.appels(), 6, "create rappelé pour les 3 instances");
    assert_eq!(prive.appels(), 497, "aucune des 497 autres n'est rappelée");
    assert_eq!(plan.operations().len(), 3);
    assert_eq!(plan.equipements_touches(), ens(&["r1", "r2", "r3"]));
    for equipement in ["r1", "r2", "r3"] {
        let cible = present(plan.cibles().get(equipement), "cible");
        assert_eq!(feuille(cible, "mtu").as_deref(), Some("20"), "{equipement}");
    }
}

// exigence: BRIEF-TEST-6, NSO-SERVICE-MAPPING-06
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r16_deux_services_en_parallele() {
    let m = monde();
    let rdv = Rdv::nouveau(2);
    let mut a = Faux::nouveau("a", &["r1"]);
    a.rdv = Some(Arc::clone(&rdv));
    let a = Arc::new(a);
    let mut b = Faux::nouveau("b", &["r2"]);
    b.rdv = Some(Arc::clone(&rdv));
    let b = Arc::new(b);
    enregistrer(&m, "vpn-ext-p", &a);
    enregistrer(&m, "lien-ext-p", &b);
    let ea = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let eb = etat_initial(donnees(&[("lien", "l1", 1500)]));
    let debut = Instant::now();
    let (pa, pb) = tokio::join!(
        calculer(&m, &ea, vec![creer("vpn", "v1")]),
        calculer(&m, &eb, vec![creer("lien", "l1")])
    );
    let (pa, pb) = (ok(pa, "service a"), ok(pb, "service b"));
    // les deux rappels ont été en cours en même temps
    assert!(rdv.rejoint.load(Ordering::SeqCst), "rappels concurrents");
    assert!(debut.elapsed() < Duration::from_secs(7));
    // résultats indépendants, mémoire de chaque instance séparée
    verifier_plan(
        &pa,
        &avec(
            depart(),
            &[("r1", "mtu", "1400"), ("r1", "description", "a")],
        ),
        &["r1"],
    );
    verifier_plan(
        &pb,
        &avec(
            depart(),
            &[("r2", "mtu", "1500"), ("r2", "description", "b")],
        ),
        &["r2"],
    );
    assert_eq!(pa.memoire_apres().instances(), vec![id("vpn", "v1")]);
    assert_eq!(pb.memoire_apres().instances(), vec![id("lien", "l1")]);
    assert_eq!(a.vues()[0].debit.as_deref(), Some("1400"));
    assert_eq!(b.vues()[0].debit.as_deref(), Some("1500"));
}

// exigence: NSO-SERVICE-MAPPING-03, NSO-TEMPLATE-API-03
#[test]
fn r17_template_et_rappel_sur_le_meme_point_refuse() {
    let m = monde();
    let f = faux("a", &["r1"]);
    let deja = |e: &ErreurService, attendu: &str| matches!(e, ErreurService::PointServiceDejaEnregistre { point } if point == attendu);
    // template d'abord : le rappel externe est refusé, le template reste en service
    ok(
        m.registre
            .enregistrer_template(template("gabarits/un", "point-un")),
        "template",
    );
    let rappel: Arc<dyn RappelServiceExterne> = f.clone();
    let e = echec(
        m.registre
            .enregistrer_rappel_externe("point-un", rappel.clone()),
    );
    assert!(deja(&e, "point-un"), "{e:?}");
    assert!(m.registre.obtenir_rappel_externe("point-un").is_none());
    assert!(matches!(
        ok(m.registre.obtenir("point-un"), "point"),
        Implementation::TemplateSeul(t) if t.nom() == "gabarits/un"
    ));
    let e = echec(
        m.registre
            .remplacer_rappel_externe("point-un", rappel.clone()),
    );
    assert!(deja(&e, "point-un"), "{e:?}");
    // rappel externe d'abord : le template est refusé, le rappel reste
    ok(
        m.registre
            .enregistrer_rappel_externe("point-deux", rappel.clone()),
        "externe",
    );
    let e = echec(
        m.registre
            .enregistrer_template(template("gabarits/deux", "point-deux")),
    );
    assert!(deja(&e, "point-deux"), "{e:?}");
    let reste = present(
        m.registre.obtenir_rappel_externe("point-deux"),
        "rappel en service",
    );
    assert!(Arc::ptr_eq(&reste, &rappel));
    // deux rappels externes : le second est refusé, le premier reste
    let autre: Arc<dyn RappelServiceExterne> = faux("b", &["r2"]);
    let e = echec(m.registre.enregistrer_rappel_externe("point-deux", autre));
    assert!(deja(&e, "point-deux"), "{e:?}");
    let reste = present(
        m.registre.obtenir_rappel_externe("point-deux"),
        "premier rappel",
    );
    assert!(Arc::ptr_eq(&reste, &rappel));
    // rappel Rust de J3 puis rappel externe : refusé
    let natif: Arc<dyn RappelService> = Arc::new(RappelNatif {
        appels: AtomicUsize::new(0),
    });
    ok(
        m.registre
            .enregistrer("point-trois", Implementation::Rappel(natif)),
        "rappel Rust",
    );
    let e = echec(m.registre.enregistrer_rappel_externe("point-trois", rappel));
    assert!(deja(&e, "point-trois"), "{e:?}");
    assert!(m.registre.obtenir_rappel_externe("point-trois").is_none());
}

// exigence: BRIEF-PROD-1
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r18_remplacement_du_rappel_au_rechargement() {
    let m = monde();
    let pause = Pause::nouvelle();
    let mut ancien = Faux::nouveau("ancien", &["r1", "r2"]);
    ancien.pause = Some(Arc::clone(&pause));
    let ancien = Arc::new(ancien);
    let nouveau = faux("nouveau", &["r1", "r2"]);
    enregistrer(&m, "vpn-ext-p", &ancien);
    let d1 = donnees(&[("vpn", "v1", 1400)]);
    let e0 = etat_initial(d1.clone());
    // un create en vol, arrêté entre l'écriture de r1 et celle de r2
    let tache = {
        let (m2, e2) = (Arc::clone(&m), e0.clone());
        tokio::spawn(async move { calculer(&m2, &e2, vec![creer("vpn", "v1")]).await })
    };
    attendre_que(|| pause.entre.load(Ordering::SeqCst)).await;
    let remplacant: Arc<dyn RappelServiceExterne> = nouveau.clone();
    ok(
        m.registre
            .remplacer_rappel_externe("vpn-ext-p", remplacant.clone()),
        "remplacement",
    );
    pause.libere.store(true, Ordering::SeqCst);
    // le create en vol finit avec l'ancien rappel, jamais d'état mélangé
    let plan = ok(ok(tache.await, "tâche"), "create en vol");
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "ancien"),
            ("r2", "mtu", "1400"),
            ("r2", "description", "ancien"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1", "r2"]);
    assert_eq!((ancien.appels(), nouveau.appels()), (1, 0));
    // le suivant utilise le nouveau
    let e1 = suivant(&e0, d1, &plan);
    let e1b = Etat {
        donnees: donnees(&[("vpn", "v1", 1500)]),
        ..e1
    };
    let suite = ok(
        calculer(&m, &e1b, vec![modifier("vpn", "v1")]).await,
        "suivant",
    );
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1500"),
            ("r1", "description", "nouveau"),
            ("r2", "mtu", "1500"),
            ("r2", "description", "nouveau"),
        ],
    );
    verifier_plan(&suite, &attendu, &["r1", "r2"]);
    assert_eq!((ancien.appels(), nouveau.appels()), (1, 1));
    let en_service = present(m.registre.obtenir_rappel_externe("vpn-ext-p"), "rappel");
    assert!(Arc::ptr_eq(&en_service, &remplacant));
    // retirer puis enregistrer reste possible (hors rechargement)
    ok(m.registre.retirer_rappel_externe("vpn-ext-p"), "retrait");
    assert!(m.registre.obtenir_rappel_externe("vpn-ext-p").is_none());
    enregistrer(&m, "vpn-ext-p", &ancien);
    assert!(m.registre.obtenir_rappel_externe("vpn-ext-p").is_some());
}

// exigence: NSO-SERVICE-MAPPING-06, NSO-SERVICE-MAPPING-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r19_rappel_externe_et_rappel_rust_coexistent() {
    let m = monde();
    let externe = faux("a", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &externe);
    let natif = Arc::new(RappelNatif {
        appels: AtomicUsize::new(0),
    });
    let rappel: Arc<dyn RappelService> = natif.clone();
    ok(
        m.registre
            .enregistrer("natif-p", Implementation::Rappel(rappel)),
        "rappel Rust",
    );
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400), ("natif", "n1", 1)]));
    // les deux points dans la même transaction : un seul plan
    let plan = ok(
        calculer(&m, &etat, vec![creer("vpn", "v1"), creer("natif", "n1")]).await,
        "création",
    );
    assert_eq!(externe.appels(), 1);
    assert_eq!(natif.appels.load(Ordering::SeqCst), 1);
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "1400"),
            ("r1", "description", "a"),
            ("r3", "serveur", "natif"),
        ],
    );
    verifier_plan(&plan, &attendu, &["r1", "r3"]);
    assert_eq!(
        plan.memoire_apres().instances(),
        vec![id("natif", "n1"), id("vpn", "v1")]
    );
}

// exigence: NSO-SERVICE-MAPPING-08, NSO-SERVICE-REDEPLOY-11, NSO-SERVICE-FASTMAP-03
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn r20_rappel_appele_plusieurs_fois_meme_resultat() {
    let m = monde();
    let f = faux("a", &["r1", "r2"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let d = donnees(&[("vpn", "v1", 1400)]);
    let e0 = etat_initial(d.clone());
    let creation = ok(
        calculer(&m, &e0, vec![creer("vpn", "v1")]).await,
        "création",
    );
    let e1 = suivant(&e0, d, &creation);
    let v1 = id("vpn", "v1");
    // re-deploy et modification sans changement : mêmes paramètres, même résultat
    let a = ok(redeployer_instance(&m, &e1, &v1).await, "re-deploy");
    let b = ok(
        calculer(&m, &e1, vec![modifier("vpn", "v1")]).await,
        "modification",
    );
    let c = ok(redeployer_instance(&m, &e1, &v1).await, "re-deploy 2");
    assert_eq!(f.appels(), 4);
    for plan in [&a, &b, &c] {
        assert!(plan.est_vide());
        // aucun effet de bord côté M7 : la mémoire de l'instance est celle d'avant
        assert_eq!(plan.memoire_apres().instances(), e1.memoire.instances());
        assert_eq!(
            ok(plan.memoire_apres().modifications(&v1), "après"),
            ok(e1.memoire.modifications(&v1), "avant")
        );
    }
    // le rappel a reçu la même demande à chaque appel
    let vues = f.vues();
    assert_eq!(vues.len(), 4);
    for vue in &vues[1..] {
        assert_eq!(vue.chemin_service, vues[0].chemin_service);
        assert_eq!(vue.debit, vues[0].debit);
        assert_eq!(vue.proprietes, vues[0].proprietes);
        assert_eq!(vue.mtu_au_depart, None, "toujours une page blanche");
    }
}

// exigence: NSO-SERVICE-MAPPING-06, BRIEF-PROD-1
#[tokio::test(flavor = "current_thread")]
async fn r21_runtime_non_multifil_refuse_proprement() {
    let m = monde();
    let f = faux("a", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    // appel direct, sur un runtime à un seul fil : erreur nette, ni panique ni blocage
    let e = echec(m.cycle.calculer(&EntreeCycle {
        donnees: &etat.donnees,
        configs: &etat.configs,
        memoire: &etat.memoire,
        operations: &[creer("vpn", "v1")],
    }));
    assert!(
        matches!(&e, ErreurService::RappelEchoue { point, raison }
            if point == "vpn-ext-p" && raison.contains("multi-fils")),
        "{e:?}"
    );
    assert_eq!(f.appels(), 0, "le rappel n'a pas été lancé");
}

// exigence: NSO-SERVICE-MAPPING-06, BRIEF-PROD-1
#[test]
fn r22_sans_runtime_refuse_proprement() {
    let m = monde();
    let f = faux("a", &["r1"]);
    enregistrer(&m, "vpn-ext-p", &f);
    let etat = etat_initial(donnees(&[("vpn", "v1", 1400)]));
    let e = echec(m.cycle.calculer(&EntreeCycle {
        donnees: &etat.donnees,
        configs: &etat.configs,
        memoire: &etat.memoire,
        operations: &[creer("vpn", "v1")],
    }));
    assert!(
        matches!(&e, ErreurService::RappelEchoue { point, raison }
            if point == "vpn-ext-p" && raison.contains("aucun runtime")),
        "{e:?}"
    );
    assert_eq!(f.appels(), 0);
}

// Cas d'exemple des trois propriétés de `prop_servicepoint.rs` (la ligne `done_when` de WP616T cherche ces
// noms dans ce fichier ; les propriétés complètes, avec écritures tirées au hasard, sont dans l'autre).

/// Montage commun : un faux rappel qui écrit sur trois équipements, dont une feuille partagée.
fn montage_exemple() -> (Arc<Monde>, Arc<Faux>, Etat) {
    let m = monde();
    let mut f = Faux::nouveau("a", &["r1", "r2", "r3"]);
    f.extras = vec![ecriture("r3", "hote", "x"), ecriture("r1", "serveur", "y")];
    let f = Arc::new(f);
    enregistrer(&m, "vpn-ext-p", &f);
    (m, f, etat_initial(donnees(&[("vpn", "v1", 7)])))
}

// exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-REFCOUNT-03, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p01_creer_puis_supprimer_est_l_identite() {
    let (m, _f, avant) = montage_exemple();
    let creation = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1")]).await,
        "création",
    );
    let cree = suivant(&avant, donnees(&[("vpn", "v1", 7)]), &creation);
    let suppression = ok(
        calculer(&m, &cree, vec![supprimer("vpn", "v1")]).await,
        "suppression",
    );
    let fin = suivant(&cree, donnees(&[]), &suppression);
    assert_eq!(fin.configs, avant.configs);
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p02_plan_annonce_egal_ecritures_envoyees() {
    let (m, _f, avant) = montage_exemple();
    let annonce = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1")]).await,
        "dry-run",
    );
    let reel = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1")]).await,
        "application",
    );
    assert_eq!(annonce.cibles(), reel.cibles());
    let attendu = avec(
        depart(),
        &[
            ("r1", "mtu", "7"),
            ("r1", "description", "a"),
            ("r1", "serveur", "y"),
            ("r2", "mtu", "7"),
            ("r2", "description", "a"),
            ("r3", "mtu", "7"),
            ("r3", "description", "a"),
            ("r3", "hote", "x"),
        ],
    );
    verifier_plan(&reel, &attendu, &["r1", "r2", "r3"]);
}

// exigence: NSO-SERVICE-FASTMAP-03, NSO-SERVICE-CREATE-02, BRIEF-TEST-2
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn p03_create_est_idempotent() {
    let (m, _f, avant) = montage_exemple();
    let premier = ok(
        calculer(&m, &avant, vec![creer("vpn", "v1")]).await,
        "premier create",
    );
    let cree = suivant(&avant, donnees(&[("vpn", "v1", 7)]), &premier);
    let second = ok(
        calculer(&m, &cree, vec![modifier("vpn", "v1")]).await,
        "second create",
    );
    assert!(second.est_vide());
}
