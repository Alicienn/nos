//! Propriétés (WP616T) d'un point de service servi par un rappel externe : créer puis supprimer
//! redonne la config de départ, le plan annoncé est ce qui est écrit, `create` est idempotent.
//!
//! Même montage que `servicepoint_python.rs` (faux rappel de test, équipements en mémoire, `calculer`
//! dans une tâche d'un runtime multi-fils : voir l'en-tête de ce fichier). Les chemins de l'accès
//! suivent la forme du contrat WP601 (`/ncs:devices/device{r1}/config/<module>:conf/<feuille>`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::future::Future;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::previsualisation::{
    FormatPrevisualisation, OptionsPrevisualisation, previsualiser,
};
use nos_services::servicepoint::{
    ContexteRappel, ErreurRappelExterne, FuturRappel, RappelServiceExterne, RegistreServicePoint,
    ResultatRappel,
};
use nos_services::template::evaluation::FournisseurSchemas;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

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

/// Modèle de service (inventé) : un point.
const YANG_SVC: &str = r#"module svc-wp616t {
  yang-version 1.1;
  namespace "urn:nos:wp616t:svc";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    ncs:servicepoint "vpn-ext-p";
    leaf name { type string; }
    leaf debit { type uint32; }
  }
}
"#;

/// Les feuilles de `conf`, dans l'ordre du modèle.
const FEUILLES: [&str; 5] = ["mtu", "description", "hote", "serveur", "vitesse"];
const EQUIPEMENTS: [&str; 3] = ["r1", "r2", "r3"];

fn ok<T, E: Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn chemin(texte: &str) -> CheminDonnees {
    ok(CheminDonnees::analyser(texte), "chemin")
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

/// Runtime multi-fils partagé par les cas.
fn runtime() -> &'static tokio::runtime::Runtime {
    static R: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    R.get_or_init(|| {
        ok(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build(),
            "runtime",
        )
    })
}

fn bloquer<F: Future>(futur: F) -> F::Output {
    runtime().block_on(futur)
}

type Valeurs = BTreeMap<String, BTreeMap<&'static str, String>>;

/// (équipement, indice de feuille, valeur).
type Ecriture = (String, usize, String);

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

/// `base` où les écritures s'appliquent, la dernière l'emportant.
fn avec(mut base: Valeurs, ecritures: &[Ecriture]) -> Valeurs {
    for (equipement, indice, valeur) in ecritures {
        base.entry(equipement.clone())
            .or_default()
            .insert(FEUILLES[*indice], valeur.clone());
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

fn feuille(arbre: &ArbreDonnees, nom: &str) -> Option<String> {
    arbre
        .obtenir(&chemin(&format!("/{MOD_EQ}:conf/{nom}")))
        .and_then(|v| v.valeur().map(|x| x.canonique()))
}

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

/// Faux rappel « Python » : fait exactement les écritures données, dans la transaction du service.
struct Faux {
    ecritures: Vec<Ecriture>,
}

impl RappelServiceExterne for Faux {
    fn creer(
        &self,
        contexte: ContexteRappel,
    ) -> FuturRappel<'_, Result<ResultatRappel, ErreurRappelExterne>> {
        Box::pin(async move {
            for (equipement, indice, valeur) in &self.ecritures {
                let chemin = format!(
                    "/ncs:devices/device{{{equipement}}}/config/{MOD_EQ}:conf/{}",
                    FEUILLES[*indice]
                );
                contexte
                    .acces
                    .ecrire(&chemin, valeur)
                    .await
                    .map_err(|e| ErreurRappelExterne::Service(Box::new(e)))?;
            }
            Ok(ResultatRappel::default())
        })
    }
}

struct Monde {
    cycle: CycleServices,
}

/// Monde dont le point `vpn-ext-p` est servi par un faux rappel qui fait ces écritures.
fn monde(ecritures: &[Ecriture]) -> Arc<Monde> {
    let registre = Arc::new(RegistreServicePoint::nouveau());
    let rappel: Arc<dyn RappelServiceExterne> = Arc::new(Faux {
        ecritures: ecritures.to_vec(),
    });
    ok(
        registre.enregistrer_rappel_externe("vpn-ext-p", rappel),
        "enregistrement",
    );
    let schemas: Arc<dyn FournisseurSchemas> = Arc::new(Schemas);
    Arc::new(Monde {
        cycle: CycleServices::nouveau(registre, schemas),
    })
}

fn id() -> IdInstance {
    IdInstance::depuis_chemin(&chemin(&format!("/{MOD_SVC}:vpn[name='v1']")))
}

fn creer() -> OperationService {
    OperationService::Creer {
        instance: id(),
        point: "vpn-ext-p".to_owned(),
    }
}

fn modifier() -> OperationService {
    OperationService::Modifier {
        instance: id(),
        point: "vpn-ext-p".to_owned(),
    }
}

fn supprimer() -> OperationService {
    OperationService::Supprimer { instance: id() }
}

fn donnees(presente: bool) -> ArbreDonnees {
    let xml = if presente {
        format!("<vpn xmlns=\"{NS_SVC}\"><name>v1</name><debit>1</debit></vpn>")
    } else {
        String::new()
    };
    decoder(&schema_svc(), &xml)
}

#[derive(Clone)]
struct Etat {
    donnees: ArbreDonnees,
    configs: EtatEquipements,
    memoire: MemoireService,
}

fn etat_initial() -> Etat {
    Etat {
        donnees: donnees(true),
        configs: configs(&depart()),
        memoire: MemoireService::nouvelle(),
    }
}

/// État après application du plan (le faux équipement reçoit les configs cibles).
fn suivant(etat: &Etat, presente: bool, plan: &PlanService) -> Etat {
    let mut configs = etat.configs.clone();
    for (equipement, cible) in plan.cibles() {
        configs.insert(equipement.clone(), cible.clone());
    }
    Etat {
        donnees: donnees(presente),
        configs,
        memoire: plan.memoire_apres().clone(),
    }
}

/// `calculer` dans une tâche du runtime multi-fils (l'adaptateur attend le rappel par `block_in_place`).
fn calculer(
    m: &Arc<Monde>,
    etat: &Etat,
    operations: Vec<OperationService>,
) -> Result<PlanService, ErreurService> {
    let (m, e) = (Arc::clone(m), etat.clone());
    bloquer(async move {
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
    })
}

/// Config d'un équipement dans l'état (un équipement absent serait un défaut du montage).
fn config_de<'a>(etat: &'a Etat, equipement: &str) -> &'a ArbreDonnees {
    match etat.configs.get(equipement) {
        Some(c) => c,
        None => panic!("équipement {equipement} absent du montage"),
    }
}

/// Suites de 1 à 8 écritures : équipement, feuille (numérique ou texte), valeur.
fn ecritures() -> impl Strategy<Value = Vec<Ecriture>> {
    let une = (0usize..3, 0usize..5, 0u32..5000, "[a-z]{1,6}").prop_map(|(e, f, n, t)| {
        let valeur = if f == 0 || f == 4 { n.to_string() } else { t };
        (EQUIPEMENTS[e].to_owned(), f, valeur)
    });
    prop::collection::vec(une, 1..=8)
}

proptest! {
    #![proptest_config(ProptestConfig { failure_persistence: None, cases: 24, ..ProptestConfig::default() })]

    // exigence: NSO-SERVICE-DELETE-01, NSO-SERVICE-REFCOUNT-03, BRIEF-TEST-2
    #[test]
    fn p01_creer_puis_supprimer_est_l_identite(ecr in ecritures()) {
        let m = monde(&ecr);
        let avant = etat_initial();
        let creation = ok(calculer(&m, &avant, vec![creer()]), "création");
        let cree = suivant(&avant, true, &creation);
        prop_assert!(cree.memoire.contient(&id()));
        let suppression = ok(calculer(&m, &cree, vec![supprimer()]), "suppression");
        let fin = suivant(&cree, false, &suppression);
        prop_assert_eq!(fin.configs, avant.configs);
        prop_assert!(fin.memoire.instances().is_empty());
    }

    // exigence: BRIEF-SIG-1, BRIEF-TEST-2
    #[test]
    fn p02_plan_annonce_egal_ecritures_envoyees(ecr in ecritures()) {
        let m = monde(&ecr);
        let avant = etat_initial();
        // annoncé : dry-run et prévisualisation
        let annonce = ok(calculer(&m, &avant, vec![creer()]), "dry-run");
        let texte = ok(
            previsualiser(&annonce, None, FormatPrevisualisation::Diff, &OptionsPrevisualisation::default()),
            "prévisualisation",
        );
        // reçu : ce que le faux équipement reçoit à l'application
        let reel = ok(calculer(&m, &avant, vec![creer()]), "application");
        prop_assert_eq!(annonce.cibles(), reel.cibles());
        let texte_reel = ok(
            previsualiser(&reel, None, FormatPrevisualisation::Diff, &OptionsPrevisualisation::default()),
            "texte réel",
        );
        prop_assert_eq!(texte, texte_reel);
        // et c'est exactement ce que le rappel a écrit (la dernière écriture l'emporte)
        let voulu = avec(depart(), &ecr);
        let base = depart();
        let mut attendus: BTreeSet<(String, &str, String)> = BTreeSet::new();
        for (equipement, valeurs) in &voulu {
            for f in FEUILLES {
                let apres = valeurs.get(f).cloned();
                if apres != base.get(equipement).and_then(|b| b.get(f)).cloned() {
                    attendus.insert((equipement.clone(), f, apres.unwrap_or_default()));
                }
            }
        }
        let mut recus: BTreeSet<(String, &str, String)> = BTreeSet::new();
        for (equipement, cible) in annonce.cibles() {
            let depart_eq = config_de(&avant, equipement);
            for f in FEUILLES {
                let apres = feuille(cible, f);
                if apres != feuille(depart_eq, f) {
                    recus.insert((equipement.clone(), f, apres.unwrap_or_default()));
                }
            }
        }
        prop_assert_eq!(attendus, recus);
    }

    // exigence: NSO-SERVICE-FASTMAP-03, NSO-SERVICE-CREATE-02, BRIEF-TEST-2
    #[test]
    fn p03_create_est_idempotent(ecr in ecritures()) {
        let m = monde(&ecr);
        let avant = etat_initial();
        let premier = ok(calculer(&m, &avant, vec![creer()]), "premier create");
        let cree = suivant(&avant, true, &premier);
        // mêmes paramètres, deuxième exécution du create : rien à envoyer
        let second = ok(calculer(&m, &cree, vec![modifier()]), "second create");
        prop_assert!(second.est_vide());
        prop_assert_eq!(second.memoire_apres().instances(), cree.memoire.instances());
        let encore = suivant(&cree, true, &second);
        prop_assert_eq!(encore.configs, cree.configs);
    }
}
