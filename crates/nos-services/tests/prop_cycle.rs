//! Propriétés (WP316T) du calcul du cycle de vie d'un service : `CycleServices::calculer`, sans réseau,
//! sans magasin, sans simulateur. Une instance `vpn` pose une interface par équipement ; la config
//! réseau de départ est tirée au hasard (1 à 4 équipements).
//!
//! Le module `tailf-ncs` ci-dessous est une écriture minimale inventée (il ne définit que l'extension
//! `servicepoint`) ; aucun modèle de Cisco n'est lu ni versionné.
//!
//! Ces propriétés dépendent de WP316 (corps du cycle), de WP315 (mémoire), de WP313 / WP314 (templates),
//! de WP319 (registre) et de WP310 (`point_de_service`) : elles échouent tant qu'un de ces corps est en
//! `unimplemented!`.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_services::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use nos_services::erreurs::ErreurService;
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::servicepoint::{Implementation, RegistreServicePoint};
use nos_services::template::Template;
use nos_services::template::evaluation::FournisseurSchemas;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use proptest::prelude::*;

const NS: &str = "urn:nos:wp316t";
const NS_SVC: &str = "urn:nos:wp316t:svc";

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
}
"#;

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

/// Interfaces possibles d'une instance : les deux premières préexistent dans la config de départ.
const INTERFACES: [&str; 4] = ["eth0", "eth1", "svc1", "svc2"];
const DESCRIPTIONS: [&str; 3] = ["ancienne", "fibre", "x"];
const MTUS: [u32; 2] = [1500, 9000];
const DESC_SERVICE: [&str; 3] = ["ancienne", "vpn-a", "d2"];

// ---------------------------------------------------------------------------------------
// Aides (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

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

fn decoder(schema: &Arc<ContexteYang>, xml: &str) -> ArbreDonnees {
    if xml.is_empty() {
        return ArbreDonnees::nouveau(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &OptionsDecodage::default()),
        "décodage",
    )
}

struct SchemasTest {
    schema: Arc<ContexteYang>,
    noms: Vec<String>,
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
            .then(|| "p-test".to_owned())
    }

    fn equipements(&self) -> Vec<String> {
        self.noms.clone()
    }
}

/// Config d'un équipement : une entrée par (interface, description, mtu).
fn arbre_conf(schema: &Arc<ContexteYang>, interfaces: &[(String, String, u32)]) -> ArbreDonnees {
    let mut xml = format!("<conf xmlns=\"{NS}\">");
    for (n, d, m) in interfaces {
        xml.push_str(&format!(
            "<interface><nom>{n}</nom><description>{d}</description><mtu>{m}</mtu></interface>"
        ));
    }
    xml.push_str("</conf>");
    decoder(schema, &xml)
}

/// La config réseau tirée au hasard : pour chaque équipement, (description, mtu) de `eth0` et `eth1`.
type Reseau = Vec<[(usize, usize); 2]>;

/// Une instance : description et, par équipement (indice), (interface, mtu).
#[derive(Debug, Clone)]
struct Parametres {
    desc: usize,
    eps: BTreeMap<usize, (usize, u32)>,
}

struct Monde {
    cycle: CycleServices,
    eq: Arc<ContexteYang>,
    svc: Arc<ContexteYang>,
    n: usize,
    reseau: Reseau,
}

fn nom_equipement(i: usize) -> String {
    format!("r{}", i + 1)
}

fn monde(reseau: &Reseau) -> Monde {
    let eq = compiler(&[MODULE_YANG]);
    let noms: Vec<String> = (0..reseau.len()).map(nom_equipement).collect();
    let schemas: Arc<dyn FournisseurSchemas> = Arc::new(SchemasTest {
        schema: Arc::clone(&eq),
        noms,
    });
    let registre = RegistreServicePoint::nouveau();
    let template = ok(Template::analyser("vpn", TEMPLATE_VPN), "template");
    ok(
        registre.enregistrer("vpn-p1", Implementation::TemplateSeul(Arc::new(template))),
        "enregistrement du point",
    );
    Monde {
        cycle: CycleServices::nouveau(Arc::new(registre), schemas),
        eq,
        svc: compiler(&[MODULE_NCS, MODULE_SVC]),
        n: reseau.len(),
        reseau: reseau.clone(),
    }
}

impl Monde {
    /// Configs de départ : eth0 et eth1 de chaque équipement.
    fn configs(&self) -> EtatEquipements {
        (0..self.n)
            .map(|i| {
                let [(d0, m0), (d1, m1)] = self.reseau[i];
                let interfaces = vec![
                    ("eth0".to_owned(), DESCRIPTIONS[d0].to_owned(), MTUS[m0]),
                    ("eth1".to_owned(), DESCRIPTIONS[d1].to_owned(), MTUS[m1]),
                ];
                (nom_equipement(i), arbre_conf(&self.eq, &interfaces))
            })
            .collect()
    }

    /// Terminaisons effectives d'une instance : l'indice tiré est ramené à un équipement du
    /// monde (`% n`) ; `device` est la clé de la liste `ep`, donc la première terminaison
    /// gagne quand deux indices tombent sur le même équipement.
    fn eps(&self, p: &Parametres) -> BTreeMap<usize, (usize, u32)> {
        let mut eps = BTreeMap::new();
        for (appareil, ep) in &p.eps {
            eps.entry(appareil % self.n).or_insert(*ep);
        }
        eps
    }

    /// Vue de données avec ces instances `(nom, paramètres)`.
    fn donnees(&self, instances: &[(&str, &Parametres)]) -> ArbreDonnees {
        let mut xml = String::new();
        for (nom, p) in instances {
            xml.push_str(&format!(
                "<vpn xmlns=\"{NS_SVC}\"><name>{nom}</name><desc>{}</desc>",
                DESC_SERVICE[p.desc]
            ));
            for (appareil, (iface, mtu)) in &self.eps(p) {
                xml.push_str(&format!(
                    "<ep><device>{}</device><iface>{}</iface><mtu>{mtu}</mtu></ep>",
                    nom_equipement(appareil % self.n),
                    INTERFACES[*iface]
                ));
            }
            xml.push_str("</vpn>");
        }
        decoder(&self.svc, &xml)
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

fn id(nom: &str) -> IdInstance {
    IdInstance::depuis_chemin(&ok(
        CheminDonnees::analyser(&format!("/svc-wp316t:vpn[name='{nom}']")),
        "chemin",
    ))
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

/// Les cibles remplacent les copies, comme le fait l'application sur les équipements.
fn avec_cibles(configs: &EtatEquipements, plan: &PlanService) -> EtatEquipements {
    let mut suite = configs.clone();
    for (equipement, cible) in plan.cibles() {
        suite.insert(equipement.clone(), cible.clone());
    }
    suite
}

// ---------------------------------------------------------------------------------------
// Stratégies
// ---------------------------------------------------------------------------------------

fn reseau() -> impl Strategy<Value = Reseau> {
    proptest::collection::vec([(0usize..3, 0usize..2), (0usize..3, 0usize..2)], 1..=4)
}

fn parametres() -> impl Strategy<Value = Parametres> {
    (
        0usize..3,
        proptest::collection::btree_map(0usize..4, (0usize..4, 1u32..=9000), 1..=4),
    )
        .prop_map(|(desc, eps)| Parametres { desc, eps })
}

fn config() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config())]

    // exigence: BRIEF-TEST-2
    // exigence: NSO-SERVICE-DELETE-01
    #[test]
    fn prop_cycle_creer_supprimer_identite(r in reseau(), p in parametres()) {
        let m = monde(&r);
        let depart = m.configs();
        let memoire = MemoireService::nouvelle();
        let creation = ok(
            m.calculer(&m.donnees(&[("v", &p)]), &depart, &memoire, &[creer("v")]),
            "création",
        );
        let apres_creation = avec_cibles(&depart, &creation);
        // la suppression défait tout : configs et mémoire
        let suppression = ok(
            m.calculer(
                &m.donnees(&[]),
                &apres_creation,
                creation.memoire_apres(),
                &[supprimer("v")],
            ),
            "suppression",
        );
        prop_assert_eq!(avec_cibles(&apres_creation, &suppression), depart);
        prop_assert!(suppression.memoire_apres() == &memoire);
    }

    // exigence: BRIEF-TEST-2
    // exigence: NSO-SERVICE-FASTMAP-04
    #[test]
    fn prop_cycle_modifier_equivalent_recreation(
        r in reseau(),
        p1 in parametres(),
        p2 in parametres(),
    ) {
        let m = monde(&r);
        let depart = m.configs();
        let vide = MemoireService::nouvelle();
        let premiere = ok(
            m.calculer(&m.donnees(&[("v", &p1)]), &depart, &vide, &[creer("v")]),
            "création avec P1",
        );
        let apres_p1 = avec_cibles(&depart, &premiere);
        // modifier de P1 à P2
        let donnees_p2 = m.donnees(&[("v", &p2)]);
        let modification = ok(
            m.calculer(&donnees_p2, &apres_p1, premiere.memoire_apres(), &[modifier("v")]),
            "modification",
        );
        // créer directement avec P2
        let directe = ok(
            m.calculer(&donnees_p2, &depart, &vide, &[creer("v")]),
            "création avec P2",
        );
        prop_assert_eq!(
            avec_cibles(&apres_p1, &modification),
            avec_cibles(&depart, &directe)
        );
    }

    // exigence: BRIEF-TEST-2
    // exigence: NSO-SERVICE-FASTMAP-03
    #[test]
    fn prop_cycle_calcul_deterministe(r in reseau(), p1 in parametres(), p2 in parametres()) {
        let m = monde(&r);
        let depart = m.configs();
        let memoire = MemoireService::nouvelle();
        let donnees = m.donnees(&[("va", &p1), ("vb", &p2)]);
        let operations = [creer("vb"), creer("va")];
        let a = ok(m.calculer(&donnees, &depart, &memoire, &operations), "premier calcul");
        let b = ok(m.calculer(&donnees, &depart, &memoire, &operations), "second calcul");
        prop_assert_eq!(a.operations(), b.operations());
        prop_assert_eq!(a.cibles(), b.cibles());
        prop_assert!(a.memoire_apres() == b.memoire_apres());
        prop_assert_eq!(a.memoire_modifiee(), b.memoire_modifiee());
        prop_assert_eq!(a.avertissements(), b.avertissements());
        prop_assert_eq!(a.donnees_instances(), b.donnees_instances());
        prop_assert_eq!(a.differences().len(), b.differences().len());
        for (equipement, difference) in a.differences() {
            let autre = b.differences().get(equipement);
            prop_assert!(autre.is_some_and(|d| d.changements() == difference.changements()));
        }
    }

    // exigence: BRIEF-TEST-2
    // exigence: BRIEF-PERF-5
    #[test]
    fn prop_cycle_equipements_touches_ssi_delta_non_vide(r in reseau(), p in parametres()) {
        let m = monde(&r);
        let depart = m.configs();
        let plan = ok(
            m.calculer(
                &m.donnees(&[("v", &p)]),
                &depart,
                &MemoireService::nouvelle(),
                &[creer("v")],
            ),
            "création",
        );
        // oracle : un équipement est touché si une de ses terminaisons diffère de sa config de départ
        let mut attendus = BTreeSet::new();
        for (appareil, (iface, mtu)) in &m.eps(&p) {
            let i = appareil % m.n;
            let identique = INTERFACES[*iface]
                .strip_prefix("eth")
                .and_then(|s| s.parse::<usize>().ok())
                .is_some_and(|k| {
                    let (d, mt) = m.reseau[i][k];
                    DESCRIPTIONS[d] == DESC_SERVICE[p.desc] && MTUS[mt] == *mtu
                });
            if !identique {
                attendus.insert(nom_equipement(i));
            }
        }
        prop_assert_eq!(plan.equipements_touches(), attendus.clone());
        prop_assert_eq!(plan.est_vide(), attendus.is_empty());
        // exactement les équipements dont la différence nette n'est pas vide
        let avec_difference: BTreeSet<String> = plan
            .differences()
            .iter()
            .filter(|(_, d)| !d.est_vide())
            .map(|(e, _)| e.clone())
            .collect();
        prop_assert_eq!(&avec_difference, &attendus);
        prop_assert_eq!(plan.differences().len(), attendus.len());
        let cibles: BTreeSet<String> = plan.cibles().keys().cloned().collect();
        prop_assert_eq!(cibles, attendus);
    }
}
