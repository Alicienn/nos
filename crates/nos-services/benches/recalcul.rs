//! Mesures du moteur de recalcul sur un monde en mémoire, sans connexion réseau.

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

use criterion::{BenchmarkId, Criterion, criterion_group, criterion_main};
use nos_data::arbre::ArbreDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_data::diff::diff;
use nos_data::valeur::Valeur;
use nos_services::cycle::{CycleServices, EntreeCycle};
use nos_services::memoire::{EtatEquipements, IdInstance, MemoireService};
use nos_services::recalcul::MoteurRecalcul;
use nos_services::servicepoint::{Implementation, RappelService, RegistreServicePoint};
use nos_services::template::OperationTemplate;
use nos_services::template::evaluation::EffetEquipement;
use nos_services::template::evaluation::{ContexteTemplate, Effets, FournisseurSchemas};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const FLOTTE: usize = 500;
const LIGNES_PAR_EQUIPEMENT: usize = 200;
const POINT: &str = "bench-vpn";
const YANG_NCS: &str = r#"module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;
  extension servicepoint { argument name; }
}"#;
const YANG_SERVICE: &str = r#"module bench-service {
  yang-version 1.1;
  namespace "urn:bench:service";
  prefix s;
  import tailf-ncs { prefix ncs; }
  list vpn {
    key name;
    ncs:servicepoint "bench-vpn";
    leaf name { type string; }
    container global { leaf as { type uint32; } }
    container other { leaf value { type uint32; } }
  }
}"#;
const YANG_EQUIPMENT: &str = r#"module bench-equipment {
  yang-version 1.1;
  namespace "urn:bench:equipment";
  prefix e;
  container conf {
    list interface { key name; leaf name { type string; } leaf value { type string; } }
  }
}"#;

struct Rappel {
    cibles: BTreeMap<String, Vec<String>>,
}

impl RappelService for Rappel {
    fn creer(
        &self,
        contexte: &ContexteTemplate<'_>,
    ) -> Result<Effets, nos_services::erreurs::ErreurService> {
        let cibles = self
            .cibles
            .get(&contexte.instance().to_string())
            .cloned()
            .unwrap_or_default();
        let nom_instance = contexte.instance().to_string();
        let valeur = nom_instance
            .split("name='")
            .nth(1)
            .and_then(|suite| suite.split('\'').next())
            .unwrap_or("vpn")
            .to_owned();
        let effets = cibles
            .into_iter()
            .map(|equipement| EffetEquipement {
                equipement,
                chemin: nos_data::chemin::CheminDonnees::analyser(
                    "/bench-equipment:conf/interface[name='if-000']/value",
                )
                .unwrap_or_else(|erreur| panic!("chemin d'effet invalide : {erreur}")),
                operation: OperationTemplate::Fusion,
                valeur: Some(Valeur::Chaine(valeur.clone())),
                insertion: None,
            })
            .collect();
        Ok(Effets::nouveau(effets))
    }

    fn dependances(&self) -> Vec<String> {
        vec!["/bench-service:global/as".to_owned()]
    }
}

struct Fournisseur {
    schema: Arc<ContexteYang>,
    noms: Vec<String>,
}

impl FournisseurSchemas for Fournisseur {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.noms
            .iter()
            .any(|nom| nom == equipement)
            .then(|| Arc::clone(&self.schema))
    }

    fn profil(&self, equipement: &str) -> Option<String> {
        self.noms
            .iter()
            .any(|nom| nom == equipement)
            .then(|| "bench".to_owned())
    }

    fn equipements(&self) -> Vec<String> {
        self.noms.clone()
    }
}

fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
    let mut constructeur = ConstructeurContexte::nouveau();
    for module in modules {
        constructeur = constructeur
            .ajouter_module_texte(module, FormatSource::Yang)
            .unwrap_or_else(|erreur| panic!("module YANG invalide : {erreur}"));
    }
    Arc::new(
        constructeur
            .compiler()
            .unwrap_or_else(|erreur| panic!("schéma invalide : {erreur}")),
    )
}

fn decoder(schema: &Arc<ContexteYang>, xml: &str) -> ArbreDonnees {
    decoder_xml(schema, xml.as_bytes(), &OptionsDecodage::default())
        .unwrap_or_else(|erreur| panic!("données XML invalides : {erreur}"))
}

struct Monde {
    moteur: MoteurRecalcul,
    cycle: CycleServices,
    donnees_apres: ArbreDonnees,
    configs: EtatEquipements,
    memoire: MemoireService,
    difference: nos_data::diff::Difference,
    operations: Vec<nos_services::cycle::OperationService>,
}

fn monde(nombre: usize, equipes: usize, change_cinq: bool, creation: bool) -> Monde {
    let schema_service = compiler(&[YANG_NCS, YANG_SERVICE]);
    let schema_equipement = compiler(&[YANG_EQUIPMENT]);
    let noms: Vec<String> = (0..equipes).map(|n| format!("r{n:03}")).collect();
    let fournisseur: Arc<dyn FournisseurSchemas> = Arc::new(Fournisseur {
        schema: Arc::clone(&schema_equipement),
        noms: noms.clone(),
    });
    let registre = Arc::new(RegistreServicePoint::nouveau());
    let cibles = if change_cinq {
        (0..nombre)
            .map(|n| {
                (
                    format!("/bench-service:vpn[name='vpn-{n:05}']"),
                    vec![format!("r{:03}", n % equipes)],
                )
            })
            .collect()
    } else {
        BTreeMap::from([(
            "/bench-service:vpn[name='vpn-00000']".to_owned(),
            (0..equipes).map(|n| format!("r{n:03}")).collect(),
        )])
    };
    registre
        .enregistrer(POINT, Implementation::Rappel(Arc::new(Rappel { cibles })))
        .unwrap_or_else(|erreur| panic!("point de service invalide : {erreur}"));
    let cycle = CycleServices::nouveau(registre, fournisseur);

    let mut xml_avant = String::new();
    let mut xml_apres = String::new();
    for n in 0..nombre {
        let contenu = if !change_cinq || n < 5 {
            "<global><as>64512</as></global>"
        } else {
            "<other><value>1</value></other>"
        };
        let valeur_apres = if !change_cinq || n < 5 {
            "<global><as>64513</as></global>"
        } else {
            "<other><value>1</value></other>"
        };
        xml_avant.push_str(&format!(
            "<vpn xmlns=\"urn:bench:service\"><name>vpn-{n:05}</name>{contenu}</vpn>"
        ));
        xml_apres.push_str(&format!(
            "<vpn xmlns=\"urn:bench:service\"><name>vpn-{n:05}</name>{valeur_apres}</vpn>"
        ));
    }
    let donnees_avant = decoder(&schema_service, &xml_avant);
    let donnees_apres = decoder(&schema_service, &xml_apres);
    let difference = diff(&donnees_avant, &donnees_apres)
        .unwrap_or_else(|erreur| panic!("différence invalide : {erreur}"));

    let mut configs = BTreeMap::new();
    for nom in noms {
        let mut xml = String::from("<conf xmlns=\"urn:bench:equipment\">");
        for ligne in 0..LIGNES_PAR_EQUIPEMENT {
            xml.push_str(&format!(
                "<interface><name>if-{ligne:03}</name><value>{nom}-{ligne:03}</value></interface>"
            ));
        }
        xml.push_str("</conf>");
        configs.insert(nom, decoder(&schema_equipement, &xml));
    }

    let mut moteur = MoteurRecalcul::nouveau();
    let mut memoire = MemoireService::nouvelle();
    let mut operations = Vec::new();
    for n in 0..nombre {
        let texte = format!("/bench-service:vpn[name='vpn-{n:05}']");
        let chemin = nos_data::chemin::CheminDonnees::analyser(&texte)
            .unwrap_or_else(|erreur| panic!("instance invalide : {erreur}"));
        let instance = IdInstance::depuis_chemin(&chemin);
        let dependance = if !change_cinq || n < 5 {
            vec!["/bench-service:vpn/global/as".to_owned()]
        } else {
            vec!["/bench-service:vpn/other/value".to_owned()]
        };
        moteur.indexer(&instance, &dependance);
        if creation {
            operations.push(nos_services::cycle::OperationService::Creer {
                instance,
                point: POINT.to_owned(),
            });
            continue;
        }
        let mut memoire_configs = EtatEquipements::new();
        memoire
            .enregistrer(
                &instance,
                &mut memoire_configs,
                &Effets::nouveau(Vec::new()),
            )
            .unwrap_or_else(|erreur| panic!("mémoire invalide : {erreur}"));
    }
    Monde {
        moteur,
        cycle,
        donnees_apres,
        configs,
        memoire,
        difference,
        operations,
    }
}

fn benchmarks(c: &mut Criterion) {
    let mut groupe = c.benchmark_group("recalcul");
    let creation = monde(1, FLOTTE, false, true);
    let plan_creation = creation
        .moteur
        .recalculer(
            &creation.cycle,
            &EntreeCycle {
                donnees: &creation.donnees_apres,
                configs: &creation.configs,
                memoire: &creation.memoire,
                operations: &creation.operations,
            },
            &creation.difference,
        )
        .unwrap_or_else(|erreur| panic!("recalcul échoué : {erreur}"));
    assert!(!plan_creation.est_vide());
    groupe.bench_function("creation_500", |b| {
        b.iter(|| {
            let plan = creation.moteur.recalculer(
                &creation.cycle,
                &EntreeCycle {
                    donnees: &creation.donnees_apres,
                    configs: &creation.configs,
                    memoire: &creation.memoire,
                    operations: &creation.operations,
                },
                black_box(&creation.difference),
            );
            black_box(plan.unwrap_or_else(|erreur| panic!("recalcul échoué : {erreur}")));
        });
    });

    let modification = monde(FLOTTE, FLOTTE, true, false);
    let touchees = modification
        .moteur
        .instances_touchees(&modification.difference, &modification.memoire);
    assert_eq!(touchees.len(), 5);
    let plan_modification = modification
        .moteur
        .recalculer(
            &modification.cycle,
            &EntreeCycle {
                donnees: &modification.donnees_apres,
                configs: &modification.configs,
                memoire: &modification.memoire,
                operations: &modification.operations,
            },
            &modification.difference,
        )
        .unwrap_or_else(|erreur| panic!("recalcul échoué : {erreur}"));
    assert!(!plan_modification.est_vide());
    groupe.bench_function("modification_5_sur_500", |b| {
        b.iter(|| {
            let plan = modification.moteur.recalculer(
                &modification.cycle,
                &EntreeCycle {
                    donnees: &modification.donnees_apres,
                    configs: &modification.configs,
                    memoire: &modification.memoire,
                    operations: &modification.operations,
                },
                black_box(&modification.difference),
            );
            black_box(plan.unwrap_or_else(|erreur| panic!("recalcul échoué : {erreur}")));
        });
    });

    for nombre in [100, 1_000, 5_000] {
        let echelle = monde(nombre, 1, true, false);
        groupe.bench_with_input(
            BenchmarkId::new("instances_touchees", nombre),
            &echelle,
            |b, monde| {
                b.iter(|| {
                    black_box(
                        monde
                            .moteur
                            .instances_touchees(black_box(&monde.difference), &monde.memoire),
                    )
                });
            },
        );
    }
    groupe.finish();
}

criterion_group!(recalcul, benchmarks);
criterion_main!(recalcul);
