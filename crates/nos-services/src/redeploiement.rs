//! Redéploiement et contrôle de synchronisation d'une instance (contrat de WP302, corps de WP317).
//!
//! - [`redeployer`] : `re-deploy` — le plan qui réécrit ce que le service doit produire, vide si rien à
//!   faire (`NSO-SERVICE-REDEPLOY-05`) ;
//! - [`verifier_synchro`] : `deep-check-sync` — compare ce que l'instance a écrit (sa mémoire) à la
//!   config **relue** des équipements.

use crate::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{EtatEquipements, IdInstance, ModificationInstance};

use nos_data::chemin::CheminDonnees;

/// Un écart entre ce que l'instance a écrit et ce qui est sur l'équipement.
///
/// `attendu` / `trouve` : valeur canonique d'une feuille ; `Some("")` pour un nœud sans valeur propre
/// (conteneur de présence, entrée de liste) qui doit exister / qui existe ; `None` pour un nœud qui
/// doit être absent / qui est absent.
///
/// ```
/// use nos_services::redeploiement::EcartService;
///
/// # fn exemple(chemin: nos_data::chemin::CheminDonnees) {
/// let e = EcartService { equipement: "r1".to_owned(), chemin, attendu: Some("9000".to_owned()), trouve: None };
/// assert_eq!(e.equipement, "r1");
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcartService {
    /// Équipement.
    pub equipement: String,
    /// Nœud, relatif à la config de l'équipement.
    pub chemin: CheminDonnees,
    /// Ce que l'instance a écrit.
    pub attendu: Option<String>,
    /// Ce que l'équipement a.
    pub trouve: Option<String>,
}

/// Résultat de `verifier_synchro`.
///
/// ```
/// use nos_services::redeploiement::EtatSynchroService;
///
/// let e = EtatSynchroService::NonSynchronise { ecarts: Vec::new() };
/// assert!(matches!(e, EtatSynchroService::NonSynchronise { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatSynchroService {
    /// Tout ce que l'instance a écrit est sur les équipements.
    Synchronise,
    /// Au moins un écart, triés par (équipement, chemin).
    NonSynchronise {
        /// Les écarts (jamais vide).
        ecarts: Vec<EcartService>,
    },
}

/// Calcule un `re-deploy` : une opération `Modifier` de l'instance, sur les données et les configs de
/// `entree` (`entree.operations` est ignoré et doit être vide). Le point de service est lu dans le
/// schéma de l'instance (`point_de_service`). Rend le plan, vide si rien à faire ; ne change rien.
///
/// # Erreurs
///
/// `InstanceInconnue` (hors mémoire ou hors données), `PointServiceInconnu` (le nœud n'a pas de point
/// de service ou le point n'est pas enregistré), puis celles de `CycleServices::calculer`.
///
/// ```no_run
/// use nos_services::redeploiement::redeployer;
///
/// # fn exemple(c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::EntreeCycle<'_>, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
/// let plan = redeployer(c, e, i)?;
/// println!("{}", plan.est_vide());
/// # Ok(()) }
/// ```
pub fn redeployer(
    cycle: &CycleServices,
    entree: &EntreeCycle<'_>,
    instance: &IdInstance,
) -> Result<PlanService, ErreurService> {
    if !entree.memoire.contient(instance) || entree.donnees.obtenir(&instance.chemin()?).is_none() {
        return Err(ErreurService::InstanceInconnue {
            instance: instance.clone(),
        });
    }
    let chemin = instance.chemin()?;
    let Some(etape) = chemin.etapes().first() else {
        return Err(ErreurService::PointServiceInconnu {
            point: instance.texte().to_owned(),
        });
    };
    let point = etape
        .module
        .as_deref()
        .and_then(|module| {
            entree
                .donnees
                .schema()
                .noeud(&format!("/{module}:{}", etape.nom))
                .ok()
        })
        .and_then(|noeud| noeud.point_de_service())
        .filter(|point| !point.is_empty())
        .ok_or_else(|| ErreurService::PointServiceInconnu {
            point: instance.texte().to_owned(),
        })?;
    let operations = [OperationService::Modifier {
        instance: instance.clone(),
        point,
    }];
    let nouvelle_entree = EntreeCycle {
        donnees: entree.donnees,
        configs: entree.configs,
        memoire: entree.memoire,
        operations: &operations,
    };
    cycle.calculer(&nouvelle_entree)
}

/// `deep-check-sync` : compare ce que l'instance a écrit (`MemoireService::modifications`, vue
/// « comme si seule ») à `reelles`, les configs **relues** des équipements. Un équipement absent de
/// `reelles` est vu vide (un écart par nœud, `trouve: None`). Ne change rien. Pour un contrôle local
/// (sans relecture), passer `entree.configs` comme `reelles`.
///
/// # Erreurs
///
/// `InstanceInconnue`.
///
/// ```no_run
/// use nos_services::redeploiement::{verifier_synchro, EtatSynchroService};
///
/// # fn exemple(c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::EntreeCycle<'_>, r: &nos_services::memoire::EtatEquipements, i: &nos_services::memoire::IdInstance) -> Result<(), nos_services::erreurs::ErreurService> {
/// if let EtatSynchroService::NonSynchronise { ecarts } = verifier_synchro(c, e, r, i)? {
///     println!("{} écart(s)", ecarts.len());
/// }
/// # Ok(()) }
/// ```
pub fn verifier_synchro(
    _cycle: &CycleServices,
    entree: &EntreeCycle<'_>,
    reelles: &EtatEquipements,
    instance: &IdInstance,
) -> Result<EtatSynchroService, ErreurService> {
    let modifications = entree.memoire.modifications(instance)?;
    Ok(comparer_modifications(&modifications, reelles))
}

fn comparer_modifications(
    modifications: &[ModificationInstance],
    reelles: &EtatEquipements,
) -> EtatSynchroService {
    let mut ecarts = Vec::new();
    for modification in modifications {
        let attendu = if modification.operation == crate::template::OperationTemplate::Suppression {
            None
        } else {
            Some(
                modification
                    .valeur
                    .as_ref()
                    .map_or_else(String::new, |v| v.canonique()),
            )
        };
        let vue = reelles
            .get(&modification.equipement)
            .and_then(|arbre| arbre.obtenir(&modification.chemin));
        let trouve = vue.map(|vue| {
            vue.valeur()
                .map_or_else(String::new, |valeur| valeur.canonique())
        });
        let trouve = if vue.is_some() { trouve } else { None };
        if attendu != trouve {
            ecarts.push(EcartService {
                equipement: modification.equipement.clone(),
                chemin: modification.chemin.clone(),
                attendu,
                trouve,
            });
        }
    }
    ecarts.sort_by(|a, b| (&a.equipement, &a.chemin).cmp(&(&b.equipement, &b.chemin)));
    if ecarts.is_empty() {
        EtatSynchroService::Synchronise
    } else {
        EtatSynchroService::NonSynchronise { ecarts }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cycle::CycleServices;
    use crate::memoire::MemoireService;
    use crate::servicepoint::RegistreServicePoint;
    use crate::template::OperationTemplate;
    use crate::template::evaluation::FournisseurSchemas;
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang};
    use std::sync::Arc;

    struct AucunSchema;
    impl FournisseurSchemas for AucunSchema {
        fn schema(&self, _equipement: &str) -> Option<Arc<ContexteYang>> {
            None
        }
        fn profil(&self, _equipement: &str) -> Option<String> {
            None
        }
        fn equipements(&self) -> Vec<String> {
            Vec::new()
        }
    }

    #[test]
    fn instance_absente_est_signalee_par_redeploy() {
        let contexte = ConstructeurContexte::nouveau()
            .compiler()
            .unwrap_or_else(|e| panic!("schéma vide : {e}"));
        let donnees = ArbreDonnees::nouveau(Arc::new(contexte));
        let configs = EtatEquipements::new();
        let memoire = MemoireService::nouvelle();
        let chemin = CheminDonnees::analyser("/svc:item[name='absent']")
            .unwrap_or_else(|e| panic!("chemin invalide : {e}"));
        let instance = IdInstance::depuis_chemin(&chemin);
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &[],
        };
        let cycle = CycleServices::nouveau(
            Arc::new(RegistreServicePoint::nouveau()),
            Arc::new(AucunSchema),
        );
        assert!(matches!(
            redeployer(&cycle, &entree, &instance),
            Err(ErreurService::InstanceInconnue { .. })
        ));
    }

    #[test]
    fn equipement_absent_des_relectures_est_vide() {
        let chemin = CheminDonnees::analyser("/unit:config/unit:value")
            .unwrap_or_else(|e| panic!("chemin invalide : {e}"));
        let modification = ModificationInstance {
            equipement: "r1".to_owned(),
            chemin: chemin.clone(),
            operation: OperationTemplate::Creation,
            valeur: Some(nos_data::valeur::Valeur::Chaine("x".to_owned())),
            valeur_origine: None,
            position: None,
        };
        let etat = comparer_modifications(&[modification], &EtatEquipements::new());
        assert_eq!(
            etat,
            EtatSynchroService::NonSynchronise {
                ecarts: vec![EcartService {
                    equipement: "r1".to_owned(),
                    chemin,
                    attendu: Some("x".to_owned()),
                    trouve: None,
                }]
            }
        );
    }

    #[test]
    fn mesure_verifier_synchro_sur_vingt_mille_lignes() {
        use crate::template::evaluation::{EffetEquipement, Effets};
        use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
        use nos_data::valeur::Valeur;
        use std::time::Instant;

        let schema_config = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module perf { yang-version 1.1; namespace \"urn:perf\"; prefix p; container config { list item { key name; leaf name { type string; } leaf value { type string; } } } }",
                    nos_yang::contexte::FormatSource::Yang,
                )
                .and_then(ConstructeurContexte::compiler)
                .unwrap_or_else(|e| panic!("schéma de mesure invalide : {e}")),
        );
        let mut xml = String::from("<config xmlns=\"urn:perf\">");
        for i in 0..20_000 {
            xml.push_str(&format!(
                "<item><name>n{i}</name><value>stable</value></item>"
            ));
        }
        xml.push_str("<item><name>target</name><value>old</value></item></config>");
        let config = decoder_xml(&schema_config, xml.as_bytes(), &OptionsDecodage::default())
            .unwrap_or_else(|e| panic!("config de mesure invalide : {e}"));
        let mut configs = EtatEquipements::new();
        configs.insert("r1".to_owned(), config);
        let chemin = CheminDonnees::analyser("/perf:config/item[name='target']/value")
            .unwrap_or_else(|e| panic!("chemin de mesure invalide : {e}"));
        let effet = EffetEquipement {
            equipement: "r1".to_owned(),
            chemin,
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Chaine("new".to_owned())),
            insertion: None,
        };
        let mut memoire = MemoireService::nouvelle();
        let instance = IdInstance::depuis_chemin(
            &CheminDonnees::analyser("/svc:item[name='perf']")
                .unwrap_or_else(|e| panic!("instance de mesure invalide : {e}")),
        );
        memoire
            .enregistrer(&instance, &mut configs, &Effets::nouveau(vec![effet]))
            .unwrap_or_else(|e| panic!("mémoire de mesure invalide : {e}"));
        let donnees = ArbreDonnees::nouveau(Arc::new(
            ConstructeurContexte::nouveau()
                .compiler()
                .unwrap_or_else(|e| panic!("schéma vide invalide : {e}")),
        ));
        let entree = EntreeCycle {
            donnees: &donnees,
            configs: &configs,
            memoire: &memoire,
            operations: &[],
        };
        let cycle = CycleServices::nouveau(
            Arc::new(RegistreServicePoint::nouveau()),
            Arc::new(AucunSchema),
        );
        let debut = Instant::now();
        let synchro = verifier_synchro(&cycle, &entree, &configs, &instance)
            .unwrap_or_else(|e| panic!("vérification de mesure : {e}"));
        let duree = debut.elapsed();
        eprintln!("verifier_synchro 20 001 entrées : {} ns", duree.as_nanos());
        assert_eq!(synchro, EtatSynchroService::Synchronise);
    }
}
