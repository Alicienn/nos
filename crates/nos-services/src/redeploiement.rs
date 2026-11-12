//! Redéploiement et contrôle de synchronisation d'une instance (contrat de WP302, corps de WP317).
//!
//! - [`redeployer`] : `re-deploy` — le plan qui réécrit ce que le service doit produire, vide si rien à
//!   faire (`NSO-SERVICE-REDEPLOY-05`) ;
//! - [`verifier_synchro`] : `deep-check-sync` — compare ce que l'instance a écrit (sa mémoire) à la
//!   config **relue** des équipements.

//!
//! Les valeurs sont rendues telles quelles ; le masquage des types sensibles est du ressort de J6.

use crate::cycle::{CycleServices, EntreeCycle, OperationService, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{EtatEquipements, IdInstance, ModificationInstance};

use nos_data::chemin::CheminDonnees;
use nos_yang::contexte::ContexteYang;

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
#[derive(Clone, PartialEq, Eq)]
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

impl std::fmt::Debug for EcartService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EcartService")
            .field("equipement", &self.equipement)
            .field("chemin", &self.chemin)
            .field("attendu", &self.attendu.is_some())
            .field("trouve", &self.trouve.is_some())
            .finish()
    }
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
    let Some(_) = chemin.etapes().last() else {
        return Err(ErreurService::PointServiceInconnu {
            point: instance.texte().to_owned(),
        });
    };
    let point = resoudre_point_service(entree.donnees.schema(), &chemin).ok_or_else(|| {
        ErreurService::PointServiceInconnu {
            point: instance.texte().to_owned(),
        }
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

fn resoudre_point_service(schema: &ContexteYang, chemin: &CheminDonnees) -> Option<String> {
    let chemin_schema = CheminDonnees::depuis_etapes(
        chemin
            .etapes()
            .iter()
            .map(|etape| {
                let mut sans_predicat = etape.clone();
                sans_predicat.predicat = nos_data::chemin::Predicat::Aucun;
                sans_predicat
            })
            .collect(),
    );
    schema
        .noeud(&chemin_schema.to_string())
        .ok()?
        .point_de_service()
        .filter(|p| !p.is_empty())
}

/// `deep-check-sync` : compare ce que l'instance a écrit (`MemoireService::modifications`, vue
/// « comme si seule ») à `reelles`, les configs **relues** des équipements. La comparaison est brute,
/// sans normalisation des valeurs par défaut. Un équipement absent de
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
    fn debug_ecart_masque_les_valeurs() {
        let ecart = EcartService {
            equipement: "r1".to_owned(),
            chemin: CheminDonnees::analyser("/unit:config/unit:value")
                .unwrap_or_else(|e| panic!("chemin invalide: {e}")),
            attendu: Some("secret-expected".to_owned()),
            trouve: Some("secret-found".to_owned()),
        };
        let rendu = format!("{ecart:?}");
        assert!(!rendu.contains("secret-expected"));
        assert!(!rendu.contains("secret-found"));
        assert!(rendu.contains("attendu: true") && rendu.contains("trouve: true"));
    }

    #[test]
    fn point_de_service_est_resolu_sur_le_chemin_complet_sous_conteneur() {
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module tailf-ncs { yang-version 1.1; namespace \"urn:ncs\"; prefix ncs; extension servicepoint { argument name; } }",
                nos_yang::contexte::FormatSource::Yang,
            )
            .and_then(|c| c.ajouter_module_texte(
                "module svc { yang-version 1.1; namespace \"urn:svc\"; prefix s; import tailf-ncs { prefix ncs; } container services { list vpn { key name; ncs:servicepoint \"vpn-p1\"; leaf name { type string; } } } }",
                nos_yang::contexte::FormatSource::Yang,
            ))
            .and_then(ConstructeurContexte::compiler)
            .unwrap_or_else(|e| panic!("schéma de service invalide : {e}"));
        let chemin = CheminDonnees::analyser("/svc:services/vpn[name='v1']")
            .unwrap_or_else(|e| panic!("chemin d'instance invalide : {e}"));
        assert_eq!(
            resoudre_point_service(&schema, &chemin).as_deref(),
            Some("vpn-p1")
        );
    }

    #[test]
    fn mesure_verifier_synchro_avec_une_instance_de_vingt_mille_feuilles() {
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
        let xml = "<config xmlns=\"urn:perf\"/>";
        let config = decoder_xml(&schema_config, xml.as_bytes(), &OptionsDecodage::default())
            .unwrap_or_else(|e| panic!("config de mesure invalide : {e}"));
        let mut configs = EtatEquipements::new();
        configs.insert("r1".to_owned(), config);
        let effets = (0..20_000)
            .map(|i| {
                let chemin =
                    CheminDonnees::analyser(&format!("/perf:config/item[name='n{i}']/value"))
                        .unwrap_or_else(|e| panic!("chemin de mesure invalide : {e}"));
                EffetEquipement {
                    equipement: "r1".to_owned(),
                    chemin,
                    operation: OperationTemplate::Creation,
                    valeur: Some(Valeur::Chaine(format!("payload-{i}"))),
                    insertion: None,
                }
            })
            .collect::<Vec<_>>();
        let mut memoire = MemoireService::nouvelle();
        let instance = IdInstance::depuis_chemin(
            &CheminDonnees::analyser("/svc:item[name='perf']")
                .unwrap_or_else(|e| panic!("instance de mesure invalide : {e}")),
        );
        memoire
            .enregistrer(&instance, &mut configs, &Effets::nouveau(effets))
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
        for essai in 1..=2 {
            let debut = Instant::now();
            let synchro = verifier_synchro(&cycle, &entree, &configs, &instance)
                .unwrap_or_else(|e| panic!("vérification de mesure : {e}"));
            let duree = debut.elapsed();
            eprintln!(
                "verifier_synchro 20 000 feuilles, essai {essai} : {} ns",
                duree.as_nanos()
            );
            assert_eq!(synchro, EtatSynchroService::Synchronise);
        }
    }
}
