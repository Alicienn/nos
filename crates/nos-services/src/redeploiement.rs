//! Redéploiement et contrôle de synchronisation d'une instance (contrat de WP302, corps de WP317).
//!
//! - [`redeployer`] : `re-deploy` — le plan qui réécrit ce que le service doit produire, vide si rien à
//!   faire (`NSO-SERVICE-REDEPLOY-05`) ;
//! - [`verifier_synchro`] : `deep-check-sync` — compare ce que l'instance a écrit (sa mémoire) à la
//!   config **relue** des équipements.

use crate::cycle::{CycleServices, EntreeCycle, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{EtatEquipements, IdInstance};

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
    _cycle: &CycleServices,
    _entree: &EntreeCycle<'_>,
    _instance: &IdInstance,
) -> Result<PlanService, ErreurService> {
    unimplemented!("WP317")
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
    _entree: &EntreeCycle<'_>,
    _reelles: &EtatEquipements,
    _instance: &IdInstance,
) -> Result<EtatSynchroService, ErreurService> {
    unimplemented!("WP317")
}
