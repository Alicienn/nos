//! Recalcul partiel (contrat de WP302, corps de WP318) : seules les instances touchées par un
//! changement de données sont réévaluées, et seuls les équipements à différence nette non vide
//! apparaissent dans le plan (`BRIEF-PERF-4`, `BRIEF-PERF-5`). Règle de dépendance : proposition §7.

use std::collections::{BTreeMap, BTreeSet};

use nos_data::diff::Difference;

use crate::cycle::{CycleServices, EntreeCycle, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{IdInstance, MemoireService};

/// Index des dépendances des instances.
///
/// ```
/// use nos_services::recalcul::MoteurRecalcul;
///
/// let _m = MoteurRecalcul::nouveau();
/// ```
#[derive(Debug, Clone, Default)]
pub struct MoteurRecalcul {
    _dependances: BTreeMap<IdInstance, Vec<String>>,
}

impl MoteurRecalcul {
    /// Moteur vide. Fonction écrite.
    pub fn nouveau() -> MoteurRecalcul {
        MoteurRecalcul::default()
    }

    /// Enregistre (en remplaçant) les dépendances d'une instance : les textes de
    /// `Template::dependances` ou de `RappelService::dependances`.
    ///
    /// ```no_run
    /// # fn exemple(m: &mut nos_services::recalcul::MoteurRecalcul, i: &nos_services::memoire::IdInstance) {
    /// m.indexer(i, &["/politiques/qos".to_owned()]);
    /// # }
    /// ```
    pub fn indexer(&mut self, _instance: &IdInstance, _dependances: &[String]) {
        unimplemented!("WP318")
    }

    /// Retire une instance de l'index (après `Supprimer` appliqué). Instance inconnue : rien. Appelé par
    /// `nos-server` (WP323), qui appelle aussi `indexer` : au démarrage pour **chaque** instance de la
    /// mémoire (dépendances de son implémentation : `Template::dependances()` ou
    /// `RappelService::dependances()`), puis après chaque `Creer` ou `Modifier` appliqué.
    ///
    /// ```no_run
    /// # fn exemple(m: &mut nos_services::recalcul::MoteurRecalcul, i: &nos_services::memoire::IdInstance) {
    /// m.retirer(i);
    /// # }
    /// ```
    pub fn retirer(&mut self, _instance: &IdInstance) {
        unimplemented!("WP318")
    }

    /// Instances à réévaluer après un changement des **données** (`difference` : la différence de la
    /// vue de données avant / après). **Conservatrice** (invariant `R1`) : jamais d'oubli, parfois un
    /// faux recalcul. Résultat trié ; seules les instances de `memoire` sont rendues.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::recalcul::MoteurRecalcul, d: &nos_data::diff::Difference, mem: &nos_services::memoire::MemoireService) {
    /// let _touchees = m.instances_touchees(d, mem);
    /// # }
    /// ```
    pub fn instances_touchees(
        &self,
        _difference: &Difference,
        _memoire: &MemoireService,
    ) -> BTreeSet<IdInstance> {
        unimplemented!("WP318")
    }

    /// Réévalue **seulement** les instances touchées (opération `Modifier`, ou `Supprimer` si le nœud
    /// de l'instance n'est plus dans `entree.donnees`), en plus de `entree.operations`, avec
    /// `CycleServices::calculer`. Les équipements à différence nette vide n'apparaissent pas.
    ///
    /// # Erreurs
    ///
    /// Celles de `CycleServices::calculer`, plus `PointServiceInconnu` quand le schéma d'une
    /// instance n'a pas de point de service.
    ///
    /// ```no_run
    /// # fn exemple(m: &nos_services::recalcul::MoteurRecalcul, c: &nos_services::cycle::CycleServices, e: &nos_services::cycle::EntreeCycle<'_>, d: &nos_data::diff::Difference) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let plan = m.recalculer(c, e, d)?;
    /// println!("{:?}", plan.equipements_touches());
    /// # Ok(()) }
    /// ```
    pub fn recalculer(
        &self,
        _cycle: &CycleServices,
        _entree: &EntreeCycle<'_>,
        _difference: &Difference,
    ) -> Result<PlanService, ErreurService> {
        unimplemented!("WP318")
    }
}
