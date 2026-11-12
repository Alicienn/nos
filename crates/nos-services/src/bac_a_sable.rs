//! Bac à sable : exécuter des services sans réseau, sans magasin, sans fichier (contrat de WP302,
//! corps de WP319, `BRIEF-SIG-2`).
//!
//! Aucune `async`, aucune socket, aucune dépendance de connexion dans ce fichier : le bac à sable
//! appelle **le même** `CycleServices::calculer` que la production.

use std::collections::BTreeMap;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_yang::contexte::ContexteYang;

use crate::cycle::{OperationService, PlanService};
use crate::erreurs::ErreurService;
use crate::memoire::{EtatEquipements, MemoireService};
use crate::servicepoint::RegistreServicePoint;

/// Résultat d'une exécution du bac à sable.
///
/// ```no_run
/// # fn exemple(r: &nos_services::bac_a_sable::ResultatBac) {
/// println!("{}", r.plan.est_vide());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct ResultatBac {
    /// Le plan calculé (celui qui a servi à mettre le bac à jour).
    pub plan: PlanService,
}

/// Équipements virtuels, données de service et mémoire, en mémoire vive.
///
/// ```
/// use std::sync::Arc;
/// use nos_services::bac_a_sable::BacASable;
/// use nos_services::servicepoint::RegistreServicePoint;
///
/// let bac = BacASable::nouveau(Arc::new(RegistreServicePoint::nouveau()));
/// let _m = bac.memoire();
/// ```
pub struct BacASable {
    _registre: Arc<RegistreServicePoint>,
    _equipements: BTreeMap<String, (String, Arc<ContexteYang>)>,
    _configs: EtatEquipements,
    _donnees: Option<ArbreDonnees>,
    _memoire: MemoireService,
}

impl BacASable {
    /// Bac vide. Fonction écrite.
    pub fn nouveau(registre: Arc<RegistreServicePoint>) -> BacASable {
        BacASable {
            _registre: registre,
            _equipements: BTreeMap::new(),
            _configs: BTreeMap::new(),
            _donnees: None,
            _memoire: MemoireService::nouvelle(),
        }
    }

    /// Ajoute un équipement virtuel. Erreurs, dans l'ordre : `EquipementInvalide` si l'identifiant est
    /// vide ou déjà ajouté, si le profil est vide, ou si `config` n'est pas bâtie sur `schema` (`Arc::ptr_eq` entre `config.schema()` et `schema`). Le bac
    /// n'est pas modifié en cas d'erreur.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::bac_a_sable::BacASable, s: std::sync::Arc<nos_yang::contexte::ContexteYang>, c: nos_data::arbre::ArbreDonnees) -> Result<(), nos_services::erreurs::ErreurService> {
    /// b.ajouter_equipement("r1", "nokia-sros", s, c)?;
    /// # Ok(()) }
    /// ```
    pub fn ajouter_equipement(
        &mut self,
        _id: &str,
        _profil: &str,
        _schema: Arc<ContexteYang>,
        _config: ArbreDonnees,
    ) -> Result<(), ErreurService> {
        unimplemented!("WP319")
    }

    /// Remplace la vue de données (instances de service et `/ncs:devices`). Sans elle, toute
    /// création rend `InstanceInconnue`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::bac_a_sable::BacASable, d: nos_data::arbre::ArbreDonnees) {
    /// b.charger_donnees(d);
    /// # }
    /// ```
    pub fn charger_donnees(&mut self, _donnees: ArbreDonnees) {
        unimplemented!("WP319")
    }

    /// Exécute des opérations : `calculer`, puis validation complète (`valider_complet`, portée config)
    /// de chaque config à différence non vide, puis mise à jour **atomique** des configs et de la
    /// mémoire. **Synchrone**, sans entrée-sortie. En cas d'erreur le bac est inchangé.
    ///
    /// # Erreurs
    ///
    /// Celles de `CycleServices::calculer` (`SchemaEquipementAbsent` pour un équipement jamais ajouté),
    /// puis `Donnees(Validation(..))`.
    ///
    /// ```no_run
    /// # fn exemple(b: &mut nos_services::bac_a_sable::BacASable, ops: &[nos_services::cycle::OperationService]) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let resultat = b.executer(ops)?;
    /// println!("{:?}", resultat.plan.equipements_touches());
    /// # Ok(()) }
    /// ```
    pub fn executer(
        &mut self,
        _operations: &[OperationService],
    ) -> Result<ResultatBac, ErreurService> {
        unimplemented!("WP319")
    }

    /// Config courante d'un équipement.
    ///
    /// ```no_run
    /// # fn exemple(b: &nos_services::bac_a_sable::BacASable) {
    /// let _c = b.config("r1");
    /// # }
    /// ```
    pub fn config(&self, _id: &str) -> Option<&ArbreDonnees> {
        unimplemented!("WP319")
    }

    /// Mémoire de service courante. Fonction écrite.
    ///
    /// ```
    /// # fn exemple(b: &nos_services::bac_a_sable::BacASable) {
    /// let _m = b.memoire();
    /// # }
    /// ```
    pub fn memoire(&self) -> &MemoireService {
        &self._memoire
    }
}
