//! Points de service : à chaque point du modèle YANG (`ncs:servicepoint`), une seule implémentation,
//! template seul ou rappel Rust (contrat de WP302, corps de WP319).
//!
//! Pas de Python en J3. Une seule implémentation par point, quelle que soit sa nature
//! (`NSO-TEMPLATE-STRUCTURE-14`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::erreurs::ErreurService;
use crate::template::Template;
use crate::template::evaluation::{ContexteTemplate, Effets};

/// Rappel Rust d'un point de service (équivalent du `create` de NSO, `NSO-SERVICE-MAPPING-06`,
/// `-07`). Il reçoit le contexte (données, instance, schémas, configs) et rend les effets ; il ne
/// doit **ni** écrire quelque part **ni** dépendre de l'heure ou du hasard (déterminisme,
/// `NSO-SERVICE-FASTMAP-03`). Une erreur se rend par `ErreurService::RappelEchoue`.
///
/// ```no_run
/// use nos_services::servicepoint::RappelService;
/// use nos_services::template::evaluation::{ContexteTemplate, Effets};
/// use nos_services::erreurs::ErreurService;
///
/// struct Vide;
/// impl RappelService for Vide {
///     fn creer(&self, _contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
///         Ok(Effets::nouveau(Vec::new()))
///     }
/// }
/// ```
pub trait RappelService: Send + Sync {
    /// Calcule les effets de l'instance du contexte.
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService>;

    /// Chemins XPath (textes) des données que le rappel lit. Défaut : `["/"]`, c'est-à-dire « tout »
    /// (le recalcul est alors conservateur).
    fn dependances(&self) -> Vec<String> {
        vec!["/".to_owned()]
    }
}

/// Implémentation d'un point de service.
///
/// ```
/// use std::sync::Arc;
/// use nos_services::servicepoint::Implementation;
///
/// # fn exemple(t: Arc<nos_services::template::Template>) {
/// let i = Implementation::TemplateSeul(t);
/// assert!(matches!(i, Implementation::TemplateSeul(_)));
/// # }
/// ```
#[derive(Clone)]
pub enum Implementation {
    /// Service sans code : le template seul (`NSO-SERVICE-MODELE-08`).
    TemplateSeul(Arc<Template>),
    /// Rappel Rust.
    Rappel(Arc<dyn RappelService>),
}

impl fmt::Debug for Implementation {
    /// Nature seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Implementation::TemplateSeul(t) => write!(f, "TemplateSeul({})", t.nom()),
            Implementation::Rappel(_) => f.write_str("Rappel"),
        }
    }
}

/// Registre des points de service, partagé (`Arc`) entre fils : tous les accès prennent `&self`.
///
/// ```
/// use nos_services::servicepoint::RegistreServicePoint;
///
/// let _r = RegistreServicePoint::nouveau();
/// ```
#[derive(Debug, Default)]
pub struct RegistreServicePoint {
    _points: RwLock<BTreeMap<String, Implementation>>,
}

impl RegistreServicePoint {
    /// Registre vide. Fonction écrite.
    pub fn nouveau() -> RegistreServicePoint {
        RegistreServicePoint::default()
    }

    /// Enregistre l'implémentation d'un point, **atomiquement** : si deux fils se disputent un point,
    /// exactement un réussit. Un verrou empoisonné est repris, jamais de panique.
    ///
    /// # Erreurs
    ///
    /// Dans l'ordre : `PointServiceInconnu { point: "" }` (nom vide), `PointServiceDejaEnregistre`
    /// (point déjà pris, **quelle que soit** la nature des deux implémentations ; la première reste).
    ///
    /// ```no_run
    /// # use nos_services::servicepoint::*;
    /// # fn exemple(r: &RegistreServicePoint, i: Implementation) -> Result<(), nos_services::erreurs::ErreurService> {
    /// r.enregistrer("vpn-p1", i)?;
    /// # Ok(()) }
    /// ```
    pub fn enregistrer(
        &self,
        _point: &str,
        _implementation: Implementation,
    ) -> Result<(), ErreurService> {
        unimplemented!("WP319")
    }

    /// L'implémentation d'un point. Erreur : `PointServiceInconnu`.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _i = r.obtenir("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn obtenir(&self, _point: &str) -> Result<Implementation, ErreurService> {
        unimplemented!("WP319")
    }

    /// Les points enregistrés, triés.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) {
    /// let _p = r.points();
    /// # }
    /// ```
    pub fn points(&self) -> Vec<String> {
        unimplemented!("WP319")
    }

    /// Enregistre un template qui porte l'attribut `servicepoint` et rend le nom du point. Erreurs,
    /// dans l'ordre : `Template(RacineInvalide)` (pas d'attribut `servicepoint`, ou attribut vide),
    /// `Template(InstructionNonSupportee { nom: "cbtype" })` (type de rappel autre que `create`),
    /// `PointServiceDejaEnregistre`. Rien n'est enregistré en cas d'erreur.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint, t: nos_services::template::Template) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let point = r.enregistrer_template(t)?;
    /// println!("{point}");
    /// # Ok(()) }
    /// ```
    pub fn enregistrer_template(&self, _template: Template) -> Result<String, ErreurService> {
        unimplemented!("WP319")
    }
}
