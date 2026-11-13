//! Points de service : à chaque point du modèle YANG (`ncs:servicepoint`), une seule implémentation,
//! template seul ou rappel Rust (contrat de WP302, corps de WP319).
//!
//! Pas de Python en J3. Une seule implémentation par point, quelle que soit sa nature
//! (`NSO-TEMPLATE-STRUCTURE-14`).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, RwLock};

use crate::erreurs::ErreurService;
use crate::erreurs::{ErreurTemplate, PositionTemplate};
use crate::template::evaluation::{ContexteTemplate, Effets};
use crate::template::{Template, TypeRappel};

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
    points: RwLock<BTreeMap<String, Implementation>>,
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
        point: &str,
        implementation: Implementation,
    ) -> Result<(), ErreurService> {
        if point.is_empty() {
            return Err(ErreurService::PointServiceInconnu {
                point: String::new(),
            });
        }

        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) {
            return Err(ErreurService::PointServiceDejaEnregistre {
                point: point.to_owned(),
            });
        }
        points.insert(point.to_owned(), implementation);
        Ok(())
    }

    /// L'implémentation d'un point. Erreur : `PointServiceInconnu`.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) -> Result<(), nos_services::erreurs::ErreurService> {
    /// let _i = r.obtenir("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn obtenir(&self, point: &str) -> Result<Implementation, ErreurService> {
        self.points
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(point)
            .cloned()
            .ok_or_else(|| ErreurService::PointServiceInconnu {
                point: point.to_owned(),
            })
    }

    /// Les points enregistrés, triés.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) {
    /// let _p = r.points();
    /// # }
    /// ```
    pub fn points(&self) -> Vec<String> {
        self.points
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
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
    pub fn enregistrer_template(&self, template: Template) -> Result<String, ErreurService> {
        let Some(point) = template.servicepoint().filter(|point| !point.is_empty()) else {
            let position = match template.racine() {
                crate::template::NoeudTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::nouvelle(template.nom(), 1, 1),
            };
            return Err(ErreurService::Template(Box::new(
                ErreurTemplate::RacineInvalide { position },
            )));
        };
        let point = point.to_owned();
        if template.type_rappel() != TypeRappel::Create {
            let position = match template.racine() {
                crate::template::NoeudTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::nouvelle(template.nom(), 1, 1),
            };
            return Err(ErreurService::Template(Box::new(
                ErreurTemplate::InstructionNonSupportee {
                    position,
                    nom: "cbtype".to_owned(),
                },
            )));
        }
        self.enregistrer(&point, Implementation::TemplateSeul(Arc::new(template)))?;
        Ok(point)
    }
}

#[cfg(test)]
mod tests {
    use super::{Implementation, RappelService, RegistreServicePoint};
    use std::sync::Arc;

    fn verifier<T: Send + Sync>() {}

    #[test]
    fn types_partages_sont_send_sync_et_registre_vide() {
        verifier::<RegistreServicePoint>();
        verifier::<Implementation>();
        verifier::<Arc<dyn RappelService>>();
        assert!(RegistreServicePoint::nouveau().points().is_empty());
    }
}
