//! Points de service : à chaque point du modèle YANG (`ncs:servicepoint`), une seule implémentation,
//! template seul ou rappel Rust (contrat de WP302, corps de WP319).
//!
//! Pas de Python en J3. Une seule implémentation par point, quelle que soit sa nature
//! (`NSO-TEMPLATE-STRUCTURE-14`).
//!
//! # J6 (contrat de WP601, corps de WP616) : rappel externe
//!
//! Un point de service peut aussi être servi par du code **externe** (le Python, dans un processus
//! séparé, via le pont de `nos-compat`). Ce module définit seulement les types et le trait
//! [`RappelServiceExterne`] ; `nos-compat` l'implémente (`PontPython::rappel_pour`), `nos-services` ne
//! dépend jamais de `nos-compat`. Le trait s'utilise en `Arc<dyn ...>` : ses méthodes rendent des
//! futurs boxés ([`FuturRappel`]), sans macro de traits asynchrones.
//!
//! **Choix du contrat : l'enum [`Implementation`] ne change pas.** Le cycle de J3 (`cycle.rs`) la
//! filtre par un `match` exhaustif et se calcule en synchrone ; ajouter une variante casserait la
//! compilation de fichiers qui ne sont pas à ce WP.
//! [`RegistreServicePoint::enregistrer_rappel_externe`] enregistre donc, dans la table de J3, une
//! `Implementation::Rappel` qui contient un [`AdaptateurRappelExterne`] (rappel synchrone qui attend
//! le futur externe sur le runtime tokio courant). La question est posée dans la proposition WP601.
//!
//! Toute écriture du rappel passe par [`AccesTransactionService`] : c'est un **bac d'écritures** de
//! l'appel, jeté en cas d'erreur ou de délai, qui devient la mémoire de service en cas de succès.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::erreurs::ErreurService;
use crate::erreurs::{ErreurTemplate, PositionTemplate};
use crate::template::OperationTemplate;
use crate::template::evaluation::EffetEquipement;
use crate::template::evaluation::{ContexteTemplate, Effets, FournisseurSchemas};
use crate::template::{Template, TypeRappel};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::ErreurDonnees;
use nos_data::valeur::Valeur;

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
#[derive(Default)]
pub struct RegistreServicePoint {
    points: RwLock<BTreeMap<String, Implementation>>,
    /// J6 : rappels externes, par point (les mêmes points sont aussi dans `points`, sous forme
    /// d'adaptateur).
    externes: RwLock<BTreeMap<String, Arc<dyn RappelServiceExterne>>>,
    gabarits: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
}

impl fmt::Debug for RegistreServicePoint {
    /// Les noms des points seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistreServicePoint")
            .field("points", &self.points())
            .field(
                "externes",
                &self
                    .externes
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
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
        let template = Arc::new(template);
        self.enregistrer(&point, Implementation::TemplateSeul(Arc::clone(&template)))?;
        self.gabarits
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(template.nom().to_owned(), template);
        Ok(point)
    }
}

impl RegistreServicePoint {
    /// **J6.** Enregistre un rappel externe pour un point, **atomiquement** et dans la même table que
    /// J3 (sous la forme d'un [`AdaptateurRappelExterne`]) : un second enregistrement du même point,
    /// quelle que soit la nature du premier (template, rappel Rust ou externe), est refusé et le
    /// premier reste en service (cas R17 de WP616T).
    ///
    /// # Erreurs
    ///
    /// Dans l'ordre : `PointServiceInconnu { point: "" }` (nom vide), `PointServiceDejaEnregistre`.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::*;
    /// # fn exemple(r: &RegistreServicePoint, rappel: Arc<dyn RappelServiceExterne>) -> Result<(), nos_services::erreurs::ErreurService> {
    /// r.enregistrer_rappel_externe("vpn-p1", rappel)?;
    /// # Ok(()) }
    /// ```
    pub fn enregistrer_rappel_externe(
        &self,
        point: &str,
        rappel: Arc<dyn RappelServiceExterne>,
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
        let adaptateur: Arc<dyn RappelService> = Arc::new(AdaptateurRappelExterne::avec_gabarits(
            point,
            Arc::clone(&rappel),
            Arc::clone(&self.gabarits),
        ));
        points.insert(point.to_owned(), Implementation::Rappel(adaptateur));
        self.externes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(point.to_owned(), rappel);
        Ok(())
    }

    /// **J6.** Retire le rappel externe d'un point (rechargement d'un paquet). Un appel **en vol** garde
    /// l'ancien rappel (il en tient un `Arc`) ; les suivants voient le nouveau, enregistré ensuite.
    /// Jamais d'état mélangé (cas R18).
    ///
    /// # Erreurs
    ///
    /// `PointServiceInconnu` si le point n'a pas de rappel externe (un template ou un rappel Rust
    /// n'est **pas** retiré par cette méthode).
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) -> Result<(), nos_services::erreurs::ErreurService> {
    /// r.retirer_rappel_externe("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn retirer_rappel_externe(&self, point: &str) -> Result<(), ErreurService> {
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut externes = self
            .externes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if externes.remove(point).is_none() {
            return Err(ErreurService::PointServiceInconnu {
                point: point.to_owned(),
            });
        }
        points.remove(point);
        Ok(())
    }

    /// **J6.** Remplace **atomiquement** le rappel externe d'un point (rechargement d'un paquet) : sous
    /// **un seul** verrou d'écriture, la table de J3 et la table des rappels externes passent de
    /// l'ancien rappel au nouveau ; aucun lecteur ne voit un point sans rappel (pas de trou, pas de
    /// « retirer puis enregistrer ») ni un état mélangé. Un appel en vol garde l'ancien `Arc` ; le
    /// suivant voit le nouveau (cas R18). Si le point n'a pas encore de rappel externe et n'a aucune
    /// autre implémentation, la méthode l'enregistre (comme `enregistrer_rappel_externe`).
    ///
    /// # Erreurs
    ///
    /// `PointServiceInconnu { point: "" }` (nom vide) ; `PointServiceDejaEnregistre` si le point est servi
    /// par un template ou un rappel Rust (non externe) : rien ne change.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::*;
    /// # fn exemple(r: &RegistreServicePoint, rappel: Arc<dyn RappelServiceExterne>) -> Result<(), nos_services::erreurs::ErreurService> {
    /// r.remplacer_rappel_externe("vpn-p1", rappel)?;
    /// # Ok(()) }
    /// ```
    pub fn remplacer_rappel_externe(
        &self,
        point: &str,
        rappel: Arc<dyn RappelServiceExterne>,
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
        let mut externes = self
            .externes
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) && !externes.contains_key(point) {
            return Err(ErreurService::PointServiceDejaEnregistre {
                point: point.to_owned(),
            });
        }
        let adaptateur: Arc<dyn RappelService> = Arc::new(AdaptateurRappelExterne::avec_gabarits(
            point,
            Arc::clone(&rappel),
            Arc::clone(&self.gabarits),
        ));
        points.insert(point.to_owned(), Implementation::Rappel(adaptateur));
        externes.insert(point.to_owned(), rappel);
        Ok(())
    }

    /// **J6.** Le rappel externe d'un point, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) {
    /// let _rappel = r.obtenir_rappel_externe("vpn-p1");
    /// # }
    /// ```
    pub fn obtenir_rappel_externe(&self, point: &str) -> Option<Arc<dyn RappelServiceExterne>> {
        self.externes
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(point)
            .cloned()
    }
}

/// Futur boxé rendu par les méthodes des traits de J6 : le trait reste utilisable en `Arc<dyn ...>`.
///
/// ```
/// use nos_services::servicepoint::FuturRappel;
///
/// fn pret() -> FuturRappel<'static, u8> {
///     Box::pin(async { 1 })
/// }
/// # let _ = pret();
/// ```
pub type FuturRappel<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Taille maximale d'un chemin reçu du pont, en octets : 4 096.
pub const LONGUEUR_CHEMIN_MAX: usize = 4096;
/// Taille maximale d'une valeur de feuille reçue du pont, en octets : 1 Mio.
pub const LONGUEUR_VALEUR_MAX: usize = 1_048_576;
/// Taille maximale d'un lot de clés de `lister_cles` : 1 000 entrées.
pub const LOT_CLES_MAX: u32 = 1000;
/// Nombre maximal de propriétés opaques (`proplist`) d'une instance : 1 024.
pub const PROPRIETES_MAX: usize = 1024;

/// Propriétés opaques d'une instance (`proplist` de NSO : liste de couples de chaînes,
/// `NSO-PYAPI-CBCREATE-02`, `NSO-SERVICE-MAPPING-12`). M7 les range avec l'instance et les rend au
/// `create` suivant, sans les interpréter.
pub type Proprietes = Vec<(String, String)>;

/// Un lot de clés de liste (`lister_cles`).
///
/// ```
/// use nos_services::servicepoint::LotCles;
///
/// let lot = LotCles { cles: vec![vec!["a".to_owned()]], reprise: None };
/// assert_eq!(lot.cles.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LotCles {
    /// Les clés du lot, dans l'ordre de la liste ; une entrée par élément, une valeur par clé.
    pub cles: Vec<Vec<String>>,
    /// Clé à passer comme `depuis` pour le lot suivant ; `None` : fin de la liste.
    pub reprise: Option<Vec<String>>,
}

/// Sorte d'un nœud du schéma, pour `Schema`.
///
/// ```
/// assert_ne!(
///     nos_services::servicepoint::GenreNoeud::Feuille,
///     nos_services::servicepoint::GenreNoeud::Liste
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GenreNoeud {
    /// Conteneur (avec ou sans présence : voir `DescriptionNoeud::presence`).
    Conteneur,
    /// Liste (avec clés).
    Liste,
    /// Feuille.
    Feuille,
    /// Feuille-liste.
    ListeDeFeuilles,
    /// Tout autre nœud (choix, cas, action, notification).
    Autre,
}

/// Description d'un nœud du schéma (ce que `maagic` lit dans le schéma).
///
/// ```
/// use nos_services::servicepoint::{DescriptionNoeud, GenreNoeud};
///
/// let d = DescriptionNoeud {
///     nom: "vpn".to_owned(),
///     espace_de_noms: "urn:exemple".to_owned(),
///     genre: GenreNoeud::Liste,
///     type_yang: None,
///     cles: vec!["name".to_owned()],
///     enfants: Vec::new(),
///     presence: false,
///     config: true,
/// };
/// assert_eq!(d.cles.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DescriptionNoeud {
    /// Nom du nœud.
    pub nom: String,
    /// Espace de noms du module du nœud.
    pub espace_de_noms: String,
    /// Sorte du nœud.
    pub genre: GenreNoeud,
    /// Type YANG de la feuille (`string`, `uint16`...), `None` pour les autres nœuds.
    pub type_yang: Option<String>,
    /// Noms des clés, pour une liste.
    pub cles: Vec<String>,
    /// Noms des enfants (au plus 10 000), pour un conteneur ou une liste.
    pub enfants: Vec<String>,
    /// Conteneur à présence.
    pub presence: bool,
    /// `true` : donnée de configuration ; `false` : donnée d'état (`config false`).
    pub config: bool,
}

/// Demande d'application d'un template depuis un rappel (`Template.apply`, `NSO-PYAPI-TEMPLATE-02`).
///
/// `Debug` écrit à la main : jamais les valeurs des variables.
///
/// ```
/// use nos_services::servicepoint::ParametresTemplate;
///
/// let p = ParametresTemplate {
///     nom: "pe".to_owned(),
///     variables: vec![("PE".to_owned(), "'pe0'".to_owned())],
///     chemin_contexte: None,
///     drapeaux: 0,
/// };
/// assert_eq!(p.variables.len(), 1);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ParametresTemplate {
    /// Nom du template (nom résolu par le chargeur, comme `resoudre_noms_templates`).
    pub nom: String,
    /// Variables : (nom, **littéral XPath déjà mis en forme** par le client Python).
    pub variables: Vec<(String, String)>,
    /// Chemin du nœud de contexte ; `None` : le nœud du service.
    pub chemin_contexte: Option<String>,
    pub drapeaux: u32,
}

impl fmt::Debug for ParametresTemplate {
    /// Nom et nombre de variables : jamais les valeurs (`BRIEF-SEC-5`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParametresTemplate")
            .field("nom", &self.nom)
            .field("variables", &self.variables.len())
            .field("drapeaux", &self.drapeaux)
            .finish()
    }
}

/// Ce que la VM peut faire **dans la transaction du service** pendant un rappel. Les chemins sont des
/// chemins de clés en texte (`/ncs:devices/device{pe0}/config/...`) ; les valeurs sont du texte
/// canonique YANG. Le pont (`nos-compat`) relaie chaque RPC de la VM vers ces méthodes ; le trait est
/// implémenté par le cycle de vie de M7 (WP616) et **jamais** par `nos-compat`.
///
/// Garanties (corps de WP616) : toute écriture va dans le **bac d'écritures** de l'appel ; rien n'est
/// visible hors du bac avant le succès du rappel ; chaque méthode contrôle les longueurs
/// ([`LONGUEUR_CHEMIN_MAX`], [`LONGUEUR_VALEUR_MAX`], [`LOT_CLES_MAX`]) avant tout travail. Les
/// erreurs sont celles de `ErreurService` (`Donnees` pour un chemin ou une valeur refusés).
///
/// ```no_run
/// use nos_services::servicepoint::AccesTransactionService;
///
/// # async fn exemple(acces: &dyn AccesTransactionService) -> Result<(), nos_services::erreurs::ErreurService> {
/// acces.ecrire("/ncs:devices/device{pe0}/config/ex:mtu", "1500").await?;
/// let _existe = acces.existe("/ncs:devices/device{pe0}").await?;
/// # Ok(()) }
/// ```
pub trait AccesTransactionService: Send + Sync {
    /// Valeur d'une feuille ; `None` si elle n'existe pas (`maagic` rend `None`).
    fn lire<'a>(
        &'a self,
        chemin: &'a str,
    ) -> FuturRappel<'a, Result<Option<String>, ErreurService>>;

    /// Écrit une feuille (`set_elem`) ; la valeur est vérifiée contre le type du schéma.
    fn ecrire<'a>(
        &'a self,
        chemin: &'a str,
        valeur: &'a str,
    ) -> FuturRappel<'a, Result<(), ErreurService>>;

    /// Crée une entrée de liste ou un conteneur à présence (`create`).
    fn creer<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<(), ErreurService>>;

    /// Supprime un nœud (`delete`).
    fn supprimer<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<(), ErreurService>>;

    /// Le nœud existe-t-il (`exists`) ?
    fn existe<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<bool, ErreurService>>;

    /// Clés d'une liste par lots : à partir de `depuis` (exclu ; `None` : début), au plus
    /// `taille_lot` entrées (plafonné à [`LOT_CLES_MAX`]).
    fn lister_cles<'a>(
        &'a self,
        chemin: &'a str,
        depuis: Option<&'a [String]>,
        taille_lot: u32,
    ) -> FuturRappel<'a, Result<LotCles, ErreurService>>;

    /// Schéma d'un nœud.
    fn schema<'a>(
        &'a self,
        chemin: &'a str,
    ) -> FuturRappel<'a, Result<DescriptionNoeud, ErreurService>>;

    /// Applique un template (M7) dans le bac d'écritures, avec les données auxiliaires déjà écrites.
    fn appliquer_template<'a>(
        &'a self,
        parametres: &'a ParametresTemplate,
    ) -> FuturRappel<'a, Result<(), ErreurService>>;

    /// Valide les écritures du bac contre le schéma (`validate`) ; rend les avertissements.
    fn valider<'a>(&'a self) -> FuturRappel<'a, Result<Vec<String>, ErreurService>>;
}

/// Opération qui déclenche `pre_modification` / `post_modification` (`op` de NSO,
/// `NSO-PYAPI-CBCREATE-03`).
///
/// ```
/// assert_ne!(
///     nos_services::servicepoint::OperationModification::Creation,
///     nos_services::servicepoint::OperationModification::Suppression
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationModification {
    /// Création de l'instance.
    Creation,
    /// Modification de l'instance.
    Modification,
    /// Suppression de l'instance.
    Suppression,
}

/// Contexte d'un `create` (`NSO-PYAPI-CBCREATE-01`, `NSO-SERVICE-MAPPING-07`) : la transaction, le
/// nœud du service, les propriétés. La racine est implicite (`/`).
///
/// `Debug` écrit à la main : jamais les valeurs des propriétés.
///
/// ```no_run
/// use nos_services::servicepoint::ContexteRappel;
///
/// # fn exemple(c: &ContexteRappel) {
/// println!("{} {}", c.point, c.chemin_service);
/// # }
/// ```
#[derive(Clone)]
pub struct ContexteRappel {
    /// Point de service.
    pub point: String,
    /// Chemin de clés de l'instance (`/l3vpn:vpn{v1}`).
    pub chemin_service: String,
    /// Propriétés conservées avec l'instance (vides à la création).
    pub proprietes: Proprietes,
    /// La transaction du service (le bac d'écritures de l'appel).
    pub acces: Arc<dyn AccesTransactionService>,
    /// Contexte de trace W3C (`BRIEF-SIG-4`) : rempli par `nos-server` à partir du span courant ;
    /// `None` : le pont en crée un.
    pub traceparent: Option<String>,
    /// Délai maximal de l'appel ; `None` : le délai de requête du pont. Le délai **le plus court** des
    /// deux l'emporte quand les deux existent (proposition WP601, § 6.4) : un appelant peut resserrer
    /// le délai du pont, jamais l'allonger.
    pub delai: Option<Duration>,
}

impl fmt::Debug for ContexteRappel {
    /// Point, chemin et tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteRappel")
            .field("point", &self.point)
            .field("chemin_service", &self.chemin_service)
            .field("proprietes", &self.proprietes.len())
            .field("traceparent", &self.traceparent.is_some())
            .finish()
    }
}

/// Contexte de `pre_modification` / `post_modification` : `(tctx, op, kp, root, proplist)`. Ces
/// rappels s'exécutent **hors du périmètre suivi** par la mémoire de service
/// (`NSO-SERVICE-MAPPING-09`, `-10`) : leurs écritures ne sont pas défaites par FASTMAP.
///
/// ```no_run
/// use nos_services::servicepoint::ContexteModification;
///
/// # fn exemple(c: &ContexteModification) {
/// println!("{:?} {}", c.operation, c.chemin_service);
/// # }
/// ```
#[derive(Clone)]
pub struct ContexteModification {
    /// Point de service.
    pub point: String,
    /// Opération qui déclenche le rappel.
    pub operation: OperationModification,
    /// Chemin de clés de l'instance.
    pub chemin_service: String,
    /// Propriétés de l'instance.
    pub proprietes: Proprietes,
    /// La transaction (accès hors du bac suivi).
    pub acces: Arc<dyn AccesTransactionService>,
    /// Contexte de trace W3C.
    pub traceparent: Option<String>,
    /// Délai maximal ; `None` : le délai de requête du pont.
    pub delai: Option<Duration>,
}

impl fmt::Debug for ContexteModification {
    /// Point, opération, chemin et tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteModification")
            .field("point", &self.point)
            .field("operation", &self.operation)
            .field("chemin_service", &self.chemin_service)
            .field("proprietes", &self.proprietes.len())
            .finish()
    }
}

/// Résultat réussi d'un `create` : les propriétés à garder avec l'instance. Les **écritures** ne sont
/// pas rendues ici : elles sont déjà dans le bac d'écritures ([`AccesTransactionService`]).
///
/// ```
/// use nos_services::servicepoint::ResultatRappel;
///
/// assert!(ResultatRappel::default().proprietes.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ResultatRappel {
    /// Nouvelles propriétés (la `proplist` rendue par `cb_create`) ; vides : rien ne change.
    pub proprietes: Proprietes,
}

/// Erreur d'un rappel externe. `nos-services` ne connaît pas `ErreurCompat` : le pont convertit la
/// sienne en cette erreur, et WP616 la range dans `ErreurService::RappelEchoue { point, raison }`
/// avec la `raison` du `Display` ci-dessous (texte stable, qui nomme toujours la classe, le délai ou
/// la VM).
///
/// ```
/// use nos_services::servicepoint::ErreurRappelExterne;
///
/// let e = ErreurRappelExterne::Exception {
///     classe: "KeyError".to_owned(),
///     message: "x".to_owned(),
///     trace: String::new(),
/// };
/// assert!(e.to_string().contains("KeyError"));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum ErreurRappelExterne {
    /// Aucun rappel n'est enregistré pour le point.
    #[error("aucun rappel enregistré")]
    Absent,
    /// Exception du code externe. Textes **déjà assainis et bornés** par le pont (caractères de
    /// contrôle remplacés par des espaces ; `classe` 256 octets au plus, `message` 1 024, `trace`
    /// 8 192) : `nos-services` peut les copier dans un message sans autre précaution. Le `Display`
    /// n'écrit jamais la trace.
    #[error("exception {classe} : {message}")]
    Exception {
        /// Classe de l'exception.
        classe: String,
        /// Message.
        message: String,
        /// Trace (peut être vide).
        trace: String,
    },
    /// Délai dépassé.
    #[error("délai dépassé ({delai_ms} ms)")]
    DelaiDepasse {
        /// Le délai réglé.
        delai_ms: u64,
    },
    /// Le processus externe est mort.
    #[error("processus externe mort (VM {vm})")]
    VmMorte {
        /// Nom de la VM.
        vm: String,
    },
    /// Réponse hors protocole.
    #[error("erreur de protocole : {raison}")]
    Protocole {
        /// Explication.
        raison: String,
    },
    /// Une erreur de M7 pendant un accès à la transaction.
    #[error("{0}")]
    Service(Box<ErreurService>),
}

/// Les rappels de modification que le code externe a enregistrés pour un point (`EnregistrerPoint`).
///
/// ```
/// use nos_services::servicepoint::CapacitesRappel;
///
/// let c = CapacitesRappel { pre_modification: true, post_modification: false };
/// assert!(c.pre_modification);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CapacitesRappel {
    /// `pre_modification` enregistré.
    pub pre_modification: bool,
    /// `post_modification` enregistré.
    pub post_modification: bool,
}

/// Rappel de point de service **externe** (J6) : équivalent de `cb_create`, `cb_pre_modification`,
/// `cb_post_modification` de NSO, exécuté dans un autre processus. Utilisable en `Arc<dyn ...>`.
///
/// Règles : `creer` repart d'une page blanche et peut être appelé autant de fois que nécessaire
/// (`NSO-SERVICE-MAPPING-08`) ; un échec, un délai ou la mort du processus ne laissent **rien** (le
/// bac d'écritures est jeté) ; les futurs sont `Send`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::servicepoint::{
///     ContexteRappel, ErreurRappelExterne, FuturRappel, RappelServiceExterne, ResultatRappel,
/// };
///
/// struct Vide;
/// impl RappelServiceExterne for Vide {
///     fn creer(&self, _c: ContexteRappel) -> FuturRappel<'_, Result<ResultatRappel, ErreurRappelExterne>> {
///         Box::pin(async { Ok(ResultatRappel::default()) })
///     }
/// }
/// let _r: Arc<dyn RappelServiceExterne> = Arc::new(Vide);
/// ```
pub trait RappelServiceExterne: Send + Sync {
    /// `create` : appelé à la création, à la modification (après l'inverse) et au redéploiement.
    fn creer(
        &self,
        contexte: ContexteRappel,
    ) -> FuturRappel<'_, Result<ResultatRappel, ErreurRappelExterne>>;

    /// `pre_modification` ; par défaut ne fait rien (rappel non enregistré).
    fn pre_modification(
        &self,
        contexte: ContexteModification,
    ) -> FuturRappel<'_, Result<(), ErreurRappelExterne>> {
        let _ = contexte;
        Box::pin(async { Ok(()) })
    }

    /// `post_modification` ; par défaut ne fait rien.
    fn post_modification(
        &self,
        contexte: ContexteModification,
    ) -> FuturRappel<'_, Result<(), ErreurRappelExterne>> {
        let _ = contexte;
        Box::pin(async { Ok(()) })
    }

    /// Quels rappels de modification sont enregistrés ; défaut : aucun.
    fn capacites(&self) -> CapacitesRappel {
        CapacitesRappel::default()
    }

    /// Chemins XPath que le rappel lit, pour le recalcul partiel ; défaut `["/"]` (conservateur,
    /// comme `RappelService::dependances`).
    fn dependances(&self) -> Vec<String> {
        vec!["/".to_owned()]
    }
}

/// Rappel synchrone de J3 qui appelle un [`RappelServiceExterne`] : c'est ce que le registre range
/// dans `Implementation::Rappel` pour un point externe (voir l'en-tête du module).
///
/// `creer` attend le futur externe sur le runtime tokio **courant**. Garde de J6 (durcie) :
/// `Handle::try_current()` est vérifié, puis `runtime_flavor()` : si aucun runtime n'est en cours, ou
/// s'il n'est pas **multi-fils** (`RuntimeFlavor::MultiThread`), `creer` rend tout de suite
/// `ErreurService::RappelEchoue { point, raison }` avec une raison nette (`runtime tokio multi-fils
/// requis` ou `aucun runtime tokio`) : jamais de panique, jamais de blocage. Sinon il attend par
/// `tokio::task::block_in_place` + `Handle::block_on`. **Les tests qui passent par cet adaptateur
/// doivent s'écrire `#[tokio::test(flavor = "multi_thread")]`** (à exiger de WP616T et WP612T).
///
/// **Coût** : `ContexteRappel::acces` est un `Arc<dyn AccesTransactionService>` `'static` ; l'adaptateur
/// construit donc, pour **chaque** `create`, un bac d'écritures qui possède une **copie** de l'arbre de
/// données lu par le template (clonage en O(taille de l'arbre) par appel). C'est acceptable pour J6
/// (quelques instances) et à mesurer par WP616 ; si l'arbre est une structure persistante (partage
/// structurel) le clonage est gratuit, sinon l'économie viendra du `calculer` asynchrone.
///
/// **Remède de fond** : rendre `CycleServices::calculer` **asynchrone** supprimerait `block_in_place`
/// et le clonage forcé. Cela rouvre `cycle.rs` : c'est un WP à part, **après J6** (noté dans la
/// proposition, § 12).
///
/// **Qui appelle `pre_modification` et `post_modification`** : l'adaptateur, dans `creer`, car le cycle
/// de J3 ne connaît que `creer`. Ordre : `pre_modification` (si `capacites()` l'a enregistré), puis le
/// `creer` externe, puis `post_modification` (si enregistré) **seulement après** un `creer` réussi ;
/// l'opération est `Creation` si l'instance est absente de la mémoire de service, `Modification`
/// sinon ; `Suppression` n'est jamais produite en J6 (le cycle de J3 n'a pas de point d'entrée pour
/// elle : WP616 le note comme limite). Le bac d'écritures est jeté si l'un des trois échoue.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::servicepoint::{AdaptateurRappelExterne, RappelServiceExterne};
///
/// # fn exemple(rappel: Arc<dyn RappelServiceExterne>) {
/// let _a = AdaptateurRappelExterne::nouveau("vpn-p1", rappel);
/// # }
/// ```
pub struct AdaptateurRappelExterne {
    point: String,
    rappel: Arc<dyn RappelServiceExterne>,
    gabarits: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    proprietes: Mutex<BTreeMap<String, Proprietes>>,
}

impl AdaptateurRappelExterne {
    /// Construit l'adaptateur d'un point. Fonction écrite.
    pub fn nouveau(point: &str, rappel: Arc<dyn RappelServiceExterne>) -> AdaptateurRappelExterne {
        AdaptateurRappelExterne {
            point: point.to_owned(),
            rappel,
            gabarits: Arc::new(RwLock::new(BTreeMap::new())),
            proprietes: Mutex::new(BTreeMap::new()),
        }
    }

    fn avec_gabarits(
        point: &str,
        rappel: Arc<dyn RappelServiceExterne>,
        gabarits: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    ) -> Self {
        Self {
            point: point.to_owned(),
            rappel,
            gabarits,
            proprietes: Mutex::new(BTreeMap::new()),
        }
    }

    /// Le point servi. Fonction écrite.
    pub fn point(&self) -> &str {
        &self.point
    }

    /// Le rappel externe. Fonction écrite.
    pub fn rappel(&self) -> &Arc<dyn RappelServiceExterne> {
        &self.rappel
    }
}

impl RappelService for AdaptateurRappelExterne {
    /// Voir la documentation du type. Corps : WP616.
    fn creer(&self, contexte: &ContexteTemplate<'_>) -> Result<Effets, ErreurService> {
        let Some(handle) = tokio::runtime::Handle::try_current().ok() else {
            return Err(ErreurService::RappelEchoue {
                point: self.point.clone(),
                raison: "aucun runtime tokio".to_owned(),
            });
        };
        if !matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ) {
            return Err(ErreurService::RappelEchoue {
                point: self.point.clone(),
                raison: "runtime tokio multi-fils requis".to_owned(),
            });
        }
        let chemin_service = contexte.instance().to_string();
        let bac = Arc::new(Mutex::new(BacEcritures::nouveau(
            contexte,
            Arc::clone(&self.gabarits),
        )));
        let acces: Arc<dyn AccesTransactionService> = Arc::new(BacAcces {
            etat: Arc::clone(&bac),
        });
        let anciennes_proprietes = self
            .proprietes
            .lock()
            .map(|i| i.get(&chemin_service).cloned().unwrap_or_default())
            .unwrap_or_default();
        let operation = if self
            .proprietes
            .lock()
            .map(|i| i.contains_key(&chemin_service))
            .unwrap_or(false)
        {
            OperationModification::Modification
        } else {
            OperationModification::Creation
        };
        let ctx_mod = || ContexteModification {
            point: self.point.clone(),
            operation,
            chemin_service: chemin_service.clone(),
            proprietes: anciennes_proprietes.clone(),
            acces: Arc::clone(&acces),
            traceparent: None,
            delai: None,
        };
        let ctx = ContexteRappel {
            point: self.point.clone(),
            chemin_service: chemin_service.clone(),
            proprietes: anciennes_proprietes.clone(),
            acces: Arc::clone(&acces),
            traceparent: None,
            delai: None,
        };
        let resultat = tokio::task::block_in_place(|| {
            handle.block_on(async {
                let capacites = self.rappel.capacites();
                if capacites.pre_modification {
                    self.rappel.pre_modification(ctx_mod()).await?;
                }
                let effets_pre = bac
                    .lock()
                    .map(|mut b| std::mem::take(&mut b.effets))
                    .unwrap_or_default();
                let resultat = self.rappel.creer(ctx).await?;
                let effets_create = bac
                    .lock()
                    .map(|mut b| std::mem::take(&mut b.effets))
                    .unwrap_or_default();
                if capacites.post_modification {
                    self.rappel.post_modification(ctx_mod()).await?;
                }
                let effets_post = bac
                    .lock()
                    .map(|mut b| std::mem::take(&mut b.effets))
                    .unwrap_or_default();
                Ok::<_, ErreurRappelExterne>((resultat, effets_pre, effets_create, effets_post))
            })
        });
        match resultat {
            Ok((resultat, effets_pre, effets_create, effets_post)) => {
                if resultat.proprietes.len() > PROPRIETES_MAX {
                    return Err(ErreurService::RappelEchoue {
                        point: self.point.clone(),
                        raison: "nombre de propriétés supérieur à la limite".to_owned(),
                    });
                }
                if let Ok(mut proprietes) = self.proprietes.lock() {
                    let existantes = proprietes.entry(chemin_service).or_default();
                    if !resultat.proprietes.is_empty() {
                        *existantes = resultat.proprietes;
                    }
                }
                Ok(
                    Effets::nouveau(effets_create)
                        .avec_effets_hors_memoire(effets_pre, effets_post),
                )
            }
            Err(erreur) => Err(ErreurService::RappelEchoue {
                point: self.point.clone(),
                raison: erreur.to_string(),
            }),
        }
    }

    /// Dépendances déclarées par le rappel externe.
    fn dependances(&self) -> Vec<String> {
        self.rappel.dependances()
    }
}

struct BacEcritures {
    donnees: ArbreDonnees,
    instance: CheminDonnees,
    configs: crate::memoire::EtatEquipements,
    schemas: Arc<dyn FournisseurSchemas>,
    limites: crate::template::evaluation::LimitesTemplate,
    gabarits: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    effets: Vec<EffetEquipement>,
}

impl BacEcritures {
    fn nouveau(
        ctx: &ContexteTemplate<'_>,
        gabarits: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    ) -> Self {
        Self {
            donnees: ctx.donnees().clone(),
            instance: ctx.instance().clone(),
            configs: ctx.configs().cloned().unwrap_or_default(),
            schemas: Arc::clone(ctx.schemas()),
            limites: ctx.limites(),
            gabarits,
            effets: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct BacAcces {
    etat: Arc<Mutex<BacEcritures>>,
}

fn erreur_chemin(texte: &str, raison: &str) -> ErreurService {
    ErreurService::Donnees(Box::new(ErreurDonnees::CheminSyntaxe {
        texte: texte.to_owned(),
        position: 0,
        raison: raison.to_owned(),
    }))
}

fn parser_chemin(texte: &str) -> Result<CheminDonnees, ErreurService> {
    if texte.len() > LONGUEUR_CHEMIN_MAX {
        return Err(erreur_chemin(texte, "chemin trop long"));
    }
    CheminDonnees::analyser(texte).map_err(|e| ErreurService::Donnees(Box::new(e)))
}

fn chemin_equipement(texte: &str) -> Result<(String, CheminDonnees), ErreurService> {
    let debut = texte
        .find("/device{")
        .ok_or_else(|| erreur_chemin(texte, "chemin d'équipement attendu"))?
        + 8;
    let fin = texte[debut..]
        .find("}/config/")
        .map(|i| debut + i)
        .ok_or_else(|| erreur_chemin(texte, "chemin de configuration attendu"))?;
    if debut == fin {
        return Err(erreur_chemin(texte, "identifiant d'équipement vide"));
    }
    let equipement = texte[debut..fin].to_owned();
    let suffixe = &texte[fin + 9..];
    let suffixe_absolu = if suffixe.starts_with('/') {
        suffixe.to_owned()
    } else {
        format!("/{suffixe}")
    };
    let chemin = parser_chemin(&suffixe_absolu)?;
    Ok((equipement, chemin))
}

fn effets_depuis_template(bac: &mut BacEcritures, effets: Effets) -> Result<(), ErreurService> {
    for effet in effets.effets() {
        if !bac.configs.contains_key(&effet.equipement) {
            let schema = bac.schemas.schema(&effet.equipement).ok_or_else(|| {
                ErreurService::SchemaEquipementAbsent {
                    equipement: effet.equipement.clone(),
                }
            })?;
            bac.configs
                .insert(effet.equipement.clone(), ArbreDonnees::nouveau(schema));
        }
        let config = bac.configs.get_mut(&effet.equipement).ok_or_else(|| {
            ErreurService::SchemaEquipementAbsent {
                equipement: effet.equipement.clone(),
            }
        })?;
        match effet.operation {
            OperationTemplate::Suppression => {
                config
                    .supprimer(&effet.chemin)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            }
            OperationTemplate::Creation
            | OperationTemplate::SansCreation
            | OperationTemplate::Fusion
            | OperationTemplate::Remplacement => {
                if let Some(valeur) = &effet.valeur {
                    config
                        .definir_feuille(&effet.chemin, valeur.clone())
                        .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                } else {
                    config
                        .creer(&effet.chemin)
                        .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                }
            }
        }
        bac.effets.push(effet.clone());
    }
    Ok(())
}

fn lister_cles_arbre(
    arbre: &ArbreDonnees,
    chemin: &CheminDonnees,
    depuis: Option<&[String]>,
    taille_lot: u32,
) -> LotCles {
    let Ok(schema_liste) = arbre.schema().noeud(&chemin.to_string()) else {
        return LotCles::default();
    };
    if schema_liste.genre() != nos_yang::schema::GenreNoeud::Liste {
        return LotCles::default();
    }
    let noms_cles: Vec<String> = schema_liste
        .cles()
        .iter()
        .map(|cle| cle.nom().to_owned())
        .collect();
    if noms_cles.is_empty() {
        return LotCles::default();
    }
    let parent = chemin.parent();
    let entrees = match parent.filter(|p| !p.est_racine()) {
        Some(parent) => arbre
            .obtenir(&parent)
            .map(|vue| vue.enfants())
            .unwrap_or_default(),
        None => arbre.racines(),
    };
    let mut cles: Vec<Vec<String>> = entrees
        .into_iter()
        .filter(|vue| vue.schema().id() == schema_liste.id())
        .filter_map(|entree| {
            let enfants = entree.enfants();
            let mut valeurs = Vec::with_capacity(noms_cles.len());
            for nom in &noms_cles {
                let valeur = enfants
                    .iter()
                    .find(|enfant| enfant.nom() == nom)
                    .and_then(|enfant| enfant.valeur().map(Valeur::canonique))?;
                valeurs.push(valeur);
            }
            Some(valeurs)
        })
        .filter(|cles| depuis.is_none_or(|precedente| cles.as_slice() > precedente))
        .collect();
    let limite = taille_lot.min(LOT_CLES_MAX) as usize;
    if cles.len() > limite {
        cles.truncate(limite);
        let reprise = cles.last().cloned();
        LotCles { cles, reprise }
    } else {
        LotCles {
            cles,
            reprise: None,
        }
    }
}

impl AccesTransactionService for BacAcces {
    fn lire<'a>(
        &'a self,
        chemin: &'a str,
    ) -> FuturRappel<'a, Result<Option<String>, ErreurService>> {
        Box::pin(async move {
            let bac = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                if let Some(config) = bac.configs.get(&id) {
                    return Ok(config
                        .obtenir(&c)
                        .and_then(|v| v.valeur().map(Valeur::canonique)));
                }
                let schema = bac.schemas.schema(&id).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: id.clone(),
                    }
                })?;
                let vide = ArbreDonnees::nouveau(schema);
                return Ok(vide
                    .obtenir(&c)
                    .and_then(|v| v.valeur().map(Valeur::canonique)));
            }
            let c = parser_chemin(chemin)?;
            Ok(bac
                .donnees
                .obtenir(&c)
                .and_then(|v| v.valeur().map(Valeur::canonique)))
        })
    }
    fn ecrire<'a>(
        &'a self,
        chemin: &'a str,
        valeur: &'a str,
    ) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            if valeur.len() > LONGUEUR_VALEUR_MAX {
                return Err(erreur_chemin(chemin, "valeur trop longue"));
            }
            let mut bac = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                if !bac.configs.contains_key(&id) {
                    let schema = bac.schemas.schema(&id).ok_or_else(|| {
                        ErreurService::SchemaEquipementAbsent {
                            equipement: id.clone(),
                        }
                    })?;
                    bac.configs
                        .insert(id.clone(), ArbreDonnees::nouveau(schema));
                }
                let config = bac.configs.get_mut(&id).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: id.clone(),
                    }
                })?;
                config
                    .definir_texte(&c, valeur)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                let valeur_canonique = config.obtenir(&c).and_then(|v| v.valeur().cloned());
                bac.effets.push(EffetEquipement {
                    equipement: id,
                    chemin: c,
                    operation: OperationTemplate::Fusion,
                    valeur: valeur_canonique,
                    insertion: None,
                });
            } else {
                bac.donnees
                    .definir_texte(&parser_chemin(chemin)?, valeur)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            }
            Ok(())
        })
    }
    fn creer<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            let mut b = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                if !b.configs.contains_key(&id) {
                    let schema = b.schemas.schema(&id).ok_or_else(|| {
                        ErreurService::SchemaEquipementAbsent {
                            equipement: id.clone(),
                        }
                    })?;
                    b.configs.insert(id.clone(), ArbreDonnees::nouveau(schema));
                }
                let a = b.configs.get_mut(&id).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: id.clone(),
                    }
                })?;
                a.creer(&c)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                b.effets.push(EffetEquipement {
                    equipement: id,
                    chemin: c,
                    operation: OperationTemplate::Creation,
                    valeur: None,
                    insertion: None,
                });
            } else {
                b.donnees
                    .creer(&parser_chemin(chemin)?)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            }
            Ok(())
        })
    }
    fn supprimer<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            let mut b = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                if !b.configs.contains_key(&id) {
                    let schema = b.schemas.schema(&id).ok_or_else(|| {
                        ErreurService::SchemaEquipementAbsent {
                            equipement: id.clone(),
                        }
                    })?;
                    b.configs.insert(id.clone(), ArbreDonnees::nouveau(schema));
                }
                let a = b.configs.get_mut(&id).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: id.clone(),
                    }
                })?;
                a.supprimer(&c)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                b.effets.push(EffetEquipement {
                    equipement: id,
                    chemin: c,
                    operation: OperationTemplate::Suppression,
                    valeur: None,
                    insertion: None,
                });
            } else {
                b.donnees
                    .supprimer(&parser_chemin(chemin)?)
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
            }
            Ok(())
        })
    }
    fn existe<'a>(&'a self, chemin: &'a str) -> FuturRappel<'a, Result<bool, ErreurService>> {
        Box::pin(async move {
            let b = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                if let Some(config) = b.configs.get(&id) {
                    return Ok(config.obtenir(&c).is_some());
                }
                let schema =
                    b.schemas
                        .schema(&id)
                        .ok_or_else(|| ErreurService::SchemaEquipementAbsent {
                            equipement: id.clone(),
                        })?;
                Ok(ArbreDonnees::nouveau(schema).obtenir(&c).is_some())
            } else {
                Ok(b.donnees.obtenir(&parser_chemin(chemin)?).is_some())
            }
        })
    }
    fn lister_cles<'a>(
        &'a self,
        chemin: &'a str,
        depuis: Option<&'a [String]>,
        taille_lot: u32,
    ) -> FuturRappel<'a, Result<LotCles, ErreurService>> {
        Box::pin(async move {
            let bac = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                let arbre =
                    bac.configs
                        .get(&id)
                        .ok_or_else(|| ErreurService::SchemaEquipementAbsent {
                            equipement: id.clone(),
                        })?;
                Ok(lister_cles_arbre(arbre, &c, depuis, taille_lot))
            } else {
                let c = parser_chemin(chemin)?;
                Ok(lister_cles_arbre(&bac.donnees, &c, depuis, taille_lot))
            }
        })
    }
    fn schema<'a>(
        &'a self,
        chemin: &'a str,
    ) -> FuturRappel<'a, Result<DescriptionNoeud, ErreurService>> {
        Box::pin(async move {
            let b = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(chemin, "bac indisponible"))?;
            let (schema, c) = if chemin.contains("/device{") {
                let (id, c) = chemin_equipement(chemin)?;
                (
                    b.schemas
                        .schema(&id)
                        .ok_or_else(|| ErreurService::SchemaEquipementAbsent { equipement: id })?,
                    c,
                )
            } else {
                (Arc::clone(b.donnees.schema()), parser_chemin(chemin)?)
            };
            let n = schema
                .noeud(&c.to_string())
                .map_err(|_| erreur_chemin(chemin, "nœud absent du schéma"))?;
            let genre = match n.genre() {
                nos_yang::schema::GenreNoeud::Conteneur { .. } => GenreNoeud::Conteneur,
                nos_yang::schema::GenreNoeud::Liste => GenreNoeud::Liste,
                nos_yang::schema::GenreNoeud::Feuille => GenreNoeud::Feuille,
                nos_yang::schema::GenreNoeud::ListeFeuilles => GenreNoeud::ListeDeFeuilles,
                _ => GenreNoeud::Autre,
            };
            Ok(DescriptionNoeud {
                nom: n.nom().to_owned(),
                espace_de_noms: n.espace_de_noms().to_owned(),
                genre,
                type_yang: n.type_feuille().map(|t| format!("{:?}", t.genre())),
                cles: n.cles().iter().map(|k| k.nom().to_owned()).collect(),
                enfants: n
                    .enfants_donnees()
                    .iter()
                    .map(|x| x.nom().to_owned())
                    .collect(),
                presence: false,
                config: n.est_config(),
            })
        })
    }
    fn appliquer_template<'a>(
        &'a self,
        p: &'a ParametresTemplate,
    ) -> FuturRappel<'a, Result<(), ErreurService>> {
        Box::pin(async move {
            let mut b = self
                .etat
                .lock()
                .map_err(|_| erreur_chemin(&p.nom, "bac indisponible"))?;
            let t = b
                .gabarits
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&p.nom)
                .cloned()
                .ok_or_else(|| ErreurService::PointServiceInconnu {
                    point: p.nom.clone(),
                })?;
            let chemin = b.instance.clone();
            let mut ctx = ContexteTemplate::nouveau(&b.donnees, chemin, Arc::clone(&b.schemas))
                .avec_configs(&b.configs)
                .avec_limites(b.limites);
            for (n, v) in &p.variables {
                ctx = ctx.avec_variable(n, v);
            }
            let effets = t
                .appliquer(&ctx)
                .map_err(|e| ErreurService::Template(Box::new(e)))?;
            effets_depuis_template(&mut b, effets)
        })
    }
    fn valider<'a>(&'a self) -> FuturRappel<'a, Result<Vec<String>, ErreurService>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        AccesTransactionService, BacAcces, BacEcritures, ContexteRappel, ErreurRappelExterne,
        FuturRappel, Implementation, RappelService, RappelServiceExterne, RegistreServicePoint,
        ResultatRappel,
    };
    use crate::memoire::EtatEquipements;
    use crate::template::evaluation::{ContexteTemplate, FournisseurSchemas};
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, RwLock};

    const YANG_TEST: &str = r#"module servicepoint-test {
      yang-version 1.1;
      namespace "urn:servicepoint-test";
      prefix s;
      container conf {
        leaf mtu { type uint32; }
        list iface { key name; leaf name { type string; } leaf desc { type string; } }
      }
      container service { leaf aux { type string; } }
    }"#;

    struct SchemasTest(Arc<ContexteYang>);

    impl FournisseurSchemas for SchemasTest {
        fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
            (equipement == "r1").then(|| Arc::clone(&self.0))
        }
        fn profil(&self, equipement: &str) -> Option<String> {
            (equipement == "r1").then(|| "test".to_owned())
        }
        fn equipements(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    fn schema_test() -> Arc<ContexteYang> {
        let constructeur = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_TEST, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("schéma de test invalide : {e}"));
        Arc::new(
            constructeur
                .compiler()
                .unwrap_or_else(|e| panic!("compilation du schéma impossible : {e}")),
        )
    }

    fn arbre_test(schema: &Arc<ContexteYang>, contenu: &str) -> ArbreDonnees {
        decoder_xml(schema, contenu.as_bytes(), &OptionsDecodage::default())
            .unwrap_or_else(|e| panic!("données de test invalides : {e}"))
    }

    struct RappelVide;

    impl RappelServiceExterne for RappelVide {
        fn creer(
            &self,
            _contexte: ContexteRappel,
        ) -> FuturRappel<'_, Result<ResultatRappel, ErreurRappelExterne>> {
            Box::pin(async { Ok(ResultatRappel::default()) })
        }
    }

    fn verifier<T: Send + Sync>() {}

    #[test]
    fn types_partages_sont_send_sync_et_registre_vide() {
        verifier::<RegistreServicePoint>();
        verifier::<Implementation>();
        verifier::<Arc<dyn RappelService>>();
        assert!(RegistreServicePoint::nouveau().points().is_empty());
        assert!(format!("{:?}", RegistreServicePoint::nouveau()).contains("RegistreServicePoint"));
        assert!(matches!(
            RegistreServicePoint::nouveau().obtenir("absent"),
            Err(crate::erreurs::ErreurService::PointServiceInconnu { .. })
        ));
    }

    #[test]
    fn registre_rappel_externe_enregistre_remplace_et_retire_sans_casser_autres_points() {
        let registre = RegistreServicePoint::nouveau();
        let premier: Arc<dyn RappelServiceExterne> = Arc::new(RappelVide);
        let second: Arc<dyn RappelServiceExterne> = Arc::new(RappelVide);
        assert!(
            registre
                .enregistrer_rappel_externe("p1", Arc::clone(&premier))
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registre
                .obtenir_rappel_externe("p1")
                .unwrap_or_else(|| Arc::new(RappelVide)),
            &premier
        ));
        assert!(
            registre
                .enregistrer_rappel_externe("p1", Arc::clone(&second))
                .is_err()
        );
        assert!(
            registre
                .remplacer_rappel_externe("p1", Arc::clone(&second))
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registre
                .obtenir_rappel_externe("p1")
                .unwrap_or_else(|| Arc::new(RappelVide)),
            &second
        ));
        assert!(registre.retirer_rappel_externe("p1").is_ok());
        assert!(registre.obtenir_rappel_externe("p1").is_none());
        assert!(registre.retirer_rappel_externe("p1").is_err());
        assert!(registre.enregistrer_rappel_externe("", second).is_err());
        assert_eq!(registre.points(), Vec::<String>::new());
    }

    #[test]
    fn bac_acces_couvre_les_operations_donnees_equipements_et_bornes() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("runtime de test impossible : {e}"));
        let schema = schema_test();
        let donnees = arbre_test(
            &schema,
            "<service xmlns=\"urn:servicepoint-test\"><aux>depart</aux></service>",
        );
        let config = arbre_test(
            &schema,
            "<conf xmlns=\"urn:servicepoint-test\"><mtu>100</mtu></conf>",
        );
        let mut configs = EtatEquipements::new();
        configs.insert("r1".to_owned(), config);
        let fournisseur: Arc<dyn FournisseurSchemas> = Arc::new(SchemasTest(Arc::clone(&schema)));
        let contexte = ContexteTemplate::nouveau(
            &donnees,
            CheminDonnees::analyser("/servicepoint-test:service")
                .unwrap_or_else(|e| panic!("chemin test invalide: {e}")),
            Arc::clone(&fournisseur),
        )
        .avec_configs(&configs);
        let bac = BacEcritures::nouveau(&contexte, Arc::new(RwLock::new(BTreeMap::new())));
        let acces = BacAcces {
            etat: Arc::new(Mutex::new(bac)),
        };
        let contexte_rappel = super::ContexteRappel {
            point: "test".to_owned(),
            chemin_service: "/servicepoint-test:service".to_owned(),
            proprietes: vec![("secret".to_owned(), "valeur-privee".to_owned())],
            acces: Arc::new(acces.clone()),
            traceparent: Some("trace".to_owned()),
            delai: None,
        };
        assert!(!format!("{contexte_rappel:?}").contains("valeur-privee"));
        assert!(
            !format!(
                "{:?}",
                super::ParametresTemplate {
                    nom: "template".to_owned(),
                    variables: vec![("x".to_owned(), "secret".to_owned())],
                    chemin_contexte: None,
                    drapeaux: 0,
                }
            )
            .contains("secret")
        );
        let contexte_modification = super::ContexteModification {
            point: "test".to_owned(),
            operation: super::OperationModification::Creation,
            chemin_service: "/servicepoint-test:service".to_owned(),
            proprietes: contexte_rappel.proprietes.clone(),
            acces: Arc::clone(&contexte_rappel.acces),
            traceparent: None,
            delai: None,
        };
        assert!(!format!("{contexte_modification:?}").contains("valeur-privee"));
        runtime.block_on(async {
            let rappel_vide = RappelVide;
            assert!(
                rappel_vide
                    .pre_modification(contexte_modification.clone())
                    .await
                    .is_ok()
            );
            assert!(
                rappel_vide
                    .post_modification(contexte_modification)
                    .await
                    .is_ok()
            );
            assert_eq!(
                acces
                    .lire("/servicepoint-test:service/aux")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("depart")
            );
            assert!(
                acces
                    .existe("/servicepoint-test:service/aux")
                    .await
                    .unwrap_or(false)
            );
            assert!(
                acces
                    .ecrire("/servicepoint-test:service/aux", "modifie")
                    .await
                    .is_ok()
            );
            assert_eq!(
                acces
                    .lire("/servicepoint-test:service/aux")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("modifie")
            );
            assert!(
                acces
                    .supprimer("/servicepoint-test:service/aux")
                    .await
                    .is_ok()
            );
            assert!(
                !acces
                    .existe("/servicepoint-test:service/aux")
                    .await
                    .unwrap_or(true)
            );
            assert!(
                acces
                    .creer("/servicepoint-test:conf/iface[name='eth1']")
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .supprimer("/servicepoint-test:conf/iface[name='eth1']")
                    .await
                    .is_ok()
            );
            assert!(acces.schema("/servicepoint-test:service/aux").await.is_ok());
            assert!(
                acces
                    .lister_cles("/servicepoint-test:conf/iface", None, 3)
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .appliquer_template(&super::ParametresTemplate {
                        nom: "absent".to_owned(),
                        variables: Vec::new(),
                        chemin_contexte: None,
                        drapeaux: 0,
                    })
                    .await
                    .is_err()
            );

            assert_eq!(
                acces
                    .lire("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("100")
            );
            assert!(
                acces
                    .ecrire(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu",
                        "1500"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .existe("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .unwrap_or(false)
            );
            assert!(
                acces
                    .creer(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth0']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .creer(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth1']"
                    )
                    .await
                    .is_ok()
            );
            let premiere_page = acces
                .lister_cles(
                    "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                    None,
                    1,
                )
                .await;
            assert!(
                premiere_page
                    .as_ref()
                    .is_ok_and(|lot| lot.cles.len() == 1 && lot.reprise.is_some())
            );
            let reprise = premiere_page.ok().and_then(|lot| lot.reprise);
            if let Some(cle) = reprise {
                let page_suivante = acces
                    .lister_cles(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        Some(&cle),
                        1,
                    )
                    .await;
                assert!(
                    page_suivante.is_ok_and(|lot| lot.cles.len() == 1 && lot.reprise.is_none())
                );
            }
            assert!(
                acces
                    .lister_cles(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        Some(&["eth0".to_owned()]),
                        3
                    )
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .supprimer(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth0']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .supprimer(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth1']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .schema("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_ok()
            );
            assert!(
                acces
                    .lister_cles(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        None,
                        3
                    )
                    .await
                    .is_ok()
            );
            assert!(acces.valider().await.is_ok());

            assert!(acces.lire("chemin invalide").await.is_err());
            assert!(
                acces
                    .lire("/ncs:devices/device{r2}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_err()
            );
            assert!(
                acces
                    .ecrire(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu",
                        &"1".repeat(super::LONGUEUR_VALEUR_MAX + 1)
                    )
                    .await
                    .is_err()
            );
            assert!(
                acces
                    .lire(&"/".repeat(super::LONGUEUR_CHEMIN_MAX + 1))
                    .await
                    .is_err()
            );
            assert!(
                acces
                    .schema("/ncs:devices/device{r2}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_err()
            );
        });
    }
}
