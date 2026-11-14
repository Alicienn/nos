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
use std::sync::{Arc, RwLock};
use std::time::Duration;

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
#[derive(Default)]
pub struct RegistreServicePoint {
    points: RwLock<BTreeMap<String, Implementation>>,
    /// J6 : rappels externes, par point (les mêmes points sont aussi dans `points`, sous forme
    /// d'adaptateur).
    externes: RwLock<BTreeMap<String, Arc<dyn RappelServiceExterne>>>,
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
        self.enregistrer(&point, Implementation::TemplateSeul(Arc::new(template)))?;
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
        let _ = (point, rappel);
        unimplemented!("WP616")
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
        let _ = point;
        unimplemented!("WP616")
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
        let _ = (point, rappel);
        unimplemented!("WP616")
    }

    /// **J6.** Le rappel externe d'un point, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::RegistreServicePoint) {
    /// let _rappel = r.obtenir_rappel_externe("vpn-p1");
    /// # }
    /// ```
    pub fn obtenir_rappel_externe(&self, point: &str) -> Option<Arc<dyn RappelServiceExterne>> {
        let _ = point;
        unimplemented!("WP616")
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
}

impl AdaptateurRappelExterne {
    /// Construit l'adaptateur d'un point. Fonction écrite.
    pub fn nouveau(point: &str, rappel: Arc<dyn RappelServiceExterne>) -> AdaptateurRappelExterne {
        AdaptateurRappelExterne {
            point: point.to_owned(),
            rappel,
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
        let _ = contexte;
        unimplemented!("WP616")
    }

    /// Dépendances déclarées par le rappel externe.
    fn dependances(&self) -> Vec<String> {
        self.rappel.dependances()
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
