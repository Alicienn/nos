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
//! [`ExternalServiceCallback`] ; `nos-compat` l'implémente (`PythonBridge::callback_for`), `nos-services` ne
//! dépend jamais de `nos-compat`. Le trait s'utilise en `Arc<dyn ...>` : ses méthodes rendent des
//! futurs boxés ([`FutureCallback`]), sans macro de traits asynchrones.
//!
//! **Choix du contrat : l'enum [`Implementation`] ne change pas.** Le cycle de J3 (`cycle.rs`) la
//! filtre par un `match` exhaustif et se calcule en synchrone ; ajouter une variante casserait la
//! compilation de fichiers qui ne sont pas à ce WP.
//! [`ServicePointRegistry::record_external_callback`] enregistre donc, dans la table de J3, une
//! `Implementation::Callback` qui contient un [`ExternalCallbackAdapter`] (rappel synchrone qui attend
//! le futur externe sur le runtime tokio courant). La question est posée dans la proposition WP601.
//!
//! Toute écriture du rappel passe par [`ServiceTransactionAccess`] : c'est un **bac d'écritures** de
//! l'appel, jeté en cas d'erreur ou de délai, qui devient la mémoire de service en cas de succès.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use crate::errors::ServiceError;
use crate::errors::{TemplateError, PositionTemplate};
use crate::template::OperationTemplate;
use crate::template::evaluation::DeviceEffect;
use crate::template::evaluation::{TemplateContext, Effects, SchemasProvider};
use crate::template::{Template, CallbackType};
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::errors::DataError;
use nos_data::value::DataValue;

/// Rappel Rust d'un point de service (équivalent du `create` de NSO, `NSO-SERVICE-MAPPING-06`,
/// `-07`). Il reçoit le contexte (données, instance, schémas, configs) et rend les effets ; il ne
/// doit **ni** écrire quelque part **ni** dépendre de l'heure ou du hasard (déterminisme,
/// `NSO-SERVICE-FASTMAP-03`). Une erreur se rend par `ServiceError::CallbackFailed`.
///
/// ```no_run
/// use nos_services::servicepoint::ServiceCallback;
/// use nos_services::template::evaluation::{TemplateContext, Effects};
/// use nos_services::errors::ServiceError;
///
/// struct Empty;
/// impl ServiceCallback for Empty {
///     fn create(&self, _context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
///         Ok(Effects::new(Vec::new()))
///     }
/// }
/// ```
pub trait ServiceCallback: Send + Sync {
    /// Calcule les effets de l'instance du contexte.
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError>;

    /// Chemins XPath (textes) des données que le rappel lit. Défaut : `["/"]`, c'est-à-dire « tout »
    /// (le recalcul est alors conservateur).
    fn dependencies(&self) -> Vec<String> {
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
/// let i = Implementation::OnlyTemplate(t);
/// assert!(matches!(i, Implementation::OnlyTemplate(_)));
/// # }
/// ```
#[derive(Clone)]
pub enum Implementation {
    /// Service sans code : le template seul (`NSO-SERVICE-MODEL-08`).
    OnlyTemplate(Arc<Template>),
    /// Rappel Rust.
    Callback(Arc<dyn ServiceCallback>),
}

impl fmt::Debug for Implementation {
    /// Nature seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Implementation::OnlyTemplate(t) => write!(f, "TemplateSeul({})", t.name()),
            Implementation::Callback(_) => f.write_str("Rappel"),
        }
    }
}

/// Registre des points de service, partagé (`Arc`) entre fils : tous les accès prennent `&self`.
///
/// ```
/// use nos_services::servicepoint::ServicePointRegistry;
///
/// let _r = ServicePointRegistry::new();
/// ```
#[derive(Default)]
pub struct ServicePointRegistry {
    points: RwLock<BTreeMap<String, Implementation>>,
    /// J6 : rappels externes, par point (les mêmes points sont aussi dans `points`, sous forme
    /// d'adaptateur).
    external_items: RwLock<BTreeMap<String, Arc<dyn ExternalServiceCallback>>>,
    templates: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
}

impl fmt::Debug for ServicePointRegistry {
    /// Les noms des points seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistreServicePoint")
            .field("points", &self.points())
            .field(
                "externes",
                &self
                    .external_items
                    .read()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .len(),
            )
            .finish()
    }
}

impl ServicePointRegistry {
    /// Registre vide. Fonction écrite.
    pub fn new() -> ServicePointRegistry {
        ServicePointRegistry::default()
    }

    /// Enregistre l'implémentation d'un point, **atomiquement** : si deux fils se disputent un point,
    /// exactement un réussit. Un verrou empoisonné est repris, jamais de panique.
    ///
    /// # Erreurs
    ///
    /// Dans l'ordre : `UnknownServicePoint { point: "" }` (nom vide), `ServicePointAlreadyRecorded`
    /// (point déjà pris, **quelle que soit** la nature des deux implémentations ; la première reste).
    ///
    /// ```no_run
    /// # use nos_services::servicepoint::*;
    /// # fn exemple(r: &ServicePointRegistry, i: Implementation) -> Result<(), nos_services::errors::ServiceError> {
    /// r.record("vpn-p1", i)?;
    /// # Ok(()) }
    /// ```
    pub fn record(
        &self,
        point: &str,
        implementation: Implementation,
    ) -> Result<(), ServiceError> {
        if point.is_empty() {
            return Err(ServiceError::UnknownServicePoint {
                point: String::new(),
            });
        }

        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) {
            return Err(ServiceError::ServicePointAlreadyRecorded {
                point: point.to_owned(),
            });
        }
        points.insert(point.to_owned(), implementation);
        Ok(())
    }

    /// L'implémentation d'un point. Erreur : `UnknownServicePoint`.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::ServicePointRegistry) -> Result<(), nos_services::errors::ServiceError> {
    /// let _i = r.obtain("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn obtain(&self, point: &str) -> Result<Implementation, ServiceError> {
        self.points
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(point)
            .cloned()
            .ok_or_else(|| ServiceError::UnknownServicePoint {
                point: point.to_owned(),
            })
    }

    /// Les points enregistrés, triés.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::ServicePointRegistry) {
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
    /// dans l'ordre : `Template(InvalidRoot)` (pas d'attribut `servicepoint`, ou attribut vide),
    /// `Template(InstructionNotSupported { name: "cbtype" })` (type de rappel autre que `create`),
    /// `ServicePointAlreadyRecorded`. Rien n'est enregistré en cas d'erreur.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::ServicePointRegistry, t: nos_services::template::Template) -> Result<(), nos_services::errors::ServiceError> {
    /// let point = r.record_template(t)?;
    /// println!("{point}");
    /// # Ok(()) }
    /// ```
    pub fn record_template(&self, template: Template) -> Result<String, ServiceError> {
        let Some(point) = template.servicepoint().filter(|point| !point.is_empty()) else {
            let position = match template.root() {
                crate::template::NodeTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::new_value(template.name(), 1, 1),
            };
            return Err(ServiceError::Template(Box::new(
                TemplateError::InvalidRoot { position },
            )));
        };
        let point = point.to_owned();
        if template.callback_type() != CallbackType::Create {
            let position = match template.root() {
                crate::template::NodeTemplate::Element { position, .. } => position.clone(),
                _ => PositionTemplate::new_value(template.name(), 1, 1),
            };
            return Err(ServiceError::Template(Box::new(
                TemplateError::InstructionNotSupported {
                    position,
                    name: "cbtype".to_owned(),
                },
            )));
        }
        let template = Arc::new(template);
        self.record(&point, Implementation::OnlyTemplate(Arc::clone(&template)))?;
        self.templates
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(template.name().to_owned(), template);
        Ok(point)
    }
}

impl ServicePointRegistry {
    /// **J6.** Enregistre un rappel externe pour un point, **atomiquement** et dans la même table que
    /// J3 (sous la forme d'un [`ExternalCallbackAdapter`]) : un second enregistrement du même point,
    /// quelle que soit la nature du premier (template, rappel Rust ou externe), est refusé et le
    /// premier reste en service (cas R17 de WP616T).
    ///
    /// # Erreurs
    ///
    /// Dans l'ordre : `UnknownServicePoint { point: "" }` (nom vide), `ServicePointAlreadyRecorded`.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::*;
    /// # fn exemple(r: &ServicePointRegistry, callback: Arc<dyn ExternalServiceCallback>) -> Result<(), nos_services::errors::ServiceError> {
    /// r.record_external_callback("vpn-p1", callback)?;
    /// # Ok(()) }
    /// ```
    pub fn record_external_callback(
        &self,
        point: &str,
        callback: Arc<dyn ExternalServiceCallback>,
    ) -> Result<(), ServiceError> {
        if point.is_empty() {
            return Err(ServiceError::UnknownServicePoint {
                point: String::new(),
            });
        }
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) {
            return Err(ServiceError::ServicePointAlreadyRecorded {
                point: point.to_owned(),
            });
        }
        let adapter: Arc<dyn ServiceCallback> = Arc::new(ExternalCallbackAdapter::with_templates(
            point,
            Arc::clone(&callback),
            Arc::clone(&self.templates),
        ));
        points.insert(point.to_owned(), Implementation::Callback(adapter));
        self.external_items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(point.to_owned(), callback);
        Ok(())
    }

    /// **J6.** Retire le rappel externe d'un point (rechargement d'un paquet). Un appel **en vol** garde
    /// l'ancien rappel (il en tient un `Arc`) ; les suivants voient le nouveau, enregistré ensuite.
    /// Jamais d'état mélangé (cas R18).
    ///
    /// # Erreurs
    ///
    /// `UnknownServicePoint` si le point n'a pas de rappel externe (un template ou un rappel Rust
    /// n'est **pas** retiré par cette méthode).
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::ServicePointRegistry) -> Result<(), nos_services::errors::ServiceError> {
    /// r.remove_external_callback("vpn-p1")?;
    /// # Ok(()) }
    /// ```
    pub fn remove_external_callback(&self, point: &str) -> Result<(), ServiceError> {
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut external_items = self
            .external_items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if external_items.remove(point).is_none() {
            return Err(ServiceError::UnknownServicePoint {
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
    /// autre implémentation, la méthode l'enregistre (comme `record_external_callback`).
    ///
    /// # Erreurs
    ///
    /// `UnknownServicePoint { point: "" }` (nom vide) ; `ServicePointAlreadyRecorded` si le point est servi
    /// par un template ou un rappel Rust (non externe) : rien ne change.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_services::servicepoint::*;
    /// # fn exemple(r: &ServicePointRegistry, callback: Arc<dyn ExternalServiceCallback>) -> Result<(), nos_services::errors::ServiceError> {
    /// r.replace_external_callback("vpn-p1", callback)?;
    /// # Ok(()) }
    /// ```
    pub fn replace_external_callback(
        &self,
        point: &str,
        callback: Arc<dyn ExternalServiceCallback>,
    ) -> Result<(), ServiceError> {
        if point.is_empty() {
            return Err(ServiceError::UnknownServicePoint {
                point: String::new(),
            });
        }
        let mut points = self
            .points
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut external_items = self
            .external_items
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if points.contains_key(point) && !external_items.contains_key(point) {
            return Err(ServiceError::ServicePointAlreadyRecorded {
                point: point.to_owned(),
            });
        }
        let adapter: Arc<dyn ServiceCallback> = Arc::new(ExternalCallbackAdapter::with_templates(
            point,
            Arc::clone(&callback),
            Arc::clone(&self.templates),
        ));
        points.insert(point.to_owned(), Implementation::Callback(adapter));
        external_items.insert(point.to_owned(), callback);
        Ok(())
    }

    /// **J6.** Le rappel externe d'un point, s'il y en a un.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_services::servicepoint::ServicePointRegistry) {
    /// let _rappel = r.obtain_external_callback("vpn-p1");
    /// # }
    /// ```
    pub fn obtain_external_callback(&self, point: &str) -> Option<Arc<dyn ExternalServiceCallback>> {
        self.external_items
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(point)
            .cloned()
    }
}

/// Futur boxé rendu par les méthodes des traits de J6 : le trait reste utilisable en `Arc<dyn ...>`.
///
/// ```
/// use nos_services::servicepoint::FutureCallback;
///
/// fn ready() -> FutureCallback<'static, u8> {
///     Box::pin(async { 1 })
/// }
/// # let _ = ready();
/// ```
pub type FutureCallback<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Taille maximale d'un chemin reçu du pont, en octets : 4 096.
pub const PATH_LENGTH_MAX: usize = 4096;
/// Taille maximale d'une valeur de feuille reçue du pont, en octets : 1 Mio.
pub const VALUE_LENGTH_MAX: usize = 1_048_576;
/// Taille maximale d'un lot de clés de `list_keys` : 1 000 entrées.
pub const KEY_BATCH_MAX: u32 = 1000;
/// Nombre maximal de propriétés opaques (`proplist`) d'une instance : 1 024.
pub const PROPERTIES_MAX: usize = 1024;

/// Propriétés opaques d'une instance (`proplist` de NSO : liste de couples de chaînes,
/// `NSO-PYAPI-CBCREATE-02`, `NSO-SERVICE-MAPPING-12`). M7 les range avec l'instance et les rend au
/// `create` suivant, sans les interpréter.
pub type Properties = Vec<(String, String)>;

/// Un lot de clés de liste (`list_keys`).
///
/// ```
/// use nos_services::servicepoint::KeyBatch;
///
/// let batch = KeyBatch { keys: vec![vec!["a".to_owned()]], resumption: None };
/// assert_eq!(batch.keys.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyBatch {
    /// Les clés du lot, dans l'ordre de la liste ; une entrée par élément, une valeur par clé.
    pub keys: Vec<Vec<String>>,
    /// Clé à passer comme `since` pour le lot suivant ; `None` : fin de la liste.
    pub resumption: Option<Vec<String>>,
}

/// Sorte d'un nœud du schéma, pour `Schema`.
///
/// ```
/// assert_ne!(
///     nos_services::servicepoint::NodeKind::Leaf,
///     nos_services::servicepoint::NodeKind::List
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NodeKind {
    /// Conteneur (avec ou sans présence : voir `NodeDescription::presence`).
    Container,
    /// Liste (avec clés).
    List,
    /// Feuille.
    Leaf,
    /// Feuille-liste.
    LeafList,
    /// Tout autre nœud (choix, cas, action, notification).
    Other,
}

/// Description d'un nœud du schéma (ce que `maagic` lit dans le schéma).
///
/// ```
/// use nos_services::servicepoint::{NodeDescription, NodeKind};
///
/// let d = NodeDescription {
///     name: "vpn".to_owned(),
///     namespace: "urn:exemple".to_owned(),
///     kind: NodeKind::List,
///     type_yang: None,
///     keys: vec!["name".to_owned()],
///     children: Vec::new(),
///     presence: false,
///     config: true,
/// };
/// assert_eq!(d.keys.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDescription {
    /// Nom du nœud.
    pub name: String,
    /// Espace de noms du module du nœud.
    pub namespace: String,
    /// Sorte du nœud.
    pub kind: NodeKind,
    /// Type YANG de la feuille (`string`, `uint16`...), `None` pour les autres nœuds.
    pub type_yang: Option<String>,
    /// Noms des clés, pour une liste.
    pub keys: Vec<String>,
    /// Noms des enfants (au plus 10 000), pour un conteneur ou une liste.
    pub children: Vec<String>,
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
/// use nos_services::servicepoint::TemplateParameters;
///
/// let p = TemplateParameters {
///     name: "pe".to_owned(),
///     variables: vec![("PE".to_owned(), "'pe0'".to_owned())],
///     context_path: None,
///     flags: 0,
/// };
/// assert_eq!(p.variables.len(), 1);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct TemplateParameters {
    /// Nom du template (nom résolu par le chargeur, comme `resolve_template_names`).
    pub name: String,
    /// Variables : (nom, **littéral XPath déjà mis en forme** par le client Python).
    pub variables: Vec<(String, String)>,
    /// Chemin du nœud de contexte ; `None` : le nœud du service.
    pub context_path: Option<String>,
    pub flags: u32,
}

impl fmt::Debug for TemplateParameters {
    /// Nom et nombre de variables : jamais les valeurs (`BRIEF-SEC-5`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParametresTemplate")
            .field("nom", &self.name)
            .field("variables", &self.variables.len())
            .field("drapeaux", &self.flags)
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
/// ([`PATH_LENGTH_MAX`], [`VALUE_LENGTH_MAX`], [`KEY_BATCH_MAX`]) avant tout travail. Les
/// erreurs sont celles de `ServiceError` (`Data` pour un chemin ou une valeur refusés).
///
/// ```no_run
/// use nos_services::servicepoint::ServiceTransactionAccess;
///
/// # async fn exemple(access: &dyn ServiceTransactionAccess) -> Result<(), nos_services::errors::ServiceError> {
/// access.write("/ncs:devices/device{pe0}/config/ex:mtu", "1500").await?;
/// let _existe = access.exists("/ncs:devices/device{pe0}").await?;
/// # Ok(()) }
/// ```
pub trait ServiceTransactionAccess: Send + Sync {
    /// Valeur d'une feuille ; `None` si elle n'existe pas (`maagic` rend `None`).
    fn read<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>>;

    /// Écrit une feuille (`set_elem`) ; la valeur est vérifiée contre le type du schéma.
    fn write<'a>(
        &'a self,
        path: &'a str,
        value: &'a str,
    ) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Crée une entrée de liste ou un conteneur à présence (`create`).
    fn create<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Supprime un nœud (`delete`).
    fn delete<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Le nœud existe-t-il (`exists`) ?
    fn exists<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>>;

    /// Clés d'une liste par lots : à partir de `since` (exclu ; `None` : début), au plus
    /// `batch_size` entrées (plafonné à [`KEY_BATCH_MAX`]).
    fn list_keys<'a>(
        &'a self,
        path: &'a str,
        since: Option<&'a [String]>,
        batch_size: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>>;

    /// Schéma d'un nœud.
    fn schema<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>>;

    /// Applique un template (M7) dans le bac d'écritures, avec les données auxiliaires déjà écrites.
    fn apply_template<'a>(
        &'a self,
        parameters: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>>;

    /// Valide les écritures du bac contre le schéma (`validate`) ; rend les avertissements.
    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>>;
}

/// Opération qui déclenche `pre_modification` / `post_modification` (`op` de NSO,
/// `NSO-PYAPI-CBCREATE-03`).
///
/// ```
/// assert_ne!(
///     nos_services::servicepoint::OperationModification::Creation,
///     nos_services::servicepoint::OperationModification::Deletion
/// );
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OperationModification {
    /// Création de l'instance.
    Creation,
    /// Modification de l'instance.
    Modification,
    /// Suppression de l'instance.
    Deletion,
}

/// Contexte d'un `create` (`NSO-PYAPI-CBCREATE-01`, `NSO-SERVICE-MAPPING-07`) : la transaction, le
/// nœud du service, les propriétés. La racine est implicite (`/`).
///
/// `Debug` écrit à la main : jamais les valeurs des propriétés.
///
/// ```no_run
/// use nos_services::servicepoint::CallbackContext;
///
/// # fn exemple(c: &CallbackContext) {
/// println!("{} {}", c.point, c.service_path);
/// # }
/// ```
#[derive(Clone)]
pub struct CallbackContext {
    /// Point de service.
    pub point: String,
    /// Chemin de clés de l'instance (`/l3vpn:vpn{v1}`).
    pub service_path: String,
    /// Propriétés conservées avec l'instance (vides à la création).
    pub properties: Properties,
    /// La transaction du service (le bac d'écritures de l'appel).
    pub access: Arc<dyn ServiceTransactionAccess>,
    /// Contexte de trace W3C (`BRIEF-SIG-4`) : rempli par `nos-server` à partir du span courant ;
    /// `None` : le pont en crée un.
    pub traceparent: Option<String>,
    /// Délai maximal de l'appel ; `None` : le délai de requête du pont. Le délai **le plus court** des
    /// deux l'emporte quand les deux existent (proposition WP601, § 6.4) : un appelant peut resserrer
    /// le délai du pont, jamais l'allonger.
    pub timeout: Option<Duration>,
}

impl fmt::Debug for CallbackContext {
    /// Point, chemin et tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteRappel")
            .field("point", &self.point)
            .field("chemin_service", &self.service_path)
            .field("proprietes", &self.properties.len())
            .field("traceparent", &self.traceparent.is_some())
            .finish()
    }
}

/// Contexte de `pre_modification` / `post_modification` : `(tctx, op, kp, root, proplist)`. Ces
/// rappels s'exécutent **hors du périmètre suivi** par la mémoire de service
/// (`NSO-SERVICE-MAPPING-09`, `-10`) : leurs écritures ne sont pas défaites par FASTMAP.
///
/// ```no_run
/// use nos_services::servicepoint::ChangeContext;
///
/// # fn exemple(c: &ChangeContext) {
/// println!("{:?} {}", c.operation, c.service_path);
/// # }
/// ```
#[derive(Clone)]
pub struct ChangeContext {
    /// Point de service.
    pub point: String,
    /// Opération qui déclenche le rappel.
    pub operation: OperationModification,
    /// Chemin de clés de l'instance.
    pub service_path: String,
    /// Propriétés de l'instance.
    pub properties: Properties,
    /// La transaction (accès hors du bac suivi).
    pub access: Arc<dyn ServiceTransactionAccess>,
    /// Contexte de trace W3C.
    pub traceparent: Option<String>,
    /// Délai maximal ; `None` : le délai de requête du pont.
    pub timeout: Option<Duration>,
}

impl fmt::Debug for ChangeContext {
    /// Point, opération, chemin et tailles seulement.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ContexteModification")
            .field("point", &self.point)
            .field("operation", &self.operation)
            .field("chemin_service", &self.service_path)
            .field("proprietes", &self.properties.len())
            .finish()
    }
}

/// Résultat réussi d'un `create` : les propriétés à garder avec l'instance. Les **écritures** ne sont
/// pas rendues ici : elles sont déjà dans le bac d'écritures ([`ServiceTransactionAccess`]).
///
/// ```
/// use nos_services::servicepoint::CallbackResult;
///
/// assert!(CallbackResult::default().properties.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallbackResult {
    /// Nouvelles propriétés (la `proplist` rendue par `cb_create`) ; vides : rien ne change.
    pub properties: Properties,
}

/// Erreur d'un rappel externe. `nos-services` ne connaît pas `CompatError` : le pont convertit la
/// sienne en cette erreur, et WP616 la range dans `ServiceError::CallbackFailed { point, reason }`
/// avec la `reason` du `Display` ci-dessous (texte stable, qui nomme toujours la classe, le délai ou
/// la VM).
///
/// ```
/// use nos_services::servicepoint::ExternalCallbackError;
///
/// let e = ExternalCallbackError::Exception {
///     class_name: "KeyError".to_owned(),
///     message: "x".to_owned(),
///     trace: String::new(),
/// };
/// assert!(e.to_string().contains("KeyError"));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum ExternalCallbackError {
    /// Aucun rappel n'est enregistré pour le point.
    #[error("aucun rappel enregistré")]
    Absent,
    /// Exception du code externe. Textes **déjà assainis et bornés** par le pont (caractères de
    /// contrôle remplacés par des espaces ; `class_name` 256 octets au plus, `message` 1 024, `trace`
    /// 8 192) : `nos-services` peut les copier dans un message sans autre précaution. Le `Display`
    /// n'écrit jamais la trace.
    #[error("exception {class_name} : {message}")]
    Exception {
        /// Classe de l'exception.
        class_name: String,
        /// Message.
        message: String,
        /// Trace (peut être vide).
        trace: String,
    },
    /// Délai dépassé.
    #[error("délai dépassé ({timeout_ms} ms)")]
    TimeoutExceeded {
        /// Le délai réglé.
        timeout_ms: u64,
    },
    /// Le processus externe est mort.
    #[error("processus externe mort (VM {vm})")]
    VmDead {
        /// Nom de la VM.
        vm: String,
    },
    /// Réponse hors protocole.
    #[error("erreur de protocole : {reason}")]
    Protocol {
        /// Explication.
        reason: String,
    },
    /// Une erreur de M7 pendant un accès à la transaction.
    #[error("{0}")]
    Service(Box<ServiceError>),
}

/// Les rappels de modification que le code externe a enregistrés pour un point (`EnregistrerPoint`).
///
/// ```
/// use nos_services::servicepoint::CallbackCapabilities;
///
/// let c = CallbackCapabilities { pre_modification: true, post_modification: false };
/// assert!(c.pre_modification);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CallbackCapabilities {
    /// `pre_modification` enregistré.
    pub pre_modification: bool,
    /// `post_modification` enregistré.
    pub post_modification: bool,
}

/// Rappel de point de service **externe** (J6) : équivalent de `cb_create`, `cb_pre_modification`,
/// `cb_post_modification` de NSO, exécuté dans un autre processus. Utilisable en `Arc<dyn ...>`.
///
/// Règles : `create` repart d'une page blanche et peut être appelé autant de fois que nécessaire
/// (`NSO-SERVICE-MAPPING-08`) ; un échec, un délai ou la mort du processus ne laissent **rien** (le
/// bac d'écritures est jeté) ; les futurs sont `Send`.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::servicepoint::{
///     CallbackContext, ExternalCallbackError, FutureCallback, ExternalServiceCallback, CallbackResult,
/// };
///
/// struct Empty;
/// impl ExternalServiceCallback for Empty {
///     fn create(&self, _c: CallbackContext) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
///         Box::pin(async { Ok(CallbackResult::default()) })
///     }
/// }
/// let _r: Arc<dyn ExternalServiceCallback> = Arc::new(Empty);
/// ```
pub trait ExternalServiceCallback: Send + Sync {
    /// `create` : appelé à la création, à la modification (après l'inverse) et au redéploiement.
    fn create(
        &self,
        context: CallbackContext,
    ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>>;

    /// `pre_modification` ; par défaut ne fait rien (rappel non enregistré).
    fn pre_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        let _ = context;
        Box::pin(async { Ok(()) })
    }

    /// `post_modification` ; par défaut ne fait rien.
    fn post_modification(
        &self,
        context: ChangeContext,
    ) -> FutureCallback<'_, Result<(), ExternalCallbackError>> {
        let _ = context;
        Box::pin(async { Ok(()) })
    }

    /// Quels rappels de modification sont enregistrés ; défaut : aucun.
    fn capabilities(&self) -> CallbackCapabilities {
        CallbackCapabilities::default()
    }

    /// Chemins XPath que le rappel lit, pour le recalcul partiel ; défaut `["/"]` (conservateur,
    /// comme `ServiceCallback::dependencies`).
    fn dependencies(&self) -> Vec<String> {
        vec!["/".to_owned()]
    }
}

/// Rappel synchrone de J3 qui appelle un [`ExternalServiceCallback`] : c'est ce que le registre range
/// dans `Implementation::Callback` pour un point externe (voir l'en-tête du module).
///
/// `create` attend le futur externe sur le runtime tokio **courant**. Garde de J6 (durcie) :
/// `Handle::try_current()` est vérifié, puis `runtime_flavor()` : si aucun runtime n'est en cours, ou
/// s'il n'est pas **multi-fils** (`RuntimeFlavor::MultiThread`), `create` rend tout de suite
/// `ServiceError::CallbackFailed { point, reason }` avec une raison nette (`runtime tokio multi-fils
/// requis` or `aucun runtime tokio`) : jamais de panique, jamais de blocage. Sinon il attend par
/// `tokio::task::block_in_place` + `Handle::block_on`. **Les tests qui passent par cet adaptateur
/// doivent s'écrire `#[tokio::test(flavor = "multi_thread")]`** (à exiger de WP616T et WP612T).
///
/// **Coût** : `CallbackContext::access` est un `Arc<dyn ServiceTransactionAccess>` `'static` ; l'adaptateur
/// construit donc, pour **chaque** `create`, un bac d'écritures qui possède une **copie** de l'arbre de
/// données lu par le template (clonage en O(taille de l'arbre) par appel). C'est acceptable pour J6
/// (quelques instances) et à mesurer par WP616 ; si l'arbre est une structure persistante (partage
/// structurel) le clonage est gratuit, sinon l'économie viendra du `compute` asynchrone.
///
/// **Remède de fond** : rendre `CycleServices::compute` **asynchrone** supprimerait `block_in_place`
/// et le clonage forcé. Cela rouvre `cycle.rs` : c'est un WP à part, **après J6** (noté dans la
/// proposition, § 12).
///
/// **Qui appelle `pre_modification` et `post_modification`** : l'adaptateur, dans `create`, car le cycle
/// de J3 ne connaît que `create`. Ordre : `pre_modification` (si `capabilities()` l'a enregistré), puis le
/// `create` externe, puis `post_modification` (si enregistré) **seulement après** un `create` réussi ;
/// l'opération est `Creation` si l'instance est absente de la mémoire de service, `Modification`
/// sinon ; `Deletion` n'est jamais produite en J6 (le cycle de J3 n'a pas de point d'entrée pour
/// elle : WP616 le note comme limite). Le bac d'écritures est jeté si l'un des trois échoue.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_services::servicepoint::{ExternalCallbackAdapter, ExternalServiceCallback};
///
/// # fn exemple(callback: Arc<dyn ExternalServiceCallback>) {
/// let _a = ExternalCallbackAdapter::new("vpn-p1", callback);
/// # }
/// ```
pub struct ExternalCallbackAdapter {
    point: String,
    callback: Arc<dyn ExternalServiceCallback>,
    templates: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    properties: Mutex<BTreeMap<String, Properties>>,
}

impl ExternalCallbackAdapter {
    /// Construit l'adaptateur d'un point. Fonction écrite.
    pub fn new(point: &str, callback: Arc<dyn ExternalServiceCallback>) -> ExternalCallbackAdapter {
        ExternalCallbackAdapter {
            point: point.to_owned(),
            callback,
            templates: Arc::new(RwLock::new(BTreeMap::new())),
            properties: Mutex::new(BTreeMap::new()),
        }
    }

    fn with_templates(
        point: &str,
        callback: Arc<dyn ExternalServiceCallback>,
        templates: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    ) -> Self {
        Self {
            point: point.to_owned(),
            callback,
            templates,
            properties: Mutex::new(BTreeMap::new()),
        }
    }

    /// Le point servi. Fonction écrite.
    pub fn point(&self) -> &str {
        &self.point
    }

    /// Le rappel externe. Fonction écrite.
    pub fn callback(&self) -> &Arc<dyn ExternalServiceCallback> {
        &self.callback
    }
}

impl ServiceCallback for ExternalCallbackAdapter {
    /// Voir la documentation du type. Corps : WP616.
    fn create(&self, context: &TemplateContext<'_>) -> Result<Effects, ServiceError> {
        let Some(handle) = tokio::runtime::Handle::try_current().ok() else {
            return Err(ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: "aucun runtime tokio".to_owned(),
            });
        };
        if !matches!(
            handle.runtime_flavor(),
            tokio::runtime::RuntimeFlavor::MultiThread
        ) {
            return Err(ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: "runtime tokio multi-fils requis".to_owned(),
            });
        }
        let service_path = context.instance().to_string();
        let sandbox = Arc::new(Mutex::new(SandboxWrites::new(
            context,
            Arc::clone(&self.templates),
        )));
        let access: Arc<dyn ServiceTransactionAccess> = Arc::new(SandboxAccess {
            state: Arc::clone(&sandbox),
        });
        let previous_properties = self
            .properties
            .lock()
            .map(|i| i.get(&service_path).cloned().unwrap_or_default())
            .unwrap_or_default();
        let operation = if self
            .properties
            .lock()
            .map(|i| i.contains_key(&service_path))
            .unwrap_or(false)
        {
            OperationModification::Modification
        } else {
            OperationModification::Creation
        };
        let ctx_mod = || ChangeContext {
            point: self.point.clone(),
            operation,
            service_path: service_path.clone(),
            properties: previous_properties.clone(),
            access: Arc::clone(&access),
            traceparent: None,
            timeout: None,
        };
        let ctx = CallbackContext {
            point: self.point.clone(),
            service_path: service_path.clone(),
            properties: previous_properties.clone(),
            access: Arc::clone(&access),
            traceparent: None,
            timeout: None,
        };
        let outcome = tokio::task::block_in_place(|| {
            handle.block_on(async {
                let capabilities = self.callback.capabilities();
                if capabilities.pre_modification {
                    self.callback.pre_modification(ctx_mod()).await?;
                }
                let effects_pre = sandbox
                    .lock()
                    .map(|mut b| std::mem::take(&mut b.effects))
                    .unwrap_or_default();
                let outcome = self.callback.create(ctx).await?;
                let effects_create = sandbox
                    .lock()
                    .map(|mut b| std::mem::take(&mut b.effects))
                    .unwrap_or_default();
                if capabilities.post_modification {
                    self.callback.post_modification(ctx_mod()).await?;
                }
                let effects_post = sandbox
                    .lock()
                    .map(|mut b| std::mem::take(&mut b.effects))
                    .unwrap_or_default();
                Ok::<_, ExternalCallbackError>((outcome, effects_pre, effects_create, effects_post))
            })
        });
        match outcome {
            Ok((outcome, effects_pre, effects_create, effects_post)) => {
                if outcome.properties.len() > PROPERTIES_MAX {
                    return Err(ServiceError::CallbackFailed {
                        point: self.point.clone(),
                        reason: "nombre de propriétés supérieur à la limite".to_owned(),
                    });
                }
                if let Ok(mut properties) = self.properties.lock() {
                    let existing_items = properties.entry(service_path).or_default();
                    if !outcome.properties.is_empty() {
                        *existing_items = outcome.properties;
                    }
                }
                Ok(
                    Effects::new(effects_create)
                        .with_out_of_memory_effects(effects_pre, effects_post),
                )
            }
            Err(error) => Err(ServiceError::CallbackFailed {
                point: self.point.clone(),
                reason: error.to_string(),
            }),
        }
    }

    /// Dépendances déclarées par le rappel externe.
    fn dependencies(&self) -> Vec<String> {
        self.callback.dependencies()
    }
}

struct SandboxWrites {
    data: DataTree,
    instance: DataPath,
    configs: crate::memory::DevicesState,
    schemas: Arc<dyn SchemasProvider>,
    limits: crate::template::evaluation::TemplateLimits,
    templates: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    effects: Vec<DeviceEffect>,
}

impl SandboxWrites {
    fn new(
        ctx: &TemplateContext<'_>,
        templates: Arc<RwLock<BTreeMap<String, Arc<Template>>>>,
    ) -> Self {
        Self {
            data: ctx.data().clone(),
            instance: ctx.instance().clone(),
            configs: ctx.configs().cloned().unwrap_or_default(),
            schemas: Arc::clone(ctx.schemas()),
            limits: ctx.limits(),
            templates,
            effects: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct SandboxAccess {
    state: Arc<Mutex<SandboxWrites>>,
}

fn path_error(text: &str, reason: &str) -> ServiceError {
    ServiceError::Data(Box::new(DataError::SyntaxPath {
        text: text.to_owned(),
        position: 0,
        reason: reason.to_owned(),
    }))
}

fn parse_path(text: &str) -> Result<DataPath, ServiceError> {
    if text.len() > PATH_LENGTH_MAX {
        return Err(path_error(text, "chemin trop long"));
    }
    DataPath::parse(text).map_err(|e| ServiceError::Data(Box::new(e)))
}

fn device_path(text: &str) -> Result<(String, DataPath), ServiceError> {
    let start = text
        .find("/device{")
        .ok_or_else(|| path_error(text, "chemin d'équipement attendu"))?
        + 8;
    let end = text[start..]
        .find("}/config/")
        .map(|i| start + i)
        .ok_or_else(|| path_error(text, "chemin de configuration attendu"))?;
    if start == end {
        return Err(path_error(text, "identifiant d'équipement vide"));
    }
    let device = text[start..end].to_owned();
    let suffix = &text[end + 9..];
    let absolute_suffix = if suffix.starts_with('/') {
        suffix.to_owned()
    } else {
        format!("/{suffix}")
    };
    let path = parse_path(&absolute_suffix)?;
    Ok((device, path))
}

fn effects_from_template(sandbox: &mut SandboxWrites, effects: Effects) -> Result<(), ServiceError> {
    for effect in effects.effects() {
        if !sandbox.configs.contains_key(&effect.device) {
            let schema = sandbox.schemas.schema(&effect.device).ok_or_else(|| {
                ServiceError::AbsentDeviceSchema {
                    device: effect.device.clone(),
                }
            })?;
            sandbox.configs
                .insert(effect.device.clone(), DataTree::new(schema));
        }
        let config = sandbox.configs.get_mut(&effect.device).ok_or_else(|| {
            ServiceError::AbsentDeviceSchema {
                device: effect.device.clone(),
            }
        })?;
        match effect.operation {
            OperationTemplate::Deletion => {
                config
                    .delete(&effect.path)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
            OperationTemplate::Creation
            | OperationTemplate::WithoutCreation
            | OperationTemplate::Merge
            | OperationTemplate::Replacement => {
                if let Some(value) = &effect.value {
                    config
                        .define_leaf(&effect.path, value.clone())
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                } else {
                    config
                        .create(&effect.path)
                        .map_err(|e| ServiceError::Data(Box::new(e)))?;
                }
            }
        }
        sandbox.effects.push(effect.clone());
    }
    Ok(())
}

fn list_tree_keys(
    tree: &DataTree,
    path: &DataPath,
    since: Option<&[String]>,
    batch_size: u32,
) -> KeyBatch {
    let Ok(schema_list) = tree.schema().node(&path.to_string()) else {
        return KeyBatch::default();
    };
    if schema_list.kind() != nos_yang::schema::NodeKind::List {
        return KeyBatch::default();
    }
    let key_names: Vec<String> = schema_list
        .keys()
        .iter()
        .map(|key| key.name().to_owned())
        .collect();
    if key_names.is_empty() {
        return KeyBatch::default();
    }
    let parent = path.parent();
    let entries = match parent.filter(|p| !p.is_root()) {
        Some(parent) => tree
            .obtain(&parent)
            .map(|view| view.children())
            .unwrap_or_default(),
        None => tree.roots(),
    };
    let mut keys: Vec<Vec<String>> = entries
        .into_iter()
        .filter(|view| view.schema().id() == schema_list.id())
        .filter_map(|entry| {
            let children = entry.children();
            let mut values = Vec::with_capacity(key_names.len());
            for name in &key_names {
                let value = children
                    .iter()
                    .find(|child| child.name() == name)
                    .and_then(|child| child.value().map(DataValue::canonical_form))?;
                values.push(value);
            }
            Some(values)
        })
        .filter(|keys| since.is_none_or(|previous_entry| keys.as_slice() > previous_entry))
        .collect();
    let limit = batch_size.min(KEY_BATCH_MAX) as usize;
    if keys.len() > limit {
        keys.truncate(limit);
        let resumption = keys.last().cloned();
        KeyBatch { keys, resumption }
    } else {
        KeyBatch {
            keys,
            resumption: None,
        }
    }
}

impl ServiceTransactionAccess for SandboxAccess {
    fn read<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<Option<String>, ServiceError>> {
        Box::pin(async move {
            let sandbox = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                if let Some(config) = sandbox.configs.get(&id) {
                    return Ok(config
                        .obtain(&c)
                        .and_then(|v| v.value().map(DataValue::canonical_form)));
                }
                let schema = sandbox.schemas.schema(&id).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: id.clone(),
                    }
                })?;
                let empty = DataTree::new(schema);
                return Ok(empty
                    .obtain(&c)
                    .and_then(|v| v.value().map(DataValue::canonical_form)));
            }
            let c = parse_path(path)?;
            Ok(sandbox
                .data
                .obtain(&c)
                .and_then(|v| v.value().map(DataValue::canonical_form)))
        })
    }
    fn write<'a>(
        &'a self,
        path: &'a str,
        value: &'a str,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            if value.len() > VALUE_LENGTH_MAX {
                return Err(path_error(path, "valeur trop longue"));
            }
            let mut sandbox = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                if !sandbox.configs.contains_key(&id) {
                    let schema = sandbox.schemas.schema(&id).ok_or_else(|| {
                        ServiceError::AbsentDeviceSchema {
                            device: id.clone(),
                        }
                    })?;
                    sandbox.configs
                        .insert(id.clone(), DataTree::new(schema));
                }
                let config = sandbox.configs.get_mut(&id).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: id.clone(),
                    }
                })?;
                config
                    .define_text(&c, value)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
                let value_canonical = config.obtain(&c).and_then(|v| v.value().cloned());
                sandbox.effects.push(DeviceEffect {
                    device: id,
                    path: c,
                    operation: OperationTemplate::Merge,
                    value: value_canonical,
                    insertion: None,
                });
            } else {
                sandbox.data
                    .define_text(&parse_path(path)?, value)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
            Ok(())
        })
    }
    fn create<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            let mut b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                if !b.configs.contains_key(&id) {
                    let schema = b.schemas.schema(&id).ok_or_else(|| {
                        ServiceError::AbsentDeviceSchema {
                            device: id.clone(),
                        }
                    })?;
                    b.configs.insert(id.clone(), DataTree::new(schema));
                }
                let a = b.configs.get_mut(&id).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: id.clone(),
                    }
                })?;
                a.create(&c)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
                b.effects.push(DeviceEffect {
                    device: id,
                    path: c,
                    operation: OperationTemplate::Creation,
                    value: None,
                    insertion: None,
                });
            } else {
                b.data
                    .create(&parse_path(path)?)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
            Ok(())
        })
    }
    fn delete<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            let mut b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                if !b.configs.contains_key(&id) {
                    let schema = b.schemas.schema(&id).ok_or_else(|| {
                        ServiceError::AbsentDeviceSchema {
                            device: id.clone(),
                        }
                    })?;
                    b.configs.insert(id.clone(), DataTree::new(schema));
                }
                let a = b.configs.get_mut(&id).ok_or_else(|| {
                    ServiceError::AbsentDeviceSchema {
                        device: id.clone(),
                    }
                })?;
                a.delete(&c)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
                b.effects.push(DeviceEffect {
                    device: id,
                    path: c,
                    operation: OperationTemplate::Deletion,
                    value: None,
                    insertion: None,
                });
            } else {
                b.data
                    .delete(&parse_path(path)?)
                    .map_err(|e| ServiceError::Data(Box::new(e)))?;
            }
            Ok(())
        })
    }
    fn exists<'a>(&'a self, path: &'a str) -> FutureCallback<'a, Result<bool, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                if let Some(config) = b.configs.get(&id) {
                    return Ok(config.obtain(&c).is_some());
                }
                let schema =
                    b.schemas
                        .schema(&id)
                        .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                            device: id.clone(),
                        })?;
                Ok(DataTree::new(schema).obtain(&c).is_some())
            } else {
                Ok(b.data.obtain(&parse_path(path)?).is_some())
            }
        })
    }
    fn list_keys<'a>(
        &'a self,
        path: &'a str,
        since: Option<&'a [String]>,
        batch_size: u32,
    ) -> FutureCallback<'a, Result<KeyBatch, ServiceError>> {
        Box::pin(async move {
            let sandbox = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                let tree =
                    sandbox.configs
                        .get(&id)
                        .ok_or_else(|| ServiceError::AbsentDeviceSchema {
                            device: id.clone(),
                        })?;
                Ok(list_tree_keys(tree, &c, since, batch_size))
            } else {
                let c = parse_path(path)?;
                Ok(list_tree_keys(&sandbox.data, &c, since, batch_size))
            }
        })
    }
    fn schema<'a>(
        &'a self,
        path: &'a str,
    ) -> FutureCallback<'a, Result<NodeDescription, ServiceError>> {
        Box::pin(async move {
            let b = self
                .state
                .lock()
                .map_err(|_| path_error(path, "bac indisponible"))?;
            let (schema, c) = if path.contains("/device{") {
                let (id, c) = device_path(path)?;
                (
                    b.schemas
                        .schema(&id)
                        .ok_or_else(|| ServiceError::AbsentDeviceSchema { device: id })?,
                    c,
                )
            } else {
                (Arc::clone(b.data.schema()), parse_path(path)?)
            };
            let n = schema
                .node(&c.to_string())
                .map_err(|_| path_error(path, "nœud absent du schéma"))?;
            let kind = match n.kind() {
                nos_yang::schema::NodeKind::Container { .. } => NodeKind::Container,
                nos_yang::schema::NodeKind::List => NodeKind::List,
                nos_yang::schema::NodeKind::Leaf => NodeKind::Leaf,
                nos_yang::schema::NodeKind::LeavesList => NodeKind::LeafList,
                _ => NodeKind::Other,
            };
            Ok(NodeDescription {
                name: n.name().to_owned(),
                namespace: n.namespace().to_owned(),
                kind,
                type_yang: n.leaf_type().map(|t| format!("{:?}", t.kind())),
                keys: n.keys().iter().map(|k| k.name().to_owned()).collect(),
                children: n
                    .children_data()
                    .iter()
                    .map(|x| x.name().to_owned())
                    .collect(),
                presence: false,
                config: n.is_config(),
            })
        })
    }
    fn apply_template<'a>(
        &'a self,
        p: &'a TemplateParameters,
    ) -> FutureCallback<'a, Result<(), ServiceError>> {
        Box::pin(async move {
            let mut b = self
                .state
                .lock()
                .map_err(|_| path_error(&p.name, "bac indisponible"))?;
            let t = b
                .templates
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get(&p.name)
                .cloned()
                .ok_or_else(|| ServiceError::UnknownServicePoint {
                    point: p.name.clone(),
                })?;
            let path = b.instance.clone();
            let mut ctx = TemplateContext::new(&b.data, path, Arc::clone(&b.schemas))
                .with_configs(&b.configs)
                .with_limits(b.limits);
            for (n, v) in &p.variables {
                ctx = ctx.with_variable(n, v);
            }
            let effects = t
                .apply(&ctx)
                .map_err(|e| ServiceError::Template(Box::new(e)))?;
            effects_from_template(&mut b, effects)
        })
    }
    fn validate<'a>(&'a self) -> FutureCallback<'a, Result<Vec<String>, ServiceError>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ServiceTransactionAccess, SandboxAccess, SandboxWrites, CallbackContext, ExternalCallbackError,
        FutureCallback, Implementation, ServiceCallback, ExternalServiceCallback, ServicePointRegistry,
        CallbackResult,
    };
    use crate::memory::DevicesState;
    use crate::template::evaluation::{TemplateContext, SchemasProvider};
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::codec_xml::{DecodingOptions, decoder_xml};
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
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

    struct SchemasTest(Arc<YangContext>);

    impl SchemasProvider for SchemasTest {
        fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
            (device == "r1").then(|| Arc::clone(&self.0))
        }
        fn profile(&self, device: &str) -> Option<String> {
            (device == "r1").then(|| "test".to_owned())
        }
        fn devices(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    fn schema_test() -> Arc<YangContext> {
        let builder = ContextBuilder::new()
            .add_module_text(YANG_TEST, FormatSource::Yang)
            .unwrap_or_else(|e| panic!("schéma de test invalide : {e}"));
        Arc::new(
            builder
                .compile()
                .unwrap_or_else(|e| panic!("compilation du schéma impossible : {e}")),
        )
    }

    fn tree_test(schema: &Arc<YangContext>, content: &str) -> DataTree {
        decoder_xml(schema, content.as_bytes(), &DecodingOptions::default())
            .unwrap_or_else(|e| panic!("données de test invalides : {e}"))
    }

    struct EmptyCallback;

    impl ExternalServiceCallback for EmptyCallback {
        fn create(
            &self,
            _context: CallbackContext,
        ) -> FutureCallback<'_, Result<CallbackResult, ExternalCallbackError>> {
            Box::pin(async { Ok(CallbackResult::default()) })
        }
    }

    fn verify<T: Send + Sync>() {}

    #[test]
    fn types_shared_are_send_sync_and_registry_empty() {
        verify::<ServicePointRegistry>();
        verify::<Implementation>();
        verify::<Arc<dyn ServiceCallback>>();
        assert!(ServicePointRegistry::new().points().is_empty());
        assert!(format!("{:?}", ServicePointRegistry::new()).contains("RegistreServicePoint"));
        assert!(matches!(
            ServicePointRegistry::new().obtain("absent"),
            Err(crate::errors::ServiceError::UnknownServicePoint { .. })
        ));
    }

    #[test]
    fn registry_external_callback_registers_replaces_and_removes_without_breaking_other_points() {
        let registry = ServicePointRegistry::new();
        let first: Arc<dyn ExternalServiceCallback> = Arc::new(EmptyCallback);
        let second: Arc<dyn ExternalServiceCallback> = Arc::new(EmptyCallback);
        assert!(
            registry
                .record_external_callback("p1", Arc::clone(&first))
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registry
                .obtain_external_callback("p1")
                .unwrap_or_else(|| Arc::new(EmptyCallback)),
            &first
        ));
        assert!(
            registry
                .record_external_callback("p1", Arc::clone(&second))
                .is_err()
        );
        assert!(
            registry
                .replace_external_callback("p1", Arc::clone(&second))
                .is_ok()
        );
        assert!(Arc::ptr_eq(
            &registry
                .obtain_external_callback("p1")
                .unwrap_or_else(|| Arc::new(EmptyCallback)),
            &second
        ));
        assert!(registry.remove_external_callback("p1").is_ok());
        assert!(registry.obtain_external_callback("p1").is_none());
        assert!(registry.remove_external_callback("p1").is_err());
        assert!(registry.record_external_callback("", second).is_err());
        assert_eq!(registry.points(), Vec::<String>::new());
    }

    #[test]
    fn sandbox_access_covers_data_device_and_bound_operations() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap_or_else(|e| panic!("runtime de test impossible : {e}"));
        let schema = schema_test();
        let data = tree_test(
            &schema,
            "<service xmlns=\"urn:servicepoint-test\"><aux>depart</aux></service>",
        );
        let config = tree_test(
            &schema,
            "<conf xmlns=\"urn:servicepoint-test\"><mtu>100</mtu></conf>",
        );
        let mut configs = DevicesState::new();
        configs.insert("r1".to_owned(), config);
        let provider: Arc<dyn SchemasProvider> = Arc::new(SchemasTest(Arc::clone(&schema)));
        let context = TemplateContext::new(
            &data,
            DataPath::parse("/servicepoint-test:service")
                .unwrap_or_else(|e| panic!("chemin test invalide: {e}")),
            Arc::clone(&provider),
        )
        .with_configs(&configs);
        let sandbox = SandboxWrites::new(&context, Arc::new(RwLock::new(BTreeMap::new())));
        let access = SandboxAccess {
            state: Arc::new(Mutex::new(sandbox)),
        };
        let callback_context = super::CallbackContext {
            point: "test".to_owned(),
            service_path: "/servicepoint-test:service".to_owned(),
            properties: vec![("secret".to_owned(), "valeur-privee".to_owned())],
            access: Arc::new(access.clone()),
            traceparent: Some("trace".to_owned()),
            timeout: None,
        };
        assert!(!format!("{callback_context:?}").contains("valeur-privee"));
        assert!(
            !format!(
                "{:?}",
                super::TemplateParameters {
                    name: "template".to_owned(),
                    variables: vec![("x".to_owned(), "secret".to_owned())],
                    context_path: None,
                    flags: 0,
                }
            )
            .contains("secret")
        );
        let modification_context = super::ChangeContext {
            point: "test".to_owned(),
            operation: super::OperationModification::Creation,
            service_path: "/servicepoint-test:service".to_owned(),
            properties: callback_context.properties.clone(),
            access: Arc::clone(&callback_context.access),
            traceparent: None,
            timeout: None,
        };
        assert!(!format!("{modification_context:?}").contains("valeur-privee"));
        runtime.block_on(async {
            let empty_callback = EmptyCallback;
            assert!(
                empty_callback
                    .pre_modification(modification_context.clone())
                    .await
                    .is_ok()
            );
            assert!(
                empty_callback
                    .post_modification(modification_context)
                    .await
                    .is_ok()
            );
            assert_eq!(
                access
                    .read("/servicepoint-test:service/aux")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("depart")
            );
            assert!(
                access
                    .exists("/servicepoint-test:service/aux")
                    .await
                    .unwrap_or(false)
            );
            assert!(
                access
                    .write("/servicepoint-test:service/aux", "modifie")
                    .await
                    .is_ok()
            );
            assert_eq!(
                access
                    .read("/servicepoint-test:service/aux")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("modifie")
            );
            assert!(
                access
                    .delete("/servicepoint-test:service/aux")
                    .await
                    .is_ok()
            );
            assert!(
                !access
                    .exists("/servicepoint-test:service/aux")
                    .await
                    .unwrap_or(true)
            );
            assert!(
                access
                    .create("/servicepoint-test:conf/iface[name='eth1']")
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .delete("/servicepoint-test:conf/iface[name='eth1']")
                    .await
                    .is_ok()
            );
            assert!(access.schema("/servicepoint-test:service/aux").await.is_ok());
            assert!(
                access
                    .list_keys("/servicepoint-test:conf/iface", None, 3)
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .apply_template(&super::TemplateParameters {
                        name: "absent".to_owned(),
                        variables: Vec::new(),
                        context_path: None,
                        flags: 0,
                    })
                    .await
                    .is_err()
            );

            assert_eq!(
                access
                    .read("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .ok()
                    .flatten()
                    .as_deref(),
                Some("100")
            );
            assert!(
                access
                    .write(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu",
                        "1500"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .exists("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .unwrap_or(false)
            );
            assert!(
                access
                    .create(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth0']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .create(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth1']"
                    )
                    .await
                    .is_ok()
            );
            let first_page = access
                .list_keys(
                    "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                    None,
                    1,
                )
                .await;
            assert!(
                first_page
                    .as_ref()
                    .is_ok_and(|batch| batch.keys.len() == 1 && batch.resumption.is_some())
            );
            let resumption = first_page.ok().and_then(|batch| batch.resumption);
            if let Some(key) = resumption {
                let next_page = access
                    .list_keys(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        Some(&key),
                        1,
                    )
                    .await;
                assert!(
                    next_page.is_ok_and(|batch| batch.keys.len() == 1 && batch.resumption.is_none())
                );
            }
            assert!(
                access
                    .list_keys(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        Some(&["eth0".to_owned()]),
                        3
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .delete(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth0']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .delete(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface[name='eth1']"
                    )
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .schema("/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_ok()
            );
            assert!(
                access
                    .list_keys(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/iface",
                        None,
                        3
                    )
                    .await
                    .is_ok()
            );
            assert!(access.validate().await.is_ok());

            assert!(access.read("chemin invalide").await.is_err());
            assert!(
                access
                    .read("/ncs:devices/device{r2}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_err()
            );
            assert!(
                access
                    .write(
                        "/ncs:devices/device{r1}/config/servicepoint-test:conf/mtu",
                        &"1".repeat(super::VALUE_LENGTH_MAX + 1)
                    )
                    .await
                    .is_err()
            );
            assert!(
                access
                    .read(&"/".repeat(super::PATH_LENGTH_MAX + 1))
                    .await
                    .is_err()
            );
            assert!(
                access
                    .schema("/ncs:devices/device{r2}/config/servicepoint-test:conf/mtu")
                    .await
                    .is_err()
            );
        });
    }
}
