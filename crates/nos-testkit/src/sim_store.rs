//! Magasin de configuration simulé : arbre XML, sélecteur, schéma léger, erreurs RPC,
//! filtre de sous-arbre et magasin à deux datastores.
//!
//! Ce module ne dépend d'aucune crate produit : `nos-testkit` est un oracle indépendant.
//! Il implémente le contrat de WP014 (WP015 pour ce module). L'analyseur XML est écrit ici :
//! il est strict (pas de DTD, RFC 6241 §3.2) et sans dépendance autre que la bibliothèque
//! standard.
//!
//! # Éléments racine attendus (convention fixée)
//!
//! | Où | Élément racine | Contenu |
//! |---|---|---|
//! | `SimulatedStore::new` (`config_initial`), `SimulatedStore::read`, `snapshot`, `SimulatorHandle::config` / `replace_config`, `ConfigGenerator::generate`, fichiers `config/<device>.xml` | `<data>` (espace de noms de base NETCONF) | les nœuds de plus haut niveau de la configuration |
//! | `SimulatedStore::edit`, `CopySource::Config`, fichiers `plan/<device>.xml` | `<config>` | idem |
//!
//! Une racine d'un autre nom est une erreur (`bad-element` côté RPC, `Configuration` côté
//! démarrage). Les chemins (`Selector`, `LightPath`, `Difference.path`) ne nomment
//! **jamais** la racine : `/interfaces/interface[name='e1']/mtu`.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use thiserror::Error;

/// Espace de noms de base NETCONF : `urn:ietf:params:xml:ns:netconf:base:1.0` (RFC 6241 §3.1).
///
/// Les éléments `<rpc>`, `<rpc-reply>`, `<rpc-error>`, `<data>`, `<config>`, `<ok>` produits
/// par `nos-testkit` portent cet espace de noms.
pub const NS_NETCONF_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

/// Attribut XML d'un [`NodeXml`], avec son espace de noms résolu en URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAttribute {
    /// URI de l'espace de noms de l'attribut (`None` si l'attribut n'en a pas).
    pub namespace_names: Option<String>,
    /// Nom local de l'attribut.
    pub name: String,
    /// Valeur de l'attribut, déjà débarrassée des échappements XML.
    pub value: String,
}

/// Élément XML : l'unité d'arbre manipulée par tout `nos-testkit`.
///
/// Les préfixes sont résolus en URI à l'analyse : deux documents qui n'utilisent pas les
/// mêmes préfixes pour le même espace de noms donnent le même arbre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeXml {
    /// URI de l'espace de noms de l'élément (`None` si l'élément n'en a pas).
    pub namespace_names: Option<String>,
    /// Nom local de l'élément.
    pub name: String,
    /// Attributs, dans l'ordre du document (hors déclarations `xmlns`).
    pub attributes: Vec<XmlAttribute>,
    /// Éléments enfants, dans l'ordre du document.
    pub children: Vec<NodeXml>,
    /// Texte de l'élément (`None` s'il n'a pas de texte).
    pub text: Option<String>,
}

impl NodeXml {
    /// Crée un élément vide.
    ///
    /// Entrées : l'URI d'espace de noms (ou `None`) et le nom local. Sortie : l'élément,
    /// sans attribut, sans enfant, sans texte.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(Some("urn:exemple"), "interface");
    /// assert_eq!(n.name, "interface");
    /// ```
    pub fn element(namespace_names: Option<&str>, name: &str) -> NodeXml {
        NodeXml {
            namespace_names: namespace_names.map(str::to_string),
            name: name.to_string(),
            attributes: Vec::new(),
            children: Vec::new(),
            text: None,
        }
    }

    /// Fixe le texte de l'élément (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "name").with_text("eth0");
    /// assert_eq!(n.text.as_deref(), Some("eth0"));
    /// ```
    pub fn with_text(mut self, text: &str) -> NodeXml {
        self.text = if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        };
        self
    }

    /// Ajoute un enfant à la fin (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a").with_child(NodeXml::element(None, "b"));
    /// assert_eq!(n.children.len(), 1);
    /// ```
    pub fn with_child(mut self, child: NodeXml) -> NodeXml {
        self.children.push(child);
        self
    }

    /// Ajoute un attribut à la fin (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "rpc").with_attribute(None, "message-id", "101");
    /// assert_eq!(n.attributes.len(), 1);
    /// ```
    pub fn with_attribute(mut self, namespace_names: Option<&str>, name: &str, value: &str) -> NodeXml {
        self.attributes.push(XmlAttribute {
            namespace_names: namespace_names.map(str::to_string),
            name: name.to_string(),
            value: value.to_string(),
        });
        self
    }

    /// Analyse un document XML (RFC 6241 §3.2 : pas de déclaration de type de document).
    ///
    /// Entrée : le texte du document. Sortie : l'élément racine, préfixes résolus en URI.
    ///
    /// Règles :
    /// - la déclaration `<?xml ...?>` est acceptée et ignorée ; les commentaires et les
    ///   instructions de traitement sont ignorés ; les sections CDATA deviennent du texte ;
    /// - le texte d'une feuille est conservé **tel quel** (espaces compris) ; les nœuds de
    ///   texte composés uniquement d'espaces blancs sont **supprimés** (indentation) ;
    ///   `text` vaut `None` quand il ne reste rien ;
    /// - contenu mixte : les textes non blancs sont concaténés dans `text`, dans l'ordre.
    ///
    /// # Erreurs
    ///
    /// [`XmlError::Empty`] (aucun élément), [`XmlError::MultipleRoots`] (plusieurs
    /// racines), [`XmlError::ForbiddenDtd`] (déclaration `<!DOCTYPE`),
    /// [`XmlError::UnknownPrefix`] et [`XmlError::Syntax`] (XML mal formé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let root = NodeXml::parse("<a xmlns=\"urn:x\"><b>1</b></a>");
    /// assert!(root.is_ok());
    /// ```
    pub fn parse(text: &str) -> Result<NodeXml, XmlError> {
        Parser::new(text).document()
    }

    /// Sérialise l'arbre en une ligne, de façon déterministe (mêmes entrées, mêmes octets).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let text = NodeXml::element(None, "a").serialize();
    /// assert!(text.contains("<a"));
    /// ```
    pub fn serialize(&self) -> String {
        Writer::new(false, None).document(self)
    }

    /// Sérialise sur une ligne en écrivant les éléments de l'espace de noms donné avec un
    /// préfixe (par exemple `nc:rpc-reply`). Réservé au processeur NETCONF.
    pub(crate) fn serialize_with_prefix(&self, path_prefix: &str, namespace_names: &str) -> String {
        Writer::new(false, Some((path_prefix.to_string(), namespace_names.to_string())))
            .document(self)
    }

    /// Sérialise l'arbre avec un élément par ligne.
    ///
    /// Le nombre de lignes de cette sortie est l'unité de « ligne de configuration » du
    /// banc (voir `ConfigGenerator` et `SimulatedStore::line_count`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a").with_child(NodeXml::element(None, "b"));
    /// assert_eq!(n.serialize_indented().lines().count(), 3);
    /// ```
    pub fn serialize_indented(&self) -> String {
        Writer::new(true, None).document(self)
    }

    /// Premier enfant direct portant cet espace de noms et ce nom local.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a").with_child(NodeXml::element(None, "b"));
    /// assert!(n.child(None, "b").is_some());
    /// ```
    pub fn child(&self, namespace_names: Option<&str>, name: &str) -> Option<&NodeXml> {
        self.children
            .iter()
            .find(|e| e.name == name && e.namespace_names.as_deref() == namespace_names)
    }

    /// Tous les enfants directs portant cet espace de noms et ce nom local, dans l'ordre.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NodeXml;
    /// let n = NodeXml::element(None, "a");
    /// assert!(n.named_children(None, "b").is_empty());
    /// ```
    pub fn named_children(&self, namespace_names: Option<&str>, name: &str) -> Vec<&NodeXml> {
        self.children
            .iter()
            .filter(|e| e.name == name && e.namespace_names.as_deref() == namespace_names)
            .collect()
    }
}

/// Erreur d'analyse d'un document XML ou d'une `<rpc-error>`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum XmlError {
    /// XML mal formé.
    #[error("XML mal formé à la ligne {line}, colonne {column} : {message}")]
    Syntax {
        /// Ligne (à partir de 1).
        line: usize,
        /// Colonne (à partir de 1).
        column: usize,
        /// Description de l'erreur.
        message: String,
    },
    /// Le document ne contient aucun élément.
    #[error("document XML vide")]
    Empty,
    /// Le document contient plus d'un élément racine.
    #[error("plusieurs éléments racine")]
    MultipleRoots,
    /// Le document déclare un type de document (RFC 6241 §3.2).
    #[error("déclaration de type de document interdite")]
    ForbiddenDtd,
    /// Un préfixe n'est lié à aucun espace de noms.
    #[error("préfixe inconnu : {path_prefix}")]
    UnknownPrefix {
        /// Le préfixe non résolu.
        path_prefix: String,
    },
    /// Le XML est bien formé mais un champ attendu manque ou a une valeur non permise
    /// (par exemple un `<rpc-error>` sans `error-tag`).
    #[error("champ « {field} » invalide : {reason}")]
    InvalidField {
        /// Nom du champ (`error-tag`, `error-type`...).
        field: String,
        /// Pourquoi il est refusé.
        reason: String,
    },
}

/// Une étape d'un [`Selector`] : un nom local et un prédicat d'égalité facultatif.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectorStep {
    /// Nom local de l'élément visé.
    pub name: String,
    /// Prédicat `[child='value']` : nom local de l'enfant et valeur de son texte.
    pub predicate: Option<(String, String)>,
}

/// Sélecteur de chemin très simple, de syntaxe `/a/b[c='v']/d`.
///
/// Noms locaux seulement (pas de préfixe), prédicat d'égalité sur un enfant. Il sert aux
/// règles `ignore` de la comparaison et aux captures de scénario. Le chemin **ne nomme
/// pas la racine** : la première étape désigne un enfant de la racine fournie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    /// Les étapes, depuis les enfants de la racine vers la cible.
    pub steps: Vec<SelectorStep>,
}

impl Selector {
    /// Analyse un sélecteur.
    ///
    /// # Erreurs
    ///
    /// [`XmlError::Syntax`] si le texte ne suit pas la syntaxe `/a/b[c='v']/d`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Selector;
    /// let s = Selector::parse("/interfaces/interface[name='eth0']/mtu");
    /// assert!(s.is_ok());
    /// ```
    pub fn parse(text: &str) -> Result<Selector, XmlError> {
        let error = |column: usize, message: &str| XmlError::Syntax {
            line: 1,
            column,
            message: message.to_string(),
        };
        if !text.starts_with('/') {
            return Err(error(1, "le chemin doit commencer par « / »"));
        }
        let c: Vec<char> = text.chars().collect();
        let at = |i: usize| c.get(i).copied();
        let mut steps = Vec::new();
        let mut i = 1;
        loop {
            let start = i;
            while at(i).is_some_and(|x| {
                !matches!(x, '/' | '[' | ']' | '\'' | '"' | '=') && !x.is_whitespace()
            }) {
                i += 1;
            }
            if i == start {
                return Err(error(i + 1, "nom d'étape vide ou invalide"));
            }
            let name: String = c[start..i].iter().collect();
            let mut predicate = None;
            if at(i) == Some('[') {
                i += 1;
                let key_start = i;
                while at(i).is_some_and(|x| x != '=' && x != ']') {
                    i += 1;
                }
                if at(i) != Some('=') || i == key_start {
                    return Err(error(i + 1, "prédicat « [enfant='valeur'] » attendu"));
                }
                let key: String = c[key_start..i].iter().collect();
                i += 1;
                if at(i) != Some('\'') {
                    return Err(error(i + 1, "valeur entre apostrophes attendue"));
                }
                i += 1;
                let value_start = i;
                while at(i).is_some_and(|x| x != '\'') {
                    i += 1;
                }
                if at(i).is_none() {
                    return Err(error(i + 1, "apostrophe fermante manquante"));
                }
                let value: String = c[value_start..i].iter().collect();
                i += 1;
                if at(i) != Some(']') {
                    return Err(error(i + 1, "« ] » attendu"));
                }
                i += 1;
                predicate = Some((key, value));
            }
            steps.push(SelectorStep { name, predicate });
            match at(i) {
                None => break,
                Some('/') => i += 1,
                Some(_) => return Err(error(i + 1, "caractère inattendu")),
            }
        }
        Ok(Selector { steps })
    }

    /// Renvoie les nœuds désignés par le sélecteur, dans l'ordre du document.
    ///
    /// La première étape est comparée aux **enfants** de `root` (la racine elle-même, par
    /// exemple `<data>`, n'est pas nommée dans le chemin).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{NodeXml, Selector};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let tree = NodeXml::parse("<data><a><b>1</b></a></data>")?;
    /// let found_all = Selector::parse("/a/b")?.select(&tree);
    /// assert_eq!(found_all.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn select<'a>(&self, root: &'a NodeXml) -> Vec<&'a NodeXml> {
        let mut current_items: Vec<&'a NodeXml> = vec![root];
        for step in &self.steps {
            let mut next_items = Vec::new();
            for parent in current_items {
                for child in &parent.children {
                    let predicate_ok = step.predicate.as_ref().is_none_or(|(key, value)| {
                        child
                            .children
                            .iter()
                            .any(|c| c.name == *key && c.text.as_deref() == Some(value.as_str()))
                    });
                    if child.name == step.name && predicate_ok {
                        next_items.push(child);
                    }
                }
            }
            current_items = next_items;
        }
        current_items
    }
}

/// Chemin du schéma léger : suite de `(space de names, name local)`.
///
/// Écriture textuelle : `/{urn:exemple}a/{urn:exemple}b`. Comme pour le sélecteur, la
/// racine (`<data>`) n'est pas nommée.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LightPath {
    /// Les segments, depuis les enfants de la racine vers la cible.
    pub segments: Vec<(Option<String>, String)>,
}

impl LightPath {
    /// Analyse l'écriture textuelle d'un chemin.
    ///
    /// # Erreurs
    ///
    /// [`SchemaError::Path`] si le texte est mal formé.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::LightPath;
    /// let c = LightPath::parse("/{urn:exemple}interfaces/{urn:exemple}interface");
    /// assert!(c.is_ok());
    /// ```
    pub fn parse(text: &str) -> Result<LightPath, SchemaError> {
        let error = |reason: &str| SchemaError::Path {
            path: text.to_string(),
            reason: reason.to_string(),
        };
        let Some(mut remains) = text.strip_prefix('/') else {
            return Err(error("le chemin doit commencer par « / »"));
        };
        let mut segments = Vec::new();
        loop {
            let (space, after) = match remains.strip_prefix('{') {
                Some(r) => {
                    let Some(end) = r.find('}') else {
                        return Err(error("« } » manquant après l'espace de noms"));
                    };
                    let uri = &r[..end];
                    if uri.is_empty() {
                        return Err(error("espace de noms vide"));
                    }
                    (Some(uri.to_string()), &r[end + 1..])
                }
                None => (None, remains),
            };
            let name_end = after.find('/').unwrap_or(after.len());
            let name = &after[..name_end];
            if name.is_empty() || name.contains(['{', '}']) {
                return Err(error("nom local vide ou invalide"));
            }
            segments.push((space, name.to_string()));
            if name_end >= after.len() {
                break;
            }
            remains = &after[name_end + 1..];
        }
        Ok(LightPath { segments })
    }
}

/// Une liste du schéma léger et les clés qui identifient ses entrées.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListDefinition {
    /// Chemin de la liste.
    pub path: LightPath,
    /// Noms locaux des enfants qui forment la clé, dans l'ordre.
    pub keys: Vec<String>,
}

/// Schéma léger : sans YANG, dit quelles entrées sont des listes et par quelles clés on
/// les identifie (fusion, remplacement, suppression).
///
/// Format YAML : clés `lists` (éléments `path`, `keys`) et `leaf_lists`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LightSchema {
    /// Les listes à clés.
    pub lists: Vec<ListDefinition>,
    /// Les listes de feuilles (`leaf-list`), dont les entrées sont identifiées par leur texte.
    pub leaf_lists: Vec<LightPath>,
}

impl LightSchema {
    /// Schéma sans aucune liste.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::LightSchema;
    /// assert!(LightSchema::empty().lists.is_empty());
    /// ```
    pub fn empty() -> LightSchema {
        LightSchema::default()
    }

    /// Lit un schéma léger au format YAML.
    ///
    /// # Erreurs
    ///
    /// [`SchemaError::Yaml`] (YAML invalide) ou [`SchemaError::Path`] (chemin mal formé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::LightSchema;
    /// let text = "listes:\n  - chemin: /{urn:x}a/{urn:x}b\n    cles: [name]\n";
    /// assert!(LightSchema::from_yaml(text).is_ok());
    /// ```
    pub fn from_yaml(text: &str) -> Result<LightSchema, SchemaError> {
        let raw: SchemaYaml = yaml_serde::from_str(text).map_err(|e| SchemaError::Yaml {
            message: e.to_string(),
        })?;
        let mut schema = LightSchema::empty();
        for list in raw.lists {
            schema.lists.push(ListDefinition {
                path: LightPath::parse(&list.path)?,
                keys: list.keys,
            });
        }
        for path in raw.leaf_lists {
            schema.leaf_lists.push(LightPath::parse(&path)?);
        }
        Ok(schema)
    }

    /// Clés de la liste située à ce chemin, ou `None` si ce n'est pas une liste à clés.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{LightPath, LightSchema};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let path = LightPath::parse("/{urn:x}a")?;
    /// assert!(LightSchema::empty().keys_of(&path).is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn keys_of(&self, path: &LightPath) -> Option<&[String]> {
        self.lists
            .iter()
            .find(|l| l.path == *path)
            .map(|l| l.keys.as_slice())
    }

    /// Indique si le chemin désigne une liste de feuilles.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{LightPath, LightSchema};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let path = LightPath::parse("/{urn:x}a")?;
    /// assert!(!LightSchema::empty().is_leaf_list(&path));
    /// # Ok(())
    /// # }
    /// ```
    pub fn is_leaf_list(&self, path: &LightPath) -> bool {
        self.leaf_lists.contains(path)
    }
}

/// Erreur de lecture d'un schéma léger.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SchemaError {
    /// Le YAML est invalide.
    #[error("schéma léger : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Un chemin est mal formé.
    #[error("schéma léger : chemin invalide « {path} » : {reason}")]
    Path {
        /// Le chemin fautif, tel qu'écrit.
        path: String,
        /// Pourquoi il est refusé.
        reason: String,
    },
}

/// Champ `error-type` d'une `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorType {
    /// Couche transport (`transport`).
    Transport,
    /// Couche RPC (`rpc`).
    Rpc,
    /// Couche protocole (`protocol`).
    Protocol,
    /// Couche application (`application`).
    Application,
}

/// Champ `error-severity` d'une `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Severity {
    /// Erreur (`error`).
    Error,
    /// Avertissement (`warning`).
    Warning,
}

/// Champ `error-tag` d'une `<rpc-error>` : les codes de l'annexe A de RFC 6241.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagError {
    /// `in-use`.
    InUse,
    /// `invalid-value`.
    InvalidValue,
    /// `too-big`.
    TooBig,
    /// `missing-attribute`.
    MissingAttribute,
    /// `bad-attribute`.
    BadAttribute,
    /// `unknown-attribute`.
    UnknownAttribute,
    /// `missing-element`.
    MissingElement,
    /// `bad-element`.
    BadElement,
    /// `unknown-element`.
    UnknownElement,
    /// `unknown-namespace`.
    UnknownNamespace,
    /// `access-denied`.
    AccessDenied,
    /// `lock-denied`.
    LockDenied,
    /// `resource-denied`.
    ResourceDenied,
    /// `rollback-failed`.
    RollbackFailed,
    /// `data-exists`.
    DataExists,
    /// `data-missing`.
    DataMissing,
    /// `operation-not-supported`.
    OperationNotSupported,
    /// `operation-failed`.
    OperationFailed,
    /// `partial-operation`.
    PartialOperation,
    /// `malformed-message`.
    MalformedMessage,
}

impl TagError {
    /// Texte du code tel qu'il apparaît dans `<error-tag>` (par exemple `data-exists`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagError;
    /// assert_eq!(TagError::DataExists.as_text(), "data-exists");
    /// ```
    pub fn as_text(&self) -> &'static str {
        match self {
            TagError::InUse => "in-use",
            TagError::InvalidValue => "invalid-value",
            TagError::TooBig => "too-big",
            TagError::MissingAttribute => "missing-attribute",
            TagError::BadAttribute => "bad-attribute",
            TagError::UnknownAttribute => "unknown-attribute",
            TagError::MissingElement => "missing-element",
            TagError::BadElement => "bad-element",
            TagError::UnknownElement => "unknown-element",
            TagError::UnknownNamespace => "unknown-namespace",
            TagError::AccessDenied => "access-denied",
            TagError::LockDenied => "lock-denied",
            TagError::ResourceDenied => "resource-denied",
            TagError::RollbackFailed => "rollback-failed",
            TagError::DataExists => "data-exists",
            TagError::DataMissing => "data-missing",
            TagError::OperationNotSupported => "operation-not-supported",
            TagError::OperationFailed => "operation-failed",
            TagError::PartialOperation => "partial-operation",
            TagError::MalformedMessage => "malformed-message",
        }
    }

    /// Code correspondant à un texte d'`<error-tag>`, ou `None` si le texte est inconnu.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagError;
    /// assert_eq!(TagError::from_text("in-use"), Some(TagError::InUse));
    /// ```
    pub fn from_text(text: &str) -> Option<TagError> {
        ALL_TAGS
            .iter()
            .copied()
            .find(|t| t.as_text() == text)
    }
}

/// Tous les codes de l'annexe A, pour la lecture réciproque.
const ALL_TAGS: [TagError; 20] = [
    TagError::InUse,
    TagError::InvalidValue,
    TagError::TooBig,
    TagError::MissingAttribute,
    TagError::BadAttribute,
    TagError::UnknownAttribute,
    TagError::MissingElement,
    TagError::BadElement,
    TagError::UnknownElement,
    TagError::UnknownNamespace,
    TagError::AccessDenied,
    TagError::LockDenied,
    TagError::ResourceDenied,
    TagError::RollbackFailed,
    TagError::DataExists,
    TagError::DataMissing,
    TagError::OperationNotSupported,
    TagError::OperationFailed,
    TagError::PartialOperation,
    TagError::MalformedMessage,
];

/// Une `<rpc-error>` (RFC 6241 §4.3).
///
/// Implémente `Display` et `std::error::Error` (utilisable avec `?` dans les tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcError {
    /// `error-type`.
    pub error_type: ErrorType,
    /// `error-tag`.
    pub tag: TagError,
    /// `error-severity`.
    pub severity: Severity,
    /// `error-app-tag`.
    pub app_tag: Option<String>,
    /// `error-path`.
    pub path: Option<String>,
    /// `error-message`.
    pub message: Option<String>,
    /// Éléments de `error-info` (par exemple `session-id` pour `lock-denied`).
    pub info: Vec<NodeXml>,
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "rpc-error {} (type {}) : {}",
            self.tag.as_text(),
            type_text(self.error_type),
            self.message.as_deref().unwrap_or("sans message")
        )
    }
}

fn type_text(error_type: ErrorType) -> &'static str {
    match error_type {
        ErrorType::Transport => "transport",
        ErrorType::Rpc => "rpc",
        ErrorType::Protocol => "protocol",
        ErrorType::Application => "application",
    }
}

impl std::error::Error for RpcError {}

impl RpcError {
    /// Construit l'élément `<rpc-error>` (espace de noms de base NETCONF).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{RpcError, Severity, TagError, ErrorType};
    /// let e = RpcError {
    ///     error_type: ErrorType::Protocol,
    ///     tag: TagError::DataExists,
    ///     severity: Severity::Error,
    ///     app_tag: None,
    ///     path: None,
    ///     message: None,
    ///     info: vec![],
    /// };
    /// assert_eq!(e.to_xml().name, "rpc-error");
    /// ```
    pub fn to_xml(&self) -> NodeXml {
        let field = |name: &str, text: &str| {
            NodeXml::element(Some(NS_NETCONF_BASE), name).with_text(text)
        };
        let mut root = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-error")
            .with_child(field("error-type", type_text(self.error_type)))
            .with_child(field("error-tag", self.tag.as_text()))
            .with_child(field(
                "error-severity",
                match self.severity {
                    Severity::Error => "error",
                    Severity::Warning => "warning",
                },
            ));
        if let Some(app_tag) = &self.app_tag {
            root = root.with_child(field("error-app-tag", app_tag));
        }
        if let Some(path) = &self.path {
            root = root.with_child(field("error-path", path));
        }
        if let Some(message) = &self.message {
            root = root.with_child(field("error-message", message));
        }
        if !self.info.is_empty() {
            let mut info = NodeXml::element(Some(NS_NETCONF_BASE), "error-info");
            info.children = self.info.clone();
            root = root.with_child(info);
        }
        root
    }

    /// Lit un élément `<rpc-error>`.
    ///
    /// # Erreurs
    ///
    /// [`XmlError::InvalidField`] si un champ obligatoire (`error-type`, `error-tag`,
    /// `error-severity`) manque ou a une valeur inconnue.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{RpcError, NodeXml};
    /// let node = NodeXml::element(None, "rpc-error");
    /// assert!(RpcError::from_xml(&node).is_err());
    /// ```
    pub fn from_xml(node: &NodeXml) -> Result<RpcError, XmlError> {
        let child = |name: &str| node.children.iter().find(|e| e.name == name);
        let text = |name: &str| child(name).and_then(|e| e.text.as_deref()).map(str::trim);
        let invalid = |field: &str, reason: String| XmlError::InvalidField {
            field: field.to_string(),
            reason,
        };
        let error_type = match text("error-type") {
            Some("transport") => ErrorType::Transport,
            Some("rpc") => ErrorType::Rpc,
            Some("protocol") => ErrorType::Protocol,
            Some("application") => ErrorType::Application,
            Some(other) => {
                return Err(invalid(
                    "error-type",
                    format!("valeur inconnue « {other} »"),
                ));
            }
            None => return Err(invalid("error-type", "champ absent".to_string())),
        };
        let tag = match text("error-tag") {
            Some(t) => TagError::from_text(t)
                .ok_or_else(|| invalid("error-tag", format!("valeur inconnue « {t} »")))?,
            None => return Err(invalid("error-tag", "champ absent".to_string())),
        };
        let severity = match text("error-severity") {
            Some("error") => Severity::Error,
            Some("warning") => Severity::Warning,
            Some(other) => {
                return Err(invalid(
                    "error-severity",
                    format!("valeur inconnue « {other} »"),
                ));
            }
            None => return Err(invalid("error-severity", "champ absent".to_string())),
        };
        let raw = |name: &str| child(name).and_then(|e| e.text.clone());
        Ok(RpcError {
            error_type,
            tag,
            severity,
            app_tag: raw("error-app-tag"),
            path: raw("error-path"),
            message: raw("error-message"),
            info: child("error-info")
                .map(|e| e.children.clone())
                .unwrap_or_default(),
        })
    }
}

/// Filtre de sous-arbre (RFC 6241 §6), analysé depuis le contenu de `<filter type="subtree">`.
#[derive(Debug, Clone)]
pub struct SubtreeFilter {
    nodes: Vec<NodeXml>,
}

impl SubtreeFilter {
    /// Analyse le contenu d'un filtre de sous-arbre.
    ///
    /// Entrée : l'élément `<filter>` (ses enfants forment le filtre).
    ///
    /// # Erreurs
    ///
    /// Une [`RpcError`] (`bad-element`, `unknown-namespace`...) si le filtre est invalide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SubtreeFilter, NodeXml};
    /// let filter = NodeXml::element(None, "filter").with_attribute(None, "type", "subtree");
    /// assert!(SubtreeFilter::parse(&filter).is_ok());
    /// ```
    pub fn parse(filter: &NodeXml) -> Result<SubtreeFilter, RpcError> {
        let filter_type = filter
            .attributes
            .iter()
            .find(|a| a.namespace_names.is_none() && a.name == "type")
            .map(|a| a.value.as_str());
        if let Some(other) = filter_type.filter(|t| *t != "subtree") {
            return Err(protocol_error(
                TagError::OperationNotSupported,
                &format!("type de filtre non géré : {other}"),
            ));
        }
        Ok(SubtreeFilter {
            nodes: filter.children.clone(),
        })
    }

    /// Applique le filtre à des données (élément `<data>`) et renvoie un `<data>` qui ne
    /// contient que le sous-arbre retenu.
    ///
    /// Règles de RFC 6241 §6 : sélection d'espace de noms, d'attributs, nœuds conteneurs,
    /// de sélection et de correspondance de contenu. Un filtre vide ne retient rien (un
    /// `<data/>` vide).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SubtreeFilter, NodeXml};
    /// let data = NodeXml::element(None, "data");
    /// if let Ok(filter) = SubtreeFilter::parse(&NodeXml::element(None, "filter")) {
    ///     let _retenu = filter.apply(&data);
    /// }
    /// ```
    pub fn apply(&self, data: &NodeXml) -> NodeXml {
        let mut pairs = Vec::new();
        for (i, child) in data.children.iter().enumerate() {
            for node in &self.nodes {
                if let Some(r) = evaluate(node, child) {
                    pairs.push((i, r));
                }
            }
        }
        materialize(data, &partial_since(pairs))
    }
}

/// Datastore NETCONF connu du simulateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum Datastore {
    /// `running`.
    Running,
    /// `candidate` (capacité `:candidate`).
    Candidate,
}

/// Opération par défaut de `<edit-config>` (RFC 6241 §7.2, `default-operation`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OperationDefault {
    /// `merge` (valeur par défaut).
    #[default]
    Merge,
    /// `replace`.
    Replace,
    /// `none`.
    NoneEntry,
}

/// Option d'erreur de `<edit-config>` (RFC 6241 §7.2, `error-option`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ErrorOption {
    /// `stop-on-error` (valeur par défaut).
    #[default]
    StopOnError,
    /// `continue-on-error`.
    ContinueOnError,
    /// `rollback-on-error`.
    RollbackOnError,
}

/// Valeur de l'attribut `operation` d'un élément de `<config>` (RFC 6241 §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OperationEdition {
    /// `merge`.
    Merge,
    /// `replace`.
    Replace,
    /// `create`.
    Create,
    /// `delete`.
    Delete,
    /// `remove`.
    Remove,
}

impl OperationEdition {
    /// Texte de la valeur de l'attribut `operation` (`merge`, `replace`, `create`,
    /// `delete`, `remove`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::OperationEdition;
    /// assert_eq!(OperationEdition::Remove.as_text(), "remove");
    /// ```
    pub fn as_text(&self) -> &'static str {
        match self {
            OperationEdition::Merge => "merge",
            OperationEdition::Replace => "replace",
            OperationEdition::Create => "create",
            OperationEdition::Delete => "delete",
            OperationEdition::Remove => "remove",
        }
    }
}

/// Source de `<copy-config>` (RFC 6241 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CopySource {
    /// Un datastore.
    Datastore(Datastore),
    /// Une configuration donnée en ligne : l'élément `<config>` (voir la table en tête de module).
    Config(NodeXml),
}

/// Commit confirmé en attente dans un [`SimulatedStore`] (J2, WP203, `RFC6241-8.4.1`).
///
/// ```
/// use std::time::Duration;
/// use nos_testkit::sim_store::SimulatedConfirmation;
///
/// let c = SimulatedConfirmation { session: 1, persist: None, deadline: Duration::from_secs(600) };
/// assert!(c.persist.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimulatedConfirmation {
    /// Session qui a lancé le commit confirmé.
    pub session: u32,
    /// Jeton `persist` (`None` : la confirmation doit venir de la même session, et la fin de cette
    /// session fait revenir l'état d'avant, `RFC6241-8.4.1-MUST-4`).
    pub persist: Option<String>,
    /// Échéance sur l'horloge du simulateur (durée écoulée depuis son démarrage).
    pub deadline: std::time::Duration,
}

/// Magasin de configuration du simulateur : `running`, `candidate` facultatif, verrous.
///
/// Toutes les méthodes agissent au nom d'une session (identifiant `session`), pour les
/// verrous et les écritures (RFC 6241 §7.5 et §7.6).
///
/// **Datastore absent** (`Candidate` alors que le magasin a été créé sans `candidate`) :
/// toutes les méthodes qui renvoient une [`RpcError`] répondent de la même façon,
/// `operation-not-supported` (type `protocol`). Les méthodes sans erreur possible
/// (`snapshot`, `line_count`) renvoient alors un `<data/>` vide et 0.
#[derive(Debug)]
pub struct SimulatedStore {
    schema: LightSchema,
    running: Arc<NodeXml>,
    candidate: Option<Arc<NodeXml>>,
    lock_running: Option<u32>,
    lock_candidate: Option<u32>,
    confirmation: Option<SimulatedConfirmation>,
    before_confirmation: Option<Arc<NodeXml>>,
}

impl SimulatedStore {
    /// Crée un magasin.
    ///
    /// Entrées : le schéma léger, la configuration initiale (élément `<data>`, **partagée**
    /// par `Arc` : elle n'est copiée qu'à la première modification d'un datastore, ce qui
    /// permet à une flotte de partager une seule configuration) et la présence de
    /// `candidate`.
    ///
    /// # Erreurs
    ///
    /// Une [`RpcError`] `bad-element` (type `protocol`) si la racine de `config_initial`
    /// n'est pas `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let _m = SimulatedStore::new(LightSchema::empty(), None, true).is_ok();
    /// ```
    pub fn new(
        schema: LightSchema,
        config_initial: Option<Arc<NodeXml>>,
        with_candidate: bool,
    ) -> Result<SimulatedStore, RpcError> {
        let running = match config_initial {
            Some(config) if config.name != "data" => {
                return Err(protocol_error(
                    TagError::BadElement,
                    &format!(
                        "la configuration initiale doit avoir pour racine <data>, pas <{}>",
                        config.name
                    ),
                ));
            }
            Some(config) => config,
            None => Arc::new(data_empties()),
        };
        Ok(SimulatedStore {
            schema,
            candidate: with_candidate.then(|| Arc::clone(&running)),
            running,
            lock_running: None,
            lock_candidate: None,
            confirmation: None,
            before_confirmation: None,
        })
    }

    /// Lit un datastore (`<get-config>`), avec un filtre facultatif.
    ///
    /// Sortie : l'élément `<data>`.
    ///
    /// # Erreurs
    ///
    /// Une [`RpcError`] `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert!(m.read(Datastore::Running, None).is_ok());
    /// ```
    pub fn read(
        &self,
        ds: Datastore,
        filter: Option<&SubtreeFilter>,
    ) -> Result<NodeXml, RpcError> {
        let data = self.data(ds).ok_or_else(ds_absent)?;
        Ok(match filter {
            Some(f) => f.apply(data),
            None => (**data).clone(),
        })
    }

    /// Applique un `<edit-config>` (RFC 6241 §7.2) ; `config` est l'élément `<config>`.
    ///
    /// L'opération par défaut s'applique à chaque élément sans attribut `operation`
    /// (attribut dans l'espace de noms de base NETCONF) ; les éléments des listes sont
    /// identifiés par les clés du schéma léger. `create` sur une donnée existante donne
    /// `data-exists` ; `delete` sur une donnée absente donne `data-missing` ; `remove` sur
    /// une donnée absente réussit. Une écriture alors qu'une autre session tient le verrou
    /// donne `in-use`. Une racine qui n'est pas `<config>` donne `bad-element`.
    ///
    /// Options d'erreur : `StopOnError` s'arrête à la première erreur et **garde** les
    /// modifications déjà faites ; `ContinueOnError` applique le reste et renvoie toutes
    /// les erreurs ; `RollbackOnError` ne modifie rien dès qu'une erreur survient.
    ///
    /// # Erreurs
    ///
    /// La liste (non vide) des [`RpcError`] rencontrées ; `operation-not-supported` si le
    /// datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{
    ///     Datastore, SimulatedStore, NodeXml, OperationDefault, ErrorOption, LightSchema,
    /// };
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// let config = NodeXml::element(None, "config");
    /// let r = m.edit(
    ///     1,
    ///     Datastore::Running,
    ///     &config,
    ///     OperationDefault::Merge,
    ///     ErrorOption::StopOnError,
    /// );
    /// assert!(r.is_ok());
    /// ```
    pub fn edit(
        &mut self,
        session: u32,
        ds: Datastore,
        config: &NodeXml,
        default_value: OperationDefault,
        option: ErrorOption,
    ) -> Result<(), Vec<RpcError>> {
        if self.data(ds).is_none() {
            return Err(vec![ds_absent()]);
        }
        if config.name != "config" {
            return Err(vec![protocol_error(
                TagError::BadElement,
                &format!("la racine doit être <config>, pas <{}>", config.name),
            )]);
        }
        self.verify_write(ds, session).map_err(|e| vec![e])?;
        let Some(current) = self.data(ds) else {
            return Err(vec![ds_absent()]);
        };
        let mut copy: NodeXml = (**current).clone();
        if default_value == OperationDefault::Replace {
            copy.children.clear();
            copy.text = None;
        }
        let mut engine = Engine {
            schema: &self.schema,
            option,
            errors: Vec::new(),
            stopping: false,
            text_path: Vec::new(),
        };
        let operation = match default_value {
            OperationDefault::Merge => EffectiveOp::Merge,
            OperationDefault::Replace => EffectiveOp::Replace,
            OperationDefault::NoneEntry => EffectiveOp::NoneEntry,
        };
        engine.apply_list(
            &mut copy.children,
            &config.children,
            &mut Vec::new(),
            operation,
        );
        let errors = engine.errors;
        if (errors.is_empty() || option != ErrorOption::RollbackOnError)
            && let Some(target) = self.data_mut(ds)
            && **target != copy
        {
            *target = Arc::new(copy);
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }

    /// Applique un `<copy-config>` (RFC 6241 §7.3).
    ///
    /// Avec `CopySource::Config`, l'élément est un `<config>`.
    ///
    /// # Erreurs
    ///
    /// `invalid-value` si la source et la cible sont le même datastore ; `in-use` si un
    /// verrou d'une autre session s'y oppose ; `operation-not-supported` si un datastore
    /// est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema, CopySource};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// let r = m.do_copy(1, Datastore::Running, CopySource::Datastore(Datastore::Candidate));
    /// assert!(r.is_ok());
    /// ```
    pub fn do_copy(
        &mut self,
        session: u32,
        target: Datastore,
        source: CopySource,
    ) -> Result<(), RpcError> {
        if self.data(target).is_none() {
            return Err(ds_absent());
        }
        let new_items = match source {
            CopySource::Datastore(origin) => {
                let data = self.data(origin).ok_or_else(ds_absent)?;
                if origin == target {
                    return Err(protocol_error(
                        TagError::InvalidValue,
                        "la source et la cible de <copy-config> sont le même datastore",
                    ));
                }
                Arc::clone(data)
            }
            CopySource::Config(config) => {
                if config.name != "config" {
                    return Err(protocol_error(
                        TagError::BadElement,
                        &format!("la racine doit être <config>, pas <{}>", config.name),
                    ));
                }
                let mut data = data_empties();
                data.children = config.children.iter().map(clean).collect();
                Arc::new(data)
            }
        };
        self.verify_write(target, session)?;
        if let Some(location) = self.data_mut(target) {
            *location = new_items;
        }
        Ok(())
    }

    /// Applique un `<delete-config>` (RFC 6241 §7.4).
    ///
    /// # Erreurs
    ///
    /// Une [`RpcError`] si le datastore est `running` (`operation-not-supported`) ou
    /// verrouillé par une autre session (`in-use`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.delete(1, Datastore::Running).is_err());
    /// ```
    pub fn delete(&mut self, session: u32, ds: Datastore) -> Result<(), RpcError> {
        if self.data(ds).is_none() {
            return Err(ds_absent());
        }
        if ds == Datastore::Running {
            return Err(protocol_error(
                TagError::OperationNotSupported,
                "le datastore running ne peut pas être supprimé",
            ));
        }
        self.verify_write(ds, session)?;
        if let Some(location) = self.data_mut(ds) {
            *location = Arc::new(data_empties());
        }
        Ok(())
    }

    /// Valide `candidate` dans `running` (`<commit>`, RFC 6241 §8.3.4.1).
    ///
    /// # Erreurs
    ///
    /// `operation-not-supported` sans `candidate` ; `in-use` si `running` est verrouillé
    /// par une autre session.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.validate_candidate_datastore(1).is_ok());
    /// ```
    pub fn validate_candidate_datastore(&mut self, session: u32) -> Result<(), RpcError> {
        let Some(candidate) = self.candidate.clone() else {
            return Err(ds_absent());
        };
        self.verify_write(Datastore::Running, session)?;
        self.verify_write(Datastore::Candidate, session)?;
        self.validate_data(&candidate)?;
        self.running = candidate;
        Ok(())
    }

    /// Remet `candidate` à l'état de `running` (`<discard-changes>`, RFC 6241 §8.3.4.2).
    ///
    /// Sans `candidate`, ne fait rien.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.abandon_candidate(1);
    /// ```
    pub fn abandon_candidate(&mut self, _session: u32) {
        if self.candidate.is_some() {
            self.candidate = Some(Arc::clone(&self.running));
        }
    }

    /// Indique si le magasin possède un datastore `candidate`.
    ///
    /// Sert au processeur NETCONF pour annoncer (ou non) `:candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.owns_candidate());
    /// ```
    pub fn owns_candidate(&self) -> bool {
        self.candidate.is_some()
    }

    /// Indique si `candidate` diffère de `running` (toujours `false` sans `candidate`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(!m.candidate_modified());
    /// ```
    pub fn candidate_modified(&self) -> bool {
        self.candidate
            .as_ref()
            .is_some_and(|c| !Arc::ptr_eq(c, &self.running) && **c != *self.running)
    }

    /// Prend le verrou d'un datastore (`<lock>`, RFC 6241 §7.5).
    ///
    /// # Erreurs
    ///
    /// - `lock-denied`, avec l'identifiant de session du détenteur dans `info` (élément
    ///   `session-id`), si le verrou est déjà tenu ;
    /// - `operation-failed` si la cible est `candidate` et qu'elle contient des changements
    ///   non validés (RFC 6241 §7.5, deuxième condition de refus) ;
    /// - `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert!(m.acquire_lock(Datastore::Running, 1).is_ok());
    /// ```
    pub fn acquire_lock(&mut self, ds: Datastore, session: u32) -> Result<(), RpcError> {
        if self.data(ds).is_none() {
            return Err(ds_absent());
        }
        if let Some(holder) = self.lock_holder(ds) {
            let mut error = protocol_error(
                TagError::LockDenied,
                &format!("verrou déjà tenu par la session {holder}"),
            );
            error.info.push(
                NodeXml::element(Some(NS_NETCONF_BASE), "session-id")
                    .with_text(&holder.to_string()),
            );
            return Err(error);
        }
        if ds == Datastore::Candidate && self.candidate_modified() {
            return Err(protocol_error(
                TagError::OperationFailed,
                "candidate contient des changements non validés",
            ));
        }
        *self.lock_mutable(ds) = Some(session);
        Ok(())
    }

    /// Rend le verrou d'un datastore (`<unlock>`, RFC 6241 §7.6).
    ///
    /// Rendre le verrou de `candidate` **abandonne** ses changements (RFC 6241 §8.3.5.2).
    ///
    /// # Erreurs
    ///
    /// Une [`RpcError`] si la session ne tient pas ce verrou (`operation-failed`) ;
    /// `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert!(m.unlock(Datastore::Running, 1).is_err());
    /// ```
    pub fn unlock(&mut self, ds: Datastore, session: u32) -> Result<(), RpcError> {
        if self.data(ds).is_none() {
            return Err(ds_absent());
        }
        if self.lock_holder(ds) != Some(session) {
            return Err(protocol_error(
                TagError::OperationFailed,
                "la session ne tient pas le verrou de ce datastore",
            ));
        }
        *self.lock_mutable(ds) = None;
        if ds == Datastore::Candidate {
            self.abandon_candidate(session);
        }
        Ok(())
    }

    /// Session qui tient le verrou du datastore, s'il y en a une (`None` aussi si absent).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// assert_eq!(m.lock_holder(Datastore::Running), None);
    /// ```
    pub fn lock_holder(&self, ds: Datastore) -> Option<u32> {
        match ds {
            Datastore::Running => self.lock_running,
            Datastore::Candidate if self.candidate.is_some() => self.lock_candidate,
            Datastore::Candidate => None,
        }
    }

    /// Fin de session : libère ses verrous et abandonne les changements de `candidate`
    /// si cette session tenait le verrou de `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.release_session(1);
    /// ```
    pub fn release_session(&mut self, session: u32) {
        if self.lock_running == Some(session) {
            self.lock_running = None;
        }
        if self.lock_candidate == Some(session) {
            self.lock_candidate = None;
            self.abandon_candidate(session);
        }
    }

    /// Copie complète d'un datastore (élément `<data>`), sans filtre. Datastore absent :
    /// `<data/>` vide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// let _donnees = m.snapshot(Datastore::Running);
    /// ```
    pub fn snapshot(&self, ds: Datastore) -> NodeXml {
        self.data(ds)
            .map_or_else(data_empties, |d| (**d).clone())
    }

    /// Nombre de lignes de `serialize_indented` du datastore (voir
    /// [`NodeXml::serialize_indented`]). Datastore absent : 0.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, false) else { return };
    /// let _n = m.line_count(Datastore::Running);
    /// ```
    pub fn line_count(&self, ds: Datastore) -> usize {
        self.data(ds).map_or(0, |d| count_lines(d))
    }

    /// Remplace le contenu d'un datastore. Faux (sans effet) si le datastore est absent ou
    /// si la racine n'est pas `<data>`.
    pub(crate) fn replace_data(&mut self, ds: Datastore, data: NodeXml) -> bool {
        if data.name != "data" {
            return false;
        }
        match self.data_mut(ds) {
            Some(location) => {
                *location = Arc::new(data);
                true
            }
            None => false,
        }
    }

    fn data(&self, ds: Datastore) -> Option<&Arc<NodeXml>> {
        match ds {
            Datastore::Running => Some(&self.running),
            Datastore::Candidate => self.candidate.as_ref(),
        }
    }

    fn data_mut(&mut self, ds: Datastore) -> Option<&mut Arc<NodeXml>> {
        match ds {
            Datastore::Running => Some(&mut self.running),
            Datastore::Candidate => self.candidate.as_mut(),
        }
    }

    fn lock_mutable(&mut self, ds: Datastore) -> &mut Option<u32> {
        match ds {
            Datastore::Running => &mut self.lock_running,
            Datastore::Candidate => &mut self.lock_candidate,
        }
    }

    /// Refuse l'écriture (`in-use`) si une autre session tient le verrou du datastore.
    fn verify_write(&self, ds: Datastore, session: u32) -> Result<(), RpcError> {
        match self.lock_holder(ds) {
            Some(holder) if holder != session => Err(protocol_error(
                TagError::InUse,
                &format!("datastore verrouillé par la session {holder}"),
            )),
            _ => Ok(()),
        }
    }

    fn validate_data(&self, data: &NodeXml) -> Result<(), RpcError> {
        if data.name != "data" {
            return Err(protocol_error(
                TagError::BadElement,
                "la racine de configuration doit être <data>",
            ));
        }
        fn browse(
            schema: &LightSchema,
            node: &NodeXml,
            path: &mut Vec<(Option<String>, String)>,
        ) -> Result<(), RpcError> {
            path.push((node.namespace_names.clone(), node.name.clone()));
            let light_path = LightPath {
                segments: path.clone(),
            };
            if let Some(keys) = schema.keys_of(&light_path) {
                for key in keys {
                    if !node
                        .children
                        .iter()
                        .any(|e| e.name == *key && e.text.is_some())
                    {
                        return Err(protocol_error(
                            TagError::MissingElement,
                            &format!("clé « {key} » absente de l'entrée <{}>", node.name),
                        ));
                    }
                }
            }
            for child in &node.children {
                browse(schema, child, path)?;
            }
            path.pop();
            Ok(())
        }
        let mut path = Vec::new();
        for child in &data.children {
            browse(&self.schema, child, &mut path)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Erreurs et utilitaires internes
// ---------------------------------------------------------------------------

/// Erreur `protocol` de sévérité `error`.
pub(crate) fn protocol_error(tag: TagError, message: &str) -> RpcError {
    RpcError {
        error_type: ErrorType::Protocol,
        tag,
        severity: Severity::Error,
        app_tag: None,
        path: None,
        message: Some(message.to_string()),
        info: Vec::new(),
    }
}

fn application_error(tag: TagError, message: &str, path: Option<String>) -> RpcError {
    RpcError {
        error_type: ErrorType::Application,
        tag,
        severity: Severity::Error,
        app_tag: None,
        path,
        message: Some(message.to_string()),
        info: Vec::new(),
    }
}

/// Erreur d'un datastore absent.
fn ds_absent() -> RpcError {
    protocol_error(
        TagError::OperationNotSupported,
        "datastore non disponible sur cet équipement",
    )
}

/// Élément `<data/>` vide, dans l'espace de noms de base.
fn data_empties() -> NodeXml {
    NodeXml::element(Some(NS_NETCONF_BASE), "data")
}

/// Nombre de lignes de `serialize_indented`, sans construire le texte.
fn count_lines(node: &NodeXml) -> usize {
    if node.children.is_empty() {
        1
    } else {
        2 + node.children.iter().map(count_lines).sum::<usize>()
    }
}

/// Copie d'un arbre sans les attributs `operation` de l'espace de noms de base.
fn clean(node: &NodeXml) -> NodeXml {
    let mut copy = node.clone();
    remove_operations(&mut copy);
    copy
}

fn remove_operations(node: &mut NodeXml) {
    node.attributes.retain(|a| !is_operation_attribute(a));
    for child in &mut node.children {
        remove_operations(child);
    }
}

fn is_operation_attribute(a: &XmlAttribute) -> bool {
    a.name == "operation" && a.namespace_names.as_deref() == Some(NS_NETCONF_BASE)
}

// ---------------------------------------------------------------------------
// Moteur de `edit-config`
// ---------------------------------------------------------------------------

/// Opération effective d'un élément (explicite, héritée ou par défaut).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EffectiveOp {
    Merge,
    Replace,
    Create,
    Delete,
    Remove,
    NoneEntry,
}

/// Ce qui identifie une entrée parmi ses frères.
enum Identity {
    /// Conteneur ou feuille : le premier frère de même nom.
    Unique,
    /// Entrée de liste : valeurs des clés (nom local, texte).
    Keys(Vec<(String, Option<String>)>),
    /// Entrée de liste de feuilles : son texte.
    DataValue(Option<String>),
}

struct Engine<'a> {
    schema: &'a LightSchema,
    option: ErrorOption,
    errors: Vec<RpcError>,
    stopping: bool,
    text_path: Vec<String>,
}

impl Engine<'_> {
    fn signal(&mut self, error: RpcError) {
        self.errors.push(error);
        if self.option != ErrorOption::ContinueOnError {
            self.stopping = true;
        }
    }

    fn running_path(&self) -> String {
        format!("/{}", self.text_path.join("/"))
    }

    fn apply_list(
        &mut self,
        target: &mut Vec<NodeXml>,
        elements: &[NodeXml],
        path: &mut Vec<(Option<String>, String)>,
        inherited: EffectiveOp,
    ) {
        for element in elements {
            if self.stopping {
                return;
            }
            self.apply_one(target, element, path, inherited);
        }
    }

    fn operation_of(&mut self, element: &NodeXml, inherited: EffectiveOp) -> Option<EffectiveOp> {
        let Some(attribute) = element.attributes.iter().find(|a| is_operation_attribute(a)) else {
            return Some(inherited);
        };
        match attribute.value.as_str() {
            "merge" => Some(EffectiveOp::Merge),
            "replace" => Some(EffectiveOp::Replace),
            "create" => Some(EffectiveOp::Create),
            "delete" => Some(EffectiveOp::Delete),
            "remove" => Some(EffectiveOp::Remove),
            other => {
                let mut error = protocol_error(
                    TagError::BadAttribute,
                    &format!("valeur d'attribut operation inconnue : {other}"),
                );
                error.path = Some(self.running_path());
                self.signal(error);
                None
            }
        }
    }

    fn identity_of(
        &self,
        path: &[(Option<String>, String)],
        element: &NodeXml,
    ) -> Result<Identity, RpcError> {
        let light_path = LightPath {
            segments: path.to_vec(),
        };
        if let Some(keys) = self.schema.keys_of(&light_path) {
            let mut values = Vec::new();
            for key in keys {
                let Some(leaf) = element.children.iter().find(|e| e.name == *key) else {
                    return Err(application_error(
                        TagError::MissingElement,
                        &format!("clé « {key} » absente de l'entrée de liste"),
                        Some(self.running_path()),
                    ));
                };
                values.push((key.clone(), leaf.text.clone()));
            }
            Ok(Identity::Keys(values))
        } else if self.schema.is_leaf_list(&light_path) {
            Ok(Identity::DataValue(element.text.clone()))
        } else {
            Ok(Identity::Unique)
        }
    }

    fn apply_one(
        &mut self,
        target: &mut Vec<NodeXml>,
        element: &NodeXml,
        path: &mut Vec<(Option<String>, String)>,
        inherited: EffectiveOp,
    ) {
        path.push((element.namespace_names.clone(), element.name.clone()));
        self.text_path.push(element.name.clone());
        self.apply_level(target, element, path, inherited);
        self.text_path.pop();
        path.pop();
    }

    fn apply_level(
        &mut self,
        target: &mut Vec<NodeXml>,
        element: &NodeXml,
        path: &mut Vec<(Option<String>, String)>,
        inherited: EffectiveOp,
    ) {
        let Some(operation) = self.operation_of(element, inherited) else {
            return;
        };
        let identity = match self.identity_of(path, element) {
            Ok(identity) => identity,
            Err(error) => {
                self.signal(error);
                return;
            }
        };
        if let Identity::Keys(keys) = &identity
            && let Some(last) = self.text_path.last_mut()
        {
            for (key, value) in keys {
                last.push_str(&format!("[{key}='{}']", value.as_deref().unwrap_or("")));
            }
        }
        let position = target.iter().position(|t| corresponds(t, element, &identity));
        match (operation, position) {
            (EffectiveOp::Create, Some(_)) => self.signal(application_error(
                TagError::DataExists,
                "la donnée existe déjà",
                Some(self.running_path()),
            )),
            (EffectiveOp::Create | EffectiveOp::Merge | EffectiveOp::Replace, None) => target.push(clean(element)),
            (EffectiveOp::Replace, Some(i)) => {
                if let Some(location) = target.get_mut(i) {
                    *location = clean(element);
                }
            }
            (EffectiveOp::Merge, Some(i)) => {
                if let Some(existing) = target.get_mut(i) {
                    if element.children.is_empty() {
                        if element.text.is_some() {
                            existing.text = element.text.clone();
                        }
                    } else {
                        let mut children = std::mem::take(&mut existing.children);
                        self.apply_list(&mut children, &element.children, path, operation);
                        existing.children = children;
                    }
                }
            }
            (EffectiveOp::Delete, None) | (EffectiveOp::NoneEntry, None) => self.signal(application_error(
                TagError::DataMissing,
                "la donnée n'existe pas",
                Some(self.running_path()),
            )),
            (EffectiveOp::Delete | EffectiveOp::Remove, Some(i)) => {
                target.remove(i);
            }
            (EffectiveOp::Remove, None) => {}
            (EffectiveOp::NoneEntry, Some(i)) => {
                if let Some(existing) = target.get_mut(i) {
                    let mut children = std::mem::take(&mut existing.children);
                    self.apply_list(&mut children, &element.children, path, operation);
                    existing.children = children;
                }
            }
        }
    }
}

/// Le frère `candidate` est-il l'entrée désignée par `element` ?
fn corresponds(candidate: &NodeXml, element: &NodeXml, identity: &Identity) -> bool {
    if candidate.name != element.name || candidate.namespace_names != element.namespace_names {
        return false;
    }
    match identity {
        Identity::Unique => true,
        Identity::Keys(keys) => keys.iter().all(|(key, value)| {
            candidate
                .children
                .iter()
                .find(|e| e.name == *key)
                .and_then(|e| e.text.as_deref())
                == value.as_deref()
        }),
        Identity::DataValue(value) => candidate.text == *value,
    }
}

// ---------------------------------------------------------------------------
// Filtre de sous-arbre : évaluation
// ---------------------------------------------------------------------------

/// Partie d'un élément de données retenue par un filtre.
#[derive(Debug)]
enum Retention {
    /// Tout le sous-arbre.
    All,
    /// Certains enfants seulement (indice dans les enfants des données).
    Partial(Vec<(usize, Retention)>),
}

fn merge_retention_policies(a: Retention, b: Retention) -> Retention {
    match (a, b) {
        (Retention::All, _) | (_, Retention::All) => Retention::All,
        (Retention::Partial(mut x), Retention::Partial(y)) => {
            x.extend(y);
            partial_since(x)
        }
    }
}

fn partial_since(pairs: Vec<(usize, Retention)>) -> Retention {
    let mut by_index: BTreeMap<usize, Retention> = BTreeMap::new();
    for (index_value, retention) in pairs {
        let merged = match by_index.remove(&index_value) {
            Some(existing_entry) => merge_retention_policies(existing_entry, retention),
            None => retention,
        };
        by_index.insert(index_value, merged);
    }
    Retention::Partial(by_index.into_iter().collect())
}

fn materialize(data: &NodeXml, retention: &Retention) -> NodeXml {
    match retention {
        Retention::All => data.clone(),
        Retention::Partial(children) => {
            let mut copy = NodeXml {
                namespace_names: data.namespace_names.clone(),
                name: data.name.clone(),
                attributes: data.attributes.clone(),
                children: Vec::new(),
                text: None,
            };
            for (index_value, sub) in children {
                if let Some(child) = data.children.get(*index_value) {
                    copy.children.push(materialize(child, sub));
                }
            }
            copy
        }
    }
}

fn filter_text(node: &NodeXml) -> Option<&str> {
    node
        .text
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Nœud de correspondance de contenu : une feuille avec une valeur.
fn is_content(node: &NodeXml) -> bool {
    node.children.is_empty() && filter_text(node).is_some()
}

fn name_matches(filter: &NodeXml, data: &NodeXml) -> bool {
    filter.name == data.name
        && (filter.namespace_names.is_none() || filter.namespace_names == data.namespace_names)
}

fn attributes_match(filter: &NodeXml, data: &NodeXml) -> bool {
    filter.attributes.iter().all(|a| {
        data
            .attributes
            .iter()
            .any(|b| b.namespace_names == a.namespace_names && b.name == a.name && b.value == a.value)
    })
}

fn content_matches(filter: &NodeXml, data: &NodeXml) -> bool {
    name_matches(filter, data)
        && attributes_match(filter, data)
        && data.text.as_deref().map(str::trim) == filter_text(filter)
}

/// Évalue un nœud du filtre contre un élément de données (RFC 6241 §6.2).
fn evaluate(filter: &NodeXml, data: &NodeXml) -> Option<Retention> {
    if !name_matches(filter, data) || !attributes_match(filter, data) {
        return None;
    }
    if filter.children.is_empty() {
        return match filter_text(filter) {
            Some(_) if !content_matches(filter, data) => None,
            _ => Some(Retention::All),
        };
    }
    let (contents, others): (Vec<&NodeXml>, Vec<&NodeXml>) =
        filter.children.iter().partition(|e| is_content(e));
    let mut pairs = Vec::new();
    for content in &contents {
        let found_all: Vec<usize> = data
            .children
            .iter()
            .enumerate()
            .filter(|(_, e)| content_matches(content, e))
            .map(|(i, _)| i)
            .collect();
        if found_all.is_empty() {
            return None;
        }
        pairs.extend(found_all.into_iter().map(|i| (i, Retention::All)));
    }
    if others.is_empty() {
        return Some(Retention::All);
    }
    let mut found_other = false;
    for (i, child) in data.children.iter().enumerate() {
        for other in &others {
            if let Some(r) = evaluate(other, child) {
                found_other = true;
                pairs.push((i, r));
            }
        }
    }
    found_other.then(|| partial_since(pairs))
}

// ---------------------------------------------------------------------------
// Schéma léger : lecture YAML
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SchemaYaml {
    #[serde(default)]
    lists: Vec<YamlList>,
    #[serde(default)]
    leaf_lists: Vec<String>,
}

#[derive(Deserialize)]
struct YamlList {
    path: String,
    #[serde(default)]
    keys: Vec<String>,
}

// ---------------------------------------------------------------------------
// Analyse XML
// ---------------------------------------------------------------------------

const NS_XML: &str = "http://www.w3.org/XML/1998/namespace";
const MAX_DEPTH: usize = 512;

fn is_blank(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\r' | b'\n')
}

fn is_name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b':' || b >= 0x80
}

/// Remplace les références d'entités et de caractères. Le message d'erreur est un texte.
fn decode_entities(raw: &str) -> Result<String, String> {
    if !raw.contains('&') {
        return Ok(raw.to_string());
    }
    let mut output = String::with_capacity(raw.len());
    let mut remains = raw;
    while let Some(i) = remains.find('&') {
        output.push_str(&remains[..i]);
        let after = &remains[i + 1..];
        let Some(j) = after.find(';') else {
            return Err("référence d'entité non terminée".to_string());
        };
        let name = &after[..j];
        let character = match name {
            "lt" => '<',
            "gt" => '>',
            "amp" => '&',
            "quot" => '"',
            "apos" => '\'',
            _ => {
                let number_value = name.strip_prefix('#').and_then(|n| {
                    match n.strip_prefix('x').or_else(|| n.strip_prefix('X')) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => n.parse::<u32>().ok(),
                    }
                });
                number_value
                    .and_then(char::from_u32)
                    .ok_or_else(|| format!("entité inconnue : &{name};"))?
            }
        };
        output.push(character);
        remains = &after[j + 1..];
    }
    output.push_str(remains);
    Ok(output)
}

struct Frame {
    qualified_name: String,
    node: NodeXml,
    declarations: usize,
    text: String,
}

enum Opening {
    Empty(NodeXml),
    Frame(Frame),
}

struct Parser<'a> {
    text: &'a str,
    bytes: &'a [u8],
    pos: usize,
    scopes: Vec<(String, Option<String>)>,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Parser<'a> {
        Parser {
            text,
            bytes: text.as_bytes(),
            pos: 0,
            scopes: Vec::new(),
        }
    }

    fn error(&self, pos: usize, message: &str) -> XmlError {
        let prior = self.text.get(..pos).unwrap_or("");
        let line = 1 + prior.matches('\n').count();
        let column = 1 + prior.rsplit('\n').next().map_or(0, |l| l.chars().count());
        XmlError::Syntax {
            line,
            column,
            message: message.to_string(),
        }
    }

    fn current(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, pattern: &str) -> bool {
        self.bytes
            .get(self.pos..)
            .is_some_and(|r| r.starts_with(pattern.as_bytes()))
    }

    fn item_start(&self) -> bool {
        self.bytes
            .get(self.pos + 1)
            .is_some_and(|b| is_name_start(*b))
    }

    fn skip_blanks(&mut self) {
        while self.current().is_some_and(is_blank) {
            self.pos += 1;
        }
    }

    fn skip_until(&mut self, end: &str, message: &str) -> Result<(), XmlError> {
        let start = self.pos;
        let remains = self.text.get(self.pos..).unwrap_or("");
        match remains.find(end) {
            Some(i) => {
                self.pos += i + end.len();
                Ok(())
            }
            None => Err(self.error(start, message)),
        }
    }

    /// Blancs, instructions de traitement et commentaires (avant et après la racine).
    fn skip_various(&mut self) -> Result<(), XmlError> {
        loop {
            self.skip_blanks();
            if self.starts_with("<?") {
                self.pos += 2;
                self.skip_until("?>", "instruction de traitement non terminée")?;
            } else if self.starts_with("<!--") {
                self.pos += 4;
                self.skip_until("-->", "commentaire non terminé")?;
            } else if self.starts_with("<!DOCTYPE") {
                return Err(XmlError::ForbiddenDtd);
            } else {
                return Ok(());
            }
        }
    }

    fn document(&mut self) -> Result<NodeXml, XmlError> {
        self.skip_various()?;
        match self.current() {
            None => return Err(XmlError::Empty),
            Some(b'<') if self.item_start() => {}
            Some(_) => {
                return Err(self.error(self.pos, "contenu inattendu hors de l'élément racine"));
            }
        }
        let root = self.content()?;
        self.skip_various()?;
        match self.current() {
            None => Ok(root),
            Some(b'<') if self.item_start() => Err(XmlError::MultipleRoots),
            Some(_) => Err(self.error(self.pos, "contenu inattendu après l'élément racine")),
        }
    }

    fn read_name(&mut self) -> Result<String, XmlError> {
        let start = self.pos;
        if !self.current().is_some_and(is_name_start) {
            return Err(self.error(start, "nom XML attendu"));
        }
        while self.current().is_some_and(|b| {
            !is_blank(b) && !matches!(b, b'=' | b'>' | b'/' | b'<' | b'"' | b'\'' | b'&')
        }) {
            self.pos += 1;
        }
        Ok(self.text.get(start..self.pos).unwrap_or("").to_string())
    }

    fn find_prefix(&self, path_prefix: &str) -> Option<String> {
        if path_prefix == "xml" {
            return Some(NS_XML.to_string());
        }
        self.scopes
            .iter()
            .rev()
            .find(|(p, _)| p == path_prefix)
            .and_then(|(_, uri)| uri.clone())
    }

    /// Résout un nom qualifié : (espace de noms, nom local).
    fn resolve(
        &self,
        qualified_name: &str,
        is_attribute: bool,
    ) -> Result<(Option<String>, String), XmlError> {
        match qualified_name.split_once(':') {
            Some((path_prefix, local)) => match self.find_prefix(path_prefix) {
                Some(uri) => Ok((Some(uri), local.to_string())),
                None => Err(XmlError::UnknownPrefix {
                    path_prefix: path_prefix.to_string(),
                }),
            },
            None if is_attribute => Ok((None, qualified_name.to_string())),
            None => Ok((self.find_prefix(""), qualified_name.to_string())),
        }
    }

    fn open(&mut self) -> Result<Opening, XmlError> {
        let start = self.pos;
        self.pos += 1;
        let qualified_name = self.read_name()?;
        let mut raw_list: Vec<(String, String)> = Vec::new();
        let auto_closed = loop {
            self.skip_blanks();
            match self.current() {
                None => return Err(self.error(start, "balise non terminée")),
                Some(b'>') => {
                    self.pos += 1;
                    break false;
                }
                Some(b'/') => {
                    if self.starts_with("/>") {
                        self.pos += 2;
                        break true;
                    }
                    return Err(self.error(self.pos, "« / » inattendu dans une balise"));
                }
                Some(_) => {
                    let name = self.read_name()?;
                    self.skip_blanks();
                    if self.current() != Some(b'=') {
                        return Err(self.error(self.pos, "« = » attendu après le nom d'attribut"));
                    }
                    self.pos += 1;
                    self.skip_blanks();
                    let quote = match self.current() {
                        Some(q @ (b'"' | b'\'')) => q,
                        _ => {
                            return Err(self.error(self.pos, "valeur d'attribut sans guillemets"));
                        }
                    };
                    self.pos += 1;
                    let value_start = self.pos;
                    let remains = self.text.get(self.pos..).unwrap_or("");
                    let Some(end) = remains.find(char::from(quote)) else {
                        return Err(self.error(start, "valeur d'attribut non terminée"));
                    };
                    let raw = remains.get(..end).unwrap_or("");
                    if raw.contains('<') {
                        return Err(self.error(value_start, "« < » interdit dans une valeur"));
                    }
                    self.pos += end + 1;
                    let value = decode_entities(raw)
                        .map_err(|message| self.error(value_start, &message))?;
                    if raw_list.iter().any(|(n, _)| *n == name) {
                        return Err(self.error(start, "attribut en double"));
                    }
                    raw_list.push((name, value));
                }
            }
        };
        let mut declarations = 0;
        for (name, value) in &raw_list {
            let target = if name == "xmlns" {
                Some(String::new())
            } else {
                name.strip_prefix("xmlns:").map(str::to_string)
            };
            if let Some(path_prefix) = target {
                let uri = (!value.is_empty()).then(|| value.clone());
                self.scopes.push((path_prefix, uri));
                declarations += 1;
            }
        }
        let (namespace_names, local_name) = self.resolve(&qualified_name, false)?;
        let mut node = NodeXml {
            namespace_names,
            name: local_name,
            attributes: Vec::new(),
            children: Vec::new(),
            text: None,
        };
        for (name, value) in raw_list {
            if name == "xmlns" || name.starts_with("xmlns:") {
                continue;
            }
            let (namespace_names, local) = self.resolve(&name, true)?;
            node.attributes.push(XmlAttribute {
                namespace_names,
                name: local,
                value,
            });
        }
        if auto_closed {
            self.scopes
                .truncate(self.scopes.len().saturating_sub(declarations));
            Ok(Opening::Empty(node))
        } else {
            Ok(Opening::Frame(Frame {
                qualified_name,
                node,
                declarations,
                text: String::new(),
            }))
        }
    }

    /// Lit l'élément racine et tout son contenu (à partir de son `<`).
    fn content(&mut self) -> Result<NodeXml, XmlError> {
        let mut stack: Vec<Frame> = Vec::new();
        match self.open()? {
            Opening::Empty(node) => return Ok(node),
            Opening::Frame(frame) => stack.push(frame),
        }
        loop {
            let start = self.pos;
            if self.current().is_none() {
                return Err(self.error(start, "fin de document inattendue"));
            }
            if self.starts_with("</") {
                self.pos += 2;
                let remains = self.text.get(self.pos..).unwrap_or("");
                let Some(end) = remains.find('>') else {
                    return Err(self.error(start, "balise fermante non terminée"));
                };
                let name = remains.get(..end).unwrap_or("").trim();
                let correct = stack.last().is_some_and(|c| c.qualified_name == name);
                if !correct {
                    return Err(self.error(start, "balise fermante inattendue"));
                }
                self.pos += end + 1;
                let Some(frame) = stack.pop() else {
                    return Err(self.error(start, "balise fermante inattendue"));
                };
                self.scopes
                    .truncate(self.scopes.len().saturating_sub(frame.declarations));
                let mut node = frame.node;
                node.text = (!frame.text.is_empty()).then_some(frame.text);
                match stack.last_mut() {
                    Some(parent) => parent.node.children.push(node),
                    None => return Ok(node),
                }
            } else if self.starts_with("<!--") {
                self.pos += 4;
                self.skip_until("-->", "commentaire non terminé")?;
            } else if self.starts_with("<![CDATA[") {
                self.pos += 9;
                let remains = self.text.get(self.pos..).unwrap_or("");
                let Some(end) = remains.find("]]>") else {
                    return Err(self.error(start, "section CDATA non terminée"));
                };
                let raw = remains.get(..end).unwrap_or("");
                self.pos += end + 3;
                if let Some(frame) = stack.last_mut()
                    && !raw.bytes().all(is_blank)
                {
                    frame.text.push_str(raw);
                }
            } else if self.starts_with("<?") {
                self.pos += 2;
                self.skip_until("?>", "instruction de traitement non terminée")?;
            } else if self.starts_with("<!") {
                return Err(self.error(start, "déclaration inattendue dans un élément"));
            } else if self.current() == Some(b'<') {
                if !self.item_start() {
                    return Err(self.error(start, "« < » inattendu"));
                }
                match self.open()? {
                    Opening::Empty(node) => {
                        if let Some(parent) = stack.last_mut() {
                            parent.node.children.push(node);
                        }
                    }
                    Opening::Frame(frame) => {
                        if stack.len() >= MAX_DEPTH {
                            return Err(self.error(start, "éléments trop imbriqués"));
                        }
                        stack.push(frame);
                    }
                }
            } else {
                let remains = self.text.get(self.pos..).unwrap_or("");
                let end = remains.find('<').unwrap_or(remains.len());
                let raw = remains.get(..end).unwrap_or("");
                self.pos += end;
                let decode =
                    decode_entities(raw).map_err(|message| self.error(start, &message))?;
                if let Some(frame) = stack.last_mut()
                    && !decode.bytes().all(is_blank)
                {
                    frame.text.push_str(&decode);
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Sérialisation XML
// ---------------------------------------------------------------------------

fn escape_text(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '\r' => output.push_str("&#13;"),
            '\n' => output.push_str("&#10;"),
            other => output.push(other),
        }
    }
    output
}

fn escape_attribute(text: &str) -> String {
    let mut output = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => output.push_str("&amp;"),
            '<' => output.push_str("&lt;"),
            '>' => output.push_str("&gt;"),
            '"' => output.push_str("&quot;"),
            '\r' => output.push_str("&#13;"),
            '\n' => output.push_str("&#10;"),
            '\t' => output.push_str("&#9;"),
            other => output.push(other),
        }
    }
    output
}

struct Writer {
    output: String,
    indented: bool,
    default_value: Option<String>,
    bindings: Vec<(String, String)>,
    force: Option<(String, String)>,
    counter: usize,
}

impl Writer {
    fn new(indented: bool, force: Option<(String, String)>) -> Writer {
        Writer {
            output: String::new(),
            indented,
            default_value: None,
            bindings: Vec::new(),
            force,
            counter: 0,
        }
    }

    fn document(mut self, node: &NodeXml) -> String {
        self.write(node, 0);
        self.output
    }

    fn prefix_of(&self, uri: &str) -> Option<String> {
        self.bindings
            .iter()
            .rev()
            .find(|(_, u)| u == uri)
            .map(|(p, _)| p.clone())
    }

    fn write(&mut self, node: &NodeXml, level: usize) {
        let default_before = self.default_value.clone();
        let bindings_before = self.bindings.len();
        let mut declarations = String::new();
        if level == 0
            && let Some((path_prefix, uri)) = self.force.clone()
        {
            declarations.push_str(&format!(" xmlns:{path_prefix}=\"{}\"", escape_attribute(&uri)));
            self.bindings.push((path_prefix, uri));
        }
        let tag = match node.namespace_names.as_deref() {
            Some(uri) => match self.prefix_of(uri) {
                Some(path_prefix) => format!("{path_prefix}:{}", node.name),
                None => {
                    if self.default_value.as_deref() != Some(uri) {
                        declarations.push_str(&format!(" xmlns=\"{}\"", escape_attribute(uri)));
                        self.default_value = Some(uri.to_string());
                    }
                    node.name.clone()
                }
            },
            None => {
                if self.default_value.is_some() {
                    declarations.push_str(" xmlns=\"\"");
                    self.default_value = None;
                }
                node.name.clone()
            }
        };
        let mut attributes = String::new();
        for attribute in &node.attributes {
            let name = match attribute.namespace_names.as_deref() {
                None => attribute.name.clone(),
                Some(NS_XML) => format!("xml:{}", attribute.name),
                Some(uri) => {
                    let path_prefix = match self.prefix_of(uri) {
                        Some(p) => p,
                        None => {
                            self.counter += 1;
                            let p = format!("ns{}", self.counter);
                            declarations
                                .push_str(&format!(" xmlns:{p}=\"{}\"", escape_attribute(uri)));
                            self.bindings.push((p.clone(), uri.to_string()));
                            p
                        }
                    };
                    format!("{path_prefix}:{}", attribute.name)
                }
            };
            attributes.push_str(&format!(
                " {name}=\"{}\"",
                escape_attribute(&attribute.value)
            ));
        }
        if self.indented {
            if level > 0 {
                self.output.push('\n');
            }
            self.output.push_str(&"  ".repeat(level));
        }
        self.output
            .push_str(&format!("<{tag}{declarations}{attributes}"));
        if node.children.is_empty() {
            match &node.text {
                None => self.output.push_str("/>"),
                Some(text) => self
                    .output
                    .push_str(&format!(">{}</{tag}>", escape_text(text))),
            }
        } else {
            self.output.push('>');
            if let Some(text) = &node.text {
                self.output.push_str(&escape_text(text));
            }
            for child in &node.children {
                self.write(child, level + 1);
            }
            if self.indented {
                self.output.push('\n');
                self.output.push_str(&"  ".repeat(level));
            }
            self.output.push_str(&format!("</{tag}>"));
        }
        self.default_value = default_before;
        self.bindings.truncate(bindings_before);
    }
}

// ================================================================================================
// Extensions J2 du magasin simulé (contrat WP203, corps de WP223) : `candidate` complet, commit
// confirmé 1.1 (`persist`, `persist-id`, `cancel-commit`), `validate`, redémarrage. Les méthodes de
// J1 ne changent pas (`validate_candidate_datastore` reste le `commit` simple de J0 ; WP223 lui ajoute le
// contrôle de validité du schéma léger demandé par `commit_refuses_invalid_candidate_running_intact`
// sans changer son résultat pour une `candidate` valide).
// ================================================================================================
impl SimulatedStore {
    /// `<validate><source><candidate/></source></validate>` : contrôle `candidate` contre le schéma
    /// léger (clés de liste présentes, racine `<data>`…) sans rien modifier.
    ///
    /// # Erreurs
    ///
    /// `operation-failed` ou `missing-element` (type `application`) si `candidate` est invalide ;
    /// `operation-not-supported` sans `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.validate_candidate_content().is_ok());
    /// ```
    pub fn validate_candidate_content(&self) -> Result<(), RpcError> {
        let candidate = self.candidate.as_ref().ok_or_else(ds_absent)?;
        self.validate_data(candidate)
    }

    /// `<commit><confirmed/>[<confirm-timeout>][<persist>]</commit>` : comme `validate_candidate_datastore`, et
    /// garde l'état d'**avant** pour le retour. `now` : horloge du simulateur. Un commit confirmé
    /// déjà en attente est **prolongé** (le délai repart, l'état de retour reste le plus ancien :
    /// `RFC6241-8.4.1`, tous les changements des deux commits sont défaits à l'expiration). `timeout` :
    /// 600 s par défaut à l'appelant.
    ///
    /// # Erreurs
    ///
    /// Celles de `validate_candidate_datastore` (`in-use`, validité) ; `invalid-value` si un `persist` est donné
    /// alors qu'une confirmation sans `persist` est en attente d'une autre session.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.confirmed_commit(1, Duration::from_secs(60), Some("jeton"), None, Duration::ZERO).is_ok());
    /// ```
    pub fn confirmed_commit(
        &mut self,
        session: u32,
        timeout: std::time::Duration,
        persist: Option<&str>,
        persist_id: Option<&str>,
        now: std::time::Duration,
    ) -> Result<(), RpcError> {
        let first_confirmation = self.confirmation.is_none();
        if let Some(waiting) = &self.confirmation {
            match (&waiting.persist, persist_id) {
                (Some(old), Some(received)) if old == received => {}
                (Some(_), _) => {
                    return Err(protocol_error(
                        TagError::InvalidValue,
                        "persist-id absent ou incorrect pour prolonger la confirmation",
                    ));
                }
                (None, None) if waiting.session == session => {}
                (None, None) => {
                    return Err(protocol_error(
                        TagError::OperationFailed,
                        "une confirmation sans persist doit rester sur la session d'origine",
                    ));
                }
                (None, Some(_)) => {
                    return Err(protocol_error(
                        TagError::InvalidValue,
                        "persist-id fourni sans persist en attente",
                    ));
                }
            }
        } else if persist_id.is_some() {
            return Err(protocol_error(
                TagError::InvalidValue,
                "persist-id fourni sans confirmation en attente",
            ));
        }
        let prior = self
            .before_confirmation
            .clone()
            .or_else(|| first_confirmation.then(|| Arc::clone(&self.running)));
        if let Err(error) = self.validate_candidate_datastore(session) {
            if first_confirmation {
                self.before_confirmation = None;
            }
            return Err(error);
        }
        self.before_confirmation = prior;
        let token = persist
            .map(str::to_string)
            .or_else(|| self.confirmation.as_ref().and_then(|c| c.persist.clone()));
        self.confirmation = Some(SimulatedConfirmation {
            session,
            persist: token,
            deadline: now.saturating_add(timeout),
        });
        Ok(())
    }

    /// `<commit/>` (`persist_id` `None`) ou `<commit><persist-id>…</persist-id></commit>` : **confirme**
    /// le commit confirmé en attente. Sans `persist` au lancement : même session exigée
    /// (`RFC6241-8.4.1-MUST-2`). Sans commit en attente : un `commit` simple (compatibilité J0).
    ///
    /// # Erreurs
    ///
    /// `invalid-value` (mauvais `persist-id`, la confirmation en attente reste) ; `operation-failed` (autre
    /// session sans `persist`).
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.confirm(1, Some("jeton"), Duration::ZERO).is_err());
    /// ```
    pub fn confirm(
        &mut self,
        session: u32,
        persist_id: Option<&str>,
        _now: std::time::Duration,
    ) -> Result<(), RpcError> {
        if let Some(waiting) = self.confirmation.clone() {
            self.verify_identity_confirmation(&waiting, session, persist_id)?;
            self.confirmation = None;
            self.before_confirmation = None;
            Ok(())
        } else {
            if persist_id.is_some() {
                return Err(protocol_error(
                    TagError::InvalidValue,
                    "persist-id fourni sans confirmation en attente",
                ));
            }
            self.validate_candidate_datastore(session)
        }
    }

    /// `<cancel-commit/>` ou `<cancel-commit><persist-id>…</persist-id></cancel-commit>` : retour
    /// **immédiat** à l'état d'avant le commit confirmé (`RFC6241-8.4.4.1`).
    ///
    /// # Erreurs
    ///
    /// `invalid-value` (mauvais `persist-id`, ou aucun commit confirmé en attente) ; sans `persist-id`
    /// depuis une autre session que celle du lancement : `operation-failed`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.cancel_commit(1, None).is_err());
    /// ```
    pub fn cancel_commit(
        &mut self,
        session: u32,
        persist_id: Option<&str>,
    ) -> Result<(), RpcError> {
        let waiting = self.confirmation.clone().ok_or_else(|| {
            protocol_error(
                TagError::InvalidValue,
                "aucun commit confirmé n'est en attente",
            )
        })?;
        self.verify_identity_confirmation(&waiting, session, persist_id)?;
        self.restore_confirmation();
        Ok(())
    }

    /// À appeler quand l'horloge avance : si l'échéance du commit confirmé est atteinte
    /// (`deadline <= now`) et que le minuteur n'est pas ignoré, restaure l'état d'avant et rend
    /// `true`.
    ///
    /// ```no_run
    /// use std::time::Duration;
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(!m.verify_expiration(Duration::from_secs(1), false));
    /// ```
    pub fn verify_expiration(
        &mut self,
        now: std::time::Duration,
        ignore_timer: bool,
    ) -> bool {
        if !ignore_timer
            && self
                .confirmation
                .as_ref()
                .is_some_and(|c| c.deadline <= now)
        {
            self.restore_confirmation();
            true
        } else {
            false
        }
    }

    /// Le commit confirmé en attente, s'il y en a un.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// assert!(m.confirmation_pending().is_none());
    /// ```
    pub fn confirmation_pending(&self) -> Option<&SimulatedConfirmation> {
        self.confirmation.as_ref()
    }

    /// Fin d'une session **avec** retour : `release_session` de J1 (verrous, `candidate`) **plus** le
    /// retour à l'état d'avant si la session avait lancé un commit confirmé **sans** `persist`
    /// (`RFC6241-8.4.1-MUST-4`, `kill-session` compris, `RFC6241-7.9-MUST-1`). Avec `persist` : rien.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.terminate_session(1);
    /// ```
    pub fn terminate_session(&mut self, session: u32) {
        if self
            .confirmation
            .as_ref()
            .is_some_and(|c| c.session == session && c.persist.is_none())
        {
            self.restore_confirmation();
        }
        self.release_session(session);
    }

    /// Redémarrage de l'équipement (`RFC6241-8.4.1-MUST-5`) : oublie **tous** les verrous, rend
    /// `candidate` égale à `running` et restaure `running` à l'état d'avant le commit confirmé en
    /// attente (avec ou sans `persist`), puis oublie la confirmation.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{SimulatedStore, LightSchema};
    /// let Ok(mut m) = SimulatedStore::new(LightSchema::empty(), None, true) else { return };
    /// m.restart_server();
    /// ```
    pub fn restart_server(&mut self) {
        if self.confirmation.is_some() {
            self.restore_confirmation();
        }
        self.lock_running = None;
        self.lock_candidate = None;
        if let Some(candidate) = &mut self.candidate {
            *candidate = Arc::clone(&self.running);
        }
    }

    fn verify_identity_confirmation(
        &self,
        waiting: &SimulatedConfirmation,
        session: u32,
        token: Option<&str>,
    ) -> Result<(), RpcError> {
        match (&waiting.persist, token) {
            (Some(expected), Some(received)) if expected == received => Ok(()),
            (Some(_), _) => Err(protocol_error(
                TagError::InvalidValue,
                "persist-id absent ou incorrect",
            )),
            (None, None) if waiting.session == session => Ok(()),
            (None, None) => Err(protocol_error(
                TagError::OperationFailed,
                "la confirmation doit venir de la session d'origine",
            )),
            (None, Some(_)) => Err(protocol_error(
                TagError::InvalidValue,
                "persist-id fourni sans persist",
            )),
        }
    }

    fn restore_confirmation(&mut self) {
        if let Some(prior) = self.before_confirmation.take() {
            self.running = prior;
        }
        self.confirmation = None;
        if let Some(candidate) = &mut self.candidate {
            *candidate = Arc::clone(&self.running);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NS: &str = "urn:test:u";

    fn xml(text: &str) -> NodeXml {
        NodeXml::parse(text).unwrap()
    }

    fn syntax(text: &str) -> bool {
        matches!(NodeXml::parse(text), Err(XmlError::Syntax { .. }))
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn nested_and_redefined_namespaces() {
        let a = xml("<a xmlns=\"u1\"><b xmlns=\"u2\"><c/></b><d/><e xmlns=\"\"><f/></e></a>");
        assert_eq!(a.children[0].namespace_names.as_deref(), Some("u2"));
        assert_eq!(a.children[0].children[0].namespace_names.as_deref(), Some("u2"));
        assert_eq!(a.children[1].namespace_names.as_deref(), Some("u1"));
        assert_eq!(a.children[2].namespace_names, None);
        assert_eq!(a.children[2].children[0].namespace_names, None);
        let p = xml("<p:a xmlns:p=\"u1\"><p:b xmlns:p=\"u2\"/><p:c/></p:a>");
        assert_eq!(p.namespace_names.as_deref(), Some("u1"));
        assert_eq!(p.children[0].namespace_names.as_deref(), Some("u2"));
        assert_eq!(p.children[1].namespace_names.as_deref(), Some("u1"));
        let attribute = xml("<a xmlns:x=\"u1\"><b xmlns:x=\"u2\" x:k=\"1\"/><c x:k=\"2\"/></a>");
        assert_eq!(
            attribute.children[0].attributes[0].namespace_names.as_deref(),
            Some("u2")
        );
        assert_eq!(
            attribute.children[1].attributes[0].namespace_names.as_deref(),
            Some("u1")
        );
        let lang = xml("<a xml:lang=\"fr\"/>");
        assert_eq!(lang.attributes[0].namespace_names.as_deref(), Some(NS_XML));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn serialization_exact() {
        let n = NodeXml::element(Some("urn:x"), "a")
            .with_child(NodeXml::element(Some("urn:x"), "b").with_text("1"));
        assert_eq!(n.serialize(), "<a xmlns=\"urn:x\"><b>1</b></a>");
        let without = NodeXml::element(Some("urn:x"), "a").with_child(NodeXml::element(None, "b"));
        assert_eq!(without.serialize(), "<a xmlns=\"urn:x\"><b xmlns=\"\"/></a>");
        let attribute = NodeXml::element(None, "a").with_attribute(Some("urn:y"), "k", "v&\"<");
        assert_eq!(
            attribute.serialize(),
            "<a xmlns:ns1=\"urn:y\" ns1:k=\"v&amp;&quot;&lt;\"/>"
        );
        let two = NodeXml::element(None, "a")
            .with_attribute(Some("urn:y"), "k", "1")
            .with_attribute(Some("urn:y"), "l", "2");
        assert_eq!(
            two.serialize(),
            "<a xmlns:ns1=\"urn:y\" ns1:k=\"1\" ns1:l=\"2\"/>"
        );
        let lang = NodeXml::element(None, "a").with_attribute(Some(NS_XML), "lang", "fr");
        assert_eq!(lang.serialize(), "<a xml:lang=\"fr\"/>");
        let text = NodeXml::element(None, "a").with_text("x\ny\r&<>");
        assert_eq!(text.serialize(), "<a>x&#10;y&#13;&amp;&lt;&gt;</a>");
        assert_eq!(xml(&text.serialize()), text);
        assert_eq!(NodeXml::element(None, "a").with_text("").text, None);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn serialization_with_prefix_and_indented() {
        let response = NodeXml::element(Some(NS_NETCONF_BASE), "rpc-reply")
            .with_child(NodeXml::element(Some(NS_NETCONF_BASE), "ok"))
            .with_child(NodeXml::element(Some("urn:x"), "d"));
        assert_eq!(
            response.serialize_with_prefix("nc", NS_NETCONF_BASE),
            format!(
                "<nc:rpc-reply xmlns:nc=\"{NS_NETCONF_BASE}\"><nc:ok/><d xmlns=\"urn:x\"/></nc:rpc-reply>"
            )
        );
        let tree = NodeXml::element(None, "a")
            .with_child(NodeXml::element(None, "b").with_text("1"))
            .with_child(NodeXml::element(None, "c"));
        assert_eq!(tree.serialize_indented(), "<a>\n  <b>1</b>\n  <c/>\n</a>");
        let line = NodeXml::element(None, "a").with_text("x\ny");
        assert_eq!(line.serialize_indented().lines().count(), 1);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn xml_error_positions() {
        assert!(matches!(
            NodeXml::parse("<a>\n  <b></c></a>"),
            Err(XmlError::Syntax {
                line: 2,
                column: 6,
                ..
            })
        ));
        assert!(matches!(
            NodeXml::parse("<a"),
            Err(XmlError::Syntax {
                line: 1,
                column: 1,
                ..
            })
        ));
        let message = NodeXml::parse("<a></b>").unwrap_err().to_string();
        assert!(message.contains("ligne 1"), "{message}");
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn entities_and_references() {
        let a = xml("<a>&#65;&#x42;&#X43;&lt;&gt;&amp;&quot;&apos;</a>");
        assert_eq!(a.text.as_deref(), Some("ABC<>&\"'"));
        for bad in [
            "<a>&inconnue;</a>",
            "<a>&amp</a>",
            "<a>&#xZZ;</a>",
            "<a>&#1114112;</a>",
            "<a k=\"&bad;\"/>",
        ] {
            assert!(syntax(bad), "{bad}");
        }
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn case_limits_of_xml_parse() {
        for bad in [
            "<a k=\"1\" k=\"2\"/>",
            "<a k=\"<\"/>",
            "<a><!-- x </a>",
            "<a><![CDATA[x</a>",
            "<a><!x></a>",
            "</a>",
            "<1a/>",
            "texte",
            "<a/>texte",
            "<a></a",
            "<a k=\"1/>",
            "<a / >",
            "<a><?pi</a>",
            "<a><</a>",
            "<?pi",
        ] {
            assert!(syntax(bad), "{bad}");
        }
        assert_eq!(xml("<a><![CDATA[ ]]></a>").text, None);
        assert_eq!(
            xml("<a>x<!--c-->y<?pi z?></a>").text.as_deref(),
            Some("xy")
        );
        assert_eq!(xml("<a/><!--c--><?pi?>\n").name, "a");
        assert_eq!(xml("<a><b/>\n<b/></a>").children.len(), 2);
        assert_eq!(
            NodeXml::parse("<p:a/>"),
            Err(XmlError::UnknownPrefix {
                path_prefix: "p".into()
            })
        );
        assert_eq!(
            NodeXml::parse("<a q:k=\"1\"/>"),
            Err(XmlError::UnknownPrefix {
                path_prefix: "q".into()
            })
        );
        assert_eq!(
            NodeXml::parse("<a/><b/>"),
            Err(XmlError::MultipleRoots)
        );
        assert_eq!(
            NodeXml::parse("<a/><!DOCTYPE a>"),
            Err(XmlError::ForbiddenDtd)
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn depth_limited() {
        let deep = |n: usize| format!("{}{}", "<a>".repeat(n), "</a>".repeat(n));
        assert!(NodeXml::parse(&deep(100)).is_ok());
        assert!(syntax(&deep(600)));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn selector_case_limits() {
        for bad in [
            "/a[b='c'd]",
            "/a[]",
            "/a[='x']",
            "/a b",
            "/",
            "/a/",
            "/a[b='c]",
            "/a[b]",
        ] {
            assert!(
                matches!(Selector::parse(bad), Err(XmlError::Syntax { .. })),
                "{bad}"
            );
        }
        for (text, expected_value) in [
            ("interfaces", 1),
            ("/", 2),
            ("/a b", 3),
            ("/a[]", 4),
            ("/a[b]", 5),
            ("/a[b=c]", 6),
            ("/a[b='c", 8),
            ("/a[b='c'd]", 9),
        ] {
            assert!(
                matches!(
                    Selector::parse(text),
                    Err(XmlError::Syntax { line: 1, column, .. }) if column == expected_value
                ),
                "{text} : {:?}",
                Selector::parse(text)
            );
        }
        let s = Selector::parse("/a[b='x y']/c").unwrap();
        assert_eq!(
            s.steps[0].predicate,
            Some(("b".to_string(), "x y".to_string()))
        );
        let tree = xml("<r><a><b>x y</b><c>1</c></a><a><b>z</b><c>2</c></a></r>");
        let found_all = s.select(&tree);
        assert_eq!(found_all.len(), 1);
        assert_eq!(found_all[0].text.as_deref(), Some("1"));
        let all = Selector::parse("/a/c").unwrap().select(&tree);
        assert_eq!(all.len(), 2);
        assert!(
            Selector::parse("/a[b='q']")
                .unwrap()
                .select(&tree)
                .is_empty()
        );
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn light_path_limit_cases() {
        let c = LightPath::parse("/{http://x/y}a/{urn:z}b/c").unwrap();
        assert_eq!(
            c.segments,
            vec![
                (Some("http://x/y".to_string()), "a".to_string()),
                (Some("urn:z".to_string()), "b".to_string()),
                (None, "c".to_string()),
            ]
        );
        for bad in ["/{}a", "/a//b", "/", "/a/", "", "/a{b}"] {
            assert!(
                matches!(
                    LightPath::parse(bad),
                    Err(SchemaError::Path { .. })
                ),
                "{bad}"
            );
        }
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn schema_yaml_case_limits() {
        let empty = LightSchema::from_yaml("{}").unwrap();
        assert!(empty.lists.is_empty() && empty.leaf_lists.is_empty());
        let without_keys = LightSchema::from_yaml("lists:\n  - path: /a\n").unwrap();
        assert_eq!(without_keys.lists[0].keys.len(), 0);
        assert!(matches!(
            LightSchema::from_yaml("leaf_lists:\n  - pas-un-chemin\n"),
            Err(SchemaError::Path { .. })
        ));
        let message = LightSchema::from_yaml("lists: [: :")
            .unwrap_err()
            .to_string();
        assert!(message.contains("YAML"), "{message}");
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn rpc_error_display_and_xml() {
        let e = protocol_error(TagError::InUse, "occupé");
        assert_eq!(e.to_string(), "rpc-error in-use (type protocol) : occupé");
        let without_message = RpcError {
            message: None,
            ..e.clone()
        };
        assert!(without_message.to_string().ends_with("sans message"));
        let names: Vec<String> = e.to_xml().children.iter().map(|n| n.name.clone()).collect();
        assert_eq!(
            names,
            ["error-type", "error-tag", "error-severity", "error-message"]
        );
        let warning = RpcError {
            severity: Severity::Warning,
            ..e.clone()
        };
        let reread_entry = RpcError::from_xml(&warning.to_xml()).unwrap();
        assert_eq!(reread_entry.severity, Severity::Warning);
        let complete = RpcError {
            app_tag: Some("t".into()),
            path: Some("/p".into()),
            info: vec![NodeXml::element(None, "x")],
            ..e
        };
        let names: Vec<String> = complete
            .to_xml()
            .children
            .iter()
            .map(|n| n.name.clone())
            .collect();
        assert_eq!(
            names,
            [
                "error-type",
                "error-tag",
                "error-severity",
                "error-app-tag",
                "error-path",
                "error-message",
                "error-info"
            ]
        );
        assert_eq!(RpcError::from_xml(&complete.to_xml()), Ok(complete));
    }

    // exigence: RFC6241-4.3-MUST-1
    #[test]
    fn rpc_error_unknown_values() {
        let element = |name: &str, text: &str| NodeXml::element(None, name).with_text(text);
        let base = |severity: &str| {
            NodeXml::element(None, "rpc-error")
                .with_child(element("error-type", " rpc "))
                .with_child(element("error-tag", "in-use"))
                .with_child(element("error-severity", severity))
        };
        assert_eq!(
            RpcError::from_xml(&base("warning")).unwrap().severity,
            Severity::Warning
        );
        assert!(matches!(
            RpcError::from_xml(&base("grave")),
            Err(XmlError::InvalidField { ref field, .. }) if field == "error-severity"
        ));
        assert_eq!(ALL_TAGS.len(), 20);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn operations_removed_from_created_data() {
        let mut m = store();
        apply(
            &mut m,
            "<item><a>1</a><b>x</b><c nc:operation=\"merge\" operation=\"garde\"/></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        let data = m.snapshot(Datastore::Running);
        let c = data.children[0].children[0].child(Some(NS), "c").unwrap();
        assert_eq!(c.attributes.len(), 1);
        assert_eq!(c.attributes[0].name, "operation");
        assert_eq!(c.attributes[0].namespace_names, None);
    }

    // comportement du simulateur : une candidate redevenue égale à running n’est plus marquée modifiée (pas d’exigence RFC précise)
    #[test]
    fn candidate_equal_but_distinct_is_not_modified() {
        let mut m = store();
        m.edit(
            1,
            Datastore::Candidate,
            &config("<tag>t</tag>"),
            OperationDefault::Merge,
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert!(m.candidate_modified());
        apply(&mut m, "<tag>t</tag>", ErrorOption::StopOnError).unwrap();
        assert!(!m.candidate_modified());
    }

    // exigence: RFC6241-6.2.5-MUST-1
    #[test]
    fn filter_leaf_header_and_foreign_attribute() {
        let d = data(&format!("<a xmlns=\"{NS}\">1</a><b xmlns=\"{NS}\"/>"));
        let empty = filter_of(&format!("<a xmlns=\"{NS}\">2</a>")).apply(&d);
        assert!(empty.children.is_empty());
        let one = filter_of(&format!("<a xmlns=\"{NS}\">1</a>")).apply(&d);
        assert_eq!(one.children.len(), 1);
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" foo=\"xpath\" xmlns:q=\"urn:q\" q:type=\"xpath\"/>"
        ));
        assert!(SubtreeFilter::parse(&f).is_ok());
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn unusual_xml_names() {
        assert!(NodeXml::parse("<_a/>").is_ok());
        assert_eq!(xml("<éa>x</éa>").name, "éa");
        assert!(syntax("<-a/>"));
        assert!(syntax("<.a/>"));
    }

    fn data(content: &str) -> NodeXml {
        xml(&format!(
            "<data xmlns=\"{NS_NETCONF_BASE}\">{content}</data>"
        ))
    }

    fn filter_of(content: &str) -> SubtreeFilter {
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" type=\"subtree\">{content}</filter>"
        ));
        SubtreeFilter::parse(&f).unwrap()
    }

    // exigence: RFC6241-6.2.1-MUST-1
    #[test]
    fn filter_type_unmanaged() {
        let f = xml(&format!(
            "<filter xmlns=\"{NS_NETCONF_BASE}\" type=\"xpath\"/>"
        ));
        let error = SubtreeFilter::parse(&f).unwrap_err();
        assert_eq!(error.tag, TagError::OperationNotSupported);
        let without_type = xml(&format!("<filter xmlns=\"{NS_NETCONF_BASE}\"/>"));
        assert!(SubtreeFilter::parse(&without_type).is_ok());
    }

    // exigence: RFC6241-6.2.5-MUST-2
    #[test]
    fn filter_multiple_contents_and_merge() {
        let d = data(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>1500</mtu><desc>d</desc></e><e><name>e2</name><mtu>9</mtu></e></i>"
        ));
        let and = filter_of(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>1500</mtu></e></i>"
        ))
        .apply(&d);
        assert_eq!(and.children[0].children.len(), 1);
        let none = filter_of(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu>2000</mtu></e></i>"
        ))
        .apply(&d);
        assert!(none.children.is_empty());
        // Deux sélections sur la même entrée : fusionnées, l'ordre du document est conservé.
        let union = filter_of(&format!(
            "<i xmlns=\"{NS}\"><e><name>e1</name><mtu/></e></i><i xmlns=\"{NS}\"><e><name>e1</name><desc/></e></i>"
        ))
        .apply(&d);
        assert_eq!(union.children.len(), 1);
        let entries = &union.children[0].children;
        assert_eq!(entries.len(), 1);
        let names: Vec<&str> = entries[0].children.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["name", "mtu", "desc"]);
        // Une sélection qui ne trouve rien ne retient pas le conteneur.
        let nothing = filter_of(&format!("<i xmlns=\"{NS}\"><e><absent/></e></i>")).apply(&d);
        assert!(nothing.children.is_empty());
        // Texte de correspondance avec blancs autour ; feuille du filtre sans enfant.
        let blanks =
            filter_of(&format!("<i xmlns=\"{NS}\"><e><name>  e2 </name></e></i>")).apply(&d);
        assert_eq!(blanks.children[0].children.len(), 1);
        let leaf =
            filter_of(&format!("<i xmlns=\"{NS}\"><e><mtu>9</mtu></e></i>")).apply(&d);
        assert_eq!(
            leaf.children[0].children[0].children[0].text.as_deref(),
            Some("e2")
        );
    }

    fn schema_composite() -> LightSchema {
        LightSchema::from_yaml(
            "lists:\n  - path: /{urn:test:u}top/{urn:test:u}item\n    keys: [a, b]\nleaf_lists:\n  - /{urn:test:u}top/{urn:test:u}tag\n",
        )
        .unwrap()
    }

    fn store() -> SimulatedStore {
        SimulatedStore::new(schema_composite(), None, true).unwrap()
    }

    fn config(content: &str) -> NodeXml {
        xml(&format!(
            "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\"><top xmlns=\"{NS}\">{content}</top></config>"
        ))
    }

    fn apply(
        m: &mut SimulatedStore,
        content: &str,
        option: ErrorOption,
    ) -> Result<(), Vec<RpcError>> {
        m.edit(
            1,
            Datastore::Running,
            &config(content),
            OperationDefault::Merge,
            option,
        )
    }

    fn items(m: &SimulatedStore) -> Vec<(String, String, Vec<String>)> {
        let data = m.snapshot(Datastore::Running);
        data.children
            .iter()
            .flat_map(|top| top.named_children(Some(NS), "item"))
            .map(|i| {
                let text = |name: &str| {
                    i.child(Some(NS), name)
                        .and_then(|n| n.text.clone())
                        .unwrap_or_default()
                };
                let others = i
                    .children
                    .iter()
                    .filter(|n| n.name != "a" && n.name != "b")
                    .map(|n| n.name.clone())
                    .collect();
                (text("a"), text("b"), others)
            })
            .collect()
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn list_with_composite_key() {
        let mut m = store();
        apply(
            &mut m,
            "<item><a>1</a><b>x</b></item><item><a>1</a><b>y</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert_eq!(items(&m).len(), 2);
        apply(
            &mut m,
            "<item><a>1</a><b>x</b><c>z</c></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert_eq!(
            items(&m),
            vec![
                ("1".to_string(), "x".to_string(), vec!["c".to_string()]),
                ("1".to_string(), "y".to_string(), vec![]),
            ]
        );
        apply(
            &mut m,
            "<item nc:operation=\"delete\"><a>1</a><b>y</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        assert_eq!(items(&m).len(), 1);
        let errors = apply(
            &mut m,
            "<item nc:operation=\"delete\"><a>9</a><b>8</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap_err();
        assert_eq!(errors[0].tag, TagError::DataMissing);
        assert_eq!(errors[0].error_type, ErrorType::Application);
        assert_eq!(
            errors[0].path.as_deref(),
            Some("/top/item[a='9'][b='8']")
        );
        let errors =
            apply(&mut m, "<item><a>1</a></item>", ErrorOption::StopOnError).unwrap_err();
        assert_eq!(errors[0].tag, TagError::MissingElement);
        assert_eq!(errors[0].path.as_deref(), Some("/top/item"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn list_leaves_and_inherited_operations() {
        let mut m = store();
        apply(
            &mut m,
            "<tag>t1</tag><tag>t2</tag>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        apply(
            &mut m,
            "<tag nc:operation=\"delete\">t1</tag><tag nc:operation=\"remove\">t9</tag>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        let data = m.snapshot(Datastore::Running);
        let tags: Vec<_> = data.children[0]
            .named_children(Some(NS), "tag")
            .iter()
            .map(|t| t.text.clone().unwrap())
            .collect();
        assert_eq!(tags, ["t2"]);
        // Un conteneur supprimé en bloc ; un second delete échoue, remove réussit.
        let out = "<top nc:operation=\"delete\" xmlns=\"urn:test:u\"/>";
        let delete = |m: &mut SimulatedStore, op: &str| {
            let c = xml(&format!(
                "<config xmlns=\"{NS_NETCONF_BASE}\" xmlns:nc=\"{NS_NETCONF_BASE}\">{}</config>",
                out.replace("delete", op)
            ));
            m.edit(
                1,
                Datastore::Running,
                &c,
                OperationDefault::Merge,
                ErrorOption::StopOnError,
            )
        };
        delete(&mut m, "delete").unwrap();
        assert!(m.snapshot(Datastore::Running).children.is_empty());
        let errors = delete(&mut m, "delete").unwrap_err();
        assert_eq!(errors[0].tag, TagError::DataMissing);
        delete(&mut m, "remove").unwrap();
        let errors = delete(&mut m, "bogus").unwrap_err();
        assert_eq!(errors[0].tag, TagError::BadAttribute);
        assert_eq!(errors[0].path.as_deref(), Some("/top"));
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn error_options_count_errors() {
        let mut m = store();
        apply(
            &mut m,
            "<item><a>1</a><b>x</b></item><item><a>2</a><b>x</b></item>",
            ErrorOption::StopOnError,
        )
        .unwrap();
        let duplicates = "<item nc:operation=\"create\"><a>1</a><b>x</b></item><item nc:operation=\"create\"><a>2</a><b>x</b></item>";
        let stop = apply(&mut m, duplicates, ErrorOption::StopOnError).unwrap_err();
        assert_eq!(stop.len(), 1);
        let sequence = apply(&mut m, duplicates, ErrorOption::ContinueOnError).unwrap_err();
        assert_eq!(sequence.len(), 2);
        let returned = apply(&mut m, duplicates, ErrorOption::RollbackOnError).unwrap_err();
        assert_eq!(returned.len(), 1);
        assert_eq!(items(&m).len(), 2);
    }

    // exigence: RFC6241-7.5-MUST-2
    #[test]
    fn locks_and_datastores() {
        let mut m = store();
        // commit refusé quand candidate est verrouillée par une autre session, accepté pour le détenteur.
        m.acquire_lock(Datastore::Candidate, 2).unwrap();
        assert_eq!(m.validate_candidate_datastore(1).unwrap_err().tag, TagError::InUse);
        m.validate_candidate_datastore(2).unwrap();
        // Rendre un verrou deux fois : la seconde est une erreur.
        m.unlock(Datastore::Candidate, 2).unwrap();
        assert_eq!(
            m.unlock(Datastore::Candidate, 2).unwrap_err().tag,
            TagError::OperationFailed
        );
        // Copie vers un datastore verrouillé par une autre session.
        m.acquire_lock(Datastore::Candidate, 3).unwrap();
        let error = m
            .do_copy(
                1,
                Datastore::Candidate,
                CopySource::Datastore(Datastore::Running),
            )
            .unwrap_err();
        assert_eq!(error.tag, TagError::InUse);
        let bad_value = m
            .do_copy(3, Datastore::Candidate, CopySource::Config(data("")))
            .unwrap_err();
        assert_eq!(bad_value.tag, TagError::BadElement);
        // Une copie de running vers candidate ne laisse aucune différence.
        m.release_session(3);
        m.do_copy(
            1,
            Datastore::Candidate,
            CopySource::Datastore(Datastore::Running),
        )
        .unwrap();
        assert!(!m.candidate_modified());
        // delete-config de candidate : vide, donc différente de running si running n'est pas vide.
        apply(&mut m, "<tag>t</tag>", ErrorOption::StopOnError).unwrap();
        m.delete(1, Datastore::Candidate).unwrap();
        assert!(m.snapshot(Datastore::Candidate).children.is_empty());
        assert!(m.candidate_modified());
        // Les verrous de running ne sont pas libérés par la fin d'une autre session.
        m.acquire_lock(Datastore::Running, 5).unwrap();
        m.release_session(6);
        assert_eq!(m.lock_holder(Datastore::Running), Some(5));
        m.release_session(5);
        assert_eq!(m.lock_holder(Datastore::Running), None);
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn direct_replacement_and_count() {
        let mut m = store();
        assert_eq!(m.line_count(Datastore::Running), 1);
        let new = data(&format!("<top xmlns=\"{NS}\"><tag>t</tag></top>"));
        assert!(m.replace_data(Datastore::Running, new.clone()));
        assert_eq!(m.snapshot(Datastore::Running), new);
        assert_eq!(m.line_count(Datastore::Running), 5);
        assert!(!m.replace_data(Datastore::Running, config("")));
        let mut without = SimulatedStore::new(LightSchema::empty(), None, false).unwrap();
        assert!(!without.replace_data(Datastore::Candidate, data("")));
        assert!(!without.candidate_modified());
        assert!(
            without.read(Datastore::Candidate, Some(&filter_of("")))
                .is_err()
        );
        without.abandon_candidate(1);
        assert!(!without.owns_candidate());
    }

    // exigence: BRIEF-BANC-2
    #[test]
    fn config_initial_shared_without_unnecessary_copy() {
        let shared_flag = Arc::new(data(&format!("<top xmlns=\"{NS}\"/>")));
        let mut m =
            SimulatedStore::new(LightSchema::empty(), Some(Arc::clone(&shared_flag)), true).unwrap();
        assert!(Arc::ptr_eq(&m.running, &shared_flag));
        // Une modification sans effet ne détache pas la configuration partagée.
        apply(&mut m, "", ErrorOption::StopOnError).unwrap();
        assert!(Arc::ptr_eq(&m.running, &shared_flag));
        apply(&mut m, "<x/>", ErrorOption::StopOnError).unwrap();
        assert!(!Arc::ptr_eq(&m.running, &shared_flag));
        assert!(!Arc::ptr_eq(m.candidate.as_ref().unwrap(), &m.running));
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[test]
    fn confirmation_keeps_old_config_and_expires() {
        let schema = LightSchema::from_yaml(&format!(
            "lists:\n  - path: /{{{NS}}}top/{{{NS}}}item\n    keys: [name]\n"
        ))
        .unwrap();
        let mut m = SimulatedStore::new(
            schema,
            Some(Arc::new(data(&format!(
                "<top xmlns=\"{NS}\"><item><name>a</name></item></top>"
            )))),
            true,
        )
        .unwrap();
        let candidate = data(&format!(
            "<top xmlns=\"{NS}\"><item><name>b</name></item></top>"
        ));
        assert!(m.replace_data(Datastore::Candidate, candidate));
        assert!(
            m.confirmed_commit(
                9,
                std::time::Duration::from_secs(5),
                Some("jeton"),
                None,
                std::time::Duration::ZERO
            )
            .is_ok()
        );
        assert_eq!(
            m.confirmation_pending().map(|c| c.deadline),
            Some(std::time::Duration::from_secs(5))
        );
        assert!(m.verify_expiration(std::time::Duration::from_secs(5), false));
        assert_eq!(
            m.snapshot(Datastore::Running),
            data(&format!(
                "<top xmlns=\"{NS}\"><item><name>a</name></item></top>"
            ))
        );
    }
}
