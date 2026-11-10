//! Magasin de configuration simulé : arbre XML, sélecteur, schéma léger, erreurs RPC,
//! filtre de sous-arbre et magasin à deux datastores.
//!
//! Ce module ne dépend d'aucune crate produit : `nos-testkit` est un oracle indépendant.
//! Il décrit le contrat des WP de code (WP015 et suivants) ; tous les corps sont
//! `unimplemented!()` tant que ces WP ne sont pas livrés.
//!
//! # Éléments racine attendus (convention fixée)
//!
//! | Où | Élément racine | Contenu |
//! |---|---|---|
//! | `MagasinSimule::nouveau` (`config_initiale`), `MagasinSimule::lire`, `instantane`, `PoigneeSimulateur::config` / `remplacer_config`, `GenerateurConfig::generer`, fichiers `config/<equipement>.xml` | `<data>` (espace de noms de base NETCONF) | les nœuds de plus haut niveau de la configuration |
//! | `MagasinSimule::editer`, `SourceCopie::Config`, fichiers `plan/<equipement>.xml` | `<config>` | idem |
//!
//! Une racine d'un autre nom est une erreur (`bad-element` côté RPC, `Configuration` côté
//! démarrage). Les chemins (`Selecteur`, `CheminLeger`, `Difference.chemin`) ne nomment
//! **jamais** la racine : `/interfaces/interface[name='e1']/mtu`.

use std::fmt;
use std::sync::Arc;

use thiserror::Error;

/// Espace de noms de base NETCONF : `urn:ietf:params:xml:ns:netconf:base:1.0` (RFC 6241 §3.1).
///
/// Les éléments `<rpc>`, `<rpc-reply>`, `<rpc-error>`, `<data>`, `<config>`, `<ok>` produits
/// par `nos-testkit` portent cet espace de noms.
pub const NS_NETCONF_BASE: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";

/// Attribut XML d'un [`NoeudXml`], avec son espace de noms résolu en URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributXml {
    /// URI de l'espace de noms de l'attribut (`None` si l'attribut n'en a pas).
    pub espace_noms: Option<String>,
    /// Nom local de l'attribut.
    pub nom: String,
    /// Valeur de l'attribut, déjà débarrassée des échappements XML.
    pub valeur: String,
}

/// Élément XML : l'unité d'arbre manipulée par tout `nos-testkit`.
///
/// Les préfixes sont résolus en URI à l'analyse : deux documents qui n'utilisent pas les
/// mêmes préfixes pour le même espace de noms donnent le même arbre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoeudXml {
    /// URI de l'espace de noms de l'élément (`None` si l'élément n'en a pas).
    pub espace_noms: Option<String>,
    /// Nom local de l'élément.
    pub nom: String,
    /// Attributs, dans l'ordre du document (hors déclarations `xmlns`).
    pub attributs: Vec<AttributXml>,
    /// Éléments enfants, dans l'ordre du document.
    pub enfants: Vec<NoeudXml>,
    /// Texte de l'élément (`None` s'il n'a pas de texte).
    pub texte: Option<String>,
}

impl NoeudXml {
    /// Crée un élément vide.
    ///
    /// Entrées : l'URI d'espace de noms (ou `None`) et le nom local. Sortie : l'élément,
    /// sans attribut, sans enfant, sans texte.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(Some("urn:exemple"), "interface");
    /// assert_eq!(n.nom, "interface");
    /// ```
    pub fn element(_espace_noms: Option<&str>, _nom: &str) -> NoeudXml {
        unimplemented!()
    }

    /// Fixe le texte de l'élément (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "name").avec_texte("eth0");
    /// assert_eq!(n.texte.as_deref(), Some("eth0"));
    /// ```
    pub fn avec_texte(self, _texte: &str) -> NoeudXml {
        unimplemented!()
    }

    /// Ajoute un enfant à la fin (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a").avec_enfant(NoeudXml::element(None, "b"));
    /// assert_eq!(n.enfants.len(), 1);
    /// ```
    pub fn avec_enfant(self, _enfant: NoeudXml) -> NoeudXml {
        unimplemented!()
    }

    /// Ajoute un attribut à la fin (constructeur chaînable).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "rpc").avec_attribut(None, "message-id", "101");
    /// assert_eq!(n.attributs.len(), 1);
    /// ```
    pub fn avec_attribut(self, _espace_noms: Option<&str>, _nom: &str, _valeur: &str) -> NoeudXml {
        unimplemented!()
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
    ///   `texte` vaut `None` quand il ne reste rien ;
    /// - contenu mixte : les textes non blancs sont concaténés dans `texte`, dans l'ordre.
    ///
    /// # Erreurs
    ///
    /// [`ErreurXml::Vide`] (aucun élément), [`ErreurXml::RacineMultiple`] (plusieurs
    /// racines), [`ErreurXml::DtdInterdite`] (déclaration `<!DOCTYPE`),
    /// [`ErreurXml::PrefixeInconnu`] et [`ErreurXml::Syntaxe`] (XML mal formé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let racine = NoeudXml::analyser("<a xmlns=\"urn:x\"><b>1</b></a>");
    /// assert!(racine.is_ok());
    /// ```
    pub fn analyser(_texte: &str) -> Result<NoeudXml, ErreurXml> {
        unimplemented!()
    }

    /// Sérialise l'arbre en une ligne, de façon déterministe (mêmes entrées, mêmes octets).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let texte = NoeudXml::element(None, "a").serialiser();
    /// assert!(texte.contains("<a"));
    /// ```
    pub fn serialiser(&self) -> String {
        unimplemented!()
    }

    /// Sérialise l'arbre avec un élément par ligne.
    ///
    /// Le nombre de lignes de cette sortie est l'unité de « ligne de configuration » du
    /// banc (voir `GenerateurConfig` et `MagasinSimule::nombre_lignes`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a").avec_enfant(NoeudXml::element(None, "b"));
    /// assert_eq!(n.serialiser_indente().lines().count(), 3);
    /// ```
    pub fn serialiser_indente(&self) -> String {
        unimplemented!()
    }

    /// Premier enfant direct portant cet espace de noms et ce nom local.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a").avec_enfant(NoeudXml::element(None, "b"));
    /// assert!(n.enfant(None, "b").is_some());
    /// ```
    pub fn enfant(&self, _espace_noms: Option<&str>, _nom: &str) -> Option<&NoeudXml> {
        unimplemented!()
    }

    /// Tous les enfants directs portant cet espace de noms et ce nom local, dans l'ordre.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::NoeudXml;
    /// let n = NoeudXml::element(None, "a");
    /// assert!(n.enfants_nommes(None, "b").is_empty());
    /// ```
    pub fn enfants_nommes(&self, _espace_noms: Option<&str>, _nom: &str) -> Vec<&NoeudXml> {
        unimplemented!()
    }
}

/// Erreur d'analyse d'un document XML ou d'une `<rpc-error>`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurXml {
    /// XML mal formé.
    #[error("XML mal formé à la ligne {ligne}, colonne {colonne} : {message}")]
    Syntaxe {
        /// Ligne (à partir de 1).
        ligne: usize,
        /// Colonne (à partir de 1).
        colonne: usize,
        /// Description de l'erreur.
        message: String,
    },
    /// Le document ne contient aucun élément.
    #[error("document XML vide")]
    Vide,
    /// Le document contient plus d'un élément racine.
    #[error("plusieurs éléments racine")]
    RacineMultiple,
    /// Le document déclare un type de document (RFC 6241 §3.2).
    #[error("déclaration de type de document interdite")]
    DtdInterdite,
    /// Un préfixe n'est lié à aucun espace de noms.
    #[error("préfixe inconnu : {prefixe}")]
    PrefixeInconnu {
        /// Le préfixe non résolu.
        prefixe: String,
    },
    /// Le XML est bien formé mais un champ attendu manque ou a une valeur non permise
    /// (par exemple un `<rpc-error>` sans `error-tag`).
    #[error("champ « {champ} » invalide : {raison}")]
    ChampInvalide {
        /// Nom du champ (`error-tag`, `error-type`...).
        champ: String,
        /// Pourquoi il est refusé.
        raison: String,
    },
}

/// Une étape d'un [`Selecteur`] : un nom local et un prédicat d'égalité facultatif.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtapeSelecteur {
    /// Nom local de l'élément visé.
    pub nom: String,
    /// Prédicat `[enfant='valeur']` : nom local de l'enfant et valeur de son texte.
    pub predicat: Option<(String, String)>,
}

/// Sélecteur de chemin très simple, de syntaxe `/a/b[c='v']/d`.
///
/// Noms locaux seulement (pas de préfixe), prédicat d'égalité sur un enfant. Il sert aux
/// règles `ignorer` de la comparaison et aux captures de scénario. Le chemin **ne nomme
/// pas la racine** : la première étape désigne un enfant de la racine fournie.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selecteur {
    /// Les étapes, depuis les enfants de la racine vers la cible.
    pub etapes: Vec<EtapeSelecteur>,
}

impl Selecteur {
    /// Analyse un sélecteur.
    ///
    /// # Erreurs
    ///
    /// [`ErreurXml::Syntaxe`] si le texte ne suit pas la syntaxe `/a/b[c='v']/d`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Selecteur;
    /// let s = Selecteur::analyser("/interfaces/interface[name='eth0']/mtu");
    /// assert!(s.is_ok());
    /// ```
    pub fn analyser(_texte: &str) -> Result<Selecteur, ErreurXml> {
        unimplemented!()
    }

    /// Renvoie les nœuds désignés par le sélecteur, dans l'ordre du document.
    ///
    /// La première étape est comparée aux **enfants** de `racine` (la racine elle-même, par
    /// exemple `<data>`, n'est pas nommée dans le chemin).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{NoeudXml, Selecteur};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let arbre = NoeudXml::analyser("<data><a><b>1</b></a></data>")?;
    /// let trouves = Selecteur::analyser("/a/b")?.selectionner(&arbre);
    /// assert_eq!(trouves.len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn selectionner<'a>(&self, _racine: &'a NoeudXml) -> Vec<&'a NoeudXml> {
        unimplemented!()
    }
}

/// Chemin du schéma léger : suite de `(espace de noms, nom local)`.
///
/// Écriture textuelle : `/{urn:exemple}a/{urn:exemple}b`. Comme pour le sélecteur, la
/// racine (`<data>`) n'est pas nommée.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminLeger {
    /// Les segments, depuis les enfants de la racine vers la cible.
    pub segments: Vec<(Option<String>, String)>,
}

impl CheminLeger {
    /// Analyse l'écriture textuelle d'un chemin.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSchema::Chemin`] si le texte est mal formé.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::CheminLeger;
    /// let c = CheminLeger::analyser("/{urn:exemple}interfaces/{urn:exemple}interface");
    /// assert!(c.is_ok());
    /// ```
    pub fn analyser(_texte: &str) -> Result<CheminLeger, ErreurSchema> {
        unimplemented!()
    }
}

/// Une liste du schéma léger et les clés qui identifient ses entrées.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionListe {
    /// Chemin de la liste.
    pub chemin: CheminLeger,
    /// Noms locaux des enfants qui forment la clé, dans l'ordre.
    pub cles: Vec<String>,
}

/// Schéma léger : sans YANG, dit quelles entrées sont des listes et par quelles clés on
/// les identifie (fusion, remplacement, suppression).
///
/// Format YAML : clés `listes` (éléments `chemin`, `cles`) et `listes_feuilles`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SchemaLeger {
    /// Les listes à clés.
    pub listes: Vec<DefinitionListe>,
    /// Les listes de feuilles (`leaf-list`), dont les entrées sont identifiées par leur texte.
    pub listes_feuilles: Vec<CheminLeger>,
}

impl SchemaLeger {
    /// Schéma sans aucune liste.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::SchemaLeger;
    /// assert!(SchemaLeger::vide().listes.is_empty());
    /// ```
    pub fn vide() -> SchemaLeger {
        unimplemented!()
    }

    /// Lit un schéma léger au format YAML.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSchema::Yaml`] (YAML invalide) ou [`ErreurSchema::Chemin`] (chemin mal formé).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::SchemaLeger;
    /// let texte = "listes:\n  - chemin: /{urn:x}a/{urn:x}b\n    cles: [name]\n";
    /// assert!(SchemaLeger::depuis_yaml(texte).is_ok());
    /// ```
    pub fn depuis_yaml(_texte: &str) -> Result<SchemaLeger, ErreurSchema> {
        unimplemented!()
    }

    /// Clés de la liste située à ce chemin, ou `None` si ce n'est pas une liste à clés.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{CheminLeger, SchemaLeger};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let chemin = CheminLeger::analyser("/{urn:x}a")?;
    /// assert!(SchemaLeger::vide().cles_de(&chemin).is_none());
    /// # Ok(())
    /// # }
    /// ```
    pub fn cles_de(&self, _chemin: &CheminLeger) -> Option<&[String]> {
        unimplemented!()
    }

    /// Indique si le chemin désigne une liste de feuilles.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{CheminLeger, SchemaLeger};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let chemin = CheminLeger::analyser("/{urn:x}a")?;
    /// assert!(!SchemaLeger::vide().est_liste_feuilles(&chemin));
    /// # Ok(())
    /// # }
    /// ```
    pub fn est_liste_feuilles(&self, _chemin: &CheminLeger) -> bool {
        unimplemented!()
    }
}

/// Erreur de lecture d'un schéma léger.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurSchema {
    /// Le YAML est invalide.
    #[error("schéma léger : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// Un chemin est mal formé.
    #[error("schéma léger : chemin invalide « {chemin} » : {raison}")]
    Chemin {
        /// Le chemin fautif, tel qu'écrit.
        chemin: String,
        /// Pourquoi il est refusé.
        raison: String,
    },
}

/// Champ `error-type` d'une `<rpc-error>` (RFC 6241 §4.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TypeErreur {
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
pub enum Severite {
    /// Erreur (`error`).
    Error,
    /// Avertissement (`warning`).
    Warning,
}

/// Champ `error-tag` d'une `<rpc-error>` : les codes de l'annexe A de RFC 6241.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TagErreur {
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

impl TagErreur {
    /// Texte du code tel qu'il apparaît dans `<error-tag>` (par exemple `data-exists`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagErreur;
    /// assert_eq!(TagErreur::DataExists.comme_texte(), "data-exists");
    /// ```
    pub fn comme_texte(&self) -> &'static str {
        unimplemented!()
    }

    /// Code correspondant à un texte d'`<error-tag>`, ou `None` si le texte est inconnu.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::TagErreur;
    /// assert_eq!(TagErreur::depuis_texte("in-use"), Some(TagErreur::InUse));
    /// ```
    pub fn depuis_texte(_texte: &str) -> Option<TagErreur> {
        unimplemented!()
    }
}

/// Une `<rpc-error>` (RFC 6241 §4.3).
///
/// Implémente `Display` et `std::error::Error` (utilisable avec `?` dans les tests).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErreurRpc {
    /// `error-type`.
    pub type_erreur: TypeErreur,
    /// `error-tag`.
    pub tag: TagErreur,
    /// `error-severity`.
    pub severite: Severite,
    /// `error-app-tag`.
    pub app_tag: Option<String>,
    /// `error-path`.
    pub chemin: Option<String>,
    /// `error-message`.
    pub message: Option<String>,
    /// Éléments de `error-info` (par exemple `session-id` pour `lock-denied`).
    pub info: Vec<NoeudXml>,
}

impl fmt::Display for ErreurRpc {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unimplemented!()
    }
}

impl std::error::Error for ErreurRpc {}

impl ErreurRpc {
    /// Construit l'élément `<rpc-error>` (espace de noms de base NETCONF).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{ErreurRpc, Severite, TagErreur, TypeErreur};
    /// let e = ErreurRpc {
    ///     type_erreur: TypeErreur::Protocol,
    ///     tag: TagErreur::DataExists,
    ///     severite: Severite::Error,
    ///     app_tag: None,
    ///     chemin: None,
    ///     message: None,
    ///     info: vec![],
    /// };
    /// assert_eq!(e.vers_xml().nom, "rpc-error");
    /// ```
    pub fn vers_xml(&self) -> NoeudXml {
        unimplemented!()
    }

    /// Lit un élément `<rpc-error>`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurXml::ChampInvalide`] si un champ obligatoire (`error-type`, `error-tag`,
    /// `error-severity`) manque ou a une valeur inconnue.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{ErreurRpc, NoeudXml};
    /// let noeud = NoeudXml::element(None, "rpc-error");
    /// assert!(ErreurRpc::depuis_xml(&noeud).is_err());
    /// ```
    pub fn depuis_xml(_noeud: &NoeudXml) -> Result<ErreurRpc, ErreurXml> {
        unimplemented!()
    }
}

/// Filtre de sous-arbre (RFC 6241 §6), analysé depuis le contenu de `<filter type="subtree">`.
#[derive(Debug, Clone)]
pub struct FiltreSousArbre {
    _prive: (),
}

impl FiltreSousArbre {
    /// Analyse le contenu d'un filtre de sous-arbre.
    ///
    /// Entrée : l'élément `<filter>` (ses enfants forment le filtre).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] (`bad-element`, `unknown-namespace`...) si le filtre est invalide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{FiltreSousArbre, NoeudXml};
    /// let filtre = NoeudXml::element(None, "filter").avec_attribut(None, "type", "subtree");
    /// assert!(FiltreSousArbre::analyser(&filtre).is_ok());
    /// ```
    pub fn analyser(_filtre: &NoeudXml) -> Result<FiltreSousArbre, ErreurRpc> {
        unimplemented!()
    }

    /// Applique le filtre à des données (élément `<data>`) et renvoie un `<data>` qui ne
    /// contient que le sous-arbre retenu.
    ///
    /// Règles de RFC 6241 §6 : sélection d'espace de noms, d'attributs, nœuds conteneurs,
    /// de sélection et de correspondance de contenu. Un filtre vide ne retient rien (un
    /// `<data/>` vide).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{FiltreSousArbre, NoeudXml};
    /// let donnees = NoeudXml::element(None, "data");
    /// if let Ok(filtre) = FiltreSousArbre::analyser(&NoeudXml::element(None, "filter")) {
    ///     let _retenu = filtre.appliquer(&donnees);
    /// }
    /// ```
    pub fn appliquer(&self, _donnees: &NoeudXml) -> NoeudXml {
        unimplemented!()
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
pub enum OperationDefaut {
    /// `merge` (valeur par défaut).
    #[default]
    Merge,
    /// `replace`.
    Replace,
    /// `none`.
    Aucune,
}

/// Option d'erreur de `<edit-config>` (RFC 6241 §7.2, `error-option`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OptionErreur {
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
    /// assert_eq!(OperationEdition::Remove.comme_texte(), "remove");
    /// ```
    pub fn comme_texte(&self) -> &'static str {
        unimplemented!()
    }
}

/// Source de `<copy-config>` (RFC 6241 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceCopie {
    /// Un datastore.
    Datastore(Datastore),
    /// Une configuration donnée en ligne : l'élément `<config>` (voir la table en tête de module).
    Config(NoeudXml),
}

/// Magasin de configuration du simulateur : `running`, `candidate` facultatif, verrous.
///
/// Toutes les méthodes agissent au nom d'une session (identifiant `session`), pour les
/// verrous et les écritures (RFC 6241 §7.5 et §7.6).
///
/// **Datastore absent** (`Candidate` alors que le magasin a été créé sans `candidate`) :
/// toutes les méthodes qui renvoient une [`ErreurRpc`] répondent de la même façon,
/// `operation-not-supported` (type `protocol`). Les méthodes sans erreur possible
/// (`instantane`, `nombre_lignes`) renvoient alors un `<data/>` vide et 0.
#[derive(Debug)]
pub struct MagasinSimule {
    _prive: (),
}

impl MagasinSimule {
    /// Crée un magasin.
    ///
    /// Entrées : le schéma léger, la configuration initiale (élément `<data>`, **partagée**
    /// par `Arc` : elle n'est copiée qu'à la première modification d'un datastore, ce qui
    /// permet à une flotte de partager une seule configuration) et la présence de
    /// `candidate`.
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] `bad-element` (type `protocol`) si la racine de `config_initiale`
    /// n'est pas `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let _m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true).is_ok();
    /// ```
    pub fn nouveau(
        _schema: SchemaLeger,
        _config_initiale: Option<Arc<NoeudXml>>,
        _avec_candidate: bool,
    ) -> Result<MagasinSimule, ErreurRpc> {
        unimplemented!()
    }

    /// Lit un datastore (`<get-config>`), avec un filtre facultatif.
    ///
    /// Sortie : l'élément `<data>`.
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert!(m.lire(Datastore::Running, None).is_ok());
    /// ```
    pub fn lire(
        &self,
        _ds: Datastore,
        _filtre: Option<&FiltreSousArbre>,
    ) -> Result<NoeudXml, ErreurRpc> {
        unimplemented!()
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
    /// La liste (non vide) des [`ErreurRpc`] rencontrées ; `operation-not-supported` si le
    /// datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{
    ///     Datastore, MagasinSimule, NoeudXml, OperationDefaut, OptionErreur, SchemaLeger,
    /// };
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// let config = NoeudXml::element(None, "config");
    /// let r = m.editer(
    ///     1,
    ///     Datastore::Running,
    ///     &config,
    ///     OperationDefaut::Merge,
    ///     OptionErreur::StopOnError,
    /// );
    /// assert!(r.is_ok());
    /// ```
    pub fn editer(
        &mut self,
        _session: u32,
        _ds: Datastore,
        _config: &NoeudXml,
        _defaut: OperationDefaut,
        _option: OptionErreur,
    ) -> Result<(), Vec<ErreurRpc>> {
        unimplemented!()
    }

    /// Applique un `<copy-config>` (RFC 6241 §7.3).
    ///
    /// Avec `SourceCopie::Config`, l'élément est un `<config>`.
    ///
    /// # Erreurs
    ///
    /// `invalid-value` si la source et la cible sont le même datastore ; `in-use` si un
    /// verrou d'une autre session s'y oppose ; `operation-not-supported` si un datastore
    /// est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger, SourceCopie};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// let r = m.copier(1, Datastore::Running, SourceCopie::Datastore(Datastore::Candidate));
    /// assert!(r.is_ok());
    /// ```
    pub fn copier(
        &mut self,
        _session: u32,
        _cible: Datastore,
        _source: SourceCopie,
    ) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Applique un `<delete-config>` (RFC 6241 §7.4).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] si le datastore est `running` (`operation-not-supported`) ou
    /// verrouillé par une autre session (`in-use`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.supprimer(1, Datastore::Running).is_err());
    /// ```
    pub fn supprimer(&mut self, _session: u32, _ds: Datastore) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Valide `candidate` dans `running` (`<commit>`, RFC 6241 §8.3.4.1).
    ///
    /// # Erreurs
    ///
    /// `operation-not-supported` sans `candidate` ; `in-use` si `running` est verrouillé
    /// par une autre session.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.valider_candidate(1).is_ok());
    /// ```
    pub fn valider_candidate(&mut self, _session: u32) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Remet `candidate` à l'état de `running` (`<discard-changes>`, RFC 6241 §8.3.4.2).
    ///
    /// Sans `candidate`, ne fait rien.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// m.abandonner_candidate(1);
    /// ```
    pub fn abandonner_candidate(&mut self, _session: u32) {
        unimplemented!()
    }

    /// Indique si le magasin possède un datastore `candidate`.
    ///
    /// Sert au processeur NETCONF pour annoncer (ou non) `:candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(m.possede_candidate());
    /// ```
    pub fn possede_candidate(&self) -> bool {
        unimplemented!()
    }

    /// Indique si `candidate` diffère de `running` (toujours `false` sans `candidate`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// assert!(!m.candidate_modifiee());
    /// ```
    pub fn candidate_modifiee(&self) -> bool {
        unimplemented!()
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
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert!(m.verrouiller(Datastore::Running, 1).is_ok());
    /// ```
    pub fn verrouiller(&mut self, _ds: Datastore, _session: u32) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Rend le verrou d'un datastore (`<unlock>`, RFC 6241 §7.6).
    ///
    /// Rendre le verrou de `candidate` **abandonne** ses changements (RFC 6241 §8.3.5.2).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] si la session ne tient pas ce verrou (`operation-failed`) ;
    /// `operation-not-supported` si le datastore est absent.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert!(m.deverrouiller(Datastore::Running, 1).is_err());
    /// ```
    pub fn deverrouiller(&mut self, _ds: Datastore, _session: u32) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Session qui tient le verrou du datastore, s'il y en a une (`None` aussi si absent).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// assert_eq!(m.detenteur_verrou(Datastore::Running), None);
    /// ```
    pub fn detenteur_verrou(&self, _ds: Datastore) -> Option<u32> {
        unimplemented!()
    }

    /// Fin de session : libère ses verrous et abandonne les changements de `candidate`
    /// si cette session tenait le verrou de `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let Ok(mut m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// m.liberer_session(1);
    /// ```
    pub fn liberer_session(&mut self, _session: u32) {
        unimplemented!()
    }

    /// Copie complète d'un datastore (élément `<data>`), sans filtre. Datastore absent :
    /// `<data/>` vide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// let _donnees = m.instantane(Datastore::Running);
    /// ```
    pub fn instantane(&self, _ds: Datastore) -> NoeudXml {
        unimplemented!()
    }

    /// Nombre de lignes de `serialiser_indente` du datastore (voir
    /// [`NoeudXml::serialiser_indente`]). Datastore absent : 0.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, false) else { return };
    /// let _n = m.nombre_lignes(Datastore::Running);
    /// ```
    pub fn nombre_lignes(&self, _ds: Datastore) -> usize {
        unimplemented!()
    }
}
