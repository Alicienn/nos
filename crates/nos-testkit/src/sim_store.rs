//! Magasin de configuration simulé : arbre XML, sélecteur, schéma léger, erreurs RPC,
//! filtre de sous-arbre et magasin à deux datastores.
//!
//! Ce module ne dépend d'aucune crate produit : `nos-testkit` est un oracle indépendant.
//! Il décrit le contrat des WP de code (WP015 et suivants) ; tous les corps sont
//! `unimplemented!()` tant que ces WP ne sont pas livrés.

use thiserror::Error;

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
/// règles `ignorer` de la comparaison et aux captures de scénario.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selecteur {
    /// Les étapes, de la racine vers la cible.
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
    /// let s = Selecteur::analyser("/config/interface[name='eth0']/mtu");
    /// assert!(s.is_ok());
    /// ```
    pub fn analyser(_texte: &str) -> Result<Selecteur, ErreurXml> {
        unimplemented!()
    }

    /// Renvoie les nœuds de l'arbre désignés par le sélecteur, dans l'ordre du document.
    ///
    /// La première étape doit correspondre à la racine fournie.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{NoeudXml, Selecteur};
    /// # fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let arbre = NoeudXml::analyser("<a><b>1</b></a>")?;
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
/// Écriture textuelle : `/{urn:exemple}a/{urn:exemple}b`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CheminLeger {
    /// Les segments, de la racine vers la cible.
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
    /// [`ErreurXml::Syntaxe`] si un champ obligatoire manque ou a une valeur inconnue.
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
#[derive(Debug, Clone, PartialEq, Eq)]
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

    /// Applique le filtre à des données et renvoie le sous-arbre retenu.
    ///
    /// Règles de RFC 6241 §6 : sélection d'espace de noms, d'attributs, nœuds conteneurs,
    /// de sélection et de correspondance de contenu. Un filtre vide ne retient rien.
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

/// Source de `<copy-config>` (RFC 6241 §7.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceCopie {
    /// Un datastore.
    Datastore(Datastore),
    /// Une configuration donnée en ligne (contenu de `<config>`).
    Config(NoeudXml),
}

/// Magasin de configuration du simulateur : `running`, `candidate` facultatif, verrous.
///
/// Toutes les méthodes agissent au nom d'une session (identifiant `session`), pour les
/// verrous et les écritures (RFC 6241 §7.5 et §7.6).
#[derive(Debug)]
pub struct MagasinSimule {
    _prive: (),
}

impl MagasinSimule {
    /// Crée un magasin.
    ///
    /// Entrées : le schéma léger, la configuration initiale (copiée dans `running` et
    /// `candidate`) et la présence de `candidate`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let _m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
    /// ```
    pub fn nouveau(
        _schema: SchemaLeger,
        _config_initiale: Option<NoeudXml>,
        _avec_candidate: bool,
    ) -> MagasinSimule {
        unimplemented!()
    }

    /// Lit un datastore (`<get-config>`), avec un filtre facultatif.
    ///
    /// Sortie : l'élément `<data>`.
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] si le datastore n'existe pas (`invalid-value`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
    /// assert!(m.lire(Datastore::Running, None).is_ok());
    /// ```
    pub fn lire(
        &self,
        _ds: Datastore,
        _filtre: Option<&FiltreSousArbre>,
    ) -> Result<NoeudXml, ErreurRpc> {
        unimplemented!()
    }

    /// Applique un `<edit-config>` (RFC 6241 §7.2).
    ///
    /// Les attributs `operation` sont honorés : `create` sur une donnée existante donne
    /// `data-exists`, `delete` sur une donnée absente donne `data-missing`, `remove` sur une
    /// donnée absente réussit. Une écriture alors qu'une autre session tient le verrou donne
    /// `in-use`.
    ///
    /// # Erreurs
    ///
    /// La liste des [`ErreurRpc`] rencontrées ; avec `RollbackOnError` ou `StopOnError`
    /// elle contient au plus une erreur et rien n'est modifié (sauf `StopOnError` : les
    /// modifications déjà faites restent).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{
    ///     Datastore, MagasinSimule, NoeudXml, OperationDefaut, OptionErreur, SchemaLeger,
    /// };
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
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
    /// # Erreurs
    ///
    /// `invalid-value` si la source et la cible sont le même datastore ; `in-use` si un
    /// verrou d'une autre session s'y oppose.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger, SourceCopie};
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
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
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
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
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
    /// assert!(m.valider_candidate(1).is_ok());
    /// ```
    pub fn valider_candidate(&mut self, _session: u32) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Remet `candidate` à l'état de `running` (`<discard-changes>`, RFC 6241 §8.3.4.2).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
    /// m.abandonner_candidate(1);
    /// ```
    pub fn abandonner_candidate(&mut self, _session: u32) {
        unimplemented!()
    }

    /// Indique si `candidate` diffère de `running`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
    /// assert!(!m.candidate_modifiee());
    /// ```
    pub fn candidate_modifiee(&self) -> bool {
        unimplemented!()
    }

    /// Prend le verrou d'un datastore (`<lock>`, RFC 6241 §7.5).
    ///
    /// # Erreurs
    ///
    /// `lock-denied`, avec l'identifiant de session du détenteur dans `info`
    /// (élément `session-id`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
    /// assert!(m.verrouiller(Datastore::Running, 1).is_ok());
    /// ```
    pub fn verrouiller(&mut self, _ds: Datastore, _session: u32) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Rend le verrou d'un datastore (`<unlock>`, RFC 6241 §7.6).
    ///
    /// # Erreurs
    ///
    /// Une [`ErreurRpc`] si la session ne tient pas ce verrou (`operation-failed`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
    /// assert!(m.deverrouiller(Datastore::Running, 1).is_err());
    /// ```
    pub fn deverrouiller(&mut self, _ds: Datastore, _session: u32) -> Result<(), ErreurRpc> {
        unimplemented!()
    }

    /// Session qui tient le verrou du datastore, s'il y en a une.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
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
    /// let mut m = MagasinSimule::nouveau(SchemaLeger::vide(), None, true);
    /// m.liberer_session(1);
    /// ```
    pub fn liberer_session(&mut self, _session: u32) {
        unimplemented!()
    }

    /// Copie complète d'un datastore (élément `<data>`), sans filtre.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
    /// let _donnees = m.instantane(Datastore::Running);
    /// ```
    pub fn instantane(&self, _ds: Datastore) -> NoeudXml {
        unimplemented!()
    }

    /// Nombre de lignes de `serialiser_indente` du datastore (voir [`NoeudXml::serialiser_indente`]).
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, MagasinSimule, SchemaLeger};
    /// let m = MagasinSimule::nouveau(SchemaLeger::vide(), None, false);
    /// let _n = m.nombre_lignes(Datastore::Running);
    /// ```
    pub fn nombre_lignes(&self, _ds: Datastore) -> usize {
        unimplemented!()
    }
}
