//! Client NETCONF (RFC 6241) : `<hello>`, opérations, erreurs RPC, observation des échanges.
//!
//! Le client se place au-dessus d'un [`TransportNetconf`].
//! Il ne code ni n'interprète les **données** de configuration : `edit_config` reçoit les octets
//! exacts du contenu de `<config>` (produits par `nos_data::codec_xml`), `get_config` rend les
//! octets du contenu de `<data>` (à décoder par `nos_data::codec_xml`). Seule l'enveloppe NETCONF
//! (`<rpc>`, `message-id`, paramètres des opérations) est écrite ici.
//!
//! # Séquence d'une session
//!
//! ```text
//! client                                      équipement
//!   | -- SSH, sous-système netconf ------------->|
//!   | -- <hello> (capacités, sans session-id) -->|   les deux <hello> partent sans
//!   | <-- <hello> (capacités, session-id) -------|   attendre l'autre (RFC 6241 §8.1)
//!   |   (base:1.1 des deux côtés : morceaux)     |
//!   | -- <rpc message-id="1"> ----------------->|
//!   | <-- <rpc-reply message-id="1"> -----------|
//!   | -- <rpc message-id="2"> ... ---------------|
//!   | -- <close-session/> ---------------------->|
//! ```
//!
//! Séquence d'écriture sur un datastore candidat (M4, WP124) :
//! `lock(candidate)` → `edit_config(candidate)` → `validate(candidate)` (si `:validate`) →
//! `commit` → `unlock(candidate)`. En cas d'échec après `edit_config` :
//! `discard_changes` puis `unlock`.
//!
//! # Traits pour M4 et M5
//!
//! M4 (`nos-txn`) et M5 (`nos-devices`) sont **génériques** sur [`Connecteur`] et
//! [`SessionEquipement`] ; ils n'importent pas `ClientNetconf`. Ainsi leurs tests utilisent une
//! doublure ou le simulateur de `nos-testkit`.
//!
//! ```no_run
//! use nos_connect::netconf_client::{Connecteur, ConnecteurNetconf, SessionEquipement};
//! use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
//! use nos_data::arbre::IdDatastore;
//! # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
//! let cible = CibleSsh::nouvelle(
//!     "198.51.100.7",
//!     "admin",
//!     Authentification::MotDePasse(Secret::depuis_env("NOS_MDP_EXEMPLE")?),
//!     VerificationHote::Empreinte("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_owned()),
//! );
//! let mut session = ConnecteurNetconf::nouveau().ouvrir(&cible, None).await?;
//! let _config = session.lire_config(IdDatastore::Running, None).await?;
//! session.fermer().await?;
//! # Ok(()) }
//! ```

use std::future::Future;
use std::sync::Arc;

use nos_data::arbre::IdDatastore;
use nos_data::defauts::CapaciteAvecDefauts;
use nos_data::fusion::OperationParDefaut;
use nos_yang::bibliotheque::IdentifiantBibliotheque;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::erreurs::{ErreurConnexion, ErreurRpc};
use crate::netconf_transport::{CibleSsh, DelaisTransport, TransportNetconf};
use crate::profil::{ProfilEquipement, ReglagesEffectifs};

/// Espace de noms XML de NETCONF (RFC 6241 §3.1).
pub const ESPACE_NETCONF: &str = "urn:ietf:params:xml:ns:netconf:base:1.0";
/// Capacité `base:1.0`.
pub const CAP_BASE_1_0: &str = "urn:ietf:params:netconf:base:1.0";
/// Capacité `base:1.1`.
pub const CAP_BASE_1_1: &str = "urn:ietf:params:netconf:base:1.1";
/// Capacité `:writable-running`.
pub const CAP_WRITABLE_RUNNING: &str = "urn:ietf:params:netconf:capability:writable-running:1.0";
/// Capacité `:candidate`.
pub const CAP_CANDIDATE: &str = "urn:ietf:params:netconf:capability:candidate:1.0";
/// Capacité `:confirmed-commit` (lue en J1, utilisée en J2).
pub const CAP_CONFIRMED_COMMIT: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.1";
/// Capacité `:rollback-on-error`.
pub const CAP_ROLLBACK_ON_ERROR: &str = "urn:ietf:params:netconf:capability:rollback-on-error:1.0";
/// Capacité `:validate` (version 1.1 ; la 1.0 est aussi reconnue).
pub const CAP_VALIDATE: &str = "urn:ietf:params:netconf:capability:validate:1.1";
/// Capacité `:startup`.
pub const CAP_STARTUP: &str = "urn:ietf:params:netconf:capability:startup:1.0";
/// Capacité `:xpath`.
pub const CAP_XPATH: &str = "urn:ietf:params:netconf:capability:xpath:1.0";
/// Capacité `ietf-netconf-monitoring` (RFC 6022), qui apporte `get-schema`.
pub const CAP_MONITORING: &str = "urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring";

/// Capacités annoncées par l'équipement dans son `<hello>`.
///
/// Les champs sont publics : les doublures de M4 et M5 construisent une valeur à la main
/// (`Default` = rien d'annoncé). Les capacités se reconnaissent à l'URI **sans** ses paramètres
/// (`?...`) ; une capacité inconnue est gardée dans `toutes` et ignorée (RFC 6241 §8).
///
/// ```
/// use nos_connect::netconf_client::Capacites;
/// let c = Capacites { candidate: true, validate: true, ..Capacites::default() };
/// assert!(c.candidate && !c.writable_running);
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Capacites {
    /// `base:1.0` annoncée.
    pub base_1_0: bool,
    /// `base:1.1` annoncée.
    pub base_1_1: bool,
    /// `:candidate`.
    pub candidate: bool,
    /// `:writable-running`.
    pub writable_running: bool,
    /// `:validate` (1.0 ou 1.1).
    pub validate: bool,
    /// `:confirmed-commit` (1.0 ou 1.1). Lue en J1, utilisée en J2.
    pub confirmed_commit: bool,
    /// `:rollback-on-error`.
    pub rollback_on_error: bool,
    /// `:startup`.
    pub startup: bool,
    /// `:xpath`.
    pub xpath: bool,
    /// Module `ietf-netconf-monitoring` annoncé (condition de `get-schema`).
    pub monitoring: bool,
    /// Capacité `with-defaults` (RFC 6243 §4.3) analysée par `nos_data`, si annoncée. C'est une
    /// **déclaration** de ce que fait l'équipement (mode de base, modes aussi acceptés), pas une
    /// demande : en J1 le client n'écrit jamais le paramètre `with-defaults` dans `get-config` ni
    /// `get`, et lit la configuration dans le mode de base annoncé.
    pub avec_defauts: Option<CapaciteAvecDefauts>,
    /// Capacité `yang-library` (RFC 7950 §5.6.4), si annoncée.
    pub bibliotheque: Option<IdentifiantBibliotheque>,
    /// URI des modules annoncés (celles qui portent un paramètre `module=`), telles que
    /// reçues, dans l'ordre du `<hello>`.
    pub modules_annonces: Vec<String>,
    /// Toutes les capacités, telles que reçues, dans l'ordre du `<hello>`.
    pub toutes: Vec<String>,
}

impl Capacites {
    /// Analyse une liste d'URI de capacités.
    ///
    /// - Reconnaît chaque capacité par l'URI sans paramètres, `:validate` et `:confirmed-commit`
    ///   en versions 1.0 et 1.1.
    /// - `with-defaults` : `CapaciteAvecDefauts::analyser` ; une capacité mal formée donne
    ///   `Donnees`. `yang-library` : `IdentifiantBibliotheque::depuis_capacites` ; mal formée :
    ///   `Schema`.
    /// - `monitoring` est vrai si une capacité commence par [`CAP_MONITORING`].
    /// - Les capacités inconnues sont ignorées (mais gardées dans `toutes`).
    ///
    /// ```no_run
    /// use nos_connect::netconf_client::Capacites;
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let uris = vec![
    ///     "urn:ietf:params:netconf:base:1.1".to_owned(),
    ///     "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
    /// ];
    /// let c = Capacites::depuis_uris(&uris)?;
    /// assert!(c.base_1_1 && c.candidate);
    /// # Ok(()) }
    /// ```
    pub fn depuis_uris(_uris: &[String]) -> Result<Capacites, ErreurConnexion> {
        unimplemented!()
    }

    /// Analyse un document `<hello>` (octets d'un message complet, d'un fichier de test par
    /// exemple). Le `session-id`, s'il y en a un, est ignoré ici.
    ///
    /// Erreurs : `XmlInvalide` (mal formé, `<!DOCTYPE`, racine autre que `hello` de l'espace de
    /// noms NETCONF), `HelloInvalide` (pas d'élément `<capabilities>`), puis celles de
    /// [`Capacites::depuis_uris`]. Les entités XML (`&amp;`) sont décodées.
    ///
    /// ```no_run
    /// use nos_connect::netconf_client::Capacites;
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let xml = std::fs::read("hello_exemple.xml").map_err(|e| nos_connect::erreurs::ErreurConnexion::Io {
    ///     chemin: "hello_exemple.xml".into(),
    ///     message: e.to_string(),
    /// })?;
    /// let c = Capacites::depuis_hello_xml(&xml)?;
    /// assert!(!c.toutes.is_empty());
    /// # Ok(()) }
    /// ```
    pub fn depuis_hello_xml(_hello: &[u8]) -> Result<Capacites, ErreurConnexion> {
        unimplemented!()
    }

    /// `true` si une capacité reçue a cette URI, paramètres exclus de la comparaison.
    ///
    /// ```
    /// use nos_connect::netconf_client::{Capacites, CAP_CANDIDATE};
    /// let c = Capacites { toutes: vec![CAP_CANDIDATE.to_owned()], ..Capacites::default() };
    /// assert!(c.annonce(CAP_CANDIDATE));
    /// assert!(!c.annonce("urn:ex:autre"));
    /// ```
    pub fn annonce(&self, uri: &str) -> bool {
        self.toutes.iter().any(|c| c.split('?').next() == Some(uri))
    }
}

/// Filtre de lecture (`<filter>`, RFC 6241 §6 et §8.9).
///
/// ```
/// use nos_connect::netconf_client::Filtre;
/// let f = Filtre::SousArbre(b"<conf xmlns=\"urn:ex:conf\"><interface/></conf>".to_vec());
/// assert!(matches!(f, Filtre::SousArbre(_)));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Filtre {
    /// Filtre de sous-arbre : contenu XML du `<filter type="subtree">`, octets copiés tels quels.
    /// Un contenu vide ne retient rien (RFC 6241 §6.4.2).
    SousArbre(Vec<u8>),
    /// Filtre XPath (`<filter type="xpath" select="…"/>`) ; exige `:xpath`. Les préfixes de
    /// l'expression ne sont pas déclarés par le client (point ouvert : pas utilisé en J1).
    XPath(String),
}

/// Paramètre `test-option` d'`edit-config` (RFC 6241 §8.6.5.1 ; exige `:validate`).
///
/// ```
/// use nos_connect::netconf_client::OptionTest;
/// assert_ne!(OptionTest::TestThenSet, OptionTest::Set);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionTest {
    /// `test-then-set`.
    TestThenSet,
    /// `set`.
    Set,
    /// `test-only`.
    TestOnly,
}

/// Paramètre `error-option` d'`edit-config` (RFC 6241 §7.2 ; `rollback-on-error` exige
/// `:rollback-on-error`).
///
/// ```
/// use nos_connect::netconf_client::OptionErreur;
/// assert_ne!(OptionErreur::StopOnError, OptionErreur::ContinueOnError);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptionErreur {
    /// `stop-on-error`.
    StopOnError,
    /// `continue-on-error`.
    ContinueOnError,
    /// `rollback-on-error`.
    RollbackOnError,
}

/// Paramètres facultatifs d'`edit-config` (RFC 6241 §7.2). Un paramètre absent (`None`) **n'est
/// pas écrit** dans la requête : l'équipement applique ses valeurs par défaut (`merge`,
/// `test-then-set`, `stop-on-error`).
///
/// ```
/// use nos_connect::netconf_client::{OptionErreur, OptionsEdition};
/// let o = OptionsEdition { erreur: Some(OptionErreur::RollbackOnError), ..OptionsEdition::default() };
/// assert!(o.operation_defaut.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OptionsEdition {
    /// `default-operation` (`merge`, `replace`, `none`).
    pub operation_defaut: Option<OperationParDefaut>,
    /// `test-option` ; exige `:validate`.
    pub test: Option<OptionTest>,
    /// `error-option` ; `RollbackOnError` exige `:rollback-on-error`.
    pub erreur: Option<OptionErreur>,
}

/// Observateur des échanges, pour prouver ce qui est réellement envoyé (apport « signature » n°1).
///
/// Chaque message est passé **avant découpage / après recomposition**, octet pour octet : ce que
/// `ClientNetconf` confie au transport (`envoye`) et ce que le transport lui rend (`recu`), `<hello>`
/// compris. Ce sont les **octets bruts** : ils contiennent toute la configuration échangée. C'est à
/// l'observateur de décider quoi garder ; `nos-connect` ne journalise lui-même **jamais** le
/// contenu d'un message (ni `tracing`, ni erreur). Les méthodes sont appelées dans l'ordre des échanges, depuis la tâche qui parle à
/// l'équipement ; elles ne doivent ni bloquer ni échouer.
///
/// ```
/// use std::sync::Mutex;
/// use nos_connect::netconf_client::ObservateurEchanges;
///
/// #[derive(Default)]
/// struct Journal { envoyes: Mutex<Vec<Vec<u8>>> }
/// impl ObservateurEchanges for Journal {
///     fn envoye(&self, message: &[u8]) {
///         if let Ok(mut v) = self.envoyes.lock() { v.push(message.to_vec()); }
///     }
///     fn recu(&self, _message: &[u8]) {}
/// }
/// ```
pub trait ObservateurEchanges: Send + Sync {
    /// Message complet envoyé à l'équipement (sans découpage).
    fn envoye(&self, message: &[u8]);
    /// Message complet reçu de l'équipement (sans découpage).
    fn recu(&self, message: &[u8]);
}

/// Client d'une session NETCONF ouverte.
///
/// # Messages
///
/// Chaque opération envoie `<rpc message-id="N" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">`
/// suivi du corps ci-dessous, sans espace blanc ni déclaration XML, puis `</rpc>`. `N` est un
/// entier décimal **croissant à partir de 1**, sans réutilisation sur la session.
///
/// | Méthode | Corps |
/// |---|---|
/// | `get_config` | `<get-config><source><DS/></source>[FILTRE]</get-config>` |
/// | `get` | `<get>[FILTRE]</get>` |
/// | `edit_config` | `<edit-config><target><DS/></target>[<default-operation>…][<test-option>…][<error-option>…]<config>` + octets de `config` + `</config></edit-config>` |
/// | `lock` / `unlock` | `<lock><target><DS/></target></lock>` / `<unlock>…</unlock>` |
/// | `commit` | `<commit/>` |
/// | `discard_changes` | `<discard-changes/>` |
/// | `validate` | `<validate><source><DS/></source></validate>` |
/// | `copy_config` | `<copy-config><target><DS/></target><source><DS/></source></copy-config>` |
/// | `delete_config` | `<delete-config><target><DS/></target></delete-config>` |
/// | `close_session` | `<close-session/>` |
/// | `kill_session` | `<kill-session><session-id>ID</session-id></kill-session>` |
/// | `get_schema` | `<get-schema xmlns="urn:ietf:params:xml:ns:yang:ietf-netconf-monitoring"><identifier>…</identifier>[<version>…</version>]<format>…</format></get-schema>` |
///
/// Toute valeur interpolée dans une requête (identifiant, version et format de `get_schema`,
/// expression XPath, identifiant de session) est **échappée** : `&`, `<`, `>` dans le texte, et
/// `&`, `<`, `"` dans les attributs (guillemets doubles). Aucune valeur de l'appelant n'est
/// insérée sans échappement, sauf `config` et le contenu d'un filtre de sous-arbre, qui sont du
/// XML copié tel quel.
///
/// `DS` vaut `running`, `candidate` ou `startup`. `FILTRE` vaut `<filter type="subtree">` + octets
/// puis `</filter>`, ou `<filter type="xpath" select="…"/>` (attribut échappé). Le contenu de `config`
/// et du filtre est copié **tel quel** : le client ne le relit pas, ne le reformate pas.
///
/// # Réponses
///
/// - La réponse doit être un `<rpc-reply>` dont le `message-id` est celui de la requête, sinon
///   `ReponseInattendue` et la session devient inutilisable.
/// - `<ok/>` : succès. `<data>` : `get_config` et `get` rendent les octets de **l'intérieur** de
///   `<data>` (voir « Octets rendus par `get_config` et `get` »).
/// - Une réponse sans `message-id` ou au `message-id` différent : `ReponseInattendue` ; si elle
///   porte une `<rpc-error>`, l'erreur est gardée dans `ReponseInattendue.erreurs`.
/// - Au moins une `<rpc-error>` de sévérité `error` (réponse au bon `message-id`) :
///   `Rpc { equipement, erreurs }` avec **toutes**
///   les `<rpc-error>` de la réponse, dans l'ordre. Des `<rpc-error>` toutes `warning` : succès, et
///   les avertissements sont lisibles par [`ClientNetconf::derniers_avertissements`] jusqu'à
///   l'opération suivante.
/// - Toute erreur rendue par une méthode est enveloppée dans `ErreurConnexion::Operation` (nom de
///   l'équipement et de l'opération) ; `ErreurConnexion::cause` rend l'erreur de fond.
///
/// # Octets rendus par `get_config` et `get`
///
/// Ils forment un **fragment autonome**, valide pour `nos_data::codec_xml::decoder_xml` : ce sont
/// les éléments enfants de `<data>`, dans leur ordre, chacun copié tel que reçu, mais
/// **chaque élément de premier niveau reçoit en plus les déclarations d'espaces de noms
/// (`xmlns` et `xmlns:préfixe`) héritées de `<rpc-reply>` et de `<data>`** qu'il n'a pas déjà
/// (sa propre déclaration l'emporte). Rien d'autre n'est modifié (ordre des attributs, blancs,
/// contenu). Exemple : pour
///
/// ```text
/// <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="3">
///   <data xmlns:ex="urn:example:conf"><ex:conf><ex:nom>a</ex:nom></ex:conf></data>
/// </rpc-reply>
/// ```
///
/// le résultat est `<ex:conf xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" xmlns:ex="urn:example:conf"><ex:nom>a</ex:nom></ex:conf>`.
/// (L'espace de noms NETCONF par défaut hérité est recopié aussi ; `decoder_xml` accepte
/// l'enveloppe `<data>` mais n'exige pas qu'on la rende.) Les espaces blancs entre les éléments de
/// premier niveau sont supprimés. Un `<data/>` vide donne un fragment vide.
///
/// # Annulation
///
/// Si le futur d'une opération est **abandonné** (par exemple par un `tokio::time::timeout`
/// extérieur ou un `select!`) après l'envoi de la requête et avant la fin de la lecture de la
/// réponse, la session devient **inutilisable** : la réponse tardive désynchroniserait les
/// `message-id`. Toute opération suivante rend `SessionFermee` sans rien envoyer
/// (`est_utilisable()` vaut `false`). Un futur abandonné **avant** l'envoi ne change rien. Cas
/// de test : lancer `get_config` contre un simulateur qui ne répond pas, abandonner le futur au
/// bout de 100 ms, puis appeler `get_config` : `SessionFermee`, et le simulateur n'a reçu qu'une
/// requête.
///
/// # Contrôle des capacités (avant tout envoi)
///
/// Sinon `CapaciteAbsente { capacite }` et **rien n'est envoyé** (le `message-id` n'est pas
/// consommé) :
///
/// - `candidate` : `lock`, `unlock`, `get_config`, `edit_config` sur `Candidate`, `commit`,
///   `discard_changes`, `validate(Candidate)` exigent `:candidate` ;
/// - `startup` : toute opération sur `Startup` exige `:startup` ;
/// - `writable-running` : `edit_config` sur `Running` exige `:writable-running` ;
/// - `validate` : `validate` exige `:validate`, ainsi que `OptionsEdition::test` ;
/// - `rollback-on-error` : `OptionErreur::RollbackOnError` ;
/// - `xpath` : `Filtre::XPath` ;
/// - `ietf-netconf-monitoring` : `get_schema` ;
/// - `Intended` et `Operational` ne sont pas des cibles NETCONF 1.x : `CapaciteAbsente
///   { capacite: "datastore <identité>" }`.
///
/// Refus locaux (`OperationRefusee`, rien d'envoyé) : `delete_config` sur `running` ou sur un
/// datastore qui n'est pas une cible NETCONF 1.x (RFC 6241 §7.4) ; `copy_config` dont la source et
/// la cible sont le même datastore (RFC 6241 §7.3). Les capacités exigées par ces deux
/// opérations sont celles du tableau ci-dessus appliquées à la cible (et à la source pour
/// `copy_config`) ; `copy_config` vers `Running` exige `:writable-running`. `rpc_brut` permet
/// d'atteindre le refus du serveur lui-même.
///
/// # Délais et session inutilisable
///
/// `DelaisTransport::reponse` est un délai d'**inactivité** (voir `TransportNetconf::recevoir`) ;
/// au-delà, `DelaiDepasse { operation }` avec le nom de l'opération NETCONF en cours, et la
/// session devient inutilisable (une réponse tardive désynchroniserait les `message-id`).
/// Il en va de même après `TrameInvalide`, `MessageTropGrand`, `ReponseInattendue`, une erreur
/// réseau ou une opération abandonnée (voir « Annulation ») : [`ClientNetconf::est_utilisable`]
/// rend `false`, toute opération rend `SessionFermee` sans rien envoyer, **sauf**
/// [`ClientNetconf::close_session`] (voir sa documentation). Le client **ne réessaie jamais**
/// seul une opération.
///
/// # Journalisation
///
/// Le client n'émet des événements `tracing` que sur le déroulement (opération, `message-id`,
/// durée, nature de l'erreur) ; il ne journalise **jamais** le contenu d'un message, ni un secret.
///
/// # Réglages du profil
///
/// Un client ouvert par `ConnecteurNetconf::pour_profil` porte les `ReglagesEffectifs` calculés à
/// l'ouverture depuis le `<hello>` ([`ClientNetconf::reglages`]) ; sinon `reglages()` rend `None`.
///
/// # Concurrence
///
/// Toutes les opérations prennent `&mut self` : un seul aller-retour à la fois, les réponses
/// arrivent donc dans l'ordre des requêtes (RFC 6241 §4.5). Il n'y a pas de pipeline.
///
/// ```no_run
/// use nos_connect::netconf_client::ClientNetconf;
/// use nos_connect::netconf_transport::{DelaisTransport, TransportNetconf};
/// # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// # let (flux, _autre) = tokio::io::duplex(65536);
/// let transport = TransportNetconf::sur_flux(flux, DelaisTransport::default());
/// let capacites = vec![
///     "urn:ietf:params:netconf:base:1.0".to_owned(),
///     "urn:ietf:params:netconf:base:1.1".to_owned(),
/// ];
/// let mut client = ClientNetconf::ouvrir(transport, &capacites).await?;
/// println!("session {}", client.id_session());
/// let _ = client.get(None).await?;
/// # Ok(()) }
/// ```
pub struct ClientNetconf {
    _prive: (),
}

impl ClientNetconf {
    /// Ouvre la session : envoie le `<hello>` du client **sans attendre** celui du serveur
    /// (RFC 6241 §8.1), lit le `<hello>` du serveur, choisit la version de base, passe aux
    /// morceaux si `base:1.1` est commune.
    ///
    /// # Règles
    ///
    /// - Le `<hello>` du client contient exactement `capacites_client` (dans cet ordre), jamais de
    ///   `<session-id>` ; une liste sans capacité `base:*` donne `HelloInvalide`.
    /// - Le `<hello>` du serveur doit être du XML bien formé sans `<!DOCTYPE`, avec au moins une
    ///   capacité `base:*` et un `<session-id>` entier dans `1..=u32::MAX` ; sinon `HelloInvalide` (ou
    ///   `XmlInvalide`) et la session est fermée **sans** `<close-session>`.
    /// - Version retenue : la plus haute en commun ; aucune → `AucuneVersionCommune`, session
    ///   fermée. Les capacités inconnues sont ignorées.
    /// - Tous les messages de l'échange (les deux `<hello>`) sont aussi vus par l'observateur
    ///   donné à [`ClientNetconf::ouvrir_avec_observateur`].
    /// - Le nom de l'équipement est celui du transport (`TransportNetconf::nom`).
    ///
    /// Erreurs enveloppées dans `Operation { operation: "hello" }`. Délai : `DelaisTransport::reponse`.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_client::ClientNetconf;
    /// # use nos_connect::netconf_transport::*;
    /// # async fn exemple() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// # let (flux, _autre) = tokio::io::duplex(65536);
    /// let t = TransportNetconf::sur_flux(flux, DelaisTransport::default());
    /// let client = ClientNetconf::ouvrir(t, &["urn:ietf:params:netconf:base:1.0".to_owned()]).await?;
    /// assert!(!client.capacites().base_1_1);
    /// # Ok(()) }
    /// ```
    pub async fn ouvrir<F>(
        _transport: TransportNetconf<F>,
        _capacites_client: &[String],
    ) -> Result<ClientNetconf, ErreurConnexion>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        unimplemented!()
    }

    /// Comme [`ClientNetconf::ouvrir`], avec un observateur qui voit aussi les deux `<hello>`.
    /// C'est ce que fait `ConnecteurNetconf::ouvrir`.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_connect::netconf_client::*;
    /// # use nos_connect::netconf_transport::*;
    /// # async fn exemple(o: Arc<dyn ObservateurEchanges>) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// # let (flux, _autre) = tokio::io::duplex(65536);
    /// let t = TransportNetconf::sur_flux(flux, DelaisTransport::default());
    /// let _c = ClientNetconf::ouvrir_avec_observateur(t, &[CAP_BASE_1_0.to_owned()], Some(o)).await?;
    /// # Ok(()) }
    /// ```
    pub async fn ouvrir_avec_observateur<F>(
        _transport: TransportNetconf<F>,
        _capacites_client: &[String],
        _observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<ClientNetconf, ErreurConnexion>
    where
        F: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        unimplemented!()
    }

    /// Branche un observateur pour les messages suivants (remplace le précédent).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_connect::netconf_client::*;
    /// # fn exemple(c: ClientNetconf, o: Arc<dyn ObservateurEchanges>) {
    /// let _c = c.avec_observateur(o);
    /// # }
    /// ```
    pub fn avec_observateur(self, _observateur: Arc<dyn ObservateurEchanges>) -> ClientNetconf {
        unimplemented!()
    }

    /// Donne à l'équipement un nom pour les erreurs (par défaut le nom du transport).
    ///
    /// ```no_run
    /// # fn exemple(c: nos_connect::netconf_client::ClientNetconf) {
    /// let _c = c.avec_nom("pe1");
    /// # }
    /// ```
    pub fn avec_nom(self, _nom: &str) -> ClientNetconf {
        unimplemented!()
    }

    /// Capacités annoncées par l'équipement.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_client::ClientNetconf) -> bool {
    /// c.capacites().candidate
    /// # }
    /// ```
    pub fn capacites(&self) -> &Capacites {
        unimplemented!()
    }

    /// Réglages du profil calculés à l'ouverture (`ProfilEquipement::reglages_effectifs` sur les
    /// capacités du `<hello>`), si le client vient de `ConnecteurNetconf::pour_profil` ou de
    /// [`ClientNetconf::avec_reglages`] ; `None` sinon.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_client::ClientNetconf) -> bool {
    /// c.reglages().is_some()
    /// # }
    /// ```
    pub fn reglages(&self) -> Option<&ReglagesEffectifs> {
        unimplemented!()
    }

    /// Attache des réglages à un client ouvert à la main (tests).
    ///
    /// ```no_run
    /// # fn exemple(c: nos_connect::netconf_client::ClientNetconf, r: nos_connect::profil::ReglagesEffectifs) {
    /// let _c = c.avec_reglages(r);
    /// # }
    /// ```
    pub fn avec_reglages(self, _reglages: ReglagesEffectifs) -> ClientNetconf {
        unimplemented!()
    }

    /// `session-id` donné par l'équipement dans son `<hello>`.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_client::ClientNetconf) -> u32 {
    /// c.id_session()
    /// # }
    /// ```
    pub fn id_session(&self) -> u32 {
        unimplemented!()
    }

    /// `true` tant que la session peut servir (voir « Délais et session inutilisable »).
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_client::ClientNetconf) -> bool {
    /// c.est_utilisable()
    /// # }
    /// ```
    pub fn est_utilisable(&self) -> bool {
        unimplemented!()
    }

    /// Avertissements (`<rpc-error>` de sévérité `warning`) de la **dernière** opération réussie ;
    /// vidés au début de chaque opération.
    ///
    /// ```no_run
    /// # fn exemple(c: &nos_connect::netconf_client::ClientNetconf) -> usize {
    /// c.derniers_avertissements().len()
    /// # }
    /// ```
    pub fn derniers_avertissements(&self) -> &[ErreurRpc] {
        unimplemented!()
    }

    /// `<get-config>` (RFC 6241 §7.1). Rend l'intérieur de `<data>`.
    ///
    /// ```no_run
    /// # use nos_connect::netconf_client::*;
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut ClientNetconf) -> Result<Vec<u8>, nos_connect::erreurs::ErreurConnexion> {
    /// let filtre = Filtre::SousArbre(b"<conf xmlns=\"urn:ex:conf\"/>".to_vec());
    /// c.get_config(IdDatastore::Running, Some(&filtre)).await
    /// # }
    /// ```
    pub async fn get_config(
        &mut self,
        _source: IdDatastore,
        _filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        unimplemented!()
    }

    /// `<get>` (RFC 6241 §7.7) : configuration et état. Rend l'intérieur de `<data>`.
    ///
    /// ```no_run
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<Vec<u8>, nos_connect::erreurs::ErreurConnexion> {
    /// c.get(None).await
    /// # }
    /// ```
    pub async fn get(&mut self, _filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        unimplemented!()
    }

    /// `<edit-config>` (RFC 6241 §7.2). `config` est le contenu exact de `<config>` (éléments avec
    /// leur espace de noms, attributs `nc:operation` éventuels) : aucun octet n'est modifié.
    ///
    /// Un contenu vide est refusé localement (`XmlInvalide`).
    ///
    /// ```no_run
    /// # use nos_connect::netconf_client::*;
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut ClientNetconf, charge: &[u8]) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.edit_config(IdDatastore::Candidate, charge, &OptionsEdition::default()).await
    /// # }
    /// ```
    pub async fn edit_config(
        &mut self,
        _cible: IdDatastore,
        _config: &[u8],
        _options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<lock>` (RFC 6241 §7.5). Refus par l'équipement (`lock-denied`) : `Rpc` ; le
    /// `session-id` du détenteur est lisible par `ErreurRpc::info_texte("session-id")`.
    ///
    /// ```no_run
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.lock(IdDatastore::Candidate).await
    /// # }
    /// ```
    pub async fn lock(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<unlock>` (RFC 6241 §7.6).
    ///
    /// ```no_run
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.unlock(IdDatastore::Candidate).await
    /// # }
    /// ```
    pub async fn unlock(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<commit/>` (RFC 6241 §8.3.4.1). Sans `confirmed` en J1.
    ///
    /// ```no_run
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.commit().await
    /// # }
    /// ```
    pub async fn commit(&mut self) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<discard-changes/>` (RFC 6241 §8.3.4.2).
    ///
    /// ```no_run
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.discard_changes().await
    /// # }
    /// ```
    pub async fn discard_changes(&mut self) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<validate>` d'un datastore (RFC 6241 §8.6.4.1).
    ///
    /// ```no_run
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.validate(IdDatastore::Candidate).await
    /// # }
    /// ```
    pub async fn validate(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<close-session/>` (RFC 6241 §7.8), puis fermeture du transport. Consomme le client : une
    /// session fermée ne peut plus servir. Une erreur du serveur est rendue mais le transport est
    /// fermé dans tous les cas.
    ///
    /// Sur une session **inutilisable** (voir « Délais et session inutilisable » et
    /// « Annulation »), `close_session` ferme le transport **sans rien envoyer** et rend
    /// `Ok(())` : la fermeture de la session SSH rend les verrous que la session tenait
    /// (RFC 6241 §7.5). M4 s'en sert pour nettoyer après un échec.
    ///
    /// ```no_run
    /// # async fn exemple(c: nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.close_session().await
    /// # }
    /// ```
    pub async fn close_session(self) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<copy-config>` (RFC 6241 §7.3) entre deux datastores. Refus local `OperationRefusee` si
    /// `source` et `cible` sont le même datastore ; `Intended` et `Operational` : `CapaciteAbsente`.
    ///
    /// ```no_run
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.copy_config(IdDatastore::Running, IdDatastore::Startup).await
    /// # }
    /// ```
    pub async fn copy_config(
        &mut self,
        _source: IdDatastore,
        _cible: IdDatastore,
    ) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<delete-config>` (RFC 6241 §7.4). Refus local `OperationRefusee` sur `Running` (la RFC
    /// interdit de le supprimer) et sur `Intended` / `Operational`.
    ///
    /// ```no_run
    /// # use nos_data::arbre::IdDatastore;
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.delete_config(IdDatastore::Startup).await
    /// # }
    /// ```
    pub async fn delete_config(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<kill-session>` d'une autre session (RFC 6241 §7.9).
    ///
    /// ```no_run
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// c.kill_session(42).await
    /// # }
    /// ```
    pub async fn kill_session(&mut self, _id: u32) -> Result<(), ErreurConnexion> {
        unimplemented!()
    }

    /// `<get-schema>` (RFC 6022 §3.1). Rend le texte du module (contenu de `<data>`, entités
    /// décodées).
    ///
    /// `format` vaut généralement `"yang"`. Un identifiant inconnu donne `Rpc` (`invalid-value`) ;
    /// une réponse sans `<data>` donne `XmlInvalide`. Exige `ietf-netconf-monitoring`.
    ///
    /// ```no_run
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<String, nos_connect::erreurs::ErreurConnexion> {
    /// c.get_schema("ex-conf", Some("2024-01-10"), "yang").await
    /// # }
    /// ```
    pub async fn get_schema(
        &mut self,
        _identifiant: &str,
        _version: Option<&str>,
        _format: &str,
    ) -> Result<String, ErreurConnexion> {
        unimplemented!()
    }

    /// Envoie un corps de `<rpc>` quelconque et rend l'intérieur du `<rpc-reply>` (réponse sans
    /// `<rpc-error>` de sévérité `error`). **Tests seulement** : aucun contrôle de capacité, pour
    /// atteindre les refus de l'équipement.
    ///
    /// ```no_run
    /// # async fn exemple(c: &mut nos_connect::netconf_client::ClientNetconf) -> Result<Vec<u8>, nos_connect::erreurs::ErreurConnexion> {
    /// c.rpc_brut(b"<delete-config><target><running/></target></delete-config>").await
    /// # }
    /// ```
    pub async fn rpc_brut(&mut self, _contenu: &[u8]) -> Result<Vec<u8>, ErreurConnexion> {
        unimplemented!()
    }
}

/// Ce que M4 (application d'un plan) et M5 (lecture, écarts) demandent à une session. Implémenté
/// par [`ClientNetconf`] et par les doublures de leurs tests.
///
/// Les futurs sont `Send` (M4 et M5 tournent sous `tokio` multi-fil). Le trait n'a pas besoin
/// d'être utilisable en `dyn` : M4 et M5 sont génériques. Les méthodes reprennent celles de
/// `ClientNetconf` (mêmes contrôles, mêmes erreurs) avec les noms du domaine :
///
/// | Trait | `ClientNetconf` |
/// |---|---|
/// | `lire_config` | `get_config` |
/// | `lire_etat` | `get` |
/// | `obtenir_schema` | `get_schema` |
/// | `editer` | `edit_config` |
/// | `verrouiller` / `deverrouiller` | `lock` / `unlock` |
/// | `valider` | `validate` |
/// | `valider_candidat` | `commit` |
/// | `abandonner` | `discard_changes` |
/// | `fermer` | `close_session` |
///
/// `lire_etat` et `obtenir_schema` s'ajoutent à la liste du brief du WP104 : `lire_bibliotheque`,
/// `lister_schemas` et `CacheSchemas::remplir` (module `schemas`) sont génériques sur ce trait et
/// ont besoin de `<get>` et de `<get-schema>`.
///
/// ```no_run
/// use nos_connect::netconf_client::{OptionsEdition, SessionEquipement};
/// use nos_data::arbre::IdDatastore;
/// # async fn exemple<S: SessionEquipement>(s: &mut S, charge: &[u8]) -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// s.verrouiller(IdDatastore::Candidate).await?;
/// s.editer(IdDatastore::Candidate, charge, &OptionsEdition::default()).await?;
/// s.valider_candidat().await?;
/// s.deverrouiller(IdDatastore::Candidate).await?;
/// # Ok(()) }
/// ```
pub trait SessionEquipement: Send {
    /// Capacités annoncées par l'équipement.
    fn capacites(&self) -> &Capacites;

    /// `false` quand la session est inutilisable (délai, trame invalide, réponse désynchronisée,
    /// opération abandonnée) : toute opération rend alors `SessionFermee` sans rien envoyer,
    /// sauf `fermer`.
    fn est_utilisable(&self) -> bool;

    /// Réglages du profil calculés à l'ouverture depuis le `<hello>` ; `None` si la session n'a
    /// pas été ouverte avec un profil.
    fn reglages(&self) -> Option<&ReglagesEffectifs>;

    /// Avertissements de la dernière opération réussie. Par défaut : aucun.
    fn derniers_avertissements(&self) -> &[ErreurRpc] {
        &[]
    }

    /// `get-config` : intérieur de `<data>`.
    fn lire_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> impl Future<Output = Result<Vec<u8>, ErreurConnexion>> + Send;

    /// `get` : intérieur de `<data>`.
    fn lire_etat(
        &mut self,
        filtre: Option<&Filtre>,
    ) -> impl Future<Output = Result<Vec<u8>, ErreurConnexion>> + Send;

    /// `get-schema` : texte du module.
    fn obtenir_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> impl Future<Output = Result<String, ErreurConnexion>> + Send;

    /// `edit-config` : `config` est copié tel quel dans `<config>`.
    fn editer(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `lock`.
    fn verrouiller(
        &mut self,
        cible: IdDatastore,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `unlock`.
    fn deverrouiller(
        &mut self,
        cible: IdDatastore,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `validate`.
    fn valider(
        &mut self,
        source: IdDatastore,
    ) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `commit`.
    fn valider_candidat(&mut self) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `discard-changes`.
    fn abandonner(&mut self) -> impl Future<Output = Result<(), ErreurConnexion>> + Send;

    /// `close-session`, puis fermeture du transport. Sur une session inutilisable : ferme le
    /// transport sans rien envoyer et rend `Ok(())` (la fermeture rend les verrous).
    fn fermer(self) -> impl Future<Output = Result<(), ErreurConnexion>> + Send
    where
        Self: Sized;
}

impl SessionEquipement for ClientNetconf {
    fn capacites(&self) -> &Capacites {
        ClientNetconf::capacites(self)
    }

    fn est_utilisable(&self) -> bool {
        ClientNetconf::est_utilisable(self)
    }

    fn reglages(&self) -> Option<&ReglagesEffectifs> {
        ClientNetconf::reglages(self)
    }

    fn derniers_avertissements(&self) -> &[ErreurRpc] {
        ClientNetconf::derniers_avertissements(self)
    }

    async fn lire_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        self.get_config(source, filtre).await
    }

    async fn lire_etat(&mut self, filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        self.get(filtre).await
    }

    async fn obtenir_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ErreurConnexion> {
        self.get_schema(identifiant, version, format).await
    }

    async fn editer(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        self.edit_config(cible, config, options).await
    }

    async fn verrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.lock(cible).await
    }

    async fn deverrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.unlock(cible).await
    }

    async fn valider(&mut self, source: IdDatastore) -> Result<(), ErreurConnexion> {
        self.validate(source).await
    }

    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        self.commit().await
    }

    async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
        self.discard_changes().await
    }

    async fn fermer(self) -> Result<(), ErreurConnexion> {
        self.close_session().await
    }
}

/// Ouvre des sessions vers un équipement. M4 et M5 reçoivent un `Connecteur` et n'ouvrent une
/// session que s'ils ont quelque chose à lire ou à envoyer (un plan vide ou périmé n'ouvre aucune
/// connexion).
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::netconf_client::{Connecteur, ObservateurEchanges, SessionEquipement};
/// use nos_connect::netconf_transport::CibleSsh;
/// # async fn exemple<C: Connecteur>(c: &C, cible: &CibleSsh, o: Arc<dyn ObservateurEchanges>)
/// #     -> Result<(), nos_connect::erreurs::ErreurConnexion> {
/// let session = c.ouvrir(cible, Some(o)).await?;
/// session.fermer().await
/// # }
/// ```
pub trait Connecteur: Send + Sync {
    /// Type de session rendu.
    type Session: SessionEquipement;

    /// Ouvre une session (connexion, vérification de la clé d'hôte, authentification, `<hello>`).
    /// L'observateur, s'il y en a un, voit tous les messages dès le `<hello>`.
    fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> impl Future<Output = Result<Self::Session, ErreurConnexion>> + Send;
}

/// Connecteur réel : SSH (`russh`) puis `<hello>`.
///
/// Un connecteur par profil : `pour_profil` retient les délais du profil et le profil lui-même ;
/// à chaque ouverture, les `ReglagesEffectifs` sont calculés depuis le `<hello>` (un profil
/// incompatible donne `ProfilIncompatible` et la session est fermée) et exposés par
/// `SessionEquipement::reglages`. Sans profil (`nouveau`), `reglages()` rend `None`.
///
/// Les capacités du client sont `base:1.0` et `base:1.1` par défaut. Le nom de l'équipement dans
/// les erreurs est `hote:port` de la cible.
///
/// ```no_run
/// use nos_connect::netconf_client::ConnecteurNetconf;
/// use nos_connect::netconf_transport::DelaisTransport;
/// let _c = ConnecteurNetconf::nouveau().avec_delais(DelaisTransport::default());
/// ```
#[derive(Debug, Clone)]
pub struct ConnecteurNetconf {
    _capacites_client: Vec<String>,
    _delais: DelaisTransport,
    _profil: Option<ProfilEquipement>,
}

impl ConnecteurNetconf {
    /// Connecteur d'un profil : délais du profil, réglages calculés à chaque ouverture.
    ///
    /// ```no_run
    /// # use nos_connect::{netconf_client::ConnecteurNetconf, profil::ProfilEquipement};
    /// # fn exemple(p: ProfilEquipement) {
    /// let _c = ConnecteurNetconf::pour_profil(p);
    /// # }
    /// ```
    pub fn pour_profil(profil: ProfilEquipement) -> ConnecteurNetconf {
        ConnecteurNetconf {
            _capacites_client: vec![CAP_BASE_1_0.to_owned(), CAP_BASE_1_1.to_owned()],
            _delais: profil.delais,
            _profil: Some(profil),
        }
    }

    /// Connecteur avec `base:1.0`, `base:1.1` et les délais par défaut.
    ///
    /// ```
    /// use nos_connect::netconf_client::ConnecteurNetconf;
    /// let _c = ConnecteurNetconf::nouveau();
    /// ```
    pub fn nouveau() -> ConnecteurNetconf {
        ConnecteurNetconf {
            _capacites_client: vec![CAP_BASE_1_0.to_owned(), CAP_BASE_1_1.to_owned()],
            _delais: DelaisTransport::default(),
            _profil: None,
        }
    }

    /// Règle les délais (par exemple ceux d'un profil).
    ///
    /// ```
    /// use nos_connect::netconf_client::ConnecteurNetconf;
    /// use nos_connect::netconf_transport::DelaisTransport;
    /// let _c = ConnecteurNetconf::nouveau().avec_delais(DelaisTransport::default());
    /// ```
    pub fn avec_delais(self, delais: DelaisTransport) -> ConnecteurNetconf {
        ConnecteurNetconf {
            _delais: delais,
            ..self
        }
    }

    /// Remplace les capacités annoncées par le client.
    ///
    /// ```
    /// use nos_connect::netconf_client::{ConnecteurNetconf, CAP_BASE_1_0};
    /// let _c = ConnecteurNetconf::nouveau().avec_capacites_client(vec![CAP_BASE_1_0.to_owned()]);
    /// ```
    pub fn avec_capacites_client(self, capacites: Vec<String>) -> ConnecteurNetconf {
        ConnecteurNetconf {
            _capacites_client: capacites,
            ..self
        }
    }
}

impl Connecteur for ConnecteurNetconf {
    type Session = ClientNetconf;

    async fn ouvrir(
        &self,
        _cible: &CibleSsh,
        _observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<ClientNetconf, ErreurConnexion> {
        unimplemented!()
    }
}
