//! Simulateur NETCONF sur SSH : trames, processeur de messages, serveur, journal.
//!
//! Contrat des WP de code (WP015 pour le serveur, WP016 pour les réglages). Tous les corps
//! sont `unimplemented!()` ici. `nos-testkit` ne dépend d'aucune crate produit.
//!
//! Le client de test ([`crate::client_netconf`]) a son propre code de trames : il ne
//! réutilise rien de ce module hormis les types de données, pour que l'un vérifie l'autre.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use thiserror::Error;

use crate::sim_comportements::Comportements;
use crate::sim_store::{Datastore, MagasinSimule, NoeudXml, SchemaLeger};

/// Version de la base NETCONF négociée dans les `<hello>` (RFC 6241 §8.1, RFC 6242 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VersionBase {
    /// NETCONF 1.0 : messages terminés par `]]>]]>`.
    V1_0,
    /// NETCONF 1.1 : messages découpés en blocs (RFC 6242 §4.2).
    V1_1,
}

impl VersionBase {
    /// URN de la capacité de base (`urn:ietf:params:netconf:base:1.0` ou `...:1.1`).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::VersionBase;
    /// assert!(VersionBase::V1_1.urn().ends_with("1.1"));
    /// ```
    pub fn urn(&self) -> &'static str {
        unimplemented!()
    }
}

/// Encode un message avec les trames de la version donnée.
///
/// En 1.0 : le message suivi de `]]>]]>`. En 1.1 : un ou plusieurs blocs `\n#<taille>\n...`
/// puis `\n##\n` (RFC 6242 §4.2).
///
/// ```no_run
/// use nos_testkit::sim_netconf::{encoder_trame, VersionBase};
/// let octets = encoder_trame(VersionBase::V1_0, "<hello/>");
/// assert!(octets.ends_with(b"]]>]]>"));
/// ```
pub fn encoder_trame(_version: VersionBase, _message: &str) -> Vec<u8> {
    unimplemented!()
}

/// Découpe un flux d'octets en messages NETCONF complets.
#[derive(Debug)]
pub struct DecodeurTrames {
    _prive: (),
}

impl DecodeurTrames {
    /// Crée un décodeur pour une version et une taille maximale de message.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{DecodeurTrames, VersionBase};
    /// let _d = DecodeurTrames::nouveau(VersionBase::V1_0, 64 * 1024 * 1024);
    /// ```
    pub fn nouveau(_version: VersionBase, _taille_max: usize) -> DecodeurTrames {
        unimplemented!()
    }

    /// Change de version de trames (après l'échange des `<hello>`, RFC 6242 §4.1).
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{DecodeurTrames, VersionBase};
    /// let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    /// d.passer_en(VersionBase::V1_1);
    /// ```
    pub fn passer_en(&mut self, _version: VersionBase) {
        unimplemented!()
    }

    /// Ajoute des octets reçus et renvoie les messages devenus complets (le reste est gardé).
    ///
    /// # Erreurs
    ///
    /// [`ErreurTrame`] si l'en-tête ou la taille d'un bloc est invalide, si un message
    /// dépasse la taille maximale ou si le texte n'est pas de l'UTF-8.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{DecodeurTrames, VersionBase};
    /// let mut d = DecodeurTrames::nouveau(VersionBase::V1_0, 1024);
    /// let messages = d.pousser(b"<hello/>]]>]]>");
    /// assert_eq!(messages.map(|m| m.len()).ok(), Some(1));
    /// ```
    pub fn pousser(&mut self, _octets: &[u8]) -> Result<Vec<String>, ErreurTrame> {
        unimplemented!()
    }
}

/// Erreur de décodage des trames (RFC 6242 §4).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurTrame {
    /// L'en-tête d'un bloc (`\n#`) est invalide.
    #[error("en-tête de bloc invalide")]
    EnTeteInvalide,
    /// La taille d'un bloc est invalide (zéro, non numérique, hors limites).
    #[error("taille de bloc invalide")]
    TailleBlocInvalide,
    /// Le message dépasse la taille maximale.
    #[error("message trop grand (limite : {limite} octets)")]
    MessageTropGrand {
        /// La limite configurée, en octets.
        limite: usize,
    },
    /// Le message n'est pas de l'UTF-8 valide.
    #[error("message non UTF-8")]
    Utf8Invalide,
}

/// Identifiants acceptés par le simulateur.
///
/// `Debug` masque les secrets (`"***"`).
#[derive(Clone, PartialEq, Eq)]
pub enum Authentification {
    /// Authentification par mot de passe.
    MotDePasse {
        /// Nom d'utilisateur.
        utilisateur: String,
        /// Mot de passe (jamais affiché).
        mot_de_passe: String,
    },
    /// Authentification par clé publique.
    ClesPubliques {
        /// Nom d'utilisateur.
        utilisateur: String,
        /// Clés autorisées, au format `authorized_keys` d'OpenSSH.
        cles_openssh: Vec<String>,
    },
}

impl fmt::Debug for Authentification {
    fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
        unimplemented!()
    }
}

/// Module YANG servi par `<get-schema>` (RFC 6022 §3.1) et listé dans la YANG library.
///
/// Dans les listes calculées (`/netconf-state/schemas`, `/yang-library`, `/modules-state`),
/// chaque module a `conformance-type` = `implement` ; ses `feature` et ses `deviation`
/// sont **vides**. Le format de schéma servi est `yang` seulement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModuleYang {
    /// Nom du module.
    pub nom: String,
    /// Révision (`AAAA-MM-JJ`).
    pub revision: String,
    /// Espace de noms (URI).
    pub espace_noms: String,
    /// Texte YANG du module.
    pub texte: String,
}

/// Clé d'hôte SSH partageable entre plusieurs simulateurs (une flotte n'en génère qu'une).
#[derive(Debug)]
pub struct CleHotePartagee {
    _prive: (),
}

impl CleHotePartagee {
    /// Génère une nouvelle clé d'hôte (Ed25519).
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulateur::CleHote`] si la génération échoue.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::CleHotePartagee;
    /// assert!(CleHotePartagee::generer().is_ok());
    /// ```
    pub fn generer() -> Result<CleHotePartagee, ErreurSimulateur> {
        unimplemented!()
    }

    /// Lit une clé d'hôte au format OpenSSH.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulateur::CleHote`] si le fichier est illisible ou invalide.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::sim_netconf::CleHotePartagee;
    /// assert!(CleHotePartagee::charger(Path::new("cle_hote")).is_ok());
    /// ```
    pub fn charger(_chemin: &Path) -> Result<CleHotePartagee, ErreurSimulateur> {
        unimplemented!()
    }

    /// Empreinte de la clé, au format OpenSSH : `SHA256:<base64 sans =>`.
    ///
    /// ```no_run
    /// # fn f(cle: &nos_testkit::sim_netconf::CleHotePartagee) {
    /// assert!(cle.empreinte().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn empreinte(&self) -> String {
        unimplemented!()
    }
}

/// Origine de la clé d'hôte d'un simulateur.
#[derive(Debug, Clone)]
pub enum CleHote {
    /// Clé lue dans un fichier au format OpenSSH.
    Fichier(PathBuf),
    /// Clé générée au démarrage, propre à ce simulateur.
    Generee,
    /// Clé déjà chargée, partagée (une flotte n'en génère qu'une pour tous ses équipements).
    Partagee(Arc<CleHotePartagee>),
}

/// Configuration d'un simulateur NETCONF.
///
/// Pas de `PartialEq` : la clé d'hôte partagée est opaque.
#[derive(Debug, Clone)]
pub struct ConfigSimulateur {
    /// Nom du simulateur (utilisé dans les journaux et les flottes).
    pub nom: String,
    /// Adresse d'écoute (port 0 : choisi par le système).
    pub ecoute: SocketAddr,
    /// Identifiants acceptés.
    pub authentification: Authentification,
    /// Origine de la clé d'hôte.
    pub cle_hote: CleHote,
    /// Versions de base annoncées dans le `<hello>`.
    pub versions_base: Vec<VersionBase>,
    /// Annonce et gère `:candidate`.
    pub avec_candidate: bool,
    /// Annonce `:writable-running` (`running` modifiable).
    pub running_modifiable: bool,
    /// Capacités annoncées en plus des capacités de base.
    pub capacites_supplementaires: Vec<String>,
    /// Schéma léger du magasin.
    pub schema: SchemaLeger,
    /// Configuration initiale : élément `<data>`, partagée par `Arc` (copiée à la première
    /// modification d'un datastore seulement).
    pub config_initiale: Option<Arc<NoeudXml>>,
    /// Réglages de latence, de pannes et de particularités.
    pub comportements: Comportements,
    /// Garde un journal des messages.
    pub journaliser: bool,
    /// Délai maximal pour recevoir le `<hello>` du client.
    pub delai_hello: Duration,
    /// Taille maximale d'un message, en octets.
    pub taille_max_message: usize,
    /// Modules YANG servis par `<get-schema>` et la YANG library.
    pub modules: Vec<ModuleYang>,
}

impl ConfigSimulateur {
    /// Crée une configuration avec les valeurs par défaut.
    ///
    /// Valeurs : écoute `127.0.0.1:0`, clé d'hôte `Generee`, les deux versions de base,
    /// `candidate` et `running` modifiables, journal actif, `delai_hello` de 30 s, 64 Mio,
    /// aucun module, aucune capacité supplémentaire, comportements neutres.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur};
    /// let utilisateur = std::env::var("NOS_SIM_UTILISATEUR").unwrap_or_default();
    /// let mot_de_passe = std::env::var("NOS_SIM_MOT_DE_PASSE").unwrap_or_default();
    /// let config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::MotDePasse { utilisateur, mot_de_passe },
    /// );
    /// assert!(config.journaliser);
    /// ```
    pub fn nouvelle(_nom: &str, _authentification: Authentification) -> ConfigSimulateur {
        unimplemented!()
    }
}

/// Erreur de lecture d'un `<hello>` du client.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurHello {
    /// Le message n'est pas un `<hello>` bien formé.
    #[error("<hello> invalide")]
    XmlInvalide,
    /// Aucune version de base en commun avec le serveur.
    #[error("aucune version de base commune")]
    SansVersionCommune,
    /// Le client a envoyé un `<session-id>` (réservé au serveur, RFC 6241 §8.1).
    #[error("<session-id> interdit dans le <hello> du client")]
    SessionIdPresent,
}

/// Réponse du processeur à un message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReponseProcesseur {
    /// Message à renvoyer (`None` : aucune réponse).
    pub xml: Option<String>,
    /// Fermer la session après l'envoi (`<close-session>`).
    pub fermer: bool,
    /// Session à fermer de force (`<kill-session>`), s'il y en a une.
    pub tuer_session: Option<u32>,
}

/// Processeur de messages NETCONF : transforme un `<rpc>` en `<rpc-reply>`, sans réseau.
///
/// Il sert au simulateur SSH et aux mesures de traitement (`bench`).
#[derive(Debug)]
pub struct ProcesseurNetconf {
    _prive: (),
}

impl ProcesseurNetconf {
    /// Crée un processeur au-dessus d'un magasin partagé et d'une configuration.
    ///
    /// Le processeur lit dans `config` : `versions_base`, `capacites_supplementaires`,
    /// `running_modifiable`, `modules` et, dans `comportements.particularites`,
    /// `prefixe_reponse` et `attributs_reponse`. Il **n'applique pas** lui-même
    /// `Particularites::appliquer` : `Simulateur::demarrer` l'a déjà fait, et un test qui
    /// construit le processeur seul passe une configuration déjà ajustée. `nom`, `ecoute`,
    /// `authentification` et `cle_hote` sont ignorés.
    ///
    /// Capacités annoncées dans `hello_serveur` :
    /// - une capacité de base par version de `versions_base` ;
    /// - `urn:ietf:params:netconf:capability:candidate:1.0` si le magasin possède
    ///   `candidate` (`MagasinSimule::possede_candidate`), et `...:validate`/`confirmed-commit`
    ///   jamais ;
    /// - `urn:ietf:params:netconf:capability:writable-running:1.0` si `running_modifiable` ;
    /// - la capacité `ietf-netconf-monitoring` (RFC 6022 §2) **dès que `modules` est non
    ///   vide** ;
    /// - puis `capacites_supplementaires`, dans l'ordre.
    ///
    /// ```no_run
    /// use std::sync::{Arc, Mutex};
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, ProcesseurNetconf};
    /// use nos_testkit::sim_store::{MagasinSimule, SchemaLeger};
    /// let config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::ClesPubliques { utilisateur: "u".into(), cles_openssh: vec![] },
    /// );
    /// let Ok(m) = MagasinSimule::nouveau(SchemaLeger::vide(), None, true) else { return };
    /// let magasin = Arc::new(Mutex::new(m));
    /// let _p = ProcesseurNetconf::nouveau(magasin, &config);
    /// ```
    pub fn nouveau(
        _magasin: Arc<Mutex<MagasinSimule>>,
        _config: &ConfigSimulateur,
    ) -> ProcesseurNetconf {
        unimplemented!()
    }

    /// Texte du `<hello>` du serveur pour une session (RFC 6241 §8.1).
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::ProcesseurNetconf) {
    /// assert!(p.hello_serveur(1).contains("session-id"));
    /// # }
    /// ```
    pub fn hello_serveur(&self, _session_id: u32) -> String {
        unimplemented!()
    }

    /// Lit le `<hello>` du client et renvoie la version de base à utiliser.
    ///
    /// La version est la plus haute annoncée par les deux côtés (RFC 6242 §4.1) ; les
    /// versions du serveur sont celles de `versions_base`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurHello`] : XML invalide, aucune version commune, `<session-id>` présent.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::ProcesseurNetconf) {
    /// assert!(p.traiter_hello_client("<hello/>").is_err());
    /// # }
    /// ```
    pub fn traiter_hello_client(&self, _xml: &str) -> Result<VersionBase, ErreurHello> {
        unimplemented!()
    }

    /// Traite un message d'une session établie.
    ///
    /// Gère les opérations de RFC 6241 §7.1 à §7.9 (`get-config`, `edit-config`,
    /// `copy-config`, `delete-config`, `lock`, `unlock`, `get`, `close-session`,
    /// `kill-session`) et `commit`, `discard-changes` (§8.3).
    ///
    /// Les attributs du `<rpc>` sont renvoyés dans le `<rpc-reply>` (§4.2) ; un `message-id`
    /// absent donne `missing-attribute` (§4.1), un message illisible `malformed-message`.
    /// `prefixe_reponse` et `attributs_reponse` des particularités s'appliquent à chaque
    /// `<rpc-reply>`.
    ///
    /// Supervision et schémas (seulement si `modules` est non vide ; sinon ces opérations
    /// et ces données sont absentes et donnent `operation-not-supported` / un `<data/>`
    /// sans ces sous-arbres) :
    /// - `<get-schema>` (RFC 6022 §3.1, format `yang`) renvoie le texte du module ; module
    ///   inconnu ou format autre que `yang` → `invalid-value` ; `version` omise alors que
    ///   le module existe en plusieurs révisions → `operation-failed` avec
    ///   `error-app-tag` = `data-not-unique` ;
    /// - `<get>` renvoie en plus `/netconf-state/schemas` (RFC 6022 §2), `/yang-library`
    ///   (RFC 8525 §3) et `/modules-state` (RFC 7895 §2), calculés depuis `modules`.
    ///
    /// ```no_run
    /// # fn f(p: &nos_testkit::sim_netconf::ProcesseurNetconf) {
    /// let r = p.traiter(1, "<rpc message-id=\"1\"><get/></rpc>");
    /// assert!(r.xml.is_some());
    /// # }
    /// ```
    pub fn traiter(&self, _session_id: u32, _message: &str) -> ReponseProcesseur {
        unimplemented!()
    }
}

/// Point d'entrée du serveur SSH + NETCONF.
#[derive(Debug)]
pub struct Simulateur;

impl Simulateur {
    /// Démarre un simulateur : serveur SSH (`russh`) avec le sous-système `netconf`.
    ///
    /// Applique d'abord `config.comportements.particularites` à la configuration
    /// (`Particularites::appliquer`). Sortie : la poignée qui permet de l'interroger et de
    /// l'arrêter.
    ///
    /// # Erreurs
    ///
    /// [`ErreurSimulateur`] : écoute impossible, clé d'hôte illisible, configuration
    /// incohérente (par exemple `config_initiale` dont la racine n'est pas `<data>`),
    /// erreur interne.
    ///
    /// ```no_run
    /// use nos_testkit::sim_netconf::{Authentification, ConfigSimulateur, Simulateur};
    /// # async fn f() -> Result<(), Box<dyn std::error::Error>> {
    /// let utilisateur = std::env::var("NOS_SIM_UTILISATEUR")?;
    /// let mot_de_passe = std::env::var("NOS_SIM_MOT_DE_PASSE")?;
    /// let config = ConfigSimulateur::nouvelle(
    ///     "sim-00001",
    ///     Authentification::MotDePasse { utilisateur, mot_de_passe },
    /// );
    /// let sim = Simulateur::demarrer(config).await?;
    /// println!("écoute sur {}", sim.adresse());
    /// sim.arreter().await;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn demarrer(
        _config: ConfigSimulateur,
    ) -> Result<PoigneeSimulateur, ErreurSimulateur> {
        unimplemented!()
    }
}

/// Poignée d'un simulateur démarré.
#[derive(Debug)]
pub struct PoigneeSimulateur {
    _prive: (),
}

impl PoigneeSimulateur {
    /// Nom du simulateur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _nom = sim.nom();
    /// # }
    /// ```
    pub fn nom(&self) -> &str {
        unimplemented!()
    }

    /// Adresse réelle d'écoute (le port choisi si la configuration demandait le port 0).
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _adresse = sim.adresse();
    /// # }
    /// ```
    pub fn adresse(&self) -> SocketAddr {
        unimplemented!()
    }

    /// Empreinte de la clé d'hôte, au format OpenSSH : `SHA256:<base64 sans =>`.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// assert!(sim.empreinte_cle_hote().starts_with("SHA256:"));
    /// # }
    /// ```
    pub fn empreinte_cle_hote(&self) -> String {
        unimplemented!()
    }

    /// Capacités annoncées dans le `<hello>` du serveur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _capacites = sim.capacites();
    /// # }
    /// ```
    pub fn capacites(&self) -> Vec<String> {
        unimplemented!()
    }

    /// Copie du contenu d'un datastore : élément `<data>`. Si le datastore est absent
    /// (`candidate` sans `avec_candidate`), un `<data/>` vide.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::Datastore;
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _donnees = sim.config(Datastore::Running);
    /// # }
    /// ```
    pub fn config(&self, _ds: Datastore) -> NoeudXml {
        unimplemented!()
    }

    /// Remplace le contenu d'un datastore sans passer par une session ; `config` est un
    /// élément `<data>`. Sans effet si le datastore est absent ou si la racine n'est pas
    /// `<data>`.
    ///
    /// ```no_run
    /// use nos_testkit::sim_store::{Datastore, NoeudXml};
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.remplacer_config(Datastore::Running, NoeudXml::element(None, "data"));
    /// # }
    /// ```
    pub fn remplacer_config(&self, _ds: Datastore, _config: NoeudXml) {
        unimplemented!()
    }

    /// Messages journalisés depuis le démarrage (ou le dernier `vider_journal`).
    ///
    /// **Sens du point de vue de l'équipement** : `Sens::Recu` = reçu par le simulateur.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _messages = sim.journal();
    /// # }
    /// ```
    pub fn journal(&self) -> Vec<MessageJournal> {
        unimplemented!()
    }

    /// Efface le journal.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.vider_journal();
    /// # }
    /// ```
    pub fn vider_journal(&self) {
        unimplemented!()
    }

    /// Nombre de sessions NETCONF ouvertes en ce moment.
    ///
    /// ```no_run
    /// # fn f(sim: &nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// let _n = sim.sessions_ouvertes();
    /// # }
    /// ```
    pub fn sessions_ouvertes(&self) -> usize {
        unimplemented!()
    }

    /// Arrête le simulateur : ferme l'écoute et les sessions.
    ///
    /// ```no_run
    /// # async fn f(sim: nos_testkit::sim_netconf::PoigneeSimulateur) {
    /// sim.arreter().await;
    /// # }
    /// ```
    pub async fn arreter(self) {
        unimplemented!()
    }
}

/// Sens d'un message journalisé, **du point de vue de l'équipement** (le simulateur ou
/// l'cible externe capturé).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Sens {
    /// Message **reçu par l'équipement**.
    Recu,
    /// Message **envoyé par l'équipement**.
    Envoye,
}

/// Message du journal d'échanges.
///
/// **Le sens est celui de l'équipement** : `Sens::Recu` = reçu par l'équipement. Le journal
/// du simulateur (`PoigneeSimulateur::journal`) et celui produit par l'action de scénario
/// `capturer: journal` ont cette même vue, même quand le journal vient du client de test
/// (le moteur inverse alors les sens).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MessageJournal {
    /// Session NETCONF concernée.
    pub session_id: u32,
    /// Sens du message, du point de vue de l'équipement.
    pub sens: Sens,
    /// Instant, en millisecondes depuis le démarrage du journal.
    pub instant_ms: u64,
    /// Texte du message, sans les trames.
    pub xml: String,
    /// Octets reçus ou envoyés tels quels, trames comprises : le journal des octets reçus
    /// sert à comparer exactement ce que l'outil envoie.
    pub octets: Vec<u8>,
}

/// Écrit un journal en YAML : liste de `{session_id, sens, instant_ms, xml, octets}`.
///
/// **Le sens est celui de l'équipement** : `sens` vaut `recu` (reçu par l'équipement) ou
/// `envoye`. `octets` est écrit en hexadécimal minuscule, sans séparateur (deux chiffres par
/// octet ; chaîne vide pour aucun octet), de sorte que
/// `journal_depuis_yaml(&journal_vers_yaml(j)) == Ok(j)` pour tout journal.
///
/// ```no_run
/// use nos_testkit::sim_netconf::journal_vers_yaml;
/// let yaml = journal_vers_yaml(&[]);
/// assert!(!yaml.is_empty());
/// ```
pub fn journal_vers_yaml(_journal: &[MessageJournal]) -> String {
    unimplemented!()
}

/// Lit un journal écrit par [`journal_vers_yaml`].
///
/// La clé `octets` est facultative à la lecture (absente : vide), ce qui permet de lire des
/// journaux écrits à la main ; si elle est présente, elle doit être de l'hexadécimal de
/// longueur paire.
///
/// # Erreurs
///
/// [`ErreurJournal::Yaml`] si le YAML est invalide ou ne respecte pas le format (clé
/// manquante, `sens` inconnu, hexadécimal invalide).
///
/// ```no_run
/// use nos_testkit::sim_netconf::journal_depuis_yaml;
/// assert!(journal_depuis_yaml("[]").is_ok());
/// ```
pub fn journal_depuis_yaml(_texte: &str) -> Result<Vec<MessageJournal>, ErreurJournal> {
    unimplemented!()
}

/// Erreur de lecture d'un journal.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurJournal {
    /// Le YAML est invalide.
    #[error("journal : YAML invalide : {message}")]
    Yaml {
        /// Message de l'analyseur YAML.
        message: String,
    },
}

/// Erreur de démarrage ou de fonctionnement du simulateur.
#[derive(Debug, Error)]
pub enum ErreurSimulateur {
    /// L'adresse d'écoute n'a pas pu être ouverte.
    #[error("écoute impossible sur {adresse} : {source}")]
    Ecoute {
        /// L'adresse demandée.
        adresse: SocketAddr,
        /// L'erreur système.
        source: std::io::Error,
    },
    /// La clé d'hôte n'a pas pu être lue ou générée.
    #[error("clé d'hôte {chemin:?} : {raison}")]
    CleHote {
        /// Le fichier de la clé (`None` : clé générée).
        chemin: Option<PathBuf>,
        /// Pourquoi elle est refusée.
        raison: String,
    },
    /// La configuration est incohérente.
    #[error("configuration invalide : {raison}")]
    Configuration {
        /// Ce qui est incohérent.
        raison: String,
    },
    /// Erreur interne inattendue.
    #[error("erreur interne : {raison}")]
    Interne {
        /// Description de l'erreur.
        raison: String,
    },
}
