//! Erreurs typées de `nos-connect` (définitives pour J1).
//!
//! Toutes les fonctions faillibles du module M6 rendent une [`ErreurConnexion`]. Les messages
//! sont en français, nomment l'équipement quand on le connaît et ne contiennent **jamais** un
//! secret (mot de passe, phrase de passe) : les secrets passent par le type masqué
//! [`crate::netconf_transport::Secret`].
//!
//! Une `<rpc-error>` NETCONF (RFC 6241 §4.3) est conservée champ par champ dans [`ErreurRpc`] ;
//! une réponse qui en contient au moins une de sévérité `error` devient
//! [`ErreurConnexion::Rpc`].
//!
//! Les erreurs rendues par les méthodes de `ClientNetconf` (`netconf_client`) **et par la
//! connexion** (`TransportNetconf::connecter_ssh`, opération `connexion`) sont enveloppées dans
//! [`ErreurConnexion::Operation`], qui ajoute le nom de l'équipement et de l'opération. Les
//! erreurs de profil, de cache, de secret et de décodeur de trames (sans équipement) ne le sont pas.
//! Le code qui veut tester la nature de l'erreur utilise [`ErreurConnexion::cause`], qui rend
//! la variante « de fond » que l'erreur soit enveloppée ou non.
//!
//! # Ajouts de J5 (WP501)
//!
//! Les méthodes de `ClientGnmi` suivent la même règle que `ClientNetconf` : toute erreur est
//! enveloppée dans [`ErreurConnexion::Operation`] (`operation` : `connexion`, `capabilities`, `get`
//! ou `set`) ; on teste la nature avec [`ErreurConnexion::cause`]. Les fonctions pures (analyse de
//! chemins, conversions, décodage de messages) rendent l'erreur **sans** enveloppe. Les erreurs
//! gNMI de l'équipement sont des [`ErreurConnexion::GnmiStatut`] (code gRPC conservé tel quel).
//!
//! ```
//! use nos_connect::erreurs::ErreurConnexion;
//!
//! let e = ErreurConnexion::Operation {
//!     equipement: "pe1".to_owned(),
//!     operation: "get-config".to_owned(),
//!     source: Box::new(ErreurConnexion::SessionFermee),
//! };
//! assert!(matches!(e.cause(), ErreurConnexion::SessionFermee));
//! assert!(e.to_string().contains("pe1"));
//! assert!(e.to_string().contains("get-config"));
//! ```

use std::path::PathBuf;
use std::time::Duration;

use nos_data::erreurs::ErreurDonnees;
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

fn suffixe_attendue(attendue: &Option<String>) -> String {
    match attendue {
        Some(a) => format!(" (attendue : {a})"),
        None => " (aucune empreinte attendue pour cet hôte)".to_owned(),
    }
}

fn suffixe_ligne(ligne: &Option<u32>) -> String {
    match ligne {
        Some(n) => format!(" ligne {n}"),
        None => String::new(),
    }
}

fn suffixe_champ(champ: &Option<String>) -> String {
    match champ {
        Some(c) => format!(" champ « {c} »"),
        None => String::new(),
    }
}

fn suffixe_details(details: &str) -> String {
    if details.is_empty() {
        String::new()
    } else {
        format!(" ({details})")
    }
}

fn suffixe_erreurs(erreurs: &[ErreurRpc]) -> String {
    if erreurs.is_empty() {
        String::new()
    } else {
        format!(
            " ; l'équipement a aussi rendu : {}",
            resume_erreurs_rpc(erreurs)
        )
    }
}

fn resume_erreurs_rpc(erreurs: &[ErreurRpc]) -> String {
    match erreurs.first() {
        Some(premiere) if erreurs.len() == 1 => premiere.to_string(),
        Some(premiere) => format!("{} (et {} autre(s))", premiere, erreurs.len() - 1),
        None => "aucun détail".to_owned(),
    }
}

/// Erreur de connexion, de transport, de protocole NETCONF ou de profil.
///
/// L'énumération n'est volontairement pas `#[non_exhaustive]` : toute variante ajoutée plus tard
/// est une modification de contrat relue par un humain. Elle dérive `Debug, Clone, PartialEq, Eq`
/// (`ErreurYang` et `ErreurDonnees` le sont) ; pour tester la nature d'une erreur enveloppée,
/// utiliser [`ErreurConnexion::cause`].
///
/// ```
/// use nos_connect::erreurs::ErreurConnexion;
///
/// let e = ErreurConnexion::MessageTropGrand { limite: 1_048_576 };
/// assert!(e.to_string().contains("1048576"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurConnexion {
    /// Connexion TCP impossible ou coupée (hôte injoignable, port fermé, connexion réinitialisée).
    #[error("connexion impossible avec {hote} : {message}")]
    Reseau {
        /// Adresse et port (`hote:port`).
        hote: String,
        /// Cause, sans secret.
        message: String,
    },

    /// Échec du protocole SSH autre qu'un refus de clé ou de mot de passe (algorithmes
    /// incompatibles, sous-système `netconf` refusé, canal fermé...).
    #[error("erreur SSH avec {hote} : {message}")]
    Ssh {
        /// Adresse et port (`hote:port`).
        hote: String,
        /// Cause, sans secret.
        message: String,
    },

    /// La clé d'hôte présentée n'est pas celle qu'on attendait (ou n'est pas connue). La
    /// connexion est coupée **avant** toute authentification (RFC 6242 §6).
    #[error(
        "clé d'hôte refusée pour {hote} : reçue {empreinte_recue}{}",
        suffixe_attendue(.empreinte_attendue)
    )]
    CleHoteRefusee {
        /// Adresse et port (`hote:port`).
        hote: String,
        /// Empreinte SHA-256 de la clé reçue, format OpenSSH (`SHA256:<base64 sans =>`).
        empreinte_recue: String,
        /// Empreinte attendue : `Some` pour `VerificationHote::Empreinte` et pour un hôte connu
        /// du fichier avec une autre clé ; `None` quand l'hôte est absent du fichier des hôtes
        /// connus (« clé d'hôte inconnue »).
        empreinte_attendue: Option<String>,
    },

    /// L'équipement a refusé l'authentification.
    #[error("authentification refusée par {hote} pour l'utilisateur {utilisateur}")]
    AuthentificationRefusee {
        /// Adresse et port (`hote:port`).
        hote: String,
        /// Nom d'utilisateur présenté (jamais le secret).
        utilisateur: String,
    },

    /// Une opération n'a pas abouti dans le délai réglé (`DelaisTransport`). `operation` est
    /// **toujours le nom de l'opération NETCONF** en cours (`connexion`, `hello`, `get-config`,
    /// `edit-config`...), jamais « envoi » ou « réception ».
    #[error("délai dépassé pour {operation} après {duree:?}")]
    DelaiDepasse {
        /// Nom de l'opération NETCONF en cours (`connexion`, `hello`, `get-config`...).
        operation: String,
        /// Délai qui était réglé.
        duree: Duration,
    },

    /// Découpage invalide (RFC 6242 §4.2) : taille de morceau nulle, trop longue, caractère
    /// inattendu, flux terminé au milieu d'un message. La session doit être fermée.
    #[error("trame NETCONF invalide : {raison}")]
    TrameInvalide {
        /// Explication précise.
        raison: String,
    },

    /// Un message dépasse la taille maximale réglée (RFC 6242 §4.2 : pas de débordement).
    #[error("message NETCONF trop grand (limite {limite} octets)")]
    MessageTropGrand {
        /// Limite réglée, en octets.
        limite: usize,
    },

    /// `<hello>` du serveur inacceptable (RFC 6241 §8.1) : XML invalide, `session-id` absent ou
    /// invalide, aucune capacité `base`.
    #[error("<hello> invalide : {raison}")]
    HelloInvalide {
        /// Explication précise.
        raison: String,
    },

    /// Les deux pairs n'ont aucune version de base en commun : la session ne continue pas
    /// (RFC 6241 §8.1).
    #[error("aucune version de base NETCONF en commun avec l'équipement")]
    AucuneVersionCommune,

    /// Réponse qui n'est pas du XML bien formé, ou qui n'a pas la forme attendue.
    #[error("XML invalide : {raison}")]
    XmlInvalide {
        /// Explication précise.
        raison: String,
    },

    /// Le `message-id` de la réponse n'est pas celui de la requête (RFC 6241 §4.1, §4.2), est
    /// absent, ou la réponse n'est pas un `<rpc-reply>`. La session est alors inutilisable.
    /// Une réponse sans `message-id` qui porte une `<rpc-error>` (cas du serveur qui ne peut pas
    /// lire le `message-id`) est aussi rendue ainsi, et **garde** l'erreur dans `erreurs`.
    #[error("réponse inattendue : attendu message-id {attendu}, reçu {}{}", .recu.as_deref().unwrap_or("aucun"), suffixe_erreurs(.erreurs))]
    ReponseInattendue {
        /// `message-id` de la requête.
        attendu: String,
        /// `message-id` de la réponse, s'il y en a un.
        recu: Option<String>,
        /// `<rpc-error>` de la réponse (vide s'il n'y en a pas).
        erreurs: Vec<ErreurRpc>,
    },

    /// L'équipement a répondu par au moins une `<rpc-error>` de sévérité `error`.
    #[error("{equipement} : l'équipement a rendu une erreur NETCONF : {}", resume_erreurs_rpc(.erreurs))]
    Rpc {
        /// Nom de l'équipement (le nom donné au client).
        equipement: String,
        /// Toutes les `<rpc-error>` de la réponse, dans l'ordre (avertissements compris).
        erreurs: Vec<ErreurRpc>,
    },

    /// L'opération exige une capacité que l'équipement n'annonce pas ; rien n'a été envoyé.
    #[error("capacité NETCONF absente : {capacite}")]
    CapaciteAbsente {
        /// Nom court de la capacité (`candidate`, `validate`, `writable-running`,
        /// `rollback-on-error`, `xpath`, `ietf-netconf-monitoring`...).
        capacite: String,
    },

    /// Opération refusée localement, sans rien envoyer, parce que la RFC l'interdit
    /// (`delete-config` sur `running`, `copy-config` avec la même source et la même cible).
    #[error("opération refusée : {raison}")]
    OperationRefusee {
        /// Explication précise.
        raison: String,
    },

    /// La session est fermée ou inutilisable (après `close-session`, un délai dépassé, une
    /// trame invalide, une réponse désynchronisée ou une opération abandonnée en cours de route).
    #[error("session NETCONF fermée")]
    SessionFermee,

    /// Profil d'équipement illisible ou incohérent.
    #[error(
        "profil invalide ({chemin_ou_nom}{}{}) : {raison}",
        suffixe_ligne(.ligne),
        suffixe_champ(.champ)
    )]
    ProfilInvalide {
        /// Chemin du fichier, ou nom du profil quand il n'y a pas de fichier.
        chemin_ou_nom: String,
        /// Ligne du fichier YAML, si on la connaît.
        ligne: Option<u32>,
        /// Champ fautif, si on le connaît.
        champ: Option<String>,
        /// Explication précise (valeur reçue et valeurs permises quand cela a un sens).
        raison: String,
    },

    /// Le profil ne convient pas à cet équipement (par exemple cible `candidate` alors que
    /// `:candidate` n'est pas annoncée).
    #[error("profil {profil} incompatible avec l'équipement : {raison}")]
    ProfilIncompatible {
        /// Nom du profil.
        profil: String,
        /// Explication précise.
        raison: String,
    },

    /// Aucun profil du registre ne reconnaît le `<hello>` de l'équipement.
    #[error("aucun profil ne reconnaît cet équipement (profils essayés : {})", .essayes.join(", "))]
    AucunProfilReconnu {
        /// Noms des profils essayés, triés.
        essayes: Vec<String>,
    },

    /// Plusieurs profils reconnaissent le même `<hello>` : on ne choisit pas au hasard.
    #[error("plusieurs profils reconnaissent cet équipement : {}", .candidats.join(", "))]
    ProfilsAmbigus {
        /// Noms des profils qui correspondent, triés.
        candidats: Vec<String>,
    },

    /// Le répertoire de cache des modèles est dans un dépôt git du projet : refusé (propreté
    /// juridique, brief).
    #[error("le cache des modèles ne doit pas être dans le dépôt : {}", .chemin.display())]
    CacheDansLeDepot {
        /// Chemin refusé.
        chemin: PathBuf,
    },

    /// Variable d'environnement d'un secret absente ou vide. Nomme la variable, jamais une
    /// valeur.
    #[error("variable d'environnement absente ou vide : {variable}")]
    SecretAbsent {
        /// Nom de la variable.
        variable: String,
    },

    /// Erreur du contrat de M1 (lecture de la YANG library, texte de module).
    #[error("modèles YANG : {0}")]
    Schema(#[from] ErreurYang),

    /// Erreur du contrat de M2 (capacité `with-defaults`, données).
    #[error("données : {0}")]
    Donnees(#[from] ErreurDonnees),

    /// Erreur d'entrée-sortie sur un fichier (cache des modèles, profil, clé privée).
    #[error("erreur d'entrée-sortie sur {} : {message}", .chemin.display())]
    Io {
        /// Fichier ou répertoire concerné.
        chemin: PathBuf,
        /// Cause, sans secret.
        message: String,
    },

    // ----- Ajouts de J5 (contrat WP501) : gNMI, profils multi-transports, OpenConfig, plugins CLI -----
    /// Statut gRPC d'erreur rendu par l'équipement ou par le canal gRPC (gNMI, spécification 2.5).
    ///
    /// `code` est le code gRPC canonique tel quel (0 à 16, voir [`codes_grpc`]) ; il est **conservé
    /// même s'il est inconnu** (un code hors de 0 à 16 n'est pas rejeté). `message` est le texte libre
    /// de l'équipement, `details` le contexte ajouté par le client (numéro et chemin de l'opération
    /// fautive d'un `Set`, `résultat incertain` après une coupure). Jamais de secret.
    #[error("gNMI : statut gRPC {code} ({}) : {message}{}", nom_code_grpc(*.code), suffixe_details(.details))]
    GnmiStatut {
        /// Code gRPC canonique (`UNAUTHENTICATED` = 16, `NOT_FOUND` = 5, `ABORTED` = 10...).
        code: i32,
        /// Message de l'équipement (ou du canal), nettoyé et borné à 512 caractères
        /// ([`borner_message`]) : un équipement distant n'est pas fiable.
        message: String,
        /// Contexte ajouté par le client ; vide s'il n'y en a pas.
        details: String,
    },

    /// Le profil ne déclare pas cette fonction (OpenConfig), ou l'équipement n'offre pas la
    /// fonctionnalité demandée (par exemple l'encodage `JSON_IETF` absent de `Capabilities`) ; rien
    /// n'a été envoyé.
    #[error("profil {profil} : fonction non prise en charge : {fonction}")]
    FonctionNonSupportee {
        /// Nom du profil.
        profil: String,
        /// Fonction ou fonctionnalité refusée (`interfaces`, `encodage JSON_IETF`...).
        fonction: String,
    },

    /// Erreur rendue par un plugin CLI, ou panique d'un plugin interceptée par le cœur.
    #[error("plugin CLI {plugin} : {message}")]
    ErreurPluginCli {
        /// Nom du plugin.
        plugin: String,
        /// Explication, sans secret.
        message: String,
    },

    /// Certificat TLS du serveur refusé : autorité inconnue, empreinte SHA-256 différente de celle
    /// fixée, certificat expiré ou pas encore valide, nom ne correspondant pas. La connexion est
    /// coupée **avant** toute authentification.
    #[error("certificat TLS refusé : {raison}")]
    CertificatInvalide {
        /// Explication précise (empreinte reçue et attendue, date de fin...), sans secret.
        raison: String,
    },

    /// Le transport demandé n'est pas disponible pour ce profil ou dans cette version
    /// (`netconf`, `gnmi` ou `cli`).
    #[error("transport non pris en charge : {transport}")]
    TransportNonSupporte {
        /// Nom du transport (`netconf`, `gnmi`, `cli`) ou valeur reçue si elle est inconnue.
        transport: String,
    },

    /// Message gNMI (protobuf ou charge JSON) illisible, trop grand ou incohérent. L'arbre local
    /// n'est **jamais** modifié par une réponse refusée.
    #[error("réponse gNMI invalide : {raison}")]
    ReponseGnmiInvalide {
        /// Explication précise.
        raison: String,
    },

    /// Chemin gNMI qui n'est pas analysable (texte) ou pas convertible (joker, schéma).
    #[error("chemin gNMI invalide « {chemin} » : {raison}")]
    CheminGnmiInvalide {
        /// Chemin fautif, tel que reçu.
        chemin: String,
        /// Explication précise.
        raison: String,
    },

    /// Un module qu'exige le profil n'est pas annoncé par l'équipement (`Capabilities`).
    #[error("profil {profil} : module requis absent de l'équipement : {module}")]
    ModeleAbsent {
        /// Nom du profil.
        profil: String,
        /// Motif ou nom du module absent.
        module: String,
    },

    /// Intention OpenConfig hors des limites permises (VLAN 4096, MTU 100000...). Rien n'est
    /// construit.
    #[error("intention {fonction} invalide : champ {champ} : {raison}")]
    IntentionInvalide {
        /// Fonction courante (`interfaces`, `vlan`, `bgp`, `routage-statique`).
        fonction: String,
        /// Champ fautif.
        champ: String,
        /// Explication précise (valeur reçue et plage permise).
        raison: String,
    },

    /// Aucun plugin CLI de ce nom n'est enregistré.
    #[error("plugin CLI inconnu : {plugin}")]
    PluginCliInconnu {
        /// Nom demandé.
        plugin: String,
    },

    /// Un plugin CLI de ce nom est déjà enregistré ; l'ancien reste en place.
    #[error("plugin CLI déjà enregistré : {plugin}")]
    PluginCliDoublon {
        /// Nom en double.
        plugin: String,
    },

    /// Réponse à un `Set` inexploitable : nombre de résultats différent du nombre d'opérations,
    /// ordre incohérent, protobuf illisible. La requête **est partie** : l'effet est
    /// [`EffetEcriture::Incertain`].
    #[error("réponse gNMI à un Set inexploitable : {raison}")]
    ReponseSetInvalide {
        /// Explication précise (par exemple « 3 résultats pour 5 opérations »).
        raison: String,
    },

    /// Écriture CLI qui a échoué **puis** a été défaite par le retour arrière du plugin : la
    /// configuration est celle d'avant. `cause` est l'échec d'origine (souvent
    /// `CommandeCliRefusee`). Effet : [`EffetEcriture::Inchange`].
    #[error("plugin CLI {plugin} : écriture annulée par retour arrière : {cause}")]
    ApplicationCliAnnulee {
        /// Nom du plugin.
        plugin: String,
        /// Échec d'origine.
        cause: Box<ErreurConnexion>,
    },

    /// L'équipement CLI a refusé une commande ; les suivantes n'ont pas été envoyées.
    #[error("plugin CLI {plugin} : commande {numero} refusée : {ligne} : {reponse}")]
    CommandeCliRefusee {
        /// Nom du plugin.
        plugin: String,
        /// Rang de la commande dans le plan, à partir de 1.
        numero: usize,
        /// Commande, **après** `masquer_ligne` (valeurs secrètes remplacées par `***`).
        ligne: String,
        /// Réponse de l'équipement : nettoyée ([`borner_message`]), **masquée** par `masquer_ligne`
        /// (une réponse peut répéter la commande) et bornée à 512 caractères.
        reponse: String,
    },

    /// L'équipement est dans un état inconnu : un échec est survenu sans retour arrière possible
    /// (plugin sans `CapacitesRetourArriere`) ou le retour arrière a lui-même échoué. M5 doit
    /// relire l'équipement avant toute autre écriture.
    #[error("{equipement} : état inconnu, resynchronisation nécessaire : {raison}")]
    EquipementDesynchronise {
        /// Nom de l'équipement.
        equipement: String,
        /// Explication précise.
        raison: String,
    },

    /// Contexte ajouté par `ClientNetconf` et par la connexion SSH (opération `connexion`) :
    /// équipement et opération en cours. `source` est l'erreur de fond (jamais une autre
    /// `Operation`).
    #[error("{equipement} : opération {operation} : {source}")]
    Operation {
        /// Nom de l'équipement (le nom donné au client ; `hote:port` par défaut).
        equipement: String,
        /// Nom de l'opération NETCONF (`get-config`, `edit-config`, `lock`, `hello`...).
        operation: String,
        /// Erreur de fond.
        source: Box<ErreurConnexion>,
    },
}

impl ErreurConnexion {
    /// Variante « de fond » : pour [`ErreurConnexion::Operation`], l'erreur enveloppée ; sinon
    /// l'erreur elle-même. Les tests et les appelants (M4, M5) l'utilisent pour tester la nature
    /// d'une erreur sans se soucier de l'enveloppe.
    ///
    /// ```
    /// use nos_connect::erreurs::ErreurConnexion;
    ///
    /// let e = ErreurConnexion::SessionFermee;
    /// assert!(matches!(e.cause(), ErreurConnexion::SessionFermee));
    /// ```
    pub fn cause(&self) -> &ErreurConnexion {
        match self {
            ErreurConnexion::Operation { source, .. } => source.cause(),
            autre => autre,
        }
    }
}

/// Noms d'opération de [`ErreurConnexion::DelaiDepasse`] qui ne modifient rien : seuls ceux-là donnent
/// l'effet `Inchange` ; tout autre nom, connu ou non, donne `Incertain`.
///
/// ```
/// assert!(nos_connect::erreurs::OPERATIONS_SANS_ECRITURE.contains(&"get"));
/// ```
pub const OPERATIONS_SANS_ECRITURE: [&str; 6] = [
    "connexion",
    "hello",
    "capabilities",
    "get",
    "get-config",
    "get-schema",
];

/// Ce que devient la configuration en service quand une **écriture** échoue ou réussit : la décision de
/// M4 (`EffetSurEquipement::pour_echec`) se prend sur ce type, jamais sur un texte.
///
/// ```
/// use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
/// let e = ErreurConnexion::DelaiDepasse { operation: "set".to_owned(), duree: std::time::Duration::from_secs(5) };
/// assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EffetEcriture {
    /// Rien n'a changé : refus avant l'envoi, ou refus définitif d'une transaction atomique.
    Inchange,
    /// Une requête qui modifie a pu partir sans réponse exploitable : l'équipement a pu changer ou non.
    /// L'appelant relit avant toute autre écriture.
    Incertain,
    /// L'équipement a confirmé la modification. Une **erreur** ne rend jamais `Modifie` (M4 le déduit
    /// de l'étape qui échoue, après le point d'effet) ; les **résultats** de succès le rendent
    /// ([`crate::gnmi::SetResultat::effet`]).
    Modifie,
}

impl ErreurConnexion {
    /// Effet sur l'équipement d'une erreur rendue **par une écriture** (gNMI `Set`, CLI), table fixée par
    /// le contrat WP501 (section 3). Pure, sans réseau ; M4 s'en sert pour `EffetSurEquipement`.
    ///
    /// | Erreur (après `cause()`) | Effet |
    /// |---|---|
    /// | `GnmiStatut` de code 3, 5, 6, 7, 9, 10, 11, 12, 16 (refus définitif d'une transaction atomique, `gNMI-spec-3.4.3-MUST-1`) | `Inchange` |
    /// | `GnmiStatut` de tout autre code (1, 2, 4, 8, 13, 14, 15, inconnu) | `Incertain` |
    /// | `DelaiDepasse` dont `operation` est **exactement** `connexion`, `hello`, `capabilities`, `get`, `get-config` ou `get-schema` (lectures et ouverture) | `Inchange` |
    /// | `DelaiDepasse` avec **toute autre** opération (`set`, `cli`, `edit-config`, `commit`, nom inconnu) | `Incertain` (défaut prudent) |
    /// | `ReponseSetInvalide`, `EquipementDesynchronise`, `CommandeCliRefusee` nue | `Incertain` |
    /// | `ApplicationCliAnnulee` | `Inchange` |
    /// | `ErreurPluginCli`, `PluginCliInconnu` (avant tout envoi) | `Inchange` |
    /// | `CertificatInvalide`, `Reseau`, `OperationRefusee`, `FonctionNonSupportee`, `CheminGnmiInvalide`, `ReponseGnmiInvalide`, `SessionFermee` et toute autre variante | `Inchange` |
    ///
    /// **Coupure après l'envoi** : `Reseau` et `SessionFermee` ne décrivent qu'un échec **avant**
    /// l'envoi (`Inchange`). Après l'envoi d'un `Set`, le client ne les rend **jamais** : une coupure,
    /// un délai ou un statut du canal sont rendus en `GnmiStatut` (code 14 `UNAVAILABLE`, 2
    /// `UNKNOWN`, 1, 4, 8, 13, 15 : tous `Incertain` **par le code**, le champ `details` n'est
    /// qu'informatif) ou en `DelaiDepasse { operation: "set" }`. Après l'envoi d'une ligne CLI, le
    /// moteur convertit toute coupure ou tout délai en `EquipementDesynchronise`. Le `Set` ne rend
    /// `ReponseGnmiInvalide` que **avant** l'envoi ; après l'envoi, une réponse illisible est
    /// `ReponseSetInvalide`. Après l'envoi, le moteur CLI ne rend que `EquipementDesynchronise` ou
    /// `ApplicationCliAnnulee`.
    ///
    /// ```
    /// use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
    /// let e = ErreurConnexion::GnmiStatut { code: 3, message: "valeur".to_owned(), details: String::new() };
    /// assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
    /// let e = ErreurConnexion::GnmiStatut { code: 14, message: "coupure".to_owned(), details: String::new() };
    /// assert_eq!(e.effet_ecriture(), EffetEcriture::Incertain);
    /// ```
    pub fn effet_ecriture(&self) -> EffetEcriture {
        match self.cause() {
            ErreurConnexion::GnmiStatut { code, .. } => match code {
                3 | 5 | 6 | 7 | 9 | 10 | 11 | 12 | 16 => EffetEcriture::Inchange,
                _ => EffetEcriture::Incertain,
            },
            ErreurConnexion::DelaiDepasse { operation, .. } => {
                if OPERATIONS_SANS_ECRITURE.contains(&operation.as_str()) {
                    EffetEcriture::Inchange
                } else {
                    EffetEcriture::Incertain
                }
            }
            ErreurConnexion::ReponseSetInvalide { .. }
            | ErreurConnexion::EquipementDesynchronise { .. }
            | ErreurConnexion::CommandeCliRefusee { .. } => EffetEcriture::Incertain,
            _ => EffetEcriture::Inchange,
        }
    }
}

/// Longueur maximale d'un message d'équipement dans une erreur, en caractères.
///
/// ```
/// assert_eq!(nos_connect::erreurs::LONGUEUR_MESSAGE_MAX, 512);
/// ```
pub const LONGUEUR_MESSAGE_MAX: usize = 512;

/// Nettoie et borne un texte venu d'un équipement avant de le mettre dans une erreur ou une trace :
/// caractères de contrôle (dont `\n`, `\r`, ESC) remplacés par une espace, au plus
/// [`LONGUEUR_MESSAGE_MAX`] caractères, `…` ajouté si coupé. Ne panique jamais.
///
/// ```
/// use nos_connect::erreurs::borner_message;
/// assert_eq!(borner_message("a\x1b[31mb\n"), "a [31mb ");
/// assert!(borner_message(&"x".repeat(2000)).chars().count() <= 513);
/// ```
pub fn borner_message(texte: &str) -> String {
    let mut sortie: String = texte
        .chars()
        .take(LONGUEUR_MESSAGE_MAX)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if texte.chars().count() > LONGUEUR_MESSAGE_MAX {
        sortie.push('…');
    }
    sortie
}

/// Codes gRPC canoniques (spécification gNMI 2.5 : toute erreur gNMI est un code gRPC).
///
/// ```
/// use nos_connect::erreurs::codes_grpc;
/// assert_eq!(codes_grpc::UNAUTHENTICATED, 16);
/// assert_eq!(codes_grpc::ABORTED, 10);
/// ```
pub mod codes_grpc {
    /// `OK`.
    pub const OK: i32 = 0;
    /// `CANCELLED`.
    pub const CANCELLED: i32 = 1;
    /// `UNKNOWN`.
    pub const UNKNOWN: i32 = 2;
    /// `INVALID_ARGUMENT`.
    pub const INVALID_ARGUMENT: i32 = 3;
    /// `DEADLINE_EXCEEDED`.
    pub const DEADLINE_EXCEEDED: i32 = 4;
    /// `NOT_FOUND`.
    pub const NOT_FOUND: i32 = 5;
    /// `ALREADY_EXISTS`.
    pub const ALREADY_EXISTS: i32 = 6;
    /// `PERMISSION_DENIED`.
    pub const PERMISSION_DENIED: i32 = 7;
    /// `RESOURCE_EXHAUSTED`.
    pub const RESOURCE_EXHAUSTED: i32 = 8;
    /// `FAILED_PRECONDITION`.
    pub const FAILED_PRECONDITION: i32 = 9;
    /// `ABORTED`.
    pub const ABORTED: i32 = 10;
    /// `OUT_OF_RANGE`.
    pub const OUT_OF_RANGE: i32 = 11;
    /// `UNIMPLEMENTED`.
    pub const UNIMPLEMENTED: i32 = 12;
    /// `INTERNAL`.
    pub const INTERNAL: i32 = 13;
    /// `UNAVAILABLE`.
    pub const UNAVAILABLE: i32 = 14;
    /// `DATA_LOSS`.
    pub const DATA_LOSS: i32 = 15;
    /// `UNAUTHENTICATED`.
    pub const UNAUTHENTICATED: i32 = 16;
}

/// Nom du code gRPC (`NOT_FOUND`...), ou `INCONNU` hors de 0 à 16.
///
/// ```
/// use nos_connect::erreurs::nom_code_grpc;
/// assert_eq!(nom_code_grpc(5), "NOT_FOUND");
/// assert_eq!(nom_code_grpc(99), "INCONNU");
/// ```
pub fn nom_code_grpc(code: i32) -> &'static str {
    match code {
        0 => "OK",
        1 => "CANCELLED",
        2 => "UNKNOWN",
        3 => "INVALID_ARGUMENT",
        4 => "DEADLINE_EXCEEDED",
        5 => "NOT_FOUND",
        6 => "ALREADY_EXISTS",
        7 => "PERMISSION_DENIED",
        8 => "RESOURCE_EXHAUSTED",
        9 => "FAILED_PRECONDITION",
        10 => "ABORTED",
        11 => "OUT_OF_RANGE",
        12 => "UNIMPLEMENTED",
        13 => "INTERNAL",
        14 => "UNAVAILABLE",
        15 => "DATA_LOSS",
        16 => "UNAUTHENTICATED",
        _ => "INCONNU",
    }
}

/// Type d'erreur (`error-type`, RFC 6241 §4.3) : couche où l'erreur est survenue.
///
/// Les noms des variantes sont les mots de la RFC.
///
/// ```
/// use nos_connect::erreurs::TypeErreurRpc;
/// assert_eq!(TypeErreurRpc::depuis_texte("application").comme_texte(), "application");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TypeErreurRpc {
    /// `transport`.
    Transport,
    /// `rpc`.
    Rpc,
    /// `protocol`.
    Protocol,
    /// `application`.
    Application,
    /// Valeur inconnue, gardée telle que reçue.
    Autre(String),
}

impl TypeErreurRpc {
    /// Lit la valeur textuelle de `<error-type>` ; une valeur inconnue donne `Autre`.
    ///
    /// ```
    /// use nos_connect::erreurs::TypeErreurRpc;
    /// assert_eq!(TypeErreurRpc::depuis_texte("rpc"), TypeErreurRpc::Rpc);
    /// assert_eq!(TypeErreurRpc::depuis_texte("x"), TypeErreurRpc::Autre("x".to_owned()));
    /// ```
    pub fn depuis_texte(texte: &str) -> TypeErreurRpc {
        match texte {
            "transport" => TypeErreurRpc::Transport,
            "rpc" => TypeErreurRpc::Rpc,
            "protocol" => TypeErreurRpc::Protocol,
            "application" => TypeErreurRpc::Application,
            autre => TypeErreurRpc::Autre(autre.to_owned()),
        }
    }

    /// Valeur textuelle de `<error-type>` ; réciproque de [`TypeErreurRpc::depuis_texte`].
    ///
    /// ```
    /// use nos_connect::erreurs::TypeErreurRpc;
    /// assert_eq!(TypeErreurRpc::Protocol.comme_texte(), "protocol");
    /// ```
    pub fn comme_texte(&self) -> &str {
        match self {
            TypeErreurRpc::Transport => "transport",
            TypeErreurRpc::Rpc => "rpc",
            TypeErreurRpc::Protocol => "protocol",
            TypeErreurRpc::Application => "application",
            TypeErreurRpc::Autre(texte) => texte,
        }
    }
}

/// Étiquette d'erreur (`error-tag`, RFC 6241 annexe A).
///
/// Les noms des variantes sont les mots de la RFC en `CamelCase` (exception assumée à la règle
/// des noms français : ce sont des jetons de protocole).
///
/// ```
/// use nos_connect::erreurs::EtiquetteRpc;
/// assert_eq!(EtiquetteRpc::depuis_texte("lock-denied"), EtiquetteRpc::LockDenied);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EtiquetteRpc {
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
    /// `partial-operation` (obsolète depuis la RFC 6241, encore rencontrée).
    PartialOperation,
    /// `malformed-message`.
    MalformedMessage,
    /// Valeur inconnue (étiquette propre à un constructeur), gardée telle que reçue.
    Autre(String),
}

impl EtiquetteRpc {
    /// Lit la valeur textuelle de `<error-tag>` ; une valeur inconnue donne `Autre`.
    ///
    /// ```
    /// use nos_connect::erreurs::EtiquetteRpc;
    /// assert_eq!(EtiquetteRpc::depuis_texte("in-use"), EtiquetteRpc::InUse);
    /// ```
    pub fn depuis_texte(texte: &str) -> EtiquetteRpc {
        match texte {
            "in-use" => EtiquetteRpc::InUse,
            "invalid-value" => EtiquetteRpc::InvalidValue,
            "too-big" => EtiquetteRpc::TooBig,
            "missing-attribute" => EtiquetteRpc::MissingAttribute,
            "bad-attribute" => EtiquetteRpc::BadAttribute,
            "unknown-attribute" => EtiquetteRpc::UnknownAttribute,
            "missing-element" => EtiquetteRpc::MissingElement,
            "bad-element" => EtiquetteRpc::BadElement,
            "unknown-element" => EtiquetteRpc::UnknownElement,
            "unknown-namespace" => EtiquetteRpc::UnknownNamespace,
            "access-denied" => EtiquetteRpc::AccessDenied,
            "lock-denied" => EtiquetteRpc::LockDenied,
            "resource-denied" => EtiquetteRpc::ResourceDenied,
            "rollback-failed" => EtiquetteRpc::RollbackFailed,
            "data-exists" => EtiquetteRpc::DataExists,
            "data-missing" => EtiquetteRpc::DataMissing,
            "operation-not-supported" => EtiquetteRpc::OperationNotSupported,
            "operation-failed" => EtiquetteRpc::OperationFailed,
            "partial-operation" => EtiquetteRpc::PartialOperation,
            "malformed-message" => EtiquetteRpc::MalformedMessage,
            autre => EtiquetteRpc::Autre(autre.to_owned()),
        }
    }

    /// Valeur textuelle de `<error-tag>` ; réciproque de [`EtiquetteRpc::depuis_texte`].
    ///
    /// ```
    /// use nos_connect::erreurs::EtiquetteRpc;
    /// assert_eq!(EtiquetteRpc::DataExists.comme_texte(), "data-exists");
    /// ```
    pub fn comme_texte(&self) -> &str {
        match self {
            EtiquetteRpc::InUse => "in-use",
            EtiquetteRpc::InvalidValue => "invalid-value",
            EtiquetteRpc::TooBig => "too-big",
            EtiquetteRpc::MissingAttribute => "missing-attribute",
            EtiquetteRpc::BadAttribute => "bad-attribute",
            EtiquetteRpc::UnknownAttribute => "unknown-attribute",
            EtiquetteRpc::MissingElement => "missing-element",
            EtiquetteRpc::BadElement => "bad-element",
            EtiquetteRpc::UnknownElement => "unknown-element",
            EtiquetteRpc::UnknownNamespace => "unknown-namespace",
            EtiquetteRpc::AccessDenied => "access-denied",
            EtiquetteRpc::LockDenied => "lock-denied",
            EtiquetteRpc::ResourceDenied => "resource-denied",
            EtiquetteRpc::RollbackFailed => "rollback-failed",
            EtiquetteRpc::DataExists => "data-exists",
            EtiquetteRpc::DataMissing => "data-missing",
            EtiquetteRpc::OperationNotSupported => "operation-not-supported",
            EtiquetteRpc::OperationFailed => "operation-failed",
            EtiquetteRpc::PartialOperation => "partial-operation",
            EtiquetteRpc::MalformedMessage => "malformed-message",
            EtiquetteRpc::Autre(texte) => texte,
        }
    }
}

/// Sévérité (`error-severity`, RFC 6241 §4.3).
///
/// ```
/// use nos_connect::erreurs::SeveriteRpc;
/// assert_ne!(SeveriteRpc::Error, SeveriteRpc::Warning);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeveriteRpc {
    /// `error` : l'opération a échoué.
    Error,
    /// `warning` : l'opération a réussi, avec une remarque.
    Warning,
}

/// Un élément enfant d'`<error-info>` (par exemple `<session-id>` pour `lock-denied`,
/// `<bad-element>`, `<bad-namespace>`).
///
/// ```
/// use nos_connect::erreurs::ElementInfo;
/// let e = ElementInfo { nom: "session-id".to_owned(), espace_de_noms: None, contenu: "4".to_owned() };
/// assert_eq!(e.contenu, "4");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementInfo {
    /// Nom local de l'élément.
    pub nom: String,
    /// Espace de noms (URI) de l'élément, s'il est déclaré.
    pub espace_de_noms: Option<String>,
    /// Contenu : le texte décodé quand l'élément n'a que du texte, sinon le XML interne tel que
    /// reçu.
    pub contenu: String,
}

/// Une `<rpc-error>` (RFC 6241 §4.3), tous champs gardés.
///
/// `Display` : `rpc-error type=… tag=… severity=…[ app-tag=…][ chemin=…][ : message]`, sans
/// `error-info` (qui peut être long). `std::error::Error` est implémenté.
///
/// ```
/// use nos_connect::erreurs::{ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc};
///
/// let e = ErreurRpc {
///     type_erreur: TypeErreurRpc::Application,
///     etiquette: EtiquetteRpc::InvalidValue,
///     severite: SeveriteRpc::Error,
///     etiquette_app: None,
///     chemin: Some("/ex:conf/ex:nom".to_owned()),
///     message: Some("valeur refusée".to_owned()),
///     info: Vec::new(),
/// };
/// assert!(e.to_string().contains("invalid-value"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error(
    "rpc-error type={} tag={} severity={}{}{}{}",
    .type_erreur.comme_texte(),
    .etiquette.comme_texte(),
    if matches!(.severite, SeveriteRpc::Warning) { "warning" } else { "error" },
    .etiquette_app.as_ref().map(|a| format!(" app-tag={a}")).unwrap_or_default(),
    .chemin.as_ref().map(|c| format!(" chemin={c}")).unwrap_or_default(),
    .message.as_ref().map(|m| format!(" : {m}")).unwrap_or_default()
)]
pub struct ErreurRpc {
    /// `error-type`.
    pub type_erreur: TypeErreurRpc,
    /// `error-tag`.
    pub etiquette: EtiquetteRpc,
    /// `error-severity`.
    pub severite: SeveriteRpc,
    /// `error-app-tag`, s'il est présent.
    pub etiquette_app: Option<String>,
    /// `error-path`, s'il est présent (expression XPath telle que reçue).
    pub chemin: Option<String>,
    /// `error-message`, s'il est présent.
    pub message: Option<String>,
    /// Enfants d'`error-info`, dans l'ordre (vide s'il n'y a pas d'`error-info`).
    pub info: Vec<ElementInfo>,
}

impl ErreurRpc {
    /// Lit un élément `<rpc-error>` complet (octets d'un seul élément, espaces de noms résolus).
    ///
    /// - Tous les champs de la RFC 6241 §4.3 sont lus ; l'ordre des enfants est indifférent ;
    ///   les champs inconnus sont ignorés (RFC 6241 §8, extensions).
    /// - `error-type`, `error-tag` et `error-severity` sont obligatoires : s'il en manque un,
    ///   `XmlInvalide` nomme le champ.
    /// - Un `error-message` avec `xml:lang` est lu sans tenir compte de la langue.
    ///
    /// ```no_run
    /// use nos_connect::erreurs::ErreurRpc;
    /// # fn main() -> Result<(), nos_connect::erreurs::ErreurConnexion> {
    /// let xml = b"<rpc-error xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\
    ///   <error-type>application</error-type><error-tag>in-use</error-tag>\
    ///   <error-severity>error</error-severity></rpc-error>";
    /// let e = ErreurRpc::depuis_xml(xml)?;
    /// assert!(e.etiquette_app.is_none());
    /// # Ok(()) }
    /// ```
    pub fn depuis_xml(_element: &[u8]) -> Result<ErreurRpc, ErreurConnexion> {
        unimplemented!()
    }

    /// `true` si la sévérité est `warning`.
    ///
    /// ```
    /// # use nos_connect::erreurs::*;
    /// # fn exemple(e: &ErreurRpc) -> bool {
    /// e.est_avertissement()
    /// # }
    /// ```
    pub fn est_avertissement(&self) -> bool {
        self.severite == SeveriteRpc::Warning
    }

    /// Contenu du premier enfant d'`error-info` de ce nom, s'il existe. Sert par exemple à lire
    /// le `session-id` du détenteur d'un verrou refusé (RFC 6241 §7.5).
    ///
    /// ```
    /// # use nos_connect::erreurs::*;
    /// # fn exemple(e: &ErreurRpc) -> Option<&str> {
    /// e.info_texte("session-id")
    /// # }
    /// ```
    pub fn info_texte(&self, nom: &str) -> Option<&str> {
        self.info
            .iter()
            .find(|i| i.nom == nom)
            .map(|i| i.contenu.as_str())
    }
}

// ------------------------------------------------------------------------------------------------
// Ajouts de J7 (contrat WP702) : notifications (RFC 5277) et abonnements (RFC 8639, RFC 8641, gNMI).
// `ErreurConnexion` ci-dessus est inchangée ; deux énumérations nouvelles, à la fin du fichier.
// ------------------------------------------------------------------------------------------------

/// Erreur de la réception des notifications NETCONF (RFC 5277) et du répartiteur local
/// `FluxNotifications` (module `notifications`, contrat WP702 § 3).
///
/// Règles communes :
///
/// - aucun texte d'équipement n'entre dans une variante sans passer par [`borner_message`] ;
/// - aucune variante ne contient le contenu d'une notification (il peut porter de la
///   configuration) : seulement sa taille, son nom d'élément ou une raison courte ;
/// - une erreur de transport ou une `<rpc-error>` de l'équipement reste une [`ErreurConnexion`]
///   complète dans [`ErreurNotification::Connexion`] (on teste sa nature avec
///   [`ErreurConnexion::cause`]).
///
/// L'énumération n'est pas `#[non_exhaustive]` : toute variante ajoutée est une modification de
/// contrat relue par un humain.
///
/// ```
/// use nos_connect::erreurs::ErreurNotification;
///
/// let e = ErreurNotification::DemandeInvalide { raison: "stopTime sans startTime".to_owned() };
/// assert!(e.to_string().contains("stopTime"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurNotification {
    /// Limites de taille ou de mémoire nulles, incohérentes ou supérieures au plafond du contrat.
    #[error("limites de notifications invalides")]
    LimitesInvalides,

    /// L'équipement n'annonce pas la capacité exigée (`notification`, `interleave`) ; rien n'a été
    /// envoyé (on ne s'abonne jamais à l'aveugle).
    #[error("capacité de notification absente : {capacite}")]
    CapaciteAbsente {
        /// Nom court de la capacité (`notification`, `interleave`).
        capacite: String,
    },

    /// Flux inconnu : de l'équipement (absent de `/netconf/streams`) ou du répartiteur local.
    #[error("flux de notifications inconnu : {flux}")]
    FluxInconnu {
        /// Nom du flux demandé (borné).
        flux: String,
    },

    /// Le contrôle d'accès du répartiteur local refuse l'abonnement à ce flux.
    #[error("accès refusé au flux {flux} : {raison}")]
    AccesRefuse {
        /// Nom du flux.
        flux: String,
        /// Raison courte, sans secret.
        raison: String,
    },

    /// Une borne réglée est atteinte (nombre d'abonnés, d'abonnements, de flux).
    #[error("limite atteinte : {quoi} (au plus {limite})")]
    LimiteAtteinte {
        /// Ce qui est compté (`abonnés`, `flux`...).
        quoi: String,
        /// Valeur de la borne.
        limite: usize,
    },

    /// Tous les abonnés d'un flux ont leur file pleine : la notification n'a été remise à
    /// personne (elle reste dans l'historique de rejeu). La publication ne bloque jamais.
    #[error("files pleines : notification remise à aucun abonné du flux {flux}")]
    TamponPlein {
        /// Nom du flux.
        flux: String,
    },

    /// Une notification à publier n'est pas encodable en XML valide (RFC 5277 §3.2.2).
    #[error("encodage de notification impossible : {raison}")]
    Encodage {
        /// Raison courte.
        raison: String,
    },

    /// Rejeu demandé (`startTime`) alors que le flux ne le permet pas, ou date antérieure à
    /// l'historique gardé par le répartiteur local.
    #[error("rejeu non disponible pour le flux {flux}")]
    RejeuNonDisponible {
        /// Nom du flux.
        flux: String,
    },

    /// Identifiant d'abonnement local inconnu (jamais donné, ou déjà fermé).
    #[error("abonnement local inconnu : {id}")]
    AbonnementInconnu {
        /// Identifiant local.
        id: u64,
    },

    /// Demande refusée **localement, sans rien envoyer** : `stopTime` sans `startTime`
    /// (RFC 5277 §2.1.1), `stopTime` avant `startTime`, nom de flux vide ou trop long.
    #[error("demande d'abonnement invalide : {raison}")]
    DemandeInvalide {
        /// Raison précise.
        raison: String,
    },

    /// Notification reçue malformée : XML mal formé, élément racine qui n'est pas
    /// `<notification>` de l'espace de noms RFC 5277, `<eventTime>` absent ou invalide, aucun
    /// contenu, profondeur dépassée. La notification est rejetée, la session continue.
    #[error("{equipement} : notification invalide : {raison}")]
    NotificationInvalide {
        /// Nom de l'équipement.
        equipement: String,
        /// Raison courte, bornée ; jamais le contenu reçu.
        raison: String,
    },

    /// Le lecteur de transport a dépassé `LimitesNotifications::taille_notification_max` pendant
    /// l'accumulation par morceaux, avant de conserver une trame complète. Le surplus n'est pas
    /// accumulé ; si le cadrage ne peut pas reprendre proprement, la session est fermée.
    #[error("{equipement} : notification trop grande (limite {limite} octets)")]
    NotificationTropGrande {
        /// Nom de l'équipement.
        equipement: String,
        /// Borne réglée, en octets.
        limite: usize,
    },

    /// Date-heure RFC 3339 (`eventTime`, `startTime`, `stopTime`) illisible.
    #[error("date-heure invalide : « {texte} »")]
    DateInvalide {
        /// Texte reçu, nettoyé et borné à 64 caractères.
        texte: String,
    },

    /// La session de notifications est fermée (fermeture demandée, coupure non reprise, ou
    /// récepteur arrêté).
    #[error("session de notifications fermée")]
    SessionFermee,

    /// Erreur de transport, de `<hello>` ou `<rpc-error>` rendue par l'équipement (par exemple
    /// `resource-denied` pour un second `<create-subscription>` sans `:interleave`), conservée
    /// telle quelle.
    #[error("notifications : {0}")]
    Connexion(#[from] ErreurConnexion),
}

/// Erreur des abonnements dynamiques (RFC 8639, YANG-Push RFC 8641, gNMI `Subscribe`), module
/// `abonnements` (contrat WP702 § 4).
///
/// Mêmes règles que [`ErreurNotification`] : textes bornés, aucun contenu de configuration,
/// erreur de transport gardée entière.
///
/// ```
/// use nos_connect::erreurs::ErreurAbonnement;
///
/// let e = ErreurAbonnement::CapaciteAbsente { capacite: "ietf-yang-push".to_owned() };
/// assert!(e.to_string().contains("ietf-yang-push"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurAbonnement {
    /// Limites de message ou budgets mémoire invalides, incohérents ou hors contrat.
    #[error("limites d'abonnement invalides")]
    LimitesInvalides,

    /// Paramètre de souscription hors domaine admis (période nulle ou supérieure à 24 h).
    #[error("paramètres d'abonnement invalides")]
    DemandeInvalide,

    /// Filtre de sélection refusé localement (XPath vide ou trop long, sous-arbre mal formé,
    /// chemin gNMI avec joker interdit, datastore non permis) ; rien n'a été envoyé.
    #[error("filtre d'abonnement invalide : {raison}")]
    FiltreInvalide {
        /// Raison précise.
        raison: String,
    },

    /// Un consommateur local tente de supprimer ou de modifier un abonnement qu'il n'a pas créé
    /// (`SessionId` différent), ou l'équipement refuse pour droits (`access-denied`).
    #[error("accès refusé à l'abonnement : {raison}")]
    AccesRefuse {
        /// Raison courte.
        raison: String,
    },

    /// L'équipement n'annonce pas ce qu'il faut (`ietf-subscribed-notifications`,
    /// `ietf-yang-push`, `:interleave`, `ON_CHANGE` gNMI) ; rien n'a été envoyé. Signal de **repli**
    /// pour `nos-devices` (sondage périodique).
    #[error("capacité d'abonnement absente : {capacite}")]
    CapaciteAbsente {
        /// Nom de la capacité ou du module manquant.
        capacite: String,
    },

    /// Identifiant d'abonnement local inconnu (jamais donné, ou terminé).
    #[error("abonnement inconnu : {id}")]
    AbonnementInconnu {
        /// Identifiant local.
        id: u64,
    },

    /// Modification refusée : changement du type de déclencheur, abonnement gNMI (qui ne se
    /// modifie pas, `gNMI-spec-3.5.1.1-MUST-2`), abonnement terminé, modification vide.
    #[error("modification d'abonnement invalide : {raison}")]
    ModificationInvalide {
        /// Raison précise.
        raison: String,
    },

    /// Les files des consommateurs locaux sont toutes pleines : le changement n'a été remis à
    /// personne (politique de débordement du contrat § 2.4) ; rien n'est bloqué.
    #[error("files pleines : changement remis à aucun consommateur")]
    TamponPlein,

    /// Une borne réglée est atteinte (nombre d'abonnements, éditions par patch...).
    #[error("limite atteinte : {quoi} (au plus {limite})")]
    LimiteAtteinte {
        /// Ce qui est compté.
        quoi: String,
        /// Valeur de la borne.
        limite: usize,
    },

    /// Refus protocolaire terminal d'un abonnement (RPC NETCONF ou statut gRPC `Subscribe`) ;
    /// `indices` porte les suggestions lues dans `<error-info>`. gNMI `INVALID_ARGUMENT` pour un
    /// chemin syntaxiquement invalide est converti en `FiltreInvalide`; un chemin inexistant en
    /// `STREAM` ne termine pas le RPC et ne produit pas de mise à jour. `PERMISSION_DENIED` devient
    /// `AccesRefuse`. Un abonnement refusé n'est pas conservé ; un flux terminal n'est jamais réutilisé.
    #[error("abonnement refusé par l'équipement : {motif}")]
    Rejete {
        /// Identité de la raison (`ietf-subscribed-notifications:...`, `ietf-yang-push:...`) ou
        /// nom du code gRPC ; bornée.
        motif: String,
        /// Indices de l'équipement pour une nouvelle demande.
        indices: IndicesRejet,
    },

    /// Mise à jour YANG-Push, patch YANG ou message `SubscribeResponse` illisible ou hors bornes.
    /// L'abonnement passe en resynchronisation ; la session continue.
    #[error("mise à jour d'abonnement invalide : {raison}")]
    MiseAJourInvalide {
        /// Raison courte ; jamais le contenu reçu.
        raison: String,
    },

    /// Erreur de la couche notifications (session dédiée, réception).
    #[error("abonnement : {0}")]
    Notification(#[from] ErreurNotification),

    /// Erreur de transport ou `<rpc-error>` sans indices exploitables.
    #[error("abonnement : {0}")]
    Connexion(#[from] ErreurConnexion),
}

/// Indices rendus par l'équipement qui refuse un abonnement (RFC 8639 §2.4.2 et RFC 8641 §3.8 :
/// `establish-subscription-stream-error-info`, `establish-subscription-datastore-error-info`).
/// Tous les champs sont facultatifs ; un champ inconnu est ignoré.
///
/// ```
/// use nos_connect::erreurs::IndicesRejet;
/// let i = IndicesRejet::default();
/// assert!(i.periode_min_cs.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IndicesRejet {
    /// Période minimale acceptée, en centisecondes (`period-hint`).
    pub periode_min_cs: Option<u32>,
    /// Période d'amortissement minimale acceptée, en centisecondes (`dampening-period-hint`).
    pub amortissement_min_cs: Option<u32>,
    /// Filtre suggéré (`filter-failure-hint`), borné à 512 caractères.
    pub filtre_suggere: Option<String>,
    /// Date de début de rejeu révisée proposée, texte RFC 3339 (`replay-start-time-hint`).
    pub debut_rejeu_suggere: Option<String>,
}
