//! Erreurs typées de `nos-compat` (contrat de WP301).
//!
//! Toutes les fonctions faillibles de M9 rendent une [`ErreurCompat`]. Le tableau « fonction →
//! erreurs possibles » est au §5 de la proposition de contrat WP301. Les messages disent quel
//! fichier, quel paquet ou quel équipement, et pourquoi.
//!
//! **J6 (WP601)** : les variantes de la seconde moitié de l'énumération (lecture des métadonnées,
//! chargement complet, pont Python) sont ajoutées **en fin** ; celles de J3 ne changent pas et sont
//! **réutilisées** (`NomPaquetInvalide`, `DependanceManquante`, `CycleDependances`, `Io`,
//! `PaquetIntrouvable`). Le tableau « fonction → erreurs possibles » de J6 est au § 7 de la proposition
//! `agentwork/propositions/contrats/WP601-contrat-j6-compat.md`.
//!
//! ```
//! use nos_compat::erreurs::ErreurCompat;
//!
//! let e = ErreurCompat::DependanceManquante {
//!     paquet: "l3vpn".to_owned(),
//!     requis: "outils".to_owned(),
//! };
//! assert!(e.to_string().contains("l3vpn"));
//! assert!(e.to_string().contains("outils"));
//! ```

use std::path::PathBuf;

use nos_data::erreurs::ErreurDonnees;
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

/// Écrit `, …` quand la liste d'instances d'un retrait est tronquée (`total` plus grand que la liste),
/// rien sinon.
fn suffixe_instances(total: &usize, instances: &[String]) -> &'static str {
    if *total > instances.len() {
        ", …"
    } else {
        ""
    }
}

/// Écrit ` (élément « E »)` quand l'élément est connu, rien sinon.
fn suffixe_element(element: &Option<String>) -> String {
    match element {
        Some(e) => format!(" (élément « {e} »)"),
        None => String::new(),
    }
}

/// Écrit ` (ligne L, colonne C)` quand la position est connue, rien sinon.
fn suffixe_position(ligne: &Option<u32>, colonne: &Option<u32>) -> String {
    match (ligne, colonne) {
        (Some(l), Some(c)) => format!(" (ligne {l}, colonne {c})"),
        (Some(l), None) => format!(" (ligne {l})"),
        _ => String::new(),
    }
}

/// Erreur du module M9 (`nos-compat`).
///
/// `Clone`, `PartialEq` et `Eq` permettent aux tests de comparer des valeurs exactes.
///
/// ```
/// use nos_compat::erreurs::ErreurCompat;
///
/// let e = ErreurCompat::CycleDependances { paquets: vec!["a".to_owned(), "b".to_owned()] };
/// assert_eq!(e.to_string(), "cycle de dépendances entre paquets : a -> b -> a");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurCompat {
    /// Le contexte YANG ne contient pas les modèles `ncs` (module `tailf-ncs` absent).
    #[error("modèles ncs absents du contexte YANG (module tailf-ncs ; voir NOS_MODELES_NCS)")]
    ModelesAbsents,

    /// Le dossier des modèles `ncs`, ou l'un de ses fichiers `tailf-common.yang` /
    /// `tailf-ncs.yang`, manque ou est vide.
    #[error("modèle ncs introuvable : {}", .fichier.display())]
    ModeleIntrouvable {
        /// Dossier ou fichier manquant, tel que construit à partir du chemin donné.
        fichier: PathBuf,
    },

    /// La première ligne d'un modèle `ncs` n'est pas l'en-tête de provenance exigé.
    #[error("en-tête de provenance absent dans {}", .fichier.display())]
    EnteteProvenanceAbsent {
        /// Le fichier fautif.
        fichier: PathBuf,
    },

    /// Erreur de M1 (lecture ou compilation d'un modèle).
    #[error("erreur YANG : {0}")]
    Yang(Box<ErreurYang>),

    /// Erreur de M2 (construction de l'arbre d'inventaire).
    #[error("erreur de données : {0}")]
    Donnees(Box<ErreurDonnees>),

    /// Une ligne d'inventaire est refusée.
    #[error("inventaire invalide pour l'équipement « {equipement} » : {raison}")]
    InventaireInvalide {
        /// Nom de l'équipement de la ligne fautive (peut être vide).
        equipement: String,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Un chemin de données sous `ncs:devices` est inutilisable.
    #[error("chemin invalide « {chemin} » : {raison}")]
    CheminInvalide {
        /// Le chemin, en texte.
        chemin: String,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Le dossier d'un paquet (ou de paquets) n'existe pas ou n'est pas un dossier.
    #[error("dossier de paquet introuvable : {}", .dossier.display())]
    PaquetIntrouvable {
        /// Le dossier tel que donné.
        dossier: PathBuf,
    },

    /// Le nom du dossier n'est pas un nom de paquet valide (`NSO-PKG-STRUCTURE-05`).
    #[error("nom de paquet invalide : « {nom} »")]
    NomPaquetInvalide {
        /// Le nom refusé.
        nom: String,
    },

    /// `package-meta-data.xml` est absent, mal formé ou incomplet.
    #[error("descripteur de paquet invalide {}{} : {raison}", .fichier.display(), suffixe_position(.ligne, .colonne))]
    DescripteurInvalide {
        /// Le fichier descripteur.
        fichier: PathBuf,
        /// Ligne (à partir de 1), quand elle est connue.
        ligne: Option<u32>,
        /// Colonne (à partir de 1), quand elle est connue.
        colonne: Option<u32>,
        /// Explication, jamais vide.
        raison: String,
    },

    /// Un paquet requiert un paquet qui n'est pas dans l'ensemble chargé.
    #[error("le paquet {paquet} requiert {requis}, qui est absent")]
    DependanceManquante {
        /// Le paquet qui requiert.
        paquet: String,
        /// Le paquet requis et absent.
        requis: String,
    },

    /// Les dépendances forment un cycle (une auto-dépendance est un cycle d'un paquet).
    #[error("cycle de dépendances entre paquets : {} -> {}", .paquets.join(" -> "), .paquets.first().map(String::as_str).unwrap_or(""))]
    CycleDependances {
        /// Les paquets du cycle dans l'ordre des dépendances, en commençant par le plus petit
        /// nom ; le premier n'est pas répété à la fin.
        paquets: Vec<String>,
    },

    /// Deux paquets de l'ensemble portent le même nom.
    #[error("paquet en double : {nom}")]
    PaquetEnDouble {
        /// Le nom en double.
        nom: String,
    },

    /// Un lien symbolique du paquet mène hors du dossier du paquet.
    #[error("lien symbolique hors du paquet : {}", .chemin.display())]
    LienHorsPaquet {
        /// Le lien fautif.
        chemin: PathBuf,
    },

    /// Lecture impossible d'un fichier ou d'un dossier.
    #[error("erreur d'entrée-sortie sur {} : {message}", .chemin.display())]
    Io {
        /// Le chemin tel que construit à partir du chemin donné par l'appelant.
        chemin: PathBuf,
        /// Message de l'erreur système.
        message: String,
    },

    // ---------------------------------------------------------------------------------------
    // J6 (WP601) : métadonnées, chargement complet, pont Python.
    // ---------------------------------------------------------------------------------------
    /// **J6** : `package-meta-data.xml` est mal formé, incomplet ou contient une valeur refusée.
    /// `element` nomme l'élément en cause quand on le connaît (`name`, `callpoint-model`,
    /// `supported-ned-id-match`...). Différence avec `DescripteurInvalide` (J3, gardée pour le chargeur
    /// minimal) : le champ `element`, que les tests comparent.
    #[error("métadonnées de paquet invalides {}{}{} : {raison}", .fichier.display(), suffixe_position(.ligne, .colonne), suffixe_element(.element))]
    MetaInvalide {
        /// Le fichier lu (ou l'origine donnée à `lire_meta`).
        fichier: PathBuf,
        /// Ligne (à partir de 1), quand elle est connue.
        ligne: Option<u32>,
        /// Colonne (à partir de 1), quand elle est connue.
        colonne: Option<u32>,
        /// Élément fautif, quand il est connu.
        element: Option<String>,
        /// Explication, jamais vide.
        raison: String,
    },

    /// **J6** : les éléments de `package-meta-data.xml` ne suivent pas l'ordre du modèle
    /// étiquette `interop`) peut le changer.
    #[error("élément « {element} » hors de l'ordre du modèle dans {} : il doit venir après « {attendu_apres} »", .fichier.display())]
    ElementHorsOrdre {
        /// Le fichier lu.
        fichier: PathBuf,
        /// L'élément trouvé trop tôt.
        element: String,
        /// L'élément qui devait le précéder (le dernier du modèle placé avant lui).
        attendu_apres: String,
    },

    /// **J6** : le nom du répertoire du paquet n'est pas le `name` du descripteur
    /// (`NSO-PKG-STRUCTURE-02`).
    #[error(
        "le répertoire « {repertoire} » ne porte pas le nom du paquet « {nom} » (lu dans package-meta-data.xml)"
    )]
    NomRepertoireDifferent {
        /// Dernier élément du chemin du répertoire, tel que donné.
        repertoire: String,
        /// `name` lu dans le descripteur.
        nom: String,
    },

    /// **J6** : une limite de taille, de profondeur ou de nombre est dépassée (métadonnées, archive).
    /// Rien n'est alloué à la taille annoncée avant le contrôle.
    #[error("limite dépassée sur {} : {limite} (maximum {maximum})", .fichier.display())]
    LimiteDepassee {
        /// Le fichier ou l'archive.
        fichier: PathBuf,
        /// Nom de la limite (`taille-meta`, `profondeur-meta`, `taille-archive`, `fichiers-archive`,
        /// `rapport-compression`).
        limite: String,
        /// Valeur maximale réglée.
        maximum: u64,
    },

    /// **J6** : un numéro de version est mal écrit (chiffres et points seulement, au moins un
    /// nombre, pas de champ vide : `NSO-PKG-STRUCTURE-05`).
    #[error("version invalide : « {version} »")]
    VersionInvalide {
        /// Le texte refusé (tronqué à 64 caractères par l'appelant).
        version: String,
    },

    /// **J6** : deux paquets (ou plus) portent le même nom ; aucun n'est chargé
    /// (`NSO-PKG-META-02`, `-03`). Différence avec `PaquetEnDouble` (J3) : les chemins sont donnés.
    #[error("paquet en double : {nom} ({})", .chemins.iter().map(|c| c.display().to_string()).collect::<Vec<_>>().join(", "))]
    PaquetDuplique {
        /// Le nom en double.
        nom: String,
        /// Les chemins des paquets de ce nom, triés.
        chemins: Vec<PathBuf>,
    },

    /// **J6** : un paquet requiert un paquet présent mais d'une version hors des bornes
    /// (`NSO-PKG-VERSION-02`).
    #[error(
        "le paquet {paquet} requiert {requis} ({contrainte}), mais la version {trouvee} est chargée"
    )]
    VersionRequiseIncompatible {
        /// Le paquet qui requiert.
        paquet: String,
        /// Le paquet requis.
        requis: String,
        /// La version trouvée.
        trouvee: String,
        /// La borne violée, en texte (`min-version 2.0`, `max-version 1.0`).
        contrainte: String,
    },

    /// **J6** : les bornes `ncs-min-version` / `ncs-max-version` du paquet excluent la version de NSO
    /// émulée (`NSO-PKG-VERSION-01`, `BRIEF-PROD-8`).
    #[error("le paquet {paquet} ne convient pas à la version émulée {emulee} (ncs-min-version : [{}], ncs-max-version : [{}])", .min.join(", "), .max.join(", "))]
    VersionNcsIncompatible {
        /// Le paquet.
        paquet: String,
        /// Ses `ncs-min-version`, dans l'ordre du fichier.
        min: Vec<String>,
        /// Ses `ncs-max-version`, dans l'ordre du fichier.
        max: Vec<String>,
        /// La version émulée (`ConfigChargeur`).
        emulee: String,
    },

    /// **J6** : un composant n'est pas pris en charge par le projet (Java, `ned` CLI, générique ou
    /// SNMP : `NSO-PKG-COMPOSANT-02`, `-03`).
    #[error("composant « {composant} » du paquet {paquet} non pris en charge : {genre}")]
    ComposantNonSupporte {
        /// Le paquet.
        paquet: String,
        /// Le composant.
        composant: String,
        /// Le genre refusé (`application-java`, `callback-java`, `ned-cli`, `ned-generique`,
        /// `ned-snmp`).
        genre: String,
    },

    /// **J6** : un composant `ned` NETCONF cite un `ned-id` qu'aucun profil de `nos-connect` ne
    /// couvre (`associer_ned_id`, `NSO-DEVICE-NEDID-04`). Le composant est en erreur ; les services du
    /// paquet qui n'utilisent pas ce NED restent actifs.
    #[error("le NED « {ned_id} » du paquet {paquet} n'a aucun profil associé")]
    NedSansProfil {
        /// Le paquet.
        paquet: String,
        /// L'identité du NED, au format `espace-de-noms:nom`.
        ned_id: String,
    },

    /// **J6** : le paquet n'a pas de `src/yang/` (les fichiers compilés ne sont jamais lus :
    /// `BRIEF-JUR-1`).
    #[error(
        "le paquet {paquet} n'a pas de modèles YANG sources (src/yang) ; les fichiers compilés ne sont pas lus"
    )]
    YangSourceAbsent {
        /// Le paquet.
        paquet: String,
    },

    /// **J6** : archive refusée (format, nom, chemin dangereux, lien, fichier spécial, bombe de
    /// décompression, extraction impossible).
    #[error("archive de paquet invalide {} : {raison}", .fichier.display())]
    ArchiveInvalide {
        /// L'archive (ou le nom d'archive pour `analyser_nom_archive`).
        fichier: PathBuf,
        /// Explication, jamais vide.
        raison: String,
    },

    /// **J6** : `recharger` est refusé ; l'ancien ensemble reste en service.
    #[error("rechargement refusé : {raison}")]
    RechargementRefuse {
        /// Pourquoi.
        raison: RaisonRechargement,
    },

    /// **J6** : le processus Python d'une VM n'a pas pu être lancé ou n'a pas dit `Bonjour` à temps.
    #[error("démarrage de la VM Python « {vm} » impossible : {raison}")]
    VmDemarrage {
        /// Nom de la VM.
        vm: String,
        /// Explication (nomme le répertoire, la commande ou le délai en cause), sans jeton.
        raison: String,
    },

    /// **J6** : la VM est morte pendant une demande (sortie, signal).
    #[error("la VM Python « {vm} » est morte{}{}", .code.map(|c| format!(" (code {c})")).unwrap_or_default(), .signal.map(|s| format!(" (signal {s})")).unwrap_or_default())]
    VmMorte {
        /// Nom de la VM.
        vm: String,
        /// Code de sortie, si le processus est sorti.
        code: Option<i32>,
        /// Numéro du signal, si le processus a été tué.
        signal: Option<i32>,
    },

    /// **J6** : un appel n'a pas reçu de réponse avant son délai (`NSO-PYAPI-DELAI-01`).
    #[error("la VM Python « {vm} » n'a pas répondu à « {appel} » en {delai_ms} ms")]
    DelaiDepasse {
        /// Nom de la VM.
        vm: String,
        /// Nom exact de l'appel (`connexion`, `ouverture-flux`, `nouvelle-session`, `requete`, `action`,
        /// `arret`, `file-rappels`) ; la table complète « RPC -> délai » est au § 6.4 de la proposition.
        appel: String,
        /// Le délai réglé, en millisecondes.
        delai_ms: u64,
    },

    /// **J6** : une exception Python a interrompu un rappel. La trace est celle de Python ; elle ne
    /// contient jamais de jeton.
    #[error("exception Python {classe} dans le point « {point} » (VM {vm}) : {message}")]
    ExceptionPython {
        /// Nom de la VM.
        vm: String,
        /// Point de service du rappel.
        point: String,
        /// Classe de l'exception (`KeyError`, `MemoryError`...).
        classe: String,
        /// Message de l'exception.
        message: String,
        /// Trace (peut être vide).
        trace: String,
    },

    /// **J6** : aucune VM n'a enregistré ce point de service.
    #[error("aucun rappel Python enregistré pour le point de service « {servicepoint} »")]
    RappelAbsent {
        /// Le point de service.
        servicepoint: String,
    },

    /// **J6** : message du pont mal formé ou hors protocole (réponse à une demande inconnue ou
    /// déjà close, taille annoncée trop grande, champ manquant). La VM est arrêtée puis relancée.
    #[error("erreur de protocole avec la VM Python « {vm} » : {raison}")]
    ProtocolePont {
        /// Nom de la VM.
        vm: String,
        /// Explication, jamais le contenu du message.
        raison: String,
    },

    /// **J6** : `Bonjour` annonce une autre version du protocole que celle du serveur.
    #[error("version du protocole du pont refusée : attendue {attendue}, reçue {recue}")]
    VersionProtocole {
        /// Version du serveur (`VERSION_PROTOCOLE`).
        attendue: u32,
        /// Version annoncée par la VM.
        recue: u32,
    },

    /// **J6** : jeton absent ou faux sur un appel gRPC. L'événement est journalisé **sans** le jeton.
    #[error("jeton refusé pour la VM Python « {vm} »")]
    JetonRefuse {
        /// Nom de la VM (ou `?` si l'appelant ne s'est pas annoncé).
        vm: String,
    },

    /// **J6** (ajout du contrat) : aucune VM de ce nom n'est connue du pont.
    #[error("VM Python inconnue : {vm}")]
    VmInconnue {
        /// Nom de la VM demandée.
        vm: String,
    },

    /// **J6** (ajout du contrat) : une VM de ce nom est déjà lancée.
    #[error("la VM Python « {vm} » est déjà lancée")]
    VmDejaLancee {
        /// Nom de la VM.
        vm: String,
    },

    /// **J6** (ajout du contrat) : le pont est arrêté ; il n'accepte plus de demande.
    #[error("le pont Python est arrêté")]
    PontArrete,

    /// **J6** (2e passe) : un fichier de paquet (métadonnées, YANG, template) n'est pas un fichier
    /// **ordinaire** (lien symbolique, tube nommé, périphérique, dossier). Rien n'est ouvert.
    #[error("le fichier {} du paquet n'est pas un fichier ordinaire", .fichier.display())]
    FichierNonOrdinaire {
        /// Le fichier refusé.
        fichier: PathBuf,
    },

    /// **J6** (2e passe) : le dossier du pont existe avec de mauvais droits, un autre propriétaire ou
    /// comme lien symbolique ; ou ce n'est pas un dossier. Rien n'est corrigé en silence.
    #[error("dossier du pont Python {} refusé : {raison}", .repertoire.display())]
    PontRepertoireInvalide {
        /// Le dossier (`<répertoire d'état>/pont`).
        repertoire: PathBuf,
        /// `droits` (autres que `0700`), `proprietaire`, `lien-symbolique` ou `pas-un-dossier`.
        raison: String,
    },
}

/// Pourquoi un rechargement est refusé (`NSO-PKG-CHARGEMENT-05`, `-06`).
///
/// ```
/// use nos_compat::erreurs::RaisonRechargement;
///
/// let r = RaisonRechargement::SchemaModifie {
///     paquet: "l3vpn".to_owned(),
///     module: "l3vpn".to_owned(),
/// };
/// assert!(r.to_string().contains("l3vpn"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum RaisonRechargement {
    /// Le texte d'un module YANG déjà chargé a changé : la mise à jour de schéma des données est le
    /// travail de J8 (WP812).
    #[error(
        "le module YANG « {module} » du paquet {paquet} a changé : la mise à jour de schéma n'existe pas encore"
    )]
    SchemaModifie {
        /// Le paquet qui porte le module.
        paquet: String,
        /// Le module dont le texte a changé.
        module: String,
    },

    /// Un paquet à retirer a encore des instances de service (`instances_par_paquet`) et `forcer`
    /// n'est pas demandé.
    ///
    /// **Bornes des textes** : `instances` ne contient que les **10 premières** instances (triées),
    /// chacune assainie (caractères de contrôle remplacés) et tronquée à 128 octets ; `total` donne le
    /// nombre réel. Le message écrit `<total> instance(s)` puis la liste, suivie de `…` quand
    /// `total > instances.len()` : il ne dépasse donc jamais quelques Kio, quel que soit le nombre
    /// d'instances (`instances_par_paquet` est une donnée du serveur, mais l'identifiant d'une instance
    /// vient de la configuration des utilisateurs).
    #[error("le paquet {paquet} a encore {total} instance(s) de service : {}{}", .instances.join(", "), suffixe_instances(.total, .instances))]
    RetraitAvecInstances {
        /// Le paquet à retirer.
        paquet: String,
        /// Nombre réel d'instances.
        total: usize,
        /// Ses 10 premières instances (identifiants texte), triées, assainies et tronquées.
        instances: Vec<String>,
    },
}

impl From<ErreurYang> for ErreurCompat {
    fn from(e: ErreurYang) -> ErreurCompat {
        ErreurCompat::Yang(Box::new(e))
    }
}

impl From<ErreurDonnees> for ErreurCompat {
    fn from(e: ErreurDonnees) -> ErreurCompat {
        ErreurCompat::Donnees(Box::new(e))
    }
}
