//! Erreurs typées de `nos-store` (J1, cinq variantes de J2 ajoutées par WP202, et en J7 `ErreurAudit` et `ErreurGit` ajoutées par WP701).
//!
//! Toutes les fonctions faillibles du module M3 rendent une [`ErreurStockage`]. Les messages disent
//! quel équipement, quel commit et pourquoi (brief, « Rust »). Une erreur de `redb` n'est jamais
//! convertie en `panic!` et aucun type de `redb` n'apparaît ici : elle devient
//! [`ErreurStockage::Moteur`], [`ErreurStockage::Io`] ou [`ErreurStockage::EspaceInsuffisant`]. Un
//! octet lu sur disque qui n'a pas le format attendu devient [`ErreurStockage::Corrompu`], jamais
//! un `panic!`.
//!
//! Les variantes portent des champs publics pour que les appelants (et les tests) puissent les
//! reconnaître avec `matches!`. L'énumération n'est volontairement pas `#[non_exhaustive]` : toute
//! variante ajoutée plus tard (WP202, WP801) est une modification de contrat relue par un humain.
//! Elle ne dérive que `Debug` : `ErreurDonnees` (WP102) n'est pas forcément comparable.
//!
//! ```
//! use nos_store::erreurs::ErreurStockage;
//!
//! let e = ErreurStockage::FormatInconnu { trouvee: 7, attendue: 1 };
//! assert_eq!(
//!     e.to_string(),
//!     "format de stockage inconnu : version 7 trouvée, version 1 attendue"
//! );
//! ```

use std::path::PathBuf;

use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::ErreurDonnees;
use nos_yang::contexte::EmpreinteSchema;
use thiserror::Error;

use crate::migration::ProblemeMigration;
use crate::moteur::{Horodatage, IdEquipement, NumeroCommit};

/// Écrit `aucune` quand il n'y a pas de version, le numéro sinon (aide de formatage des messages).
fn texte_version(version: &Option<NumeroCommit>) -> String {
    match version {
        Some(n) => format!("{n}"),
        None => "aucune".to_owned(),
    }
}

/// Écrit les chemins séparés par une virgule (aide de formatage des messages de conflit).
fn texte_chemins(chemins: &[CheminDonnees]) -> String {
    chemins
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Erreur du module M3 (`nos-store`).
///
/// Chaque variante dit **quel équipement ou quel commit**, et **pourquoi**. Le tableau donne, pour
/// chaque variante, quand elle est rendue (la proposition de contrat WP103 le détaille fonction par
/// fonction).
///
/// | Variante | Rendue quand |
/// |---|---|
/// | `Io` | le fichier ne s'ouvre pas, ne se crée pas, ne se lit pas |
/// | `Moteur` | `redb` refuse une opération (verrou pris par un autre processus, transaction rompue…) |
/// | `Corrompu` | des octets lus ne respectent pas le format (somme de contrôle, longueur, index) |
/// | `FormatInconnu` | la version de format du fichier n'est pas `VERSION_FORMAT` |
/// | `BaseObsolete` | la config a changé depuis la version sur laquelle le commit s'appuie |
/// | `EquipementInconnu` | un changement de config vise un équipement sans fiche |
/// | `CommitInconnu` | un numéro de commit n'existe pas dans le journal |
/// | `SchemaIncompatible` | la config enregistrée l'a été avec un autre jeu de modèles YANG |
/// | `SchemaAbsent` | un schéma nécessaire pour relire le journal n'est pas fourni |
/// | `IdentifiantInvalide` | un identifiant d'équipement, un auteur… ne respecte pas les règles |
/// | `EspaceInsuffisant` | le disque est plein, ou une entrée dépasse la taille permise par le format |
/// | `Donnees` | une opération de `nos-data` (application d'une différence, décodage) échoue |
/// | `ConflitDeVersion` | (J2) un retour préparé n'est plus applicable : une branche qu'il touche a changé depuis |
/// | `RetourImpossible` | (J2) un équipement demandé explicitement ne peut pas être ramené à la version visée |
/// | `InstantInvalide` | (J2) un intervalle de temps est à l'envers (`depuis` après `jusqu_a`) |
/// | `CheminInvalide` | (J2) un chemin de données ne respecte pas le schéma, ou n'est pas normalisé |
/// | `FormatEmpreinteInconnu` | (J2) un texte n'est pas une empreinte de branche (64 chiffres hexadécimaux) |
///
/// ```
/// use nos_store::erreurs::ErreurStockage;
/// use nos_store::moteur::NumeroCommit;
///
/// let e = ErreurStockage::CommitInconnu { numero: NumeroCommit(42) };
/// assert_eq!(e.to_string(), "le commit 42 n'existe pas dans le journal");
/// ```
#[derive(Debug, Error)]
pub enum ErreurStockage {
    /// Erreur du système de fichiers (ouverture, création, lecture). `chemin` est le chemin tel
    /// que l'appelant l'a donné.
    #[error("erreur d'entrée-sortie sur {} : {message}", .chemin.display())]
    Io {
        /// Fichier concerné.
        chemin: PathBuf,
        /// Message du système, en clair.
        message: String,
    },

    /// Erreur du moteur `redb`, traduite en texte (aucun type de `redb` ne sort du contrat).
    #[error("erreur du moteur de stockage : {message}")]
    Moteur {
        /// Message du moteur, en clair.
        message: String,
    },

    /// Des octets lus sur disque ne respectent pas le format de stockage.
    #[error("stockage corrompu (table {table}, clé {cle}) : {raison}")]
    Corrompu {
        /// Nom de la table (`journal`, `configs`, `fiches`, `meta`, `versions`).
        table: String,
        /// Clé de l'enregistrement, en clair (index du journal, identifiant d'équipement…).
        cle: String,
        /// Ce qui ne va pas (somme de contrôle fausse, longueur annoncée trop grande, index non
        /// consécutif…).
        raison: String,
    },

    /// La version de format du fichier n'est pas celle que ce code sait lire.
    #[error("format de stockage inconnu : version {trouvee} trouvée, version {attendue} attendue")]
    FormatInconnu {
        /// Version écrite dans le fichier.
        trouvee: u16,
        /// Version que ce code sait lire (`VERSION_FORMAT`).
        attendue: u16,
    },

    /// Concurrence optimiste : la config de l'équipement n'est plus à la version sur laquelle le
    /// commit s'appuyait.
    #[error(
        "équipement {equipement} : base obsolète (le commit s'appuie sur la version {}, la config est à la version {})",
        texte_version(.attendue),
        texte_version(.actuelle)
    )]
    BaseObsolete {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Version donnée par l'appelant (`None` : il croyait qu'il n'y avait pas de config).
        attendue: Option<NumeroCommit>,
        /// Version réellement courante (`None` : pas de config).
        actuelle: Option<NumeroCommit>,
    },

    /// Un changement de config vise un équipement qui n'a pas de fiche d'inventaire.
    #[error("équipement {equipement} : inconnu du stockage (aucune fiche d'inventaire)")]
    EquipementInconnu {
        /// Équipement concerné.
        equipement: IdEquipement,
    },

    /// Le numéro de commit demandé n'existe pas dans le journal.
    #[error("le commit {numero} n'existe pas dans le journal")]
    CommitInconnu {
        /// Numéro demandé.
        numero: NumeroCommit,
    },

    /// La config enregistrée l'a été avec un autre jeu de modèles YANG que celui demandé.
    /// L'appelant convertit avec `nos_data::validation::revalider_dans`.
    #[error(
        "équipement {equipement} : schéma incompatible (config enregistrée avec l'empreinte {enregistree}, schéma demandé {demandee})"
    )]
    SchemaIncompatible {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Empreinte du schéma avec lequel la config a été écrite.
        enregistree: EmpreinteSchema,
        /// Empreinte du schéma que l'appelant a fourni.
        demandee: EmpreinteSchema,
    },

    /// Un schéma nécessaire pour décoder une entrée du journal n'a pas été fourni par le
    /// `FournisseurSchemas`.
    #[error("schéma absent : aucun contexte YANG disponible pour l'empreinte {empreinte}")]
    SchemaAbsent {
        /// Empreinte demandée.
        empreinte: EmpreinteSchema,
    },

    /// Un identifiant (équipement, auteur d'un commit…) ne respecte pas les règles du contrat.
    #[error("identifiant invalide {valeur:?} : {raison}")]
    IdentifiantInvalide {
        /// Valeur refusée, telle que reçue.
        valeur: String,
        /// Règle non respectée.
        raison: String,
    },

    /// Le disque est plein, ou une valeur à écrire dépasse la taille maximale du format (`u32::MAX` octets pour un corps d'enregistrement, un champ ou une fiche).
    #[error("espace insuffisant : {message}")]
    EspaceInsuffisant {
        /// Explication en clair.
        message: String,
    },

    /// Une opération de `nos-data` (application d'une différence, décodage d'un arbre) a échoué.
    #[error("erreur sur les données : {0}")]
    Donnees(#[from] ErreurDonnees),
    /// (J2) Un retour préparé n'est plus applicable : depuis la préparation, une branche que la
    /// différence du retour touche a changé dans la config de l'équipement. Les écritures sur
    /// d'autres branches ne provoquent **pas** ce conflit.
    #[error(
        "équipement {equipement} : conflit de version (le retour a été préparé sur la version {attendue}, la config est à la version {trouvee}) ; branches modifiées entre-temps : {}",
        texte_chemins(.branches)
    )]
    ConflitDeVersion {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Version de la config au moment de la préparation du retour.
        attendue: NumeroCommit,
        /// Version courante de la config.
        trouvee: NumeroCommit,
        /// Branches touchées par le retour dont le contenu a changé, triées (ordre de
        /// `CheminDonnees`), sans doublon, jamais vide.
        branches: Vec<CheminDonnees>,
    },

    /// (J2) Un équipement nommé explicitement ne peut pas être ramené à la version visée (pas de
    /// config à cette version, retiré depuis, ou plus de config aujourd'hui). Un équipement
    /// choisi par la portée `Tout` n'est jamais une erreur : il est listé dans les ignorés.
    #[error("équipement {equipement} : retour impossible ({raison})")]
    RetourImpossible {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Pourquoi, en clair.
        raison: String,
    },

    /// (J2) Intervalle de temps à l'envers : `depuis` est strictement après `jusqu_a`.
    #[error("intervalle de temps invalide : depuis {depuis} est après jusqu'à {jusqu_a}")]
    InstantInvalide {
        /// Borne basse demandée.
        depuis: Horodatage,
        /// Borne haute demandée.
        jusqu_a: Horodatage,
    },

    /// (J2) Un chemin de données ne se résout pas dans le schéma (nom inconnu, clés manquantes,
    /// liste sans prédicat…), ou, pour l'historique d'un chemin, n'est pas normalisé (un pas sans
    /// module).
    #[error("chemin invalide {chemin} : {raison}")]
    CheminInvalide {
        /// Chemin refusé, tel que reçu.
        chemin: CheminDonnees,
        /// Règle non respectée.
        raison: String,
    },

    /// (J2) Le texte donné n'est pas une empreinte de branche : il faut exactement 64 chiffres
    /// hexadécimaux.
    #[error("empreinte de branche {texte:?} invalide : {raison}")]
    FormatEmpreinteInconnu {
        /// Texte refusé, tel que reçu.
        texte: String,
        /// Ce qui ne va pas (longueur, caractère interdit).
        raison: String,
    },

    /// Le nœud local n'est pas meneur; l'adresse connue est fournie si elle est disponible.
    #[error("écriture refusée : ce nœud n'est pas meneur (meneur connu : {meneur_connu:?})")]
    PasMeneur {
        /// Adresse du meneur connue localement, si elle est disponible.
        meneur_connu: Option<String>,
    },
    /// La majorité nécessaire à une décision Raft n'est pas joignable avant l'échéance.
    #[error("quorum Raft perdu : la majorité n'a pas répondu dans le délai prévu")]
    QuorumPerdu,
    /// Le mandat local est plus ancien que celui annoncé par le pair.
    #[error("mandat Raft obsolète : mandat local {terme_local}, mandat du pair {terme_pair}")]
    TermeObsolete {
        /// Mandat conservé localement.
        terme_local: u64,
        /// Mandat annoncé par le pair.
        terme_pair: u64,
    },
    /// Un instantané reçu ne correspond pas au flux journalier attendu.
    #[error("instantané Raft invalide : {raison}")]
    InstantaneInvalide {
        /// Vérification qui a échoué.
        raison: String,
    },
    /// Un pair a été refusé avant son admission à la grappe.
    #[error("pair {pair} refusé : {raison}")]
    PairRefuse {
        /// Adresse ou nom du pair refusé.
        pair: String,
        /// Raison du refus, sans données secrètes.
        raison: String,
    },
    /// Les pairs ne partagent aucune version de protocole prise en charge.
    #[error("versions de protocole incompatibles : locale {locale}, distante {distante}")]
    VersionProtocole {
        /// Version maximale locale annoncée.
        locale: u16,
        /// Version maximale annoncée par le pair.
        distante: u16,
    },
    /// Une création de grappe a été demandée alors qu'un journal existe déjà.
    #[error("une grappe existe déjà dans le journal Raft local")]
    GrappeExistante,
    /// Un démarrage a été demandé sans journal ni invitation d'un meneur.
    #[error("aucune grappe Raft connue pour ce nœud")]
    GrappeInconnue,
    /// L'identifiant de nœud demandé ne figure pas parmi les membres connus.
    #[error("nœud Raft inconnu : {id}")]
    NoeudInconnu {
        /// Identifiant qui ne figure pas parmi les membres connus.
        id: u64,
    },
    /// L'opération d'adhésion ne respecte pas les règles de quorum ou d'état.
    #[error("adhésion à la grappe refusée : {raison}")]
    AdhesionRefusee {
        /// Règle d'admission qui n'est pas satisfaite.
        raison: String,
    },
    /// Une écriture a été refusée pendant la lecture seule administrée.
    #[error("écriture refusée : le magasin est en lecture seule")]
    LectureSeule,
    /// La version auxiliaire courante ne correspond pas à la version attendue.
    #[error(
        "conflit auxiliaire dans {espace}/{cle} : version attendue {attendue:?}, trouvée {trouvee:?}"
    )]
    AuxConflit {
        /// Espace de clés concerné.
        espace: String,
        /// Clé dont la version diffère.
        cle: String,
        /// Version demandée par l'appelant.
        attendue: Option<u64>,
        /// Version présente au moment de la comparaison.
        trouvee: Option<u64>,
    },
    /// Le nouveau schéma ne permet pas la migration de toutes les configurations visées.
    #[error("migration de schéma incompatible : {problemes:?}")]
    MigrationIncompatible {
        /// Problèmes de conversion qui bloquent le lancement.
        problemes: Vec<ProblemeMigration>,
    },
    /// Une migration en cours a été interrompue par un échec de stockage.
    #[error("migration interrompue pendant l'application d'un lot")]
    MigrationInterrompue,
    /// Une seconde migration a été lancée alors qu'une autre est active.
    #[error("une migration est déjà en cours")]
    MigrationEnCours,
    /// Aucun état persistant de migration n'a été trouvé.
    #[error("aucune migration persistante n'est connue")]
    MigrationInconnue,
}

/// Erreur du journal d'audit (J7, contrat WP701 §2.7 ; corps : WP711).
///
/// Aucun message ne contient une valeur auditée non masquée. Ne dérive que `Debug` (elle peut
/// porter une [`ErreurStockage`]).
///
/// | Variante | Rendue quand |
/// |---|---|
/// | `Ouverture` | le magasin refuse la lecture de la tête à l'ouverture |
/// | `FormatInvalide` | tête illisible, identité ou événement mal formé, événement trop grand, lot trop grand |
/// | `LimiteDepassee` | taille totale encodée du lot supérieure au plafond, vérifiée avant écriture |
/// | `LotVide` | `valider_commit_audite` reçoit zéro événement |
/// | `Ecriture` | l'écriture du commit d'audit échoue (autre cause que la place) |
/// | `DisquePlein` | disque plein, ou quota d'audit dépassé (rien n'est écrit) |
/// | `Verrouille` | une écriture du magasin est déjà ouverte dans ce fil |
/// | `Lecture` | une lecture du magasin échoue |
/// | `FiltreInvalide` | filtre incohérent (`depuis` après `jusqu_a`, limite 0 ou trop grande) |
/// | `ChaineAlteree` | une empreinte, un index ou la tête ne correspond pas |
/// | `EntreeAbsente` | l'entrée demandée n'existe pas |
/// | `Encodage` | une entrée ne peut pas être encodée (taille hors borne) |
/// | `Stockage` | le commit audité est refusé par le magasin (`BaseObsolete`…) |
///
/// ```
/// use nos_store::erreurs::ErreurAudit;
///
/// let e = ErreurAudit::ChaineAlteree { index: 7, raison: "empreinte différente".to_owned() };
/// assert_eq!(e.to_string(), "chaîne d'audit altérée à l'entrée 7");
/// ```
#[derive(Error)]
pub enum ErreurAudit {
    /// Le journal ne peut pas être ouvert.
    #[error("ouverture du journal d'audit impossible")]
    Ouverture {
        /// Explication en clair.
        message: String,
    },
    /// Donnée mal formée (tête, identité, événement, lot).
    #[error("audit : format invalide")]
    FormatInvalide {
        /// Règle non respectée.
        raison: String,
    },
    /// Écriture refusée par le magasin (hors manque de place).
    #[error("écriture de l'audit impossible")]
    Ecriture {
        /// Explication en clair.
        message: String,
    },
    /// Disque plein ou quota d'audit dépassé ; rien n'est écrit.
    #[error("audit : place insuffisante")]
    DisquePlein {
        /// Explication en clair.
        message: String,
    },
    /// Une écriture du magasin est déjà ouverte dans ce fil.
    #[error("audit : écriture déjà ouverte dans ce fil")]
    Verrouille,
    /// Lecture refusée par le magasin.
    #[error("lecture de l'audit impossible")]
    Lecture {
        /// Explication en clair.
        message: String,
    },
    /// Filtre incohérent.
    #[error("filtre d'audit invalide")]
    FiltreInvalide {
        /// Règle non respectée.
        raison: String,
    },
    /// La chaîne est rompue ; `index` est la première entrée compromise.
    #[error("chaîne d'audit altérée à l'entrée {index}")]
    ChaineAlteree {
        /// Première entrée compromise.
        index: u64,
        /// Ce qui ne correspond pas.
        raison: String,
    },
    /// L'entrée n'existe pas (ou a été purgée).
    #[error("entrée d'audit {index} absente")]
    EntreeAbsente {
        /// Index demandé.
        index: u64,
    },
    /// Encodage impossible.
    #[error("encodage de l'entrée d'audit impossible")]
    Encodage {
        /// Explication en clair.
        raison: String,
    },
    /// Une limite de taille encodée est dépassée ; la taille est vérifiée avant allocation/écriture.
    #[error("limite d'audit dépassée pour {champ} (maximum {maximum} octets)")]
    LimiteDepassee {
        /// Donnée concernée, sans inclure son contenu.
        champ: String,
        /// Limite contractuelle en octets.
        maximum: usize,
    },
    /// Un commit atomique doit contenir au moins un événement d'audit.
    #[error("commit audité refusé : aucun événement d'audit")]
    LotVide,
    /// Le commit audité est refusé par le magasin ; rien n'est écrit.
    #[error("commit audité refusé")]
    Stockage(ErreurStockage),
}

impl std::fmt::Debug for ErreurAudit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErreurAudit::Ouverture { .. } => f.write_str("Ouverture { details: [EXPURGES] }"),
            ErreurAudit::FormatInvalide { .. } => {
                f.write_str("FormatInvalide { details: [EXPURGES] }")
            }
            ErreurAudit::Ecriture { .. } => f.write_str("Ecriture { details: [EXPURGES] }"),
            ErreurAudit::DisquePlein { .. } => f.write_str("DisquePlein { details: [EXPURGES] }"),
            ErreurAudit::Verrouille => f.write_str("Verrouille"),
            ErreurAudit::Lecture { .. } => f.write_str("Lecture { details: [EXPURGES] }"),
            ErreurAudit::FiltreInvalide { .. } => {
                f.write_str("FiltreInvalide { details: [EXPURGES] }")
            }
            ErreurAudit::ChaineAlteree { index, .. } => f
                .debug_struct("ChaineAlteree")
                .field("index", index)
                .finish(),
            ErreurAudit::EntreeAbsente { index } => f
                .debug_struct("EntreeAbsente")
                .field("index", index)
                .finish(),
            ErreurAudit::Encodage { .. } => f.write_str("Encodage { details: [EXPURGES] }"),
            ErreurAudit::LimiteDepassee { champ, maximum } => f
                .debug_struct("LimiteDepassee")
                .field("champ", champ)
                .field("maximum_octets", maximum)
                .finish(),
            ErreurAudit::LotVide => f.write_str("LotVide"),
            ErreurAudit::Stockage(_) => f.write_str("Stockage { details: [EXPURGES] }"),
        }
    }
}

/// Erreur de l'export Git (J7, contrat WP701 §3.4 ; corps : WP719).
///
/// Aucun message ne contient une valeur de configuration.
///
/// ```
/// use std::path::PathBuf;
/// use nos_store::erreurs::ErreurGit;
///
/// let e = ErreurGit::Verrouille { chemin: PathBuf::from("depot/.git/index.lock") };
/// assert_eq!(e.to_string(), "dépôt Git verrouillé");
/// ```
#[derive(Clone, PartialEq, Eq, Error)]
pub enum ErreurGit {
    /// Le dossier n'est pas un dépôt Git utilisable.
    #[error("dépôt Git invalide")]
    DepotInvalide {
        /// Dossier du dépôt.
        chemin: PathBuf,
        /// Explication en clair.
        raison: String,
    },
    /// La branche d'export n'existe pas dans un dépôt non vide.
    #[error("branche Git absente")]
    BrancheAbsente {
        /// Nom de la branche.
        branche: String,
    },
    /// Erreur du dépôt (objets, références).
    #[error("opération du dépôt Git impossible")]
    Depot {
        /// Explication en clair.
        message: String,
    },
    /// La tête de la branche n'est pas le dernier commit écrit par l'export.
    #[error("conflit sur la branche d'export")]
    Conflit {
        /// Nom de la branche.
        branche: String,
    },
    /// Écriture d'un objet ou d'une référence impossible.
    #[error("écriture Git impossible")]
    Ecriture {
        /// Explication en clair.
        message: String,
    },
    /// Une valeur sensible n'est pas masquée après masquage ; rien n'est écrit.
    #[error("secret détecté : export refusé")]
    SecretDetecte {
        /// Fichier relatif concerné (jamais la valeur).
        fichier: String,
    },
    /// Lecture du dépôt impossible.
    #[error("lecture Git impossible")]
    Lecture {
        /// Explication en clair.
        message: String,
    },
    /// Nom de fichier impossible (composant vide, `.`, `..`, trop long, hors arborescence).
    #[error("chemin invalide")]
    CheminInvalide {
        /// Chemin refusé.
        chemin: String,
        /// Règle non respectée.
        raison: String,
    },
    /// Encodage XML impossible.
    #[error("encodage Git impossible")]
    Encodage {
        /// Fichier relatif concerné.
        fichier: String,
        /// Explication en clair.
        raison: String,
    },
    /// Un verrou Git (`index.lock`, verrou de référence) est présent ; rien n'est écrit.
    #[error("dépôt Git verrouillé")]
    Verrouille {
        /// Fichier de verrou trouvé.
        chemin: PathBuf,
    },
    /// La file d'export est arrêtée.
    #[error("file d'export Git arrêtée")]
    FileArretee,
    /// La source des instantanés (magasin) a échoué.
    #[error("source des instantanés : {message}")]
    Source {
        /// Explication en clair.
        message: String,
    },
    /// Une limite de taille ou de nombre a été dépassée avant allocation ou décodage.
    #[error("limite Git dépassée pour {champ} (maximum {maximum})")]
    LimiteDepassee {
        /// Donnée concernée, sans inclure son contenu.
        champ: String,
        /// Limite contractuelle.
        maximum: usize,
    },
}

impl std::fmt::Debug for ErreurGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ErreurGit::DepotInvalide { .. } => f.write_str("DepotInvalide { details: [EXPURGES] }"),
            ErreurGit::BrancheAbsente { .. } => {
                f.write_str("BrancheAbsente { details: [EXPURGES] }")
            }
            ErreurGit::Depot { .. } => f.write_str("Depot { details: [EXPURGES] }"),
            ErreurGit::Conflit { .. } => f.write_str("Conflit { details: [EXPURGES] }"),
            ErreurGit::Ecriture { .. } => f.write_str("Ecriture { details: [EXPURGES] }"),
            ErreurGit::SecretDetecte { .. } => f.write_str("SecretDetecte { details: [EXPURGES] }"),
            ErreurGit::Lecture { .. } => f.write_str("Lecture { details: [EXPURGES] }"),
            ErreurGit::CheminInvalide { .. } => {
                f.write_str("CheminInvalide { details: [EXPURGES] }")
            }
            ErreurGit::Encodage { .. } => f.write_str("Encodage { details: [EXPURGES] }"),
            ErreurGit::Verrouille { .. } => f.write_str("Verrouille { details: [EXPURGES] }"),
            ErreurGit::FileArretee => f.write_str("FileArretee"),
            ErreurGit::Source { .. } => f.write_str("Source { details: [EXPURGES] }"),
            ErreurGit::LimiteDepassee { champ, maximum } => f
                .debug_struct("LimiteDepassee")
                .field("champ", champ)
                .field("maximum", maximum)
                .finish(),
        }
    }
}
