//! Suivi de bout en bout d'une transaction (contrat de WP106, `BRIEF-SIG-4`).
//!
//! Chaque transaction porte un [`IdTransaction`] et laisse deux traces :
//!
//! - des **étendues** `tracing` : une étendue racine [`ETENDUE_TRANSACTION`] (champs
//!   [`CHAMP_TRANSACTION_ID`], [`CHAMP_EQUIPEMENT`], [`CHAMP_EMPREINTE_PLAN`]) et, dedans, **une étendue
//!   enfant par étape réellement exécutée**, nommée par l'une des constantes `ETENDUE_*` ci-dessous,
//!   ouverte et fermée dans l'ordre d'exécution ;
//! - une [`Chronologie`] rendue dans le [`RapportApplication`](crate::application::RapportApplication) :
//!   la même suite d'étapes, avec début, durée et résultat.
//!
//! # Étendues
//!
//! | Constante | Nom | Quand |
//! |---|---|---|
//! | [`ETENDUE_TRANSACTION`] | `transaction` | racine, de la première vérification à la fin |
//! | [`ETENDUE_CONTROLE_PLAN`] | `controle_plan` | empreinte attendue, plan et équipement concordants, copie à la version de base, plan vide ou non |
//! | [`ETENDUE_CONNEXION`] | `connexion` | ouverture de la session (SSH, `<hello>`) |
//! | [`ETENDUE_VERROU`] | `verrou` | étape `Verrouiller` |
//! | [`ETENDUE_CONTROLE_SYNCHRO`] | `controle_synchro` | étape `ControlerSynchro` (`get-config` de contrôle, comparé à la copie) |
//! | [`ETENDUE_ENVOI`] | `envoi` | étape `Editer` (`edit-config`) |
//! | [`ETENDUE_VALIDATION`] | `validation` | étape `Valider` (`validate`) |
//! | [`ETENDUE_COMMIT`] | `commit` | étape `ValiderCandidat` (`commit`) |
//! | [`ETENDUE_DEVERROUILLAGE`] | `deverrouillage` | étape `Deverrouiller`, ou `unlock` de nettoyage après un échec |
//! | [`ETENDUE_ABANDON`] | `abandon` | `discard-changes` de nettoyage après un échec (ajout du contrat WP106) |
//! | [`ETENDUE_RELECTURE`] | `relecture` | `get-config` de vérification |
//! | [`ETENDUE_ENREGISTREMENT`] | `enregistrement` | commit du magasin (M3), et marqueurs de début et de clôture |
//!
//! Le calcul du plan ([`calculer_plan`](crate::plan::calculer_plan)) est pur : il n'ouvre aucune étendue.
//! La fermeture de la session (`close-session`) se fait dans l'étendue racine, sans étendue propre ;
//! elle apparaît dans [`RapportApplication::envoye`](crate::application::RapportApplication::envoye).
//!
//! # Échec
//!
//! Une étape qui échoue émet un événement de niveau `ERROR`, **dans l'étendue de l'étape**, avec les
//! champs [`CHAMP_EQUIPEMENT`], [`CHAMP_ETAPE`] (le nom de l'étendue), [`CHAMP_EFFET`] (voir
//! [`EffetSurEquipement::etiquette`](crate::erreurs::EffetSurEquipement::etiquette)) et
//! [`CHAMP_ERROR_TAG`] quand une `<rpc-error>` existe (`error-tag` de la première `<rpc-error>`
//! de sévérité `error`). Un nettoyage qui échoue (`discard-changes`, `unlock`) émet un événement
//! `WARN` de mêmes champs ; il ne remplace jamais l'erreur d'origine. À la fin, l'étendue racine
//! reçoit le champ [`CHAMP_RESULTAT`] : [`RESULTAT_APPLIQUE`], [`RESULTAT_RIEN_A_FAIRE`] ou
//! [`RESULTAT_ECHEC`].
//!
//! # Aucun secret
//!
//! Aucun champ ni message `tracing` ne contient de mot de passe, de nom d'utilisateur, d'octets de
//! configuration ni d'octets d'un message NETCONF : seulement des identifiants, des noms d'étape, des
//! tailles (en octets), des empreintes et des étiquettes d'erreur. `BRIEF-SEC-1`.
//!
//! # Identifiant dans l'historique
//!
//! Le magasin (M3) n'a pas de champ « identifiant de transaction » : [`message_de_commit`] l'écrit
//! en dernière ligne du message du commit (`transaction <16 chiffres hexadécimaux>`), et
//! [`IdTransaction::depuis_message`] le relit. C'est ce qui relie une version de l'historique à ses
//! étendues `tracing` (`BRIEF-SIG-3`, `BRIEF-SIG-4`).
//!
//! # Marqueur d'intention
//!
//! Avant d'ouvrir la connexion, `appliquer_plan` écrit un commit **sans changement** dont le message
//! est [`message_debut`] ; sur chaque échec il écrit au mieux un commit de fin ([`message_echec`]) ;
//! le commit final de succès ([`message_de_commit`]) clôt aussi. Une transaction est **à résoudre**
//! (voir [`transactions_inachevees`]) dans trois cas : son début n'a aucune fin (arrêt brutal, futur
//! abandonné) ; elle a échoué avec un effet `incertain` ; elle a échoué avec un effet `modifie`.
//! Une transaction à résoudre bloque `appliquer_plan` (`TransactionInachevee`) et est signalée par
//! `check-sync`. Les marqueurs ne portent aucun changement de config.
//!
//! La résolution est **explicite**, jamais devinée d'après un texte : [`cloturer_transactions_inachevees`]
//! écrit un commit [`message_cloture`] par transaction à résoudre. Elle est appelée par la commande
//! `sync-from` de WP125 après un `synchroniser_depuis` réussi, **y compris « inchangé »**, et par la
//! commande d'acquittement manuel `equipement <id> acquitter`. `check-sync` combiné à
//! `transactions_inachevees` se fait dans `nos-north` (WP125), pas dans `nos-devices`. Dans
//! `historique`, les commits-marqueurs (début, échec, clôture) sont masqués sans `--equipement`, sauf
//! option ; aucun test ne suppose que la version suivante est `n + 1`.
//!
//! ```
//! use nos_txn::suivi::{message_de_commit, IdTransaction};
//!
//! let id = IdTransaction::depuis_valeur(0x1a2b);
//! assert_eq!(id.to_string(), "0000000000001a2b");
//! let message = message_de_commit("ajoute lo1", id);
//! assert_eq!(message, "ajoute lo1\n\ntransaction 0000000000001a2b");
//! assert_eq!(IdTransaction::depuis_message(&message), Some(id));
//! ```

use std::fmt;
use std::str::FromStr;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_store::moteur::{Horodatage, IdEquipement, Magasin, NumeroCommit};

use crate::erreurs::{EffetSurEquipement, ErreurTxn};
use crate::plan::EmpreintePlan;

/// Nom de l'étendue racine d'une transaction.
pub const ETENDUE_TRANSACTION: &str = "transaction";
/// Étendue du contrôle du plan avant toute connexion.
pub const ETENDUE_CONTROLE_PLAN: &str = "controle_plan";
/// Étendue de l'ouverture de la session.
pub const ETENDUE_CONNEXION: &str = "connexion";
/// Étendue de l'étape `Verrouiller` (`lock`).
pub const ETENDUE_VERROU: &str = "verrou";
/// Étendue de l'étape `ControlerSynchro` : `get-config` de contrôle avant l'envoi.
pub const ETENDUE_CONTROLE_SYNCHRO: &str = "controle_synchro";
/// Étendue de l'étape `Editer` (`edit-config`).
pub const ETENDUE_ENVOI: &str = "envoi";
/// Étendue de l'étape `Valider` (`validate`).
pub const ETENDUE_VALIDATION: &str = "validation";
/// Étendue de l'étape `ValiderCandidat` (`commit`).
pub const ETENDUE_COMMIT: &str = "commit";
/// Étendue de l'étape `Deverrouiller` (`unlock`), y compris le nettoyage après un échec.
pub const ETENDUE_DEVERROUILLAGE: &str = "deverrouillage";
/// Étendue du `discard-changes` de nettoyage après un échec. Ajout du contrat WP106 : sans elle, un
/// nettoyage serait invisible dans le suivi.
pub const ETENDUE_ABANDON: &str = "abandon";
/// Étendue de la relecture de vérification (`get-config`).
pub const ETENDUE_RELECTURE: &str = "relecture";
/// Étendue de l'enregistrement de la nouvelle config dans le magasin.
pub const ETENDUE_ENREGISTREMENT: &str = "enregistrement";

/// Champ de l'étendue racine : identifiant de la transaction (16 chiffres hexadécimaux).
pub const CHAMP_TRANSACTION_ID: &str = "transaction_id";
/// Champ de l'étendue racine et des événements : nom de l'équipement.
pub const CHAMP_EQUIPEMENT: &str = "equipement";
/// Champ de l'étendue racine : empreinte du plan (64 chiffres hexadécimaux).
pub const CHAMP_EMPREINTE_PLAN: &str = "empreinte_plan";
/// Champ des événements d'échec : nom de l'étape (celui de son étendue).
pub const CHAMP_ETAPE: &str = "etape";
/// Champ des événements d'échec : `error-tag` de la première `<rpc-error>` de sévérité `error`.
pub const CHAMP_ERROR_TAG: &str = "error_tag";
/// Champ des événements d'échec : effet sur l'équipement (`inchange`, `incertain`, `modifie`).
pub const CHAMP_EFFET: &str = "effet";
/// Champ de l'étendue racine, rempli à la fin : issue de la transaction.
pub const CHAMP_RESULTAT: &str = "resultat";
/// Valeur de [`CHAMP_RESULTAT`] : le plan a été appliqué et la copie enregistrée.
pub const RESULTAT_APPLIQUE: &str = "applique";
/// Valeur de [`CHAMP_RESULTAT`] : plan vide, rien n'a été envoyé ni enregistré.
pub const RESULTAT_RIEN_A_FAIRE: &str = "rien à faire";
/// Valeur de [`CHAMP_RESULTAT`] : la transaction a échoué (voir l'événement `ERROR`).
pub const RESULTAT_ECHEC: &str = "echec";

/// Identifiant d'une transaction : un `u64` unique dans le processus.
///
/// `Display` : 16 chiffres hexadécimaux minuscules, complétés par des zéros à gauche.
/// [`IdTransaction::nouveau`] rend des identifiants **strictement croissants** dans un processus ;
/// la valeur est `(32 bits mélangeant les nanosecondes Unix de la première demande et le numéro du
/// processus) × 2^32 + compteur`. L'unicité **garantie** est celle du processus (compteur) ; entre
/// deux commandes lancées dans la même seconde, les nanosecondes et le pid les distinguent (collision
/// possible seulement si les 32 bits mélangés coïncident, environ une chance sur 4 milliards).
/// L'identifiant se retrouve dans l'historique du magasin, voir [`message_de_commit`].
///
/// ```
/// use nos_txn::suivi::IdTransaction;
///
/// let a = IdTransaction::nouveau();
/// let b = IdTransaction::nouveau();
/// assert!(b > a);
/// assert_eq!(a.to_string().len(), 16);
/// assert_eq!(a.to_string().parse::<IdTransaction>().ok(), Some(a));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdTransaction(u64);

impl IdTransaction {
    /// Nouvel identifiant, strictement supérieur à tous ceux déjà rendus dans ce processus (sûr
    /// entre fils). Seule fonction non pure de la création d'un plan (un compteur atomique) :
    /// `calculer_plan` reste déterministe sur `charge`, `etapes` et `empreinte`, pas sur `id`.
    ///
    /// ```
    /// use nos_txn::suivi::IdTransaction;
    ///
    /// assert_ne!(IdTransaction::nouveau(), IdTransaction::nouveau());
    /// ```
    pub fn nouveau() -> IdTransaction {
        static BASE: OnceLock<u64> = OnceLock::new();
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let base = *BASE.get_or_init(|| {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos() as u64)
                .unwrap_or(0);
            let pid = u64::from(std::process::id());
            let haut = (nanos ^ pid.wrapping_mul(0x9E37_79B1)) & 0xFFFF_FFFF;
            haut << 32
        });
        IdTransaction(base.wrapping_add(COMPTEUR.fetch_add(1, Ordering::Relaxed)))
    }

    /// Construit un identifiant à partir de sa valeur (tests, relecture de l'historique).
    ///
    /// ```
    /// use nos_txn::suivi::IdTransaction;
    ///
    /// assert_eq!(IdTransaction::depuis_valeur(255).valeur(), 255);
    /// ```
    pub fn depuis_valeur(valeur: u64) -> IdTransaction {
        IdTransaction(valeur)
    }

    /// La valeur numérique.
    ///
    /// ```
    /// use nos_txn::suivi::IdTransaction;
    ///
    /// assert_eq!(IdTransaction::depuis_valeur(7).valeur(), 7);
    /// ```
    pub fn valeur(&self) -> u64 {
        self.0
    }

    /// Relit l'identifiant écrit par [`message_de_commit`] (commit de succès) : la **dernière** ligne
    /// du message, sans les sauts de ligne finaux, doit être exactement `transaction ` suivi de 16
    /// chiffres hexadécimaux (minuscules ou majuscules) ; sinon `None`. Aucune autre ligne n'est
    /// regardée. Ne reconnaît pas les marqueurs de début et d'échec : voir [`analyser_message`].
    ///
    /// ```
    /// use nos_txn::suivi::IdTransaction;
    ///
    /// assert_eq!(
    ///     IdTransaction::depuis_message("sync-from r1\n\ntransaction 00000000000000ff\n"),
    ///     Some(IdTransaction::depuis_valeur(255))
    /// );
    /// assert_eq!(IdTransaction::depuis_message("sans identifiant"), None);
    /// ```
    pub fn depuis_message(message: &str) -> Option<IdTransaction> {
        match analyser_message(message)? {
            MarqueTransaction {
                id,
                genre: GenreMarque::Succes,
            } => Some(id),
            _ => None,
        }
    }
}

impl fmt::Display for IdTransaction {
    /// 16 chiffres hexadécimaux minuscules (`{:016x}`).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:016x}", self.0)
    }
}

impl FromStr for IdTransaction {
    type Err = ErreurTxn;

    /// Lit exactement 16 chiffres hexadécimaux (minuscules ou majuscules), sans préfixe ni blanc ;
    /// aller-retour avec `Display`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurTxn::IdentifiantInvalide`] avec le texte reçu.
    fn from_str(texte: &str) -> Result<IdTransaction, ErreurTxn> {
        if texte.len() != 16 || !texte.bytes().all(|o| o.is_ascii_hexdigit()) {
            return Err(ErreurTxn::IdentifiantInvalide {
                texte: texte.to_owned(),
                raison: "16 chiffres hexadécimaux attendus".to_owned(),
            });
        }
        u64::from_str_radix(texte, 16)
            .map(IdTransaction)
            .map_err(|e| ErreurTxn::IdentifiantInvalide {
                texte: texte.to_owned(),
                raison: e.to_string(),
            })
    }
}

/// Message du commit du magasin pour une transaction : `message` (celui de l'utilisateur), une ligne
/// vide, puis `transaction <id>`. Si `message` est vide : `transaction <id>` seul. Le message de
/// l'utilisateur est recopié tel quel (aucune troncature). C'est la seule façon de retrouver
/// l'identifiant de transaction d'une version de l'historique (`BRIEF-SIG-3`).
///
/// ```
/// use nos_txn::suivi::{message_de_commit, IdTransaction};
///
/// let id = IdTransaction::depuis_valeur(1);
/// assert_eq!(message_de_commit("", id), "transaction 0000000000000001");
/// assert_eq!(message_de_commit("j1", id), "j1\n\ntransaction 0000000000000001");
/// ```
pub fn message_de_commit(message: &str, id: IdTransaction) -> String {
    if message.is_empty() {
        format!("transaction {id}")
    } else {
        format!("{message}\n\ntransaction {id}")
    }
}

/// Message du commit de **début** (marqueur d'intention) :
/// `transaction <id> : début (équipement <équipement>, empreinte <64 chiffres hexadécimaux>)`, une
/// seule ligne. Écrit avant l'ouverture de la connexion, dans un commit sans changement.
///
/// ```
/// use nos_store::moteur::IdEquipement;
/// use nos_txn::plan::EmpreintePlan;
/// use nos_txn::suivi::{message_debut, IdTransaction};
///
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let m = message_debut(
///     IdTransaction::depuis_valeur(1),
///     &IdEquipement::nouveau("r1")?,
///     &EmpreintePlan::depuis_octets([0; 32]),
/// );
/// assert!(m.starts_with("transaction 0000000000000001 : début (équipement r1, empreinte 00"));
/// # Ok(()) }
/// ```
pub fn message_debut(
    id: IdTransaction,
    equipement: &IdEquipement,
    empreinte: &EmpreintePlan,
) -> String {
    format!("transaction {id} : début (équipement {equipement}, empreinte {empreinte})")
}

/// Message du commit de **clôture sur échec** : `transaction <id> : échec (effet <étiquette>)`, où
/// l'étiquette est celle de [`EffetSurEquipement::etiquette`]. Écrit au mieux (une erreur d'écriture
/// est un `WARN`, jamais un remplacement de l'erreur d'origine).
///
/// ```
/// use nos_txn::erreurs::EffetSurEquipement;
/// use nos_txn::suivi::{message_echec, IdTransaction};
///
/// assert_eq!(
///     message_echec(IdTransaction::depuis_valeur(1), EffetSurEquipement::Incertain),
///     "transaction 0000000000000001 : échec (effet incertain)"
/// );
/// ```
pub fn message_echec(id: IdTransaction, effet: EffetSurEquipement) -> String {
    format!("transaction {id} : échec (effet {})", effet.etiquette())
}

/// Message du commit de **clôture explicite** : `transaction <id> : clôture (<raison>)`. `raison`
/// tient sur une ligne (les sauts de ligne sont remplacés par une espace). Voir
/// [`cloturer_transactions_inachevees`].
///
/// ```
/// use nos_txn::suivi::{message_cloture, IdTransaction};
///
/// assert_eq!(
///     message_cloture(IdTransaction::depuis_valeur(1), "sync-from r1"),
///     "transaction 0000000000000001 : clôture (sync-from r1)"
/// );
/// ```
pub fn message_cloture(id: IdTransaction, raison: &str) -> String {
    format!(
        "transaction {id} : clôture ({})",
        raison.replace(['\n', '\r'], " ")
    )
}

/// Nature d'un message de commit relié à une transaction.
///
/// ```
/// use nos_txn::suivi::GenreMarque;
///
/// assert_ne!(GenreMarque::Succes, GenreMarque::Echec { effet: "inchange".to_owned() });
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenreMarque {
    /// Marqueur de début ([`message_debut`]).
    Debut {
        /// Équipement visé (texte, tel qu'écrit).
        equipement: String,
        /// Empreinte du plan (64 chiffres hexadécimaux, telle qu'écrite).
        empreinte: String,
    },
    /// Clôture sur échec ([`message_echec`]).
    Echec {
        /// Étiquette de l'effet (`inchange`, `incertain`, `modifie`).
        effet: String,
    },
    /// Commit de succès ([`message_de_commit`]).
    Succes,
    /// Clôture explicite ([`message_cloture`]).
    Cloture {
        /// Raison écrite par l'appelant.
        raison: String,
    },
}

/// Une transaction reconnue dans le message d'un commit.
///
/// ```
/// use nos_txn::suivi::{analyser_message, GenreMarque, IdTransaction};
///
/// let m = analyser_message("transaction 0000000000000002 : échec (effet modifie)");
/// assert_eq!(
///     m.map(|m| (m.id, m.genre)),
///     Some((IdTransaction::depuis_valeur(2), GenreMarque::Echec { effet: "modifie".to_owned() }))
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarqueTransaction {
    /// Identifiant de transaction.
    pub id: IdTransaction,
    /// Début, échec ou succès.
    pub genre: GenreMarque,
}

/// Reconnaît, dans la **dernière ligne** d'un message de commit (sauts de ligne finaux ignorés), un
/// des quatre formats : `transaction <id>` (succès), `transaction <id> : début (équipement <eq>,
/// empreinte <hex>)`, `transaction <id> : échec (effet <effet>)`, `transaction <id> : clôture
/// (<raison>)`. Tout autre texte : `None`.
///
/// ```
/// use nos_txn::suivi::{analyser_message, GenreMarque};
///
/// assert!(analyser_message("rien").is_none());
/// let m = analyser_message("j1\n\ntransaction 0000000000000003");
/// assert_eq!(m.map(|m| m.genre), Some(GenreMarque::Succes));
/// ```
pub fn analyser_message(message: &str) -> Option<MarqueTransaction> {
    let ligne = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let reste = ligne.strip_prefix("transaction ")?;
    if reste.len() < 16 || !reste.is_char_boundary(16) {
        return None;
    }
    let (hex, suite) = reste.split_at(16);
    let id = hex.parse::<IdTransaction>().ok()?;
    let genre = if suite.is_empty() {
        GenreMarque::Succes
    } else if let Some(corps) = suite
        .strip_prefix(" : début (équipement ")
        .and_then(|s| s.strip_suffix(')'))
    {
        let (equipement, empreinte) = corps.split_once(", empreinte ")?;
        GenreMarque::Debut {
            equipement: equipement.to_owned(),
            empreinte: empreinte.to_owned(),
        }
    } else if let Some(raison) = suite
        .strip_prefix(" : clôture (")
        .and_then(|s| s.strip_suffix(')'))
    {
        GenreMarque::Cloture {
            raison: raison.to_owned(),
        }
    } else {
        let effet = suite
            .strip_prefix(" : échec (effet ")
            .and_then(|s| s.strip_suffix(')'))?;
        GenreMarque::Echec {
            effet: effet.to_owned(),
        }
    };
    Some(MarqueTransaction { id, genre })
}

/// Où en est une transaction à résoudre.
///
/// ```
/// use nos_txn::suivi::EtatTransaction;
///
/// assert_ne!(EtatTransaction::Ouverte, EtatTransaction::EchecModifie);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EtatTransaction {
    /// Début sans fin : arrêt brutal ou futur abandonné.
    Ouverte,
    /// Échec avec un effet `incertain` sur l'équipement.
    EchecIncertain,
    /// Échec avec un effet `modifie` sur l'équipement.
    EchecModifie,
}

/// Une transaction à résoudre (début sans fin, ou échec `incertain` / `modifie`, sans clôture).
///
/// ```no_run
/// # fn exemple(t: nos_txn::suivi::TransactionInachevee) {
/// println!("{} sur {} depuis le commit {} : {:?}", t.id, t.equipement, t.commit, t.etat);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransactionInachevee {
    /// Identifiant de la transaction.
    pub id: IdTransaction,
    /// Équipement visé.
    pub equipement: IdEquipement,
    /// Empreinte du plan annoncée au début.
    pub empreinte: EmpreintePlan,
    /// Commit du marqueur de début.
    pub commit: NumeroCommit,
    /// Auteur du marqueur de début.
    pub auteur: String,
    /// Heure du marqueur de début.
    pub horodatage: Horodatage,
    /// Pourquoi elle est à résoudre.
    pub etat: EtatTransaction,
}

/// Les transactions à résoudre, du plus récent au plus ancien, éventuellement limitées à un
/// équipement. Lit le journal (`Magasin::journal`, du plus récent au plus ancien) ; ne modifie rien.
///
/// Parcours du plus récent au plus ancien, sur les messages reconnus par [`analyser_message`] : un
/// succès, une clôture, ou un échec d'effet `inchange` d'une transaction la **termine** ; un échec
/// d'effet `incertain` ou `modifie` la marque `EchecIncertain` / `EchecModifie` (sauf si une
/// clôture, plus récente, l'a déjà terminée) ; son marqueur de début (qui donne l'équipement et
/// l'empreinte) est rendu si elle n'est pas terminée. Un début sans aucune fin est `Ouverte`. Aucune
/// autre cause ne clôt (pas de lecture du texte `sync-from`). Un message illisible est ignoré.
/// `check-sync` signale la **première** entrée d'état `EchecIncertain` ou `EchecModifie` (la dernière
/// transaction à effet) et toutes les `Ouverte`. Complexité `O(nombre de commits)` en J1 (point
/// ouvert : index).
///
/// # Erreurs
///
/// [`ErreurTxn::Stockage`] (lecture du journal).
///
/// ```no_run
/// use nos_store::moteur::Magasin;
/// use nos_txn::suivi::transactions_inachevees;
///
/// # fn exemple(magasin: &Magasin) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// for t in transactions_inachevees(magasin, None)? {
///     println!("transaction {} à résoudre sur {} ({:?})", t.id, t.equipement, t.etat);
/// }
/// # Ok(()) }
/// ```
pub fn transactions_inachevees(
    magasin: &Magasin,
    equipement: Option<&IdEquipement>,
) -> Result<Vec<TransactionInachevee>, ErreurTxn> {
    let mut transactions = crate::transaction::transactions_multiples_inachevees(magasin)?;
    if let Some(equipement) = equipement {
        transactions.retain(|transaction| &transaction.equipement == equipement);
    }
    Ok(transactions)
}

/// Clôture **explicitement** toutes les transactions à résoudre de `equipement` : un commit sans
/// changement `transaction <id> : clôture (<raison>)` ([`message_cloture`]) par transaction rendue
/// par [`transactions_inachevees`] pour cet équipement. Rend les numéros des commits écrits (liste
/// vide s'il n'y avait rien : aucun commit). Les commits ont pour auteur `auteur` (non vide) et pour
/// heure `horodatage`.
///
/// Appelée par la commande `sync-from` de WP125 après un `synchroniser_depuis` réussi (y compris
/// « inchangé »), et par la commande `equipement <id> acquitter`. Idempotente : un second appel ne
/// trouve plus rien. N'écrit aucun changement de config.
///
/// # Erreurs
///
/// [`ErreurTxn::Stockage`] (lecture ou écriture ; les commits déjà écrits restent écrits).
///
/// ```no_run
/// use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
/// use nos_txn::suivi::cloturer_transactions_inachevees;
///
/// # fn exemple(magasin: &Magasin, r1: &IdEquipement) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let commits = cloturer_transactions_inachevees(magasin, r1, "alice", Horodatage(1), "sync-from r1")?;
/// println!("{} transaction(s) close(s)", commits.len());
/// # Ok(()) }
/// ```
pub fn cloturer_transactions_inachevees(
    magasin: &Magasin,
    equipement: &IdEquipement,
    auteur: &str,
    horodatage: Horodatage,
    raison: &str,
) -> Result<Vec<NumeroCommit>, ErreurTxn> {
    let inachevees = transactions_inachevees(magasin, Some(equipement))?;
    if inachevees.is_empty() {
        return Ok(Vec::new());
    }

    let mut numeros = Vec::with_capacity(inachevees.len());
    let journal = magasin
        .journal(&nos_store::historique::FiltreJournal::default())
        .map_err(ErreurTxn::Stockage)?;
    for t in inachevees {
        let est_j2 = journal.iter().any(|c| {
            c.message.starts_with("cible ")
                && analyser_message(&c.message).is_some_and(|m| m.id == t.id)
        });
        let msg = if est_j2 {
            crate::transaction::message_cloture_equipement(t.id, equipement, raison)
        } else {
            message_cloture(t.id, raison)
        };
        let commit = nos_store::moteur::NouveauCommit {
            auteur: auteur.to_owned(),
            message: msg,
            horodatage,
            changements: Vec::new(),
        };
        let num = magasin
            .valider_commit(commit)
            .map_err(ErreurTxn::Stockage)?;
        numeros.push(num);
    }

    Ok(numeros)
}

/// Une étape de la chronologie.
///
/// `etape` est le nom de l'étendue (`connexion`, `envoi`…). `debut` se compte depuis le début de la
/// transaction (de la première vérification de `appliquer_plan`). `resultat` vaut `Ok(())` ou le
/// texte de l'erreur (sans contenu de configuration).
///
/// ```
/// use std::time::Duration;
/// use nos_txn::suivi::EvenementSuivi;
///
/// let e = EvenementSuivi {
///     etape: "envoi",
///     debut: Duration::from_millis(3),
///     duree: Duration::from_millis(12),
///     resultat: Ok(()),
/// };
/// assert!(e.resultat.is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvenementSuivi {
    /// Nom de l'étape (l'une des constantes `ETENDUE_*`, sauf la racine).
    pub etape: &'static str,
    /// Instant de début, depuis le début de la transaction.
    pub debut: Duration,
    /// Durée de l'étape.
    pub duree: Duration,
    /// Issue de l'étape : `Ok(())` ou le texte de l'erreur.
    pub resultat: Result<(), String>,
}

/// Les étapes d'une transaction, dans l'ordre où elles ont **commencé**.
///
/// Ne contient que les étapes réellement exécutées. Les nettoyages (`abandon`, `deverrouillage`
/// après un échec) y figurent aussi ; sur un échec la chronologie n'est pas rendue (l'erreur est
/// rendue seule) : elle se lit alors dans les étendues `tracing`.
///
/// ```
/// use nos_txn::suivi::Chronologie;
///
/// let c = Chronologie::default();
/// assert!(c.0.is_empty());
/// assert!(c.etapes().is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Chronologie(pub Vec<EvenementSuivi>);

impl Chronologie {
    /// Les noms des étapes, dans l'ordre.
    ///
    /// ```
    /// use std::time::Duration;
    /// use nos_txn::suivi::{Chronologie, EvenementSuivi};
    ///
    /// let c = Chronologie(vec![EvenementSuivi {
    ///     etape: "connexion",
    ///     debut: Duration::ZERO,
    ///     duree: Duration::from_millis(1),
    ///     resultat: Ok(()),
    /// }]);
    /// assert_eq!(c.etapes(), vec!["connexion"]);
    /// ```
    pub fn etapes(&self) -> Vec<&'static str> {
        self.0.iter().map(|e| e.etape).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::moteur::NouveauCommit;

    // exigence: BRIEF-SIG-4
    #[test]
    fn unicite_dix_mille_tirages() {
        use std::collections::HashSet;
        let mut vus = HashSet::with_capacity(10_000);
        for _ in 0..10_000 {
            let id = IdTransaction::nouveau();
            assert!(vus.insert(id));
        }
        assert_eq!(vus.len(), 10_000);
    }

    // exigence: NSO-TXN-ATOMIQUE-02, NSO-TXN-PROGRESSION-03
    #[test]
    fn suivi_transactions_inachevees_etats_et_ordre() {
        let magasin = Magasin::en_memoire().unwrap();
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let emp = EmpreintePlan::depuis_octets([0u8; 32]);

        // 1. Transaction 1: Debut + Echec(Incertain)
        let id1 = IdTransaction::nouveau();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_debut(id1, &r1, &emp),
                horodatage: Horodatage(1),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_echec(id1, EffetSurEquipement::Incertain),
                horodatage: Horodatage(2),
                changements: Vec::new(),
            })
            .unwrap();

        // 2. Transaction 2: Debut seul (Ouverte)
        let id2 = IdTransaction::nouveau();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "bob".to_owned(),
                message: message_debut(id2, &r1, &emp),
                horodatage: Horodatage(3),
                changements: Vec::new(),
            })
            .unwrap();

        // 3. Transaction 3: Debut + Echec(Modifie)
        let id3 = IdTransaction::nouveau();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "charlie".to_owned(),
                message: message_debut(id3, &r1, &emp),
                horodatage: Horodatage(4),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "charlie".to_owned(),
                message: message_echec(id3, EffetSurEquipement::Modifie),
                horodatage: Horodatage(5),
                changements: Vec::new(),
            })
            .unwrap();

        // 4. Transaction 4: Debut + Echec(Inchange) -> Terminée
        let id4 = IdTransaction::nouveau();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "dave".to_owned(),
                message: message_debut(id4, &r1, &emp),
                horodatage: Horodatage(6),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "dave".to_owned(),
                message: message_echec(id4, EffetSurEquipement::Inchange),
                horodatage: Horodatage(7),
                changements: Vec::new(),
            })
            .unwrap();

        // 5. Transaction 5: Debut + Succes -> Terminée
        let id5 = IdTransaction::nouveau();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "eve".to_owned(),
                message: message_debut(id5, &r1, &emp),
                horodatage: Horodatage(8),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "eve".to_owned(),
                message: message_de_commit("ok", id5),
                horodatage: Horodatage(9),
                changements: Vec::new(),
            })
            .unwrap();

        let inachevees = transactions_inachevees(&magasin, Some(&r1)).unwrap();
        // Doit contenir id3 (EchecModifie), id2 (Ouverte), id1 (EchecIncertain) dans cet ordre
        assert_eq!(inachevees.len(), 3);
        assert_eq!(inachevees[0].id, id3);
        assert_eq!(inachevees[0].etat, EtatTransaction::EchecModifie);
        assert_eq!(inachevees[1].id, id2);
        assert_eq!(inachevees[1].etat, EtatTransaction::Ouverte);
        assert_eq!(inachevees[2].id, id1);
        assert_eq!(inachevees[2].etat, EtatTransaction::EchecIncertain);

        // Clôture des transactions
        let clos = cloturer_transactions_inachevees(
            &magasin,
            &r1,
            "admin",
            Horodatage(10),
            "cloture test",
        )
        .unwrap();
        assert_eq!(clos.len(), 3);

        // Deuxième appel idempotent
        let clos2 = cloturer_transactions_inachevees(
            &magasin,
            &r1,
            "admin",
            Horodatage(11),
            "cloture test",
        )
        .unwrap();
        assert!(clos2.is_empty());
        assert!(
            transactions_inachevees(&magasin, Some(&r1))
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn suivi_transaction_inachevee_couvre_tous_les_equipements() {
        let magasin = Magasin::en_memoire().unwrap();
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let r2 = IdEquipement::nouveau("r2").unwrap();
        let id = IdTransaction::nouveau();
        let empreinte = EmpreintePlan::depuis_octets([7; 32]);
        for (index, equipement) in [(&r1, 1), (&r2, 2)] {
            magasin
                .valider_commit(NouveauCommit {
                    auteur: "alice".to_owned(),
                    message: message_debut(id, index, &empreinte),
                    horodatage: Horodatage(equipement),
                    changements: Vec::new(),
                })
                .unwrap();
        }

        let inachevees = transactions_inachevees(&magasin, None).unwrap();
        assert_eq!(inachevees.len(), 2);
        assert!(
            inachevees
                .iter()
                .all(|t| t.id == id && t.etat == EtatTransaction::Ouverte)
        );
        assert!(inachevees.iter().any(|t| t.equipement == r1));
        assert!(inachevees.iter().any(|t| t.equipement == r2));
    }

    // exigence: NSO-TXN-ATOMIQUE-01, NSO-TXN-HORSBANDE-01
    #[test]
    fn suivi_filtre_les_marqueurs_j2_par_equipement_et_garde_les_echecs_a_effet() {
        let magasin = Magasin::en_memoire().unwrap();
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let r2 = IdEquipement::nouveau("r2").unwrap();
        let id = IdTransaction::depuis_valeur(216);
        let empreinte = EmpreintePlan::depuis_octets([8; 32]);
        for (equipement, horodatage) in [(&r1, 1), (&r2, 2)] {
            magasin
                .valider_commit(NouveauCommit {
                    auteur: "alice".into(),
                    message: crate::transaction::message_debut_cible(
                        id, equipement, &empreinte, &empreinte,
                    ),
                    horodatage: Horodatage(horodatage),
                    changements: Vec::new(),
                })
                .unwrap();
        }
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: crate::transaction::message_echec_equipement(
                    id,
                    &r1,
                    crate::erreurs::EffetSurEquipement::Modifie,
                ),
                horodatage: Horodatage(3),
                changements: Vec::new(),
            })
            .unwrap();

        let r1_inachevees = transactions_inachevees(&magasin, Some(&r1)).unwrap();
        assert_eq!(r1_inachevees.len(), 1);
        assert_eq!(r1_inachevees[0].etat, EtatTransaction::EchecModifie);
        assert!(
            transactions_inachevees(&magasin, Some(&r2)).unwrap()[0].etat
                == EtatTransaction::Ouverte
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn succes_final_emporte_sur_un_echec_par_equipement_plus_recent() {
        let magasin = Magasin::en_memoire().unwrap();
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let id = IdTransaction::depuis_valeur(217);
        let empreinte = EmpreintePlan::depuis_octets([9; 32]);
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: crate::transaction::message_debut_cible(id, &r1, &empreinte, &empreinte),
                horodatage: Horodatage(1),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: crate::suivi::message_de_commit("ok", id),
                horodatage: Horodatage(2),
                changements: Vec::new(),
            })
            .unwrap();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".into(),
                message: crate::transaction::message_echec_equipement(
                    id,
                    &r1,
                    crate::erreurs::EffetSurEquipement::Incertain,
                ),
                horodatage: Horodatage(3),
                changements: Vec::new(),
            })
            .unwrap();
        assert!(
            transactions_inachevees(&magasin, Some(&r1))
                .unwrap()
                .is_empty()
        );
    }

    // exigence: BRIEF-SIG-3, BRIEF-SIG-4
    #[test]
    fn test_id_transaction_methodes_et_messages() {
        use std::str::FromStr;

        let id = IdTransaction::depuis_valeur(42);
        assert_eq!(id.valeur(), 42);
        assert_eq!(id.to_string(), "000000000000002a");

        let id_str = IdTransaction::from_str("000000000000002a").unwrap();
        assert_eq!(id_str, id);
        assert!(IdTransaction::from_str("invalide").is_err());

        let r1 = IdEquipement::nouveau("r1").unwrap();
        let emp = EmpreintePlan::depuis_octets([1u8; 32]);

        let msg_deb = message_debut(id, &r1, &emp);
        assert_eq!(IdTransaction::depuis_message(&msg_deb), None);

        let msg_com = message_de_commit("ok", id);
        assert_eq!(IdTransaction::depuis_message(&msg_com), Some(id));

        let msg_com_vide = message_de_commit("", id);
        assert_eq!(msg_com_vide, "transaction 000000000000002a");
        assert_eq!(IdTransaction::depuis_message(&msg_com_vide), Some(id));

        let msg_ech = message_echec(id, EffetSurEquipement::Inchange);
        assert_eq!(IdTransaction::depuis_message(&msg_ech), None);

        let msg_clo = message_cloture(id, "resolu");
        assert_eq!(IdTransaction::depuis_message(&msg_clo), None);

        assert_eq!(IdTransaction::depuis_message("message quelconque"), None);
    }

    // exigence: NSO-TXN-PROGRESSION-03
    #[test]
    fn chronologie_preserve_ordre_et_issue_sans_restituer_le_detail_du_message() {
        let chronologie = Chronologie(vec![
            EvenementSuivi {
                etape: "connexion",
                debut: Duration::ZERO,
                duree: Duration::from_millis(2),
                resultat: Ok(()),
            },
            EvenementSuivi {
                etape: "envoi",
                debut: Duration::from_millis(2),
                duree: Duration::from_millis(5),
                resultat: Err("edit-config refusé".into()),
            },
        ]);
        assert_eq!(chronologie.etapes(), vec!["connexion", "envoi"]);
        assert!(matches!(chronologie.0[0].resultat, Ok(())));
        assert_eq!(chronologie.0[1].duree, Duration::from_millis(5));
        assert!(
            chronologie.0[1]
                .resultat
                .as_ref()
                .unwrap_err()
                .contains("refusé")
        );
    }
}
