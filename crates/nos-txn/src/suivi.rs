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
//! | [`ETENDUE_ENVOI`] | `envoi` | étape `Editer` (`edit-config`) |
//! | [`ETENDUE_VALIDATION`] | `validation` | étape `Valider` (`validate`) |
//! | [`ETENDUE_COMMIT`] | `commit` | étape `ValiderCandidat` (`commit`) |
//! | [`ETENDUE_DEVERROUILLAGE`] | `deverrouillage` | étape `Deverrouiller`, ou `unlock` de nettoyage après un échec |
//! | [`ETENDUE_ABANDON`] | `abandon` | `discard-changes` de nettoyage après un échec (ajout du contrat WP106) |
//! | [`ETENDUE_RELECTURE`] | `relecture` | `get-config` de vérification |
//! | [`ETENDUE_ENREGISTREMENT`] | `enregistrement` | commit du magasin (M3) |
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

use crate::erreurs::ErreurTxn;

/// Nom de l'étendue racine d'une transaction.
pub const ETENDUE_TRANSACTION: &str = "transaction";
/// Étendue du contrôle du plan avant toute connexion.
pub const ETENDUE_CONTROLE_PLAN: &str = "controle_plan";
/// Étendue de l'ouverture de la session.
pub const ETENDUE_CONNEXION: &str = "connexion";
/// Étendue de l'étape `Verrouiller` (`lock`).
pub const ETENDUE_VERROU: &str = "verrou";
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
/// la valeur est `secondes Unix de la première demande × 2^32 + compteur` : deux processus lancés à
/// des secondes différentes ne partagent aucun identifiant tant que chacun en crée moins de 2^32
/// (l'identifiant se retrouve dans l'historique du magasin, voir [`message_de_commit`]).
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
            let secondes = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            secondes << 32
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

    /// Relit l'identifiant écrit par [`message_de_commit`] : la **dernière** ligne du message doit
    /// être exactement `transaction ` suivi de 16 chiffres hexadécimaux (minuscules ou majuscules) ;
    /// sinon `None`. Aucune autre ligne n'est regardée (un message d'utilisateur qui contient lui-même
    /// `transaction …` plus haut ne trompe pas la lecture).
    ///
    /// ```
    /// use nos_txn::suivi::IdTransaction;
    ///
    /// assert_eq!(
    ///     IdTransaction::depuis_message("sync-from r1\n\ntransaction 00000000000000ff"),
    ///     Some(IdTransaction::depuis_valeur(255))
    /// );
    /// assert_eq!(IdTransaction::depuis_message("sans identifiant"), None);
    /// ```
    pub fn depuis_message(message: &str) -> Option<IdTransaction> {
        let derniere = message.rsplit('\n').next()?;
        derniere
            .strip_prefix("transaction ")
            .and_then(|hex| hex.parse::<IdTransaction>().ok())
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
