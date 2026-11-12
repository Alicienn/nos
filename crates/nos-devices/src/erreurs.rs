//! Erreurs typées de `nos-devices` (contrat WP105, J1).
//!
//! Toutes les fonctions faillibles de M5 rendent une [`ErreurEquipement`]. Chaque variante dit **quel
//! équipement** est concerné (quand il y en a un) et **pourquoi**. Les erreurs des autres modules
//! (`nos-connect`, `nos-yang`, `nos-data`, `nos-store`) sont enveloppées avec le nom de l'équipement,
//! jamais avalées. Aucun secret n'apparaît dans une erreur : seuls les **noms** des variables
//! d'environnement sont cités ([`ErreurEquipement::IdentifiantsAbsents`]).
//!
//! L'énumération n'est volontairement pas `#[non_exhaustive]` : toute variante ajoutée plus tard
//! (WP215, WP714, WP813) est une modification de contrat relue par un humain. Elle ne dérive que
//! `Debug` : `ErreurConnexion` (WP104) ne dérive pas `Eq` partout et `ErreurStockage` (WP103) ne
//! dérive que `Debug`. Les appelants reconnaissent les variantes avec `matches!`.
//!
//! ```
//! use nos_devices::erreurs::ErreurEquipement;
//!
//! let e = ErreurEquipement::ProfilInconnu {
//!     profil: "inexistant".to_owned(),
//!     connus: vec!["nokia-sros".to_owned(), "autre".to_owned()],
//! };
//! assert_eq!(
//!     e.to_string(),
//!     "profil « inexistant » inconnu (profils connus : nokia-sros, autre)"
//! );
//! ```

use nos_connect::erreurs::ErreurConnexion;
use nos_data::erreurs::ErreurDonnees;
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::IdEquipement;
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

/// Erreur du module M5 (`nos-devices`).
///
/// | Variante | Rendue quand |
/// |---|---|
/// | `EquipementInconnu` | l'équipement n'est pas dans l'inventaire (retrait, lecture, synchronisation, vérification) |
/// | `Doublon` | un équipement du même nom existe déjà |
/// | `InventaireInvalide` | un champ de l'équipement est refusé (hôte, port, nom de variable…) |
/// | `IdentifiantsAbsents` | une variable d'environnement d'identifiants est absente ou vide |
/// | `Connexion` | `nos-connect` échoue (réseau, SSH, clé d'hôte, délai, trame cassée, `<rpc-error>`, échec de `get-schema`) |
/// | `Modeles` | la compilation des modèles YANG échoue (import non résolu…) |
/// | `Donnees` | le décodage de la config lue échoue (XML invalide pour le schéma, élément hors schéma) |
/// | `Stockage` | `nos-store` échoue pour cet équipement (commit, base obsolète, schéma incompatible) |
/// | `StockageInventaire` | `nos-store` échoue pour une opération sur tout l'inventaire (liste) |
/// | `ProfilIncompatible` | le profil ne convient pas à l'équipement (capacités, nom du profil) |
/// | `ProfilInconnu` | le profil demandé n'est pas dans la liste des profils connus |
/// | `NomInvalide` | le nom ne respecte pas les règles de `IdEquipement` |
/// | `FicheCorrompue` | la fiche d'inventaire lue dans le magasin n'a pas le format attendu |
/// | `CapacitesInconnues` | un calcul sans connexion exige les capacités du dernier `<hello>` et il n'y en a pas |
///
/// ```
/// use nos_devices::erreurs::ErreurEquipement;
///
/// let e = ErreurEquipement::NomInvalide {
///     nom: "a b".to_owned(),
///     raison: "caractère interdit".to_owned(),
/// };
/// assert_eq!(e.to_string(), "nom d'équipement « a b » invalide : caractère interdit");
/// ```
#[derive(Debug, Error)]
pub enum ErreurEquipement {
    /// L'équipement n'est pas dans l'inventaire.
    #[error("équipement {id} : inconnu de l'inventaire")]
    EquipementInconnu {
        /// Équipement demandé.
        id: IdEquipement,
    },

    /// Un équipement de ce nom existe déjà (le nom est unique, `NSO-DEVICE-ARBRE-02`).
    #[error("équipement {id} : existe déjà dans l'inventaire")]
    Doublon {
        /// Nom en double.
        id: IdEquipement,
    },

    /// Un champ de la fiche d'équipement est refusé. `raison` commence par le nom de l'équipement
    /// puis dit quel champ et pourquoi (exemple : « équipement r1 : port 0 interdit »).
    #[error("inventaire invalide : {raison}")]
    InventaireInvalide {
        /// Explication précise, qui nomme l'équipement et le champ.
        raison: String,
    },

    /// Une variable d'environnement d'identifiants est absente ou vide au moment de la connexion.
    /// Nomme la variable, **jamais** une valeur.
    #[error("équipement {equipement} : variable d'environnement absente ou vide : {variable}")]
    IdentifiantsAbsents {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Nom de la variable (utilisateur ou mot de passe).
        variable: String,
    },

    /// Erreur de `nos-connect` (connexion, session, trame cassée, lecture, échec de `get-schema`).
    /// Une `ErreurConnexion::ProfilIncompatible` (au besoin sous l'enveloppe `Operation`) devient
    /// [`ErreurEquipement::ProfilIncompatible`], pas cette variante.
    #[error("équipement {equipement} : {source}")]
    Connexion {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Erreur de fond.
        source: ErreurConnexion,
    },

    /// Erreur de `nos-yang` pendant la compilation du contexte de modèles.
    #[error("équipement {equipement} : modèles YANG : {source}")]
    Modeles {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Erreur de fond.
        source: ErreurYang,
    },

    /// Erreur de `nos-data` : décodage de la config lue (XML mal formé, élément hors schéma…),
    /// ou schémas différents entre deux arbres comparés. `ErreurDonnees::chemin()` donne le chemin
    /// de l'élément fautif quand il existe.
    #[error("équipement {equipement} : données : {source}")]
    Donnees {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Erreur de fond.
        source: ErreurDonnees,
    },

    /// Erreur de `nos-store` pour cet équipement (`BaseObsolete`, `SchemaIncompatible`, `Corrompu`…).
    #[error("équipement {equipement} : stockage : {source}")]
    Stockage {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Erreur de fond.
        source: ErreurStockage,
    },

    /// Erreur de `nos-store` pour une opération qui ne vise pas un équipement précis
    /// (lecture de toute la liste de l'inventaire).
    #[error("inventaire : stockage : {source}")]
    StockageInventaire {
        /// Erreur de fond.
        source: ErreurStockage,
    },

    /// Le profil ne convient pas à l'équipement : capacités insuffisantes (cible `candidate` sans
    /// `:candidate`…), ou profil passé qui n'est pas celui de la fiche de l'équipement.
    #[error("équipement {equipement} : profil incompatible : {raison}")]
    ProfilIncompatible {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Explication précise.
        raison: String,
    },

    /// Le profil demandé n'est pas dans la liste `profils_connus` donnée à `Inventaire::ajouter`
    /// (`NSO-DEVICE-ARBRE-05`).
    #[error("profil « {profil} » inconnu (profils connus : {})", .connus.join(", "))]
    ProfilInconnu {
        /// Profil demandé.
        profil: String,
        /// Profils connus, dans l'ordre reçu.
        connus: Vec<String>,
    },

    /// Le nom d'équipement ne respecte pas les règles de `IdEquipement` (1 à 64 caractères parmi
    /// `[A-Za-z0-9._-]`).
    #[error("nom d'équipement « {nom} » invalide : {raison}")]
    NomInvalide {
        /// Nom refusé, tel que reçu.
        nom: String,
        /// Règle non respectée.
        raison: String,
    },

    /// La fiche d'inventaire lue dans le magasin n'a pas le format de `decoder_fiche` (magie,
    /// version, longueur, UTF-8, octets en trop, nom différent de la clé).
    #[error("équipement {equipement} : fiche d'inventaire corrompue : {raison}")]
    FicheCorrompue {
        /// Équipement dont la fiche est fautive (la clé du magasin).
        equipement: IdEquipement,
        /// Ce qui ne va pas.
        raison: String,
    },

    /// Un calcul sans connexion (`Equipement::reglages_hors_ligne`) exige les capacités du dernier
    /// `<hello>`, et l'équipement n'en a pas encore (aucune connexion réussie mémorisée par
    /// `Inventaire::memoriser_capacites`).
    #[error(
        "équipement {equipement} : capacités du dernier <hello> inconnues (aucune connexion mémorisée)"
    )]
    CapacitesInconnues {
        /// Équipement concerné.
        equipement: IdEquipement,
    },

    // ------------------------------------------------------------------------------------------
    // Variantes ajoutées par le contrat J2 (WP203, corps de WP215) : à la fin, J1 intact.
    // ------------------------------------------------------------------------------------------
    /// J2 : la clé maîtresse des identifiants chiffrés est absente (aucune des deux variables
    /// d'environnement). Nomme l'équipement quand l'usage en vise un, et la variable ; jamais une valeur.
    #[error(
        "clé maîtresse absente : définir {variable} (ou NOS_CLE_MAITRESSE_FICHIER){}",
        texte_equipement_option(.equipement)
    )]
    CleMaitresseAbsente {
        /// Équipement dont on voulait lire les identifiants, s'il y en a un.
        equipement: Option<IdEquipement>,
        /// Variable d'environnement attendue.
        variable: String,
    },

    /// J2 : la clé maîtresse est refusée (base 64 invalide, longueur ≠ 32 octets, deux sources,
    /// fichier illisible ou lisible par tous). `raison` ne recopie jamais la valeur.
    #[error("clé maîtresse invalide : {raison}")]
    CleMaitresseInvalide {
        /// Règle non respectée.
        raison: String,
    },

    /// J2 : les identifiants chiffrés d'un équipement ne se déchiffrent pas (mauvaise clé, chiffré
    /// d'un autre équipement, modifié ou tronqué). Ne contient ni secret, ni clé, ni octet du chiffré.
    #[error(
        "équipement {equipement} : identifiants chiffrés illisibles (mauvaise clé, ou chiffré modifié ou copié d'un autre équipement)"
    )]
    DechiffrementImpossible {
        /// Équipement concerné.
        equipement: IdEquipement,
    },

    /// J2 : une modification d'inventaire est refusée (`Inventaire::modifier`, `chiffrer`). Nomme
    /// l'équipement et le champ ; ne recopie jamais un secret. Rien n'est écrit.
    #[error("équipement {equipement} : modification refusée : champ {champ} : {raison}")]
    ModificationInvalide {
        /// Équipement concerné.
        equipement: IdEquipement,
        /// Champ fautif (`hote`, `port`, `profil`, `empreinte_hote`, `identifiants`).
        champ: String,
        /// Règle non respectée.
        raison: String,
    },
}

fn texte_equipement_option(e: &Option<IdEquipement>) -> String {
    match e {
        Some(id) => format!(" (équipement {id})"),
        None => String::new(),
    }
}

impl ErreurEquipement {
    /// Enveloppe une erreur de `nos-connect` pour l'équipement `equipement`.
    ///
    /// Règle (la même partout dans M5) : si la cause (`ErreurConnexion::cause()`, sous l'enveloppe
    /// `Operation` éventuelle) est `ProfilIncompatible`, le résultat est
    /// [`ErreurEquipement::ProfilIncompatible`] avec la même `raison` ; sinon c'est
    /// [`ErreurEquipement::Connexion`] avec l'erreur entière.
    ///
    /// ```no_run
    /// use nos_connect::erreurs::ErreurConnexion;
    /// use nos_devices::erreurs::ErreurEquipement;
    /// use nos_store::moteur::IdEquipement;
    ///
    /// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
    /// let e = ErreurEquipement::depuis_connexion(
    ///     IdEquipement::nouveau("r1")?,
    ///     ErreurConnexion::SessionFermee,
    /// );
    /// assert!(matches!(e, ErreurEquipement::Connexion { .. }));
    /// # Ok(()) }
    /// ```
    pub fn depuis_connexion(equipement: IdEquipement, source: ErreurConnexion) -> ErreurEquipement {
        if let ErreurConnexion::ProfilIncompatible { raison, .. } = source.cause() {
            return ErreurEquipement::ProfilIncompatible {
                equipement,
                raison: raison.clone(),
            };
        }
        ErreurEquipement::Connexion { equipement, source }
    }
}
