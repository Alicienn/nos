//! Erreurs typées de nos-north (contrat de WP107, portée J1 : erreurs de commande).
//!
//! [`ErreurNord`] est l'erreur d'une commande de l'interface en ligne de commande simple. Chaque
//! variante range, **sans conversion implicite** (aucun `From`), l'erreur d'un module (M1 à M6) ou une
//! erreur propre à la commande, et sait dire son code de sortie ([`ErreurNord::code_sortie`]).
//!
//! Ce fichier est **complet** : la table « erreur → code de sortie » est
//! une décision de contrat, pas un calcul à écrire plus tard. Les deux fonctions de table
//! [`code_sortie_transaction`] et [`code_sortie_equipement`] sont des `match` **exhaustifs** (sans
//! branche joker) : si un module ajoute une variante, la compilation casse ici et la table doit être
//! décidée explicitement.
//!
//! # Table des codes de sortie
//!
//! | Erreur | Code |
//! |---|---|
//! | `Usage`, `Io`, `ConfigServeur` | 2 |
//! | `Stockage` | 6 |
//! | `Donnees` | 7 |
//! | `Modeles` | 8 |
//! | `Equipement(..)` | [`code_sortie_equipement`] |
//! | `Transaction(..)` | [`code_sortie_transaction`] |
//! | **J3** `Service(..)` | [`code_sortie_service`] |
//!
//! `ErreurEquipement` (14 variantes de J1, WP105 §6, plus 4 de J2) : `EquipementInconnu`, `Doublon`, `ProfilInconnu`,
//! `CapacitesInconnues` → 3 (comme `ErreurTxn::Equipement`, code unique) ; `InventaireInvalide`, `NomInvalide` → 2 ; `IdentifiantsAbsents`,
//! `Connexion`, `ProfilIncompatible`, `Donnees` → 3 ; `Modeles` → 8 ; `Stockage`,
//! `StockageInventaire`, `FicheCorrompue` → 6.
//!
//! `ErreurTxn` (17 variantes de J1, WP106 §6, plus 14 de J2, WP203 §9) : voir [`code_sortie_transaction`].
//!
//! # Aucun secret
//!
//! Les textes (`Display`) ne contiennent jamais de mot de passe ni de nom d'utilisateur : les
//! erreurs des modules n'en contiennent pas (seulement des **noms** de variables d'environnement),
//! et `ErreurNord` n'ajoute que des messages d'utilisation, des chemins de fichiers et des raisons.
//!
//! # `Connexion` : variante non écrite
//!
//! Le brief de WP107 prévoit une variante `Connexion(ErreurConnexion)`. `ErreurConnexion` vient de
//! `nos-connect`, que `Cargo.toml` de `nos-north` ne déclare pas (fichier de WP004). En J1, toute
//! erreur de connexion arrive déjà rangée par `nos-devices` ([`ErreurEquipement::Connexion`], code 3)
//! ou par `nos-txn` ([`ErreurTxn::EchecEquipement`], codes 3 ou 10). La variante sera ajoutée avec la
//! dépendance, si l'humain le décide (voir la proposition WP107, points ouverts).

use std::path::PathBuf;

use nos_data::erreurs::ErreurDonnees;
use nos_devices::erreurs::ErreurEquipement;
use nos_services::erreurs::ErreurService;
use nos_store::erreurs::ErreurStockage;
use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
use nos_yang::erreurs::ErreurYang;
use thiserror::Error;

use crate::commandes::CodeSortie;

/// Erreur d'une commande de `nos-north` (portée J1).
///
/// Les erreurs des modules sont dans une `Box` (lint `result_large_err` : `analyser_arguments` rend un
/// `Result<_, ErreurNord>`) ; on les construit avec `Box::new`.
///
/// Aucun `From` : le choix de la variante est toujours explicite, pour qu'une erreur rangée ne change
/// pas de code de sortie par un `?` distrait (même principe que `ErreurTxn`). Les variantes
/// `Equipement`, `Transaction` et `Stockage` gardent l'erreur du module telle quelle ; son texte est
/// repris sans préfixe pour `Equipement` et `Transaction` (ils nomment déjà l'équipement).
///
/// ```
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::ErreurNord;
///
/// let e = ErreurNord::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert_eq!(e.code_sortie(), CodeSortie::Usage);
/// assert!(e.to_string().contains("bidule"));
/// ```
#[derive(Debug, Error)]
pub enum ErreurNord {
    /// Erreur d'utilisation : commande ou option inconnue, valeur manquante ou mal écrite, chemin mal
    /// écrit, `plan` ou `appliquer` sans modification, commit inconnu. Le message nomme ce qui est
    /// fautif (la commande, l'option ou l'argument). Code 2.
    #[error("{message}")]
    Usage {
        /// Ce qui est fautif, en une phrase.
        message: String,
    },

    /// Erreur de `nos-devices` (inventaire, lecture, synchronisation, écarts). Code selon
    /// [`code_sortie_equipement`].
    #[error("{0}")]
    Equipement(Box<ErreurEquipement>),

    /// Erreur de `nos-txn` (plan, application, clôture). Code selon [`code_sortie_transaction`].
    #[error("{0}")]
    Transaction(Box<ErreurTxn>),

    /// Erreur du magasin hors transaction (lecture du journal, d'une version, de la copie). Code 6.
    #[error("stockage : {0}")]
    Stockage(Box<ErreurStockage>),

    /// Erreur de `nos-data` : valeur refusée pour son type, chemin hors modèle, édition inapplicable
    /// ou en conflit, XML d'édition invalide (construction des modifications d'un `plan` ou d'un
    /// `appliquer`). Rien n'est envoyé. Code 7.
    #[error("données : {0}")]
    Donnees(Box<ErreurDonnees>),

    /// Erreur de `nos-yang` : modèles YANG illisibles ou incohérents. Code 8.
    #[error("modèles YANG : {0}")]
    Modeles(Box<ErreurYang>),

    /// Fichier illisible (par exemple le fichier d'édition de `--fichier`). Le message donne le
    /// chemin et la cause, jamais le contenu. Code 2.
    #[error("fichier « {} » : {message}", .chemin.display())]
    Io {
        /// Chemin du fichier.
        chemin: PathBuf,
        /// Cause (texte de l'erreur du système).
        message: String,
    },

    /// Configuration du serveur invalide (option globale ou fichier `--config` : lecture par WP127).
    /// Code 2.
    #[error("configuration du serveur : {raison}")]
    ConfigServeur {
        /// Ce qui est invalide, sans secret.
        raison: String,
    },

    /// **J3** (WP302) : erreur de `nos-services` (template, mémoire de service, cycle, registre).
    /// Code selon [`code_sortie_service`]. Ajoutée en fin d'énumération.
    #[error("{0}")]
    Service(Box<ErreurService>),
}

impl ErreurNord {
    /// Code de sortie de l'erreur (table du module). Fonction pure.
    ///
    /// ```
    /// use nos_north::commandes::CodeSortie;
    /// use nos_north::erreurs::ErreurNord;
    ///
    /// let e = ErreurNord::ConfigServeur { raison: "dossier de données absent".to_owned() };
    /// assert_eq!(e.code_sortie(), CodeSortie::Usage);
    /// assert_eq!(e.code_sortie().valeur(), 2);
    /// ```
    pub fn code_sortie(&self) -> CodeSortie {
        match self {
            ErreurNord::Usage { .. } | ErreurNord::Io { .. } | ErreurNord::ConfigServeur { .. } => {
                CodeSortie::Usage
            }
            ErreurNord::Equipement(e) => code_sortie_equipement(e),
            ErreurNord::Transaction(e) => code_sortie_transaction(e),
            ErreurNord::Stockage(_) => CodeSortie::Stockage,
            ErreurNord::Donnees(_) => CodeSortie::ValidationRefusee,
            ErreurNord::Modeles(_) => CodeSortie::Modeles,
            ErreurNord::Service(e) => code_sortie_service(e),
        }
    }
}

/// Code de sortie d'une [`ErreurTxn`] : la table complète des 30 variantes (17 de J1, §6 de la
/// proposition WP106, et 14 de J2, §9 de WP203). `match` exhaustif.
///
/// | Variante | Code | Sens |
/// |---|---|---|
/// | `ValidationRefusee`, `Donnees`, **J2** `ValidationRefuseeEquipement` | 7 | validation refusée, rien d'envoyé |
/// | `EmpreinteDifferente`, `PlanPerime`, `TransactionInachevee` | 5 | recalculer le plan (après `sync-from` pour la dernière) |
/// | `VerificationEchouee`, `ApplicationNonVerifiee` | 4 | l'équipement a été modifié |
/// | `HorsSynchro` | 1 | écart détecté, rien envoyé |
/// | `EchecEquipement` d'effet `Inchange` | 3 | connexion ou équipement, `running` inchangé |
/// | `EchecEquipement` d'effet `Incertain` | 10 | effet inconnu : lancer `check-sync` |
/// | `EchecEquipement` d'effet `Modifie` | 4 | l'équipement a été modifié (`appliquer_plan` ne le produit pas) |
/// | `Equipement` | 3 | erreur de `nos-devices` avant tout contact (voir ci-dessous) |
/// | `Stockage`, `CopieNonEnregistree` | 6 | `CopieNonEnregistree` : l'équipement est modifié |
/// | `EquipementInconnu`, `EquipementNonSynchronise` | 9 | |
/// | `EquipementDifferent`, `EmpreinteInvalide`, `IdentifiantInvalide` | 2 | erreur d'utilisation |
/// | **J2** `ConflitTransaction`, `VerrouNonObtenu`, `ConfirmationExpiree` | 5 | recalculer le plan, relancer, ou `transaction reprendre` |
/// | **J2** `AbandonIncomplet`, `ChangementManuelDetecte` | 10 | effet inconnu sur au moins un équipement : `transaction reprendre` (avec `--ecraser` pour le second) |
/// | **J2** `ConfirmationInconnue` | 9 | aucune confirmation de cet identifiant |
/// | **J2** `VerrouDejaTenu`, `ConfirmationNonSupportee`, `ConfirmationAmbigue`, `JetonInvalide`, `EquipementDejaModifie`, `TransactionVide`, `ReglagesInvalides` | 2 | erreur d'utilisation |
///
/// `Equipement(e)` rend **3**, quelle que soit `e` : c'est la table du WP106 (« `Equipement` → 3 »).
/// C'est la variante rangée par `nos-txn` lui-même (identifiants absents, profil incompatible,
/// capacités inconnues, inventaire illisible) ; les erreurs d'inventaire de la commande
/// (`equipement <id> ajouter`, `retirer`) passent par [`ErreurNord::Equipement`] et
/// [`code_sortie_equipement`], qui distingue les cas.
///
/// ```
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::code_sortie_transaction;
/// use nos_store::moteur::IdEquipement;
/// use nos_txn::erreurs::ErreurTxn;
///
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let e = ErreurTxn::EquipementInconnu { equipement: IdEquipement::nouveau("r9")? };
/// assert_eq!(code_sortie_transaction(&e), CodeSortie::EquipementInconnu);
/// # Ok(()) }
/// ```
pub fn code_sortie_transaction(erreur: &ErreurTxn) -> CodeSortie {
    match erreur {
        ErreurTxn::ValidationRefusee(_)
        | ErreurTxn::ValidationRefuseeEquipement { .. }
        | ErreurTxn::Donnees(_) => CodeSortie::ValidationRefusee,
        ErreurTxn::EmpreinteDifferente { .. }
        | ErreurTxn::PlanPerime { .. }
        | ErreurTxn::TransactionInachevee { .. } => CodeSortie::PlanPerime,
        ErreurTxn::VerificationEchouee { .. } | ErreurTxn::ApplicationNonVerifiee { .. } => {
            CodeSortie::VerificationEchouee
        }
        ErreurTxn::HorsSynchro { .. } => CodeSortie::Ecart,
        ErreurTxn::EchecEquipement { effet, .. } => match effet {
            EffetSurEquipement::Inchange => CodeSortie::Equipement,
            EffetSurEquipement::Incertain => CodeSortie::EffetInconnu,
            EffetSurEquipement::Modifie => CodeSortie::VerificationEchouee,
        },
        ErreurTxn::Equipement(_) => CodeSortie::Equipement,
        ErreurTxn::Stockage(_) | ErreurTxn::CopieNonEnregistree { .. } => CodeSortie::Stockage,
        ErreurTxn::EquipementInconnu { .. } | ErreurTxn::EquipementNonSynchronise { .. } => {
            CodeSortie::EquipementInconnu
        }
        ErreurTxn::EquipementDifferent { .. }
        | ErreurTxn::EmpreinteInvalide { .. }
        | ErreurTxn::IdentifiantInvalide { .. } => CodeSortie::Usage,
        // J2 (WP203) : voir la table du § 9 de la proposition.
        ErreurTxn::ConflitTransaction { .. }
        | ErreurTxn::VerrouNonObtenu { .. }
        | ErreurTxn::ConfirmationExpiree { .. } => CodeSortie::PlanPerime,
        ErreurTxn::AbandonIncomplet { .. } | ErreurTxn::ChangementManuelDetecte { .. } => {
            CodeSortie::EffetInconnu
        }
        ErreurTxn::ConfirmationInconnue { .. } => CodeSortie::EquipementInconnu,
        ErreurTxn::VerrouDejaTenu { .. }
        | ErreurTxn::ConfirmationNonSupportee { .. }
        | ErreurTxn::ConfirmationAmbigue { .. }
        | ErreurTxn::JetonInvalide { .. }
        | ErreurTxn::EquipementDejaModifie { .. }
        | ErreurTxn::TransactionVide
        | ErreurTxn::ReglagesInvalides { .. } => CodeSortie::Usage,
    }
}

/// Code de sortie d'une [`ErreurEquipement`] (14 variantes de J1, WP105 §6, plus 4 de J2). `match`
/// exhaustif.
///
/// | Variante | Code |
/// |---|---|
/// | `EquipementInconnu`, `Doublon`, `ProfilInconnu` | 9 |
/// | `CapacitesInconnues` | 3 (même code par `ErreurTxn::Equipement` et par `ErreurNord::Equipement` : code unique) |
/// | `IdentifiantsAbsents`, `Connexion`, `ProfilIncompatible` | 3 |
/// | `Donnees` | 3 (lecture de l'équipement) |
/// | `Modeles` | 8 |
/// | `Stockage`, `StockageInventaire`, `FicheCorrompue` | 6 |
/// | `InventaireInvalide`, `NomInvalide` | 2 (champ ou nom refusé : erreur d'utilisation) |
/// | **J2** `CleMaitresseAbsente`, `DechiffrementImpossible` | 3 (les identifiants ne sont pas utilisables) |
/// | **J2** `CleMaitresseInvalide`, `ModificationInvalide` | 2 (réglage ou valeur refusés) |
///
/// ```
/// use nos_devices::erreurs::ErreurEquipement;
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::code_sortie_equipement;
///
/// let e = ErreurEquipement::NomInvalide { nom: "a b".to_owned(), raison: "caractère interdit".to_owned() };
/// assert_eq!(code_sortie_equipement(&e), CodeSortie::Usage);
/// ```
pub fn code_sortie_equipement(erreur: &ErreurEquipement) -> CodeSortie {
    match erreur {
        ErreurEquipement::EquipementInconnu { .. }
        | ErreurEquipement::Doublon { .. }
        | ErreurEquipement::ProfilInconnu { .. } => CodeSortie::EquipementInconnu,
        ErreurEquipement::CapacitesInconnues { .. }
        | ErreurEquipement::IdentifiantsAbsents { .. }
        | ErreurEquipement::Connexion { .. }
        | ErreurEquipement::ProfilIncompatible { .. }
        | ErreurEquipement::Donnees { .. } => CodeSortie::Equipement,
        ErreurEquipement::Modeles { .. } => CodeSortie::Modeles,
        ErreurEquipement::Stockage { .. }
        | ErreurEquipement::StockageInventaire { .. }
        | ErreurEquipement::FicheCorrompue { .. } => CodeSortie::Stockage,
        ErreurEquipement::InventaireInvalide { .. } | ErreurEquipement::NomInvalide { .. } => {
            CodeSortie::Usage
        }
        // J2 (WP203).
        ErreurEquipement::CleMaitresseAbsente { .. }
        | ErreurEquipement::DechiffrementImpossible { .. } => CodeSortie::Equipement,
        ErreurEquipement::CleMaitresseInvalide { .. }
        | ErreurEquipement::ModificationInvalide { .. } => CodeSortie::Usage,
    }
}

/// Code de sortie d'une [`ErreurService`] (J3, WP302 §9). `match` exhaustif, sans branche joker.
///
/// | Variante | Code |
/// |---|---|
/// | `PointServiceInconnu`, `InstanceInconnue`, `InstanceDejaExistante` | 9 |
/// | `ConflitOperations`, `PointServiceDejaEnregistre`, `FormatIndisponible`, `EquipementInvalide` | 2 |
/// | `StockageMemoire`, `MemoireCorrompue` | 6 |
/// | `Template`, `Donnees`, `RappelEchoue`, `LimiteDepassee` | 7 |
/// | `SchemaEquipementAbsent` | 8 |
/// | `ConflitService` | 5 (recalculer le plan) |
/// | `Transaction(e)` | [`code_sortie_transaction`] |
///
/// ```
/// use nos_north::commandes::CodeSortie;
/// use nos_north::erreurs::code_sortie_service;
/// use nos_services::erreurs::ErreurService;
///
/// let e = ErreurService::PointServiceInconnu { point: "vpn".to_owned() };
/// assert_eq!(code_sortie_service(&e), CodeSortie::EquipementInconnu);
/// ```
pub fn code_sortie_service(erreur: &ErreurService) -> CodeSortie {
    match erreur {
        ErreurService::PointServiceInconnu { .. }
        | ErreurService::InstanceInconnue { .. }
        | ErreurService::InstanceDejaExistante { .. } => CodeSortie::EquipementInconnu,
        ErreurService::ConflitOperations { .. }
        | ErreurService::PointServiceDejaEnregistre { .. }
        | ErreurService::FormatIndisponible { .. }
        | ErreurService::EquipementInvalide { .. } => CodeSortie::Usage,
        ErreurService::StockageMemoire { .. } | ErreurService::MemoireCorrompue { .. } => {
            CodeSortie::Stockage
        }
        ErreurService::Template(_)
        | ErreurService::Donnees(_)
        | ErreurService::RappelEchoue { .. }
        | ErreurService::LimiteDepassee { .. } => CodeSortie::ValidationRefusee,
        ErreurService::SchemaEquipementAbsent { .. } => CodeSortie::Modeles,
        ErreurService::ConflitService { .. } => CodeSortie::PlanPerime,
        ErreurService::Transaction(e) => code_sortie_transaction(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_transaction_j2_reste_stable() {
        let erreur = ErreurTxn::TransactionVide;
        assert_eq!(code_sortie_transaction(&erreur), CodeSortie::Usage);
    }

    #[test]
    fn instance_service_introuvable_garde_le_code_equipement_inconnu() {
        let chemin = nos_data::chemin::CheminDonnees::racine();
        let erreur = ErreurNord::Service(Box::new(ErreurService::InstanceInconnue {
            instance: nos_services::memoire::IdInstance::depuis_chemin(&chemin),
        }));
        assert_eq!(erreur.code_sortie(), CodeSortie::EquipementInconnu);
    }
}
