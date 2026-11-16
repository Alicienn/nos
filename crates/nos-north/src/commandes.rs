//! Commandes de l'interface en ligne de commande simple (J1) : contrat de WP107, corps de WP125.
//!
//! Les commandes sont des sous-commandes du binaire `nos-server`. En J1 elles s'exécutent dans le
//! processus (pas de démon) : [`executer`] est le point d'entrée unique (analyse, exécution par un
//! [`Moteur`], formatage). La grammaire exacte, un exemple de sortie par commande et la table des codes
//! de sortie sont dans la proposition `agentwork/propositions/contrats/WP107-contrat-commandes-j1.md`.
//!
//! # Grammaire
//!
//! Options globales **avant** la commande (`--config`, `--donnees`, `--cache-schemas`, `--profils`,
//! chacune une fois, valeur dans l'argument suivant) :
//!
//! ```text
//! nos-server [globales] aide | --help | -h
//! nos-server [globales] equipements                  (synonyme : equipement lister)
//! nos-server [globales] equipement <id> ajouter --hote <adresse> [--port <n>] --profil <nom>
//!                       --empreinte-hote <sha256> --var-utilisateur <VARIABLE> --var-mot-de-passe <VARIABLE>
//! nos-server [globales] equipement <id> retirer
//! nos-server [globales] equipement <id> charger-modeles
//! nos-server [globales] equipement <id> sync-from
//! nos-server [globales] equipement <id> check-sync
//! nos-server [globales] equipement <id> acquitter [--raison <texte>] [--confirmer] [--auteur <nom>]
//! nos-server [globales] equipement <id> compare-config
//! nos-server [globales] equipement <id> show-config [<chemin>]
//! nos-server [globales] equipement <id> plan <modification>... [--format texte|xml]
//! nos-server [globales] equipement <id> appliquer <modification>... [--empreinte <hex>]
//!                       [--message <texte>] [--auteur <nom>]
//! nos-server [globales] historique [--equipement <id>] [--limite <n>] [--marqueurs]
//! nos-server [globales] historique <numero> [--equipement <id>]
//!
//! <modification> := --set <chemin>=<valeur> | --delete <chemin> | --fichier <edition.xml>
//! ```
//!
//! # Règles communes
//!
//! - La valeur d'une option est **toujours l'argument suivant**, quoi qu'il contienne (`--opt=valeur`
//!   n'existe pas). Une option donnée deux fois (sauf `--set`, `--delete`, `--fichier`) est une erreur
//!   d'utilisation. Une option inconnue pour la commande, une valeur manquante, un argument en trop :
//!   erreur d'utilisation (code 2) qui nomme la commande et l'option.
//! - **Aucune option ne prend un secret** (`BRIEF-SEC-1`) : `ajouter` reçoit des **noms** de variables
//!   d'environnement. Les valeurs ne sont lues que par `nos-devices`, à la connexion.
//! - Sortie : texte stable, sans couleur, en UTF-8. Les résultats vont sur la sortie standard, les
//!   erreurs et les avertissements sur la sortie d'erreur (`erreur : <texte>`).
//! - Le code de sortie est celui de [`CodeSortie`] ; une erreur donne celui de
//!   [`ErreurNord::code_sortie`](crate::erreurs::ErreurNord::code_sortie).
//!
//! # Exemple
//!
//! ```no_run
//! use nos_north::commandes::{executer, Moteur};
//!
//! # async fn exemple<M: Moteur>(moteur: &M) {
//! let args: Vec<String> = ["--donnees", "./nos-donnees", "equipements"].map(String::from).to_vec();
//! let (mut sortie, mut erreurs) = (std::io::stdout(), std::io::stderr());
//! let code = executer(&args, moteur, &mut sortie, &mut erreurs).await;
//! std::process::exit(i32::from(code.valeur()));
//! # }
//! ```

use std::future::Future;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_edition_xml, encoder_xml};
use nos_data::erreurs::ErreurDonnees;
use nos_data::fusion::{Edition, GenreOperation};
use nos_devices::ecarts::{EtatSynchro, RapportEcarts};
use nos_devices::inventaire::Equipement;
use nos_devices::synchro::RapportSynchro;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::ChangementEnregistre;
use nos_store::historique::{DetailCommit, ResumeCommit};
use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
use nos_txn::application::{RapportApplication, ResultatApplication};
use nos_txn::erreurs::{ErreurFileCommits, ErreurTxn};
use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
use nos_txn::suivi::{EtatTransaction, GenreMarque, TransactionInachevee};
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurNord;

#[cfg(any(target_os = "linux", target_os = "android"))]
const OUVERTURE_NON_BLOQUANTE: i32 = 0o4000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
const OUVERTURE_SANS_LIEN: i32 = 0o400000;
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    any(
        target_arch = "arm",
        target_arch = "aarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
const OUVERTURE_SANS_LIEN: i32 = 0o100000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OUVERTURE_NON_BLOQUANTE: i32 = 0x4;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const OUVERTURE_SANS_LIEN: i32 = 0x100;

/// Code de sortie d'une commande. Les valeurs numériques sont **imposées** (`valeur`).
///
/// | Code | Variante | Sens |
/// |---|---|---|
/// | 0 | `Succes` | succès, ou en phase |
/// | 1 | `Ecart` | écart détecté (`check-sync`, `compare-config`), jamais synchronisé, ou `HorsSynchro` |
/// | 2 | `Usage` | erreur d'utilisation |
/// | 3 | `Equipement` | erreur de connexion ou de l'équipement, `running` inchangé |
/// | 4 | `VerificationEchouee` | vérification échouée après application : l'équipement a été modifié |
/// | 5 | `PlanPerime` | plan périmé, empreinte différente, ou transaction à résoudre |
/// | 6 | `Stockage` | erreur de stockage |
/// | 7 | `ValidationRefusee` | validation refusée (données) |
/// | 8 | `Modeles` | erreur de modèles YANG |
/// | 9 | `EquipementInconnu` | équipement inconnu, doublon, profil inconnu, copie absente, confirmation inconnue |
/// | 10 | `EffetInconnu` | effet inconnu sur l'équipement : lancer `check-sync` |
/// | 11 | `Paquets` | **J6** : erreur de paquets ou de VM Python (chargement, rechargement refusé, VM) |
///
/// ```
/// use nos_north::commandes::CodeSortie;
///
/// assert_eq!(CodeSortie::Succes.valeur(), 0);
/// assert_eq!(CodeSortie::EffetInconnu.valeur(), 10);
/// assert_eq!(u8::from(CodeSortie::Ecart), 1);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CodeSortie {
    /// 0 : succès, ou en phase.
    Succes = 0,
    /// 1 : écart détecté.
    Ecart = 1,
    /// 2 : erreur d'utilisation.
    Usage = 2,
    /// 3 : erreur de connexion ou de l'équipement (`running` inchangé).
    Equipement = 3,
    /// 4 : vérification échouée ou non faite après application (équipement modifié).
    VerificationEchouee = 4,
    /// 5 : plan périmé, empreinte différente, transaction à résoudre.
    PlanPerime = 5,
    /// 6 : erreur de stockage.
    Stockage = 6,
    /// 7 : validation refusée.
    ValidationRefusee = 7,
    /// 8 : erreur de modèles YANG.
    Modeles = 8,
    /// 9 : équipement inconnu, doublon, profil inconnu, équipement sans copie, confirmation inconnue.
    EquipementInconnu = 9,
    /// 10 : effet sur l'équipement inconnu (`commit` sans réponse) : lancer `check-sync`.
    EffetInconnu = 10,
    /// 11 : **J6** (WP601), premier code libre après J2 à J5 : erreur de paquets ou de VM Python.
    Paquets = 11,
    /// 20 : écriture refusée sur un suiveur.
    PasMeneur = 20,
    /// 21 : grappe indisponible ou action refusée.
    GrappeIndisponible = 21,
    /// 22 : erreur d'action sur un élément de file.
    ElementDeFile = 22,
    /// 23 : délai d'attente d'un élément dépassé.
    DelaiDepasse = 23,
}

impl CodeSortie {
    /// La valeur numérique du code, celle que le processus rend.
    ///
    /// ```
    /// assert_eq!(nos_north::commandes::CodeSortie::Stockage.valeur(), 6);
    /// ```
    pub fn valeur(self) -> u8 {
        self as u8
    }
}

// Types et ports réservés aux commandes d'échelle J8 (WP820).
pub use nos_txn::file_commits::{EtatElement, FiltreFile};

/// Options transmises par `appliquer` à la file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsFileCli {
    /// Mode de dépôt dans la file.
    pub envoi: Option<nos_txn::file_commits::Envoi>,
    /// Mode atomique demandé.
    pub mode: Option<nos_txn::file_commits::Mode>,
    /// Politique appliquée en cas d'erreur.
    pub option_erreur: Option<nos_txn::file_commits::OptionErreur>,
    /// Demande le verrouillage des équipements.
    pub verrou: bool,
    /// Bloque les éléments suivants.
    pub bloquer_les_autres: bool,
}

/// Résumé local de l'état d'une mise à jour de protocole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtatResume {
    /// Mise à jour pas encore commencée.
    EnAttente,
    /// Mise à jour active sur un membre.
    NoeudEnCours,
    /// Le protocole cible est actif.
    ProtocoleActive,
    /// Mise à jour annulée.
    Annulee,
    /// Mise à jour échouée.
    Echec,
}

/// État de la procédure de mise à jour exposé par la CLI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeMiseAJour {
    /// État agrégé.
    pub etat: EtatResume,
    /// Nœud concerné, si une étape est en cours.
    pub noeud: Option<u64>,
    /// Étape lisible, sans donnée sensible.
    pub etape: Option<String>,
}

/// Commandes de la file, de la grappe et de mise à jour de J8.
#[derive(Debug, Clone)]
pub enum CommandeJ8 {
    /// Affiche les éléments filtrés de la file.
    FileLister(FiltreFile),
    /// Affiche le détail d'un élément.
    FileDetail(IdElement),
    /// Affiche les éléments terminés.
    FileTermines(usize),
    /// Supprime un élément.
    FileSupprimer(IdElement),
    /// Verrouille un élément.
    FileVerrouiller(IdElement),
    /// Déverrouille un élément.
    FileDeverrouiller(IdElement),
    /// Purge les éléments des équipements.
    FilePurger(Vec<IdEquipement>),
    /// Vide la file.
    FileVider,
    /// Relance un élément.
    FileReessayer(IdElement),
    /// Modifie le mode atomique.
    FileAtomique(IdElement, Mode),
    /// Dépose un élément de verrouillage.
    FileAjouterVerrou(Vec<IdEquipement>, bool),
    /// Attend un élément ou la file.
    FileAttendre(Option<IdElement>, Option<Duration>),
    /// Dépose le retour arrière d'un élément.
    FileRetourArriere(IdElement),
    /// Affiche le statut de grappe.
    GrappeStatut,
    /// Ajoute un membre.
    GrappeAjouter(u64, String),
    /// Retire un membre.
    GrappeRetirer(u64),
    /// Transfère ou abandonne le leadership.
    GrappeTransferer(Option<u64>),
    /// Réinitialise le nœud local.
    GrappeReinitialiser(bool),
    /// Modifie l'état de lecture seule.
    GrappeLectureSeule(bool),
    /// Lance la mise à jour de protocole.
    MiseAJourLancer(u16),
    /// Affiche la progression de mise à jour.
    MiseAJourStatut,
    /// Annule la mise à jour.
    MiseAJourAnnuler,
    /// Applique les changements en utilisant les options de file.
    Appliquer {
        /// Arguments de modification.
        arguments: Vec<String>,
        /// Options de dépôt.
        options: OptionsFileCli,
    },
    /// Affiche l'aide générale.
    Aide,
}

/// Port des opérations de file sollicitées par les commandes J8.
pub trait MoteurFileCommits {
    /// Liste les éléments selon le filtre demandé.
    fn file_lister(&self, _filtre: &FiltreFile) -> Result<Vec<ResumeElement>, ErreurNord> {
        Err(erreur_j8())
    }
    /// Lit un élément de la file.
    fn file_detail(&self, _id: IdElement) -> Result<ElementDetail, ErreurNord> {
        Err(erreur_j8())
    }
    /// Liste les éléments terminés.
    fn file_termines(&self, _limite: usize) -> Result<Vec<ElementTermine>, ErreurNord> {
        Err(erreur_j8())
    }
    /// Supprime un élément.
    fn file_supprimer(&self, _id: IdElement) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Verrouille un élément.
    fn file_verrouiller(&self, _id: IdElement) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Déverrouille un élément.
    fn file_deverrouiller(&self, _id: IdElement) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Purge les éléments des équipements donnés.
    fn file_purger(&self, _equipements: &[IdEquipement]) -> Result<usize, ErreurNord> {
        Err(erreur_j8())
    }
    /// Vide la file.
    fn file_vider(&self) -> Result<usize, ErreurNord> {
        Err(erreur_j8())
    }
    /// Relance un élément.
    fn file_reessayer(&self, _id: IdElement) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Définit le mode atomique d'un élément.
    fn file_definir_atomique(&self, _id: IdElement, _mode: Mode) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Ajoute un élément de verrouillage.
    fn file_ajouter_verrou(
        &self,
        _equipements: &[IdEquipement],
        _bloquant: bool,
    ) -> Result<IdElement, ErreurNord> {
        Err(erreur_j8())
    }
    /// Attend un élément ou la file, avec délai facultatif.
    fn file_attendre(
        &self,
        _id: Option<IdElement>,
        _delai: Option<Duration>,
    ) -> Result<ResultatAttente, ErreurNord> {
        Err(erreur_j8())
    }
    /// Dépose un retour arrière dans la file.
    fn file_retour_arriere(&self, _id: IdElement) -> Result<IdElement, ErreurNord> {
        Err(erreur_j8())
    }
    /// Dépose une application dans la file (extension J8 du moteur transactions).
    fn appliquer_file(
        &self,
        _arguments: &[String],
        _options: &OptionsFileCli,
    ) -> Result<Deposition, ErreurNord> {
        Err(erreur_j8())
    }
}

/// Détail non sensible d'un élément de file.
#[derive(Clone)]
pub struct ElementDetail {
    /// Résumé non sensible de l'élément.
    pub resume: ResumeElement,
    /// Politique d'erreur associée.
    pub option_erreur: OptionErreur,
    /// Nombre de changements par équipement.
    pub changements: Vec<(IdEquipement, usize)>,
    /// Erreurs passagères observées.
    pub erreurs: Vec<ErreurPassagere>,
    /// Configuration interne conservée pour les opérations métier, jamais affichée.
    pub contenu_configuration: String,
    /// Emplacement interne éventuel, jamais affiché.
    pub chemin_interne: Option<String>,
}

impl std::fmt::Debug for ElementDetail {
    /// N'expose ni configuration, ni chemin interne.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ElementDetail")
            .field("resume", &self.resume)
            .field("option_erreur", &self.option_erreur)
            .field("changements", &self.changements)
            .field("erreurs", &self.erreurs.len())
            .field("contenu", &"[expurgé]")
            .field(
                "chemin_interne",
                &self.chemin_interne.as_ref().map(|_| "[expurgé]"),
            )
            .finish()
    }
}

/// Port des actions de grappe et de mise à jour J8.
pub trait MoteurGrappe {
    /// Lit l'état des membres.
    fn grappe_statut(&self) -> Result<StatutGrappe, ErreurNord> {
        Err(erreur_j8())
    }
    /// Ajoute un membre.
    fn grappe_ajouter(&self, _id: u64, _adresse: &str) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Retire un membre.
    fn grappe_retirer(&self, _id: u64) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Transfère le leadership.
    fn grappe_transferer(&self, _vers: Option<u64>) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Réinitialise un nœud.
    fn grappe_reinitialiser(&self, _force: bool) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Active ou désactive le mode lecture seule.
    fn grappe_lecture_seule(&self, _actif: bool) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Lance une mise à jour de protocole.
    fn mise_a_jour_lancer(&self, _version: u16) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
    /// Lit la progression de mise à jour.
    fn mise_a_jour_statut(&self) -> Result<ResumeMiseAJour, ErreurNord> {
        Err(erreur_j8())
    }
    /// Annule la mise à jour.
    fn mise_a_jour_annuler(&self) -> Result<(), ErreurNord> {
        Err(erreur_j8())
    }
}

/// Analyse les arguments des commandes d'échelle J8.
pub fn analyser_arguments_j8(args: &[String]) -> Result<CommandeJ8, ErreurNord> {
    let usage = || ErreurNord::Usage {
        message: format!(
            "arguments invalides pour {}",
            args.first().map_or("commande J8", String::as_str)
        ),
    };
    let parse_id = |s: &str| s.parse::<u64>().map(IdElement).map_err(|_| usage());
    let parse_node = |s: &str| s.parse::<u64>().ok().filter(|n| *n > 0).ok_or_else(usage);
    let parse_equipement = |s: &str| IdEquipement::nouveau(s).map_err(|_| usage());
    let Some(root) = args.first().map(String::as_str) else {
        return Err(usage());
    };
    match root {
        "aide" | "--help" | "-h" if args.len() == 1 => Ok(CommandeJ8::Aide),
        "file" => {
            let Some(action) = args.get(1).map(String::as_str) else {
                return Err(usage());
            };
            let rest = &args[2..];
            match action {
                "lister" => {
                    let mut filtre = FiltreFile {
                        equipement: None,
                        etat: None,
                        limite: None,
                    };
                    let mut i = 0;
                    while i < rest.len() {
                        let val = rest.get(i + 1).ok_or_else(usage)?;
                        match rest[i].as_str() {
                            "--equipement" if filtre.equipement.is_none() => {
                                filtre.equipement = Some(parse_equipement(val)?)
                            }
                            "--etat" if filtre.etat.is_none() => {
                                filtre.etat = Some(match val.as_str() {
                                    "en-attente" => EtatElement::EnAttente { attend: Vec::new() },
                                    "en-cours" => EtatElement::EnCours,
                                    "verrouille" => EtatElement::Verrouille {
                                        raison: String::new(),
                                    },
                                    _ => return Err(usage()),
                                })
                            }
                            _ => return Err(usage()),
                        }
                        i += 2;
                    }
                    Ok(CommandeJ8::FileLister(filtre))
                }
                "detail" if rest.len() == 1 => Ok(CommandeJ8::FileDetail(parse_id(&rest[0])?)),
                "termines" => {
                    let limite = if rest.is_empty() {
                        100
                    } else if rest.len() == 2 && rest[0] == "--limite" {
                        rest[1].parse().map_err(|_| usage())?
                    } else {
                        return Err(usage());
                    };
                    if limite > 1000 {
                        return Err(usage());
                    }
                    Ok(CommandeJ8::FileTermines(limite))
                }
                "supprimer" | "verrouiller" | "deverrouiller" | "reessayer" | "retour-arriere"
                    if rest.len() == 1 =>
                {
                    let id = parse_id(&rest[0])?;
                    Ok(match action {
                        "supprimer" => CommandeJ8::FileSupprimer(id),
                        "verrouiller" => CommandeJ8::FileVerrouiller(id),
                        "deverrouiller" => CommandeJ8::FileDeverrouiller(id),
                        "reessayer" => CommandeJ8::FileReessayer(id),
                        _ => CommandeJ8::FileRetourArriere(id),
                    })
                }
                "vider" if rest.is_empty() => Ok(CommandeJ8::FileVider),
                "purger" if !rest.is_empty() => {
                    let mut ids = Vec::new();
                    for nom in rest {
                        let id = parse_equipement(nom)?;
                        if !ids.contains(&id) {
                            ids.push(id);
                        }
                    }
                    Ok(CommandeJ8::FilePurger(ids))
                }
                "atomique" if rest.len() == 2 => Ok(CommandeJ8::FileAtomique(
                    parse_id(&rest[0])?,
                    match rest[1].as_str() {
                        "oui" => Mode::Atomique,
                        "non" => Mode::NonAtomique,
                        _ => return Err(usage()),
                    },
                )),
                "ajouter-verrou" => {
                    let bloque = rest.last().is_some_and(|v| v == "--bloquant");
                    let noms = if bloque {
                        &rest[..rest.len() - 1]
                    } else {
                        rest
                    };
                    if noms.is_empty() {
                        return Err(usage());
                    }
                    Ok(CommandeJ8::FileAjouterVerrou(
                        noms.iter()
                            .map(|n| parse_equipement(n))
                            .collect::<Result<Vec<_>, _>>()?,
                        bloque,
                    ))
                }
                "attendre" => {
                    let mut id = None;
                    let mut delai = None;
                    let mut i = 0;
                    while i < rest.len() {
                        if rest[i] == "--delai" && delai.is_none() {
                            let secs = rest
                                .get(i + 1)
                                .ok_or_else(usage)?
                                .parse::<u64>()
                                .map_err(|_| usage())?;
                            delai = Some(Duration::from_secs(secs));
                            i += 2;
                        } else if id.is_none() && !rest[i].starts_with('-') {
                            id = Some(parse_id(&rest[i])?);
                            i += 1;
                        } else {
                            return Err(usage());
                        }
                    }
                    Ok(CommandeJ8::FileAttendre(id, delai))
                }
                _ => Err(usage()),
            }
        }
        "grappe" => {
            let action = args.get(1).map(String::as_str).ok_or_else(usage)?;
            let r = &args[2..];
            match action {
                "statut" if r.is_empty() => Ok(CommandeJ8::GrappeStatut),
                "ajouter" if r.len() == 2 => {
                    Ok(CommandeJ8::GrappeAjouter(parse_node(&r[0])?, r[1].clone()))
                }
                "retirer" if r.len() == 1 => Ok(CommandeJ8::GrappeRetirer(parse_node(&r[0])?)),
                "transferer" if r.len() <= 1 => Ok(CommandeJ8::GrappeTransferer(
                    r.first().map(|s| parse_node(s)).transpose()?,
                )),
                "reinitialiser" if r.is_empty() || r == ["--force"] => {
                    Ok(CommandeJ8::GrappeReinitialiser(!r.is_empty()))
                }
                "lecture-seule" if r.len() == 1 => {
                    Ok(CommandeJ8::GrappeLectureSeule(match r[0].as_str() {
                        "oui" => true,
                        "non" => false,
                        _ => return Err(usage()),
                    }))
                }
                _ => Err(usage()),
            }
        }
        "mise-a-jour" => match args.get(1).map(String::as_str) {
            Some("lancer") if args.len() == 4 && args[2] == "--version" => {
                Ok(CommandeJ8::MiseAJourLancer(
                    args[3].parse().ok().filter(|v| *v > 0).ok_or_else(usage)?,
                ))
            }
            Some("statut") if args.len() == 2 => Ok(CommandeJ8::MiseAJourStatut),
            Some("annuler") if args.len() == 2 => Ok(CommandeJ8::MiseAJourAnnuler),
            _ => Err(usage()),
        },
        "appliquer" => {
            let mut options = OptionsFileCli {
                envoi: None,
                mode: None,
                option_erreur: None,
                verrou: false,
                bloquer_les_autres: false,
            };
            let mut arguments = Vec::new();
            let mut i = 1;
            while i < args.len() {
                let name = args[i].as_str();
                if name == "--verrou" || name == "--bloquer-les-autres" {
                    let slot = if name == "--verrou" {
                        &mut options.verrou
                    } else {
                        &mut options.bloquer_les_autres
                    };
                    if *slot {
                        return Err(usage());
                    }
                    *slot = true;
                    i += 1;
                    continue;
                }
                if ["--file", "--atomique", "--option-erreur"].contains(&name) {
                    let value = args.get(i + 1).ok_or_else(usage)?;
                    match name {
                        "--file" if options.envoi.is_none() => {
                            options.envoi = Some(match value.as_str() {
                                "asynchrone" => nos_txn::file_commits::Envoi::Asynchrone,
                                "synchrone" => nos_txn::file_commits::Envoi::Synchrone,
                                _ => return Err(usage()),
                            })
                        }
                        "--atomique" if options.mode.is_none() => {
                            options.mode = Some(match value.as_str() {
                                "oui" => Mode::Atomique,
                                "non" => Mode::NonAtomique,
                                _ => return Err(usage()),
                            })
                        }
                        "--option-erreur" if options.option_erreur.is_none() => {
                            options.option_erreur = Some(match value.as_str() {
                                "continuer" => OptionErreur::Continuer,
                                "retour" => OptionErreur::RetourArriere,
                                "arret" => OptionErreur::Arret,
                                _ => return Err(usage()),
                            })
                        }
                        _ => return Err(usage()),
                    }
                    i += 2;
                } else {
                    arguments.push(args[i].clone());
                    i += 1;
                }
            }
            if arguments.is_empty() {
                return Err(usage());
            }
            Ok(CommandeJ8::Appliquer { arguments, options })
        }
        _ => Err(usage()),
    }
}

fn erreur_j8() -> ErreurNord {
    ErreurNord::Usage {
        message: "commande J8 non disponible".to_owned(),
    }
}

/// Exécute une commande J8 et rend son code de sortie.
pub fn executer_j8(
    args: &[String],
    moteur: &(impl MoteurFileCommits + MoteurGrappe),
    sortie: &mut dyn Write,
    erreurs: &mut dyn Write,
) -> CodeSortie {
    let commande = match analyser_arguments_j8(args) {
        Ok(c) => c,
        Err(e) => return ecrire_erreur(erreurs, &e, args),
    };
    let result: Result<String, ErreurNord> = (|| {
        use std::fmt::Write as FmtWrite;
        let mut s = String::new();
        match commande {
            CommandeJ8::Aide => s.push_str(&aide_j8()),
            CommandeJ8::FileLister(f) => {
                let rows = moteur.file_lister(&f)?;
                if rows.is_empty() {
                    s.push_str("la file est vide\n")
                } else {
                    s.push_str("numero\tage\tetat\tequipements\tattend\tatomique\tutilisateur\n");
                    for e in rows {
                        let equip = e
                            .equipements
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let attend = if e.attend.is_empty() {
                            "-".to_owned()
                        } else {
                            e.attend
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(",")
                        };
                        let _ = writeln!(
                            s,
                            "{}\t{}s\t{}\t{}\t{}\t{}\t{}",
                            e.id.0,
                            e.age.as_secs(),
                            etat_texte(&e.etat),
                            equip,
                            attend,
                            oui_non(e.atomique),
                            e.utilisateur
                        );
                    }
                }
            }
            CommandeJ8::FileDetail(id) => {
                let d = moteur.file_detail(id)?;
                let r = &d.resume;
                let _ = writeln!(
                    s,
                    "élément {}\nétat : {}\ndéposé par : {} (il y a {} s)\nmode : {}\noption d'erreur : {}\nattend : {}\néquipements :",
                    id.0,
                    etat_texte(&r.etat),
                    r.utilisateur,
                    r.age.as_secs(),
                    if r.atomique {
                        "atomique"
                    } else {
                        "non atomique"
                    },
                    option_texte(&d.option_erreur),
                    if r.attend.is_empty() {
                        "-".to_owned()
                    } else {
                        r.attend
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",")
                    }
                );
                for (eq, n) in d.changements {
                    let _ = writeln!(s, "  {eq} : {n} changement(s)");
                }
                s.push_str("erreurs passagères :\n");
                for e in d.erreurs {
                    let _ = writeln!(
                        s,
                        "  {} : {} (depuis {} s)",
                        e.equipement,
                        e.raison,
                        age_horodatage(e.depuis)
                    );
                }
            }
            CommandeJ8::FileTermines(n) => {
                let v = moteur.file_termines(n)?;
                if v.is_empty() {
                    s.push_str("aucun élément terminé\n")
                } else {
                    for e in v {
                        let ok = e
                            .reussis
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(",");
                        let nok = e
                            .echoues
                            .iter()
                            .map(|(id, r)| format!("{id} ({r})"))
                            .collect::<Vec<_>>()
                            .join(",");
                        let _ = writeln!(
                            s,
                            "{}\t{}\t{}\t{}",
                            e.id.0,
                            formater_horodatage(e.quand),
                            ok,
                            nok
                        );
                    }
                }
            }
            CommandeJ8::FileSupprimer(id) => {
                moteur.file_supprimer(id)?;
                let _ = writeln!(s, "élément {id} supprimé");
            }
            CommandeJ8::FileVerrouiller(id) => {
                moteur.file_verrouiller(id)?;
                let _ = writeln!(s, "élément {id} verrouillé");
            }
            CommandeJ8::FileDeverrouiller(id) => {
                moteur.file_deverrouiller(id)?;
                let _ = writeln!(s, "élément {id} déverrouillé");
            }
            CommandeJ8::FilePurger(ids) => {
                let n = moteur.file_purger(&ids)?;
                let _ = writeln!(s, "{n} élément(s) modifié(s)");
            }
            CommandeJ8::FileVider => {
                let n = moteur.file_vider()?;
                let _ = writeln!(s, "{n} élément(s) supprimé(s)");
            }
            CommandeJ8::FileReessayer(id) => {
                moteur.file_reessayer(id)?;
                let _ = writeln!(s, "élément {id} relancé");
            }
            CommandeJ8::FileAtomique(id, m) => {
                moteur.file_definir_atomique(id, m)?;
                let _ = writeln!(
                    s,
                    "élément {id} : mode {}",
                    if m == Mode::Atomique {
                        "atomique"
                    } else {
                        "non atomique"
                    }
                );
            }
            CommandeJ8::FileAjouterVerrou(ids, b) => {
                let id = moteur.file_ajouter_verrou(&ids, b)?;
                let _ = writeln!(s, "verrou déposé : élément {id}");
            }
            CommandeJ8::FileAttendre(id, d) => match moteur.file_attendre(id, d)? {
                ResultatAttente::Delai => {
                    return Err(ErreurNord::FileCommits(Box::new(
                        ErreurFileCommits::DelaiDepasse {
                            id: id.unwrap_or(IdElement(0)),
                        },
                    )));
                }
                ResultatAttente::Termine(e) => {
                    if id.is_none() && e.id.0 == 0 {
                        s.push_str("la file est vide\n")
                    } else {
                        let _ = writeln!(s, "élément {} terminé", e.id.0);
                    }
                }
            },
            CommandeJ8::FileRetourArriere(id) => {
                let nouveau = moteur.file_retour_arriere(id)?;
                let _ = writeln!(s, "retour en arrière déposé : élément {nouveau}");
            }
            CommandeJ8::GrappeStatut => {
                let st = moteur.grappe_statut()?;
                let role = role_texte(st.role);
                let meneur = st
                    .meneur
                    .as_ref()
                    .map_or("-".to_owned(), |p| format!("{} ({})", p.id, p.adresse));
                let _ = writeln!(
                    s,
                    "nœud local : {}\nrôle : {}\nmeneur : {}\nterme : {}\nprotocole : {}\nlecture seule : {}\nmembres :\nnœud\tadresse\trôle\tjournal\tretard\tjoignable",
                    st.id_noeud,
                    role,
                    meneur,
                    st.terme,
                    st.protocole_actif,
                    oui_non(st.lecture_seule)
                );
                for n in st.membres {
                    let retard = if n.joignable {
                        n.retard.to_string()
                    } else {
                        "-".to_owned()
                    };
                    let _ = writeln!(
                        s,
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        n.id,
                        n.adresse,
                        role_texte(n.role),
                        journal_texte(n.etat_journal),
                        retard,
                        oui_non(n.joignable)
                    );
                }
            }
            CommandeJ8::GrappeAjouter(id, a) => {
                moteur.grappe_ajouter(id, &a)?;
                let _ = writeln!(s, "nœud {id} ajouté ({a})");
            }
            CommandeJ8::GrappeRetirer(id) => {
                moteur.grappe_retirer(id)?;
                let _ = writeln!(s, "nœud {id} retiré");
            }
            CommandeJ8::GrappeTransferer(id) => {
                moteur.grappe_transferer(id)?;
                s.push_str("transfert de meneur demandé\n");
            }
            CommandeJ8::GrappeReinitialiser(f) => {
                moteur.grappe_reinitialiser(f)?;
                s.push_str("nœud réinitialisé\n");
            }
            CommandeJ8::GrappeLectureSeule(v) => {
                moteur.grappe_lecture_seule(v)?;
                let _ = writeln!(s, "lecture seule : {}", oui_non(v));
            }
            CommandeJ8::MiseAJourLancer(v) => {
                moteur.mise_a_jour_lancer(v)?;
                let _ = writeln!(s, "mise à jour lancée vers le protocole {v}");
            }
            CommandeJ8::MiseAJourStatut => {
                let r = moteur.mise_a_jour_statut()?;
                let _ = writeln!(s, "état : {}", resume_texte(&r));
            }
            CommandeJ8::MiseAJourAnnuler => {
                moteur.mise_a_jour_annuler()?;
                s.push_str("mise à jour annulée\n");
            }
            CommandeJ8::Appliquer { arguments, options } => {
                let statut = moteur.grappe_statut()?;
                if statut.role != nos_store::replication::Role::Meneur {
                    return Err(ErreurNord::Stockage(Box::new(ErreurStockage::PasMeneur {
                        meneur_connu: statut.meneur.map(|m| m.adresse),
                    })));
                }
                match moteur.appliquer_file(&arguments, &options)? {
                    Deposition::Identifiant(id) => {
                        let _ = writeln!(s, "élément de file {id}");
                    }
                    Deposition::Termine(e) => {
                        let _ = writeln!(s, "élément de file {} terminé", e.id.0);
                    }
                }
            }
        }
        Ok(s)
    })();
    match result {
        Ok(s) => {
            if sortie.write_all(s.as_bytes()).is_err() {
                return CodeSortie::Stockage;
            }
            CodeSortie::Succes
        }
        Err(e) => ecrire_erreur(erreurs, &e, args),
    }
}

fn ecrire_erreur(w: &mut dyn Write, e: &ErreurNord, args: &[String]) -> CodeSortie {
    let texte = match e {
        ErreurNord::Stockage(source) => match source.as_ref() {
            ErreurStockage::PasMeneur { meneur_connu } => match meneur_connu {
                Some(adresse) => {
                    format!("écriture refusée : ce nœud n'est pas meneur (meneur : {adresse})")
                }
                None => "écriture refusée : ce nœud n'est pas meneur".to_owned(),
            },
            autre => autre.to_string(),
        },
        ErreurNord::FileCommits(source) => match source.as_ref() {
            ErreurFileCommits::ElementInconnu { id } => format!("élément {id} inconnu"),
            ErreurFileCommits::ElementEnCours { id } => {
                format!("élément {id} en cours : action impossible")
            }
            ErreurFileCommits::ElementVerrouille { id, .. } => {
                format!("élément {id} verrouillé : action impossible")
            }
            ErreurFileCommits::DelaiDepasse { id } => {
                let delai = args
                    .windows(2)
                    .find(|pair| pair[0] == "--delai")
                    .and_then(|pair| pair[1].parse::<u64>().ok())
                    .unwrap_or(0);
                format!("délai dépassé ({delai} s) en attendant l'élément {id}")
            }
            autre => autre.to_string(),
        },
        _ => e.to_string(),
    };
    let _ = writeln!(w, "erreur : {texte}");
    e.code_sortie()
}
fn oui_non(v: bool) -> &'static str {
    if v { "oui" } else { "non" }
}
fn etat_texte(e: &EtatElement) -> &'static str {
    match e {
        EtatElement::EnAttente { .. } => "en-attente",
        EtatElement::EnCours => "en-cours",
        EtatElement::Verrouille { .. } => "verrouille",
    }
}
fn role_texte(r: nos_store::replication::Role) -> &'static str {
    match r {
        nos_store::replication::Role::Meneur => "meneur",
        nos_store::replication::Role::Suiveur => "suiveur",
        nos_store::replication::Role::Candidat => "candidat",
        nos_store::replication::Role::Apprenant => "apprenant",
        nos_store::replication::Role::Desactive => "désactivé",
    }
}
fn journal_texte(e: nos_store::replication::EtatJournal) -> &'static str {
    match e {
        nos_store::replication::EtatJournal::ASynchronise => "a-jour",
        nos_store::replication::EtatJournal::EnRetard => "en-retard",
        nos_store::replication::EtatJournal::Injoignable => "injoignable",
        nos_store::replication::EtatJournal::InstantaneRequis => "instantané-requis",
    }
}
fn option_texte(e: &OptionErreur) -> &'static str {
    match e {
        OptionErreur::Continuer => "continuer",
        OptionErreur::RetourArriere => "retour arrière",
        OptionErreur::Arret => "arrêter",
    }
}
fn resume_texte(e: &ResumeMiseAJour) -> String {
    let base = match e.etat {
        EtatResume::EnAttente => "en attente",
        EtatResume::NoeudEnCours => "nœud en cours",
        EtatResume::ProtocoleActive => "protocole actif",
        EtatResume::Annulee => "annulée",
        EtatResume::Echec => "échec",
    };
    match (e.noeud.as_ref(), e.etape.as_ref()) {
        (Some(n), Some(et)) => format!("{base} (nœud {n}, {et})"),
        (Some(n), None) => format!("{base} (nœud {n})"),
        (None, _) => base.to_owned(),
    }
}
fn age_horodatage(h: Horodatage) -> u64 {
    1_700_000_000_000u64.saturating_sub(h.0) / 1000
}
/// Grammaire des commandes J8.
pub fn aide_j8() -> String {
    "Commandes J8 :\n  file lister|detail|termines|supprimer|verrouiller|deverrouiller|purger|vider|reessayer|atomique|ajouter-verrou|attendre|retour-arriere\n  grappe statut|ajouter|retirer|transferer|reinitialiser|lecture-seule\n  mise-a-jour lancer|statut|annuler\n  appliquer <modifications> [--file synchrone|asynchrone] [--atomique oui|non] [--option-erreur continuer|retour] [--verrou] [--bloquer-les-autres]\n".to_owned()
}

use nos_store::replication::StatutGrappe;
use nos_txn::file_commits::{
    Deposition, ElementTermine, ErreurPassagere, IdElement, Mode, OptionErreur, ResultatAttente,
    ResumeElement,
};

impl From<CodeSortie> for u8 {
    /// Même valeur que [`CodeSortie::valeur`].
    fn from(code: CodeSortie) -> u8 {
        code.valeur()
    }
}

/// Format de sortie de `plan` (`NSO-TXN-DRYRUN-02`).
///
/// `Texte` : le texte de `Plan::afficher`. `Xml` : seulement le natif, les octets exacts de
/// `Plan::charge`, sans rien ajouter (pas même un saut de ligne).
///
/// ```
/// use nos_north::commandes::FormatSortie;
///
/// assert_ne!(FormatSortie::Texte, FormatSortie::Xml);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatSortie {
    /// Texte lisible (défaut).
    Texte,
    /// Natif seul, octets exacts.
    Xml,
}

/// Une modification demandée à `plan` ou `appliquer`, dans l'ordre de la ligne de commande.
///
/// - `--set <chemin>=<valeur>` : le chemin s'arrête au premier `=` situé hors d'un prédicat `[...]`
///   et hors d'un littéral entre apostrophes ou guillemets ; le reste est la valeur (peut être vide,
///   peut contenir `=`). Sans `=` : erreur d'utilisation. La valeur est analysée avec le type de la
///   feuille (`ArbreDonnees::definir_texte`).
/// - `--delete <chemin>` : opération `delete` (le nœud doit exister).
/// - `--fichier <edition.xml>` : édition XML au format `edit-config`, lue par `decoder_edition_xml`.
///
/// Le chemin est analysé dès l'analyse des arguments (`CheminDonnees::analyser`).
///
/// `Debug` est **manuel** : il n'écrit que le genre et le chemin (ou le nom du fichier), jamais la
/// valeur de `--set` (elle peut être un secret de configuration).
///
/// ```
/// use nos_data::chemin::CheminDonnees;
/// use nos_north::commandes::Modification;
///
/// # fn exemple() -> Result<(), nos_data::erreurs::ErreurDonnees> {
/// let m = Modification::Definir {
///     chemin: CheminDonnees::analyser("/ex-conf:conf/description")?,
///     valeur: "coeur".to_owned(),
/// };
/// assert!(matches!(m, Modification::Definir { .. }));
/// # Ok(()) }
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum Modification {
    /// `--set <chemin>=<valeur>`.
    Definir {
        /// Chemin de la feuille.
        chemin: CheminDonnees,
        /// Valeur en texte, à analyser avec le type de la feuille.
        valeur: String,
    },
    /// `--delete <chemin>`.
    Supprimer {
        /// Chemin du nœud à supprimer.
        chemin: CheminDonnees,
    },
    /// `--fichier <edition.xml>`.
    Fichier(PathBuf),
}

impl std::fmt::Debug for Modification {
    /// Genre et chemin seulement ; jamais la valeur.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Modification::Definir { chemin, .. } => f
                .debug_struct("Definir")
                .field("chemin", chemin)
                .field("valeur", &"***")
                .finish(),
            Modification::Supprimer { chemin } => {
                f.debug_struct("Supprimer").field("chemin", chemin).finish()
            }
            Modification::Fichier(chemin) => f.debug_tuple("Fichier").field(chemin).finish(),
        }
    }
}

/// Options globales, placées avant la commande. Aucune n'est un secret.
///
/// Leur **lecture** (défauts, variables d'environnement, fichier `--config`) est faite par `nos-server`
/// (WP127, assemblage) ; `nos-north` ne fait que les reconnaître et les ignorer dans [`analyser_arguments`].
///
/// ```
/// use nos_north::commandes::OptionsGlobales;
///
/// assert!(OptionsGlobales::default().donnees.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionsGlobales {
    /// `--config <fichier>`.
    pub config: Option<PathBuf>,
    /// `--donnees <dossier>`.
    pub donnees: Option<PathBuf>,
    /// `--cache-schemas <dossier>`.
    pub cache_schemas: Option<PathBuf>,
    /// `--profils <dossier>`.
    pub profils: Option<PathBuf>,
}

/// Une commande analysée : une variante par ligne de la grammaire.
///
/// `Debug` est **manuel** (`BRIEF-SEC-1`) : jamais la valeur d'un `--set`, jamais le texte de
/// `--raison`, `--message` ou `--auteur` (seule leur présence), et `***` à la place des noms de
/// variables d'environnement de `Ajouter`.
///
/// ```
/// use nos_north::commandes::Commande;
///
/// assert_eq!(Commande::Aide, Commande::Aide);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum Commande {
    /// `aide`, `--help`, `-h`.
    Aide,
    /// `equipements` (ou `equipement lister`).
    Equipements,
    /// `equipement <id> ajouter ...`. Aucun secret : seulement les noms des variables.
    Ajouter {
        /// Nom unique de l'équipement.
        id: IdEquipement,
        /// Adresse IP ou nom d'hôte.
        hote: String,
        /// Port ; `None` : 830.
        port: Option<u16>,
        /// Nom du profil `nos-connect`.
        profil: String,
        /// Empreinte attendue de la clé d'hôte SSH (`SHA256:...`).
        empreinte_hote: String,
        /// Nom de la variable d'environnement qui porte l'utilisateur.
        var_utilisateur: String,
        /// Nom de la variable d'environnement qui porte le mot de passe.
        var_mot_de_passe: String,
    },
    /// `equipement <id> retirer`.
    Retirer {
        /// Équipement.
        id: IdEquipement,
    },
    /// `equipement <id> charger-modeles`.
    ChargerModeles {
        /// Équipement.
        id: IdEquipement,
    },
    /// `equipement <id> sync-from`.
    SyncFrom {
        /// Équipement.
        id: IdEquipement,
    },
    /// `equipement <id> check-sync`.
    CheckSync {
        /// Équipement.
        id: IdEquipement,
    },
    /// `equipement <id> acquitter [--raison <texte>] [--confirmer] [--auteur <nom>]`.
    ///
    /// `--raison` est obligatoire et non vide **avec** `--confirmer` ; sans `--confirmer`, la commande
    /// ne fait que lister (aperçu) et `--raison` est facultative.
    Acquitter {
        /// Équipement.
        id: IdEquipement,
        /// Raison de l'acquittement (`None` si absente).
        raison: Option<String>,
        /// Confirmation explicite : sans elle, rien n'est clos.
        confirmer: bool,
        /// Auteur de la clôture ; `None` : `Moteur::auteur_par_defaut`.
        auteur: Option<String>,
    },
    /// `equipement <id> compare-config`.
    CompareConfig {
        /// Équipement.
        id: IdEquipement,
    },
    /// `equipement <id> show-config [<chemin>]`.
    ShowConfig {
        /// Équipement.
        id: IdEquipement,
        /// Sous-arbre à montrer ; `None` : toute la copie.
        chemin: Option<CheminDonnees>,
    },
    /// `equipement <id> plan <modification>... [--format texte|xml]`.
    Plan {
        /// Équipement.
        id: IdEquipement,
        /// Au moins une modification, dans l'ordre de la ligne.
        modifications: Vec<Modification>,
        /// Format de sortie ; `Texte` par défaut.
        format: FormatSortie,
    },
    /// `equipement <id> appliquer <modification>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>]`.
    Appliquer {
        /// Équipement.
        id: IdEquipement,
        /// Au moins une modification, dans l'ordre de la ligne.
        modifications: Vec<Modification>,
        /// Empreinte vue par l'utilisateur (`BRIEF-SIG-1`).
        empreinte: Option<EmpreintePlan>,
        /// Message du commit ; `None` : message vide.
        message: Option<String>,
        /// Auteur du commit ; `None` : `Moteur::auteur_par_defaut`.
        auteur: Option<String>,
    },
    /// `historique [--equipement <id>] [--limite <n>] [--marqueurs]`.
    Historique {
        /// Ne garde que les commits qui touchent cet équipement ; montre alors aussi les marqueurs.
        equipement: Option<IdEquipement>,
        /// Nombre maximal de lignes (≥ 1), **après** le masquage des marqueurs.
        limite: Option<usize>,
        /// Montre les commits-marqueurs de transaction.
        marqueurs: bool,
    },
    /// `historique <numero> [--equipement <id>]`.
    HistoriqueCommit {
        /// Numéro de commit (≥ 1).
        numero: NumeroCommit,
        /// Restreint les changements à cet équipement et montre sa config après ce commit.
        equipement: Option<IdEquipement>,
    },
}

impl std::fmt::Debug for Commande {
    /// Sans valeur de `--set`, sans texte libre (`--raison`, `--message`, `--auteur` : présence
    /// seulement), `***` pour les variables d'`Ajouter`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Commande::Aide => f.write_str("Aide"),
            Commande::Equipements => f.write_str("Equipements"),
            Commande::Ajouter {
                id,
                hote,
                port,
                profil,
                empreinte_hote,
                ..
            } => f
                .debug_struct("Ajouter")
                .field("id", id)
                .field("hote", hote)
                .field("port", port)
                .field("profil", profil)
                .field("empreinte_hote", empreinte_hote)
                .field("var_utilisateur", &"***")
                .field("var_mot_de_passe", &"***")
                .finish(),
            Commande::Retirer { id } => f.debug_struct("Retirer").field("id", id).finish(),
            Commande::ChargerModeles { id } => {
                f.debug_struct("ChargerModeles").field("id", id).finish()
            }
            Commande::SyncFrom { id } => f.debug_struct("SyncFrom").field("id", id).finish(),
            Commande::CheckSync { id } => f.debug_struct("CheckSync").field("id", id).finish(),
            Commande::Acquitter {
                id,
                raison,
                confirmer,
                auteur,
            } => f
                .debug_struct("Acquitter")
                .field("id", id)
                .field("raison", &raison.is_some())
                .field("confirmer", confirmer)
                .field("auteur", &auteur.is_some())
                .finish(),
            Commande::CompareConfig { id } => {
                f.debug_struct("CompareConfig").field("id", id).finish()
            }
            Commande::ShowConfig { id, chemin } => f
                .debug_struct("ShowConfig")
                .field("id", id)
                .field("chemin", chemin)
                .finish(),
            Commande::Plan {
                id,
                modifications,
                format,
            } => f
                .debug_struct("Plan")
                .field("id", id)
                .field("modifications", modifications)
                .field("format", format)
                .finish(),
            Commande::Appliquer {
                id,
                modifications,
                empreinte,
                message,
                auteur,
            } => f
                .debug_struct("Appliquer")
                .field("id", id)
                .field("modifications", modifications)
                .field("empreinte", empreinte)
                .field("message", &message.is_some())
                .field("auteur", &auteur.is_some())
                .finish(),
            Commande::Historique {
                equipement,
                limite,
                marqueurs,
            } => f
                .debug_struct("Historique")
                .field("equipement", equipement)
                .field("limite", limite)
                .field("marqueurs", marqueurs)
                .finish(),
            Commande::HistoriqueCommit { numero, equipement } => f
                .debug_struct("HistoriqueCommit")
                .field("numero", numero)
                .field("equipement", equipement)
                .finish(),
        }
    }
}

/// Le moteur appelé par [`executer`] : une méthode par opération, qui rend les types des contrats M1
/// à M6 et **convertit explicitement** leurs erreurs en [`ErreurNord`] (jamais de `?` implicite).
/// Implémenté par `nos-server` (WP127, assemblage) ; remplacé par une doublure dans les tests de WP125.
///
/// Règles communes à toutes les méthodes :
///
/// - les futures sont `Send` ; aucune méthode ne bloque le fil plus qu'un appel court au magasin ;
/// - le moteur fournit l'horloge (`Horodatage`) ; l'auteur des écritures est passé par l'appelant ;
/// - aucun secret dans les erreurs rendues (noms de variables seulement) ;
/// - **aucune logique de présentation** : le formatage est dans [`executer`].
///
/// ```no_run
/// use nos_north::commandes::Moteur;
///
/// # async fn exemple<M: Moteur>(moteur: &M) -> Result<(), nos_north::erreurs::ErreurNord> {
/// for e in moteur.lister_equipements().await? {
///     println!("{}", e.id);
/// }
/// # Ok(()) }
/// ```
pub trait Moteur {
    /// Auteur par défaut des écritures : la variable d'environnement `USER` si elle est définie et
    /// non vide, sinon `inconnu`.
    fn auteur_par_defaut(&self) -> String;

    /// Les équipements de l'inventaire, triés par identifiant (`Inventaire::lister`).
    fn lister_equipements(
        &self,
    ) -> impl Future<Output = Result<Vec<Equipement>, ErreurNord>> + Send;

    /// Ajoute un équipement (`Inventaire::ajouter`, profils connus du registre, horloge du moteur) ;
    /// rend le numéro du commit. Erreurs : `Equipement(Doublon | ProfilInconnu | InventaireInvalide)`.
    fn ajouter_equipement(
        &self,
        equipement: Equipement,
        auteur: &str,
    ) -> impl Future<Output = Result<NumeroCommit, ErreurNord>> + Send;

    /// Retire un équipement (`Inventaire::retirer`) ; rend le numéro du commit.
    fn retirer_equipement(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl Future<Output = Result<NumeroCommit, ErreurNord>> + Send;

    /// `charger-modeles` : ouvre une session, charge et compile les modèles de l'équipement
    /// (`charger_modeles`, le cache évite les `get-schema`), mémorise les capacités du `<hello>`
    /// (`Inventaire::memoriser_capacites`), ferme la session. Rend le contexte compilé.
    fn charger_modeles(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send;

    /// Contexte des modèles **déjà chargés** (cache), **sans connexion** : sert à construire les
    /// modifications de `plan` et `appliquer`. Si les modèles ne sont pas disponibles :
    /// `Modeles` ou `Equipement(ProfilIncompatible)` dont le texte dit de lancer `sync-from` ou
    /// `charger-modeles`.
    fn modeles(
        &self,
        id: &IdEquipement,
    ) -> impl Future<Output = Result<Arc<ContexteYang>, ErreurNord>> + Send;

    /// `synchroniser_depuis` (une connexion ; charge les modèles au premier contact). **Ne clôt pas**
    /// les transactions à résoudre : c'est `executer` qui appelle ensuite
    /// [`Moteur::cloturer_transactions`].
    fn synchroniser_depuis(
        &self,
        id: &IdEquipement,
        auteur: &str,
    ) -> impl Future<Output = Result<RapportSynchro, ErreurNord>> + Send;

    /// `cloturer_transactions_inachevees(magasin, id, auteur, horodatage du moteur, raison)` : rend les
    /// numéros des commits de clôture écrits (vide : rien à clore). Aucune connexion.
    fn cloturer_transactions(
        &self,
        id: &IdEquipement,
        auteur: &str,
        raison: &str,
    ) -> impl Future<Output = Result<Vec<NumeroCommit>, ErreurNord>> + Send;

    /// `transactions_inachevees(magasin, Some(id))` : du plus récent au plus ancien. Aucune connexion.
    fn transactions_a_resoudre(
        &self,
        id: &IdEquipement,
    ) -> impl Future<Output = Result<Vec<TransactionInachevee>, ErreurNord>> + Send;

    /// `verifier_ecarts` : une connexion (aucune si l'équipement n'a jamais été synchronisé). Sert à
    /// `check-sync` et à `compare-config`. Ne modifie rien.
    fn verifier_ecarts(
        &self,
        id: &IdEquipement,
    ) -> impl Future<Output = Result<RapportEcarts, ErreurNord>> + Send;

    /// La copie gardée de l'équipement (`version: None`) ou sa config juste après le commit `version`
    /// (`Magasin::lire_version`). `Ok(None)` : pas de config (jamais synchronisé, ou pas encore à
    /// cette version). Aucune connexion.
    fn lire_config(
        &self,
        id: &IdEquipement,
        version: Option<NumeroCommit>,
    ) -> impl Future<Output = Result<Option<ArbreDonnees>, ErreurNord>> + Send;

    /// `preparer_plan` avec les réglages hors ligne. **Aucune connexion.** Erreurs de `nos-txn`
    /// rangées dans `ErreurNord::Transaction`.
    fn calculer_plan(
        &self,
        id: &IdEquipement,
        cible: CibleModification,
    ) -> impl Future<Output = Result<Plan, ErreurNord>> + Send;

    /// `appliquer_plan` : options construites par le moteur (auteur, message, empreinte attendue,
    /// horloge, modèles, réglages). Les erreurs sont rangées **sans changement de variante** dans
    /// `ErreurNord::Transaction` (l'effet `Incertain` doit rester visible).
    fn appliquer_plan(
        &self,
        plan: &Plan,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> impl Future<Output = Result<RapportApplication, ErreurNord>> + Send;

    /// `Magasin::journal` : du plus récent au plus ancien, **sans limite** (la limite est appliquée
    /// par `executer`, après le masquage des marqueurs).
    fn journal(
        &self,
        equipement: Option<&IdEquipement>,
    ) -> impl Future<Output = Result<Vec<ResumeCommit>, ErreurNord>> + Send;

    /// `Magasin::detail_commit` ; `Ok(None)` si le numéro n'existe pas.
    fn detail_commit(
        &self,
        numero: NumeroCommit,
    ) -> impl Future<Output = Result<Option<DetailCommit>, ErreurNord>> + Send;
}

/// Sépare les options globales de la commande : lit, au début de `args`, `--config`, `--donnees`,
/// `--cache-schemas`, `--profils` (chacune au plus une fois, avec sa valeur) et rend le reste
/// (qui commence par la commande). Fonction pure, utilisable par `nos-server` pour sa configuration.
///
/// # Erreurs
///
/// `ErreurNord::Usage` : valeur manquante (« l'option --donnees attend une valeur »), option globale
/// donnée deux fois.
///
/// ```no_run
/// use nos_north::commandes::separer_globales;
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["--donnees", "d", "equipements"].map(String::from).to_vec();
/// let (globales, reste) = separer_globales(&args)?;
/// assert_eq!(globales.donnees.as_deref(), Some(std::path::Path::new("d")));
/// assert_eq!(reste, ["equipements".to_owned()]);
/// # Ok(()) }
/// ```
pub fn separer_globales(args: &[String]) -> Result<(OptionsGlobales, &[String]), ErreurNord> {
    let mut globales = OptionsGlobales::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => lire_opt_path(args, &mut i, "--config", &mut globales.config)?,
            "--donnees" => lire_opt_path(args, &mut i, "--donnees", &mut globales.donnees)?,
            "--cache-schemas" => {
                lire_opt_path(args, &mut i, "--cache-schemas", &mut globales.cache_schemas)?
            }
            "--profils" => lire_opt_path(args, &mut i, "--profils", &mut globales.profils)?,
            _ => break,
        }
    }
    Ok((globales, &args[i..]))
}

fn lire_opt_path(
    args: &[String],
    i: &mut usize,
    nom_opt: &str,
    cible: &mut Option<PathBuf>,
) -> Result<(), ErreurNord> {
    if cible.is_some() {
        return Err(ErreurNord::Usage {
            message: format!("l'option {nom_opt} est donnée deux fois"),
        });
    }
    if *i + 1 >= args.len() {
        return Err(ErreurNord::Usage {
            message: format!("l'option {nom_opt} attend une valeur"),
        });
    }
    *cible = Some(PathBuf::from(&args[*i + 1]));
    *i += 2;
    Ok(())
}

/// Extrait le nom seul d'une option (coupe au premier `=`), évitant de divulguer une valeur saisie
/// sous forme `--option=valeur`.
fn nom_option(opt: &str) -> &str {
    opt.split('=').next().unwrap_or(opt)
}

/// Découpe un argument `--set chemin=valeur` au premier `=` hors de crochets et de guillemets.
fn decouper_set(arg: &str) -> Result<(&str, &str), ErreurNord> {
    let mut dans_crochets: usize = 0;
    let mut guillemet: Option<char> = None;

    for (idx, ch) in arg.char_indices() {
        if let Some(g) = guillemet {
            if ch == g {
                guillemet = None;
            }
        } else if ch == '\'' || ch == '"' {
            guillemet = Some(ch);
        } else if ch == '[' {
            dans_crochets += 1;
        } else if ch == ']' && dans_crochets > 0 {
            dans_crochets -= 1;
        } else if ch == '=' && dans_crochets == 0 {
            return Ok((&arg[..idx], &arg[idx + 1..]));
        }
    }

    Err(ErreurNord::Usage {
        message:
            "l'argument de --set ne contient pas de signe « = » séparant le chemin et la valeur"
                .to_owned(),
    })
}

/// Lit la valeur d'une option en vérifiant qu'elle n'est pas déjà définie et qu'une valeur est fournie.
fn lire_valeur_option(
    args: &[String],
    i: &mut usize,
    nom_opt: &str,
    cible: &mut Option<String>,
) -> Result<(), ErreurNord> {
    if cible.is_some() {
        return Err(ErreurNord::Usage {
            message: format!("l'option {nom_opt} est donnée deux fois"),
        });
    }
    if *i + 1 >= args.len() {
        return Err(ErreurNord::Usage {
            message: format!("l'option {nom_opt} attend une valeur"),
        });
    }
    *cible = Some(args[*i + 1].clone());
    *i += 2;
    Ok(())
}

/// Analyse les modifications (`--set`, `--delete`, `--fichier`), partagé entre `plan` et `appliquer`.
fn analyser_modifications(
    args: &[String],
    i: &mut usize,
    modifications: &mut Vec<Modification>,
) -> Result<bool, ErreurNord> {
    match args[*i].as_str() {
        "--set" => {
            if *i + 1 >= args.len() {
                return Err(ErreurNord::Usage {
                    message: "l'option --set attend une valeur".to_owned(),
                });
            }
            let (chemin_str, val_str) = decouper_set(&args[*i + 1])?;
            let chemin = CheminDonnees::analyser(chemin_str).map_err(|e| ErreurNord::Usage {
                message: format!("chemin invalide « {chemin_str} » : {e}"),
            })?;
            modifications.push(Modification::Definir {
                chemin,
                valeur: val_str.to_owned(),
            });
            *i += 2;
            Ok(true)
        }
        "--delete" => {
            if *i + 1 >= args.len() {
                return Err(ErreurNord::Usage {
                    message: "l'option --delete attend une valeur".to_owned(),
                });
            }
            let chemin = CheminDonnees::analyser(&args[*i + 1]).map_err(|e| ErreurNord::Usage {
                message: format!("chemin invalide « {} » : {e}", args[*i + 1]),
            })?;
            modifications.push(Modification::Supprimer { chemin });
            *i += 2;
            Ok(true)
        }
        "--fichier" => {
            if *i + 1 >= args.len() {
                return Err(ErreurNord::Usage {
                    message: "l'option --fichier attend une valeur".to_owned(),
                });
            }
            modifications.push(Modification::Fichier(PathBuf::from(&args[*i + 1])));
            *i += 2;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// Vérifie qu'aucun argument inattendu n'est fourni pour une sous-commande simple.
fn verifier_aucun_argument(sub_args: &[String], commande: &str) -> Result<(), ErreurNord> {
    if let Some(a) = sub_args.first() {
        if a.starts_with("--") {
            return Err(ErreurNord::Usage {
                message: format!(
                    "option inconnue « {} » pour la commande {commande}",
                    nom_option(a)
                ),
            });
        }
        return Err(ErreurNord::Usage {
            message: format!("argument inattendu pour la commande {commande}"),
        });
    }
    Ok(())
}

fn analyser_cmd_ajouter(id: IdEquipement, sub_args: &[String]) -> Result<Commande, ErreurNord> {
    let mut hote = None;
    let mut port = None;
    let mut profil = None;
    let mut empreinte_hote = None;
    let mut var_utilisateur = None;
    let mut var_mot_de_passe = None;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--hote" => lire_valeur_option(sub_args, &mut i, "--hote", &mut hote)?,
            "--port" => {
                if port.is_some() {
                    return Err(ErreurNord::Usage {
                        message: "l'option --port est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                lire_valeur_option(sub_args, &mut i, "--port", &mut val)?;
                if let Some(v) = val {
                    let p: u16 = v.parse().map_err(|_| ErreurNord::Usage {
                        message: "l'option --port attend un entier de 1 à 65535".to_owned(),
                    })?;
                    if p == 0 {
                        return Err(ErreurNord::Usage {
                            message: "l'option --port attend un entier de 1 à 65535".to_owned(),
                        });
                    }
                    port = Some(p);
                }
            }
            "--profil" => lire_valeur_option(sub_args, &mut i, "--profil", &mut profil)?,
            "--empreinte-hote" => {
                lire_valeur_option(sub_args, &mut i, "--empreinte-hote", &mut empreinte_hote)?
            }
            "--var-utilisateur" => {
                lire_valeur_option(sub_args, &mut i, "--var-utilisateur", &mut var_utilisateur)?
            }
            "--var-mot-de-passe" => lire_valeur_option(
                sub_args,
                &mut i,
                "--var-mot-de-passe",
                &mut var_mot_de_passe,
            )?,
            opt if opt.starts_with("--") => {
                return Err(ErreurNord::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande ajouter",
                        nom_option(opt)
                    ),
                });
            }
            _ => {
                return Err(ErreurNord::Usage {
                    message: "argument inattendu pour la commande ajouter".to_owned(),
                });
            }
        }
    }
    let hote = hote.ok_or_else(|| ErreurNord::Usage {
        message: "l'option obligatoire --hote est manquante pour la commande ajouter".to_owned(),
    })?;
    let profil = profil.ok_or_else(|| ErreurNord::Usage {
        message: "l'option obligatoire --profil est manquante pour la commande ajouter".to_owned(),
    })?;
    let empreinte_hote = empreinte_hote.ok_or_else(|| ErreurNord::Usage {
        message: "l'option obligatoire --empreinte-hote est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    let var_utilisateur = var_utilisateur.ok_or_else(|| ErreurNord::Usage {
        message: "l'option obligatoire --var-utilisateur est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    let var_mot_de_passe = var_mot_de_passe.ok_or_else(|| ErreurNord::Usage {
        message: "l'option obligatoire --var-mot-de-passe est manquante pour la commande ajouter"
            .to_owned(),
    })?;
    Ok(Commande::Ajouter {
        id,
        hote,
        port,
        profil,
        empreinte_hote,
        var_utilisateur,
        var_mot_de_passe,
    })
}

fn analyser_cmd_acquitter(id: IdEquipement, sub_args: &[String]) -> Result<Commande, ErreurNord> {
    let mut raison = None;
    let mut confirmer = false;
    let mut auteur = None;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--raison" => lire_valeur_option(sub_args, &mut i, "--raison", &mut raison)?,
            "--confirmer" => {
                if confirmer {
                    return Err(ErreurNord::Usage {
                        message: "l'option --confirmer est donnée deux fois".to_owned(),
                    });
                }
                confirmer = true;
                i += 1;
            }
            "--auteur" => lire_valeur_option(sub_args, &mut i, "--auteur", &mut auteur)?,
            opt if opt.starts_with("--") => {
                return Err(ErreurNord::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande acquitter",
                        nom_option(opt)
                    ),
                });
            }
            _ => {
                return Err(ErreurNord::Usage {
                    message: "argument inattendu pour la commande acquitter".to_owned(),
                });
            }
        }
    }
    if confirmer {
        match &raison {
            Some(r) if !r.trim().is_empty() => {}
            _ => {
                return Err(ErreurNord::Usage {
                    message:
                        "l'option --raison (non vide) est obligatoire avec --confirmer pour la commande acquitter"
                            .to_owned(),
                });
            }
        }
    }
    Ok(Commande::Acquitter {
        id,
        raison,
        confirmer,
        auteur,
    })
}

fn analyser_cmd_show_config(id: IdEquipement, sub_args: &[String]) -> Result<Commande, ErreurNord> {
    let mut chemin = None;
    for a in sub_args {
        if a.starts_with("--") {
            return Err(ErreurNord::Usage {
                message: format!(
                    "option inconnue « {} » pour la commande show-config",
                    nom_option(a)
                ),
            });
        }
        if chemin.is_some() {
            return Err(ErreurNord::Usage {
                message: "argument inattendu pour la commande show-config".to_owned(),
            });
        }
        let c = CheminDonnees::analyser(a).map_err(|e| ErreurNord::Usage {
            message: format!("chemin invalide « {a} » : {e}"),
        })?;
        chemin = Some(c);
    }
    Ok(Commande::ShowConfig { id, chemin })
}

fn analyser_cmd_plan(id: IdEquipement, sub_args: &[String]) -> Result<Commande, ErreurNord> {
    let mut modifications = Vec::new();
    let mut format = FormatSortie::Texte;
    let mut format_defini = false;
    let mut i = 0;
    while i < sub_args.len() {
        if analyser_modifications(sub_args, &mut i, &mut modifications)? {
            continue;
        }
        match sub_args[i].as_str() {
            "--format" => {
                if format_defini {
                    return Err(ErreurNord::Usage {
                        message: "l'option --format est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                lire_valeur_option(sub_args, &mut i, "--format", &mut val)?;
                if let Some(v) = val {
                    match v.as_str() {
                        "texte" => format = FormatSortie::Texte,
                        "xml" => format = FormatSortie::Xml,
                        _ => {
                            return Err(ErreurNord::Usage {
                                message: "la valeur de l'option --format doit être texte ou xml"
                                    .to_owned(),
                            });
                        }
                    }
                    format_defini = true;
                }
            }
            opt if opt.starts_with("--") => {
                return Err(ErreurNord::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande plan",
                        nom_option(opt)
                    ),
                });
            }
            _ => {
                return Err(ErreurNord::Usage {
                    message: "argument inattendu pour la commande plan".to_owned(),
                });
            }
        }
    }
    if modifications.is_empty() {
        return Err(ErreurNord::Usage {
            message:
                "plan : au moins une modification est nécessaire (--set, --delete ou --fichier)"
                    .to_owned(),
        });
    }
    Ok(Commande::Plan {
        id,
        modifications,
        format,
    })
}

fn analyser_cmd_appliquer(id: IdEquipement, sub_args: &[String]) -> Result<Commande, ErreurNord> {
    let mut modifications = Vec::new();
    let mut empreinte = None;
    let mut message = None;
    let mut auteur = None;
    let mut i = 0;
    while i < sub_args.len() {
        if analyser_modifications(sub_args, &mut i, &mut modifications)? {
            continue;
        }
        match sub_args[i].as_str() {
            "--empreinte" => {
                if empreinte.is_some() {
                    return Err(ErreurNord::Usage {
                        message: "l'option --empreinte est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                lire_valeur_option(sub_args, &mut i, "--empreinte", &mut val)?;
                if let Some(v) = val {
                    let emp = v
                        .parse::<EmpreintePlan>()
                        .map_err(|e| ErreurNord::Transaction(Box::new(e)))?;
                    empreinte = Some(emp);
                }
            }
            "--message" => lire_valeur_option(sub_args, &mut i, "--message", &mut message)?,
            "--auteur" => lire_valeur_option(sub_args, &mut i, "--auteur", &mut auteur)?,
            opt if opt.starts_with("--") => {
                return Err(ErreurNord::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande appliquer",
                        nom_option(opt)
                    ),
                });
            }
            _ => {
                return Err(ErreurNord::Usage {
                    message: "argument inattendu pour la commande appliquer".to_owned(),
                });
            }
        }
    }
    if modifications.is_empty() {
        return Err(ErreurNord::Usage {
            message:
                "appliquer : au moins une modification est nécessaire (--set, --delete ou --fichier)"
                    .to_owned(),
        });
    }
    Ok(Commande::Appliquer {
        id,
        modifications,
        empreinte,
        message,
        auteur,
    })
}

fn analyser_cmd_historique(sub_args: &[String]) -> Result<Commande, ErreurNord> {
    let mut numero = None;
    let mut equipement = None;
    let mut limite = None;
    let mut marqueurs = false;
    let mut i = 0;
    while i < sub_args.len() {
        match sub_args[i].as_str() {
            "--equipement" => {
                if equipement.is_some() {
                    return Err(ErreurNord::Usage {
                        message: "l'option --equipement est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                lire_valeur_option(sub_args, &mut i, "--equipement", &mut val)?;
                if let Some(v) = val {
                    let eq = IdEquipement::nouveau(&v).map_err(|e| ErreurNord::Usage {
                        message: format!("l'argument <id> est invalide : {e}"),
                    })?;
                    equipement = Some(eq);
                }
            }
            "--limite" => {
                if limite.is_some() {
                    return Err(ErreurNord::Usage {
                        message: "l'option --limite est donnée deux fois".to_owned(),
                    });
                }
                let mut val = None;
                lire_valeur_option(sub_args, &mut i, "--limite", &mut val)?;
                if let Some(v) = val {
                    let n: usize = v.parse().map_err(|_| ErreurNord::Usage {
                        message: "l'option --limite attend un entier positif (≥ 1)".to_owned(),
                    })?;
                    if n == 0 {
                        return Err(ErreurNord::Usage {
                            message: "l'option --limite attend un entier positif (≥ 1)".to_owned(),
                        });
                    }
                    limite = Some(n);
                }
            }
            "--marqueurs" => {
                if marqueurs {
                    return Err(ErreurNord::Usage {
                        message: "l'option --marqueurs est donnée deux fois".to_owned(),
                    });
                }
                marqueurs = true;
                i += 1;
            }
            opt if opt.starts_with("--") => {
                return Err(ErreurNord::Usage {
                    message: format!(
                        "option inconnue « {} » pour la commande historique",
                        nom_option(opt)
                    ),
                });
            }
            arg => {
                if numero.is_some() {
                    return Err(ErreurNord::Usage {
                        message: "argument inattendu pour la commande historique".to_owned(),
                    });
                }
                let n: u64 = arg.parse().map_err(|_| ErreurNord::Usage {
                    message: "le numéro de commit doit être un entier positif (≥ 1)".to_owned(),
                })?;
                if n == 0 {
                    return Err(ErreurNord::Usage {
                        message: "le numéro de commit doit être un entier positif (≥ 1)".to_owned(),
                    });
                }
                numero = Some(NumeroCommit(n));
                i += 1;
            }
        }
    }
    if let Some(n) = numero {
        if limite.is_some() || marqueurs {
            return Err(ErreurNord::Usage {
                message:
                    "les options --limite et --marqueurs ne sont pas autorisées avec un numéro de commit"
                        .to_owned(),
            });
        }
        Ok(Commande::HistoriqueCommit {
            numero: n,
            equipement,
        })
    } else {
        Ok(Commande::Historique {
            equipement,
            limite,
            marqueurs,
        })
    }
}

/// Analyse les arguments (sans le nom du programme) : fonction **pure**, aucune entrée-sortie, aucune
/// lecture de l'environnement. Ignore les options globales ([`separer_globales`]).
///
/// Règles : voir la documentation du module et la proposition WP107. Cas tranchés :
///
/// - aucun argument après les globales : `Usage` « commande manquante » ;
/// - `aide`, `--help`, `-h` : `Aide` ; `equipement lister` (exactement) : `Equipements` ; pour tout
///   autre `equipement <id> ...`, `<id>` est un nom d'équipement (même `lister`) ;
/// - commande inconnue : `Usage` dont le message nomme la commande (`commande inconnue « bidule »`) ;
/// - identifiant absent ou invalide (`IdEquipement::nouveau`) : `Usage` qui nomme l'argument `<id>` ;
/// - option inconnue, répétée, sans valeur, argument en trop : `Usage` qui nomme l'option et la
///   commande ; option obligatoire absente (`ajouter` : `--hote`, `--profil`, `--empreinte-hote`,
///   `--var-utilisateur`, `--var-mot-de-passe`) : `Usage` qui la nomme ;
/// - `--port` : entier de 1 à 65535 ; `--limite` : entier ≥ 1 ; numéro d'historique : entier ≥ 1 ;
///   `--format` : `texte` ou `xml` ; sinon `Usage` ;
/// - `--set` sans `=`, chemin mal écrit (`CheminDonnees::analyser`) : `Usage` qui cite le chemin ;
/// - `plan` / `appliquer` sans aucune modification : `Usage` ;
/// - `--empreinte` mal formée : `ErreurNord::Transaction(ErreurTxn::EmpreinteInvalide)` (code 2) ;
/// - `acquitter --confirmer` sans `--raison` non vide : `Usage` ;
/// - `historique` : un seul argument positionnel possible, le numéro ; avec un numéro, `--limite` et
///   `--marqueurs` sont refusées.
///
/// Un argument qui ressemble à un mot de passe n'est jamais recopié dans un message d'erreur d'option
/// inconnue : seul le **nom** de l'option est cité.
///
/// ```no_run
/// use nos_north::commandes::{analyser_arguments, Commande};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["equipement", "r1", "sync-from"].map(String::from).to_vec();
/// assert!(matches!(analyser_arguments(&args)?, Commande::SyncFrom { .. }));
/// # Ok(()) }
/// ```
pub fn analyser_arguments(args: &[String]) -> Result<Commande, ErreurNord> {
    let (_, reste) = separer_globales(args)?;
    if reste.is_empty() {
        return Err(ErreurNord::Usage {
            message: "commande manquante".to_owned(),
        });
    }

    match reste[0].as_str() {
        "aide" | "--help" | "-h" => {
            if reste.len() > 1 {
                return Err(ErreurNord::Usage {
                    message: "argument inattendu pour la commande aide".to_owned(),
                });
            }
            Ok(Commande::Aide)
        }
        "equipements" => {
            if reste.len() > 1 {
                return Err(ErreurNord::Usage {
                    message: "argument inattendu pour la commande equipements".to_owned(),
                });
            }
            Ok(Commande::Equipements)
        }
        "equipement" => {
            if reste.len() == 1 {
                return Err(ErreurNord::Usage {
                    message: "l'argument <id> (nom de l'équipement) est manquant pour equipement"
                        .to_owned(),
                });
            }
            if reste.len() == 2 && reste[1] == "lister" {
                return Ok(Commande::Equipements);
            }
            let id = IdEquipement::nouveau(&reste[1]).map_err(|e| ErreurNord::Usage {
                message: format!("l'argument <id> est invalide : {e}"),
            })?;
            if reste.len() == 2 {
                return Err(ErreurNord::Usage {
                    message: format!("sous-commande manquante pour l'équipement {id}"),
                });
            }
            let sub = &reste[2];
            let sub_args = &reste[3..];
            match sub.as_str() {
                "ajouter" => analyser_cmd_ajouter(id, sub_args),
                "retirer" => {
                    verifier_aucun_argument(sub_args, "retirer")?;
                    Ok(Commande::Retirer { id })
                }
                "charger-modeles" => {
                    verifier_aucun_argument(sub_args, "charger-modeles")?;
                    Ok(Commande::ChargerModeles { id })
                }
                "sync-from" => {
                    verifier_aucun_argument(sub_args, "sync-from")?;
                    Ok(Commande::SyncFrom { id })
                }
                "check-sync" => {
                    verifier_aucun_argument(sub_args, "check-sync")?;
                    Ok(Commande::CheckSync { id })
                }
                "acquitter" => analyser_cmd_acquitter(id, sub_args),
                "compare-config" => {
                    verifier_aucun_argument(sub_args, "compare-config")?;
                    Ok(Commande::CompareConfig { id })
                }
                "show-config" => analyser_cmd_show_config(id, sub_args),
                "plan" => analyser_cmd_plan(id, sub_args),
                "appliquer" => analyser_cmd_appliquer(id, sub_args),
                autre => {
                    let nom = if autre.starts_with("--") {
                        nom_option(autre)
                    } else {
                        autre
                    };
                    Err(ErreurNord::Usage {
                        message: format!("commande inconnue « {nom} »"),
                    })
                }
            }
        }
        "historique" => analyser_cmd_historique(&reste[1..]),
        autre => {
            let nom = if autre.starts_with("--") {
                nom_option(autre)
            } else {
                autre
            };
            Err(ErreurNord::Usage {
                message: format!("commande inconnue « {nom} »"),
            })
        }
    }
}

/// Texte de l'aide : la grammaire complète (toutes les commandes, les options globales), un exemple
/// par famille. Contient le mot `equipement`. Texte fixe, décrit dans la proposition WP107. Écrit par
/// `executer` sur la sortie standard pour `Commande::Aide` (code 0).
///
/// ```no_run
/// assert!(nos_north::commandes::aide().contains("equipement"));
/// ```
pub fn aide() -> String {
    r#"nos-server : gestion de configuration d'équipements réseau

Usage : nos-server [options globales] <commande> [arguments]

Options globales (avant la commande) :
  --config <fichier>          Fichier de configuration du serveur
  --donnees <dossier>         Dossier des données (magasin)
  --cache-schemas <dossier>   Dossier de cache des schémas YANG
  --profils <dossier>         Dossier des profils d'équipements

Commandes :
  nos-server [globales] aide | --help | -h
  nos-server [globales] equipements
  nos-server [globales] equipement <id> ajouter --hote <adresse> [--port <n>] --profil <nom> --empreinte-hote <sha256> --var-utilisateur <VARIABLE> --var-mot-de-passe <VARIABLE>
  nos-server [globales] equipement <id> retirer
  nos-server [globales] equipement <id> charger-modeles
  nos-server [globales] equipement <id> sync-from
  nos-server [globales] equipement <id> check-sync
  nos-server [globales] equipement <id> acquitter [--raison <texte>] [--confirmer] [--auteur <nom>]
  nos-server [globales] equipement <id> compare-config
  nos-server [globales] equipement <id> show-config [<chemin>]
  nos-server [globales] equipement <id> plan <modification>... [--format texte|xml]
  nos-server [globales] equipement <id> appliquer <modification>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>]
  nos-server [globales] historique [--equipement <id>] [--limite <n>] [--marqueurs]
  nos-server [globales] historique <numero> [--equipement <id>]

<modification> := --set <chemin>=<valeur> | --delete <chemin> | --fichier <edition.xml>

Exemples :
  nos-server equipements
  nos-server equipement r1 sync-from
  nos-server equipement r1 check-sync
  nos-server equipement r1 compare-config
  nos-server equipement r1 show-config
  nos-server equipement r1 plan --set "/ex-conf:conf/description=nouvelle"
  nos-server equipement r1 appliquer --set "/ex-conf:conf/description=nouvelle"
  nos-server equipement r1 acquitter --confirmer --raison "vérification manuelle"
  nos-server historique --equipement r1
"#
    .to_owned()
}

fn construire_edition(
    schema: &Arc<ContexteYang>,
    modifications: &[Modification],
) -> Result<Edition, ErreurNord> {
    let mut edition = Edition::nouvelle(Arc::clone(schema));
    let mut racines_fichiers: Vec<CheminDonnees> = Vec::new();

    for m in modifications {
        match m {
            Modification::Definir { chemin, valeur } => {
                if let Some(r) = racines_fichiers
                    .iter()
                    .find(|r| chemin.etapes().starts_with(r.etapes()))
                {
                    return Err(ErreurNord::Donnees(Box::new(
                        ErreurDonnees::ElementDuplique { chemin: r.clone() },
                    )));
                }

                let mut arbre_tmp = ArbreDonnees::nouveau(Arc::clone(schema));
                arbre_tmp
                    .definir_texte(chemin, valeur)
                    .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                let val = match arbre_tmp.obtenir(chemin).and_then(|v| v.valeur().cloned()) {
                    Some(v) => Some(v),
                    None => {
                        return Err(ErreurNord::Donnees(Box::new(
                            ErreurDonnees::GenreIncompatible {
                                chemin: chemin.clone(),
                                raison: "le nœud n'est pas une feuille portant une valeur"
                                    .to_owned(),
                            },
                        )));
                    }
                };

                edition
                    .ajouter(chemin, None, val, None)
                    .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            }
            Modification::Supprimer { chemin } => {
                if let Some(r) = racines_fichiers
                    .iter()
                    .find(|r| chemin.etapes().starts_with(r.etapes()))
                {
                    return Err(ErreurNord::Donnees(Box::new(
                        ErreurDonnees::ElementDuplique { chemin: r.clone() },
                    )));
                }
                edition
                    .ajouter(chemin, Some(GenreOperation::Effacement), None, None)
                    .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            }
            Modification::Fichier(fichier) => {
                let contenu = std::fs::read(fichier).map_err(|err| ErreurNord::Io {
                    chemin: fichier.clone(),
                    message: err.to_string(),
                })?;
                let ed_f = decoder_edition_xml(schema, &contenu[..], &OptionsDecodage::default())
                    .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;

                for racine in ed_f.racines {
                    if edition.racines.iter().any(|r| r.chemin == racine.chemin) {
                        return Err(ErreurNord::Donnees(Box::new(
                            ErreurDonnees::ElementDuplique {
                                chemin: racine.chemin,
                            },
                        )));
                    }
                    racines_fichiers.push(racine.chemin.clone());
                    edition.racines.push(racine);
                }
            }
        }
    }

    Ok(edition)
}

fn formater_detail_commit(
    detail: &DetailCommit,
    equipement_filtre: Option<&IdEquipement>,
    config_post: Option<Option<&ArbreDonnees>>,
) -> String {
    let mut out = String::new();
    out.push_str(&format!("commit {}\n", detail.resume.numero));
    out.push_str(&format!(
        "date : {}\n",
        formater_horodatage(detail.resume.horodatage)
    ));
    out.push_str(&format!("auteur : {}\n", detail.resume.auteur));
    let eq_str = if detail.resume.equipements.is_empty() {
        "-".to_owned()
    } else {
        detail
            .resume
            .equipements
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };
    out.push_str(&format!("équipements : {eq_str}\n"));
    out.push_str("message :\n");
    for l in detail.resume.message.lines() {
        if l.is_empty() {
            out.push('\n');
        } else {
            out.push_str(&format!("  {l}\n"));
        }
    }
    out.push_str("changements :\n");
    for c in &detail.changements {
        if let Some(cible) = equipement_filtre
            && c.equipement() != cible
        {
            continue;
        }
        match c {
            ChangementEnregistre::Config {
                equipement,
                base,
                difference,
                ..
            } => {
                let base_str = match base {
                    Some(b) => format!("base {b}"),
                    None => "sans base".to_owned(),
                };
                let r = difference.resume();
                out.push_str(&format!(
                    "  {equipement} ({base_str}) : {} créé(s), {} supprimé(s), {} modifié(s), {} déplacé(s)\n",
                    r.crees, r.supprimes, r.modifies, r.deplaces
                ));
                let rap = RapportEcarts {
                    etat: nos_devices::ecarts::EtatSynchro::Ecart,
                    difference: difference.clone(),
                    version_reference: None,
                };
                for l in rap.texte().lines() {
                    if !l.is_empty() {
                        out.push_str(&format!("  {l}\n"));
                    }
                }
            }
            ChangementEnregistre::Fiche { equipement, fiche } => {
                if fiche.is_some() {
                    out.push_str(&format!("  {equipement} : fiche enregistrée\n"));
                } else {
                    out.push_str(&format!("  {equipement} : fiche retirée\n"));
                }
            }
        }
    }
    if let Some(cible) = equipement_filtre {
        out.push_str(&format!(
            "configuration de {cible} après le commit {} :",
            detail.resume.numero
        ));
        match config_post {
            Some(Some(arbre)) if !arbre.est_vide() => {
                out.push('\n');
                let xml = encoder_xml(
                    arbre,
                    &OptionsEncodage {
                        indentation: Some(2),
                        ..OptionsEncodage::default()
                    },
                );
                out.push_str(&xml);
                out.push('\n');
            }
            _ => {
                out.push_str(" aucune\n");
            }
        }
    }
    out
}

/// Écrit l'erreur sur le flux d'erreur avec le préfixe standard et rend le code de sortie associé.
fn echec<W: Write + ?Sized>(erreurs: &mut W, e: ErreurNord) -> CodeSortie {
    let _ = writeln!(erreurs, "erreur : {}", texte_erreur(&e, &[]));
    e.code_sortie()
}

fn echec_transaction_j2<W: Write + ?Sized>(erreurs: &mut W, e: ErreurNord) -> CodeSortie {
    if let ErreurNord::Transaction(ref boxed) = e {
        match boxed.as_ref() {
            ErreurTxn::AbandonIncomplet { equipements, .. } => {
                let _ = writeln!(erreurs, "erreur : {}", texte_erreur(&e, &[]));
                for id in equipements {
                    let _ = writeln!(
                        erreurs,
                        "{id} : à résoudre (lancer equipement {id} sync-from ou transaction reprendre)"
                    );
                }
                return e.code_sortie();
            }
            ErreurTxn::CopieNonEnregistree { .. } => {
                let _ = writeln!(erreurs, "erreur : {}", texte_erreur(&e, &[]));
                let _ = writeln!(erreurs, "remède : transaction reprendre");
                return e.code_sortie();
            }
            _ => {}
        }
    }
    echec(erreurs, e)
}

fn echec_service<W: Write + ?Sized>(erreurs: &mut W, e: ErreurNord) -> CodeSortie {
    match e {
        ErreurNord::Service(service) => match *service {
            nos_services::erreurs::ErreurService::Transaction(transaction) => {
                echec_transaction_j2(erreurs, ErreurNord::Transaction(transaction))
            }
            autre => echec(erreurs, ErreurNord::Service(Box::new(autre))),
        },
        autre => echec(erreurs, autre),
    }
}

fn erreur_ecriture_sortie(source: std::io::Error) -> ErreurNord {
    ErreurNord::Io {
        chemin: PathBuf::from("<sortie standard>"),
        message: source.to_string(),
    }
}

fn lire_fichier_service(chemin: &std::path::Path) -> Result<String, ErreurNord> {
    const LIMITE_OCTETS: u64 = 16 * 1024 * 1024;
    let erreur_io = |source: std::io::Error| ErreurNord::Io {
        chemin: chemin.to_path_buf(),
        message: source.to_string(),
    };
    let fichier = std::fs::File::open(chemin).map_err(erreur_io)?;
    let mut octets = Vec::new();
    fichier
        .take(LIMITE_OCTETS + 1)
        .read_to_end(&mut octets)
        .map_err(erreur_io)?;
    if octets.len() as u64 > LIMITE_OCTETS {
        return Err(ErreurNord::Io {
            chemin: chemin.to_path_buf(),
            message: "fichier supérieur à la limite de 16 Mio".to_owned(),
        });
    }
    String::from_utf8(octets)
        .map_err(|source| erreur_io(std::io::Error::new(std::io::ErrorKind::InvalidData, source)))
}

fn echapper_controles(texte: &str) -> String {
    texte.chars().flat_map(char::escape_default).collect()
}

/// Écrit l'erreur sur le flux d'erreur en consultant la liste des transactions à résoudre.
fn echec_avec_resoudre<W: Write + ?Sized>(
    erreurs: &mut W,
    e: ErreurNord,
    a_resoudre: &[TransactionInachevee],
) -> CodeSortie {
    let _ = writeln!(erreurs, "erreur : {}", texte_erreur(&e, a_resoudre));
    e.code_sortie()
}

fn exec_aide<S: Write + ?Sized>(sortie: &mut S) -> CodeSortie {
    let _ = write!(sortie, "{}", aide());
    CodeSortie::Succes
}

async fn exec_equipements<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
) -> CodeSortie {
    match moteur.lister_equipements().await {
        Ok(liste) => {
            for eq in &liste {
                let hote = if eq.hote.contains(':') {
                    format!("[{}]", eq.hote)
                } else {
                    eq.hote.clone()
                };
                let _ = writeln!(sortie, "{}  {}:{}  {}", eq.id, hote, eq.port, eq.profil);
            }
            CodeSortie::Succes
        }
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_ajouter<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    cmd: Commande,
) -> CodeSortie {
    let Commande::Ajouter {
        id,
        hote,
        port,
        profil,
        empreinte_hote,
        var_utilisateur,
        var_mot_de_passe,
    } = cmd
    else {
        return CodeSortie::Usage;
    };
    let equipement = Equipement {
        id: id.clone(),
        hote,
        port: port.unwrap_or(830),
        profil,
        identifiants: nos_devices::inventaire::SourceIdentifiants::Environnement {
            utilisateur: var_utilisateur,
            mot_de_passe: var_mot_de_passe,
        },
        empreinte_hote,
        capacites: Vec::new(),
    };
    let auteur = moteur.auteur_par_defaut();
    match moteur.ajouter_equipement(equipement, &auteur).await {
        Ok(commit) => {
            let _ = writeln!(sortie, "{id} : ajouté (commit {commit})");
            CodeSortie::Succes
        }
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_retirer<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
) -> CodeSortie {
    let auteur = moteur.auteur_par_defaut();
    match moteur.retirer_equipement(&id, &auteur).await {
        Ok(commit) => {
            let _ = writeln!(sortie, "{id} : retiré (commit {commit})");
            CodeSortie::Succes
        }
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_charger_modeles<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
) -> CodeSortie {
    let auteur = moteur.auteur_par_defaut();
    match moteur.charger_modeles(&id, &auteur).await {
        Ok(ctx) => {
            let mut nb_tot = 0;
            let mut nb_impl = 0;
            for m in ctx.modules() {
                nb_tot += 1;
                if m.implemente {
                    nb_impl += 1;
                }
            }
            let _ = writeln!(
                sortie,
                "{id} : modèles chargés ({nb_impl} module(s) implémenté(s) sur {nb_tot})"
            );
            CodeSortie::Succes
        }
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_sync_from<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
) -> CodeSortie {
    let auteur = moteur.auteur_par_defaut();
    let rapport = match moteur.synchroniser_depuis(&id, &auteur).await {
        Ok(r) => r,
        Err(e) => return echec(erreurs, e),
    };

    if !rapport.inchange {
        let v = rapport.version.map(|v| v.to_string()).unwrap_or_default();
        let chg = &rapport.changements;
        let _ = writeln!(
            sortie,
            "{id} : synchronisé (version {v} : {} créé(s), {} supprimé(s), {} modifié(s), {} déplacé(s) ; {} nœud(s))",
            chg.crees, chg.supprimes, chg.modifies, chg.deplaces, rapport.taille
        );
    } else if let Some(v) = rapport.version {
        let _ = writeln!(
            sortie,
            "{id} : inchangé ({} nœud(s) ; capacités mises à jour, version {v})",
            rapport.taille
        );
    } else {
        let _ = writeln!(sortie, "{id} : inchangé ({} nœud(s))", rapport.taille);
    }

    match moteur
        .cloturer_transactions(&id, &auteur, &format!("sync-from {id}"))
        .await
    {
        Ok(commits) => {
            if !commits.is_empty() {
                let commits_str = if commits.len() == 1 {
                    format!("commit {}", commits[0])
                } else {
                    format!(
                        "commits {}",
                        commits
                            .iter()
                            .map(|c| c.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                };
                let _ = writeln!(
                    sortie,
                    "{id} : {} transaction(s) close(s) ({commits_str})",
                    commits.len()
                );
            }
            CodeSortie::Succes
        }
        Err(e) => {
            let _ = writeln!(erreurs, "erreur : {}", texte_erreur(&e, &[]));
            let _ = writeln!(
                erreurs,
                "erreur : {id} : la transaction reste à résoudre (relancer sync-from)"
            );
            e.code_sortie()
        }
    }
}

async fn exec_check_sync<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
) -> CodeSortie {
    let a_resoudre = match moteur.transactions_a_resoudre(&id).await {
        Ok(t) => t,
        Err(e) => return echec(erreurs, e),
    };
    let mut a_signaler = Vec::new();
    let mut premier_effet = false;
    for t in &a_resoudre {
        match t.etat {
            EtatTransaction::Ouverte => {
                a_signaler.push(t);
            }
            EtatTransaction::EchecIncertain | EtatTransaction::EchecModifie => {
                if !premier_effet {
                    a_signaler.push(t);
                    premier_effet = true;
                }
            }
        }
    }
    for t in &a_signaler {
        let _ = writeln!(
            erreurs,
            "{id} : transaction {} à résoudre (commit {}) : {}",
            t.id,
            t.commit,
            etat_en_texte(t.etat)
        );
    }
    if !a_signaler.is_empty() {
        let _ = writeln!(
            erreurs,
            "{id} : remède : equipement {id} sync-from (ou equipement {id} acquitter --raison <texte> --confirmer)"
        );
    }

    let rapport = match moteur.verifier_ecarts(&id).await {
        Ok(r) => r,
        Err(e) => return echec(erreurs, e),
    };

    match rapport.etat {
        EtatSynchro::EnPhase => {
            let _ = writeln!(sortie, "{id} : en phase");
            if a_resoudre.is_empty() {
                CodeSortie::Succes
            } else {
                CodeSortie::Ecart
            }
        }
        EtatSynchro::Ecart => {
            let r = rapport.difference.resume();
            let nb = r.crees + r.supprimes + r.modifies + r.deplaces;
            let _ = writeln!(
                sortie,
                "{id} : écart avec la copie ({nb} changement(s) ; voir compare-config)"
            );
            CodeSortie::Ecart
        }
        EtatSynchro::JamaisSynchronise => {
            let _ = writeln!(sortie, "{id} : jamais synchronisé (lancer sync-from)");
            CodeSortie::Ecart
        }
    }
}

async fn exec_acquitter<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
    raison: Option<String>,
    confirmer: bool,
    auteur: Option<String>,
) -> CodeSortie {
    if !confirmer {
        match moteur.transactions_a_resoudre(&id).await {
            Ok(a_resoudre) => {
                if a_resoudre.is_empty() {
                    let _ = writeln!(sortie, "{id} : aucune transaction à résoudre");
                    CodeSortie::Succes
                } else {
                    let _ = writeln!(
                        sortie,
                        "{id} : {} transaction(s) à résoudre :",
                        a_resoudre.len()
                    );
                    for t in &a_resoudre {
                        let _ = writeln!(sortie, "{}", ligne_transaction(t));
                    }
                    let _ = writeln!(
                        erreurs,
                        "erreur : rien n'a été clos : relancer avec --raison <texte> --confirmer pour les clore"
                    );
                    CodeSortie::Usage
                }
            }
            Err(e) => echec(erreurs, e),
        }
    } else {
        let defaut = moteur.auteur_par_defaut();
        let aut = auteur.as_deref().unwrap_or(&defaut);
        let r = raison.as_deref().unwrap_or("");
        match moteur
            .cloturer_transactions(&id, aut, &format!("acquittement manuel : {r}"))
            .await
        {
            Ok(commits) => {
                if commits.is_empty() {
                    let _ = writeln!(sortie, "{id} : aucune transaction à résoudre");
                } else {
                    let commits_str = if commits.len() == 1 {
                        format!("commit {}", commits[0])
                    } else {
                        format!(
                            "commits {}",
                            commits
                                .iter()
                                .map(|c| c.to_string())
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    };
                    let _ = writeln!(
                        sortie,
                        "{id} : {} transaction(s) close(s) ({commits_str})",
                        commits.len()
                    );
                }
                CodeSortie::Succes
            }
            Err(e) => echec(erreurs, e),
        }
    }
}

async fn exec_compare_config<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
) -> CodeSortie {
    match moteur.verifier_ecarts(&id).await {
        Ok(rapport) => match rapport.etat {
            EtatSynchro::JamaisSynchronise => {
                let _ = writeln!(
                    erreurs,
                    "erreur : équipement {id} : jamais synchronisé, lancer sync-from"
                );
                CodeSortie::Ecart
            }
            EtatSynchro::EnPhase => {
                let _ = write!(sortie, "{}", rapport.texte());
                CodeSortie::Succes
            }
            EtatSynchro::Ecart => {
                let _ = write!(sortie, "{}", rapport.texte());
                CodeSortie::Ecart
            }
        },
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_show_config<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
    chemin: Option<CheminDonnees>,
) -> CodeSortie {
    match moteur.lire_config(&id, None).await {
        Ok(Some(arbre)) => {
            let arbre_a_afficher = if let Some(ch) = &chemin {
                if arbre.obtenir(ch).is_none() {
                    let err = ErreurNord::Usage {
                        message: format!("le chemin {ch} n'existe pas dans la copie de {id}"),
                    };
                    return echec(erreurs, err);
                }
                arbre.extraire(std::slice::from_ref(ch))
            } else {
                arbre
            };
            let xml = encoder_xml(
                &arbre_a_afficher,
                &OptionsEncodage {
                    indentation: Some(2),
                    ..OptionsEncodage::default()
                },
            );
            let _ = writeln!(sortie, "{xml}");
            CodeSortie::Succes
        }
        Ok(None) => {
            let err = ErreurNord::Transaction(Box::new(ErreurTxn::EquipementNonSynchronise {
                equipement: id,
            }));
            echec(erreurs, err)
        }
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_plan<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    id: IdEquipement,
    modifications: Vec<Modification>,
    format: FormatSortie,
) -> CodeSortie {
    let schema = match moteur.modeles(&id).await {
        Ok(s) => s,
        Err(e) => return echec(erreurs, e),
    };
    let edition = match construire_edition(&schema, &modifications) {
        Ok(ed) => ed,
        Err(e) => return echec(erreurs, e),
    };
    match moteur
        .calculer_plan(&id, CibleModification::Edition(edition))
        .await
    {
        Ok(plan) => match format {
            FormatSortie::Texte => {
                let _ = write!(sortie, "{}", plan.afficher());
                CodeSortie::Succes
            }
            FormatSortie::Xml => {
                if plan.est_vide() {
                    let _ = writeln!(erreurs, "aucun changement");
                    CodeSortie::Succes
                } else {
                    let _ = sortie.write_all(plan.natif());
                    CodeSortie::Succes
                }
            }
        },
        Err(e) => {
            let a_resoudre = moteur
                .transactions_a_resoudre(&id)
                .await
                .unwrap_or_default();
            echec_avec_resoudre(erreurs, e, &a_resoudre)
        }
    }
}

async fn exec_appliquer<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    cmd: Commande,
) -> CodeSortie {
    let Commande::Appliquer {
        id,
        modifications,
        empreinte,
        message,
        auteur,
    } = cmd
    else {
        return CodeSortie::Usage;
    };
    let schema = match moteur.modeles(&id).await {
        Ok(s) => s,
        Err(e) => return echec(erreurs, e),
    };
    let edition = match construire_edition(&schema, &modifications) {
        Ok(ed) => ed,
        Err(e) => return echec(erreurs, e),
    };
    let plan = match moteur
        .calculer_plan(&id, CibleModification::Edition(edition))
        .await
    {
        Ok(p) => p,
        Err(e) => {
            let a_resoudre = moteur
                .transactions_a_resoudre(&id)
                .await
                .unwrap_or_default();
            return echec_avec_resoudre(erreurs, e, &a_resoudre);
        }
    };

    let _ = write!(sortie, "{}", plan.afficher());

    let auteur_defaut = moteur.auteur_par_defaut();
    let auteur_str = auteur.as_deref().unwrap_or(&auteur_defaut);
    let msg_str = message.as_deref().unwrap_or("");

    match moteur
        .appliquer_plan(&plan, empreinte, msg_str, auteur_str)
        .await
    {
        Ok(rapport) => {
            for avert in &rapport.avertissements {
                let _ = writeln!(erreurs, "avertissement : {avert}");
            }
            match rapport.resultat {
                ResultatApplication::Applique(version) => {
                    let _ = writeln!(sortie);
                    let _ = writeln!(
                        sortie,
                        "appliqué : équipement {id}, version {version}, transaction {}",
                        rapport.id
                    );
                    CodeSortie::Succes
                }
                ResultatApplication::RienAFaire => {
                    let _ = writeln!(sortie);
                    let _ = writeln!(sortie, "aucun changement : rien n'a été envoyé");
                    CodeSortie::Succes
                }
            }
        }
        Err(e) => {
            let a_resoudre = moteur
                .transactions_a_resoudre(&id)
                .await
                .unwrap_or_default();
            echec_avec_resoudre(erreurs, e, &a_resoudre)
        }
    }
}

async fn exec_historique<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    equipement: Option<IdEquipement>,
    limite: Option<usize>,
    marqueurs: bool,
) -> CodeSortie {
    match moteur.journal(None).await {
        Ok(mut commits) => {
            let mut tx_equipements = std::collections::HashMap::new();

            for c in &commits {
                if let Some(marque) = nos_txn::suivi::analyser_message(&c.message) {
                    match marque.genre {
                        GenreMarque::Debut { ref equipement, .. } => {
                            if let Ok(eq_id) = IdEquipement::nouveau(equipement) {
                                tx_equipements.entry(marque.id).or_insert(eq_id);
                            }
                        }
                        GenreMarque::Cloture { ref raison } => {
                            if let Some(suite) = raison.strip_prefix("sync-from ") {
                                let nom = suite.trim();
                                if let Ok(eq_id) = IdEquipement::nouveau(nom) {
                                    tx_equipements.entry(marque.id).or_insert(eq_id);
                                }
                            }
                        }
                        _ => {
                            if let Some(eq) = c.equipements.first() {
                                tx_equipements
                                    .entry(marque.id)
                                    .or_insert_with(|| eq.clone());
                            }
                        }
                    }
                }
            }

            for c in &mut commits {
                if c.equipements.is_empty()
                    && let Some(marque) = nos_txn::suivi::analyser_message(&c.message)
                    && let Some(eq) = tx_equipements.get(&marque.id)
                {
                    c.equipements = vec![eq.clone()];
                }
            }

            let filtre = commits.into_iter().filter(|c| {
                if let Some(ref eq) = equipement {
                    c.equipements.contains(eq)
                } else if marqueurs {
                    true
                } else {
                    !est_commit_marqueur(&c.message)
                }
            });
            let lignes: Vec<ResumeCommit> = if let Some(n) = limite {
                filtre.take(n).collect()
            } else {
                filtre.collect()
            };
            for c in &lignes {
                let _ = writeln!(sortie, "{}", ligne_historique(c));
            }
            CodeSortie::Succes
        }
        Err(e) => echec(erreurs, e),
    }
}

async fn exec_historique_commit<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    numero: NumeroCommit,
    equipement: Option<IdEquipement>,
) -> CodeSortie {
    let detail = match moteur.detail_commit(numero).await {
        Ok(Some(d)) => d,
        Ok(None) => {
            let err = ErreurNord::Usage {
                message: format!("commit {numero} inconnu"),
            };
            return echec(erreurs, err);
        }
        Err(e) => return echec(erreurs, e),
    };

    let config_post = if let Some(ref eq) = equipement {
        match moteur.lire_config(eq, Some(numero)).await {
            Ok(opt) => Some(opt),
            Err(e) => return echec(erreurs, e),
        }
    } else {
        None
    };

    let texte = formater_detail_commit(
        &detail,
        equipement.as_ref(),
        config_post.as_ref().map(|o| o.as_ref()),
    );
    let _ = write!(sortie, "{texte}");
    CodeSortie::Succes
}

/// Le point d'entrée unique : analyse `args` (sans le nom du programme, globales comprises), exécute
/// la commande par `moteur`, écrit les résultats sur `sortie` et les erreurs sur `erreurs`, rend le
/// code de sortie.
///
/// Comportement fixé par commande (textes exacts dans la proposition WP107) :
///
/// - **`sync-from`** : `moteur.synchroniser_depuis`, affiche le résultat, **puis**, après chaque
///   synchronisation réussie (y compris « inchangé »), `moteur.cloturer_transactions(id, auteur,
///   "sync-from <id>")` ; si des clôtures sont écrites, une ligne les annonce. Une clôture en échec
///   après une synchronisation réussie : erreur (code de l'erreur), le résultat de la synchronisation
///   reste affiché.
/// - **`check-sync`** : d'abord (sans connexion) les transactions à résoudre sur `erreurs` (toutes les
///   `Ouverte`, et la première des `EchecIncertain` / `EchecModifie`), puis la connexion et l'état
///   (`en phase`, `écart`, `jamais synchronisé`) sur `sortie`. Code 0 seulement si en phase **et**
///   sans transaction à résoudre, sinon 1 ; si la connexion échoue, l'erreur et son code (les
///   transactions ont déjà été signalées).
/// - **`compare-config`** : `RapportEcarts::texte` sur la sortie standard (vide si en phase), code 0 ;
///   écart : code 1 ; jamais synchronisé : message sur `erreurs`, code 1.
/// - **`plan`** : `moteur.modeles`, construction de la cible (une seule `CibleModification::Edition` :
///   voir la proposition), `moteur.calculer_plan`, affichage. **N'appelle jamais** `appliquer_plan`
///   ni aucune méthode qui se connecte.
/// - **`appliquer`** : même calcul, affichage du plan, puis `moteur.appliquer_plan` avec l'empreinte
///   donnée (vérifiée avant toute connexion par `nos-txn`).
/// - **`acquitter`** : sans `--confirmer`, liste (sortie standard) et ne clôt rien, code 2 (message sur
///   `erreurs`) ; avec `--confirmer`, `moteur.cloturer_transactions(id, auteur, "acquittement manuel :
///   <raison>")`, aucune connexion.
/// - **`historique`** : sans `--equipement`, masque les commits-marqueurs (`est_commit_marqueur`) sauf
///   avec `--marqueurs` ; avec `--equipement`, les montre ; `--limite` après masquage.
///
/// Erreurs : texte de [`texte_erreur`] sur `erreurs`, code de `ErreurNord::code_sortie`. Une erreur
/// d'écriture sur `sortie` ou `erreurs` est ignorée (tube fermé). Jamais de `panic!` sur un argument.
/// Aucun secret sur aucune des deux sorties (`BRIEF-SEC-1`).
///
/// ```no_run
/// use nos_north::commandes::{executer, CodeSortie, Moteur};
///
/// # async fn exemple<M: Moteur>(moteur: &M) {
/// let args: Vec<String> = ["equipements"].map(String::from).to_vec();
/// let (mut sortie, mut erreurs) = (std::io::stdout(), std::io::stderr());
/// let code = executer(&args, moteur, &mut sortie, &mut erreurs).await;
/// assert_eq!(code, CodeSortie::Succes);
/// # }
/// ```
pub async fn executer<M: Moteur, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
) -> CodeSortie {
    let commande = match analyser_arguments(args) {
        Ok(c) => c,
        Err(e) => return echec(erreurs, e),
    };

    match commande {
        Commande::Aide => exec_aide(sortie),
        Commande::Equipements => exec_equipements(moteur, sortie, erreurs).await,
        cmd @ Commande::Ajouter { .. } => exec_ajouter(moteur, sortie, erreurs, cmd).await,
        Commande::Retirer { id } => exec_retirer(moteur, sortie, erreurs, id).await,
        Commande::ChargerModeles { id } => exec_charger_modeles(moteur, sortie, erreurs, id).await,
        Commande::SyncFrom { id } => exec_sync_from(moteur, sortie, erreurs, id).await,
        Commande::CheckSync { id } => exec_check_sync(moteur, sortie, erreurs, id).await,
        Commande::Acquitter {
            id,
            raison,
            confirmer,
            auteur,
        } => exec_acquitter(moteur, sortie, erreurs, id, raison, confirmer, auteur).await,
        Commande::CompareConfig { id } => exec_compare_config(moteur, sortie, erreurs, id).await,
        Commande::ShowConfig { id, chemin } => {
            exec_show_config(moteur, sortie, erreurs, id, chemin).await
        }
        Commande::Plan {
            id,
            modifications,
            format,
        } => exec_plan(moteur, sortie, erreurs, id, modifications, format).await,
        cmd @ Commande::Appliquer { .. } => exec_appliquer(moteur, sortie, erreurs, cmd).await,
        Commande::Historique {
            equipement,
            limite,
            marqueurs,
        } => exec_historique(moteur, sortie, erreurs, equipement, limite, marqueurs).await,
        Commande::HistoriqueCommit { numero, equipement } => {
            exec_historique_commit(moteur, sortie, erreurs, numero, equipement).await
        }
    }
}

/// Texte d'une erreur pour la sortie d'erreur (sans le préfixe `erreur : `) : le `Display` de
/// l'erreur, complété pour deux cas qui ont besoin de plus que leur `Display` :
///
/// - `Transaction(HorsSynchro)` et `Transaction(VerificationEchouee)` : après le texte, les lignes de
///   différence (`RapportEcarts::texte` sur la différence : chemin, `-` / `+`) ;
/// - `Transaction(TransactionInachevee)` : le texte dit l'équipement, l'**état** de la transaction
///   (`arrêt brutal`, `effet incertain`, `effet modifié`, pris dans `a_resoudre` à l'identifiant de
///   l'erreur ; `état inconnu` si elle n'y est plus), son identifiant, son commit, que rien n'a été
///   envoyé, et le remède : `check-sync`, puis `sync-from`, ou `equipement <id> acquitter --raison
///   <texte> --confirmer`.
///
/// Un `EchecEquipement` d'effet `Incertain` ou `Modifie` dit déjà de lancer `check-sync` (texte de
/// `nos-txn`). Pour les erreurs d'utilisation (hors commit inconnu), une ligne finale `voir : nos-server aide`.
///
/// ```no_run
/// use nos_north::commandes::texte_erreur;
/// use nos_north::erreurs::ErreurNord;
///
/// let e = ErreurNord::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert!(texte_erreur(&e, &[]).contains("bidule"));
/// ```
pub fn texte_erreur(erreur: &ErreurNord, a_resoudre: &[TransactionInachevee]) -> String {
    match erreur {
        ErreurNord::Transaction(boxed) => match boxed.as_ref() {
            ErreurTxn::TransactionInachevee {
                equipement,
                transaction,
                commit,
            } => {
                let etat_str = a_resoudre
                    .iter()
                    .find(|t| t.id == *transaction)
                    .map(|t| etat_en_texte(t.etat))
                    .unwrap_or("état inconnu");
                format!(
                    "équipement {equipement} : la transaction {transaction} (commit {commit}) n'est pas close : {etat_str} ; rien n'a été envoyé ; lancer « equipement {equipement} check-sync », puis « equipement {equipement} sync-from », ou « equipement {equipement} acquitter --raison <texte> --confirmer »"
                )
            }
            ErreurTxn::HorsSynchro { difference, .. }
            | ErreurTxn::VerificationEchouee { difference, .. } => {
                let rapport = RapportEcarts {
                    etat: nos_devices::ecarts::EtatSynchro::Ecart,
                    difference: difference.clone(),
                    version_reference: None,
                };
                let diff_txt = rapport.texte();
                let diff_trim = diff_txt.trim_end_matches('\n');
                if diff_trim.is_empty() {
                    erreur.to_string()
                } else {
                    format!("{erreur}\n{diff_trim}")
                }
            }
            _ => erreur.to_string(),
        },
        ErreurNord::Usage { message } => {
            if message.starts_with("commit ") && message.ends_with(" inconnu") {
                message.clone()
            } else {
                format!("{message}\nvoir : nos-server aide")
            }
        }
        _ => erreur.to_string(),
    }
}

/// Mot pour l'état d'une transaction à résoudre : `arrêt brutal` (`Ouverte`), `effet incertain`
/// (`EchecIncertain`), `effet modifié` (`EchecModifie`).
///
/// ```
/// use nos_north::commandes::etat_en_texte;
/// use nos_txn::suivi::EtatTransaction;
///
/// assert_eq!(etat_en_texte(EtatTransaction::Ouverte), "arrêt brutal");
/// assert_eq!(etat_en_texte(EtatTransaction::EchecIncertain), "effet incertain");
/// assert_eq!(etat_en_texte(EtatTransaction::EchecModifie), "effet modifié");
/// ```
pub fn etat_en_texte(etat: EtatTransaction) -> &'static str {
    match etat {
        EtatTransaction::Ouverte => "arrêt brutal",
        EtatTransaction::EchecIncertain => "effet incertain",
        EtatTransaction::EchecModifie => "effet modifié",
    }
}

fn jours_en_ymd(jours: u64) -> (u32, u32, u32) {
    let z = jours + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y as u32, m as u32, d as u32)
}

/// Horodatage en UTC au format `AAAA-MM-JJTHH:MM:SSZ` (les millisecondes sont tronquées).
///
/// ```no_run
/// use nos_north::commandes::formater_horodatage;
/// use nos_store::moteur::Horodatage;
///
/// assert_eq!(formater_horodatage(Horodatage(1_700_000_000_000)), "2023-11-14T22:13:20Z");
/// ```
pub fn formater_horodatage(horodatage: Horodatage) -> String {
    let total_sec = horodatage.0 / 1000;
    let sec = total_sec % 60;
    let total_min = total_sec / 60;
    let min = total_min % 60;
    let total_hours = total_min / 60;
    let hour = total_hours % 24;
    let days = total_hours / 24;
    let (y, m, d) = jours_en_ymd(days);
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// `true` si le message est celui d'un commit-marqueur de transaction : début, échec ou clôture
/// (`analyser_message` reconnaît un de ces trois genres). Un commit de succès (`<message>\n\ntransaction
/// <id>`), un `sync-from` ou une fiche ne sont **pas** des marqueurs.
///
/// ```no_run
/// use nos_north::commandes::est_commit_marqueur;
///
/// assert!(est_commit_marqueur("transaction 0000000000000002 : échec (effet modifie)"));
/// assert!(!est_commit_marqueur("creer lo1\n\ntransaction 0000000000000003"));
/// ```
pub fn est_commit_marqueur(message: &str) -> bool {
    if let Some(marque) = nos_txn::suivi::analyser_message(message) {
        matches!(
            marque.genre,
            GenreMarque::Debut { .. } | GenreMarque::Cloture { .. } | GenreMarque::Echec { .. }
        )
    } else {
        false
    }
}

/// Une ligne de `historique` (sans saut de ligne final) :
/// `<numéro>  <horodatage>  <auteur>  <équipements>  <message>`, séparateurs de deux espaces ;
/// `<équipements>` : identifiants séparés par `,`, ou `-` s'il n'y en a pas ; `<message>` : la
/// **première ligne** du message ; si le message a d'autres lignes : ` [transaction <id>]` quand la
/// dernière est un commit de succès reconnu (`analyser_message`), sinon ` (+<n> ligne(s))`.
///
/// ```no_run
/// use nos_north::commandes::ligne_historique;
///
/// # fn exemple(r: &nos_store::historique::ResumeCommit) {
/// // 14  2023-11-14T22:13:20Z  alice  r1  creer lo1 [transaction 0000000067a1c2d3]
/// println!("{}", ligne_historique(r));
/// # }
/// ```
pub fn ligne_historique(resume: &ResumeCommit) -> String {
    let eq_str = if resume.equipements.is_empty() {
        "-".to_owned()
    } else {
        resume
            .equipements
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(",")
    };

    let mut lines = resume.message.lines();
    let premiere = lines.next().unwrap_or("");
    let reste_count = lines.count();

    let message_formatte = if reste_count > 0 {
        if let Some(marque) = nos_txn::suivi::analyser_message(&resume.message)
            && matches!(marque.genre, GenreMarque::Succes)
        {
            format!("{} [transaction {}]", premiere, marque.id)
        } else {
            format!("{} (+{} ligne(s))", premiere, reste_count)
        }
    } else {
        premiere.to_owned()
    };

    format!(
        "{}  {}  {}  {}  {}",
        resume.numero,
        formater_horodatage(resume.horodatage),
        resume.auteur,
        eq_str,
        message_formatte
    )
}

/// Ligne d'une transaction à résoudre (sans saut de ligne final) :
/// `<id>  commit <n>  <état>  <auteur>  <horodatage>` (séparateurs de deux espaces ; état de
/// [`etat_en_texte`] ; auteur et heure du marqueur de début).
///
/// ```no_run
/// use nos_north::commandes::ligne_transaction;
///
/// # fn exemple(t: &nos_txn::suivi::TransactionInachevee) {
/// // 0000000067a1c2d3  commit 12  effet incertain  alice  2023-11-14T22:13:20Z
/// println!("{}", ligne_transaction(t));
/// # }
/// ```
pub fn ligne_transaction(transaction: &TransactionInachevee) -> String {
    format!(
        "{}  commit {}  {}  {}  {}",
        transaction.id,
        transaction.commit,
        etat_en_texte(transaction.etat),
        transaction.auteur,
        formater_horodatage(transaction.horodatage)
    )
}

// ================================================================================================
// Commandes J2 (contrat WP203, corps de WP219) : transactions sur plusieurs équipements, commit
// confirmé, inventaire modifiable, historique dans le temps, retour. J1 (`Commande`, `Moteur`,
// `executer`, `analyser_arguments`, `aide`, `separer_globales`) ne change pas.
// ================================================================================================
//
// Grammaire J2 (texte exact de `aide_j2`, voir la proposition §7) :
//
// ```text
// nos-server [globales] transaction plan <bloc>... [--format texte|xml]
// nos-server [globales] transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<secondes>]] [--persist <jeton>]
// nos-server [globales] transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]
// nos-server [globales] transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]
// nos-server [globales] transaction etat [<id>]
// nos-server [globales] transaction reprendre [--auteur <nom>] [--ecraser]
// nos-server [globales] equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]
// nos-server [globales] equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]
// nos-server [globales] equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]
// nos-server [globales] historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--marqueurs]
// nos-server [globales] retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]
// <bloc> := --equipement <id> <modification>...        <instant> := ISO 8601 avec fuseau (ou Z)
// [globales J2] --delai-preparation <s> --delai-decision <s> --delai-confirmation <s> --parallelisme <n> --delai-verrou <s> --metriques-fichier <chemin>
// ```

/// Un bloc `--equipement <id> <modification>...` d'une transaction : les modifications d'**un**
/// équipement, dans l'ordre de la ligne. Un nouveau `--equipement` ouvre un nouveau bloc ; une
/// modification avant tout `--equipement` est une erreur d'utilisation ; un bloc sans modification
/// aussi ; le même équipement dans deux blocs : `Transaction::modifier` le refuse
/// (`EquipementDejaModifie`).
///
/// ```
/// use nos_north::commandes::BlocEquipement;
///
/// # fn exemple(b: &BlocEquipement) {
/// assert!(!b.modifications.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocEquipement {
    /// Équipement visé.
    pub id: IdEquipement,
    /// Au moins une modification (`--set`, `--delete`, `--fichier`), dans l'ordre de la ligne.
    pub modifications: Vec<Modification>,
}

/// Valeur de `--confirme [<secondes>]`.
///
/// ```
/// use nos_north::commandes::DelaiConfirme;
///
/// assert_ne!(DelaiConfirme::Defaut, DelaiConfirme::Secondes(90));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DelaiConfirme {
    /// `--confirme` seul : `ReglagesTransaction::delai_confirmation` (600 s).
    Defaut,
    /// `--confirme <n>` : `n` secondes, entier ≥ 1 (0 : erreur d'utilisation).
    Secondes(u64),
}

/// Options globales de J2 : celles de J1 plus les réglages de transaction. Aucune n'est un secret.
/// Lues par [`separer_globales_j2`], avant la commande, chacune au plus une fois, valeur dans
/// l'argument suivant. `--otlp` et `--metriques` n'existent pas en J2 (export OTLP repoussé à J7 ;
/// aucun processus ne reste en vie pour exposer des métriques) ; `--metriques-fichier` reste.
///
/// ```
/// use nos_north::commandes::OptionsGlobalesJ2;
///
/// assert!(OptionsGlobalesJ2::default().delai_preparation.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OptionsGlobalesJ2 {
    /// Options de J1 (`--config`, `--donnees`, `--cache-schemas`, `--profils`).
    pub base: OptionsGlobales,
    /// `--delai-preparation <s>` (entier ≥ 1, secondes).
    pub delai_preparation: Option<std::time::Duration>,
    /// `--delai-decision <s>`.
    pub delai_decision: Option<std::time::Duration>,
    /// `--delai-confirmation <s>`.
    pub delai_confirmation: Option<std::time::Duration>,
    /// `--parallelisme <n>` (1 à 1024).
    pub parallelisme: Option<usize>,
    /// `--delai-verrou <s>` (`0` : un seul essai, sans attente).
    pub delai_verrou: Option<std::time::Duration>,
    /// `--metriques-fichier <chemin>` : fichier où les métriques sont écrites à la fin de la commande.
    pub metriques_fichier: Option<PathBuf>,
}

/// Filtre de `historique` (J2). Tous les champs sont des conjonctions ; bornes **incluses**.
/// `chemin` exige `equipement` (sinon `Usage`).
///
/// ```
/// use nos_north::commandes::FiltreHistorique;
///
/// assert!(FiltreHistorique::default().depuis.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FiltreHistorique {
    /// `--depuis <instant>`.
    pub depuis: Option<Horodatage>,
    /// `--jusqu-a <instant>`.
    pub jusqu_a: Option<Horodatage>,
    /// `--equipement <id>`.
    pub equipement: Option<IdEquipement>,
    /// `--auteur <nom>`.
    pub auteur: Option<String>,
    /// `--chemin <chemin>` : seulement les commits où ce sous-arbre a changé.
    pub chemin: Option<CheminDonnees>,
    /// `--limite <n>` (≥ 1), appliquée **après** le masquage des marqueurs.
    pub limite: Option<usize>,
    /// `--marqueurs` : montre les commits-marqueurs de transaction.
    pub marqueurs: bool,
}

/// Une commande de J2 analysée. `Debug` est **manuel** (nom de la variante seulement : jamais un
/// message, un auteur, une valeur de `--set` ni un nom de variable).
#[derive(Clone, PartialEq, Eq)]
pub enum CommandeJ2 {
    /// Une commande de J1 (grammaire de J1 seule, sans option J2), exécutée comme par `executer`.
    J1(Commande),
    /// `transaction plan <bloc>... [--format texte|xml]` : aucune connexion.
    TransactionPlan {
        /// Blocs par équipement (au moins un).
        blocs: Vec<BlocEquipement>,
        /// `Texte` (défaut) ou `Xml` (voir §7.2 : un bloc XML par équipement, séparés par un saut de ligne).
        format: FormatSortie,
    },
    /// `transaction appliquer <bloc>... [options]`.
    TransactionAppliquer {
        /// Blocs par équipement (au moins un).
        blocs: Vec<BlocEquipement>,
        /// `--empreinte` : empreinte du plan de transaction vue par l'utilisateur.
        empreinte: Option<EmpreintePlan>,
        /// `--message`.
        message: Option<String>,
        /// `--auteur`.
        auteur: Option<String>,
        /// `--confirme [<secondes>]`.
        confirme: Option<DelaiConfirme>,
        /// `--persist <jeton>`.
        persist: Option<String>,
    },
    /// `transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]`.
    TransactionConfirmer {
        /// Identifiant ; `None` : la seule en attente.
        id: Option<nos_txn::suivi::IdTransaction>,
        /// `--persist-id`.
        persist_id: Option<String>,
        /// `--message`.
        message: Option<String>,
        /// `--auteur`.
        auteur: Option<String>,
    },
    /// `transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]`.
    TransactionAnnuler {
        /// Identifiant ; `None` : la seule en attente.
        id: Option<nos_txn::suivi::IdTransaction>,
        /// `--persist-id`.
        persist_id: Option<String>,
        /// `--auteur`.
        auteur: Option<String>,
    },
    /// `transaction etat [<id>]` : aucune connexion.
    TransactionEtat {
        /// Filtre sur une transaction.
        id: Option<nos_txn::suivi::IdTransaction>,
    },
    /// `transaction reprendre [--auteur <nom>] [--ecraser]`.
    TransactionReprendre {
        /// `--auteur`.
        auteur: Option<String>,
        /// `--ecraser` : revenir à la copie même si un changement manuel est détecté.
        ecraser: bool,
    },
    /// `equipement <id> modifier [...]` : au moins une option.
    EquipementModifier {
        /// Équipement.
        id: IdEquipement,
        /// `--hote`.
        hote: Option<String>,
        /// `--port` (1 à 65535).
        port: Option<u16>,
        /// `--profil`.
        profil: Option<String>,
        /// `--empreinte-hote`.
        empreinte_hote: Option<String>,
        /// `--auteur`.
        auteur: Option<String>,
    },
    /// `equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR>` : lit les
    /// variables **au moment de la commande**, chiffre, enregistre. Aucun secret en argument.
    EquipementIdentifiants {
        /// Équipement.
        id: IdEquipement,
        /// Nom de la variable qui porte l'utilisateur.
        var_utilisateur: String,
        /// Nom de la variable qui porte le mot de passe.
        var_mot_de_passe: String,
        /// `--auteur`.
        auteur: Option<String>,
    },
    /// `equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]` (au moins `--a` ou
    /// `--version`, pas les deux) : aucune connexion.
    ShowConfigJ2 {
        /// Équipement.
        id: IdEquipement,
        /// Sous-arbre.
        chemin: Option<CheminDonnees>,
        /// `--a <instant>` : version active à cet instant.
        a: Option<Horodatage>,
        /// `--version <n>`.
        version: Option<NumeroCommit>,
    },
    /// `historique` avec au moins une option J2 (`--depuis`, `--jusqu-a`, `--auteur`, `--chemin`).
    HistoriqueJ2 {
        /// Filtre.
        filtre: FiltreHistorique,
    },
    /// `retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]`.
    Retour {
        /// Version visée (≥ 1).
        numero: NumeroCommit,
        /// Équipements visés ; vide : tous ceux qui avaient une config à cette version.
        equipements: Vec<IdEquipement>,
        /// `--plan` : n'applique rien.
        plan: bool,
        /// `--message` ; défaut `retour vers la version <n>`.
        message: Option<String>,
        /// `--auteur`.
        auteur: Option<String>,
    },
}

impl std::fmt::Debug for CommandeJ2 {
    /// Le nom de la variante seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let nom = match self {
            CommandeJ2::J1(_) => "J1",
            CommandeJ2::TransactionPlan { .. } => "TransactionPlan",
            CommandeJ2::TransactionAppliquer { .. } => "TransactionAppliquer",
            CommandeJ2::TransactionConfirmer { .. } => "TransactionConfirmer",
            CommandeJ2::TransactionAnnuler { .. } => "TransactionAnnuler",
            CommandeJ2::TransactionEtat { .. } => "TransactionEtat",
            CommandeJ2::TransactionReprendre { .. } => "TransactionReprendre",
            CommandeJ2::EquipementModifier { .. } => "EquipementModifier",
            CommandeJ2::EquipementIdentifiants { .. } => "EquipementIdentifiants",
            CommandeJ2::ShowConfigJ2 { .. } => "ShowConfigJ2",
            CommandeJ2::HistoriqueJ2 { .. } => "HistoriqueJ2",
            CommandeJ2::Retour { .. } => "Retour",
        };
        f.write_str(nom)
    }
}

/// Nature d'un changement d'un chemin dans l'historique (`historique --chemin`).
///
/// ```
/// use nos_north::commandes::NatureChangement;
///
/// assert_ne!(NatureChangement::Creation, NatureChangement::Suppression);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatureChangement {
    /// Le sous-arbre n'existait pas avant le commit.
    Creation,
    /// Le sous-arbre existait avant et après, avec un contenu différent.
    Modification,
    /// Le sous-arbre n'existe plus après le commit.
    Suppression,
}

/// Une ligne de `historique --chemin` : un commit et ce qui est arrivé au sous-arbre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LigneChemin {
    /// Le commit.
    pub commit: ResumeCommit,
    /// Ce qui est arrivé au sous-arbre.
    pub nature: NatureChangement,
}

/// Retour préparé par le moteur (lecture seule, aucune connexion) : pour chaque équipement qui avait
/// une config à la version visée, cette config ; les autres sont **ignorés et listés**, jamais effacés.
#[derive(Debug, Clone)]
pub struct RetourPrepare {
    /// Version visée.
    pub cible: NumeroCommit,
    /// Config à la version visée et version vue, par équipement (triés) : entre dans
    /// `Transaction::modifier_retour` ; `appliquer` vérifie la fraîcheur sous les verrous (WP202).
    pub blocs: Vec<nos_txn::transaction::CibleRetour>,
    /// Équipements ignorés avec la raison (`pas de configuration à la version <n>`).
    pub ignores: Vec<(IdEquipement, String)>,
}

/// Ce que `executer_j2` demande en plus de [`Moteur`]. **Supertrait** : tout moteur de J1 reste un
/// moteur de J1 ; seuls les moteurs de J2 implémentent ces méthodes. Mêmes règles que `Moteur` :
/// futures `Send`, le moteur possède l'horloge, erreurs rangées explicitement dans `ErreurNord`
/// (`Transaction`, `Equipement`, `Stockage`), aucun secret dans les erreurs.
pub trait MoteurTransactions: Moteur {
    /// `Transaction::planifier` pour les blocs (construits par `executer_j2` en `CibleModification::
    /// Edition` avec les modèles de `modeles(id)`, ou `Voulue` pour `retour`). **Aucune connexion.**
    /// `confirme` et `persist` sont lus par la planification.
    fn planifier_transaction(
        &self,
        cibles: Vec<(IdEquipement, CibleModification)>,
        confirme: Option<std::time::Duration>,
        persist: Option<String>,
    ) -> impl Future<Output = Result<nos_txn::transaction::PlanTransaction, ErreurNord>> + Send;

    /// `Transaction::appliquer` avec le plan donné (le même que celui affiché). Les erreurs de
    /// `nos-txn` sont rangées **sans changement de variante** dans `ErreurNord::Transaction`.
    fn appliquer_transaction(
        &self,
        plan: &nos_txn::transaction::PlanTransaction,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> impl Future<Output = Result<nos_txn::transaction::RapportTransaction, ErreurNord>> + Send;

    /// `confirme::confirmer`.
    fn confirmer_transaction(
        &self,
        id: Option<nos_txn::suivi::IdTransaction>,
        persist_id: Option<&str>,
        message: Option<&str>,
        auteur: &str,
    ) -> impl Future<Output = Result<nos_txn::confirme::RapportConfirmation, ErreurNord>> + Send;

    /// `confirme::annuler`.
    fn annuler_transaction(
        &self,
        id: Option<nos_txn::suivi::IdTransaction>,
        persist_id: Option<&str>,
        auteur: &str,
    ) -> impl Future<Output = Result<nos_txn::confirme::RapportConfirmation, ErreurNord>> + Send;

    /// `confirme::etat_confirmations` à l'heure du moteur : **aucune connexion**.
    fn etat_transactions(
        &self,
    ) -> impl Future<Output = Result<Vec<nos_txn::confirme::ConfirmationEnCours>, ErreurNord>> + Send;

    /// `reprendre_transactions` (`ecraser` : `--ecraser`).
    fn reprendre_transactions(
        &self,
        auteur: &str,
        ecraser: bool,
    ) -> impl Future<Output = Result<nos_txn::transaction::RapportReprise, ErreurNord>> + Send;

    /// `Inventaire::modifier` (profils connus du registre, horloge du moteur) ; `Ok(None)` : rien
    /// changé, aucun commit.
    fn modifier_equipement(
        &self,
        id: &IdEquipement,
        modification: nos_devices::inventaire::ModificationEquipement,
        auteur: &str,
    ) -> impl Future<Output = Result<Option<NumeroCommit>, ErreurNord>> + Send;

    /// Lit `var_utilisateur` et `var_mot_de_passe` dans l'environnement **au moment de l'appel**, lit la
    /// clé maîtresse (`CleMaitresse::depuis_environnement`), chiffre, enregistre par
    /// `Inventaire::modifier`. Rend le numéro du commit. Rien n'est écrit si une variable ou la clé
    /// manque (`IdentifiantsAbsents` nomme la variable ; `CleMaitresseAbsente` nomme `NOS_CLE_MAITRESSE`).
    fn enregistrer_identifiants(
        &self,
        id: &IdEquipement,
        var_utilisateur: &str,
        var_mot_de_passe: &str,
        auteur: &str,
    ) -> impl Future<Output = Result<NumeroCommit, ErreurNord>> + Send;

    /// Version active d'un équipement à un instant (`version_a_pour` puis `lire_version`) : `Ok(None)`
    /// si l'équipement n'avait pas de config à cet instant. Aucune connexion.
    fn lire_config_a(
        &self,
        id: &IdEquipement,
        instant: Horodatage,
    ) -> impl Future<Output = Result<Option<ArbreDonnees>, ErreurNord>> + Send;

    /// `versions_entre` : commits filtrés (instant, équipement, auteur), du plus récent au plus ancien,
    /// **sans limite** ni masquage (appliqués par `executer_j2`).
    fn journal_filtre(
        &self,
        filtre: &FiltreHistorique,
    ) -> impl Future<Output = Result<Vec<ResumeCommit>, ErreurNord>> + Send;

    /// `historique_chemin` : les commits où le sous-arbre du filtre a changé (exige `equipement` et
    /// `chemin`).
    fn historique_du_chemin(
        &self,
        filtre: &FiltreHistorique,
    ) -> impl Future<Output = Result<Vec<LigneChemin>, ErreurNord>> + Send;

    /// `preparer_retour` : lecture seule. `equipements` vide : tous.
    fn preparer_retour(
        &self,
        cible: NumeroCommit,
        equipements: &[IdEquipement],
    ) -> impl Future<Output = Result<RetourPrepare, ErreurNord>> + Send;
}

fn usage(message: impl Into<String>) -> ErreurNord {
    ErreurNord::Usage {
        message: message.into(),
    }
}

fn id_arg(value: &str) -> Result<IdEquipement, ErreurNord> {
    IdEquipement::nouveau(value).map_err(|e| usage(format!("l'argument <id> est invalide : {e}")))
}

fn lire_j2<'a>(args: &'a [String], i: &mut usize, opt: &str) -> Result<&'a str, ErreurNord> {
    let v = args
        .get(*i + 1)
        .ok_or_else(|| usage(format!("l'option {opt} attend une valeur")))?;
    if v.starts_with("--") {
        return Err(usage(format!("l'option {opt} attend une valeur")));
    }
    *i += 2;
    Ok(v)
}

fn singleton<'a>(slot: &mut Option<&'a str>, value: &'a str, opt: &str) -> Result<(), ErreurNord> {
    if slot.replace(value).is_some() {
        Err(usage(format!("l'option {opt} est donnée deux fois")))
    } else {
        Ok(())
    }
}

fn delai_j2(value: &str, opt: &str) -> Result<u64, ErreurNord> {
    let n = value
        .parse::<u64>()
        .map_err(|_| usage(format!("l'option {opt} attend un entier ≥ 1")))?;
    if n == 0 {
        Err(usage(format!("l'option {opt} attend un entier ≥ 1")))
    } else {
        Ok(n)
    }
}

fn parser_blocs(
    args: &[String],
    i: &mut usize,
    option_format: bool,
) -> Result<(Vec<BlocEquipement>, FormatSortie), ErreurNord> {
    let mut blocs: Vec<BlocEquipement> = Vec::new();
    let mut format = FormatSortie::Texte;
    while *i < args.len() {
        match args[*i].as_str() {
            "--equipement" => {
                let nom = lire_j2(args, i, "--equipement")?;
                blocs.push(BlocEquipement {
                    id: id_arg(nom)?,
                    modifications: Vec::new(),
                });
            }
            "--set" | "--delete" | "--fichier" => {
                if blocs.is_empty() {
                    return Err(usage("une modification doit suivre --equipement"));
                }
                let opt = args[*i].clone();
                let val = lire_j2(args, i, &opt)?.to_owned();
                let modification = match opt.as_str() {
                    "--set" => {
                        let split = position_egal_hors_predicat(&val)
                            .ok_or_else(|| usage("--set attend <chemin>=<valeur>"))?;
                        let chemin = CheminDonnees::analyser(&val[..split])
                            .map_err(|e| usage(format!("chemin de --set invalide : {e}")))?;
                        Modification::Definir {
                            chemin,
                            valeur: val[split + 1..].to_owned(),
                        }
                    }
                    "--delete" => Modification::Supprimer {
                        chemin: CheminDonnees::analyser(&val)
                            .map_err(|e| usage(format!("chemin de --delete invalide : {e}")))?,
                    },
                    _ => Modification::Fichier(PathBuf::from(val)),
                };
                if let Some(b) = blocs.last_mut() {
                    b.modifications.push(modification);
                }
            }
            "--format" if option_format => {
                let val = lire_j2(args, i, "--format")?;
                format = match val {
                    "texte" => FormatSortie::Texte,
                    "xml" => FormatSortie::Xml,
                    _ => return Err(usage("--format attend texte ou xml")),
                };
            }
            opt if opt.starts_with("--") => {
                return Err(usage(format!("option inconnue « {} »", nom_option(opt))));
            }
            _ => return Err(usage("argument inattendu dans les blocs de transaction")),
        }
    }
    if blocs.is_empty() {
        return Err(usage("au moins un bloc --equipement est nécessaire"));
    }
    if blocs.iter().any(|b| b.modifications.is_empty()) {
        return Err(usage(
            "chaque bloc --equipement doit contenir une modification",
        ));
    }
    Ok((blocs, format))
}

fn position_egal_hors_predicat(s: &str) -> Option<usize> {
    let (mut crochets, mut quote) = (0usize, None);
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if crochets > 0 => quote = Some(c),
            '[' => crochets += 1,
            ']' => crochets = crochets.saturating_sub(1),
            '=' if crochets == 0 => return Some(i),
            _ => {}
        }
    }
    None
}

fn analyser_modifier_j2(id: IdEquipement, args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    let (mut hote, mut port, mut profil, mut empreinte, mut auteur) =
        (None, None, None, None, None);
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let v = lire_j2(args, &mut i, opt)?;
        match opt {
            "--hote" => singleton(&mut hote, v, opt)?,
            "--profil" => singleton(&mut profil, v, opt)?,
            "--empreinte-hote" => singleton(&mut empreinte, v, opt)?,
            "--auteur" => singleton(&mut auteur, v, opt)?,
            "--port" => {
                if port.is_some() {
                    return Err(usage("--port est donnée deux fois"));
                }
                let n = v
                    .parse::<u16>()
                    .map_err(|_| usage("--port attend un entier de 1 à 65535"))?;
                if n == 0 {
                    return Err(usage("--port attend un entier de 1 à 65535"));
                }
                port = Some(n);
            }
            _ => return Err(usage(format!("option inconnue « {} »", nom_option(opt)))),
        }
    }
    if hote.is_none() && port.is_none() && profil.is_none() && empreinte.is_none() {
        return Err(usage("equipement modifier attend au moins une option"));
    }
    Ok(CommandeJ2::EquipementModifier {
        id,
        hote: hote.map(str::to_owned),
        port,
        profil: profil.map(str::to_owned),
        empreinte_hote: empreinte.map(str::to_owned),
        auteur: auteur.map(str::to_owned),
    })
}

fn analyser_identifiants_j2(id: IdEquipement, args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    let (mut utilisateur, mut mot_de_passe, mut auteur) = (None, None, None);
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let v = lire_j2(args, &mut i, opt)?;
        match opt {
            "--var-utilisateur" => singleton(&mut utilisateur, v, opt)?,
            "--var-mot-de-passe" => singleton(&mut mot_de_passe, v, opt)?,
            "--auteur" => singleton(&mut auteur, v, opt)?,
            _ => return Err(usage(format!("option inconnue « {} »", nom_option(opt)))),
        }
    }
    let var_utilisateur = utilisateur
        .ok_or_else(|| usage("l'option --var-utilisateur est obligatoire"))?
        .to_owned();
    let var_mot_de_passe = mot_de_passe
        .ok_or_else(|| usage("l'option --var-mot-de-passe est obligatoire"))?
        .to_owned();
    Ok(CommandeJ2::EquipementIdentifiants {
        id,
        var_utilisateur,
        var_mot_de_passe,
        auteur: auteur.map(str::to_owned),
    })
}

fn analyser_show_j2(id: IdEquipement, args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    let (mut chemin, mut a, mut version) = (None, None, None);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--a" => {
                let v = lire_j2(args, &mut i, "--a")?;
                if a.is_some() {
                    return Err(usage("--a est donnée deux fois"));
                }
                a = Some(analyser_instant(v)?);
            }
            "--version" => {
                let v = lire_j2(args, &mut i, "--version")?;
                if version.is_some() {
                    return Err(usage("--version est donnée deux fois"));
                }
                let n = v
                    .parse::<u64>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| usage("--version attend un entier positif"))?;
                version = Some(NumeroCommit(n));
            }
            v if v.starts_with("--") => {
                return Err(usage(format!("option inconnue « {} »", nom_option(v))));
            }
            v => {
                if chemin.is_some() {
                    return Err(usage("show-config accepte un seul chemin"));
                }
                chemin = Some(
                    CheminDonnees::analyser(v)
                        .map_err(|e| usage(format!("chemin invalide : {e}")))?,
                );
                i += 1;
            }
        }
    }
    if a.is_some() && version.is_some() {
        return Err(usage(
            "--a et --version ne peuvent pas être utilisés ensemble",
        ));
    }
    Ok(CommandeJ2::ShowConfigJ2 {
        id,
        chemin,
        a,
        version,
    })
}

fn analyser_historique_j2(args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    let (mut depuis, mut jusqu_a, mut equipement, mut auteur, mut chemin, mut limite) =
        (None, None, None, None, None, None);
    let mut marqueurs = false;
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        if opt == "--marqueurs" {
            if marqueurs {
                return Err(usage("--marqueurs est donné deux fois"));
            }
            marqueurs = true;
            i += 1;
            continue;
        }
        let v = lire_j2(args, &mut i, opt)?;
        match opt {
            "--depuis" => {
                if depuis.is_some() {
                    return Err(usage("--depuis est donné deux fois"));
                }
                depuis = Some(analyser_instant(v)?);
            }
            "--jusqu-a" => {
                if jusqu_a.is_some() {
                    return Err(usage("--jusqu-a est donné deux fois"));
                }
                jusqu_a = Some(analyser_instant(v)?);
            }
            "--equipement" => {
                if equipement.is_some() {
                    return Err(usage("--equipement est donné deux fois"));
                }
                equipement = Some(id_arg(v)?);
            }
            "--auteur" => singleton(&mut auteur, v, opt)?,
            "--chemin" => {
                if chemin.is_some() {
                    return Err(usage("--chemin est donné deux fois"));
                }
                chemin = Some(
                    CheminDonnees::analyser(v)
                        .map_err(|e| usage(format!("chemin invalide : {e}")))?,
                );
            }
            "--limite" => {
                if limite.is_some() {
                    return Err(usage("--limite est donné deux fois"));
                }
                let n = v
                    .parse::<usize>()
                    .ok()
                    .filter(|n| *n > 0)
                    .ok_or_else(|| usage("--limite attend un entier ≥ 1"))?;
                limite = Some(n);
            }
            _ => return Err(usage(format!("option inconnue « {} »", nom_option(opt)))),
        }
    }
    if chemin.is_some() && equipement.is_none() {
        return Err(usage("--chemin exige --equipement"));
    }
    Ok(CommandeJ2::HistoriqueJ2 {
        filtre: FiltreHistorique {
            depuis,
            jusqu_a,
            equipement,
            auteur: auteur.map(str::to_owned),
            chemin,
            limite,
            marqueurs,
        },
    })
}

fn analyser_retour_j2(args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    let raw = args
        .first()
        .ok_or_else(|| usage("retour exige un numéro de version"))?;
    let n = raw
        .parse::<u64>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| usage("retour attend un numéro entier positif"))?;
    let (mut equipements, mut plan, mut message, mut auteur) = (Vec::new(), false, None, None);
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--equipement" => {
                let v = lire_j2(args, &mut i, "--equipement")?;
                equipements.push(id_arg(v)?);
            }
            "--plan" => {
                if plan {
                    return Err(usage("--plan est donné deux fois"));
                }
                plan = true;
                i += 1;
            }
            "--message" => {
                let v = lire_j2(args, &mut i, "--message")?;
                singleton(&mut message, v, "--message")?;
            }
            "--auteur" => {
                let v = lire_j2(args, &mut i, "--auteur")?;
                singleton(&mut auteur, v, "--auteur")?;
            }
            x => return Err(usage(format!("option inconnue « {} »", nom_option(x)))),
        }
    }
    Ok(CommandeJ2::Retour {
        numero: NumeroCommit(n),
        equipements,
        plan,
        message: message.map(str::to_owned),
        auteur: auteur.map(str::to_owned),
    })
}

fn analyser_transaction_j2(args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    let sub = args
        .first()
        .ok_or_else(|| usage("transaction attend une sous-commande"))?
        .as_str();
    let rest = &args[1..];
    match sub {
        "plan" => {
            let mut i = 0;
            let (blocs, format) = parser_blocs(rest, &mut i, true)?;
            Ok(CommandeJ2::TransactionPlan { blocs, format })
        }
        "appliquer" => {
            let mut blocs = Vec::new();
            let mut empreinte = None;
            let mut message = None;
            let mut auteur = None;
            let mut confirme = None;
            let mut persist = None;
            let mut i = 0;
            while i < rest.len() {
                let option = rest[i].clone();
                match option.as_str() {
                    "--equipement" => {
                        let nom = lire_j2(rest, &mut i, "--equipement")?;
                        blocs.push(BlocEquipement {
                            id: id_arg(nom)?,
                            modifications: Vec::new(),
                        });
                    }
                    "--set" | "--delete" | "--fichier" => {
                        if blocs.is_empty() {
                            return Err(usage("une modification doit suivre --equipement"));
                        }
                        let opt = rest[i].clone();
                        let value = lire_j2(rest, &mut i, &opt)?.to_owned();
                        let modification = match opt.as_str() {
                            "--set" => {
                                let p = position_egal_hors_predicat(&value)
                                    .ok_or_else(|| usage("--set attend <chemin>=<valeur>"))?;
                                let chemin = CheminDonnees::analyser(&value[..p]).map_err(|e| {
                                    usage(format!("chemin de --set invalide : {e}"))
                                })?;
                                Modification::Definir {
                                    chemin,
                                    valeur: value[p + 1..].to_owned(),
                                }
                            }
                            "--delete" => Modification::Supprimer {
                                chemin: CheminDonnees::analyser(&value).map_err(|e| {
                                    usage(format!("chemin de --delete invalide : {e}"))
                                })?,
                            },
                            _ => Modification::Fichier(PathBuf::from(value)),
                        };
                        if let Some(bloc) = blocs.last_mut() {
                            bloc.modifications.push(modification);
                        }
                    }
                    "--empreinte" => {
                        let v = lire_j2(rest, &mut i, "--empreinte")?;
                        if empreinte.is_some() {
                            return Err(usage("--empreinte est donnée deux fois"));
                        }
                        empreinte = Some(
                            v.parse::<EmpreintePlan>()
                                .map_err(|e| ErreurNord::Transaction(Box::new(e)))?,
                        );
                    }
                    "--message" => {
                        let v = lire_j2(rest, &mut i, "--message")?;
                        if message.replace(v.to_owned()).is_some() {
                            return Err(usage("--message est donnée deux fois"));
                        }
                    }
                    "--auteur" => {
                        let v = lire_j2(rest, &mut i, "--auteur")?;
                        if auteur.replace(v.to_owned()).is_some() {
                            return Err(usage("--auteur est donnée deux fois"));
                        }
                    }
                    "--persist" => {
                        let v = lire_j2(rest, &mut i, "--persist")?.to_owned();
                        if persist.is_some() {
                            return Err(usage("--persist est donnée deux fois"));
                        }
                        if v.len() > 64
                            || v.is_empty()
                            || !v
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                        {
                            return Err(usage(
                                "--persist attend 1 à 64 caractères alphanumériques, point, tiret ou souligné",
                            ));
                        }
                        persist = Some(v);
                    }
                    "--confirme" => {
                        if confirme.is_some() {
                            return Err(usage("--confirme est donnée deux fois"));
                        }
                        i += 1;
                        if rest.get(i).is_some_and(|v| !v.starts_with("--")) {
                            confirme =
                                Some(DelaiConfirme::Secondes(delai_j2(&rest[i], "--confirme")?));
                            i += 1;
                        } else {
                            confirme = Some(DelaiConfirme::Defaut);
                        }
                    }
                    _ => {
                        return Err(usage(format!(
                            "option inconnue « {} »",
                            nom_option(&option)
                        )));
                    }
                }
            }
            if blocs.is_empty() {
                return Err(usage("au moins un bloc --equipement est nécessaire"));
            }
            if blocs.iter().any(|b| b.modifications.is_empty()) {
                return Err(usage(
                    "chaque bloc --equipement doit contenir une modification",
                ));
            }
            Ok(CommandeJ2::TransactionAppliquer {
                blocs,
                empreinte,
                message,
                auteur,
                confirme,
                persist,
            })
        }
        "confirmer" | "annuler" => {
            let mut id = None;
            let (mut persist_id, mut message, mut auteur) = (None, None, None);
            let mut i = 0;
            while i < rest.len() {
                let arg = rest[i].as_str();
                if arg == "--persist-id" || arg == "--message" || arg == "--auteur" {
                    i += 1;
                    let v = rest
                        .get(i)
                        .ok_or_else(|| usage(format!("l'option {arg} attend une valeur")))?;
                    if v.starts_with("--") {
                        return Err(usage(format!("l'option {arg} attend une valeur")));
                    }
                    let slot = match arg {
                        "--persist-id" => &mut persist_id,
                        "--message" => &mut message,
                        _ => &mut auteur,
                    };
                    if slot.replace(v.clone()).is_some() {
                        return Err(usage(format!("l'option {arg} est donnée deux fois")));
                    }
                    i += 1;
                } else if arg.starts_with("--") {
                    return Err(usage(format!("option inconnue « {} »", nom_option(arg))));
                } else if id.is_none() {
                    id = Some(
                        arg.parse()
                            .map_err(|_| usage("identifiant de transaction invalide"))?,
                    );
                    i += 1;
                } else {
                    return Err(usage("argument inattendu pour transaction"));
                }
            }
            if sub == "annuler" && message.is_some() {
                return Err(usage("--message n'est pas autorisée avec annuler"));
            }
            if sub == "confirmer" {
                Ok(CommandeJ2::TransactionConfirmer {
                    id,
                    persist_id,
                    message,
                    auteur,
                })
            } else {
                Ok(CommandeJ2::TransactionAnnuler {
                    id,
                    persist_id,
                    auteur,
                })
            }
        }
        "etat" => {
            if rest.len() > 1 {
                return Err(usage("transaction etat accepte au plus un identifiant"));
            }
            Ok(CommandeJ2::TransactionEtat {
                id: rest
                    .first()
                    .map(|s| {
                        s.parse()
                            .map_err(|_| usage("identifiant de transaction invalide"))
                    })
                    .transpose()?,
            })
        }
        "reprendre" => {
            let (mut auteur, mut ecraser) = (None, false);
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--auteur" => {
                        if auteur.is_some() {
                            return Err(usage("--auteur est donnée deux fois"));
                        }
                        auteur = Some(lire_j2(rest, &mut i, "--auteur")?.to_owned());
                    }
                    "--ecraser" => {
                        if ecraser {
                            return Err(usage("--ecraser est donné deux fois"));
                        }
                        ecraser = true;
                        i += 1;
                    }
                    x => return Err(usage(format!("option inconnue « {} »", nom_option(x)))),
                }
            }
            Ok(CommandeJ2::TransactionReprendre { auteur, ecraser })
        }
        _ => Err(usage(format!(
            "sous-commande transaction inconnue « {} »",
            nom_option(sub)
        ))),
    }
}

/// Lit les options globales de J2 au début de `args` (celles de J1 aussi) et rend le reste.
///
/// # Erreurs
///
/// `ErreurNord::Usage` : valeur manquante ou mal écrite (entier ≥ 1), option donnée deux fois,
/// `--parallelisme` hors de 1 à 1024. Le message nomme l'option, jamais la valeur.
///
/// ```no_run
/// use nos_north::commandes::separer_globales_j2;
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["--delai-decision", "60", "transaction", "etat"].map(String::from).to_vec();
/// let (globales, reste) = separer_globales_j2(&args)?;
/// assert_eq!(globales.delai_decision.map(|d| d.as_secs()), Some(60));
/// assert_eq!(reste.len(), 2);
/// # Ok(()) }
/// ```
pub fn separer_globales_j2(args: &[String]) -> Result<(OptionsGlobalesJ2, &[String]), ErreurNord> {
    let mut out = OptionsGlobalesJ2::default();
    let mut i = 0;
    while i < args.len() {
        let opt = args[i].as_str();
        let slot = match opt {
            "--delai-preparation" => Some(&mut out.delai_preparation),
            "--delai-decision" => Some(&mut out.delai_decision),
            "--delai-confirmation" => Some(&mut out.delai_confirmation),
            "--delai-verrou" => Some(&mut out.delai_verrou),
            _ => None,
        };
        if let Some(slot) = slot {
            if slot.is_some() {
                return Err(usage(format!("l'option {opt} est donnée deux fois")));
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| usage(format!("l'option {opt} attend une valeur")))?;
            let n = value
                .parse::<u64>()
                .map_err(|_| usage(format!("l'option {opt} attend un entier ≥ 1")))?;
            if n == 0 && opt != "--delai-verrou" {
                return Err(usage(format!("l'option {opt} attend un entier ≥ 1")));
            }
            *slot = Some(std::time::Duration::from_secs(n));
            i += 2;
            continue;
        }
        if opt == "--parallelisme" {
            if out.parallelisme.is_some() {
                return Err(usage("l'option --parallelisme est donnée deux fois"));
            }
            let value = args
                .get(i + 1)
                .ok_or_else(|| usage("l'option --parallelisme attend une valeur"))?;
            let n = value
                .parse::<usize>()
                .map_err(|_| usage("l'option --parallelisme attend un entier de 1 à 1024"))?;
            if !(1..=1024).contains(&n) {
                return Err(usage(
                    "l'option --parallelisme attend un entier de 1 à 1024",
                ));
            }
            out.parallelisme = Some(n);
            i += 2;
            continue;
        }
        if opt == "--metriques-fichier" {
            lire_opt_path(args, &mut i, opt, &mut out.metriques_fichier)?;
            continue;
        }
        let (base, reste) = separer_globales(&args[i..])?;
        out.base = base;
        return Ok((out, &args[i + args[i..].len() - reste.len()..]));
    }
    Ok((out, &args[i..]))
}

/// Analyse une ligne **sans** les options globales : la grammaire de J2 (ci-dessus) d'abord ; une
/// commande de J1 sans option J2 est analysée par [`analyser_arguments`] et rendue dans
/// `CommandeJ2::J1`. Fonction pure.
///
/// # Erreurs
///
/// `ErreurNord::Usage` pour : bloc sans modification, modification avant tout `--equipement`,
/// `--confirme` suivi d'une valeur qui n'est pas un entier ≥ 1, option inconnue (citée par son nom),
/// valeur manquante, `retour` sans numéro ou avec `0`, `historique --chemin` sans `--equipement`,
/// `transaction` seul, instant mal écrit (le message cite la forme attendue), `--persist` hors de
/// `[A-Za-z0-9._-]{1,64}`. Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commandes::{analyser_arguments_j2, CommandeJ2};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["transaction", "etat"].map(String::from).to_vec();
/// assert!(matches!(analyser_arguments_j2(&args)?, CommandeJ2::TransactionEtat { id: None }));
/// # Ok(()) }
/// ```
pub fn analyser_arguments_j2(args: &[String]) -> Result<CommandeJ2, ErreurNord> {
    if args.is_empty() {
        return Err(usage("commande manquante"));
    }
    if args[0] == "transaction" {
        return analyser_transaction_j2(&args[1..]);
    }
    if args[0] == "retour" {
        return analyser_retour_j2(&args[1..]);
    }
    if args[0] == "equipement" && args.len() >= 3 {
        let id = id_arg(&args[1])?;
        match args[2].as_str() {
            "modifier" => return analyser_modifier_j2(id, &args[3..]),
            "identifiants" => return analyser_identifiants_j2(id, &args[3..]),
            "show-config" => return analyser_show_j2(id, &args[3..]),
            _ => {}
        }
    }
    if args[0] == "historique"
        && args[1..].iter().any(|s| {
            matches!(
                s.as_str(),
                "--depuis" | "--jusqu-a" | "--auteur" | "--chemin"
            )
        })
    {
        return analyser_historique_j2(&args[1..]);
    }
    analyser_arguments(args).map(CommandeJ2::J1)
}

/// Lit un instant ISO 8601 **avec fuseau** : `2023-11-14T22:13:20Z`, `2023-11-14T23:13:20+01:00`,
/// `2023-11-14T22:13:20.250Z` (fraction de seconde facultative, au plus 3 chiffres retenus). Rend des
/// millisecondes Unix UTC. Refuse : date seule, forme `14/11/2023`, mois ou jour hors bornes,
/// chaîne vide, fuseau absent.
///
/// # Erreurs
///
/// `ErreurNord::Usage` : « instant invalide : attendu AAAA-MM-JJThh:mm:ss[.fff]Z ou ±hh:mm ».
///
/// ```no_run
/// use nos_north::commandes::analyser_instant;
/// use nos_store::moteur::Horodatage;
///
/// assert_eq!(analyser_instant("2023-11-14T22:13:20Z").ok(), Some(Horodatage(1_700_000_000_000)));
/// ```
pub fn analyser_instant(texte: &str) -> Result<Horodatage, ErreurNord> {
    let invalide = || usage("instant invalide : attendu AAAA-MM-JJThh:mm:ss[.fff]Z ou ±hh:mm");
    let (date, heure_tz) = texte.split_once('T').ok_or_else(invalide)?;
    if date.len() != 10 {
        return Err(invalide());
    }
    let y = date[0..4].parse::<i64>().map_err(|_| invalide())?;
    let m = date[5..7].parse::<u32>().map_err(|_| invalide())?;
    let d = date[8..10].parse::<u32>().map_err(|_| invalide())?;
    if date.as_bytes().get(4) != Some(&b'-')
        || date.as_bytes().get(7) != Some(&b'-')
        || !(1..=12).contains(&m)
    {
        return Err(invalide());
    }
    let bissextile = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let jours = [
        31,
        if bissextile { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if d == 0 || d > jours[(m - 1) as usize] {
        return Err(invalide());
    }
    let (heure, zone) = if let Some(h) = heure_tz.strip_suffix('Z') {
        (h, "Z")
    } else {
        let pos = heure_tz
            .char_indices()
            .skip(1)
            .find(|(_, c)| *c == '+' || *c == '-')
            .map(|(i, _)| i)
            .ok_or_else(invalide)?;
        (&heure_tz[..pos], &heure_tz[pos..])
    };
    let (hms, ms) = if let Some((h, f)) = heure.split_once('.') {
        if f.is_empty() || f.len() > 3 || !f.bytes().all(|b| b.is_ascii_digit()) {
            return Err(invalide());
        }
        let mut f = f.to_owned();
        while f.len() < 3 {
            f.push('0');
        }
        (h, f.parse::<i64>().map_err(|_| invalide())?)
    } else {
        (heure, 0)
    };
    let mut it = hms.split(':');
    let hh = it
        .next()
        .ok_or_else(invalide)?
        .parse::<i64>()
        .map_err(|_| invalide())?;
    let mm = it
        .next()
        .ok_or_else(invalide)?
        .parse::<i64>()
        .map_err(|_| invalide())?;
    let ss = it
        .next()
        .ok_or_else(invalide)?
        .parse::<i64>()
        .map_err(|_| invalide())?;
    if it.next().is_some() || hh > 23 || mm > 59 || ss > 59 {
        return Err(invalide());
    }
    let offset = if zone == "Z" {
        0
    } else {
        if zone.len() != 6 || zone.as_bytes()[3] != b':' {
            return Err(invalide());
        }
        let zh = zone[1..3].parse::<i64>().map_err(|_| invalide())?;
        let zm = zone[4..6].parse::<i64>().map_err(|_| invalide())?;
        if zh > 23 || zm > 59 {
            return Err(invalide());
        }
        let sign = if zone.starts_with('+') {
            1
        } else if zone.starts_with('-') {
            -1
        } else {
            return Err(invalide());
        };
        sign * (zh * 3600 + zm * 60)
    };
    let days = jours_depuis_1970(y, m, d);
    let seconds = days
        .checked_mul(86400)
        .and_then(|v| v.checked_add(hh * 3600 + mm * 60 + ss - offset))
        .ok_or_else(invalide)?;
    let value = seconds
        .checked_mul(1000)
        .and_then(|v| v.checked_add(ms))
        .ok_or_else(invalide)?;
    u64::try_from(value).map(Horodatage).map_err(|_| invalide())
}

fn jours_depuis_1970(y: i64, m: u32, d: u32) -> i64 {
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = i64::from(m) + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Texte de l'aide de J2 : celui de [`aide`] suivi des lignes de grammaire J2 **telles qu'écrites**
/// dans la proposition (§7.1) et d'un exemple par famille.
///
/// ```no_run
/// assert!(nos_north::commandes::aide_j2().contains("transaction appliquer"));
/// ```
pub fn aide_j2() -> String {
    let mut s = aide();
    s.push_str("\nCommandes J2 :\n");
    s.push_str("nos-server [globales] transaction plan <bloc>... [--format texte|xml]\nnos-server [globales] transaction appliquer <bloc>... [--empreinte <hex>] [--message <texte>] [--auteur <nom>] [--confirme [<secondes>]] [--persist <jeton>]\nnos-server [globales] transaction confirmer [<id>] [--persist-id <jeton>] [--message <texte>] [--auteur <nom>]\nnos-server [globales] transaction annuler [<id>] [--persist-id <jeton>] [--auteur <nom>]\nnos-server [globales] transaction etat [<id>]\nnos-server [globales] transaction reprendre [--auteur <nom>] [--ecraser]\nnos-server [globales] equipement <id> modifier [--hote <a>] [--port <n>] [--profil <p>] [--empreinte-hote <e>] [--auteur <nom>]\nnos-server [globales] equipement <id> identifiants --var-utilisateur <VAR> --var-mot-de-passe <VAR> [--auteur <nom>]\nnos-server [globales] equipement <id> show-config [<chemin>] [--a <instant>] [--version <n>]\nnos-server [globales] historique [--equipement <id>] [--depuis <instant>] [--jusqu-a <instant>] [--auteur <nom>] [--chemin <chemin>] [--limite <n>] [--marqueurs]\nnos-server [globales] retour <numero> [--equipement <id>]... [--plan] [--message <texte>] [--auteur <nom>]\n<bloc> := --equipement <id> <modification>...        <instant> := ISO 8601 avec fuseau (ou Z)\n[globales de J2, lues avant la commande] --delai-preparation <s> --delai-decision <s> --delai-confirmation <s> --parallelisme <n> --delai-verrou <s> --metriques-fichier <chemin>\n\nExemples :\n  nos-server transaction plan --equipement r1 --set /ex-conf:conf/description=nouvelle\n  nos-server transaction appliquer --equipement r1 --set /ex-conf:conf/description=nouvelle\n  nos-server retour 12 --plan\n");
    s
}

/// Ligne de `transaction etat` : `<id>  en attente  jusqu'à <instant>  r1,r2` ou
/// `<id>  expirée  jusqu'à <instant>  r1,r2` (deux espaces entre colonnes, instant par
/// [`formater_horodatage`]).
///
/// ```no_run
/// # fn exemple(c: &nos_txn::confirme::ConfirmationEnCours) {
/// println!("{}", nos_north::commandes::ligne_confirmation(c));
/// # }
/// ```
pub fn ligne_confirmation(_confirmation: &nos_txn::confirme::ConfirmationEnCours) -> String {
    let c = _confirmation;
    let etat = match c.etat {
        nos_txn::confirme::EtatConfirmation::Expiree => "expirée",
        _ => "en attente",
    };
    let eq = c
        .marque
        .equipements
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{}  {}  jusqu'à {}  {}",
        c.marque.id,
        etat,
        formater_horodatage(c.marque.jusqu_a),
        eq
    )
}

/// Point d'entrée de J2 : comme [`executer`] (mêmes règles de sortie : résultats sur `sortie`, erreurs
/// et avertissements sur `erreurs` préfixés `erreur : ` / `avertissement : `, code de
/// [`ErreurNord::code_sortie`]), pour la grammaire J2. Les commandes de J1 passent par
/// `CommandeJ2::J1` et donnent **exactement** les mêmes sorties et codes que `executer`. Sorties
/// exactes de chaque commande : proposition §7.2 à §7.12.
///
/// ```no_run
/// use nos_north::commandes::{executer_j2, MoteurTransactions};
///
/// # async fn exemple<M: MoteurTransactions>(moteur: &M) {
/// let args: Vec<String> = ["transaction", "etat"].map(String::from).to_vec();
/// let (mut sortie, mut erreurs) = (std::io::stdout(), std::io::stderr());
/// let code = executer_j2(&args, moteur, &mut sortie, &mut erreurs).await;
/// std::process::exit(i32::from(code.valeur()));
/// # }
/// ```
pub async fn executer_j2<M: MoteurTransactions, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
) -> CodeSortie {
    let (globales, reste) = match separer_globales_j2(args) {
        Ok(v) => v,
        Err(e) => return echec(erreurs, e),
    };
    let commande = match analyser_arguments_j2(reste) {
        Ok(c) => c,
        Err(e) => return echec(erreurs, e),
    };
    if matches!(commande, CommandeJ2::J1(_)) {
        return executer(reste, moteur, sortie, erreurs).await;
    }
    let auteur_defaut = moteur.auteur_par_defaut();
    match commande {
        CommandeJ2::J1(_) => CodeSortie::Usage,
        CommandeJ2::TransactionPlan { blocs, format } => {
            let mut cibles = Vec::new();
            for b in blocs {
                let schema = match moteur.modeles(&b.id).await {
                    Ok(s) => s,
                    Err(e) => return echec(erreurs, e),
                };
                let edition = match construire_edition(&schema, &b.modifications) {
                    Ok(v) => v,
                    Err(e) => return echec(erreurs, e),
                };
                cibles.push((b.id, CibleModification::Edition(edition)));
            }
            match moteur.planifier_transaction(cibles, None, None).await {
                Err(e) => echec_transaction_j2(erreurs, e),
                Ok(plan) => {
                    if plan.est_vide() {
                        let _ = writeln!(erreurs, "aucun changement");
                        return CodeSortie::Succes;
                    }
                    match format {
                        FormatSortie::Texte => {
                            let _ = write!(sortie, "{}", plan.afficher());
                        }
                        FormatSortie::Xml => {
                            for eq in &plan.equipements {
                                if !eq.plan.est_vide() {
                                    let _ = writeln!(
                                        sortie,
                                        "{}\t{}",
                                        eq.sequence.equipement,
                                        String::from_utf8_lossy(eq.plan.natif())
                                    );
                                }
                            }
                        }
                    }
                    CodeSortie::Succes
                }
            }
        }
        CommandeJ2::TransactionAppliquer {
            blocs,
            empreinte,
            message,
            auteur,
            confirme,
            persist,
        } => {
            let mut cibles = Vec::new();
            for b in blocs {
                let schema = match moteur.modeles(&b.id).await {
                    Ok(s) => s,
                    Err(e) => return echec(erreurs, e),
                };
                let ed = match construire_edition(&schema, &b.modifications) {
                    Ok(v) => v,
                    Err(e) => return echec(erreurs, e),
                };
                cibles.push((b.id, CibleModification::Edition(ed)));
            }
            let duree = confirme.map(|d| match d {
                DelaiConfirme::Defaut => globales
                    .delai_confirmation
                    .unwrap_or(std::time::Duration::from_secs(600)),
                DelaiConfirme::Secondes(n) => std::time::Duration::from_secs(n),
            });
            let plan = match moteur.planifier_transaction(cibles, duree, persist).await {
                Ok(p) => p,
                Err(e) => return echec(erreurs, e),
            };
            if plan.est_vide() {
                let _ = writeln!(sortie, "aucun changement : rien n'a été envoyé");
                return CodeSortie::Succes;
            }
            let _ = write!(sortie, "{}", plan.afficher());
            match moteur
                .appliquer_transaction(
                    &plan,
                    empreinte,
                    message.as_deref().unwrap_or(""),
                    auteur.as_deref().unwrap_or(&auteur_defaut),
                )
                .await
            {
                Err(e) => echec_transaction_j2(erreurs, e),
                Ok(r) => afficher_rapport_transaction(sortie, r),
            }
        }
        CommandeJ2::TransactionConfirmer {
            id,
            persist_id,
            message,
            auteur,
        } => {
            match moteur
                .confirmer_transaction(
                    id,
                    persist_id.as_deref(),
                    message.as_deref(),
                    auteur.as_deref().unwrap_or(&auteur_defaut),
                )
                .await
            {
                Err(e) => echec(erreurs, e),
                Ok(r) => {
                    match r.resultat {
                        nos_txn::transaction::ResultatTransaction::Appliquee { version } => {
                            let _ = writeln!(
                                sortie,
                                "transaction {} : confirmée (version {})",
                                r.id, version
                            );
                        }
                        _ => {
                            let _ = writeln!(
                                sortie,
                                "transaction {} : aucune confirmation en attente",
                                r.id
                            );
                        }
                    }
                    CodeSortie::Succes
                }
            }
        }
        CommandeJ2::TransactionAnnuler {
            id,
            persist_id,
            auteur,
        } => match moteur
            .annuler_transaction(
                id,
                persist_id.as_deref(),
                auteur.as_deref().unwrap_or(&auteur_defaut),
            )
            .await
        {
            Err(e) => echec(erreurs, e),
            Ok(r) => {
                let _ = writeln!(sortie, "transaction {} : annulée", r.id);
                CodeSortie::Succes
            }
        },
        CommandeJ2::TransactionEtat { id } => match moteur.etat_transactions().await {
            Err(e) => echec(erreurs, e),
            Ok(mut c) => {
                if let Some(id) = id {
                    c.retain(|v| v.marque.id == id);
                }
                if c.is_empty()
                    && let Some(id) = id
                {
                    return echec(
                        erreurs,
                        ErreurNord::Transaction(Box::new(ErreurTxn::ConfirmationInconnue {
                            transaction: Some(id),
                        })),
                    );
                }
                c.sort_by_key(|v| (v.marque.jusqu_a, v.marque.id));
                if c.is_empty() {
                    let _ = writeln!(sortie, "aucune confirmation en attente");
                } else {
                    for v in &c {
                        let _ = writeln!(sortie, "{}", ligne_confirmation(v));
                    }
                }
                CodeSortie::Succes
            }
        },
        CommandeJ2::TransactionReprendre { auteur, ecraser } => match moteur
            .reprendre_transactions(auteur.as_deref().unwrap_or(&auteur_defaut), ecraser)
            .await
        {
            Err(e) => echec(erreurs, e),
            Ok(r) => {
                if let Some((_, equipement, difference)) = r.changements_manuels.first() {
                    return echec(
                        erreurs,
                        ErreurNord::Transaction(Box::new(ErreurTxn::ChangementManuelDetecte {
                            equipement: equipement.clone(),
                            difference: difference.clone(),
                        })),
                    );
                }
                if r.transactions.iter().any(|t| {
                    t.equipements
                        .iter()
                        .any(|(_, issue)| *issue == nos_txn::transaction::IssueReprise::AResoudre)
                }) {
                    let _ = writeln!(
                        erreurs,
                        "avertissement : une transaction reste à résoudre ; lancer transaction reprendre"
                    );
                    return CodeSortie::EffetInconnu;
                }
                if r.transactions.is_empty() {
                    let _ = writeln!(sortie, "aucune transaction à reprendre");
                }
                for t in r.transactions {
                    let _ = writeln!(
                        sortie,
                        "transaction {} : reprise (retour à la copie : {})",
                        t.id,
                        t.equipements
                            .iter()
                            .map(|x| x.0.to_string())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                CodeSortie::Succes
            }
        },
        CommandeJ2::EquipementModifier {
            id,
            hote,
            port,
            profil,
            empreinte_hote,
            auteur,
        } => {
            let modification = nos_devices::inventaire::ModificationEquipement {
                hote,
                port,
                profil,
                empreinte_hote,
                identifiants: None,
            };
            match moteur
                .modifier_equipement(
                    &id,
                    modification,
                    auteur.as_deref().unwrap_or(&auteur_defaut),
                )
                .await
            {
                Err(e) => echec(erreurs, e),
                Ok(Some(n)) => {
                    let _ = writeln!(sortie, "{id} : modifié (commit {n})");
                    CodeSortie::Succes
                }
                Ok(None) => {
                    let _ = writeln!(sortie, "{id} : inchangé");
                    CodeSortie::Succes
                }
            }
        }
        CommandeJ2::EquipementIdentifiants {
            id,
            var_utilisateur,
            var_mot_de_passe,
            auteur,
        } => match moteur
            .enregistrer_identifiants(
                &id,
                &var_utilisateur,
                &var_mot_de_passe,
                auteur.as_deref().unwrap_or(&auteur_defaut),
            )
            .await
        {
            Err(e) => echec(erreurs, e),
            Ok(_) => {
                let _ = writeln!(sortie, "{id} : identifiants enregistrés (chiffrés)");
                CodeSortie::Succes
            }
        },
        CommandeJ2::ShowConfigJ2 {
            id,
            chemin,
            a,
            version,
        } => {
            let arbre = if let Some(t) = a {
                match moteur.lire_config_a(&id, t).await {
                    Ok(Some(x)) => Some(x),
                    Ok(None) => {
                        let _ = writeln!(
                            erreurs,
                            "erreur : équipement {id} : aucune configuration à l'instant {}",
                            formater_horodatage(t)
                        );
                        return CodeSortie::EquipementInconnu;
                    }
                    Err(e) => return echec(erreurs, e),
                }
            } else {
                match moteur.lire_config(&id, version).await {
                    Ok(x) => x,
                    Err(ErreurNord::Stockage(boxed)) if version.is_some() => {
                        if let ErreurStockage::CommitInconnu { numero } = boxed.as_ref() {
                            return echec(erreurs, usage(format!("version {numero} inconnue")));
                        }
                        return echec(erreurs, ErreurNord::Stockage(boxed));
                    }
                    Err(e) => return echec(erreurs, e),
                }
            };
            match arbre {
                None => echec(
                    erreurs,
                    usage(format!(
                        "version {} inconnue",
                        version.unwrap_or(NumeroCommit(0))
                    )),
                ),
                Some(arbre) => {
                    let arbre = if let Some(ch) = chemin {
                        if arbre.obtenir(&ch).is_none() {
                            return echec(erreurs, usage(format!("chemin {ch} inconnu pour {id}")));
                        }
                        arbre.extraire(&[ch])
                    } else {
                        arbre
                    };
                    let xml = encoder_xml(
                        &arbre,
                        &OptionsEncodage {
                            indentation: Some(2),
                            ..OptionsEncodage::default()
                        },
                    );
                    let _ = writeln!(sortie, "{xml}");
                    CodeSortie::Succes
                }
            }
        }
        CommandeJ2::HistoriqueJ2 { filtre } => {
            exec_historique_j2(moteur, sortie, erreurs, filtre).await
        }
        CommandeJ2::Retour {
            numero,
            equipements,
            plan,
            message,
            auteur,
        } => {
            let prep = match moteur.preparer_retour(numero, &equipements).await {
                Ok(p) => p,
                Err(ErreurNord::Stockage(e)) if !equipements.is_empty() => {
                    if let ErreurStockage::RetourImpossible { equipement, .. } = e.as_ref() {
                        return echec(
                            erreurs,
                            usage(format!(
                                "équipement {equipement} ne peut pas être retourné à la version {numero}"
                            )),
                        );
                    }
                    return echec(erreurs, ErreurNord::Stockage(e));
                }
                Err(e) => return echec(erreurs, e),
            };
            if prep.blocs.is_empty() {
                return echec(
                    erreurs,
                    usage(format!("aucune configuration à la version {numero}")),
                );
            }
            let cibles = prep
                .blocs
                .iter()
                .map(|c| {
                    (
                        c.equipement.clone(),
                        CibleModification::Voulue(c.cible.clone()),
                    )
                })
                .collect();
            let p = match moteur.planifier_transaction(cibles, None, None).await {
                Ok(p) => p,
                Err(e) => return echec(erreurs, e),
            };
            let _ = write!(sortie, "{}", p.afficher());
            for (eq, raison) in &prep.ignores {
                let _ = writeln!(sortie, "{eq} : ignoré ({raison})");
            }
            if plan {
                return CodeSortie::Succes;
            }
            match moteur
                .appliquer_transaction(
                    &p,
                    None,
                    message
                        .as_deref()
                        .unwrap_or(&format!("retour vers la version {numero}")),
                    auteur.as_deref().unwrap_or(&auteur_defaut),
                )
                .await
            {
                Err(e) => echec(erreurs, e),
                Ok(r) => afficher_rapport_transaction(sortie, r),
            }
        }
    }
}

fn afficher_rapport_transaction<W: Write + ?Sized>(
    sortie: &mut W,
    r: nos_txn::transaction::RapportTransaction,
) -> CodeSortie {
    use nos_txn::transaction::ResultatTransaction;
    match r.resultat {
        ResultatTransaction::RienAFaire => {
            let _ = writeln!(sortie, "aucun changement : rien n'a été envoyé");
        }
        ResultatTransaction::Appliquee { version } => {
            let _ = writeln!(
                sortie,
                "transaction {} : appliquée (version {} ; {} équipement(s))",
                r.id,
                version,
                r.equipements.len()
            );
            for e in r.equipements {
                let _ = writeln!(sortie, "{e} : appliqué");
            }
        }
        ResultatTransaction::EnAttente {
            jusqu_a,
            persist_id,
        } => {
            let _ = writeln!(
                sortie,
                "transaction {} : en attente de confirmation jusqu'à {} (jeton {} ; {} équipement(s))",
                r.id,
                formater_horodatage(jusqu_a),
                persist_id,
                r.equipements.len()
            );
        }
    }
    CodeSortie::Succes
}

async fn exec_historique_j2<M: MoteurTransactions, S: Write + ?Sized, E: Write + ?Sized>(
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
    filtre: FiltreHistorique,
) -> CodeSortie {
    if filtre.chemin.is_some() {
        let lignes = match moteur.historique_du_chemin(&filtre).await {
            Ok(v) => v,
            Err(e) => return echec(erreurs, e),
        };
        for l in lignes {
            let nature = match l.nature {
                NatureChangement::Creation => "création",
                NatureChangement::Modification => "modification",
                NatureChangement::Suppression => "suppression",
            };
            let _ = writeln!(
                sortie,
                "commit {}  {}  {}  {}",
                l.commit.numero,
                nature,
                l.commit.auteur,
                formater_horodatage(l.commit.horodatage)
            );
        }
        return CodeSortie::Succes;
    }
    let mut recherche = filtre.clone();
    recherche.equipement = None;
    let mut commits = match moteur.journal_filtre(&recherche).await {
        Ok(v) => v,
        Err(e) => return echec(erreurs, e),
    };
    if filtre.equipement.is_none() && !filtre.marqueurs {
        commits.retain(|c| !est_commit_marqueur(&c.message));
    }
    if let Some(n) = filtre.limite {
        commits.truncate(n);
    }
    for c in commits {
        let _ = writeln!(sortie, "{}", ligne_historique(&c));
    }
    CodeSortie::Succes
}

// ---------------------------------------------------------------------------------------------
// J3 (WP302) : commandes de service, implémentées dans ce paquet.
// Sorties exactes : proposition WP302 §9.
// ---------------------------------------------------------------------------------------------

/// Ce que demande une commande de service qui calcule ou applique. Le moteur (WP323) lit le XML des
/// données d'instance, trouve la clé, construit l'`IdInstance` et l'opération (`Creer`, `Modifier`,
/// `Supprimer`), la vue de données et les configs gardées, puis appelle `CycleServices`.
///
/// `Debug` est **manuel** : jamais le contenu du XML (il peut contenir des valeurs de config).
///
/// ```
/// use nos_north::commandes::DemandeService;
///
/// let d = DemandeService::Supprimer { point: "vpn-p1".to_owned(), cle: "v1".to_owned() };
/// assert!(matches!(d, DemandeService::Supprimer { .. }));
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum DemandeService {
    /// `service creer` : `donnees_xml` est le XML d'**une** entrée de la liste du point de service.
    Creer {
        /// Point de service.
        point: String,
        /// XML des données de l'instance (contenu du fichier `--fichier`).
        donnees_xml: String,
    },
    /// `service modifier` : `donnees_xml` **remplace** les données de l'instance (sa clé doit être `cle`).
    Modifier {
        /// Point de service.
        point: String,
        /// Valeur de la clé de l'instance.
        cle: String,
        /// XML des nouvelles données de l'instance.
        donnees_xml: String,
    },
    /// `service supprimer`.
    Supprimer {
        /// Point de service.
        point: String,
        /// Valeur de la clé de l'instance.
        cle: String,
    },
    /// `service re-deploy`.
    Redeployer {
        /// Point de service.
        point: String,
        /// Valeur de la clé de l'instance.
        cle: String,
    },
}

impl std::fmt::Debug for DemandeService {
    /// Genre, point et clé seulement.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DemandeService::Creer { point, donnees_xml } => {
                write!(f, "Creer({point}, {} octets)", donnees_xml.len())
            }
            DemandeService::Modifier {
                point,
                cle,
                donnees_xml,
            } => write!(f, "Modifier({point}, {cle}, {} octets)", donnees_xml.len()),
            DemandeService::Supprimer { point, cle } => write!(f, "Supprimer({point}, {cle})"),
            DemandeService::Redeployer { point, cle } => write!(f, "Redeployer({point}, {cle})"),
        }
    }
}

/// Un point de service et ses instances, pour `service lister`.
///
/// ```
/// use nos_north::commandes::PointServiceListe;
///
/// let p = PointServiceListe { point: "vpn-p1".to_owned(), instances: vec!["v1".to_owned()] };
/// assert_eq!(p.instances.len(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PointServiceListe {
    /// Nom du point.
    pub point: String,
    /// Valeurs de clé des instances (la commande les trie).
    pub instances: Vec<String>,
}

/// État d'un paquet chargé au démarrage, pour `service lister` (WP323).
///
/// ```
/// use nos_north::commandes::EtatPaquet;
///
/// let p = EtatPaquet { nom: "l3vpn".to_owned(), erreur: None };
/// assert!(p.erreur.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EtatPaquet {
    /// Nom du paquet.
    pub nom: String,
    /// `None` : chargé ; `Some(raison)` : en erreur.
    pub erreur: Option<String>,
}

/// Réponse de `lister_services`.
///
/// ```
/// use nos_north::commandes::ListeServices;
///
/// assert!(ListeServices::default().points.is_empty());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ListeServices {
    /// Points de service enregistrés.
    pub points: Vec<PointServiceListe>,
    /// Paquets connus.
    pub paquets: Vec<EtatPaquet>,
}

/// Résultat d'un calcul de service (aucune application).
///
/// `texte` est la prévisualisation déjà mise en forme par le moteur (`previsualiser`, dans le format
/// demandé) ; la commande l'écrit **telle quelle**. `empreinte` : celle du `PlanTransaction`
/// (`None` quand aucun équipement n'a de différence). `vide` : aucun équipement n'a de différence.
/// `memoire_modifiee` : la mémoire de service changerait malgré un plan vide.
///
/// ```
/// use nos_north::commandes::ProjetService;
///
/// let p = ProjetService { texte: "aucun changement\n".to_owned(), empreinte: None, vide: true, memoire_modifiee: false };
/// assert!(p.vide);
/// ```
#[derive(Clone)]
pub struct ProjetService {
    /// Texte de la prévisualisation.
    pub texte: String,
    /// Empreinte du plan de transaction.
    pub empreinte: Option<EmpreintePlan>,
    /// Plan sans équipement touché.
    pub vide: bool,
    /// La mémoire changerait.
    pub memoire_modifiee: bool,
}

impl std::fmt::Debug for ProjetService {
    /// Tailles et drapeaux seulement (le texte peut contenir de la config).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProjetService")
            .field("texte", &self.texte.len())
            .field("empreinte", &self.empreinte.is_some())
            .field("vide", &self.vide)
            .field("memoire_modifiee", &self.memoire_modifiee)
            .finish()
    }
}

/// Résultat d'une application de service.
///
/// `version` : numéro du commit final du magasin (`None` : rien n'a été écrit).
///
/// ```
/// use nos_north::commandes::RapportService;
///
/// let r = RapportService { version: None, equipements: vec![] };
/// assert!(r.equipements.is_empty());
/// ```
#[derive(Debug, Clone)]
pub struct RapportService {
    /// Commit final.
    pub version: Option<NumeroCommit>,
    /// Équipements touchés, triés.
    pub equipements: Vec<IdEquipement>,
}

/// Une commande `service ...`.
///
/// `plan` / `format` / `meta_donnees` : `plan` vrai = calcul seul ; `format` vaut `Natif` par défaut
/// (aussi sans `--plan`) ; `--format` sans `--plan` est refusé à l'analyse.
///
/// ```
/// use nos_north::commandes::CommandeService;
///
/// assert!(matches!(CommandeService::Lister, CommandeService::Lister));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandeService {
    /// `service lister`.
    Lister,
    /// `service creer <point> --fichier <f> ...`.
    Creer {
        /// Point de service.
        point: String,
        /// Fichier XML des données de l'instance.
        fichier: PathBuf,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::previsualisation::FormatPrevisualisation,
        /// Compteurs et pointeurs arrière.
        meta_donnees: bool,
        /// Empreinte vue par l'utilisateur.
        empreinte: Option<EmpreintePlan>,
        /// Message du commit.
        message: Option<String>,
        /// Auteur ; `None` : `Moteur::auteur_par_defaut`.
        auteur: Option<String>,
    },
    /// `service modifier <point> <cle> --fichier <f> ...`.
    Modifier {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        cle: String,
        /// Fichier XML des nouvelles données.
        fichier: PathBuf,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::previsualisation::FormatPrevisualisation,
        /// Compteurs et pointeurs arrière.
        meta_donnees: bool,
        /// Empreinte vue par l'utilisateur.
        empreinte: Option<EmpreintePlan>,
        /// Message du commit.
        message: Option<String>,
        /// Auteur.
        auteur: Option<String>,
    },
    /// `service supprimer <point> <cle> ...`.
    Supprimer {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        cle: String,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::previsualisation::FormatPrevisualisation,
        /// Compteurs et pointeurs arrière.
        meta_donnees: bool,
        /// Empreinte vue par l'utilisateur.
        empreinte: Option<EmpreintePlan>,
        /// Message du commit.
        message: Option<String>,
        /// Auteur.
        auteur: Option<String>,
    },
    /// `service re-deploy <point> <cle> ...` (pas d'`--empreinte`).
    Redeployer {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        cle: String,
        /// Calcul seul.
        plan: bool,
        /// Format de la prévisualisation.
        format: nos_services::previsualisation::FormatPrevisualisation,
        /// Compteurs et pointeurs arrière.
        meta_donnees: bool,
        /// Message du commit.
        message: Option<String>,
        /// Auteur.
        auteur: Option<String>,
    },
    /// `service check-sync <point> <cle>` (contrôle profond : relit les équipements).
    VerifierSynchro {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        cle: String,
    },
    /// `service get-modifications <point> <cle> [--inverse] [--format cli|xml]`.
    Modifications {
        /// Point de service.
        point: String,
        /// Clé de l'instance.
        cle: String,
        /// Vue inverse.
        inverse: bool,
        /// `cli` (défaut) ou `xml`.
        format: nos_services::previsualisation::FormatModifications,
    },
}

struct OptionsExecutionService {
    plan: bool,
    format: nos_services::previsualisation::FormatPrevisualisation,
    meta_donnees: bool,
    empreinte: Option<EmpreintePlan>,
    message: Option<String>,
    auteur: Option<String>,
    cle_affichee: Option<String>,
}

/// Ce que les commandes `service ...` demandent en plus de [`Moteur`] (supertrait : tout moteur de J1
/// reste un moteur de J1). Mêmes règles que `Moteur` : futures `Send`, le moteur possède l'horloge,
/// aucun secret dans les erreurs, erreurs rangées explicitement dans `ErreurNord` (`Service`,
/// `Transaction`, `Io`…). Rien d'autre n'est ajouté par WP322.
///
/// ```no_run
/// use nos_north::commandes::MoteurServices;
///
/// # async fn exemple<M: MoteurServices>(m: &M) -> Result<(), nos_north::erreurs::ErreurNord> {
/// for p in m.lister_services().await?.points {
///     println!("{}", p.point);
/// }
/// # Ok(()) }
/// ```
pub trait MoteurServices: Moteur {
    /// Points de service, instances (valeurs de clé) et paquets.
    fn lister_services(&self) -> impl Future<Output = Result<ListeServices, ErreurNord>> + Send;

    /// Calcule la demande (`CycleServices::calculer`, `planifier`, `previsualiser` dans `format`).
    /// **Aucune connexion, aucune écriture.** Le plan de `Redeployer` vide est une réussite.
    fn calculer_service(
        &self,
        demande: &DemandeService,
        format: nos_services::previsualisation::FormatPrevisualisation,
        meta_donnees: bool,
    ) -> impl Future<Output = Result<ProjetService, ErreurNord>> + Send;

    /// Recalcule la même demande puis l'applique avec `empreinte` comme empreinte attendue
    /// (`CycleServices::appliquer`) ; la mémoire de service est remplacée par celle du résultat.
    fn appliquer_service(
        &self,
        demande: &DemandeService,
        empreinte: Option<EmpreintePlan>,
        message: &str,
        auteur: &str,
    ) -> impl Future<Output = Result<RapportService, ErreurNord>> + Send;

    /// `verifier_synchro` avec les configs **relues** des équipements de l'instance (lecture seule).
    fn verifier_synchro_service(
        &self,
        point: &str,
        cle: &str,
    ) -> impl Future<Output = Result<nos_services::redeploiement::EtatSynchroService, ErreurNord>> + Send;

    /// `MemoireService::modifications` (ou `modifications_inverses`) mises en forme par
    /// `rendre_modifications`.
    fn modifications_service(
        &self,
        point: &str,
        cle: &str,
        inverse: bool,
        format: nos_services::previsualisation::FormatModifications,
    ) -> impl Future<Output = Result<String, ErreurNord>> + Send;
}

/// `true` si, après les options globales de J2, la première commande est `service`, **ou** `aide`,
/// `--help`, `-h` (l'aide de J3 est un sur-ensemble de celle de J2 : `aide_services`). Sert au
/// branchement de `nos-server` (vrai → [`executer_services`], le reste → `executer_j2`).
/// Fonction écrite.
///
/// ```
/// use nos_north::commandes::est_commande_service;
///
/// let args: Vec<String> = ["service", "lister"].map(String::from).to_vec();
/// assert!(est_commande_service(&args));
/// let aide: Vec<String> = ["aide"].map(String::from).to_vec();
/// assert!(est_commande_service(&aide));
/// ```
pub fn est_commande_service(args: &[String]) -> bool {
    match separer_globales_j2(args) {
        Ok((_, reste)) => matches!(
            reste.first().map(String::as_str),
            Some("service" | "aide" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// Texte de l'aide de J3 : celui de [`aide_j2`] suivi des sept lignes de grammaire `service ...`
/// **telles qu'écrites** dans la proposition (§9.1).
///
/// ```no_run
/// assert!(nos_north::commandes::aide_services().contains("service re-deploy"));
/// ```
pub fn aide_services() -> String {
    format!(
        "{}Commandes J3 :\n{}\n",
        aide_j2(),
        [
            "nos-server [globales] service lister",
            "nos-server [globales] service creer <point> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service modifier <point> <cle> --fichier <donnees.xml> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service supprimer <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--empreinte <hex>] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service re-deploy <point> <cle> [--plan [--format natif|xml|diff]] [--meta-donnees] [--message <texte>] [--auteur <nom>]",
            "nos-server [globales] service check-sync <point> <cle>",
            "nos-server [globales] service get-modifications <point> <cle> [--inverse] [--format cli|xml]",
        ]
        .join("\n")
    )
}

/// Analyse une ligne `service ...` **sans** les options globales. Fonction pure. Règles : proposition
/// §9.2 (celles de J1 : valeur d'option = argument suivant, option inconnue nommée sans sa valeur,
/// option répétée, valeur manquante, argument en trop).
///
/// # Erreurs
///
/// `ErreurNord::Usage` ; `--empreinte` mal formée : `ErreurNord::Transaction(EmpreinteInvalide)` (comme
/// J1). Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commandes::{analyser_arguments_services, CommandeService};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["service", "lister"].map(String::from).to_vec();
/// assert_eq!(analyser_arguments_services(&args)?, CommandeService::Lister);
/// # Ok(()) }
/// ```
pub fn analyser_arguments_services(args: &[String]) -> Result<CommandeService, ErreurNord> {
    use nos_services::previsualisation::{FormatModifications, FormatPrevisualisation};

    let reste = if args.first().is_some_and(|a| a == "service") {
        &args[1..]
    } else {
        args
    };
    let Some(sous_commande) = reste.first().map(String::as_str) else {
        return Err(usage("sous-commande manquante après service"));
    };
    let positionnels = match sous_commande {
        "lister" => 0,
        "creer" => 1,
        "modifier" | "supprimer" | "re-deploy" | "check-sync" | "get-modifications" => 2,
        autre => {
            return Err(usage(format!(
                "sous-commande inconnue « {} »",
                nom_option(autre)
            )));
        }
    };
    if reste.len() < 1 + positionnels {
        let nom = match (sous_commande, reste.len().saturating_sub(1)) {
            ("creer", _) => "<point>",
            (_, 0) => "<point>",
            _ => "<cle>",
        };
        return Err(usage(format!(
            "l'argument {nom} est manquant pour service {sous_commande}"
        )));
    }
    for (offset, nom) in (1..=positionnels).zip(["<point>", "<cle>"]) {
        if reste[offset].starts_with('-') {
            return Err(usage(format!(
                "l'argument {nom} est manquant pour service {sous_commande}"
            )));
        }
    }
    let point = (positionnels > 0).then(|| reste[1].clone());
    let cle = (positionnels > 1).then(|| reste[2].clone());
    let mut fichier: Option<PathBuf> = None;
    let mut plan = false;
    let mut format_previsualisation = FormatPrevisualisation::Natif;
    let mut meta_donnees = false;
    let mut empreinte = None;
    let mut message = None;
    let mut auteur = None;
    let mut inverse = false;
    let mut format_modifications = FormatModifications::Cli;
    let mut vus = std::collections::HashSet::new();
    let commande_a_plan = matches!(
        sous_commande,
        "creer" | "modifier" | "supprimer" | "re-deploy"
    );
    let mut i = 1 + positionnels;
    while i < reste.len() {
        let option = reste[i].as_str();
        if !option.starts_with('-') {
            return Err(usage(format!(
                "argument inattendu pour la commande service {sous_commande}"
            )));
        }
        let connue = match option {
            "--fichier" => matches!(sous_commande, "creer" | "modifier"),
            "--plan" | "--meta-donnees" => commande_a_plan,
            "--format" => commande_a_plan || sous_commande == "get-modifications",
            "--empreinte" => matches!(sous_commande, "creer" | "modifier" | "supprimer"),
            "--message" | "--auteur" => commande_a_plan,
            "--inverse" => sous_commande == "get-modifications",
            _ => false,
        };
        if !connue {
            return Err(usage(format!(
                "option inconnue « {} » pour la commande service {sous_commande}",
                nom_option(option)
            )));
        }
        if option == "--meta-donnees" || option == "--plan" || option == "--inverse" {
            if !vus.insert(option.to_owned()) {
                return Err(usage(format!("l'option {option} est donnée deux fois")));
            }
            match option {
                "--meta-donnees" => meta_donnees = true,
                "--plan" => plan = true,
                "--inverse" => inverse = true,
                _ => {}
            }
            i += 1;
            continue;
        }
        if !vus.insert(option.to_owned()) {
            return Err(usage(format!("l'option {option} est donnée deux fois")));
        }
        let valeur = reste
            .get(i + 1)
            .ok_or_else(|| usage(format!("l'option {option} attend une valeur")))?;
        match option {
            "--fichier" => fichier = Some(PathBuf::from(valeur)),
            "--message" => message = Some(valeur.clone()),
            "--auteur" => auteur = Some(valeur.clone()),
            "--empreinte" => {
                empreinte = Some(valeur.parse::<EmpreintePlan>().map_err(|_| {
                    ErreurNord::Transaction(Box::new(ErreurTxn::EmpreinteInvalide {
                        texte: "valeur masquée".to_owned(),
                        raison: "format hexadecimal invalide".to_owned(),
                    }))
                })?);
            }
            "--format" if sous_commande == "get-modifications" => {
                format_modifications = match valeur.as_str() {
                    "cli" => FormatModifications::Cli,
                    "xml" => FormatModifications::Xml,
                    _ => {
                        return Err(usage(
                            "format de get-modifications invalide ; choix : cli, xml",
                        ));
                    }
                };
            }
            "--format" => {
                format_previsualisation = match valeur.as_str() {
                    "natif" => FormatPrevisualisation::Natif,
                    "xml" => FormatPrevisualisation::Xml,
                    "diff" => FormatPrevisualisation::Diff,
                    _ => {
                        return Err(usage(
                            "format de prévisualisation invalide ; choix : natif, xml, diff",
                        ));
                    }
                };
            }
            _ => {}
        }
        i += 2;
    }
    if matches!(sous_commande, "creer" | "modifier") && fichier.is_none() {
        return Err(usage(format!(
            "l'option --fichier est obligatoire pour service {sous_commande}"
        )));
    }
    if vus.contains("--format") && commande_a_plan && !plan {
        return Err(usage("--format demande --plan"));
    }
    if plan && empreinte.is_some() {
        return Err(usage("--empreinte est incompatible avec --plan"));
    }
    let (point, cle) = (point.unwrap_or_default(), cle.unwrap_or_default());
    Ok(match sous_commande {
        "lister" => CommandeService::Lister,
        "creer" => CommandeService::Creer {
            point,
            fichier: fichier.unwrap_or_default(),
            plan,
            format: format_previsualisation,
            meta_donnees,
            empreinte,
            message,
            auteur,
        },
        "modifier" => CommandeService::Modifier {
            point,
            cle,
            fichier: fichier.unwrap_or_default(),
            plan,
            format: format_previsualisation,
            meta_donnees,
            empreinte,
            message,
            auteur,
        },
        "supprimer" => CommandeService::Supprimer {
            point,
            cle,
            plan,
            format: format_previsualisation,
            meta_donnees,
            empreinte,
            message,
            auteur,
        },
        "re-deploy" => CommandeService::Redeployer {
            point,
            cle,
            plan,
            format: format_previsualisation,
            meta_donnees,
            message,
            auteur,
        },
        "check-sync" => CommandeService::VerifierSynchro { point, cle },
        "get-modifications" => CommandeService::Modifications {
            point,
            cle,
            inverse,
            format: format_modifications,
        },
        _ => Err(usage(format!("sous-commande inconnue « {sous_commande} »")))?,
    })
}

/// Point d'entrée de J3 : comme [`executer_j2`] pour les commandes `service ...` (résultats sur
/// `sortie`, erreurs préfixées `erreur : ` sur `erreurs`, code de `ErreurNord::code_sortie`). Les
/// commandes qui ne sont pas des commandes de service sont déléguées à [`executer`] (J1), sauf `aide`
/// qui rend [`aide_services`]. Avec `--plan`, **uniquement** le calcul ; sans `--plan`, calcul,
/// affichage du plan, puis application avec l'empreinte du plan affiché (ou `--empreinte`).
/// Sorties exactes : proposition §9.3.
///
/// ```no_run
/// use nos_north::commandes::{executer_services, MoteurServices};
///
/// # async fn exemple<M: MoteurServices>(moteur: &M) {
/// let args: Vec<String> = ["service", "lister"].map(String::from).to_vec();
/// let (mut sortie, mut erreurs) = (std::io::stdout(), std::io::stderr());
/// let code = executer_services(&args, moteur, &mut sortie, &mut erreurs).await;
/// std::process::exit(i32::from(code.valeur()));
/// # }
/// ```
pub async fn executer_services<M: MoteurServices, S: Write + ?Sized, E: Write + ?Sized>(
    args: &[String],
    moteur: &M,
    sortie: &mut S,
    erreurs: &mut E,
) -> CodeSortie {
    let (globales, reste) = match separer_globales_j2(args) {
        Ok(resultat) => resultat,
        Err(erreur) => return echec(erreurs, erreur),
    };
    if matches!(
        reste.first().map(String::as_str),
        Some("aide" | "--help" | "-h")
    ) {
        let _ = write!(sortie, "{}", aide_services());
        return CodeSortie::Succes;
    }
    if reste.first().map(String::as_str) != Some("service") {
        return executer(reste, moteur, sortie, erreurs).await;
    }
    if globales.delai_preparation.is_some()
        || globales.delai_decision.is_some()
        || globales.delai_confirmation.is_some()
        || globales.delai_verrou.is_some()
        || globales.parallelisme.is_some()
        || globales.metriques_fichier.is_some()
    {
        return echec(
            erreurs,
            usage(
                "les options globales J2 (--delai-*, --parallelisme, --metriques-fichier) ne sont pas prises en charge par les commandes service",
            ),
        );
    }
    let commande = match analyser_arguments_services(reste) {
        Ok(commande) => commande,
        Err(erreur) => return echec(erreurs, erreur),
    };
    match commande {
        CommandeService::Lister => match moteur.lister_services().await {
            Err(erreur) => echec_service(erreurs, erreur),
            Ok(mut liste) => {
                liste.points.sort_by(|a, b| a.point.cmp(&b.point));
                for mut point in liste.points {
                    point.instances.sort();
                    let _ = writeln!(sortie, "point {}", point.point);
                    for cle in point.instances {
                        let _ = writeln!(sortie, "  {cle}");
                    }
                }
                liste.paquets.sort_by(|a, b| a.nom.cmp(&b.nom));
                for paquet in liste.paquets {
                    match paquet.erreur {
                        Some(raison) => {
                            let _ = writeln!(sortie, "paquet {} : erreur : {raison}", paquet.nom);
                        }
                        None => {
                            let _ = writeln!(sortie, "paquet {} : ok", paquet.nom);
                        }
                    }
                }
                CodeSortie::Succes
            }
        },
        CommandeService::VerifierSynchro { point, cle } => match moteur
            .verifier_synchro_service(&point, &cle)
            .await
        {
            Err(erreur) => echec_service(erreurs, erreur),
            Ok(nos_services::redeploiement::EtatSynchroService::Synchronise) => {
                let _ = writeln!(sortie, "synchronise");
                CodeSortie::Succes
            }
            Ok(nos_services::redeploiement::EtatSynchroService::NonSynchronise { mut ecarts }) => {
                ecarts.sort_by(|a, b| {
                    a.equipement
                        .cmp(&b.equipement)
                        .then_with(|| a.chemin.to_string().cmp(&b.chemin.to_string()))
                });
                let _ = writeln!(sortie, "ecart");
                for ecart in ecarts {
                    let attendu = echapper_controles(ecart.attendu.as_deref().unwrap_or("absent"));
                    let trouve = echapper_controles(ecart.trouve.as_deref().unwrap_or("absent"));
                    let _ = writeln!(
                        sortie,
                        "{}  {}  attendu {}  trouvé {}",
                        ecart.equipement, ecart.chemin, attendu, trouve
                    );
                }
                CodeSortie::Ecart
            }
        },
        CommandeService::Modifications {
            point,
            cle,
            inverse,
            format,
        } => match moteur
            .modifications_service(&point, &cle, inverse, format)
            .await
        {
            Ok(texte) => {
                let _ = write!(sortie, "{texte}");
                CodeSortie::Succes
            }
            Err(erreur) => echec_service(erreurs, erreur),
        },
        commande => {
            let options = match &commande {
                CommandeService::Creer {
                    plan,
                    format,
                    meta_donnees,
                    empreinte,
                    message,
                    auteur,
                    ..
                }
                | CommandeService::Modifier {
                    plan,
                    format,
                    meta_donnees,
                    empreinte,
                    message,
                    auteur,
                    ..
                }
                | CommandeService::Supprimer {
                    plan,
                    format,
                    meta_donnees,
                    empreinte,
                    message,
                    auteur,
                    ..
                } => OptionsExecutionService {
                    plan: *plan,
                    format: *format,
                    meta_donnees: *meta_donnees,
                    empreinte: *empreinte,
                    message: message.clone(),
                    auteur: auteur.clone(),
                    cle_affichee: match &commande {
                        CommandeService::Modifier { cle, .. }
                        | CommandeService::Supprimer { cle, .. } => Some(cle.clone()),
                        _ => None,
                    },
                },
                CommandeService::Redeployer {
                    plan,
                    format,
                    meta_donnees,
                    message,
                    auteur,
                    cle,
                    ..
                } => OptionsExecutionService {
                    plan: *plan,
                    format: *format,
                    meta_donnees: *meta_donnees,
                    empreinte: None,
                    message: message.clone(),
                    auteur: auteur.clone(),
                    cle_affichee: Some(cle.clone()),
                },
                _ => return echec(erreurs, usage("commande service invalide")),
            };
            let demande = match commande {
                CommandeService::Creer { point, fichier, .. } => {
                    let donnees_xml = match lire_fichier_service(&fichier) {
                        Ok(contenu) => contenu,
                        Err(erreur) => return echec(erreurs, erreur),
                    };
                    DemandeService::Creer { point, donnees_xml }
                }
                CommandeService::Modifier {
                    point,
                    cle,
                    fichier,
                    ..
                } => {
                    let donnees_xml = match lire_fichier_service(&fichier) {
                        Ok(contenu) => contenu,
                        Err(erreur) => return echec(erreurs, erreur),
                    };
                    DemandeService::Modifier {
                        point,
                        cle,
                        donnees_xml,
                    }
                }
                CommandeService::Supprimer { point, cle, .. } => {
                    DemandeService::Supprimer { point, cle }
                }
                CommandeService::Redeployer { point, cle, .. } => {
                    DemandeService::Redeployer { point, cle }
                }
                _ => return echec(erreurs, usage("commande service invalide")),
            };
            let projet = match moteur
                .calculer_service(&demande, options.format, options.meta_donnees)
                .await
            {
                Ok(projet) => projet,
                Err(erreur) => return echec_service(erreurs, erreur),
            };
            if projet.vide && !projet.memoire_modifiee {
                let _ = writeln!(sortie, "aucun changement : rien n'a été envoyé");
                return CodeSortie::Succes;
            }
            if let Err(source) = sortie.write_all(projet.texte.as_bytes()) {
                return echec(erreurs, erreur_ecriture_sortie(source));
            }
            if options.plan {
                return CodeSortie::Succes;
            }
            let auteur = options.auteur.unwrap_or_else(|| moteur.auteur_par_defaut());
            let rapport = match moteur
                .appliquer_service(
                    &demande,
                    options.empreinte.or(projet.empreinte),
                    options.message.as_deref().unwrap_or(""),
                    &auteur,
                )
                .await
            {
                Ok(rapport) => rapport,
                Err(erreur) => return echec_service(erreurs, erreur),
            };
            let point = match &demande {
                DemandeService::Creer { point, .. }
                | DemandeService::Modifier { point, .. }
                | DemandeService::Supprimer { point, .. }
                | DemandeService::Redeployer { point, .. } => point,
            };
            let cle = options.cle_affichee.or_else(|| match &demande {
                DemandeService::Modifier { cle, .. }
                | DemandeService::Supprimer { cle, .. }
                | DemandeService::Redeployer { cle, .. } => Some(cle.clone()),
                DemandeService::Creer { .. } => None,
            });
            let version = rapport
                .version
                .map(|v| format!("version {v}"))
                .unwrap_or_else(|| "aucune version".to_owned());
            let cle_texte = cle.map(|c| format!(" {c}")).unwrap_or_default();
            let _ = writeln!(
                sortie,
                "appliqué : service {point}{cle_texte} ({version} ; {} équipement(s))",
                rapport.equipements.len()
            );
            let mut equipements = rapport.equipements;
            equipements.sort();
            for equipement in equipements {
                let _ = writeln!(sortie, "{equipement} : appliqué");
            }
            CodeSortie::Succes
        }
    }
}

// ---------------------------------------------------------------------------------------------
// J4 (WP402) : commandes `utilisateur ...`. Mêmes règles que J3 : enum séparée, supertrait de
// `MoteurServices`, branchement par `est_commande_utilisateur`. Les corps sont écrits par WP425.
// ---------------------------------------------------------------------------------------------

/// D'où vient le mot de passe d'une commande `utilisateur`. **Jamais en argument** : un argument se
/// voit dans la liste des processus (`BRIEF-SEC-5`).
///
/// ```
/// use nos_north::commandes::SourceMotDePasse;
///
/// assert_eq!(SourceMotDePasse::Stdin, SourceMotDePasse::Stdin);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceMotDePasse {
    /// `--mot-de-passe-stdin` : première ligne de l'entrée standard (sans la fin de ligne).
    Stdin,
    /// `--mot-de-passe-fichier <f>` : première ligne du fichier (droits `0600` exigés).
    Fichier(PathBuf),
}

/// Une commande `utilisateur ...`. Ne contient aucun mot de passe : seulement sa source.
///
/// ```
/// use nos_north::commandes::CommandeUtilisateur;
///
/// assert_eq!(CommandeUtilisateur::Lister, CommandeUtilisateur::Lister);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandeUtilisateur {
    /// `utilisateur lister` : un nom par ligne, triés.
    Lister,
    /// `utilisateur ajouter <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <f>)`.
    Ajouter {
        /// Nom du nouvel utilisateur.
        nom: String,
        /// Source du mot de passe.
        source: SourceMotDePasse,
    },
    /// `utilisateur supprimer <nom>`.
    Supprimer {
        /// Nom à supprimer.
        nom: String,
    },
    /// `utilisateur mot-de-passe <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <f>)`.
    MotDePasse {
        /// Nom de l'utilisateur.
        nom: String,
        /// Source du nouveau mot de passe.
        source: SourceMotDePasse,
    },
    /// `utilisateur ajouter-cle <nom> --fichier <f>` : le fichier contient une ligne
    /// `authorized_keys` (clé **publique**).
    AjouterCle {
        /// Nom de l'utilisateur.
        nom: String,
        /// Fichier de la clé publique.
        fichier: PathBuf,
    },
    /// `utilisateur supprimer-cle <nom> --empreinte <SHA256:...>`.
    SupprimerCle {
        /// Nom de l'utilisateur.
        nom: String,
        /// Empreinte de la clé à retirer (comme `ssh-keygen -l`).
        empreinte: String,
    },
    /// `utilisateur lister-cles <nom>` : une empreinte par ligne, triées.
    ListerCles {
        /// Nom de l'utilisateur.
        nom: String,
    },
}

/// Ce que les commandes `utilisateur ...` demandent en plus de [`MoteurServices`] (supertrait : tout
/// moteur de J3 reste un moteur de J3). Mêmes règles que `Moteur` : futures `Send`, aucun secret dans
/// les erreurs, erreurs rangées dans `ErreurNord` (`UtilisateurInconnu`, `UtilisateurExistant`,
/// `NomUtilisateurInvalide`, `Io`). Le moteur invalide le cache de l'authentificateur après chaque
/// changement.
///
/// ```no_run
/// use nos_north::commandes::MoteurUtilisateurs;
///
/// # async fn exemple<M: MoteurUtilisateurs>(m: &M) -> Result<(), nos_north::erreurs::ErreurNord> {
/// for nom in m.lister_utilisateurs().await? {
///     println!("{nom}");
/// }
/// # Ok(()) }
/// ```
pub trait MoteurUtilisateurs: MoteurServices {
    /// Noms des utilisateurs, triés.
    fn lister_utilisateurs(&self) -> impl Future<Output = Result<Vec<String>, ErreurNord>> + Send;

    /// Crée un utilisateur (`BaseUtilisateurs::creer`).
    fn ajouter_utilisateur(
        &self,
        nom: &str,
        mot_de_passe: &str,
    ) -> impl Future<Output = Result<(), ErreurNord>> + Send;

    /// Supprime un utilisateur (`BaseUtilisateurs::supprimer`).
    fn supprimer_utilisateur(
        &self,
        nom: &str,
    ) -> impl Future<Output = Result<(), ErreurNord>> + Send;

    /// Change le mot de passe (`BaseUtilisateurs::changer_mot_de_passe`).
    fn changer_mot_de_passe_utilisateur(
        &self,
        nom: &str,
        mot_de_passe: &str,
    ) -> impl Future<Output = Result<(), ErreurNord>> + Send;

    /// Ajoute une clé publique (`BaseUtilisateurs::ajouter_cle_publique`) ; `cle_openssh` est la
    /// ligne lue dans le fichier.
    fn ajouter_cle_utilisateur(
        &self,
        nom: &str,
        cle_openssh: &str,
    ) -> impl Future<Output = Result<(), ErreurNord>> + Send;

    /// Retire une clé publique par son empreinte (`BaseUtilisateurs::supprimer_cle_publique`).
    fn supprimer_cle_utilisateur(
        &self,
        nom: &str,
        empreinte: &str,
    ) -> impl Future<Output = Result<(), ErreurNord>> + Send;

    /// Empreintes des clés publiques de l'utilisateur, triées (`BaseUtilisateurs::cles_publiques`).
    fn lister_cles_utilisateur(
        &self,
        nom: &str,
    ) -> impl Future<Output = Result<Vec<String>, ErreurNord>> + Send;
}

/// `true` si, après les options globales de J2, la première commande est `utilisateur`, **ou** `aide`,
/// `--help`, `-h` (l'aide de J4 est un sur-ensemble de celle de J3 : [`aide_utilisateurs`]). Vrai →
/// [`executer_utilisateurs`], le reste → `executer_services`. Fonction écrite.
///
/// ```
/// use nos_north::commandes::est_commande_utilisateur;
///
/// let args: Vec<String> = ["utilisateur", "lister"].map(String::from).to_vec();
/// assert!(est_commande_utilisateur(&args));
/// ```
pub fn est_commande_utilisateur(args: &[String]) -> bool {
    match separer_globales_j2(args) {
        Ok((_, reste)) => matches!(
            reste.first().map(String::as_str),
            Some("utilisateur" | "aide" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// Texte de l'aide de J4 : celui de [`aide_services`] suivi des lignes de grammaire `utilisateur ...`.
/// Fonction écrite.
///
/// ```
/// assert!(nos_north::commandes::aide_utilisateurs().contains("utilisateur ajouter"));
/// ```
pub fn aide_utilisateurs() -> String {
    format!(
        "{}Commandes J4 :\n{}\n",
        aide_services(),
        [
            "nos-server [globales] utilisateur lister",
            "nos-server [globales] utilisateur ajouter <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <fichier>)",
            "nos-server [globales] utilisateur supprimer <nom>",
            "nos-server [globales] utilisateur mot-de-passe <nom> (--mot-de-passe-stdin | --mot-de-passe-fichier <fichier>)",
            "nos-server [globales] utilisateur ajouter-cle <nom> --fichier <cle-publique>",
            "nos-server [globales] utilisateur supprimer-cle <nom> --empreinte <SHA256:...>",
            "nos-server [globales] utilisateur lister-cles <nom>",
        ]
        .join("\n")
    )
}

/// Analyse une ligne `utilisateur ...` **sans** les options globales. Fonction pure. Règles : celles de
/// J1 (valeur d'option = argument suivant, option inconnue nommée sans sa valeur, option répétée,
/// valeur manquante, argument en trop) ; exactement une source de mot de passe pour `ajouter` et
/// `mot-de-passe`, aucune pour `lister`, `supprimer` et les commandes de clés ; `--fichier` pour
/// `ajouter-cle`, `--empreinte` pour `supprimer-cle`. La validité du nom est vérifiée à l'exécution
/// (`valider_nom`). Corps : WP425.
///
/// # Erreurs
///
/// `ErreurNord::Usage`. Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commandes::{analyser_arguments_utilisateurs, CommandeUtilisateur};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["utilisateur", "lister"].map(String::from).to_vec();
/// assert_eq!(analyser_arguments_utilisateurs(&args)?, CommandeUtilisateur::Lister);
/// # Ok(()) }
/// ```
pub fn analyser_arguments_utilisateurs(args: &[String]) -> Result<CommandeUtilisateur, ErreurNord> {
    let Some(sous) = args.get(1).map(String::as_str) else {
        return Err(usage_utilisateur("utilisateur attend une sous-commande"));
    };
    let nom = args.get(2).cloned();
    match sous {
        "lister" if args.len() == 2 => Ok(CommandeUtilisateur::Lister),
        "supprimer" if args.len() == 3 => Ok(CommandeUtilisateur::Supprimer {
            nom: nom.unwrap_or_default(),
        }),
        "ajouter" | "mot-de-passe" if args.len() >= 3 => {
            let nom = nom.unwrap_or_default();
            let mut source = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--mot-de-passe-stdin" => {
                        if source.is_some() {
                            return Err(usage_utilisateur(
                                "une seule source de mot de passe est permise",
                            ));
                        }
                        source = Some(SourceMotDePasse::Stdin);
                        i += 1;
                    }
                    "--mot-de-passe-fichier" => {
                        if source.is_some() {
                            return Err(usage_utilisateur(
                                "une seule source de mot de passe est permise",
                            ));
                        }
                        let Some(v) = args.get(i + 1) else {
                            return Err(usage_utilisateur(
                                "--mot-de-passe-fichier attend un fichier",
                            ));
                        };
                        if v.starts_with('-') {
                            return Err(usage_utilisateur(
                                "--mot-de-passe-fichier attend un fichier",
                            ));
                        }
                        source = Some(SourceMotDePasse::Fichier(PathBuf::from(v)));
                        i += 2;
                    }
                    opt => return Err(usage_option_utilisateur(opt)),
                }
            }
            let source = source
                .ok_or_else(|| usage_utilisateur("une source de mot de passe est requise"))?;
            if sous == "ajouter" {
                Ok(CommandeUtilisateur::Ajouter { nom, source })
            } else {
                Ok(CommandeUtilisateur::MotDePasse { nom, source })
            }
        }
        "ajouter-cle" if args.len() == 5 && args[3] == "--fichier" => {
            Ok(CommandeUtilisateur::AjouterCle {
                nom: nom.unwrap_or_default(),
                fichier: PathBuf::from(&args[4]),
            })
        }
        "ajouter-cle" if args.len() >= 4 => {
            if args.get(3).is_some_and(|v| v != "--fichier") {
                Err(usage_option_utilisateur(&args[3]))
            } else {
                Err(usage_utilisateur("--fichier attend un chemin"))
            }
        }
        "supprimer-cle" if args.len() == 5 && args[3] == "--empreinte" => {
            Ok(CommandeUtilisateur::SupprimerCle {
                nom: nom.unwrap_or_default(),
                empreinte: args[4].clone(),
            })
        }
        "supprimer-cle" if args.len() >= 4 => {
            if args.get(3).is_some_and(|v| v != "--empreinte") {
                Err(usage_option_utilisateur(&args[3]))
            } else {
                Err(usage_utilisateur("--empreinte attend une valeur"))
            }
        }
        "lister-cles" if args.len() == 3 => Ok(CommandeUtilisateur::ListerCles {
            nom: nom.unwrap_or_default(),
        }),
        "lister" | "supprimer" | "ajouter" | "mot-de-passe" | "ajouter-cle" | "supprimer-cle"
        | "lister-cles" => Err(usage_utilisateur("nombre d'arguments invalide")),
        _ => Err(usage_utilisateur("sous-commande utilisateur inconnue")),
    }
}

fn usage_utilisateur(message: &str) -> ErreurNord {
    ErreurNord::Usage {
        message: message.to_owned(),
    }
}
fn usage_option_utilisateur(option: &str) -> ErreurNord {
    ErreurNord::Usage {
        message: format!("option inconnue : {}", nom_option(option)),
    }
}

/// Exécute les commandes J4 de gestion des comptes sans exposer leurs secrets.
pub async fn executer_utilisateurs<
    M: MoteurUtilisateurs,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    moteur: &M,
    entree: &mut I,
    sortie: &mut S,
    erreurs: &mut E,
) -> CodeSortie {
    let commande_args = match separer_globales_j2(args) {
        Ok((_, r)) => r,
        Err(e) => {
            ecrire_erreur_utilisateur(erreurs, &e);
            return e.code_sortie();
        }
    };
    if matches!(
        commande_args.first().map(String::as_str),
        Some("aide" | "--help" | "-h")
    ) {
        let _ = sortie.write_all(aide_utilisateurs().as_bytes());
        return CodeSortie::Succes;
    }
    if commande_args.first().is_none_or(|s| s != "utilisateur") {
        return executer_services(args, moteur, sortie, erreurs).await;
    }
    let commande = match analyser_arguments_utilisateurs(commande_args) {
        Ok(c) => c,
        Err(e) => {
            ecrire_erreur_utilisateur(erreurs, &e);
            return e.code_sortie();
        }
    };
    let resultat: Result<String, ErreurNord> = async {
        match commande {
            CommandeUtilisateur::Lister => {
                let noms = moteur.lister_utilisateurs().await?;
                Ok(if noms.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", noms.join("\n"))
                })
            }
            CommandeUtilisateur::Ajouter { nom, source } => {
                let mdp = lire_mot_de_passe(source, entree)?;
                moteur.ajouter_utilisateur(&nom, &mdp).await?;
                Ok(format!("{nom} : ajouté\n"))
            }
            CommandeUtilisateur::Supprimer { nom } => {
                moteur.supprimer_utilisateur(&nom).await?;
                Ok(format!("{nom} : supprimé\n"))
            }
            CommandeUtilisateur::MotDePasse { nom, source } => {
                let mdp = lire_mot_de_passe(source, entree)?;
                moteur.changer_mot_de_passe_utilisateur(&nom, &mdp).await?;
                Ok(format!("{nom} : mot de passe changé\n"))
            }
            CommandeUtilisateur::AjouterCle { nom, fichier } => {
                let cle = lire_fichier_borne(&fichier, 8192, false)?;
                let ligne = premiere_ligne(&cle);
                moteur.ajouter_cle_utilisateur(&nom, ligne).await?;
                Ok(String::new())
            }
            CommandeUtilisateur::SupprimerCle { nom, empreinte } => {
                moteur.supprimer_cle_utilisateur(&nom, &empreinte).await?;
                Ok(String::new())
            }
            CommandeUtilisateur::ListerCles { nom } => {
                let v = moteur.lister_cles_utilisateur(&nom).await?;
                Ok(if v.is_empty() {
                    String::new()
                } else {
                    format!("{}\n", v.join("\n"))
                })
            }
        }
    }
    .await;
    match resultat {
        Ok(texte) => {
            if sortie.write_all(texte.as_bytes()).is_err() {
                return CodeSortie::Usage;
            }
            CodeSortie::Succes
        }
        Err(e) => {
            ecrire_erreur_utilisateur(erreurs, &e);
            e.code_sortie()
        }
    }
}

fn ecrire_erreur_utilisateur<E: Write + ?Sized>(sortie: &mut E, e: &ErreurNord) {
    let _ = writeln!(sortie, "erreur : {e}");
}
fn lire_mot_de_passe<I: Read + ?Sized>(
    source: SourceMotDePasse,
    entree: &mut I,
) -> Result<String, ErreurNord> {
    let mut octets = match source {
        SourceMotDePasse::Stdin => {
            let mut b = Vec::new();
            let mut byte = [0u8; 1];
            while b.len() <= crate::utilisateurs::MOT_DE_PASSE_MAX + 1 {
                match entree.read(&mut byte) {
                    Ok(0) => break,
                    Ok(_) => {
                        if byte[0] == b'\n' {
                            break;
                        }
                        b.push(byte[0]);
                    }
                    Err(e) => {
                        return Err(ErreurNord::Io {
                            chemin: PathBuf::from("entrée standard"),
                            message: e.to_string(),
                        });
                    }
                }
            }
            if b.len() > crate::utilisateurs::MOT_DE_PASSE_MAX {
                return Err(ErreurNord::NomUtilisateurInvalide {
                    raison: "mot de passe de plus de 1 024 octets".to_owned(),
                });
            }
            b
        }
        SourceMotDePasse::Fichier(path) => {
            lire_fichier_borne(&path, crate::utilisateurs::MOT_DE_PASSE_MAX + 2, true)?
        }
    };
    let fin = octets
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(octets.len());
    octets.truncate(fin);
    if octets.last() == Some(&b'\r') {
        octets.pop();
    }
    let texte = String::from_utf8(octets).map_err(|_| ErreurNord::NomUtilisateurInvalide {
        raison: "mot de passe non UTF-8".to_owned(),
    })?;
    crate::utilisateurs::valider_mot_de_passe(&texte)?;
    Ok(texte)
}
fn lire_fichier_borne(path: &Path, max: usize, exiger_prive: bool) -> Result<Vec<u8>, ErreurNord> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(OUVERTURE_NON_BLOQUANTE | OUVERTURE_SANS_LIEN);
    }
    let f = options.open(path).map_err(|e| ErreurNord::Io {
        chemin: path.to_path_buf(),
        message: e.to_string(),
    })?;
    let meta = f.metadata().map_err(|e| ErreurNord::Io {
        chemin: path.to_path_buf(),
        message: e.to_string(),
    })?;
    if !meta.is_file() {
        return Err(ErreurNord::Io {
            chemin: path.to_path_buf(),
            message: "fichier régulier requis".to_owned(),
        });
    }
    #[cfg(unix)]
    if exiger_prive {
        use std::os::unix::fs::PermissionsExt;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(ErreurNord::Io {
                chemin: path.to_path_buf(),
                message: "droits du fichier trop ouverts (0600 requis)".to_owned(),
            });
        }
    }
    if meta.len() > max as u64 {
        return Err(ErreurNord::Io {
            chemin: path.to_path_buf(),
            message: "fichier supérieur à la limite autorisée".to_owned(),
        });
    }
    let mut b = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|e| ErreurNord::Io {
            chemin: path.to_path_buf(),
            message: e.to_string(),
        })?;
    if b.len() > max {
        return Err(ErreurNord::Io {
            chemin: path.to_path_buf(),
            message: "fichier supérieur à la limite autorisée".to_owned(),
        });
    }
    Ok(b)
}
fn premiere_ligne(octets: &[u8]) -> &str {
    let fin = octets
        .iter()
        .position(|b| *b == b'\n')
        .unwrap_or(octets.len());
    let ligne = octets.get(..fin).unwrap_or_default();
    let ligne = ligne.strip_suffix(b"\r").unwrap_or(ligne);
    std::str::from_utf8(ligne).unwrap_or("")
}

// ---------------------------------------------------------------------------------------------
// J6 (WP601) : commandes `paquets ...` et `python etat`. Mêmes règles que J3 et J4 : enum séparée,
// supertrait de `MoteurUtilisateurs`, branchement par `est_commande_paquets`. `nos-north` ne dépend
// pas de `nos-compat` : le moteur n'échange que des résumés en
// texte et en nombres, définis ici ; `nos-server` (WP618) fait l'adaptation.
//
// Sorties exactes : proposition WP601, § 4.
// ---------------------------------------------------------------------------------------------

/// Une commande J6.
///
/// Grammaire exacte : `nos-server [globales] paquets lister`, `paquets recharger [--forcer]`,
/// `python etat [--composants]`. Mêmes règles d'options que J1 (la valeur d'une option est
/// l'argument suivant ; une option inconnue, répétée ou en trop est une erreur d'utilisation, code 2).
///
/// ```
/// use nos_north::commandes::CommandePaquets;
///
/// let c = CommandePaquets::PaquetsRecharger { forcer: true };
/// assert!(matches!(c, CommandePaquets::PaquetsRecharger { forcer: true }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommandePaquets {
    /// `paquets lister` : une ligne par paquet, ses composants dessous (équivalent de
    /// `show packages`, `NSO-PKG-META-08`, `NSO-DEVICE-NEDID-02`).
    PaquetsLister,
    /// `paquets recharger [--forcer]` (équivalent de `packages reload`, `NSO-PKG-CHARGEMENT-03`,
    /// `-04`). `--forcer` passe outre le refus de retrait d'un paquet qui a des instances
    /// (`NSO-PKG-CHARGEMENT-06`).
    PaquetsRecharger {
        /// `--forcer`.
        forcer: bool,
    },
    /// `python etat [--composants]` (équivalent de `show python-vm status`, `NSO-PYAPI-VM-08`).
    PythonEtat {
        /// `--composants` : une ligne par composant sous chaque VM.
        composants: bool,
    },
}

/// Un composant d'un paquet, pour `paquets lister`. Tout en texte : `nos-north` ne connaît pas les
/// types de `nos-compat`.
///
/// ```
/// use nos_north::commandes::ResumeComposant;
///
/// let c = ResumeComposant {
///     nom: "main".to_owned(),
///     genre: "application-python".to_owned(),
///     classe: Some("l3vpn.main.Main".to_owned()),
///     statut: "actif".to_owned(),
/// };
/// assert_eq!(c.statut, "actif");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeComposant {
    /// Nom du composant.
    pub nom: String,
    /// Genre : `application-python`, `ned-netconf`, `upgrade`, `non-supporte`.
    pub genre: String,
    /// Classe Python, ou nom du `ned-id` pour un NED NETCONF ; `None` s'écrit `-`.
    pub classe: Option<String>,
    /// Statut : `actif`, `erreur`, `non-supporte`, `ned-sans-profil`.
    pub statut: String,
}

/// Un paquet, pour `paquets lister`.
///
/// ```
/// use nos_north::commandes::ResumePaquet;
///
/// let p = ResumePaquet {
///     nom: "l3vpn".to_owned(),
///     version: "1.0".to_owned(),
///     actif: true,
///     erreur: None,
///     avertissements: Vec::new(),
///     composants: Vec::new(),
/// };
/// assert!(p.actif);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumePaquet {
    /// Nom du paquet.
    pub nom: String,
    /// Version (`package-version`) ; vide si illisible.
    pub version: String,
    /// `true` : `actif` ; `false` : `erreur`.
    pub actif: bool,
    /// Raison de l'erreur, quand `actif` est faux (jamais de jeton ni de chemin secret).
    pub erreur: Option<String>,
    /// Avertissements, un texte chacun.
    pub avertissements: Vec<String>,
    /// Composants.
    pub composants: Vec<ResumeComposant>,
}

/// Résultat d'un paquet dans `paquets recharger` : une ligne `<nom> : true|false`.
///
/// ```
/// use nos_north::commandes::ResultatRechargementPaquet;
///
/// let r = ResultatRechargementPaquet { nom: "p".to_owned(), ok: false, erreur: Some("x".to_owned()) };
/// assert!(!r.ok);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultatRechargementPaquet {
    /// Nom du paquet.
    pub nom: String,
    /// Vrai : chargé.
    pub ok: bool,
    /// Raison, quand `ok` est faux.
    pub erreur: Option<String>,
}

/// Rapport de `recharger_paquets`.
///
/// ```
/// use nos_north::commandes::RapportPaquets;
///
/// assert_eq!(RapportPaquets::default().ajoutes, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RapportPaquets {
    /// Un résultat par paquet, trié par nom par la commande.
    pub resultats: Vec<ResultatRechargementPaquet>,
    /// Nombre de paquets ajoutés.
    pub ajoutes: u32,
    /// Nombre de paquets retirés.
    pub retires: u32,
    /// Nombre de paquets modifiés.
    pub modifies: u32,
    /// Avertissements (retrait forcé...), un texte chacun.
    pub avertissements: Vec<String>,
}

/// Un composant d'une VM Python, pour `python etat --composants`.
///
/// ```
/// use nos_north::commandes::ResumeComposantVm;
///
/// let c = ResumeComposantVm { paquet: "p".to_owned(), classe: "p.Main".to_owned(), statut: "actif".to_owned() };
/// assert_eq!(c.classe, "p.Main");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeComposantVm {
    /// Paquet.
    pub paquet: String,
    /// Classe Python.
    pub classe: String,
    /// Statut : `actif`, `erreur`, `arrete`.
    pub statut: String,
}

/// Une VM Python, pour `python etat`. **Jamais** le jeton ni l'adresse de la socket (`BRIEF-SEC-5`).
///
/// ```
/// use nos_north::commandes::ResumeVm;
///
/// let v = ResumeVm {
///     nom: "vm1".to_owned(),
///     statut: "prete".to_owned(),
///     relances: 0,
///     paquets: vec!["p".to_owned()],
///     derniere_erreur: None,
///     composants: Vec::new(),
/// };
/// assert_eq!(v.relances, 0);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeVm {
    /// Nom de la VM.
    pub nom: String,
    /// Statut : `demarrage`, `prete`, `arretee`, `en-echec`.
    pub statut: String,
    /// Nombre de relances.
    pub relances: u32,
    /// Paquets de la VM.
    pub paquets: Vec<String>,
    /// `<classe ou type> (<détail>)`, déjà mis en forme, sans trace.
    pub derniere_erreur: Option<String>,
    /// Composants.
    pub composants: Vec<ResumeComposantVm>,
}

/// Ce que les commandes J6 demandent en plus de [`MoteurUtilisateurs`] (supertrait : tout moteur de J4
/// reste un moteur de J4). Mêmes règles que `Moteur` : futures `Send`, aucun secret dans les erreurs,
/// erreurs **toujours** rangées dans `ErreurNord::Paquets { raison }` (le moteur convertit les erreurs
/// de `nos-compat` ; un rechargement refusé est une erreur, pas un rapport). `nos-server` (WP618)
/// l'implémente.
///
/// Un moteur sans démon (processus isolé) répond `paquets recharger` et `python etat` par
/// `ErreurNord::Paquets { raison: "serveur non démarré" }` (question « mode d'exécution » de la
/// proposition WP601).
///
/// ```no_run
/// use nos_north::commandes::MoteurPaquets;
///
/// # async fn exemple<M: MoteurPaquets>(m: &M) -> Result<(), nos_north::erreurs::ErreurNord> {
/// for p in m.lister_paquets().await? {
///     println!("{}", p.nom);
/// }
/// # Ok(()) }
/// ```
pub trait MoteurPaquets: MoteurUtilisateurs {
    /// Les paquets et leurs composants (`Chargeur::etat`). Fonctionne hors ligne (lit le disque).
    fn lister_paquets(&self) -> impl Future<Output = Result<Vec<ResumePaquet>, ErreurNord>> + Send;

    /// Recharge les paquets (`Chargeur::recharger`) ; `forcer` passe outre le refus de retrait d'un
    /// paquet qui a des instances. Un rechargement refusé (schéma modifié, retrait avec instances
    /// sans `forcer`) est une erreur `ErreurNord::Paquets`.
    fn recharger_paquets(
        &self,
        forcer: bool,
    ) -> impl Future<Output = Result<RapportPaquets, ErreurNord>> + Send;

    /// L'état des VM Python (`PontPython::etat_vms`).
    fn etat_vms(&self) -> impl Future<Output = Result<Vec<ResumeVm>, ErreurNord>> + Send;
}

/// `true` si, après les options globales de J2, la première commande est `paquets` ou `python`, **ou**
/// `aide`, `--help`, `-h` (l'aide de J6 est un sur-ensemble de celle de J4 : [`aide_paquets`]). Vrai →
/// [`executer_paquets`], le reste → `executer_utilisateurs`. Fonction écrite.
///
/// ```
/// use nos_north::commandes::est_commande_paquets;
///
/// let args: Vec<String> = ["paquets", "lister"].map(String::from).to_vec();
/// assert!(est_commande_paquets(&args));
/// let autre: Vec<String> = ["equipements"].map(String::from).to_vec();
/// assert!(!est_commande_paquets(&autre));
/// ```
pub fn est_commande_paquets(args: &[String]) -> bool {
    match separer_globales_j2(args) {
        Ok((_, reste)) => matches!(
            reste.first().map(String::as_str),
            Some("paquets" | "python" | "aide" | "--help" | "-h")
        ),
        Err(_) => false,
    }
}

/// Texte de l'aide de J6 : celui de `aide_utilisateurs` suivi des trois lignes de grammaire
/// `paquets ...` et `python ...`, **telles qu'écrites** dans la proposition WP601 (§ 4).
///
/// ```no_run
/// assert!(nos_north::commandes::aide_paquets().contains("paquets recharger"));
/// ```
pub fn aide_paquets() -> String {
    format!(
        "{}Commandes J6 :\n{}\n",
        aide_utilisateurs(),
        [
            "nos-server [globales] paquets lister",
            "nos-server [globales] paquets recharger [--forcer]",
            "nos-server [globales] python etat [--composants]",
        ]
        .join("\n")
    )
}

/// Analyse une ligne `paquets ...` ou `python ...` **sans** les options globales. Fonction pure.
/// Règles : proposition WP601, § 4 (celles de J1).
///
/// # Erreurs
///
/// `ErreurNord::Usage` : sous-commande manquante ou inconnue, option inconnue (nommée sans sa
/// valeur), option répétée, argument en trop. Aucune erreur ne recopie la valeur d'une option.
///
/// ```no_run
/// use nos_north::commandes::{analyser_arguments_paquets, CommandePaquets};
///
/// # fn exemple() -> Result<(), nos_north::erreurs::ErreurNord> {
/// let args: Vec<String> = ["paquets", "recharger", "--forcer"].map(String::from).to_vec();
/// assert_eq!(
///     analyser_arguments_paquets(&args)?,
///     CommandePaquets::PaquetsRecharger { forcer: true }
/// );
/// # Ok(()) }
/// ```
pub fn analyser_arguments_paquets(args: &[String]) -> Result<CommandePaquets, ErreurNord> {
    let Some(commande) = args.first().map(String::as_str) else {
        return Err(usage_paquets("commande manquante (paquets ou python)"));
    };
    match (commande, args.get(1).map(String::as_str)) {
        ("paquets", Some("lister")) if args.len() == 2 => Ok(CommandePaquets::PaquetsLister),
        ("paquets", Some("lister")) => match args.get(2) {
            Some(option) if option.starts_with('-') => {
                Err(option_inconnue_paquets("paquets lister", option))
            }
            _ => Err(usage_paquets(
                "argument inattendu pour la commande paquets lister",
            )),
        },
        ("paquets", Some("recharger")) => {
            let mut forcer = false;
            for option in args.iter().skip(2) {
                if option == "--forcer" {
                    if forcer {
                        return Err(usage_paquets("l'option --forcer est donnée deux fois"));
                    }
                    forcer = true;
                } else {
                    return Err(option_inconnue_paquets("paquets recharger", option));
                }
            }
            Ok(CommandePaquets::PaquetsRecharger { forcer })
        }
        ("python", Some("etat")) => {
            let mut composants = false;
            for option in args.iter().skip(2) {
                if option == "--composants" {
                    if composants {
                        return Err(usage_paquets("l'option --composants est donnée deux fois"));
                    }
                    composants = true;
                } else {
                    return Err(option_inconnue_paquets("python etat", option));
                }
            }
            Ok(CommandePaquets::PythonEtat { composants })
        }
        ("paquets", None) => Err(usage_paquets("paquets attend une sous-commande")),
        ("python", None) => Err(usage_paquets("python attend une sous-commande")),
        ("paquets", Some(sous)) => Err(usage_paquets(&format!(
            "sous-commande inconnue « {sous} » pour paquets"
        ))),
        ("python", Some(sous)) => Err(usage_paquets(&format!(
            "sous-commande inconnue « {sous} » pour python"
        ))),
        (autre, _) => Err(usage_paquets(&format!("commande inconnue « {autre} »"))),
    }
}

fn usage_paquets(message: &str) -> ErreurNord {
    ErreurNord::Usage {
        message: message.to_owned(),
    }
}

fn option_inconnue_paquets(commande: &str, option: &str) -> ErreurNord {
    ErreurNord::Usage {
        message: format!(
            "option inconnue « {} » pour la commande {commande}",
            nom_option(option)
        ),
    }
}

/// Longueur maximale (en caractères) d'un texte venu d'un paquet ou d'une VM dans une sortie J6
/// (nom, classe, raison d'erreur, avertissement, détail de la dernière erreur) : 200.
pub const LONGUEUR_TEXTE_SORTIE_MAX: usize = 200;

/// Exécute les commandes J6 ; toute autre commande est passée à `executer_utilisateurs`. Sorties
/// exactes et codes : proposition WP601, § 4 et § 8. Les résultats vont sur la sortie standard ; les
/// erreurs et avertissements sur la sortie d'erreur, préfixés `erreur : ` ou `avertissement : `.
///
/// **Textes venus d'un paquet ou d'une VM** : chaque texte écrit (nom, version, classe, raison,
/// avertissement, détail) est **assaini à l'affichage**, quelle que soit sa provenance : tout caractère
/// de contrôle (dont saut de ligne et échappement) est remplacé par une espace, et le texte est tronqué
/// à [`LONGUEUR_TEXTE_SORTIE_MAX`] caractères, `…` en fin s'il est coupé. Une ligne de sortie reste donc
/// une ligne : un paquet ne peut ni fabriquer une fausse ligne `composant ...`, ni injecter des séquences
/// de contrôle du terminal. Les **raisons** sont aussi bornées côté moteur (même règle) : c'est une
/// double garde.
///
/// ```no_run
/// use nos_north::commandes::{executer_paquets, MoteurPaquets};
///
/// # async fn exemple<M: MoteurPaquets>(moteur: &M) {
/// let args: Vec<String> = ["paquets", "lister"].map(String::from).to_vec();
/// let (mut entree, mut sortie, mut erreurs) = (std::io::stdin(), std::io::stdout(), std::io::stderr());
/// let code = executer_paquets(&args, moteur, &mut entree, &mut sortie, &mut erreurs).await;
/// std::process::exit(i32::from(code.valeur()));
/// # }
/// ```
pub async fn executer_paquets<
    M: MoteurPaquets,
    I: Read + ?Sized,
    S: Write + ?Sized,
    E: Write + ?Sized,
>(
    args: &[String],
    moteur: &M,
    entree: &mut I,
    sortie: &mut S,
    erreurs: &mut E,
) -> CodeSortie {
    let commande_args = match separer_globales_j2(args) {
        Ok((_, reste)) => reste,
        Err(e) => {
            ecrire_erreur_utilisateur(erreurs, &e);
            return e.code_sortie();
        }
    };
    if matches!(
        commande_args.first().map(String::as_str),
        Some("aide" | "--help" | "-h")
    ) {
        let _ = sortie.write_all(aide_paquets().as_bytes());
        return CodeSortie::Succes;
    }
    if !matches!(
        commande_args.first().map(String::as_str),
        Some("paquets" | "python")
    ) {
        return executer_utilisateurs(args, moteur, entree, sortie, erreurs).await;
    }
    let commande = match analyser_arguments_paquets(commande_args) {
        Ok(commande) => commande,
        Err(e) => {
            ecrire_erreur_utilisateur(erreurs, &e);
            return e.code_sortie();
        }
    };
    let mut code_final = CodeSortie::Succes;
    let resultat: Result<String, ErreurNord> = async {
        match commande {
            CommandePaquets::PaquetsLister => {
                let mut paquets = moteur.lister_paquets().await?;
                paquets.sort_by(|a, b| a.nom.cmp(&b.nom));
                Ok(formater_liste_paquets(&paquets))
            }
            CommandePaquets::PaquetsRecharger { forcer } => {
                let rapport = moteur.recharger_paquets(forcer).await?;
                if rapport.resultats.iter().any(|resultat| !resultat.ok) {
                    code_final = CodeSortie::Paquets;
                }
                Ok(formater_rapport_rechargement(rapport, erreurs))
            }
            CommandePaquets::PythonEtat { composants } => {
                let mut vms = moteur.etat_vms().await?;
                vms.sort_by(|a, b| a.nom.cmp(&b.nom));
                Ok(formater_etat_vms(&vms, composants))
            }
        }
    }
    .await;
    match resultat {
        Ok(texte) => {
            if sortie.write_all(texte.as_bytes()).is_err() {
                return CodeSortie::Usage;
            }
            code_final
        }
        Err(e) => {
            ecrire_erreur_utilisateur(erreurs, &e);
            e.code_sortie()
        }
    }
}

fn assainir_texte_j6(texte: &str) -> String {
    let mut nettoye = String::new();
    let mut coupe = false;
    for (nombre, caractere) in texte.chars().enumerate() {
        if nombre == LONGUEUR_TEXTE_SORTIE_MAX {
            coupe = true;
            break;
        }
        nettoye.push(if caractere.is_control() {
            ' '
        } else {
            caractere
        });
    }
    if coupe {
        nettoye.push('…');
    }
    nettoye
}

fn formater_liste_paquets(paquets: &[ResumePaquet]) -> String {
    let mut lignes = Vec::new();
    for paquet in paquets {
        let nom = assainir_texte_j6(&paquet.nom);
        let version = assainir_texte_j6(&paquet.version);
        lignes.push(format!(
            "{nom}  {version}  {}",
            if paquet.actif { "actif" } else { "erreur" }
        ));
        for composant in &paquet.composants {
            let classe = composant
                .classe
                .as_deref()
                .map(assainir_texte_j6)
                .unwrap_or_else(|| "-".to_owned());
            lignes.push(format!(
                "  composant {}  {}  {}  {}",
                assainir_texte_j6(&composant.nom),
                assainir_texte_j6(&composant.genre),
                classe,
                assainir_texte_j6(&composant.statut)
            ));
        }
        if let Some(erreur) = &paquet.erreur {
            lignes.push(format!("  erreur : {}", assainir_texte_j6(erreur)));
        }
        for avertissement in &paquet.avertissements {
            lignes.push(format!(
                "  avertissement : {}",
                assainir_texte_j6(avertissement)
            ));
        }
    }
    if lignes.is_empty() {
        String::new()
    } else {
        format!("{}\n", lignes.join("\n"))
    }
}

fn formater_rapport_rechargement<E: Write + ?Sized>(
    mut rapport: RapportPaquets,
    erreurs: &mut E,
) -> String {
    rapport.resultats.sort_by(|a, b| a.nom.cmp(&b.nom));
    let mut lignes = Vec::new();
    for resultat in rapport.resultats {
        lignes.push(format!(
            "{} : {}",
            assainir_texte_j6(&resultat.nom),
            resultat.ok
        ));
        if !resultat.ok
            && let Some(raison) = resultat.erreur
        {
            lignes.push(format!("  erreur : {}", assainir_texte_j6(&raison)));
        }
    }
    lignes.push(format!(
        "rechargement : {} ajouté(s), {} retiré(s), {} modifié(s)",
        rapport.ajoutes, rapport.retires, rapport.modifies
    ));
    for avertissement in rapport.avertissements {
        let _ = writeln!(
            erreurs,
            "avertissement : {}",
            assainir_texte_j6(&avertissement)
        );
    }
    format!("{}\n", lignes.join("\n"))
}

fn formater_etat_vms(vms: &[ResumeVm], inclure_composants: bool) -> String {
    let mut lignes = Vec::new();
    for vm in vms {
        let paquets = vm
            .paquets
            .iter()
            .map(|paquet| assainir_texte_j6(paquet))
            .collect::<Vec<_>>()
            .join(",");
        lignes.push(format!(
            "{}  {}  relances {}  paquets {}",
            assainir_texte_j6(&vm.nom),
            assainir_texte_j6(&vm.statut),
            vm.relances,
            paquets
        ));
        if let Some(erreur) = &vm.derniere_erreur {
            lignes.push(format!("  derniere erreur : {}", assainir_texte_j6(erreur)));
        }
        if inclure_composants {
            for composant in &vm.composants {
                lignes.push(format!(
                    "  composant {}/{}  {}",
                    assainir_texte_j6(&composant.paquet),
                    assainir_texte_j6(&composant.classe),
                    assainir_texte_j6(&composant.statut)
                ));
            }
        }
    }
    if lignes.is_empty() {
        String::new()
    } else {
        format!("{}\n", lignes.join("\n"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_data::chemin::CheminDonnees;
    use nos_data::diff::Difference;
    use nos_store::erreurs::ErreurStockage;
    use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
    use nos_txn::erreurs::{EffetSurEquipement, ErreurTxn};
    use nos_txn::plan::EmpreintePlan;
    use nos_txn::suivi::{EtatTransaction, IdTransaction, TransactionInachevee};

    fn a(args: &[&str]) -> Vec<String> {
        args.iter().map(|s| (*s).to_owned()).collect()
    }

    fn assert_usage(res: Result<Commande, ErreurNord>, attendu: &str) {
        match res {
            Err(ErreurNord::Usage { message }) => {
                assert!(
                    message.contains(attendu),
                    "attendu « {attendu} » dans « {message} »"
                );
            }
            other => panic!("attendu ErreurNord::Usage contenant « {attendu} », obtenu {other:?}"),
        }
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_formater_horodatage() {
        assert_eq!(
            formater_horodatage(Horodatage(1_700_000_000_000)),
            "2023-11-14T22:13:20Z"
        );
        assert_eq!(formater_horodatage(Horodatage(0)), "1970-01-01T00:00:00Z");
        assert_eq!(
            formater_horodatage(Horodatage(1_700_000_000_999)),
            "2023-11-14T22:13:20Z"
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_est_commit_marqueur() {
        assert!(est_commit_marqueur(
            "transaction 0000000000000002 : échec (effet modifie)"
        ));
        assert!(est_commit_marqueur(
            "transaction 0000000000000002 : début (équipement r1, empreinte 0000000000000000000000000000000000000000000000000000000000000000)"
        ));
        assert!(est_commit_marqueur(
            "transaction 0000000000000002 : clôture (sync-from r1)"
        ));
        assert!(!est_commit_marqueur(
            "creer lo1\n\ntransaction 0000000000000003"
        ));
        assert!(!est_commit_marqueur("sync-from r1 : 14 créé(s)"));
        assert!(!est_commit_marqueur("autre message quelconque"));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_ligne_historique() {
        let id_r1 = IdEquipement::nouveau("r1").expect("id valide");
        let resume_simple = ResumeCommit {
            numero: NumeroCommit(14),
            auteur: "alice".to_owned(),
            horodatage: Horodatage(1_700_000_000_000),
            message: "message court".to_owned(),
            equipements: vec![id_r1.clone()],
        };
        assert_eq!(
            ligne_historique(&resume_simple),
            "14  2023-11-14T22:13:20Z  alice  r1  message court"
        );

        let resume_multiligne_sans_succes = ResumeCommit {
            numero: NumeroCommit(15),
            auteur: "bob".to_owned(),
            horodatage: Horodatage(1_700_000_000_000),
            message: "ligne 1\nligne 2\nligne 3".to_owned(),
            equipements: vec![],
        };
        assert_eq!(
            ligne_historique(&resume_multiligne_sans_succes),
            "15  2023-11-14T22:13:20Z  bob  -  ligne 1 (+2 ligne(s))"
        );

        let resume_multiligne_succes = ResumeCommit {
            numero: NumeroCommit(16),
            auteur: "alice".to_owned(),
            horodatage: Horodatage(1_700_000_000_000),
            message: "creer lo1\n\ntransaction 0000000067a1c2d3".to_owned(),
            equipements: vec![id_r1],
        };
        assert_eq!(
            ligne_historique(&resume_multiligne_succes),
            "16  2023-11-14T22:13:20Z  alice  r1  creer lo1 [transaction 0000000067a1c2d3]"
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn test_ligne_transaction() {
        let t = TransactionInachevee {
            id: IdTransaction::depuis_valeur(0x67a1c2d3),
            equipement: IdEquipement::nouveau("r1").expect("id valide"),
            empreinte: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("empreinte"),
            commit: NumeroCommit(12),
            auteur: "alice".to_owned(),
            horodatage: Horodatage(1_700_000_000_000),
            etat: EtatTransaction::EchecIncertain,
        };
        assert_eq!(
            ligne_transaction(&t),
            "0000000067a1c2d3  commit 12  effet incertain  alice  2023-11-14T22:13:20Z"
        );
    }

    // exigence: NSO-DEVICE-COMPARE-02
    #[test]
    fn test_texte_erreur_diff_et_equipement() {
        let id = IdEquipement::nouveau("r1").expect("id valide");
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );

        // HorsSynchro et VerificationEchouee avec diff
        let err_hs = ErreurNord::Transaction(Box::new(ErreurTxn::HorsSynchro {
            equipement: id.clone(),
            difference: Difference::vide(Arc::clone(&ctx)),
        }));
        let txt_hs = texte_erreur(&err_hs, &[]);
        assert!(txt_hs.contains("hors synchro"));
        assert!(txt_hs.contains("diffère de la copie"));

        let err_verif = ErreurNord::Transaction(Box::new(ErreurTxn::VerificationEchouee {
            equipement: id.clone(),
            difference: Difference::vide(Arc::clone(&ctx)),
        }));
        let txt_verif = texte_erreur(&err_verif, &[]);
        assert!(txt_verif.contains("vérification échouée"));
        assert!(txt_verif.contains("la relecture diffère de la config voulue"));

        // EchecEquipement avec étape
        let conn_err = Box::new(nos_connect::erreurs::ErreurConnexion::Reseau {
            hote: "127.0.0.1:830".to_owned(),
            message: "délai dépassé".to_owned(),
        });
        let err_eq = ErreurNord::Transaction(Box::new(ErreurTxn::EchecEquipement {
            equipement: id,
            etape: "commit".to_owned(),
            effet: EffetSurEquipement::Incertain,
            source: conn_err,
        }));
        let txt_eq = texte_erreur(&err_eq, &[]);
        assert!(txt_eq.contains("commit"));
        assert!(txt_eq.contains("check-sync"));
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[test]
    fn test_texte_erreur_transaction_inachevee() {
        let id = IdEquipement::nouveau("r1").expect("id valide");
        let id_tx = IdTransaction::depuis_valeur(0x67a1c2d3);
        let err = ErreurNord::Transaction(Box::new(ErreurTxn::TransactionInachevee {
            equipement: id.clone(),
            transaction: id_tx,
            commit: NumeroCommit(12),
        }));

        let t_ouverte = TransactionInachevee {
            id: id_tx,
            equipement: id.clone(),
            empreinte: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp"),
            commit: NumeroCommit(12),
            auteur: "alice".to_owned(),
            horodatage: Horodatage(1_700_000_000_000),
            etat: EtatTransaction::Ouverte,
        };
        let txt_ouverte = texte_erreur(&err, std::slice::from_ref(&t_ouverte));
        assert!(txt_ouverte.contains("arrêt brutal"));
        assert!(txt_ouverte.contains("sync-from"));
        assert!(txt_ouverte.contains("acquitter"));

        let mut t_incertain = t_ouverte.clone();
        t_incertain.etat = EtatTransaction::EchecIncertain;
        let txt_incertain = texte_erreur(&err, &[t_incertain]);
        assert!(txt_incertain.contains("effet incertain"));

        let mut t_modifie = t_ouverte;
        t_modifie.etat = EtatTransaction::EchecModifie;
        let txt_modifie = texte_erreur(&err, &[t_modifie]);
        assert!(txt_modifie.contains("effet modifié"));

        let txt_inconnu = texte_erreur(&err, &[]);
        assert!(txt_inconnu.contains("état inconnu"));
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_texte_erreur_usage() {
        let e = ErreurNord::Usage {
            message: "commande inconnue « bidule »".to_owned(),
        };
        let txt = texte_erreur(&e, &[]);
        assert!(txt.contains("bidule"));
        assert!(txt.ends_with("voir : nos-server aide"));
    }

    // exigence: NSO-CLI-CONFIG-03
    #[test]
    fn test_decouper_set() {
        assert_eq!(
            decouper_set("/ex-conf:conf/description=nouvelle").expect("valide"),
            ("/ex-conf:conf/description", "nouvelle")
        );
        assert_eq!(
            decouper_set("/ex-conf:conf/interface[nom='eth0=test']/mtu=1500").expect("valide"),
            ("/ex-conf:conf/interface[nom='eth0=test']/mtu", "1500")
        );
        assert_eq!(
            decouper_set(r#"/ex-conf:conf/interface[nom="a=b"]/description=val=1"#)
                .expect("valide"),
            (r#"/ex-conf:conf/interface[nom="a=b"]/description"#, "val=1")
        );
        assert_eq!(
            decouper_set("/ex-conf:conf/description=").expect("valide"),
            ("/ex-conf:conf/description", "")
        );
        match decouper_set("/ex-conf:conf/description") {
            Err(ErreurNord::Usage { message }) => {
                assert!(message.contains("ne contient pas de signe « = »"));
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_analyser_arguments_globales() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let args = a(&["--donnees", "mon-dossier", "aide"]);
        let (glob, reste) = separer_globales(&args).expect("globales valides");
        assert_eq!(
            glob.donnees.as_deref(),
            Some(std::path::Path::new("mon-dossier"))
        );
        assert_eq!(reste, ["aide"]);

        let args_doublon = a(&["--donnees", "d1", "--donnees", "d2", "aide"]);
        match separer_globales(&args_doublon) {
            Err(ErreurNord::Usage { message }) => assert!(message.contains("donnée deux fois")),
            other => panic!("attendu erreur doublon, obtenu {other:?}"),
        }

        let args_manque = a(&["--donnees"]);
        match separer_globales(&args_manque) {
            Err(ErreurNord::Usage { message }) => assert!(message.contains("attend une valeur")),
            other => panic!("attendu erreur valeur manquante, obtenu {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_analyser_arguments_commandes() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        assert_eq!(
            analyser_arguments(&a(&["aide"])).expect("aide"),
            Commande::Aide
        );
        assert_eq!(
            analyser_arguments(&a(&["--help"])).expect("help"),
            Commande::Aide
        );
        assert_eq!(analyser_arguments(&a(&["-h"])).expect("-h"), Commande::Aide);
        assert_eq!(
            analyser_arguments(&a(&["equipements"])).expect("equipements"),
            Commande::Equipements
        );
        assert_eq!(
            analyser_arguments(&a(&["equipement", "lister"])).expect("equipement lister"),
            Commande::Equipements
        );

        let c_sync = analyser_arguments(&a(&["equipement", "r1", "sync-from"])).expect("sync-from");
        assert!(matches!(c_sync, Commande::SyncFrom { .. }));

        let c_check =
            analyser_arguments(&a(&["equipement", "r1", "check-sync"])).expect("check-sync");
        assert!(matches!(c_check, Commande::CheckSync { .. }));

        let c_cmp = analyser_arguments(&a(&["equipement", "r1", "compare-config"]))
            .expect("compare-config");
        assert!(matches!(c_cmp, Commande::CompareConfig { .. }));

        let c_show =
            analyser_arguments(&a(&["equipement", "r1", "show-config"])).expect("show-config");
        assert!(matches!(c_show, Commande::ShowConfig { chemin: None, .. }));

        let c_plan = analyser_arguments(&a(&[
            "equipement",
            "r1",
            "plan",
            "--set",
            "/ex-conf:conf/description=nouvelle",
        ]))
        .expect("plan");
        assert!(matches!(c_plan, Commande::Plan { .. }));

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan"])),
            "au moins une modification",
        );

        let c_acq = analyser_arguments(&a(&["equipement", "r1", "acquitter"])).expect("acquitter");
        assert!(matches!(
            c_acq,
            Commande::Acquitter {
                confirmer: false,
                ..
            }
        ));

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "acquitter", "--confirmer"])),
            "--raison",
        );

        let c_histo = analyser_arguments(&a(&["historique"])).expect("historique");
        assert!(matches!(c_histo, Commande::Historique { .. }));

        let c_h_num = analyser_arguments(&a(&["historique", "14"])).expect("historique 14");
        assert!(matches!(
            c_h_num,
            Commande::HistoriqueCommit {
                numero: NumeroCommit(14),
                ..
            }
        ));

        assert_usage(
            analyser_arguments(&a(&["historique", "14", "--limite", "5"])),
            "--limite",
        );
        assert_usage(
            analyser_arguments(&a(&["bidule"])),
            "commande inconnue « bidule »",
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_format_debug_commandes_et_modifications() {
        let ch = CheminDonnees::analyser("/ex-conf:conf/description").expect("chemin");
        let m1 = Modification::Definir {
            chemin: ch.clone(),
            valeur: "secret_value".to_owned(),
        };
        let m2 = Modification::Supprimer { chemin: ch };
        let m3 = Modification::Fichier(PathBuf::from("edition.xml"));
        let dbg1 = format!("{m1:?}");
        assert!(!dbg1.contains("secret_value"));
        assert!(dbg1.contains("***"));
        assert!(format!("{m2:?}").contains("Supprimer"));
        assert!(format!("{m3:?}").contains("edition.xml"));

        let id = IdEquipement::nouveau("r1").expect("id");
        let cmds = vec![
            Commande::Aide,
            Commande::Equipements,
            Commande::Ajouter {
                id: id.clone(),
                hote: "1.2.3.4".to_owned(),
                port: Some(830),
                profil: "p".to_owned(),
                empreinte_hote: "sha".to_owned(),
                var_utilisateur: "SECRET_U".to_owned(),
                var_mot_de_passe: "SECRET_P".to_owned(),
            },
            Commande::Retirer { id: id.clone() },
            Commande::ChargerModeles { id: id.clone() },
            Commande::SyncFrom { id: id.clone() },
            Commande::CheckSync { id: id.clone() },
            Commande::Acquitter {
                id: id.clone(),
                raison: Some("raison_secrete".to_owned()),
                confirmer: true,
                auteur: Some("auteur_secret".to_owned()),
            },
            Commande::CompareConfig { id: id.clone() },
            Commande::ShowConfig {
                id: id.clone(),
                chemin: None,
            },
            Commande::Plan {
                id: id.clone(),
                modifications: vec![m1.clone()],
                format: FormatSortie::Texte,
            },
            Commande::Appliquer {
                id: id.clone(),
                modifications: vec![m1],
                empreinte: None,
                message: Some("message_secret".to_owned()),
                auteur: Some("auteur_secret".to_owned()),
            },
            Commande::Historique {
                equipement: Some(id.clone()),
                limite: Some(5),
                marqueurs: true,
            },
            Commande::HistoriqueCommit {
                numero: NumeroCommit(1),
                equipement: Some(id),
            },
        ];
        for c in cmds {
            let s = format!("{c:?}");
            assert!(!s.contains("secret_value"), "secret dans debug : {s}");
            assert!(!s.contains("SECRET_U"), "nom var u dans debug : {s}");
            assert!(!s.contains("SECRET_P"), "nom var p dans debug : {s}");
            assert!(!s.contains("raison_secrete"), "raison dans debug : {s}");
            assert!(!s.contains("message_secret"), "message dans debug : {s}");
            assert!(!s.contains("auteur_secret"), "auteur dans debug : {s}");
            if let Commande::Plan { .. } | Commande::Appliquer { .. } = c {
                assert!(s.contains("***"), "masquage attendu dans {s}");
            }
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_codes_et_formats() {
        assert_eq!(u8::from(CodeSortie::Succes), 0);
        assert_eq!(u8::from(CodeSortie::Ecart), 1);
        assert_eq!(u8::from(CodeSortie::Usage), 2);
        assert_eq!(u8::from(CodeSortie::Equipement), 3);
        assert_eq!(u8::from(CodeSortie::VerificationEchouee), 4);
        assert_eq!(u8::from(CodeSortie::PlanPerime), 5);
        assert_eq!(u8::from(CodeSortie::Stockage), 6);
        assert_eq!(u8::from(CodeSortie::ValidationRefusee), 7);
        assert_eq!(u8::from(CodeSortie::Modeles), 8);
        assert_eq!(u8::from(CodeSortie::EquipementInconnu), 9);
        assert_eq!(u8::from(CodeSortie::EffetInconnu), 10);
        assert_ne!(FormatSortie::Texte, FormatSortie::Xml);
        assert_eq!(
            OptionsGlobales::default(),
            OptionsGlobales {
                config: None,
                donnees: None,
                cache_schemas: None,
                profils: None,
            }
        );
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_aide_et_separer_globales() {
        let text = aide();
        assert!(text.contains("nos-server"));
        assert!(text.contains("equipement"));
        assert!(text.contains("--set"));

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let binding = a(&[
            "--config",
            "cfg.yaml",
            "--cache-schemas",
            "cache",
            "--profils",
            "prof",
            "aide",
        ]);
        let (glob, reste) = separer_globales(&binding).expect("globales");
        assert_eq!(
            glob.config.as_deref(),
            Some(std::path::Path::new("cfg.yaml"))
        );
        assert_eq!(
            glob.cache_schemas.as_deref(),
            Some(std::path::Path::new("cache"))
        );
        assert_eq!(glob.profils.as_deref(), Some(std::path::Path::new("prof")));
        assert_eq!(reste, ["aide"]);

        assert_usage(
            separer_globales(&a(&["--config"])).map(|_| Commande::Aide),
            "attend une valeur",
        );
        assert_usage(
            separer_globales(&a(&["--cache-schemas"])).map(|_| Commande::Aide),
            "attend une valeur",
        );
        assert_usage(
            separer_globales(&a(&["--profils"])).map(|_| Commande::Aide),
            "attend une valeur",
        );
        assert_usage(
            separer_globales(&a(&["--config", "c1", "--config", "c2", "aide"]))
                .map(|_| Commande::Aide),
            "donnée deux fois",
        );
        assert_usage(
            separer_globales(&a(&[
                "--cache-schemas",
                "c1",
                "--cache-schemas",
                "c2",
                "aide",
            ]))
            .map(|_| Commande::Aide),
            "donnée deux fois",
        );
        assert_usage(
            separer_globales(&a(&["--profils", "p1", "--profils", "p2", "aide"]))
                .map(|_| Commande::Aide),
            "donnée deux fois",
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_analyser_arguments_erreurs_ajouter() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --hote",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --profil",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--profil",
                "p",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --empreinte-hote",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-mot-de-passe",
                "P",
            ])),
            "obligatoire --var-utilisateur",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
            ])),
            "obligatoire --var-mot-de-passe",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--port",
                "0",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "attend un entier de 1 à 65535",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--port",
                "abc",
                "--profil",
                "p",
                "--empreinte-hote",
                "s",
                "--var-utilisateur",
                "U",
                "--var-mot-de-passe",
                "P",
            ])),
            "attend un entier de 1 à 65535",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "ajouter",
                "--hote",
                "h",
                "--port",
            ])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "ajouter", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "ajouter", "inattendu"])),
            "argument inattendu",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "ajouter", "--hote"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "ajouter", "--profil"])),
            "attend une valeur",
        );

        let base = &[
            "equipement",
            "r1",
            "ajouter",
            "--hote",
            "h",
            "--profil",
            "p",
            "--empreinte-hote",
            "s",
            "--var-utilisateur",
            "U",
            "--var-mot-de-passe",
            "P",
        ];
        let avec = |extra: &[&str]| -> Vec<String> {
            let mut v = a(base);
            v.extend(a(extra));
            v
        };
        assert_usage(
            analyser_arguments(&avec(&["--hote", "h2"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&avec(&["--profil", "p2"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&avec(&["--empreinte-hote", "s2"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&avec(&["--var-utilisateur", "U2"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&avec(&["--var-mot-de-passe", "P2"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&avec(&["--port", "830", "--port", "831"])),
            "donnée deux fois",
        );
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_analyser_arguments_erreurs_autres_commandes() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        assert_usage(analyser_arguments(&a(&["equipement"])), "argument <id>");
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1"])),
            "sous-commande manquante",
        );

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "retirer", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "retirer", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "charger-modeles", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "charger-modeles", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "sync-from", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "sync-from", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "check-sync", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "check-sync", "extra"])),
            "argument inattendu",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "compare-config", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "compare-config", "extra"])),
            "argument inattendu",
        );

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "show-config", "--extra"])),
            "option inconnue « --extra »",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "show-config",
                "/mod:c1",
                "/mod:c2",
            ])),
            "argument inattendu",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "show-config", "chemin invalide"])),
            "chemin invalide",
        );

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "acquitter", "--raison"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--raison",
                "r1",
                "--raison",
                "r2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--confirmer",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "acquitter", "--auteur"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--auteur",
                "a1",
                "--auteur",
                "a2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "acquitter", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "acquitter", "inattendu"])),
            "argument inattendu",
        );

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "--format"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "--format", "invalide"])),
            "doit être texte ou xml",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "plan",
                "--format",
                "texte",
                "--format",
                "xml",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "--set"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "--delete"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "--fichier"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "plan", "inattendu"])),
            "argument inattendu",
        );

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "appliquer"])),
            "au moins une modification",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--empreinte",
            ])),
            "attend une valeur",
        );
        match analyser_arguments(&a(&[
            "equipement",
            "r1",
            "appliquer",
            "--set",
            "/mod:c=1",
            "--empreinte",
            "abc",
        ])) {
            Err(ErreurNord::Transaction(e)) => match *e {
                ErreurTxn::EmpreinteInvalide { .. } => {}
                other => panic!("attendu EmpreinteInvalide, obtenu {other:?}"),
            },
            other => panic!("attendu ErreurNord::Transaction, obtenu {other:?}"),
        }
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--message",
            ])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--auteur",
            ])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "--inconnu",
            ])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "appliquer",
                "--set",
                "/mod:c=1",
                "inattendu",
            ])),
            "argument inattendu",
        );

        assert_usage(
            analyser_arguments(&a(&["historique", "--equipement"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "historique",
                "--equipement",
                "r1",
                "--equipement",
                "r2",
            ])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "--limite"])),
            "attend une valeur",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "--limite", "0"])),
            "positif (≥ 1)",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "--limite", "abc"])),
            "positif (≥ 1)",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "--limite", "5", "--limite", "6"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "--marqueurs", "--marqueurs"])),
            "donnée deux fois",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "--inconnu"])),
            "option inconnue « --inconnu »",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "0"])),
            "positif (≥ 1)",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "abc"])),
            "positif (≥ 1)",
        );
        assert_usage(
            analyser_arguments(&a(&["historique", "1", "2"])),
            "argument inattendu",
        );

        assert_usage(
            analyser_arguments(&a(&["aide", "--donnees", "d"])),
            "argument inattendu",
        );
    }

    // exigence: BRIEF-TEST-3
    #[test]
    fn test_variante_erreur_code_sortie_via_echec() {
        use nos_data::erreurs::{ErreurDonnees, RapportValidation};
        use nos_devices::erreurs::ErreurEquipement;

        let id = IdEquipement::nouveau("r1").expect("id valide");
        let id_tx = IdTransaction::depuis_valeur(1);
        let emp = "0000000000000000000000000000000000000000000000000000000000000000"
            .parse::<EmpreintePlan>()
            .expect("emp");
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );

        let verifier = |err_txn: ErreurTxn, attendu: CodeSortie| {
            let mut buf = Vec::new();
            let code = echec(&mut buf, ErreurNord::Transaction(Box::new(err_txn)));
            assert_eq!(code, attendu);
            assert!(!buf.is_empty());
        };

        // 1. ValidationRefusee -> 7
        verifier(
            ErreurTxn::ValidationRefusee(RapportValidation {
                erreurs: Vec::new(),
            }),
            CodeSortie::ValidationRefusee,
        );
        // 2. Donnees -> 7
        verifier(
            ErreurTxn::Donnees(ErreurDonnees::CleImmuable {
                chemin: CheminDonnees::racine(),
            }),
            CodeSortie::ValidationRefusee,
        );
        // 3. EmpreinteDifferente -> 5
        verifier(
            ErreurTxn::EmpreinteDifferente {
                attendue: emp,
                calculee: emp,
            },
            CodeSortie::PlanPerime,
        );
        // 4. PlanPerime -> 5
        verifier(
            ErreurTxn::PlanPerime {
                equipement: id.clone(),
                base: NumeroCommit(1),
                actuelle: Some(NumeroCommit(2)),
            },
            CodeSortie::PlanPerime,
        );
        // 5. TransactionInachevee -> 5
        verifier(
            ErreurTxn::TransactionInachevee {
                equipement: id.clone(),
                transaction: id_tx,
                commit: NumeroCommit(10),
            },
            CodeSortie::PlanPerime,
        );
        // 6. VerificationEchouee -> 4
        verifier(
            ErreurTxn::VerificationEchouee {
                equipement: id.clone(),
                difference: Difference::vide(Arc::clone(&ctx)),
            },
            CodeSortie::VerificationEchouee,
        );
        // 7. ApplicationNonVerifiee -> 4
        verifier(
            ErreurTxn::ApplicationNonVerifiee {
                equipement: id.clone(),
                source: Box::new(ErreurEquipement::CapacitesInconnues {
                    equipement: id.clone(),
                }),
            },
            CodeSortie::VerificationEchouee,
        );
        // 8. HorsSynchro -> 1
        verifier(
            ErreurTxn::HorsSynchro {
                equipement: id.clone(),
                difference: Difference::vide(Arc::clone(&ctx)),
            },
            CodeSortie::Ecart,
        );
        // 9. EchecEquipement Inchange -> 3
        let conn_err = Box::new(nos_connect::erreurs::ErreurConnexion::Reseau {
            hote: "127.0.0.1:830".to_owned(),
            message: "panne".to_owned(),
        });
        verifier(
            ErreurTxn::EchecEquipement {
                equipement: id.clone(),
                etape: "commit".to_owned(),
                effet: EffetSurEquipement::Inchange,
                source: conn_err.clone(),
            },
            CodeSortie::Equipement,
        );
        // 10. EchecEquipement Incertain -> 10
        verifier(
            ErreurTxn::EchecEquipement {
                equipement: id.clone(),
                etape: "commit".to_owned(),
                effet: EffetSurEquipement::Incertain,
                source: conn_err.clone(),
            },
            CodeSortie::EffetInconnu,
        );
        // 11. EchecEquipement Modifie -> 4
        verifier(
            ErreurTxn::EchecEquipement {
                equipement: id.clone(),
                etape: "commit".to_owned(),
                effet: EffetSurEquipement::Modifie,
                source: conn_err,
            },
            CodeSortie::VerificationEchouee,
        );
        // 12. Equipement -> 3
        verifier(
            ErreurTxn::Equipement(Box::new(ErreurEquipement::CapacitesInconnues {
                equipement: id.clone(),
            })),
            CodeSortie::Equipement,
        );
        // 13. Stockage -> 6
        verifier(
            ErreurTxn::Stockage(ErreurStockage::BaseObsolete {
                equipement: id.clone(),
                attendue: Some(NumeroCommit(1)),
                actuelle: Some(NumeroCommit(2)),
            }),
            CodeSortie::Stockage,
        );
        // 14. CopieNonEnregistree -> 6
        verifier(
            ErreurTxn::CopieNonEnregistree {
                equipement: id.clone(),
                base: NumeroCommit(1),
                source: Box::new(ErreurStockage::BaseObsolete {
                    equipement: id.clone(),
                    attendue: Some(NumeroCommit(1)),
                    actuelle: Some(NumeroCommit(2)),
                }),
            },
            CodeSortie::Stockage,
        );
        // 15. EquipementInconnu -> 9
        verifier(
            ErreurTxn::EquipementInconnu {
                equipement: id.clone(),
            },
            CodeSortie::EquipementInconnu,
        );
        // 16. EquipementNonSynchronise -> 9
        verifier(
            ErreurTxn::EquipementNonSynchronise {
                equipement: id.clone(),
            },
            CodeSortie::EquipementInconnu,
        );
        // 17. EquipementDifferent -> 2
        verifier(
            ErreurTxn::EquipementDifferent {
                plan: id.clone(),
                fourni: IdEquipement::nouveau("r2").expect("id"),
            },
            CodeSortie::Usage,
        );
        // EmpreinteInvalide -> 2
        verifier(
            ErreurTxn::EmpreinteInvalide {
                texte: "abc".to_owned(),
                raison: "trop court".to_owned(),
            },
            CodeSortie::Usage,
        );
        // IdentifiantInvalide -> 2
        verifier(
            ErreurTxn::IdentifiantInvalide {
                texte: "bad id".to_owned(),
                raison: "invalide".to_owned(),
            },
            CodeSortie::Usage,
        );
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_securite_arguments_option_deux_positions() {
        let res1 = analyser_arguments(&a(&["equipement", "r1", "--mot-de-passe=secret_interdit"]));
        match res1 {
            Err(ErreurNord::Usage { message }) => {
                assert!(
                    message.contains("commande inconnue « --mot-de-passe »"),
                    "{message}"
                );
                assert!(
                    !message.contains("secret_interdit"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }

        let res2 = analyser_arguments(&a(&["--mot-de-passe=secret_interdit", "equipements"]));
        match res2 {
            Err(ErreurNord::Usage { message }) => {
                assert!(
                    message.contains("commande inconnue « --mot-de-passe »"),
                    "{message}"
                );
                assert!(
                    !message.contains("secret_interdit"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[test]
    fn test_texte_erreur_commit_inconnu_sans_aide() {
        let e = ErreurNord::Usage {
            message: "commit 99999 inconnu".to_owned(),
        };
        let txt = texte_erreur(&e, &[]);
        assert_eq!(txt, "commit 99999 inconnu");
        assert!(!txt.contains("voir : nos-server aide"));
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_executer_dyn_write() {
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let moteur = MoteurTest::nouveau(ctx);
        let mut sortie: Box<dyn std::io::Write> = Box::new(Vec::new());
        let mut erreurs: Box<dyn std::io::Write> = Box::new(Vec::new());
        let code = executer(&a(&["aide"]), &moteur, sortie.as_mut(), erreurs.as_mut()).await;
        assert_eq!(code, CodeSortie::Succes);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_formater_detail_commit() {
        let id = IdEquipement::nouveau("r1").expect("id");
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let arbre = ArbreDonnees::nouveau(ctx);
        let detail = DetailCommit {
            resume: ResumeCommit {
                numero: NumeroCommit(14),
                auteur: "alice".to_owned(),
                horodatage: Horodatage(1_700_000_000_000),
                message: "ligne1\n\nligne2".to_owned(),
                equipements: vec![id.clone()],
            },
            changements: vec![
                ChangementEnregistre::Fiche {
                    equipement: id.clone(),
                    fiche: Some(b"fiche".to_vec()),
                },
                ChangementEnregistre::Fiche {
                    equipement: id.clone(),
                    fiche: None,
                },
            ],
        };
        let s1 = formater_detail_commit(&detail, Some(&id), Some(Some(&arbre)));
        assert!(s1.contains("fiche enregistrée"));
        assert!(s1.contains("fiche retirée"));
        assert!(s1.contains("configuration de r1"));

        let s2 = formater_detail_commit(&detail, None, None);
        assert!(s2.contains("commit 14"));
    }

    // exigence: NSO-CLI-CONFIG-03
    #[test]
    fn test_construire_edition_valeur_manquante_refusee() {
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let ch = CheminDonnees::analyser("/inconnu:feuille").expect("chemin");
        let mods = vec![Modification::Definir {
            chemin: ch,
            valeur: "123".to_owned(),
        }];
        let res = construire_edition(&ctx, &mods);
        assert!(matches!(res, Err(ErreurNord::Donnees(_))));
    }

    #[derive(Default)]
    struct MoteurTestEtat {
        transactions_a_resoudre_res: Option<Result<Vec<TransactionInachevee>, ErreurNord>>,
        cloturer_transactions_res: Option<Result<Vec<NumeroCommit>, ErreurNord>>,
        cloturer_transactions_appels: Vec<(IdEquipement, String, String)>,
        synchroniser_depuis_res: Option<Result<RapportSynchro, ErreurNord>>,
        calculer_plan_res: Option<Result<Plan, ErreurNord>>,
        appliquer_plan_res: Option<Result<RapportApplication, ErreurNord>>,
        appliquer_plan_appels: Vec<(Option<EmpreintePlan>, String, String)>,
    }

    struct MoteurTest {
        ctx: Arc<ContexteYang>,
        etat: std::sync::Mutex<MoteurTestEtat>,
    }

    impl MoteurTest {
        fn nouveau(ctx: Arc<ContexteYang>) -> Self {
            Self {
                ctx,
                etat: std::sync::Mutex::new(MoteurTestEtat::default()),
            }
        }
    }

    impl Moteur for MoteurTest {
        fn auteur_par_defaut(&self) -> String {
            "testeur".to_owned()
        }
        async fn lister_equipements(&self) -> Result<Vec<Equipement>, ErreurNord> {
            let eq = Equipement::nouveau(
                "r1",
                "127.0.0.1",
                "nokia-sros",
                nos_devices::inventaire::SourceIdentifiants::Environnement {
                    utilisateur: "U".to_owned(),
                    mot_de_passe: "P".to_owned(),
                },
                "sha",
            )
            .expect("eq");
            Ok(vec![eq])
        }
        async fn ajouter_equipement(
            &self,
            _eq: Equipement,
            _auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            Ok(NumeroCommit(1))
        }
        async fn retirer_equipement(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
        ) -> Result<NumeroCommit, ErreurNord> {
            Ok(NumeroCommit(2))
        }
        async fn charger_modeles(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
        ) -> Result<Arc<ContexteYang>, ErreurNord> {
            Ok(Arc::clone(&self.ctx))
        }
        async fn modeles(&self, _id: &IdEquipement) -> Result<Arc<ContexteYang>, ErreurNord> {
            Ok(Arc::clone(&self.ctx))
        }
        async fn synchroniser_depuis(
            &self,
            _id: &IdEquipement,
            _auteur: &str,
        ) -> Result<RapportSynchro, ErreurNord> {
            let mut st = self.etat.lock().expect("lock");
            if let Some(res) = st.synchroniser_depuis_res.take() {
                res
            } else {
                Ok(RapportSynchro {
                    version: Some(NumeroCommit(3)),
                    inchange: true,
                    taille: 10,
                    changements: nos_data::diff::ResumeDifference::default(),
                    capacites: Vec::new(),
                    duree: std::time::Duration::ZERO,
                })
            }
        }
        async fn cloturer_transactions(
            &self,
            id: &IdEquipement,
            auteur: &str,
            raison: &str,
        ) -> Result<Vec<NumeroCommit>, ErreurNord> {
            let mut st = self.etat.lock().expect("lock");
            st.cloturer_transactions_appels.push((
                id.clone(),
                auteur.to_owned(),
                raison.to_owned(),
            ));
            if let Some(res) = st.cloturer_transactions_res.take() {
                res
            } else {
                Ok(vec![NumeroCommit(4)])
            }
        }
        async fn transactions_a_resoudre(
            &self,
            _id: &IdEquipement,
        ) -> Result<Vec<TransactionInachevee>, ErreurNord> {
            let mut st = self.etat.lock().expect("lock");
            if let Some(res) = st.transactions_a_resoudre_res.take() {
                res
            } else {
                Ok(Vec::new())
            }
        }
        async fn verifier_ecarts(&self, _id: &IdEquipement) -> Result<RapportEcarts, ErreurNord> {
            Ok(RapportEcarts {
                etat: EtatSynchro::JamaisSynchronise,
                difference: Difference::vide(Arc::clone(&self.ctx)),
                version_reference: None,
            })
        }
        async fn lire_config(
            &self,
            _id: &IdEquipement,
            _v: Option<NumeroCommit>,
        ) -> Result<Option<ArbreDonnees>, ErreurNord> {
            Ok(Some(ArbreDonnees::nouveau(Arc::clone(&self.ctx))))
        }
        async fn calculer_plan(
            &self,
            _id: &IdEquipement,
            _c: CibleModification,
        ) -> Result<Plan, ErreurNord> {
            let mut st = self.etat.lock().expect("lock");
            if let Some(res) = st.calculer_plan_res.take() {
                res
            } else {
                Err(ErreurNord::Usage {
                    message: "non supporté en test simple".to_owned(),
                })
            }
        }
        async fn appliquer_plan(
            &self,
            _p: &Plan,
            emp: Option<EmpreintePlan>,
            msg: &str,
            aut: &str,
        ) -> Result<RapportApplication, ErreurNord> {
            let mut st = self.etat.lock().expect("lock");
            st.appliquer_plan_appels
                .push((emp, msg.to_owned(), aut.to_owned()));
            if let Some(res) = st.appliquer_plan_res.take() {
                res
            } else {
                Err(ErreurNord::Usage {
                    message: "non supporté en test simple".to_owned(),
                })
            }
        }
        async fn journal(
            &self,
            _eq: Option<&IdEquipement>,
        ) -> Result<Vec<ResumeCommit>, ErreurNord> {
            Ok(Vec::new())
        }
        async fn detail_commit(
            &self,
            _n: NumeroCommit,
        ) -> Result<Option<DetailCommit>, ErreurNord> {
            Ok(None)
        }
    }

    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_executer_branches_diverses() {
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let moteur = MoteurTest::nouveau(ctx);
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            executer(&a(&["aide"]), &moteur, &mut out, &mut err).await,
            CodeSortie::Succes
        );
        assert_eq!(
            executer(&a(&["equipements"]), &moteur, &mut out, &mut err).await,
            CodeSortie::Succes
        );
        assert_eq!(
            executer(
                &a(&["equipement", "r1", "retirer"]),
                &moteur,
                &mut out,
                &mut err
            )
            .await,
            CodeSortie::Succes
        );
        assert_eq!(
            executer(
                &a(&["equipement", "r1", "charger-modeles"]),
                &moteur,
                &mut out,
                &mut err
            )
            .await,
            CodeSortie::Succes
        );
        assert_eq!(
            executer(
                &a(&["equipement", "r1", "sync-from"]),
                &moteur,
                &mut out,
                &mut err
            )
            .await,
            CodeSortie::Succes
        );
        assert_eq!(
            executer(
                &a(&["equipement", "r1", "compare-config"]),
                &moteur,
                &mut out,
                &mut err
            )
            .await,
            CodeSortie::Ecart
        );
        assert_eq!(
            executer(
                &a(&["equipement", "r1", "show-config"]),
                &moteur,
                &mut out,
                &mut err
            )
            .await,
            CodeSortie::Succes
        );
        assert_eq!(
            executer(&a(&["historique", "99"]), &moteur, &mut out, &mut err).await,
            CodeSortie::Usage
        );
        assert_eq!(
            executer(
                &a(&["historique", "--limite", "5"]),
                &moteur,
                &mut out,
                &mut err
            )
            .await,
            CodeSortie::Succes
        );
    }

    // exigence: NSO-CLI-CONFIG-04
    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn test_point_1_appliquer_plan_vide_avec_empreinte_fausse_refuse() {
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    r#"module ex-conf {
  yang-version 1.1;
  namespace "urn:example:conf";
  prefix ex;
  revision 2024-01-01;
  container conf {
    leaf description { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
    }
  }
}
"#,
                    nos_yang::contexte::FormatSource::Yang,
                )
                .expect("module")
                .compiler()
                .expect("ctx"),
        );
        let moteur = MoteurTest::nouveau(Arc::clone(&ctx));
        let id = IdEquipement::nouveau("r1").expect("id");
        let emp_fausse: EmpreintePlan =
            "1111111111111111111111111111111111111111111111111111111111111111"
                .parse()
                .expect("emp");
        let emp_vide: EmpreintePlan =
            "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp");

        let plan_vide = Plan {
            id: IdTransaction::nouveau(),
            equipement: id.clone(),
            version_base: NumeroCommit(1),
            cible: nos_data::arbre::IdDatastore::Running,
            difference: Difference::vide(Arc::clone(&ctx)),
            voulue: ArbreDonnees::nouveau(Arc::clone(&ctx)),
            edition_envoyee: Edition::nouvelle(Arc::clone(&ctx)),
            charge: Vec::new(),
            etapes: Vec::new(),
            empreinte: emp_vide,
            operation_defaut: nos_data::fusion::OperationParDefaut::Fusion,
            empreinte_schema: ctx.empreinte(),
            mode_defauts: nos_data::defauts::ModeDefauts::Explicite,
        };

        {
            let mut st = moteur.etat.lock().expect("lock");
            st.calculer_plan_res = Some(Ok(plan_vide));
            st.appliquer_plan_res = Some(Err(ErreurNord::Transaction(Box::new(
                ErreurTxn::EmpreinteDifferente {
                    attendue: emp_fausse,
                    calculee: emp_vide,
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = executer(
            &a(&[
                "equipement",
                "r1",
                "appliquer",
                "--delete",
                "/ex-conf:conf/interface[nom='eth0']",
                "--empreinte",
                "1111111111111111111111111111111111111111111111111111111111111111",
            ]),
            &moteur,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, CodeSortie::PlanPerime);
        let err_str = String::from_utf8_lossy(&err);
        assert!(err_str.contains("empreinte"));
        assert_eq!(
            moteur
                .etat
                .lock()
                .expect("lock")
                .appliquer_plan_appels
                .len(),
            1
        );
    }

    // exigence: NSO-DEVICE-CHECKSYNC-03
    #[tokio::test]
    async fn test_point_2_check_sync_erreur_stockage_signalee() {
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let moteur = MoteurTest::nouveau(ctx);
        {
            let mut st = moteur.etat.lock().expect("lock");
            st.transactions_a_resoudre_res = Some(Err(ErreurNord::Stockage(Box::new(
                ErreurStockage::BaseObsolete {
                    equipement: IdEquipement::nouveau("r1").expect("id"),
                    attendue: Some(NumeroCommit(1)),
                    actuelle: Some(NumeroCommit(2)),
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = executer(
            &a(&["equipement", "r1", "check-sync"]),
            &moteur,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, CodeSortie::Stockage);
        let err_str = String::from_utf8_lossy(&err);
        assert!(err_str.contains("erreur :"));
        assert!(err_str.contains("stockage"));
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    // exigence: NSO-CLI-COMMANDE-14
    #[tokio::test]
    async fn test_point_3_sync_from_echec_cloture_affiche_remede() {
        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let moteur = MoteurTest::nouveau(ctx);
        {
            let mut st = moteur.etat.lock().expect("lock");
            st.cloturer_transactions_res = Some(Err(ErreurNord::Stockage(Box::new(
                ErreurStockage::BaseObsolete {
                    equipement: IdEquipement::nouveau("r1").expect("id"),
                    attendue: Some(NumeroCommit(1)),
                    actuelle: Some(NumeroCommit(2)),
                },
            ))));
        }

        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = executer(
            &a(&["equipement", "r1", "sync-from"]),
            &moteur,
            &mut out,
            &mut err,
        )
        .await;

        assert_eq!(code, CodeSortie::Stockage);
        let out_str = String::from_utf8_lossy(&out);
        assert!(
            out_str.contains("inchangé"),
            "sortie synchro attendue : {out_str}"
        );
        let err_str = String::from_utf8_lossy(&err);
        assert!(
            err_str.contains("la transaction reste à résoudre"),
            "erreur : {err_str}"
        );
        assert!(err_str.contains("relancer sync-from"), "erreur : {err_str}");
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn test_point_4_secrets_non_divulgues_dans_erreurs() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        let res = analyser_arguments(&a(&[
            "equipement",
            "r1",
            "ajouter",
            "--mot-de-passe=supersecret123",
        ]));
        match res {
            Err(ErreurNord::Usage { message }) => {
                assert!(
                    message.contains("option inconnue « --mot-de-passe »"),
                    "{message}"
                );
                assert!(
                    !message.contains("supersecret123"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }

        let res_set = decouper_set("mot-de-passe-ultra-secret");
        match res_set {
            Err(ErreurNord::Usage { message }) => {
                assert!(
                    !message.contains("mot-de-passe-ultra-secret"),
                    "secret divulgué : {message}"
                );
            }
            other => panic!("attendu ErreurNord::Usage, obtenu {other:?}"),
        }
    }

    // exigence: NSO-TXN-HORSBANDE-01
    #[tokio::test]
    async fn test_acquitter_comportement_et_cloture() {
        let a = |args: &[&str]| -> Vec<String> { args.iter().map(|s| (*s).to_owned()).collect() };

        assert_usage(
            analyser_arguments(&a(&["equipement", "r1", "acquitter", "--confirmer"])),
            "--raison",
        );
        assert_usage(
            analyser_arguments(&a(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "   ",
            ])),
            "--raison",
        );

        let ctx = Arc::new(
            nos_yang::contexte::ConstructeurContexte::nouveau()
                .compiler()
                .expect("ctx"),
        );
        let moteur = MoteurTest::nouveau(ctx);
        let id = IdEquipement::nouveau("r1").expect("id");
        let t = TransactionInachevee {
            id: IdTransaction::depuis_valeur(0x67a1c2d3),
            equipement: id.clone(),
            empreinte: "0000000000000000000000000000000000000000000000000000000000000000"
                .parse()
                .expect("emp"),
            commit: NumeroCommit(12),
            auteur: "alice".to_owned(),
            horodatage: Horodatage(1_700_000_000_000),
            etat: EtatTransaction::EchecIncertain,
        };
        {
            let mut st = moteur.etat.lock().expect("lock");
            st.transactions_a_resoudre_res = Some(Ok(vec![t]));
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = executer(
            &a(&["equipement", "r1", "acquitter"]),
            &moteur,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code, CodeSortie::Usage);
        assert!(String::from_utf8_lossy(&out).contains("1 transaction(s) à résoudre"));
        assert!(String::from_utf8_lossy(&err).contains("rien n'a été clos"));
        assert!(
            moteur
                .etat
                .lock()
                .expect("lock")
                .cloturer_transactions_appels
                .is_empty()
        );

        out.clear();
        err.clear();
        let code_ok = executer(
            &a(&[
                "equipement",
                "r1",
                "acquitter",
                "--confirmer",
                "--raison",
                "verification manuelle",
                "--auteur",
                "bob",
            ]),
            &moteur,
            &mut out,
            &mut err,
        )
        .await;
        assert_eq!(code_ok, CodeSortie::Succes);
        assert!(String::from_utf8_lossy(&out).contains("1 transaction(s) close(s)"));
        let appels = moteur
            .etat
            .lock()
            .expect("lock")
            .cloturer_transactions_appels
            .clone();
        assert_eq!(appels.len(), 1);
        assert_eq!(appels[0].0, id);
        assert_eq!(appels[0].1, "bob");
        assert_eq!(appels[0].2, "acquittement manuel : verification manuelle");
    }

    #[test]
    fn j2_instant_avec_decalage_est_normalise_en_utc() {
        let utc = analyser_instant("2023-11-14T22:13:20Z").expect("instant valide");
        let decale = analyser_instant("2023-11-14T23:13:20+01:00").expect("instant valide");
        assert_eq!(utc, decale);
    }

    #[test]
    fn j3_analyse_argument_en_trop_et_option_invalide() {
        // exigence: NSO-CLI-COMMANDE-10
        let arguments = a(&["service", "supprimer", "p1", "c1", "extra"]);
        let erreur = analyser_arguments_services(&arguments);
        assert!(
            matches!(erreur, Err(ErreurNord::Usage { message }) if message.contains("argument inattendu"))
        );

        let arguments = a(&["service", "check-sync", "p1", "c1", "--plan"]);
        let erreur = analyser_arguments_services(&arguments);
        assert!(matches!(erreur, Err(ErreurNord::Usage { message }) if message.contains("--plan")));
    }

    #[test]
    fn j3_refuse_valeurs_dans_noms_inconnus_cles_optionnelles_et_empreinte_avec_plan() {
        let erreur =
            analyser_arguments_services(&a(&["service", "lister", "--message=mot-de-passe"]))
                .expect_err("option inconnue attendue");
        let texte = erreur.to_string();
        assert!(texte.contains("--message"));
        assert!(!texte.contains("mot-de-passe"));

        let erreur = analyser_arguments_services(&a(&["service", "--message=mot-de-passe"]))
            .expect_err("sous-commande inconnue attendue");
        let texte = erreur.to_string();
        assert!(texte.contains("--message"));
        assert!(!texte.contains("mot-de-passe"));

        let erreur = analyser_arguments_services(&a(&["service", "supprimer", "vpn", "--plan"]))
            .expect_err("clé manquante attendue");
        assert!(matches!(erreur, ErreurNord::Usage { message } if message.contains("<cle>")));

        let empreinte = "0".repeat(64);
        let erreur = analyser_arguments_services(&a(&[
            "service",
            "supprimer",
            "vpn",
            "instance",
            "--plan",
            "--empreinte",
            &empreinte,
        ]))
        .expect_err("combinaison plan/empreinte refusée");
        assert!(
            matches!(erreur, ErreurNord::Usage { message } if message.contains("incompatible"))
        );
    }

    #[test]
    fn j3_erreur_transaction_service_garde_le_remede_j2() {
        let equipement = IdEquipement::nouveau("r1").expect("identifiant valide");
        let erreur =
            ErreurNord::Service(Box::new(nos_services::erreurs::ErreurService::Transaction(
                Box::new(ErreurTxn::CopieNonEnregistree {
                    equipement: equipement.clone(),
                    base: NumeroCommit(1),
                    source: Box::new(ErreurStockage::BaseObsolete {
                        equipement,
                        attendue: Some(NumeroCommit(1)),
                        actuelle: Some(NumeroCommit(2)),
                    }),
                }),
            )));
        let mut sortie = Vec::new();
        let code = echec_service(&mut sortie, erreur);
        let texte = String::from_utf8(sortie).expect("texte UTF-8");
        assert_eq!(code, CodeSortie::Stockage);
        assert!(texte.contains("remède : transaction reprendre"));
    }

    #[test]
    fn j3_check_sync_echappe_les_controles_dans_les_valeurs() {
        assert_eq!(
            echapper_controles("ligne\n\u{1b}[31m"),
            "ligne\\n\\u{1b}[31m"
        );
    }

    #[test]
    fn j3_lecture_fichier_service_bornee_a_16_mio() {
        const LIMITE: usize = 16 * 1024 * 1024;
        let chemin = PathBuf::from(format!(
            "target/wp322-fichier-limite-{}.xml",
            std::process::id()
        ));
        std::fs::create_dir_all("target").expect("dossier de build présent");
        let mut fichier = std::fs::File::create(&chemin).expect("fichier de mesure créé");
        fichier
            .write_all(&vec![b'x'; LIMITE])
            .expect("fixture de 16 Mio écrite");
        drop(fichier);

        let debut = std::time::Instant::now();
        let contenu = lire_fichier_service(&chemin).expect("limite acceptée");
        let duree = debut.elapsed();
        eprintln!("WP322 lecture de 16 Mio en release : {duree:?}");
        assert_eq!(contenu.len(), LIMITE);

        let mut fichier = std::fs::OpenOptions::new()
            .append(true)
            .open(&chemin)
            .expect("fichier rouvert");
        fichier.write_all(b"x").expect("octet surnuméraire écrit");
        drop(fichier);
        let erreur =
            lire_fichier_service(&chemin).expect_err("fichier au-delà de la limite refusé");
        assert!(erreur.to_string().contains("16 Mio"));
        std::fs::remove_file(chemin).expect("fichier de test supprimé");
    }

    #[test]
    fn analyse_utilisateur_refuse_secret_en_argument() {
        let resultat = analyser_arguments_utilisateurs(&a(&[
            "utilisateur",
            "ajouter",
            "alice",
            "--mot-de-passe",
            "secret",
        ]));
        assert!(matches!(resultat, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn j6_assainit_et_borne_les_textes_a_l_affichage() {
        // exigence: NSO-PKG-META-08
        let texte = format!("{}\nfin", "x".repeat(LONGUEUR_TEXTE_SORTIE_MAX));
        let resultat = assainir_texte_j6(&texte);
        assert_eq!(resultat.chars().count(), LONGUEUR_TEXTE_SORTIE_MAX + 1);
        assert!(resultat.ends_with('…'));
        assert!(!resultat.chars().any(char::is_control));
    }

    #[test]
    fn j6_les_options_repetees_sont_refusees() {
        // exigence: BRIEF-TEST-7
        let forcer =
            analyser_arguments_paquets(&a(&["paquets", "recharger", "--forcer", "--forcer"]));
        let composants =
            analyser_arguments_paquets(&a(&["python", "etat", "--composants", "--composants"]));
        assert!(matches!(forcer, Err(ErreurNord::Usage { .. })));
        assert!(matches!(composants, Err(ErreurNord::Usage { .. })));
    }

    #[test]
    fn j6_tri_paquets_par_nom() {
        // exigence: NSO-PKG-META-08
        let paquets = vec![
            ResumePaquet {
                nom: "zeta".to_owned(),
                version: "1".to_owned(),
                actif: true,
                erreur: None,
                avertissements: Vec::new(),
                composants: Vec::new(),
            },
            ResumePaquet {
                nom: "alpha".to_owned(),
                version: "1".to_owned(),
                actif: true,
                erreur: None,
                avertissements: Vec::new(),
                composants: Vec::new(),
            },
        ];
        let texte = formater_liste_paquets(&{
            let mut tries = paquets;
            tries.sort_by(|a, b| a.nom.cmp(&b.nom));
            tries
        });
        assert!(texte.starts_with("alpha  1  actif\nzeta  1  actif\n"));
    }

    #[test]
    fn j6_tri_vms_par_nom_et_masque_les_champs_non_exposes() {
        // exigence: NSO-PYAPI-VM-08
        let vms = vec![
            ResumeVm {
                nom: "vm-z".to_owned(),
                statut: "prete".to_owned(),
                relances: 0,
                paquets: vec!["p".to_owned()],
                derniere_erreur: None,
                composants: Vec::new(),
            },
            ResumeVm {
                nom: "vm-a".to_owned(),
                statut: "arretee".to_owned(),
                relances: 1,
                paquets: vec!["q".to_owned()],
                derniere_erreur: None,
                composants: Vec::new(),
            },
        ];
        let mut tries = vms;
        tries.sort_by(|a, b| a.nom.cmp(&b.nom));
        let texte = formater_etat_vms(&tries, false);
        assert!(texte.starts_with("vm-a  arretee  relances 1  paquets q\n"));
        assert!(!texte.contains("jeton"));
        assert!(!texte.contains("socket"));
    }
}

/// Commandes d'exploitation disponibles au jalon J7.
#[derive(Clone, PartialEq, Eq)]
pub enum CommandeJ7 {
    /// Liste les alarmes après filtrage NACM.
    AlarmesLister {
        /// Filtres structurés et pagination validés avant délégation.
        filtre: FiltreAlarmesJ7,
        /// Demande une sortie JSON stable.
        json: bool,
    },
    /// Acquitte une alarme avec une justification bornée.
    AlarmeAcquitter {
        /// Clé opaque de l'alarme.
        cle: String,
        /// Justification, jamais recopiée dans un journal non masqué.
        raison: String,
    },
    /// Ferme une alarme déjà traitée.
    AlarmeFermer {
        /// Clé opaque de l'alarme.
        cle: String,
    },
    /// Purge les alarmes fermées antérieures à l'instant fourni.
    AlarmePurger {
        /// Date RFC 3339 analysée avant exécution.
        avant: String,
    },
    /// Compacte les alarmes redondantes.
    AlarmesCompresser,
    /// Liste une page filtrée du journal d'audit.
    AuditLister {
        /// Filtres structurés et pagination validés avant délégation.
        filtre: FiltreAuditJ7,
    },
    /// Vérifie la chaîne d'intégrité du journal d'audit.
    AuditVerifier,
    /// Lance un déploiement par vagues.
    VagueLancer {
        /// Identifiant de proposition approuvée.
        proposition: String,
    },
    /// Affiche l'état courant d'une vague.
    VagueStatut {
        /// Identifiant du déploiement.
        identifiant: String,
    },
    /// Met en pause un déploiement par vagues.
    VaguePause {
        /// Identifiant du déploiement.
        identifiant: String,
    },
    /// Reprend un déploiement par vagues.
    VagueReprendre {
        /// Identifiant du déploiement.
        identifiant: String,
    },
    /// Annule un déploiement et délègue le retour à `nos-txn`.
    VagueAnnuler {
        /// Identifiant du déploiement.
        identifiant: String,
    },
    /// Identifie l'auteur de la dernière modification d'un chemin.
    HistoriqueQui {
        /// Chemin YANG à rechercher.
        chemin: String,
        /// Instant maximal RFC 3339.
        a: String,
    },
    /// Crée un brouillon de proposition.
    PropositionCreer {
        /// Fichier de modifications validé par le parseur.
        fichier: String,
    },
    /// Calcule et affiche le plan d'une proposition.
    PropositionPlan {
        /// Identifiant de proposition.
        identifiant: String,
    },
    /// Ajoute un commentaire à une proposition.
    PropositionCommenter {
        /// Identifiant de proposition.
        identifiant: String,
        /// Numéro de ligne ou absence pour un commentaire général.
        ligne: Option<usize>,
        /// Texte de commentaire borné.
        texte: String,
    },
    /// Soumet une proposition à la revue.
    PropositionSoumettre {
        /// Identifiant de proposition.
        identifiant: String,
    },
    /// Approuve une proposition en respectant la règle des quatre yeux.
    PropositionApprouver {
        /// Identifiant de proposition.
        identifiant: String,
    },
    /// Rejette une proposition avec un motif.
    PropositionRejeter {
        /// Identifiant de proposition.
        identifiant: String,
        /// Motif borné du rejet.
        motif: String,
    },
    /// Déploie une proposition déjà approuvée.
    PropositionDeployer {
        /// Identifiant de proposition.
        identifiant: String,
    },
    /// Affiche une proposition sans ses secrets éventuels.
    PropositionAfficher {
        /// Identifiant de proposition.
        identifiant: String,
    },
    /// Liste les règles de sécurité de déploiement.
    ReglesLister,
    /// Évalue un plan hors ligne sans le déployer.
    ReglesTester {
        /// Fichier de plan validé et limité avant lecture.
        fichier: String,
    },
}

impl std::fmt::Debug for CommandeJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CommandeJ7([arguments expurgés])")
    }
}

/// Résultat stable d'une commande J7.
#[derive(Clone, PartialEq, Eq)]
pub struct SortieCommande {
    /// Texte UTF-8 destiné à stdout.
    pub texte: String,
    /// Représentation JSON optionnelle destinée aux scripts.
    pub json: Option<String>,
}

/// Pagination commune aux commandes de liste; les limites sont contrôlées avant l'accès au moteur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaginationJ7 {
    /// Décalage non signé dans le résultat filtré.
    pub debut: usize,
    /// Nombre d'éléments demandé, entre 1 et 1 000.
    pub limite: usize,
}

/// Filtre structuré des alarmes pour les handlers J7.
#[derive(Clone, PartialEq, Eq)]
pub struct FiltreAlarmesJ7 {
    /// Inclure seulement les alarmes actives si vrai.
    pub actives: Option<bool>,
    /// Gravité textuelle bornée.
    pub gravite: Option<String>,
    /// Identifiant opaque d'équipement.
    pub equipement: Option<String>,
    /// Type d'alarme.
    pub type_alarme: Option<String>,
    /// Page à rendre.
    pub page: PaginationJ7,
}

impl std::fmt::Debug for FiltreAlarmesJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreAlarmesJ7([valeurs expurgées])")
    }
}

/// Filtre structuré du journal d'audit pour les handlers J7.
#[derive(Clone, PartialEq, Eq)]
pub struct FiltreAuditJ7 {
    /// Bornes RFC 3339.
    pub depuis: Option<String>,
    /// Borne RFC 3339 supérieure.
    pub jusqua: Option<String>,
    /// Utilisateur ciblé.
    pub utilisateur: Option<String>,
    /// Équipement ciblé.
    pub equipement: Option<String>,
    /// Porte nord ciblée.
    pub porte: Option<String>,
    /// Page demandée.
    pub page: PaginationJ7,
}

impl std::fmt::Debug for FiltreAuditJ7 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FiltreAuditJ7([valeurs expurgées])")
    }
}

/// Points de délégation métier distincts pour les commandes J7.
pub trait DelegueCommandesJ7 {
    /// Handler des alarmes.
    fn alarmes(
        &self,
        commande: &CommandeJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7>;
    /// Handler du journal d'audit.
    fn audit(
        &self,
        commande: &CommandeJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7>;
    /// Handler d'historique.
    fn historique(
        &self,
        commande: &CommandeJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7>;
    /// Handler des vagues de déploiement.
    fn vagues(
        &self,
        commande: &CommandeJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7>;
    /// Handler du cycle de vie des propositions.
    fn propositions(
        &self,
        commande: &CommandeJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7>;
    /// Handler des règles de sécurité.
    fn regles(
        &self,
        commande: &CommandeJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7>;
}

impl std::fmt::Debug for SortieCommande {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SortieCommande")
            .field("texte", &"[expurgé]")
            .field("json", &self.json.as_ref().map(|_| "[expurgé]"))
            .finish()
    }
}

/// Contexte authentifié d'exécution d'une commande J7.
pub struct ContexteCommande<'a> {
    /// Identité et permissions NACM figées pour la commande.
    pub session: &'a crate::nacm::SessionNacm,
    /// Moteur raccordé à l'instantané NACM de début de commande.
    pub nacm: &'a crate::nacm::MoteurNacm,
}

/// Façade des commandes d'exploitation J7.
pub struct CommandesJ7;

const ARGUMENT_J7_MAX: usize = 16 * 1024;
const NOMBRE_ARGUMENTS_J7_MAX: usize = 64;
/// Plafond strict d'éléments rendus par page J7.
pub const PAGE_J7_MAX: usize = 1_000;
/// Décalage maximal dans une liste J7, vérifié avant la requête au délégataire.
pub const PAGE_J7_OFFSET_MAX: usize = 1_000_000;
/// Plafond strict de sortie texte ou JSON d'une commande J7.
pub const SORTIE_J7_MAX: usize = 1024 * 1024;

/// Normalise les alias CLI en forme canonique avant contrôle NACM; aucun argument n'est journalisé.
pub fn normaliser_alias_j7(
    arguments: &[String],
) -> Result<Vec<String>, crate::erreurs::ErreurCommandeJ7> {
    if arguments.len() > NOMBRE_ARGUMENTS_J7_MAX
        || arguments
            .iter()
            .try_fold(0usize, |total, argument| total.checked_add(argument.len()))
            .is_none_or(|total| total > ARGUMENT_J7_MAX)
    {
        return Err(crate::erreurs::ErreurCommandeJ7::ArgumentInvalide);
    }
    if arguments.len() == 3
        && arguments[0] == "show"
        && arguments[1] == "alarms"
        && arguments[2] == "alarm-list"
    {
        return Ok(vec!["alarmes".to_owned(), "lister".to_owned()]);
    }
    Ok(arguments.to_vec())
}

impl CommandesJ7 {
    /// Autorise la commande par NACM et décrit la demande normalisée acceptée.
    pub fn executer(
        commande: CommandeJ7,
        contexte: &ContexteCommande<'_>,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7> {
        autoriser_commande_j7(&commande, contexte)?;
        let parametres = parametres_commande_j7(&commande);
        let categorie = categorie_commande_j7(&commande);
        let json_demande = serde_json::json!({
            "statut": "acceptee",
            "categorie": categorie,
            "commande": nom_commande_j7(&commande),
            "parametres": parametres,
        });
        let json_demande = serde_json::to_string(&json_demande)
            .map_err(|_| crate::erreurs::ErreurCommandeJ7::Execution)?;
        let texte = format!(
            "Demande acceptée\nCatégorie : {categorie}\nCommande : {}\nParamètres : {}",
            nom_commande_j7(&commande),
            serde_json::to_string(&parametres)
                .map_err(|_| crate::erreurs::ErreurCommandeJ7::Execution)?
        );
        let json = matches!(commande, CommandeJ7::AlarmesLister { json: true, .. })
            .then_some(json_demande);
        let taille = texte
            .len()
            .checked_add(json.as_ref().map_or(0, String::len));
        if taille.is_none_or(|taille| taille > SORTIE_J7_MAX) {
            return Err(crate::erreurs::ErreurCommandeJ7::ArgumentInvalide);
        }
        Ok(SortieCommande { texte, json })
    }

    /// Autorise puis délègue une commande J7 au moteur métier fourni par l'assembleur.
    pub fn executer_avec_delegue(
        commande: CommandeJ7,
        contexte: &ContexteCommande<'_>,
        delegue: &dyn DelegueCommandesJ7,
    ) -> Result<SortieCommande, crate::erreurs::ErreurCommandeJ7> {
        autoriser_commande_j7(&commande, contexte)?;
        let resultat = match &commande {
            CommandeJ7::AlarmesLister { .. }
            | CommandeJ7::AlarmeAcquitter { .. }
            | CommandeJ7::AlarmeFermer { .. }
            | CommandeJ7::AlarmePurger { .. }
            | CommandeJ7::AlarmesCompresser => delegue.alarmes(&commande),
            CommandeJ7::AuditLister { .. } | CommandeJ7::AuditVerifier => delegue.audit(&commande),
            CommandeJ7::HistoriqueQui { .. } => delegue.historique(&commande),
            CommandeJ7::VagueLancer { .. }
            | CommandeJ7::VagueStatut { .. }
            | CommandeJ7::VaguePause { .. }
            | CommandeJ7::VagueReprendre { .. }
            | CommandeJ7::VagueAnnuler { .. } => delegue.vagues(&commande),
            CommandeJ7::PropositionCreer { .. }
            | CommandeJ7::PropositionPlan { .. }
            | CommandeJ7::PropositionCommenter { .. }
            | CommandeJ7::PropositionSoumettre { .. }
            | CommandeJ7::PropositionApprouver { .. }
            | CommandeJ7::PropositionRejeter { .. }
            | CommandeJ7::PropositionDeployer { .. }
            | CommandeJ7::PropositionAfficher { .. } => delegue.propositions(&commande),
            CommandeJ7::ReglesLister | CommandeJ7::ReglesTester { .. } => delegue.regles(&commande),
        }?;
        let taille = resultat
            .texte
            .len()
            .checked_add(resultat.json.as_ref().map_or(0, String::len));
        if taille.is_none_or(|taille| taille > SORTIE_J7_MAX) {
            return Err(crate::erreurs::ErreurCommandeJ7::Execution);
        }
        Ok(resultat)
    }
}

fn categorie_commande_j7(commande: &CommandeJ7) -> &'static str {
    match commande {
        CommandeJ7::AlarmesLister { .. }
        | CommandeJ7::AlarmeAcquitter { .. }
        | CommandeJ7::AlarmeFermer { .. }
        | CommandeJ7::AlarmePurger { .. }
        | CommandeJ7::AlarmesCompresser => "alarmes",
        CommandeJ7::AuditLister { .. } | CommandeJ7::AuditVerifier => "audit",
        CommandeJ7::HistoriqueQui { .. } => "historique",
        CommandeJ7::VagueLancer { .. }
        | CommandeJ7::VagueStatut { .. }
        | CommandeJ7::VaguePause { .. }
        | CommandeJ7::VagueReprendre { .. }
        | CommandeJ7::VagueAnnuler { .. } => "deploiement",
        CommandeJ7::PropositionCreer { .. }
        | CommandeJ7::PropositionPlan { .. }
        | CommandeJ7::PropositionCommenter { .. }
        | CommandeJ7::PropositionSoumettre { .. }
        | CommandeJ7::PropositionApprouver { .. }
        | CommandeJ7::PropositionRejeter { .. }
        | CommandeJ7::PropositionDeployer { .. }
        | CommandeJ7::PropositionAfficher { .. } => "proposition",
        CommandeJ7::ReglesLister | CommandeJ7::ReglesTester { .. } => "regles",
    }
}

fn parametres_commande_j7(commande: &CommandeJ7) -> serde_json::Value {
    use serde_json::json;

    match commande {
        CommandeJ7::AlarmesLister {
            filtre,
            json: sortie_json,
        } => json!({
            "actives": filtre.actives,
            "gravite": filtre.gravite,
            "equipement": filtre.equipement,
            "type_alarme": filtre.type_alarme,
            "page": { "debut": filtre.page.debut, "limite": filtre.page.limite },
            "json": sortie_json,
        }),
        CommandeJ7::AlarmeAcquitter { cle, raison } => json!({ "cle": cle, "raison": raison }),
        CommandeJ7::AlarmeFermer { cle } => json!({ "cle": cle }),
        CommandeJ7::AlarmePurger { avant } => json!({ "avant": avant }),
        CommandeJ7::AlarmesCompresser | CommandeJ7::AuditVerifier | CommandeJ7::ReglesLister => {
            json!({})
        }
        CommandeJ7::AuditLister { filtre } => json!({
            "depuis": filtre.depuis,
            "jusqua": filtre.jusqua,
            "utilisateur": filtre.utilisateur,
            "equipement": filtre.equipement,
            "porte": filtre.porte,
            "page": { "debut": filtre.page.debut, "limite": filtre.page.limite },
        }),
        CommandeJ7::VagueLancer { proposition } => json!({ "proposition": proposition }),
        CommandeJ7::VagueStatut { identifiant }
        | CommandeJ7::VaguePause { identifiant }
        | CommandeJ7::VagueReprendre { identifiant }
        | CommandeJ7::VagueAnnuler { identifiant }
        | CommandeJ7::PropositionPlan { identifiant }
        | CommandeJ7::PropositionSoumettre { identifiant }
        | CommandeJ7::PropositionApprouver { identifiant }
        | CommandeJ7::PropositionDeployer { identifiant }
        | CommandeJ7::PropositionAfficher { identifiant } => json!({ "identifiant": identifiant }),
        CommandeJ7::HistoriqueQui { chemin, a } => json!({ "chemin": chemin, "a": a }),
        CommandeJ7::PropositionCreer { fichier } | CommandeJ7::ReglesTester { fichier } => {
            json!({ "fichier": fichier })
        }
        CommandeJ7::PropositionCommenter {
            identifiant,
            ligne,
            texte,
        } => json!({ "identifiant": identifiant, "ligne": ligne, "texte": texte }),
        CommandeJ7::PropositionRejeter { identifiant, motif } => {
            json!({ "identifiant": identifiant, "motif": motif })
        }
    }
}

fn autoriser_commande_j7(
    commande: &CommandeJ7,
    contexte: &ContexteCommande<'_>,
) -> Result<(), crate::erreurs::ErreurCommandeJ7> {
    if !arguments_j7_valides(commande) {
        return Err(crate::erreurs::ErreurCommandeJ7::ArgumentInvalide);
    }
    let demande = crate::nacm::DemandeNacm {
        module: "nos-north".to_owned(),
        chemin_ou_operation: nom_commande_j7(commande).to_owned(),
        acces: crate::nacm::TypeAcces::Exec,
        default_deny_all: false,
        commande_tokenisee: None,
        type_regle: Some(crate::nacm::TypeRegleNacm::OperationProtocole),
        default_deny_write: false,
        close_session: false,
        operation_protegee: false,
        module_annonce: true,
    };
    match contexte
        .nacm
        .autoriser_operation(contexte.session, &demande)
    {
        Ok(crate::nacm::DecisionNacm::Permis) => Ok(()),
        Ok(crate::nacm::DecisionNacm::Refuse) | Err(_) => {
            Err(crate::erreurs::ErreurCommandeJ7::AccesRefuse)
        }
    }
}

fn arguments_j7_valides(commande: &CommandeJ7) -> bool {
    let textes: &[&str] = match commande {
        CommandeJ7::AlarmesLister { filtre, .. } => {
            return filtre.page.debut <= PAGE_J7_OFFSET_MAX
                && (1..=PAGE_J7_MAX).contains(&filtre.page.limite)
                && [
                    filtre.gravite.as_deref(),
                    filtre.equipement.as_deref(),
                    filtre.type_alarme.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|valeur| valeur.len() <= ARGUMENT_J7_MAX);
        }
        CommandeJ7::AlarmeAcquitter { cle, raison } => &[cle, raison],
        CommandeJ7::AlarmeFermer { cle } => &[cle],
        CommandeJ7::AlarmePurger { avant } => &[avant],
        CommandeJ7::AlarmesCompresser | CommandeJ7::AuditVerifier | CommandeJ7::ReglesLister => &[],
        CommandeJ7::AuditLister { filtre } => {
            let dates_valides = match (filtre.depuis.as_deref(), filtre.jusqua.as_deref()) {
                (Some(depuis), Some(jusqua)) => {
                    matches!(
                        (analyser_instant(depuis), analyser_instant(jusqua)),
                        (Ok(debut), Ok(fin)) if fin >= debut
                    )
                }
                (Some(depuis), None) => analyser_instant(depuis).is_ok(),
                (None, Some(jusqua)) => analyser_instant(jusqua).is_ok(),
                (None, None) => true,
            };
            return dates_valides
                && filtre.page.debut <= PAGE_J7_OFFSET_MAX
                && (1..=PAGE_J7_MAX).contains(&filtre.page.limite)
                && [
                    filtre.depuis.as_deref(),
                    filtre.jusqua.as_deref(),
                    filtre.utilisateur.as_deref(),
                    filtre.equipement.as_deref(),
                    filtre.porte.as_deref(),
                ]
                .into_iter()
                .flatten()
                .all(|valeur| valeur.len() <= ARGUMENT_J7_MAX);
        }
        CommandeJ7::VagueLancer { proposition } => &[proposition],
        CommandeJ7::VagueStatut { identifiant }
        | CommandeJ7::VaguePause { identifiant }
        | CommandeJ7::VagueReprendre { identifiant }
        | CommandeJ7::VagueAnnuler { identifiant }
        | CommandeJ7::PropositionPlan { identifiant }
        | CommandeJ7::PropositionSoumettre { identifiant }
        | CommandeJ7::PropositionApprouver { identifiant }
        | CommandeJ7::PropositionDeployer { identifiant }
        | CommandeJ7::PropositionAfficher { identifiant } => &[identifiant],
        CommandeJ7::HistoriqueQui { chemin, a } => {
            if chemin.is_empty() || analyser_instant(a).is_err() {
                return false;
            }
            &[chemin, a]
        }
        CommandeJ7::PropositionCreer { fichier } | CommandeJ7::ReglesTester { fichier } => {
            &[fichier]
        }
        CommandeJ7::PropositionCommenter {
            identifiant, texte, ..
        } => &[identifiant, texte],
        CommandeJ7::PropositionRejeter { identifiant, motif } => &[identifiant, motif],
    };
    textes
        .iter()
        .all(|texte| !texte.is_empty() && texte.len() <= ARGUMENT_J7_MAX)
}

fn nom_commande_j7(commande: &CommandeJ7) -> &'static str {
    match commande {
        CommandeJ7::AlarmesLister { .. } => "alarmes lister",
        CommandeJ7::AlarmeAcquitter { .. } => "alarmes acquitter",
        CommandeJ7::AlarmeFermer { .. } => "alarmes fermer",
        CommandeJ7::AlarmePurger { .. } => "alarmes purger",
        CommandeJ7::AlarmesCompresser => "alarmes compresser",
        CommandeJ7::AuditLister { .. } => "audit lister",
        CommandeJ7::AuditVerifier => "audit verifier",
        CommandeJ7::VagueLancer { .. } => "deploiement lancer",
        CommandeJ7::VagueStatut { .. } => "deploiement statut",
        CommandeJ7::VaguePause { .. } => "deploiement pause",
        CommandeJ7::VagueReprendre { .. } => "deploiement reprendre",
        CommandeJ7::VagueAnnuler { .. } => "deploiement annuler",
        CommandeJ7::HistoriqueQui { .. } => "historique qui",
        CommandeJ7::PropositionCreer { .. } => "proposition creer",
        CommandeJ7::PropositionPlan { .. } => "proposition plan",
        CommandeJ7::PropositionCommenter { .. } => "proposition commenter",
        CommandeJ7::PropositionSoumettre { .. } => "proposition soumettre",
        CommandeJ7::PropositionApprouver { .. } => "proposition approuver",
        CommandeJ7::PropositionRejeter { .. } => "proposition rejeter",
        CommandeJ7::PropositionDeployer { .. } => "proposition deployer",
        CommandeJ7::PropositionAfficher { .. } => "proposition afficher",
        CommandeJ7::ReglesLister => "regles lister",
        CommandeJ7::ReglesTester { .. } => "regles tester",
    }
}

#[cfg(test)]
mod tests_j7 {
    use super::{
        CommandeJ7, CommandesJ7, ContexteCommande, DelegueCommandesJ7, FiltreAuditJ7, PaginationJ7,
        SortieCommande, nom_commande_j7, normaliser_alias_j7,
    };
    use crate::erreurs::ErreurCommandeJ7;
    use crate::nacm::{DecisionNacm, MoteurNacm, ReglesEnVigueur, SessionNacm};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DelegueTest(AtomicUsize);

    impl DelegueCommandesJ7 for DelegueTest {
        fn alarmes(&self, _: &CommandeJ7) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.reponse()
        }
        fn audit(&self, _: &CommandeJ7) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.reponse()
        }
        fn historique(&self, _: &CommandeJ7) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.reponse()
        }
        fn vagues(&self, _: &CommandeJ7) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.reponse()
        }
        fn propositions(&self, _: &CommandeJ7) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.reponse()
        }
        fn regles(&self, _: &CommandeJ7) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.reponse()
        }
    }

    impl DelegueTest {
        fn reponse(&self) -> Result<SortieCommande, ErreurCommandeJ7> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(SortieCommande {
                texte: "résultat délégué".to_owned(),
                json: None,
            })
        }
    }

    fn contexte(exec_defaut: DecisionNacm) -> (SessionNacm, MoteurNacm) {
        let session = SessionNacm::authentifiee("operateur-test".to_owned(), Vec::new());
        let moteur = MoteurNacm::charger(
            ReglesEnVigueur {
                generation: 1,
                actif: true,
                configuration_operationnelle: true,
                groupes_externes_actifs: false,
                exec_defaut,
                lecture_defaut: DecisionNacm::Refuse,
                ecriture_defaut: DecisionNacm::Refuse,
                listes: Vec::new(),
            },
            None,
        )
        .unwrap_or_else(|_| unreachable!("configuration statique de test"));
        (session, moteur)
    }

    #[test]
    fn chaque_commande_j7_a_un_nom_de_controle_stable() {
        assert_eq!(
            nom_commande_j7(&CommandeJ7::AuditVerifier),
            "audit verifier"
        );
    }

    #[test]
    fn autorisation_precede_la_delegation_et_rend_sa_sortie() {
        let (session, moteur) = contexte(DecisionNacm::Permis);
        let contexte = ContexteCommande {
            session: &session,
            nacm: &moteur,
        };
        let delegue = DelegueTest(AtomicUsize::new(0));
        let resultat =
            CommandesJ7::executer_avec_delegue(CommandeJ7::AuditVerifier, &contexte, &delegue);
        assert_eq!(
            resultat.map(|sortie| sortie.texte),
            Ok("résultat délégué".to_owned())
        );
        assert_eq!(delegue.0.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refus_nacm_ne_lance_pas_le_delegataire() {
        let (session, moteur) = contexte(DecisionNacm::Refuse);
        let contexte = ContexteCommande {
            session: &session,
            nacm: &moteur,
        };
        let delegue = DelegueTest(AtomicUsize::new(0));
        let resultat =
            CommandesJ7::executer_avec_delegue(CommandeJ7::AuditVerifier, &contexte, &delegue);
        assert_eq!(resultat, Err(ErreurCommandeJ7::AccesRefuse));
        assert_eq!(delegue.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn alias_alarm_list_est_normalise_et_les_arguments_sont_bornes() {
        let alias = vec![
            "show".to_owned(),
            "alarms".to_owned(),
            "alarm-list".to_owned(),
        ];
        assert_eq!(
            normaliser_alias_j7(&alias),
            Ok(vec!["alarmes".to_owned(), "lister".to_owned()])
        );

        let trop_long = vec!["x".repeat(16 * 1024 + 1)];
        assert_eq!(
            normaliser_alias_j7(&trop_long),
            Err(ErreurCommandeJ7::ArgumentInvalide)
        );
    }

    #[test]
    fn filtre_audit_refuse_dates_invalides_avant_nacm() {
        let (session, moteur) = contexte(DecisionNacm::Permis);
        let contexte = ContexteCommande {
            session: &session,
            nacm: &moteur,
        };
        let commande = CommandeJ7::AuditLister {
            filtre: FiltreAuditJ7 {
                depuis: Some("date invalide".to_owned()),
                jusqua: None,
                utilisateur: None,
                equipement: None,
                porte: None,
                page: PaginationJ7 {
                    debut: 0,
                    limite: 10,
                },
            },
        };
        assert_eq!(
            CommandesJ7::executer(commande, &contexte),
            Err(ErreurCommandeJ7::ArgumentInvalide)
        );
    }

    #[test]
    fn execution_autorisee_rend_la_demande_canonique_sans_resultat_metier() {
        let (session, moteur) = contexte(DecisionNacm::Permis);
        let contexte = ContexteCommande {
            session: &session,
            nacm: &moteur,
        };
        let resultat = CommandesJ7::executer(
            CommandeJ7::AlarmesLister {
                filtre: super::FiltreAlarmesJ7 {
                    actives: Some(true),
                    gravite: Some("majeure".to_owned()),
                    equipement: Some("routeur-7".to_owned()),
                    type_alarme: Some("lien".to_owned()),
                    page: PaginationJ7 {
                        debut: 4,
                        limite: 25,
                    },
                },
                json: true,
            },
            &contexte,
        );
        let Ok(sortie) = resultat else {
            panic!("la demande autorisée doit être acceptée");
        };
        assert!(sortie.texte.contains("Catégorie : alarmes"));
        assert!(sortie.texte.contains("alarmes lister"));
        assert!(sortie.texte.contains("routeur-7"));
        assert!(!sortie.texte.contains("fausse alarme"));
        let Some(json) = sortie.json else {
            panic!("--json doit rendre la demande structurée");
        };
        let valeur: serde_json::Value = serde_json::from_str(&json)
            .unwrap_or_else(|_| panic!("le JSON de demande doit être valide"));
        assert_eq!(valeur["statut"], "acceptee");
        assert_eq!(valeur["commande"], "alarmes lister");
        assert_eq!(valeur["parametres"]["page"]["debut"], 4);
        assert_eq!(valeur["parametres"]["equipement"], "routeur-7");
    }
}

#[cfg(test)]
mod tests_j8 {
    use super::CodeSortie;

    #[test]
    fn codes_j8_occupent_la_plage_reservee() {
        assert_eq!(CodeSortie::PasMeneur.valeur(), 20);
        assert_eq!(CodeSortie::DelaiDepasse.valeur(), 23);
    }
}
