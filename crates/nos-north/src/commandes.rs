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
use std::path::PathBuf;
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_devices::ecarts::RapportEcarts;
use nos_devices::inventaire::Equipement;
use nos_devices::synchro::RapportSynchro;
use nos_store::historique::{DetailCommit, ResumeCommit};
use nos_store::moteur::{Horodatage, IdEquipement, NumeroCommit};
use nos_txn::application::RapportApplication;
use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
use nos_txn::suivi::{EtatTransaction, TransactionInachevee};
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurNord;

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
/// | 9 | `EquipementInconnu` | équipement inconnu, doublon, profil inconnu, copie absente |
/// | 10 | `EffetInconnu` | effet inconnu sur l'équipement : lancer `check-sync` |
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
    /// 9 : équipement inconnu, doublon, profil inconnu, équipement sans copie.
    EquipementInconnu = 9,
    /// 10 : effet sur l'équipement inconnu (`commit` sans réponse) : lancer `check-sync`.
    EffetInconnu = 10,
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
/// (WP127) ; `nos-north` ne fait que les reconnaître et les ignorer dans [`analyser_arguments`].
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
    let _ = args;
    unimplemented!("WP125")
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
    let _ = args;
    unimplemented!("WP125")
}

/// Texte de l'aide : la grammaire complète (toutes les commandes, les options globales), un exemple
/// par famille. Contient le mot `equipement`. Texte fixe, décrit dans la proposition WP107. Écrit par
/// `executer` sur la sortie standard pour `Commande::Aide` (code 0).
///
/// ```no_run
/// assert!(nos_north::commandes::aide().contains("equipement"));
/// ```
pub fn aide() -> String {
    unimplemented!("WP125")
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
/// let args: Vec<String> = ["bidule"].map(String::from).to_vec();
/// let (mut sortie, mut erreurs) = (Vec::new(), Vec::new());
/// let code = executer(&args, moteur, &mut sortie, &mut erreurs).await;
/// assert_eq!(code, CodeSortie::Usage);
/// assert!(String::from_utf8_lossy(&erreurs).contains("bidule"));
/// # }
/// ```
pub async fn executer<M: Moteur>(
    args: &[String],
    moteur: &M,
    sortie: &mut dyn std::io::Write,
    erreurs: &mut dyn std::io::Write,
) -> CodeSortie {
    let _ = (args, moteur, sortie, erreurs);
    unimplemented!("WP125")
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
/// `nos-txn`). Pour les erreurs d'utilisation, une ligne finale `voir : nos-server aide`.
///
/// ```no_run
/// use nos_north::commandes::texte_erreur;
/// use nos_north::erreurs::ErreurNord;
///
/// let e = ErreurNord::Usage { message: "commande inconnue « bidule »".to_owned() };
/// assert!(texte_erreur(&e, &[]).contains("bidule"));
/// ```
pub fn texte_erreur(erreur: &ErreurNord, a_resoudre: &[TransactionInachevee]) -> String {
    let _ = (erreur, a_resoudre);
    unimplemented!("WP125")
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

/// Horodatage en UTC au format `AAAA-MM-JJTHH:MM:SSZ` (les millisecondes sont tronquées).
///
/// ```no_run
/// use nos_north::commandes::formater_horodatage;
/// use nos_store::moteur::Horodatage;
///
/// assert_eq!(formater_horodatage(Horodatage(1_700_000_000_000)), "2023-11-14T22:13:20Z");
/// ```
pub fn formater_horodatage(horodatage: Horodatage) -> String {
    let _ = horodatage;
    unimplemented!("WP125")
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
    let _ = message;
    unimplemented!("WP125")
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
    let _ = resume;
    unimplemented!("WP125")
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
    let _ = transaction;
    unimplemented!("WP125")
}
