//! Application d'un plan à un équipement (contrat de WP106, réalisation WP124).
//!
//! [`appliquer_plan`] contrôle l'équipement, envoie **exactement** les octets du plan, vérifie par
//! relecture, puis enregistre la nouvelle config. La copie de config n'est écrite qu'**après** la
//! confirmation de l'équipement : le magasin ne contient jamais un état que l'équipement n'a pas
//! accepté (`NSO-TXN-ATOMIQUE-02`). Un marqueur d'intention écrit avant la connexion permet de
//! retrouver une transaction interrompue.
//!
//! # Ordre exact
//!
//! Sans connexion (étendue `controle_plan`), dans cet ordre :
//!
//! 1. `plan.equipement == eq.id`, sinon [`ErreurTxn::EquipementDifferent`] ;
//! 2. `options.auteur` non vide (sinon `Stockage(IdentifiantInvalide)`, la même erreur que le magasin
//!    donnerait à la fin, mais avant tout envoi) ; `options.schema.empreinte()` égale à
//!    `plan.empreinte_schema` (sinon `Donnees(SchemaDifferent)`) ;
//! 3. `empreinte_attendue` (si donnée) égale à `plan.empreinte`, sinon `EmpreinteDifferente` ;
//! 4. `magasin.lire_config(&plan.equipement, &options.schema)` : copie absente ou version
//!    différente de `plan.version_base` → `PlanPerime` ; erreur du magasin → `Stockage` ; la copie lue
//!    (A) est gardée pour le contrôle de synchro et le commit final ;
//! 5. plan vide → `RapportApplication { resultat: RienAFaire, .. }` ; aucune connexion, aucun commit ;
//! 6. `transactions_inachevees(magasin, Some(&eq.id))` non vide (début sans fin, ou échec
//!    `incertain` / `modifie` non clos) → `TransactionInachevee` ;
//! 7. `Inventaire::cible_ssh(eq)` (variable d'identifiants absente → `Equipement`) : local, sans
//!    étendue propre, dans `controle_plan` ;
//! 8. **marqueur de début** : commit du magasin **sans changement**, message
//!    [`crate::suivi::message_debut`], auteur et horodatage des options. Échec →
//!    `Stockage` (effet `Inchange`, rien n'a été envoyé) ;
//!
//! puis, avec connexion :
//!
//! 9. `connecteur.ouvrir(&cible, Some(observateur))`, **un seul** span `connexion` par application ;
//!    échec → `EchecEquipement { etape:
//!    "connexion", effet: Inchange }` ;
//! 10. les `etapes` du plan, une à une, dans l'ordre :
//!     - `ControlerSynchro` : `lire_config_equipement(&plan.equipement, &mut session,
//!       &options.reglages, &options.schema)` (même décodage que M5, racines du profil), puis
//!       `comparer(&copie A, &lue, plan.mode_defauts)` (WP105). Différence non vide → `HorsSynchro`.
//!       Erreur de lecture : `Connexion { source }` → `EchecEquipement { etape: "controle_synchro",
//!       effet: Inchange }` ; `Donnees { source }` → `EchecEquipement` avec
//!       `ErreurConnexion::Donnees(source)` ; autre → `Equipement` ; toujours `Inchange` ;
//!     - `Editer` envoie `plan.charge` tel quel avec `OptionsEdition { operation_defaut:
//!       Some(plan.operation_defaut), test: None, erreur: None }` ;
//! 11. **relecture** juste après l'étape du point d'effet ([`crate::plan::indice_point_effet`]) et **avant** tout
//!     `Deverrouiller` du plan : `lire_config_equipement` (mêmes arguments), puis
//!     `comparer(&plan.voulue, &lue, plan.mode_defauts)`. Les étapes restantes (`Deverrouiller`)
//!     suivent. Une erreur de la relecture, **y compris `ErreurDonnees`**, devient
//!     `ApplicationNonVerifiee { source: ErreurEquipement }` (une `ErreurDonnees` est rangée dans
//!     `ErreurEquipement::Donnees`) ; jamais une variante « avant contact » ;
//! 12. fermeture de la session (`close-session`, une seule fois, sur tous les chemins ; une erreur de
//!     fermeture est un `WARN` sans effet) ;
//! 13. différence de la comparaison non vide → `VerificationEchouee { difference }` (de la config
//!     voulue vers la relecture) ;
//! 14. différence vide → commit du magasin : `NouveauCommit { auteur, message:
//!     message_de_commit(&options.message, plan.id), horodatage, changements: [Config { equipement,
//!     base: Some(plan.version_base), difference: diff(A, lue) }] }`. Copie et version sont écrites
//!     ensemble par le magasin (M1). Succès → `Applique(numero)` ; ce commit clôt aussi le marqueur.
//!     Échec → `CopieNonEnregistree`.
//!
//! Sur **chaque** échec après l'étape 8, un commit de clôture ([`crate::suivi::message_echec`],
//! sans changement) est écrit **au mieux** (une erreur d'écriture est un `WARN`, elle ne remplace
//! pas l'erreur d'origine). Un échec rendu à l'appelant est donc toujours enregistré avec son effet ;
//! une transaction dont le début n'a aucune fin est inachevée (arrêt brutal ou futur abandonné). Une
//! transaction inachevée, ou terminée par un échec `incertain` / `modifie`, reste à résoudre jusqu'à
//! une clôture **explicite** (`cloturer_transactions_inachevees`, appelée par `sync-from` et par
//! `equipement <id> acquitter`).
//!
//! Le commit final se fait avec `diff(A, lue)` et **non** `plan.difference` : cette dernière est
//! calculée entre formes normalisées (sans valeurs par défaut) et ne s'applique pas toujours,
//! strictement, à une copie qui contient des valeurs par défaut ; `diff(A, lue)` s'applique par
//! construction. Conséquence (invariant P7) : après `Applique`, la copie est **égale à la relecture**,
//! c'est-à-dire à ce que `synchroniser_depuis` aurait écrit, et `check-sync` répond `EnPhase`.
//!
//! # Séquences par type de datastore
//!
//! Cible `candidate` (toujours avec verrou), avec `validate` (messages de `nos-connect` §2.3) :
//!
//! ```text
//! (hello)  lock(candidate)  get-config(running)  edit-config(candidate, charge)  validate(candidate)
//!          commit  get-config(running)  unlock(candidate)  close-session
//! ```
//!
//! Cible `running` sans verrou : `(hello) get-config edit-config(running, charge) get-config
//! close-session`. Avec verrou : `lock(running)` avant le premier `get-config`, `unlock(running)`
//! après la relecture.
//!
//! # Point d'effet et nettoyage
//!
//! Le **point d'effet** est l'envoi de `commit` (cible `candidate`) ou de `edit-config` (cible
//! `running`) : [`crate::plan::indice_point_effet`]. Avant lui, un échec laisse `running` intact ; après lui,
//! plus rien n'est annulé.
//!
//! - échec **avant** le point d'effet : [`nettoyage_apres_echec`] (`discard-changes` si `candidate`
//!   a été touché, puis `unlock`), seulement si `session.est_utilisable()` ; sinon la fermeture rend
//!   le verrou et, `candidate` étant toujours verrouillé, les changements non validés sont abandonnés
//!   (RFC 6241 §8.3.5.2) ;
//! - échec **du** point d'effet : voir [`crate::erreurs::EffetSurEquipement::pour_echec`] : `<rpc-error>` sur
//!   `commit` → `running` inchangé (`RFC6241-8.3.4.1-MUST-1`), nettoyage ; sinon `Incertain`,
//!   aucun nettoyage possible (session inutilisable), session fermée ;
//! - échec d'un `unlock` du plan **après** la relecture, ou d'un `unlock` / `discard-changes` de
//!   nettoyage : avertissement (`WARN`, [`RapportApplication::avertissements`] sur un succès) ; la
//!   fermeture de la session rend le verrou ;
//! - jamais de nouvelle tentative automatique d'une étape qui modifie l'équipement.
//!
//! Dans tous les cas d'échec la copie de config est **inchangée** et l'erreur rendue dit si
//! l'équipement l'est ([`ErreurTxn::effet_sur_equipement`]).
//!
//! # Pannes
//!
//! | Panne | Équipement | Copie | Issue | Remède |
//! |---|---|---|---|---|
//! | marqueur de début refusé par le magasin | inchangé (rien d'envoyé) | inchangée | `Stockage` | rouvrir le magasin |
//! | connexion impossible, clé d'hôte, authentification | inchangé | inchangée | `EchecEquipement(connexion)`, `Inchange` | corriger, relancer |
//! | délai ou refus sur `lock` | inchangé | inchangée | `EchecEquipement(verrou)`, `Inchange` ; session fermée (délai) ou `<rpc-error>` sans nettoyage de verrou | relancer |
//! | lecture de contrôle différente de la copie | inchangé | inchangée | `HorsSynchro` ; `unlock` | `sync-from`, nouveau plan |
//! | lecture de contrôle illisible (coupure, XML, hors schéma) | inchangé | inchangée | `EchecEquipement(controle_synchro)`, `Inchange` | relancer |
//! | `<rpc-error>` à `edit-config` ou `validate` | inchangé | inchangée | `EchecEquipement`, `Inchange` ; `discard-changes` puis `unlock` | corriger |
//! | coupure ou délai à `edit-config` ou `validate` | inchangé (verrou rendu à la fermeture, `candidate` abandonné) | inchangée | `EchecEquipement`, `Inchange` | relancer |
//! | `discard-changes` de nettoyage échoue | inchangé | inchangée | l'erreur d'origine ; `WARN` ; `unlock` tenté puis fermeture (le verrou rendu abandonne `candidate`) | relancer |
//! | `unlock` de nettoyage échoue | inchangé | inchangée | l'erreur d'origine ; `WARN` ; fermeture | relancer |
//! | `commit` refusé (`<rpc-error>`) | inchangé | inchangée | `EchecEquipement(commit)`, `Inchange` | corriger |
//! | `commit` sans réponse exploitable (délai, coupure) | **peut-être modifié** | inchangée | `EchecEquipement(commit)`, `Incertain` ; clôture « effet incertain » | `check-sync`, puis `sync-from` si écart |
//! | `commit` confirmé, relecture impossible | modifié | inchangée | `ApplicationNonVerifiee` | `sync-from` |
//! | `commit` confirmé, relecture décodable mais `ErreurDonnees` | modifié | inchangée | `ApplicationNonVerifiee` (`ErreurEquipement::Donnees`) | `sync-from` |
//! | relecture différente de la config voulue | modifié | inchangée | `VerificationEchouee` | `compare-config`, `sync-from` |
//! | `unlock` du plan échoue après la relecture | modifié et vérifié | écrite | succès avec avertissement | aucun |
//! | magasin : `BaseObsolete`, `Donnees`, `SchemaIncompatible` | modifié, vérifié | **certainement** inchangée | `CopieNonEnregistree` | `sync-from` |
//! | magasin : disque plein, `Moteur` « à rouvrir », `Io` | modifié, vérifié | **à relire** après réouverture (ancienne ou nouvelle, jamais intermédiaire) | `CopieNonEnregistree` | rouvrir, `check-sync` |
//! | arrêt brutal entre la confirmation et le commit final | modifié | inchangée | rien d'envoyé à l'appelant ; marqueur de début sans fin | `transactions_inachevees`, `check-sync`, `sync-from` (qui clôt) ; `appliquer_plan` refuse (`TransactionInachevee`) |
//! | deux `appliquer_plan` simultanés sur le même équipement | le second : `lock` refusé (`LockDenied`) | inchangée par le second | `EchecEquipement(verrou)` ; ou, dans la fenêtre avant le marqueur, `TransactionInachevee` pour le second ; ou `CopieNonEnregistree(BaseObsolete)` si le verrou n'a pas joué (cible `running` sans verrou) | relancer |
//!
//! `NSO-TXN-ATOMIQUE-03` (« réponse d'erreur et absence de réponse traitées de la même façon ») n'est
//! tenu que **partiellement** : la copie de config n'est jamais écrite dans les deux cas, et l'erreur est
//! typée ; le retour en arrière **de l'équipement** sur silence n'existe pas en J1 (il demande le commit
//! confirmé, J2, WP217) : l'erreur le dit (`Incertain`) au lieu de le taire.
//!
//! # Annulation du futur
//!
//! Dès le point d'effet, `appliquer_plan` arme une **garde `Drop`** : si le futur est abandonné avant
//! la fin de la relecture, la garde émet un événement `ERROR` (`effet = incertain`, `etape` = étape
//! en cours, `equipement`) et n'écrit **pas** de clôture (le marqueur de début reste sans clôture :
//! la transaction est inachevée, visible par `transactions_inachevees`). La session est détruite (le
//! transport se ferme, le verrou est rendu). Le commit du magasin est un appel bloquant sans point
//! d'attente : une annulation ne peut pas le couper en deux. Aucune tâche détachée n'est lancée.
//!
//! # Réutilisation et délais
//!
//! Une connexion par application (J1). Aucun délai global : chaque opération a le délai `reponse` du
//! profil (`DelaiDepasse`).
//!
//! ```no_run
//! use nos_connect::netconf_client::Connecteur;
//! use nos_devices::inventaire::Equipement;
//! use nos_store::moteur::Magasin;
//! use nos_txn::application::{appliquer_plan, OptionsApplication, ResultatApplication};
//! use nos_txn::plan::Plan;
//!
//! # async fn exemple<C: Connecteur>(plan: Plan, c: &C, eq: Equipement, magasin: Magasin, options: OptionsApplication)
//! #     -> Result<(), nos_txn::erreurs::ErreurTxn> {
//! let rapport = appliquer_plan(&plan, c, &eq, &magasin, &options).await?;
//! match rapport.resultat {
//!     ResultatApplication::Applique(version) => println!("version {version}"),
//!     ResultatApplication::RienAFaire => println!("rien à faire"),
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;
use std::time::Instant;

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Connecteur, ObservateurEchanges, OptionsEdition, SessionEquipement,
};
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::diff::diff;
use nos_data::erreurs::ErreurDonnees;
use nos_devices::ecarts::comparer;
use nos_devices::erreurs::ErreurEquipement;
use nos_devices::inventaire::{Equipement, Inventaire};
use nos_devices::synchro::lire_config_equipement;
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_yang::contexte::ContexteYang;
use tracing::Instrument;

use crate::erreurs::{EffetSurEquipement, ErreurTxn};
use crate::plan::{EmpreintePlan, EtapePlan, Plan, indice_point_effet};
use crate::suivi::{
    CHAMP_RESULTAT, Chronologie, ETENDUE_ABANDON, ETENDUE_COMMIT, ETENDUE_CONNEXION,
    ETENDUE_CONTROLE_PLAN, ETENDUE_CONTROLE_SYNCHRO, ETENDUE_DEVERROUILLAGE,
    ETENDUE_ENREGISTREMENT, ETENDUE_ENVOI, ETENDUE_RELECTURE, ETENDUE_VALIDATION, ETENDUE_VERROU,
    EvenementSuivi, IdTransaction, RESULTAT_APPLIQUE, RESULTAT_ECHEC, RESULTAT_RIEN_A_FAIRE,
    message_de_commit, message_debut, message_echec, transactions_inachevees,
};

/// Paramètres d'une application.
///
/// ```no_run
/// use std::sync::Arc;
/// use nos_connect::profil::ReglagesEffectifs;
/// use nos_store::moteur::Horodatage;
/// use nos_txn::application::OptionsApplication;
/// use nos_yang::contexte::ContexteYang;
///
/// # fn exemple(schema: Arc<ContexteYang>, reglages: ReglagesEffectifs) {
/// let options = OptionsApplication::nouvelles(
///     "alice",
///     "ajoute lo1",
///     Horodatage(1_700_000_000_000),
///     schema,
///     reglages,
/// );
/// assert!(options.empreinte_attendue.is_none());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct OptionsApplication {
    /// Empreinte que l'utilisateur a vue ; si elle est donnée et diffère de celle du plan,
    /// `EmpreinteDifferente` sans connexion (« j'applique ce que j'ai vu »).
    pub empreinte_attendue: Option<EmpreintePlan>,
    /// Heure du commit du magasin (fournie par l'appelant, jamais lue dans l'horloge ici).
    pub horodatage: Horodatage,
    /// Auteur du commit ; non vide.
    pub auteur: String,
    /// Message du commit ; l'identifiant de transaction y est ajouté (`message_de_commit`).
    pub message: String,
    /// Modèles de l'équipement : lecture de la copie, décodage de la relecture.
    pub schema: Arc<ContexteYang>,
    /// Réglages effectifs : `filtres_lecture` et `mode_defauts` de la relecture et de la comparaison.
    /// L'envoi, lui, ne dépend que du plan.
    pub reglages: ReglagesEffectifs,
}

impl OptionsApplication {
    /// Options sans empreinte attendue.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_connect::profil::ReglagesEffectifs;
    /// # use nos_store::moteur::Horodatage;
    /// # use nos_txn::application::OptionsApplication;
    /// # use nos_yang::contexte::ContexteYang;
    /// # fn exemple(schema: Arc<ContexteYang>, reglages: ReglagesEffectifs) {
    /// let o = OptionsApplication::nouvelles("bob", "", Horodatage(1), schema, reglages);
    /// assert_eq!(o.auteur, "bob");
    /// # }
    /// ```
    pub fn nouvelles(
        auteur: &str,
        message: &str,
        horodatage: Horodatage,
        schema: Arc<ContexteYang>,
        reglages: ReglagesEffectifs,
    ) -> OptionsApplication {
        OptionsApplication {
            empreinte_attendue: None,
            horodatage,
            auteur: auteur.to_owned(),
            message: message.to_owned(),
            schema,
            reglages,
        }
    }
}

/// Issue d'une application réussie.
///
/// ```
/// use nos_store::moteur::NumeroCommit;
/// use nos_txn::application::ResultatApplication;
///
/// assert_ne!(ResultatApplication::Applique(NumeroCommit(4)), ResultatApplication::RienAFaire);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultatApplication {
    /// Appliqué, vérifié et enregistré : numéro du commit du magasin.
    Applique(NumeroCommit),
    /// Plan vide : rien envoyé, rien enregistré.
    RienAFaire,
}

/// Un message envoyé à l'équipement, tel que passé au client (avant découpage), capturé par un
/// `ObservateurEchanges`.
///
/// ```
/// use nos_txn::application::MessageEnvoye;
///
/// let m = MessageEnvoye { etape: None, octets: b"<hello/>".to_vec() };
/// assert!(m.etape.is_none());
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct MessageEnvoye {
    /// Étape du plan qui a produit ce message (`ControlerSynchro` compris) ; `None` pour le `<hello>`,
    /// la relecture finale et `close-session`.
    pub etape: Option<EtapePlan>,
    /// Message complet (enveloppe `<rpc>` comprise). Contient la configuration envoyée : ne jamais
    /// le journaliser.
    pub octets: Vec<u8>,
}

impl std::fmt::Debug for MessageEnvoye {
    /// L'étape et la **taille** seulement : les octets contiennent la configuration et ne sont jamais
    /// affichés.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MessageEnvoye")
            .field("etape", &self.etape)
            .field("octets", &self.octets.len())
            .finish()
    }
}

/// Rapport d'une application réussie ou sans objet. Un échec est une [`ErreurTxn`], sans rapport (sa
/// chronologie se lit dans les étendues `tracing`).
///
/// Sur `Applique`, `envoye` est, dans l'ordre : le `<hello>` (`None`), un message par étape du plan
/// (`Some(étape)`), avec la relecture (`None`) insérée juste après l'étape du point d'effet et avant
/// les `Deverrouiller`, puis `close-session` (`None`). Sur `RienAFaire` : vide.
///
/// ```no_run
/// # fn exemple(rapport: nos_txn::application::RapportApplication) {
/// println!("transaction {} : {} message(s)", rapport.id, rapport.envoye.len());
/// for e in &rapport.chronologie.0 {
///     println!("{} {:?}", e.etape, e.duree);
/// }
/// # }
/// ```
#[derive(Clone)]
pub struct RapportApplication {
    /// Identifiant de la transaction (celui du plan).
    pub id: IdTransaction,
    /// Issue.
    pub resultat: ResultatApplication,
    /// Messages envoyés (voir ci-dessus).
    pub envoye: Vec<MessageEnvoye>,
    /// Étapes exécutées, avec durées.
    pub chronologie: Chronologie,
    /// Avertissements sans conséquence sur le résultat (par exemple un `unlock` refusé après un
    /// `commit` réussi). Textes sans contenu de configuration. Ajout du contrat WP106.
    pub avertissements: Vec<String>,
}

impl std::fmt::Debug for RapportApplication {
    /// Identifiant, résultat et **tailles** (nombre et total d'octets des messages, nombre
    /// d'événements et d'avertissements) : jamais le contenu des messages.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportApplication")
            .field("id", &self.id)
            .field("resultat", &self.resultat)
            .field("messages", &self.envoye.len())
            .field(
                "octets_envoyes",
                &self.envoye.iter().map(|m| m.octets.len()).sum::<usize>(),
            )
            .field("etapes_suivies", &self.chronologie.0.len())
            .field("avertissements", &self.avertissements.len())
            .finish()
    }
}

/// Une opération de nettoyage après un échec.
///
/// ```
/// use nos_data::arbre::IdDatastore;
/// use nos_txn::application::Nettoyage;
///
/// assert_ne!(Nettoyage::Abandonner, Nettoyage::Deverrouiller(IdDatastore::Candidate));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nettoyage {
    /// `discard-changes` (étendue `abandon`).
    Abandonner,
    /// `unlock` du datastore (étendue `deverrouillage`).
    Deverrouiller(IdDatastore),
}

/// Nettoyage à tenter quand l'étape d'indice `echec` de `etapes` a échoué **avant** le point d'effet
/// (fonction pure ; l'application ne l'exécute que si la session est encore utilisable) :
///
/// - `[Abandonner]` d'abord si une étape `Editer(Candidate)` figure à l'indice `echec` ou avant
///   (l'`edit-config` en échec a pu laisser `candidate` à moitié modifié) ;
/// - puis `Deverrouiller(d)` pour chaque `Verrouiller(d)` d'indice **strictement inférieur** à `echec`
///   (le verrou dont le `lock` a échoué n'a pas été pris), dans l'ordre inverse des verrous ;
/// - rien si `echec` est hors de `etapes`.
///
/// ```no_run
/// use nos_data::arbre::IdDatastore::Candidate;
/// use nos_txn::application::{nettoyage_apres_echec, Nettoyage};
/// use nos_txn::plan::EtapePlan::*;
///
/// let etapes = [Verrouiller(Candidate), Editer(Candidate), Valider(Candidate), ValiderCandidat, Deverrouiller(Candidate)];
/// assert_eq!(
///     nettoyage_apres_echec(&etapes, 2),
///     vec![Nettoyage::Abandonner, Nettoyage::Deverrouiller(Candidate)]
/// );
/// assert!(nettoyage_apres_echec(&etapes, 0).is_empty());
/// ```
pub fn nettoyage_apres_echec(etapes: &[EtapePlan], echec: usize) -> Vec<Nettoyage> {
    if echec >= etapes.len() {
        return Vec::new();
    }
    let mut nettoyages = Vec::new();
    let editer_candidate = etapes[..=echec]
        .iter()
        .any(|e| matches!(e, EtapePlan::Editer(IdDatastore::Candidate)));
    if editer_candidate {
        nettoyages.push(Nettoyage::Abandonner);
    }
    for etape in etapes[..echec].iter().rev() {
        if let EtapePlan::Verrouiller(ds) = etape {
            nettoyages.push(Nettoyage::Deverrouiller(*ds));
        }
    }
    nettoyages
}

/// Extrait l'erreur sous-jacente si l'erreur est enveloppée dans `ErreurConnexion::Operation`.
fn extraire_cause_connexion(e: ErreurConnexion) -> ErreurConnexion {
    match e {
        ErreurConnexion::Operation { source, .. } => extraire_cause_connexion(*source),
        autre => autre,
    }
}

/// Crée un span d'étape enfant du span racine `transaction`.
fn creer_span_etape(parent: &tracing::Span, nom: &'static str) -> tracing::Span {
    match nom {
        ETENDUE_CONTROLE_PLAN => tracing::info_span!(parent: parent, "controle_plan"),
        ETENDUE_ENREGISTREMENT => tracing::info_span!(parent: parent, "enregistrement"),
        ETENDUE_CONNEXION => tracing::info_span!(parent: parent, "connexion"),
        ETENDUE_VERROU => tracing::info_span!(parent: parent, "verrou"),
        ETENDUE_CONTROLE_SYNCHRO => tracing::info_span!(parent: parent, "controle_synchro"),
        ETENDUE_ENVOI => tracing::info_span!(parent: parent, "envoi"),
        ETENDUE_VALIDATION => tracing::info_span!(parent: parent, "validation"),
        ETENDUE_COMMIT => tracing::info_span!(parent: parent, "commit"),
        ETENDUE_RELECTURE => tracing::info_span!(parent: parent, "relecture"),
        ETENDUE_DEVERROUILLAGE => tracing::info_span!(parent: parent, "deverrouillage"),
        ETENDUE_ABANDON => tracing::info_span!(parent: parent, "abandon"),
        _ => tracing::info_span!(parent: parent, "autre"),
    }
}

/// Émet un événement `ERROR` de suivi au niveau de l'étape.
fn emettre_erreur_suivi(
    equipement: &IdEquipement,
    etape: &'static str,
    effet: EffetSurEquipement,
    tag: Option<&str>,
) {
    if let Some(t) = tag {
        tracing::error!(
            equipement = %equipement,
            etape = %etape,
            effet = %effet.etiquette(),
            error_tag = %t,
            "échec de l'étape {etape}"
        );
    } else {
        tracing::error!(
            equipement = %equipement,
            etape = %etape,
            effet = %effet.etiquette(),
            "échec de l'étape {etape}"
        );
    }
}

/// Écrit au mieux un commit de clôture d'échec dans le magasin.
fn ecrire_cloture_echec(
    magasin: &Magasin,
    id: IdTransaction,
    effet: EffetSurEquipement,
    options: &OptionsApplication,
) {
    let commit = NouveauCommit {
        auteur: options.auteur.clone(),
        message: message_echec(id, effet),
        horodatage: options.horodatage,
        changements: Vec::new(),
    };
    if let Err(e) = magasin.valider_commit(commit) {
        tracing::warn!("impossible d'enregistrer le marqueur d'échec : {e}");
    }
}

/// Observateur de session capturant les messages échangés.
struct ObservateurTxn {
    etape_courante: std::sync::Mutex<Option<EtapePlan>>,
    messages: std::sync::Mutex<Vec<MessageEnvoye>>,
}

impl ObservateurTxn {
    fn new() -> Self {
        Self {
            etape_courante: std::sync::Mutex::new(None),
            messages: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn definir_etape(&self, etape: Option<EtapePlan>) {
        if let Ok(mut g) = self.etape_courante.lock() {
            *g = etape;
        }
    }

    fn recuperer_messages(&self) -> Vec<MessageEnvoye> {
        self.messages.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

impl ObservateurEchanges for ObservateurTxn {
    fn envoye(&self, message: &[u8]) {
        let etape = self.etape_courante.lock().ok().and_then(|g| *g);
        if let Ok(mut g) = self.messages.lock() {
            g.push(MessageEnvoye {
                etape,
                octets: message.to_vec(),
            });
        }
    }

    fn recu(&self, _message: &[u8]) {}
}

/// Garde `Drop` armée dès le point d'effet.
struct GardeDrop {
    armee: bool,
    equipement: String,
    etape: &'static str,
}

impl GardeDrop {
    fn nouvelle(equipement: String) -> Self {
        Self {
            armee: false,
            equipement,
            etape: ETENDUE_COMMIT,
        }
    }

    fn armer(&mut self, etape: &'static str) {
        self.armee = true;
        self.etape = etape;
    }

    fn desactiver(&mut self) {
        self.armee = false;
    }
}

impl Drop for GardeDrop {
    fn drop(&mut self) {
        if self.armee {
            tracing::error!(
                equipement = %self.equipement,
                etape = %self.etape,
                effet = "incertain",
                "futur abandonné après le point d'effet"
            );
        }
    }
}

/// Exécute les nettoyages prescrits si la session est utilisable.
async fn executer_nettoyage<S: SessionEquipement>(
    session: &mut S,
    observateur: &ObservateurTxn,
    span_parent: &tracing::Span,
    nettoyages: &[Nettoyage],
    t_start: Instant,
    chronologie: &mut Vec<EvenementSuivi>,
) {
    if !session.est_utilisable() {
        return;
    }
    observateur.definir_etape(None);
    for op in nettoyages {
        let etape_nom = match op {
            Nettoyage::Abandonner => ETENDUE_ABANDON,
            Nettoyage::Deverrouiller(_) => ETENDUE_DEVERROUILLAGE,
        };
        let span = creer_span_etape(span_parent, etape_nom);
        let t0 = Instant::now();
        let debut = t0.duration_since(t_start);

        let res = async {
            match op {
                Nettoyage::Abandonner => session.abandonner().await,
                Nettoyage::Deverrouiller(ds) => session.deverrouiller(*ds).await,
            }
        }
        .instrument(span.clone())
        .await;

        let duree = t0.elapsed();
        let res_suivi = match res {
            Ok(()) => Ok(()),
            Err(e) => {
                span.in_scope(|| {
                    tracing::warn!("échec de l'étape de nettoyage {etape_nom} : {e}");
                });
                Err(e.to_string())
            }
        };

        chronologie.push(EvenementSuivi {
            etape: etape_nom,
            debut,
            duree,
            resultat: res_suivi,
        });

        if !session.est_utilisable() {
            break;
        }
    }
}

/// Applique `plan` à l'équipement `eq` : l'ordre exact, les nettoyages, les pannes et les garanties
/// sont décrits dans la documentation du module. Résumé :
///
/// - contrôles sans connexion (équipement, options, empreinte, version de base, plan vide) ;
/// - marqueur de début, puis ouverture de la session avec un `ObservateurEchanges` ; exécution des
///   `etapes` (contrôle de synchro avant l'envoi) ; relecture avant les `unlock` ; fermeture ;
///   comparaison ; commit du magasin **en dernier** ;
/// - la copie de config ne change que si le résultat est `Applique` ; les commits de marqueur
///   (début, clôture) ne portent aucun changement de config.
///
/// # Erreurs
///
/// Toutes les variantes de [`ErreurTxn`] d'application ; chacune dit quel équipement, quelle étape
/// et pourquoi, et [`ErreurTxn::effet_sur_equipement`] dit ce que l'équipement est devenu.
///
/// # Suivi
///
/// Étendue racine `transaction` (`transaction_id`, `equipement`, `empreinte_plan`) et une étendue par
/// étape exécutée (module `suivi`) ; événement `ERROR` à l'échec ; aucun secret ni contenu de config.
///
/// ```no_run
/// use nos_connect::netconf_client::Connecteur;
/// use nos_devices::inventaire::Equipement;
/// use nos_store::moteur::Magasin;
/// use nos_txn::application::{appliquer_plan, OptionsApplication};
/// use nos_txn::erreurs::ErreurTxn;
/// use nos_txn::plan::Plan;
///
/// # async fn exemple<C: Connecteur>(plan: Plan, c: &C, eq: Equipement, magasin: Magasin, options: OptionsApplication) {
/// match appliquer_plan(&plan, c, &eq, &magasin, &options).await {
///     Ok(rapport) => println!("{:?}", rapport.resultat),
///     Err(e @ ErreurTxn::VerificationEchouee { .. }) => eprintln!("{e} (effet : {:?})", e.effet_sur_equipement()),
///     Err(e) => eprintln!("{e}"),
/// }
/// # }
/// ```
pub async fn appliquer_plan<C: Connecteur>(
    plan: &Plan,
    connecteur: &C,
    eq: &Equipement,
    magasin: &Magasin,
    options: &OptionsApplication,
) -> Result<RapportApplication, ErreurTxn> {
    let span_racine = tracing::info_span!(
        "transaction",
        transaction_id = %plan.id,
        equipement = %plan.equipement,
        empreinte_plan = %plan.empreinte,
        resultat = tracing::field::Empty
    );
    appliquer_plan_interne(
        plan,
        connecteur,
        eq,
        magasin,
        options,
        None,
        span_racine.clone(),
    )
    .instrument(span_racine)
    .await
}

/// Applique et vérifie un plan en liant atomiquement le commit de copie à son entrée d'audit.
pub async fn appliquer_plan_audite<C: Connecteur>(
    plan: &Plan,
    connecteur: &C,
    eq: &Equipement,
    magasin: &Magasin,
    options: &OptionsApplication,
    audit: &nos_store::audit::JournalAudit,
) -> Result<RapportApplication, ErreurTxn> {
    let span = tracing::info_span!("transaction",transaction_id=%plan.id,equipement=%plan.equipement,empreinte_plan=%plan.empreinte,resultat=tracing::field::Empty);
    appliquer_plan_interne(
        plan,
        connecteur,
        eq,
        magasin,
        options,
        Some(audit),
        span.clone(),
    )
    .instrument(span)
    .await
}

async fn appliquer_plan_interne<C: Connecteur>(
    plan: &Plan,
    connecteur: &C,
    eq: &Equipement,
    magasin: &Magasin,
    options: &OptionsApplication,
    audit: Option<&nos_store::audit::JournalAudit>,
    span_racine: tracing::Span,
) -> Result<RapportApplication, ErreurTxn> {
    let t_debut = Instant::now();
    let mut chronologie = Vec::new();
    let mut avertissements = Vec::new();

    // 1 à 7 : controle_plan
    let (cible, copie_a) = {
        let span_ctrl = creer_span_etape(&span_racine, ETENDUE_CONTROLE_PLAN);
        let _enter_ctrl = span_ctrl.enter();
        let t0_ctrl = Instant::now();
        let debut_ctrl = t0_ctrl.duration_since(t_debut);

        // 1. plan.equipement == eq.id
        if plan.equipement != eq.id {
            let err = ErreurTxn::EquipementDifferent {
                plan: plan.equipement.clone(),
                fourni: eq.id.clone(),
            };
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_CONTROLE_PLAN,
                EffetSurEquipement::Inchange,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err);
        }

        // 2a. options.auteur non vide
        if options.auteur.is_empty() {
            let err = ErreurTxn::Stockage(ErreurStockage::IdentifiantInvalide {
                valeur: String::new(),
                raison: "l'auteur ne doit pas être vide".to_owned(),
            });
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_CONTROLE_PLAN,
                EffetSurEquipement::Inchange,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err);
        }

        // 2b. options.schema.empreinte() == plan.empreinte_schema
        let empreinte_schema = options.schema.empreinte();
        if empreinte_schema != plan.empreinte_schema {
            let err = ErreurTxn::Donnees(ErreurDonnees::SchemaDifferent {
                attendu: plan.empreinte_schema,
                trouve: empreinte_schema,
            });
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_CONTROLE_PLAN,
                EffetSurEquipement::Inchange,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err);
        }

        // 3. empreinte_attendue (si donnée) == plan.empreinte
        if let Some(attendue) = options.empreinte_attendue
            && attendue != plan.empreinte
        {
            let err = ErreurTxn::EmpreinteDifferente {
                attendue,
                calculee: plan.empreinte,
            };
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_CONTROLE_PLAN,
                EffetSurEquipement::Inchange,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err);
        }

        // 4. magasin.lire_config
        let copie_opt = magasin
            .lire_config(&plan.equipement, &options.schema)
            .map_err(ErreurTxn::Stockage);
        let copie = match copie_opt {
            Ok(Some(c)) => c,
            Ok(None) => {
                let err = ErreurTxn::PlanPerime {
                    equipement: plan.equipement.clone(),
                    base: plan.version_base,
                    actuelle: None,
                };
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_CONTROLE_PLAN,
                    EffetSurEquipement::Inchange,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                return Err(err);
            }
            Err(e) => {
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_CONTROLE_PLAN,
                    EffetSurEquipement::Inchange,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                return Err(e);
            }
        };

        if copie.version != plan.version_base {
            let err = ErreurTxn::PlanPerime {
                equipement: plan.equipement.clone(),
                base: plan.version_base,
                actuelle: Some(copie.version),
            };
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_CONTROLE_PLAN,
                EffetSurEquipement::Inchange,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err);
        }

        // 5. plan vide
        if plan.est_vide() {
            let duree_ctrl = t0_ctrl.elapsed();
            drop(_enter_ctrl);
            drop(span_ctrl);
            chronologie.push(EvenementSuivi {
                etape: ETENDUE_CONTROLE_PLAN,
                debut: debut_ctrl,
                duree: duree_ctrl,
                resultat: Ok(()),
            });
            span_racine.record(CHAMP_RESULTAT, RESULTAT_RIEN_A_FAIRE);
            return Ok(RapportApplication {
                id: plan.id,
                resultat: ResultatApplication::RienAFaire,
                envoye: Vec::new(),
                chronologie: Chronologie(chronologie),
                avertissements,
            });
        }

        // 6. transactions inachevees
        let inachevees = match transactions_inachevees(magasin, Some(&plan.equipement)) {
            Ok(inach) => inach,
            Err(e) => {
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_CONTROLE_PLAN,
                    EffetSurEquipement::Inchange,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                return Err(e);
            }
        };
        if let Some(t) = inachevees.first() {
            let err = ErreurTxn::TransactionInachevee {
                equipement: plan.equipement.clone(),
                transaction: t.id,
                commit: t.commit,
            };
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_CONTROLE_PLAN,
                EffetSurEquipement::Inchange,
                None,
            );
            drop(_enter_ctrl);
            drop(span_ctrl);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err);
        }

        // 7. Inventaire::cible_ssh(eq)
        let cible = match Inventaire::cible_ssh(eq) {
            Ok(c) => c,
            Err(e) => {
                let err = ErreurTxn::Equipement(Box::new(e));
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_CONTROLE_PLAN,
                    EffetSurEquipement::Inchange,
                    None,
                );
                drop(_enter_ctrl);
                drop(span_ctrl);
                span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                return Err(err);
            }
        };

        let duree_ctrl = t0_ctrl.elapsed();
        drop(_enter_ctrl);
        drop(span_ctrl);
        chronologie.push(EvenementSuivi {
            etape: ETENDUE_CONTROLE_PLAN,
            debut: debut_ctrl,
            duree: duree_ctrl,
            resultat: Ok(()),
        });

        (cible, copie)
    };

    // 8. Marqueur de début
    {
        let span_enr = creer_span_etape(&span_racine, ETENDUE_ENREGISTREMENT);
        let _enter_enr = span_enr.enter();
        let t0_enr = Instant::now();
        let debut_enr = t0_enr.duration_since(t_debut);

        let msg_debut = message_debut(plan.id, &plan.equipement, &plan.empreinte);
        let commit_debut = NouveauCommit {
            auteur: options.auteur.clone(),
            message: msg_debut,
            horodatage: options.horodatage,
            changements: Vec::new(),
        };

        match magasin.valider_commit(commit_debut) {
            Ok(_) => {
                let duree_enr = t0_enr.elapsed();
                drop(_enter_enr);
                drop(span_enr);
                chronologie.push(EvenementSuivi {
                    etape: ETENDUE_ENREGISTREMENT,
                    debut: debut_enr,
                    duree: duree_enr,
                    resultat: Ok(()),
                });
            }
            Err(e) => {
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_ENREGISTREMENT,
                    EffetSurEquipement::Inchange,
                    None,
                );
                let duree_enr = t0_enr.elapsed();
                drop(_enter_enr);
                drop(span_enr);
                chronologie.push(EvenementSuivi {
                    etape: ETENDUE_ENREGISTREMENT,
                    debut: debut_enr,
                    duree: duree_enr,
                    resultat: Err(e.to_string()),
                });
                span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                return Err(ErreurTxn::Stockage(e));
            }
        }
    }

    // 9. Connexion
    let observateur = Arc::new(ObservateurTxn::new());
    let mut session = {
        let span_conn = creer_span_etape(&span_racine, ETENDUE_CONNEXION);
        let t0_conn = Instant::now();
        let debut_conn = t0_conn.duration_since(t_debut);

        let obs_trait: Arc<dyn ObservateurEchanges> =
            Arc::clone(&observateur) as Arc<dyn ObservateurEchanges>;
        let res_conn = async { connecteur.ouvrir(&cible, Some(obs_trait)).await }
            .instrument(span_conn.clone())
            .await;

        match res_conn {
            Ok(s) => {
                let duree_conn = t0_conn.elapsed();
                drop(span_conn);
                chronologie.push(EvenementSuivi {
                    etape: ETENDUE_CONNEXION,
                    debut: debut_conn,
                    duree: duree_conn,
                    resultat: Ok(()),
                });
                s
            }
            Err(e) => {
                let cause = extraire_cause_connexion(e);
                let err_txn = ErreurTxn::EchecEquipement {
                    equipement: plan.equipement.clone(),
                    etape: ETENDUE_CONNEXION.to_string(),
                    source: Box::new(cause),
                    effet: EffetSurEquipement::Inchange,
                };
                span_conn.in_scope(|| {
                    emettre_erreur_suivi(
                        &plan.equipement,
                        ETENDUE_CONNEXION,
                        EffetSurEquipement::Inchange,
                        err_txn.etiquette_rpc(),
                    );
                });
                let duree_conn = t0_conn.elapsed();
                chronologie.push(EvenementSuivi {
                    etape: ETENDUE_CONNEXION,
                    debut: debut_conn,
                    duree: duree_conn,
                    resultat: Err(err_txn.to_string()),
                });
                ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Inchange, options);
                span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                return Err(err_txn);
            }
        }
    };

    // 10 & 11 : Étapes et relecture
    let point_effet = indice_point_effet(&plan.etapes);
    let mut garde = GardeDrop::nouvelle(plan.equipement.to_string());
    let mut relecture_lue: Option<ArbreDonnees> = None;

    for (i, etape) in plan.etapes.iter().enumerate() {
        if let Some(pt) = point_effet
            && i > pt
        {
            // Étape postérieure au point d'effet et à la relecture (Deverrouiller)
            observateur.definir_etape(Some(*etape));
            let etape_nom = etape.etendue();
            let span = creer_span_etape(&span_racine, etape_nom);
            let t0 = Instant::now();
            let debut = t0.duration_since(t_debut);

            let res = async {
                match etape {
                    EtapePlan::Deverrouiller(ds) => session.deverrouiller(*ds).await,
                    _ => Ok(()),
                }
            }
            .instrument(span.clone())
            .await;
            let duree = t0.elapsed();

            match res {
                Ok(()) => {
                    chronologie.push(EvenementSuivi {
                        etape: etape_nom,
                        debut,
                        duree,
                        resultat: Ok(()),
                    });
                }
                Err(e) => {
                    span.in_scope(|| {
                        tracing::warn!("échec du déverrouillage après relecture : {e}");
                    });
                    avertissements.push(format!("déverrouillage impossible : {e}"));
                    chronologie.push(EvenementSuivi {
                        etape: etape_nom,
                        debut,
                        duree,
                        resultat: Err(e.to_string()),
                    });
                }
            }
            drop(span);
            continue;
        }

        // Étapes avant ou au point d'effet
        observateur.definir_etape(Some(*etape));
        let is_point_effet = point_effet == Some(i);
        if is_point_effet {
            garde.armer(etape.etendue());
        }

        let etape_nom = etape.etendue();
        let span = creer_span_etape(&span_racine, etape_nom);
        let t0 = Instant::now();
        let debut = t0.duration_since(t_debut);

        let res_etape: Result<(), ErreurTxn> = async {
            match etape {
                EtapePlan::Verrouiller(ds) => session.verrouiller(*ds).await.map_err(|e| {
                    let effet = EffetSurEquipement::pour_echec(&plan.etapes, i, &e);
                    let cause = extraire_cause_connexion(e);
                    ErreurTxn::EchecEquipement {
                        equipement: plan.equipement.clone(),
                        etape: etape_nom.to_string(),
                        source: Box::new(cause),
                        effet,
                    }
                }),
                EtapePlan::ControlerSynchro => {
                    match lire_config_equipement(
                        &plan.equipement,
                        &mut session,
                        &options.reglages,
                        &options.schema,
                    )
                    .await
                    {
                        Ok(lue) => match comparer(&copie_a.arbre, &lue, plan.mode_defauts) {
                            Ok(diff) => {
                                if diff.est_vide() {
                                    Ok(())
                                } else {
                                    Err(ErreurTxn::HorsSynchro {
                                        equipement: plan.equipement.clone(),
                                        difference: diff,
                                    })
                                }
                            }
                            Err(e) => Err(ErreurTxn::EchecEquipement {
                                equipement: plan.equipement.clone(),
                                etape: etape_nom.to_string(),
                                source: Box::new(ErreurConnexion::Donnees(e)),
                                effet: EffetSurEquipement::Inchange,
                            }),
                        },
                        Err(ErreurEquipement::Connexion { source, .. }) => {
                            let cause = extraire_cause_connexion(source);
                            Err(ErreurTxn::EchecEquipement {
                                equipement: plan.equipement.clone(),
                                etape: etape_nom.to_string(),
                                source: Box::new(cause),
                                effet: EffetSurEquipement::Inchange,
                            })
                        }
                        Err(ErreurEquipement::Donnees { source, .. }) => {
                            Err(ErreurTxn::EchecEquipement {
                                equipement: plan.equipement.clone(),
                                etape: etape_nom.to_string(),
                                source: Box::new(ErreurConnexion::Donnees(source)),
                                effet: EffetSurEquipement::Inchange,
                            })
                        }
                        Err(other) => Err(ErreurTxn::Equipement(Box::new(other))),
                    }
                }
                EtapePlan::Editer(ds) => session
                    .editer(
                        *ds,
                        &plan.charge,
                        &OptionsEdition {
                            operation_defaut: Some(plan.operation_defaut),
                            test: None,
                            erreur: None,
                        },
                    )
                    .await
                    .map_err(|e| {
                        let effet = EffetSurEquipement::pour_echec(&plan.etapes, i, &e);
                        let cause = extraire_cause_connexion(e);
                        ErreurTxn::EchecEquipement {
                            equipement: plan.equipement.clone(),
                            etape: etape_nom.to_string(),
                            source: Box::new(cause),
                            effet,
                        }
                    }),
                EtapePlan::Valider(ds) => session.valider(*ds).await.map_err(|e| {
                    let effet = EffetSurEquipement::pour_echec(&plan.etapes, i, &e);
                    let cause = extraire_cause_connexion(e);
                    ErreurTxn::EchecEquipement {
                        equipement: plan.equipement.clone(),
                        etape: etape_nom.to_string(),
                        source: Box::new(cause),
                        effet,
                    }
                }),
                EtapePlan::ValiderCandidat => session.valider_candidat().await.map_err(|e| {
                    let effet = EffetSurEquipement::pour_echec(&plan.etapes, i, &e);
                    let cause = extraire_cause_connexion(e);
                    ErreurTxn::EchecEquipement {
                        equipement: plan.equipement.clone(),
                        etape: etape_nom.to_string(),
                        source: Box::new(cause),
                        effet,
                    }
                }),
                EtapePlan::Deverrouiller(ds) => session.deverrouiller(*ds).await.map_err(|e| {
                    let effet = EffetSurEquipement::pour_echec(&plan.etapes, i, &e);
                    let cause = extraire_cause_connexion(e);
                    ErreurTxn::EchecEquipement {
                        equipement: plan.equipement.clone(),
                        etape: etape_nom.to_string(),
                        source: Box::new(cause),
                        effet,
                    }
                }),
            }
        }
        .instrument(span.clone())
        .await;

        let duree = t0.elapsed();

        if let Err(err_txn) = res_etape {
            let effet = err_txn.effet_sur_equipement();
            span.in_scope(|| {
                emettre_erreur_suivi(&plan.equipement, etape_nom, effet, err_txn.etiquette_rpc());
            });
            chronologie.push(EvenementSuivi {
                etape: etape_nom,
                debut,
                duree,
                resultat: Err(err_txn.to_string()),
            });

            // Nettoyage éventuel
            let nettoyages = nettoyage_apres_echec(&plan.etapes, i);
            executer_nettoyage(
                &mut session,
                &observateur,
                &span_racine,
                &nettoyages,
                t_debut,
                &mut chronologie,
            )
            .await;

            let _ = session.fermer().await;
            garde.desactiver();
            ecrire_cloture_echec(magasin, plan.id, effet, options);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err_txn);
        }

        // Étape réussie
        drop(span);
        chronologie.push(EvenementSuivi {
            etape: etape_nom,
            debut,
            duree,
            resultat: Ok(()),
        });

        // Relecture immédiate si point d'effet
        if is_point_effet {
            garde.armer(ETENDUE_RELECTURE);
            observateur.definir_etape(None);
            let span_rel = creer_span_etape(&span_racine, ETENDUE_RELECTURE);
            let t0_rel = Instant::now();
            let debut_rel = t0_rel.duration_since(t_debut);

            let res_relecture = async {
                lire_config_equipement(
                    &plan.equipement,
                    &mut session,
                    &options.reglages,
                    &options.schema,
                )
                .await
            }
            .instrument(span_rel.clone())
            .await;

            let duree_rel = t0_rel.elapsed();

            match res_relecture {
                Ok(lue) => {
                    drop(span_rel);
                    chronologie.push(EvenementSuivi {
                        etape: ETENDUE_RELECTURE,
                        debut: debut_rel,
                        duree: duree_rel,
                        resultat: Ok(()),
                    });
                    garde.desactiver();
                    relecture_lue = Some(lue);
                }
                Err(err_eq) => {
                    let err_txn = ErreurTxn::ApplicationNonVerifiee {
                        equipement: plan.equipement.clone(),
                        source: Box::new(err_eq),
                    };
                    span_rel.in_scope(|| {
                        emettre_erreur_suivi(
                            &plan.equipement,
                            ETENDUE_RELECTURE,
                            EffetSurEquipement::Modifie,
                            err_txn.etiquette_rpc(),
                        );
                    });
                    chronologie.push(EvenementSuivi {
                        etape: ETENDUE_RELECTURE,
                        debut: debut_rel,
                        duree: duree_rel,
                        resultat: Err(err_txn.to_string()),
                    });
                    garde.desactiver();
                    let _ = session.fermer().await;
                    ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
                    span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
                    return Err(err_txn);
                }
            }
        }
    }

    // 12. Fermeture session
    observateur.definir_etape(None);
    if let Err(e) = session.fermer().await {
        tracing::warn!("impossible de fermer la session NETCONF : {e}");
    }

    // 13. Comparaison avec la config voulue
    let lue = match relecture_lue {
        Some(l) => l,
        None => {
            let err_txn = ErreurTxn::ApplicationNonVerifiee {
                equipement: plan.equipement.clone(),
                source: Box::new(ErreurEquipement::InventaireInvalide {
                    raison: format!(
                        "équipement {} : relecture manquante après le point d'effet",
                        plan.equipement
                    ),
                }),
            };
            ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err_txn);
        }
    };

    let diff_verif = match comparer(&plan.voulue, &lue, plan.mode_defauts) {
        Ok(d) => d,
        Err(e) => {
            let err_txn = ErreurTxn::ApplicationNonVerifiee {
                equipement: plan.equipement.clone(),
                source: Box::new(ErreurEquipement::Donnees {
                    equipement: plan.equipement.clone(),
                    source: e,
                }),
            };
            emettre_erreur_suivi(
                &plan.equipement,
                ETENDUE_RELECTURE,
                EffetSurEquipement::Modifie,
                err_txn.etiquette_rpc(),
            );
            ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err_txn);
        }
    };

    if !diff_verif.est_vide() {
        let err_txn = ErreurTxn::VerificationEchouee {
            equipement: plan.equipement.clone(),
            difference: diff_verif,
        };
        emettre_erreur_suivi(
            &plan.equipement,
            ETENDUE_RELECTURE,
            EffetSurEquipement::Modifie,
            err_txn.etiquette_rpc(),
        );
        ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
        span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
        return Err(err_txn);
    }

    // 14. Commit final dans le magasin
    let span_enr = creer_span_etape(&span_racine, ETENDUE_ENREGISTREMENT);
    let t0_enr = Instant::now();
    let debut_enr = t0_enr.duration_since(t_debut);

    let diff_a_lue = match diff(&copie_a.arbre, &lue) {
        Ok(d) => d,
        Err(e) => {
            let duree_enr = t0_enr.elapsed();
            let err_txn = ErreurTxn::CopieNonEnregistree {
                equipement: plan.equipement.clone(),
                base: plan.version_base,
                source: Box::new(ErreurStockage::Donnees(e)),
            };
            span_enr.in_scope(|| {
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_ENREGISTREMENT,
                    EffetSurEquipement::Modifie,
                    err_txn.etiquette_rpc(),
                );
            });
            ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
            chronologie.push(EvenementSuivi {
                etape: ETENDUE_ENREGISTREMENT,
                debut: debut_enr,
                duree: duree_enr,
                resultat: Err(err_txn.to_string()),
            });
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            return Err(err_txn);
        }
    };

    let nouveau_commit = NouveauCommit {
        auteur: options.auteur.clone(),
        message: message_de_commit(&options.message, plan.id),
        horodatage: options.horodatage,
        changements: vec![ChangementEquipement::Config {
            equipement: plan.equipement.clone(),
            base: Some(plan.version_base),
            difference: diff_a_lue,
        }],
    };

    let res_commit = if let Some(audit) = audit {
        use nos_store::audit::{
            CheminTouche, EvenementAudit, GenreEvenement, IdentiteActeur, OperationChemin,
            PorteEntree,
        };
        let acteur = IdentiteActeur::nouvelle(&options.auteur, PorteEntree::Interne)
            .map_err(|e| ErreurTxn::Audit(Box::new(e)))?;
        let mut evenement =
            EvenementAudit::nouveau(options.horodatage, acteur, GenreEvenement::Commit);
        evenement.transaction = Some(plan.id.to_string());
        for changement in plan.difference.changements() {
            if evenement.chemins.len() >= 10_000 {
                return Err(ErreurTxn::Audit(Box::new(
                    nos_store::erreurs::ErreurAudit::LimiteDepassee {
                        champ: "chemins".to_owned(),
                        maximum: 10_000,
                    },
                )));
            }
            let operation = match changement.genre {
                nos_data::diff::GenreChangement::Cree { .. } => OperationChemin::Creer,
                nos_data::diff::GenreChangement::Supprime { .. } => OperationChemin::Supprimer,
                _ => OperationChemin::Modifier,
            };
            evenement.chemins.push(CheminTouche {
                equipement: Some(plan.equipement.clone()),
                chemin: changement.chemin.to_string(),
                operation,
                valeur: None,
            });
        }
        audit
            .valider_commit_audite(nouveau_commit, &[evenement])
            .map(|(numero, _)| numero)
            .map_err(|e| ErreurTxn::Audit(Box::new(e)))
    } else {
        magasin
            .valider_commit(nouveau_commit)
            .map_err(ErreurTxn::Stockage)
    };
    let duree_enr = t0_enr.elapsed();

    match res_commit {
        Ok(num) => {
            chronologie.push(EvenementSuivi {
                etape: ETENDUE_ENREGISTREMENT,
                debut: debut_enr,
                duree: duree_enr,
                resultat: Ok(()),
            });
            span_racine.record(CHAMP_RESULTAT, RESULTAT_APPLIQUE);
            Ok(RapportApplication {
                id: plan.id,
                resultat: ResultatApplication::Applique(num),
                envoye: observateur.recuperer_messages(),
                chronologie: Chronologie(chronologie),
                avertissements,
            })
        }
        Err(ErreurTxn::Stockage(e)) => {
            let err_txn = ErreurTxn::CopieNonEnregistree {
                equipement: plan.equipement.clone(),
                base: plan.version_base,
                source: Box::new(e),
            };
            span_enr.in_scope(|| {
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_ENREGISTREMENT,
                    EffetSurEquipement::Modifie,
                    err_txn.etiquette_rpc(),
                );
            });
            chronologie.push(EvenementSuivi {
                etape: ETENDUE_ENREGISTREMENT,
                debut: debut_enr,
                duree: duree_enr,
                resultat: Err(err_txn.to_string()),
            });
            ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            Err(err_txn)
        }
        Err(e) => {
            let duree_enr = t0_enr.elapsed();
            span_enr.in_scope(|| {
                emettre_erreur_suivi(
                    &plan.equipement,
                    ETENDUE_ENREGISTREMENT,
                    EffetSurEquipement::Modifie,
                    e.etiquette_rpc(),
                )
            });
            chronologie.push(EvenementSuivi {
                etape: ETENDUE_ENREGISTREMENT,
                debut: debut_enr,
                duree: duree_enr,
                resultat: Err(e.to_string()),
            });
            ecrire_cloture_echec(magasin, plan.id, EffetSurEquipement::Modifie, options);
            span_racine.record(CHAMP_RESULTAT, RESULTAT_ECHEC);
            Err(e)
        }
    }
}

// ================================================================================================
// Extensions J2 (contrat WP203, corps de WP216 et WP217) : une opération par équipement, appelées
// par `transaction.rs` et `confirme.rs`. `appliquer_plan` de J1 ne change pas.
// ================================================================================================

/// Jusqu'où un équipement est allé dans la transaction : décide de ce qu'il faut défaire.
///
/// ```
/// use nos_txn::application::EtatEquipement;
///
/// assert_ne!(EtatEquipement::Intact, EtatEquipement::CommitProvisoire);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EtatEquipement {
    /// Rien d'envoyé qui modifie quoi que ce soit (connexion, verrou, lecture de contrôle).
    Intact,
    /// `candidate` modifiée (`edit-config` envoyé), `running` intact : `discard-changes` suffit.
    CandidateEditee,
    /// Commit confirmé provisoire fait : `running` a la nouvelle config, retour par `cancel-commit`
    /// (ou par le minuteur de l'équipement).
    CommitProvisoire,
    /// `commit` simple ou `edit-config` sur `running` fait : retour par `restaurer_copie` seulement.
    Applique,
    /// Confirmé : retour par `restaurer_copie` seulement.
    Confirme,
}

/// Ce dont une opération d'équipement a besoin. Toutes les références vivent le temps de la
/// transaction.
pub struct ParametresEquipement<'a> {
    /// Fiche de l'équipement.
    pub equipement: &'a nos_devices::inventaire::Equipement,
    /// Cible SSH déjà construite (`cible_ssh` ou `cible_ssh_avec`, avant tout marqueur).
    pub cible: &'a nos_connect::netconf_transport::CibleSsh,
    /// Plan de J1 de cet équipement (charge, voulue, mode des défauts).
    pub plan: &'a Plan,
    /// Séquence J2 de cet équipement.
    pub sequence: &'a crate::transaction::SequenceEquipement,
    /// Copie A lue sous verrou (version = `plan.version_base`). Pour la **restauration** après un refus
    /// `BaseObsolete` du commit final, l'appelant fournit la copie **courante** du magasin (relue : elle contient
    /// l'écriture concurrente), pas la copie A.
    pub copie: &'a nos_store::moteur::ConfigStockee,
    /// Modèles de l'équipement.
    pub schema: &'a Arc<ContexteYang>,
    /// Réglages effectifs (filtres de lecture, `rollback-on-error`…).
    pub reglages: &'a ReglagesEffectifs,
    /// Jeton `persist` / `persist-id`.
    pub jeton: &'a str,
    /// Délai maximal de la préparation de cet équipement (connexion jusqu'à « prêt »).
    pub delai_preparation: std::time::Duration,
    /// Synchronise la fin des contrôles de synchro entre les équipements de la transaction.
    pub controle_synchro: Option<Arc<ControleSynchroTransaction>>,
}

/// Barrière qui empêche toute édition tant que chaque équipement n'a pas passé son contrôle de synchro.
pub struct ControleSynchroTransaction {
    attendus: usize,
    semaphore: Arc<tokio::sync::Semaphore>,
    arrives: std::sync::atomic::AtomicUsize,
    annule: std::sync::atomic::AtomicBool,
    ouvert: std::sync::atomic::AtomicBool,
    notification: tokio::sync::Notify,
}

impl ControleSynchroTransaction {
    /// Crée une barrière pour le nombre d'équipements préparés.
    pub fn nouvelle(attendus: usize) -> Self {
        Self::avec_parallelisme(attendus, attendus.max(1))
    }

    pub(crate) fn avec_parallelisme(attendus: usize, parallelisme: usize) -> Self {
        Self {
            attendus,
            semaphore: Arc::new(tokio::sync::Semaphore::new(parallelisme)),
            arrives: std::sync::atomic::AtomicUsize::new(0),
            annule: std::sync::atomic::AtomicBool::new(false),
            ouvert: std::sync::atomic::AtomicBool::new(false),
            notification: tokio::sync::Notify::new(),
        }
    }

    /// Réveille tous les équipements si un contrôle préalable échoue.
    pub fn echouer(&self) {
        self.annule.store(true, std::sync::atomic::Ordering::SeqCst);
        self.notification.notify_waiters();
    }

    async fn attendre(&self) -> bool {
        let arrives = self
            .arrives
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
            + 1;
        if arrives >= self.attendus {
            self.ouvert.store(true, std::sync::atomic::Ordering::SeqCst);
            self.notification.notify_waiters();
        }
        loop {
            if self.annule.load(std::sync::atomic::Ordering::SeqCst) {
                return false;
            }
            if self.ouvert.load(std::sync::atomic::Ordering::SeqCst) {
                return true;
            }
            self.notification.notified().await;
        }
    }
}

/// Un équipement préparé : la session reste **ouverte** jusqu'à la décision (verrou NETCONF tenu).
pub struct EquipementPret<S> {
    /// Équipement.
    pub equipement: IdEquipement,
    /// Session ouverte (utilisable tant que `est_utilisable()`).
    pub session: S,
    /// Où en est l'équipement.
    pub etat: EtatEquipement,
    /// Config relue (quand la séquence l'a déjà relue), pour le commit final du magasin.
    pub relue: Option<ArbreDonnees>,
    /// Messages envoyés (`<hello>` compris).
    pub envoye: Vec<MessageEnvoye>,
    /// Étapes exécutées.
    pub chronologie: Vec<EvenementSuivi>,
}

/// Échec d'une opération d'équipement, avec la session si elle existe encore (pour l'abandon).
pub struct EchecOperationEquipement<S> {
    /// Erreur (typée, avec l'effet).
    pub erreur: ErreurTxn,
    /// Où en était l'équipement.
    pub etat: EtatEquipement,
    /// La session, si elle est encore utilisable (sinon `None` : l'abandon reconnecte).
    pub session: Option<S>,
    /// Messages envoyés avant l'échec.
    pub envoye: Vec<MessageEnvoye>,
    /// Vrai si l'équipement a été arrêté à la barrière après le contrôle d'un autre équipement.
    pub annulee_par_controle: bool,
}

/// **Préparation** d'un équipement (temps 5 du déroulé) : ouvre la session (un seul span `connexion`),
/// exécute `sequence.preparation` dans l'ordre (verrou NETCONF, contrôle de synchro → `HorsSynchro`,
/// `edit-config` avec **exactement** `plan.charge`, `validate`, commit confirmé provisoire, relecture),
/// le tout sous `delai_preparation`. Aucun marqueur n'est écrit ici (c'est `transaction.rs`).
///
/// # Erreurs
///
/// `EchecEquipement` (étape et effet), `HorsSynchro`, `VerificationEchouee` (relecture ≠ voulue),
/// `ApplicationNonVerifiee`. L'échec rend la session pour que l'appelant abandonne.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(c: &C, p: &nos_txn::application::ParametresEquipement<'_>) {
/// match nos_txn::application::preparer_equipement(c, p).await {
///     Ok(pret) => println!("{} prêt ({:?})", pret.equipement, pret.etat),
///     Err(echec) => eprintln!("{}", echec.erreur),
/// }
/// # }
/// ```
pub async fn preparer_equipement<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresEquipement<'_>,
) -> Result<EquipementPret<C::Session>, Box<EchecOperationEquipement<C::Session>>> {
    use crate::transaction::{EtapeTransaction as ET, ModeProtection};
    use nos_connect::netconf_client::{
        ObservateurEchanges, OptionErreur, OptionTest, OptionsEdition,
    };
    use nos_devices::synchro::lire_config_equipement;
    let observer = Arc::new(ObservateurTxn::new());
    let obs: Arc<dyn ObservateurEchanges> = observer.clone();
    let mut permis = if let Some(barriere) = &parametres.controle_synchro {
        match barriere.semaphore.acquire().await {
            Ok(permis) => Some(permis),
            Err(_) => {
                return Err(Box::new(EchecOperationEquipement {
                    erreur: ErreurTxn::ReglagesInvalides {
                        champ: "parallelisme".into(),
                        raison: "sémaphore de préparation fermé".into(),
                    },
                    etat: EtatEquipement::Intact,
                    session: None,
                    envoye: Vec::new(),
                    annulee_par_controle: false,
                }));
            }
        }
    } else {
        None
    };
    let mut session = match tokio::time::timeout(
        parametres.delai_preparation,
        connecteur.ouvrir(parametres.cible, Some(obs)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            if let Some(barriere) = &parametres.controle_synchro {
                barriere.echouer();
            }
            return Err(Box::new(EchecOperationEquipement {
                erreur: ErreurTxn::EchecEquipement {
                    equipement: parametres.plan.equipement.clone(),
                    etape: "connexion".into(),
                    source: Box::new(extraire_cause_connexion(e)),
                    effet: EffetSurEquipement::Inchange,
                },
                etat: EtatEquipement::Intact,
                session: None,
                envoye: observer.recuperer_messages(),
                annulee_par_controle: false,
            }));
        }
        Err(_) => {
            if let Some(barriere) = &parametres.controle_synchro {
                barriere.echouer();
            }
            return Err(Box::new(EchecOperationEquipement {
                erreur: ErreurTxn::EchecEquipement {
                    equipement: parametres.plan.equipement.clone(),
                    etape: "connexion".into(),
                    effet: EffetSurEquipement::Inchange,
                    source: Box::new(ErreurConnexion::DelaiDepasse {
                        operation: "connexion".into(),
                        duree: parametres.delai_preparation,
                    }),
                },
                etat: EtatEquipement::Intact,
                session: None,
                envoye: Vec::new(),
                annulee_par_controle: false,
            }));
        }
    };
    let mut etat = EtatEquipement::Intact;
    let mut relue = None;
    let steps = &parametres.sequence.preparation;
    for step in steps {
        let operation = match *step {
            ET::Verrouiller(_) => "verrou",
            ET::Abandonner => "abandon",
            ET::ControlerSynchro => "get-config",
            ET::Editer(_) => "edit-config",
            ET::Valider(_) => "validate",
            ET::CommitConfirme { .. } => "commit",
            ET::Relire => "get-config",
            _ => "préparation",
        };
        let action = match tokio::time::timeout(parametres.delai_preparation, async {
            match *step {
                ET::Verrouiller(ds) => {
                    session
                        .verrouiller(ds)
                        .await
                        .map_err(|e| ErreurTxn::EchecEquipement {
                            equipement: parametres.plan.equipement.clone(),
                            etape: "verrou".into(),
                            effet: EffetSurEquipement::Inchange,
                            source: Box::new(e),
                        })
                }
                ET::Abandonner => {
                    session
                        .abandonner()
                        .await
                        .map_err(|e| ErreurTxn::EchecEquipement {
                            equipement: parametres.plan.equipement.clone(),
                            etape: "abandon".into(),
                            effet: EffetSurEquipement::Inchange,
                            source: Box::new(e),
                        })
                }
                ET::ControlerSynchro => match lire_config_equipement(
                    &parametres.plan.equipement,
                    &mut session,
                    parametres.reglages,
                    parametres.schema,
                )
                .await
                {
                    Ok(a) => match nos_devices::ecarts::comparer(
                        &parametres.copie.arbre,
                        &a,
                        parametres.plan.mode_defauts,
                    ) {
                        Ok(d) if d.est_vide() => Ok(()),
                        Ok(d) => Err(ErreurTxn::HorsSynchro {
                            equipement: parametres.plan.equipement.clone(),
                            difference: d,
                        }),
                        Err(e) => Err(ErreurTxn::Donnees(e)),
                    },
                    Err(e) => Err(ErreurTxn::Equipement(Box::new(e))),
                },
                ET::Editer(ds) => {
                    if ds == nos_data::arbre::IdDatastore::Candidate {
                        etat = EtatEquipement::CandidateEditee;
                    } else {
                        etat = EtatEquipement::Applique;
                    }
                    let options = OptionsEdition {
                        operation_defaut: Some(parametres.plan.operation_defaut),
                        test: if session.capacites().validate {
                            Some(OptionTest::TestThenSet)
                        } else {
                            None
                        },
                        erreur: if session.capacites().rollback_on_error {
                            Some(OptionErreur::RollbackOnError)
                        } else {
                            None
                        },
                    };
                    match session.editer(ds, &parametres.plan.charge, &options).await {
                        Ok(()) => Ok(()),
                        Err(e) => Err(ErreurTxn::EchecEquipement {
                            equipement: parametres.plan.equipement.clone(),
                            etape: "envoi".into(),
                            effet: if ds == nos_data::arbre::IdDatastore::Running {
                                ET::Editer(ds)
                                    .effet_apres_echec(&e, session.capacites().rollback_on_error)
                            } else {
                                EffetSurEquipement::Inchange
                            },
                            source: Box::new(e),
                        }),
                    }
                }
                ET::Valider(ds) => {
                    session
                        .valider(ds)
                        .await
                        .map_err(|e| ErreurTxn::EchecEquipement {
                            equipement: parametres.plan.equipement.clone(),
                            etape: "validation".into(),
                            effet: EffetSurEquipement::Inchange,
                            source: Box::new(e),
                        })
                }
                ET::CommitConfirme {
                    delai,
                    avec_persist,
                } => {
                    let jeton = if avec_persist {
                        Some(parametres.jeton)
                    } else {
                        None
                    };
                    match session
                        .commit_confirme(delai.max(Duration::from_secs(1)), jeton)
                        .await
                    {
                        Ok(()) => {
                            etat = EtatEquipement::CommitProvisoire;
                            Ok(())
                        }
                        Err(e) => Err(ErreurTxn::EchecEquipement {
                            equipement: parametres.plan.equipement.clone(),
                            etape: "commit".into(),
                            effet: ET::CommitConfirme {
                                delai,
                                avec_persist,
                            }
                            .effet_apres_echec(&e, false),
                            source: Box::new(e),
                        }),
                    }
                }
                ET::Relire => match relire_equipement(&mut session, parametres).await {
                    Ok(a) => match nos_devices::ecarts::comparer(
                        &parametres.plan.voulue,
                        &a,
                        parametres.plan.mode_defauts,
                    ) {
                        Ok(d) if d.est_vide() => {
                            relue = Some(a);
                            Ok(())
                        }
                        Ok(d) => Err(ErreurTxn::VerificationEchouee {
                            equipement: parametres.plan.equipement.clone(),
                            difference: d,
                        }),
                        Err(e) => Err(ErreurTxn::Donnees(e)),
                    },
                    Err(e) => Err(e),
                },
                _ => Ok(()),
            }
        })
        .await
        {
            Ok(action) => action,
            Err(_) => Err(ErreurTxn::EchecEquipement {
                equipement: parametres.plan.equipement.clone(),
                etape: match *step {
                    ET::Verrouiller(_) => "verrou",
                    ET::Editer(_) => "envoi",
                    ET::Valider(_) => "validation",
                    ET::CommitConfirme { .. } => "commit",
                    ET::Relire | ET::ControlerSynchro => "controle_synchro",
                    _ => "abandon",
                }
                .into(),
                effet: match *step {
                    ET::Editer(ds) => ET::Editer(ds).effet_apres_echec(
                        &ErreurConnexion::DelaiDepasse {
                            operation: operation.into(),
                            duree: parametres.delai_preparation,
                        },
                        session.capacites().rollback_on_error,
                    ),
                    ET::CommitConfirme {
                        delai,
                        avec_persist,
                    } => ET::CommitConfirme {
                        delai,
                        avec_persist,
                    }
                    .effet_apres_echec(
                        &ErreurConnexion::DelaiDepasse {
                            operation: operation.into(),
                            duree: parametres.delai_preparation,
                        },
                        false,
                    ),
                    _ => EffetSurEquipement::Inchange,
                },
                source: Box::new(ErreurConnexion::DelaiDepasse {
                    operation: operation.into(),
                    duree: parametres.delai_preparation,
                }),
            }),
        };
        if let Err(erreur) = action {
            if let Some(barriere) = &parametres.controle_synchro {
                barriere.echouer();
            }
            return Err(Box::new(EchecOperationEquipement {
                erreur,
                etat,
                session: Some(session),
                envoye: observer.recuperer_messages(),
                annulee_par_controle: false,
            }));
        }
        if *step == ET::ControlerSynchro
            && let Some(barriere) = &parametres.controle_synchro
        {
            drop(permis.take());
            if !barriere.attendre().await {
                return Err(Box::new(EchecOperationEquipement {
                    erreur: ErreurTxn::EchecEquipement {
                        equipement: parametres.plan.equipement.clone(),
                        etape: "controle_synchro".into(),
                        effet: EffetSurEquipement::Inchange,
                        source: Box::new(ErreurConnexion::SessionFermee),
                    },
                    etat,
                    session: Some(session),
                    envoye: observer.recuperer_messages(),
                    annulee_par_controle: true,
                }));
            }
            permis = match barriere.semaphore.acquire().await {
                Ok(permis) => Some(permis),
                Err(_) => {
                    return Err(Box::new(EchecOperationEquipement {
                        erreur: ErreurTxn::ReglagesInvalides {
                            champ: "parallelisme".into(),
                            raison: "sémaphore de préparation fermé".into(),
                        },
                        etat,
                        session: Some(session),
                        envoye: observer.recuperer_messages(),
                        annulee_par_controle: false,
                    }));
                }
            };
        }
    }
    if matches!(parametres.sequence.mode, ModeProtection::RunningSeul) {
        etat = EtatEquipement::Applique;
    }
    Ok(EquipementPret {
        equipement: parametres.plan.equipement.clone(),
        session,
        etat,
        relue,
        envoye: observer.recuperer_messages(),
        chronologie: Vec::new(),
    })
}

/// **Décision** d'un équipement prêt (temps 7) : exécute `sequence.decision` (`CommitSimple` puis
/// relecture, ou confirmation avec `persist-id`), met `etat` à `Applique` ou `Confirme`, renseigne
/// `relue`. Pas de déverrouillage (c'est `sequence.fin`, exécutée par `transaction.rs` après le commit
/// final).
///
/// # Erreurs
///
/// `EchecEquipement` (avec effet), `VerificationEchouee`, `ApplicationNonVerifiee`.
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::SessionEquipement>(pret: &mut nos_txn::application::EquipementPret<S>, p: &nos_txn::application::ParametresEquipement<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// nos_txn::application::confirmer_equipement(pret, p).await?;
/// # Ok(()) }
/// ```
pub async fn confirmer_equipement<S: SessionEquipement>(
    pret: &mut EquipementPret<S>,
    parametres: &ParametresEquipement<'_>,
) -> Result<(), ErreurTxn> {
    use crate::transaction::EtapeTransaction as ET;
    for step in &parametres.sequence.decision {
        match *step {
            ET::CommitSimple => {
                pret.session
                    .valider_candidat()
                    .await
                    .map_err(|e| ErreurTxn::EchecEquipement {
                        equipement: pret.equipement.clone(),
                        etape: "commit".to_owned(),
                        effet: ET::CommitSimple.effet_apres_echec(&e, false),
                        source: Box::new(e),
                    })?;
                pret.etat = EtatEquipement::Applique;
            }
            ET::Confirmer { avec_persist } => {
                pret.session
                    .confirmer_commit(if avec_persist {
                        Some(parametres.jeton)
                    } else {
                        None
                    })
                    .await
                    .map_err(|e| ErreurTxn::EchecEquipement {
                        equipement: pret.equipement.clone(),
                        etape: "commit".to_owned(),
                        effet: ET::Confirmer { avec_persist }.effet_apres_echec(&e, false),
                        source: Box::new(e),
                    })?;
                pret.etat = EtatEquipement::Confirme;
            }
            ET::Relire => {
                let a = relire_equipement(&mut pret.session, parametres).await?;
                let d = nos_devices::ecarts::comparer(
                    &parametres.plan.voulue,
                    &a,
                    parametres.plan.mode_defauts,
                )
                .map_err(ErreurTxn::Donnees)?;
                if !d.est_vide() {
                    return Err(ErreurTxn::VerificationEchouee {
                        equipement: pret.equipement.clone(),
                        difference: d,
                    });
                }
                pret.relue = Some(a);
            }
            _ => {}
        }
    }
    Ok(())
}

/// **Annulation** d'un équipement selon `etat` (fonction par table, proposition §2.6) : `Intact` : rien ;
/// `CandidateEditee` : `discard-changes` ; `CommitProvisoire` : **1.1** : `cancel-commit` avec `persist-id`,
/// puis relecture de vérification ; **1.0 (repli)** : **fermeture de la session** (retour immédiat de
/// l'équipement, `RFC6241-8.4.1-MUST-4`), réouverture, relecture, [`restaurer_copie`] si `running` ≠ copie
/// (**jamais** de `cancel-commit` vers un équipement sans `1.1` : M6 le refuse par `CapaciteAbsente`) ;
/// `Applique` ou `Confirme` : relecture puis [`restaurer_copie`]. Termine par `unlock` (`running` puis
/// `candidate`) si les verrous sont tenus. Met `etat` à `Intact` si le retour est vérifié.
///
/// # Erreurs
///
/// `EchecEquipement` (l'équipement n'a pas pu être ramené : l'appelant le déclare `AbandonIncomplet`).
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::SessionEquipement>(pret: &mut nos_txn::application::EquipementPret<S>, p: &nos_txn::application::ParametresEquipement<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// nos_txn::application::annuler_equipement(pret, p).await?;
/// # Ok(()) }
/// ```
pub async fn annuler_equipement<S: SessionEquipement>(
    pret: &mut EquipementPret<S>,
    parametres: &ParametresEquipement<'_>,
) -> Result<(), ErreurTxn> {
    use crate::transaction::EtapeTransaction as ET;
    match pret.etat {
        EtatEquipement::Intact => {}
        EtatEquipement::CandidateEditee => {
            pret.session
                .abandonner()
                .await
                .map_err(|e| ErreurTxn::EchecEquipement {
                    equipement: pret.equipement.clone(),
                    etape: "abandon".into(),
                    effet: EffetSurEquipement::Inchange,
                    source: Box::new(e),
                })?;
        }
        EtatEquipement::CommitProvisoire
            if matches!(
                parametres.sequence.mode,
                crate::transaction::ModeProtection::CandidateConfirme { avec_persist: true }
            ) =>
        {
            pret.session
                .annuler_commit(Some(parametres.jeton))
                .await
                .map_err(|e| ErreurTxn::EchecEquipement {
                    equipement: pret.equipement.clone(),
                    etape: "abandon".into(),
                    effet: EffetSurEquipement::Incertain,
                    source: Box::new(e),
                })?;
            let lue = relire_equipement(&mut pret.session, parametres).await?;
            let difference = nos_devices::ecarts::comparer(
                &parametres.copie.arbre,
                &lue,
                parametres.plan.mode_defauts,
            )
            .map_err(ErreurTxn::Donnees)?;
            if !difference.est_vide() {
                return Err(ErreurTxn::VerificationEchouee {
                    equipement: pret.equipement.clone(),
                    difference,
                });
            }
        }
        _ => {
            restaurer_copie(&mut pret.session, parametres).await?;
        }
    }
    for step in &parametres.sequence.fin {
        if let ET::Deverrouiller(ds) = step {
            let _ = pret.session.deverrouiller(*ds).await;
        }
    }
    pret.etat = EtatEquipement::Intact;
    Ok(())
}

/// **Restauration de la copie** (`NSO-TXN-CONFIRME-04`) : lit `running` (`relire_equipement`), calcule
/// `diff(relue, copie)` (la copie A de `parametres`), l'envoie par `edit-config` (cible du profil,
/// avec commit si `candidate`) puis relit et compare à la copie. Rend `Ok(())` seulement si, après,
/// `comparer(copie, relue, plan.mode_defauts)` est vide. Aucune différence au départ : aucun envoi.
///
/// # Erreurs
///
/// `EchecEquipement`, `VerificationEchouee` (la restauration n'a pas suffi), `ApplicationNonVerifiee`.
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::SessionEquipement>(s: &mut S, p: &nos_txn::application::ParametresEquipement<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// nos_txn::application::restaurer_copie(s, p).await?;
/// # Ok(()) }
/// ```
pub async fn restaurer_copie<S: SessionEquipement>(
    session: &mut S,
    parametres: &ParametresEquipement<'_>,
) -> Result<(), ErreurTxn> {
    let courante = relire_equipement(session, parametres).await?;
    let d = nos_devices::ecarts::comparer(
        &parametres.copie.arbre,
        &courante,
        parametres.plan.mode_defauts,
    )
    .map_err(ErreurTxn::Donnees)?;
    if d.est_vide() {
        return Ok(());
    }
    let inverse =
        nos_data::diff::diff(&courante, &parametres.copie.arbre).map_err(ErreurTxn::Donnees)?;
    let edition = inverse.en_edition(nos_data::fusion::Suppression::Delete);
    let xml = nos_data::codec_xml::encoder_edition_xml(
        &edition,
        &nos_data::codec_xml::OptionsEncodage::default(),
    )
    .map_err(ErreurTxn::Donnees)?;
    session
        .editer(
            parametres.plan.cible,
            xml.as_bytes(),
            &nos_connect::netconf_client::OptionsEdition {
                operation_defaut: Some(parametres.plan.operation_defaut),
                ..Default::default()
            },
        )
        .await
        .map_err(|e| ErreurTxn::EchecEquipement {
            equipement: parametres.plan.equipement.clone(),
            etape: "abandon".into(),
            effet: EffetSurEquipement::Incertain,
            source: Box::new(e),
        })?;
    if parametres.plan.cible == nos_data::arbre::IdDatastore::Candidate {
        session
            .valider_candidat()
            .await
            .map_err(|e| ErreurTxn::EchecEquipement {
                equipement: parametres.plan.equipement.clone(),
                etape: "commit".into(),
                effet: EffetSurEquipement::Incertain,
                source: Box::new(e),
            })?;
    }
    let verif = relire_equipement(session, parametres).await?;
    let d = nos_devices::ecarts::comparer(
        &parametres.copie.arbre,
        &verif,
        parametres.plan.mode_defauts,
    )
    .map_err(ErreurTxn::Donnees)?;
    if !d.est_vide() {
        return Err(ErreurTxn::VerificationEchouee {
            equipement: parametres.plan.equipement.clone(),
            difference: d,
        });
    }
    Ok(())
}

/// **Relecture** : `lire_config_equipement` (racines du profil) décodée avec `schema`. Une erreur,
/// `ErreurDonnees` comprise, devient `ApplicationNonVerifiee` (effet `Modifie` : jamais une variante
/// « avant contact »).
///
/// ```no_run
/// # async fn exemple<S: nos_connect::netconf_client::SessionEquipement>(s: &mut S, p: &nos_txn::application::ParametresEquipement<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let _relue = nos_txn::application::relire_equipement(s, p).await?;
/// # Ok(()) }
/// ```
pub async fn relire_equipement<S: SessionEquipement>(
    session: &mut S,
    parametres: &ParametresEquipement<'_>,
) -> Result<ArbreDonnees, ErreurTxn> {
    nos_devices::synchro::lire_config_equipement(
        &parametres.plan.equipement,
        session,
        parametres.reglages,
        parametres.schema,
    )
    .await
    .map_err(|e| ErreurTxn::ApplicationNonVerifiee {
        equipement: parametres.plan.equipement.clone(),
        source: Box::new(e),
    })
}

/// Ce dont les opérations « hors transaction » (reprise, confirmation, annulation, prolongation
/// dans un nouveau processus) ont besoin : pas de plan, la copie suffit.
pub struct ParametresReprise<'a> {
    /// Fiche de l'équipement.
    pub equipement: &'a nos_devices::inventaire::Equipement,
    /// Cible SSH.
    pub cible: &'a nos_connect::netconf_transport::CibleSsh,
    /// Copie gardée **actuelle** (la copie A de la transaction : elle n'a pas changé).
    pub copie: &'a nos_store::moteur::ConfigStockee,
    /// Modèles.
    pub schema: &'a Arc<ContexteYang>,
    /// Réglages effectifs.
    pub reglages: &'a ReglagesEffectifs,
    /// Jeton `persist-id` de la transaction (`nos-<id>` ou celui de l'utilisateur).
    pub jeton: &'a str,
    /// Mode de protection de l'équipement (`transaction::mode_protection`) : décide si `cancel-commit` est
    /// permis (**seulement** avec `avec_persist`, jamais vers un équipement sans `1.1`).
    pub mode: crate::transaction::ModeProtection,
    /// Hachage `cible` du marqueur de début (`transaction::cible_du_message`) ; `None` pour un début de J1 :
    /// aucune détection de changement manuel possible, seule la comparaison à la copie compte.
    pub cible_hachage: Option<EmpreintePlan>,
    /// `--ecraser` : revenir à la copie même si la config relue diffère de la copie **et** de la cible.
    pub ecraser: bool,
    /// Délai maximal de l'opération entière (connexion comprise).
    pub delai: std::time::Duration,
}

/// Résultat d'une opération hors transaction sur un équipement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IssueEquipement {
    /// `running` était déjà égal à la copie.
    DejaALaCopie,
    /// `cancel-commit` avec `persist-id` a ramené l'équipement à la copie.
    Annulee,
    /// Plan inverse envoyé et vérifié.
    Restauree,
    /// Confirmation envoyée (`commit` avec `persist-id`) et vérifiée par relecture.
    Confirmee,
    /// Nouveau commit confirmé envoyé (prolongation).
    Prolongee,
}

/// **Retour à la copie** par un nouveau processus : connexion, `lock candidate` puis `lock running` (échec :
/// `EchecEquipement`), `cancel-commit` avec `persist-id` (erreur « aucune opération en attente » ignorée)
/// **seulement si `mode.garde_apres_session()`** (équipement `1.0` ou sans commit confirmé : rien à
/// annuler, une session fermée l'a déjà fait), `discard-changes` si `candidate`, relecture, puis :
/// égale à la copie → `DejaALaCopie` ou `Annulee` ; égale à la cible (hachage `cible`) →
/// [`restaurer_copie`] ; **ni l'une ni l'autre** (changement manuel) → `ChangementManuelDetecte` avec la
/// différence, **sauf** `ecraser` (alors restauration) ; puis `unlock`, fermeture. Idempotente. Sert à
/// `annuler`, à `reprendre` et à l'abandon après reconnexion.
///
/// # Erreurs
///
/// `EchecEquipement`, `ApplicationNonVerifiee`, `VerificationEchouee`, `ChangementManuelDetecte`.
///
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(c: &C, p: &nos_txn::application::ParametresReprise<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let issue = nos_txn::application::retour_a_la_copie(c, p).await?;
/// println!("{issue:?}");
/// # Ok(()) }
/// ```
pub async fn retour_a_la_copie<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
) -> Result<IssueEquipement, ErreurTxn> {
    let cible = nos_devices::inventaire::Inventaire::cible_ssh(parametres.equipement)
        .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
    retour_a_la_copie_avec_cible(connecteur, parametres, &cible).await
}

async fn appel_avec_delai<T>(
    delai: std::time::Duration,
    operation: &str,
    futur: impl std::future::Future<Output = Result<T, ErreurConnexion>>,
) -> Result<T, ErreurConnexion> {
    match tokio::time::timeout(delai, futur).await {
        Ok(resultat) => resultat,
        Err(_) => Err(ErreurConnexion::DelaiDepasse {
            operation: operation.to_owned(),
            duree: delai,
        }),
    }
}

async fn ouvrir_et_verrouiller_reprise<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
    cible: &nos_connect::netconf_transport::CibleSsh,
) -> Result<(C::Session, Vec<nos_data::arbre::IdDatastore>), ErreurTxn> {
    use crate::transaction::ModeProtection;
    let mut session = match appel_avec_delai(
        parametres.delai,
        "connexion",
        connecteur.ouvrir(cible, None),
    )
    .await
    {
        Ok(session) => session,
        Err(source) => {
            return Err(ErreurTxn::EchecEquipement {
                equipement: parametres.equipement.id.clone(),
                etape: "connexion".into(),
                effet: EffetSurEquipement::Inchange,
                source: Box::new(extraire_cause_connexion(source)),
            });
        }
    };
    let datastores = if matches!(parametres.mode, ModeProtection::RunningSeul) {
        vec![nos_data::arbre::IdDatastore::Running]
    } else {
        vec![
            nos_data::arbre::IdDatastore::Candidate,
            nos_data::arbre::IdDatastore::Running,
        ]
    };
    let mut verrouilles = Vec::new();
    for datastore in &datastores {
        if let Err(source) =
            appel_avec_delai(parametres.delai, "lock", session.verrouiller(*datastore)).await
        {
            for verrouille in verrouilles.iter().rev() {
                let _ = appel_avec_delai(
                    parametres.delai,
                    "unlock",
                    session.deverrouiller(*verrouille),
                )
                .await;
            }
            let _ = appel_avec_delai(parametres.delai, "close-session", session.fermer()).await;
            return Err(ErreurTxn::EchecEquipement {
                equipement: parametres.equipement.id.clone(),
                etape: "verrou".into(),
                effet: EffetSurEquipement::Inchange,
                source: Box::new(source),
            });
        }
        verrouilles.push(*datastore);
    }
    Ok((session, verrouilles))
}

async fn deverrouiller_et_fermer_reprise<S: SessionEquipement>(
    mut session: S,
    verrouilles: &[nos_data::arbre::IdDatastore],
    delai: std::time::Duration,
) {
    for datastore in verrouilles.iter().rev() {
        let _ = appel_avec_delai(delai, "unlock", session.deverrouiller(*datastore)).await;
    }
    let _ = tokio::time::timeout(delai, session.fermer()).await;
}

fn plan_et_sequence_reprise(
    parametres: &ParametresReprise<'_>,
) -> (Plan, crate::transaction::SequenceEquipement) {
    let plan = Plan {
        id: IdTransaction::nouveau(),
        equipement: parametres.equipement.id.clone(),
        version_base: parametres.copie.version,
        cible: parametres.reglages.cible,
        difference: nos_data::diff::Difference::vide(Arc::clone(parametres.schema)),
        voulue: parametres.copie.arbre.clone(),
        edition_envoyee: nos_data::fusion::Edition::nouvelle(Arc::clone(parametres.schema)),
        charge: Vec::new(),
        etapes: Vec::new(),
        empreinte: EmpreintePlan::depuis_octets([0; 32]),
        operation_defaut: parametres.reglages.operation_par_defaut,
        empreinte_schema: parametres.copie.empreinte_schema,
        mode_defauts: parametres.reglages.mode_defauts,
    };
    let sequence = crate::transaction::SequenceEquipement {
        equipement: parametres.equipement.id.clone(),
        mode: parametres.mode,
        preparation: Vec::new(),
        decision: Vec::new(),
        fin: Vec::new(),
    };
    (plan, sequence)
}

async fn retour_a_la_copie_avec_cible<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
    cible: &nos_connect::netconf_transport::CibleSsh,
) -> Result<IssueEquipement, ErreurTxn> {
    use crate::transaction::ModeProtection;
    let (mut session, verrouilles) =
        ouvrir_et_verrouiller_reprise(connecteur, parametres, cible).await?;
    let annulee = if parametres.mode.garde_apres_session() {
        appel_avec_delai(
            parametres.delai,
            "cancel-commit",
            session.annuler_commit(Some(parametres.jeton)),
        )
        .await
        .is_ok()
    } else {
        false
    };
    if !matches!(parametres.mode, ModeProtection::RunningSeul) {
        let _ = appel_avec_delai(parametres.delai, "discard-changes", session.abandonner()).await;
    }
    let (plan, sequence) = plan_et_sequence_reprise(parametres);
    let copie = parametres.copie;
    let params = ParametresEquipement {
        equipement: parametres.equipement,
        cible,
        plan: &plan,
        sequence: &sequence,
        copie,
        schema: parametres.schema,
        reglages: parametres.reglages,
        jeton: parametres.jeton,
        delai_preparation: parametres.delai,
        controle_synchro: None,
    };
    let relue = match tokio::time::timeout(
        parametres.delai,
        relire_equipement(&mut session, &params),
    )
    .await
    {
        Ok(Ok(arbre)) => arbre,
        Ok(Err(e)) => {
            deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
            return Err(e);
        }
        Err(_) => {
            deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
            return Err(ErreurTxn::EchecEquipement {
                equipement: parametres.equipement.id.clone(),
                etape: "relecture".into(),
                effet: EffetSurEquipement::Incertain,
                source: Box::new(ErreurConnexion::DelaiDepasse {
                    operation: "get-config".into(),
                    duree: parametres.delai,
                }),
            });
        }
    };
    let diff = match nos_devices::ecarts::comparer(
        &parametres.copie.arbre,
        &relue,
        parametres.reglages.mode_defauts,
    ) {
        Ok(diff) => diff,
        Err(e) => {
            deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
            return Err(ErreurTxn::Donnees(e));
        }
    };
    let issue = if diff.est_vide() {
        if annulee {
            IssueEquipement::Annulee
        } else {
            IssueEquipement::DejaALaCopie
        }
    } else {
        let est_cible = parametres.cible_hachage.is_some_and(|h| {
            empreinte_configuration_locale(&relue, parametres.reglages.mode_defauts) == h
        });
        if !est_cible && !parametres.ecraser {
            deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
            return Err(ErreurTxn::ChangementManuelDetecte {
                equipement: parametres.equipement.id.clone(),
                difference: diff,
            });
        }
        match tokio::time::timeout(parametres.delai, restaurer_copie(&mut session, &params)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
                return Err(e);
            }
            Err(_) => {
                deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
                return Err(ErreurTxn::EchecEquipement {
                    equipement: parametres.equipement.id.clone(),
                    etape: "restauration".into(),
                    effet: EffetSurEquipement::Incertain,
                    source: Box::new(ErreurConnexion::DelaiDepasse {
                        operation: "restauration".into(),
                        duree: parametres.delai,
                    }),
                });
            }
        }
        IssueEquipement::Restauree
    };
    deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
    Ok(issue)
}

/// **Confirmation** par un nouveau processus : connexion, `lock candidate` puis `lock running`, `commit`
/// avec `persist-id` (équipement déjà confirmé : « aucune opération en attente » accepté **si** la
/// relecture a le hachage `cible`), relecture (rendue pour le commit final, qui vérifie le hachage),
/// `unlock`, fermeture. Équipement qui a oublié le commit (redémarré,
/// expiré) : l'erreur `<rpc-error>` du `commit` ou la relecture ≠ voulue (`VerificationEchouee`) le
/// disent.
///
/// # Erreurs
///
/// `EchecEquipement`, `ApplicationNonVerifiee`.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(c: &C, p: &nos_txn::application::ParametresReprise<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let _relue = nos_txn::application::confirmer_par_jeton(c, p).await?;
/// # Ok(()) }
/// ```
pub async fn confirmer_par_jeton<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
) -> Result<ArbreDonnees, ErreurTxn> {
    let cible = nos_devices::inventaire::Inventaire::cible_ssh(parametres.equipement)
        .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
    confirmer_par_jeton_avec_cible(connecteur, parametres, &cible).await
}

async fn confirmer_par_jeton_avec_cible<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
    cible: &nos_connect::netconf_transport::CibleSsh,
) -> Result<ArbreDonnees, ErreurTxn> {
    let (mut session, verrouilles) =
        ouvrir_et_verrouiller_reprise(connecteur, parametres, cible).await?;
    let (plan, sequence) = plan_et_sequence_reprise(parametres);
    let params = ParametresEquipement {
        equipement: parametres.equipement,
        cible,
        plan: &plan,
        sequence: &sequence,
        copie: parametres.copie,
        schema: parametres.schema,
        reglages: parametres.reglages,
        jeton: parametres.jeton,
        delai_preparation: parametres.delai,
        controle_synchro: None,
    };
    let confirmation = appel_avec_delai(
        parametres.delai,
        "commit",
        session.confirmer_commit(Some(parametres.jeton)),
    )
    .await;
    let rattrapage_permis = matches!(
        parametres.mode,
        crate::transaction::ModeProtection::CandidateConfirme { avec_persist: true }
    );
    let rien_en_attente = rattrapage_permis
        && confirmation
            .as_ref()
            .is_err_and(rpc_aucune_operation_en_attente_application);
    let arbre = if confirmation.is_ok() || rien_en_attente {
        match tokio::time::timeout(parametres.delai, relire_equipement(&mut session, &params)).await
        {
            Ok(Ok(arbre)) => {
                if rien_en_attente
                    && !parametres.cible_hachage.is_some_and(|empreinte| {
                        empreinte_configuration_locale(&arbre, parametres.reglages.mode_defauts)
                            == empreinte
                    })
                {
                    Err(ErreurTxn::ApplicationNonVerifiee {
                        equipement: parametres.equipement.id.clone(),
                        source: Box::new(ErreurEquipement::InventaireInvalide {
                            raison:
                                "confirmation déjà effectuée mais la cible relue ne correspond pas"
                                    .into(),
                        }),
                    })
                } else {
                    Ok(arbre)
                }
            }
            Ok(Err(e)) => Err(e),
            Err(_) => Err(ErreurTxn::EchecEquipement {
                equipement: parametres.equipement.id.clone(),
                etape: "relecture".into(),
                effet: EffetSurEquipement::Modifie,
                source: Box::new(ErreurConnexion::DelaiDepasse {
                    operation: "get-config".into(),
                    duree: parametres.delai,
                }),
            }),
        }
    } else {
        let source = match confirmation {
            Err(erreur) => erreur,
            Ok(()) => ErreurConnexion::SessionFermee,
        };
        Err(ErreurTxn::EchecEquipement {
            equipement: parametres.equipement.id.clone(),
            etape: "commit".into(),
            effet: EffetSurEquipement::Incertain,
            source: Box::new(source),
        })
    };
    deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
    arbre
}

/// **Prolongation** par un nouveau processus : connexion, `lock`, nouveau commit confirmé avec
/// `persist-id` et le délai (demande à M6), `unlock`, fermeture.
///
/// # Erreurs
///
/// `EchecEquipement`.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(c: &C, p: &nos_txn::application::ParametresReprise<'_>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// nos_txn::application::prolonger_par_jeton(c, p, std::time::Duration::from_secs(120)).await?;
/// # Ok(()) }
/// ```
pub async fn prolonger_par_jeton<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
    delai: std::time::Duration,
) -> Result<(), ErreurTxn> {
    let cible = nos_devices::inventaire::Inventaire::cible_ssh(parametres.equipement)
        .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
    prolonger_par_jeton_avec_cible(connecteur, parametres, delai, &cible).await
}

async fn prolonger_par_jeton_avec_cible<C: Connecteur>(
    connecteur: &C,
    parametres: &ParametresReprise<'_>,
    delai: std::time::Duration,
    cible: &nos_connect::netconf_transport::CibleSsh,
) -> Result<(), ErreurTxn> {
    let (mut session, verrouilles) =
        ouvrir_et_verrouiller_reprise(connecteur, parametres, cible).await?;
    let resultat = appel_avec_delai(
        parametres.delai,
        "commit",
        session.commit_confirme_prolonge(delai, parametres.jeton, None),
    )
    .await
    .map_err(|e| ErreurTxn::EchecEquipement {
        equipement: parametres.equipement.id.clone(),
        etape: "commit".into(),
        effet: EffetSurEquipement::Incertain,
        source: Box::new(e),
    });
    deverrouiller_et_fermer_reprise(session, &verrouilles, parametres.delai).await;
    resultat
}

fn rpc_aucune_operation_en_attente_application(erreur: &ErreurConnexion) -> bool {
    let ErreurConnexion::Rpc { erreurs, .. } = erreur.cause() else {
        return false;
    };
    erreurs.iter().any(|rpc| {
        rpc.message.as_deref().is_some_and(|message| {
            let message = message.to_ascii_lowercase();
            message.contains("aucune opération en attente")
                || message.contains("aucun commit confirmé n'est en attente")
                || message.contains("persist-id fourni sans confirmation en attente")
                || message.contains("no confirmed commit pending")
                || message.contains("no confirmed commit in progress")
        })
    })
}

pub(crate) fn empreinte_configuration_locale(
    arbre: &ArbreDonnees,
    mode: nos_data::defauts::ModeDefauts,
) -> EmpreintePlan {
    use sha2::Digest;
    let normalise = if mode == nos_data::defauts::ModeDefauts::Explicite {
        nos_data::defauts::forme_explicite(arbre)
    } else {
        nos_data::defauts::forme_reduite(arbre)
    };
    let xml = nos_data::codec_xml::encoder_xml(
        &normalise,
        &nos_data::codec_xml::OptionsEncodage::default(),
    );
    let mut h = sha2::Sha256::new();
    h.update(b"nos-txn-cible-v1");
    h.update(xml.as_bytes());
    EmpreintePlan::depuis_octets(h.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::EtapePlan::*;
    use crate::suivi::cloturer_transactions_inachevees;
    use nos_data::arbre::IdDatastore::{Candidate, Running};
    use nos_devices::inventaire::SourceIdentifiants;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};

    // exigence: NSO-TXN-ATOMIQUE-01
    #[test]
    fn empreinte_cible_est_commune_et_stable() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let arbre = ArbreDonnees::nouveau(Arc::clone(&schema));
        let empreinte =
            empreinte_configuration_locale(&arbre, nos_data::defauts::ModeDefauts::Explicite);
        let id = IdTransaction::depuis_valeur(218);
        let equipement = IdEquipement::nouveau("r1").unwrap();
        let plan = EmpreintePlan::depuis_octets([4; 32]);
        let marqueur = crate::transaction::message_debut_cible(id, &equipement, &plan, &empreinte);
        assert_eq!(
            crate::transaction::cible_du_message(&marqueur),
            Some(empreinte)
        );
    }

    use nos_connect::netconf_client::ConnecteurNetconf;
    use nos_connect::profil::ProfilEquipement;

    #[derive(Clone, Default)]
    struct SessionStub {
        capacites: nos_connect::netconf_client::Capacites,
        config: Vec<u8>,
        config_apres_edition: Option<Vec<u8>>,
        fail_on: Option<&'static str>,
        operations: Vec<&'static str>,
    }

    impl SessionStub {
        fn enregistrer(&mut self, operation: &'static str) -> Result<(), ErreurConnexion> {
            self.operations.push(operation);
            if self.fail_on == Some(operation) {
                Err(ErreurConnexion::SessionFermee)
            } else {
                Ok(())
            }
        }
    }

    struct ConnecteurStub {
        session: SessionStub,
    }

    impl ConnecteurStub {
        fn avec_session(session: SessionStub) -> Self {
            Self { session }
        }
    }

    impl Connecteur for ConnecteurStub {
        type Session = SessionStub;

        async fn ouvrir(
            &self,
            _cible: &nos_connect::netconf_transport::CibleSsh,
            _observateur: Option<Arc<dyn ObservateurEchanges>>,
        ) -> Result<Self::Session, ErreurConnexion> {
            Ok(self.session.clone())
        }
    }

    impl SessionEquipement for SessionStub {
        fn capacites(&self) -> &nos_connect::netconf_client::Capacites {
            &self.capacites
        }

        fn est_utilisable(&self) -> bool {
            true
        }

        fn reglages(&self) -> Option<&ReglagesEffectifs> {
            None
        }

        async fn lire_config(
            &mut self,
            _source: IdDatastore,
            _filtre: Option<&nos_connect::netconf_client::Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            self.enregistrer("lire_config")?;
            Ok(self.config.clone())
        }

        async fn lire_etat(
            &mut self,
            _filtre: Option<&nos_connect::netconf_client::Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            self.enregistrer("lire_etat")?;
            Ok(Vec::new())
        }

        async fn obtenir_schema(
            &mut self,
            _identifiant: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ErreurConnexion> {
            self.enregistrer("obtenir_schema")?;
            Ok(String::new())
        }

        async fn editer(
            &mut self,
            _cible: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            self.enregistrer("editer")?;
            if let Some(config) = self.config_apres_edition.take() {
                self.config = config;
            }
            Ok(())
        }

        async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            self.enregistrer("verrouiller")
        }

        async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            self.enregistrer("deverrouiller")
        }

        async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
            self.enregistrer("valider")
        }

        async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
            self.enregistrer("valider_candidat")
        }

        async fn commit_confirme(
            &mut self,
            _delai: Duration,
            _persist: Option<&str>,
        ) -> Result<(), ErreurConnexion> {
            self.enregistrer("commit_confirme")
        }

        async fn confirmer_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ErreurConnexion> {
            self.enregistrer("confirmer_commit")
        }

        async fn annuler_commit(
            &mut self,
            _persist_id: Option<&str>,
        ) -> Result<(), ErreurConnexion> {
            self.enregistrer("annuler_commit")
        }

        async fn commit_confirme_prolonge(
            &mut self,
            _delai: Duration,
            _persist_id: &str,
            _nouveau_jeton: Option<&str>,
        ) -> Result<(), ErreurConnexion> {
            self.enregistrer("commit_confirme_prolonge")
        }

        async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
            self.enregistrer("abandonner")
        }

        async fn fermer(self) -> Result<(), ErreurConnexion> {
            Ok(())
        }
    }

    fn connecteur_test() -> ConnecteurNetconf {
        let yaml = "nom: test\nmarque: test\nmodele: test\nfamille: test\nniveau_support: simulateur\n\
                    reconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
                    modules:\n  source: get-schema\n  depart: [\"m\"]\n\
                    datastore_cible: running\nverrouiller: false\nvalider_avant_commit: false\n\
                    filtres_lecture:\n  - '<conf xmlns=\"urn:test\"/>'\ndelais:\n  connexion_s: 1\n  reponse_s: 1\n";
        let profil = ProfilEquipement::depuis_yaml(yaml).unwrap();
        ConnecteurNetconf::pour_profil(profil)
    }

    fn reglages_test() -> ReglagesEffectifs {
        ReglagesEffectifs {
            cible: IdDatastore::Running,
            verrouiller: false,
            valider: false,
            suppression: nos_data::fusion::Suppression::Delete,
            operation_par_defaut: nos_data::fusion::OperationParDefaut::Fusion,
            mode_defauts: nos_data::defauts::ModeDefauts::Explicite,
            filtres_lecture: vec![],
        }
    }

    fn gabarit_plan(schema: Arc<ContexteYang>) -> Plan {
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let diff = nos_data::diff::Difference::depuis_changements(schema.clone(), vec![]).unwrap();
        let edition = diff.en_edition(nos_data::fusion::Suppression::Delete);
        Plan {
            id: IdTransaction::nouveau(),
            equipement: r1,
            version_base: NumeroCommit(1),
            cible: IdDatastore::Running,
            difference: diff,
            voulue: ArbreDonnees::nouveau(schema.clone()),
            edition_envoyee: edition,
            charge: vec![1, 2, 3],
            etapes: vec![EtapePlan::Editer(IdDatastore::Running)],
            empreinte: EmpreintePlan::depuis_octets([1u8; 32]),
            operation_defaut: nos_data::fusion::OperationParDefaut::Fusion,
            empreinte_schema: schema.empreinte(),
            mode_defauts: nos_data::defauts::ModeDefauts::Explicite,
        }
    }

    fn gabarit_equipement() -> Equipement {
        Equipement::nouveau(
            "r1",
            "127.0.0.1",
            "profil",
            SourceIdentifiants::Environnement {
                utilisateur: "U".into(),
                mot_de_passe: "P".into(),
            },
            "SHA256:abc",
        )
        .unwrap()
    }

    fn parametres_equipement_test<'a>(
        equipement: &'a Equipement,
        plan: &'a Plan,
        sequence: &'a crate::transaction::SequenceEquipement,
        copie: &'a nos_store::moteur::ConfigStockee,
        schema: &'a Arc<ContexteYang>,
        reglages: &'a ReglagesEffectifs,
        cible: &'a nos_connect::netconf_transport::CibleSsh,
    ) -> ParametresEquipement<'a> {
        ParametresEquipement {
            equipement,
            cible,
            plan,
            sequence,
            copie,
            schema,
            reglages,
            jeton: "nos-test",
            delai_preparation: Duration::from_secs(1),
            controle_synchro: None,
        }
    }

    fn stub_cible() -> nos_connect::netconf_transport::CibleSsh {
        use nos_connect::netconf_transport::{
            Authentification, CibleSsh, Secret, VerificationHote,
        };
        CibleSsh::nouvelle(
            "127.0.0.1",
            "test",
            Authentification::MotDePasse(Secret::nouveau("test-only".into())),
            VerificationHote::Empreinte("SHA256:test".into()),
        )
    }

    fn copie_vide(schema: &Arc<ContexteYang>) -> nos_store::moteur::ConfigStockee {
        nos_store::moteur::ConfigStockee {
            arbre: ArbreDonnees::nouveau(schema.clone()),
            version: NumeroCommit(1),
            empreinte_schema: schema.empreinte(),
        }
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-VERROU-05
    #[tokio::test]
    async fn reprise_verrouille_les_datastores_selon_le_mode() {
        use crate::transaction::ModeProtection;
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let equipement = gabarit_equipement();
        let cible = stub_cible();
        let copie = copie_vide(&schema);
        let reglages = reglages_test();
        let connecteur = ConnecteurStub::avec_session(SessionStub::default());
        let params = ParametresReprise {
            equipement: &equipement,
            cible: &cible,
            copie: &copie,
            schema: &schema,
            reglages: &reglages,
            jeton: "nos-test",
            mode: ModeProtection::CandidateConfirme { avec_persist: true },
            cible_hachage: None,
            ecraser: false,
            delai: Duration::from_secs(1),
        };
        let (session, verrouilles) = ouvrir_et_verrouiller_reprise(&connecteur, &params, &cible)
            .await
            .unwrap();
        assert_eq!(verrouilles, vec![Candidate, Running]);
        deverrouiller_et_fermer_reprise(session, &verrouilles, Duration::from_secs(1)).await;

        let running_seul = ParametresReprise {
            mode: ModeProtection::RunningSeul,
            ..params
        };
        let (session, verrouilles) =
            ouvrir_et_verrouiller_reprise(&connecteur, &running_seul, &cible)
                .await
                .unwrap();
        assert_eq!(verrouilles, vec![Running]);
        deverrouiller_et_fermer_reprise(session, &verrouilles, Duration::from_secs(1)).await;
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn application_multi_preparation_confirmation_et_annulation_confirmee() {
        use crate::transaction::{EtapeTransaction as ET, ModeProtection, SequenceEquipement};

        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let mut plan = gabarit_plan(schema.clone());
        plan.cible = Candidate;
        plan.voulue = ArbreDonnees::nouveau(schema.clone());
        let equipement = gabarit_equipement();
        let copie = copie_vide(&schema);
        let sequence = SequenceEquipement {
            equipement: plan.equipement.clone(),
            mode: ModeProtection::CandidateConfirme { avec_persist: true },
            preparation: vec![
                ET::Verrouiller(Candidate),
                ET::ControlerSynchro,
                ET::Editer(Candidate),
                ET::Valider(Candidate),
                ET::CommitConfirme {
                    delai: Duration::ZERO,
                    avec_persist: true,
                },
                ET::Relire,
            ],
            decision: vec![ET::Confirmer { avec_persist: true }],
            fin: vec![ET::Deverrouiller(Candidate)],
        };
        let cible = stub_cible();
        let mut reglages = reglages_test();
        reglages.filtres_lecture = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let params = parametres_equipement_test(
            &equipement,
            &plan,
            &sequence,
            &copie,
            &schema,
            &reglages,
            &cible,
        );
        let connecteur = ConnecteurStub::avec_session(SessionStub {
            capacites: nos_connect::netconf_client::Capacites {
                candidate: true,
                validate: true,
                confirmed_commit: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let mut pret = preparer_equipement(&connecteur, &params)
            .await
            .unwrap_or_else(|e| panic!("la préparation candidate doit réussir: {}", e.erreur));
        assert_eq!(pret.etat, EtatEquipement::CommitProvisoire);
        confirmer_equipement(&mut pret, &params).await.unwrap();
        assert_eq!(pret.etat, EtatEquipement::Confirme);
        annuler_equipement(&mut pret, &params).await.unwrap();
        assert_eq!(pret.etat, EtatEquipement::Intact);
        let mut pret_provisoire = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub {
                capacites: nos_connect::netconf_client::Capacites {
                    candidate: true,
                    ..Default::default()
                },
                ..Default::default()
            },
            etat: EtatEquipement::CommitProvisoire,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        annuler_equipement(&mut pret_provisoire, &params)
            .await
            .unwrap();
        assert!(
            pret_provisoire
                .session
                .operations
                .contains(&"annuler_commit")
        );
        assert!(pret.session.operations.contains(&"confirmer_commit"));
        let mut pret_candidate = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub::default(),
            etat: EtatEquipement::CandidateEditee,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        annuler_equipement(&mut pret_candidate, &params)
            .await
            .unwrap();
        assert!(pret_candidate.session.operations.contains(&"abandonner"));
    }

    // exigence: NSO-TXN-CONFIRME-04, RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn application_restaurer_copie_envoie_diff_inverse_et_verifie_commit_candidate() {
        use crate::transaction::{EtapeTransaction as ET, ModeProtection, SequenceEquipement};

        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module test-restore { yang-version 1.1; namespace \"urn:test\"; prefix t; container conf { leaf nom { type string; } } }",
                    FormatSource::Yang,
                )
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let equipement = gabarit_equipement();
        let mut plan = gabarit_plan(schema.clone());
        plan.cible = Candidate;
        let sequence = SequenceEquipement {
            equipement: plan.equipement.clone(),
            mode: ModeProtection::CandidateSimple,
            preparation: Vec::new(),
            decision: vec![ET::CommitSimple, ET::Relire],
            fin: vec![ET::Deverrouiller(Candidate)],
        };
        let copie = copie_vide(&schema);
        let cible = stub_cible();
        let mut reglages = reglages_test();
        reglages.filtres_lecture = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let params = parametres_equipement_test(
            &equipement,
            &plan,
            &sequence,
            &copie,
            &schema,
            &reglages,
            &cible,
        );
        let mut session = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            config_apres_edition: Some(Vec::new()),
            ..Default::default()
        };

        restaurer_copie(&mut session, &params).await.unwrap();
        assert!(session.operations.contains(&"editer"));
        assert!(session.operations.contains(&"valider_candidat"));
        assert!(session.config.is_empty());

        let mut pret = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub::default(),
            etat: EtatEquipement::CandidateEditee,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        confirmer_equipement(&mut pret, &params).await.unwrap();
        assert_eq!(pret.etat, EtatEquipement::Applique);
        assert!(pret.relue.is_some());
        annuler_equipement(&mut pret, &params).await.unwrap();
        assert_eq!(pret.etat, EtatEquipement::Intact);
        assert!(pret.session.operations.contains(&"valider_candidat"));
        assert!(pret.session.operations.contains(&"deverrouiller"));

        let mut edition_refusee = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            fail_on: Some("editer"),
            ..Default::default()
        };
        assert!(matches!(
            restaurer_copie(&mut edition_refusee, &params).await,
            Err(ErreurTxn::EchecEquipement { etape, .. }) if etape == "abandon"
        ));

        let mut commit_refuse = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            fail_on: Some("valider_candidat"),
            ..Default::default()
        };
        assert!(matches!(
            restaurer_copie(&mut commit_refuse, &params).await,
            Err(ErreurTxn::EchecEquipement { etape, .. }) if etape == "commit"
        ));

        let mut restauration_inverifiable = SessionStub {
            config: b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            config_apres_edition: Some(
                b"<conf xmlns=\"urn:test\"><nom>routeur</nom></conf>".to_vec(),
            ),
            ..Default::default()
        };
        assert!(matches!(
            restaurer_copie(&mut restauration_inverifiable, &params).await,
            Err(ErreurTxn::VerificationEchouee { .. })
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-06, RFC6241-7.5-MUST-1
    #[tokio::test]
    async fn application_erreurs_des_operations_equipement_sont_typees() {
        use crate::transaction::{EtapeTransaction as ET, ModeProtection, SequenceEquipement};

        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let equipement = gabarit_equipement();
        let plan = gabarit_plan(schema.clone());
        let copie = copie_vide(&schema);
        let cible = stub_cible();
        let mut reglages = reglages_test();
        reglages.filtres_lecture = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let sequence = SequenceEquipement {
            equipement: plan.equipement.clone(),
            mode: ModeProtection::CandidateConfirme { avec_persist: true },
            preparation: Vec::new(),
            decision: vec![ET::CommitSimple],
            fin: vec![ET::Deverrouiller(Candidate)],
        };
        let params = parametres_equipement_test(
            &equipement,
            &plan,
            &sequence,
            &copie,
            &schema,
            &reglages,
            &cible,
        );
        let sequence_sans_persist = SequenceEquipement {
            equipement: plan.equipement.clone(),
            mode: ModeProtection::CandidateConfirme {
                avec_persist: false,
            },
            preparation: Vec::new(),
            decision: vec![
                ET::Confirmer {
                    avec_persist: false,
                },
                ET::Relire,
            ],
            fin: Vec::new(),
        };
        let params_sans_persist = parametres_equipement_test(
            &equipement,
            &plan,
            &sequence_sans_persist,
            &copie,
            &schema,
            &reglages,
            &cible,
        );
        let mut pret_confirme = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub::default(),
            etat: EtatEquipement::CommitProvisoire,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        confirmer_equipement(&mut pret_confirme, &params_sans_persist)
            .await
            .unwrap();
        assert_eq!(pret_confirme.etat, EtatEquipement::Confirme);
        assert!(pret_confirme.relue.is_some());

        let mut pret = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub {
                fail_on: Some("valider_candidat"),
                ..Default::default()
            },
            etat: EtatEquipement::CandidateEditee,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        assert!(matches!(
            confirmer_equipement(&mut pret, &params).await,
            Err(ErreurTxn::EchecEquipement { etape, .. }) if etape == "commit"
        ));
        assert_eq!(pret.etat, EtatEquipement::CandidateEditee);

        let mut pret = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub {
                fail_on: Some("abandonner"),
                ..Default::default()
            },
            etat: EtatEquipement::CandidateEditee,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        assert!(matches!(
            annuler_equipement(&mut pret, &params).await,
            Err(ErreurTxn::EchecEquipement { etape, .. }) if etape == "abandon"
        ));

        let mut pret = EquipementPret {
            equipement: plan.equipement.clone(),
            session: SessionStub {
                fail_on: Some("annuler_commit"),
                ..Default::default()
            },
            etat: EtatEquipement::CommitProvisoire,
            relue: None,
            envoye: Vec::new(),
            chronologie: Vec::new(),
        };
        assert!(matches!(
            annuler_equipement(&mut pret, &params).await,
            Err(ErreurTxn::EchecEquipement { etape, .. }) if etape == "abandon"
        ));

        let mut session = SessionStub {
            fail_on: Some("lire_config"),
            ..Default::default()
        };
        assert!(matches!(
            restaurer_copie(&mut session, &params).await,
            Err(ErreurTxn::ApplicationNonVerifiee { .. })
        ));
        assert!(session.est_utilisable());
        assert!(session.reglages().is_none());
        assert!(session.lire_etat(None).await.unwrap().is_empty());
        assert!(
            session
                .obtenir_schema("m", None, "yang")
                .await
                .unwrap()
                .is_empty()
        );
    }

    // exigence: NSO-TXN-CONFIRME-02, NSO-TXN-CONFIRME-04
    #[tokio::test]
    async fn application_operations_hors_transaction_avec_jeton() {
        use crate::transaction::ModeProtection;

        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let equipement = gabarit_equipement();
        let copie = copie_vide(&schema);
        let mut reglages = reglages_test();
        reglages.filtres_lecture = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let cible = stub_cible();
        let params = ParametresReprise {
            equipement: &equipement,
            cible: &cible,
            copie: &copie,
            schema: &schema,
            reglages: &reglages,
            jeton: "nos-test",
            mode: ModeProtection::RunningSeul,
            cible_hachage: None,
            ecraser: false,
            delai: Duration::from_secs(1),
        };
        let connecteur = ConnecteurStub::avec_session(SessionStub::default());

        assert_eq!(
            retour_a_la_copie_avec_cible(&connecteur, &params, &cible)
                .await
                .unwrap(),
            IssueEquipement::DejaALaCopie
        );
        let relue = confirmer_par_jeton_avec_cible(&connecteur, &params, &cible)
            .await
            .unwrap();
        assert_eq!(relue.taille(), 0);
        prolonger_par_jeton_avec_cible(&connecteur, &params, Duration::from_secs(30), &cible)
            .await
            .unwrap();
    }

    // exigence: NSO-TXN-ATOMIQUE-01, RFC6241-7.6-MUST-1
    #[tokio::test]
    async fn application_plan_malforme_rend_une_erreur_de_relecture_nverifiee() {
        const NOM: &str =
            "application::tests::application_plan_malforme_rend_une_erreur_de_relecture_nverifiee";
        const UTILISATEUR: &str = "NOS_WP216_APP_TEST_USER";
        const MOT_DE_PASSE: &str = "NOS_WP216_APP_TEST_PASSWORD";
        if std::env::var("NOS_WP216_APP_TEST_CHILD").as_deref() != Ok(NOM) {
            let sortie = std::process::Command::new(std::env::current_exe().unwrap())
                .args([NOM, "--exact", "--nocapture", "--test-threads=1"])
                .env("NOS_WP216_APP_TEST_CHILD", NOM)
                .env(UTILISATEUR, "test-user")
                .env(MOT_DE_PASSE, "test-password")
                .output()
                .unwrap();
            let texte = format!(
                "{}\n{}",
                String::from_utf8_lossy(&sortie.stdout),
                String::from_utf8_lossy(&sortie.stderr)
            );
            assert!(
                sortie.status.success(),
                "le scénario enfant échoue : {texte}"
            );
            return;
        }

        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let autre_schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(
                    "module autre { yang-version 1.1; namespace \"urn:autre\"; prefix a; leaf x { type string; } }",
                    FormatSource::Yang,
                )
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let mut equipement = gabarit_equipement();
        equipement.identifiants = SourceIdentifiants::Environnement {
            utilisateur: UTILISATEUR.into(),
            mot_de_passe: MOT_DE_PASSE.into(),
        };
        let magasin = Magasin::en_memoire().unwrap();
        initialiser_magasin_equipement(&magasin, &equipement.id, schema.clone());
        let mut reglages = reglages_test();
        reglages.filtres_lecture = vec!["<conf xmlns=\"urn:test\"/>".into()];
        let options =
            OptionsApplication::nouvelles("alice", "test", Horodatage(2), schema.clone(), reglages);
        let connecteur = ConnecteurStub::avec_session(SessionStub::default());

        let mut sans_point_effet = gabarit_plan(schema.clone());
        sans_point_effet.id = IdTransaction::depuis_valeur(10);
        sans_point_effet.etapes = vec![EtapePlan::ControlerSynchro];
        let erreur = appliquer_plan(
            &sans_point_effet,
            &connecteur,
            &equipement,
            &magasin,
            &options,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&erreur, ErreurTxn::ApplicationNonVerifiee { .. }),
            "erreur inattendue pour le plan sans relecture: {erreur}"
        );

        let mut schema_incoherent = gabarit_plan(schema.clone());
        schema_incoherent.id = IdTransaction::depuis_valeur(11);
        schema_incoherent.voulue = ArbreDonnees::nouveau(autre_schema.clone());
        let magasin_incoherent = Magasin::en_memoire().unwrap();
        initialiser_magasin_equipement(&magasin_incoherent, &equipement.id, schema.clone());
        let erreur = appliquer_plan(
            &schema_incoherent,
            &connecteur,
            &equipement,
            &magasin_incoherent,
            &options,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&erreur, ErreurTxn::ApplicationNonVerifiee { .. }),
            "erreur inattendue pour le schéma incohérent: {erreur}"
        );

        let magasin_schema_ancien = Magasin::en_memoire().unwrap();
        initialiser_magasin_equipement(&magasin_schema_ancien, &equipement.id, schema.clone());
        let plan_schema_incompatible = gabarit_plan(autre_schema.clone());
        let options_schema_incompatible = OptionsApplication::nouvelles(
            "alice",
            "schema incompatible",
            Horodatage(2),
            autre_schema,
            reglages_test(),
        );
        assert!(matches!(
            appliquer_plan(
                &plan_schema_incompatible,
                &connecteur,
                &equipement,
                &magasin_schema_ancien,
                &options_schema_incompatible,
            )
            .await,
            Err(ErreurTxn::Stockage(_))
        ));

        let copie = copie_vide(&schema);
        let cible = stub_cible();
        let params_reprise = ParametresReprise {
            equipement: &equipement,
            cible: &cible,
            copie: &copie,
            schema: &schema,
            reglages: &options.reglages,
            jeton: "nos-test",
            mode: crate::transaction::ModeProtection::RunningSeul,
            cible_hachage: None,
            ecraser: false,
            delai: Duration::from_secs(1),
        };
        assert_eq!(
            retour_a_la_copie(&connecteur, &params_reprise)
                .await
                .unwrap(),
            IssueEquipement::DejaALaCopie
        );
        assert_eq!(
            confirmer_par_jeton(&connecteur, &params_reprise)
                .await
                .unwrap()
                .taille(),
            0
        );
        prolonger_par_jeton(&connecteur, &params_reprise, Duration::from_secs(30))
            .await
            .unwrap();
    }

    // exigence: RFC6241-7.5-MUST-1, RFC6241-7.6-MUST-1
    #[test]
    fn nettoyage_apres_echec_table_combinaisons() {
        use Nettoyage::{Abandonner, Deverrouiller as Rendre};

        // 1. Candidate avec lock et validate
        let etapes_candidat = [
            Verrouiller(Candidate),
            ControlerSynchro,
            Editer(Candidate),
            Valider(Candidate),
            ValiderCandidat,
            Deverrouiller(Candidate),
        ];
        assert_eq!(nettoyage_apres_echec(&etapes_candidat, 0), vec![]);
        assert_eq!(
            nettoyage_apres_echec(&etapes_candidat, 1),
            vec![Rendre(Candidate)]
        );
        assert_eq!(
            nettoyage_apres_echec(&etapes_candidat, 2),
            vec![Abandonner, Rendre(Candidate)]
        );
        assert_eq!(
            nettoyage_apres_echec(&etapes_candidat, 3),
            vec![Abandonner, Rendre(Candidate)]
        );
        assert_eq!(
            nettoyage_apres_echec(&etapes_candidat, 4),
            vec![Abandonner, Rendre(Candidate)]
        );
        assert_eq!(nettoyage_apres_echec(&etapes_candidat, 6), vec![]);

        // 2. Candidate avec lock sans validate
        let etapes_sans_val = [
            Verrouiller(Candidate),
            ControlerSynchro,
            Editer(Candidate),
            ValiderCandidat,
            Deverrouiller(Candidate),
        ];
        assert_eq!(
            nettoyage_apres_echec(&etapes_sans_val, 1),
            vec![Rendre(Candidate)]
        );
        assert_eq!(
            nettoyage_apres_echec(&etapes_sans_val, 2),
            vec![Abandonner, Rendre(Candidate)]
        );
        assert_eq!(
            nettoyage_apres_echec(&etapes_sans_val, 3),
            vec![Abandonner, Rendre(Candidate)]
        );

        // 3. Running avec lock
        let etapes_running_verrou = [
            Verrouiller(Running),
            ControlerSynchro,
            Editer(Running),
            Deverrouiller(Running),
        ];
        assert_eq!(nettoyage_apres_echec(&etapes_running_verrou, 0), vec![]);
        assert_eq!(
            nettoyage_apres_echec(&etapes_running_verrou, 1),
            vec![Rendre(Running)]
        );
        assert_eq!(
            nettoyage_apres_echec(&etapes_running_verrou, 2),
            vec![Rendre(Running)]
        );
        assert_eq!(nettoyage_apres_echec(&etapes_running_verrou, 4), vec![]);

        // 4. Running sans lock
        let etapes_running_sans_verrou = [ControlerSynchro, Editer(Running)];
        for i in 0..3 {
            assert_eq!(
                nettoyage_apres_echec(&etapes_running_sans_verrou, i),
                vec![]
            );
        }
    }

    // exigence: NSO-TXN-ATOMIQUE-02, NSO-TXN-PROGRESSION-03
    #[test]
    fn cloturer_transactions_inachevees_comportement() {
        let magasin = Magasin::en_memoire().unwrap();
        let r1 = IdEquipement::nouveau("r1").unwrap();

        // Appel sur magasin vide : aucun commit
        let clos = cloturer_transactions_inachevees(&magasin, &r1, "alice", Horodatage(1), "test")
            .unwrap();
        assert!(clos.is_empty());

        // Inscription d'une transaction inachevée (marqueur de début sans fin)
        let id = IdTransaction::nouveau();
        let emp = EmpreintePlan::depuis_octets([0x42; 32]);
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_debut(id, &r1, &emp),
                horodatage: Horodatage(2),
                changements: Vec::new(),
            })
            .unwrap();

        // Clôture explicite : 1 commit créé
        let clos =
            cloturer_transactions_inachevees(&magasin, &r1, "alice", Horodatage(3), "nettoyage")
                .unwrap();
        assert_eq!(clos.len(), 1);

        // Appel suivant : idempotent, 0 commit
        let clos2 =
            cloturer_transactions_inachevees(&magasin, &r1, "alice", Horodatage(4), "re-nettoyage")
                .unwrap();
        assert!(clos2.is_empty());
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn octets_plan_verbatim_espaces_et_retours_ligne() {
        let charge = b"  <conf xmlns=\"urn:test\">\n    <nom>foo</nom>\r\n  </conf>\n";
        let obs = ObservateurTxn::new();
        let etape_edit = EtapePlan::Editer(nos_data::arbre::IdDatastore::Candidate);
        obs.definir_etape(Some(etape_edit));

        // Enveloppe NETCONF telle que construite lors d'un edit-config
        let mut msg_vec = Vec::new();
        msg_vec.extend_from_slice(b"<rpc message-id=\"101\" xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><edit-config><target><candidate/></target><config>");
        msg_vec.extend_from_slice(charge);
        msg_vec.extend_from_slice(b"</config></edit-config></rpc>");

        // L'observateur de production capture le message envoyé
        obs.envoye(&msg_vec);

        let captures = obs.recuperer_messages();
        assert_eq!(captures.len(), 1);
        let m = &captures[0];
        assert_eq!(m.etape, Some(etape_edit));

        // Extraction et vérification de la charge verbatim avec espaces et retours à la ligne exacts
        let debut_balise = b"<config>";
        let fin_balise = b"</config>";
        let pos_debut = m
            .octets
            .windows(debut_balise.len())
            .position(|w| w == debut_balise)
            .unwrap()
            + debut_balise.len();
        let pos_fin = m
            .octets
            .windows(fin_balise.len())
            .position(|w| w == fin_balise)
            .unwrap();
        assert_eq!(&m.octets[pos_debut..pos_fin], charge);
        assert_eq!(&m.octets[pos_debut..pos_debut + 2], b"  ");
        assert!(m.octets[pos_debut..pos_fin].contains(&b'\r'));
        assert!(m.octets[pos_debut..pos_fin].contains(&b'\n'));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn formatteurs_debug() {
        let secret = "SECRET_PASSWORD_12345";
        let msg = MessageEnvoye {
            etape: Some(EtapePlan::Editer(nos_data::arbre::IdDatastore::Candidate)),
            octets: format!("<rpc><config>{secret}</config></rpc>").into_bytes(),
        };
        let debug_msg = format!("{msg:?}");
        assert!(debug_msg.contains("MessageEnvoye"));
        assert!(debug_msg.contains("Candidate"));
        assert!(
            !debug_msg.contains(secret),
            "le contenu de la config ne doit pas être affiché dans Debug"
        );

        let rap = RapportApplication {
            id: IdTransaction::depuis_valeur(1),
            resultat: ResultatApplication::RienAFaire,
            envoye: vec![msg],
            chronologie: Chronologie(vec![]),
            avertissements: vec!["attention".to_owned()],
        };
        let debug_rap = format!("{rap:?}");
        assert!(debug_rap.contains("RapportApplication"));
        assert!(debug_rap.contains("RienAFaire"));
        assert!(
            !debug_rap.contains(secret),
            "le contenu de la config ne doit pas être affiché dans Debug du rapport"
        );
    }

    // exigence: BRIEF-SIG-3
    // Vérification faite à la compilation (pas un `#[test]` : rien à affirmer à l'exécution) :
    // le futur rendu par `appliquer_plan` est `Send` pour tout connecteur. S'il cesse de l'être,
    // le module de tests ne compile plus. (Nom en `_` : jamais appelée, sans avertissement.)
    fn _application_futur_est_send<C: Connecteur>(
        plan: &Plan,
        connecteur: &C,
        eq: &Equipement,
        magasin: &Magasin,
        options: &OptionsApplication,
    ) {
        fn exige_send<T: Send>(_: &T) {}
        let fut = appliquer_plan(plan, connecteur, eq, magasin, options);
        exige_send(&fut);
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_erreur_auteur_vide() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let plan = gabarit_plan(schema.clone());
        let eq = gabarit_equipement();
        let magasin = Magasin::en_memoire().unwrap();
        let options = OptionsApplication::nouvelles(
            "", // auteur vide
            "msg",
            Horodatage(1),
            schema,
            reglages_test(),
        );
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(
            res,
            Err(ErreurTxn::Stockage(
                ErreurStockage::IdentifiantInvalide { .. }
            ))
        ));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_erreur_schema_different() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let mut plan = gabarit_plan(schema.clone());
        plan.empreinte_schema = nos_yang::contexte::EmpreinteSchema::depuis_octets([9u8; 32]);
        let eq = gabarit_equipement();
        let magasin = Magasin::en_memoire().unwrap();
        let options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(1), schema, reglages_test());
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(
            res,
            Err(ErreurTxn::Donnees(ErreurDonnees::SchemaDifferent { .. }))
        ));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_erreur_empreinte_attendue_differente() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let plan = gabarit_plan(schema.clone());
        let eq = gabarit_equipement();
        let magasin = Magasin::en_memoire().unwrap();
        let mut options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(1), schema, reglages_test());
        options.empreinte_attendue = Some(EmpreintePlan::depuis_octets([99u8; 32]));
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(res, Err(ErreurTxn::EmpreinteDifferente { .. })));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_erreur_equipement_different() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let plan = gabarit_plan(schema.clone());
        let mut eq = gabarit_equipement();
        eq.id = IdEquipement::nouveau("r2").unwrap();
        let magasin = Magasin::en_memoire().unwrap();
        let options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(1), schema, reglages_test());
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(res, Err(ErreurTxn::EquipementDifferent { .. })));
    }

    // exigence: BRIEF-SIG-1, NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_erreur_plan_perime_base_absente() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let plan = gabarit_plan(schema.clone());
        let eq = gabarit_equipement();
        let magasin = Magasin::en_memoire().unwrap();
        let options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(1), schema, reglages_test());
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(
            res,
            Err(ErreurTxn::PlanPerime { actuelle: None, .. })
        ));
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[test]
    fn application_garde_drop_test() {
        let mut garde = GardeDrop::nouvelle("r1".to_string());
        assert!(!garde.armee);
        garde.armer("relecture");
        assert!(garde.armee);
        assert_eq!(garde.etape, "relecture");
        garde.desactiver();
        assert!(!garde.armee);

        let mut garde2 = GardeDrop::nouvelle("r2".to_string());
        garde2.armer("commit");
        drop(garde2);
    }

    // exigence: NSO-TXN-ATOMIQUE-02, BRIEF-SIG-3
    #[test]
    fn application_erreur_diff_produit_copie_non_enregistree() {
        let schema1 = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let a = ArbreDonnees::nouveau(schema1);

        let yang_source = "module test-mod { yang-version 1.1; namespace \"urn:test\"; prefix t; leaf l { type string; } }";
        let schema2 = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(yang_source, FormatSource::Yang)
                .unwrap()
                .compiler()
                .unwrap(),
        );
        let b = ArbreDonnees::nouveau(schema2);

        let err_diff = diff(&a, &b).unwrap_err();
        let r1 = IdEquipement::nouveau("r1").unwrap();
        let err_stockage = ErreurStockage::Donnees(err_diff);
        let err_txn = ErreurTxn::CopieNonEnregistree {
            equipement: r1.clone(),
            base: NumeroCommit(1),
            source: Box::new(err_stockage),
        };

        assert_eq!(err_txn.effet_sur_equipement(), EffetSurEquipement::Modifie);
        assert!(err_txn.copie_certainement_inchangee());
        assert_eq!(err_txn.etiquette_rpc(), None);
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn message_envoye_debug_plusieurs() {
        let m1 = MessageEnvoye {
            etape: None,
            octets: vec![1, 2, 3],
        };
        let m2 = MessageEnvoye {
            etape: Some(EtapePlan::ControlerSynchro),
            octets: vec![4, 5],
        };
        let rap = RapportApplication {
            id: IdTransaction::depuis_valeur(100),
            resultat: ResultatApplication::Applique(NumeroCommit(42)),
            envoye: vec![m1, m2],
            chronologie: Chronologie(vec![]),
            avertissements: vec![],
        };
        let d = format!("{rap:?}");
        assert!(d.contains("messages: 2"));
        assert!(d.contains("octets_envoyes: 5"));
    }

    fn initialiser_magasin_equipement(
        magasin: &Magasin,
        eq: &IdEquipement,
        schema: Arc<ContexteYang>,
    ) {
        magasin
            .valider_commit(NouveauCommit {
                auteur: "init".into(),
                message: "creation équipement".into(),
                horodatage: Horodatage(1),
                changements: vec![
                    ChangementEquipement::Fiche {
                        equipement: eq.clone(),
                        fiche: Some(b"fiche".to_vec()),
                    },
                    ChangementEquipement::Config {
                        equipement: eq.clone(),
                        base: None,
                        difference: nos_data::diff::Difference::depuis_changements(schema, vec![])
                            .unwrap(),
                    },
                ],
            })
            .unwrap();
    }

    // exigence: NSO-TXN-DRYRUN-01
    #[tokio::test]
    async fn application_plan_vide_direct() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let mut plan = gabarit_plan(schema.clone());
        plan.charge = Vec::new();
        plan.etapes = Vec::new();
        let eq = gabarit_equipement();
        let magasin = Magasin::en_memoire().unwrap();
        initialiser_magasin_equipement(&magasin, &plan.equipement, schema.clone());
        let options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(2), schema, reglages_test());
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options)
            .await
            .unwrap();
        assert_eq!(res.resultat, ResultatApplication::RienAFaire);
    }

    // exigence: NSO-TXN-ATOMIQUE-02
    #[tokio::test]
    async fn application_erreur_transaction_inachevee_deja_presente() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let plan = gabarit_plan(schema.clone());
        let eq = gabarit_equipement();
        let magasin = Magasin::en_memoire().unwrap();
        initialiser_magasin_equipement(&magasin, &plan.equipement, schema.clone());
        let id_inacheve = IdTransaction::nouveau();
        magasin
            .valider_commit(NouveauCommit {
                auteur: "bob".into(),
                message: message_debut(id_inacheve, &plan.equipement, &plan.empreinte),
                horodatage: Horodatage(2),
                changements: vec![],
            })
            .unwrap();

        let options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(3), schema, reglages_test());
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(res, Err(ErreurTxn::TransactionInachevee { .. })));
    }

    // exigence: BRIEF-SIG-1
    #[tokio::test]
    async fn application_erreur_cible_ssh_sans_variables_env() {
        let schema = Arc::new(ConstructeurContexte::nouveau().compiler().unwrap());
        let plan = gabarit_plan(schema.clone());
        let mut eq = gabarit_equipement();
        eq.identifiants = SourceIdentifiants::Environnement {
            utilisateur: "VAR_INEXISTANTE_UTILISATEUR_12345".into(),
            mot_de_passe: "VAR_INEXISTANTE_MDP_12345".into(),
        };
        let magasin = Magasin::en_memoire().unwrap();
        initialiser_magasin_equipement(&magasin, &plan.equipement, schema.clone());

        let options =
            OptionsApplication::nouvelles("alice", "msg", Horodatage(2), schema, reglages_test());
        let res = appliquer_plan(&plan, &connecteur_test(), &eq, &magasin, &options).await;
        assert!(matches!(res, Err(ErreurTxn::Equipement(_))));
    }

    // exigence: RFC6241-7.6-MUST-1
    #[test]
    fn cause_connexion_enveloppee_est_extraite_et_span_inconnu_est_nomme_autre() {
        let cause = ErreurConnexion::DelaiDepasse {
            operation: "get-config".into(),
            duree: std::time::Duration::from_secs(2),
        };
        let enveloppee = ErreurConnexion::Operation {
            equipement: "r1".into(),
            operation: "get-config".into(),
            source: Box::new(cause.clone()),
        };
        assert_eq!(extraire_cause_connexion(enveloppee), cause);

        let span = creer_span_etape(&tracing::Span::none(), "etape-inconnue");
        assert!(
            span.is_disabled(),
            "sans abonné, un span créé reste désactivé"
        );
    }

    // exigence: NSO-TXN-ATOMIQUE-05
    #[tokio::test]
    async fn controle_synchro_ouvre_apres_tous_les_arrivees_et_se_reveille_en_echec() {
        let barriere = Arc::new(ControleSynchroTransaction::nouvelle(2));
        let premiere = {
            let barriere = Arc::clone(&barriere);
            tokio::spawn(async move { barriere.attendre().await })
        };
        tokio::task::yield_now().await;
        assert!(
            !premiere.is_finished(),
            "la première arrivée attend la seconde"
        );
        assert!(barriere.attendre().await);
        assert!(premiere.await.unwrap());

        let echouee = ControleSynchroTransaction::nouvelle(2);
        echouee.echouer();
        assert!(
            !echouee.attendre().await,
            "un échec libère la barrière sans l'ouvrir"
        );
    }
}
