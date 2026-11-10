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
//!    [`message_debut`](crate::suivi::message_debut), auteur et horodatage des options. Échec →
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
//! 11. **relecture** juste après l'étape du point d'effet ([`indice_point_effet`](crate::plan::indice_point_effet)) et **avant** tout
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
//! Sur **chaque** échec après l'étape 8, un commit de clôture ([`message_echec`](crate::suivi::message_echec),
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
//! `running`) : [`indice_point_effet`](crate::plan::indice_point_effet). Avant lui, un échec laisse `running` intact ; après lui,
//! plus rien n'est annulé.
//!
//! - échec **avant** le point d'effet : [`nettoyage_apres_echec`] (`discard-changes` si `candidate`
//!   a été touché, puis `unlock`), seulement si `session.est_utilisable()` ; sinon la fermeture rend
//!   le verrou et, `candidate` étant toujours verrouillé, les changements non validés sont abandonnés
//!   (RFC 6241 §8.3.5.2) ;
//! - échec **du** point d'effet : voir [`pour_echec`](crate::erreurs::EffetSurEquipement::pour_echec) : `<rpc-error>` sur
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

use nos_connect::netconf_client::Connecteur;
use nos_connect::profil::ReglagesEffectifs;
use nos_data::arbre::IdDatastore;
use nos_devices::inventaire::Equipement;
use nos_store::moteur::{Horodatage, Magasin, NumeroCommit};
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurTxn;
use crate::plan::{EmpreintePlan, EtapePlan, Plan};
use crate::suivi::{Chronologie, IdTransaction};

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
pub fn nettoyage_apres_echec(_etapes: &[EtapePlan], _echec: usize) -> Vec<Nettoyage> {
    unimplemented!("WP124")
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
    _plan: &Plan,
    _connecteur: &C,
    _eq: &Equipement,
    _magasin: &Magasin,
    _options: &OptionsApplication,
) -> Result<RapportApplication, ErreurTxn> {
    unimplemented!("WP124")
}
