//! Commit confirmé demandé par l'utilisateur et retour automatique (contrat J2 de WP203, corps de
//! WP217).
//!
//! `transaction appliquer --confirme <s>` envoie à chaque équipement un commit confirmé avec un jeton
//! `persist` ; le **retour automatique est celui des équipements** (`RFC6241-8.4.1-MUST-1`,
//! `-MUST-5`) : la CLI exécute une commande puis sort, aucun minuteur ne reste en vie côté serveur.
//! Le magasin ne reçoit le commit de config qu'à la confirmation ; avant, il n'a que des marqueurs.
//! Les commandes suivantes (`confirmer`, `annuler`, `etat`, `reprendre`) constatent et closent.
//!
//! # Marqueur d'attente
//!
//! Commit **sans changement**, écrit après la relecture de la config provisoire. Message (la dernière
//! ligne est le marqueur ; ce qui la précède est le message de l'utilisateur, éventuellement sur
//! plusieurs lignes) :
//!
//! ```text
//! <message de l'utilisateur>
//!
//! transaction <id> : attente (jusqu'à <ms>, jeton <jeton>, équipements <r1,r2>)
//! ```
//!
//! `<ms>` : millisecondes Unix UTC. `<jeton>` : `[A-Za-z0-9._-]{1,64}`. Équipements triés, séparés par
//! une virgule sans espace. Message vide : le marqueur seul. [`crate::suivi::analyser_message`]
//! de J1 **ne reconnaît pas** cette ligne (J1 inchangé) : le début de chaque équipement reste donc
//! « ouvert » pour J1 (donc `appliquer_plan` refuse). L'auteur est celui du commit.
//!
//! ```
//! use nos_store::moteur::Horodatage;
//! use nos_txn::confirme::{analyser_message_attente, message_attente, MarqueAttente};
//! use nos_txn::suivi::IdTransaction;
//!
//! # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
//! let marque = MarqueAttente {
//!     id: IdTransaction::depuis_valeur(7),
//!     jusqu_a: Horodatage(1_700_000_090_000),
//!     jeton: "nos-0000000000000007".to_owned(),
//!     equipements: vec![nos_store::moteur::IdEquipement::nouveau("r1")?],
//!     message: "deploy 7".to_owned(),
//! };
//! let texte = message_attente(&marque);
//! assert_eq!(analyser_message_attente(&texte), Some(marque));
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use nos_connect::netconf_client::{Connecteur, SessionEquipement};
use nos_data::diff::diff;
use nos_store::audit::{
    CheminTouche, EvenementAudit, GenreEvenement, IdentiteActeur, OperationChemin, PorteEntree,
};
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};

use crate::erreurs::ErreurTxn;
use crate::suivi::IdTransaction;
use crate::suivi::{GenreMarque, analyser_message, message_de_commit};
use crate::transaction::{ContexteTransaction, ResultatTransaction};

fn evenement_commit_confirme(
    auteur: &str,
    horodatage: Horodatage,
    id: IdTransaction,
    changements: &[ChangementEquipement],
) -> Result<EvenementAudit, nos_store::erreurs::ErreurAudit> {
    use nos_data::diff::GenreChangement;
    let acteur = IdentiteActeur::nouvelle(auteur, PorteEntree::Interne)?;
    let mut evt = EvenementAudit::nouveau(horodatage, acteur, GenreEvenement::Commit);
    evt.transaction = Some(id.to_string());
    for changement in changements {
        if let ChangementEquipement::Config {
            equipement,
            difference,
            ..
        } = changement
        {
            for ligne in difference.changements() {
                if evt.chemins.len() >= 10_000 {
                    return Err(nos_store::erreurs::ErreurAudit::LimiteDepassee {
                        champ: "chemins".to_owned(),
                        maximum: 10_000,
                    });
                }
                let operation = match ligne.genre {
                    GenreChangement::Cree { .. } => OperationChemin::Creer,
                    GenreChangement::Supprime { .. } => OperationChemin::Supprimer,
                    _ => OperationChemin::Modifier,
                };
                evt.chemins.push(CheminTouche {
                    equipement: Some(equipement.clone()),
                    chemin: ligne.chemin.to_string(),
                    operation,
                    valeur: None,
                });
            }
        }
    }
    Ok(evt)
}

/// Contenu d'un marqueur d'attente.
///
/// ```
/// # fn exemple(m: &nos_txn::confirme::MarqueAttente) {
/// assert!(!m.jeton.is_empty());
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MarqueAttente {
    /// Transaction en attente.
    pub id: IdTransaction,
    /// Échéance, millisecondes Unix UTC.
    pub jusqu_a: Horodatage,
    /// Jeton `persist` (`persist-id` des confirmations).
    pub jeton: String,
    /// Équipements en attente, triés.
    pub equipements: Vec<IdEquipement>,
    /// Message de l'utilisateur (vide possible ; plusieurs lignes possibles).
    pub message: String,
}

/// Texte du message de commit d'un marqueur d'attente (format du module). `message` d'abord (s'il
/// n'est pas vide), une ligne vide, puis la ligne `transaction <id> : attente (...)`.
///
/// ```no_run
/// # fn exemple(m: &nos_txn::confirme::MarqueAttente) {
/// let texte = nos_txn::confirme::message_attente(m);
/// assert!(texte.lines().last().is_some_and(|l| l.contains(" : attente (")));
/// # }
/// ```
pub fn message_attente(marque: &MarqueAttente) -> String {
    let prefixe = if marque.message.is_empty() {
        String::new()
    } else {
        format!("{}\n\n", marque.message)
    };
    let equipements = marque
        .equipements
        .iter()
        .map(IdEquipement::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "{prefixe}transaction {} : attente (jusqu'à {}, jeton {}, équipements {})",
        marque.id, marque.jusqu_a.0, marque.jeton, equipements
    )
}

/// Relit un marqueur d'attente : exactement l'inverse de [`message_attente`]. `None` pour tout autre
/// texte (les quatre formats de J1 compris), sans jamais paniquer.
///
/// ```no_run
/// assert!(nos_txn::confirme::analyser_message_attente("transaction 0000000000000001").is_none());
/// ```
pub fn analyser_message_attente(message: &str) -> Option<MarqueAttente> {
    let ligne = message.trim_end_matches(['\n', '\r']).rsplit('\n').next()?;
    let reste = ligne.strip_prefix("transaction ")?;
    let (id, corps) = reste.split_once(" : attente (jusqu'à ")?;
    let id = id.parse::<IdTransaction>().ok()?;
    let (echeance, reste) = corps.split_once(", jeton ")?;
    let jusqu_a = Horodatage(echeance.parse().ok()?);
    let (jeton, equipements) = reste.split_once(", équipements ")?;
    let equipements = equipements.strip_suffix(')')?;
    if !jeton_valide(jeton) || equipements.is_empty() {
        return None;
    }
    let mut ids = Vec::new();
    for texte in equipements.split(',') {
        ids.push(IdEquipement::nouveau(texte).ok()?);
    }
    if ids.windows(2).any(|paire| paire[0] >= paire[1]) {
        return None;
    }
    let avant = message
        .trim_end_matches(['\n', '\r'])
        .rsplit_once('\n')
        .map_or("", |(prefixe, _)| prefixe);
    let origine = avant.strip_suffix('\n').unwrap_or(avant).to_owned();
    Some(MarqueAttente {
        id,
        jusqu_a,
        jeton: jeton.to_owned(),
        equipements: ids,
        message: origine,
    })
}

/// Où en est une confirmation.
///
/// ```
/// use nos_txn::confirme::EtatConfirmation;
///
/// assert_ne!(EtatConfirmation::EnAttente, EtatConfirmation::Expiree);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EtatConfirmation {
    /// L'échéance n'est pas passée : `confirmer` et `annuler` sont possibles.
    EnAttente,
    /// L'échéance est passée, la clôture n'est pas écrite : `reprendre` constate et clôt.
    Expiree,
    /// Le marqueur « confirmation en cours » est écrit : `confirmer` a commencé à confirmer les équipements
    /// et n'a pas fini (arrêt brutal). Ce n'est **plus** une attente : `reprendre` la traite comme une
    /// transaction interrompue (retour à la copie), et `confirmer` peut être **rejoué**.
    EnConfirmation,
}

/// Marqueur « confirmation en cours », écrit (commit sans changement) **avant** la première confirmation
/// d'un équipement par `confirmer` :
///
/// ```text
/// transaction <id> : confirmation en cours (jeton <jeton>)
/// ```
///
/// `analyser_message` de J1 ne le reconnaît pas. Rejouer `confirmer` est permis : un équipement déjà
/// confirmé (pas de commit en attente) est accepté **si** sa relecture a le hachage `cible` du marqueur de
/// début.
///
/// ```no_run
/// # fn exemple(id: nos_txn::suivi::IdTransaction) {
/// let m = nos_txn::confirme::message_confirmation_en_cours(id, "nos-0000000000000001");
/// assert!(nos_txn::confirme::analyser_message_confirmation_en_cours(&m).is_some());
/// # }
/// ```
pub fn message_confirmation_en_cours(id: IdTransaction, jeton: &str) -> String {
    format!("transaction {id} : confirmation en cours (jeton {jeton})")
}

/// Relit le marqueur « confirmation en cours » : rend l'identifiant et le jeton ; `None` pour tout autre
/// texte.
///
/// ```no_run
/// assert!(nos_txn::confirme::analyser_message_confirmation_en_cours("rien").is_none());
/// ```
pub fn analyser_message_confirmation_en_cours(_message: &str) -> Option<(IdTransaction, String)> {
    let ligne = _message
        .trim_end_matches(['\n', '\r'])
        .rsplit('\n')
        .next()?;
    let reste = ligne.strip_prefix("transaction ")?;
    let (id, jeton) = reste.split_once(" : confirmation en cours (jeton ")?;
    let jeton = jeton
        .strip_suffix(')')
        .filter(|jeton| jeton_valide(jeton))?;
    Some((id.parse().ok()?, jeton.to_owned()))
}

/// Une confirmation qui n'est pas terminée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmationEnCours {
    /// Contenu du marqueur d'attente (la plus récente par transaction : une prolongation écrit un
    /// nouveau marqueur).
    pub marque: MarqueAttente,
    /// Auteur du lancement (du marqueur d'attente).
    pub auteur: String,
    /// Commit du marqueur d'attente.
    pub commit: NumeroCommit,
    /// État à l'instant demandé.
    pub etat: EtatConfirmation,
}

/// Les confirmations non terminées, **triées de la plus proche à la plus lointaine échéance**
/// (égalité : identifiant croissant). Lecture seule du journal, **aucune connexion**. `maintenant`
/// décide de `EnAttente` ou `Expiree` (`jusqu_a <= maintenant` : expirée). Une confirmation est
/// terminée par le commit final (succès) ou par la clôture de **tous** ses équipements (annulée,
/// expirée, reprise).
///
/// # Erreurs
///
/// [`ErreurTxn::Stockage`].
///
/// ```no_run
/// # fn exemple(m: &nos_store::moteur::Magasin) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// for c in nos_txn::confirme::etat_confirmations(m, nos_store::moteur::Horodatage(1_700_000_000_000))? {
///     println!("{} : {:?}", c.marque.id, c.etat);
/// }
/// # Ok(()) }
/// ```
pub fn etat_confirmations(
    magasin: &Magasin,
    maintenant: Horodatage,
) -> Result<Vec<ConfirmationEnCours>, ErreurTxn> {
    let mut journal = magasin
        .journal(&FiltreJournal::default())
        .map_err(ErreurTxn::Stockage)?;
    journal.sort_by_key(|c| c.numero);
    let mut actifs: BTreeMap<IdTransaction, ConfirmationEnCours> = BTreeMap::new();
    let mut clotures: BTreeMap<IdTransaction, BTreeSet<IdEquipement>> = BTreeMap::new();
    for entree in journal {
        if let Some(marque) = analyser_message_attente(&entree.message) {
            actifs.insert(
                marque.id,
                ConfirmationEnCours {
                    marque,
                    auteur: entree.auteur,
                    commit: entree.numero,
                    etat: EtatConfirmation::EnAttente,
                },
            );
            continue;
        }
        if let Some((id, jeton)) = analyser_message_confirmation_en_cours(&entree.message) {
            if let Some(actif) = actifs.get_mut(&id)
                && actif.marque.jeton == jeton
            {
                actif.etat = EtatConfirmation::EnConfirmation;
            }
            continue;
        }
        if let Some(m) = analyser_message(&entree.message) {
            match m.genre {
                GenreMarque::Succes => {
                    actifs.remove(&m.id);
                }
                GenreMarque::Cloture { .. } => {
                    // Clôture globale du format J1. Les clôtures J2 par équipement sont
                    // traitées par le marqueur dédié parsé ci-dessous.
                    actifs.remove(&m.id);
                    clotures.remove(&m.id);
                }
                _ => {}
            }
        }
        if let Some(m) = crate::transaction::analyser_message_equipement(&entree.message)
            && matches!(
                m.genre,
                crate::transaction::GenreMarqueEquipement::Cloture { .. }
            )
        {
            clotures.entry(m.id).or_default().insert(m.equipement);
            if actifs.get(&m.id).is_some_and(|a| {
                clotures
                    .get(&m.id)
                    .is_some_and(|e| e.len() >= a.marque.equipements.len())
            }) {
                actifs.remove(&m.id);
            }
        }
    }
    let mut resultat: Vec<_> = actifs
        .into_values()
        .map(|mut c| {
            if c.etat != EtatConfirmation::EnConfirmation {
                c.etat = if c.marque.jusqu_a <= maintenant {
                    EtatConfirmation::Expiree
                } else {
                    EtatConfirmation::EnAttente
                };
            }
            c
        })
        .collect();
    resultat.sort_by(|a, b| {
        a.marque
            .jusqu_a
            .cmp(&b.marque.jusqu_a)
            .then(a.marque.id.cmp(&b.marque.id))
    });
    Ok(resultat)
}

/// Paramètres de [`confirmer`], [`annuler`] et [`prolonger`].
///
/// ```
/// use nos_txn::confirme::OptionsConfirmation;
///
/// let o = OptionsConfirmation::nouvelles("alice");
/// assert!(o.message.is_none() && o.persist_id.is_none());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionsConfirmation {
    /// Auteur de l'écriture (commit final ou clôtures) ; non vide.
    pub auteur: String,
    /// Message du commit final ; `None` : celui du lancement. Ignoré par `annuler` et `prolonger`.
    pub message: Option<String>,
    /// Jeton donné par l'utilisateur (`--persist-id`) ; `None` : celui du marqueur. Différent de celui du
    /// marqueur : `JetonInvalide`, rien n'est envoyé.
    pub persist_id: Option<String>,
    /// `annuler` seulement : écraser un changement manuel détecté (`--ecraser`, voir `reprendre_transactions`).
    pub ecraser: bool,
}

impl OptionsConfirmation {
    /// Options avec auteur seul.
    ///
    /// ```
    /// assert_eq!(nos_txn::confirme::OptionsConfirmation::nouvelles("a").auteur, "a");
    /// ```
    pub fn nouvelles(auteur: &str) -> OptionsConfirmation {
        OptionsConfirmation {
            auteur: auteur.to_owned(),
            message: None,
            persist_id: None,
            ecraser: false,
        }
    }
}

/// Rapport d'une confirmation ou d'une annulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportConfirmation {
    /// Transaction.
    pub id: IdTransaction,
    /// `Appliquee { version }` pour `confirmer` ; `EnAttente` pour `prolonger` ; `RienAFaire` pour
    /// `annuler`.
    pub resultat: ResultatTransaction,
    /// Équipements touchés, triés.
    pub equipements: Vec<IdEquipement>,
    /// Commits de clôture écrits par `annuler` (vide pour `confirmer` : le commit final clôt tout).
    pub clotures: Vec<NumeroCommit>,
}

/// Confirme une transaction en attente : contrôles sans connexion, verrous fins, **marqueur « confirmation
/// en cours »** (écrit avant la première confirmation), puis par équipement : connexion, `lock`, confirmation
/// (`commit` avec `persist-id`), relecture, **vérification de ce qui est confirmé** (le hachage de la
/// relecture, `empreinte_configuration`, doit égaler le hachage `cible` du marqueur de début ; sinon retour à
/// la copie de **tous** les équipements et `VerificationEchouee`), déverrouillage ; puis **un** commit final
/// du magasin (message de lancement ou `options.message`, auteur de la **confirmation**). Mêmes règles
/// d'abandon que `Transaction::appliquer` (retour à la copie, `AbandonIncomplet`). **Rejouable** après un
/// arrêt : un équipement déjà confirmé est accepté si sa relecture a le bon hachage.
///
/// `id` absent : la seule confirmation en attente (`ConfirmationAmbigue` s'il y en a plusieurs,
/// `ConfirmationInconnue` s'il n'y en a aucune).
///
/// # Erreurs
///
/// `ConfirmationInconnue`, `ConfirmationAmbigue`, `ConfirmationExpiree` (rien n'est envoyé),
/// `JetonInvalide` (rien n'est envoyé, l'attente reste valable), `VerrouNonObtenu`,
/// `EchecEquipement`, `VerificationEchouee`, `CopieNonEnregistree`, `AbandonIncomplet`.
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: &nos_txn::transaction::ContexteTransaction<'_, C>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// use nos_txn::confirme::{confirmer, OptionsConfirmation};
/// let rapport = confirmer(ctx, None, &OptionsConfirmation::nouvelles("alice")).await?;
/// println!("{:?}", rapport.resultat);
/// # Ok(()) }
/// ```
pub async fn confirmer<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    id: Option<IdTransaction>,
    options: &OptionsConfirmation,
) -> Result<RapportConfirmation, ErreurTxn> {
    if options.auteur.is_empty() {
        return Err(auteur_vide());
    }
    let mut attente = selectionner(ctx.magasin, ctx.horloge.maintenant(), id)?;
    if attente.etat == EtatConfirmation::Expiree {
        return Err(ErreurTxn::ConfirmationExpiree {
            transaction: attente.marque.id,
            jusqu_a: attente.marque.jusqu_a,
        });
    }
    verifier_jeton(
        attente.marque.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&attente.marque.jeton),
        &attente.marque.jeton,
    )?;
    let garde = ctx
        .verrous
        .acquerir(
            &attente.marque.equipements.iter().cloned().collect(),
            attente.marque.id,
            ctx.reglages.delai_verrou,
        )
        .await?;
    // Le verrou peut avoir attendu une opération concurrente ; relire l'état terminal après lui.
    attente = selectionner(
        ctx.magasin,
        ctx.horloge.maintenant(),
        Some(attente.marque.id),
    )?;
    if attente.etat == EtatConfirmation::Expiree {
        return Err(ErreurTxn::ConfirmationExpiree {
            transaction: attente.marque.id,
            jusqu_a: attente.marque.jusqu_a,
        });
    }
    let jeton = options
        .persist_id
        .as_deref()
        .unwrap_or(&attente.marque.jeton);
    verifier_jeton(attente.marque.id, jeton, &attente.marque.jeton)?;
    let en_cours = NouveauCommit {
        auteur: options.auteur.clone(),
        message: message_confirmation_en_cours(attente.marque.id, jeton),
        horodatage: ctx.horloge.maintenant(),
        changements: Vec::new(),
    };
    ctx.magasin
        .valider_commit(en_cours)
        .map_err(ErreurTxn::Stockage)?;
    let journal = ctx
        .magasin
        .journal(&FiltreJournal::default())
        .map_err(ErreurTxn::Stockage)?;
    let mut changements = Vec::new();
    let mut touched = Vec::new();
    for id_eq in &attente.marque.equipements {
        let equipement = ctx
            .inventaire
            .obtenir(id_eq)
            .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
            .ok_or_else(|| ErreurTxn::EquipementInconnu {
                equipement: id_eq.clone(),
            })?;
        let schema = ctx.fournisseur.schema(&equipement)?;
        let reglages = ctx.fournisseur.reglages(&equipement)?;
        let copie = ctx
            .magasin
            .lire_config(id_eq, &schema)
            .map_err(ErreurTxn::Stockage)?
            .ok_or_else(|| ErreurTxn::EquipementNonSynchronise {
                equipement: id_eq.clone(),
            })?;
        let cible = nos_devices::inventaire::Inventaire::cible_ssh(&equipement)
            .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
        let h_cible = hash_cible_debut(&journal, attente.marque.id, id_eq);
        let params = crate::application::ParametresReprise {
            equipement: &equipement,
            cible: &cible,
            copie: &copie,
            schema: &schema,
            reglages: &reglages,
            jeton,
            mode: crate::transaction::mode_protection(&equipement, &reglages),
            cible_hachage: h_cible,
            ecraser: false,
            delai: ctx.reglages.delai_preparation,
        };
        // Le commit confirmé a appliqué `running`, mais `candidate` peut encore porter
        // l'édition préparée ; le vider avant de reprendre ses verrous.
        let _ = vider_candidate(ctx, &equipement).await;
        match crate::application::confirmer_par_jeton(ctx.connecteur, &params).await {
            Ok(relue) => {
                let h = crate::application::empreinte_configuration_locale(
                    &relue,
                    reglages.mode_defauts,
                );
                if !h_cible.is_some_and(|cible_attendue| h == cible_attendue) {
                    let err = ErreurTxn::VerificationEchouee {
                        equipement: id_eq.clone(),
                        difference: diff(&copie.arbre, &relue).map_err(ErreurTxn::Donnees)?,
                    };
                    let echoues =
                        rollback_confirmation(ctx, &attente, jeton, &journal, &options.auteur)
                            .await;
                    if !echoues.is_empty() {
                        return Err(ErreurTxn::AbandonIncomplet {
                            transaction: attente.marque.id,
                            equipements: echoues,
                            cause: Box::new(err),
                        });
                    }
                    return Err(err);
                }
                ajouter_changement_confirmation(
                    &mut changements,
                    id_eq,
                    copie.version,
                    &copie.arbre,
                    &relue,
                )?;
                touched.push(id_eq.clone());
            }
            Err(e) => {
                let annulation_reussie =
                    annuler_commit_en_attente(ctx.connecteur, &cible, jeton).await;
                let relue = if annulation_reussie {
                    None
                } else {
                    relire_apres_confirmation::<C>(ctx, &equipement, &schema).await
                };
                let hachage_correspond = relue.as_ref().is_some_and(|relue| {
                    h_cible.is_some_and(|attendue| {
                        crate::application::empreinte_configuration_locale(
                            relue,
                            reglages.mode_defauts,
                        ) == attendue
                    })
                });
                if confirmation_appliquee_apres_erreur(annulation_reussie, hachage_correspond)
                    && let Some(relue) = relue
                {
                    ajouter_changement_confirmation(
                        &mut changements,
                        id_eq,
                        copie.version,
                        &copie.arbre,
                        &relue,
                    )?;
                    touched.push(id_eq.clone());
                    continue;
                }
                let echoues =
                    rollback_confirmation(ctx, &attente, jeton, &journal, &options.auteur).await;
                if !echoues.is_empty() {
                    return Err(ErreurTxn::AbandonIncomplet {
                        transaction: attente.marque.id,
                        equipements: echoues,
                        cause: Box::new(e),
                    });
                }
                return Err(e);
            }
        }
    }
    let message = message_de_commit(
        options
            .message
            .as_deref()
            .unwrap_or(&attente.marque.message),
        attente.marque.id,
    );
    let base_change = changements.iter().find_map(|changement| match changement {
        ChangementEquipement::Config {
            equipement,
            base: Some(base),
            ..
        } => Some((equipement.clone(), *base)),
        _ => None,
    });
    let horodatage = ctx.horloge.maintenant();
    let nouveau_commit = NouveauCommit {
        auteur: options.auteur.clone(),
        message,
        horodatage,
        changements,
    };
    let commit = if let Some(audit) = ctx.audit {
        let evenement = evenement_commit_confirme(
            &options.auteur,
            horodatage,
            attente.marque.id,
            &nouveau_commit.changements,
        )
        .map_err(|e| ErreurTxn::Audit(Box::new(e)))?;
        match audit.valider_commit_audite(nouveau_commit, &[evenement]) {
            Ok((numero, _)) => Ok(numero),
            Err(e) => return Err(ErreurTxn::Audit(Box::new(e))),
        }
    } else {
        ctx.magasin.valider_commit(nouveau_commit)
    };
    let version = match commit {
        Ok(version) => version,
        Err(source)
            if matches!(
                &source,
                nos_store::erreurs::ErreurStockage::BaseObsolete { .. }
            ) =>
        {
            let echoues =
                rollback_confirmation(ctx, &attente, jeton, &journal, &options.auteur).await;
            if !echoues.is_empty() {
                return Err(ErreurTxn::AbandonIncomplet {
                    transaction: attente.marque.id,
                    equipements: echoues,
                    cause: Box::new(ErreurTxn::Stockage(source)),
                });
            }
            return Err(ErreurTxn::Stockage(source));
        }
        Err(source) => {
            let Some((equipement, base)) = base_change else {
                return Err(ErreurTxn::Stockage(source));
            };
            return Err(ErreurTxn::CopieNonEnregistree {
                equipement,
                base,
                source: Box::new(source),
            });
        }
    };
    drop(garde);
    Ok(RapportConfirmation {
        id: attente.marque.id,
        resultat: ResultatTransaction::Appliquee { version },
        equipements: touched,
        clotures: Vec::new(),
    })
}

fn ajouter_changement_confirmation(
    changements: &mut Vec<ChangementEquipement>,
    equipement: &IdEquipement,
    version: NumeroCommit,
    copie: &nos_data::arbre::ArbreDonnees,
    relue: &nos_data::arbre::ArbreDonnees,
) -> Result<(), ErreurTxn> {
    let difference = diff(copie, relue).map_err(ErreurTxn::Donnees)?;
    if !difference.est_vide() {
        changements.push(ChangementEquipement::Config {
            equipement: equipement.clone(),
            base: Some(version),
            difference,
        });
    }
    Ok(())
}

async fn relire_apres_confirmation<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    equipement: &nos_devices::inventaire::Equipement,
    schema: &std::sync::Arc<nos_yang::contexte::ContexteYang>,
) -> Option<nos_data::arbre::ArbreDonnees> {
    let cible = nos_devices::inventaire::Inventaire::cible_ssh(equipement).ok()?;
    let mut session = ctx.connecteur.ouvrir(&cible, None).await.ok()?;
    let octets = session
        .lire_config(nos_data::arbre::IdDatastore::Running, None)
        .await
        .ok()?;
    let arbre = if octets.is_empty() {
        nos_data::arbre::ArbreDonnees::nouveau(std::sync::Arc::clone(schema))
    } else {
        nos_data::codec_xml::decoder_xml(
            schema,
            &octets,
            &nos_data::codec_xml::OptionsDecodage::default(),
        )
        .ok()?
    };
    let _ = session.fermer().await;
    Some(arbre)
}

/// `true` si `cancel-commit` a confirmé qu'une attente portant ce jeton existe encore.
fn confirmation_appliquee_apres_erreur(annulation_reussie: bool, hachage_correspond: bool) -> bool {
    !annulation_reussie && hachage_correspond
}

async fn annuler_commit_en_attente<C: Connecteur>(
    connecteur: &C,
    cible: &nos_connect::netconf_transport::CibleSsh,
    jeton: &str,
) -> bool {
    let Ok(mut session) = connecteur.ouvrir(cible, None).await else {
        return false;
    };
    let resultat = session.annuler_commit(Some(jeton)).await.is_ok();
    let _ = session.fermer().await;
    resultat
}

/// Annule une transaction en attente : pour chaque équipement `cancel-commit` avec `persist-id`,
/// relecture (la copie est retrouvée, sinon restauration), clôture `clôture (annulée)` par équipement.
/// Aucun commit de config. Mêmes erreurs que [`confirmer`] ; un équipement injoignable donne
/// `AbandonIncomplet` (son marqueur reste ouvert).
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: &nos_txn::transaction::ContexteTransaction<'_, C>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// use nos_txn::confirme::{annuler, OptionsConfirmation};
/// let rapport = annuler(ctx, None, &OptionsConfirmation::nouvelles("alice")).await?;
/// println!("{} équipement(s) revenu(s)", rapport.equipements.len());
/// # Ok(()) }
/// ```
pub async fn annuler<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    id: Option<IdTransaction>,
    options: &OptionsConfirmation,
) -> Result<RapportConfirmation, ErreurTxn> {
    if options.auteur.is_empty() {
        return Err(auteur_vide());
    }
    let mut attente = selectionner(ctx.magasin, ctx.horloge.maintenant(), id)?;
    if attente.etat == EtatConfirmation::Expiree {
        return Err(ErreurTxn::ConfirmationExpiree {
            transaction: attente.marque.id,
            jusqu_a: attente.marque.jusqu_a,
        });
    }
    verifier_jeton(
        attente.marque.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&attente.marque.jeton),
        &attente.marque.jeton,
    )?;
    let garde = ctx
        .verrous
        .acquerir(
            &attente.marque.equipements.iter().cloned().collect(),
            attente.marque.id,
            ctx.reglages.delai_verrou,
        )
        .await?;
    attente = selectionner(
        ctx.magasin,
        ctx.horloge.maintenant(),
        Some(attente.marque.id),
    )?;
    if attente.etat == EtatConfirmation::Expiree {
        return Err(ErreurTxn::ConfirmationExpiree {
            transaction: attente.marque.id,
            jusqu_a: attente.marque.jusqu_a,
        });
    }
    let jeton = options
        .persist_id
        .as_deref()
        .unwrap_or(&attente.marque.jeton);
    verifier_jeton(attente.marque.id, jeton, &attente.marque.jeton)?;
    let journal = ctx
        .magasin
        .journal(&FiltreJournal::default())
        .map_err(ErreurTxn::Stockage)?;
    let mut clotures = Vec::new();
    let mut resolus = Vec::new();
    let mut problemes = Vec::new();
    for id_eq in &attente.marque.equipements {
        let resultat = async {
            let equipement = ctx
                .inventaire
                .obtenir(id_eq)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
                .ok_or_else(|| ErreurTxn::EquipementInconnu {
                    equipement: id_eq.clone(),
                })?;
            let schema = ctx.fournisseur.schema(&equipement)?;
            let reglages = ctx.fournisseur.reglages(&equipement)?;
            let copie = ctx
                .magasin
                .lire_config(id_eq, &schema)
                .map_err(ErreurTxn::Stockage)?
                .ok_or_else(|| ErreurTxn::EquipementNonSynchronise {
                    equipement: id_eq.clone(),
                })?;
            let cible = nos_devices::inventaire::Inventaire::cible_ssh(&equipement)
                .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
            let params = crate::application::ParametresReprise {
                equipement: &equipement,
                cible: &cible,
                copie: &copie,
                schema: &schema,
                reglages: &reglages,
                jeton,
                mode: crate::transaction::mode_protection(&equipement, &reglages),
                cible_hachage: hash_cible_debut(&journal, attente.marque.id, id_eq),
                ecraser: options.ecraser,
                delai: ctx.reglages.delai_preparation,
            };
            crate::application::retour_a_la_copie(ctx.connecteur, &params).await
        }
        .await;
        match resultat {
            Ok(_) => {
                let no = ctx
                    .magasin
                    .valider_commit(NouveauCommit {
                        auteur: options.auteur.clone(),
                        message: crate::transaction::message_cloture_equipement(
                            attente.marque.id,
                            id_eq,
                            "annulée",
                        ),
                        horodatage: ctx.horloge.maintenant(),
                        changements: Vec::new(),
                    })
                    .map_err(ErreurTxn::Stockage)?;
                clotures.push(no);
                resolus.push(id_eq.clone());
            }
            Err(e) => problemes.push((id_eq.clone(), e)),
        }
    }
    drop(garde);
    if !problemes.is_empty() {
        let mut problemes = problemes.into_iter();
        if let Some((premier, cause)) = problemes.next() {
            return Err(ErreurTxn::AbandonIncomplet {
                transaction: attente.marque.id,
                equipements: std::iter::once(premier)
                    .chain(problemes.map(|(e, _)| e))
                    .collect(),
                cause: Box::new(cause),
            });
        }
    }
    Ok(RapportConfirmation {
        id: attente.marque.id,
        resultat: ResultatTransaction::RienAFaire,
        equipements: resolus,
        clotures,
    })
}

/// Prolonge une attente : un **nouveau commit confirmé** avec `persist-id` et `persist` (même jeton
/// inchangé) et le délai `delai` est envoyé à chaque équipement (demande à M6 :
/// `commit_confirme_prolonge`), puis un nouveau marqueur d'attente (même jeton) est écrit. « Maintenant » est relevé **une fois, avant le
/// premier nouveau commit confirmé** ; la nouvelle échéance est ce `maintenant + delai` (borne basse de
/// l'échéance réelle de chaque équipement, comme au lancement).
/// Si un équipement échoue : `EchecEquipement`, **aucun** nouveau marqueur n'est écrit ; le marqueur
/// reste celui de l'ancienne échéance (borne basse sûre : les équipements déjà prolongés reviennent
/// plus tard que prévu, jamais plus tôt) ; `annuler` ou `reprendre` ramènent tout à la copie.
///
/// # Erreurs
///
/// Celles de [`confirmer`] (sauf `VerificationEchouee`, `CopieNonEnregistree`).
///
/// ```no_run
/// # async fn exemple<C: nos_connect::netconf_client::Connecteur>(ctx: &nos_txn::transaction::ContexteTransaction<'_, C>) -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// use std::time::Duration;
/// use nos_txn::confirme::{prolonger, OptionsConfirmation};
/// let _ = prolonger(ctx, None, Duration::from_secs(120), &OptionsConfirmation::nouvelles("alice")).await?;
/// # Ok(()) }
/// ```
pub async fn prolonger<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    id: Option<IdTransaction>,
    delai: Duration,
    options: &OptionsConfirmation,
) -> Result<RapportConfirmation, ErreurTxn> {
    if options.auteur.is_empty() {
        return Err(auteur_vide());
    }
    if delai < Duration::from_secs(1) || delai > Duration::from_secs(24 * 60 * 60) {
        return Err(ErreurTxn::JetonInvalide {
            transaction: id,
            raison: "délai de prolongation hors limites".into(),
        });
    }
    let mut attente = selectionner(ctx.magasin, ctx.horloge.maintenant(), id)?;
    if attente.etat == EtatConfirmation::Expiree {
        return Err(ErreurTxn::ConfirmationExpiree {
            transaction: attente.marque.id,
            jusqu_a: attente.marque.jusqu_a,
        });
    }
    verifier_jeton(
        attente.marque.id,
        options
            .persist_id
            .as_deref()
            .unwrap_or(&attente.marque.jeton),
        &attente.marque.jeton,
    )?;
    let garde = ctx
        .verrous
        .acquerir(
            &attente.marque.equipements.iter().cloned().collect(),
            attente.marque.id,
            ctx.reglages.delai_verrou,
        )
        .await?;
    attente = selectionner(
        ctx.magasin,
        ctx.horloge.maintenant(),
        Some(attente.marque.id),
    )?;
    if attente.etat == EtatConfirmation::Expiree {
        return Err(ErreurTxn::ConfirmationExpiree {
            transaction: attente.marque.id,
            jusqu_a: attente.marque.jusqu_a,
        });
    }
    let jeton = options
        .persist_id
        .as_deref()
        .unwrap_or(&attente.marque.jeton);
    verifier_jeton(attente.marque.id, jeton, &attente.marque.jeton)?;
    let maintenant = ctx.horloge.maintenant();
    let jusqu_a = Horodatage(
        maintenant
            .0
            .saturating_add(delai.as_millis().min(u64::MAX as u128) as u64),
    );
    for id_eq in &attente.marque.equipements {
        let equipement = ctx
            .inventaire
            .obtenir(id_eq)
            .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?
            .ok_or_else(|| ErreurTxn::EquipementInconnu {
                equipement: id_eq.clone(),
            })?;
        let cible = nos_devices::inventaire::Inventaire::cible_ssh(&equipement)
            .map_err(|e| ErreurTxn::Equipement(Box::new(e)))?;
        let mut session =
            ctx.connecteur
                .ouvrir(&cible, None)
                .await
                .map_err(|e| ErreurTxn::EchecEquipement {
                    equipement: id_eq.clone(),
                    etape: "connexion".into(),
                    effet: crate::erreurs::EffetSurEquipement::Inchange,
                    source: Box::new(e),
                })?;
        session
            .commit_confirme_prolonge(delai, jeton, Some(jeton))
            .await
            .map_err(|e| ErreurTxn::EchecEquipement {
                equipement: id_eq.clone(),
                etape: "commit".into(),
                effet: crate::erreurs::EffetSurEquipement::Incertain,
                source: Box::new(e),
            })?;
        let _ = session.fermer().await;
    }
    let marque = MarqueAttente {
        id: attente.marque.id,
        jusqu_a,
        jeton: jeton.to_owned(),
        equipements: attente.marque.equipements.clone(),
        message: attente.marque.message.clone(),
    };
    ctx.magasin
        .valider_commit(NouveauCommit {
            auteur: attente.auteur,
            message: message_attente(&marque),
            horodatage: maintenant,
            changements: Vec::new(),
        })
        .map_err(ErreurTxn::Stockage)?;
    drop(garde);
    Ok(RapportConfirmation {
        id: marque.id,
        resultat: ResultatTransaction::EnAttente {
            jusqu_a,
            persist_id: jeton.to_owned(),
        },
        equipements: marque.equipements,
        clotures: Vec::new(),
    })
}

fn jeton_valide(jeton: &str) -> bool {
    !jeton.is_empty()
        && jeton.len() <= 64
        && jeton
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn auteur_vide() -> ErreurTxn {
    ErreurTxn::Stockage(nos_store::erreurs::ErreurStockage::IdentifiantInvalide {
        valeur: String::new(),
        raison: "l'auteur ne doit pas être vide".to_owned(),
    })
}

fn verifier_jeton(id: IdTransaction, jeton: &str, attendu: &str) -> Result<(), ErreurTxn> {
    if !jeton_valide(jeton) || jeton != attendu {
        return Err(ErreurTxn::JetonInvalide {
            transaction: Some(id),
            raison: "le jeton est invalide ou ne correspond pas à l'attente".into(),
        });
    }
    Ok(())
}

fn selectionner(
    magasin: &Magasin,
    maintenant: Horodatage,
    id: Option<IdTransaction>,
) -> Result<ConfirmationEnCours, ErreurTxn> {
    let etats = etat_confirmations(magasin, maintenant)?;
    if let Some(id) = id {
        return etats.into_iter().find(|c| c.marque.id == id).ok_or(
            ErreurTxn::ConfirmationInconnue {
                transaction: Some(id),
            },
        );
    }
    match etats.len() {
        0 => Err(ErreurTxn::ConfirmationInconnue { transaction: None }),
        1 => etats
            .into_iter()
            .next()
            .ok_or(ErreurTxn::ConfirmationInconnue { transaction: None }),
        _ => Err(ErreurTxn::ConfirmationAmbigue {
            en_attente: etats.into_iter().map(|c| c.marque.id).collect(),
        }),
    }
}

fn hash_cible_debut(
    journal: &[nos_store::historique::ResumeCommit],
    id: IdTransaction,
    equipement: &IdEquipement,
) -> Option<crate::plan::EmpreintePlan> {
    journal.iter().find(|c| analyser_message(&c.message).is_some_and(|m| m.id == id && matches!(m.genre, GenreMarque::Debut { equipement: ref eq, .. } if eq == equipement.as_str()))).and_then(|c| crate::transaction::cible_du_message(&c.message))
}

async fn rollback_confirmation<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    attente: &ConfirmationEnCours,
    jeton: &str,
    journal: &[nos_store::historique::ResumeCommit],
    auteur: &str,
) -> Vec<IdEquipement> {
    let mut echoues = Vec::new();
    for id_eq in &attente.marque.equipements {
        let Ok(Some(equipement)) = ctx.inventaire.obtenir(id_eq) else {
            echoues.push(id_eq.clone());
            continue;
        };
        let (Ok(schema), Ok(reglages)) = (
            ctx.fournisseur.schema(&equipement),
            ctx.fournisseur.reglages(&equipement),
        ) else {
            echoues.push(id_eq.clone());
            continue;
        };
        let Ok(Some(copie)) = ctx.magasin.lire_config(id_eq, &schema) else {
            echoues.push(id_eq.clone());
            continue;
        };
        let Ok(cible) = nos_devices::inventaire::Inventaire::cible_ssh(&equipement) else {
            echoues.push(id_eq.clone());
            continue;
        };
        let params = crate::application::ParametresReprise {
            equipement: &equipement,
            cible: &cible,
            copie: &copie,
            schema: &schema,
            reglages: &reglages,
            jeton,
            mode: crate::transaction::mode_protection(&equipement, &reglages),
            cible_hachage: hash_cible_debut(journal, attente.marque.id, id_eq),
            ecraser: true,
            delai: ctx.reglages.delai_preparation,
        };
        if !matches!(params.mode, crate::transaction::ModeProtection::RunningSeul)
            && !vider_candidate(ctx, &equipement).await
        {
            echoues.push(id_eq.clone());
            continue;
        }
        if crate::application::retour_a_la_copie(ctx.connecteur, &params)
            .await
            .is_err()
        {
            echoues.push(id_eq.clone());
            continue;
        }
        if ctx
            .magasin
            .valider_commit(NouveauCommit {
                auteur: auteur.to_owned(),
                message: crate::transaction::message_cloture_equipement(
                    attente.marque.id,
                    id_eq,
                    "confirmation échouée : retour à la copie",
                ),
                horodatage: ctx.horloge.maintenant(),
                changements: Vec::new(),
            })
            .is_err()
        {
            echoues.push(id_eq.clone());
        }
    }
    echoues
}

pub(crate) async fn vider_candidate<C: Connecteur>(
    ctx: &ContexteTransaction<'_, C>,
    equipement: &nos_devices::inventaire::Equipement,
) -> bool {
    let Ok(cible) = nos_devices::inventaire::Inventaire::cible_ssh(equipement) else {
        return false;
    };
    let Ok(mut session) = ctx.connecteur.ouvrir(&cible, None).await else {
        return false;
    };
    let resultat = session.abandonner().await.is_ok();
    let _ = session.fermer().await;
    resultat
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_connect::netconf_client::{Connecteur, SessionEquipement};
    use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
    use nos_testkit::sim_netconf::{Authentification as AuthSim, ConfigSimulateur, Simulateur};
    use std::sync::Arc;

    struct FournisseurInutilise;

    impl crate::transaction::FournisseurEquipement for FournisseurInutilise {
        fn schema(
            &self,
            _equipement: &nos_devices::inventaire::Equipement,
        ) -> Result<Arc<nos_yang::contexte::ContexteYang>, ErreurTxn> {
            Err(ErreurTxn::ReglagesInvalides {
                champ: "schema-test".to_owned(),
                raison: "non utilisé".to_owned(),
            })
        }

        fn reglages(
            &self,
            _equipement: &nos_devices::inventaire::Equipement,
        ) -> Result<nos_connect::profil::ReglagesEffectifs, ErreurTxn> {
            Err(ErreurTxn::ReglagesInvalides {
                champ: "réglages-test".to_owned(),
                raison: "non utilisé".to_owned(),
            })
        }
    }

    // exigence: NSO-TXN-CONFIRME-05
    #[tokio::test]
    async fn prolonger_accepte_le_delai_minimal_d_une_seconde() {
        let magasin = Magasin::en_memoire().expect("magasin mémoire");
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::nouveau();
        let verrous = crate::verrous::GestionnaireVerrous::nouveau();
        let fournisseur = FournisseurInutilise;
        let horloge = crate::transaction::HorlogeSysteme;
        let contexte =
            ContexteTransaction::nouveau(&magasin, &connecteur, &verrous, &fournisseur, &horloge);

        assert!(matches!(
            prolonger(
                &contexte,
                None,
                Duration::from_secs(1),
                &OptionsConfirmation::nouvelles("alice")
            )
            .await,
            Err(ErreurTxn::ConfirmationInconnue { transaction: None })
        ));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[test]
    fn relecture_cible_ne_suffit_pas_si_cancel_commit_reussit() {
        // Une cible encore en running n'est pas confirmée tant que le jeton est annulable.
        assert!(!confirmation_appliquee_apres_erreur(true, true));
        assert!(confirmation_appliquee_apres_erreur(false, true));
        assert!(!confirmation_appliquee_apres_erreur(false, false));
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn etat_confirmation_se_ferme_apres_cloture_par_equipement() {
        let magasin = Magasin::en_memoire().expect("magasin mémoire");
        let id = IdTransaction::depuis_valeur(217);
        let equipement = IdEquipement::nouveau("r1").expect("id valide");
        let marque = MarqueAttente {
            id,
            jusqu_a: Horodatage(1_700_000_090_000),
            jeton: "persist-217".to_owned(),
            equipements: vec![equipement.clone()],
            message: String::new(),
        };
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_attente(&marque),
                horodatage: Horodatage(1_700_000_000_000),
                changements: Vec::new(),
            })
            .expect("marqueur d'attente écrit");
        assert_eq!(
            etat_confirmations(&magasin, Horodatage(1_700_000_000_001))
                .expect("état")
                .len(),
            1
        );

        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: crate::transaction::message_cloture_equipement(id, &equipement, "annulée"),
                horodatage: Horodatage(1_700_000_000_002),
                changements: Vec::new(),
            })
            .expect("clôture écrite");
        assert!(
            etat_confirmations(&magasin, Horodatage(1_700_000_000_003))
                .expect("état")
                .is_empty()
        );
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn selection_apres_verrou_observe_une_confirmation_deja_terminee() {
        let magasin = Magasin::en_memoire().expect("magasin mémoire");
        let id = IdTransaction::depuis_valeur(218);
        let marque = MarqueAttente {
            id,
            jusqu_a: Horodatage(1_700_000_090_000),
            jeton: "persist-218".to_owned(),
            equipements: vec![IdEquipement::nouveau("r1").expect("id valide")],
            message: String::new(),
        };
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_attente(&marque),
                horodatage: Horodatage(1_700_000_000_000),
                changements: Vec::new(),
            })
            .expect("attente écrite");
        assert!(selectionner(&magasin, Horodatage(1_700_000_000_001), Some(id)).is_ok());
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_de_commit("confirmée", id),
                horodatage: Horodatage(1_700_000_000_002),
                changements: Vec::new(),
            })
            .expect("confirmation concurrente écrite");
        assert!(matches!(
            selectionner(&magasin, Horodatage(1_700_000_000_003), Some(id)),
            Err(ErreurTxn::ConfirmationInconnue { .. })
        ));
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn refus_base_obsolete_est_un_echec_certain_du_magasin() {
        let erreur = ErreurTxn::Stockage(nos_store::erreurs::ErreurStockage::BaseObsolete {
            equipement: IdEquipement::nouveau("r1").expect("id valide"),
            attendue: Some(NumeroCommit(1)),
            actuelle: Some(NumeroCommit(2)),
        });
        assert!(erreur.copie_certainement_inchangee());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn simulateur_attente_annulable_empeche_la_confirmation_rejouee() {
        let utilisateur = "wp217-r1";
        let mot_de_passe = "mot-de-passe-test";
        let config = ConfigSimulateur::nouvelle_j2(
            "sim-wp217-r1",
            AuthSim::MotDePasse {
                utilisateur: utilisateur.to_owned(),
                mot_de_passe: mot_de_passe.to_owned(),
            },
        );
        let sim = Simulateur::demarrer(config)
            .await
            .expect("simulateur démarré");
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            utilisateur,
            Authentification::MotDePasse(Secret::nouveau(mot_de_passe.to_owned())),
            VerificationHote::Empreinte(sim.empreinte_cle_hote()),
        );
        cible.port = sim.adresse().port();
        let connecteur = nos_connect::netconf_client::ConnecteurNetconf::nouveau();
        let mut session = connecteur
            .ouvrir(&cible, None)
            .await
            .expect("session ouverte");
        session
            .commit_confirme(Duration::from_secs(30), Some("persist-r1"))
            .await
            .expect("commit confirmé en attente");
        session.fermer().await.expect("session fermée");

        assert!(annuler_commit_en_attente(&connecteur, &cible, "persist-r1").await);

        let mut session = connecteur
            .ouvrir(&cible, None)
            .await
            .expect("session rouverte");
        session
            .commit_confirme(Duration::from_secs(30), Some("persist-r1-confirmed"))
            .await
            .expect("seconde attente confirmée");
        session.fermer().await.expect("session fermée");
        let mut session = connecteur
            .ouvrir(&cible, None)
            .await
            .expect("session rouverte");
        session
            .confirmer_commit(Some("persist-r1-confirmed"))
            .await
            .expect("confirmation du commit");
        session.fermer().await.expect("session fermée");
        assert!(!annuler_commit_en_attente(&connecteur, &cible, "persist-r1-confirmed").await);
        let mut cible_absente = CibleSsh::nouvelle(
            "127.0.0.1",
            utilisateur,
            Authentification::MotDePasse(Secret::nouveau(mot_de_passe.to_owned())),
            VerificationHote::Empreinte(sim.empreinte_cle_hote()),
        );
        cible_absente.port = 1;
        assert!(!annuler_commit_en_attente(&connecteur, &cible_absente, "persist-r1").await);
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marqueur_attente_conserve_message_multiligne() {
        let marque = MarqueAttente {
            id: IdTransaction::depuis_valeur(0x2a),
            jusqu_a: Horodatage(1_700_000_090_000),
            jeton: "jeton-42_a".to_owned(),
            equipements: vec![
                IdEquipement::nouveau("r1").expect("id valide"),
                IdEquipement::nouveau("r2").expect("id valide"),
            ],
            message: "ligne 1\nligne 2".to_owned(),
        };
        let texte = message_attente(&marque);
        assert_eq!(analyser_message_attente(&texte), Some(marque));
        assert!(analyser_message(&texte).is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marqueur_attente_refuse_les_champs_ambigus() {
        assert!(
            analyser_message_attente(
                "transaction 0000000000000001 : attente (jusqu'à 3, jeton x,y, équipements r1)"
            )
            .is_none()
        );
        assert!(
            analyser_message_attente(
                "transaction 0000000000000001 : attente (jusqu'à 3, jeton x, équipements r1,r1)"
            )
            .is_none()
        );
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn marqueur_confirmation_en_cours_est_separe_de_j1() {
        let texte =
            message_confirmation_en_cours(IdTransaction::depuis_valeur(7), "nos-0000000000000007");
        assert_eq!(
            analyser_message_confirmation_en_cours(&texte),
            Some((
                IdTransaction::depuis_valeur(7),
                "nos-0000000000000007".to_owned()
            ))
        );
        assert!(analyser_message(&texte).is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn analyseurs_de_marqueurs_rejettent_les_formats_invalides() {
        for texte in [
            "",
            "sans préfixe",
            "transaction 0000000000000001 sans marqueur",
            "transaction id-invalide : attente (jusqu'à 3, jeton t, équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à x, jeton t, équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements r1",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton , équipements r1)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements )",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements mauvais id)",
            "transaction 0000000000000001 : attente (jusqu'à 3, jeton t, équipements r2,r1)",
        ] {
            assert!(
                analyser_message_attente(texte).is_none(),
                "accepté: {texte}"
            );
        }

        for texte in [
            "",
            "sans préfixe",
            "transaction 0000000000000001 sans marqueur",
            "transaction id-invalide : confirmation en cours (jeton t)",
            "transaction 0000000000000001 : confirmation en cours (jeton t",
            "transaction 0000000000000001 : confirmation en cours (jeton )",
            "transaction 0000000000000001 : confirmation en cours (jeton t!)",
        ] {
            assert!(
                analyser_message_confirmation_en_cours(texte).is_none(),
                "accepté: {texte}"
            );
        }
    }

    // exigence: BRIEF-TRACE-1
    #[test]
    fn etat_confirmation_reconnait_marqueur_en_cours_et_cloture_globale() {
        let magasin = Magasin::en_memoire().expect("magasin mémoire");
        let id = IdTransaction::depuis_valeur(219);
        let marque = MarqueAttente {
            id,
            jusqu_a: Horodatage(1_700_000_090_000),
            jeton: "persist-219".to_owned(),
            equipements: vec![IdEquipement::nouveau("r1").expect("id valide")],
            message: String::new(),
        };
        let horodatage = Horodatage(1_700_000_000_000);
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_attente(&marque),
                horodatage,
                changements: Vec::new(),
            })
            .expect("attente écrite");
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_confirmation_en_cours(id, "mauvais-jeton"),
                horodatage,
                changements: Vec::new(),
            })
            .expect("marqueur étranger écrit");
        assert_eq!(
            etat_confirmations(&magasin, horodatage).expect("état")[0].etat,
            EtatConfirmation::EnAttente
        );
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message_confirmation_en_cours(id, "persist-219"),
                horodatage,
                changements: Vec::new(),
            })
            .expect("confirmation en cours écrite");
        assert_eq!(
            etat_confirmations(&magasin, horodatage).expect("état")[0].etat,
            EtatConfirmation::EnConfirmation
        );
        magasin
            .valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: crate::suivi::message_cloture(id, "annulée"),
                horodatage,
                changements: Vec::new(),
            })
            .expect("clôture globale écrite");
        assert!(
            etat_confirmations(&magasin, horodatage)
                .expect("état")
                .is_empty()
        );
    }

    // exigence: BRIEF-PRUD-1
    #[test]
    fn auteur_vide_est_converti_en_erreur_de_stockage_typee() {
        assert!(matches!(
            auteur_vide(),
            ErreurTxn::Stockage(nos_store::erreurs::ErreurStockage::IdentifiantInvalide {
                valeur,
                ..
            }) if valeur.is_empty()
        ));
    }
}
