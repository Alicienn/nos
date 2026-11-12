//! Verrous fins par équipement (contrat J2 de WP203, corps de WP214).
//!
//! Une transaction qui touche les équipements `{A, B}` prend le verrou de `A` et celui de `B`, et de
//! **rien d'autre**. Deux transactions sur des ensembles **disjoints** ne s'attendent donc jamais
//! (écart voulu avec NSO, qui sérialise par un verrou global court : `NSO-TXN-VERROU-05`,
//! `NSO-TXN-CONCURRENCE-06`). Ce verrou est interne au processus ; il protège l'usage du verrou
//! NETCONF des équipements (`RFC6241-7.5-MUST-1`) et la fenêtre « contrôle de version, marqueurs,
//! commit final du magasin ».
//!
//! # Règles (invariants `V1` à `V9` de la proposition)
//!
//! 1. **Acquisition atomique** de l'ensemble : une demande obtient **toutes** ses clés d'un coup, ou
//!    aucune. Jamais un sous-ensemble tenu pendant l'attente (pas d'interblocage par attente
//!    circulaire).
//! 2. **File FIFO par clé** (équité, pas de famine) : une demande qui arrive après une demande en
//!    attente sur une même clé passe **après** elle, même si cette demande ne tient encore aucune
//!    clé. Une demande n'est servie que si, pour chacune de ses clés, la clé est libre **et** aucune
//!    demande plus ancienne n'attend cette clé.
//! 3. **Libération sur tous les chemins** : [`GardeVerrous`] libère tout dans `Drop`, y compris quand
//!    la tâche `tokio` qui la tient est annulée (`abort`) ou panique. Une demande **en attente** dont
//!    le futur est abandonné sort de la file et réveille les suivantes.
//! 4. **Ensemble vide** : garde valide immédiatement, sans effet. **Clés en double** : le type
//!    `BTreeSet` les confond déjà (une clé).
//! 5. **Délai** : `None` attend sans limite ; `Some(d)` abandonne au bout de `d` (horloge de `tokio`,
//!    donc contrôlable par `start_paused`) avec [`ErreurTxn::VerrouNonObtenu`] qui nomme
//!    l'équipement, le détenteur et la transaction devant dans la file. `Some(0)` : un seul essai,
//!    sans attente.
//! 6. **Pas de ré-entrance** : un propriétaire qui demande une clé qu'il tient déjà reçoit
//!    [`ErreurTxn::VerrouDejaTenu`] tout de suite.
//! 7. **Empoisonnement ignoré** : l'état interne est protégé par un `std::sync::Mutex` jamais tenu
//!    pendant un `.await` ; un empoisonnement (panique d'un autre fil) est ignoré
//!    (`PoisonError::into_inner`) : le gestionnaire reste utilisable.
//! 8. `Send + Sync` : le gestionnaire se partage entre tâches (`Clone` = même état).
//!
//! ```no_run
//! use std::collections::BTreeSet;
//! use std::time::Duration;
//! use nos_store::moteur::IdEquipement;
//! use nos_txn::suivi::IdTransaction;
//! use nos_txn::verrous::GestionnaireVerrous;
//!
//! # async fn exemple() -> Result<(), Box<dyn std::error::Error>> {
//! let verrous = GestionnaireVerrous::nouveau();
//! let cles: BTreeSet<IdEquipement> = [IdEquipement::nouveau("r1")?, IdEquipement::nouveau("r2")?].into();
//! let garde = verrous.acquerir(&cles, IdTransaction::nouveau(), Some(Duration::from_secs(30))).await?;
//! assert_eq!(garde.cles().len(), 2);
//! drop(garde); // tout est rendu
//! assert!(verrous.etat().est_vide());
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use nos_store::moteur::IdEquipement;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::erreurs::ErreurTxn;
use crate::suivi::IdTransaction;

/// Une demande en attente, telle que la voit [`EtatVerrous`].
///
/// ```
/// use std::collections::BTreeSet;
/// use nos_txn::suivi::IdTransaction;
/// use nos_txn::verrous::AttenteVerrou;
///
/// let a = AttenteVerrou { proprietaire: IdTransaction::depuis_valeur(2), cles: BTreeSet::new() };
/// assert_eq!(a.proprietaire.valeur(), 2);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttenteVerrou {
    /// Transaction qui attend.
    pub proprietaire: IdTransaction,
    /// **Toutes** les clés demandées (même celles qui sont libres : la demande est atomique).
    pub cles: BTreeSet<IdEquipement>,
}

/// Photo du gestionnaire, pour le suivi et les tests : qui tient quoi, qui attend.
///
/// - `detenteurs` : une entrée par clé **tenue** (jamais une clé que seule une demande en attente
///   voudrait : une demande n'est détenteur de rien tant qu'elle n'est pas servie) ;
/// - `attentes` : les demandes en attente, **dans l'ordre d'arrivée**.
///
/// ```
/// use nos_txn::verrous::EtatVerrous;
///
/// assert!(EtatVerrous::default().est_vide());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EtatVerrous {
    /// Détenteur de chaque clé tenue.
    pub detenteurs: BTreeMap<IdEquipement, IdTransaction>,
    /// Demandes en attente, de la plus ancienne à la plus récente.
    pub attentes: Vec<AttenteVerrou>,
}

impl EtatVerrous {
    /// `true` s'il n'y a ni clé tenue ni demande en attente (état au repos).
    ///
    /// ```
    /// use nos_txn::verrous::EtatVerrous;
    ///
    /// assert!(EtatVerrous::default().est_vide());
    /// ```
    pub fn est_vide(&self) -> bool {
        self.detenteurs.is_empty() && self.attentes.is_empty()
    }
}

/// État interne partagé (réservé à WP214 : la forme est libre).
#[derive(Debug, Default)]
struct EtatInterne {
    detenteurs: BTreeMap<IdEquipement, Detenteur>,
    attentes: Vec<Demande>,
}

#[derive(Debug, Clone, Copy)]
struct Detenteur {
    transaction: IdTransaction,
    demande: u64,
}

#[derive(Debug)]
struct Demande {
    id: u64,
    proprietaire: IdTransaction,
    cles: BTreeSet<IdEquipement>,
    reveil: Arc<Notify>,
}

fn verrouiller(interne: &Mutex<EtatInterne>) -> MutexGuard<'_, EtatInterne> {
    interne
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Accorde, sous le verrou d'état, toutes les demandes actuellement admissibles.
fn ordonnancer(etat: &mut EtatInterne) -> Vec<Arc<Notify>> {
    let mut reveils = Vec::new();
    let mut bloquees: BTreeSet<IdEquipement> = etat.detenteurs.keys().cloned().collect();
    let mut index = 0;
    while index < etat.attentes.len() {
        let admissible = etat.attentes[index]
            .cles
            .iter()
            .all(|cle| !bloquees.contains(cle));
        if admissible {
            let demande = etat.attentes.remove(index);
            for cle in &demande.cles {
                etat.detenteurs.insert(
                    cle.clone(),
                    Detenteur {
                        transaction: demande.proprietaire,
                        demande: demande.id,
                    },
                );
                bloquees.insert(cle.clone());
            }
            reveils.push(demande.reveil);
        } else {
            bloquees.extend(etat.attentes[index].cles.iter().cloned());
            index += 1;
        }
    }
    reveils
}

fn reveiller(reveils: Vec<Arc<Notify>>) {
    for reveil in reveils {
        reveil.notify_one();
    }
}

/// Retire une demande encore en attente et laisse progresser la file.
fn retirer_demande(interne: &Arc<Mutex<EtatInterne>>, id: u64) {
    let reveils = {
        let mut etat = verrouiller(interne);
        etat.attentes.retain(|demande| demande.id != id);
        etat.detenteurs
            .retain(|_, detenteur| detenteur.demande != id);
        ordonnancer(&mut etat)
    };
    reveiller(reveils);
}

struct InscriptionAttente {
    interne: Arc<Mutex<EtatInterne>>,
    id: u64,
    active: bool,
}

impl Drop for InscriptionAttente {
    fn drop(&mut self) {
        if self.active {
            retirer_demande(&self.interne, self.id);
        }
    }
}

/// Gestionnaire des verrous fins. Se partage par `Clone` (même état). Voir la documentation du
/// module pour les règles.
///
/// ```
/// use nos_txn::verrous::GestionnaireVerrous;
///
/// let v = GestionnaireVerrous::nouveau();
/// let _autre = v.clone(); // même état
/// ```
#[derive(Debug, Clone, Default)]
pub struct GestionnaireVerrous {
    interne: Arc<Mutex<EtatInterne>>,
    sequence: Arc<AtomicU64>,
}

impl GestionnaireVerrous {
    /// Gestionnaire vide (aucun verrou tenu, aucune attente).
    ///
    /// ```
    /// use nos_txn::verrous::GestionnaireVerrous;
    ///
    /// let _v = GestionnaireVerrous::nouveau();
    /// ```
    pub fn nouveau() -> GestionnaireVerrous {
        GestionnaireVerrous::default()
    }

    /// Acquiert **atomiquement** les verrous de `cles` pour la transaction `proprietaire`.
    ///
    /// Déroulé : `cles` vide → garde immédiate ; `proprietaire` tient déjà une des clés →
    /// [`ErreurTxn::VerrouDejaTenu`] ; sinon la demande entre dans la file de **chacune** de ses
    /// clés (ordre d'arrivée) et attend d'être la première partout et que toutes soient libres, puis
    /// prend tout d'un coup. Le futur est annulable à tout moment : la demande sort alors de la file
    /// (et réveille les suivantes).
    ///
    /// # Erreurs
    ///
    /// - [`ErreurTxn::VerrouNonObtenu`] : `delai` écoulé (horloge `tokio`) ; nomme la première clé (ordre
    ///   des noms) qui bloque, son détenteur et la demande devant dans la file ;
    /// - [`ErreurTxn::VerrouDejaTenu`] : ré-entrance.
    ///
    /// ```no_run
    /// use std::collections::BTreeSet;
    /// use nos_store::moteur::IdEquipement;
    /// use nos_txn::suivi::IdTransaction;
    /// use nos_txn::verrous::GestionnaireVerrous;
    ///
    /// # async fn exemple(v: &GestionnaireVerrous, a: IdEquipement) -> Result<(), nos_txn::erreurs::ErreurTxn> {
    /// let garde = v.acquerir(&BTreeSet::from([a]), IdTransaction::nouveau(), None).await?;
    /// drop(garde);
    /// # Ok(()) }
    /// ```
    pub async fn acquerir(
        &self,
        cles: &BTreeSet<IdEquipement>,
        proprietaire: IdTransaction,
        delai: Option<Duration>,
    ) -> Result<GardeVerrous, ErreurTxn> {
        if cles.is_empty() {
            tracing::debug!(transaction_id = %proprietaire, equipements = "", "demande de verrous");
            tracing::debug!(transaction_id = %proprietaire, duree_attente_us = 0u128, equipements = "", "verrous obtenus");
            return Ok(GardeVerrous {
                cles: BTreeSet::new(),
                proprietaire,
                interne: Arc::clone(&self.interne),
            });
        }

        let noms = cles
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let debut = Instant::now();
        let echeance = delai.and_then(|duree| debut.checked_add(duree));
        let reveil = Arc::new(Notify::new());
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        let mut inscription = InscriptionAttente {
            interne: Arc::clone(&self.interne),
            id,
            active: true,
        };
        let deja_tenue = {
            let mut etat = verrouiller(&self.interne);
            let tenue = cles
                .iter()
                .find(|cle| {
                    etat.detenteurs
                        .get(*cle)
                        .is_some_and(|d| d.transaction == proprietaire)
                        || etat
                            .attentes
                            .iter()
                            .any(|d| d.proprietaire == proprietaire && d.cles.contains(*cle))
                })
                .cloned();
            if tenue.is_none() {
                etat.attentes.push(Demande {
                    id,
                    proprietaire,
                    cles: cles.clone(),
                    reveil: Arc::clone(&reveil),
                });
            }
            tenue
        };
        if let Some(equipement) = deja_tenue {
            tracing::debug!(transaction_id = %proprietaire, equipements = %noms, %equipement, "ré-entrance refusée");
            inscription.active = false;
            return Err(ErreurTxn::VerrouDejaTenu {
                equipement,
                proprietaire,
            });
        }
        tracing::debug!(transaction_id = %proprietaire, equipements = %noms, "demande de verrous");
        let reveils = {
            let mut etat = verrouiller(&self.interne);
            ordonnancer(&mut etat)
        };
        reveiller(reveils);

        let mut evenement_attente = false;
        loop {
            // `enable` avant l'inspection empêche de perdre un notify_waiters entre le contrôle et l'attente.
            let notification = reveil.notified();
            tokio::pin!(notification);
            notification.as_mut().enable();
            let obtenu = {
                let etat = verrouiller(&self.interne);
                cles.iter()
                    .all(|cle| etat.detenteurs.get(cle).is_some_and(|d| d.demande == id))
            };
            if obtenu {
                inscription.active = false;
                let duree = debut.elapsed();
                tracing::debug!(transaction_id = %proprietaire, equipements = %noms, duree_attente_us = duree.as_micros(), "verrous obtenus");
                return Ok(GardeVerrous {
                    cles: cles.clone(),
                    proprietaire,
                    interne: Arc::clone(&self.interne),
                });
            }
            if !evenement_attente {
                tracing::debug!(transaction_id = %proprietaire, equipements = %noms, "attente de verrous");
                evenement_attente = true;
            }
            let resultat = match echeance {
                Some(echeance) => tokio::time::timeout_at(echeance, &mut notification)
                    .await
                    .map_err(|_| ()),
                None => {
                    notification.await;
                    Ok(())
                }
            };
            if resultat.is_err() {
                let (obtenu, blocage) = {
                    let etat = verrouiller(&self.interne);
                    let obtenu = cles
                        .iter()
                        .all(|cle| etat.detenteurs.get(cle).is_some_and(|d| d.demande == id));
                    if obtenu {
                        (true, None)
                    } else {
                        let bloquante = cles
                            .iter()
                            .find(|cle| {
                                etat.detenteurs.contains_key(*cle)
                                    || etat
                                        .attentes
                                        .iter()
                                        .take_while(|d| d.id != id)
                                        .any(|d| d.cles.contains(*cle))
                            })
                            .cloned();
                        let Some(bloquante) = bloquante else {
                            continue;
                        };
                        let detenteur = etat.detenteurs.get(&bloquante).map(|d| d.transaction);
                        let devant = etat
                            .attentes
                            .iter()
                            .take_while(|d| d.id != id)
                            .find(|d| d.cles.contains(&bloquante))
                            .map(|d| d.proprietaire);
                        (false, Some((bloquante, detenteur, devant)))
                    }
                };
                if obtenu {
                    inscription.active = false;
                    return Ok(GardeVerrous {
                        cles: cles.clone(),
                        proprietaire,
                        interne: Arc::clone(&self.interne),
                    });
                }
                let Some((equipement, detenteur, devant)) = blocage else {
                    continue;
                };
                inscription.active = false;
                retirer_demande(&self.interne, id);
                let delai = delai.unwrap_or_default();
                tracing::debug!(transaction_id = %proprietaire, equipement = %equipement, duree_attente_us = debut.elapsed().as_micros(), "délai de verrou dépassé");
                return Err(ErreurTxn::VerrouNonObtenu {
                    equipement,
                    detenteur,
                    devant,
                    delai,
                });
            }
        }
    }

    /// Photo de l'état (détenteurs, attentes dans l'ordre d'arrivée). Ne bloque jamais.
    ///
    /// ```no_run
    /// # fn exemple(v: &nos_txn::verrous::GestionnaireVerrous) {
    /// for (equipement, transaction) in &v.etat().detenteurs {
    ///     println!("{equipement} tenu par {transaction}");
    /// }
    /// # }
    /// ```
    pub fn etat(&self) -> EtatVerrous {
        let etat = verrouiller(&self.interne);
        EtatVerrous {
            detenteurs: etat
                .detenteurs
                .iter()
                .map(|(cle, d)| (cle.clone(), d.transaction))
                .collect(),
            attentes: etat
                .attentes
                .iter()
                .map(|d| AttenteVerrou {
                    proprietaire: d.proprietaire,
                    cles: d.cles.clone(),
                })
                .collect(),
        }
    }
}

/// Les verrous obtenus. **Libère tout dans `Drop`**, sur tous les chemins (fin de portée, annulation
/// de la tâche, panique).
///
/// ```no_run
/// # async fn exemple(v: &nos_txn::verrous::GestionnaireVerrous, c: std::collections::BTreeSet<nos_store::moteur::IdEquipement>)
/// #     -> Result<(), nos_txn::erreurs::ErreurTxn> {
/// let garde = v.acquerir(&c, nos_txn::suivi::IdTransaction::nouveau(), None).await?;
/// println!("{} verrou(s) tenu(s) par {}", garde.cles().len(), garde.proprietaire());
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct GardeVerrous {
    cles: BTreeSet<IdEquipement>,
    proprietaire: IdTransaction,
    interne: Arc<Mutex<EtatInterne>>,
}

impl GardeVerrous {
    /// Les clés tenues (ensemble vide pour la garde d'un ensemble vide).
    ///
    /// ```no_run
    /// # fn exemple(g: &nos_txn::verrous::GardeVerrous) {
    /// assert!(g.cles().len() < 1000);
    /// # }
    /// ```
    pub fn cles(&self) -> &BTreeSet<IdEquipement> {
        &self.cles
    }

    /// La transaction propriétaire.
    ///
    /// ```no_run
    /// # fn exemple(g: &nos_txn::verrous::GardeVerrous) {
    /// let _t = g.proprietaire();
    /// # }
    /// ```
    pub fn proprietaire(&self) -> IdTransaction {
        self.proprietaire
    }
}

impl Drop for GardeVerrous {
    /// Rend toutes les clés et réveille les demandes suivantes qui peuvent maintenant être servies.
    /// Ne panique jamais, même si l'état interne est empoisonné.
    fn drop(&mut self) {
        let liberees = {
            let mut etat = verrouiller(&self.interne);
            let mut liberees = Vec::new();
            for cle in &self.cles {
                if etat
                    .detenteurs
                    .get(cle)
                    .is_some_and(|d| d.transaction == self.proprietaire)
                {
                    etat.detenteurs.remove(cle);
                    liberees.push(cle.clone());
                }
            }
            let reveils = ordonnancer(&mut etat);
            (liberees, reveils)
        };
        if tracing::enabled!(tracing::Level::DEBUG) {
            let noms = liberees
                .0
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",");
            tracing::debug!(transaction_id = %self.proprietaire, equipements = %noms, "verrous libérés");
        }
        reveiller(liberees.1);
    }
}

const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<GestionnaireVerrous>();
    envoyable::<GardeVerrous>();
    envoyable::<EtatVerrous>();
};

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: NSO-TXN-VERROU-05
    #[tokio::test]
    async fn demande_vide_reste_sans_detenteur() {
        let gestionnaire = GestionnaireVerrous::nouveau();
        let garde = gestionnaire
            .acquerir(&BTreeSet::new(), IdTransaction::depuis_valeur(1), None)
            .await;
        assert!(garde.is_ok());
        assert!(gestionnaire.etat().est_vide());
    }

    // exigence: BRIEF-TEST-6
    #[tokio::test]
    async fn duree_maximale_attend_sans_debordement() {
        let gestionnaire = GestionnaireVerrous::nouveau();
        let cles = BTreeSet::from([IdEquipement::nouveau("a").unwrap()]);
        let garde_a = gestionnaire
            .acquerir(&cles, IdTransaction::depuis_valeur(1), None)
            .await;
        assert!(garde_a.is_ok());
        let garde_a = garde_a.unwrap();

        let gestionnaire_b = gestionnaire.clone();
        let cles_b = cles.clone();
        let demande_b = tokio::spawn(async move {
            gestionnaire_b
                .acquerir(
                    &cles_b,
                    IdTransaction::depuis_valeur(2),
                    Some(Duration::MAX),
                )
                .await
        });

        while gestionnaire.etat().attentes.is_empty() {
            tokio::task::yield_now().await;
        }
        assert_eq!(gestionnaire.etat().attentes.len(), 1);
        drop(garde_a);
        let obtenu = demande_b.await;
        assert!(obtenu.is_ok());
        let garde_b = obtenu.unwrap();
        assert!(garde_b.is_ok());
    }

    // exigence: BRIEF-PERF-3
    #[tokio::test]
    async fn mesure_acquisition_sans_attente() {
        let gestionnaire = GestionnaireVerrous::nouveau();
        let cles = BTreeSet::from([IdEquipement::nouveau("mesure").unwrap()]);
        let debut = std::time::Instant::now();
        for valeur in 0..1000 {
            let garde = gestionnaire
                .acquerir(
                    &cles,
                    IdTransaction::depuis_valeur(valeur),
                    Some(Duration::ZERO),
                )
                .await;
            assert!(garde.is_ok());
            drop(garde);
        }
        let duree = debut.elapsed();
        let moyenne = duree / 1000;
        eprintln!(
            "mesure verrous sans attente : 1000 acquisitions en {duree:?}, moyenne {moyenne:?}"
        );
        assert!(moyenne < Duration::from_millis(50));
    }
}
