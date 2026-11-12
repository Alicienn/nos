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
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_store::moteur::IdEquipement;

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
    _detenteurs: BTreeMap<IdEquipement, IdTransaction>,
    _attentes: Vec<AttenteVerrou>,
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
    _interne: Arc<Mutex<EtatInterne>>,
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
        _cles: &BTreeSet<IdEquipement>,
        _proprietaire: IdTransaction,
        _delai: Option<Duration>,
    ) -> Result<GardeVerrous, ErreurTxn> {
        unimplemented!("WP214")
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
        unimplemented!("WP214")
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
    _interne: Arc<Mutex<EtatInterne>>,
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
        unimplemented!("WP214")
    }
}

const _: fn() = || {
    fn envoyable<T: Send + Sync>() {}
    envoyable::<GestionnaireVerrous>();
    envoyable::<GardeVerrous>();
    envoyable::<EtatVerrous>();
};
