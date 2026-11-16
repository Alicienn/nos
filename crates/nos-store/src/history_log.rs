//! Historique minimal : journal des commits et relecture d'une version passée (BRIEF-SIG-3).
//!
//! Chaque commit garde son numéro, son auteur, son heure, son message et les équipements touchés ;
//! on relit la config d'un équipement à n'importe quel commit. L'historique est en ajout seul : un
//! commit écrit ne change plus jamais. Recherche par date, « qui a changé ce chemin » et retour en
//! arrière : J2 (WP202, WP212, WP213).
//!
//! ```no_run
//! use nos_store::history_log::LogFilter;
//! # fn exemple(store: &nos_store::engine::Store) -> Result<(), nos_store::errors::StorageError> {
//! let derniers = store.log(&LogFilter { limit: Some(10), ..LogFilter::default() })?;
//! for c in derniers {
//!     println!("{} {} {}", c.number_value, c.author, c.message);
//! }
//! # Ok(()) }
//! ```

use std::sync::Arc;

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_yang::context::{YangContext, SchemaFingerprint};

use crate::errors::StorageError;
use crate::format::{
    RecordedChange, SchemasProvider, decode_device_changes, decoder_config,
    decode_entry_with_annexes, decode_summary,
};
use crate::engine::{
    Timestamp, DeviceId, Snapshot, Store, CommitNumber, LOG_TABLE, TABLE_VERSIONS,
};

/// Filtre de [`Store::log`]. Tous les champs à `None` : tout le journal.
///
/// ```
/// use nos_store::history_log::LogFilter;
/// let f = LogFilter::default();
/// assert!(f.device.is_none() && f.since.is_none() && f.limit.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogFilter {
    /// Ne garde que les commits qui touchent cet équipement (config ou fiche).
    pub device: Option<DeviceId>,
    /// Ne garde que les commits de numéro supérieur ou égal (borne incluse). Une borne plus grande
    /// que le dernier commit rend une liste vide (sans erreur) ; `CommitNumber(0)` équivaut à 1.
    pub since: Option<CommitNumber>,
    /// Nombre maximal de commits rendus (les plus récents d'abord). Appliqué après les autres
    /// filtres. `Some(0)` rend une liste vide (sans erreur).
    pub limit: Option<usize>,
}

/// Résumé d'un commit, sans ses différences.
///
/// ```no_run
/// # use nos_store::history_log::CommitSummary;
/// # fn exemple(r: &CommitSummary) {
/// println!("{} par {} : {}", r.number_value, r.author, r.message);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitSummary {
    /// Numéro du commit.
    pub number_value: CommitNumber,
    /// Qui.
    pub author: String,
    /// Quand.
    pub timestamp: Timestamp,
    /// Pourquoi.
    pub message: String,
    /// Équipements touchés (config ou fiche), triés, sans doublon.
    pub devices: Vec<DeviceId>,
}

/// Détail d'un commit : le résumé et les changements enregistrés (avec les différences).
///
/// ```no_run
/// # use nos_store::history_log::DetailCommit;
/// # fn exemple(d: &DetailCommit) {
/// for c in &d.changes {
///     println!("{} touché par le commit {}", c.device(), d.summary.number_value);
/// }
/// # }
/// ```
#[derive(Debug, Clone, PartialEq)]
pub struct DetailCommit {
    /// Résumé.
    pub summary: CommitSummary,
    /// Changements dans l'ordre d'application.
    pub changes: Vec<RecordedChange>,
}

/// Fournisseur de schéma simple pour un schéma unique connu.
struct SchemaUnique<'a>(&'a Arc<YangContext>);

impl SchemasProvider for SchemaUnique<'_> {
    fn schema(&self, fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        if fingerprint == self.0.fingerprint() {
            Some(Arc::clone(self.0))
        } else {
            None
        }
    }
}

impl Store {
    /// Journal des commits, **du plus récent au plus ancien**, selon le filtre.
    ///
    /// Un filtre `device` qui nomme un équipement inconnu rend une liste vide (sans erreur).
    ///
    /// Coût : proportionnel au nombre de commits rendus (index par équipement quand le filtre en
    /// nomme un), pas à la taille du journal.
    ///
    /// # Erreurs
    ///
    /// [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::history_log::LogFilter;
    /// # use nos_store::engine::{DeviceId, Store};
    /// # fn exemple(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let filter = LogFilter { device: Some(DeviceId::new("pe1")?), ..LogFilter::default() };
    /// let commits = store.log(&filter)?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn log(&self, filter: &LogFilter) -> Result<Vec<CommitSummary>, StorageError> {
        let view = self.reading()?;
        view.log(filter)
    }

    /// Détail d'un commit (résumé et différences par équipement), ou `None` si ce numéro n'existe
    /// pas. `schemas` sert à relire les différences (par empreinte de schéma).
    ///
    /// # Erreurs
    ///
    /// [`StorageError::SchemaAbsent`], [`StorageError::Corrupted`], [`StorageError::Data`].
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Store, CommitNumber};
    /// # fn exemple(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// if let Some(detail) = store.detail_commit(CommitNumber(1), schemas)? {
    ///     println!("{} changements", detail.changes.len());
    /// }
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        number_value: CommitNumber,
        schemas: &dyn SchemasProvider,
    ) -> Result<Option<DetailCommit>, StorageError> {
        let view = self.reading()?;
        view.detail_commit(number_value, schemas)
    }

    /// Config de l'équipement **juste après** le commit `number_value`, même si ce commit ne l'a pas
    /// touchée (dernière config écrite à ou avant ce numéro). Rend `None` si l'équipement n'avait
    /// pas encore de config à ce moment, ou si elle venait d'être retirée.
    ///
    /// Propriété testable : pour tout commit `n`, `read_version(eq, n, s)` est égal à l'application
    /// successive, depuis un arbre vide, des différences de `eq` des commits `1..=n`.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`StorageError::UnknownCommit`] si `number_value` n'existe pas (0 ou plus grand que le
    ///    dernier), **même si l'équipement est inconnu** ;
    /// 2. `Ok(None)` si l'équipement n'a pas de config à ce moment (aucun contrôle de schéma) ;
    /// 3. [`StorageError::SchemaIncompatible`] si la config à relire (instantané ou différences
    ///    rejouées) a été écrite avec une empreinte autre que celle de `schema` ;
    /// 4. [`StorageError::Corrupted`], [`StorageError::Data`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{DeviceId, Store, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let former = store.read_version(&DeviceId::new("pe1")?, CommitNumber(3), &schema)?;
    /// # let _: Option<nos_data::tree::DataTree> = former;
    /// # Ok(()) }
    /// ```
    pub fn read_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        let view = self.reading()?;
        view.read_version(device, number_value, schema)
    }
}

impl Snapshot<'_> {
    /// Comme [`Store::log`], sur l'état figé (cohérent avec les autres lectures du même
    /// instantané).
    ///
    /// ```no_run
    /// # use nos_store::history_log::LogFilter;
    /// # use nos_store::engine::Snapshot;
    /// # fn exemple(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let commits = view.log(&LogFilter::default())?;
    /// # let _ = commits;
    /// # Ok(()) }
    /// ```
    pub fn log(&self, filter: &LogFilter) -> Result<Vec<CommitSummary>, StorageError> {
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }

        let last_opt = self.last_commit()?;
        let last = match last_opt {
            Some(n) => n.0,
            None => return Ok(Vec::new()),
        };

        let min_commit = match filter.since {
            None => 1,
            Some(CommitNumber(0)) => 1,
            Some(CommitNumber(d)) => {
                if d > last {
                    return Ok(Vec::new());
                }
                d
            }
        };

        let table_log = self
            .transaction_read()
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Engine {
                message: format!("accès table journal : {e}"),
            })?;

        let mut outcome = Vec::new();

        if let Some(ref eq) = filter.device {
            let table_versions = self
                .transaction_read()
                .open_table(TABLE_VERSIONS)
                .map_err(|e| StorageError::Engine {
                    message: format!("accès table versions : {e}"),
                })?;

            let range = table_versions
                .range((eq.as_str(), min_commit)..=(eq.as_str(), last))
                .map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: eq.to_string(),
                    reason: e.to_string(),
                })?;

            for item in range.rev() {
                if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                    break;
                }
                let (cle_guard, _) = item.map_err(|e| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: eq.to_string(),
                    reason: e.to_string(),
                })?;
                let (_, number) = cle_guard.value();
                let val_guard = table_log
                    .get(number)
                    .map_err(|e| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: number.to_string(),
                        reason: e.to_string(),
                    })?;
                let val = val_guard.ok_or_else(|| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number.to_string(),
                    reason: format!("entrée de journal manquante pour le commit {number}"),
                })?;
                let summary = decode_summary(val.value())?;
                if summary.number_value.0 != number {
                    return Err(StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: number.to_string(),
                        reason: format!(
                            "numéro de commit incohérent : attendu {number}, trouvé {}",
                            summary.number_value.0
                        ),
                    });
                }
                outcome.push(summary);
            }
        } else {
            let range = table_log.range(min_commit..=last).map_err(|e| {
                StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: "journal".to_owned(),
                    reason: e.to_string(),
                }
            })?;

            for item in range.rev() {
                if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                    break;
                }
                let (cle_guard, val) = item.map_err(|e| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: "ligne".to_owned(),
                    reason: e.to_string(),
                })?;
                let number = cle_guard.value();
                let summary = decode_summary(val.value())?;
                if summary.number_value.0 != number {
                    return Err(StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: number.to_string(),
                        reason: format!(
                            "numéro de commit incohérent : attendu {number}, trouvé {}",
                            summary.number_value.0
                        ),
                    });
                }
                outcome.push(summary);
            }
        }

        Ok(outcome)
    }

    /// Comme [`Store::detail_commit`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Snapshot, CommitNumber};
    /// # fn exemple(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let detail = view.detail_commit(CommitNumber(1), schemas)?;
    /// # let _ = detail;
    /// # Ok(()) }
    /// ```
    pub fn detail_commit(
        &self,
        number_value: CommitNumber,
        schemas: &dyn SchemasProvider,
    ) -> Result<Option<DetailCommit>, StorageError> {
        if number_value.0 == 0 {
            return Ok(None);
        }

        let table_log = self
            .transaction_read()
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Engine {
                message: format!("accès table journal : {e}"),
            })?;

        let val_opt = table_log
            .get(number_value.0)
            .map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.0.to_string(),
                reason: e.to_string(),
            })?;

        let val = match val_opt {
            Some(v) => v,
            None => return Ok(None),
        };

        let (entry, _annexes) = decode_entry_with_annexes(val.value(), schemas)?;
        if entry.index != number_value.0 {
            return Err(StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.0.to_string(),
                reason: format!(
                    "index d'entrée {} incohérent avec la clé {}",
                    entry.index, number_value.0
                ),
            });
        }

        let mut touched_devices = Vec::new();
        for c in &entry.commit.changes {
            touched_devices.push(c.device().clone());
        }
        touched_devices.sort();
        touched_devices.dedup();

        let summary = CommitSummary {
            number_value: CommitNumber(entry.index),
            author: entry.commit.author,
            timestamp: entry.commit.timestamp,
            message: entry.commit.message,
            devices: touched_devices,
        };

        Ok(Some(DetailCommit {
            summary,
            changes: entry.commit.changes,
        }))
    }

    /// Comme [`Store::read_version`], sur l'état figé (mêmes erreurs, même ordre de contrôle).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{DeviceId, Snapshot, CommitNumber};
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let former = view.read_version(&DeviceId::new("pe1")?, CommitNumber(3), &schema)?;
    /// # let _ = former;
    /// # Ok(()) }
    /// ```
    pub fn read_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        // 1. Contrôle du numéro demandé : ErreurStockage::CommitInconnu si numero == 0 ou > dernier commit
        let last = match self.last_commit()? {
            Some(d) => d.0,
            None => {
                return Err(StorageError::UnknownCommit { number_value });
            }
        };

        if number_value.0 == 0 || number_value.0 > last {
            return Err(StorageError::UnknownCommit { number_value });
        }

        // 2. Recherche dans TABLE_VERSIONS de la dernière écriture <= numero.0
        let table_versions = self
            .transaction_read()
            .open_table(TABLE_VERSIONS)
            .map_err(|e| StorageError::Engine {
                message: format!("accès table versions : {e}"),
            })?;

        let range = table_versions
            .range((device.as_str(), 0)..=(device.as_str(), number_value.0))
            .map_err(|e| StorageError::Corrupted {
                table: "versions".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;

        let mut deltas_to_replay = Vec::new();
        let mut snapshot = None;

        for item in range.rev() {
            let (cle_guard, val_guard) = item.map_err(|e| StorageError::Corrupted {
                table: "versions".to_owned(),
                key: device.to_string(),
                reason: e.to_string(),
            })?;
            let (_, number) = cle_guard.value();
            let bytes = val_guard.value();

            if bytes.is_empty() {
                return Err(StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({}, {})", device, number),
                    reason: "enregistrement de version vide".to_owned(),
                });
            }

            let tag = bytes[0];
            match tag {
                0 => {
                    deltas_to_replay.push(number);
                }
                1 => {
                    snapshot = Some((number, bytes.to_vec()));
                    break;
                }
                2 => {
                    if deltas_to_replay.is_empty() {
                        return Ok(None);
                    } else {
                        return Err(StorageError::Corrupted {
                            table: "versions".to_owned(),
                            key: format!("({}, {})", device, number),
                            reason: format!(
                                "retrait rencontré avant instantané pour l'équipement {device}"
                            ),
                        });
                    }
                }
                3 => {
                    // Fiche seule (pas de modification de config)
                    continue;
                }
                unknown_entry => {
                    return Err(StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: format!("({}, {})", device, number),
                        reason: format!("balise inconnue {} dans la table versions", unknown_entry),
                    });
                }
            }
        }

        let (snap_num, snap_octets) = match snapshot {
            Some(s) => s,
            None => {
                if deltas_to_replay.is_empty() {
                    return Ok(None);
                } else {
                    return Err(StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: device.to_string(),
                        reason: format!(
                            "aucun instantané trouvé pour l'équipement {device} à ou avant {number_value}"
                        ),
                    });
                }
            }
        };

        if snap_octets.len() < 2 {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: format!("({}, {})", device, snap_num),
                reason: format!("octets d'instantané trop courts pour {device} à {snap_num}"),
            });
        }

        let cfg_stored = decoder_config(device, &snap_octets[1..], schema)?;
        if cfg_stored.version.0 != snap_num {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: format!("({}, {})", device, snap_num),
                reason: format!(
                    "version de config ({}) incohérente avec le commit ({})",
                    cfg_stored.version.0, snap_num
                ),
            });
        }
        let mut tree = cfg_stored.tree;

        // 3. Rejouer les deltas en sens avant (du plus ancien au plus récent)
        if !deltas_to_replay.is_empty() {
            let table_log = self
                .transaction_read()
                .open_table(LOG_TABLE)
                .map_err(|e| StorageError::Engine {
                    message: format!("accès table journal : {e}"),
                })?;

            deltas_to_replay.reverse();

            let provider = SchemaUnique(schema);

            for v_num in deltas_to_replay {
                let j_value = table_log
                    .get(v_num)
                    .map_err(|e| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: v_num.to_string(),
                        reason: e.to_string(),
                    })?
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: v_num.to_string(),
                        reason: format!("entrée de journal manquante pour le commit {v_num}"),
                    })?;

                let summary = decode_summary(j_value.value())?;
                if summary.number_value.0 != v_num {
                    return Err(StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: v_num.to_string(),
                        reason: format!(
                            "index d'entrée {} incohérent avec la clé {}",
                            summary.number_value.0, v_num
                        ),
                    });
                }

                let changes_optional =
                    match decode_device_changes(j_value.value(), device, &provider) {
                        Ok(chgs) => chgs,
                        Err(StorageError::SchemaAbsent { fingerprint }) => {
                            return Err(StorageError::SchemaIncompatible {
                                device: device.clone(),
                                stored: fingerprint,
                                requested: schema.fingerprint(),
                            });
                        }
                        Err(e) => return Err(e),
                    };

                if let Some(changes) = changes_optional {
                    for chg in changes {
                        match chg {
                            RecordedChange::Record {
                                device: eq_ch,
                                record: None,
                            } if &eq_ch == device => {
                                tree = DataTree::new(Arc::clone(schema));
                            }
                            RecordedChange::Config {
                                difference,
                                device: eq_ch,
                                base,
                                ..
                            } if &eq_ch == device => {
                                if base.is_none() {
                                    tree = DataTree::new(Arc::clone(schema));
                                }
                                nos_data::diff::apply(&mut tree, &difference)?;
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        Ok(Some(tree))
    }
}

// ---------------------------------------------------------------------------------------------
// J2 (contrat WP202, corps de WP212) : historique dans le temps. Rien ci-dessous ne modifie le
// code de J1 ci-dessus.
// ---------------------------------------------------------------------------------------------

/// Filtre de [`Store::versions_between`] et de [`Store::history_path`]. Tous les champs à
/// `None` : tout le journal, jusqu'à la fin.
///
/// Les bornes de temps portent sur l'horodatage **de chaque commit** (et non sur les numéros) :
/// `since` et `until` sont **inclus**. `prior` est le curseur de page : il ne garde que les commits
/// de numéro **strictement inférieur** ; pour lire la page suivante, on le règle sur le numéro du
/// dernier commit de la page précédente. La réunion des pages est la liste complète, sans doublon.
///
/// ```
/// use nos_store::history_log::TimeFilter;
/// let f = TimeFilter::default();
/// assert!(f.since.is_none() && f.until.is_none() && f.author.is_none() && f.limit.is_none());
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeFilter {
    /// Ne garde que les commits d'horodatage supérieur ou égal.
    pub since: Option<Timestamp>,
    /// Ne garde que les commits d'horodatage inférieur ou égal. `since` strictement après
    /// `until` : [`StorageError::InstantInvalid`].
    pub until: Option<Timestamp>,
    /// Ne garde que les commits qui touchent cet équipement (config ou fiche). Inconnu : liste vide.
    /// Ignoré par `history_path`, qui a son propre paramètre `device`.
    pub device: Option<DeviceId>,
    /// Ne garde que les commits de cet auteur (égalité exacte, casse comprise). Inconnu ou vide :
    /// liste vide, sans erreur.
    pub author: Option<String>,
    /// Curseur de page : ne garde que les numéros strictement inférieurs. `CommitNumber(0)` : liste
    /// vide ; une valeur plus grande que le dernier commit : pas de borne.
    pub prior: Option<CommitNumber>,
    /// Nombre maximal d'éléments rendus (les plus récents d'abord), appliqué après tous les autres
    /// filtres. `Some(0)` : liste vide sans erreur. `None` : pas de limite (l'appelant pagine pour
    /// borner la mémoire).
    pub limit: Option<usize>,
}

/// Nature du changement d'un chemin dans un commit.
///
/// ```
/// use nos_store::history_log::ChangeNature;
/// assert_ne!(ChangeNature::Creation, ChangeNature::Deletion);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeNature {
    /// La branche n'existait pas avant le commit et existe après.
    Creation,
    /// La branche existait avant et après, avec un contenu différent (une valeur, un descendant, ou
    /// l'ordre d'une liste `ordered-by user` sous la branche).
    Modification,
    /// La branche existait avant le commit et n'existe plus après.
    Deletion,
}

/// Un commit qui a changé un chemin, avec la nature du changement.
///
/// ```no_run
/// # use nos_store::history_log::PathChange;
/// # fn exemple(c: &PathChange) {
/// println!("{} par {} : {:?}", c.commit.number_value, c.commit.author, c.nature);
/// # }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathChange {
    /// Le commit (numéro, auteur, heure, message, équipements touchés).
    pub commit: CommitSummary,
    /// Ce qui est arrivé à la branche.
    pub nature: ChangeNature,
}

impl Store {
    /// Numéro du **plus grand** commit dont l'horodatage est inférieur ou égal à `instant`, ou
    /// `None` si aucun (instant avant le premier commit, ou journal vide). Règle valable même si les
    /// horodatages ne sont pas croissants (J1 ne l'interdit pas) : on prend le plus grand numéro qui
    /// convient, pas le premier trouvé. L'instant est fourni par l'appelant (le magasin ne lit pas
    /// l'horloge).
    ///
    /// Lecture seule. Coût : proportionnel au nombre de commits relus à rebours depuis le dernier
    /// (`decode_summary`), mémoire constante.
    ///
    /// # Erreurs
    ///
    /// [`StorageError::Corrupted`], [`StorageError::Engine`]. Aucune erreur d'instant : tout
    /// `u64` est valide.
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, Store};
    /// # fn exemple(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// // « quelle config le 3 mars à 14 h ? » : d'abord le numéro de commit.
    /// let n = store.version_a(Timestamp(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a(&self, instant: Timestamp) -> Result<Option<CommitNumber>, StorageError> {
        self.reading()?.version_a(instant)
    }

    /// Commits du journal, **du plus récent au plus ancien** (par numéro), selon le filtre
    /// ([`TimeFilter`]). Équivalent de `commit list` de NSO avec dates et auteurs.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`StorageError::InstantInvalid`] si `since` est strictement après `until` ;
    /// 2. liste vide (sans erreur) si `limit` vaut `Some(0)`, si `prior` vaut 0, si l'équipement ou
    ///    l'auteur est inconnu ;
    /// 3. [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// Lecture seule ; les commits sans changement (marqueurs de M4) sont rendus comme les autres.
    ///
    /// ```no_run
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::{Timestamp, Store};
    /// # fn exemple(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let filter = TimeFilter {
    ///     since: Some(Timestamp(1_709_251_200_000)),
    ///     author: Some("alice".to_owned()),
    ///     limit: Some(20),
    ///     ..TimeFilter::default()
    /// };
    /// let page = store.versions_between(&filter)?;
    /// # let _ = page;
    /// # Ok(()) }
    /// ```
    pub fn versions_between(
        &self,
        filter: &TimeFilter,
    ) -> Result<Vec<CommitSummary>, StorageError> {
        self.reading()?.versions_between(filter)
    }

    /// Dernier commit qui touche `device` (config ou fiche) avec un horodatage inférieur ou égal
    /// à `instant`, ou `None` (équipement inconnu, ou pas encore touché à cet instant). C'est le plus
    /// grand numéro parmi ceux que `versions_between` rendrait pour cet équipement.
    ///
    /// # Erreurs
    ///
    /// [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, DeviceId, Store};
    /// # fn exemple(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let n = store.version_for(&DeviceId::new("pe1")?, Timestamp(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_for(
        &self,
        device: &DeviceId,
        instant: Timestamp,
    ) -> Result<Option<CommitNumber>, StorageError> {
        self.reading()?.version_for(device, instant)
    }

    /// Config de `device` à l'instant donné : `read_version(device, version_a(instant), schema)`.
    /// `None` si aucun commit n'a eu lieu à cet instant, si l'équipement n'avait pas encore de
    /// config, ou si elle venait d'être retirée.
    ///
    /// # Erreurs
    ///
    /// Celles de [`Store::read_version`] sauf `UnknownCommit` (jamais rendue : un instant avant le
    /// premier commit donne `Ok(None)`).
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{Timestamp, DeviceId, Store};
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(store: &Store, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let config = store.read_version_a(&DeviceId::new("pe1")?, Timestamp(1_709_474_400_000), &schema)?;
    /// # let _: Option<nos_data::tree::DataTree> = config;
    /// # Ok(()) }
    /// ```
    pub fn read_version_a(
        &self,
        device: &DeviceId,
        instant: Timestamp,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        self.reading()?.read_version_a(device, instant, schema)
    }

    /// Qui a changé ce chemin, et quand : les commits où la **branche** `path` de la config de
    /// `device` a changé, du plus récent au plus ancien. Un commit est rendu si et seulement si
    /// l'empreinte de la branche diffère entre la version précédente de l'équipement et la sienne
    /// (modification d'un descendant comprise ; une feuille sœur hors du chemin ne compte pas). Sa
    /// [`ChangeNature`] dit si la branche est créée, modifiée ou supprimée. Les filtres de
    /// [`TimeFilter`] s'appliquent, sauf `device` (le paramètre prime) ; `limit` porte sur les
    /// éléments rendus.
    ///
    /// `path` doit être **normalisé** (chaque pas porte son module, comme ceux de
    /// `DataPath::resolve` ou de `Difference::touched_paths`) ; le chemin vide désigne toute
    /// la config. `schemas` sert à relire les différences du journal.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`StorageError::InstantInvalid`] (`since` après `until`) ;
    /// 2. [`StorageError::InvalidPath`] si un pas n'a pas de module ;
    /// 3. liste vide (sans erreur) si l'équipement est inconnu, ou si `limit` vaut `Some(0)` ;
    /// 4. [`StorageError::SchemaAbsent`], [`StorageError::Corrupted`], [`StorageError::Data`],
    ///    [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_data::path::DataPath;
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::{DeviceId, Store};
    /// # fn exemple(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), Box<dyn std::error::Error>> {
    /// let path = DataPath::parse("/ex-st:conf/interface[name='eth0']/mtu")?;
    /// let qui_quand = store.history_path(&DeviceId::new("pe1")?, &path, &TimeFilter::default(), schemas)?;
    /// # let _ = qui_quand;
    /// # Ok(()) }
    /// ```
    pub fn history_path(
        &self,
        device: &DeviceId,
        path: &DataPath,
        filter: &TimeFilter,
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<PathChange>, StorageError> {
        self.reading()?
            .history_path(device, path, filter, schemas)
    }

    /// Empreinte du schéma avec lequel la config de `device` a été écrite **à la version**
    /// `number_value` (celle du dernier changement de config à ou avant ce numéro), ou `None` si
    /// l'équipement n'avait pas de config à ce moment. Ne demande aucun schéma ; sert à savoir
    /// « a-t-il une config à cette version » et quel schéma choisir (utilisé par `prepare_return`).
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`StorageError::UnknownCommit`] si `number_value` n'existe pas (même pour un équipement
    ///    inconnu) ;
    /// 2. [`StorageError::Corrupted`], [`StorageError::Engine`].
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceId, Store, CommitNumber};
    /// # fn exemple(store: &Store) -> Result<(), nos_store::errors::StorageError> {
    /// let e = store.fingerprint_schema_version(&DeviceId::new("pe1")?, CommitNumber(3))?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_schema_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
    ) -> Result<Option<SchemaFingerprint>, StorageError> {
        fingerprint_schema_version(&self.reading()?, device, number_value)
    }
}

impl Snapshot<'_> {
    /// Comme [`Store::version_a`], sur l'état figé (les commits écrits après la prise de
    /// l'instantané sont invisibles).
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, Snapshot};
    /// # fn exemple(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let n = view.version_a(Timestamp(1_709_474_400_000))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_a(&self, instant: Timestamp) -> Result<Option<CommitNumber>, StorageError> {
        let Some(last) = self.last_commit()? else {
            return Ok(None);
        };
        let table = self
            .transaction_read()
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Engine {
                message: format!("accès table journal pour version temporelle : {e}"),
            })?;
        for number_value in (1..=last.0).rev() {
            let entry = table.get(number_value).map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.to_string(),
                reason: e.to_string(),
            })?;
            let entry = entry.ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.to_string(),
                reason: "entrée absente".to_owned(),
            })?;
            let summary = decode_summary(entry.value())?;
            if summary.number_value.0 != number_value {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number_value.to_string(),
                    reason: format!("numéro incohérent : {}", summary.number_value.0),
                });
            }
            if summary.timestamp <= instant {
                return Ok(Some(CommitNumber(number_value)));
            }
        }
        Ok(None)
    }

    /// Comme [`Store::versions_between`], sur l'état figé (mêmes erreurs, même ordre de contrôle).
    ///
    /// ```no_run
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::Snapshot;
    /// # fn exemple(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let all = view.versions_between(&TimeFilter::default())?;
    /// # let _ = all;
    /// # Ok(()) }
    /// ```
    pub fn versions_between(
        &self,
        filter: &TimeFilter,
    ) -> Result<Vec<CommitSummary>, StorageError> {
        if let (Some(since), Some(until)) = (filter.since, filter.until)
            && since > until
        {
            return Err(StorageError::InstantInvalid { since, until });
        }
        if filter.limit == Some(0) || filter.prior == Some(CommitNumber(0)) {
            return Ok(Vec::new());
        }
        let Some(last) = self.last_commit()? else {
            return Ok(Vec::new());
        };
        let table = self
            .transaction_read()
            .open_table(LOG_TABLE)
            .map_err(|e| StorageError::Engine {
                message: format!("accès table journal pour recherche temporelle : {e}"),
            })?;
        let bound = filter
            .prior
            .map(|n| n.0.min(last.0.saturating_add(1)))
            .unwrap_or(last.0.saturating_add(1));
        let mut outcome = Vec::new();
        for number_value in (1..bound).rev() {
            let entry = table.get(number_value).map_err(|e| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.to_string(),
                reason: e.to_string(),
            })?;
            let entry = entry.ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: number_value.to_string(),
                reason: "entrée absente".to_owned(),
            })?;
            let summary = decode_summary(entry.value())?;
            if summary.number_value.0 != number_value {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: number_value.to_string(),
                    reason: format!("numéro incohérent : {}", summary.number_value.0),
                });
            }
            if filter.since.is_some_and(|v| summary.timestamp < v)
                || filter.until.is_some_and(|v| summary.timestamp > v)
                || filter
                    .device
                    .as_ref()
                    .is_some_and(|e| !summary.devices.contains(e))
                || filter.author.as_ref().is_some_and(|a| &summary.author != a)
            {
                continue;
            }
            outcome.push(summary);
            if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                break;
            }
        }
        Ok(outcome)
    }

    /// Comme [`Store::version_for`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::engine::{Timestamp, DeviceId, Snapshot};
    /// # fn exemple(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let n = view.version_for(&DeviceId::new("pe1")?, Timestamp(1))?;
    /// # let _ = n;
    /// # Ok(()) }
    /// ```
    pub fn version_for(
        &self,
        device: &DeviceId,
        instant: Timestamp,
    ) -> Result<Option<CommitNumber>, StorageError> {
        let filter = TimeFilter {
            device: Some(device.clone()),
            until: Some(instant),
            limit: Some(1),
            ..TimeFilter::default()
        };
        Ok(self.versions_between(&filter)?.first().map(|r| r.number_value))
    }

    /// Comme [`Store::read_version_a`], sur l'état figé.
    ///
    /// ```no_run
    /// # use std::sync::Arc;
    /// # use nos_store::engine::{Timestamp, DeviceId, Snapshot};
    /// # use nos_yang::context::YangContext;
    /// # fn exemple(view: &Snapshot<'_>, schema: Arc<YangContext>) -> Result<(), nos_store::errors::StorageError> {
    /// let c = view.read_version_a(&DeviceId::new("pe1")?, Timestamp(1), &schema)?;
    /// # let _ = c;
    /// # Ok(()) }
    /// ```
    pub fn read_version_a(
        &self,
        device: &DeviceId,
        instant: Timestamp,
        schema: &Arc<YangContext>,
    ) -> Result<Option<DataTree>, StorageError> {
        let Some(number_value) = self.version_a(instant)? else {
            return Ok(None);
        };
        self.read_version(device, number_value, schema)
    }

    /// Comme [`Store::history_path`], sur l'état figé (mêmes erreurs, même ordre de contrôle).
    ///
    /// ```no_run
    /// # use nos_data::path::DataPath;
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::history_log::TimeFilter;
    /// # use nos_store::engine::{DeviceId, Snapshot};
    /// # fn exemple(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let l = view.history_path(&DeviceId::new("pe1")?, &DataPath::root(), &TimeFilter::default(), schemas)?;
    /// # let _ = l;
    /// # Ok(()) }
    /// ```
    pub fn history_path(
        &self,
        device: &DeviceId,
        path: &DataPath,
        filter: &TimeFilter,
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<PathChange>, StorageError> {
        if let (Some(since), Some(until)) = (filter.since, filter.until)
            && since > until
        {
            return Err(StorageError::InstantInvalid { since, until });
        }
        if path.steps().iter().any(|e| e.module.is_none()) {
            return Err(StorageError::InvalidPath {
                path: path.clone(),
                reason: "chaque étape doit porter son module".to_owned(),
            });
        }
        if filter.limit == Some(0) {
            return Ok(Vec::new());
        }
        // Les détails sont relus un par un : la page borne la mémoire, même si l'historique est
        // long ou si peu de commits touchent le chemin demandé.
        const PAGE_SIZE: usize = 64;
        let mut outcome = Vec::new();
        let mut prior = filter.prior;
        loop {
            let filter_page = TimeFilter {
                device: Some(device.clone()),
                prior,
                limit: Some(PAGE_SIZE),
                ..filter.clone()
            };
            let candidates = self.versions_between(&filter_page)?;
            let Some(dernier_numero_page) = candidates.last().map(|r| r.number_value) else {
                break;
            };
            for summary in candidates {
                let Some(detail) = self.detail_commit(summary.number_value, schemas)? else {
                    continue;
                };
                let mut schema_config = None;
                let mut removes = false;
                let mut touched_path = false;
                for change in &detail.changes {
                    match change {
                        RecordedChange::Config {
                            difference,
                            device: equipement_changement,
                            ..
                        } if equipement_changement == device => {
                            let paths = difference.touched_paths();
                            touched_path |= path.is_root()
                                || paths.iter().any(|touch| {
                                    touch.steps().starts_with(path.steps())
                                        || path.steps().starts_with(touch.steps())
                                });
                            schema_config = Some(Arc::clone(difference.schema()));
                        }
                        RecordedChange::Record {
                            device: equipement_changement,
                            record: None,
                        } if equipement_changement == device => removes = true,
                        _ => {}
                    }
                }
                // Une modification d'un chemin frère n'a pas besoin de relire les deux versions.
                if schema_config.is_some() && !touched_path {
                    continue;
                }

                let schema = if let Some(schema) = schema_config {
                    schema
                } else if removes && summary.number_value.0 > 1 {
                    let Some(fingerprint) = self
                        .fingerprint_schema_version(device, CommitNumber(summary.number_value.0 - 1))?
                    else {
                        continue;
                    };
                    schemas
                        .schema(fingerprint)
                        .ok_or(StorageError::SchemaAbsent { fingerprint })?
                } else {
                    continue;
                };
                if !path.is_root() && path.resolve(&schema).is_err() {
                    return Err(StorageError::InvalidPath {
                        path: path.clone(),
                        reason: format!(
                            "le chemin ne se résout pas dans le schéma {}",
                            schema.fingerprint()
                        ),
                    });
                }
                let before_tree = if summary.number_value.0 <= 1 {
                    Some(DataTree::new(Arc::clone(&schema)))
                } else if let Some(fingerprint) =
                    self.fingerprint_schema_version(device, CommitNumber(summary.number_value.0 - 1))?
                {
                    let schema_before = schemas
                        .schema(fingerprint)
                        .ok_or(StorageError::SchemaAbsent { fingerprint })?;
                    self.read_version(device, CommitNumber(summary.number_value.0 - 1), &schema_before)?
                } else {
                    None
                };
                let after_tree = if removes {
                    None
                } else {
                    self.read_version(device, summary.number_value, &schema)?
                };
                let before_tree =
                    before_tree.unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
                let after_tree =
                    after_tree.unwrap_or_else(|| DataTree::new(Arc::clone(&schema)));
                let e_before = crate::fingerprints::fingerprint_tree(&before_tree, path);
                let e_after = crate::fingerprints::fingerprint_tree(&after_tree, path);
                if e_before != e_after {
                    let nature = match (e_before, e_after) {
                        (None, Some(_)) => ChangeNature::Creation,
                        (Some(_), None) => ChangeNature::Deletion,
                        _ => ChangeNature::Modification,
                    };
                    outcome.push(PathChange {
                        commit: detail.summary,
                        nature,
                    });
                    if filter.limit.is_some_and(|lim| outcome.len() >= lim) {
                        return Ok(outcome);
                    }
                }
            }
            // `prior` est une borne exclusive : utiliser le numéro terminal garantit qu'il ne
            // sera pas relu, et garde le numéro immédiatement précédent dans la page suivante.
            prior = Some(dernier_numero_page);
            if dernier_numero_page.0 <= 1 {
                break;
            }
        }
        Ok(outcome)
    }

    /// Comme [`Store::fingerprint_schema_version`], sur l'état figé.
    ///
    /// ```no_run
    /// # use nos_store::engine::{DeviceId, Snapshot, CommitNumber};
    /// # fn exemple(view: &Snapshot<'_>) -> Result<(), nos_store::errors::StorageError> {
    /// let e = view.fingerprint_schema_version(&DeviceId::new("pe1")?, CommitNumber(1))?;
    /// # let _ = e;
    /// # Ok(()) }
    /// ```
    pub fn fingerprint_schema_version(
        &self,
        device: &DeviceId,
        number_value: CommitNumber,
    ) -> Result<Option<SchemaFingerprint>, StorageError> {
        fingerprint_schema_version(self, device, number_value)
    }
}

fn fingerprint_schema_version(
    view: &Snapshot<'_>,
    device: &DeviceId,
    number_value: CommitNumber,
) -> Result<Option<SchemaFingerprint>, StorageError> {
    let last = view
        .last_commit()?
        .ok_or(StorageError::UnknownCommit { number_value })?;
    if number_value.0 == 0 || number_value.0 > last.0 {
        return Err(StorageError::UnknownCommit { number_value });
    }
    let table = view
        .transaction_read()
        .open_table(TABLE_VERSIONS)
        .map_err(|e| StorageError::Engine {
            message: format!("accès table versions pour empreinte de schéma : {e}"),
        })?;
    let range = table
        .range((device.as_str(), 0)..=(device.as_str(), number_value.0))
        .map_err(|e| StorageError::Corrupted {
            table: "versions".to_owned(),
            key: device.to_string(),
            reason: e.to_string(),
        })?;
    for line in range.rev() {
        let (key, value) = line.map_err(|e| StorageError::Corrupted {
            table: "versions".to_owned(),
            key: device.to_string(),
            reason: e.to_string(),
        })?;
        let (_, commit) = key.value();
        let bytes = value.value();
        let Some(&brand) = bytes.first() else {
            return Err(StorageError::Corrupted {
                table: "versions".to_owned(),
                key: format!("({device}, {commit})"),
                reason: "enregistrement vide".to_owned(),
            });
        };
        match brand {
            0 => {
                let log = view
                    .transaction_read()
                    .open_table(LOG_TABLE)
                    .map_err(|e| StorageError::Engine {
                        message: format!("accès table journal : {e}"),
                    })?;
                let entry = log
                    .get(commit)
                    .map_err(|e| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: commit.to_string(),
                        reason: e.to_string(),
                    })?
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: commit.to_string(),
                        reason: "entrée de journal manquante".to_owned(),
                    })?;
                if let Some(hash) = fingerprint_change_log(entry.value(), device)? {
                    return Ok(Some(hash));
                }
            }
            1 => {
                if bytes.len() < 2 {
                    return Err(StorageError::Corrupted {
                        table: "versions".to_owned(),
                        key: format!("({device}, {commit})"),
                        reason: "instantané tronqué".to_owned(),
                    });
                }
                return Ok(Some(fingerprint_config(&bytes[1..], device)?));
            }
            2 => return Ok(None),
            3 => continue,
            _ => {
                return Err(StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({device}, {commit})"),
                    reason: format!("marque inconnue {brand}"),
                });
            }
        }
    }
    Ok(None)
}

fn fingerprint_config(
    bytes: &[u8],
    device: &DeviceId,
) -> Result<SchemaFingerprint, StorageError> {
    let reason = |reason: &str| StorageError::Corrupted {
        table: "versions".to_owned(),
        key: device.to_string(),
        reason: reason.to_owned(),
    };
    validate_record(bytes).map_err(reason)?;
    let body = bytes
        .get(6..bytes.len().saturating_sub(4))
        .ok_or_else(|| reason("encadrement de config invalide"))?;
    let mut pos = 8usize;
    let length = read_u32_body(body, &mut pos)
        .ok_or_else(|| reason("étiquette d'empreinte tronquée"))? as usize;
    let end = pos
        .checked_add(length)
        .ok_or_else(|| reason("longueur d'étiquette invalide"))?;
    let label = body
        .get(pos..end)
        .ok_or_else(|| reason("étiquette d'empreinte tronquée"))?;
    if label != crate::format::FINGERPRINT_LABEL.as_bytes() {
        return Err(reason("étiquette d'empreinte inconnue"));
    }
    let fp = body
        .get(end..end + 32)
        .ok_or_else(|| reason("empreinte de schéma tronquée"))?;
    let mut b = [0u8; 32];
    b.copy_from_slice(fp);
    Ok(SchemaFingerprint::from_bytes(b))
}

fn fingerprint_change_log(
    bytes: &[u8],
    device: &DeviceId,
) -> Result<Option<SchemaFingerprint>, StorageError> {
    let summary = decode_summary(bytes)?;
    let body = bytes
        .get(6..bytes.len().saturating_sub(4))
        .ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "encadrement invalide".to_owned(),
        })?;
    let mut pos = 16usize;
    for _ in 0..2 {
        let length = read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "texte d'en-tête tronqué".to_owned(),
        })? as usize;
        pos = pos
            .checked_add(length)
            .filter(|p| *p <= body.len())
            .ok_or_else(|| StorageError::Corrupted {
                table: "journal".to_owned(),
                key: summary.number_value.to_string(),
                reason: "texte d'en-tête tronqué".to_owned(),
            })?;
    }
    pos = pos.checked_add(8).ok_or_else(|| StorageError::Corrupted {
        table: "journal".to_owned(),
        key: summary.number_value.to_string(),
        reason: "en-tête tronqué".to_owned(),
    })?;
    let device_count = read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
        table: "journal".to_owned(),
        key: summary.number_value.to_string(),
        reason: "liste des équipements tronquée".to_owned(),
    })?;
    for _ in 0..device_count {
        skip_text(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "liste des équipements tronquée".to_owned(),
        })?;
    }
    let count = read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
        table: "journal".to_owned(),
        key: summary.number_value.to_string(),
        reason: "liste des changements tronquée".to_owned(),
    })?;
    for _ in 0..count {
        let tag = *body.get(pos).ok_or_else(|| StorageError::Corrupted {
            table: "journal".to_owned(),
            key: summary.number_value.to_string(),
            reason: "changement tronqué".to_owned(),
        })?;
        pos += 1;
        match tag {
            1 => {
                let target =
                    read_body_text(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "identifiant de config tronqué".to_owned(),
                    })?;
                let length =
                    read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "bloc de config tronqué".to_owned(),
                    })? as usize;
                let end = pos
                    .checked_add(length)
                    .filter(|p| *p <= body.len())
                    .ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "bloc de config tronqué".to_owned(),
                    })?;
                if target == device.as_str() {
                    let block = body
                        .get(pos..end)
                        .ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "bloc de config invalide".to_owned(),
                        })?;
                    let mut p = usize::from(block.first() == Some(&1));
                    if block.first() == Some(&1) {
                        p += 8;
                    }
                    let len =
                        read_u32_body(block, &mut p).ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "étiquette de config tronquée".to_owned(),
                        })? as usize;
                    let label_end = p
                        .checked_add(len)
                        .filter(|x| *x <= block.len())
                        .ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "étiquette de config tronquée".to_owned(),
                        })?;
                    if block.get(p..label_end)
                        != Some(crate::format::FINGERPRINT_LABEL.as_bytes())
                    {
                        return Err(StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "étiquette d'empreinte inconnue".to_owned(),
                        });
                    }
                    let fp = block.get(label_end..label_end + 32).ok_or_else(|| {
                        StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "empreinte tronquée".to_owned(),
                        }
                    })?;
                    let mut b = [0u8; 32];
                    b.copy_from_slice(fp);
                    return Ok(Some(SchemaFingerprint::from_bytes(b)));
                }
                pos = end;
            }
            2 => {
                let _ =
                    read_body_text(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                        table: "journal".to_owned(),
                        key: summary.number_value.to_string(),
                        reason: "identifiant de fiche tronqué".to_owned(),
                    })?;
                let present = *body.get(pos).ok_or_else(|| StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: summary.number_value.to_string(),
                    reason: "fiche tronquée".to_owned(),
                })?;
                pos += 1;
                if present == 1 {
                    let len =
                        read_u32_body(body, &mut pos).ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "fiche tronquée".to_owned(),
                        })? as usize;
                    pos = pos
                        .checked_add(len)
                        .filter(|p| *p <= body.len())
                        .ok_or_else(|| StorageError::Corrupted {
                            table: "journal".to_owned(),
                            key: summary.number_value.to_string(),
                            reason: "fiche tronquée".to_owned(),
                        })?;
                }
            }
            _ => {
                return Err(StorageError::Corrupted {
                    table: "journal".to_owned(),
                    key: summary.number_value.to_string(),
                    reason: format!("type de changement inconnu {tag}"),
                });
            }
        }
    }
    Ok(None)
}

fn validate_record(bytes: &[u8]) -> Result<(), &'static str> {
    if bytes.len() < 10 {
        return Err("enregistrement trop court");
    }
    let version = u16::from_le_bytes([bytes[0], bytes[1]]);
    if version != crate::format::VERSION_FORMAT {
        return Err("version de format inconnue");
    }
    let length = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    if length.checked_add(10) != Some(bytes.len()) {
        return Err("longueur d'enregistrement incohérente");
    }
    let n = bytes.len();
    let crc = u32::from_le_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]]);
    if crate::format::checksum_control(&bytes[..n - 4]) != crc {
        return Err("somme de contrôle incorrecte");
    }
    Ok(())
}

fn read_u32_body(bytes: &[u8], pos: &mut usize) -> Option<u32> {
    let b = bytes.get(*pos..pos.checked_add(4)?)?;
    *pos += 4;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn read_body_text<'a>(bytes: &'a [u8], pos: &mut usize) -> Option<&'a str> {
    let len = read_u32_body(bytes, pos)? as usize;
    let end = pos.checked_add(len)?;
    let text = std::str::from_utf8(bytes.get(*pos..end)?).ok()?;
    *pos = end;
    Some(text)
}
fn skip_text(bytes: &[u8], pos: &mut usize) -> Option<()> {
    read_body_text(bytes, pos).map(|_| ())
}

// Les types publics de J2 sont `Send + Sync` (contrôle à la compilation).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<TimeFilter>();
    sendable::<ChangeNature>();
    sendable::<PathChange>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{DeviceChange, NewCommit, StoreOptions};
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::diff::diff;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use redb::ReadableTable;

    const MODULE_YANG: &str = r#"
module t-unit-histo {
  yang-version 1.1; namespace "urn:nos:test:unithisto"; prefix tuh;
  container systeme {
    leaf nom-hote { type string; }
    leaf description { type string; }
  }
}
"#;

    const MODULE_YANG_2: &str = r#"
module t-unit-histo-2 {
  yang-version 1.1; namespace "urn:nos:test:unithisto2"; prefix tuh2;
  container peripherique {
    leaf adresse-ip { type string; }
  }
}
"#;

    const MODULE_YANG_PERF: &str = r#"
module t-unit-perf {
  yang-version 1.1; namespace "urn:nos:test:perf"; prefix tup;
  container reseau {
    list interface {
      key nom;
      ordered-by user;
      leaf nom { type string; }
      leaf description { type string; }
      leaf adresse-ip { type string; }
      leaf mtu { type string; }
      leaf statut { type string; }
    }
  }
}
"#;

    fn test_ctx() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODULE_YANG, FormatSource::Yang)
            .expect("ajout module");
        Arc::new(b.compile().expect("compilation"))
    }

    fn test_ctx_2() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODULE_YANG_2, FormatSource::Yang)
            .expect("ajout module 2");
        Arc::new(b.compile().expect("compilation 2"))
    }

    fn test_ctx_perf() -> Arc<YangContext> {
        let b = ContextBuilder::new()
            .add_module_text(MODULE_YANG_PERF, FormatSource::Yang)
            .expect("ajout module perf");
        Arc::new(b.compile().expect("compilation perf"))
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_search_last_write_at_bounds() {
        let ctx = test_ctx();
        let m = Store::in_memory().expect("magasin");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_r2 = DeviceId::new("r2").expect("id");

        // Équipement inconnu aux bornes
        assert!(matches!(
            m.read_version(&id_r1, CommitNumber(1), &ctx),
            Err(StorageError::UnknownCommit { .. })
        ));

        // Commit 1 : r1 initial
        let mut a1 = DataTree::new(Arc::clone(&ctx));
        a1.define_text(
            &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("ch"),
            "r1-v1",
        )
        .expect("set");
        let d1 = diff(&DataTree::new(Arc::clone(&ctx)), &a1).expect("diff");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: id_r1.clone(),
                    record: Some(b"f1".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })
        .expect("commit 1");

        // Première version : r1 présent, r2 absent (sans écriture)
        assert!(
            m.read_version(&id_r1, CommitNumber(1), &ctx)
                .expect("lire")
                .is_some()
        );
        assert_eq!(
            m.read_version(&id_r2, CommitNumber(1), &ctx)
                .expect("lire r2"),
            None
        );

        // Commit 2 : modification de r1
        let mut a2 = a1.clone();
        a2.define_text(
            &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("ch"),
            "r1-v2",
        )
        .expect("set");
        let d2 = diff(&a1, &a2).expect("diff");

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "c2".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![DeviceChange::Config {
                device: id_r1.clone(),
                base: Some(CommitNumber(1)),
                difference: d2,
            }],
        })
        .expect("commit 2");

        // Commit 3 : commit où seul r2 change (fiche de r2)
        m.validate_commit(NewCommit {
            author: "charlie".to_owned(),
            message: "c3 r2 seul".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![DeviceChange::Record {
                device: id_r2.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("commit 3");

        // Lecture de r1 à la version 3 où seul r2 a changé : rend toujours la version de r1 à c2
        let l3 = m
            .read_version(&id_r1, CommitNumber(3), &ctx)
            .expect("lire v3")
            .expect("arbre");
        assert_eq!(l3, a2);

        // Commit 4 : commit de fiche seule sur r1 (balise 3 dans versions)
        m.validate_commit(NewCommit {
            author: "david".to_owned(),
            message: "c4 r1 fiche seule".to_owned(),
            timestamp: Timestamp(400),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1-maj".to_vec()),
            }],
        })
        .expect("commit 4");

        // Lecture de r1 à la version 4 après une fiche seule (balise 3) : config inchangée
        let l4 = m
            .read_version(&id_r1, CommitNumber(4), &ctx)
            .expect("lire v4")
            .expect("arbre");
        assert_eq!(l4, a2);

        // Commit 5 : nouvelle modification de config de r1
        let mut a3 = a2.clone();
        a3.define_text(
            &DataPath::parse("/t-unit-histo:systeme/description").expect("ch"),
            "routeur principal",
        )
        .expect("set");
        let d3 = diff(&a2, &a3).expect("diff");

        m.validate_commit(NewCommit {
            author: "eve".to_owned(),
            message: "c5 r1 config v3".to_owned(),
            timestamp: Timestamp(500),
            changes: vec![DeviceChange::Config {
                device: id_r1.clone(),
                base: Some(CommitNumber(2)),
                difference: d3,
            }],
        })
        .expect("commit 5");

        // Vérification de toutes les versions précédentes et courante
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(5), &ctx)
                .expect("v5")
                .expect("arbre"),
            a3
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(4), &ctx)
                .expect("v4")
                .expect("arbre"),
            a2
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(3), &ctx)
                .expect("v3")
                .expect("arbre"),
            a2
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(2), &ctx)
                .expect("v2")
                .expect("arbre"),
            a2
        );
        assert_eq!(
            m.read_version(&id_r1, CommitNumber(1), &ctx)
                .expect("v1")
                .expect("arbre"),
            a1
        );

        // Commit 6 : retrait de r1
        m.validate_commit(NewCommit {
            author: "frank".to_owned(),
            message: "c6 retrait r1".to_owned(),
            timestamp: Timestamp(600),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: None,
            }],
        })
        .expect("commit 6");

        assert_eq!(
            m.read_version(&id_r1, CommitNumber(6), &ctx).expect("v6"),
            None
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_message_empty_and_message_long_64kib() {
        let m = Store::in_memory().expect("magasin");
        let id = DeviceId::new("r1").expect("id");

        // Message vide
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "".to_owned(),
            timestamp: Timestamp(1000),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"fiche".to_vec()),
            }],
        })
        .expect("commit msg vide");

        let j = m.log(&LogFilter::default()).expect("journal");
        assert_eq!(j.len(), 1);
        assert_eq!(j[0].message, "");

        let ctx = test_ctx();
        let dc_empty = m
            .detail_commit(CommitNumber(1), &ctx)
            .expect("dc")
            .expect("some");
        assert_eq!(dc_empty.summary.message, "");

        // Message long de 64 Kio avec caractères accentués UTF-8
        let pattern = "Événement Réseau #12345 € — Mise à jour de sécurité et routage.\n";
        let repeat = (65536 / pattern.len()) + 1;
        let mut msg_long = pattern.repeat(repeat);
        msg_long.truncate(65536);
        assert_eq!(msg_long.len(), 65536);

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: msg_long.clone(),
            timestamp: Timestamp(2000),
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"fiche2".to_vec()),
            }],
        })
        .expect("commit msg long");

        let j2 = m
            .log(&LogFilter {
                limit: Some(1),
                ..LogFilter::default()
            })
            .expect("journal");
        assert_eq!(j2.len(), 1);
        assert_eq!(j2[0].message, msg_long);
        assert_eq!(j2[0].message.len(), 65536);

        let dc_long = m
            .detail_commit(CommitNumber(2), &ctx)
            .expect("dc long")
            .expect("some");
        assert_eq!(dc_long.summary.message, msg_long);
        assert_eq!(dc_long.summary.message.len(), 65536);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_two_commits_same_second_order_by_number() {
        let m = Store::in_memory().expect("magasin");
        let id = DeviceId::new("r1").expect("id");

        // Deux commits horodatés exactement au même instant (même seconde et milliseconde)
        let ts = Timestamp(1_700_000_000_000);
        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "commit 1 même heure".to_owned(),
            timestamp: ts,
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("commit 1");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "commit 2 même heure".to_owned(),
            timestamp: ts,
            changes: vec![DeviceChange::Record {
                device: id.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("commit 2");

        let j = m.log(&LogFilter::default()).expect("journal");
        assert_eq!(j.len(), 2);
        // Le plus récent d'abord (commit 2 puis commit 1)
        assert_eq!(j[0].number_value, CommitNumber(2));
        assert_eq!(j[1].number_value, CommitNumber(1));
        assert_eq!(j[0].timestamp, ts);
        assert_eq!(j[1].timestamp, ts);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_filter_log_from_and_limit_zero_and_commit_detail() {
        let m = Store::in_memory().expect("magasin");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_unknown = DeviceId::new("inconnu").expect("id");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "msg 1".to_owned(),
            timestamp: Timestamp(10),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "msg 2".to_owned(),
            timestamp: Timestamp(20),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("c2");

        // Limite 0 rend vide
        let j_empty = m
            .log(&LogFilter {
                limit: Some(0),
                ..LogFilter::default()
            })
            .expect("j");
        assert!(j_empty.is_empty());

        // Équipement inconnu rend vide
        let j_incomplete = m
            .log(&LogFilter {
                device: Some(id_unknown),
                ..LogFilter::default()
            })
            .expect("j");
        assert!(j_incomplete.is_empty());

        // Filtre depuis borne commit 2
        let j_since2 = m
            .log(&LogFilter {
                since: Some(CommitNumber(2)),
                ..LogFilter::default()
            })
            .expect("j");
        assert_eq!(j_since2.len(), 1);
        assert_eq!(j_since2[0].number_value, CommitNumber(2));

        // Filtre depuis au-delà du dernier commit rend vide
        let j_since_far = m
            .log(&LogFilter {
                since: Some(CommitNumber(999)),
                ..LogFilter::default()
            })
            .expect("j");
        assert!(j_since_far.is_empty());

        // detail_commit aux bornes (0, inconnu, connu)
        let ctx = test_ctx();
        assert_eq!(m.detail_commit(CommitNumber(0), &ctx).expect("dc 0"), None);
        assert_eq!(
            m.detail_commit(CommitNumber(42), &ctx).expect("dc inconnu"),
            None
        );
        let d1 = m
            .detail_commit(CommitNumber(1), &ctx)
            .expect("dc 1")
            .expect("some");
        assert_eq!(d1.summary.number_value, CommitNumber(1));
        assert_eq!(d1.summary.author, "alice");
        assert_eq!(d1.summary.message, "msg 1");
        assert_eq!(d1.summary.devices, vec![id_r1]);

        // lire_version avec numero 0
        assert!(matches!(
            m.read_version(&DeviceId::new("r1").unwrap(), CommitNumber(0), &ctx),
            Err(StorageError::UnknownCommit { number_value }) if number_value == CommitNumber(0)
        ));
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_replay_different_schemas_multi_device() {
        let ctx1 = test_ctx();
        let ctx2 = test_ctx_2();
        let m = Store::in_memory().expect("magasin");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_r2 = DeviceId::new("r2").expect("id");

        // Commit 1 : r1 initialisé avec le schéma 1
        let mut a1_r1 = DataTree::new(Arc::clone(&ctx1));
        a1_r1
            .define_text(
                &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("ch"),
                "r1-c1",
            )
            .expect("set");
        let d1 = diff(&DataTree::new(Arc::clone(&ctx1)), &a1_r1).expect("diff");

        m.validate_commit(NewCommit {
            author: "alice".to_owned(),
            message: "c1 r1".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: id_r1.clone(),
                    record: Some(b"f1".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r1.clone(),
                    base: None,
                    difference: d1,
                },
            ],
        })
        .expect("commit 1");

        // Commit 2 : modification de r1 (schéma 1) ET modification de r2 (schéma 2)
        let mut a2_r1 = a1_r1.clone();
        a2_r1
            .define_text(
                &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("ch"),
                "r1-c2",
            )
            .expect("set");
        let d2_r1 = diff(&a1_r1, &a2_r1).expect("diff");

        let mut a1_r2 = DataTree::new(Arc::clone(&ctx2));
        a1_r2
            .define_text(
                &DataPath::parse("/t-unit-histo-2:peripherique/adresse-ip").expect("ch"),
                "192.168.1.1",
            )
            .expect("set");
        let d2_r2 = diff(&DataTree::new(Arc::clone(&ctx2)), &a1_r2).expect("diff");

        m.validate_commit(NewCommit {
            author: "bob".to_owned(),
            message: "c2 r1 et r2 avec schémas différents".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![
                DeviceChange::Config {
                    device: id_r1.clone(),
                    base: Some(CommitNumber(1)),
                    difference: d2_r1,
                },
                DeviceChange::Record {
                    device: id_r2.clone(),
                    record: Some(b"f2".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r2.clone(),
                    base: None,
                    difference: d2_r2,
                },
            ],
        })
        .expect("commit 2");

        // Commit 3 : modification suivante de r1 (schéma 1)
        let mut a3_r1 = a2_r1.clone();
        a3_r1
            .define_text(
                &DataPath::parse("/t-unit-histo:systeme/description").expect("ch"),
                "desc-r1-c3",
            )
            .expect("set");
        let d3_r1 = diff(&a2_r1, &a3_r1).expect("diff");

        m.validate_commit(NewCommit {
            author: "charlie".to_owned(),
            message: "c3 r1".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![DeviceChange::Config {
                device: id_r1.clone(),
                base: Some(CommitNumber(2)),
                difference: d3_r1,
            }],
        })
        .expect("commit 3");

        // Relecture de r1 à la version 3 avec UNIQUEMENT le schéma 1 (ctx1).
        // L'ancien code échouait ici avec ErreurStockage::SchemaIncompatible car le commit 2
        // contenait r2 qui nécessitait ctx2. Le nouveau code décode uniquement les changements de r1.
        let reread = m
            .read_version(&id_r1, CommitNumber(3), &ctx1)
            .expect("relecture sans SchemaIncompatible")
            .expect("arbre présent");
        assert_eq!(reread, a3_r1);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_log_filter_device_with_limit() {
        let m = Store::in_memory().expect("magasin");
        let id_r1 = DeviceId::new("r1").expect("id");
        let id_r2 = DeviceId::new("r2").expect("id");

        // Commit 1 : r1
        m.validate_commit(NewCommit {
            author: "a".to_owned(),
            message: "c1".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1".to_vec()),
            }],
        })
        .expect("c1");

        // Commit 2 : r2
        m.validate_commit(NewCommit {
            author: "b".to_owned(),
            message: "c2".to_owned(),
            timestamp: Timestamp(2),
            changes: vec![DeviceChange::Record {
                device: id_r2.clone(),
                record: Some(b"f2".to_vec()),
            }],
        })
        .expect("c2");

        // Commit 3 : r1
        m.validate_commit(NewCommit {
            author: "c".to_owned(),
            message: "c3".to_owned(),
            timestamp: Timestamp(3),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1-2".to_vec()),
            }],
        })
        .expect("c3");

        // Commit 4 : r1
        m.validate_commit(NewCommit {
            author: "d".to_owned(),
            message: "c4".to_owned(),
            timestamp: Timestamp(4),
            changes: vec![DeviceChange::Record {
                device: id_r1.clone(),
                record: Some(b"f1-3".to_vec()),
            }],
        })
        .expect("c4");

        // Commit 5 : r2
        m.validate_commit(NewCommit {
            author: "e".to_owned(),
            message: "c5".to_owned(),
            timestamp: Timestamp(5),
            changes: vec![DeviceChange::Record {
                device: id_r2.clone(),
                record: Some(b"f2-2".to_vec()),
            }],
        })
        .expect("c5");

        // Journal de r1 avec limite 2 : doit rendre les commits 4 puis 3
        let j_r1 = m
            .log(&LogFilter {
                device: Some(id_r1.clone()),
                limit: Some(2),
                ..Default::default()
            })
            .expect("journal r1");
        assert_eq!(j_r1.len(), 2);
        assert_eq!(j_r1[0].number_value, CommitNumber(4));
        assert_eq!(j_r1[1].number_value, CommitNumber(3));

        // Journal de r1 depuis 3 avec limite 1 : doit rendre le commit 4
        let j_r1_since = m
            .log(&LogFilter {
                device: Some(id_r1),
                since: Some(CommitNumber(3)),
                limit: Some(1),
            })
            .expect("journal r1 depuis");
        assert_eq!(j_r1_since.len(), 1);
        assert_eq!(j_r1_since[0].number_value, CommitNumber(4));
    }

    // exigence: BRIEF-SIG-3, NSO-TXN-ROLLBACK-01
    #[test]
    fn test_corruptions_versions_and_log() {
        let temp_dir = std::env::temp_dir();
        let unique_name = format!("nos_store_corrupt_{}", std::process::id());
        let path = temp_dir.join(unique_name);
        let _ = std::fs::remove_file(&path);

        let ctx = test_ctx();
        let id_r1 = DeviceId::new("r1").expect("id");

        {
            let m = Store::open(&path, StoreOptions::default()).expect("creer");
            let mut a1 = DataTree::new(Arc::clone(&ctx));
            a1.define_text(
                &DataPath::parse("/t-unit-histo:systeme/nom-hote").expect("ch"),
                "r1-init",
            )
            .expect("set");
            let d1 = diff(&DataTree::new(Arc::clone(&ctx)), &a1).expect("diff");

            m.validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "c1".to_owned(),
                timestamp: Timestamp(100),
                changes: vec![
                    DeviceChange::Record {
                        device: id_r1.clone(),
                        record: Some(b"f1".to_vec()),
                    },
                    DeviceChange::Config {
                        device: id_r1.clone(),
                        base: None,
                        difference: d1,
                    },
                ],
            })
            .expect("c1");
        }

        // Test A : Valeur vide dans versions -> Corrompu
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                tv.insert(("r1", 2), &[][..]).expect("insert empty");
                let mut tm = write_tx
                    .open_table(crate::engine::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &2u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("ouvrir");
            let err = m
                .read_version(&id_r1, CommitNumber(2), &ctx)
                .expect_err("erreur attendue sur version vide");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref reason, .. }
                if table == "versions" && reason.contains("vide"))
            );
        }

        // Test B : Balise inconnue 4 dans versions -> Corrompu
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                tv.insert(("r1", 2), &[4u8, 0, 0][..])
                    .expect("insert balise 4");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("ouvrir");
            let err = m
                .read_version(&id_r1, CommitNumber(2), &ctx)
                .expect_err("erreur attendue sur balise inconnue");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref reason, .. }
                if table == "versions" && reason.contains("balise inconnue 4"))
            );
        }

        // Test C : Ligne versions sans entrée de journal -> Corrompu
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                // On insère une ligne pointant vers commit 99 (absent du journal)
                tv.insert(("r1", 99), &[0u8][..])
                    .expect("insert version vers 99");
                let mut tm = write_tx
                    .open_table(crate::engine::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &99u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("ouvrir");
            let err = m
                .log(&LogFilter {
                    device: Some(id_r1.clone()),
                    ..Default::default()
                })
                .expect_err("erreur attendue sur entrée journal manquante");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref key, .. }
                if table == "journal" && key == "99")
            );
        }

        // Test D : Index décodé incohérent dans detail_commit
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tj = write_tx.open_table(LOG_TABLE).expect("open journal");
                // On récupère le commit 1 qui a l'index 1
                let bytes_c1 = tj.get(1).expect("get").expect("exists").value().to_vec();
                // On l'insère sous la clé 2
                tj.insert(2, bytes_c1.as_slice())
                    .expect("insert c1 at key 2");
                let mut tm = write_tx
                    .open_table(crate::engine::TABLE_META)
                    .expect("meta");
                tm.insert("dernier_index", &2u64.to_le_bytes()[..])
                    .expect("meta");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("ouvrir");
            let err = m
                .detail_commit(CommitNumber(2), &ctx)
                .expect_err("erreur attendue sur index incohérent");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref key, ref reason }
                if table == "journal" && key == "2" && reason.contains("incohérent"))
            );
        }

        // Test E : Index décodé incohérent dans le rejeu de lire_version
        {
            let raw_db = redb::Database::open(&path).expect("open raw");
            let write_tx = raw_db.begin_write().expect("tx");
            {
                let mut tv = write_tx.open_table(TABLE_VERSIONS).expect("open versions");
                // On met une balise delta (0) pour commit 2 sur r1
                tv.insert(("r1", 2), &[0u8][..])
                    .expect("insert version delta 2");
            }
            write_tx.commit().expect("commit");
        }
        {
            let m = Store::open(&path, StoreOptions::default()).expect("ouvrir");
            let err = m
                .read_version(&id_r1, CommitNumber(2), &ctx)
                .expect_err("erreur attendue sur rejeu avec index incohérent");
            assert!(
                matches!(err, StorageError::Corrupted { ref table, ref key, ref reason }
                if table == "journal" && key == "2" && reason.contains("incohérent"))
            );
        }

        let _ = std::fs::remove_file(&path);
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn test_measure_read_version_50000_lines() {
        let ctx = test_ctx_perf();
        let m = Store::in_memory().expect("magasin");
        let id_r2500 = DeviceId::new("r-2500").expect("id");
        let id_r12500 = DeviceId::new("r-12500").expect("id");

        // 1. Configuration de référence de 2 500 interfaces (15 001 nœuds au total)
        // Permet de vérifier rigoureusement l'assertion « < 100 ms » de la spécification
        let mut a_2500 = DataTree::new(Arc::clone(&ctx));
        for i in 0..2_500 {
            let name = format!("eth{i}");
            let base = format!("/t-unit-perf:reseau/interface[nom='{name}']");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/description")).expect("ch"),
                    &format!("Lien gigabit numéro {i}"),
                )
                .expect("set desc");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/adresse-ip")).expect("ch"),
                    "10.0.0.1",
                )
                .expect("set ip");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/mtu")).expect("ch"),
                    "1500",
                )
                .expect("set mtu");
            a_2500
                .define_text(
                    &DataPath::parse(&format!("{base}/statut")).expect("ch"),
                    "actif",
                )
                .expect("set statut");
        }
        println!("TAILLE_ARBRE_R2500 = {}", a_2500.size());

        let end_2500 = diff(&DataTree::new(Arc::clone(&ctx)), &a_2500).expect("diff");
        m.validate_commit(NewCommit {
            author: "admin".to_owned(),
            message: "commit 2500 interfaces".to_owned(),
            timestamp: Timestamp(100),
            changes: vec![
                DeviceChange::Record {
                    device: id_r2500.clone(),
                    record: Some(b"fiche r2500".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r2500.clone(),
                    base: None,
                    difference: end_2500,
                },
            ],
        })
        .expect("commit 1 r2500");

        // Mesure sur r-2500 (15 001 nœuds) : assertion active hors debug < 100 ms
        let start_2500 = std::time::Instant::now();
        let reread_2500 = m
            .read_version(&id_r2500, CommitNumber(1), &ctx)
            .expect("lire 1")
            .expect("some arbre");
        let duration_2500 = start_2500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PUR_2500_INTERFACES_15K_NOEUDS = {:?}",
            duration_2500
        );
        assert_eq!(reread_2500, a_2500);

        if !cfg!(debug_assertions) {
            assert!(
                duration_2500 < std::time::Duration::from_millis(100),
                "relecture 2 500 interfaces (15 001 nœuds) > 100 ms: {duration_2500:?}"
            );
        }

        // 2. Configuration à grande échelle de 12 500 interfaces
        // (12 500 × 4 feuilles définies = 50 000 feuilles de configuration réseau, 75 001 nœuds au total)
        let mut a_12500 = DataTree::new(Arc::clone(&ctx));
        for i in 0..12_500 {
            let name = format!("eth{i}");
            let base = format!("/t-unit-perf:reseau/interface[nom='{name}']");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/description")).expect("ch"),
                    &format!("Lien gigabit numéro {i}"),
                )
                .expect("set desc");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/adresse-ip")).expect("ch"),
                    "10.0.0.1",
                )
                .expect("set ip");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/mtu")).expect("ch"),
                    "1500",
                )
                .expect("set mtu");
            a_12500
                .define_text(
                    &DataPath::parse(&format!("{base}/statut")).expect("ch"),
                    "actif",
                )
                .expect("set statut");
        }
        println!("TAILLE_ARBRE_R12500_A1 = {}", a_12500.size());

        let d1_12500 = diff(&DataTree::new(Arc::clone(&ctx)), &a_12500).expect("diff");
        m.validate_commit(NewCommit {
            author: "admin".to_owned(),
            message: "commit 12500 interfaces / 50000 feuilles".to_owned(),
            timestamp: Timestamp(200),
            changes: vec![
                DeviceChange::Record {
                    device: id_r12500.clone(),
                    record: Some(b"fiche grand routeur r12500".to_vec()),
                },
                DeviceChange::Config {
                    device: id_r12500.clone(),
                    base: None,
                    difference: d1_12500,
                },
            ],
        })
        .expect("commit 2 r12500");

        // Modification incrémentale de 10 interfaces sur r-12500
        let mut a_12500_v2 = a_12500.clone();
        for i in 0..10 {
            let name = format!("eth{i}");
            a_12500_v2
                .define_text(
                    &DataPath::parse(&format!(
                        "/t-unit-perf:reseau/interface[nom='{name}']/statut"
                    ))
                    .expect("ch"),
                    "maintenance",
                )
                .expect("set statut mod");
        }
        let d2_12500 = diff(&a_12500, &a_12500_v2).expect("diff");
        m.validate_commit(NewCommit {
            author: "admin".to_owned(),
            message: "commit modif delta r12500".to_owned(),
            timestamp: Timestamp(300),
            changes: vec![DeviceChange::Config {
                device: id_r12500.clone(),
                base: Some(CommitNumber(2)),
                difference: d2_12500,
            }],
        })
        .expect("commit 3 r12500");

        // Mesure instantané pur sur r-12500 (commit 2, 75 001 nœuds)
        let debut1_12500 = std::time::Instant::now();
        let relu1_12500 = m
            .read_version(&id_r12500, CommitNumber(2), &ctx)
            .expect("lire_version 2")
            .expect("some arbre");
        let duree1_12500 = debut1_12500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PUR_12500_INTERFACES_75K_NOEUDS = {:?}",
            duree1_12500
        );
        assert_eq!(relu1_12500, a_12500);

        // Mesure instantané + delta sur r-12500 (commit 3)
        let debut2_12500 = std::time::Instant::now();
        let relu2_12500 = m
            .read_version(&id_r12500, CommitNumber(3), &ctx)
            .expect("lire_version 3")
            .expect("some arbre");
        let duree2_12500 = debut2_12500.elapsed();
        println!(
            "MESURE_REELLE_INSTANTANE_PLUS_DELTA_12500_INTERFACES_75K_NOEUDS = {:?}",
            duree2_12500
        );
        assert_eq!(relu2_12500, a_12500_v2);

        // Exigence de la spec WP117 (partie LIBRE) : 50 000 lignes relues en moins de 100 ms.
        // Mesuré à environ 390 ms (reconstruction de l arbre dans nos-data) : ce contrôle reste
        // rouge en profil release tant que WP034 (performance du décodage) n est pas fait.
        if !cfg!(debug_assertions) {
            assert!(
                duree1_12500 < std::time::Duration::from_millis(100),
                "relecture instantané pur 12 500 interfaces > 100 ms: {duree1_12500:?}"
            );
            assert!(
                duree2_12500 < std::time::Duration::from_millis(100),
                "relecture avec delta 12 500 interfaces > 100 ms: {duree2_12500:?}"
            );
        }
    }

    #[test]
    fn reading_integers_of_history_sequence_is_bounded() {
        let mut position = 0;
        assert_eq!(read_u32_body(&[7, 0, 0, 0], &mut position), Some(7));
        assert_eq!(position, 4);
        assert_eq!(read_u32_body(&[1], &mut position), None);
    }

    #[test]
    fn detail_and_log_read_commit_with_annex() {
        let store = Store::in_memory().expect("magasin");
        let number_value = store
            .validate_commit(NewCommit {
                author: "alice".to_owned(),
                message: "annexe".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![DeviceChange::Annex {
                    key: "service/a".to_owned(),
                    bytes: Some(vec![4]),
                }],
            })
            .expect("commit annexe");
        let schemas = test_ctx();
        let detail = store
            .detail_commit(number_value, &schemas)
            .expect("détail")
            .expect("commit présent");
        assert!(detail.changes.is_empty());
        assert_eq!(
            store
                .log(&LogFilter::default())
                .expect("journal")
                .len(),
            1
        );
    }
}
