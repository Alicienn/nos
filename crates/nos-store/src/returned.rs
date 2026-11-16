//! Retour en arrière : **préparation** d'un retour vers une version passée (J2, contrat WP202, corps
//! de WP213).
//!
//! Ce module ne fait que **lire**. Il calcule, pour chaque équipement, ce qu'il faudrait changer
//! pour retrouver la config d'une version passée, et vérifie plus tard que rien d'important n'a
//! bougé entre-temps. Il n'existe **aucune fonction qui écrit un retour dans le magasin** : le
//! magasin ne reçoit que ce que l'équipement a accepté, donc le retour est une transaction de M4
//! (`ModificationTarget::Wanted(target)`), qui écrit un **nouveau** commit (message
//! [`return_message`]). L'historique n'est jamais réécrit.
//!
//! **Ne jamais envoyer `DeviceRollback::target` tel quel** : elle n'est valable que si la config de
//! l'équipement n'a pas changé depuis la préparation. Si une écriture a eu lieu ailleurs, l'envoyer
//! effacerait cette écriture. M4 envoie la cible rendue par [`PrepareReturn::verify_freshness`]
//! ([`ReturnTarget`]), calculée sur la config **trouvée** au moment du contrôle.
//!
//! Un équipement qui n'avait pas de config à la version visée, ou qui n'en a plus aujourd'hui, est
//! **ignoré et listé** (jamais effacé). Voir la proposition `WP202-contrat-j2-store.md`, §4.
//!
//! ```no_run
//! use nos_store::engine::{Store, CommitNumber};
//! use nos_store::returned::ReturnScope;
//! # fn exemple(store: &Store, schemas: &dyn nos_store::format::SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
//! let preparation = store.prepare_return(CommitNumber(3), &ReturnScope::All, schemas)?;
//! for r in &preparation.devices {
//!     println!("{} : {} changements", r.device, r.difference.changes().len());
//! }
//! let targets = preparation.verify_freshness(store, schemas)?;
//! for c in &targets {
//!     println!("{} : base {}", c.device, c.base);
//! }
//! # Ok(()) }
//! ```

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::{Difference, apply, diff};

use crate::fingerprints::{BranchFingerprint, fingerprint_tree};
use crate::errors::StorageError;
use crate::format::SchemasProvider;
use crate::history_log::LogFilter;
use crate::engine::{DeviceId, Snapshot, Store, CommitNumber};

/// Les équipements concernés par un retour.
///
/// ```
/// use nos_store::engine::DeviceId;
/// use nos_store::returned::ReturnScope;
/// # fn exemple() -> Result<(), nos_store::errors::StorageError> {
/// let _tout = ReturnScope::All;
/// let _deux = ReturnScope::Devices(vec![DeviceId::new("r1")?, DeviceId::new("r2")?]);
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnScope {
    /// Tous les équipements que le magasin connaît (avec une fiche, ou avec une config à la version
    /// visée). Aucun n'est une erreur : ceux qui ne peuvent pas revenir sont listés dans
    /// `PrepareReturn::ignored_fields`.
    All,
    /// Seulement ces équipements (doublons permis, comptés une fois). Liste vide : préparation vide,
    /// sans erreur. Un équipement de la liste qui ne peut pas revenir à la version visée donne
    /// [`StorageError::RollbackImpossible`].
    Devices(Vec<DeviceId>),
}

/// Pourquoi un équipement n'est pas ramené à la version visée.
///
/// ```
/// use nos_store::returned::IgnoreReason;
/// assert_ne!(IgnoreReason::WithoutTargetConfig, IgnoreReason::RemovedFrom);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgnoreReason {
    /// L'équipement n'avait pas de config à la version visée (ajouté après, ou jamais configuré) :
    /// sa config d'aujourd'hui n'est **pas** effacée.
    WithoutTargetConfig,
    /// L'équipement avait une config à la version visée mais n'en a plus aujourd'hui (fiche retirée
    /// depuis, ou remis dans l'inventaire sans config) : on ne le ressuscite pas.
    RemovedFrom,
}

/// Un équipement écarté du retour, avec la raison.
///
/// ```no_run
/// # use nos_store::returned::IgnoredDevice;
/// # fn exemple(i: &IgnoredDevice) { println!("{} ignoré : {:?}", i.device, i.reason); }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IgnoredDevice {
    /// Équipement écarté.
    pub device: DeviceId,
    /// Pourquoi.
    pub reason: IgnoreReason,
}

/// Ce qu'il faut faire pour un équipement : de sa config actuelle vers celle de la version visée.
///
/// ```no_run
/// # use nos_store::returned::DeviceRollback;
/// # fn exemple(r: &DeviceRollback) {
/// println!("{} (version {}) : {} changements", r.device, r.current_version, r.difference.changes().len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct DeviceRollback {
    /// Équipement concerné.
    pub device: DeviceId,
    /// Version de sa config au moment de la préparation (à donner comme `base` au commit).
    pub current_version: CommitNumber,
    /// Config complète à la version visée. **Valable seulement si la version de la config de
    /// l'équipement n'a pas changé depuis la préparation ; ne jamais l'envoyer telle quelle à M4.**
    /// La cible à envoyer (`ModificationTarget::Wanted`) est celle de [`ReturnTarget`], rendue par
    /// [`PrepareReturn::verify_freshness`].
    pub target: DataTree,
    /// Différence **de l'actuelle vers la cible** : l'appliquer à la config actuelle donne `target`.
    /// Vide si la config n'a pas changé depuis la version visée.
    pub difference: Difference,
    /// Empreinte de la racine de la config actuelle à la préparation (pour affichage et contrôle
    /// rapide).
    pub fingerprint_current: BranchFingerprint,
}

/// Ce que M4 envoie à un équipement pour un retour : la config voulue et la version sur laquelle
/// elle est calculée. Rendu par [`PrepareReturn::verify_freshness`].
///
/// `base` est la version **trouvée** de la config de l'équipement au moment du contrôle (c'est la
/// version attendue par la transaction). `target` est la config trouvée sur laquelle la différence du
/// retour a été appliquée : les écritures faites sur d'autres branches depuis la préparation y
/// sont **conservées**. Si la version n'a pas bougé, `target` est celle de la préparation.
///
/// ```no_run
/// # use nos_store::returned::ReturnTarget;
/// # fn exemple(c: &ReturnTarget) { println!("{} sur la base {} ({} nœuds)", c.device, c.base, c.target.size()); }
/// ```
#[derive(Debug, Clone)]
pub struct ReturnTarget {
    /// Équipement concerné.
    pub device: DeviceId,
    /// Version de la config sur laquelle `target` est calculée.
    pub base: CommitNumber,
    /// Config voulue : `apply(config trouvée à base, difference du returned)`.
    pub target: DataTree,
}

/// Résultat de [`Store::prepare_return`] : rien n'a été écrit.
///
/// ```no_run
/// # use nos_store::returned::PrepareReturn;
/// # fn exemple(p: &PrepareReturn) {
/// println!("retour vers {} : {} équipements, {} ignorés", p.commit_target, p.devices.len(), p.ignored_fields.len());
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct PrepareReturn {
    /// Version visée.
    pub commit_target: CommitNumber,
    /// Équipements ramenés, **triés par identifiant**.
    pub devices: Vec<DeviceRollback>,
    /// Équipements écartés, **triés par identifiant**.
    pub ignored_fields: Vec<IgnoredDevice>,
}

impl PrepareReturn {
    /// `true` si rien n'est à appliquer : aucun équipement, ou toutes les différences vides (retour
    /// vers la version actuelle). Les ignorés ne comptent pas.
    ///
    /// ```no_run
    /// # use nos_store::returned::PrepareReturn;
    /// # fn exemple(p: &PrepareReturn) { if p.is_empty() { println!("rien à faire"); } }
    /// ```
    pub fn is_empty(&self) -> bool {
        self.devices.iter().all(|e| e.difference.is_empty())
    }

    /// Vérifie que le retour est encore applicable, **sans rien écrire**, et rend, pour chaque
    /// équipement de `devices` (même ordre), la cible à envoyer ([`ReturnTarget`]).
    ///
    /// M4 appelle cette fonction **sous les verrous de l'équipement, juste avant le commit** : un
    /// contrôle fait plus tôt pourrait être périmé. `target` = `appliquer(config trouvée,
    /// difference)` ; si current version n'a step bougé, c'est `RetourEquipement::cible`.
    ///
    /// Pour chaque équipement de `devices` (ordre trié), le premier en conflit arrête le
    /// contrôle. Règle : si la version de la config n'a pas changé depuis `current_version`, c'est
    /// bon. Sinon, pour chaque chemin de `difference.touched_paths()`, on compare l'empreinte de la
    /// branche à `current_version` et maintenant : le retour reste applicable **si et seulement si**
    /// toutes sont égales (une écriture sur une autre branche, ou sur un autre équipement, ne gêne
    /// pas ; la différence s'applique alors avec `base` = la version trouvée).
    ///
    /// `schemas` fournit le schéma de chaque équipement (celui de sa config actuelle).
    ///
    /// # Erreurs, dans cet ordre de contrôle (équipement par équipement)
    ///
    /// 1. [`StorageError::RollbackImpossible`] si l'équipement n'a plus de config (retiré depuis la
    ///    préparation) ;
    /// 2. [`StorageError::VersionConflict`] si une branche touchée a changé (`branches` : celles
    ///    qui ont changé, triées) ;
    /// 3. [`StorageError::SchemaAbsent`], [`StorageError::SchemaIncompatible`],
    ///    [`StorageError::Corrupted`], [`StorageError::Data`] (dont l'application de la
    ///    différence sur la config trouvée), [`StorageError::Engine`].
    ///
    /// Limite : le contrôle garantit le contenu des branches touchées, pas la position dans une
    /// liste `ordered-by user` ; si ces positions ont changé, l'application échoue ensuite en
    /// `Data(Conflict)` (aucune écriture).
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::Store;
    /// # use nos_store::returned::PrepareReturn;
    /// # fn exemple(p: &PrepareReturn, store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let targets = p.verify_freshness(store, schemas)?;
    /// # let _ = targets;
    /// # Ok(()) }
    /// ```
    pub fn verify_freshness(
        &self,
        store: &Store,
        schemas: &dyn SchemasProvider,
    ) -> Result<Vec<ReturnTarget>, StorageError> {
        let view = store.reading()?;
        let mut targets = Vec::with_capacity(self.devices.len());
        for returned in &self.devices {
            let fingerprint_schema = returned.target.fingerprint_schema();
            let schema = schemas
                .schema(fingerprint_schema)
                .ok_or(StorageError::SchemaAbsent {
                    fingerprint: fingerprint_schema,
                })?;
            let present = view.read_config(&returned.device, &schema)?;
            let Some(config) = present else {
                return Err(StorageError::RollbackImpossible {
                    device: returned.device.clone(),
                    reason: "la configuration a été retirée depuis la préparation".to_owned(),
                });
            };

            let mut branches = Vec::new();
            if config.version != returned.current_version {
                for path in returned.difference.touched_paths() {
                    let prior = view.fingerprint_branch(
                        &returned.device,
                        returned.current_version,
                        &path,
                        &schema,
                    )?;
                    let after = fingerprint_tree(&config.tree, &path);
                    if prior != after {
                        branches.push(path);
                    }
                }
            }
            if !branches.is_empty() {
                return Err(StorageError::VersionConflict {
                    device: returned.device.clone(),
                    expected_value: returned.current_version,
                    found_entry: config.version,
                    branches,
                });
            }

            let target = if config.version == returned.current_version {
                returned.target.clone()
            } else {
                let mut target = config.tree;
                apply(&mut target, &returned.difference).map_err(StorageError::Data)?;
                target
            };
            targets.push(ReturnTarget {
                device: returned.device.clone(),
                base: config.version,
                target,
            });
        }
        Ok(targets)
    }
}

/// Texte standard du message du commit d'un retour : `returned to current version <n>`.
///
/// ```no_run
/// use nos_store::engine::CommitNumber;
/// use nos_store::returned::return_message;
/// assert_eq!(return_message(CommitNumber(1)), "retour vers la version 1");
/// ```
pub fn return_message(target: CommitNumber) -> String {
    format!("retour vers la version {target}")
}

impl Snapshot<'_> {
    /// Prépare le retour des équipements de `scope` vers la version `target`, sur l'état figé.
    /// Lecture seule.
    ///
    /// Pour chaque équipement (triés par identifiant), selon qu'il a une config **à la version
    /// visée** et **aujourd'hui** :
    ///
    /// | À la cible | Aujourd'hui | Portée `All` | Équipement nommé |
    /// |---|---|---|---|
    /// | oui | oui | `devices` (différence actuelle vers cible) | pareil |
    /// | non | oui | `ignored_fields` : `WithoutTargetConfig` | `RollbackImpossible` |
    /// | oui | non | `ignored_fields` : `RemovedFrom` | `RollbackImpossible` |
    /// | non | non | absent du résultat | `RollbackImpossible` |
    ///
    /// Le schéma de chaque équipement est celui de sa config actuelle (`schemas.schema(fingerprint)`) ;
    /// la config à la cible est lue avec ce schéma.
    ///
    /// # Erreurs, dans cet ordre de contrôle
    ///
    /// 1. [`StorageError::UnknownCommit`] si `target` est 0 ou plus grand que le dernier commit
    ///    (même si la portée est vide) ;
    /// 2. [`StorageError::RollbackImpossible`] pour le premier équipement nommé (ordre trié) qui ne
    ///    peut pas revenir (tableau ci-dessus) ;
    /// 3. [`StorageError::SchemaAbsent`] si `schemas` ne connaît pas le schéma d'une config
    ///    actuelle ; [`StorageError::SchemaIncompatible`] si la config à la cible a été écrite avec un
    ///    autre schéma que la config actuelle ;
    /// 4. [`StorageError::Corrupted`], [`StorageError::Data`], [`StorageError::Engine`].
    ///
    /// Toute erreur annule la préparation entière : jamais de résultat partiel.
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Snapshot, CommitNumber};
    /// # use nos_store::returned::ReturnScope;
    /// # fn exemple(view: &Snapshot<'_>, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let p = view.prepare_return(CommitNumber(1), &ReturnScope::All, schemas)?;
    /// # let _ = p;
    /// # Ok(()) }
    /// ```
    pub fn prepare_return(
        &self,
        target: CommitNumber,
        scope: &ReturnScope,
        schemas: &dyn SchemasProvider,
    ) -> Result<PrepareReturn, StorageError> {
        let last = self
            .last_commit()?
            .ok_or(StorageError::UnknownCommit { number_value: target })?;
        if target.0 == 0 || target > last {
            return Err(StorageError::UnknownCommit { number_value: target });
        }

        let named_entry = matches!(scope, ReturnScope::Devices(_));
        let mut known_entries = std::collections::BTreeSet::new();
        match scope {
            ReturnScope::All => {
                for summary in self.log(&LogFilter::default())? {
                    known_entries.extend(summary.devices);
                }
            }
            ReturnScope::Devices(devices) => known_entries.extend(devices.iter().cloned()),
        }

        // Première passe : appliquer seulement la table de décision aux empreintes d'index. Ainsi,
        // un équipement nommé impossible est signalé avant toute erreur de schéma/configuration.
        let mut candidates = Vec::with_capacity(known_entries.len());
        let mut ignored_fields = Vec::new();
        for device in known_entries {
            let fingerprint_target = self.fingerprint_schema_version(&device, target)?;
            let fingerprint_current = self.fingerprint_schema_version(&device, last)?;
            let Some(fingerprint_target) = fingerprint_target else {
                if named_entry {
                    return Err(StorageError::RollbackImpossible {
                        device,
                        reason: format!("aucune configuration à la version {target}"),
                    });
                }
                if fingerprint_current.is_some() {
                    ignored_fields.push(IgnoredDevice {
                        device,
                        reason: IgnoreReason::WithoutTargetConfig,
                    });
                }
                continue;
            };
            let Some(fingerprint_current) = fingerprint_current else {
                if named_entry {
                    return Err(StorageError::RollbackImpossible {
                        device,
                        reason: "la configuration a été retirée depuis la version cible".to_owned(),
                    });
                }
                ignored_fields.push(IgnoredDevice {
                    device,
                    reason: IgnoreReason::RemovedFrom,
                });
                continue;
            };
            candidates.push((device, fingerprint_target, fingerprint_current));
        }

        // Seconde passe : seuls les équipements réellement ramenés nécessitent le schéma et les
        // arbres. Les identifiants écartés en portée `All` ne provoquent aucun décodage de config.
        let mut results = Vec::with_capacity(candidates.len());
        for (device, fingerprint_target, fingerprint_current) in candidates {
            if fingerprint_target != fingerprint_current {
                return Err(StorageError::SchemaIncompatible {
                    device,
                    stored: fingerprint_current,
                    requested: fingerprint_target,
                });
            }
            let schema =
                schemas
                    .schema(fingerprint_current)
                    .ok_or(StorageError::SchemaAbsent {
                        fingerprint: fingerprint_current,
                    })?;
            let Some(present) = self.read_config(&device, &schema)? else {
                if matches!(scope, ReturnScope::Devices(_)) {
                    return Err(StorageError::RollbackImpossible {
                        device,
                        reason: "la configuration a été retirée depuis la version cible".to_owned(),
                    });
                }
                ignored_fields.push(IgnoredDevice {
                    device,
                    reason: IgnoreReason::RemovedFrom,
                });
                continue;
            };
            let tree_target = self
                .read_version(&device, target, &schema)?
                .ok_or_else(|| StorageError::Corrupted {
                    table: "versions".to_owned(),
                    key: format!("({}, {})", device, target),
                    reason: "empreinte de schéma présente mais configuration absente".to_owned(),
                })?;
            let difference =
                diff(&present.tree, &tree_target).map_err(StorageError::Data)?;
            let fingerprint_current = fingerprint_tree(&present.tree, &DataPath::root())
                .ok_or_else(|| StorageError::Corrupted {
                    table: "configs".to_owned(),
                    key: device.to_string(),
                    reason: "l'empreinte de la racine de la configuration est absente".to_owned(),
                })?;
            results.push(DeviceRollback {
                device,
                current_version: present.version,
                target: tree_target,
                difference,
                fingerprint_current,
            });
        }
        results.sort_by(|a, b| a.device.cmp(&b.device));
        ignored_fields.sort_by(|a, b| a.device.cmp(&b.device));
        Ok(PrepareReturn {
            commit_target: target,
            devices: results,
            ignored_fields,
        })
    }
}

impl Store {
    /// Comme [`Snapshot::prepare_return`], sur un instantané pris pour l'occasion (mêmes erreurs,
    /// même ordre de contrôle).
    ///
    /// ```no_run
    /// # use nos_store::format::SchemasProvider;
    /// # use nos_store::engine::{Store, CommitNumber};
    /// # use nos_store::returned::ReturnScope;
    /// # fn exemple(store: &Store, schemas: &dyn SchemasProvider) -> Result<(), nos_store::errors::StorageError> {
    /// let p = store.prepare_return(CommitNumber(1), &ReturnScope::All, schemas)?;
    /// # let _ = p;
    /// # Ok(()) }
    /// ```
    pub fn prepare_return(
        &self,
        target: CommitNumber,
        scope: &ReturnScope,
        schemas: &dyn SchemasProvider,
    ) -> Result<PrepareReturn, StorageError> {
        self.reading()?.prepare_return(target, scope, schemas)
    }
}

// Les types publics de J2 sont `Send + Sync` (contrôle à la compilation).
const _: fn() = || {
    fn sendable<T: Send + Sync>() {}
    sendable::<ReturnScope>();
    sendable::<IgnoreReason>();
    sendable::<IgnoredDevice>();
    sendable::<DeviceRollback>();
    sendable::<ReturnTarget>();
    sendable::<PrepareReturn>();
};

#[cfg(test)]
mod tests {
    use super::{PrepareReturn, return_message};
    use std::sync::Arc;

    use nos_data::tree::DataTree;
    use nos_data::diff::diff;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

    use crate::engine::{
        DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
    };

    fn context(revision: &str) -> Arc<YangContext> {
        let text = format!(
            "module retour-test {{ yang-version 1.1; namespace \"urn:nos:test:retour\"; prefix rt; revision {revision}; container config {{ leaf valeur {{ type string; }} }} }}"
        );
        Arc::new(
            ContextBuilder::new()
                .add_module_text(&text, FormatSource::Yang)
                .expect("ajouter le schéma")
                .compile()
                .expect("compiler le schéma"),
        )
    }

    #[test]
    fn preparation_without_device_is_empty() {
        let preparation = PrepareReturn {
            commit_target: CommitNumber(1),
            devices: Vec::new(),
            ignored_fields: Vec::new(),
        };

        assert!(preparation.is_empty());
    }

    #[test]
    fn return_message_includes_target_number() {
        assert_eq!(
            return_message(CommitNumber(42)),
            "retour vers la version 42"
        );
    }

    #[test]
    fn return_impossible_precedes_schema_errors() {
        let old = context("2026-01-01");
        let current = context("2026-02-01");
        let store = Store::in_memory().expect("magasin en mémoire");
        let r1 = DeviceId::new("r1").expect("identifiant r1");
        let tree_old = DataTree::new(Arc::clone(&old));
        let difference_old = diff(&tree_old, &tree_old).expect("différence ancienne");
        store
            .validate_commit(NewCommit {
                author: "test".to_owned(),
                message: "ajout r1 en ancien schéma".to_owned(),
                timestamp: Timestamp(1),
                changes: vec![
                    DeviceChange::Record {
                        device: r1.clone(),
                        record: Some(Vec::new()),
                    },
                    DeviceChange::Config {
                        device: r1.clone(),
                        base: None,
                        difference: difference_old,
                    },
                ],
            })
            .expect("premier commit");

        let tree_current = DataTree::new(Arc::clone(&current));
        let difference_current = diff(&tree_current, &tree_current).expect("différence actuelle");
        store
            .validate_commit(NewCommit {
                author: "test".to_owned(),
                message: "réécriture de r1 en nouveau schéma".to_owned(),
                timestamp: Timestamp(2),
                changes: vec![
                    DeviceChange::Record {
                        device: r1.clone(),
                        record: None,
                    },
                    DeviceChange::Record {
                        device: r1.clone(),
                        record: Some(Vec::new()),
                    },
                    DeviceChange::Config {
                        device: r1,
                        base: None,
                        difference: difference_current,
                    },
                ],
            })
            .expect("second commit");

        let error = store
            .prepare_return(
                CommitNumber(1),
                &super::ReturnScope::Devices(vec![
                    DeviceId::new("r1").expect("identifiant r1"),
                    DeviceId::new("r9").expect("identifiant r9"),
                ]),
                &current,
            )
            .expect_err("r9 est impossible à retourner");
        assert!(matches!(
            error,
            crate::errors::StorageError::RollbackImpossible { device, .. }
                if device == DeviceId::new("r9").expect("identifiant r9")
        ));
    }
}
