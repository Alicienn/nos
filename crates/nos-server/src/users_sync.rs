//! Bidirectional synchronization between [`nos_north::users::UserBase`] (`utilisateurs.json`)
//! and the Raft-replicated store annex [`USERS_ANNEX_KEY`] (`"aaa/users_v1"`).
//!
//! Only Argon2id PHC password hashes and canonical OpenSSH public keys are serialized; no plaintext
//! secret ever enters the annex or disk payload.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};

use nos_north::{
    errors::{ErrorLabel, ErrorType, NorthError},
    users::{ExternalReloadHook, LocalAuthenticator, UserBase},
};
use nos_store::{
    engine::{CommitNumber, DeviceChange, NewCommit, Store},
    errors::StorageError,
};

use crate::{assembly::now, cluster::ClusterNode};

/// Replicated store annex key holding the canonical JSON representation of [`UserBase`].
pub const USERS_ANNEX_KEY: &str = "aaa/users_v1";

/// Converts a store replication error on a user mutation into the canonical northbound error.
pub(crate) fn map_store_error(error: StorageError) -> NorthError {
    match error {
        StorageError::LeaderStep { known_leader } => {
            let leader = known_leader.unwrap_or_else(|| "unknown".to_owned());
            NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationFailed,
                path: None,
                message: format!("operation impossible, resource unavailable; leader : {leader}"),
                app_tag: Some("not-leader".to_owned()),
                info: vec![("leader".to_owned(), leader)],
            }
        }
        StorageError::QuorumLost => NorthError::Protocol {
            error_type: ErrorType::Application,
            label: ErrorLabel::OperationFailed,
            path: None,
            message: "operation impossible, cluster quorum unavailable".to_owned(),
            app_tag: Some("quorum-lost".to_owned()),
            info: Vec::new(),
        },
        other => NorthError::Storage(Box::new(other)),
    }
}

/// Synchronizes `utilisateurs.json` with the `"aaa/users_v1"` store annex at server startup.
///
/// When the annex already exists in `store`, its replicated content overwrites the local file and
/// becomes authoritative. Otherwise, the local file is opened as-is (and will be seeded into the
/// store annex by [`seed_users_annex_if_absent`] when the node is standalone or becomes leader).
pub fn sync_users_at_boot(store: &Store, users_path: &Path) -> Result<UserBase, NorthError> {
    let mut base = UserBase::open(users_path)?;
    if let Some(bytes) = store.read_annex(USERS_ANNEX_KEY).map_err(map_store_error)? {
        base.replace_from_bytes(&bytes)?;
    }
    Ok(base)
}

/// Seeds the `"aaa/users_v1"` annex from `users_path` when the annex does not exist yet and the
/// local user database is non-empty. Must only be called in standalone mode or by an active leader.
pub async fn seed_users_annex_if_absent(
    store: Arc<Store>,
    users_path: PathBuf,
) -> Result<Option<CommitNumber>, NorthError> {
    if store
        .read_annex(USERS_ANNEX_KEY)
        .map_err(map_store_error)?
        .is_some()
    {
        return Ok(None);
    }
    let base = UserBase::open(&users_path)?;
    if base.list_entries().is_empty() {
        return Ok(None);
    }
    let bytes = base.to_replicated_bytes()?;
    let commit = tokio::task::spawn_blocking(move || {
        store.validate_commit(NewCommit {
            author: "nos-server".to_owned(),
            message: "aaa: seed replicated user database".to_owned(),
            timestamp: now(),
            changes: vec![DeviceChange::Annex {
                key: USERS_ANNEX_KEY.to_owned(),
                bytes: Some(bytes),
            }],
        })
    })
    .await
    .map_err(|error| NorthError::Usage {
        message: format!("user annex seed task failed: {error}"),
    })?
    .map_err(map_store_error)?;
    Ok(Some(commit))
}

/// Pulls the latest `"aaa/users_v1"` annex from `store` into `base`, returning `Ok(true)` if any
/// account hash or SSH key changed.
pub fn reload_users_from_store(store: &Store, base: &mut UserBase) -> Result<bool, NorthError> {
    let Some(bytes) = store.read_annex(USERS_ANNEX_KEY).map_err(map_store_error)? else {
        return Ok(false);
    };
    base.replace_from_bytes(&bytes)
}

/// Builds an [`ExternalReloadHook`] for [`LocalAuthenticator::with_external_reload`] backed by `store`.
pub fn store_reload_hook(store: Arc<Store>) -> ExternalReloadHook {
    Arc::new(move |base| reload_users_from_store(&store, base))
}

/// Reads the authoritative user database (replicated annex when present, otherwise `users_path`).
pub fn read_authoritative_users(store: &Store, users_path: &Path) -> Result<UserBase, NorthError> {
    if let Some(bytes) = store.read_annex(USERS_ANNEX_KEY).map_err(map_store_error)? {
        let mut base = UserBase::empty();
        base.replace_from_bytes(&bytes)?;
        Ok(base)
    } else {
        UserBase::open(users_path)
    }
}

/// Applies `action` to a staging copy of the user database, commits the resulting JSON payload to
/// `"aaa/users_v1"` (replicated via Raft when clustered), and atomically updates `users_path` plus
/// any attached live [`UserBase`] / [`LocalAuthenticator`].
#[allow(clippy::too_many_arguments)]
pub async fn mutate_users_replicated<F>(
    store: Arc<Store>,
    users_path: PathBuf,
    cluster_node: Option<Arc<ClusterNode>>,
    shared_base: Option<Arc<RwLock<UserBase>>>,
    shared_auth: Option<Arc<LocalAuthenticator>>,
    author: &str,
    message: &str,
    action: F,
) -> Result<(), NorthError>
where
    F: FnOnce(&mut UserBase) -> Result<(), NorthError> + Send + 'static,
{
    crate::assembly::refuse_if_follower(cluster_node.as_deref())?;

    let author_owned = author.to_owned();
    let message_owned = message.to_owned();
    let store_for_tx = Arc::clone(&store);
    let path_for_tx = users_path.clone();

    let new_bytes = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, NorthError> {
        let current = read_authoritative_users(&store_for_tx, &path_for_tx)?;
        let current_bytes = current.to_replicated_bytes()?;
        let mut staging = UserBase::empty();
        staging.replace_from_bytes(&current_bytes)?;
        action(&mut staging)?;
        let encoded = staging.to_replicated_bytes()?;
        store_for_tx
            .validate_commit(NewCommit {
                author: author_owned,
                message: message_owned,
                timestamp: now(),
                changes: vec![DeviceChange::Annex {
                    key: USERS_ANNEX_KEY.to_owned(),
                    bytes: Some(encoded.clone()),
                }],
            })
            .map_err(map_store_error)?;
        Ok(encoded)
    })
    .await
    .map_err(|error| NorthError::Usage {
        message: format!("user replication task failed: {error}"),
    })??;

    if let Some(auth) = shared_auth {
        auth.invalidate_and_reload()?;
    } else if let Some(base_lock) = shared_base {
        let mut guard = base_lock
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.replace_from_bytes(&new_bytes)?;
    } else {
        let mut disk = UserBase::open(&users_path)?;
        disk.replace_from_bytes(&new_bytes)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_store::engine::StoreOptions;

    #[tokio::test]
    async fn mutate_and_reload_users_via_store_annex() {
        let dir = std::env::temp_dir().join(format!(
            "nos-users-sync-test-{}-{}",
            std::process::id(),
            now().0
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        let store = Arc::new(
            Store::open(&dir.join("store.redb"), StoreOptions::default()).expect("open store"),
        );
        let leader_users_path = dir.join("leader-users.json");
        let follower_users_path = dir.join("follower-users.json");

        mutate_users_replicated(
            Arc::clone(&store),
            leader_users_path.clone(),
            None,
            None,
            None,
            "admin",
            "create netops user",
            |base| base.create("netops", "mot-de-passe-robuste-99"),
        )
        .await
        .expect("user mutation committed");

        assert!(
            store
                .read_annex(USERS_ANNEX_KEY)
                .expect("read annex")
                .is_some()
        );
        assert_eq!(
            UserBase::open(&leader_users_path)
                .expect("leader disk persisted in standalone branch")
                .list_entries(),
            vec!["netops".to_owned()]
        );
        let booted_follower =
            sync_users_at_boot(&store, &follower_users_path).expect("sync at boot");
        assert_eq!(booted_follower.list_entries(), vec!["netops".to_owned()]);
        assert!(UserBase::verify_fingerprint(
            booted_follower.fingerprint("netops").as_deref(),
            "mot-de-passe-robuste-99"
        ));

        // Verify shared_base-only branch updates attached in-memory UserBase.
        let mem_only_base = Arc::new(RwLock::new(UserBase::empty()));
        mutate_users_replicated(
            Arc::clone(&store),
            leader_users_path.clone(),
            None,
            Some(Arc::clone(&mem_only_base)),
            None,
            "admin",
            "create auditops user",
            |base| base.create("auditops", "mot-de-passe-auditops-77"),
        )
        .await
        .expect("shared_base-attached mutation committed");
        assert_eq!(
            mem_only_base.read().expect("read mem_only").list_entries(),
            vec!["auditops".to_owned(), "netops".to_owned()]
        );

        // Verify live LocalAuthenticator branch persists and reloads cleanly.
        let shared_base = Arc::new(RwLock::new(
            UserBase::open(&leader_users_path).expect("open leader users"),
        ));
        let auth = Arc::new(
            LocalAuthenticator::try_new(
                Arc::clone(&shared_base),
                Vec::new(),
                std::time::Duration::from_secs(60),
                2,
            )
            .expect("local auth")
            .with_external_reload(store_reload_hook(Arc::clone(&store))),
        );
        mutate_users_replicated(
            Arc::clone(&store),
            leader_users_path.clone(),
            None,
            Some(Arc::clone(&shared_base)),
            Some(Arc::clone(&auth)),
            "admin",
            "create secops user",
            |base| base.create("secops", "mot-de-passe-secops-88"),
        )
        .await
        .expect("auth-attached mutation committed");
        assert_eq!(
            UserBase::open(&leader_users_path)
                .expect("reopen leader users")
                .list_entries(),
            vec![
                "auditops".to_owned(),
                "netops".to_owned(),
                "secops".to_owned()
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
