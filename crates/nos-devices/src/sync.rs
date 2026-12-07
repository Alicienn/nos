//! Models and reading of a device's config: the J1 equivalent of `sync-from` (contract WP105).
//!
//! `sync-from` reads the device's config and **replaces** the copy kept by the
//! tool (`NSO-DEVICE-SYNCFROM-01`), for a device designated by its name (`NSO-DEVICE-SYNCFROM-02`). The result
//! states, per device, whether the synchronization succeeded, what it
//! changed or why it failed (`NSO-DEVICE-SYNCFROM-03`). M5 talks to the device only through
//! the traits `Connector` and `DeviceSession` of `nos-connect`, and to storage only through `Store`.
//!
//! ## Sequence of `sync_from`
//!
//! 1. The device must have a record in the store,
//!    otherwise `UnknownDevice` **without connection**.
//! 2. `Inventory::ssh_target` (environment variables read here), `Connector::open`.
//! 3. [`sync_on_session`] (steps 4 to 7); step 8 (closing) is at `sync_from`.
//! 4. Settings: if the session has some (`session.settings()`, computed from the
//!    `<hello>`), **they** are used; those of the argument are used only if
//!    the session has none; if both exist and differ, a `tracing::warn!` (without
//!    config content or secret) reports it; if neither exists, `IncompatibleProfile`.
//! 5. Reading the kept copy **and its version** (`Store::read_config` in
//!    a snapshot), **before** any reading of the device (as
//!    `verify_drifts`): the version read is the `base` of the commit.
//! 6. [`read_device_config`]: a single `get-config` of the datastore `running` (consistent snapshot of
//!    the config), then decoding. `diff(kept, read_data)` (`kept` = empty tree without copy).
//! 7. Writing in **a single** commit (copy, version and record together; on
//!    error, nothing is written): `Store::writing()`, re-reading of the record, `add` of `[Record Some(f'), Config { base, difference }]`,
//!    `validate` (a single commit). `f'` is the record **re-read in the write
//!    transaction** (not the argument `eq`, which may be stale) whose `capabilities` is
//!    replaced by the URIs of the `<hello>`, as M6 returns them (no check: a successful
//!    synchronization cannot fail on a capability). The message is `sync-from <id>
//!    : <created> created, <deleted> deleted, <modified> modified, <moved>
//!    moved`. Depending on what changed: config changed (or first copy) →
//!    commit `[Record?, Config]` (the record is included only if its capabilities change);
//!    **capabilities changed without config difference → record-only commit**,
//!    message `inventory : capabilities of <id>` (`unchanged == true`, `version` = this commit); **nothing changed → no commit**.
//! 8. `sync_from` closes the session (`close`) **after** step 7, and
//!    also on error at any step; a closing error is logged
//!    (`tracing::warn!`, device name and error, never content) and never
//!    replaces the result or the original error.
//!
//! The connection is opened then closed at each call of `sync_from` (allowed in
//! J1). The store operations are synchronous: M5 calls them directly in
//! its `async fn` (short blocking calls); the caller provides a multi-threaded
//! tokio runtime. `Inventory::memorize_capabilities` remains useful when loading the models without
//! synchronizing (`do_load-models`): call it after `load_models` so that `Device::offline_settings` works.
//!
//! ## Replacement rules
//!
//! - **Replacement, not merge**: the copy after synchronization is
//!   exactly the config read; a node present only in the old copy
//!   disappears (`apply(diff(a, b))` gives `b`, invariant I7 of `nos-data`).
//! - A config read **empty** while the copy is filled is **accepted**: the device's truth
//!   prevails, the copy is emptied and the log keeps the old one (written and tested).
//! - Empty difference, existing copy, identical
//!   capabilities: no commit, `unchanged == true`, `version == None`.
//! - No copy: a commit is **always** written, even if the config
//!   read is empty (`Config { base: None }` with empty difference on a device without
//!   config creates an empty config: clarification added to contract
//!   `nos-store`); `unchanged == false`. Expected test: `sync_config_empty_first_time`.
//! - The copy is compared on the trees of `nos-data`, never on XML text.
//! - No unknown node is tolerated: decoding uses `Unknowns::Reject` (contract `nos-data`
//!   recommendation for any synchronization: an ignored element is silently
//!   lost data). An out-of-schema element gives [`DeviceError::Data`] which carries its path
//!   (`DataError::path()`), and nothing is written. The read filter already limits reading
//!   to the profile's roots. Risk noted for WP128: `anydata`, `anyxml` and the
//!   augmentations excluded from the profile will be rejected.
//! - Nodes marked `wd:default` (mode `report-all-tagged`) are read then **removed** from the copy (`explicit_form`): the
//!   copy never contains a mark. Accepted and documented deviation: the copy does not
//!   reflect these nodes; the drift comparison treats them as defaults in any case.
//! - Copy written with another set of models (different
//!   fingerprint): **refusal**, `Storage { SchemaIncompatible }`; nothing is converted or
//!   replaced. Only remedy in J1: `remove`, `add`, `sync-from` (the log
//!   remains). Conversion through `revalidate_in` is deferred to J2.
//! - Modules reading the copy after a synchronization
//!   (M4: `prepare_plan`, WP106 and WP124) must re-read the config
//!   through [`read_device_config`] or `Store::read_config`; `SyncReport` does not carry the tree.
//! - An interruption during reading leaves the last commit unchanged
//!   (expected test: "interruption during reading: last commit unchanged").
//!
//! ## Reading errors
//!
//! | Cause | Variant |
//! |---|---|
//! | broken frame, timeout, `<rpc-error>`, network, `get-schema` failure | `Connection` |
//! | valid XML but invalid for the schema, out-of-schema element | `Data` |
//! | module of `departure` from the profile absent from the device | `IncompatibleProfile` |
//! | unresolved import at model compilation | `Models` |
//!
//! ## First contact
//!
//! Models load on an open session ([`load_models`]); the schema resulting
//! from it is then passed to [`sync_on_session`] on **the same session** (a
//! single connection). With `sync_from`, the schema is known in
//! advance: the caller loaded it through a previous session.
//!
//! ```no_run
//! use std::sync::Arc;
//! use nos_connect::netconf_client::{Connector, DeviceSession};
//! use nos_connect::profile::DeviceProfile;
//! use nos_connect::schemas::CacheSchemas;
//! use nos_devices::inventory::Inventory;
//! use nos_devices::sync::{load_models, sync_on_session};
//! use nos_store::engine::{Timestamp, Store};
//!
//! # async fn example<C: Connector>(
//! #     connector: &C, store: &Store, profile: &DeviceProfile, mut cache: CacheSchemas,
//! # ) -> Result<(), Box<dyn std::error::Error>> {
//! let inventory = Inventory::on(store);
//! let r1 = inventory.obtain(&"r1".parse()?)?.ok_or("r1 unknown")?;
//! let mut session = connector.open(&Inventory::ssh_target(&r1)?, None).await?;
//! let schema = load_models(&r1.id, &mut session, profile, &mut cache).await?;
//! let report = sync_on_session(
//!     &mut session, &r1, None, &schema, store, "alice", Timestamp(1_700_000_000_000),
//! ).await?;
//! println!("unchanged : {}", report.unchanged);
//! session.close().await?;
//! # Ok(()) }
//! ```

use std::sync::Arc;
use std::time::Duration;

use nos_connect::netconf_client::{Connector, DeviceSession, Filter};
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_connect::schemas::CacheSchemas;
use nos_data::codec_xml::{DecodingOptions, Unknowns, decode_xml_detailed};
use nos_data::defaults::{DefaultMode, explicit_form};
use nos_data::diff::{DiffSummary, diff};
use nos_data::tree::{DataTree, IdDatastore};
use nos_store::engine::{CommitNumber, DeviceChange, DeviceId, Store, Timestamp};
use nos_yang::context::{ContextBuilder, YangContext};

use crate::errors::DeviceError;
use crate::identifiers::MasterKey;
use crate::inventory::{
    Device, Inventory, decode_record, decode_record_with_ned_id, encode_record_with_ned_id,
};

/// Loads a device's YANG models and compiles
/// the schema context (`NSO-DEVICE-SCHEMAS-03`, `NSO-DEVICE-SCHEMAS-04`, `NSO-DEVICE-SCHEMAS-08`).
///
/// Sequence: `schemas::read_library(session)` (YANG library, otherwise `modules-state`, completed by
/// the capabilities of the `<hello>`); `profile.apply_selection(&mut set)`; `cache.fill(session, &set)` (modules absent
/// from the cache are downloaded by `get-schema`, once each); `ContextBuilder::from_set(&set, &*cache)?.compile()`.
/// The result is deterministic: same announced modules, same
/// fingerprint. Cache already full: no `get-schema`.
///
/// `device` is only used to name the device in errors
/// (parameter added to the spec contract).
///
/// # Errors
///
/// `nos-connect` error: [`DeviceError::from_connection`] (hence [`DeviceError::IncompatibleProfile`] for
/// a profile whose `departure` matches no
/// module). Compilation error: [`DeviceError::Models`].
///
/// ```no_run
/// # use nos_connect::{netconf_client::DeviceSession, profile::DeviceProfile, schemas::CacheSchemas};
/// # use nos_store::engine::DeviceId;
/// # async fn example<S: DeviceSession>(id: DeviceId, session: &mut S, profile: DeviceProfile, mut cache: CacheSchemas)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let schema = nos_devices::sync::load_models(&id, session, &profile, &mut cache).await?;
/// println!("{}", schema.fingerprint());
/// # Ok(()) }
/// ```
pub async fn load_models<S: DeviceSession>(
    device: &DeviceId,
    session: &mut S,
    profile: &DeviceProfile,
    cache: &mut CacheSchemas,
) -> Result<Arc<YangContext>, DeviceError> {
    let mut set = nos_connect::schemas::read_library(session)
        .await
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    profile
        .apply_selection(&mut set)
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    cache
        .fill(session, &set)
        .await
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    let builder = ContextBuilder::from_set(&set, cache).map_err(|e| DeviceError::Models {
        device: device.clone(),
        source: e,
    })?;

    let schema = builder.compile().map_err(|e| DeviceError::Models {
        device: device.clone(),
        source: e,
    })?;

    Ok(Arc::new(schema))
}

/// Builds the read filter: **a single** `Filter::Subtree` which concatenates, in order and
/// without separator, the bytes of `settings.read_filters` (one root per entry). A single `get-config`
/// therefore reads all the profile's roots in the same snapshot.
///
/// # Errors
///
/// [`DeviceError::IncompatibleProfile`] if `read_filters` is empty (an empty filter selects nothing, RFC 6241
/// §6.4.2: we refuse rather than "synchronize" an empty config).
///
/// ```no_run
/// # use nos_connect::profile::EffectiveSettings;
/// # use nos_store::engine::DeviceId;
/// # fn example(id: &DeviceId, settings: &EffectiveSettings) -> Result<(), nos_devices::errors::DeviceError> {
/// let _filter = nos_devices::sync::build_filter(id, settings)?;
/// # Ok(()) }
/// ```
pub fn build_filter(
    device: &DeviceId,
    settings: &EffectiveSettings,
) -> Result<Filter, DeviceError> {
    if settings.read_filters.is_empty() {
        return Err(DeviceError::IncompatibleProfile {
            device: device.clone(),
            reason: "the list of read filters of the profile is empty".to_owned(),
        });
    }

    let mut bytes = Vec::new();
    for f in &settings.read_filters {
        bytes.extend_from_slice(f.as_bytes());
    }

    Ok(Filter::Subtree(bytes))
}

/// `true` when the content of a `get-config` reply is made of empty elements only
/// (`<name xmlns="..."/>`): the shape of a repeated filter. The reply is the content of the `<data>`
/// element, or the `<data>` element itself. Anything else, including an element with children or
/// text, is not an echo.
pub fn is_filter_echo(reply: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(reply) else {
        return false;
    };
    let text = text.trim();
    let inner = if text.starts_with("<data") {
        let Some(open_end) = text.find('>').map(|end| end + 1) else {
            return false;
        };
        let Some(inner) = text
            .rfind("</data>")
            .and_then(|close| text.get(open_end..close))
        else {
            return false;
        };
        inner
    } else {
        text
    };
    !inner.trim().is_empty()
        && !inner.contains("</")
        && inner
            .split('>')
            .filter(|piece| !piece.trim().is_empty())
            .all(|piece| piece.trim_start().starts_with('<') && piece.ends_with('/'))
}

/// Reads the device's config: `get-config` of the datastore `running` with the
/// filter of [`build_filter`], then decodes in `Config` scope while ignoring unknown elements.
/// A single warning lists a bounded sample of ignored element paths, without their values.
/// `attribute_default` is `true` only if `settings.defaults_mode` is `ReportAllBrands`, and the
/// marked nodes are then removed (`explicit_form`). The result contains no
/// mark. An `get-config` without data returns an empty tree.
///
/// Does not touch storage. `device` is only used to name the device in errors.
///
/// # Errors
///
/// [`DeviceError::Connection`] (network, `<rpc-error>`, timeout…); [`DeviceError::Data`]
/// (malformed XML, out-of-schema element with its
/// path, invalid value); [`DeviceError::IncompatibleProfile`] (empty filter).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::{netconf_client::DeviceSession, profile::EffectiveSettings};
/// # use nos_store::engine::DeviceId;
/// # use nos_yang::context::YangContext;
/// # async fn example<S: DeviceSession>(id: DeviceId, session: &mut S, settings: EffectiveSettings, schema: Arc<YangContext>)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let read_data = nos_devices::sync::read_device_config(&id, session, &settings, &schema).await?;
/// println!("{} nodes", read_data.size());
/// # Ok(()) }
/// ```
pub async fn read_device_config<S: DeviceSession>(
    device: &DeviceId,
    session: &mut S,
    settings: &EffectiveSettings,
    schema: &Arc<YangContext>,
) -> Result<DataTree, DeviceError> {
    let filter = build_filter(device, settings)?;

    let bytes = session
        .read_config(IdDatastore::Running, Some(&filter))
        .await
        .map_err(|e| DeviceError::from_connection(device.clone(), e))?;

    if bytes.is_empty() || bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return Ok(DataTree::new(Arc::clone(schema)));
    }

    let mut options = DecodingOptions::default();
    if matches!(settings.defaults_mode, DefaultMode::ReportAllBrands) {
        options.attribute_default = true;
    }

    options.unknown_fields = if settings.strict_read_schema {
        Unknowns::Reject
    } else {
        Unknowns::Ignore
    };
    let (mut tree, ignored_fields) = match decode_xml_detailed(schema, &bytes, &options) {
        Ok(decoded) => decoded,
        // A node with nothing to return for a filter may answer by repeating the filter: an empty
        // element of each selected root, without its keys when the root is a list. That is "no
        // entry", not data: the decoder refuses it only because the keys are missing.
        Err(_) if is_filter_echo(&bytes) => return Ok(DataTree::new(Arc::clone(schema))),
        Err(e) => {
            return Err(DeviceError::Data {
                device: device.clone(),
                source: e,
            });
        }
    };

    let ignored_paths = ignored_fields
        .iter()
        .filter(|field| !field.is_attribute)
        .map(|field| {
            let parent = field.parent.to_string();
            if parent == "/" {
                format!("/{{{}}}{}", field.space, field.name)
            } else {
                format!("{}/{{{}}}{}", parent, field.space, field.name)
            }
        })
        .collect::<Vec<_>>();
    if !ignored_paths.is_empty() {
        let sample = ignored_paths.iter().take(5).cloned().collect::<Vec<_>>();
        tracing::warn!(
            device = %device,
            ignored_nodes = ignored_paths.len(),
            paths = ?sample,
            "device configuration contains nodes unknown to the loaded schema; ignored"
        );
    }

    if matches!(settings.defaults_mode, DefaultMode::ReportAllBrands) {
        tree = explicit_form(&tree);
    }

    Ok(tree)
}

/// Result of a synchronization (`NSO-DEVICE-SYNCFROM-03`).
/// A failure is a [`DeviceError`], not a report.
///
/// ```
/// use nos_devices::sync::SyncReport;
/// use nos_data::diff::DiffSummary;
/// use std::time::Duration;
///
/// let r = SyncReport {
///     version: None,
///     unchanged: true,
///     changes: DiffSummary::default(),
///     size: 0,
///     duration: Duration::ZERO,
///     capabilities: Vec::new(),
/// };
/// assert!(r.unchanged);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncReport {
    /// Commit written by this synchronization; `None` if nothing changed
    /// (neither config nor capabilities). A record-only commit
    /// (capabilities changed, config identical) gives `unchanged == true` and `version == Some(..)`.
    pub version: Option<CommitNumber>,
    /// `true` if the config read is equal to the kept copy (the config has not changed).
    pub unchanged: bool,
    /// What changed in the copy (counters of `Difference::summary`).
    pub changes: DiffSummary,
    /// Number of nodes in the config read (`DataTree::size`).
    pub size: usize,
    /// Duration of the sync, from the opening (or from the start of the read, for
    /// `sync_on_session`) to the end of the write.
    pub duration: Duration,
    /// URI of the `<hello>` of the session (`Capabilities::all_of_them`, received order), already written to the record
    /// by the sync commit when they changed (step 7 of the module).
    pub capabilities: Vec<String>,
}

/// `sync-from` on an already open session: steps 4 to 7 of the module documentation.
/// The session is not closed (that is the caller's job). The session settings take precedence over
/// `settings`; the latter applies if the session has none (`warn` if they differ).
///
/// # Errors
///
/// [`DeviceError::UnknownDevice`] (no record, nothing is read);
/// [`DeviceError::IncompatibleProfile`] (no settings available);
/// all those of [`read_device_config`]; [`DeviceError::Storage`]
/// (`SchemaIncompatible`, `BaseObsolete` if another write changed the copy between the read
/// and the commit, `Engine`…). The future is cancellable: if it is abandoned before the write, nothing is
/// written (the write is a single commit).
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::DeviceSession;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::{Timestamp, Store};
/// # use nos_yang::context::YangContext;
/// # async fn example<S: DeviceSession>(session: &mut S, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::sync::sync_on_session(
///     session, &eq, None, &schema, &store, "alice", Timestamp(1),
/// ).await?;
/// println!("unchanged : {}", report.unchanged);
/// # Ok(()) }
/// ```
pub async fn sync_on_session<S: DeviceSession>(
    session: &mut S,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    author: &str,
    timestamp: Timestamp,
) -> Result<SyncReport, DeviceError> {
    let start = std::time::Instant::now();

    // 1. Checks that the record is present in the store
    if store
        .read_record(&eq.id)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?
        .is_none()
    {
        return Err(DeviceError::UnknownDevice { id: eq.id.clone() });
    }

    // 4. Determines the effective settings
    let session_settings = session.settings().cloned();
    let effectives = match (&session_settings, settings) {
        (Some(s), Some(arg)) => {
            if s != arg {
                tracing::warn!(
                    device = %eq.id,
                    "the effective settings of the session differ from the argument"
                );
            }
            s.clone()
        }
        (Some(s), None) => s.clone(),
        (None, Some(arg)) => (*arg).clone(),
        (None, None) => {
            return Err(DeviceError::IncompatibleProfile {
                device: eq.id.clone(),
                reason: "no settings available for this device".to_owned(),
            });
        }
    };

    // 5. Reads the kept copy and its version BEFORE any read of the device
    let kept_copy = store
        .read_config(&eq.id, schema)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;

    let tree_empty;
    let (base_version, ref_arbre_gardee) = match &kept_copy {
        Some(c) => (Some(c.version), &c.tree),
        None => {
            tree_empty = DataTree::new(Arc::clone(schema));
            (None, &tree_empty)
        }
    };

    // 6. Reads and decodes the device configuration
    let tree_read = read_device_config(&eq.id, session, &effectives, schema).await?;
    let difference = diff(ref_arbre_gardee, &tree_read).map_err(|e| DeviceError::Data {
        device: eq.id.clone(),
        source: e,
    })?;
    let summary = difference.summary();

    let capabilities_hello = session.capabilities().all_of_them.clone();
    let config_must_be_written = kept_copy.is_none() || !difference.is_empty();
    let unchanged = kept_copy.is_some() && difference.is_empty();

    // 7. Atomic write in a single commit. A cheap read first: when neither the configuration nor
    // the capabilities changed, the redb write lock is never taken (a no-op sync must not
    // serialize against every other writer).
    if !config_must_be_written {
        let snapshot = store.reading().map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;
        let present = snapshot
            .read_config(&eq.id, schema)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?
            .map(|c| c.version);
        if present != base_version {
            return Err(DeviceError::Storage {
                device: eq.id.clone(),
                source: nos_store::errors::StorageError::BaseObsolete {
                    device: eq.id.clone(),
                    expected_value: base_version,
                    present,
                },
            });
        }
        let current_record = snapshot
            .read_record(&eq.id)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?
            .ok_or_else(|| DeviceError::UnknownDevice { id: eq.id.clone() })?;
        let current = decode_record(&eq.id, &current_record)?;
        if current.capabilities == capabilities_hello {
            return Ok(SyncReport {
                version: None,
                unchanged,
                changes: summary,
                size: tree_read.size(),
                duration: start.elapsed(),
                capabilities: capabilities_hello,
            });
        }
    }
    let mut tx = store.writing().map_err(|e| DeviceError::Storage {
        device: eq.id.clone(),
        source: e,
    })?;

    if !config_must_be_written {
        let present = store
            .read_config(&eq.id, schema)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?
            .map(|c| c.version);
        if present != base_version {
            return Err(DeviceError::Storage {
                device: eq.id.clone(),
                source: nos_store::errors::StorageError::BaseObsolete {
                    device: eq.id.clone(),
                    expected_value: base_version,
                    present,
                },
            });
        }
    }

    let record_bytes = match store
        .read_record(&eq.id)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })? {
        Some(f) => f,
        None => {
            return Err(DeviceError::UnknownDevice { id: eq.id.clone() });
        }
    };

    let (mut record_reread, ned_id) = decode_record_with_ned_id(&eq.id, &record_bytes)?;
    let capabilities_changed = record_reread.capabilities != capabilities_hello;

    let version = if config_must_be_written {
        if capabilities_changed {
            record_reread.capabilities = capabilities_hello.clone();
            let new_record = encode_record_with_ned_id(&record_reread, ned_id.as_deref());
            tx.add(DeviceChange::Record {
                device: eq.id.clone(),
                record: Some(new_record),
            })
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;
        }
        tx.add(DeviceChange::Config {
            device: eq.id.clone(),
            base: base_version,
            difference,
        })
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;

        let message = format!(
            "sync-from {} : {} created, {} deleted, {} modified, {} moved",
            eq.id, summary.created_items, summary.deleted_items, summary.modifies, summary.moved
        );
        let number = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;
        Some(number)
    } else if capabilities_changed {
        record_reread.capabilities = capabilities_hello.clone();
        let new_record = encode_record_with_ned_id(&record_reread, ned_id.as_deref());
        tx.add(DeviceChange::Record {
            device: eq.id.clone(),
            record: Some(new_record),
        })
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;

        let message = format!("inventory : capabilities of {}", eq.id);
        let number = tx
            .validate(author.to_owned(), message, timestamp)
            .map_err(|e| DeviceError::Storage {
                device: eq.id.clone(),
                source: e,
            })?;
        Some(number)
    } else {
        None
    };

    Ok(SyncReport {
        version,
        unchanged,
        changes: summary,
        size: tree_read.size(),
        duration: start.elapsed(),
        capabilities: capabilities_hello,
    })
}

/// `sync-from` of a device: opens a session, calls [`sync_on_session`], then closes
/// the session **after** the commit, including on error (steps 1 to 8 of the
/// module documentation). The `tracing` event at level `info`
/// `sync-from completed` carries `device`, `version`, `size` and `duration_ms`; never any config content
/// or secret.
///
/// # Errors
///
/// Those of [`sync_on_session`], plus [`DeviceError::AbsentCredentials`] and
/// [`DeviceError::Connection`] for opening (device unreachable, host key refused,
/// authentication refused). On error, the copy and the history are unchanged.
///
/// ```no_run
/// # use std::sync::Arc;
/// # use nos_connect::netconf_client::Connector;
/// # use nos_devices::inventory::Device;
/// # use nos_store::engine::{Timestamp, Store};
/// # use nos_yang::context::YangContext;
/// # async fn example<C: Connector>(connector: &C, eq: Device, schema: Arc<YangContext>, store: Store)
/// #     -> Result<(), nos_devices::errors::DeviceError> {
/// let report = nos_devices::sync::sync_from(
///     connector, &eq, None, &schema, &store, "alice", Timestamp(1),
/// ).await?;
/// println!("{:?}", report.changes);
/// # Ok(()) }
/// ```
pub async fn sync_from<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    author: &str,
    timestamp: Timestamp,
) -> Result<SyncReport, DeviceError> {
    sync_from_with_key(
        connector, eq, settings, schema, store, author, timestamp, None,
    )
    .await
}

/// Like [], with the master key needed to read **encrypted** credentials
/// (: environment credentials only).
///
/// # Errors
///
/// Those of []; encrypted credentials with  answer
/// [].
#[allow(clippy::too_many_arguments)]
pub async fn sync_from_with_key<C: Connector>(
    connector: &C,
    eq: &Device,
    settings: Option<&EffectiveSettings>,
    schema: &Arc<YangContext>,
    store: &Store,
    author: &str,
    timestamp: Timestamp,
    key: Option<&MasterKey>,
) -> Result<SyncReport, DeviceError> {
    let record = store
        .read_record(&eq.id)
        .map_err(|e| DeviceError::Storage {
            device: eq.id.clone(),
            source: e,
        })?;
    if record.is_none() {
        return Err(DeviceError::UnknownDevice { id: eq.id.clone() });
    }

    let target = Inventory::on(store).resolve_ssh_target(eq, key, Some(author))?;
    let mut session = connector
        .open(&target, None)
        .await
        .map_err(|e| DeviceError::from_connection(eq.id.clone(), e))?;

    let outcome =
        sync_on_session(&mut session, eq, settings, schema, store, author, timestamp).await;

    if let Err(e) = session.close().await {
        tracing::warn!(
            device = %eq.id,
            error = %e,
            "NETCONF session close failed"
        );
    }

    if let Ok(ref report) = outcome {
        tracing::info!(
            device = %eq.id,
            version = ?report.version,
            size = report.size,
            duration_ms = report.duration.as_millis() as u64,
            "sync-from completed"
        );
    }

    outcome
}

#[cfg(test)]
mod tests {
    #[test]
    fn sync_filter_echo_is_only_empty_elements() {
        let echo = b"<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><vlan-rfs xmlns=\"urn:example:rfs-vlan\"/></data>";
        assert!(super::is_filter_echo(echo));
        let two = b"<data><a xmlns=\"urn:a\"/><b xmlns=\"urn:b\"/></data>";
        assert!(super::is_filter_echo(two));
        let real =
            b"<data><vlan-rfs xmlns=\"urn:example:rfs-vlan\"><name>v1</name></vlan-rfs></data>";
        assert!(!super::is_filter_echo(real));
        let mixed = b"<data><a xmlns=\"urn:a\"/><b xmlns=\"urn:b\"><c>1</c></b></data>";
        assert!(!super::is_filter_echo(mixed));
        assert!(!super::is_filter_echo(b"<data></data>"));
        assert!(!super::is_filter_echo(b"<data/>"));
        assert!(!super::is_filter_echo(&[0xff, 0xfe]));
        // The content of `<data>` without the wrapper, as the NETCONF client hands it over.
        assert!(super::is_filter_echo(
            b"<vlan-rfs xmlns=\"urn:example:rfs-vlan\"/>"
        ));
        assert!(!super::is_filter_echo(
            b"<vlan-rfs xmlns=\"urn:x\"><name>a</name></vlan-rfs>"
        ));
    }

    use super::*;
    use crate::inventory::{CredentialsSource, Device, Inventory};
    use nos_connect::errors::ConnectionError;
    use nos_connect::netconf_client::{Capabilities, Filter, OptionsEdition};
    use nos_connect::profile::EffectiveSettings;
    use nos_data::defaults::DefaultMode;
    use nos_data::merge::{DefaultOperation, Deletion};
    use nos_data::tree::IdDatastore;
    use nos_yang::context::{ContextBuilder, FormatSource};

    #[derive(Clone, Default)]
    struct EventCapture(std::sync::Arc<std::sync::Mutex<Vec<CapturedEvent>>>);

    #[derive(Debug)]
    struct CapturedEvent {
        level: tracing::Level,
        message: String,
        fields: std::collections::BTreeMap<String, String>,
    }

    struct FieldVisitor<'a>(&'a mut std::collections::BTreeMap<String, String>);

    impl tracing::field::Visit for FieldVisitor<'_> {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0.insert(field.name().to_owned(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_owned(), value.to_owned());
        }
    }

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for EventCapture {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _ctx: tracing_subscriber::layer::Context<'_, S>,
        ) {
            let mut fields = std::collections::BTreeMap::new();
            event.record(&mut FieldVisitor(&mut fields));
            let message = fields.remove("message").unwrap_or_default();
            if let Ok(mut events) = self.0.lock() {
                events.push(CapturedEvent {
                    level: *event.metadata().level(),
                    message,
                    fields,
                });
            }
        }
    }

    fn capture_events() -> (EventCapture, tracing::subscriber::DefaultGuard) {
        use tracing_subscriber::layer::SubscriberExt;
        let capture = EventCapture::default();
        let subscriber = tracing_subscriber::registry().with(capture.clone());
        (capture, tracing::subscriber::set_default(subscriber))
    }

    fn ignored_warning_events(capture: &EventCapture) -> Vec<CapturedEvent> {
        capture
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|event| {
                event.message
                    == "device configuration contains nodes unknown to the loaded schema; ignored"
            })
            .map(|event| CapturedEvent {
                level: event.level,
                message: event.message.clone(),
                fields: event.fields.clone(),
            })
            .collect()
    }

    #[tokio::test]
    async fn read_device_config_reports_only_ignored_unknown_elements() {
        let id = DeviceId::new("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let context = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(context.compile().unwrap());
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };
        let (capture, _guard) = capture_events();

        let mut session = SessionMock::new(Ok(
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><conf xmlns="urn:m"><nom>present</nom></conf></data>"#.to_vec(),
        ));
        read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();
        assert!(ignored_warning_events(&capture).is_empty());

        let mut session = SessionMock::new(Ok(
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><conf xmlns="urn:m"><nom>present</nom></conf><root-extra xmlns="urn:extra">secret-root</root-extra></data>"#.to_vec(),
        ));
        read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();

        let mut session = SessionMock::new(Ok(
            br#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><conf xmlns="urn:m" xmlns:extra="urn:extra" extra:flag="secret-attribute"><nom>present</nom><parent-extra xmlns="urn:extra">secret-parent</parent-extra></conf></data>"#.to_vec(),
        ));
        read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();

        let warnings = ignored_warning_events(&capture);
        assert_eq!(
            warnings.len(),
            2,
            "one warning for each response with unknown elements"
        );
        assert!(
            warnings
                .iter()
                .all(|event| event.level == tracing::Level::WARN)
        );
        assert_eq!(
            warnings[0].fields.get("ignored_nodes").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            warnings[0].fields.get("paths").map(String::as_str),
            Some("[\"/{urn:extra}root-extra\"]")
        );
        assert_eq!(
            warnings[1].fields.get("ignored_nodes").map(String::as_str),
            Some("1")
        );
        assert_eq!(
            warnings[1].fields.get("paths").map(String::as_str),
            Some("[\"/m:conf/{urn:extra}parent-extra\"]")
        );
        let rendered = format!("{warnings:?}");
        assert!(!rendered.contains("secret-root"));
        assert!(!rendered.contains("secret-parent"));
        assert!(!rendered.contains("secret-attribute"));
    }

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[test]
    fn filter_subtree_multiple_roots() {
        let id = DeviceId::new("r1").unwrap();
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec![
                "<racine1 xmlns=\"urn:test:1\"/>".to_owned(),
                "<racine2 xmlns=\"urn:test:2\"/>".to_owned(),
            ],
            strict_read_schema: false,
        };

        let filter = build_filter(&id, &settings).unwrap();
        match filter {
            Filter::Subtree(bytes) => {
                assert_eq!(
                    bytes,
                    b"<racine1 xmlns=\"urn:test:1\"/><racine2 xmlns=\"urn:test:2\"/>"
                );
            }
            _ => panic!("SousArbre expected"),
        }

        let empty_settings = EffectiveSettings {
            read_filters: Vec::new(),
            strict_read_schema: false,
            ..settings
        };
        assert!(build_filter(&id, &empty_settings).is_err());
    }

    struct SessionMock {
        config_response: Result<Vec<u8>, ConnectionError>,
        settings: Option<EffectiveSettings>,
        capabilities: Capabilities,
        closing_ok: bool,
    }

    impl SessionMock {
        fn new(config_response: Result<Vec<u8>, ConnectionError>) -> Self {
            SessionMock {
                config_response,
                settings: None,
                capabilities: Capabilities::default(),
                closing_ok: true,
            }
        }
    }

    impl DeviceSession for SessionMock {
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }
        fn is_usable(&self) -> bool {
            true
        }
        fn settings(&self) -> Option<&EffectiveSettings> {
            self.settings.as_ref()
        }
        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            self.config_response.clone()
        }
        async fn read_state(&mut self, _f: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn obtain_schema(
            &mut self,
            _i: &str,
            _v: Option<&str>,
            _f: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn edit(
            &mut self,
            _c: IdDatastore,
            _cfg: &[u8],
            _o: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn acquire_lock(&mut self, _c: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn unlock(&mut self, _c: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn validate(&mut self, _s: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn close(self) -> Result<(), ConnectionError> {
            if self.closing_ok {
                Ok(())
            } else {
                Err(ConnectionError::ClosedSession)
            }
        }
    }

    // exigence: BRIEF-TEST-3
    #[tokio::test]
    async fn no_commit_if_decoding_failed() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();
        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(1)));

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        let mut session = SessionMock::new(Ok(b"<conf><nom>invalid</conf>".to_vec()));
        let res = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await;

        assert!(res.is_err());
        assert_eq!(
            store.last_commit().unwrap(),
            Some(CommitNumber(1)),
            "no commit was added to the journal"
        );
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn sync_on_session_unchanged_without_version() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        let mut session =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));

        // First sync: creates version 1
        let r1 = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();
        assert_eq!(r1.version, Some(CommitNumber(2)));
        assert!(!r1.unchanged);
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));

        // Second sync: identical config, no new version
        let r2 = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();
        assert_eq!(r2.version, None);
        assert!(r2.unchanged);
        assert_eq!(r2.changes.created_items, 0);
        assert_eq!(r2.changes.modifies, 0);
        assert_eq!(r2.changes.deleted_items, 0);
        assert_eq!(r2.changes.moved, 0);
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn read_config_with_defaults_mode_report_all_marked() {
        let id = DeviceId::new("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; default "default-value"; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::ReportAllBrands,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        let mut session = SessionMock::new(Ok(b"<conf xmlns=\"urn:m\" xmlns:wd=\"urn:ietf:params:xml:ns:netconf:default:1.0\"><nom wd:default=\"true\">default-value</nom></conf>".to_vec()));
        let tree = read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();
        // With forme_explicite, the node marked wd:default="true" is removed
        assert!(tree.is_empty());
    }

    // exigence: NSO-DEVICE-SYNCFROM-01
    #[tokio::test]
    async fn read_config_response_whitespace() {
        let id = DeviceId::new("r1").unwrap();
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        let mut session = SessionMock::new(Ok(b"   \n  \t ".to_vec()));
        let tree = read_device_config(&id, &mut session, &settings, &schema)
            .await
            .unwrap();
        assert!(tree.is_empty());
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn sync_on_session_branches_settings_and_unknown() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let mut session = SessionMock::new(Ok(Vec::new()));
        // 1. Unknown device in the store
        let err = sync_on_session(
            &mut session,
            &eq,
            None,
            &schema,
            &store,
            "admin",
            Timestamp(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DeviceError::UnknownDevice { .. }));

        // Adds the device
        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        // 2. No settings anywhere
        let err = sync_on_session(
            &mut session,
            &eq,
            None,
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DeviceError::IncompatibleProfile { .. }));

        // 3. Session settings and argument settings that differ (tracing::warn!)
        let reglages1 = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };
        let mut reglages2 = reglages1.clone();
        reglages2.validate = true;

        let mut session_with = SessionMock {
            settings: Some(reglages1),
            ..SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()))
        };
        let report = sync_on_session(
            &mut session_with,
            &eq,
            Some(&reglages2),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();
        assert!(report.version.is_some());
        assert!(!report.unchanged);
    }

    // exigence: NSO-DEVICE-SYNCFROM-02
    #[tokio::test]
    async fn sync_from_unknown_device() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let profile_yaml = "name: p1\nbrand: test\nmodel: sim\nfamily: test\nsupport_level: simulateur\nrecognition:\n  - \"urn:ietf:params:netconf:base:1.0\"\nmodules:\n  source: get-schema\n  departure: [m]\ntarget_datastore: running\nread_filters:\n  - '<conf xmlns=\"urn:m\"/>'\n";
        let profile = DeviceProfile::from_yaml(profile_yaml).unwrap();
        let connector = nos_connect::netconf_client::NetconfConnector::per_profile(profile);

        let err = sync_from(
            &connector,
            &eq,
            None,
            &schema,
            &store,
            "admin",
            Timestamp(1),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, DeviceError::UnknownDevice { .. }));
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn sync_on_session_success_and_log() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        let mut session = SessionMock {
            closing_ok: false,
            settings: Some(settings.clone()),
            ..SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()))
        };

        let report = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();

        // The report and the commit in the store are valid
        assert_eq!(report.version, Some(CommitNumber(2)));
        assert!(!report.unchanged);
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));
        let copy = store.read_config(&eq.id, &schema).unwrap().unwrap();
        assert_eq!(copy.version, CommitNumber(2));
        assert!(!copy.tree.is_empty());
    }

    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn sync_on_session_capacities_only_record_commit() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();

        Inventory::on(&store)
            .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let c = ContextBuilder::new()
            .add_module_text(yang, FormatSource::Yang)
            .unwrap();
        let schema = Arc::new(c.compile().unwrap());

        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        let mut session =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));

        // First sync: creates version 1
        let _ = sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(2)));

        // Session with new capability in hello but same configuration
        let mut session_caps =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));
        session_caps.capabilities = Capabilities {
            base_1_0: true,
            candidate: true,
            all_of_them: vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
            ],
            ..Capabilities::default()
        };

        let r2 = sync_on_session(
            &mut session_caps,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();

        assert_eq!(r2.version, Some(CommitNumber(3)));
        assert!(r2.unchanged);
        // A commit was created to update the record
        assert_eq!(store.last_commit().unwrap(), Some(CommitNumber(3)));

        // Checks that the saved record has the new capabilities
        let record_updated = Inventory::on(&store).obtain(&eq.id).unwrap().unwrap();
        assert_eq!(
            record_updated.capabilities,
            session_caps.capabilities.all_of_them
        );
    }

    #[tokio::test]
    async fn sync_on_session_preserves_ned_id_when_capabilities_change() {
        let store = Store::in_memory().unwrap();
        let eq = Device::new(
            "r1",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        )
        .unwrap();
        let expected_ned_id = "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0";
        Inventory::on(&store)
            .add_with_ned_id(
                eq.clone(),
                expected_ned_id,
                &["p1".to_owned()],
                "admin",
                Timestamp(1),
            )
            .unwrap();

        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let schema = Arc::new(
            ContextBuilder::new()
                .add_module_text(yang, FormatSource::Yang)
                .unwrap()
                .compile()
                .unwrap(),
        );
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        // First sync: both configuration and capabilities change.
        let mut session =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));
        session.capabilities = Capabilities {
            base_1_0: true,
            all_of_them: vec!["urn:ietf:params:netconf:base:1.0".to_owned()],
            ..Capabilities::default()
        };
        sync_on_session(
            &mut session,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(2),
        )
        .await
        .unwrap();
        assert_eq!(
            Inventory::on(&store).ned_id(&eq.id).unwrap().as_deref(),
            Some(expected_ned_id)
        );

        // Second sync: only capabilities change (config unchanged).
        let mut session_caps =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>val</nom></conf>".to_vec()));
        session_caps.capabilities = Capabilities {
            base_1_0: true,
            candidate: true,
            all_of_them: vec![
                "urn:ietf:params:netconf:base:1.0".to_owned(),
                "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
            ],
            ..Capabilities::default()
        };
        sync_on_session(
            &mut session_caps,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(3),
        )
        .await
        .unwrap();
        assert_eq!(
            Inventory::on(&store).ned_id(&eq.id).unwrap().as_deref(),
            Some(expected_ned_id)
        );
    }

    #[tokio::test]
    async fn south04_sync_empty_diff_detects_concurrent_store_advance_as_base_obsolete() {
        let store_res = Store::in_memory();
        assert!(store_res.is_ok());
        let Ok(store) = store_res else {
            return;
        };
        let store = Arc::new(store);
        let eq_res = Device::new(
            "pe-race",
            "127.0.0.1",
            "p1",
            CredentialsSource::Environment {
                user: "U".to_owned(),
                password: "P".to_owned(),
            },
            "SHA256:abc",
        );
        assert!(eq_res.is_ok());
        let Ok(eq) = eq_res else {
            return;
        };
        assert!(
            Inventory::on(&store)
                .add(eq.clone(), &["p1".to_owned()], "admin", Timestamp(1))
                .is_ok()
        );
        let yang = r#"module m { yang-version 1.1; namespace "urn:m"; prefix m; container conf { leaf nom { type string; } } }"#;
        let builder_res = ContextBuilder::new().add_module_text(yang, FormatSource::Yang);
        assert!(builder_res.is_ok());
        let Ok(builder) = builder_res else {
            return;
        };
        let compiled_res = builder.compile();
        assert!(compiled_res.is_ok());
        let Ok(compiled) = compiled_res else {
            return;
        };
        let schema = Arc::new(compiled);
        let settings = EffectiveSettings {
            target: IdDatastore::Running,
            acquire_lock: false,
            validate: false,
            deletion: Deletion::Delete,
            default_operation: DefaultOperation::Merge,
            defaults_mode: DefaultMode::Explicit,
            read_filters: vec!["<conf xmlns=\"urn:m\"/>".to_owned()],
            strict_read_schema: false,
        };

        // Initial sync establishes version v1 with `<nom>v1</nom>`.
        let mut init_session =
            SessionMock::new(Ok(b"<conf xmlns=\"urn:m\"><nom>v1</nom></conf>".to_vec()));
        init_session.capabilities = Capabilities {
            base_1_0: true,
            all_of_them: vec!["urn:ietf:params:netconf:base:1.0".to_owned()],
            ..Capabilities::default()
        };
        assert!(
            sync_on_session(
                &mut init_session,
                &eq,
                Some(&settings),
                &schema,
                &store,
                "admin",
                Timestamp(2),
            )
            .await
            .is_ok()
        );

        // Custom session that commits a concurrent config update (`v1` -> `v2`) in `store`
        // WHILE `read_config` is executing on the network, yet returns the pre-commit `<nom>v1</nom>`.
        struct RacingSession {
            caps: Capabilities,
            store: Arc<Store>,
            device: DeviceId,
            schema: Arc<YangContext>,
        }
        impl DeviceSession for RacingSession {
            fn capabilities(&self) -> &Capabilities {
                &self.caps
            }
            fn settings(&self) -> Option<&EffectiveSettings> {
                None
            }
            async fn read_config(
                &mut self,
                _source: IdDatastore,
                _filter: Option<&Filter>,
            ) -> Result<Vec<u8>, nos_connect::errors::ConnectionError> {
                if let Ok(Some(cur)) = self.store.read_config(&self.device, &self.schema) {
                    let mut next = cur.tree.clone();
                    if let Ok(path) = nos_data::path::DataPath::parse("/m:conf/nom") {
                        let _ = next.define_text(&path, "v2");
                    }
                    if let Ok(d) = diff(&cur.tree, &next)
                        && let Ok(mut tx) = self.store.writing()
                    {
                        let _ = tx.add(DeviceChange::Config {
                            device: self.device.clone(),
                            base: Some(cur.version),
                            difference: d,
                        });
                        let _ = tx.validate("concurrent".to_owned(), "tx".to_owned(), Timestamp(3));
                    }
                }
                Ok(b"<conf xmlns=\"urn:m\"><nom>v1</nom></conf>".to_vec())
            }
            async fn read_state(
                &mut self,
                _filter: Option<&Filter>,
            ) -> Result<Vec<u8>, nos_connect::errors::ConnectionError> {
                Ok(Vec::new())
            }
            async fn obtain_schema(
                &mut self,
                _id: &str,
                _ver: Option<&str>,
                _fmt: &str,
            ) -> Result<String, nos_connect::errors::ConnectionError> {
                Ok(String::new())
            }
            async fn edit(
                &mut self,
                _target: IdDatastore,
                _cfg: &[u8],
                _opts: &nos_connect::netconf_client::OptionsEdition,
            ) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
            async fn validate(
                &mut self,
                _source: IdDatastore,
            ) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
            async fn validate_candidate(
                &mut self,
            ) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
            async fn abandon(&mut self) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
            async fn acquire_lock(
                &mut self,
                _target: IdDatastore,
            ) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
            async fn unlock(
                &mut self,
                _target: IdDatastore,
            ) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
            fn is_usable(&self) -> bool {
                true
            }
            async fn close(self) -> Result<(), nos_connect::errors::ConnectionError> {
                Ok(())
            }
        }

        let mut racing = RacingSession {
            caps: Capabilities {
                base_1_0: true,
                all_of_them: vec!["urn:ietf:params:netconf:base:1.0".to_owned()],
                ..Capabilities::default()
            },
            store: Arc::clone(&store),
            device: eq.id.clone(),
            schema: Arc::clone(&schema),
        };
        let res = sync_on_session(
            &mut racing,
            &eq,
            Some(&settings),
            &schema,
            &store,
            "admin",
            Timestamp(4),
        )
        .await;
        assert!(
            matches!(
                res,
                Err(DeviceError::Storage {
                    source: nos_store::errors::StorageError::BaseObsolete { .. },
                    ..
                })
            ),
            "sync_on_session must raise BaseObsolete when store config advanced during empty-diff sync, got: {res:?}"
        );
    }
}
