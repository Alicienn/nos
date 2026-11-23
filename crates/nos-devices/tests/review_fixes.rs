//! Regression tests of the external review fixes in `nos-devices`: encrypted credentials on
//! `sync-from` and `check-sync`, no write lock for a no-op sync, and the offline settings of
//! non-NETCONF profiles.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::{
    Capabilities, ClientNetconf, Connector, DeviceSession, ExchangeObserver, Filter, OptionsEdition,
};
use nos_connect::netconf_transport::SshTarget;
use nos_connect::profile::{DeviceProfile, EffectiveSettings};
use nos_data::diff::Difference;
use nos_data::tree::IdDatastore;
use nos_devices::drifts::verify_drifts_with_key;
use nos_devices::errors::DeviceError;
use nos_devices::identifiers::{MasterKey, encrypt};
use nos_devices::inventory::{CredentialsSource, Device, Inventory};
use nos_devices::sync::{sync_from, sync_from_with_key, sync_on_session};
use nos_store::engine::{DeviceChange, DeviceId, Store, Timestamp};
use nos_yang::context::{ContextBuilder, YangContext};

/// `expect` that the lints allow in helpers outside `#[test]` functions.
trait Must<T> {
    fn must(self, what: &str) -> T;
}

impl<T, E: std::fmt::Debug> Must<T> for Result<T, E> {
    fn must(self, what: &str) -> T {
        match self {
            Ok(value) => value,
            Err(error) => panic!("{what}: {error:?}"),
        }
    }
}

impl<T> Must<T> for Option<T> {
    fn must(self, what: &str) -> T {
        match self {
            Some(value) => value,
            None => panic!("{what}: None"),
        }
    }
}

fn schema() -> Arc<YangContext> {
    Arc::new(ContextBuilder::new().compile().must("empty schema"))
}

/// Connector that records the user of every target it is asked to open, then refuses.
struct Probe {
    users: Arc<Mutex<Vec<String>>>,
}

impl Connector for Probe {
    type Session = ClientNetconf;

    async fn open(
        &self,
        target: &SshTarget,
        _observer: Option<Arc<dyn ExchangeObserver>>,
    ) -> Result<ClientNetconf, ConnectionError> {
        self.users.lock().must("lock").push(target.user.clone());
        Err(ConnectionError::ClosedSession)
    }
}

fn store_with_encrypted_device(key: &MasterKey) -> (Store, Device, Arc<YangContext>) {
    let store = Store::in_memory().must("store");
    let schema = schema();
    let id = DeviceId::new("chiffre").must("id");
    let digits = encrypt("admin", "s3cret", key, &id).must("encryption");
    let device = Device::new(
        "chiffre",
        "127.0.0.1",
        "profil-test",
        CredentialsSource::Digits(digits),
        "SHA256:test",
    )
    .must("device");
    Inventory::on(&store)
        .add(
            device.clone(),
            &["profil-test".into()],
            "alice",
            Timestamp(1),
        )
        .must("added");
    let mut tx = store.writing().must("tx");
    tx.add(DeviceChange::Config {
        device: id,
        base: None,
        difference: Difference::empty(Arc::clone(&schema)),
    })
    .must("config");
    tx.validate("alice".into(), "sync".into(), Timestamp(2))
        .must("commit");
    (store, device, schema)
}

fn settings() -> EffectiveSettings {
    EffectiveSettings {
        target: IdDatastore::Running,
        acquire_lock: false,
        validate: false,
        deletion: nos_data::merge::Deletion::Delete,
        default_operation: nos_data::merge::DefaultOperation::Merge,
        defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        read_filters: vec!["<conf xmlns=\"urn:t\"/>".to_owned()],
        strict_read_schema: false,
    }
}

#[tokio::test]
async fn sync_from_reads_encrypted_credentials_with_the_master_key() {
    let key = MasterKey::from_bytes([5; 32]);
    let (store, device, schema) = store_with_encrypted_device(&key);
    let users = Arc::new(Mutex::new(Vec::new()));
    let probe = Probe {
        users: Arc::clone(&users),
    };
    let settings = settings();

    // Without a key: a clear error, no connection attempt.
    let without = sync_from(
        &probe,
        &device,
        Some(&settings),
        &schema,
        &store,
        "alice",
        Timestamp(3),
    )
    .await;
    assert!(
        matches!(without, Err(DeviceError::AbsentMasterKey { .. })),
        "{without:?}"
    );
    assert!(users.lock().must("lock").is_empty());

    // With the key: the credentials are decrypted and the connection is attempted.
    let with = sync_from_with_key(
        &probe,
        &device,
        Some(&settings),
        &schema,
        &store,
        "alice",
        Timestamp(3),
        Some(&key),
    )
    .await;
    assert!(
        matches!(with, Err(DeviceError::Connection { .. })),
        "{with:?}"
    );
    assert_eq!(*users.lock().must("lock"), ["admin"]);
}

#[tokio::test]
async fn check_sync_reads_encrypted_credentials_with_the_master_key() {
    let key = MasterKey::from_bytes([5; 32]);
    let (store, device, schema) = store_with_encrypted_device(&key);
    let users = Arc::new(Mutex::new(Vec::new()));
    let probe = Probe {
        users: Arc::clone(&users),
    };
    let settings = settings();

    let without =
        verify_drifts_with_key(&probe, &device, Some(&settings), &schema, &store, None).await;
    assert!(
        matches!(without, Err(DeviceError::AbsentMasterKey { .. })),
        "{without:?}"
    );
    let with = verify_drifts_with_key(
        &probe,
        &device,
        Some(&settings),
        &schema,
        &store,
        Some(&key),
    )
    .await;
    assert!(
        matches!(with, Err(DeviceError::Connection { .. })),
        "{with:?}"
    );
    assert_eq!(*users.lock().must("lock"), ["admin"]);
}

/// Device that returns an empty configuration and announces no capability.
struct Silent {
    capabilities: Capabilities,
    settings: EffectiveSettings,
}

impl DeviceSession for Silent {
    fn capabilities(&self) -> &Capabilities {
        &self.capabilities
    }
    fn is_usable(&self) -> bool {
        true
    }
    fn settings(&self) -> Option<&EffectiveSettings> {
        Some(&self.settings)
    }
    async fn read_config(
        &mut self,
        _source: IdDatastore,
        _filter: Option<&Filter>,
    ) -> Result<Vec<u8>, ConnectionError> {
        Ok(Vec::new())
    }
    async fn read_state(&mut self, _filter: Option<&Filter>) -> Result<Vec<u8>, ConnectionError> {
        Ok(Vec::new())
    }
    async fn obtain_schema(
        &mut self,
        _identifier: &str,
        _version: Option<&str>,
        _format: &str,
    ) -> Result<String, ConnectionError> {
        Ok(String::new())
    }
    async fn edit(
        &mut self,
        _target: IdDatastore,
        _config: &[u8],
        _options: &OptionsEdition,
    ) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn confirmed_commit(
        &mut self,
        _timeout: Duration,
        _persist: Option<&str>,
    ) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn confirm_commit(&mut self, _persist_id: Option<&str>) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn cancel_commit(&mut self, _persist_id: Option<&str>) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn commit_confirmed_extended(
        &mut self,
        _timeout: Duration,
        _persist_id: &str,
        _new_token: Option<&str>,
    ) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn abandon(&mut self) -> Result<(), ConnectionError> {
        Ok(())
    }
    async fn close(self) -> Result<(), ConnectionError> {
        Ok(())
    }
}

#[test]
fn a_no_op_sync_does_not_take_the_store_write_lock() {
    let key = MasterKey::from_bytes([5; 32]);
    let (store, device, schema) = store_with_encrypted_device(&key);
    let settings = settings();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        // Another writer holds the redb write lock for the whole test.
        let guard = store.writing().must("write lock held");
        scope.spawn(|| {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .build()
                .must("runtime");
            let mut session = Silent {
                capabilities: Capabilities::default(),
                settings: settings.clone(),
            };
            let report = runtime.block_on(sync_on_session(
                &mut session,
                &device,
                Some(&settings),
                &schema,
                &store,
                "alice",
                Timestamp(9),
            ));
            let _ = sender.send(report.map(|r| (r.unchanged, r.version)));
        });
        let outcome = receiver.recv_timeout(Duration::from_secs(5));
        drop(guard);
        let report = outcome
            .must("a sync with nothing to write must not wait for the write lock")
            .must("sync succeeded");
        assert_eq!(report, (true, None));
    });
}

#[test]
fn offline_settings_of_a_non_netconf_profile_do_not_need_netconf_capabilities() {
    let yaml = "name: profil-gnmi\nbrand: test\nmodel: test\nfamily: test\n\
        support_level: simulateur\nrecognition: [\"gnmi-test\"]\n\
        modules: {source: get-schema, departure: [test]}\n\
        acquire_lock: false\nvalidate_before_commit: false\nread_filters: [\"<config/>\"]\n\
        timeouts: {connection_s: 1, response_s: 1}\n\
        write_strategy:\n  type: set-gnmi\n\
        transports:\n  - type: gnmi\n    read_paths: [\"/\"]\n";
    let profile = DeviceProfile::from_yaml(yaml).must("gNMI profile");
    let device = Device::new(
        "g1",
        "127.0.0.1",
        "profil-gnmi",
        CredentialsSource::Environment {
            user: "U".into(),
            password: "P".into(),
        },
        "SHA256:test",
    )
    .must("device");
    // No `<hello>` was ever stored: the NETCONF path would answer `UnknownCapabilities`.
    let settings = device
        .offline_settings(&profile)
        .must("settings come from the profile");
    assert!(!settings.validate);
    assert_eq!(settings.read_filters, ["<config/>"]);
}
