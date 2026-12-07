//! Integration tests for WP-F2-5: southbound onboarding one-shot CLI (`commands.rs`) and
//! interactive SSH CLI (`cli_interactive/{devices,session}.rs`).
//!
//! Security & cleanliness invariants enforced here:
//! - Zero `.unwrap()` / `.expect()`.
//! - Zero literal private-key PEM markers (`PUBLIC-2`); ephemeral Ed25519 keys are generated
//!   dynamically at runtime via [`nos_devices::authgroups::generate_ephemeral_ed25519_keypair`].

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use nos_connect::netconf_transport::generate_ephemeral_ed25519_keypair;
use nos_data::codec_json::{NodeOperation, OperationDirection, OperationTree};
use nos_data::merge::{DefaultOperation, apply_edition};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_devices::authgroups::{
    AuthgroupEntryInput, AuthgroupEntrySummary, AuthgroupName, AuthgroupStore, AuthgroupSummary,
    SecretBuffer,
};
use nos_devices::drifts::DriftReport;
use nos_devices::errors::DeviceError;
use nos_devices::identifiers::MasterKey;
use nos_devices::inventory::{CredentialsSource, Device, DeviceModification, Inventory};
use nos_devices::sync::SyncReport;
use nos_north::cli_interactive::devices::{
    self, AUTHGROUP_IDENTIFIERS_SENTINEL, AuthgroupSecretKind, DeviceField, DeviceLine,
};
use nos_north::cli_interactive::session::SessionCli;
use nos_north::commands::{
    Engine, ExitCode, OnboardingBatchHostKeyItem, OnboardingEngine, OnboardingHostKeyOutcome,
    execute_onboarding_with_env, is_onboarding_command, parse_arguments_onboarding,
    pre_resolve_onboarding_secrets_with_env,
};
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::netconf_server::session::TerminalParameters;
use nos_north::tls::{
    AccessAction, Authenticator, Core, Datastore, DeviceRequest, DeviceResult, FutureCore,
    Identity, InfoSession, Listener, ListenerLimits, ListenersContext, Method, NorthCommitOptions,
    NorthConfirmationState, NorthPlan, NorthboundCommitResult, NorthboundLock,
    NorthboundModification, NorthboundTarget, ReadVersion,
};
use nos_store::engine::{CommitNumber, DeviceId, Store, Timestamp};
use nos_store::history_log::{CommitSummary, DetailCommit};
use nos_txn::application::ApplicationReport;
use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
use nos_txn::tracked::UnfinishedTransaction;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
use nos_yang::schema::NodeKind;

fn ok<T, E: std::fmt::Display>(res: Result<T, E>, ctx: &str) -> T {
    match res {
        Ok(val) => val,
        Err(err) => panic!("{ctx}: {err}"),
    }
}

fn unique_temp_dir(label: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    let dir = std::env::temp_dir().join(format!(
        "nos-cli-f2-{label}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    ok(std::fs::create_dir_all(&dir), "create temp dir");
    dir
}

fn args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

// ---------------------------------------------------------------------------
// Store-backed OnboardingEngine test harness for one-shot CLI
// ---------------------------------------------------------------------------

struct StoreOnboardingEngine {
    store: Arc<Store>,
    master_key: MasterKey,
    profiles: Vec<String>,
    live_host_keys: Mutex<BTreeMap<String, String>>,
}

impl StoreOnboardingEngine {
    fn open() -> Self {
        let store = Arc::new(ok(Store::in_memory(), "open in-memory test redb store"));
        let master_key = MasterKey::from_bytes([0x42; 32]);
        Self {
            store,
            master_key,
            profiles: vec!["sros".to_owned(), "junos".to_owned()],
            live_host_keys: Mutex::new(BTreeMap::new()),
        }
    }

    fn set_live_host_key(&self, host: &str, port: u16, fingerprint: &str) {
        self.live_host_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(format!("{host}:{port}"), fingerprint.to_owned());
    }

    fn probe_sync(&self, host: &str, port: u16) -> Result<String, NorthError> {
        self.live_host_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&format!("{host}:{port}"))
            .cloned()
            .ok_or_else(|| NorthError::Usage {
                message: format!("no simulated SSH responder at {host}:{port}"),
            })
    }

    fn reconcile_one(
        &self,
        id: &DeviceId,
        replace: bool,
        author: &str,
    ) -> Result<OnboardingHostKeyOutcome, NorthError> {
        let inv = Inventory::on(&self.store);
        let dev = inv
            .obtain(id)
            .map_err(|e| NorthError::Device(Box::new(e)))?
            .ok_or_else(|| {
                NorthError::Device(Box::new(DeviceError::UnknownDevice { id: id.clone() }))
            })?;
        let probed = self.probe_sync(&dev.host, dev.port)?;
        let current = dev.fingerprint_host.trim();
        let unpinned =
            current.is_empty() || current == "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        if !unpinned && current == probed {
            return Ok(OnboardingHostKeyOutcome::Unchanged {
                fingerprint: probed,
            });
        }
        if !unpinned && !replace {
            return Ok(OnboardingHostKeyOutcome::ChangedRefused {
                expected: current.to_owned(),
                received: probed,
            });
        }
        let previous = (!unpinned).then(|| current.to_owned());
        let rotated = previous.is_some();
        inv.modify(
            id,
            DeviceModification {
                fingerprint_host: Some(probed.clone()),
                ..DeviceModification::default()
            },
            &self.profiles,
            author,
            Timestamp(1_700_000_000_000),
        )
        .map_err(|e| NorthError::Device(Box::new(e)))?;
        Ok(OnboardingHostKeyOutcome::Updated {
            fingerprint: probed,
            previous,
            rotated,
        })
    }
}

impl Engine for StoreOnboardingEngine {
    fn author_by_default(&self) -> String {
        "cli-test".to_owned()
    }

    async fn list_devices(&self) -> Result<Vec<Device>, NorthError> {
        Inventory::on(&self.store)
            .list_entries()
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn add_device(&self, device: Device, author: &str) -> Result<CommitNumber, NorthError> {
        if let CredentialsSource::Authgroup(ag) = &device.identifiers {
            let name = AuthgroupName::new(ag).map_err(|e| NorthError::Device(Box::new(e)))?;
            let exists = AuthgroupStore::on(&self.store)
                .get_summary(&name)
                .map_err(|e| NorthError::Device(Box::new(e)))?
                .is_some();
            if !exists {
                return Err(NorthError::Device(Box::new(
                    DeviceError::UnknownAuthgroup {
                        device: Some(device.id.clone()),
                        authgroup: ag.clone(),
                    },
                )));
            }
        }
        Inventory::on(&self.store)
            .add(device, &self.profiles, author, Timestamp(1_700_000_000_000))
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn add_device_with_ned_id(
        &self,
        device: Device,
        ned_id: &str,
        author: &str,
    ) -> Result<CommitNumber, NorthError> {
        Inventory::on(&self.store)
            .add_with_ned_id(
                device,
                ned_id,
                &self.profiles,
                author,
                Timestamp(1_700_000_000_000),
            )
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn remove_device(&self, id: &DeviceId, author: &str) -> Result<CommitNumber, NorthError> {
        Inventory::on(&self.store)
            .remove(id, author, Timestamp(1_700_000_000_000))
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn load_models(
        &self,
        _id: &DeviceId,
        _author: &str,
    ) -> Result<Arc<YangContext>, NorthError> {
        Err(NorthError::Usage {
            message: "unused in CLI onboarding tests".to_owned(),
        })
    }

    async fn models(&self, _id: &DeviceId) -> Result<Arc<YangContext>, NorthError> {
        Err(NorthError::Usage {
            message: "unused in CLI onboarding tests".to_owned(),
        })
    }

    async fn sync_from(&self, _id: &DeviceId, _author: &str) -> Result<SyncReport, NorthError> {
        Err(NorthError::Usage {
            message: "unused in CLI onboarding tests".to_owned(),
        })
    }

    async fn close_transactions(
        &self,
        _id: &DeviceId,
        _author: &str,
        _reason: &str,
    ) -> Result<Vec<CommitNumber>, NorthError> {
        Ok(Vec::new())
    }

    async fn transactions_to_resolve(
        &self,
        _id: &DeviceId,
    ) -> Result<Vec<UnfinishedTransaction>, NorthError> {
        Ok(Vec::new())
    }

    async fn verify_drifts(&self, _id: &DeviceId) -> Result<DriftReport, NorthError> {
        Err(NorthError::Usage {
            message: "unused in CLI onboarding tests".to_owned(),
        })
    }

    async fn drift_detail(&self, _id: &DeviceId) -> Option<String> {
        None
    }

    async fn read_config(
        &self,
        _id: &DeviceId,
        _version: Option<CommitNumber>,
    ) -> Result<Option<DataTree>, NorthError> {
        Ok(None)
    }

    async fn compute_plan(
        &self,
        _id: &DeviceId,
        _target: ModificationTarget,
    ) -> Result<Plan, NorthError> {
        Err(NorthError::Usage {
            message: "unused in CLI onboarding tests".to_owned(),
        })
    }

    async fn apply_plan(
        &self,
        _plan: &Plan,
        _fingerprint: Option<PlanFingerprint>,
        _message: &str,
        _author: &str,
    ) -> Result<ApplicationReport, NorthError> {
        Err(NorthError::Usage {
            message: "unused in CLI onboarding tests".to_owned(),
        })
    }

    async fn log(&self, _device: Option<&DeviceId>) -> Result<Vec<CommitSummary>, NorthError> {
        Ok(Vec::new())
    }

    async fn detail_commit(
        &self,
        _number_value: CommitNumber,
    ) -> Result<Option<DetailCommit>, NorthError> {
        Ok(None)
    }
}

impl OnboardingEngine for StoreOnboardingEngine {
    async fn list_authgroups(&self) -> Result<Vec<AuthgroupSummary>, NorthError> {
        AuthgroupStore::on(&self.store)
            .list_summaries()
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn get_authgroup(&self, name: &str) -> Result<Option<AuthgroupSummary>, NorthError> {
        let ag = AuthgroupName::new(name).map_err(|e| NorthError::Device(Box::new(e)))?;
        AuthgroupStore::on(&self.store)
            .get_summary(&ag)
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn upsert_authgroup_entry(
        &self,
        name: &str,
        umap_user: Option<&str>,
        entry: AuthgroupEntryInput,
        author: &str,
    ) -> Result<(CommitNumber, AuthgroupSummary), NorthError> {
        let ag = AuthgroupName::new(name).map_err(|e| NorthError::Device(Box::new(e)))?;
        AuthgroupStore::on(&self.store)
            .upsert_entry(
                &ag,
                umap_user,
                entry,
                &self.master_key,
                author,
                Timestamp(1_700_000_000_000),
            )
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn delete_authgroup(
        &self,
        name: &str,
        force: bool,
        author: &str,
    ) -> Result<Option<CommitNumber>, NorthError> {
        let ag = AuthgroupName::new(name).map_err(|e| NorthError::Device(Box::new(e)))?;
        AuthgroupStore::on(&self.store)
            .delete(&ag, force, author, Timestamp(1_700_000_000_000))
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn set_device_authgroup(
        &self,
        id: &DeviceId,
        authgroup: &str,
        author: &str,
    ) -> Result<Option<CommitNumber>, NorthError> {
        let ag = AuthgroupName::new(authgroup).map_err(|e| NorthError::Device(Box::new(e)))?;
        let exists = AuthgroupStore::on(&self.store)
            .get_summary(&ag)
            .map_err(|e| NorthError::Device(Box::new(e)))?
            .is_some();
        if !exists {
            return Err(NorthError::Device(Box::new(
                DeviceError::UnknownAuthgroup {
                    device: Some(id.clone()),
                    authgroup: authgroup.to_owned(),
                },
            )));
        }
        Inventory::on(&self.store)
            .modify(
                id,
                DeviceModification {
                    identifiers: Some(CredentialsSource::Authgroup(authgroup.to_owned())),
                    ..DeviceModification::default()
                },
                &self.profiles,
                author,
                Timestamp(1_700_000_000_000),
            )
            .map_err(|e| NorthError::Device(Box::new(e)))
    }

    async fn probe_device_host_key(
        &self,
        host: &str,
        port: u16,
        _profile: &str,
    ) -> Result<String, NorthError> {
        self.probe_sync(host, port)
    }

    async fn fetch_device_host_key(
        &self,
        id: &DeviceId,
        replace: bool,
        author: &str,
    ) -> Result<OnboardingHostKeyOutcome, NorthError> {
        self.reconcile_one(id, replace, author)
    }

    async fn fetch_devices_host_keys(
        &self,
        devices: &[DeviceId],
        replace: bool,
        _max_parallel: usize,
        author: &str,
    ) -> Result<Vec<OnboardingBatchHostKeyItem>, NorthError> {
        let targets: Vec<DeviceId> = if devices.is_empty() {
            Inventory::on(&self.store)
                .list_entries()
                .map_err(|e| NorthError::Device(Box::new(e)))?
                .into_iter()
                .map(|d| d.id)
                .collect()
        } else {
            devices.to_vec()
        };
        let mut items = Vec::with_capacity(targets.len());
        for dev_id in targets {
            let outcome = self
                .reconcile_one(&dev_id, replace, author)
                .map_err(|e| e.to_string());
            items.push(OnboardingBatchHostKeyItem {
                device: dev_id,
                outcome,
            });
        }
        Ok(items)
    }
}

#[tokio::test]
async fn cli_one_shot_rejects_inline_secrets_without_echoing_secret_values() {
    let engine = StoreOnboardingEngine::open();
    let leaked_secret = "S3cr3tInlineLeakValue99!";

    let forbidden_cases: Vec<Vec<String>> = vec![
        args(&[
            "authgroup",
            "set",
            "prod",
            "--remote-user",
            "netops",
            "--password",
            leaked_secret,
        ]),
        args(&[
            "authgroup",
            "set",
            "prod",
            "--remote-user",
            "netops",
            &format!("--remote-password={leaked_secret}"),
        ]),
        args(&[
            "authgroup",
            "set",
            "prod",
            "--remote-user",
            "netops",
            "--ssh-key",
            leaked_secret,
        ]),
        args(&[
            "authgroup",
            "set",
            "prod",
            "--remote-user",
            "netops",
            "--passphrase",
            leaked_secret,
        ]),
        args(&[
            "authgroup",
            "set",
            "prod",
            "--remote-user",
            "netops",
            leaked_secret,
        ]),
        args(&[
            "device",
            "pe1",
            "add",
            "--host",
            "192.0.2.1",
            "--profile",
            "sros",
            "--password",
            leaked_secret,
        ]),
    ];

    let empty_env = |_k: &str| -> Option<String> { None };
    for cmd in &forbidden_cases {
        assert!(
            is_onboarding_command(cmd),
            "expected onboarding command detection for {cmd:?}"
        );
        let parse_err = match parse_arguments_onboarding(cmd) {
            Err(err) => err,
            Ok(parsed) => panic!("inline secret command should be rejected, got {parsed:?}"),
        };
        assert_eq!(parse_err.exit_code(), ExitCode::Usage);
        let err_msg = parse_err.to_string();
        assert!(
            !err_msg.contains(leaked_secret),
            "parser error leaked inline secret: {err_msg}"
        );

        let pre_err = match pre_resolve_onboarding_secrets_with_env(
            cmd,
            &mut Cursor::new(Vec::<u8>::new()),
            &empty_env,
        ) {
            Err(err) => err,
            Ok(_) => panic!("pre-resolution must reject inline secret"),
        };
        assert!(!pre_err.to_string().contains(leaked_secret));

        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let code = execute_onboarding_with_env(
            cmd,
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &empty_env,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(code, ExitCode::Usage);
        let stdout_s = String::from_utf8_lossy(&out);
        let stderr_s = String::from_utf8_lossy(&err_buf);
        assert!(!stdout_s.contains(leaked_secret), "{stdout_s}");
        assert!(!stderr_s.contains(leaked_secret), "{stderr_s}");
    }
}

#[tokio::test]
async fn cli_one_shot_authgroup_lifecycle_stdin_env_file_permissions_and_in_use_guard() {
    let dir = unique_temp_dir("lifecycle");
    let engine = StoreOnboardingEngine::open();
    let host_fp = "SHA256:AbCdEf0123456789AbCdEf0123456789AbCdEf01234";
    engine.set_live_host_key("198.51.100.10", 830, host_fp);

    let (ephemeral_openssh, _pub_str, expected_pub_fp) = ok(
        generate_ephemeral_ed25519_keypair("f2-cli-lifecycle", None),
        "generate runtime ephemeral Ed25519 key",
    );
    let key_file = dir.join("ephemeral_ssh_material.txt");
    ok(
        std::fs::write(&key_file, ephemeral_openssh.as_str()),
        "write temporary ssh material",
    );

    let stdin_pw = "SuperS3cr3tStdinPassword!";
    let env_map: BTreeMap<String, String> = BTreeMap::from([(
        "NOS_TEST_BACKUP_PW".to_owned(),
        "EnvFallbackS3cr3t!".to_owned(),
    )]);
    let env_lookup = |k: &str| env_map.get(k).cloned();

    // 1. On Unix, world-readable (0644) secret file must be rejected before onboarding.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ok(
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)),
            "chmod 0644",
        );
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let cmd = vec![
            "authgroup".to_owned(),
            "set".to_owned(),
            "prod-ag".to_owned(),
            "--remote-user".to_owned(),
            "netops".to_owned(),
            "--ssh-key-file".to_owned(),
            key_file.to_string_lossy().into_owned(),
        ];
        let code = execute_onboarding_with_env(
            &cmd,
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(code, ExitCode::Usage);
        let stderr_s = String::from_utf8_lossy(&err_buf);
        assert!(
            stderr_s.contains("0600") || stderr_s.contains("permissions"),
            "{stderr_s}"
        );
        ok(
            std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o600)),
            "chmod 0600",
        );
    }

    // 2. Create `prod-ag` default-map via `--password-stdin`.
    {
        let cmd = args(&[
            "authgroup",
            "set",
            "prod-ag",
            "--remote-user",
            "netops",
            "--password-stdin",
        ]);
        let parsed = ok(parse_arguments_onboarding(&cmd), "parse authgroup set");
        let debug_repr = format!("{parsed:?}");
        assert!(!debug_repr.contains(stdin_pw));

        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let code = execute_onboarding_with_env(
            &cmd,
            &engine,
            &mut Cursor::new(format!("{stdin_pw}\n").into_bytes()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(
            code,
            ExitCode::Success,
            "stderr: {}",
            String::from_utf8_lossy(&err_buf)
        );
        let stdout_s = String::from_utf8_lossy(&out);
        assert!(stdout_s.contains("prod-ag"), "{stdout_s}");
        assert!(!stdout_s.contains(stdin_pw), "{stdout_s}");
    }

    // 3. Add `--umap alice` entry with `--ssh-key-file` + `--password-env` fallback.
    {
        let cmd = vec![
            "authgroup".to_owned(),
            "set".to_owned(),
            "prod-ag".to_owned(),
            "--umap".to_owned(),
            "alice".to_owned(),
            "--remote-user".to_owned(),
            "alice-netops".to_owned(),
            "--ssh-key-file".to_owned(),
            key_file.to_string_lossy().into_owned(),
            "--password-env".to_owned(),
            "NOS_TEST_BACKUP_PW".to_owned(),
        ];
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let code = execute_onboarding_with_env(
            &cmd,
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(
            code,
            ExitCode::Success,
            "stderr: {}",
            String::from_utf8_lossy(&err_buf)
        );
        let stdout_s = String::from_utf8_lossy(&out);
        assert!(stdout_s.contains(&expected_pub_fp), "{stdout_s}");
    }

    // 4. `authgroup list` and `authgroup show prod-ag` expose metadata & fingerprint, zero secrets.
    for sub in [
        &["authgroup", "list"][..],
        &["authgroup", "show", "prod-ag"][..],
    ] {
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let code = execute_onboarding_with_env(
            &args(sub),
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(code, ExitCode::Success);
        let stdout_s = String::from_utf8_lossy(&out);
        assert!(stdout_s.contains("prod-ag"), "{stdout_s}");
        assert!(!stdout_s.contains(stdin_pw), "{stdout_s}");
        assert!(!stdout_s.contains("EnvFallbackS3cr3t!"), "{stdout_s}");
        if sub.get(1) == Some(&"show") {
            assert!(stdout_s.contains(&expected_pub_fp), "{stdout_s}");
            assert!(stdout_s.contains("umap[alice]"), "{stdout_s}");
        }
    }

    // 5. Onboard `pe1` with `--authgroup prod-ag --fetch-host-keys`.
    {
        let cmd = args(&[
            "device",
            "pe1",
            "add",
            "--host",
            "198.51.100.10",
            "--port",
            "830",
            "--profile",
            "sros",
            "--authgroup",
            "prod-ag",
            "--fetch-host-keys",
        ]);
        assert!(is_onboarding_command(&cmd));
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let code = execute_onboarding_with_env(
            &cmd,
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(
            code,
            ExitCode::Success,
            "stderr: {}",
            String::from_utf8_lossy(&err_buf)
        );
        let stdout_s = String::from_utf8_lossy(&out);
        assert!(stdout_s.contains(host_fp), "{stdout_s}");
    }

    // 6. `authgroup remove prod-ag` without `--force` is refused because `pe1` references it;
    // with `--force` it succeeds.
    {
        let mut out = Vec::new();
        let mut err_buf = Vec::new();
        let code_blocked = execute_onboarding_with_env(
            &args(&["authgroup", "remove", "prod-ag"]),
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(code_blocked, ExitCode::Usage);
        let stderr_s = String::from_utf8_lossy(&err_buf);
        assert!(stderr_s.contains("pe1"), "{stderr_s}");

        out.clear();
        err_buf.clear();
        let code_forced = execute_onboarding_with_env(
            &args(&["authgroup", "remove", "prod-ag", "--force"]),
            &engine,
            &mut Cursor::new(Vec::<u8>::new()),
            &env_lookup,
            &mut out,
            &mut err_buf,
        )
        .await;
        assert_eq!(code_forced, ExitCode::Success);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn cli_one_shot_fetch_host_keys_tofu_refusal_exit_3_rotation_and_batch() {
    let engine = StoreOnboardingEngine::open();
    let empty_env = |_k: &str| -> Option<String> { None };

    let fp_initial = "SHA256:1111111111111111111111111111111111111111111";
    let fp_rotated = "SHA256:2222222222222222222222222222222222222222222";
    engine.set_live_host_key("198.51.100.21", 830, fp_initial);

    // Seed an authgroup and a device with unpinned placeholder fingerprint.
    let _ = ok(
        engine
            .upsert_authgroup_entry(
                "ops",
                None,
                AuthgroupEntryInput {
                    remote_name: "admin".to_owned(),
                    remote_password: Some(nos_devices::authgroups::SecretBuffer::new("pw")),
                    remote_secondary_password: None,
                    ssh_private_key_pem: None,
                    ssh_passphrase: None,
                },
                "admin",
            )
            .await,
        "seed ops authgroup",
    );
    let unpinned_dev = ok(
        Device::new(
            "pe2",
            "198.51.100.21",
            "sros",
            CredentialsSource::Authgroup("ops".to_owned()),
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
        "new unpinned device",
    );
    let _ = ok(engine.add_device(unpinned_dev, "admin").await, "add pe2");

    // 1. Initial TOFU fetch pins `fp_initial` -> ExitCode::Success (0).
    let mut out = Vec::new();
    let mut err_buf = Vec::new();
    let code1 = execute_onboarding_with_env(
        &args(&["device", "pe2", "fetch-host-keys"]),
        &engine,
        &mut Cursor::new(Vec::<u8>::new()),
        &empty_env,
        &mut out,
        &mut err_buf,
    )
    .await;
    assert_eq!(code1, ExitCode::Success);
    assert!(String::from_utf8_lossy(&out).contains("recorded"));

    // 2. Second fetch with same key -> `unchanged`, ExitCode::Success (0).
    out.clear();
    err_buf.clear();
    let code2 = execute_onboarding_with_env(
        &args(&["device", "pe2", "fetch-host-keys"]),
        &engine,
        &mut Cursor::new(Vec::<u8>::new()),
        &empty_env,
        &mut out,
        &mut err_buf,
    )
    .await;
    assert_eq!(code2, ExitCode::Success);
    assert!(String::from_utf8_lossy(&out).contains("unchanged"));

    // 3. Remote key changes without `--replace` -> refused with ExitCode::Device.
    engine.set_live_host_key("198.51.100.21", 830, fp_rotated);
    out.clear();
    err_buf.clear();
    let code_mitm = execute_onboarding_with_env(
        &args(&["device", "pe2", "fetch-host-keys"]),
        &engine,
        &mut Cursor::new(Vec::<u8>::new()),
        &empty_env,
        &mut out,
        &mut err_buf,
    )
    .await;
    assert_eq!(code_mitm, ExitCode::Device);
    assert!(String::from_utf8_lossy(&err_buf).contains("refused by strict TOFU"));

    // Batch `devices fetch-host-keys` without `--replace` also returns ExitCode::Device.
    out.clear();
    err_buf.clear();
    let batch_mitm = execute_onboarding_with_env(
        &args(&["devices", "fetch-host-keys", "--max-parallel", "4"]),
        &engine,
        &mut Cursor::new(Vec::<u8>::new()),
        &empty_env,
        &mut out,
        &mut err_buf,
    )
    .await;
    assert_eq!(batch_mitm, ExitCode::Device);
    assert!(String::from_utf8_lossy(&err_buf).contains("changed-refused"));

    // 4. Explicit `--replace` rotates and succeeds (0).
    out.clear();
    err_buf.clear();
    let code_rot = execute_onboarding_with_env(
        &args(&["device", "pe2", "fetch-host-keys", "--replace"]),
        &engine,
        &mut Cursor::new(Vec::<u8>::new()),
        &empty_env,
        &mut out,
        &mut err_buf,
    )
    .await;
    assert_eq!(code_rot, ExitCode::Success);
    assert!(String::from_utf8_lossy(&out).contains("rotated"));
}

// ---------------------------------------------------------------------------
// Interactive SSH CLI (`SessionCli`) test harness
// ---------------------------------------------------------------------------

const INTERACTIVE_YANG_TAILF_NCS: &str = r#"
module tailf-ncs {
  yang-version 1.1;
  namespace "http://tail-f.com/ns/ncs";
  prefix ncs;

  container devices {
    list device {
      key name;
      leaf name { type string; }
      leaf address { type string; }
      leaf port { type uint16; }
      leaf authgroup { type string; }
    }
    container authgroups {
      list group {
        key name;
        leaf name { type string; }
        container default-map {
          leaf remote-name { type string; }
          leaf remote-password { type string; }
          leaf private-key { type string; }
          leaf passphrase { type string; }
          leaf password-configured { type boolean; config false; }
          leaf ssh-key-configured { type boolean; config false; }
          leaf ssh-key-algorithm { type string; config false; }
          leaf ssh-key-fingerprint { type string; config false; }
        }
        list user {
          key name;
          leaf name { type string; }
          leaf remote-name { type string; }
          leaf remote-password { type string; }
          leaf private-key { type string; }
          leaf passphrase { type string; }
          leaf password-configured { type boolean; config false; }
          leaf ssh-key-configured { type boolean; config false; }
          leaf ssh-key-algorithm { type string; config false; }
          leaf ssh-key-fingerprint { type string; config false; }
        }
      }
    }
  }
}
"#;

const INTERACTIVE_YANG_ONBOARDING: &str = r#"
module nos-onboarding {
  yang-version 1.1;
  namespace "urn:nos:onboarding";
  prefix onb;

  rpc fetch-host-keys {
    input {
      leaf-list device { type string; }
      leaf replace { type boolean; default false; }
      leaf max-parallel { type uint16; default 16; }
    }
    output {
      list fetch-result {
        key device;
        leaf device { type string; }
        leaf result { type string; }
        leaf fingerprint { type string; }
        leaf info { type string; }
      }
    }
  }
}
"#;

type RunningAuthgroupsMap = BTreeMap<
    String,
    (
        AuthgroupEntrySummary,
        BTreeMap<String, AuthgroupEntrySummary>,
    ),
>;

struct InteractiveOnboardingCore {
    schema: Arc<YangContext>,
    candidate_tree: Mutex<DataTree>,
    running_authgroups: Mutex<RunningAuthgroupsMap>,
    captured_secret_leaves: Mutex<Vec<(String, String)>>,
    device_requests: Mutex<Vec<DeviceRequest>>,
    rpc_calls: Mutex<Vec<(Vec<String>, bool)>>,
}

impl InteractiveOnboardingCore {
    fn new() -> Arc<Self> {
        let schema = Arc::new(ok(
            ContextBuilder::new()
                .add_module_text(INTERACTIVE_YANG_TAILF_NCS, FormatSource::Yang)
                .and_then(|b| b.add_module_text(INTERACTIVE_YANG_ONBOARDING, FormatSource::Yang))
                .and_then(ContextBuilder::compile),
            "compile interactive test YANG schema",
        ));
        let candidate_tree = DataTree::new(Arc::clone(&schema));
        Arc::new(Self {
            schema,
            candidate_tree: Mutex::new(candidate_tree),
            running_authgroups: Mutex::new(BTreeMap::new()),
            captured_secret_leaves: Mutex::new(Vec::new()),
            device_requests: Mutex::new(Vec::new()),
            rpc_calls: Mutex::new(Vec::new()),
        })
    }
}

struct AllowAllAuth;

impl Authenticator for AllowAllAuth {
    fn verify_password(
        &self,
        user: &str,
        _password: &str,
        address: std::net::IpAddr,
        listener: Listener,
    ) -> Result<Identity, NorthError> {
        Ok(Identity::new_value(
            user,
            Method::Password,
            address,
            listener,
        ))
    }

    fn verify_public_key(
        &self,
        _user: &str,
        _openssh_key: &str,
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Usage {
            message: "unused".to_owned(),
        })
    }

    fn identity_from_certificate(
        &self,
        _der: &[u8],
        _address: std::net::IpAddr,
        _listener: Listener,
    ) -> Result<Identity, NorthError> {
        Err(NorthError::Usage {
            message: "unused".to_owned(),
        })
    }
}

impl Core for InteractiveOnboardingCore {
    fn schema_server(&self) -> Arc<YangContext> {
        Arc::clone(&self.schema)
    }

    fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
        let s = Arc::clone(&self.schema);
        Box::pin(async move { Ok(s) })
    }

    fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
        Box::pin(async { Ok(vec![ok(DeviceId::new("r1"), "r1")]) })
    }

    fn read_config(
        &self,
        _identity: &Identity,
        datastore: Datastore,
        _target: &NorthboundTarget,
        _version: ReadVersion,
    ) -> FutureCore<'_, Option<DataTree>> {
        let mut tree = if datastore == Datastore::Candidate {
            self.candidate_tree
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone()
        } else {
            DataTree::new(Arc::clone(&self.schema))
        };
        let groups = self
            .running_authgroups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        for (group, (def, umaps)) in groups {
            let base = format!("/tailf-ncs:devices/authgroups/group[name='{group}']");
            if let Ok(p) = DataPath::parse(&format!("{base}/name")) {
                let _ = tree.define_text(&p, &group);
            }
            for (suffix, val) in [
                ("remote-name", def.remote_name.as_str()),
                (
                    "password-configured",
                    if def.has_password { "true" } else { "false" },
                ),
                (
                    "ssh-key-configured",
                    if def.has_ssh_key { "true" } else { "false" },
                ),
            ] {
                if !val.is_empty()
                    && let Ok(p) = DataPath::parse(&format!("{base}/default-map/{suffix}"))
                {
                    let _ = tree.define_text(&p, val);
                }
            }
            if let Some(algo) = def.ssh_key_algorithm.as_deref()
                && let Ok(p) = DataPath::parse(&format!("{base}/default-map/ssh-key-algorithm"))
            {
                let _ = tree.define_text(&p, algo);
            }
            if let Some(fp) = def.ssh_public_key_fingerprint.as_deref()
                && let Ok(p) = DataPath::parse(&format!("{base}/default-map/ssh-key-fingerprint"))
            {
                let _ = tree.define_text(&p, fp);
            }
            for (u, u_sum) in umaps {
                let ubase = format!("{base}/user[name='{u}']");
                if let Ok(p) = DataPath::parse(&format!("{ubase}/name")) {
                    let _ = tree.define_text(&p, &u);
                }
                if !u_sum.remote_name.is_empty()
                    && let Ok(p) = DataPath::parse(&format!("{ubase}/remote-name"))
                {
                    let _ = tree.define_text(&p, &u_sum.remote_name);
                }
                if let Ok(p) = DataPath::parse(&format!("{ubase}/ssh-key-configured")) {
                    let _ = tree.define_text(&p, if u_sum.has_ssh_key { "true" } else { "false" });
                }
                if let Some(algo) = u_sum.ssh_key_algorithm.as_deref()
                    && let Ok(p) = DataPath::parse(&format!("{ubase}/ssh-key-algorithm"))
                {
                    let _ = tree.define_text(&p, algo);
                }
                if let Some(fp) = u_sum.ssh_public_key_fingerprint.as_deref()
                    && let Ok(p) = DataPath::parse(&format!("{ubase}/ssh-key-fingerprint"))
                {
                    let _ = tree.define_text(&p, fp);
                }
            }
        }
        Box::pin(async move { Ok(Some(tree)) })
    }

    fn read_state(
        &self,
        identity: &Identity,
        target: &NorthboundTarget,
    ) -> FutureCore<'_, Option<DataTree>> {
        self.read_config(identity, Datastore::Running, target, ReadVersion::Current)
    }

    fn prepare_plan(
        &self,
        _identity: &Identity,
        _modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, NorthPlan> {
        Box::pin(async {
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::OperationNotSupported,
                path: None,
                message: "unused".to_owned(),
                app_tag: None,
                info: Vec::new(),
            })
        })
    }

    fn prepare_candidate_plan(&self, _identity: &Identity) -> FutureCore<'_, NorthPlan> {
        let empty = DataTree::new(Arc::clone(&self.schema));
        let diff = ok(nos_data::diff::diff(&empty, &empty), "empty diff");
        let fp = PlanFingerprint::from_bytes([0x11; 32]);
        let plan = Plan {
            id: nos_txn::tracked::IdTransaction::new(),
            device: ok(DeviceId::new("onboarding"), "plan device"),
            version_base: CommitNumber(0),
            target: nos_data::tree::IdDatastore::Running,
            difference: diff,
            desired: empty,
            revision_sent: nos_data::merge::Edition::new_value(Arc::clone(&self.schema)),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: fp,
            default_operation: DefaultOperation::Merge,
            fingerprint_schema: self.schema.fingerprint(),
            defaults_mode: nos_data::defaults::DefaultMode::Explicit,
        };
        Box::pin(async move {
            Ok(NorthPlan {
                plan,
                fingerprint: fp,
                devices: Vec::new(),
                empty: false,
            })
        })
    }

    fn apply_plan(
        &self,
        _identity: &Identity,
        plan: &NorthPlan,
        _options: &NorthCommitOptions,
    ) -> FutureCore<'_, NorthboundCommitResult> {
        let tx_id = plan.plan.id;
        // Promote intercepted candidate authgroup metadata into running summary without storing secrets!
        let cand = self
            .candidate_tree
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let mut running = self
            .running_authgroups
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let captured = self
            .captured_secret_leaves
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Ok(ag_root) = DataPath::parse("/tailf-ncs:devices/authgroups")
            && let Some(view) = cand.obtain(&ag_root)
        {
            for g in view.children() {
                let name = g
                    .children()
                    .into_iter()
                    .find(|c| c.name() == "name")
                    .and_then(|c| c.value())
                    .map(DataValue::canonical_form)
                    .unwrap_or_default();
                if name.is_empty() {
                    continue;
                }
                let entry = running.entry(name.clone()).or_insert_with(|| {
                    (
                        AuthgroupEntrySummary {
                            remote_name: String::new(),
                            has_password: false,
                            has_secondary_password: false,
                            has_ssh_key: false,
                            has_ssh_passphrase: false,
                            ssh_key_algorithm: None,
                            ssh_public_key_fingerprint: None,
                        },
                        BTreeMap::new(),
                    )
                });
                for c in g.children() {
                    if c.name() == "default-map" {
                        if let Some(rn) = c
                            .children()
                            .into_iter()
                            .find(|l| l.name() == "remote-name")
                            .and_then(|l| l.value())
                        {
                            entry.0.remote_name = rn.canonical_form();
                        }
                    } else if c.name() == "user" {
                        let uname = c
                            .children()
                            .into_iter()
                            .find(|l| l.name() == "name")
                            .and_then(|l| l.value())
                            .map(DataValue::canonical_form)
                            .unwrap_or_default();
                        if !uname.is_empty() {
                            let u_entry =
                                entry
                                    .1
                                    .entry(uname)
                                    .or_insert_with(|| AuthgroupEntrySummary {
                                        remote_name: "alice-ops".to_owned(),
                                        has_password: false,
                                        has_secondary_password: false,
                                        has_ssh_key: false,
                                        has_ssh_passphrase: false,
                                        ssh_key_algorithm: None,
                                        ssh_public_key_fingerprint: None,
                                    });
                            if let Some(rn) = c
                                .children()
                                .into_iter()
                                .find(|l| l.name() == "remote-name")
                                .and_then(|l| l.value())
                            {
                                u_entry.remote_name = rn.canonical_form();
                            }
                        }
                    }
                }
            }
        }
        for (path, secret_val) in &captured {
            if path.contains("group[name='prod']/default-map/remote-password")
                && let Some((def, _)) = running.get_mut("prod")
            {
                def.has_password = !secret_val.is_empty();
            }
            if path.contains("group[name='prod']/user[name='alice']/private-key") {
                let tmp_store = ok(Store::in_memory(), "temp store");
                let tmp_mk = MasterKey::from_bytes([0x55; 32]);
                let ag_name = ok(AuthgroupName::new("prod"), "prod");
                if let Ok((_, summary)) = AuthgroupStore::on(&tmp_store).upsert_entry(
                    &ag_name,
                    Some("alice"),
                    AuthgroupEntryInput {
                        remote_name: "alice-ops".to_owned(),
                        remote_password: None,
                        remote_secondary_password: None,
                        ssh_private_key_pem: Some(SecretBuffer::new(secret_val.clone())),
                        ssh_passphrase: None,
                    },
                    &tmp_mk,
                    "alice",
                    Timestamp(1_700_000_000_000),
                ) && let Some(u_sum) = summary.umap.get("alice")
                {
                    let entry = running.entry("prod".to_owned()).or_insert_with(|| {
                        (
                            AuthgroupEntrySummary {
                                remote_name: String::new(),
                                has_password: false,
                                has_secondary_password: false,
                                has_ssh_key: false,
                                has_ssh_passphrase: false,
                                ssh_key_algorithm: None,
                                ssh_public_key_fingerprint: None,
                            },
                            BTreeMap::new(),
                        )
                    });
                    entry.1.insert("alice".to_owned(), u_sum.clone());
                }
            }
        }
        *self
            .candidate_tree
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = DataTree::new(Arc::clone(&self.schema));
        Box::pin(async move {
            Ok(NorthboundCommitResult {
                transaction: tx_id,
                version: Some(CommitNumber(1)),
                queue_id: None,
                plan_text: None,
            })
        })
    }

    fn modify_candidate(
        &self,
        _identity: &Identity,
        modifications: Vec<NorthboundModification>,
    ) -> FutureCore<'_, ()> {
        let mut tree = self
            .candidate_tree
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut secrets = self
            .captured_secret_leaves
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for m in modifications {
            if let ModificationTarget::Edition(ed) = m.target {
                // Capture secret leaves separately so they never sit in `candidate_tree`.
                fn walk(
                    node: &nos_data::merge::NodeEdition,
                    out: &mut Vec<(String, String)>,
                ) -> bool {
                    let last = node.path.steps().last().map(|s| s.name.as_str());
                    if matches!(last, Some("remote-password" | "private-key" | "passphrase")) {
                        if let Some(val) = &node.value {
                            out.push((node.path.to_string(), val.canonical_form()));
                        }
                        return true;
                    }
                    for c in &node.children {
                        if walk(c, out) {
                            return true;
                        }
                    }
                    false
                }
                let mut had_secret = false;
                for r in &ed.roots {
                    had_secret |= walk(r, &mut secrets);
                }
                if !had_secret {
                    let _ = apply_edition(&mut tree, &ed, DefaultOperation::Merge);
                }
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn cancel_candidate(&self, _identity: &Identity) -> FutureCore<'_, ()> {
        *self
            .candidate_tree
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = DataTree::new(Arc::clone(&self.schema));
        Box::pin(async { Ok(()) })
    }

    fn set_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn release_lock(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn session_terminated(&self, _session: u32) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
        Box::pin(async { Ok(None) })
    }

    fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
        Box::pin(async { Ok(None) })
    }

    fn confirm(&self, _identity: &Identity, _persist_id: Option<&str>) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn cancel_confirmation(
        &self,
        _identity: &Identity,
        _persist_id: Option<&str>,
    ) -> FutureCore<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn execute_operation(
        &self,
        _identity: &Identity,
        _device: Option<&DeviceId>,
        entry: OperationTree,
    ) -> FutureCore<'_, Option<OperationTree>> {
        let mut devs = Vec::new();
        let mut replace = false;
        for n in &entry.nodes {
            match n {
                NodeOperation::ListLeaf { node, value }
                    if entry
                        .schema
                        .node_by_id(*node)
                        .is_some_and(|ns| ns.name() == "device") =>
                {
                    devs.push(value.canonical_form());
                }
                NodeOperation::Leaf { node, value }
                    if entry
                        .schema
                        .node_by_id(*node)
                        .is_some_and(|ns| ns.name() == "replace") =>
                {
                    replace = value.canonical_form() == "true";
                }
                _ => {}
            }
        }
        self.rpc_calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((devs.clone(), replace));

        let target_devs = if devs.is_empty() {
            vec!["r1".to_owned()]
        } else {
            devs
        };
        let rpc_node = ok(
            entry.schema.node("/nos-onboarding:fetch-host-keys"),
            "rpc node",
        );
        let out_node = rpc_node
            .children()
            .into_iter()
            .find(|c| c.kind() == NodeKind::Output)
            .unwrap_or_else(|| panic!("missing output"));
        let list_node = out_node
            .children()
            .into_iter()
            .find(|c| c.name() == "fetch-result")
            .unwrap_or_else(|| panic!("missing fetch-result"));
        let dev_key = list_node
            .children()
            .into_iter()
            .find(|c| c.name() == "device")
            .unwrap_or_else(|| panic!("missing device key"));
        let res_leaf = list_node
            .children()
            .into_iter()
            .find(|c| c.name() == "result")
            .unwrap_or_else(|| panic!("missing result leaf"));
        let fp_leaf = list_node
            .children()
            .into_iter()
            .find(|c| c.name() == "fingerprint")
            .unwrap_or_else(|| panic!("missing fp leaf"));

        let nodes = target_devs
            .into_iter()
            .map(|d| NodeOperation::List {
                node: list_node.id(),
                keys: vec![(dev_key.id(), DataValue::Chain(d))],
                children: vec![
                    NodeOperation::Leaf {
                        node: res_leaf.id(),
                        value: DataValue::Chain(
                            if replace { "updated" } else { "unchanged" }.to_owned(),
                        ),
                    },
                    NodeOperation::Leaf {
                        node: fp_leaf.id(),
                        value: DataValue::Chain(
                            "SHA256:RotatedInteractiveFp0123456789AbCdEfGhIjKlM".to_owned(),
                        ),
                    },
                ],
            })
            .collect();

        let out_tree = OperationTree {
            schema: Arc::clone(&entry.schema),
            operation: entry.operation,
            direction: OperationDirection::Output,
            nodes,
        };
        Box::pin(async move { Ok(Some(out_tree)) })
    }

    fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
        Box::pin(async {
            Err(NorthError::Usage {
                message: "unused".to_owned(),
            })
        })
    }

    fn history_log(
        &self,
        _identity: &Identity,
        _limit: usize,
    ) -> FutureCore<'_, Vec<CommitSummary>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn authorize(
        &self,
        _identity: &Identity,
        _action: AccessAction,
        _target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        Ok(())
    }

    fn manage_device(
        &self,
        _identity: &Identity,
        request: DeviceRequest,
    ) -> FutureCore<'_, DeviceResult> {
        self.device_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.clone());
        let text = match request {
            DeviceRequest::Declare(rec) => format!("{}: declared\n", rec.id),
            DeviceRequest::RecoverHostKeys(id) => format!("{id}: host key recovered\n"),
            other => format!("{}: ok\n", other.device()),
        };
        Box::pin(async move {
            Ok(DeviceResult {
                text,
                succeeded: true,
            })
        })
    }
}

#[tokio::test]
async fn cli_interactive_authgroups_masked_secret_prompts_show_and_host_keys() {
    // 1. Unit parser checks for F2 interactive device/authgroup grammar.
    assert_eq!(
        devices::parse("devices device r1 authgroup prod"),
        Some(Ok(DeviceLine::Field {
            id: ok(DeviceId::new("r1"), "r1"),
            field: DeviceField::Authgroup("prod".to_owned()),
        }))
    );
    assert_eq!(
        devices::parse("devices authgroups group prod default-map remote-password"),
        Some(Ok(DeviceLine::AuthgroupSecretPrompt {
            group: "prod".to_owned(),
            umap_user: None,
            kind: AuthgroupSecretKind::RemotePassword,
        }))
    );
    assert!(devices::line_sensitive(
        "devices authgroups group prod default-map remote-password InlineLeakSecret!"
    ));
    assert_eq!(
        devices::parse("devices device r1 ssh fetch-host-keys replace"),
        Some(Ok(DeviceLine::FetchHostKeysReplace(ok(
            DeviceId::new("r1"),
            "r1"
        ))))
    );
    assert_eq!(
        devices::parse("devices fetch-ssh-host-keys replace"),
        Some(Ok(DeviceLine::FetchAllHostKeys { replace: true }))
    );

    // 2. Full `SessionCli` end-to-end session with echo suppression & zero history leak.
    let core = InteractiveOnboardingCore::new();
    let core_dyn: Arc<dyn Core> = core.clone();
    let auth_dyn: Arc<dyn Authenticator> = Arc::new(AllowAllAuth);
    let ctx = Arc::new(ListenersContext::new(
        core_dyn,
        auth_dyn,
        ListenerLimits::default(),
    ));
    let info = InfoSession {
        id: 777,
        identity: Identity::new_value(
            "alice",
            Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(777),
        opened_at: Timestamp(1_700_000_000_000),
        rpc_received: 0,
        rpc_in_error: 0,
    };
    let mut session = SessionCli::new_value(ctx, info, TerminalParameters::by_default());
    let _ = session.opening_bytes();

    let out_cfg = session.receive_bytes(b"configure\r").await;
    assert!(!out_cfg.close);

    // Typing an inline secret after `remote-password` must NOT echo the secret OR enter history!
    let inline_leak = "BadInlineSecret77!";
    let bad_cmd =
        format!("devices authgroups group prod default-map remote-password {inline_leak}\r");
    let bad_out = session.receive_bytes(bad_cmd.as_bytes()).await;
    let bad_text = String::from_utf8_lossy(&bad_out.bytes);
    assert!(
        !bad_text.contains(inline_leak),
        "terminal output echoed inline secret: {bad_text}"
    );
    assert!(bad_text.contains("Error:"), "{bad_text}");

    // Stage `remote-name` + masked `remote-password` prompt.
    let _ = session
        .receive_bytes(b"devices authgroups group prod default-map remote-name netops\r")
        .await;
    let pw_prompt_out = session
        .receive_bytes(b"devices authgroups group prod default-map remote-password\r")
        .await;
    let pw_prompt_text = String::from_utf8_lossy(&pw_prompt_out.bytes);
    assert!(
        pw_prompt_text.contains("Enter remote password:"),
        "{pw_prompt_text}"
    );

    let typed_pw = "MaskedInteractivePw#2026!";
    let pw_entry_out = session
        .receive_bytes(format!("{typed_pw}\r").as_bytes())
        .await;
    let pw_entry_text = String::from_utf8_lossy(&pw_entry_out.bytes);
    assert!(
        !pw_entry_text.contains(typed_pw),
        "password prompt echoed typed secret: {pw_entry_text}"
    );

    // Stage multi-line masked `ssh-private-key` prompt for `umap alice` using dynamic Ed25519 key.
    let (ephemeral_pem, _pub_str, expected_fp) = ok(
        generate_ephemeral_ed25519_keypair("f2-interactive-cli", None),
        "generate ephemeral Ed25519 key",
    );
    let key_body_marker = ephemeral_pem
        .lines()
        .nth(1)
        .map(str::trim)
        .unwrap_or("")
        .to_owned();
    assert!(!key_body_marker.is_empty());

    let key_prompt_out = session
        .receive_bytes(b"devices authgroups group prod umap alice ssh-private-key\r")
        .await;
    assert!(String::from_utf8_lossy(&key_prompt_out.bytes).contains("Paste SSH private key"));

    for pem_line in ephemeral_pem.lines() {
        let chunk_out = session
            .receive_bytes(format!("{pem_line}\r").as_bytes())
            .await;
        let chunk_text = String::from_utf8_lossy(&chunk_out.bytes);
        assert!(
            !chunk_text.contains(&key_body_marker),
            "SSH private key prompt echoed PEM body!"
        );
    }

    // Bind device `r1` to `authgroup prod`, preview via `commit dry-run`, then `commit`.
    let _ = session
        .receive_bytes(b"devices device r1 address 192.0.2.10\r")
        .await;
    let _ = session
        .receive_bytes(b"devices device r1 profile sros\r")
        .await;
    let _ = session
        .receive_bytes(b"devices device r1 authgroup prod\r")
        .await;

    let dry_out = session.receive_bytes(b"commit dry-run\r").await;
    let dry_text = String::from_utf8_lossy(&dry_out.bytes);
    assert!(dry_text.contains("authgroup prod"), "{dry_text}");
    assert!(!dry_text.contains(typed_pw), "{dry_text}");
    assert!(!dry_text.contains(&key_body_marker), "{dry_text}");

    let commit_out = session.receive_bytes(b"commit\r").await;
    let commit_text = String::from_utf8_lossy(&commit_out.bytes);
    assert!(!commit_text.starts_with("Error:"), "{commit_text}");

    // Verify `DeviceRequest::Declare` delivered the authgroup sentinel without touching `tls.rs`.
    {
        let reqs = core
            .device_requests
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(reqs.iter().any(|r| matches!(
            r,
            DeviceRequest::Declare(rec)
                if rec.id.as_str() == "r1"
                    && rec.identifiers.as_ref().is_some_and(|(u, ag)| u == AUTHGROUP_IDENTIFIERS_SENTINEL && ag == "prod")
        )));
    }

    // Verify `show history` never recorded any secret line!
    let hist_out = session.receive_bytes(b"show history\r").await;
    let hist_text = String::from_utf8_lossy(&hist_out.bytes);
    assert!(!hist_text.contains(inline_leak), "{hist_text}");
    assert!(!hist_text.contains(typed_pw), "{hist_text}");
    assert!(!hist_text.contains(&key_body_marker), "{hist_text}");

    // Verify `do show devices authgroups` & operational `show devices authgroups group prod`.
    let show_ag_out = session.receive_bytes(b"do show devices authgroups\r").await;
    let show_ag_text = String::from_utf8_lossy(&show_ag_out.bytes);
    assert!(show_ag_text.contains("prod"), "{show_ag_text}");
    assert!(show_ag_text.contains("netops"), "{show_ag_text}");
    assert!(show_ag_text.contains(&expected_fp), "{show_ag_text}");
    assert!(!show_ag_text.contains(typed_pw), "{show_ag_text}");
    assert!(!show_ag_text.contains(&key_body_marker), "{show_ag_text}");

    let _ = session.receive_bytes(b"exit\r").await;
    let show_one_out = session
        .receive_bytes(b"show devices authgroups group prod\r")
        .await;
    assert!(String::from_utf8_lossy(&show_one_out.bytes).contains(&expected_fp));

    // Verify `devices device r1 ssh fetch-host-keys` preserves `RecoverHostKeys`, while `replace`
    // and `devices fetch-ssh-host-keys replace` invoke `/nos-onboarding:fetch-host-keys`.
    let _ = session
        .receive_bytes(b"devices device r1 ssh fetch-host-keys\r")
        .await;
    let rot_out = session
        .receive_bytes(b"devices device r1 ssh fetch-host-keys replace\r")
        .await;
    assert!(String::from_utf8_lossy(&rot_out.bytes).contains("updated"));

    let fleet_out = session
        .receive_bytes(b"devices fetch-ssh-host-keys replace\r")
        .await;
    assert!(String::from_utf8_lossy(&fleet_out.bytes).contains("r1 : updated"));

    let rpcs = core
        .rpc_calls
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert_eq!(
        rpcs,
        vec![(vec!["r1".to_owned()], true), (Vec::new(), true)]
    );
}
