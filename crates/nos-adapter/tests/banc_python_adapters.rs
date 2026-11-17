//! Bench scenarios (WP1129): the real Python SNMP and REST adapters, started by the supervisor,
//! in mixed transactions with a NETCONF router.
//!
//! These tests need the Python libraries of `adapters/requirements.txt` (`pysnmp`, `pysmi`, `httpx`,
//! `PyYAML`) in the interpreter found on `PATH` (the environment of `~/.nos-env`). The file is named
//! `banc_*`: the default profile leaves it out and the `banc` profile runs it. A test that finds a
//! library missing fails with the name of the library (never skipped, never ignored).
//!
//! The devices are the invented Python simulators of the adapter tests (`adapters/snmp/tests/snmp_sim.py`,
//! `adapters/snmp/tests/test_snmp_v3.py` for the USM agent, `adapters/rest/tests/rest_sim.py`). Each runs
//! in a child Python process driven over a pipe (one JSON line per call) and is stopped with the test.
//! Credentials are random per run and travel through the environment of the re-run test binary.
//!
//! Choices made where the contract leaves room (also listed in `agentwork/reports/wp1129.md`):
//!
//! - the SNMP community, the v3 pass phrases and the REST secrets are the random password of the run;
//! - the failure of a commit is a refusal made by the simulator once the preparation is done (a failed
//!   SET, a 500 answer), so the real undo logic of the adapters runs;
//! - the trap listener uses a free UDP port of the loopback interface chosen before the test.

// `common` is shared by two test binaries; each one uses a part of it.
#[allow(dead_code)]
mod common;

use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Arc, Mutex};

use common::{
    AdapterDevice, AdapterDir, Bench, Ids, NetconfSpec, PackageSpec, R, Resync, Runtime, Sinks,
    VAR_PASSWORD, compile, config_of, device_name, failure, guard, json_tree, lock, netconf_tree,
    parent_or_child, rnd, same, succeeded,
};
use nos_adapter::events::{AlarmSink, EventSink, HubConfig, NotificationHub};
use nos_adapter::sync::{CheckSyncStatus, compare_config, sync_from};
use nos_devices::alarms::AlarmSeverity;
use nos_devices::drifts::SyncState;
use nos_store::engine::Timestamp;
use nos_txn::errors::{EffectOnDevice, TxnError};
use nos_yang::context::YangContext;
use serde_json::{Value, json};

macro_rules! child {
    ($name:expr) => {
        match parent_or_child($name)? {
            Some(ids) => ids,
            None => return Ok(()),
        }
    };
}

fn adapters_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../adapters")
}

/// Fails with the name of the first Python library that cannot be imported.
fn require_python(modules: &[&str]) -> R {
    for module in modules {
        let status = Command::new("python3")
            .args(["-I", "-c", &format!("import {module}")])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(format!(
                "the Python library {module} is not installed (adapters/requirements.txt)"
            )
            .into());
        }
    }
    Ok(())
}

// ------------------------------------------------------------------ the Python simulators

const DRIVER: &str = r#"
import json, os, sys
kind, tests_dir, config_text = sys.argv[1], sys.argv[2], sys.argv[3]
config = json.loads(config_text)
# `python3 -I` ignores PYTHONPATH: the adapter package and the SDK are added from the tests directory.
adapter_dir = os.path.dirname(tests_dir)
for extra in (os.path.join(os.path.dirname(adapter_dir), "sdk-python"), adapter_dir):
    sys.path.insert(0, extra)
sys.path.insert(0, tests_dir)
if kind == "rest":
    from rest_sim import RestSim
    sim = RestSim(**config).start()
    info = {"base_url": sim.base_url, "port": sim.port}
elif kind == "snmp":
    from snmp_sim import SnmpSim
    sim = SnmpSim(**config)
    host, port = sim.start()
    info = {"host": host, "port": port}
else:
    from test_snmp_v3 import UsmSim, UsmUser
    users = {name: UsmUser(**fields) for name, fields in config.pop("users").items()}
    sim = UsmSim(users=users, **config)
    host, port = sim.start()
    info = {"host": host, "port": port}
print(json.dumps(info), flush=True)
for line in sys.stdin:
    request = json.loads(line)
    try:
        args = request.get("args", [])
        if request["method"] == "send_trap":
            args = [tuple(args[0])] + args[1:]  # the target arrives as a JSON list, sendto wants a tuple
        result = getattr(sim, request["method"])(*args)
        print(json.dumps({"ok": True, "result": result}, default=str), flush=True)
    except Exception as error:
        print(json.dumps({"ok": False, "error": repr(error)}), flush=True)
sim.stop()
"#;

/// A simulator running in a Python child process, called over a pipe.
struct PySim {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    info: Value,
}

impl PySim {
    fn start(kind: &str, tests_dir: &Path, config: &Value) -> R<PySim> {
        let mut child = Command::new("python3")
            .args(["-I", "-c", DRIVER, kind])
            .arg(tests_dir)
            .arg(config.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("no stdin")?;
        let mut stdout = BufReader::new(child.stdout.take().ok_or("no stdout")?);
        let mut line = String::new();
        stdout.read_line(&mut line)?;
        let info = serde_json::from_str(&line)
            .map_err(|e| format!("the simulator did not start ({e}): {line:?}"))?;
        Ok(PySim {
            child,
            stdin,
            stdout,
            info,
        })
    }

    fn call(&mut self, method: &str, args: Value) -> R<Value> {
        writeln!(self.stdin, "{}", json!({ "method": method, "args": args }))?;
        self.stdin.flush()?;
        let mut line = String::new();
        self.stdout.read_line(&mut line)?;
        let answer: Value = serde_json::from_str(&line)?;
        if answer["ok"] == json!(true) {
            Ok(answer["result"].clone())
        } else {
            Err(format!("{method} failed: {}", answer["error"]).into())
        }
    }

    fn port(&self) -> u16 {
        self.info["port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0)
    }
}

impl Drop for PySim {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type SharedSim = Arc<Mutex<PySim>>;
/// A running agent with the settings and the secrets of the device that talks to it.
type Agent = (SharedSim, Value, Vec<(String, String)>);

fn launcher_package(name: &str, dir: &Path, launcher: &str, yang_files: &[&str]) -> R<PackageSpec> {
    let mut yang = Vec::new();
    for file in yang_files {
        let text = std::fs::read_to_string(dir.join("yang").join(file))?;
        yang.push(((*file).to_owned(), text));
    }
    Ok(PackageSpec {
        name: name.to_owned(),
        runtime: Runtime::Launcher(dir.join("bin").join(launcher).canonicalize()?),
        yang,
        files: Vec::new(),
    })
}

// ------------------------------------------------------------------ SNMP

const SNMP_MODEL: &str = r#"module nos-snmp-example {
  yang-version 1.1;
  namespace "urn:nos:snmp:nos-snmp-example";
  prefix e;
  container example-objects {
    leaf example-host-name { type string; }
    leaf example-location { type string; }
  }
  // The hub validates the payload of an alarm as a data document (see tests/events.rs), so the
  // payload of the mapped trap is modelled here as a state container of the same name.
  container example-link-change {
    config false;
    leaf example-if-name { type string; }
    leaf example-if-admin { type string; }
  }
}
"#;
const OID_HOST: &str = "1.3.6.1.3.99999.1.1.0";
const OID_LOCATION: &str = "1.3.6.1.3.99999.1.2.0";

fn snmp_cfg(host: &str, location: &str) -> Value {
    json!({ "nos-snmp-example:example-objects": {
        "example-host-name": host, "example-location": location } })
}

/// Starts an agent (v2c community, or v3 user) and returns it with the settings and secrets of the device.
fn snmp_agent(ids: &Ids, v3: bool, host: &str, location: &str, extra: Value) -> R<Agent> {
    let tests = adapters_dir().join("snmp/tests");
    let objects = json!({ OID_HOST: host, OID_LOCATION: location });
    let (kind, mut config, settings, secrets) = if v3 {
        let user = json!({ "auth": "sha256", "auth_password": ids.password,
                           "priv": "aes128", "priv_password": ids.password });
        (
            "usm",
            json!({ "users": { ids.user.clone(): user }, "objects": objects }),
            json!({ "version": "v3", "timeout_s": 5, "retries": 0 }),
            vec![("auth_key", VAR_PASSWORD), ("priv_key", VAR_PASSWORD)],
        )
    } else {
        (
            "snmp",
            json!({ "communities": [ids.password.clone()], "objects": objects }),
            json!({ "version": "v2c", "timeout_s": 5, "retries": 0, "max_varbinds_per_pdu": 20 }),
            vec![("community", VAR_PASSWORD)],
        )
    };
    let mut settings = settings;
    if let (Some(target), Some(more)) = (settings.as_object_mut(), extra.as_object()) {
        target.extend(more.clone());
    }
    if let Some(map) = config.as_object_mut() {
        map.entry("v1").or_insert(json!(false));
    }
    let sim = PySim::start(kind, &tests, &config)?;
    let secrets = secrets
        .into_iter()
        .map(|(n, v)| (n.to_owned(), v.to_owned()))
        .collect();
    Ok((Arc::new(Mutex::new(sim)), settings, secrets))
}

fn snmp_dir() -> R<(AdapterDir, PathBuf)> {
    let dir = AdapterDir::new()?;
    dir.write_package(&launcher_package(
        "psnmp",
        &adapters_dir().join("snmp"),
        "nos-snmp-adapter",
        &["nos-snmp-example.yang", "nos-snmp-map.yang"],
    )?)?;
    let package = dir.package_dir("psnmp");
    Ok((dir, package))
}

fn snmp_device(
    name: &str,
    sim: &SharedSim,
    schema: &Arc<YangContext>,
    settings: Value,
    secrets: Vec<(String, String)>,
) -> AdapterDevice {
    AdapterDevice {
        name: name.to_owned(),
        package: "psnmp".to_owned(),
        schema: Arc::clone(schema),
        address: "127.0.0.1".to_owned(),
        port: lock(sim).port(),
        settings,
        host_fingerprint: None,
        secrets,
    }
}

/// `sync-from`, a successful mixed transaction, then a failed one (the agent refuses the SET).
async fn snmp_case(ids: &Ids, v3: bool) -> R {
    require_python(&["pysnmp", "pysmi", "yaml", "grpc"])?;
    let (n1, s1) = (device_name("na")?, device_name("sn")?);
    let (host, location) = (rnd("host")?, rnd("loc")?);
    let (sim, settings, secrets) = snmp_agent(ids, v3, &host, &location, json!({}))?;
    let (dir, _) = snmp_dir()?;
    let bench = Bench::create(ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let schema = compile(SNMP_MODEL)?;
    let tap = bench
        .add_adapter_device(snmp_device(&s1, &sim, &schema, settings, secrets), true)
        .await?;
    bench.settle()?;
    let initial = json_tree(&schema, &snmp_cfg(&host, &location))?;
    assert!(
        same(&bench.live(&s1).await?, &initial)?,
        "read through SNMP"
    );
    assert!(
        same(&bench.copy(&s1, &schema)?.tree, &initial)?,
        "sync-from"
    );

    // Success: the router and the agent change in one transaction.
    let (new_host, new_location) = (rnd("newhost")?, rnd("newloc")?);
    let wanted = json_tree(&schema, &snmp_cfg(&new_host, &new_location))?;
    let router_new = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net")?))?;
    let txn = bench.transaction(&[(&n1, router_new.clone()), (&s1, wanted.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert!(
        lock(&sim)
            .call("get_object", json!([OID_HOST]))?
            .to_string()
            .contains(&new_host)
    );
    assert!(same(&bench.router_running(&n1)?, &router_new)?);
    assert_eq!(bench.commits_config()?.len(), 1);

    // Failure: the agent refuses the next SET (commitFailed) once the preparation is done.
    let agent = Arc::clone(&sim);
    tap.set_after_prepare(Arc::new(move || {
        let agent = Arc::clone(&agent);
        Box::pin(async move {
            let _ = lock(&agent).call("fail_next_set", json!([14, 1]));
        })
    }));
    let again = json_tree(&schema, &snmp_cfg(&rnd("lost")?, &new_location))?;
    let router_lost = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net2")?))?;
    let txn = bench.transaction(&[(&n1, router_lost), (&s1, again)])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    match &error {
        TxnError::DeviceFailure { device, effect, .. } => {
            assert_eq!(device.to_string(), s1);
            assert_eq!(*effect, EffectOnDevice::Unchanged);
        }
        other => return Err(format!("DeviceFailure expected, got {other:?}").into()),
    }
    assert!(
        same(&bench.live(&s1).await?, &wanted)?,
        "the agent is back to its values"
    );
    assert!(same(&bench.router_running(&n1)?, &router_new)?);
    assert!(same(&bench.router_copy(&n1)?, &router_new)?);
    assert_eq!(
        bench.commits_config()?.len(),
        1,
        "the failure left no commit"
    );
    Ok(())
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn banc_snmp_adapter_v2c_read_write_and_revert_against_the_agent_simulator() -> R {
    let ids = child!("banc_snmp_adapter_v2c_read_write_and_revert_against_the_agent_simulator");
    snmp_case(&ids, false).await
}

// exigence: NSO-DEVICE-AUTHGROUP-08
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn banc_snmp_adapter_v3_authpriv_in_a_mixed_transaction() -> R {
    let ids = child!("banc_snmp_adapter_v3_authpriv_in_a_mixed_transaction");
    snmp_case(&ids, true).await
}

// exigence: NSO-DEVICE-NOTIF-02
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn banc_snmp_traps_raise_alarms_and_trigger_check_sync() -> R {
    let ids = child!("banc_snmp_traps_raise_alarms_and_trigger_check_sync");
    require_python(&["pysnmp", "pysmi", "yaml", "grpc"])?;
    let s1 = device_name("sn")?;
    let (host, location) = (rnd("host")?, rnd("loc")?);
    // A free UDP port of the loopback interface for the trap listener of the adapter.
    let trap_port = std::net::UdpSocket::bind("127.0.0.1:0")?
        .local_addr()?
        .port();
    let (alarm_trap, change_trap) = ("1.3.6.1.3.99999.2.1", "1.3.6.1.3.99999.2.9");
    let extra = json!({
        "trap_listen": format!("127.0.0.1:{trap_port}"),
        "trap_sources": ["127.0.0.1"],
        "trap_kinds": [format!("alarm:{alarm_trap}"), format!("config-change:{change_trap}")],
        "config_change_traps": true,
        // A cheap fingerprint: without it check-sync answers `unsupported` unless it is run in full.
        "change_indicator_oid": OID_LOCATION,
    });
    let (sim, settings, secrets) = snmp_agent(&ids, false, &host, &location, extra)?;
    let (dir, _) = snmp_dir()?;
    let bench = Bench::create(&ids, Vec::new(), Some(dir)).await?;
    let schema = compile(SNMP_MODEL)?;
    bench
        .add_adapter_device(snmp_device(&s1, &sim, &schema, settings, secrets), true)
        .await?;

    // The agent changes behind NOS, then sends its traps.
    lock(&sim).call("set_object", json!([OID_LOCATION, rnd("moved")?]))?;
    let sinks = Arc::new(Sinks::default());
    let backend = bench.backend("psnmp").await?;
    let hub = NotificationHub::new(
        HubConfig::default(),
        Arc::clone(&sinks) as Arc<dyn AlarmSink>,
        Arc::clone(&sinks) as Arc<dyn EventSink>,
        Arc::new(Resync::new(
            &sinks,
            Arc::clone(&backend),
            Arc::clone(&bench.store),
            Arc::clone(&schema),
        )),
    );
    guard(hub.attach("psnmp", backend, vec![bench.id(&s1)?], Arc::clone(&schema))).await??;
    let target = json!([["127.0.0.1", trap_port]]);
    let send = |oid: &str| -> R {
        lock(&sim).call(
            "send_trap",
            json!([target[0].clone(), oid, [], "v2c", ids.password.clone()]),
        )?;
        Ok(())
    };
    send(alarm_trap)?;
    send(change_trap)?;
    guard(sinks.wait(|s| !lock(&s.alarms).is_empty() && !lock(&s.statuses).is_empty())).await?;

    assert_eq!(lock(&sinks.alarms)[0].0, s1);
    assert!(matches!(
        lock(&sinks.alarms)[0].1,
        AlarmSeverity::Warning
            | AlarmSeverity::Minor
            | AlarmSeverity::Major
            | AlarmSeverity::Critical
            | AlarmSeverity::Indeterminate
    ));
    assert_eq!(
        lock(&sinks.resyncs).as_slice(),
        std::slice::from_ref(&s1),
        "one check-sync for the change trap"
    );
    assert_eq!(*lock(&sinks.statuses), [CheckSyncStatus::OutOfSync]);
    hub.detach("psnmp").await;
    Ok(())
}

// ------------------------------------------------------------------ REST

const REST_MAPPING: &str = "mappings/example.yaml";

fn rest_cfg(items: &[(&str, &str, u32)]) -> Value {
    let list: Vec<Value> = items
        .iter()
        .map(|(id, name, quantity)| json!({ "id": id, "name": name, "quantity": quantity }))
        .collect();
    json!({ "nos-rest-example:inventory": { "item": list } })
}

fn rest_items(items: &[(&str, &str, u32)]) -> Value {
    Value::Array(
        items
            .iter()
            .map(|(id, name, quantity)| json!({ "id": id, "name": name, "quantity": quantity }))
            .collect(),
    )
}

fn rest_dir() -> R<(AdapterDir, String)> {
    let dir = AdapterDir::new()?;
    let rest = adapters_dir().join("rest");
    dir.write_package(&launcher_package(
        "prest",
        &rest,
        "nos-rest-adapter",
        &["nos-rest-example.yang"],
    )?)?;
    let yang = std::fs::read_to_string(rest.join("yang/nos-rest-example.yang"))?;
    Ok((dir, yang))
}

fn rest_device(
    name: &str,
    sim: &SharedSim,
    schema: &Arc<YangContext>,
    auth: &str,
    secrets: Vec<(String, String)>,
) -> R<AdapterDevice> {
    let base_url = lock(sim).info["base_url"]
        .as_str()
        .ok_or("no base_url")?
        .to_owned();
    let mut settings = json!({
        "mapping": adapters_dir().join("rest").join(REST_MAPPING).to_string_lossy(),
        "base_url": base_url,
        "auth": auth,
        "allow_insecure_http": true,
        "timeout_s": 10,
    });
    if auth == "oauth2_client_credentials" {
        settings["token_url"] = json!(format!("{base_url}/oauth/token"));
    }
    Ok(AdapterDevice {
        name: name.to_owned(),
        package: "prest".to_owned(),
        schema: Arc::clone(schema),
        address: "127.0.0.1".to_owned(),
        port: lock(sim).port(),
        settings,
        host_fingerprint: None,
        secrets,
    })
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn banc_rest_adapter_in_a_mixed_transaction_with_rollback() -> R {
    let ids = child!("banc_rest_adapter_in_a_mixed_transaction_with_rollback");
    require_python(&["httpx", "yaml", "grpc"])?;
    let (n1, r1) = (device_name("na")?, device_name("rs")?);
    let (name_a, name_b) = (rnd("a")?, rnd("b")?);
    let initial_items = [("i1", name_a.as_str(), 3u32), ("i2", name_b.as_str(), 5u32)];
    let sim = Arc::new(Mutex::new(PySim::start(
        "rest",
        &adapters_dir().join("rest/tests"),
        &json!({
            "auth": { "scheme": "bearer", "token": ids.password },
            "resources": { "/items": rest_items(&initial_items), "/status": { "version": "1.0" } },
        }),
    )?));
    let (dir, yang) = rest_dir()?;
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&n1)], Some(dir)).await?;
    let schema = compile(&yang)?;
    let tap = bench
        .add_adapter_device(
            rest_device(
                &r1,
                &sim,
                &schema,
                "bearer",
                vec![("token".to_owned(), VAR_PASSWORD.to_owned())],
            )?,
            true,
        )
        .await?;
    bench.settle()?;
    assert!(same(
        &bench.live(&r1).await?,
        &json_tree(&schema, &rest_cfg(&initial_items))?
    )?);

    // Success: a quantity changes and an item is added, with the router.
    let created = rnd("c")?;
    let wanted_items = [
        ("i1", name_a.as_str(), 9u32),
        ("i2", name_b.as_str(), 5u32),
        ("i3", created.as_str(), 1u32),
    ];
    let wanted = json_tree(&schema, &rest_cfg(&wanted_items))?;
    let router_new = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net")?))?;
    let txn = bench.transaction(&[(&n1, router_new.clone()), (&r1, wanted.clone())])?;
    let (_, outcome) = bench.run(&txn).await?;
    succeeded(outcome)?;
    assert_eq!(
        lock(&sim).call("get_resource", json!(["/items"]))?,
        rest_items(&wanted_items)
    );
    assert!(same(&bench.router_running(&n1)?, &router_new)?);

    // Failure: the service refuses the next creation; what was applied is undone, the router goes back.
    let service = Arc::clone(&sim);
    tap.set_after_prepare(Arc::new(move || {
        let service = Arc::clone(&service);
        Box::pin(async move {
            let _ = lock(&service).call("fail_next", json!(["POST", "/items", 500, 1]));
        })
    }));
    let (extra_name, other) = (rnd("x")?, rnd("y")?);
    let lost_items = [
        ("i1", other.as_str(), 1u32),
        ("i2", name_b.as_str(), 5u32),
        ("i3", created.as_str(), 1u32),
        ("i4", extra_name.as_str(), 2u32),
    ];
    let router_lost = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net2")?))?;
    let txn = bench.transaction(&[
        (&n1, router_lost),
        (&r1, json_tree(&schema, &rest_cfg(&lost_items))?),
    ])?;
    let (_, outcome) = bench.run(&txn).await?;
    let error = failure(outcome)?;
    assert!(matches!(error, TxnError::DeviceFailure { .. }), "{error:?}");
    assert_eq!(
        lock(&sim).call("get_resource", json!(["/items"]))?,
        rest_items(&wanted_items)
    );
    assert!(same(&bench.live(&r1).await?, &wanted)?);
    assert!(same(&bench.router_running(&n1)?, &router_new)?);
    assert_eq!(bench.commits_config()?.len(), 1);
    Ok(())
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn banc_rest_adapter_oauth2_and_pagination_sync_from() -> R {
    let ids = child!("banc_rest_adapter_oauth2_and_pagination_sync_from");
    require_python(&["httpx", "yaml", "grpc"])?;
    let r1 = device_name("rs")?;
    let names: Vec<String> = (0..5)
        .map(|i| format!("n{i}-{}", common::random_hex(3).unwrap_or_default()))
        .collect();
    let items: Vec<(String, &str, u32)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| (format!("i{i}"), n.as_str(), i as u32))
        .collect();
    let borrowed: Vec<(&str, &str, u32)> = items
        .iter()
        .map(|(id, n, q)| (id.as_str(), *n, *q))
        .collect();
    let sim = Arc::new(Mutex::new(PySim::start(
        "rest",
        &adapters_dir().join("rest/tests"),
        &json!({
            "auth": { "scheme": "oauth2", "client_id": ids.user, "client_secret": ids.password,
                      "token_path": "/oauth/token", "expires_in": 3600 },
            "pages": { "style": "link_header", "size": 2 },
            "resources": { "/items": rest_items(&borrowed), "/status": { "version": "1.0" } },
        }),
    )?));
    let (dir, yang) = rest_dir()?;
    let bench = Bench::create(&ids, Vec::new(), Some(dir)).await?;
    let schema = compile(&yang)?;
    let device = rest_device(
        &r1,
        &sim,
        &schema,
        "oauth2_client_credentials",
        vec![
            ("client_id".to_owned(), common::VAR_USER.to_owned()),
            ("client_secret".to_owned(), VAR_PASSWORD.to_owned()),
        ],
    )?;
    bench.add_adapter_device(device, false).await?;

    let backend = bench.backend("prest").await?;
    let id = bench.id(&r1)?;
    let report = guard(sync_from(
        &*backend,
        &id,
        &schema,
        &bench.store,
        "alice",
        Timestamp(1_700_000_800_000),
        false,
    ))
    .await??;
    assert!(report.version.is_some(), "{report:?}");
    assert!(
        same(
            &bench.copy(&r1, &schema)?.tree,
            &json_tree(&schema, &rest_cfg(&borrowed))?
        )?,
        "the five items of the three pages"
    );
    let drift = guard(compare_config(&*backend, &id, &schema, &bench.store)).await??;
    assert_eq!(drift.state, SyncState::InPhase);

    // The token was fetched with the client credentials and the pages were followed.
    let log = lock(&sim).call("log", json!([]))?;
    let entries = log.as_array().ok_or("the journal is a list")?;
    assert!(
        entries.iter().any(|e| e["auth"] == json!("client")),
        "the token endpoint was called"
    );
    let reads = entries
        .iter()
        .filter(|e| e["method"] == json!("GET") && e["path"] == json!("/items"))
        .count();
    assert!(reads >= 3, "three pages at least: {reads}");
    assert!(
        !log.to_string().contains(&ids.password),
        "no secret in the journal"
    );
    Ok(())
}
