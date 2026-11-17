//! A write-only sensitive leaf on an adapter device (suite-adapt, point 4).
//!
//! The built-in `cli` adapter writes `enable secret ...` but the device never shows it again, so the
//! read-back after the commit does not hold the leaf. When the model marks the leaf as sensitive
//! (type `crypt-hash` or extension `nacm:default-deny-all`) the transaction succeeds and the secret is
//! not kept in the stored copy. A leaf that is not marked still makes the read-back fail.
//!
//! Every test re-runs its own binary with the credential variables set (see `common`).

// `common` is shared by several test binaries; each one uses a part of it.
#[allow(dead_code)]
mod common;

use std::sync::Arc;

use common::{
    AdapterDevice, AdapterDir, Bench, NetconfSpec, PackageSpec, R, Runtime, compile, config_of,
    device_name, json_tree, netconf_tree, parent_or_child, rnd, same,
};
use nos_testkit::sim_cli::{SimCli, SimCliConfig, SimCliTransportMode};
use nos_txn::errors::TxnError;
use serde_json::json;

const CLI_DECLARATION: &str = r#"name: @NAME@
prompts: { user: '^\S+>\s?$', privileged: '^\S+#\s?$', config: '^\S+\(config[^)]*\)#\s?$' }
modes: { enter_config: ["configure terminal"], exit_config: ["end"], validate: [], commit: [], abort: [] }
errors: ['^% Invalid', '^ERROR:']
ignore: ['^! Last configuration change.*$', '^Uptime: \d+ days$']
command_timeout_ms: 20000
show:
  - path: /example-cli-device:system/hostname
    command: "show running-config"
    parser:
      type: fsm
      template: |
        Value Required HOSTNAME (\S+)

        Start
          ^hostname ${HOSTNAME} -> Record Start
config:
  - path: /example-cli-device:system/hostname
    create: ["hostname {value}"]
    delete: ["no hostname"]
    inverse: { create: ["no hostname {value}"], delete: ["hostname {value}"] }
    depends_on: []
  - path: /example-cli-device:system/enable-secret
    create: ["enable secret {value}"]
    delete: ["no enable secret"]
    inverse: { create: ["no enable secret"], delete: ["enable secret {value}"] }
    depends_on: []
leaves: { /example-cli-device:system/enable-secret: { sensitive: true } }
"#;

fn model(marked: bool) -> String {
    let (typedef, secret_type) = if marked {
        ("  typedef crypt-hash { type string; }\n", "crypt-hash")
    } else {
        ("", "string")
    };
    format!(
        r#"
module example-cli-device {{
  yang-version 1.1;
  namespace "urn:example:cli-device";
  prefix ecd;
{typedef}  container system {{
    leaf hostname {{ type string; }}
    leaf enable-secret {{ type {secret_type}; }}
  }}
}}
"#
    )
}

async fn run_case(test: &str, marked: bool) -> R<Option<Result<(), TxnError>>> {
    let Some(ids) = parent_or_child(test)? else {
        return Ok(None);
    };
    let (router, cli) = (device_name("na")?, device_name("cl")?);
    let text = model(marked);
    let package = "pcli";
    let dir = AdapterDir::new()?;
    dir.write_package(&PackageSpec {
        name: package.to_owned(),
        runtime: Runtime::Builtin("cli"),
        yang: vec![("example-cli-device.yang".to_owned(), text.clone())],
        files: vec![(
            "cli.yaml".to_owned(),
            CLI_DECLARATION.replace("@NAME@", "decl-sensitive"),
        )],
    })?;
    let package_dir = dir.package_dir(package);
    let sim = SimCli::start(SimCliConfig {
        name: rnd("cli")?,
        mode: SimCliTransportMode::Ssh,
        username: ids.user.clone(),
        password: ids.password.clone(),
        ..SimCliConfig::default()
    })
    .await?;
    let bench = Bench::create(&ids, vec![NetconfSpec::new(&router)], Some(dir)).await?;
    let schema = compile(&text)?;
    bench
        .add_adapter_device(
            AdapterDevice {
                name: cli.clone(),
                package: package.to_owned(),
                schema: Arc::clone(&schema),
                address: "127.0.0.1".to_owned(),
                port: sim.address().port(),
                settings: json!({
                    "declaration_file": package_dir.join("cli.yaml").to_string_lossy(),
                    "yang_dir": package_dir.join("yang").to_string_lossy(),
                    "transport": "ssh",
                    "allow_telnet": false,
                }),
                host_fingerprint: Some(sim.host_key_fingerprint().to_owned()),
                secrets: Vec::new(),
            },
            true,
        )
        .await?;
    bench.settle()?;

    let (host, secret) = (rnd("h")?, rnd("s")?);
    let wanted_router = netconf_tree(&bench.netconf_schema, &config_of(&rnd("net")?))?;
    let wanted_cli = json_tree(
        &schema,
        &json!({ "example-cli-device:system": { "hostname": host, "enable-secret": secret } }),
    )?;
    let txn = bench.transaction(&[(&router, wanted_router.clone()), (&cli, wanted_cli)])?;
    let (_, outcome) = bench.run(&txn).await?;
    if let Err(error) = outcome {
        return Ok(Some(Err(error)));
    }
    let lines = sim.config().await;
    assert!(
        lines.contains(&format!("enable secret {secret}")),
        "{lines:?}"
    );
    assert!(same(&bench.router_running(&router)?, &wanted_router)?);
    // The secret is written and never read back, so it is not in the stored copy.
    let copy = bench.copy(&cli, &schema)?;
    assert!(
        copy.tree
            .browse()
            .all(|(_, view)| view.schema().name() != "enable-secret")
    );
    assert_eq!(bench.commits_config()?.len(), 1);
    Ok(Some(Ok(())))
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_marked_write_only_secret_is_committed_on_an_adapter_device() -> R {
    let name = "e2e_marked_write_only_secret_is_committed_on_an_adapter_device";
    if let Some(Err(error)) = run_case(name, true).await? {
        return Err(format!("the commit must succeed: {error:?}").into());
    }
    Ok(())
}

// exigence: NSO-TXN-ATOMIQUE-01
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn e2e_unmarked_write_only_leaf_still_fails_the_read_back() -> R {
    let name = "e2e_unmarked_write_only_leaf_still_fails_the_read_back";
    if let Some(outcome) = run_case(name, false).await? {
        let Err(error) = outcome else {
            return Err("an unmarked leaf that is not read back must fail".into());
        };
        let text = format!("{error:?}");
        assert!(text.contains("read back differs"), "{text}");
    }
    Ok(())
}
