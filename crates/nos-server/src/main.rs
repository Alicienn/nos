//! Entry point of the `nos-server` binary for the J1 commands.

use std::future::Future;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;

use anyhow::Context;
use nos_north::commands::{
    execute_j2, execute_j8, execute_onboarding, execute_onboarding_resolved, execute_packages,
    execute_services, execute_users, help_j2, help_onboarding, help_packages, help_services,
    is_onboarding_command, is_packages_command, is_service_command, is_user_command,
    pre_resolve_onboarding_secrets,
};
use nos_north::tls::ConfigTls;
use nos_server::{
    assembly::Server,
    cluster_admin::{ClusterServerAlarms, ServerClusterAdmin, is_j8_command},
    config, observability,
};

struct LeaderTasksServer {
    server: Arc<Server>,
    users_path: std::path::PathBuf,
    /// Two-stage LSA queue of a top node: its scheduler runs on the Raft leader only.
    lsa: Option<Arc<nos_server::lsa_wiring::TopWiring>>,
}

impl nos_server::cluster::LeaderTasks for LeaderTasksServer {
    fn conclude_intentions(
        &self,
    ) -> Pin<
        Box<
            dyn Future<
                    Output = Result<
                        nos_server::cluster::ResumptionReport,
                        nos_server::cluster::TaskErrorCategory,
                    >,
                > + Send
                + '_,
        >,
    > {
        Box::pin(async move {
            self.server.reload_replicated_state();
            let _ = nos_server::users_sync::seed_users_annex_if_absent(
                self.server.shared_store(),
                self.users_path.clone(),
            )
            .await;
            self.server
                .conclude_leader_intentions()
                .await
                .map(|_| nos_server::cluster::ResumptionReport::default())
                .map_err(|_| nos_server::cluster::TaskErrorCategory::Resumption)
        })
    }

    fn start(
        &self,
        _term: u64,
    ) -> Pin<Box<dyn Future<Output = Result<(), nos_server::cluster::TaskErrorCategory>> + Send + '_>>
    {
        Box::pin(async move {
            if let Some(lsa) = &self.lsa {
                lsa.start_queue()
                    .await
                    .map_err(|_| nos_server::cluster::TaskErrorCategory::Startup)?;
            }
            Ok(())
        })
    }

    fn stop(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if let Some(lsa) = &self.lsa {
                lsa.stop_queue().await;
            }
        })
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let outcome = launch().await;
    if let Err(error) = observability::otlp_flush_before_output() {
        tracing::warn!(error = %error, "OTLP flush before shutdown impossible");
    }
    ExitCode::from(exit_code(outcome))
}

fn exit_code(outcome: anyhow::Result<u8>) -> u8 {
    match outcome {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error : {error:#}");
            2
        }
    }
}

async fn launch() -> anyhow::Result<u8> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let endpoint_cli = arguments
        .windows(2)
        .find_map(|pair| (pair[0] == "--otlp").then(|| pair[1].as_str()));
    let endpoint_env = std::env::var("NOS_OTLP_ENDPOINT").ok();
    observability::install_with_otlp(endpoint_cli.or(endpoint_env.as_deref()))?;
    launch_with(arguments).await
}

async fn launch_with(arguments: Vec<String>) -> anyhow::Result<u8> {
    if arguments.as_slice() == ["--version"] || arguments.as_slice() == ["-V"] {
        println!("nos-server {}", env!("CARGO_PKG_VERSION"));
        return Ok(0);
    }
    if arguments.first().is_some_and(|a| a == "--verify-config") {
        let Some(path) = arguments.get(1) else {
            anyhow::bail!("--verify-config expects a YAML file");
        };
        if arguments.len() != 2 {
            anyhow::bail!("--verify-config accepts a single YAML file");
        }
        verify_configuration_j4(std::path::Path::new(path))?;
        let milestone = if std::path::Path::new(path)
            .file_name()
            .is_some_and(|name| name == "j8.yaml")
        {
            "J8"
        } else if std::path::Path::new(path)
            .file_name()
            .is_some_and(|name| name == "j5.yaml")
        {
            "J5"
        } else if std::path::Path::new(path)
            .file_name()
            .is_some_and(|name| name == "j7.yaml")
        {
            "J7"
        } else {
            if std::path::Path::new(path)
                .file_name()
                .is_some_and(|name| name == "j6.yaml" || name == "j6-pannes.yaml")
            {
                "J6"
            } else {
                "J4"
            }
        };
        println!("configuration {milestone} valid : {path}");
        return Ok(0);
    }
    if is_serve_invocation(&arguments) {
        serve_j4(&arguments).await?;
        return Ok(0);
    }
    let Some((configuration, command)) = prepare_command(&arguments)? else {
        print!("{}", help_cli());
        return Ok(0);
    };
    if let Some(help_text) = subcommand_requests_help(&command) {
        print!("{help_text}");
        return Ok(0);
    }
    #[cfg(unix)]
    if let Some(code) = try_execute_via_control_socket(&configuration, &command).await? {
        return Ok(code);
    }
    let j6 = is_packages_command(&command);
    let service = is_service_command(&command);
    let server_configuration = configuration_for_server(&configuration, service);
    let server = Server::open(&server_configuration).map_err(|err| {
        let chain = format!("{err:#}");
        if chain.contains("already open")
            || chain.contains("WouldBlock")
            || chain.contains("temporarily unavailable")
        {
            err.context(
                "store.redb is locked by a running `nos-server serve` daemon; pass `--config <config.yaml>` (matching `server.control_socket`) or `--data <daemon-data-dir>` to route this command through the daemon control socket",
            )
        } else {
            err
        }
    })?;
    if j6
        && let (Ok(packages), Ok(state)) = (
            std::env::var("NOS_J6_PAQUETS"),
            std::env::var("NOS_J6_ETAT"),
        )
    {
        let loader = std::sync::Arc::new(nos_compat::loader::Loader::new(
            nos_compat::loader::ConfigLoader {
                state_directory: std::path::PathBuf::from(state),
                ..Default::default()
            },
        ));
        let mut paths = vec![std::path::PathBuf::from(packages)];
        if let Ok(racine_test) = std::env::var("NOS_J6_PAQUETS_TEST") {
            paths.push(std::path::PathBuf::from(racine_test).join("base"));
        }
        loader
            .do_load(&paths)
            .await
            .map_err(|e| anyhow::anyhow!("loading packages : {e}"))?;
        server.attach_loader_j6(loader);
    } else if matches!(
        command.as_slice(),
        [first, second, ..] if first == "packages" && second == "list"
    ) && !configuration.effective_package_paths().is_empty()
    {
        static NEXT_OFFLINE_J6: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let temp_state = std::env::temp_dir().join(format!(
            "nos-offline-j6-{}-{}",
            std::process::id(),
            NEXT_OFFLINE_J6.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let loader = std::sync::Arc::new(nos_compat::loader::Loader::new(
            nos_compat::loader::ConfigLoader {
                yang_file_max_mib: configuration.yang_file_max_mib,
                state_directory: temp_state.clone(),
                ..Default::default()
            },
        ));
        let load_res = loader
            .do_load(&configuration.effective_package_paths())
            .await;
        let _ = std::fs::remove_dir_all(&temp_state);
        load_res.map_err(|e| anyhow::anyhow!("loading packages : {e}"))?;
        server.attach_loader_j6(loader);
    }
    let _metrics_server = if let Some(address) = configuration.metrics {
        Some(observability::serve_metrics(address).await?)
    } else {
        None
    };
    let mut output = std::io::stdout().lock();
    let mut errors = std::io::stderr().lock();
    let command_start = std::time::Instant::now();
    let code = tokio::select! {
        code = async {
            if nos_server::mcp_wiring::is_mcp_command(&command) {
                let control = nos_server::mcp_wiring::McpControl {
                    runtime: None,
                    store: server.shared_store(),
                    cluster: None,
                };
                control.execute(&command, &mut output, &mut errors).await
            } else if nos_server::proposals_wiring::is_proposal_command(&command) {
                let control = nos_server::proposals_wiring::ProposalControl {
                    server: &server,
                    cluster: server.cluster_node(),
                };
                control.execute(&command, &mut output, &mut errors).await
            } else if j6 {
                let stdin = std::io::stdin();
                let mut entry = stdin.lock();
                execute_packages(&command, &server, &mut entry, &mut output, &mut errors).await.value()
            } else if is_j8_command(&command) {
                let admin = ServerClusterAdmin::new(
                    server.shared_store(),
                    None,
                    String::new(),
                    Default::default(),
                );
                let cmd_owned = command.clone();
                let (j8_code, out_bytes, err_bytes) = tokio::task::spawn_blocking(move || {
                    let mut out_buf = Vec::new();
                    let mut err_buf = Vec::new();
                    let c = execute_j8(&cmd_owned, &admin, &mut out_buf, &mut err_buf).value();
                    (c, out_buf, err_buf)
                })
                .await
                .unwrap_or((21, Vec::new(), Vec::new()));
                let _ = std::io::Write::write_all(&mut output, &out_bytes);
                let _ = std::io::Write::write_all(&mut errors, &err_bytes);
                j8_code
            } else if nos_server::waves_wiring::is_wave_command(&command) {
                let control = nos_server::waves_wiring::WaveControl {
                    store: server.shared_store(),
                    registry: std::sync::Arc::new(nos_server::waves_wiring::WaveRegistry::default()),
                    defaults: nos_server::operations_j7::WavesSettings::default(),
                    cluster: server.cluster_node(),
                };
                control.execute(&command, &mut output, &mut errors)
            } else {
                execute_command(&command, &server, &mut output, &mut errors).await
            }
        } => code,
        signal = wait_termination() => {
            signal?;
            eprintln!("shutdown requested ; if the effect of the transaction is uncertain, run `transaction resume`");
            130
        }
    };
    if is_measured_transaction(&command) {
        observability::observer_transaction_j2(code == 0, command_start.elapsed());
    }
    if let Some(path) = configuration.file_metrics.as_ref() {
        let instances = if service {
            match server.active_service_instances() {
                Ok(instances) => instances,
                Err(error) => {
                    tracing::warn!(error = %error, "cannot compute the metrics of service instances");
                    Default::default()
                }
            }
        } else {
            Default::default()
        };
        if let Err(error) = observability::write_service_metrics(path, &instances) {
            tracing::warn!(error = %error, "cannot write the metrics file");
        }
    }
    Ok(code)
}

async fn serve_j4(arguments: &[String]) -> anyhow::Result<()> {
    use nos_north::netconf_server::session::{ConfigSsh, HostKey};
    use nos_north::restconf::ConfigListeners;
    use nos_north::tls::{ListenerLimits, ListenersContext};
    use std::sync::{Arc, RwLock};

    #[cfg(unix)]
    let mut signal_interrupt =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    #[cfg(unix)]
    let mut signal_terminate =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    #[cfg(unix)]
    let mut signal_hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;

    if arguments
        .iter()
        .any(|argument| argument == "--help" || argument == "-h")
    {
        println!(
            "nos-server serve --config <file.yaml> [--data <folder>] [--schema-cache <folder>] [--profiles <folder>] [--with-package-reload|--with-package-reload-force|--with-reload-packages]\nStarts RESTCONF, JSON-RPC, NETCONF and CLI. The reload options are informational : the paths are re-read at each startup."
        );
        return Ok(());
    }

    let startup_start = std::time::Instant::now();
    let mut path = None;
    let mut data = None;
    let mut cache_schemas = None;
    let mut profiles = None;
    let mut index = 0;
    while index < arguments.len() {
        match arguments[index].as_str() {
            "serve" => index += 1,
            "--with-package-reload" | "--with-package-reload-force" | "--with-reload-packages" => {
                tracing::info!(
                    option = arguments[index],
                    "package reload option accepted ; the paths are re-read at startup"
                );
                index += 1;
            }
            "--config" | "--data" | "--schema-cache" | "--profiles" => {
                let option = arguments[index].as_str();
                let value = arguments
                    .get(index + 1)
                    .ok_or_else(|| anyhow::anyhow!("{option} expects a value"))?;
                if value.starts_with("--") {
                    anyhow::bail!("{option} expects a value");
                }
                let target = match option {
                    "--config" => &mut path,
                    "--data" => &mut data,
                    "--schema-cache" => &mut cache_schemas,
                    _ => &mut profiles,
                };
                if target.replace(std::path::PathBuf::from(value)).is_some() {
                    anyhow::bail!("{option} is given twice");
                }
                index += 2;
            }
            option => anyhow::bail!("unknown option for serve : {option}"),
        }
    }
    let path = path.ok_or_else(|| anyhow::anyhow!("serve requires --config <file.yaml>"))?;
    match std::env::var("NCS_RELOAD_PACKAGES").as_deref() {
        Ok("true" | "force" | "false") => tracing::info!(
            "NCS_RELOAD_PACKAGES accepted ; the package paths are re-read at each startup"
        ),
        Ok(_) => tracing::warn!("NCS_RELOAD_PACKAGES contains an unknown value ; ignored"),
        Err(std::env::VarError::NotPresent) => {}
        Err(std::env::VarError::NotUnicode(_)) => {
            tracing::warn!("NCS_RELOAD_PACKAGES is not a UTF-8 value ; ignored")
        }
    }
    verify_configuration_j4(&path)?;
    let mut j4 = config::load_j4(&path)?;
    if let Some(compat) = &j4.compat {
        j4.base.yang_file_max_mib = compat.yang_file_max_mib;
    }
    if let Some(path) = data {
        j4.base.data = path;
        if !j4.control_socket_explicit {
            j4.j8.server.control_socket = j4.base.data.join("nos-control.sock");
        }
    }
    if let Some(path) = cache_schemas {
        j4.base.cache_schemas = path;
    }
    if let Some(path) = profiles {
        j4.base.profiles = path;
        if !j4.profile_registry_explicit {
            let registry_path = j4.base.profiles.join("registre.yaml");
            j4.profile_support_levels = if registry_path.is_file() {
                config::load_profile_registry_levels(&registry_path)?
            } else {
                std::collections::BTreeMap::new()
            };
        }
    }
    nos_server::assembly::verify_server_profiles_directory(&j4.base.profiles)?;
    config::verify_cache_outside_repository(&j4.base.cache_schemas)?;
    let restconf = j4
        .restconf
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("listeners.restconf missing"))?;
    let netconf = j4
        .netconf
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("listeners.netconf missing"))?;
    let cli = j4
        .cli
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("listeners.cli missing"))?;
    let metrics_tls = match j4.metrics_j4.as_ref() {
        Some(m) => {
            if !m.address.ip().is_loopback() && !m.tls && !m.allow_non_loopback {
                anyhow::bail!(
                    "metrics.tls or metrics.allow_non_loopback must be true when metrics.address is outside loopback"
                );
            }
            if m.tls {
                Some(build_metrics_tls_acceptor(
                    m,
                    restconf,
                    j4.cache_duration_s,
                )?)
            } else {
                None
            }
        }
        None => None,
    };
    // The J7 sections are validated before anything is opened: a wrong value stops the start.
    let settings_j7 = nos_server::operations_j7::SettingsJ7::from_configuration(&j4.j7)?;
    for warning in &settings_j7.warnings {
        tracing::warn!("{warning}");
    }
    let base = std::sync::Arc::new(Server::open_with_j7(
        &j4.base,
        j4.admit_community_profiles,
        &j4.profile_support_levels,
        &settings_j7,
    )?);
    let metrics = match j4.metrics_j4.as_ref() {
        Some(m) => {
            let weak_base = std::sync::Arc::downgrade(&base);
            let source: observability::ServiceInstancesSource = std::sync::Arc::new(move || {
                weak_base
                    .upgrade()
                    .map(|srv| srv.active_service_instances_counts())
                    .unwrap_or_default()
            });
            Some(observability::serve_metrics_with(m.address, metrics_tls, Some(source)).await?)
        }
        None => None,
    };
    let git_export = match settings_j7.git.as_ref() {
        Some(git) => Some(nos_server::operations_j7::start_git_export(
            std::sync::Arc::clone(&base),
            git,
        )?),
        None => None,
    };
    let direct_drifts = settings_j7.direct_drifts.as_ref().map(|dd| {
        tracing::info!(
            poll_interval_ms = dd.poll_interval.as_millis() as u64,
            filtered_devices = dd.devices.len(),
            "live direct drift polling active"
        );
        nos_server::operations_j7::start_direct_drifts(std::sync::Arc::clone(&base), dd)
    });
    // LSA: a top or middle node mounts its child nodes and runs the multi-stage queue; a middle or
    // lower node serves `nos-lsa` (already part of its core). Without `lsa:` nothing is built.
    let lsa_top = match j4.lsa.as_ref() {
        Some(lsa) if lsa.role.has_top_wiring() => {
            let settings = nos_server::lsa_wiring::lsa_settings(lsa, &j4.j8.commit_queue)?;
            let targets: Arc<dyn nos_server::lsa_wiring::LowerTargets> = base.clone();
            let top = nos_server::lsa_wiring::TopWiring::open(
                lsa,
                targets,
                base.shared_store(),
                settings,
                j4.j8.cluster.as_ref().map(|cluster| cluster.name.as_str()),
            )?;
            base.attach_lsa_top(Arc::clone(&top));
            tracing::info!(
                role = ?lsa.role,
                nodes = top.map().nodes().len(),
                "LSA: upper/middle dispatch active"
            );
            Some(top)
        }
        Some(_) => {
            tracing::info!("LSA: lower role, nos-lsa extension served by the core");
            None
        }
        None => None,
    };
    let users_path = j4.base.data.join("utilisateurs.json");
    nos_server::users_sync::sync_users_at_boot(&base.shared_store(), &users_path)?;
    let base_users = Arc::new(RwLock::new(nos_north::users::UserBase::open(&users_path)?));
    let local_authenticator = Arc::new(
        nos_north::users::LocalAuthenticator::try_new(
            Arc::clone(&base_users),
            restconf.certificate_rules.clone(),
            std::time::Duration::from_secs(j4.cache_duration_s),
            4,
        )?
        .with_external_reload(nos_server::users_sync::store_reload_hook(
            base.shared_store(),
        )),
    );
    base.attach_user_authenticator(base_users, Arc::clone(&local_authenticator));
    let authenticator =
        nos_server::aaa_wiring::build_authenticator_with_local(&j4, local_authenticator)?;
    // MCP endpoint: the configured mode is the ceiling; the replicated operator override lowers
    // it at runtime (`nos-server mcp mode`), and SIGHUP reloads the configured section.
    let mcp_runtime = Arc::new(nos_north::mcp::McpRuntime::new(
        j4.mcp.clone(),
        Arc::new(observability::ServerMcpObserver),
    ));
    mcp_runtime.set_override(nos_server::mcp_wiring::read_override(&base.shared_store()));
    if mcp_runtime.effective_mode().is_enabled() {
        tracing::info!(
            target: "nos::mcp",
            mode = mcp_runtime.effective_mode().name(),
            resource = %j4.mcp.resource,
            "MCP endpoint enabled"
        );
    }

    let cluster_node = if let Some(cluster) = &j4.j8.cluster {
        let authority = read_pem_j8(&cluster.authority)?;
        let certificate = read_pem_j8(&cluster.certificate)?;
        let mut key = nos_north::tls::read_private_key_secure(&cluster.key).map_err(|e| {
            anyhow::anyhow!(
                "cluster TLS private key rejected ({}): {e}",
                cluster.key.display()
            )
        })?;
        let certificates_result = nos_store::replication::network::NodeCertificates::from_pem(
            &authority,
            &certificate,
            &key,
        );
        key.fill(0);
        std::hint::black_box(&key);
        let certificates = certificates_result?;
        let folder_raft = j4.base.data.join("raft");
        let config_cluster = nos_store::replication::ConfigCluster {
            cluster_name: cluster.name.clone(),
            node_id: cluster.node_id,
            address: cluster.address.to_string(),
            pairs: cluster
                .pairs
                .iter()
                .map(|pair| nos_store::replication::PairConfigure {
                    id: pair.id,
                    address: pair.address.to_string(),
                    name: cluster.name.clone(),
                })
                .collect(),
            certificates,
            folder_raft: Some(folder_raft.clone()),
            timeouts: nos_store::replication::RaftTimeouts {
                heartbeat: std::time::Duration::from_millis(cluster.timeouts.heartbeat_ms),
                election_min: std::time::Duration::from_millis(cluster.timeouts.election_min_ms),
                election_max: std::time::Duration::from_millis(cluster.timeouts.election_max_ms),
                write_timeout: std::time::Duration::from_secs(cluster.timeouts.write_s),
                ..Default::default()
            },
            log_bytes_cap: None,
        };
        let schemas_provider: Arc<dyn nos_store::format::SchemasProvider + Send + Sync> =
            base.clone();
        let base_on_apply = Arc::clone(&base);
        let mcp_on_apply = Arc::clone(&mcp_runtime);
        let store_on_apply = base.shared_store();
        let node = Arc::new(
            nos_server::cluster::ClusterNode::start_with_schemas(
                nos_server::cluster::ConfigNode {
                    cluster: config_cluster,
                    max_protocol: nos_store::replication::network::PROTOCOL_MAX,
                    create: cluster.create && !folder_raft.exists(),
                },
                base.shared_store(),
                Some(schemas_provider),
                Some(Arc::new(move |_| {
                    base_on_apply.reload_replicated_state();
                    mcp_on_apply
                        .set_override(nos_server::mcp_wiring::read_override(&store_on_apply));
                })),
                Arc::new(LeaderTasksServer {
                    server: Arc::clone(&base),
                    users_path: users_path.clone(),
                    lsa: lsa_top.clone(),
                }),
                Arc::new(ClusterServerAlarms::new(Arc::clone(base.alarm_table()))),
            )
            .await?,
        );
        base.attach_cluster_node(Arc::clone(&node));
        Some(node)
    } else {
        base.resume_at_startup().await?;
        // Without a cluster this node is its own leader: the queue starts at once.
        if let Some(top) = &lsa_top {
            top.start_queue().await?;
        }
        None
    };
    let cluster_metrics_task = cluster_node
        .as_ref()
        .map(|node| nos_server::cluster_admin::spawn_cluster_metrics_watcher(Arc::clone(node)));
    let base_persistence = std::sync::Arc::clone(&base);
    let task_alarm_persistence = tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
        loop {
            interval.tick().await;
            if base_persistence.persist_alarms_j7().is_err() {
                tracing::warn!("J7 alarm persistence failed; new attempt scheduled");
            }
        }
    });
    if let Some(compat) = j4.compat.as_ref() {
        // The service points (templates) and the service schemas of the package paths.
        for path in &compat.package_paths {
            if path.is_dir() {
                base.load_package_services(path)?;
            }
        }
    }
    let python_bridge = if let Some(compat) = j4.compat.as_ref() {
        Some(start_compat_j6(compat, &base).await?)
    } else {
        None
    };
    let tracked_relaunches = python_bridge
        .as_ref()
        .map(|bridge| monitor_python_relaunches(std::sync::Arc::clone(bridge)));
    let queue_settings = nos_server::lsa_wiring::commit_queue_settings(&j4.j8.commit_queue)?;
    let cluster_admin = Arc::new(ServerClusterAdmin::new(
        base.shared_store(),
        cluster_node.clone(),
        j4.j8
            .cluster
            .as_ref()
            .map_or_else(String::new, |c| c.name.clone()),
        queue_settings.clone(),
    ));
    #[cfg(unix)]
    let control_socket_task =
        match nos_server::assembly::open_control_socket(&j4.j8.server.control_socket) {
            Ok(listener) => Some(spawn_control_socket_server(
                listener,
                Arc::clone(&base),
                Arc::clone(&cluster_admin),
                Some(Arc::new(nos_server::mcp_wiring::McpControl {
                    runtime: Some(Arc::clone(&mcp_runtime)),
                    store: base.shared_store(),
                    cluster: cluster_node.clone(),
                })),
            )),
            Err(error) if !j4.control_socket_explicit => {
                tracing::warn!(
                    socket = %j4.j8.server.control_socket.display(),
                    %error,
                    "default control socket could not be opened; continuing without local socket"
                );
                None
            }
            Err(error) => return Err(error),
        };
    let source_ncs = nos_compat::ncs_models::NcsModelSource::from_environment()?;
    let mut sources_yang = std::collections::HashMap::new();
    sources_yang.insert(
        ("nos-cluster".to_owned(), None),
        nos_server::server_schema::NOS_CLUSTER_MODULE.to_owned(),
    );
    sources_yang.insert(
        ("nos-onboarding".to_owned(), None),
        nos_server::server_schema::NOS_ONBOARDING_MODULE.to_owned(),
    );
    sources_yang.insert(
        ("nos-resource-manager".to_owned(), None),
        nos_server::server_schema::NOS_RESOURCE_MANAGER_MODULE.to_owned(),
    );
    if let Some(source_ncs) = &source_ncs {
        if let Some(folder) = source_ncs.folder() {
            if let Err(error) = schema_sources_collect(
                folder,
                &mut sources_yang,
                j4.base.yang_file_max_mib.saturating_mul(1024 * 1024),
            ) {
                tracing::warn!(path = %folder.display(), error = %error, "NCS YANG source collection skipped");
            }
        } else {
            for (name, text) in nos_compat::ncs_models::EMBEDDED_YANG_MODELS {
                sources_yang.insert((name.to_owned(), None), text.to_owned());
            }
        }
    }
    if let Some(compat) = j4.compat.as_ref() {
        for path in &compat.package_paths {
            if path.is_dir()
                && let Err(error) = schema_sources_collect(
                    path,
                    &mut sources_yang,
                    j4.base.yang_file_max_mib.saturating_mul(1024 * 1024),
                )
            {
                tracing::warn!(package = %path.display(), error = %error, "package YANG source collection skipped");
            }
        }
    }
    let served = nos_server::server_schema::build_with_ned_identities(
        source_ncs.as_ref(),
        &base.package_yang_files(),
        &base.ned_identities(),
    )?;
    for (package, reason) in &served.refused {
        tracing::warn!(package = %package, error = %reason, "package YANG models missing from the served schema");
    }
    let schema = served.schema;
    let package_modules = served.package_modules;
    let mut core = nos_server::assembly::ServerCore::with_sources(
        Arc::clone(&base),
        Arc::new(schema),
        sources_yang,
    )
    .with_commit_queue_settings(queue_settings)
    .with_package_modules(package_modules)
    .with_cli_host_name(cli.host_name.clone());
    if let Some(valeur_nacm) = j4.j7.nacm.as_ref() {
        let nacm = nos_server::nacm_equipements::NacmEquipements::from_yaml(valeur_nacm)
            .map_err(|error| anyhow::anyhow!("invalid NACM configuration : {error}"))?;
        core = core.avec_nacm_equipements(nacm);
        // The rights of the security rules (exemption) come from the same NACM section.
        let rights = nos_server::nacm_equipements::NacmEquipements::from_yaml(valeur_nacm)
            .map_err(|error| anyhow::anyhow!("invalid NACM configuration : {error}"))?;
        base.set_rule_permissions(Arc::new(rights));
    }
    if let Some(cluster) = &j4.j8.cluster {
        let mut peer_restconf = std::collections::HashMap::new();
        if let Some(local_url) = &cluster.advertise_restconf {
            peer_restconf.insert(cluster.node_id.to_string(), local_url.clone());
            peer_restconf.insert(cluster.address.to_string(), local_url.clone());
        }
        for pair in &cluster.pairs {
            if let Some(url) = &pair.advertise_restconf {
                peer_restconf.insert(pair.id.to_string(), url.clone());
                peer_restconf.insert(pair.address.to_string(), url.clone());
            }
        }
        core.set_cluster_redirect_policy(
            cluster.name.clone(),
            cluster.redirect_writes,
            peer_restconf,
        );
    }
    let core = Arc::new(core);
    if let Some(node) = &cluster_node {
        core.attach_cluster_arc(Arc::clone(node));
    } else if j4
        .lsa
        .as_ref()
        .is_some_and(|lsa| lsa.role == config::LsaRole::Lower)
    {
        // A lower node on its own resumes the items of its queue at once. In a cluster the queue
        // starts on the first call, as before: only the leader may run it.
        if let Err(error) = core.start_lower_queue().await {
            tracing::warn!(%error, "the commit queue of the lower node could not be started");
        }
    }
    // A confirmed commit of service data that was waiting when the node went away is not confirmed:
    // it is undone (or waits again for the rest of its delay when it has a `persist` token).
    match core.recover_service_confirmations().await {
        Ok(0) => {}
        Ok(found) => tracing::info!(found, "waiting confirmed service commits settled at start"),
        Err(error) => {
            tracing::warn!(%error, "waiting confirmed service commits could not be settled")
        }
    }
    let mut limits = ListenerLimits::default();
    limits.message_max_size = j4.limits.max_size_mib.saturating_mul(1024 * 1024);
    limits.sessions_max = j4.limits.sessions_max;
    limits.max_requests_per_session = j4.limits.jsonrpc_requests_per_session;
    limits.inactivity_jsonrpc = std::time::Duration::from_secs(restconf.jsonrpc_session_timeout_s);
    let core_trait: Arc<dyn nos_north::tls::Core> = core.clone();
    let context = Arc::new(
        ListenersContext::new(core_trait, authenticator, limits).with_mcp(Arc::clone(&mcp_runtime)),
    );
    let ssh_keys = |c: &config::SshJ4| {
        vec![HostKey {
            algorithm: "ssh-ed25519".to_owned(),
            path: c.host_key.clone(),
        }]
    };
    let listeners_configuration = ConfigListeners {
        https_address: restconf.address,
        tls: {
            let mut t = ConfigTls::new_value(restconf.certificate.clone(), restconf.key.clone());
            t.client_authorities = restconf.client_authority.clone();
            t.require_client_certificate = restconf.client_certificate == "require";
            t.name_rules = restconf.certificate_rules.clone();
            t.cache_duration = std::time::Duration::from_secs(j4.cache_duration_s);
            t
        },
        netconf: ConfigSsh::new_value(netconf.address, ssh_keys(netconf)),
        cli: ConfigSsh::new_value(cli.address, ssh_keys(cli)),
    };
    let listeners = nos_north::restconf::start_listeners(&listeners_configuration, context).await?;
    observability::observe_startup(startup_start.elapsed());
    tracing::info!(https = %listeners.https_address(), netconf = %listeners.netconf_address(), cli = %listeners.cli_address(), "J4 gates ready");
    #[cfg(unix)]
    loop {
        tokio::select! {
            _ = signal_interrupt.recv() => break,
            _ = signal_terminate.recv() => break,
            _ = signal_hangup.recv() => {
                nos_server::mcp_wiring::reload_policy(std::path::Path::new(&path), &mcp_runtime);
                match base.reload_profiles() {
                    Ok(count) => tracing::info!(profiles = count, "YAML profiles reloaded by SIGHUP"),
                    Err(error) => tracing::warn!(error = %error, "YAML profile reload refused; previous profiles kept"),
                }
                if let Some(top) = &lsa_top {
                    // An invalid map is refused and the old one stays active.
                    match top.reload() {
                        Ok(nodes) => tracing::info!(nodes, "LSA map reloaded by SIGHUP"),
                        Err(error) => tracing::warn!(error = %error, "LSA map reload refused; previous map kept"),
                    }
                }
                if j4.compat.is_some() {
                    use nos_north::commands::PackagesEngine;
                    match base.reload_packages(false).await {
                        Ok(report) => tracing::info!(added_items = report.added_items, removed_entries = report.removed_entries, modifies = report.modifies, "package reload requested by SIGHUP"),
                        Err(error) => tracing::warn!(error = %error, "package reload refused"),
                    }
                } else {
                    tracing::info!("SIGHUP received ; no J6 package loader is configured");
                }
            }
        }
    }
    #[cfg(not(unix))]
    wait_termination().await?;
    // `docker stop` and `systemd` give a short grace period and then send SIGKILL. A store that is
    // still open at that moment is left flagged as "not shut down cleanly" (the next start has to
    // repair it), so each stage of the shutdown below is bounded and the store is released as
    // soon as the stages end.
    tracing::info!("shutdown requested : closing the gates, the queue and the store");
    if let Some(task) = tracked_relaunches {
        task.abort();
        let _ = task.await;
    }
    #[cfg(unix)]
    if let Some(task) = control_socket_task {
        task.abort();
        let _ = task.await;
        let _ = std::fs::remove_file(&j4.j8.server.control_socket);
    }
    core.mark_stop();
    if let Some(dd) = direct_drifts {
        dd.stop().await;
    }
    if let Some(export) = git_export
        && let Err(error) = export.stop().await
    {
        tracing::warn!(error = %error, "Git export did not stop cleanly");
    }
    if let Some(task) = metrics {
        observability::stop_metrics();
        let _ = task.await;
    }
    if tokio::time::timeout(std::time::Duration::from_secs(6), listeners.stop())
        .await
        .is_err()
    {
        tracing::warn!("the gates did not finish closing in 6 s ; shutdown continues");
    }
    drop(core);
    task_alarm_persistence.abort();
    let _ = task_alarm_persistence.await;
    if base.persist_alarms_j7().is_err() {
        tracing::warn!("final flush of J7 alarms impossible");
    }
    if let Some(bridge) = python_bridge {
        bridge.stop().await;
    }
    // Stop the LSA scheduler after its in-flight calls, then cut the link to the server.
    if let Some(top) = lsa_top {
        top.stop_queue().await;
        base.detach_lsa_top();
    }
    if let Some(task) = cluster_metrics_task {
        task.abort();
        let _ = task.await;
    }
    if let Some(node) = cluster_node {
        node.stop_shared().await?;
        drop(node);
    }
    tracing::info!("clean shutdown completed");
    Ok(())
}

/// Reads every `*.yang` file under `folder` (depth at most 6, 16 MiB per file) and records its
/// text under `(module name, revision)`, from a `name@revision.yang` file name, or `(name, None)`.
fn schema_sources_collect(
    folder: &std::path::Path,
    sources: &mut std::collections::HashMap<(String, Option<String>), String>,
    file_max_bytes: u64,
) -> anyhow::Result<()> {
    use std::io::Read as _;

    fn walk(
        folder: &std::path::Path,
        depth: usize,
        sources: &mut std::collections::HashMap<(String, Option<String>), String>,
        file_max_bytes: u64,
    ) -> anyhow::Result<()> {
        let entries = match std::fs::read_dir(folder) {
            Ok(entries) => entries,
            Err(_) if depth > 0 => return Ok(()),
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("reading YANG folder {}", folder.display()));
            }
        };
        let mut paths: Vec<std::path::PathBuf> =
            entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
        paths.sort();
        for path in paths {
            if path.is_dir() {
                if depth < 6 {
                    walk(&path, depth + 1, sources, file_max_bytes)?;
                }
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("yang") {
                continue;
            }
            let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            let key = match stem.split_once('@') {
                Some((name, revision)) => (name.to_owned(), Some(revision.to_owned())),
                None => (stem.to_owned(), None),
            };
            let metadata = std::fs::metadata(&path)
                .with_context(|| format!("reading YANG file {}", path.display()))?;
            if metadata.len() > file_max_bytes {
                anyhow::bail!(
                    "the YANG file {} exceeds {file_max_bytes} bytes",
                    path.display()
                );
            }
            let file = std::fs::File::open(&path)
                .with_context(|| format!("opening YANG file {}", path.display()))?;
            let mut bytes = Vec::new();
            std::io::Read::take(file, file_max_bytes.saturating_add(1))
                .read_to_end(&mut bytes)
                .with_context(|| format!("reading YANG file {}", path.display()))?;
            if bytes.len() as u64 > file_max_bytes {
                anyhow::bail!(
                    "the YANG file {} exceeds {file_max_bytes} bytes",
                    path.display()
                );
            }
            let text = String::from_utf8(bytes)
                .with_context(|| format!("YANG file {} is not UTF-8", path.display()))?;
            sources.entry(key).or_insert(text);
        }
        Ok(())
    }
    let mut yang_folders = Vec::new();
    if folder.join("package-meta-data.xml").is_file() {
        let yang = folder.join("src/yang");
        if yang.is_dir() {
            yang_folders.push(yang);
        }
    } else {
        let entries = std::fs::read_dir(folder)
            .with_context(|| format!("reading package folder {}", folder.display()))?;
        let mut package_folders = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.is_dir() && path.join("package-meta-data.xml").is_file() {
                package_folders.push(path.join("src/yang"));
            }
        }
        if package_folders.is_empty() {
            // A standalone model directory (for example the configured NCS model replacement).
            yang_folders.push(folder.to_path_buf());
        } else {
            yang_folders.extend(package_folders.into_iter().filter(|path| path.is_dir()));
        }
    }
    for yang_folder in yang_folders {
        let mut package_sources = std::collections::HashMap::new();
        match walk(&yang_folder, 0, &mut package_sources, file_max_bytes) {
            Ok(()) => sources.extend(package_sources),
            Err(error) => {
                tracing::warn!(package = %yang_folder.display(), error = %error, "YANG source collection skipped for package");
            }
        }
    }
    Ok(())
}

fn read_pem_j8(path: &std::path::Path) -> anyhow::Result<Vec<u8>> {
    use std::io::Read as _;
    const LIMIT: u64 = 1_048_576;
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > LIMIT {
        anyhow::bail!("cluster TLS file larger than 1 MiB");
    }
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > LIMIT {
        anyhow::bail!("cluster TLS file larger than 1 MiB");
    }
    Ok(bytes)
}

fn monitor_python_relaunches(
    bridge: std::sync::Arc<nos_compat::python_bridge::PythonBridge>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
        loop {
            interval.tick().await;
            for vm in bridge.vms_state() {
                observability::observe_python_relaunches(vm.id.name(), u64::from(vm.relaunches));
            }
        }
    })
}

async fn start_compat_j6(
    compat: &config::CompatJ6,
    server: &std::sync::Arc<Server>,
) -> anyhow::Result<std::sync::Arc<nos_compat::python_bridge::PythonBridge>> {
    use nos_compat::loader::{ConfigLoader, Loader};
    use nos_compat::python_bridge::{ConfigBridge, PythonBridge};
    let loader = std::sync::Arc::new(Loader::new(ConfigLoader {
        emulated_ncs_version: compat.emulated_ncs_version.clone(),
        state_directory: compat.state_directory.clone(),
        yang_file_max_mib: compat.yang_file_max_mib,
        ..ConfigLoader::default()
    }));
    for (identity, profile) in &compat.ned_id_profiles {
        if let Some((space, name)) = identity.rsplit_once(':') {
            loader.associate_ned_id(
                nos_compat::meta_package::NedIdentity::new(space, name),
                profile,
            );
        }
    }
    loader
        .do_load(&compat.package_paths)
        .await
        .map_err(|e| anyhow::anyhow!("loading J6 packages : {e}"))?;
    for package in loader.state() {
        if package.status == nos_compat::loader::PackageStatus::Error {
            tracing::warn!(
                package = %package.name,
                error = %package.error.as_ref().map(ToString::to_string).unwrap_or_else(|| "unknown package error".to_owned()),
                "package discarded at startup"
            );
        }
    }
    let site = std::process::Command::new(&compat.command)
        .args([
            "-c",
            "import site, sys; print(sys.executable); print(site.getusersitepackages())",
        ])
        .output()
        .with_context(|| format!("looking up Python dependencies with {}", compat.command))?;
    let mut configuration = ConfigBridge {
        state_directory: compat.state_directory.clone(),
        emulated_ncs_version: compat.emulated_ncs_version.clone(),
        program_python: compat.command.clone(),
        connection_timeout: std::time::Duration::from_secs(compat.timeouts_s.connection),
        new_session_timeout: std::time::Duration::from_secs(compat.timeouts_s.new_session),
        request_timeout: std::time::Duration::from_secs(compat.timeouts_s.request),
        action_timeout: std::time::Duration::from_secs(compat.timeouts_s.action),
        stop_timeout: std::time::Duration::from_secs(compat.timeouts_s.stopping),
        max_memory_mib: Some(compat.memory_limit_mib),
        max_simultaneous_callbacks: compat.simultaneous_callbacks,
        waiting_relaunch_initial: std::time::Duration::from_secs(compat.relaunch.initial_s),
        waiting_relaunch_max: std::time::Duration::from_secs(compat.relaunch.cap_s),
        failures_before_failed: compat.relaunch.failures_before_failed,
        ..ConfigBridge::default()
    };
    if site.status.success()
        && let Ok(output) = String::from_utf8(site.stdout.clone())
        && let Some(executable) = output.lines().next()
    {
        let executable = std::path::PathBuf::from(executable.trim());
        if executable.is_absolute() && executable.is_file() {
            configuration.program_python = executable.to_string_lossy().into_owned();
        }
    }
    if !loader.definitions_vm().is_empty() {
        let executable_directory = std::env::current_exe()
            .ok()
            .and_then(|path| path.parent().map(std::path::Path::to_path_buf));
        let source_library =
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../nos-compat/python");
        let library = resolve_python_library(
            compat.python_library_path.as_deref(),
            std::env::var_os("NOS_PYTHON_LIB")
                .map(std::path::PathBuf::from)
                .as_deref(),
            executable_directory.as_deref(),
            std::path::Path::new("/opt/nos/python"),
            &source_library,
        )?;
        configuration.python_bridge_paths.push(library);
    }
    if site.status.success()
        && let Ok(output) = String::from_utf8(site.stdout)
        && let Some(path) = output.lines().nth(1)
    {
        let path = std::path::PathBuf::from(path.trim());
        if path.is_absolute() && path.is_dir() {
            configuration.python_bridge_paths.push(path);
        }
    }
    let dependencies = std::process::Command::new(&compat.command)
        .args([
            "-c",
            "import pathlib, grpc, google.protobuf; print(pathlib.Path(grpc.__file__).parent.parent); print(pathlib.Path(google.protobuf.__file__).parent.parent)",
        ])
        .output();
    if let Ok(output) = dependencies
        && output.status.success()
        && let Ok(paths) = String::from_utf8(output.stdout)
    {
        for path in paths.lines() {
            let path = std::path::PathBuf::from(path.trim());
            if path.is_absolute()
                && path.is_dir()
                && let Ok(path) = std::fs::canonicalize(path)
                && !configuration.python_bridge_paths.contains(&path)
            {
                configuration.python_bridge_paths.push(path);
            }
        }
    }
    std::fs::create_dir_all(&compat.state_directory).with_context(|| {
        format!(
            "creating J6 state directory {}",
            compat.state_directory.display()
        )
    })?;
    let bridge = std::sync::Arc::new(
        PythonBridge::start(configuration)
            .await
            .map_err(|e| anyhow::anyhow!("starting the J6 Python bridge : {e}"))?,
    );
    for definition in loader.definitions_vm() {
        bridge
            .launch_vm(definition)
            .await
            .map_err(|e| anyhow::anyhow!("starting a Python VM : {e}"))?;
    }
    for point in bridge.points_recorded() {
        let callback = bridge.callback_for(&point.point);
        server.record_external_callback(&point.point, callback)?;
    }
    for nano in bridge.nano_services_recorded() {
        let callback = bridge.nano_callback_for(&nano.point, &nano.componenttype, &nano.state);
        server.record_external_nano_callback(
            &nano.point,
            &nano.componenttype,
            &nano.state,
            callback,
        );
    }
    for state in loader.state() {
        observability::observe_package_state(&state.name, state.status.text());
    }
    server.attach_j6(loader, std::sync::Arc::clone(&bridge));
    tracing::info!("J6 packages loaded and Python VMs started");
    Ok(bridge)
}

fn resolve_python_library(
    explicit: Option<&std::path::Path>,
    environment: Option<&std::path::Path>,
    executable_directory: Option<&std::path::Path>,
    opt_library: &std::path::Path,
    source_library: &std::path::Path,
) -> anyhow::Result<std::path::PathBuf> {
    let mut candidates = Vec::new();
    candidates.extend(explicit.map(std::path::Path::to_path_buf));
    candidates.extend(environment.map(std::path::Path::to_path_buf));
    if let Some(directory) = executable_directory {
        candidates.push(directory.join("../share/nos/python"));
    }
    candidates.push(opt_library.to_path_buf());
    candidates.push(source_library.to_path_buf());
    for candidate in &candidates {
        if candidate.join("ncs/__init__.py").is_file() {
            return std::fs::canonicalize(candidate)
                .with_context(|| format!("resolving Python library path {}", candidate.display()));
        }
    }
    anyhow::bail!(
        "Python packages are present but no valid ncs library was found; tried: {}",
        candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn build_metrics_tls_acceptor(
    metrics: &config::MetricsDay4,
    restconf: &config::RestconfJ4,
    cache_duration_s: u64,
) -> anyhow::Result<tokio_rustls::TlsAcceptor> {
    let cert = metrics
        .certificate
        .clone()
        .unwrap_or_else(|| restconf.certificate.clone());
    let key = metrics.key.clone().unwrap_or_else(|| restconf.key.clone());
    let mut tls = ConfigTls::new_value(cert, key);
    tls.cache_duration = std::time::Duration::from_secs(cache_duration_s);
    let mut server_cfg = (*nos_north::tls::config_server(&tls)
        .map_err(|e| anyhow::anyhow!("metrics TLS validation : {e}"))?)
    .clone();
    server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(
        server_cfg,
    )))
}

fn verify_configuration_j4(path: &std::path::Path) -> anyhow::Result<()> {
    let configuration = config::load_j4(path)?;
    let restconf = configuration.restconf.as_ref().ok_or_else(|| {
        anyhow::anyhow!("listeners.restconf is required to validate the J4 server")
    })?;
    let mut tls = ConfigTls::new_value(restconf.certificate.clone(), restconf.key.clone());
    tls.client_authorities = restconf.client_authority.clone();
    tls.require_client_certificate = restconf.client_certificate == "require";
    tls.name_rules = restconf.certificate_rules.clone();
    tls.cache_duration = std::time::Duration::from_secs(configuration.cache_duration_s);
    if restconf.client_certificate != "none" && tls.client_authorities.is_none() {
        anyhow::bail!(
            "listeners.restconf.client_authority is required when client certificates are enabled"
        );
    }
    nos_north::tls::config_server(&tls)
        .map_err(|e| anyhow::anyhow!("HTTPS TLS validation : {e}"))?;
    if let Some(metrics) = configuration.metrics_j4.as_ref() {
        if !metrics.address.ip().is_loopback() && !metrics.tls && !metrics.allow_non_loopback {
            anyhow::bail!(
                "metrics.tls or metrics.allow_non_loopback must be true when metrics.address is outside loopback"
            );
        }
        if metrics.tls {
            let _ = build_metrics_tls_acceptor(metrics, restconf, configuration.cache_duration_s)?;
        }
    }
    for (name, listener) in [
        ("netconf", configuration.netconf.as_ref()),
        ("cli", configuration.cli.as_ref()),
    ] {
        let Some(listener) = listener else {
            anyhow::bail!("listeners.{name} is required for the J4 server");
        };
        if !listener.host_key.is_file() {
            anyhow::bail!(
                "listeners.{name}.host_key not found : {}",
                listener.host_key.display()
            );
        }
    }
    nos_server::assembly::verify_server_profiles_directory(&configuration.base.profiles)?;
    nos_server::aaa_wiring::validate_authentication(&configuration.authentication)?;
    if let Some(valeur_nacm) = configuration.j7.nacm.as_ref() {
        let _ = nos_server::nacm_equipements::NacmEquipements::from_yaml(valeur_nacm)
            .map_err(|error| anyhow::anyhow!("invalid NACM configuration : {error}"))?;
    }
    if let Some(compat) = &configuration.compat {
        for path in &compat.package_paths {
            if !path.exists() {
                anyhow::bail!("compat.package_paths not found : {}", path.display());
            }
        }
    }
    if let Some(cluster) = &configuration.j8.cluster {
        for (name, file) in [
            ("cluster.certificate", &cluster.certificate),
            ("cluster.key", &cluster.key),
            ("cluster.authority", &cluster.authority),
        ] {
            if !file.is_file() {
                anyhow::bail!("{name} not found : {}", file.display());
            }
        }
        let authority = read_bounded_tls_file(&cluster.authority, "authority")?;
        let certificate = read_bounded_tls_file(&cluster.certificate, "certificate")?;
        let mut key = nos_north::tls::read_private_key_secure(&cluster.key).map_err(|e| {
            anyhow::anyhow!(
                "cluster TLS private key rejected ({}): {e}",
                cluster.key.display()
            )
        })?;
        let check_result = nos_store::replication::network::NodeCertificates::from_pem(
            &authority,
            &certificate,
            &key,
        );
        key.fill(0);
        std::hint::black_box(&key);
        check_result
            .map_err(|_| anyhow::anyhow!("invalid cluster TLS certificate, key or authority"))?;
    }
    Ok(())
}

fn read_bounded_tls_file(path: &std::path::Path, nature: &str) -> anyhow::Result<Vec<u8>> {
    use std::io::Read;
    const LIMIT: u64 = 1_048_576;
    let file = std::fs::File::open(path)
        .map_err(|_| anyhow::anyhow!("cannot open the cluster TLS {nature}"))?;
    if file.metadata()?.len() > LIMIT {
        anyhow::bail!("cluster TLS {nature} file larger than 1 MiB");
    }
    let mut content = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut content)?;
    if content.len() as u64 > LIMIT {
        anyhow::bail!("cluster TLS {nature} file larger than 1 MiB");
    }
    Ok(content)
}

fn is_serve_invocation(arguments: &[String]) -> bool {
    let mut iter = arguments.iter().map(String::as_str);
    while let Some(argument) = iter.next() {
        match argument {
            "serve" => return true,
            "--with-package-reload" | "--with-package-reload-force" | "--with-reload-packages" => {}
            "--config"
            | "--data"
            | "--schema-cache"
            | "--profiles"
            | "--packages"
            | "--service-substitute"
            | "--metrics"
            | "--metrics-file"
            | "--otlp"
            | "--prepare-timeout"
            | "--decision-timeout"
            | "--confirm-timeout"
            | "--lock-timeout"
            | "--parallelism" => {
                if iter.next().is_none() {
                    return false;
                }
            }
            _ => return false,
        }
    }
    false
}

fn subcommand_requests_help(command: &[String]) -> Option<String> {
    let mut iter = command.iter().map(String::as_str);
    while let Some(argument) = iter.next() {
        match argument {
            "--message"
            | "--reason"
            | "--author"
            | "--set"
            | "--delete"
            | "--file"
            | "--format"
            | "--fingerprint"
            | "--host"
            | "--port"
            | "--profile"
            | "--ned-id"
            | "--host-fingerprint"
            | "--var-user"
            | "--var-password"
            | "--device"
            | "--limit"
            | "--password-file"
            | "--brand"
            | "--model"
            | "--family"
            | "--version"
            | "--persist"
            | "--persist-id"
            | "--path"
            | "--since"
            | "--until"
            | "--remote-user"
            | "--umap"
            | "--password-env"
            | "--secondary-password-env"
            | "--secondary-password-file"
            | "--ssh-key-env"
            | "--ssh-key-file"
            | "--passphrase-env"
            | "--passphrase-file"
            | "--authgroup"
            | "--max-parallel" => {
                let _ = iter.next();
            }
            "--help" | "-h" => {
                let text = if is_generate_profile_command(command) {
                    format!("{GENERATE_PROFILE_USAGE}\n")
                } else if is_onboarding_command(command) {
                    help_onboarding()
                } else if nos_server::proposals_wiring::is_proposal_command(command) {
                    nos_server::proposals_wiring::PROPOSAL_USAGE.to_owned()
                } else if is_j8_command(command) {
                    let mut out = Vec::new();
                    let mut err = Vec::new();
                    struct HelpOnlyEngine;
                    impl nos_north::commands::CommitQueueEngine for HelpOnlyEngine {}
                    impl nos_north::commands::ClusterEngine for HelpOnlyEngine {}
                    let _ = execute_j8(&["help".to_owned()], &HelpOnlyEngine, &mut out, &mut err);
                    String::from_utf8_lossy(&out).into_owned()
                } else if is_service_command(command) {
                    help_services()
                } else if is_packages_command(command) {
                    help_packages()
                } else if nos_server::waves_wiring::is_wave_command(command) {
                    nos_server::waves_wiring::WAVE_USAGE.to_owned()
                } else {
                    help_cli()
                };
                return Some(text);
            }
            _ => {}
        }
    }
    None
}

fn help_cli() -> String {
    let _ = help_j2;
    let _ = help_j3;
    format!(
        "{}\n{}\nAdditional global options :\n  --config <file.yaml>  Read paths and control socket from a J4-J8 YAML configuration\n  --packages <folder>   Load service packages at startup\n  --service-substitute <file> Load the declarative service substitute\n\nDaemon and validation commands :\n  nos-server serve --config <file.yaml> [--data <folder>] [--schema-cache <folder>] [--profiles <folder>]\n  nos-server --verify-config <file.yaml>\n  nos-server --version\n\nMCP endpoint (AI assistants) :\n  nos-server mcp status\n  nos-server mcp mode <disabled|read|propose> [--reason <text>]\n  nos-server mcp mode --clear [--reason <text>]\n",
        help_packages(),
        help_onboarding()
    )
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct ControlRequest {
    command: Vec<String>,
    #[serde(default)]
    stdin: Option<String>,
    #[serde(default)]
    onboarding_secrets: std::collections::BTreeMap<String, String>,
}

#[cfg(unix)]
#[derive(serde::Serialize, serde::Deserialize)]
struct ControlResponse {
    code: u8,
    stdout: String,
    stderr: String,
}

#[cfg(unix)]
const CONTROL_FRAME_MAX_BYTES: usize = 16 * 1024 * 1024;

#[cfg(unix)]
fn candidate_control_sockets(configuration: &config::Configuration) -> Vec<std::path::PathBuf> {
    let mut sockets = Vec::new();
    let mut push_unique = |path: std::path::PathBuf| {
        if !sockets.contains(&path) {
            sockets.push(path);
        }
    };
    if let Some(explicit) = &configuration.control_socket {
        push_unique(explicit.clone());
    }
    push_unique(configuration.data.join("nos-control.sock"));
    push_unique(configuration.data.join("nos-controle.sock"));
    if configuration.control_socket.is_none() && !configuration.data_explicit {
        push_unique(std::path::PathBuf::from("/run/nos/nos-control.sock"));
    }
    sockets
}

#[cfg(unix)]
async fn write_control_frame<S: tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    payload: &[u8],
) -> anyhow::Result<()> {
    use tokio::io::AsyncWriteExt;
    if payload.len() > CONTROL_FRAME_MAX_BYTES {
        anyhow::bail!("control socket frame exceeds maximum allowed size");
    }
    let len = u32::try_from(payload.len())?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(payload).await?;
    stream.flush().await?;
    Ok(())
}

#[cfg(unix)]
async fn read_control_frame<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> anyhow::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).await?;
    let len = usize::try_from(u32::from_be_bytes(header))?;
    if len > CONTROL_FRAME_MAX_BYTES {
        anyhow::bail!("control socket frame exceeds maximum allowed size");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(buf)
}

#[cfg(unix)]
fn spawn_control_socket_server(
    listener: tokio::net::UnixListener,
    server: Arc<Server>,
    cluster_admin: Arc<ServerClusterAdmin>,
    mcp: Option<Arc<nos_server::mcp_wiring::McpControl>>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            let srv = Arc::clone(&server);
            let admin = Arc::clone(&cluster_admin);
            let mcp = mcp.clone();
            tokio::spawn(async move {
                let Some(raw_req) = tokio::time::timeout(
                    std::time::Duration::from_secs(15),
                    read_control_frame(&mut stream),
                )
                .await
                .ok()
                .and_then(Result::ok) else {
                    return;
                };
                let Ok(request) = yaml_serde::from_slice::<ControlRequest>(&raw_req) else {
                    return;
                };
                let mut stdin_cursor =
                    std::io::Cursor::new(request.stdin.unwrap_or_default().into_bytes());
                let mut stdout_buf = Vec::new();
                let mut stderr_buf = Vec::new();
                let code = if nos_server::mcp_wiring::is_mcp_command(&request.command) {
                    match &mcp {
                        Some(control) => {
                            control
                                .execute(&request.command, &mut stdout_buf, &mut stderr_buf)
                                .await
                        }
                        None => {
                            stderr_buf.extend_from_slice(b"error: MCP control is not available\n");
                            1
                        }
                    }
                } else if nos_server::proposals_wiring::is_proposal_command(&request.command) {
                    let control = nos_server::proposals_wiring::ProposalControl {
                        server: srv.as_ref(),
                        cluster: srv.cluster_node(),
                    };
                    control
                        .execute(&request.command, &mut stdout_buf, &mut stderr_buf)
                        .await
                } else if is_packages_command(&request.command) {
                    execute_packages(
                        &request.command,
                        srv.as_ref(),
                        &mut stdin_cursor,
                        &mut stdout_buf,
                        &mut stderr_buf,
                    )
                    .await
                    .value()
                } else if is_onboarding_command(&request.command) {
                    execute_onboarding_resolved(
                        &request.command,
                        srv.as_ref(),
                        &request.onboarding_secrets,
                        &mut stdout_buf,
                        &mut stderr_buf,
                    )
                    .await
                    .value()
                } else if is_j8_command(&request.command) {
                    let cmd_owned = request.command.clone();
                    let (j8_code, out_bytes, err_bytes) = tokio::task::spawn_blocking(move || {
                        let mut out_b = Vec::new();
                        let mut err_b = Vec::new();
                        let c =
                            execute_j8(&cmd_owned, admin.as_ref(), &mut out_b, &mut err_b).value();
                        (c, out_b, err_b)
                    })
                    .await
                    .unwrap_or((21, Vec::new(), Vec::new()));
                    stdout_buf = out_bytes;
                    stderr_buf = err_bytes;
                    j8_code
                } else if nos_server::waves_wiring::is_wave_command(&request.command) {
                    let control = nos_server::waves_wiring::WaveControl {
                        store: srv.shared_store(),
                        registry: std::sync::Arc::new(
                            nos_server::waves_wiring::WaveRegistry::default(),
                        ),
                        defaults: nos_server::operations_j7::WavesSettings::default(),
                        cluster: srv.cluster_node(),
                    };
                    control.execute(&request.command, &mut stdout_buf, &mut stderr_buf)
                } else {
                    execute_command_with_input(
                        &request.command,
                        srv.as_ref(),
                        &mut stdin_cursor,
                        &mut stdout_buf,
                        &mut stderr_buf,
                    )
                    .await
                };
                let response = ControlResponse {
                    code,
                    stdout: String::from_utf8_lossy(&stdout_buf).into_owned(),
                    stderr: String::from_utf8_lossy(&stderr_buf).into_owned(),
                };
                if let Ok(encoded) = yaml_serde::to_string(&response) {
                    let _ = write_control_frame(&mut stream, encoded.as_bytes()).await;
                }
            });
        }
    })
}

/// Resolves relative paths passed after `--file` or `--password-file` against the caller's
/// current working directory before forwarding a command over the daemon control socket.
#[cfg(unix)]
fn resolve_relative_file_args(command: &[String]) -> Vec<String> {
    let cwd = std::env::current_dir().ok();
    let mut out = Vec::with_capacity(command.len());
    let mut resolve_next = false;
    for arg in command {
        if resolve_next {
            resolve_next = false;
            let p = std::path::Path::new(arg);
            if p.is_relative()
                && let Some(dir) = &cwd
            {
                out.push(dir.join(p).to_string_lossy().into_owned());
                continue;
            }
        } else if matches!(arg.as_str(), "--file" | "--password-file") {
            resolve_next = true;
        }
        out.push(arg.clone());
    }
    out
}

#[cfg(unix)]
async fn try_execute_via_control_socket(
    configuration: &config::Configuration,
    command: &[String],
) -> anyhow::Result<Option<u8>> {
    use std::io::Write;
    let sockets = candidate_control_sockets(configuration);
    let mut connected = None;
    for path in sockets {
        if let Ok(stream) = tokio::net::UnixStream::connect(&path).await {
            connected = Some(stream);
            break;
        }
    }
    let Some(mut stream) = connected else {
        return Ok(None);
    };
    let onboarding_secrets = if is_onboarding_command(command) {
        let stdin = std::io::stdin();
        let mut entry = stdin.lock();
        match pre_resolve_onboarding_secrets(command, &mut entry) {
            Ok(resolved) => resolved,
            Err(error) => {
                let mut err = std::io::stderr().lock();
                let _ = writeln!(err, "error: {error}");
                let _ = err.flush();
                return Ok(Some(error.exit_code().value()));
            }
        }
    } else {
        std::collections::BTreeMap::new()
    };
    let stdin_line =
        if is_user_command(command) && command.iter().any(|arg| arg == "--password-stdin") {
            use std::io::BufRead;
            let stdin = std::io::stdin();
            let mut line = String::new();
            let mut bounded = std::io::Read::take(stdin.lock(), 1024);
            let _ = bounded.read_line(&mut line);
            Some(line)
        } else {
            None
        };
    let request = ControlRequest {
        command: resolve_relative_file_args(command),
        stdin: stdin_line,
        onboarding_secrets,
    };
    let encoded = yaml_serde::to_string(&request)?;
    write_control_frame(&mut stream, encoded.as_bytes()).await?;
    let raw_resp = read_control_frame(&mut stream).await?;
    let response: ControlResponse = yaml_serde::from_slice(&raw_resp)?;
    {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(response.stdout.as_bytes());
        let _ = out.flush();
    }
    {
        let mut err = std::io::stderr().lock();
        let _ = err.write_all(response.stderr.as_bytes());
        let _ = err.flush();
    }
    Ok(Some(response.code))
}

fn prepare_command(
    arguments: &[String],
) -> anyhow::Result<Option<(config::Configuration, Vec<String>)>> {
    if help_only(arguments) {
        return Ok(None);
    }
    let (configuration, command) = config::load_j2(arguments)?;
    if configuration.otlp.is_some() && help_only(&command) {
        anyhow::bail!("--otlp does not apply to a help command");
    }
    if help_only(&command) {
        return Ok(None);
    }
    Ok(Some((configuration, command)))
}

fn help_only(arguments: &[String]) -> bool {
    matches!(
        arguments.first().map(String::as_str),
        Some("--help" | "-h" | "help")
    ) && arguments.len() == 1
}

fn configuration_for_server(
    configuration: &config::Configuration,
    service: bool,
) -> config::Configuration {
    let mut outcome = configuration.clone();
    if !service {
        outcome.packages = None;
        outcome.substitute = None;
    }
    outcome
}

fn is_measured_transaction(command: &[String]) -> bool {
    matches!(command.first().map(String::as_str), Some("transaction"))
        && matches!(command.get(1).map(String::as_str), Some("plan" | "apply"))
}

async fn execute_command(
    command: &[String],
    server: &Server,
    output: &mut impl std::io::Write,
    errors: &mut impl std::io::Write,
) -> u8 {
    let stdin = std::io::stdin();
    let mut entry = stdin.lock();
    execute_command_with_input(command, server, &mut entry, output, errors).await
}

async fn execute_command_with_input(
    command: &[String],
    server: &Server,
    entry: &mut impl std::io::Read,
    output: &mut impl std::io::Write,
    errors: &mut impl std::io::Write,
) -> u8 {
    if is_generate_profile_command(command) {
        execute_generate_profile(command, server, output, errors).await
    } else if is_onboarding_command(command) {
        execute_onboarding(command, server, entry, output, errors)
            .await
            .value()
    } else if is_user_command(command) {
        execute_users(command, server, entry, output, errors)
            .await
            .value()
    } else if is_service_command(command) {
        let operation = command.get(1).map(String::as_str).unwrap_or("help");
        let point = command.get(2).map(String::as_str).unwrap_or("-");
        let span = observability::span_service(operation, point);
        use tracing::Instrument;
        async {
            execute_services(command, server, output, errors)
                .await
                .value()
        }
        .instrument(span)
        .await
    } else {
        execute_j2(command, server, output, errors).await.value()
    }
}

/// `device <id> generate-profile ...`: handled here, before the `nos-north` parser.
fn is_generate_profile_command(command: &[String]) -> bool {
    command.first().map(String::as_str) == Some("device")
        && command.get(2).map(String::as_str) == Some("generate-profile")
}

const GENERATE_PROFILE_USAGE: &str = "usage : nos-server device <id> generate-profile <profile-name> [--brand <m>] [--model <m>] [--family <f>] [--overwrite]";

/// Parses `device <id> generate-profile <profile-name> [--brand <m>] [--model <m>]
/// [--family <f>] [--overwrite]`.
fn parse_generate_profile(
    command: &[String],
) -> Result<
    (
        nos_store::engine::DeviceId,
        nos_north::tls::OptionsProfilNord,
    ),
    String,
> {
    let id = command
        .get(1)
        .ok_or_else(|| GENERATE_PROFILE_USAGE.to_owned())?;
    let id = nos_store::engine::DeviceId::new(id).map_err(|_| "invalid device name".to_owned())?;
    let mut rest = command.iter().skip(3);
    let name = rest
        .next()
        .filter(|name| !name.starts_with("--"))
        .ok_or_else(|| GENERATE_PROFILE_USAGE.to_owned())?;
    let mut options = nos_north::tls::OptionsProfilNord {
        name: name.clone(),
        brand: None,
        model: None,
        family: None,
        overwrite: false,
    };
    while let Some(flag) = rest.next() {
        let slot = match flag.as_str() {
            "--overwrite" => {
                options.overwrite = true;
                continue;
            }
            "--brand" => &mut options.brand,
            "--model" => &mut options.model,
            "--family" => &mut options.family,
            _ => return Err(GENERATE_PROFILE_USAGE.to_owned()),
        };
        let value = rest
            .next()
            .ok_or_else(|| GENERATE_PROFILE_USAGE.to_owned())?;
        if slot.replace(value.clone()).is_some() {
            return Err(GENERATE_PROFILE_USAGE.to_owned());
        }
    }
    Ok((id, options))
}

/// Offline `device <id> generate-profile`: exit code 0 on success, 1 on refusal or failure,
/// 2 on incorrect usage.
async fn execute_generate_profile(
    command: &[String],
    server: &Server,
    output: &mut impl std::io::Write,
    errors: &mut impl std::io::Write,
) -> u8 {
    let (id, options) = match parse_generate_profile(command) {
        Ok(parsed) => parsed,
        Err(message) => {
            let _ = writeln!(errors, "{message}");
            return 2;
        }
    };
    let author = std::env::var("USER").unwrap_or_else(|_| "nos-server".to_owned());
    match server
        .generate_profile_for_device(&id, &options, &author)
        .await
    {
        Ok(text) => {
            let _ = write!(output, "{text}");
            0
        }
        Err(error) => {
            let _ = writeln!(errors, "Error : {error}");
            1
        }
    }
}

fn help_j3() -> String {
    format!(
        "\nJ3 options :\n  --packages <folder>   Load service packages at startup\n  --service-substitute <file> Load the declarative service substitute\n\n{}",
        help_services()
    )
}

async fn wait_termination() -> anyhow::Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate())?;
        tokio::select! {
            outcome = tokio::signal::ctrl_c() => outcome?,
            _ = sigterm.recv() => {},
        }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn python_fixture(root: &std::path::Path) {
        std::fs::create_dir_all(root.join("ncs")).expect("create ncs folder");
        std::fs::write(root.join("ncs/__init__.py"), "").expect("write package marker");
    }

    fn args(elements: &[&str]) -> Vec<String> {
        elements
            .iter()
            .map(|element| (*element).to_owned())
            .collect()
    }

    #[test]
    fn generate_profile_arguments_are_parsed() {
        let command = args(&[
            "device",
            "r1",
            "generate-profile",
            "my-profile",
            "--brand",
            "example",
            "--overwrite",
        ]);
        assert!(is_generate_profile_command(&command));
        let Ok((id, options)) = parse_generate_profile(&command) else {
            panic!("valid arguments refused");
        };
        assert_eq!(id.as_str(), "r1");
        assert_eq!(options.name, "my-profile");
        assert_eq!(options.brand.as_deref(), Some("example"));
        assert!(options.overwrite && options.model.is_none() && options.family.is_none());
        for bad in [
            args(&["device", "r1", "generate-profile"]),
            args(&["device", "r1", "generate-profile", "--overwrite"]),
            args(&["device", "r1", "generate-profile", "p", "--brand"]),
            args(&["device", "r1", "generate-profile", "p", "--unknown"]),
        ] {
            assert!(parse_generate_profile(&bad).is_err(), "{bad:?}");
        }
        assert!(!is_generate_profile_command(&args(&[
            "device",
            "r1",
            "sync-from"
        ])));
    }

    #[test]
    fn python_library_resolution_obeys_precedence_and_validates_marker() {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "nos-python-path-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).expect("create fixture root");
        let explicit = root.join("explicit");
        let environment = root.join("environment");
        let executable = root.join("bin");
        let share = executable.join("../share/nos/python");
        let opt = root.join("opt/nos/python");
        let source = root.join("source");

        python_fixture(&source);
        python_fixture(&opt);
        python_fixture(&share);
        python_fixture(&environment);
        python_fixture(&explicit);
        assert_eq!(
            resolve_python_library(
                Some(&explicit),
                Some(&environment),
                Some(&executable),
                &opt,
                &source,
            )
            .expect("explicit library wins"),
            std::fs::canonicalize(&explicit).expect("canonical explicit path")
        );

        std::fs::remove_dir_all(&explicit).expect("remove explicit marker");
        assert_eq!(
            resolve_python_library(
                Some(&explicit),
                Some(&environment),
                Some(&executable),
                &opt,
                &source,
            )
            .expect("environment library wins"),
            std::fs::canonicalize(&environment).expect("canonical environment path")
        );

        std::fs::remove_dir_all(&environment).expect("remove environment marker");
        assert_eq!(
            resolve_python_library(None, None, Some(&executable), &opt, &source)
                .expect("executable relative library wins"),
            std::fs::canonicalize(&share).expect("canonical share path")
        );

        std::fs::remove_dir_all(&share).expect("remove share marker");
        assert_eq!(
            resolve_python_library(None, None, Some(&executable), &opt, &source)
                .expect("opt library wins"),
            std::fs::canonicalize(&opt).expect("canonical opt path")
        );

        std::fs::remove_dir_all(&opt).expect("remove opt marker");
        assert_eq!(
            resolve_python_library(None, None, Some(&executable), &opt, &source)
                .expect("source library is the final fallback"),
            std::fs::canonicalize(&source).expect("canonical source path")
        );
        std::fs::remove_dir_all(root).expect("remove fixture root");
    }

    #[test]
    fn python_library_resolution_lists_all_candidates_on_failure() {
        let explicit = PathBuf::from("/missing/explicit-python");
        let environment = PathBuf::from("/missing/environment-python");
        let executable = PathBuf::from("/missing/bin");
        let opt = PathBuf::from("/missing/opt-python");
        let source = PathBuf::from("/missing/source-python");
        let error = resolve_python_library(
            Some(&explicit),
            Some(&environment),
            Some(&executable),
            &opt,
            &source,
        )
        .expect_err("all missing markers are rejected");
        let message = error.to_string();
        for path in [
            explicit,
            environment,
            executable.join("../share/nos/python"),
            opt,
            source,
        ] {
            assert!(message.contains(&path.display().to_string()), "{message}");
        }
    }

    #[test]
    fn schema_sources_reads_package_yang_files() {
        let root = std::env::temp_dir().join(format!("nos-schema-sources-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let package = root.join("example-package");
        let yang = package.join("src").join("yang");
        std::fs::create_dir_all(&yang).expect("temporary folder created");
        std::fs::write(package.join("package-meta-data.xml"), "metadata").expect("write metadata");
        std::fs::write(yang.join("example-svc.yang"), "module example-svc {}").expect("write");
        std::fs::write(
            yang.join("example-types@2025-01-01.yang"),
            "module example-types {}",
        )
        .expect("write");
        std::fs::write(yang.join("notes.txt"), "not YANG").expect("write");
        let compiled = package.join("src/ncsc-out/modules/yang");
        std::fs::create_dir_all(&compiled).expect("compiled output folder created");
        std::fs::write(compiled.join("ignored.yang"), "this is not YANG").expect("write");
        std::fs::create_dir_all(package.join("load-dir")).expect("load-dir created");
        std::fs::write(package.join("load-dir/ignored.fxs"), "fake binary").expect("write");
        let mut sources = std::collections::HashMap::new();
        schema_sources_collect(&root, &mut sources, 256 * 1024 * 1024).expect("reading");
        assert_eq!(sources.len(), 2);
        assert_eq!(
            sources
                .get(&("example-svc".to_owned(), None))
                .map(String::as_str),
            Some("module example-svc {}")
        );
        assert!(sources.contains_key(&("example-types".to_owned(), Some("2025-01-01".to_owned()))));
        assert!(!sources.contains_key(&("ignored".to_owned(), None)));
        assert!(
            schema_sources_collect(&root.join("absent"), &mut sources, 256 * 1024 * 1024).is_err()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn help_is_recognized_only_alone() {
        assert!(help_only(&args(&["--help"])));
        assert!(help_only(&args(&["-h"])));
        assert!(help_only(&args(&["help"])));
        assert!(!help_only(&args(&["--help", "service"])));
        assert!(!help_only(&[]));
        let text = help_j3();
        assert!(text.contains("--packages"));
        assert!(text.contains("service re-deploy"));
    }

    #[test]
    fn preparation_reads_options_and_propagates_config_errors() {
        let path = std::env::temp_dir().join(format!("nos-main-paquets-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("temporary folder created");
        let options = args(&[
            "--packages",
            path.to_str().expect("UTF-8 path"),
            "--data",
            "/tmp/nos-main-data",
            "service",
            "list",
        ]);
        let Some((configuration, command)) = prepare_command(&options).expect("valid options")
        else {
            panic!("a service command must continue startup");
        };
        assert_eq!(configuration.packages, Some(path.clone()));
        assert_eq!(configuration.data, PathBuf::from("/tmp/nos-main-data"));
        assert_eq!(command, args(&["service", "list"]));
        assert!(prepare_command(&args(&["--packages"])).is_err());
        assert!(prepare_command(&args(&["--otlp", "https://collector.example", "help"])).is_err());
        assert!(
            prepare_command(&args(&["--help"]))
                .expect("help before configuration")
                .is_none()
        );
        assert!(
            prepare_command(&args(&["--data", "/tmp/nos-main-help", "help"]))
                .expect("help after configuration")
                .is_none()
        );
        let _ = std::fs::remove_dir_all(path);
    }

    #[test]
    fn configuration_choice_and_command_measure_respect_command_type() {
        let configuration = config::Configuration {
            packages: Some(PathBuf::from("packages")),
            substitute: Some(PathBuf::from("substitut.yaml")),
            ..config::Configuration::default()
        };
        let services = configuration_for_server(&configuration, true);
        assert_eq!(services.packages, configuration.packages);
        assert_eq!(services.substitute, configuration.substitute);
        let j2 = configuration_for_server(&configuration, false);
        assert_eq!(j2.packages, None);
        assert_eq!(j2.substitute, None);
        assert!(is_measured_transaction(&args(&["transaction", "plan"])));
        assert!(is_measured_transaction(&args(&[
            "transaction",
            "apply",
            "1"
        ])));
        assert!(!is_measured_transaction(&args(&["transaction", "list"])));
        assert!(!is_measured_transaction(&args(&["service", "list"])));
    }

    #[test]
    fn launch_result_becomes_expected_process_code() {
        assert_eq!(exit_code(Ok(0)), 0);
        assert_eq!(exit_code(Ok(130)), 130);
        assert_eq!(exit_code(Err(anyhow::anyhow!("config failure"))), 2);
    }

    #[tokio::test]
    async fn starts_service_list_without_packages() {
        let root = std::env::temp_dir().join(format!("nos-main-lister-{}", std::process::id()));
        let packages = root.join("packages");
        let profiles = root.join("profils");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&packages).expect("empty package folder created");
        std::fs::create_dir_all(&profiles).expect("empty profiles folder created");
        let arguments = args(&[
            "--data",
            root.join("donnees").to_str().expect("UTF-8 path"),
            "--schema-cache",
            root.join("cache").to_str().expect("UTF-8 path"),
            "--profiles",
            profiles.to_str().expect("UTF-8 path"),
            "--packages",
            packages.to_str().expect("UTF-8 path"),
            "service",
            "list",
        ]);
        let outcome = launch_with(arguments).await;
        assert_eq!(outcome.expect("startup without package succeeds"), 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn commands_write_metrics_and_route_j2() {
        let root = std::env::temp_dir().join(format!("nos-main-metrics-{}", std::process::id()));
        let profiles = root.join("profils");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&profiles).expect("empty profiles folder created");
        let metrics = root.join("metrics.prom");
        let base = [
            "--data".to_owned(),
            root.join("donnees").to_string_lossy().into_owned(),
            "--schema-cache".to_owned(),
            root.join("cache").to_string_lossy().into_owned(),
            "--profiles".to_owned(),
            profiles.to_string_lossy().into_owned(),
            "--metrics-file".to_owned(),
            metrics.to_string_lossy().into_owned(),
        ];
        let mut service = base.to_vec();
        service.extend(args(&["--metrics", "127.0.0.1:0", "service", "list"]));
        assert_eq!(
            launch_with(service).await.expect("service list executed"),
            0
        );
        let text = std::fs::read_to_string(&metrics).expect("service metrics file created");
        assert!(text.contains("nos_transactions_total"));
        assert!(!text.contains("nos_services_active_instances"));

        let mut transaction = base.to_vec();
        transaction.extend(args(&["transaction", "plan"]));
        let code = launch_with(transaction)
            .await
            .expect("an invalid transaction command returns a code");
        assert_ne!(code, 0);
        let text = std::fs::read_to_string(&metrics).expect("J2 file rewritten");
        assert!(text.contains("nos_transactions_total"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn sub_commands_cluster_and_update_parsed() {
        let status = args(&["cluster", "status"]);
        let launching = args(&["update", "start", "--version", "2"]);
        assert!(nos_north::commands::parse_arguments_j8(&status).is_ok());
        assert!(nos_north::commands::parse_arguments_j8(&launching).is_ok());
    }

    #[tokio::test]
    async fn serve_position_and_subcommand_help_do_not_create_data_dir() {
        assert!(is_serve_invocation(&args(&["serve", "--config", "a.yaml"])));
        assert!(is_serve_invocation(&args(&[
            "--config",
            "a.yaml",
            "--with-package-reload",
            "serve"
        ])));
        assert!(!is_serve_invocation(&args(&[
            "--data",
            "/tmp/x",
            "service",
            "create",
            "vpn",
            "--message",
            "serve"
        ])));
        assert!(!is_serve_invocation(&args(&[
            "device",
            "serve",
            "sync-from"
        ])));
        assert!(!is_serve_invocation(&args(&["--help"])));

        let cli_help = help_cli();
        assert_eq!(cli_help.matches("packages reload").count(), 1);
        assert_eq!(cli_help.matches("service re-deploy").count(), 1);
        assert_eq!(cli_help.matches("user add ").count(), 1);
        assert!(cli_help.contains("serve --config"));
        assert!(cli_help.contains("--verify-config"));

        assert!(subcommand_requests_help(&args(&["service", "--help"])).is_some());
        assert!(subcommand_requests_help(&args(&["packages", "-h"])).is_some());
        assert!(
            subcommand_requests_help(&args(&["device", "r1", "generate-profile", "--help"]))
                .is_some()
        );
        assert!(
            subcommand_requests_help(&args(&["service", "create", "vpn", "--message", "--help"]))
                .is_none()
        );

        let untouched =
            std::env::temp_dir().join(format!("nos-no-store-on-help-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&untouched);
        let code = launch_with(vec![
            "--data".to_owned(),
            untouched.join("data").to_string_lossy().into_owned(),
            "--schema-cache".to_owned(),
            untouched.join("cache").to_string_lossy().into_owned(),
            "service".to_owned(),
            "--help".to_owned(),
        ])
        .await
        .expect("subcommand --help succeeds");
        assert_eq!(code, 0);
        assert!(
            !untouched.exists(),
            "subcommand --help must not create the data directory"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn control_socket_relays_live_daemon_and_offline_packages_list_preserves_reload_code_11()
    {
        let root = std::env::temp_dir().join(format!("nos-ctrl-sock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let pkgs = root.join("packages");
        let pkg_dir = pkgs.join("demo-svc");
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&pkg_dir).expect("pkg dir");
        std::fs::create_dir_all(&profiles).expect("profiles dir");
        std::fs::write(
            pkg_dir.join("package-meta-data.xml"),
            "<ncs-package xmlns=\"http://tail-f.com/ns/ncs-packages\"><name>demo-svc</name><package-version>1.0</package-version></ncs-package>",
        )
        .expect("package metadata written");

        let sock_path = root.join("nos-control.sock");
        let cfg_yaml = root.join("config.yaml");
        std::fs::write(
            &cfg_yaml,
            format!(
                "version: 1\ndata: {}\nprofiles: {}\nschema_cache: {}\nserver:\n  control_socket: {}\ncompat:\n  package_paths: [{}]\n  state_directory: {}\n  emulated_ncs_version: '6.2'\n",
                root.join("data").display(),
                profiles.display(),
                root.join("cache").display(),
                sock_path.display(),
                pkgs.display(),
                root.join("j6-state").display(),
            ),
        )
        .expect("config yaml written");

        let live_server = Arc::new(
            Server::open(&config::Configuration {
                data: root.join("data"),
                cache_schemas: root.join("cache"),
                profiles: profiles.clone(),
                packages: Some(pkgs.clone()),
                package_paths: vec![pkgs.clone()],
                ..config::Configuration::default()
            })
            .expect("live server opened"),
        );
        let loader = Arc::new(nos_compat::loader::Loader::new(
            nos_compat::loader::ConfigLoader {
                state_directory: root.join("j6-state"),
                ..Default::default()
            },
        ));
        loader
            .do_load(std::slice::from_ref(&pkgs))
            .await
            .expect("packages loaded");
        live_server.attach_loader_j6(loader);

        let listener =
            nos_server::assembly::open_control_socket(&sock_path).expect("control socket opened");
        let ctrl_admin = Arc::new(ServerClusterAdmin::new(
            live_server.shared_store(),
            None,
            String::new(),
            Default::default(),
        ));
        let ctrl_task =
            spawn_control_socket_server(listener, Arc::clone(&live_server), ctrl_admin, None);

        // While `live_server` holds `store.redb` open, CLI commands route via `server.control_socket`!
        for subcmd in [
            &["packages", "list"][..],
            &["devices"][..],
            &["service", "list"][..],
            &["queue", "list"][..],
        ] {
            let mut cli_args = vec![
                "--config".to_owned(),
                cfg_yaml.to_string_lossy().into_owned(),
            ];
            cli_args.extend(subcmd.iter().map(|s| (*s).to_owned()));
            let code = launch_with(cli_args).await.expect("socket-routed CLI");
            assert_eq!(code, 0, "failed on {subcmd:?}");
        }

        ctrl_task.abort();
        let _ = ctrl_task.await;
        let _ = std::fs::remove_file(&sock_path);
        drop(live_server);

        // Offline (no daemon running): `packages list` succeeds (0), while `packages reload` and
        // `python state` preserve exit code 11 ("server not started").
        let list_code = launch_with(vec![
            "--config".to_owned(),
            cfg_yaml.to_string_lossy().into_owned(),
            "packages".to_owned(),
            "list".to_owned(),
        ])
        .await
        .expect("offline packages list");
        assert_eq!(list_code, 0);

        let reload_code = launch_with(vec![
            "--config".to_owned(),
            cfg_yaml.to_string_lossy().into_owned(),
            "packages".to_owned(),
            "reload".to_owned(),
        ])
        .await
        .expect("offline packages reload");
        assert_eq!(reload_code, 11);

        let py_code = launch_with(vec![
            "--config".to_owned(),
            cfg_yaml.to_string_lossy().into_owned(),
            "python".to_owned(),
            "state".to_owned(),
        ])
        .await
        .expect("offline python state");
        assert_eq!(py_code, 11);

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn verify_configuration_j4_checks_profiles_and_metrics_tls() {
        let root = std::env::temp_dir().join(format!("nos-verify-j4-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let profiles = root.join("profiles");
        std::fs::create_dir_all(&profiles).expect("profiles dir");
        std::fs::write(
            profiles.join("registre.yaml"),
            "version_format: 1\nprofiles: {}\n",
        )
        .expect("registry written");

        let certified =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed");
        let cert_path = root.join("server.pem");
        let key_path = root.join("server.key");
        let host_key = root.join("host.key");
        std::fs::write(&cert_path, certified.cert.pem()).expect("cert written");
        std::fs::write(&key_path, certified.signing_key.serialize_pem()).expect("key written");
        std::fs::write(&host_key, "dummy-host-key").expect("host key written");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600))
                .expect("chmod 0600");
        }

        let cfg_path = root.join("j4.yaml");
        let write_cfg = |metrics_block: &str| {
            std::fs::write(
                &cfg_path,
                format!(
                    "version: 1\ndata: {}\nprofiles: {}\nschema_cache: {}\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: {}\n    key: {}\n  netconf:\n    address: 127.0.0.1\n    host_key: {}\n  cli:\n    address: 127.0.0.1\n    host_key: {}\n{metrics_block}",
                    root.join("data").display(),
                    profiles.display(),
                    root.join("cache").display(),
                    cert_path.display(),
                    key_path.display(),
                    host_key.display(),
                    host_key.display(),
                ),
            )
            .expect("j4 yaml written");
        };

        write_cfg("metrics:\n  address: 0.0.0.0:9464\n  tls: true\n");
        verify_configuration_j4(&cfg_path).expect("remote metrics with TLS validates");

        write_cfg("metrics:\n  address: 0.0.0.0:9464\n  tls: false\n  allow_non_loopback: true\n");
        verify_configuration_j4(&cfg_path)
            .expect("remote metrics with allow_non_loopback validates");

        // Now add a malformed `profil.yaml` and confirm `--verify-config` rejects it explicitly.
        let broken_profile = profiles.join("broken-router");
        std::fs::create_dir_all(&broken_profile).expect("broken profile dir");
        std::fs::write(
            broken_profile.join("profil.yaml"),
            "name: broken-router\nunknown_field: 1\n",
        )
        .expect("broken profil.yaml written");
        let err = format!(
            "{:#}",
            verify_configuration_j4(&cfg_path).expect_err("broken profile must fail verify-config")
        );
        assert!(err.contains("broken-router"), "{err}");

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn serve_invocation_and_subcommand_help_detection_cover_flags_and_values() {
        let vec_str = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        assert!(!is_serve_invocation(&vec_str(&[])));
        assert!(is_serve_invocation(&vec_str(&["serve"])));
        assert!(is_serve_invocation(&vec_str(&[
            "--with-package-reload",
            "--config",
            "cfg.yaml",
            "--data",
            "/tmp/d",
            "serve",
        ])));
        assert!(!is_serve_invocation(&vec_str(&["--config"])));
        assert!(!is_serve_invocation(&vec_str(&[
            "service",
            "create",
            "--message",
            "serve",
        ])));

        assert!(subcommand_requests_help(&vec_str(&["device", "list"])).is_none());
        assert!(
            subcommand_requests_help(&vec_str(&["service", "create", "--message", "--help"]))
                .is_none()
        );
        let svc_help = subcommand_requests_help(&vec_str(&["service", "create", "--help"]))
            .expect("service help");
        assert!(svc_help.contains("service create"), "{svc_help}");
        let pkg_help =
            subcommand_requests_help(&vec_str(&["packages", "list", "-h"])).expect("packages help");
        assert!(pkg_help.contains("packages"), "{pkg_help}");
        let prof_help = subcommand_requests_help(&vec_str(&[
            "device",
            "r1",
            "generate-profile",
            "p1",
            "--help",
        ]))
        .expect("generate-profile help");
        assert!(prof_help.contains("generate-profile"), "{prof_help}");
        let gen_help =
            subcommand_requests_help(&vec_str(&["device", "--help"])).expect("general cli help");
        assert!(
            gen_help.contains("Daemon and validation commands"),
            "{gen_help}"
        );
    }

    #[test]
    fn commit_queue_aliases_route_as_j8_and_relative_file_args_are_resolved() {
        let vec_str = |items: &[&str]| items.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();

        assert!(is_j8_command(&vec_str(&["commit-queue", "list"])));
        assert!(is_j8_command(&vec_str(&["show", "commit-queue"])));
        assert!(!is_j8_command(&vec_str(&["show", "running-config"])));

        assert!(matches!(
            nos_north::commands::parse_arguments_j8(&vec_str(&["show", "commit-queue"])),
            Ok(nos_north::commands::CommandJ8::QueueList(_))
        ));
        assert!(matches!(
            nos_north::commands::parse_arguments_j8(&vec_str(&["commit-queue", "unlock", "7"])),
            Ok(nos_north::commands::CommandJ8::QueueUnlock(
                nos_txn::commit_queue::IdElement(7)
            ))
        ));

        #[cfg(unix)]
        {
            let args = vec_str(&[
                "user",
                "add-key",
                "alice",
                "--file",
                "keys/alice.pub",
                "--password-file",
                "/abs/pass.txt",
            ]);
            let resolved = resolve_relative_file_args(&args);
            assert!(
                std::path::Path::new(&resolved[4]).is_absolute(),
                "relative --file must be resolved: {resolved:?}"
            );
            assert!(resolved[4].ends_with("keys/alice.pub"), "{resolved:?}");
            assert_eq!(resolved[6], "/abs/pass.txt");
        }
    }
}
