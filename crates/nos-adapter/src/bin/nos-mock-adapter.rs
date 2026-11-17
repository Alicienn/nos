//! Scripted `nos.adapter.v1` test adapter binary (`nos-mock-adapter`).
//!
//! Reads `NOS_ADAPTER_SOCKET`, `NOS_ADAPTER_TOKEN`, `NOS_ADAPTER_NAME`, and `--script <path>`,
//! serves `nos.adapter.v1` over the Unix socket, and exits when its parent process terminates.
//! It is a test tool and is never shipped with the server.

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use nos_adapter::mock::{MockAdapter, MockScript};
use tokio::signal::unix::{SignalKind, signal};

/// Parent process id read from `/proc/self/stat` (field 4, after the parenthesized name).
fn parent_pid() -> Option<u32> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(1)?.parse().ok()
}

fn env_required(name: &str) -> Result<String, String> {
    match std::env::var(name) {
        Ok(value) if !value.is_empty() => Ok(value),
        _ => Err(format!("missing or empty environment variable {name}")),
    }
}

fn load_script() -> Result<MockScript, String> {
    let mut args = std::env::args().skip(1);
    let mut path: Option<String> = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--script" => {
                path = Some(args.next().ok_or("--script needs a file name")?);
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    let Some(path) = path else {
        return Ok(MockScript::default());
    };
    let text = std::fs::read_to_string(&path).map_err(|e| format!("cannot read script: {e}"))?;
    yaml_serde::from_str(&text).map_err(|e| format!("invalid script: {e}"))
}

async fn run() -> Result<(), String> {
    let socket = PathBuf::from(env_required("NOS_ADAPTER_SOCKET")?);
    let token = env_required("NOS_ADAPTER_TOKEN")?;
    let name = std::env::var("NOS_ADAPTER_NAME").unwrap_or_else(|_| "mock".to_owned());
    let script = load_script()?;
    let env_names: Vec<String> = std::env::vars_os()
        .map(|(key, _)| key.to_string_lossy().into_owned())
        .collect();

    // Chaos: deliberately leak the token and the environment variable names on stdout.
    if script.chaos.print_secrets_to_stdout {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "token={token}");
        for env_name in &env_names {
            let _ = writeln!(out, "env {env_name}");
        }
        let _ = out.flush();
    }
    let flood = script.chaos.flood_stdout_lines;
    if flood > 0 {
        tokio::task::spawn_blocking(move || {
            let mut out = std::io::stdout().lock();
            for i in 0..flood {
                if writeln!(out, "flood {i}").is_err() {
                    break;
                }
            }
            let _ = out.flush();
        });
    }

    let initial_parent = parent_pid();
    let handle = MockAdapter::spawn_at(&socket, &token, &name, script, true)
        .await
        .map_err(|e| format!("cannot start: {e}"))?;
    let mut terminate =
        signal(SignalKind::terminate()).map_err(|e| format!("cannot watch signals: {e}"))?;
    loop {
        tokio::select! {
            () = tokio::time::sleep(Duration::from_millis(200)) => {
                if parent_pid() != initial_parent {
                    break;
                }
            }
            _ = terminate.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
        }
    }
    handle.stop().await;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("nos-mock-adapter: {message}");
            ExitCode::from(2)
        }
    }
}
