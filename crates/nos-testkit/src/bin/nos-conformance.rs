//! Runs the profile conformance kit.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use nos_testkit::conformance::{
    DeviceAccess, DeviceProbe, GnmiProbe, NetconfProbe, OptionsAudit, ProfilePath, RestconfDriver,
    SeenProfile, ServerDriver, TargetNature, TargetTransport, TlsControlVerification,
    VerificationTarget, audit, update_registry,
};
use nos_testkit::sim_gnmi::TestkitError;

fn main() -> ExitCode {
    match execute(std::env::args().skip(1).collect()) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(2)),
        Err(e) => {
            let args: Vec<String> = std::env::args().skip(1).collect();
            let secrets = secrets_environment(&args);
            eprintln!("nos-conformance : {}", mask_short(&e.to_string(), &secrets));
            ExitCode::from(2)
        }
    }
}

fn secrets_environment(args: &[String]) -> Vec<String> {
    ["--password-variable", "--token-variable"]
        .into_iter()
        .filter_map(|option| {
            args.windows(2)
                .find(|p| p[0] == option)
                .and_then(|p| std::env::var(&p[1]).ok())
        })
        .filter(|s| !s.is_empty())
        .collect()
}

fn mask_short(text: &str, secrets: &[String]) -> String {
    let mut outcome = text.to_string();
    for secret in secrets.iter().filter(|s| s.len() < 6) {
        let mut output = String::with_capacity(outcome.len());
        let mut start = 0;
        while let Some(offset) = outcome[start..].find(secret) {
            let index = start + offset;
            let end = index + secret.len();
            let edge_left = index == 0
                || !outcome[..index]
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            let edge_right = end == outcome.len()
                || !outcome[end..]
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'));
            if edge_left && edge_right {
                output.push_str(&outcome[start..index]);
                output.push_str("***");
                start = end;
            } else {
                output.push_str(&outcome[start..end]);
                start = end;
            }
        }
        output.push_str(&outcome[start..]);
        outcome = output;
    }
    outcome
}

fn mask_short_json(json: &str, secret: &str) -> String {
    fn browse(value: &mut serde_json::Value, secret: &str) {
        match value {
            serde_json::Value::Object(object_value) => {
                for value in object_value.values_mut() {
                    browse(value, secret);
                }
            }
            serde_json::Value::Array(values) => {
                for value in values {
                    browse(value, secret);
                }
            }
            serde_json::Value::String(text) => {
                *text = mask_short(text, &[secret.to_string()]);
            }
            _ => {}
        }
    }
    let Ok(mut value) = serde_json::from_str::<serde_json::Value>(json) else {
        return mask_short(json, &[secret.to_string()]);
    };
    browse(&mut value, secret);
    serde_json::to_string(&value).unwrap_or_else(|_| mask_short(json, &[secret.to_string()]))
}

fn execute(args: Vec<String>) -> Result<i32, TestkitError> {
    let mut profile = None;
    let mut target = None;
    let mut server = "https://127.0.0.1:8080".to_string();
    let mut variable_token = String::new();
    let mut server_ca = String::new();
    let mut registry = None;
    let mut report = None;
    let mut transport = TargetTransport::Gnmi;
    let mut address = None;
    let mut user = None;
    let mut variable_password = None;
    let mut fingerprint_tls = None;
    let mut tls_name = None;
    let mut fingerprint_host_key = None;
    let mut i = 0;
    while i < args.len() {
        let arg = args.get(i).map(String::as_str).unwrap_or("");
        i += 1;
        let value = args
            .get(i)
            .cloned()
            .ok_or_else(|| TestkitError::Configuration {
                reason: format!("missing value for option {arg}"),
            })?;
        i += 1;
        match arg {
            "--profile" => profile = Some(PathBuf::from(value)),
            "--target" => target = Some(value),
            "--server" => server = value,
            "--token-variable" => variable_token = value,
            "--server-ca" => server_ca = value,
            "--transport" => {
                transport = match value.as_str() {
                    "gnmi" => TargetTransport::Gnmi,
                    "netconf" => TargetTransport::Netconf,
                    _ => {
                        return Err(TestkitError::Configuration {
                            reason: "--transport expects gnmi or netconf".into(),
                        });
                    }
                }
            }
            "--address" => address = Some(value),
            "--user" => user = Some(value),
            "--password-variable" => variable_password = Some(value),
            "--tls-fingerprint" => fingerprint_tls = Some(value),
            "--tls-name" => tls_name = Some(value),
            "--host-key-fingerprint" => fingerprint_host_key = Some(value),
            "--registry" => registry = Some(PathBuf::from(value)),
            "--report" => report = Some(PathBuf::from(value)),
            _ => {
                return Err(TestkitError::Configuration {
                    reason: format!("unknown option : {arg}"),
                });
            }
        }
    }
    let profile = profile.ok_or_else(|| TestkitError::Configuration {
        reason: "option --profile required".into(),
    })?;
    let target = target.ok_or_else(|| TestkitError::Configuration {
        reason: "option --target required".into(),
    })?;
    let (text_nature, reference) =
        target
            .split_once(':')
            .ok_or_else(|| TestkitError::Configuration {
                reason: "--target expects nature:name".into(),
            })?;
    let nature = match text_nature {
        "simulateur" => TargetNature::TestkitSimulator,
        "image" => TargetNature::ImageBuilder,
        "materiel" => TargetNature::RealHardware,
        _ => {
            return Err(TestkitError::Configuration {
                reason: "unknown target nature".into(),
            });
        }
    };
    let address = address.ok_or_else(|| TestkitError::Configuration {
        reason: "option --address required to reach the target".into(),
    })?;
    let mut access = DeviceAccess::new("target", transport, &address);
    access.user = user;
    access.variable_password = variable_password;
    access.tls_name = tls_name;
    access.fingerprint_host_key = fingerprint_host_key;
    if transport == TargetTransport::Gnmi {
        access.verification_tls = Some(TlsControlVerification::Fingerprint(
            fingerprint_tls.ok_or_else(|| TestkitError::Configuration {
                reason: "option --tls-fingerprint required for gNMI".into(),
            })?,
        ));
    } else if access.fingerprint_host_key.is_none() {
        return Err(TestkitError::Configuration {
            reason: "option --host-key-fingerprint required for NETCONF".into(),
        });
    }
    let driver = RestconfDriver::new(&server, &server_ca, &variable_token);
    let profile = ProfilePath::new(&profile);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| TestkitError::Internal {
            reason: format!("runtime impossible : {e}"),
        })?;
    if transport == TargetTransport::Gnmi {
        access.read_paths = SeenProfile::read(&profile)?
            .transports
            .first()
            .map(|t| t.read_paths.clone())
            .unwrap_or_default();
    }
    let target = match nature {
        TargetNature::TestkitSimulator => VerificationTarget::TestkitSimulator(access.clone()),
        TargetNature::ImageBuilder => VerificationTarget::ImageBuilder {
            image: reference.to_string(),
            access: access.clone(),
        },
        TargetNature::RealHardware => VerificationTarget::RealHardware {
            reference: reference.to_string(),
            access: access.clone(),
        },
    };
    let probe: Box<dyn DeviceProbe> = match transport {
        TargetTransport::Gnmi => Box::new(GnmiProbe::external(access.clone(), nature, None)?),
        TargetTransport::Netconf => Box::new(NetconfProbe::new_for_profile(
            access.clone(),
            nature,
            None,
            &profile,
        )?),
    };
    let capabilities = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(10), probe.capabilities()).await
    });
    if !matches!(capabilities, Ok(Ok(_))) {
        eprintln!(
            "nos-conformance: configuration: target probe unavailable; registry not modified"
        );
        return Ok(4);
    }
    // A configuration error (HTTP URL, no TLS authority, unset token variable) is as much
    // "unavailable" as a server that does not answer: the registry stays untouched.
    if !matches!(runtime.block_on(driver.available()), Ok(true)) {
        eprintln!(
            "nos-conformance: configuration: RESTCONF server unavailable (https URL, --server-ca or NOS_CONFORMANCE_CA, token variable); registry not modified"
        );
        return Ok(3);
    }
    let mut options = OptionsAudit::by_default();
    let mut secrets_short = Vec::new();
    if let Some(variable) = &access.variable_password
        && let Ok(secret) = std::env::var(variable)
        && !secret.is_empty()
    {
        if secret.len() >= 6 {
            options
                .secrets_known
                .push(nos_testkit::sim_gnmi::SecretGnmi::new(secret));
        } else {
            secrets_short.push(secret);
        }
    }
    if !variable_token.is_empty()
        && let Ok(secret) = std::env::var(&variable_token)
        && !secret.is_empty()
    {
        if secret.len() >= 6 {
            options
                .secrets_known
                .push(nos_testkit::sim_gnmi::SecretGnmi::new(secret));
        } else {
            secrets_short.push(secret);
        }
    }
    let audit = runtime.block_on(audit(&profile, &target, probe.as_ref(), &driver, &options))?;
    let capabilities_after_audit = runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(10), probe.capabilities()).await
    });
    if_probe_available_after_audit(capabilities_after_audit, || {
        if let Some(path) = report {
            let mut json = audit.to_json()?;
            let mut markdown = audit.to_markdown();
            for secret in &secrets_short {
                json = mask_short_json(&json, secret);
                markdown = mask_short(&markdown, std::slice::from_ref(secret));
            }
            write_reports(&path, &json, &markdown)?;
        }
        if let Some(path) = registry {
            update_registry(&path, &audit)?;
        }
        Ok(audit.exit_code())
    })
}

fn if_probe_available_after_audit<T, E, F>(
    capabilities: Result<Result<T, E>, tokio::time::error::Elapsed>,
    sequence: F,
) -> Result<i32, TestkitError>
where
    F: FnOnce() -> Result<i32, TestkitError>,
{
    if matches!(capabilities, Ok(Ok(_))) {
        sequence()
    } else {
        eprintln!("nos-conformance: target probe unavailable after audit; registry not modified");
        Ok(4)
    }
}
fn write_reports(folder: &Path, json: &str, markdown: &str) -> Result<(), TestkitError> {
    std::fs::create_dir_all(folder).map_err(|e| TestkitError::Io {
        path: folder.display().to_string(),
        reason: e.to_string(),
    })?;
    std::fs::write(folder.join("rapport.json"), json).map_err(|e| TestkitError::Io {
        path: folder.display().to_string(),
        reason: e.to_string(),
    })?;
    std::fs::write(folder.join("rapport.md"), markdown).map_err(|e| TestkitError::Io {
        path: folder.display().to_string(),
        reason: e.to_string(),
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static ID: AtomicUsize = AtomicUsize::new(0);

    #[test]
    fn probe_unreachable_does_not_modify_certified_registry_signed_byte_by_byte() {
        let dir = std::env::temp_dir().join(format!(
            "nos-conformance-cli-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("temporary directory");
        let profile = dir.join("x");
        std::fs::create_dir_all(&profile).expect("profile directory");
        std::fs::write(profile.join("profil.yaml"), "name: x\nbrand: test\ntransport: { type: gnmi, encoding: json_ietf, read_paths: [/interfaces] }\n").expect("profil fixture");
        let registry = dir.join("registre.yaml");
        let content = format!(
            "version_format: 1\nprofiles:\n  x:\n    level: certifie\n    fingerprint_profile: {}\n    signature_humaine: {{ signer: humain, fingerprint_profile: {} }}\n",
            "a".repeat(64),
            "a".repeat(64)
        );
        std::fs::write(&registry, &content).expect("registry fixture");
        let code = execute(vec![
            "--profile".into(),
            profile.display().to_string(),
            "--target".into(),
            "image:x".into(),
            "--address".into(),
            "127.0.0.1:1".into(),
            "--tls-fingerprint".into(),
            "0".repeat(64),
            "--registry".into(),
            registry.display().to_string(),
        ])
        .expect("configuration error encoded");
        assert_eq!(code, 4);
        assert_eq!(
            std::fs::read(&registry).expect("registry reread"),
            content.as_bytes()
        );
        std::fs::remove_dir_all(dir).expect("cleanup fixture");
    }

    #[test]
    fn secrets_short_masked_without_corrupting_keys_or_fingerprints() {
        let json = r#"{"a":"cle","password":"a","nom":"route-a","empreinte":"12abcdef"}"#;
        let output = mask_short_json(&mask_short_json(json, "a"), "12");
        assert!(output.contains(r#""a":"cle""#));
        assert!(output.contains(r#""password":"***""#));
        assert!(output.contains(r#""nom":"route-a""#));
        assert!(output.contains(r#""empreinte":"12abcdef""#));
    }

    #[tokio::test]
    async fn capabilities_lost_after_audit_return_code_4_without_outputs() {
        let initial_items: Result<Result<Vec<String>, ()>, tokio::time::error::Elapsed> =
            Ok(Ok(Vec::new()));
        assert!(matches!(initial_items, Ok(Ok(_))));
        let capabilities_after = tokio::time::timeout(
            std::time::Duration::ZERO,
            std::future::pending::<Result<Vec<String>, ()>>(),
        )
        .await;
        let dir = std::env::temp_dir().join(format!(
            "nos-conformance-caps-apres-{}-{}",
            std::process::id(),
            ID.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("fixture directory");
        let registry = dir.join("registre.yaml");
        let content = "pre-existing signed registry".as_bytes();
        std::fs::write(&registry, content).expect("initial registry");
        let report = dir.join("rapport");
        let mut writes = 0;
        let code = if_probe_available_after_audit(capabilities_after, || {
            writes += 1;
            write_reports(&report, "{}", "report")?;
            std::fs::write(&registry, "modified").map_err(|e| TestkitError::Io {
                path: registry.display().to_string(),
                reason: e.to_string(),
            })?;
            Ok(0)
        })
        .expect("binary exit code");
        assert_eq!(code, 4);
        assert_eq!(writes, 0);
        assert_eq!(std::fs::read(&registry).expect("registry reread"), content);
        assert!(!report.exists());
        std::fs::remove_dir_all(dir).expect("cleanup");
    }
}
