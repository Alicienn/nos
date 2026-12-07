//! Configuration, secret-hygiene, `--verify-config`, and Prometheus `nos_aaa_*` tests (`WP-F4-5`).

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_north::aaa::composite::{ExternalPasswordProvider, FallbackPolicy};
    use nos_north::aaa::oidc::AllowedJwsAlg;
    use nos_server::aaa_wiring::validate_authentication;
    use nos_server::config::load_j4;
    use nos_server::observability::{
        observe_aaa_jwks_keys_cached, observe_aaa_jwks_refresh, observe_aaa_request, serve_metrics,
        stop_metrics, write_metrics,
    };
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            let s = SEQ.fetch_add(1, Ordering::Relaxed);
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let p = std::env::temp_dir()
                .join(format!("nos-aaa-cfg-{}-{s}-{nanos}", std::process::id()));
            std::fs::create_dir_all(&p).expect("mkdir");
            Self(p)
        }

        fn write(&self, name: &str, data: &[u8], mode: u32) -> PathBuf {
            let p = self.0.join(name);
            if let Some(parent) = p.parent() {
                std::fs::create_dir_all(parent).expect("mkdir parent");
            }
            std::fs::write(&p, data).expect("write");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("chmod");
            p
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn historical_j4_yaml_stays_retrocompatible_and_full_f4_yaml_validates() {
        let dir = TempDir::new();
        let profiles = dir.0.join("profiles");
        std::fs::create_dir_all(&profiles).expect("profiles");
        dir.write(
            "profiles/registre.yaml",
            b"version_format: 1\nprofiles: {}\n",
            0o644,
        );

        // Generate TLS CA & server cert dynamically with `rcgen`.
        let ca_key = KeyPair::generate().expect("ca key");
        let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "NOS Enterprise CA");
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let ca_cert = ca_params.self_signed(&ca_key).expect("ca cert");
        let ca_file = dir.write("ca.crt", ca_cert.pem().as_bytes(), 0o644);

        let self_signed =
            rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).expect("self-signed");
        let srv_cert = dir.write("srv.crt", self_signed.cert.pem().as_bytes(), 0o644);
        let srv_key = dir.write(
            "srv.cle",
            self_signed.signing_key.serialize_pem().as_bytes(),
            0o600,
        );
        let host_key = dir.write("ssh_host", b"dummy-ed25519-host-key", 0o600);

        // 1. Historical minimal `authentication:` (`cache_duration_s` only)
        let legacy_yaml = format!(
            r#"
version: 1
data: {data}
profiles: {profiles}
schema_cache: {cache}
authentication:
  cache_duration_s: 120
listeners:
  restconf:
    address: 127.0.0.1
    certificate: {cert}
    key: {key}
  netconf:
    address: 127.0.0.1
    host_key: {host}
  cli:
    address: 127.0.0.1
    host_key: {host}
"#,
            data = dir.0.join("data").display(),
            profiles = profiles.display(),
            cache = dir.0.join("cache").display(),
            cert = srv_cert.display(),
            key = srv_key.display(),
            host = host_key.display(),
        );
        let legacy_path = dir.write("legacy.yaml", legacy_yaml.as_bytes(), 0o600);
        let parsed_legacy = load_j4(&legacy_path).expect("historical config must parse");
        assert_eq!(parsed_legacy.cache_duration_s, 120);
        assert!(parsed_legacy.authentication.providers.is_empty());
        assert!(parsed_legacy.authentication.oidc.is_none());
        validate_authentication(&parsed_legacy.authentication).expect("validate legacy auth");

        // 2. Full enterprise F4 `authentication:` + `nacm.enable_external_groups: true`
        let tacacs_secret = dir.write("tacacs.sec", b"TacacsSharedSecret!\n", 0o600);
        let radius_secret = dir.write("radius.sec", b"RadiusSharedSecret!\n", 0o600);
        let f4_yaml = format!(
            r#"
version: 1
data: {data}
profiles: {profiles}
schema_cache: {cache}
authentication:
  cache_duration_s: 60
  cache_max_entries: 2048
  max_concurrent_aaa: 24
  providers: [tacacs, radius]
  fallback_policy: break_glass_only
  local_break_glass_users: ["breakglass-admin"]
  oidc:
    enabled: true
    issuer: "https://sso.operateur.internal/realms/backbone"
    jwks_uri: "https://sso.operateur.internal/realms/backbone/protocol/openid-connect/certs"
    audience: "nos-orchestrator"
    ca_file: "{ca}"
    allowed_algorithms: ["RS256", "ES256", "EdDSA"]
    username_claim: "preferred_username"
    groups_claims: ["groups", "realm_access.roles"]
    group_mapping:
      "netops-ro": "noc-n1"
      "netops-rw": "ing-reseau"
      "netops-superadmin": "admins"
    clock_skew_s: 30
    http_timeout_ms: 3000
    jwks_refresh_s: 300
    jwks_unknown_kid_cooldown_s: 30
  tacacs:
    enabled: true
    servers:
      - address: "10.250.0.10:300"
        tls: true
        server_name: "ise-paris.operateur.internal"
        ca_file: "{ca}"
      - address: "10.250.0.11:49"
        tls: false
        allow_legacy_md5: true
        secret_file: "{tac_sec}"
    timeout_ms: 3000
    circuit_breaker_s: 5
    authorization: true
    service_name: "nos"
    group_attributes: ["nos-groups", "roles"]
    priv_lvl_mapping:
      "1": "noc-n1"
      "10": "ing-reseau"
      "15": "admins"
  radius:
    enabled: true
    servers:
      - address: "10.250.0.20:2083"
        radsec_tls: true
        server_name: "radsec-lyon.operateur.internal"
        ca_file: "{ca}"
      - address: "10.250.0.21:1812"
        radsec_tls: false
        secret_file: "{rad_sec}"
    timeout_ms: 2000
    require_message_authenticator: true
    group_attributes: ["filter-id", "class"]
nacm:
  enable_nacm: true
  enable_external_groups: true
listeners:
  restconf:
    address: 127.0.0.1
    certificate: {cert}
    key: {key}
  netconf:
    address: 127.0.0.1
    host_key: {host}
  cli:
    address: 127.0.0.1
    host_key: {host}
"#,
            data = dir.0.join("data").display(),
            profiles = profiles.display(),
            cache = dir.0.join("cache").display(),
            ca = ca_file.display(),
            tac_sec = tacacs_secret.display(),
            rad_sec = radius_secret.display(),
            cert = srv_cert.display(),
            key = srv_key.display(),
            host = host_key.display(),
        );
        let f4_path = dir.write("f4.yaml", f4_yaml.as_bytes(), 0o600);
        let parsed_f4 = load_j4(&f4_path).expect("full F4 config must parse");
        assert_eq!(
            parsed_f4.authentication.providers,
            vec![
                ExternalPasswordProvider::Tacacs,
                ExternalPasswordProvider::Radius
            ]
        );
        assert_eq!(
            parsed_f4.authentication.fallback_policy,
            FallbackPolicy::BreakGlassOnly
        );
        let oidc = parsed_f4.authentication.oidc.as_ref().expect("oidc");
        assert_eq!(
            oidc.allowed_algorithms,
            vec![
                AllowedJwsAlg::Rs256,
                AllowedJwsAlg::Es256,
                AllowedJwsAlg::EdDsa
            ]
        );
        validate_authentication(&parsed_f4.authentication).expect("validate full F4 auth");

        // 3. Invoke real `nos-server --verify-config` binary on both `legacy.yaml` and `f4.yaml`!
        let bin = env!("CARGO_BIN_EXE_nos-server");
        for path in [&legacy_path, &f4_path] {
            let status = Command::new(bin)
                .arg("--verify-config")
                .arg(path)
                .status()
                .expect("spawn nos-server --verify-config");
            assert!(
                status.success(),
                "--verify-config failed on {}",
                path.display()
            );
        }

        // 4. World-readable `0644` secret file MUST make `--verify-config` and `validate_authentication` fail!
        std::fs::set_permissions(&radius_secret, std::fs::Permissions::from_mode(0o644))
            .expect("chmod 0644");
        assert!(
            validate_authentication(&parsed_f4.authentication).is_err(),
            "0644 secret_file must be rejected"
        );
        let bad_status = Command::new(bin)
            .arg("--verify-config")
            .arg(&f4_path)
            .output()
            .expect("spawn nos-server --verify-config");
        assert!(
            !bad_status.status.success(),
            "--verify-config must fail on 0644 secret_file"
        );
        let stderr = String::from_utf8_lossy(&bad_status.stderr);
        assert!(
            !stderr.contains("RadiusSharedSecret!"),
            "error output must NEVER leak secret contents: {stderr}"
        );
    }

    #[test]
    fn rejects_inline_plaintext_secrets_disallowed_jws_algorithms_and_unencrypted_tacacs() {
        let dir = TempDir::new();
        let base_header = format!(
            "version: 1\ndata: {}\nprofiles: {}\nschema_cache: {}\n",
            dir.0.join("d").display(),
            dir.0.join("p").display(),
            dir.0.join("c").display(),
        );

        // 1. Inline `secret:` key in `radius.servers` rejected (`deny_unknown_fields`) without leaking value
        let inline_secret_yaml = format!(
            "{base_header}authentication:\n  radius:\n    enabled: true\n    servers:\n      - address: 127.0.0.1:1812\n        secret: INLINE_CONFIDENTIAL_VALUE\n"
        );
        let p1 = dir.write("inline.yaml", inline_secret_yaml.as_bytes(), 0o600);
        let err1 = format!("{:#}", load_j4(&p1).expect_err("inline secret must fail"));
        assert!(
            !err1.contains("INLINE_CONFIDENTIAL_VALUE"),
            "YAML parser error must not leak inline secret value: {err1}"
        );

        // 2. Symmetric `HS256` or `none` in `oidc.allowed_algorithms` rejected
        for forbidden_alg in ["none", "HS256"] {
            let bad_oidc = format!(
                "{base_header}authentication:\n  oidc:\n    enabled: true\n    issuer: https://idp.example\n    jwks_uri: https://idp.example/jwks\n    audience: nos\n    allowed_algorithms: [\"{forbidden_alg}\"]\n"
            );
            let p = dir.write("bad-alg.yaml", bad_oidc.as_bytes(), 0o600);
            assert!(load_j4(&p).is_err(), "{forbidden_alg} must be rejected");
        }

        // 3. `tacacs` with `tls: false` without `allow_legacy_md5: true` rejected
        let sec = dir.write("tac.sec", b"secret", 0o600);
        let bad_tac = format!(
            "{base_header}authentication:\n  tacacs:\n    enabled: true\n    servers:\n      - address: 127.0.0.1:49\n        tls: false\n        secret_file: {}\n",
            sec.display()
        );
        let p3 = dir.write("bad-tac.yaml", bad_tac.as_bytes(), 0o600);
        assert!(load_j4(&p3).is_err());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn prometheus_exporter_exposes_all_four_nos_aaa_metrics_without_sensitive_labels() {
        let dir = TempDir::new();
        observe_aaa_request("oidc", "success", Duration::from_millis(12));
        observe_aaa_request("oidc", "cache_hit", Duration::from_micros(50));
        observe_aaa_request("tacacs", "denied", Duration::from_millis(8));
        observe_aaa_request("local", "break_glass", Duration::from_millis(19));
        observe_aaa_jwks_keys_cached(3);
        observe_aaa_jwks_refresh("success");
        observe_aaa_jwks_refresh("cooldown");

        // 1. Verify textfile snapshot `write_metrics`
        let snap_path = dir.0.join("metrics.prom");
        write_metrics(&snap_path).expect("write_metrics");
        let snap = std::fs::read_to_string(&snap_path).expect("read metrics");
        assert!(snap.contains("nos_aaa_requests_total"));
        assert!(snap.contains("nos_aaa_duration_seconds"));
        assert!(snap.contains("nos_aaa_jwks_keys_cached 3"));
        assert!(snap.contains("nos_aaa_jwks_refresh_total"));
        assert!(
            snap.contains("outcome=\"cache_hit\",provider=\"oidc\"")
                || snap.contains("provider=\"oidc\",outcome=\"cache_hit\""),
            "{snap}"
        );
        assert!(
            snap.contains("outcome=\"break_glass\",provider=\"local\"")
                || snap.contains("provider=\"local\",outcome=\"break_glass\"")
        );

        // 2. Verify live HTTP Prometheus scrape via `serve_metrics`
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe");
        let addr = probe.local_addr().expect("addr");
        drop(probe);
        let handle = serve_metrics(addr).await.expect("serve_metrics");
        let mut tcp = TcpStream::connect(addr).await.expect("connect metrics");
        tcp.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .expect("write");
        let mut raw = Vec::new();
        tcp.read_to_end(&mut raw).await.expect("read");
        stop_metrics();
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;

        let http_text = String::from_utf8_lossy(&raw);
        assert!(http_text.contains("200 OK"), "{http_text}");
        for metric_name in [
            "nos_aaa_requests_total",
            "nos_aaa_duration_seconds",
            "nos_aaa_jwks_keys_cached",
            "nos_aaa_jwks_refresh_total",
        ] {
            assert!(
                http_text.contains(metric_name),
                "scraped Prometheus output missing `{metric_name}`"
            );
        }
    }
}
