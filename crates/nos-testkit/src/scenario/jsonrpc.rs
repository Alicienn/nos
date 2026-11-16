use serde_json::{Value, json};

use super::restconf::{self, HttpResponse};
use super::{Action, Failure, Step, Engine, waiting, execution};

pub(super) async fn execute(engine: &mut Engine<'_>, step: &Step) -> Result<(), Failure> {
    let Action::Jsonrpc {
        method,
        parameters,
    } = &step.action
    else {
        return Err(execution(step, "action JSON-RPC incohérente"));
    };
    let id = engine
        .variables
        .get("NOS_JSONRPC_ID")
        .cloned()
        .unwrap_or_else(|| "1".into());
    let body = serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":id, "method":method, "params":resolve_json(parameters, engine, step)?})).map_err(|e| execution(step, format!("requête JSON-RPC invalide : {e}")))?;
    let uri = engine.resolve("/jsonrpc", step)?;
    let mut headers = vec![
        ("Content-Type".into(), "application/json".into()),
        ("Accept".into(), "application/json".into()),
    ];
    let key = (
        step.target.clone().unwrap_or_default(),
        step.session.clone(),
    );
    if let Some(cookie) = engine.cookies_http.get(&key) {
        headers.push(("Cookie".into(), cookie.clone()));
    }
    let rep = restconf::request(engine, step, &uri, "POST", headers, &body).await?;
    let rep = verify_jsonrpc(engine, step, rep, &id).await?;
    let value = rep.0;
    for (name, path) in &step.retain {
        let key = path.strip_prefix("resultat.").unwrap_or(path);
        let value = value
            .get("result")
            .and_then(|v| key.split('.').try_fold(v, |v, p| v.get(p)))
            .ok_or_else(|| waiting(format!("sélecteur JSON-RPC « {path} » absent")))?;
        let text = value
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| value.to_string());
        retain_secret(engine, name, text);
    }
    if let Some(path) = &step.capture_sub {
        capture_body(engine, step, path, &rep.1)?;
    }
    Ok(())
}

fn capture_body(
    engine: &Engine<'_>,
    step: &Step,
    path: &str,
    body: &[u8],
) -> Result<(), Failure> {
    engine.write_capture(
        step,
        path,
        &engine.mask(&String::from_utf8_lossy(body)),
    )
}

fn retain_secret(engine: &mut Engine<'_>, name: &str, value: String) {
    if value.chars().count() >= 4 {
        engine.secrets.push(value.clone());
        engine.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        engine.secrets.dedup();
    }
    engine.variables.insert(name.to_owned(), value);
}

fn resolve_json(v: &Value, engine: &Engine<'_>, step: &Step) -> Result<Value, Failure> {
    match v {
        Value::String(s) => Ok(Value::String(engine.resolve(s, step)?)),
        Value::Array(a) => a
            .iter()
            .map(|v| resolve_json(v, engine, step))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| Ok((engine.resolve(k, step)?, resolve_json(v, engine, step)?)))
            .collect::<Result<serde_json::Map<_, _>, Failure>>()
            .map(Value::Object),
        _ => Ok(v.clone()),
    }
}

async fn verify_jsonrpc(
    engine: &mut Engine<'_>,
    step: &Step,
    rep: HttpResponse,
    id: &str,
) -> Result<(Value, Vec<u8>), Failure> {
    if !status_matches(step.expected.as_ref(), rep.status) {
        return Err(waiting(format!(
            "statut HTTP JSON-RPC non réussi : {}",
            rep.status
        )));
    }
    let body =
        std::str::from_utf8(&rep.body).map_err(|_| waiting("réponse JSON-RPC non UTF-8"))?;
    let value: Value = serde_json::from_str(body)
        .map_err(|e| waiting(format!("réponse JSON-RPC invalide : {e}")))?;
    if value.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(waiting("réponse JSON-RPC sans jsonrpc 2.0"));
    }
    if value.get("id").is_none_or(|x| x != id) {
        return Err(waiting(
            "identifiant de réponse JSON-RPC différent de la requête",
        ));
    }
    let set_cookies: Vec<String> = rep
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    let cookie_set = set_cookies.iter().any(|s| cookie_sessionid(s).is_some());
    let cookie_secure = set_cookies
        .iter()
        .any(|s| cookie_sessionid(s).is_some_and(|(_, secure, httponly)| secure && httponly));
    for cookie in &set_cookies {
        if let Some((pair, _, _)) = cookie_sessionid(cookie) {
            engine.cookies_http.insert(
                (
                    step.target.clone().unwrap_or_default(),
                    step.session.clone(),
                ),
                pair,
            );
        }
    }
    if let Some(a) = &step.expected {
        if let Some(err) = &a.error_type
            && value.pointer("/error/type").and_then(Value::as_str) != Some(err)
        {
            return Err(waiting(format!("erreur JSON-RPC type {err} attendue")));
        }
        if let Some(exp) = &a.result_contains
            && !contains(value.get("result").unwrap_or(&Value::Null), exp)
        {
            return Err(waiting("resultat JSON-RPC différent de l'attendu"));
        }
        if a.cookie_set && !cookie_set {
            return Err(waiting("cookie de session absent"));
        }
        if a.cookie_secured && !cookie_secure {
            return Err(waiting("cookie non protégé par Secure et HttpOnly"));
        }
    }
    if not_expected_error(
        &value,
        step
            .expected
            .as_ref()
            .and_then(|a| a.error_type.as_ref())
            .is_some(),
    ) {
        return Err(waiting("réponse JSON-RPC contient une erreur non attendue"));
    }
    Ok((value, rep.body))
}

fn status_matches(expected: Option<&super::Expected>, status: u16) -> bool {
    match expected {
        Some(a) if let Some(s) = a.status => status == s,
        Some(a) if !a.status_among.is_empty() => a.status_among.contains(&status),
        _ => (200..300).contains(&status),
    }
}

fn cookie_sessionid(cookie: &str) -> Option<(String, bool, bool)> {
    let mut attributes = cookie.split(';');
    let pair = attributes.next()?.trim();
    let (name, value) = pair.split_once('=')?;
    if name.trim() != "sessionid" {
        return None;
    }
    let mut secure = false;
    let mut httponly = false;
    for attribute in attributes.map(str::trim) {
        secure |= attribute.eq_ignore_ascii_case("secure");
        httponly |= attribute.eq_ignore_ascii_case("httponly");
    }
    Some((format!("sessionid={}", value.trim()), secure, httponly))
}

fn not_expected_error(value: &Value, expected_error: bool) -> bool {
    value.get("error").is_some() && !expected_error
}

fn contains(observe: &Value, expected: &Value) -> bool {
    match (observe, expected) {
        (Value::Object(a), Value::Object(b)) => b
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|x| contains(x, v))),
        (Value::Array(a), Value::Array(b)) => matched(a, b),
        _ => observe == expected,
    }
}

fn matched(observe: &[Value], expected: &[Value]) -> bool {
    super::matched_multiset(observe, expected, contains)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    // exigence: BRIEF-SEC-1
    #[test]
    fn cookie_secured_requires_sessionid_and_dedicated_attributes() {
        assert!(
            super::cookie_sessionid("sessionid=abc; secure; HTTPONLY; SameSite=Lax")
                .is_some_and(|(_, s, h)| s && h)
        );
        assert!(
            super::cookie_sessionid("sessionid=secure-abc; HttpOnly")
                .is_some_and(|(_, s, h)| !s && h)
        );
        assert!(super::cookie_sessionid("other=abc; Secure; HttpOnly").is_none());
        assert!(
            super::cookie_sessionid("sessionid=abc; notsecure; xhttponly")
                .is_some_and(|(_, s, h)| !s && !h)
        );
        assert!(
            super::cookie_sessionid("sessionid=abc; Secure=false; HttpOnly=true")
                .is_some_and(|(_, s, h)| !s && !h)
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn status_jsonrpc_expected_taken_into_account() {
        let expected = crate::scenario::Expected {
            status: Some(401),
            ..Default::default()
        };
        assert!(super::status_matches(Some(&expected), 401));
        assert!(!super::status_matches(Some(&expected), 403));
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn jsonrpc_request_body_is_written_to_capture() {
        let scenario = super::super::Scenario::parse(
            "version: 1\nname: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\nsteps: [{name: a, wait: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).expect("scénario de test valide");
        let folder = std::env::temp_dir().join(format!("wp426-{}", std::process::id()));
        let options = super::super::OptionsExecution {
            folder_captures: folder.clone(),
            environment: Default::default(),
            folder_binaries: None,
        };
        let engine = super::super::Engine::new(&scenario, &options);
        let step = &scenario.steps[0];
        assert!(super::capture_body(&engine, step, "jsonrpc.json", br#"{"ok":true}"#).is_ok());
        assert_eq!(
            std::fs::read(folder.join("jsonrpc.json")).unwrap_or_default(),
            br#"{"ok":true}"#
        );
        let _ = std::fs::remove_dir_all(folder);
    }

    // exigence: BRIEF-SEC-5
    #[tokio::test]
    async fn execution_jsonrpc_masks_retained_value_in_capture() {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let folder = std::env::temp_dir().join(format!("wp426-rpc-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("dossier de test créé");
        let (certificate, key) = {
            let key = rcgen::KeyPair::generate().expect("clé de test générée");
            let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
                .expect("paramètres de certificat valides");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "wp426-test");
            let cert = params.self_signed(&key).expect("certificat de test signé");
            (
                cert,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
        };
        let path_ca = folder.join("ca.pem");
        std::fs::write(&path_ca, certificate.pem()).expect("certificat de confiance écrit");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions TLS disponibles")
        .with_no_client_auth()
        .with_single_cert(vec![certificate.der().clone()], key)
        .expect("configuration TLS du serveur valide");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("écouteur de test ouvert");
        let port = listener.local_addr().expect("adresse locale lue").port();
        let server = tokio::spawn(async move {
            let (flow, _) = listener.accept().await.expect("client accepté");
            let mut tls = acceptor.accept(flow).await.expect("TLS accepté");
            let mut request = vec![0; 4096];
            let _ = tls.read(&mut request).await.expect("requête lue");
            let body = br#"{"jsonrpc":"2.0","id":"1","result":{"token":"secret-token-426"}}"#;
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            tls.write_all(response.as_bytes())
                .await
                .expect("en-têtes écrits");
            tls.write_all(body).await.expect("corps écrit");
            let _ = tls.shutdown().await;
        });
        let scenario = super::super::Scenario {
            version: 1,
            name: "capture_secret".into(),
            description: String::new(),
            requirements: vec!["BRIEF-TEST-4".into()],
            bench: false,
            variables: Default::default(),
            targets: std::collections::BTreeMap::from([(
                "http".into(),
                super::super::Target::Http(super::super::HttpTarget {
                    host: "127.0.0.1".into(),
                    port: super::super::ValueOrReference::DataValue(port),
                    user: "u".into(),
                    password: "${PASS}".into(),
                    authority: Some(path_ca.to_string_lossy().into_owned()),
                    fingerprint: None,
                }),
            )]),
            steps: Vec::new(),
            folder: folder.clone(),
        };
        let step = super::super::Step {
            name: "appel".into(),
            target: Some("http".into()),
            session: "principale".into(),
            action: super::Action::Jsonrpc {
                method: "get_token".into(),
                parameters: serde_json::json!({}),
            },
            expected: None,
            capture_sub: Some("reponse.json".into()),
            timeout_s: Some(super::super::ValueOrReference::DataValue(3)),
            retain: std::collections::BTreeMap::from([("TOKEN".into(), "resultat.token".into())]),
        };
        let options = super::super::OptionsExecution {
            folder_captures: folder.join("captures"),
            environment: std::collections::BTreeMap::from([("PASS".into(), "pass".into())]),
            folder_binaries: None,
        };
        let mut engine = super::super::Engine::new(&scenario, &options);
        let outcome = super::execute(&mut engine, &step).await;
        match outcome {
            Ok(()) => {}
            Err(super::super::Failure::Waiting(reason)) => {
                panic!("étape JSON-RPC en attente: {reason}");
            }
            Err(super::super::Failure::Fatal(super::super::ScenarioError::Execution {
                reason,
                ..
            })) => panic!("étape JSON-RPC en échec: {reason}"),
            Err(super::super::Failure::Fatal(_)) => panic!("erreur JSON-RPC fatale"),
        }
        server.await.expect("serveur terminé");
        assert_eq!(
            engine.variables.get("TOKEN").map(String::as_str),
            Some("secret-token-426")
        );
        let capture = std::fs::read(folder.join("captures/reponse.json"))
            .expect("capture produite par l'étape");
        let capture = String::from_utf8(capture).expect("capture JSON UTF-8");
        assert!(capture.contains("***"));
        assert!(!capture.contains("secret-token-426"));
        let _ = std::fs::remove_dir_all(folder);
    }
    // exigence: BRIEF-SEC-5
    #[test]
    fn value_retained_usable_in_plain_and_masked_on_display() {
        let scenario = super::super::Scenario::parse(
            "version: 1\nname: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\nsteps: [{name: a, wait: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).expect("scénario de test valide");
        let options = super::super::OptionsExecution {
            folder_captures: std::path::PathBuf::from("target/captures"),
            environment: Default::default(),
            folder_binaries: None,
        };
        let mut engine = super::super::Engine::new(&scenario, &options);
        engine.secrets.push("secret".into());
        super::retain_secret(&mut engine, "T", "avant-secret-apres".into());
        assert_eq!(
            engine.variables.get("T").map(String::as_str),
            Some("avant-secret-apres")
        );
        assert_eq!(engine.mask("T=avant-secret-apres"), "T=***");
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn value_retained_short_does_not_distort_masking() {
        let scenario = super::super::Scenario::parse(
            "version: 1\nname: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\nsteps: [{name: a, wait: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).unwrap_or_else(|e| panic!("scénario de test valide: {e}"));
        let options = super::super::OptionsExecution {
            folder_captures: std::path::PathBuf::from("target/captures"),
            environment: Default::default(),
            folder_binaries: None,
        };
        let mut engine = super::super::Engine::new(&scenario, &options);
        super::retain_secret(&mut engine, "X", "abc".into());
        assert_eq!(engine.variables.get("X").map(String::as_str), Some("abc"));
        assert_eq!(engine.mask("abc"), "abc");
    }
    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn variables_resolved_in_jsonrpc_parameters() {
        let scenario = super::super::Scenario::parse(
            "version: 1\nname: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\nsteps: [{name: a, wait: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).expect("scénario de test valide");
        let options = super::super::OptionsExecution {
            folder_captures: std::path::PathBuf::from("target/captures"),
            environment: std::collections::BTreeMap::from([("ID".into(), "node-7".into())]),
            folder_binaries: None,
        };
        let engine = super::super::Engine::new(&scenario, &options);
        let resolved = super::resolve_json(
            &serde_json::json!({"${ID}":"${ID}"}),
            &engine,
            &scenario.steps[0],
        )
        .unwrap_or_else(|_| panic!("paramètres résolus"));
        assert_eq!(resolved, serde_json::json!({"node-7":"node-7"}));
    }
    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn sub_tree_json() {
        assert!(super::contains(
            &serde_json::json!({"a":1,"b":2}),
            &serde_json::json!({"b":2})
        ));
    }
    // exigence: NSO-NB-JSONRPC-03
    #[test]
    fn value_json_different() {
        assert!(!super::contains(
            &serde_json::json!({"a":1}),
            &serde_json::json!({"a":2})
        ));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn arrays_respect_multiplicities_and_empty() {
        assert!(!super::contains(
            &serde_json::json!([1]),
            &serde_json::json!([1, 1])
        ));
        assert!(super::contains(
            &serde_json::json!([]),
            &serde_json::json!([])
        ));
        assert!(super::contains(
            &serde_json::json!([{"a":1,"b":2},{"a":1}]),
            &serde_json::json!([{"a":1},{"a":1,"b":2}])
        ));
    }

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn jsonrpc_error_and_status_not_succeeded_do_not_pass_by_default() {
        assert!(super::not_expected_error(
            &serde_json::json!({"error":{"code":-32601}}),
            false
        ));
        assert!(!super::not_expected_error(
            &serde_json::json!({"error":{"code":-32601}}),
            true
        ));
        assert!(!super::status_matches(None, 404));
        assert!(super::status_matches(None, 200));
    }
}
