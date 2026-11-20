use std::collections::BTreeMap;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::{Action, Branch, Engine, Failure, HttpBody, Step, Target, execution, waiting};

const MAX_RESPONSE: usize = 4 * 1024 * 1024;
type Work<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), Failure>> + 'a>>;
const HTTP_DEFAULT_TIMEOUT_S: u64 = 30;

pub(crate) struct HttpResponse {
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

#[derive(Debug)]
struct FingerprintVerifier {
    expected_value: String,
}

impl ServerCertVerifier for FingerprintVerifier {
    fn verify_server_cert(
        &self,
        cert: &CertificateDer<'_>,
        _chain: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let fingerprint = fingerprint(cert.as_ref());
        if fingerprint_matches(&fingerprint, &self.expected_value) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "incorrect certificate fingerprint".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| rustls::Error::General("cryptographic provider missing".into()))?;
        rustls::crypto::verify_tls12_signature(
            msg,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let provider = rustls::crypto::CryptoProvider::get_default()
            .ok_or_else(|| rustls::Error::General("cryptographic provider missing".into()))?;
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &provider.signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::CryptoProvider::get_default()
            .map(|p| p.signature_verification_algorithms.supported_schemes())
            .unwrap_or_default()
    }
}

fn fingerprint_matches(observed_value: &str, expected_value: &str) -> bool {
    observed_value == expected_value
}

fn fingerprint(bytes: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let hash = Sha256::digest(bytes);
    let mut out = String::from("SHA256:");
    for chunk in hash.chunks(3) {
        let a = u32::from(chunk[0]);
        let b = u32::from(*chunk.get(1).unwrap_or(&0));
        let c = u32::from(*chunk.get(2).unwrap_or(&0));
        let n = (a << 16) | (b << 8) | c;
        out.push(char::from(B64[((n >> 18) & 63) as usize]));
        out.push(char::from(B64[((n >> 12) & 63) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(B64[((n >> 6) & 63) as usize]));
        }
        if chunk.len() > 2 {
            out.push(char::from(B64[(n & 63) as usize]));
        }
    }
    out
}

pub(crate) fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            out.push(if i <= c.len() {
                char::from(T[((n >> (18 - i * 6)) & 63) as usize])
            } else {
                '='
            });
        }
    }
    out
}

fn connector(
    target: &super::HttpTarget,
    engine: &Engine<'_>,
    step: &Step,
) -> Result<TlsConnector, Failure> {
    let mut roots = rustls::RootCertStore::empty();
    if let Some(path) = &target.authority {
        let path = engine.resolve(path, step)?;
        let file = engine.read_from_scenario(&path, step)?;
        let mut added_items = 0usize;
        for cert in CertificateDer::pem_slice_iter(file.as_bytes()) {
            let cert = cert.map_err(|e| execution(step, format!("invalid TLS authority: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| execution(step, format!("invalid TLS authority: {e}")))?;
            added_items += 1;
        }
        if added_items == 0 {
            return Err(execution(
                step,
                "the TLS authority file contains no certificate",
            ));
        }
    }
    let config = if let Some(pin) = &target.fingerprint {
        if target.authority.is_some() {
            return Err(execution(
                step,
                "TLS authority and fingerprint cannot be combined",
            ));
        }
        let pin = engine.resolve(pin, step)?;
        let verify = Arc::new(FingerprintVerifier {
            expected_value: pin,
        });
        rustls::ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verify)
            .with_no_client_auth()
    } else {
        rustls::ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    Ok(TlsConnector::from(Arc::new(config)))
}

/// TLS connector that trusts the certificates of a PEM text (a chain or a single authority).
pub(crate) fn connector_from_pem(pem: &str) -> Result<TlsConnector, String> {
    let mut roots = rustls::RootCertStore::empty();
    let mut added_items = 0usize;
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|e| format!("invalid TLS authority: {e}"))?;
        roots
            .add(cert)
            .map_err(|e| format!("invalid TLS authority: {e}"))?;
        added_items += 1;
    }
    if added_items == 0 {
        return Err("the TLS authority contains no certificate".to_owned());
    }
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

/// One HTTPS exchange without a scenario (used by the RESTCONF conformance driver): connects,
/// sends the request with the automatic headers (`Host`, `Connection: close`, `Content-Length`,
/// and `Authorization` when `authorization` is given), and parses the response. Bounded in time
/// (`timeout`) and size ([`MAX_RESPONSE`]).
pub(crate) struct ExchangeRequest<'a> {
    pub(crate) host: &'a str,
    pub(crate) port: u16,
    pub(crate) authorization: Option<&'a str>,
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: &'a [u8],
}

pub(crate) async fn exchange(
    connector: &TlsConnector,
    request: ExchangeRequest<'_>,
    timeout: Duration,
) -> Result<HttpResponse, String> {
    let ExchangeRequest {
        host,
        port,
        authorization,
        method,
        path,
        mut headers,
        body,
    } = request;
    duplicate_special_headers(&mut headers);
    if let Some(value) = authorization {
        headers.push(("Authorization".into(), value.to_owned()));
    }
    // `add_automatic_headers` adds a Basic authorization only when none is given: a dummy
    // credential would be wrong, so the header list is completed by hand here.
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        headers.push(("Host".into(), format_host(host, port)));
    }
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
    {
        headers.push(("Connection".into(), "close".into()));
    }
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        headers.push(("Content-Length".into(), body.len().to_string()));
    }
    if !request_without_injection(method, path, &headers) {
        return Err("CR/LF injection forbidden in the HTTP request".to_owned());
    }
    tokio::time::timeout(timeout, async {
        let tcp = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("connection failed: {e}"))?;
        let name = ServerName::try_from(host.to_owned()).map_err(|e| e.to_string())?;
        let mut stream = connector
            .connect(name, tcp)
            .await
            .map_err(|e| format!("TLS connection failed: {e}"))?;
        let mut request = format!("{method} {path} HTTP/1.1\r\n");
        for (k, v) in headers {
            request.push_str(&format!("{k}: {v}\r\n"));
        }
        request.push_str("\r\n");
        stream
            .write_all(request.as_bytes())
            .await
            .map_err(|e| format!("HTTP send failed: {e}"))?;
        stream
            .write_all(body)
            .await
            .map_err(|e| format!("HTTP body send failed: {e}"))?;
        let mut raw = Vec::new();
        let mut block = [0u8; 8192];
        loop {
            let n = stream
                .read(&mut block)
                .await
                .map_err(|e| format!("HTTP read failed: {e}"))?;
            if n == 0 {
                break;
            }
            if raw.len().saturating_add(n) > MAX_RESPONSE {
                return Err("HTTP response beyond 4 MiB".to_owned());
            }
            raw.extend_from_slice(&block[..n]);
        }
        parse_response_method(&raw, method)
            .ok_or_else(|| "malformed HTTP/1.1 response or without status".to_owned())
    })
    .await
    .map_err(|_| "HTTP request timeout exceeded".to_owned())?
}

pub(super) async fn request(
    engine: &Engine<'_>,
    step: &Step,
    path: &str,
    method: &str,
    mut headers: Vec<(String, String)>,
    body: &[u8],
) -> Result<HttpResponse, Failure> {
    if !request_without_injection(method, path, &headers) {
        return Err(execution(
            step,
            "CR/LF injection forbidden in the HTTP request",
        ));
    }
    duplicate_special_headers(&mut headers);
    if let Some((_, v)) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        && v.parse::<usize>().ok() != Some(body.len())
    {
        return Err(execution(
            step,
            "Content-Length provided does not match the body",
        ));
    }
    let timeout = match step.timeout_s.as_ref() {
        Some(v) => Duration::from_secs(engine.count_u64(v, step)?),
        None => Duration::from_secs(http_default_timeout()),
    };
    if tokio::time::Instant::now().checked_add(timeout).is_none() {
        return Err(execution(step, "HTTP timeout too large for the clock"));
    }
    tokio::time::timeout(
        timeout,
        internal_request(engine, step, path, method, headers, body),
    )
    .await
    .map_err(|_| {
        execution(
            step,
            format!("HTTP request timeout of {} s exceeded", timeout.as_secs()),
        )
    })?
}

fn http_default_timeout() -> u64 {
    HTTP_DEFAULT_TIMEOUT_S
}

async fn internal_request(
    engine: &Engine<'_>,
    step: &Step,
    path: &str,
    method: &str,
    mut headers: Vec<(String, String)>,
    body: &[u8],
) -> Result<HttpResponse, Failure> {
    let target_name = step
        .target
        .as_deref()
        .ok_or_else(|| execution(step, "HTTP target missing"))?;
    let target = match engine.scenario.targets.get(target_name) {
        Some(Target::Http(c)) => c,
        Some(_) => {
            return Err(execution(
                step,
                format!("target « {target_name} » : an HTTP target is required"),
            ));
        }
        None => return Err(execution(step, format!("target « {target_name} » unknown"))),
    };
    let host = engine.resolve(&target.host, step)?;
    let port = engine.count_u16(&target.port, step)?;
    let user = engine.resolve(&target.user, step)?;
    let password = engine.resolve(&target.password, step)?;
    let connector = connector(target, engine, step)?;
    let mut stream = tokio::time::timeout(Duration::from_secs(10), async {
        let tcp = TcpStream::connect((host.as_str(), port))
            .await
            .map_err(|e| e.to_string())?;
        let name = ServerName::try_from(host.clone()).map_err(|e| e.to_string())?;
        connector
            .connect(name, tcp)
            .await
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|_| execution(step, "HTTPS connection timeout exceeded"))?
    .map_err(|e| execution(step, format!("TLS connection failed: {e}")))?;
    add_automatic_headers(&mut headers, &host, port, &user, &password, body.len());
    if !request_without_injection(method, path, &headers) {
        return Err(execution(
            step,
            "CR/LF injection forbidden in the HTTP request",
        ));
    }
    let mut request = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        request.push_str(&format!("{k}: {v}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| execution(step, format!("HTTP send failed: {e}")))?;
    stream
        .write_all(body)
        .await
        .map_err(|e| execution(step, format!("HTTP body send failed: {e}")))?;
    let mut raw = Vec::new();
    let mut block = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), stream.read(&mut block))
            .await
            .map_err(|_| execution(step, "HTTPS response timeout exceeded"))?
            .map_err(|e| execution(step, format!("HTTP read failed: {e}")))?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > MAX_RESPONSE {
            return Err(execution(step, "HTTP response beyond 4 MiB"));
        }
        raw.extend_from_slice(&block[..n]);
    }
    parse_response_method(&raw, method)
        .ok_or_else(|| execution(step, "malformed HTTP/1.1 response or without status"))
}

fn request_without_injection(method: &str, path: &str, headers: &[(String, String)]) -> bool {
    !method.contains(['\r', '\n'])
        && !path.contains(['\r', '\n'])
        && headers.iter().all(|(k, v)| {
            !k.is_empty()
                && k.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                && !k.contains([':', ' ', '\t', '\r', '\n'])
                && !v.contains(['\r', '\n'])
        })
}

fn format_host(host: &str, port: u16) -> String {
    let host_name = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    format!("{host_name}:{port}")
}

fn add_automatic_headers(
    headers: &mut Vec<(String, String)>,
    host: &str,
    port: u16,
    user: &str,
    password: &str,
    length: usize,
) {
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("authorization"))
    {
        let auth = format!("Basic {}", base64(format!("{user}:{password}").as_bytes()));
        headers.push(("Authorization".into(), auth));
    }
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        headers.push(("Host".into(), format_host(host, port)));
    }
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("connection"))
    {
        headers.push(("Connection".into(), "close".into()));
    }
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
    {
        headers.push(("Content-Length".into(), length.to_string()));
    }
}

fn duplicate_special_headers(headers: &mut Vec<(String, String)>) {
    let mut host = false;
    let mut content_length = false;
    let mut content_type = false;
    headers.retain(|(k, _)| {
        if k.eq_ignore_ascii_case("host") {
            let keep = !host;
            host = true;
            keep
        } else if k.eq_ignore_ascii_case("content-length") {
            let keep = !content_length;
            content_length = true;
            keep
        } else if k.eq_ignore_ascii_case("content-type") {
            let keep = !content_type;
            content_type = true;
            keep
        } else {
            true
        }
    });
}

fn parse_response_method(raw: &[u8], method: &str) -> Option<HttpResponse> {
    let mut remaining = raw;
    loop {
        let end = remaining.windows(4).position(|w| w == b"\r\n\r\n")?;
        let header = std::str::from_utf8(&remaining[..end]).ok()?;
        let line = header.split("\r\n").next()?;
        if read_status(line)? != 100 {
            return parse_final_response(remaining, method);
        }
        remaining = remaining.get(end + 4..)?;
    }
}

fn parse_final_response(raw: &[u8], method: &str) -> Option<HttpResponse> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header = std::str::from_utf8(&raw[..end]).ok()?;
    let mut lines = header.split("\r\n");
    let status_line = lines.next()?;
    let status = read_status(status_line)?;
    let headers: Vec<_> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let mut body = raw.get(end + 4..)?.to_vec();
    let without_body = method.eq_ignore_ascii_case("HEAD") || status == 304;
    if without_body {
        body.clear();
    }
    if !without_body
        && headers
            .iter()
            .any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"))
    {
        body = decode_chunked(&body)?;
    }
    if !without_body
        && !headers.iter().any(|(k, _)| k == "transfer-encoding")
        && let Some((_, length)) = headers.iter().find(|(k, _)| k == "content-length")
        && body.len() != length.parse::<usize>().ok()?
    {
        return None;
    }
    Some(HttpResponse {
        status,
        headers,
        body,
    })
}

fn read_status(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    if !matches!(parts.next()?, "HTTP/1.0" | "HTTP/1.1") {
        return None;
    }
    let code = parts.next()?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    code.parse().ok()
}

fn decode_chunked(mut bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = bytes.windows(2).position(|w| w == b"\r\n")?;
        let n = usize::from_str_radix(
            std::str::from_utf8(&bytes[..end]).ok()?.split(';').next()?,
            16,
        )
        .ok()?;
        bytes = bytes.get(end + 2..)?;
        if n == 0 {
            return Some(out);
        }
        if out.len().checked_add(n)? > MAX_RESPONSE {
            return None;
        }
        out.extend_from_slice(bytes.get(..n)?);
        bytes = bytes.get(n + 2..)?;
    }
}

pub(super) async fn execute(engine: &mut Engine<'_>, step: &Step) -> Result<(), Failure> {
    let Action::Restconf {
        method,
        path,
        parameters,
        in_headers,
        body,
    } = &step.action
    else {
        return Err(execution(step, "inconsistent RESTCONF action"));
    };
    let mut uri = engine.resolve(path, step)?;
    if !uri.starts_with('/') {
        return Err(execution(step, "RESTCONF path must start with /"));
    }
    if !parameters.is_empty() {
        uri.push(if uri.contains('?') { '&' } else { '?' });
        uri.push_str(&resolve_parameters(parameters, engine, step)?.join("&"));
    }
    let mut headers: Vec<_> = in_headers
        .iter()
        .map(|(k, v)| Ok((k.clone(), engine.resolve(v, step)?)))
        .collect::<Result<_, Failure>>()?;
    let body = match body {
        Some(HttpBody::Json(v)) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("Content-Type".into(), "application/yang-data+json".into()));
            }
            serde_json::to_vec(&resolve_json(v, engine, step)?)
                .map_err(|e| execution(step, format!("invalid JSON body: {e}")))?
        }
        Some(HttpBody::Xml(s)) => {
            if !headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("Content-Type".into(), "application/yang-data+xml".into()));
            }
            engine.resolve(s, step)?.into_bytes()
        }
        Some(HttpBody::File(p)) => {
            let (s, _) = engine.read_file(p, step)?;
            s.into_bytes()
        }
        None => Vec::new(),
    };
    if !body.is_empty()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        return Err(execution(step, "Content-Type required for a RESTCONF body"));
    }
    let rep = request(engine, step, &uri, method, headers, &body).await?;
    verify(engine, step, &rep)?;
    if let Some(path) = &step.capture_sub {
        engine.write_capture(
            step,
            path,
            &engine.mask(&String::from_utf8_lossy(&rep.body)),
        )?;
    }
    Ok(())
}

pub(super) async fn execute_parallel(
    engine: &mut Engine<'_>,
    step: &Step,
    repetitions: u32,
    branches: &[Branch],
) -> Result<(), Failure> {
    if repetitions == 0 || repetitions > 1000 || branches.is_empty() || branches.len() > 16 {
        return Err(execution(step, "invalid limits of the parallel step"));
    }
    let engine_ref: &Engine<'_> = engine;
    for repetition in 1..=repetitions {
        let mut jobs: Vec<Work<'_>> = Vec::with_capacity(branches.len());
        for (index, branch) in branches.iter().enumerate() {
            jobs.push(Box::pin(async move {
                let branch_step = prepare_branch_step(step, branch, index + 1, repetition);
                if matches!(branch_step.action, Action::CliSsh { .. }) {
                    return super::cli_ssh::execute_parallel(engine_ref, &branch_step).await;
                }
                let Action::Restconf {
                    method,
                    path,
                    parameters,
                    in_headers,
                    body,
                } = &branch_step.action
                else {
                    return Err(waiting(format!(
                        "branch {}: parallel action not supported",
                        index + 1
                    )));
                };
                let mut uri = engine_ref.resolve(path, &branch_step)?;
                if !uri.starts_with('/') {
                    return Err(waiting(format!("branch {} : invalid HTTP path", index + 1)));
                }
                if !parameters.is_empty() {
                    uri.push(if uri.contains('?') { '&' } else { '?' });
                    uri.push_str(
                        &resolve_parameters(parameters, engine_ref, &branch_step)?.join("&"),
                    );
                }
                let mut headers: Vec<_> = in_headers
                    .iter()
                    .map(|(k, v)| {
                        Ok::<_, Failure>((k.clone(), engine_ref.resolve(v, &branch_step)?))
                    })
                    .collect::<Result<_, Failure>>()?;
                let body = match body {
                    Some(HttpBody::Json(v)) => {
                        if !headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        {
                            headers
                                .push(("Content-Type".into(), "application/yang-data+json".into()));
                        }
                        serde_json::to_vec(&resolve_json(v, engine_ref, &branch_step)?)
                            .map_err(|_| waiting("invalid JSON body in branch"))?
                    }
                    Some(HttpBody::Xml(v)) => {
                        if !headers
                            .iter()
                            .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                        {
                            headers
                                .push(("Content-Type".into(), "application/yang-data+xml".into()));
                        }
                        engine_ref.resolve(v, &branch_step)?.into_bytes()
                    }
                    Some(HttpBody::File(p)) => {
                        engine_ref.read_file(p, &branch_step)?.0.into_bytes()
                    }
                    None => Vec::new(),
                };
                let rep = request(engine_ref, &branch_step, &uri, method, headers, &body).await?;
                verify(engine_ref, &branch_step, &rep)
            }));
        }
        for (i, outcome) in join_all(jobs).await.into_iter().enumerate() {
            if let Err(e) = outcome {
                return Err(failure_branch(e, i + 1, repetition));
            }
        }
    }
    Ok(())
}

fn prepare_branch_step(
    step: &Step,
    branch: &super::Branch,
    number_value: usize,
    repetition: u32,
) -> Step {
    Step {
        name: format!(
            "{} branch {number_value} repetition {repetition}",
            step.name
        ),
        target: Some(branch.target.clone()),
        session: branch.session.clone(),
        action: *branch.action.clone(),
        expected: branch.expected.clone(),
        capture_sub: None,
        // delai_s bounds the whole step, not each branch separately.
        timeout_s: None,
        retain: Default::default(),
    }
}

fn failure_branch(failure: Failure, branch: usize, repetition: u32) -> Failure {
    match failure {
        Failure::Waiting(reason) => waiting(format!(
            "branch {branch}, repetition {repetition} (repetition): {reason}"
        )),
        fatal @ Failure::Fatal(_) => fatal,
    }
}

async fn join_all(jobs: Vec<Work<'_>>) -> Vec<Result<(), Failure>> {
    let mut jobs = jobs;
    let mut remaining_items = jobs.len();
    let mut results: Vec<Option<Result<(), Failure>>> = (0..jobs.len()).map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (i, work) in jobs.iter_mut().enumerate() {
            if results[i].is_none()
                && let Poll::Ready(r) = work.as_mut().poll(cx)
            {
                results[i] = Some(r);
                remaining_items -= 1;
            }
        }
        if remaining_items == 0 {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
    results
        .into_iter()
        .map(|r| r.unwrap_or_else(|| Err(waiting("parallel branch not finished"))))
        .collect()
}

fn encoder(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(char::from(b));
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

fn json_contains(observe: &serde_json::Value, expected: &serde_json::Value) -> bool {
    match (observe, expected) {
        (serde_json::Value::Object(o), serde_json::Value::Object(a)) => a
            .iter()
            .all(|(k, v)| o.get(k).is_some_and(|x| json_contains(x, v))),
        (serde_json::Value::Array(o), serde_json::Value::Array(a)) => {
            super::matched_multiset(o, a, json_contains)
        }
        _ => observe == expected,
    }
}

pub(super) fn verify(engine: &Engine<'_>, step: &Step, rep: &HttpResponse) -> Result<(), Failure> {
    if !status_valid(step.expected.as_ref(), rep.status) {
        return Err(waiting(format!("HTTP status in failure: {}", rep.status)));
    }
    let Some(a) = &step.expected else {
        return Ok(());
    };
    if let Some(s) = a.status
        && rep.status != s
    {
        return Err(waiting(format!(
            "expected HTTP status {s}, got {}",
            rep.status
        )));
    }
    if !a.status_among.is_empty() && !a.status_among.contains(&rep.status) {
        return Err(waiting(format!(
            "HTTP status {} absent from statut_parmi",
            rep.status
        )));
    }
    for (k, v) in &a.in_headers_contain {
        if !rep
            .headers
            .iter()
            .any(|(n, x)| n.eq_ignore_ascii_case(k) && x.contains(v))
        {
            return Err(waiting(format!("HTTP header {k} missing or different")));
        }
    }
    if step_method(step).is_some_and(|m| m.eq_ignore_ascii_case("HEAD")) || rep.status == 304 {
        return Ok(());
    }
    if a.empty_body && !rep.body.is_empty() {
        return Err(waiting(
            "HTTP body is not empty although corps_vide is expected",
        ));
    }
    if let Some(exp) = &a.json_body_contains {
        let observation: serde_json::Value =
            serde_json::from_slice(&rep.body).map_err(|_| waiting("HTTP body is not JSON"))?;
        if !json_contains(&observation, exp) {
            return Err(waiting("JSON body does not contain the expected structure"));
        }
    }
    if let Some(path) = &a.json_body_equal {
        let (txt, _) = engine.read_file(path, step)?;
        let exp: serde_json::Value = serde_json::from_str(&txt)
            .map_err(|e| execution(step, format!("invalid expected JSON file: {e}")))?;
        let observation: serde_json::Value =
            serde_json::from_slice(&rep.body).map_err(|_| waiting("HTTP body is not JSON"))?;
        if observation != exp {
            return Err(waiting("JSON body different from the expected content"));
        }
    }
    if let Some(source) = &a.equal_xml {
        let (expected, _) = engine.load_xml(source, step)?;
        let observed = String::from_utf8_lossy(&rep.body);
        let x = crate::sim_store::NodeXml::parse(&expected)
            .map_err(|e| execution(step, format!("invalid expected XML: {e}")))?;
        let y = crate::sim_store::NodeXml::parse(&observed)
            .map_err(|e| waiting(format!("HTTP body is not XML: {e}")))?;
        if x.serialize() != y.serialize() {
            return Err(waiting("XML body different from the expected one"));
        }
    }
    Ok(())
}

pub(super) fn status_valid(expected: Option<&super::Expected>, status: u16) -> bool {
    match expected {
        None => (200..300).contains(&status),
        Some(a) if a.status.is_some() || !a.status_among.is_empty() => true,
        Some(_) => (200..300).contains(&status),
    }
}

fn step_method(step: &Step) -> Option<&str> {
    match &step.action {
        Action::Restconf { method, .. } => Some(method),
        _ => None,
    }
}

fn resolve_json(
    value: &serde_json::Value,
    engine: &Engine<'_>,
    step: &Step,
) -> Result<serde_json::Value, Failure> {
    match value {
        serde_json::Value::String(s) => Ok(serde_json::Value::String(engine.resolve(s, step)?)),
        serde_json::Value::Array(a) => a
            .iter()
            .map(|v| resolve_json(v, engine, step))
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
        serde_json::Value::Object(o) => o
            .iter()
            .map(|(k, v)| Ok((engine.resolve(k, step)?, resolve_json(v, engine, step)?)))
            .collect::<Result<serde_json::Map<_, _>, Failure>>()
            .map(serde_json::Value::Object),
        _ => Ok(value.clone()),
    }
}

fn resolve_parameters(
    parameters: &BTreeMap<String, String>,
    engine: &Engine<'_>,
    step: &Step,
) -> Result<Vec<String>, Failure> {
    parameters
        .iter()
        .map(|(k, v)| {
            Ok(format!(
                "{}={}",
                encoder(&engine.resolve(k, step)?),
                encoder(&engine.resolve(v, step)?)
            ))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::Failure;
    use std::time::Duration;
    // exigence: RFC8040-5.2-MUST-2
    #[test]
    fn encode_percent_reserves_separators() {
        assert_eq!(super::encoder("a b"), "a%20b");
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn parse_response_http_recognizes_status() {
        let r = super::parse_response_method(b"HTTP/1.1 204 No Content\r\n\r\n", "GET");
        assert_eq!(r.map(|x| x.status), Some(204));
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn head_and_304_do_not_require_declared_body() {
        let head =
            super::parse_response_method(b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n", "HEAD");
        let not_modified = super::parse_response_method(
            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 12\r\n\r\n",
            "GET",
        );
        assert!(head.is_some_and(|r| r.body.is_empty()));
        assert!(not_modified.is_some_and(|r| r.body.is_empty()));
    }
    // exigence: BRIEF-SEC-5
    #[test]
    fn forbidden_header_names_refused_and_special_headers_not_doubled() {
        assert!(!super::request_without_injection(
            "GET",
            "/",
            &[("X Bad".into(), "v".into())]
        ));
        assert!(!super::request_without_injection(
            "GET",
            "/",
            &[("X:Bad".into(), "v".into())]
        ));
        let mut headers = vec![
            ("Authorization".into(), "scenario".into()),
            ("Connection".into(), "keep-alive".into()),
        ];
        super::add_automatic_headers(&mut headers, "host", 443, "u", "p", 8);
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .map(|(_, v)| v.as_str()),
            Some("scenario")
        );
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
                .count(),
            1
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn host_ipv6_is_formatted_with_brackets() {
        assert_eq!(super::format_host("2001:db8::1", 443), "[2001:db8::1]:443");
    }
    // exigence: BRIEF-TEST-6
    #[test]
    fn fatal_branch_error_stays_fatal() {
        let error =
            Failure::Fatal(super::super::ScenarioError::MissingVariable { name: "X".into() });
        assert!(matches!(
            super::failure_branch(error, 2, 3),
            Failure::Fatal(_)
        ));
        let waiting = super::failure_branch(Failure::Waiting("failure".into()), 2, 3);
        assert!(
            matches!(waiting, Failure::Waiting(ref reason) if reason.contains("branch 2, repetition 3"))
        );
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn parallel_timeout_not_transmitted_to_branches() {
        let parent = super::super::Step {
            name: "group".into(),
            target: None,
            session: "main".into(),
            action: super::super::Action::Parallel {
                repetitions: 1,
                branches: Vec::new(),
            },
            expected: None,
            capture_sub: None,
            timeout_s: Some(super::super::ValueOrReference::DataValue(3)),
            retain: Default::default(),
        };
        let branch = super::super::Branch {
            target: "target".into(),
            session: "main".into(),
            action: Box::new(super::super::Action::Restconf {
                method: "GET".into(),
                path: "/".into(),
                parameters: Default::default(),
                in_headers: Default::default(),
                body: None,
            }),
            expected: None,
        };
        let prepared = super::prepare_branch_step(&parent, &branch, 1, 1);
        assert!(parent.timeout_s.is_some());
        assert!(prepared.timeout_s.is_none());
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn variables_resolved_in_parameters_and_json_body() {
        let scenario = super::super::Scenario::parse(
            "version: 1\nname: test\nrequirements: [BRIEF-TEST-4]\ntargets: {}\nsteps: [{name: a, wait: {seconds: 1}}]\n",
            std::path::Path::new("."),
        ).expect("valid test scenario");
        let options = super::super::OptionsExecution {
            folder_captures: std::path::PathBuf::from("target/captures"),
            environment: std::collections::BTreeMap::from([("ID".into(), "node 7".into())]),
            folder_binaries: None,
        };
        let engine = super::super::Engine::new(&scenario, &options);
        let step = &scenario.steps[0];
        let mut params = std::collections::BTreeMap::new();
        params.insert("key".into(), "${ID}".into());
        assert_eq!(
            super::resolve_parameters(&params, &engine, step)
                .unwrap_or_else(|_| panic!("resolved parameters")),
            ["key=node%207"]
        );
        let json = super::resolve_json(&serde_json::json!({"${ID}":"${ID}"}), &engine, step)
            .unwrap_or_else(|_| panic!("resolved body"));
        assert_eq!(json, serde_json::json!({"node 7":"node 7"}));
    }
    // exigence: BRIEF-TEST-7
    #[test]
    fn sub_tree_json_ignores_absent_expected_keys() {
        let a = serde_json::json!({"a":1,"b":2});
        let b = serde_json::json!({"a":1});
        assert!(super::json_contains(&a, &b));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn json_arrays_respect_multiplicity_and_inclusion() {
        assert!(!super::json_contains(
            &serde_json::json!([1]),
            &serde_json::json!([1, 1])
        ));
        assert!(super::json_contains(
            &serde_json::json!([]),
            &serde_json::json!([])
        ));
        assert!(super::json_contains(
            &serde_json::json!({"a":1,"b":2}),
            &serde_json::json!({"a":1})
        ));
        assert!(super::json_contains(
            &serde_json::json!([{"a":1,"b":2},{"a":1}]),
            &serde_json::json!([{"a":1},{"a":1,"b":2}])
        ));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn fingerprint_tls_is_compared_exactly() {
        assert!(super::fingerprint_matches("SHA256:AbC", "SHA256:AbC"));
        assert!(!super::fingerprint_matches("SHA256:AbC", "SHA256:aBc"));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn status_http_and_length_controls() {
        assert!(!super::status_valid(None, 404));
        assert!(super::status_valid(None, 204));
        assert!(super::parse_response_method(b"HTTP/2 200 OK\r\n\r\n", "GET").is_none());
        assert!(
            super::parse_response_method(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\na", "GET")
                .is_none()
        );
        assert_eq!(
            super::parse_response_method(
                b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 204 Done\r\n\r\n",
                "GET"
            )
            .map(|r| r.status),
            Some(204)
        );
    }

    // exigence: RFC8040-5.2-MUST-2
    #[test]
    fn head_and_304_verify_status_and_expected_headers() {
        let step = super::super::Step {
            name: "head".into(),
            target: None,
            session: "main".into(),
            action: super::super::Action::Restconf {
                method: "HEAD".into(),
                path: "/".into(),
                parameters: Default::default(),
                in_headers: Default::default(),
                body: None,
            },
            expected: Some(super::super::Expected {
                status: Some(200),
                in_headers_contain: std::collections::BTreeMap::from([(
                    "X-Mode".into(),
                    "ready".into(),
                )]),
                ..Default::default()
            }),
            capture_sub: None,
            timeout_s: None,
            retain: Default::default(),
        };
        let response = |status, headers| super::HttpResponse {
            status,
            headers,
            body: Vec::new(),
        };
        let engine_scenario = super::super::Scenario::parse(
            "version: 1\nname: t\nrequirements: [BRIEF-TEST-4]\ntargets: {}\nsteps: [{name: wait, wait: {seconds: 1}}]\n",
            std::path::Path::new(".")
        ).unwrap_or_else(|e| panic!("valid test scenario: {e}"));
        let options = super::super::OptionsExecution {
            folder_captures: std::path::PathBuf::from("target/captures"),
            environment: Default::default(),
            folder_binaries: None,
        };
        let engine = super::super::Engine::new(&engine_scenario, &options);
        assert!(super::verify(&engine, &step, &response(500, vec![])).is_err());
        assert!(super::verify(&engine, &step, &response(200, vec![])).is_err());
        assert!(
            super::verify(
                &engine,
                &step,
                &response(200, vec![("X-Mode".into(), "ready".into())])
            )
            .is_ok()
        );
        let mut step_304 = step;
        if let Some(expected) = &mut step_304.expected {
            expected.status = Some(304);
        }
        assert!(super::verify(&engine, &step_304, &response(304, vec![])).is_err());
        assert!(
            super::verify(
                &engine,
                &step_304,
                &response(304, vec![("X-Mode".into(), "ready".into())])
            )
            .is_ok()
        );
        let mut step_statuses = step_304;
        if let Some(expected) = &mut step_statuses.expected {
            expected.status = None;
            expected.status_among = vec![200];
        }
        assert!(
            super::verify(
                &engine,
                &step_statuses,
                &response(201, vec![("X-Mode".into(), "ready".into())])
            )
            .is_err()
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn http_request_refuses_crlf_and_duplicate_special_headers() {
        assert!(!super::request_without_injection("GET\r\nBAD", "/", &[]));
        assert!(!super::request_without_injection("GET", "/\nX: y", &[]));
        assert!(!super::request_without_injection(
            "GET",
            "/",
            &[("X".into(), "a\rb".into())]
        ));
        let mut headers = vec![
            ("Host".into(), "a".into()),
            ("host".into(), "b".into()),
            ("Content-Length".into(), "0".into()),
            ("content-length".into(), "0".into()),
        ];
        super::duplicate_special_headers(&mut headers);
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("host"))
                .count(),
            1
        );
        assert_eq!(
            headers
                .iter()
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .count(),
            1
        );
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn http_request_has_bounded_default_timeout() {
        assert_eq!(super::http_default_timeout(), 30);
        assert!(
            tokio::time::Instant::now()
                .checked_add(Duration::from_secs(super::http_default_timeout()))
                .is_some()
        );
    }

    // exigence: BRIEF-PERF-3
    #[tokio::test]
    async fn all_branches_probed_together() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active_set = std::sync::Arc::new(AtomicUsize::new(0));
        let maximum = std::sync::Arc::new(AtomicUsize::new(0));
        let jobs: Vec<super::Work<'_>> = (0..4)
            .map(|_| {
                let active_set = active_set.clone();
                let maximum = maximum.clone();
                Box::pin(async move {
                    let n = active_set.fetch_add(1, Ordering::SeqCst) + 1;
                    maximum.fetch_max(n, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                    active_set.fetch_sub(1, Ordering::SeqCst);
                    Ok(())
                }) as super::Work<'_>
            })
            .collect();
        let results = super::join_all(jobs).await;
        assert!(results.iter().all(Result::is_ok));
        assert_eq!(maximum.load(Ordering::SeqCst), 4);
    }

    // exigence: BRIEF-PERF-3
    #[test]
    fn comparison_big_array_json() {
        let observe = serde_json::Value::Array(vec![serde_json::json!(1); 2_097_151]);
        let expected = serde_json::Value::Array(vec![serde_json::json!(1); 2_097_151]);
        let start = std::time::Instant::now();
        assert!(super::json_contains(&observe, &expected));
        println!(
            "comparison 2 097 151 scalars (~4 MiB JSON per array): {:?}",
            start.elapsed()
        );
    }
}
