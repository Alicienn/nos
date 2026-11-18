//! Execution of the gNMI steps of the scenario engine.
use crate::scenario::Expected;
use crate::sim_gnmi::{
    ConfigGnmiSimulator, ControlEncoding, ControlPath, ControlValue, FixtureTls, GetRequest,
    GnmiControlClient, GnmiControlParameters, GnmiSimulatorHandle, ModeDatastore, SetRequest,
    TlsControlVerification, UpdateControl, grpc_code_name,
};
use serde_json::Value;

/// Checks the form of the command and the expectations without network.
pub(super) fn verify(v: &Value, a: Option<&Expected>) -> Vec<String> {
    let Some(obj) = v.as_object() else {
        return vec!["gnmi: dictionary expected".into()];
    };
    if obj.len() != 1 {
        return vec!["gnmi: exactly one subcommand is expected".into()];
    }
    let (name, args) = match obj.iter().next() {
        Some(x) => x,
        None => return vec!["gnmi: command missing".into()],
    };
    if !matches!(name.as_str(), "get" | "set" | "capabilities") {
        return vec![format!("gnmi : sous-commande inconnue « {name} »")];
    }
    let mut e = Vec::new();
    let arguments_known: &[&str] = match name.as_str() {
        "get" => &["paths", "encoding"],
        "set" => &["delete", "replace", "update"],
        _ => &[],
    };
    if let Some(arguments) = args.as_object() {
        for key in arguments.keys() {
            if !arguments_known.contains(&key.as_str()) {
                e.push(format!("gnmi.{name} : argument inconnu « {key} »"));
            }
        }
    } else {
        e.push(format!("gnmi.{name}: argument dictionary expected"));
    }
    match name.as_str() {
        "get" => {
            let paths = args.get("paths").and_then(Value::as_array);
            if !paths.is_some_and(|p| !p.is_empty()) {
                e.push("gnmi.get: paths must be a non-empty list".into());
            }
            if let Some(ps) = paths {
                for p in ps {
                    if p.as_str().is_none_or(|s| ControlPath::parse(s).is_err()) {
                        e.push("gnmi.get: malformed path".into());
                    }
                }
            }
            if let Some(x) = args.get("encoding").and_then(Value::as_str)
                && !matches!(x, "json_ietf" | "json" | "proto")
            {
                e.push(format!("encodage inconnu « {x} »"));
            }
        }
        "set" => {
            for field in ["delete", "replace", "update"] {
                if let Some(xs) = args.get(field).and_then(Value::as_array) {
                    for x in xs {
                        let p = if x.is_string() {
                            x.as_str()
                        } else {
                            x.get("path").and_then(Value::as_str)
                        };
                        if p.is_none_or(|s| ControlPath::parse(s).is_err()) {
                            e.push(format!("gnmi.set.{field}: malformed path"));
                        }
                        if field == "delete" && !x.is_string() {
                            e.push("gnmi.set.delete: a string is expected".into());
                        }
                        if field != "delete" && x.get("value").is_none() {
                            e.push(format!("gnmi.set.{field}: value missing"));
                        }
                    }
                } else if args.get(field).is_some() {
                    e.push(format!("gnmi.set.{field} must be a list"));
                }
            }
            if !["delete", "replace", "update"].iter().any(|field| {
                args.get(field)
                    .and_then(Value::as_array)
                    .is_some_and(|xs| !xs.is_empty())
            }) {
                e.push("gnmi.set: at least one operation is required".into());
            }
        }
        _ => {
            if !args.as_object().is_some_and(|x| x.is_empty()) {
                e.push("gnmi.capabilities: no parameter accepted".into());
            }
        }
    }
    if let Some(a) = a {
        if a.values.is_some() && name != "get" {
            e.push("values only apply to get".into());
        }
        if (a.gnmi_version.is_some() || !a.encodings_contain.is_empty()) && name != "capabilities" {
            e.push("version/encodings only apply to capabilities".into());
        }
        if a.grpc_code.is_some() && a.ok {
            e.push("ok and grpc_code are incompatible".into());
        }
        if a.ok_explicit && !a.ok && a.grpc_code.is_none() {
            e.push("ok: false requires an expected grpc_code".into());
        }
    }
    e
}

/// Builds a server configuration with the scenario's data.
pub(super) fn config(
    name: &str,
    data: &std::collections::BTreeMap<String, Value>,
    mode: &str,
    tls: &FixtureTls,
) -> Result<ConfigGnmiSimulator, String> {
    let mut c = ConfigGnmiSimulator::new_value(name, tls.identity_server());
    c.data_initial = data.clone();
    c.mode_datastore = match mode {
        "standard" => ModeDatastore::Standard,
        "etat-reflete" => ModeDatastore::ReflectedState,
        "lecture-seule" => ModeDatastore::ReadOnly,
        _ => return Err("mode datastore invalide".into()),
    };
    Ok(c)
}

/// Runs a gNMI command then compares the requested results.
pub(super) async fn execute(
    v: &Value,
    a: Option<&Expected>,
    sim: &GnmiSimulatorHandle,
) -> Result<(), String> {
    let p = GnmiControlParameters::new(
        sim.address(),
        "localhost",
        TlsControlVerification::Fingerprint(sim.fingerprint_certificate()),
    );
    let c = GnmiControlClient::connect(p)
        .await
        .map_err(|e| e.to_string())?;
    let (name, args) = v
        .as_object()
        .and_then(|o| o.iter().next())
        .ok_or_else(|| "gNMI command missing".to_string())?;
    let res: Result<Vec<Value>, crate::sim_gnmi::TestkitError> = match name.as_str() {
        "capabilities" => {
            let x = c.capabilities().await.map_err(|e| e.to_string())?;
            if let Some(a) = a {
                if a.gnmi_version
                    .as_deref()
                    .is_some_and(|v| v != x.gnmi_version)
                {
                    return Err(format!("different gNMI version: {}", x.gnmi_version));
                }
                for enc_short in &a.encodings_contain {
                    let announcement = |v: &ControlEncoding| match v {
                        ControlEncoding::Json => "JSON",
                        ControlEncoding::Bytes => "BYTES",
                        ControlEncoding::Proto => "PROTO",
                        ControlEncoding::Ascii => "ASCII",
                        ControlEncoding::JsonIetf => "JSON_IETF",
                    };
                    if !x.encodings.iter().any(|v| announcement(v) == enc_short) {
                        return Err(format!("encoding missing: {enc_short}"));
                    }
                }
            }
            Ok(vec![])
        }
        "get" => {
            let xs = args
                .get("paths")
                .and_then(Value::as_array)
                .ok_or_else(|| "chemins absents".to_string())?;
            let paths = xs
                .iter()
                .map(|x| {
                    let path = x
                        .as_str()
                        .ok_or_else(|| "gNMI path must be a string".to_string())?;
                    ControlPath::parse(path).map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            let enc_short = match args
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("json_ietf")
            {
                "json" => ControlEncoding::Json,
                "proto" => ControlEncoding::Proto,
                _ => ControlEncoding::JsonIetf,
            };
            match c
                .read(&GetRequest {
                    paths,
                    encoding: enc_short,
                    ..Default::default()
                })
                .await
            {
                Ok(r) => r
                    .notifications
                    .into_iter()
                    .flat_map(|n| n.updates.into_iter().map(|m| m.value.to_json()))
                    .collect::<Result<Vec<_>, _>>(),
                Err(e) => Err(e),
            }
        }
        "set" => {
            let mut d = SetRequest::default();
            if let Some(xs) = args.get("delete").and_then(Value::as_array) {
                for x in xs {
                    let path = x
                        .as_str()
                        .ok_or_else(|| "gNMI delete path must be a string".to_string())?;
                    d.deletions
                        .push(ControlPath::parse(path).map_err(|e| e.to_string())?);
                }
            }
            for (field, out) in [("replace", &mut d.replacements), ("update", &mut d.updates)] {
                if let Some(xs) = args.get(field).and_then(Value::as_array) {
                    for x in xs {
                        let path = x
                            .get("path")
                            .and_then(Value::as_str)
                            .ok_or_else(|| "Set path must be a string".to_string())?;
                        let path = ControlPath::parse(path).map_err(|e| e.to_string())?;
                        let value = x
                            .get("value")
                            .cloned()
                            .ok_or_else(|| "valeur Set absente".to_string())?;
                        out.push(UpdateControl {
                            path,
                            value: ControlValue::json_ietf(&value),
                        });
                    }
                }
            }
            c.write(&d).await.map(|_| vec![])
        }
        _ => return Err(format!("sous-commande inconnue : {name}")),
    };
    match res {
        Ok(values) => {
            if let Some(a) = a {
                if let Some(code) = &a.grpc_code {
                    return Err(format!("gRPC code expected {code}, received OK"));
                }
                if let Some(exp) = &a.values
                    && exp != &values
                {
                    let index = exp
                        .iter()
                        .zip(&values)
                        .position(|(x, y)| x != y)
                        .unwrap_or_else(|| exp.len().min(values.len()));
                    return Err(format!("different gNMI values at index {}", index + 1));
                }
            }
            Ok(())
        }
        Err(crate::sim_gnmi::TestkitError::Status { code, message, .. }) => {
            let got = grpc_code_name(code);
            if let Some(a) = a {
                let context = command_paths(v);
                let diagnostic = if context.is_empty() {
                    message.clone()
                } else {
                    format!("{message}; chemin {context}")
                };
                if a.grpc_code.as_deref() == Some(got)
                    && a.grpc_contains_message
                        .iter()
                        .all(|x| diagnostic.contains(x))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "code gRPC attendu {}, obtenu {got}: {diagnostic}",
                        a.grpc_code.as_deref().unwrap_or("aucun")
                    ))
                }
            } else {
                Err(format!("erreur gRPC {got}: {message}"))
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

fn command_paths(v: &Value) -> String {
    let Some((name, args)) = v.as_object().and_then(|o| o.iter().next()) else {
        return String::new();
    };
    let mut paths = Vec::new();
    if name == "get" {
        if let Some(xs) = args.get("paths").and_then(Value::as_array) {
            paths.extend(xs.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    } else if name == "set" {
        for field in ["delete", "replace", "update"] {
            if let Some(xs) = args.get(field).and_then(Value::as_array) {
                paths.extend(
                    xs.iter()
                        .filter_map(|x| {
                            x.as_str().or_else(|| x.get("path").and_then(Value::as_str))
                        })
                        .map(str::to_owned),
                );
            }
        }
    }
    paths.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*; // exigence: gNMI-spec-3.3-MUST-1
    #[test]
    fn malformed_path_rejected() {
        let x = serde_json::json!({"get":{"paths":["/a//b"]}});
        assert!(!verify(&x, None).is_empty());
    }
}
