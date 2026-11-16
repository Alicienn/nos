//! Exécution des étapes gNMI du moteur de scénarios.
use crate::scenario::Expected;
use crate::sim_gnmi::{
    ControlPath, GnmiControlClient, ConfigGnmiSimulator, GetRequest, SetRequest,
    ControlEncoding, FixtureTls, UpdateControl, ModeDatastore, GnmiControlParameters,
    GnmiSimulatorHandle, ControlValue, TlsControlVerification, grpc_code_name,
};
use serde_json::Value;

/// Vérifie la forme de la commande et des attentes sans réseau.
pub(super) fn verify(v: &Value, a: Option<&Expected>) -> Vec<String> {
    let Some(obj) = v.as_object() else {
        return vec!["gnmi : dictionnaire attendu".into()];
    };
    if obj.len() != 1 {
        return vec!["gnmi : exactement une sous-commande est attendue".into()];
    }
    let (name, args) = match obj.iter().next() {
        Some(x) => x,
        None => return vec!["gnmi : commande absente".into()],
    };
    if !matches!(name.as_str(), "get" | "set" | "capabilities") {
        return vec![format!("gnmi : sous-commande inconnue « {name} »")];
    }
    let mut e = Vec::new();
    let arguments_known: &[&str] = match name.as_str() {
        "get" => &["chemins", "encoding"],
        "set" => &["delete", "remplacer", "mettre_a_jour"],
        _ => &[],
    };
    if let Some(arguments) = args.as_object() {
        for key in arguments.keys() {
            if !arguments_known.contains(&key.as_str()) {
                e.push(format!("gnmi.{name} : argument inconnu « {key} »"));
            }
        }
    } else {
        e.push(format!("gnmi.{name} : dictionnaire d'arguments attendu"));
    }
    match name.as_str() {
        "get" => {
            let paths = args.get("chemins").and_then(Value::as_array);
            if !paths.is_some_and(|p| !p.is_empty()) {
                e.push("gnmi.get : chemins doit être une liste non vide".into());
            }
            if let Some(ps) = paths {
                for p in ps {
                    if p.as_str()
                        .is_none_or(|s| ControlPath::parse(s).is_err())
                    {
                        e.push("gnmi.get : chemin mal formé".into());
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
            for field in ["delete", "remplacer", "mettre_a_jour"] {
                if let Some(xs) = args.get(field).and_then(Value::as_array) {
                    for x in xs {
                        let p = if x.is_string() {
                            x.as_str()
                        } else {
                            x.get("path").and_then(Value::as_str)
                        };
                        if p.is_none_or(|s| ControlPath::parse(s).is_err()) {
                            e.push(format!("gnmi.set.{field} : chemin mal formé"));
                        }
                        if field == "delete" && !x.is_string() {
                            e.push("gnmi.set.delete : une chaîne est attendue".into());
                        }
                        if field != "delete" && x.get("value").is_none() {
                            e.push(format!("gnmi.set.{field} : valeur absente"));
                        }
                    }
                } else if args.get(field).is_some() {
                    e.push(format!("gnmi.set.{field} doit être une liste"));
                }
            }
            if !["delete", "remplacer", "mettre_a_jour"]
                .iter()
                .any(|field| {
                    args.get(field)
                        .and_then(Value::as_array)
                        .is_some_and(|xs| !xs.is_empty())
                })
            {
                e.push("gnmi.set : au moins une opération est requise".into());
            }
        }
        _ => {
            if !args.as_object().is_some_and(|x| x.is_empty()) {
                e.push("gnmi.capabilities : aucun paramètre accepté".into());
            }
        }
    }
    if let Some(a) = a {
        if a.values.is_some() && name != "get" {
            e.push("valeurs ne s'applique qu'à get".into());
        }
        if (a.version_gnmi.is_some() || !a.encodings_contain.is_empty())
            && name != "capabilities"
        {
            e.push("version/encodages ne s'appliquent qu'à capabilities".into());
        }
        if a.code_grpc.is_some() && a.ok {
            e.push("ok et code_grpc sont incompatibles".into());
        }
        if a.ok_explicit && !a.ok && a.code_grpc.is_none() {
            e.push("ok: false exige un code_grpc attendu".into());
        }
    }
    e
}

/// Construit une configuration du serveur avec les données du scénario.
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

/// Joue une commande gNMI puis compare les résultats demandés.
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
        .ok_or_else(|| "commande gNMI absente".to_string())?;
    let res: Result<Vec<Value>, crate::sim_gnmi::TestkitError> = match name.as_str() {
        "capabilities" => {
            let x = c.capabilities().await.map_err(|e| e.to_string())?;
            if let Some(a) = a {
                if a.version_gnmi
                    .as_deref()
                    .is_some_and(|v| v != x.version_gnmi)
                {
                    return Err(format!("version gNMI différente : {}", x.version_gnmi));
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
                        return Err(format!("encodage absent : {enc_short}"));
                    }
                }
            }
            Ok(vec![])
        }
        "get" => {
            let xs = args
                .get("chemins")
                .and_then(Value::as_array)
                .ok_or_else(|| "chemins absents".to_string())?;
            let paths = xs
                .iter()
                .map(|x| {
                    let path = x
                        .as_str()
                        .ok_or_else(|| "chemin gNMI doit être une chaîne".to_string())?;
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
                    paths: paths,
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
                    let path = x.as_str().ok_or_else(|| {
                        "chemin de suppression gNMI doit être une chaîne".to_string()
                    })?;
                    d.deletions
                        .push(ControlPath::parse(path).map_err(|e| e.to_string())?);
                }
            }
            for (field, out) in [
                ("remplacer", &mut d.replacements),
                ("mettre_a_jour", &mut d.updates),
            ] {
                if let Some(xs) = args.get(field).and_then(Value::as_array) {
                    for x in xs {
                        let path = x
                            .get("path")
                            .and_then(Value::as_str)
                            .ok_or_else(|| "chemin Set doit être une chaîne".to_string())?;
                        let path = ControlPath::parse(path).map_err(|e| e.to_string())?;
                        let value = x
                            .get("value")
                            .cloned()
                            .ok_or_else(|| "valeur Set absente".to_string())?;
                        out.push(UpdateControl {
                            path: path,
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
                if let Some(code) = &a.code_grpc {
                    return Err(format!("code gRPC attendu {code}, reçu OK"));
                }
                if let Some(exp) = &a.values
                    && exp != &values
                {
                    let index = exp
                        .iter()
                        .zip(&values)
                        .position(|(x, y)| x != y)
                        .unwrap_or_else(|| exp.len().min(values.len()));
                    return Err(format!("valeurs gNMI différentes à l'index {}", index + 1));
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
                if a.code_grpc.as_deref() == Some(got)
                    && a.grpc_contains_message
                        .iter()
                        .all(|x| diagnostic.contains(x))
                {
                    Ok(())
                } else {
                    Err(format!(
                        "code gRPC attendu {}, obtenu {got}: {diagnostic}",
                        a.code_grpc.as_deref().unwrap_or("aucun")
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
        if let Some(xs) = args.get("chemins").and_then(Value::as_array) {
            paths.extend(xs.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    } else if name == "set" {
        for field in ["delete", "remplacer", "mettre_a_jour"] {
            if let Some(xs) = args.get(field).and_then(Value::as_array) {
                paths.extend(
                    xs.iter()
                        .filter_map(|x| {
                            x.as_str()
                                .or_else(|| x.get("path").and_then(Value::as_str))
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
        let x = serde_json::json!({"get":{"chemins":["/a//b"]}});
        assert!(!verify(&x, None).is_empty());
    }
}
