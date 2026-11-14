//! Exécution des étapes gNMI du moteur de scénarios.
use crate::scenario::Attendu;
use crate::sim_gnmi::{
    CheminControle, ClientControleGnmi, ConfigSimulateurGnmi, DemandeGet, DemandeSet,
    EncodageControle, FixtureTls, MiseAJourControle, ModeDatastore, ParametresControleGnmi,
    PoigneeSimulateurGnmi, ValeurControle, VerificationTlsControle, nom_code_grpc,
};
use serde_json::Value;

/// Vérifie la forme de la commande et des attentes sans réseau.
pub(super) fn verifier(v: &Value, a: Option<&Attendu>) -> Vec<String> {
    let Some(obj) = v.as_object() else {
        return vec!["gnmi : dictionnaire attendu".into()];
    };
    if obj.len() != 1 {
        return vec!["gnmi : exactement une sous-commande est attendue".into()];
    }
    let (nom, args) = match obj.iter().next() {
        Some(x) => x,
        None => return vec!["gnmi : commande absente".into()],
    };
    if !matches!(nom.as_str(), "get" | "set" | "capabilities") {
        return vec![format!("gnmi : sous-commande inconnue « {nom} »")];
    }
    let mut e = Vec::new();
    let arguments_connus: &[&str] = match nom.as_str() {
        "get" => &["chemins", "encodage"],
        "set" => &["supprimer", "remplacer", "mettre_a_jour"],
        _ => &[],
    };
    if let Some(arguments) = args.as_object() {
        for cle in arguments.keys() {
            if !arguments_connus.contains(&cle.as_str()) {
                e.push(format!("gnmi.{nom} : argument inconnu « {cle} »"));
            }
        }
    } else {
        e.push(format!("gnmi.{nom} : dictionnaire d'arguments attendu"));
    }
    match nom.as_str() {
        "get" => {
            let paths = args.get("chemins").and_then(Value::as_array);
            if !paths.is_some_and(|p| !p.is_empty()) {
                e.push("gnmi.get : chemins doit être une liste non vide".into());
            }
            if let Some(ps) = paths {
                for p in ps {
                    if p.as_str()
                        .is_none_or(|s| CheminControle::analyser(s).is_err())
                    {
                        e.push("gnmi.get : chemin mal formé".into());
                    }
                }
            }
            if let Some(x) = args.get("encodage").and_then(Value::as_str)
                && !matches!(x, "json_ietf" | "json" | "proto")
            {
                e.push(format!("encodage inconnu « {x} »"));
            }
        }
        "set" => {
            for field in ["supprimer", "remplacer", "mettre_a_jour"] {
                if let Some(xs) = args.get(field).and_then(Value::as_array) {
                    for x in xs {
                        let p = if x.is_string() {
                            x.as_str()
                        } else {
                            x.get("chemin").and_then(Value::as_str)
                        };
                        if p.is_none_or(|s| CheminControle::analyser(s).is_err()) {
                            e.push(format!("gnmi.set.{field} : chemin mal formé"));
                        }
                        if field == "supprimer" && !x.is_string() {
                            e.push("gnmi.set.supprimer : une chaîne est attendue".into());
                        }
                        if field != "supprimer" && x.get("valeur").is_none() {
                            e.push(format!("gnmi.set.{field} : valeur absente"));
                        }
                    }
                } else if args.get(field).is_some() {
                    e.push(format!("gnmi.set.{field} doit être une liste"));
                }
            }
            if !["supprimer", "remplacer", "mettre_a_jour"]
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
        if a.valeurs.is_some() && nom != "get" {
            e.push("valeurs ne s'applique qu'à get".into());
        }
        if (a.version_gnmi.is_some() || !a.encodages_contiennent.is_empty())
            && nom != "capabilities"
        {
            e.push("version/encodages ne s'appliquent qu'à capabilities".into());
        }
        if a.code_grpc.is_some() && a.ok {
            e.push("ok et code_grpc sont incompatibles".into());
        }
        if a.ok_explicite && !a.ok && a.code_grpc.is_none() {
            e.push("ok: false exige un code_grpc attendu".into());
        }
    }
    e
}

/// Construit une configuration du serveur avec les données du scénario.
pub(super) fn config(
    nom: &str,
    data: &std::collections::BTreeMap<String, Value>,
    mode: &str,
    tls: &FixtureTls,
) -> Result<ConfigSimulateurGnmi, String> {
    let mut c = ConfigSimulateurGnmi::nouvelle(nom, tls.identite_serveur());
    c.donnees_initiales = data.clone();
    c.mode_datastore = match mode {
        "standard" => ModeDatastore::Standard,
        "etat-reflete" => ModeDatastore::EtatReflete,
        "lecture-seule" => ModeDatastore::LectureSeule,
        _ => return Err("mode datastore invalide".into()),
    };
    Ok(c)
}

/// Joue une commande gNMI puis compare les résultats demandés.
pub(super) async fn executer(
    v: &Value,
    a: Option<&Attendu>,
    sim: &PoigneeSimulateurGnmi,
) -> Result<(), String> {
    let p = ParametresControleGnmi::nouveau(
        sim.adresse(),
        "localhost",
        VerificationTlsControle::Empreinte(sim.empreinte_certificat()),
    );
    let c = ClientControleGnmi::connecter(p)
        .await
        .map_err(|e| e.to_string())?;
    let (nom, args) = v
        .as_object()
        .and_then(|o| o.iter().next())
        .ok_or_else(|| "commande gNMI absente".to_string())?;
    let res: Result<Vec<Value>, crate::sim_gnmi::ErreurTestkit> = match nom.as_str() {
        "capabilities" => {
            let x = c.capacites().await.map_err(|e| e.to_string())?;
            if let Some(a) = a {
                if a.version_gnmi
                    .as_deref()
                    .is_some_and(|v| v != x.version_gnmi)
                {
                    return Err(format!("version gNMI différente : {}", x.version_gnmi));
                }
                for enc in &a.encodages_contiennent {
                    let annonce = |v: &EncodageControle| match v {
                        EncodageControle::Json => "JSON",
                        EncodageControle::Octets => "BYTES",
                        EncodageControle::Proto => "PROTO",
                        EncodageControle::Ascii => "ASCII",
                        EncodageControle::JsonIetf => "JSON_IETF",
                    };
                    if !x.encodages.iter().any(|v| annonce(v) == enc) {
                        return Err(format!("encodage absent : {enc}"));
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
                    let chemin = x
                        .as_str()
                        .ok_or_else(|| "chemin gNMI doit être une chaîne".to_string())?;
                    CheminControle::analyser(chemin).map_err(|e| e.to_string())
                })
                .collect::<Result<Vec<_>, _>>()?;
            let enc = match args
                .get("encodage")
                .and_then(Value::as_str)
                .unwrap_or("json_ietf")
            {
                "json" => EncodageControle::Json,
                "proto" => EncodageControle::Proto,
                _ => EncodageControle::JsonIetf,
            };
            match c
                .lire(&DemandeGet {
                    chemins: paths,
                    encodage: enc,
                    ..Default::default()
                })
                .await
            {
                Ok(r) => r
                    .notifications
                    .into_iter()
                    .flat_map(|n| n.mises_a_jour.into_iter().map(|m| m.valeur.vers_json()))
                    .collect::<Result<Vec<_>, _>>(),
                Err(e) => Err(e),
            }
        }
        "set" => {
            let mut d = DemandeSet::default();
            if let Some(xs) = args.get("supprimer").and_then(Value::as_array) {
                for x in xs {
                    let chemin = x.as_str().ok_or_else(|| {
                        "chemin de suppression gNMI doit être une chaîne".to_string()
                    })?;
                    d.suppressions
                        .push(CheminControle::analyser(chemin).map_err(|e| e.to_string())?);
                }
            }
            for (field, out) in [
                ("remplacer", &mut d.remplacements),
                ("mettre_a_jour", &mut d.mises_a_jour),
            ] {
                if let Some(xs) = args.get(field).and_then(Value::as_array) {
                    for x in xs {
                        let chemin = x
                            .get("chemin")
                            .and_then(Value::as_str)
                            .ok_or_else(|| "chemin Set doit être une chaîne".to_string())?;
                        let path = CheminControle::analyser(chemin).map_err(|e| e.to_string())?;
                        let value = x
                            .get("valeur")
                            .cloned()
                            .ok_or_else(|| "valeur Set absente".to_string())?;
                        out.push(MiseAJourControle {
                            chemin: path,
                            valeur: ValeurControle::json_ietf(&value),
                        });
                    }
                }
            }
            c.ecrire(&d).await.map(|_| vec![])
        }
        _ => return Err(format!("sous-commande inconnue : {nom}")),
    };
    match res {
        Ok(values) => {
            if let Some(a) = a {
                if let Some(code) = &a.code_grpc {
                    return Err(format!("code gRPC attendu {code}, reçu OK"));
                }
                if let Some(exp) = &a.valeurs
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
        Err(crate::sim_gnmi::ErreurTestkit::Statut { code, message, .. }) => {
            let got = nom_code_grpc(code);
            if let Some(a) = a {
                let contexte = commande_chemins(v);
                let diagnostic = if contexte.is_empty() {
                    message.clone()
                } else {
                    format!("{message}; chemin {contexte}")
                };
                if a.code_grpc.as_deref() == Some(got)
                    && a.message_grpc_contient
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

fn commande_chemins(v: &Value) -> String {
    let Some((nom, args)) = v.as_object().and_then(|o| o.iter().next()) else {
        return String::new();
    };
    let mut chemins = Vec::new();
    if nom == "get" {
        if let Some(xs) = args.get("chemins").and_then(Value::as_array) {
            chemins.extend(xs.iter().filter_map(Value::as_str).map(str::to_owned));
        }
    } else if nom == "set" {
        for champ in ["supprimer", "remplacer", "mettre_a_jour"] {
            if let Some(xs) = args.get(champ).and_then(Value::as_array) {
                chemins.extend(
                    xs.iter()
                        .filter_map(|x| {
                            x.as_str()
                                .or_else(|| x.get("chemin").and_then(Value::as_str))
                        })
                        .map(str::to_owned),
                );
            }
        }
    }
    chemins.join(", ")
}

#[cfg(test)]
mod tests {
    use super::*; // exigence: gNMI-spec-3.3-MUST-1
    #[test]
    fn chemin_mal_forme_refuse() {
        let x = serde_json::json!({"get":{"chemins":["/a//b"]}});
        assert!(!verifier(&x, None).is_empty());
    }
}
