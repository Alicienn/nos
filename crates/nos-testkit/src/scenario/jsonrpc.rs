use serde_json::{Value, json};

use super::restconf::{self, ReponseHttp};
use super::{Action, Echec, Etape, Moteur, attente, execution};

pub(super) async fn executer(moteur: &mut Moteur<'_>, etape: &Etape) -> Result<(), Echec> {
    let Action::Jsonrpc {
        methode,
        parametres,
    } = &etape.action
    else {
        return Err(execution(etape, "action JSON-RPC incohérente"));
    };
    let id = moteur
        .variables
        .get("NOS_JSONRPC_ID")
        .cloned()
        .unwrap_or_else(|| "1".into());
    let corps = serde_json::to_vec(&json!({"jsonrpc":"2.0", "id":id, "method":methode, "params":resoudre_json(parametres, moteur, etape)?})).map_err(|e| execution(etape, format!("requête JSON-RPC invalide : {e}")))?;
    let uri = moteur.resoudre("/jsonrpc", etape)?;
    let mut entetes = vec![
        ("Content-Type".into(), "application/json".into()),
        ("Accept".into(), "application/json".into()),
    ];
    let cle = (
        etape.cible.clone().unwrap_or_default(),
        etape.session.clone(),
    );
    if let Some(cookie) = moteur.cookies_http.get(&cle) {
        entetes.push(("Cookie".into(), cookie.clone()));
    }
    let rep = restconf::requete(moteur, etape, &uri, "POST", entetes, &corps).await?;
    let valeur = verifier_jsonrpc(moteur, etape, rep, &id).await?;
    for (nom, chemin) in &etape.retenir {
        let cle = chemin.strip_prefix("resultat.").unwrap_or(chemin);
        let valeur = valeur
            .get("result")
            .and_then(|v| cle.split('.').try_fold(v, |v, p| v.get(p)))
            .ok_or_else(|| attente(format!("sélecteur JSON-RPC « {chemin} » absent")))?;
        let texte = valeur
            .as_str()
            .map(str::to_string)
            .unwrap_or_else(|| valeur.to_string());
        moteur.variables.insert(nom.clone(), texte);
    }
    Ok(())
}

fn resoudre_json(v: &Value, moteur: &Moteur<'_>, etape: &Etape) -> Result<Value, Echec> {
    match v {
        Value::String(s) => Ok(Value::String(moteur.resoudre(s, etape)?)),
        Value::Array(a) => a
            .iter()
            .map(|v| resoudre_json(v, moteur, etape))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(o) => o
            .iter()
            .map(|(k, v)| Ok((k.clone(), resoudre_json(v, moteur, etape)?)))
            .collect::<Result<serde_json::Map<_, _>, Echec>>()
            .map(Value::Object),
        _ => Ok(v.clone()),
    }
}

async fn verifier_jsonrpc(
    moteur: &mut Moteur<'_>,
    etape: &Etape,
    rep: ReponseHttp,
    id: &str,
) -> Result<Value, Echec> {
    let body =
        std::str::from_utf8(&rep.corps).map_err(|_| attente("réponse JSON-RPC non UTF-8"))?;
    let valeur: Value = serde_json::from_str(body)
        .map_err(|e| attente(format!("réponse JSON-RPC invalide : {e}")))?;
    if valeur.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(attente("réponse JSON-RPC sans jsonrpc 2.0"));
    }
    if valeur.get("id").is_none_or(|x| x != id) {
        return Err(attente(
            "identifiant de réponse JSON-RPC différent de la requête",
        ));
    }
    let set_cookie = rep
        .entetes
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone());
    let cookie_secure = set_cookie.as_deref().is_some_and(|s| {
        s.to_ascii_lowercase().contains("secure") && s.to_ascii_lowercase().contains("httponly")
    });
    if let Some(cookie) = set_cookie.as_deref()
        && let Some(pair) = cookie.split(';').next()
        && pair.to_ascii_lowercase().starts_with("sessionid=")
    {
        moteur.cookies_http.insert(
            (
                etape.cible.clone().unwrap_or_default(),
                etape.session.clone(),
            ),
            pair.to_string(),
        );
    }
    if let Some(a) = &etape.attendu {
        if let Some(err) = &a.erreur_type
            && valeur.pointer("/error/type").and_then(Value::as_str) != Some(err)
        {
            return Err(attente(format!("erreur JSON-RPC type {err} attendue")));
        }
        if let Some(exp) = &a.resultat_contient
            && !contient(valeur.get("result").unwrap_or(&Value::Null), exp)
        {
            return Err(attente("resultat JSON-RPC différent de l'attendu"));
        }
        if a.cookie_pose && set_cookie.is_none() {
            return Err(attente("cookie de session absent"));
        }
        if a.cookie_securise && !cookie_secure {
            return Err(attente("cookie non protégé par Secure et HttpOnly"));
        }
    }
    Ok(valeur)
}

fn contient(observe: &Value, attendu: &Value) -> bool {
    match (observe, attendu) {
        (Value::Object(a), Value::Object(b)) => b
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|x| contient(x, v))),
        (Value::Array(a), Value::Array(b)) => b.iter().all(|v| a.iter().any(|x| contient(x, v))),
        _ => observe == attendu,
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sous_arbre_json() {
        assert!(super::contient(
            &serde_json::json!({"a":1,"b":2}),
            &serde_json::json!({"b":2})
        ));
    }
    #[test]
    fn valeur_json_differente() {
        assert!(!super::contient(
            &serde_json::json!({"a":1}),
            &serde_json::json!({"a":2})
        ));
    }
}
