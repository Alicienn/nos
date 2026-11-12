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
        moteur.variables.insert(nom.clone(), moteur.masquer(&texte));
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
    if !statut_reussi(rep.statut) {
        return Err(attente(format!(
            "statut HTTP JSON-RPC non réussi : {}",
            rep.statut
        )));
    }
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
    let set_cookies: Vec<String> = rep
        .entetes
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
        .map(|(_, v)| v.clone())
        .collect();
    let cookie_secure = set_cookies.iter().any(|s| {
        s.to_ascii_lowercase().contains("secure") && s.to_ascii_lowercase().contains("httponly")
    });
    let cookie_values: Vec<String> = set_cookies
        .iter()
        .filter_map(|cookie| cookie.split(';').next().map(str::to_string))
        .collect();
    for pair in &cookie_values {
        if pair.to_ascii_lowercase().starts_with("sessionid=") {
            moteur.cookies_http.insert(
                (
                    etape.cible.clone().unwrap_or_default(),
                    etape.session.clone(),
                ),
                pair.clone(),
            );
        }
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
        if a.cookie_pose && set_cookies.is_empty() {
            return Err(attente("cookie de session absent"));
        }
        if a.cookie_securise && !cookie_secure {
            return Err(attente("cookie non protégé par Secure et HttpOnly"));
        }
    }
    if erreur_non_attendue(
        &valeur,
        etape
            .attendu
            .as_ref()
            .and_then(|a| a.erreur_type.as_ref())
            .is_some(),
    ) {
        return Err(attente("réponse JSON-RPC contient une erreur non attendue"));
    }
    Ok(valeur)
}

fn statut_reussi(statut: u16) -> bool {
    (200..300).contains(&statut)
}

fn erreur_non_attendue(valeur: &Value, erreur_attendue: bool) -> bool {
    valeur.get("error").is_some() && !erreur_attendue
}

fn contient(observe: &Value, attendu: &Value) -> bool {
    match (observe, attendu) {
        (Value::Object(a), Value::Object(b)) => b
            .iter()
            .all(|(k, v)| a.get(k).is_some_and(|x| contient(x, v))),
        (Value::Array(a), Value::Array(b)) => apparier(a, b),
        _ => observe == attendu,
    }
}

fn apparier(observe: &[Value], attendu: &[Value]) -> bool {
    if observe
        .iter()
        .chain(attendu)
        .all(|v| !v.is_array() && !v.is_object())
    {
        let mut compte = std::collections::HashMap::<String, usize>::new();
        for valeur in observe {
            *compte.entry(valeur.to_string()).or_default() += 1;
        }
        return attendu.iter().all(|valeur| {
            let Some(n) = compte.get_mut(&valeur.to_string()) else {
                return false;
            };
            if *n == 0 {
                false
            } else {
                *n -= 1;
                true
            }
        });
    }
    let mut index = std::collections::HashMap::<String, Vec<usize>>::new();
    for (i, valeur) in observe.iter().enumerate() {
        index.entry(valeur.to_string()).or_default().push(i);
    }
    let mut observe_utilise = vec![false; observe.len()];
    let mut attente_restante = Vec::new();
    for valeur in attendu {
        if let Some(i) = index.get_mut(&valeur.to_string()).and_then(Vec::pop) {
            observe_utilise[i] = true;
        } else {
            attente_restante.push(valeur);
        }
    }
    if attente_restante.is_empty() {
        return true;
    }
    let observe_restant: Vec<_> = observe
        .iter()
        .enumerate()
        .filter_map(|(i, v)| (!observe_utilise[i]).then_some(v))
        .collect();
    apparier_avec(&observe_restant, &attente_restante, |o, a| contient(o, a))
}

fn apparier_avec<T>(observe: &[T], attendu: &[T], correspond: impl Fn(&T, &T) -> bool) -> bool {
    let mut associe_observe: Vec<Option<usize>> = vec![None; observe.len()];
    let mut associe_attendu: Vec<Option<usize>> = vec![None; attendu.len()];
    for depart in 0..attendu.len() {
        let mut attente = std::collections::VecDeque::from([depart]);
        let mut visites_attendu = vec![false; attendu.len()];
        visites_attendu[depart] = true;
        let mut parent_observe = vec![None; observe.len()];
        let mut libre = None;
        'recherche: while let Some(i) = attente.pop_front() {
            for (j, item) in observe.iter().enumerate() {
                if parent_observe[j].is_none() && correspond(item, &attendu[i]) {
                    parent_observe[j] = Some(i);
                    if let Some(ancien) = associe_observe[j] {
                        if !visites_attendu[ancien] {
                            visites_attendu[ancien] = true;
                            attente.push_back(ancien);
                        }
                    } else {
                        libre = Some(j);
                        break 'recherche;
                    }
                }
            }
        }
        let Some(mut j) = libre else {
            return false;
        };
        loop {
            let Some(i) = parent_observe[j] else {
                return false;
            };
            let ancien = associe_attendu[i];
            associe_attendu[i] = Some(j);
            associe_observe[j] = Some(i);
            if let Some(ancien) = ancien {
                j = ancien;
            } else {
                break;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn sous_arbre_json() {
        assert!(super::contient(
            &serde_json::json!({"a":1,"b":2}),
            &serde_json::json!({"b":2})
        ));
    }
    // exigence: NSO-NB-JSONRPC-03
    #[test]
    fn valeur_json_differente() {
        assert!(!super::contient(
            &serde_json::json!({"a":1}),
            &serde_json::json!({"a":2})
        ));
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn tableaux_respectent_les_multiplicites_et_vides() {
        assert!(!super::contient(
            &serde_json::json!([1]),
            &serde_json::json!([1, 1])
        ));
        assert!(super::contient(
            &serde_json::json!([]),
            &serde_json::json!([])
        ));
        assert!(super::contient(
            &serde_json::json!([{"a":1,"b":2},{"a":1}]),
            &serde_json::json!([{"a":1},{"a":1,"b":2}])
        ));
    }

    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn erreur_jsonrpc_et_statut_non_reussi_ne_passent_pas_par_defaut() {
        assert!(super::erreur_non_attendue(
            &serde_json::json!({"error":{"code":-32601}}),
            false
        ));
        assert!(!super::erreur_non_attendue(
            &serde_json::json!({"error":{"code":-32601}}),
            true
        ));
        assert!(!super::statut_reussi(404));
        assert!(super::statut_reussi(200));
    }
}
