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
    let rep = verifier_jsonrpc(moteur, etape, rep, &id).await?;
    let valeur = rep.0;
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
        retenir_secret(moteur, nom, texte);
    }
    if let Some(path) = &etape.capturer_sous {
        capturer_corps(moteur, etape, path, &rep.1)?;
    }
    Ok(())
}

fn capturer_corps(
    moteur: &Moteur<'_>,
    etape: &Etape,
    chemin: &str,
    corps: &[u8],
) -> Result<(), Echec> {
    moteur.ecrire_capture(
        etape,
        chemin,
        &moteur.masquer(&String::from_utf8_lossy(corps)),
    )
}

fn retenir_secret(moteur: &mut Moteur<'_>, nom: &str, valeur: String) {
    if valeur.chars().count() >= 4 {
        moteur.secrets.push(valeur.clone());
        moteur.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        moteur.secrets.dedup();
    }
    moteur.variables.insert(nom.to_owned(), valeur);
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
            .map(|(k, v)| Ok((moteur.resoudre(k, etape)?, resoudre_json(v, moteur, etape)?)))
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
) -> Result<(Value, Vec<u8>), Echec> {
    if !statut_correspond(etape.attendu.as_ref(), rep.statut) {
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
    let cookie_pose = set_cookies.iter().any(|s| cookie_sessionid(s).is_some());
    let cookie_secure = set_cookies
        .iter()
        .any(|s| cookie_sessionid(s).is_some_and(|(_, secure, httponly)| secure && httponly));
    for cookie in &set_cookies {
        if let Some((pair, _, _)) = cookie_sessionid(cookie) {
            moteur.cookies_http.insert(
                (
                    etape.cible.clone().unwrap_or_default(),
                    etape.session.clone(),
                ),
                pair,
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
        if a.cookie_pose && !cookie_pose {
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
    Ok((valeur, rep.corps))
}

fn statut_correspond(attendu: Option<&super::Attendu>, statut: u16) -> bool {
    match attendu {
        Some(a) if let Some(s) = a.statut => statut == s,
        Some(a) if !a.statut_parmi.is_empty() => a.statut_parmi.contains(&statut),
        _ => (200..300).contains(&statut),
    }
}

fn cookie_sessionid(cookie: &str) -> Option<(String, bool, bool)> {
    let mut attributs = cookie.split(';');
    let paire = attributs.next()?.trim();
    let (nom, valeur) = paire.split_once('=')?;
    if nom.trim() != "sessionid" {
        return None;
    }
    let mut secure = false;
    let mut httponly = false;
    for attribut in attributs.map(str::trim) {
        secure |= attribut.eq_ignore_ascii_case("secure");
        httponly |= attribut.eq_ignore_ascii_case("httponly");
    }
    Some((format!("sessionid={}", valeur.trim()), secure, httponly))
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
    super::apparier_multiensemble(observe, attendu, contient)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    // exigence: BRIEF-SEC-1
    #[test]
    fn cookie_securise_exige_sessionid_et_attributs_dedies() {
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
    fn statut_jsonrpc_attendu_est_pris_en_compte() {
        let attendu = crate::scenario::Attendu {
            statut: Some(401),
            ..Default::default()
        };
        assert!(super::statut_correspond(Some(&attendu), 401));
        assert!(!super::statut_correspond(Some(&attendu), 403));
    }
    // exigence: BRIEF-TEST-4
    #[test]
    fn corps_jsonrpc_demande_est_ecrit_dans_la_capture() {
        let scenario = super::super::Scenario::analyser(
            "version: 1\nnom: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\netapes: [{nom: a, attendre: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).expect("scénario de test valide");
        let dossier = std::env::temp_dir().join(format!("wp426-{}", std::process::id()));
        let options = super::super::OptionsExecution {
            dossier_captures: dossier.clone(),
            environnement: Default::default(),
            dossier_binaires: None,
        };
        let moteur = super::super::Moteur::nouveau(&scenario, &options);
        let etape = &scenario.etapes[0];
        assert!(super::capturer_corps(&moteur, etape, "jsonrpc.json", br#"{"ok":true}"#).is_ok());
        assert_eq!(
            std::fs::read(dossier.join("jsonrpc.json")).unwrap_or_default(),
            br#"{"ok":true}"#
        );
        let _ = std::fs::remove_dir_all(dossier);
    }

    // exigence: BRIEF-SEC-5
    #[tokio::test]
    async fn execution_jsonrpc_masque_la_valeur_retenue_dans_la_capture() {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dossier = std::env::temp_dir().join(format!("wp426-rpc-{}", std::process::id()));
        std::fs::create_dir_all(&dossier).expect("dossier de test créé");
        let (certificat, cle) = {
            let cle = rcgen::KeyPair::generate().expect("clé de test générée");
            let mut params = rcgen::CertificateParams::new(vec!["127.0.0.1".into()])
                .expect("paramètres de certificat valides");
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "wp426-test");
            let cert = params.self_signed(&cle).expect("certificat de test signé");
            (
                cert,
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cle.serialize_der())),
            )
        };
        let chemin_ca = dossier.join("ca.pem");
        std::fs::write(&chemin_ca, certificat.pem()).expect("certificat de confiance écrit");
        let config = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("versions TLS disponibles")
        .with_no_client_auth()
        .with_single_cert(vec![certificat.der().clone()], cle)
        .expect("configuration TLS du serveur valide");
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("écouteur de test ouvert");
        let port = listener.local_addr().expect("adresse locale lue").port();
        let serveur = tokio::spawn(async move {
            let (flux, _) = listener.accept().await.expect("client accepté");
            let mut tls = acceptor.accept(flux).await.expect("TLS accepté");
            let mut requete = vec![0; 4096];
            let _ = tls.read(&mut requete).await.expect("requête lue");
            let corps = br#"{"jsonrpc":"2.0","id":"1","result":{"token":"secret-token-426"}}"#;
            let reponse = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                corps.len()
            );
            tls.write_all(reponse.as_bytes())
                .await
                .expect("en-têtes écrits");
            tls.write_all(corps).await.expect("corps écrit");
            let _ = tls.shutdown().await;
        });
        let scenario = super::super::Scenario {
            version: 1,
            nom: "capture_secret".into(),
            description: String::new(),
            exigences: vec!["BRIEF-TEST-4".into()],
            banc: false,
            variables: Default::default(),
            cibles: std::collections::BTreeMap::from([(
                "http".into(),
                super::super::Cible::Http(super::super::CibleHttp {
                    hote: "127.0.0.1".into(),
                    port: super::super::ValeurOuReference::Valeur(port),
                    utilisateur: "u".into(),
                    mot_de_passe: "${PASS}".into(),
                    autorite: Some(chemin_ca.to_string_lossy().into_owned()),
                    empreinte: None,
                }),
            )]),
            etapes: Vec::new(),
            dossier: dossier.clone(),
        };
        let etape = super::super::Etape {
            nom: "appel".into(),
            cible: Some("http".into()),
            session: "principale".into(),
            action: super::Action::Jsonrpc {
                methode: "get_token".into(),
                parametres: serde_json::json!({}),
            },
            attendu: None,
            capturer_sous: Some("reponse.json".into()),
            delai_s: Some(super::super::ValeurOuReference::Valeur(3)),
            retenir: std::collections::BTreeMap::from([("TOKEN".into(), "resultat.token".into())]),
        };
        let options = super::super::OptionsExecution {
            dossier_captures: dossier.join("captures"),
            environnement: std::collections::BTreeMap::from([("PASS".into(), "pass".into())]),
            dossier_binaires: None,
        };
        let mut moteur = super::super::Moteur::nouveau(&scenario, &options);
        let resultat = super::executer(&mut moteur, &etape).await;
        match resultat {
            Ok(()) => {}
            Err(super::super::Echec::Attente(raison)) => {
                panic!("étape JSON-RPC en attente: {raison}");
            }
            Err(super::super::Echec::Fatale(super::super::ErreurScenario::Execution {
                raison,
                ..
            })) => panic!("étape JSON-RPC en échec: {raison}"),
            Err(super::super::Echec::Fatale(_)) => panic!("erreur JSON-RPC fatale"),
        }
        serveur.await.expect("serveur terminé");
        assert_eq!(
            moteur.variables.get("TOKEN").map(String::as_str),
            Some("secret-token-426")
        );
        let capture = std::fs::read(dossier.join("captures/reponse.json"))
            .expect("capture produite par l'étape");
        let capture = String::from_utf8(capture).expect("capture JSON UTF-8");
        assert!(capture.contains("***"));
        assert!(!capture.contains("secret-token-426"));
        let _ = std::fs::remove_dir_all(dossier);
    }
    // exigence: BRIEF-SEC-5
    #[test]
    fn valeur_retenue_est_utilisable_en_clair_et_masquee_a_l_affichage() {
        let scenario = super::super::Scenario::analyser(
            "version: 1\nnom: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\netapes: [{nom: a, attendre: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).expect("scénario de test valide");
        let options = super::super::OptionsExecution {
            dossier_captures: std::path::PathBuf::from("target/captures"),
            environnement: Default::default(),
            dossier_binaires: None,
        };
        let mut moteur = super::super::Moteur::nouveau(&scenario, &options);
        moteur.secrets.push("secret".into());
        super::retenir_secret(&mut moteur, "T", "avant-secret-apres".into());
        assert_eq!(
            moteur.variables.get("T").map(String::as_str),
            Some("avant-secret-apres")
        );
        assert_eq!(moteur.masquer("T=avant-secret-apres"), "T=***");
    }

    // exigence: BRIEF-SEC-5
    #[test]
    fn valeur_retenue_courte_ne_deforme_pas_le_masquage() {
        let scenario = super::super::Scenario::analyser(
            "version: 1\nnom: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\netapes: [{nom: a, attendre: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).unwrap_or_else(|e| panic!("scénario de test valide: {e}"));
        let options = super::super::OptionsExecution {
            dossier_captures: std::path::PathBuf::from("target/captures"),
            environnement: Default::default(),
            dossier_binaires: None,
        };
        let mut moteur = super::super::Moteur::nouveau(&scenario, &options);
        super::retenir_secret(&mut moteur, "X", "abc".into());
        assert_eq!(moteur.variables.get("X").map(String::as_str), Some("abc"));
        assert_eq!(moteur.masquer("abc"), "abc");
    }
    // exigence: NSO-NB-JSONRPC-02
    #[test]
    fn variables_sont_resolues_dans_parametres_jsonrpc() {
        let scenario = super::super::Scenario::analyser(
            "version: 1\nnom: test\nexigences: [BRIEF-TEST-4]\ncibles: {}\netapes: [{nom: a, attendre: {secondes: 1}}]\n",
            std::path::Path::new("."),
        ).expect("scénario de test valide");
        let options = super::super::OptionsExecution {
            dossier_captures: std::path::PathBuf::from("target/captures"),
            environnement: std::collections::BTreeMap::from([("ID".into(), "node-7".into())]),
            dossier_binaires: None,
        };
        let moteur = super::super::Moteur::nouveau(&scenario, &options);
        let resolved = super::resoudre_json(
            &serde_json::json!({"${ID}":"${ID}"}),
            &moteur,
            &scenario.etapes[0],
        )
        .unwrap_or_else(|_| panic!("paramètres résolus"));
        assert_eq!(resolved, serde_json::json!({"node-7":"node-7"}));
    }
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
        assert!(!super::statut_correspond(None, 404));
        assert!(super::statut_correspond(None, 200));
    }
}
