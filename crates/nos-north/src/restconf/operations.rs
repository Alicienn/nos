//! RPC et actions RESTCONF. Les opérations exécutées passent par la façade `Coeur`.

use std::sync::Arc;

use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::codec_json::{
    ArbreOperation, ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, SensOperation,
    decoder_operation_json, encoder_operation_json,
};
use nos_yang::schema::GenreNoeud;

use super::donnees::{FormatCorps, ReponseRestconf, RequeteRestconf, reponse_erreur};
use super::requete::MethodeHttp;
use crate::erreurs::{ErreurNord, EtiquetteErreur, SituationHttp, TypeErreur};
use crate::tls::{CibleNord, ContextePortes};

/// Traite une requête sur `/restconf/operations[/...]` : `GET` de la liste, `POST` d'une RPC.
/// Les erreurs du schéma et du cœur sont rendues au format RESTCONF.
pub async fn traiter(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    let chemin = requete.uri.split('?').next().unwrap_or_default();
    if chemin == "/restconf/operations" || chemin == "/restconf/operations/" {
        return traiter_liste(contexte, requete).await;
    }
    if requete.methode != MethodeHttp::Post {
        return methode_interdite();
    }
    let Some(operation) = chemin.strip_prefix("/restconf/operations/") else {
        return erreur(
            EtiquetteErreur::InvalidValue,
            "URI d'opération RESTCONF invalide",
        );
    };
    let Ok(operation) = CheminDonnees::analyser(&format!("/{operation}")) else {
        return erreur(EtiquetteErreur::InvalidValue, "chemin de RPC invalide");
    };
    let schema = contexte.coeur.schema_serveur();
    executer(contexte, requete, CibleNord::Serveur(operation), schema).await
}

/// Exécute une action portée par un nœud de données, avec ses clés de liste.
pub async fn executer_action(
    contexte: &ContextePortes,
    requete: &RequeteRestconf,
    cible: &CibleNord,
) -> ReponseRestconf {
    if requete.methode != MethodeHttp::Post {
        return methode_interdite();
    }
    let cible_operation = cible_action_equipement(cible).unwrap_or_else(|| cible.clone());
    if let Err(e) = contexte.coeur.autoriser(
        &requete.identite,
        crate::tls::ActionAcces::Execution,
        &cible_operation,
    ) {
        return reponse_erreur(&e, SituationHttp::Generale, format_sortie(requete));
    }
    if let Some(id) = cible_operation.equipement()
        && let Err(e) = contexte.coeur.schema_equipement(id).await
    {
        let mut rep = reponse_erreur(
            &e,
            SituationHttp::RessourceCibleAbsente,
            format_sortie(requete),
        );
        rep.statut = 404;
        return rep;
    }
    // Les actions `ncs:devices/device` sont déclarées dans le schéma serveur ; le schéma
    // d'équipement est chargé ci-dessus uniquement pour vérifier l'existence de la cible.
    executer_autorisee(
        contexte,
        requete,
        cible_operation,
        contexte.coeur.schema_serveur(),
    )
    .await
}

fn cible_action_equipement(cible: &CibleNord) -> Option<CibleNord> {
    let CibleNord::Serveur(chemin) = cible else {
        return Some(cible.clone());
    };
    let etape = chemin
        .etapes()
        .iter()
        .find(|e| e.module.as_deref() == Some("ncs") && e.nom == "device")?;
    let Predicat::Cles(cles) = &etape.predicat else {
        return None;
    };
    let nom = cles.iter().find(|(cle, _)| cle == "name")?.1.as_str();
    let id = nos_store::moteur::IdEquipement::nouveau(nom).ok()?;
    Some(CibleNord::Equipement {
        id,
        chemin: chemin.clone(),
    })
}

async fn traiter_liste(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    if !matches!(
        requete.methode,
        MethodeHttp::Get | MethodeHttp::Head | MethodeHttp::Options
    ) {
        return methode_interdite();
    }
    if requete.methode == MethodeHttp::Options {
        return ReponseRestconf {
            statut: 204,
            en_tetes: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
            corps: Vec::new(),
        };
    }
    let mut operations = serde_json::Map::new();
    let schema = contexte.coeur.schema_serveur();
    // L'API publique `racines()` exclut les RPC. On parcourt donc les déclarations de premier
    // niveau des sources chargées, puis on confirme chaque nom contre le schéma compilé.
    for module in schema.modules_ref().iter().filter(|m| m.implemente) {
        let Ok(Ok(source)) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            contexte
                .coeur
                .source_module(&module.nom, module.revision.as_deref()),
        )
        .await
        else {
            continue;
        };
        for rpc in rpc_de_premier_niveau(&source) {
            if schema
                .noeud(&format!("/{}:{rpc}", module.nom))
                .is_ok_and(|n| n.genre() == GenreNoeud::Rpc)
            {
                operations.insert(format!("{}:{rpc}", module.nom), serde_json::json!({}));
            }
        }
    }
    let body = serde_json::json!({"ietf-restconf:operations": operations});
    reponse_json(200, body, requete.methode == MethodeHttp::Head)
}

fn rpc_de_premier_niveau(source: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = source.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '/' && chars.peek() == Some(&'/') {
            chars.next();
            for c in chars.by_ref() {
                if c == '\n' {
                    break;
                }
            }
        } else if c == '/' && chars.peek() == Some(&'*') {
            chars.next();
            let mut prev = '\0';
            for c in chars.by_ref() {
                if prev == '*' && c == '/' {
                    break;
                }
                prev = c;
            }
        } else if c == '"' || c == '\'' {
            let quote = c;
            let mut escaped = false;
            for ch in chars.by_ref() {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == quote {
                    break;
                }
            }
            tokens.push(String::new());
        } else if c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == ':' {
            let mut value = String::from(c);
            while chars
                .peek()
                .is_some_and(|n| n.is_ascii_alphanumeric() || *n == '_' || *n == '-' || *n == ':')
            {
                if let Some(n) = chars.next() {
                    value.push(n);
                }
            }
            tokens.push(value);
        } else if "{};".contains(c) {
            tokens.push(c.to_string());
        }
    }
    let mut depth = 0usize;
    let mut result = Vec::new();
    let mut i = 0;
    while i + 1 < tokens.len() {
        if depth == 1 && tokens[i] == "rpc" && tokens[i + 1] != "{" {
            result.push(tokens[i + 1].clone());
        }
        match tokens[i].as_str() {
            "{" => depth += 1,
            "}" => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    result
}

async fn executer(
    contexte: &ContextePortes,
    requete: &RequeteRestconf,
    cible: CibleNord,
    schema: Arc<nos_yang::contexte::ContexteYang>,
) -> ReponseRestconf {
    if let Err(e) = contexte.coeur.autoriser(
        &requete.identite,
        crate::tls::ActionAcces::Execution,
        &cible,
    ) {
        return reponse_erreur(&e, SituationHttp::Generale, format_sortie(requete));
    }
    executer_autorisee(contexte, requete, cible, schema).await
}

async fn executer_autorisee(
    contexte: &ContextePortes,
    requete: &RequeteRestconf,
    cible: CibleNord,
    schema: Arc<nos_yang::contexte::ContexteYang>,
) -> ReponseRestconf {
    if requete.corps.len() > contexte.limites.taille_message_max {
        return erreur(EtiquetteErreur::TooBig, "corps d'opération trop volumineux");
    }
    let texte_requete = requete
        .uri
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default();
    if !texte_requete.is_empty() {
        return erreur(
            EtiquetteErreur::InvalidValue,
            "paramètre de requête non pris en charge pour une opération",
        );
    }
    let chemin = cible.chemin().clone();
    let Some(module) = chemin.etapes().last().and_then(|e| e.module.as_deref()) else {
        return erreur(
            EtiquetteErreur::InvalidValue,
            "module de l'opération absent",
        );
    };
    let schema_node = match schema.noeud(&chemin_schema(&chemin)) {
        Ok(n) if matches!(n.genre(), GenreNoeud::Rpc | GenreNoeud::Action) => n,
        _ => {
            let mut rep = erreur(EtiquetteErreur::InvalidValue, "opération YANG inconnue");
            rep.statut = 404;
            return rep;
        }
    };
    let entree_schema = schema_node
        .enfants()
        .iter()
        .any(|n| n.genre() == GenreNoeud::Entree);
    if !entree_schema && !requete.corps.is_empty() {
        return erreur(
            EtiquetteErreur::UnknownElement,
            "cette opération n'accepte pas d'entrée",
        );
    }
    if requete.corps.is_empty() && entree_schema {
        return erreur(
            EtiquetteErreur::MissingElement,
            "corps input obligatoire absent",
        );
    }
    let json = if requete.corps.is_empty() {
        format!(r#"{{"{module}:input":{{}}}}"#)
    } else {
        if !requete
            .en_tete("Content-Type")
            .is_some_and(content_type_json)
        {
            let mut rep = erreur(
                EtiquetteErreur::MalformedMessage,
                "Content-Type JSON d'opération requis",
            );
            rep.statut = 415;
            return rep;
        }
        match std::str::from_utf8(&requete.corps) {
            Ok(s) => s.to_owned(),
            Err(_) => return erreur(EtiquetteErreur::MalformedMessage, "corps JSON non UTF-8"),
        }
    };
    let entree = if entree_schema {
        match decoder_operation_json(
            &schema,
            json.as_bytes(),
            &ContexteDecodageJson::EntreeOperation(chemin.clone()),
            &OptionsDecodageJson::default(),
        ) {
            Ok(a) => {
                let entree_schema = schema_node
                    .enfants()
                    .into_iter()
                    .find(|n| n.genre() == GenreNoeud::Entree);
                if entree_schema.is_some_and(|input| !obligations_satisfaites(input, &a.noeuds)) {
                    return erreur(
                        EtiquetteErreur::MissingElement,
                        "élément obligatoire absent de input",
                    );
                }
                a
            }
            Err(e) => return erreur_donnees_operation(e, format_sortie(requete)),
        }
    } else {
        if !requete.corps.is_empty() {
            return erreur(
                EtiquetteErreur::UnknownElement,
                "entrée non permise pour cette opération",
            );
        }
        ArbreOperation {
            schema: Arc::clone(&schema),
            operation: chemin.clone(),
            sens: SensOperation::Entree,
            noeuds: Vec::new(),
        }
    };
    let identite = &requete.identite;
    let equipement = cible.equipement();
    let resultat = contexte
        .coeur
        .executer_operation(identite, equipement, entree)
        .await;
    let sortie = match resultat {
        Ok(s) => s,
        Err(e) => {
            let mut rep = reponse_erreur(&e, SituationHttp::Generale, format_sortie(requete));
            if schema_node.genre() == GenreNoeud::Action && rep.statut == 400 {
                rep.statut = 404;
            }
            return rep;
        }
    };
    let Some(sortie) = sortie else {
        return ReponseRestconf::vide(204);
    };
    let format = format_sortie(requete);
    let rendu = if format == FormatCorps::Json {
        encoder_operation_json(&sortie, &OptionsEncodageJson::default())
    } else {
        operation_json_vers_xml(&sortie)
    };
    match rendu {
        Ok(texte) => ReponseRestconf {
            statut: 200,
            en_tetes: vec![("Content-Type".into(), format.type_media().into())],
            corps: texte.into_bytes(),
        },
        Err(e) => reponse_erreur(
            &ErreurNord::Donnees(Box::new(e)),
            SituationHttp::Generale,
            format,
        ),
    }
}

fn obligations_satisfaites(
    parent: nos_yang::schema::NoeudSchema<'_>,
    noeuds: &[nos_data::codec_json::NoeudOperation],
) -> bool {
    parent
        .enfants()
        .into_iter()
        .all(|enfant| match enfant.genre() {
            GenreNoeud::Choix => {
                let cases = enfant.enfants();
                let selectionne = cases.iter().any(|cas| sous_arbre_present(*cas, noeuds));
                (!enfant.obligatoire() || selectionne)
                    && (!selectionne
                        || cases.iter().all(|cas| {
                            !sous_arbre_present(*cas, noeuds)
                                || obligations_satisfaites(*cas, noeuds)
                        }))
            }
            GenreNoeud::Cas => obligations_satisfaites(enfant, noeuds),
            _ => {
                let present = operation_contient(noeuds, enfant.id());
                let descendants_valides = match enfant.genre() {
                    GenreNoeud::Conteneur { .. } => obligations_satisfaites(enfant, noeuds),
                    GenreNoeud::Liste if present => obligations_satisfaites(enfant, noeuds),
                    _ => true,
                };
                (!enfant.obligatoire() || present) && descendants_valides
            }
        })
}

fn sous_arbre_present(
    schema: nos_yang::schema::NoeudSchema<'_>,
    noeuds: &[nos_data::codec_json::NoeudOperation],
) -> bool {
    operation_contient(noeuds, schema.id())
        || schema
            .enfants()
            .iter()
            .any(|e| sous_arbre_present(*e, noeuds))
}

fn content_type_json(value: &str) -> bool {
    value.split(';').next().is_some_and(|media| {
        media
            .trim()
            .eq_ignore_ascii_case("application/yang-data+json")
    })
}

fn operation_contient(
    noeuds: &[nos_data::codec_json::NoeudOperation],
    id: nos_yang::contexte::IdNoeudSchema,
) -> bool {
    noeuds.iter().any(|n| match n {
        nos_data::codec_json::NoeudOperation::Feuille { noeud, .. }
        | nos_data::codec_json::NoeudOperation::FeuilleListe { noeud, .. } => *noeud == id,
        nos_data::codec_json::NoeudOperation::Conteneur { noeud, enfants } => {
            *noeud == id || operation_contient(enfants, id)
        }
        nos_data::codec_json::NoeudOperation::Liste { noeud, enfants, .. } => {
            *noeud == id || operation_contient(enfants, id)
        }
    })
}

fn chemin_schema(chemin: &CheminDonnees) -> String {
    let mut resultat = String::new();
    let mut module_precedent: Option<&str> = None;
    for etape in chemin.etapes() {
        resultat.push('/');
        if let Some(module) = etape.module.as_deref()
            && module_precedent != Some(module)
        {
            resultat.push_str(module);
            resultat.push(':');
            module_precedent = Some(module);
        }
        resultat.push_str(&etape.nom);
    }
    resultat
}

fn erreur_donnees_operation(
    e: nos_data::erreurs::ErreurDonnees,
    format: FormatCorps,
) -> ReponseRestconf {
    let tag = EtiquetteErreur::depuis_texte(e.etiquette_netconf())
        .unwrap_or(EtiquetteErreur::OperationFailed);
    let message = match tag {
        EtiquetteErreur::UnknownElement => "élément d'entrée inconnu",
        EtiquetteErreur::MissingElement => "élément obligatoire absent",
        EtiquetteErreur::MalformedMessage => "corps JSON d'opération mal formé",
        EtiquetteErreur::TooBig => "corps d'opération trop volumineux",
        _ => "entrée d'opération invalide",
    };
    reponse_erreur(
        &ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: tag,
            chemin: None,
            message: message.into(),
            app_tag: None,
            info: Vec::new(),
        },
        SituationHttp::Generale,
        format,
    )
}

fn operation_json_vers_xml(
    arbre: &ArbreOperation,
) -> Result<String, nos_data::erreurs::ErreurDonnees> {
    let json = encoder_operation_json(arbre, &OptionsEncodageJson::default())?;
    let value: serde_json::Value = serde_json::from_str(&json).map_err(|_| {
        nos_data::erreurs::ErreurDonnees::JsonMalForme {
            ligne: 1,
            colonne: 1,
            raison: "sortie JSON interne invalide".into(),
        }
    })?;
    let Some((cle, contenu)) = value.as_object().and_then(|o| o.iter().next()) else {
        return Ok(String::new());
    };
    let (module, nom) = cle.split_once(':').unwrap_or(("", cle));
    let ns = arbre
        .schema
        .module(module)
        .map(|m| m.espace_de_noms)
        .unwrap_or_default();
    let mut xml = format!("<{nom} xmlns=\"{}\">", xml_escape(&ns));
    if let Some(obj) = contenu.as_object() {
        for (k, v) in obj {
            xml.push_str(&xml_members(k, v));
        }
    }
    xml.push_str(&format!("</{nom}>"));
    Ok(xml)
}

fn xml_members(key: &str, value: &serde_json::Value) -> String {
    let local = key.split_once(':').map_or(key, |(_, n)| n);
    match value {
        serde_json::Value::Array(items) => items
            .iter()
            .map(|v| format!("<{local}>{}</{local}>", xml_value(v)))
            .collect(),
        _ => format!("<{local}>{}</{local}>", xml_value(value)),
    }
}

fn xml_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(s) => xml_escape(s),
        serde_json::Value::Array(a) => a.iter().map(xml_value).collect::<String>(),
        serde_json::Value::Object(o) => o.iter().map(|(k, v)| xml_members(k, v)).collect(),
        other => other.to_string(),
    }
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn format_sortie(req: &RequeteRestconf) -> FormatCorps {
    if req
        .en_tete("Accept")
        .is_some_and(|v| v.contains("application/yang-data+xml"))
    {
        FormatCorps::Xml
    } else {
        FormatCorps::Json
    }
}

fn erreur(tag: EtiquetteErreur, message: &str) -> ReponseRestconf {
    reponse_erreur(
        &ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette: tag,
            chemin: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        },
        SituationHttp::Generale,
        FormatCorps::Json,
    )
}

fn methode_interdite() -> ReponseRestconf {
    let mut r = erreur(
        EtiquetteErreur::OperationNotSupported,
        "méthode HTTP interdite pour une opération",
    );
    r.statut = 405;
    r.en_tetes.push(("Allow".into(), "POST, OPTIONS".into()));
    r
}

fn reponse_json(statut: u16, valeur: serde_json::Value, head: bool) -> ReponseRestconf {
    let corps = serde_json::to_vec(&valeur).unwrap_or_default();
    ReponseRestconf {
        statut,
        en_tetes: vec![("Content-Type".into(), "application/yang-data+json".into())],
        corps: if head { Vec::new() } else { corps },
    }
}

#[cfg(test)]
mod tests {
    use super::{content_type_json, rpc_de_premier_niveau, xml_escape, xml_members};
    use serde_json::json;

    // exigence: RFC8040-3.3.2-MUST-1
    #[test]
    fn extrait_une_rpc_supplementaire_du_module_yang() {
        let source = r#"module ex-extra { rpc autre-rpc { input { leaf x { type string; } } } container c { action locale { } } }"#;
        assert_eq!(rpc_de_premier_niveau(source), ["autre-rpc"]);
    }

    // exigence: RFC8040-7.1-MUST-1
    #[test]
    fn xml_repetes_et_content_type_insensible_a_la_casse() {
        assert_eq!(
            xml_members("capability", &json!(["a", "b"])),
            "<capability>a</capability><capability>b</capability>"
        );
        assert!(content_type_json(
            "Application/Yang-Data+JSON; charset=utf-8"
        ));
        assert!(!content_type_json("application/yang-data+xml"));
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[test]
    fn detecte_les_obligations_dans_les_conteneurs_et_choix() {
        let source = r#"module ex-req { yang-version 1.1; namespace "urn:ex:req"; prefix r; rpc run { input { container nested { leaf required { type string; mandatory true; } } choice kind { mandatory true; case first { leaf selected { type string; } } } } } }"#;
        let schema = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(source, nos_yang::contexte::FormatSource::Yang)
            .expect("module de test valide")
            .compiler()
            .expect("schéma de test valide");
        let input = schema.noeud("/ex-req:run/input").expect("input présent");
        assert!(!super::obligations_satisfaites(input, &[]));
    }

    #[test]
    fn echappe_les_caracteres_xml() {
        assert_eq!(xml_escape("a<&"), "a&lt;&amp;");
    }
}
