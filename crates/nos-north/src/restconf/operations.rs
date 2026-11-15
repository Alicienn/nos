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
    if requete.methode == MethodeHttp::Options && chemin.starts_with("/restconf/operations/") {
        return ReponseRestconf {
            statut: 204,
            en_tetes: vec![("Allow".into(), "POST, OPTIONS".into())],
            corps: Vec::new(),
        };
    }
    if requete.methode != MethodeHttp::Post {
        return methode_interdite(requete);
    }
    let Some(operation) = chemin.strip_prefix("/restconf/operations/") else {
        return erreur_avec_format(
            EtiquetteErreur::InvalidValue,
            "URI d'opération RESTCONF invalide",
            format_sortie(requete),
        );
    };
    let Ok(operation) = CheminDonnees::analyser(&format!("/{operation}")) else {
        return erreur_avec_format(
            EtiquetteErreur::InvalidValue,
            "chemin de RPC invalide",
            format_sortie(requete),
        );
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
        return methode_interdite(requete);
    }
    let cible_operation = cible_action_serveur(cible).unwrap_or_else(|| cible.clone());
    if let Err(e) = contexte.coeur.autoriser(
        &requete.identite,
        crate::tls::ActionAcces::Execution,
        &cible_operation,
    ) {
        return reponse_erreur(&e, SituationHttp::Generale, format_sortie(requete));
    }
    // Les actions `ncs:devices/device` sont déclarées et exécutées sur le schéma serveur.
    executer_autorisee(
        contexte,
        requete,
        cible_operation,
        contexte.coeur.schema_serveur(),
    )
    .await
}

fn cible_action_serveur(cible: &CibleNord) -> Option<CibleNord> {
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
    if !cles.iter().any(|(cle, _)| cle == "name") {
        return None;
    }
    Some(CibleNord::Serveur(chemin.clone()))
}

async fn traiter_liste(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    if !matches!(
        requete.methode,
        MethodeHttp::Get | MethodeHttp::Head | MethodeHttp::Post | MethodeHttp::Options
    ) {
        return methode_interdite(requete);
    }
    if requete.methode == MethodeHttp::Options {
        return ReponseRestconf {
            statut: 204,
            en_tetes: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
            corps: Vec::new(),
        };
    }
    if requete.methode == MethodeHttp::Post {
        let mut rep = erreur_avec_format(
            EtiquetteErreur::OperationNotSupported,
            "méthode HTTP interdite pour la liste des opérations",
            format_sortie(requete),
        );
        rep.statut = 405;
        rep.en_tetes
            .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
        return rep;
    }
    if let Err(e) = contexte.coeur.autoriser(
        &requete.identite,
        crate::tls::ActionAcces::Lecture,
        &CibleNord::Serveur(CheminDonnees::racine()),
    ) {
        return reponse_erreur(&e, SituationHttp::Generale, format_sortie(requete));
    }
    let mut operations = serde_json::Map::new();
    let schema = contexte.coeur.schema_serveur();
    for rpc in schema.rpcs() {
        operations.insert(
            format!("{}:{}", rpc.module(), rpc.nom()),
            serde_json::json!({}),
        );
    }
    let body = serde_json::json!({"ietf-restconf:operations": operations});
    reponse_json(200, body, requete.methode == MethodeHttp::Head)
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
        return erreur_avec_format(
            EtiquetteErreur::TooBig,
            "corps d'opération trop volumineux",
            format_sortie(requete),
        );
    }
    let texte_requete = requete
        .uri
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default();
    if !texte_requete.is_empty() {
        return erreur_avec_format(
            EtiquetteErreur::InvalidValue,
            "paramètre de requête non pris en charge pour une opération",
            format_sortie(requete),
        );
    }
    let chemin = cible.chemin().clone();
    let Some(module) = chemin.etapes().last().and_then(|e| e.module.as_deref()) else {
        return erreur_avec_format(
            EtiquetteErreur::InvalidValue,
            "module de l'opération absent",
            format_sortie(requete),
        );
    };
    let schema_node = match schema.noeud(&chemin_schema(&chemin)) {
        Ok(n) if matches!(n.genre(), GenreNoeud::Rpc | GenreNoeud::Action) => n,
        _ => {
            let mut rep = erreur_avec_format(
                EtiquetteErreur::InvalidValue,
                "opération YANG inconnue",
                format_sortie(requete),
            );
            rep.statut = 404;
            return rep;
        }
    };
    let entree_schema = schema_node
        .enfants()
        .iter()
        .any(|n| n.genre() == GenreNoeud::Entree);
    if !entree_schema && !requete.corps.is_empty() {
        return erreur_avec_format(
            EtiquetteErreur::UnknownElement,
            "cette opération n'accepte pas d'entrée",
            format_sortie(requete),
        );
    }
    if requete.corps.is_empty() && entree_schema {
        return erreur_avec_format(
            EtiquetteErreur::MissingElement,
            "corps input obligatoire absent",
            format_sortie(requete),
        );
    }
    let json = if requete.corps.is_empty() {
        format!(r#"{{"{module}:input":{{}}}}"#)
    } else {
        if !requete
            .en_tete("Content-Type")
            .is_some_and(content_type_json)
        {
            let mut rep = erreur_avec_format(
                EtiquetteErreur::MalformedMessage,
                "Content-Type JSON d'opération requis",
                format_sortie(requete),
            );
            rep.statut = 415;
            return rep;
        }
        match std::str::from_utf8(&requete.corps) {
            Ok(s) => s.to_owned(),
            Err(_) => {
                return erreur_avec_format(
                    EtiquetteErreur::MalformedMessage,
                    "corps JSON non UTF-8",
                    format_sortie(requete),
                );
            }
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
                    return erreur_avec_format(
                        EtiquetteErreur::MissingElement,
                        "élément obligatoire absent de input",
                        format_sortie(requete),
                    );
                }
                a
            }
            Err(e) => return erreur_donnees_operation(e, format_sortie(requete)),
        }
    } else {
        if !requete.corps.is_empty() {
            return erreur_avec_format(
                EtiquetteErreur::UnknownElement,
                "entrée non permise pour cette opération",
                format_sortie(requete),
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
                    GenreNoeud::Conteneur { presence: true } if present => {
                        obligations_satisfaites(enfant, noeuds)
                    }
                    GenreNoeud::Conteneur { presence: false } => {
                        obligations_satisfaites(enfant, noeuds)
                    }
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
        serde_json::Value::Null => String::new(),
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
    if req.en_tete("Accept").is_some_and(accept_xml) {
        FormatCorps::Xml
    } else {
        FormatCorps::Json
    }
}

fn accept_xml(value: &str) -> bool {
    value.split(',').any(|entry| {
        let mut parts = entry.split(';');
        let is_xml = parts.next().is_some_and(|media| {
            media
                .trim()
                .eq_ignore_ascii_case("application/yang-data+xml")
        });
        is_xml
            && parts.all(|parameter| {
                let Some((name, value)) = parameter.trim().split_once('=') else {
                    return true;
                };
                !name.trim().eq_ignore_ascii_case("q")
                    || value
                        .trim()
                        .parse::<f32>()
                        .is_ok_and(|q| q > 0.0 && q <= 1.0)
            })
    })
}

fn erreur_avec_format(tag: EtiquetteErreur, message: &str, format: FormatCorps) -> ReponseRestconf {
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
        format,
    )
}

fn methode_interdite(requete: &RequeteRestconf) -> ReponseRestconf {
    let mut r = erreur_avec_format(
        EtiquetteErreur::OperationNotSupported,
        "méthode HTTP interdite pour une opération",
        format_sortie(requete),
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
    use super::{content_type_json, traiter, xml_escape, xml_members};
    use crate::erreurs::ErreurNord;
    use crate::restconf::donnees::RequeteRestconf;
    use crate::restconf::requete::MethodeHttp;
    use crate::tls::{
        Authentificateur, CibleNord, Coeur, ContextePortes, Datastore, EtatConfirmationNord,
        FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord, OptionsCommitNord,
        PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_data::arbre::ArbreDonnees;
    use nos_data::codec_json::{
        ArbreOperation, ContexteDecodageJson, OptionsDecodageJson, decoder_operation_json,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::IdEquipement;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use serde_json::json;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const YANG_REQUETE: &str = r#"module ex-presence { yang-version 1.1; namespace "urn:ex:presence"; prefix ex; rpc lancer { input { leaf-list charge { type string; } container optionnel { presence "active explicitement"; leaf obligatoire { type string; mandatory true; } } } } rpc vider { output { leaf vide { type empty; } } } }"#;

    struct CoeurRequete {
        schema: Arc<ContexteYang>,
        appels_autoriser: AtomicUsize,
        appels_operation: AtomicUsize,
    }

    fn echec<T: Send + 'static>() -> FuturCoeur<'static, T> {
        Box::pin(std::future::ready(Err(ErreurNord::Usage {
            message: "appel inattendu".into(),
        })))
    }

    impl Coeur for CoeurRequete {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            Arc::clone(&self.schema)
        }
        fn schema_equipement(&self, _: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            echec()
        }
        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            echec()
        }
        fn lire_config(
            &self,
            _: &Identite,
            _: Datastore,
            _: &CibleNord,
            _: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            echec()
        }
        fn lire_etat(&self, _: &Identite, _: &CibleNord) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            echec()
        }
        fn preparer_plan(
            &self,
            _: &Identite,
            _: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            echec()
        }
        fn preparer_plan_candidate(&self, _: &Identite) -> FuturCoeur<'_, PlanNord> {
            echec()
        }
        fn appliquer_plan(
            &self,
            _: &Identite,
            _: &PlanNord,
            _: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            echec()
        }
        fn modifier_candidate(&self, _: &Identite, _: Vec<ModificationNord>) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn valider(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn annuler_candidate(&self, _: &Identite) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn poser_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn liberer_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn session_terminee(&self, _: u32) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn tenant_verrou(&self, _: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            echec()
        }
        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            echec()
        }
        fn confirmer(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn annuler_confirmation(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
            echec()
        }
        fn executer_operation(
            &self,
            _: &Identite,
            _: Option<&IdEquipement>,
            entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            self.appels_operation.fetch_add(1, Ordering::SeqCst);
            let sortie = if entree.operation.to_string() == "/ex-presence:vider" {
                decoder_operation_json(
                    &self.schema,
                    br#"{"ex-presence:output":{"vide":[null]}}"#,
                    &ContexteDecodageJson::SortieOperation(entree.operation.clone()),
                    &OptionsDecodageJson::default(),
                )
                .map(Some)
                .map_err(|e| ErreurNord::Usage {
                    message: e.to_string(),
                })
            } else {
                Ok(None)
            };
            Box::pin(std::future::ready(sortie))
        }
        fn source_module(&self, _: &str, _: Option<&str>) -> FuturCoeur<'_, String> {
            echec()
        }
        fn historique(&self, _: &Identite, _: usize) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            echec()
        }
        fn autoriser(
            &self,
            _: &Identite,
            _: crate::tls::ActionAcces,
            _: &CibleNord,
        ) -> Result<(), ErreurNord> {
            self.appels_autoriser.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
    }

    struct AuthTest;
    impl Authentificateur for AuthTest {
        fn verifier_mot_de_passe(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Usage {
                message: "non utilisé".into(),
            })
        }
        fn verifier_cle_publique(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Usage {
                message: "non utilisé".into(),
            })
        }
        fn identite_depuis_certificat(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Usage {
                message: "non utilisé".into(),
            })
        }
    }

    fn contexte() -> (ContextePortes, Arc<CoeurRequete>) {
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(YANG_REQUETE, FormatSource::Yang)
            .expect("module YANG valide")
            .compiler()
            .expect("schéma valide");
        let coeur = Arc::new(CoeurRequete {
            schema: Arc::new(schema),
            appels_autoriser: AtomicUsize::new(0),
            appels_operation: AtomicUsize::new(0),
        });
        let contexte = ContextePortes::nouveau(
            Arc::clone(&coeur) as Arc<dyn Coeur>,
            Arc::new(AuthTest),
            LimitesPortes::default(),
        );
        (contexte, coeur)
    }

    fn requete(uri: &str, methode: MethodeHttp, corps: &[u8], accept: &str) -> RequeteRestconf {
        RequeteRestconf {
            methode,
            uri: uri.into(),
            en_tetes: vec![
                ("Content-Type".into(), "application/yang-data+json".into()),
                ("Accept".into(), accept.into()),
            ],
            corps: corps.to_vec(),
            identite: Identite::nouvelle(
                "test",
                Methode::MotDePasse,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Porte::Restconf,
            ),
        }
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn requete_rpc_ne_verifie_pas_les_enfants_d_un_conteneur_presence_absent() {
        let (contexte, coeur) = contexte();
        let reponse = traiter(
            &contexte,
            &requete(
                "/restconf/operations/ex-presence:lancer",
                MethodeHttp::Post,
                br#"{"ex-presence:input":{}}"#,
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(reponse.statut, 204);
        assert_eq!(coeur.appels_operation.load(Ordering::SeqCst), 1);
    }

    // exigence: RFC8040-3.6.2-MUST-1
    #[tokio::test]
    async fn sortie_xml_encode_une_feuille_empty_comme_element_vide() {
        let (contexte, _) = contexte();
        let reponse = traiter(
            &contexte,
            &requete(
                "/restconf/operations/ex-presence:vider",
                MethodeHttp::Post,
                b"",
                "Application/Yang-Data+XML; q=1",
            ),
        )
        .await;
        let xml = String::from_utf8(reponse.corps).expect("XML UTF-8");
        assert_eq!(reponse.statut, 200);
        assert!(xml.contains("<vide></vide>"));
        assert!(!xml.contains("<vide>null</vide>"));
    }

    #[tokio::test]
    async fn options_operation_et_liste_refus_post_ont_les_bons_allow() {
        let (contexte, _) = contexte();
        let options = traiter(
            &contexte,
            &requete(
                "/restconf/operations/ex-presence:vider",
                MethodeHttp::Options,
                b"",
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(options.statut, 204);
        let post = traiter(
            &contexte,
            &requete(
                "/restconf/operations",
                MethodeHttp::Post,
                b"",
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(post.statut, 405);
        assert!(
            post.en_tetes
                .iter()
                .any(|(name, value)| name == "Allow" && value == "GET, HEAD, OPTIONS")
        );
    }

    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test]
    async fn get_liste_operations_appelle_autoriser_en_lecture() {
        let (contexte, coeur) = contexte();
        let reponse = traiter(
            &contexte,
            &requete(
                "/restconf/operations",
                MethodeHttp::Get,
                b"",
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(reponse.statut, 200);
        assert_eq!(coeur.appels_autoriser.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn erreur_operation_suit_accept_et_pondere_q() {
        let (contexte, _) = contexte();
        let xml = traiter(
            &contexte,
            &requete(
                "/restconf/operations/ex-presence:absente",
                MethodeHttp::Post,
                b"",
                "APPLICATION/YANG-DATA+XML; q=0.8",
            ),
        )
        .await;
        let json = traiter(
            &contexte,
            &requete(
                "/restconf/operations/ex-presence:absente",
                MethodeHttp::Post,
                b"",
                "application/yang-data+xml; q=0, application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(xml.statut, 404);
        assert!(xml.en_tetes.iter().any(|(name, value)| name == "Content-Type" && value == "application/yang-data+xml"));
        assert_eq!(json.statut, 404);
        assert!(
            json.en_tetes.iter().any(
                |(name, value)| name == "Content-Type" && value == "application/yang-data+json"
            )
        );
    }

    #[tokio::test]
    async fn coeur_factice_retourne_erreur_sur_les_appels_non_utilises() {
        let (_, coeur) = contexte();
        let identite = Identite::nouvelle(
            "test",
            Methode::MotDePasse,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Porte::Restconf,
        );
        let cible = CibleNord::Serveur(nos_data::chemin::CheminDonnees::racine());
        let equipement = IdEquipement::nouveau("sim1").expect("identifiant valide");
        assert!(coeur.schema_equipement(&equipement).await.is_err());
        assert!(coeur.lister_equipements().await.is_err());
        assert!(
            coeur
                .lire_config(&identite, Datastore::Running, &cible, VersionLue::Courante)
                .await
                .is_err()
        );
        assert!(coeur.lire_etat(&identite, &cible).await.is_err());
        assert!(coeur.preparer_plan(&identite, Vec::new()).await.is_err());
        assert!(coeur.preparer_plan_candidate(&identite).await.is_err());
        assert!(
            coeur
                .modifier_candidate(&identite, Vec::new())
                .await
                .is_err()
        );
        assert!(coeur.valider(&identite, Datastore::Running).await.is_err());
        assert!(coeur.annuler_candidate(&identite).await.is_err());
        assert!(
            coeur
                .poser_verrou(&identite, Datastore::Running)
                .await
                .is_err()
        );
        assert!(
            coeur
                .liberer_verrou(&identite, Datastore::Running)
                .await
                .is_err()
        );
        assert!(coeur.session_terminee(1).await.is_err());
        assert!(coeur.tenant_verrou(Datastore::Running).await.is_err());
        assert!(coeur.etat_confirmation().await.is_err());
        assert!(coeur.confirmer(&identite, None).await.is_err());
        assert!(coeur.annuler_confirmation(&identite, None).await.is_err());
        assert!(coeur.source_module("ietf-test", None).await.is_err());
        assert!(coeur.historique(&identite, 1).await.is_err());
        assert_eq!(coeur.appels_autoriser.load(Ordering::SeqCst), 0);
    }

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn mesure_release_post_operation_pres_de_la_limite_du_corps() {
        const LIMITE: usize = 16 * 1024 * 1024;
        let (contexte, _) = contexte();
        let taille_charge = 1024 * 1024 - 32;
        let alphabet = b"abcdefghijklmnopqrstuvwxyz0123456789";
        let mut etat = 0x6d2b_79f5_u32;
        let mut charges = Vec::with_capacity(16);
        for _ in 0..16 {
            let charge: String = (0..taille_charge)
                .map(|_| {
                    etat ^= etat << 13;
                    etat ^= etat >> 17;
                    etat ^= etat << 5;
                    char::from(alphabet[(etat as usize) % alphabet.len()])
                })
                .collect();
            charges.push(charge);
        }
        let mut corps = String::from(r#"{"ex-presence:input":{"charge":["#);
        for (index, charge) in charges.iter().enumerate() {
            if index > 0 {
                corps.push(',');
            }
            corps.push('"');
            corps.push_str(charge);
            corps.push('"');
        }
        corps.push_str("]}}");
        let request = requete(
            "/restconf/operations/ex-presence:lancer",
            MethodeHttp::Post,
            corps.as_bytes(),
            "application/yang-data+json",
        );
        assert!(request.corps.len() <= LIMITE);
        for _ in 0..2 {
            let start = std::time::Instant::now();
            let reponse = traiter(&contexte, &request).await;
            let elapsed = start.elapsed();
            assert_eq!(
                reponse.statut,
                204,
                "réponse d'opération: {}",
                String::from_utf8_lossy(&reponse.corps)
            );
            println!(
                "PERF release RESTCONF POST target=16MiB request_bytes={} elapsed_ms={}",
                request.corps.len(),
                elapsed.as_millis()
            );
        }
    }

    // exigence: RFC8040-3.3.2-MUST-1
    #[test]
    fn schema_serveur_enumere_les_rpc_de_premier_niveau() {
        let source = r#"module ex-extra { yang-version 1.1; namespace "urn:ex:extra"; prefix e; rpc autre-rpc { input { leaf x { type string; } } } container c { action locale { } } }"#;
        let schema = nos_yang::contexte::ConstructeurContexte::nouveau()
            .ajouter_module_texte(source, nos_yang::contexte::FormatSource::Yang)
            .expect("module de test valide")
            .compiler()
            .expect("schéma de test valide");
        let rpcs = schema.rpcs();
        assert_eq!(rpcs.len(), 1);
        assert_eq!(rpcs[0].module(), "ex-extra");
        assert_eq!(rpcs[0].nom(), "autre-rpc");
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

    #[tokio::test]
    async fn corps_json_tronques_rendent_400_avec_erreur_restconf() {
        for corps in [
            b"[".as_slice(),
            b"{".as_slice(),
            b"{\"a\":".as_slice(),
            b"[1,".as_slice(),
        ] {
            let (contexte, _) = contexte();
            let reponse = traiter(
                &contexte,
                &requete(
                    "/restconf/operations/ex-presence:lancer",
                    MethodeHttp::Post,
                    corps,
                    "application/yang-data+json",
                ),
            )
            .await;
            assert_eq!(reponse.statut, 400);
            assert!(serde_json::from_slice::<serde_json::Value>(&reponse.corps).is_ok());
        }
    }

    #[tokio::test]
    async fn corps_operation_reellement_trop_grand_rend_413() {
        let (contexte, _) = contexte();
        let limites = LimitesPortes {
            taille_message_max: 4,
            ..LimitesPortes::default()
        };
        let contexte = ContextePortes::nouveau(
            Arc::clone(&contexte.coeur),
            Arc::clone(&contexte.authentificateur),
            limites,
        );
        let reponse = traiter(
            &contexte,
            &requete(
                "/restconf/operations/ex-presence:lancer",
                MethodeHttp::Post,
                br#"{"ex-presence:input":{}}"#,
                "application/yang-data+json",
            ),
        )
        .await;
        assert_eq!(reponse.statut, 413);
        assert!(serde_json::from_slice::<serde_json::Value>(&reponse.corps).is_ok());
    }
}
