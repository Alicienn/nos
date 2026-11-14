//! Ressources de découverte RESTCONF et YANG library du serveur.

use std::time::Duration;

use nos_data::chemin::CheminDonnees;
use nos_yang::contexte::{ContexteYang, InfoModule};
use serde_json::{Value, json};

use super::donnees::{FormatCorps, ReponseRestconf, RequeteRestconf, reponse_erreur};
use super::requete::MethodeHttp;
use crate::erreurs::{ErreurNord, EtiquetteErreur, SituationHttp, TypeErreur};
use crate::tls::{ActionAcces, CibleNord, ContextePortes};

/// Version de la YANG library exposée par RESTCONF.
pub const VERSION_YANG_LIBRARY: &str = "2019-01-04";
/// Racine RESTCONF annoncée par host-meta.
pub const RACINE_RESTCONF: &str = "/restconf";

/// Traite les ressources host-meta, API RESTCONF, monitoring, YANG library et schémas.
pub async fn traiter(contexte: &ContextePortes, requete: &RequeteRestconf) -> ReponseRestconf {
    let chemin = requete.uri.split('?').next().unwrap_or_default();
    if chemin == "/.well-known/host-meta" {
        return if matches!(requete.methode, MethodeHttp::Get | MethodeHttp::Head) {
            reponse_texte(
                200,
                "application/xrd+xml",
                host_meta(),
                requete.methode == MethodeHttp::Head,
            )
        } else if requete.methode == MethodeHttp::Options {
            ReponseRestconf {
                statut: 204,
                en_tetes: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
                corps: Vec::new(),
            }
        } else {
            methode_interdite(requete)
        };
    }
    if !matches!(
        requete.methode,
        MethodeHttp::Get | MethodeHttp::Head | MethodeHttp::Options
    ) {
        return methode_interdite(requete);
    }
    if requete.methode == MethodeHttp::Options {
        if chemin == "/restconf"
            || chemin == "/restconf/"
            || chemin == "/restconf/yang-library-version"
            || chemin == "/restconf/data"
            || chemin == "/restconf/data/"
            || chemin.starts_with("/restconf/yang/")
            || chemin.starts_with("/restconf/data/ietf-yang-library:")
            || chemin == "/restconf/data/ietf-restconf-monitoring:restconf-state"
            || chemin == "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities"
        {
            return ReponseRestconf {
                statut: 204,
                en_tetes: vec![("Allow".into(), "GET, HEAD, OPTIONS".into())],
                corps: Vec::new(),
            };
        }
        return erreur_pour(
            requete,
            EtiquetteErreur::InvalidValue,
            "ressource de découverte inconnue",
        );
    }
    let query = requete
        .uri
        .split_once('?')
        .map(|(_, q)| q)
        .unwrap_or_default();
    if !query.is_empty() && !parametres_decouverte_valides(query) {
        return erreur_pour(
            requete,
            EtiquetteErreur::InvalidValue,
            "paramètre de découverte invalide",
        );
    }
    let head = requete.methode == MethodeHttp::Head;
    let protegee = chemin == "/restconf/data/ietf-yang-library:yang-library"
        || chemin == "/restconf/data/ietf-yang-library:modules-state"
        || chemin == "/restconf/data"
        || chemin == "/restconf/data/"
        || chemin.starts_with("/restconf/yang/");
    if protegee {
        let cible = CibleNord::Serveur(CheminDonnees::racine());
        if let Err(e) = contexte
            .coeur
            .autoriser(&requete.identite, ActionAcces::Lecture, &cible)
        {
            return reponse_erreur(&e, SituationHttp::Generale, format_sortie(requete));
        }
    }
    let schema = contexte.coeur.schema_serveur();
    match chemin {
        "/restconf" | "/restconf/" => {
            let body = json!({"ietf-restconf:restconf": {"data": {}, "operations": {}, "yang-library-version": VERSION_YANG_LIBRARY}});
            reponse_valeur(body, format_sortie(requete), head)
        }
        "/restconf/yang-library-version" => reponse_valeur(
            json!({"ietf-restconf:yang-library-version": VERSION_YANG_LIBRARY}),
            format_sortie(requete),
            head,
        ),
        "/restconf/data/ietf-yang-library:yang-library" => {
            let yl = yang_library(&schema);
            reponse_valeur(
                json!({"ietf-yang-library:yang-library": yl}),
                format_sortie(requete),
                head,
            )
        }
        "/restconf/data" | "/restconf/data/" => reponse_valeur(
            json!({
                "ietf-yang-library:yang-library": yang_library(&schema),
                "ietf-yang-library:modules-state": modules_state(&schema)
            }),
            format_sortie(requete),
            head,
        ),
        "/restconf/data/ietf-yang-library:modules-state" => reponse_valeur(
            json!({"ietf-yang-library:modules-state": modules_state(&schema)}),
            format_sortie(requete),
            head,
        ),
        "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities" => {
            let caps: Vec<Value> = capacites_restconf()
                .into_iter()
                .map(Value::String)
                .collect();
            reponse_valeur(
                json!({"ietf-restconf-monitoring:capabilities": {"capability": caps}}),
                format_sortie(requete),
                head,
            )
        }
        "/restconf/data/ietf-restconf-monitoring:restconf-state" => {
            let caps: Vec<Value> = capacites_restconf()
                .into_iter()
                .map(Value::String)
                .collect();
            reponse_valeur(
                json!({"ietf-restconf-monitoring:restconf-state":{"capabilities":{"capability":caps}}}),
                format_sortie(requete),
                head,
            )
        }
        _ if chemin.starts_with("/restconf/yang/") => {
            servir_schema(contexte, requete, chemin, head).await
        }
        _ => erreur_pour(
            requete,
            EtiquetteErreur::InvalidValue,
            "ressource de découverte inconnue",
        ),
    }
}

fn parametres_decouverte_valides(query: &str) -> bool {
    if query.len() > 8192 {
        return false;
    }
    let mut depth = false;
    let mut fields = false;
    for part in query.split('&') {
        let Some((name, value)) = part.split_once('=') else {
            return false;
        };
        match name {
            "depth" if !depth => {
                depth = true;
                if value != "unbounded" {
                    match value.parse::<u16>() {
                        Ok(n) if n > 0 => {}
                        _ => return false,
                    }
                }
            }
            "fields" if !fields => {
                fields = true;
                if value.is_empty()
                    || value.len() > 4096
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_:/.(),;%".contains(&b))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

/// Construit le document XRD avec son unique lien RESTCONF.
pub fn host_meta() -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><XRD xmlns=\"http://docs.oasis-open.org/ns/xri/xrd-1.0\"><Link rel=\"restconf\" href=\"{RACINE_RESTCONF}\" type=\"application/yang-data+json\"/></XRD>"
    )
}

/// Capacités RESTCONF annoncées. Les paramètres `depth` et `fields` sont pris en charge par WP413.
pub fn capacites_restconf() -> Vec<String> {
    [
        "urn:ietf:params:restconf:capability:depth:1.0",
        "urn:ietf:params:restconf:capability:fields:1.0",
        "urn:ietf:params:restconf:capability:with-defaults:1.0",
        "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

async fn servir_schema(
    contexte: &ContextePortes,
    requete: &RequeteRestconf,
    chemin: &str,
    head: bool,
) -> ReponseRestconf {
    let ident = chemin.trim_start_matches("/restconf/yang/");
    let decoded = decode_segment(ident);
    let Some((nom, revision)) = decoded else {
        return erreur_pour(
            requete,
            EtiquetteErreur::InvalidValue,
            "identifiant de schéma invalide",
        );
    };
    let schema = contexte.coeur.schema_serveur();
    let Some(module) = schema.module_ref(&nom).filter(|m| {
        revision
            .as_deref()
            .is_none_or(|r| m.revision.as_deref() == Some(r))
    }) else {
        let mut rep = erreur_pour(
            requete,
            EtiquetteErreur::InvalidValue,
            "module de schéma absent",
        );
        rep.statut = 404;
        return rep;
    };
    if !schema_servi(module) {
        return erreur_pour(
            requete,
            EtiquetteErreur::AccessDenied,
            "texte YANG non distribué",
        );
    }
    match tokio::time::timeout(
        Duration::from_secs(5),
        contexte
            .coeur
            .source_module(&nom, module.revision.as_deref()),
    )
    .await
    {
        Ok(Ok(source)) => reponse_texte(200, "application/yang", source, head),
        Ok(Err(_)) | Err(_) => erreur_pour(
            requete,
            EtiquetteErreur::InvalidValue,
            "source YANG indisponible",
        ),
    }
}

fn decode_segment(ident: &str) -> Option<(String, Option<String>)> {
    if ident.len() > 512 || ident.contains('/') {
        return None;
    }
    let ident = ident.strip_suffix(".yang").unwrap_or(ident);
    let (nom, rev) = ident
        .split_once('@')
        .map_or((ident, None), |(n, r)| (n, Some(r)));
    if nom.is_empty()
        || !nom
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    if let Some(r) = rev
        && (r.len() != 10
            || !r.bytes().enumerate().all(|(i, b)| {
                if i == 4 || i == 7 {
                    b == b'-'
                } else {
                    b.is_ascii_digit()
                }
            }))
    {
        return None;
    }
    Some((nom.to_owned(), rev.map(str::to_owned)))
}

fn modules_state(schema: &ContexteYang) -> Value {
    let modules: Vec<Value> = schema
        .modules_ref()
        .iter()
        .map(|m| {
            let sub: Vec<Value> = m.sous_modules.iter().map(|(n, r)| { let mut v = json!({"name":n}); if let Some(r) = r { v["revision"] = json!(r); } v }).collect();
            let deviations: Vec<Value> = m.deviations.iter().filter(|name| *name != &m.nom)
                .filter_map(|name| schema.module_ref(name).map(|d| { let mut v = json!({"name":d.nom}); if let Some(r) = &d.revision { v["revision"] = json!(r); } v })).collect();
            let mut value = json!({"name":m.nom,"namespace":m.espace_de_noms,"conformance-type":if m.implemente {"implement"} else {"import"},"submodule":sub,"deviation":deviations,"feature":m.fonctionnalites_actives});
            if let Some(revision) = &m.revision { value["revision"] = json!(revision); }
            if schema_servi(m) {
                value["schema"] = json!(format!("/restconf/yang/{}{}",m.nom,m.revision.as_ref().map(|r|format!("@{r}")).unwrap_or_default()));
            }
            value
        })
        .collect();
    json!({"module-set-id": schema.empreinte().to_string(), "module": modules})
}

fn yang_library(schema: &ContexteYang) -> Value {
    let modules: Vec<Value> = schema
        .bibliotheque()
        .entrees()
        .iter()
        .map(|m| {
            let mut value =
                json!({"name":m.nom,"namespace":m.espace_de_noms,"feature":m.fonctionnalites});
            if let Some(revision) = &m.revision {
                value["revision"] = json!(revision);
            }
            let dev: Vec<&str> = m
                .deviations
                .iter()
                .filter(|d| *d != &m.nom)
                .map(String::as_str)
                .collect();
            if !dev.is_empty() {
                value["deviation"] = json!(dev);
            }
            value
        })
        .collect();
    let id = schema.empreinte().to_string();
    json!({"content-id":id,"module-set":[{"name":"nos-server","module":modules}],"schema":[{"name":"nos-server-schema","module-set":["nos-server"]}],"datastore":[{"name":"ietf-datastores:running","schema":"nos-server-schema"},{"name":"ietf-datastores:candidate","schema":"nos-server-schema"}]})
}

fn schema_servi(m: &InfoModule) -> bool {
    m.nom.starts_with("ietf-") || m.nom == "ex" || m.nom.starts_with("ex-")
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

fn reponse_valeur(value: Value, format: FormatCorps, head: bool) -> ReponseRestconf {
    if format == FormatCorps::Json {
        let body = serde_json::to_vec(&value).unwrap_or_default();
        return ReponseRestconf {
            statut: 200,
            en_tetes: vec![
                ("Content-Type".into(), format.type_media().into()),
                ("Cache-Control".into(), "no-cache".into()),
            ],
            corps: if head { Vec::new() } else { body },
        };
    }
    let xml = valeur_xml(&value);
    ReponseRestconf {
        statut: 200,
        en_tetes: vec![
            ("Content-Type".into(), format.type_media().into()),
            ("Cache-Control".into(), "no-cache".into()),
        ],
        corps: if head { Vec::new() } else { xml.into_bytes() },
    }
}

fn valeur_xml(value: &Value) -> String {
    match value {
        Value::Object(map) => map
            .iter()
            .map(|(key, v)| {
                let (module, local) = key.split_once(':').unwrap_or(("", key));
                let ns = match module {
                    "ietf-restconf" => "urn:ietf:params:xml:ns:yang:ietf-restconf",
                    "ietf-yang-library" => "urn:ietf:params:xml:ns:yang:ietf-yang-library",
                    "ietf-restconf-monitoring" => {
                        "urn:ietf:params:xml:ns:yang:ietf-restconf-monitoring"
                    }
                    _ => "",
                };
                let attr = if ns.is_empty() {
                    String::new()
                } else {
                    format!(" xmlns=\"{}\"", escape_xml(ns))
                };
                xml_members(local, &attr, v)
            })
            .collect(),
        Value::Array(a) => a.iter().map(valeur_xml).collect(),
        Value::String(s) => escape_xml(s),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn xml_members(local: &str, attr: &str, value: &Value) -> String {
    match value {
        Value::Array(items) => items
            .iter()
            .map(|item| format!("<{local}{attr}>{}</{local}>", valeur_xml(item)))
            .collect(),
        _ => format!("<{local}{attr}>{}</{local}>", valeur_xml(value)),
    }
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn reponse_texte(statut: u16, media: &str, texte: String, head: bool) -> ReponseRestconf {
    ReponseRestconf {
        statut,
        en_tetes: vec![("Content-Type".into(), media.into())],
        corps: if head { Vec::new() } else { texte.into_bytes() },
    }
}
fn erreur_pour(req: &RequeteRestconf, tag: EtiquetteErreur, message: &str) -> ReponseRestconf {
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
        format_sortie(req),
    )
}
fn methode_interdite(req: &RequeteRestconf) -> ReponseRestconf {
    let mut r = erreur_pour(
        req,
        EtiquetteErreur::OperationNotSupported,
        "méthode HTTP interdite pour la découverte",
    );
    r.statut = 405;
    r.en_tetes
        .push(("Allow".into(), "GET, HEAD, OPTIONS".into()));
    r
}

#[cfg(test)]
mod tests {
    use super::{capacites_restconf, host_meta, modules_state, traiter, valeur_xml, yang_library};
    use crate::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use crate::restconf::donnees::{ReponseRestconf, RequeteRestconf};
    use crate::restconf::requete::MethodeHttp;
    use crate::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_data::arbre::ArbreDonnees;
    use nos_data::codec_json::ArbreOperation;
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::IdEquipement;
    use nos_yang::contexte::ConstructeurContexte;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct CoeurRefusLecture {
        schema: Arc<nos_yang::contexte::ContexteYang>,
        appels_autoriser: AtomicUsize,
    }

    fn echec<T: Send + 'static>() -> FuturCoeur<'static, T> {
        Box::pin(std::future::ready(Err(ErreurNord::Usage {
            message: "appel inattendu".into(),
        })))
    }

    impl Coeur for CoeurRefusLecture {
        fn schema_serveur(&self) -> Arc<nos_yang::contexte::ContexteYang> {
            Arc::clone(&self.schema)
        }
        fn schema_equipement(
            &self,
            _: &IdEquipement,
        ) -> FuturCoeur<'_, Arc<nos_yang::contexte::ContexteYang>> {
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
            _: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            echec()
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
            action: ActionAcces,
            _: &CibleNord,
        ) -> Result<(), ErreurNord> {
            assert_eq!(action, ActionAcces::Lecture);
            self.appels_autoriser.fetch_add(1, Ordering::SeqCst);
            Err(ErreurNord::Protocole {
                type_erreur: TypeErreur::Application,
                etiquette: EtiquetteErreur::AccessDenied,
                chemin: None,
                message: "lecture refusée".into(),
                app_tag: None,
                info: Vec::new(),
            })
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

    fn requete(uri: &str) -> RequeteRestconf {
        RequeteRestconf {
            methode: MethodeHttp::Get,
            uri: uri.into(),
            en_tetes: vec![("Accept".into(), "application/yang-data+json".into())],
            corps: Vec::new(),
            identite: Identite::nouvelle(
                "test",
                Methode::MotDePasse,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                Porte::Restconf,
            ),
        }
    }

    #[tokio::test]
    async fn le_coeur_factice_refuse_les_appels_hors_lecture_decouverte() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .compiler()
                .expect("schéma valide"),
        );
        let coeur = CoeurRefusLecture {
            schema,
            appels_autoriser: AtomicUsize::new(0),
        };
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
        let auth = AuthTest;
        assert!(
            auth.verifier_mot_de_passe("test", "placeholder", identite.adresse, Porte::Restconf)
                .is_err()
        );
        assert!(
            auth.verifier_cle_publique(
                "test",
                "ssh-ed25519 AAAA",
                identite.adresse,
                Porte::Restconf
            )
            .is_err()
        );
        assert!(
            auth.identite_depuis_certificat(&[], identite.adresse, Porte::Restconf)
                .is_err()
        );
        assert_eq!(coeur.appels_autoriser.load(Ordering::SeqCst), 0);
    }

    fn contexte(coeur: Arc<CoeurRefusLecture>) -> ContextePortes {
        ContextePortes::nouveau(coeur, Arc::new(AuthTest), LimitesPortes::default())
    }

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn lecture_de_la_racine_data_est_autorisee_avant_de_servir_la_bibliotheque() {
        let schema = ConstructeurContexte::nouveau()
            .compiler()
            .expect("schéma valide");
        let coeur = Arc::new(CoeurRefusLecture {
            schema: Arc::new(schema),
            appels_autoriser: AtomicUsize::new(0),
        });
        let ctx = contexte(Arc::clone(&coeur));
        for path in ["/restconf/data", "/restconf/data/"] {
            let reponse: ReponseRestconf = traiter(&ctx, &requete(path)).await;
            assert_eq!(reponse.statut, 403);
        }
        assert_eq!(coeur.appels_autoriser.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn erreur_decouverte_lit_accept_avec_casse_et_q() {
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .compiler()
                .expect("schéma valide"),
        );
        let coeur = Arc::new(CoeurRefusLecture {
            schema,
            appels_autoriser: AtomicUsize::new(0),
        });
        let ctx = contexte(coeur);
        let mut req = requete("/restconf/data");
        req.en_tetes[0].1 = "APPLICATION/YANG-DATA+XML; q=0.8".into();
        let xml = traiter(&ctx, &req).await;
        assert!(xml.en_tetes.iter().any(|(name, value)| name == "Content-Type" && value == "application/yang-data+xml"));
        req.en_tetes[0].1 = "application/yang-data+xml; q=0, application/yang-data+json".into();
        let json = traiter(&ctx, &req).await;
        assert!(
            json.en_tetes.iter().any(
                |(name, value)| name == "Content-Type" && value == "application/yang-data+json"
            )
        );
    }

    #[test]
    fn host_meta_contient_un_lien_et_annonce_les_capacites_prises_en_charge() {
        let h = host_meta();
        assert_eq!(h.matches("rel=\"restconf\"").count(), 1);
        let caps = capacites_restconf();
        assert!(caps.iter().any(|c| c.contains("defaults")));
        assert!(caps.iter().any(|c| c.ends_with(":depth:1.0")));
        assert!(caps.iter().any(|c| c.ends_with(":fields:1.0")));
    }

    #[test]
    fn content_id_est_stable_pour_un_schema() {
        let schema = ConstructeurContexte::nouveau()
            .compiler()
            .expect("schéma vide valide");
        let a = yang_library(&schema);
        let b = yang_library(&schema);
        assert_eq!(a["content-id"], b["content-id"]);
    }

    // exigence: RFC8525-4-MUST-2
    #[test]
    fn revisions_absentes_omises_et_xml_repete_les_entrees() {
        let schema = ConstructeurContexte::nouveau()
            .compiler()
            .expect("schéma vide valide");
        let state = modules_state(&schema);
        assert!(
            state["module"]
                .as_array()
                .is_some_and(|items| items.iter().all(|m| !m
                    .as_object()
                    .is_some_and(|o| o.get("revision").is_some_and(serde_json::Value::is_null))))
        );
        let xml = valeur_xml(
            &serde_json::json!({"ietf-restconf-monitoring:capabilities":{"capability":["a", "b"]}}),
        );
        assert_eq!(xml.matches("<capability>").count(), 2);
    }

    #[test]
    fn modules_state_annonce_les_fonctionnalites_et_l_url_du_module_ex() {
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(
                "module ex { namespace \"urn:ex\"; prefix ex; feature option; }",
                nos_yang::contexte::FormatSource::Yang,
            )
            .expect("module YANG valide")
            .activer_fonctionnalites("ex", &["option"])
            .compiler()
            .expect("fonctionnalité déclarée");
        let state = modules_state(&schema);
        let module = &state["module"][0];
        assert_eq!(module["feature"], serde_json::json!(["option"]));
        assert_eq!(module["schema"], "/restconf/yang/ex");
    }
}
