//! Tests d'acceptation verrouillés (WP414T) : découverte RESTCONF (`decouverte::traiter`) :
//! `host-meta`, ressource API, `yang-library-version`, `ietf-restconf-monitoring`, YANG library
//! (RFC 8525), `modules-state` (RFC 7895) et ressource de schéma.
//!
//! Écrits contre le CONTRAT FINAL de WP402 (§3 RESTCONF, « Découverte »). Banc en mémoire : un `Coeur`
//! de test dont le schéma du serveur est remplaçable (pour faire changer `content-id`) et dont
//! `source_module` refuse les modules « constructeur » (nom qui ne commence ni par `ex-` ni par
//! `ietf-`). Modèles YANG d'exemple écrits par le projet.
//!
//! Choix d'interprétation (détaillés dans `agentwork/reports/wp414t.md`) :
//! - les entrées attendues sont **dérivées** de `ContexteYang::modules()` (jamais un compte figé :
//!   la liste peut contenir des modules de plus) ;
//! - la YANG library et `modules-state` sont lues par `decouverte::traiter` sous
//!   `/restconf/data/ietf-yang-library:...` ; `GET /restconf/data` (R-10) est aussi appelé sur
//!   `decouverte::traiter`, comme le dit la spec du paquet ;
//! - une entrée porte `schema` exactement quand `Coeur::source_module` sert le module ; l'URL de la
//!   feuille, relative ou absolue, est suivie par son chemin.

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use nos_data::arbre::ArbreDonnees;
    use nos_data::codec_json::ArbreOperation;
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::restconf::decouverte::{self, VERSION_YANG_LIBRARY};
    use nos_north::restconf::donnees::{ReponseRestconf, RequeteRestconf};
    use nos_north::restconf::requete::MethodeHttp;
    use nos_north::tls::{
        Authentificateur, CibleNord, Coeur, ContextePortes, Datastore, EtatConfirmationNord,
        FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord, OptionsCommitNord,
        PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::IdEquipement;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use serde_json::Value;

    // ------------------------------------------------------------------ modèles YANG du banc

    const YANG_OPS: &str = r#"
module ex-ops {
  yang-version 1.1;
  namespace "urn:nos:test:ex-ops";
  prefix ex;
  revision 2026-01-10;
  rpc reset { description "Sans entrée ni sortie."; }
  container top {
    list item {
      key "nom";
      leaf nom { type string; }
      leaf etat { type string; }
    }
  }
}
"#;

    const YANG_DEVIATION: &str = r#"
module ex-ops-deviation {
  yang-version 1.1;
  namespace "urn:nos:test:ex-ops-deviation";
  prefix exd;
  import ex-ops { prefix ex; }
  revision 2026-02-01;
  deviation "/ex:top/ex:item/ex:etat" {
    deviate add { default "inconnu"; }
  }
}
"#;

    /// Module « constructeur » : son texte ne doit jamais être servi.
    const YANG_VENDOR: &str = r#"
module acme-eq {
  yang-version 1.1;
  namespace "urn:nos:test:acme-eq";
  prefix aeq;
  revision 2026-03-01;
  // TEXTE-CONSTRUCTEUR-A-NE-JAMAIS-SERVIR
  container reglages { leaf x { type string; } }
}
"#;

    const YANG_EXTRA: &str = r#"
module ex-extra {
  yang-version 1.1;
  namespace "urn:nos:test:ex-extra";
  prefix exx;
  revision 2026-04-01;
  container extra { leaf y { type string; } }
}
"#;

    const MARQUE_CONSTRUCTEUR: &str = "TEXTE-CONSTRUCTEUR-A-NE-JAMAIS-SERVIR";
    const JSON_JSON: &str = "application/yang-data+json";
    const JSON_XML: &str = "application/yang-data+xml";
    const BASE: &str = "/restconf/data/ietf-yang-library:";

    fn compiler(textes: &[&str]) -> Arc<ContexteYang> {
        let mut c = ConstructeurContexte::nouveau();
        for t in textes {
            c = c
                .ajouter_module_texte(t, FormatSource::Yang)
                .expect("module YANG du banc valide");
        }
        Arc::new(c.compiler().expect("contexte YANG du banc"))
    }

    fn schema_de_base() -> Arc<ContexteYang> {
        compiler(&[YANG_OPS, YANG_DEVIATION, YANG_VENDOR])
    }

    // ------------------------------------------------------------------ le cœur de test

    struct CoeurTest {
        serveur: Mutex<Arc<ContexteYang>>,
    }

    fn pret<T: Send + 'static>(r: Result<T, ErreurNord>) -> FuturCoeur<'static, T> {
        Box::pin(std::future::ready(r))
    }

    fn non_prevu<T: Send + 'static>() -> FuturCoeur<'static, T> {
        pret(Err(ErreurNord::Usage {
            message: "appel non prévu par ces tests".to_owned(),
        }))
    }

    fn servi_par_le_coeur(nom: &str) -> bool {
        nom.starts_with("ex-") || nom.starts_with("ietf-")
    }

    impl CoeurTest {
        fn schema(&self) -> Arc<ContexteYang> {
            match self.serveur.lock() {
                Ok(g) => Arc::clone(&g),
                Err(e) => Arc::clone(&e.into_inner()),
            }
        }

        fn remplacer_schema(&self, nouveau: Arc<ContexteYang>) {
            if let Ok(mut g) = self.serveur.lock() {
                *g = nouveau;
            }
        }
    }

    impl Coeur for CoeurTest {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            self.schema()
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            pret(Ok(self.schema()))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            pret(Ok(Vec::new()))
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
            _cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            pret(Ok(None))
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            _cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            pret(Ok(None))
        }

        fn preparer_plan(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            non_prevu()
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            non_prevu()
        }

        fn appliquer_plan(
            &self,
            _identite: &Identite,
            _plan: &PlanNord,
            _options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            non_prevu()
        }

        fn modifier_candidate(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn valider(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn poser_verrou(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn liberer_verrou(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
        ) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn session_terminee(&self, _session: u32) -> FuturCoeur<'_, ()> {
            pret(Ok(()))
        }

        fn tenant_verrou(&self, _datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            pret(Ok(None))
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            pret(Ok(None))
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            non_prevu()
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            _entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            non_prevu()
        }

        fn source_module(&self, nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            if servi_par_le_coeur(nom) {
                pret(Ok(format!("module {nom} {{ }}\n")))
            } else {
                pret(Err(ErreurNord::Protocole {
                    type_erreur: TypeErreur::Application,
                    etiquette: EtiquetteErreur::InvalidValue,
                    chemin: None,
                    message: "module non servi".to_owned(),
                    app_tag: None,
                    info: Vec::new(),
                }))
            }
        }

        fn historique(
            &self,
            _identite: &Identite,
            _limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            non_prevu()
        }
    }

    struct AuthentificateurTest;

    fn refus() -> ErreurNord {
        ErreurNord::Authentification {
            raison: "non utilisé".to_owned(),
        }
    }

    impl Authentificateur for AuthentificateurTest {
        fn verifier_mot_de_passe(
            &self,
            _nom: &str,
            _mot_de_passe: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus())
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus())
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus())
        }
    }

    // ------------------------------------------------------------------ aides

    struct Banc {
        coeur: Arc<CoeurTest>,
        contexte: ContextePortes,
    }

    fn banc_avec(schema: Arc<ContexteYang>) -> Banc {
        let coeur = Arc::new(CoeurTest {
            serveur: Mutex::new(schema),
        });
        let contexte = ContextePortes::nouveau(
            Arc::clone(&coeur) as Arc<dyn Coeur>,
            Arc::new(AuthentificateurTest),
            LimitesPortes::default(),
        );
        Banc { coeur, contexte }
    }

    fn banc() -> Banc {
        banc_avec(schema_de_base())
    }

    fn get(uri: &str, accept: &str) -> RequeteRestconf {
        RequeteRestconf {
            methode: MethodeHttp::Get,
            uri: uri.to_owned(),
            en_tetes: vec![("Accept".to_owned(), accept.to_owned())],
            corps: Vec::new(),
            identite: Identite::nouvelle(
                "alice",
                Methode::MotDePasse,
                IpAddr::from([192, 0, 2, 7]),
                Porte::Restconf,
            ),
        }
    }

    async fn lire(b: &Banc, uri: &str) -> ReponseRestconf {
        decouverte::traiter(&b.contexte, &get(uri, JSON_JSON)).await
    }

    fn en_tete<'a>(r: &'a ReponseRestconf, nom: &str) -> Option<&'a str> {
        r.en_tetes
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(nom))
            .map(|(_, v)| v.as_str())
    }

    fn json(r: &ReponseRestconf) -> Value {
        serde_json::from_slice(&r.corps).unwrap_or(Value::Null)
    }

    fn texte(r: &ReponseRestconf) -> String {
        String::from_utf8_lossy(&r.corps).into_owned()
    }

    /// Toutes les chaînes d'un document JSON.
    fn chaines(v: &Value, sortie: &mut Vec<String>) {
        match v {
            Value::String(s) => sortie.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|x| chaines(x, sortie)),
            Value::Object(o) => o.values().for_each(|x| chaines(x, sortie)),
            _ => {}
        }
    }

    /// Tous les noms de membres d'un document JSON.
    fn cles(v: &Value, sortie: &mut Vec<String>) {
        match v {
            Value::Array(a) => a.iter().for_each(|x| cles(x, sortie)),
            Value::Object(o) => {
                for (k, x) in o {
                    sortie.push(k.clone());
                    cles(x, sortie);
                }
            }
            _ => {}
        }
    }

    /// Les entrées de `modules-state/module`.
    async fn modules_state(b: &Banc) -> (Value, Vec<Value>) {
        let rep = lire(b, &format!("{BASE}modules-state")).await;
        assert_eq!(rep.statut, 200, "modules-state : {}", texte(&rep));
        let v = json(&rep);
        let ms = v
            .get("ietf-yang-library:modules-state")
            .cloned()
            .expect("membre ietf-yang-library:modules-state");
        let modules = ms
            .get("module")
            .and_then(Value::as_array)
            .cloned()
            .expect("liste module");
        (ms, modules)
    }

    /// Le contenu de `ietf-yang-library:yang-library`.
    async fn yang_library(b: &Banc) -> Value {
        let rep = lire(b, &format!("{BASE}yang-library")).await;
        assert_eq!(rep.statut, 200, "yang-library : {}", texte(&rep));
        json(&rep)
            .get("ietf-yang-library:yang-library")
            .cloned()
            .expect("membre ietf-yang-library:yang-library")
    }

    fn entree_nommee<'a>(modules: &'a [Value], nom: &str) -> Option<&'a Value> {
        modules
            .iter()
            .find(|m| m.get("name").and_then(Value::as_str) == Some(nom))
    }

    // ------------------------------------------------------------------ R-01 à R-03

    // exigence: RFC8040-3.1-MUST-2
    // exigence: NSO-NB-RCDECOUVERTE-01
    #[tokio::test]
    async fn decouverte_host_meta() {
        let b = banc();
        let rep = decouverte::traiter(
            &b.contexte,
            &get("/.well-known/host-meta", "application/xrd+xml"),
        )
        .await;
        assert_eq!(rep.statut, 200);
        assert!(
            en_tete(&rep, "Content-Type").is_some_and(|t| t.starts_with("application/xrd+xml")),
            "{:?}",
            en_tete(&rep, "Content-Type")
        );
        let t = texte(&rep);
        assert_eq!(
            t.matches("rel=\"restconf\"").count(),
            1,
            "un seul lien restconf : {t}"
        );
        assert!(t.contains("href=\"/restconf\""), "{t}");
        assert_eq!(t.matches("<Link ").count(), 1, "un seul lien : {t}");
    }

    // exigence: RFC8040-3.3-MUST-1
    // exigence: NSO-NB-RCRESSOURCE-05
    #[tokio::test]
    async fn decouverte_ressource_api() {
        let b = banc();
        let rep = lire(&b, "/restconf").await;
        assert_eq!(rep.statut, 200, "{}", texte(&rep));
        let v = json(&rep);
        let api = v
            .get("ietf-restconf:restconf")
            .and_then(Value::as_object)
            .expect("nom de premier niveau ietf-restconf:restconf");
        assert!(api.contains_key("data"), "{api:?}");
        assert!(api.contains_key("operations"), "{api:?}");
        assert_eq!(
            api.get("yang-library-version"),
            Some(&Value::from(VERSION_YANG_LIBRARY))
        );

        let rep = decouverte::traiter(&b.contexte, &get("/restconf", JSON_XML)).await;
        assert_eq!(rep.statut, 200);
        let t = texte(&rep);
        assert!(
            t.contains("<restconf xmlns=\"urn:ietf:params:xml:ns:yang:ietf-restconf\""),
            "{t}"
        );
        assert!(t.contains("<yang-library-version>"), "{t}");
    }

    // exigence: NSO-NB-RCRESSOURCE-05
    #[tokio::test]
    async fn decouverte_yang_library_version() {
        let b = banc();
        let rep = lire(&b, "/restconf/yang-library-version").await;
        assert_eq!(rep.statut, 200, "{}", texte(&rep));
        let v = json(&rep);
        let o = v.as_object().expect("objet JSON");
        assert_eq!(o.len(), 1, "{o:?}");
        let (nom, valeur) = o.iter().next().expect("un membre");
        assert!(nom.ends_with("yang-library-version"), "{nom}");
        assert_eq!(valeur, &Value::from("2019-01-04"));
        assert_eq!(VERSION_YANG_LIBRARY, "2019-01-04");
    }

    // ------------------------------------------------------------------ R-04

    // exigence: RFC8040-9-MUST-1
    // exigence: RFC8040-9.1-MUST-1
    // exigence: RFC8040-9.1-MUST-2
    // exigence: RFC8040-9.1.2-MUST-1
    // exigence: NSO-NB-RCDECOUVERTE-02
    #[tokio::test]
    async fn decouverte_capacites_restconf_state() {
        let b = banc();
        let rep = lire(
            &b,
            "/restconf/data/ietf-restconf-monitoring:restconf-state/capabilities",
        )
        .await;
        assert_eq!(rep.statut, 200, "{}", texte(&rep));
        let mut toutes = Vec::new();
        chaines(&json(&rep), &mut toutes);
        for attendue in [
            "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
            "urn:ietf:params:restconf:capability:depth:1.0",
            "urn:ietf:params:restconf:capability:fields:1.0",
            "urn:ietf:params:restconf:capability:with-defaults:1.0",
        ] {
            assert!(
                toutes.iter().any(|c| c == attendue),
                "capacité {attendue} absente : {toutes:?}"
            );
        }
        // Pas de capacité de J7 avant J7.
        assert!(
            toutes.iter().all(|c| !c.contains(":filter:")
                && !c.contains(":replay:")
                && !c.contains("start-time")),
            "{toutes:?}"
        );
    }

    // ------------------------------------------------------------------ R-05 à R-07

    // exigence: RFC8040-1.3-MUST-1
    // exigence: RFC8040-1.3-MUST-2
    // exigence: RFC8040-10-MUST-1
    // exigence: RFC8040-10.1-MUST-1
    // exigence: RFC7895-2.1.2-MUST-1
    #[tokio::test]
    async fn decouverte_modules_state() {
        let b = banc();
        let (ms, modules) = modules_state(&b).await;
        assert!(
            ms.get("module-set-id")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty()),
            "module-set-id présent : {ms}"
        );
        let attendus = b.coeur.schema().modules();
        assert!(attendus.len() >= 3, "le banc charge au moins trois modules");
        for m in &attendus {
            let revision = m.revision.clone().unwrap_or_default();
            let entrees: Vec<&Value> = modules
                .iter()
                .filter(|e| {
                    e.get("name").and_then(Value::as_str) == Some(m.nom.as_str())
                        && e.get("revision").and_then(Value::as_str).unwrap_or("") == revision
                })
                .collect();
            assert_eq!(
                entrees.len(),
                1,
                "une entrée par module et révision : {} {revision}",
                m.nom
            );
            let e = entrees[0];
            assert_eq!(
                e.get("namespace").and_then(Value::as_str),
                Some(m.espace_de_noms.as_str()),
                "{}",
                m.nom
            );
            let conformite = e.get("conformance-type").and_then(Value::as_str);
            let attendue = if m.implemente { "implement" } else { "import" };
            assert_eq!(conformite, Some(attendue), "{}", m.nom);
            let sous: Vec<&str> = e
                .get("submodule")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|s| s.get("name").and_then(Value::as_str))
                        .collect()
                })
                .unwrap_or_default();
            let attendus_sous: Vec<&str> = m.sous_modules.iter().map(|(n, _)| n.as_str()).collect();
            assert_eq!(sous, attendus_sous, "sous-modules de {}", m.nom);
        }
        let noms: BTreeSet<&str> = modules
            .iter()
            .filter_map(|e| e.get("name").and_then(Value::as_str))
            .collect();
        for nom in ["ex-ops", "ex-ops-deviation", "acme-eq"] {
            assert!(noms.contains(nom), "{nom} absent : {noms:?}");
        }
    }

    // exigence: RFC8525-4-MUST-2
    #[tokio::test]
    async fn decouverte_yang_library_datastores() {
        let b = banc();
        let yl = yang_library(&b).await;
        let ensembles = yl
            .get("module-set")
            .and_then(Value::as_array)
            .expect("module-set");
        assert_eq!(ensembles.len(), 1, "un module-set : {ensembles:?}");
        let schemas = yl.get("schema").and_then(Value::as_array).expect("schema");
        assert_eq!(schemas.len(), 1, "un schema : {schemas:?}");
        let nom_schema = schemas[0]
            .get("name")
            .and_then(Value::as_str)
            .expect("nom du schema");
        let datastores = yl
            .get("datastore")
            .and_then(Value::as_array)
            .expect("datastore");
        let noms: BTreeSet<&str> = datastores
            .iter()
            .filter_map(|d| d.get("name").and_then(Value::as_str))
            .collect();
        assert_eq!(
            noms,
            BTreeSet::from(["ietf-datastores:candidate", "ietf-datastores:running"]),
            "une entrée par datastore pris en charge (pas de startup)"
        );
        assert_eq!(datastores.len(), 2);
        assert!(
            datastores
                .iter()
                .all(|d| d.get("schema").and_then(Value::as_str) == Some(nom_schema)),
            "chaque datastore désigne le schema : {datastores:?}"
        );
    }

    // exigence: RFC8525-4-MUST-4
    #[tokio::test]
    async fn decouverte_deviation_presente() {
        let b = banc();
        let (_, modules) = modules_state(&b).await;
        let dev = entree_nommee(&modules, "ex-ops-deviation").expect("module de déviation listé");
        assert_eq!(
            dev.get("revision").and_then(Value::as_str),
            Some("2026-02-01")
        );

        // Le module dévié désigne sa déviation, avec nom et révision.
        let cible = entree_nommee(&modules, "ex-ops").expect("module dévié listé");
        let deviations = cible
            .get("deviation")
            .and_then(Value::as_array)
            .expect("liste deviation");
        assert!(
            deviations.iter().any(|d| {
                d.get("name").and_then(Value::as_str) == Some("ex-ops-deviation")
                    && d.get("revision").and_then(Value::as_str) == Some("2026-02-01")
            }),
            "{deviations:?}"
        );

        // Même chose dans la YANG library : le module de déviation est dans le module-set.
        let yl = yang_library(&b).await;
        let dans_ensemble = yl["module-set"][0]["module"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            entree_nommee(&dans_ensemble, "ex-ops-deviation").is_some(),
            "{dans_ensemble:?}"
        );
    }

    // exigence: RFC8525-4-MUST-1
    #[tokio::test]
    async fn decouverte_deviation_sans_autoreference() {
        let b = banc();
        let (_, modules) = modules_state(&b).await;
        for m in &modules {
            let nom = m.get("name").and_then(Value::as_str).unwrap_or_default();
            let deviations = m
                .get("deviation")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            assert!(
                deviations
                    .iter()
                    .all(|d| d.get("name").and_then(Value::as_str) != Some(nom)),
                "le module {nom} ne se dévie pas lui-même : {deviations:?}"
            );
        }
        let yl = yang_library(&b).await;
        let dans_ensemble = yl["module-set"][0]["module"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        for m in &dans_ensemble {
            let nom = m.get("name").and_then(Value::as_str).unwrap_or_default();
            let deviations = m
                .get("deviation")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let noms: Vec<&str> = deviations.iter().filter_map(|d| d.as_str()).collect();
            assert!(!noms.contains(&nom), "{nom} : {deviations:?}");
        }
    }

    // ------------------------------------------------------------------ R-08

    // exigence: RFC8525-3-MUST-1
    // exigence: RFC8525-4-MUST-3
    #[tokio::test]
    async fn decouverte_content_id_stable_et_change() {
        let b = banc();
        let id = |yl: &Value| {
            yl.get("content-id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .expect("content-id")
        };
        let premier = id(&yang_library(&b).await);
        assert!(!premier.is_empty());
        assert_eq!(
            premier,
            id(&yang_library(&b).await),
            "sans changement : identique"
        );

        // Un schéma recompilé avec les mêmes modules : même contenu, même identifiant.
        b.coeur.remplacer_schema(schema_de_base());
        assert_eq!(
            premier,
            id(&yang_library(&b).await),
            "mêmes modules : identique"
        );

        // Un module de plus : l'identifiant change.
        b.coeur.remplacer_schema(compiler(&[
            YANG_OPS,
            YANG_DEVIATION,
            YANG_VENDOR,
            YANG_EXTRA,
        ]));
        let apres = id(&yang_library(&b).await);
        assert_ne!(premier, apres, "un module ajouté change content-id");
        assert_eq!(
            apres,
            id(&yang_library(&b).await),
            "stable après le changement"
        );
    }

    // exigence: RFC7895-2.1.1-MUST-1
    #[tokio::test]
    async fn decouverte_module_set_id() {
        let b = banc();
        let id = |ms: &Value| {
            ms.get("module-set-id")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .expect("module-set-id")
        };
        let (ms1, _) = modules_state(&b).await;
        let (ms2, _) = modules_state(&b).await;
        assert_eq!(id(&ms1), id(&ms2), "sans changement : identique");

        b.coeur.remplacer_schema(compiler(&[
            YANG_OPS,
            YANG_DEVIATION,
            YANG_VENDOR,
            YANG_EXTRA,
        ]));
        let (ms3, modules) = modules_state(&b).await;
        assert_ne!(id(&ms1), id(&ms3), "l'ensemble des modules a changé");
        assert!(
            entree_nommee(&modules, "ex-extra").is_some(),
            "le nouveau module est listé"
        );
    }

    // ------------------------------------------------------------------ R-09

    /// Chemin d'une URL de la feuille `schema` (relative ou absolue).
    fn chemin_de_url(url: &str) -> String {
        match url.find("://") {
            Some(i) => {
                let apres = &url[i + 3..];
                match apres.find('/') {
                    Some(j) => apres[j..].to_owned(),
                    None => "/".to_owned(),
                }
            }
            None => url.to_owned(),
        }
    }

    // exigence: RFC8040-3.7-MUST-1
    #[tokio::test]
    async fn decouverte_schema_servi_iana_seulement() {
        let b = banc();
        let (_, modules) = modules_state(&b).await;

        // Module du projet : la feuille `schema` est présente et son URL rend le texte YANG.
        let ops = entree_nommee(&modules, "ex-ops").expect("ex-ops listé");
        let url = ops
            .get("schema")
            .and_then(Value::as_str)
            .expect("feuille schema de ex-ops");
        let rep =
            decouverte::traiter(&b.contexte, &get(&chemin_de_url(url), "application/yang")).await;
        assert_eq!(rep.statut, 200, "{url} : {}", texte(&rep));
        assert!(
            en_tete(&rep, "Content-Type").is_some_and(|t| t.starts_with("application/yang")),
            "{:?}",
            en_tete(&rep, "Content-Type")
        );
        assert_eq!(
            texte(&rep),
            "module ex-ops { }\n",
            "texte rendu par le cœur"
        );

        // Module constructeur : pas de feuille `schema`, texte jamais servi.
        let vendor = entree_nommee(&modules, "acme-eq").expect("acme-eq listé");
        assert!(
            vendor.get("schema").is_none(),
            "pas de schema pour un module constructeur : {vendor}"
        );
        let rep_ms = lire(&b, &format!("{BASE}modules-state")).await;
        assert!(!texte(&rep_ms).contains(MARQUE_CONSTRUCTEUR));

        // Même URL en remplaçant le nom du module : refusée, sans le texte.
        let autre = chemin_de_url(url).replace("ex-ops", "acme-eq");
        let rep = decouverte::traiter(&b.contexte, &get(&autre, "application/yang")).await;
        assert!(
            rep.statut == 404 || rep.statut == 403 || rep.statut == 400,
            "{autre} : {}",
            rep.statut
        );
        assert!(!texte(&rep).contains(MARQUE_CONSTRUCTEUR));
    }

    // ------------------------------------------------------------------ R-10

    // exigence: RFC8040-1.3-MUST-1
    #[tokio::test]
    async fn decouverte_yang_library_dans_data() {
        let b = banc();
        let rep = lire(&b, "/restconf/data").await;
        assert_eq!(rep.statut, 200, "{}", texte(&rep));
        let mut noms = Vec::new();
        cles(&json(&rep), &mut noms);
        assert!(
            noms.iter().any(|n| n == "ietf-yang-library:yang-library"),
            "la YANG library figure dans les données : {noms:?}"
        );
        assert!(
            noms.iter().any(|n| n == "ietf-yang-library:modules-state"),
            "modules-state aussi (RFC 8040 §10) : {noms:?}"
        );
    }
}
