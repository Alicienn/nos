//! Tests d'acceptation verrouillés (WP413T) : paramètres de requête RESTCONF de `nos-north`
//! (`content`, `depth`, `fields`, `exclude`, `insert`, `point`, `with-defaults`, RFC 8040 §4.8, §5.1,
//! RFC 6243).
//!
//! Écrits contre le contrat FINAL de WP402 (`restconf/requete.rs`, `restconf/donnees.rs`,
//! `restconf/decouverte.rs`, proposition § 3). Deux niveaux, comme le dit le paquet :
//!
//! - les cas d'**analyse** appellent `requete::analyser` seule (fonction pure) ;
//! - les cas d'**effet** passent par `donnees::traiter`, avec un cœur **en mémoire** (`CoeurFaux`) qui
//!   garde une configuration (`ArbreDonnees`) et un arbre d'état, applique les éditions des écritures
//!   (`preparer_plan` puis `appliquer_plan`, sans `candidate`) et rend le résultat tel quel. Aucun
//!   routeur, aucun réseau, aucun disque. Modèle YANG d'exemple écrit par le projet (`ex-req`).
//!
//! Écarts entre le texte du paquet et le contrat écrit (le contrat fait foi ; détails dans le rapport) :
//!
//! - `capacites()` et `capacite_defaults()` de `requete.rs` n'existent pas dans le contrat : la liste des
//!   capacités est `decouverte::capacites_restconf()` ; comme elle est déjà écrite (donc verte seule),
//!   les tests de capacités vérifient aussi que chaque paramètre annoncé est **accepté** par `analyser`
//!   (`RFC8040-4.8.9-MUST-9`, `NSO-NB-RCPARAM-09`) ;
//! - la doc de `analyser` dit « `exclude` et `fields` ensemble : permis » mais le paquet (Q-36) et
//!   `NSO-NB-RCERREUR-02` exigent une erreur : les tests exigent l'erreur ;
//! - `analyser` n'a pas de schéma : un nœud de `fields` absent du schéma (Q-32) ne peut être refusé que
//!   par `traiter` ; il est donc testé par `traiter` ;
//! - les insertions (Q-40 à Q-47) vérifient l'analyse **et** l'effet (écriture, WP414).

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, MutexGuard};

    use nos_data::arbre::{ArbreDonnees, IdDatastore};
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_json::ArbreOperation;
    use nos_data::defauts::ModeDefauts;
    use nos_data::diff::Difference;
    use nos_data::fusion::{Edition, OperationParDefaut, appliquer_edition};
    use nos_north::erreurs::{ErreurNord, SituationHttp, statut_http};
    use nos_north::restconf::decouverte::capacites_restconf;
    use nos_north::restconf::donnees::{ReponseRestconf, RequeteRestconf, traiter};
    use nos_north::restconf::requete::{
        Contenu, ElementChamps, GenreCible, MethodeHttp, ParametresRequete, PositionInsertion,
        analyser,
    };
    use nos_north::tls::{
        ActionAcces, Authentificateur, CibleNord, Coeur, ContextePortes, Datastore,
        EtatConfirmationNord, FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord,
        OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::{IdEquipement, NumeroCommit};
    use nos_txn::plan::{CibleModification, EmpreintePlan, Plan};
    use nos_txn::suivi::IdTransaction;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::prelude::{ProptestConfig, prop_assert, proptest};
    use serde_json::Value;

    // ------------------------------------------------------------------ modèle d'exemple

    /// Modèle écrit pour ces tests : leaf à `default` (écrite et jamais écrite), leaf `config false`
    /// (avec et sans `default`), container `config false`, list `ordered-by user`, list
    /// `ordered-by system`, leaf-list `ordered-by user`, containers imbriqués sur 4 niveaux.
    const MODELE: &str = r#"
module ex-req {
  yang-version 1.1;
  namespace "urn:nos:test:requete";
  prefix er;
  container top {
    leaf name { type string; }
    leaf mtu { type uint16; default 1500; }
    leaf delai { type uint8; default 30; }
    leaf descr { type string; }
    leaf etat { config false; type string; default "up"; }
    leaf compteur { config false; type uint32; }
    container stats { config false; leaf rx { type uint32; } }
    container niveau1 {
      leaf a1 { type string; }
      container niveau2 {
        leaf a2 { type string; }
        container niveau3 { leaf a3 { type string; } }
      }
    }
    list item {
      key name;
      ordered-by user;
      leaf name { type string; }
      leaf val { type uint32; }
    }
    list sys { key name; leaf name { type string; } }
    leaf-list tag { type string; ordered-by user; }
  }
}
"#;

    const JSON: &str = "application/yang-data+json";
    const XML: &str = "application/yang-data+xml";
    const NS_DEFAUT_XML: &str = "urn:ietf:params:xml:ns:netconf:default:1.0";
    const ATTRIBUT_DEFAUT_JSON: &str = "ietf-netconf-with-defaults:default";

    fn schema() -> Arc<ContexteYang> {
        let b = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODELE, FormatSource::Yang)
            .expect("module ex-req");
        Arc::new(b.compiler().expect("compilation du schéma de test"))
    }

    fn ch(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin de test")
    }

    fn txt(a: &mut ArbreDonnees, chemin: &str, valeur: &str) {
        a.definir_texte(&ch(chemin), valeur).expect(chemin);
    }

    /// Configuration et état de départ. `mtu` est écrite **à sa valeur par défaut** ; `delai` n'est
    /// jamais écrite ; `etat` (config false, défaut `up`) est présente dans l'état à sa valeur par
    /// défaut.
    fn donnees_initiales(schema: &Arc<ContexteYang>) -> (ArbreDonnees, ArbreDonnees) {
        let mut c = ArbreDonnees::nouveau(Arc::clone(schema));
        txt(&mut c, "/ex-req:top/name", "r1");
        txt(&mut c, "/ex-req:top/mtu", "1500");
        txt(&mut c, "/ex-req:top/descr", "d");
        txt(&mut c, "/ex-req:top/niveau1/a1", "x1");
        txt(&mut c, "/ex-req:top/niveau1/niveau2/a2", "x2");
        txt(&mut c, "/ex-req:top/niveau1/niveau2/niveau3/a3", "x3");
        txt(&mut c, "/ex-req:top/item[name='a']/val", "1");
        txt(&mut c, "/ex-req:top/item[name='b']/val", "2");
        txt(&mut c, "/ex-req:top/item[name='d']/val", "4");
        c.creer(&ch("/ex-req:top/sys[name='s1']")).expect("sys");
        c.creer(&ch("/ex-req:top/tag[.='x']")).expect("tag x");
        c.creer(&ch("/ex-req:top/tag[.='y']")).expect("tag y");
        let mut e = ArbreDonnees::nouveau(Arc::clone(schema));
        txt(&mut e, "/ex-req:top/etat", "up");
        txt(&mut e, "/ex-req:top/compteur", "5");
        txt(&mut e, "/ex-req:top/stats/rx", "7");
        (c, e)
    }

    /// Noms des entrées de `item`, dans l'ordre de l'arbre.
    fn noms_items(a: &ArbreDonnees) -> Vec<String> {
        let Some(top) = a.obtenir(&ch("/ex-req:top")) else {
            return Vec::new();
        };
        top.enfants()
            .iter()
            .filter(|e| e.nom() == "item")
            .filter_map(|e| {
                e.enfants()
                    .iter()
                    .find(|c| c.nom() == "name")
                    .and_then(|c| c.valeur().map(|v| v.canonique()))
            })
            .collect()
    }

    /// Valeurs de la liste de feuilles `tag`, dans l'ordre de l'arbre.
    fn valeurs_tags(a: &ArbreDonnees) -> Vec<String> {
        let Some(top) = a.obtenir(&ch("/ex-req:top")) else {
            return Vec::new();
        };
        top.enfants()
            .iter()
            .filter(|e| e.nom() == "tag")
            .filter_map(|e| e.valeur().map(|v| v.canonique()))
            .collect()
    }

    // ------------------------------------------------------------------ cœur en mémoire

    struct EtatFaux {
        config: ArbreDonnees,
        etat: ArbreDonnees,
        attente: Option<ArbreDonnees>,
    }

    struct CoeurFaux {
        schema: Arc<ContexteYang>,
        etat: Mutex<EtatFaux>,
    }

    fn inutilise<T>() -> FuturCoeur<'static, T> {
        Box::pin(async {
            Err(ErreurNord::Usage {
                message: "non utilisé par ces tests".to_owned(),
            })
        })
    }

    fn extraire_cible(arbre: &ArbreDonnees, cible: &CibleNord) -> Option<ArbreDonnees> {
        match cible {
            CibleNord::Equipement { .. } => None,
            CibleNord::Serveur(c) => {
                if c.est_racine() {
                    Some(arbre.clone())
                } else {
                    arbre
                        .obtenir(c)
                        .map(|_| arbre.extraire(std::slice::from_ref(c)))
                }
            }
        }
    }

    impl CoeurFaux {
        fn nouveau() -> CoeurFaux {
            let schema = schema();
            let (config, etat) = donnees_initiales(&schema);
            CoeurFaux {
                schema,
                etat: Mutex::new(EtatFaux {
                    config,
                    etat,
                    attente: None,
                }),
            }
        }

        fn verrou(&self) -> MutexGuard<'_, EtatFaux> {
            self.etat.lock().expect("verrou du cœur de test")
        }

        fn config(&self) -> ArbreDonnees {
            self.verrou().config.clone()
        }

        fn preparer(&self, modifications: &[ModificationNord]) -> Result<PlanNord, ErreurNord> {
            let mut etat = self.verrou();
            let mut copie = etat.config.clone();
            for m in modifications {
                match &m.cible {
                    CibleModification::Edition(e) => {
                        appliquer_edition(&mut copie, e, OperationParDefaut::Fusion)
                            .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
                    }
                    CibleModification::Voulue(b) => copie = b.clone(),
                }
            }
            etat.attente = Some(copie.clone());
            let empreinte = EmpreintePlan::depuis_octets([0; 32]);
            let plan = Plan {
                id: IdTransaction::nouveau(),
                equipement: IdEquipement::nouveau("serveur").expect("identifiant"),
                version_base: NumeroCommit(1),
                cible: IdDatastore::Running,
                difference: Difference::vide(Arc::clone(&self.schema)),
                voulue: copie,
                edition_envoyee: Edition::nouvelle(Arc::clone(&self.schema)),
                charge: Vec::new(),
                etapes: Vec::new(),
                empreinte,
                operation_defaut: OperationParDefaut::Fusion,
                empreinte_schema: self.schema.empreinte(),
                mode_defauts: ModeDefauts::Explicite,
            };
            Ok(PlanNord {
                plan,
                empreinte,
                equipements: Vec::new(),
                vide: false,
            })
        }
    }

    impl Coeur for CoeurFaux {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            Arc::clone(&self.schema)
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            inutilise()
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
            cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let r = extraire_cible(&self.verrou().config, cible);
            Box::pin(async move { Ok(r) })
        }

        fn lire_etat(
            &self,
            _identite: &Identite,
            cible: &CibleNord,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let r = extraire_cible(&self.verrou().etat, cible);
            Box::pin(async move { Ok(r) })
        }

        fn preparer_plan(
            &self,
            _identite: &Identite,
            modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, PlanNord> {
            let r = self.preparer(&modifications);
            Box::pin(async move { r })
        }

        fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
            inutilise()
        }

        fn appliquer_plan(
            &self,
            _identite: &Identite,
            plan: &PlanNord,
            _options: &OptionsCommitNord,
        ) -> FuturCoeur<'_, ResultatCommitNord> {
            let mut etat = self.verrou();
            if let Some(a) = etat.attente.take() {
                etat.config = a;
            }
            let r = ResultatCommitNord {
                transaction: plan.plan.id,
                version: None,
                plan_texte: None,
            };
            Box::pin(async move { Ok(r) })
        }

        fn modifier_candidate(
            &self,
            _identite: &Identite,
            _modifications: Vec<ModificationNord>,
        ) -> FuturCoeur<'_, ()> {
            inutilise()
        }

        fn valider(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
            inutilise()
        }

        fn poser_verrou(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
            inutilise()
        }

        fn liberer_verrou(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
        ) -> FuturCoeur<'_, ()> {
            inutilise()
        }

        fn session_terminee(&self, _session: u32) -> FuturCoeur<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn tenant_verrou(&self, _datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
            Box::pin(async { Ok(None) })
        }

        fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
            Box::pin(async { Ok(None) })
        }

        fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
            inutilise()
        }

        fn annuler_confirmation(
            &self,
            _identite: &Identite,
            _persist_id: Option<&str>,
        ) -> FuturCoeur<'_, ()> {
            inutilise()
        }

        fn executer_operation(
            &self,
            _identite: &Identite,
            _equipement: Option<&IdEquipement>,
            _entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            inutilise()
        }

        fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            inutilise()
        }

        fn historique(
            &self,
            _identite: &Identite,
            _limite: usize,
        ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
            Box::pin(async { Ok(Vec::new()) })
        }

        fn autoriser(
            &self,
            _identite: &Identite,
            _action: ActionAcces,
            _cible: &CibleNord,
        ) -> Result<(), ErreurNord> {
            Ok(())
        }
    }

    struct AuthFausse;

    fn refus_auth() -> ErreurNord {
        ErreurNord::Usage {
            message: "authentification non utilisée par ces tests".to_owned(),
        }
    }

    impl Authentificateur for AuthFausse {
        fn verifier_mot_de_passe(
            &self,
            _nom: &str,
            _mot_de_passe: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus_auth())
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus_auth())
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(refus_auth())
        }
    }

    struct Banc {
        coeur: Arc<CoeurFaux>,
        contexte: ContextePortes,
    }

    fn banc() -> Banc {
        let coeur = Arc::new(CoeurFaux::nouveau());
        let contexte = ContextePortes::nouveau(
            Arc::clone(&coeur) as Arc<dyn Coeur>,
            Arc::new(AuthFausse),
            LimitesPortes::default(),
        );
        Banc { coeur, contexte }
    }

    fn identite() -> Identite {
        Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::from([192, 0, 2, 7]),
            Porte::Restconf,
        )
    }

    impl Banc {
        async fn envoyer(
            &self,
            methode: MethodeHttp,
            uri: &str,
            corps: Option<&str>,
            accept: &str,
        ) -> ReponseRestconf {
            let mut en_tetes = vec![("Accept".to_owned(), accept.to_owned())];
            if corps.is_some() {
                en_tetes.push(("Content-Type".to_owned(), JSON.to_owned()));
            }
            let requete = RequeteRestconf {
                methode,
                uri: uri.to_owned(),
                en_tetes,
                corps: corps.map(|c| c.as_bytes().to_vec()).unwrap_or_default(),
                identite: identite(),
            };
            traiter(&self.contexte, &requete).await
        }

        async fn get(&self, uri: &str) -> ReponseRestconf {
            self.envoyer(MethodeHttp::Get, uri, None, JSON).await
        }

        async fn get_xml(&self, uri: &str) -> ReponseRestconf {
            self.envoyer(MethodeHttp::Get, uri, None, XML).await
        }

        async fn post(&self, uri: &str, corps: &str) -> ReponseRestconf {
            self.envoyer(MethodeHttp::Post, uri, Some(corps), JSON)
                .await
        }

        async fn put(&self, uri: &str, corps: &str) -> ReponseRestconf {
            self.envoyer(MethodeHttp::Put, uri, Some(corps), JSON).await
        }
    }

    // ------------------------------------------------------------------ aides de lecture

    fn texte(r: &ReponseRestconf) -> String {
        String::from_utf8_lossy(&r.corps).into_owned()
    }

    fn ok(r: &ReponseRestconf) {
        assert_eq!(r.statut, 200, "corps : {}", texte(r));
    }

    fn json(r: &ReponseRestconf) -> Value {
        serde_json::from_slice(&r.corps)
            .unwrap_or_else(|e| panic!("corps JSON illisible ({e}) : {}", texte(r)))
    }

    /// L'objet du conteneur `top` d'une réponse de `GET /restconf/data/ex-req:top`.
    fn top(r: &ReponseRestconf) -> Value {
        ok(r);
        json(r)
            .get("ex-req:top")
            .cloned()
            .unwrap_or_else(|| panic!("pas de membre ex-req:top : {}", texte(r)))
    }

    fn a(v: &Value, cle: &str) -> bool {
        v.get(cle).is_some()
    }

    fn contient_nom(r: &ReponseRestconf, nom: &str) -> bool {
        texte(r).contains(&format!("\"{nom}\""))
    }

    fn etiquette(r: &ReponseRestconf) -> String {
        json(r)["ietf-restconf:errors"]["error"][0]["error-tag"]
            .as_str()
            .unwrap_or("")
            .to_owned()
    }

    fn est_erreur_400(r: &Result<ParametresRequete, ErreurNord>) -> bool {
        match r {
            Err(ErreurNord::Protocole { etiquette, .. }) => {
                statut_http(*etiquette, SituationHttp::Generale) == 400
            }
            _ => false,
        }
    }

    fn analyse_get(requete: &str) -> Result<ParametresRequete, ErreurNord> {
        analyser(requete, MethodeHttp::Get, GenreCible::Donnees)
    }

    fn refus_get(requete: &str) {
        let r = analyse_get(requete);
        assert!(est_erreur_400(&r), "« {requete} » doit donner 400 : {r:?}");
    }

    fn refus(requete: &str, methode: MethodeHttp, genre: GenreCible) {
        let r = analyser(requete, methode, genre);
        assert!(
            est_erreur_400(&r),
            "« {requete} » ({methode:?}, {genre:?}) doit donner 400 : {r:?}"
        );
    }

    fn accepte_get(requete: &str) -> ParametresRequete {
        match analyse_get(requete) {
            Ok(p) => p,
            Err(e) => panic!("« {requete} » doit être accepté : {e:?}"),
        }
    }

    fn ec(chemin: &[&str], sous: Vec<ElementChamps>) -> ElementChamps {
        ElementChamps {
            chemin: chemin.iter().map(|s| (*s).to_owned()).collect(),
            sous,
        }
    }

    /// Noms des balises XML de nom local `element` (préfixe ignoré), texte complet de chaque balise
    /// ouvrante.
    fn balises_xml(xml: &str, element: &str) -> Vec<String> {
        xml.split('<')
            .skip(1)
            .filter_map(|morceau| morceau.split_once('>').map(|(balise, _)| balise))
            .filter(|balise| {
                let nom = balise
                    .split(|c: char| c.is_whitespace() || c == '/')
                    .next()
                    .unwrap_or("");
                nom.rsplit(':').next() == Some(element)
            })
            .map(str::to_owned)
            .collect()
    }

    /// Préfixes liés à l'espace de noms de l'attribut `default` de RFC 6243.
    fn prefixes_defaut(xml: &str) -> Vec<String> {
        xml.split("xmlns:")
            .skip(1)
            .filter_map(|reste| {
                let (prefixe, suite) = reste.split_once('=')?;
                let suite = suite.trim_start_matches(['"', '\'']);
                suite.starts_with(NS_DEFAUT_XML).then(|| prefixe.to_owned())
            })
            .collect()
    }

    fn balise_marquee_defaut(xml: &str, balise: &str) -> bool {
        prefixes_defaut(xml).iter().any(|p| {
            balise.contains(&format!("{p}:default=\"true\""))
                || balise.contains(&format!("{p}:default='true'"))
        })
    }

    // ================================================================== règles générales (§4.8, §5.1)

    #[test]
    fn requete_parametre_double_400() {
        // exigence: RFC8040-4.8-MUST-1
        refus_get("depth=1&depth=2");
        refus_get("depth=1&depth=1");
        refus_get("content=all&content=config");
        refus_get("fields=name&fields=mtu");
        refus_get("with-defaults=trim&with-defaults=trim");
        refus(
            "insert=first&insert=last",
            MethodeHttp::Post,
            GenreCible::Donnees,
        );
        // un paramètre unique reste accepté
        assert_eq!(accepte_get("depth=2").profondeur, Some(2));
    }

    #[test]
    fn requete_parametre_inconnu_400() {
        // exigence: RFC8040-4.8-MUST-2
        refus_get("foo=1");
        refus_get("foo");
        refus_get("depth=1&foo=1");
        refus_get("foo=1&depth=1");
        refus("foo=1", MethodeHttp::Post, GenreCible::Donnees);
        refus("foo=1", MethodeHttp::Get, GenreCible::Decouverte);
        assert_eq!(accepte_get("content=config").contenu, Contenu::Config);
    }

    #[test]
    fn requete_parametre_interdit_pour_la_methode() {
        // exigence: RFC8040-4.8-MUST-2
        // paramètre connu mais interdit pour la méthode
        refus("insert=first", MethodeHttp::Get, GenreCible::Donnees);
        refus("insert=first", MethodeHttp::Head, GenreCible::Donnees);
        refus(
            "point=/restconf/data/ex-req:top/item=a",
            MethodeHttp::Get,
            GenreCible::Donnees,
        );
        refus("depth=1", MethodeHttp::Put, GenreCible::Donnees);
        refus("depth=1", MethodeHttp::Delete, GenreCible::Donnees);
        refus("content=config", MethodeHttp::Delete, GenreCible::Donnees);
        refus("with-defaults=trim", MethodeHttp::Put, GenreCible::Donnees);
        // les ressources de découverte n'acceptent que depth et fields
        refus("content=all", MethodeHttp::Get, GenreCible::Decouverte);
        refus(
            "with-defaults=trim",
            MethodeHttp::Get,
            GenreCible::Decouverte,
        );
        refus("insert=first", MethodeHttp::Get, GenreCible::Decouverte);
        // contre-épreuve : les mêmes paramètres sont permis là où le contrat les permet
        assert!(analyser("insert=first", MethodeHttp::Post, GenreCible::Donnees).is_ok());
        assert!(analyser("insert=first", MethodeHttp::Put, GenreCible::Donnees).is_ok());
        assert!(
            analyser(
                "depth=2&fields=name",
                MethodeHttp::Get,
                GenreCible::Decouverte
            )
            .is_ok()
        );
        assert!(analyser("depth=2", MethodeHttp::Head, GenreCible::Donnees).is_ok());
    }

    #[tokio::test]
    async fn requete_parametres_de_flux_refuses() {
        // exigence: RFC8040-4.8-MUST-2
        refus_get("filter=/ex-req:top");
        refus_get("start-time=2024-01-01T00:00:00Z");
        refus_get("stop-time=2024-01-01T00:00:00Z");
        refus_get("depth=1&filter=x");
        // sur la ressource /restconf/data, la porte répond 400
        let b = banc();
        for q in [
            "filter=%2Fex-req%3Atop",
            "start-time=2024-01-01T00:00:00Z",
            "stop-time=2024-01-01T00:00:00Z",
        ] {
            let r = b.get(&format!("/restconf/data?{q}")).await;
            assert_eq!(r.statut, 400, "« {q} » : {}", texte(&r));
        }
    }

    #[test]
    fn requete_valeur_encodee_pourcent() {
        // exigence: RFC8040-5.1-MUST-2, RFC8040-5.1-MUST-3
        // `%2F` est décodé en `/` avant la lecture du chemin de `fields`
        assert_eq!(accepte_get("fields=a%2Fb"), accepte_get("fields=a/b"));
        assert_eq!(
            accepte_get("fields=a%2Fb").champs,
            Some(vec![ec(&["a", "b"], Vec::new())])
        );
        // `%3B` est un `;` (séparateur de sélecteurs)
        assert_eq!(accepte_get("fields=a%3Bb"), accepte_get("fields=a;b"));
        // `%31` est `1`
        assert_eq!(accepte_get("depth=%31").profondeur, Some(1));
        assert_eq!(accepte_get("content=%63onfig").contenu, Contenu::Config);
        // encodages invalides : 400
        refus_get("fields=a%zz");
        refus_get("depth=%zz");
        refus_get("fields=a%2");
        refus_get("fields=a%");
    }

    #[tokio::test]
    async fn requete_capacites_exactes() {
        // exigence: RFC8040-5.1-MUST-1, RFC8040-9.1.1-MUST-1, NSO-NB-RCPARAM-09
        let mut caps = capacites_restconf();
        caps.sort();
        let mut attendues: Vec<String> = [
            "urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit",
            "urn:ietf:params:restconf:capability:depth:1.0",
            "urn:ietf:params:restconf:capability:fields:1.0",
            "urn:ietf:params:restconf:capability:with-defaults:1.0",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        attendues.sort();
        assert_eq!(caps, attendues);
        // pas de capacité de flux avant J7
        for c in &caps {
            assert!(
                !c.contains("filter") && !c.contains("replay") && !c.contains("start-time"),
                "capacité annoncée trop tôt : {c}"
            );
        }
        // tout paramètre annoncé est accepté ; ceux qui ne sont pas annoncés sont refusés
        assert_eq!(accepte_get("depth=2").profondeur, Some(2));
        assert!(accepte_get("fields=name").champs.is_some());
        assert_eq!(
            accepte_get("with-defaults=trim").avec_defauts,
            Some(ModeDefauts::Reduire)
        );
        refus_get("filter=x");
        refus_get("start-time=2024-01-01T00:00:00Z");
        refus_get("replay");
    }

    // ================================================================== content (§4.8.1)

    #[tokio::test]
    async fn content_config() {
        // exigence: RFC8040-4.8.1-MUST-1, NSO-NB-RCPARAM-03
        assert_eq!(accepte_get("content=config").contenu, Contenu::Config);
        let b = banc();
        let t = top(&b.get("/restconf/data/ex-req:top?content=config").await);
        assert!(a(&t, "name") && a(&t, "mtu") && a(&t, "descr") && a(&t, "item"));
        assert!(a(&t, "niveau1"));
        for etat in ["etat", "compteur", "stats"] {
            assert!(
                !a(&t, etat),
                "donnée d'état « {etat} » avec content=config : {t}"
            );
        }
    }

    #[tokio::test]
    async fn content_nonconfig() {
        // exigence: RFC8040-4.8.1-MUST-1, NSO-NB-RCPARAM-03
        assert_eq!(accepte_get("content=nonconfig").contenu, Contenu::NonConfig);
        let b = banc();
        let t = top(&b.get("/restconf/data/ex-req:top?content=nonconfig").await);
        assert_eq!(t["compteur"].as_u64(), Some(5));
        assert_eq!(t["stats"]["rx"].as_u64(), Some(7));
        assert!(a(&t, "etat"));
        for conf in ["name", "mtu", "descr", "item", "niveau1", "tag", "sys"] {
            assert!(
                !a(&t, conf),
                "donnée de config « {conf} » avec content=nonconfig : {t}"
            );
        }
    }

    #[tokio::test]
    async fn content_all_et_absent() {
        // exigence: RFC8040-4.8.1-MUST-1, NSO-NB-RCPARAM-03
        assert_eq!(accepte_get("content=all").contenu, Contenu::Tout);
        assert_eq!(accepte_get("").contenu, Contenu::Tout);
        let b = banc();
        let tout = top(&b.get("/restconf/data/ex-req:top?content=all").await);
        let absent = top(&b.get("/restconf/data/ex-req:top").await);
        assert_eq!(tout, absent);
        for nom in ["name", "mtu", "item", "etat", "compteur", "stats"] {
            assert!(a(&tout, nom), "« {nom} » manque avec content=all : {tout}");
        }
    }

    #[test]
    fn content_valeur_inconnue_400() {
        // exigence: RFC8040-4.8-MUST-2, NSO-NB-RCPARAM-03
        refus_get("content=foo");
        refus_get("content=");
        refus_get("content=CONFIG");
        refus_get("content=config,nonconfig");
        assert_eq!(accepte_get("content=nonconfig").contenu, Contenu::NonConfig);
    }

    // ================================================================== depth (§4.8.2)

    #[tokio::test]
    async fn depth_1() {
        // exigence: NSO-NB-RCPARAM-04
        assert_eq!(accepte_get("depth=1").profondeur, Some(1));
        let b = banc();
        let r1 = b.get("/restconf/data/ex-req:top?depth=1").await;
        let t = top(&r1);
        // le container et ses enfants directs feuilles ; rien de plus profond
        assert!(a(&t, "name") && a(&t, "mtu") && a(&t, "descr"));
        for profond in ["a1", "a2", "a3"] {
            assert!(
                !contient_nom(&r1, profond),
                "« {profond} » avec depth=1 : {}",
                texte(&r1)
            );
        }
        // une profondeur de plus : les feuilles de niveau1 apparaissent, pas celles de niveau2
        let r2 = b.get("/restconf/data/ex-req:top?depth=2").await;
        ok(&r2);
        assert!(contient_nom(&r2, "a1"), "{}", texte(&r2));
        assert!(
            !contient_nom(&r2, "a2") && !contient_nom(&r2, "a3"),
            "{}",
            texte(&r2)
        );
        let r3 = b.get("/restconf/data/ex-req:top?depth=3").await;
        ok(&r3);
        assert!(
            contient_nom(&r3, "a1") && contient_nom(&r3, "a2"),
            "{}",
            texte(&r3)
        );
        assert!(!contient_nom(&r3, "a3"), "{}", texte(&r3));
    }

    #[tokio::test]
    async fn depth_unbounded() {
        // exigence: NSO-NB-RCPARAM-04
        assert_eq!(accepte_get("depth=unbounded").profondeur, None);
        assert_eq!(accepte_get("").profondeur, None);
        let b = banc();
        let r = b.get("/restconf/data/ex-req:top?depth=unbounded").await;
        let t = top(&r);
        assert_eq!(t["niveau1"]["niveau2"]["niveau3"]["a3"], "x3");
        assert_eq!(t, top(&b.get("/restconf/data/ex-req:top").await));
    }

    #[tokio::test]
    async fn depth_hors_bornes_400() {
        // exigence: NSO-NB-RCPARAM-04
        for valeur in [
            "0",
            "65536",
            "-1",
            "abc",
            "",
            "1.5",
            "unbounded1",
            "99999999999999999999",
        ] {
            refus_get(&format!("depth={valeur}"));
        }
        let b = banc();
        let r = b.get("/restconf/data/ex-req:top?depth=0").await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        let r = b.get("/restconf/data/ex-req:top?depth=65536").await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
    }

    #[tokio::test]
    async fn depth_65535_accepte() {
        // exigence: NSO-NB-RCPARAM-04
        assert_eq!(accepte_get("depth=65535").profondeur, Some(65535));
        let b = banc();
        let r = b.get("/restconf/data/ex-req:top?depth=65535").await;
        assert_eq!(top(&r), top(&b.get("/restconf/data/ex-req:top").await));
    }

    // ================================================================== fields (§4.8.3)

    #[tokio::test]
    async fn fields_sous_arbres() {
        // exigence: NSO-NB-RCPARAM-05
        assert_eq!(
            accepte_get("fields=a;b/c").champs,
            Some(vec![ec(&["a"], Vec::new()), ec(&["b", "c"], Vec::new())])
        );
        let b = banc();
        let t = top(&b
            .get("/restconf/data/ex-req:top?fields=name;niveau1/a1")
            .await);
        assert_eq!(t["name"], "r1");
        assert_eq!(t["niveau1"]["a1"], "x1");
        for autre in ["mtu", "descr", "item", "tag", "etat", "compteur", "stats"] {
            assert!(!a(&t, autre), "« {autre} » n'est pas sélectionné : {t}");
        }
        assert!(!a(&t["niveau1"], "niveau2"), "{t}");
    }

    #[tokio::test]
    async fn fields_selection_imbriquee() {
        // exigence: NSO-NB-RCPARAM-05
        assert_eq!(
            accepte_get("fields=x(y;z)").champs,
            Some(vec![ec(
                &["x"],
                vec![ec(&["y"], Vec::new()), ec(&["z"], Vec::new())]
            )])
        );
        assert_eq!(
            accepte_get("fields=a/b(c;d/e)").champs,
            Some(vec![ec(
                &["a", "b"],
                vec![ec(&["c"], Vec::new()), ec(&["d", "e"], Vec::new())]
            )])
        );
        let b = banc();
        let t = top(&b
            .get("/restconf/data/ex-req:top?fields=niveau1(a1;niveau2/a2)")
            .await);
        assert_eq!(t["niveau1"]["a1"], "x1");
        assert_eq!(t["niveau1"]["niveau2"]["a2"], "x2");
        assert!(!a(&t["niveau1"]["niveau2"], "niveau3"), "{t}");
        assert!(!a(&t, "name") && !a(&t, "mtu"), "{t}");
    }

    #[tokio::test]
    async fn fields_noeud_inexistant_400() {
        // exigence: NSO-NB-RCPARAM-05
        let b = banc();
        for q in [
            "fields=inexistant",
            "fields=niveau1/zzz",
            "fields=name;inexistant",
            "fields=niveau1(a1;zzz)",
        ] {
            let r = b.get(&format!("/restconf/data/ex-req:top?{q}")).await;
            assert_eq!(r.statut, 400, "« {q} » : {}", texte(&r));
        }
        let ok_r = b.get("/restconf/data/ex-req:top?fields=name").await;
        ok(&ok_r);
    }

    #[test]
    fn fields_parentheses_desequilibrees_400() {
        // exigence: NSO-NB-RCPARAM-05
        for valeur in ["a(b", "a(b;c", "a(b))", "a)", "a(b(c)", ")a(", "a((b))"] {
            refus_get(&format!("fields={valeur}"));
        }
        assert!(analyse_get("fields=a(b)").is_ok());
        assert!(analyse_get("fields=a(b(c))").is_ok());
    }

    #[tokio::test]
    async fn fields_et_depth_ensemble() {
        // exigence: NSO-NB-RCPARAM-05, NSO-NB-RCPARAM-04
        let p = accepte_get("fields=niveau1/niveau2/niveau3/a3&depth=2");
        assert_eq!(p.profondeur, Some(2));
        assert!(p.champs.is_some());
        let b = banc();
        // `fields` seul : a3 est rendu
        let seul = b
            .get("/restconf/data/ex-req:top?fields=niveau1/niveau2/niveau3/a3")
            .await;
        assert_eq!(top(&seul)["niveau1"]["niveau2"]["niveau3"]["a3"], "x3");
        // `depth` aussi s'applique : a3 est trop profond ; `fields` aussi : rien d'autre n'est rendu
        let les_deux = b
            .get("/restconf/data/ex-req:top?fields=niveau1/niveau2/niveau3/a3&depth=2")
            .await;
        ok(&les_deux);
        assert!(!contient_nom(&les_deux, "a3"), "{}", texte(&les_deux));
        assert!(!contient_nom(&les_deux, "name"), "{}", texte(&les_deux));
        // `depth` assez grand : même résultat que `fields` seul
        let large = b
            .get("/restconf/data/ex-req:top?fields=niveau1/niveau2/niveau3/a3&depth=65535")
            .await;
        assert_eq!(top(&large), top(&seul));
    }

    // ================================================================== exclude (NSO, NSO-NB-RCPARAM-06)

    #[tokio::test]
    async fn exclude_retire_sous_arbres() {
        // exigence: NSO-NB-RCPARAM-06
        let p = accepte_get("exclude=a;b/c");
        assert_eq!(
            p.exclure,
            Some(vec![ec(&["a"], Vec::new()), ec(&["b", "c"], Vec::new())])
        );
        assert!(p.champs.is_none());
        let b = banc();
        let t = top(&b
            .get("/restconf/data/ex-req:top?exclude=name;niveau1/niveau2")
            .await);
        assert!(!a(&t, "name"), "{t}");
        assert!(a(&t, "mtu") && a(&t, "descr") && a(&t, "item"), "{t}");
        assert_eq!(t["niveau1"]["a1"], "x1");
        assert!(!a(&t["niveau1"], "niveau2"), "{t}");
        // un joker retire tous les enfants ; un container sans présence disparaît aussi
        let t = top(&b.get("/restconf/data/ex-req:top?exclude=niveau1/*").await);
        assert!(!a(&t, "niveau1"), "{t}");
        assert!(a(&t, "name"), "{t}");
        // la cible n'est jamais retirée
        let r = b.get("/restconf/data/ex-req:top?exclude=*").await;
        ok(&r);
        assert!(a(&json(&r), "ex-req:top"), "{}", texte(&r));
    }

    #[tokio::test]
    async fn exclude_et_fields_400() {
        // exigence: NSO-NB-RCERREUR-02
        refus_get("exclude=a&fields=b");
        refus_get("fields=b&exclude=a");
        let b = banc();
        let r = b
            .get("/restconf/data/ex-req:top?fields=name&exclude=descr")
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert!(accepte_get("exclude=a").exclure.is_some());
        assert!(accepte_get("fields=a").champs.is_some());
    }

    // ================================================================== insert et point (§4.8.5, §4.8.6)

    const NOUVEL_ITEM: &str = r#"{"ex-req:item":[{"name":"c","val":3}]}"#;
    const POINT_B: &str = "/restconf/data/ex-req:top/item=b";
    const POINT_D: &str = "/restconf/data/ex-req:top/item=d";

    fn noms(b: &Banc) -> Vec<String> {
        noms_items(&b.coeur.config())
    }

    #[tokio::test]
    async fn insert_first() {
        // exigence: RFC8040-4.8.5-MUST-2, RFC8040-4.4.1-MUST-2
        let p = analyser("insert=first", MethodeHttp::Post, GenreCible::Donnees);
        assert_eq!(
            p.map(|p| p.insertion).ok(),
            Some(Some(PositionInsertion::Premier))
        );
        let b = banc();
        let r = b
            .post("/restconf/data/ex-req:top?insert=first", NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 201, "{}", texte(&r));
        assert_eq!(noms(&b), ["c", "a", "b", "d"]);
    }

    #[tokio::test]
    async fn insert_last() {
        // exigence: RFC8040-4.8.5-MUST-2
        let p = analyser("insert=last", MethodeHttp::Post, GenreCible::Donnees);
        assert_eq!(
            p.map(|p| p.insertion).ok(),
            Some(Some(PositionInsertion::Dernier))
        );
        let b = banc();
        let r = b
            .post("/restconf/data/ex-req:top?insert=last", NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 201, "{}", texte(&r));
        assert_eq!(noms(&b), ["a", "b", "d", "c"]);
    }

    #[tokio::test]
    async fn insert_after_point() {
        // exigence: RFC8040-4.8.6-MUST-1
        let q = format!("insert=after&point={POINT_B}");
        let p = analyser(&q, MethodeHttp::Post, GenreCible::Donnees);
        assert!(
            matches!(
                p.map(|p| p.insertion),
                Ok(Some(PositionInsertion::Apres(_)))
            ),
            "insert=after avec point doit donner PositionInsertion::Apres"
        );
        let b = banc();
        let r = b
            .post(&format!("/restconf/data/ex-req:top?{q}"), NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 201, "{}", texte(&r));
        assert_eq!(noms(&b), ["a", "b", "c", "d"]);
        // `before` : juste avant le point
        let q = format!("insert=before&point={POINT_D}");
        let p = analyser(&q, MethodeHttp::Post, GenreCible::Donnees);
        assert!(matches!(
            p.map(|p| p.insertion),
            Ok(Some(PositionInsertion::Avant(_)))
        ));
        let b = banc();
        let r = b
            .post(&format!("/restconf/data/ex-req:top?{q}"), NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 201, "{}", texte(&r));
        assert_eq!(noms(&b), ["a", "b", "c", "d"]);
    }

    #[tokio::test]
    async fn insert_before_sans_point_400() {
        // exigence: RFC8040-4.8.5-MUST-1
        refus("insert=before", MethodeHttp::Post, GenreCible::Donnees);
        refus("insert=after", MethodeHttp::Post, GenreCible::Donnees);
        refus("insert=before", MethodeHttp::Put, GenreCible::Donnees);
        // un point sans insert est aussi refusé
        refus(
            &format!("point={POINT_B}"),
            MethodeHttp::Post,
            GenreCible::Donnees,
        );
        let b = banc();
        let avant = b.coeur.config();
        let r = b
            .post("/restconf/data/ex-req:top?insert=before", NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert!(b.coeur.config() == avant, "rien ne doit être écrit");
    }

    #[tokio::test]
    async fn point_absent_400() {
        // exigence: RFC8040-4.8.6-MUST-1
        let b = banc();
        let avant = b.coeur.config();
        let q = "insert=after&point=/restconf/data/ex-req:top/item=zzz";
        let r = b
            .post(&format!("/restconf/data/ex-req:top?{q}"), NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert_eq!(etiquette(&r), "invalid-value");
        assert!(b.coeur.config() == avant, "rien ne doit être écrit");
    }

    #[tokio::test]
    async fn insert_sur_liste_systeme_400() {
        // exigence: RFC8040-4.8.5-MUST-1
        let b = banc();
        let avant = b.coeur.config();
        let r = b
            .post(
                "/restconf/data/ex-req:top?insert=first",
                r#"{"ex-req:sys":[{"name":"s2"}]}"#,
            )
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert!(b.coeur.config() == avant, "rien ne doit être écrit");
    }

    #[tokio::test]
    async fn put_insert_first_leaf_list() {
        // exigence: RFC8040-4.5-MUST-5
        let p = analyser("insert=first", MethodeHttp::Put, GenreCible::Donnees);
        assert_eq!(
            p.map(|p| p.insertion).ok(),
            Some(Some(PositionInsertion::Premier))
        );
        let b = banc();
        assert_eq!(valeurs_tags(&b.coeur.config()), ["x", "y"]);
        let r = b
            .put(
                "/restconf/data/ex-req:top/tag=z?insert=first",
                r#"{"ex-req:tag":["z"]}"#,
            )
            .await;
        assert_eq!(r.statut, 201, "{}", texte(&r));
        assert_eq!(valeurs_tags(&b.coeur.config()), ["z", "x", "y"]);
    }

    #[tokio::test]
    async fn insert_valeur_inconnue_400() {
        // exigence: RFC8040-4.8.5-MUST-1
        refus("insert=milieu", MethodeHttp::Post, GenreCible::Donnees);
        refus("insert=", MethodeHttp::Post, GenreCible::Donnees);
        refus("insert=FIRST", MethodeHttp::Post, GenreCible::Donnees);
        let b = banc();
        let avant = b.coeur.config();
        let r = b
            .post("/restconf/data/ex-req:top?insert=milieu", NOUVEL_ITEM)
            .await;
        assert_eq!(r.statut, 400, "{}", texte(&r));
        assert!(b.coeur.config() == avant, "rien ne doit être écrit");
    }

    // ================================================================== with-defaults (§4.8.9, RFC 6243)

    #[tokio::test]
    async fn with_defaults_capacite_basic_mode_explicit() {
        // exigence: RFC8040-9.1.2-MUST-1, RFC8040-9.1.2-MUST-3, RFC8040-9.1.2-MUST-6, RFC6243-4.1-MUST-1
        let caps = capacites_restconf();
        let defauts: Vec<&String> = caps
            .iter()
            .filter(|c| c.starts_with("urn:ietf:params:restconf:capability:defaults:1.0"))
            .collect();
        assert_eq!(
            defauts,
            ["urn:ietf:params:restconf:capability:defaults:1.0?basic-mode=explicit"]
        );
        // le mode de base annoncé est celui qui s'applique sans paramètre
        assert_eq!(accepte_get("").avec_defauts, None);
        let b = banc();
        let t = top(&b.get("/restconf/data/ex-req:top").await);
        assert!(a(&t, "mtu") && !a(&t, "delai"), "{t}");
    }

    #[tokio::test]
    async fn with_defaults_absent_mode_explicit() {
        // exigence: RFC8040-4.8.9-MUST-8, RFC6243-2.3.1-MUST-1
        assert_eq!(accepte_get("").avec_defauts, None);
        let b = banc();
        let t = top(&b.get("/restconf/data/ex-req:top").await);
        // la feuille écrite par le client à sa valeur par défaut est rapportée
        assert_eq!(t["mtu"].as_u64(), Some(1500));
        // la feuille jamais écrite n'apparaît pas
        assert!(!a(&t, "delai"), "{t}");
        assert_eq!(t["name"], "r1");
    }

    #[tokio::test]
    async fn with_defaults_report_all() {
        // exigence: RFC8040-4.8.9-MUST-1, RFC8040-4.8.9-MUST-2, RFC6243-3.1-MUST-1
        assert_eq!(
            accepte_get("with-defaults=report-all").avec_defauts,
            Some(ModeDefauts::RapporterTout)
        );
        let b = banc();
        let t = top(&b
            .get("/restconf/data/ex-req:top?with-defaults=report-all")
            .await);
        assert_eq!(t["mtu"].as_u64(), Some(1500));
        assert_eq!(t["delai"].as_u64(), Some(30));
        assert_eq!(t["etat"], "up");
        assert_eq!(t["name"], "r1");
        // aucune marque en `report-all`
        assert!(!a(&t, "@delai"), "{t}");
    }

    #[tokio::test]
    async fn with_defaults_trim() {
        // exigence: RFC8040-4.8.9-MUST-3, RFC6243-3.2-MUST-1, RFC6243-3.2-MUST-2
        assert_eq!(
            accepte_get("with-defaults=trim").avec_defauts,
            Some(ModeDefauts::Reduire)
        );
        let b = banc();
        let t = top(&b.get("/restconf/data/ex-req:top?with-defaults=trim").await);
        // écrite par le client à sa valeur par défaut : retirée quand même
        assert!(!a(&t, "mtu"), "{t}");
        // jamais écrite : absente
        assert!(!a(&t, "delai"), "{t}");
        // donnée d'état à sa valeur par défaut : retirée aussi
        assert!(!a(&t, "etat"), "{t}");
        // le reste est inchangé
        assert_eq!(t["name"], "r1");
        assert_eq!(t["compteur"].as_u64(), Some(5));
    }

    #[tokio::test]
    async fn with_defaults_explicit() {
        // exigence: RFC8040-4.8.9-MUST-4, RFC6243-3.3-MUST-1, RFC6243-3.3-MUST-2, RFC6243-3.3-MUST-3
        assert_eq!(
            accepte_get("with-defaults=explicit").avec_defauts,
            Some(ModeDefauts::Explicite)
        );
        let b = banc();
        let t = top(&b
            .get("/restconf/data/ex-req:top?with-defaults=explicit")
            .await);
        // écrite par le client à sa valeur par défaut : présente
        assert_eq!(t["mtu"].as_u64(), Some(1500));
        // jamais écrite : absente
        assert!(!a(&t, "delai"), "{t}");
        // donnée d'état à sa valeur par défaut : présente
        assert_eq!(t["etat"], "up");
    }

    #[tokio::test]
    async fn with_defaults_report_all_tagged() {
        // exigence: RFC8040-4.8.9-MUST-5, RFC8040-4.8.9-MUST-6, RFC8040-4.8.9-MUST-7, RFC6243-3.4-MUST-1
        assert_eq!(
            accepte_get("with-defaults=report-all-tagged").avec_defauts,
            Some(ModeDefauts::RapporterToutMarque)
        );
        let b = banc();
        // JSON : métadonnée `ietf-netconf-with-defaults:default` (RFC 7952), module imposé
        let t = top(&b
            .get("/restconf/data/ex-req:top?with-defaults=report-all-tagged")
            .await);
        assert_eq!(t["delai"].as_u64(), Some(30));
        assert_eq!(t["@delai"][ATTRIBUT_DEFAUT_JSON], true, "{t}");
        assert!(t["@delai"].as_object().is_some_and(|o| o.len() == 1), "{t}");
        // un nœud qui n'est pas un défaut n'est pas marqué
        assert_eq!(t["name"], "r1");
        assert!(
            t.get("@name")
                .is_none_or(|m| m.get(ATTRIBUT_DEFAUT_JSON).is_none()),
            "{t}"
        );
        // XML : attribut `default="true"` dans l'espace de noms de RFC 6243
        let r = b
            .get_xml("/restconf/data/ex-req:top?with-defaults=report-all-tagged")
            .await;
        ok(&r);
        let xml = texte(&r);
        assert!(xml.contains(NS_DEFAUT_XML), "espace de noms absent : {xml}");
        let delai = balises_xml(&xml, "delai");
        assert_eq!(delai.len(), 1, "{xml}");
        assert!(balise_marquee_defaut(&xml, &delai[0]), "{xml}");
        for balise in balises_xml(&xml, "name") {
            assert!(!balise_marquee_defaut(&xml, &balise), "{xml}");
        }
    }

    #[test]
    fn with_defaults_valeur_inconnue_400() {
        // exigence: RFC8040-4.8.9-MUST-10
        refus_get("with-defaults=autre");
        refus_get("with-defaults=");
        refus_get("with-defaults=TRIM");
        refus_get("with-defaults=report_all");
        assert_eq!(
            accepte_get("with-defaults=explicit").avec_defauts,
            Some(ModeDefauts::Explicite)
        );
    }

    #[tokio::test]
    async fn with_defaults_annonce_et_accepte() {
        // exigence: RFC8040-4.8.9-MUST-9
        let caps = capacites_restconf();
        assert!(
            caps.iter()
                .any(|c| c == "urn:ietf:params:restconf:capability:with-defaults:1.0"),
            "capacité with-defaults non annoncée : {caps:?}"
        );
        for mode in ["report-all", "trim", "explicit", "report-all-tagged"] {
            assert!(
                accepte_get(&format!("with-defaults={mode}"))
                    .avec_defauts
                    .is_some(),
                "mode {mode} refusé alors que le paramètre est annoncé"
            );
        }
        let b = banc();
        let r = b.get("/restconf/data/ex-req:top?with-defaults=trim").await;
        ok(&r);
    }

    #[tokio::test]
    async fn with_defaults_trim_get_direct_feuille() {
        // exigence: RFC8040-3.5.4-MUST-3
        let b = banc();
        // `delai` n'a jamais été écrite : le GET direct rend la valeur par défaut, même en `trim`
        for q in ["with-defaults=trim", "with-defaults=explicit", ""] {
            let r = b.get(&format!("/restconf/data/ex-req:top/delai?{q}")).await;
            ok(&r);
            assert_eq!(
                json(&r)["ex-req:delai"].as_u64(),
                Some(30),
                "« {q} » : {}",
                texte(&r)
            );
        }
    }

    // ================================================================== robustesse (fuzzing ciblé)

    const METHODES: [MethodeHttp; 7] = [
        MethodeHttp::Get,
        MethodeHttp::Head,
        MethodeHttp::Post,
        MethodeHttp::Put,
        MethodeHttp::Patch,
        MethodeHttp::Delete,
        MethodeHttp::Options,
    ];
    const GENRES: [GenreCible; 3] = [
        GenreCible::Donnees,
        GenreCible::Operation,
        GenreCible::Decouverte,
    ];

    proptest! {
        #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

        #[test]
        fn requete_chaines_aleatoires_sans_panique(
            requete in "[a-z0-9&;=()%/*.:_-]{0,80}",
            m in 0usize..7,
            g in 0usize..3,
        ) {
            // exigence: BRIEF-TEST-7
            let r = analyser(&requete, METHODES[m], GENRES[g]);
            prop_assert!(
                r.is_ok() || est_erreur_400(&r),
                "« {} » : ni Ok ni erreur 400 : {:?}", requete, r
            );
        }
    }

    #[test]
    fn fields_imbrique_10000_niveaux() {
        // exigence: BRIEF-TEST-7
        let profond = format!("fields={}a{}", "a(".repeat(10_000), ")".repeat(10_000));
        let r = analyse_get(&profond);
        assert!(
            est_erreur_400(&r),
            "10 000 niveaux : erreur bornée attendue, trouvé {:?}",
            r.is_ok()
        );
        // un chemin très long reste lui aussi borné (jamais de panique)
        let long = format!("fields={}", vec!["a"; 10_000].join("/"));
        let r = analyse_get(&long);
        assert!(r.is_ok() || est_erreur_400(&r));
        // une imbrication raisonnable reste acceptée
        assert!(analyse_get("fields=a(b(c(d)))").is_ok());
    }
}
