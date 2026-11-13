//! Tests d'acceptation verrouillés (WP414T) : RPC et actions RESTCONF (`operations::traiter`,
//! `operations::executer_action`).
//!
//! Écrits contre le CONTRAT FINAL de WP402 (`agentwork/propositions/contrats/WP402-contrat-j4-north.md`,
//! §3 RESTCONF) et celui de WP401 (§5 : entrées et sorties d'opérations). Banc en mémoire : un `Coeur`
//! de test (`CoeurTest`) **note chaque appel** à `executer_operation` (équipement, chemin de
//! l'opération, nombre de nœuds d'entrée) et rend des résultats préparés ; les portes sont appelées
//! directement, sans le routeur de WP427. Aucun réseau, aucun simulateur.
//!
//! Modèles YANG d'exemple écrits par le projet (`ex-ops`, `ncs` réduit, `ex-dev`) : aucun contenu
//! d'un constructeur ni de NSO.
//!
//! Choix d'interprétation (détaillés dans `agentwork/reports/wp414t.md`) :
//! - une action est appelée par `executer_action(contexte, requete, cible)` avec la cible
//!   `CibleNord::Serveur(chemin de l'action avec les clés)` (contrat de `donnees::creer`) ;
//! - une action sur une entrée de liste absente : le banc rend `None` à `lire_config` pour cette entrée
//!   ET une erreur `invalid-value` à `executer_operation` ; le test exige `404` + `invalid-value` sans
//!   imposer lequel des deux chemins la porte en prend l'initiative ;
//! - la sortie XML est demandée par `Accept: application/yang-data+xml` avec une entrée JSON ;
//! - le test de `sync-from` utilise l'équipement simulé **du banc** (valeur gardée par le `CoeurTest`),
//!   pas `nos-testkit` : les portes ne parlent qu'à la façade `Coeur`.

#[cfg(test)]
mod tests {
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex};

    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_json::{
        ArbreOperation, ContexteDecodageJson, OptionsDecodageJson, decoder_operation_json,
    };
    use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
    use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
    use nos_north::restconf::donnees::{self, ReponseRestconf, RequeteRestconf};
    use nos_north::restconf::operations;
    use nos_north::restconf::requete::MethodeHttp;
    use nos_north::tls::{
        Authentificateur, CibleNord, Coeur, ContextePortes, Datastore, EtatConfirmationNord,
        FuturCoeur, Identite, LimitesPortes, Methode, ModificationNord, OptionsCommitNord,
        PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
    };
    use nos_store::historique::ResumeCommit;
    use nos_store::moteur::IdEquipement;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use proptest::prelude::{
        Just, ProptestConfig, Strategy, TestCaseError, any, prop_assert, prop_oneof,
    };
    use proptest::proptest;
    use serde_json::Value;

    // ------------------------------------------------------------------ modèles YANG du banc

    const YANG_OPS: &str = r#"
module ex-ops {
  yang-version 1.1;
  namespace "urn:nos:test:ex-ops";
  prefix ex;
  revision 2026-01-10;

  rpc reset {
    description "Sans entrée ni sortie.";
  }
  rpc calculer {
    description "Entrée obligatoire et sortie.";
    input {
      leaf valeur { type uint8; mandatory true; }
      leaf etiquette { type string; }
    }
    output {
      leaf resultat { type uint16; }
      leaf texte { type string; }
    }
  }
  rpc echouer {
    description "Échoue toujours (operation-failed).";
  }
  rpc occuper {
    description "Échoue toujours (in-use).";
  }
  container top {
    list item {
      key "nom";
      leaf nom { type string; }
      leaf etat { type string; }
      action redemarrer {
        input {
          leaf delai { type uint8; mandatory true; }
        }
      }
    }
  }
}
"#;

    const YANG_NCS: &str = r#"
module ncs {
  yang-version 1.1;
  namespace "urn:nos:test:ncs";
  prefix ncs;
  revision 2026-01-10;

  container devices {
    list device {
      key "name";
      leaf name { type string; }
      container config {
        presence "configuration montée de l'équipement";
      }
      action sync-from {
        output {
          leaf result { type boolean; }
          leaf info { type string; }
        }
      }
    }
  }
}
"#;

    const YANG_DEV: &str = r#"
module ex-dev {
  yang-version 1.1;
  namespace "urn:nos:test:ex-dev";
  prefix dev;
  revision 2026-01-10;

  container systeme {
    leaf nom-hote { type string; }
  }
}
"#;

    const XML_OPS: &str = "<top xmlns=\"urn:nos:test:ex-ops\"><item><nom>a</nom><etat>actif</etat></item><item><nom>c</nom></item></top>";
    const XML_NCS: &str =
        "<devices xmlns=\"urn:nos:test:ncs\"><device><name>sim1</name></device></devices>";
    const NOM_HOTE_SIMULE: &str = "routeur-sim1";

    const JSON_JSON: &str = "application/yang-data+json";
    const JSON_XML: &str = "application/yang-data+xml";

    fn compiler(textes: &[&str]) -> Arc<ContexteYang> {
        let mut c = ConstructeurContexte::nouveau();
        for t in textes {
            c = c
                .ajouter_module_texte(t, FormatSource::Yang)
                .expect("module YANG du banc valide");
        }
        Arc::new(c.compiler().expect("contexte YANG du banc"))
    }

    // ------------------------------------------------------------------ le cœur de test

    /// Un appel noté de `executer_operation`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct AppelCoeur {
        equipement: Option<String>,
        operation: String,
        noeuds: usize,
    }

    struct CoeurTest {
        serveur: Arc<ContexteYang>,
        equipement: Arc<ContexteYang>,
        appels: Mutex<Vec<AppelCoeur>>,
        /// Copie enregistrée de l'équipement `sim1` : `None` tant que `sync-from` n'a pas tourné.
        copie_sim1: Mutex<Option<String>>,
    }

    fn pret<T: Send + 'static>(r: Result<T, ErreurNord>) -> FuturCoeur<'static, T> {
        Box::pin(std::future::ready(r))
    }

    fn non_prevu<T: Send + 'static>() -> FuturCoeur<'static, T> {
        pret(Err(ErreurNord::Usage {
            message: "appel non prévu par ces tests".to_owned(),
        }))
    }

    fn erreur_protocole(etiquette: EtiquetteErreur, message: &str) -> ErreurNord {
        ErreurNord::Protocole {
            type_erreur: TypeErreur::Application,
            etiquette,
            chemin: None,
            message: message.to_owned(),
            app_tag: None,
            info: Vec::new(),
        }
    }

    impl CoeurTest {
        fn nouveau() -> Arc<CoeurTest> {
            Arc::new(CoeurTest {
                serveur: compiler(&[YANG_OPS, YANG_NCS]),
                equipement: compiler(&[YANG_DEV]),
                appels: Mutex::new(Vec::new()),
                copie_sim1: Mutex::new(None),
            })
        }

        fn appels(&self) -> Vec<AppelCoeur> {
            self.appels.lock().map(|g| g.clone()).unwrap_or_default()
        }

        fn sortie(
            &self,
            entree: &ArbreOperation,
            json: &str,
        ) -> Result<Option<ArbreOperation>, ErreurNord> {
            decoder_operation_json(
                &self.serveur,
                json.as_bytes(),
                &ContexteDecodageJson::SortieOperation(entree.operation.clone()),
                &OptionsDecodageJson::default(),
            )
            .map(Some)
            .map_err(|e| ErreurNord::Donnees(Box::new(e)))
        }

        fn arbre_serveur(
            &self,
            chemin: &CheminDonnees,
        ) -> Result<Option<ArbreDonnees>, ErreurNord> {
            let mut c = chemin.clone();
            let est_action = c
                .derniere_etape()
                .is_some_and(|e| e.nom == "redemarrer" || e.nom == "sync-from");
            if est_action {
                c = c.parent().unwrap_or_else(CheminDonnees::racine);
            }
            let premier = c.etapes().first().and_then(|e| e.module.clone());
            let xml = if premier.as_deref() == Some("ncs") {
                XML_NCS
            } else {
                XML_OPS
            };
            let arbre = decoder_xml(&self.serveur, xml.as_bytes(), &OptionsDecodage::default())
                .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            if c.est_racine() || arbre.obtenir(&c).is_some() {
                Ok(Some(arbre))
            } else {
                Ok(None)
            }
        }

        fn arbre_equipement(
            &self,
            chemin: &CheminDonnees,
        ) -> Result<Option<ArbreDonnees>, ErreurNord> {
            let copie = self
                .copie_sim1
                .lock()
                .map(|g| g.clone())
                .unwrap_or_default();
            let Some(nom_hote) = copie else {
                return Ok(None);
            };
            let xml = format!(
                "<systeme xmlns=\"urn:nos:test:ex-dev\"><nom-hote>{nom_hote}</nom-hote></systeme>"
            );
            let arbre = decoder_xml(
                &self.equipement,
                xml.as_bytes(),
                &OptionsDecodage::default(),
            )
            .map_err(|e| ErreurNord::Donnees(Box::new(e)))?;
            if chemin.est_racine() || arbre.obtenir(chemin).is_some() {
                Ok(Some(arbre))
            } else {
                Ok(None)
            }
        }
    }

    impl Coeur for CoeurTest {
        fn schema_serveur(&self) -> Arc<ContexteYang> {
            Arc::clone(&self.serveur)
        }

        fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
            pret(Ok(Arc::clone(&self.equipement)))
        }

        fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
            pret(
                IdEquipement::nouveau("sim1")
                    .map(|i| vec![i])
                    .map_err(|e| ErreurNord::Stockage(Box::new(e))),
            )
        }

        fn lire_config(
            &self,
            _identite: &Identite,
            _datastore: Datastore,
            cible: &CibleNord,
            _version: VersionLue,
        ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
            let r = match cible {
                CibleNord::Serveur(chemin) => self.arbre_serveur(chemin),
                CibleNord::Equipement { chemin, .. } => self.arbre_equipement(chemin),
            };
            pret(r)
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
            equipement: Option<&IdEquipement>,
            entree: ArbreOperation,
        ) -> FuturCoeur<'_, Option<ArbreOperation>> {
            let operation = entree.operation.to_string();
            if let Ok(mut g) = self.appels.lock() {
                g.push(AppelCoeur {
                    equipement: equipement.map(|e| format!("{e:?}")),
                    operation: operation.clone(),
                    noeuds: entree.noeuds.len(),
                });
            }
            let r = match operation.as_str() {
                "/ex-ops:reset" => Ok(None),
                "/ex-ops:calculer" => {
                    self.sortie(&entree, r#"{"ex-ops:output":{"resultat":42,"texte":"ok"}}"#)
                }
                "/ex-ops:echouer" => Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "panne simulée",
                )),
                "/ex-ops:occuper" => Err(erreur_protocole(
                    EtiquetteErreur::InUse,
                    "ressource occupée",
                )),
                "/ncs:devices/device[name='sim1']/sync-from" => {
                    if let Ok(mut g) = self.copie_sim1.lock() {
                        *g = Some(NOM_HOTE_SIMULE.to_owned());
                    }
                    self.sortie(&entree, r#"{"ncs:output":{"result":true}}"#)
                }
                s if s.ends_with("/redemarrer")
                    && (s.contains("[nom='a']") || s.contains("[nom='c']")) =>
                {
                    Ok(None)
                }
                _ => Err(erreur_protocole(
                    EtiquetteErreur::InvalidValue,
                    "ressource cible absente",
                )),
            };
            pret(r)
        }

        fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
            non_prevu()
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

    impl Authentificateur for AuthentificateurTest {
        fn verifier_mot_de_passe(
            &self,
            _nom: &str,
            _mot_de_passe: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "non utilisé".to_owned(),
            })
        }

        fn verifier_cle_publique(
            &self,
            _nom: &str,
            _cle_openssh: &str,
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "non utilisé".to_owned(),
            })
        }

        fn identite_depuis_certificat(
            &self,
            _der: &[u8],
            _adresse: IpAddr,
            _porte: Porte,
        ) -> Result<Identite, ErreurNord> {
            Err(ErreurNord::Authentification {
                raison: "non utilisé".to_owned(),
            })
        }
    }

    // ------------------------------------------------------------------ aides

    struct Banc {
        coeur: Arc<CoeurTest>,
        contexte: ContextePortes,
    }

    fn banc() -> Banc {
        let coeur = CoeurTest::nouveau();
        let contexte = ContextePortes::nouveau(
            Arc::clone(&coeur) as Arc<dyn Coeur>,
            Arc::new(AuthentificateurTest),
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

    fn requete(
        methode: MethodeHttp,
        uri: &str,
        en_tetes: &[(&str, &str)],
        corps: &[u8],
    ) -> RequeteRestconf {
        RequeteRestconf {
            methode,
            uri: uri.to_owned(),
            en_tetes: en_tetes
                .iter()
                .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
                .collect(),
            corps: corps.to_vec(),
            identite: identite(),
        }
    }

    /// `POST` avec un corps JSON, réponse JSON demandée.
    fn post_json(uri: &str, corps: &str) -> RequeteRestconf {
        requete(
            MethodeHttp::Post,
            uri,
            &[("Content-Type", JSON_JSON), ("Accept", JSON_JSON)],
            corps.as_bytes(),
        )
    }

    /// `POST` sans corps, réponse JSON demandée.
    fn post_sans_corps(uri: &str) -> RequeteRestconf {
        requete(MethodeHttp::Post, uri, &[("Accept", JSON_JSON)], b"")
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

    /// `(error-type, error-tag)` de la première erreur du corps `ietf-restconf:errors`.
    fn erreur_de(r: &ReponseRestconf) -> Option<(String, String)> {
        let v = json(r);
        let e = v.get("ietf-restconf:errors")?.get("error")?.get(0)?;
        Some((
            e.get("error-type")?.as_str()?.to_owned(),
            e.get("error-tag")?.as_str()?.to_owned(),
        ))
    }

    fn chemin(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin du banc valide")
    }

    // ------------------------------------------------------------------ O-01 à O-03

    // exigence: RFC8040-3.6-MUST-1
    // exigence: RFC8040-3.6-MUST-2
    #[tokio::test]
    async fn operation_sans_entree_ni_sortie_204() {
        let b = banc();
        let rep = operations::traiter(
            &b.contexte,
            &post_sans_corps("/restconf/operations/ex-ops:reset"),
        )
        .await;
        assert_eq!(rep.statut, 204, "RPC sans sortie : 204");
        assert!(rep.corps.is_empty(), "RPC sans sortie : aucun corps");
        let appels = b.coeur.appels();
        assert_eq!(appels.len(), 1, "la RPC est exécutée une fois : {appels:?}");
        assert_eq!(appels[0].operation, "/ex-ops:reset");
        assert_eq!(
            appels[0].equipement, None,
            "RPC du serveur : aucun équipement"
        );
    }

    // exigence: RFC8040-3.6.1-MUST-2
    #[tokio::test]
    async fn operation_corps_inutile_400() {
        let b = banc();
        let rep = operations::traiter(
            &b.contexte,
            &post_json(
                "/restconf/operations/ex-ops:reset",
                r#"{"ex-ops:input":{}}"#,
            ),
        )
        .await;
        assert_eq!(rep.statut, 400, "RPC sans entrée avec un corps : 400");
        assert!(erreur_de(&rep).is_some(), "corps d'erreur RESTCONF attendu");
        assert!(
            b.coeur.appels().is_empty(),
            "la RPC ne doit pas être exécutée"
        );
    }

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn operation_entree_obligatoire_absente_400() {
        let b = banc();
        let rep = operations::traiter(
            &b.contexte,
            &post_sans_corps("/restconf/operations/ex-ops:calculer"),
        )
        .await;
        assert_eq!(rep.statut, 400, "entrée obligatoire absente : 400");
        let (_, tag) = erreur_de(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "missing-element");
        assert!(
            b.coeur.appels().is_empty(),
            "la RPC ne doit pas être exécutée"
        );

        // Un corps présent mais sans la feuille obligatoire : même refus.
        let rep = operations::traiter(
            &b.contexte,
            &post_json(
                "/restconf/operations/ex-ops:calculer",
                r#"{"ex-ops:input":{"etiquette":"x"}}"#,
            ),
        )
        .await;
        assert_eq!(rep.statut, 400);
        assert!(b.coeur.appels().is_empty());
    }

    // ------------------------------------------------------------------ O-04 à O-06

    // exigence: RFC8040-3.6.2-MUST-1
    #[tokio::test]
    async fn operation_entree_sortie_json_et_xml() {
        let b = banc();
        let corps = r#"{"ex-ops:input":{"valeur":7,"etiquette":"t"}}"#;

        // JSON : `200` et `{"ex-ops:output": {…}}`.
        let rep = operations::traiter(
            &b.contexte,
            &post_json("/restconf/operations/ex-ops:calculer", corps),
        )
        .await;
        assert_eq!(rep.statut, 200, "RPC avec sortie : 200 (pas 204)");
        assert!(
            en_tete(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_JSON)),
            "type de contenu JSON : {:?}",
            en_tete(&rep, "Content-Type")
        );
        let v = json(&rep);
        let sortie = v.get("ex-ops:output").expect("membre ex-ops:output");
        assert_eq!(sortie.get("resultat"), Some(&Value::from(42)));
        assert_eq!(sortie.get("texte"), Some(&Value::from("ok")));

        // XML : `<output xmlns="…">`.
        let demande_xml = requete(
            MethodeHttp::Post,
            "/restconf/operations/ex-ops:calculer",
            &[("Content-Type", JSON_JSON), ("Accept", JSON_XML)],
            corps.as_bytes(),
        );
        let rep = operations::traiter(&b.contexte, &demande_xml).await;
        assert_eq!(rep.statut, 200);
        assert!(
            en_tete(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_XML)),
            "type de contenu XML : {:?}",
            en_tete(&rep, "Content-Type")
        );
        let texte = String::from_utf8_lossy(&rep.corps).into_owned();
        assert!(
            texte.contains("<output xmlns=\"urn:nos:test:ex-ops\""),
            "élément output dans l'espace de noms du module : {texte}"
        );
        assert!(texte.contains("<resultat>42</resultat>"), "{texte}");
        assert!(texte.contains("<texte>ok</texte>"), "{texte}");

        // L'entrée a bien été décodée et transmise (un nœud : `valeur` ou `etiquette`, ici deux).
        let appels = b.coeur.appels();
        assert_eq!(appels.len(), 2);
        assert!(
            appels
                .iter()
                .all(|a| a.operation == "/ex-ops:calculer" && a.noeuds == 2),
            "{appels:?}"
        );
    }

    // exigence: RFC8040-3.6.3-MUST-1
    #[tokio::test]
    async fn operation_entree_membre_inconnu() {
        let b = banc();
        let rep = operations::traiter(
            &b.contexte,
            &post_json(
                "/restconf/operations/ex-ops:calculer",
                r#"{"ex-ops:input":{"valeur":7,"inconnu":1}}"#,
            ),
        )
        .await;
        assert_eq!(rep.statut, 400);
        let (_, tag) = erreur_de(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "unknown-element");
        assert!(
            b.coeur.appels().is_empty(),
            "entrée refusée : rien n'est exécuté"
        );
    }

    // exigence: RFC8040-3.6.3-MUST-1
    // exigence: RFC8040-7.1-MUST-1
    #[tokio::test]
    async fn operation_echec_statut_depuis_error_tag() {
        let b = banc();

        let rep = operations::traiter(
            &b.contexte,
            &post_sans_corps("/restconf/operations/ex-ops:echouer"),
        )
        .await;
        assert_eq!(rep.statut, 500, "operation-failed : 500");
        assert!(
            en_tete(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_JSON)),
            "type de contenu de l'erreur : {:?}",
            en_tete(&rep, "Content-Type")
        );
        let (type_erreur, tag) = erreur_de(&rep).expect("corps ietf-restconf:errors");
        assert_eq!(tag, "operation-failed");
        assert_eq!(type_erreur, "application");
        let message = json(&rep)["ietf-restconf:errors"]["error"][0]["error-message"].clone();
        assert_eq!(
            message,
            Value::from("panne simulée"),
            "le message du cœur est conservé"
        );

        // Un autre `error-tag` donne un autre statut : la table est celle de `statut_http`.
        let rep = operations::traiter(
            &b.contexte,
            &post_sans_corps("/restconf/operations/ex-ops:occuper"),
        )
        .await;
        assert_eq!(rep.statut, 409, "in-use : 409");
        assert_eq!(erreur_de(&rep).map(|(_, t)| t).as_deref(), Some("in-use"));

        // Même erreur en XML : type de contenu XML.
        let demande_xml = requete(
            MethodeHttp::Post,
            "/restconf/operations/ex-ops:echouer",
            &[("Accept", JSON_XML)],
            b"",
        );
        let rep = operations::traiter(&b.contexte, &demande_xml).await;
        assert_eq!(rep.statut, 500);
        assert!(
            en_tete(&rep, "Content-Type").is_some_and(|t| t.starts_with(JSON_XML)),
            "{:?}",
            en_tete(&rep, "Content-Type")
        );
        let texte = String::from_utf8_lossy(&rep.corps).into_owned();
        assert!(texte.contains("<errors"), "{texte}");
        assert!(texte.contains("operation-failed"), "{texte}");
    }

    // ------------------------------------------------------------------ O-07 et O-08

    // exigence: RFC8040-3.6.1-MUST-1
    #[tokio::test]
    async fn action_sur_la_bonne_entree() {
        let b = banc();
        let cible_a = CibleNord::Serveur(chemin("/ex-ops:top/item[nom='a']/redemarrer"));
        let demande = post_json(
            "/restconf/data/ex-ops:top/item=a/redemarrer",
            r#"{"ex-ops:input":{"delai":5}}"#,
        );
        let rep = operations::executer_action(&b.contexte, &demande, &cible_a).await;
        assert_eq!(rep.statut, 204, "action sans sortie : 204");
        assert!(rep.corps.is_empty());
        let appels = b.coeur.appels();
        assert_eq!(appels.len(), 1, "{appels:?}");
        assert_eq!(appels[0].operation, "/ex-ops:top/item[nom='a']/redemarrer");
        assert_eq!(appels[0].noeuds, 1, "l'entrée `delai` est transmise");

        // Une autre entrée : l'action est exécutée sur celle-là, pas sur la précédente.
        let cible_c = CibleNord::Serveur(chemin("/ex-ops:top/item[nom='c']/redemarrer"));
        let demande = post_json(
            "/restconf/data/ex-ops:top/item=c/redemarrer",
            r#"{"ex-ops:input":{"delai":9}}"#,
        );
        let rep = operations::executer_action(&b.contexte, &demande, &cible_c).await;
        assert_eq!(rep.statut, 204);
        let appels = b.coeur.appels();
        assert_eq!(appels.len(), 2, "{appels:?}");
        assert_eq!(appels[1].operation, "/ex-ops:top/item[nom='c']/redemarrer");

        // L'entrée obligatoire `delai` manque : 400, rien n'est exécuté de plus.
        let sans_entree = post_sans_corps("/restconf/data/ex-ops:top/item=a/redemarrer");
        let rep = operations::executer_action(&b.contexte, &sans_entree, &cible_a).await;
        assert_eq!(rep.statut, 400);
        assert_eq!(b.coeur.appels().len(), 2);
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn action_entree_absente_404() {
        let b = banc();
        let cible = CibleNord::Serveur(chemin("/ex-ops:top/item[nom='zz']/redemarrer"));
        let demande = post_json(
            "/restconf/data/ex-ops:top/item=zz/redemarrer",
            r#"{"ex-ops:input":{"delai":5}}"#,
        );
        let rep = operations::executer_action(&b.contexte, &demande, &cible).await;
        assert_eq!(rep.statut, 404, "entrée de liste absente : 404");
        let (_, tag) = erreur_de(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "invalid-value");
        assert!(
            b.coeur
                .appels()
                .iter()
                .all(|a| !a.operation.contains("[nom='a']") && !a.operation.contains("[nom='c']")),
            "aucune action ne doit toucher une entrée existante"
        );
    }

    // ------------------------------------------------------------------ O-09 à O-11

    // exigence: RFC8040-3.3.2-MUST-1
    #[tokio::test]
    async fn operation_inconnue_404() {
        let b = banc();
        for uri in [
            "/restconf/operations/ex-ops:nexiste-pas",
            "/restconf/operations/zz-inconnu:reset",
        ] {
            let rep = operations::traiter(&b.contexte, &post_sans_corps(uri)).await;
            assert_eq!(rep.statut, 404, "{uri} : RPC inconnue");
            let (_, tag) = erreur_de(&rep).expect("corps d'erreur RESTCONF");
            assert_eq!(tag, "invalid-value", "{uri}");
        }
        assert!(
            b.coeur.appels().is_empty(),
            "une RPC inconnue n'atteint pas le cœur"
        );
    }

    // exigence: RFC8040-3.3.2-MUST-1
    // exigence: RFC8040-3.6-MUST-3
    #[tokio::test]
    async fn operations_liste_complete() {
        let b = banc();
        let demande = requete(
            MethodeHttp::Get,
            "/restconf/operations",
            &[("Accept", JSON_JSON)],
            b"",
        );
        let rep = operations::traiter(&b.contexte, &demande).await;
        assert_eq!(rep.statut, 200);
        let v = json(&rep);
        let operations = v
            .get("ietf-restconf:operations")
            .and_then(Value::as_object)
            .expect("objet ietf-restconf:operations");
        for rpc in [
            "ex-ops:reset",
            "ex-ops:calculer",
            "ex-ops:echouer",
            "ex-ops:occuper",
        ] {
            assert!(
                operations.contains_key(rpc),
                "RPC {rpc} absente de /operations : {operations:?}"
            );
        }
        // Les actions ne sont pas des opérations de premier niveau (RFC 8040 §3.3.2).
        assert!(
            operations
                .keys()
                .all(|k| !k.ends_with("redemarrer") && !k.ends_with("sync-from")),
            "une action ne figure pas sous /operations : {operations:?}"
        );
        assert!(b.coeur.appels().is_empty(), "lister n'exécute rien");
    }

    // exigence: BRIEF-TEST-1
    #[tokio::test]
    async fn operation_methode_interdite_405() {
        let b = banc();
        for methode in [MethodeHttp::Put, MethodeHttp::Delete, MethodeHttp::Patch] {
            let demande = requete(
                methode,
                "/restconf/operations/ex-ops:reset",
                &[("Content-Type", JSON_JSON), ("Accept", JSON_JSON)],
                br#"{"ex-ops:input":{}}"#,
            );
            let rep = operations::traiter(&b.contexte, &demande).await;
            assert_eq!(rep.statut, 405, "{methode:?} sur une opération : 405");
            assert!(
                en_tete(&rep, "Allow").is_some_and(|a| a.contains("POST")),
                "{methode:?} : l'en-tête Allow annonce POST : {:?}",
                en_tete(&rep, "Allow")
            );
            assert_eq!(
                erreur_de(&rep).map(|(_, t)| t).as_deref(),
                Some("operation-not-supported"),
                "{methode:?}"
            );
        }
        assert!(
            b.coeur.appels().is_empty(),
            "méthode refusée : rien n'est exécuté"
        );
    }

    // ------------------------------------------------------------------ O-12

    // exigence: NSO-DEVICE-SYNCFROM-01
    // exigence: NSO-DEVICE-SYNCFROM-03
    #[tokio::test]
    async fn action_sync_from_equipement() {
        let b = banc();
        let uri_copie = "/restconf/data/ncs:devices/device=sim1/config/ex-dev:systeme";
        let lecture = requete(MethodeHttp::Get, uri_copie, &[("Accept", JSON_JSON)], b"");

        // Avant : la copie enregistrée de l'équipement n'existe pas.
        let avant = donnees::traiter(&b.contexte, &lecture).await;
        assert_eq!(avant.statut, 404, "copie absente avant sync-from");

        // `sync-from` : l'action du modèle `ncs` s'exécute sur le serveur (équipement `None`).
        let cible = CibleNord::Serveur(chemin("/ncs:devices/device[name='sim1']/sync-from"));
        let demande = post_sans_corps("/restconf/data/ncs:devices/device=sim1/sync-from");
        let rep = operations::executer_action(&b.contexte, &demande, &cible).await;
        assert_eq!(rep.statut, 200, "sync-from rend une sortie : 200");
        let v = json(&rep);
        assert_eq!(
            v["ncs:output"]["result"],
            Value::from(true),
            "résultat `true` : {v}"
        );
        let appels = b.coeur.appels();
        assert_eq!(appels.len(), 1, "{appels:?}");
        assert_eq!(
            appels[0].operation,
            "/ncs:devices/device[name='sim1']/sync-from"
        );
        assert_eq!(appels[0].equipement, None);

        // Après : une relecture par GET montre la copie mise à jour.
        let apres = donnees::traiter(&b.contexte, &lecture).await;
        assert_eq!(apres.statut, 200, "copie présente après sync-from");
        let texte = String::from_utf8_lossy(&apres.corps).into_owned();
        assert!(texte.contains(NOM_HOTE_SIMULE), "{texte}");
    }

    // ------------------------------------------------------------------ O-14

    // exigence: NSO-NB-RCERREUR-01
    #[tokio::test]
    async fn operation_parametre_de_requete_400() {
        let b = banc();
        let rep = operations::traiter(
            &b.contexte,
            &post_sans_corps("/restconf/operations/ex-ops:reset?depth=1"),
        )
        .await;
        assert_eq!(
            rep.statut, 400,
            "paramètre de requête sur une opération : 400"
        );
        let (_, tag) = erreur_de(&rep).expect("corps d'erreur RESTCONF");
        assert_eq!(tag, "invalid-value");

        // Même refus avec une entrée valide : l'opération n'est pas exécutée.
        let rep = operations::traiter(
            &b.contexte,
            &post_json(
                "/restconf/operations/ex-ops:calculer?depth=1",
                r#"{"ex-ops:input":{"valeur":7}}"#,
            ),
        )
        .await;
        assert_eq!(rep.statut, 400);
        assert_eq!(
            erreur_de(&rep).map(|(_, t)| t).as_deref(),
            Some("invalid-value")
        );
        assert!(
            b.coeur.appels().is_empty(),
            "l'opération ne doit pas être exécutée"
        );
    }

    // ------------------------------------------------------------------ O-13

    fn corps_quelconque() -> impl Strategy<Value = Vec<u8>> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..64),
            any::<String>().prop_map(String::into_bytes),
            (any::<i64>(), any::<bool>()).prop_map(|(n, avec_extra)| {
                let extra = if avec_extra { ",\"x\":null" } else { "" };
                format!("{{\"ex-ops:input\":{{\"valeur\":{n}{extra}}}}}").into_bytes()
            }),
            Just(b"{\"ex-ops:input\":".to_vec()),
            Just(b"[]".to_vec()),
            Just(b"{\"ex-ops:input\":{\"valeur\":3}}".to_vec()),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 24, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn operation_corps_aleatoires_sans_panique(corps in corps_quelconque()) {
            let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
                Ok(rt) => rt,
                Err(e) => return Err(TestCaseError::fail(format!("runtime : {e}"))),
            };
            let b = banc();
            let demande = requete(
                MethodeHttp::Post,
                "/restconf/operations/ex-ops:calculer",
                &[("Content-Type", JSON_JSON), ("Accept", JSON_JSON)],
                &corps,
            );
            let rep = rt.block_on(operations::traiter(&b.contexte, &demande));
            prop_assert!(
                rep.statut == 200 || rep.statut == 400,
                "statut {} pour le corps {:?}",
                rep.statut,
                String::from_utf8_lossy(&corps)
            );
            if rep.statut == 400 {
                prop_assert!(erreur_de(&rep).is_some(), "un 400 porte un corps d'erreur RESTCONF");
            }
        }
    }
}
