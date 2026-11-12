//! Tests d'acceptation verrouillés (WP225T) : commit confirmé, `persist`, `persist-id` et
//! `cancel-commit` dans le client NETCONF de `nos-connect` (RFC 6241 §8.4).
//!
//! Écrits contre les signatures du squelette de `netconf_client.rs` (WP225T, contrat WP203 §11) et
//! contre le simulateur J2 de `nos-testkit` (WP223) : `ConfigSimulateur::nouvelle_j2`, horloge
//! manuelle (`avancer`), pannes à une étape (`Declencheur::Etape`), journal des messages reçus.
//! Le journal du simulateur est l'oracle indépendant de ce que le client envoie réellement.
//!
//! Choix de lecture :
//! - une erreur rendue par `ClientNetconf` est `Operation { .. }` ; sa nature se teste par
//!   `cause()` ; les méthodes par défaut du trait `SessionEquipement` rendent `CapaciteAbsente`
//!   **sans** enveloppe ;
//! - la forme exacte de l'échappement XML d'un jeton n'est pas fixée (`&quot;` ou `"` dans un
//!   texte) : le test relit le texte avec l'oracle `NoeudXml` et vérifie `&amp;`, `&lt;` ;
//! - le simulateur à l'horloge manuelle part de zéro : l'échéance d'un commit confirmé lancé avant
//!   tout `avancer` vaut le délai demandé ;
//! - un équipement qui n'annonce que `confirmed-commit:1.0` (URI ajoutée par
//!   `capacites_supplementaires`) reçoit un refus local pour `persist` et `CapaciteAbsente` pour
//!   `cancel-commit` (contrat WP203 §11).
//
// exigence-na: RFC6241-8.3.4.1-MUST-1 règle du serveur (commit refusé si candidate invalide) ; non-régression du seul message `<commit/>` ci-dessous

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::erreurs::{ErreurConnexion, EtiquetteRpc};
    use nos_connect::netconf_client::{
        Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, Filtre, ObservateurEchanges,
        OptionsEdition, SessionEquipement,
    };
    use nos_connect::netconf_transport::{
        Authentification, CibleSsh, DelaisTransport, Secret, VerificationHote,
    };
    use nos_connect::profil::ReglagesEffectifs;
    use nos_data::arbre::IdDatastore;
    use nos_testkit::sim_comportements::{Declencheur, Effet, EtapeOperation, Panne, Repetition};
    use nos_testkit::sim_netconf::{
        Authentification as AuthentificationSim, ConfigSimulateur, MessageJournal,
        PoigneeSimulateur, Sens, Simulateur,
    };
    use nos_testkit::sim_store::{Datastore, NoeudXml};
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    const CONFIG_INITIALE: &str = concat!(
        "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
        "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom></conf>",
        "</data>"
    );

    const CAP_CC_1_0: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";

    // ------------------------------------------------------------------ aides : simulateur

    fn aleatoire() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    struct Banc {
        sim: PoigneeSimulateur,
        utilisateur: String,
        mot_de_passe: String,
    }

    impl Banc {
        /// Simulateur J2 (`confirmed-commit:1.1`), horloge manuelle.
        async fn j2() -> Banc {
            Banc::demarrer(|c| {
                c.horloge_manuelle = true;
            })
            .await
        }

        /// Simulateur J2 dont le premier `commit` est coupé à l'étape donnée.
        async fn j2_coupe_a(etape: EtapeOperation) -> Banc {
            Banc::demarrer(|c| {
                c.horloge_manuelle = true;
                c.comportements.pannes.push(Panne {
                    declencheur: Declencheur::Etape {
                        operation: "commit".to_owned(),
                        etape,
                    },
                    effet: Effet::CouperConnexion,
                    repetition: Repetition::UneFois,
                });
            })
            .await
        }

        /// Simulateur de J0/J1 : ni `confirmed-commit`, ni `validate`.
        async fn sans_confirmed_commit() -> Banc {
            Banc::demarrer_base(|_| {}).await
        }

        /// Simulateur qui n'annonce que `confirmed-commit:1.0`.
        async fn confirmed_commit_1_0() -> Banc {
            Banc::demarrer_base(|c| {
                c.capacites_supplementaires.push(CAP_CC_1_0.to_owned());
            })
            .await
        }

        async fn demarrer(reglage: impl FnOnce(&mut ConfigSimulateur)) -> Banc {
            Banc::construire(true, reglage).await
        }

        async fn demarrer_base(reglage: impl FnOnce(&mut ConfigSimulateur)) -> Banc {
            Banc::construire(false, reglage).await
        }

        async fn construire(j2: bool, reglage: impl FnOnce(&mut ConfigSimulateur)) -> Banc {
            let utilisateur = format!("u{}", aleatoire());
            let mot_de_passe = format!("p{}{}", aleatoire(), aleatoire());
            let auth = AuthentificationSim::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            };
            let mut config = if j2 {
                ConfigSimulateur::nouvelle_j2("sim-wp225t", auth)
            } else {
                ConfigSimulateur::nouvelle("sim-wp225t", auth)
            };
            let initiale = NoeudXml::analyser(CONFIG_INITIALE).expect("config initiale");
            config.config_initiale = Some(Arc::new(initiale));
            reglage(&mut config);
            let sim = Simulateur::demarrer(config).await.expect("simulateur");
            Banc {
                sim,
                utilisateur,
                mot_de_passe,
            }
        }

        fn cible(&self) -> CibleSsh {
            let adresse = self.sim.adresse();
            let mut cible = CibleSsh::nouvelle(
                "127.0.0.1",
                &self.utilisateur,
                Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
                VerificationHote::Empreinte(self.sim.empreinte_cle_hote()),
            );
            cible.port = adresse.port();
            cible
        }

        async fn ouvrir(&self) -> ClientNetconf {
            match connecteur().ouvrir(&self.cible(), None).await {
                Ok(client) => client,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }

        async fn ouvrir_observe(&self, obs: Arc<Observateur>) -> ClientNetconf {
            match connecteur().ouvrir(&self.cible(), Some(obs)).await {
                Ok(client) => client,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }
    }

    fn connecteur() -> ConnecteurNetconf {
        ConnecteurNetconf::nouveau().avec_delais(DelaisTransport {
            connexion: Duration::from_secs(10),
            reponse: Duration::from_secs(10),
        })
    }

    #[derive(Default)]
    struct Observateur {
        envoyes: Mutex<Vec<String>>,
    }

    impl ObservateurEchanges for Observateur {
        fn envoye(&self, message: &[u8]) {
            if let Ok(mut v) = self.envoyes.lock() {
                v.push(String::from_utf8_lossy(message).into_owned());
            }
        }
        fn recu(&self, _message: &[u8]) {}
    }

    fn erreur<T>(resultat: Result<T, ErreurConnexion>) -> ErreurConnexion {
        match resultat {
            Err(e) => e,
            Ok(_) => panic!("une erreur était attendue"),
        }
    }

    fn est_capacite_cc(e: &ErreurConnexion) -> bool {
        matches!(
            e.cause(),
            ErreurConnexion::CapaciteAbsente { capacite } if capacite.contains("confirmed-commit")
        )
    }

    fn est_refus(e: &ErreurConnexion) -> bool {
        matches!(e.cause(), ErreurConnexion::OperationRefusee { .. })
    }

    /// Messages `<rpc>` reçus par le simulateur, dans l'ordre.
    fn rpcs_recus(sim: &PoigneeSimulateur) -> Vec<MessageJournal> {
        sim.journal()
            .into_iter()
            .filter(|m| m.sens == Sens::Recu && m.xml.trim_start().starts_with("<rpc"))
            .collect()
    }

    /// Contenu d'un `<rpc>` : ce qui est entre la balise ouvrante et `</rpc>`.
    fn contenu_rpc(message: &str) -> String {
        let debut = message.find('>').map_or(0, |p| p + 1);
        let fin = message.rfind("</rpc>").unwrap_or(message.len());
        message[debut..fin].to_owned()
    }

    fn contenus_recus(sim: &PoigneeSimulateur) -> Vec<String> {
        rpcs_recus(sim)
            .iter()
            .map(|m| contenu_rpc(&m.xml))
            .collect()
    }

    fn dernier_contenu(sim: &PoigneeSimulateur) -> String {
        contenus_recus(sim).pop().unwrap_or_default()
    }

    fn charge_nom(nom: &str) -> Vec<u8> {
        format!("<conf xmlns=\"urn:example:conf\"><nom>{nom}</nom></conf>").into_bytes()
    }

    async fn preparer_candidat(client: &mut ClientNetconf, nom: &str) {
        client
            .edit_config(
                IdDatastore::Candidate,
                &charge_nom(nom),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
    }

    fn running_contient(sim: &PoigneeSimulateur, nom: &str) -> bool {
        sim.config(Datastore::Running)
            .serialiser()
            .contains(&format!("<nom>{nom}</nom>"))
    }

    fn attendu_commit_confirme(secondes: u64, persist: Option<&str>) -> String {
        let jeton = persist.map_or(String::new(), |j| format!("<persist>{j}</persist>"));
        format!("<commit><confirmed/><confirm-timeout>{secondes}</confirm-timeout>{jeton}</commit>")
    }

    async fn attendre_sessions(sim: &PoigneeSimulateur, attendu: usize) -> usize {
        for _ in 0..60 {
            if sim.sessions_ouvertes() == attendu {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sim.sessions_ouvertes()
    }

    // ------------------------------------------------------------------ envoi des messages

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_commit_confirme_delai_et_jeton() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        client
            .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        assert_eq!(
            dernier_contenu(&banc.sim),
            "<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist>mon-jeton</persist></commit>"
        );
        assert!(
            running_contient(&banc.sim, "pe-confirme"),
            "running provisoire"
        );
        let attente = banc.sim.confirmation_en_attente().expect("attente");
        assert_eq!(attente.persist.as_deref(), Some("mon-jeton"));
        assert_eq!(attente.echeance, Duration::from_secs(90));
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn cc_commit_confirme_sans_jeton() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        client
            .commit_confirme(Duration::from_secs(60), None)
            .await
            .expect("commit confirmé");
        let contenu = dernier_contenu(&banc.sim);
        assert_eq!(
            contenu,
            "<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>"
        );
        assert!(!contenu.contains("<persist"));
        let attente = banc.sim.confirmation_en_attente().expect("attente");
        assert!(attente.persist.is_none());
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_delai_ecrit_en_secondes() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-delai").await;
        let cas = [
            (Duration::from_secs(1), 1_u64, "j-un"),
            (Duration::from_secs(600), 600, "j-six-cents"),
            (Duration::from_secs(90 * 60), 5400, "j-longue"),
        ];
        for (delai, secondes, jeton) in cas {
            client
                .commit_confirme(delai, Some(jeton))
                .await
                .expect("commit confirmé");
            assert_eq!(
                dernier_contenu(&banc.sim),
                attendu_commit_confirme(secondes, Some(jeton))
            );
            let attente = banc.sim.confirmation_en_attente().expect("attente");
            assert_eq!(attente.echeance, Duration::from_secs(secondes));
            autre
                .confirmer_commit(Some(jeton))
                .await
                .expect("confirmation");
        }
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_confirmer_avec_persist_id() {
        let banc = Banc::j2().await;
        let mut lanceur = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut lanceur, "pe-confirme").await;
        lanceur
            .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        autre
            .confirmer_commit(Some("mon-jeton"))
            .await
            .expect("confirmation depuis une autre session");
        assert_eq!(
            dernier_contenu(&banc.sim),
            "<commit><persist-id>mon-jeton</persist-id></commit>"
        );
        assert!(banc.sim.confirmation_en_attente().is_none());
        banc.sim.avancer(Duration::from_secs(1000));
        assert!(
            running_contient(&banc.sim, "pe-confirme"),
            "le changement reste"
        );
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn cc_confirmer_sans_persist_id() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        client
            .commit_confirme(Duration::from_secs(90), None)
            .await
            .expect("commit confirmé");
        client
            .confirmer_commit(None)
            .await
            .expect("confirmation sur la même session");
        assert_eq!(dernier_contenu(&banc.sim), "<commit/>");
        assert!(banc.sim.confirmation_en_attente().is_none());
        banc.sim.avancer(Duration::from_secs(1000));
        assert!(
            running_contient(&banc.sim, "pe-confirme"),
            "le changement reste"
        );
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_annuler_sans_persist_id() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        client
            .commit_confirme(Duration::from_secs(90), None)
            .await
            .expect("commit confirmé");
        assert!(running_contient(&banc.sim, "pe-confirme"));
        client.annuler_commit(None).await.expect("cancel-commit");
        assert_eq!(dernier_contenu(&banc.sim), "<cancel-commit/>");
        assert!(running_contient(&banc.sim, "pe-test"), "retour immédiat");
        assert!(banc.sim.confirmation_en_attente().is_none());
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[tokio::test]
    async fn cc_annuler_avec_persist_id_autre_session() {
        let banc = Banc::j2().await;
        let mut lanceur = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut lanceur, "pe-confirme").await;
        lanceur
            .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        autre
            .annuler_commit(Some("mon-jeton"))
            .await
            .expect("cancel-commit avec persist-id");
        assert_eq!(
            dernier_contenu(&banc.sim),
            "<cancel-commit><persist-id>mon-jeton</persist-id></cancel-commit>"
        );
        assert!(running_contient(&banc.sim, "pe-test"), "retour immédiat");
        assert!(banc.sim.confirmation_en_attente().is_none());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_mauvais_persist_id_rpc_error() {
        let banc = Banc::j2().await;
        let mut lanceur = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut lanceur, "pe-confirme").await;
        lanceur
            .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        let e = erreur(autre.confirmer_commit(Some("faux-jeton")).await);
        match e.cause() {
            ErreurConnexion::Rpc { erreurs, .. } => {
                assert!(
                    erreurs
                        .iter()
                        .any(|r| r.etiquette == EtiquetteRpc::InvalidValue),
                    "{e}"
                );
            }
            autre => panic!("Rpc attendue, reçu {autre:?}"),
        }
        let attente = banc.sim.confirmation_en_attente().expect("l'attente reste");
        assert_eq!(attente.persist.as_deref(), Some("mon-jeton"));
        assert!(running_contient(&banc.sim, "pe-confirme"));
        assert!(autre.est_utilisable());
    }

    // ------------------------------------------------------------------ contrôles locaux

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_capacite_absente_commit_confirme() {
        let banc = Banc::sans_confirmed_commit().await;
        let mut client = banc.ouvrir().await;
        let e = erreur(
            client
                .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert!(est_capacite_cc(&e), "{e}");
        let e = erreur(client.commit_confirme(Duration::from_secs(90), None).await);
        assert!(est_capacite_cc(&e), "{e}");
        let e = erreur(
            client
                .commit_confirme_prolonge(Duration::from_secs(90), "mon-jeton", None)
                .await,
        );
        assert!(est_capacite_cc(&e), "{e}");
        assert!(
            rpcs_recus(&banc.sim).is_empty(),
            "rien après le <hello> : {:?}",
            contenus_recus(&banc.sim)
        );
        assert!(client.est_utilisable());
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_capacite_absente_annuler() {
        let banc = Banc::sans_confirmed_commit().await;
        let mut client = banc.ouvrir().await;
        let e = erreur(client.annuler_commit(None).await);
        assert!(est_capacite_cc(&e), "{e}");
        let e = erreur(client.annuler_commit(Some("mon-jeton")).await);
        assert!(est_capacite_cc(&e), "{e}");
        let e = erreur(client.confirmer_commit(Some("mon-jeton")).await);
        assert!(est_capacite_cc(&e), "{e}");
        assert!(rpcs_recus(&banc.sim).is_empty(), "rien d'envoyé");
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_equipement_1_0_refus_persist_et_annulation() {
        let banc = Banc::confirmed_commit_1_0().await;
        let mut client = banc.ouvrir().await;
        assert!(client.capacites().confirmed_commit, "1.0 reconnue");
        let e = erreur(
            client
                .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert!(est_refus(&e), "persist vers un équipement 1.0 seul : {e}");
        let e = erreur(
            client
                .commit_confirme_prolonge(Duration::from_secs(90), "mon-jeton", Some("autre"))
                .await,
        );
        assert!(est_refus(&e) || est_capacite_cc(&e), "{e}");
        let e = erreur(client.annuler_commit(None).await);
        assert!(est_capacite_cc(&e), "cancel-commit exige la 1.1 : {e}");
        assert!(rpcs_recus(&banc.sim).is_empty(), "rien d'envoyé");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_delai_zero_refuse() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        for delai in [Duration::ZERO, Duration::from_millis(500)] {
            let e = erreur(client.commit_confirme(delai, Some("mon-jeton")).await);
            assert!(est_refus(&e), "{delai:?} : {e}");
            let e = erreur(client.commit_confirme(delai, None).await);
            assert!(est_refus(&e), "{delai:?} : {e}");
            let e = erreur(
                client
                    .commit_confirme_prolonge(delai, "mon-jeton", None)
                    .await,
            );
            assert!(est_refus(&e), "{delai:?} : {e}");
        }
        assert!(rpcs_recus(&banc.sim).is_empty(), "rien d'envoyé");
        assert!(client.est_utilisable());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_jeton_vide_refuse() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        let e = erreur(
            client
                .commit_confirme(Duration::from_secs(60), Some(""))
                .await,
        );
        assert!(est_refus(&e), "{e}");
        let e = erreur(client.confirmer_commit(Some("")).await);
        assert!(est_refus(&e), "{e}");
        let e = erreur(client.annuler_commit(Some("")).await);
        assert!(est_refus(&e), "{e}");
        let e = erreur(
            client
                .commit_confirme_prolonge(Duration::from_secs(60), "", None)
                .await,
        );
        assert!(est_refus(&e), "{e}");
        let e = erreur(
            client
                .commit_confirme_prolonge(Duration::from_secs(60), "mon-jeton", Some(""))
                .await,
        );
        assert!(est_refus(&e), "{e}");
        assert!(rpcs_recus(&banc.sim).is_empty(), "rien d'envoyé");
        assert!(client.est_utilisable());
    }

    // ------------------------------------------------------------------ jeton hostile

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn cc_jeton_echappe_en_xml() {
        let jeton = "a<b>&\"c'";
        let banc = Banc::j2().await;
        let mut lanceur = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut lanceur, "pe-confirme").await;
        lanceur
            .commit_confirme(Duration::from_secs(60), Some(jeton))
            .await
            .expect("commit confirmé avec un jeton hostile");
        let contenu = dernier_contenu(&banc.sim);
        assert!(!contenu.contains("a<b>"), "jeton non échappé : {contenu}");
        assert!(contenu.contains("&lt;"), "{contenu}");
        assert!(contenu.contains("&amp;"), "{contenu}");
        assert!(
            !contenu.contains("&amp;lt;"),
            "double échappement : {contenu}"
        );
        assert!(
            !contenu.contains("&amp;amp;"),
            "double échappement : {contenu}"
        );
        let noeud = NoeudXml::analyser(&contenu).expect("XML bien formé");
        let persist = noeud
            .enfants
            .iter()
            .find(|e| e.nom == "persist")
            .expect("<persist>");
        assert_eq!(persist.texte.as_deref(), Some(jeton));
        let attente = banc.sim.confirmation_en_attente().expect("attente");
        assert_eq!(attente.persist.as_deref(), Some(jeton));

        autre
            .confirmer_commit(Some(jeton))
            .await
            .expect("confirmation avec le même jeton");
        let contenu = dernier_contenu(&banc.sim);
        let noeud = NoeudXml::analyser(&contenu).expect("XML bien formé");
        let id = noeud
            .enfants
            .iter()
            .find(|e| e.nom == "persist-id")
            .expect("<persist-id>");
        assert_eq!(id.texte.as_deref(), Some(jeton));
        assert!(banc.sim.confirmation_en_attente().is_none());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_cc_jeton_xml_aller_retour() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        // Les destructeurs des sessions ont besoin du contexte du runtime, même en cas de panique.
        let _contexte = rt.enter();
        let banc = rt.block_on(Banc::j2());
        let mut lanceur = rt.block_on(banc.ouvrir());
        let autre = rt.block_on(banc.ouvrir());
        rt.block_on(preparer_candidat(&mut lanceur, "pe-prop"));
        let lanceur = std::cell::Cell::new(Some(lanceur));
        let autre = std::cell::Cell::new(Some(autre));

        let mut runner = TestRunner::new(Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        });
        let resultat = runner.run(&"[a-zA-Z0-9<>&\"'._-]{1,64}", |jeton| {
            banc.sim.vider_journal();
            let (Some(mut l), Some(mut c)) = (lanceur.take(), autre.take()) else {
                return Err(TestCaseError::fail("clients perdus"));
            };
            let (a, b) = rt.block_on(async {
                let a = l
                    .commit_confirme(Duration::from_secs(30), Some(&jeton))
                    .await;
                let recu = dernier_contenu(&banc.sim);
                let b = c.confirmer_commit(Some(&jeton)).await;
                (a.map(|()| recu), b)
            });
            lanceur.set(Some(l));
            autre.set(Some(c));
            let recu = a.map_err(|e| TestCaseError::fail(format!("{e}")))?;
            b.map_err(|e| TestCaseError::fail(format!("{e}")))?;
            let noeud = NoeudXml::analyser(&recu)
                .map_err(|e| TestCaseError::fail(format!("XML mal formé : {e:?} dans {recu}")))?;
            let persist = noeud.enfants.iter().find(|e| e.nom == "persist");
            prop_assert_eq!(
                persist.and_then(|p| p.texte.as_deref()),
                Some(jeton.as_str())
            );
            prop_assert!(banc.sim.confirmation_en_attente().is_none());
            Ok(())
        });
        if let Err(e) = resultat {
            panic!("{e}");
        }
    }

    // ------------------------------------------------------------------ trait SessionEquipement

    /// Lance, confirme, annule et prolonge par le trait seulement.
    async fn derouler_par_le_trait<S: SessionEquipement>(s: &mut S) -> Result<(), ErreurConnexion> {
        s.commit_confirme(Duration::from_secs(90), Some("jeton-a"))
            .await?;
        s.confirmer_commit(Some("jeton-a")).await?;
        s.commit_confirme(Duration::from_secs(60), Some("jeton-b"))
            .await?;
        s.commit_confirme_prolonge(Duration::from_secs(120), "jeton-b", Some("jeton-c"))
            .await?;
        s.annuler_commit(Some("jeton-c")).await?;
        s.commit_confirme(Duration::from_secs(60), None).await?;
        s.annuler_commit(None).await
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_via_le_trait_session() {
        let attendu = [
            "<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist>jeton-a</persist></commit>",
            "<commit><persist-id>jeton-a</persist-id></commit>",
            "<commit><confirmed/><confirm-timeout>60</confirm-timeout><persist>jeton-b</persist></commit>",
            "<commit><confirmed/><confirm-timeout>120</confirm-timeout><persist-id>jeton-b</persist-id><persist>jeton-c</persist></commit>",
            "<cancel-commit><persist-id>jeton-c</persist-id></cancel-commit>",
            "<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>",
            "<cancel-commit/>",
        ];

        let banc_trait = Banc::j2().await;
        let mut par_trait = banc_trait.ouvrir().await;
        derouler_par_le_trait(&mut par_trait)
            .await
            .expect("déroulé par le trait");
        assert_eq!(contenus_recus(&banc_trait.sim), attendu);

        // Mêmes messages par les méthodes de `ClientNetconf`.
        let banc_direct = Banc::j2().await;
        let mut direct = banc_direct.ouvrir().await;
        direct
            .commit_confirme(Duration::from_secs(90), Some("jeton-a"))
            .await
            .expect("1");
        direct.confirmer_commit(Some("jeton-a")).await.expect("2");
        direct
            .commit_confirme(Duration::from_secs(60), Some("jeton-b"))
            .await
            .expect("3");
        direct
            .commit_confirme_prolonge(Duration::from_secs(120), "jeton-b", Some("jeton-c"))
            .await
            .expect("4");
        direct.annuler_commit(Some("jeton-c")).await.expect("5");
        direct
            .commit_confirme(Duration::from_secs(60), None)
            .await
            .expect("6");
        direct.annuler_commit(None).await.expect("7");
        assert_eq!(
            contenus_recus(&banc_direct.sim),
            contenus_recus(&banc_trait.sim)
        );
    }

    /// Doublure écrite comme en J1 : aucune des méthodes de commit confirmé n'est écrite.
    struct Doublure {
        capacites: Capacites,
    }

    impl SessionEquipement for Doublure {
        fn capacites(&self) -> &Capacites {
            &self.capacites
        }
        fn est_utilisable(&self) -> bool {
            true
        }
        fn reglages(&self) -> Option<&ReglagesEffectifs> {
            None
        }
        async fn lire_config(
            &mut self,
            _source: IdDatastore,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn lire_etat(
            &mut self,
            _filtre: Option<&Filtre>,
        ) -> Result<Vec<u8>, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn obtenir_schema(
            &mut self,
            _identifiant: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn editer(
            &mut self,
            _cible: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn verrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn deverrouiller(&mut self, _cible: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
            Err(ErreurConnexion::SessionFermee)
        }
        async fn fermer(self) -> Result<(), ErreurConnexion> {
            Ok(())
        }
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_doublure_sans_implementation() {
        let mut doublure = Doublure {
            capacites: Capacites::default(),
        };
        let exacte = |e: &ErreurConnexion| {
            matches!(
                e,
                ErreurConnexion::CapaciteAbsente { capacite } if capacite == "confirmed-commit"
            )
        };
        let e = erreur(
            doublure
                .commit_confirme(Duration::from_secs(60), Some("j"))
                .await,
        );
        assert!(exacte(&e), "{e:?}");
        let e = erreur(doublure.confirmer_commit(Some("j")).await);
        assert!(exacte(&e), "{e:?}");
        let e = erreur(doublure.annuler_commit(None).await);
        assert!(exacte(&e), "{e:?}");
        let e = erreur(
            doublure
                .commit_confirme_prolonge(Duration::from_secs(60), "j", None)
                .await,
        );
        assert!(exacte(&e), "{e:?}");

        // La même fonction générique tourne sur une vraie session : elle doit y réussir.
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        derouler_par_le_trait(&mut client)
            .await
            .expect("déroulé sur une session réelle");
    }

    // ------------------------------------------------------------------ pannes et échéance

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_session_coupee_pendant_le_commit() {
        let banc = Banc::j2_coupe_a(EtapeOperation::Applique).await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        let e = erreur(
            client
                .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert!(
            !matches!(
                e.cause(),
                ErreurConnexion::Rpc { .. }
                    | ErreurConnexion::CapaciteAbsente { .. }
                    | ErreurConnexion::OperationRefusee { .. }
            ),
            "une coupure n'est ni une erreur de l'équipement ni un refus local : {e}"
        );
        assert!(!client.est_utilisable());
        // Une session coupée n'envoie plus rien.
        let e = erreur(client.confirmer_commit(Some("mon-jeton")).await);
        assert!(matches!(e.cause(), ErreurConnexion::SessionFermee), "{e}");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_coupure_avec_persist_l_attente_reste() {
        let banc = Banc::j2_coupe_a(EtapeOperation::Applique).await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        let _ = erreur(
            client
                .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert_eq!(attendre_sessions(&banc.sim, 0).await, 0);
        let attente = banc
            .sim
            .confirmation_en_attente()
            .expect("attente persistante");
        assert_eq!(attente.persist.as_deref(), Some("mon-jeton"));
        assert!(running_contient(&banc.sim, "pe-confirme"));

        let mut autre = banc.ouvrir().await;
        autre
            .confirmer_commit(Some("mon-jeton"))
            .await
            .expect("confirmation après la coupure");
        assert!(banc.sim.confirmation_en_attente().is_none());
        assert!(running_contient(&banc.sim, "pe-confirme"));
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn cc_coupure_sans_persist_retour_a_l_etat_d_avant() {
        let banc = Banc::j2_coupe_a(EtapeOperation::Applique).await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        let _ = erreur(client.commit_confirme(Duration::from_secs(90), None).await);
        assert_eq!(attendre_sessions(&banc.sim, 0).await, 0);
        assert!(banc.sim.confirmation_en_attente().is_none());
        assert!(
            running_contient(&banc.sim, "pe-test"),
            "retour à l'état d'avant"
        );
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_echeance_ramene_l_etat_d_avant() {
        let banc = Banc::j2().await;
        let mut lanceur = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut lanceur, "pe-confirme").await;
        lanceur
            .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        banc.sim.avancer(Duration::from_secs(89));
        assert!(
            running_contient(&banc.sim, "pe-confirme"),
            "avant l'échéance"
        );
        assert!(banc.sim.confirmation_en_attente().is_some());
        banc.sim.avancer(Duration::from_secs(2));
        assert!(running_contient(&banc.sim, "pe-test"), "après l'échéance");
        assert!(banc.sim.confirmation_en_attente().is_none());
        let e = erreur(autre.confirmer_commit(Some("mon-jeton")).await);
        assert!(matches!(e.cause(), ErreurConnexion::Rpc { .. }), "{e}");
        assert!(running_contient(&banc.sim, "pe-test"));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_prolonger_repart_le_delai() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        client
            .commit_confirme(Duration::from_secs(90), Some("jeton-1"))
            .await
            .expect("commit confirmé");
        banc.sim.avancer(Duration::from_secs(60));
        client
            .commit_confirme_prolonge(Duration::from_secs(90), "jeton-1", Some("jeton-2"))
            .await
            .expect("prolongation");
        assert_eq!(
            dernier_contenu(&banc.sim),
            "<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist-id>jeton-1</persist-id><persist>jeton-2</persist></commit>"
        );
        let attente = banc.sim.confirmation_en_attente().expect("attente");
        assert_eq!(attente.persist.as_deref(), Some("jeton-2"));
        assert_eq!(attente.echeance, Duration::from_secs(150));
        banc.sim.avancer(Duration::from_secs(80));
        assert!(running_contient(&banc.sim, "pe-confirme"), "140 s < 150 s");

        // L'ancien jeton n'identifie plus rien ; le nouveau confirme.
        let e = erreur(autre.confirmer_commit(Some("jeton-1")).await);
        assert!(matches!(e.cause(), ErreurConnexion::Rpc { .. }), "{e}");
        autre
            .confirmer_commit(Some("jeton-2"))
            .await
            .expect("confirmation par le nouveau jeton");
        banc.sim.avancer(Duration::from_secs(1000));
        assert!(running_contient(&banc.sim, "pe-confirme"));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_prolonger_sans_nouveau_jeton() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        client
            .commit_confirme(Duration::from_secs(90), Some("jeton-1"))
            .await
            .expect("commit confirmé");
        client
            .commit_confirme_prolonge(Duration::from_secs(300), "jeton-1", None)
            .await
            .expect("prolongation");
        assert_eq!(
            dernier_contenu(&banc.sim),
            "<commit><confirmed/><confirm-timeout>300</confirm-timeout><persist-id>jeton-1</persist-id></commit>"
        );
        assert_eq!(
            banc.sim.confirmation_en_attente().map(|a| a.echeance),
            Some(Duration::from_secs(300))
        );
    }

    // ------------------------------------------------------------------ non-régression et octets

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn cc_non_regression_commit_simple() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-simple").await;
        client.commit().await.expect("commit");
        assert_eq!(dernier_contenu(&banc.sim), "<commit/>");
        assert!(running_contient(&banc.sim, "pe-simple"));
        assert!(banc.sim.confirmation_en_attente().is_none());

        preparer_candidat(&mut client, "pe-simple-2").await;
        SessionEquipement::valider_candidat(&mut client)
            .await
            .expect("valider_candidat");
        assert_eq!(dernier_contenu(&banc.sim), "<commit/>");
        assert!(running_contient(&banc.sim, "pe-simple-2"));
        assert!(banc.sim.confirmation_en_attente().is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[tokio::test]
    async fn cc_octets_exacts_vus_par_l_observateur() {
        let banc = Banc::j2().await;
        let obs = Arc::new(Observateur::default());
        let mut client = banc.ouvrir_observe(Arc::clone(&obs)).await;
        let mut autre = banc.ouvrir().await;
        preparer_candidat(&mut client, "pe-confirme").await;
        banc.sim.vider_journal();
        obs.envoyes.lock().expect("verrou").clear();

        client
            .commit_confirme(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        autre
            .confirmer_commit(Some("mon-jeton"))
            .await
            .expect("confirmation");
        client
            .commit_confirme(Duration::from_secs(45), None)
            .await
            .expect("second commit confirmé");
        client.annuler_commit(None).await.expect("annulation");

        let vus: Vec<String> = obs.envoyes.lock().expect("verrou").clone();
        assert_eq!(
            vus.len(),
            3,
            "la session observée a envoyé 3 messages : {vus:?}"
        );
        let journal = rpcs_recus(&banc.sim);
        let du_client: Vec<&MessageJournal> = journal
            .iter()
            .filter(|m| {
                !contenu_rpc(&m.xml).contains("<persist-id>mon-jeton</persist-id></commit>")
            })
            .collect();
        assert_eq!(du_client.len(), 3);
        for (vu, recu) in vus.iter().zip(du_client) {
            assert_eq!(
                vu, &recu.xml,
                "octets envoyés = octets reçus par l'équipement"
            );
            assert!(
                recu.octets.windows(vu.len()).any(|w| w == vu.as_bytes()),
                "le journal d'octets contient le message exact"
            );
            assert!(!vu.contains('\n') && !vu.contains('\r'), "{vu}");
            assert!(!vu.contains("> <"), "espace en trop : {vu}");
        }
        let contenus: Vec<String> = vus.iter().map(|v| contenu_rpc(v)).collect();
        assert_eq!(
            contenus,
            [
                attendu_commit_confirme(90, Some("mon-jeton")),
                attendu_commit_confirme(45, None),
                "<cancel-commit/>".to_owned(),
            ]
        );
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_annuler_sans_commit_en_attente() {
        let banc = Banc::j2().await;
        let mut client = banc.ouvrir().await;
        let e = erreur(client.annuler_commit(None).await);
        assert!(matches!(e.cause(), ErreurConnexion::Rpc { .. }), "{e}");
        assert_eq!(dernier_contenu(&banc.sim), "<cancel-commit/>");
        assert!(client.est_utilisable(), "la session reste utilisable");
        client
            .get_config(IdDatastore::Running, None)
            .await
            .expect("lecture après l'erreur");
        let e = erreur(client.annuler_commit(Some("inconnu")).await);
        assert!(matches!(e.cause(), ErreurConnexion::Rpc { .. }), "{e}");
        assert!(client.est_utilisable());
    }
}
