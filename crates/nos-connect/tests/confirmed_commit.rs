//! Tests d'acceptation verrouillés (WP225T) : commit confirmé, `persist`, `persist-id` et
//! `cancel-commit` dans le client NETCONF de `nos-connect` (RFC 6241 §8.4).
//!
//! Écrits contre les signatures du squelette de `netconf_client.rs` (WP225T, contrat WP203 §11) et
//! contre le simulateur J2 de `nos-testkit` (WP223) : `ConfigSimulator::new_j2`, horloge
//! manuelle (`advance`), pannes à une étape (`Trigger::Step`), journal des messages reçus.
//! Le journal du simulateur est l'oracle indépendant de ce que le client envoie réellement.
//!
//! Choix de lecture :
//! - une erreur rendue par `ClientNetconf` est `Operation { .. }` ; sa nature se teste par
//!   `cause()` ; les méthodes par défaut du trait `DeviceSession` rendent `AbsentCapability`
//!   **sans** enveloppe ;
//! - la forme exacte de l'échappement XML d'un jeton n'est pas fixée (`&quot;` ou `"` dans un
//!   texte) : le test relit le texte avec l'oracle `NodeXml` et vérifie `&amp;`, `&lt;` ;
//! - le simulateur à l'horloge manuelle part de zéro : l'échéance d'un commit confirmé lancé avant
//!   tout `advance` vaut le délai demandé ;
//! - un équipement qui n'annonce que `confirmed-commit:1.0` (URI ajoutée par
//!   `capabilities_additional`) reçoit un refus local pour `persist` et `AbsentCapability` pour
//!   `cancel-commit` (contrat WP203 §11).
//
// exigence-na: RFC6241-8.3.4.1-MUST-1 règle du serveur (commit refusé si candidate invalide) ; non-régression du seul message `<commit/>` ci-dessous

#[cfg(test)]
mod tests {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use nos_connect::errors::{ConnectionError, RpcLabel};
    use nos_connect::netconf_client::{
        Capabilities, ClientNetconf, Connector, NetconfConnector, Filter, ExchangeObserver,
        OptionsEdition, DeviceSession,
    };
    use nos_connect::netconf_transport::{
        Authentication, SshTarget, TransportTimeouts, Secret, HostVerification,
    };
    use nos_connect::profile::EffectiveSettings;
    use nos_data::tree::IdDatastore;
    use nos_testkit::sim_behaviors::{Trigger, Effect, OperationStep, Failure, Repetition};
    use nos_testkit::sim_netconf::{
        Authentication as AuthentificationSim, ConfigSimulator, LogMessage,
        SimulatorHandle, Direction, Simulator,
    };
    use nos_testkit::sim_store::{Datastore, NodeXml};
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};

    const INITIAL_CONFIG: &str = concat!(
        "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
        "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom></conf>",
        "</data>"
    );

    const CAP_CC_1_0: &str = "urn:ietf:params:netconf:capability:confirmed-commit:1.0";

    // ------------------------------------------------------------------ aides : simulateur

    fn random() -> String {
        let mut h = RandomState::new().build_hasher();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        h.write_u128(nanos);
        format!("{:016x}", h.finish())
    }

    struct Bench {
        sim: SimulatorHandle,
        user: String,
        password: String,
    }

    impl Bench {
        /// Simulateur J2 (`confirmed-commit:1.1`), horloge manuelle.
        async fn j2() -> Bench {
            Bench::start(|c| {
                c.manual_clock = true;
            })
            .await
        }

        /// Simulateur J2 dont le premier `commit` est coupé à l'étape donnée.
        async fn j2_cut_at(step: OperationStep) -> Bench {
            Bench::start(|c| {
                c.manual_clock = true;
                c.behaviors.outages.push(Failure {
                    trigger: Trigger::Step {
                        operation: "commit".to_owned(),
                        step,
                    },
                    effect: Effect::CutConnection,
                    repetition: Repetition::Once,
                });
            })
            .await
        }

        /// Simulateur de J0/J1 : ni `confirmed-commit`, ni `validate`.
        async fn without_confirmed_commit() -> Bench {
            Bench::start_base(|_| {}).await
        }

        /// Simulateur qui n'annonce que `confirmed-commit:1.0`.
        async fn confirmed_commit_1_0() -> Bench {
            Bench::start_base(|c| {
                c.capabilities_additional.push(CAP_CC_1_0.to_owned());
            })
            .await
        }

        async fn start(setting: impl FnOnce(&mut ConfigSimulator)) -> Bench {
            Bench::build(true, setting).await
        }

        async fn start_base(setting: impl FnOnce(&mut ConfigSimulator)) -> Bench {
            Bench::build(false, setting).await
        }

        async fn build(j2: bool, setting: impl FnOnce(&mut ConfigSimulator)) -> Bench {
            let user = format!("u{}", random());
            let password = format!("p{}{}", random(), random());
            let auth = AuthentificationSim::Password {
                user: user.clone(),
                password: password.clone(),
            };
            let mut config = if j2 {
                ConfigSimulator::new_j2("sim-wp225t", auth)
            } else {
                ConfigSimulator::new_value("sim-wp225t", auth)
            };
            let initial = NodeXml::parse(INITIAL_CONFIG).expect("config initiale");
            config.config_initial = Some(Arc::new(initial));
            setting(&mut config);
            let sim = Simulator::start(config).await.expect("simulateur");
            Bench {
                sim,
                user,
                password,
            }
        }

        fn target(&self) -> SshTarget {
            let address = self.sim.address();
            let mut target = SshTarget::new_value(
                "127.0.0.1",
                &self.user,
                Authentication::Password(Secret::new(self.password.clone())),
                HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
            );
            target.port = address.port();
            target
        }

        async fn open(&self) -> ClientNetconf {
            match connector().open(&self.target(), None).await {
                Ok(client) => client,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }

        async fn open_observed(&self, observation: Arc<Observer>) -> ClientNetconf {
            match connector().open(&self.target(), Some(observation)).await {
                Ok(client) => client,
                Err(e) => panic!("ouverture de session impossible : {e}"),
            }
        }
    }

    fn connector() -> NetconfConnector {
        NetconfConnector::new().with_timeouts(TransportTimeouts {
            connection: Duration::from_secs(10),
            response: Duration::from_secs(10),
        })
    }

    #[derive(Default)]
    struct Observer {
        sent_all: Mutex<Vec<String>>,
    }

    impl ExchangeObserver for Observer {
        fn sent(&self, message: &[u8]) {
            if let Ok(mut v) = self.sent_all.lock() {
                v.push(String::from_utf8_lossy(message).into_owned());
            }
        }
        fn received(&self, _message: &[u8]) {}
    }

    fn error<T>(outcome: Result<T, ConnectionError>) -> ConnectionError {
        match outcome {
            Err(e) => e,
            Ok(_) => panic!("une erreur était attendue"),
        }
    }

    fn is_capability_cc(e: &ConnectionError) -> bool {
        matches!(
            e.cause(),
            ConnectionError::AbsentCapability { capability } if capability.contains("confirmed-commit")
        )
    }

    fn is_denial(e: &ConnectionError) -> bool {
        matches!(e.cause(), ConnectionError::DeniedOperation { .. })
    }

    /// Messages `<rpc>` reçus par le simulateur, dans l'ordre.
    fn rpcs_received(sim: &SimulatorHandle) -> Vec<LogMessage> {
        sim.log()
            .into_iter()
            .filter(|m| m.direction == Direction::Received && m.xml.trim_start().starts_with("<rpc"))
            .collect()
    }

    /// Contenu d'un `<rpc>` : ce qui est entre la balise ouvrante et `</rpc>`.
    fn rpc_content(message: &str) -> String {
        let start = message.find('>').map_or(0, |p| p + 1);
        let end = message.rfind("</rpc>").unwrap_or(message.len());
        message[start..end].to_owned()
    }

    fn received_contents(sim: &SimulatorHandle) -> Vec<String> {
        rpcs_received(sim)
            .iter()
            .map(|m| rpc_content(&m.xml))
            .collect()
    }

    fn last_content(sim: &SimulatorHandle) -> String {
        received_contents(sim).pop().unwrap_or_default()
    }

    fn load_name(name: &str) -> Vec<u8> {
        format!("<conf xmlns=\"urn:example:conf\"><nom>{name}</nom></conf>").into_bytes()
    }

    async fn prepare_candidate(client: &mut ClientNetconf, name: &str) {
        client
            .edit_config(
                IdDatastore::Candidate,
                &load_name(name),
                &OptionsEdition::default(),
            )
            .await
            .expect("edit-config candidate");
    }

    fn running_contains(sim: &SimulatorHandle, name: &str) -> bool {
        sim.config(Datastore::Running)
            .serialize()
            .contains(&format!("<nom>{name}</nom>"))
    }

    fn expected_commit_confirmed(seconds: u64, persist: Option<&str>) -> String {
        let token = persist.map_or(String::new(), |j| format!("<persist>{j}</persist>"));
        format!("<commit><confirmed/><confirm-timeout>{seconds}</confirm-timeout>{token}</commit>")
    }

    async fn wait_sessions(sim: &SimulatorHandle, expected: usize) -> usize {
        for _ in 0..60 {
            if sim.sessions_open() == expected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        sim.sessions_open()
    }

    // ------------------------------------------------------------------ envoi des messages

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_confirmed_commit_timeout_and_token() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        client
            .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        assert_eq!(
            last_content(&bench.sim),
            "<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist>mon-jeton</persist></commit>"
        );
        assert!(
            running_contains(&bench.sim, "pe-confirme"),
            "running provisoire"
        );
        let waiting = bench.sim.confirmation_pending().expect("attente");
        assert_eq!(waiting.persist.as_deref(), Some("mon-jeton"));
        assert_eq!(waiting.deadline, Duration::from_secs(90));
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn cc_confirmed_commit_without_token() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        client
            .confirmed_commit(Duration::from_secs(60), None)
            .await
            .expect("commit confirmé");
        let content = last_content(&bench.sim);
        assert_eq!(
            content,
            "<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>"
        );
        assert!(!content.contains("<persist"));
        let waiting = bench.sim.confirmation_pending().expect("attente");
        assert!(waiting.persist.is_none());
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_timeout_written_in_seconds() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut client, "pe-delai").await;
        let case = [
            (Duration::from_secs(1), 1_u64, "j-un"),
            (Duration::from_secs(600), 600, "j-six-cents"),
            (Duration::from_secs(90 * 60), 5400, "j-longue"),
        ];
        for (timeout, seconds, token) in case {
            client
                .confirmed_commit(timeout, Some(token))
                .await
                .expect("commit confirmé");
            assert_eq!(
                last_content(&bench.sim),
                expected_commit_confirmed(seconds, Some(token))
            );
            let waiting = bench.sim.confirmation_pending().expect("attente");
            assert_eq!(waiting.deadline, Duration::from_secs(seconds));
            other
                .confirm_commit(Some(token))
                .await
                .expect("confirmation");
        }
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_confirm_with_persist_id() {
        let bench = Bench::j2().await;
        let mut launcher = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut launcher, "pe-confirme").await;
        launcher
            .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        other
            .confirm_commit(Some("mon-jeton"))
            .await
            .expect("confirmation depuis une autre session");
        assert_eq!(
            last_content(&bench.sim),
            "<commit><persist-id>mon-jeton</persist-id></commit>"
        );
        assert!(bench.sim.confirmation_pending().is_none());
        bench.sim.advance(Duration::from_secs(1000));
        assert!(
            running_contains(&bench.sim, "pe-confirme"),
            "le changement reste"
        );
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn cc_confirm_without_persist_id() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        client
            .confirmed_commit(Duration::from_secs(90), None)
            .await
            .expect("commit confirmé");
        client
            .confirm_commit(None)
            .await
            .expect("confirmation sur la même session");
        assert_eq!(last_content(&bench.sim), "<commit/>");
        assert!(bench.sim.confirmation_pending().is_none());
        bench.sim.advance(Duration::from_secs(1000));
        assert!(
            running_contains(&bench.sim, "pe-confirme"),
            "le changement reste"
        );
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_cancel_without_persist_id() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        client
            .confirmed_commit(Duration::from_secs(90), None)
            .await
            .expect("commit confirmé");
        assert!(running_contains(&bench.sim, "pe-confirme"));
        client.cancel_commit(None).await.expect("cancel-commit");
        assert_eq!(last_content(&bench.sim), "<cancel-commit/>");
        assert!(running_contains(&bench.sim, "pe-test"), "retour immédiat");
        assert!(bench.sim.confirmation_pending().is_none());
    }

    // exigence: RFC6241-8.4.4.1-MUST-2
    #[tokio::test]
    async fn cc_cancel_with_persist_id_other_session() {
        let bench = Bench::j2().await;
        let mut launcher = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut launcher, "pe-confirme").await;
        launcher
            .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        other
            .cancel_commit(Some("mon-jeton"))
            .await
            .expect("cancel-commit avec persist-id");
        assert_eq!(
            last_content(&bench.sim),
            "<cancel-commit><persist-id>mon-jeton</persist-id></cancel-commit>"
        );
        assert!(running_contains(&bench.sim, "pe-test"), "retour immédiat");
        assert!(bench.sim.confirmation_pending().is_none());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_bad_persist_id_rpc_error() {
        let bench = Bench::j2().await;
        let mut launcher = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut launcher, "pe-confirme").await;
        launcher
            .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        let e = error(other.confirm_commit(Some("faux-jeton")).await);
        match e.cause() {
            ConnectionError::Rpc { errors, .. } => {
                assert!(
                    errors
                        .iter()
                        .any(|r| r.label == RpcLabel::InvalidValue),
                    "{e}"
                );
            }
            other => panic!("Rpc attendue, reçu {other:?}"),
        }
        let waiting = bench.sim.confirmation_pending().expect("l'attente reste");
        assert_eq!(waiting.persist.as_deref(), Some("mon-jeton"));
        assert!(running_contains(&bench.sim, "pe-confirme"));
        assert!(other.is_usable());
    }

    // ------------------------------------------------------------------ contrôles locaux

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_capability_absent_confirmed_commit() {
        let bench = Bench::without_confirmed_commit().await;
        let mut client = bench.open().await;
        let e = error(
            client
                .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert!(is_capability_cc(&e), "{e}");
        let e = error(client.confirmed_commit(Duration::from_secs(90), None).await);
        assert!(is_capability_cc(&e), "{e}");
        let e = error(
            client
                .commit_confirmed_extended(Duration::from_secs(90), "mon-jeton", None)
                .await,
        );
        assert!(is_capability_cc(&e), "{e}");
        assert!(
            rpcs_received(&bench.sim).is_empty(),
            "rien après le <hello> : {:?}",
            received_contents(&bench.sim)
        );
        assert!(client.is_usable());
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_capability_absent_cancel() {
        let bench = Bench::without_confirmed_commit().await;
        let mut client = bench.open().await;
        let e = error(client.cancel_commit(None).await);
        assert!(is_capability_cc(&e), "{e}");
        let e = error(client.cancel_commit(Some("mon-jeton")).await);
        assert!(is_capability_cc(&e), "{e}");
        let e = error(client.confirm_commit(Some("mon-jeton")).await);
        assert!(is_capability_cc(&e), "{e}");
        assert!(rpcs_received(&bench.sim).is_empty(), "rien d'envoyé");
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_device_1_0_denial_persist_and_cancel() {
        let bench = Bench::confirmed_commit_1_0().await;
        let mut client = bench.open().await;
        assert!(client.capabilities().confirmed_commit, "1.0 reconnue");
        let e = error(
            client
                .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert!(is_denial(&e), "persist vers un équipement 1.0 seul : {e}");
        let e = error(
            client
                .commit_confirmed_extended(Duration::from_secs(90), "mon-jeton", Some("autre"))
                .await,
        );
        assert!(is_denial(&e) || is_capability_cc(&e), "{e}");
        let e = error(client.cancel_commit(None).await);
        assert!(is_capability_cc(&e), "cancel-commit exige la 1.1 : {e}");
        assert!(rpcs_received(&bench.sim).is_empty(), "rien d'envoyé");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_timeout_zero_refused() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        for timeout in [Duration::ZERO, Duration::from_millis(500)] {
            let e = error(client.confirmed_commit(timeout, Some("mon-jeton")).await);
            assert!(is_denial(&e), "{timeout:?} : {e}");
            let e = error(client.confirmed_commit(timeout, None).await);
            assert!(is_denial(&e), "{timeout:?} : {e}");
            let e = error(
                client
                    .commit_confirmed_extended(timeout, "mon-jeton", None)
                    .await,
            );
            assert!(is_denial(&e), "{timeout:?} : {e}");
        }
        assert!(rpcs_received(&bench.sim).is_empty(), "rien d'envoyé");
        assert!(client.is_usable());
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_token_empty_refused() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        let e = error(
            client
                .confirmed_commit(Duration::from_secs(60), Some(""))
                .await,
        );
        assert!(is_denial(&e), "{e}");
        let e = error(client.confirm_commit(Some("")).await);
        assert!(is_denial(&e), "{e}");
        let e = error(client.cancel_commit(Some("")).await);
        assert!(is_denial(&e), "{e}");
        let e = error(
            client
                .commit_confirmed_extended(Duration::from_secs(60), "", None)
                .await,
        );
        assert!(is_denial(&e), "{e}");
        let e = error(
            client
                .commit_confirmed_extended(Duration::from_secs(60), "mon-jeton", Some(""))
                .await,
        );
        assert!(is_denial(&e), "{e}");
        assert!(rpcs_received(&bench.sim).is_empty(), "rien d'envoyé");
        assert!(client.is_usable());
    }

    // ------------------------------------------------------------------ jeton hostile

    // exigence: BRIEF-TEST-7
    #[tokio::test]
    async fn cc_token_escaped_in_xml() {
        let token = "a<b>&\"c'";
        let bench = Bench::j2().await;
        let mut launcher = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut launcher, "pe-confirme").await;
        launcher
            .confirmed_commit(Duration::from_secs(60), Some(token))
            .await
            .expect("commit confirmé avec un jeton hostile");
        let content = last_content(&bench.sim);
        assert!(!content.contains("a<b>"), "jeton non échappé : {content}");
        assert!(content.contains("&lt;"), "{content}");
        assert!(content.contains("&amp;"), "{content}");
        assert!(
            !content.contains("&amp;lt;"),
            "double échappement : {content}"
        );
        assert!(
            !content.contains("&amp;amp;"),
            "double échappement : {content}"
        );
        let node = NodeXml::parse(&content).expect("XML bien formé");
        let persist = node
            .children
            .iter()
            .find(|e| e.name == "persist")
            .expect("<persist>");
        assert_eq!(persist.text.as_deref(), Some(token));
        let waiting = bench.sim.confirmation_pending().expect("attente");
        assert_eq!(waiting.persist.as_deref(), Some(token));

        other
            .confirm_commit(Some(token))
            .await
            .expect("confirmation avec le même jeton");
        let content = last_content(&bench.sim);
        let node = NodeXml::parse(&content).expect("XML bien formé");
        let id = node
            .children
            .iter()
            .find(|e| e.name == "persist-id")
            .expect("<persist-id>");
        assert_eq!(id.text.as_deref(), Some(token));
        assert!(bench.sim.confirmation_pending().is_none());
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn prop_cc_token_xml_round_trip() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        // Les destructeurs des sessions ont besoin du contexte du runtime, même en cas de panique.
        let _context = rt.enter();
        let bench = rt.block_on(Bench::j2());
        let mut launcher = rt.block_on(bench.open());
        let other = rt.block_on(bench.open());
        rt.block_on(prepare_candidate(&mut launcher, "pe-prop"));
        let launcher = std::cell::Cell::new(Some(launcher));
        let other = std::cell::Cell::new(Some(other));

        let mut runner = TestRunner::new(Config {
            cases: 128,
            failure_persistence: None,
            ..Config::default()
        });
        let outcome = runner.run(&"[a-zA-Z0-9<>&\"'._-]{1,64}", |token| {
            bench.sim.clear_log();
            let (Some(mut l), Some(mut c)) = (launcher.take(), other.take()) else {
                return Err(TestCaseError::fail("clients perdus"));
            };
            let (a, b) = rt.block_on(async {
                let a = l
                    .confirmed_commit(Duration::from_secs(30), Some(&token))
                    .await;
                let received = last_content(&bench.sim);
                let b = c.confirm_commit(Some(&token)).await;
                (a.map(|()| received), b)
            });
            launcher.set(Some(l));
            other.set(Some(c));
            let received = a.map_err(|e| TestCaseError::fail(format!("{e}")))?;
            b.map_err(|e| TestCaseError::fail(format!("{e}")))?;
            let node = NodeXml::parse(&received)
                .map_err(|e| TestCaseError::fail(format!("XML mal formé : {e:?} dans {received}")))?;
            let persist = node.children.iter().find(|e| e.name == "persist");
            prop_assert_eq!(
                persist.and_then(|p| p.text.as_deref()),
                Some(token.as_str())
            );
            prop_assert!(bench.sim.confirmation_pending().is_none());
            Ok(())
        });
        if let Err(e) = outcome {
            panic!("{e}");
        }
    }

    // ------------------------------------------------------------------ trait SessionEquipement

    /// Lance, confirme, annule et prolonge par le trait seulement.
    async fn run_via_trait<S: DeviceSession>(s: &mut S) -> Result<(), ConnectionError> {
        s.confirmed_commit(Duration::from_secs(90), Some("jeton-a"))
            .await?;
        s.confirm_commit(Some("jeton-a")).await?;
        s.confirmed_commit(Duration::from_secs(60), Some("jeton-b"))
            .await?;
        s.commit_confirmed_extended(Duration::from_secs(120), "jeton-b", Some("jeton-c"))
            .await?;
        s.cancel_commit(Some("jeton-c")).await?;
        s.confirmed_commit(Duration::from_secs(60), None).await?;
        s.cancel_commit(None).await
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_via_session_trait() {
        let expected = [
            "<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist>jeton-a</persist></commit>",
            "<commit><persist-id>jeton-a</persist-id></commit>",
            "<commit><confirmed/><confirm-timeout>60</confirm-timeout><persist>jeton-b</persist></commit>",
            "<commit><confirmed/><confirm-timeout>120</confirm-timeout><persist-id>jeton-b</persist-id><persist>jeton-c</persist></commit>",
            "<cancel-commit><persist-id>jeton-c</persist-id></cancel-commit>",
            "<commit><confirmed/><confirm-timeout>60</confirm-timeout></commit>",
            "<cancel-commit/>",
        ];

        let bench_trait = Bench::j2().await;
        let mut by_trait = bench_trait.open().await;
        run_via_trait(&mut by_trait)
            .await
            .expect("déroulé par le trait");
        assert_eq!(received_contents(&bench_trait.sim), expected);

        // Mêmes messages par les méthodes de `ClientNetconf`.
        let bench_direct = Bench::j2().await;
        let mut direct = bench_direct.open().await;
        direct
            .confirmed_commit(Duration::from_secs(90), Some("jeton-a"))
            .await
            .expect("1");
        direct.confirm_commit(Some("jeton-a")).await.expect("2");
        direct
            .confirmed_commit(Duration::from_secs(60), Some("jeton-b"))
            .await
            .expect("3");
        direct
            .commit_confirmed_extended(Duration::from_secs(120), "jeton-b", Some("jeton-c"))
            .await
            .expect("4");
        direct.cancel_commit(Some("jeton-c")).await.expect("5");
        direct
            .confirmed_commit(Duration::from_secs(60), None)
            .await
            .expect("6");
        direct.cancel_commit(None).await.expect("7");
        assert_eq!(
            received_contents(&bench_direct.sim),
            received_contents(&bench_trait.sim)
        );
    }

    /// Doublure écrite comme en J1 : aucune des méthodes de commit confirmé n'est écrite.
    struct TestDouble {
        capabilities: Capabilities,
    }

    impl DeviceSession for TestDouble {
        fn capabilities(&self) -> &Capabilities {
            &self.capabilities
        }
        fn is_usable(&self) -> bool {
            true
        }
        fn settings(&self) -> Option<&EffectiveSettings> {
            None
        }
        async fn read_config(
            &mut self,
            _source: IdDatastore,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn read_state(
            &mut self,
            _filter: Option<&Filter>,
        ) -> Result<Vec<u8>, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn obtain_schema(
            &mut self,
            _identifier: &str,
            _version: Option<&str>,
            _format: &str,
        ) -> Result<String, ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn edit(
            &mut self,
            _target: IdDatastore,
            _config: &[u8],
            _options: &OptionsEdition,
        ) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn acquire_lock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn unlock(&mut self, _target: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn validate(&mut self, _source: IdDatastore) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn validate_candidate(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn abandon(&mut self) -> Result<(), ConnectionError> {
            Err(ConnectionError::ClosedSession)
        }
        async fn close(self) -> Result<(), ConnectionError> {
            Ok(())
        }
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_test_double_without_implementation() {
        let mut test_double = TestDouble {
            capabilities: Capabilities::default(),
        };
        let exact = |e: &ConnectionError| {
            matches!(
                e,
                ConnectionError::AbsentCapability { capability } if capability == "confirmed-commit"
            )
        };
        let e = error(
            test_double
                .confirmed_commit(Duration::from_secs(60), Some("j"))
                .await,
        );
        assert!(exact(&e), "{e:?}");
        let e = error(test_double.confirm_commit(Some("j")).await);
        assert!(exact(&e), "{e:?}");
        let e = error(test_double.cancel_commit(None).await);
        assert!(exact(&e), "{e:?}");
        let e = error(
            test_double
                .commit_confirmed_extended(Duration::from_secs(60), "j", None)
                .await,
        );
        assert!(exact(&e), "{e:?}");

        // La même fonction générique tourne sur une vraie session : elle doit y réussir.
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        run_via_trait(&mut client)
            .await
            .expect("déroulé sur une session réelle");
    }

    // ------------------------------------------------------------------ pannes et échéance

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_session_cut_during_commit() {
        let bench = Bench::j2_cut_at(OperationStep::Applied).await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        let e = error(
            client
                .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert!(
            !matches!(
                e.cause(),
                ConnectionError::Rpc { .. }
                    | ConnectionError::AbsentCapability { .. }
                    | ConnectionError::DeniedOperation { .. }
            ),
            "une coupure n'est ni une erreur de l'équipement ni un refus local : {e}"
        );
        assert!(!client.is_usable());
        // Une session coupée n'envoie plus rien.
        let e = error(client.confirm_commit(Some("mon-jeton")).await);
        assert!(matches!(e.cause(), ConnectionError::ClosedSession), "{e}");
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_outage_with_persist_wait_remains() {
        let bench = Bench::j2_cut_at(OperationStep::Applied).await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        let _ = error(
            client
                .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
                .await,
        );
        assert_eq!(wait_sessions(&bench.sim, 0).await, 0);
        let waiting = bench
            .sim
            .confirmation_pending()
            .expect("attente persistante");
        assert_eq!(waiting.persist.as_deref(), Some("mon-jeton"));
        assert!(running_contains(&bench.sim, "pe-confirme"));

        let mut other = bench.open().await;
        other
            .confirm_commit(Some("mon-jeton"))
            .await
            .expect("confirmation après la coupure");
        assert!(bench.sim.confirmation_pending().is_none());
        assert!(running_contains(&bench.sim, "pe-confirme"));
    }

    // exigence: RFC6241-8.4.1-MUST-2
    #[tokio::test]
    async fn cc_outage_without_persist_returns_to_prior_state() {
        let bench = Bench::j2_cut_at(OperationStep::Applied).await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        let _ = error(client.confirmed_commit(Duration::from_secs(90), None).await);
        assert_eq!(wait_sessions(&bench.sim, 0).await, 0);
        assert!(bench.sim.confirmation_pending().is_none());
        assert!(
            running_contains(&bench.sim, "pe-test"),
            "retour à l'état d'avant"
        );
    }

    // exigence: RFC6241-8.4.1-MUST-1
    #[tokio::test]
    async fn cc_deadline_reverts_to_prior_state() {
        let bench = Bench::j2().await;
        let mut launcher = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut launcher, "pe-confirme").await;
        launcher
            .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        bench.sim.advance(Duration::from_secs(89));
        assert!(
            running_contains(&bench.sim, "pe-confirme"),
            "avant l'échéance"
        );
        assert!(bench.sim.confirmation_pending().is_some());
        bench.sim.advance(Duration::from_secs(2));
        assert!(running_contains(&bench.sim, "pe-test"), "après l'échéance");
        assert!(bench.sim.confirmation_pending().is_none());
        let e = error(other.confirm_commit(Some("mon-jeton")).await);
        assert!(matches!(e.cause(), ConnectionError::Rpc { .. }), "{e}");
        assert!(running_contains(&bench.sim, "pe-test"));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_extend_restarts_timeout() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        let mut other = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        client
            .confirmed_commit(Duration::from_secs(90), Some("jeton-1"))
            .await
            .expect("commit confirmé");
        bench.sim.advance(Duration::from_secs(60));
        client
            .commit_confirmed_extended(Duration::from_secs(90), "jeton-1", Some("jeton-2"))
            .await
            .expect("prolongation");
        assert_eq!(
            last_content(&bench.sim),
            "<commit><confirmed/><confirm-timeout>90</confirm-timeout><persist-id>jeton-1</persist-id><persist>jeton-2</persist></commit>"
        );
        let waiting = bench.sim.confirmation_pending().expect("attente");
        assert_eq!(waiting.persist.as_deref(), Some("jeton-2"));
        assert_eq!(waiting.deadline, Duration::from_secs(150));
        bench.sim.advance(Duration::from_secs(80));
        assert!(running_contains(&bench.sim, "pe-confirme"), "140 s < 150 s");

        // L'ancien jeton n'identifie plus rien ; le nouveau confirme.
        let e = error(other.confirm_commit(Some("jeton-1")).await);
        assert!(matches!(e.cause(), ConnectionError::Rpc { .. }), "{e}");
        other
            .confirm_commit(Some("jeton-2"))
            .await
            .expect("confirmation par le nouveau jeton");
        bench.sim.advance(Duration::from_secs(1000));
        assert!(running_contains(&bench.sim, "pe-confirme"));
    }

    // exigence: RFC6241-8.4.1-MUST-3
    #[tokio::test]
    async fn cc_extend_without_new_token() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        client
            .confirmed_commit(Duration::from_secs(90), Some("jeton-1"))
            .await
            .expect("commit confirmé");
        client
            .commit_confirmed_extended(Duration::from_secs(300), "jeton-1", None)
            .await
            .expect("prolongation");
        assert_eq!(
            last_content(&bench.sim),
            "<commit><confirmed/><confirm-timeout>300</confirm-timeout><persist-id>jeton-1</persist-id></commit>"
        );
        assert_eq!(
            bench.sim.confirmation_pending().map(|a| a.deadline),
            Some(Duration::from_secs(300))
        );
    }

    // ------------------------------------------------------------------ non-régression et octets

    // exigence: RFC6241-8.3.4.1-MUST-2
    #[tokio::test]
    async fn cc_non_regression_simple_commit() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        prepare_candidate(&mut client, "pe-simple").await;
        client.commit().await.expect("commit");
        assert_eq!(last_content(&bench.sim), "<commit/>");
        assert!(running_contains(&bench.sim, "pe-simple"));
        assert!(bench.sim.confirmation_pending().is_none());

        prepare_candidate(&mut client, "pe-simple-2").await;
        DeviceSession::validate_candidate(&mut client)
            .await
            .expect("valider_candidat");
        assert_eq!(last_content(&bench.sim), "<commit/>");
        assert!(running_contains(&bench.sim, "pe-simple-2"));
        assert!(bench.sim.confirmation_pending().is_none());
    }

    // exigence: BRIEF-TRACE-1
    #[tokio::test]
    async fn cc_bytes_exact_seen_by_observer() {
        let bench = Bench::j2().await;
        let observation = Arc::new(Observer::default());
        let mut client = bench.open_observed(Arc::clone(&observation)).await;
        let mut other = bench.open().await;
        prepare_candidate(&mut client, "pe-confirme").await;
        bench.sim.clear_log();
        observation.sent_all.lock().expect("verrou").clear();

        client
            .confirmed_commit(Duration::from_secs(90), Some("mon-jeton"))
            .await
            .expect("commit confirmé");
        other
            .confirm_commit(Some("mon-jeton"))
            .await
            .expect("confirmation");
        client
            .confirmed_commit(Duration::from_secs(45), None)
            .await
            .expect("second commit confirmé");
        client.cancel_commit(None).await.expect("annulation");

        let seen_items: Vec<String> = observation.sent_all.lock().expect("verrou").clone();
        assert_eq!(
            seen_items.len(),
            3,
            "la session observée a envoyé 3 messages : {seen_items:?}"
        );
        let log = rpcs_received(&bench.sim);
        let client: Vec<&LogMessage> = log
            .iter()
            .filter(|m| {
                !rpc_content(&m.xml).contains("<persist-id>mon-jeton</persist-id></commit>")
            })
            .collect();
        assert_eq!(client.len(), 3);
        for (seen, received) in seen_items.iter().zip(client) {
            assert_eq!(
                seen, &received.xml,
                "octets envoyés = octets reçus par l'équipement"
            );
            assert!(
                received.bytes.windows(seen.len()).any(|w| w == seen.as_bytes()),
                "le journal d'octets contient le message exact"
            );
            assert!(!seen.contains('\n') && !seen.contains('\r'), "{seen}");
            assert!(!seen.contains("> <"), "espace en trop : {seen}");
        }
        let contents: Vec<String> = seen_items.iter().map(|v| rpc_content(v)).collect();
        assert_eq!(
            contents,
            [
                expected_commit_confirmed(90, Some("mon-jeton")),
                expected_commit_confirmed(45, None),
                "<cancel-commit/>".to_owned(),
            ]
        );
    }

    // exigence: RFC6241-8.4.4.1-MUST-1
    #[tokio::test]
    async fn cc_cancel_without_pending_commit() {
        let bench = Bench::j2().await;
        let mut client = bench.open().await;
        let e = error(client.cancel_commit(None).await);
        assert!(matches!(e.cause(), ConnectionError::Rpc { .. }), "{e}");
        assert_eq!(last_content(&bench.sim), "<cancel-commit/>");
        assert!(client.is_usable(), "la session reste utilisable");
        client
            .get_config(IdDatastore::Running, None)
            .await
            .expect("lecture après l'erreur");
        let e = error(client.cancel_commit(Some("inconnu")).await);
        assert!(matches!(e.cause(), ConnectionError::Rpc { .. }), "{e}");
        assert!(client.is_usable());
    }
}
