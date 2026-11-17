//! Locked failure scenarios (WP512T): a simulated Juniper device that goes silent.
//!
//! The profile is invented in this file (shape of the WP501 contract, no vendor content); its
//! timeouts (`timeouts.response_s: 1`) are those the session must respect. The simulator of
//! `nos-testkit` stays connected but does not answer (`Effect::Silent`).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::errors::{ConnectionError, WriteEffect};
use nos_connect::netconf_client::{
    ClientNetconf, Connector, DeviceSession, NetconfConnector, OptionsEdition,
};
use nos_connect::netconf_transport::{Authentication, HostVerification, Secret, SshTarget};
use nos_connect::profile::{DeviceProfile, WriteStrategy};
use nos_data::tree::IdDatastore;
use nos_testkit::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use nos_testkit::sim_netconf::{
    Authentication as AuthentificationSim, ConfigSimulator, Direction, Simulator, SimulatorHandle,
};
use nos_testkit::sim_store::NodeXml;

const PROFILE: &str = "name: junos-muet\n\
brand: juniper\n\
model: junos-router\n\
family: junos\n\
support_level: simulateur\n\
recognition: [\"urn:ietf:params:netconf:capability:candidate:1.0\"]\n\
transport: { type: netconf, port: 830 }\n\
modules: { source: get-schema, departure: [\"junos-essai-*\"] }\n\
target_datastore: candidate\n\
read_filters: ['<configuration xmlns=\"http://xml.example.test/junos-essai\"/>']\n\
write_strategy:\n  type: candidate-commit\n\
timeouts: { connection_s: 5, response_s: 1 }\n";

const INITIAL_CONFIG: &str = concat!(
    "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">",
    "<conf xmlns=\"urn:example:conf\"><nom>pe-test</nom></conf>",
    "</data>"
);
const LOAD: &str = "<conf xmlns=\"urn:example:conf\"><nom>pe-muet</nom></conf>";

fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    match outcome {
        Ok(v) => v,
        Err(e) => panic!("{context} : {e:?}"),
    }
}

fn error_of<T: std::fmt::Debug>(outcome: Result<T, ConnectionError>) -> ConnectionError {
    match outcome {
        Ok(v) => panic!("une erreur était attendue, obtenu {v:?}"),
        Err(e) => e,
    }
}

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
    /// Simulator silent from the given operation on.
    async fn silent_on(operation: &str) -> Bench {
        let user = format!("u{}", random());
        let password = format!("p{}{}", random(), random());
        let auth = AuthentificationSim::Password {
            user: user.clone(),
            password: password.clone(),
        };
        let mut config = ConfigSimulator::new_value("sim-wp512t-muet", auth);
        config.config_initial = Some(Arc::new(ok(
            NodeXml::parse(INITIAL_CONFIG),
            "configuration initiale",
        )));
        config.behaviors.outages.push(Failure {
            trigger: Trigger::Operation(operation.to_owned()),
            effect: Effect::Silent,
            repetition: Repetition::Always,
        });
        let sim = ok(Simulator::start(config).await, "démarrage du simulateur");
        Bench {
            sim,
            user,
            password,
        }
    }

    async fn open(&self, profile: &DeviceProfile) -> ClientNetconf {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            HostVerification::Fingerprint(self.sim.fingerprint_host_key()),
        );
        target.port = self.sim.address().port();
        ok(
            NetconfConnector::per_profile(profile.clone())
                .open(&target, None)
                .await,
            "ouverture de la session",
        )
    }

    /// Names of the operations received, in order.
    fn operations(&self) -> Vec<String> {
        self.sim
            .log()
            .into_iter()
            .filter(|m| {
                m.direction == Direction::Received && m.xml.trim_start().starts_with("<rpc")
            })
            .map(|m| {
                let start = m.xml.find('>').map_or(0, |p| p + 1);
                m.xml[start..]
                    .trim_start()
                    .trim_start_matches('<')
                    .chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '-')
                    .collect::<String>()
            })
            .filter(|n| n != "close-session")
            .collect()
    }
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn p10_failure_simulator_silent() {
    let profile = ok(DeviceProfile::from_yaml(PROFILE), "profil inventé");
    assert_eq!(profile.timeouts.response, Duration::from_secs(1));
    assert!(matches!(
        profile.effective_write_strategy(),
        Ok(WriteStrategy::CandidateCommit { .. })
    ));
    let bench = Bench::silent_on("edit-config").await;
    let mut session = bench.open(&profile).await;
    ok(session.acquire_lock(IdDatastore::Candidate).await, "verrou");

    let start = Instant::now();
    let e = error_of(
        session
            .edit(
                IdDatastore::Candidate,
                LOAD.as_bytes(),
                &OptionsEdition::default(),
            )
            .await,
    );
    let duration = start.elapsed();
    // Typed error, with the profile's timeout, returned within a bounded time.
    assert!(
        matches!(
            e.cause(),
            ConnectionError::TimeoutExceeded { operation, duration }
                if operation == "edit-config" && *duration == Duration::from_secs(1)
        ),
        "{e}"
    );
    assert!(
        duration >= Duration::from_millis(900),
        "trop tôt : {duration:?}"
    );
    assert!(
        duration < Duration::from_secs(6),
        "trop tard : {duration:?}"
    );
    // Write with uncertain effect; the session is abandoned, nothing else is sent.
    assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
    assert!(!session.is_usable());
    let sequence = error_of(session.unlock(IdDatastore::Candidate).await);
    assert!(
        matches!(sequence.cause(), ConnectionError::ClosedSession),
        "{sequence}"
    );
    assert_eq!(bench.operations(), ["lock", "edit-config"]);
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn p10b_failure_simulator_silent_at_commit() {
    let profile = ok(DeviceProfile::from_yaml(PROFILE), "profil inventé");
    let bench = Bench::silent_on("commit").await;
    let mut session = bench.open(&profile).await;
    ok(session.acquire_lock(IdDatastore::Candidate).await, "verrou");
    ok(
        session
            .edit(
                IdDatastore::Candidate,
                LOAD.as_bytes(),
                &OptionsEdition::default(),
            )
            .await,
        "édition",
    );
    let e = error_of(session.validate_candidate().await);
    assert!(
        matches!(
            e.cause(),
            ConnectionError::TimeoutExceeded { operation, .. } if operation == "commit"
        ),
        "{e}"
    );
    // The commit may have left: the effect is uncertain, never "unchanged".
    assert_eq!(e.effect_writing(), WriteEffect::Uncertain);
    assert!(!session.is_usable());
    assert_eq!(bench.operations(), ["lock", "edit-config", "commit"]);
}
