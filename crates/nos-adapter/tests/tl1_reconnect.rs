//! Built-in TL1 adapter (suite-adapt, points 2 and 3): automatic reconnection and the clear-text
//! TCP key.
//!
//! The device is the `SimTl1` simulator. A test cuts the session (`SimulatedFailure::SessionCut`),
//! then waits for the adapter to log in again by itself and for the alarms to resume. Waits are on
//! events (the journal of the simulator, the notification stream) with a wide guard delay.

use std::error::Error;
use std::future::Future;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use nos_adapter::backend::{AdapterBackend, ConnectionTarget, NotificationKind};
use nos_adapter::builtin;
use nos_adapter::credentials::Credentials;
use nos_adapter::errors::AdapterError;
use nos_adapter::package::BuiltinKind;
use nos_testkit::sim_tl1::{SimTl1, SimTl1Config, SimTl1Handle, SimulatedFailure};
use serde_json::{Value, json};
use tokio_stream::StreamExt;

type R<T = ()> = Result<T, Box<dyn Error>>;

const GUARD: Duration = Duration::from_secs(30);

const MODEL: &str = r#"
module example-tl1 {
  yang-version 1.1;
  namespace "urn:example:tl1";
  prefix et;
  container ports {
    list port {
      key aid;
      leaf aid { type string; }
      leaf name { type string; }
    }
  }
}
"#;

const MAPPING: &str = r#"name: tl1-reconnect
login: { verb: ACT-USER, user_param: username, password_param: password, logout: CANC-USER }
errors: { denied: DENY }
resources:
  - path: /example-tl1:ports/port
    key: aid
    retrieve: { verb: RTRV-PORT, aid: "", data: 'AID:name=' }
    create: { verb: ENT-PORT, aid: "{aid}", params: ["name={name}"] }
    modify: { verb: ED-PORT, aid: "{aid}", params: ["{param}={value}"] }
    delete: { verb: DLT-PORT, aid: "{aid}" }
autonomous:
  - match: { code: '^REPT ALM' }
    kind: ALARM
    severity_from: atag_class
ignore: ['^\s*TIME=']
"#;

fn random_hex(n: usize) -> R<String> {
    use std::io::Read;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut buf)?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

async fn guard<F: Future>(fut: F) -> R<F::Output> {
    tokio::time::timeout(GUARD, fut)
        .await
        .map_err(|_| "guard delay elapsed".into())
}

struct Lab {
    dir: PathBuf,
    sim: SimTl1Handle,
    device: String,
    user: String,
    password: String,
    tid: String,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Lab {
    async fn start() -> R<Self> {
        let dir = std::env::temp_dir().join(format!("nstl1r{}", random_hex(4)?));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        std::fs::create_dir_all(dir.join("yang"))?;
        std::fs::write(dir.join("yang/example-tl1.yang"), MODEL)?;
        std::fs::write(dir.join("tl1.yaml"), MAPPING)?;
        let (tid, user, password) = (
            format!("TID-{}", random_hex(3)?),
            format!("user-{}", random_hex(3)?),
            format!("pw-{}", random_hex(8)?),
        );
        let sim = SimTl1::start(SimTl1Config {
            tid: tid.clone(),
            username: user.clone(),
            password: password.clone(),
            ..SimTl1Config::default()
        })
        .await
        .map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            dir,
            sim,
            device: format!("dev-{}", random_hex(3)?),
            user,
            password,
            tid,
        })
    }

    fn settings(&self, transport: &str, extra: Value) -> Value {
        let mut settings = json!({
            "mapping_file": self.dir.join("tl1.yaml").to_string_lossy(),
            "yang_dir": self.dir.join("yang").to_string_lossy(),
            "transport": transport,
            "tid": self.tid,
            "reconnect_initial_ms": 20,
            "reconnect_max_ms": 200,
        });
        if let (Some(base), Some(more)) = (settings.as_object_mut(), extra.as_object()) {
            base.extend(more.clone());
        }
        settings
    }

    async fn connect(&self, settings: &Value) -> R<Result<Arc<dyn AdapterBackend>, AdapterError>> {
        let backend = builtin::create(BuiltinKind::Tl1)?;
        let target = ConnectionTarget {
            device: self.device.clone(),
            address: "127.0.0.1".to_owned(),
            port: self.sim.address().port(),
            settings_json: settings.to_string(),
            host_fingerprint: Some(self.sim.host_key_fingerprint().to_owned()),
        };
        let mut credentials = Credentials::with_username(self.user.clone());
        credentials.insert_secret("password", self.password.as_bytes().to_vec());
        let result = guard(backend.connect(&target, &credentials)).await?;
        Ok(result.map(|()| backend))
    }

    async fn logins(&self) -> usize {
        self.sim
            .log()
            .await
            .iter()
            .filter(|line| line.starts_with("ACT-USER:"))
            .count()
    }

    async fn wait_logins(&self, at_least: usize) -> R {
        guard(async {
            while self.logins().await < at_least {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
    }
}

/// Receives the next alarm of the stream, sending a fresh one first until one gets through (an
/// alarm is only delivered to a logged-in session).
async fn alarm_after_reconnect(
    lab: &Lab,
    stream: &mut nos_adapter::backend::NotificationStream,
) -> R<String> {
    guard(async {
        loop {
            let marker = format!("FAC-{}", random_hex(3).unwrap_or_default());
            let _ = lab
                .sim
                .emit_autonomous("REPT ALM", &[format!("{marker},CR,LOS,loss of signal")])
                .await;
            if let Ok(Some(Ok(item))) =
                tokio::time::timeout(Duration::from_millis(200), stream.next()).await
                && item.kind == NotificationKind::Alarm
            {
                return item.native_text;
            }
        }
    })
    .await
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn tl1r_session_cut_is_reopened_by_the_keepalive_and_alarms_resume() -> R {
    let lab = Lab::start().await?;
    let backend = lab
        .connect(&lab.settings("ssh", json!({ "keepalive_ms": 30 })))
        .await??;
    let mut stream = guard(backend.notifications(std::slice::from_ref(&lab.device))).await??;
    alarm_after_reconnect(&lab, &mut stream).await?;
    assert_eq!(lab.logins().await, 1);

    // The device cuts the session when the keepalive speaks: nobody calls the adapter.
    lab.sim.inject(SimulatedFailure::SessionCut).await;
    lab.wait_logins(2).await?;
    let text = alarm_after_reconnect(&lab, &mut stream).await?;
    assert!(text.contains("REPT ALM"), "{text}");
    Ok(())
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn tl1r_stream_alone_reopens_the_session_without_a_keepalive() -> R {
    let lab = Lab::start().await?;
    let backend = lab.connect(&lab.settings("ssh", json!({}))).await??;
    let mut stream = guard(backend.notifications(std::slice::from_ref(&lab.device))).await??;
    alarm_after_reconnect(&lab, &mut stream).await?;

    // A call fails because the session is cut; no other call is made.
    lab.sim.inject(SimulatedFailure::SessionCut).await;
    let _ = guard(backend.get_config(&lab.device, &[])).await?;
    lab.wait_logins(2).await?;
    alarm_after_reconnect(&lab, &mut stream).await?;
    Ok(())
}

// exigence: NSO-DEVICE-HOSTKEY-01
#[tokio::test]
async fn tl1r_plain_tcp_is_refused_when_allow_cleartext_is_false() -> R {
    let lab = Lab::start().await?;
    let refused = lab
        .connect(&lab.settings("tcp", json!({ "allow_cleartext": false })))
        .await?;
    let Err(error) = refused else {
        return Err("plain TCP must be refused".into());
    };
    let text = error.to_string();
    assert!(text.contains("allow_cleartext"), "{text}");
    assert!(!text.contains(&lab.password), "{text}");
    assert_eq!(lab.logins().await, 0, "nothing was sent");

    // The explicit acceptance is not refused for that reason (the simulator speaks SSH only, so the
    // plain TCP login ends in a timeout), and SSH does not need the key.
    let accepted = lab
        .connect(&lab.settings(
            "tcp",
            json!({ "allow_cleartext": true, "command_timeout_ms": 300 }),
        ))
        .await?;
    if let Err(error) = accepted {
        assert!(!error.to_string().contains("allow_cleartext"), "{error}");
    }
    lab.connect(&lab.settings("ssh", json!({ "allow_cleartext": false })))
        .await??;
    Ok(())
}
