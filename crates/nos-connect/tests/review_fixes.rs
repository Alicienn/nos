//! Regression tests of the external review fixes in `nos-connect`: `RpcError::from_xml`, gNMI JSON
//! nesting depth, structural decimal64 encoding, `notifications_to_tree` (presence containers,
//! binary values, leaf-list arrays, arrival order), configurable gNMI transport size, CLI
//! refusal detection, and the total NETCONF message deadline.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use nos_connect::errors::RpcError;
use nos_connect::errors::{ConnectionError, RpcErrorType, RpcLabel, RpcSeverity};
use nos_connect::gnmi::{
    GnmiEncoding, GnmiLimits, GnmiOrigin, GnmiPath, GnmiPathItem, GnmiScalar, GnmiUpdate,
    GnmiValue, NotificationGnmi, decode_gnmi_value, encode_gnmi_value, notifications_to_tree,
};
use nos_connect::netconf_transport::{TransportNetconf, TransportTimeouts};
use nos_connect::plugin_cli::{CliSessionRules, SessionCli, SupervisedCliSession, TransportCli};
use nos_data::path::DataPath;
use nos_data::tree::DataTree;
use nos_data::value::DataValue;
use nos_yang::context::{ContextBuilder, FormatSource, YangContext};

/// `expect` that the lints allow in helpers outside `#[test]` functions.
trait Must<T> {
    fn must(self, what: &str) -> T;
}

impl<T, E: std::fmt::Debug> Must<T> for Result<T, E> {
    fn must(self, what: &str) -> T {
        match self {
            Ok(value) => value,
            Err(error) => panic!("{what}: {error:?}"),
        }
    }
}

impl<T> Must<T> for Option<T> {
    fn must(self, what: &str) -> T {
        match self {
            Some(value) => value,
            None => panic!("{what}: None"),
        }
    }
}

const YANG: &str = r#"
module r-test {
  yang-version 1.1; namespace "urn:nos:test:review"; prefix rt;
  container top {
    leaf note { type string; }
    leaf w { type decimal64 { fraction-digits 2; } }
    leaf blob { type binary; }
    leaf-list ordres { type string; ordered-by user; }
    container flag { presence "marker"; }
  }
  list vlan { key nom; leaf nom { type string; } }
}
"#;

fn ctx() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        Arc::new(
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .must("module")
                .compile()
                .must("compilation"),
        )
    })
    .clone()
}

fn p(text: &str) -> DataPath {
    DataPath::parse(text).must("path")
}

fn gpath(names: &[&str]) -> GnmiPath {
    GnmiPath {
        origin: GnmiOrigin::Openconfig,
        elements: names.iter().map(|n| GnmiPathItem::new(n)).collect(),
    }
}

fn notification(updates: Vec<GnmiUpdate>) -> NotificationGnmi {
    NotificationGnmi {
        timestamp_ns: 1_700_000_000_000_000_000,
        updates,
        ..NotificationGnmi::default()
    }
}

// ---------------------------------------------------------------- RpcError::from_xml

#[test]
fn rpc_error_from_xml_reads_all_fields_and_prefixed_elements() {
    let xml = b"<nc:rpc-error xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\">\
        <nc:error-type>application</nc:error-type><nc:error-tag>in-use</nc:error-tag>\
        <nc:error-severity>warning</nc:error-severity><nc:error-app-tag>locked</nc:error-app-tag>\
        <nc:error-path>/a/b</nc:error-path><nc:error-message xml:lang=\"en\">busy</nc:error-message>\
        <nc:error-info><session-id>7</session-id></nc:error-info></nc:rpc-error>";
    let e = RpcError::from_xml(xml).must("parsed");
    assert_eq!(e.error_type, RpcErrorType::Application);
    assert_eq!(e.label, RpcLabel::InUse);
    assert_eq!(e.severity, RpcSeverity::Warning);
    assert_eq!(e.label_app.as_deref(), Some("locked"));
    assert_eq!(e.path.as_deref(), Some("/a/b"));
    assert_eq!(e.message.as_deref(), Some("busy"));
    assert_eq!(e.info.len(), 1);
    assert_eq!(e.info[0].name, "session-id");
    assert_eq!(e.info[0].content, "7");
}

#[test]
fn rpc_error_from_xml_refuses_missing_mandatory_field_and_wrong_root() {
    let missing =
        b"<rpc-error><error-type>rpc</error-type><error-tag>in-use</error-tag></rpc-error>";
    assert!(matches!(
        RpcError::from_xml(missing),
        Err(ConnectionError::XmlInvalid { reason }) if reason.contains("error-severity")
    ));
    assert!(matches!(
        RpcError::from_xml(b"<other/>"),
        Err(ConnectionError::XmlInvalid { .. })
    ));
    assert!(matches!(
        RpcError::from_xml(b"not xml <"),
        Err(ConnectionError::XmlInvalid { .. })
    ));
}

// ---------------------------------------------------------------- gNMI

#[test]
fn gnmi_json_depth_counts_nesting_not_siblings() {
    // 300 sibling objects: nesting depth 2, far below the limit of 256. The depth used to be
    // incremented on every opening and never decremented.
    let entries: Vec<String> = (0..300).map(|i| format!("{{\"nom\":\"v{i}\"}}")).collect();
    let json = format!("[{}]", entries.join(","));
    let tree = decode_gnmi_value(
        &ctx(),
        &p("/r-test:vlan"),
        &GnmiValue::JsonIetf(json.into_bytes()),
    )
    .must("sibling objects are not nesting");
    assert_eq!(tree.roots().len(), 300);
}

#[test]
fn gnmi_decimal_encoding_only_touches_decimal_values() {
    let mut tree = DataTree::new(ctx());
    tree.define_text(&p("/r-test:top/note"), "1.5").must("note");
    tree.define_text(&p("/r-test:top/w"), "1.5").must("w");
    let value = encode_gnmi_value(&tree, &p("/r-test:top"), GnmiEncoding::JsonIetf).must("enc");
    let GnmiValue::JsonIetf(raw) = value else {
        panic!("JSON_IETF expected");
    };
    let json: serde_json::Value = serde_json::from_slice(&raw).must("json");
    assert_eq!(json["w"], "1.50", "{json}");
    // A string leaf with the same text as the decimal is left alone.
    assert_eq!(json["note"], "1.5", "{json}");
}

#[test]
fn gnmi_transport_size_honours_configuration() {
    let mut limits = GnmiLimits::by_default();
    assert_eq!(limits.transport_size(), 4 * 1024 * 1024);
    limits.max_transport_message = 32 * 1024 * 1024;
    assert_eq!(
        limits.transport_size(),
        limits.max_received_message.min(32 * 1024 * 1024)
    );
    limits.max_received_message = 8 * 1024 * 1024;
    assert_eq!(limits.transport_size(), 8 * 1024 * 1024);
}

#[test]
fn notifications_keep_presence_containers_bytes_and_leaflist_arrays() {
    let c = ctx();
    let updates = vec![
        GnmiUpdate {
            path: gpath(&["top"]),
            value: GnmiValue::JsonIetf(b"{\"flag\":{}}".to_vec()),
        },
        GnmiUpdate {
            path: gpath(&["top", "blob"]),
            value: GnmiValue::Scalar(GnmiScalar::Bytes(vec![1, 2, 3])),
        },
        GnmiUpdate {
            path: gpath(&["top", "ordres"]),
            value: GnmiValue::Array(vec![
                GnmiScalar::Text("z".into()),
                GnmiScalar::Text("a".into()),
                GnmiScalar::Text("m".into()),
            ]),
        },
    ];
    let tree = notifications_to_tree(&c, &[notification(updates)]).must("assembled");
    assert!(
        tree.obtain(&p("/r-test:top/flag")).is_some(),
        "the empty presence container must survive"
    );
    let blob = tree
        .obtain(&p("/r-test:top/blob"))
        .and_then(|v| v.value().cloned());
    assert_eq!(blob, Some(DataValue::Binary(vec![1, 2, 3])));
    let order: Vec<String> = tree
        .browse()
        .filter(|(path, _)| path.to_string().contains("ordres"))
        .map(|(_, view)| {
            view.value()
                .map(DataValue::canonical_form)
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(
        order,
        ["z", "a", "m"],
        "arrival order of an ordered-by user leaf-list"
    );
}

// ---------------------------------------------------------------- CLI refusal detection

struct Echo {
    replies: VecDeque<Vec<u8>>,
    content: Arc<Mutex<String>>,
}

impl TransportCli for Echo {
    fn write(&mut self, bytes: &[u8]) -> Result<(), ConnectionError> {
        let line = String::from_utf8_lossy(bytes).trim().to_owned();
        let content = self.content.lock().must("lock").clone();
        self.replies
            .push_back(format!("{line}\r\n{content}\r\n#").into_bytes());
        Ok(())
    }

    fn read(&mut self, _timeout: Duration) -> Result<Vec<u8>, ConnectionError> {
        self.replies
            .pop_front()
            .ok_or(ConnectionError::ClosedSession)
    }
}

fn cli_session(rules: CliSessionRules, content: &str) -> SupervisedCliSession {
    let transport = Echo {
        replies: VecDeque::new(),
        content: Arc::new(Mutex::new(content.to_owned())),
    };
    SupervisedCliSession::new_value(Box::new(transport), rules)
}

#[test]
fn cli_harmless_output_is_not_a_refusal() {
    for harmless in [
        "Enter configuration commands, one per line.  End with CNTL/Z.",
        "50% done",
        "%SYS-5-CONFIG_I: Configured from console",
    ] {
        let mut session = cli_session(CliSessionRules::by_default("#"), harmless);
        let out = session.send_line("configure terminal");
        assert!(out.is_ok(), "{harmless:?} wrongly refused: {out:?}");
    }
}

#[test]
fn cli_refusal_uses_default_shape_and_profile_patterns() {
    for refusal in [
        "% Invalid input detected at '^' marker.",
        "% Incomplete command.",
    ] {
        let mut session = cli_session(CliSessionRules::by_default("#"), refusal);
        assert!(
            matches!(
                session.send_line("bad"),
                Err(ConnectionError::CliCommandRefused { .. })
            ),
            "{refusal:?}"
        );
    }
    // A profile declares its own error shape.
    let mut rules = CliSessionRules::by_default("#");
    rules.error_patterns = vec!["^ERROR:".to_owned()];
    let mut session = cli_session(rules, "ERROR: unknown keyword");
    assert!(matches!(
        session.send_line("bad"),
        Err(ConnectionError::CliCommandRefused { .. })
    ));
}

// ---------------------------------------------------------------- NETCONF total deadline

#[tokio::test]
async fn netconf_receive_has_a_total_deadline_even_when_bytes_trickle() {
    use tokio::io::AsyncWriteExt;
    let (client, mut peer) = tokio::io::duplex(1024);
    let timeouts = TransportTimeouts {
        connection: Duration::from_secs(1),
        response: Duration::from_millis(400),
    };
    let mut transport = TransportNetconf::on_flow(client, timeouts)
        .with_message_deadline(Duration::from_millis(300));
    // The peer keeps sending a byte every 50 ms: the idle timeout is never reached.
    let trickle = tokio::spawn(async move {
        for _ in 0..40 {
            if peer.write_all(b"<").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    });
    let started = std::time::Instant::now();
    let error = transport.receive().await.expect_err("deadline expected");
    assert!(
        matches!(&error, ConnectionError::TimeoutExceeded { duration, .. } if *duration == Duration::from_millis(300)),
        "{error:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(1200),
        "{:?}",
        started.elapsed()
    );
    trickle.abort();
}
