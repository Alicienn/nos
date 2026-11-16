#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_connect::gnmi::{
    GnmiPath, GnmiPathItem, GnmiMessageKind, MessageGnmi, GnmiUpdate, NotificationGnmi,
    GnmiOrigin, GnmiPrefix, GnmiValue, decoder_message_gnmi, notifications_to_tree,
};
use nos_yang::context::{ContextBuilder, FormatSource};

const SCHEMA: &str = r#"module fuzz_gnmi {
  yang-version 1.1;
  namespace "urn:nos:fuzz:gnmi";
  prefix fg;

  container system {
    leaf hostname { type string; }
    leaf enabled { type boolean; }
    container config {
      leaf hostname { type string; }
      leaf domain-name { type string; }
    }
    list interface {
      key name;
      leaf name { type string; }
      container config {
        leaf name { type string; }
        leaf enabled { type boolean; }
        leaf mtu { type uint16; }
      }
    }
  }
}"#;

static CONTEXT: OnceLock<Option<Arc<nos_yang::context::YangContext>>> = OnceLock::new();

// Messages protobuf valides et JSON_IETF imbriqués, conservés dans le fichier pour amorcer la
// couverture même lorsque le corpus de l'appelant est vide.
const SEEDS_PROTOBUF: &[(&[u8], GnmiMessageKind)] = &[
    (&[], GnmiMessageKind::CapacitiesResponse),
    (&[], GnmiMessageKind::ReadResponse),
];
const SEEDS_JSON_IETF: &[&[u8]] = &[
    br#"{"hostname":"routeur","enabled":true}"#,
    br#"{"config":{"hostname":"edge-1","domain-name":"example.net"},"interface":[{"name":"Ethernet1","config":{"name":"Ethernet1","enabled":true,"mtu":1500}}]}"#,
];

fn context() -> Option<&'static Arc<nos_yang::context::YangContext>> {
    CONTEXT
        .get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(SCHEMA, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

fn decoder_protobuf(bytes: &[u8], kind: GnmiMessageKind) {
    let Ok(message) = decoder_message_gnmi(bytes, kind) else {
        return;
    };
    if let MessageGnmi::ReadResponse(notifications) = message
        && let Some(context) = context()
    {
        let _ = notifications_to_tree(context, &notifications);
    }
}

fn decoder_json_ietf(bytes: &[u8]) {
    let Some(context) = context() else {
        return;
    };
    let path = GnmiPath {
        origin: GnmiOrigin::Native,
        elements: vec![GnmiPathItem::new("system")],
    };
    let notification = NotificationGnmi {
        path_prefix: GnmiPrefix::default(),
        updates: vec![GnmiUpdate {
            path,
            value: GnmiValue::JsonIetf(bytes.to_vec()),
        }],
        ..NotificationGnmi::default()
    };
    let _ = notifications_to_tree(context, &[notification]);
}

fuzz_target!(|data: &[u8]| {
    for (bytes, kind) in SEEDS_PROTOBUF {
        decoder_protobuf(bytes, *kind);
    }

    if let Some((&mode, remains)) = data.split_first() {
        let kinds = [
            GnmiMessageKind::CapacitiesResponse,
            GnmiMessageKind::ReadRequest,
            GnmiMessageKind::ReadResponse,
            GnmiMessageKind::WriteRequest,
            GnmiMessageKind::WriteResponse,
        ];
        if mode & 1 == 0 {
            decoder_protobuf(remains, kinds[usize::from(mode) % kinds.len()]);
        } else {
            decoder_json_ietf(remains);
        }
    } else {
        decoder_json_ietf(data);
    }

    for seed in SEEDS_JSON_IETF {
        decoder_json_ietf(seed);
    }
});
