//! Preset for a local Nokia SR OS simulator used by end-to-end tests.

use std::sync::Arc;

use crate::sim_behaviors::{Effect, Failure, Repetition, Trigger};
use crate::sim_netconf::{Authentication, ConfigSimulator, ModuleYang};
use crate::sim_store::{NodeXml, TagError};

/// Minimal YANG module authored for NOS tests.
///
/// It is kept on a single line: the simulator serves it through `get-schema`
/// as XML text, where line breaks would be escaped and the text would no
/// longer be byte-identical to this constant.
pub const MODULE_NOKIA_CONF_TEST: &str = concat!(
    "module nokia-conf { yang-version 1.1; namespace urn:nokia.com:sros:ns:yang:sr:conf; prefix nc; revision 2025-10-01; ",
    "container configure { ",
    "container system { leaf name { type string; } leaf location { type string; } } ",
    "list router { key router-name; leaf router-name { type string; } ",
    "list interface { key interface-name; leaf interface-name { type string; } leaf description { type string; } ",
    "leaf admin-state { type enumeration { enum enable; enum disable; } } ",
    "container ipv4 { container primary { leaf address { type string; } leaf prefix-length { type uint8; } } } } } } }"
);

/// Initial XML configuration served to `sync-from`.
pub const CONFIG_INITIALE_SROS_TEST: &str = r#"<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><configure xmlns="urn:nokia.com:sros:ns:yang:sr:conf"><system><name>sr-initial</name><location>test-lab</location></system></configure></data>"#;

/// Capability announced by the simulated SR OS device for the test module.
pub const CAPABILITY_NOKIA_CONF_TEST: &str =
    "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";

/// Creates a simulator config that behaves like an SR OS device: candidate,
/// validate, confirmed commit 1.1, the Nokia capability, the test module and
/// a readable initial configuration.
///
/// The server never receives secrets directly: a device declares the names of
/// environment variables holding its credentials. To let a test declare the
/// same names on both sides, `user` and `password` are resolved through the
/// environment when they name an existing variable; otherwise they are used
/// as given.
pub fn config_sros(name: &str, user: &str, password: &str) -> ConfigSimulator {
    let mut config = ConfigSimulator::new_j2(
        name,
        Authentication::Password {
            user: resolve_variable(user),
            password: resolve_variable(password),
        },
    );
    config
        .capabilities_additional
        .push(CAPABILITY_NOKIA_CONF_TEST.to_owned());
    config.modules.push(ModuleYang {
        name: "nokia-conf".to_owned(),
        revision: "2025-10-01".to_owned(),
        namespace_names: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
        text: MODULE_NOKIA_CONF_TEST.to_owned(),
    });
    // A write of the value `refused` is rejected by the device, whatever the leaf:
    // it lets tests exercise the refusal path without breaking the other scenarios.
    config.behaviors.outages.push(Failure {
        trigger: Trigger::Content {
            operation: "edit-config".to_owned(),
            contains: "refused".to_owned(),
        },
        effect: Effect::RpcError {
            tag: TagError::OperationFailed,
            message: "value refused by the device".to_owned(),
        },
        repetition: Repetition::Always,
    });
    // The constant is a valid document; if it ever failed to parse the
    // simulator would simply start with an empty configuration.
    config.config_initial = NodeXml::parse(CONFIG_INITIALE_SROS_TEST).ok().map(Arc::new);
    config
}

fn resolve_variable(value: &str) -> String {
    std::env::var(value).unwrap_or_else(|_| value.to_owned())
}
