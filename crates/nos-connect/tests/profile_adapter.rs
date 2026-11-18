//! Locked acceptance tests (WP1106T): the `adapter` transport of device profiles.
//!
//! A profile can say that a device is driven by an external adapter package instead of
//! NETCONF. These tests pin what the profile YAML accepts and refuses for such a device.
//! No network, no secret: credential references hold environment variable *names* only.
//!
//! The adapter types do not exist yet when these tests are written, so they are checked
//! through `name()` and the `Debug` text of the parsed values. Every test starts with a
//! valid adapter profile that must load (positive control), so that a refusal test cannot
//! pass only because `type: adapter` is still unknown.

use std::fmt::Debug;
use std::path::{Path, PathBuf};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_client::Capabilities;
use nos_connect::profile::{DeviceProfile, ProfileRegistry};

// ---------------------------------------------------------------------------------------
// Helpers (no unwrap or expect: the workspace lint also targets test files)
// ---------------------------------------------------------------------------------------

const HEAD: &str = "name: example-adapter-device\nbrand: example\nmodel: box-a1\nfamily: box\nsupport_level: simulateur\n";

const GOOD_TRANSPORT: &str = "transport:\n  type: adapter\n  package: example-adapter\n  port: 161\n  settings: { version: v2c, timeout_s: 5 }\n  credential_refs: { community: DEVICE_R1_COMMUNITY }\n";

const ADAPTER_MODULES: &str = "modules:\n  source: adapter\n";

fn root_repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// An adapter profile built from a transport block and a free tail.
fn yaml_with(transport: &str, tail: &str) -> String {
    format!("{HEAD}{transport}{tail}")
}

fn good_yaml() -> String {
    yaml_with(GOOD_TRANSPORT, ADAPTER_MODULES)
}

fn loaded(yaml: &str, context: &str) -> DeviceProfile {
    match DeviceProfile::from_yaml(yaml) {
        Ok(p) => p,
        Err(e) => panic!("{context} : refus inattendu : {e}"),
    }
}

fn refusal(yaml: &str, context: &str) -> ConnectionError {
    match DeviceProfile::from_yaml(yaml) {
        Ok(p) => panic!("{context} : succès inattendu ({p:?})"),
        Err(e) => e,
    }
}

/// Positive control of the baseline, then the refusal of `bad`. Returns the refusal.
fn control_then_refusal(bad: &str, context: &str) -> ConnectionError {
    loaded(&good_yaml(), "contrôle positif");
    refusal(bad, context)
}

fn text_of(error: &ConnectionError) -> String {
    format!("{error} | {error:?}")
}

fn debug_of<T: Debug>(value: &T) -> String {
    format!("{value:?}")
}

/// Transport block with a custom `settings` flow value.
fn transport_with_settings(settings: &str) -> String {
    format!("transport:\n  type: adapter\n  package: example-adapter\n  settings: {settings}\n")
}

/// Nested flow mappings `{ a: { a: ... { a: 1 } } }` with `depth` levels.
fn nested_mapping(depth: usize) -> String {
    let mut text = "1".to_owned();
    for _ in 0..depth {
        text = format!("{{ a: {text} }}");
    }
    text
}

fn assert_invalid_profile(error: &ConnectionError, label: &str) {
    assert!(
        matches!(error, ConnectionError::InvalidProfile { .. }),
        "mauvaise erreur pour {label} : {error:?}"
    );
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

#[test]
fn prf_parses_the_adapter_transport_with_settings() {
    // exigence: NSO-DEVICE-NEDID-01
    let profile = loaded(&good_yaml(), "profil adaptateur");
    assert_eq!(profile.extensions.transports.len(), 1);
    let transport = profile.transport_principal();
    assert_eq!(transport.name(), "adapter");
    let text = debug_of(transport);
    assert!(text.contains("example-adapter"), "paquet absent : {text}");
    assert!(text.contains("161"), "port absent : {text}");
    assert!(
        text.contains("DEVICE_R1_COMMUNITY"),
        "référence absente : {text}"
    );
    assert!(
        text.contains("community"),
        "clé de référence absente : {text}"
    );
}

#[test]
fn prf_settings_are_kept_as_json_values() {
    // exigence: NSO-DEVICE-ARBRE-09
    let settings =
        "{ version: v2c, timeout_s: 5, oids: [1, 2], nested: { enabled: true, ratio: 0.5 } }";
    let profile = loaded(
        &yaml_with(&transport_with_settings(settings), ADAPTER_MODULES),
        "réglages variés",
    );
    assert_eq!(profile.transport_principal().name(), "adapter");
    let text = debug_of(profile.transport_principal());
    for expected in [
        "String(\"v2c\")",
        "Number(5)",
        "Number(1)",
        "Number(2)",
        "Bool(true)",
        "Number(0.5)",
        "\"timeout_s\"",
        "\"oids\"",
        "\"nested\"",
    ] {
        assert!(
            text.contains(expected),
            "valeur JSON {expected} absente : {text}"
        );
    }
}

#[test]
fn prf_refuses_unknown_keys_in_the_adapter_transport() {
    // exigence: BRIEF-SEC-1
    let bad = yaml_with(
        &format!("{GOOD_TRANSPORT}  unexpected_key_zz: 1\n"),
        ADAPTER_MODULES,
    );
    let error = control_then_refusal(&bad, "clé inconnue");
    assert_invalid_profile(&error, "clé inconnue");
    assert!(
        text_of(&error).contains("unexpected_key_zz"),
        "la clé inconnue n'est pas nommée : {error}"
    );
}

#[test]
fn prf_package_name_must_be_valid() {
    // exigence: BRIEF-SEC-1
    let long_name = "a".repeat(65);
    let max_name = "a".repeat(64);
    let with_package = |name: &str| {
        yaml_with(
            &format!("transport:\n  type: adapter\n  package: \"{name}\"\n"),
            ADAPTER_MODULES,
        )
    };
    loaded(&with_package(&max_name), "nom de 64 caractères");
    loaded(&with_package("snmp-v2_x"), "nom ordinaire");
    for bad in ["", "a/b", "../x", long_name.as_str()] {
        let error = refusal(&with_package(bad), &format!("paquet {bad:?}"));
        assert_invalid_profile(&error, &format!("paquet {bad:?}"));
    }
}

#[test]
fn prf_refuses_settings_above_the_size_and_depth_limits() {
    // exigence: BRIEF-SEC-1
    let build = |settings: &str| yaml_with(&transport_with_settings(settings), ADAPTER_MODULES);
    // Controls: well under the limits.
    loaded(&build("{ blob: \"small\" }"), "petits réglages");
    loaded(&build(&nested_mapping(10)), "profondeur 10");
    // Above 64 KiB.
    let big = format!("{{ blob: \"{}\" }}", "x".repeat(70_000));
    let error = refusal(&build(&big), "réglages de plus de 64 Kio");
    assert_invalid_profile(&error, "taille");
    // Deeper than 16 levels.
    let error = refusal(&build(&nested_mapping(20)), "réglages de profondeur 20");
    assert_invalid_profile(&error, "profondeur");
}

#[test]
fn prf_credential_refs_hold_variable_names_only() {
    // exigence: BRIEF-SEC-5
    let with_refs = |refs: &str| {
        yaml_with(
            &format!(
                "transport:\n  type: adapter\n  package: example-adapter\n  credential_refs: {refs}\n"
            ),
            ADAPTER_MODULES,
        )
    };
    loaded(
        &with_refs("{ username: DEVICE_R1_USER, password: _DEVICE_R1_PASS2 }"),
        "noms de variables valides",
    );
    for raw in [
        "Tr0ub4dor secret value",
        "has-dash-zz9",
        "1LEADING_DIGIT_zz9",
        "a=b_zz9",
        "",
    ] {
        let label = format!("référence {raw:?}");
        let error = refusal(&with_refs(&format!("{{ community: \"{raw}\" }}")), &label);
        assert_invalid_profile(&error, &label);
        let text = text_of(&error);
        if !raw.is_empty() {
            assert!(
                !text.contains(raw),
                "la valeur {raw:?} est répétée : {text}"
            );
        }
    }
}

#[test]
fn prf_secret_looking_settings_keys_are_refused() {
    // exigence: NSO-DEVICE-AUTHGROUP-08
    let build = |settings: &str| yaml_with(&transport_with_settings(settings), ADAPTER_MODULES);
    loaded(
        &build("{ version: v2c, timeout_s: 5 }"),
        "réglages sans secret",
    );
    for key in ["password", "community", "secret", "token", "private_key"] {
        let error = refusal(
            &build(&format!("{{ {key}: not-a-real-value-zz9 }}")),
            &format!("clé de réglages {key}"),
        );
        assert_invalid_profile(&error, key);
        let text = text_of(&error);
        assert!(
            text.contains("credential_refs"),
            "pas de renvoi à credential_refs pour {key} : {text}"
        );
        assert!(
            !text.contains("not-a-real-value-zz9"),
            "valeur répétée pour {key} : {text}"
        );
    }
}

#[test]
fn prf_adapter_profile_does_not_need_the_netconf_fields() {
    // exigence: NSO-DEVICE-ARBRE-09
    // The baseline has no `recognition`, `read_filters`, `target_datastore` nor `modules.departure`.
    let yaml = good_yaml();
    for forbidden_key in [
        "recognition:",
        "read_filters:",
        "target_datastore:",
        "departure:",
    ] {
        assert!(
            !yaml.contains(forbidden_key),
            "le profil de base contient {forbidden_key}"
        );
    }
    let profile = loaded(&yaml, "profil adaptateur minimal");
    assert_eq!(profile.transport_principal().name(), "adapter");
    assert!(profile.recognition.is_empty());
    assert!(profile.read_filters.is_empty());
    assert!(profile.modules.departure.is_empty());
}

#[test]
fn prf_adapter_profile_refuses_netconf_only_fields() {
    // exigence: NSO-DEVICE-ARBRE-11
    loaded(&good_yaml(), "contrôle positif");
    for (extra, label) in [
        ("target_datastore: candidate\n", "target_datastore"),
        ("acquire_lock: true\n", "acquire_lock"),
        (
            "write_strategy:\n  type: set-gnmi\n",
            "write_strategy set-gnmi",
        ),
    ] {
        let yaml = yaml_with(GOOD_TRANSPORT, &format!("{ADAPTER_MODULES}{extra}"));
        let error = refusal(&yaml, label);
        assert_invalid_profile(&error, label);
    }
}

#[test]
fn prf_adapter_must_be_the_only_transport() {
    // exigence: NSO-DEVICE-NEDID-01
    let alone = "transports:\n  - type: adapter\n    package: example-adapter\n";
    let profile = loaded(
        &yaml_with(alone, ADAPTER_MODULES),
        "transports: un seul adaptateur",
    );
    assert_eq!(profile.transports_by_priority().len(), 1);
    let mixed_after = "transports:\n  - type: adapter\n    package: example-adapter\n  - type: netconf\n    port: 830\n";
    let mixed_before = "transports:\n  - type: netconf\n    port: 830\n  - type: adapter\n    package: example-adapter\n";
    for (block, label) in [
        (mixed_after, "adaptateur puis netconf"),
        (mixed_before, "netconf puis adaptateur"),
    ] {
        let error = refusal(&yaml_with(block, ADAPTER_MODULES), label);
        assert_invalid_profile(&error, label);
    }
}

#[test]
fn prf_module_source_adapter_means_models_come_from_the_package() {
    // exigence: NSO-DEVICE-ARBRE-09
    let accepted = loaded(&good_yaml(), "source adapter avec transport adaptateur");
    assert_eq!(debug_of(&accepted.modules.source), "Adapter");
    let netconf = "name: example-netconf\nbrand: example\nmodel: box-n1\nfamily: box\nsupport_level: simulateur\nrecognition: [\"urn:example:conf*\"]\nmodules:\n  source: adapter\n  departure: [example-conf]\ntarget_datastore: running\nread_filters: ['<conf xmlns=\"urn:example:conf\"/>']\n";
    let gnmi = "name: example-gnmi\nbrand: example\nmodel: box-g1\nfamily: box\nsupport_level: simulateur\ntransport:\n  type: gnmi\n  read_paths: [/interfaces]\nmodules:\n  source: adapter\n  departure: [example-conf]\nwrite_strategy:\n  type: set-gnmi\n";
    for (yaml, label) in [
        (netconf, "source adapter avec NETCONF"),
        (gnmi, "source adapter avec gNMI"),
    ] {
        let error = refusal(yaml, label);
        assert_invalid_profile(&error, label);
    }
}

#[test]
fn prf_write_strategy_of_an_adapter_profile_is_the_adapters_own() {
    // exigence: NSO-DEVICE-ARBRE-11
    let profile = loaded(&good_yaml(), "profil adaptateur");
    let strategy = match profile.effective_write_strategy() {
        Ok(s) => s,
        Err(e) => panic!("stratégie d'écriture : {e}"),
    };
    assert_eq!(debug_of(&strategy), "Adapter");
}

#[test]
fn prf_existing_netconf_gnmi_and_cli_profiles_load_unchanged() {
    // exigence: BRIEF-PROD-3
    // The loader must accept an adapter profile next to the existing ones.
    let adapter = loaded(&good_yaml(), "profil adaptateur");
    assert_eq!(adapter.transport_principal().name(), "adapter");
    let profiles = root_repository().join("profils");
    for (folder, transport) in [
        ("nokia-sros", "netconf"),
        ("arista-eos", "gnmi"),
        ("juniper-junos", "netconf"),
    ] {
        let profile = match DeviceProfile::do_load(&profiles.join(folder)) {
            Ok(p) => p,
            Err(e) => panic!("chargement de {folder} : {e}"),
        };
        assert_eq!(profile.name, folder);
        assert_eq!(profile.transport_principal().name(), transport, "{folder}");
    }
    let cli = "name: example-cli\nbrand: example\nmodel: box-c1\nfamily: box\nsupport_level: simulateur\nrecognition: [\"urn:example:cli*\"]\nmodules:\n  departure: [example-conf]\ntarget_datastore: running\nread_filters: ['<conf xmlns=\"urn:example:conf\"/>']\ntransport: { type: cli, plugin: example-cli }\nwrite_strategy: { type: running-direct }\n";
    let cli_profile = loaded(cli, "profil CLI");
    assert_eq!(cli_profile.transport_principal().name(), "cli");
}

#[test]
fn prf_registry_accepts_an_adapter_profile_and_does_not_auto_recognize_it() {
    // exigence: NSO-DEVICE-NEDID-04
    let profile = loaded(&good_yaml(), "profil adaptateur");
    let mut registry = ProfileRegistry::new();
    if let Err(e) = registry.add(profile) {
        panic!("ajout au registre : {e}");
    }
    assert_eq!(registry.names(), vec!["example-adapter-device"]);
    let Some(stored) = registry.obtain("example-adapter-device") else {
        panic!("profil absent du registre");
    };
    let uris: Vec<String> = [
        "urn:ietf:params:netconf:base:1.0",
        "urn:ietf:params:netconf:base:1.1",
        "urn:example:conf?module=example-conf&revision=2024-01-10",
    ]
    .iter()
    .map(|u| (*u).to_owned())
    .collect();
    let capabilities = match Capabilities::from_uris(&uris) {
        Ok(c) => c,
        Err(e) => panic!("capacités : {e}"),
    };
    assert!(
        !stored.recognizes(&capabilities),
        "recognizes() doit rester faux"
    );
    let empty = match Capabilities::from_uris(&[]) {
        Ok(c) => c,
        Err(e) => panic!("capacités vides : {e}"),
    };
    assert!(
        !stored.recognizes(&empty),
        "un <hello> vide ne reconnaît pas un adaptateur"
    );
    match registry.recognize(&capabilities) {
        Err(ConnectionError::NoProfileRecognized { tried }) => {
            assert_eq!(tried, vec!["example-adapter-device".to_owned()]);
        }
        other => panic!("reconnaissance inattendue : {other:?}"),
    }
}

#[test]
fn prf_error_text_for_a_bad_profile_never_contains_settings_values() {
    // exigence: BRIEF-SEC-5
    loaded(&good_yaml(), "contrôle positif");
    let marker = "sentinel-value-zz9-do-not-print";
    // Three different refusals, each carrying the marker in `settings`.
    let bad_package = format!(
        "transport:\n  type: adapter\n  package: \"bad/name\"\n  settings: {{ host_note: {marker} }}\n"
    );
    let bad_key = format!(
        "transport:\n  type: adapter\n  package: example-adapter\n  settings: {{ host_note: {marker} }}\n  extra_zz: 1\n"
    );
    let bad_secret_key = format!(
        "transport:\n  type: adapter\n  package: example-adapter\n  settings: {{ host_note: {marker}, password: {marker} }}\n"
    );
    for (transport, label) in [
        (bad_package, "paquet invalide"),
        (bad_key, "clé inconnue"),
        (bad_secret_key, "clé secrète"),
    ] {
        let error = refusal(&yaml_with(&transport, ADAPTER_MODULES), label);
        let text = text_of(&error);
        assert!(
            !text.contains(marker),
            "{label} : valeur de réglage répétée : {text}"
        );
    }
}
