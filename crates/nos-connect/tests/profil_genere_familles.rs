//! Recognition of the family of models by `proposer_profil`: native models (Nokia SR OS),
//! OpenConfig, unknown manufacturer. Only module names and namespaces are used.

use nos_connect::netconf_client::{
    CAP_BASE_1_1, CAP_CANDIDATE, CAP_MONITORING, CAP_VALIDATE, Capabilities,
};
use nos_connect::profil_genere::{OptionsGeneration, ProfilPropose, proposer_profil};
use nos_connect::profile::DeviceProfile;
use nos_connect::schemas::RemoteSchema;

const NS_NOKIA_CONF: &str = "urn:nokia.com:sros:ns:yang:sr:conf";
const NS_NOKIA_STATE: &str = "urn:nokia.com:sros:ns:yang:sr:state";
const NS_OC_AAA: &str = "http://openconfig.net/yang/aaa";
const NS_OC_ACL: &str = "http://openconfig.net/yang/acl";

fn caps(extra: &[&str]) -> Capabilities {
    let mut list: Vec<String> = [CAP_BASE_1_1, CAP_CANDIDATE, CAP_VALIDATE, CAP_MONITORING]
        .iter()
        .map(|u| (*u).to_owned())
        .collect();
    list.extend(extra.iter().map(|u| (*u).to_owned()));
    Capabilities::from_uris(&list).unwrap_or_else(|e| panic!("capabilities: {e}"))
}

fn module_uri(namespace: &str, name: &str) -> String {
    format!("{namespace}?module={name}&revision=2025-01-01")
}

fn schema(name: &str, namespace: &str) -> RemoteSchema {
    RemoteSchema {
        identifier: name.to_owned(),
        version: Some("2025-01-01".to_owned()),
        format: "yang".to_owned(),
        namespace: namespace.to_owned(),
        locations: vec!["NETCONF".to_owned()],
    }
}

fn propose(modules: &[(&str, &str)]) -> (ProfilPropose, DeviceProfile, Capabilities) {
    let uris: Vec<String> = modules.iter().map(|(ns, n)| module_uri(ns, n)).collect();
    let refs: Vec<&str> = uris.iter().map(String::as_str).collect();
    let capabilities = caps(&refs);
    let schemas: Vec<RemoteSchema> = modules.iter().map(|(ns, n)| schema(n, ns)).collect();
    let options = OptionsGeneration {
        name: "essai".to_owned(),
        brand: None,
        model: None,
        family: None,
    };
    let proposal = proposer_profil(&capabilities, &schemas, &options)
        .unwrap_or_else(|e| panic!("proposal refused: {e}"));
    let profile = DeviceProfile::from_yaml(&proposal.yaml)
        .unwrap_or_else(|e| panic!("YAML rejected: {e}\n{}", proposal.yaml));
    (proposal, profile, capabilities)
}

#[test]
fn pgfam_nokia_conf_est_reconnu_meme_avec_des_modules_openconfig_en_plus() {
    // The OpenConfig namespaces sort before the Nokia ones: they must not win.
    let (proposal, profile, capabilities) = propose(&[
        (NS_OC_AAA, "openconfig-aaa"),
        (NS_OC_ACL, "openconfig-acl"),
        (NS_NOKIA_CONF, "nokia-conf"),
        (NS_NOKIA_STATE, "nokia-state"),
    ]);
    assert_eq!(profile.brand, "nokia");
    assert_eq!(profile.recognition, vec![format!("{NS_NOKIA_CONF}*")]);
    assert_eq!(profile.modules.departure, vec!["nokia-conf".to_owned()]);
    assert!(profile.recognizes(&capabilities));
    assert!(
        proposal
            .yaml
            .contains(&format!("<configure xmlns=\"{NS_NOKIA_CONF}\"/>")),
        "read filter: {}",
        proposal.yaml
    );
    assert!(!proposal.yaml.contains("openconfig"), "{}", proposal.yaml);
    // The family is deduced; the model stays to complete, with a warning.
    assert_eq!(profile.model, "a-completer");
    assert_eq!(profile.family, "sros");
    assert!(proposal.warnings.iter().any(|w| w.contains("model")));
}

#[test]
fn pgfam_nokia_sans_nokia_conf_garde_les_modules_nokia_annonces() {
    let (_, profile, _) = propose(&[
        (NS_NOKIA_STATE, "nokia-state"),
        (NS_OC_AAA, "openconfig-aaa"),
    ]);
    assert_eq!(profile.brand, "nokia");
    assert_eq!(profile.recognition, vec![format!("{NS_NOKIA_STATE}*")]);
    assert_eq!(profile.modules.departure, vec!["nokia-state".to_owned()]);
    assert_eq!(profile.family, "sros");
}

#[test]
fn pgfam_openconfig_seul_donne_la_marque_openconfig() {
    let (proposal, profile, capabilities) =
        propose(&[(NS_OC_ACL, "openconfig-acl"), (NS_OC_AAA, "openconfig-aaa")]);
    assert_eq!(profile.brand, "openconfig");
    assert_eq!(
        profile.recognition,
        vec![format!("{NS_OC_AAA}*"), format!("{NS_OC_ACL}*")]
    );
    assert_eq!(
        profile.modules.departure,
        vec!["openconfig-aaa".to_owned(), "openconfig-acl".to_owned()]
    );
    assert!(profile.recognizes(&capabilities));
    assert_eq!(profile.family, "a-completer");
    assert!(
        proposal.warnings.iter().any(|w| w.contains("placeholder")),
        "{:?}",
        proposal.warnings
    );
}

#[test]
fn pgfam_constructeur_inconnu_reste_a_completer_et_passe_avant_openconfig() {
    let (proposal, profile, _) = propose(&[
        (NS_OC_AAA, "openconfig-aaa"),
        ("urn:exemple.test:ns:conf", "ex-conf"),
    ]);
    assert_eq!(
        profile.recognition,
        vec!["urn:exemple.test:ns:conf*".to_owned()]
    );
    assert_eq!(profile.modules.departure, vec!["ex-conf".to_owned()]);
    assert_eq!(profile.model, "a-completer");
    assert_eq!(profile.family, "a-completer");
    assert!(
        proposal.warnings.iter().any(|w| w.contains("OpenConfig")),
        "{:?}",
        proposal.warnings
    );
}

#[test]
fn pgfam_constructeur_indeductible_garde_la_marque_inconnue_avec_avertissement() {
    let (proposal, profile, _) = propose(&[("urn:opaque:conf", "ex-conf")]);
    assert_eq!(profile.brand, "inconnue");
    assert!(proposal.warnings.iter().any(|w| w.contains("marque")));
}

#[test]
fn pgfam_le_profil_nokia_genere_ressemble_au_profil_ecrit_a_la_main() {
    let (_, generated, _) = propose(&[
        (NS_OC_AAA, "openconfig-aaa"),
        (NS_NOKIA_CONF, "nokia-conf"),
        (NS_NOKIA_STATE, "nokia-state"),
    ]);
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../profils/nokia-sros/profil.yaml");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let by_hand =
        DeviceProfile::from_yaml(&text).unwrap_or_else(|e| panic!("hand-written profile: {e}"));
    assert_eq!(generated.brand, by_hand.brand);
    assert_eq!(generated.family, by_hand.family);
    assert_eq!(generated.recognition, by_hand.recognition);
    assert_eq!(generated.modules.departure, by_hand.modules.departure);
    assert_eq!(generated.read_filters, by_hand.read_filters);
}
