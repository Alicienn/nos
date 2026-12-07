//! Acceptance tests for NACM equipment command authorization.

use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::tls::{DeviceRequest, Identity, Listener, Method, NorthDeviceRecord};
use nos_server::nacm_equipements::NacmEquipements;
use nos_store::engine::DeviceId;

fn parse_yaml(source: &str) -> yaml_serde::Value {
    match yaml_serde::from_str(source) {
        Ok(value) => value,
        Err(error) => panic!("invalid test YAML: {error}"),
    }
}

fn identity(user: &str) -> Identity {
    Identity::new_value(
        user,
        Method::Password,
        std::net::IpAddr::from([127, 0, 0, 1]),
        Listener::Cli,
    )
}

fn device_id(name: &str) -> DeviceId {
    match DeviceId::new(name) {
        Ok(id) => id,
        Err(error) => panic!("invalid test equipment id: {error}"),
    }
}

fn requests() -> Vec<DeviceRequest> {
    vec![
        DeviceRequest::Declare(NorthDeviceRecord {
            id: device_id("sros1"),
            address: Some("192.0.2.10".to_owned()),
            port: Some(830),
            profile: Some("sample".to_owned()),
            identifiers: Some(("DEVICE_USER".to_owned(), "DEVICE_PASSWORD".to_owned())),
        }),
        DeviceRequest::Remove(device_id("sros1")),
        DeviceRequest::RecoverHostKeys(device_id("sros1")),
        DeviceRequest::SyncFrom(device_id("sros1")),
        DeviceRequest::CheckSync(device_id("sros1")),
        DeviceRequest::CompareConfig(device_id("sros1")),
    ]
}

const FULL_POLICY: &str = r#"
enable_nacm: true
cmd_read_default: permit
cmd_exec_default: deny
groups:
  admins: [alice]
  readers: [bob]
rules:
  - name: readers-read
    groups: [readers]
    command: [devices, device, "*", check-sync]
    access: read
    action: permit
"#;

#[test]
fn nacmeq_depuis_yaml_lit_groupes_regles_et_defauts() {
    // exigence: NSO-OPS-NACM-02
    let value = parse_yaml(FULL_POLICY);
    let parsed = NacmEquipements::from_yaml(&value);
    assert!(
        parsed.is_ok(),
        "a complete policy must be accepted: {parsed:?}"
    );
}

#[test]
fn nacmeq_depuis_yaml_refuse_une_valeur_inconnue() {
    // exigence: NSO-OPS-NACM-03
    let value = parse_yaml(
        "enable_nacm: true\nunknown_setting: 1\nrules: [{name: bad, command: [], access: read, action: maybe}]\n",
    );
    let result = NacmEquipements::from_yaml(&value);
    assert!(
        result.is_err()
            && result
                .as_ref()
                .err()
                .is_some_and(|error| error.to_string().contains("unknown_setting")),
        "invalid policy must name its offending key: {result:?}"
    );
}

#[test]
fn nacmeq_groupe_admins_peut_tout_faire() {
    // exigence: NSO-OPS-NACM-02
    let policy = NacmEquipements::from_yaml(&parse_yaml(FULL_POLICY));
    assert!(
        policy.is_ok(),
        "policy should load before checking admin grants: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        requests()
            .iter()
            .all(|request| policy.authorize(&identity("alice"), request).is_ok()),
        "admins must be allowed all six commands"
    );
}

#[test]
fn nacmeq_groupe_lecteurs_lit_mais_ne_synchronise_pas() {
    // exigence: NSO-OPS-NACM-03
    let policy = NacmEquipements::from_yaml(&parse_yaml(FULL_POLICY));
    assert!(
        policy.is_ok(),
        "policy should load before checking reader rules: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let commands = requests();
    assert!(policy.authorize(&identity("bob"), &commands[4]).is_ok());
    assert!(policy.authorize(&identity("bob"), &commands[5]).is_ok());
    assert!(
        commands[..4]
            .iter()
            .all(|request| policy.authorize(&identity("bob"), request).is_err()),
        "readers must not execute write commands"
    );
}

#[test]
fn nacmeq_utilisateur_sans_groupe_recoit_les_valeurs_par_defaut() {
    // exigence: NSO-OPS-NACM-06
    let policy_yaml = parse_yaml("cmd_read_default: permit\ncmd_exec_default: deny\n");
    let policy = NacmEquipements::from_yaml(&policy_yaml);
    assert!(
        policy.is_ok(),
        "defaults-only policy should load: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let commands = requests();
    assert!(policy.authorize(&identity("carol"), &commands[3]).is_err());
    assert!(policy.authorize(&identity("carol"), &commands[4]).is_ok());
}

#[test]
fn nacmeq_defauts_permit_quand_ils_ne_sont_pas_precises() {
    // exigence: NSO-OPS-NACM-06
    let policy = NacmEquipements::from_yaml(&parse_yaml("enable_nacm: true\n"));
    assert!(
        policy.is_ok(),
        "policy with implicit defaults should load: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        requests()
            .iter()
            .all(|request| policy.authorize(&identity("carol"), request).is_ok()),
        "both command defaults must permit when omitted"
    );
}

#[test]
fn nacmeq_enable_nacm_false_permet_tout() {
    // exigence: NSO-OPS-NACM-01
    let policy = NacmEquipements::from_yaml(&parse_yaml(
        "enable_nacm: false\ncmd_exec_default: deny\nrules: [{name: block, command: [devices, device, '*', '*'], access: '*', action: deny}]\n",
    ));
    assert!(
        policy.is_ok(),
        "disabled NACM policy should load: {policy:?}"
    );
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        requests()
            .iter()
            .all(|request| policy.authorize(&identity("carol"), request).is_ok()),
        "disabled NACM must permit commands despite deny rules"
    );
}

#[test]
fn nacmeq_la_premiere_regle_qui_correspond_decide() {
    // exigence: NSO-OPS-NACM-04
    let policy = NacmEquipements::from_yaml(&parse_yaml(
        "cmd_exec_default: deny\ngroups: {admins: [alice]}\nrules:\n  - {name: one, groups: [admins], command: [devices, device, sros1, sync-from], access: exec, action: deny}\n  - {name: broad, groups: [admins], command: [devices, device, '*', sync-from], access: exec, action: permit}\n",
    ));
    assert!(policy.is_ok(), "ordered policy should load: {policy:?}");
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    assert!(
        policy
            .authorize(
                &identity("alice"),
                &DeviceRequest::SyncFrom(device_id("sros1"))
            )
            .is_err()
    );
    assert!(
        policy
            .authorize(
                &identity("alice"),
                &DeviceRequest::SyncFrom(device_id("sros2"))
            )
            .is_ok()
    );
}

#[test]
fn nacmeq_les_jetons_d_une_demande() {
    // exigence: NSO-OPS-NACM-03
    let expected = [
        "declare",
        "remove",
        "fetch-host-keys",
        "sync-from",
        "check-sync",
        "compare-config",
    ];
    let actual: Vec<Vec<String>> = requests().iter().map(NacmEquipements::tokens).collect();
    assert_eq!(
        actual,
        expected
            .iter()
            .map(|verb| vec![
                "devices".to_owned(),
                "device".to_owned(),
                "sros1".to_owned(),
                (*verb).to_owned()
            ])
            .collect::<Vec<_>>()
    );
}

#[test]
fn nacmeq_le_refus_ne_nomme_ni_utilisateur_ni_secret() {
    // exigence: BRIEF-SEC-5
    let policy = NacmEquipements::from_yaml(&parse_yaml("cmd_exec_default: deny\n"));
    assert!(policy.is_ok(), "policy should load: {policy:?}");
    let policy = match policy {
        Ok(policy) => policy,
        Err(_) => return,
    };
    let result = policy.authorize(&identity("sensitive-user"), &requests()[3]);
    assert!(
        matches!(
            result,
            Err(NorthError::Protocol {
                error_type: ErrorType::Application,
                label: ErrorLabel::AccessDenied,
                ..
            })
        ),
        "deny must be an AccessDenied protocol error: {result:?}"
    );
    let message = result
        .err()
        .map(|error| error.to_string())
        .unwrap_or_default();
    assert!(
        !message.contains("sensitive-user") && !message.contains("DEVICE_PASSWORD"),
        "denial must not disclose identity or credentials: {message:?}"
    );
}

#[test]
fn nacmeq_external_groups_disabled_by_default_ignores_transport_groups() {
    let policy = NacmEquipements::from_yaml(&parse_yaml(
        r#"
enable_nacm: true
cmd_exec_default: deny
data_write_default: deny
groups:
  ops: [local-alice]
rules:
  - name: ops-sync
    groups: [ops]
    command: [devices, device, "*", sync-from]
    access: exec
    action: permit
  - name: ops-data
    groups: [ops]
    path: /tailf-ncs:devices
    access: write
    action: permit
  - name: ops-right
    groups: [ops]
    command: [rules, right, "nos:derogation"]
    access: exec
    action: permit
"#,
    ))
    .expect("valid policy");
    assert!(!policy.external_groups_enabled());

    let sso_ops = identity("ext-bob").with_external_groups(vec!["ops".to_owned()]);
    let sso_admin = identity("ext-root").with_external_groups(vec!["admins".to_owned()]);
    let target = nos_north::tls::NorthboundTarget::Server(
        nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='r1']").expect("path"),
    );

    assert!(
        policy
            .authorize(&sso_ops, &DeviceRequest::SyncFrom(device_id("sros1")))
            .is_err(),
        "external group must be ignored when enable_external_groups defaults to false"
    );
    assert!(
        policy
            .authorize_data(&sso_ops, nos_north::tls::AccessAction::Write, &target)
            .is_err()
    );
    assert!(!policy.is_admin_user(&sso_admin));
    assert!(!policy.right_held_for_identity(&sso_ops, "nos:derogation"));
    assert!(!policy.may_close_sessions_of_others_identity(&sso_admin));
}

#[test]
fn nacmeq_enable_external_groups_true_grants_zero_provisioned_rights_across_all_checks() {
    let policy = NacmEquipements::from_yaml(&parse_yaml(
        r#"
enable_nacm: true
enable_external_groups: true
cmd_read_default: deny
cmd_exec_default: deny
data_read_default: deny
data_write_default: deny
data_exec_default: deny
rules:
  - name: noc-read-cmd
    groups: [noc-n1]
    command: [devices, device, "*", check-sync]
    access: read
    action: permit
  - name: ing-write-data
    groups: [ing-reseau]
    path: /tailf-ncs:devices
    access: "*"
    action: permit
  - name: ing-sync-cmd
    groups: [ing-reseau]
    command: [devices, device, "*", sync-from]
    access: exec
    action: permit
  - name: ing-right
    groups: [ing-reseau]
    command: [rules, right, "nos:session-logout"]
    access: exec
    action: permit
"#,
    ))
    .expect("zero-provisioned external-group policy must load");
    assert!(policy.external_groups_enabled());

    let noc = Identity::new_value(
        "sso-noc",
        Method::Bearer,
        std::net::IpAddr::from([10, 0, 0, 1]),
        Listener::Restconf,
    )
    .with_external_groups(vec!["noc-n1".to_owned()]);
    let eng = Identity::new_value(
        "tacacs-eng",
        Method::Password,
        std::net::IpAddr::from([10, 0, 0, 2]),
        Listener::Cli,
    )
    .with_external_groups(vec!["ing-reseau".to_owned()]);
    let admin = Identity::new_value(
        "oidc-superadmin",
        Method::Bearer,
        std::net::IpAddr::from([10, 0, 0, 3]),
        Listener::Restconf,
    )
    .with_external_groups(vec!["admins".to_owned()]);

    // 1. Tokenized commands (`authorize_tokens`)
    assert!(
        policy
            .authorize(&noc, &DeviceRequest::CheckSync(device_id("sros1")))
            .is_ok()
    );
    assert!(
        policy
            .authorize(&noc, &DeviceRequest::SyncFrom(device_id("sros1")))
            .is_err()
    );
    assert!(
        policy
            .authorize(&eng, &DeviceRequest::SyncFrom(device_id("sros1")))
            .is_ok()
    );
    assert!(
        policy
            .authorize(&admin, &DeviceRequest::Remove(device_id("sros1")))
            .is_ok(),
        "external admins must receive implicit admins-all-equipment-commands even with no static groups map"
    );

    // 2. Data authorization (`data_session`, `user_matches_rule`, `is_admin`)
    let dev_target = nos_north::tls::NorthboundTarget::Server(
        nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='sros1']").expect("path"),
    );
    let root_target = nos_north::tls::NorthboundTarget::Server(nos_data::path::DataPath::root());
    assert!(
        policy
            .authorize_data(&noc, nos_north::tls::AccessAction::Read, &dev_target)
            .is_err()
    );
    assert!(
        policy
            .authorize_data(&eng, nos_north::tls::AccessAction::Write, &dev_target)
            .is_ok()
    );
    assert!(policy.may_write_any_descendant(&eng, &root_target));
    assert!(!policy.may_write_any_descendant(&noc, &root_target));
    assert!(policy.is_admin_user(&admin));
    assert!(policy.has_unrestricted_write(&admin));
    assert!(
        policy
            .authorize_data(&admin, nos_north::tls::AccessAction::Write, &root_target)
            .is_ok()
    );

    // 3. Node change authorization
    let dev_path =
        nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='sros1']").expect("path");
    assert!(
        policy
            .authorize_node_change(
                &eng,
                None,
                &dev_path,
                nos_north::nacm::AccessType::Update,
                None
            )
            .is_ok()
    );
    assert!(
        policy
            .authorize_node_change(
                &noc,
                None,
                &dev_path,
                nos_north::nacm::AccessType::Update,
                None
            )
            .is_err()
    );

    // 4. RPC authorization (`authorize_rpc`)
    assert!(
        policy
            .authorize_rpc(&admin, "nos-server", "service-redeploy", false)
            .is_ok()
    );
    assert!(
        policy
            .authorize_rpc(&noc, "nos-server", "service-redeploy", false)
            .is_err()
    );

    // 5. Named rights & session closing (`right_held_for_identity`, `may_close_sessions_of_others_identity`)
    assert!(policy.right_held_for_identity(&eng, "nos:session-logout"));
    assert!(!policy.right_held_for_identity(&noc, "nos:session-logout"));
    assert!(policy.may_close_sessions_of_others_identity(&eng));
    assert!(policy.may_close_sessions_of_others_identity(&admin));
    assert!(!policy.may_close_sessions_of_others_identity(&noc));
}
