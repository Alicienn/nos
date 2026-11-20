//! NACM control of device management commands.

use std::collections::BTreeMap;

use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::nacm::{
    AccessType, DecisionNacm, NacmEngine, NacmRequest, NacmRule, NacmRuleList, NacmRuleType,
    RulesInForce, SessionNacm,
};
use nos_north::tls::{DeviceRequest, Identity};

/// NACM policy applied to device management commands.
#[derive(Debug)]
pub struct NacmEquipements {
    engine: NacmEngine,
    /// Same rules with a default `exec` of `deny`: a named right is held only when a rule grants it.
    rights_engine: Option<NacmEngine>,
    groupes_utilisateur: BTreeMap<String, Vec<String>>,
}

impl NacmEquipements {
    /// Reads and validates the `nacm:` section of the server configuration.
    pub fn from_yaml(value: &yaml_serde::Value) -> Result<NacmEquipements, NorthError> {
        let root = as_mapping(value, "nacm")?;
        validate_keys(
            root,
            &[
                "enable_nacm",
                "cmd_read_default",
                "cmd_exec_default",
                "groups",
                "rules",
            ],
        )?;
        let active = parse_bool(root.get("enable_nacm"), "enable_nacm", true)?;
        let reading_default = parse_decision(
            root.get("cmd_read_default"),
            "cmd_read_default",
            DecisionNacm::Permitted,
        )?;
        let exec_default = parse_decision(
            root.get("cmd_exec_default"),
            "cmd_exec_default",
            DecisionNacm::Permitted,
        )?;
        let mut groupes_utilisateur = BTreeMap::<String, Vec<String>>::new();
        if let Some(groups) = root.get("groups") {
            let groups = as_mapping(groups, "groups")?;
            for (key, users) in groups {
                let Some(nom_groupe) = key.as_str() else {
                    return Err(yaml_error("groups"));
                };
                let users = string_sequence(users, "groups")?;
                for user in users {
                    groupes_utilisateur
                        .entry(user)
                        .or_default()
                        .push(nom_groupe.to_owned());
                }
            }
        }
        let mut rules = Vec::new();
        if let Some(valeur_regles) = root.get("rules") {
            let Some(list) = valeur_regles.as_sequence() else {
                return Err(yaml_error("rules"));
            };
            for (index, valeur_regle) in list.iter().enumerate() {
                rules.push(parse_rule(valeur_regle, index)?);
            }
        }
        let mut groups = root
            .get("groups")
            .and_then(yaml_serde::Value::as_mapping)
            .map(|map| {
                map.keys()
                    .filter_map(yaml_serde::Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if groups.iter().any(|group| group == "admins") {
            rules.push(NacmRule {
                name: "admins-all-equipment-commands".to_owned(),
                module: "nos-north".to_owned(),
                path: None,
                rpc: None,
                access: Vec::new(),
                all_access: true,
                groups: vec!["admins".to_owned()],
                command: Some(vec![
                    "devices".to_owned(),
                    "device".to_owned(),
                    "*".to_owned(),
                    "*".to_owned(),
                ]),
                decision: DecisionNacm::Permitted,
                rule_type: Some(NacmRuleType::ProtocolOperation),
            });
        }
        // This group also makes rules without `groups` evaluable, including without a declared group.
        groups.push("__nacm_all_users__".to_owned());
        let in_force = RulesInForce {
            generation: 1,
            active,
            operational_configuration: true,
            active_external_groups: false,
            exec_default,
            reading_default,
            default_write: DecisionNacm::Permitted,
            lists: vec![NacmRuleList {
                groups,
                rules,
                users: Vec::new(),
                external_groups: Vec::new(),
            }],
        };
        let rights_engine = if active {
            Some(
                NacmEngine::do_load(
                    RulesInForce {
                        exec_default: DecisionNacm::Refused,
                        ..in_force.clone()
                    },
                    None,
                )
                .map_err(|_| yaml_error("rules"))?,
            )
        } else {
            None
        };
        let engine = NacmEngine::do_load(in_force, None).map_err(|_| yaml_error("rules"))?;
        Ok(NacmEquipements {
            engine,
            rights_engine,
            groupes_utilisateur,
        })
    }

    /// Returns the four normalized tokens of a device command.
    pub fn tokens(request: &DeviceRequest) -> Vec<String> {
        let verbe = match request {
            DeviceRequest::Declare(_) => "declare",
            DeviceRequest::Remove(_) => "remove",
            DeviceRequest::RecoverHostKeys(_) => "fetch-host-keys",
            DeviceRequest::SyncFrom(_) => "sync-from",
            DeviceRequest::CheckSync(_) => "check-sync",
            DeviceRequest::CompareConfig(_) => "compare-config",
        };
        vec![
            "devices".to_owned(),
            "device".to_owned(),
            request.device().to_string(),
            verbe.to_owned(),
        ]
    }

    /// Allows or refuses the operation with a generic refusal that reveals no identity.
    pub fn authorize(
        &self,
        identity: &Identity,
        request: &DeviceRequest,
    ) -> Result<(), NorthError> {
        let tokens = Self::tokens(request);
        let access = match request.action() {
            nos_north::tls::AccessAction::Read => AccessType::Read,
            nos_north::tls::AccessAction::Write => AccessType::Exec,
            nos_north::tls::AccessAction::Execution => AccessType::Exec,
        };
        self.authorize_tokens(identity, tokens, access)
    }

    /// Allows or refuses a device command that is not a [`DeviceRequest`] (for example
    /// `generate-profile`): the four tokens are `devices device <name> <verb>`, access `exec`.
    pub fn authorize_command(
        &self,
        identity: &Identity,
        device_name: &str,
        verb: &str,
    ) -> Result<(), NorthError> {
        let tokens = vec![
            "devices".to_owned(),
            "device".to_owned(),
            device_name.to_owned(),
            verb.to_owned(),
        ];
        self.authorize_tokens(identity, tokens, AccessType::Exec)
    }

    /// Whether `user` holds the named right `right` (for example `nos:derogation` or the
    /// exemption right of a security rule).
    ///
    /// A right is held only when a `permit` rule on the command `rules right <right>` with access
    /// `exec` covers one of the groups of the user. `cmd_exec_default` does not apply: with no
    /// rule, nobody holds a right. With `enable_nacm: false` nobody holds a right either.
    pub fn right_held(&self, user: &str, right: &str) -> bool {
        let Some(engine) = self.rights_engine.as_ref() else {
            return false;
        };
        let mut groups = self
            .groupes_utilisateur
            .get(user)
            .cloned()
            .unwrap_or_default();
        groups.push("__nacm_all_users__".to_owned());
        let session = SessionNacm::authenticated(user.to_owned(), groups);
        let tokens = vec!["rules".to_owned(), "right".to_owned(), right.to_owned()];
        let request = NacmRequest {
            module: "nos-north".to_owned(),
            path_or_operation: tokens.join(" "),
            access: AccessType::Exec,
            default_deny_all: false,
            command_tokenized: Some(tokens),
            rule_type: Some(NacmRuleType::ProtocolOperation),
            default_deny_write: false,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        };
        matches!(
            engine.authorize_operation(&session, &request),
            Ok(DecisionNacm::Permitted)
        )
    }

    fn authorize_tokens(
        &self,
        identity: &Identity,
        tokens: Vec<String>,
        access: AccessType,
    ) -> Result<(), NorthError> {
        let groups = self
            .groupes_utilisateur
            .get(&identity.name)
            .cloned()
            .unwrap_or_default();
        let mut groupes_session = groups;
        groupes_session.push("__nacm_all_users__".to_owned());
        let session = SessionNacm::authenticated(identity.name.clone(), groupes_session);
        let request = NacmRequest {
            module: "nos-north".to_owned(),
            path_or_operation: tokens.join(" "),
            access,
            default_deny_all: false,
            command_tokenized: Some(tokens),
            rule_type: Some(NacmRuleType::ProtocolOperation),
            default_deny_write: false,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        };
        match self.engine.authorize_operation(&session, &request) {
            Ok(DecisionNacm::Permitted) => Ok(()),
            Ok(DecisionNacm::Refused) => Err(denied()),
            Err(_) => Err(denied()),
        }
    }
}

impl nos_txn::rules::PermissionControl for NacmEquipements {
    fn authorized(&self, actor: &nos_store::audit::ActorIdentity, permission: &str) -> bool {
        self.right_held(&actor.user, permission)
    }
}

fn yaml_error(key: &str) -> NorthError {
    NorthError::Usage {
        message: format!("invalid NACM configuration near the key `{key}`"),
    }
}

fn as_mapping<'a>(
    value: &'a yaml_serde::Value,
    key: &str,
) -> Result<&'a yaml_serde::Mapping, NorthError> {
    value.as_mapping().ok_or_else(|| yaml_error(key))
}

fn validate_keys(mapping: &yaml_serde::Mapping, authorized: &[&str]) -> Result<(), NorthError> {
    for key in mapping.keys() {
        let Some(name) = key.as_str() else {
            return Err(yaml_error("<non-textual key>"));
        };
        if !authorized.contains(&name) {
            return Err(yaml_error(name));
        }
    }
    Ok(())
}

fn parse_bool(
    value: Option<&yaml_serde::Value>,
    key: &str,
    default_value: bool,
) -> Result<bool, NorthError> {
    match value {
        None => Ok(default_value),
        Some(value) => value.as_bool().ok_or_else(|| yaml_error(key)),
    }
}

fn parse_decision(
    value: Option<&yaml_serde::Value>,
    key: &str,
    default_value: DecisionNacm,
) -> Result<DecisionNacm, NorthError> {
    match value.and_then(yaml_serde::Value::as_str) {
        None if value.is_none() => Ok(default_value),
        Some("permit") => Ok(DecisionNacm::Permitted),
        Some("deny") => Ok(DecisionNacm::Refused),
        _ => Err(yaml_error(key)),
    }
}

fn string_sequence(value: &yaml_serde::Value, key: &str) -> Result<Vec<String>, NorthError> {
    let Some(sequence) = value.as_sequence() else {
        return Err(yaml_error(key));
    };
    sequence
        .iter()
        .map(|v| v.as_str().map(str::to_owned).ok_or_else(|| yaml_error(key)))
        .collect()
}

fn parse_rule(value: &yaml_serde::Value, index: usize) -> Result<NacmRule, NorthError> {
    let context_key = format!("rules[{index}]");
    let mapping = as_mapping(value, &context_key)?;
    validate_keys(mapping, &["name", "groups", "command", "access", "action"])?;
    let name = mapping
        .get("name")
        .and_then(yaml_serde::Value::as_str)
        .ok_or_else(|| yaml_error("name"))?
        .to_owned();
    let groups = match mapping.get("groups") {
        Some(v) => string_sequence(v, "groups")?,
        None => Vec::new(),
    };
    let command = string_sequence(
        mapping
            .get("command")
            .ok_or_else(|| yaml_error("command"))?,
        "command",
    )?;
    if command.is_empty() {
        return Err(yaml_error("command"));
    }
    let (access, all_access) = match mapping.get("access").and_then(yaml_serde::Value::as_str) {
        Some("read") => (vec![AccessType::Read], false),
        Some("exec") => (vec![AccessType::Exec], false),
        Some("*") => (Vec::new(), true),
        _ => return Err(yaml_error("access")),
    };
    let decision = match mapping.get("action").and_then(yaml_serde::Value::as_str) {
        Some("permit") => DecisionNacm::Permitted,
        Some("deny") => DecisionNacm::Refused,
        _ => return Err(yaml_error("action")),
    };
    Ok(NacmRule {
        name,
        module: "nos-north".to_owned(),
        path: None,
        rpc: None,
        access,
        all_access,
        groups,
        command: Some(command),
        decision,
        rule_type: Some(NacmRuleType::ProtocolOperation),
    })
}

fn denied() -> NorthError {
    NorthError::Protocol {
        error_type: ErrorType::Application,
        label: ErrorLabel::AccessDenied,
        path: None,
        message: "access denied".to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_north::tls::{Listener, Method};

    fn yaml(source: &str) -> yaml_serde::Value {
        yaml_serde::from_str(source).expect("valid test YAML")
    }

    fn identity(name: &str) -> Identity {
        Identity::new_value(
            name,
            Method::Password,
            std::net::IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
    }

    fn sync_request(name: &str) -> DeviceRequest {
        DeviceRequest::SyncFrom(nos_store::engine::DeviceId::new(name).expect("valid id"))
    }

    const RIGHT_POLICY: &str = "cmd_exec_default: permit\ngroups: {ops: [alice], readers: [bob]}\nrules: [{name: ops-exempt, groups: [ops], command: [rules, right, 'nos:exempt-vlan'], access: exec, action: permit}]\n";

    #[test]
    fn a_right_is_held_only_through_an_explicit_permit_rule_for_a_group() {
        let nacm = NacmEquipements::from_yaml(&yaml(RIGHT_POLICY)).expect("valid policy");
        assert!(nacm.right_held("alice", "nos:exempt-vlan"));
        assert!(!nacm.right_held("bob", "nos:exempt-vlan"));
        assert!(!nacm.right_held("nobody", "nos:exempt-vlan"));
        assert!(
            !nacm.right_held("alice", "nos:derogation"),
            "another right is not granted"
        );
    }

    #[test]
    fn a_permissive_exec_default_grants_no_right() {
        let nacm =
            NacmEquipements::from_yaml(&yaml("cmd_exec_default: permit\ngroups: {ops: [alice]}\n"))
                .expect("valid policy");
        assert!(!nacm.right_held("alice", "nos:derogation"));
        // The admins group manages devices but holds no rule right.
        let admins =
            NacmEquipements::from_yaml(&yaml("groups: {admins: [root]}\n")).expect("valid policy");
        assert!(!admins.right_held("root", "nos:derogation"));
    }

    #[test]
    fn no_right_is_held_when_nacm_is_disabled() {
        let nacm =
            NacmEquipements::from_yaml(&yaml(&format!("enable_nacm: false\n{RIGHT_POLICY}")))
                .expect("valid policy");
        assert!(!nacm.right_held("alice", "nos:exempt-vlan"));
    }

    #[test]
    fn a_deny_rule_before_the_permit_rule_removes_the_right() {
        let nacm = NacmEquipements::from_yaml(&yaml(
            "groups: {ops: [alice]}\nrules: [{name: no, groups: [ops], command: [rules, right, '*'], access: exec, action: deny}, {name: yes, groups: [ops], command: [rules, right, 'nos:exempt-vlan'], access: exec, action: permit}]\n",
        ))
        .expect("valid policy");
        assert!(!nacm.right_held("alice", "nos:exempt-vlan"));
    }

    #[test]
    fn parses_and_applies_a_group_deny_rule() {
        let value = yaml(
            "enable_nacm: true\ncmd_exec_default: permit\ngroups: {readers: [bob]}\nrules: [{name: block, groups: [readers], command: [devices, device, '*', sync-from], access: exec, action: deny}]\n",
        );
        let Ok(nacm) = NacmEquipements::from_yaml(&value) else {
            panic!("valid policy");
        };
        assert!(
            nacm.authorize(&identity("bob"), &sync_request("r1"))
                .is_err()
        );
        assert!(
            nacm.authorize(&identity("alice"), &sync_request("r1"))
                .is_ok()
        );
    }

    #[test]
    fn generate_profile_token_is_checked_with_exec_access() {
        let value = yaml(
            "cmd_exec_default: permit
groups: {readers: [bob]}
rules: [{name: block, groups: [readers], command: [devices, device, '*', generate-profile], access: exec, action: deny}]
",
        );
        let Ok(nacm) = NacmEquipements::from_yaml(&value) else {
            panic!("valid policy");
        };
        assert!(
            nacm.authorize_command(&identity("bob"), "r1", "generate-profile")
                .is_err()
        );
        assert!(
            nacm.authorize_command(&identity("alice"), "r1", "generate-profile")
                .is_ok()
        );
        assert!(
            nacm.authorize(&identity("bob"), &sync_request("r1"))
                .is_ok()
        );
    }

    #[test]
    fn rejects_unknown_key_without_copying_its_value() {
        let value = yaml("cmd_exec_default: permit\nsecret-config: confidential-value\n");
        let Err(error) = NacmEquipements::from_yaml(&value) else {
            panic!("unknown key accepted");
        };
        let text = error.to_string();
        assert!(text.contains("secret-config"));
        assert!(!text.contains("confidential-value"));
    }

    #[test]
    fn maps_public_command_tokens() {
        let request = sync_request("sros1");
        assert_eq!(
            NacmEquipements::tokens(&request),
            ["devices", "device", "sros1", "sync-from"].map(str::to_owned)
        );
    }
}
