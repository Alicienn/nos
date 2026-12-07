//! NACM control of device management commands.

use std::collections::BTreeMap;

use nos_data::tree::DataTree;
use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
use nos_north::nacm::{
    AccessType, DecisionNacm, NacmEngine, NacmRequest, NacmRule, NacmRuleList, NacmRuleType,
    RulesInForce, SessionNacm,
};
use nos_north::tls::{DeviceRequest, Identity, NorthboundTarget};

/// NACM policy applied to device management commands.
#[derive(Debug)]
pub struct NacmEquipements {
    engine: NacmEngine,
    /// Same rules with a default `exec` of `deny`: a named right is held only when a rule grants it.
    rights_engine: Option<NacmEngine>,
    /// Engine for the data rules (RFC 8341 `read`, `create`, `update`, `delete`, `exec` on data
    /// nodes). Same rules as `engine` for data paths, with the `data_*_default` defaults, which are
    /// `permit` unless configured.
    data_engine: NacmEngine,
    /// `true` when the configuration restricts data access (a data rule or a `deny` data default).
    /// Reads are then filtered and writes to the root are limited to the `admins` group.
    data_restricted: bool,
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
                "enable_external_groups",
                "cmd_read_default",
                "cmd_exec_default",
                "data_read_default",
                "data_write_default",
                "data_exec_default",
                "groups",
                "rules",
            ],
        )?;
        let active = parse_bool(root.get("enable_nacm"), "enable_nacm", true)?;
        let active_external_groups = parse_bool(
            root.get("enable_external_groups"),
            "enable_external_groups",
            false,
        )?;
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
        let data_read_default = parse_decision(
            root.get("data_read_default"),
            "data_read_default",
            DecisionNacm::Permitted,
        )?;
        let data_write_default = parse_decision(
            root.get("data_write_default"),
            "data_write_default",
            DecisionNacm::Permitted,
        )?;
        let data_exec_default = parse_decision(
            root.get("data_exec_default"),
            "data_exec_default",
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
        let data_restricted = active
            && (data_read_default == DecisionNacm::Refused
                || data_write_default == DecisionNacm::Refused
                || data_exec_default == DecisionNacm::Refused
                || rules
                    .iter()
                    .any(|rule| rule.rule_type == Some(NacmRuleType::NodeData)));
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
        let has_admins_group =
            groups.iter().any(|group| group == "admins") || active_external_groups;
        if has_admins_group {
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
        // Members of `admins` keep every right on data, ahead of any other data rule.
        let mut data_rules = Vec::new();
        if has_admins_group {
            data_rules.push(NacmRule {
                name: "admins-all-data".to_owned(),
                module: "*".to_owned(),
                path: None,
                rpc: None,
                access: Vec::new(),
                all_access: true,
                groups: vec!["admins".to_owned()],
                command: None,
                decision: DecisionNacm::Permitted,
                rule_type: Some(NacmRuleType::NodeData),
            });
        }
        data_rules.extend(
            rules
                .iter()
                .filter(|rule| rule.rule_type == Some(NacmRuleType::NodeData))
                .cloned(),
        );
        // This group also makes rules without `groups` evaluable, including without a declared group.
        groups.push("__nacm_all_users__".to_owned());
        let data_groups = groups.clone();
        let in_force = RulesInForce {
            generation: 1,
            active,
            operational_configuration: true,
            active_external_groups,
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
        let data_engine = NacmEngine::do_load(
            RulesInForce {
                exec_default: data_exec_default,
                reading_default: data_read_default,
                default_write: data_write_default,
                lists: vec![NacmRuleList {
                    groups: data_groups,
                    rules: data_rules,
                    users: Vec::new(),
                    external_groups: Vec::new(),
                }],
                ..in_force.clone()
            },
            None,
        )
        .map_err(|_| yaml_error("rules"))?;
        let engine = NacmEngine::do_load(in_force, None).map_err(|_| yaml_error("rules"))?;
        Ok(NacmEquipements {
            engine,
            rights_engine,
            data_engine,
            data_restricted,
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
            DeviceRequest::LoadModels(_) => "load-models",
            DeviceRequest::CheckSync(_) => "check-sync",
            DeviceRequest::CompareConfig(_) => "compare-config",
            DeviceRequest::Migrate { .. } => "migrate",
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
        Self::evaluate_right(engine, &session, right)
    }

    /// Whether `identity` holds the named right `right`, taking both static `nacm.groups` and
    /// external transport groups (RFC 8341 `enable_external_groups`) into account.
    pub fn right_held_for_identity(&self, identity: &Identity, right: &str) -> bool {
        let Some(engine) = self.rights_engine.as_ref() else {
            return false;
        };
        let session = self.session_for_identity(identity);
        Self::evaluate_right(engine, &session, right)
    }

    fn evaluate_right(engine: &NacmEngine, session: &SessionNacm, right: &str) -> bool {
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
            engine.authorize_operation(session, &request),
            Ok(DecisionNacm::Permitted)
        )
    }

    /// Whether `user` may close the sessions of other users: a member of `admins`, or a user to
    /// whom a rule explicitly grants the right `nos:session-logout` (see [`Self::right_held`]).
    pub fn may_close_sessions_of_others(&self, user: &str) -> bool {
        self.groupes_utilisateur
            .get(user)
            .is_some_and(|groups| groups.iter().any(|group| group == "admins"))
            || self.right_held(user, "nos:session-logout")
    }

    /// Whether `identity` may close the sessions of other users, taking both static `nacm.groups`
    /// and external transport groups (RFC 8341 `enable_external_groups`) into account.
    pub fn may_close_sessions_of_others_identity(&self, identity: &Identity) -> bool {
        self.is_admin(identity) || self.right_held_for_identity(identity, "nos:session-logout")
    }

    /// Whether external transport groups are enabled (`enable_external_groups: true`).
    pub fn external_groups_enabled(&self) -> bool {
        self.engine.rules().active_external_groups
    }

    fn session_for_identity(&self, identity: &Identity) -> SessionNacm {
        let mut groups = self
            .groupes_utilisateur
            .get(&identity.name)
            .cloned()
            .unwrap_or_default();
        groups.push("__nacm_all_users__".to_owned());
        SessionNacm::authenticated_with_transport_groups(
            identity.name.clone(),
            groups,
            identity.external_groups().to_vec(),
        )
    }

    fn data_session(&self, identity: &Identity) -> SessionNacm {
        self.session_for_identity(identity)
    }

    fn is_admin(&self, identity: &Identity) -> bool {
        let static_admin = self
            .groupes_utilisateur
            .get(&identity.name)
            .is_some_and(|groups| groups.iter().any(|group| group == "admins"));
        let external_admin = self.engine.rules().active_external_groups
            && identity
                .external_groups()
                .iter()
                .any(|group| group == "admins");
        static_admin || external_admin
    }

    /// Absolute path and module of a node for the data rules. A device node is seen under
    /// `/tailf-ncs:devices/device[name=..]/config`, in the compatible device data tree.
    fn data_location(target: &NorthboundTarget) -> (String, String) {
        match target {
            NorthboundTarget::Server(path) => (
                path.to_string(),
                path.steps()
                    .first()
                    .and_then(|step| step.module.clone())
                    .unwrap_or_default(),
            ),
            NorthboundTarget::Device { id, path } => {
                (device_node_path(id.as_str(), path), "tailf-ncs".to_owned())
            }
        }
    }

    fn data_request_with_schema(
        path: String,
        module: String,
        access: AccessType,
        default_deny_all: bool,
        default_deny_write: bool,
    ) -> NacmRequest {
        NacmRequest {
            module,
            path_or_operation: path,
            access,
            default_deny_all,
            command_tokenized: None,
            rule_type: Some(NacmRuleType::NodeData),
            default_deny_write,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        }
    }

    fn data_request(path: String, module: String, access: AccessType) -> NacmRequest {
        Self::data_request_with_schema(path, module, access, false, false)
    }

    /// Whether NACM enforcement is active (`enable_nacm: true`).
    pub fn is_active(&self) -> bool {
        self.engine.rules().active
    }

    fn user_matches_rule(&self, identity: &Identity, rule: &NacmRule) -> bool {
        if rule.groups.is_empty() {
            return true;
        }
        let user_groups = self.groupes_utilisateur.get(&identity.name);
        let ext_active = self.engine.rules().active_external_groups;
        rule.groups.iter().any(|g| {
            g == "*"
                || g == "__nacm_all_users__"
                || user_groups.is_some_and(|ug| ug.iter().any(|item| item == g))
                || (ext_active && identity.external_groups().iter().any(|eg| eg == g))
        })
    }

    fn rule_covers_write(rule: &NacmRule) -> bool {
        rule.all_access
            || rule.access.iter().any(|a| {
                matches!(
                    a,
                    AccessType::Create | AccessType::Update | AccessType::Delete
                )
            })
    }

    /// `true` when `identity` has unrestricted write rights across the entire data tree.
    pub fn has_unrestricted_write(&self, identity: &Identity) -> bool {
        if !self.engine.rules().active || !self.data_restricted || self.is_admin(identity) {
            return true;
        }
        if self.data_engine.rules().default_write != DecisionNacm::Permitted {
            return false;
        }
        !self
            .data_engine
            .rules()
            .lists
            .iter()
            .flat_map(|list| list.rules.iter())
            .any(|rule| {
                rule.decision == DecisionNacm::Refused
                    && Self::rule_covers_write(rule)
                    && self.user_matches_rule(identity, rule)
            })
    }

    /// `true` when `identity` may write at least one node at or beneath `target` (used before
    /// computing fine-grained edit/diff node authorizations).
    pub fn may_write_any_descendant(&self, identity: &Identity, target: &NorthboundTarget) -> bool {
        if self.has_unrestricted_write(identity) {
            return true;
        }
        if (!target.path().is_root() || target.device().is_some())
            && self
                .authorize_data(identity, nos_north::tls::AccessAction::Write, target)
                .is_ok()
        {
            return true;
        }
        let target_prefix = if target.path().is_root() && target.device().is_none() {
            String::new()
        } else {
            Self::data_location(target).0
        };
        self.data_engine
            .rules()
            .lists
            .iter()
            .flat_map(|list| list.rules.iter())
            .any(|rule| {
                if rule.decision != DecisionNacm::Permitted
                    || !Self::rule_covers_write(rule)
                    || !self.user_matches_rule(identity, rule)
                {
                    return false;
                }
                match rule.path.as_deref() {
                    None | Some("/") => true,
                    Some(_rule_path) if target_prefix.is_empty() => true,
                    Some(rule_path) => {
                        rule_path == target_prefix
                            || target_prefix
                                .strip_prefix(rule_path)
                                .is_some_and(|r| r.starts_with('/') || r.starts_with('['))
                            || rule_path
                                .strip_prefix(&target_prefix)
                                .is_some_and(|r| r.starts_with('/') || r.starts_with('['))
                    }
                }
            })
    }

    /// Whether `identity` belongs to the `admins` group.
    pub fn is_admin_user(&self, identity: &Identity) -> bool {
        self.is_admin(identity)
    }

    /// Authorizes a specific CRUD operation (`Create`, `Update`, or `Delete`) on one data path.
    pub fn authorize_node_change(
        &self,
        identity: &Identity,
        device: Option<&nos_store::engine::DeviceId>,
        path: &nos_data::path::DataPath,
        access: AccessType,
        schema: Option<&nos_yang::context::YangContext>,
    ) -> Result<(), NorthError> {
        if !self.engine.rules().active || self.is_admin(identity) {
            return Ok(());
        }
        if path.is_root() && device.is_none() {
            return if self.has_unrestricted_write(identity) {
                Ok(())
            } else {
                Err(denied())
            };
        }
        let target = match device {
            Some(id) => NorthboundTarget::Device {
                id: id.clone(),
                path: path.clone(),
            },
            None => NorthboundTarget::Server(path.clone()),
        };
        let (location, module) = Self::data_location(&target);
        let (deny_all, deny_write) = schema
            .and_then(|ctx| path.resolve(ctx).ok())
            .map(|(_, node)| nos_north::nacm::schema_default_deny(&node))
            .unwrap_or((false, false));
        let session = self.data_session(identity);
        let request =
            Self::data_request_with_schema(location, module, access, deny_all, deny_write);
        match self.data_engine.authorize_operation(&session, &request) {
            Ok(DecisionNacm::Permitted) => Ok(()),
            _ => Err(denied()),
        }
    }

    /// Authorizes a YANG RPC / protocol operation by module and RPC name.
    pub fn authorize_rpc(
        &self,
        identity: &Identity,
        module: &str,
        rpc_name: &str,
        protected_operation: bool,
    ) -> Result<(), NorthError> {
        if !self.engine.rules().active || self.is_admin(identity) {
            return Ok(());
        }
        let session = self.session_for_identity(identity);
        let request = NacmRequest {
            module: module.to_owned(),
            path_or_operation: rpc_name.to_owned(),
            access: AccessType::Exec,
            default_deny_all: false,
            command_tokenized: None,
            rule_type: Some(NacmRuleType::ProtocolOperation),
            default_deny_write: false,
            close_session: rpc_name == "close-session",
            protected_operation,
            module_announcement: true,
        };
        match self.engine.authorize_operation(&session, &request) {
            Ok(DecisionNacm::Permitted) => Ok(()),
            _ => Err(denied()),
        }
    }

    /// Checks a data access (RFC 8341 §3.4) on a northbound target. `Write` requires `create`,
    /// `update` and `delete` together (the gates do not tell them apart). Denials reveal nothing.
    pub fn authorize_data(
        &self,
        identity: &Identity,
        action: nos_north::tls::AccessAction,
        target: &NorthboundTarget,
    ) -> Result<(), NorthError> {
        use nos_north::tls::AccessAction;
        if !self.engine.rules().active {
            return Ok(());
        }
        let accesses: &[AccessType] = match action {
            AccessAction::Read => &[AccessType::Read],
            AccessAction::Write => &[AccessType::Create, AccessType::Update, AccessType::Delete],
            AccessAction::Execution => &[AccessType::Exec],
        };
        if target.path().is_root() && target.device().is_none() {
            // The root cannot be matched by a path rule: reading is filtered node by node,
            // protocol execution follows `exec_default`, and writing the entire root requires
            // unrestricted write rights (sub-path writes check actual modified paths).
            return match action {
                AccessAction::Read => Ok(()),
                AccessAction::Execution => {
                    if !self.data_restricted
                        || self.is_admin(identity)
                        || self.data_engine.rules().exec_default == DecisionNacm::Permitted
                    {
                        Ok(())
                    } else {
                        Err(denied())
                    }
                }
                AccessAction::Write => {
                    if self.has_unrestricted_write(identity) {
                        Ok(())
                    } else {
                        Err(denied())
                    }
                }
            };
        }
        let session = self.data_session(identity);
        let (path, module) = Self::data_location(target);
        for access in accesses {
            let request = Self::data_request(path.clone(), module.clone(), *access);
            match self.data_engine.authorize_operation(&session, &request) {
                Ok(DecisionNacm::Permitted) => {}
                _ => return Err(denied()),
            }
        }
        Ok(())
    }

    /// Removes from a read result the leaves the user may not read (RFC 8341 §3.2.4).
    pub fn filter_read(
        &self,
        identity: &Identity,
        target: &NorthboundTarget,
        tree: DataTree,
    ) -> DataTree {
        if !self.engine.rules().active || self.is_admin(identity) {
            return tree;
        }
        let session = self.data_session(identity);
        let device = target.device().map(|id| id.as_str().to_owned());
        let mut allowed = Vec::new();
        for (path, view) in tree.browse() {
            if !view.children().is_empty() {
                continue;
            }
            let (text, module) = match &device {
                Some(id) => (device_node_path(id, &path), "tailf-ncs".to_owned()),
                None => (path.to_string(), view.module().to_owned()),
            };
            let (deny_all, deny_write) = nos_north::nacm::schema_default_deny(&view.schema());
            let request = Self::data_request_with_schema(
                text,
                module,
                AccessType::Read,
                deny_all,
                deny_write,
            );
            if matches!(
                self.data_engine.authorize_operation(&session, &request),
                Ok(DecisionNacm::Permitted)
            ) {
                allowed.push(path);
            }
        }
        tree.extract(&allowed)
    }

    fn authorize_tokens(
        &self,
        identity: &Identity,
        tokens: Vec<String>,
        access: AccessType,
    ) -> Result<(), NorthError> {
        let session = self.session_for_identity(identity);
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

/// `/tailf-ncs:devices/device[name='x']/config` followed by the device-relative `path`.
fn device_node_path(device: &str, path: &nos_data::path::DataPath) -> String {
    let base = format!("/tailf-ncs:devices/device[name='{device}']/config");
    if path.is_root() {
        base
    } else {
        format!("{base}{path}")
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
    validate_keys(
        mapping,
        &[
            "name", "groups", "command", "path", "module", "access", "action",
        ],
    )?;
    if mapping.contains_key("path") {
        return parse_data_rule(mapping);
    }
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

/// Reads a data rule (`path` instead of `command`): `access` is `read`, `create`, `update`,
/// `delete`, `write` (the three write accesses), `exec` or `*`.
fn parse_data_rule(mapping: &yaml_serde::Mapping) -> Result<NacmRule, NorthError> {
    if mapping.contains_key("command") {
        return Err(yaml_error("command"));
    }
    let name = mapping
        .get("name")
        .and_then(yaml_serde::Value::as_str)
        .ok_or_else(|| yaml_error("name"))?
        .to_owned();
    let groups = match mapping.get("groups") {
        Some(v) => string_sequence(v, "groups")?,
        None => Vec::new(),
    };
    let path = mapping
        .get("path")
        .and_then(yaml_serde::Value::as_str)
        .filter(|path| path.starts_with('/') && path.len() > 1)
        .ok_or_else(|| yaml_error("path"))?
        .to_owned();
    let module = match mapping.get("module") {
        None => "*".to_owned(),
        Some(value) => value
            .as_str()
            .ok_or_else(|| yaml_error("module"))?
            .to_owned(),
    };
    let (access, all_access) = match mapping.get("access").and_then(yaml_serde::Value::as_str) {
        Some("read") => (vec![AccessType::Read], false),
        Some("create") => (vec![AccessType::Create], false),
        Some("update") => (vec![AccessType::Update], false),
        Some("delete") => (vec![AccessType::Delete], false),
        Some("write") => (
            vec![AccessType::Create, AccessType::Update, AccessType::Delete],
            false,
        ),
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
        module,
        path: Some(path),
        rpc: None,
        access,
        all_access,
        groups,
        command: None,
        decision,
        rule_type: Some(NacmRuleType::NodeData),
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

    const DATA_POLICY: &str = "groups: {admins: [root], readers: [bob], ops: [alice]}\nrules:\n  - {name: readers-read, groups: [readers], path: /tailf-ncs:devices, access: read, action: permit}\n  - {name: readers-no-write, groups: [readers], path: /tailf-ncs:devices, access: write, action: deny}\n  - {name: nobody-reads-secrets, path: '/tailf-ncs:devices/authgroups', access: read, action: deny}\n";

    fn server_target(path: &str) -> NorthboundTarget {
        NorthboundTarget::Server(nos_data::path::DataPath::parse(path).expect("valid path"))
    }

    #[test]
    fn data_rules_decide_by_group_path_and_access() {
        use nos_north::tls::AccessAction;
        let nacm = NacmEquipements::from_yaml(&yaml(DATA_POLICY)).expect("valid policy");
        let device = server_target("/tailf-ncs:devices/device[name='r1']");
        // A reader reads but cannot write; an operator and an administrator can do both.
        assert!(
            nacm.authorize_data(&identity("bob"), AccessAction::Read, &device)
                .is_ok()
        );
        assert!(
            nacm.authorize_data(&identity("bob"), AccessAction::Write, &device)
                .is_err()
        );
        assert!(
            nacm.authorize_data(&identity("alice"), AccessAction::Write, &device)
                .is_ok()
        );
        assert!(
            nacm.authorize_data(&identity("root"), AccessAction::Write, &device)
                .is_ok()
        );
        // The first matching rule wins for every group, the administrators' rule coming first.
        let secrets = server_target("/tailf-ncs:devices/authgroups/group[name='g']");
        assert!(
            nacm.authorize_data(&identity("alice"), AccessAction::Read, &secrets)
                .is_err()
        );
        assert!(
            nacm.authorize_data(&identity("root"), AccessAction::Read, &secrets)
                .is_ok()
        );
        // Writing the whole tree needs unrestricted data rights.
        let root = NorthboundTarget::Server(nos_data::path::DataPath::root());
        assert!(
            nacm.authorize_data(&identity("bob"), AccessAction::Write, &root)
                .is_err()
        );
        assert!(
            nacm.authorize_data(&identity("root"), AccessAction::Write, &root)
                .is_ok()
        );
    }

    #[test]
    fn device_nodes_are_matched_under_the_devices_container() {
        use nos_north::tls::AccessAction;
        let nacm = NacmEquipements::from_yaml(&yaml(
            "groups: {readers: [bob]}\nrules:\n  - {name: no-r1, path: \"/tailf-ncs:devices/device[name='r1']\", access: '*', action: deny}\n",
        ))
        .expect("valid policy");
        let id = |name: &str| nos_store::engine::DeviceId::new(name).expect("valid id");
        let on = |name: &str| NorthboundTarget::Device {
            id: id(name),
            path: nos_data::path::DataPath::root(),
        };
        assert!(
            nacm.authorize_data(&identity("bob"), AccessAction::Read, &on("r1"))
                .is_err()
        );
        assert!(
            nacm.authorize_data(&identity("bob"), AccessAction::Read, &on("r2"))
                .is_ok()
        );
    }

    #[test]
    fn without_data_rules_every_access_stays_permitted() {
        use nos_north::tls::AccessAction;
        let nacm =
            NacmEquipements::from_yaml(&yaml("groups: {ops: [alice]}\ncmd_exec_default: deny\n"))
                .expect("valid policy");
        let device = server_target("/tailf-ncs:devices/device[name='r1']");
        for action in [
            AccessAction::Read,
            AccessAction::Write,
            AccessAction::Execution,
        ] {
            assert!(
                nacm.authorize_data(&identity("alice"), action, &device)
                    .is_ok()
            );
        }
        let disabled =
            NacmEquipements::from_yaml(&yaml("enable_nacm: false\ndata_write_default: deny\n"))
                .expect("valid policy");
        assert!(
            disabled
                .authorize_data(&identity("alice"), AccessAction::Write, &device)
                .is_ok()
        );
    }

    #[test]
    fn only_admins_or_a_granted_right_close_other_sessions() {
        let nacm = NacmEquipements::from_yaml(&yaml(
            "cmd_exec_default: permit\ngroups: {admins: [root], ops: [alice], readers: [bob]}\nrules: [{name: ops-logout, groups: [ops], command: [rules, right, 'nos:session-logout'], access: exec, action: permit}]\n",
        ))
        .expect("valid policy");
        assert!(nacm.may_close_sessions_of_others("root"));
        assert!(nacm.may_close_sessions_of_others("alice"));
        assert!(!nacm.may_close_sessions_of_others("bob"));
        assert!(!nacm.may_close_sessions_of_others("nobody"));
    }

    #[test]
    fn a_data_default_of_deny_applies_without_matching_rule() {
        use nos_north::tls::AccessAction;
        let nacm =
            NacmEquipements::from_yaml(&yaml("data_write_default: deny\ngroups: {ops: [alice]}\n"))
                .expect("valid policy");
        let device = server_target("/tailf-ncs:devices/device[name='r1']");
        assert!(
            nacm.authorize_data(&identity("alice"), AccessAction::Read, &device)
                .is_ok()
        );
        assert!(
            nacm.authorize_data(&identity("alice"), AccessAction::Write, &device)
                .is_err()
        );
    }

    // NORTH-04: `enable_nacm: false` disables every data and node-change check.
    #[test]
    fn disabled_nacm_permits_node_changes_and_reads() {
        let Ok(nacm) = NacmEquipements::from_yaml(&yaml(
            "enable_nacm: false\ndata_write_default: deny\ndata_read_default: deny\n",
        )) else {
            panic!("valid policy");
        };
        let Ok(path) = nos_data::path::DataPath::parse("/tailf-ncs:devices") else {
            panic!("valid path");
        };
        assert!(!nacm.is_active());
        assert!(
            nacm.authorize_node_change(&identity("alice"), None, &path, AccessType::Delete, None)
                .is_ok()
        );
        assert!(nacm.may_write_any_descendant(
            &identity("alice"),
            &NorthboundTarget::Server(nos_data::path::DataPath::root())
        ));
    }

    // NORTH-04: a non-admin with a permit rule on a sub-path may write beneath the root, but
    // only the permitted sub-path.
    #[test]
    fn sub_path_permit_allows_descendant_writes_only() {
        let Ok(nacm) = NacmEquipements::from_yaml(&yaml(
            "data_write_default: deny\ngroups: {ops: [alice]}\nrules:\n  - {name: ops-devices, groups: [ops], path: /tailf-ncs:devices, access: '*', action: permit}\n",
        )) else {
            panic!("valid policy");
        };
        let root = NorthboundTarget::Server(nos_data::path::DataPath::root());
        assert!(nacm.may_write_any_descendant(&identity("alice"), &root));
        assert!(!nacm.may_write_any_descendant(&identity("bob"), &root));
        let Ok(allowed) = nos_data::path::DataPath::parse("/tailf-ncs:devices/device[name='r1']")
        else {
            panic!("valid path");
        };
        let Ok(other) = nos_data::path::DataPath::parse("/tailf-ncs:services") else {
            panic!("valid path");
        };
        assert!(
            nacm.authorize_node_change(
                &identity("alice"),
                None,
                &allowed,
                AccessType::Update,
                None
            )
            .is_ok()
        );
        assert!(
            nacm.authorize_node_change(&identity("alice"), None, &other, AccessType::Update, None)
                .is_err()
        );
    }
}
