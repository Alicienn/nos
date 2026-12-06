//! Public model of the NACM access control (RFC 8341, WP703).
//!
//! This API describes the snapshot of rules and the requests evaluated by the engine of WP710.
//! Unknown or not-yet-connected operations deny access (fail closed).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

pub use crate::errors::NacmError;
use nos_data::tree::DataTree;

/// Type of operation controlled by NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AccessType {
    /// Read of data or of an event.
    Read,
    /// Creation of a node.
    Create,
    /// Modification of a node.
    Update,
    /// Deletion of a node.
    Delete,
    /// Execution of an operation or command.
    Exec,
}

/// Authorization verdict returned by NACM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecisionNacm {
    /// The operation is allowed by the rules in force.
    Permitted,
    /// The operation is denied, without disclosing the reason or the existence of the node.
    Refused,
}

/// Local recovery session, created only by the local startup option.
#[derive(Clone, PartialEq, Eq)]
pub struct RecoverySession {
    _sealed: (),
}

impl RecoverySession {
    /// Creates the seal after reading the local startup option, never from a network packet.
    pub(crate) fn from_local_startup() -> Self {
        Self { _sealed: () }
    }
}

impl std::fmt::Debug for RecoverySession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionRecuperation([redacted])")
    }
}

/// Identity and groups frozen for the whole duration of a northbound request.
#[derive(Clone, PartialEq, Eq)]
pub struct SessionNacm {
    /// Name of the authenticated user.
    pub user: String,
    /// Groups known at the start of the request.
    pub groups: Vec<String>,
    /// Transport groups, ignored if `enable-external-groups` is disabled.
    transport_groups: Vec<String>,
    /// Indicates a local recovery session; a network value is always ignored.
    local_recovery: bool,
}

impl std::fmt::Debug for SessionNacm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionNacm")
            .field("utilisateur", &"[redacted]")
            .field("groupes", &"[redacted]")
            .field("recuperation_locale", &self.local_recovery)
            .finish()
    }
}

impl SessionNacm {
    /// Builds an authenticated session without recovery privilege.
    pub fn authenticated(user: String, groups: Vec<String>) -> Self {
        Self {
            user,
            groups,
            transport_groups: Vec::new(),
            local_recovery: false,
        }
    }

    /// Builds an identity with the groups provided by the transport authenticator.
    pub fn authenticated_with_transport_groups(
        user: String,
        groups: Vec<String>,
        transport_groups: Vec<String>,
    ) -> Self {
        Self {
            user,
            groups,
            transport_groups,
            local_recovery: false,
        }
    }

    /// Marks the session with a recovery seal reserved for local startup.
    pub fn recovery(mut self, seal: &RecoverySession) -> Self {
        let _ = seal;
        self.local_recovery = true;
        self
    }
}

/// Ordered authorization rule on an operation and a YANG path.
#[derive(Clone, PartialEq, Eq)]
pub struct NacmRule {
    /// Name of the rule, unique within its list.
    pub name: String,
    /// Module pattern or `*`.
    pub module: String,
    /// Path pattern; `None` targets an RPC operation.
    pub path: Option<String>,
    /// RPC name or `*` for a protocol operation.
    pub rpc: Option<String>,
    /// Operations covered by the rule.
    pub access: Vec<AccessType>,
    /// Special NACM value `*`, distinct from an empty bit list.
    pub all_access: bool,
    /// Groups to which the rule applies.
    pub groups: Vec<String>,
    /// Pattern of an already tokenized command; `*` matches a complete token only.
    pub command: Option<Vec<String>>,
    /// Decision of the first matching rule.
    pub decision: DecisionNacm,
    /// Target type; `None` applies the rule to RPC operations and data nodes.
    pub rule_type: Option<NacmRuleType>,
}

impl std::fmt::Debug for NacmRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RegleNacm")
            .field("nom", &"[redacted]")
            .field("module", &"[redacted]")
            .field("chemin", &self.path.as_ref().map(|_| "[redacted]"))
            .field("rpc", &self.rpc.as_ref().map(|_| "[redacted]"))
            .field("acces", &"[bits redacted]")
            .field("groupes", &"[redacted]")
            .field("commande", &self.command.as_ref().map(|_| "[redacted]"))
            .field("decision", &self.decision)
            .field("type_regle", &self.rule_type)
            .finish()
    }
}

/// Scope of a NACM rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NacmRuleType {
    /// RPC or command protected by `exec`.
    ProtocolOperation,
    /// Data node, action or notification.
    NodeData,
}

/// Ordered list of NACM rules.
#[derive(Clone, PartialEq, Eq)]
pub struct NacmRuleList {
    /// Groups covered; empty means all groups.
    pub groups: Vec<String>,
    /// Rules evaluated in vector order.
    pub rules: Vec<NacmRule>,
    /// Local groups explicitly bound to users.
    pub users: Vec<String>,
    /// Groups from the transport identity, usable only if enabled.
    pub external_groups: Vec<String>,
}

impl std::fmt::Debug for NacmRuleList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListeReglesNacm")
            .field("groupes", &"[redacted]")
            .field("utilisateurs", &"[redacted]")
            .field("groupes_externes", &"[redacted]")
            .field("nombre_regles", &self.rules.len())
            .finish()
    }
}

/// Immutable snapshot of the NACM configuration at the start of a request.
#[derive(Clone, PartialEq, Eq)]
pub struct RulesInForce {
    /// Monotonic generation number of the load.
    pub generation: u64,
    /// Enables or disables NACM according to `enable-nacm`.
    pub active: bool,
    /// Distinguishes `enable-nacm=false` from a configuration not yet operational.
    pub operational_configuration: bool,
    /// Allows adding the groups provided by the transport to the local identity.
    pub active_external_groups: bool,
    /// Fallback values for operations with no matching rule.
    pub exec_default: DecisionNacm,
    /// Fallback value for reads with no matching rule.
    pub reading_default: DecisionNacm,
    /// Fallback value for writes with no matching rule.
    pub default_write: DecisionNacm,
    /// Lists evaluated strictly in their configuration order.
    pub lists: Vec<NacmRuleList>,
}

impl std::fmt::Debug for RulesInForce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReglesEnVigueur")
            .field("generation", &self.generation)
            .field("actif", &self.active)
            .field("groupes_externes_actifs", &self.active_external_groups)
            .field("regles", &"[redacted]")
            .finish()
    }
}

/// Northbound operation to authorize before any observable effect.
#[derive(Clone, PartialEq, Eq)]
pub struct NacmRequest {
    /// YANG module name, or empty string for a global command.
    pub module: String,
    /// YANG path or RPC/command name already tokenized.
    pub path_or_operation: String,
    /// Type of control requested.
    pub access: AccessType,
    /// NACM extension `default-deny-all` applicable to the target.
    pub default_deny_all: bool,
    /// Indicates a CLI command whose tokens are separated and safe.
    pub command_tokenized: Option<Vec<String>>,
    /// Exact type of rule sought; `None` uses the scope of `access`.
    pub rule_type: Option<NacmRuleType>,
    /// YANG marker `default-deny-write` on the target.
    pub default_deny_write: bool,
    /// Closed NETCONF operation: normative exception, always permitted after recovery.
    pub close_session: bool,
    /// NETCONF operation denied by default (`kill-session`/`delete-config`).
    pub protected_operation: bool,
    /// The RPC is defined in a module announced by the server capabilities.
    pub module_announcement: bool,
}

impl std::fmt::Debug for NacmRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DemandeNacm")
            .field("cible", &"[redacted]")
            .field("acces", &self.access)
            .field(
                "commande_tokenisee",
                &self.command_tokenized.as_ref().map(|_| "[redacted]"),
            )
            .finish()
    }
}

/// Number of denials observed per category.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NacmCounters {
    /// RPC operations or commands denied.
    pub refused_operations: u64,
    /// Data writes denied.
    pub writes_refused: u64,
    /// Notifications hidden or denied.
    pub refused_notifications: u64,
}

/// NACM engine bound to an immutable snapshot.
#[derive(Debug, Clone)]
pub struct NacmEngine {
    rules: Arc<RulesInForce>,
    recovery: Option<RecoverySession>,
    refused_operations: Arc<AtomicU64>,
    writes_refused: Arc<AtomicU64>,
    refused_notifications: Arc<AtomicU64>,
}

impl NacmEngine {
    /// Creates an engine from the published rules and an optional local recovery.
    pub fn do_load(
        rules: RulesInForce,
        recovery: Option<RecoverySession>,
    ) -> Result<Self, NacmError> {
        // Internal reference to the local constructor; no network interface can call it.
        let _local_builder: fn() -> RecoverySession = RecoverySession::from_local_startup;
        if rules.generation == 0 {
            return Err(NacmError::InvalidConfiguration);
        }
        Ok(Self {
            rules: Arc::new(rules),
            recovery,
            refused_operations: Arc::new(AtomicU64::new(0)),
            writes_refused: Arc::new(AtomicU64::new(0)),
            refused_notifications: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Returns the snapshot kept for the whole current request.
    pub fn rules(&self) -> &RulesInForce {
        &self.rules
    }

    /// Returns a snapshot of the monotonic counters of denials observed by this engine.
    pub fn counters(&self) -> NacmCounters {
        NacmCounters {
            refused_operations: self.refused_operations.load(Ordering::Relaxed),
            writes_refused: self.writes_refused.load(Ordering::Relaxed),
            refused_notifications: self.refused_notifications.load(Ordering::Relaxed),
        }
    }

    /// Evaluates an operation in default-deny mode; the rule order is preserved.
    pub fn authorize_operation(
        &self,
        session: &SessionNacm,
        request: &NacmRequest,
    ) -> Result<DecisionNacm, NacmError> {
        let outcome = self.evaluate_operation(session, request);
        if outcome == Ok(DecisionNacm::Refused) {
            match request.access {
                AccessType::Create | AccessType::Update | AccessType::Delete => {
                    Self::increment(&self.writes_refused);
                }
                AccessType::Exec => Self::increment(&self.refused_operations),
                AccessType::Read => {}
            }
        }
        outcome
    }

    fn evaluate_operation(
        &self,
        session: &SessionNacm,
        request: &NacmRequest,
    ) -> Result<DecisionNacm, NacmError> {
        if session.local_recovery && self.recovery.is_some() {
            return Ok(DecisionNacm::Permitted);
        }
        if !self.rules.active {
            return Ok(DecisionNacm::Permitted);
        }
        if request.close_session {
            return Ok(DecisionNacm::Permitted);
        }
        if !self.rules.operational_configuration
            && matches!(
                request.access,
                AccessType::Create | AccessType::Update | AccessType::Delete
            )
            && !(session.local_recovery && self.recovery.is_some())
        {
            return Ok(DecisionNacm::Refused);
        }
        if request.path_or_operation.trim().is_empty() {
            return Err(NacmError::InvalidRule);
        }
        if request.path_or_operation.starts_with('/')
            && request.rule_type != Some(NacmRuleType::ProtocolOperation)
        {
            let path = nos_data::path::DataPath::parse(&request.path_or_operation)
                .map_err(|_| NacmError::InvalidRule)?;
            if path.is_root() {
                return Err(NacmError::InvalidRule);
            }
        }
        let access = request.access;
        let group_present = |group: &str| {
            group == "*"
                || session.groups.iter().any(|g| g == group)
                || self.rules.active_external_groups
                    && session.transport_groups.iter().any(|g| g == group)
        };
        let list_matches_session = |list: &NacmRuleList| {
            (list.users.is_empty() && list.groups.is_empty() && list.external_groups.is_empty())
                || list.users.iter().any(|u| u == "*" || u == &session.user)
                || list.groups.iter().any(|g| group_present(g))
                || (self.rules.active_external_groups
                    && list.external_groups.iter().any(|g| group_present(g)))
        };
        let has_groups = self.rules.lists.iter().any(list_matches_session);
        if !has_groups {
            return Ok(self.default_operation(access, request));
        }
        for list in &self.rules.lists {
            if !list_matches_session(list) {
                continue;
            }
            for rule in &list.rules {
                let module = rule.module == "*" || rule.module == request.module;
                let operation = rule.path.as_deref().is_none_or(|p| {
                    (p == "/" && request.path_or_operation.starts_with('/'))
                        || p == request.path_or_operation
                        || request
                            .path_or_operation
                            .strip_prefix(p)
                            .is_some_and(|remains| {
                                remains.starts_with('/') || remains.starts_with('[')
                            })
                });
                let rpc = rule
                    .rpc
                    .as_deref()
                    .is_none_or(|name| name == "*" || name == request.path_or_operation);
                let group = rule.groups.is_empty() || rule.groups.iter().any(|g| group_present(g));
                let rule_type = request.rule_type.is_none_or(|type_demande| {
                    rule.rule_type
                        .is_none_or(|rule_type| rule_type == type_demande)
                });
                let command = rule.command.as_ref().is_none_or(|pattern| {
                    request.command_tokenized.as_ref().is_some_and(|tokens| {
                        pattern.len() == tokens.len()
                            && pattern.iter().zip(tokens).all(|(m, t)| m == "*" || m == t)
                    })
                });
                if module
                    && operation
                    && rpc
                    && group
                    && command
                    && rule_type
                    && (rule.all_access || rule.access.contains(&access))
                {
                    return Ok(rule.decision);
                }
            }
        }
        Ok(self.default_operation(access, request))
    }

    fn increment(counter: &AtomicU64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
            Some(value.saturating_add(1))
        });
    }

    fn default_operation(&self, access: AccessType, request: &NacmRequest) -> DecisionNacm {
        if request.protected_operation
            || (request.default_deny_all
                && (access != AccessType::Exec || request.module_announcement))
        {
            return DecisionNacm::Refused;
        }
        let writing = matches!(
            access,
            AccessType::Create | AccessType::Update | AccessType::Delete
        );
        if writing && request.default_deny_write {
            return DecisionNacm::Refused;
        }
        match access {
            AccessType::Read => self.rules.reading_default,
            AccessType::Exec => self.rules.exec_default,
            AccessType::Create | AccessType::Update | AccessType::Delete => {
                self.rules.default_write
            }
        }
    }

    /// Prunes unreadable nodes and keeps the ancestors needed by allowed nodes.
    pub fn filter_read(
        &self,
        session: &SessionNacm,
        tree: &DataTree,
    ) -> Result<DataTree, NacmError> {
        if !self.rules.active || (session.local_recovery && self.recovery.is_some()) {
            return Ok(tree.clone());
        }
        let mut authorized_list = Vec::new();
        for (path, view) in tree.browse() {
            let (default_deny_all, default_deny_write) = schema_default_deny(&view.schema());
            let request = NacmRequest {
                module: view.module().to_owned(),
                path_or_operation: path.to_string(),
                access: AccessType::Read,
                default_deny_all,
                command_tokenized: None,
                rule_type: Some(NacmRuleType::NodeData),
                default_deny_write,
                close_session: false,
                protected_operation: false,
                module_announcement: true,
            };
            // `extract` keeps the whole subtree of a chosen path. Choosing only
            // the allowed leaves (and empty nodes) prevents a readable
            // container from reintroducing its denied descendants.
            if self.evaluate_operation(session, &request)? == DecisionNacm::Permitted
                && view.children().is_empty()
            {
                authorized_list.push(path);
            }
        }
        Ok(tree.extract(&authorized_list))
    }

    /// Checks read rights applying to a notification.
    pub fn authorize_notification(
        &self,
        session: &SessionNacm,
        notification: &crate::notifications::NorthboundNotification,
    ) -> Result<DecisionNacm, NacmError> {
        let outcome = self.evaluate_operation(
            session,
            &NacmRequest {
                module: notification.module.clone(),
                path_or_operation: format!("/{}:{}", notification.module, notification.name),
                access: AccessType::Read,
                default_deny_all: false,
                command_tokenized: None,
                rule_type: Some(NacmRuleType::NodeData),
                default_deny_write: false,
                close_session: false,
                protected_operation: false,
                module_announcement: true,
            },
        );
        if outcome == Ok(DecisionNacm::Refused) {
            Self::increment(&self.refused_notifications);
        }
        outcome
    }
}

/// Computes RFC 8341 `(default-deny-all, default-deny-write)` inherited from `node` or any
/// ancestor schema node.
pub fn schema_default_deny(node: &nos_yang::schema::NodeSchema<'_>) -> (bool, bool) {
    let mut deny_all = false;
    let mut deny_write = false;
    let mut current = Some(*node);
    while let Some(item) = current {
        if item.extension("nacm", "default-deny-all").is_some()
            || item
                .extension("ietf-netconf-acm", "default-deny-all")
                .is_some()
        {
            deny_all = true;
        }
        if item.extension("nacm", "default-deny-write").is_some()
            || item
                .extension("ietf-netconf-acm", "default-deny-write")
                .is_some()
        {
            deny_write = true;
        }
        if deny_all && deny_write {
            break;
        }
        current = item.parent();
    }
    (deny_all, deny_write)
}

#[cfg(test)]
mod tests {
    use super::{
        AccessType, DecisionNacm, NacmEngine, NacmError, NacmRequest, NacmRule, NacmRuleList,
        NacmRuleType, RulesInForce, SessionNacm,
    };
    use std::sync::Arc;

    use nos_data::path::DataPath;
    use nos_data::tree::DataTree;
    use nos_yang::context::{ContextBuilder, FormatSource};

    fn configuration() -> RulesInForce {
        RulesInForce {
            generation: 1,
            active: true,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: DecisionNacm::Refused,
            reading_default: DecisionNacm::Refused,
            default_write: DecisionNacm::Refused,
            lists: Vec::new(),
        }
    }

    fn request(access: AccessType, target: &str) -> NacmRequest {
        NacmRequest {
            module: "exemple".to_owned(),
            path_or_operation: target.to_owned(),
            access,
            default_deny_all: false,
            command_tokenized: None,
            rule_type: None,
            default_deny_write: false,
            close_session: false,
            protected_operation: false,
            module_announcement: true,
        }
    }

    #[test]
    fn generation_zero_is_refused() {
        let rules = RulesInForce {
            generation: 0,
            active: true,
            operational_configuration: true,
            active_external_groups: false,
            exec_default: DecisionNacm::Refused,
            reading_default: DecisionNacm::Refused,
            default_write: DecisionNacm::Refused,
            lists: Vec::new(),
        };
        assert!(matches!(
            NacmEngine::do_load(rules, None),
            Err(NacmError::InvalidConfiguration)
        ));
    }

    #[test]
    fn authenticated_session_cannot_activate_recovery() {
        let session = SessionNacm::authenticated("operateur".to_owned(), Vec::new());
        assert!(!session.local_recovery);
    }

    #[test]
    fn empty_or_malformed_paths_refused() {
        let engine = NacmEngine::do_load(configuration(), None).expect("valid configuration");
        let session = SessionNacm::authenticated("utilisateur".to_owned(), Vec::new());
        assert_eq!(
            engine.authorize_operation(&session, &request(AccessType::Read, "")),
            Err(NacmError::InvalidRule)
        );
        assert_eq!(
            engine.authorize_operation(&session, &request(AccessType::Read, "/module:chemin[")),
            Err(NacmError::InvalidRule)
        );
    }

    #[test]
    fn counters_saturate_per_denial_category() {
        let engine = NacmEngine::do_load(configuration(), None).expect("valid configuration");
        let session = SessionNacm::authenticated("utilisateur".to_owned(), Vec::new());
        assert_eq!(
            engine.authorize_operation(&session, &request(AccessType::Exec, "redemarrer")),
            Ok(DecisionNacm::Refused)
        );
        assert_eq!(
            engine.authorize_operation(
                &session,
                &request(AccessType::Update, "/exemple:systeme/secret"),
            ),
            Ok(DecisionNacm::Refused)
        );
        let counters = engine.counters();
        assert_eq!(counters.refused_operations, 1);
        assert_eq!(counters.writes_refused, 1);
        assert_eq!(counters.refused_notifications, 0);
    }

    #[test]
    fn injected_names_not_displayed() {
        let secret = "admin\\n\"cache";
        let session = SessionNacm::authenticated(secret.to_owned(), vec![secret.to_owned()]);
        let request = request(AccessType::Exec, secret);
        assert!(!format!("{session:?} {request:?}").contains(secret));
    }

    #[test]
    fn container_readable_does_not_reveal_refused_leaf() {
        let schema = ContextBuilder::new()
            .add_module_text(
                r#"
module nacm-interne {
  yang-version 1.1;
  namespace "urn:nos:test:nacm-interne";
  prefix ni;
  container top {
    leaf visible { type string; }
    leaf secret { type string; }
  }
}
"#,
                FormatSource::Yang,
            )
            .expect("valid module")
            .compile()
            .expect("compiled model");
        let mut tree = DataTree::new(Arc::new(schema));
        let visible = DataPath::parse("/nacm-interne:top/visible").expect("valid path");
        let secret = DataPath::parse("/nacm-interne:top/secret").expect("valid path");
        tree.define_text(&visible, "public").expect("leaf created");
        tree.define_text(&secret, "private").expect("leaf created");

        let mut rules = configuration();
        rules.lists.push(NacmRuleList {
            groups: vec!["lecture".to_owned()],
            rules: vec![
                NacmRule {
                    name: "refuser-feuille".to_owned(),
                    module: "*".to_owned(),
                    path: Some("/nacm-interne:top/secret".to_owned()),
                    rpc: None,
                    access: vec![AccessType::Read],
                    all_access: false,
                    groups: Vec::new(),
                    command: None,
                    decision: DecisionNacm::Refused,
                    rule_type: Some(NacmRuleType::NodeData),
                },
                NacmRule {
                    name: "autoriser-conteneur".to_owned(),
                    module: "*".to_owned(),
                    path: Some("/nacm-interne:top".to_owned()),
                    rpc: None,
                    access: vec![AccessType::Read],
                    all_access: false,
                    groups: Vec::new(),
                    command: None,
                    decision: DecisionNacm::Permitted,
                    rule_type: Some(NacmRuleType::NodeData),
                },
            ],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = NacmEngine::do_load(rules, None).expect("valid configuration");
        let session = SessionNacm::authenticated("lecteur".to_owned(), vec!["lecture".to_owned()]);

        let filter = engine
            .filter_read(&session, &tree)
            .expect("filtering succeeded");
        assert!(filter.obtain(&visible).is_some());
        assert!(filter.obtain(&secret).is_none());
    }

    #[test]
    fn filtering_big_tree_does_not_reveal_refused_target() {
        use std::time::Instant;

        let schema = ContextBuilder::new()
            .add_module_text(
                r#"
module nacm-bench {
  yang-version 1.1;
  namespace "urn:nos:test:nacm-bench";
  prefix nb;
  container records {
    list item {
      key "id";
      leaf id { type string; }
      leaf visible { type string; }
      leaf secret { type string; }
    }
  }
}
"#,
                FormatSource::Yang,
            )
            .expect("valid module")
            .compile()
            .expect("compiled model");
        let mut tree = DataTree::new(Arc::new(schema));
        for index in 0..2_000 {
            let identifier = format!("device-{index:05}");
            for (name, value) in [("visible", "public-state"), ("secret", "private-state")] {
                let path = format!("/nacm-bench:records/item[id='{identifier}']/{name}");
                let path = DataPath::parse(&path).expect("valid path");
                tree.define_text(&path, value).expect("leaf created");
            }
        }

        let secret_rejected = DataPath::parse("/nacm-bench:records/item[id='device-00000']/secret")
            .expect("valid path");
        let mut rules = configuration();
        rules.reading_default = DecisionNacm::Permitted;
        rules.lists.push(NacmRuleList {
            groups: vec!["lecture".to_owned()],
            rules: vec![NacmRule {
                name: "refuse-a-leaf".to_owned(),
                module: "*".to_owned(),
                path: Some(secret_rejected.to_string()),
                rpc: None,
                access: vec![AccessType::Read],
                all_access: false,
                groups: Vec::new(),
                command: None,
                decision: DecisionNacm::Refused,
                rule_type: Some(NacmRuleType::NodeData),
            }],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let engine = NacmEngine::do_load(rules, None).expect("valid configuration");
        let session = SessionNacm::authenticated("lecteur".to_owned(), vec!["lecture".to_owned()]);

        let start = Instant::now();
        let filter = engine
            .filter_read(&session, &tree)
            .expect("filtering succeeded");
        let duration = start.elapsed();

        assert!(filter.obtain(&secret_rejected).is_none());
        assert!(filter.size() < tree.size());
        eprintln!("filtering 2,000 entries: {duration:?}");
    }

    #[test]
    fn wildcard_groups_empty_groups_root_path_and_inherited_default_deny_work() {
        let acm = r#"
module ietf-netconf-acm {
  yang-version 1.1;
  namespace "urn:ietf:params:xml:ns:yang:ietf-netconf-acm";
  prefix nacm;
  extension default-deny-all;
  extension default-deny-write;
}
"#;
        let model = r#"
module m {
  yang-version 1.1;
  namespace "urn:m";
  prefix m;
  import ietf-netconf-acm { prefix nacm; }
  container vault {
    nacm:default-deny-all;
    leaf secret { type string; }
  }
  container pub {
    leaf info { type string; }
  }
}
"#;
        let schema = match ContextBuilder::new()
            .add_module_text(acm, FormatSource::Yang)
            .and_then(|b| b.add_module_text(model, FormatSource::Yang))
            .and_then(ContextBuilder::compile)
        {
            Ok(s) => Arc::new(s),
            Err(e) => panic!("schema compile: {e}"),
        };
        let mut tree = DataTree::new(Arc::clone(&schema));
        let Ok(secret_path) = DataPath::parse("/m:vault/secret") else {
            panic!("secret path");
        };
        let Ok(info_path) = DataPath::parse("/m:pub/info") else {
            panic!("info path");
        };
        assert!(tree.define_text(&secret_path, "topsecret").is_ok());
        assert!(tree.define_text(&info_path, "open").is_ok());

        let mut rules = configuration();
        rules.reading_default = DecisionNacm::Permitted;
        let Ok(engine_default) = NacmEngine::do_load(rules.clone(), None) else {
            panic!("engine load");
        };
        let anon = SessionNacm::authenticated("anon".to_owned(), Vec::new());
        let Ok(filtered) = engine_default.filter_read(&anon, &tree) else {
            panic!("filter_read");
        };
        assert!(filtered.obtain(&info_path).is_some());
        assert!(filtered.obtain(&secret_path).is_none());

        // Wildcard groups `["*"]` + `path: "/"` permit rule overrides inherited default-deny-all.
        rules.lists.push(NacmRuleList {
            groups: vec!["*".to_owned()],
            rules: vec![NacmRule {
                name: "allow-root".to_owned(),
                module: "*".to_owned(),
                path: Some("/".to_owned()),
                rpc: None,
                access: vec![AccessType::Read],
                all_access: false,
                groups: vec!["*".to_owned()],
                command: None,
                decision: DecisionNacm::Permitted,
                rule_type: Some(NacmRuleType::NodeData),
            }],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let Ok(engine_star) = NacmEngine::do_load(rules, None) else {
            panic!("engine_star");
        };
        let Ok(filtered_star) = engine_star.filter_read(&anon, &tree) else {
            panic!("filter_read star");
        };
        assert!(filtered_star.obtain(&secret_path).is_some());

        // Empty `groups: vec![]` rule-list applies to ungrouped sessions as well.
        let mut rules_empty = configuration();
        rules_empty.lists.push(NacmRuleList {
            groups: Vec::new(),
            rules: vec![NacmRule {
                name: "allow-info".to_owned(),
                module: "*".to_owned(),
                path: Some("/m:pub/info".to_owned()),
                rpc: None,
                access: vec![AccessType::Update],
                all_access: false,
                groups: Vec::new(),
                command: None,
                decision: DecisionNacm::Permitted,
                rule_type: Some(NacmRuleType::NodeData),
            }],
            users: Vec::new(),
            external_groups: Vec::new(),
        });
        let Ok(engine_empty) = NacmEngine::do_load(rules_empty, None) else {
            panic!("engine_empty");
        };
        let mut req = request(AccessType::Update, "/m:pub/info");
        req.module = "m".to_owned();
        req.rule_type = Some(NacmRuleType::NodeData);
        assert_eq!(
            engine_empty.authorize_operation(&anon, &req),
            Ok(DecisionNacm::Permitted)
        );
    }
}
