//! Integration tests for `WP-F1-3`: `SessionCli` multi-engineer configuration modes
//! (`configure`, `configure exclusive`, `configure private`), unified exit cleanup across `exit`,
//! `end`, `Ctrl-Z`, `abort`, and `commit and-quit`, `rebase`, `commit dry-run outformat`,
//! `| match`, `| compare`, and `terminal length <0..512>` across PTY resizes.

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, HashMap};
    use std::net::IpAddr;
    use std::sync::{Arc, Mutex, PoisonError};

    use nos_data::codec_json::OperationTree;
    use nos_data::defaults::DefaultMode;
    use nos_data::diff::{ChangeKind, Difference, diff};
    use nos_data::merge::{DefaultOperation, Deletion, apply_edition};
    use nos_data::path::DataPath;
    use nos_data::tree::{DataTree, IdDatastore, NodeView};
    use nos_north::cli_interactive::session::{SessionCli, SessionConfigMode};
    use nos_north::errors::{ErrorLabel, ErrorType, NorthError};
    use nos_north::netconf_server::session::{SessionBytes, TerminalParameters};
    use nos_north::sensitive::MASK;
    use nos_north::tls::{
        Authenticator, Core, Datastore, DeviceDryRun, DryRunPreviewFormat, FutureCore, Identity,
        InfoSession, Listener, ListenerLimits, ListenersContext, Method, NorthCommitOptions,
        NorthConfirmationState, NorthPlan, NorthboundCommitResult, NorthboundLock,
        NorthboundModification, NorthboundTarget, PrivateCandidateConflict, ReadVersion,
        RebaseReport,
    };
    use nos_store::engine::{CommitNumber, DeviceId, Timestamp};
    use nos_store::history_log::CommitSummary;
    use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
    use nos_txn::tracked::IdTransaction;
    use nos_yang::context::{ContextBuilder, FormatSource, YangContext};
    use nos_yang::schema::NodeKind;

    fn expand_created_view(view: NodeView<'_>, out: &mut Vec<DataPath>) {
        match view.schema().kind() {
            NodeKind::Leaf | NodeKind::LeavesList | NodeKind::Anydata | NodeKind::Anyxml => {
                out.push(view.path());
            }
            NodeKind::Container { presence } => {
                let children = view.children();
                if children.is_empty() && presence {
                    out.push(view.path());
                } else {
                    for child in children {
                        expand_created_view(child, out);
                    }
                }
            }
            NodeKind::List => {
                let non_keys: Vec<_> = view
                    .children()
                    .into_iter()
                    .filter(|c| !c.schema().is_key())
                    .collect();
                if non_keys.is_empty() {
                    out.push(view.path());
                } else {
                    for child in non_keys {
                        expand_created_view(child, out);
                    }
                }
            }
            _ => out.push(view.path()),
        }
    }

    fn expand_diff_paths(d: &Difference) -> Vec<DataPath> {
        let mut out = Vec::new();
        for c in d.changes() {
            match &c.kind {
                ChangeKind::Created { content, .. } => {
                    expand_created_view(content.view(), &mut out)
                }
                _ => out.push(c.path.clone()),
            }
        }
        out
    }

    const MODEL: &str = r#"
module ietf-netconf-acm {
  yang-version 1.1;
  namespace "urn:ietf:params:xml:ns:yang:ietf-netconf-acm";
  prefix nacm;
  extension default-deny-all;
}
"#;

    const APP_MODEL: &str = r#"
module f1-cli {
  yang-version 1.1;
  namespace "urn:nos:test:f1-cli";
  prefix f1c;
  import ietf-netconf-acm { prefix nacm; }
  container network {
    container top {
      leaf hostname { type string; }
      leaf secret-key { type string; nacm:default-deny-all; }
    }
    list interface {
      key "name";
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf descr { type string; }
    }
  }
}
"#;

    struct NoAuth;

    impl Authenticator for NoAuth {
        fn verify_password(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "unused".into(),
            })
        }
        fn verify_public_key(
            &self,
            _: &str,
            _: &str,
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "unused".into(),
            })
        }
        fn identity_from_certificate(
            &self,
            _: &[u8],
            _: IpAddr,
            _: Listener,
        ) -> Result<Identity, NorthError> {
            Err(NorthError::Authentication {
                reason: "unused".into(),
            })
        }
    }

    struct PrivateEntry {
        base_version: u64,
        base_tree: DataTree,
        working_tree: DataTree,
    }

    struct F1MockState {
        version: u64,
        running: DataTree,
        history: BTreeMap<u64, DataTree>,
        shared_candidate: DataTree,
        lock: Option<NorthboundLock>,
        exclusive_sessions: std::collections::BTreeSet<u32>,
        privates: HashMap<u32, PrivateEntry>,
        use_structured_preview: bool,
    }

    struct F1MockCore {
        schema: Arc<YangContext>,
        state: Mutex<F1MockState>,
    }

    impl F1MockCore {
        fn new(use_structured_preview: bool) -> Arc<Self> {
            let schema = Arc::new(
                ContextBuilder::new()
                    .add_module_text(MODEL, FormatSource::Yang)
                    .and_then(|b| b.add_module_text(APP_MODEL, FormatSource::Yang))
                    .and_then(ContextBuilder::compile)
                    .expect("compile f1 mock schema"),
            );
            let empty = DataTree::new(Arc::clone(&schema));
            let mut history = BTreeMap::new();
            history.insert(1, empty.clone());
            Arc::new(Self {
                schema,
                state: Mutex::new(F1MockState {
                    version: 1,
                    running: empty.clone(),
                    history,
                    shared_candidate: empty,
                    lock: None,
                    exclusive_sessions: std::collections::BTreeSet::new(),
                    privates: HashMap::new(),
                    use_structured_preview,
                }),
            })
        }

        fn apply_mods(
            tree: &mut DataTree,
            mods: Vec<NorthboundModification>,
        ) -> Result<(), NorthError> {
            for m in mods {
                match m.target {
                    ModificationTarget::Wanted(wanted) => *tree = wanted,
                    ModificationTarget::Edition(ed) => {
                        apply_edition(tree, &ed, DefaultOperation::Merge)
                            .map_err(|e| NorthError::Data(Box::new(e)))?;
                    }
                }
            }
            Ok(())
        }
    }

    impl Core for F1MockCore {
        fn schema_server(&self) -> Arc<YangContext> {
            Arc::clone(&self.schema)
        }

        fn schema_device(&self, _id: &DeviceId) -> FutureCore<'_, Arc<YangContext>> {
            let s = Arc::clone(&self.schema);
            Box::pin(async move { Ok(s) })
        }

        fn list_devices(&self) -> FutureCore<'_, Vec<DeviceId>> {
            Box::pin(async { Ok(vec![]) })
        }

        fn read_config(
            &self,
            identity: &Identity,
            datastore: Datastore,
            _target: &NorthboundTarget,
            version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let sid = identity.session;
            let tree = {
                let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                match datastore {
                    Datastore::Candidate => match sid.and_then(|s| st.privates.get(&s)) {
                        Some(priv_entry) => Some(priv_entry.working_tree.clone()),
                        None => Some(st.shared_candidate.clone()),
                    },
                    Datastore::Running => match version {
                        ReadVersion::Current => Some(st.running.clone()),
                        ReadVersion::Commit(c) => st.history.get(&c.0).cloned(),
                        ReadVersion::Instant(_) => Some(st.running.clone()),
                    },
                }
            };
            let masked = tree.map(nos_north::sensitive::mask_tree);
            Box::pin(async move { Ok(masked) })
        }

        fn read_config_for_write(
            &self,
            identity: &Identity,
            datastore: Datastore,
            _target: &NorthboundTarget,
            _version: ReadVersion,
        ) -> FutureCore<'_, Option<DataTree>> {
            let sid = identity.session;
            let tree = {
                let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                match datastore {
                    Datastore::Candidate => match sid.and_then(|s| st.privates.get(&s)) {
                        Some(priv_entry) => Some(priv_entry.working_tree.clone()),
                        None => Some(st.shared_candidate.clone()),
                    },
                    Datastore::Running => Some(st.running.clone()),
                }
            };
            Box::pin(async move { Ok(tree) })
        }

        fn read_state(
            &self,
            _identity: &Identity,
            _target: &NorthboundTarget,
        ) -> FutureCore<'_, Option<DataTree>> {
            let empty = DataTree::new(Arc::clone(&self.schema));
            Box::pin(async move { Ok(Some(empty)) })
        }

        fn modify_candidate(
            &self,
            identity: &Identity,
            modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, ()> {
            let sid = identity.session;
            let res = {
                let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(s) = sid
                    && let Some(priv_entry) = st.privates.get_mut(&s)
                {
                    Self::apply_mods(&mut priv_entry.working_tree, modifications)
                } else {
                    if let Some(lock) = &st.lock
                        && Some(lock.session) != sid
                    {
                        return Box::pin(async {
                            Err(NorthError::Protocol {
                                error_type: ErrorType::Protocol,
                                label: ErrorLabel::LockDenied,
                                path: None,
                                message: "candidate locked".into(),
                                app_tag: None,
                                info: vec![],
                            })
                        });
                    }
                    Self::apply_mods(&mut st.shared_candidate, modifications)
                }
            };
            Box::pin(async move { res })
        }

        fn prepare_plan(
            &self,
            identity: &Identity,
            _modifications: Vec<NorthboundModification>,
        ) -> FutureCore<'_, NorthPlan> {
            self.prepare_candidate_plan(identity)
        }

        fn prepare_candidate_plan(&self, identity: &Identity) -> FutureCore<'_, NorthPlan> {
            let sid = identity.session;
            let res = {
                let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                let desired = match sid.and_then(|s| st.privates.get(&s)) {
                    Some(p) => p.working_tree.clone(),
                    None => st.shared_candidate.clone(),
                };
                let d = diff(&st.running, &desired).expect("diff");
                if d.is_empty() {
                    Err(NorthError::Protocol {
                        error_type: ErrorType::Application,
                        label: ErrorLabel::OperationFailed,
                        path: None,
                        message: "candidate contains no device configuration".into(),
                        app_tag: None,
                        info: vec![],
                    })
                } else {
                    let fp = PlanFingerprint::from_bytes([1u8; 32]);
                    let dev = DeviceId::new("r1").expect("dev");
                    let rev = d.in_revision(Deletion::Delete);
                    Ok(NorthPlan {
                        plan: Plan {
                            id: IdTransaction::new(),
                            device: dev.clone(),
                            version_base: CommitNumber(st.version),
                            target: IdDatastore::Running,
                            difference: d,
                            desired,
                            revision_sent: rev,
                            load: Vec::new(),
                            steps: Vec::new(),
                            fingerprint: fp,
                            default_operation: DefaultOperation::Merge,
                            fingerprint_schema: self.schema.fingerprint(),
                            defaults_mode: DefaultMode::Explicit,
                        },
                        fingerprint: fp,
                        devices: vec![dev],
                        empty: false,
                    })
                }
            };
            Box::pin(async move { res })
        }

        fn apply_plan(
            &self,
            identity: &Identity,
            plan: &NorthPlan,
            options: &NorthCommitOptions,
        ) -> FutureCore<'_, NorthboundCommitResult> {
            let sid = identity.session;
            let without_effect = options.without_effect;
            let desired = plan.plan.desired.clone();
            let tx = plan.plan.id;
            let mut secrets = std::collections::BTreeSet::new();
            nos_north::sensitive::plan_secrets(&plan.plan, &mut secrets);
            let preview_txt = nos_north::sensitive::mask_values(
                nos_data::codec_xml::encoder_edition_xml(
                    &plan.plan.revision_sent,
                    &nos_data::codec_xml::EncodingOptions::default(),
                )
                .unwrap_or_default(),
                secrets,
            );
            let ver = {
                let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if without_effect {
                    None
                } else {
                    st.version += 1;
                    let v = st.version;
                    st.running = desired.clone();
                    st.history.insert(v, desired.clone());
                    if let Some(s) = sid
                        && let Some(p) = st.privates.get_mut(&s)
                    {
                        p.base_version = v;
                        p.base_tree = desired.clone();
                        p.working_tree = desired;
                    } else {
                        st.shared_candidate = desired;
                    }
                    Some(CommitNumber(v))
                }
            };
            Box::pin(async move {
                Ok(NorthboundCommitResult {
                    transaction: tx,
                    queue_id: None,
                    version: ver,
                    plan_text: without_effect.then_some(preview_txt),
                })
            })
        }

        fn preview_plan(
            &self,
            _identity: &Identity,
            plan: &NorthPlan,
            format: DryRunPreviewFormat,
        ) -> FutureCore<'_, Option<Vec<DeviceDryRun>>> {
            let structured = self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .use_structured_preview;
            if !structured {
                return Box::pin(async { Ok(None) });
            }
            let mut secrets = std::collections::BTreeSet::new();
            nos_north::sensitive::plan_secrets(&plan.plan, &mut secrets);
            let raw = match format {
                DryRunPreviewFormat::Native => {
                    format!(
                        "set {}",
                        nos_data::codec_xml::encoder_edition_xml(
                            &plan.plan.revision_sent,
                            &nos_data::codec_xml::EncodingOptions::default()
                        )
                        .unwrap_or_default()
                    )
                }
                DryRunPreviewFormat::Xml => format!(
                    "<config>{}</config>",
                    nos_data::codec_xml::encoder_edition_xml(
                        &plan.plan.revision_sent,
                        &nos_data::codec_xml::EncodingOptions::default()
                    )
                    .unwrap_or_default()
                ),
                DryRunPreviewFormat::Cli => {
                    let xml = nos_data::codec_xml::encoder_edition_xml(
                        &plan.plan.revision_sent,
                        &nos_data::codec_xml::EncodingOptions::default(),
                    )
                    .unwrap_or_default();
                    format!("+ {xml}")
                }
            };
            let masked = nos_north::sensitive::mask_values(raw, secrets);
            Box::pin(async move {
                Ok(Some(vec![DeviceDryRun {
                    name: "r1".into(),
                    data: masked,
                }]))
            })
        }

        fn validate(&self, _identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            Box::pin(async { Ok(()) })
        }

        fn cancel_candidate(&self, identity: &Identity) -> FutureCore<'_, ()> {
            let sid = identity.session;
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let running = st.running.clone();
            let ver = st.version;
            if let Some(s) = sid
                && let Some(p) = st.privates.get_mut(&s)
            {
                p.base_version = ver;
                p.base_tree = running.clone();
                p.working_tree = running;
            } else {
                st.shared_candidate = running;
            }
            Box::pin(async { Ok(()) })
        }

        fn set_lock(&self, identity: &Identity, datastore: Datastore) -> FutureCore<'_, ()> {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(holder) = &st.lock {
                let sid = holder.session;
                return Box::pin(async move {
                    Err(NorthError::Protocol {
                        error_type: ErrorType::Protocol,
                        label: ErrorLabel::LockDenied,
                        path: None,
                        message: format!("locked by session {sid}"),
                        app_tag: None,
                        info: vec![],
                    })
                });
            }
            st.lock = Some(NorthboundLock {
                datastore,
                session: identity.session.unwrap_or(0),
                user: identity.name.clone(),
            });
            Box::pin(async { Ok(()) })
        }

        fn release_lock(&self, identity: &Identity, _datastore: Datastore) -> FutureCore<'_, ()> {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.lock.as_ref().map(|l| Some(l.session)) == Some(identity.session) {
                st.lock = None;
                return Box::pin(async { Ok(()) });
            }
            Box::pin(async {
                Err(NorthError::Protocol {
                    error_type: ErrorType::Protocol,
                    label: ErrorLabel::LockDenied,
                    path: None,
                    message: "not locked".into(),
                    app_tag: None,
                    info: vec![],
                })
            })
        }

        fn holding_lock(&self, _datastore: Datastore) -> FutureCore<'_, Option<NorthboundLock>> {
            let lock = self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .lock
                .clone();
            Box::pin(async move { Ok(lock) })
        }

        fn session_terminated(&self, session: u32) -> FutureCore<'_, ()> {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.privates.remove(&session);
            if st.exclusive_sessions.remove(&session) {
                st.shared_candidate = st.running.clone();
            }
            if st.lock.as_ref().is_some_and(|l| l.session == session) {
                st.lock = None;
            }
            Box::pin(async { Ok(()) })
        }

        fn register_exclusive_cli(&self, identity: &Identity, active: bool) -> FutureCore<'_, ()> {
            if let Some(sid) = identity.session {
                let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if active {
                    st.exclusive_sessions.insert(sid);
                } else {
                    st.exclusive_sessions.remove(&sid);
                }
            }
            Box::pin(async { Ok(()) })
        }

        fn open_private_candidate(&self, identity: &Identity) -> FutureCore<'_, ()> {
            let Some(sid) = identity.session else {
                return Box::pin(async {
                    Err(NorthError::Usage {
                        message: "no session".into(),
                    })
                });
            };
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let running = st.running.clone();
            let ver = st.version;
            st.privates.insert(
                sid,
                PrivateEntry {
                    base_version: ver,
                    base_tree: running.clone(),
                    working_tree: running,
                },
            );
            Box::pin(async { Ok(()) })
        }

        fn close_private_candidate(&self, identity: &Identity) -> FutureCore<'_, ()> {
            if let Some(sid) = identity.session {
                self.state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .privates
                    .remove(&sid);
            }
            Box::pin(async { Ok(()) })
        }

        fn rebase_private_candidate(&self, identity: &Identity) -> FutureCore<'_, RebaseReport> {
            let sid = identity.session.unwrap_or(0);
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            let cur_ver = st.version;
            let running = st.running.clone();
            let Some(entry) = st.privates.get_mut(&sid) else {
                return Box::pin(async {
                    Err(NorthError::Usage {
                        message: "not private".into(),
                    })
                });
            };
            if entry.base_version == cur_ver {
                return Box::pin(async move {
                    Ok(RebaseReport {
                        new_base: Some(CommitNumber(cur_ver)),
                        rebased_targets: 0,
                        conflicts: vec![],
                    })
                });
            }
            let s_diff = diff(&entry.base_tree, &entry.working_tree).expect("s_diff");
            let c_diff = diff(&entry.base_tree, &running).expect("c_diff");
            let s_paths = expand_diff_paths(&s_diff);
            let c_paths = expand_diff_paths(&c_diff);
            let mut conflicts = Vec::new();
            for sp in &s_paths {
                let s_steps = sp.steps();
                for cp in &c_paths {
                    let c_steps = cp.steps();
                    let is_prefix = (s_steps.len() <= c_steps.len()
                        && s_steps.iter().zip(c_steps.iter()).all(|(a, b)| a == b))
                        || (c_steps.len() <= s_steps.len()
                            && c_steps.iter().zip(s_steps.iter()).all(|(a, b)| a == b));
                    if !is_prefix {
                        continue;
                    }
                    let ancestor = if s_steps.len() <= c_steps.len() {
                        sp
                    } else {
                        cp
                    };
                    if running.sub_tree(ancestor) == entry.working_tree.sub_tree(ancestor) {
                        continue;
                    }
                    let report = if s_steps.len() >= c_steps.len() {
                        sp
                    } else {
                        cp
                    };
                    let is_sec = report
                        .resolve(&self.schema)
                        .is_ok_and(|(_, n)| nos_north::sensitive::is_sensitive(&n));
                    let mask = |t: &DataTree| {
                        t.obtain(report).map(|v| {
                            if is_sec {
                                MASK.to_owned()
                            } else {
                                v.value()
                                    .map_or_else(|| "<node>".into(), |x| x.canonical_form())
                            }
                        })
                    };
                    conflicts.push(PrivateCandidateConflict {
                        scope: "server".into(),
                        path: report.to_string(),
                        base_value: mask(&entry.base_tree),
                        running_value: mask(&running),
                        candidate_value: mask(&entry.working_tree),
                    });
                }
            }
            if !conflicts.is_empty() {
                return Box::pin(async move {
                    Ok(RebaseReport {
                        new_base: Some(CommitNumber(cur_ver)),
                        rebased_targets: 0,
                        conflicts,
                    })
                });
            }
            let mut merged = running.clone();
            apply_edition(
                &mut merged,
                &s_diff.in_revision(Deletion::Remove),
                DefaultOperation::Merge,
            )
            .expect("merge");
            entry.base_version = cur_ver;
            entry.base_tree = running;
            entry.working_tree = merged;
            Box::pin(async move {
                Ok(RebaseReport {
                    new_base: Some(CommitNumber(cur_ver)),
                    rebased_targets: 1,
                    conflicts: vec![],
                })
            })
        }

        fn confirmation_state(&self) -> FutureCore<'_, Option<NorthConfirmationState>> {
            Box::pin(async { Ok(None) })
        }
        fn confirm(&self, _id: &Identity, _persist: Option<&str>) -> FutureCore<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn cancel_confirmation(
            &self,
            _id: &Identity,
            _persist: Option<&str>,
        ) -> FutureCore<'_, ()> {
            Box::pin(async { Ok(()) })
        }
        fn execute_operation(
            &self,
            _id: &Identity,
            _dev: Option<&DeviceId>,
            _op: OperationTree,
        ) -> FutureCore<'_, Option<OperationTree>> {
            Box::pin(async { Ok(None) })
        }
        fn authorize(
            &self,
            _id: &Identity,
            _action: nos_north::tls::AccessAction,
            _target: &NorthboundTarget,
        ) -> Result<(), NorthError> {
            Ok(())
        }
        fn history_log(&self, _id: &Identity, _limit: usize) -> FutureCore<'_, Vec<CommitSummary>> {
            let versions: Vec<u64> = self
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .history
                .keys()
                .rev()
                .copied()
                .collect();
            let out = versions
                .into_iter()
                .map(|v| CommitSummary {
                    number_value: CommitNumber(v),
                    timestamp: Timestamp(v * 1000),
                    author: "alice".into(),
                    message: "cli commit".into(),
                    devices: vec![],
                })
                .collect();
            Box::pin(async move { Ok(out) })
        }
        fn source_module(&self, _name: &str, _revision: Option<&str>) -> FutureCore<'_, String> {
            Box::pin(async { Ok(String::new()) })
        }
    }

    fn new_session(ctx: &Arc<ListenersContext>, user: &str, id: u32, lines: u16) -> SessionCli {
        let identity = Identity::new_value(
            user,
            Method::Password,
            IpAddr::from([127, 0, 0, 1]),
            Listener::Cli,
        )
        .with_session(id);
        let info = InfoSession {
            id,
            identity,
            opened_at: Timestamp(0),
            rpc_received: 0,
            rpc_in_error: 0,
        };
        let mut s = SessionCli::new_value(
            Arc::clone(ctx),
            info,
            TerminalParameters {
                type_terminal: "xterm".into(),
                columns: 80,
                lines,
            },
        );
        let _ = s.opening_bytes();
        s
    }

    async fn run_cmd(session: &mut SessionCli, cmd: &str) -> String {
        let out = session.receive_bytes(format!("{cmd}\r").as_bytes()).await;
        String::from_utf8_lossy(&out.bytes).into_owned()
    }

    #[tokio::test]
    async fn configure_exclusive_prompts_lock_contention_and_all_five_exit_paths() {
        let core = F1MockCore::new(true);
        let ctx = Arc::new(ListenersContext::new(
            core.clone(),
            Arc::new(NoAuth),
            ListenerLimits::default(),
        ));
        let mut alice = new_session(&ctx, "alice", 1, 24);
        let mut bob = new_session(&ctx, "bob", 2, 24);

        // 1. Exit via `exit` at root discards uncommitted exclusive edits and unlocks.
        run_cmd(&mut alice, "configure exclusive").await;
        assert_eq!(alice.prompt(), "nos(config-excl)# ");
        assert_eq!(alice.config_mode(), SessionConfigMode::Exclusive);

        let bob_denied = run_cmd(&mut bob, "configure exclusive").await;
        assert!(
            bob_denied.contains("locked by alice (session 1)"),
            "{bob_denied}"
        );

        run_cmd(&mut alice, "network top").await;
        assert_eq!(alice.prompt(), "nos(config-excl-top)# ");
        run_cmd(&mut alice, "hostname dirty-1").await;
        run_cmd(&mut alice, "exit").await; // steps out of `top` to root
        assert_eq!(alice.prompt(), "nos(config-excl)# ");
        run_cmd(&mut alice, "exit").await; // exits configuration mode -> discards & unlocks!
        assert_eq!(alice.prompt(), "nos# ");
        assert_eq!(alice.config_mode(), SessionConfigMode::Shared);

        // Bob can now enter exclusive mode, and Alice's dirty edit was discarded!
        run_cmd(&mut bob, "configure exclusive").await;
        assert_eq!(bob.prompt(), "nos(config-excl)# ");
        let shown = run_cmd(&mut bob, "show full-configuration").await;
        assert!(!shown.contains("dirty-1"), "{shown}");

        // 2. Exit via `end` discards and unlocks.
        run_cmd(&mut bob, "network top hostname dirty-2").await;
        run_cmd(&mut bob, "end").await;
        assert_eq!(bob.prompt(), "nos# ");

        // 3. Exit via `Ctrl-Z` (`0x1a`) discards and unlocks!
        run_cmd(&mut alice, "configure exclusive").await;
        run_cmd(&mut alice, "network top hostname dirty-3").await;
        let _ = alice.receive_bytes(&[0x1a]).await;
        assert_eq!(alice.prompt(), "nos# ");
        assert_eq!(alice.config_mode(), SessionConfigMode::Shared);

        // 4. Exit via `abort` discards and unlocks.
        run_cmd(&mut bob, "configure exclusive").await;
        run_cmd(&mut bob, "network top hostname dirty-4").await;
        run_cmd(&mut bob, "abort").await;
        assert_eq!(bob.prompt(), "nos# ");

        // 5. Exit via `commit and-quit` commits AND releases the exclusive lock!
        run_cmd(&mut alice, "configure exclusive").await;
        run_cmd(&mut alice, "network top hostname clean-commit").await;
        let committed = run_cmd(&mut alice, "commit and-quit").await;
        assert!(committed.contains("Commit finished."), "{committed}");
        assert_eq!(alice.prompt(), "nos# ");

        // Bob can immediately enter exclusive mode and sees `clean-commit`.
        run_cmd(&mut bob, "configure exclusive").await;
        assert_eq!(bob.prompt(), "nos(config-excl)# ");
        let verify = run_cmd(&mut bob, "do show running-config").await;
        assert!(verify.contains("clean-commit"), "{verify}");
        run_cmd(&mut bob, "exit").await;
    }

    #[tokio::test]
    async fn configure_private_isolation_rebase_conflict_masking_and_ctrl_z_cleanup() {
        let core = F1MockCore::new(true);
        let ctx = Arc::new(ListenersContext::new(
            core.clone(),
            Arc::new(NoAuth),
            ListenerLimits::default(),
        ));
        let mut alice = new_session(&ctx, "alice", 10, 24);
        let mut bob = new_session(&ctx, "bob", 11, 24);

        // Rebase outside `configure private` is rejected.
        run_cmd(&mut alice, "configure").await;
        let bad_rebase = run_cmd(&mut alice, "rebase").await;
        assert!(
            bad_rebase.contains("only available in configure private"),
            "{bad_rebase}"
        );
        run_cmd(&mut alice, "exit").await;

        // Both enter `configure private` concurrently.
        run_cmd(&mut alice, "configure private").await;
        run_cmd(&mut bob, "configure private").await;
        assert_eq!(alice.prompt(), "nos(config-priv)# ");
        assert_eq!(bob.prompt(), "nos(config-priv)# ");

        let up_to_date = run_cmd(&mut alice, "rebase").await;
        assert!(up_to_date.contains("already up to date"), "{up_to_date}");

        // Disjoint + conflicting secret edits.
        run_cmd(&mut alice, "network interface eth1 mtu 1400").await;
        run_cmd(&mut alice, "network top secret-key alice-secret-99").await;

        run_cmd(&mut bob, "network interface eth2 mtu 9000").await;
        run_cmd(&mut bob, "network top secret-key bob-secret-88").await;

        // Alice commits.
        let ca = run_cmd(&mut alice, "commit").await;
        assert!(ca.contains("Commit finished."), "{ca}");

        // Bob runs `rebase`: conflict detected with secrets masked!
        let conflict_out = run_cmd(&mut bob, "rebase").await;
        assert!(
            conflict_out.contains("Error: rebase conflict"),
            "{conflict_out}"
        );
        assert!(conflict_out.contains("secret-key"), "{conflict_out}");
        assert!(conflict_out.contains(MASK), "{conflict_out}");
        assert!(!conflict_out.contains("alice-secret-99"), "{conflict_out}");
        assert!(!conflict_out.contains("bob-secret-88"), "{conflict_out}");

        // Bob inspects diff with `show configuration | compare running`, reverts secret-key, rebases, commits!
        let cmp = run_cmd(&mut bob, "show configuration | compare running").await;
        assert!(cmp.contains("eth2") && cmp.contains("9000"), "{cmp}");

        run_cmd(&mut bob, "revert network top secret-key").await;
        let rebased = run_cmd(&mut bob, "rebase").await;
        assert!(rebased.contains("Rebased 1 target(s)"), "{rebased}");

        let cb = run_cmd(&mut bob, "commit and-quit").await;
        assert!(cb.contains("Commit finished."), "{cb}");
        assert_eq!(bob.prompt(), "nos# ");

        // Ctrl-Z in private mode drops the private session cleanly.
        run_cmd(&mut alice, "network interface eth9 mtu 1200").await;
        let _ = alice.receive_bytes(&[0x1a]).await;
        assert_eq!(alice.prompt(), "nos# ");
        assert_eq!(alice.config_mode(), SessionConfigMode::Shared);
    }

    #[tokio::test]
    async fn commit_dry_run_outformat_pipes_compare_rollback_and_terminal_length_resize() {
        for structured in [true, false] {
            let core = F1MockCore::new(structured);
            let ctx = Arc::new(ListenersContext::new(
                core,
                Arc::new(NoAuth),
                ListenerLimits::default(),
            ));
            let mut s = new_session(&ctx, "alice", 20, 5);

            // `terminal length 0` disables `--More--` and survives PTY resize to 5 lines!
            run_cmd(&mut s, "terminal length 0").await;
            s.resize(&TerminalParameters {
                type_terminal: "xterm".into(),
                columns: 80,
                lines: 5,
            });
            let cli_info = run_cmd(&mut s, "show cli").await;
            assert!(
                cli_info.contains("disabled (terminal length 0)"),
                "{cli_info}"
            );

            run_cmd(&mut s, "configure private").await;
            for idx in 1..=12 {
                run_cmd(&mut s, &format!("network interface eth{idx} mtu 1500")).await;
            }
            run_cmd(&mut s, "network top secret-key hidden-dryrun-pw").await;

            for (fmt_word, header) in [
                ("cli", "cli {"),
                ("native", "native {"),
                ("xml", "result-xml {"),
            ] {
                let preview =
                    run_cmd(&mut s, &format!("commit dry-run outformat {fmt_word}")).await;
                assert!(preview.contains(header), "{fmt_word}: {preview}");
                assert!(
                    !preview.contains("hidden-dryrun-pw"),
                    "secret leaked in {fmt_word}: {preview}"
                );
                assert!(
                    !preview.contains("--More--"),
                    "terminal length 0 must suppress --More-- after resize: {preview}"
                );
            }

            // Chained pipe on `commit dry-run outformat`.
            let matched = run_cmd(
                &mut s,
                "commit dry-run outformat xml | match \"eth(10|11)\" | count",
            )
            .await;
            assert!(!matched.contains("Error:"), "{matched}");

            run_cmd(&mut s, "commit").await;

            // Second commit modifying eth1 mtu -> 9000 so we can test `| compare rollback 1` and `| match`.
            run_cmd(&mut s, "network interface eth1 mtu 9000").await;
            run_cmd(&mut s, "commit and-quit").await;

            let regex_out = run_cmd(&mut s, "show running-config | match \"mtu 9000\"").await;
            assert!(regex_out.contains("mtu 9000"), "{regex_out}");
            assert!(!regex_out.contains("mtu 1500"), "{regex_out}");

            let rollback_diff = run_cmd(&mut s, "show running-config | compare rollback 1").await;
            assert!(rollback_diff.contains("-   mtu 1500"), "{rollback_diff}");
            assert!(rollback_diff.contains("+   mtu 9000"), "{rollback_diff}");

            // Setting `terminal length 4` re-enables pagination with `--More--`.
            run_cmd(&mut s, "terminal length 4").await;
            let paged = run_cmd(&mut s, "show running-config").await;
            assert!(paged.contains("--More--"), "{paged}");
        }
    }
}
