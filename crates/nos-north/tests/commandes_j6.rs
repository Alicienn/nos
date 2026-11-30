//! Locked acceptance tests (WP620T): J6 commands of `nos-north` (`packages list_entries`,
//! `packages reload [--force]`, `python state [--components]`).
//!
//! Written against the accepted WP601 CONTRACT (proposal `WP601-contrat-j6-compat.md`, § 4; types and
//! signatures of `src/commands.rs` and `src/errors.rs`). The commands go through `execute_packages`
//! and `parse_arguments_packages` (arguments, outputs as parameters), with no process. The fake engine
//! (`TestEngine`) implements `PackagesEngine` (so `UsersEngine`, `ServicesEngine` and `Engine`)
//! with summaries written in the test and no dependency on the package crate.
//!
//! Deviations and choices relative to the WP620T spec (the compiled contract prevails):
//! - the J6 grammar has its own enumeration `PackageCommand` and its own function
//!   `parse_arguments_packages` (it receives the arguments WITHOUT the global options, the first
//!   is `packages` or `python`); `parse_arguments` of J1 does not know these commands;
//! - `error : <reason>`: the `NorthError::Packages` envelope is displayed `packages : <reason>`; the
//!   tests only require the prefix `error : ` and the presence of the reason;
//! - the VM token and the socket address are in no summary (the contract has no field
//!   for them): the fake engine keeps them in its private states and the test checks that they never leave
//!   ; text sanitizing (control characters, 200 characters) is tested separately.

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};

    use nos_data::tree::DataTree;
    use nos_devices::drifts::DriftReport;
    use nos_devices::inventory::Device;
    use nos_devices::sync::SyncReport;
    use nos_north::commands::{
        Command, ComponentSummary, Engine, ExitCode, PackageCommand, PackageReloadResult,
        PackageSummary, PackagesEngine, PackagesReport, ServiceList, ServiceProject, ServiceReport,
        ServiceRequest, ServicesEngine, UsersEngine, VmComponentSummary, VmSummary,
        execute_packages, help_packages, help_users, is_packages_command, parse_arguments,
        parse_arguments_packages,
    };
    use nos_north::errors::NorthError;
    use nos_services::preview::{FormatModifications, PreviewFormat};
    use nos_services::redeployment::ServiceSyncState;
    use nos_store::engine::{CommitNumber, DeviceId};
    use nos_store::history_log::{CommitSummary, DetailCommit};
    use nos_txn::application::ApplicationReport;
    use nos_txn::plan::{ModificationTarget, Plan, PlanFingerprint};
    use nos_txn::tracked::UnfinishedTransaction;
    use nos_yang::context::YangContext;
    use proptest::prelude::{ProptestConfig, Strategy, prop_assert, prop_assert_eq, proptest};

    // ------------------------------------------------------------------ aides

    fn a(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| (*s).to_owned()).collect()
    }

    fn usage(message: &str) -> NorthError {
        NorthError::Usage {
            message: message.to_owned(),
        }
    }

    fn not_expected() -> NorthError {
        usage("call not expected by these tests")
    }

    fn packages_err(reason: &str) -> NorthError {
        NorthError::Packages {
            reason: reason.to_owned(),
        }
    }

    fn component(
        name: &str,
        kind: &str,
        class_name: Option<&str>,
        status: &str,
    ) -> ComponentSummary {
        ComponentSummary {
            name: name.to_owned(),
            kind: kind.to_owned(),
            class_name: class_name.map(str::to_owned),
            status: status.to_owned(),
        }
    }

    fn package(name: &str, version: &str, active: bool) -> PackageSummary {
        PackageSummary {
            name: name.to_owned(),
            version: version.to_owned(),
            active,
            error: None,
            warnings: Vec::new(),
            components: Vec::new(),
        }
    }

    fn vm(name: &str, status: &str, relaunches: u32, packages: &[&str]) -> VmSummary {
        VmSummary {
            name: name.to_owned(),
            status: status.to_owned(),
            relaunches,
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            last_error: None,
            components: Vec::new(),
        }
    }

    fn comp_vm(package: &str, class_name: &str, status: &str) -> VmComponentSummary {
        VmComponentSummary {
            package: package.to_owned(),
            class_name: class_name.to_owned(),
            status: status.to_owned(),
        }
    }

    fn outcome(name: &str, ok: bool, error: Option<&str>) -> PackageReloadResult {
        PackageReloadResult {
            name: name.to_owned(),
            ok,
            error: error.map(str::to_owned),
        }
    }

    fn report(
        results: Vec<PackageReloadResult>,
        added_items: u32,
        removed_entries: u32,
        modifies: u32,
        warnings: &[&str],
    ) -> PackagesReport {
        PackagesReport {
            results,
            added_items,
            removed_entries,
            modifies,
            warnings: warnings.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    // ------------------------------------------------------------------ the fake engine

    /// What `reload_packages` does according to `force`: a report (with the set of packages that
    /// becomes visible afterwards, `None`: unchanged) or a refusal reason.
    type Reload = Box<
        dyn Fn(bool) -> Result<(PackagesReport, Option<Vec<PackageSummary>>), String> + Send + Sync,
    >;

    struct TestEngine {
        packages: Mutex<Vec<PackageSummary>>,
        vms: Vec<VmSummary>,
        reload_request: Reload,
        calls_reload: Mutex<Vec<bool>>,
        /// If true, `reload_packages` and `vms_state` answer "server not started".
        not_started: bool,
        failure_list: Option<String>,
        failure_vms: Option<String>,
        /// Private states of the fake engine, which must never leave.
        token: String,
        socket: String,
    }

    impl TestEngine {
        fn new() -> TestEngine {
            TestEngine {
                packages: Mutex::new(Vec::new()),
                vms: Vec::new(),
                reload_request: Box::new(|_| Ok((PackagesReport::default(), None))),
                calls_reload: Mutex::new(Vec::new()),
                not_started: false,
                failure_list: None,
                failure_vms: None,
                token: "SECRET-JETON-7f3a91c2".to_owned(),
                socket: "/run/SECRET-socket-5d2e/pont.sock".to_owned(),
            }
        }

        fn with_packages(packages: Vec<PackageSummary>) -> TestEngine {
            let m = TestEngine::new();
            *m.packages.lock().unwrap() = packages;
            m
        }

        fn with_vms(vms: Vec<VmSummary>) -> TestEngine {
            let mut m = TestEngine::new();
            m.vms = vms;
            m
        }

        fn with_reload(
            f: impl Fn(bool) -> Result<(PackagesReport, Option<Vec<PackageSummary>>), String>
            + Send
            + Sync
            + 'static,
        ) -> TestEngine {
            let mut m = TestEngine::new();
            m.reload_request = Box::new(f);
            m
        }

        fn calls(&self) -> Vec<bool> {
            self.calls_reload.lock().unwrap().clone()
        }

        fn secrets(&self) -> Vec<String> {
            vec![self.token.clone(), self.socket.clone()]
        }
    }

    impl Engine for TestEngine {
        fn author_by_default(&self) -> String {
            "operateur-test".to_owned()
        }

        async fn list_devices(&self) -> Result<Vec<Device>, NorthError> {
            Ok(Vec::new())
        }

        async fn add_device(
            &self,
            _device: Device,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Err(not_expected())
        }

        async fn remove_device(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<CommitNumber, NorthError> {
            Err(not_expected())
        }

        async fn load_models(
            &self,
            _id: &DeviceId,
            _author: &str,
        ) -> Result<Arc<YangContext>, NorthError> {
            Err(not_expected())
        }

        async fn models(&self, _id: &DeviceId) -> Result<Arc<YangContext>, NorthError> {
            Err(not_expected())
        }

        async fn sync_from(&self, _id: &DeviceId, _author: &str) -> Result<SyncReport, NorthError> {
            Err(not_expected())
        }

        async fn close_transactions(
            &self,
            _id: &DeviceId,
            _author: &str,
            _reason: &str,
        ) -> Result<Vec<CommitNumber>, NorthError> {
            Err(not_expected())
        }

        async fn transactions_to_resolve(
            &self,
            _id: &DeviceId,
        ) -> Result<Vec<UnfinishedTransaction>, NorthError> {
            Ok(Vec::new())
        }

        async fn verify_drifts(&self, _id: &DeviceId) -> Result<DriftReport, NorthError> {
            Err(not_expected())
        }

        async fn read_config(
            &self,
            _id: &DeviceId,
            _version: Option<CommitNumber>,
        ) -> Result<Option<DataTree>, NorthError> {
            Err(not_expected())
        }

        async fn compute_plan(
            &self,
            _id: &DeviceId,
            _target: ModificationTarget,
        ) -> Result<Plan, NorthError> {
            Err(not_expected())
        }

        async fn apply_plan(
            &self,
            _plan: &Plan,
            _fingerprint: Option<PlanFingerprint>,
            _message: &str,
            _author: &str,
        ) -> Result<ApplicationReport, NorthError> {
            Err(not_expected())
        }

        async fn log(&self, _device: Option<&DeviceId>) -> Result<Vec<CommitSummary>, NorthError> {
            Ok(Vec::new())
        }

        async fn detail_commit(
            &self,
            _number: CommitNumber,
        ) -> Result<Option<DetailCommit>, NorthError> {
            Ok(None)
        }
    }

    impl ServicesEngine for TestEngine {
        async fn list_services(&self) -> Result<ServiceList, NorthError> {
            Ok(ServiceList::default())
        }

        async fn compute_service(
            &self,
            _request: &ServiceRequest,
            _format: PreviewFormat,
            _meta_data: bool,
        ) -> Result<ServiceProject, NorthError> {
            Err(not_expected())
        }

        async fn apply_service(
            &self,
            _request: &ServiceRequest,
            _fingerprint: Option<PlanFingerprint>,
            _message: &str,
            _author: &str,
        ) -> Result<ServiceReport, NorthError> {
            Err(not_expected())
        }

        async fn verify_service_sync(
            &self,
            _point: &str,
            _key: &str,
        ) -> Result<ServiceSyncState, NorthError> {
            Err(not_expected())
        }

        async fn modifications_service(
            &self,
            _point: &str,
            _key: &str,
            _inverse: bool,
            _format: FormatModifications,
        ) -> Result<String, NorthError> {
            Err(not_expected())
        }
    }

    impl UsersEngine for TestEngine {
        async fn list_users(&self) -> Result<Vec<String>, NorthError> {
            Ok(Vec::new())
        }

        async fn add_user(&self, _name: &str, _password: &str) -> Result<(), NorthError> {
            Err(not_expected())
        }

        async fn delete_user(&self, _name: &str) -> Result<(), NorthError> {
            Err(not_expected())
        }

        async fn change_user_password(
            &self,
            _name: &str,
            _password: &str,
        ) -> Result<(), NorthError> {
            Err(not_expected())
        }

        async fn add_user_key(&self, _name: &str, _openssh_key: &str) -> Result<(), NorthError> {
            Err(not_expected())
        }

        async fn delete_user_key(&self, _name: &str, _fingerprint: &str) -> Result<(), NorthError> {
            Err(not_expected())
        }

        async fn list_user_keys(&self, _name: &str) -> Result<Vec<String>, NorthError> {
            Err(not_expected())
        }
    }

    impl PackagesEngine for TestEngine {
        async fn list_packages(&self) -> Result<Vec<PackageSummary>, NorthError> {
            if let Some(reason) = &self.failure_list {
                return Err(packages_err(reason));
            }
            Ok(self.packages.lock().unwrap().clone())
        }

        async fn reload_packages(&self, force: bool) -> Result<PackagesReport, NorthError> {
            self.calls_reload.lock().unwrap().push(force);
            if self.not_started {
                return Err(packages_err("server not started"));
            }
            match (self.reload_request)(force) {
                Ok((report, after)) => {
                    if let Some(new) = after {
                        *self.packages.lock().unwrap() = new;
                    }
                    Ok(report)
                }
                Err(reason) => Err(packages_err(&reason)),
            }
        }

        async fn vms_state(&self) -> Result<Vec<VmSummary>, NorthError> {
            if self.not_started {
                return Err(packages_err("server not started"));
            }
            if let Some(reason) = &self.failure_vms {
                return Err(packages_err(reason));
            }
            Ok(self.vms.clone())
        }
    }

    /// Runs a J6 command; returns (code, standard output, error output) as text.
    async fn launch(args: &[&str], engine: &TestEngine) -> (ExitCode, String, String) {
        let mut entry = Cursor::new(Vec::<u8>::new());
        let mut output: Vec<u8> = Vec::new();
        let mut errors: Vec<u8> = Vec::new();
        let code = execute_packages(&a(args), engine, &mut entry, &mut output, &mut errors).await;
        (
            code,
            String::from_utf8_lossy(&output).into_owned(),
            String::from_utf8_lossy(&errors).into_owned(),
        )
    }

    /// Message and code of a usage error, `None` if the parsing succeeded or if the error is another one.
    fn usage_of(args: &[&str]) -> Option<(String, ExitCode)> {
        match parse_arguments_packages(&a(args)) {
            Err(e @ NorthError::Usage { .. }) => {
                let code = e.exit_code();
                match e {
                    NorthError::Usage { message } => Some((message, code)),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    // ------------------------------------------------------------------ parsing (pure function)

    #[test]
    fn parse_packages_list() {
        // exigence: BRIEF-TEST-1
        let c = parse_arguments_packages(&a(&["packages", "list"])).unwrap();
        assert_eq!(c, PackageCommand::ListPackages);
        assert!(is_packages_command(&a(&["packages", "list"])));
        assert!(is_packages_command(&a(&[
            "--decision-timeout",
            "60",
            "packages",
            "list"
        ])));
        assert!(!is_packages_command(&a(&["devices"])));
    }

    #[test]
    fn parse_packages_reload_with_and_without_force() {
        // exigence: NSO-PKG-CHARGEMENT-06
        let without = parse_arguments_packages(&a(&["packages", "reload"])).unwrap();
        assert_eq!(without, PackageCommand::ReloadPackages { force: false });
        let with = parse_arguments_packages(&a(&["packages", "reload", "--force"])).unwrap();
        assert_eq!(with, PackageCommand::ReloadPackages { force: true });
    }

    #[test]
    fn parse_python_state_with_and_without_components() {
        // exigence: NSO-PYAPI-VM-08
        let without = parse_arguments_packages(&a(&["python", "state"])).unwrap();
        assert_eq!(without, PackageCommand::PythonState { components: false });
        let with = parse_arguments_packages(&a(&["python", "state", "--components"])).unwrap();
        assert_eq!(with, PackageCommand::PythonState { components: true });
        assert!(is_packages_command(&a(&["python", "state"])));
    }

    #[test]
    fn parse_unknown_or_repeated_option_is_usage() {
        // exigence: BRIEF-TEST-1
        let case: [(&[&str], &str); 5] = [
            (&["packages", "list", "--x"], "--x"),
            (&["packages", "reload", "--force", "--force"], "--force"),
            (
                &["python", "state", "--components", "--components"],
                "--components",
            ),
            (&["python", "state", "--force"], "--force"),
            (&["packages", "reload", "--components"], "--components"),
        ];
        for (args, option) in case {
            let (message, code) = usage_of(args).unwrap_or((String::new(), ExitCode::Success));
            assert!(message.contains(option), "{args:?} : message « {message} »");
            assert_eq!(code, ExitCode::Usage, "{args:?}");
        }
        // The value that follows an unknown option is never repeated.
        let value = "SECRET-valeur-9c41";
        let (message, code) = usage_of(&["packages", "reload", "--jeton", value])
            .unwrap_or((String::new(), ExitCode::Success));
        assert!(message.contains("--jeton"), "message : {message}");
        assert!(!message.contains(value), "value echoed back : {message}");
        assert_eq!(code.value(), 2);
    }

    #[test]
    fn parse_too_many_arguments_and_missing_subcommand() {
        // exigence: BRIEF-TEST-1
        let case: [(&[&str], &str); 6] = [
            (&["packages"], "packages"),
            (&["packages", "bidule"], "packages"),
            (&["python"], "python"),
            (&["python", "bidule"], "python"),
            (&["packages", "list", "x"], "packages"),
            (&["python", "state", "x"], "python"),
        ];
        for (args, command) in case {
            let (message, code) =
                usage_of(args).unwrap_or_else(|| panic!("{args:?} must give Usage"));
            assert!(
                message.contains(command),
                "{args:?} : message « {message} »"
            );
            assert_eq!(code, ExitCode::Usage, "{args:?}");
        }
    }

    #[tokio::test]
    async fn help_lists_commands_j6() {
        // exigence: BRIEF-PROD-7
        let engine = TestEngine::new();
        let (code, output, errors) = launch(&["help"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(errors, "");
        assert_eq!(output, help_packages());
        // The J6 help is that of J4 (so J1 to J3), followed by the three grammar lines.
        let after = output
            .strip_prefix(&help_users())
            .unwrap_or_else(|| panic!("the J4 help must come first : {output}"));
        for line in [
            "nos-server [globals] packages list",
            "nos-server [globals] packages reload [--force]",
            "nos-server [globals] python state [--components]",
        ] {
            assert!(
                after.lines().any(|l| l.trim() == line),
                "missing line : {line}"
            );
        }
        for option in ["--help", "-h"] {
            let (code, other, _) = launch(&[option], &engine).await;
            assert_eq!(code, ExitCode::Success, "{option}");
            assert_eq!(other, output, "{option}");
        }
    }

    // ------------------------------------------------------------------ packages list

    #[tokio::test]
    async fn list_exact_output_with_components() {
        // exigence: NSO-DEVICE-NEDID-02
        // exigence: NSO-PKG-COMPOSANT-01
        let mut p = package("reseau-exemple", "1.0", true);
        p.components = vec![
            component(
                "main",
                "application-python",
                Some("reseau.main.Main"),
                "actif",
            ),
            component(
                "ned-pe",
                "ned-netconf",
                Some("urn:exemple:ned:ned-reseau"),
                "ned-sans-profil",
            ),
        ];
        let engine = TestEngine::with_packages(vec![p]);
        let (code, output, errors) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "reseau-exemple  1.0  actif\n\
             \x20 composant main  application-python  reseau.main.Main  actif\n\
             \x20 composant ned-pe  ned-netconf  urn:exemple:ned:ned-reseau  ned-sans-profil\n"
        );
        assert_eq!(errors, "");
    }

    #[tokio::test]
    async fn list_component_without_class_writes_dash() {
        // exigence: NSO-PKG-COMPOSANT-01
        let mut p = package("reseau-exemple", "1.0", true);
        p.components = vec![component("maj", "upgrade", None, "actif")];
        let engine = TestEngine::with_packages(vec![p]);
        let (code, output, _) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "reseau-exemple  1.0  actif\n  composant maj  upgrade  -  actif\n"
        );
    }

    #[tokio::test]
    async fn list_package_in_error_and_warning() {
        // exigence: NSO-PKG-META-08
        let mut bad = package("zulu-bad", "1.0", false);
        bad.error = Some("package zulu-bad requires outils, which is absent".to_owned());
        let mut warned = package("alpha-ok", "2.0", true);
        warned.warnings = vec!["callpoint-model multiprocessing reduced to threading".to_owned()];
        let simple = package("milieu", "1.0", true);
        // Provided out of order: the command sorts by name.
        let engine = TestEngine::with_packages(vec![bad, warned, simple]);
        let (code, output, errors) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "alpha-ok  2.0  actif\n\
             \x20 avertissement : callpoint-model multiprocessing reduced to threading\n\
             milieu  1.0  actif\n\
             zulu-bad  1.0  erreur\n\
             \x20 error: package zulu-bad requires outils, which is absent\n"
        );
        assert_eq!(errors, "");
    }

    #[tokio::test]
    async fn list_no_package_empty_output() {
        // exigence: NSO-DEVICE-NEDID-02
        let engine = TestEngine::new();
        let (code, output, errors) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, "");
        assert_eq!(errors, "");
    }

    // ------------------------------------------------------------------ packages reload

    #[tokio::test]
    async fn reload_add_appears_in_report() {
        // exigence: NSO-PKG-CHARGEMENT-03
        let engine = TestEngine::with_reload(|_| {
            Ok((
                report(vec![outcome("nouveau", true, None)], 1, 0, 0, &[]),
                Some(vec![package("nouveau", "1.0", true)]),
            ))
        });
        let (code, output, errors) = launch(&["packages", "reload"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "nouveau : true\nreload: 1 added, 0 removed, 0 modified\n"
        );
        assert_eq!(errors, "");
        assert_eq!(engine.calls(), vec![false]);
        // The added package is visible afterwards.
        let (_, list, _) = launch(&["packages", "list"], &engine).await;
        assert_eq!(list, "nouveau  1.0  actif\n");
    }

    #[tokio::test]
    async fn reload_one_line_per_package_true_false() {
        // exigence: NSO-PKG-CHARGEMENT-04
        let engine = TestEngine::with_reload(|_| {
            Ok((
                // Out of order: the command sorts by name.
                report(
                    vec![
                        outcome("zeta", true, None),
                        outcome("milieu", false, Some("missing dependency : outils")),
                        outcome("alpha", true, None),
                    ],
                    0,
                    0,
                    0,
                    &[],
                ),
                None,
            ))
        });
        let (code, output, _) = launch(&["packages", "reload"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert_eq!(
            output,
            "alpha : true\n\
             milieu : false\n\
             \x20 error: missing dependency : outils\n\
             zeta : true\n\
             reload: 0 added, 0 removed, 0 modified\n"
        );
    }

    #[tokio::test]
    async fn reload_error_signaled_package_code() {
        // exigence: NSO-PKG-CHARGEMENT-03
        let engine = TestEngine::with_reload(|_| {
            Ok((
                report(
                    vec![outcome("casse", false, Some("invalid metadata"))],
                    0,
                    0,
                    0,
                    &[],
                ),
                None,
            ))
        });
        let (code, output, errors) = launch(&["packages", "reload"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert_eq!(code.value(), 11);
        assert_ne!(code, ExitCode::Success);
        assert!(output.contains("casse : false"), "sortie : {output}");
        for secret in engine.secrets() {
            assert!(!output.contains(&secret) && !errors.contains(&secret));
        }
        // Everything is `true`: code 0.
        let good = TestEngine::with_reload(|_| {
            Ok((report(vec![outcome("ok", true, None)], 0, 0, 0, &[]), None))
        });
        let (code, _, _) = launch(&["packages", "reload"], &good).await;
        assert_eq!(code, ExitCode::Success);
    }

    #[tokio::test]
    async fn reload_removal_denied_with_instances_and_force() {
        // exigence: NSO-PKG-CHARGEMENT-06
        let engine = TestEngine::with_reload(|force| {
            if force {
                Ok((
                    report(
                        Vec::new(),
                        0,
                        1,
                        0,
                        &["forced removal of package vieux : instances a, b kept"],
                    ),
                    Some(Vec::new()),
                ))
            } else {
                Err("removal refused : package vieux has service instances : a, b".to_owned())
            }
        });
        // Without `--force`: refusal, nothing on standard output.
        let (code, output, errors) = launch(&["packages", "reload"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert_eq!(output, "");
        assert!(errors.starts_with("error: "), "erreurs : {errors}");
        assert!(errors.contains("vieux"), "erreurs : {errors}");
        assert!(
            errors.contains("a, b"),
            "instances must be listed : {errors}"
        );
        // With `--force`: the engine receives `true`, the report carries the warning.
        let (code, output, errors) = launch(&["packages", "reload", "--force"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, "reload: 0 added, 1 removed, 0 modified\n");
        assert_eq!(
            errors,
            "avertissement : forced removal of package vieux : instances a, b kept\n"
        );
        assert_eq!(engine.calls(), vec![false, true]);
    }

    #[tokio::test]
    async fn reload_modified_schema_refused() {
        // exigence: NSO-PKG-CHARGEMENT-05
        let engine = TestEngine::with_reload(|_| {
            Err("schema update refused : module modele-exemple changed".to_owned())
        });
        let (code, output, errors) = launch(&["packages", "reload"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert!(errors.starts_with("error: "), "erreurs : {errors}");
        assert!(errors.contains("modele-exemple"), "erreurs : {errors}");
        // Nothing is displayed as successful.
        assert_eq!(output, "");
        assert!(!errors.contains("true"));
    }

    #[tokio::test]
    async fn reload_old_set_remains_after_failure() {
        // exigence: NSO-PKG-CHARGEMENT-03
        let engine = TestEngine::with_packages(vec![
            package("alpha", "1.0", true),
            package("bravo", "2.0", true),
        ]);
        let engine = TestEngine {
            reload_request: Box::new(|_| Err("loading failed : unreadable disk".to_owned())),
            ..engine
        };
        let (_, prior, _) = launch(&["packages", "list"], &engine).await;
        assert_eq!(prior, "alpha  1.0  actif\nbravo  2.0  actif\n");
        let (code, output, errors) = launch(&["packages", "reload"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert_eq!(output, "");
        assert!(errors.contains("unreadable disk"), "erreurs : {errors}");
        let (code, after, _) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(after, prior);
    }

    // ------------------------------------------------------------------ python state

    #[tokio::test]
    async fn python_state_one_line_per_vm() {
        // exigence: NSO-PYAPI-VM-08
        // Out of order: the command sorts by name.
        let engine = TestEngine::with_vms(vec![
            vm("vm-b", "arretee", 2, &["p3"]),
            vm("vm-a", "prete", 0, &["p1", "p2"]),
        ]);
        let (code, output, errors) = launch(&["python", "state"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "vm-a  prete  relances 0  paquets p1,p2\nvm-b  arretee  relances 2  paquets p3\n"
        );
        assert_eq!(errors, "");
    }

    #[tokio::test]
    async fn python_state_vm_failed_and_last_error() {
        // exigence: NSO-PYAPI-VM-08
        let mut v = vm("vm2", "en-echec", 5, &["plantage"]);
        v.last_error = Some("VmMorte (code 3)".to_owned());
        let engine = TestEngine::with_vms(vec![v]);
        let (code, output, _) = launch(&["python", "state"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            output,
            "vm2  en-echec  relances 5  paquets plantage\n  derniere error: VmMorte (code 3)\n"
        );
    }

    #[tokio::test]
    async fn python_state_components() {
        // exigence: NSO-PYAPI-VM-08
        let mut v = vm("vm1", "prete", 0, &["outils", "reseau-exemple"]);
        v.components = vec![
            comp_vm("reseau-exemple", "reseau.main.Main", "actif"),
            comp_vm("outils", "outils.main.Aide", "erreur"),
        ];
        let engine = TestEngine::with_vms(vec![v]);
        // Without the option: no component line.
        let (code, without, _) = launch(&["python", "state"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            without,
            "vm1  prete  relances 0  paquets outils,reseau-exemple\n"
        );
        assert!(!without.contains("composant"));
        // With the option: one line per component, in the engine's order.
        let (code, with, _) = launch(&["python", "state", "--components"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(
            with,
            "vm1  prete  relances 0  paquets outils,reseau-exemple\n\
             \x20 composant reseau-exemple/reseau.main.Main  actif\n\
             \x20 composant outils/outils.main.Aide  erreur\n"
        );
        // Error and components together: the error first (contract example).
        let mut v2 = vm("vm2", "en-echec", 5, &["plantage"]);
        v2.last_error = Some("VmMorte (code 3)".to_owned());
        v2.components = vec![comp_vm("plantage", "plantage.main.Main", "erreur")];
        let moteur2 = TestEngine::with_vms(vec![v2]);
        let (_, output, _) = launch(&["python", "state", "--components"], &moteur2).await;
        assert_eq!(
            output,
            "vm2  en-echec  relances 5  paquets plantage\n\
             \x20 derniere error: VmMorte (code 3)\n\
             \x20 composant plantage/plantage.main.Main  erreur\n"
        );
    }

    #[tokio::test]
    async fn python_state_never_shows_token_nor_socket() {
        // exigence: BRIEF-SEC-5
        let mut v = vm("vm1", "en-echec", 3, &["p"]);
        v.last_error = Some("VmMorte (code 3)".to_owned());
        v.components = vec![comp_vm("p", "p.main.Main", "erreur")];
        let engine = TestEngine::with_vms(vec![v]);
        for args in [
            &["python", "state"][..],
            &["python", "state", "--components"][..],
        ] {
            let (code, output, errors) = launch(args, &engine).await;
            assert_eq!(code, ExitCode::Success, "{args:?}");
            assert!(output.contains("vm1  en-echec  relances 3"), "{output}");
            for secret in engine.secrets() {
                assert!(!output.contains(&secret), "{args:?} : {output}");
                assert!(!errors.contains(&secret), "{args:?} : {errors}");
            }
            assert!(!output.contains("SECRET") && !errors.contains("SECRET"));
        }
    }

    #[tokio::test]
    async fn python_state_no_vm() {
        // exigence: NSO-PYAPI-VM-08
        let engine = TestEngine::new();
        for args in [
            &["python", "state"][..],
            &["python", "state", "--components"][..],
        ] {
            let (code, output, errors) = launch(args, &engine).await;
            assert_eq!(code, ExitCode::Success, "{args:?}");
            assert_eq!(output, "", "{args:?}");
            assert_eq!(errors, "", "{args:?}");
        }
    }

    // ------------------------------------------------------------------ errors, stability, secrets

    #[tokio::test]
    async fn server_not_started_gives_package_code() {
        // exigence: BRIEF-TEST-1
        let mut engine = TestEngine::with_packages(vec![package("alpha", "1.0", true)]);
        engine.not_started = true;
        for args in [&["packages", "reload"][..], &["python", "state"][..]] {
            let (code, output, errors) = launch(args, &engine).await;
            assert_eq!(code, ExitCode::Packages, "{args:?}");
            assert_eq!(output, "", "{args:?}");
            assert!(errors.starts_with("error: "), "{args:?} : {errors}");
            assert!(errors.contains("server not started"), "{args:?} : {errors}");
        }
        // `packages list_entries` still works.
        let (code, output, errors) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert_eq!(output, "alpha  1.0  actif\n");
        assert_eq!(errors, "");
    }

    #[tokio::test]
    async fn engine_errors_converted_to_northbound_packages() {
        // exigence: BRIEF-TEST-1
        // The error type: code 11, text with the reason, nothing else.
        let e = packages_err("invalid metadata : missing element");
        assert_eq!(e.exit_code(), ExitCode::Packages);
        assert_eq!(e.exit_code().value(), 11);
        let text = format!("{e}");
        assert!(text.contains("invalid metadata : missing element"));
        assert!(!text.contains("SECRET"));
        assert!(
            matches!(&e, NorthError::Packages { reason } if reason.starts_with("invalid metadata"))
        );

        // A load error at listing and a bridge error at VM state.
        let mut engine = TestEngine::new();
        engine.failure_list = Some("loading failed : unreadable folder".to_owned());
        engine.failure_vms = Some("pont : VM vm1 does not respond".to_owned());
        let (code, output, errors) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert_eq!(output, "");
        assert!(errors.starts_with("error: "), "erreurs : {errors}");
        assert!(errors.contains("unreadable folder"), "erreurs : {errors}");
        let (code, output, errors) = launch(&["python", "state"], &engine).await;
        assert_eq!(code, ExitCode::Packages);
        assert_eq!(output, "");
        assert!(errors.starts_with("error: "), "erreurs : {errors}");
        assert!(errors.contains("does not respond"), "erreurs : {errors}");
        for secret in engine.secrets() {
            assert!(!errors.contains(&secret));
        }
    }

    #[tokio::test]
    async fn output_stable_two_executions_identical() {
        // exigence: BRIEF-TEST-1
        let mut p = package("alpha", "1.0", true);
        p.components = vec![component(
            "main",
            "application-python",
            Some("a.Main"),
            "actif",
        )];
        p.warnings = vec!["a warning".to_owned()];
        let mut engine = TestEngine::with_packages(vec![package("zeta", "3.0", true), p]);
        engine.vms = vec![
            vm("vm-b", "prete", 1, &["zeta"]),
            vm("vm-a", "prete", 0, &["alpha"]),
        ];
        engine.reload_request = Box::new(|_| {
            Ok((
                report(
                    vec![outcome("zeta", true, None), outcome("alpha", true, None)],
                    0,
                    0,
                    1,
                    &["a warning"],
                ),
                None,
            ))
        });
        for args in [
            &["packages", "list"][..],
            &["packages", "reload"][..],
            &["python", "state", "--components"][..],
        ] {
            let first_one = launch(args, &engine).await;
            let second = launch(args, &engine).await;
            assert_eq!(first_one.1.as_bytes(), second.1.as_bytes(), "{args:?}");
            assert_eq!(first_one.2.as_bytes(), second.2.as_bytes(), "{args:?}");
            assert_eq!(first_one.0, second.0, "{args:?}");
            assert!(!first_one.1.is_empty(), "{args:?}");
        }
    }

    #[tokio::test]
    async fn no_secret_in_outputs() {
        // exigence: BRIEF-SEC-5
        let mut v = vm("vm1", "en-echec", 4, &["p"]);
        v.last_error = Some("VmMorte (code 3)".to_owned());
        v.components = vec![comp_vm("p", "p.main.Main", "erreur")];
        let mut engine = TestEngine::with_packages(vec![package("p", "1.0", true)]);
        engine.vms = vec![v];
        engine.reload_request = Box::new(|force| {
            if force {
                Ok((
                    report(
                        vec![outcome("p", false, Some("loading failure"))],
                        0,
                        0,
                        0,
                        &["forced removal"],
                    ),
                    None,
                ))
            } else {
                Err("removal refused : instances a, b".to_owned())
            }
        });
        let secret_option = "SECRET-option-b81d";
        let attempts: [&[&str]; 8] = [
            &["packages", "list"],
            &["packages", "reload"],
            &["packages", "reload", "--force"],
            &["python", "state"],
            &["python", "state", "--components"],
            // Invalid arguments: the value that follows an unknown option is never repeated.
            &["packages", "reload", "--jeton", secret_option],
            &["python", "state", "--socket", secret_option],
            &["packages", "list", secret_option],
        ];
        let mut secrets = engine.secrets();
        secrets.push(secret_option.to_owned());
        for args in attempts {
            let (_, output, errors) = launch(args, &engine).await;
            for secret in &secrets {
                assert!(!output.contains(secret), "{args:?} : output {output}");
                assert!(!errors.contains(secret), "{args:?} : errors {errors}");
            }
            assert!(
                !output.contains("SECRET") && !errors.contains("SECRET"),
                "{args:?}"
            );
        }
        // And the commands did do something (the test is not empty).
        let (code, output, _) = launch(&["python", "state"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert!(output.starts_with("vm1  en-echec"));
    }

    #[tokio::test]
    async fn sanitized_package_text_at_display() {
        // exigence: BRIEF-SEC-5
        // A package cannot forge a fake line nor send a control sequence.
        let mut p = package("piege", "1.0", true);
        p.warnings = vec!["ligne\n  composant faux  x  y  z\u{1b}[31m rouge".to_owned()];
        p.components = vec![component(
            "main",
            "application-python",
            Some("a\rb.Main"),
            "actif",
        )];
        let engine = TestEngine::with_packages(vec![p]);
        let (code, output, _) = launch(&["packages", "list"], &engine).await;
        assert_eq!(code, ExitCode::Success);
        assert!(!output.contains('\u{1b}'), "escape : {output:?}");
        assert!(!output.contains('\r'), "carriage return : {output:?}");
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 3, "a line stays a line : {output:?}");
        assert!(lines[1].starts_with("  composant main  application-python  "));
        assert!(lines[2].starts_with("  avertissement : "));
        assert!(
            !lines.iter().any(|l| l.starts_with("  composant faux")),
            "fake line : {output:?}"
        );
    }

    #[tokio::test]
    async fn text_too_long_truncated_at_display() {
        // exigence: BRIEF-SEC-5
        let long = "x".repeat(500);
        let mut bad = package("long", "1.0", false);
        bad.error = Some(long.clone());
        let engine = TestEngine::with_reload({
            let long = long.clone();
            move |_| {
                Ok((
                    report(vec![outcome("long", false, Some(&long))], 0, 0, 0, &[]),
                    None,
                ))
            }
        });
        engine.packages.lock().unwrap().push(bad);
        let (_, list, _) = launch(&["packages", "list"], &engine).await;
        let (_, reload_request, _) = launch(&["packages", "reload"], &engine).await;
        for (name, output) in [("list", list), ("reload", reload_request)] {
            let line = output
                .lines()
                .find(|l| l.starts_with("  error: "))
                .unwrap_or_else(|| panic!("{name} : no error line: {output:?}"));
            let text = line.trim_start_matches("  error: ");
            let n = text.chars().count();
            assert!(n <= 201, "{name} : {n} characters");
            assert!(n >= 190, "{name} : cut too much, {n} characters");
            assert!(text.ends_with('…'), "{name} : no … at end : {text}");
        }
    }

    #[tokio::test]
    async fn commands_j1_always_parsed() {
        // exigence: BRIEF-PROD-7
        assert_eq!(parse_arguments(&a(&["devices"])).unwrap(), Command::Devices);
        assert_eq!(
            parse_arguments(&a(&["device", "r1", "sync-from"])).unwrap(),
            Command::SyncFrom {
                id: DeviceId::new("r1").unwrap()
            }
        );
        assert_eq!(
            parse_arguments(&a(&["history", "--limit", "3"])).unwrap(),
            Command::History {
                device: None,
                limit: Some(3),
                markers: false
            }
        );
        // The J1 to J4 commands go through `execute_packages` down to the J1 engine.
        let engine = TestEngine::new();
        for args in [&["devices"][..], &["user", "list"][..]] {
            let (code, _, errors) = launch(args, &engine).await;
            assert_eq!(code, ExitCode::Success, "{args:?} : {errors}");
            assert_eq!(errors, "", "{args:?}");
        }
        // A J6 command is not a J1 command.
        assert!(parse_arguments(&a(&["packages", "list"])).is_err());
        assert!(!is_packages_command(&a(&["devices"])));
        assert!(is_packages_command(&a(&["help"])));
    }

    proptest! {
        #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

        // exigence: BRIEF-TEST-7
        #[test]
        fn prop_analyse_arguments_sans_panique(
            args in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::sample::select(vec![
                        "packages", "python", "list", "reload", "state", "--force", "--components",
                        "devices", "device", "history", "help", "--limit", "--", "-", "",
                    ])
                    .prop_map(str::to_owned),
                    "\\PC{0,10}",
                ],
                0..7,
            )
        ) {
            match parse_arguments_packages(&args) {
                Ok(command) => {
                    // A valid J6 command starts with `packages` or `python`, and is never
                    // taken for a J1 command.
                    let first = args.first().map(String::as_str);
                    prop_assert!(matches!(first, Some("packages" | "python")));
                    prop_assert!(parse_arguments(&args).is_err());
                    match command {
                        PackageCommand::ListPackages => prop_assert_eq!(args.len(), 2),
                        PackageCommand::ReloadPackages { force } => {
                            prop_assert_eq!(args.len(), 2 + usize::from(force));
                        }
                        PackageCommand::PythonState { components } => {
                            prop_assert_eq!(args.len(), 2 + usize::from(components));
                        }
                    }
                }
                Err(e) => prop_assert_eq!(e.exit_code(), ExitCode::Usage),
            }
        }
    }
}
