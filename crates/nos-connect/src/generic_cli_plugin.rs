//! Adapter implementing [`PluginCli`] on top of a YAML [`CliDeclaration`].
//!
//! WP1101 contract (section 9). The plugin keeps no session state: the session is always given by
//! the caller. Besides the [`PluginCli`] trait it offers the reading helpers the built-in CLI
//! adapter needs (state data, configuration fingerprint) and [`overlay`], which merges two trees.

use std::sync::Arc;
use std::time::Duration;

use nos_data::diff::Difference;
use nos_data::path::{DataPath, Predicate};
use nos_data::tree::DataTree;
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;
use serde::Deserialize;

use crate::errors::ConnectionError;
use crate::generic_cli::CliDeclaration;
use crate::plugin_cli::{
    COMMAND_TIMEOUT_CAP, CliPluginCapabilities, ModuleYang, PluginCli, SessionCli,
};

/// One `show` rule of a declaration: the node it fills and the command that shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShowCommand {
    /// Instance path of the node the rule fills (`/module:container/list`).
    pub path: String,
    /// Command sent to the device.
    pub command: String,
}

#[derive(Debug, Deserialize)]
struct RawShow {
    path: String,
    command: String,
}

#[derive(Debug, Default, Deserialize)]
struct RawShows {
    #[serde(default)]
    show: Vec<RawShow>,
}

/// CLI plugin built dynamically from a YAML declaration ([`CliDeclaration`]).
#[derive(Debug, Clone)]
pub struct GenericCliPlugin {
    declaration: CliDeclaration,
    modules: Vec<ModuleYang>,
    shows: Vec<ShowCommand>,
}

impl GenericCliPlugin {
    /// Builds a plugin ready to be registered in `CliPluginRegistry`.
    ///
    /// A plugin built this way knows no `show` rule (the declaration does not expose them): it
    /// computes commands but its reading helpers find nothing to read. Use
    /// [`GenericCliPlugin::from_yaml`] to read a device.
    pub fn from_declaration(declaration: CliDeclaration, modules: Vec<ModuleYang>) -> Self {
        Self {
            declaration,
            modules,
            shows: Vec::new(),
        }
    }

    /// Parses `yaml` as a declaration and keeps its `show` rules.
    ///
    /// # Errors
    ///
    /// `PluginCliError` when the declaration is refused.
    pub fn from_yaml(yaml: &str, modules: Vec<ModuleYang>) -> Result<Self, ConnectionError> {
        let declaration = CliDeclaration::from_yaml(yaml)?;
        let raw: RawShows = yaml_serde::from_str(yaml)
            .map_err(|_| plugin_error(&declaration.name, "the show section cannot be read"))?;
        let shows = raw
            .show
            .into_iter()
            .map(|rule| ShowCommand {
                path: rule.path,
                command: rule.command,
            })
            .collect();
        Ok(Self {
            declaration,
            modules,
            shows,
        })
    }

    /// Read access to the underlying YAML declaration.
    pub fn declaration(&self) -> &CliDeclaration {
        &self.declaration
    }

    /// The `show` rules of the declaration, in declaration order.
    pub fn show_commands(&self) -> &[ShowCommand] {
        &self.shows
    }

    /// Reads the `config false` data selected by `paths` (all of it when `paths` is empty).
    ///
    /// A rule is run when its node is under a requested path, or when a requested path is under
    /// its node. The result is not checked against the `config` scope.
    ///
    /// # Errors
    ///
    /// The session errors, `CliCommandRefused` when the device matches an error pattern, and the
    /// schema errors of the values read.
    pub fn read_state(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
        paths: &[DataPath],
    ) -> Result<DataTree, ConnectionError> {
        let mut selected = Vec::new();
        for rule in &self.shows {
            let node = DataPath::parse(&rule.path)
                .map_err(|_| plugin_error(&self.declaration.name, "invalid show path"))?;
            let wanted = if paths.is_empty() {
                !is_config(context, &node)
            } else {
                paths
                    .iter()
                    .any(|p| p.is_prefix_of(&node) || node.is_prefix_of(p))
            };
            if wanted {
                selected.push(rule);
            }
        }
        self.read_rules(session, context, &selected)
    }

    /// Fingerprint of the configuration: the `show` outputs of the configuration rules (each
    /// command once, in declaration order), normalized by
    /// [`CliDeclaration::fingerprint_text`] (volatile lines dropped).
    ///
    /// # Errors
    ///
    /// The session errors.
    pub fn config_fingerprint(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
    ) -> Result<String, ConnectionError> {
        let mut commands: Vec<&str> = Vec::new();
        for rule in self.config_rules(context)? {
            if !commands.contains(&rule.command.as_str()) {
                commands.push(&rule.command);
            }
        }
        let mut text = String::new();
        for command in commands {
            text.push_str(&session.send_line(command)?);
            text.push('\n');
        }
        Ok(self.declaration.fingerprint_text(&text))
    }

    fn config_rules(
        &self,
        context: &Arc<YangContext>,
    ) -> Result<Vec<&ShowCommand>, ConnectionError> {
        let mut out = Vec::new();
        for rule in &self.shows {
            let node = DataPath::parse(&rule.path)
                .map_err(|_| plugin_error(&self.declaration.name, "invalid show path"))?;
            if is_config(context, &node) {
                out.push(rule);
            }
        }
        Ok(out)
    }

    /// Runs each distinct command of `rules` once, parses its output with every rule that uses it
    /// and merges the trees.
    fn read_rules(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
        rules: &[&ShowCommand],
    ) -> Result<DataTree, ConnectionError> {
        let mut tree = DataTree::new(Arc::clone(context));
        let mut done: Vec<&str> = Vec::new();
        for rule in rules {
            if done.contains(&rule.command.as_str()) {
                continue;
            }
            done.push(&rule.command);
            let output = session.send_line(&rule.command)?;
            for same in rules.iter().filter(|r| r.command == rule.command) {
                let part = self.declaration.parse_show(&same.path, &output, context)?;
                overlay(&mut tree, &part)?;
            }
        }
        Ok(tree)
    }
}

fn plugin_error(plugin: &str, message: &str) -> ConnectionError {
    ConnectionError::PluginCliError {
        plugin: plugin.to_owned(),
        message: message.to_owned(),
    }
}

/// `true` when the node of `path` is configuration data (or is unknown to the schema, so that
/// the error shows up while reading the configuration).
fn is_config(context: &Arc<YangContext>, path: &DataPath) -> bool {
    let mut schema_path = String::new();
    let mut previous: Option<&str> = None;
    for step in path.steps() {
        schema_path.push('/');
        if let Some(module) = step.module.as_deref()
            && previous != Some(module)
        {
            schema_path.push_str(module);
            schema_path.push(':');
            previous = Some(module);
        }
        schema_path.push_str(&step.name);
    }
    context
        .node(&schema_path)
        .map(|node| node.is_config())
        .unwrap_or(true)
}

/// Writes every leaf, list entry and presence container of `source` into `target`; what
/// `target` already holds elsewhere is kept.
///
/// # Errors
///
/// `Data` when a value does not fit the schema of `target`.
pub fn overlay(target: &mut DataTree, source: &DataTree) -> Result<(), ConnectionError> {
    for (path, view) in source.browse() {
        match view.schema().kind() {
            NodeKind::Leaf | NodeKind::LeavesList => {
                if let Some(value) = view.value() {
                    target.define_leaf(&path, value.clone())?;
                }
            }
            NodeKind::List | NodeKind::Container { presence: true } => {
                target.create(&path)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// `true` when the last step of `path` is a list or leaf-list entry.
pub fn is_entry(path: &DataPath) -> bool {
    path.last_step()
        .is_some_and(|step| !matches!(step.predicate, Predicate::NoneValue))
}

impl PluginCli for GenericCliPlugin {
    fn name(&self) -> &str {
        &self.declaration.name
    }

    fn modules_yang(&self) -> &[ModuleYang] {
        &self.modules
    }

    fn read_config(
        &self,
        session: &mut dyn SessionCli,
        context: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError> {
        let rules = self.config_rules(context)?;
        self.read_rules(session, context, &rules)
    }

    fn compute_commands(&self, diff: &Difference) -> Result<Vec<String>, ConnectionError> {
        self.declaration.render_commands(diff)
    }

    /// Sends the commands in order and stops at the first error.
    fn apply(
        &self,
        session: &mut dyn SessionCli,
        commands: &[String],
    ) -> Result<(), ConnectionError> {
        for command in commands {
            session.send_line(command)?;
        }
        Ok(())
    }

    fn capabilities(&self) -> CliPluginCapabilities {
        let timeout = self
            .declaration
            .command_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(30))
            .min(COMMAND_TIMEOUT_CAP);
        CliPluginCapabilities {
            rollback: self.declaration.rollback.into(),
            prompt_pagination: self.declaration.pagination_prompt.clone(),
            command_timeout: timeout,
            enter_config: self.declaration.enter_config.clone(),
            validate: self.declaration.commit_lines.clone(),
            exit_config: self.declaration.exit_config.clone(),
            secret_patterns: self.declaration.secret_patterns.clone(),
        }
    }

    fn lines_abandoned_native(&self) -> Vec<String> {
        self.declaration.abort_lines.clone()
    }

    fn inverse_commands(
        &self,
        diff: &Difference,
        applied: &[String],
    ) -> Result<Vec<String>, ConnectionError> {
        self.declaration.render_inverse(diff, applied)
    }

    /// The validation lines are lines of the displayed plan (`capabilities().validate`), sent by
    /// the core after this call: nothing to send here.
    fn validate_native(&self, _session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        Ok(())
    }

    /// Sends the declared abort lines.
    fn abandon_native(&self, session: &mut dyn SessionCli) -> Result<(), ConnectionError> {
        if self.declaration.abort_lines.is_empty() {
            return Err(plugin_error(
                &self.declaration.name,
                "no native abort declared",
            ));
        }
        for line in &self.declaration.abort_lines {
            session.send_line(line)?;
        }
        Ok(())
    }
}
