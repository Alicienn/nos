//! Adapter implementing [`PluginCli`] on top of a YAML [`CliDeclaration`].
//!
//! WP1101 contract (section 9); the full implementation is delivered in WP1126.

use std::sync::Arc;
use std::time::Duration;

use nos_data::diff::Difference;
use nos_data::tree::DataTree;
use nos_yang::context::YangContext;

use crate::errors::ConnectionError;
use crate::generic_cli::CliDeclaration;
use crate::plugin_cli::{
    COMMAND_TIMEOUT_CAP, CliPluginCapabilities, ModuleYang, PluginCli, SessionCli,
};

/// CLI plugin built dynamically from a YAML declaration ([`CliDeclaration`]).
#[derive(Debug, Clone)]
pub struct GenericCliPlugin {
    declaration: CliDeclaration,
    modules: Vec<ModuleYang>,
}

impl GenericCliPlugin {
    /// Builds a plugin ready to be registered in `CliPluginRegistry`.
    pub fn from_declaration(declaration: CliDeclaration, modules: Vec<ModuleYang>) -> Self {
        Self {
            declaration,
            modules,
        }
    }

    /// Read access to the underlying YAML declaration.
    pub fn declaration(&self) -> &CliDeclaration {
        &self.declaration
    }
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
        _session: &mut dyn SessionCli,
        _context: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.declaration.name.clone(),
            message: "GenericCliPlugin::read_config not implemented (delivered by WP1126)"
                .to_owned(),
        })
    }

    fn compute_commands(&self, diff: &Difference) -> Result<Vec<String>, ConnectionError> {
        self.declaration.render_commands(diff)
    }

    fn apply(
        &self,
        _session: &mut dyn SessionCli,
        _commands: &[String],
    ) -> Result<(), ConnectionError> {
        Err(ConnectionError::PluginCliError {
            plugin: self.declaration.name.clone(),
            message: "GenericCliPlugin::apply not implemented (delivered by WP1126)".to_owned(),
        })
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
}
