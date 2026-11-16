//! Adaptateur implémentant [`PluginCli`] au-dessus d'une [`CliDeclaration`] YAML.
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1126.

use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::ContexteYang;

use crate::erreurs::ErreurConnexion;
use crate::generic_cli::CliDeclaration;
use crate::plugin_cli::{
    CapacitesPluginCli, DELAI_COMMANDE_PLAFOND, ModuleYang, PluginCli, SessionCli,
};

/// Plugin CLI construit dynamiquement depuis une déclaration YAML ([`CliDeclaration`]).
#[derive(Debug, Clone)]
pub struct GenericCliPlugin {
    declaration: CliDeclaration,
    modules: Vec<ModuleYang>,
}

impl GenericCliPlugin {
    /// Construit un plugin prêt à être enregistré dans `RegistrePluginsCli`.
    pub fn depuis_declaration(declaration: CliDeclaration, modules: Vec<ModuleYang>) -> Self {
        Self {
            declaration,
            modules,
        }
    }

    /// Accès en lecture à la déclaration YAML sous-jacente.
    pub fn declaration(&self) -> &CliDeclaration {
        &self.declaration
    }
}

impl PluginCli for GenericCliPlugin {
    fn nom(&self) -> &str {
        &self.declaration.name
    }

    fn modules_yang(&self) -> &[ModuleYang] {
        &self.modules
    }

    fn lire_config(
        &self,
        _session: &mut dyn SessionCli,
        _contexte: &Arc<ContexteYang>,
    ) -> Result<ArbreDonnees, ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.declaration.name.clone(),
            message: "GenericCliPlugin::lire_config non implémenté (livré par WP1126)".to_owned(),
        })
    }

    fn calculer_commandes(&self, diff: &Difference) -> Result<Vec<String>, ErreurConnexion> {
        self.declaration.render_commands(diff)
    }

    fn appliquer(
        &self,
        _session: &mut dyn SessionCli,
        _commandes: &[String],
    ) -> Result<(), ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.declaration.name.clone(),
            message: "GenericCliPlugin::appliquer non implémenté (livré par WP1126)".to_owned(),
        })
    }

    fn capacites(&self) -> CapacitesPluginCli {
        let delai = self
            .declaration
            .command_timeout_ms
            .map(Duration::from_millis)
            .unwrap_or(Duration::from_secs(30))
            .min(DELAI_COMMANDE_PLAFOND);
        CapacitesPluginCli {
            retour_arriere: self.declaration.rollback.into(),
            invite_pagination: self.declaration.pagination_prompt.clone(),
            delai_commande: delai,
            entrer_config: self.declaration.enter_config.clone(),
            valider: self.declaration.commit_lines.clone(),
            sortir_config: self.declaration.exit_config.clone(),
            motifs_secrets: self.declaration.secret_patterns.clone(),
        }
    }

    fn lignes_abandon_natif(&self) -> Vec<String> {
        self.declaration.abort_lines.clone()
    }

    fn commandes_inverses(
        &self,
        diff: &Difference,
        appliquees: &[String],
    ) -> Result<Vec<String>, ErreurConnexion> {
        self.declaration.render_inverse(diff, appliquees)
    }
}
