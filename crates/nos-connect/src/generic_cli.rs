//! Déclaration YAML d'un adaptateur CLI générique sans écrire de code Rust.
//!
//! Contrat WP1101 (§ 9) ; l'implémentation complète est livrée dans WP1124.
//!
//! Format déclaratif : règles de session (invites, pagination, délais), motifs de secrets,
//! règles d'analyse regex/table des sorties `show`, modèles de commandes pour chaque opération
//! (sans interpolation de secret en clair ni exécution arbitraire), commandes inverses et
//! normalisation d'empreinte texte.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::diff::Difference;
use nos_yang::contexte::ContexteYang;
use serde::{Deserialize, Serialize};

use crate::erreurs::ErreurConnexion;
use crate::plugin_cli::{CapacitesRetourArriere, ReglesSessionCli};

/// Mode de confirmation / retour arrière déclaré par un profil CLI YAML.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CliRollbackDeclaration {
    /// L'équipement dispose d'un commit/abort natif.
    CommitNatif,
    /// L'équipement accepte des commandes inverses par différence.
    CommandesInverses,
    /// Aucun retour arrière disponible.
    #[default]
    Aucun,
}

impl From<CliRollbackDeclaration> for CapacitesRetourArriere {
    fn from(value: CliRollbackDeclaration) -> Self {
        match value {
            CliRollbackDeclaration::CommitNatif => CapacitesRetourArriere::CommitNatif,
            CliRollbackDeclaration::CommandesInverses => CapacitesRetourArriere::CommandesInverses,
            CliRollbackDeclaration::Aucun => CapacitesRetourArriere::Aucun,
        }
    }
}

/// Règle d'extraction d'une commande `show` vers un nœud YANG cible.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliShowRule {
    /// Commande `show` à exécuter (sans retour à la ligne).
    pub command: String,
    /// Chemin YANG racine recevant les données extraites.
    pub yang_path: String,
    /// Expression régulière nommée utilisée pour extraire les champs (bornée).
    pub pattern: String,
    /// Correspondance champ regex -> feuille YANG relative.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
}

/// Modèle de rendu d'une opération sur un chemin YANG.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliCommandTemplate {
    /// Préfixe de chemin YANG concerné.
    pub yang_path: String,
    /// Lignes émises lors d'une création ou modification.
    #[serde(default)]
    pub set_lines: Vec<String>,
    /// Lignes émises lors d'une suppression.
    #[serde(default)]
    pub delete_lines: Vec<String>,
}

/// Déclaration complète chargée depuis un fichier YAML d'adaptateur CLI générique.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CliDeclaration {
    /// Nom unique de l'adaptateur CLI (`[a-z0-9_-]{1,64}`).
    pub name: String,
    /// Marqueur de fin d'invite principale (`#`, `>`).
    pub prompt: String,
    /// Invite de pagination éventuelle (`--More--`).
    #[serde(default)]
    pub pagination_prompt: Option<String>,
    /// Chaîne envoyée pour avancer d'une page (`" "` par défaut).
    #[serde(default)]
    pub pagination_response: Option<String>,
    /// Délai maximal par commande en millisecondes (borné par le cœur).
    #[serde(default)]
    pub command_timeout_ms: Option<u64>,
    /// Mode de retour arrière.
    #[serde(default)]
    pub rollback: CliRollbackDeclaration,
    /// Lignes d'entrée en mode configuration (`configure terminal`).
    #[serde(default)]
    pub enter_config: Vec<String>,
    /// Lignes de validation native (`commit`).
    #[serde(default)]
    pub commit_lines: Vec<String>,
    /// Lignes d'abandon natif (`abort` / `discard`).
    #[serde(default)]
    pub abort_lines: Vec<String>,
    /// Lignes de sortie du mode configuration (`end`).
    #[serde(default)]
    pub exit_config: Vec<String>,
    /// Mots-clés supplémentaires identifiant des secrets à masquer.
    #[serde(default)]
    pub secret_patterns: Vec<String>,
    /// Règles d'analyse de configuration/état.
    #[serde(default)]
    pub show_rules: Vec<CliShowRule>,
    /// Règles de génération de commandes.
    #[serde(default)]
    pub command_templates: Vec<CliCommandTemplate>,
    /// Sous-chaînes de lignes ignorées lors du calcul d'empreinte texte (horodatages, bannières).
    #[serde(default)]
    pub fingerprint_ignore_prefixes: Vec<String>,
}

impl CliDeclaration {
    /// Analyse et valide une déclaration CLI depuis du texte YAML.
    pub fn from_yaml(yaml: &str) -> Result<Self, ErreurConnexion> {
        let decl: Self =
            yaml_serde::from_str(yaml).map_err(|err| ErreurConnexion::ErreurPluginCli {
                plugin: "generic-cli".to_owned(),
                message: format!("YAML CLI invalide : {err}"),
            })?;
        if decl.name.trim().is_empty() {
            return Err(ErreurConnexion::ErreurPluginCli {
                plugin: "generic-cli".to_owned(),
                message: "nom de déclaration CLI vide".to_owned(),
            });
        }
        if decl.prompt.is_empty() {
            return Err(ErreurConnexion::ErreurPluginCli {
                plugin: decl.name,
                message: "invite CLI vide".to_owned(),
            });
        }
        Ok(decl)
    }

    /// Analyse la sortie texte d'une commande `show` en [`ArbreDonnees`] validé par `schema`.
    pub fn parse_show(
        &self,
        _path: &str,
        _text: &str,
        _schema: &Arc<ContexteYang>,
    ) -> Result<ArbreDonnees, ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.name.clone(),
            message: "parse_show non implémenté (livré par WP1124)".to_owned(),
        })
    }

    /// Génère les commandes de configuration correspondant à `diff` (ordre déterministe).
    pub fn render_commands(&self, _diff: &Difference) -> Result<Vec<String>, ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.name.clone(),
            message: "render_commands non implémenté (livré par WP1124)".to_owned(),
        })
    }

    /// Génère les commandes inverses pour défaire les lignes `sent_lines` réellement envoyées.
    pub fn render_inverse(
        &self,
        _diff: &Difference,
        _sent_lines: &[String],
    ) -> Result<Vec<String>, ErreurConnexion> {
        Err(ErreurConnexion::ErreurPluginCli {
            plugin: self.name.clone(),
            message: "render_inverse non implémenté (livré par WP1124)".to_owned(),
        })
    }

    /// Construit les [`ReglesSessionCli`] bornées pour cette déclaration.
    pub fn session_rules(&self) -> ReglesSessionCli {
        let mut regles = ReglesSessionCli::par_defaut(&self.prompt);
        regles.pagination = self.pagination_prompt.clone();
        if let Some(ref rep) = self.pagination_response {
            regles.reponse_pagination = rep.clone();
        }
        if let Some(ms) = self.command_timeout_ms {
            let requested = Duration::from_millis(ms);
            if requested < regles.delai_commande && !requested.is_zero() {
                regles.delai_commande = requested;
            }
        }
        regles
    }

    /// Retourne les motifs de secrets déclarés pour le masquage des journaux et erreurs.
    pub fn secret_patterns(&self) -> Vec<String> {
        self.secret_patterns.clone()
    }

    /// Normalise une sortie CLI en retirant les préfixes ignorés et calcule une empreinte hexadécimale.
    pub fn fingerprint_text(&self, text: &str) -> String {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || self
                    .fingerprint_ignore_prefixes
                    .iter()
                    .any(|p| trimmed.starts_with(p))
            {
                continue;
            }
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }
}
