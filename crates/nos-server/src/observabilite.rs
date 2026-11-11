//! Abonné `tracing` en texte lisible, réservé à la sortie d'erreur.

use anyhow::{Context, Result};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

/// Installe l'abonné global en utilisant `NOS_LOG` (défaut `info`).
pub fn installer() -> Result<()> {
    let niveau = std::env::var("NOS_LOG").unwrap_or_else(|_| "info".to_owned());
    installer_avec_niveau(&niveau)
}

fn installer_avec_niveau(niveau: &str) -> Result<()> {
    let filtre =
        niveau_filtre(niveau).with_context(|| format!("valeur NOS_LOG invalide « {niveau} »"))?;
    tracing_subscriber::fmt()
        .with_max_level(filtre)
        .with_writer(std::io::stderr)
        .with_span_events(FmtSpan::NONE)
        .try_init()
        .map_err(|e| anyhow::anyhow!("impossible d'installer l'abonné tracing : {e}"))?;
    Ok(())
}

/// Vérifie une valeur de filtre sans installer l'abonné global.
pub fn valider_niveau(niveau: &str) -> Result<()> {
    niveau_filtre(niveau).map(|_| ())
}

fn niveau_filtre(niveau: &str) -> Result<LevelFilter> {
    match niveau {
        "trace" => Ok(LevelFilter::TRACE),
        "debug" => Ok(LevelFilter::DEBUG),
        "info" => Ok(LevelFilter::INFO),
        "warn" => Ok(LevelFilter::WARN),
        "error" => Ok(LevelFilter::ERROR),
        "off" => Ok(LevelFilter::OFF),
        _ => anyhow::bail!(
            "valeur NOS_LOG invalide « {niveau} » : niveaux acceptés : trace, debug, info, warn, error, off"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn niveau_invalide_indique_la_valeur() {
        let erreur = valider_niveau("[").expect_err("filtre invalide attendu");
        assert!(erreur.to_string().contains("["));
    }
}
