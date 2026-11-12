//! Abonné `tracing` en texte lisible, réservé à la sortie d'erreur.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

/// Installe l'abonné global en utilisant `NOS_LOG` (défaut `info`).
///
/// Entrée : aucune (lit `NOS_LOG` dans l'environnement).
/// Sortie : `Ok(())` si l'abonné est installé.
/// Erreurs : valeur de `NOS_LOG` invalide ou abonné déjà installé.
///
/// ```no_run
/// use nos_server::observabilite::installer;
///
/// let _ = installer();
/// ```
pub fn installer() -> Result<()> {
    let niveau = std::env::var("NOS_LOG").unwrap_or_else(|_| "info".to_owned());
    installer_avec_niveau(&niveau)
}

fn installer_avec_niveau(niveau: &str) -> Result<()> {
    let filtre =
        niveau_filtre(niveau).with_context(|| format!("valeur NOS_LOG invalide « {niveau} »"))?;
    tracing_subscriber::fmt()
        .with_max_level(filtre)
        .with_ansi(std::io::stderr().is_terminal())
        .with_writer(std::io::stderr)
        .with_span_events(evenements_span(filtre))
        .try_init()
        .map_err(|e| anyhow::anyhow!("impossible d'installer l'abonné tracing : {e}"))?;
    Ok(())
}

/// Vérifie une valeur de filtre sans installer l'abonné global.
///
/// Entrée : `niveau`, la chaîne issue de `NOS_LOG`.
/// Sortie : `Ok(())` si le niveau est reconnu.
/// Erreurs : niveau inconnu (cite la valeur fautive).
///
/// ```
/// use nos_server::observabilite::valider_niveau;
///
/// assert!(valider_niveau("debug").is_ok());
/// assert!(valider_niveau("[").is_err());
/// ```
pub fn valider_niveau(niveau: &str) -> Result<()> {
    niveau_filtre(niveau).map(|_| ())
}

fn evenements_span(filtre: LevelFilter) -> FmtSpan {
    if filtre >= LevelFilter::DEBUG {
        FmtSpan::CLOSE
    } else {
        FmtSpan::NONE
    }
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
    use std::io::Write;
    use std::sync::{Arc, Mutex};

    #[derive(Clone, Default)]
    struct TamponPartage(Arc<Mutex<Vec<u8>>>);

    struct EcrivainTampon(Arc<Mutex<Vec<u8>>>);

    impl Write for EcrivainTampon {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TamponPartage {
        type Writer = EcrivainTampon;

        fn make_writer(&'a self) -> Self::Writer {
            EcrivainTampon(Arc::clone(&self.0))
        }
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn niveau_invalide_indique_la_valeur() {
        let erreur = valider_niveau("[").expect_err("filtre invalide attendu");
        assert!(erreur.to_string().contains("["));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn spans_transaction_et_etapes_visibles_en_debug() {
        let filtre = niveau_filtre("debug").expect("niveau debug valide");
        let tampon = TamponPartage::default();
        let abonne = tracing_subscriber::fmt()
            .with_max_level(filtre)
            .with_ansi(false)
            .with_writer(tampon.clone())
            .with_span_events(evenements_span(filtre))
            .finish();

        tracing::subscriber::with_default(abonne, || {
            let span_tx = tracing::info_span!(
                "transaction",
                transaction_id = "0000000000000001",
                equipement = "r1"
            );
            let _garde_tx = span_tx.enter();
            let span_etape = tracing::info_span!("controle_plan");
            let _garde_etape = span_etape.enter();
        });

        let texte = String::from_utf8(tampon.0.lock().unwrap().clone()).expect("sortie UTF-8");
        assert!(texte.contains("transaction"));
        assert!(texte.contains("transaction_id"));
        assert!(texte.contains("0000000000000001"));
        assert!(texte.contains("controle_plan"));
    }
}
