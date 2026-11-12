//! Abonné `tracing` en texte lisible, réservé à la sortie d'erreur.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use prometheus::{
    Encoder, Gauge, GaugeVec, Histogram, HistogramOpts, HistogramVec, IntCounterVec, Opts,
    Registry, TextEncoder,
};
use std::net::SocketAddr;
use std::path::Path;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

/// Émet un span pour une opération de service, sans enregistrer de données de configuration.
pub fn span_service(operation: &str, transaction_id: &str, point: &str) -> tracing::Span {
    tracing::info_span!("service", operation, transaction_id, point)
}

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

/// Écrit un instantané Prometheus textfile sans étiquette contenant un secret ou un équipement.
pub fn ecrire_metriques(chemin: &Path) -> Result<()> {
    let registre = registre_metriques()?;
    let mut sortie = Vec::new();
    TextEncoder::new()
        .encode(&registre.gather(), &mut sortie)
        .context("encodage des métriques Prometheus")?;
    std::fs::write(chemin, sortie)
        .with_context(|| format!("écriture des métriques dans {}", chemin.display()))
}

fn registre_metriques() -> Result<Registry> {
    let registre = Registry::new();
    let compteur = IntCounterVec::new(
        Opts::new(
            "nos_transactions_total",
            "Non instrumentée : le moteur n'incrémente pas ce compteur; la valeur exportée ne décrit pas les transactions exécutées",
        ),
        &["resultat"],
    )?;
    compteur.with_label_values(&["succes"]);
    registre.register(Box::new(compteur))?;
    let services_actives = GaugeVec::new(
        Opts::new(
            "nos_services_instances_actives",
            "Non instrumentée en J3 : reste à 0 et ne représente pas le nombre réel d'instances actives",
        ),
        &["point"],
    )?;
    services_actives.with_label_values(&[""]);
    registre.register(Box::new(services_actives))?;
    let evaluation = HistogramVec::new(
        HistogramOpts::new(
            "nos_services_evaluation_template_secondes",
            "Non instrumentée en J3 : aucun temps d'évaluation n'est observé",
        ),
        &["point"],
    )?;
    evaluation.with_label_values(&[""]);
    registre.register(Box::new(evaluation))?;
    let services_touches = IntCounterVec::new(
        Opts::new(
            "nos_services_equipements_touches_total",
            "Non instrumentée en J3 : reste à 0 et ne représente pas le nombre réel d'équipements touchés",
        ),
        &["point"],
    )?;
    services_touches.with_label_values(&[""]);
    registre.register(Box::new(services_touches))?;
    for (nom, aide) in [
        (
            "nos_transaction_duree_secondes",
            "Non instrumentée : aucune durée de transaction n'est observée",
        ),
        (
            "nos_etape_duree_secondes",
            "Non instrumentée : aucune durée d'étape de transaction n'est observée",
        ),
        (
            "nos_attente_verrou_secondes",
            "Non instrumentée : aucune attente de verrou n'est observée",
        ),
    ] {
        registre.register(Box::new(Histogram::with_opts(HistogramOpts::new(
            nom, aide,
        ))?))?;
    }
    for (nom, aide) in [
        (
            "nos_commits_confirmes_en_attente",
            "Non instrumentée : le nombre de commits confirmés en attente n'est pas suivi",
        ),
        (
            "nos_equipements_a_resoudre",
            "Non instrumentée : le nombre d'équipements à résoudre n'est pas suivi",
        ),
    ] {
        let jauge = Gauge::with_opts(Opts::new(nom, aide))?;
        registre.register(Box::new(jauge))?;
    }
    Ok(registre)
}

/// Démarre un endpoint Prometheus HTTP sur l'adresse déjà validée comme locale.
pub async fn servir_metriques(adresse: SocketAddr) -> Result<tokio::task::JoinHandle<()>> {
    let listener = tokio::net::TcpListener::bind(adresse)
        .await
        .with_context(|| format!("écoute des métriques sur {adresse}"))?;
    Ok(tokio::spawn(async move {
        loop {
            let Ok((mut flux, _)) = listener.accept().await else {
                continue;
            };
            let registre = registre_metriques();
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut requete = [0_u8; 1024];
                let _ = flux.read(&mut requete).await;
                let corps = registre
                    .ok()
                    .and_then(|r| {
                        let mut b = Vec::new();
                        TextEncoder::new()
                            .encode(&r.gather(), &mut b)
                            .ok()
                            .map(|_| b)
                    })
                    .unwrap_or_default();
                let entete = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    corps.len()
                );
                let _ = flux.write_all(entete.as_bytes()).await;
                let _ = flux.write_all(&corps).await;
            });
        }
    }))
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

    #[test]
    fn niveaux_valides_et_echec_ecriture_sont_couverts() {
        for niveau in ["trace", "debug", "info", "warn", "error", "off"] {
            assert!(valider_niveau(niveau).is_ok());
        }
        assert_eq!(evenements_span(LevelFilter::DEBUG), FmtSpan::CLOSE);
        assert_eq!(evenements_span(LevelFilter::INFO), FmtSpan::NONE);
        let chemin =
            std::env::temp_dir().join(format!("nos-wp323-missing-{}/metrics", std::process::id()));
        assert!(ecrire_metriques(&chemin).is_err());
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

    // exigence: BRIEF-SIG-4
    #[test]
    fn exposition_prometheus_declare_les_mesures_j2_sans_equipement() {
        let registre = registre_metriques().expect("registre créé");
        let mut octets = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut octets)
            .expect("encodage réussi");
        let texte = String::from_utf8(octets).expect("sortie UTF-8");
        assert!(texte.contains("# TYPE nos_transactions_total counter"));
        assert!(texte.contains("nos_transaction_duree_secondes"));
        assert!(texte.contains("nos_attente_verrou_secondes"));
        assert!(texte.contains("nos_services_instances_actives"));
        assert!(texte.contains("nos_services_evaluation_template_secondes"));
        assert!(texte.contains("nos_services_equipements_touches_total"));
        assert!(texte.contains("point=\"\""));
        assert!(!texte.contains("equipement="));
    }

    #[tokio::test]
    async fn fichier_et_endpoint_exportent_les_mesures_de_services() {
        let chemin = std::env::temp_dir().join(format!("nos-metrics-wp323-{}", std::process::id()));
        ecrire_metriques(&chemin).expect("fichier de métriques écrit");
        let texte = std::fs::read_to_string(&chemin).expect("fichier lisible");
        assert!(texte.contains("nos_services_instances_actives"));
        let _ = std::fs::remove_file(&chemin);

        let socket = std::net::TcpListener::bind("127.0.0.1:0").expect("port local disponible");
        let adresse = socket.local_addr().expect("adresse lue");
        drop(socket);
        let serveur = servir_metriques(adresse).await.expect("endpoint démarré");
        let resultat = tokio::time::timeout(std::time::Duration::from_secs(2), async {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut flux = tokio::net::TcpStream::connect(adresse).await?;
            flux.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await?;
            let mut reponse = Vec::new();
            flux.read_to_end(&mut reponse).await?;
            std::io::Result::Ok(reponse)
        })
        .await
        .expect("requête réseau bornée")
        .expect("réponse reçue");
        serveur.abort();
        let texte = String::from_utf8(resultat).expect("réponse UTF-8");
        assert!(texte.contains("200 OK"));
        assert!(texte.contains("nos_services_equipements_touches_total"));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn span_service_ne_prend_que_operation_transaction_et_point() {
        let span = span_service("creer", "tx-1", "vpn");
        assert_eq!(
            span.metadata().map(|metadata| metadata.name()),
            Some("service")
        );
    }
}
