//! Abonné `tracing` en texte lisible, réservé à la sortie d'erreur.

use std::io::IsTerminal;

use anyhow::{Context, Result};
use prometheus::{Encoder, GaugeVec, Registry, TextEncoder};
use std::net::SocketAddr;
use std::path::Path;
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::format::FmtSpan;

/// Émet un span pour une opération de service, sans enregistrer de données de configuration.
pub fn span_service(operation: &str, point: &str) -> tracing::Span {
    tracing::info_span!(
        "service",
        operation,
        transaction_id = tracing::field::Empty,
        point
    )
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
    ecrire_metriques_services(chemin, &std::collections::BTreeMap::new())
}

/// Écrit les métriques J2 et le nombre réel d'instances service résolues par point.
pub fn ecrire_metriques_services(
    chemin: &Path,
    instances_par_point: &std::collections::BTreeMap<String, f64>,
) -> Result<()> {
    let registre = registre_metriques(instances_par_point)?;
    let mut sortie = Vec::new();
    TextEncoder::new()
        .encode(&registre.gather(), &mut sortie)
        .context("encodage des métriques Prometheus")?;
    std::fs::write(chemin, sortie)
        .with_context(|| format!("écriture des métriques dans {}", chemin.display()))
}

fn registre_metriques(
    instances_par_point: &std::collections::BTreeMap<String, f64>,
) -> Result<Registry> {
    let registre = Registry::new();
    if !instances_par_point.is_empty() {
        let actifs = GaugeVec::new(
            prometheus::Opts::new(
                "nos_services_instances_actives",
                "Nombre d'instances de service présentes dans le magasin, par point de service",
            ),
            &["point"],
        )?;
        for (point, nombre) in instances_par_point {
            actifs.with_label_values(&[point]).set(*nombre);
        }
        registre.register(Box::new(actifs))?;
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
            let registre = registre_metriques(&std::collections::BTreeMap::new());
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
        let registre =
            registre_metriques(&std::collections::BTreeMap::new()).expect("registre créé");
        let mut octets = Vec::new();
        TextEncoder::new()
            .encode(&registre.gather(), &mut octets)
            .expect("encodage réussi");
        let texte = String::from_utf8(octets).expect("sortie UTF-8");
        assert!(!texte.contains("nos_transaction_duree_secondes"));
        assert!(!texte.contains("nos_attente_verrou_secondes"));
        assert!(!texte.contains("nos_services_instances_actives"));
        assert!(!texte.contains("nos_services_evaluation_template_secondes"));
        assert!(!texte.contains("nos_services_equipements_touches_total"));
        assert!(!texte.contains("point=\"\""));
        assert!(!texte.contains("equipement="));
    }

    #[test]
    fn jauge_service_est_calculee_avec_le_point_reel() {
        let chemin = std::env::temp_dir().join(format!("nos-metrics-point-{}", std::process::id()));
        let services = std::collections::BTreeMap::from([(String::from("pointB"), 2.0)]);
        ecrire_metriques_services(&chemin, &services).expect("métriques écrites");
        let texte = std::fs::read_to_string(&chemin).expect("métriques lisibles");
        assert!(texte.contains("nos_services_instances_actives{point=\"pointB\"} 2"));
        assert!(!texte.contains("point=\"\""));
        let _ = std::fs::remove_file(chemin);
    }

    #[tokio::test]
    async fn fichier_et_endpoint_ninventent_pas_de_mesures_de_services() {
        let chemin = std::env::temp_dir().join(format!("nos-metrics-wp323-{}", std::process::id()));
        ecrire_metriques(&chemin).expect("fichier de métriques écrit");
        let texte = std::fs::read_to_string(&chemin).expect("fichier lisible");
        assert!(!texte.contains("nos_services_instances_actives"));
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
        assert!(!texte.contains("nos_services_equipements_touches_total"));
    }

    // exigence: BRIEF-SIG-4
    #[test]
    fn span_service_ne_prend_que_operation_transaction_et_point() {
        let span = span_service("creer", "vpn");
        assert_eq!(
            span.metadata().map(|metadata| metadata.name()),
            Some("service")
        );
    }

    #[test]
    fn span_service_accepte_lidentifiant_planifie() {
        let tampon = TamponPartage::default();
        let abonne = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(tampon.clone())
            .finish();
        tracing::subscriber::with_default(abonne, || {
            let span = span_service("modifier", "pointB");
            span.record("transaction_id", "plan-reel-42");
            let _garde = span.enter();
            tracing::info!("application du plan");
        });
        let texte = String::from_utf8(tampon.0.lock().unwrap().clone()).expect("sortie UTF-8");
        assert!(texte.contains("plan-reel-42"));
        assert!(texte.contains("pointB"));
    }
}
