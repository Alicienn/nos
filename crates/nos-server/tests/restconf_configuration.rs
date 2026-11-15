//! Tests d'intégration du chargement de la configuration RESTCONF de nos-server.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use nos_server::config::charger_j4;

fn fichier_configuration(nom: &str, contenu: &str) -> std::io::Result<PathBuf> {
    let dossier =
        std::env::temp_dir().join(format!("nos-wp431-restconf-{nom}-{}", std::process::id()));
    std::fs::create_dir_all(&dossier)?;
    let chemin = dossier.join("serveur.yaml");
    std::fs::write(&chemin, contenu)?;
    Ok(chemin)
}

// référence de spec WP431 non enregistrée (pas une citation active): exigence: NSO-NB-RCRESSOURCE-01
#[test]
fn configuration_j4_ne_cree_restconf_que_si_sa_section_est_presente() -> Result<()> {
    let avec_restconf = fichier_configuration(
        "section-presente",
        "version: 1\nportes:\n  restconf:\n    adresse: 127.0.0.1\n    certificat: serveur.pem\n    cle: serveur.cle\n",
    )?;
    let sans_restconf = fichier_configuration("section-absente", "version: 1\nportes: {}\n")?;

    let configuration_active = charger_j4(&avec_restconf)?;
    let configuration_inactive = charger_j4(&sans_restconf)?;

    assert!(
        configuration_active.restconf.is_some(),
        "la section portes.restconf doit créer la porte RESTCONF"
    );
    assert!(
        configuration_inactive.restconf.is_none(),
        "sans section portes.restconf, aucune porte RESTCONF ne doit être créée"
    );
    Ok(())
}

// référence de spec WP431 non enregistrée (pas une citation active): exigence: NSO-NB-RCRESSOURCE-02
#[test]
fn configuration_j4_utilise_le_transport_propre_a_restconf() -> Result<()> {
    let chemin = fichier_configuration(
        "transport-propre",
        "version: 1\nportes:\n  restconf:\n    adresse: 127.0.0.2\n    port: 18443\n    certificat: serveur.pem\n    cle: serveur.cle\n",
    )?;

    let configuration = charger_j4(&chemin)?;
    let restconf = configuration
        .restconf
        .ok_or_else(|| anyhow::anyhow!("section RESTCONF absente"))?;
    let transport_attendu: SocketAddr = "127.0.0.2:18443".parse()?;

    assert_eq!(
        restconf.adresse, transport_attendu,
        "l'adresse d'écoute RESTCONF vient de sa propre section"
    );
    assert_eq!(
        restconf.port, 18443,
        "le port RESTCONF vient de sa propre section"
    );
    Ok(())
}
