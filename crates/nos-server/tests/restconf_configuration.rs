//! Integration tests for loading the RESTCONF configuration of nos-server.

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Result;
use nos_server::config::load_j4;

fn configuration_file(name: &str, content: &str) -> std::io::Result<PathBuf> {
    let folder =
        std::env::temp_dir().join(format!("nos-wp431-restconf-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&folder)?;
    let path = folder.join("serveur.yaml");
    std::fs::write(&path, content)?;
    Ok(path)
}

// exigence: NSO-NB-RCRESSOURCE-01
#[test]
fn configuration_j4_creates_restconf_only_if_section_present() -> Result<()> {
    let with_restconf = configuration_file(
        "section-presente",
        "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.1\n    certificate: serveur.pem\n    key: serveur.cle\n",
    )?;
    let without_restconf = configuration_file("section-absente", "version: 1\nlisteners: {}\n")?;

    let configuration_active = load_j4(&with_restconf)?;
    let configuration_inactive = load_j4(&without_restconf)?;

    assert!(
        configuration_active.restconf.is_some(),
        "the portes.restconf section must create the RESTCONF gate"
    );
    assert!(
        configuration_inactive.restconf.is_none(),
        "without a portes.restconf section, no RESTCONF gate must be created"
    );
    Ok(())
}

// exigence: NSO-NB-RCRESSOURCE-02
#[test]
fn configuration_j4_uses_restconf_own_transport() -> Result<()> {
    let path = configuration_file(
        "transport-propre",
        "version: 1\nlisteners:\n  restconf:\n    address: 127.0.0.2\n    port: 18443\n    certificate: serveur.pem\n    key: serveur.cle\n",
    )?;

    let configuration = load_j4(&path)?;
    let restconf = configuration
        .restconf
        .ok_or_else(|| anyhow::anyhow!("RESTCONF section missing"))?;
    let transport_expected: SocketAddr = "127.0.0.2:18443".parse()?;

    assert_eq!(
        restconf.address, transport_expected,
        "the RESTCONF listen address comes from its own section"
    );
    assert_eq!(
        restconf.port, 18443,
        "the RESTCONF port comes from its own section"
    );
    Ok(())
}
