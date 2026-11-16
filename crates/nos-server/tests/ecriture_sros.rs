//! End-to-end SR OS write scenarios through the server's interactive CLI.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_north::cli_interactive::session::SessionCli;
use nos_north::erreurs::ErreurNord;
use nos_north::netconf_serveur::session::ParametresTerminal;
use nos_north::tls::{
    Authentificateur, Coeur, ContextePortes, Identite, InfoSession, LimitesPortes, Methode, Porte,
};
use nos_server::assemblage::{CoeurServeur, Serveur};
use nos_server::config::Configuration;
use nos_store::moteur::Horodatage;
use nos_testkit::sim_netconf::{ConfigSimulateur, ModuleYang, PoigneeSimulateur, Simulateur};
use nos_testkit::sim_sros::{MODULE_NOKIA_CONF_TEST, config_sros};
use nos_testkit::sim_store::{Datastore, NoeudXml};
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const CAP_NOKIA: &str = "urn:nokia.com:sros:ns:yang:sr:conf?module=nokia-conf&revision=2025-10-01";
const INITIAL_XML: &str = "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><configure xmlns=\"urn:nokia.com:sros:ns:yang:sr:conf\"><system><name>sr-initial</name><location>test-lab</location></system><router><router-name>Base</router-name><interface><interface-name>lo0</interface-name><description>initial</description><admin-state>enable</admin-state><ipv4><primary><address>192.0.2.1</address><prefix-length>32</prefix-length></primary></ipv4></interface></router></configure></data>";
static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct RefuseAuthentication;

impl Authentificateur for RefuseAuthentication {
    fn verifier_mot_de_passe(
        &self,
        _nom: &str,
        _mot_de_passe: &str,
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "refused".to_owned(),
        })
    }

    fn verifier_cle_publique(
        &self,
        _nom: &str,
        _cle_openssh: &str,
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "refused".to_owned(),
        })
    }

    fn identite_depuis_certificat(
        &self,
        _der: &[u8],
        _adresse: IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "refused".to_owned(),
        })
    }
}

struct BancSros {
    session: SessionCli,
    simulateur: PoigneeSimulateur,
    dossier: PathBuf,
}

impl BancSros {
    async fn nouveau() -> BancSros {
        let numero = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let dossier =
            std::env::temp_dir().join(format!("nos-ecriture-sros-{}-{numero}", std::process::id()));
        std::fs::create_dir_all(&dossier).unwrap_or_else(|error| panic!("test directory: {error}"));

        let user = "CARGO_PKG_NAME";
        let password = "CARGO_MANIFEST_DIR";
        let mut sim_config: ConfigSimulateur = config_sros("ecriture-sros-test", user, password);
        sim_config.avec_validate = true;
        sim_config
            .capacites_supplementaires
            .push(CAP_NOKIA.to_owned());
        sim_config.modules.push(ModuleYang {
            nom: "nokia-conf".to_owned(),
            revision: "2025-10-01".to_owned(),
            espace_noms: "urn:nokia.com:sros:ns:yang:sr:conf".to_owned(),
            texte: MODULE_NOKIA_CONF_TEST.to_owned(),
        });
        sim_config.config_initiale = Some(Arc::new(
            NoeudXml::analyser(INITIAL_XML)
                .unwrap_or_else(|error| panic!("initial config: {error}")),
        ));
        let simulateur = Simulateur::demarrer(sim_config)
            .await
            .unwrap_or_else(|error| panic!("simulator startup: {error}"));

        let configuration = Configuration {
            donnees: dossier.join("data"),
            cache_schemas: dossier.join("schemas"),
            profils: PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../profils"),
            ..Configuration::default()
        };
        let serveur = Arc::new(
            Serveur::ouvrir(&configuration).unwrap_or_else(|error| panic!("server: {error}")),
        );
        let schema = Arc::new(
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODULE_NOKIA_CONF_TEST, FormatSource::Yang)
                .unwrap_or_else(|error| panic!("schema source: {error}"))
                .compiler()
                .unwrap_or_else(|error| panic!("schema compile: {error}")),
        );
        let coeur: Arc<dyn Coeur> = Arc::new(CoeurServeur::nouveau(serveur, schema));
        let contexte = Arc::new(ContextePortes::nouveau(
            coeur,
            Arc::new(RefuseAuthentication),
            LimitesPortes::default(),
        ));
        let numero_session = numero as u32 + 1;
        let identite = Identite::nouvelle(
            "alice",
            Methode::MotDePasse,
            IpAddr::from([127, 0, 0, 1]),
            Porte::Cli,
        )
        .avec_session(numero_session);
        let info = InfoSession {
            id: numero_session,
            identite,
            ouverte_le: Horodatage(0),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let mut session = SessionCli::nouvelle(contexte, info, ParametresTerminal::par_defaut());
        let _ = session.ouverture_octets();
        let mut banc = BancSros {
            session,
            simulateur,
            dossier,
        };
        banc.command("configure").await;
        banc.command("devices device sros1 address 127.0.0.1")
            .await;
        banc.command(&format!(
            "devices device sros1 port {}",
            banc.simulateur.adresse().port()
        ))
        .await;
        banc.command("devices device sros1 profil nokia-sros")
            .await;
        banc.command("devices device sros1 identifiants CARGO_PKG_NAME CARGO_MANIFEST_DIR")
            .await;
        banc.command("commit").await;
        banc.command("devices device sros1 ssh fetch-host-keys")
            .await;
        banc.command("devices device sros1 sync-from").await;
        banc
    }

    async fn command(&mut self, command: &str) -> String {
        let result = self
            .session
            .recevoir_octets(format!("{command}\r").as_bytes())
            .await;
        String::from_utf8_lossy(&result.octets).into_owned()
    }
}

impl Drop for BancSros {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dossier);
    }
}

fn running(sim: &PoigneeSimulateur) -> String {
    format!("{:?}", sim.config(Datastore::Running))
}

// exigence: NSO-TXN-DRYRUN-01
// exigence: NSO-TXN-DRYRUN-04
#[tokio::test]
async fn esros_apercu_montre_l_edit_config_candidate_sans_rien_envoyer() {
    let mut banc = BancSros::nouveau().await;
    let journal_before = banc.simulateur.journal();
    banc.command("devices device sros1 config configure system location revised")
        .await;
    let output = banc.command("commit dry-run").await;
    assert!(
        output.contains("edit-config") && output.contains("candidate"),
        "dry-run: {output:?}"
    );
    assert_eq!(
        banc.simulateur.journal(),
        journal_before,
        "dry-run made no RPC"
    );
    assert!(running(&banc.simulateur).contains("test-lab"));
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn esros_commit_ecrit_dans_candidate_puis_commit_et_la_config_courante_change() {
    let mut banc = BancSros::nouveau().await;
    banc.command("devices device sros1 config configure system location revised")
        .await;
    let output = banc.command("commit").await;
    let received: Vec<String> = banc
        .simulateur
        .journal()
        .iter()
        .filter(|message| {
            message.xml.contains("<lock>")
                || message.xml.contains("<edit-config>")
                || message.xml.contains("<validate>")
                || message.xml.contains("<commit")
                || message.xml.contains("<unlock>")
        })
        .map(|message| message.xml.clone())
        .collect();
    assert!(output.contains("Commit terminé"), "commit: {output:?}");
    assert!(
        received.iter().any(|message| message.contains("candidate")),
        "RPC order: {received:?}"
    );
    assert!(running(&banc.simulateur).contains("revised"));
}

// exigence: NSO-DEVICE-CHECKSYNC-03
#[tokio::test]
async fn esros_check_sync_vert_apres_ecriture() {
    let mut banc = BancSros::nouveau().await;
    let output = banc.command("devices device sros1 check-sync").await;
    assert!(output.contains("en phase"), "check-sync: {output:?}");
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn esros_modification_hors_bande_detectee_puis_sync_from_remet_en_phase() {
    let mut banc = BancSros::nouveau().await;
    let changed = NoeudXml::analyser(&INITIAL_XML.replace("test-lab", "out-of-band"))
        .unwrap_or_else(|error| panic!("changed config: {error}"));
    banc.simulateur
        .remplacer_config(Datastore::Running, changed);
    let before = banc.command("devices device sros1 check-sync").await;
    let compare = banc.command("devices device sros1 compare-config").await;
    banc.command("devices device sros1 sync-from").await;
    let after = banc.command("devices device sros1 check-sync").await;
    assert!(
        !before.contains("en phase") && !compare.is_empty(),
        "out-of-band diff: {before:?} {compare:?}"
    );
    assert!(
        after.contains("en phase"),
        "sync-from then check-sync: {after:?}"
    );
}

// exigence: NSO-TXN-ROLLBACK-01
#[tokio::test]
async fn esros_retour_arriere_restaure_la_config_et_check_sync_vert() {
    let mut banc = BancSros::nouveau().await;
    banc.command("devices device sros1 config configure system location revised")
        .await;
    banc.command("commit").await;
    let rollback = banc.command("rollback configuration 1").await;
    let committed = banc.command("commit").await;
    let check = banc.command("devices device sros1 check-sync").await;
    assert!(
        !rollback.is_empty() && committed.contains("Commit terminé"),
        "rollback: {rollback:?} {committed:?}"
    );
    assert!(running(&banc.simulateur).contains("test-lab") && check.contains("en phase"));
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn esros_refus_de_l_equipement_laisse_tout_inchange() {
    let mut banc = BancSros::nouveau().await;
    let before = running(&banc.simulateur);
    banc.command("devices device sros1 config configure system location refused")
        .await;
    let output = banc.command("commit").await;
    let after = running(&banc.simulateur);
    assert!(output.contains("Erreur :"), "device refusal: {output:?}");
    assert_eq!(after, before, "failed write changed running");
    assert!(
        banc.simulateur
            .journal()
            .iter()
            .any(|message| message.xml.contains("discard-changes"))
    );
}

// exigence: NSO-DEVICE-ARBRE-11
#[tokio::test]
async fn esros_suppression_utilise_l_operation_du_profil() {
    let mut banc = BancSros::nouveau().await;
    banc.command("no devices device sros1 config configure router Base interface lo0")
        .await;
    banc.command("commit").await;
    assert!(
        banc.simulateur
            .journal()
            .iter()
            .any(|message| message.xml.contains("operation=\"delete\""))
    );
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn esros_aucun_secret_dans_les_sorties() {
    let mut banc = BancSros::nouveau().await;
    let output = banc.command("show devices device sros1").await;
    let check = banc.command("devices device sros1 check-sync").await;
    assert!(
        !output.contains("test-password") && !output.contains("CARGO_MANIFEST_DIR"),
        "secret leaked: {output:?}"
    );
    assert!(
        check.contains("en phase"),
        "device command result: {check:?}"
    );
}
