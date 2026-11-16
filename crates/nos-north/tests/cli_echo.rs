//! Tests verrouillés de l'écho et de l'édition des touches de la CLI interactive.

use std::net::IpAddr;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use nos_data::arbre::ArbreDonnees;
use nos_data::codec_json::ArbreOperation;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::erreurs::ErreurNord;
use nos_north::netconf_serveur::session::ParametresTerminal;
use nos_north::tls::{
    Authentificateur, CibleNord, Coeur, ContextePortes, Datastore, EtatConfirmationNord,
    FuturCoeur, Identite, InfoSession, LimitesPortes, Methode, ModificationNord, OptionsCommitNord,
    PlanNord, Porte, ResultatCommitNord, VerrouNord, VersionLue,
};
use nos_store::historique::ResumeCommit;
use nos_store::moteur::IdEquipement;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const MODELE: &str = r#"
module echo-test {
  yang-version 1.1;
  namespace "urn:nos:test:echo";
  prefix et;
  container test;
}
"#;

fn schema() -> Arc<ContexteYang> {
    static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let contexte = ConstructeurContexte::nouveau()
                .ajouter_module_texte(MODELE, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler);
            match contexte {
                Ok(contexte) => Arc::new(contexte),
                Err(erreur) => panic!("modèle YANG de test invalide : {erreur}"),
            }
        })
        .clone()
}

struct CoeurTest;

impl Coeur for CoeurTest {
    fn schema_serveur(&self) -> Arc<ContexteYang> {
        schema()
    }

    fn schema_equipement(&self, _: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
        Box::pin(std::future::ready(Ok(schema())))
    }

    fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }

    fn lire_config(
        &self,
        _: &Identite,
        _: Datastore,
        _: &CibleNord,
        _: VersionLue,
    ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn lire_etat(&self, _: &Identite, _: &CibleNord) -> FuturCoeur<'_, Option<ArbreDonnees>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn preparer_plan(&self, _: &Identite, _: Vec<ModificationNord>) -> FuturCoeur<'_, PlanNord> {
        Box::pin(std::future::ready(Err(ErreurNord::Usage {
            message: "hors portée de ce test".to_owned(),
        })))
    }

    fn preparer_plan_candidate(&self, _: &Identite) -> FuturCoeur<'_, PlanNord> {
        Box::pin(std::future::ready(Err(ErreurNord::Usage {
            message: "hors portée de ce test".to_owned(),
        })))
    }

    fn appliquer_plan(
        &self,
        _: &Identite,
        _: &PlanNord,
        _: &OptionsCommitNord,
    ) -> FuturCoeur<'_, ResultatCommitNord> {
        Box::pin(std::future::ready(Err(ErreurNord::Usage {
            message: "hors portée de ce test".to_owned(),
        })))
    }

    fn modifier_candidate(&self, _: &Identite, _: Vec<ModificationNord>) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn valider(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn annuler_candidate(&self, _: &Identite) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn poser_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn liberer_verrou(&self, _: &Identite, _: Datastore) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn session_terminee(&self, _: u32) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn tenant_verrou(&self, _: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn confirmer(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn annuler_confirmation(&self, _: &Identite, _: Option<&str>) -> FuturCoeur<'_, ()> {
        Box::pin(std::future::ready(Ok(())))
    }

    fn executer_operation(
        &self,
        _: &Identite,
        _: Option<&IdEquipement>,
        _: ArbreOperation,
    ) -> FuturCoeur<'_, Option<ArbreOperation>> {
        Box::pin(std::future::ready(Ok(None)))
    }

    fn source_module(&self, _: &str, _: Option<&str>) -> FuturCoeur<'_, String> {
        Box::pin(std::future::ready(Ok(String::new())))
    }

    fn historique(&self, _: &Identite, _: usize) -> FuturCoeur<'_, Vec<ResumeCommit>> {
        Box::pin(std::future::ready(Ok(Vec::new())))
    }
}

struct AuthTest;

impl Authentificateur for AuthTest {
    fn verifier_mot_de_passe(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Usage {
            message: "authentification inutilisée".to_owned(),
        })
    }

    fn verifier_cle_publique(
        &self,
        _: &str,
        _: &str,
        _: IpAddr,
        _: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Usage {
            message: "authentification inutilisée".to_owned(),
        })
    }

    fn identite_depuis_certificat(
        &self,
        _: &[u8],
        _: IpAddr,
        _: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Usage {
            message: "authentification inutilisée".to_owned(),
        })
    }
}

fn session() -> SessionCli {
    let contexte = Arc::new(ContextePortes::nouveau(
        Arc::new(CoeurTest),
        Arc::new(AuthTest),
        LimitesPortes::default(),
    ));
    let identite = Identite::nouvelle(
        "alice",
        Methode::MotDePasse,
        IpAddr::from([127, 0, 0, 1]),
        Porte::Cli,
    )
    .avec_session(1);
    let info = InfoSession {
        id: 1,
        identite,
        ouverte_le: nos_store::moteur::Horodatage(0),
        rpc_recus: 0,
        rpc_en_erreur: 0,
    };
    SessionCli::nouvelle(contexte, info, ParametresTerminal::par_defaut())
}

async fn recevoir(session: &mut SessionCli, octets: &[u8]) -> String {
    let sortie =
        match tokio::time::timeout(Duration::from_secs(2), session.recevoir_octets(octets)).await {
            Ok(sortie) => sortie,
            Err(_) => panic!("recevoir_octets doit terminer dans le délai du test"),
        };
    match String::from_utf8(sortie.octets) {
        Ok(texte) => texte,
        Err(erreur) => panic!("la sortie de la CLI doit être en UTF-8 : {erreur}"),
    }
}

#[tokio::test]
async fn echo_caracteres_imprimables() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let sortie = recevoir(&mut session, b"sh").await;
    assert!(
        sortie.contains("sh"),
        "la saisie doit être réaffichée : {sortie:?}"
    );
}

#[tokio::test]
async fn echo_retour_arriere() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let _ = recevoir(&mut session, b"shx").await;
    let sortie = recevoir(&mut session, &[0x7f]).await;
    assert!(
        sortie.contains("sh"),
        "la ligne corrigée doit être réaffichée : {sortie:?}"
    );
    assert!(
        !sortie.contains('x'),
        "le caractère effacé ne doit plus être visible : {sortie:?}"
    );
}

#[tokio::test]
async fn echo_point_d_interrogation_reaffiche_la_ligne() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let sortie = recevoir(&mut session, b"sho?").await;
    let debut_ligne = sortie.rfind("nos# ").expect("l'invite doit suivre l'aide");
    assert!(
        sortie[debut_ligne..].contains("sho"),
        "l'invite doit être suivie de la ligne conservée : {sortie:?}"
    );
}

#[tokio::test]
async fn echo_tabulation_complete_et_affiche() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let sortie = recevoir(&mut session, b"conf\t").await;
    assert!(
        sortie.contains("configure"),
        "la complétion doit être visible : {sortie:?}"
    );
}

#[tokio::test]
async fn echo_utf8() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let sortie = recevoir(&mut session, "é".as_bytes()).await;
    assert!(
        sortie.contains('é'),
        "le caractère UTF-8 doit être réaffiché : {sortie:?}"
    );
}

#[tokio::test]
async fn echo_ne_montre_jamais_un_mot_de_passe() {
    // exigence: NSO-CLI-EDITION-06
    let mut session = session();
    let secret = "hunter2-ne-doit-pas-sortir";
    let sortie = recevoir(&mut session, format!("set password {secret}").as_bytes()).await;
    assert!(
        !sortie.contains(secret),
        "une ligne contenant un secret ne doit pas être réaffichée : {sortie:?}"
    );
    assert!(
        !sortie.is_empty(),
        "la saisie masquée doit produire un retour terminal sans révéler le secret"
    );
}
