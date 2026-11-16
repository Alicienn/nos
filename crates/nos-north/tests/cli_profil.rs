//! Tests d'acceptation verrouillés (WP834T) : commande CLI `devices device <nom> generate-profile <nom-profil>`.
//!
//! Écrits contre `SessionCli` et la façade `Coeur` (`generer_profil` et `OptionsProfilNord` de
//! `nos_north::tls`), avec une doublure locale recopiée de `cli_equipements.rs`.
//! Tous les tests doivent compiler et échouer tant que WP834 n'est pas implémenté.

use std::collections::BTreeSet;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use nos_data::arbre::ArbreDonnees;
use nos_data::codec_json::ArbreOperation;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
use nos_north::netconf_serveur::session::ParametresTerminal;
use nos_north::tls::{
    ActionAcces, Authentificateur, CibleNord, Coeur, ContextePortes, Datastore,
    EtatConfirmationNord, FuturCoeur, Identite, InfoSession, LimitesPortes, Methode,
    ModificationNord, OptionsCommitNord, OptionsProfilNord, PlanNord, Porte, ResultatCommitNord,
    ResultatEquipement, VerrouNord, VersionLue,
};
use nos_store::historique::ResumeCommit;
use nos_store::moteur::{Horodatage, IdEquipement};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

// ---------------------------------------------------------------------------------- YANG model

const YANG: &str = r#"
module ex-eq {
  yang-version 1.1;
  namespace "urn:nos:test:ex-eq";
  prefix exq;
  container ex {
    container top {
      leaf name { type string; }
    }
  }
}
"#;

fn schema() -> Arc<ContexteYang> {
    static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    SCHEMA
        .get_or_init(|| {
            let contexte = ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler);
            match contexte {
                Ok(c) => Arc::new(c),
                Err(e) => panic!("invalid example YANG model: {e}"),
            }
        })
        .clone()
}

fn device_id(name: &str) -> IdEquipement {
    match IdEquipement::nouveau(name) {
        Ok(i) => i,
        Err(e) => panic!("invalid test device id {name}: {e}"),
    }
}

// ---------------------------------------------------------------------------------- mock core

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProfileCall {
    user: String,
    gate: Porte,
    session: Option<u32>,
    device: IdEquipement,
    options: OptionsProfilNord,
}

struct MockCore {
    calls: Mutex<Vec<ProfileCall>>,
    devices: Mutex<BTreeSet<String>>,
    denied: Mutex<Vec<(String, ActionAcces)>>,
    reply_text: Mutex<Option<String>>,
    error_message: Mutex<Option<String>>,
}

fn protocol_error(tag: EtiquetteErreur, message: &str) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Application,
        etiquette: tag,
        chemin: None,
        message: message.to_owned(),
        app_tag: None,
        info: Vec::new(),
    }
}

fn unimplemented_op<T: Send + 'static>() -> FuturCoeur<'static, T> {
    Box::pin(async {
        Err(protocol_error(
            EtiquetteErreur::OperationNotSupported,
            "mock: operation unused in cli_profil tests",
        ))
    })
}

impl MockCore {
    fn new() -> Arc<MockCore> {
        Arc::new(MockCore {
            calls: Mutex::new(Vec::new()),
            devices: Mutex::new(BTreeSet::new()),
            denied: Mutex::new(Vec::new()),
            reply_text: Mutex::new(None),
            error_message: Mutex::new(None),
        })
    }

    fn calls(&self) -> Vec<ProfileCall> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn add_device(&self, name: &str) {
        self.devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name.to_owned());
    }

    fn deny(&self, user: &str, action: ActionAcces) {
        self.denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((user.to_owned(), action));
    }

    fn set_reply(&self, text: &str) {
        *self
            .reply_text
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(text.to_owned());
    }

    fn fail_with(&self, message: &str) {
        *self
            .error_message
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(message.to_owned());
    }
}

impl Coeur for MockCore {
    fn schema_serveur(&self) -> Arc<ContexteYang> {
        schema()
    }

    fn schema_equipement(&self, _id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
        unimplemented_op()
    }

    fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
        let names: Vec<String> = self
            .devices
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move { Ok(names.iter().map(|n| device_id(n)).collect()) })
    }

    fn lire_config(
        &self,
        _identite: &Identite,
        _datastore: Datastore,
        _cible: &CibleNord,
        _version: VersionLue,
    ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
        Box::pin(async { Ok(None) })
    }

    fn lire_etat(
        &self,
        _identite: &Identite,
        _cible: &CibleNord,
    ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
        Box::pin(async { Ok(None) })
    }

    fn preparer_plan(
        &self,
        _identite: &Identite,
        _modifications: Vec<ModificationNord>,
    ) -> FuturCoeur<'_, PlanNord> {
        unimplemented_op()
    }

    fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
        unimplemented_op()
    }

    fn appliquer_plan(
        &self,
        _identite: &Identite,
        _plan: &PlanNord,
        _options: &OptionsCommitNord,
    ) -> FuturCoeur<'_, ResultatCommitNord> {
        unimplemented_op()
    }

    fn modifier_candidate(
        &self,
        _identite: &Identite,
        _modifications: Vec<ModificationNord>,
    ) -> FuturCoeur<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn valider(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn annuler_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn poser_verrou(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
        unimplemented_op()
    }

    fn liberer_verrou(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
        unimplemented_op()
    }

    fn session_terminee(&self, _session: u32) -> FuturCoeur<'_, ()> {
        Box::pin(async { Ok(()) })
    }

    fn tenant_verrou(&self, _datastore: Datastore) -> FuturCoeur<'_, Option<VerrouNord>> {
        Box::pin(async { Ok(None) })
    }

    fn etat_confirmation(&self) -> FuturCoeur<'_, Option<EtatConfirmationNord>> {
        Box::pin(async { Ok(None) })
    }

    fn confirmer(&self, _identite: &Identite, _persist_id: Option<&str>) -> FuturCoeur<'_, ()> {
        unimplemented_op()
    }

    fn annuler_confirmation(
        &self,
        _identite: &Identite,
        _persist_id: Option<&str>,
    ) -> FuturCoeur<'_, ()> {
        unimplemented_op()
    }

    fn executer_operation(
        &self,
        _identite: &Identite,
        _equipement: Option<&IdEquipement>,
        _entree: ArbreOperation,
    ) -> FuturCoeur<'_, Option<ArbreOperation>> {
        unimplemented_op()
    }

    fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
        unimplemented_op()
    }

    fn historique(
        &self,
        _identite: &Identite,
        _limite: usize,
    ) -> FuturCoeur<'_, Vec<ResumeCommit>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn autoriser(
        &self,
        identite: &Identite,
        action: ActionAcces,
        _cible: &CibleNord,
    ) -> Result<(), ErreurNord> {
        let is_denied = self
            .denied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(u, a)| *u == identite.nom && *a == action);
        if is_denied {
            Err(protocol_error(
                EtiquetteErreur::AccessDenied,
                "accès refusé",
            ))
        } else {
            Ok(())
        }
    }

    fn generer_profil(
        &self,
        identite: &Identite,
        equipement: &IdEquipement,
        options: &OptionsProfilNord,
    ) -> FuturCoeur<'_, ResultatEquipement> {
        self.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(ProfileCall {
                user: identite.nom.clone(),
                gate: identite.porte,
                session: identite.session,
                device: equipement.clone(),
                options: options.clone(),
            });
        let err = self
            .error_message
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let reply = self
            .reply_text
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let profile_name = options.nom.clone();
        Box::pin(async move {
            if let Some(msg) = err {
                Err(protocol_error(EtiquetteErreur::OperationFailed, &msg))
            } else {
                let texte = reply.unwrap_or_else(|| {
                    format!("profil proposé : profils/{profile_name}/profil.yaml\n")
                });
                Ok(ResultatEquipement {
                    texte,
                    reussi: true,
                })
            }
        })
    }
}

// ---------------------------------------------------------------------------------- session bench

struct RejectAllAuth;

impl Authentificateur for RejectAllAuth {
    fn verifier_mot_de_passe(
        &self,
        _nom: &str,
        _mot_de_passe: &str,
        _adresse: std::net::IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "refusée".to_owned(),
        })
    }

    fn verifier_cle_publique(
        &self,
        _nom: &str,
        _cle_openssh: &str,
        _adresse: std::net::IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "refusée".to_owned(),
        })
    }

    fn identite_depuis_certificat(
        &self,
        _der: &[u8],
        _adresse: std::net::IpAddr,
        _porte: Porte,
    ) -> Result<Identite, ErreurNord> {
        Err(ErreurNord::Authentification {
            raison: "refusée".to_owned(),
        })
    }
}

static NEXT_SESSION: AtomicU32 = AtomicU32::new(700);

struct Bench {
    core: Arc<MockCore>,
    ctx: Arc<ContextePortes>,
}

impl Bench {
    fn new() -> Bench {
        let core = MockCore::new();
        let ctx = Arc::new(ContextePortes::nouveau(
            core.clone(),
            Arc::new(RejectAllAuth),
            LimitesPortes::default(),
        ));
        Bench { core, ctx }
    }

    fn operational(&self, user: &str) -> Terminal {
        let num = NEXT_SESSION.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let info = InfoSession {
            id: num,
            identite: Identite::nouvelle(
                user,
                Methode::MotDePasse,
                std::net::IpAddr::from([127, 0, 0, 1]),
                Porte::Cli,
            )
            .avec_session(num),
            ouverte_le: Horodatage(0),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let mut session =
            SessionCli::nouvelle(self.ctx.clone(), info, ParametresTerminal::par_defaut());
        let _ = session.ouverture_octets();
        Terminal {
            session,
            session_id: num,
        }
    }

    async fn configuration(&self, user: &str) -> Terminal {
        let mut term = self.operational(user);
        term.line("configure").await;
        term
    }
}

struct Terminal {
    session: SessionCli,
    session_id: u32,
}

fn clean_ansi(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let mut out = String::new();
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        if c == '\u{1b}' {
            if it.peek() == Some(&'[') {
                it.next();
                while let Some(&d) = it.peek() {
                    it.next();
                    if d.is_ascii_alphabetic() || d == '~' {
                        break;
                    }
                }
            } else {
                it.next();
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out
}

fn command_body(output: &str) -> String {
    let after = match output.find('\n') {
        Some(i) => &output[i + 1..],
        None => "",
    };
    match after.rfind('\n') {
        Some(i) => after[..=i].to_owned(),
        None => String::new(),
    }
}

impl Terminal {
    async fn line(&mut self, text: &str) -> String {
        let out = self
            .session
            .recevoir_octets(format!("{text}\r").as_bytes())
            .await;
        clean_ansi(&out.octets)
    }

    async fn command(&mut self, text: &str) -> String {
        let s = self.line(text).await;
        command_body(&s)
    }

    async fn bytes(&mut self, input: &[u8]) -> String {
        let out = self.session.recevoir_octets(input).await;
        clean_ansi(&out.octets)
    }
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_generate_profile_appelle_le_coeur_avec_le_nom_du_profil() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut term = bench.operational("alice");
    let out = term
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    let calls = bench.core.calls();
    assert_eq!(
        calls,
        vec![ProfileCall {
            user: "alice".to_owned(),
            gate: Porte::Cli,
            session: Some(term.session_id),
            device: device_id("sros1"),
            options: OptionsProfilNord {
                nom: "mon-profil".to_owned(),
                marque: None,
                modele: None,
                famille: None,
                ecraser: false,
            },
        }]
    );
    assert!(out.contains("mon-profil"), "output: {out:?}");
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_la_sortie_du_coeur_est_rendue_avec_retours_de_ligne_de_terminal() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    bench.core.set_reply(
        "profil proposé : profils/mon-profil/profil.yaml\navertissement : filtres à compléter\n",
    );
    let mut term = bench.operational("alice");
    let raw = term
        .session
        .recevoir_octets(b"devices device sros1 generate-profile mon-profil\r")
        .await
        .octets;
    let text = String::from_utf8_lossy(&raw).into_owned();
    assert!(
        text.contains(
            "profil proposé : profils/mon-profil/profil.yaml\r\navertissement : filtres à compléter\r\n"
        ),
        "each line must end with CR LF: {text:?}"
    );
    assert!(
        !text.contains("profil.yaml\navertissement"),
        "bare LF must not appear: {text:?}"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_nom_de_profil_manquant_donne_une_erreur_d_usage_sans_appel() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut term = bench.operational("alice");
    for bad in [
        "devices device sros1 generate-profile",
        "devices device sros1 generate-profile un deux",
    ] {
        let out = term.command(bad).await;
        assert!(
            out.contains("Erreur") && out.contains("usage :"),
            "expected usage error for {bad:?}, got: {out:?}"
        );
    }
    assert!(bench.core.calls().is_empty(), "no call to core expected");
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn cprof_nom_de_profil_invalide_est_refuse_sans_appel() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut term = bench.operational("alice");
    for invalid in ["../x", "Majuscule"] {
        let cmd = format!("devices device sros1 generate-profile {invalid}");
        let out = term.command(&cmd).await;
        assert!(
            out.contains("Erreur") && out.to_lowercase().contains("profil"),
            "expected invalid profile name error for {invalid:?}, got: {out:?}"
        );
    }
    assert!(bench.core.calls().is_empty(), "no call to core expected");
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_droit_d_ecriture_refuse_aucun_appel_au_coeur() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    bench.core.deny("stagiaire", ActionAcces::Ecriture);
    let mut intern = bench.operational("stagiaire");
    let refused = intern
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert!(
        refused.contains("Erreur : accès refusé"),
        "expected access denied message: {refused:?}"
    );
    assert!(bench.core.calls().is_empty(), "no call when denied");

    let mut alice = bench.operational("alice");
    let ok = alice
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert!(
        ok.contains("mon-profil"),
        "authorized user succeeds: {ok:?}"
    );
    assert_eq!(bench.core.calls().len(), 1);
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_erreur_du_coeur_affichee_avec_le_prefixe_erreur() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    bench.core.fail_with("le profil existe déjà");
    let mut term = bench.operational("alice");
    let out = term
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert_eq!(bench.core.calls().len(), 1);
    assert!(
        out.contains("Erreur : ") && out.contains("le profil existe déjà"),
        "expected 'Erreur : <message>', got: {out:?}"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn cprof_disponible_en_operationnel_et_en_configuration() {
    let bench = Bench::new();
    bench.core.add_device("sros1");
    let mut op = bench.operational("alice");
    let mut cfg = bench.configuration("alice").await;
    let out_op = op
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    let out_cfg = cfg
        .command("devices device sros1 generate-profile mon-profil")
        .await;
    assert_eq!(out_op, out_cfg);
    assert!(out_op.contains("mon-profil"), "output: {out_op:?}");
    assert_eq!(bench.core.calls().len(), 2);
}

// exigence: NSO-CLI-COMPLETION-01
#[tokio::test]
async fn cprof_l_aide_propose_generate_profile() {
    let bench = Bench::new();
    bench.core.add_device("sros1");

    let mut op = bench.operational("alice");
    let _ = op.bytes(b"devices device sros1 ").await;
    let help_op = op.bytes(b"?").await;
    assert!(
        help_op.contains("generate-profile"),
        "operational help must propose generate-profile: {help_op:?}"
    );

    let mut cfg = bench.configuration("alice").await;
    let _ = cfg.bytes(b"devices device sros1 ").await;
    let help_cfg = cfg.bytes(b"?").await;
    assert!(
        help_cfg.contains("generate-profile"),
        "configuration help must propose generate-profile: {help_cfg:?}"
    );
}
