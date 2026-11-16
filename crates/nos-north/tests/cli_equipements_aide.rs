//! Tests d'acceptation verrouillés (WP829T) : gérer les équipements depuis la CLI interactive pendant
//! que le serveur tourne (ajouter, `ssh fetch-host-keys`, `sync-from`, `check-sync`, `compare-config`).
//!
//! Écrits contre la façade `Coeur` (méthode `gerer_equipement`, types `DemandeEquipement`,
//! `FicheEquipementNord`, `ResultatEquipement` de `nos_north::tls`) et contre `SessionCli`. Le cœur est une
//! **doublure** écrite dans ce fichier : elle note chaque appel (identité, porte, demande), garde la liste
//! des équipements connus, refuse les droits à la demande et simule un suiveur de grappe.
//!
//! Chaque test contient au moins une attente qui échoue tant que WP829 n'est pas fait (un appel au cœur
//! après `commit`, ou une action qui doit atteindre le cœur) : `rouge.sh` exige que tous les tests soient
//! rouges.
//!
//! Aucun secret n'est employé : les identifiants sont des **noms** de variables d'environnement.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_json::ArbreOperation;
use nos_north::cli_interactive::session::SessionCli;
use nos_north::erreurs::{ErreurNord, EtiquetteErreur, TypeErreur};
use nos_north::netconf_serveur::session::ParametresTerminal;
use nos_north::tls::{
    ActionAcces, Authentificateur, CibleNord, Coeur, ContextePortes, Datastore, DemandeEquipement,
    EtatConfirmationNord, FuturCoeur, Identite, InfoSession, LimitesPortes, Methode,
    ModificationNord, OptionsCommitNord, PlanNord, Porte, ResultatCommitNord, ResultatEquipement,
    VerrouNord, VersionLue,
};
use nos_store::historique::ResumeCommit;
use nos_store::moteur::{Horodatage, IdEquipement};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

// ---------------------------------------------------------------------------------- modèle YANG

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
                Err(e) => panic!("modèle d'exemple invalide : {e}"),
            }
        })
        .clone()
}

fn config_equipement() -> ArbreDonnees {
    let mut arbre = ArbreDonnees::nouveau(schema());
    let chemin = match CheminDonnees::analyser("/ex-eq:ex/top/name") {
        Ok(c) => c,
        Err(e) => panic!("chemin de test invalide : {e}"),
    };
    if let Err(e) = arbre.definir_texte(&chemin, "ROUTEUR-SIM") {
        panic!("préparation impossible : {e}");
    }
    arbre
}

fn id(nom: &str) -> IdEquipement {
    match IdEquipement::nouveau(nom) {
        Ok(i) => i,
        Err(e) => panic!("identifiant de test invalide {nom} : {e}"),
    }
}

// ---------------------------------------------------------------------------------- doublure du cœur

const EMPREINTE_TEST: &str = "SHA256:EMPREINTE-DE-TEST-0123456789ABCDEFGHIJKLMNOP";
const ADRESSE_MENEUR: &str = "10.77.0.2:4571";

/// Un appel reçu par `gerer_equipement`.
#[derive(Debug, Clone)]
struct Appel {
    nom: String,
    porte: Porte,
    session: Option<u32>,
    demande: DemandeEquipement,
}

struct CoeurEquipements {
    appels: Mutex<Vec<Appel>>,
    existants: Mutex<BTreeSet<String>>,
    synchronises: Mutex<BTreeSet<String>>,
    /// Droits refusés pour cette action et cet utilisateur (nom, action).
    refus: Mutex<Vec<(String, ActionAcces)>>,
    suiveur: Mutex<bool>,
    candidate_appels: AtomicU32,
    erreur_liste: Mutex<bool>,
}

fn erreur_protocole(
    etiquette: EtiquetteErreur,
    message: &str,
    app_tag: Option<&str>,
) -> ErreurNord {
    ErreurNord::Protocole {
        type_erreur: TypeErreur::Application,
        etiquette,
        chemin: None,
        message: message.to_owned(),
        app_tag: app_tag.map(str::to_owned),
        info: Vec::new(),
    }
}

fn non_raccorde<T: Send + 'static>() -> FuturCoeur<'static, T> {
    Box::pin(async {
        Err(erreur_protocole(
            EtiquetteErreur::OperationNotSupported,
            "doublure : opération non utilisée par ces tests",
            None,
        ))
    })
}

impl CoeurEquipements {
    fn nouveau() -> Arc<CoeurEquipements> {
        Arc::new(CoeurEquipements {
            appels: Mutex::new(Vec::new()),
            existants: Mutex::new(BTreeSet::new()),
            synchronises: Mutex::new(BTreeSet::new()),
            refus: Mutex::new(Vec::new()),
            suiveur: Mutex::new(false),
            candidate_appels: AtomicU32::new(0),
            erreur_liste: Mutex::new(false),
        })
    }

    fn appels(&self) -> Vec<Appel> {
        self.appels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn demandes(&self) -> Vec<DemandeEquipement> {
        self.appels().into_iter().map(|a| a.demande).collect()
    }

    fn connaitre(&self, nom: &str) {
        self.existants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(nom.to_owned());
    }

    fn refuser(&self, nom: &str, action: ActionAcces) {
        self.refus
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((nom.to_owned(), action));
    }

    fn echouer_liste(&self) {
        *self
            .erreur_liste
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
    }
}

impl Coeur for CoeurEquipements {
    fn schema_serveur(&self) -> Arc<ContexteYang> {
        schema()
    }

    fn schema_equipement(&self, id: &IdEquipement) -> FuturCoeur<'_, Arc<ContexteYang>> {
        let connu = self
            .synchronises
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(id.as_str());
        Box::pin(async move {
            if connu {
                Ok(schema())
            } else {
                Err(erreur_protocole(
                    EtiquetteErreur::DataMissing,
                    "modèles de l'équipement absents : lancer sync-from",
                    None,
                ))
            }
        })
    }

    fn lister_equipements(&self) -> FuturCoeur<'_, Vec<IdEquipement>> {
        let erreur = *self
            .erreur_liste
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let noms: Vec<String> = self
            .existants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move {
            if erreur {
                Err(erreur_protocole(
                    EtiquetteErreur::OperationFailed,
                    "inventaire indisponible",
                    None,
                ))
            } else {
                Ok(noms.iter().map(|n| id(n)).collect())
            }
        })
    }

    fn lire_config(
        &self,
        _identite: &Identite,
        _datastore: Datastore,
        cible: &CibleNord,
        _version: VersionLue,
    ) -> FuturCoeur<'_, Option<ArbreDonnees>> {
        let resultat = match cible {
            CibleNord::Equipement { id, .. }
                if self
                    .synchronises
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .contains(id.as_str()) =>
            {
                Ok(Some(config_equipement()))
            }
            _ => Ok(None),
        };
        Box::pin(async move { resultat })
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
        non_raccorde()
    }

    fn preparer_plan_candidate(&self, _identite: &Identite) -> FuturCoeur<'_, PlanNord> {
        self.candidate_appels.fetch_add(1, Ordering::SeqCst);
        non_raccorde()
    }

    fn appliquer_plan(
        &self,
        _identite: &Identite,
        _plan: &PlanNord,
        _options: &OptionsCommitNord,
    ) -> FuturCoeur<'_, ResultatCommitNord> {
        non_raccorde()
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
        non_raccorde()
    }

    fn liberer_verrou(&self, _identite: &Identite, _datastore: Datastore) -> FuturCoeur<'_, ()> {
        non_raccorde()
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
        non_raccorde()
    }

    fn annuler_confirmation(
        &self,
        _identite: &Identite,
        _persist_id: Option<&str>,
    ) -> FuturCoeur<'_, ()> {
        non_raccorde()
    }

    fn executer_operation(
        &self,
        _identite: &Identite,
        _equipement: Option<&IdEquipement>,
        _entree: ArbreOperation,
    ) -> FuturCoeur<'_, Option<ArbreOperation>> {
        non_raccorde()
    }

    fn source_module(&self, _nom: &str, _revision: Option<&str>) -> FuturCoeur<'_, String> {
        non_raccorde()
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
        let refuse = self
            .refus
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .any(|(nom, a)| *nom == identite.nom && *a == action);
        if refuse {
            Err(erreur_protocole(
                EtiquetteErreur::AccessDenied,
                "accès refusé",
                None,
            ))
        } else {
            Ok(())
        }
    }

    fn gerer_equipement(
        &self,
        identite: &Identite,
        demande: DemandeEquipement,
    ) -> FuturCoeur<'_, ResultatEquipement> {
        self.appels
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Appel {
                nom: identite.nom.clone(),
                porte: identite.porte,
                session: identite.session,
                demande: demande.clone(),
            });
        let suiveur = *self.suiveur.lock().unwrap_or_else(PoisonError::into_inner);
        let resultat = if suiveur {
            Err(erreur_protocole(
                EtiquetteErreur::OperationFailed,
                &format!("opération impossible, ressource indisponible; meneur : {ADRESSE_MENEUR}"),
                Some("pas-meneur"),
            ))
        } else {
            self.traiter(demande)
        };
        Box::pin(async move { resultat })
    }
}

impl CoeurEquipements {
    fn traiter(&self, demande: DemandeEquipement) -> Result<ResultatEquipement, ErreurNord> {
        let mut existants = self
            .existants
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let ok = |texte: String| {
            Ok(ResultatEquipement {
                texte,
                reussi: true,
            })
        };
        match demande {
            DemandeEquipement::Declarer(fiche) => {
                let nom = fiche.id.as_str().to_owned();
                let nouveau = !existants.contains(&nom);
                if nouveau
                    && (fiche.adresse.is_none()
                        || fiche.profil.is_none()
                        || fiche.identifiants.is_none())
                {
                    return Err(erreur_protocole(
                        EtiquetteErreur::MissingElement,
                        &format!("{nom} : adresse, profil et identifiants sont obligatoires"),
                        None,
                    ));
                }
                existants.insert(nom.clone());
                ok(format!(
                    "{nom} : {}\n",
                    if nouveau { "ajouté" } else { "modifié" }
                ))
            }
            DemandeEquipement::Retirer(i) => {
                existants.remove(i.as_str());
                ok(format!("{i} : retiré\n"))
            }
            DemandeEquipement::RecupererClesHote(i) => {
                ok(format!("{i} : clé d'hôte enregistrée {EMPREINTE_TEST}\n"))
            }
            DemandeEquipement::SyncFrom(i) => {
                self.synchronises
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(i.as_str().to_owned());
                ok(format!(
                    "{i} : synchronisé (version 7 : 3 créé(s), 0 supprimé(s), 0 modifié(s), 0 déplacé(s) ; 3 nœud(s))\n"
                ))
            }
            DemandeEquipement::CheckSync(i) => ok(format!("{i} : en phase\n")),
            DemandeEquipement::CompareConfig(i) => Ok(ResultatEquipement {
                texte: format!("{i} : écart\n- ex top name ANCIEN\n+ ex top name ROUTEUR-SIM\n"),
                reussi: false,
            }),
        }
    }
}

// ---------------------------------------------------------------------------------- banc de session

struct AuthRefusee;

impl Authentificateur for AuthRefusee {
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

static PROCHAINE_SESSION: AtomicU32 = AtomicU32::new(500);

struct Banc {
    coeur: Arc<CoeurEquipements>,
    ctx: Arc<ContextePortes>,
}

impl Banc {
    fn nouveau() -> Banc {
        let coeur = CoeurEquipements::nouveau();
        let ctx = Arc::new(ContextePortes::nouveau(
            coeur.clone(),
            Arc::new(AuthRefusee),
            LimitesPortes::default(),
        ));
        Banc { coeur, ctx }
    }

    fn terminal(&self, nom: &str) -> Terminal {
        let numero = PROCHAINE_SESSION.fetch_add(1, Ordering::SeqCst);
        let info = InfoSession {
            id: numero,
            identite: Identite::nouvelle(
                nom,
                Methode::MotDePasse,
                std::net::IpAddr::from([127, 0, 0, 1]),
                Porte::Cli,
            )
            .avec_session(numero),
            ouverte_le: Horodatage(0),
            rpc_recus: 0,
            rpc_en_erreur: 0,
        };
        let mut session =
            SessionCli::nouvelle(self.ctx.clone(), info, ParametresTerminal::par_defaut());
        let _ = session.ouverture_octets();
        Terminal { session }
    }

    /// Terminal déjà en mode configuration.
    async fn configuration(&self, nom: &str) -> Terminal {
        let mut t = self.terminal(nom);
        t.ligne("configure").await;
        t
    }
}

struct Terminal {
    session: SessionCli,
}

impl Terminal {
    async fn ligne(&mut self, text: &str) -> String {
        let output = self
            .session
            .recevoir_octets(format!("{text}\r").as_bytes())
            .await;
        nettoyer(&output.octets)
    }
}

/// Texte lisible : séquences d'échappement et retours chariot retirés.
fn nettoyer(octets: &[u8]) -> String {
    let texte = String::from_utf8_lossy(octets);
    let mut s = String::new();
    let mut it = texte.chars().peekable();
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
            s.push(c);
        }
    }
    s
}

async fn octets(t: &mut Terminal, input: &[u8]) -> String {
    let sortie = t.session.recevoir_octets(input).await;
    nettoyer(&sortie.octets)
}

fn contient_tous(texte: &str, mots: &[&str]) -> bool {
    mots.iter().all(|mot| texte.contains(mot))
}

#[tokio::test]
async fn ceqa_aide_apres_devices_device_liste_les_equipements_du_coeur() {
    // exigence: NSO-CLI-COMPLETION-01
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        aide.contains("sros1"),
        "l'aide doit lister l'équipement connu : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_no_devices_device_liste_les_equipements() {
    // exigence: NSO-CLI-COMPLETION-01
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut terminal = banc.configuration("alice").await;
    let _ = octets(&mut terminal, b"no devices device ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        aide.contains("sros1"),
        "l'aide de suppression doit lister les équipements : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_le_nom_en_configuration_liste_champs_et_actions() {
    // exigence: NSO-DEVICE-ARBRE-08
    let banc = Banc::nouveau();
    let mut terminal = banc.configuration("alice").await;
    let _ = octets(&mut terminal, b"devices device sros1 ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        contient_tous(
            &aide,
            &[
                "address",
                "port",
                "profil",
                "identifiants",
                "ssh",
                "sync-from",
                "check-sync",
                "compare-config",
                "config"
            ]
        ),
        "champs et actions attendus : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_le_nom_en_operationnel_ne_liste_que_les_actions() {
    // exigence: NSO-DEVICE-ARBRE-08
    let banc = Banc::nouveau();
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device sros1 ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        contient_tous(&aide, &["ssh", "sync-from", "check-sync", "compare-config"])
            && !contient_tous(
                &aide,
                &["address", "port", "profil", "identifiants", "config"]
            ),
        "seules les actions sont permises en mode opérationnel : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_apres_ssh_propose_fetch_host_keys() {
    // exigence: NSO-CLI-COMPLETION-01
    let banc = Banc::nouveau();
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device sros1 ssh ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        aide.contains("fetch-host-keys"),
        "la commande SSH doit être proposée : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_aide_pour_un_nom_nouveau_propose_les_champs_de_declaration() {
    // exigence: NSO-DEVICE-ARBRE-08
    let banc = Banc::nouveau();
    let mut terminal = banc.configuration("alice").await;
    let _ = octets(&mut terminal, b"devices device nouveau ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        contient_tous(&aide, &["address", "port", "profil", "identifiants", "ssh"]),
        "l'aide de déclaration ne dépend pas de l'existence préalable : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_complete_un_nom_d_equipement_unique() {
    // exigence: NSO-CLI-COMPLETION-01
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device sr\t sync-from\r").await;
    assert!(
        matches!(banc.coeur.demandes().as_slice(), [DemandeEquipement::SyncFrom(id)] if id.as_str() == "sros1"),
        "Tab doit compléter le nom avant l'action : {:?}",
        banc.coeur.demandes()
    );
}

#[tokio::test]
async fn ceqa_tab_complete_une_action_puis_entree_appelle_le_coeur() {
    // exigence: NSO-CLI-COMPLETION-01
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device sros1 sync\t\r").await;
    let appels = banc.coeur.appels();
    assert!(
        matches!(
            appels.as_slice(),
            [Appel { nom, porte: Porte::Cli, session: Some(_), demande: DemandeEquipement::SyncFrom(_) }] if nom == "alice"
        ),
        "Tab puis Entrée doit appeler SyncFrom avec l'identité CLI : {appels:?}"
    );
}

#[tokio::test]
async fn ceqa_tab_ne_complete_pas_un_mot_ambigu() {
    // exigence: NSO-CLI-COMPLETION-01
    let banc = Banc::nouveau();
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device sros1 c").await;
    let tab = octets(&mut terminal, b"\t").await;
    assert!(
        tab.contains("devices device sros1 c"),
        "Tab on an ambiguous prefix must redraw the unchanged input: {tab:?}"
    );
    let _ = octets(&mut terminal, b"\r").await;
    assert!(
        banc.coeur.demandes().is_empty(),
        "an ambiguous prefix must not invoke an action"
    );
}

#[tokio::test]
async fn ceqa_droit_d_ecriture_refuse_masque_les_commandes_d_ecriture() {
    // exigence: NSO-OPS-NACM-12
    let banc = Banc::nouveau();
    banc.coeur.refuser("alice", ActionAcces::Ecriture);
    let mut terminal = banc.configuration("alice").await;
    let _ = octets(&mut terminal, b"devices device sros1 ").await;
    let aide = octets(&mut terminal, b"?").await;
    assert!(
        contient_tous(&aide, &["check-sync", "compare-config", "config"])
            && !contient_tous(
                &aide,
                &[
                    "address",
                    "port",
                    "profil",
                    "identifiants",
                    "ssh",
                    "sync-from"
                ]
            ),
        "l'aide doit respecter le droit d'écriture : {aide:?}"
    );
}

#[tokio::test]
async fn ceqa_erreur_de_liste_d_equipements_n_empeche_pas_la_saisie() {
    // exigence: BRIEF-SEC-1
    let banc = Banc::nouveau();
    banc.coeur.echouer_liste();
    let mut terminal = banc.terminal("alice");
    let _ = octets(&mut terminal, b"devices device ").await;
    let aide = octets(&mut terminal, b"?").await;
    let _ = octets(&mut terminal, b"\x15").await;
    let suite = octets(&mut terminal, b"configure\r").await;
    assert!(
        !aide.contains("inventaire indisponible")
            && !aide.contains("sros1")
            && suite.contains("configure")
            && suite.contains("(config)#"),
        "une erreur d'inventaire reste silencieuse et la session accepte la suite : aide={aide:?}, suite={suite:?}"
    );
}
