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
    EtatConfirmationNord, FicheEquipementNord, FuturCoeur, Identite, InfoSession, LimitesPortes,
    Methode, ModificationNord, OptionsCommitNord, PlanNord, Porte, ResultatCommitNord,
    ResultatEquipement, VerrouNord, VersionLue,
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

    fn devenir_suiveur(&self) {
        *self.suiveur.lock().unwrap_or_else(PoisonError::into_inner) = true;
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
        let noms: Vec<String> = self
            .existants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        Box::pin(async move { Ok(noms.iter().map(|n| id(n)).collect()) })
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
        Terminal { session, numero }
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
    numero: u32,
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

/// Le corps d'une réponse : sans la ligne d'écho de la commande ni l'invite finale.
fn corps(sortie: &str) -> String {
    let apres = match sortie.find('\n') {
        Some(i) => &sortie[i + 1..],
        None => "",
    };
    match apres.rfind('\n') {
        Some(i) => apres[..=i].to_owned(),
        None => String::new(),
    }
}

impl Terminal {
    async fn ligne(&mut self, texte: &str) -> String {
        let sortie = self
            .session
            .recevoir_octets(format!("{texte}\r").as_bytes())
            .await;
        nettoyer(&sortie.octets)
    }

    async fn commande(&mut self, texte: &str) -> String {
        let s = self.ligne(texte).await;
        corps(&s)
    }
}

fn fiche(
    nom: &str,
    adresse: Option<&str>,
    port: Option<u16>,
    profil: Option<&str>,
    identifiants: Option<(&str, &str)>,
) -> DemandeEquipement {
    DemandeEquipement::Declarer(FicheEquipementNord {
        id: id(nom),
        adresse: adresse.map(str::to_owned),
        port,
        profil: profil.map(str::to_owned),
        identifiants: identifiants.map(|(u, m)| (u.to_owned(), m.to_owned())),
    })
}

/// Les quatre lignes qui décrivent `sros1`, comme dans la documentation de NSO.
async fn decrire_sros1(t: &mut Terminal) {
    t.ligne("devices device sros1 address 10.77.140.10").await;
    t.ligne("devices device sros1 port 830").await;
    t.ligne("devices device sros1 profil nokia-sros").await;
    t.ligne("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
}

fn sros1_complet() -> DemandeEquipement {
    fiche(
        "sros1",
        Some("10.77.140.10"),
        Some(830),
        Some("nokia-sros"),
        Some(("SROS_USER", "SROS_MDP")),
    )
}

// ---------------------------------------------------------------------------------- tests

// exigence: NSO-DEVICE-ARBRE-08
// exigence: NSO-DEVICE-ARBRE-03
// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test]
async fn ceq_creer_equipement_puis_commit_envoie_une_declaration_complete() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    decrire_sros1(&mut t).await;
    let sortie = t.commande("commit").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![sros1_complet()],
        "le commit envoie une seule déclaration complète au cœur"
    );
    assert!(sortie.contains("sros1 : ajouté"), "sortie : {sortie:?}");
    assert!(sortie.contains("Commit terminé"), "sortie : {sortie:?}");
    assert_eq!(
        banc.coeur.candidate_appels.load(Ordering::SeqCst),
        0,
        "rien n'a changé dans candidate : le commit ne touche pas à candidate"
    );
}

// exigence: NSO-DEVICE-ARBRE-04
#[tokio::test]
async fn ceq_port_non_saisi_reste_vide_pour_que_le_coeur_prenne_830() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 address sros1.exemple.test")
        .await;
    t.ligne("devices device sros1 profil nokia-sros").await;
    t.ligne("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    t.ligne("commit").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![fiche(
            "sros1",
            Some("sros1.exemple.test"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        )]
    );
}

// exigence: NSO-CLI-MODE-04
#[tokio::test]
async fn ceq_rien_n_est_envoye_avant_le_commit() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    decrire_sros1(&mut t).await;
    assert!(
        banc.coeur.appels().is_empty(),
        "aucun appel avant le commit : {:?}",
        banc.coeur.appels()
    );
    t.ligne("commit").await;
    assert_eq!(banc.coeur.appels().len(), 1, "un appel au commit");
}

// exigence: NSO-CLI-CONFIG-08
#[tokio::test]
async fn ceq_abort_efface_les_changements_en_attente() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 address 10.77.140.10").await;
    t.ligne("abort").await;
    t.ligne("configure").await;
    t.ligne("devices device sros2 address 10.77.140.11").await;
    t.ligne("devices device sros2 profil nokia-sros").await;
    t.ligne("devices device sros2 identifiants SROS_USER SROS_MDP")
        .await;
    t.ligne("commit").await;
    let demandes = banc.coeur.demandes();
    assert_eq!(demandes.len(), 1, "seul sros2 est envoyé : {demandes:?}");
    assert_eq!(
        demandes[0],
        fiche(
            "sros2",
            Some("10.77.140.11"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        ),
        "sros1 a été abandonné par abort"
    );
}

// exigence: NSO-CLI-CONFIG-03
#[tokio::test]
async fn ceq_commit_dry_run_n_envoie_rien_et_garde_les_changements() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    decrire_sros1(&mut t).await;
    let essai = t.commande("commit dry-run").await;
    assert!(essai.contains("sros1"), "le plan cite sros1 : {essai:?}");
    assert!(
        banc.coeur.appels().is_empty(),
        "dry-run n'appelle pas le cœur"
    );
    t.ligne("commit").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![sros1_complet()],
        "les changements étaient encore en attente après dry-run"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn ceq_modifier_un_equipement_existant_n_envoie_que_les_champs_saisis() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 address 10.77.140.99").await;
    let sortie = t.commande("commit").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![fiche("sros1", Some("10.77.140.99"), None, None, None)]
    );
    assert!(sortie.contains("sros1 : modifié"), "sortie : {sortie:?}");
}

// exigence: NSO-CLI-CONFIG-04
#[tokio::test]
async fn ceq_commit_refuse_par_le_coeur_garde_les_changements_en_attente() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 address 10.77.140.10").await;
    let refus = t.commande("commit").await;
    assert!(refus.contains("Erreur"), "le refus est affiché : {refus:?}");
    assert!(
        refus.contains("obligatoires"),
        "le message du cœur est repris : {refus:?}"
    );
    t.ligne("devices device sros1 profil nokia-sros").await;
    t.ligne("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    let sortie = t.commande("commit").await;
    assert!(sortie.contains("sros1 : ajouté"), "sortie : {sortie:?}");
    let demandes = banc.coeur.demandes();
    assert_eq!(demandes.len(), 2, "deux essais : {demandes:?}");
    assert_eq!(
        demandes[1],
        fiche(
            "sros1",
            Some("10.77.140.10"),
            None,
            Some("nokia-sros"),
            Some(("SROS_USER", "SROS_MDP")),
        ),
        "l'adresse saisie avant le refus est restée en attente"
    );
}

// exigence: NSO-DEVICE-ARBRE-08
#[tokio::test]
async fn ceq_supprimer_un_equipement_puis_commit() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut t = banc.configuration("alice").await;
    t.ligne("no devices device sros1").await;
    let sortie = t.commande("commit").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![DemandeEquipement::Retirer(id("sros1"))]
    );
    assert!(sortie.contains("sros1 : retiré"), "sortie : {sortie:?}");
}

// exigence: BRIEF-SEC-1
// exigence: BRIEF-SEC-5
#[tokio::test]
async fn ceq_un_secret_tape_a_la_place_d_un_nom_de_variable_est_refuse_sans_echo_ni_historique() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 address 10.77.140.10").await;
    t.ligne("devices device sros1 profil nokia-sros").await;
    let refus = t
        .commande("devices device sros1 identifiants SROS_USER hunter2-mdp!")
        .await;
    assert!(refus.contains("Erreur"), "refus affiché : {refus:?}");
    assert!(
        !refus.contains("hunter2"),
        "le secret n'est pas répété dans la réponse : {refus:?}"
    );
    let historique = t.commande("show history").await;
    assert!(
        !historique.contains("hunter2"),
        "le secret n'entre pas dans l'historique : {historique:?}"
    );
    assert!(
        historique.contains("profil nokia-sros"),
        "l'historique garde les autres lignes : {historique:?}"
    );
    t.ligne("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    t.ligne("commit").await;
    let appels = format!("{:?}", banc.coeur.appels());
    assert!(
        !appels.contains("hunter2"),
        "le cœur ne reçoit pas le secret : {appels}"
    );
    assert_eq!(
        banc.coeur.demandes().len(),
        1,
        "le commit réussit avec les noms de variables valides"
    );
}

// exigence: BRIEF-SEC-5
#[tokio::test]
async fn ceq_les_noms_de_variables_valides_restent_dans_l_historique() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 identifiants SROS_USER SROS_MDP")
        .await;
    let historique = t.commande("show history").await;
    assert!(
        historique.contains("identifiants SROS_USER SROS_MDP"),
        "historique : {historique:?}"
    );
    t.ligne("devices device sros1 address 10.77.140.10").await;
    t.ligne("devices device sros1 profil nokia-sros").await;
    t.ligne("commit").await;
    assert_eq!(banc.coeur.demandes().len(), 1);
}

// exigence: NSO-DEVICE-HOSTKEY-01
// exigence: NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn ceq_ssh_fetch_host_keys_demande_l_empreinte_au_coeur() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut t = banc.terminal("alice");
    let sortie = t
        .commande("devices device sros1 ssh fetch-host-keys")
        .await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![DemandeEquipement::RecupererClesHote(id("sros1"))]
    );
    assert!(sortie.contains(EMPREINTE_TEST), "sortie : {sortie:?}");
}

// exigence: NSO-DEVICE-SYNCFROM-02
// exigence: NSO-CLI-COMMANDE-14
#[tokio::test]
async fn ceq_sync_from_check_sync_et_compare_config_passent_par_le_coeur() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut t = banc.terminal("alice");
    let sync = t.commande("devices device sros1 sync-from").await;
    let check = t.commande("devices device sros1 check-sync").await;
    let ecart = t.commande("devices device sros1 compare-config").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![
            DemandeEquipement::SyncFrom(id("sros1")),
            DemandeEquipement::CheckSync(id("sros1")),
            DemandeEquipement::CompareConfig(id("sros1")),
        ]
    );
    assert!(sync.contains("sros1 : synchronisé"), "sync : {sync:?}");
    assert!(check.contains("sros1 : en phase"), "check : {check:?}");
    assert!(
        ecart.contains("- ex top name ANCIEN") && ecart.contains("+ ex top name ROUTEUR-SIM"),
        "écart : {ecart:?}"
    );
}

// exigence: NSO-DEVICE-SYNCFROM-01
#[tokio::test]
async fn ceq_les_lignes_du_coeur_sont_rendues_avec_des_retours_de_ligne_de_terminal() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut t = banc.terminal("alice");
    let brut = t
        .session
        .recevoir_octets(b"devices device sros1 compare-config\r")
        .await
        .octets;
    let texte = String::from_utf8_lossy(&brut).into_owned();
    assert!(
        texte.contains("sros1 : écart\r\n- ex top name ANCIEN\r\n"),
        "chaque ligne finit par CR LF : {texte:?}"
    );
    assert!(!texte.contains("écart\n-"), "pas de LF seul : {texte:?}");
}

// exigence: NSO-DEVICE-SCHEMAS-08
#[tokio::test]
async fn ceq_scenario_complet_declarer_cles_sync_puis_afficher_la_config() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    decrire_sros1(&mut t).await;
    t.ligne("commit").await;
    t.ligne("end").await;
    t.commande("devices device sros1 ssh fetch-host-keys")
        .await;
    let avant = t.commande("show devices device sros1 config ex top").await;
    assert!(
        !avant.contains("ROUTEUR-SIM"),
        "avant sync-from, pas de config : {avant:?}"
    );
    t.commande("devices device sros1 sync-from").await;
    t.commande("devices device sros1 check-sync").await;
    t.commande("devices device sros1 compare-config").await;
    let apres = t.commande("show devices device sros1 config ex top").await;
    assert!(
        apres.contains("ROUTEUR-SIM"),
        "après sync-from, la config copiée est affichée : {apres:?}"
    );
    let demandes = banc.coeur.demandes();
    assert_eq!(demandes.len(), 5, "demandes : {demandes:?}");
    assert_eq!(demandes[0], sros1_complet());
    assert_eq!(
        demandes[1],
        DemandeEquipement::RecupererClesHote(id("sros1"))
    );
    assert_eq!(demandes[2], DemandeEquipement::SyncFrom(id("sros1")));
}

// exigence: NSO-OPS-NACM-01
#[tokio::test]
async fn ceq_droit_d_ecriture_refuse_aucun_appel_au_coeur() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    banc.coeur.refuser("stagiaire", ActionAcces::Ecriture);
    let mut stagiaire = banc.terminal("stagiaire");
    let refus = stagiaire.commande("devices device sros1 sync-from").await;
    assert!(refus.contains("refusé"), "refus affiché : {refus:?}");
    let refus_cle = stagiaire
        .commande("devices device sros1 ssh fetch-host-keys")
        .await;
    assert!(
        refus_cle.contains("refusé"),
        "refus affiché : {refus_cle:?}"
    );
    assert!(
        banc.coeur.appels().is_empty(),
        "un refus ne doit pas atteindre le cœur : {:?}",
        banc.coeur.appels()
    );
    let mut alice = banc.terminal("alice");
    alice.commande("devices device sros1 sync-from").await;
    assert_eq!(
        banc.coeur.appels().len(),
        1,
        "un autre utilisateur, autorisé, atteint le cœur"
    );
}

// exigence: NSO-OPS-NACM-01
#[tokio::test]
async fn ceq_droit_d_ecriture_refuse_bloque_aussi_le_commit_d_inventaire() {
    let banc = Banc::nouveau();
    banc.coeur.refuser("stagiaire", ActionAcces::Ecriture);
    let mut t = banc.configuration("stagiaire").await;
    decrire_sros1(&mut t).await;
    let refus = t.commande("commit").await;
    assert!(refus.contains("refusé"), "refus affiché : {refus:?}");
    assert!(banc.coeur.appels().is_empty(), "le cœur n'est pas appelé");
    let mut alice = banc.configuration("alice").await;
    decrire_sros1(&mut alice).await;
    alice.ligne("commit").await;
    assert_eq!(banc.coeur.demandes(), vec![sros1_complet()]);
}

// exigence: NSO-OPS-NACM-06
#[tokio::test]
async fn ceq_lecture_seule_permet_check_sync_mais_pas_sync_from() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    banc.coeur.refuser("lecteur", ActionAcces::Ecriture);
    let mut t = banc.terminal("lecteur");
    let sync = t.commande("devices device sros1 sync-from").await;
    let check = t.commande("devices device sros1 check-sync").await;
    let ecart = t.commande("devices device sros1 compare-config").await;
    assert!(sync.contains("refusé"), "sync-from refusé : {sync:?}");
    assert!(check.contains("en phase"), "check-sync permis : {check:?}");
    assert!(ecart.contains("écart"), "compare-config permis : {ecart:?}");
    assert_eq!(
        banc.coeur.demandes(),
        vec![
            DemandeEquipement::CheckSync(id("sros1")),
            DemandeEquipement::CompareConfig(id("sros1")),
        ]
    );
}

// exigence: NSO-HA-REPLICATION-02
#[tokio::test]
async fn ceq_ecriture_sur_un_suiveur_affiche_l_adresse_du_meneur() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    banc.coeur.devenir_suiveur();
    let mut t = banc.terminal("alice");
    let sortie = t.commande("devices device sros1 sync-from").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![DemandeEquipement::SyncFrom(id("sros1"))],
        "la demande atteint le cœur, qui décide du refus"
    );
    assert!(sortie.contains("Erreur"), "erreur affichée : {sortie:?}");
    assert!(
        sortie.contains(ADRESSE_MENEUR),
        "l'adresse du meneur est dite : {sortie:?}"
    );
}

// exigence: BRIEF-TRACE-1
#[tokio::test]
async fn ceq_l_identite_et_la_porte_sont_transmises_au_coeur() {
    let banc = Banc::nouveau();
    banc.coeur.connaitre("sros1");
    let mut t = banc.terminal("alice");
    t.commande("devices device sros1 check-sync").await;
    let appels = banc.coeur.appels();
    assert_eq!(appels.len(), 1, "appels : {appels:?}");
    assert_eq!(appels[0].nom, "alice");
    assert_eq!(appels[0].porte, Porte::Cli);
    assert_eq!(appels[0].session, Some(t.numero));
}

// exigence: NSO-CLI-CONFIG-01
#[tokio::test]
async fn ceq_commandes_incompletes_donnent_une_erreur_d_usage_sans_appel() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    for ligne in [
        "devices device sros1 address",
        "devices device sros1 port",
        "devices device sros1 port abc",
        "devices device sros1 port 0",
        "devices device sros1 port 70000",
        "devices device sros1 identifiants SROS_USER",
        "devices device sros1 ssh",
        "devices device sros1 ssh inconnue",
    ] {
        let r = t.commande(ligne).await;
        assert!(r.contains("Erreur"), "« {ligne} » doit échouer : {r:?}");
    }
    assert!(banc.coeur.appels().is_empty(), "aucun appel au cœur");
    decrire_sros1(&mut t).await;
    t.ligne("commit").await;
    assert_eq!(
        banc.coeur.demandes(),
        vec![sros1_complet()],
        "les lignes en erreur n'ont rien laissé en attente"
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[tokio::test]
async fn ceq_nom_d_equipement_invalide_est_refuse() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    let refus = t.commande("devices device sr/sim1 address 10.0.0.1").await;
    assert!(refus.contains("Erreur"), "refus affiché : {refus:?}");
    let refus_action = t.commande("devices device sr/sim1 sync-from").await;
    assert!(
        refus_action.contains("Erreur"),
        "refus affiché : {refus_action:?}"
    );
    assert!(banc.coeur.appels().is_empty());
    decrire_sros1(&mut t).await;
    t.ligne("commit").await;
    assert_eq!(banc.coeur.demandes(), vec![sros1_complet()]);
}

// exigence: NSO-CLI-MODE-04
#[tokio::test]
async fn ceq_la_fermeture_signale_les_changements_d_inventaire_non_commites() {
    let banc = Banc::nouveau();
    let mut t = banc.configuration("alice").await;
    t.ligne("devices device sros1 address 10.77.140.10").await;
    t.ligne("end").await;
    let sortie = t.ligne("exit").await;
    assert!(
        sortie.contains("inventaire") && sortie.contains("non commit"),
        "la fermeture dit que l'inventaire n'a pas été commité : {sortie:?}"
    );
    assert!(banc.coeur.appels().is_empty());
}
