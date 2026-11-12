//! Tests d'acceptation (WP124T) de l'application d'un plan à un équipement par `appliquer_plan` :
//! les octets envoyés sont ceux du plan, la vérification se fait par relecture, la copie n'est
//! écrite qu'après la confirmation de l'équipement, et chaque échec laisse une trace et nettoie.
//!
//! Écrits contre les signatures et la documentation du contrat `nos-txn` (WP106, §3 et §4), sans lire
//! d'implémentation. Équipement d'en face : le simulateur de `nos-testkit` (SSH réel, local).
//!
//! Notes de conception des tests :
//!
//! - `appliquer_plan` lit les identifiants dans l'environnement ; l'édition 2024 interdit `set_var`
//!   sans `unsafe` (`unsafe_code = "forbid"`). Chaque test relance donc le binaire de test sur lui
//!   seul (`--exact`) avec des variables posées par `Command::env` : le parent vérifie que l'enfant a
//!   réussi, l'enfant porte les vraies assertions.
//! - Le simulateur ne sait pas répondre à `validate` (le contrat `nos-testkit` ne l'offre pas) : la
//!   session est enveloppée par un « espion » qui joue `validate` lui-même, note chaque opération
//!   (`ops()`) et porte des rappels (modification de l'équipement après `commit`, écriture
//!   concurrente dans le magasin). Les contrôles d'octets et de connexion se font sur le journal du
//!   simulateur.
//! - Les pannes du simulateur (compteurs de messages) ne sont réglées que sur le simulateur de test ;
//!   la synchronisation initiale se fait sur un premier simulateur sans panne, de même config.
//! - Pour faire échouer le magasin, un test garde ouverte une `TransactionEcriture` dans le fil
//!   courant (contrat M3 : toute écriture faite dans ce fil échoue alors tout de suite) ; les tests
//!   utilisent le moteur `tokio` à un seul fil.

use std::cell::RefCell;
use std::time::Duration;

use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{ChangementEquipement, TransactionEcriture};
use nos_txn::application::{Nettoyage, ResultatApplication, nettoyage_apres_echec};
use nos_txn::erreurs::EffetSurEquipement;
use nos_txn::plan::{EtapePlan, indice_point_effet};
use nos_txn::suivi::{
    EtatTransaction, GenreMarque, IdTransaction, TransactionInachevee,
    cloturer_transactions_inachevees, message_debut, message_echec, transactions_inachevees,
};

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::{ErreurConnexion, ErreurRpc, EtiquetteRpc, SeveriteRpc, TypeErreurRpc};
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, Filtre, ObservateurEchanges,
    OptionsEdition, SessionEquipement,
};
use nos_connect::netconf_transport::{Authentification, CibleSsh, Secret, VerificationHote};
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::{ArbreDonnees, IdDatastore};
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_devices::ecarts::{comparer, verifier_ecarts_sur_session};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::{lire_config_equipement, synchroniser_sur_session};
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{
    ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::{Datastore, NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
use nos_txn::application::{OptionsApplication, RapportApplication, appliquer_plan};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::{Plan, calculer_plan};
use nos_txn::suivi::{MarqueTransaction, analyser_message};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const NS: &str = "urn:nos:wp124t";
const NOM_PROFIL: &str = "profil-wp124t";
const VAR_UTILISATEUR: &str = "NOS_WP124T_UTILISATEUR";
const VAR_MOT_DE_PASSE: &str = "NOS_WP124T_MOT_DE_PASSE";
const VAR_ENFANT: &str = "NOS_WP124T_ENFANT";
const URI_VALIDATE: &str = "urn:ietf:params:netconf:capability:validate:1.0";
const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp124t}conf/{urn:nos:wp124t}interface\n    cles: [nom]\n";

const MODULE_YANG: &str = r#"module nos-wp124t {
  yang-version 1.1;
  namespace "urn:nos:wp124t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
    list interface {
      key "nom";
      leaf nom { type string; }
      leaf description { type string; }
      leaf mtu { type uint32; }
    }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`.
fn aleatoire(prefixe: &str) -> String {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

/// Garde la valeur pour toute la durée du processus (test seulement : les poignées sont partagées
/// avec les rappels de l'espion).
fn fuite<T>(valeur: T) -> &'static T {
    Box::leak(Box::new(valeur))
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// L'équipement lit ses identifiants dans l'environnement et l'édition 2024 interdit `set_var` sans
/// `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées par
/// `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie
/// qu'il a réussi, rend `None`.
fn parent_ou_enfant(test: &str) -> Option<Identifiants> {
    if std::env::var(VAR_ENFANT).as_deref() == Ok(test) {
        return Some(Identifiants {
            utilisateur: ok(std::env::var(VAR_UTILISATEUR), "variable utilisateur"),
            mot_de_passe: ok(std::env::var(VAR_MOT_DE_PASSE), "variable mot de passe"),
        });
    }
    let exe = ok(std::env::current_exe(), "binaire de test");
    let sortie: Output = ok(
        Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(VAR_ENFANT, test)
            .env(VAR_UTILISATEUR, aleatoire("u"))
            .env(VAR_MOT_DE_PASSE, aleatoire("mdp"))
            .output(),
        "lancement du test enfant",
    );
    let texte = format!(
        "{}\n{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    );
    assert!(
        sortie.status.success() && String::from_utf8_lossy(&sortie.stdout).contains("1 passed"),
        "le test enfant {test} a échoué :\n{texte}"
    );
    None
}

// ---------------------------------------------------------------------------------------
// Données de test
// ---------------------------------------------------------------------------------------

fn element(nom: &str) -> NoeudXml {
    NoeudXml::element(Some(NS), nom)
}

fn interface(nom: &str, description: &str, mtu: u32) -> NoeudXml {
    element("interface")
        .avec_enfant(element("nom").avec_texte(nom))
        .avec_enfant(element("description").avec_texte(description))
        .avec_enfant(element("mtu").avec_texte(&mtu.to_string()))
}

/// `<conf>` avec un nom et les interfaces `(nom, description, mtu)`.
fn conf(nom: &str, interfaces: &[(&str, &str, u32)]) -> NoeudXml {
    let mut c = element("conf").avec_enfant(element("nom").avec_texte(nom));
    for (n, d, m) in interfaces {
        c = c.avec_enfant(interface(n, d, *m));
    }
    c
}

fn data(enfants: Vec<NoeudXml>) -> NoeudXml {
    let mut d = NoeudXml::element(Some(NS_NETCONF_BASE), "data");
    for e in enfants {
        d = d.avec_enfant(e);
    }
    d
}

/// Config de départ de l'équipement.
fn config_depart() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config voulue : `eth0` change de description, `eth2` est créée.
fn config_voulue() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", "nouvelle", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )])
}

/// Autre config voulue (deuxième modification, à partir de `config_voulue`).
fn config_voulue_bis() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[
            ("eth0", "nouvelle", 9000),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )])
}

fn schema() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

/// Arbre de données des racines `conf` d'un `<data>` (ce que la copie contient après `sync-from`).
fn arbre_de(schema: &Arc<ContexteYang>, racine: &NoeudXml) -> ArbreDonnees {
    let xml: String = racine
        .enfants
        .iter()
        .filter(|e| e.nom == "conf" && e.espace_noms.as_deref() == Some(NS))
        .map(|e| e.serialiser())
        .collect();
    if xml.is_empty() {
        return ArbreDonnees::nouveau(Arc::clone(schema));
    }
    ok(
        decoder_xml(schema, xml.as_bytes(), &OptionsDecodage::default()),
        "décodage de la config",
    )
}

fn nom_operation(xml: &str) -> String {
    match NoeudXml::analyser(xml) {
        Ok(r) if r.nom == "rpc" => r.enfants.first().map(|e| e.nom.clone()).unwrap_or_default(),
        Ok(r) => r.nom,
        Err(_) => "illisible".to_owned(),
    }
}

fn contient_octets(meule: &[u8], aiguille: &[u8]) -> bool {
    !aiguille.is_empty() && meule.windows(aiguille.len()).any(|f| f == aiguille)
}

fn panne_erreur_rpc(operation: &str, repetition: Repetition) -> Panne {
    Panne {
        declencheur: Declencheur::Operation(operation.to_owned()),
        effet: Effet::ErreurRpc {
            tag: TagErreur::InvalidValue,
            message: "refusé pour le test".to_owned(),
        },
        repetition,
    }
}

fn erreur_rpc_invalid_value() -> ErreurRpc {
    ErreurRpc {
        type_erreur: TypeErreurRpc::Protocol,
        etiquette: EtiquetteRpc::InvalidValue,
        severite: SeveriteRpc::Error,
        etiquette_app: None,
        chemin: None,
        message: Some("refusé pour le test".to_owned()),
        info: Vec::new(),
    }
}

// ---------------------------------------------------------------------------------------
// Espion : session et connecteur qui notent les opérations et portent des rappels de test
// ---------------------------------------------------------------------------------------

type Rappel = Arc<dyn Fn() + Send + Sync>;

/// État partagé entre le banc et les sessions ouvertes par `appliquer_plan`.
#[derive(Default)]
struct Ctx {
    ops: Mutex<Vec<String>>,
    ops_ds: Mutex<Vec<String>>,
    lectures: AtomicUsize,
    valider_refuse: AtomicBool,
    commit_envoye: AtomicBool,
    figer_apres_commit: AtomicBool,
    apres_commit: Mutex<Option<Rappel>>,
    avant_relecture: Mutex<Option<Rappel>>,
}

impl Ctx {
    fn noter(&self, op: &str) {
        if let Ok(mut ops) = self.ops.lock() {
            ops.push(op.to_owned());
        }
    }

    /// Note une opération sans datastore (`commit`, `discard-changes`) dans les deux journaux.
    fn noter_sans_ds(&self, op: &str) {
        self.noter(op);
        if let Ok(mut ops) = self.ops_ds.lock() {
            ops.push(op.to_owned());
        }
    }

    /// Note l'opération (sans datastore) et sa forme `operation:datastore`.
    fn noter_ds(&self, op: &str, ds: IdDatastore) {
        self.noter(op);
        if let Ok(mut ops) = self.ops_ds.lock() {
            ops.push(format!("{op}:{}", ds.nom()));
        }
    }

    fn rappel(emplacement: &Mutex<Option<Rappel>>) -> Option<Rappel> {
        emplacement.lock().ok().and_then(|g| g.clone())
    }
}

/// Session réelle (simulateur) enveloppée : le simulateur ne sait pas répondre à `validate`, donc
/// l'espion le joue lui-même (sans rien envoyer) et peut le refuser.
struct Espion {
    inner: ClientNetconf,
    ctx: Arc<Ctx>,
}

impl SessionEquipement for Espion {
    fn capacites(&self) -> &Capacites {
        SessionEquipement::capacites(&self.inner)
    }

    fn est_utilisable(&self) -> bool {
        SessionEquipement::est_utilisable(&self.inner)
    }

    fn reglages(&self) -> Option<&ReglagesEffectifs> {
        SessionEquipement::reglages(&self.inner)
    }

    async fn lire_config(
        &mut self,
        source: IdDatastore,
        filtre: Option<&Filtre>,
    ) -> Result<Vec<u8>, ErreurConnexion> {
        self.ctx.noter_ds("get-config", source);
        if self.ctx.lectures.fetch_add(1, Ordering::SeqCst) == 1
            && let Some(rappel) = Ctx::rappel(&self.ctx.avant_relecture)
        {
            rappel();
        }
        self.inner.lire_config(source, filtre).await
    }

    async fn lire_etat(&mut self, filtre: Option<&Filtre>) -> Result<Vec<u8>, ErreurConnexion> {
        self.ctx.noter("get");
        self.inner.lire_etat(filtre).await
    }

    async fn obtenir_schema(
        &mut self,
        identifiant: &str,
        version: Option<&str>,
        format: &str,
    ) -> Result<String, ErreurConnexion> {
        self.inner
            .obtenir_schema(identifiant, version, format)
            .await
    }

    async fn editer(
        &mut self,
        cible: IdDatastore,
        config: &[u8],
        options: &OptionsEdition,
    ) -> Result<(), ErreurConnexion> {
        self.ctx.noter_ds("edit-config", cible);
        self.inner.editer(cible, config, options).await
    }

    async fn verrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.ctx.noter_ds("lock", cible);
        self.inner.verrouiller(cible).await
    }

    async fn deverrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.ctx.noter_ds("unlock", cible);
        self.inner.deverrouiller(cible).await
    }

    async fn valider(&mut self, source: IdDatastore) -> Result<(), ErreurConnexion> {
        self.ctx.noter_ds("validate", source);
        if self.ctx.valider_refuse.load(Ordering::SeqCst) {
            return Err(ErreurConnexion::Rpc {
                equipement: "r1".to_owned(),
                erreurs: vec![erreur_rpc_invalid_value()],
            });
        }
        Ok(())
    }

    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        self.ctx.noter_sans_ds("commit");
        let resultat = self.inner.valider_candidat().await;
        if resultat.is_ok() {
            self.ctx.commit_envoye.store(true, Ordering::SeqCst);
            if let Some(rappel) = Ctx::rappel(&self.ctx.apres_commit) {
                rappel();
            }
            if self.ctx.figer_apres_commit.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
        }
        resultat
    }

    async fn abandonner(&mut self) -> Result<(), ErreurConnexion> {
        self.ctx.noter_sans_ds("discard-changes");
        self.inner.abandonner().await
    }

    async fn fermer(self) -> Result<(), ErreurConnexion> {
        self.ctx.noter("close-session");
        self.inner.fermer().await
    }
}

struct Espionneur {
    inner: ConnecteurNetconf,
    ctx: Arc<Ctx>,
}

impl Connecteur for Espionneur {
    type Session = Espion;

    async fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<Espion, ErreurConnexion> {
        let inner = self.inner.ouvrir(cible, observateur).await?;
        Ok(Espion {
            inner,
            ctx: Arc::clone(&self.ctx),
        })
    }
}

// ---------------------------------------------------------------------------------------
// Banc : simulateur, magasin, inventaire à un équipement `r1`, profil
// ---------------------------------------------------------------------------------------

/// Réglages d'un banc.
struct Params {
    depart: NoeudXml,
    cible: &'static str,
    verrou: bool,
    valider: bool,
    pannes: Vec<Panne>,
    reponse_s: u64,
}

impl Params {
    /// Profil `candidate` avec verrou et `validate`.
    fn candidate(depart: NoeudXml) -> Params {
        Params {
            depart,
            cible: "candidate",
            verrou: true,
            valider: true,
            pannes: Vec::new(),
            reponse_s: 30,
        }
    }

    /// Profil `running` sans verrou, sans `validate`.
    fn running(depart: NoeudXml) -> Params {
        Params {
            depart,
            cible: "running",
            verrou: false,
            valider: false,
            pannes: Vec::new(),
            reponse_s: 30,
        }
    }

    fn sans_validate(mut self) -> Params {
        self.valider = false;
        self
    }

    fn avec_pannes(mut self, pannes: Vec<Panne>) -> Params {
        self.pannes = pannes;
        self
    }

    fn avec_delai(mut self, secondes: u64) -> Params {
        self.reponse_s = secondes;
        self
    }

    fn profil_yaml(&self) -> String {
        format!(
            "nom: {NOM_PROFIL}\nmarque: test\nmodele: simulateur\nfamille: test\nniveau_support: simulateur\n\
             reconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
             modules:\n  source: get-schema\n  depart: [\"nos-wp124t\"]\n\
             datastore_cible: {}\nverrouiller: {}\nvalider_avant_commit: {}\n\
             filtres_lecture:\n  - '<conf xmlns=\"{NS}\"/>'\n\
             delais:\n  connexion_s: 10\n  reponse_s: {}\n",
            self.cible, self.verrou, self.valider, self.reponse_s
        )
    }
}

async fn demarrer_sim(
    ids: &Identifiants,
    params: &Params,
    pannes: Vec<Panne>,
) -> PoigneeSimulateur {
    let mut cfg = ConfigSimulateur::nouvelle(
        "sim-wp124t",
        AuthSim::MotDePasse {
            utilisateur: ids.utilisateur.clone(),
            mot_de_passe: ids.mot_de_passe.clone(),
        },
    );
    cfg.config_initiale = Some(Arc::new(params.depart.clone()));
    cfg.schema = ok(SchemaLeger::depuis_yaml(SCHEMA_LEGER), "schéma léger");
    cfg.modules = vec![ModuleYang {
        nom: "nos-wp124t".to_owned(),
        revision: "2024-01-10".to_owned(),
        espace_noms: NS.to_owned(),
        texte: MODULE_YANG.to_owned(),
    }];
    if params.valider {
        cfg.capacites_supplementaires = vec![URI_VALIDATE.to_owned()];
    }
    cfg.comportements.pannes = pannes;
    ok(Simulateur::demarrer(cfg).await, "démarrage du simulateur")
}

/// État observable du magasin pour `r1`.
#[derive(Debug, PartialEq)]
struct Etat {
    version: Option<NumeroCommit>,
    commits: usize,
}

struct Banc {
    sim: &'static PoigneeSimulateur,
    magasin: &'static Magasin,
    schema: Arc<ContexteYang>,
    profil: ProfilEquipement,
    ids: Identifiants,
    ctx: Arc<Ctx>,
    horloge: AtomicU64,
}

impl Banc {
    /// Banc avec une copie synchronisée : un premier simulateur (sans panne) sert à la
    /// synchronisation, puis le simulateur de test (avec les pannes demandées, compteurs à zéro)
    /// prend sa place pour l'application.
    async fn creer(ids: Identifiants, params: Params) -> Banc {
        let sim_sync = demarrer_sim(&ids, &params, Vec::new()).await;
        let sim = fuite(demarrer_sim(&ids, &params, params.pannes.clone()).await);
        let magasin = fuite(ok(Magasin::en_memoire(), "magasin"));
        let profil = ok(
            ProfilEquipement::depuis_yaml(&params.profil_yaml()),
            "profil",
        );
        let r1 = ok(
            Equipement::nouveau(
                "r1",
                "127.0.0.1",
                NOM_PROFIL,
                SourceIdentifiants::Environnement {
                    utilisateur: VAR_UTILISATEUR.to_owned(),
                    mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
                },
                &sim.empreinte_cle_hote(),
            ),
            "équipement",
        )
        .avec_port(sim.adresse().port());
        ok(
            Inventaire::sur(magasin).ajouter(
                r1,
                &[NOM_PROFIL.to_owned()],
                "alice",
                Horodatage(1_700_000_000_000),
            ),
            "déclaration de r1",
        );
        let banc = Banc {
            sim,
            magasin,
            schema: schema(),
            profil,
            ids,
            ctx: Arc::new(Ctx::default()),
            horloge: AtomicU64::new(1),
        };
        banc.synchroniser_sur(&sim_sync).await;
        sim_sync.arreter().await;
        banc
    }

    fn id(&self) -> IdEquipement {
        ok(IdEquipement::nouveau("r1"), "identifiant")
    }

    fn horodatage(&self) -> Horodatage {
        Horodatage(1_700_000_000_000 + self.horloge.fetch_add(1, Ordering::Relaxed))
    }

    fn equipement(&self) -> Equipement {
        present(
            ok(
                Inventaire::sur(self.magasin).obtenir(&self.id()),
                "obtenir r1",
            ),
            "r1",
        )
    }

    fn cible_de(&self, sim: &PoigneeSimulateur) -> CibleSsh {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.ids.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.ids.mot_de_passe.clone())),
            VerificationHote::Empreinte(sim.empreinte_cle_hote()),
        );
        cible.port = sim.adresse().port();
        cible
    }

    fn connecteur(&self) -> ConnecteurNetconf {
        ConnecteurNetconf::pour_profil(self.profil.clone())
    }

    /// Session ordinaire (non espionnée) sur le simulateur de test.
    async fn session(&self) -> ClientNetconf {
        ok(
            self.connecteur()
                .ouvrir(&self.cible_de(self.sim), None)
                .await,
            "ouverture de la session",
        )
    }

    fn reglages(&self) -> ReglagesEffectifs {
        let capacites = ok(
            Capacites::depuis_uris(&self.sim.capacites()),
            "capacités du simulateur",
        );
        ok(self.profil.reglages_effectifs(&capacites), "réglages")
    }

    /// `sync-from` de `r1` depuis `sim` (la copie devient la config de ce simulateur).
    async fn synchroniser_sur(&self, sim: &PoigneeSimulateur) {
        let mut session = ok(
            self.connecteur().ouvrir(&self.cible_de(sim), None).await,
            "session de synchronisation",
        );
        ok(
            synchroniser_sur_session(
                &mut session,
                &self.equipement(),
                None,
                &self.schema,
                self.magasin,
                "alice",
                self.horodatage(),
            )
            .await,
            "synchronisation",
        );
        let _ = session.fermer().await;
    }

    /// `sync-from` depuis le simulateur de test ; rend `true` si la copie n'a pas changé.
    async fn resynchroniser(&self) -> bool {
        let mut session = self.session().await;
        let rapport = ok(
            synchroniser_sur_session(
                &mut session,
                &self.equipement(),
                None,
                &self.schema,
                self.magasin,
                "alice",
                self.horodatage(),
            )
            .await,
            "nouvelle synchronisation",
        );
        let _ = session.fermer().await;
        rapport.inchange
    }

    fn copie(&self) -> ConfigStockee {
        present(
            ok(
                self.magasin.lire_config(&self.id(), &self.schema),
                "lire la config",
            ),
            "copie de r1",
        )
    }

    fn etat(&self) -> Etat {
        Etat {
            version: ok(
                self.magasin.lire_config(&self.id(), &self.schema),
                "lire la config",
            )
            .map(|c| c.version),
            commits: ok(self.magasin.journal(&FiltreJournal::default()), "journal").len(),
        }
    }

    /// Marques de transaction du journal, de la plus récente à la plus ancienne.
    fn marques(&self) -> Vec<MarqueTransaction> {
        ok(self.magasin.journal(&FiltreJournal::default()), "journal")
            .iter()
            .filter_map(|c| analyser_message(&c.message))
            .collect()
    }

    /// Config voulue (un `<data>`) décodée.
    fn arbre(&self, racine: &NoeudXml) -> ArbreDonnees {
        arbre_de(&self.schema, racine)
    }

    /// Config courante du simulateur de test (racines `conf`).
    fn arbre_sim(&self) -> ArbreDonnees {
        arbre_de(&self.schema, &self.sim.config(Datastore::Running))
    }

    fn plan_vers(&self, voulue: &NoeudXml) -> Plan {
        let copie = self.copie();
        ok(
            calculer_plan(&self.id(), &copie, &self.arbre(voulue), &self.reglages()),
            "calcul du plan",
        )
    }

    fn options(&self, auteur: &str, message: &str) -> OptionsApplication {
        OptionsApplication::nouvelles(
            auteur,
            message,
            self.horodatage(),
            Arc::clone(&self.schema),
            self.reglages(),
        )
    }

    async fn appliquer(&self, plan: &Plan) -> Result<RapportApplication, ErreurTxn> {
        self.appliquer_avec(plan, &self.options("alice", "j1"))
            .await
    }

    async fn appliquer_avec(
        &self,
        plan: &Plan,
        options: &OptionsApplication,
    ) -> Result<RapportApplication, ErreurTxn> {
        if let Ok(mut ops) = self.ctx.ops.lock() {
            ops.clear();
        }
        if let Ok(mut ops) = self.ctx.ops_ds.lock() {
            ops.clear();
        }
        self.ctx.lectures.store(0, Ordering::SeqCst);
        let connecteur = Espionneur {
            inner: self.connecteur(),
            ctx: Arc::clone(&self.ctx),
        };
        appliquer_plan(plan, &connecteur, &self.equipement(), self.magasin, options).await
    }

    /// Opérations de la dernière application avec leur datastore (`lock:candidate`,
    /// `validate:candidate`, `get-config:running`...), `commit` sans datastore.
    fn ops_ds(&self) -> Vec<String> {
        self.ctx
            .ops_ds
            .lock()
            .map(|o| o.clone())
            .unwrap_or_default()
    }

    /// Opérations envoyées par la dernière application, sans le `close-session` final.
    fn ops(&self) -> Vec<String> {
        let mut ops = self.ctx.ops.lock().map(|o| o.clone()).unwrap_or_default();
        if ops.last().map(String::as_str) == Some("close-session") {
            ops.pop();
        }
        ops
    }

    /// Opérations reçues par le simulateur (le `<hello>` en premier), `validate` absent : le
    /// simulateur ne l'a jamais reçu.
    fn ops_sim(&self) -> Vec<String> {
        self.sim
            .journal()
            .into_iter()
            .filter(|m| matches!(m.sens, Sens::Recu))
            .map(|m| nom_operation(&m.xml))
            .collect()
    }

    /// Écrit un commit sans changement (marqueur fabriqué à la main).
    fn marqueur(&self, message: &str) -> NumeroCommit {
        ok(
            self.magasin.valider_commit(NouveauCommit {
                auteur: "alice".to_owned(),
                message: message.to_owned(),
                horodatage: self.horodatage(),
                changements: Vec::new(),
            }),
            "marqueur",
        )
    }
}

/// Opérations attendues d'un plan : celles des étapes, avec la relecture (`get-config`) insérée
/// juste après le point d'effet, avant les `unlock`.
fn ops_du_plan(plan: &Plan) -> Vec<String> {
    let mut ops: Vec<String> = plan
        .etapes
        .iter()
        .map(|e| e.operation_netconf().to_owned())
        .collect();
    let point = plan.etapes.iter().position(|e| {
        matches!(
            e,
            nos_txn::plan::EtapePlan::ValiderCandidat
                | nos_txn::plan::EtapePlan::Editer(IdDatastore::Running)
        )
    });
    if let Some(i) = point {
        ops.insert(i + 1, "get-config".to_owned());
    }
    ops
}

// ---------------------------------------------------------------------------------------
// Capture des événements `tracing` (couche écrite ici)
// ---------------------------------------------------------------------------------------

/// Un événement vu par la capture.
#[derive(Clone, Debug)]
struct EvenementVu {
    niveau: tracing::Level,
    champs: BTreeMap<String, String>,
}

#[derive(Default)]
struct EtatCapture {
    evenements: Mutex<Vec<EvenementVu>>,
}

impl EtatCapture {
    fn evenements(&self) -> Vec<EvenementVu> {
        self.evenements
            .lock()
            .map(|e| e.clone())
            .unwrap_or_default()
    }
}

struct Visiteur<'a>(&'a mut BTreeMap<String, String>);

impl tracing::field::Visit for Visiteur<'_> {
    fn record_debug(&mut self, champ: &tracing::field::Field, valeur: &dyn std::fmt::Debug) {
        self.0
            .insert(champ.name().to_owned(), format!("{valeur:?}"));
    }

    fn record_str(&mut self, champ: &tracing::field::Field, valeur: &str) {
        self.0.insert(champ.name().to_owned(), valeur.to_owned());
    }
}

struct CaptureLayer(Arc<EtatCapture>);

impl<S> tracing_subscriber::Layer<S> for CaptureLayer
where
    S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>,
{
    fn on_event(
        &self,
        evenement: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut champs = BTreeMap::new();
        evenement.record(&mut Visiteur(&mut champs));
        if let Ok(mut evenements) = self.0.evenements.lock() {
            evenements.push(EvenementVu {
                niveau: *evenement.metadata().level(),
                champs,
            });
        }
    }
}

/// Installe la capture pour le fil courant (les tests utilisent le moteur à un seul fil) ; la
/// capture s'arrête quand la garde est détruite.
fn installer_capture() -> (Arc<EtatCapture>, tracing::subscriber::DefaultGuard) {
    use tracing_subscriber::layer::SubscriberExt;
    let etat = Arc::new(EtatCapture::default());
    let abonne = tracing_subscriber::registry().with(CaptureLayer(Arc::clone(&etat)));
    (etat, tracing::subscriber::set_default(abonne))
}

// ---------------------------------------------------------------------------------------
// Aides propres à ces tests
// ---------------------------------------------------------------------------------------

thread_local! {
    /// Transaction d'écriture gardée ouverte par un rappel : tant qu'elle l'est, toute écriture du
    /// magasin faite dans ce fil échoue tout de suite (contrat M3, `Magasin::ecriture`).
    static BLOQUEUR: RefCell<Option<TransactionEcriture<'static>>> = const { RefCell::new(None) };
}

impl Banc {
    fn rappel_apres_commit(&self, rappel: Rappel) {
        if let Ok(mut g) = self.ctx.apres_commit.lock() {
            *g = Some(rappel);
        }
    }

    fn rappel_avant_relecture(&self, rappel: Rappel) {
        if let Ok(mut g) = self.ctx.avant_relecture.lock() {
            *g = Some(rappel);
        }
    }

    fn transactions(&self) -> Vec<TransactionInachevee> {
        ok(
            transactions_inachevees(self.magasin, Some(&self.id())),
            "transactions inachevées",
        )
    }

    fn cloturer(&self, raison: &str) -> Vec<NumeroCommit> {
        ok(
            cloturer_transactions_inachevees(
                self.magasin,
                &self.id(),
                "alice",
                self.horodatage(),
                raison,
            ),
            "clôture",
        )
    }

    /// Config du simulateur modifiée à la main (hors de l'outil), dans le périmètre du profil.
    ///
    /// Une écriture réaliste est le commit d'une autre session : elle change `running` ET
    /// `candidate`. Changer `running` seul laisserait `candidate` différent, et le simulateur
    /// refuserait `lock` sur `candidate` (RFC 6241 §7.5) avant le contrôle de synchronisation.
    fn modifier_hors_bande(&self) {
        for ds in [Datastore::Running, Datastore::Candidate] {
            self.sim.remplacer_config(
                ds,
                data(vec![conf(
                    "routeur",
                    &[
                        ("eth0", "modifiee a la main", 1500),
                        ("eth1", "fibre", 1500),
                    ],
                )]),
            );
        }
    }
}

/// L'application doit échouer : rend l'erreur.
fn echec(resultat: Result<RapportApplication, ErreurTxn>) -> ErreurTxn {
    match resultat {
        Err(e) => e,
        Ok(rapport) => panic!("un échec était attendu, reçu {rapport:?}"),
    }
}

/// L'application doit réussir : rend le numéro du commit final.
fn applique(resultat: Result<RapportApplication, ErreurTxn>) -> (RapportApplication, NumeroCommit) {
    let rapport = ok(resultat, "application");
    match rapport.resultat {
        ResultatApplication::Applique(n) => (rapport, n),
        ResultatApplication::RienAFaire => panic!("« appliqué » attendu, reçu « rien à faire »"),
    }
}

/// Étape et effet d'une `EchecEquipement`.
fn etape_et_effet(e: &ErreurTxn) -> Option<(&str, EffetSurEquipement)> {
    match e {
        ErreurTxn::EchecEquipement { etape, effet, .. } => Some((etape.as_str(), *effet)),
        _ => None,
    }
}

/// Messages attendus dans `RapportApplication::envoye` : le `<hello>`, les étapes avec la relecture
/// après le point d'effet, `close-session`.
fn messages_attendus(plan: &Plan) -> Vec<Option<EtapePlan>> {
    let mut messages: Vec<Option<EtapePlan>> = vec![None];
    let point = indice_point_effet(&plan.etapes);
    for (i, e) in plan.etapes.iter().enumerate() {
        messages.push(Some(*e));
        if point == Some(i) {
            messages.push(None);
        }
    }
    messages.push(None);
    messages
}

fn idee_texte(message: &str) -> Option<MarqueTransaction> {
    analyser_message(message)
}

// ---------------------------------------------------------------------------------------
// Tests : séquence et octets
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-2, NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_candidate_etapes_dans_l_ordre() {
    let Some(ids) = parent_ou_enfant("application_candidate_etapes_dans_l_ordre") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let (rapport, _) = applique(banc.appliquer(&plan).await);
    assert_eq!(
        banc.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "validate",
            "commit",
            "get-config",
            "unlock"
        ],
        "la relecture est avant le déverrouillage"
    );
    assert_eq!(
        banc.ops_ds(),
        [
            "lock:candidate",
            "get-config:running",
            "edit-config:candidate",
            "validate:candidate",
            "commit",
            "get-config:running",
            "unlock:candidate"
        ],
        "chaque opération vise le bon datastore"
    );
    assert!(matches!(rapport.resultat, ResultatApplication::Applique(_)));
    // `running` du simulateur a pris la config voulue
    assert!(
        ok(
            comparer(&banc.arbre_sim(), &plan.voulue, plan.mode_defauts),
            "comparaison"
        )
        .est_vide()
    );
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_running_une_etape() {
    let Some(ids) = parent_ou_enfant("application_running_une_etape") else {
        return;
    };
    let banc = Banc::creer(ids, Params::running(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    applique(banc.appliquer(&plan).await);
    assert_eq!(banc.ops(), ["get-config", "edit-config", "get-config"]);
    assert!(!banc.ops_sim().contains(&"lock".to_owned()), "aucun lock");
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_octets_identiques_au_plan() {
    let Some(ids) = parent_ou_enfant("application_octets_identiques_au_plan") else {
        return;
    };
    // profil sans `validate` : le simulateur ne le connait pas, `envoye` ne le contiendrait pas
    let banc = Banc::creer(ids, Params::candidate(config_depart()).sans_validate()).await;
    let plan = banc.plan_vers(&config_voulue());
    assert!(!plan.charge.is_empty());
    let (rapport, _) = applique(banc.appliquer(&plan).await);

    let editions: Vec<_> = banc
        .sim
        .journal()
        .into_iter()
        .filter(|m| matches!(m.sens, Sens::Recu) && nom_operation(&m.xml) == "edit-config")
        .collect();
    assert_eq!(editions.len(), 1, "un seul edit-config");
    assert!(
        contient_octets(&editions[0].octets, &plan.charge),
        "les octets du plan sont dans l'edit-config reçu"
    );
    assert_eq!(banc.ops(), ops_du_plan(&plan));
    let etapes: Vec<Option<EtapePlan>> = rapport.envoye.iter().map(|m| m.etape).collect();
    assert_eq!(etapes, messages_attendus(&plan));
    let edit = rapport.envoye.iter().find(|m| {
        m.etape
            .is_some_and(|e| e.operation_netconf() == "edit-config")
    });
    assert!(edit.is_some_and(|m| contient_octets(&m.octets, &plan.charge)));
}

// exigence: NSO-TXN-DRYRUN-01
#[tokio::test]
async fn application_plan_vide_rien_envoye() {
    let Some(ids) = parent_ou_enfant("application_plan_vide_rien_envoye") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_depart());
    assert!(plan.est_vide());
    let avant = banc.etat();
    let rapport = ok(banc.appliquer(&plan).await, "application d'un plan vide");
    assert_eq!(rapport.resultat, ResultatApplication::RienAFaire);
    assert!(banc.sim.journal().is_empty(), "aucune connexion");
    assert_eq!(banc.etat(), avant, "aucun commit, pas même un marqueur");
}

// exigence: BRIEF-SIG-1, NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_plan_perime() {
    let Some(ids) = parent_ou_enfant("application_plan_perime") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    banc.modifier_hors_bande();
    assert!(!banc.resynchroniser().await, "la copie a changé");
    let version = banc.copie().version;
    banc.sim.vider_journal();
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(&e, ErreurTxn::PlanPerime { actuelle, .. } if *actuelle == Some(version)),
        "plan périmé : {e:?}"
    );
    assert!(banc.sim.journal().is_empty(), "aucune connexion");
    assert_eq!(banc.etat(), avant, "aucun commit, pas même un marqueur");
}

// ---------------------------------------------------------------------------------------
// Tests : échecs d'étape
// ---------------------------------------------------------------------------------------

// exigence: RFC6241-8.3.4.1-MUST-1, RFC6241-7.6-MUST-1
#[tokio::test]
async fn application_erreur_edit_config() {
    let Some(ids) = parent_ou_enfant("application_erreur_edit_config") else {
        return;
    };
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("edit-config", Repetition::Toujours)]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("envoi", EffetSurEquipement::Inchange))
    );
    assert_eq!(e.etiquette_rpc(), Some("invalid-value"));
    assert_eq!(
        banc.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "discard-changes",
            "unlock"
        ]
    );
    let apres = banc.etat();
    assert_eq!(apres.version, avant.version, "aucun commit de config");
    assert_eq!(
        apres.commits,
        avant.commits + 2,
        "marqueur de début et clôture"
    );
    let marques = banc.marques();
    assert!(matches!(&marques[0].genre, GenreMarque::Echec { effet } if effet == "inchange"));
    assert!(matches!(marques[1].genre, GenreMarque::Debut { .. }));
    assert_eq!(marques[0].id, marques[1].id);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_erreur_validate() {
    let Some(ids) = parent_ou_enfant("application_erreur_validate") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    banc.ctx.valider_refuse.store(true, Ordering::SeqCst);
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("validation", EffetSurEquipement::Inchange))
    );
    assert_eq!(
        banc.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "validate",
            "discard-changes",
            "unlock"
        ]
    );
    assert!(!banc.ops().contains(&"commit".to_owned()), "pas de commit");
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
}

// exigence: RFC6241-8.3.4.1-MUST-1
#[tokio::test]
async fn application_erreur_commit() {
    let Some(ids) = parent_ou_enfant("application_erreur_commit") else {
        return;
    };
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("commit", Repetition::Toujours)]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let running_avant = banc.sim.config(Datastore::Running).serialiser();
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("commit", EffetSurEquipement::Inchange))
    );
    assert_eq!(
        banc.sim.config(Datastore::Running).serialiser(),
        running_avant,
        "running inchangé"
    );
    assert_eq!(
        banc.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "validate",
            "commit",
            "discard-changes",
            "unlock"
        ]
    );
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
}

// exigence: RFC6241-7.5-MUST-1
#[tokio::test]
async fn application_verrou_refuse() {
    let Some(ids) = parent_ou_enfant("application_verrou_refuse") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let mut autre = banc.session().await;
    ok(
        autre.verrouiller(IdDatastore::Candidate).await,
        "verrou de l'autre session",
    );
    banc.sim.vider_journal();
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("verrou", EffetSurEquipement::Inchange))
    );
    assert_eq!(banc.ops(), ["lock"], "pas d'unlock pour le lock refusé");
    assert!(!banc.ops_sim().contains(&"edit-config".to_owned()));
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    let _ = autre.fermer().await;
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_verification_echouee() {
    let Some(ids) = parent_ou_enfant("application_verification_echouee") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    // l'équipement accepte puis laisse une feuille de côté : la relecture ne lui ressemble pas
    let sim = banc.sim;
    let perdue = data(vec![conf(
        "routeur",
        &[
            ("eth0", "ignoree", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )]);
    banc.rappel_apres_commit(Arc::new(move || {
        sim.remplacer_config(Datastore::Running, perdue.clone());
    }));
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(&e, ErreurTxn::VerificationEchouee { difference, .. } if difference.changements().len() == 1),
        "vérification échouée : {e:?}"
    );
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Modifie);
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    let marques = banc.marques();
    assert!(matches!(&marques[0].genre, GenreMarque::Echec { effet } if effet == "modifie"));
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_equipement_injoignable() {
    let Some(ids) = parent_ou_enfant("application_equipement_injoignable") else {
        return;
    };
    let params = Params::candidate(config_depart()).avec_pannes(vec![Panne {
        declencheur: Declencheur::Toujours,
        effet: Effet::RefuserConnexion,
        repetition: Repetition::Toujours,
    }]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("connexion", EffetSurEquipement::Inchange))
    );
    let apres = banc.etat();
    assert_eq!(apres.version, avant.version, "aucun commit de config");
    assert_eq!(apres.commits, avant.commits + 2, "marqueur puis clôture");
    let marques = banc.marques();
    assert!(matches!(&marques[0].genre, GenreMarque::Echec { effet } if effet == "inchange"));
    assert!(matches!(marques[1].genre, GenreMarque::Debut { .. }));
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_delai_depasse() {
    let Some(ids) = parent_ou_enfant("application_delai_depasse") else {
        return;
    };
    let banc = Banc::creer(ids, delai_sur_commit()).await;
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(
            &e,
            ErreurTxn::EchecEquipement { etape, effet, source, .. }
                if etape == "commit"
                    && *effet == EffetSurEquipement::Incertain
                    && matches!(**source, ErreurConnexion::DelaiDepasse { .. })
        ),
        "délai dépassé au commit : {e:?}"
    );
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    let marques = banc.marques();
    assert!(matches!(&marques[0].genre, GenreMarque::Echec { effet } if effet == "incertain"));
}

/// Banc dont le simulateur ne répond jamais au `commit` (une fois), délai de réponse de 2 s.
fn delai_sur_commit() -> Params {
    Params::candidate(config_depart())
        .avec_pannes(vec![Panne {
            declencheur: Declencheur::Operation("commit".to_owned()),
            effet: Effet::Muet,
            repetition: Repetition::UneFois,
        }])
        .avec_delai(2)
}

// ---------------------------------------------------------------------------------------
// Tests : succès, historique, détection d'écart
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[tokio::test]
async fn application_historique_complet() {
    let Some(ids) = parent_ou_enfant("application_historique_complet") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let n0 = banc.copie().version;
    let (rapport, n) = applique(
        banc.appliquer_avec(&plan, &banc.options("alice", "j1"))
            .await,
    );
    assert_eq!(
        n,
        NumeroCommit(n0.0 + 2),
        "le marqueur de début prend n + 1"
    );
    assert_eq!(banc.copie().version, n);
    assert_eq!(rapport.id, plan.id);

    let journal = ok(banc.magasin.journal(&FiltreJournal::default()), "journal");
    let dernier = &journal[0];
    assert_eq!(dernier.numero, n);
    assert_eq!(dernier.auteur, "alice");
    assert!(dernier.equipements.contains(&banc.id()));
    assert!(dernier.message.starts_with("j1"), "{}", dernier.message);
    assert!(
        dernier
            .message
            .trim_end()
            .ends_with(&format!("transaction {}", rapport.id)),
        "{}",
        dernier.message
    );
    let marque = present(idee_texte(&dernier.message), "marque de transaction");
    assert_eq!(marque.id, rapport.id);
    assert_eq!(marque.genre, GenreMarque::Succes);

    // la config à cette version = la relecture = la config voulue
    let version = present(
        ok(
            banc.magasin.lire_version(&banc.id(), n, &banc.schema),
            "lire la version",
        ),
        "config à la version n",
    );
    let mut session = banc.session().await;
    let relue = ok(
        lire_config_equipement(&banc.id(), &mut session, &banc.reglages(), &banc.schema).await,
        "relecture",
    );
    let _ = session.fermer().await;
    assert!(version == relue, "version enregistrée = relecture");
    assert!(
        ok(
            comparer(&relue, &plan.voulue, plan.mode_defauts),
            "comparaison"
        )
        .est_vide(),
        "relecture = config voulue"
    );
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_deux_plans_successifs() {
    let Some(ids) = parent_ou_enfant("application_deux_plans_successifs") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let n0 = banc.copie().version;
    let plan1 = banc.plan_vers(&config_voulue());
    let (_, n1) = applique(banc.appliquer(&plan1).await);
    let plan2 = banc.plan_vers(&config_voulue_bis());
    assert_eq!(
        plan2.version_base, n1,
        "le second plan part de la version n + 2"
    );
    let (_, n2) = applique(banc.appliquer(&plan2).await);
    assert_eq!(n1, NumeroCommit(n0.0 + 2));
    assert_eq!(n2, NumeroCommit(n0.0 + 4));
}

// exigence: BRIEF-SIG-1
#[tokio::test]
async fn application_puis_ecarts_en_phase() {
    let Some(ids) = parent_ou_enfant("application_puis_ecarts_en_phase") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    applique(banc.appliquer(&plan).await);
    let mut session = banc.session().await;
    let rapport = ok(
        verifier_ecarts_sur_session(
            &mut session,
            &banc.equipement(),
            Some(&banc.reglages()),
            &banc.schema,
            banc.magasin,
        )
        .await,
        "détection d'écart",
    );
    let _ = session.fermer().await;
    assert!(rapport.en_phase(), "en phase après l'application");
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_hors_synchro() {
    let Some(ids) = parent_ou_enfant("application_hors_synchro") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    banc.modifier_hors_bande();
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(&e, ErreurTxn::HorsSynchro { difference, .. } if difference.changements().len() == 1),
        "hors synchro : {e:?}"
    );
    assert_eq!(banc.ops(), ["lock", "get-config", "unlock"]);
    let recus = banc.ops_sim();
    assert!(!recus.contains(&"edit-config".to_owned()));
    assert!(!recus.contains(&"commit".to_owned()));
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
}

// ---------------------------------------------------------------------------------------
// Tests : transactions à résoudre
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_transaction_inachevee() {
    let Some(ids) = parent_ou_enfant("application_transaction_inachevee") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let id = IdTransaction::nouveau();
    banc.marqueur(&message_debut(id, &banc.id(), &plan.empreinte));
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(&e, ErreurTxn::TransactionInachevee { transaction, .. } if *transaction == id),
        "transaction inachevée : {e:?}"
    );
    assert!(banc.sim.journal().is_empty(), "aucune connexion");
    assert_eq!(banc.etat(), avant, "aucun nouveau commit");
    let en_cours = banc.transactions();
    assert_eq!(en_cours.len(), 1);
    assert_eq!(en_cours[0].etat, EtatTransaction::Ouverte);

    // clôture explicite : l'application redevient possible
    assert_eq!(banc.cloturer("acquittement").len(), 1);
    applique(banc.appliquer(&plan).await);

    // sync-from (inchangé) puis clôture : même résultat
    let plan2 = banc.plan_vers(&config_voulue_bis());
    banc.marqueur(&message_debut(
        IdTransaction::nouveau(),
        &banc.id(),
        &plan2.empreinte,
    ));
    assert!(banc.resynchroniser().await, "équipement et copie d'accord");
    assert_eq!(banc.cloturer("sync-from r1").len(), 1);
    applique(banc.appliquer(&plan2).await);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_marqueur_ecriture_refusee() {
    let Some(ids) = parent_ou_enfant("application_marqueur_ecriture_refusee") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    // une écriture ouverte dans ce fil : toute écriture du magasin échoue tout de suite
    let bloc = ok(banc.magasin.ecriture(), "transaction d'écriture");
    let e = echec(banc.appliquer(&plan).await);
    drop(bloc);
    assert!(matches!(e, ErreurTxn::Stockage(_)), "stockage : {e:?}");
    assert!(
        banc.sim.journal().is_empty(),
        "rien envoyé au simulateur (aucune connexion)"
    );
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_application_non_verifiee() {
    let Some(ids) = parent_ou_enfant("application_application_non_verifiee") else {
        return;
    };
    // le simulateur reçoit lock, get-config, edit-config, commit (validate est joué par l'espion) :
    // la relecture est le cinquième RPC, celui qui déclenche la coupure
    let params = Params::candidate(config_depart()).avec_pannes(vec![Panne {
        declencheur: Declencheur::ApresMessages(4),
        effet: Effet::CouperConnexion,
        repetition: Repetition::UneFois,
    }]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(e, ErreurTxn::ApplicationNonVerifiee { .. }),
        "application non vérifiée : {e:?}"
    );
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Modifie);
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    let marques = banc.marques();
    assert!(matches!(&marques[0].genre, GenreMarque::Echec { effet } if effet == "modifie"));
    let a_resoudre = banc.transactions();
    assert_eq!(a_resoudre.len(), 1, "la transaction reste à résoudre");
    assert_eq!(a_resoudre[0].etat, EtatTransaction::EchecModifie);
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_copie_non_enregistree() {
    let Some(ids) = parent_ou_enfant("application_copie_non_enregistree") else {
        return;
    };
    // (a) une autre écriture passe entre la lecture de la copie et le commit final : BaseObsolete
    let banc = Banc::creer(ids.clone(), Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let a = banc.copie();
    let concurrent = banc.arbre(&data(vec![conf("routeur", &[("eth0", "concurrent", 1)])]));
    let difference = ok(diff(&a.arbre, &concurrent), "diff");
    let magasin = banc.magasin;
    let id = banc.id();
    let base = a.version;
    banc.rappel_avant_relecture(Arc::new(move || {
        let _ = magasin.valider_commit(NouveauCommit {
            auteur: "bob".to_owned(),
            message: "concurrent".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Config {
                equipement: id.clone(),
                base: Some(base),
                difference: difference.clone(),
            }],
        });
    }));
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(&e, ErreurTxn::CopieNonEnregistree { source, .. }
            if matches!(**source, ErreurStockage::BaseObsolete { .. })),
        "copie non enregistrée : {e:?}"
    );
    assert!(e.copie_certainement_inchangee());
    assert!(
        ok(
            comparer(&banc.arbre_sim(), &plan.voulue, plan.mode_defauts),
            "comparaison"
        )
        .est_vide(),
        "l'équipement est modifié"
    );
    assert!(
        banc.copie().arbre == concurrent,
        "la copie n'a pas de version intermédiaire"
    );

    // (b) le magasin échoue au commit final (écriture bloquée dans ce fil) : erreur d'entrée-sortie
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let a = banc.copie();
    let magasin = banc.magasin;
    banc.rappel_avant_relecture(Arc::new(move || {
        BLOQUEUR.with(|b| *b.borrow_mut() = magasin.ecriture().ok());
    }));
    let e = echec(banc.appliquer(&plan).await);
    BLOQUEUR.with(|b| drop(b.borrow_mut().take()));
    assert!(
        matches!(e, ErreurTxn::CopieNonEnregistree { .. }),
        "copie non enregistrée : {e:?}"
    );
    assert!(
        !e.copie_certainement_inchangee(),
        "une erreur du moteur laisse la copie à relire"
    );
    let apres = banc.copie();
    assert_eq!(apres.version, a.version);
    assert!(apres.arbre == a.arbre, "la copie est celle d'avant");
    assert!(
        ok(
            comparer(&banc.arbre_sim(), &plan.voulue, plan.mode_defauts),
            "comparaison"
        )
        .est_vide(),
        "l'équipement est modifié"
    );
}

// exigence: RFC6241-7.6-MUST-1
#[tokio::test]
async fn application_unlock_echoue_apres_relecture() {
    let Some(ids) = parent_ou_enfant("application_unlock_echoue_apres_relecture") else {
        return;
    };
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("unlock", Repetition::Toujours)]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let (rapport, n) = applique(banc.appliquer(&plan).await);
    assert!(
        !rapport.avertissements.is_empty(),
        "succès avec avertissement"
    );
    assert_eq!(banc.copie().version, n, "la copie est écrite");
    assert!(banc.copie().arbre == banc.arbre_sim());
}

// ---------------------------------------------------------------------------------------
// Tests : fonctions pures
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-03
#[test]
fn application_pour_echec_table() {
    use EtapePlan::*;
    use IdDatastore::{Candidate, Running};
    let rpc = ErreurConnexion::Rpc {
        equipement: "r1".to_owned(),
        erreurs: Vec::new(),
    };
    let candidat = [
        Verrouiller(Candidate),
        ControlerSynchro,
        Editer(Candidate),
        Valider(Candidate),
        ValiderCandidat,
        Deverrouiller(Candidate),
    ];
    let sur_running = [Verrouiller(Running), ControlerSynchro, Editer(Running)];
    let sans_effet = [ControlerSynchro];
    let delai = ErreurConnexion::DelaiDepasse {
        operation: "commit".to_owned(),
        duree: Duration::from_secs(2),
    };
    let coupure = ErreurConnexion::Reseau {
        hote: "r1".to_owned(),
        message: "connexion coupée".to_owned(),
    };
    let trame = ErreurConnexion::TrameInvalide {
        raison: "trame".to_owned(),
    };
    let illisible = ErreurConnexion::XmlInvalide {
        raison: "réponse illisible".to_owned(),
    };
    let capacite = ErreurConnexion::CapaciteAbsente {
        capacite: "candidate".to_owned(),
    };
    let refusee = ErreurConnexion::OperationRefusee {
        raison: "refus".to_owned(),
    };
    let fermee = ErreurConnexion::SessionFermee;

    // indice hors plan, pas de point d'effet
    assert_eq!(
        EffetSurEquipement::pour_echec(&candidat, 99, &rpc),
        EffetSurEquipement::Inchange
    );
    assert_eq!(
        EffetSurEquipement::pour_echec(&sans_effet, 0, &coupure),
        EffetSurEquipement::Inchange
    );
    // avant le point d'effet
    for i in 0..4 {
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, i, &rpc),
            EffetSurEquipement::Inchange,
            "indice {i}"
        );
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, i, &coupure),
            EffetSurEquipement::Inchange,
            "indice {i}, coupure"
        );
    }
    // au point d'effet, rien n'est parti
    for cause in [&capacite, &refusee, &fermee] {
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, 4, cause),
            EffetSurEquipement::Inchange
        );
    }
    // commit refusé par une <rpc-error>
    assert_eq!(
        EffetSurEquipement::pour_echec(&candidat, 4, &rpc),
        EffetSurEquipement::Inchange
    );
    // commit sans réponse exploitable
    for cause in [&delai, &coupure, &trame, &illisible] {
        assert_eq!(
            EffetSurEquipement::pour_echec(&candidat, 4, cause),
            EffetSurEquipement::Incertain
        );
    }
    // edit-config sur running
    assert_eq!(
        EffetSurEquipement::pour_echec(&sur_running, 2, &rpc),
        EffetSurEquipement::Incertain
    );
    assert_eq!(
        EffetSurEquipement::pour_echec(&sur_running, 2, &coupure),
        EffetSurEquipement::Incertain
    );
    assert_eq!(
        EffetSurEquipement::pour_echec(&sur_running, 1, &rpc),
        EffetSurEquipement::Inchange
    );
    // après le point d'effet
    assert_eq!(
        EffetSurEquipement::pour_echec(&candidat, 5, &rpc),
        EffetSurEquipement::Modifie
    );
    assert_eq!(
        EffetSurEquipement::pour_echec(&candidat, 5, &coupure),
        EffetSurEquipement::Modifie
    );
}

// exigence: RFC6241-7.6-MUST-1
#[test]
fn application_nettoyage_apres_echec_table() {
    use EtapePlan::*;
    use IdDatastore::{Candidate, Running};
    use Nettoyage::{Abandonner, Deverrouiller as Rendre};
    // candidate, verrou, validate
    let a = [
        Verrouiller(Candidate),
        ControlerSynchro,
        Editer(Candidate),
        Valider(Candidate),
        ValiderCandidat,
        Deverrouiller(Candidate),
    ];
    assert_eq!(nettoyage_apres_echec(&a, 0), vec![], "le lock a échoué");
    assert_eq!(nettoyage_apres_echec(&a, 1), vec![Rendre(Candidate)]);
    for i in 2..5 {
        assert_eq!(
            nettoyage_apres_echec(&a, i),
            vec![Abandonner, Rendre(Candidate)],
            "indice {i}"
        );
    }
    assert_eq!(nettoyage_apres_echec(&a, 6), vec![], "indice hors plan");
    // candidate, verrou, sans validate
    let b = [
        Verrouiller(Candidate),
        ControlerSynchro,
        Editer(Candidate),
        ValiderCandidat,
        Deverrouiller(Candidate),
    ];
    assert_eq!(nettoyage_apres_echec(&b, 1), vec![Rendre(Candidate)]);
    assert_eq!(
        nettoyage_apres_echec(&b, 2),
        vec![Abandonner, Rendre(Candidate)]
    );
    assert_eq!(
        nettoyage_apres_echec(&b, 3),
        vec![Abandonner, Rendre(Candidate)]
    );
    // running, verrou : rien à abandonner
    let c = [
        Verrouiller(Running),
        ControlerSynchro,
        Editer(Running),
        Deverrouiller(Running),
    ];
    assert_eq!(nettoyage_apres_echec(&c, 0), vec![]);
    assert_eq!(nettoyage_apres_echec(&c, 1), vec![Rendre(Running)]);
    assert_eq!(nettoyage_apres_echec(&c, 2), vec![Rendre(Running)]);
    assert_eq!(nettoyage_apres_echec(&c, 4), vec![]);
    // running, sans verrou : rien à rendre
    let d = [ControlerSynchro, Editer(Running)];
    for i in 0..3 {
        assert_eq!(nettoyage_apres_echec(&d, i), vec![], "indice {i}");
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn application_debug_verification_sans_valeur() {
    let schema = schema();
    let a = arbre_de(
        &schema,
        &data(vec![conf("routeur", &[("eth0", "SECRET-AAA", 1500)])]),
    );
    let b = arbre_de(
        &schema,
        &data(vec![conf("routeur", &[("eth0", "SECRET-BBB", 1500)])]),
    );
    let difference = ok(diff(&a, &b), "diff");
    let nombre = difference.changements().len();
    assert!(nombre >= 1);
    let r1 = ok(IdEquipement::nouveau("r1"), "identifiant");
    let erreurs = [
        ErreurTxn::VerificationEchouee {
            equipement: r1.clone(),
            difference: difference.clone(),
        },
        ErreurTxn::HorsSynchro {
            equipement: r1,
            difference,
        },
    ];
    for e in &erreurs {
        let debug = format!("{e:?}");
        assert!(debug.contains(&format!("changements: {nombre}")), "{debug}");
        assert!(
            !debug.contains("SECRET"),
            "valeur de config dans Debug : {debug}"
        );
        let affiche = e.to_string();
        assert!(
            !affiche.contains("SECRET"),
            "valeur dans Display : {affiche}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Tests : transactions à résoudre (suite)
// ---------------------------------------------------------------------------------------

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_abandon_du_futur_apres_commit() {
    let Some(ids) = parent_ou_enfant("application_abandon_du_futur_apres_commit") else {
        return;
    };
    let (capture, _garde) = installer_capture();
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    banc.ctx.figer_apres_commit.store(true, Ordering::SeqCst);
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let commit_envoye = async {
        while !banc.ctx.commit_envoye.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::select! {
        resultat = banc.appliquer(&plan) => panic!("l'application ne devait pas finir : {:?}", resultat.is_ok()),
        () = commit_envoye => {}
    }
    // le futur d'appliquer_plan est abandonné ici (fin du `select!`)
    let evenements = capture.evenements();
    assert!(
        evenements.iter().any(|e| e.niveau == tracing::Level::ERROR
            && e.champs.get("effet").map(String::as_str) == Some("incertain")),
        "un événement ERROR avec effet=incertain : {evenements:?}"
    );
    let en_cours = banc.transactions();
    assert_eq!(en_cours.len(), 1);
    assert_eq!(en_cours[0].etat, EtatTransaction::Ouverte);
    assert!(
        matches!(banc.marques()[0].genre, GenreMarque::Debut { .. }),
        "aucune clôture écrite"
    );
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_cloture_explicite() {
    let Some(ids) = parent_ou_enfant("application_cloture_explicite") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let cas = [
        (None, EtatTransaction::Ouverte),
        (
            Some(EffetSurEquipement::Incertain),
            EtatTransaction::EchecIncertain,
        ),
        (
            Some(EffetSurEquipement::Modifie),
            EtatTransaction::EchecModifie,
        ),
    ];
    for (effet, etat) in cas {
        let id = IdTransaction::nouveau();
        banc.marqueur(&message_debut(id, &banc.id(), &plan.empreinte));
        if let Some(effet) = effet {
            banc.marqueur(&message_echec(id, effet));
        }
        let en_cours = banc.transactions();
        assert_eq!(en_cours.len(), 1, "{etat:?}");
        assert_eq!(en_cours[0].id, id);
        assert_eq!(en_cours[0].etat, etat);
        let avant = banc.etat().commits;
        let commits = banc.cloturer("acquittement");
        assert_eq!(commits.len(), 1, "{etat:?}");
        let journal = ok(banc.magasin.journal(&FiltreJournal::default()), "journal");
        assert_eq!(journal[0].numero, commits[0], "numéros rendus");
        let marque = present(idee_texte(&journal[0].message), "marque de clôture");
        assert_eq!(marque.id, id);
        assert_eq!(
            marque.genre,
            GenreMarque::Cloture {
                raison: "acquittement".to_owned()
            }
        );
        assert_eq!(banc.etat().commits, avant + 1);
        assert!(banc.transactions().is_empty(), "{etat:?} est close");
    }
    let avant = banc.etat();
    assert!(banc.cloturer("acquittement").is_empty(), "idempotente");
    assert_eq!(banc.etat(), avant, "aucun commit au deuxième appel");
    applique(banc.appliquer(&plan).await);
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_remede_sync_from_identique() {
    let Some(ids) = parent_ou_enfant("application_remede_sync_from_identique") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let id = IdTransaction::nouveau();
    banc.marqueur(&message_debut(id, &banc.id(), &plan.empreinte));
    banc.marqueur(&message_echec(id, EffetSurEquipement::Incertain));
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        e.to_string().contains("sync-from"),
        "le remède dit par l'erreur : {e}"
    );
    // sync-from seul : l'équipement n'a pas changé, mais rien n'est clos
    assert!(banc.resynchroniser().await, "synchronisation inchangée");
    assert_eq!(banc.transactions().len(), 1, "aucun texte ne clôt");
    // sync-from puis clôture explicite
    assert_eq!(banc.cloturer("sync-from r1").len(), 1);
    assert!(banc.transactions().is_empty());
}

// exigence: NSO-TXN-ATOMIQUE-03
#[tokio::test]
async fn application_echec_incertain_reste_a_resoudre() {
    let Some(ids) = parent_ou_enfant("application_echec_incertain_reste_a_resoudre") else {
        return;
    };
    let banc = Banc::creer(ids.clone(), delai_sur_commit()).await;
    let plan = banc.plan_vers(&config_voulue());
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Incertain);
    let en_cours = banc.transactions();
    assert_eq!(en_cours.len(), 1);
    assert_eq!(en_cours[0].etat, EtatTransaction::EchecIncertain);
    let debut = banc
        .marques()
        .into_iter()
        .find(|m| matches!(m.genre, GenreMarque::Debut { .. }));
    assert_eq!(debut.map(|m| m.id), Some(en_cours[0].id));
    // un second échec, plus récent, passe en tête de la liste
    let plus_recent = IdTransaction::nouveau();
    banc.marqueur(&message_debut(plus_recent, &banc.id(), &plan.empreinte));
    banc.marqueur(&message_echec(plus_recent, EffetSurEquipement::Modifie));
    let en_cours = banc.transactions();
    assert_eq!(en_cours.len(), 2);
    assert_eq!(en_cours[0].id, plus_recent, "le plus récent en tête");
    assert_eq!(en_cours[0].etat, EtatTransaction::EchecModifie);
    assert_eq!(en_cours[1].etat, EtatTransaction::EchecIncertain);

    // un échec d'effet « inchangé » puis un succès ne laissent rien à résoudre
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("edit-config", Repetition::UneFois)]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(e.effet_sur_equipement(), EffetSurEquipement::Inchange);
    assert!(banc.transactions().is_empty(), "échec inchangé");
    applique(banc.appliquer(&plan).await);
    assert!(banc.transactions().is_empty(), "succès");
}

// exigence: RFC6241-7.6-MUST-1
#[tokio::test]
async fn application_nettoyage_echoue() {
    let Some(ids) = parent_ou_enfant("application_nettoyage_echoue") else {
        return;
    };
    // `edit-config` refusé, puis le nettoyage (`unlock`) refusé aussi
    let params = Params::candidate(config_depart()).avec_pannes(vec![
        panne_erreur_rpc("edit-config", Repetition::Toujours),
        panne_erreur_rpc("unlock", Repetition::Toujours),
    ]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let copie_avant = banc.copie();
    let avant = banc.etat();
    let (capture, _garde) = installer_capture();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("envoi", EffetSurEquipement::Inchange))
    );
    assert_eq!(
        e.etiquette_rpc(),
        Some("invalid-value"),
        "l'erreur d'origine"
    );
    assert_eq!(
        banc.ops(),
        [
            "lock",
            "get-config",
            "edit-config",
            "discard-changes",
            "unlock"
        ]
    );
    let avertissements = capture
        .evenements()
        .into_iter()
        .filter(|ev| ev.niveau == tracing::Level::WARN)
        .count();
    assert!(avertissements >= 1, "un WARN pour le nettoyage qui échoue");
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    assert!(banc.copie().arbre == copie_avant.arbre, "copie inchangée");
}

// exigence: NSO-TXN-ATOMIQUE-02
#[tokio::test]
async fn application_controle_synchro_illisible() {
    let Some(ids) = parent_ou_enfant("application_controle_synchro_illisible") else {
        return;
    };
    // le simulateur reçoit lock (normal), puis la lecture de contrôle : coupure
    let params = Params::candidate(config_depart()).avec_pannes(vec![Panne {
        declencheur: Declencheur::ApresMessages(1),
        effet: Effet::CouperConnexion,
        repetition: Repetition::UneFois,
    }]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert_eq!(
        etape_et_effet(&e),
        Some(("controle_synchro", EffetSurEquipement::Inchange))
    );
    assert!(
        !banc.ops().contains(&"edit-config".to_owned()),
        "rien envoyé"
    );
    assert_eq!(banc.etat().version, avant.version, "aucun commit de config");
    let marques = banc.marques();
    assert!(matches!(&marques[0].genre, GenreMarque::Echec { effet } if effet == "inchange"));
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_refuse_apres_echec_incertain() {
    let Some(ids) = parent_ou_enfant("application_refuse_apres_echec_incertain") else {
        return;
    };
    let banc = Banc::creer(ids, delai_sur_commit()).await;
    let plan = banc.plan_vers(&config_voulue());
    let premier = echec(banc.appliquer(&plan).await);
    assert_eq!(
        premier.effet_sur_equipement(),
        EffetSurEquipement::Incertain
    );
    let plan = banc.plan_vers(&config_voulue());
    banc.sim.vider_journal();
    let avant = banc.etat();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(e, ErreurTxn::TransactionInachevee { .. }),
        "transaction inachevée : {e:?}"
    );
    assert!(banc.sim.journal().is_empty(), "aucune connexion");
    assert_eq!(banc.etat(), avant);
    assert_eq!(banc.transactions()[0].etat, EtatTransaction::EchecIncertain);
    // la clôture explicite lève le refus (la panne du simulateur était unique)
    assert_eq!(banc.cloturer("acquittement").len(), 1);
    applique(banc.appliquer(&plan).await);
}

// exigence: NSO-TXN-HORSBANDE-01
#[tokio::test]
async fn application_refuse_apres_echec_modifie() {
    let Some(ids) = parent_ou_enfant("application_refuse_apres_echec_modifie") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let sim = banc.sim;
    let perdue = data(vec![conf(
        "routeur",
        &[
            ("eth0", "ignoree", 1500),
            ("eth1", "fibre", 1500),
            ("eth2", "backup", 1400),
        ],
    )]);
    banc.rappel_apres_commit(Arc::new(move || {
        sim.remplacer_config(Datastore::Running, perdue.clone());
    }));
    let plan = banc.plan_vers(&config_voulue());
    let premier = echec(banc.appliquer(&plan).await);
    assert!(matches!(premier, ErreurTxn::VerificationEchouee { .. }));
    banc.sim.vider_journal();
    let e = echec(banc.appliquer(&plan).await);
    assert!(
        matches!(e, ErreurTxn::TransactionInachevee { .. }),
        "transaction inachevée : {e:?}"
    );
    assert!(banc.sim.journal().is_empty(), "aucune connexion");
    assert_eq!(banc.transactions()[0].etat, EtatTransaction::EchecModifie);
    assert_eq!(banc.cloturer("acquittement").len(), 1);
    let apres = echec(banc.appliquer(&plan).await);
    assert!(
        !matches!(apres, ErreurTxn::TransactionInachevee { .. }),
        "la clôture explicite a levé le refus : {apres:?}"
    );
}
