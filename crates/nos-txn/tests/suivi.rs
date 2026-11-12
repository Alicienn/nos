//! Tests d'acceptation (WP124T) du suivi de bout en bout d'une transaction (`BRIEF-SIG-4`) : un
//! span racine `transaction` et un span enfant par étape, un identifiant unique relié à l'historique,
//! un événement `ERROR` à l'échec, aucun secret.
//!
//! Écrits contre les signatures et la documentation du contrat `nos-txn` (WP106, §5), sans lire
//! d'implémentation. Les spans et événements sont capturés par une couche `tracing-subscriber`
//! écrite dans ce fichier. Équipement d'en face : le simulateur de `nos-testkit` (SSH réel, local),
//! dans un processus enfant (les identifiants se lisent dans l'environnement ; l'édition 2024
//! interdit `set_var` sans `unsafe`) ; `validate` est joué par un espion de session (le simulateur
//! ne le connaît pas), comme dans `tests/application.rs`.
//!
//! `suivi_analyser_message_quatre_formats` lit les quatre formats dans l'historique d'une vraie
//! suite de transactions (échec, succès, clôture) plutôt que sur des textes fabriqués : la fonction
//! `analyser_message` est déjà écrite dans le squelette, un test qui ne ferait que l'appeler
//! passerait avant le code ; ce test échoue tant que `appliquer_plan` ne fonctionne pas.

use std::time::Duration;

use nos_txn::application::ResultatApplication;
use nos_txn::suivi::{GenreMarque, IdTransaction, cloturer_transactions_inachevees, message_debut};

impl Banc {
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
}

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

use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_sur_session;
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{
    ConfigStockee, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Simulateur,
};
use nos_testkit::sim_store::{NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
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
        self.ctx.noter("get-config");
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
        self.ctx.noter("edit-config");
        self.inner.editer(cible, config, options).await
    }

    async fn verrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.ctx.noter("lock");
        self.inner.verrouiller(cible).await
    }

    async fn deverrouiller(&mut self, cible: IdDatastore) -> Result<(), ErreurConnexion> {
        self.ctx.noter("unlock");
        self.inner.deverrouiller(cible).await
    }

    async fn valider(&mut self, _source: IdDatastore) -> Result<(), ErreurConnexion> {
        self.ctx.noter("validate");
        if self.ctx.valider_refuse.load(Ordering::SeqCst) {
            return Err(ErreurConnexion::Rpc {
                equipement: "r1".to_owned(),
                erreurs: vec![erreur_rpc_invalid_value()],
            });
        }
        Ok(())
    }

    async fn valider_candidat(&mut self) -> Result<(), ErreurConnexion> {
        self.ctx.noter("commit");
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
        self.ctx.noter("discard-changes");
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

    fn avec_pannes(mut self, pannes: Vec<Panne>) -> Params {
        self.pannes = pannes;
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

    fn copie(&self) -> ConfigStockee {
        present(
            ok(
                self.magasin.lire_config(&self.id(), &self.schema),
                "lire la config",
            ),
            "copie de r1",
        )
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
        self.ctx.lectures.store(0, Ordering::SeqCst);
        let connecteur = Espionneur {
            inner: self.connecteur(),
            ctx: Arc::clone(&self.ctx),
        };
        appliquer_plan(plan, &connecteur, &self.equipement(), self.magasin, options).await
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

// ---------------------------------------------------------------------------------------
// Capture des étendues et des événements `tracing` (couche écrite ici, sans dépendance de plus)
// ---------------------------------------------------------------------------------------

/// Une étendue vue par la capture.
#[derive(Clone, Debug)]
struct SpanVu {
    id: u64,
    nom: String,
    parent: Option<String>,
    champs: BTreeMap<String, String>,
    ouvert: u64,
    ferme: Option<u64>,
    debut: std::time::Instant,
    duree: Option<std::time::Duration>,
}

/// Un événement vu par la capture.
#[derive(Clone, Debug)]
struct EvenementVu {
    niveau: tracing::Level,
    span: Option<String>,
    champs: BTreeMap<String, String>,
}

#[derive(Default)]
struct EtatCapture {
    spans: Mutex<Vec<SpanVu>>,
    evenements: Mutex<Vec<EvenementVu>>,
    horloge: AtomicU64,
}

impl EtatCapture {
    fn spans(&self) -> Vec<SpanVu> {
        self.spans.lock().map(|s| s.clone()).unwrap_or_default()
    }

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
    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut champs = BTreeMap::new();
        attrs.record(&mut Visiteur(&mut champs));
        let parent = ctx
            .span(id)
            .and_then(|s| s.parent())
            .map(|p| p.name().to_owned());
        let ouvert = self.0.horloge.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut spans) = self.0.spans.lock() {
            spans.push(SpanVu {
                id: id.into_u64(),
                nom: attrs.metadata().name().to_owned(),
                parent,
                champs,
                ouvert,
                ferme: None,
                debut: std::time::Instant::now(),
                duree: None,
            });
        }
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        valeurs: &tracing::span::Record<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if let Ok(mut spans) = self.0.spans.lock()
            && let Some(s) = spans.iter_mut().find(|s| s.id == id.into_u64())
        {
            valeurs.record(&mut Visiteur(&mut s.champs));
        }
    }

    fn on_event(
        &self,
        evenement: &tracing::Event<'_>,
        ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut champs = BTreeMap::new();
        evenement.record(&mut Visiteur(&mut champs));
        let span = ctx.event_span(evenement).map(|s| s.name().to_owned());
        if let Ok(mut evenements) = self.0.evenements.lock() {
            evenements.push(EvenementVu {
                niveau: *evenement.metadata().level(),
                span,
                champs,
            });
        }
    }

    fn on_close(&self, id: tracing::span::Id, _ctx: tracing_subscriber::layer::Context<'_, S>) {
        let fin = self.0.horloge.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut spans) = self.0.spans.lock()
            && let Some(s) = spans.iter_mut().find(|s| s.id == id.into_u64())
        {
            s.ferme = Some(fin);
            s.duree = Some(s.debut.elapsed());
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

/// L'application doit réussir : rend le rapport et le numéro du commit final.
fn applique(resultat: Result<RapportApplication, ErreurTxn>) -> (RapportApplication, NumeroCommit) {
    let rapport = ok(resultat, "application");
    match rapport.resultat {
        ResultatApplication::Applique(n) => (rapport, n),
        ResultatApplication::RienAFaire => panic!("« appliqué » attendu, reçu « rien à faire »"),
    }
}

/// L'application doit échouer : rend l'erreur.
fn echec(resultat: Result<RapportApplication, ErreurTxn>) -> ErreurTxn {
    match resultat {
        Err(e) => e,
        Ok(rapport) => panic!("un échec était attendu, reçu {rapport:?}"),
    }
}

/// Étendues enfants de la racine, dans l'ordre d'ouverture.
fn enfants(capture: &EtatCapture) -> Vec<SpanVu> {
    let mut v: Vec<SpanVu> = capture
        .spans()
        .into_iter()
        .filter(|s| s.nom != "transaction")
        .collect();
    v.sort_by_key(|s| s.ouvert);
    v
}

fn racines(capture: &EtatCapture) -> Vec<SpanVu> {
    capture
        .spans()
        .into_iter()
        .filter(|s| s.nom == "transaction")
        .collect()
}

// ---------------------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-4, NSO-TXN-PROGRESSION-03
#[tokio::test]
async fn suivi_span_transaction() {
    let Some(ids) = parent_ou_enfant("suivi_span_transaction") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let (capture, _garde) = installer_capture();
    let (rapport, _) = applique(banc.appliquer(&plan).await);
    let racines = racines(&capture);
    assert_eq!(racines.len(), 1, "un seul span racine `transaction`");
    let racine = &racines[0];
    assert!(racine.parent.is_none(), "c'est la racine");
    assert_eq!(
        racine.champs.get("transaction_id"),
        Some(&rapport.id.to_string())
    );
    assert_eq!(
        racine.champs.get("equipement").map(String::as_str),
        Some("r1")
    );
    assert_eq!(
        racine.champs.get("empreinte_plan"),
        Some(&plan.empreinte.to_string())
    );
}

// exigence: NSO-TXN-ATOMIQUE-14
// exigence: NSO-TXN-PROGRESSION-01
// exigence: BRIEF-SIG-4
#[tokio::test]
async fn suivi_etapes_dans_l_ordre() {
    let Some(ids) = parent_ou_enfant("suivi_etapes_dans_l_ordre") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let (capture, _garde) = installer_capture();
    applique(banc.appliquer(&plan).await);
    let etapes = enfants(&capture);
    let noms: Vec<&str> = etapes.iter().map(|s| s.nom.as_str()).collect();
    assert_eq!(
        noms,
        [
            "controle_plan",
            "enregistrement",
            "connexion",
            "verrou",
            "controle_synchro",
            "envoi",
            "validation",
            "commit",
            "relecture",
            "deverrouillage",
            "enregistrement"
        ]
    );
    assert_eq!(noms.iter().filter(|n| **n == "connexion").count(), 1);
    assert!(
        etapes
            .iter()
            .all(|s| s.parent.as_deref() == Some("transaction")),
        "enfants de la racine"
    );
    // ouverts et fermés dans cet ordre
    let fermetures: Vec<Option<u64>> = etapes.iter().map(|s| s.ferme).collect();
    assert!(fermetures.iter().all(Option::is_some), "toutes fermées");
    assert!(
        fermetures.windows(2).all(|w| w[0] < w[1]),
        "fermées dans l'ordre d'ouverture : {fermetures:?}"
    );
}

// exigence: BRIEF-SIG-4, BRIEF-SIG-3
#[tokio::test]
async fn suivi_identifiant_unique_et_historique() {
    let Some(ids) = parent_ou_enfant("suivi_identifiant_unique_et_historique") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let (capture, _garde) = installer_capture();
    let plan1 = banc.plan_vers(&config_voulue());
    let (r1, n1) = applique(banc.appliquer(&plan1).await);
    let plan2 = banc.plan_vers(&config_voulue_bis());
    let (r2, n2) = applique(banc.appliquer(&plan2).await);
    assert_ne!(r1.id, r2.id, "deux transactions, deux identifiants");

    let mut vus: Vec<String> = racines(&capture)
        .iter()
        .filter_map(|s| s.champs.get("transaction_id").cloned())
        .collect();
    vus.sort();
    let mut attendus = vec![r1.id.to_string(), r2.id.to_string()];
    attendus.sort();
    assert_eq!(
        vus, attendus,
        "les spans portent les identifiants des rapports"
    );

    let journal = ok(banc.magasin.journal(&FiltreJournal::default()), "journal");
    for (rapport, numero) in [(&r1, n1), (&r2, n2)] {
        let commit = present(
            journal.iter().find(|c| c.numero == numero),
            "commit final dans l'historique",
        );
        let marque = present(analyser_message(&commit.message), "marque de transaction");
        assert_eq!(marque.id, rapport.id, "l'identifiant du commit final");
    }
}

// exigence: BRIEF-SIG-4
#[tokio::test]
async fn suivi_erreur_evenement() {
    let Some(ids) = parent_ou_enfant("suivi_erreur_evenement") else {
        return;
    };
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("edit-config", Repetition::Toujours)]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let (capture, _garde) = installer_capture();
    let e = echec(banc.appliquer(&plan).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");
    let erreurs: Vec<EvenementVu> = capture
        .evenements()
        .into_iter()
        .filter(|ev| ev.niveau == tracing::Level::ERROR)
        .collect();
    assert_eq!(erreurs.len(), 1, "un événement ERROR : {erreurs:?}");
    let ev = &erreurs[0];
    assert_eq!(ev.span.as_deref(), Some("envoi"), "dans le span de l'étape");
    let champ = |nom: &str| ev.champs.get(nom).map(String::as_str);
    assert_eq!(champ("equipement"), Some("r1"));
    assert_eq!(champ("etape"), Some("envoi"));
    assert_eq!(champ("effet"), Some("inchange"));
    assert_eq!(champ("error_tag"), Some("invalid-value"));
}

// exigence: BRIEF-SIG-4
#[tokio::test]
async fn suivi_duree_par_etape() {
    let Some(ids) = parent_ou_enfant("suivi_duree_par_etape") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_voulue());
    let (capture, _garde) = installer_capture();
    let (rapport, _) = applique(banc.appliquer(&plan).await);
    let racines = racines(&capture);
    assert_eq!(racines.len(), 1);
    let duree_racine = present(racines[0].duree, "racine fermée");
    let etapes = enfants(&capture);
    assert!(!etapes.is_empty());
    let mut somme = Duration::ZERO;
    for s in &etapes {
        somme += present(s.duree, &format!("étape {} fermée", s.nom));
    }
    assert!(
        somme <= duree_racine,
        "somme des étapes {somme:?} > racine {duree_racine:?}"
    );
    // la chronologie du rapport suit les mêmes étapes
    assert!(!rapport.chronologie.etapes().is_empty());
}

// exigence: BRIEF-SIG-4, NSO-TXN-DRYRUN-01
#[tokio::test]
async fn suivi_plan_vide() {
    let Some(ids) = parent_ou_enfant("suivi_plan_vide") else {
        return;
    };
    let banc = Banc::creer(ids, Params::candidate(config_depart())).await;
    let plan = banc.plan_vers(&config_depart());
    assert!(plan.est_vide());
    let (capture, _garde) = installer_capture();
    let rapport = ok(banc.appliquer(&plan).await, "application d'un plan vide");
    assert_eq!(rapport.resultat, ResultatApplication::RienAFaire);
    let racines = racines(&capture);
    assert_eq!(racines.len(), 1);
    assert_eq!(
        racines[0].champs.get("resultat").map(String::as_str),
        Some("rien à faire")
    );
    assert!(
        enfants(&capture).iter().all(|s| s.nom != "connexion"),
        "aucune connexion"
    );
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn suivi_aucun_secret() {
    let Some(ids) = parent_ou_enfant("suivi_aucun_secret") else {
        return;
    };
    let secrets = [ids.mot_de_passe.clone(), ids.utilisateur.clone()];
    // un succès puis un échec : tout ce que la capture voit
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("edit-config", Repetition::UneFois)]);
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_voulue());
    let (capture, _garde) = installer_capture();
    let e = echec(banc.appliquer(&plan).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");
    let plan2 = banc.plan_vers(&config_voulue());
    applique(banc.appliquer(&plan2).await);

    let mut textes: Vec<String> = Vec::new();
    for s in capture.spans() {
        textes.push(s.nom.clone());
        textes.extend(s.champs.into_values());
    }
    for ev in capture.evenements() {
        textes.extend(ev.champs.into_values());
    }
    assert!(textes.len() > 10, "la capture a vu quelque chose");
    for texte in &textes {
        for secret in &secrets {
            assert!(
                !texte.contains(secret.as_str()),
                "secret dans le suivi : {texte}"
            );
        }
        for config in ["<conf", "backup"] {
            assert!(
                !texte.contains(config),
                "contenu de configuration dans le suivi : {texte}"
            );
        }
    }
}

// exigence: BRIEF-SIG-3, BRIEF-SIG-4
#[tokio::test]
async fn suivi_analyser_message_quatre_formats() {
    let Some(ids) = parent_ou_enfant("suivi_analyser_message_quatre_formats") else {
        return;
    };
    // les quatre formats viennent de vraies transactions : un échec (début puis échec), un succès,
    // une clôture explicite
    let params = Params::candidate(config_depart())
        .avec_pannes(vec![panne_erreur_rpc("edit-config", Repetition::UneFois)]);
    let banc = Banc::creer(ids, params).await;
    let plan1 = banc.plan_vers(&config_voulue());
    let e = echec(banc.appliquer(&plan1).await);
    assert!(matches!(e, ErreurTxn::EchecEquipement { .. }), "{e:?}");
    let plan2 = banc.plan_vers(&config_voulue());
    let (rapport, _) = applique(banc.appliquer(&plan2).await);
    let id_cloture = IdTransaction::nouveau();
    banc.marqueur(&message_debut(id_cloture, &banc.id(), &plan2.empreinte));
    assert_eq!(banc.cloturer("acquittement").len(), 1);

    // du plus récent au plus ancien : clôture, succès, début, échec, début
    let marques = banc.marques();
    assert_eq!(marques.len(), 6, "{marques:?}");
    assert_eq!(marques[0].id, id_cloture);
    assert_eq!(
        marques[0].genre,
        GenreMarque::Cloture {
            raison: "acquittement".to_owned()
        }
    );
    assert_eq!(
        marques[1].genre,
        GenreMarque::Debut {
            equipement: "r1".to_owned(),
            empreinte: plan2.empreinte.to_string()
        }
    );
    assert_eq!(marques[1].id, id_cloture);
    assert_eq!(marques[2].id, rapport.id);
    assert_eq!(marques[2].genre, GenreMarque::Succes);
    assert_eq!(marques[3].id, rapport.id);
    assert_eq!(
        marques[3].genre,
        GenreMarque::Debut {
            equipement: "r1".to_owned(),
            empreinte: plan2.empreinte.to_string()
        }
    );
    assert_eq!(marques[4].id, plan1.id);
    assert_eq!(
        marques[4].genre,
        GenreMarque::Echec {
            effet: "inchange".to_owned()
        }
    );
    assert_eq!(marques[5].id, plan1.id);
    assert!(matches!(marques[5].genre, GenreMarque::Debut { .. }));

    // un message d'utilisateur quelconque n'est reconnu comme aucun marqueur
    assert!(analyser_message("sync-from r1").is_none());
    assert!(analyser_message("j1\n\ntransaction pas-un-identifiant").is_none());
    assert!(
        analyser_message("transaction 0000000000000001 : échec (effet inchange)\nsuite").is_none(),
        "seule la dernière ligne compte"
    );
}
