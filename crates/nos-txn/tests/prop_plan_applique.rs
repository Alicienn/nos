//! Propriétés (WP124T, `proptest`) de l'application d'un plan : « le plan est égal à ce qui est
//! envoyé » et les garanties de panne (P1 à P4, P7 à P10 du contrat `nos-txn`, WP106).
//!
//! Écrites contre les signatures et la documentation du contrat, sans lire d'implémentation.
//! Équipement d'en face : le simulateur de `nos-testkit` (SSH réel, local). L'équipement lit ses
//! identifiants dans l'environnement et l'édition 2024 interdit `set_var` sans `unsafe` : chaque
//! propriété relance le binaire de test sur elle seule (`--exact`) avec des variables posées par
//! `Command::env` ; le parent vérifie que l'enfant a réussi, l'enfant exécute `proptest` (avec
//! `TestRunner`, `failure_persistence: None`, un moteur `tokio` à un seul fil par cas). `validate`
//! est joué par un espion de session (le simulateur ne le connaît pas) ; les propriétés qui
//! comparent le journal du simulateur au plan se placent dans un profil sans `validate`.

use nos_txn::application::ResultatApplication;
use nos_txn::erreurs::EffetSurEquipement;
use nos_txn::plan::EmpreintePlan;
use nos_txn::suivi::{GenreMarque, IdTransaction, message_debut};
use proptest::prelude::{ProptestConfig, Strategy, prop_assert, prop_assert_eq, prop_assume};
use proptest::test_runner::TestRunner;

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

fn data(enfants: Vec<NoeudXml>) -> NoeudXml {
    let mut d = NoeudXml::element(Some(NS_NETCONF_BASE), "data");
    for e in enfants {
        d = d.avec_enfant(e);
    }
    d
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

    fn sans_validate(mut self) -> Params {
        self.valider = false;
        self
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
        self.ctx.lectures.store(0, Ordering::SeqCst);
        let connecteur = Espionneur {
            inner: self.connecteur(),
            ctx: Arc::clone(&self.ctx),
        };
        appliquer_plan(plan, &connecteur, &self.equipement(), self.magasin, options).await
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
// Générateurs et exécution d'un cas
// ---------------------------------------------------------------------------------------

const DESCRIPTIONS: [&str; 4] = ["a", "b", "c", "d"];

/// Interfaces d'une config : numéro (`eth<n>`) vers (description, mtu).
type Interfaces = BTreeMap<u8, (u8, u32)>;

fn interfaces() -> impl Strategy<Value = Interfaces> {
    proptest::collection::btree_map(0u8..6, (0u8..4, 1200u32..9200), 0..5)
}

fn config_de(m: &Interfaces) -> NoeudXml {
    let mut c = element("conf").avec_enfant(element("nom").avec_texte("routeur"));
    for (k, (d, mtu)) in m {
        c = c.avec_enfant(interface(
            &format!("eth{k}"),
            DESCRIPTIONS[usize::from(*d) % DESCRIPTIONS.len()],
            *mtu,
        ));
    }
    data(vec![c])
}

fn reglage() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Un cas : un moteur `tokio` à un seul fil par cas (les simulateurs de ce cas disparaissent avec
/// lui).
fn bloquer<F: std::future::Future>(futur: F) -> F::Output {
    ok(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "moteur tokio",
    )
    .block_on(futur)
}

/// Ce qu'une application a laissé derrière elle.
struct Execution {
    banc: Banc,
    plan: Plan,
    resultat: Result<RapportApplication, ErreurTxn>,
    avant: Etat,
    copie_avant: ConfigStockee,
    running_avant: String,
}

/// Banc (profil `candidate`, verrou, sans `validate` côté simulateur), plan vers `voulue`, puis
/// application.
async fn executer(ids: Identifiants, params: Params, voulue: &Interfaces) -> Execution {
    let banc = Banc::creer(ids, params).await;
    let plan = banc.plan_vers(&config_de(voulue));
    let avant = banc.etat();
    let copie_avant = banc.copie();
    let running_avant = banc.sim.config(Datastore::Running).serialiser();
    let resultat = if plan.est_vide() {
        Err(ErreurTxn::PlanPerime {
            equipement: banc.id(),
            base: plan.version_base,
            actuelle: None,
        })
    } else {
        banc.appliquer(&plan).await
    };
    Execution {
        banc,
        plan,
        resultat,
        avant,
        copie_avant,
        running_avant,
    }
}

fn params_de(depart: &Interfaces) -> Params {
    Params::candidate(config_de(depart)).sans_validate()
}

// ---------------------------------------------------------------------------------------
// Propriétés
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_octets_envoyes_egaux_au_plan() {
    let Some(ids) = parent_ou_enfant("prop_octets_envoyes_egaux_au_plan") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(&(interfaces(), interfaces()), |(depart, voulue)| {
        let ex = bloquer(executer(ids.clone(), params_de(&depart), &voulue));
        prop_assume!(!ex.plan.est_vide());
        prop_assert!(ex.resultat.is_ok(), "application : {:?}", ex.resultat);
        let mut attendu = vec!["hello".to_owned()];
        attendu.extend(ops_du_plan(&ex.plan));
        attendu.push("close-session".to_owned());
        prop_assert_eq!(ex.banc.ops_sim(), attendu);
        let editions: Vec<_> = ex
            .banc
            .sim
            .journal()
            .into_iter()
            .filter(|m| matches!(m.sens, Sens::Recu) && nom_operation(&m.xml) == "edit-config")
            .collect();
        prop_assert_eq!(editions.len(), 1);
        prop_assert!(contient_octets(&editions[0].octets, &ex.plan.charge));
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_equipement_et_copie_egaux_a_la_cible() {
    let Some(ids) = parent_ou_enfant("prop_equipement_et_copie_egaux_a_la_cible") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(&(interfaces(), interfaces()), |(depart, voulue)| {
        let ex = bloquer(executer(ids.clone(), params_de(&depart), &voulue));
        prop_assume!(!ex.plan.est_vide());
        prop_assert!(ex.resultat.is_ok(), "application : {:?}", ex.resultat);
        let mode = ex.plan.mode_defauts;
        let equipement = comparer(&ex.banc.arbre_sim(), &ex.plan.voulue, mode);
        prop_assert!(equipement.is_ok_and(|d| d.est_vide()), "running = cible");
        let copie = comparer(&ex.banc.copie().arbre, &ex.plan.voulue, mode);
        prop_assert!(copie.is_ok_and(|d| d.est_vide()), "copie = cible");
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: RFC6241-8.3.4.1-MUST-1, BRIEF-TEST-2
#[test]
fn prop_echec_ne_change_rien() {
    let Some(ids) = parent_ou_enfant("prop_echec_ne_change_rien") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(
        &(interfaces(), interfaces(), 0usize..4),
        |(depart, voulue, choix)| {
            // 0 : lock, 1 : edit-config, 2 : validate (joué par l'espion), 3 : commit
            let mut params = Params::candidate(config_de(&depart)).sans_validate();
            match choix {
                0 => {
                    params =
                        params.avec_pannes(vec![panne_erreur_rpc("lock", Repetition::Toujours)])
                }
                1 => {
                    params = params
                        .avec_pannes(vec![panne_erreur_rpc("edit-config", Repetition::Toujours)]);
                }
                3 => {
                    params =
                        params.avec_pannes(vec![panne_erreur_rpc("commit", Repetition::Toujours)])
                }
                _ => params.valider = true,
            }
            let valider = choix == 2;
            let ex = bloquer(async {
                let banc = Banc::creer(ids.clone(), params).await;
                banc.ctx.valider_refuse.store(valider, Ordering::SeqCst);
                let plan = banc.plan_vers(&config_de(&voulue));
                let avant = banc.etat();
                let copie_avant = banc.copie();
                let running_avant = banc.sim.config(Datastore::Running).serialiser();
                let resultat = if plan.est_vide() {
                    Err(ErreurTxn::PlanPerime {
                        equipement: banc.id(),
                        base: plan.version_base,
                        actuelle: None,
                    })
                } else {
                    banc.appliquer(&plan).await
                };
                Execution {
                    banc,
                    plan,
                    resultat,
                    avant,
                    copie_avant,
                    running_avant,
                }
            });
            prop_assume!(!ex.plan.est_vide());
            prop_assert!(ex.resultat.is_err(), "l'étape refusée fait échouer");
            let apres = ex.banc.copie();
            prop_assert!(apres.arbre == ex.copie_avant.arbre, "copie inchangée");
            prop_assert_eq!(apres.version, ex.copie_avant.version);
            prop_assert_eq!(
                ex.banc.sim.config(Datastore::Running).serialiser(),
                ex.running_avant.clone(),
                "running inchangé"
            );
            prop_assert_eq!(
                ex.banc.ops().contains(&"unlock".to_owned()),
                choix != 0,
                "le verrou pris est rendu, sauf si le lock lui-même est refusé"
            );
            let etat = ex.banc.etat();
            prop_assert_eq!(etat.version, ex.avant.version, "aucun commit de config");
            prop_assert_eq!(
                etat.commits,
                ex.avant.commits + 2,
                "marqueur de début et clôture"
            );
            let marques = ex.banc.marques();
            prop_assert!(
                matches!(marques[0].genre, GenreMarque::Echec { .. }),
                "clôture écrite"
            );
            prop_assert!(
                matches!(marques[1].genre, GenreMarque::Debut { .. }),
                "début écrit"
            );
            Ok(())
        },
    );
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_copie_egale_a_la_relecture() {
    let Some(ids) = parent_ou_enfant("prop_copie_egale_a_la_relecture") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(&(interfaces(), interfaces()), |(depart, voulue)| {
        // Un seul runtime pour les deux étapes : le simulateur lancé par `executer` meurt avec
        // son runtime.
        let (ex, relue, en_phase) = bloquer(async {
            let ex = executer(ids.clone(), params_de(&depart), &voulue).await;
            if ex.plan.est_vide() || ex.resultat.is_err() {
                return (ex, None, false);
            }
            let banc = &ex.banc;
            let mut session = banc.session().await;
            let relue = ok(
                lire_config_equipement(&banc.id(), &mut session, &banc.reglages(), &banc.schema)
                    .await,
                "relecture",
            );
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
            let en_phase = rapport.en_phase();
            (ex, Some(relue), en_phase)
        });
        prop_assume!(!ex.plan.est_vide());
        prop_assert!(ex.resultat.is_ok(), "application : {:?}", ex.resultat);
        let banc = &ex.banc;
        let Some(relue) = relue else {
            return Err(proptest::test_runner::TestCaseError::fail(
                "relecture absente",
            ));
        };
        prop_assert!(banc.copie().arbre == relue, "copie = relecture");
        prop_assert!(en_phase, "check-sync : en phase");
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_effet_coherent_avec_le_simulateur() {
    let Some(ids) = parent_ou_enfant("prop_effet_coherent_avec_le_simulateur") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(
        &(interfaces(), interfaces(), 0usize..10),
        |(depart, voulue, choix)| {
            // 0 à 6 : coupure au (choix + 1)-ième RPC (lock, get-config, edit-config, commit,
            // relecture, unlock, close-session) ; 7 à 9 : <rpc-error> à lock, edit-config ou commit
            let panne = match choix {
                0..=6 => Panne {
                    declencheur: Declencheur::ApresMessages(choix as u64),
                    effet: Effet::CouperConnexion,
                    repetition: Repetition::UneFois,
                },
                7 => panne_erreur_rpc("lock", Repetition::Toujours),
                8 => panne_erreur_rpc("edit-config", Repetition::Toujours),
                _ => panne_erreur_rpc("commit", Repetition::Toujours),
            };
            let params = params_de(&depart).avec_pannes(vec![panne]);
            let ex = bloquer(executer(ids.clone(), params, &voulue));
            prop_assume!(!ex.plan.est_vide());
            let changed = ex.banc.sim.config(Datastore::Running).serialiser() != ex.running_avant;
            match &ex.resultat {
                Ok(_) => {
                    prop_assert!(
                        ex.banc.copie().arbre == ex.banc.arbre_sim(),
                        "une transaction sans erreur laisse copie et équipement d'accord"
                    );
                }
                Err(e) => {
                    let effet = e.effet_sur_equipement();
                    prop_assert!(
                        effet != EffetSurEquipement::Inchange || !changed,
                        "effet inchangé alors que running a changé : {e:?}"
                    );
                    prop_assert!(
                        effet != EffetSurEquipement::Modifie || changed,
                        "effet modifié alors que running n'a pas changé : {e:?}"
                    );
                }
            }
            Ok(())
        },
    );
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-2
#[test]
fn prop_erreur_avant_connexion_n_envoie_rien() {
    let Some(ids) = parent_ou_enfant("prop_erreur_avant_connexion_n_envoie_rien") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(
        &(interfaces(), interfaces(), 0usize..7),
        |(depart, voulue, choix)| {
            let verdict = bloquer(async {
                let banc = Banc::creer(ids.clone(), params_de(&depart)).await;
                let vers = if choix == 3 { &depart } else { &voulue };
                let mut plan = banc.plan_vers(&config_de(vers));
                let mut options = banc.options("alice", "j1");
                let mut eq = banc.equipement();
                let mut _bloc = None;
                match choix {
                    // équipement différent
                    0 => plan.equipement = ok(IdEquipement::nouveau("r2"), "identifiant"),
                    // empreinte différente
                    1 => {
                        options.empreinte_attendue = Some(EmpreintePlan::depuis_octets([0xAA; 32]))
                    }
                    // plan périmé
                    2 => plan.version_base = NumeroCommit(banc.copie().version.0 + 1000),
                    // plan vide : `vers` est le départ
                    3 => {}
                    // transaction inachevée
                    4 => {
                        banc.marqueur(&message_debut(
                            IdTransaction::nouveau(),
                            &banc.id(),
                            &plan.empreinte,
                        ));
                    }
                    // identifiants absents de l'environnement
                    5 => {
                        eq = ok(
                            Equipement::nouveau(
                                "r1",
                                "127.0.0.1",
                                NOM_PROFIL,
                                SourceIdentifiants::Environnement {
                                    utilisateur: "NOS_WP124T_ABSENTE_U".to_owned(),
                                    mot_de_passe: "NOS_WP124T_ABSENTE_M".to_owned(),
                                },
                                &banc.sim.empreinte_cle_hote(),
                            ),
                            "équipement sans identifiants",
                        )
                        .avec_port(banc.sim.adresse().port());
                    }
                    // marqueur de début refusé par le magasin
                    _ => _bloc = Some(ok(banc.magasin.ecriture(), "écriture bloquée")),
                }
                if choix != 3 && plan.est_vide() {
                    return None;
                }
                let connecteur = Espionneur {
                    inner: banc.connecteur(),
                    ctx: Arc::clone(&banc.ctx),
                };
                banc.sim.vider_journal();
                let res = appliquer_plan(&plan, &connecteur, &eq, banc.magasin, &options).await;
                let rien_a_faire =
                    matches!(&res, Ok(r) if r.resultat == ResultatApplication::RienAFaire);
                Some((res.is_err() || rien_a_faire, banc.sim.journal().is_empty()))
            });
            prop_assume!(verdict.is_some());
            let (refus, silence) = verdict.unwrap_or((false, false));
            prop_assert!(
                refus,
                "un contrôle d'avant la connexion refuse (ou rien à faire)"
            );
            prop_assert!(silence, "le simulateur ne reçoit aucun message");
            Ok(())
        },
    );
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: NSO-TXN-HORSBANDE-01, BRIEF-TEST-2
#[test]
fn prop_hors_synchro_n_ecrit_rien() {
    let Some(ids) = parent_ou_enfant("prop_hors_synchro_n_ecrit_rien") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let resultat = runner.run(
        &(interfaces(), interfaces(), 0usize..3),
        |(depart, voulue, choix)| {
            // modification faite hors de l'outil, dans la racine du profil
            let mut hors = depart.clone();
            match (choix, hors.keys().next().copied()) {
                (0, Some(k)) => {
                    hors.insert(k, (9, 1));
                }
                (1, _) => {
                    hors.insert(9, (0, 1));
                }
                (_, Some(k)) => {
                    hors.remove(&k);
                }
                (_, None) => {
                    hors.insert(9, (0, 1));
                }
            }
            let verdict = bloquer(async {
                let banc = Banc::creer(ids.clone(), params_de(&depart)).await;
                let plan = banc.plan_vers(&config_de(&voulue));
                if plan.est_vide() {
                    return None;
                }
                // Écriture hors outil réaliste (commit d'une autre session) : `running` ET
                // `candidate` changent, sinon `lock` sur `candidate` est refusé (RFC 6241 §7.5).
                for ds in [Datastore::Running, Datastore::Candidate] {
                    banc.sim.remplacer_config(ds, config_de(&hors));
                }
                let avant = banc.etat();
                let res = banc.appliquer(&plan).await;
                let ops = banc.ops();
                Some((
                    matches!(res, Err(ErreurTxn::HorsSynchro { .. })),
                    ops,
                    banc.etat().version == avant.version,
                ))
            });
            prop_assume!(verdict.is_some());
            let (hors_synchro, ops, version_intacte) =
                verdict.unwrap_or((false, Vec::new(), false));
            prop_assert!(hors_synchro, "HorsSynchro attendu");
            prop_assert!(
                !ops.contains(&"edit-config".to_owned()),
                "aucun edit-config"
            );
            prop_assert!(!ops.contains(&"commit".to_owned()), "aucun commit");
            prop_assert!(ops.contains(&"unlock".to_owned()), "unlock rendu");
            prop_assert!(version_intacte, "aucun commit de config");
            Ok(())
        },
    );
    assert!(resultat.is_ok(), "{resultat:?}");
}
