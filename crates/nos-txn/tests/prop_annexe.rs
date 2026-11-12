//! Propriétés (WP325T) : annexes de transaction (`nos-txn`), `failure_persistence: None`, peu de cas
//! (chaque cas démarre des simulateurs SSH réels).

use proptest::prelude::{ProptestConfig, Strategy, any, prop, prop_assert};
use proptest::test_runner::TestRunner;

use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_client::{
    Capacites, ClientNetconf, Connecteur, ConnecteurNetconf, ObservateurEchanges,
};
use nos_connect::netconf_transport::CibleSsh;
use nos_connect::profil::{ProfilEquipement, ReglagesEffectifs};
use nos_data::arbre::ArbreDonnees;
use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
use nos_devices::inventaire::{Equipement, Inventaire, SourceIdentifiants};
use nos_devices::synchro::synchroniser_depuis;
use nos_store::moteur::{Horodatage, IdEquipement, Magasin};
use nos_testkit::sim_comportements::{Declencheur, Effet, Panne, Repetition};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, ModuleYang, PoigneeSimulateur, Sens, Simulateur,
};
use nos_testkit::sim_store::{NS_NETCONF_BASE, NoeudXml, SchemaLeger, TagErreur};
use nos_txn::erreurs::ErreurTxn;
use nos_txn::plan::CibleModification;
use nos_txn::transaction::{
    ContexteTransaction, FournisseurEquipement, Horloge, OptionsTransaction, RapportTransaction,
    Transaction,
};
use nos_txn::verrous::GestionnaireVerrous;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const NS: &str = "urn:nos:wp325t";
const NOM_MODULE: &str = "nos-wp325t";
const VAR_UTILISATEUR: &str = "NOS_WP325T_UTILISATEUR";
const VAR_MOT_DE_PASSE: &str = "NOS_WP325T_MOT_DE_PASSE";
const VAR_ENFANT: &str = "NOS_WP325T_ENFANT";
const SCHEMA_LEGER: &str =
    "listes:\n  - chemin: /{urn:nos:wp325t}conf/{urn:nos:wp325t}interface\n    cles: [nom]\n";
const DEPART_MS: u64 = 1_700_000_000_000;
const MODULE_YANG: &str = r#"module nos-wp325t {
  yang-version 1.1;
  namespace "urn:nos:wp325t";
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
  container sonde {
    presence "sonde active";
    leaf seuil { type uint32; mandatory true; }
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
/// avec des tâches).
fn fuite<T>(valeur: T) -> &'static T {
    Box::leak(Box::new(valeur))
}

/// Identifiants posés par le parent dans l'environnement de l'enfant.
#[derive(Clone)]
struct Identifiants {
    utilisateur: String,
    mot_de_passe: String,
}

/// Les équipements lisent leurs identifiants dans l'environnement et l'édition 2024 interdit
/// `set_var` sans `unsafe` : le test relance son propre binaire (`--exact`) avec des variables posées
/// par `Command::env`. Dans l'enfant : rend les identifiants. Dans le parent : lance l'enfant, vérifie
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

/// Config de départ de chaque équipement.
fn config_depart() -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", "ancienne", 1500), ("eth1", "fibre", 1500)],
    )])
}

/// Config voulue : la description d'`eth0` change.
fn config_de(description: &str) -> NoeudXml {
    data(vec![conf(
        "routeur",
        &[("eth0", description, 1500), ("eth1", "fibre", 1500)],
    )])
}

fn schema() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

/// Arbre de données des racines `conf` d'un `<data>`.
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

// ---------------------------------------------------------------------------------------
// Horloge, fournisseur d'équipements, connecteur du banc
// ---------------------------------------------------------------------------------------

/// Horloge de test : chaque lecture avance d'une seconde (heures de commit strictement croissantes).
struct HorlogeTest(AtomicU64);

impl HorlogeTest {
    fn nouvelle() -> HorlogeTest {
        HorlogeTest(AtomicU64::new(DEPART_MS))
    }
}

impl Horloge for HorlogeTest {
    fn maintenant(&self) -> Horodatage {
        Horodatage(self.0.fetch_add(1000, Ordering::SeqCst))
    }
}

/// Un seul module de test ; les réglages viennent du profil de chaque équipement et de ses
/// capacités mémorisées (pas de connexion).
struct FournisseurBanc {
    schema: Arc<ContexteYang>,
    profil: ProfilEquipement,
}

impl FournisseurEquipement for FournisseurBanc {
    fn schema(&self, _equipement: &Equipement) -> Result<Arc<ContexteYang>, ErreurTxn> {
        Ok(Arc::clone(&self.schema))
    }

    fn reglages(&self, equipement: &Equipement) -> Result<ReglagesEffectifs, ErreurTxn> {
        match Capacites::depuis_uris(&equipement.capacites) {
            Ok(c) => self.profil.reglages_effectifs(&c).map_err(|_| {
                ErreurTxn::EquipementNonSynchronise {
                    equipement: equipement.id.clone(),
                }
            }),
            Err(_) => Err(ErreurTxn::EquipementNonSynchronise {
                equipement: equipement.id.clone(),
            }),
        }
    }
}

type Condition = Arc<dyn Fn() -> bool + Send + Sync>;

/// Attend (au plus 10 s) qu'une condition devienne vraie ; sert à imposer un ordre aux équipements
/// (par exemple « `r2` ne se connecte qu'une fois `r1` prêt »).
async fn attendre(condition: &Condition) {
    for _ in 0..5000 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

/// Connecteur du banc : une session réelle (simulateur) par équipement, plus des commandes de test :
/// compter les connexions, retenir une connexion jusqu'à une condition.
struct ConnecteurBanc {
    par_port: BTreeMap<u16, ConnecteurNetconf>,
    ouvertures: AtomicUsize,
    retenues: Mutex<BTreeMap<u16, Condition>>,
}

impl Connecteur for ConnecteurBanc {
    type Session = ClientNetconf;

    async fn ouvrir(
        &self,
        cible: &CibleSsh,
        observateur: Option<Arc<dyn ObservateurEchanges>>,
    ) -> Result<ClientNetconf, ErreurConnexion> {
        self.ouvertures.fetch_add(1, Ordering::SeqCst);
        let retenue = self
            .retenues
            .lock()
            .ok()
            .and_then(|g| g.get(&cible.port).cloned());
        if let Some(condition) = retenue {
            attendre(&condition).await;
        }
        match self.par_port.get(&cible.port) {
            Some(connecteur) => connecteur.ouvrir(cible, observateur).await,
            None => Err(ErreurConnexion::Reseau {
                hote: cible.hote.clone(),
                message: "port inconnu du banc".to_owned(),
            }),
        }
    }
}

// ---------------------------------------------------------------------------------------
// Banc : simulateurs, magasin, inventaire (équipements de type A : `candidate`, commit confirmé 1.1,
// `validate`)
// ---------------------------------------------------------------------------------------

const PROFIL: &str = "p-candidate-valide";

fn profil_yaml() -> String {
    format!(
        "nom: {PROFIL}\nmarque: test\nmodele: simulateur\nfamille: test\nniveau_support: simulateur\n\
         reconnaissance:\n  - \"urn:ietf:params:netconf:base:1.0\"\n\
         modules:\n  source: get-schema\n  depart: [\"{NOM_MODULE}\"]\n\
         datastore_cible: candidate\nverrouiller: true\nvalider_avant_commit: true\n\
         filtres_lecture:\n  - '<conf xmlns=\"{NS}\"/>'\n\
         delais:\n  connexion_s: 10\n  reponse_s: 30\n"
    )
}

/// Un équipement simulé à créer.
struct Spec {
    nom: String,
    pannes: Vec<Panne>,
}

impl Spec {
    fn nouveau(nom: &str) -> Spec {
        Spec {
            nom: nom.to_owned(),
            pannes: Vec::new(),
        }
    }

    fn avec_pannes(mut self, pannes: Vec<Panne>) -> Spec {
        self.pannes = pannes;
        self
    }
}

/// `r1`, `r2`... sans panne.
fn specs(n: usize) -> Vec<Spec> {
    (1..=n).map(|i| Spec::nouveau(&format!("r{i}"))).collect()
}

async fn demarrer_sim(ids: &Identifiants, spec: &Spec) -> PoigneeSimulateur {
    let mut cfg = ConfigSimulateur::nouvelle_j2(
        &format!("sim-{}", spec.nom),
        AuthSim::MotDePasse {
            utilisateur: ids.utilisateur.clone(),
            mot_de_passe: ids.mot_de_passe.clone(),
        },
    );
    cfg.config_initiale = Some(Arc::new(config_depart()));
    cfg.schema = ok(SchemaLeger::depuis_yaml(SCHEMA_LEGER), "schéma léger");
    cfg.modules = vec![ModuleYang {
        nom: NOM_MODULE.to_owned(),
        revision: "2024-01-10".to_owned(),
        espace_noms: NS.to_owned(),
        texte: MODULE_YANG.to_owned(),
    }];
    cfg.horloge_manuelle = true;
    cfg.comportements.pannes = spec.pannes.clone();
    ok(Simulateur::demarrer(cfg).await, "démarrage du simulateur")
}

/// Le magasin vu du test : dernier numéro de commit et commits écrits depuis le début du banc.
struct Banc {
    sims: BTreeMap<String, PoigneeSimulateur>,
    magasin: Magasin,
    schema: Arc<ContexteYang>,
    connecteur: ConnecteurBanc,
    fournisseur: FournisseurBanc,
    verrous: GestionnaireVerrous,
    horloge: HorlogeTest,
}

impl Banc {
    /// Démarre les simulateurs, déclare les équipements et les synchronise.
    async fn creer(ids: Identifiants, specs: Vec<Spec>) -> &'static Banc {
        let magasin = ok(Magasin::en_memoire(), "magasin");
        let schema = schema();
        let profil = ok(ProfilEquipement::depuis_yaml(&profil_yaml()), "profil");
        let noms_profils = vec![PROFIL.to_owned()];
        let mut sims = BTreeMap::new();
        let mut par_port = BTreeMap::new();
        for spec in &specs {
            let sim = demarrer_sim(&ids, spec).await;
            let port = sim.adresse().port();
            par_port.insert(port, ConnecteurNetconf::pour_profil(profil.clone()));
            let eq = ok(
                Equipement::nouveau(
                    &spec.nom,
                    "127.0.0.1",
                    PROFIL,
                    SourceIdentifiants::Environnement {
                        utilisateur: VAR_UTILISATEUR.to_owned(),
                        mot_de_passe: VAR_MOT_DE_PASSE.to_owned(),
                    },
                    &sim.empreinte_cle_hote(),
                ),
                "équipement",
            )
            .avec_port(port);
            ok(
                Inventaire::sur(&magasin).ajouter(
                    eq,
                    &noms_profils,
                    "alice",
                    Horodatage(DEPART_MS),
                ),
                "déclaration de l'équipement",
            );
            sims.insert(spec.nom.clone(), sim);
        }
        let connecteur = ConnecteurBanc {
            par_port,
            ouvertures: AtomicUsize::new(0),
            retenues: Mutex::new(BTreeMap::new()),
        };
        for (i, spec) in specs.iter().enumerate() {
            let id = ok(IdEquipement::nouveau(&spec.nom), "identifiant");
            let eq = present(
                ok(
                    Inventaire::sur(&magasin).obtenir(&id),
                    "obtenir l'équipement",
                ),
                "équipement déclaré",
            );
            ok(
                synchroniser_depuis(
                    &connecteur,
                    &eq,
                    None,
                    &schema,
                    &magasin,
                    "alice",
                    Horodatage(DEPART_MS + 1 + i as u64),
                )
                .await,
                "synchronisation initiale",
            );
        }
        for sim in sims.values() {
            sim.vider_journal();
        }
        connecteur.ouvertures.store(0, Ordering::SeqCst);
        fuite(Banc {
            sims,
            magasin,
            schema: Arc::clone(&schema),
            connecteur,
            fournisseur: FournisseurBanc { schema, profil },
            verrous: GestionnaireVerrous::nouveau(),
            horloge: HorlogeTest::nouvelle(),
        })
    }

    fn id(&self, nom: &str) -> IdEquipement {
        ok(IdEquipement::nouveau(nom), "identifiant")
    }

    fn sim(&self, nom: &str) -> &PoigneeSimulateur {
        match self.sims.get(nom) {
            Some(s) => s,
            None => panic!("simulateur {nom} inconnu"),
        }
    }

    /// Contexte de transaction avec les réglages par défaut.
    fn ctx(&self) -> ContexteTransaction<'_, ConnecteurBanc> {
        ContexteTransaction::nouveau(
            &self.magasin,
            &self.connecteur,
            &self.verrous,
            &self.fournisseur,
            &self.horloge,
        )
    }

    fn arbre(&self, racine: &NoeudXml) -> ArbreDonnees {
        arbre_de(&self.schema, racine)
    }

    /// Transaction qui change une description par équipement (config voulue complète), avec des
    /// annexes (`Some` : écrite, `None` : retirée).
    fn transaction(
        &self,
        voulues: &[(&str, NoeudXml)],
        annexes: &[(&str, Option<&[u8]>)],
    ) -> Transaction {
        let mut t = Transaction::nouvelle();
        for (nom, voulue) in voulues {
            ok(
                t.modifier(self.id(nom), CibleModification::Voulue(self.arbre(voulue))),
                "modifier",
            );
        }
        for (cle, octets) in annexes {
            match octets {
                Some(o) => t.ecrire_annexe(cle, o.to_vec()),
                None => t.retirer_annexe(cle),
            }
        }
        t
    }

    fn options(&self) -> OptionsTransaction {
        OptionsTransaction::nouvelles("alice", "deploy 1")
    }

    /// Annexe lue dans le magasin.
    fn annexe(&self, cle: &str) -> Option<Vec<u8>> {
        ok(self.magasin.lire_annexe(cle), "lecture de l'annexe")
    }
}

// ---------------------------------------------------------------------------------------
// Journal des simulateurs : ce que chaque équipement a reçu
// ---------------------------------------------------------------------------------------

/// Nom de l'opération d'un message reçu, avec son datastore : `hello`, `lock:candidate`,
/// `get-config:running`, `edit-config:candidate`, `validate:candidate`, `commit-confirme`, etc.
fn nom_operation(xml: &str) -> String {
    let Ok(racine) = NoeudXml::analyser(xml) else {
        return "illisible".to_owned();
    };
    if racine.nom == "hello" {
        return "hello".to_owned();
    }
    let Some(op) = racine.enfants.first() else {
        return racine.nom;
    };
    let a_enfant = |nom: &str| op.enfants.iter().any(|e| e.nom == nom);
    let datastore = |conteneur: &str| {
        op.enfants
            .iter()
            .find(|e| e.nom == conteneur)
            .and_then(|c| c.enfants.first())
            .map(|d| d.nom.clone())
            .unwrap_or_default()
    };
    match op.nom.as_str() {
        "lock" | "unlock" | "edit-config" => format!("{}:{}", op.nom, datastore("target")),
        "get-config" | "validate" => format!("{}:{}", op.nom, datastore("source")),
        "commit" if a_enfant("persist-id") => "commit-confirmation".to_owned(),
        "commit" if a_enfant("confirmed") => "commit-confirme".to_owned(),
        "cancel-commit" if a_enfant("persist-id") => "cancel-commit:persist-id".to_owned(),
        autre => autre.to_owned(),
    }
}

/// Opérations reçues par le simulateur, dans l'ordre (le `<hello>` en premier).
fn ops_de(sim: &PoigneeSimulateur) -> Vec<String> {
    sim.journal()
        .into_iter()
        .filter(|m| m.sens == Sens::Recu)
        .map(|m| nom_operation(&m.xml))
        .collect()
}

fn en_chaines(ops: &[&str]) -> Vec<String> {
    ops.iter().map(|o| (*o).to_owned()).collect()
}

/// Journal complet d'un équipement de type A (contrat WP203 §2.3) : 13 messages.
fn ops_type_a() -> Vec<String> {
    en_chaines(&[
        "hello",
        "lock:candidate",
        "lock:running",
        "discard-changes",
        "get-config:running",
        "edit-config:candidate",
        "validate:candidate",
        "commit-confirme",
        "get-config:running",
        "commit-confirmation",
        "unlock:running",
        "unlock:candidate",
        "close-session",
    ])
}

/// L'application doit réussir : rend le rapport.
fn reussi(resultat: Result<RapportTransaction, ErreurTxn>) -> RapportTransaction {
    match resultat {
        Ok(rapport) => rapport,
        Err(e) => panic!("un succès était attendu, reçu {e:?}"),
    }
}

/// Un cas de propriété : un moteur `tokio` à un seul fil par cas.
fn bloquer<F: std::future::Future>(futur: F) -> F::Output {
    ok(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
        "moteur tokio",
    )
    .block_on(futur)
}

/// Peu de cas : chaque cas démarre des simulateurs SSH réels.
fn reglage() -> ProptestConfig {
    ProptestConfig {
        cases: 4,
        max_shrink_iters: 0,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

const CLES: [&str; 3] = ["a", "service_memoire//l3vpn:vpn[name='v1']", "é x"];

/// Une demande d'annexe : clé (indice dans `CLES`), octets (`None` : retrait).
fn demande_engendree() -> impl Strategy<Value = (usize, Option<Vec<u8>>)> {
    (
        0usize..CLES.len(),
        prop::option::of(prop::collection::vec(any::<u8>(), 0..8)),
    )
}

/// Applique au modèle (dernier appel gagne, retrait d'une absente sans effet).
fn appliquer_modele(modele: &mut BTreeMap<String, Vec<u8>>, demandes: &[(usize, Option<Vec<u8>>)]) {
    for (c, o) in demandes {
        match o {
            Some(octets) => {
                modele.insert(CLES[*c].to_owned(), octets.clone());
            }
            None => {
                modele.remove(CLES[*c]);
            }
        }
    }
}

fn demandes_en_annexes(
    demandes: &[(usize, Option<Vec<u8>>)],
) -> Vec<(&'static str, Option<&[u8]>)> {
    demandes
        .iter()
        .map(|(c, o)| (CLES[*c], o.as_deref()))
        .collect()
}

fn releve(banc: &Banc) -> BTreeMap<String, Vec<u8>> {
    let mut vu = BTreeMap::new();
    for cle in ok(banc.magasin.cles_annexes(""), "clés des annexes") {
        if let Some(octets) = banc.annexe(&cle) {
            vu.insert(cle, octets);
        }
    }
    vu
}

// exigence: BRIEF-TEST-2
#[test]
fn prop_annexe_tout_ou_rien_avec_la_config() {
    let Some(ids) = parent_ou_enfant("prop_annexe_tout_ou_rien_avec_la_config") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = (
        1usize..=3,
        0usize..=3,
        demande_engendree(),
        prop::collection::vec(demande_engendree(), 0..3),
    );
    let resultat = runner.run(&strategie, |(n, refus, premiere, autres)| {
        // la première demande est toujours une écriture : le cas n'est jamais vide
        let mut demandes = vec![(premiere.0, Some(premiere.1.unwrap_or_default()))];
        demandes.extend(autres);
        let verdict = bloquer(async {
            // l'équipement d'indice `refus - 1` refuse l'édition (0 : aucun refus)
            let specs: Vec<Spec> = (1..=n)
                .map(|i| {
                    let spec = Spec::nouveau(&format!("r{i}"));
                    if refus == i {
                        spec.avec_pannes(vec![Panne {
                            declencheur: Declencheur::Operation("edit-config".to_owned()),
                            effet: Effet::ErreurRpc {
                                tag: TagErreur::InvalidValue,
                                message: "refusé pour le test".to_owned(),
                            },
                            repetition: Repetition::UneFois,
                        }])
                    } else {
                        spec
                    }
                })
                .collect();
            let banc = Banc::creer(ids.clone(), specs).await;
            let noms: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
            let voulues: Vec<(&str, NoeudXml)> = noms
                .iter()
                .map(|nom| (nom.as_str(), config_de(&format!("nouvelle-{nom}"))))
                .collect();
            let txn = banc.transaction(&voulues, &demandes_en_annexes(&demandes));
            let ctx = banc.ctx();
            let options = banc.options();
            let plan = ok(txn.planifier(&ctx, &options), "plan");
            let issue = txn.appliquer(&ctx, &plan, &options).await;
            let mut attendu = BTreeMap::new();
            let vu = releve(banc);
            // un refus ne compte que s'il désigne un équipement de la transaction (1..=n)
            let refus_effectif = refus != 0 && refus <= n;
            match issue {
                Ok(_) => {
                    appliquer_modele(&mut attendu, &demandes);
                    (vu == attendu && !refus_effectif, "réussite", vu.len())
                }
                Err(_) => (vu.is_empty() && refus_effectif, "échec", vu.len()),
            }
        });
        prop_assert!(
            verdict.0,
            "annexes incohérentes après {} ({} clés)",
            verdict.1,
            verdict.2
        );
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: BRIEF-TEST-2
#[test]
fn prop_annexe_dernier_ecrit_gagne() {
    let Some(ids) = parent_ou_enfant("prop_annexe_dernier_ecrit_gagne") else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = prop::collection::vec(
        (
            any::<bool>(),
            prop::collection::vec(demande_engendree(), 0..3),
        ),
        1..4,
    );
    let resultat = runner.run(&strategie, |etapes| {
        let verdict = bloquer(async {
            let banc = Banc::creer(ids.clone(), specs(1)).await;
            let mut modele = BTreeMap::new();
            for (k, (avec_equipement, demandes)) in etapes.iter().enumerate() {
                if !avec_equipement && demandes.is_empty() {
                    continue;
                }
                let voulues: Vec<(&str, NoeudXml)> = if *avec_equipement {
                    vec![("r1", config_de(&format!("etape-{k}")))]
                } else {
                    Vec::new()
                };
                let txn = banc.transaction(&voulues, &demandes_en_annexes(demandes));
                let ctx = banc.ctx();
                let options = banc.options();
                let plan = ok(txn.planifier(&ctx, &options), "plan");
                reussi(txn.appliquer(&ctx, &plan, &options).await);
                appliquer_modele(&mut modele, demandes);
                if releve(banc) != modele {
                    return false;
                }
            }
            true
        });
        prop_assert!(verdict, "le magasin diffère du modèle");
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}

// exigence: BRIEF-SIG-1
#[test]
fn prop_annexe_ne_change_pas_les_messages_aux_equipements() {
    let Some(ids) = parent_ou_enfant("prop_annexe_ne_change_pas_les_messages_aux_equipements")
    else {
        return;
    };
    let mut runner = TestRunner::new(reglage());
    let strategie = (
        1usize..=2,
        prop::collection::vec((0usize..CLES.len(), prop::option::of(1u16..500)), 1..4),
    );
    let resultat = runner.run(&strategie, |(n, brutes)| {
        // octets reconnaissables : un préfixe fixe et un numéro, jamais dans un message
        let demandes: Vec<(usize, Option<Vec<u8>>)> = brutes
            .iter()
            .map(|(c, o)| (*c, o.map(|x| format!("ANNEXE-PROP-{x}-FIN").into_bytes())))
            .collect();
        let verdict = bloquer(async {
            let banc = Banc::creer(ids.clone(), specs(n)).await;
            let noms: Vec<String> = (1..=n).map(|i| format!("r{i}")).collect();
            let voulues: Vec<(&str, NoeudXml)> = noms
                .iter()
                .map(|nom| (nom.as_str(), config_de(&format!("nouvelle-{nom}"))))
                .collect();
            let sans = banc.transaction(&voulues, &[]);
            let avec = banc.transaction(&voulues, &demandes_en_annexes(&demandes));
            let plan_sans = ok(sans.planifier(&banc.ctx(), &banc.options()), "plan sans");
            let ctx = banc.ctx();
            let options = banc.options();
            let plan_avec = ok(avec.planifier(&ctx, &options), "plan avec");
            let mut ok_plan = plan_sans.empreinte == plan_avec.empreinte
                && plan_sans.resume() == plan_avec.resume()
                && plan_sans.est_vide() == plan_avec.est_vide();
            reussi(avec.appliquer(&ctx, &plan_avec, &options).await);
            for nom in &noms {
                let sim = banc.sim(nom);
                ok_plan &= ops_de(sim) == ops_type_a();
                for message in sim.journal() {
                    for (_, o) in &demandes {
                        if let Some(octets) = o {
                            ok_plan &= !message.octets.windows(octets.len()).any(|f| f == octets);
                        }
                    }
                }
            }
            ok_plan
        });
        prop_assert!(verdict, "une annexe a changé le plan ou les messages");
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}
