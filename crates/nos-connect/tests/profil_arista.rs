//! Tests d'acceptation verrouillés (WP513T) : profil déclaratif Arista EOS (gNMI, OpenConfig).
//!
//! Aucun banc requis : le simulateur gNMI de `nos-testkit` (WP502, réalisé par WP511) joue un EOS
//! qui annonce des modèles OpenConfig, sous TLS (certificat de test `rcgen`). Le profil lu est celui
//! du dépôt, `profils/arista-eos/` (écrit par WP513). Données, modèles YANG et noms : inventés ou
//! publics (noms de modèles OpenConfig), aucun contenu constructeur.
//!
//! Les tests `p01` à `p07` jugent le profil et le client. Les tests `b01` à `b09` y rejouent « à
//! blanc », contre le simulateur, les neuf scénarios du banc (`banc_eos.rs`) : même enchaînement,
//! mêmes vérifications, sans EOS. Ils portent les mêmes noms que ceux du banc parce que la ligne
//! `done_when` de la spec les cherche dans ce fichier-ci (voir le rapport).
//!
//! Choix de lecture :
//! - une erreur rendue par `ClientGnmi` est enveloppée (`Operation { .. }`) : on teste par `cause()` ;
//! - le simulateur n'a pas de modèle YANG : son schéma léger est écrit ici, avec des noms locaux
//!   OpenConfig ; le schéma `nos-yang` des tests `p03` et `p04` est un module inventé ;
//! - `serde_json` n'est pas une dépendance de test de la crate : un `Value` s'obtient par
//!   `ValeurControle::vers_json` et se compare par son texte canonique (clés triées) ;
//! - les tests qui attendent un délai ont des marges larges (machine chargée).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
use nos_connect::gnmi::{
    CheminGnmi, ClientGnmi, EncodageGnmi, GenreMessageGnmi, MasqueValeurs, MessageGnmi,
    MiseAJourGnmi, NotificationGnmi, ObservateurGnmi, OperationGnmi, OptionsProjection,
    OrigineGnmi, ParametresGnmi, PlanSet, TypeDonneesGnmi, ValeurGnmi, VerificationTls,
    decoder_message_gnmi,
};
use nos_connect::netconf_transport::{DelaisTransport, Secret};
use nos_connect::profil::{
    NiveauSupport, ProfilEquipement, RegistreProfils, StrategieEcriture, TransportProfil,
};
use nos_data::chemin::CheminDonnees;
use nos_data::fusion::Edition;
use nos_data::valeur::Valeur;
use nos_testkit::sim_comportements::Repetition;
use nos_testkit::sim_gnmi::{
    AuthentificationGnmi, CheminControle, ConfigSimulateurGnmi, DeclencheurGnmi, EffetGnmi,
    ElementControle, EncodageControle, FeuilleSimulee, FixtureTls, IdentifiantGnmi, ListeSimulee,
    ModeleControle, OptionsFixtureTls, PanneGnmi, PoigneeSimulateurGnmi, RpcGnmi, SchemaGnmiLeger,
    SecretGnmi, SimulateurGnmi, TypeFeuille, ValeurControle,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

// ---------------------------------------------------------------------------------------
// Constantes et aides (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

const UTILISATEUR: &str = "nos-test";
const MOT_DE_PASSE: &str = "nos-test-mdp-invente-513";
const MODELES_OPENCONFIG: [&str; 3] = [
    "openconfig-interfaces",
    "openconfig-vlan",
    "openconfig-network-instance",
];

/// État initial du faux équipement (noms locaux OpenConfig). `Ethernet1` sert aux tests de lecture
/// et d'écriture simples, `Ethernet2` et `Ethernet3` restent nus pour les scénarios `b03` à `b09`.
const INITIAL: &str = r#"{
  "interfaces": {"interface": [
    {"name": "Ethernet1", "config": {"name": "Ethernet1", "description": "initial", "mtu": 1500, "enabled": true}},
    {"name": "Ethernet2", "config": {"name": "Ethernet2", "enabled": true}},
    {"name": "Ethernet3", "config": {"name": "Ethernet3", "enabled": true}}
  ]},
  "network-instances": {"network-instance": [
    {"name": "default", "config": {"name": "default"}}
  ]}
}"#;

const INSTANCE: &str = "/network-instances/network-instance[name=default]";

/// Exécute une expression JSON et rend un `serde_json::Value` sans nommer la crate.
macro_rules! json {
    ($texte:expr) => {
        ok(
            ValeurControle::JsonIetf($texte.as_bytes().to_vec()).vers_json(),
            "JSON de test",
        )
    };
}

fn racine_depot() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    match resultat {
        Ok(v) => v,
        Err(e) => panic!("{contexte} : {e:?}"),
    }
}

fn erreur_de<T: std::fmt::Debug>(
    resultat: Result<T, ErreurConnexion>,
    contexte: &str,
) -> ErreurConnexion {
    match resultat {
        Ok(v) => panic!("{contexte} : succès inattendu ({v:?})"),
        Err(e) => e,
    }
}

fn quelque<T>(option: Option<T>, contexte: &str) -> T {
    match option {
        Some(v) => v,
        None => panic!("{contexte} : absent"),
    }
}

fn profil_du_depot() -> ProfilEquipement {
    ok(
        ProfilEquipement::charger(&racine_depot().join("profils/arista-eos")),
        "profil arista-eos",
    )
}

/// Tous les fichiers sous `racine` (récursif, ordre stable). Un dossier absent donne une liste vide.
fn fichiers_sous(racine: &Path) -> Vec<PathBuf> {
    let mut resultat = Vec::new();
    let mut a_voir = vec![racine.to_path_buf()];
    while let Some(dossier) = a_voir.pop() {
        let Ok(entrees) = std::fs::read_dir(&dossier) else {
            continue;
        };
        for entree in entrees.flatten() {
            let chemin = entree.path();
            if chemin.is_dir() {
                a_voir.push(chemin);
            } else {
                resultat.push(chemin);
            }
        }
    }
    resultat.sort();
    resultat
}

fn chemin(texte: &str) -> CheminGnmi {
    ok(CheminGnmi::analyser(texte, OrigineGnmi::Openconfig), texte)
}

fn chemin_controle(elements: &[(&str, Option<(&str, &str)>)]) -> CheminControle {
    CheminControle {
        origine: Some("openconfig".to_owned()),
        elements: elements
            .iter()
            .map(|(nom, cle)| ElementControle {
                nom: (*nom).to_owned(),
                cles: cle
                    .iter()
                    .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                    .collect::<BTreeMap<_, _>>(),
            })
            .collect(),
    }
}

fn maj(texte_chemin: &str, json: &str) -> MiseAJourGnmi {
    MiseAJourGnmi {
        chemin: chemin(texte_chemin),
        valeur: ValeurGnmi::JsonIetf(json.as_bytes().to_vec()),
    }
}

fn plan_maj(mises_a_jour: Vec<MiseAJourGnmi>) -> PlanSet {
    PlanSet {
        mises_a_jour,
        ..PlanSet::default()
    }
}

/// Texte canonique (clés triées) d'une charge JSON.
fn canon(octets: &[u8]) -> String {
    ok(
        ValeurControle::JsonIetf(octets.to_vec()).vers_json(),
        "charge JSON",
    )
    .to_string()
}

/// Concatène le texte de toutes les valeurs d'une lecture.
fn texte_notifications(notifications: &[NotificationGnmi]) -> String {
    let mut texte = String::new();
    for n in notifications {
        for m in &n.mises_a_jour {
            match &m.valeur {
                ValeurGnmi::JsonIetf(o) | ValeurGnmi::Json(o) => {
                    texte.push_str(&String::from_utf8_lossy(o));
                }
                autre => texte.push_str(&format!("{autre:?}")),
            }
            texte.push('\n');
        }
    }
    texte
}

fn donnees_canon(sim: &PoigneeSimulateurGnmi) -> String {
    quelque(sim.donnees("openconfig"), "données openconfig").to_string()
}

/// Observateur qui garde les octets exacts envoyés.
#[derive(Default)]
struct Capture {
    envoyes: Mutex<Vec<(OperationGnmi, Vec<u8>)>>,
}

impl Capture {
    fn sets(&self) -> Vec<Vec<u8>> {
        let garde = match self.envoyes.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        garde
            .iter()
            .filter(|(op, _)| *op == OperationGnmi::Set)
            .map(|(_, o)| o.clone())
            .collect()
    }
}

impl ObservateurGnmi for Capture {
    fn envoye(&self, operation: OperationGnmi, message: &[u8]) {
        let mut garde = match self.envoyes.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        garde.push((operation, message.to_vec()));
    }

    fn recu(&self, _operation: OperationGnmi, _message: &[u8]) {}
}

// ---------------------------------------------------------------------------------------
// Faux EOS : schéma léger, données, simulateur, client
// ---------------------------------------------------------------------------------------

fn liste(chemin: &str, cles: &[&str]) -> ListeSimulee {
    ListeSimulee {
        chemin: chemin.to_owned(),
        cles: cles.iter().map(|c| (*c).to_owned()).collect(),
    }
}

fn feuille(chemin: &str, type_feuille: TypeFeuille) -> FeuilleSimulee {
    FeuilleSimulee {
        chemin: chemin.to_owned(),
        type_feuille,
        config: true,
    }
}

fn texte_libre() -> TypeFeuille {
    TypeFeuille::Chaine { longueur_max: None }
}

fn entier(min: i64, max: i64) -> TypeFeuille {
    TypeFeuille::Entier { min, max }
}

/// Schéma léger OpenConfig du faux équipement : interfaces, VLAN, BGP, routes statiques.
fn schema_leger() -> SchemaGnmiLeger {
    let i = "/interfaces/interface";
    let sub = "/interfaces/interface/subinterfaces/subinterface";
    let ni = "/network-instances/network-instance";
    let proto = "/network-instances/network-instance/protocols/protocol";
    let listes = vec![
        liste(i, &["name"]),
        liste(sub, &["index"]),
        liste(&format!("{sub}/ipv4/addresses/address"), &["ip"]),
        liste(ni, &["name"]),
        liste(&format!("{ni}/vlans/vlan"), &["vlan-id"]),
        liste(proto, &["identifier", "name"]),
        liste(
            &format!("{proto}/bgp/neighbors/neighbor"),
            &["neighbor-address"],
        ),
        liste(&format!("{proto}/static-routes/static"), &["prefix"]),
        liste(
            &format!("{proto}/static-routes/static/next-hops/next-hop"),
            &["index"],
        ),
    ];
    let mut feuilles = vec![
        feuille(&format!("{i}/name"), texte_libre()),
        feuille(&format!("{i}/config/name"), texte_libre()),
        feuille(
            &format!("{i}/config/description"),
            TypeFeuille::Chaine {
                longueur_max: Some(80),
            },
        ),
        feuille(&format!("{i}/config/mtu"), entier(68, 9216)),
        feuille(&format!("{i}/config/enabled"), TypeFeuille::Booleen),
        feuille(&format!("{sub}/index"), entier(0, 65535)),
        feuille(&format!("{sub}/config/index"), entier(0, 65535)),
        feuille(&format!("{sub}/ipv4/addresses/address/ip"), texte_libre()),
        feuille(
            &format!("{sub}/ipv4/addresses/address/config/ip"),
            texte_libre(),
        ),
        feuille(
            &format!("{sub}/ipv4/addresses/address/config/prefix-length"),
            entier(0, 32),
        ),
        feuille(
            &format!("{i}/ethernet/switched-vlan/config/interface-mode"),
            TypeFeuille::Enumeration(vec!["ACCESS".to_owned(), "TRUNK".to_owned()]),
        ),
        feuille(
            &format!("{i}/ethernet/switched-vlan/config/access-vlan"),
            entier(1, 4094),
        ),
        feuille(&format!("{ni}/name"), texte_libre()),
        feuille(&format!("{ni}/config/name"), texte_libre()),
        feuille(&format!("{ni}/vlans/vlan/vlan-id"), entier(1, 4094)),
        feuille(&format!("{ni}/vlans/vlan/config/vlan-id"), entier(1, 4094)),
        feuille(&format!("{ni}/vlans/vlan/config/name"), texte_libre()),
        feuille(
            &format!("{ni}/vlans/vlan/config/status"),
            TypeFeuille::Enumeration(vec!["ACTIVE".to_owned(), "SUSPENDED".to_owned()]),
        ),
        feuille(&format!("{proto}/identifier"), texte_libre()),
        feuille(&format!("{proto}/name"), texte_libre()),
        feuille(&format!("{proto}/config/identifier"), texte_libre()),
        feuille(&format!("{proto}/config/name"), texte_libre()),
        feuille(
            &format!("{proto}/bgp/global/config/as"),
            entier(1, 4_294_967_295),
        ),
        feuille(
            &format!("{proto}/bgp/global/config/router-id"),
            texte_libre(),
        ),
        feuille(
            &format!("{proto}/bgp/neighbors/neighbor/neighbor-address"),
            texte_libre(),
        ),
        feuille(
            &format!("{proto}/bgp/neighbors/neighbor/config/neighbor-address"),
            texte_libre(),
        ),
        feuille(
            &format!("{proto}/bgp/neighbors/neighbor/config/peer-as"),
            entier(1, 4_294_967_295),
        ),
    ];
    let statique = format!("{proto}/static-routes/static");
    for f in [
        format!("{statique}/prefix"),
        format!("{statique}/config/prefix"),
        format!("{statique}/next-hops/next-hop/config/next-hop"),
    ] {
        feuilles.push(feuille(&f, texte_libre()));
    }
    for f in [
        format!("{statique}/next-hops/next-hop/index"),
        format!("{statique}/next-hops/next-hop/config/index"),
    ] {
        feuilles.push(feuille(&f, texte_libre()));
    }
    SchemaGnmiLeger { listes, feuilles }
}

fn modeles_controle(noms: &[&str]) -> Vec<ModeleControle> {
    noms.iter()
        .map(|nom| ModeleControle {
            nom: (*nom).to_owned(),
            organisation: "OpenConfig working group".to_owned(),
            version: "1.0.0".to_owned(),
        })
        .collect()
}

struct Faux {
    sim: PoigneeSimulateurGnmi,
    fixture: FixtureTls,
}

/// Démarre un faux EOS qui annonce `modeles` et `encodages`, exige `OpenConfig` en origine.
async fn demarrer_faux(
    modeles: &[&str],
    encodages: Vec<EncodageControle>,
    details_set_precis: bool,
) -> Faux {
    let fixture = ok(
        FixtureTls::generer(&OptionsFixtureTls::par_defaut()),
        "certificat de test",
    );
    let mut config = ConfigSimulateurGnmi::nouvelle("eos-sim-513", fixture.identite_serveur());
    config.authentification = AuthentificationGnmi::Identifiants(vec![IdentifiantGnmi {
        utilisateur: UTILISATEUR.to_owned(),
        mot_de_passe: SecretGnmi::nouveau(MOT_DE_PASSE),
    }]);
    config.encodages = encodages;
    config.modeles = modeles_controle(modeles);
    config.origine_par_defaut = "openconfig".to_owned();
    config
        .schemas
        .insert("openconfig".to_owned(), schema_leger());
    config
        .donnees_initiales
        .insert("openconfig".to_owned(), json!(INITIAL));
    config.particularites.origine_obligatoire = true;
    config.particularites.details_set_precis = details_set_precis;
    config.horodatage_fixe_ns = Some(1_700_000_000_000_000_000);
    let sim = ok(
        SimulateurGnmi::demarrer(config).await,
        "démarrage du simulateur",
    );
    Faux { sim, fixture }
}

async fn faux_complet() -> Faux {
    demarrer_faux(
        &MODELES_OPENCONFIG,
        vec![EncodageControle::JsonIetf, EncodageControle::Json],
        true,
    )
    .await
}

fn parametres(faux: &Faux) -> ParametresGnmi {
    ParametresGnmi::nouveau(
        "eos-sim",
        "127.0.0.1",
        "localhost",
        VerificationTls::Autorite(faux.fixture.autorite_pem.clone()),
        UTILISATEUR,
        Secret::nouveau(MOT_DE_PASSE.to_owned()),
    )
    .avec_port(faux.sim.adresse().port())
}

const MODULE_INTERFACES: &str = r#"
module nos-test-interfaces {
  yang-version 1.1;
  namespace "urn:nos:test:interfaces";
  prefix nti;
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      container config {
        leaf name { type string; }
        leaf description { type string { length "0..80"; } }
        leaf mtu { type uint16 { range "68..9216"; } }
        leaf enabled { type boolean; }
      }
    }
  }
}
"#;

fn schema_yang() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_INTERFACES, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du schéma de test"))
}

/// Faux EOS + client connecté (schéma, observateur).
struct Banc {
    faux: Faux,
    client: ClientGnmi,
    capture: Arc<Capture>,
}

impl Banc {
    async fn nouveau() -> Banc {
        let faux = faux_complet().await;
        let capture = Arc::new(Capture::default());
        let client = ok(
            ClientGnmi::connecter(parametres(&faux)).await,
            "connexion au faux EOS",
        )
        .avec_schema(schema_yang())
        .avec_observateur(capture.clone());
        Banc {
            faux,
            client,
            capture,
        }
    }

    async fn fin(self) {
        let _ = self.client.fermer().await;
        self.faux.sim.arreter().await;
    }

    /// Lecture de configuration d'un chemin, rendue en texte.
    async fn lire_texte(&mut self, texte_chemin: &str) -> String {
        let notifications = ok(
            self.client
                .lire_notifications(&[chemin(texte_chemin)], TypeDonneesGnmi::Config)
                .await,
            "lecture",
        );
        texte_notifications(&notifications)
    }

    async fn appliquer(&mut self, plan: &PlanSet) {
        let resultat = ok(self.client.appliquer(plan).await, "application du plan");
        assert_eq!(resultat.operations.len(), plan.nombre_operations());
    }
}

// ---------------------------------------------------------------------------------------
// Tests sans banc
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-3
// exigence: BRIEF-PROD-4
#[test]
fn p01_chargement_profil_arista() {
    let dossier = racine_depot().join("profils/arista-eos");
    let profil = profil_du_depot();
    assert_eq!(profil.nom, "arista-eos");
    assert!(profil.marque.eq_ignore_ascii_case("arista"));
    assert_eq!(profil.niveau_support, NiveauSupport::Simulateur);
    assert!(
        matches!(profil.transport_principal(), TransportProfil::Gnmi(_)),
        "le transport principal doit être gNMI"
    );
    assert!(profil.valider_structure().is_ok());
    assert_eq!(
        ok(
            profil.strategie_ecriture_effective(),
            "stratégie d'écriture"
        ),
        StrategieEcriture::SetGnmi
    );
    let gnmi = quelque(profil.parametres_gnmi(), "paramètres gNMI");
    assert_eq!(gnmi.encodage, EncodageGnmi::JsonIetf);
    assert_eq!(gnmi.origine, OrigineGnmi::Openconfig);
    assert_eq!(gnmi.port, 6030);
    assert!(!gnmi.chemins_lecture.is_empty());
    for module in MODELES_OPENCONFIG {
        assert!(
            gnmi.modeles_requis.iter().any(|m| m == module),
            "modèle requis absent du profil : {module}"
        );
    }
    let openconfig = quelque(profil.extensions.openconfig.as_ref(), "section openconfig");
    for module in MODELES_OPENCONFIG {
        assert!(openconfig.modules.iter().any(|m| m == module), "{module}");
    }
    // Éligibilité au kit de conformité : au moins un fragment, et il existe sous le dossier du profil.
    let kit = quelque(profil.extensions.kit_conformite.as_ref(), "kit_conformite");
    assert!(!kit.fragments.is_empty());
    for fragment in &kit.fragments {
        assert!(
            dossier.join(fragment).is_file(),
            "fragment absent : {fragment}"
        );
    }
    // Le registre du dépôt connaît le profil et le registre central le cite.
    let registre = ok(
        RegistreProfils::depuis_repertoire(&racine_depot().join("profils")),
        "registre des profils",
    );
    assert!(registre.obtenir("arista-eos").is_some());
    let texte_registre = ok(
        std::fs::read_to_string(racine_depot().join("profils/registre.yaml")),
        "profils/registre.yaml",
    );
    assert!(texte_registre.contains("arista-eos"));
}

// exigence: gNMI-spec-3.2-MUST-1
#[tokio::test]
async fn p02_validation_modeles_openconfig_requis() {
    let profil = profil_du_depot();

    // Équipement complet : le profil le reconnaît et rend ses réglages.
    let complet = faux_complet().await;
    let client = ok(
        ClientGnmi::connecter(parametres(&complet)).await,
        "connexion",
    );
    let capacites = client.capacites_negociees().clone();
    assert!(profil.reconnait_gnmi(&capacites));
    let reglages = ok(profil.reglages_gnmi(&capacites), "réglages gNMI");
    assert_eq!(reglages.encodage, EncodageGnmi::JsonIetf);
    assert_eq!(reglages.origine, OrigineGnmi::Openconfig);
    let mut registre = RegistreProfils::nouveau();
    ok(registre.ajouter(profil.clone()), "ajout au registre");
    let reconnu = ok(registre.reconnaitre_gnmi(&capacites), "reconnaissance");
    assert_eq!(reconnu.nom, "arista-eos");
    let _ = client.fermer().await;
    complet.sim.arreter().await;

    // Un module obligatoire manque : refus typé qui le nomme, avant toute écriture.
    let sans_vlan = demarrer_faux(
        &["openconfig-interfaces", "openconfig-network-instance"],
        vec![EncodageControle::JsonIetf],
        true,
    )
    .await;
    let client = ok(
        ClientGnmi::connecter(parametres(&sans_vlan)).await,
        "connexion",
    );
    let erreur = erreur_de(
        profil.reglages_gnmi(client.capacites_negociees()),
        "module OpenConfig absent",
    );
    assert!(
        matches!(&erreur, ErreurConnexion::ModeleAbsent { module, .. } if module.contains("vlan")),
        "attendu ModeleAbsent(vlan), reçu : {erreur:?}"
    );
    let _ = client.fermer().await;
    sans_vlan.sim.arreter().await;

    // Un équipement qui n'annonce pas JSON_IETF est refusé dès la connexion.
    let sans_ietf = demarrer_faux(&MODELES_OPENCONFIG, vec![EncodageControle::Json], true).await;
    let erreur = erreur_de(
        ClientGnmi::connecter(parametres(&sans_ietf)).await,
        "encodage JSON_IETF absent",
    );
    assert!(
        matches!(erreur.cause(), ErreurConnexion::FonctionNonSupportee { fonction, .. } if fonction.contains("JSON_IETF")),
        "attendu FonctionNonSupportee(JSON_IETF), reçu : {erreur:?}"
    );
    sans_ietf.sim.arreter().await;
}

// exigence: gNMI-spec-3.3-MUST-1
#[tokio::test]
async fn p03_lecture_get_arbre_openconfig() {
    let mut banc = Banc::nouveau().await;
    let arbre = ok(
        banc.client
            .lire(&[chemin("/interfaces")], TypeDonneesGnmi::Config)
            .await,
        "lecture de /interfaces",
    );
    let base = "/nos-test-interfaces:interfaces/interface[name='Ethernet1']/config";
    let lire = |suffixe: &str| {
        let c = ok(
            CheminDonnees::analyser(&format!("{base}/{suffixe}")),
            suffixe,
        );
        arbre.obtenir(&c).and_then(|v| v.valeur().cloned())
    };
    assert_eq!(lire("mtu"), Some(Valeur::Uint16(1500)));
    assert_eq!(
        lire("description"),
        Some(Valeur::Chaine("initial".to_owned()))
    );
    assert_eq!(lire("enabled"), Some(Valeur::Booleen(true)));
    let autre = ok(
        CheminDonnees::analyser(
            "/nos-test-interfaces:interfaces/interface[name='Ethernet3']/config/enabled",
        ),
        "chemin Ethernet3",
    );
    assert!(arbre.obtenir(&autre).is_some());
    // Une lecture est sans effet : aucun Set n'est parti.
    assert_eq!(banc.faux.sim.compteur_requetes(RpcGnmi::Set), 0);
    banc.fin().await;
}

// exigence: gNMI-spec-3.4-MUST-1
// exigence: BRIEF-SIG-1
#[tokio::test]
async fn p04_projection_plan_set_unique() {
    let mut banc = Banc::nouveau().await;
    let schema = schema_yang();
    let mut edition = Edition::nouvelle(Arc::clone(&schema));
    let base = "/nos-test-interfaces:interfaces/interface[name='Ethernet1']/config";
    for (suffixe, valeur) in [
        ("description", Valeur::Chaine("nos-test-p04".to_owned())),
        ("mtu", Valeur::Uint16(9000)),
    ] {
        let c = ok(
            CheminDonnees::analyser(&format!("{base}/{suffixe}")),
            suffixe,
        );
        ok(edition.ajouter(&c, None, Some(valeur), None), "édition");
    }

    let plan = ok(
        PlanSet::depuis_edition(
            &edition,
            &OptionsProjection::nouvelles(OrigineGnmi::Openconfig),
        ),
        "projection de l'édition",
    );
    // Une seule opération `update`, au plus profond chemin à enfant unique, rien d'autre.
    assert!(plan.suppressions.is_empty());
    assert!(plan.remplacements.is_empty());
    assert_eq!(plan.mises_a_jour.len(), 1);
    assert_eq!(
        plan.mises_a_jour[0].chemin,
        chemin("/interfaces/interface[name=Ethernet1]/config")
    );
    let ValeurGnmi::JsonIetf(octets) = &plan.mises_a_jour[0].valeur else {
        panic!("la valeur d'un update doit être en JSON_IETF");
    };
    assert_eq!(
        canon(octets),
        json!(r#"{"description": "nos-test-p04", "mtu": 9000}"#).to_string()
    );

    // Le plan affiché : une ligne par opération, l'update annoncé.
    let affiche = plan.decrire(Some(&schema), &MasqueValeurs::par_defaut());
    assert_eq!(affiche.lines().count(), 1);
    assert!(affiche.starts_with("update "), "plan affiché : {affiche}");

    // Ce qui part est le plan : un seul Set, octets identiques côté client et côté équipement.
    banc.appliquer(&plan).await;
    let envoyes = banc.capture.sets();
    assert_eq!(envoyes.len(), 1);
    let recus: Vec<Vec<u8>> = banc
        .faux
        .sim
        .journal_requetes()
        .into_iter()
        .filter(|r| r.rpc == RpcGnmi::Set)
        .map(|r| r.octets)
        .collect();
    assert_eq!(recus, envoyes);
    let decode = ok(
        decoder_message_gnmi(&envoyes[0], GenreMessageGnmi::RequeteEcriture),
        "décodage du Set envoyé",
    );
    assert!(matches!(&decode, MessageGnmi::RequeteEcriture(p) if *p == plan));

    // La fusion a laissé le reste de l'interface intact.
    let donnees = donnees_canon(&banc.faux.sim);
    assert!(donnees.contains("nos-test-p04"));
    assert!(donnees.contains("9000"));
    assert!(donnees.contains("Ethernet2"));
    banc.fin().await;
}

// exigence: gNMI-spec-3.4.3-MUST-1
// exigence: gNMI-spec-3.4-MUST-1
#[tokio::test]
async fn p05_echec_transaction_set_rollback() {
    let mut banc = Banc::nouveau().await;
    let avant = donnees_canon(&banc.faux.sim);
    // Première opération valide, seconde hors plage (MTU) : le tout est refusé, rien n'est appliqué.
    let plan = plan_maj(vec![
        maj(
            "/interfaces/interface[name=Ethernet1]/config/description",
            "\"nos-test-p05\"",
        ),
        maj("/interfaces/interface[name=Ethernet1]/config/mtu", "100000"),
    ]);
    let erreur = erreur_de(
        banc.client.appliquer(&plan).await,
        "Set avec valeur hors plage",
    );
    assert!(
        matches!(erreur.cause(), ErreurConnexion::GnmiStatut { code: 3, .. }),
        "attendu INVALID_ARGUMENT (3), reçu : {erreur:?}"
    );
    assert_eq!(erreur.effet_ecriture(), EffetEcriture::Inchange);
    // L'équipement n'a pas bougé d'un octet et le message ne montre aucun secret.
    assert_eq!(donnees_canon(&banc.faux.sim), avant);
    assert!(!format!("{erreur:?}").contains(MOT_DE_PASSE));
    assert!(!erreur.to_string().contains(MOT_DE_PASSE));
    // Le refus nomme le chemin fautif (détails précis activés sur ce faux équipement).
    assert!(format!("{erreur:?}").contains("mtu"));
    banc.fin().await;
}

// exigence: BRIEF-TEST-6
#[tokio::test]
async fn p06_simulateur_arista_muet() {
    let faux = faux_complet().await;
    let delais = DelaisTransport {
        connexion: Duration::from_secs(10),
        reponse: Duration::from_millis(1500),
    };
    let mut client = ok(
        ClientGnmi::connecter(parametres(&faux).avec_delais(delais)).await,
        "connexion",
    );
    let avant = donnees_canon(&faux.sim);

    // Lecture sans réponse : le délai configuré est respecté (marges larges).
    faux.sim.definir_pannes(vec![PanneGnmi {
        declencheur: DeclencheurGnmi::Rpc(RpcGnmi::Get),
        effet: EffetGnmi::Muet,
        repetition: Repetition::Toujours,
    }]);
    let debut = Instant::now();
    let erreur = erreur_de(
        client
            .lire_notifications(&[chemin("/interfaces")], TypeDonneesGnmi::Config)
            .await,
        "Get d'un équipement muet",
    );
    let ecoule = debut.elapsed();
    assert!(
        matches!(erreur.cause(), ErreurConnexion::DelaiDepasse { operation, .. } if operation == "get"),
        "attendu DelaiDepasse(get), reçu : {erreur:?}"
    );
    assert!(
        ecoule >= Duration::from_millis(1000),
        "trop court : {ecoule:?}"
    );
    assert!(ecoule < Duration::from_secs(30), "trop long : {ecoule:?}");
    assert_eq!(erreur.effet_ecriture(), EffetEcriture::Inchange);

    // Écriture sans réponse : résultat incertain, session inutilisable, aucun nouvel essai.
    faux.sim.definir_pannes(vec![PanneGnmi {
        declencheur: DeclencheurGnmi::Rpc(RpcGnmi::Set),
        effet: EffetGnmi::Muet,
        repetition: Repetition::Toujours,
    }]);
    let plan = plan_maj(vec![maj(
        "/interfaces/interface[name=Ethernet2]/config/description",
        "\"nos-test-p06\"",
    )]);
    let debut = Instant::now();
    let erreur = erreur_de(client.appliquer(&plan).await, "Set d'un équipement muet");
    let ecoule = debut.elapsed();
    assert!(
        matches!(erreur.cause(), ErreurConnexion::DelaiDepasse { operation, .. } if operation == "set"),
        "attendu DelaiDepasse(set), reçu : {erreur:?}"
    );
    assert!(
        ecoule >= Duration::from_millis(1000),
        "trop court : {ecoule:?}"
    );
    assert!(ecoule < Duration::from_secs(30), "trop long : {ecoule:?}");
    assert_eq!(erreur.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!client.est_utilisable());
    assert_eq!(donnees_canon(&faux.sim), avant);
    let _ = client.fermer().await;
    faux.sim.arreter().await;
}

// exigence: BRIEF-PROD-3
#[test]
fn p07_absence_fichiers_yang_constructeur() {
    let dossier = racine_depot().join("profils/arista-eos");
    let fichiers = fichiers_sous(&dossier);
    // Un dossier vide ou absent ne prouve rien : le profil et sa documentation doivent exister.
    assert!(fichiers.iter().any(|f| f.ends_with("profil.yaml")));
    assert!(fichiers.iter().any(|f| f.ends_with("LISEZMOI.md")));
    for fichier in &fichiers {
        let extension = fichier
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        assert!(
            extension != "yang" && extension != "yin",
            "modèle YANG dans le profil : {}",
            fichier.display()
        );
    }
    // Aucun texte de modèle YANG collé dans un autre fichier (ni mot de passe littéral).
    for fichier in &fichiers {
        let texte = std::fs::read_to_string(fichier).unwrap_or_default();
        assert!(
            !texte
                .lines()
                .any(|l| l.trim_start().starts_with("module ") && l.trim_end().ends_with('{')),
            "texte de modèle YANG dans {}",
            fichier.display()
        );
        assert!(
            !texte.lines().any(|l| {
                let bas = l.to_ascii_lowercase();
                (bas.trim_start().starts_with("mot_de_passe:")
                    || bas.trim_start().starts_with("password:")
                    || bas.trim_start().starts_with("secret:"))
                    && !bas.contains(": ~")
                    && !bas.trim_end().ends_with(':')
            }),
            "secret littéral dans {}",
            fichier.display()
        );
    }
}

// ---------------------------------------------------------------------------------------
// Répétition à blanc des scénarios du banc, contre le simulateur (mêmes noms que `banc_eos.rs`)
// ---------------------------------------------------------------------------------------

// exigence: gNMI-spec-3.2-MUST-1
// exigence: BRIEF-TEST-4
#[tokio::test]
async fn b01_connexion_gnmi_tls_eos() {
    let mut banc = Banc::nouveau().await;
    assert!(banc.client.est_utilisable());
    assert!(
        banc.client
            .capacites_negociees()
            .prend_en_charge(EncodageGnmi::JsonIetf)
    );
    for module in MODELES_OPENCONFIG {
        assert!(
            banc.client.capacites_negociees().a_modele(module),
            "{module}"
        );
    }
    let nouvelles = ok(
        banc.client.capacites().await,
        "nouvelle demande Capabilities",
    );
    assert_eq!(
        nouvelles.encodages,
        banc.client.capacites_negociees().encodages
    );
    assert_eq!(nouvelles.modeles.len(), MODELES_OPENCONFIG.len());

    // Mauvaise empreinte de certificat : refus de sécurité typé, jamais de repli.
    let mauvaise = ParametresGnmi {
        verification: VerificationTls::Empreinte("00".repeat(32)),
        ..parametres(&banc.faux)
    };
    let erreur = erreur_de(ClientGnmi::connecter(mauvaise).await, "empreinte fausse");
    assert!(
        matches!(erreur.cause(), ErreurConnexion::CertificatInvalide { .. }),
        "attendu CertificatInvalide, reçu : {erreur:?}"
    );
    banc.fin().await;
}

// exigence: gNMI-spec-3.3-MUST-1
#[tokio::test]
async fn b02_lecture_idempotente_eos() {
    let mut banc = Banc::nouveau().await;
    let premiere = banc.lire_texte("/interfaces").await;
    let seconde = banc.lire_texte("/interfaces").await;
    assert!(premiere.contains("Ethernet1"));
    assert_eq!(premiere, seconde);
    let instances_1 = banc.lire_texte("/network-instances").await;
    let instances_2 = banc.lire_texte("/network-instances").await;
    assert_eq!(instances_1, instances_2);
    assert_eq!(banc.faux.sim.compteur_requetes(RpcGnmi::Set), 0);
    banc.fin().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b03_configuration_interface_openconfig() {
    let mut banc = Banc::nouveau().await;
    let plan = plan_maj(vec![maj(
        "/interfaces/interface[name=Ethernet2]",
        r#"{"name": "Ethernet2",
            "config": {"name": "Ethernet2", "description": "nos-test-b03", "mtu": 9000, "enabled": true},
            "subinterfaces": {"subinterface": [{"index": 0, "config": {"index": 0},
              "ipv4": {"addresses": {"address": [{"ip": "192.0.2.1",
                "config": {"ip": "192.0.2.1", "prefix-length": 30}}]}}}]}}"#,
    )]);
    banc.appliquer(&plan).await;
    let relu = banc
        .lire_texte("/interfaces/interface[name=Ethernet2]")
        .await;
    assert!(relu.contains("nos-test-b03"));
    assert!(relu.contains("9000"));
    assert!(relu.contains("192.0.2.1"));
    banc.fin().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b04_configuration_vlan_openconfig() {
    let mut banc = Banc::nouveau().await;
    let plan = plan_maj(vec![
        maj(
            &format!("{INSTANCE}/vlans/vlan[vlan-id=100]"),
            r#"{"vlan-id": 100, "config": {"vlan-id": 100, "name": "nos-test-vlan100", "status": "ACTIVE"}}"#,
        ),
        maj(
            "/interfaces/interface[name=Ethernet3]/ethernet/switched-vlan/config",
            r#"{"interface-mode": "ACCESS", "access-vlan": 100}"#,
        ),
    ]);
    banc.appliquer(&plan).await;
    let vlan = banc.lire_texte(&format!("{INSTANCE}/vlans")).await;
    assert!(vlan.contains("nos-test-vlan100"));
    let acces = banc
        .lire_texte("/interfaces/interface[name=Ethernet3]")
        .await;
    assert!(acces.contains("ACCESS"));
    assert!(acces.contains("100"));
    banc.fin().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b05_configuration_bgp_openconfig() {
    let mut banc = Banc::nouveau().await;
    let plan = plan_maj(vec![maj(
        &format!("{INSTANCE}/protocols/protocol[identifier=BGP][name=BGP]"),
        r#"{"identifier": "BGP", "name": "BGP",
            "config": {"identifier": "BGP", "name": "BGP"},
            "bgp": {"global": {"config": {"as": 65001, "router-id": "192.0.2.1"}},
              "neighbors": {"neighbor": [{"neighbor-address": "192.0.2.2",
                "config": {"neighbor-address": "192.0.2.2", "peer-as": 65002}}]}}}"#,
    )]);
    banc.appliquer(&plan).await;
    let relu = banc.lire_texte(&format!("{INSTANCE}/protocols")).await;
    assert!(relu.contains("65001"));
    assert!(relu.contains("192.0.2.1"));
    assert!(relu.contains("192.0.2.2"));
    assert!(relu.contains("65002"));
    banc.fin().await;
}

// exigence: BRIEF-PROD-5
#[tokio::test]
async fn b06_configuration_route_statique_openconfig() {
    let mut banc = Banc::nouveau().await;
    let plan = plan_maj(vec![maj(
        &format!("{INSTANCE}/protocols/protocol[identifier=STATIC][name=static]"),
        r#"{"identifier": "STATIC", "name": "static",
            "config": {"identifier": "STATIC", "name": "static"},
            "static-routes": {"static": [{"prefix": "198.51.100.0/24",
              "config": {"prefix": "198.51.100.0/24"},
              "next-hops": {"next-hop": [{"index": "1",
                "config": {"index": "1", "next-hop": "192.0.2.2"}}]}}]}}"#,
    )]);
    banc.appliquer(&plan).await;
    let relu = banc.lire_texte(&format!("{INSTANCE}/protocols")).await;
    assert!(relu.contains("198.51.100.0/24"));
    assert!(relu.contains("192.0.2.2"));
    banc.fin().await;
}

// exigence: gNMI-spec-3.4.3-MUST-1
#[tokio::test]
async fn b07_rejet_valeur_invalide_eos() {
    let mut banc = Banc::nouveau().await;
    let avant = donnees_canon(&banc.faux.sim);
    let plan = plan_maj(vec![maj(
        "/interfaces/interface[name=Ethernet2]/config/mtu",
        "100000",
    )]);
    let erreur = erreur_de(banc.client.appliquer(&plan).await, "MTU hors plage");
    assert!(
        matches!(erreur.cause(), ErreurConnexion::GnmiStatut { code, .. } if *code != 0),
        "attendu un statut gRPC d'erreur, reçu : {erreur:?}"
    );
    assert_eq!(erreur.effet_ecriture(), EffetEcriture::Inchange);
    assert_eq!(donnees_canon(&banc.faux.sim), avant);
    banc.fin().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test]
async fn b08_detection_modification_externe() {
    let mut banc = Banc::nouveau().await;
    let avant = banc
        .lire_texte("/interfaces/interface[name=Ethernet2]")
        .await;
    assert!(!avant.contains("nos-test-externe"));

    // Modification faite hors du client (console de l'équipement) : aucun Set n'est passé par lui.
    let cible = chemin_controle(&[
        ("interfaces", None),
        ("interface", Some(("name", "Ethernet2"))),
        ("config", None),
        ("description", None),
    ]);
    ok(
        banc.faux
            .sim
            .ecrire_hors_bande(&cible, json!("\"nos-test-externe\"")),
        "écriture hors bande",
    );
    let apres = banc
        .lire_texte("/interfaces/interface[name=Ethernet2]")
        .await;
    assert!(apres.contains("nos-test-externe"));
    assert_ne!(avant, apres);
    assert_eq!(banc.faux.sim.compteur_requetes(RpcGnmi::Set), 0);
    assert!(banc.capture.sets().is_empty());
    banc.fin().await;
}

// exigence: BRIEF-TEST-4
#[tokio::test]
async fn b09_suppression_et_retour_etat_initial() {
    let mut banc = Banc::nouveau().await;
    let initial = donnees_canon(&banc.faux.sim);

    // Injections des scénarios b03 à b06 en un seul Set (une transaction).
    let injection = plan_maj(vec![
        maj(
            "/interfaces/interface[name=Ethernet2]",
            r#"{"name": "Ethernet2",
                "config": {"name": "Ethernet2", "description": "nos-test-b09", "mtu": 9000},
                "subinterfaces": {"subinterface": [{"index": 0, "config": {"index": 0}}]}}"#,
        ),
        maj(
            &format!("{INSTANCE}/vlans/vlan[vlan-id=100]"),
            r#"{"vlan-id": 100, "config": {"vlan-id": 100, "name": "nos-test-vlan100"}}"#,
        ),
        maj(
            &format!("{INSTANCE}/protocols/protocol[identifier=BGP][name=BGP]"),
            r#"{"identifier": "BGP", "name": "BGP", "config": {"identifier": "BGP", "name": "BGP"},
                "bgp": {"global": {"config": {"as": 65001}}}}"#,
        ),
        maj(
            &format!("{INSTANCE}/protocols/protocol[identifier=STATIC][name=static]"),
            r#"{"identifier": "STATIC", "name": "static",
                "config": {"identifier": "STATIC", "name": "static"}}"#,
        ),
    ]);
    banc.appliquer(&injection).await;
    assert_ne!(donnees_canon(&banc.faux.sim), initial);

    // Élagage : ce que les scénarios ont ajouté, et seulement cela, puis retour strict à l'initial.
    let elagage = PlanSet {
        suppressions: vec![
            chemin("/interfaces/interface[name=Ethernet2]/config/description"),
            chemin("/interfaces/interface[name=Ethernet2]/config/mtu"),
            chemin("/interfaces/interface[name=Ethernet2]/subinterfaces"),
            chemin(&format!("{INSTANCE}/vlans")),
            chemin(&format!("{INSTANCE}/protocols")),
        ],
        ..PlanSet::default()
    };
    banc.appliquer(&elagage).await;
    assert_eq!(donnees_canon(&banc.faux.sim), initial);
    let sets = banc.capture.sets();
    assert_eq!(sets.len(), 2);
    banc.fin().await;
}
