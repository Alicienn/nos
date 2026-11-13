//! Tests d'acceptation (WP521T) des étapes `gnmi` et `kit` de `nos-scenario`, et de la
//! vérification de syntaxe (`--verifier`) qui les connaît.
//!
//! Ces tests sont ROUGES tant que WP521 n'est pas réalisé : le moteur de J4 ne connaît ni
//! l'action `gnmi`, ni l'action `kit`, ni la cible `simulateur-gnmi`.
//!
//! # Format de scénario que WP521 doit accepter (fixé par ces tests)
//!
//! Le contrat WP502 nomme les étapes `gnmi` et `kit` sans donner leur syntaxe YAML : elle est
//! fixée ici, par les fixtures de `fixtures/scenario_multi/` et par les textes inline.
//!
//! - Cible `type: simulateur-gnmi` : un simulateur gNMI de `sim_gnmi` lancé dans le processus
//!   par le moteur (TLS généré à la volée, loopback, identifiants aléatoires). Clés facultatives :
//!   `donnees_initiales` (origine -> arbre JSON RFC 7951), `mode_datastore` (`standard`,
//!   `etat-reflete`, `lecture-seule`). Aucune étape `connecter` n'est nécessaire.
//! - Étape `gnmi` : une seule sous-commande parmi
//!   - `get: {chemins: [...], encodage: json_ietf|json|proto}` (`chemins` non vide) ;
//!   - `set: {supprimer: [chemin], remplacer: [{chemin, valeur}], mettre_a_jour: [{chemin, valeur}]}` ;
//!   - `capabilities: {}`.
//!     Les chemins sont du texte gNMI `[origine:]/a/b[k=v]` ; `Scenario::verifier` les analyse
//!     sans réseau (chemin mal formé : problème qui nomme l'étape).
//! - Attendu d'une étape `gnmi` (en plus de `ok`) : `valeurs` (liste de valeurs JSON, une par
//!   chemin demandé, dans l'ordre), `code_grpc` (nom gRPC : `NOT_FOUND`...), `message_grpc_contient`
//!   (liste de textes), `version_gnmi`, `encodages_contiennent`. Un nom de code inconnu, ou un
//!   attendu qui n'a pas de sens pour la sous-commande (`valeurs` sur un `set`), est refusé par
//!   `Scenario::verifier` (choix prudent : la vérification de syntaxe doit tout attraper sans
//!   réseau). Sans `code_grpc`, une erreur gRPC fait échouer l'étape ; avec `code_grpc`, une
//!   réussite fait échouer l'étape. Le message d'échec nomme le code attendu et le code obtenu.
//! - Étape `kit` : `kit: {profil: <dossier relatif au scénario>, controles: [KIT-01, ...]}`,
//!   `cible` obligatoire. Audit partiel (`OptionsAudit::controles`) : un audit partiel ne
//!   touche pas au registre. Attendu : `verdicts_kit` (code -> `reussi`|`echoue`|`non-applicable`)
//!   et `niveau_atteint`. Sans attendu, l'étape réussit si aucun contrôle demandé n'échoue ;
//!   sinon elle échoue et son message cite le code du contrôle fautif (`KIT-02`...). Avec
//!   `verdicts_kit`, chaque verdict doit être égal ; un écart nomme le contrôle.
//!
//! Aucune cible n'est un cible externe : tout se passe en processus, sur loopback. Les profils
//! de test sont inventés (aucune marque, aucun modèle constructeur).

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use nos_testkit::scenario::{
    ErreurScenario, OptionsExecution, Probleme, RapportScenario, Scenario, StatutEtape,
};

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn some<T>(option: Option<T>, contexte: &str) -> T {
    option.unwrap_or_else(|| panic!("{contexte} : valeur absente"))
}

/// Borne la durée d'un test : un blocage devient un échec (marge large : machine chargée).
async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(120), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Nom aléatoire (hexadécimal) précédé de `prefixe`.
fn aleatoire(prefixe: &str) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let mut h = RandomState::new().build_hasher();
    h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    h.write_u128(nanos);
    format!("{prefixe}{:016x}", h.finish())
}

/// Dossier temporaire supprimé à la fin du test.
struct Tmp(PathBuf);

impl Tmp {
    fn nouveau(prefixe: &str) -> Tmp {
        let chemin = std::env::temp_dir().join(aleatoire(prefixe));
        ok(
            std::fs::create_dir_all(&chemin),
            "création du dossier temporaire",
        );
        Tmp(chemin)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("scenario_multi")
}

fn options(captures: &Path) -> OptionsExecution {
    OptionsExecution {
        dossier_captures: captures.to_path_buf(),
        environnement: BTreeMap::new(),
        dossier_binaires: None,
    }
}

fn messages(problemes: &[Probleme]) -> Vec<String> {
    problemes.iter().map(|p| p.message.clone()).collect()
}

fn statuts(rapport: &RapportScenario) -> Vec<StatutEtape> {
    rapport.etapes.iter().map(|e| e.statut.clone()).collect()
}

fn noms_etapes(rapport: &RapportScenario) -> Vec<&str> {
    rapport.etapes.iter().map(|e| e.nom.as_str()).collect()
}

/// Message d'échec de l'étape `nom` (panique si elle n'a pas échoué).
fn echec_de(rapport: &RapportScenario, nom: &str) -> String {
    let etape = some(
        rapport.etapes.iter().find(|e| e.nom == nom),
        &format!("étape {nom} absente du rapport"),
    );
    match &etape.statut {
        StatutEtape::Echouee(message) => message.clone(),
        autre => panic!("l'étape {nom} devait échouer : {autre:?}"),
    }
}

/// Charge un scénario de fixture, contrôle qu'il est sans problème, puis le joue.
async fn jouer_fixture(relatif: &str) -> RapportScenario {
    let chemin = fixtures().join(relatif);
    let scenario = ok(Scenario::charger(&chemin), "chargement de la fixture");
    let problemes = scenario.verifier();
    assert!(
        problemes.is_empty(),
        "verifier() sur {relatif} : {:?}",
        messages(&problemes)
    );
    let tmp = Tmp::nouveau("multi_captures_");
    ok(
        borne(scenario.executer(&options(tmp.chemin()))).await,
        "exécution du scénario",
    )
}

/// Analyse et joue un texte de scénario ; `dossier` est la base des chemins relatifs.
async fn jouer_texte(texte: &str, dossier: &Path) -> RapportScenario {
    let scenario = ok(Scenario::analyser(texte, dossier), "analyse du texte");
    let problemes = scenario.verifier();
    assert!(
        problemes.is_empty(),
        "verifier() sur un texte de test : {:?}",
        messages(&problemes)
    );
    let tmp = Tmp::nouveau("multi_captures_");
    ok(
        borne(scenario.executer(&options(tmp.chemin()))).await,
        "exécution du scénario",
    )
}

/// Problèmes d'un fichier, qu'ils viennent de l'analyse ou de `verifier`.
fn problemes_du_fichier(chemin: &Path) -> Vec<Probleme> {
    match Scenario::charger(chemin) {
        Err(ErreurScenario::Invalide { problemes, .. }) => problemes,
        Err(autre) => panic!("{} : erreur inattendue {autre:?}", chemin.display()),
        Ok(scenario) => scenario.verifier(),
    }
}

// ---------------------------------------------------------------------------------------
// Textes de scénario
// ---------------------------------------------------------------------------------------

const ENTETE: &str = "version: 1\ndescription: \"scénario de test\"\nexigences: [BRIEF-TEST-4]\n";

const CIBLE_EQ: &str = "cibles:
  eq:
    type: simulateur-gnmi
    donnees_initiales:
      openconfig:
        interfaces:
          interface:
            - name: eth1
              config: {name: eth1, mtu: 1500, description: lien}
";

const MTU: &str = "openconfig:/interfaces/interface[name=eth1]/config/mtu";

fn scenario_texte(nom: &str, cibles: &str, etapes: &str) -> String {
    format!("{ENTETE}nom: {nom}\n{cibles}etapes:\n{etapes}")
}

/// Étape `get` sur la MTU avec l'attendu `attendu` (déjà indenté de 6 espaces).
fn get_mtu(nom: &str, attendu: &str) -> String {
    format!(
        "  - nom: {nom}\n    cible: eq\n    gnmi:\n      get:\n        chemins: [\"{MTU}\"]\n    attendu:\n{attendu}"
    )
}

/// Étape `set` qui met la MTU à `valeur`.
fn set_mtu(nom: &str, valeur: u32, attendu: &str) -> String {
    format!(
        "  - nom: {nom}\n    cible: eq\n    gnmi:\n      set:\n        mettre_a_jour:\n          - {{chemin: \"{MTU}\", valeur: {valeur}}}\n    attendu:\n{attendu}"
    )
}

/// Profil nominal de la fixture, recopié dans `dossier/profils/<nom>/`.
fn copier_profil_nominal(dossier: &Path, nom: &str) -> PathBuf {
    let source = fixtures()
        .join("valides")
        .join("profils")
        .join("nominal")
        .join("profil.yaml");
    let cible = dossier.join("profils").join(nom);
    ok(
        std::fs::create_dir_all(&cible),
        "création du dossier de profil",
    );
    // Contrat J5 (profil.rs, WP501) : le dossier d'un profil porte son `nom` ; la copie
    // renomme donc le profil comme son dossier.
    let texte = ok(
        std::fs::read_to_string(&source),
        "lecture du profil nominal",
    );
    assert_eq!(
        texte.matches("\nnom: nominal\n").count(),
        1,
        "nom du profil nominal"
    );
    ok(
        std::fs::write(
            cible.join("profil.yaml"),
            texte.replace("\nnom: nominal\n", &format!("\nnom: {nom}\n")),
        ),
        "copie du profil nominal",
    );
    cible
}

fn etape_kit(nom: &str, profil: &str, controles: &str, attendu: &str) -> String {
    format!(
        "  - nom: {nom}\n    cible: eq\n    kit:\n      profil: {profil}\n      controles: [{controles}]\n{attendu}"
    )
}

// ---------------------------------------------------------------------------------------
// gNMI : Get, Set, erreur attendue, Capabilities
// ---------------------------------------------------------------------------------------

// exigence: gNMI-spec-3.3-MUST-1
#[tokio::test]
async fn g01_get_valeur_attendue() {
    let rapport = jouer_fixture("valides/gnmi_get_valeur.yaml").await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(
        noms_etapes(&rapport),
        [
            "lire_mtu",
            "lire_deux_chemins_dans_l_ordre",
            "lire_conteneur"
        ]
    );
    assert!(
        statuts(&rapport).iter().all(|s| *s == StatutEtape::Reussie),
        "{:?}",
        rapport.etapes
    );

    // Une valeur attendue fausse fait échouer l'étape fautive ; les suivantes ne sont pas jouées.
    let etapes = format!(
        "{}{}",
        get_mtu("mauvaise_valeur", "      valeurs: [1501]\n"),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("valeur_fausse", CIBLE_EQ, &etapes)).await;
    assert!(!rapport.reussi);
    assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));
    assert_eq!(rapport.etapes[1].statut, StatutEtape::NonExecutee);

    // Deux chemins demandés : l'ordre des valeurs attendues compte.
    let etape = format!(
        "  - nom: ordre_inverse\n    cible: eq\n    gnmi:\n      get:\n        chemins:\n          - \"openconfig:/interfaces/interface[name=eth1]/config/description\"\n          - \"{MTU}\"\n    attendu:\n      valeurs: [1500, \"lien\"]\n"
    );
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("ordre_inverse", CIBLE_EQ, &etape)).await;
    assert!(!rapport.reussi);
    assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));

    // Une valeur de mauvais genre (texte au lieu d'un nombre) n'est pas égale.
    let etape = get_mtu("mauvais_genre", "      valeurs: [\"1500\"]\n");
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("mauvais_genre", CIBLE_EQ, &etape)).await;
    assert!(!rapport.reussi);
    assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));
}

/// Joue un texte déjà contrôlé par ailleurs (le contrôle statique est vérifié avant).
async fn jouer_texte_sans_verifier(texte: &str) -> RapportScenario {
    jouer_texte(texte, &fixtures().join("valides")).await
}

// exigence: gNMI-spec-3.4-MUST-1
#[tokio::test]
async fn g02_set_puis_get() {
    let rapport = jouer_fixture("valides/gnmi_set_puis_get.yaml").await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(rapport.etapes.len(), 9, "{:?}", noms_etapes(&rapport));
    assert!(
        statuts(&rapport).iter().all(|s| *s == StatutEtape::Reussie),
        "{:?}",
        rapport.etapes
    );
    // L'ordre delete, replace, update : la mise à jour qui suit la suppression du même chemin
    // doit survivre (étape relire_apres_ordre).
    assert_eq!(rapport.etapes[5].nom, "supprimer_puis_ecrire");
    assert_eq!(rapport.etapes[6].nom, "relire_apres_ordre");

    // L'effet du Set persiste : l'ancienne valeur n'est plus celle qu'on lit.
    let etapes = format!(
        "{}{}",
        set_mtu("ecrire", 9000, "      ok: true\n"),
        get_mtu("relire_ancienne", "      valeurs: [1500]\n"),
    );
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("effet_persistant", CIBLE_EQ, &etapes)).await;
    assert!(!rapport.reussi);
    assert_eq!(rapport.etapes[0].statut, StatutEtape::Reussie);
    assert!(matches!(rapport.etapes[1].statut, StatutEtape::Echouee(_)));

    // Un Set accepté mais dont l'attendu est un code d'erreur : l'étape échoue (réussite
    // inattendue), le message nomme le code attendu.
    let etape = set_mtu(
        "succes_inattendu",
        9000,
        "      code_grpc: PERMISSION_DENIED\n",
    );
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("succes_inattendu", CIBLE_EQ, &etape)).await;
    assert!(!rapport.reussi);
    assert!(
        echec_de(&rapport, "succes_inattendu").contains("PERMISSION_DENIED"),
        "{:?}",
        rapport.etapes
    );
}

// exigence: gNMI-spec-3.4-MUST-1
#[tokio::test]
async fn g03_erreur_grpc_attendue() {
    let rapport = jouer_fixture("valides/gnmi_erreur_grpc.yaml").await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(
        noms_etapes(&rapport),
        [
            "ecriture_refusee",
            "mtu_inchange",
            "chemin_absent",
            "encodage_absent"
        ]
    );
    assert!(
        statuts(&rapport).iter().all(|s| *s == StatutEtape::Reussie),
        "{:?}",
        rapport.etapes
    );

    let lecture_seule = "cibles:
  eq:
    type: simulateur-gnmi
    mode_datastore: lecture-seule
    donnees_initiales:
      openconfig:
        interfaces:
          interface:
            - name: eth1
              config: {name: eth1, mtu: 1500}
";

    // Mauvais code attendu : l'étape échoue et son message nomme le code attendu et le code
    // obtenu.
    let etapes = format!(
        "{}{}",
        set_mtu("mauvais_code", 9000, "      code_grpc: NOT_FOUND\n"),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("mauvais_code", lecture_seule, &etapes)).await;
    assert!(!rapport.reussi);
    let message = echec_de(&rapport, "mauvais_code");
    assert!(message.contains("NOT_FOUND"), "{message}");
    assert!(message.contains("PERMISSION_DENIED"), "{message}");
    assert_eq!(rapport.etapes[1].statut, StatutEtape::NonExecutee);

    // Erreur gRPC non attendue : elle n'est jamais ignorée.
    let etape = set_mtu("erreur_ignoree", 9000, "      ok: true\n");
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("erreur_ignoree", lecture_seule, &etape)).await;
    assert!(!rapport.reussi);
    assert!(
        echec_de(&rapport, "erreur_ignoree").contains("PERMISSION_DENIED"),
        "{:?}",
        rapport.etapes
    );

    // Sans aucun attendu, une erreur gRPC fait aussi échouer l'étape.
    let etape = "  - nom: sans_attendu\n    cible: eq\n    gnmi:\n      get:\n        chemins: [\"openconfig:/interfaces/interface[name=eth9]/config/mtu\"]\n";
    let rapport = jouer_texte_sans_verifier(&scenario_texte("sans_attendu", CIBLE_EQ, etape)).await;
    assert!(!rapport.reussi);
    assert!(
        echec_de(&rapport, "sans_attendu").contains("NOT_FOUND"),
        "{:?}",
        rapport.etapes
    );

    // Le texte du message attendu est cherché dans le message gRPC.
    let etape = set_mtu(
        "message_absent",
        9000,
        "      code_grpc: PERMISSION_DENIED\n      message_grpc_contient: [\"texte-qui-ne-peut-pas-etre-dans-le-message-9f3a\"]\n",
    );
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("message_absent", lecture_seule, &etape)).await;
    assert!(!rapport.reussi);
    assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));
}

// exigence: gNMI-spec-3.2-MUST-1
#[tokio::test]
async fn g04_capabilities_attendues() {
    let rapport = jouer_fixture("valides/gnmi_capabilities.yaml").await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(noms_etapes(&rapport), ["capacites"]);
    assert_eq!(rapport.etapes[0].statut, StatutEtape::Reussie);

    // Version ou encodage qui ne correspondent pas : l'étape échoue.
    let etape = "  - nom: version_fausse\n    cible: eq\n    gnmi:\n      capabilities: {}\n    attendu:\n      version_gnmi: \"9.9.9\"\n";
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("version_fausse", CIBLE_EQ, etape)).await;
    assert!(!rapport.reussi);
    assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));

    let etape = "  - nom: encodage_absent\n    cible: eq\n    gnmi:\n      capabilities: {}\n    attendu:\n      encodages_contiennent: [PROTO]\n";
    let rapport =
        jouer_texte_sans_verifier(&scenario_texte("encodage_absent", CIBLE_EQ, etape)).await;
    assert!(!rapport.reussi);
    assert!(matches!(rapport.etapes[0].statut, StatutEtape::Echouee(_)));
}

// ---------------------------------------------------------------------------------------
// Kit de conformité
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k01_kit_profil_valide() {
    let rapport = jouer_fixture("valides/kit_profil_nominal.yaml").await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(
        noms_etapes(&rapport),
        ["audit_sans_attendu", "audit_avec_verdicts"]
    );
    assert!(
        statuts(&rapport).iter().all(|s| *s == StatutEtape::Reussie),
        "{:?}",
        rapport.etapes
    );

    // Un verdict attendu faux sur un profil sain fait échouer l'étape et nomme le contrôle.
    let tmp = Tmp::nouveau("multi_kit_");
    copier_profil_nominal(tmp.chemin(), "sain");
    let etape = etape_kit(
        "verdict_faux",
        "profils/sain",
        "KIT-01, KIT-02",
        "    attendu:\n      verdicts_kit: {KIT-01: reussi, KIT-02: echoue}\n",
    );
    let rapport = jouer_texte(
        &scenario_texte("verdict_faux", CIBLE_EQ, &etape),
        tmp.chemin(),
    )
    .await;
    assert!(!rapport.reussi);
    assert!(
        echec_de(&rapport, "verdict_faux").contains("KIT-02"),
        "{:?}",
        rapport.etapes
    );
}

// exigence: BRIEF-PROD-4
#[tokio::test]
async fn k02_kit_profil_invalide() {
    let tmp = Tmp::nouveau("multi_kit_");

    // Profil dont un fichier `.yang` est présent : KIT-02 (propreté) échoue. Le fichier est
    // inventé et minuscule, il n'est écrit que dans le dossier temporaire.
    let avec_yang = copier_profil_nominal(tmp.chemin(), "avec_yang");
    ok(
        std::fs::write(avec_yang.join("modele-demo.yang"), "module demo { }\n"),
        "écriture du fichier de test",
    );
    let etapes = format!(
        "{}{}",
        etape_kit("audit_fautif", "profils/avec_yang", "KIT-01, KIT-02", ""),
        get_mtu("jamais_jouee", "      valeurs: [1500]\n"),
    );
    let rapport = jouer_texte(
        &scenario_texte("profil_yang", CIBLE_EQ, &etapes),
        tmp.chemin(),
    )
    .await;
    assert!(!rapport.reussi, "{:?}", rapport.etapes);
    let message = echec_de(&rapport, "audit_fautif");
    assert!(message.contains("KIT-02"), "{message}");
    assert_eq!(rapport.etapes[1].statut, StatutEtape::NonExecutee);

    // Profil à la structure fausse (champ secret interdit) : KIT-01 échoue.
    let avec_secret = copier_profil_nominal(tmp.chemin(), "avec_secret");
    let profil = ok(
        std::fs::read_to_string(avec_secret.join("profil.yaml")),
        "lecture du profil copié",
    );
    ok(
        std::fs::write(
            avec_secret.join("profil.yaml"),
            format!("{profil}mot_de_passe: valeur-de-test\n"),
        ),
        "écriture du profil modifié",
    );
    let etape = etape_kit(
        "audit_structure",
        "profils/avec_secret",
        "KIT-01, KIT-02",
        "",
    );
    let rapport = jouer_texte(
        &scenario_texte("profil_secret", CIBLE_EQ, &etape),
        tmp.chemin(),
    )
    .await;
    assert!(!rapport.reussi, "{:?}", rapport.etapes);
    let message = echec_de(&rapport, "audit_structure");
    assert!(message.contains("KIT-01"), "{message}");
    assert!(
        !message.contains("valeur-de-test"),
        "le message d'échec ne doit pas citer le secret : {message}"
    );

    // Échec attendu : le verdict `echoue` attendu pour KIT-02 est satisfait, l'étape réussit.
    let etape = etape_kit(
        "echec_attendu",
        "profils/avec_yang",
        "KIT-01, KIT-02",
        "    attendu:\n      verdicts_kit: {KIT-01: reussi, KIT-02: echoue}\n      niveau_atteint: communautaire\n",
    );
    let rapport = jouer_texte(
        &scenario_texte("echec_attendu", CIBLE_EQ, &etape),
        tmp.chemin(),
    )
    .await;
    assert!(rapport.reussi, "{:?}", rapport.etapes);
    assert_eq!(rapport.etapes[0].statut, StatutEtape::Reussie);

    // Mais un verdict attendu `reussi` pour un contrôle en échec fait échouer l'étape.
    let etape = etape_kit(
        "attente_fausse",
        "profils/avec_yang",
        "KIT-01, KIT-02",
        "    attendu:\n      verdicts_kit: {KIT-01: reussi, KIT-02: reussi}\n",
    );
    let rapport = jouer_texte(
        &scenario_texte("attente_fausse", CIBLE_EQ, &etape),
        tmp.chemin(),
    )
    .await;
    assert!(!rapport.reussi);
    assert!(
        echec_de(&rapport, "attente_fausse").contains("KIT-02"),
        "{:?}",
        rapport.etapes
    );
}

// ---------------------------------------------------------------------------------------
// Vérification de syntaxe (`nos-scenario --verifier`)
// ---------------------------------------------------------------------------------------

/// Lance une commande et rend le code de sortie et le texte (sortie standard puis erreur).
fn lancer(commande: &mut Command) -> (i32, String) {
    let sortie = ok(commande.output(), "lancement de nos-scenario");
    let mut texte = String::from_utf8_lossy(&sortie.stdout).into_owned();
    texte.push_str(&String::from_utf8_lossy(&sortie.stderr));
    (some(sortie.status.code(), "code de sortie"), texte)
}

fn nos_scenario() -> Command {
    Command::new(env!("CARGO_BIN_EXE_nos-scenario"))
}

/// Fichiers invalides statiquement dont l'étape fautive s'appelle `etape_fautive`.
const INVALIDES_AVEC_ETAPE: [&str; 12] = [
    "gnmi_deux_sous_commandes.yaml",
    "gnmi_sous_commande_inconnue.yaml",
    "gnmi_cible_netconf.yaml",
    "gnmi_sans_cible.yaml",
    "gnmi_code_inconnu.yaml",
    "gnmi_chemin_mal_forme.yaml",
    "gnmi_get_sans_chemin.yaml",
    "gnmi_attendu_incoherent.yaml",
    "kit_controle_inconnu.yaml",
    "kit_profil_absent.yaml",
    "kit_sans_profil.yaml",
    "kit_sans_cible.yaml",
];

// exigence: BRIEF-TEST-4
#[test]
fn v01_verification_syntaxe_scenario() {
    // Les scénarios bien formés sont acceptés : code 0, une ligne VALIDE par scénario.
    let valides = fixtures().join("valides");
    let (code, texte) = lancer(nos_scenario().arg("--verifier").arg(&valides));
    assert_eq!(code, 0, "--verifier valides/ : {texte}");
    for nom in [
        "gnmi_get_valeur",
        "gnmi_set_puis_get",
        "gnmi_erreur_grpc",
        "gnmi_capabilities",
        "kit_profil_nominal",
    ] {
        assert!(
            texte.contains(&format!("VALIDE {nom}")),
            "{nom} doit être déclaré VALIDE : {texte}"
        );
    }

    // Chaque fichier mal écrit est refusé (code 2), la sortie cite le fichier et l'étape
    // fautive, jamais l'étape saine.
    let invalides = fixtures().join("invalides");
    for fichier in INVALIDES_AVEC_ETAPE {
        let (code, texte) = lancer(
            nos_scenario()
                .arg("--verifier")
                .arg(invalides.join(fichier)),
        );
        assert_eq!(code, 2, "{fichier} doit être refusé : {texte}");
        assert!(
            texte
                .lines()
                .any(|l| l.contains(fichier) && l.contains("étape etape_fautive")),
            "{fichier} : une ligne doit citer le fichier et l'étape fautive : {texte}"
        );
        assert!(
            !texte.contains("étape etape_saine"),
            "{fichier} : l'étape saine ne doit pas être accusée : {texte}"
        );
        assert!(!texte.contains("VALIDE"), "{fichier} : {texte}");
    }

    // YAML illisible : refusé, fichier cité.
    let (code, texte) = lancer(
        nos_scenario()
            .arg("--verifier")
            .arg(invalides.join("syntaxe_yaml.yaml")),
    );
    assert_eq!(code, 2, "{texte}");
    assert!(texte.contains("syntaxe_yaml.yaml"), "{texte}");

    // Sur le dossier entier, un fichier mauvais n'en cache pas un autre : tous sont cités.
    let (code, texte) = lancer(nos_scenario().arg("--verifier").arg(&invalides));
    assert_eq!(code, 2, "--verifier invalides/ : {texte}");
    for fichier in INVALIDES_AVEC_ETAPE {
        assert!(
            texte.contains(fichier),
            "{fichier} absent de la sortie : {texte}"
        );
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn v02_invalides_nomment_l_etape_fautive() {
    for fichier in INVALIDES_AVEC_ETAPE {
        let chemin = fixtures().join("invalides").join(fichier);
        let problemes = problemes_du_fichier(&chemin);
        assert!(!problemes.is_empty(), "{fichier} : aucun problème signalé");
        assert!(
            problemes
                .iter()
                .any(|p| p.etape.as_deref() == Some("etape_fautive")),
            "{fichier} : un problème doit nommer etape_fautive : {:?}",
            messages(&problemes)
        );
        assert!(
            problemes
                .iter()
                .all(|p| p.etape.as_deref() != Some("etape_saine")),
            "{fichier} : l'étape saine est accusée à tort : {:?}",
            messages(&problemes)
        );
    }
}

// exigence: BRIEF-TEST-4
#[test]
fn v03_valides_sans_probleme_et_sans_reseau() {
    // `verifier` est statique : les fixtures valides n'ont aucun problème, sans aucune
    // exécution (aucun simulateur n'est lancé ici : le test n'est pas asynchrone).
    for fichier in [
        "gnmi_get_valeur.yaml",
        "gnmi_set_puis_get.yaml",
        "gnmi_erreur_grpc.yaml",
        "gnmi_capabilities.yaml",
        "kit_profil_nominal.yaml",
    ] {
        let chemin = fixtures().join("valides").join(fichier);
        let scenario = ok(Scenario::charger(&chemin), "chargement de la fixture");
        let problemes = scenario.verifier();
        assert!(
            problemes.is_empty(),
            "{fichier} : {:?}",
            messages(&problemes)
        );
        assert!(!scenario.etapes.is_empty(), "{fichier} : aucune étape lue");
    }
}
