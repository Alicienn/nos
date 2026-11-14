//! Tests d'acceptation de l'interface des plugins CLI (WP516T, contrat WP501 §2.5 et §3.1).
//!
//! Tout est inventé pour ces tests : le modèle YANG `t-routeur`, le faux équipement (un terminal en
//! mémoire avec invite `routeur#`, pagination `--More--`, mode « direct » et mode « candidat »), les
//! commandes (`definir`, `annuler`, `retirer`, `configurer`, `valider`, `abandonner`, `terminer`) et le
//! plugin de test (`PluginTest`). Aucune syntaxe d'un constructeur.
//!
//! Le faux équipement ne ment pas : il garde les octets reçus, les lignes reçues, l'état de sa
//! configuration et les délais que le cœur lui demande. Les tests comparent ce qui est **réellement
//! parti** (équipement, journal de la session, observateur) à ce que le plan annonçait.
//!
//! Ces tests sont ROUGES tant que WP516 n'est pas codé (`unimplemented!("WP516")`).

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Debug;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use nos_connect::erreurs::{EffetEcriture, ErreurConnexion};
use nos_connect::plugin_cli::{
    AnnulationCli, CapacitesPluginCli, CapacitesRetourArriere, DELAI_COMMANDE_PLAFOND, ModuleYang,
    ObservateurCli, PlanCli, PluginCli, RegistrePluginsCli, ReglesSessionCli, SessionCli,
    SessionCliSupervisee, TransportCli, appliquer_avec_retour, construire_plan_cli,
    lire_config_isole, masquer_ligne, nettoyer_sortie,
};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::{Difference, GenreChangement, diff};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

// ---------------------------------------------------------------------------------------------
// Outils
// ---------------------------------------------------------------------------------------------

const INVITE: &str = "routeur#";
const PAGE: &str = "--More--";
const NOM: &str = "routeur-test";

const CMD_A: &str = "definir contact noc";
const CMD_B: &str = "definir description lien-nord";
const CMD_C: &str = "definir emplacement salle-2";

const FEUILLES: [&str; 6] = [
    "hostname",
    "description",
    "contact",
    "emplacement",
    "password",
    "jeton-snmp",
];

const T_ROUTEUR: &str = r#"
module t-routeur {
  yang-version 1.1; namespace "urn:nos:test:routeur"; prefix tr;
  container routeur {
    leaf hostname { type string; }
    leaf description { type string; }
    leaf contact { type string; }
    leaf emplacement { type string; }
    leaf password { type string; }
    leaf jeton-snmp { type string; }
  }
}
"#;

const T_AUTRE: &str = r#"
module t-autre {
  yang-version 1.1; namespace "urn:nos:test:autre"; prefix ta;
  container autre { leaf x { type string; } }
}
"#;

/// Extraction qui fait échouer le test avec un message clair (les aides hors `#[test]` n'ont pas
/// droit à `unwrap`).
trait Attendu<T> {
    fn attendu(self) -> T;
}

impl<T, E: Debug> Attendu<T> for Result<T, E> {
    fn attendu(self) -> T {
        match self {
            Ok(v) => v,
            Err(e) => panic!("résultat attendu, obtenu l'erreur {e:?}"),
        }
    }
}

impl<T> Attendu<T> for Option<T> {
    fn attendu(self) -> T {
        match self {
            Some(v) => v,
            None => panic!("valeur attendue, obtenu None"),
        }
    }
}

fn verrou<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

fn compiler(texte: &str) -> Arc<ContexteYang> {
    let c = ConstructeurContexte::nouveau()
        .ajouter_module_texte(texte, FormatSource::Yang)
        .attendu()
        .compiler()
        .attendu();
    Arc::new(c)
}

fn ctx() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| compiler(T_ROUTEUR)).clone()
}

fn ctx_autre() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| compiler(T_AUTRE)).clone()
}

fn chemin_feuille(nom: &str) -> CheminDonnees {
    CheminDonnees::analyser(&format!("/t-routeur:routeur/{nom}")).attendu()
}

fn arbre(feuilles: &[(&str, &str)]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (k, v) in feuilles {
        a.definir_texte(&chemin_feuille(k), v).attendu();
    }
    a
}

fn difference(avant: &[(&str, &str)], apres: &[(&str, &str)]) -> Difference {
    diff(&arbre(avant), &arbre(apres)).attendu()
}

/// Trois créations de feuilles : le plugin trie ses lignes, donc l'ordre attendu est A, B, C.
fn diff_standard() -> Difference {
    difference(
        &[("hostname", "r1")],
        &[
            ("hostname", "r1"),
            ("contact", "noc"),
            ("description", "lien-nord"),
            ("emplacement", "salle-2"),
        ],
    )
}

fn diff_avec(feuille: &str, valeur: &str) -> Difference {
    difference(
        &[("hostname", "r1")],
        &[("hostname", "r1"), (feuille, valeur)],
    )
}

fn cfg(paires: &[(&str, &str)]) -> BTreeMap<String, String> {
    paires
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

fn textes(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}

fn vec_s(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

/// Rend `(ligne, reponse, numero)` d'un refus de commande, nu ou enveloppé dans un retour arrière.
fn refus(e: &ErreurConnexion) -> Option<(String, String, usize)> {
    match e {
        ErreurConnexion::CommandeCliRefusee {
            ligne,
            reponse,
            numero,
            ..
        } => Some((ligne.clone(), reponse.clone(), *numero)),
        ErreurConnexion::ApplicationCliAnnulee { cause, .. } => refus(cause),
        _ => None,
    }
}

// ---------------------------------------------------------------------------------------------
// Faux équipement
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Etat {
    /// Tout ce que le cœur a écrit, tel quel.
    octets: Vec<Vec<u8>>,
    /// Lignes reçues (fin de ligne retirée), hors réponses de pagination.
    lignes: Vec<String>,
    /// Octets à rendre aux prochaines lectures.
    sortie: VecDeque<Vec<u8>>,
    /// Pages restantes d'une commande paginée.
    pages: VecDeque<Vec<u8>>,
    en_page: bool,
    reponses_page: usize,
    infinie: bool,
    affichage_pages: Vec<String>,
    config: BTreeMap<String, String>,
    candidat: Option<BTreeMap<String, String>>,
    /// Préfixes de lignes refusés par l'équipement.
    refuse: Vec<String>,
    texte_refus: Option<String>,
    /// Préfixes de lignes sans réponse (une seule fois).
    muet: Vec<String>,
    /// Préfixes de lignes qui coupent la liaison.
    coupe: Vec<String>,
    coupe_active: bool,
    /// Délais que le cœur a demandés à `lire`.
    delais: Vec<Duration>,
    /// Réponse de taille imposée à `afficher configuration`.
    gros: Option<usize>,
    /// Réponse brute à toute ligne.
    brut: Option<Vec<u8>>,
}

struct Equipement {
    etat: Arc<Mutex<Etat>>,
}

fn repondre(e: &mut Etat, ligne: &str) {
    let echo = format!("{ligne}\r\n");
    if e.coupe.iter().any(|p| ligne.starts_with(p.as_str())) {
        e.coupe_active = true;
        return;
    }
    if let Some(i) = e.muet.iter().position(|p| ligne.starts_with(p.as_str())) {
        e.muet.remove(i);
        return;
    }
    if e.refuse.iter().any(|p| ligne.starts_with(p.as_str())) {
        let texte = e
            .texte_refus
            .clone()
            .unwrap_or_else(|| "% erreur de syntaxe".to_owned());
        e.sortie
            .push_back(format!("{echo}{texte} : {ligne}\r\n{INVITE}").into_bytes());
        return;
    }
    if ligne.is_empty() {
        e.sortie.push_back(format!("\r\n{INVITE}").into_bytes());
        return;
    }
    if let Some(brut) = &e.brut {
        e.sortie.push_back(brut.clone());
        return;
    }
    if e.infinie {
        e.en_page = true;
        e.sortie
            .push_back(format!("{echo}page\r\n{PAGE}").into_bytes());
        return;
    }
    let mut mots = ligne.splitn(3, ' ');
    let m0 = mots.next().unwrap_or("");
    let m1 = mots.next().unwrap_or("");
    let m2 = mots.next().unwrap_or("");
    match m0 {
        "configurer" => {
            if m1 == "candidat" {
                e.candidat = Some(e.config.clone());
            }
        }
        "definir" => {
            let cible = e.candidat.as_mut().unwrap_or(&mut e.config);
            cible.insert(m1.to_owned(), m2.to_owned());
        }
        "annuler" | "retirer" => {
            let cible = e.candidat.as_mut().unwrap_or(&mut e.config);
            cible.remove(m1);
        }
        "valider" => {
            if let Some(c) = &e.candidat {
                e.config = c.clone();
            }
        }
        "abandonner" | "terminer" => e.candidat = None,
        "afficher" if m1 == "configuration" => {
            if !e.affichage_pages.is_empty() {
                let pages = e.affichage_pages.clone();
                e.sortie
                    .push_back(format!("{echo}{}\r\n{PAGE}", pages[0]).into_bytes());
                e.en_page = true;
                for (i, p) in pages.iter().enumerate().skip(1) {
                    let fin = if i + 1 < pages.len() { PAGE } else { INVITE };
                    e.pages.push_back(format!("{p}\r\n{fin}").into_bytes());
                }
                return;
            }
            if let Some(n) = e.gros {
                e.sortie
                    .push_back(format!("{echo}{}\r\n{INVITE}", "a".repeat(n)).into_bytes());
                return;
            }
            let mut texte = echo.clone();
            for (k, v) in &e.config {
                texte.push_str(&format!("{k} {v}\r\n"));
            }
            texte.push_str(INVITE);
            e.sortie.push_back(texte.into_bytes());
            return;
        }
        _ => {}
    }
    e.sortie.push_back(format!("{echo}{INVITE}").into_bytes());
}

impl TransportCli for Equipement {
    fn ecrire(&mut self, octets: &[u8]) -> Result<(), ErreurConnexion> {
        let mut e = verrou(&self.etat);
        if e.coupe_active {
            return Err(ErreurConnexion::SessionFermee);
        }
        e.octets.push(octets.to_vec());
        let texte = String::from_utf8_lossy(octets).into_owned();
        let ligne = texte.trim_end_matches(['\r', '\n']).to_owned();
        if e.en_page && ligne.trim().is_empty() {
            e.reponses_page += 1;
            if let Some(page) = e.pages.pop_front() {
                e.en_page = page.ends_with(PAGE.as_bytes());
                e.sortie.push_back(page);
            } else if e.infinie && e.reponses_page < 100 {
                e.sortie.push_back(format!("page\r\n{PAGE}").into_bytes());
            } else {
                e.en_page = false;
                e.sortie.push_back(INVITE.as_bytes().to_vec());
            }
            return Ok(());
        }
        e.lignes.push(ligne.clone());
        repondre(&mut e, &ligne);
        Ok(())
    }

    fn lire(&mut self, delai: Duration) -> Result<Vec<u8>, ErreurConnexion> {
        let mut e = verrou(&self.etat);
        e.delais.push(delai);
        if e.coupe_active {
            return Err(ErreurConnexion::SessionFermee);
        }
        match e.sortie.pop_front() {
            Some(octets) => Ok(octets),
            None => Err(ErreurConnexion::DelaiDepasse {
                operation: "cli".to_owned(),
                duree: delai,
            }),
        }
    }
}

#[derive(Default)]
struct Espion {
    envoyees: Mutex<Vec<String>>,
    recues: Mutex<Vec<usize>>,
}

impl ObservateurCli for Espion {
    fn envoyee(&self, ligne: &str) {
        verrou(&self.envoyees).push(ligne.to_owned());
    }
    fn recue(&self, taille: usize) {
        verrou(&self.recues).push(taille);
    }
}

struct Banc {
    session: SessionCliSupervisee,
    etat: Arc<Mutex<Etat>>,
    espion: Arc<Espion>,
}

impl Banc {
    fn nouveau(regles: ReglesSessionCli, config: &[(&str, &str)]) -> Banc {
        let etat = Arc::new(Mutex::new(Etat::default()));
        {
            let mut e = verrou(&etat);
            for (k, v) in config {
                e.config.insert((*k).to_owned(), (*v).to_owned());
            }
        }
        let espion = Arc::new(Espion::default());
        let session = SessionCliSupervisee::nouvelle(
            Box::new(Equipement {
                etat: Arc::clone(&etat),
            }),
            regles,
        )
        .avec_observateur(Arc::clone(&espion) as Arc<dyn ObservateurCli>);
        Banc {
            session,
            etat,
            espion,
        }
    }

    /// Session réglée comme le cœur le ferait pour ce plugin ; l'équipement a `hostname r1`.
    fn pour(plugin: &PluginTest) -> Banc {
        Banc::nouveau(regles_pour(plugin), &[("hostname", "r1")])
    }

    fn simple() -> Banc {
        Banc::nouveau(ReglesSessionCli::par_defaut(INVITE), &[("hostname", "r1")])
    }

    fn lignes(&self) -> Vec<String> {
        verrou(&self.etat).lignes.clone()
    }

    fn config(&self) -> BTreeMap<String, String> {
        verrou(&self.etat).config.clone()
    }

    fn nb_octets(&self) -> usize {
        verrou(&self.etat).octets.len()
    }

    fn regler<F: FnOnce(&mut Etat)>(&self, f: F) {
        f(&mut verrou(&self.etat));
    }
}

fn regles_pour(plugin: &PluginTest) -> ReglesSessionCli {
    ReglesSessionCli::par_defaut(INVITE).avec_capacites(&plugin.capacites())
}

// ---------------------------------------------------------------------------------------------
// Plugin de test
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModeValider {
    Ok,
    Echoue,
    Expire,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Panique {
    Aucune,
    Lecture,
    Calcul,
    Appliquer,
    Inverses,
}

struct PluginTest {
    nom: String,
    retour: CapacitesRetourArriere,
    modules: Vec<ModuleYang>,
    entrer: Vec<String>,
    valider: Vec<String>,
    sortir: Vec<String>,
    motifs: Vec<String>,
    mode_valider: ModeValider,
    abandon_en_erreur: bool,
    inverses_en_erreur: bool,
    autre_schema: bool,
    forcer: Option<Vec<String>>,
    annuler_apres: Option<(AnnulationCli, usize)>,
    pause_apres_premiere: Option<Duration>,
    panique: Mutex<Panique>,
    // observations
    appliquees: Mutex<Vec<Vec<String>>>,
    abandons: AtomicUsize,
    appels_appliquer: AtomicUsize,
}

impl PluginTest {
    fn base(retour: CapacitesRetourArriere) -> PluginTest {
        PluginTest {
            nom: NOM.to_owned(),
            retour,
            modules: vec![ModuleYang {
                nom: "t-routeur".to_owned(),
                revision: None,
                texte: T_ROUTEUR.to_owned(),
            }],
            entrer: vec_s(&["configurer direct"]),
            valider: Vec::new(),
            sortir: vec_s(&["terminer"]),
            motifs: Vec::new(),
            mode_valider: ModeValider::Ok,
            abandon_en_erreur: false,
            inverses_en_erreur: false,
            autre_schema: false,
            forcer: None,
            annuler_apres: None,
            pause_apres_premiere: None,
            panique: Mutex::new(Panique::Aucune),
            appliquees: Mutex::new(Vec::new()),
            abandons: AtomicUsize::new(0),
            appels_appliquer: AtomicUsize::new(0),
        }
    }

    fn inverses() -> PluginTest {
        PluginTest::base(CapacitesRetourArriere::CommandesInverses)
    }

    fn sans_retour() -> PluginTest {
        PluginTest::base(CapacitesRetourArriere::Aucun)
    }

    fn natif() -> PluginTest {
        let mut p = PluginTest::base(CapacitesRetourArriere::CommitNatif);
        p.entrer = vec_s(&["configurer candidat"]);
        p.valider = vec_s(&["valider"]);
        p
    }

    fn armer(&self, p: Panique) {
        *verrou(&self.panique) = p;
    }

    /// Vrai (une seule fois) si la panique `p` est armée.
    fn declencher(&self, p: Panique) -> bool {
        let mut g = verrou(&self.panique);
        if *g == p {
            *g = Panique::Aucune;
            true
        } else {
            false
        }
    }

    fn erreur(&self, message: &str) -> ErreurConnexion {
        ErreurConnexion::ErreurPluginCli {
            plugin: self.nom.clone(),
            message: message.to_owned(),
        }
    }

    fn appliquees(&self) -> Vec<Vec<String>> {
        verrou(&self.appliquees).clone()
    }
}

fn inverse(ligne: &str) -> String {
    match ligne.split_whitespace().nth(1) {
        Some(k) => format!("annuler {k}"),
        None => "annuler".to_owned(),
    }
}

impl PluginCli for PluginTest {
    fn nom(&self) -> &str {
        &self.nom
    }

    fn modules_yang(&self) -> &[ModuleYang] {
        &self.modules
    }

    fn lire_config(
        &self,
        session: &mut dyn SessionCli,
        contexte: &Arc<ContexteYang>,
    ) -> Result<ArbreDonnees, ErreurConnexion> {
        if self.declencher(Panique::Lecture) {
            panic!("panne volontaire du plugin de test (lecture)");
        }
        let sortie = session.envoyer_ligne("afficher configuration")?;
        if self.autre_schema {
            let mut a = ArbreDonnees::nouveau(ctx_autre());
            let c = CheminDonnees::analyser("/t-autre:autre/x")?;
            a.definir_texte(&c, "valeur")?;
            return Ok(a);
        }
        let mut a = ArbreDonnees::nouveau(Arc::clone(contexte));
        for ligne in sortie.lines() {
            if let Some((k, v)) = ligne.split_once(' ')
                && FEUILLES.contains(&k)
            {
                a.definir_texte(&chemin_feuille(k), v)?;
            }
        }
        Ok(a)
    }

    fn calculer_commandes(&self, diff: &Difference) -> Result<Vec<String>, ErreurConnexion> {
        if self.declencher(Panique::Calcul) {
            panic!("panne volontaire du plugin de test (calcul)");
        }
        if let Some(f) = &self.forcer {
            return Ok(f.clone());
        }
        let mut lignes = Vec::new();
        for c in diff.changements() {
            let nom = c
                .chemin
                .derniere_etape()
                .map(|e| e.nom.clone())
                .unwrap_or_default();
            let ligne = match &c.genre {
                GenreChangement::Cree { contenu, .. } => match contenu.vue().valeur() {
                    Some(v) => format!("definir {nom} {}", v.canonique()),
                    None => return Err(self.erreur("création sans valeur")),
                },
                GenreChangement::ValeurModifiee { apres, .. } => {
                    format!("definir {nom} {}", apres.canonique())
                }
                GenreChangement::Supprime { .. } => format!("retirer {nom}"),
                GenreChangement::Deplace { .. } => return Err(self.erreur("déplacement")),
            };
            lignes.push(ligne);
        }
        lignes.sort();
        Ok(lignes)
    }

    fn appliquer(
        &self,
        session: &mut dyn SessionCli,
        commandes: &[String],
    ) -> Result<(), ErreurConnexion> {
        self.appels_appliquer.fetch_add(1, Ordering::SeqCst);
        for (i, ligne) in commandes.iter().enumerate() {
            let reponse = session.envoyer_ligne(ligne)?;
            if reponse.contains('%') {
                return Err(ErreurConnexion::CommandeCliRefusee {
                    plugin: self.nom.clone(),
                    numero: i + 1,
                    ligne: ligne.clone(),
                    reponse,
                });
            }
            if let Some((annulation, apres)) = &self.annuler_apres
                && i + 1 == *apres
            {
                annulation.annuler();
            }
            if i == 0 {
                if let Some(pause) = self.pause_apres_premiere {
                    std::thread::sleep(pause);
                }
                if self.declencher(Panique::Appliquer) {
                    panic!("panne volontaire du plugin de test (appliquer)");
                }
            }
        }
        Ok(())
    }

    fn capacites(&self) -> CapacitesPluginCli {
        CapacitesPluginCli {
            retour_arriere: self.retour,
            invite_pagination: Some(PAGE.to_owned()),
            delai_commande: Duration::from_secs(5),
            entrer_config: self.entrer.clone(),
            valider: self.valider.clone(),
            sortir_config: self.sortir.clone(),
            motifs_secrets: self.motifs.clone(),
        }
    }

    // Piège : ces trois méthodes répondent même si la capacité déclarée ne les prévoit pas. Un
    // cœur qui les appelle à tort laisse des lignes `annuler` ou `abandonner` dans le journal.
    fn commandes_inverses(
        &self,
        _diff: &Difference,
        appliquees: &[String],
    ) -> Result<Vec<String>, ErreurConnexion> {
        verrou(&self.appliquees).push(appliquees.to_vec());
        if self.declencher(Panique::Inverses) {
            panic!("panne volontaire du plugin de test (inverses)");
        }
        if self.inverses_en_erreur {
            return Err(self.erreur("pas d'inverse"));
        }
        Ok(appliquees.iter().rev().map(|l| inverse(l)).collect())
    }

    fn valider_natif(&self, _session: &mut dyn SessionCli) -> Result<(), ErreurConnexion> {
        match self.mode_valider {
            ModeValider::Ok => Ok(()),
            ModeValider::Echoue => Err(self.erreur("validation refusée")),
            ModeValider::Expire => Err(ErreurConnexion::DelaiDepasse {
                operation: "cli".to_owned(),
                duree: Duration::from_secs(5),
            }),
        }
    }

    fn abandonner_natif(&self, session: &mut dyn SessionCli) -> Result<(), ErreurConnexion> {
        self.abandons.fetch_add(1, Ordering::SeqCst);
        if self.abandon_en_erreur {
            return Err(self.erreur("abandon impossible"));
        }
        session.envoyer_ligne("abandonner")?;
        Ok(())
    }
}

fn lancer(
    plugin: &PluginTest,
    banc: &mut Banc,
    d: &Difference,
) -> Result<nos_connect::plugin_cli::RapportApplicationCli, ErreurConnexion> {
    appliquer_avec_retour(plugin, &mut banc.session, d, "sw1")
}

// =============================================================================================
// Enregistrement et cycle de vie
// =============================================================================================

// exigence: BRIEF-PROD-2
#[test]
fn e01_registre_initialement_vide() {
    let registre = RegistrePluginsCli::nouveau();
    assert!(registre.noms().is_empty());
    // Aucun plugin préenregistré : toute recherche échoue, y compris sur des noms plausibles.
    for nom in ["ios", "cisco-ios", NOM, "exemple-cli"] {
        let r = registre.obtenir(nom);
        assert!(
            matches!(&r, Err(ErreurConnexion::PluginCliInconnu { plugin }) if plugin == nom),
            "{nom} : plugin inattendu dans un registre neuf"
        );
    }
}

// exigence: BRIEF-PROD-4
#[test]
fn e02_enregistrement_plugin_succes() {
    let mut registre = RegistrePluginsCli::nouveau();
    registre
        .enregistrer(Arc::new(PluginTest::inverses()))
        .attendu();
    let mut autre = PluginTest::natif();
    autre.nom = "autre-plugin_2".to_owned();
    registre.enregistrer(Arc::new(autre)).attendu();

    assert_eq!(registre.noms(), vec!["autre-plugin_2", NOM]);
    let p = registre.obtenir(NOM).attendu();
    assert_eq!(p.nom(), NOM);
    assert_eq!(
        p.capacites().retour_arriere,
        CapacitesRetourArriere::CommandesInverses
    );
    let q = registre.obtenir("autre-plugin_2").attendu();
    assert_eq!(
        q.capacites().retour_arriere,
        CapacitesRetourArriere::CommitNatif
    );
    assert_eq!(q.modules_yang().len(), 1);
}

// exigence: BRIEF-PROD-4
#[test]
fn e03_rejet_plugin_inconnu() {
    let mut registre = RegistrePluginsCli::nouveau();
    registre
        .enregistrer(Arc::new(PluginTest::inverses()))
        .attendu();
    let r = registre.obtenir("absent");
    assert!(
        matches!(&r, Err(ErreurConnexion::PluginCliInconnu { plugin }) if plugin == "absent"),
        "{:?}",
        r.err()
    );
    // La casse compte : le nom enregistré est en minuscules.
    let r = registre.obtenir("ROUTEUR-TEST");
    assert!(matches!(r, Err(ErreurConnexion::PluginCliInconnu { .. })));
    // Une erreur de recherche ne change rien au registre.
    assert_eq!(registre.noms(), vec![NOM]);
}

// exigence: BRIEF-PROD-4
#[test]
fn e04_rejet_doublon_plugin() {
    let mut registre = RegistrePluginsCli::nouveau();
    registre
        .enregistrer(Arc::new(PluginTest::inverses()))
        .attendu();
    let r = registre.enregistrer(Arc::new(PluginTest::sans_retour()));
    assert!(
        matches!(&r, Err(ErreurConnexion::PluginCliDoublon { plugin }) if plugin == NOM),
        "{r:?}"
    );
    // L'ancien reste en place : ses capacités sont celles du premier enregistrement.
    let p = registre.obtenir(NOM).attendu();
    assert_eq!(
        p.capacites().retour_arriere,
        CapacitesRetourArriere::CommandesInverses
    );
    assert_eq!(registre.noms(), vec![NOM]);
}

// exigence: BRIEF-TEST-7, BRIEF-PROD-4
#[test]
fn e05_rejet_nom_plugin_non_identifiant() {
    let mauvais = [
        String::new(),
        "Majuscule".to_owned(),
        "avec espace".to_owned(),
        "a/b".to_owned(),
        "a.b".to_owned(),
        "tiret\n".to_owned(),
        "é".to_owned(),
        "x".repeat(65),
    ];
    let mut registre = RegistrePluginsCli::nouveau();
    for nom in &mauvais {
        let mut p = PluginTest::inverses();
        p.nom = nom.clone();
        let r = registre.enregistrer(Arc::new(p));
        assert!(
            matches!(&r, Err(ErreurConnexion::ErreurPluginCli { .. })),
            "nom {nom:?} accepté : {r:?}"
        );
    }
    assert!(registre.noms().is_empty());
    // Les bornes permises passent : 1 caractère, 64 caractères, chiffres, tiret et soulignement.
    for nom in ["a", "0", "x-1_b", &"y".repeat(64)] {
        let mut p = PluginTest::inverses();
        p.nom = nom.to_owned();
        let r = registre.enregistrer(Arc::new(p));
        assert!(r.is_ok(), "nom {nom:?} refusé : {r:?}");
    }
    assert_eq!(registre.noms().len(), 4);
}

// =============================================================================================
// Lecture et analyse
// =============================================================================================

// exigence: BRIEF-PROD-4
#[test]
fn l01_lecture_config_conforme() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::nouveau(
        regles_pour(&plugin),
        &[
            ("hostname", "r1"),
            ("description", "lien-nord"),
            ("contact", "noc"),
        ],
    );
    let lu = lire_config_isole(&plugin, &mut banc.session, &ctx()).attendu();
    let attendu = arbre(&[
        ("hostname", "r1"),
        ("description", "lien-nord"),
        ("contact", "noc"),
    ]);
    assert!(lu == attendu, "arbre lu différent de l'arbre attendu");
    assert_eq!(lu.taille(), attendu.taille());
    // La commande d'affichage est partie telle quelle, et seulement elle.
    assert_eq!(banc.lignes(), vec!["afficher configuration"]);
    assert_eq!(
        textes(banc.session.journal()),
        vec!["afficher configuration"]
    );
}

// exigence: BRIEF-PROD-4
#[test]
fn l02_rejet_arbre_hors_schema() {
    let mut plugin = PluginTest::inverses();
    plugin.autre_schema = true;
    let mut banc = Banc::pour(&plugin);
    let r = lire_config_isole(&plugin, &mut banc.session, &ctx());
    assert!(r.is_err(), "un arbre d'un autre schéma a été accepté");
    if let Err(e) = r {
        assert!(
            matches!(
                e.cause(),
                ErreurConnexion::Donnees(_)
                    | ErreurConnexion::Schema(_)
                    | ErreurConnexion::ErreurPluginCli { .. }
            ),
            "{e:?}"
        );
        // Rien n'a été écrit : l'effet d'une lecture refusée est `Inchange`.
        assert_eq!(e.effet_ecriture(), EffetEcriture::Inchange);
    }
    assert_eq!(banc.lignes(), vec!["afficher configuration"]);
}

// exigence: BRIEF-PROD-4
#[test]
fn l03_gestion_pagination_cli() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| {
        e.affichage_pages = vec![
            "hostname r1".to_owned(),
            "description lien-nord".to_owned(),
            "contact noc".to_owned(),
        ];
    });
    let sortie = banc
        .session
        .envoyer_ligne("afficher configuration")
        .attendu();
    assert!(
        !sortie.contains(PAGE),
        "l'invite de pagination est visible : {sortie:?}"
    );
    let p1 = sortie.find("hostname r1").attendu();
    let p2 = sortie.find("description lien-nord").attendu();
    let p3 = sortie.find("contact noc").attendu();
    assert!(p1 < p2 && p2 < p3, "pages dans le désordre : {sortie:?}");
    assert_eq!(verrou(&banc.etat).reponses_page, 2);
    // Passer une page n'est pas une ligne de plan : le journal ne garde que la vraie commande.
    assert_eq!(
        textes(banc.session.journal()),
        vec!["afficher configuration"]
    );
    assert_eq!(banc.lignes(), vec!["afficher configuration"]);

    // Même chose à travers le plugin : l'arbre lu contient les trois feuilles.
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| {
        e.affichage_pages = vec![
            "hostname r1".to_owned(),
            "description lien-nord".to_owned(),
            "contact noc".to_owned(),
        ];
    });
    let lu = lire_config_isole(&plugin, &mut banc.session, &ctx()).attendu();
    let attendu = arbre(&[
        ("hostname", "r1"),
        ("description", "lien-nord"),
        ("contact", "noc"),
    ]);
    assert!(lu == attendu);
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-7
#[test]
fn l04_sortie_nettoyee_sans_echo_ni_ansi() {
    let mut banc = Banc::simple();
    banc.regler(|e| {
        e.brut = Some(
            b"afficher configuration\r\n\x1b[1mhostname r1\x1b[0m\r\n\x07description\tlien\x00-nord\r\nrouteur#"
                .to_vec(),
        );
    });
    let sortie = banc
        .session
        .envoyer_ligne("afficher configuration")
        .attendu();
    assert!(!sortie.contains('\x1b'), "{sortie:?}");
    assert!(!sortie.contains('\r'), "{sortie:?}");
    assert!(
        !sortie.contains('\x07') && !sortie.contains('\0'),
        "{sortie:?}"
    );
    // L'écho de la commande est retiré : la première ligne rendue est la première ligne utile.
    assert_eq!(sortie.lines().next(), Some("hostname r1"));
    // La tabulation et le saut de ligne sont gardés.
    assert!(sortie.contains("description\tlien-nord"), "{sortie:?}");
}

// exigence: BRIEF-TEST-7
#[test]
fn l05_invite_ancree_fin_de_ligne() {
    let mut banc = Banc::simple();
    // Un premier bloc dont une ligne finit par l'invite sans être la dernière : la réponse n'est
    // pas finie. Le second bloc apporte la suite et la vraie invite.
    banc.regler(|e| {
        e.sortie.push_back(
            format!("afficher configuration\r\nligne qui finit par {INVITE}\r\nsuite\r\n")
                .into_bytes(),
        );
        e.sortie.push_back(format!("fin\r\n{INVITE}").into_bytes());
    });
    // L'équipement reste muet sur la commande : les blocs préparés sont les seuls lus.
    banc.regler(|e| e.muet.push("afficher".to_owned()));
    let sortie = banc
        .session
        .envoyer_ligne("afficher configuration")
        .attendu();
    assert!(sortie.contains("suite"), "{sortie:?}");
    assert!(
        sortie.contains("fin"),
        "la lecture s'est arrêtée trop tôt : {sortie:?}"
    );
    assert!(verrou(&banc.etat).sortie.is_empty());
}

// exigence: BRIEF-TEST-7
#[test]
fn l06_sortie_trop_grande_refusee() {
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.taille_sortie_max = 1024;
    let mut banc = Banc::nouveau(regles, &[("hostname", "r1")]);
    banc.regler(|e| e.gros = Some(8192));
    let r = banc.session.envoyer_ligne("afficher configuration");
    assert!(
        matches!(&r, Err(ErreurConnexion::ErreurPluginCli { .. })),
        "{:?}",
        r.map(|s| s.len())
    );
    // Une sortie qui tient dans la limite passe.
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.taille_sortie_max = 1024;
    let mut banc = Banc::nouveau(regles, &[("hostname", "r1")]);
    banc.regler(|e| e.gros = Some(200));
    let sortie = banc
        .session
        .envoyer_ligne("afficher configuration")
        .attendu();
    assert!(sortie.len() >= 200 && sortie.len() <= 1024);
}

// exigence: BRIEF-TEST-7
#[test]
fn l07_pagination_sans_fin_bornee() {
    let plugin = PluginTest::inverses();
    let mut regles = regles_pour(&plugin);
    regles.pages_max = 5;
    let mut banc = Banc::nouveau(regles, &[("hostname", "r1")]);
    banc.regler(|e| e.infinie = true);
    let r = banc.session.envoyer_ligne("afficher configuration");
    assert!(r.is_err(), "une pagination sans fin a été acceptée");
    let reponses = verrou(&banc.etat).reponses_page;
    assert!(
        reponses <= 6,
        "{reponses} pages demandées pour une limite de 5"
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn n01_nettoyer_sortie_exemples() {
    assert_eq!(nettoyer_sortie(b"\x1b[31mok\x1b[0m\r\n"), "ok\n");
    assert_eq!(nettoyer_sortie(b"a\tb\nc"), "a\tb\nc");
    assert_eq!(nettoyer_sortie(b"a\x00b\x07c\x08d"), "abcd");
    let s = nettoyer_sortie(b"ok\xff\xfe fin");
    assert!(s.contains('\u{FFFD}'), "{s:?}");
    assert!(s.starts_with("ok") && s.ends_with("fin"));
    assert_eq!(nettoyer_sortie(b""), "");
}

// =============================================================================================
// Écriture et cohérence du plan
// =============================================================================================

// exigence: BRIEF-SIG-1
#[test]
fn w01_plan_egal_commandes_envoyees() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    let d = diff_standard();
    let attendu = vec!["configurer direct", CMD_A, CMD_B, CMD_C, "terminer"];

    let plan = construire_plan_cli(&plugin, &d, &regles_pour(&plugin)).attendu();
    assert_eq!(plan.lignes(), attendu);

    let rapport = lancer(&plugin, &mut banc, &d).attendu();
    assert_eq!(rapport.plan, plan);
    assert_eq!(rapport.parties, 5);
    assert_eq!(plugin.appels_appliquer.load(Ordering::SeqCst), 1);

    // Ce qui est parti, dans trois miroirs : l'équipement, le journal de la session, l'observateur.
    assert_eq!(banc.lignes(), attendu);
    assert_eq!(textes(banc.session.journal()), attendu);
    assert_eq!(textes(&verrou(&banc.espion.envoyees)), attendu);
    assert!(!verrou(&banc.espion.recues).is_empty());
    // L'équipement a la configuration voulue.
    assert_eq!(
        banc.config(),
        cfg(&[
            ("hostname", "r1"),
            ("contact", "noc"),
            ("description", "lien-nord"),
            ("emplacement", "salle-2"),
        ])
    );
}

// exigence: BRIEF-SIG-1
#[test]
fn w02_difference_vide_aucune_commande() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    let vide = difference(&[("hostname", "r1")], &[("hostname", "r1")]);
    assert!(vide.est_vide());

    let plan = construire_plan_cli(&plugin, &vide, &regles_pour(&plugin)).attendu();
    assert!(plan.commandes.is_empty());
    // Le préambule seul n'est pas envoyé : le plan affiché est vide.
    assert!(plan.lignes().is_empty());

    let rapport = lancer(&plugin, &mut banc, &vide).attendu();
    assert_eq!(rapport.parties, 0);
    assert!(rapport.plan.lignes().is_empty());
    assert_eq!(banc.nb_octets(), 0);
    assert!(banc.session.journal().is_empty());
    assert!(verrou(&banc.espion.envoyees).is_empty());
    assert!(banc.session.est_utilisable());
    assert_eq!(plugin.appels_appliquer.load(Ordering::SeqCst), 0);
}

// exigence: BRIEF-PROD-4, BRIEF-SIG-1
#[test]
fn w03_erreur_execution_commande() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { plugin, .. } if plugin == NOM),
        "{err:?}"
    );
    let (ligne, reponse, numero) = refus(&err).attendu();
    assert_eq!(ligne, CMD_B);
    assert!(reponse.contains("erreur de syntaxe"), "{reponse:?}");
    assert!(numero == 2 || numero == 3, "numéro {numero}");
    assert!(err.to_string().contains(CMD_B), "{err}");

    // Arrêt immédiat : la commande C n'est jamais partie. Les inverses des lignes parties (B puis
    // A) sont envoyées, puis la sortie.
    let lignes = banc.lignes();
    assert!(!lignes.iter().any(|l| l == CMD_C), "{lignes:?}");
    assert_eq!(
        lignes,
        vec![
            "configurer direct",
            CMD_A,
            CMD_B,
            "annuler description",
            "annuler contact",
            "terminer"
        ]
    );
    assert_eq!(plugin.appliquees(), vec![vec_s(&[CMD_A, CMD_B])]);
    assert_eq!(banc.config(), cfg(&[("hostname", "r1")]));
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
}

// exigence: BRIEF-SIG-1
#[test]
fn w04_plan_affiche_preambule_et_validation() {
    let plugin = PluginTest::natif();
    let d = difference(
        &[("hostname", "r1"), ("description", "ancien")],
        &[("hostname", "r2"), ("contact", "noc")],
    );
    let plan = construire_plan_cli(&plugin, &d, &regles_pour(&plugin)).attendu();
    assert_eq!(
        plan,
        PlanCli {
            entrer: vec_s(&["configurer candidat"]),
            commandes: vec_s(&[
                "definir contact noc",
                "definir hostname r2",
                "retirer description"
            ]),
            valider: vec_s(&["valider"]),
            sortir: vec_s(&["terminer"]),
        }
    );
    assert_eq!(
        plan.lignes(),
        vec![
            "configurer candidat",
            "definir contact noc",
            "definir hostname r2",
            "retirer description",
            "valider",
            "terminer"
        ]
    );
}

// exigence: BRIEF-SIG-1, BRIEF-PROD-4
#[test]
fn w05_succes_natif_envoie_la_validation() {
    let plugin = PluginTest::natif();
    let mut banc = Banc::pour(&plugin);
    let d = diff_standard();
    let plan = construire_plan_cli(&plugin, &d, &regles_pour(&plugin)).attendu();
    let rapport = lancer(&plugin, &mut banc, &d).attendu();
    assert_eq!(rapport.plan, plan);
    // Le plan affiché est exactement ce qui est parti, validation comprise.
    assert_eq!(textes(banc.session.journal()), plan.lignes());
    assert_eq!(banc.lignes(), plan.lignes());
    assert_eq!(rapport.parties, plan.lignes().len());
    assert_eq!(
        banc.config(),
        cfg(&[
            ("hostname", "r1"),
            ("contact", "noc"),
            ("description", "lien-nord"),
            ("emplacement", "salle-2"),
        ])
    );
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    assert!(plugin.appliquees().is_empty());
}

// exigence: BRIEF-SIG-1, BRIEF-TEST-7
#[test]
fn p01_ligne_hors_plan_refusee() {
    let plan = PlanCli {
        entrer: vec_s(&["configurer direct"]),
        commandes: vec_s(&[CMD_A, CMD_B]),
        valider: Vec::new(),
        sortir: vec_s(&["terminer"]),
    };
    // Une ligne qui n'est pas dans le plan.
    let mut banc = Banc::simple();
    banc.session.imposer_plan(plan.clone()).attendu();
    let r = banc.session.envoyer_ligne("definir autre z");
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.nb_octets(), 0);
    assert!(banc.session.journal().is_empty());

    // Une ligne du plan, mais pas la suivante.
    let mut banc = Banc::simple();
    banc.session.imposer_plan(plan.clone()).attendu();
    let r = banc.session.envoyer_ligne(CMD_A);
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.nb_octets(), 0);

    // La même ligne deux fois.
    let mut banc = Banc::simple();
    banc.session.imposer_plan(plan.clone()).attendu();
    banc.session.envoyer_ligne("configurer direct").attendu();
    let r = banc.session.envoyer_ligne("configurer direct");
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.lignes(), vec!["configurer direct"]);

    // Plan épuisé : plus rien ne part.
    let mut banc = Banc::simple();
    banc.session.imposer_plan(plan.clone()).attendu();
    for l in plan.lignes() {
        banc.session.envoyer_ligne(l).attendu();
    }
    let r = banc.session.envoyer_ligne("afficher configuration");
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.lignes(), plan.lignes());
}

// exigence: BRIEF-SIG-1
#[test]
fn p02_plan_impose_deux_fois_refuse() {
    let plan = PlanCli {
        entrer: Vec::new(),
        commandes: vec_s(&[CMD_A]),
        valider: Vec::new(),
        sortir: Vec::new(),
    };
    let mut banc = Banc::simple();
    banc.session.imposer_plan(plan.clone()).attendu();
    assert_eq!(banc.session.plan_impose(), Some(&plan));
    let autre = PlanCli {
        commandes: vec_s(&[CMD_B]),
        ..plan.clone()
    };
    let r = banc.session.imposer_plan(autre);
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    // Le premier plan reste le seul en vigueur.
    assert_eq!(banc.session.plan_impose(), Some(&plan));
    let r = banc.session.envoyer_ligne(CMD_B);
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.nb_octets(), 0);
}

// exigence: BRIEF-SEC-1, BRIEF-TEST-7
#[test]
fn c01_caracteres_de_controle_refuses() {
    let mauvais = [
        "\n", "\r", "\0", "\x1b", "\x07", "\x08", "\x0b", "\x0c", "\x7f", "\r\n", "\x1b[2J",
        "\x01", "\x1f",
    ];
    for m in mauvais {
        for forme in 0..3 {
            let ligne = match forme {
                0 => format!("definir contact a{m}b"),
                1 => format!("definir contact noc{m}"),
                _ => format!("{m}definir contact noc"),
            };
            // Sans plan.
            let mut banc = Banc::simple();
            let r = banc.session.envoyer_ligne(&ligne);
            assert!(
                matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
                "{ligne:?} acceptée sans plan : {r:?}"
            );
            assert_eq!(banc.nb_octets(), 0, "{ligne:?} est partie");
            assert!(banc.session.journal().is_empty());

            // Avec un plan qui contient exactement cette ligne : le plan ne l'autorise pas.
            let mut banc = Banc::simple();
            let plan = PlanCli {
                entrer: Vec::new(),
                commandes: vec![ligne.clone()],
                valider: Vec::new(),
                sortir: Vec::new(),
            };
            let _ = banc.session.imposer_plan(plan);
            let r = banc.session.envoyer_ligne(&ligne);
            assert!(
                matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
                "{ligne:?} acceptée par un plan : {r:?}"
            );
            assert_eq!(banc.nb_octets(), 0, "{ligne:?} est partie");
        }
    }
}

// exigence: BRIEF-TEST-7
#[test]
fn c02_tabulation_acceptee() {
    let mut banc = Banc::simple();
    let ligne = "definir\tcontact noc";
    let r = banc.session.envoyer_ligne(ligne);
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(banc.lignes(), vec![ligne]);
    assert_eq!(textes(banc.session.journal()), vec![ligne]);
}

// exigence: BRIEF-TEST-7
#[test]
fn c03_ligne_trop_longue_en_octets() {
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.ligne_max = 64;
    let juste = format!(
        "definir contact {}",
        "a".repeat(64 - "definir contact ".len())
    );
    assert_eq!(juste.len(), 64);
    let trop = format!("{juste}a");
    // Multi-octets : 33 caractères de 2 octets font 66 octets.
    let multi = "é".repeat(33);
    assert!(multi.chars().count() < 64 && multi.len() > 64);

    let mut banc = Banc::nouveau(regles.clone(), &[]);
    assert!(banc.session.envoyer_ligne(&juste).is_ok());
    assert_eq!(banc.lignes(), vec![juste.clone()]);

    for ligne in [&trop, &multi] {
        let mut banc = Banc::nouveau(regles.clone(), &[]);
        let r = banc.session.envoyer_ligne(ligne);
        assert!(
            matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
            "{r:?}"
        );
        assert_eq!(banc.nb_octets(), 0);
    }
    // La limite par défaut est celle du contrat : 1 024 octets.
    let mut banc = Banc::simple();
    assert!(banc.session.envoyer_ligne(&"b".repeat(1024)).is_ok());
    let mut banc = Banc::simple();
    let r = banc.session.envoyer_ligne(&"b".repeat(1025));
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
}

// exigence: BRIEF-TEST-7
#[test]
fn c04_plan_trop_long_refuse() {
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.lignes_max_par_plan = 5;
    // 1 + 3 + 1 = 5 lignes : accepté. Avec 6 : refusé.
    let cinq = PlanCli {
        entrer: vec_s(&["configurer direct"]),
        commandes: vec_s(&[CMD_A, CMD_B, CMD_C]),
        valider: Vec::new(),
        sortir: vec_s(&["terminer"]),
    };
    let six = PlanCli {
        valider: vec_s(&["valider"]),
        ..cinq.clone()
    };
    let mut banc = Banc::nouveau(regles.clone(), &[]);
    assert!(banc.session.imposer_plan(cinq).is_ok());
    let mut banc = Banc::nouveau(regles.clone(), &[]);
    let r = banc.session.imposer_plan(six);
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.nb_octets(), 0);

    // Des lignes de retour arrière hors limite sont refusées aussi.
    let mut banc = Banc::nouveau(regles, &[]);
    let r = banc
        .session
        .autoriser_retour_arriere(vec_s(&["a", "b", "c", "d", "e", "f"]));
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
}

// exigence: BRIEF-TEST-7, BRIEF-SIG-1
#[test]
fn c05_construire_plan_borne_le_nombre_de_lignes() {
    let mut plugin = PluginTest::inverses();
    plugin.forcer = Some((0..8).map(|i| format!("definir contact c{i}")).collect());
    let mut regles = regles_pour(&plugin);
    regles.lignes_max_par_plan = 5;
    let r = construire_plan_cli(&plugin, &diff_standard(), &regles);
    assert!(
        matches!(&r, Err(ErreurConnexion::ErreurPluginCli { .. })),
        "{r:?}"
    );

    // Avec la limite du contrat, les mêmes 8 commandes (+ préambule et sortie) passent.
    let plan = construire_plan_cli(&plugin, &diff_standard(), &regles_pour(&plugin)).attendu();
    assert_eq!(plan.lignes().len(), 10);
}

// exigence: BRIEF-TEST-7, BRIEF-SEC-1
#[test]
fn c06_plan_avec_caractere_de_controle_refuse_avant_envoi() {
    for mauvaise in [
        "definir contact a\nb",
        "definir contact a\x1bb",
        "definir contact a\0b",
    ] {
        let mut plugin = PluginTest::inverses();
        plugin.forcer = Some(vec_s(&[CMD_A, mauvaise]));
        let mut banc = Banc::pour(&plugin);
        let r = construire_plan_cli(&plugin, &diff_standard(), &regles_pour(&plugin));
        assert!(
            matches!(&r, Err(ErreurConnexion::ErreurPluginCli { .. })),
            "{mauvaise:?} : {r:?}"
        );
        // Dans le cycle complet : rien ne part, même pas le préambule ni la première commande.
        let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
        assert!(
            matches!(&err, ErreurConnexion::ErreurPluginCli { .. }),
            "{err:?}"
        );
        assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
        assert_eq!(banc.nb_octets(), 0);
        assert!(banc.session.journal().is_empty());
        assert_eq!(plugin.appels_appliquer.load(Ordering::SeqCst), 0);
    }
}

// exigence: BRIEF-SIG-1
#[test]
fn j01_journal_exactement_les_lignes_parties() {
    let plan = PlanCli {
        entrer: vec_s(&["configurer direct"]),
        commandes: vec_s(&[CMD_A, CMD_B]),
        valider: Vec::new(),
        sortir: vec_s(&["terminer"]),
    };
    let mut banc = Banc::simple();
    banc.session.imposer_plan(plan).attendu();
    banc.session.envoyer_ligne("configurer direct").attendu();
    banc.session.envoyer_ligne(CMD_A).attendu();
    // Refus : ni le journal, ni l'équipement, ni l'observateur ne voient cette ligne.
    let r = banc.session.envoyer_ligne("definir autre z");
    assert!(r.is_err());
    let r = banc.session.envoyer_ligne("def\nini");
    assert!(r.is_err());
    let attendu = vec!["configurer direct", CMD_A];
    assert_eq!(textes(banc.session.journal()), attendu);
    assert_eq!(banc.lignes(), attendu);
    assert_eq!(textes(&verrou(&banc.espion.envoyees)), attendu);
}

// =============================================================================================
// Annulation, échéance, plafonds
// =============================================================================================

// exigence: BRIEF-TEST-6, BRIEF-TEST-7
#[test]
fn a01_annulation_avant_envoi_refuse() {
    let mut banc = Banc::simple();
    assert!(!banc.session.annulation().est_annulee());
    banc.session.annulation().annuler();
    assert!(banc.session.annulation().est_annulee());
    let r = banc.session.envoyer_ligne("afficher configuration");
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.nb_octets(), 0);

    // Dans le cycle complet : rien ne part, et l'effet est `Inchange`.
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.session.annulation().annuler();
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert_eq!(banc.nb_octets(), 0);
    assert!(banc.session.journal().is_empty());
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
}

// exigence: BRIEF-TEST-6, BRIEF-PROD-4
#[test]
fn a02_annulation_en_cours_retour_arriere_complet() {
    let mut plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    // Le plugin lève l'annulation juste après sa première commande.
    plugin.annuler_apres = Some((banc.session.annulation().clone(), 1));

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
    // La deuxième commande n'est jamais partie ; le retour arrière et la sortie échappent à
    // l'annulation.
    assert_eq!(
        banc.lignes(),
        vec!["configurer direct", CMD_A, "annuler contact", "terminer"]
    );
    assert_eq!(plugin.appliquees(), vec![vec_s(&[CMD_A])]);
    assert_eq!(banc.config(), cfg(&[("hostname", "r1")]));
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-TEST-6
#[test]
fn a03_echeance_ecriture_refusee() {
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.echeance_ecriture = Duration::from_millis(400);
    let mut banc = Banc::nouveau(regles, &[]);
    let plan = PlanCli {
        entrer: Vec::new(),
        commandes: vec_s(&[CMD_A, CMD_B]),
        valider: Vec::new(),
        sortir: Vec::new(),
    };
    banc.session.imposer_plan(plan).attendu();
    banc.session.envoyer_ligne(CMD_A).attendu();
    std::thread::sleep(Duration::from_millis(900));
    let r = banc.session.envoyer_ligne(CMD_B);
    assert!(
        matches!(r, Err(ErreurConnexion::OperationRefusee { .. })),
        "{r:?}"
    );
    assert_eq!(banc.lignes(), vec![CMD_A]);
}

// exigence: BRIEF-TEST-6, BRIEF-PROD-4
#[test]
fn a04_echeance_ecriture_depassee_le_retour_arriere_part_quand_meme() {
    let mut plugin = PluginTest::inverses();
    plugin.pause_apres_premiere = Some(Duration::from_millis(900));
    let mut regles = regles_pour(&plugin);
    regles.echeance_ecriture = Duration::from_millis(400);
    let mut banc = Banc::nouveau(regles, &[("hostname", "r1")]);

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { .. }),
        "{err:?}"
    );
    // La deuxième commande est refusée par l'échéance ; la défaite de la première part malgré
    // l'échéance passée (elle a la sienne).
    assert_eq!(
        banc.lignes(),
        vec!["configurer direct", CMD_A, "annuler contact", "terminer"]
    );
    assert_eq!(banc.config(), cfg(&[("hostname", "r1")]));
}

// exigence: BRIEF-TEST-6, BRIEF-TEST-7
#[test]
fn d01_delai_attente_borne_par_le_coeur() {
    // Un plugin qui demande un jour ne dépasse pas le plafond du cœur.
    let mut caps = PluginTest::inverses().capacites();
    caps.delai_commande = Duration::from_secs(86_400);
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.delai_commande = Duration::from_secs(1000);
    let regles = regles.avec_capacites(&caps);
    assert_eq!(regles.delai_commande, DELAI_COMMANDE_PLAFOND);

    let mut banc = Banc::nouveau(regles, &[]);
    let r = banc
        .session
        .attendre_invite("x#", Duration::from_secs(86_400));
    assert!(
        matches!(&r, Err(ErreurConnexion::DelaiDepasse { .. })),
        "{r:?}"
    );
    {
        let e = verrou(&banc.etat);
        assert!(!e.delais.is_empty());
        assert!(
            e.delais.iter().all(|d| *d <= DELAI_COMMANDE_PLAFOND),
            "{:?}",
            e.delais
        );
    }

    // Une demande plus courte du plugin est respectée.
    let mut banc = Banc::nouveau(ReglesSessionCli::par_defaut(INVITE), &[]);
    let r = banc
        .session
        .attendre_invite("x#", Duration::from_millis(50));
    assert!(
        matches!(&r, Err(ErreurConnexion::DelaiDepasse { .. })),
        "{r:?}"
    );
    {
        let e = verrou(&banc.etat);
        assert!(!e.delais.is_empty());
        assert!(
            e.delais.iter().all(|d| *d <= Duration::from_millis(50)),
            "{:?}",
            e.delais
        );
    }

    // Le cœur borne aussi la valeur par défaut : 30 s, jamais relevée par un plugin.
    let mut caps = PluginTest::inverses().capacites();
    caps.delai_commande = Duration::from_secs(3600);
    let r = ReglesSessionCli::par_defaut(INVITE).avec_capacites(&caps);
    assert_eq!(r.delai_commande, Duration::from_secs(30));
    assert_eq!(r.ligne_max, 1024);
    assert_eq!(r.lignes_max_par_plan, 10_000);
    assert_eq!(r.echeance_ecriture, Duration::from_secs(600));
}

// =============================================================================================
// Stratégies de retour arrière
// =============================================================================================

// exigence: BRIEF-PROD-4
#[test]
fn r01_rollback_commit_natif() {
    let plugin = PluginTest::natif();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
    let (ligne, _, _) = refus(&err).attendu();
    assert_eq!(ligne, CMD_B);

    // Abandon natif, une fois ; ni validation, ni commande inverse ; la sortie vient après.
    assert_eq!(
        banc.lignes(),
        vec![
            "configurer candidat",
            CMD_A,
            CMD_B,
            "abandonner",
            "terminer"
        ]
    );
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 1);
    assert!(plugin.appliquees().is_empty());
    assert_eq!(banc.config(), cfg(&[("hostname", "r1")]));
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r02_rollback_commandes_inverses() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir emplacement".to_owned()));

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);

    // Les trois lignes parties (la dernière a été refusée : elle compte) ont chacune leur inverse,
    // en ordre rétrograde, puis la sortie.
    assert_eq!(
        banc.lignes(),
        vec![
            "configurer direct",
            CMD_A,
            CMD_B,
            CMD_C,
            "annuler emplacement",
            "annuler description",
            "annuler contact",
            "terminer"
        ]
    );
    // Le plugin reçoit les seules lignes de commande parties : ni le préambule, ni la sortie.
    assert_eq!(plugin.appliquees(), vec![vec_s(&[CMD_A, CMD_B, CMD_C])]);
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    assert_eq!(banc.config(), cfg(&[("hostname", "r1")]));
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r03_absence_rollback_etat_inconnu() {
    let plugin = PluginTest::sans_retour();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { equipement, raison }
            if equipement == "sw1" && !raison.is_empty()),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);

    let lignes = banc.lignes();
    // Pas de nouvel essai à l'aveugle : la ligne refusée n'est partie qu'une fois, la suivante pas
    // du tout, et aucune ligne de défaite n'est inventée.
    assert_eq!(lignes.iter().filter(|l| l.as_str() == CMD_B).count(), 1);
    assert!(!lignes.iter().any(|l| l == CMD_C), "{lignes:?}");
    assert!(
        !lignes
            .iter()
            .any(|l| l.starts_with("annuler") || l.starts_with("abandonner")),
        "{lignes:?}"
    );
    // Au plus la sortie du mode de configuration après l'échec.
    let apres: Vec<&str> = lignes
        .iter()
        .skip_while(|l| l.as_str() != CMD_B)
        .skip(1)
        .map(String::as_str)
        .collect();
    assert!(apres.is_empty() || apres == vec!["terminer"], "{apres:?}");
    assert!(plugin.appliquees().is_empty());
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    // L'équipement garde les lignes parties : le cœur ne prétend pas qu'il est revenu en arrière.
    assert_eq!(
        banc.config().get("contact").map(String::as_str),
        Some("noc")
    );
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-PROD-4
#[test]
fn r04_natif_validation_echoue_abandon_natif() {
    let mut plugin = PluginTest::natif();
    plugin.mode_valider = ModeValider::Echoue;
    let mut banc = Banc::pour(&plugin);

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 1);
    let lignes = banc.lignes();
    assert_eq!(
        lignes.iter().filter(|l| l.as_str() == "abandonner").count(),
        1
    );
    assert_eq!(lignes.last().map(String::as_str), Some("terminer"));
    assert!(plugin.appliquees().is_empty());
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r05_natif_validation_expire_aucun_abandon_a_l_aveugle() {
    let mut plugin = PluginTest::natif();
    plugin.mode_valider = ModeValider::Expire;
    let mut banc = Banc::pour(&plugin);

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { equipement, .. } if equipement == "sw1"),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    // L'effet de la validation est inconnu : on n'abandonne pas à l'aveugle.
    assert_eq!(plugin.abandons.load(Ordering::SeqCst), 0);
    assert!(!banc.lignes().iter().any(|l| l == "abandonner"));
    assert!(!banc.session.est_utilisable());

    // Un abandon natif qui échoue lui-même laisse aussi l'équipement dans un état inconnu.
    let mut plugin = PluginTest::natif();
    plugin.abandon_en_erreur = true;
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
}

// exigence: BRIEF-PROD-4
#[test]
fn r06_inverses_seulement_des_lignes_parties() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir contact".to_owned()));

    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ApplicationCliAnnulee { .. }),
        "{err:?}"
    );
    // La première commande est refusée : elle seule est partie, donc elle seule est défaite.
    assert_eq!(plugin.appliquees(), vec![vec_s(&[CMD_A])]);
    assert_eq!(
        banc.lignes(),
        vec!["configurer direct", CMD_A, "annuler contact", "terminer"]
    );
    assert!(!banc.lignes().iter().any(|l| l == CMD_B || l == CMD_C));
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r07_retour_arriere_rate_equipement_desynchronise() {
    // Le plugin ne sait pas calculer les inverses.
    let mut plugin = PluginTest::inverses();
    plugin.inverses_en_erreur = true;
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { equipement, .. } if equipement == "sw1"),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!banc.session.est_utilisable());

    // L'équipement refuse une ligne de défaite.
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| {
        e.refuse.push("definir description".to_owned());
        e.refuse.push("annuler".to_owned());
    });
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-TEST-6
#[test]
fn r08_coupure_pendant_l_ecriture() {
    // Coupure de la liaison pendant une commande, plugin sans retour arrière.
    let plugin = PluginTest::sans_retour();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.coupe.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!banc.session.est_utilisable());

    // Coupure, plugin à commandes inverses : la défaite ne peut pas partir, état inconnu.
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.coupe.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!banc.session.est_utilisable());
    assert!(!banc.lignes().iter().any(|l| l == CMD_C));
}

// exigence: BRIEF-TEST-6, BRIEF-PROD-4
#[test]
fn r09_ligne_en_cours_au_delai_compte_comme_partie() {
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    // L'équipement ne répond pas à la deuxième commande.
    banc.regler(|e| e.muet.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(
            &err,
            ErreurConnexion::ApplicationCliAnnulee { .. }
                | ErreurConnexion::EquipementDesynchronise { .. }
        ),
        "{err:?}"
    );
    // La ligne muette est partie : le plugin doit en recevoir la défaite, comme de la première.
    assert_eq!(plugin.appliquees(), vec![vec_s(&[CMD_A, CMD_B])]);
    assert!(!banc.lignes().iter().any(|l| l == CMD_C));
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-TEST-6
#[test]
fn r10_session_inutilisable_apres_erreur() {
    let plugin = PluginTest::sans_retour();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { .. }),
        "{err:?}"
    );
    assert!(!banc.session.est_utilisable());

    let avant = banc.lignes();
    let r = banc.session.envoyer_ligne("afficher configuration");
    assert!(r.is_err(), "une session en erreur a encore servi");
    // Un second cycle sur la même session ne part pas non plus.
    let r = lancer(&plugin, &mut banc, &diff_standard());
    assert!(r.is_err());
    assert_eq!(banc.lignes(), avant);
    // Une lecture non plus.
    let r = lire_config_isole(&plugin, &mut banc.session, &ctx());
    assert!(r.is_err());
    assert_eq!(banc.lignes(), avant);
}

// exigence: BRIEF-PROD-4, BRIEF-TEST-6
#[test]
fn r11_retour_arriere_autorise_seulement_apres_echec() {
    let mut banc = Banc::simple();
    let plan = PlanCli {
        entrer: Vec::new(),
        commandes: vec_s(&[CMD_A]),
        valider: Vec::new(),
        sortir: Vec::new(),
    };
    banc.session.imposer_plan(plan).attendu();
    // Sans échec préalable, une ligne de défaite ne part pas, que l'autorisation soit refusée tout de
    // suite ou au moment de l'envoi.
    let _ = banc
        .session
        .autoriser_retour_arriere(vec_s(&["annuler contact"]));
    let r = banc.session.envoyer_ligne("annuler contact");
    assert!(
        r.is_err(),
        "ligne de retour arrière envoyée sans échec : {r:?}"
    );
    assert!(!banc.lignes().iter().any(|l| l == "annuler contact"));
    // Une ligne de retour arrière à caractère de contrôle est refusée, échec ou non.
    let r = banc
        .session
        .autoriser_retour_arriere(vec_s(&["annuler a\nb"]));
    assert!(r.is_err());
}

// =============================================================================================
// Confidentialité
// =============================================================================================

/// Un `SessionCli` qui n'a que les deux méthodes du contrat : si le trait gagnait une méthode
/// obligatoire (accès à un secret, à un socket), ce fichier ne compilerait plus.
struct SessionSansSecret;

impl SessionCli for SessionSansSecret {
    fn envoyer_ligne(&mut self, ligne: &str) -> Result<String, ErreurConnexion> {
        Ok(ligne.to_owned())
    }
    fn attendre_invite(
        &mut self,
        invite: &str,
        _timeout: Duration,
    ) -> Result<String, ErreurConnexion> {
        Ok(invite.to_owned())
    }
}

// exigence: BRIEF-SEC-1
#[test]
fn s01_confidentialite_identifiants() {
    // 1. Le trait ne demande que deux méthodes.
    let mut factice = SessionSansSecret;
    let s: &mut dyn SessionCli = &mut factice;
    assert_eq!(s.envoyer_ligne("x").attendu(), "x");

    // 2. Le cœur détient les identifiants : le plugin, lui, ne reçoit que des sorties d'équipement.
    //    La session `Debug` ne montre que des compteurs, jamais les lignes ni un secret.
    let secret = "Tx9LigneSecrete";
    let ligne = format!("definir password {secret}");
    let mut banc = Banc::simple();
    let plan = PlanCli {
        entrer: Vec::new(),
        commandes: vec![ligne.clone()],
        valider: Vec::new(),
        sortir: Vec::new(),
    };
    banc.session.imposer_plan(plan).attendu();
    banc.session.envoyer_ligne(&ligne).attendu();
    let debug = format!("{:?}", banc.session);
    assert!(!debug.contains(secret), "{debug}");
    assert!(!debug.contains("password"), "{debug}");
    // Mais le journal garde la ligne exacte (c'est la preuve de ce qui est parti) et l'observateur
    // la reçoit aussi.
    assert_eq!(textes(banc.session.journal()), vec![ligne.as_str()]);
    assert_eq!(textes(&verrou(&banc.espion.envoyees)), vec![ligne.as_str()]);
    assert_eq!(banc.lignes(), vec![ligne.clone()]);

    // 3. Un plugin qui rend une erreur à partir de ce qu'il a vu ne peut pas avoir vu de secret :
    //    la session n'a pas de moyen d'en rendre un.
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    let sortie = lire_config_isole(&plugin, &mut banc.session, &ctx()).attendu();
    assert!(sortie == arbre(&[("hostname", "r1")]));
    assert!(!format!("{:?}", banc.session).contains("hostname"));
}

// exigence: BRIEF-SEC-1
#[test]
fn s05_masquer_ligne_regles() {
    assert_eq!(
        masquer_ligne("username admin password 7 0822455D0A16", &[]),
        "username admin password ***"
    );
    assert_eq!(
        masquer_ligne("enable use-vrf x", &["enable".to_owned()]),
        "enable ***"
    );
    // Sans tenir compte de la casse, pour les mots par défaut comme pour les motifs.
    assert_eq!(
        masquer_ligne("snmp COMMUNITY public RO", &[]),
        "snmp COMMUNITY ***"
    );
    assert_eq!(
        masquer_ligne("ENABLE use-vrf x", &["enable".to_owned()]),
        "ENABLE ***"
    );
    assert_eq!(
        masquer_ligne("enable secret 5 abc", &[]),
        "enable secret ***"
    );
    assert_eq!(masquer_ligne("crypto key abc123", &[]), "crypto key ***");
    assert_eq!(masquer_ligne("api token abcdef", &[]), "api token ***");
    // Le premier mot-clé masque tout le reste, même un second mot-clé.
    assert_eq!(
        masquer_ligne("x password a secret b", &[]),
        "x password ***"
    );
    // Une ligne sans mot-clé reste intacte.
    assert_eq!(
        masquer_ligne("definir description lien-nord", &[]),
        "definir description lien-nord"
    );
    assert_eq!(masquer_ligne("", &[]), "");
    // Masquer une ligne déjà masquée ne la change pas.
    assert_eq!(masquer_ligne("a password ***", &[]), "a password ***");
    // Le secret ne reste nulle part.
    assert!(!masquer_ligne("username admin password 7 0822455D0A16", &[]).contains("0822455D0A16"));
}

// exigence: BRIEF-SEC-1, BRIEF-PROD-4
#[test]
fn s06_commande_refusee_masquee_et_bornee() {
    let secret = "Tx9Delta";
    // Plugin avec retour arrière : le refus est la cause de `ApplicationCliAnnulee`.
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir password".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_avec("password", secret))
        .err()
        .attendu();
    let (ligne, reponse, _) = refus(&err).attendu();
    assert_eq!(ligne, "definir password ***");
    assert!(!reponse.contains(secret), "{reponse:?}");
    let tout = format!("{err} | {err:?}");
    assert!(!tout.contains(secret), "{tout}");
    // L'équipement, lui, a bien reçu la vraie ligne.
    assert!(
        banc.lignes()
            .contains(&format!("definir password {secret}"))
    );

    // Plugin sans retour arrière : l'erreur d'état inconnu ne contient pas non plus le secret.
    let plugin = PluginTest::sans_retour();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir password".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_avec("password", secret))
        .err()
        .attendu();
    let tout = format!("{err} | {err:?}");
    assert!(!tout.contains(secret), "{tout}");

    // La réponse de l'équipement est bornée à 512 caractères.
    let plugin = PluginTest::inverses();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| {
        e.refuse.push("definir contact".to_owned());
        e.texte_refus = Some("z".repeat(2000));
    });
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    let (_, reponse, _) = refus(&err).attendu();
    assert!(!reponse.is_empty());
    assert!(
        reponse.chars().count() <= 512,
        "{} caractères",
        reponse.chars().count()
    );
}

// exigence: BRIEF-SEC-1, BRIEF-TEST-7
#[test]
fn s07_plan_refuse_masque() {
    let mut plugin = PluginTest::inverses();
    plugin.forcer = Some(vec_s(&["definir password Tx9Alpha\nTx9Beta"]));
    let r = construire_plan_cli(&plugin, &diff_standard(), &regles_pour(&plugin));
    assert!(
        matches!(&r, Err(ErreurConnexion::ErreurPluginCli { .. })),
        "{r:?}"
    );
    let err = r.err().attendu();
    let tout = format!("{err} | {err:?}");
    assert!(!tout.contains("Tx9Alpha"), "{tout}");
    assert!(!tout.contains("Tx9Beta"), "{tout}");

    // Une ligne trop longue qui commence par un secret : même règle.
    let mut plugin = PluginTest::inverses();
    plugin.forcer = Some(vec![format!(
        "definir password Tx9Gamma{}",
        "q".repeat(2000)
    )]);
    let r = construire_plan_cli(&plugin, &diff_standard(), &regles_pour(&plugin));
    assert!(r.is_err());
    let err = r.err().attendu();
    let tout = format!("{err} | {err:?}");
    assert!(!tout.contains("Tx9Gamma"), "{tout}");
}

// exigence: BRIEF-SEC-1
#[test]
fn s08_motifs_secrets_du_plugin_dans_les_erreurs() {
    let secret = "Tx9Zeta";
    let mut plugin = PluginTest::inverses();
    plugin.motifs = vec_s(&["jeton-snmp"]);
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir jeton-snmp".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_avec("jeton-snmp", secret))
        .err()
        .attendu();
    let (ligne, reponse, _) = refus(&err).attendu();
    assert_eq!(ligne, "definir jeton-snmp ***");
    assert!(!reponse.contains(secret), "{reponse:?}");
    let tout = format!("{err} | {err:?}");
    assert!(!tout.contains(secret), "{tout}");
    // Pour l'affichage d'un plan, `masquer_ligne` avec les motifs du plugin cache la valeur.
    let plan = construire_plan_cli(
        &plugin,
        &diff_avec("jeton-snmp", secret),
        &regles_pour(&plugin),
    )
    .attendu();
    let affiche: Vec<String> = plan
        .lignes()
        .iter()
        .map(|l| masquer_ligne(l, &plugin.capacites().motifs_secrets))
        .collect();
    assert!(!affiche.join("\n").contains(secret));
    assert!(
        affiche.contains(&"definir jeton-snmp ***".to_owned()),
        "{affiche:?}"
    );
}

// =============================================================================================
// Isolation des pannes et délais de session
// =============================================================================================

// exigence: BRIEF-TEST-7
#[test]
fn s02_isolation_panique_plugin() {
    let plugin = PluginTest::inverses();
    plugin.armer(Panique::Lecture);
    let mut banc = Banc::pour(&plugin);
    let r = lire_config_isole(&plugin, &mut banc.session, &ctx());
    assert!(
        matches!(&r, Err(ErreurConnexion::ErreurPluginCli { plugin, .. }) if plugin == NOM),
        "{:?}",
        r.err()
    );
    // Après une panique, la session n'est plus employée.
    assert!(!banc.session.est_utilisable());

    // Le processus et le plugin continuent : une autre session lit normalement.
    let mut autre = Banc::pour(&plugin);
    let lu = lire_config_isole(&plugin, &mut autre.session, &ctx()).attendu();
    assert!(lu == arbre(&[("hostname", "r1")]));
    assert!(autre.session.est_utilisable());
}

// exigence: BRIEF-TEST-7, BRIEF-PROD-4
#[test]
fn s09_panique_dans_le_calcul_des_commandes() {
    let plugin = PluginTest::inverses();
    plugin.armer(Panique::Calcul);
    let r = construire_plan_cli(&plugin, &diff_standard(), &regles_pour(&plugin));
    assert!(
        matches!(&r, Err(ErreurConnexion::ErreurPluginCli { plugin, .. }) if plugin == NOM),
        "{r:?}"
    );

    plugin.armer(Panique::Calcul);
    let mut banc = Banc::pour(&plugin);
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::ErreurPluginCli { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Inchange);
    assert_eq!(banc.nb_octets(), 0);
}

// exigence: BRIEF-TEST-7, BRIEF-TEST-6
#[test]
fn s10_panique_pendant_l_ecriture_et_pendant_le_retour_arriere() {
    // Panique de `appliquer` après la première commande : les lignes parties sont défaites.
    let plugin = PluginTest::inverses();
    plugin.armer(Panique::Appliquer);
    let mut banc = Banc::pour(&plugin);
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(
            &err,
            ErreurConnexion::ApplicationCliAnnulee { .. }
                | ErreurConnexion::EquipementDesynchronise { .. }
        ),
        "{err:?}"
    );
    assert_eq!(plugin.appliquees(), vec![vec_s(&[CMD_A])]);
    assert!(!banc.lignes().iter().any(|l| l == CMD_B));
    assert!(!banc.session.est_utilisable());

    // Panique du calcul des inverses : le retour arrière échoue, état inconnu.
    let plugin = PluginTest::inverses();
    plugin.armer(Panique::Inverses);
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.refuse.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { equipement, .. } if equipement == "sw1"),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!banc.session.est_utilisable());
}

// exigence: BRIEF-TEST-6
#[test]
fn s03_gestion_timeout_session() {
    // Équipement muet : `DelaiDepasse` de l'opération `cli`, borné par le délai de commande.
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.delai_commande = Duration::from_millis(150);
    let mut banc = Banc::nouveau(regles, &[("hostname", "r1")]);
    banc.regler(|e| e.muet.push("afficher".to_owned()));
    let r = banc.session.envoyer_ligne("afficher configuration");
    assert!(
        matches!(&r, Err(ErreurConnexion::DelaiDepasse { operation, duree })
            if operation == "cli" && *duree <= Duration::from_millis(150)),
        "{r:?}"
    );
    {
        let e = verrou(&banc.etat);
        assert!(!e.delais.is_empty());
        assert!(
            e.delais.iter().all(|d| *d <= Duration::from_millis(150)),
            "{:?}",
            e.delais
        );
    }

    // Dans une écriture, le mutisme laisse l'équipement dans un état inconnu et la session morte.
    let plugin = PluginTest::sans_retour();
    let mut banc = Banc::pour(&plugin);
    banc.regler(|e| e.muet.push("definir description".to_owned()));
    let err = lancer(&plugin, &mut banc, &diff_standard()).err().attendu();
    assert!(
        matches!(&err, ErreurConnexion::EquipementDesynchronise { .. }),
        "{err:?}"
    );
    assert_eq!(err.effet_ecriture(), EffetEcriture::Incertain);
    assert!(!banc.session.est_utilisable());
    assert!(!banc.lignes().iter().any(|l| l == CMD_C));
}

// exigence: BRIEF-TEST-6
#[test]
fn s11_resynchronisation_apres_sortie_incoherente() {
    let mut banc = Banc::simple();
    // Une sortie perdue traîne dans le terminal.
    banc.regler(|e| {
        e.sortie
            .push_back(b"reste d'une commande precedente\r\n".to_vec());
    });
    banc.session.resynchroniser().attendu();
    // La ligne vide a été envoyée, ce qui précédait est jeté : la commande suivante ne voit pas
    // le reste.
    let sortie = banc
        .session
        .envoyer_ligne("afficher configuration")
        .attendu();
    assert!(!sortie.contains("reste d'une commande"), "{sortie:?}");
    assert!(sortie.contains("hostname r1"), "{sortie:?}");
    assert_eq!(banc.lignes().first().map(String::as_str), Some(""));

    // Équipement muet : la resynchronisation échoue et la session devient inutilisable.
    let mut regles = ReglesSessionCli::par_defaut(INVITE);
    regles.delai_commande = Duration::from_millis(100);
    let mut banc = Banc::nouveau(regles, &[]);
    banc.regler(|e| e.muet.push(String::new()));
    let r = banc.session.resynchroniser();
    assert!(r.is_err());
    assert!(!banc.session.est_utilisable());
}
