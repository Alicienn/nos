//! Tests d'acceptation (WP212T) : empreintes de branche et `branches_differentes` de `nos-store`.
//!
//! Les signatures et les règles viennent du contrat J2 `WP202-contrat-j2-store.md` (§3) et des
//! signatures de `crates/nos-store/src/empreintes.rs` ; là où la spec du paquet et le contrat
//! divergent, le test suit le contrat (voir le rapport). Le format `nos-branche-v1` est recalculé
//! ici avec `sha2` pour ancrer les empreintes de référence.
//!
//! Le module YANG de test est celui de la spec, plus une feuille `ttl` avec une valeur par défaut
//! (pour tester la marque « défaut » : une marque se pose seulement sur une vraie valeur par
//! défaut). La feuille `ttl` n'entre dans aucun vecteur de référence.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use nos_data::arbre::{ArbreDonnees, Position};
use nos_data::chemin::{CheminDonnees, Predicat};
use nos_data::diff::diff;
use nos_data::erreurs::ErreurDonnees;
use nos_data::valeur::Valeur;
use nos_store::empreintes::{EmpreinteBranche, branches_differentes, empreinte_arbre};
use nos_store::erreurs::ErreurStockage;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Instantane, Magasin, NouveauCommit,
    NumeroCommit, OptionsMagasin,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
use sha2::{Digest, Sha256};

const EX_ST: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
      leaf ttl { type uint8; default 64; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

/// Même module avec une révision : une autre empreinte de schéma.
const EX_ST_REVISION: &str = r#"
module ex-st {
  yang-version 1.1; namespace "urn:nos:test:ex-st"; prefix st;
  revision 2026-11-10;
  container conf {
    list interface {
      key name;
      leaf name { type string; }
      leaf description { type string; }
      leaf mtu { type uint16; }
      leaf ttl { type uint8; default 64; }
    }
    list regle {
      key id;
      ordered-by user;
      leaf id { type string; }
    }
    leaf-list tag { type string; }
  }
}
"#;

fn reussi<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn compiler(texte: &str) -> Arc<ContexteYang> {
    let b = reussi(
        ConstructeurContexte::nouveau().ajouter_module_texte(texte, FormatSource::Yang),
        "module de test",
    );
    Arc::new(reussi(b.compiler(), "compilation du schéma de test"))
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(EX_ST)))
}

fn ctx_revision() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(EX_ST_REVISION)))
}

fn ch(texte: &str) -> CheminDonnees {
    reussi(CheminDonnees::analyser(texte), texte)
}

fn id(nom: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(nom), nom)
}

fn n(x: u64) -> NumeroCommit {
    NumeroCommit(x)
}

const CONF: &str = "/ex-st:conf";

fn iface(nom: &str) -> String {
    format!("/ex-st:conf/interface[name='{nom}']")
}

fn feuille(nom: &str, f: &str) -> String {
    format!("{}/{f}", iface(nom))
}

/// Définit une feuille (crée les parents).
fn def(a: &mut ArbreDonnees, chemin: &str, valeur: &str) {
    reussi(a.definir_texte(&ch(chemin), valeur), chemin);
}

/// Config de test : interfaces `(nom, description, mtu)` ; une chaîne vide veut dire « absente ».
/// Les feuilles sont posées dans l'ordre donné.
fn cfg(interfaces: &[(&str, &str, &str)]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (nom, description, mtu) in interfaces {
        reussi(a.creer(&ch(&iface(nom))), "créer l'interface");
        if !description.is_empty() {
            def(&mut a, &feuille(nom, "description"), description);
        }
        if !mtu.is_empty() {
            def(&mut a, &feuille(nom, "mtu"), mtu);
        }
    }
    a
}

fn emp(a: &ArbreDonnees, chemin: &str) -> Option<EmpreinteBranche> {
    empreinte_arbre(a, &ch(chemin))
}

fn racine(a: &ArbreDonnees) -> Option<EmpreinteBranche> {
    empreinte_arbre(a, &CheminDonnees::racine())
}

/// Empreinte qui doit exister.
fn existe(e: Option<EmpreinteBranche>, quoi: &str) -> EmpreinteBranche {
    match e {
        Some(v) => v,
        None => panic!("empreinte absente : {quoi}"),
    }
}

// --- le format `nos-branche-v1`, recalculé -----------------------------------------------------

fn suite(etiquette: u8, nom: &str, valeur: &str, enfants: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nos-branche-v1");
    h.update([etiquette]);
    h.update((nom.len() as u32).to_be_bytes());
    h.update(nom.as_bytes());
    h.update((valeur.len() as u32).to_be_bytes());
    h.update(valeur.as_bytes());
    h.update((enfants.len() as u32).to_be_bytes());
    for e in enfants {
        h.update(e);
    }
    h.finalize().into()
}

fn hex(octets: &[u8; 32]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

/// Dossier temporaire unique, supprimé à la fin du test (même en cas d'échec).
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau(nom: &str) -> Dossier {
        static COMPTEUR: AtomicU64 = AtomicU64::new(0);
        let numero = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let chemin = std::env::temp_dir().join(format!(
            "nos-store-wp212t-emp-{}-{numero}-{nom}",
            std::process::id()
        ));
        reussi(std::fs::create_dir_all(&chemin), "création du dossier");
        Dossier(chemin)
    }

    fn base(&self) -> PathBuf {
        self.0.join("base.redb")
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Écrit un commit de `r1` qui amène sa config à `cible` ; `courant` = (version, arbre) actuels.
fn ecrire_r1(magasin: &Magasin, courant: &mut (Option<u64>, ArbreDonnees), cible: &ArbreDonnees) {
    let mut changements = Vec::new();
    if courant.0.is_none() {
        changements.push(ChangementEquipement::Fiche {
            equipement: id("r1"),
            fiche: Some(b"fiche r1".to_vec()),
        });
    }
    changements.push(ChangementEquipement::Config {
        equipement: id("r1"),
        base: courant.0.map(NumeroCommit),
        difference: reussi(diff(&courant.1, cible), "différence"),
    });
    let numero = reussi(
        magasin.valider_commit(NouveauCommit {
            auteur: "alice".to_owned(),
            message: "test".to_owned(),
            horodatage: Horodatage(1_000 + courant.0.unwrap_or(0)),
            changements,
        }),
        "valider_commit",
    );
    *courant = (Some(numero.0), cible.clone());
}

fn vide() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx())
}

// ---------------------------------------------------------------------------------------------
// empreinte_arbre : ce qui compte et ce qui ne compte pas
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_meme_contenu_ordres_differents() {
    let mut a = ArbreDonnees::nouveau(ctx());
    reussi(a.creer(&ch(&iface("eth0"))), "eth0");
    def(&mut a, &feuille("eth0", "description"), "coeur");
    def(&mut a, &feuille("eth0", "mtu"), "1500");
    def(&mut a, &feuille("eth1", "mtu"), "9000");
    def(&mut a, &feuille("eth1", "description"), "bord");
    def(&mut a, "/ex-st:conf/tag[.='x']", "x");
    def(&mut a, "/ex-st:conf/tag[.='y']", "y");

    // Même contenu, inséré dans l'ordre inverse, feuilles comprises.
    let mut b = ArbreDonnees::nouveau(ctx());
    def(&mut b, "/ex-st:conf/tag[.='y']", "y");
    def(&mut b, "/ex-st:conf/tag[.='x']", "x");
    def(&mut b, &feuille("eth1", "description"), "bord");
    def(&mut b, &feuille("eth1", "mtu"), "9000");
    def(&mut b, &feuille("eth0", "mtu"), "1500");
    def(&mut b, &feuille("eth0", "description"), "coeur");

    assert!(racine(&a).is_some());
    assert_eq!(racine(&a), racine(&b));
    assert_eq!(emp(&a, CONF), emp(&b, CONF));
    assert!(emp(&a, CONF).is_some());
    assert_eq!(emp(&a, &iface("eth0")), emp(&b, &iface("eth0")));
    assert!(emp(&a, &iface("eth0")).is_some());
    assert_eq!(emp(&a, &iface("eth1")), emp(&b, &iface("eth1")));
    assert_eq!(
        emp(&a, "/ex-st:conf/tag[.='x']"),
        emp(&b, "/ex-st:conf/tag[.='x']")
    );
    assert!(emp(&a, "/ex-st:conf/tag[.='x']").is_some());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn empreinte_changement_local() {
    let avant = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let mut apres = avant.clone();
    def(&mut apres, &feuille("eth0", "description"), "a2");

    // La feuille, ses ancêtres et la racine changent.
    for chemin in [
        feuille("eth0", "description"),
        iface("eth0"),
        CONF.to_owned(),
    ] {
        let e1 = existe(emp(&avant, &chemin), &chemin);
        let e2 = existe(emp(&apres, &chemin), &chemin);
        assert_ne!(e1, e2, "{chemin} aurait dû changer");
    }
    assert_ne!(
        existe(racine(&avant), "racine"),
        existe(racine(&apres), "racine")
    );
    // Les branches sœurs ne changent pas.
    for chemin in [
        feuille("eth0", "mtu"),
        feuille("eth0", "name"),
        iface("eth1"),
        feuille("eth1", "description"),
    ] {
        let e1 = existe(emp(&avant, &chemin), &chemin);
        let e2 = existe(emp(&apres, &chemin), &chemin);
        assert_eq!(e1, e2, "{chemin} n'aurait pas dû changer");
    }
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_depend_du_nom_du_noeud() {
    // Même valeur « 5 » dans deux feuilles de noms différents : empreintes différentes.
    let mut a = cfg(&[("eth0", "", "")]);
    def(&mut a, &feuille("eth0", "description"), "5");
    let mut b = cfg(&[("eth0", "", "")]);
    def(&mut b, &feuille("eth0", "mtu"), "5");
    let da = existe(emp(&a, &feuille("eth0", "description")), "description");
    let mb = existe(emp(&b, &feuille("eth0", "mtu")), "mtu");
    assert_ne!(da, mb);
    assert_ne!(
        existe(emp(&a, &iface("eth0")), "entrée a"),
        existe(emp(&b, &iface("eth0")), "entrée b")
    );
    // Le chemin n'entre pas dans l'empreinte : deux feuilles de même nom, même valeur et même
    // schéma, à deux endroits, ont la même empreinte.
    let c = cfg(&[("eth0", "x", ""), ("eth1", "x", "")]);
    assert_eq!(
        emp(&c, &feuille("eth0", "description")),
        emp(&c, &feuille("eth1", "description"))
    );
    assert!(emp(&c, &feuille("eth0", "description")).is_some());
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_liste_ordered_by_user() {
    let mut a = ArbreDonnees::nouveau(ctx());
    reussi(a.creer(&ch("/ex-st:conf/regle[id='1']")), "règle 1");
    reussi(a.creer(&ch("/ex-st:conf/regle[id='2']")), "règle 2");
    let mut b = a.clone();
    // On échange les deux entrées : la 2 passe en tête.
    reussi(
        b.placer(&ch("/ex-st:conf/regle[id='2']"), Position::Premier),
        "placer",
    );
    assert_ne!(emp(&a, CONF), emp(&b, CONF));
    assert!(emp(&a, CONF).is_some() && emp(&b, CONF).is_some());
    assert_ne!(racine(&a), racine(&b));
    // Le contenu de chaque entrée n'a pas changé, seule leur position.
    assert_eq!(
        emp(&a, "/ex-st:conf/regle[id='1']"),
        emp(&b, "/ex-st:conf/regle[id='1']")
    );
    assert!(emp(&a, "/ex-st:conf/regle[id='1']").is_some());
    // Une troisième entrée créée dans l'ordre inverse donne aussi l'ordre inverse.
    let mut c = ArbreDonnees::nouveau(ctx());
    reussi(c.creer(&ch("/ex-st:conf/regle[id='2']")), "règle 2");
    reussi(c.creer(&ch("/ex-st:conf/regle[id='1']")), "règle 1");
    assert_eq!(emp(&b, CONF), emp(&c, CONF));
    assert_ne!(emp(&a, CONF), emp(&c, CONF));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_liste_ordered_by_system() {
    let a = cfg(&[("eth0", "a", ""), ("eth1", "b", ""), ("eth2", "c", "")]);
    let b = cfg(&[("eth2", "c", ""), ("eth0", "a", ""), ("eth1", "b", "")]);
    let c = cfg(&[("eth1", "b", ""), ("eth2", "c", ""), ("eth0", "a", "")]);
    assert!(emp(&a, CONF).is_some());
    assert_eq!(emp(&a, CONF), emp(&b, CONF));
    assert_eq!(emp(&a, CONF), emp(&c, CONF));
    assert_eq!(racine(&a), racine(&b));
    // Une entrée de moins ou une description de plus : l'empreinte change.
    let d = cfg(&[("eth0", "a", ""), ("eth1", "b", "")]);
    assert_ne!(emp(&a, CONF), emp(&d, CONF));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_chemin_absent() {
    let a = cfg(&[("eth0", "a", "")]);
    // Chemins valides mais absents : `None`, pas d'erreur.
    assert_eq!(emp(&a, &iface("eth9")), None);
    assert_eq!(emp(&a, &feuille("eth0", "mtu")), None);
    assert_eq!(emp(&a, "/ex-st:conf/tag[.='zzz']"), None);
    assert_eq!(emp(&a, "/ex-st:conf/regle[id='7']"), None);
    // L'arbre vide n'a pas de conteneur `conf`, mais il a une racine.
    assert_eq!(emp(&vide(), CONF), None);
    assert!(racine(&vide()).is_some());
    // Même réponse par le magasin : `Ok(None)` pour une branche absente (le schéma est connu).
    let magasin = reussi(Magasin::en_memoire(), "magasin");
    let mut courant = (None, vide());
    ecrire_r1(&magasin, &mut courant, &a);
    let schema = ctx();
    for chemin in [iface("eth9"), feuille("eth0", "mtu")] {
        let r = magasin.empreinte_branche(&id("r1"), n(1), &ch(&chemin), &schema);
        assert!(matches!(r, Ok(None)), "{chemin} : {r:?}");
    }
    let present = magasin.empreinte_branche(&id("r1"), n(1), &ch(&iface("eth0")), &schema);
    assert!(matches!(present, Ok(Some(_))));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_chemin_hors_schema() {
    let a = cfg(&[("eth0", "a", "")]);
    // Hors schéma (nom inconnu, clé manquante, liste sans prédicat) : `None` pour la fonction pure.
    assert_eq!(emp(&a, "/ex-st:inconnu"), None);
    assert_eq!(emp(&a, &feuille("eth0", "inconnue")), None);
    assert_eq!(emp(&a, "/ex-st:conf/interface"), None);
    assert_eq!(emp(&a, "/ex-st:conf/interface[autre='x']"), None);
    // Par le magasin, c'est `CheminInvalide` (le schéma est connu : on distingue).
    let magasin = reussi(Magasin::en_memoire(), "magasin");
    let mut courant = (None, vide());
    ecrire_r1(&magasin, &mut courant, &a);
    let schema = ctx();
    for chemin in [
        "/ex-st:inconnu",
        "/ex-st:conf/interface",
        "/ex-st:conf/interface[autre='x']",
    ] {
        let r = magasin.empreinte_branche(&id("r1"), n(1), &ch(chemin), &schema);
        assert!(
            matches!(r, Err(ErreurStockage::CheminInvalide { .. })),
            "{chemin} : {r:?}"
        );
    }
    // Le chemin vide est toujours valide.
    let racine_m = magasin.empreinte_branche(&id("r1"), n(1), &CheminDonnees::racine(), &schema);
    assert!(matches!(racine_m, Ok(Some(_))));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_chemin_non_normalise() {
    // Comme `ArbreDonnees::obtenir`, le chemin peut être non normalisé (pas sans module).
    let a = cfg(&[("eth0", "a", "1500")]);
    assert!(emp(&a, &feuille("eth0", "mtu")).is_some());
    assert_eq!(
        emp(&a, "/conf/interface[name='eth0']/mtu"),
        emp(&a, &feuille("eth0", "mtu"))
    );
    assert_eq!(emp(&a, "/conf"), emp(&a, CONF));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_format_texte() {
    let a = cfg(&[("eth0", "a", "1500")]);
    let e = existe(racine(&a), "racine");
    let texte = e.to_string();
    assert_eq!(texte.len(), 64);
    assert!(
        texte
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    // Aller-retour exact.
    let relue: EmpreinteBranche = reussi(texte.parse(), "relecture");
    assert_eq!(relue, e);
    // Les majuscules sont acceptées ; on relit les mêmes octets.
    let majuscules: EmpreinteBranche = reussi(texte.to_ascii_uppercase().parse(), "majuscules");
    assert_eq!(majuscules, e);
    // Octets connus.
    let b = EmpreinteBranche::depuis_octets([0xAB; 32]);
    assert_eq!(b.to_string(), "ab".repeat(32));
    assert_eq!(b.octets(), &[0xAB; 32]);
    // Refus : 63 chiffres, 65 chiffres, `g`, texte vide, espace final, préfixe, retour à la ligne.
    let refuses = [
        "a".repeat(63),
        "a".repeat(65),
        format!("{}g", "a".repeat(63)),
        String::new(),
        format!("{} ", "a".repeat(64)),
        format!(" {}", "a".repeat(64)),
        format!("0x{}", "a".repeat(62)),
        format!("{}\n", "a".repeat(64)),
    ];
    for t in &refuses {
        let r = t.parse::<EmpreinteBranche>();
        assert!(
            matches!(&r, Err(ErreurStockage::FormatEmpreinteInconnu { texte, .. }) if texte == t),
            "{t:?} : {r:?}"
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn empreinte_vecteur_de_reference() {
    // Arbre fixe : `conf` contient `interface[name='eth0']` avec `mtu` = 1500.
    let a = cfg(&[("eth0", "", "1500")]);
    // 1. L'octet-suite du contrat (§3.2), recalculée ici.
    let mtu = suite(0x03, "ex-st:mtu", "1500", &[]);
    let nom = suite(0x03, "ex-st:name", "eth0", &[]);
    let entree = suite(0x02, "ex-st:interface", "", &[nom, mtu]);
    let conf = suite(0x01, "ex-st:conf", "", &[entree]);
    let racine_calculee = suite(0x00, "", "", &[conf]);
    let tag = suite(0x04, "ex-st:tag", "bonjour", &[]);
    let flag = suite(0x03, "ex-st:flag", "", &[]);
    let arbre_vide = suite(0x00, "", "", &[]);
    // 2. Elle donne les empreintes de la proposition (ancre du format : une dérive de l'algorithme
    //    change toutes les empreintes d'un coup).
    assert_eq!(
        hex(&mtu),
        "001964c53b6513553333ba22204bc101ab5f0b8a082545ba1f081f5aa208a796"
    );
    assert_eq!(
        hex(&nom),
        "a2ef2fa3fa2c680f794b0900c3dfbd8325cc33e584b7b11b2bbba2f529d892a2"
    );
    assert_eq!(
        hex(&entree),
        "023ee270084b53439f5b301c58ca2cc96d2d8124e67b6841f1a4d4d27d619d90"
    );
    assert_eq!(
        hex(&conf),
        "56994d2bfde283190603c87603514f8c73676c2e8fe559f819bb0e1afad30fdb"
    );
    assert_eq!(
        hex(&tag),
        "8ce8beebaa8545e574ad38f02d6c2037770101cbe68ac58828c27aa01a130424"
    );
    assert_eq!(
        hex(&flag),
        "644b2454a32728d60fc15076260006df2c52e6c0674088da752582631b6749a1"
    );
    assert_eq!(
        hex(&racine_calculee),
        "22bf58a52cafde14c67f0d738e8b5ce23bcb014d427c9952ca42e890b928b44e"
    );
    assert_eq!(
        hex(&arbre_vide),
        "1fbdfb5cbede99bf072ecf30603967c295d7ece41f91726ac7406dd15efca09a"
    );
    // 3. Le code rend ces mêmes empreintes.
    let lu = |t: &ArbreDonnees, c: &str| existe(emp(t, c), c).to_string();
    assert_eq!(lu(&a, &feuille("eth0", "mtu")), hex(&mtu));
    assert_eq!(lu(&a, &feuille("eth0", "name")), hex(&nom));
    assert_eq!(lu(&a, &iface("eth0")), hex(&entree));
    assert_eq!(lu(&a, CONF), hex(&conf));
    assert_eq!(
        existe(racine(&a), "racine").to_string(),
        hex(&racine_calculee)
    );
    assert_eq!(
        existe(racine(&vide()), "racine vide").to_string(),
        hex(&arbre_vide)
    );
    // Entrée de liste de feuilles (étiquette 0x04).
    let mut avec_tag = vide();
    def(&mut avec_tag, "/ex-st:conf/tag[.='bonjour']", "bonjour");
    assert_eq!(lu(&avec_tag, "/ex-st:conf/tag[.='bonjour']"), hex(&tag));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_valeur_modifiee() {
    let a = cfg(&[("eth0", "", "1500")]);
    let mut b = a.clone();
    def(&mut b, &feuille("eth0", "mtu"), "1501");
    let mut c = b.clone();
    def(&mut c, &feuille("eth0", "mtu"), "1500");
    for chemin in [feuille("eth0", "mtu"), iface("eth0"), CONF.to_owned()] {
        let e_a = existe(emp(&a, &chemin), &chemin);
        let e_b = existe(emp(&b, &chemin), &chemin);
        let e_c = existe(emp(&c, &chemin), &chemin);
        assert_ne!(e_a, e_b, "{chemin} : 1500 puis 1501");
        assert_eq!(e_a, e_c, "{chemin} : retour à 1500");
    }
    assert_ne!(racine(&a), racine(&b));
    assert_eq!(racine(&a), racine(&c));
    assert!(racine(&a).is_some());
}

// exigence: BRIEF-TECH-8
#[test]
fn empreinte_stable_apres_reouverture() {
    let dossier = Dossier::nouveau("reouverture");
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let schema = ctx();
    let chemins = [
        CheminDonnees::racine(),
        ch(CONF),
        ch(&iface("eth0")),
        ch(&feuille("eth0", "mtu")),
    ];
    let magasin = reussi(
        Magasin::ouvrir(&dossier.base(), OptionsMagasin::default()),
        "ouverture",
    );
    let mut courant = (None, vide());
    ecrire_r1(&magasin, &mut courant, &a);
    let mut avant = Vec::new();
    for c in &chemins {
        let e = reussi(
            magasin.empreinte_branche(&id("r1"), n(1), c, &schema),
            "empreinte_branche",
        );
        // Le magasin rend la même chose que la fonction pure sur l'arbre écrit.
        assert_eq!(e, empreinte_arbre(&a, c), "{c}");
        assert!(e.is_some());
        avant.push(e);
    }
    drop(magasin);
    let magasin = reussi(
        Magasin::ouvrir(&dossier.base(), OptionsMagasin::default()),
        "réouverture",
    );
    for (c, e) in chemins.iter().zip(&avant) {
        let apres = reussi(
            magasin.empreinte_branche(&id("r1"), n(1), c, &schema),
            "empreinte_branche",
        );
        assert_eq!(&apres, e, "{c}");
    }
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn empreinte_version_passee_depuis_instantane() {
    let magasin = reussi(Magasin::en_memoire(), "magasin");
    let v1 = cfg(&[("eth0", "a", "1500")]);
    let mut v2 = v1.clone();
    def(&mut v2, &feuille("eth0", "mtu"), "1501");
    let mut v3 = v2.clone();
    def(&mut v3, &feuille("eth1", "mtu"), "9000");
    let mut courant = (None, vide());
    ecrire_r1(&magasin, &mut courant, &v1);
    // Instantané pris après le commit 1 : il ne verra jamais les suivants.
    let vue1 = reussi(magasin.lecture(), "instantané 1");
    ecrire_r1(&magasin, &mut courant, &v2);
    ecrire_r1(&magasin, &mut courant, &v3);
    let vue = reussi(magasin.lecture(), "instantané");
    let schema = ctx();
    let mtu = ch(&feuille("eth0", "mtu"));
    let lire = |v: &Instantane<'_>, num: u64, c: &CheminDonnees| {
        reussi(
            v.empreinte_branche(&id("r1"), n(num), c, &schema),
            "empreinte_branche",
        )
    };
    // L'empreinte à la version 1 est celle de la version 1, pas de l'actuelle.
    assert_eq!(lire(&vue, 1, &mtu), emp(&v1, &feuille("eth0", "mtu")));
    assert_eq!(lire(&vue, 2, &mtu), emp(&v2, &feuille("eth0", "mtu")));
    assert_eq!(lire(&vue, 3, &mtu), emp(&v3, &feuille("eth0", "mtu")));
    assert_ne!(lire(&vue, 1, &mtu), lire(&vue, 3, &mtu));
    assert!(lire(&vue, 1, &mtu).is_some());
    // Même sens que `lire_version` : l'état juste après le commit, même s'il ne touche pas la
    // branche (le commit 3 ne touche pas `eth0/mtu`).
    assert_eq!(lire(&vue, 3, &mtu), lire(&vue, 2, &mtu));
    // Une branche qui n'existait pas encore : `Ok(None)`.
    let eth1 = ch(&iface("eth1"));
    assert_eq!(lire(&vue, 1, &eth1), None);
    assert_eq!(lire(&vue, 2, &eth1), None);
    assert!(lire(&vue, 3, &eth1).is_some());
    // Racine : change à chaque commit qui touche la config.
    let r = CheminDonnees::racine();
    assert_ne!(lire(&vue, 1, &r), lire(&vue, 2, &r));
    assert_ne!(lire(&vue, 2, &r), lire(&vue, 3, &r));
    // Version inconnue : `CommitInconnu`, même pour un équipement inconnu.
    for (e, num) in [("r1", 0u64), ("r1", 4), ("r9", 0), ("r9", 4)] {
        let rr = vue.empreinte_branche(&id(e), n(num), &mtu, &schema);
        assert!(
            matches!(&rr, Err(ErreurStockage::CommitInconnu { numero }) if *numero == n(num)),
            "{e} {num} : {rr:?}"
        );
    }
    // Équipement inconnu : `Ok(None)` ; chemin hors schéma : `CheminInvalide` avant ce contrôle.
    let inconnu = vue.empreinte_branche(&id("r9"), n(1), &mtu, &schema);
    assert!(matches!(inconnu, Ok(None)));
    let hors = vue.empreinte_branche(&id("r9"), n(1), &ch("/ex-st:inconnu"), &schema);
    assert!(matches!(hors, Err(ErreurStockage::CheminInvalide { .. })));
    // L'instantané 1 est figé : il répond pour la version 1 comme `vue`, et ne connaît pas la 2.
    assert_eq!(lire(&vue1, 1, &mtu), lire(&vue, 1, &mtu));
    let futur = vue1.empreinte_branche(&id("r1"), n(2), &mtu, &schema);
    assert!(matches!(futur, Err(ErreurStockage::CommitInconnu { .. })));
    // Le magasin répond comme l'instantané.
    let m1 = reussi(
        magasin.empreinte_branche(&id("r1"), n(1), &mtu, &schema),
        "magasin",
    );
    assert_eq!(m1, emp(&v1, &feuille("eth0", "mtu")));
}

// exigence: BRIEF-SIG-3
#[test]
fn empreinte_ignore_la_marque_defaut() {
    let chemin = feuille("eth0", "ttl");
    // `ttl` vaut 64 : marqué « défaut » d'un côté, valeur explicite de l'autre.
    let mut marque = cfg(&[("eth0", "a", "")]);
    reussi(
        marque.definir_defaut(&ch(&chemin), Valeur::Uint8(64)),
        "marque défaut",
    );
    let mut ordinaire = cfg(&[("eth0", "a", "")]);
    def(&mut ordinaire, &chemin, "64");
    assert!(marque.obtenir(&ch(&chemin)).is_some_and(|v| v.est_defaut()));
    assert!(
        ordinaire
            .obtenir(&ch(&chemin))
            .is_some_and(|v| !v.est_defaut())
    );
    // Même empreinte pour le nœud, son entrée, `conf` et la racine.
    assert!(emp(&marque, &chemin).is_some());
    assert_eq!(emp(&marque, &chemin), emp(&ordinaire, &chemin));
    assert_eq!(
        emp(&marque, &iface("eth0")),
        emp(&ordinaire, &iface("eth0"))
    );
    assert_eq!(emp(&marque, CONF), emp(&ordinaire, CONF));
    assert_eq!(racine(&marque), racine(&ordinaire));
    // Mais la valeur compte : 65 donne une autre empreinte.
    let mut autre = cfg(&[("eth0", "a", "")]);
    def(&mut autre, &chemin, "65");
    assert_ne!(emp(&marque, &chemin), emp(&autre, &chemin));
}

// ---------------------------------------------------------------------------------------------
// branches_differentes
// ---------------------------------------------------------------------------------------------

fn est_trie_sans_doublon(v: &[CheminDonnees]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_differentes_exactes() {
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", ""), ("eth2", "c", "")]);
    // Trois différences : description de eth0 changée, mtu de eth1 créée, entrée eth2 supprimée.
    let b = cfg(&[("eth0", "a2", "1500"), ("eth1", "b", "9000")]);
    let attendu = reussi(diff(&a, &b), "différence").chemins_touches();
    let lu = reussi(
        branches_differentes(&a, &b, &CheminDonnees::racine()),
        "branches_differentes",
    );
    assert_eq!(lu, attendu);
    assert!(est_trie_sans_doublon(&lu));
    assert!(lu.len() >= 3);
    for chemin in [
        feuille("eth0", "description"),
        feuille("eth1", "mtu"),
        iface("eth2"),
    ] {
        assert!(lu.contains(&ch(&chemin)), "{chemin} manque dans {lu:?}");
    }
    // Rien d'autre : eth0/mtu n'a pas changé.
    assert!(!lu.contains(&ch(&feuille("eth0", "mtu"))));
    // Dans l'autre sens, mêmes chemins (la différence est symétrique en chemins).
    let inverse = reussi(
        branches_differentes(&b, &a, &CheminDonnees::racine()),
        "branches_differentes",
    );
    assert_eq!(
        inverse,
        reussi(diff(&b, &a), "différence").chemins_touches()
    );
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_differentes_identiques() {
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let b = cfg(&[("eth1", "b", ""), ("eth0", "a", "1500")]);
    let l = reussi(
        branches_differentes(&a, &b, &CheminDonnees::racine()),
        "branches_differentes",
    );
    assert!(l.is_empty());
    let l = reussi(
        branches_differentes(&a, &a.clone(), &ch(&iface("eth0"))),
        "branches_differentes",
    );
    assert!(l.is_empty());
    let l = reussi(
        branches_differentes(&vide(), &vide(), &CheminDonnees::racine()),
        "branches_differentes",
    );
    assert!(l.is_empty());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_differentes_sous_arbre() {
    let a = cfg(&[("eth0", "a", "1500"), ("eth1", "b", "")]);
    let b = cfg(&[("eth0", "a2", "1500"), ("eth1", "b", "9000")]);
    let tout = reussi(diff(&a, &b), "différence").chemins_touches();
    // Seulement les différences sous `sous`.
    for sous in [iface("eth0"), iface("eth1"), feuille("eth0", "description")] {
        let s = ch(&sous);
        let attendu: Vec<CheminDonnees> = tout
            .iter()
            .filter(|c| s.est_prefixe_de(c))
            .cloned()
            .collect();
        let lu = reussi(branches_differentes(&a, &b, &s), "branches_differentes");
        assert_eq!(lu, attendu, "sous = {sous}");
        assert!(!lu.is_empty());
        assert!(lu.iter().all(|c| s.est_prefixe_de(c)));
    }
    let eth0 = reussi(
        branches_differentes(&a, &b, &ch(&iface("eth0"))),
        "branches_differentes",
    );
    assert!(eth0.contains(&ch(&feuille("eth0", "description"))));
    assert!(!eth0.contains(&ch(&feuille("eth1", "mtu"))));
    // Une branche qui n'a pas changé : liste vide.
    let rien = reussi(
        branches_differentes(&a, &b, &ch(&feuille("eth0", "mtu"))),
        "branches_differentes",
    );
    assert!(rien.is_empty());
    let rien = reussi(
        branches_differentes(&a, &b, &ch(&iface("eth9"))),
        "branches_differentes",
    );
    assert!(rien.is_empty());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_differentes_ancetre() {
    // Contrat §3.3, règle 6 : un changement plus haut que `sous` est rendu sous la forme de `sous`
    // lui-même, et seulement si l'empreinte de `sous` diffère.
    let sous = ch(&feuille("eth0", "description"));
    // Suppression de l'entrée qui contient `sous` : `sous` a disparu.
    let a = cfg(&[("eth0", "a", ""), ("eth1", "b", "")]);
    let b = cfg(&[("eth1", "b", "")]);
    let l = reussi(branches_differentes(&a, &b, &sous), "branches_differentes");
    assert_eq!(l, vec![sous.clone()]);
    // Création de l'entrée qui contient `sous`.
    let l = reussi(branches_differentes(&b, &a, &sous), "branches_differentes");
    assert_eq!(l, vec![sous.clone()]);
    // Déplacement d'un ancêtre dans une liste `ordered-by user` : le contenu de `sous` ne change
    // pas, donc rien n'est rendu.
    let mut c = ArbreDonnees::nouveau(ctx());
    reussi(c.creer(&ch("/ex-st:conf/regle[id='1']")), "règle 1");
    reussi(c.creer(&ch("/ex-st:conf/regle[id='2']")), "règle 2");
    let mut d = c.clone();
    reussi(
        d.placer(
            &ch("/ex-st:conf/regle[id='2']"),
            Position::Avant(Predicat::Cles(vec![("id".to_owned(), "1".to_owned())])),
        ),
        "placer",
    );
    let cle = ch("/ex-st:conf/regle[id='1']/id");
    let l = reussi(branches_differentes(&c, &d, &cle), "branches_differentes");
    assert!(l.is_empty(), "{l:?}");
    // Mais la liste entière a bien changé.
    let l = reussi(
        branches_differentes(&c, &d, &ch(CONF)),
        "branches_differentes",
    );
    assert!(!l.is_empty());
}

// exigence: NSO-TXN-CONCURRENCE-04
#[test]
fn branches_differentes_schemas_differents() {
    let a = ArbreDonnees::nouveau(ctx());
    let b = ArbreDonnees::nouveau(ctx_revision());
    assert_ne!(ctx().empreinte(), ctx_revision().empreinte());
    // Pas de `panic` : `Donnees(SchemaDifferent)`.
    let r = branches_differentes(&a, &b, &CheminDonnees::racine());
    assert!(matches!(
        r,
        Err(ErreurStockage::Donnees(
            ErreurDonnees::SchemaDifferent { .. }
        ))
    ));
    // Avec du contenu des deux côtés, et un `sous` quelconque.
    let mut a2 = ArbreDonnees::nouveau(ctx());
    def(&mut a2, &feuille("eth0", "mtu"), "1500");
    let mut b2 = ArbreDonnees::nouveau(ctx_revision());
    def(&mut b2, &feuille("eth0", "mtu"), "1500");
    let r = branches_differentes(&a2, &b2, &ch(CONF));
    assert!(matches!(
        r,
        Err(ErreurStockage::Donnees(
            ErreurDonnees::SchemaDifferent { .. }
        ))
    ));
    // Le contrôle de schéma passe avant celui du chemin `sous`.
    let r = branches_differentes(&a2, &b2, &ch("/ex-st:inconnu"));
    assert!(matches!(
        r,
        Err(ErreurStockage::Donnees(
            ErreurDonnees::SchemaDifferent { .. }
        ))
    ));
    // Même schéma, `sous` hors schéma : `CheminInvalide`.
    let r = branches_differentes(&a2, &a2.clone(), &ch("/ex-st:inconnu"));
    assert!(matches!(r, Err(ErreurStockage::CheminInvalide { .. })));
}
