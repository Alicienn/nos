//! Tests d'acceptation verrouillés (WP110T) : construction et compilation du contexte YANG.
//!
//! Les modules de test sont inventés ; ils vivent dans `tests/fixtures/contexte/`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use nos_yang::contexte::{
    ConstructeurContexte, ContexteYang, FormatSource, Identite, InfoModule, VersionYang,
};
use nos_yang::erreurs::ErreurYang;
use nos_yang::schema::NoeudSchema;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contexte")
}

fn lire(nom: &str) -> String {
    match std::fs::read_to_string(fixtures().join(nom)) {
        Ok(t) => t,
        Err(e) => panic!("fixture illisible {nom} : {e}"),
    }
}

static COMPTEUR: AtomicUsize = AtomicUsize::new(0);

/// Répertoire temporaire unique, supprimé à la fin du test.
struct Temporaire {
    chemin: PathBuf,
}

impl Temporaire {
    fn nouveau() -> Temporaire {
        let n = COMPTEUR.fetch_add(1, Ordering::SeqCst);
        let chemin =
            std::env::temp_dir().join(format!("nos-yang-wp110t-{}-{n}", std::process::id()));
        if let Err(e) = std::fs::create_dir_all(&chemin) {
            panic!("création de {} impossible : {e}", chemin.display());
        }
        Temporaire { chemin }
    }

    fn copier(&self, nom: &str) {
        if let Err(e) = std::fs::copy(fixtures().join(nom), self.chemin.join(nom)) {
            panic!("copie de {nom} impossible : {e}");
        }
    }
}

impl Drop for Temporaire {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.chemin);
    }
}

fn base() -> ConstructeurContexte {
    ConstructeurContexte::nouveau().chemin_recherche(&fixtures())
}

fn compile(c: Result<ConstructeurContexte, ErreurYang>) -> Result<ContexteYang, ErreurYang> {
    c.and_then(|c| c.compiler())
}

fn erreur(r: Result<ContexteYang, ErreurYang>) -> ErreurYang {
    match r {
        Ok(_) => panic!("une erreur était attendue"),
        Err(e) => e,
    }
}

fn contexte(r: Result<ContexteYang, ErreurYang>) -> ContexteYang {
    match r {
        Ok(c) => c,
        Err(e) => panic!("compilation inattendue en erreur : {e}"),
    }
}

fn parcourir<'c>(n: NoeudSchema<'c>, sortie: &mut Vec<String>) {
    sortie.push(format!("{} {:?} {}", n.chemin_schema(), n.genre(), n.nom()));
    for e in n.enfants() {
        parcourir(e, sortie);
    }
}

/// Description textuelle de tous les nœuds (racines, rpc et notifications compris quand
/// ils sont atteints par chemin).
fn tous_les_noeuds(ctx: &ContexteYang) -> Vec<String> {
    let mut v = Vec::new();
    for r in ctx.racines() {
        parcourir(r, &mut v);
    }
    v
}

fn noms(modules: &[InfoModule]) -> Vec<String> {
    modules.iter().map(|m| m.nom.clone()).collect()
}

// exigence: BRIEF-TEST-3
#[test]
fn c01_compile_module_unique_depuis_texte() {
    let texte = lire("ex-types@2024-01-10.yang");
    let ctx = contexte(compile(
        ConstructeurContexte::nouveau().ajouter_module_texte(&texte, FormatSource::Yang),
    ));
    let m = ctx.module("ex-types").expect("module présent");
    assert_eq!(m.nom, "ex-types");
    assert_eq!(m.revision.as_deref(), Some("2024-01-10"));
    assert_eq!(m.espace_de_noms, "urn:exemple:types");
    assert_eq!(m.prefixe, "et");
    assert_eq!(m.version, VersionYang::V1_0);
    assert!(m.implemente);
    assert!(m.fonctionnalites_actives.is_empty());
    assert!(m.deviations.is_empty());
    assert!(m.sous_modules.is_empty());
    assert_eq!(ctx.module_par_espace_de_noms("urn:exemple:types"), Some(m));
    assert_eq!(noms(&ctx.modules()), ["ex-types"]);
    assert_eq!(ctx.module("absent"), None);
}

// exigence: RFC7950-5.1-MUST-5, RFC7950-5.6.5-MUST-3, RFC7950-5.6.5-MUST-4, RFC7950-5.2-SHOULD-1
#[test]
fn c02_compile_depuis_chemin_recherche() {
    let ctx = contexte(compile(base().charger_module("ex-reseau", None)));
    let modules = ctx.modules();
    assert_eq!(noms(&modules), ["ex-reseau", "ex-types"]);
    assert!(modules[0].implemente);
    assert_eq!(modules[0].version, VersionYang::V1_1);
    assert_eq!(modules[0].revision.as_deref(), Some("2024-02-01"));
    assert!(!modules[1].implemente);
    assert_eq!(modules[1].revision.as_deref(), Some("2024-01-10"));
    assert_eq!(modules[1].version, VersionYang::V1_0);
    assert!(modules[1].fonctionnalites_actives.is_empty());
    assert!(modules[1].deviations.is_empty());
}

// exigence: BRIEF-TEST-3
#[test]
fn c03_import_revision_exacte() {
    let tmp = Temporaire::nouveau();
    tmp.copier("ex-types@2023-06-01.yang");
    tmp.copier("ex-reseau@2024-02-01.yang");
    tmp.copier("ex-reseau-sous@2024-02-01.yang");
    let r = compile(
        ConstructeurContexte::nouveau()
            .chemin_recherche(&tmp.chemin)
            .charger_module("ex-reseau", None),
    );
    assert_eq!(
        erreur(r),
        ErreurYang::ModuleIntrouvable {
            nom: "ex-types".to_owned(),
            revision: Some("2024-01-10".to_owned()),
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c04_sans_revision_la_plus_recente() {
    let ctx = contexte(compile(base().charger_module("ex-types", None)));
    let m = ctx.module("ex-types").expect("module présent");
    assert_eq!(m.revision.as_deref(), Some("2024-01-10"));
    assert!(m.implemente);
    // La révision récente porte l'identité ethernet-rapide, l'ancienne non.
    assert_eq!(
        ctx.identite("ex-types", "ethernet-rapide"),
        Some(Identite::nouvelle("ex-types", "ethernet-rapide"))
    );
    // Avec une révision demandée, c'est exactement celle-là.
    let ancien = contexte(compile(
        base().charger_module("ex-types", Some("2023-06-01")),
    ));
    assert_eq!(
        ancien.module("ex-types").and_then(|m| m.revision),
        Some("2023-06-01".to_owned())
    );
    assert_eq!(ancien.identite("ex-types", "ethernet-rapide"), None);
}

// exigence: RFC7950-5.1-MUST-6, RFC7950-7.2.2-MUST-1
#[test]
fn c05_sous_module_inclus() {
    let ctx = contexte(compile(base().charger_module("ex-reseau", None)));
    let n = ctx
        .noeud("/ex-reseau:journal")
        .expect("nœud du sous-module");
    assert_eq!(n.nom(), "journal");
    assert_eq!(n.module(), "ex-reseau");
    let m = ctx.module("ex-reseau").expect("module présent");
    assert_eq!(
        m.sous_modules,
        [("ex-reseau-sous".to_owned(), Some("2024-02-01".to_owned()))]
    );
    // Le sous-module n'est pas un module de plus.
    assert_eq!(noms(&ctx.modules()), ["ex-reseau", "ex-types"]);
}

// exigence: BRIEF-TEST-3
#[test]
fn c06_fonctionnalite_absente_par_defaut() {
    let ctx = contexte(compile(base().charger_module("ex-option", None)));
    let chemin = "/ex-option:securite/cle";
    assert_eq!(
        ctx.noeud(chemin).unwrap_err(),
        ErreurYang::NoeudIntrouvable {
            chemin: chemin.to_owned()
        }
    );
    assert!(ctx.noeud("/ex-option:securite").is_ok());
    let m = ctx.module("ex-option").expect("module présent");
    assert!(m.fonctionnalites_actives.is_empty());
}

// exigence: RFC7950-7.20.2-MUST-1
#[test]
fn c07_fonctionnalite_activee() {
    let ctx =
        contexte(compile(base().charger_module("ex-option", None).map(|c| {
            c.activer_fonctionnalites("ex-option", &["chiffrement"])
        })));
    let n = ctx.noeud("/ex-option:securite/cle").expect("nœud présent");
    assert_eq!(n.nom(), "cle");
    let m = ctx.module("ex-option").expect("module présent");
    assert_eq!(m.fonctionnalites_actives, ["chiffrement"]);

    // `toutes_fonctionnalites` active la même.
    let ctx = contexte(compile(
        base()
            .charger_module("ex-option", None)
            .map(|c| c.toutes_fonctionnalites("ex-option")),
    ));
    assert!(ctx.noeud("/ex-option:securite/cle").is_ok());
    assert_eq!(
        ctx.module("ex-option").map(|m| m.fonctionnalites_actives),
        Some(vec!["chiffrement".to_owned()])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c08_fonctionnalite_inconnue() {
    let r = compile(
        base()
            .charger_module("ex-option", None)
            .map(|c| c.activer_fonctionnalites("ex-option", &["inexistante"])),
    );
    assert_eq!(
        erreur(r),
        ErreurYang::FonctionnaliteInconnue {
            module: "ex-option".to_owned(),
            nom: "inexistante".to_owned(),
        }
    );
}

// exigence: RFC7950-7.20.3-MUST-3, RFC7950-7.20.3.2-MUST-2
#[test]
fn c09_deviation_appliquee() {
    let ctx = contexte(compile(
        base()
            .charger_module("ex-reseau", None)
            .and_then(|c| c.charger_module("ex-deviation", None)),
    ));
    let poids = "/ex-reseau:reseau/interface/poids";
    assert_eq!(
        ctx.noeud(poids).unwrap_err(),
        ErreurYang::NoeudIntrouvable {
            chemin: poids.to_owned()
        }
    );
    let mtu = ctx.noeud("/ex-reseau:reseau/interface/mtu").expect("mtu");
    let plages = mtu.type_feuille().expect("type").plages();
    assert_eq!(plages, [nos_yang::schema::Plage::entiers(68, 1500)]);
    assert_eq!(mtu.defauts(), ["1400"]);
    let m = ctx.module("ex-reseau").expect("module présent");
    assert_eq!(m.deviations, ["ex-deviation"]);
    // Sans le module de déviation, rien ne change.
    let sans = contexte(compile(base().charger_module("ex-reseau", None)));
    assert!(sans.noeud(poids).is_ok());
    assert_eq!(
        sans.module("ex-reseau").map(|m| m.deviations),
        Some(Vec::<String>::new())
    );
}

// exigence: RFC7950-7.17-MUST-1, RFC7950-7.17-MUST-2
#[test]
fn c10_augment_autre_module() {
    let ctx = contexte(compile(base().charger_module("ex-augment", None)));
    let n = ctx
        .noeud("/ex-reseau:reseau/interface/ex-augment:cout")
        .expect("nœud augmenté");
    assert_eq!(n.nom(), "cout");
    assert_eq!(n.module(), "ex-augment");
    assert_eq!(n.espace_de_noms(), "urn:exemple:augment");
    assert_eq!(
        n.parent_donnees().map(|p| p.chemin_schema()),
        Some("/ex-reseau:reseau/interface".to_owned())
    );
    // Le module cible est devenu implémenté par l'augment.
    assert_eq!(ctx.module("ex-reseau").map(|m| m.implemente), Some(true));
}

// exigence: RFC7950-7.19-MUST-1, RFC7950-7.19-MUST-2
#[test]
fn c11_extension_sans_effet() {
    use nos_yang::schema::{GenreNoeud, GenreType};
    let ctx = contexte(compile(base().charger_module("ex-extension", None)));
    let n = ctx.noeud("/ex-extension:zone/marque").expect("feuille");
    assert_eq!(n.genre(), GenreNoeud::Feuille);
    assert!(n.est_config());
    assert_eq!(n.type_feuille().map(|t| t.genre()), Some(GenreType::Chaine));
    assert_eq!(n.defauts(), Vec::<String>::new());
}

// exigence: BRIEF-TEST-3
#[test]
fn c12_yin_et_yang_equivalents() {
    let yin = contexte(compile(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(&lire("ex-yin@2024-03-01.yin"), FormatSource::Yin),
    ));
    let yang = contexte(compile(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(&lire("ex-yin@2024-03-01.yang"), FormatSource::Yang),
    ));
    assert_eq!(yin.modules(), yang.modules());
    assert_eq!(yin.modules().len(), 1);
    assert_eq!(yin.modules()[0].revision.as_deref(), Some("2024-03-01"));
    assert_eq!(yin.modules()[0].espace_de_noms, "urn:exemple:yin");
    let a = tous_les_noeuds(&yin);
    let b = tous_les_noeuds(&yang);
    assert_eq!(a, b);
    assert_eq!(
        a,
        [
            "/ex-yin:boite Conteneur { presence: false } boite",
            "/ex-yin:boite/compte Feuille compte",
            "/ex-yin:boite/etiquettes ListeFeuilles etiquettes",
        ]
    );
    assert_eq!(yin.empreinte(), yang.empreinte());
    // Fichier `.yin` : le format vient de l'extension.
    let fichier = contexte(compile(
        ConstructeurContexte::nouveau().ajouter_fichier(&fixtures().join("ex-yin@2024-03-01.yin")),
    ));
    assert_eq!(fichier.empreinte(), yang.empreinte());
}

// exigence: BRIEF-TEST-3
#[test]
fn c13_erreur_syntaxe_localisee() {
    let texte = lire("ex-cassee@2024-01-01.yang");
    let ligne = texte
        .lines()
        .position(|l| l.trim_start().starts_with("enonce-inconnu"))
        .map(|i| i as u32 + 1)
        .expect("ligne fautive repérée");
    let r = compile(
        ConstructeurContexte::nouveau()
            .ajouter_fichier(&fixtures().join("ex-cassee@2024-01-01.yang")),
    );
    match erreur(r) {
        ErreurYang::Syntaxe {
            module,
            ligne: l,
            message,
        } => {
            assert_eq!(module, "ex-cassee");
            assert_eq!(l, Some(ligne));
            assert!(!message.is_empty());
        }
        autre => panic!("Syntaxe attendue, reçu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn c14_erreur_import_absent() {
    let r = compile(base().charger_module("ex-import-absent", None));
    assert_eq!(
        erreur(r),
        ErreurYang::ModuleIntrouvable {
            nom: "ex-inexistant".to_owned(),
            revision: None,
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c15_erreur_cible_augment() {
    let r = compile(
        ConstructeurContexte::nouveau()
            .ajouter_fichier(&fixtures().join("ex-chemin-invalide@2024-01-01.yang")),
    );
    match erreur(r) {
        ErreurYang::Compilation {
            module, message, ..
        } => {
            assert_eq!(module, "ex-chemin-invalide");
            assert!(!message.is_empty());
        }
        autre => panic!("Compilation attendue, reçu {autre:?}"),
    }
}

// exigence: RFC7950-5.6.5-MUST-1
#[test]
fn c16_deux_revisions_implementees() {
    let r = compile(
        base()
            .ajouter_fichier(&fixtures().join("ex-reseau@2023-01-01.yang"))
            .and_then(|c| c.ajouter_fichier(&fixtures().join("ex-reseau@2024-02-01.yang"))),
    );
    assert_eq!(
        erreur(r),
        ErreurYang::RevisionEnConflit {
            nom: "ex-reseau".to_owned(),
            revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
        }
    );
    // Même résultat dans l'autre ordre : les révisions sont triées.
    let r = compile(
        base()
            .ajouter_fichier(&fixtures().join("ex-reseau@2024-02-01.yang"))
            .and_then(|c| c.ajouter_fichier(&fixtures().join("ex-reseau@2023-01-01.yang"))),
    );
    assert_eq!(
        erreur(r),
        ErreurYang::RevisionEnConflit {
            nom: "ex-reseau".to_owned(),
            revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()],
        }
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn c17_module_absent_et_texte_vide() {
    let r = compile(base().charger_module("absent", None));
    assert_eq!(
        erreur(r),
        ErreurYang::ModuleIntrouvable {
            nom: "absent".to_owned(),
            revision: None,
        }
    );
    let r = compile(base().charger_module("ex-types", Some("1999-01-01")));
    assert_eq!(
        erreur(r),
        ErreurYang::ModuleIntrouvable {
            nom: "ex-types".to_owned(),
            revision: Some("1999-01-01".to_owned()),
        }
    );
    let r = compile(ConstructeurContexte::nouveau().ajouter_module_texte("", FormatSource::Yang));
    assert!(matches!(erreur(r), ErreurYang::Syntaxe { .. }));
    let r = compile(ConstructeurContexte::nouveau().ajouter_module_texte("", FormatSource::Yin));
    assert!(matches!(erreur(r), ErreurYang::Syntaxe { .. }));
    let r = compile(
        ConstructeurContexte::nouveau().ajouter_module_texte("module a\0b { }", FormatSource::Yang),
    );
    assert!(matches!(erreur(r), ErreurYang::Syntaxe { .. }));
}

// exigence: BRIEF-TEST-3
#[test]
fn c18_chemin_recherche_inexistant() {
    let tmp = Temporaire::nouveau();
    let absent = tmp.chemin.join("inexistant");
    let r = ConstructeurContexte::nouveau()
        .chemin_recherche(&absent)
        .compiler();
    match erreur(r) {
        ErreurYang::Io { chemin, message } => {
            assert_eq!(chemin, absent);
            assert!(!message.is_empty());
        }
        autre => panic!("Io attendue, reçu {autre:?}"),
    }
    let r = ConstructeurContexte::nouveau().ajouter_fichier(&absent.join("x.yang"));
    match r {
        Err(ErreurYang::Io { chemin, .. }) => assert_eq!(chemin, absent.join("x.yang")),
        autre => panic!("Io attendue, reçu {autre:?}"),
    }
}

fn exige<T: Send + Sync>() {}

// exigence: BRIEF-TEST-3
#[test]
fn c19_contexte_partage_entre_fils() {
    exige::<ContexteYang>();
    let ctx = Arc::new(contexte(compile(
        base()
            .charger_module("ex-reseau", None)
            .and_then(|c| c.charger_module("ex-augment", None)),
    )));
    let attendu = tous_les_noeuds(&ctx);
    assert!(attendu.len() > 20);
    let empreinte = ctx.empreinte();
    std::thread::scope(|s| {
        let mut fils = Vec::new();
        for _ in 0..8 {
            let ctx = Arc::clone(&ctx);
            fils.push(s.spawn(move || (tous_les_noeuds(&ctx), ctx.empreinte())));
        }
        for f in fils {
            let (chemins, e) = f.join().expect("fil terminé sans panique");
            assert_eq!(chemins, attendu);
            assert_eq!(e, empreinte);
        }
    });
}

// exigence: BRIEF-TEST-3
#[test]
fn c20_empreinte_stable_et_sensible() {
    let a = contexte(compile(
        base()
            .charger_module("ex-reseau", None)
            .and_then(|c| c.charger_module("ex-option", None)),
    ));
    let b = contexte(compile(
        base()
            .charger_module("ex-option", None)
            .and_then(|c| c.charger_module("ex-reseau", None)),
    ));
    assert_eq!(a.empreinte(), b.empreinte());
    assert_eq!(tous_les_noeuds(&a), tous_les_noeuds(&b));

    let avec_fonction = contexte(compile(
        base()
            .charger_module("ex-reseau", None)
            .and_then(|c| c.charger_module("ex-option", None))
            .map(|c| c.activer_fonctionnalites("ex-option", &["chiffrement"])),
    ));
    assert_ne!(a.empreinte(), avec_fonction.empreinte());

    let avec_deviation = contexte(compile(
        base()
            .charger_module("ex-reseau", None)
            .and_then(|c| c.charger_module("ex-option", None))
            .and_then(|c| c.charger_module("ex-deviation", None)),
    ));
    assert_ne!(a.empreinte(), avec_deviation.empreinte());
    assert_ne!(avec_fonction.empreinte(), avec_deviation.empreinte());

    let texte = format!("{}", a.empreinte());
    assert_eq!(texte.len(), 64);
    assert!(
        texte
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c))
    );
    assert_eq!(a.empreinte().octets().len(), 32);
}

// exigence: RFC7950-7.2.2-MUST-1
#[test]
fn c21_doublons_a_la_construction() {
    let texte = lire("ex-types@2024-01-10.yang");
    // Même texte deux fois : un seul module.
    let ctx = contexte(compile(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(&texte, FormatSource::Yang)
            .and_then(|c| c.ajouter_module_texte(&texte, FormatSource::Yang)),
    ));
    assert_eq!(noms(&ctx.modules()), ["ex-types"]);
    // Textes différents pour le même nom@révision : erreur de compilation qui cite nom@révision.
    let variante = format!("{texte}\n// variante\n");
    let r = compile(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(&texte, FormatSource::Yang)
            .and_then(|c| c.ajouter_module_texte(&variante, FormatSource::Yang)),
    );
    match erreur(r) {
        ErreurYang::Compilation {
            module,
            chemin,
            message,
        } => {
            assert_eq!(module, "ex-types");
            assert_eq!(chemin, None);
            assert!(message.contains("ex-types@2024-01-10"), "{message}");
        }
        autre => panic!("Compilation attendue, reçu {autre:?}"),
    }
    // Un module ajouté explicitement et aussi importé est implémenté.
    let ctx =
        contexte(compile(base().charger_module("ex-reseau", None).and_then(
            |c| c.ajouter_module_texte(&texte, FormatSource::Yang),
        )));
    assert_eq!(ctx.module("ex-types").map(|m| m.implemente), Some(true));
}

// exigence: RFC7950-7.2.2-MUST-1
#[test]
fn c22_sous_module_seul_ou_inclusion_fausse() {
    let r = compile(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(&lire("ex-reseau-sous@2024-02-01.yang"), FormatSource::Yang),
    );
    assert!(matches!(erreur(r), ErreurYang::Compilation { .. }));
    let r = compile(base().charger_module("ex-reseau-sous", None));
    assert!(matches!(erreur(r), ErreurYang::Compilation { .. }));
    // Un module qui inclut un sous-module d'un autre module.
    let r = compile(base().charger_module("ex-inclusion-fausse", None));
    match erreur(r) {
        ErreurYang::Compilation { message, .. } => assert!(!message.is_empty()),
        autre => panic!("Compilation attendue, reçu {autre:?}"),
    }
}

// exigence: BRIEF-TEST-3
#[test]
fn c23_yin_doctype_et_syntaxe_localisee() {
    let doctype = concat!(
        "<?xml version=\"1.0\"?>\n",
        "<!DOCTYPE module [<!ENTITY x \"y\">]>\n",
        "<module name=\"ex-doc\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n",
        "  <namespace uri=\"urn:exemple:doc\"/>\n",
        "  <prefix value=\"d\"/>\n",
        "</module>\n"
    );
    let r =
        compile(ConstructeurContexte::nouveau().ajouter_module_texte(doctype, FormatSource::Yin));
    assert!(matches!(erreur(r), ErreurYang::Syntaxe { .. }));
    let r = compile(
        ConstructeurContexte::nouveau()
            .ajouter_module_texte("<module name=\"x\"", FormatSource::Yin),
    );
    match erreur(r) {
        ErreurYang::Syntaxe { message, .. } => assert!(!message.is_empty()),
        autre => panic!("Syntaxe attendue, reçu {autre:?}"),
    }
    // Un `}` en trop est localisé (ici à la dernière ligne, la 5).
    let en_trop = "module m {\n  namespace \"urn:m\";\n  prefix m;\n}\n}\n";
    let r =
        compile(ConstructeurContexte::nouveau().ajouter_module_texte(en_trop, FormatSource::Yang));
    match erreur(r) {
        ErreurYang::Syntaxe { ligne, .. } => assert_eq!(ligne, Some(5)),
        autre => panic!("Syntaxe attendue, reçu {autre:?}"),
    }
    // Texte vide : pas de ligne.
    let r = compile(ConstructeurContexte::nouveau().ajouter_module_texte("", FormatSource::Yang));
    match erreur(r) {
        ErreurYang::Syntaxe { ligne, .. } => assert_eq!(ligne, None),
        autre => panic!("Syntaxe attendue, reçu {autre:?}"),
    }
    // Texte trop grand (plus de 16 Mio).
    let enorme = " ".repeat(16 * 1024 * 1024 + 1);
    let r =
        compile(ConstructeurContexte::nouveau().ajouter_module_texte(&enorme, FormatSource::Yang));
    assert!(matches!(erreur(r), ErreurYang::Syntaxe { .. }));
}

// exigence: BRIEF-TEST-3
#[test]
fn c24_module_d_un_noeud_issu_d_un_grouping() {
    let ctx = contexte(compile(base().charger_module("ex-usage", None)));
    let n = ctx
        .noeud("/ex-usage:usage/debit")
        .expect("nœud du grouping");
    // Le module d'un nœud venu d'un grouping est celui qui fait le `uses`.
    assert_eq!(n.module(), "ex-usage");
    assert_eq!(n.espace_de_noms(), "urn:exemple:usage");
    assert_eq!(ctx.module("ex-groupe").map(|m| m.implemente), Some(false));
}

// exigence: BRIEF-TEST-3
#[test]
fn c25_ordre_des_enfants_independant_du_chargement() {
    let a = contexte(compile(
        base()
            .charger_module("ex-reseau", None)
            .and_then(|c| c.charger_module("ex-augment", None)),
    ));
    let b = contexte(compile(
        base()
            .charger_module("ex-augment", None)
            .and_then(|c| c.charger_module("ex-reseau", None)),
    ));
    assert_eq!(tous_les_noeuds(&a), tous_les_noeuds(&b));
    let enfants = |ctx: &ContexteYang| -> Vec<String> {
        match ctx.noeud("/ex-reseau:reseau") {
            Ok(r) => r.enfants().iter().map(|e| e.nom().to_owned()).collect(),
            Err(e) => panic!("{e}"),
        }
    };
    let liste = enfants(&a);
    assert_eq!(liste, enfants(&b));
    // Texte principal d'abord, puis l'augment du sous-module (même module).
    assert_eq!(liste.last().map(String::as_str), Some("trace"));
    assert_eq!(liste.first().map(String::as_str), Some("interface"));
}
