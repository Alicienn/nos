//! Tests d'acceptation verrouillés (WP610T) : lecture de `package-meta-data.xml` (`lire_meta`,
//! `lire_repertoire_paquet`, `analyser_nom_archive`, `comparer_versions`, `Version`,
//! `valider_nom_paquet`, `MetaPaquet::supporte_ned_id`).
//!
//! Écrits contre l'API publique de `nos_compat::meta_paquet` et `nos_compat::erreurs` (contrat
//! WP601, `agentwork/propositions/contrats/WP601-contrat-j6-compat.md`, § 2). Tous les fichiers XML
//! sont écrits ici, par le projet, d'après le modèle décrit dans le guide (`NSO-PKG-META-01`) ; les
//! noms de paquets, de NED et d'adresses sont inventés (`BRIEF-JUR-1`) : aucun fichier de paquet
//! réel n'est copié ni lu. Les fixtures hostiles (entités, fichiers énormes, liens symboliques,
//! tube nommé) sont générées pendant le test dans un dossier temporaire ; rien de lourd n'est
//! versionné.
//!
//! Choix de lecture, pour les points où le contrat laisse une marge (le plus prudent est retenu) :
//!
//! - les erreurs ne sont comparées que par leurs champs structurés (variante, élément, ligne,
//!   colonne, fichier), jamais par leur texte (sauf pour vérifier qu'un contenu secret n'est pas
//!   recopié dans un message) ;
//! - `ElementHorsOrdre` : le contrat dit « l'élément trouvé trop tôt », la spec de WP610T donne
//!   `element: "name"` pour `package-version` écrit avant `name` ; les deux lectures sont admises
//!   (l'élément fautif est l'un des deux éléments permutés) ;
//! - les limites de taille et de profondeur sont contrôlées avec de larges marges de temps (5 s
//!   pour un budget visé d'une seconde) car la machine peut être chargée ;
//! - les cas où le contrat ne tranche pas (racine sans `xmlns`, élément enfant dans un autre
//!   espace de noms, barre oblique inverse dans une expression, BOM UTF-8) ne sont pas testés.

use std::cmp::Ordering;
use std::collections::HashSet;
use std::fmt::Debug;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering as Ord2};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use nos_compat::erreurs::ErreurCompat;
use nos_compat::meta_paquet::{
    Composant, CompressionArchive, ConfigPython, DefinitionApplication, DefinitionCallback,
    DefinitionNed, DefinitionUpgrade, ESPACE_DE_NOMS_META, GenreComposant, GenreNed, IdentiteNed,
    LangageApplication, MetaPaquet, ModeChargementTemplates, ModeleRappel, PROFONDEUR_MAX_META,
    PaquetRequis, TAILLE_MAX_META, Version, analyser_nom_archive, comparer_versions, lire_meta,
    lire_repertoire_paquet, valider_nom_paquet,
};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};

// ---------------------------------------------------------------------------------------------
// Outils de test
// ---------------------------------------------------------------------------------------------

/// Nom de fichier donné à `lire_meta` pour les erreurs.
const ORIGINE: &str = "mon-paquet/package-meta-data.xml";

/// Marge de temps large pour les contrôles « en moins d'une seconde ».
const MARGE: Duration = Duration::from_secs(5);

static COMPTEUR: AtomicUsize = AtomicUsize::new(0);

/// Dossier temporaire unique, supprimé à la fin du test.
struct Banc {
    racine: PathBuf,
}

impl Banc {
    fn nouveau(etiquette: &str) -> Banc {
        let n = COMPTEUR.fetch_add(1, Ord2::SeqCst);
        let racine =
            std::env::temp_dir().join(format!("nos-wp610t-{}-{n}-{etiquette}", std::process::id()));
        let _ = fs::remove_dir_all(&racine);
        ok(fs::create_dir_all(&racine));
        Banc { racine }
    }

    fn chemin(&self, relatif: &str) -> PathBuf {
        self.racine.join(relatif)
    }

    /// Écrit un fichier (les dossiers parents sont créés).
    fn ecrire(&self, relatif: &str, contenu: impl AsRef<[u8]>) -> PathBuf {
        let chemin = self.chemin(relatif);
        if let Some(parent) = chemin.parent() {
            ok(fs::create_dir_all(parent));
        }
        ok(fs::write(&chemin, contenu));
        chemin
    }

    /// Écrit `<dossier>/package-meta-data.xml` et rend le dossier.
    fn paquet(&self, dossier: &str, xml: &str) -> PathBuf {
        self.ecrire(&format!("{dossier}/package-meta-data.xml"), xml);
        self.chemin(dossier)
    }
}

impl Drop for Banc {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.racine);
    }
}

/// Déballe un résultat, avec un message qui montre l'erreur.
fn ok<T, E: Debug>(r: Result<T, E>) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("résultat inattendu : {e:?}"),
    }
}

/// Déballe une erreur ; échoue si le résultat est un succès.
fn erreur<T: Debug>(r: Result<T, ErreurCompat>) -> ErreurCompat {
    match r {
        Ok(v) => panic!("une erreur était attendue, reçu : {v:?}"),
        Err(e) => e,
    }
}

/// Document `ncs-package` dans l'espace de noms du modèle.
fn racine(corps: &str) -> String {
    format!(r#"<ncs-package xmlns="{ESPACE_DE_NOMS_META}">{corps}</ncs-package>"#)
}

/// Document minimal (nom `mon-paquet`, version `1.0`) suivi de `extra`.
fn base(extra: &str) -> String {
    racine(&format!(
        "<name>mon-paquet</name><package-version>1.0</package-version>{extra}"
    ))
}

/// Document minimal avec un composant dont le contenu (après `<name>`) est `contenu`.
fn avec_composant(contenu: &str) -> String {
    base(&format!(
        "<component><name>comp</name>{contenu}</component>"
    ))
}

fn lire(xml: &str) -> Result<MetaPaquet, ErreurCompat> {
    lire_meta(xml.as_bytes(), Path::new(ORIGINE))
}

/// Version écrite en texte, supposée bien formée.
fn v(texte: &str) -> Version {
    ok(Version::analyser(texte))
}

fn textes(versions: &[Version]) -> Vec<String> {
    versions.iter().map(|x| x.texte().to_owned()).collect()
}

/// Élément nommé par une `MetaInvalide` (`None` pour toute autre erreur).
fn element_de(e: &ErreurCompat) -> Option<&str> {
    match e {
        ErreurCompat::MetaInvalide { element, .. } => element.as_deref(),
        _ => None,
    }
}

fn est_meta_invalide(e: &ErreurCompat) -> bool {
    matches!(e, ErreurCompat::MetaInvalide { .. })
}

/// Ligne et colonne d'une `MetaInvalide`.
fn position_de(e: &ErreurCompat) -> (Option<u32>, Option<u32>) {
    match e {
        ErreurCompat::MetaInvalide { ligne, colonne, .. } => (*ligne, *colonne),
        _ => (None, None),
    }
}

/// Élément et « attendu après » d'une `ElementHorsOrdre`.
fn hors_ordre_de(e: &ErreurCompat) -> Option<(&str, &str)> {
    match e {
        ErreurCompat::ElementHorsOrdre {
            element,
            attendu_apres,
            ..
        } => Some((element.as_str(), attendu_apres.as_str())),
        _ => None,
    }
}

/// Lit un document qui contient `<supported-ned-id-match>expr</...>`.
fn lire_expression(expr: &str) -> Result<MetaPaquet, ErreurCompat> {
    lire(&base(&format!(
        "<supported-ned-id-match>{expr}</supported-ned-id-match>"
    )))
}

/// Exécute `f` dans un fil et rend son résultat, ou `None` si elle ne finit pas dans la marge
/// (protège contre une lecture qui se bloque sur un tube nommé).
fn avec_delai<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(10)).ok()
}

/// Un fichier complet : tous les champs du modèle, dans l'ordre. Paquet et NED inventés.
const COMPLET: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- paquet de test inventé par le projet -->
<ncs-package xmlns="http://tail-f.com/ns/ncs-packages"
             xmlns:rs="urn:exemple:ned:reseau">
  <name>mon-paquet</name>
  <package-version>2.3.1</package-version>
  <display-name>Mon paquet</display-name>
  <description>Paquet inventé pour les tests</description>
  <ncs-min-version>5.7</ncs-min-version>
  <ncs-min-version>6.1</ncs-min-version>
  <ncs-max-version>6.4</ncs-max-version>
  <single-sign-on-url>https://sso.exemple.test/entree</single-sign-on-url>
  <python-package>
    <vm-name>vm-partagee</vm-name>
    <callpoint-model>threading</callpoint-model>
  </python-package>
  <directory>./etat/paquets/mon-paquet</directory>
  <templates>gabarit-un</templates>
  <templates>gabarit-deux</templates>
  <template-loading-mode>relaxed</template-loading-mode>
  <supported-ned-id>
    rs:ned-reseau
  </supported-ned-id>
  <supported-ned-id-match>urn:exemple:ned:reseau:ned-.*</supported-ned-id-match>
  <required-package>
    <name>outils</name>
    <min-version>1.0</min-version>
    <max-version>2.0</max-version>
  </required-package>
  <required-package>
    <name>base</name>
    <min-version>3.1</min-version>
  </required-package>
  <component>
    <name>ned-reseau</name>
    <description>NED NETCONF</description>
    <ned>
      <netconf><ned-id>rs:ned-reseau</ned-id></netconf>
      <device><vendor>Acme</vendor></device>
    </ned>
  </component>
  <component>
    <name>rappels</name>
    <callback><java-class-name>com.exemple.Un</java-class-name></callback>
  </component>
  <component>
    <name>appli</name>
    <application>
      <python-class-name>mon_paquet.main.Main</python-class-name>
      <start-phase>phase1</start-phase>
    </application>
  </component>
</ncs-package>
"#;

// ---------------------------------------------------------------------------------------------
// Lecture : champs du modèle
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-01, BRIEF-JUR-1
#[test]
fn meta_minimal_nom_et_version() {
    let m = ok(lire(&base("")));
    assert_eq!(m.nom, "mon-paquet");
    assert_eq!(m.version.texte(), "1.0");
    assert_eq!(m.version, v("1.0"));
    assert!(m.python.is_none());
    assert!(m.composants.is_empty());
    assert!(m.templates.is_empty());
    assert!(m.ncs_min_version.is_empty() && m.ncs_max_version.is_empty());
    assert!(m.ned_id_pris_en_charge.is_empty() && m.ned_id_expressions.is_empty());
    assert!(m.paquets_requis.is_empty());
    assert_eq!(m.mode_templates, ModeChargementTemplates::Strict);
    // Tous les champs facultatifs sont absents : égal au constructeur minimal.
    assert_eq!(m, MetaPaquet::nouveau("mon-paquet", v("1.0")));
}

// exigence: NSO-PKG-META-01, NSO-PKG-META-04, NSO-PKG-META-05, NSO-PKG-META-06, NSO-PKG-META-07, NSO-PKG-META-08, NSO-PKG-VERSION-01, NSO-PKG-COMPOSANT-01, BRIEF-JUR-1
#[test]
fn meta_complet_tous_les_champs() {
    let m = ok(lire(COMPLET));
    assert_eq!(m.nom, "mon-paquet");
    assert_eq!(m.version.texte(), "2.3.1");
    assert_eq!(m.nom_affichage.as_deref(), Some("Mon paquet"));
    assert_eq!(
        m.description.as_deref(),
        Some("Paquet inventé pour les tests")
    );
    assert_eq!(
        m.adresse_authentification_unique.as_deref(),
        Some("https://sso.exemple.test/entree")
    );
    assert_eq!(textes(&m.ncs_min_version), vec!["5.7", "6.1"]);
    assert_eq!(textes(&m.ncs_max_version), vec!["6.4"]);
    assert_eq!(
        m.python,
        Some(ConfigPython {
            vm_name: "vm-partagee".to_owned(),
            modele_rappel: ModeleRappel::Threading,
        })
    );
    assert_eq!(m.repertoire.as_deref(), Some("./etat/paquets/mon-paquet"));
    assert_eq!(m.templates, vec!["gabarit-un", "gabarit-deux"]);
    assert_eq!(m.mode_templates, ModeChargementTemplates::Relache);
    // Le texte de l'élément est rogné et le préfixe `rs` est résolu par la racine.
    assert_eq!(
        m.ned_id_pris_en_charge,
        vec![IdentiteNed::nouveau("urn:exemple:ned:reseau", "ned-reseau")]
    );
    assert_eq!(
        m.ned_id_expressions,
        vec!["urn:exemple:ned:reseau:ned-.*".to_owned()]
    );
    assert_eq!(
        m.paquets_requis,
        vec![
            PaquetRequis {
                nom: "outils".to_owned(),
                version_min: Some(v("1.0")),
                version_max: Some(v("2.0")),
            },
            PaquetRequis {
                nom: "base".to_owned(),
                version_min: Some(v("3.1")),
                version_max: None,
            },
        ]
    );
    assert_eq!(m.composants.len(), 3);
    assert_eq!(
        m.composants[0],
        Composant {
            nom: "ned-reseau".to_owned(),
            description: Some("NED NETCONF".to_owned()),
            genre: GenreComposant::Ned(DefinitionNed {
                genre: GenreNed::Netconf,
                ned_id: Some(IdentiteNed::nouveau("urn:exemple:ned:reseau", "ned-reseau")),
                fournisseur: Some("Acme".to_owned()),
                classe_java: None,
            }),
        }
    );
    assert_eq!(
        m.composants[1],
        Composant {
            nom: "rappels".to_owned(),
            description: None,
            genre: GenreComposant::Callback(DefinitionCallback {
                classes_java: vec!["com.exemple.Un".to_owned()],
            }),
        }
    );
    assert_eq!(
        m.composants[2],
        Composant {
            nom: "appli".to_owned(),
            description: None,
            genre: GenreComposant::Application(DefinitionApplication {
                langage: LangageApplication::Python,
                classe: "mon_paquet.main.Main".to_owned(),
                phase_demarrage: Some("phase1".to_owned()),
            }),
        }
    );
}

// exigence: NSO-PKG-META-04
#[test]
fn meta_python_valeurs_par_defaut() {
    let attendu_defaut = Some(ConfigPython {
        vm_name: "mon-paquet".to_owned(),
        modele_rappel: ModeleRappel::Threading,
    });
    // Élément vide, deux écritures.
    let a = ok(lire(&base("<python-package/>")));
    assert_eq!(a.python, attendu_defaut);
    let b = ok(lire(&base("<python-package></python-package>")));
    assert_eq!(b.python, attendu_defaut);
    // `vm-name` seul : le modèle de rappel garde son défaut.
    let c = ok(lire(&base(
        "<python-package><vm-name>ma-vm</vm-name></python-package>",
    )));
    assert_eq!(
        c.python,
        Some(ConfigPython {
            vm_name: "ma-vm".to_owned(),
            modele_rappel: ModeleRappel::Threading,
        })
    );
    // `callpoint-model` seul : le nom de VM est celui du paquet.
    let d = ok(lire(&base(
        "<python-package><callpoint-model>multiprocessing</callpoint-model></python-package>",
    )));
    assert_eq!(
        d.python,
        Some(ConfigPython {
            vm_name: "mon-paquet".to_owned(),
            modele_rappel: ModeleRappel::Multiprocessing,
        })
    );
    // Sans le bloc : pas de Python.
    assert!(ok(lire(&base(""))).python.is_none());
}

// exigence: NSO-PKG-META-04
#[test]
fn meta_callpoint_multiprocessing_lu() {
    let m = ok(lire(&base(
        "<python-package><vm-name>vm-mp</vm-name><callpoint-model>multiprocessing</callpoint-model></python-package>",
    )));
    assert_eq!(
        m.python,
        Some(ConfigPython {
            vm_name: "vm-mp".to_owned(),
            modele_rappel: ModeleRappel::Multiprocessing,
        })
    );
    let t = ok(lire(&base(
        "<python-package><callpoint-model>threading</callpoint-model></python-package>",
    )));
    assert_eq!(
        t.python.map(|p| p.modele_rappel),
        Some(ModeleRappel::Threading)
    );
    let e = erreur(lire(&base(
        "<python-package><callpoint-model>processus</callpoint-model></python-package>",
    )));
    assert_eq!(element_de(&e), Some("callpoint-model"));
}

// exigence: NSO-PKG-META-04
#[test]
fn meta_vm_name_alphabet_et_longueur() {
    let avec = |nom: &str| {
        lire(&base(&format!(
            "<python-package><vm-name>{nom}</vm-name></python-package>"
        )))
    };
    // Bornes : 64 octets au plus, alphabet `A-Z a-z 0-9 _ - .`, jamais de `/` ni `..` en tête.
    let limite = "a".repeat(64);
    let m = ok(avec(&limite));
    assert_eq!(m.python.map(|p| p.vm_name), Some(limite));
    assert!(avec("Vm_1.2-x").is_ok());
    for mauvais in ["a/b", "../x", "a b", "", "é"] {
        let e = erreur(avec(mauvais));
        assert_eq!(element_de(&e), Some("vm-name"), "nom {mauvais:?}");
    }
    let trop_long = "a".repeat(65);
    let e = erreur(avec(&trop_long));
    assert_eq!(element_de(&e), Some("vm-name"));
}

// exigence: NSO-PKG-META-05
#[test]
fn meta_templates_et_mode_de_chargement() {
    // Sans `template-loading-mode` : strict.
    let a = ok(lire(&base(
        "<templates>gabarit-a</templates><templates>gabarit-b</templates>",
    )));
    assert_eq!(a.templates, vec!["gabarit-a", "gabarit-b"]);
    assert_eq!(a.mode_templates, ModeChargementTemplates::Strict);
    let b = ok(lire(&base(
        "<template-loading-mode>strict</template-loading-mode>",
    )));
    assert_eq!(b.mode_templates, ModeChargementTemplates::Strict);
    let c = ok(lire(&base(
        "<template-loading-mode>relaxed</template-loading-mode>",
    )));
    assert_eq!(c.mode_templates, ModeChargementTemplates::Relache);
    assert!(c.templates.is_empty());
    let e = erreur(lire(&base(
        "<template-loading-mode>tolerant</template-loading-mode>",
    )));
    assert_eq!(element_de(&e), Some("template-loading-mode"));
}

// ---------------------------------------------------------------------------------------------
// Lecture : composants
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-COMPOSANT-04
#[test]
fn meta_composant_application_python() {
    let m = ok(lire(&base(
        "<component><name>appli</name><description>Application</description><application><python-class-name>mon_paquet.main.Main</python-class-name><start-phase>phase2</start-phase></application></component>",
    )));
    assert_eq!(m.composants.len(), 1);
    let c = &m.composants[0];
    assert_eq!(c.nom, "appli");
    assert_eq!(c.description.as_deref(), Some("Application"));
    assert_eq!(
        c.genre,
        GenreComposant::Application(DefinitionApplication {
            langage: LangageApplication::Python,
            classe: "mon_paquet.main.Main".to_owned(),
            phase_demarrage: Some("phase2".to_owned()),
        })
    );
    assert_eq!(c.genre.etiquette(), "application-python");
    // Sans phase de démarrage : `None`.
    let s = ok(lire(&avec_composant(
        "<application><python-class-name>Simple</python-class-name></application>",
    )));
    assert_eq!(
        s.composants[0].genre,
        GenreComposant::Application(DefinitionApplication {
            langage: LangageApplication::Python,
            classe: "Simple".to_owned(),
            phase_demarrage: None,
        })
    );
}

// exigence: NSO-PKG-COMPOSANT-04
#[test]
fn meta_nom_de_classe_python_alphabet() {
    let avec = |classe: &str| {
        lire(&avec_composant(&format!(
            "<application><python-class-name>{classe}</python-class-name></application>"
        )))
    };
    assert!(avec("_priv.Classe_2").is_ok());
    for mauvais in ["a b", "1x", "a..b", "a.", ".a", "", "a-b", "a/b"] {
        let e = erreur(avec(mauvais));
        assert_eq!(
            element_de(&e),
            Some("python-class-name"),
            "classe {mauvais:?}"
        );
    }
    // Longueur : 256 octets au plus.
    assert!(avec(&"a".repeat(256)).is_ok());
    let e = erreur(avec(&"a".repeat(257)));
    assert_eq!(element_de(&e), Some("python-class-name"));
}

// exigence: NSO-PKG-COMPOSANT-05
#[test]
fn meta_composant_upgrade_python() {
    let m = ok(lire(&avec_composant(
        "<upgrade><python-class-name>mon_paquet.maj.Maj</python-class-name></upgrade>",
    )));
    assert_eq!(m.composants.len(), 1);
    assert_eq!(
        m.composants[0].genre,
        GenreComposant::Upgrade(DefinitionUpgrade {
            langage: LangageApplication::Python,
            classe: "mon_paquet.maj.Maj".to_owned(),
        })
    );
    assert_eq!(m.composants[0].genre.etiquette(), "upgrade-python");
    // Version Java : lue aussi (le chargeur la refusera ou l'ignorera).
    let j = ok(lire(&avec_composant(
        "<upgrade><java-class-name>com.exemple.Maj</java-class-name></upgrade>",
    )));
    assert_eq!(
        j.composants[0].genre,
        GenreComposant::Upgrade(DefinitionUpgrade {
            langage: LangageApplication::Java,
            classe: "com.exemple.Maj".to_owned(),
        })
    );
    assert_eq!(j.composants[0].genre.etiquette(), "upgrade-java");
}

// exigence: NSO-PKG-NEDID-04, NSO-PKG-COMPOSANT-02
#[test]
fn meta_composant_ned_netconf_ned_id_resolu() {
    let m = ok(lire(&avec_composant(
        r#"<ned><netconf><ned-id xmlns:x="urn:exemple:ned-id:routeur-1.1">
              x:routeur-1.1
            </ned-id></netconf><device><vendor>Acme</vendor></device></ned>"#,
    )));
    assert_eq!(m.composants.len(), 1);
    assert_eq!(
        m.composants[0].genre,
        GenreComposant::Ned(DefinitionNed {
            genre: GenreNed::Netconf,
            ned_id: Some(IdentiteNed::nouveau(
                "urn:exemple:ned-id:routeur-1.1",
                "routeur-1.1"
            )),
            fournisseur: Some("Acme".to_owned()),
            classe_java: None,
        })
    );
    assert_eq!(m.composants[0].genre.etiquette(), "ned-netconf");
    // Sans `device` ni `ned-id` (les deux sont facultatifs pour NETCONF).
    let s = ok(lire(&avec_composant("<ned><netconf/></ned>")));
    assert_eq!(
        s.composants[0].genre,
        GenreComposant::Ned(DefinitionNed {
            genre: GenreNed::Netconf,
            ned_id: None,
            fournisseur: None,
            classe_java: None,
        })
    );
}

// exigence: NSO-PKG-NEDID-04
#[test]
fn meta_ned_id_prefixe_declare_plus_haut() {
    let xml = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages" xmlns:a="urn:exemple:a" xmlns:b="urn:exemple:b">
<name>mon-paquet</name>
<package-version>1.0</package-version>
<supported-ned-id>a:ned-un</supported-ned-id>
<supported-ned-id>b:ned-deux</supported-ned-id>
<supported-ned-id xmlns:a="urn:exemple:autre">a:ned-trois</supported-ned-id>
<supported-ned-id>a:ned-quatre</supported-ned-id>
</ncs-package>"#;
    let m = ok(lire(xml));
    assert_eq!(
        m.ned_id_pris_en_charge,
        vec![
            IdentiteNed::nouveau("urn:exemple:a", "ned-un"),
            IdentiteNed::nouveau("urn:exemple:b", "ned-deux"),
            // Redéclaré sur l'élément : la portée la plus proche gagne.
            IdentiteNed::nouveau("urn:exemple:autre", "ned-trois"),
            // Le préfixe retrouve sa valeur de la racine après l'élément.
            IdentiteNed::nouveau("urn:exemple:a", "ned-quatre"),
        ]
    );
    // Préfixe jamais déclaré : erreur avec position (ligne 4 du fichier).
    let inconnu = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
<name>mon-paquet</name>
<package-version>1.0</package-version>
<supported-ned-id>z:ned-inconnu</supported-ned-id>
</ncs-package>"#;
    let e = erreur(lire(inconnu));
    assert!(est_meta_invalide(&e));
    let (ligne, colonne) = position_de(&e);
    assert_eq!(ligne, Some(4));
    assert!(colonne.is_some_and(|c| c >= 1));
    // Un préfixe déclaré seulement sur un frère n'est pas en portée.
    let frere = r#"<ncs-package xmlns="http://tail-f.com/ns/ncs-packages">
<name>mon-paquet</name>
<package-version>1.0</package-version>
<supported-ned-id xmlns:a="urn:exemple:a">a:ned-un</supported-ned-id>
<supported-ned-id>a:ned-deux</supported-ned-id>
</ncs-package>"#;
    let e2 = erreur(lire(frere));
    assert!(est_meta_invalide(&e2));
    assert_eq!(position_de(&e2).0, Some(5));
}

// exigence: NSO-PKG-COMPOSANT-02, NSO-PKG-COMPOSANT-03
#[test]
fn meta_composants_java_cli_generique_lus() {
    let xml = base(
        r#"<component><name>ned-cli</name><ned><cli><ned-id xmlns:c="urn:exemple:cli">c:ned-cli</ned-id><java-class-name>com.exemple.NedCli</java-class-name></cli><device><vendor>Acme</vendor></device></ned></component>
<component><name>ned-gen</name><ned><generic><ned-id xmlns:g="urn:exemple:gen">g:ned-gen</ned-id><java-class-name>com.exemple.NedGen</java-class-name><management-protocol>ssh</management-protocol></generic></ned></component>
<component><name>ned-snmp</name><ned><snmp><ned-id xmlns:s="urn:exemple:snmp">s:ned-snmp</ned-id></snmp></ned></component>
<component><name>rappels</name><callback><java-class-name>com.exemple.A</java-class-name><java-class-name>com.exemple.B</java-class-name></callback></component>
<component><name>appli-java</name><application><java-class-name>com.exemple.App</java-class-name></application></component>"#,
    );
    let m = ok(lire(&xml));
    let genres: Vec<&GenreComposant> = m.composants.iter().map(|c| &c.genre).collect();
    assert_eq!(genres.len(), 5);
    assert_eq!(
        genres[0],
        &GenreComposant::Ned(DefinitionNed {
            genre: GenreNed::Cli,
            ned_id: Some(IdentiteNed::nouveau("urn:exemple:cli", "ned-cli")),
            fournisseur: Some("Acme".to_owned()),
            classe_java: Some("com.exemple.NedCli".to_owned()),
        })
    );
    assert_eq!(
        genres[1],
        &GenreComposant::Ned(DefinitionNed {
            genre: GenreNed::Generique,
            ned_id: Some(IdentiteNed::nouveau("urn:exemple:gen", "ned-gen")),
            fournisseur: None,
            classe_java: Some("com.exemple.NedGen".to_owned()),
        })
    );
    assert_eq!(
        genres[2],
        &GenreComposant::Ned(DefinitionNed {
            genre: GenreNed::Snmp,
            ned_id: Some(IdentiteNed::nouveau("urn:exemple:snmp", "ned-snmp")),
            fournisseur: None,
            classe_java: None,
        })
    );
    assert_eq!(
        genres[3],
        &GenreComposant::Callback(DefinitionCallback {
            classes_java: vec!["com.exemple.A".to_owned(), "com.exemple.B".to_owned()],
        })
    );
    assert_eq!(
        genres[4],
        &GenreComposant::Application(DefinitionApplication {
            langage: LangageApplication::Java,
            classe: "com.exemple.App".to_owned(),
            phase_demarrage: None,
        })
    );
    let etiquettes: Vec<&str> = genres.iter().map(|g| g.etiquette()).collect();
    assert_eq!(
        etiquettes,
        vec![
            "ned-cli",
            "ned-generique",
            "ned-snmp",
            "callback-java",
            "application-java"
        ]
    );
}

// exigence: NSO-PKG-COMPOSANT-01
#[test]
fn meta_composants_noms_en_double() {
    let xml = base(
        "<component><name>doublon-x</name><callback><java-class-name>a.B</java-class-name></callback></component><component><name>doublon-x</name><application><python-class-name>m.C</python-class-name></application></component>",
    );
    let e = erreur(lire(&xml));
    match &e {
        ErreurCompat::MetaInvalide {
            element, raison, ..
        } => {
            // Le composant fautif est nommé, dans l'élément ou dans la raison.
            assert!(
                element.as_deref() == Some("doublon-x") || raison.contains("doublon-x"),
                "ni l'élément {element:?} ni la raison {raison:?} ne nomment le composant"
            );
        }
        autre => panic!("MetaInvalide attendue, reçu {autre:?}"),
    }
    // Deux composants de noms différents : accepté.
    let ok_xml = base(
        "<component><name>un</name><callback><java-class-name>a.B</java-class-name></callback></component><component><name>deux</name><callback><java-class-name>a.B</java-class-name></callback></component>",
    );
    assert_eq!(ok(lire(&ok_xml)).composants.len(), 2);
}

// exigence: NSO-PKG-COMPOSANT-01
#[test]
fn meta_composant_sans_type() {
    let e = erreur(lire(&base("<component><name>vide</name></component>")));
    assert!(est_meta_invalide(&e));
    assert!(position_de(&e).0.is_some());
    // Aucun composant du tout : permis (zéro composant).
    assert!(ok(lire(&base(""))).composants.is_empty());
}

// exigence: NSO-PKG-COMPOSANT-01
#[test]
fn meta_composant_deux_types() {
    let e = erreur(lire(&avec_composant(
        "<ned><netconf/></ned><callback><java-class-name>a.B</java-class-name></callback>",
    )));
    assert!(est_meta_invalide(&e));
    // Nom de composant hors alphabet ou trop long : refusé, l'élément est nommé.
    let mauvais = base(
        "<component><name>a b</name><callback><java-class-name>a.B</java-class-name></callback></component>",
    );
    let e2 = erreur(lire(&mauvais));
    assert!(est_meta_invalide(&e2));
    let long = base(&format!(
        "<component><name>{}</name><callback><java-class-name>a.B</java-class-name></callback></component>",
        "n".repeat(129)
    ));
    assert!(est_meta_invalide(&erreur(lire(&long))));
}

// ---------------------------------------------------------------------------------------------
// Lecture : expressions de `supported-ned-id-match`
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-06, NSO-TEMPLATE-NAMESPACE-04
#[test]
fn meta_ned_id_match_regex_valide() {
    // (expression, espace de noms, nom, correspondance attendue) ; la correspondance se fait sur
    // le texte `espace-de-noms:nom` EN ENTIER.
    let cas: [(&str, &str, &str, bool); 28] = [
        ("urn:x:a-.*", "urn:x", "a-bc", true),
        ("urn:x:a-.*", "urn:x", "b-bc", false),
        ("urn:x:a-.*", "urn:y", "a-bc", false),
        ("^urn:x:ned$", "urn:x", "ned", true),
        ("^urn:x:ned$", "urn:x", "ned2", false),
        ("urn:x:ned", "urn:x", "ned", true),
        ("urn:x:ned", "urn:x", "ned2", false),
        ("urn:x:ned", "urn:xx", "ned", false),
        ("ned", "urn:x", "ned", false),
        ("urn:x:(un|deux)", "urn:x", "un", true),
        ("urn:x:(un|deux)", "urn:x", "deux", true),
        ("urn:x:(un|deux)", "urn:x", "trois", false),
        ("urn:x:(un|deux)", "urn:x", "un-suite", false),
        ("urn:x:v[0-9]*", "urn:x", "v", true),
        ("urn:x:v[0-9]*", "urn:x", "v12", true),
        ("urn:x:v[0-9]*", "urn:x", "vx", false),
        ("urn:x:ab?", "urn:x", "a", true),
        ("urn:x:ab?", "urn:x", "ab", true),
        ("urn:x:ab?", "urn:x", "abb", false),
        ("urn:x:[a-c]+", "urn:x", "abc", true),
        ("urn:x:[a-c]+", "urn:x", "abd", false),
        ("urn:x:[a-c]+", "urn:x", "", false),
        ("urn:x:v1.0", "urn:x", "v1.0", true),
        ("urn:x:v1.0", "urn:x", "v1x0", true),
        ("urn:x:v1.0", "urn:x", "v10", false),
        ("urn:x:a+", "urn:x", "aaaa", true),
        ("urn:x:(a|b)+c", "urn:x", "abbac", true),
        ("urn:x:(a|b)+c", "urn:x", "abbad", false),
    ];
    for (expr, espace, nom, attendu) in cas {
        let m = ok(lire_expression(expr));
        // L'expression est conservée telle qu'écrite.
        assert_eq!(m.ned_id_expressions, vec![expr.to_owned()], "{expr}");
        let id = IdentiteNed::nouveau(espace, nom);
        assert_eq!(m.supporte_ned_id(&id), attendu, "{expr} contre {id}");
    }
}

// exigence: NSO-PKG-META-06, NSO-TEMPLATE-NAMESPACE-04
#[test]
fn meta_supporte_ned_id_liste_et_expression() {
    let m = ok(lire(&base(
        r#"<supported-ned-id xmlns:r="urn:exemple:ned">r:ned-liste</supported-ned-id><supported-ned-id-match>urn:autre:ned-[0-9]+</supported-ned-id-match>"#,
    )));
    // Listé explicitement.
    assert!(m.supporte_ned_id(&IdentiteNed::nouveau("urn:exemple:ned", "ned-liste")));
    // Même nom, autre espace de noms : non.
    assert!(!m.supporte_ned_id(&IdentiteNed::nouveau("urn:autre", "ned-liste")));
    // Par expression.
    assert!(m.supporte_ned_id(&IdentiteNed::nouveau("urn:autre", "ned-12")));
    assert!(!m.supporte_ned_id(&IdentiteNed::nouveau("urn:autre", "ned-x")));
    // Paquet sans rien : ne prend aucun NED en charge.
    let vide = ok(lire(&base("")));
    assert!(!vide.supporte_ned_id(&IdentiteNed::nouveau("urn:exemple:ned", "ned-liste")));
}

// exigence: NSO-PKG-META-06
#[test]
fn meta_ned_id_match_regex_invalide() {
    for mauvaise in ["(", ")", "a)", "(a", "[abc", "[]", "*a", "+", "?a", "a|(b"] {
        let e = erreur(lire_expression(mauvaise));
        assert_eq!(
            element_de(&e),
            Some("supported-ned-id-match"),
            "expression {mauvaise:?}"
        );
    }
    // Valeur vide de l'élément : refusée aussi, sans panique.
    let e = erreur(lire(&base(
        "<supported-ned-id-match></supported-ned-id-match>",
    )));
    assert!(est_meta_invalide(&e));
}

// exigence: NSO-PKG-META-06, BRIEF-TEST-7
#[test]
fn meta_ned_id_match_bornes_du_dialecte() {
    // Longueur : 256 octets acceptés, 257 refusés ; 10 000 aussi.
    assert!(lire_expression(&"a".repeat(256)).is_ok());
    for n in [257usize, 10_000] {
        let e = erreur(lire_expression(&"a".repeat(n)));
        assert_eq!(element_de(&e), Some("supported-ned-id-match"), "{n} octets");
    }
    // Profondeur de groupes : 16 niveaux acceptés, 17 refusés.
    let groupes = |n: usize| format!("{}a{}", "(".repeat(n), ")".repeat(n));
    assert!(lire_expression(&groupes(16)).is_ok());
    let e = erreur(lire_expression(&groupes(17)));
    assert_eq!(element_de(&e), Some("supported-ned-id-match"));
    // Nombre d'expressions par paquet : 64 acceptées, 65 refusées.
    let plusieurs = |n: usize| {
        let corps: String = (0..n)
            .map(|i| format!("<supported-ned-id-match>urn:x:ned-{i}</supported-ned-id-match>"))
            .collect();
        lire(&base(&corps))
    };
    assert_eq!(ok(plusieurs(64)).ned_id_expressions.len(), 64);
    let e = erreur(plusieurs(65));
    assert_eq!(element_de(&e), Some("supported-ned-id-match"));
    // `supported-ned-id` : 1 024 acceptés, 1 025 refusés.
    let listes = |n: usize| {
        let corps: String = (0..n)
            .map(|i| format!(r#"<supported-ned-id xmlns:p="urn:x">p:ned-{i}</supported-ned-id>"#))
            .collect();
        lire(&base(&corps))
    };
    assert_eq!(ok(listes(1024)).ned_id_pris_en_charge.len(), 1024);
    assert!(est_meta_invalide(&erreur(listes(1025))));
}

// exigence: NSO-PKG-META-06, BRIEF-TEST-7
#[test]
fn meta_ned_id_match_temps_lineaire() {
    // Motif classique à explosion de retours arrière ; la correspondance doit rester linéaire.
    let m = ok(lire_expression("urn:x:(a+)+b"));
    let nom = format!("{}c", "a".repeat(200));
    let depart = Instant::now();
    let supporte = m.supporte_ned_id(&IdentiteNed::nouveau("urn:x", &nom));
    assert!(!supporte);
    assert!(
        depart.elapsed() < MARGE,
        "correspondance trop lente : {:?}",
        depart.elapsed()
    );
    let m2 = ok(lire_expression("urn:x:(a*)*(a|aa)*b"));
    let depart = Instant::now();
    let supporte2 = m2.supporte_ned_id(&IdentiteNed::nouveau("urn:x", &nom));
    assert!(!supporte2);
    assert!(depart.elapsed() < MARGE);
}

// ---------------------------------------------------------------------------------------------
// Lecture : ordre, absences, éléments inconnus
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-01
#[test]
fn meta_ordre_des_elements_refuse() {
    // Provisoire : l'ordre de compatibility target est observé par S15 (WP619T).
    let e = erreur(lire(&racine(
        "<package-version>1.0</package-version><name>mon-paquet</name>",
    )));
    match &e {
        ErreurCompat::ElementHorsOrdre {
            fichier,
            element,
            attendu_apres,
        } => {
            assert_eq!(fichier, Path::new(ORIGINE));
            assert!(
                element == "name" || (element == "package-version" && attendu_apres == "name"),
                "élément {element:?}, attendu après {attendu_apres:?}"
            );
        }
        autre => panic!("ElementHorsOrdre attendue, reçu {autre:?}"),
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn meta_ordre_autres_cas() {
    // (éléments permutés, première écriture, seconde écriture)
    let cas: [(&str, &str, &str); 4] = [
        (
            "<description>d</description><display-name>n</display-name>",
            "description",
            "display-name",
        ),
        (
            "<directory>./d</directory><python-package/>",
            "directory",
            "python-package",
        ),
        (
            "<ncs-max-version>6.1</ncs-max-version><ncs-min-version>5.7</ncs-min-version>",
            "ncs-max-version",
            "ncs-min-version",
        ),
        (
            "<component><name>c</name><callback><java-class-name>a.B</java-class-name></callback></component><required-package><name>outils</name></required-package>",
            "component",
            "required-package",
        ),
    ];
    for (extra, premier, second) in cas {
        let e = erreur(lire(&base(extra)));
        let Some((element, _)) = hors_ordre_de(&e) else {
            panic!("ElementHorsOrdre attendue pour {extra}, reçu {e:?}");
        };
        assert!(
            element == premier || element == second,
            "élément {element:?} pour {extra}"
        );
    }
}

// exigence: NSO-PKG-META-01
#[test]
fn meta_nom_ou_version_absent() {
    let sans_nom = erreur(lire(&racine("<package-version>1.0</package-version>")));
    match &sans_nom {
        ErreurCompat::MetaInvalide {
            fichier,
            ligne,
            colonne,
            element,
            ..
        } => {
            assert_eq!(fichier, Path::new(ORIGINE));
            assert!(ligne.is_some() && colonne.is_some());
            assert_eq!(element.as_deref(), Some("name"));
        }
        autre => panic!("MetaInvalide attendue, reçu {autre:?}"),
    }
    let sans_version = erreur(lire(&racine("<name>mon-paquet</name>")));
    match &sans_version {
        ErreurCompat::MetaInvalide {
            fichier,
            ligne,
            colonne,
            element,
            ..
        } => {
            assert_eq!(fichier, Path::new(ORIGINE));
            assert!(ligne.is_some() && colonne.is_some());
            assert_eq!(element.as_deref(), Some("package-version"));
        }
        autre => panic!("MetaInvalide attendue, reçu {autre:?}"),
    }
    // Racine vide : le premier manque est `name`.
    let vide = erreur(lire(&racine("")));
    assert_eq!(element_de(&vide), Some("name"));
    // Version mal écrite : refusée aussi.
    let mauvaise = erreur(lire(&racine(
        "<name>mon-paquet</name><package-version>1..0</package-version>",
    )));
    assert!(est_meta_invalide(&mauvaise));
}

// exigence: NSO-PKG-META-01
#[test]
fn meta_element_inconnu_ou_mauvais_espace_de_noms() {
    // Élément inconnu au modèle.
    let e = erreur(lire(&base("<inconnu>x</inconnu>")));
    assert_eq!(element_de(&e), Some("inconnu"));
    // Racine dans un autre espace de noms.
    let autre_ns = r#"<ncs-package xmlns="urn:exemple:autre"><name>mon-paquet</name><package-version>1.0</package-version></ncs-package>"#;
    let e2 = erreur(lire(autre_ns));
    assert_eq!(element_de(&e2), Some("ncs-package"));
    // Racine autre que `ncs-package`.
    let autre_racine = format!(
        r#"<package xmlns="{ESPACE_DE_NOMS_META}"><name>mon-paquet</name><package-version>1.0</package-version></package>"#
    );
    let e3 = erreur(lire(&autre_racine));
    assert_eq!(element_de(&e3), Some("package"));
    // Un élément inconnu dans un composant est refusé aussi.
    let e4 = erreur(lire(&avec_composant(
        "<callback><java-class-name>a.B</java-class-name><surprise/></callback>",
    )));
    assert!(est_meta_invalide(&e4));
}

// ---------------------------------------------------------------------------------------------
// Noms de paquet, de répertoire, d'archive
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-STRUCTURE-05
#[test]
fn meta_nom_de_paquet_invalide() {
    let long = "a".repeat(300);
    let mauvais = [
        "a.b", "a b", "x-1y", "x_2", "", "a/b", "a\0b", "a:b", "x--1", &long,
    ];
    for nom in mauvais {
        let e = erreur(valider_nom_paquet(nom));
        assert!(
            matches!(e, ErreurCompat::NomPaquetInvalide { .. }),
            "nom {nom:?} : {e:?}"
        );
    }
    // Le nom fautif est rendu tel quel dans l'erreur.
    let e = erreur(valider_nom_paquet("a.b"));
    assert_eq!(
        e,
        ErreurCompat::NomPaquetInvalide {
            nom: "a.b".to_owned()
        }
    );
    // Acceptés.
    for bon in ["abc", "a-b_c", "a1", "Mon_Paquet-v", "p-a1"] {
        assert!(valider_nom_paquet(bon).is_ok(), "nom {bon:?}");
    }
    // Longueur maximale : 128 acceptés, 129 refusés.
    assert!(valider_nom_paquet(&"a".repeat(128)).is_ok());
    assert!(valider_nom_paquet(&"a".repeat(129)).is_err());
    // Même règle à la lecture du fichier.
    let e = erreur(lire(&racine(
        "<name>a.b</name><package-version>1.0</package-version>",
    )));
    assert!(matches!(e, ErreurCompat::NomPaquetInvalide { .. }));
    let e = erreur(lire(&racine(&format!(
        "<name>{long}</name><package-version>1.0</package-version>"
    ))));
    assert!(matches!(e, ErreurCompat::NomPaquetInvalide { .. }));
}

// exigence: NSO-PKG-STRUCTURE-02
#[test]
fn meta_nom_de_repertoire_different() {
    let banc = Banc::nouveau("repertoire-different");
    let dossier = banc.paquet(
        "mon-paquet",
        &racine("<name>autre-nom</name><package-version>1.0</package-version>"),
    );
    let e = erreur(lire_repertoire_paquet(&dossier));
    assert_eq!(
        e,
        ErreurCompat::NomRepertoireDifferent {
            repertoire: "mon-paquet".to_owned(),
            nom: "autre-nom".to_owned(),
        }
    );
    // Témoin : même fichier dans le dossier qui porte le nom du paquet.
    let bon = banc.paquet(
        "autre-nom",
        &racine("<name>autre-nom</name><package-version>1.0</package-version>"),
    );
    let m = ok(lire_repertoire_paquet(&bon));
    assert_eq!(m.nom, "autre-nom");
    assert_eq!(m.version, v("1.0"));
}

// exigence: NSO-PKG-STRUCTURE-02
#[test]
fn meta_repertoire_sans_fichier() {
    let banc = Banc::nouveau("sans-fichier");
    // Dossier sans `package-meta-data.xml`.
    let vide = banc.chemin("vide");
    ok(fs::create_dir_all(&vide));
    let e = erreur(lire_repertoire_paquet(&vide));
    assert!(
        matches!(&e, ErreurCompat::Io { chemin, .. } if chemin.starts_with(&vide)),
        "reçu {e:?}"
    );
    // Chemin qui n'est pas un dossier.
    let fichier = banc.ecrire("fichier-simple", "texte");
    let e = erreur(lire_repertoire_paquet(&fichier));
    assert_eq!(e, ErreurCompat::PaquetIntrouvable { dossier: fichier });
    // Chemin qui n'existe pas.
    let absent = banc.chemin("absent");
    let e = erreur(lire_repertoire_paquet(&absent));
    assert!(
        matches!(
            &e,
            ErreurCompat::PaquetIntrouvable { .. } | ErreurCompat::Io { .. }
        ),
        "reçu {e:?}"
    );
    // Fichier illisible (droits retirés) : erreur d'entrée-sortie qui nomme le dossier.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dossier = banc.paquet("mon-paquet", &base(""));
        let meta = dossier.join("package-meta-data.xml");
        ok(fs::set_permissions(
            &meta,
            fs::Permissions::from_mode(0o000),
        ));
        // Un utilisateur privilégié lit quand même : le contrôle ne vaut alors pas.
        if fs::read(&meta).is_err() {
            let e = erreur(lire_repertoire_paquet(&dossier));
            assert!(
                matches!(&e, ErreurCompat::Io { chemin, .. } if chemin.starts_with(&dossier)),
                "reçu {e:?}"
            );
        }
        ok(fs::set_permissions(
            &meta,
            fs::Permissions::from_mode(0o644),
        ));
    }
}

// exigence: NSO-PKG-STRUCTURE-02, BRIEF-TEST-7
#[cfg(unix)]
#[test]
fn meta_fichier_non_ordinaire_lien_et_tube() {
    let banc = Banc::nouveau("non-ordinaire");
    // Lien symbolique vers un fichier valide hors du dossier du paquet.
    let valide = banc.ecrire("ailleurs/meta.xml", base(""));
    let dossier = banc.chemin("mon-paquet");
    ok(fs::create_dir_all(&dossier));
    ok(std::os::unix::fs::symlink(
        &valide,
        dossier.join("package-meta-data.xml"),
    ));
    let e = erreur(lire_repertoire_paquet(&dossier));
    assert!(
        matches!(&e, ErreurCompat::FichierNonOrdinaire { fichier } if fichier.ends_with("package-meta-data.xml")),
        "lien : reçu {e:?}"
    );
    // Lien vers un fichier du système.
    let dossier2 = banc.chemin("mon-paquet-2");
    ok(fs::create_dir_all(&dossier2));
    ok(std::os::unix::fs::symlink(
        "/etc/hostname",
        dossier2.join("package-meta-data.xml"),
    ));
    let e = erreur(lire_repertoire_paquet(&dossier2));
    assert!(matches!(e, ErreurCompat::FichierNonOrdinaire { .. }));
    // Un dossier qui porte le nom du fichier de métadonnées.
    let dossier3 = banc.chemin("mon-paquet-3");
    ok(fs::create_dir_all(dossier3.join("package-meta-data.xml")));
    let e = erreur(lire_repertoire_paquet(&dossier3));
    assert!(matches!(e, ErreurCompat::FichierNonOrdinaire { .. }));
    // Tube nommé : refusé sans se bloquer sur l'ouverture.
    let dossier4 = banc.chemin("mon-paquet-4");
    ok(fs::create_dir_all(&dossier4));
    let tube = dossier4.join("package-meta-data.xml");
    let statut = ok(std::process::Command::new("mkfifo").arg(&tube).status());
    assert!(statut.success());
    let d4 = dossier4.clone();
    let resultat = avec_delai(move || lire_repertoire_paquet(&d4));
    let Some(resultat) = resultat else {
        panic!("la lecture d'un tube nommé s'est bloquée");
    };
    let e = erreur(resultat);
    assert!(matches!(e, ErreurCompat::FichierNonOrdinaire { .. }));
}

// exigence: NSO-PKG-STRUCTURE-02, BRIEF-TEST-7
#[test]
fn meta_repertoire_taille_limitee() {
    let banc = Banc::nouveau("taille-repertoire");
    let mut octets = base("").into_bytes();
    octets.resize(TAILLE_MAX_META + 1, b' ');
    let gros = banc.paquet("mon-paquet", "");
    ok(fs::write(gros.join("package-meta-data.xml"), &octets));
    let depart = Instant::now();
    let e = erreur(lire_repertoire_paquet(&gros));
    assert!(matches!(e, ErreurCompat::LimiteDepassee { .. }), "{e:?}");
    assert!(depart.elapsed() < MARGE);
    // Exactement à la borne : lu normalement.
    octets.truncate(TAILLE_MAX_META);
    let juste = banc.paquet("juste-limite", "");
    ok(fs::write(juste.join("package-meta-data.xml"), &octets));
    // Le nom du dossier diffère du nom du paquet : l'erreur est celle du répertoire, pas la limite.
    let e = erreur(lire_repertoire_paquet(&juste));
    assert!(matches!(e, ErreurCompat::NomRepertoireDifferent { .. }));
}

// ---------------------------------------------------------------------------------------------
// Versions et noms d'archive
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-VERSION-01, NSO-PKG-STRUCTURE-05
#[test]
fn meta_versions_comparaison_numerique() {
    for bonne in ["1.0", "6.1.21", "5.3.2.1", "7", "0.0.1"] {
        assert!(Version::analyser(bonne).is_ok(), "version {bonne:?}");
    }
    for mauvaise in [
        "1..0", "a.b", "1.0-x", "", ".1", "1.", "1.0 ", " 1.0", "-1", "1,0", "1.0\n",
    ] {
        let e = erreur(Version::analyser(mauvaise));
        assert_eq!(
            e,
            ErreurCompat::VersionInvalide {
                version: mauvaise.to_owned()
            },
            "version {mauvaise:?}"
        );
        let c = erreur(comparer_versions(mauvaise, "1.0"));
        assert!(matches!(c, ErreurCompat::VersionInvalide { .. }));
        let c2 = erreur(comparer_versions("1.0", mauvaise));
        assert!(matches!(c2, ErreurCompat::VersionInvalide { .. }));
    }
    // Comparaison numérique champ par champ, jamais comme du texte.
    assert_eq!(comparer_versions("6.10", "6.9"), Ok(Ordering::Greater));
    assert_eq!(comparer_versions("6.9", "6.10"), Ok(Ordering::Less));
    assert_eq!(comparer_versions("1.0", "1.0.0"), Ok(Ordering::Equal));
    assert_eq!(comparer_versions("1.0.0", "1.0"), Ok(Ordering::Equal));
    assert_eq!(comparer_versions("5.3.2.1", "5.3.2"), Ok(Ordering::Greater));
    assert_eq!(comparer_versions("5.3.2", "5.3.2.1"), Ok(Ordering::Less));
    assert_eq!(comparer_versions("2", "10"), Ok(Ordering::Less));
    assert_eq!(comparer_versions("6.1.21", "6.1.21"), Ok(Ordering::Equal));
    assert_eq!(comparer_versions("6.01", "6.1"), Ok(Ordering::Equal));
    // `Ord` de `Version` suit la même règle.
    assert!(v("6.10") > v("6.9"));
    assert!(v("5.3.2.1") > v("5.3.2"));
}

// exigence: NSO-PKG-VERSION-01, NSO-PKG-STRUCTURE-05
#[test]
fn meta_version_bornes_et_ecriture() {
    // Écriture d'origine gardée, égalité et hachage numériques.
    let a = v("1.0.0");
    assert_eq!(a.texte(), "1.0.0");
    assert_eq!(a.to_string(), "1.0.0");
    assert_eq!(a.nombres(), &[1u64][..]);
    assert_eq!(v("6.1.21").nombres(), &[6u64, 1, 21][..]);
    let mut ensemble = HashSet::new();
    ensemble.insert(v("1.0"));
    assert!(ensemble.contains(&v("1.0.0")));
    assert!(!ensemble.contains(&v("1.0.1")));
    // 32 champs au plus ; nombre trop grand pour un `u64` refusé.
    let champs = |n: usize| vec!["1"; n].join(".");
    assert!(Version::analyser(&champs(32)).is_ok());
    assert!(matches!(
        Version::analyser(&champs(33)),
        Err(ErreurCompat::VersionInvalide { .. })
    ));
    assert!(Version::analyser("18446744073709551615").is_ok());
    assert!(matches!(
        Version::analyser("18446744073709551616"),
        Err(ErreurCompat::VersionInvalide { .. })
    ));
    assert!(matches!(
        Version::analyser("99999999999999999999999999999999"),
        Err(ErreurCompat::VersionInvalide { .. })
    ));
}

// exigence: NSO-PKG-STRUCTURE-04, NSO-PKG-VERSION-04
#[test]
fn meta_nom_d_archive_deux_modeles() {
    assert_eq!(n.version_ncs, Some(v("6.1")));
    assert_eq!(n.nom, "mon-paquet");
    assert_eq!(n.version, v("1.2"));
    assert_eq!(n.version.texte(), "1.2");
    assert_eq!(n.compression, CompressionArchive::Gzip);

    let n = ok(analyser_nom_archive("mon-paquet-1.2.tgz"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.nom, "mon-paquet");
    assert_eq!(n.version, v("1.2"));
    assert_eq!(n.compression, CompressionArchive::Gzip);

    let n = ok(analyser_nom_archive("mon-paquet-1.2.tar"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.nom, "mon-paquet");
    assert_eq!(n.version, v("1.2"));
    assert_eq!(n.compression, CompressionArchive::Aucune);

    // Le nom peut contenir des tirets suivis de lettres, et des chiffres ailleurs qu'après un tiret.
    let n = ok(analyser_nom_archive(
        "ncs-5.3-mon-super-paquet-2.0.1.tar.gz",
    ));
    assert_eq!(n.version_ncs, Some(v("5.3")));
    assert_eq!(n.nom, "mon-super-paquet");
    assert_eq!(n.version, v("2.0.1"));
    let n = ok(analyser_nom_archive("mon_paquet2-10.4.tar.gz"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.nom, "mon_paquet2");
    assert_eq!(n.version, v("10.4"));
    // `ncs-` suivi de lettres fait partie du nom, ce n'est pas un préfixe de version.
    let n = ok(analyser_nom_archive("ncs-correctifs-1.0.tar"));
    assert_eq!(n.version_ncs, None);
    assert_eq!(n.nom, "ncs-correctifs");
}

// exigence: NSO-PKG-STRUCTURE-04, NSO-PKG-STRUCTURE-05
#[test]
fn meta_nom_d_archive_invalide() {
    // Extension inconnue, nom sans version, extension absente, version mal écrite : archive invalide.
    for nom in [
        "paquet.zip",
        "paquet.tar",
        "paquet-1.0",
        "mon-paquet.tar.gz",
        "mon-paquet-1..0.tar",
        "mon-paquet-a.b.tgz",
        "",
    ] {
        let e = erreur(analyser_nom_archive(nom));
        assert!(
            matches!(&e, ErreurCompat::ArchiveInvalide { fichier, .. } if fichier == Path::new(nom)),
            "nom {nom:?} : {e:?}"
        );
    }
    // Alphabet du nom violé.
    let e = erreur(analyser_nom_archive("a.b-1.0.tar"));
    assert!(matches!(e, ErreurCompat::NomPaquetInvalide { .. }));
    let e = erreur(analyser_nom_archive("x_2-1.0.tar"));
    assert!(matches!(e, ErreurCompat::NomPaquetInvalide { .. }));
    // Nom vide ou tiret doublé : refusé (variante au choix du contrat), jamais de panique.
    for nom in ["-1.0.tar", "a--1.0.tar", ".tar", ".tar.gz", "-.tar"] {
        let e = erreur(analyser_nom_archive(nom));
        assert!(
            matches!(
                e,
                ErreurCompat::NomPaquetInvalide { .. } | ErreurCompat::ArchiveInvalide { .. }
            ),
            "nom {nom:?}"
        );
    }
    // Entrées énormes ou étranges : une erreur, sans panique.
    let enorme = format!("{}-1.0.tar", "a".repeat(100_000));
    assert!(analyser_nom_archive(&enorme).is_err());
    let chiffres = format!("p-{}.tar", "9".repeat(100_000));
    assert!(analyser_nom_archive(&chiffres).is_err());
}

// ---------------------------------------------------------------------------------------------
// Paquets requis et bornes de NSO
// ---------------------------------------------------------------------------------------------

// exigence: NSO-PKG-META-07, NSO-PKG-VERSION-02
#[test]
fn meta_required_package_bornes() {
    let m = ok(lire(&base(
        "<required-package><name>seule-min</name><min-version>1.2</min-version></required-package>\
         <required-package><name>seule-max</name><max-version>3.4</max-version></required-package>\
         <required-package><name>les-deux</name><min-version>1.0</min-version><max-version>2.0</max-version></required-package>\
         <required-package><name>aucune</name></required-package>",
    )));
    assert_eq!(
        m.paquets_requis,
        vec![
            PaquetRequis {
                nom: "seule-min".to_owned(),
                version_min: Some(v("1.2")),
                version_max: None,
            },
            PaquetRequis {
                nom: "seule-max".to_owned(),
                version_min: None,
                version_max: Some(v("3.4")),
            },
            PaquetRequis {
                nom: "les-deux".to_owned(),
                version_min: Some(v("1.0")),
                version_max: Some(v("2.0")),
            },
            PaquetRequis {
                nom: "aucune".to_owned(),
                version_min: None,
                version_max: None,
            },
        ]
    );
    // La borne garde son écriture d'origine.
    assert_eq!(
        m.paquets_requis[2].version_max.as_ref().map(Version::texte),
        Some("2.0")
    );
    // Bornes mal écrites.
    for mauvaise in [
        "<min-version>1..0</min-version>",
        "<max-version>a.b</max-version>",
        "<min-version></min-version>",
    ] {
        let e = erreur(lire(&base(&format!(
            "<required-package><name>outils</name>{mauvaise}</required-package>"
        ))));
        assert!(est_meta_invalide(&e), "borne {mauvaise}");
        assert!(position_de(&e).0.is_some());
    }
}

// exigence: NSO-PKG-VERSION-01
#[test]
fn meta_ncs_min_max_listes() {
    // L'ordre du fichier est gardé, même quand il n'est pas croissant ; `6.10` avant `6.9`.
    let m = ok(lire(&base(
        "<ncs-min-version>6.10</ncs-min-version><ncs-min-version>5.7</ncs-min-version><ncs-min-version>6.9</ncs-min-version>\
         <ncs-max-version>6.1.21</ncs-max-version>",
    )));
    assert_eq!(textes(&m.ncs_min_version), vec!["6.10", "5.7", "6.9"]);
    assert_eq!(textes(&m.ncs_max_version), vec!["6.1.21"]);
    // Plusieurs `ncs-max-version` : lus dans l'ordre aussi.
    let m2 = ok(lire(&base(
        "<ncs-max-version>6.4</ncs-max-version><ncs-max-version>7.0</ncs-max-version>",
    )));
    assert_eq!(textes(&m2.ncs_max_version), vec!["6.4", "7.0"]);
    assert!(m2.ncs_min_version.is_empty());
    // Valeurs invalides refusées.
    for mauvais in [
        "<ncs-min-version>6.x</ncs-min-version>",
        "<ncs-max-version></ncs-max-version>",
        "<ncs-min-version>6..1</ncs-min-version>",
    ] {
        let e = erreur(lire(&base(mauvais)));
        assert!(est_meta_invalide(&e), "valeur {mauvais}");
    }
}

// ---------------------------------------------------------------------------------------------
// Entrée hostile
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-7
#[test]
fn meta_dtd_et_entites_refusees() {
    let banc = Banc::nouveau("entites");
    let secret = format!("SECRET-WP610T-{}", std::process::id());
    let fichier_secret = banc.ecrire("secret.txt", &secret);
    let corps = "<name>mon-paquet</name><package-version>1.0</package-version><description>&xxe;</description>";

    // Entité interne.
    let interne = format!(
        r#"<!DOCTYPE ncs-package [<!ENTITY xxe "contenu">]><ncs-package xmlns="{ESPACE_DE_NOMS_META}">{corps}</ncs-package>"#
    );
    let e = erreur(lire(&interne));
    assert!(est_meta_invalide(&e));

    // DOCTYPE sans sous-ensemble interne : refusé aussi.
    let simple = format!(
        r#"<!DOCTYPE ncs-package><ncs-package xmlns="{ESPACE_DE_NOMS_META}"><name>mon-paquet</name><package-version>1.0</package-version></ncs-package>"#
    );
    assert!(est_meta_invalide(&erreur(lire(&simple))));

    // Entité externe qui désigne un fichier réel : jamais lu.
    let externe = format!(
        r#"<!DOCTYPE ncs-package [<!ENTITY xxe SYSTEM "file://{}">]><ncs-package xmlns="{ESPACE_DE_NOMS_META}">{corps}</ncs-package>"#,
        fichier_secret.display()
    );
    let resultat = lire(&externe);
    assert!(matches!(&resultat, Err(ErreurCompat::MetaInvalide { .. })));
    assert!(!format!("{resultat:?}").contains(&secret));
    // Même chose avec le fichier système classique.
    let passwd = format!(
        r#"<!DOCTYPE ncs-package [<!ENTITY xxe SYSTEM "/etc/passwd">]><ncs-package xmlns="{ESPACE_DE_NOMS_META}">{corps}</ncs-package>"#
    );
    let resultat = lire(&passwd);
    assert!(matches!(&resultat, Err(ErreurCompat::MetaInvalide { .. })));
    assert!(!format!("{resultat:?}").contains("root:"));

    // Entités imbriquées (« bombe ») : refusée vite, sans développer.
    let bombe = format!(
        r#"<!DOCTYPE ncs-package [
<!ENTITY a "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
<!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
<!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
<!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
<!ENTITY e "&d;&d;&d;&d;&d;&d;&d;&d;&d;&d;">
<!ENTITY f "&e;&e;&e;&e;&e;&e;&e;&e;&e;&e;">
<!ENTITY xxe "&f;&f;&f;&f;&f;&f;&f;&f;&f;&f;">
]><ncs-package xmlns="{ESPACE_DE_NOMS_META}">{corps}</ncs-package>"#
    );
    let depart = Instant::now();
    let e = erreur(lire(&bombe));
    assert!(est_meta_invalide(&e));
    assert!(depart.elapsed() < MARGE);

    // Entité non prédéfinie, sans DOCTYPE : refusée.
    let nbsp = base("<description>a&nbsp;b</description>");
    assert!(est_meta_invalide(&erreur(lire(&nbsp))));

    // Les cinq entités prédéfinies restent permises.
    let m = ok(lire(&base(
        "<description>a &amp; b &lt;c&gt; &quot;d&quot; &apos;e&apos;</description>",
    )));
    assert_eq!(m.description.as_deref(), Some("a & b <c> \"d\" 'e'"));
}

// exigence: BRIEF-TEST-7
#[test]
fn meta_taille_et_profondeur_limitees() {
    let rempli = |n: usize| {
        let mut o = base("").into_bytes();
        o.resize(n, b' ');
        o
    };
    // À la borne : accepté. Un octet de plus : limite dépassée, vite.
    let juste = rempli(TAILLE_MAX_META);
    assert_eq!(juste.len(), TAILLE_MAX_META);
    assert!(lire_meta(&juste, Path::new(ORIGINE)).is_ok());
    let trop = rempli(TAILLE_MAX_META + 1);
    let depart = Instant::now();
    let e = erreur(lire_meta(&trop, Path::new(ORIGINE)));
    assert!(depart.elapsed() < MARGE);
    match &e {
        ErreurCompat::LimiteDepassee {
            fichier,
            limite,
            maximum,
        } => {
            assert_eq!(fichier, Path::new(ORIGINE));
            assert_eq!(limite, "taille-meta");
            assert_eq!(*maximum, TAILLE_MAX_META as u64);
        }
        autre => panic!("LimiteDepassee attendue, reçu {autre:?}"),
    }
    // La taille est contrôlée avant le contenu : même du contenu illisible.
    let illisible = vec![0xFFu8; TAILLE_MAX_META + 1];
    let e = erreur(lire_meta(&illisible, Path::new(ORIGINE)));
    assert!(matches!(e, ErreurCompat::LimiteDepassee { .. }), "{e:?}");

    // Profondeur : n éléments imbriqués, racine comprise.
    let profond = |n: usize| {
        format!(
            r#"<ncs-package xmlns="{ESPACE_DE_NOMS_META}"><name>mon-paquet</name><package-version>1.0</package-version>{}{}</ncs-package>"#,
            "<d>".repeat(n - 1),
            "</d>".repeat(n - 1)
        )
    };
    // Exactement à la borne : pas une limite dépassée (l'élément `d` est inconnu, c'est autre chose).
    let r = lire(&profond(PROFONDEUR_MAX_META));
    assert!(
        !matches!(r, Err(ErreurCompat::LimiteDepassee { .. })),
        "{r:?}"
    );
    for n in [PROFONDEUR_MAX_META + 1, 100_000] {
        let depart = Instant::now();
        let e = erreur(lire(&profond(n)));
        assert!(depart.elapsed() < MARGE, "profondeur {n}");
        match &e {
            ErreurCompat::LimiteDepassee {
                limite, maximum, ..
            } => {
                assert_eq!(limite, "profondeur-meta");
                assert_eq!(*maximum, PROFONDEUR_MAX_META as u64);
            }
            autre => panic!("LimiteDepassee attendue pour {n}, reçu {autre:?}"),
        }
    }
}

// exigence: BRIEF-TEST-7
#[test]
fn meta_encodage_et_octets_invalides() {
    let valide = base("");
    let enc16 = |bom: &[u8], petit_boutiste: bool| {
        let mut o = bom.to_vec();
        for u in valide.encode_utf16() {
            let b = if petit_boutiste {
                u.to_le_bytes()
            } else {
                u.to_be_bytes()
            };
            o.extend_from_slice(&b);
        }
        o
    };
    let lire_octets = |o: &[u8]| lire_meta(o, Path::new(ORIGINE));

    // UTF-16, avec marque d'ordre des octets, dans les deux sens.
    let e = erreur(lire_octets(&enc16(&[0xFF, 0xFE], true)));
    assert!(est_meta_invalide(&e));
    let e = erreur(lire_octets(&enc16(&[0xFE, 0xFF], false)));
    assert!(est_meta_invalide(&e));
    // Octets qui ne sont pas de l'UTF-8.
    let mut mauvais = b"<ncs-package xmlns=\"".to_vec();
    mauvais.extend_from_slice(ESPACE_DE_NOMS_META.as_bytes());
    mauvais.extend_from_slice(b"\"><name>mon-paquet</name><package-version>1.0</package-version><description>\xFF\xFE\xC0\x80</description></ncs-package>");
    let e = erreur(lire_octets(&mauvais));
    assert!(est_meta_invalide(&e));
    // Caractère nul.
    let e = erreur(lire(&base("<description>a\0b</description>")));
    assert!(est_meta_invalide(&e));
    // Fichier tronqué : au milieu du contenu, au milieu d'une balise, avant la fermeture.
    let coupes = [
        valide.len() - 5,
        valide.len() / 2,
        "<ncs-package xmlns=\"".len(),
        1,
    ];
    for coupe in coupes {
        let e = erreur(lire_octets(&valide.as_bytes()[..coupe]));
        assert!(est_meta_invalide(&e), "coupe à {coupe}");
    }
    // Fichier vide ou fait d'espaces.
    assert!(est_meta_invalide(&erreur(lire_octets(b""))));
    assert!(est_meta_invalide(&erreur(lire_octets(b"   \n\t "))));
    // Balises mal fermées et texte quelconque.
    for texte in [
        "pas du xml",
        "<ncs-package></name>",
        "<<<>>>",
        "<ncs-package xmlns=\"x\" xmlns=\"y\"/>",
    ] {
        let e = erreur(lire_octets(texte.as_bytes()));
        assert!(est_meta_invalide(&e), "texte {texte:?}");
    }
}

// ---------------------------------------------------------------------------------------------
// Pureté et propriétés
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TEST-1
#[test]
fn meta_lecture_pure_deterministe() {
    let a = ok(lire(COMPLET));
    let b = ok(lire(COMPLET));
    assert_eq!(a, b);
    // Le nom d'origine ne change pas le contenu lu.
    let c = ok(lire_meta(COMPLET.as_bytes(), Path::new("ailleurs/x.xml")));
    assert_eq!(a, c);
    // Les erreurs sont aussi les mêmes d'une lecture à l'autre.
    let mauvais = base("<inconnu/>");
    assert_eq!(erreur(lire(&mauvais)), erreur(lire(&mauvais)));
    // Lecture d'un dossier : même résultat deux fois, et le dossier n'est pas modifié.
    let banc = Banc::nouveau("pure");
    let dossier = banc.paquet("mon-paquet", COMPLET);
    let avant = ok(fs::read(dossier.join("package-meta-data.xml")));
    let l1 = ok(lire_repertoire_paquet(&dossier));
    let l2 = ok(lire_repertoire_paquet(&dossier));
    assert_eq!(l1, l2);
    assert_eq!(l1, a);
    let apres = ok(fs::read(dossier.join("package-meta-data.xml")));
    assert_eq!(avant, apres);
    let noms: Vec<_> = ok(fs::read_dir(&dossier))
        .map(|e| ok(e).file_name())
        .collect();
    assert_eq!(noms.len(), 1);
}

/// Variante mutée d'un contenu : une des trois opérations, à une position donnée.
fn muter(source: &[u8], operation: usize, position: usize, octet: u8) -> Vec<u8> {
    let mut o = source.to_vec();
    if o.is_empty() {
        return o;
    }
    let p = position % o.len();
    match operation % 3 {
        0 => o[p] = octet,
        1 => {
            o.remove(p);
        }
        _ => o.insert(p, octet),
    }
    o
}

// exigence: BRIEF-TEST-7
#[test]
fn meta_prop_octets_quelconques_sans_panique() {
    let mut runner = TestRunner::new(Config {
        cases: 200,
        failure_persistence: None,
        ..Config::default()
    });
    let strategie = (
        proptest::collection::vec(any::<u8>(), 0..4096),
        "[<>/a-z=\"' &;!?:-]{0,300}",
        (0usize..3, 0usize..10_000, any::<u8>()),
    );
    let resultat = runner.run(
        &strategie,
        |(octets, texte, (operation, position, octet))| {
            let origine = Path::new(ORIGINE);
            let mutee = muter(COMPLET.as_bytes(), operation, position, octet);
            for entree in [octets.as_slice(), texte.as_bytes(), mutee.as_slice()] {
                let premiere = lire_meta(entree, origine);
                // Jamais de dépassement de taille sur moins de 4 Kio de données.
                if let Err(ErreurCompat::LimiteDepassee { limite, .. }) = &premiere {
                    prop_assert!(limite != "taille-meta");
                }
                // Un résultat accepté est cohérent : le nom du paquet respecte la règle d'alphabet.
                if let Ok(m) = &premiere {
                    prop_assert!(valider_nom_paquet(&m.nom).is_ok());
                }
                // Déterministe : une seconde lecture donne le même résultat.
                let seconde = lire_meta(entree, origine);
                prop_assert_eq!(premiere, seconde);
            }
            Ok(())
        },
    );
    assert!(resultat.is_ok(), "propriété fausse : {resultat:?}");
}

/// Version en texte à partir de ses nombres.
fn ecrire_version(nombres: &[u64]) -> String {
    nombres
        .iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

/// Comparaison de référence : champ par champ, zéros de fin ignorés.
fn reference(a: &[u64], b: &[u64]) -> Ordering {
    let n = a.len().max(b.len());
    for i in 0..n {
        let x = a.get(i).copied().unwrap_or(0);
        let y = b.get(i).copied().unwrap_or(0);
        match x.cmp(&y) {
            Ordering::Equal => {}
            autre => return autre,
        }
    }
    Ordering::Equal
}

// exigence: BRIEF-TEST-1
#[test]
fn meta_prop_comparaison_de_versions_ordre_total() {
    let mut runner = TestRunner::new(Config {
        cases: 300,
        failure_persistence: None,
        ..Config::default()
    });
    let nombres = || proptest::collection::vec(0u64..12, 1..6);
    let resultat = runner.run(&(nombres(), nombres(), nombres()), |(a, b, c)| {
        let (ta, tb, tc) = (ecrire_version(&a), ecrire_version(&b), ecrire_version(&c));
        let cmp = |x: &str, y: &str| comparer_versions(x, y);
        // Réflexive.
        prop_assert_eq!(cmp(&ta, &ta), Ok(Ordering::Equal));
        // Antisymétrique.
        let ab = cmp(&ta, &tb).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let ba = cmp(&tb, &ta).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        prop_assert_eq!(ab, ba.reverse());
        // Conforme à la comparaison numérique de référence (pas une comparaison de texte).
        prop_assert_eq!(ab, reference(&a, &b));
        // Transitive.
        let bc = cmp(&tb, &tc).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let ac = cmp(&ta, &tc).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        if ab != Ordering::Greater && bc != Ordering::Greater {
            prop_assert!(ac != Ordering::Greater);
        }
        if ab == Ordering::Equal && bc == Ordering::Equal {
            prop_assert_eq!(ac, Ordering::Equal);
        }
        // Des zéros ajoutés à la fin ne changent rien.
        let ta0 = format!("{ta}.0.0");
        prop_assert_eq!(cmp(&ta, &ta0), Ok(Ordering::Equal));
        // `Version` et `comparer_versions` disent la même chose.
        let va = Version::analyser(&ta).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        let vb = Version::analyser(&tb).map_err(|e| TestCaseError::fail(format!("{e:?}")))?;
        prop_assert_eq!(va.cmp(&vb), ab);
        Ok(())
    });
    assert!(resultat.is_ok(), "propriété fausse : {resultat:?}");
}
