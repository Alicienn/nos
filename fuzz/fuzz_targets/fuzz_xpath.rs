#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::erreurs::ErreurXPath;
use nos_data::xpath::{
    ContexteXPath, Expression, FonctionXPath, LimitesXPath, Prefixes, ValeurXPath,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const SCHEMA: &str = r#"
module fuzz_xpath {
  yang-version 1.1;
  namespace "urn:nos:fuzz:xpath";
  prefix fx;

  identity base-type;
  identity middle-type { base base-type; }
  identity leaf-type { base middle-type; }
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16; }
      leaf enabled { type boolean; }
      leaf description { type string; }
      leaf kind { type enumeration { enum physical; enum logical; } }
      leaf flags { type bits { bit up { position 0; } bit tested { position 1; } } }
      leaf identity { type identityref { base base-type; } }
      leaf reference { type leafref { path "/fx:interfaces/fx:interface/fx:name"; } }
      leaf-list aliases { type string; }
    }
  }
}
"#;

// exigence: BRIEF-TEST-7
// exigence: RFC7950-6.4-MUST-2
// exigence: RFC7950-6.4-MUST-3
// exigence: BRIEF-TRACE-1
// exigence: BRIEF-JUR-3
const JETONS_XPATH: &[&str] = &[
    "/fx:interfaces/fx:interface",
    "../fx:interface",
    "self::node()",
    "parent::node()",
    "child::fx:name",
    "attribute::node()",
    "namespace::node()",
    "descendant::fx:interface",
    "descendant-or-self::node()",
    "ancestor::node()",
    "ancestor-or-self::node()",
    "following::node()",
    "preceding::node()",
    "ancestor::fx:interfaces",
    "following-sibling::fx:interface",
    "preceding-sibling::fx:interface",
    "[fx:mtu >= 1500]",
    "[position() = 1]",
    " + ",
    " - ",
    " * ",
    " and ",
    " or ",
    " = ",
    " != ",
    " < ",
    " <= ",
    " > ",
    " >= ",
    " div ",
    " mod ",
    " | ",
    "last()",
    "position()",
    "count(",
    "id(",
    "local-name(",
    "namespace-uri(",
    "name(",
    "string(",
    "concat(",
    "starts-with(",
    "contains(",
    "substring-before(",
    "substring-after(",
    "substring(",
    "string-length(",
    "normalize-space(",
    "translate(",
    "boolean(",
    "not(",
    "true()",
    "false()",
    "lang(",
    "number(",
    "sum(",
    "floor(",
    "ceiling(",
    "round(",
    "current()",
    "re-match(",
    "deref(",
    "derived-from(",
    "derived-from-or-self(",
    "enum-value(",
    "bit-is-set(",
    "fuzz-test(",
    "$X",
    "unknown:",
];

static CONTEXTE_YANG: OnceLock<Option<Arc<ContexteYang>>> = OnceLock::new();

#[derive(Debug)]
struct FonctionTest;

impl FonctionXPath for FonctionTest {
    fn appeler(
        &self,
        _contexte: &ContexteXPath<'_>,
        arguments: &[ValeurXPath],
    ) -> Result<ValeurXPath, ErreurXPath> {
        Ok(match arguments.first() {
            Some(valeur) => valeur.clone(),
            None => ValeurXPath::Booleen(true),
        })
    }
}

fn contexte_yang() -> Option<&'static Arc<ContexteYang>> {
    CONTEXTE_YANG
        .get_or_init(|| {
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(SCHEMA, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

fn inserer(arbre: &mut ArbreDonnees, chemin: &str, valeur: Option<&str>) -> bool {
    let mut constructeur = arbre.constructeur();
    constructeur.inserer(chemin, valeur).is_ok()
}

fn arbre_fixe(schema: Arc<ContexteYang>) -> Option<ArbreDonnees> {
    let mut arbre = ArbreDonnees::nouveau(schema);
    let donnees = [
        ("/fuzz_xpath:interfaces/interface[name='eth0']/mtu", Some("1500")),
        ("/fuzz_xpath:interfaces/interface[name='eth0']/enabled", Some("true")),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/description",
            Some("port de test"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/kind",
            Some("physical"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/flags",
            Some("up tested"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/identity",
            Some("fuzz_xpath:leaf-type"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/reference",
            Some("eth1"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth0']/aliases[.='uplink']",
            Some("uplink"),
        ),
        ("/fuzz_xpath:interfaces/interface[name='eth1']/mtu", Some("9000")),
        ("/fuzz_xpath:interfaces/interface[name='eth1']/enabled", Some("false")),
        (
            "/fuzz_xpath:interfaces/interface[name='eth1']/kind",
            Some("logical"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth1']/identity",
            Some("fuzz_xpath:middle-type"),
        ),
        (
            "/fuzz_xpath:interfaces/interface[name='eth1']/reference",
            Some("missing"),
        ),
    ];
    for (chemin, valeur) in donnees {
        if !inserer(&mut arbre, chemin, valeur) {
            return None;
        }
    }
    Some(arbre)
}

fn essayer_expression(texte: &str, arbre: &ArbreDonnees, valeur_variable: &str) {
    let prefixes = Prefixes::nouveau()
        .avec("fx", "fuzz_xpath")
        .avec_module_courant("fuzz_xpath");
    let Ok(expression) = Expression::analyser(texte, &prefixes) else {
        return;
    };
    let noeud = CheminDonnees::racine();
    let limites = LimitesXPath {
        profondeur: 12,
        etapes: 512,
        taille_ensemble: 128,
        longueur_texte: 512,
    };
    let contexte = ContexteXPath::nouveau(arbre, &noeud)
        .avec_limites(limites)
        .avec_variable(
            "X",
            ValeurXPath::Chaine(valeur_variable.chars().take(64).collect()),
        )
        .avec_fonction("fuzz-test", Arc::new(FonctionTest));
    let _ = expression.evaluer(&contexte);
}

fuzz_target!(|data: &[u8]| {
    let Ok(texte) = std::str::from_utf8(data) else {
        return;
    };
    let Some(schema) = contexte_yang() else {
        return;
    };
    let Some(arbre) = arbre_fixe(Arc::clone(schema)) else {
        return;
    };

    essayer_expression(texte, &arbre, texte);

    // Le premier octet choisit un jeton du dictionnaire en code ; le reste fournit une queue
    // mutée par libFuzzer pour explorer les expressions construites autour de ces graines.
    if let Some((&choix, suite)) = data.split_first() {
        let jeton = JETONS_XPATH[usize::from(choix) % JETONS_XPATH.len()];
        if let Ok(suite) = std::str::from_utf8(suite) {
            let mut graine = String::with_capacity(jeton.len().saturating_add(suite.len()));
            graine.push_str(jeton);
            graine.push_str(suite);
            essayer_expression(&graine, &arbre, texte);
        }
    }
});
