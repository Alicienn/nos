//! Tests d'acceptation verrouillés de l'évaluation des templates (WP314T) : ce que `Template::apply`
//! rend (liste d'`DeviceEffect`) pour chaque règle d'évaluation retenue en J3 (contrat WP302 §3.4 à
//! §3.6).
//!
//! Tous les modèles YANG, les données et les templates sont inventés et écrits ici (aucun dossier
//! `fixtures/`).
//!
//! - Vue de données (`example-ncs`, `example-svc`, `example-dev`) : `example-ncs` porte `devices/device[name]` (ce n'est pas
//!   `tailf-ncs`) ; `example-svc` porte la liste de service `serv` ; `example-dev` est aussi dans la vue, pour que
//!   `copy-tree` ait des sources.
//! - Équipements : `r1` et `r3` n'ont que le module `example-dev`, `r2` a `example-dev` et `example-dev2`.
//! - Instance de service : `/example-svc:serv[name='s1']`.
//!
//! Les positions sont écrites à la main : `on(..)` place le premier élément du corps à la **ligne 6** (les cinq lignes d'en-tête sont : racine, `devices`, `device`, `name`, `config`),
//! les documents écrits en entier (`doc(&[..])`) comptent leurs lignes à partir de 1 ; la colonne compte
//! des caractères (`<description>` fait 13 caractères, donc l'accolade qui suit est à la colonne 14).
//!
//! Points que le contrat ne tranche pas et que ces tests laissent libres :
//! - une clé de liste n'a pas d'effet propre (elle identifie l'entrée) ; si WP314 en émet un, les tests
//!   l'ignorent (`summary` retire les effets dont le dernier pas est une clé de l'entrée) ;
//! - `Replacement` d'un nœud absent : l'opération de l'effet peut être `Replacement` ou `Merge` ;
//! - la comparaison `{$x > $y}` de deux variables chaînes n'est pas fixée (l'évaluateur de J2 compare en
//!   nombres, la documentation de NSO dit « ordre alphabétique » : à vérifier par WP324T) ; seule la forme
//!   `number()` est fixée ;
//! - la position d'une `LimitExceeded` n'est pas vérifiée.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::{DataPath, Step, Predicate};
use nos_data::errors::XPathError;
use nos_data::value::DataValue;
use nos_services::errors::{TemplateError, TemplateLimit, PositionTemplate};
use nos_services::memory::DevicesState;
use nos_services::template::evaluation::{
    TemplateContext, DeviceEffect, Effects, SchemasProvider, TemplateLimits,
    PositionInsertion, nso_functions,
};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

// ---------------------------------------------------------------------------------------------
// Modèles YANG inventés
// ---------------------------------------------------------------------------------------------

/// Inventaire des équipements de la vue : `devices/device[name]`.
const NCS: &str = r#"
module ex-ncs {
  yang-version 1.1; namespace "http://tail-f.com/ns/ncs"; prefix n;
  container devices { list device { key name; leaf name { type string; } } }
}
"#;

/// Modèle de service : la liste `serv` (l'instance), avec des paramètres de tous les genres.
const SVC: &str = r#"
module ex-svc {
  yang-version 1.1; namespace "urn:ex314:svc"; prefix sv;
  list serv {
    key name;
    leaf name { type string; }
    leaf nom { type string; }
    leaf mtu { type uint16; }
    leaf niveau { type uint8; }
    leaf adresse { type string; }
    leaf vide { type string; }
    leaf facultatif { type string; }
    leaf as-number { type uint32; }
    leaf cible { type leafref { path "/sv:serv/sv:ep/sv:id"; } }
    leaf-list dns { type string; }
    leaf-list chiffre { type uint8; }
    leaf-list mot { type string; }
    list ep {
      key id;
      leaf id { type string; }
      leaf equipement { type string; }
      leaf ifnom { type string; }
      leaf adr { type string; }
      leaf mtu { type uint16; }
    }
    list ep2 { key id; leaf id { type string; } leaf ifnom { type string; } }
  }
}
"#;

/// Modèle d'équipement connu de tous.
const DEV: &str = r#"
module ex-dev {
  yang-version 1.1; namespace "urn:ex314:dev"; prefix dv;
  container systeme { leaf hostname { type string; } leaf niveau { type uint8; } }
  container bfd {
    presence "bfd actif";
    leaf delai { type uint16; }
    leaf mode { type string; }
    container reglage { presence "reglage"; leaf pas { type uint8; } }
  }
  list interface {
    key name;
    leaf name { type string; }
    leaf mtu { type uint16; }
    leaf description { type string; }
    leaf actif { type boolean; }
    leaf boucle { type empty; }
    leaf-list etiquette { type string; }
  }
  leaf-list dns { type string; }
  leaf-list serveur { type string; ordered-by user; }
  list regle { key nom; ordered-by user; leaf nom { type string; } leaf action { type string; } }
  list acl {
    key "groupe seq";
    leaf groupe { type string; }
    leaf seq { type uint16; }
    leaf texte { type string; }
  }
}
"#;

/// Second modèle d'équipement : connu de `r2` seulement.
const DEV2: &str = r#"
module ex-dev2 {
  yang-version 1.1; namespace "urn:ex314:dev2"; prefix d2;
  container extra { leaf valeur { type string; } }
}
"#;

/// Balise ouvrante de la racine : première ligne des documents de test.
const ROOT: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="http://tail-f.com/ns/ncs" xmlns:s="urn:ex314:svc" xmlns:d="urn:ex314:dev">"#;
/// Balise fermante de la racine.
const END: &str = "</config-template>";
/// Ouverture de `devices` (espace de noms de l'inventaire).
const DEVICES: &str = r#"<devices xmlns="http://tail-f.com/ns/ncs">"#;
/// Ouverture d'une entrée de la liste `interface`.
const IF: &str = r#"<interface xmlns="urn:ex314:dev">"#;
/// Ouverture d'une entrée de la feuille-liste `dns`.
const DNS: &str = r#"<dns xmlns="urn:ex314:dev">"#;
/// Chemin de l'instance de service.
const S1: &str = "/ex-svc:serv[name='s1']";
/// Itération sur les entrées `ep` du service.
const FOREACH_EP: &str = "<?foreach {/ep}?>";
/// Feuilles qui sont des clés dans les modèles ci-dessus.
const KEYS: [&str; 4] = ["name", "nom", "groupe", "seq"];
/// Mêmes éléments, corps classique d'une boucle sur `ep`.
const BODY_EP: [&str; 6] = [
    FOREACH_EP,
    IF,
    "<name>{ifnom}</name>",
    "<mtu>{mtu}</mtu>",
    "</interface>",
    "<?end?>",
];

// ---------------------------------------------------------------------------------------------
// Aides (aucune ne contient d'assertion)
// ---------------------------------------------------------------------------------------------

/// Résultat attendu réussi, sinon arrêt du test avec le détail.
fn succeeded_r<T, E: std::fmt::Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

/// Position dans le fichier `t.xml`.
fn pos(line: u32, column: u32) -> PositionTemplate {
    PositionTemplate::new_value("t.xml", line, column)
}

/// Assemble des lignes en un document (un saut de ligne après chaque ligne).
fn doc(lines: &[&str]) -> String {
    let mut text = lines.join("\n");
    text.push('\n');
    text
}

/// Vue en `&str` d'une liste de lignes.
fn refs(lines: &[String]) -> Vec<&str> {
    lines.iter().map(String::as_str).collect()
}

/// Document pour un seul équipement : le premier élément de `body` est à la ligne 6 (après l'en-tête de cinq lignes).
fn on(device: &str, body: &[&str]) -> String {
    let name = format!("<name>{device}</name>");
    let mut lines = vec![ROOT, DEVICES, "<device>", name.as_str(), "<config>"];
    lines.extend_from_slice(body);
    lines.extend_from_slice(&["</config>", "</device>", "</devices>", END]);
    doc(&lines)
}

/// Lit un template (nom de fichier donné).
fn read(name: &str, source: &str) -> Template {
    succeeded_r(
        Template::parse(name, source),
        "analyse du template de test",
    )
}

/// Lit un template sur l'équipement `r1` ; `body` commence à la ligne 6.
fn read_on(body: &[&str]) -> Template {
    read("t.xml", &on("r1", body))
}

/// Lit un document complet sous le nom `t.xml`.
fn read_doc(lines: &[&str]) -> Template {
    read("t.xml", &doc(lines))
}

/// Construit un schéma à partir de textes de modules.
fn compile(modules: &[&str]) -> Arc<YangContext> {
    let mut b = ContextBuilder::new();
    for m in modules {
        b = succeeded_r(
            b.add_module_text(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(succeeded_r(b.compile(), "compilation du schéma de test"))
}

/// Schéma de la vue de données.
fn schema_view() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(&[NCS, SVC, DEV])))
}

/// Schéma de `r1` et `r3`.
fn schema_dev() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(&[DEV])))
}

/// Schéma de `r2`.
fn schema_dev2() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compile(&[DEV, DEV2])))
}

/// Les trois équipements du test.
struct DevicePool(BTreeMap<String, Arc<YangContext>>);

impl SchemasProvider for DevicePool {
    fn schema(&self, device: &str) -> Option<Arc<YangContext>> {
        self.0.get(device).cloned()
    }
    fn profile(&self, device: &str) -> Option<String> {
        self.0.get(device).map(|_| "profil-test".to_owned())
    }
    fn devices(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
}

/// Fournisseur de schémas des trois équipements.
fn fleet() -> Arc<dyn SchemasProvider> {
    let mut m = BTreeMap::new();
    m.insert("r1".to_owned(), schema_dev());
    m.insert("r2".to_owned(), schema_dev2());
    m.insert("r3".to_owned(), schema_dev());
    Arc::new(DevicePool(m))
}

/// Chemin normalisé d'un chemin texte pour un schéma.
fn norm(schema: &YangContext, text: &str) -> DataPath {
    let raw = succeeded_r(DataPath::parse(text), text);
    succeeded_r(raw.resolve(schema), text).0
}

/// Pose une feuille (ou une entrée de feuille-liste) ; les parents sont créés.
fn set(a: &mut DataTree, text: &str, value: &str) {
    let c = norm(a.schema(), text);
    succeeded_r(a.define_text(&c, value), text);
}

/// Crée une entrée de liste ou un conteneur de présence.
fn create(a: &mut DataTree, text: &str) {
    let c = norm(a.schema(), text);
    succeeded_r(a.create(&c), text);
}

/// Vue de données : l'instance `s1`, les trois équipements dans `/example-ncs:devices`, puis les paramètres.
/// Un chemin qui commence par `/example-` est absolu, les autres sont relatifs à l'instance. L'ordre
/// d'insertion est celui de la liste.
fn view(params: &[(&str, &str)]) -> DataTree {
    let mut a = DataTree::new(schema_view());
    create(&mut a, S1);
    for r in ["r1", "r2", "r3"] {
        create(&mut a, &format!("/ex-ncs:devices/device[name='{r}']"));
    }
    for (path, value) in params {
        let complete = if path.starts_with("/ex-") {
            (*path).to_owned()
        } else {
            format!("{S1}{path}")
        };
        set(&mut a, &complete, value);
    }
    a
}

/// Chemin de l'instance, normalisé pour la vue donnée.
fn instance(d: &DataTree) -> DataPath {
    norm(d.schema(), S1)
}

/// Configs existantes des trois équipements, vides au départ puis remplies : `(équipement, chemin,
/// Some(valeur))` placed item leaf, `None` crée l'entrée ou le conteneur de présence.
fn configs(lines: &[(&str, &str, Option<&str>)]) -> DevicesState {
    let mut e = DevicesState::new();
    for (name, schema) in [
        ("r1", schema_dev()),
        ("r2", schema_dev2()),
        ("r3", schema_dev()),
    ] {
        e.insert(name.to_owned(), DataTree::new(schema));
    }
    for (eq, path, value) in lines {
        let Some(tree) = e.get_mut(*eq) else {
            panic!("équipement {eq} inconnu du banc");
        };
        match value {
            Some(v) => set(tree, path, v),
            None => create(tree, path),
        }
    }
    e
}

/// Applique le template avec les configs et les variables données.
fn launch(
    t: &Template,
    d: &DataTree,
    cfg: Option<&DevicesState>,
    variables: &[(&str, &str)],
) -> Result<Effects, TemplateError> {
    let mut c = TemplateContext::new(d, instance(d), fleet());
    if let Some(cfg) = cfg {
        c = c.with_configs(cfg);
    }
    for (name, value) in variables {
        c = c.with_variable(name, value);
    }
    t.apply(&c)
}

/// Lit `body` sur `r1` et l'applique à la vue construite avec `params`.
fn render(body: &[&str], params: &[(&str, &str)]) -> Result<Effects, TemplateError> {
    let d = view(params);
    launch(&read_on(body), &d, None, &[])
}

/// Même chose avec les configs d'équipements données.
fn render_with(
    body: &[&str],
    params: &[(&str, &str)],
    cfg: &DevicesState,
) -> Result<Effects, TemplateError> {
    let d = view(params);
    launch(&read_on(body), &d, Some(cfg), &[])
}

/// Les effets d'une évaluation réussie, sinon arrêt du test.
fn success(r: Result<Effects, TemplateError>) -> Effects {
    match r {
        Ok(e) => e,
        Err(e) => panic!("l'évaluation devait réussir : {e:?}"),
    }
}

/// L'erreur d'une évaluation qui doit échouer, sinon arrêt du test.
fn error(r: Result<Effects, TemplateError>) -> TemplateError {
    match r {
        Err(e) => e,
        Ok(e) => panic!(
            "une erreur était attendue, {} effet(s) rendu(s)",
            e.effects().len()
        ),
    }
}

/// `true` si le chemin désigne la feuille clé d'une entrée de liste.
fn is_key(path: &DataPath) -> bool {
    let steps = path.steps();
    match steps {
        [.., prior, last] => {
            matches!(prior.predicate, Predicate::Keys(_)) && KEYS.contains(&last.name.as_str())
        }
        _ => false,
    }
}

/// Effets sans ceux des clés de liste.
fn out_of_keys(e: &Effects) -> Vec<&DeviceEffect> {
    e.effects().iter().filter(|x| !is_key(&x.path)).collect()
}

/// Texte d'un pas désignant une entrée (`rule[name='b']`, `server[.='s1']`).
fn step_text(e: &Step) -> String {
    match &e.predicate {
        Predicate::NoneValue => e.name.clone(),
        Predicate::Keys(keys) => {
            let predicates: String = keys.iter().map(|(k, v)| format!("[{k}='{v}']")).collect();
            format!("{}{predicates}", e.name)
        }
        Predicate::DataValue(v) => format!("{}[.='{v}']", e.name),
    }
}

/// Texte d'une position d'insertion.
fn insertion_text(p: &PositionInsertion) -> String {
    match p {
        PositionInsertion::First => "premier".to_owned(),
        PositionInsertion::Last => "dernier".to_owned(),
        PositionInsertion::Before(e) => format!("avant {}", step_text(e)),
        PositionInsertion::After(e) => format!("apres {}", step_text(e)),
    }
}

/// Une ligne par effet : `équipement Opération path[ = value][ @insertion]`.
fn line(x: &DeviceEffect) -> String {
    let value = x
        .value
        .as_ref()
        .map(|v| format!(" = {}", v.canonical_form()))
        .unwrap_or_default();
    let insertion = x
        .insertion
        .as_ref()
        .map(|p| format!(" @{}", insertion_text(p)))
        .unwrap_or_default();
    format!(
        "{} {:?} {}{value}{insertion}",
        x.device, x.operation, x.path
    )
}

/// Les effets (sans clés) sous forme de lignes de texte.
fn summary(e: &Effects) -> Vec<String> {
    out_of_keys(e).into_iter().map(line).collect()
}

/// Les valeurs (sans clés), typées.
fn values(e: &Effects) -> Vec<Option<DataValue>> {
    out_of_keys(e).into_iter().map(|x| x.value.clone()).collect()
}

/// Les valeurs de tous les effets, en texte canonique.
fn texts(e: &Effects) -> Vec<String> {
    e.effects()
        .iter()
        .filter_map(|x| x.value.as_ref().map(DataValue::canonical_form))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Valeurs
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-VALEUR-01, BRIEF-PROD-7
#[test]
fn value_static_typed() {
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<mtu>1500</mtu>",
            "<actif>true</actif>",
            "<description/>",
            "<boucle/>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 1500",
            "r1 Fusion /ex-dev:interface[name='eth0']/actif = true",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = ",
            "r1 Fusion /ex-dev:interface[name='eth0']/boucle = ",
        ]
    );
    assert_eq!(
        values(&e),
        [
            None,
            Some(DataValue::Uint16(1500)),
            Some(DataValue::Boolean(true)),
            Some(DataValue::Chain(String::new())),
            Some(DataValue::Empty),
        ]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-01
#[test]
fn value_invalid_refused() {
    // Texte qui n'est pas un nombre : l'erreur est à l'élément, après une feuille valide qui ne laisse
    // aucun effet partiel.
    let body = [
        IF,
        "<name>eth0</name>",
        "<description>ok</description>",
        "<mtu>abc</mtu>",
        "</interface>",
    ];
    let e = error(render(&body, &[]));
    match &e {
        TemplateError::InvalidValue {
            position,
            path,
            reason,
        } => {
            assert_eq!(position, &pos(9, 1));
            assert_eq!(path.to_string(), "/ex-dev:interface[name='eth0']/mtu");
            assert!(
                !reason.contains("abc"),
                "la raison recopie la valeur : {reason}"
            );
        }
        other => panic!("ValeurInvalide attendue : {other:?}"),
    }
    assert!(!e.to_string().contains("abc"));

    // Valeur hors de l'intervalle du type : la valeur refusée n'est pas non plus recopiée.
    let body = [
        IF,
        "<name>eth0</name>",
        "<description>ok</description>",
        "<mtu>70000</mtu>",
        "</interface>",
    ];
    let e = error(render(&body, &[]));
    match &e {
        TemplateError::InvalidValue {
            position, reason, ..
        } => {
            assert_eq!(position, &pos(9, 1));
            assert!(!reason.contains("70000"));
        }
        other => panic!("ValeurInvalide attendue : {other:?}"),
    }
    assert!(!e.to_string().contains("70000"));
}

// exigence: NSO-TEMPLATE-VALEUR-02, NSO-TEMPLATE-VALEUR-03
#[test]
fn variable_and_xpath_substitutions() {
    let d = view(&[("/as-number", "65000"), ("/mtu", "1400")]);
    let t = read_on(&[
        IF,
        "<name>{$NOM}</name>",
        "<description>{$NOM}-x-{/as-number}</description>",
        "<mtu>{/mtu}</mtu>",
        "</interface>",
        IF,
        "<name>eth1</name>",
        "<description>{/as-number}/{$NOM}!</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &[("NOM", "nom")]));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='nom']",
            "r1 Fusion /ex-dev:interface[name='nom']/description = nom-x-65000",
            "r1 Fusion /ex-dev:interface[name='nom']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/description = 65000/nom!",
        ]
    );
    assert_eq!(
        values(&e)[2],
        Some(DataValue::Uint16(1400)),
        "une expression seule est convertie dans le type de la feuille"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-04
#[test]
fn variable_empty_string_ignored() {
    let d = view(&[]);
    let empty = [("V", "")];

    // Variable vide : l'instruction est ignorée, l'entrée est quand même fusionnée.
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>{$V}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &empty));
    assert_eq!(summary(&e), ["r1 Fusion /ex-dev:interface[name='eth0']"]);

    // string('') pose réellement la chaîne vide.
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>{string('')}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &empty));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = ",
        ]
    );
    assert_eq!(values(&e)[1], Some(DataValue::Chain(String::new())));

    // Une partie vide au milieu d'un texte n'ignore pas l'instruction.
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>x{$V}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &empty));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = x",
        ]
    );

    // Une clé vide ignore toute l'entrée.
    let t = read_on(&[IF, "<name>{$V}</name>", "<mtu>1500</mtu>", "</interface>"]);
    let e = success(launch(&t, &d, None, &empty));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-VALEUR-05
#[test]
fn predefined_variables() {
    // `a` (r1) est inséré après `b` (r2) : l'ordre du document est a puis b.
    let d = view(&[
        ("/ep[id='b']/equipement", "r2"),
        ("/ep[id='a']/equipement", "r1"),
    ]);
    let t = read(
        "vpn-pe",
        &doc(&[
            ROOT,
            DEVICES,
            FOREACH_EP,
            "<device>",
            "<name>{device}</name>",
            "<config>",
            IF,
            "<name>eth0</name>",
            "<description>{$DEVICE}/{$TEMPLATE_NAME}</description>",
            "</interface>",
            "</config>",
            "</device>",
            "<?end?>",
            "</devices>",
            END,
        ]),
    );
    // La valeur donnée à `TEMPLATE_NAME` par le contexte est ignorée, `DEVICE` est celle de l'entrée.
    let e = success(launch(
        &t,
        &d,
        None,
        &[("TEMPLATE_NAME", "autre"), ("DEVICE", "zz")],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = r1/vpn-pe",
            "r2 Fusion /ex-dev:interface[name='eth0']",
            "r2 Fusion /ex-dev:interface[name='eth0']/description = r2/vpn-pe",
        ]
    );

    // Les deux variables ne se modifient pas.
    for name in ["DEVICE", "TEMPLATE_NAME"] {
        let assignment = format!("<?set {name} = zz?>");
        let e = error(render(&[assignment.as_str()], &[]));
        assert!(
            matches!(&e, TemplateError::ReservedVariable { position, name: n }
                if position == &pos(6, 1) && n == name),
            "VariableReservee attendue pour {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-VALEUR-08
#[test]
fn empty_set_sets_nothing() {
    // Feuille absente des données.
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/facultatif}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(summary(&e), ["r1 Fusion /ex-dev:interface[name='eth0']"]);

    // Entrée de liste absente.
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<mtu>{/ep[id='zzz']/mtu}</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(summary(&e), ["r1 Fusion /ex-dev:interface[name='eth0']"]);

    // Clé de liste qui donne un ensemble vide : l'entrée est ignorée, sans erreur.
    let e = success(render(
        &[
            IF,
            "<name>{/facultatif}</name>",
            "<mtu>1500</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-VALEUR-07
#[test]
fn set_of_multiple_nodes_leaf_list() {
    // Insérées dans le désordre : l'ordre du document est a, b, c.
    let params = [
        ("/dns[.='c']", "c"),
        ("/dns[.='a']", "a"),
        ("/dns[.='b']", "b"),
    ];
    let e = success(render(
        &[r#"<dns xmlns="urn:ex314:dev">{/dns}</dns>"#],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:dns[.='a'] = a",
            "r1 Fusion /ex-dev:dns[.='b'] = b",
            "r1 Fusion /ex-dev:dns[.='c'] = c",
        ]
    );

    // Cible qui n'est pas une feuille-liste : la valeur du premier nœud (contrat §3.5).
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/dns}</description>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = a",
        ]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-09, NSO-TEMPLATE-CONTEXTE-01, NSO-TEMPLATE-CONTEXTE-02
#[test]
fn absolute_and_relative_paths() {
    let params = [
        ("/nom", "central"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='1']/adr", "10.1.1.1"),
        ("/ep[id='2']/ifnom", "eth2"),
        ("/ep[id='2']/adr", "10.2.2.2"),
        ("/ex-svc:serv[name='s2']/nom", "autre"),
    ];
    let e = success(render(
        &[
            FOREACH_EP,
            IF,
            "<name>{ifnom}</name>",
            "<description>{/nom}:{../nom}:{adr}</description>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/description = central:central:10.1.1.1",
            "r1 Fusion /ex-dev:interface[name='eth2']",
            "r1 Fusion /ex-dev:interface[name='eth2']/description = central:central:10.2.2.2",
        ]
    );

    // Un résultat hors du sous-arbre de la racine (ici une autre instance) est refusé.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{../s:serv[name='s2']/nom}</description>",
            "</interface>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::NodeUnknown { .. }));
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-SI-02, NSO-TEMPLATE-SI-03
#[test]
fn conditions_if_elif_else() {
    let params = [("/mtu", "1500"), ("/niveau", "0"), ("/vide", "")];
    let case: [(&str, bool); 10] = [
        ("/facultatif", false),
        ("string(/vide)", false),
        ("number(/niveau)", false),
        ("not(true())", false),
        ("number('abc')", false),
        ("/mtu", true),
        ("string(/mtu)", true),
        ("1", true),
        ("true()", true),
        ("/mtu > 1000", true),
    ];
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for (i, (condition, is_true)) in case.iter().enumerate() {
        lines.push(format!(
            "<?if {{{condition}}}?>{DNS}y{i}</dns><?else?>{DNS}n{i}</dns><?end?>"
        ));
        expected.push(format!("{}{i}", if *is_true { "y" } else { "n" }));
    }
    // Chaîne : le premier elif vrai gagne, le suivant (syntaxe invalide) n'est pas évalué.
    for (l, text) in [
        ("<?if {/facultatif}?>", ""),
        (DNS, "A</dns>"),
        ("<?elif {/mtu}?>", ""),
        (DNS, "B</dns>"),
        ("<?elif {/a/}?>", ""),
        (DNS, "C</dns>"),
        ("<?else?>", ""),
        (DNS, "D</dns>"),
        ("<?end?>", ""),
        ("<?if {/facultatif}?>", ""),
        (DNS, "E</dns>"),
        ("<?elif {not(true())}?>", ""),
        (DNS, "F</dns>"),
        ("<?else?>", ""),
        (DNS, "G</dns>"),
        ("<?end?>", ""),
    ] {
        lines.push(format!("{l}{text}"));
    }
    expected.push("B".to_owned());
    expected.push("G".to_owned());
    let e = success(render(&refs(&lines), &params));
    assert_eq!(texts(&e), expected);

    // Un elif atteint est évalué : son erreur de syntaxe est rendue.
    let e = error(render(
        &[
            "<?if {not(true())}?>",
            r#"<dns xmlns="urn:ex314:dev">A</dns>"#,
            "<?elif {/a/}?>",
            r#"<dns xmlns="urn:ex314:dev">C</dns>"#,
            "<?end?>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 8));
            assert!(matches!(*error, XPathError::Syntax { .. }));
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-BOUCLE-01, NSO-TEMPLATE-BOUCLE-02
#[test]
fn foreach_set_and_context() {
    // Insérées dans le désordre : l'ordre du document est 1, 2, 3.
    let params = [
        ("/ep[id='3']/ifnom", "eth3"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
    ];
    let e = success(render(
        &[
            FOREACH_EP,
            IF,
            "<name>{ifnom}</name>",
            "<description>{current()/id}</description>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/description = 1",
            "r1 Fusion /ex-dev:interface[name='eth2']",
            "r1 Fusion /ex-dev:interface[name='eth2']/description = 2",
            "r1 Fusion /ex-dev:interface[name='eth3']",
            "r1 Fusion /ex-dev:interface[name='eth3']/description = 3",
        ]
    );

    // Ensemble vide : le corps est ignoré, même une expression en erreur n'est pas évaluée.
    let e = success(render(
        &[
            "<?foreach {/ep[id='zz']}?>",
            IF,
            "<name>x</name>",
            "<mtu>{/a/}</mtu>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-BOUCLE-03
#[test]
fn foreach_union_and_refused_value() {
    let params = [
        ("/ep2[id='2']/ifnom", "eth2"),
        ("/ep[id='1']/ifnom", "eth1"),
    ];
    let e = success(render(
        &[
            "<?foreach {/ep | /ep2}?>",
            IF,
            "<name>{ifnom}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth2']",
        ]
    );

    let e = error(render(
        &[
            "<?foreach {1+1}?>",
            IF,
            "<name>x</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(6, 11));
            assert!(matches!(*error, XPathError::Type { .. }));
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-BOUCLE-05, NSO-TEMPLATE-BOUCLE-06, NSO-TEMPLATE-BOUCLE-07, NSO-TEMPLATE-BOUCLE-08
#[test]
fn loop_for_and_variables() {
    // Trois tours ; la variable nouvelle vit dans le tour ; le pas {$i + 1} s'écrit sans « .0 ».
    let e = success(render(
        &[
            "<?for i=0; {$i < 3}; i={$i + 1}?>",
            "<?set tmp = t{$i}?>",
            r#"<dns xmlns="urn:ex314:dev">{$tmp}-{$i}</dns>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert_eq!(texts(&e), ["t0-0", "t1-1", "t2-2"]);

    // La variable nouvelle est jetée à la fin de chaque tour.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<?for i=0; {$i < 2}; i={$i + 1}?>",
            "<?if {$i > 0}?>",
            "<description>{$tmp}</description>",
            "<?end?>",
            "<?set tmp = t?>",
            "<?end?>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(10, 14) && name == "tmp"),
        "VariableAbsente attendue : {e:?}"
    );

    // La variable du for est jetée à la sortie de la boucle.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<?for i=0; {$i < 2}; i={$i + 1}?>",
            "<mtu>{$i}</mtu>",
            "<?end?>",
            "<description>{$i}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(11, 14) && name == "i"),
        "VariableAbsente attendue : {e:?}"
    );

    // Conversion explicite pour comparer des variables chaînes comme des nombres.
    let e = success(render(
        &[
            "<?set x = 11?>",
            "<?set y = 9?>",
            "<?if {number($x) > $y}?>",
            r#"<dns xmlns="urn:ex314:dev">plus-grand</dns>"#,
            "<?else?>",
            r#"<dns xmlns="urn:ex314:dev">plus-petit</dns>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert_eq!(texts(&e), ["plus-grand"]);

    // Valeur d'un set : concaténation des nœuds, nombre et booléen en chaîne.
    let params = [
        ("/dns[.='a']", "a"),
        ("/dns[.='b']", "b"),
        ("/dns[.='c']", "c"),
    ];
    let e = success(render(
        &[
            "<?set l = {/dns}?>",
            "<?set n = {1 + 2}?>",
            "<?set b = {true()}?>",
            r#"<dns xmlns="urn:ex314:dev">{$l}-{$n}-{$b}</dns>"#,
        ],
        &params,
    ));
    assert_eq!(texts(&e), ["abc-3-true"]);
}

// exigence: NSO-TEMPLATE-INSTRUCTION-01
#[test]
fn set_variable_scope() {
    // Visible dans l'élément ; `set` l'emporte sur la variable du contexte.
    let d = view(&[]);
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<?set v = un?>",
        "<?set w = set?>",
        "<description>{$v}-{$w}</description>",
        "</interface>",
    ]);
    let e = success(launch(&t, &d, None, &[("w", "ctx")]));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = un-set",
        ]
    );

    // Hors de l'élément : absente.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<?set v = un?>",
            "<description>{$v}</description>",
            "</interface>",
            IF,
            "<name>eth1</name>",
            "<description>{$v}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(13, 14) && name == "v"),
        "VariableAbsente attendue : {e:?}"
    );

    // Une variable déjà définie est modifiée là où elle vit.
    let e = success(render(
        &[
            "<?set v = un?>",
            IF,
            "<name>eth0</name>",
            "<?set v = deux?>",
            "<description>{$v}</description>",
            "</interface>",
            IF,
            "<name>eth1</name>",
            "<description>{$v}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = deux",
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/description = deux",
        ]
    );
}

// exigence: NSO-TEMPLATE-INSTRUCTION-03, NSO-TEMPLATE-CONTEXTE-03
#[test]
fn change_root() {
    let params = [
        ("/mtu", "1500"),
        ("/nom", "central"),
        ("/ex-svc:serv[name='s2']/nom", "autre"),
    ];
    // Avant : la racine est l'instance, le chemin du datastore ne donne rien. Après : la racine est le
    // datastore. Fermée la balise parente, la racine redevient l'instance.
    let e = success(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/s:serv[name='s1']/nom}</description>",
            "<?set-root-node {/}?>",
            "<mtu>{/s:serv[name='s1']/mtu}</mtu>",
            "</interface>",
            IF,
            "<name>eth1</name>",
            "<mtu>{/s:serv[name='s1']/mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 1500",
            "r1 Fusion /ex-dev:interface[name='eth1']",
        ]
    );

    // Deux nœuds, puis zéro : EnsembleNonUnique.
    for (expr, n) in [("/s:serv", 2usize), ("/s:serv[name='zz']", 0)] {
        let instruction = format!("<?set-root-node {{{expr}}}?>");
        let e = error(render(&[instruction.as_str()], &params));
        assert!(
            matches!(&e, TemplateError::NonUniqueSet { position, instruction, found_all }
                if position == &pos(6, 1) && instruction == "set-root-node" && *found_all == n),
            "EnsembleNonUnique attendue : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-04, NSO-TEMPLATE-CONTEXTE-04
#[test]
fn change_context() {
    let params = [
        ("/nom", "central"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
    ];
    let e = success(render(
        &[
            "<?foreach {/ep[id='1']}?>",
            "<?set-context-node {..}?>",
            IF,
            "<name>{name}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(summary(&e), ["r1 Fusion /ex-dev:interface[name='central']"]);

    // Sans l'instruction, `name` est cherché dans l'entrée `ep` : rien.
    let e = success(render(
        &[
            "<?foreach {/ep[id='1']}?>",
            IF,
            "<name>{name}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert!(e.is_empty());

    for (expr, n) in [("/ep", 2usize), ("/ep[id='zz']", 0)] {
        let instruction = format!("<?set-context-node {{{expr}}}?>");
        let e = error(render(&[instruction.as_str()], &params));
        assert!(
            matches!(&e, TemplateError::NonUniqueSet { position, instruction, found_all }
                if position == &pos(6, 1) && instruction == "set-context-node" && *found_all == n),
            "EnsembleNonUnique attendue : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-08
#[test]
fn save_and_switch_context() {
    let params = [("/nom", "central"), ("/ep[id='1']/ifnom", "eth1")];
    // Contexte : sauvé dans un foreach, rétabli ensuite ; la table vit pour tout le template.
    let e = success(render(
        &[
            "<?save-context a?>",
            "<?foreach {/ep[id='1']}?>",
            "<?save-context b?>",
            "<?end?>",
            "<?switch-context b?>",
            IF,
            "<name>{ifnom}</name>",
            "</interface>",
            "<?switch-context a?>",
            IF,
            "<name>{name}</name>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='central']",
        ]
    );

    // Racine : `a` garde l'instance, `r` garde le datastore.
    let e = success(render(
        &[
            "<?save-context a?>",
            "<?set-root-node {/}?>",
            "<?save-context r?>",
            "<?switch-context a?>",
            IF,
            "<name>x1</name>",
            "<description>{/nom}</description>",
            "</interface>",
            "<?switch-context r?>",
            IF,
            "<name>x2</name>",
            "<description>{/s:serv[name='s1']/nom}</description>",
            "</interface>",
            "<?switch-context a?>",
            IF,
            "<name>x3</name>",
            "<description>{/s:serv[name='s1']/nom}</description>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='x1']",
            "r1 Fusion /ex-dev:interface[name='x1']/description = central",
            "r1 Fusion /ex-dev:interface[name='x2']",
            "r1 Fusion /ex-dev:interface[name='x2']/description = central",
            "r1 Fusion /ex-dev:interface[name='x3']",
        ]
    );

    let e = error(render(&["<?switch-context zz?>"], &params));
    assert!(
        matches!(&e, TemplateError::UnknownContext { position, name }
            if position == &pos(6, 1) && name == "zz"),
        "ContexteInconnu attendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-05, NSO-TEMPLATE-CONTEXTE-06, NSO-TEMPLATE-CONTEXTE-07
#[test]
fn list_key_set_changes_context() {
    let params = [
        ("/mtu", "1450"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='1']/mtu", "1400"),
        ("/ep[id='2']/ifnom", "eth2"),
        ("/ep[id='2']/mtu", "9000"),
        ("/ep[id='3']/ifnom", "eth3"),
        ("/ep[id='3']/mtu", "1500"),
    ];
    // Un nœud : le contexte devient son parent.
    let e = success(render(
        &[
            IF,
            "<name>{/ep[id='1']/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/mtu = 1400",
        ]
    );
    // Trois nœuds : une entrée par nœud, chacune avec son contexte (comme une boucle).
    let e = success(render(
        &[
            IF,
            "<name>{/ep/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='eth2']",
            "r1 Fusion /ex-dev:interface[name='eth2']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth3']",
            "r1 Fusion /ex-dev:interface[name='eth3']/mtu = 1500",
        ]
    );
    // Une valeur (string) : le contexte ne change pas, `mtu` est celui de l'instance.
    let e = success(render(
        &[
            IF,
            "<name>{string(/ep[id='1']/ifnom)}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/mtu = 1450",
        ]
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-05, NSO-TEMPLATE-CONTEXTE-06
#[test]
fn lists_with_multiple_keys() {
    let params = [
        ("/ep[id='a']/mtu", "10"),
        ("/ep[id='a']/adr", "x"),
        ("/ep[id='b']/mtu", "20"),
        ("/ep[id='b']/adr", "y"),
        ("/ep[id='c']/mtu", "30"),
        ("/ep[id='c']/adr", "z"),
    ];
    let acl = r#"<acl xmlns="urn:ex314:dev">"#;
    // Toutes les clés, dans n'importe quel ordre ; le chemin suit l'ordre du schéma.
    let e = success(render(
        &[
            acl,
            "<seq>10</seq>",
            "<groupe>g1</groupe>",
            "<texte>permit</texte>",
            "</acl>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']",
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']/texte = permit",
        ]
    );
    // Clé manquante.
    let e = error(render(&[acl, "<groupe>g1</groupe>", "</acl>"], &params));
    assert!(matches!(e, TemplateError::InvalidValue { .. }), "{e:?}");
    // Une seule clé donne plusieurs nœuds : une entrée par nœud, avec son contexte.
    let e = success(render(
        &[
            acl,
            "<groupe>{/ep/id}</groupe>",
            "<seq>5</seq>",
            "<texte>{adr}</texte>",
            "</acl>",
        ],
        &params,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:acl[groupe='a'][seq='5']",
            "r1 Fusion /ex-dev:acl[groupe='a'][seq='5']/texte = x",
            "r1 Fusion /ex-dev:acl[groupe='b'][seq='5']",
            "r1 Fusion /ex-dev:acl[groupe='b'][seq='5']/texte = y",
            "r1 Fusion /ex-dev:acl[groupe='c'][seq='5']",
            "r1 Fusion /ex-dev:acl[groupe='c'][seq='5']/texte = z",
        ]
    );
    // Deux clés à plusieurs nœuds : refusé (aucun produit cartésien).
    let e = error(render(
        &[
            acl,
            "<groupe>{/ep/id}</groupe>",
            "<seq>{/ep/mtu}</seq>",
            "</acl>",
        ],
        &params,
    ));
    assert!(matches!(e, TemplateError::InvalidValue { .. }), "{e:?}");
}

// exigence: NSO-TEMPLATE-INSTRUCTION-02
#[test]
fn copy_tree() {
    let params = [
        ("/ex-dev:interface[name='modele']/mtu", "1400"),
        ("/ex-dev:interface[name='modele']/description", "copie"),
        ("/ex-dev:interface[name='modele']/etiquette[.='b']", "b"),
        ("/ex-dev:interface[name='modele']/etiquette[.='a']", "a"),
        ("/ex-dev:interface[name='autre']/mtu", "9"),
        ("/ex-dev:bfd/delai", "300"),
        ("/ex-dev:regle[nom='x']/action", "permit"),
        ("/ex-dev:systeme/hostname", "srv"),
        ("/ex-dev:systeme/niveau", "3"),
    ];
    let do_copy = |source: &str| {
        let instruction = format!("<?copy-tree {{{source}}}?>");
        render(&["<?set-root-node {/}?>", instruction.as_str()], &params)
    };

    let e = success(do_copy("/d:interface[name='modele']"));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='modele']",
            "r1 Fusion /ex-dev:interface[name='modele']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='modele']/description = copie",
            "r1 Fusion /ex-dev:interface[name='modele']/etiquette[.='a'] = a",
            "r1 Fusion /ex-dev:interface[name='modele']/etiquette[.='b'] = b",
        ]
    );
    assert_eq!(values(&e)[1], Some(DataValue::Uint16(1400)));

    // Conteneur de présence : un effet ; conteneur sans présence : aucun.
    let e = success(do_copy("/d:bfd"));
    assert_eq!(
        summary(&e),
        ["r1 Fusion /ex-dev:bfd", "r1 Fusion /ex-dev:bfd/delai = 300"]
    );
    let e = success(do_copy("/d:systeme"));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:systeme/hostname = srv",
            "r1 Fusion /ex-dev:systeme/niveau = 3",
        ]
    );
    // Liste `ordered-by user` : insérée en dernier.
    let e = success(do_copy("/d:regle[nom='x']"));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:regle[nom='x'] @dernier",
            "r1 Fusion /ex-dev:regle[nom='x']/action = permit",
        ]
    );
    // Deux nœuds, puis zéro.
    for (source, n) in [("/d:interface", 2usize), ("/d:interface[name='zz']", 0)] {
        let e = error(do_copy(source));
        assert!(
            matches!(&e, TemplateError::NonUniqueSet { position, instruction, found_all }
                if position == &pos(7, 1) && instruction == "copy-tree" && *found_all == n),
            "EnsembleNonUnique attendue : {e:?}"
        );
    }
}

/// Config existante de `r1` : `eth0` avec un `mtu` et une `description`.
fn config_eth0() -> DevicesState {
    configs(&[
        ("r1", "/ex-dev:interface[name='eth0']/mtu", Some("1500")),
        (
            "r1",
            "/ex-dev:interface[name='eth0']/description",
            Some("ancien"),
        ),
    ])
}

// exigence: NSO-TEMPLATE-OPERATION-02, NSO-TEMPLATE-OPERATION-03, NSO-TEMPLATE-OPERATION-05, NSO-TEMPLATE-OPERATION-06
#[test]
fn operations_merge_replacement_creation_deletion() {
    let existing_entry = config_eth0();
    let entry = |op: &str, name: &str| {
        vec![
            format!(r#"<interface xmlns="urn:ex314:dev" tags="{op}">"#),
            format!("<name>{name}</name>"),
            "<mtu>9000</mtu>".to_owned(),
            "<actif>true</actif>".to_owned(),
            "</interface>".to_owned(),
        ]
    };

    // merge : ajoute au nœud présent.
    let l = entry("merge", "eth0");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth0']/actif = true",
        ]
    );
    // merge sur une config vide : crée.
    let e = success(render(&refs(&l), &[]));
    assert_eq!(summary(&e).len(), 3);
    assert_eq!(summary(&e)[0], "r1 Fusion /ex-dev:interface[name='eth0']");

    // replace : l'entrée est remplacée, ses enfants se comportent comme avec merge.
    let l = entry("replace", "eth0");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 Remplacement /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth0']/actif = true",
        ]
    );
    // replace d'un nœud absent : créé (l'opération de l'effet est libre).
    let e = success(render(&refs(&l), &[]));
    let lines = summary(&e);
    assert_eq!(lines.len(), 3);
    assert!(
        lines[0] == "r1 Remplacement /ex-dev:interface[name='eth0']"
            || lines[0] == "r1 Fusion /ex-dev:interface[name='eth0']",
        "{lines:?}"
    );

    // create : crée.
    let l = entry("create", "eth9");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 Creation /ex-dev:interface[name='eth9']",
            "r1 Fusion /ex-dev:interface[name='eth9']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth9']/actif = true",
        ]
    );

    // nocreate : seuls les nœuds présents reçoivent un effet (`active` est absent de la config).
    let l = entry("nocreate", "eth0");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert_eq!(
        summary(&e),
        [
            "r1 SansCreation /ex-dev:interface[name='eth0']",
            "r1 SansCreation /ex-dev:interface[name='eth0']/mtu = 9000",
        ]
    );
    // nocreate d'un nœud absent : aucun effet.
    let l = entry("nocreate", "eth9");
    let e = success(render_with(&refs(&l), &[], &existing_entry));
    assert!(e.is_empty());
    let e = success(render(&refs(&l), &[]));
    assert!(e.is_empty());

    // delete : un seul effet, les expressions des enfants ne sont pas évaluées.
    let e = success(render_with(
        &[
            r#"<interface xmlns="urn:ex314:dev" tags="delete">"#,
            "<name>eth0</name>",
            "<mtu>{/a/}</mtu>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        ["r1 Suppression /ex-dev:interface[name='eth0']"]
    );
    // delete d'une feuille.
    let e = success(render_with(
        &[
            IF,
            "<name>eth0</name>",
            r#"<description tags="delete"/>"#,
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Suppression /ex-dev:interface[name='eth0']/description",
        ]
    );
    assert_eq!(values(&e)[1], None);
}

// exigence: NSO-TEMPLATE-OPERATION-04
#[test]
fn creation_on_existing_entry_refused() {
    let existing_entry = config_eth0();
    // L'entrée existe : erreur à l'élément, aucun effet partiel.
    let e = error(render_with(
        &[
            IF,
            "<name>eth1</name>",
            "</interface>",
            r#"<interface xmlns="urn:ex314:dev" tags="create">"#,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    match e {
        TemplateError::ExistingCreation { position, path } => {
            assert_eq!(position, pos(9, 1));
            assert_eq!(path.to_string(), "/ex-dev:interface[name='eth0']");
        }
        other => panic!("CreationExistante attendue : {other:?}"),
    }
    // Une feuille existante aussi.
    let e = error(render_with(
        &[
            IF,
            "<name>eth0</name>",
            r#"<mtu tags="create">1400</mtu>"#,
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    match e {
        TemplateError::ExistingCreation { position, path } => {
            assert_eq!(position, pos(8, 1));
            assert_eq!(path.to_string(), "/ex-dev:interface[name='eth0']/mtu");
        }
        other => panic!("CreationExistante attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-OPERATION-04, NSO-TEMPLATE-OPERATION-05, NSO-TEMPLATE-OPERATION-06
#[test]
fn overlay_view_create_and_nocreate() {
    const CREATE: &str = r#"<interface xmlns="urn:ex314:dev" tags="create">"#;
    const NOCREATE: &str = r#"<interface xmlns="urn:ex314:dev" tags="nocreate">"#;
    const DELETE: &str = r#"<interface xmlns="urn:ex314:dev" tags="delete">"#;

    // Deux create du même nœud dans le même template.
    let e = error(render(
        &[
            CREATE,
            "<name>eth7</name>",
            "</interface>",
            CREATE,
            "<name>eth7</name>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::ExistingCreation { position, .. } if position == &pos(9, 1)),
        "CreationExistante attendue : {e:?}"
    );

    // nocreate voit le nœud créé plus haut.
    let e = success(render(
        &[
            CREATE,
            "<name>eth7</name>",
            "<mtu>1400</mtu>",
            "</interface>",
            NOCREATE,
            "<name>eth7</name>",
            "<mtu>1500</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Creation /ex-dev:interface[name='eth7']",
            "r1 Fusion /ex-dev:interface[name='eth7']/mtu = 1400",
            "r1 SansCreation /ex-dev:interface[name='eth7']",
            "r1 SansCreation /ex-dev:interface[name='eth7']/mtu = 1500",
        ]
    );

    // nocreate ne voit plus un nœud supprimé plus haut ; create peut le recréer.
    let existing_entry = config_eth0();
    let e = success(render_with(
        &[
            DELETE,
            "<name>eth0</name>",
            "</interface>",
            NOCREATE,
            "<name>eth0</name>",
            "<mtu>1</mtu>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        ["r1 Suppression /ex-dev:interface[name='eth0']"]
    );
    let e = success(render_with(
        &[
            DELETE,
            "<name>eth0</name>",
            "</interface>",
            CREATE,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Suppression /ex-dev:interface[name='eth0']",
            "r1 Creation /ex-dev:interface[name='eth0']",
        ]
    );
}

/// Les cinq nœuds du modèle `bfd`, pour les règles d'héritage : (chemin, valeur).
const BFD: [(&str, Option<&str>); 5] = [
    ("/ex-dev:bfd", None),
    ("/ex-dev:bfd/delai", Some("200")),
    ("/ex-dev:bfd/mode", Some("m")),
    ("/ex-dev:bfd/reglage", None),
    ("/ex-dev:bfd/reglage/pas", Some("6")),
];

/// Les lignes attendues pour le modèle `bfd` : une opération par nœud (`None` : pas d'effet).
fn bfd_expected(ops: [Option<&str>; 5]) -> Vec<String> {
    let mut v = Vec::new();
    for ((path, value), op) in BFD.iter().zip(ops) {
        if let Some(op) = op {
            let value = value.map(|x| format!(" = {x}")).unwrap_or_default();
            v.push(format!("r1 {op} {path}{value}"));
        }
    }
    v
}

/// Template `bfd` avec les attributs donnés sur le premier élément.
fn bfd_lines(attributes: &str) -> Vec<String> {
    vec![
        format!(r#"<bfd xmlns="urn:ex314:dev" {attributes}>"#),
        "<delai>200</delai>".to_owned(),
        "<mode>m</mode>".to_owned(),
        "<reglage>".to_owned(),
        "<pas>6</pas>".to_owned(),
        "</reglage>".to_owned(),
        "</bfd>".to_owned(),
    ]
}

// exigence: NSO-TEMPLATE-OPERATION-07, NSO-TEMPLATE-OPERATION-08, NSO-TEMPLATE-OPERATION-09, NSO-TEMPLATE-OPERATION-10, NSO-TEMPLATE-OPERATION-11, NSO-TEMPLATE-OPERATION-12
#[test]
fn inheritance_of_operations() {
    // `bfd/timeout` et `bfd/setting/step` existent, `bfd/mode` est absent.
    let existing_entry = configs(&[
        ("r1", "/ex-dev:bfd/delai", Some("100")),
        ("r1", "/ex-dev:bfd/reglage/pas", Some("5")),
    ]);
    let (f, r, s) = (Some("Fusion"), Some("Remplacement"), Some("SansCreation"));
    let case: [(&str, [Option<&str>; 5]); 8] = [
        // nocreate est hérité à tous les niveaux et ne crée pas `mode`.
        (r#"tags="nocreate""#, [s, s, None, s, s]),
        // merge est hérité.
        (r#"tags="merge""#, [f, f, f, f, f]),
        // replace ne se transmet pas.
        (r#"tags="replace""#, [r, f, f, f, f]),
        // replace avec inherit="true" se transmet à tous les niveaux.
        (r#"tags="replace" inherit="true""#, [r, r, r, r, r]),
        // child-tags fixe l'opération des enfants.
        (r#"tags="nocreate" child-tags="merge""#, [s, f, f, f, f]),
        // inherit="false" : les enfants reçoivent merge.
        (r#"tags="nocreate" inherit="false""#, [s, f, f, f, f]),
        // child-tags l'emporte sur inherit.
        (
            r#"tags="replace" inherit="true" child-tags="nocreate""#,
            [r, s, None, s, s],
        ),
        // child-tags sans tags : le parent garde merge, les enfants nocreate.
        (r#"child-tags="nocreate""#, [f, s, None, s, s]),
    ];
    for (attributes, ops) in case {
        let l = bfd_lines(attributes);
        let e = success(render_with(&refs(&l), &[], &existing_entry));
        assert_eq!(summary(&e), bfd_expected(ops), "attributs {attributes}");
    }

    // create ne se transmet pas aux enfants (config vide, bfd absent).
    let l = bfd_lines(r#"tags="create""#);
    let e = success(render(&refs(&l), &[]));
    assert_eq!(
        summary(&e),
        bfd_expected([Some("Creation"), f, f, f, f]),
        "create"
    );

    // create avec child-tags="nocreate" : les enfants absents ne sont pas créés, jusqu'à tags="merge".
    let e = success(render(
        &[
            r#"<bfd xmlns="urn:ex314:dev" tags="create" child-tags="nocreate">"#,
            "<delai>200</delai>",
            r#"<reglage tags="merge">"#,
            "<pas>6</pas>",
            "</reglage>",
            "</bfd>",
        ],
        &[],
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 Creation /ex-dev:bfd",
            "r1 Fusion /ex-dev:bfd/reglage",
            "r1 Fusion /ex-dev:bfd/reglage/pas = 6",
        ]
    );

    // inherit="false" sur un élément sans tags : lui garde l'opération héritée, ses enfants merge.
    let e = success(render_with(
        &[
            r#"<bfd xmlns="urn:ex314:dev" tags="nocreate">"#,
            r#"<reglage inherit="false">"#,
            "<pas>6</pas>",
            "</reglage>",
            "</bfd>",
        ],
        &[],
        &existing_entry,
    ));
    assert_eq!(
        summary(&e),
        [
            "r1 SansCreation /ex-dev:bfd",
            "r1 SansCreation /ex-dev:bfd/reglage",
            "r1 Fusion /ex-dev:bfd/reglage/pas = 6",
        ]
    );
}

// exigence: NSO-TEMPLATE-ORDRE-01, NSO-TEMPLATE-ORDRE-03, NSO-TEMPLATE-ORDRE-05, NSO-TEMPLATE-ORDRE-06
#[test]
fn order_insert_and_guard() {
    let existing_entry = configs(&[
        ("r1", "/ex-dev:regle[nom='a']", None),
        ("r1", "/ex-dev:regle[nom='b']", None),
        ("r1", "/ex-dev:regle[nom='c']", None),
        ("r1", "/ex-dev:serveur[.='s1']", Some("s1")),
        ("r1", "/ex-dev:serveur[.='s2']", Some("s2")),
    ]);
    // Le guard `{/dns}` désigne deux nœuds : a puis c (ordre du document).
    let params = [("/dns[.='c']", "c"), ("/dns[.='a']", "a")];
    let rule = |attributes: &str, name: &str| -> Vec<String> {
        let l = [
            format!(r#"<regle xmlns="urn:ex314:dev" {attributes}>"#),
            format!("<nom>{name}</nom>"),
            "</regle>".to_owned(),
        ];
        let d = view(&params);
        let t = read_on(&refs(&l));
        summary(&success(launch(&t, &d, Some(&existing_entry), &[("G", "b")])))
    };

    assert_eq!(
        rule(r#"insert="first""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @premier"]
    );
    assert_eq!(
        rule(r#"insert="last""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @dernier"]
    );
    assert_eq!(
        rule(r#"insert="before" value="b""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @avant regle[nom='b']"]
    );
    assert_eq!(
        rule(r#"insert="after" value="b""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @apres regle[nom='b']"]
    );
    // Sans garde, une entrée déjà bien placée est quand même replacée.
    assert_eq!(
        rule(r#"insert="first""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a'] @premier"]
    );
    // Garde littérale : `a` est avant `b` (satisfaite, aucun déplacement) ; `c` ne l'est pas.
    assert_eq!(
        rule(r#"insert="first" guard="b""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a']"]
    );
    assert_eq!(
        rule(r#"insert="first" guard="b""#, "c"),
        ["r1 Fusion /ex-dev:regle[nom='c'] @premier"]
    );
    // Garde absente de la config : contrainte non satisfaite.
    assert_eq!(
        rule(r#"insert="first" guard="zz""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a'] @premier"]
    );
    // last : après la garde.
    assert_eq!(
        rule(r#"insert="last" guard="a""#, "c"),
        ["r1 Fusion /ex-dev:regle[nom='c']"]
    );
    assert_eq!(
        rule(r#"insert="last" guard="b""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a'] @dernier"]
    );
    // after : après `value` et avant la garde ; before : après la garde et avant `value`.
    assert_eq!(
        rule(r#"insert="after" value="a" guard="c""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b']"]
    );
    assert_eq!(
        rule(r#"insert="before" value="c" guard="a""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b']"]
    );
    assert_eq!(
        rule(r#"insert="after" value="c" guard="c""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b'] @apres regle[nom='c']"]
    );
    // Garde donnée par une expression (variable `G` = b).
    assert_eq!(
        rule(r#"insert="first" guard="{$G}""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a']"]
    );
    // Garde qui désigne deux nœuds (a, c) : seul le premier compte ; `b` n'est pas avant `a`.
    assert_eq!(
        rule(r#"insert="first" guard="{/dns}""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b'] @premier"]
    );

    // Feuille-liste `ordered-by user`.
    let server = |attributes: &str| -> Vec<String> {
        let l = [format!(
            r#"<serveur xmlns="urn:ex314:dev" {attributes}>s9</serveur>"#
        )];
        let d = view(&[]);
        let t = read_on(&refs(&l));
        summary(&success(launch(&t, &d, Some(&existing_entry), &[])))
    };
    assert_eq!(
        server(r#"insert="first""#),
        ["r1 Fusion /ex-dev:serveur[.='s9'] = s9 @premier"]
    );
    assert_eq!(
        server(r#"insert="after" value="s2""#),
        ["r1 Fusion /ex-dev:serveur[.='s9'] = s9 @apres serveur[.='s2']"]
    );

    // `insert` sur une liste qui n'est pas `ordered-by user` : refusé.
    let e = error(render(
        &[
            r#"<interface xmlns="urn:ex314:dev" insert="first">"#,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::InvalidAttribute { name, .. } if name == "insert"),
        "AttributInvalide attendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03, NSO-TEMPLATE-FONCTION-04
#[test]
fn nso_functions_sort_by_compare_max_min() {
    let mut names: Vec<&str> = nso_functions().iter().map(|(n, _)| *n).collect();
    names.sort_unstable();
    assert_eq!(names, ["compare", "max", "min", "sort-by"]);

    let params = [
        ("/chiffre[.='30']", "30"),
        ("/chiffre[.='5']", "5"),
        ("/chiffre[.='100']", "100"),
        ("/mot[.='pomme']", "pomme"),
        ("/mot[.='abricot']", "abricot"),
        ("/ep[id='a']/ifnom", "zeta"),
        ("/ep[id='b']/ifnom", "alpha"),
        ("/ep[id='c']/ifnom", "mid"),
        ("/ep[id='d']/ifnom", "alpha"),
    ];
    let case: [(&str, &str, &str); 13] = [
        ("a", "max(/chiffre)", "100"),
        ("b", "min(/chiffre)", "5"),
        ("c", "max(/facultatif)", "NaN"),
        ("d", "max(/mot)", "NaN"),
        ("e", "compare(2, 2)", "0"),
        ("f", "compare(3, 2)", "1"),
        ("g", "compare('9', '11')", "-1"),
        ("h", "compare('b', 'a')", "1"),
        ("i", "compare('abc', 'abd')", "-1"),
        // croissant et stable : parmi les deux `alpha`, `b` précède `d` dans le document.
        ("j", "string(sort-by(/ep/id, '../ifnom'))", "b"),
        ("k", "string(sort-by(/ep/ifnom, '.'))", "alpha"),
        ("l", "count(sort-by(/ep, 'ifnom'))", "4"),
        ("m", "count(sort-by(/facultatif, '.'))", "0"),
    ];
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for (label, expression, outcome) in case {
        lines.push(format!(
            "{DNS}{{concat('{label}=', {expression})}}</dns>"
        ));
        expected.push(format!("{label}={outcome}"));
    }
    let e = success(render(&refs(&lines), &params));
    assert_eq!(texts(&e), expected);

    // Mauvaise arité.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{max()}</description>",
            "</interface>",
        ],
        &params,
    ));
    match e {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::Type { .. }));
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-FONCTION-01, NSO-TEMPLATE-FONCTION-02, NSO-TEMPLATE-FONCTION-03, NSO-TEMPLATE-FONCTION-05
#[test]
fn standard_functions_in_template() {
    let params = [
        ("/nom", "central"),
        ("/mtu", "1450"),
        ("/adresse", "10.0.0.1/24"),
        ("/cible", "b"),
        ("/chiffre[.='30']", "30"),
        ("/chiffre[.='5']", "5"),
        ("/chiffre[.='100']", "100"),
        ("/ep[id='a']/ifnom", "zeta"),
        ("/ep[id='b']/ifnom", "alpha"),
        ("/ep[id='c']/ifnom", "mid"),
    ];
    let case: [(&str, &str, &str); 13] = [
        ("a", "count(/chiffre)", "3"),
        ("b", "sum(/chiffre)", "135"),
        ("c", "current()/nom", "central"),
        ("d", "deref(/cible)/../ifnom", "alpha"),
        ("e", "/ep[position() = last()]/id", "c"),
        ("f", "not(/facultatif)", "true"),
        ("g", "string(1.5)", "1.5"),
        ("h", "number('12')", "12"),
        ("i", "boolean(/mtu)", "true"),
        ("j", "boolean('')", "false"),
        ("k", "concat('a', /nom, 'z')", "acentralz"),
        ("l", "contains(/nom, 'ent')", "true"),
        ("m", "substring-before(/adresse, '/')", "10.0.0.1"),
    ];
    let mut lines: Vec<String> = Vec::new();
    let mut expected: Vec<String> = Vec::new();
    for (label, expression, outcome) in case {
        lines.push(format!(
            "{DNS}{{concat('{label}=', {expression})}}</dns>"
        ));
        expected.push(format!("{label}={outcome}"));
    }
    let e = success(render(&refs(&lines), &params));
    assert_eq!(texts(&e), expected);
}

// exigence: NSO-TEMPLATE-NAMESPACE-01, NSO-TEMPLATE-NAMESPACE-02, NSO-SERVICE-MULTI-03
#[test]
fn namespace_ignored_or_unknown() {
    // `example-dev2` n'est connu que de r2 : ignoré pour r1, appliqué à r2.
    let d = view(&[]);
    let t = read_doc(&[
        ROOT,
        DEVICES,
        "<device>",
        "<name>r1</name>",
        "<config>",
        r#"<extra xmlns="urn:ex314:dev2"><valeur>v</valeur></extra>"#,
        r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
        "</config>",
        "</device>",
        "<device>",
        "<name>r2</name>",
        "<config>",
        r#"<extra xmlns="urn:ex314:dev2"><valeur>v</valeur></extra>"#,
        "</config>",
        "</device>",
        "</devices>",
        END,
    ]);
    let e = success(launch(&t, &d, None, &[]));
    assert_eq!(
        summary(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r2 Fusion /ex-dev2:extra/valeur = v",
        ]
    );

    // Espace connu d'aucun équipement : refusé avant tout effet, même dans une branche non prise.
    let e = error(render(
        &[
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "<?if {not(true())}?>",
            r#"<inconnu xmlns="urn:ex314:rien"><x>1</x></inconnu>"#,
            "<?end?>",
        ],
        &[],
    ));
    match e {
        TemplateError::UnknownNamespace { position, space } => {
            assert_eq!(position, pos(8, 1));
            assert_eq!(space, "urn:ex314:rien");
        }
        other => panic!("EspaceDeNomsInconnu attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-OPERATION-05, NSO-SERVICE-MULTI-03
#[test]
fn unknown_device_and_no_create() {
    let body = |opening: &'static str| {
        doc(&[
            ROOT,
            DEVICES,
            opening,
            "<name>zz9</name>",
            "<config>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "</config>",
            "</device>",
            "</devices>",
            END,
        ])
    };
    let d = view(&[]);
    let e = error(launch(&read("t.xml", &body("<device>")), &d, None, &[]));
    assert!(
        matches!(&e, TemplateError::UnknownDevice { position, device }
            if position == &pos(3, 1) && device == "zz9"),
        "EquipementInconnu attendue : {e:?}"
    );
    let e = success(launch(
        &read("t.xml", &body(r#"<device tags="nocreate">"#)),
        &d,
        None,
        &[],
    ));
    assert!(e.is_empty());
}

// exigence: NSO-TEMPLATE-NAMESPACE-02, BRIEF-TEST-1
#[test]
fn nodes_out_of_config_or_schema() {
    let d = view(&[]);
    let case: [(&[&str], u32); 3] = [
        // Un élément de premier niveau autre que `devices`.
        (&[ROOT, r#"<autre xmlns="urn:ex314:dev"/>"#, END], 2),
        // Un enfant de `devices` autre que `device`.
        (&[ROOT, DEVICES, "<autre/>", "</devices>", END], 3),
        // Un enfant de `device` autre que `name` et `config`, dans une branche qui ne serait pas prise.
        (
            &[
                ROOT,
                DEVICES,
                "<device>",
                "<name>r1</name>",
                "<?if {not(true())}?>",
                "<extra/>",
                "<?end?>",
                "<config/>",
                "</device>",
                "</devices>",
                END,
            ],
            6,
        ),
    ];
    for (lines, ligne_attendue) in case {
        let e = error(launch(&read_doc(lines), &d, None, &[]));
        assert!(
            matches!(&e, TemplateError::NodeUnknown { position, .. }
                if position == &pos(ligne_attendue, 1)),
            "NoeudInconnu attendue à la ligne {ligne_attendue} : {e:?}"
        );
    }
    // Un nœud absent du schéma de l'équipement.
    let e = error(render(
        &[
            IF,
            "<name>eth0</name>",
            "<inexistant>1</inexistant>",
            "</interface>",
        ],
        &[],
    ));
    match e {
        TemplateError::NodeUnknown { position, path } => {
            assert_eq!(position, pos(8, 1));
            assert!(path.contains("inexistant"), "{path}");
        }
        other => panic!("NoeudInconnu attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-SI-05
#[test]
fn if_ned_id_unsupported() {
    let e = error(render(
        &[
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "<?if-ned-id ex-dev:alpha?>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth1</name></interface>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::InstructionNotSupported { position, name }
            if position == &pos(7, 1) && name == "if-ned-id"),
        "InstructionNonSupportee attendue : {e:?}"
    );
    let e = error(render(
        &[
            "<?if-ned-id-match ^ex.*?>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth1</name></interface>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, TemplateError::InstructionNotSupported { name, .. } if name == "if-ned-id-match"),
        "InstructionNonSupportee attendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-SI-05, BRIEF-TEST-1
#[test]
fn cbtype_unsupported() {
    let d = view(&[]);
    let t = read_doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" cbtype="pre-modification">"#,
        END,
    ]);
    let e = error(launch(&t, &d, None, &[]));
    assert!(
        matches!(&e, TemplateError::InstructionNotSupported { name, .. } if name == "cbtype"),
        "InstructionNonSupportee attendue : {e:?}"
    );
}

// exigence: RFC7950-6.4-MUST-2, RFC7950-6.4-MUST-3
#[test]
fn xpath_template_errors() {
    let evaluate = |expression: &str| {
        let value = format!("<description>{{{expression}}}</description>");
        error(render(
            &[IF, "<name>eth0</name>", value.as_str(), "</interface>"],
            &[],
        ))
    };
    // Syntaxe.
    match evaluate("/a/") {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::Syntax { .. }));
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
    // Préfixe inconnu.
    match evaluate("x:a") {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(
                matches!(&*error, XPathError::UnknownPrefix { path_prefix } if path_prefix == "x"),
                "{error:?}"
            );
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
    // Variable absente : l'erreur propre de `TemplateError`.
    let e = evaluate("$absente");
    assert!(
        matches!(&e, TemplateError::AbsentVariable { position, name }
            if position == &pos(8, 14) && name == "absente"),
        "VariableAbsente attendue : {e:?}"
    );
    // Type incompatible.
    match evaluate("count(1)") {
        TemplateError::ExpressionXPath { position, error } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*error, XPathError::Type { .. }));
        }
        other => panic!("ExpressionXPath attendue : {other:?}"),
    }
}

// exigence: NSO-TEMPLATE-DEBUG-01, BRIEF-TRACE-1
#[test]
fn trace_debug_template() {
    let d = view(&[("/nom", "central"), ("/mtu", "1500")]);
    let t = read_on(&[
        IF,
        "<name>eth0</name>",
        "<description>{string(/nom)}</description>",
        "<mtu>{/mtu}</mtu>",
        "</interface>",
    ]);
    let context = TemplateContext::new(&d, instance(&d), fleet()).with_trace(true);
    let with = success(t.apply(&context));
    let trace = with.trace();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0].position, pos(8, 14));
    assert_eq!(trace[0].expression, "string(/nom)");
    assert_eq!(trace[0].outcome, "central");
    assert_eq!(trace[0].context_node, instance(&d));
    assert_eq!(trace[0].operation, Some(OperationTemplate::Merge));
    assert_eq!(trace[1].position, pos(9, 6));
    assert_eq!(trace[1].expression, "/mtu");
    assert_eq!(trace[1].outcome, "/ex-svc:serv[name='s1']/mtu");
    assert_eq!(trace[1].context_node, instance(&d));
    assert_eq!(trace[1].operation, Some(OperationTemplate::Merge));

    // Sans trace : vide, et mêmes effets.
    let without = success(launch(&t, &d, None, &[]));
    assert!(without.trace().is_empty());
    assert_eq!(without.effects(), with.effects());
}

// exigence: NSO-TEMPLATE-BOUCLE-01, BRIEF-TEST-1
#[test]
fn limits_depth_and_iterations() {
    let limits = |depth, iterations, effects| TemplateLimits {
        depth,
        iterations,
        effects,
    };
    let apply = |t: &Template, d: &DataTree, l: TemplateLimits| {
        let c = TemplateContext::new(d, instance(d), fleet()).with_limits(l);
        t.apply(&c)
    };

    // foreach sur 10 éléments.
    let mut params: Vec<(String, String)> = Vec::new();
    for i in 0..10 {
        params.push((format!("/ep[id='e{i}']/ifnom"), format!("n{i}")));
    }
    let p: Vec<(&str, &str)> = params
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let d = view(&p);
    let t = read_on(&[
        FOREACH_EP,
        r#"<dns xmlns="urn:ex314:dev">{id}</dns>"#,
        "<?end?>",
    ]);
    let e = error(apply(&t, &d, limits(64, 5, 1_000)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Iterations),
        "{e:?}"
    );
    let e = success(apply(&t, &d, limits(64, 10, 1_000)));
    assert_eq!(e.effects().len(), 10);

    // foreach (3 tours) qui contient un for (3 tours) : 12 tours en tout.
    let d = view(&[
        ("/ep[id='a']/ifnom", "x"),
        ("/ep[id='b']/ifnom", "y"),
        ("/ep[id='c']/ifnom", "z"),
    ]);
    let t = read_on(&[
        FOREACH_EP,
        "<?for i=0; {$i < 3}; i={$i + 1}?>",
        r#"<dns xmlns="urn:ex314:dev">{id}-{$i}</dns>"#,
        "<?end?>",
        "<?end?>",
    ]);
    let e = success(apply(&t, &d, limits(64, 12, 1_000)));
    assert_eq!(e.effects().len(), 9);
    let e = error(apply(&t, &d, limits(64, 11, 1_000)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Iterations),
        "{e:?}"
    );

    // Profondeur et nombre d'effets.
    let d = view(&[]);
    let t = read_on(&bfd_refs());
    let e = error(apply(&t, &d, limits(1, 100, 1_000)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Depth),
        "{e:?}"
    );
    let e = error(apply(&t, &d, limits(64, 100, 3)));
    assert!(
        matches!(&e, TemplateError::LimitExceeded { limit, .. } if *limit == TemplateLimit::Effects),
        "{e:?}"
    );
    let e = success(apply(&t, &d, limits(64, 100, 5)));
    assert_eq!(e.effects().len(), 5);
}

/// Le template `bfd` sans attribut (5 effets), sous forme de `&str`.
fn bfd_refs() -> Vec<&'static str> {
    vec![
        r#"<bfd xmlns="urn:ex314:dev">"#,
        "<delai>200</delai>",
        "<mode>m</mode>",
        "<reglage>",
        "<pas>6</pas>",
        "</reglage>",
        "</bfd>",
    ]
}

// ---------------------------------------------------------------------------------------------
// Propriétés
// ---------------------------------------------------------------------------------------------

/// Entrées `ep` engendrées : id -> (nom d'interface, mtu).
fn eps_strategy() -> impl Strategy<Value = BTreeMap<String, (String, u16)>> {
    prop::collection::btree_map("[a-z]{1,3}", ("[a-z]{1,5}", 1u16..60000), 0..=12)
}

/// Les entrées sous forme de liste (ordre des ids).
fn as_vec(m: &BTreeMap<String, (String, u16)>) -> Vec<(String, String, u16)> {
    m.iter()
        .map(|(id, (name, mtu))| (id.clone(), name.clone(), *mtu))
        .collect()
}

/// Vue de données avec les entrées `ep` insérées dans l'ordre donné.
fn data_eps(eps: &[(String, String, u16)]) -> DataTree {
    let mut d = view(&[]);
    for (id, name, mtu) in eps {
        set(&mut d, &format!("{S1}/ep[id='{id}']/ifnom"), name);
        set(&mut d, &format!("{S1}/ep[id='{id}']/mtu"), &mtu.to_string());
    }
    d
}

/// Applique un corps ; l'erreur est rendue en texte pour `proptest`.
fn effects_of(
    body: &[&str],
    d: &DataTree,
    variables: &[(&str, &str)],
) -> Result<Vec<DeviceEffect>, TestCaseError> {
    match launch(&read_on(body), d, None, variables) {
        Ok(e) => Ok(e.effects().to_vec()),
        Err(e) => Err(TestCaseError::fail(format!("{e:?}"))),
    }
}

/// Quatre templates de forme différente pour le déterminisme.
const MODELS: [&[&str]; 4] = [
    &BODY_EP,
    &[
        FOREACH_EP,
        IF,
        "<name>{ifnom}</name>",
        "<?if {mtu > 1500}?>",
        "<description>grand</description>",
        "<?else?>",
        "<description>petit</description>",
        "<?end?>",
        "</interface>",
        "<?end?>",
    ],
    &[
        "<?for i=0; {$i < count(/ep)}; i={$i + 1}?>",
        r#"<dns xmlns="urn:ex314:dev">n{$i}</dns>"#,
        "<?end?>",
    ],
    &[
        FOREACH_EP,
        "<?set v = {id}-{mtu}?>",
        r#"<dns xmlns="urn:ex314:dev">{$v}</dns>"#,
        "<?end?>",
    ],
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-VALEUR-02
    #[test]
    fn prop_determinisme_evaluation(eps in eps_strategy(), model in 0usize..4) {
        let d = data_eps(&as_vec(&eps));
        let t = read_on(MODELS[model]);
        let first_one = launch(&t, &d, None, &[]);
        let second = launch(&t, &d, None, &[]);
        prop_assert!(first_one.is_ok(), "{first_one:?}");
        prop_assert_eq!(first_one, second);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-BOUCLE-01
    #[test]
    fn prop_foreach_equivalence_iteration(eps in eps_strategy()) {
        let order = as_vec(&eps);
        let d = data_eps(&order);
        let global = effects_of(&BODY_EP, &d, &[])?;
        let mut unitaires: Vec<DeviceEffect> = Vec::new();
        for (id, _, _) in &order {
            let foreach = format!("<?foreach {{/ep[id='{id}']}}?>");
            let body = [foreach.as_str(), IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>"];
            unitaires.extend(effects_of(&body, &d, &[])?);
        }
        prop_assert_eq!(global, unitaires);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-VALEUR-08
    #[test]
    fn prop_ensemble_vide_neutre(eps in eps_strategy(), variant in 0usize..4) {
        let d = data_eps(&as_vec(&eps));
        let empty = [("V", "")];
        let base = effects_of(&BODY_EP, &d, &empty)?;
        let modified: Vec<&str> = match variant {
            0 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "<description>{/facultatif}</description>", "</interface>", "<?end?>"],
            1 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>", "<?if {/facultatif}?>", r#"<dns xmlns="urn:ex314:dev">zz</dns>"#, "<?end?>"],
            2 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>", "<?foreach {/ep[id='0']}?>", r#"<dns xmlns="urn:ex314:dev">yy</dns>"#, "<?end?>"],
            _ => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "<description>{$V}</description>", "</interface>", "<?end?>"],
        };
        let with = effects_of(&modified, &d, &empty)?;
        prop_assert_eq!(base, with);
    }
}

/// Liste d'entrées `ep` : (id, nom d'interface, mtu).
type EpsList = Vec<(String, String, u16)>;

/// Entrées `ep` et la même liste dans un autre ordre d'insertion.
fn eps_and_mix() -> impl Strategy<Value = (EpsList, EpsList)> {
    eps_strategy().prop_flat_map(|m| {
        let v = as_vec(&m);
        (Just(v.clone()), Just(v).prop_shuffle())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-BOUCLE-01
    #[test]
    fn prop_ordre_des_effets_stable((sorted_list, melangees) in eps_and_mix()) {
        let a = effects_of(&BODY_EP, &data_eps(&sorted_list), &[])?;
        let b = effects_of(&BODY_EP, &data_eps(&melangees), &[])?;
        prop_assert_eq!(&a, &b);
        // L'ordre est celui du document : les ids croissent, quel que soit l'ordre d'insertion.
        let mut expected: Vec<String> = Vec::new();
        for (_, name, mtu) in &sorted_list {
            expected.push(format!("r1 Fusion /ex-dev:interface[name='{name}']"));
            expected.push(format!("r1 Fusion /ex-dev:interface[name='{name}']/mtu = {mtu}"));
        }
        let obtained: Vec<String> = a.iter().filter(|x| !is_key(&x.path)).map(line).collect();
        prop_assert_eq!(obtained, expected);
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-06, NSO-TEMPLATE-OPERATION-06
#[test]
fn list_key_without_own_effect() {
    // Aucun filtrage : une feuille clé n'a jamais d'effet propre (contrat §3.6), ni statique, ni donnée
    // par un ensemble de nœuds à plusieurs éléments.
    let params = [
        ("/ep[id='a']/ifnom", "ifa"),
        ("/ep[id='a']/mtu", "1400"),
        ("/ep[id='b']/ifnom", "ifb"),
        ("/ep[id='b']/mtu", "9000"),
    ];
    let e = success(render(
        &[
            IF,
            "<name>{/ep/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    let lines: Vec<String> = e.effects().iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "r1 Fusion /ex-dev:interface[name='ifa']",
            "r1 Fusion /ex-dev:interface[name='ifa']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='ifb']",
            "r1 Fusion /ex-dev:interface[name='ifb']/mtu = 9000",
        ]
    );
    let e = success(render(
        &[IF, "<name>eth0</name>", "<mtu>1500</mtu>", "</interface>"],
        &[],
    ));
    let lines: Vec<String> = e.effects().iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 1500",
        ]
    );
    // Listes à plusieurs clés : aucun effet pour `group` ni `seq`.
    let e = success(render(
        &[
            r#"<acl xmlns="urn:ex314:dev">"#,
            "<groupe>g1</groupe>",
            "<seq>10</seq>",
            "<texte>t</texte>",
            "</acl>",
        ],
        &[],
    ));
    let lines: Vec<String> = e.effects().iter().map(line).collect();
    assert_eq!(
        lines,
        [
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']",
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']/texte = t",
        ]
    );
}

/// Borne large du test de coût (build de test) : un code linéaire passe, un code quadratique non.
const COST_BOUND: std::time::Duration = std::time::Duration::from_secs(10);

// exigence: BRIEF-PERF-4, BRIEF-TEST-1
#[test]
fn cost_foreach_20000_turns_with_create() {
    let mut d = view(&[]);
    for i in 0..20_000 {
        set(&mut d, &format!("{S1}/ep[id='e{i:05}']/ifnom"), "x");
    }
    let t = read_on(&[
        FOREACH_EP,
        r#"<interface xmlns="urn:ex314:dev" tags="create">"#,
        "<name>{id}</name>",
        "</interface>",
        "<?end?>",
    ]);
    let start = std::time::Instant::now();
    let e = success(launch(&t, &d, None, &[]));
    let duration = start.elapsed();
    assert_eq!(e.effects().len(), 20_000);
    assert!(duration < COST_BOUND, "trop lent : {duration:?}");
}

// exigence: BRIEF-PERF-4, BRIEF-TEST-1
#[test]
fn template_cost_20000_elements() {
    let mut lines: Vec<String> = Vec::new();
    for i in 0..20_000 {
        lines.push(format!(r#"<dns xmlns="urn:ex314:dev">v{i}</dns>"#));
    }
    let source = on("r1", &refs(&lines));
    let d = view(&[]);
    let start = std::time::Instant::now();
    let t = read("t.xml", &source);
    let e = success(launch(&t, &d, None, &[]));
    let duration = start.elapsed();
    assert_eq!(e.effects().len(), 20_000);
    assert!(duration < COST_BOUND, "trop lent : {duration:?}");
}
