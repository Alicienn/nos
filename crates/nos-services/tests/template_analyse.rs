//! Tests d'acceptation verrouillés de l'analyse des templates (WP313T) : arbre rendu, instructions,
//! attributs, macros développées, erreurs avec position exacte (contrat WP302 §3).
//!
//! Tous les templates de ces tests sont inventés pour le projet (noms, valeurs et formes). Les six
//! fichiers de `fixtures/templates/` servent aussi de corpus de départ au fuzzing (WP321).
//!
//! Les positions sont écrites à la main : les sources sont des listes de lignes (`doc(&[...])`), si bien
//! que la ligne d'un élément est son rang dans la liste, à partir de 1. La colonne compte des caractères.

use nos_services::errors::{TemplateError, TemplateLimit, PositionTemplate};
use nos_services::template::{
    TemplateAssignment, TemplateAttributes, ExpressionTemplate, NedIdKind, InsertionTemplate,
    InstructionTemplate, NodeTemplate, OperationTemplate, ValueSegment, Template, CallbackType,
};
use proptest::prelude::*;

/// Espace de noms de la racine d'un template.
const NS: &str = "http://tail-f.com/ns/config/1.0";
/// Balise ouvrante de la racine, seule sur la première ligne des sources de test.
const ROOT: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">"#;
/// Balise fermante de la racine.
const END: &str = "</config-template>";

/// Corpus de départ : (nom, source, point de service).
const CORPUS: [(&str, &str, &str); 6] = [
    (
        "service_simple",
        include_str!("fixtures/templates/service_simple.xml"),
        "pont-acces",
    ),
    (
        "boucle",
        include_str!("fixtures/templates/boucle.xml"),
        "pont-boucle",
    ),
    (
        "condition",
        include_str!("fixtures/templates/condition.xml"),
        "pont-condition",
    ),
    (
        "macros",
        include_str!("fixtures/templates/macros.xml"),
        "pont-macros",
    ),
    (
        "operations",
        include_str!("fixtures/templates/operations.xml"),
        "pont-operations",
    ),
    (
        "contextes",
        include_str!("fixtures/templates/contextes.xml"),
        "pont-contextes",
    ),
];

// ---------------------------------------------------------------------------------------------
// Aides (aucune ne contient d'assertion)
// ---------------------------------------------------------------------------------------------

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

/// Analyse un document sous le nom `t.xml`.
fn parse(source: &str) -> Result<Template, TemplateError> {
    Template::parse("t.xml", source)
}

/// Segment statique.
fn stat(text: &str) -> ValueSegment {
    ValueSegment::Static(text.to_owned())
}

/// Segment expression, avec la position de son `{`.
fn expr(text: &str, line: u32, column: u32) -> ValueSegment {
    ValueSegment::Expression {
        text: text.to_owned(),
        position: pos(line, column),
    }
}

/// Expression d'instruction, avec la position de son `{`.
fn exprt(text: &str, line: u32, column: u32) -> ExpressionTemplate {
    ExpressionTemplate {
        text: text.to_owned(),
        position: pos(line, column),
    }
}

/// Enfants d'un élément (liste vide pour un autre nœud).
fn children(node: &NodeTemplate) -> &[NodeTemplate] {
    match node {
        NodeTemplate::Element { children, .. } => children,
        _ => &[],
    }
}

/// Nom local d'un élément.
fn element_name(node: &NodeTemplate) -> Option<&str> {
    match node {
        NodeTemplate::Element { name, .. } => Some(name),
        _ => None,
    }
}

/// Espace de noms effectif d'un élément.
fn space(node: &NodeTemplate) -> Option<&str> {
    match node {
        NodeTemplate::Element { namespace, .. } => Some(namespace),
        _ => None,
    }
}

/// Position d'un élément.
fn position_element(node: &NodeTemplate) -> Option<&PositionTemplate> {
    match node {
        NodeTemplate::Element { position, .. } => Some(position),
        _ => None,
    }
}

/// Attributs de traitement d'un élément.
fn attributes(node: &NodeTemplate) -> Option<&TemplateAttributes> {
    match node {
        NodeTemplate::Element { attributes, .. } => Some(attributes),
        _ => None,
    }
}

/// Instruction portée par un nœud.
fn instruction(node: &NodeTemplate) -> Option<&InstructionTemplate> {
    match node {
        NodeTemplate::Instruction(i) => Some(i),
        _ => None,
    }
}

/// Segments du texte d'une feuille (premier enfant `Text`), vide sinon.
fn segments_of(leaf: &NodeTemplate) -> Vec<ValueSegment> {
    match children(leaf).first() {
        Some(NodeTemplate::Text { segments, .. }) => segments.clone(),
        _ => Vec::new(),
    }
}

/// Forme sans position : le texte statique tel quel, l'expression entre accolades.
fn form(segments: &[ValueSegment]) -> Vec<String> {
    segments
        .iter()
        .map(|s| match s {
            ValueSegment::Static(t) => t.clone(),
            ValueSegment::Expression { text, .. } => format!("{{{text}}}"),
        })
        .collect()
}

/// Longueur (en caractères) de chaque ligne d'un texte ; `\r\n`, `\n` et `\r` sont chacun un seul saut.
fn line_lengths(text: &str) -> Vec<usize> {
    let mut lengths = vec![0usize];
    let mut after_report = false;
    for c in text.chars() {
        match c {
            '\n' if after_report => after_report = false,
            '\n' | '\r' => {
                lengths.push(0);
                after_report = c == '\r';
            }
            _ => {
                if let Some(latest) = lengths.last_mut() {
                    *latest += 1;
                }
                after_report = false;
            }
        }
    }
    lengths
}

/// Vrai si la position tombe dans le texte (une colonne de plus que la ligne est permise : fin de ligne).
fn position_within_bounds(p: &PositionTemplate, lengths: &[usize]) -> bool {
    let line = p.line as usize;
    let column = p.column as usize;
    (1..=lengths.len()).contains(&line) && (1..=lengths[line - 1] + 1).contains(&column)
}

/// Vrai si la position de l'erreur (et, pour une erreur de macro, celle de sa source) est dans le texte.
fn error_within_bounds(e: &TemplateError, lengths: &[usize]) -> bool {
    match e {
        TemplateError::InMacro { call, source } => {
            position_within_bounds(call, lengths) && error_within_bounds(source, lengths)
        }
        other => position_within_bounds(other.position(), lengths),
    }
}

// ---------------------------------------------------------------------------------------------
// Racine, point de service, type de rappel
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-STRUCTURE-01, NSO-TEMPLATE-STRUCTURE-07
#[test]
fn template_root_config_template() {
    let source = format!(
        "<config-template xmlns=\"{NS}\" servicepoint=\"vpn-x\">\n  <a/>\n</config-template>\n"
    );
    let t = Template::parse("services/vpn", &source).expect("template valide");
    assert_eq!(t.name(), "services/vpn");
    assert_eq!(t.servicepoint(), Some("vpn-x"));
    assert_eq!(t.callback_type(), CallbackType::Create);
    assert!(t.macros().is_empty());
    let NodeTemplate::Element {
        name,
        namespace,
        position,
        children: sub,
        ..
    } = t.root()
    else {
        panic!("la racine doit être un élément");
    };
    assert_eq!(name, "config-template");
    assert_eq!(namespace, NS);
    assert_eq!(*position, PositionTemplate::new_value("services/vpn", 1, 1));
    assert_eq!(sub.len(), 1);
    assert_eq!(element_name(&sub[0]), Some("a"));
    assert_eq!(space(&sub[0]), Some(NS), "l'espace de noms est hérité");

    let without_point = doc(&[ROOT, "  <a/>", END]);
    let t = parse(&without_point).expect("template sans point de service");
    assert_eq!(t.servicepoint(), None);
    assert_eq!(t.callback_type(), CallbackType::Create);
}

// exigence: NSO-TEMPLATE-STRUCTURE-01, NSO-TEMPLATE-STRUCTURE-02, NSO-TEMPLATE-STRUCTURE-12
#[test]
fn service_simple_tree_complete() {
    let t = Template::parse(
        "service_simple",
        include_str!("fixtures/templates/service_simple.xml"),
    )
    .expect("service simple");
    let file = |l, c| PositionTemplate::new_value("service_simple", l, c);
    assert_eq!(t.servicepoint(), Some("pont-acces"));
    let root = children(t.root());
    assert_eq!(root.len(), 1);
    let devices = &root[0];
    assert_eq!(element_name(devices), Some("devices"));
    assert_eq!(space(devices), Some("http://tail-f.com/ns/ncs"));
    assert_eq!(position_element(devices), Some(&file(2, 3)));
    let device = &children(devices)[0];
    assert_eq!(element_name(device), Some("device"));
    assert_eq!(position_element(device), Some(&file(3, 5)));
    assert_eq!(
        attributes(device).and_then(|a| a.operation),
        Some(OperationTemplate::WithoutCreation)
    );
    assert_eq!(children(device).len(), 2);
    let name = &children(device)[0];
    assert_eq!(element_name(name), Some("name"));
    assert_eq!(
        segments_of(name),
        vec![ValueSegment::Expression {
            text: "/equipement".to_owned(),
            position: file(4, 13)
        }]
    );
    let config = &children(device)[1];
    assert_eq!(element_name(config), Some("config"));
    assert_eq!(
        attributes(config).and_then(|a| a.operation),
        Some(OperationTemplate::Merge)
    );
    let interface = &children(config)[0];
    assert_eq!(element_name(interface), Some("interface"));
    assert_eq!(space(interface), Some("urn:exemple:interfaces"));
    assert_eq!(children(interface).len(), 3);
    let (link, description, mtu) = (
        &children(interface)[0],
        &children(interface)[1],
        &children(interface)[2],
    );
    assert_eq!(
        space(link),
        Some("urn:exemple:interfaces"),
        "l'espace de noms de l'interface est hérité par ses enfants"
    );
    assert_eq!(
        segments_of(link),
        vec![
            stat("lien-"),
            ValueSegment::Expression {
                text: "/numero".to_owned(),
                position: file(7, 22)
            }
        ]
    );
    assert_eq!(
        segments_of(description),
        vec![
            stat("acces "),
            ValueSegment::Expression {
                text: "/client".to_owned(),
                position: file(8, 30)
            }
        ]
    );
    assert_eq!(
        segments_of(mtu),
        vec![ValueSegment::Expression {
            text: "/mtu".to_owned(),
            position: file(9, 16)
        }]
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-01
#[test]
fn root_invalid_refused() {
    let other_space = r#"<config-template xmlns="urn:autre"/>"#;
    let case = [
        (
            "autre nom de racine",
            format!("<autre xmlns=\"{NS}\"/>\n"),
            pos(1, 1),
        ),
        (
            "racine dans un autre espace de noms",
            format!("{other_space}\n"),
            pos(1, 1),
        ),
        (
            "racine sans espace de noms",
            "<config-template/>\n".to_owned(),
            pos(1, 1),
        ),
        (
            "racine après la déclaration XML et un commentaire",
            format!("<?xml version=\"1.0\"?>\n<!-- note -->\n  {other_space}\n"),
            pos(3, 3),
        ),
        ("document vide", String::new(), pos(1, 1)),
        (
            "document de commentaires seulement",
            "<!-- rien -->\n<!-- du tout -->\n".to_owned(),
            pos(1, 1),
        ),
        (
            "document d'espaces seulement",
            "  \n\n".to_owned(),
            pos(1, 1),
        ),
    ];
    for (name, source, expected_value) in case {
        let e = parse(&source).expect_err(name);
        assert_eq!(
            e,
            TemplateError::InvalidRoot { position: expected_value },
            "cas : {name}"
        );
    }
    let e = parse("abc").expect_err("texte qui n'est pas du XML");
    assert!(
        matches!(&e, TemplateError::XmlInvalid { position, .. } if *position == pos(1, 1)),
        "un texte sans XML est une erreur XML à son premier caractère : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-08
#[test]
fn cbtype_recognized() {
    for (value, expected) in [
        ("create", CallbackType::Create),
        ("pre-modification", CallbackType::PreModification),
        ("post-modification", CallbackType::PostModification),
    ] {
        let source = format!("<config-template xmlns=\"{NS}\" cbtype=\"{value}\"/>\n");
        let t = parse(&source).expect(value);
        assert_eq!(t.callback_type(), expected, "cbtype={value}");
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-08, NSO-TEMPLATE-STRUCTURE-07
#[test]
fn cbtype_unknown_refused() {
    let case = [
        ("cbtype", "autre"),
        ("servicepoint", ""),
        ("component-type", "x"),
        ("state", "y"),
    ];
    for (name, value) in case {
        let source = format!("<config-template xmlns=\"{NS}\" {name}=\"{value}\"/>\n");
        let e = parse(&source).expect_err(name);
        assert_eq!(
            e,
            TemplateError::InvalidAttribute {
                position: pos(1, 1),
                name: name.to_owned(),
                value: value.to_owned(),
            },
            "attribut {name}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Valeurs et expressions
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-VALEUR-02, NSO-TEMPLATE-VALEUR-03
#[test]
fn brace_substitutions() {
    let source = doc(&[
        ROOT,
        "<tunnel>tunnel-{/id}-pe-{$PE}</tunnel>",
        "<a>{ /x/y }</a>",
        "<b>a}b</b>",
        "<c>a &amp; {/z}</c>",
        "<d>",
        "    {/x}",
        "</d>",
        "<e>{concat('}', /x)}</e>",
        "<f>{'{'}</f>",
        END,
    ]);
    let t = parse(&source).expect("template valide");
    let line = children(t.root());
    // tunnel, a, b, c, d, e, f : sept éléments
    assert_eq!(line.len(), 7);
    let text = children(&line[0]);
    assert_eq!(text.len(), 1);
    assert_eq!(
        text[0],
        NodeTemplate::Text {
            segments: vec![
                stat("tunnel-"),
                expr("/id", 2, 16),
                stat("-pe-"),
                expr("$PE", 2, 25),
            ],
            position: pos(2, 9),
        }
    );
    assert_eq!(
        segments_of(&line[1]),
        vec![expr("/x/y", 3, 4)],
        "espaces de bord retirés de l'expression"
    );
    assert_eq!(
        segments_of(&line[2]),
        vec![stat("a}b")],
        "une accolade fermante hors expression est un caractère ordinaire"
    );
    assert_eq!(
        segments_of(&line[3]),
        vec![stat("a & "), expr("/z", 5, 12)],
        "l'entité est décodée dans le texte, la colonne se compte dans le fichier brut"
    );
    assert_eq!(
        segments_of(&line[4]),
        vec![expr("/x", 7, 5)],
        "espaces et sauts de ligne de bord retirés"
    );
    assert_eq!(
        form(&segments_of(&line[5])),
        vec!["{concat('}', /x)}".to_owned()],
        "une accolade fermante dans un littéral ne ferme pas l expression"
    );
    let apostrophe = parse(&doc(&[ROOT, "<f>{'{'}</f>", END])).expect("accolade littérale");
    assert_eq!(
        segments_of(&children(apostrophe.root())[0]),
        vec![expr("'{'", 2, 4)]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn unclosed_brace_expression_error() {
    let case = [
        (
            "accolade non fermée",
            doc(&[ROOT, "<a>{/invalide</a>", END]),
            pos(2, 4),
        ),
        ("accolade vide", doc(&[ROOT, "<a>{}</a>", END]), pos(2, 4)),
        (
            "accolade d'espaces",
            doc(&[ROOT, "<a>ab{   }</a>", END]),
            pos(2, 6),
        ),
        (
            "accolade non fermée dans une instruction",
            doc(&[ROOT, "<a>", "  <?if {/x?>", "  <?end?>", "</a>", END]),
            pos(3, 8),
        ),
        (
            "accolade non fermée après un texte statique",
            doc(&[ROOT, "<a>début {/x et fin</a>", END]),
            pos(2, 10),
        ),
    ];
    for (name, source, expected_value) in case {
        let e = parse(&source).expect_err(name);
        assert!(
            matches!(&e, TemplateError::MalformedExpression { position, .. } if *position == expected_value),
            "cas {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-VALEUR-03, NSO-TEMPLATE-VALEUR-02
#[test]
fn cdata_is_ordinary_text() {
    let source = doc(&[ROOT, "<a><![CDATA[x<y & {/z}]]></a>", END]);
    let t = parse(&source).expect("CDATA");
    assert_eq!(
        segments_of(&children(t.root())[0]),
        vec![stat("x<y & "), expr("/z", 2, 19)],
        "le contenu d'une section CDATA est pris tel quel, mais une accolade ouvrante y ouvre une expression"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-03
#[test]
fn mixed_content_rejected() {
    let case = [
        (
            "texte avant un enfant",
            doc(&[ROOT, "<a>texte<b/></a>", END]),
            pos(2, 4),
        ),
        (
            "texte après un enfant",
            doc(&[ROOT, "<a><b/>texte</a>", END]),
            pos(2, 8),
        ),
        (
            "texte seul sur sa ligne entre éléments",
            doc(&[ROOT, "<a>", "  texte", "  <b/>", "</a>", END]),
            pos(3, 3),
        ),
    ];
    for (name, source, expected_value) in case {
        let e = parse(&source).expect_err(name);
        assert!(
            matches!(&e, TemplateError::XmlInvalid { position, .. } if *position == expected_value),
            "cas {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-05, NSO-TEMPLATE-VALEUR-03
#[test]
fn instruction_in_text_refused() {
    let case = [
        (
            "après du texte",
            doc(&[ROOT, "<a>texte<?set v = 1?>suite</a>", END]),
            pos(2, 9),
            "set",
        ),
        (
            "juste après la balise",
            doc(&[ROOT, "<a>x<?set v = 1?></a>", END]),
            pos(2, 5),
            "set",
        ),
    ];
    for (name, source, expected_value, instruction) in case {
        let e = parse(&source).expect_err(name);
        assert_eq!(
            e,
            TemplateError::UnexpectedInstruction {
                position: expected_value,
                name: instruction.to_owned()
            },
            "cas {name}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Attributs
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-OPERATION-01, NSO-TEMPLATE-STRUCTURE-03
#[test]
fn attributes_tags_operations() {
    let source = doc(&[
        ROOT,
        r#"<a tags="merge"/>"#,
        r#"<b tags="replace"/>"#,
        r#"<c tags="create"/>"#,
        r#"<d tags="nocreate"/>"#,
        r#"<e tags="delete"/>"#,
        "<f/>",
        END,
    ]);
    let t = parse(&source).expect("cinq opérations");
    let sub = children(t.root());
    assert_eq!(sub.len(), 6);
    let expected_all = [
        Some(OperationTemplate::Merge),
        Some(OperationTemplate::Replacement),
        Some(OperationTemplate::Creation),
        Some(OperationTemplate::WithoutCreation),
        Some(OperationTemplate::Deletion),
        None,
    ];
    for (i, expected) in expected_all.into_iter().enumerate() {
        assert_eq!(
            attributes(&sub[i]),
            Some(&TemplateAttributes {
                operation: expected,
                ..TemplateAttributes::default()
            }),
            "élément n° {i}"
        );
    }
}

// exigence: NSO-TEMPLATE-OPERATION-01
#[test]
fn unknown_tags_refused() {
    let case = [
        (
            "tags inconnu",
            doc(&[
                ROOT,
                r#"<ok tags="merge"/>"#,
                r#"  <a tags="fusionner"/>"#,
                END,
            ]),
            TemplateError::InvalidAttribute {
                position: pos(3, 3),
                name: "tags".to_owned(),
                value: "fusionner".to_owned(),
            },
        ),
        (
            "child-tags inconnu",
            doc(&[ROOT, r#"<a child-tags="autre"/>"#, END]),
            TemplateError::InvalidAttribute {
                position: pos(2, 1),
                name: "child-tags".to_owned(),
                value: "autre".to_owned(),
            },
        ),
        (
            "inherit ni true ni false",
            doc(&[ROOT, r#"<a inherit="peut-etre"/>"#, END]),
            TemplateError::InvalidAttribute {
                position: pos(2, 1),
                name: "inherit".to_owned(),
                value: "peut-etre".to_owned(),
            },
        ),
        (
            "attribut inconnu",
            doc(&[ROOT, r#"<a couleur="bleu"/>"#, END]),
            TemplateError::InvalidAttribute {
                position: pos(2, 1),
                name: "couleur".to_owned(),
                value: "bleu".to_owned(),
            },
        ),
    ];
    for (name, source, expected_value) in case {
        let e = parse(&source).expect_err(name);
        assert_eq!(e, expected_value, "cas : {name}");
    }
}

// exigence: NSO-TEMPLATE-OPERATION-09, NSO-TEMPLATE-OPERATION-10, NSO-TEMPLATE-OPERATION-12
#[test]
fn child_tags_and_inherit() {
    let source = doc(&[
        ROOT,
        r#"<a tags="nocreate" child-tags="merge"/>"#,
        r#"<b inherit="false"/>"#,
        r#"<c inherit="true"/>"#,
        r#"<d child-tags="delete" inherit="false"/>"#,
        END,
    ]);
    let t = parse(&source).expect("child-tags et inherit");
    let sub = children(t.root());
    assert_eq!(sub.len(), 4);
    let a = attributes(&sub[0]).expect("élément");
    assert_eq!(a.operation, Some(OperationTemplate::WithoutCreation));
    assert_eq!(a.operation_children, Some(OperationTemplate::Merge));
    assert_eq!(a.inheritance, None);
    let b = attributes(&sub[1]).expect("élément");
    assert_eq!(b.inheritance, Some(false));
    assert_eq!(b.operation_children, None);
    let c = attributes(&sub[2]).expect("élément");
    assert_eq!(c.inheritance, Some(true));
    let d = attributes(&sub[3]).expect("élément");
    assert_eq!(
        d.operation_children,
        Some(OperationTemplate::Deletion),
        "avec child-tags et inherit ensemble, child-tags reste présent (il l'emporte à l'évaluation)"
    );
}

// exigence: NSO-TEMPLATE-ORDRE-01, NSO-TEMPLATE-ORDRE-03, NSO-TEMPLATE-ORDRE-05
#[test]
fn insert_and_guard() {
    let source = doc(&[
        ROOT,
        r#"<ligne insert="first"/>"#,
        r#"<ligne insert="last"/>"#,
        r#"<ligne insert="after" value="x"/>"#,
        r#"<ligne insert="before" value="{/prec}"/>"#,
        r#"<ligne insert="last" guard="deny-all"/>"#,
        r#"<ligne insert="last" guard="{$DERNIERE}"/>"#,
        "<ligne/>",
        END,
    ]);
    let t = parse(&source).expect("insert et guard");
    let sub = children(t.root());
    assert_eq!(sub.len(), 7);
    let expected_all = [
        TemplateAttributes {
            insertion: Some(InsertionTemplate::First),
            ..TemplateAttributes::default()
        },
        TemplateAttributes {
            insertion: Some(InsertionTemplate::Last),
            ..TemplateAttributes::default()
        },
        TemplateAttributes {
            insertion: Some(InsertionTemplate::After(vec![stat("x")])),
            ..TemplateAttributes::default()
        },
        TemplateAttributes {
            insertion: Some(InsertionTemplate::Before(vec![expr("/prec", 5, 31)])),
            ..TemplateAttributes::default()
        },
        TemplateAttributes {
            insertion: Some(InsertionTemplate::Last),
            guard: Some(vec![stat("deny-all")]),
            ..TemplateAttributes::default()
        },
        TemplateAttributes {
            insertion: Some(InsertionTemplate::Last),
            guard: Some(vec![expr("$DERNIERE", 7, 29)]),
            ..TemplateAttributes::default()
        },
        TemplateAttributes::default(),
    ];
    for (i, expected) in expected_all.iter().enumerate() {
        assert_eq!(attributes(&sub[i]), Some(expected), "ligne n° {}", i + 2);
    }
}

// exigence: NSO-TEMPLATE-ORDRE-01
#[test]
fn insert_without_value_refused() {
    let case = [
        ("before sans value", r#"<ligne insert="before"/>"#, "insert"),
        ("after sans value", r#"<ligne insert="after"/>"#, "insert"),
        ("value sans insert", r#"<ligne value="x"/>"#, "value"),
        ("guard sans insert", r#"<ligne guard="deny-all"/>"#, "guard"),
        ("insert inconnu", r#"<ligne insert="milieu"/>"#, "insert"),
    ];
    for (name, line, attribute) in case {
        let source = doc(&[ROOT, "<ok/>", line, END]);
        let e = parse(&source).expect_err(name);
        assert!(
            matches!(
                &e,
                TemplateError::InvalidAttribute { position, name: n, .. }
                    if *position == pos(3, 1) && n == attribute
            ),
            "cas {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-02, NSO-TEMPLATE-STRUCTURE-03
#[test]
fn namespaces_and_prefixes() {
    let source = doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:p="urn:un">"#,
        r#"  <a xmlns="urn:deux" xmlns:q="urn:trois"><b/></a>"#,
        "  <c/>",
        END,
    ]);
    let t = parse(&source).expect("préfixes");
    let mut prefixes = t.prefixes_declares();
    prefixes.sort();
    assert_eq!(
        prefixes,
        vec![
            ("p".to_owned(), "urn:un".to_owned()),
            ("q".to_owned(), "urn:trois".to_owned())
        ]
    );
    let sub = children(t.root());
    assert_eq!(space(&sub[0]), Some("urn:deux"));
    assert_eq!(space(&children(&sub[0])[0]), Some("urn:deux"));
    assert_eq!(
        space(&sub[1]),
        Some(NS),
        "l'espace de noms d'un frère n'est pas celui de son voisin"
    );

    let conflict = doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:p="urn:un">"#,
        r#"  <a xmlns:p="urn:autre"/>"#,
        END,
    ]);
    let e = parse(&conflict).expect_err("même préfixe, deux espaces");
    assert!(
        matches!(
            &e,
            TemplateError::InvalidAttribute { position, name, .. }
                if *position == pos(2, 3) && name == "xmlns:p"
        ),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Instructions
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-SI-02
#[test]
fn instructions_if_elif_else_end() {
    let source = doc(&[
        ROOT,
        "<a>",
        "  <?if {/x > 1}?>",
        "    <b>un</b>",
        "  <?elif {/x > 0}?>",
        "    <?if {/y}?>",
        "      <c>deux</c>",
        "    <?end?>",
        "  <?else?>",
        "    <d>trois</d>",
        "  <?end?>",
        "</a>",
        END,
    ]);
    let t = parse(&source).expect("si, sinon si, sinon");
    let a = &children(t.root())[0];
    assert_eq!(
        children(a).len(),
        1,
        "les espaces entre instructions ne sont pas gardés"
    );
    let Some(InstructionTemplate::If {
        branches,
        otherwise,
        position,
    }) = instruction(&children(a)[0])
    else {
        panic!("attendu : un bloc Si");
    };
    assert_eq!(*position, pos(3, 3));
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0].0, vec![expr("/x > 1", 3, 8)]);
    assert_eq!(branches[0].1.len(), 1);
    assert_eq!(element_name(&branches[0].1[0]), Some("b"));
    assert_eq!(branches[1].0, vec![expr("/x > 0", 5, 10)]);
    assert_eq!(
        branches[1].1.len(),
        1,
        "le corps du elif est le Si imbriqué"
    );
    let Some(InstructionTemplate::If {
        branches: internal_items,
        otherwise: sinon_interne,
        position: position_interne,
    }) = instruction(&branches[1].1[0])
    else {
        panic!("attendu : un Si imbriqué");
    };
    assert_eq!(*position_interne, pos(6, 5));
    assert_eq!(internal_items.len(), 1);
    assert_eq!(internal_items[0].0, vec![expr("/y", 6, 10)]);
    assert_eq!(element_name(&internal_items[0].1[0]), Some("c"));
    assert_eq!(*sinon_interne, None);
    let otherwise = otherwise.as_ref().expect("branche else");
    assert_eq!(otherwise.len(), 1);
    assert_eq!(element_name(&otherwise[0]), Some("d"));

    let only = parse(&doc(&[ROOT, "<?if {/x}?><b/><?end?>", END])).expect("if seul");
    let Some(InstructionTemplate::If {
        branches, otherwise, ..
    }) = instruction(&children(only.root())[0])
    else {
        panic!("attendu : un bloc Si");
    };
    assert_eq!(branches.len(), 1);
    assert_eq!(*otherwise, None);
}

// exigence: NSO-TEMPLATE-SI-01
#[test]
fn instruction_unexpected_refused() {
    struct Case<'a> {
        name: &'a str,
        lines: &'a [&'a str],
        line: u32,
        column: u32,
    }
    let case = [
        Case {
            name: "elif",
            lines: &[ROOT, "<a>", "  <?elif {/x}?>", "</a>", END],
            line: 3,
            column: 3,
        },
        Case {
            name: "else",
            lines: &[ROOT, "<a>", "  <?else?>", "</a>", END],
            line: 3,
            column: 3,
        },
        Case {
            name: "end",
            lines: &[ROOT, "<a>", "  <?end?>", "</a>", END],
            line: 3,
            column: 3,
        },
        Case {
            name: "else",
            lines: &[
                ROOT,
                "<a>",
                "  <?if {/x}?>",
                "  <?else?>",
                "  <?else?>",
                "  <?end?>",
                "</a>",
                END,
            ],
            line: 5,
            column: 3,
        },
        Case {
            name: "elif",
            lines: &[
                ROOT,
                "<a>",
                "  <?if {/x}?>",
                "  <?else?>",
                "  <?elif {/y}?>",
                "  <?end?>",
                "</a>",
                END,
            ],
            line: 5,
            column: 3,
        },
        Case {
            name: "end",
            lines: &[
                ROOT,
                "<a>",
                "  <?if {/x}?><b/><?end?>",
                "  <?end?>",
                "</a>",
                END,
            ],
            line: 4,
            column: 3,
        },
        Case {
            name: "endmacro",
            lines: &[ROOT, "  <?endmacro?>", END],
            line: 2,
            column: 3,
        },
        Case {
            name: "macro",
            lines: &[
                ROOT,
                "  <a>",
                "    <?macro M?><?endmacro?>",
                "  </a>",
                END,
            ],
            line: 3,
            column: 5,
        },
    ];
    for c in case {
        let source = doc(c.lines);
        let e = parse(&source).expect_err(c.name);
        assert_eq!(
            e,
            TemplateError::UnexpectedInstruction {
                position: pos(c.line, c.column),
                name: c.name.to_owned()
            },
            "cas : {} (ligne {})",
            c.name,
            c.line
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-05
#[test]
fn instruction_unknown_refused() {
    let e = parse(&doc(&[ROOT, "  <?foo bar?>", END])).expect_err("instruction inconnue");
    assert_eq!(
        e,
        TemplateError::UnknownInstruction {
            position: pos(2, 3),
            name: "foo".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-BOUCLE-01, NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-MACRO-01
#[test]
fn unclosed_instruction_error() {
    struct Case<'a> {
        name: &'a str,
        lines: &'a [&'a str],
        instruction: &'a str,
        line: u32,
        column: u32,
    }
    let case = [
        Case {
            name: "if sans end dans un élément",
            lines: &[ROOT, "<a>", "  <?if {/x}?>", "  <b/>", "</a>", END],
            instruction: "if",
            line: 3,
            column: 3,
        },
        Case {
            name: "foreach sans end sous la racine",
            lines: &[ROOT, "  <?foreach {/l}?>", "  <b/>", END],
            instruction: "foreach",
            line: 2,
            column: 3,
        },
        Case {
            name: "for sans end",
            lines: &[ROOT, "  <?for i=0; {$i < 2}; i={$i + 1}?>", "  <b/>", END],
            instruction: "for",
            line: 2,
            column: 3,
        },
        Case {
            name: "end hors de l'élément de l'ouverture",
            lines: &[ROOT, "<a><?if {/x}?></a><?end?>", END],
            instruction: "if",
            line: 2,
            column: 4,
        },
        Case {
            name: "macro sans endmacro",
            lines: &[ROOT, "  <?macro M?>", "  <a/>", END],
            instruction: "macro",
            line: 2,
            column: 3,
        },
    ];
    for c in case {
        let source = doc(c.lines);
        let e = parse(&source).expect_err(c.name);
        assert_eq!(
            e,
            TemplateError::InstructionNotClosed {
                position: pos(c.line, c.column),
                instruction: c.instruction.to_owned()
            },
            "cas : {}",
            c.name
        );
    }
}

// exigence: NSO-TEMPLATE-SI-01
#[test]
fn read_error_wins_over_unclosed_instruction() {
    let opened = doc(&[ROOT, "  <?if {/x}?>", r#"  <a tags="x"/>"#, END]);
    let e = parse(&opened).expect_err("attribut invalide dans un bloc ouvert");
    assert!(
        matches!(&e, TemplateError::InvalidAttribute { position, .. } if *position == pos(3, 3)),
        "une erreur de lecture plus tôt gagne sur l'instruction non fermée : {e:?}"
    );
    let two = doc(&[ROOT, r#"  <a tags="x"/>"#, r#"  <b tags="y"/>"#, END]);
    let e = parse(&two).expect_err("deux attributs invalides");
    assert!(
        matches!(&e, TemplateError::InvalidAttribute { position, value, .. } if *position == pos(2, 3) && value == "x"),
        "la première erreur du document est rendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-BOUCLE-01
#[test]
fn loop_foreach() {
    let source = doc(&[
        ROOT,
        "<a>",
        "  <?foreach {/endpoints/endpoint}?>",
        "    <b>{name}</b>",
        "  <?end?>",
        "</a>",
        END,
    ]);
    let t = parse(&source).expect("foreach");
    let a = &children(t.root())[0];
    assert_eq!(children(a).len(), 1);
    let Some(InstructionTemplate::ForEach {
        expression,
        body,
        position,
    }) = instruction(&children(a)[0])
    else {
        panic!("attendu : PourChaque");
    };
    assert_eq!(*expression, exprt("/endpoints/endpoint", 3, 13));
    assert_eq!(*position, pos(3, 3));
    assert_eq!(body.len(), 1);
    assert_eq!(element_name(&body[0]), Some("b"));
    assert_eq!(segments_of(&body[0]), vec![expr("name", 4, 8)]);

    let without_braces = doc(&[
        ROOT,
        "<a>",
        "  <?foreach /endpoints?>",
        "  <?end?>",
        "</a>",
        END,
    ]);
    let e = parse(&without_braces).expect_err("foreach sans accolades");
    assert!(
        matches!(
            &e,
            TemplateError::MalformedExpression { position, expression, .. }
                if *position == pos(3, 3) && expression.contains("/endpoints")
        ),
        "{e:?}"
    );
}

// exigence: NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-BOUCLE-05
#[test]
fn loop_for_three_clauses() {
    let source = doc(&[
        ROOT,
        "<a>",
        "  <?for i=0; {$i < 4}; i={$i + 1}?>",
        "    <b>{$i}</b>",
        "  <?end?>",
        "  <?for ; {$i < 4}; ?>",
        "    <c/>",
        "  <?end?>",
        "  <?for ; {$i < 4 and /a = ';'}; ?><d/><?end?>",
        "</a>",
        END,
    ]);
    let t = parse(&source).expect("for à trois clauses");
    let a = &children(t.root())[0];
    assert_eq!(children(a).len(), 3);
    let Some(InstructionTemplate::For {
        initialization,
        condition,
        step,
        body,
        position,
    }) = instruction(&children(a)[0])
    else {
        panic!("attendu : Pour");
    };
    assert_eq!(*position, pos(3, 3));
    assert_eq!(
        *initialization,
        Some(TemplateAssignment {
            name: "i".to_owned(),
            value: vec![stat("0")]
        })
    );
    assert_eq!(*condition, exprt("$i < 4", 3, 14));
    assert_eq!(
        *step,
        Some(TemplateAssignment {
            name: "i".to_owned(),
            value: vec![expr("$i + 1", 3, 26)]
        })
    );
    assert_eq!(body.len(), 1);
    assert_eq!(element_name(&body[0]), Some("b"));

    let Some(InstructionTemplate::For {
        initialization,
        condition,
        step,
        body,
        ..
    }) = instruction(&children(a)[1])
    else {
        panic!("attendu : Pour sans initialisation");
    };
    assert_eq!(*initialization, None);
    assert_eq!(*condition, exprt("$i < 4", 6, 11));
    assert_eq!(*step, None);
    assert_eq!(body.len(), 1);

    let Some(InstructionTemplate::For { condition, .. }) = instruction(&children(a)[2]) else {
        panic!("attendu : Pour avec un ; dans un littéral");
    };
    assert_eq!(
        condition.text, "$i < 4 and /a = ';'",
        "un ; dans les accolades ou un littéral ne sépare pas les clauses"
    );

    let bad = [
        (
            "condition absente",
            doc(&[
                ROOT,
                "<a>",
                "  <?for i=0; ; i={$i + 1}?>",
                "  <?end?>",
                "</a>",
                END,
            ]),
        ),
        (
            "deux clauses seulement",
            doc(&[
                ROOT,
                "<a>",
                "  <?for i=0; {$i < 4}?>",
                "  <?end?>",
                "</a>",
                END,
            ]),
        ),
        (
            "quatre clauses",
            doc(&[
                ROOT,
                "<a>",
                "  <?for ; {$i < 4}; ; ?>",
                "  <?end?>",
                "</a>",
                END,
            ]),
        ),
    ];
    for (name, source) in bad {
        let e = parse(&source).expect_err(name);
        assert!(
            matches!(&e, TemplateError::MalformedExpression { position, .. } if *position == pos(3, 3)),
            "cas {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-01, NSO-TEMPLATE-INSTRUCTION-03, NSO-TEMPLATE-INSTRUCTION-04, NSO-TEMPLATE-CONTEXTE-08
#[test]
fn set_and_contexts() {
    let source = doc(&[
        ROOT,
        "<a>",
        "  <?set pe = pe-{/id}?>",
        "  <?set-root-node {/}?>",
        "  <?set-context-node {..}?>",
        "  <?save-context debut?>",
        "  <?switch-context debut?>",
        "</a>",
        END,
    ]);
    let t = parse(&source).expect("set et contextes");
    let a = &children(t.root())[0];
    let instructions: Vec<&InstructionTemplate> =
        children(a).iter().filter_map(instruction).collect();
    assert_eq!(instructions.len(), 5);
    assert_eq!(
        *instructions[0],
        InstructionTemplate::Set {
            name: "pe".to_owned(),
            value: vec![stat("pe-"), expr("/id", 3, 17)],
            position: pos(3, 3),
        }
    );
    assert_eq!(
        *instructions[1],
        InstructionTemplate::ChangeRoot {
            expression: exprt("/", 4, 19),
            position: pos(4, 3),
        }
    );
    assert_eq!(
        *instructions[2],
        InstructionTemplate::ChangeContext {
            expression: exprt("..", 5, 22),
            position: pos(5, 3),
        }
    );
    assert_eq!(
        *instructions[3],
        InstructionTemplate::SaveContext {
            name: "debut".to_owned(),
            position: pos(6, 3),
        }
    );
    assert_eq!(
        *instructions[4],
        InstructionTemplate::SwitchContext {
            name: "debut".to_owned(),
            position: pos(7, 3),
        }
    );

    let bad = [
        ("set sans =", "  <?set pe?>"),
        ("set au nom invalide", "  <?set 1x = a?>"),
        ("save-context sans nom", "  <?save-context?>"),
        ("save-context à deux noms", "  <?save-context a b?>"),
        ("switch-context au nom invalide", "  <?switch-context 9z?>"),
        ("else avec un argument", "  <?if {/x}?><?else /y?><?end?>"),
    ];
    for (name, line) in bad {
        let e = parse(&doc(&[ROOT, "<a>", line, "</a>", END])).expect_err(name);
        assert!(
            matches!(&e, TemplateError::MalformedExpression { position, .. } if position.line == 3),
            "cas {name} : {e:?}"
        );
        let column = if name == "else avec un argument" {
            15
        } else {
            3
        };
        assert_eq!(e.position().column, column, "cas {name} : colonne du <?");
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-02, NSO-TEMPLATE-INSTRUCTION-05
#[test]
fn copy_tree_recognized() {
    let source = doc(&[ROOT, "<a>", "  <?copy-tree {/modele/acl}?>", "</a>", END]);
    let t = parse(&source).expect("copy-tree");
    let a = &children(t.root())[0];
    assert_eq!(children(a).len(), 1);
    assert_eq!(
        instruction(&children(a)[0]),
        Some(&InstructionTemplate::TreeCopy {
            expression: exprt("/modele/acl", 3, 15),
            position: pos(3, 3),
        })
    );
    let without = doc(&[ROOT, "<a>", "  <?copy-tree /modele?>", "</a>", END]);
    let e = parse(&without).expect_err("copy-tree sans accolades");
    assert!(
        matches!(&e, TemplateError::MalformedExpression { position, .. } if *position == pos(3, 3)),
        "{e:?}"
    );
}

// exigence: NSO-TEMPLATE-INSTRUCTION-05
#[test]
fn if_ned_id_recognized() {
    let source = doc(&[
        ROOT,
        "<a>",
        "  <?if-ned-id ned-exemple-1.0 ned-autre-2.1?>",
        "    <b/>",
        "  <?elif-ned-id-match ^ned-motif-.*$?>",
        "    <c/>",
        "  <?else?>",
        "    <d/>",
        "  <?end?>",
        "  <?if-ned-id-match ^nom-.*$?><e/><?end?>",
        "</a>",
        END,
    ]);
    let t = parse(&source).expect("if-ned-id est reconnu à l'analyse");
    let a = &children(t.root())[0];
    assert_eq!(children(a).len(), 2);
    let Some(InstructionTemplate::IfNedId {
        branches,
        otherwise,
        position,
    }) = instruction(&children(a)[0])
    else {
        panic!("attendu : SiNedId");
    };
    assert_eq!(*position, pos(3, 3));
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0].0, NedIdKind::Credentials);
    assert_eq!(branches[0].1, "ned-exemple-1.0 ned-autre-2.1");
    assert_eq!(element_name(&branches[0].2[0]), Some("b"));
    assert_eq!(branches[1].0, NedIdKind::Pattern);
    assert_eq!(branches[1].1, "^ned-motif-.*$");
    assert_eq!(element_name(&branches[1].2[0]), Some("c"));
    let otherwise = otherwise.as_ref().expect("else");
    assert_eq!(element_name(&otherwise[0]), Some("d"));
    let Some(InstructionTemplate::IfNedId {
        branches, otherwise, ..
    }) = instruction(&children(a)[1])
    else {
        panic!("attendu : SiNedId (motif seul)");
    };
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].0, NedIdKind::Pattern);
    assert_eq!(branches[0].1, "^nom-.*$");
    assert_eq!(*otherwise, None);
}

// ---------------------------------------------------------------------------------------------
// Macros
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-MACRO-01, NSO-TEMPLATE-MACRO-02, NSO-TEMPLATE-MACRO-05, NSO-TEMPLATE-INSTRUCTION-06, NSO-TEMPLATE-INSTRUCTION-07
#[test]
fn macros_definition_expansion() {
    let source = doc(&[
        ROOT,
        "  <?macro Ligne id nom='defaut'?>",
        "    <ligne><id>$id</id><nom>$nom</nom></ligne>",
        "  <?endmacro?>",
        "  <devices>",
        "    <?expand Ligne id='a1' nom='alpha'?>",
        "    <?expand Ligne id='b2'?>",
        "  </devices>",
        END,
    ]);
    let t = parse(&source).expect("macro et deux expansions");
    assert_eq!(t.macros(), vec!["Ligne".to_owned()]);
    let root = children(t.root());
    assert_eq!(
        root.len(),
        1,
        "ni définition ni expansion de macro dans l'arbre"
    );
    let devices = &root[0];
    assert_eq!(element_name(devices), Some("devices"));
    let lines = children(devices);
    assert_eq!(lines.len(), 2);
    assert!(
        lines.iter().all(|n| element_name(n) == Some("ligne")),
        "les expansions sont des éléments, aucun nœud de macro : {lines:?}"
    );
    assert_eq!(position_element(&lines[0]), Some(&pos(6, 5)));
    assert_eq!(position_element(&lines[1]), Some(&pos(7, 5)));
    assert_eq!(form(&segments_of(&children(&lines[0])[0])), vec!["a1"]);
    assert_eq!(form(&segments_of(&children(&lines[0])[1])), vec!["alpha"]);
    assert_eq!(form(&segments_of(&children(&lines[1])[0])), vec!["b2"]);
    assert_eq!(
        form(&segments_of(&children(&lines[1])[1])),
        vec!["defaut"],
        "le paramètre absent prend sa valeur par défaut"
    );
}

// exigence: NSO-TEMPLATE-MACRO-02, NSO-TEMPLATE-MACRO-05
#[test]
fn macros_parameter_replacement() {
    let source = doc(&[
        ROOT,
        "  <?macro D x='a'?><d>$x:{$DEVICE}</d><e>$x/$AUTRE</e><?endmacro?>",
        "  <?expand D?>",
        "  <?expand D x='b'?>",
        "  <?expand D x='$x'?>",
        END,
    ]);
    let t = parse(&source).expect("trois expansions");
    let sub = children(t.root());
    assert_eq!(sub.len(), 6);
    let expected_all = [
        (vec!["a:", "{$DEVICE}"], vec!["a/$AUTRE"]),
        (vec!["b:", "{$DEVICE}"], vec!["b/$AUTRE"]),
        (vec!["$x:", "{$DEVICE}"], vec!["$x/$AUTRE"]),
    ];
    for (i, (d, e)) in expected_all.iter().enumerate() {
        assert_eq!(element_name(&sub[2 * i]), Some("d"), "expansion n° {i}");
        assert_eq!(&form(&segments_of(&sub[2 * i])), d, "expansion n° {i}, d");
        assert_eq!(
            &form(&segments_of(&sub[2 * i + 1])),
            e,
            "expansion n° {i}, e"
        );
    }
}

// exigence: NSO-TEMPLATE-MACRO-05, NSO-TEMPLATE-MACRO-03
#[test]
fn macro_chain_in_place_of_text() {
    let source = doc(&[
        ROOT,
        "  <?macro Chaine p?>valeur-$p<?endmacro?>",
        "  <a><?expand Chaine p='z'?></a>",
        "  <b><?expand Chaine p='{/y}'?></b>",
        END,
    ]);
    let t = parse(&source).expect("macro chaîne");
    let sub = children(t.root());
    assert_eq!(sub.len(), 2);
    assert_eq!(form(&segments_of(&sub[0])), vec!["valeur-z"]);
    assert_eq!(form(&segments_of(&sub[1])), vec!["valeur-", "{/y}"]);
}

// exigence: NSO-TEMPLATE-MACRO-02
#[test]
fn macro_missing_parameter() {
    let missing = doc(&[
        ROOT,
        "  <?macro Ligne id nom='defaut'?><l>$id</l><?endmacro?>",
        "  <?expand Ligne nom='x'?>",
        END,
    ]);
    let e = parse(&missing).expect_err("paramètre sans valeur");
    assert_eq!(
        e,
        TemplateError::MacroMissingParameter {
            position: pos(3, 3),
            macro_name: "Ligne".to_owned(),
            parameter: "id".to_owned(),
        }
    );
    let unknown = doc(&[
        ROOT,
        "  <?macro Ligne id nom='defaut'?><l>$id</l><?endmacro?>",
        "  <?expand Ligne id='a' bidon='b'?>",
        END,
    ]);
    let e = parse(&unknown).expect_err("paramètre qui n'existe pas");
    assert_eq!(
        e,
        TemplateError::InvalidAttribute {
            position: pos(3, 3),
            name: "bidon".to_owned(),
            value: "b".to_owned(),
        }
    );
}

// exigence: NSO-TEMPLATE-MACRO-04, NSO-TEMPLATE-MACRO-01
#[test]
fn macro_nested_refused() {
    let nested_entry = doc(&[
        ROOT,
        "  <?macro Dehors?>",
        "    <?macro Dedans?>",
        "    <?endmacro?>",
        "  <?endmacro?>",
        "  <a/>",
        END,
    ]);
    let e = parse(&nested_entry).expect_err("définition dans une définition");
    assert_eq!(
        e,
        TemplateError::MacroNested {
            position: pos(3, 5)
        }
    );

    let t = Template::parse("macros", include_str!("fixtures/templates/macros.xml"))
        .expect("une macro peut appeler une macro définie avant elle");
    assert_eq!(t.macros(), vec!["Etiquette".to_owned(), "Paire".to_owned()]);
    let devices = &children(t.root())[0];
    let config = &children(&children(devices)[0])[1];
    assert_eq!(element_name(config), Some("config"));
    let sub = children(config);
    assert_eq!(sub.len(), 3);
    let words = |n: &NodeTemplate| -> Vec<Vec<String>> {
        children(n).iter().map(|e| form(&segments_of(e))).collect()
    };
    assert_eq!(element_name(&sub[0]), Some("etiquette"));
    assert_eq!(words(&sub[0]), vec![vec!["e1"], vec!["centre"]]);
    assert_eq!(element_name(&sub[1]), Some("etiquette"));
    assert_eq!(words(&sub[1]), vec![vec!["{/numero}"], vec!["bord"]]);
    assert_eq!(element_name(&sub[2]), Some("paire"));
    assert_eq!(children(&sub[2]).len(), 2);
    assert_eq!(form(&segments_of(&children(&sub[2])[0])), vec!["un"]);
    let inner_value = &children(&sub[2])[1];
    assert_eq!(element_name(inner_value), Some("etiquette"));
    assert_eq!(words(inner_value), vec![vec!["deux"], vec!["haut"]]);
}

// exigence: NSO-TEMPLATE-MACRO-02
#[test]
fn macro_unknown_refused() {
    let absent = doc(&[ROOT, "  <?expand Absente?>", END]);
    let e = parse(&absent).expect_err("macro jamais définie");
    assert_eq!(
        e,
        TemplateError::MacroUnknown {
            position: pos(2, 3),
            name: "Absente".to_owned()
        }
    );
    let lower = doc(&[
        ROOT,
        "  <?expand Plus?>",
        "  <?macro Plus?><a/><?endmacro?>",
        END,
    ]);
    let e = parse(&lower).expect_err("macro définie plus bas");
    assert_eq!(
        e,
        TemplateError::MacroUnknown {
            position: pos(2, 3),
            name: "Plus".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-MACRO-07, NSO-TEMPLATE-MACRO-03
#[test]
fn error_in_macro_quotes_call() {
    let mut lines = vec![
        ROOT.to_owned(),
        "  <?macro Fautif id?>".to_owned(),
        "    <x>{/ouvert</x>".to_owned(),
        "  <?endmacro?>".to_owned(),
        "  <devices>".to_owned(),
    ];
    for i in 1..=12 {
        lines.push(format!("    <n{i:02}/>"));
    }
    lines.push("    <zone>".to_owned());
    lines.push("      <?expand Fautif id='1'?>".to_owned());
    lines.push("    </zone>".to_owned());
    lines.push("  </devices>".to_owned());
    lines.push(END.to_owned());
    let source = format!("{}\n", lines.join("\n"));
    let e = parse(&source).expect_err("accolade non fermée dans le corps de la macro");
    let TemplateError::InMacro { call, source } = &e else {
        panic!("attendu : DansMacro, obtenu {e:?}");
    };
    assert_eq!(*call, pos(19, 7));
    assert!(
        matches!(&**source, TemplateError::MalformedExpression { position, .. } if *position == pos(3, 8)),
        "la source est l'erreur du corps, à sa position dans le fichier : {source:?}"
    );
    assert_eq!(*e.position(), pos(19, 7));
    assert!(e.to_string().starts_with("t.xml:19:7"), "{e}");

    let letter_case = doc(&[
        ROOT,
        "  <?macro Casse?><a><b></a><?endmacro?>",
        "  <?expand Casse?>",
        END,
    ]);
    let e = parse(&letter_case).expect_err("fragment mal équilibré");
    let TemplateError::InMacro { call, source } = &e else {
        panic!("attendu : DansMacro, obtenu {e:?}");
    };
    assert_eq!(*call, pos(3, 3));
    assert!(
        matches!(&**source, TemplateError::XmlInvalid { position, .. } if *position == pos(2, 24)),
        "{source:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Erreurs de lecture, positions, dépendances
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TECH-4
#[test]
fn xml_error_malformed() {
    let not_closed = format!("{ROOT}\n  <a>\n    <b>\n");
    let second_root = format!("{ROOT}\n{END}\n<autre/>\n");
    let doctype = format!("<!DOCTYPE a>\n{ROOT}\n{END}\n");
    let case = [
        (
            "balises mal ordonnées",
            doc(&[ROOT, "<a><b></a>", END]),
            pos(2, 7),
        ),
        (
            "élément non fermé en fin de fichier : le plus intérieur",
            not_closed,
            pos(3, 5),
        ),
        (
            "entité inconnue",
            doc(&[ROOT, "<a>&inconnue;</a>", END]),
            pos(2, 4),
        ),
        (
            "attribut en double",
            doc(&[ROOT, r#"<a tags="merge" tags="delete"/>"#, END]),
            pos(2, 17),
        ),
        ("seconde racine", second_root, pos(3, 1)),
        ("DOCTYPE refusé", doctype, pos(1, 1)),
    ];
    for (name, source, expected_value) in case {
        let e = parse(&source).expect_err(name);
        assert!(
            matches!(&e, TemplateError::XmlInvalid { position, .. } if *position == expected_value),
            "cas {name} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-MACRO-07
#[test]
fn character_positions_per_error() {
    let accented = doc(&[ROOT, r#"<d>é日本😀</d><a tags="x"/>"#, END]);
    let e = parse(&accented).expect_err("attribut invalide après des caractères larges");
    assert_eq!(
        e,
        TemplateError::InvalidAttribute {
            position: pos(2, 12),
            name: "tags".to_owned(),
            value: "x".to_owned(),
        },
        "la colonne compte des caractères, ni des octets ni des unités UTF-16"
    );
    assert_eq!(e.position().to_string(), "t.xml:2:12");
    assert!(e.to_string().starts_with("t.xml:2:12"), "{e}");

    let expression = doc(&[ROOT, "<d>日本😀{/x</d>", END]);
    let e = parse(&expression).expect_err("accolade après des caractères larges");
    assert!(
        matches!(&e, TemplateError::MalformedExpression { position, .. } if *position == pos(2, 7)),
        "{e:?}"
    );

    let instruction = doc(&[ROOT, "<d>é</d><?foo?>", END]);
    let e = parse(&instruction).expect_err("instruction inconnue après un accent");
    assert_eq!(
        e,
        TemplateError::UnknownInstruction {
            position: pos(2, 9),
            name: "foo".to_owned()
        }
    );

    let tab = format!("{ROOT}\n\t<a tags=\"x\"/>\n{END}\n");
    let e = parse(&tab).expect_err("tabulation");
    assert_eq!(*e.position(), pos(2, 2), "une tabulation vaut une colonne");

    let crlf = format!("{ROOT}\r\n  <a tags=\"x\"/>\r\n{END}\r\n");
    let e = parse(&crlf).expect_err("fins de ligne \\r\\n");
    assert_eq!(*e.position(), pos(2, 3), "\\r\\n compte pour un seul saut");

    let mix = format!("{ROOT}\r\n\r  <a tags=\"x\"/>\r{END}");
    let e = parse(&mix).expect_err("\\r\\n puis \\r seul");
    assert_eq!(*e.position(), pos(3, 3), "\\r seul est un saut de ligne");

    let bom = "\u{feff}<autre/>\n";
    let e = parse(bom).expect_err("racine invalide après un BOM");
    assert_eq!(
        e,
        TemplateError::InvalidRoot {
            position: pos(1, 1)
        },
        "le BOM n'est pas compté"
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-01, NSO-TEMPLATE-STRUCTURE-02
#[test]
fn declaration_xml_comments_and_bom_ignored() {
    let source = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- en-tête -->\n{ROOT}\n  <!-- note -->\n  <a/>\n{END}\n"
    );
    let t = parse(&source).expect("déclaration et commentaires");
    assert_eq!(position_element(t.root()), Some(&pos(3, 1)));
    assert_eq!(
        children(t.root()).len(),
        1,
        "le commentaire n'est pas un nœud"
    );
    assert_eq!(element_name(&children(t.root())[0]), Some("a"));

    let with_bom = format!("\u{feff}{ROOT}\n  <a/>\n{END}\n");
    let t = parse(&with_bom).expect("BOM en tête");
    assert_eq!(position_element(t.root()), Some(&pos(1, 1)));
}

// exigence: BRIEF-TEST-1, NSO-TEMPLATE-STRUCTURE-01
#[test]
fn size_and_depth_limits() {
    let too_huge = format!("<!--{}-->", "x".repeat(8 * 1024 * 1024));
    let e = parse(&too_huge).expect_err("plus de 8 Mio");
    assert_eq!(
        e,
        TemplateError::LimitExceeded {
            position: pos(1, 1),
            limit: TemplateLimit::Size
        }
    );

    let nested = |levels: usize| {
        let mut lines = vec![ROOT.to_owned()];
        for _ in 0..levels {
            lines.push("<n>".to_owned());
        }
        for _ in 0..levels {
            lines.push("</n>".to_owned());
        }
        lines.push(END.to_owned());
        format!("{}\n", lines.join("\n"))
    };
    assert!(parse(&nested(60)).is_ok(), "60 niveaux restent permis");
    let e = parse(&nested(200)).expect_err("plus de 64 niveaux");
    assert!(
        matches!(
            &e,
            TemplateError::LimitExceeded { position, limit: TemplateLimit::Depth }
                if (65..=66).contains(&position.line)
        ),
        "l'erreur est à l'élément qui dépasse la limite : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn dependencies_listed_in_order() {
    let source = doc(&[
        ROOT,
        "<a>{/a/b}</a>",
        "<b>x{$X}y{/a/b}</b>",
        "<?foreach {/c}?><k/><?end?>",
        "<?if {/d}?><i/><?end?>",
        END,
    ]);
    let t = parse(&source).expect("template valide");
    assert_eq!(t.dependencies(), vec!["/a/b", "$X", "/c", "/d"]);

    let attributes = doc(&[
        ROOT,
        r#"<e insert="after" value="{/v}" guard="{/g}">{/t}</e>"#,
        END,
    ]);
    let t = parse(&attributes).expect("value et guard");
    assert_eq!(t.dependencies(), vec!["/v", "/g", "/t"]);

    let macros = doc(&[
        ROOT,
        "  <?macro M v='{/m}'?><k>$v</k><?endmacro?>",
        "  <?expand M?>",
        "  <?expand M?>",
        "  <?expand M v='{/n}'?>",
        END,
    ]);
    let t = parse(&macros).expect("macros développées");
    assert_eq!(
        t.dependencies(),
        vec!["/m", "/n"],
        "les expressions des macros développées comptent, sans doublon exact"
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-08, NSO-TEMPLATE-INSTRUCTION-03, NSO-TEMPLATE-INSTRUCTION-04
#[test]
fn dependencies_all_for_context_change() {
    let toggle = doc(&[ROOT, "  <?switch-context x?>", END]);
    let t = parse(&toggle).expect("switch-context");
    assert_eq!(t.dependencies(), vec!["/"]);
    let root = doc(&[ROOT, "  <a>{/x}</a>", "  <?set-root-node {/m}?>", END]);
    let t = parse(&root).expect("set-root-node");
    assert!(
        t.dependencies().contains(&"/".to_owned()),
        "{:?}",
        t.dependencies()
    );
    let context = doc(&[
        ROOT,
        "  <a>{/x}</a>",
        "  <?set-context-node {../m}?>",
        END,
    ]);
    let t = parse(&context).expect("set-context-node");
    assert!(
        t.dependencies().contains(&"/".to_owned()),
        "{:?}",
        t.dependencies()
    );
    let simple = doc(&[ROOT, "  <a>{/x}</a>", END]);
    let t = parse(&simple).expect("sans changement de contexte");
    assert_eq!(t.dependencies(), vec!["/x"]);
}

// exigence: NSO-TEMPLATE-STRUCTURE-12, NSO-TEMPLATE-STRUCTURE-13, BRIEF-JUR-1, BRIEF-TRACE-1
#[test]
fn fixtures_of_corpus_parse() {
    for (name, source, point) in CORPUS {
        let t = Template::parse(name, source).unwrap_or_else(|e| panic!("{name} : {e}"));
        assert_eq!(t.servicepoint(), Some(point), "point de service de {name}");
        assert_eq!(
            t.callback_type(),
            CallbackType::Create,
            "type de rappel de {name}"
        );
        assert_eq!(t.name(), name);
    }
    let dependencies = |name: &str| {
        let source = CORPUS
            .iter()
            .find(|c| c.0 == name)
            .map(|c| c.1)
            .unwrap_or("");
        Template::parse(name, source)
            .map(|t| t.dependencies())
            .unwrap_or_default()
    };
    assert_eq!(
        dependencies("service_simple"),
        vec!["/equipement", "/numero", "/client", "/mtu"]
    );
    assert_eq!(
        dependencies("boucle"),
        vec![
            "/equipement",
            "/liens/lien",
            "nom",
            "voisin",
            "$i < 3",
            "$i + 1",
            "$i"
        ]
    );
    assert_eq!(
        dependencies("condition"),
        vec![
            "/equipement",
            "/debit > 1000",
            "/debit > 100",
            "/prioritaire = 'oui'"
        ]
    );
    assert_eq!(dependencies("macros"), vec!["/equipement", "/numero"]);
    assert_eq!(dependencies("operations"), vec!["/equipement", "$DERNIERE"]);
    let contexts: Vec<String> = dependencies("contextes")
        .into_iter()
        .filter(|d| d != "/")
        .collect();
    assert_eq!(
        contexts,
        vec![
            "/equipement",
            "/modeles",
            "modele[nom = 'base']",
            "/modeles/modele[nom = 'base']/acl"
        ]
    );
}

// ---------------------------------------------------------------------------------------------
// Propriétés
// ---------------------------------------------------------------------------------------------

/// Fragments de XML et d'instructions NSO, valides ou non, pour les documents au hasard.
const FRAGMENTS: [&str; 30] = [
    "<a>",
    "</a>",
    "<b tags=\"merge\"/>",
    "<c insert=\"after\" value=\"{/v}\"/>",
    "<?if {/x}?>",
    "<?elif {/y}?>",
    "<?else?>",
    "<?end?>",
    "<?foreach {/l}?>",
    "<?for i=0; {$i < 2}; i={$i + 1}?>",
    "<?set v = {/z}?>",
    "<?macro M p='d'?>",
    "<?endmacro?>",
    "<?expand M p='q'?>",
    "<?copy-tree {/m}?>",
    "<?if-ned-id ned-exemple-1.0?>",
    "<?inconnue x?>",
    "{",
    "}",
    "{/x}",
    "{'}'}",
    "é日本😀",
    "&amp;",
    "&inconnue;",
    "<![CDATA[{/c}]]>",
    "<!-- c -->",
    "\n",
    "\r\n",
    "\t",
    " tags=\"nocreate\" ",
];

/// Un fragment : tiré de la liste, ou texte quelconque court.
fn chunk() -> impl Strategy<Value = String> {
    prop_oneof![
        proptest::sample::select(FRAGMENTS.to_vec()).prop_map(str::to_owned),
        "[ -~é日😀\n\r\t]{0,8}",
    ]
}

/// Morceaux de templates valides, assemblés au hasard (la macro `M` est définie en tête).
const VALID: [&str; 9] = [
    "<n1>{/x}</n1>",
    "<n2>t-{$v}-u</n2>",
    "<?set v = {/z}?>",
    "<?if {/c}?><i/><?else?><j/><?end?>",
    "<?foreach {/l}?><k>{name}</k><?end?>",
    "<?for i=0; {$i < 2}; i={$i + 1}?><m>{$i}</m><?end?>",
    "<?expand M?>",
    "<e tags=\"replace\" insert=\"last\" guard=\"{$G}\"/>",
    "<f child-tags=\"merge\"><g inherit=\"false\">1</g></f>",
];

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_analyse_ne_panique_jamais(
        bytes in prop::collection::vec(any::<u8>(), 0..256),
        chunks in prop::collection::vec(chunk(), 0..24),
        envelope in any::<bool>(),
    ) {
        let raw = String::from_utf8_lossy(&bytes).into_owned();
        let assemble = chunks.concat();
        let structure = if envelope {
            format!("{ROOT}{assemble}{END}")
        } else {
            assemble
        };
        for text in [raw, structure] {
            let lengths = line_lengths(&text);
            match Template::parse("t.xml", &text) {
                Ok(t) => prop_assert_eq!(t.name(), "t.xml"),
                Err(e) => prop_assert!(
                    error_within_bounds(&e, &lengths),
                    "position hors du texte : {e:?}"
                ),
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_analyse_deterministe(
        chunks in prop::collection::vec(proptest::sample::select(VALID.to_vec()), 0..12),
        word in "[a-z]{1,6}",
        envelope in any::<bool>(),
    ) {
        let body = chunks.concat();
        let body = if envelope {
            format!("<w><t>{word}</t>{body}</w>")
        } else {
            body
        };
        let text = format!("{ROOT}<?macro M?><mm>m</mm><?endmacro?>{body}{END}");
        let first_one = Template::parse("t.xml", &text);
        let second = Template::parse("t.xml", &text);
        prop_assert!(first_one.is_ok(), "template valide refusé : {:?}", first_one.as_ref().err());
        prop_assert!(second.is_ok(), "template valide refusé : {:?}", second.as_ref().err());
        if let (Ok(a), Ok(b)) = (&first_one, &second) {
            prop_assert_eq!(a.root(), b.root());
            prop_assert_eq!(a.dependencies(), b.dependencies());
            prop_assert_eq!(a.macros(), b.macros());
        }
    }
}
