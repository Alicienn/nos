//! Tests d'acceptation verrouillés de l'analyse des templates (WP313T) : arbre rendu, instructions,
//! attributs, macros développées, erreurs avec position exacte (contrat WP302 §3).
//!
//! Tous les templates de ces tests sont inventés pour le projet (noms, valeurs et formes). Les six
//! fichiers de `fixtures/templates/` servent aussi de corpus de départ au fuzzing (WP321).
//!
//! Les positions sont écrites à la main : les sources sont des listes de lignes (`doc(&[...])`), si bien
//! que la ligne d'un élément est son rang dans la liste, à partir de 1. La colonne compte des caractères.

use nos_services::erreurs::{ErreurTemplate, LimiteTemplate, PositionTemplate};
use nos_services::template::{
    AffectationTemplate, AttributsTemplate, ExpressionTemplate, GenreNedId, InsertionTemplate,
    InstructionTemplate, NoeudTemplate, OperationTemplate, SegmentValeur, Template, TypeRappel,
};
use proptest::prelude::*;

/// Espace de noms de la racine d'un template.
const NS: &str = "http://tail-f.com/ns/config/1.0";
/// Balise ouvrante de la racine, seule sur la première ligne des sources de test.
const RACINE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">"#;
/// Balise fermante de la racine.
const FIN: &str = "</config-template>";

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
fn pos(ligne: u32, colonne: u32) -> PositionTemplate {
    PositionTemplate::nouvelle("t.xml", ligne, colonne)
}

/// Assemble des lignes en un document (un saut de ligne après chaque ligne).
fn doc(lignes: &[&str]) -> String {
    let mut texte = lignes.join("\n");
    texte.push('\n');
    texte
}

/// Analyse un document sous le nom `t.xml`.
fn analyser(source: &str) -> Result<Template, ErreurTemplate> {
    Template::analyser("t.xml", source)
}

/// Segment statique.
fn stat(texte: &str) -> SegmentValeur {
    SegmentValeur::Statique(texte.to_owned())
}

/// Segment expression, avec la position de son `{`.
fn expr(texte: &str, ligne: u32, colonne: u32) -> SegmentValeur {
    SegmentValeur::Expression {
        texte: texte.to_owned(),
        position: pos(ligne, colonne),
    }
}

/// Expression d'instruction, avec la position de son `{`.
fn exprt(texte: &str, ligne: u32, colonne: u32) -> ExpressionTemplate {
    ExpressionTemplate {
        texte: texte.to_owned(),
        position: pos(ligne, colonne),
    }
}

/// Enfants d'un élément (liste vide pour un autre nœud).
fn enfants(noeud: &NoeudTemplate) -> &[NoeudTemplate] {
    match noeud {
        NoeudTemplate::Element { enfants, .. } => enfants,
        _ => &[],
    }
}

/// Nom local d'un élément.
fn nom_element(noeud: &NoeudTemplate) -> Option<&str> {
    match noeud {
        NoeudTemplate::Element { nom, .. } => Some(nom),
        _ => None,
    }
}

/// Espace de noms effectif d'un élément.
fn espace(noeud: &NoeudTemplate) -> Option<&str> {
    match noeud {
        NoeudTemplate::Element { espace_de_noms, .. } => Some(espace_de_noms),
        _ => None,
    }
}

/// Position d'un élément.
fn position_element(noeud: &NoeudTemplate) -> Option<&PositionTemplate> {
    match noeud {
        NoeudTemplate::Element { position, .. } => Some(position),
        _ => None,
    }
}

/// Attributs de traitement d'un élément.
fn attributs(noeud: &NoeudTemplate) -> Option<&AttributsTemplate> {
    match noeud {
        NoeudTemplate::Element { attributs, .. } => Some(attributs),
        _ => None,
    }
}

/// Instruction portée par un nœud.
fn instruction(noeud: &NoeudTemplate) -> Option<&InstructionTemplate> {
    match noeud {
        NoeudTemplate::Instruction(i) => Some(i),
        _ => None,
    }
}

/// Segments du texte d'une feuille (premier enfant `Texte`), vide sinon.
fn segments_de(feuille: &NoeudTemplate) -> Vec<SegmentValeur> {
    match enfants(feuille).first() {
        Some(NoeudTemplate::Texte { segments, .. }) => segments.clone(),
        _ => Vec::new(),
    }
}

/// Forme sans position : le texte statique tel quel, l'expression entre accolades.
fn forme(segments: &[SegmentValeur]) -> Vec<String> {
    segments
        .iter()
        .map(|s| match s {
            SegmentValeur::Statique(t) => t.clone(),
            SegmentValeur::Expression { texte, .. } => format!("{{{texte}}}"),
        })
        .collect()
}

/// Longueur (en caractères) de chaque ligne d'un texte ; `\r\n`, `\n` et `\r` sont chacun un seul saut.
fn longueurs_de_lignes(texte: &str) -> Vec<usize> {
    let mut longueurs = vec![0usize];
    let mut apres_cr = false;
    for c in texte.chars() {
        match c {
            '\n' if apres_cr => apres_cr = false,
            '\n' | '\r' => {
                longueurs.push(0);
                apres_cr = c == '\r';
            }
            _ => {
                if let Some(derniere) = longueurs.last_mut() {
                    *derniere += 1;
                }
                apres_cr = false;
            }
        }
    }
    longueurs
}

/// Vrai si la position tombe dans le texte (une colonne de plus que la ligne est permise : fin de ligne).
fn position_dans_les_bornes(p: &PositionTemplate, longueurs: &[usize]) -> bool {
    let ligne = p.ligne as usize;
    let colonne = p.colonne as usize;
    (1..=longueurs.len()).contains(&ligne) && (1..=longueurs[ligne - 1] + 1).contains(&colonne)
}

/// Vrai si la position de l'erreur (et, pour une erreur de macro, celle de sa source) est dans le texte.
fn erreur_dans_les_bornes(e: &ErreurTemplate, longueurs: &[usize]) -> bool {
    match e {
        ErreurTemplate::DansMacro { appel, source } => {
            position_dans_les_bornes(appel, longueurs) && erreur_dans_les_bornes(source, longueurs)
        }
        autre => position_dans_les_bornes(autre.position(), longueurs),
    }
}

// ---------------------------------------------------------------------------------------------
// Racine, point de service, type de rappel
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-STRUCTURE-01, NSO-TEMPLATE-STRUCTURE-07
#[test]
fn template_racine_config_template() {
    let source = format!(
        "<config-template xmlns=\"{NS}\" servicepoint=\"vpn-x\">\n  <a/>\n</config-template>\n"
    );
    let t = Template::analyser("services/vpn", &source).expect("template valide");
    assert_eq!(t.nom(), "services/vpn");
    assert_eq!(t.servicepoint(), Some("vpn-x"));
    assert_eq!(t.type_rappel(), TypeRappel::Create);
    assert!(t.macros().is_empty());
    let NoeudTemplate::Element {
        nom,
        espace_de_noms,
        position,
        enfants: sous,
        ..
    } = t.racine()
    else {
        panic!("la racine doit être un élément");
    };
    assert_eq!(nom, "config-template");
    assert_eq!(espace_de_noms, NS);
    assert_eq!(*position, PositionTemplate::nouvelle("services/vpn", 1, 1));
    assert_eq!(sous.len(), 1);
    assert_eq!(nom_element(&sous[0]), Some("a"));
    assert_eq!(espace(&sous[0]), Some(NS), "l'espace de noms est hérité");

    let sans_point = doc(&[RACINE, "  <a/>", FIN]);
    let t = analyser(&sans_point).expect("template sans point de service");
    assert_eq!(t.servicepoint(), None);
    assert_eq!(t.type_rappel(), TypeRappel::Create);
}

// exigence: NSO-TEMPLATE-STRUCTURE-01, NSO-TEMPLATE-STRUCTURE-02, NSO-TEMPLATE-STRUCTURE-12
#[test]
fn service_simple_arbre_complet() {
    let t = Template::analyser(
        "service_simple",
        include_str!("fixtures/templates/service_simple.xml"),
    )
    .expect("service simple");
    let fichier = |l, c| PositionTemplate::nouvelle("service_simple", l, c);
    assert_eq!(t.servicepoint(), Some("pont-acces"));
    let racine = enfants(t.racine());
    assert_eq!(racine.len(), 1);
    let devices = &racine[0];
    assert_eq!(nom_element(devices), Some("devices"));
    assert_eq!(espace(devices), Some("http://tail-f.com/ns/ncs"));
    assert_eq!(position_element(devices), Some(&fichier(2, 3)));
    let device = &enfants(devices)[0];
    assert_eq!(nom_element(device), Some("device"));
    assert_eq!(position_element(device), Some(&fichier(3, 5)));
    assert_eq!(
        attributs(device).and_then(|a| a.operation),
        Some(OperationTemplate::SansCreation)
    );
    assert_eq!(enfants(device).len(), 2);
    let nom = &enfants(device)[0];
    assert_eq!(nom_element(nom), Some("name"));
    assert_eq!(
        segments_de(nom),
        vec![SegmentValeur::Expression {
            texte: "/equipement".to_owned(),
            position: fichier(4, 13)
        }]
    );
    let config = &enfants(device)[1];
    assert_eq!(nom_element(config), Some("config"));
    assert_eq!(
        attributs(config).and_then(|a| a.operation),
        Some(OperationTemplate::Fusion)
    );
    let interface = &enfants(config)[0];
    assert_eq!(nom_element(interface), Some("interface"));
    assert_eq!(espace(interface), Some("urn:exemple:interfaces"));
    assert_eq!(enfants(interface).len(), 3);
    let (lien, description, mtu) = (
        &enfants(interface)[0],
        &enfants(interface)[1],
        &enfants(interface)[2],
    );
    assert_eq!(
        espace(lien),
        Some("urn:exemple:interfaces"),
        "l'espace de noms de l'interface est hérité par ses enfants"
    );
    assert_eq!(
        segments_de(lien),
        vec![
            stat("lien-"),
            SegmentValeur::Expression {
                texte: "/numero".to_owned(),
                position: fichier(7, 22)
            }
        ]
    );
    assert_eq!(
        segments_de(description),
        vec![
            stat("acces "),
            SegmentValeur::Expression {
                texte: "/client".to_owned(),
                position: fichier(8, 30)
            }
        ]
    );
    assert_eq!(
        segments_de(mtu),
        vec![SegmentValeur::Expression {
            texte: "/mtu".to_owned(),
            position: fichier(9, 16)
        }]
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-01
#[test]
fn racine_invalide_refusee() {
    let autre_espace = r#"<config-template xmlns="urn:autre"/>"#;
    let cas = [
        (
            "autre nom de racine",
            format!("<autre xmlns=\"{NS}\"/>\n"),
            pos(1, 1),
        ),
        (
            "racine dans un autre espace de noms",
            format!("{autre_espace}\n"),
            pos(1, 1),
        ),
        (
            "racine sans espace de noms",
            "<config-template/>\n".to_owned(),
            pos(1, 1),
        ),
        (
            "racine après la déclaration XML et un commentaire",
            format!("<?xml version=\"1.0\"?>\n<!-- note -->\n  {autre_espace}\n"),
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
    for (nom, source, attendue) in cas {
        let e = analyser(&source).expect_err(nom);
        assert_eq!(
            e,
            ErreurTemplate::RacineInvalide { position: attendue },
            "cas : {nom}"
        );
    }
    let e = analyser("abc").expect_err("texte qui n'est pas du XML");
    assert!(
        matches!(&e, ErreurTemplate::XmlInvalide { position, .. } if *position == pos(1, 1)),
        "un texte sans XML est une erreur XML à son premier caractère : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-08
#[test]
fn cbtype_reconnu() {
    for (valeur, attendu) in [
        ("create", TypeRappel::Create),
        ("pre-modification", TypeRappel::PreModification),
        ("post-modification", TypeRappel::PostModification),
    ] {
        let source = format!("<config-template xmlns=\"{NS}\" cbtype=\"{valeur}\"/>\n");
        let t = analyser(&source).expect(valeur);
        assert_eq!(t.type_rappel(), attendu, "cbtype={valeur}");
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-08, NSO-TEMPLATE-STRUCTURE-07
#[test]
fn cbtype_inconnu_refuse() {
    let cas = [
        ("cbtype", "autre"),
        ("servicepoint", ""),
        ("component-type", "x"),
        ("state", "y"),
    ];
    for (nom, valeur) in cas {
        let source = format!("<config-template xmlns=\"{NS}\" {nom}=\"{valeur}\"/>\n");
        let e = analyser(&source).expect_err(nom);
        assert_eq!(
            e,
            ErreurTemplate::AttributInvalide {
                position: pos(1, 1),
                nom: nom.to_owned(),
                valeur: valeur.to_owned(),
            },
            "attribut {nom}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Valeurs et expressions
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-VALEUR-02, NSO-TEMPLATE-VALEUR-03
#[test]
fn substitutions_accolades() {
    let source = doc(&[
        RACINE,
        "<tunnel>tunnel-{/id}-pe-{$PE}</tunnel>",
        "<a>{ /x/y }</a>",
        "<b>a}b</b>",
        "<c>a &amp; {/z}</c>",
        "<d>",
        "    {/x}",
        "</d>",
        "<e>{concat('}', /x)}</e>",
        "<f>{'{'}</f>",
        FIN,
    ]);
    let t = analyser(&source).expect("template valide");
    let ligne = enfants(t.racine());
    // tunnel, a, b, c, d, e, f : sept éléments
    assert_eq!(ligne.len(), 7);
    let texte = enfants(&ligne[0]);
    assert_eq!(texte.len(), 1);
    assert_eq!(
        texte[0],
        NoeudTemplate::Texte {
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
        segments_de(&ligne[1]),
        vec![expr("/x/y", 3, 4)],
        "espaces de bord retirés de l'expression"
    );
    assert_eq!(
        segments_de(&ligne[2]),
        vec![stat("a}b")],
        "une accolade fermante hors expression est un caractère ordinaire"
    );
    assert_eq!(
        segments_de(&ligne[3]),
        vec![stat("a & "), expr("/z", 5, 12)],
        "l'entité est décodée dans le texte, la colonne se compte dans le fichier brut"
    );
    assert_eq!(
        segments_de(&ligne[4]),
        vec![expr("/x", 7, 5)],
        "espaces et sauts de ligne de bord retirés"
    );
    assert_eq!(
        forme(&segments_de(&ligne[5])),
        vec!["{concat('}', /x)}".to_owned()],
        "une accolade fermante dans un littéral ne ferme pas l expression"
    );
    let apostrophe = analyser(&doc(&[RACINE, "<f>{'{'}</f>", FIN])).expect("accolade littérale");
    assert_eq!(
        segments_de(&enfants(apostrophe.racine())[0]),
        vec![expr("'{'", 2, 4)]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn erreur_expression_accolade_non_fermee() {
    let cas = [
        (
            "accolade non fermée",
            doc(&[RACINE, "<a>{/invalide</a>", FIN]),
            pos(2, 4),
        ),
        ("accolade vide", doc(&[RACINE, "<a>{}</a>", FIN]), pos(2, 4)),
        (
            "accolade d'espaces",
            doc(&[RACINE, "<a>ab{   }</a>", FIN]),
            pos(2, 6),
        ),
        (
            "accolade non fermée dans une instruction",
            doc(&[RACINE, "<a>", "  <?if {/x?>", "  <?end?>", "</a>", FIN]),
            pos(3, 8),
        ),
        (
            "accolade non fermée après un texte statique",
            doc(&[RACINE, "<a>début {/x et fin</a>", FIN]),
            pos(2, 10),
        ),
    ];
    for (nom, source, attendue) in cas {
        let e = analyser(&source).expect_err(nom);
        assert!(
            matches!(&e, ErreurTemplate::ExpressionMalFormee { position, .. } if *position == attendue),
            "cas {nom} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-VALEUR-03, NSO-TEMPLATE-VALEUR-02
#[test]
fn cdata_est_un_texte_ordinaire() {
    let source = doc(&[RACINE, "<a><![CDATA[x<y & {/z}]]></a>", FIN]);
    let t = analyser(&source).expect("CDATA");
    assert_eq!(
        segments_de(&enfants(t.racine())[0]),
        vec![stat("x<y & "), expr("/z", 2, 19)],
        "le contenu d'une section CDATA est pris tel quel, mais une accolade ouvrante y ouvre une expression"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-03
#[test]
fn contenu_mixte_refuse() {
    let cas = [
        (
            "texte avant un enfant",
            doc(&[RACINE, "<a>texte<b/></a>", FIN]),
            pos(2, 4),
        ),
        (
            "texte après un enfant",
            doc(&[RACINE, "<a><b/>texte</a>", FIN]),
            pos(2, 8),
        ),
        (
            "texte seul sur sa ligne entre éléments",
            doc(&[RACINE, "<a>", "  texte", "  <b/>", "</a>", FIN]),
            pos(3, 3),
        ),
    ];
    for (nom, source, attendue) in cas {
        let e = analyser(&source).expect_err(nom);
        assert!(
            matches!(&e, ErreurTemplate::XmlInvalide { position, .. } if *position == attendue),
            "cas {nom} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-05, NSO-TEMPLATE-VALEUR-03
#[test]
fn instruction_dans_un_texte_refusee() {
    let cas = [
        (
            "après du texte",
            doc(&[RACINE, "<a>texte<?set v = 1?>suite</a>", FIN]),
            pos(2, 9),
            "set",
        ),
        (
            "juste après la balise",
            doc(&[RACINE, "<a>x<?set v = 1?></a>", FIN]),
            pos(2, 5),
            "set",
        ),
    ];
    for (nom, source, attendue, instruction) in cas {
        let e = analyser(&source).expect_err(nom);
        assert_eq!(
            e,
            ErreurTemplate::InstructionInattendue {
                position: attendue,
                nom: instruction.to_owned()
            },
            "cas {nom}"
        );
    }
}

// ---------------------------------------------------------------------------------------------
// Attributs
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-OPERATION-01, NSO-TEMPLATE-STRUCTURE-03
#[test]
fn attributs_tags_operations() {
    let source = doc(&[
        RACINE,
        r#"<a tags="merge"/>"#,
        r#"<b tags="replace"/>"#,
        r#"<c tags="create"/>"#,
        r#"<d tags="nocreate"/>"#,
        r#"<e tags="delete"/>"#,
        "<f/>",
        FIN,
    ]);
    let t = analyser(&source).expect("cinq opérations");
    let sous = enfants(t.racine());
    assert_eq!(sous.len(), 6);
    let attendus = [
        Some(OperationTemplate::Fusion),
        Some(OperationTemplate::Remplacement),
        Some(OperationTemplate::Creation),
        Some(OperationTemplate::SansCreation),
        Some(OperationTemplate::Suppression),
        None,
    ];
    for (i, attendu) in attendus.into_iter().enumerate() {
        assert_eq!(
            attributs(&sous[i]),
            Some(&AttributsTemplate {
                operation: attendu,
                ..AttributsTemplate::default()
            }),
            "élément n° {i}"
        );
    }
}

// exigence: NSO-TEMPLATE-OPERATION-01
#[test]
fn tags_inconnu_refuse() {
    let cas = [
        (
            "tags inconnu",
            doc(&[
                RACINE,
                r#"<ok tags="merge"/>"#,
                r#"  <a tags="fusionner"/>"#,
                FIN,
            ]),
            ErreurTemplate::AttributInvalide {
                position: pos(3, 3),
                nom: "tags".to_owned(),
                valeur: "fusionner".to_owned(),
            },
        ),
        (
            "child-tags inconnu",
            doc(&[RACINE, r#"<a child-tags="autre"/>"#, FIN]),
            ErreurTemplate::AttributInvalide {
                position: pos(2, 1),
                nom: "child-tags".to_owned(),
                valeur: "autre".to_owned(),
            },
        ),
        (
            "inherit ni true ni false",
            doc(&[RACINE, r#"<a inherit="peut-etre"/>"#, FIN]),
            ErreurTemplate::AttributInvalide {
                position: pos(2, 1),
                nom: "inherit".to_owned(),
                valeur: "peut-etre".to_owned(),
            },
        ),
        (
            "attribut inconnu",
            doc(&[RACINE, r#"<a couleur="bleu"/>"#, FIN]),
            ErreurTemplate::AttributInvalide {
                position: pos(2, 1),
                nom: "couleur".to_owned(),
                valeur: "bleu".to_owned(),
            },
        ),
    ];
    for (nom, source, attendue) in cas {
        let e = analyser(&source).expect_err(nom);
        assert_eq!(e, attendue, "cas : {nom}");
    }
}

// exigence: NSO-TEMPLATE-OPERATION-09, NSO-TEMPLATE-OPERATION-10, NSO-TEMPLATE-OPERATION-12
#[test]
fn child_tags_et_inherit() {
    let source = doc(&[
        RACINE,
        r#"<a tags="nocreate" child-tags="merge"/>"#,
        r#"<b inherit="false"/>"#,
        r#"<c inherit="true"/>"#,
        r#"<d child-tags="delete" inherit="false"/>"#,
        FIN,
    ]);
    let t = analyser(&source).expect("child-tags et inherit");
    let sous = enfants(t.racine());
    assert_eq!(sous.len(), 4);
    let a = attributs(&sous[0]).expect("élément");
    assert_eq!(a.operation, Some(OperationTemplate::SansCreation));
    assert_eq!(a.operation_enfants, Some(OperationTemplate::Fusion));
    assert_eq!(a.heritage, None);
    let b = attributs(&sous[1]).expect("élément");
    assert_eq!(b.heritage, Some(false));
    assert_eq!(b.operation_enfants, None);
    let c = attributs(&sous[2]).expect("élément");
    assert_eq!(c.heritage, Some(true));
    let d = attributs(&sous[3]).expect("élément");
    assert_eq!(
        d.operation_enfants,
        Some(OperationTemplate::Suppression),
        "avec child-tags et inherit ensemble, child-tags reste présent (il l'emporte à l'évaluation)"
    );
}

// exigence: NSO-TEMPLATE-ORDRE-01, NSO-TEMPLATE-ORDRE-03, NSO-TEMPLATE-ORDRE-05
#[test]
fn insert_et_guard() {
    let source = doc(&[
        RACINE,
        r#"<ligne insert="first"/>"#,
        r#"<ligne insert="last"/>"#,
        r#"<ligne insert="after" value="x"/>"#,
        r#"<ligne insert="before" value="{/prec}"/>"#,
        r#"<ligne insert="last" guard="deny-all"/>"#,
        r#"<ligne insert="last" guard="{$DERNIERE}"/>"#,
        "<ligne/>",
        FIN,
    ]);
    let t = analyser(&source).expect("insert et guard");
    let sous = enfants(t.racine());
    assert_eq!(sous.len(), 7);
    let attendus = [
        AttributsTemplate {
            insertion: Some(InsertionTemplate::Premier),
            ..AttributsTemplate::default()
        },
        AttributsTemplate {
            insertion: Some(InsertionTemplate::Dernier),
            ..AttributsTemplate::default()
        },
        AttributsTemplate {
            insertion: Some(InsertionTemplate::Apres(vec![stat("x")])),
            ..AttributsTemplate::default()
        },
        AttributsTemplate {
            insertion: Some(InsertionTemplate::Avant(vec![expr("/prec", 5, 31)])),
            ..AttributsTemplate::default()
        },
        AttributsTemplate {
            insertion: Some(InsertionTemplate::Dernier),
            garde: Some(vec![stat("deny-all")]),
            ..AttributsTemplate::default()
        },
        AttributsTemplate {
            insertion: Some(InsertionTemplate::Dernier),
            garde: Some(vec![expr("$DERNIERE", 7, 29)]),
            ..AttributsTemplate::default()
        },
        AttributsTemplate::default(),
    ];
    for (i, attendu) in attendus.iter().enumerate() {
        assert_eq!(attributs(&sous[i]), Some(attendu), "ligne n° {}", i + 2);
    }
}

// exigence: NSO-TEMPLATE-ORDRE-01
#[test]
fn insert_sans_value_refuse() {
    let cas = [
        ("before sans value", r#"<ligne insert="before"/>"#, "insert"),
        ("after sans value", r#"<ligne insert="after"/>"#, "insert"),
        ("value sans insert", r#"<ligne value="x"/>"#, "value"),
        ("guard sans insert", r#"<ligne guard="deny-all"/>"#, "guard"),
        ("insert inconnu", r#"<ligne insert="milieu"/>"#, "insert"),
    ];
    for (nom, ligne, attribut) in cas {
        let source = doc(&[RACINE, "<ok/>", ligne, FIN]);
        let e = analyser(&source).expect_err(nom);
        assert!(
            matches!(
                &e,
                ErreurTemplate::AttributInvalide { position, nom: n, .. }
                    if *position == pos(3, 1) && n == attribut
            ),
            "cas {nom} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-STRUCTURE-02, NSO-TEMPLATE-STRUCTURE-03
#[test]
fn espaces_de_noms_et_prefixes() {
    let source = doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:p="urn:un">"#,
        r#"  <a xmlns="urn:deux" xmlns:q="urn:trois"><b/></a>"#,
        "  <c/>",
        FIN,
    ]);
    let t = analyser(&source).expect("préfixes");
    let mut prefixes = t.prefixes_declares();
    prefixes.sort();
    assert_eq!(
        prefixes,
        vec![
            ("p".to_owned(), "urn:un".to_owned()),
            ("q".to_owned(), "urn:trois".to_owned())
        ]
    );
    let sous = enfants(t.racine());
    assert_eq!(espace(&sous[0]), Some("urn:deux"));
    assert_eq!(espace(&enfants(&sous[0])[0]), Some("urn:deux"));
    assert_eq!(
        espace(&sous[1]),
        Some(NS),
        "l'espace de noms d'un frère n'est pas celui de son voisin"
    );

    let conflit = doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:p="urn:un">"#,
        r#"  <a xmlns:p="urn:autre"/>"#,
        FIN,
    ]);
    let e = analyser(&conflit).expect_err("même préfixe, deux espaces");
    assert!(
        matches!(
            &e,
            ErreurTemplate::AttributInvalide { position, nom, .. }
                if *position == pos(2, 3) && nom == "xmlns:p"
        ),
        "{e:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Instructions
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-SI-02
#[test]
fn instructions_si_elif_else_end() {
    let source = doc(&[
        RACINE,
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
        FIN,
    ]);
    let t = analyser(&source).expect("si, sinon si, sinon");
    let a = &enfants(t.racine())[0];
    assert_eq!(
        enfants(a).len(),
        1,
        "les espaces entre instructions ne sont pas gardés"
    );
    let Some(InstructionTemplate::Si {
        branches,
        sinon,
        position,
    }) = instruction(&enfants(a)[0])
    else {
        panic!("attendu : un bloc Si");
    };
    assert_eq!(*position, pos(3, 3));
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0].0, vec![expr("/x > 1", 3, 8)]);
    assert_eq!(branches[0].1.len(), 1);
    assert_eq!(nom_element(&branches[0].1[0]), Some("b"));
    assert_eq!(branches[1].0, vec![expr("/x > 0", 5, 10)]);
    assert_eq!(
        branches[1].1.len(),
        1,
        "le corps du elif est le Si imbriqué"
    );
    let Some(InstructionTemplate::Si {
        branches: internes,
        sinon: sinon_interne,
        position: position_interne,
    }) = instruction(&branches[1].1[0])
    else {
        panic!("attendu : un Si imbriqué");
    };
    assert_eq!(*position_interne, pos(6, 5));
    assert_eq!(internes.len(), 1);
    assert_eq!(internes[0].0, vec![expr("/y", 6, 10)]);
    assert_eq!(nom_element(&internes[0].1[0]), Some("c"));
    assert_eq!(*sinon_interne, None);
    let sinon = sinon.as_ref().expect("branche else");
    assert_eq!(sinon.len(), 1);
    assert_eq!(nom_element(&sinon[0]), Some("d"));

    let seul = analyser(&doc(&[RACINE, "<?if {/x}?><b/><?end?>", FIN])).expect("if seul");
    let Some(InstructionTemplate::Si {
        branches, sinon, ..
    }) = instruction(&enfants(seul.racine())[0])
    else {
        panic!("attendu : un bloc Si");
    };
    assert_eq!(branches.len(), 1);
    assert_eq!(*sinon, None);
}

// exigence: NSO-TEMPLATE-SI-01
#[test]
fn instruction_inattendue_refusee() {
    struct Cas<'a> {
        nom: &'a str,
        lignes: &'a [&'a str],
        ligne: u32,
        colonne: u32,
    }
    let cas = [
        Cas {
            nom: "elif",
            lignes: &[RACINE, "<a>", "  <?elif {/x}?>", "</a>", FIN],
            ligne: 3,
            colonne: 3,
        },
        Cas {
            nom: "else",
            lignes: &[RACINE, "<a>", "  <?else?>", "</a>", FIN],
            ligne: 3,
            colonne: 3,
        },
        Cas {
            nom: "end",
            lignes: &[RACINE, "<a>", "  <?end?>", "</a>", FIN],
            ligne: 3,
            colonne: 3,
        },
        Cas {
            nom: "else",
            lignes: &[
                RACINE,
                "<a>",
                "  <?if {/x}?>",
                "  <?else?>",
                "  <?else?>",
                "  <?end?>",
                "</a>",
                FIN,
            ],
            ligne: 5,
            colonne: 3,
        },
        Cas {
            nom: "elif",
            lignes: &[
                RACINE,
                "<a>",
                "  <?if {/x}?>",
                "  <?else?>",
                "  <?elif {/y}?>",
                "  <?end?>",
                "</a>",
                FIN,
            ],
            ligne: 5,
            colonne: 3,
        },
        Cas {
            nom: "end",
            lignes: &[
                RACINE,
                "<a>",
                "  <?if {/x}?><b/><?end?>",
                "  <?end?>",
                "</a>",
                FIN,
            ],
            ligne: 4,
            colonne: 3,
        },
        Cas {
            nom: "endmacro",
            lignes: &[RACINE, "  <?endmacro?>", FIN],
            ligne: 2,
            colonne: 3,
        },
        Cas {
            nom: "macro",
            lignes: &[
                RACINE,
                "  <a>",
                "    <?macro M?><?endmacro?>",
                "  </a>",
                FIN,
            ],
            ligne: 3,
            colonne: 5,
        },
    ];
    for c in cas {
        let source = doc(c.lignes);
        let e = analyser(&source).expect_err(c.nom);
        assert_eq!(
            e,
            ErreurTemplate::InstructionInattendue {
                position: pos(c.ligne, c.colonne),
                nom: c.nom.to_owned()
            },
            "cas : {} (ligne {})",
            c.nom,
            c.ligne
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-05
#[test]
fn instruction_inconnue_refusee() {
    let e = analyser(&doc(&[RACINE, "  <?foo bar?>", FIN])).expect_err("instruction inconnue");
    assert_eq!(
        e,
        ErreurTemplate::InstructionInconnue {
            position: pos(2, 3),
            nom: "foo".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-BOUCLE-01, NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-MACRO-01
#[test]
fn erreur_instruction_non_fermee() {
    struct Cas<'a> {
        nom: &'a str,
        lignes: &'a [&'a str],
        instruction: &'a str,
        ligne: u32,
        colonne: u32,
    }
    let cas = [
        Cas {
            nom: "if sans end dans un élément",
            lignes: &[RACINE, "<a>", "  <?if {/x}?>", "  <b/>", "</a>", FIN],
            instruction: "if",
            ligne: 3,
            colonne: 3,
        },
        Cas {
            nom: "foreach sans end sous la racine",
            lignes: &[RACINE, "  <?foreach {/l}?>", "  <b/>", FIN],
            instruction: "foreach",
            ligne: 2,
            colonne: 3,
        },
        Cas {
            nom: "for sans end",
            lignes: &[RACINE, "  <?for i=0; {$i < 2}; i={$i + 1}?>", "  <b/>", FIN],
            instruction: "for",
            ligne: 2,
            colonne: 3,
        },
        Cas {
            nom: "end hors de l'élément de l'ouverture",
            lignes: &[RACINE, "<a><?if {/x}?></a><?end?>", FIN],
            instruction: "if",
            ligne: 2,
            colonne: 4,
        },
        Cas {
            nom: "macro sans endmacro",
            lignes: &[RACINE, "  <?macro M?>", "  <a/>", FIN],
            instruction: "macro",
            ligne: 2,
            colonne: 3,
        },
    ];
    for c in cas {
        let source = doc(c.lignes);
        let e = analyser(&source).expect_err(c.nom);
        assert_eq!(
            e,
            ErreurTemplate::InstructionNonFermee {
                position: pos(c.ligne, c.colonne),
                instruction: c.instruction.to_owned()
            },
            "cas : {}",
            c.nom
        );
    }
}

// exigence: NSO-TEMPLATE-SI-01
#[test]
fn erreur_de_lecture_gagne_sur_instruction_non_fermee() {
    let ouverte = doc(&[RACINE, "  <?if {/x}?>", r#"  <a tags="x"/>"#, FIN]);
    let e = analyser(&ouverte).expect_err("attribut invalide dans un bloc ouvert");
    assert!(
        matches!(&e, ErreurTemplate::AttributInvalide { position, .. } if *position == pos(3, 3)),
        "une erreur de lecture plus tôt gagne sur l'instruction non fermée : {e:?}"
    );
    let deux = doc(&[RACINE, r#"  <a tags="x"/>"#, r#"  <b tags="y"/>"#, FIN]);
    let e = analyser(&deux).expect_err("deux attributs invalides");
    assert!(
        matches!(&e, ErreurTemplate::AttributInvalide { position, valeur, .. } if *position == pos(2, 3) && valeur == "x"),
        "la première erreur du document est rendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-BOUCLE-01
#[test]
fn boucle_foreach() {
    let source = doc(&[
        RACINE,
        "<a>",
        "  <?foreach {/endpoints/endpoint}?>",
        "    <b>{name}</b>",
        "  <?end?>",
        "</a>",
        FIN,
    ]);
    let t = analyser(&source).expect("foreach");
    let a = &enfants(t.racine())[0];
    assert_eq!(enfants(a).len(), 1);
    let Some(InstructionTemplate::PourChaque {
        expression,
        corps,
        position,
    }) = instruction(&enfants(a)[0])
    else {
        panic!("attendu : PourChaque");
    };
    assert_eq!(*expression, exprt("/endpoints/endpoint", 3, 13));
    assert_eq!(*position, pos(3, 3));
    assert_eq!(corps.len(), 1);
    assert_eq!(nom_element(&corps[0]), Some("b"));
    assert_eq!(segments_de(&corps[0]), vec![expr("name", 4, 8)]);

    let sans_accolades = doc(&[
        RACINE,
        "<a>",
        "  <?foreach /endpoints?>",
        "  <?end?>",
        "</a>",
        FIN,
    ]);
    let e = analyser(&sans_accolades).expect_err("foreach sans accolades");
    assert!(
        matches!(
            &e,
            ErreurTemplate::ExpressionMalFormee { position, expression, .. }
                if *position == pos(3, 3) && expression.contains("/endpoints")
        ),
        "{e:?}"
    );
}

// exigence: NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-BOUCLE-05
#[test]
fn boucle_for_trois_clauses() {
    let source = doc(&[
        RACINE,
        "<a>",
        "  <?for i=0; {$i < 4}; i={$i + 1}?>",
        "    <b>{$i}</b>",
        "  <?end?>",
        "  <?for ; {$i < 4}; ?>",
        "    <c/>",
        "  <?end?>",
        "  <?for ; {$i < 4 and /a = ';'}; ?><d/><?end?>",
        "</a>",
        FIN,
    ]);
    let t = analyser(&source).expect("for à trois clauses");
    let a = &enfants(t.racine())[0];
    assert_eq!(enfants(a).len(), 3);
    let Some(InstructionTemplate::Pour {
        initialisation,
        condition,
        pas,
        corps,
        position,
    }) = instruction(&enfants(a)[0])
    else {
        panic!("attendu : Pour");
    };
    assert_eq!(*position, pos(3, 3));
    assert_eq!(
        *initialisation,
        Some(AffectationTemplate {
            nom: "i".to_owned(),
            valeur: vec![stat("0")]
        })
    );
    assert_eq!(*condition, exprt("$i < 4", 3, 14));
    assert_eq!(
        *pas,
        Some(AffectationTemplate {
            nom: "i".to_owned(),
            valeur: vec![expr("$i + 1", 3, 26)]
        })
    );
    assert_eq!(corps.len(), 1);
    assert_eq!(nom_element(&corps[0]), Some("b"));

    let Some(InstructionTemplate::Pour {
        initialisation,
        condition,
        pas,
        corps,
        ..
    }) = instruction(&enfants(a)[1])
    else {
        panic!("attendu : Pour sans initialisation");
    };
    assert_eq!(*initialisation, None);
    assert_eq!(*condition, exprt("$i < 4", 6, 11));
    assert_eq!(*pas, None);
    assert_eq!(corps.len(), 1);

    let Some(InstructionTemplate::Pour { condition, .. }) = instruction(&enfants(a)[2]) else {
        panic!("attendu : Pour avec un ; dans un littéral");
    };
    assert_eq!(
        condition.texte, "$i < 4 and /a = ';'",
        "un ; dans les accolades ou un littéral ne sépare pas les clauses"
    );

    let mauvais = [
        (
            "condition absente",
            doc(&[
                RACINE,
                "<a>",
                "  <?for i=0; ; i={$i + 1}?>",
                "  <?end?>",
                "</a>",
                FIN,
            ]),
        ),
        (
            "deux clauses seulement",
            doc(&[
                RACINE,
                "<a>",
                "  <?for i=0; {$i < 4}?>",
                "  <?end?>",
                "</a>",
                FIN,
            ]),
        ),
        (
            "quatre clauses",
            doc(&[
                RACINE,
                "<a>",
                "  <?for ; {$i < 4}; ; ?>",
                "  <?end?>",
                "</a>",
                FIN,
            ]),
        ),
    ];
    for (nom, source) in mauvais {
        let e = analyser(&source).expect_err(nom);
        assert!(
            matches!(&e, ErreurTemplate::ExpressionMalFormee { position, .. } if *position == pos(3, 3)),
            "cas {nom} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-01, NSO-TEMPLATE-INSTRUCTION-03, NSO-TEMPLATE-INSTRUCTION-04, NSO-TEMPLATE-CONTEXTE-08
#[test]
fn set_et_contextes() {
    let source = doc(&[
        RACINE,
        "<a>",
        "  <?set pe = pe-{/id}?>",
        "  <?set-root-node {/}?>",
        "  <?set-context-node {..}?>",
        "  <?save-context debut?>",
        "  <?switch-context debut?>",
        "</a>",
        FIN,
    ]);
    let t = analyser(&source).expect("set et contextes");
    let a = &enfants(t.racine())[0];
    let instructions: Vec<&InstructionTemplate> =
        enfants(a).iter().filter_map(instruction).collect();
    assert_eq!(instructions.len(), 5);
    assert_eq!(
        *instructions[0],
        InstructionTemplate::Set {
            nom: "pe".to_owned(),
            valeur: vec![stat("pe-"), expr("/id", 3, 17)],
            position: pos(3, 3),
        }
    );
    assert_eq!(
        *instructions[1],
        InstructionTemplate::ChangerRacine {
            expression: exprt("/", 4, 19),
            position: pos(4, 3),
        }
    );
    assert_eq!(
        *instructions[2],
        InstructionTemplate::ChangerContexte {
            expression: exprt("..", 5, 22),
            position: pos(5, 3),
        }
    );
    assert_eq!(
        *instructions[3],
        InstructionTemplate::SauverContexte {
            nom: "debut".to_owned(),
            position: pos(6, 3),
        }
    );
    assert_eq!(
        *instructions[4],
        InstructionTemplate::BasculerContexte {
            nom: "debut".to_owned(),
            position: pos(7, 3),
        }
    );

    let mauvais = [
        ("set sans =", "  <?set pe?>"),
        ("set au nom invalide", "  <?set 1x = a?>"),
        ("save-context sans nom", "  <?save-context?>"),
        ("save-context à deux noms", "  <?save-context a b?>"),
        ("switch-context au nom invalide", "  <?switch-context 9z?>"),
        ("else avec un argument", "  <?if {/x}?><?else /y?><?end?>"),
    ];
    for (nom, ligne) in mauvais {
        let e = analyser(&doc(&[RACINE, "<a>", ligne, "</a>", FIN])).expect_err(nom);
        assert!(
            matches!(&e, ErreurTemplate::ExpressionMalFormee { position, .. } if position.ligne == 3),
            "cas {nom} : {e:?}"
        );
        let colonne = if nom == "else avec un argument" {
            15
        } else {
            3
        };
        assert_eq!(e.position().colonne, colonne, "cas {nom} : colonne du <?");
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-02, NSO-TEMPLATE-INSTRUCTION-05
#[test]
fn copy_tree_reconnu() {
    let source = doc(&[RACINE, "<a>", "  <?copy-tree {/modele/acl}?>", "</a>", FIN]);
    let t = analyser(&source).expect("copy-tree");
    let a = &enfants(t.racine())[0];
    assert_eq!(enfants(a).len(), 1);
    assert_eq!(
        instruction(&enfants(a)[0]),
        Some(&InstructionTemplate::CopieArbre {
            expression: exprt("/modele/acl", 3, 15),
            position: pos(3, 3),
        })
    );
    let sans = doc(&[RACINE, "<a>", "  <?copy-tree /modele?>", "</a>", FIN]);
    let e = analyser(&sans).expect_err("copy-tree sans accolades");
    assert!(
        matches!(&e, ErreurTemplate::ExpressionMalFormee { position, .. } if *position == pos(3, 3)),
        "{e:?}"
    );
}

// exigence: NSO-TEMPLATE-INSTRUCTION-05
#[test]
fn si_ned_id_reconnu() {
    let source = doc(&[
        RACINE,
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
        FIN,
    ]);
    let t = analyser(&source).expect("if-ned-id est reconnu à l'analyse");
    let a = &enfants(t.racine())[0];
    assert_eq!(enfants(a).len(), 2);
    let Some(InstructionTemplate::SiNedId {
        branches,
        sinon,
        position,
    }) = instruction(&enfants(a)[0])
    else {
        panic!("attendu : SiNedId");
    };
    assert_eq!(*position, pos(3, 3));
    assert_eq!(branches.len(), 2);
    assert_eq!(branches[0].0, GenreNedId::Identifiants);
    assert_eq!(branches[0].1, "ned-exemple-1.0 ned-autre-2.1");
    assert_eq!(nom_element(&branches[0].2[0]), Some("b"));
    assert_eq!(branches[1].0, GenreNedId::Motif);
    assert_eq!(branches[1].1, "^ned-motif-.*$");
    assert_eq!(nom_element(&branches[1].2[0]), Some("c"));
    let sinon = sinon.as_ref().expect("else");
    assert_eq!(nom_element(&sinon[0]), Some("d"));
    let Some(InstructionTemplate::SiNedId {
        branches, sinon, ..
    }) = instruction(&enfants(a)[1])
    else {
        panic!("attendu : SiNedId (motif seul)");
    };
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0].0, GenreNedId::Motif);
    assert_eq!(branches[0].1, "^nom-.*$");
    assert_eq!(*sinon, None);
}

// ---------------------------------------------------------------------------------------------
// Macros
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-MACRO-01, NSO-TEMPLATE-MACRO-02, NSO-TEMPLATE-MACRO-05, NSO-TEMPLATE-INSTRUCTION-06, NSO-TEMPLATE-INSTRUCTION-07
#[test]
fn macros_definition_expansion() {
    let source = doc(&[
        RACINE,
        "  <?macro Ligne id nom='defaut'?>",
        "    <ligne><id>$id</id><nom>$nom</nom></ligne>",
        "  <?endmacro?>",
        "  <devices>",
        "    <?expand Ligne id='a1' nom='alpha'?>",
        "    <?expand Ligne id='b2'?>",
        "  </devices>",
        FIN,
    ]);
    let t = analyser(&source).expect("macro et deux expansions");
    assert_eq!(t.macros(), vec!["Ligne".to_owned()]);
    let racine = enfants(t.racine());
    assert_eq!(
        racine.len(),
        1,
        "ni définition ni expansion de macro dans l'arbre"
    );
    let devices = &racine[0];
    assert_eq!(nom_element(devices), Some("devices"));
    let lignes = enfants(devices);
    assert_eq!(lignes.len(), 2);
    assert!(
        lignes.iter().all(|n| nom_element(n) == Some("ligne")),
        "les expansions sont des éléments, aucun nœud de macro : {lignes:?}"
    );
    assert_eq!(position_element(&lignes[0]), Some(&pos(6, 5)));
    assert_eq!(position_element(&lignes[1]), Some(&pos(7, 5)));
    assert_eq!(forme(&segments_de(&enfants(&lignes[0])[0])), vec!["a1"]);
    assert_eq!(forme(&segments_de(&enfants(&lignes[0])[1])), vec!["alpha"]);
    assert_eq!(forme(&segments_de(&enfants(&lignes[1])[0])), vec!["b2"]);
    assert_eq!(
        forme(&segments_de(&enfants(&lignes[1])[1])),
        vec!["defaut"],
        "le paramètre absent prend sa valeur par défaut"
    );
}

// exigence: NSO-TEMPLATE-MACRO-02, NSO-TEMPLATE-MACRO-05
#[test]
fn macros_remplacement_de_parametres() {
    let source = doc(&[
        RACINE,
        "  <?macro D x='a'?><d>$x:{$DEVICE}</d><e>$x/$AUTRE</e><?endmacro?>",
        "  <?expand D?>",
        "  <?expand D x='b'?>",
        "  <?expand D x='$x'?>",
        FIN,
    ]);
    let t = analyser(&source).expect("trois expansions");
    let sous = enfants(t.racine());
    assert_eq!(sous.len(), 6);
    let attendus = [
        (vec!["a:", "{$DEVICE}"], vec!["a/$AUTRE"]),
        (vec!["b:", "{$DEVICE}"], vec!["b/$AUTRE"]),
        (vec!["$x:", "{$DEVICE}"], vec!["$x/$AUTRE"]),
    ];
    for (i, (d, e)) in attendus.iter().enumerate() {
        assert_eq!(nom_element(&sous[2 * i]), Some("d"), "expansion n° {i}");
        assert_eq!(&forme(&segments_de(&sous[2 * i])), d, "expansion n° {i}, d");
        assert_eq!(
            &forme(&segments_de(&sous[2 * i + 1])),
            e,
            "expansion n° {i}, e"
        );
    }
}

// exigence: NSO-TEMPLATE-MACRO-05, NSO-TEMPLATE-MACRO-03
#[test]
fn macro_chaine_a_la_place_d_un_texte() {
    let source = doc(&[
        RACINE,
        "  <?macro Chaine p?>valeur-$p<?endmacro?>",
        "  <a><?expand Chaine p='z'?></a>",
        "  <b><?expand Chaine p='{/y}'?></b>",
        FIN,
    ]);
    let t = analyser(&source).expect("macro chaîne");
    let sous = enfants(t.racine());
    assert_eq!(sous.len(), 2);
    assert_eq!(forme(&segments_de(&sous[0])), vec!["valeur-z"]);
    assert_eq!(forme(&segments_de(&sous[1])), vec!["valeur-", "{/y}"]);
}

// exigence: NSO-TEMPLATE-MACRO-02
#[test]
fn macro_parametre_manquant() {
    let manquant = doc(&[
        RACINE,
        "  <?macro Ligne id nom='defaut'?><l>$id</l><?endmacro?>",
        "  <?expand Ligne nom='x'?>",
        FIN,
    ]);
    let e = analyser(&manquant).expect_err("paramètre sans valeur");
    assert_eq!(
        e,
        ErreurTemplate::MacroParametreManquant {
            position: pos(3, 3),
            macro_nom: "Ligne".to_owned(),
            parametre: "id".to_owned(),
        }
    );
    let inconnu = doc(&[
        RACINE,
        "  <?macro Ligne id nom='defaut'?><l>$id</l><?endmacro?>",
        "  <?expand Ligne id='a' bidon='b'?>",
        FIN,
    ]);
    let e = analyser(&inconnu).expect_err("paramètre qui n'existe pas");
    assert_eq!(
        e,
        ErreurTemplate::AttributInvalide {
            position: pos(3, 3),
            nom: "bidon".to_owned(),
            valeur: "b".to_owned(),
        }
    );
}

// exigence: NSO-TEMPLATE-MACRO-04, NSO-TEMPLATE-MACRO-01
#[test]
fn macro_imbriquee_refusee() {
    let imbriquee = doc(&[
        RACINE,
        "  <?macro Dehors?>",
        "    <?macro Dedans?>",
        "    <?endmacro?>",
        "  <?endmacro?>",
        "  <a/>",
        FIN,
    ]);
    let e = analyser(&imbriquee).expect_err("définition dans une définition");
    assert_eq!(
        e,
        ErreurTemplate::MacroImbriquee {
            position: pos(3, 5)
        }
    );

    let t = Template::analyser("macros", include_str!("fixtures/templates/macros.xml"))
        .expect("une macro peut appeler une macro définie avant elle");
    assert_eq!(t.macros(), vec!["Etiquette".to_owned(), "Paire".to_owned()]);
    let devices = &enfants(t.racine())[0];
    let config = &enfants(&enfants(devices)[0])[1];
    assert_eq!(nom_element(config), Some("config"));
    let sous = enfants(config);
    assert_eq!(sous.len(), 3);
    let mots = |n: &NoeudTemplate| -> Vec<Vec<String>> {
        enfants(n).iter().map(|e| forme(&segments_de(e))).collect()
    };
    assert_eq!(nom_element(&sous[0]), Some("etiquette"));
    assert_eq!(mots(&sous[0]), vec![vec!["e1"], vec!["centre"]]);
    assert_eq!(nom_element(&sous[1]), Some("etiquette"));
    assert_eq!(mots(&sous[1]), vec![vec!["{/numero}"], vec!["bord"]]);
    assert_eq!(nom_element(&sous[2]), Some("paire"));
    assert_eq!(enfants(&sous[2]).len(), 2);
    assert_eq!(forme(&segments_de(&enfants(&sous[2])[0])), vec!["un"]);
    let interieure = &enfants(&sous[2])[1];
    assert_eq!(nom_element(interieure), Some("etiquette"));
    assert_eq!(mots(interieure), vec![vec!["deux"], vec!["haut"]]);
}

// exigence: NSO-TEMPLATE-MACRO-02
#[test]
fn macro_inconnue_refusee() {
    let absente = doc(&[RACINE, "  <?expand Absente?>", FIN]);
    let e = analyser(&absente).expect_err("macro jamais définie");
    assert_eq!(
        e,
        ErreurTemplate::MacroInconnue {
            position: pos(2, 3),
            nom: "Absente".to_owned()
        }
    );
    let plus_bas = doc(&[
        RACINE,
        "  <?expand Plus?>",
        "  <?macro Plus?><a/><?endmacro?>",
        FIN,
    ]);
    let e = analyser(&plus_bas).expect_err("macro définie plus bas");
    assert_eq!(
        e,
        ErreurTemplate::MacroInconnue {
            position: pos(2, 3),
            nom: "Plus".to_owned()
        }
    );
}

// exigence: NSO-TEMPLATE-MACRO-07, NSO-TEMPLATE-MACRO-03
#[test]
fn erreur_dans_macro_cite_l_appel() {
    let mut lignes = vec![
        RACINE.to_owned(),
        "  <?macro Fautif id?>".to_owned(),
        "    <x>{/ouvert</x>".to_owned(),
        "  <?endmacro?>".to_owned(),
        "  <devices>".to_owned(),
    ];
    for i in 1..=12 {
        lignes.push(format!("    <n{i:02}/>"));
    }
    lignes.push("    <zone>".to_owned());
    lignes.push("      <?expand Fautif id='1'?>".to_owned());
    lignes.push("    </zone>".to_owned());
    lignes.push("  </devices>".to_owned());
    lignes.push(FIN.to_owned());
    let source = format!("{}\n", lignes.join("\n"));
    let e = analyser(&source).expect_err("accolade non fermée dans le corps de la macro");
    let ErreurTemplate::DansMacro { appel, source } = &e else {
        panic!("attendu : DansMacro, obtenu {e:?}");
    };
    assert_eq!(*appel, pos(19, 7));
    assert!(
        matches!(&**source, ErreurTemplate::ExpressionMalFormee { position, .. } if *position == pos(3, 8)),
        "la source est l'erreur du corps, à sa position dans le fichier : {source:?}"
    );
    assert_eq!(*e.position(), pos(19, 7));
    assert!(e.to_string().starts_with("t.xml:19:7"), "{e}");

    let casse = doc(&[
        RACINE,
        "  <?macro Casse?><a><b></a><?endmacro?>",
        "  <?expand Casse?>",
        FIN,
    ]);
    let e = analyser(&casse).expect_err("fragment mal équilibré");
    let ErreurTemplate::DansMacro { appel, source } = &e else {
        panic!("attendu : DansMacro, obtenu {e:?}");
    };
    assert_eq!(*appel, pos(3, 3));
    assert!(
        matches!(&**source, ErreurTemplate::XmlInvalide { position, .. } if *position == pos(2, 24)),
        "{source:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Erreurs de lecture, positions, dépendances
// ---------------------------------------------------------------------------------------------

// exigence: BRIEF-TECH-4
#[test]
fn erreur_xml_malforme() {
    let non_fermee = format!("{RACINE}\n  <a>\n    <b>\n");
    let seconde_racine = format!("{RACINE}\n{FIN}\n<autre/>\n");
    let doctype = format!("<!DOCTYPE a>\n{RACINE}\n{FIN}\n");
    let cas = [
        (
            "balises mal ordonnées",
            doc(&[RACINE, "<a><b></a>", FIN]),
            pos(2, 7),
        ),
        (
            "élément non fermé en fin de fichier : le plus intérieur",
            non_fermee,
            pos(3, 5),
        ),
        (
            "entité inconnue",
            doc(&[RACINE, "<a>&inconnue;</a>", FIN]),
            pos(2, 4),
        ),
        (
            "attribut en double",
            doc(&[RACINE, r#"<a tags="merge" tags="delete"/>"#, FIN]),
            pos(2, 17),
        ),
        ("seconde racine", seconde_racine, pos(3, 1)),
        ("DOCTYPE refusé", doctype, pos(1, 1)),
    ];
    for (nom, source, attendue) in cas {
        let e = analyser(&source).expect_err(nom);
        assert!(
            matches!(&e, ErreurTemplate::XmlInvalide { position, .. } if *position == attendue),
            "cas {nom} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-MACRO-07
#[test]
fn positions_en_caracteres_sur_chaque_erreur() {
    let accentue = doc(&[RACINE, r#"<d>é日本😀</d><a tags="x"/>"#, FIN]);
    let e = analyser(&accentue).expect_err("attribut invalide après des caractères larges");
    assert_eq!(
        e,
        ErreurTemplate::AttributInvalide {
            position: pos(2, 12),
            nom: "tags".to_owned(),
            valeur: "x".to_owned(),
        },
        "la colonne compte des caractères, ni des octets ni des unités UTF-16"
    );
    assert_eq!(e.position().to_string(), "t.xml:2:12");
    assert!(e.to_string().starts_with("t.xml:2:12"), "{e}");

    let expression = doc(&[RACINE, "<d>日本😀{/x</d>", FIN]);
    let e = analyser(&expression).expect_err("accolade après des caractères larges");
    assert!(
        matches!(&e, ErreurTemplate::ExpressionMalFormee { position, .. } if *position == pos(2, 7)),
        "{e:?}"
    );

    let instruction = doc(&[RACINE, "<d>é</d><?foo?>", FIN]);
    let e = analyser(&instruction).expect_err("instruction inconnue après un accent");
    assert_eq!(
        e,
        ErreurTemplate::InstructionInconnue {
            position: pos(2, 9),
            nom: "foo".to_owned()
        }
    );

    let tabulation = format!("{RACINE}\n\t<a tags=\"x\"/>\n{FIN}\n");
    let e = analyser(&tabulation).expect_err("tabulation");
    assert_eq!(*e.position(), pos(2, 2), "une tabulation vaut une colonne");

    let crlf = format!("{RACINE}\r\n  <a tags=\"x\"/>\r\n{FIN}\r\n");
    let e = analyser(&crlf).expect_err("fins de ligne \\r\\n");
    assert_eq!(*e.position(), pos(2, 3), "\\r\\n compte pour un seul saut");

    let melange = format!("{RACINE}\r\n\r  <a tags=\"x\"/>\r{FIN}");
    let e = analyser(&melange).expect_err("\\r\\n puis \\r seul");
    assert_eq!(*e.position(), pos(3, 3), "\\r seul est un saut de ligne");

    let bom = "\u{feff}<autre/>\n";
    let e = analyser(bom).expect_err("racine invalide après un BOM");
    assert_eq!(
        e,
        ErreurTemplate::RacineInvalide {
            position: pos(1, 1)
        },
        "le BOM n'est pas compté"
    );
}

// exigence: NSO-TEMPLATE-STRUCTURE-01, NSO-TEMPLATE-STRUCTURE-02
#[test]
fn declaration_xml_commentaires_et_bom_ignores() {
    let source = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- en-tête -->\n{RACINE}\n  <!-- note -->\n  <a/>\n{FIN}\n"
    );
    let t = analyser(&source).expect("déclaration et commentaires");
    assert_eq!(position_element(t.racine()), Some(&pos(3, 1)));
    assert_eq!(
        enfants(t.racine()).len(),
        1,
        "le commentaire n'est pas un nœud"
    );
    assert_eq!(nom_element(&enfants(t.racine())[0]), Some("a"));

    let avec_bom = format!("\u{feff}{RACINE}\n  <a/>\n{FIN}\n");
    let t = analyser(&avec_bom).expect("BOM en tête");
    assert_eq!(position_element(t.racine()), Some(&pos(1, 1)));
}

// exigence: BRIEF-TEST-1, NSO-TEMPLATE-STRUCTURE-01
#[test]
fn limites_de_taille_et_de_profondeur() {
    let trop_gros = format!("<!--{}-->", "x".repeat(8 * 1024 * 1024));
    let e = analyser(&trop_gros).expect_err("plus de 8 Mio");
    assert_eq!(
        e,
        ErreurTemplate::LimiteDepassee {
            position: pos(1, 1),
            limite: LimiteTemplate::Taille
        }
    );

    let imbrique = |niveaux: usize| {
        let mut lignes = vec![RACINE.to_owned()];
        for _ in 0..niveaux {
            lignes.push("<n>".to_owned());
        }
        for _ in 0..niveaux {
            lignes.push("</n>".to_owned());
        }
        lignes.push(FIN.to_owned());
        format!("{}\n", lignes.join("\n"))
    };
    assert!(analyser(&imbrique(60)).is_ok(), "60 niveaux restent permis");
    let e = analyser(&imbrique(200)).expect_err("plus de 64 niveaux");
    assert!(
        matches!(
            &e,
            ErreurTemplate::LimiteDepassee { position, limite: LimiteTemplate::Profondeur }
                if (65..=66).contains(&position.ligne)
        ),
        "l'erreur est à l'élément qui dépasse la limite : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-02
#[test]
fn dependances_listees_dans_l_ordre() {
    let source = doc(&[
        RACINE,
        "<a>{/a/b}</a>",
        "<b>x{$X}y{/a/b}</b>",
        "<?foreach {/c}?><k/><?end?>",
        "<?if {/d}?><i/><?end?>",
        FIN,
    ]);
    let t = analyser(&source).expect("template valide");
    assert_eq!(t.dependances(), vec!["/a/b", "$X", "/c", "/d"]);

    let attributs = doc(&[
        RACINE,
        r#"<e insert="after" value="{/v}" guard="{/g}">{/t}</e>"#,
        FIN,
    ]);
    let t = analyser(&attributs).expect("value et guard");
    assert_eq!(t.dependances(), vec!["/v", "/g", "/t"]);

    let macros = doc(&[
        RACINE,
        "  <?macro M v='{/m}'?><k>$v</k><?endmacro?>",
        "  <?expand M?>",
        "  <?expand M?>",
        "  <?expand M v='{/n}'?>",
        FIN,
    ]);
    let t = analyser(&macros).expect("macros développées");
    assert_eq!(
        t.dependances(),
        vec!["/m", "/n"],
        "les expressions des macros développées comptent, sans doublon exact"
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-08, NSO-TEMPLATE-INSTRUCTION-03, NSO-TEMPLATE-INSTRUCTION-04
#[test]
fn dependances_tout_pour_un_changement_de_contexte() {
    let bascule = doc(&[RACINE, "  <?switch-context x?>", FIN]);
    let t = analyser(&bascule).expect("switch-context");
    assert_eq!(t.dependances(), vec!["/"]);
    let racine = doc(&[RACINE, "  <a>{/x}</a>", "  <?set-root-node {/m}?>", FIN]);
    let t = analyser(&racine).expect("set-root-node");
    assert!(
        t.dependances().contains(&"/".to_owned()),
        "{:?}",
        t.dependances()
    );
    let contexte = doc(&[
        RACINE,
        "  <a>{/x}</a>",
        "  <?set-context-node {../m}?>",
        FIN,
    ]);
    let t = analyser(&contexte).expect("set-context-node");
    assert!(
        t.dependances().contains(&"/".to_owned()),
        "{:?}",
        t.dependances()
    );
    let simple = doc(&[RACINE, "  <a>{/x}</a>", FIN]);
    let t = analyser(&simple).expect("sans changement de contexte");
    assert_eq!(t.dependances(), vec!["/x"]);
}

// exigence: NSO-TEMPLATE-STRUCTURE-12, NSO-TEMPLATE-STRUCTURE-13, BRIEF-JUR-1, BRIEF-TRACE-1
#[test]
fn fixtures_du_corpus_s_analysent() {
    for (nom, source, point) in CORPUS {
        let t = Template::analyser(nom, source).unwrap_or_else(|e| panic!("{nom} : {e}"));
        assert_eq!(t.servicepoint(), Some(point), "point de service de {nom}");
        assert_eq!(
            t.type_rappel(),
            TypeRappel::Create,
            "type de rappel de {nom}"
        );
        assert_eq!(t.nom(), nom);
    }
    let dependances = |nom: &str| {
        let source = CORPUS
            .iter()
            .find(|c| c.0 == nom)
            .map(|c| c.1)
            .unwrap_or("");
        Template::analyser(nom, source)
            .map(|t| t.dependances())
            .unwrap_or_default()
    };
    assert_eq!(
        dependances("service_simple"),
        vec!["/equipement", "/numero", "/client", "/mtu"]
    );
    assert_eq!(
        dependances("boucle"),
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
        dependances("condition"),
        vec![
            "/equipement",
            "/debit > 1000",
            "/debit > 100",
            "/prioritaire = 'oui'"
        ]
    );
    assert_eq!(dependances("macros"), vec!["/equipement", "/numero"]);
    assert_eq!(dependances("operations"), vec!["/equipement", "$DERNIERE"]);
    let contextes: Vec<String> = dependances("contextes")
        .into_iter()
        .filter(|d| d != "/")
        .collect();
    assert_eq!(
        contextes,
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
fn morceau() -> impl Strategy<Value = String> {
    prop_oneof![
        proptest::sample::select(FRAGMENTS.to_vec()).prop_map(str::to_owned),
        "[ -~é日😀\n\r\t]{0,8}",
    ]
}

/// Morceaux de templates valides, assemblés au hasard (la macro `M` est définie en tête).
const VALIDES: [&str; 9] = [
    "<n1>{/x}</n1>",
    "<n2>t-{$v}-u</n2>",
    "<?set v = {/z}?>",
    "<?if {/c}?><i/><?else?><j/><?end?>",
    "<?foreach {/l}?><k>{nom}</k><?end?>",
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
        octets in prop::collection::vec(any::<u8>(), 0..256),
        morceaux in prop::collection::vec(morceau(), 0..24),
        enveloppe in any::<bool>(),
    ) {
        let brut = String::from_utf8_lossy(&octets).into_owned();
        let assemble = morceaux.concat();
        let structure = if enveloppe {
            format!("{RACINE}{assemble}{FIN}")
        } else {
            assemble
        };
        for texte in [brut, structure] {
            let longueurs = longueurs_de_lignes(&texte);
            match Template::analyser("t.xml", &texte) {
                Ok(t) => prop_assert_eq!(t.nom(), "t.xml"),
                Err(e) => prop_assert!(
                    erreur_dans_les_bornes(&e, &longueurs),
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
        morceaux in prop::collection::vec(proptest::sample::select(VALIDES.to_vec()), 0..12),
        mot in "[a-z]{1,6}",
        enveloppe in any::<bool>(),
    ) {
        let corps = morceaux.concat();
        let corps = if enveloppe {
            format!("<w><t>{mot}</t>{corps}</w>")
        } else {
            corps
        };
        let texte = format!("{RACINE}<?macro M?><mm>m</mm><?endmacro?>{corps}{FIN}");
        let premiere = Template::analyser("t.xml", &texte);
        let seconde = Template::analyser("t.xml", &texte);
        prop_assert!(premiere.is_ok(), "template valide refusé : {:?}", premiere.as_ref().err());
        prop_assert!(seconde.is_ok(), "template valide refusé : {:?}", seconde.as_ref().err());
        if let (Ok(a), Ok(b)) = (&premiere, &seconde) {
            prop_assert_eq!(a.racine(), b.racine());
            prop_assert_eq!(a.dependances(), b.dependances());
            prop_assert_eq!(a.macros(), b.macros());
        }
    }
}
