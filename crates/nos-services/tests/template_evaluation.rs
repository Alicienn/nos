//! Tests d'acceptation verrouillés de l'évaluation des templates (WP314T) : ce que `Template::appliquer`
//! rend (liste d'`EffetEquipement`) pour chaque règle d'évaluation retenue en J3 (contrat WP302 §3.4 à
//! §3.6).
//!
//! Tous les modèles YANG, les données et les templates sont inventés et écrits ici (aucun dossier
//! `fixtures/`).
//!
//! - Vue de données (`ex-ncs`, `ex-svc`, `ex-dev`) : `ex-ncs` porte `devices/device[name]` (ce n'est pas
//!   `tailf-ncs`) ; `ex-svc` porte la liste de service `serv` ; `ex-dev` est aussi dans la vue, pour que
//!   `copy-tree` ait des sources.
//! - Équipements : `r1` et `r3` n'ont que le module `ex-dev`, `r2` a `ex-dev` et `ex-dev2`.
//! - Instance de service : `/ex-svc:serv[name='s1']`.
//!
//! Les positions sont écrites à la main : `sur(..)` place le premier élément du corps à la **ligne 6** (les cinq lignes d'en-tête sont : racine, `devices`, `device`, `name`, `config`),
//! les documents écrits en entier (`doc(&[..])`) comptent leurs lignes à partir de 1 ; la colonne compte
//! des caractères (`<description>` fait 13 caractères, donc l'accolade qui suit est à la colonne 14).
//!
//! Points que le contrat ne tranche pas et que ces tests laissent libres :
//! - une clé de liste n'a pas d'effet propre (elle identifie l'entrée) ; si WP314 en émet un, les tests
//!   l'ignorent (`resume` retire les effets dont le dernier pas est une clé de l'entrée) ;
//! - `Remplacement` d'un nœud absent : l'opération de l'effet peut être `Remplacement` ou `Fusion` ;
//! - la comparaison `{$x > $y}` de deux variables chaînes n'est pas fixée (l'évaluateur de J2 compare en
//!   nombres, la documentation de NSO dit « ordre alphabétique » : à vérifier par WP324T) ; seule la forme
//!   `number()` est fixée ;
//! - la position d'une `LimiteDepassee` n'est pas vérifiée.

use std::collections::BTreeMap;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_data::erreurs::ErreurXPath;
use nos_data::valeur::Valeur;
use nos_services::erreurs::{ErreurTemplate, LimiteTemplate, PositionTemplate};
use nos_services::memoire::EtatEquipements;
use nos_services::template::evaluation::{
    ContexteTemplate, EffetEquipement, Effets, FournisseurSchemas, LimitesTemplate,
    PositionInsertion, fonctions_nso,
};
use nos_services::template::{OperationTemplate, Template};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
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
const RACINE: &str = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" xmlns:n="http://tail-f.com/ns/ncs" xmlns:s="urn:ex314:svc" xmlns:d="urn:ex314:dev">"#;
/// Balise fermante de la racine.
const FIN: &str = "</config-template>";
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
const CLES: [&str; 4] = ["name", "nom", "groupe", "seq"];
/// Mêmes éléments, corps classique d'une boucle sur `ep`.
const CORPS_EP: [&str; 6] = [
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
fn reussi_r<T, E: std::fmt::Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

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

/// Vue en `&str` d'une liste de lignes.
fn refs(lignes: &[String]) -> Vec<&str> {
    lignes.iter().map(String::as_str).collect()
}

/// Document pour un seul équipement : le premier élément de `corps` est à la ligne 6 (après l'en-tête de cinq lignes).
fn sur(equipement: &str, corps: &[&str]) -> String {
    let nom = format!("<name>{equipement}</name>");
    let mut lignes = vec![RACINE, DEVICES, "<device>", nom.as_str(), "<config>"];
    lignes.extend_from_slice(corps);
    lignes.extend_from_slice(&["</config>", "</device>", "</devices>", FIN]);
    doc(&lignes)
}

/// Lit un template (nom de fichier donné).
fn lire(nom: &str, source: &str) -> Template {
    reussi_r(
        Template::analyser(nom, source),
        "analyse du template de test",
    )
}

/// Lit un template sur l'équipement `r1` ; `corps` commence à la ligne 6.
fn lire_sur(corps: &[&str]) -> Template {
    lire("t.xml", &sur("r1", corps))
}

/// Lit un document complet sous le nom `t.xml`.
fn lire_doc(lignes: &[&str]) -> Template {
    lire("t.xml", &doc(lignes))
}

/// Construit un schéma à partir de textes de modules.
fn compiler(modules: &[&str]) -> Arc<ContexteYang> {
    let mut b = ConstructeurContexte::nouveau();
    for m in modules {
        b = reussi_r(
            b.ajouter_module_texte(m, FormatSource::Yang),
            "module de test",
        );
    }
    Arc::new(reussi_r(b.compiler(), "compilation du schéma de test"))
}

/// Schéma de la vue de données.
fn schema_vue() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(&[NCS, SVC, DEV])))
}

/// Schéma de `r1` et `r3`.
fn schema_dev() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(&[DEV])))
}

/// Schéma de `r2`.
fn schema_dev2() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| compiler(&[DEV, DEV2])))
}

/// Les trois équipements du test.
struct Parc(BTreeMap<String, Arc<ContexteYang>>);

impl FournisseurSchemas for Parc {
    fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
        self.0.get(equipement).cloned()
    }
    fn profil(&self, equipement: &str) -> Option<String> {
        self.0.get(equipement).map(|_| "profil-test".to_owned())
    }
    fn equipements(&self) -> Vec<String> {
        self.0.keys().cloned().collect()
    }
}

/// Fournisseur de schémas des trois équipements.
fn parc() -> Arc<dyn FournisseurSchemas> {
    let mut m = BTreeMap::new();
    m.insert("r1".to_owned(), schema_dev());
    m.insert("r2".to_owned(), schema_dev2());
    m.insert("r3".to_owned(), schema_dev());
    Arc::new(Parc(m))
}

/// Chemin normalisé d'un chemin texte pour un schéma.
fn norm(schema: &ContexteYang, texte: &str) -> CheminDonnees {
    let brut = reussi_r(CheminDonnees::analyser(texte), texte);
    reussi_r(brut.resoudre(schema), texte).0
}

/// Pose une feuille (ou une entrée de feuille-liste) ; les parents sont créés.
fn poser(a: &mut ArbreDonnees, texte: &str, valeur: &str) {
    let c = norm(a.schema(), texte);
    reussi_r(a.definir_texte(&c, valeur), texte);
}

/// Crée une entrée de liste ou un conteneur de présence.
fn creer(a: &mut ArbreDonnees, texte: &str) {
    let c = norm(a.schema(), texte);
    reussi_r(a.creer(&c), texte);
}

/// Vue de données : l'instance `s1`, les trois équipements dans `/ex-ncs:devices`, puis les paramètres.
/// Un chemin qui commence par `/ex-` est absolu, les autres sont relatifs à l'instance. L'ordre
/// d'insertion est celui de la liste.
fn vue(params: &[(&str, &str)]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(schema_vue());
    creer(&mut a, S1);
    for r in ["r1", "r2", "r3"] {
        creer(&mut a, &format!("/ex-ncs:devices/device[name='{r}']"));
    }
    for (chemin, valeur) in params {
        let complet = if chemin.starts_with("/ex-") {
            (*chemin).to_owned()
        } else {
            format!("{S1}{chemin}")
        };
        poser(&mut a, &complet, valeur);
    }
    a
}

/// Chemin de l'instance, normalisé pour la vue donnée.
fn instance(d: &ArbreDonnees) -> CheminDonnees {
    norm(d.schema(), S1)
}

/// Configs existantes des trois équipements, vides au départ puis remplies : `(équipement, chemin,
/// Some(valeur))` pose une feuille, `None` crée l'entrée ou le conteneur de présence.
fn configs(lignes: &[(&str, &str, Option<&str>)]) -> EtatEquipements {
    let mut e = EtatEquipements::new();
    for (nom, schema) in [
        ("r1", schema_dev()),
        ("r2", schema_dev2()),
        ("r3", schema_dev()),
    ] {
        e.insert(nom.to_owned(), ArbreDonnees::nouveau(schema));
    }
    for (eq, chemin, valeur) in lignes {
        let Some(arbre) = e.get_mut(*eq) else {
            panic!("équipement {eq} inconnu du banc");
        };
        match valeur {
            Some(v) => poser(arbre, chemin, v),
            None => creer(arbre, chemin),
        }
    }
    e
}

/// Applique le template avec les configs et les variables données.
fn lancer(
    t: &Template,
    d: &ArbreDonnees,
    cfg: Option<&EtatEquipements>,
    variables: &[(&str, &str)],
) -> Result<Effets, ErreurTemplate> {
    let mut c = ContexteTemplate::nouveau(d, instance(d), parc());
    if let Some(cfg) = cfg {
        c = c.avec_configs(cfg);
    }
    for (nom, valeur) in variables {
        c = c.avec_variable(nom, valeur);
    }
    t.appliquer(&c)
}

/// Lit `corps` sur `r1` et l'applique à la vue construite avec `params`.
fn rendre(corps: &[&str], params: &[(&str, &str)]) -> Result<Effets, ErreurTemplate> {
    let d = vue(params);
    lancer(&lire_sur(corps), &d, None, &[])
}

/// Même chose avec les configs d'équipements données.
fn rendre_avec(
    corps: &[&str],
    params: &[(&str, &str)],
    cfg: &EtatEquipements,
) -> Result<Effets, ErreurTemplate> {
    let d = vue(params);
    lancer(&lire_sur(corps), &d, Some(cfg), &[])
}

/// Les effets d'une évaluation réussie, sinon arrêt du test.
fn succes(r: Result<Effets, ErreurTemplate>) -> Effets {
    match r {
        Ok(e) => e,
        Err(e) => panic!("l'évaluation devait réussir : {e:?}"),
    }
}

/// L'erreur d'une évaluation qui doit échouer, sinon arrêt du test.
fn erreur(r: Result<Effets, ErreurTemplate>) -> ErreurTemplate {
    match r {
        Err(e) => e,
        Ok(e) => panic!(
            "une erreur était attendue, {} effet(s) rendu(s)",
            e.effets().len()
        ),
    }
}

/// `true` si le chemin désigne la feuille clé d'une entrée de liste.
fn est_cle(chemin: &CheminDonnees) -> bool {
    let etapes = chemin.etapes();
    match etapes {
        [.., avant, dernier] => {
            matches!(avant.predicat, Predicat::Cles(_)) && CLES.contains(&dernier.nom.as_str())
        }
        _ => false,
    }
}

/// Effets sans ceux des clés de liste.
fn hors_cles(e: &Effets) -> Vec<&EffetEquipement> {
    e.effets().iter().filter(|x| !est_cle(&x.chemin)).collect()
}

/// Texte d'un pas désignant une entrée (`regle[nom='b']`, `serveur[.='s1']`).
fn etape_texte(e: &Etape) -> String {
    match &e.predicat {
        Predicat::Aucun => e.nom.clone(),
        Predicat::Cles(cles) => {
            let predicats: String = cles.iter().map(|(k, v)| format!("[{k}='{v}']")).collect();
            format!("{}{predicats}", e.nom)
        }
        Predicat::Valeur(v) => format!("{}[.='{v}']", e.nom),
    }
}

/// Texte d'une position d'insertion.
fn insertion_texte(p: &PositionInsertion) -> String {
    match p {
        PositionInsertion::Premier => "premier".to_owned(),
        PositionInsertion::Dernier => "dernier".to_owned(),
        PositionInsertion::Avant(e) => format!("avant {}", etape_texte(e)),
        PositionInsertion::Apres(e) => format!("apres {}", etape_texte(e)),
    }
}

/// Une ligne par effet : `équipement Opération chemin[ = valeur][ @insertion]`.
fn ligne(x: &EffetEquipement) -> String {
    let valeur = x
        .valeur
        .as_ref()
        .map(|v| format!(" = {}", v.canonique()))
        .unwrap_or_default();
    let insertion = x
        .insertion
        .as_ref()
        .map(|p| format!(" @{}", insertion_texte(p)))
        .unwrap_or_default();
    format!(
        "{} {:?} {}{valeur}{insertion}",
        x.equipement, x.operation, x.chemin
    )
}

/// Les effets (sans clés) sous forme de lignes de texte.
fn resume(e: &Effets) -> Vec<String> {
    hors_cles(e).into_iter().map(ligne).collect()
}

/// Les valeurs (sans clés), typées.
fn valeurs(e: &Effets) -> Vec<Option<Valeur>> {
    hors_cles(e).into_iter().map(|x| x.valeur.clone()).collect()
}

/// Les valeurs de tous les effets, en texte canonique.
fn textes(e: &Effets) -> Vec<String> {
    e.effets()
        .iter()
        .filter_map(|x| x.valeur.as_ref().map(Valeur::canonique))
        .collect()
}

// ---------------------------------------------------------------------------------------------
// Valeurs
// ---------------------------------------------------------------------------------------------

// exigence: NSO-TEMPLATE-VALEUR-01, BRIEF-PROD-7
#[test]
fn valeur_statique_typee() {
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 1500",
            "r1 Fusion /ex-dev:interface[name='eth0']/actif = true",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = ",
            "r1 Fusion /ex-dev:interface[name='eth0']/boucle = ",
        ]
    );
    assert_eq!(
        valeurs(&e),
        [
            None,
            Some(Valeur::Uint16(1500)),
            Some(Valeur::Booleen(true)),
            Some(Valeur::Chaine(String::new())),
            Some(Valeur::Vide),
        ]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-01
#[test]
fn valeur_invalide_refusee() {
    // Texte qui n'est pas un nombre : l'erreur est à l'élément, après une feuille valide qui ne laisse
    // aucun effet partiel.
    let corps = [
        IF,
        "<name>eth0</name>",
        "<description>ok</description>",
        "<mtu>abc</mtu>",
        "</interface>",
    ];
    let e = erreur(rendre(&corps, &[]));
    match &e {
        ErreurTemplate::ValeurInvalide {
            position,
            chemin,
            raison,
        } => {
            assert_eq!(position, &pos(9, 1));
            assert_eq!(chemin.to_string(), "/ex-dev:interface[name='eth0']/mtu");
            assert!(
                !raison.contains("abc"),
                "la raison recopie la valeur : {raison}"
            );
        }
        autre => panic!("ValeurInvalide attendue : {autre:?}"),
    }
    assert!(!e.to_string().contains("abc"));

    // Valeur hors de l'intervalle du type : la valeur refusée n'est pas non plus recopiée.
    let corps = [
        IF,
        "<name>eth0</name>",
        "<description>ok</description>",
        "<mtu>70000</mtu>",
        "</interface>",
    ];
    let e = erreur(rendre(&corps, &[]));
    match &e {
        ErreurTemplate::ValeurInvalide {
            position, raison, ..
        } => {
            assert_eq!(position, &pos(9, 1));
            assert!(!raison.contains("70000"));
        }
        autre => panic!("ValeurInvalide attendue : {autre:?}"),
    }
    assert!(!e.to_string().contains("70000"));
}

// exigence: NSO-TEMPLATE-VALEUR-02, NSO-TEMPLATE-VALEUR-03
#[test]
fn substitutions_variables_et_xpath() {
    let d = vue(&[("/as-number", "65000"), ("/mtu", "1400")]);
    let t = lire_sur(&[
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
    let e = succes(lancer(&t, &d, None, &[("NOM", "nom")]));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='nom']",
            "r1 Fusion /ex-dev:interface[name='nom']/description = nom-x-65000",
            "r1 Fusion /ex-dev:interface[name='nom']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/description = 65000/nom!",
        ]
    );
    assert_eq!(
        valeurs(&e)[2],
        Some(Valeur::Uint16(1400)),
        "une expression seule est convertie dans le type de la feuille"
    );
}

// exigence: NSO-TEMPLATE-VALEUR-04
#[test]
fn variable_chaine_vide_ignoree() {
    let d = vue(&[]);
    let vide = [("V", "")];

    // Variable vide : l'instruction est ignorée, l'entrée est quand même fusionnée.
    let t = lire_sur(&[
        IF,
        "<name>eth0</name>",
        "<description>{$V}</description>",
        "</interface>",
    ]);
    let e = succes(lancer(&t, &d, None, &vide));
    assert_eq!(resume(&e), ["r1 Fusion /ex-dev:interface[name='eth0']"]);

    // string('') pose réellement la chaîne vide.
    let t = lire_sur(&[
        IF,
        "<name>eth0</name>",
        "<description>{string('')}</description>",
        "</interface>",
    ]);
    let e = succes(lancer(&t, &d, None, &vide));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = ",
        ]
    );
    assert_eq!(valeurs(&e)[1], Some(Valeur::Chaine(String::new())));

    // Une partie vide au milieu d'un texte n'ignore pas l'instruction.
    let t = lire_sur(&[
        IF,
        "<name>eth0</name>",
        "<description>x{$V}</description>",
        "</interface>",
    ]);
    let e = succes(lancer(&t, &d, None, &vide));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = x",
        ]
    );

    // Une clé vide ignore toute l'entrée.
    let t = lire_sur(&[IF, "<name>{$V}</name>", "<mtu>1500</mtu>", "</interface>"]);
    let e = succes(lancer(&t, &d, None, &vide));
    assert!(e.est_vide());
}

// exigence: NSO-TEMPLATE-VALEUR-05
#[test]
fn variables_predefinies() {
    // `a` (r1) est inséré après `b` (r2) : l'ordre du document est a puis b.
    let d = vue(&[
        ("/ep[id='b']/equipement", "r2"),
        ("/ep[id='a']/equipement", "r1"),
    ]);
    let t = lire(
        "vpn-pe",
        &doc(&[
            RACINE,
            DEVICES,
            FOREACH_EP,
            "<device>",
            "<name>{equipement}</name>",
            "<config>",
            IF,
            "<name>eth0</name>",
            "<description>{$DEVICE}/{$TEMPLATE_NAME}</description>",
            "</interface>",
            "</config>",
            "</device>",
            "<?end?>",
            "</devices>",
            FIN,
        ]),
    );
    // La valeur donnée à `TEMPLATE_NAME` par le contexte est ignorée, `DEVICE` est celle de l'entrée.
    let e = succes(lancer(
        &t,
        &d,
        None,
        &[("TEMPLATE_NAME", "autre"), ("DEVICE", "zz")],
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = r1/vpn-pe",
            "r2 Fusion /ex-dev:interface[name='eth0']",
            "r2 Fusion /ex-dev:interface[name='eth0']/description = r2/vpn-pe",
        ]
    );

    // Les deux variables ne se modifient pas.
    for nom in ["DEVICE", "TEMPLATE_NAME"] {
        let affectation = format!("<?set {nom} = zz?>");
        let e = erreur(rendre(&[affectation.as_str()], &[]));
        assert!(
            matches!(&e, ErreurTemplate::VariableReservee { position, nom: n }
                if position == &pos(6, 1) && n == nom),
            "VariableReservee attendue pour {nom} : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-VALEUR-08
#[test]
fn ensemble_vide_ne_pose_rien() {
    // Feuille absente des données.
    let e = succes(rendre(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/facultatif}</description>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(resume(&e), ["r1 Fusion /ex-dev:interface[name='eth0']"]);

    // Entrée de liste absente.
    let e = succes(rendre(
        &[
            IF,
            "<name>eth0</name>",
            "<mtu>{/ep[id='zzz']/mtu}</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert_eq!(resume(&e), ["r1 Fusion /ex-dev:interface[name='eth0']"]);

    // Clé de liste qui donne un ensemble vide : l'entrée est ignorée, sans erreur.
    let e = succes(rendre(
        &[
            IF,
            "<name>{/facultatif}</name>",
            "<mtu>1500</mtu>",
            "</interface>",
        ],
        &[],
    ));
    assert!(e.est_vide());
}

// exigence: NSO-TEMPLATE-VALEUR-07
#[test]
fn ensemble_plusieurs_noeuds_feuille_liste() {
    // Insérées dans le désordre : l'ordre du document est a, b, c.
    let params = [
        ("/dns[.='c']", "c"),
        ("/dns[.='a']", "a"),
        ("/dns[.='b']", "b"),
    ];
    let e = succes(rendre(
        &[r#"<dns xmlns="urn:ex314:dev">{/dns}</dns>"#],
        &params,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:dns[.='a'] = a",
            "r1 Fusion /ex-dev:dns[.='b'] = b",
            "r1 Fusion /ex-dev:dns[.='c'] = c",
        ]
    );

    // Cible qui n'est pas une feuille-liste : la valeur du premier nœud (contrat §3.5).
    let e = succes(rendre(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{/dns}</description>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = a",
        ]
    );
}

// exigence: NSO-TEMPLATE-VALEUR-09, NSO-TEMPLATE-CONTEXTE-01, NSO-TEMPLATE-CONTEXTE-02
#[test]
fn chemins_absolus_et_relatifs() {
    let params = [
        ("/nom", "central"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='1']/adr", "10.1.1.1"),
        ("/ep[id='2']/ifnom", "eth2"),
        ("/ep[id='2']/adr", "10.2.2.2"),
        ("/ex-svc:serv[name='s2']/nom", "autre"),
    ];
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/description = central:central:10.1.1.1",
            "r1 Fusion /ex-dev:interface[name='eth2']",
            "r1 Fusion /ex-dev:interface[name='eth2']/description = central:central:10.2.2.2",
        ]
    );

    // Un résultat hors du sous-arbre de la racine (ici une autre instance) est refusé.
    let e = erreur(rendre(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{../s:serv[name='s2']/nom}</description>",
            "</interface>",
        ],
        &params,
    ));
    match e {
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*erreur, ErreurXPath::NoeudInconnu { .. }));
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-SI-01, NSO-TEMPLATE-SI-02, NSO-TEMPLATE-SI-03
#[test]
fn conditions_si_elif_sinon() {
    let params = [("/mtu", "1500"), ("/niveau", "0"), ("/vide", "")];
    let cas: [(&str, bool); 10] = [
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
    let mut lignes: Vec<String> = Vec::new();
    let mut attendu: Vec<String> = Vec::new();
    for (i, (condition, vrai)) in cas.iter().enumerate() {
        lignes.push(format!(
            "<?if {{{condition}}}?>{DNS}y{i}</dns><?else?>{DNS}n{i}</dns><?end?>"
        ));
        attendu.push(format!("{}{i}", if *vrai { "y" } else { "n" }));
    }
    // Chaîne : le premier elif vrai gagne, le suivant (syntaxe invalide) n'est pas évalué.
    for (l, texte) in [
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
        lignes.push(format!("{l}{texte}"));
    }
    attendu.push("B".to_owned());
    attendu.push("G".to_owned());
    let e = succes(rendre(&refs(&lignes), &params));
    assert_eq!(textes(&e), attendu);

    // Un elif atteint est évalué : son erreur de syntaxe est rendue.
    let e = erreur(rendre(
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
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(8, 8));
            assert!(matches!(*erreur, ErreurXPath::Syntaxe { .. }));
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-BOUCLE-01, NSO-TEMPLATE-BOUCLE-02
#[test]
fn foreach_ensemble_et_contexte() {
    // Insérées dans le désordre : l'ordre du document est 1, 2, 3.
    let params = [
        ("/ep[id='3']/ifnom", "eth3"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
    ];
    let e = succes(rendre(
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
        resume(&e),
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
    let e = succes(rendre(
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
    assert!(e.est_vide());
}

// exigence: NSO-TEMPLATE-BOUCLE-03
#[test]
fn foreach_union_et_valeur_refusee() {
    let params = [
        ("/ep2[id='2']/ifnom", "eth2"),
        ("/ep[id='1']/ifnom", "eth1"),
    ];
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth2']",
        ]
    );

    let e = erreur(rendre(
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
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(6, 11));
            assert!(matches!(*erreur, ErreurXPath::Type { .. }));
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-BOUCLE-04, NSO-TEMPLATE-BOUCLE-05, NSO-TEMPLATE-BOUCLE-06, NSO-TEMPLATE-BOUCLE-07, NSO-TEMPLATE-BOUCLE-08
#[test]
fn boucle_for_et_variables() {
    // Trois tours ; la variable nouvelle vit dans le tour ; le pas {$i + 1} s'écrit sans « .0 ».
    let e = succes(rendre(
        &[
            "<?for i=0; {$i < 3}; i={$i + 1}?>",
            "<?set tmp = t{$i}?>",
            r#"<dns xmlns="urn:ex314:dev">{$tmp}-{$i}</dns>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert_eq!(textes(&e), ["t0-0", "t1-1", "t2-2"]);

    // La variable nouvelle est jetée à la fin de chaque tour.
    let e = erreur(rendre(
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
        matches!(&e, ErreurTemplate::VariableAbsente { position, nom }
            if position == &pos(10, 14) && nom == "tmp"),
        "VariableAbsente attendue : {e:?}"
    );

    // La variable du for est jetée à la sortie de la boucle.
    let e = erreur(rendre(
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
        matches!(&e, ErreurTemplate::VariableAbsente { position, nom }
            if position == &pos(11, 14) && nom == "i"),
        "VariableAbsente attendue : {e:?}"
    );

    // Conversion explicite pour comparer des variables chaînes comme des nombres.
    let e = succes(rendre(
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
    assert_eq!(textes(&e), ["plus-grand"]);

    // Valeur d'un set : concaténation des nœuds, nombre et booléen en chaîne.
    let params = [
        ("/dns[.='a']", "a"),
        ("/dns[.='b']", "b"),
        ("/dns[.='c']", "c"),
    ];
    let e = succes(rendre(
        &[
            "<?set l = {/dns}?>",
            "<?set n = {1 + 2}?>",
            "<?set b = {true()}?>",
            r#"<dns xmlns="urn:ex314:dev">{$l}-{$n}-{$b}</dns>"#,
        ],
        &params,
    ));
    assert_eq!(textes(&e), ["abc-3-true"]);
}

// exigence: NSO-TEMPLATE-INSTRUCTION-01
#[test]
fn set_variable_portee() {
    // Visible dans l'élément ; `set` l'emporte sur la variable du contexte.
    let d = vue(&[]);
    let t = lire_sur(&[
        IF,
        "<name>eth0</name>",
        "<?set v = un?>",
        "<?set w = set?>",
        "<description>{$v}-{$w}</description>",
        "</interface>",
    ]);
    let e = succes(lancer(&t, &d, None, &[("w", "ctx")]));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/description = un-set",
        ]
    );

    // Hors de l'élément : absente.
    let e = erreur(rendre(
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
        matches!(&e, ErreurTemplate::VariableAbsente { position, nom }
            if position == &pos(13, 14) && nom == "v"),
        "VariableAbsente attendue : {e:?}"
    );

    // Une variable déjà définie est modifiée là où elle vit.
    let e = succes(rendre(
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
        resume(&e),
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
fn changer_racine() {
    let params = [
        ("/mtu", "1500"),
        ("/nom", "central"),
        ("/ex-svc:serv[name='s2']/nom", "autre"),
    ];
    // Avant : la racine est l'instance, le chemin du datastore ne donne rien. Après : la racine est le
    // datastore. Fermée la balise parente, la racine redevient l'instance.
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 1500",
            "r1 Fusion /ex-dev:interface[name='eth1']",
        ]
    );

    // Deux nœuds, puis zéro : EnsembleNonUnique.
    for (expr, n) in [("/s:serv", 2usize), ("/s:serv[name='zz']", 0)] {
        let instruction = format!("<?set-root-node {{{expr}}}?>");
        let e = erreur(rendre(&[instruction.as_str()], &params));
        assert!(
            matches!(&e, ErreurTemplate::EnsembleNonUnique { position, instruction, trouves }
                if position == &pos(6, 1) && instruction == "set-root-node" && *trouves == n),
            "EnsembleNonUnique attendue : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-INSTRUCTION-04, NSO-TEMPLATE-CONTEXTE-04
#[test]
fn changer_contexte() {
    let params = [
        ("/nom", "central"),
        ("/ep[id='1']/ifnom", "eth1"),
        ("/ep[id='2']/ifnom", "eth2"),
    ];
    let e = succes(rendre(
        &[
            "<?foreach {/ep[id='1']}?>",
            "<?set-context-node {..}?>",
            IF,
            "<name>{nom}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert_eq!(resume(&e), ["r1 Fusion /ex-dev:interface[name='central']"]);

    // Sans l'instruction, `nom` est cherché dans l'entrée `ep` : rien.
    let e = succes(rendre(
        &[
            "<?foreach {/ep[id='1']}?>",
            IF,
            "<name>{nom}</name>",
            "</interface>",
            "<?end?>",
        ],
        &params,
    ));
    assert!(e.est_vide());

    for (expr, n) in [("/ep", 2usize), ("/ep[id='zz']", 0)] {
        let instruction = format!("<?set-context-node {{{expr}}}?>");
        let e = erreur(rendre(&[instruction.as_str()], &params));
        assert!(
            matches!(&e, ErreurTemplate::EnsembleNonUnique { position, instruction, trouves }
                if position == &pos(6, 1) && instruction == "set-context-node" && *trouves == n),
            "EnsembleNonUnique attendue : {e:?}"
        );
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-08
#[test]
fn sauver_et_basculer_contexte() {
    let params = [("/nom", "central"), ("/ep[id='1']/ifnom", "eth1")];
    // Contexte : sauvé dans un foreach, rétabli ensuite ; la table vit pour tout le template.
    let e = succes(rendre(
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
            "<name>{nom}</name>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='central']",
        ]
    );

    // Racine : `a` garde l'instance, `r` garde le datastore.
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='x1']",
            "r1 Fusion /ex-dev:interface[name='x1']/description = central",
            "r1 Fusion /ex-dev:interface[name='x2']",
            "r1 Fusion /ex-dev:interface[name='x2']/description = central",
            "r1 Fusion /ex-dev:interface[name='x3']",
        ]
    );

    let e = erreur(rendre(&["<?switch-context zz?>"], &params));
    assert!(
        matches!(&e, ErreurTemplate::ContexteInconnu { position, nom }
            if position == &pos(6, 1) && nom == "zz"),
        "ContexteInconnu attendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-05, NSO-TEMPLATE-CONTEXTE-06, NSO-TEMPLATE-CONTEXTE-07
#[test]
fn cle_de_liste_ensemble_change_contexte() {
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
    let e = succes(rendre(
        &[
            IF,
            "<name>{/ep[id='1']/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/mtu = 1400",
        ]
    );
    // Trois nœuds : une entrée par nœud, chacune avec son contexte (comme une boucle).
    let e = succes(rendre(
        &[
            IF,
            "<name>{/ep/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        resume(&e),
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
    let e = succes(rendre(
        &[
            IF,
            "<name>{string(/ep[id='1']/ifnom)}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth1']",
            "r1 Fusion /ex-dev:interface[name='eth1']/mtu = 1450",
        ]
    );
}

// exigence: NSO-TEMPLATE-CONTEXTE-05, NSO-TEMPLATE-CONTEXTE-06
#[test]
fn listes_a_plusieurs_cles() {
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
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']",
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']/texte = permit",
        ]
    );
    // Clé manquante.
    let e = erreur(rendre(&[acl, "<groupe>g1</groupe>", "</acl>"], &params));
    assert!(matches!(e, ErreurTemplate::ValeurInvalide { .. }), "{e:?}");
    // Une seule clé donne plusieurs nœuds : une entrée par nœud, avec son contexte.
    let e = succes(rendre(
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
        resume(&e),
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
    let e = erreur(rendre(
        &[
            acl,
            "<groupe>{/ep/id}</groupe>",
            "<seq>{/ep/mtu}</seq>",
            "</acl>",
        ],
        &params,
    ));
    assert!(matches!(e, ErreurTemplate::ValeurInvalide { .. }), "{e:?}");
}

// exigence: NSO-TEMPLATE-INSTRUCTION-02
#[test]
fn copie_arbre() {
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
    let copier = |source: &str| {
        let instruction = format!("<?copy-tree {{{source}}}?>");
        rendre(&["<?set-root-node {/}?>", instruction.as_str()], &params)
    };

    let e = succes(copier("/d:interface[name='modele']"));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='modele']",
            "r1 Fusion /ex-dev:interface[name='modele']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='modele']/description = copie",
            "r1 Fusion /ex-dev:interface[name='modele']/etiquette[.='a'] = a",
            "r1 Fusion /ex-dev:interface[name='modele']/etiquette[.='b'] = b",
        ]
    );
    assert_eq!(valeurs(&e)[1], Some(Valeur::Uint16(1400)));

    // Conteneur de présence : un effet ; conteneur sans présence : aucun.
    let e = succes(copier("/d:bfd"));
    assert_eq!(
        resume(&e),
        ["r1 Fusion /ex-dev:bfd", "r1 Fusion /ex-dev:bfd/delai = 300"]
    );
    let e = succes(copier("/d:systeme"));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:systeme/hostname = srv",
            "r1 Fusion /ex-dev:systeme/niveau = 3",
        ]
    );
    // Liste `ordered-by user` : insérée en dernier.
    let e = succes(copier("/d:regle[nom='x']"));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:regle[nom='x'] @dernier",
            "r1 Fusion /ex-dev:regle[nom='x']/action = permit",
        ]
    );
    // Deux nœuds, puis zéro.
    for (source, n) in [("/d:interface", 2usize), ("/d:interface[name='zz']", 0)] {
        let e = erreur(copier(source));
        assert!(
            matches!(&e, ErreurTemplate::EnsembleNonUnique { position, instruction, trouves }
                if position == &pos(7, 1) && instruction == "copy-tree" && *trouves == n),
            "EnsembleNonUnique attendue : {e:?}"
        );
    }
}

/// Config existante de `r1` : `eth0` avec un `mtu` et une `description`.
fn config_eth0() -> EtatEquipements {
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
fn operations_fusion_remplacement_creation_suppression() {
    let existante = config_eth0();
    let entree = |op: &str, nom: &str| {
        vec![
            format!(r#"<interface xmlns="urn:ex314:dev" tags="{op}">"#),
            format!("<name>{nom}</name>"),
            "<mtu>9000</mtu>".to_owned(),
            "<actif>true</actif>".to_owned(),
            "</interface>".to_owned(),
        ]
    };

    // merge : ajoute au nœud présent.
    let l = entree("merge", "eth0");
    let e = succes(rendre_avec(&refs(&l), &[], &existante));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth0']/actif = true",
        ]
    );
    // merge sur une config vide : crée.
    let e = succes(rendre(&refs(&l), &[]));
    assert_eq!(resume(&e).len(), 3);
    assert_eq!(resume(&e)[0], "r1 Fusion /ex-dev:interface[name='eth0']");

    // replace : l'entrée est remplacée, ses enfants se comportent comme avec merge.
    let l = entree("replace", "eth0");
    let e = succes(rendre_avec(&refs(&l), &[], &existante));
    assert_eq!(
        resume(&e),
        [
            "r1 Remplacement /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth0']/actif = true",
        ]
    );
    // replace d'un nœud absent : créé (l'opération de l'effet est libre).
    let e = succes(rendre(&refs(&l), &[]));
    let lignes = resume(&e);
    assert_eq!(lignes.len(), 3);
    assert!(
        lignes[0] == "r1 Remplacement /ex-dev:interface[name='eth0']"
            || lignes[0] == "r1 Fusion /ex-dev:interface[name='eth0']",
        "{lignes:?}"
    );

    // create : crée.
    let l = entree("create", "eth9");
    let e = succes(rendre_avec(&refs(&l), &[], &existante));
    assert_eq!(
        resume(&e),
        [
            "r1 Creation /ex-dev:interface[name='eth9']",
            "r1 Fusion /ex-dev:interface[name='eth9']/mtu = 9000",
            "r1 Fusion /ex-dev:interface[name='eth9']/actif = true",
        ]
    );

    // nocreate : seuls les nœuds présents reçoivent un effet (`actif` est absent de la config).
    let l = entree("nocreate", "eth0");
    let e = succes(rendre_avec(&refs(&l), &[], &existante));
    assert_eq!(
        resume(&e),
        [
            "r1 SansCreation /ex-dev:interface[name='eth0']",
            "r1 SansCreation /ex-dev:interface[name='eth0']/mtu = 9000",
        ]
    );
    // nocreate d'un nœud absent : aucun effet.
    let l = entree("nocreate", "eth9");
    let e = succes(rendre_avec(&refs(&l), &[], &existante));
    assert!(e.est_vide());
    let e = succes(rendre(&refs(&l), &[]));
    assert!(e.est_vide());

    // delete : un seul effet, les expressions des enfants ne sont pas évaluées.
    let e = succes(rendre_avec(
        &[
            r#"<interface xmlns="urn:ex314:dev" tags="delete">"#,
            "<name>eth0</name>",
            "<mtu>{/a/}</mtu>",
            "</interface>",
        ],
        &[],
        &existante,
    ));
    assert_eq!(
        resume(&e),
        ["r1 Suppression /ex-dev:interface[name='eth0']"]
    );
    // delete d'une feuille.
    let e = succes(rendre_avec(
        &[
            IF,
            "<name>eth0</name>",
            r#"<description tags="delete"/>"#,
            "</interface>",
        ],
        &[],
        &existante,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Suppression /ex-dev:interface[name='eth0']/description",
        ]
    );
    assert_eq!(valeurs(&e)[1], None);
}

// exigence: NSO-TEMPLATE-OPERATION-04
#[test]
fn creation_sur_entree_existante_refusee() {
    let existante = config_eth0();
    // L'entrée existe : erreur à l'élément, aucun effet partiel.
    let e = erreur(rendre_avec(
        &[
            IF,
            "<name>eth1</name>",
            "</interface>",
            r#"<interface xmlns="urn:ex314:dev" tags="create">"#,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
        &existante,
    ));
    match e {
        ErreurTemplate::CreationExistante { position, chemin } => {
            assert_eq!(position, pos(9, 1));
            assert_eq!(chemin.to_string(), "/ex-dev:interface[name='eth0']");
        }
        autre => panic!("CreationExistante attendue : {autre:?}"),
    }
    // Une feuille existante aussi.
    let e = erreur(rendre_avec(
        &[
            IF,
            "<name>eth0</name>",
            r#"<mtu tags="create">1400</mtu>"#,
            "</interface>",
        ],
        &[],
        &existante,
    ));
    match e {
        ErreurTemplate::CreationExistante { position, chemin } => {
            assert_eq!(position, pos(8, 1));
            assert_eq!(chemin.to_string(), "/ex-dev:interface[name='eth0']/mtu");
        }
        autre => panic!("CreationExistante attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-OPERATION-04, NSO-TEMPLATE-OPERATION-05, NSO-TEMPLATE-OPERATION-06
#[test]
fn vue_superposee_create_et_nocreate() {
    const CREATE: &str = r#"<interface xmlns="urn:ex314:dev" tags="create">"#;
    const NOCREATE: &str = r#"<interface xmlns="urn:ex314:dev" tags="nocreate">"#;
    const DELETE: &str = r#"<interface xmlns="urn:ex314:dev" tags="delete">"#;

    // Deux create du même nœud dans le même template.
    let e = erreur(rendre(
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
        matches!(&e, ErreurTemplate::CreationExistante { position, .. } if position == &pos(9, 1)),
        "CreationExistante attendue : {e:?}"
    );

    // nocreate voit le nœud créé plus haut.
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Creation /ex-dev:interface[name='eth7']",
            "r1 Fusion /ex-dev:interface[name='eth7']/mtu = 1400",
            "r1 SansCreation /ex-dev:interface[name='eth7']",
            "r1 SansCreation /ex-dev:interface[name='eth7']/mtu = 1500",
        ]
    );

    // nocreate ne voit plus un nœud supprimé plus haut ; create peut le recréer.
    let existante = config_eth0();
    let e = succes(rendre_avec(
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
        &existante,
    ));
    assert_eq!(
        resume(&e),
        ["r1 Suppression /ex-dev:interface[name='eth0']"]
    );
    let e = succes(rendre_avec(
        &[
            DELETE,
            "<name>eth0</name>",
            "</interface>",
            CREATE,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
        &existante,
    ));
    assert_eq!(
        resume(&e),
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
fn bfd_attendu(ops: [Option<&str>; 5]) -> Vec<String> {
    let mut v = Vec::new();
    for ((chemin, valeur), op) in BFD.iter().zip(ops) {
        if let Some(op) = op {
            let valeur = valeur.map(|x| format!(" = {x}")).unwrap_or_default();
            v.push(format!("r1 {op} {chemin}{valeur}"));
        }
    }
    v
}

/// Template `bfd` avec les attributs donnés sur le premier élément.
fn bfd_lignes(attributs: &str) -> Vec<String> {
    vec![
        format!(r#"<bfd xmlns="urn:ex314:dev" {attributs}>"#),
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
fn heritage_des_operations() {
    // `bfd/delai` et `bfd/reglage/pas` existent, `bfd/mode` est absent.
    let existante = configs(&[
        ("r1", "/ex-dev:bfd/delai", Some("100")),
        ("r1", "/ex-dev:bfd/reglage/pas", Some("5")),
    ]);
    let (f, r, s) = (Some("Fusion"), Some("Remplacement"), Some("SansCreation"));
    let cas: [(&str, [Option<&str>; 5]); 8] = [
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
    for (attributs, ops) in cas {
        let l = bfd_lignes(attributs);
        let e = succes(rendre_avec(&refs(&l), &[], &existante));
        assert_eq!(resume(&e), bfd_attendu(ops), "attributs {attributs}");
    }

    // create ne se transmet pas aux enfants (config vide, bfd absent).
    let l = bfd_lignes(r#"tags="create""#);
    let e = succes(rendre(&refs(&l), &[]));
    assert_eq!(
        resume(&e),
        bfd_attendu([Some("Creation"), f, f, f, f]),
        "create"
    );

    // create avec child-tags="nocreate" : les enfants absents ne sont pas créés, jusqu'à tags="merge".
    let e = succes(rendre(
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
        resume(&e),
        [
            "r1 Creation /ex-dev:bfd",
            "r1 Fusion /ex-dev:bfd/reglage",
            "r1 Fusion /ex-dev:bfd/reglage/pas = 6",
        ]
    );

    // inherit="false" sur un élément sans tags : lui garde l'opération héritée, ses enfants merge.
    let e = succes(rendre_avec(
        &[
            r#"<bfd xmlns="urn:ex314:dev" tags="nocreate">"#,
            r#"<reglage inherit="false">"#,
            "<pas>6</pas>",
            "</reglage>",
            "</bfd>",
        ],
        &[],
        &existante,
    ));
    assert_eq!(
        resume(&e),
        [
            "r1 SansCreation /ex-dev:bfd",
            "r1 SansCreation /ex-dev:bfd/reglage",
            "r1 Fusion /ex-dev:bfd/reglage/pas = 6",
        ]
    );
}

// exigence: NSO-TEMPLATE-ORDRE-01, NSO-TEMPLATE-ORDRE-03, NSO-TEMPLATE-ORDRE-05, NSO-TEMPLATE-ORDRE-06
#[test]
fn ordre_insert_et_guard() {
    let existante = configs(&[
        ("r1", "/ex-dev:regle[nom='a']", None),
        ("r1", "/ex-dev:regle[nom='b']", None),
        ("r1", "/ex-dev:regle[nom='c']", None),
        ("r1", "/ex-dev:serveur[.='s1']", Some("s1")),
        ("r1", "/ex-dev:serveur[.='s2']", Some("s2")),
    ]);
    // Le guard `{/dns}` désigne deux nœuds : a puis c (ordre du document).
    let params = [("/dns[.='c']", "c"), ("/dns[.='a']", "a")];
    let regle = |attributs: &str, nom: &str| -> Vec<String> {
        let l = [
            format!(r#"<regle xmlns="urn:ex314:dev" {attributs}>"#),
            format!("<nom>{nom}</nom>"),
            "</regle>".to_owned(),
        ];
        let d = vue(&params);
        let t = lire_sur(&refs(&l));
        resume(&succes(lancer(&t, &d, Some(&existante), &[("G", "b")])))
    };

    assert_eq!(
        regle(r#"insert="first""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @premier"]
    );
    assert_eq!(
        regle(r#"insert="last""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @dernier"]
    );
    assert_eq!(
        regle(r#"insert="before" value="b""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @avant regle[nom='b']"]
    );
    assert_eq!(
        regle(r#"insert="after" value="b""#, "z"),
        ["r1 Fusion /ex-dev:regle[nom='z'] @apres regle[nom='b']"]
    );
    // Sans garde, une entrée déjà bien placée est quand même replacée.
    assert_eq!(
        regle(r#"insert="first""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a'] @premier"]
    );
    // Garde littérale : `a` est avant `b` (satisfaite, aucun déplacement) ; `c` ne l'est pas.
    assert_eq!(
        regle(r#"insert="first" guard="b""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a']"]
    );
    assert_eq!(
        regle(r#"insert="first" guard="b""#, "c"),
        ["r1 Fusion /ex-dev:regle[nom='c'] @premier"]
    );
    // Garde absente de la config : contrainte non satisfaite.
    assert_eq!(
        regle(r#"insert="first" guard="zz""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a'] @premier"]
    );
    // last : après la garde.
    assert_eq!(
        regle(r#"insert="last" guard="a""#, "c"),
        ["r1 Fusion /ex-dev:regle[nom='c']"]
    );
    assert_eq!(
        regle(r#"insert="last" guard="b""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a'] @dernier"]
    );
    // after : après `value` et avant la garde ; before : après la garde et avant `value`.
    assert_eq!(
        regle(r#"insert="after" value="a" guard="c""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b']"]
    );
    assert_eq!(
        regle(r#"insert="before" value="c" guard="a""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b']"]
    );
    assert_eq!(
        regle(r#"insert="after" value="c" guard="c""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b'] @apres regle[nom='c']"]
    );
    // Garde donnée par une expression (variable `G` = b).
    assert_eq!(
        regle(r#"insert="first" guard="{$G}""#, "a"),
        ["r1 Fusion /ex-dev:regle[nom='a']"]
    );
    // Garde qui désigne deux nœuds (a, c) : seul le premier compte ; `b` n'est pas avant `a`.
    assert_eq!(
        regle(r#"insert="first" guard="{/dns}""#, "b"),
        ["r1 Fusion /ex-dev:regle[nom='b'] @premier"]
    );

    // Feuille-liste `ordered-by user`.
    let serveur = |attributs: &str| -> Vec<String> {
        let l = [format!(
            r#"<serveur xmlns="urn:ex314:dev" {attributs}>s9</serveur>"#
        )];
        let d = vue(&[]);
        let t = lire_sur(&refs(&l));
        resume(&succes(lancer(&t, &d, Some(&existante), &[])))
    };
    assert_eq!(
        serveur(r#"insert="first""#),
        ["r1 Fusion /ex-dev:serveur[.='s9'] = s9 @premier"]
    );
    assert_eq!(
        serveur(r#"insert="after" value="s2""#),
        ["r1 Fusion /ex-dev:serveur[.='s9'] = s9 @apres serveur[.='s2']"]
    );

    // `insert` sur une liste qui n'est pas `ordered-by user` : refusé.
    let e = erreur(rendre(
        &[
            r#"<interface xmlns="urn:ex314:dev" insert="first">"#,
            "<name>eth0</name>",
            "</interface>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, ErreurTemplate::AttributInvalide { nom, .. } if nom == "insert"),
        "AttributInvalide attendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-FONCTION-03, NSO-TEMPLATE-FONCTION-04
#[test]
fn fonctions_nso_sort_by_compare_max_min() {
    let mut noms: Vec<&str> = fonctions_nso().iter().map(|(n, _)| *n).collect();
    noms.sort_unstable();
    assert_eq!(noms, ["compare", "max", "min", "sort-by"]);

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
    let cas: [(&str, &str, &str); 13] = [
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
    let mut lignes: Vec<String> = Vec::new();
    let mut attendu: Vec<String> = Vec::new();
    for (etiquette, expression, resultat) in cas {
        lignes.push(format!(
            "{DNS}{{concat('{etiquette}=', {expression})}}</dns>"
        ));
        attendu.push(format!("{etiquette}={resultat}"));
    }
    let e = succes(rendre(&refs(&lignes), &params));
    assert_eq!(textes(&e), attendu);

    // Mauvaise arité.
    let e = erreur(rendre(
        &[
            IF,
            "<name>eth0</name>",
            "<description>{max()}</description>",
            "</interface>",
        ],
        &params,
    ));
    match e {
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*erreur, ErreurXPath::Type { .. }));
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-FONCTION-01, NSO-TEMPLATE-FONCTION-02, NSO-TEMPLATE-FONCTION-03, NSO-TEMPLATE-FONCTION-05
#[test]
fn fonctions_standard_dans_template() {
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
    let cas: [(&str, &str, &str); 13] = [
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
    let mut lignes: Vec<String> = Vec::new();
    let mut attendu: Vec<String> = Vec::new();
    for (etiquette, expression, resultat) in cas {
        lignes.push(format!(
            "{DNS}{{concat('{etiquette}=', {expression})}}</dns>"
        ));
        attendu.push(format!("{etiquette}={resultat}"));
    }
    let e = succes(rendre(&refs(&lignes), &params));
    assert_eq!(textes(&e), attendu);
}

// exigence: NSO-TEMPLATE-NAMESPACE-01, NSO-TEMPLATE-NAMESPACE-02, NSO-SERVICE-MULTI-03
#[test]
fn espace_de_noms_ignore_ou_inconnu() {
    // `ex-dev2` n'est connu que de r2 : ignoré pour r1, appliqué à r2.
    let d = vue(&[]);
    let t = lire_doc(&[
        RACINE,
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
        FIN,
    ]);
    let e = succes(lancer(&t, &d, None, &[]));
    assert_eq!(
        resume(&e),
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r2 Fusion /ex-dev2:extra/valeur = v",
        ]
    );

    // Espace connu d'aucun équipement : refusé avant tout effet, même dans une branche non prise.
    let e = erreur(rendre(
        &[
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "<?if {not(true())}?>",
            r#"<inconnu xmlns="urn:ex314:rien"><x>1</x></inconnu>"#,
            "<?end?>",
        ],
        &[],
    ));
    match e {
        ErreurTemplate::EspaceDeNomsInconnu { position, espace } => {
            assert_eq!(position, pos(8, 1));
            assert_eq!(espace, "urn:ex314:rien");
        }
        autre => panic!("EspaceDeNomsInconnu attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-OPERATION-05, NSO-SERVICE-MULTI-03
#[test]
fn equipement_inconnu_et_nocreate() {
    let corps = |ouverture: &'static str| {
        doc(&[
            RACINE,
            DEVICES,
            ouverture,
            "<name>zz9</name>",
            "<config>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "</config>",
            "</device>",
            "</devices>",
            FIN,
        ])
    };
    let d = vue(&[]);
    let e = erreur(lancer(&lire("t.xml", &corps("<device>")), &d, None, &[]));
    assert!(
        matches!(&e, ErreurTemplate::EquipementInconnu { position, equipement }
            if position == &pos(3, 1) && equipement == "zz9"),
        "EquipementInconnu attendue : {e:?}"
    );
    let e = succes(lancer(
        &lire("t.xml", &corps(r#"<device tags="nocreate">"#)),
        &d,
        None,
        &[],
    ));
    assert!(e.est_vide());
}

// exigence: NSO-TEMPLATE-NAMESPACE-02, BRIEF-TEST-1
#[test]
fn noeuds_hors_config_ou_hors_schema() {
    let d = vue(&[]);
    let cas: [(&[&str], u32); 3] = [
        // Un élément de premier niveau autre que `devices`.
        (&[RACINE, r#"<autre xmlns="urn:ex314:dev"/>"#, FIN], 2),
        // Un enfant de `devices` autre que `device`.
        (&[RACINE, DEVICES, "<autre/>", "</devices>", FIN], 3),
        // Un enfant de `device` autre que `name` et `config`, dans une branche qui ne serait pas prise.
        (
            &[
                RACINE,
                DEVICES,
                "<device>",
                "<name>r1</name>",
                "<?if {not(true())}?>",
                "<extra/>",
                "<?end?>",
                "<config/>",
                "</device>",
                "</devices>",
                FIN,
            ],
            6,
        ),
    ];
    for (lignes, ligne_attendue) in cas {
        let e = erreur(lancer(&lire_doc(lignes), &d, None, &[]));
        assert!(
            matches!(&e, ErreurTemplate::NoeudInconnu { position, .. }
                if position == &pos(ligne_attendue, 1)),
            "NoeudInconnu attendue à la ligne {ligne_attendue} : {e:?}"
        );
    }
    // Un nœud absent du schéma de l'équipement.
    let e = erreur(rendre(
        &[
            IF,
            "<name>eth0</name>",
            "<inexistant>1</inexistant>",
            "</interface>",
        ],
        &[],
    ));
    match e {
        ErreurTemplate::NoeudInconnu { position, chemin } => {
            assert_eq!(position, pos(8, 1));
            assert!(chemin.contains("inexistant"), "{chemin}");
        }
        autre => panic!("NoeudInconnu attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-SI-05
#[test]
fn if_ned_id_non_supporte() {
    let e = erreur(rendre(
        &[
            r#"<interface xmlns="urn:ex314:dev"><name>eth0</name></interface>"#,
            "<?if-ned-id ex-dev:alpha?>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth1</name></interface>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, ErreurTemplate::InstructionNonSupportee { position, nom }
            if position == &pos(7, 1) && nom == "if-ned-id"),
        "InstructionNonSupportee attendue : {e:?}"
    );
    let e = erreur(rendre(
        &[
            "<?if-ned-id-match ^ex.*?>",
            r#"<interface xmlns="urn:ex314:dev"><name>eth1</name></interface>"#,
            "<?end?>",
        ],
        &[],
    ));
    assert!(
        matches!(&e, ErreurTemplate::InstructionNonSupportee { nom, .. } if nom == "if-ned-id-match"),
        "InstructionNonSupportee attendue : {e:?}"
    );
}

// exigence: NSO-TEMPLATE-SI-05, BRIEF-TEST-1
#[test]
fn cbtype_non_supporte() {
    let d = vue(&[]);
    let t = lire_doc(&[
        r#"<config-template xmlns="http://tail-f.com/ns/config/1.0" cbtype="pre-modification">"#,
        FIN,
    ]);
    let e = erreur(lancer(&t, &d, None, &[]));
    assert!(
        matches!(&e, ErreurTemplate::InstructionNonSupportee { nom, .. } if nom == "cbtype"),
        "InstructionNonSupportee attendue : {e:?}"
    );
}

// exigence: RFC7950-6.4-MUST-2, RFC7950-6.4-MUST-3
#[test]
fn erreurs_xpath_de_template() {
    let evaluer = |expression: &str| {
        let valeur = format!("<description>{{{expression}}}</description>");
        erreur(rendre(
            &[IF, "<name>eth0</name>", valeur.as_str(), "</interface>"],
            &[],
        ))
    };
    // Syntaxe.
    match evaluer("/a/") {
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*erreur, ErreurXPath::Syntaxe { .. }));
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
    // Préfixe inconnu.
    match evaluer("x:a") {
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(8, 14));
            assert!(
                matches!(&*erreur, ErreurXPath::PrefixeInconnu { prefixe } if prefixe == "x"),
                "{erreur:?}"
            );
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
    // Variable absente : l'erreur propre de `ErreurTemplate`.
    let e = evaluer("$absente");
    assert!(
        matches!(&e, ErreurTemplate::VariableAbsente { position, nom }
            if position == &pos(8, 14) && nom == "absente"),
        "VariableAbsente attendue : {e:?}"
    );
    // Type incompatible.
    match evaluer("count(1)") {
        ErreurTemplate::ExpressionXPath { position, erreur } => {
            assert_eq!(position, pos(8, 14));
            assert!(matches!(*erreur, ErreurXPath::Type { .. }));
        }
        autre => panic!("ExpressionXPath attendue : {autre:?}"),
    }
}

// exigence: NSO-TEMPLATE-DEBUG-01, BRIEF-TRACE-1
#[test]
fn trace_debug_template() {
    let d = vue(&[("/nom", "central"), ("/mtu", "1500")]);
    let t = lire_sur(&[
        IF,
        "<name>eth0</name>",
        "<description>{string(/nom)}</description>",
        "<mtu>{/mtu}</mtu>",
        "</interface>",
    ]);
    let contexte = ContexteTemplate::nouveau(&d, instance(&d), parc()).avec_trace(true);
    let avec = succes(t.appliquer(&contexte));
    let trace = avec.trace();
    assert_eq!(trace.len(), 2);
    assert_eq!(trace[0].position, pos(8, 14));
    assert_eq!(trace[0].expression, "string(/nom)");
    assert_eq!(trace[0].resultat, "central");
    assert_eq!(trace[0].noeud_contexte, instance(&d));
    assert_eq!(trace[0].operation, Some(OperationTemplate::Fusion));
    assert_eq!(trace[1].position, pos(9, 6));
    assert_eq!(trace[1].expression, "/mtu");
    assert_eq!(trace[1].resultat, "/ex-svc:serv[name='s1']/mtu");
    assert_eq!(trace[1].noeud_contexte, instance(&d));
    assert_eq!(trace[1].operation, Some(OperationTemplate::Fusion));

    // Sans trace : vide, et mêmes effets.
    let sans = succes(lancer(&t, &d, None, &[]));
    assert!(sans.trace().is_empty());
    assert_eq!(sans.effets(), avec.effets());
}

// exigence: NSO-TEMPLATE-BOUCLE-01, BRIEF-TEST-1
#[test]
fn limites_profondeur_et_iterations() {
    let limites = |profondeur, iterations, effets| LimitesTemplate {
        profondeur,
        iterations,
        effets,
    };
    let appliquer = |t: &Template, d: &ArbreDonnees, l: LimitesTemplate| {
        let c = ContexteTemplate::nouveau(d, instance(d), parc()).avec_limites(l);
        t.appliquer(&c)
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
    let d = vue(&p);
    let t = lire_sur(&[
        FOREACH_EP,
        r#"<dns xmlns="urn:ex314:dev">{id}</dns>"#,
        "<?end?>",
    ]);
    let e = erreur(appliquer(&t, &d, limites(64, 5, 1_000)));
    assert!(
        matches!(&e, ErreurTemplate::LimiteDepassee { limite, .. } if *limite == LimiteTemplate::Iterations),
        "{e:?}"
    );
    let e = succes(appliquer(&t, &d, limites(64, 10, 1_000)));
    assert_eq!(e.effets().len(), 10);

    // foreach (3 tours) qui contient un for (3 tours) : 12 tours en tout.
    let d = vue(&[
        ("/ep[id='a']/ifnom", "x"),
        ("/ep[id='b']/ifnom", "y"),
        ("/ep[id='c']/ifnom", "z"),
    ]);
    let t = lire_sur(&[
        FOREACH_EP,
        "<?for i=0; {$i < 3}; i={$i + 1}?>",
        r#"<dns xmlns="urn:ex314:dev">{id}-{$i}</dns>"#,
        "<?end?>",
        "<?end?>",
    ]);
    let e = succes(appliquer(&t, &d, limites(64, 12, 1_000)));
    assert_eq!(e.effets().len(), 9);
    let e = erreur(appliquer(&t, &d, limites(64, 11, 1_000)));
    assert!(
        matches!(&e, ErreurTemplate::LimiteDepassee { limite, .. } if *limite == LimiteTemplate::Iterations),
        "{e:?}"
    );

    // Profondeur et nombre d'effets.
    let d = vue(&[]);
    let t = lire_sur(&bfd_refs());
    let e = erreur(appliquer(&t, &d, limites(1, 100, 1_000)));
    assert!(
        matches!(&e, ErreurTemplate::LimiteDepassee { limite, .. } if *limite == LimiteTemplate::Profondeur),
        "{e:?}"
    );
    let e = erreur(appliquer(&t, &d, limites(64, 100, 3)));
    assert!(
        matches!(&e, ErreurTemplate::LimiteDepassee { limite, .. } if *limite == LimiteTemplate::Effets),
        "{e:?}"
    );
    let e = succes(appliquer(&t, &d, limites(64, 100, 5)));
    assert_eq!(e.effets().len(), 5);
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
fn eps_strategie() -> impl Strategy<Value = BTreeMap<String, (String, u16)>> {
    prop::collection::btree_map("[a-z]{1,3}", ("[a-z]{1,5}", 1u16..60000), 0..=12)
}

/// Les entrées sous forme de liste (ordre des ids).
fn en_vec(m: &BTreeMap<String, (String, u16)>) -> Vec<(String, String, u16)> {
    m.iter()
        .map(|(id, (nom, mtu))| (id.clone(), nom.clone(), *mtu))
        .collect()
}

/// Vue de données avec les entrées `ep` insérées dans l'ordre donné.
fn donnees_eps(eps: &[(String, String, u16)]) -> ArbreDonnees {
    let mut d = vue(&[]);
    for (id, nom, mtu) in eps {
        poser(&mut d, &format!("{S1}/ep[id='{id}']/ifnom"), nom);
        poser(&mut d, &format!("{S1}/ep[id='{id}']/mtu"), &mtu.to_string());
    }
    d
}

/// Applique un corps ; l'erreur est rendue en texte pour `proptest`.
fn effets_de(
    corps: &[&str],
    d: &ArbreDonnees,
    variables: &[(&str, &str)],
) -> Result<Vec<EffetEquipement>, TestCaseError> {
    match lancer(&lire_sur(corps), d, None, variables) {
        Ok(e) => Ok(e.effets().to_vec()),
        Err(e) => Err(TestCaseError::fail(format!("{e:?}"))),
    }
}

/// Quatre templates de forme différente pour le déterminisme.
const MODELES: [&[&str]; 4] = [
    &CORPS_EP,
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
    fn prop_determinisme_evaluation(eps in eps_strategie(), modele in 0usize..4) {
        let d = donnees_eps(&en_vec(&eps));
        let t = lire_sur(MODELES[modele]);
        let premiere = lancer(&t, &d, None, &[]);
        let seconde = lancer(&t, &d, None, &[]);
        prop_assert!(premiere.is_ok(), "{premiere:?}");
        prop_assert_eq!(premiere, seconde);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-BOUCLE-01
    #[test]
    fn prop_foreach_equivalence_iteration(eps in eps_strategie()) {
        let ordre = en_vec(&eps);
        let d = donnees_eps(&ordre);
        let global = effets_de(&CORPS_EP, &d, &[])?;
        let mut unitaires: Vec<EffetEquipement> = Vec::new();
        for (id, _, _) in &ordre {
            let foreach = format!("<?foreach {{/ep[id='{id}']}}?>");
            let corps = [foreach.as_str(), IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>"];
            unitaires.extend(effets_de(&corps, &d, &[])?);
        }
        prop_assert_eq!(global, unitaires);
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-VALEUR-08
    #[test]
    fn prop_ensemble_vide_neutre(eps in eps_strategie(), variante in 0usize..4) {
        let d = donnees_eps(&en_vec(&eps));
        let vide = [("V", "")];
        let base = effets_de(&CORPS_EP, &d, &vide)?;
        let modifie: Vec<&str> = match variante {
            0 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "<description>{/facultatif}</description>", "</interface>", "<?end?>"],
            1 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>", "<?if {/facultatif}?>", r#"<dns xmlns="urn:ex314:dev">zz</dns>"#, "<?end?>"],
            2 => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "</interface>", "<?end?>", "<?foreach {/ep[id='0']}?>", r#"<dns xmlns="urn:ex314:dev">yy</dns>"#, "<?end?>"],
            _ => vec![FOREACH_EP, IF, "<name>{ifnom}</name>", "<mtu>{mtu}</mtu>", "<description>{$V}</description>", "</interface>", "<?end?>"],
        };
        let avec = effets_de(&modifie, &d, &vide)?;
        prop_assert_eq!(base, avec);
    }
}

/// Liste d'entrées `ep` : (id, nom d'interface, mtu).
type ListeEps = Vec<(String, String, u16)>;

/// Entrées `ep` et la même liste dans un autre ordre d'insertion.
fn eps_et_melange() -> impl Strategy<Value = (ListeEps, ListeEps)> {
    eps_strategie().prop_flat_map(|m| {
        let v = en_vec(&m);
        (Just(v.clone()), Just(v).prop_shuffle())
    })
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, NSO-TEMPLATE-BOUCLE-01
    #[test]
    fn prop_ordre_des_effets_stable((triees, melangees) in eps_et_melange()) {
        let a = effets_de(&CORPS_EP, &donnees_eps(&triees), &[])?;
        let b = effets_de(&CORPS_EP, &donnees_eps(&melangees), &[])?;
        prop_assert_eq!(&a, &b);
        // L'ordre est celui du document : les ids croissent, quel que soit l'ordre d'insertion.
        let mut attendu: Vec<String> = Vec::new();
        for (_, nom, mtu) in &triees {
            attendu.push(format!("r1 Fusion /ex-dev:interface[name='{nom}']"));
            attendu.push(format!("r1 Fusion /ex-dev:interface[name='{nom}']/mtu = {mtu}"));
        }
        let obtenu: Vec<String> = a.iter().filter(|x| !est_cle(&x.chemin)).map(ligne).collect();
        prop_assert_eq!(obtenu, attendu);
    }
}

// exigence: NSO-TEMPLATE-CONTEXTE-06, NSO-TEMPLATE-OPERATION-06
#[test]
fn cle_de_liste_sans_effet_propre() {
    // Aucun filtrage : une feuille clé n'a jamais d'effet propre (contrat §3.6), ni statique, ni donnée
    // par un ensemble de nœuds à plusieurs éléments.
    let params = [
        ("/ep[id='a']/ifnom", "ifa"),
        ("/ep[id='a']/mtu", "1400"),
        ("/ep[id='b']/ifnom", "ifb"),
        ("/ep[id='b']/mtu", "9000"),
    ];
    let e = succes(rendre(
        &[
            IF,
            "<name>{/ep/ifnom}</name>",
            "<mtu>{mtu}</mtu>",
            "</interface>",
        ],
        &params,
    ));
    let lignes: Vec<String> = e.effets().iter().map(ligne).collect();
    assert_eq!(
        lignes,
        [
            "r1 Fusion /ex-dev:interface[name='ifa']",
            "r1 Fusion /ex-dev:interface[name='ifa']/mtu = 1400",
            "r1 Fusion /ex-dev:interface[name='ifb']",
            "r1 Fusion /ex-dev:interface[name='ifb']/mtu = 9000",
        ]
    );
    let e = succes(rendre(
        &[IF, "<name>eth0</name>", "<mtu>1500</mtu>", "</interface>"],
        &[],
    ));
    let lignes: Vec<String> = e.effets().iter().map(ligne).collect();
    assert_eq!(
        lignes,
        [
            "r1 Fusion /ex-dev:interface[name='eth0']",
            "r1 Fusion /ex-dev:interface[name='eth0']/mtu = 1500",
        ]
    );
    // Listes à plusieurs clés : aucun effet pour `groupe` ni `seq`.
    let e = succes(rendre(
        &[
            r#"<acl xmlns="urn:ex314:dev">"#,
            "<groupe>g1</groupe>",
            "<seq>10</seq>",
            "<texte>t</texte>",
            "</acl>",
        ],
        &[],
    ));
    let lignes: Vec<String> = e.effets().iter().map(ligne).collect();
    assert_eq!(
        lignes,
        [
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']",
            "r1 Fusion /ex-dev:acl[groupe='g1'][seq='10']/texte = t",
        ]
    );
}

/// Borne large du test de coût (build de test) : un code linéaire passe, un code quadratique non.
const BORNE_COUT: std::time::Duration = std::time::Duration::from_secs(10);

// exigence: BRIEF-PERF-4, BRIEF-TEST-1
#[test]
fn cout_foreach_de_20000_tours_avec_create() {
    let mut d = vue(&[]);
    for i in 0..20_000 {
        poser(&mut d, &format!("{S1}/ep[id='e{i:05}']/ifnom"), "x");
    }
    let t = lire_sur(&[
        FOREACH_EP,
        r#"<interface xmlns="urn:ex314:dev" tags="create">"#,
        "<name>{id}</name>",
        "</interface>",
        "<?end?>",
    ]);
    let debut = std::time::Instant::now();
    let e = succes(lancer(&t, &d, None, &[]));
    let duree = debut.elapsed();
    assert_eq!(e.effets().len(), 20_000);
    assert!(duree < BORNE_COUT, "trop lent : {duree:?}");
}

// exigence: BRIEF-PERF-4, BRIEF-TEST-1
#[test]
fn cout_template_de_20000_elements() {
    let mut lignes: Vec<String> = Vec::new();
    for i in 0..20_000 {
        lignes.push(format!(r#"<dns xmlns="urn:ex314:dev">v{i}</dns>"#));
    }
    let source = sur("r1", &refs(&lignes));
    let d = vue(&[]);
    let debut = std::time::Instant::now();
    let t = lire("t.xml", &source);
    let e = succes(lancer(&t, &d, None, &[]));
    let duree = debut.elapsed();
    assert_eq!(e.effets().len(), 20_000);
    assert!(duree < BORNE_COUT, "trop lent : {duree:?}");
}
