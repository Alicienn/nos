//! Exigences : RFC7951-6.10-MUST-1 et RFC7950-9.12-MUST-1.

use std::fmt::Write as FmtWrite;
use std::sync::Arc;
use std::time::Instant;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_json::{
    ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, decoder_json, encoder_json,
};
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
use nos_data::diff::{GenreChangement, diff};
use nos_data::valeur::Valeur;
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const YANG: &str = r#"
module t-union {
  yang-version 1.1;
  namespace "urn:nos:test:union";
  prefix tu;
  identity support;
  identity fibre { base support; }
  container racine {
    leaf base { type string; }
    leaf nombre { type union { type uint8; type string; } }
    list entree {
      key cle;
      leaf cle { type union { type uint8; type string; } }
      leaf texte { type string; }
    }
    list entree-utilisateur {
      key cle;
      ordered-by user;
      leaf cle { type union { type uint8; type string; } }
      leaf texte { type string; }
    }
    leaf enumeration { type union { type enumeration { enum rouge; } type string; } }
    leaf identite { type union { type identityref { base support; } type string; } }
    leaf reference { type union { type leafref { path "../base"; } type string; } }
    leaf imbrique { type union {
      type union { type uint8; type enumeration { enum rouge; } }
      type string;
    } }
    leaf imbrique-nombre { type union {
      type union { type uint8; type string; }
      type string;
    } }
  }
}
"#;

fn contexte() -> Arc<ContexteYang> {
    let constructeur =
        match ConstructeurContexte::nouveau().ajouter_module_texte(YANG, FormatSource::Yang) {
            Ok(constructeur) => constructeur,
            Err(erreur) => panic!("module YANG de test invalide : {erreur}"),
        };
    match constructeur.compiler() {
        Ok(contexte) => Arc::new(contexte),
        Err(erreur) => panic!("schéma YANG de test invalide : {erreur}"),
    }
}

fn lire_json(ctx: &Arc<ContexteYang>, json: &str) -> ArbreDonnees {
    match decoder_json(
        ctx,
        json.as_bytes(),
        &ContexteDecodageJson::Donnees,
        &OptionsDecodageJson::default(),
    ) {
        Ok(arbre) => arbre,
        Err(erreur) => panic!("JSON de test invalide : {erreur}"),
    }
}

fn lire_xml(ctx: &Arc<ContexteYang>, xml: &str) -> ArbreDonnees {
    match decoder_xml(ctx, xml.as_bytes(), &OptionsDecodage::default()) {
        Ok(arbre) => arbre,
        Err(erreur) => panic!("XML de test invalide : {erreur}"),
    }
}

fn chemin(texte: &str) -> CheminDonnees {
    match CheminDonnees::analyser(texte) {
        Ok(chemin) => chemin,
        Err(erreur) => panic!("chemin de test invalide : {erreur}"),
    }
}

fn nombre_entrees(arbre: &ArbreDonnees, chemin_parent: &str, nom_liste: &str) -> Option<usize> {
    Some(
        arbre
            .obtenir(&chemin(chemin_parent))?
            .enfants()
            .into_iter()
            .filter(|enfant| enfant.nom() == nom_liste)
            .count(),
    )
}

#[test]
fn json_chaine_et_xml_numerique_sont_la_meme_valeur() {
    let ctx = contexte();
    let json = lire_json(&ctx, r#"{"t-union:racine":{"nombre":"42"}}"#);
    let xml = encoder_xml(&json, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);
    assert!(diff(&json, &relu).expect("diff valide").est_vide());
    assert_eq!(
        json.obtenir(&chemin("/t-union:racine/nombre"))
            .and_then(|vue| vue.valeur().cloned()),
        Some(Valeur::Chaine("42".to_owned()))
    );
}

#[test]
fn egalite_generale_de_valeur_preserve_les_variantes_et_l_ordre_numerique() {
    let chaine = Valeur::Chaine("42".to_owned());
    let nombre = Valeur::Uint8(42);

    assert_ne!(chaine, nombre);
    assert!(Valeur::Uint8(9) < Valeur::Uint8(10));
}

#[test]
fn cle_union_reconnait_la_meme_entree_apres_relecture_xml() {
    let ctx = contexte();
    let json = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"42","texte":"valeur"}]}}"#,
    );
    let xml = encoder_xml(&json, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);

    assert!(diff(&json, &relu).expect("diff valide").est_vide());
    assert!(
        relu.obtenir(&chemin("/t-union:racine/entree[cle='42']"))
            .is_some()
    );
}

#[test]
fn branches_enum_identity_leafref_et_union_imbrique_font_un_aller_retour() {
    let ctx = contexte();
    let arbre = lire_json(
        &ctx,
        r#"{"t-union:racine":{"base":"fibre","enumeration":"rouge","identite":"t-union:fibre","reference":"fibre","imbrique":"rouge"}}"#,
    );
    let xml = encoder_xml(&arbre, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);
    let json = encoder_json(&relu, &OptionsEncodageJson::default());
    let relu_json = lire_json(&ctx, &json);

    assert!(diff(&arbre, &relu).expect("diff valide").est_vide());
    assert!(diff(&relu, &relu_json).expect("diff valide").est_vide());
}

#[test]
fn valeur_qui_ne_correspond_a_aucune_branche_est_refusee() {
    let ctx = contexte();
    let resultat = decoder_json(
        &ctx,
        br#"{"t-union:racine":{"nombre":256}}"#,
        &ContexteDecodageJson::Donnees,
        &OptionsDecodageJson::default(),
    );

    assert!(resultat.is_err());
}

#[test]
fn diff_union_est_asymetrique_selon_la_representation_cible() {
    let ctx = contexte();
    let json = lire_json(&ctx, r#"{"t-union:racine":{"nombre":"42"}}"#);
    let xml = encoder_xml(&json, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);

    assert!(diff(&json, &relu).expect("diff valide").est_vide());
    let changement = diff(&relu, &json).expect("diff vers la chaîne valide");
    assert_eq!(changement.changements().len(), 1);
    assert!(matches!(
        &changement.changements()[0].genre,
        GenreChangement::ValeurModifiee {
            avant: Valeur::Uint8(42),
            apres: Valeur::Chaine(texte),
        } if texte == "42"
    ));
}

#[test]
fn jointure_systeme_union_normalise_les_cles_et_detecte_une_creation() {
    let ctx = contexte();
    let json = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"2","texte":"a"},{"cle":"11","texte":"b"},{"cle":"7","texte":"c"}]}}"#,
    );
    let xml = encoder_xml(&json, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);

    assert!(diff(&json, &relu).expect("diff valide").est_vide());
    assert!(diff(&relu, &json).expect("diff inverse valide").est_vide());

    let avec_creation = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"2","texte":"a"},{"cle":"11","texte":"b"},{"cle":"7","texte":"c"},{"cle":"3","texte":"d"}]}}"#,
    );
    assert_eq!(
        diff(&json, &avec_creation)
            .expect("diff de création")
            .changements()
            .len(),
        1
    );
}

#[test]
fn suppression_et_remplacement_par_alias_retirent_la_cle_stockee() {
    let ctx = contexte();
    let json = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"42","texte":"ancien"}]}}"#,
    );
    let mut arbre = json;
    let entree = chemin("/t-union:racine/entree[cle='42']");

    assert!(arbre.supprimer(&entree).expect("suppression par alias"));
    assert!(arbre.obtenir(&entree).is_none());
    assert!(arbre.creer(&entree).expect("réinsertion par alias"));
    assert_eq!(nombre_entrees(&arbre, "/t-union:racine", "entree"), Some(1));

    let mut remplacement = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":"42","texte":"ancien"}]}}"#,
    );
    let source = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":42,"texte":"remplacé"}]}}"#,
    );
    let sous_arbre = source.sous_arbre(&entree).expect("sous-arbre source");
    remplacement
        .greffer(&entree, sous_arbre)
        .expect("remplacement par alias");
    assert_eq!(
        nombre_entrees(&remplacement, "/t-union:racine", "entree"),
        Some(1)
    );
    assert_eq!(remplacement.obtenir(&entree).unwrap().enfants().len(), 2);
}

#[test]
fn deplacement_utilisateur_par_alias_conserve_un_seul_id_et_autorise_reinsertion() {
    let ctx = contexte();
    let json = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree-utilisateur":[{"cle":"7","texte":"b"},{"cle":"42","texte":"a"}]}}"#,
    );
    let mut arbre = json;
    let conteneur = chemin("/t-union:racine");
    let entree = chemin("/t-union:racine/entree-utilisateur[cle='42']");

    arbre
        .placer(&entree, nos_data::arbre::Position::Premier)
        .expect("déplacement par alias");
    assert_eq!(
        nombre_entrees(&arbre, "/t-union:racine", "entree-utilisateur"),
        Some(2)
    );
    assert_eq!(
        arbre
            .obtenir(&conteneur)
            .map(|vue| vue.enfants().first().map(|enfant| enfant.chemin())),
        Some(Some(entree.clone()))
    );

    assert!(arbre.supprimer(&entree).expect("suppression par alias"));
    assert_eq!(
        nombre_entrees(&arbre, "/t-union:racine", "entree-utilisateur"),
        Some(1)
    );
    assert!(arbre.creer(&entree).expect("réinsertion par alias"));
    assert_eq!(
        nombre_entrees(&arbre, "/t-union:racine", "entree-utilisateur"),
        Some(2)
    );
}

#[test]
fn union_imbriquee_uint8_contre_string_et_import_par_alias() {
    let ctx = contexte();
    let json = lire_json(
        &ctx,
        r#"{"t-union:racine":{"imbrique-nombre":"42","entree":[{"cle":"42","texte":"json"}]}}"#,
    );
    let xml = encoder_xml(&json, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);
    assert!(diff(&json, &relu).expect("diff union imbriquée").est_vide());

    let mut fusion = lire_json(
        &ctx,
        r#"{"t-union:racine":{"imbrique-nombre":"42","entree":[{"cle":"42","texte":"json"}]}}"#,
    );
    let source = lire_json(
        &ctx,
        r#"{"t-union:racine":{"entree":[{"cle":42,"texte":"importé"}]}}"#,
    );
    let source_entry = source
        .sous_arbre(&chemin("/t-union:racine/entree[cle='42']"))
        .expect("sous-arbre à importer");
    fusion
        .greffer(&chemin("/t-union:racine/entree[cle='42']"), source_entry)
        .expect("import par alias");
    assert_eq!(
        nombre_entrees(&fusion, "/t-union:racine", "entree"),
        Some(1)
    );
}

#[test]
fn decode_liste_union_de_cinquante_mille_entrees_garde_toutes_les_cles() {
    let ctx = contexte();
    let nombre = 50_000;
    let debut_generation = Instant::now();
    let mut json = String::with_capacity(2_000_000);
    json.push_str(r#"{"t-union:racine":{"entree-utilisateur":["#);
    for index in 0..nombre {
        if index > 0 {
            json.push(',');
        }
        write!(json, r#"{{"cle":"client-{index:05}"}}"#).expect("écriture dans String");
    }
    json.push_str("]}}");
    let duree_generation = debut_generation.elapsed();
    eprintln!("JSON construit: {duree_generation:?}");

    let debut_decodage = Instant::now();
    let arbre = lire_json(&ctx, &json);
    let duree_decodage = debut_decodage.elapsed();
    eprintln!("JSON {nombre} clés: génération {duree_generation:?}, décodage {duree_decodage:?}");
    assert_eq!(
        nombre_entrees(&arbre, "/t-union:racine", "entree-utilisateur"),
        Some(nombre)
    );
}
