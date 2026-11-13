//! Exigences : RFC7951-6.10-MUST-1 et RFC7950-9.12-MUST-1.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_json::{
    ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, decoder_json, encoder_json,
};
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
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
    leaf enumeration { type union { type enumeration { enum rouge; } type string; } }
    leaf identite { type union { type identityref { base support; } type string; } }
    leaf reference { type union { type leafref { path "../base"; } type string; } }
    leaf imbrique { type union {
      type union { type enumeration { enum rouge; } type uint8; }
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

#[test]
fn json_chaine_et_xml_numerique_sont_la_meme_valeur() {
    let ctx = contexte();
    let json = lire_json(&ctx, r#"{"t-union:racine":{"nombre":"42"}}"#);
    let xml = encoder_xml(&json, &OptionsEncodage::default());
    let relu = lire_xml(&ctx, &xml);

    assert_eq!(json, relu);
    assert_eq!(
        json.obtenir(&chemin("/t-union:racine/nombre"))
            .and_then(|vue| vue.valeur().cloned()),
        Some(Valeur::Chaine("42".to_owned()))
    );
}

#[test]
fn hachage_canonique_est_identique_entre_les_branches() {
    let chaine = Valeur::Chaine("42".to_owned());
    let nombre = Valeur::Uint8(42);
    let mut hash_chaine = DefaultHasher::new();
    let mut hash_nombre = DefaultHasher::new();
    chaine.hash(&mut hash_chaine);
    nombre.hash(&mut hash_nombre);

    assert_eq!(chaine, nombre);
    assert_eq!(chaine.cmp(&nombre), std::cmp::Ordering::Equal);
    assert_eq!(hash_chaine.finish(), hash_nombre.finish());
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

    assert_eq!(json, relu);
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

    assert_eq!(arbre, relu);
    assert_eq!(relu, relu_json);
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
