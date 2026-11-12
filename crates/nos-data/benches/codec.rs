//! Banc Criterion JSON et XML sur une configuration de 50 000 feuilles.

use criterion::{Criterion, criterion_group, criterion_main};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::codec_json::{
    ContexteDecodageJson, OptionsDecodageJson, OptionsEncodageJson, decoder_json, encoder_json,
};
use nos_data::codec_xml::{OptionsDecodage, OptionsEncodage, decoder_xml, encoder_xml};
use nos_data::valeur::Valeur;
use nos_data::validation::Portee;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};
use std::hint::black_box;
use std::sync::Arc;

const YANG: &str = r#"module b-codec { yang-version 1.1; namespace "urn:bench:codec"; prefix bc;
 container racine { list item { key id; leaf id { type uint32; } leaf valeur { type string; } } }
}"#;

fn ctx() -> Arc<nos_yang::contexte::ContexteYang> {
    let b = ConstructeurContexte::nouveau()
        .ajouter_module_texte(YANG, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("modèle invalide: {e}"));
    Arc::new(
        b.compiler()
            .unwrap_or_else(|e| panic!("compilation invalide: {e}")),
    )
}

fn arbre() -> ArbreDonnees {
    let schema = ctx();
    let mut a = ArbreDonnees::nouveau(schema);
    for i in 0..25_000u32 {
        let c = CheminDonnees::analyser(&format!("/b-codec:racine/item[id='{i}']/valeur"))
            .unwrap_or_else(|e| panic!("chemin invalide: {e}"));
        a.definir_feuille(&c, Valeur::Chaine(format!("configuration-interface-{i}")))
            .unwrap_or_else(|e| panic!("insertion invalide: {e}"));
    }
    a
}

fn benches(c: &mut Criterion) {
    let a = arbre();
    let json = encoder_json(
        &a,
        &OptionsEncodageJson {
            portee: Portee::Tout,
            ..OptionsEncodageJson::default()
        },
    );
    let xml = encoder_xml(&a, &OptionsEncodage::default());
    let schema = a.schema().clone();
    let dec_json = OptionsDecodageJson {
        portee: Portee::Tout,
        ..OptionsDecodageJson::default()
    };
    let dec_xml = OptionsDecodage {
        portee: Portee::Tout,
        ..OptionsDecodage::default()
    };
    let round_json = decoder_json(
        &schema,
        json.as_bytes(),
        &ContexteDecodageJson::Donnees,
        &dec_json,
    )
    .unwrap_or_else(|e| panic!("JSON de banc invalide: {e}"));
    let round_xml = decoder_xml(&schema, xml.as_bytes(), &dec_xml)
        .unwrap_or_else(|e| panic!("XML de banc invalide: {e}"));
    assert_eq!(a, round_json);
    assert_eq!(a, round_xml);
    let mut group = c.benchmark_group("codec_50k_feuilles");
    group.bench_function("encodage_json", |b| {
        b.iter(|| {
            black_box(encoder_json(
                black_box(&a),
                &OptionsEncodageJson {
                    portee: Portee::Tout,
                    ..OptionsEncodageJson::default()
                },
            ))
        })
    });
    group.bench_function("decodage_json", |b| {
        b.iter(|| {
            black_box(decoder_json(
                &schema,
                black_box(json.as_bytes()),
                &ContexteDecodageJson::Donnees,
                &dec_json,
            ))
        })
    });
    group.bench_function("encodage_xml", |b| {
        b.iter(|| black_box(encoder_xml(black_box(&a), &OptionsEncodage::default())))
    });
    group.bench_function("decodage_xml", |b| {
        b.iter(|| black_box(decoder_xml(&schema, black_box(xml.as_bytes()), &dec_xml)))
    });
    group.finish();
}

criterion_group!(codec, benches);
criterion_main!(codec);
