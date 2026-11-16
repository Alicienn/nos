//! Criterion JSON and XML benchmark on a configuration of 50 000 leaves.

use criterion::{Criterion, criterion_group, criterion_main};
use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::codec_json::{
    JsonDecodingContext, JsonDecodingOptions, JsonEncodingOptions, decoder_json, encoder_json,
};
use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
use nos_data::value::DataValue;
use nos_data::validation::Scope;
use nos_yang::context::{ContextBuilder, FormatSource};
use std::hint::black_box;
use std::sync::Arc;

const YANG: &str = r#"module b-codec { yang-version 1.1; namespace "urn:bench:codec"; prefix bc;
 container racine { list item { key id; leaf id { type uint32; } leaf valeur { type string; } } }
}"#;

fn ctx() -> Arc<nos_yang::context::YangContext> {
    let b = ContextBuilder::new()
        .add_module_text(YANG, FormatSource::Yang)
        .unwrap_or_else(|e| panic!("modèle invalide: {e}"));
    Arc::new(
        b.compile()
            .unwrap_or_else(|e| panic!("compilation invalide: {e}")),
    )
}

fn tree() -> DataTree {
    let schema = ctx();
    let mut a = DataTree::new(schema);
    for i in 0..25_000u32 {
        let c = DataPath::parse(&format!("/b-codec:racine/item[id='{i}']/valeur"))
            .unwrap_or_else(|e| panic!("chemin invalide: {e}"));
        a.define_leaf(&c, DataValue::Chain(format!("configuration-interface-{i}")))
            .unwrap_or_else(|e| panic!("insertion invalide: {e}"));
    }
    a
}

fn benches(c: &mut Criterion) {
    let a = tree();
    let json = encoder_json(
        &a,
        &JsonEncodingOptions {
            scope: Scope::All,
            ..JsonEncodingOptions::default()
        },
    );
    let xml = encoder_xml(&a, &EncodingOptions::default());
    let schema = a.schema().clone();
    let dec_json = JsonDecodingOptions {
        scope: Scope::All,
        ..JsonDecodingOptions::default()
    };
    let dec_xml = DecodingOptions {
        scope: Scope::All,
        ..DecodingOptions::default()
    };
    let limit_json = 16 * 1024 * 1024;
    let mut hostile_json = Vec::with_capacity(limit_json);
    hostile_json.push(b'[');
    while hostile_json.len() < limit_json {
        hostile_json.push(b'0');
        if hostile_json.len() < limit_json {
            hostile_json.push(b',');
        }
    }
    let dec_hostile = JsonDecodingOptions {
        max_size: limit_json,
        ..JsonDecodingOptions::default()
    };
    let round_json = decoder_json(
        &schema,
        json.as_bytes(),
        &JsonDecodingContext::Data,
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
                &JsonEncodingOptions {
                    scope: Scope::All,
                    ..JsonEncodingOptions::default()
                },
            ))
        })
    });
    group.bench_function("decodage_json", |b| {
        b.iter(|| {
            black_box(decoder_json(
                &schema,
                black_box(json.as_bytes()),
                &JsonDecodingContext::Data,
                &dec_json,
            ))
        })
    });
    group.bench_function("encodage_xml", |b| {
        b.iter(|| black_box(encoder_xml(black_box(&a), &EncodingOptions::default())))
    });
    group.bench_function("decodage_xml", |b| {
        b.iter(|| black_box(decoder_xml(&schema, black_box(xml.as_bytes()), &dec_xml)))
    });
    group.finish();

    let mut hostile_group = c.benchmark_group("codec_json_entree_16mio");
    hostile_group.bench_function("tableau_borne_a_un_million_de_valeurs", |b| {
        b.iter(|| {
            black_box(decoder_json(
                &schema,
                black_box(&hostile_json),
                &JsonDecodingContext::Data,
                &dec_hostile,
            ))
        })
    });
    hostile_group.finish();
}

criterion_group!(codec, benches);
criterion_main!(codec);
