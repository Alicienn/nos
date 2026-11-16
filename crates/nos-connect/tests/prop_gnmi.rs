//! Propriétés du client gNMI de `nos-connect` (WP510T) : le décodage de messages, de chemins et de
//! valeurs ne panique jamais et ne rend que des erreurs typées ; aller-retour protobuf exact ;
//! la projection d'une édition en `SetRequest` respecte l'ordre `delete`, `replace`, `update`, et
//! ce qui est encodé redonne le plan (`BRIEF-SIG-1`).
//!
//! Les modules YANG et les valeurs sont inventés pour ces tests. Chaque bloc `proptest!` fixe
//! `failure_persistence: None`. Ces propriétés sont rouges tant que `decoder_message_gnmi` & co
//! (WP510) sont des squelettes (`unimplemented!`).

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, OnceLock};

    use nos_connect::errors::ConnectionError;
    use nos_connect::gnmi::{
        GnmiCapabilities, GnmiPath, GnmiPathItem, GnmiEncoding, GnmiMessageKind, MessageGnmi,
        GnmiUpdate, GnmiModel, NotificationGnmi, OptionsProjection, GnmiOrigin, PlanSet,
        GnmiPrefix, GnmiScalar, GnmiValue, decoder_message_gnmi, decode_gnmi_value,
        encoder_message_gnmi,
    };
    use nos_data::path::DataPath;
    use nos_data::merge::{Edition, OperationKind};
    use nos_data::value::DataValue;
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
    use proptest::prelude::*;

    const YANG: &str = r#"
module t-reseau {
  yang-version 1.1; namespace "urn:nos:test:reseau"; prefix tr;
  container interfaces {
    list interface {
      key name;
      leaf name { type string; }
      leaf mtu { type uint16 { range "68..9216"; } }
    }
  }
  container systeme {
    leaf nom-hote { type string; }
    leaf-list serveurs { type string; }
  }
  list vlan { key nom; leaf nom { type string; } leaf description { type string; } }
}
"#;

    fn ctx() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        CTX.get_or_init(|| {
            let c = ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .expect("module de test")
                .compile()
                .expect("compilation");
            Arc::new(c)
        })
        .clone()
    }

    fn p(text: &str) -> DataPath {
        DataPath::parse(text).expect("chemin de test")
    }

    fn config(case: u32) -> ProptestConfig {
        ProptestConfig {
            cases: case,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    // ------------------------------------------------------------------ stratégies

    fn origin() -> impl Strategy<Value = GnmiOrigin> {
        prop_oneof![
            Just(GnmiOrigin::Native),
            Just(GnmiOrigin::Openconfig),
            Just(GnmiOrigin::Rfc7951),
            Just(GnmiOrigin::Other("eos_native".to_owned())),
        ]
    }

    fn element() -> impl Strategy<Value = GnmiPathItem> {
        (
            "[a-z][a-z0-9-]{0,8}",
            proptest::collection::btree_map("[a-z]{1,4}", r"[a-zA-Z0-9_./:\\\]-]{1,12}", 0..3),
        )
            .prop_map(|(name, keys): (String, BTreeMap<String, String>)| {
                GnmiPathItem { name, keys }
            })
    }

    fn path(o: GnmiOrigin) -> impl Strategy<Value = GnmiPath> {
        proptest::collection::vec(element(), 0..5).prop_map(move |elements| GnmiPath {
            origin: o.clone(),
            elements,
        })
    }

    fn scalar() -> impl Strategy<Value = GnmiScalar> {
        prop_oneof![
            any::<String>().prop_map(GnmiScalar::Text),
            any::<i64>().prop_map(GnmiScalar::Integer),
            any::<u64>().prop_map(GnmiScalar::UnsignedInteger),
            any::<bool>().prop_map(GnmiScalar::Boolean),
            any::<f32>()
                .prop_filter("fini", |f| f.is_finite())
                .prop_map(|f| GnmiScalar::Floating(f64::from(f))),
            proptest::collection::vec(any::<u8>(), 0..16).prop_map(GnmiScalar::Bytes),
        ]
    }

    fn value() -> impl Strategy<Value = GnmiValue> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(GnmiValue::JsonIetf),
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(GnmiValue::Json),
            scalar().prop_map(GnmiValue::Scalar),
            proptest::collection::vec(scalar(), 0..4).prop_map(GnmiValue::Array),
        ]
    }

    fn updates(o: GnmiOrigin) -> impl Strategy<Value = Vec<GnmiUpdate>> {
        proptest::collection::vec(
            (path(o), value()).prop_map(|(path, value)| GnmiUpdate { path, value }),
            0..3,
        )
    }

    fn plan() -> impl Strategy<Value = PlanSet> {
        (origin(), proptest::option::of("[a-z]{1,6}"))
            .prop_flat_map(|(o, target)| {
                (
                    Just(target),
                    proptest::collection::vec(path(o.clone()), 0..3),
                    updates(o.clone()),
                    updates(o),
                )
            })
            .prop_map(
                |(target, deletions, replacements, updates)| PlanSet {
                    target,
                    deletions,
                    replacements,
                    updates,
                },
            )
    }

    fn notification() -> impl Strategy<Value = NotificationGnmi> {
        (
            origin(),
            any::<bool>(),
            proptest::option::of("[a-z]{1,6}"),
            any::<i64>(),
        )
            .prop_flat_map(|(o, prefixe_porte_origine, target, timestamp_ns)| {
                let (o_prefixe, o_chemins) = if prefixe_porte_origine {
                    (o, GnmiOrigin::Native)
                } else {
                    (GnmiOrigin::Native, o)
                };
                (
                    Just((timestamp_ns, target)),
                    path(o_prefixe),
                    updates(o_chemins.clone()),
                    proptest::collection::vec(path(o_chemins), 0..3),
                )
            })
            .prop_map(
                |((timestamp_ns, target), path, updates, deletions)| NotificationGnmi {
                    timestamp_ns,
                    path_prefix: GnmiPrefix { target, path },
                    updates,
                    deletions,
                },
            )
    }

    fn capabilities() -> impl Strategy<Value = GnmiCapabilities> {
        (
            "[ -~]{0,10}",
            proptest::collection::vec(
                prop_oneof![
                    Just(GnmiEncoding::Json),
                    Just(GnmiEncoding::Bytes),
                    Just(GnmiEncoding::Proto),
                    Just(GnmiEncoding::Ascii),
                    Just(GnmiEncoding::JsonIetf),
                ],
                0..5,
            ),
            proptest::collection::vec(("[ -~]{0,12}", "[ -~]{0,12}", "[ -~]{0,8}"), 0..3),
        )
            .prop_map(|(version_gnmi, encodings, models)| GnmiCapabilities {
                version_gnmi,
                encodings,
                models: models
                    .into_iter()
                    .map(|(name, organization, version)| GnmiModel {
                        name,
                        organization,
                        version,
                    })
                    .collect(),
            })
    }

    const KINDS: [GnmiMessageKind; 5] = [
        GnmiMessageKind::CapacitiesResponse,
        GnmiMessageKind::ReadRequest,
        GnmiMessageKind::ReadResponse,
        GnmiMessageKind::WriteRequest,
        GnmiMessageKind::WriteResponse,
    ];

    proptest! {
        #![proptest_config(config(256))]

        // exigence: BRIEF-TEST-7, gNMI-spec-2.5-MUST-1
        #[test]
        fn z01_propriete_decodeur_proptest(bytes in proptest::collection::vec(any::<u8>(), 0..2048)) {
            for kind in KINDS {
                let r = decoder_message_gnmi(&bytes, kind);
                // Jamais de panique ; seule erreur permise : `InvalidGnmiResponse`.
                assert!(
                    matches!(r, Ok(_) | Err(ConnectionError::InvalidGnmiResponse { .. })),
                    "{kind:?} : {r:?}"
                );
            }
        }

        // exigence: BRIEF-TEST-7, gNMI-spec-2.2.2-MUST-1
        #[test]
        fn z02_analyse_chemin_sans_panique(text in ".{0,6000}") {
            for o in [GnmiOrigin::Native, GnmiOrigin::Openconfig] {
                match GnmiPath::parse(&text, o) {
                    Ok(c) => {
                        // Bornes de `GnmiLimits` respectées par tout chemin accepté.
                        assert!(c.elements.len() <= 64);
                        assert!(c.elements.iter().all(|e| !e.name.is_empty() && e.name.len() <= 256));
                        assert!(c.elements.iter().all(|e| e.keys.values().all(|v| v.len() <= 1024)));
                    }
                    Err(e) => assert!(
                        matches!(e, ConnectionError::InvalidGnmiPath { .. }),
                        "{e:?}"
                    ),
                }
            }
        }

        // exigence: BRIEF-TEST-7, gNMI-spec-2.3.1-MUST-1
        #[test]
        fn z03_decodage_valeur_sans_panique(
            bytes in proptest::collection::vec(any::<u8>(), 0..512),
            v in value(),
        ) {
            let c = ctx();
            for path in [
                "/t-reseau:interfaces/interface[name='a']/mtu",
                "/t-reseau:interfaces/interface[name='a']",
                "/t-reseau:systeme",
                "/t-reseau:systeme/serveurs",
            ] {
                for candidate in [GnmiValue::JsonIetf(bytes.clone()), v.clone()] {
                    let r = decode_gnmi_value(&c, &p(path), &candidate);
                    assert!(
                        matches!(r, Ok(_) | Err(ConnectionError::InvalidGnmiResponse { .. })),
                        "{path} : {r:?}"
                    );
                }
            }
        }
    }

    proptest! {
        #![proptest_config(config(128))]

        // exigence: BRIEF-SIG-1, BRIEF-TEST-7, gNMI-spec-3.4-MUST-1
        #[test]
        fn z04_aller_retour_protobuf_du_plan(plan in plan()) {
            let message = MessageGnmi::WriteRequest(plan.clone());
            let bytes = encoder_message_gnmi(&message).expect("plan représentable");
            let decode = decoder_message_gnmi(&bytes, GnmiMessageKind::WriteRequest)
                .expect("décodage de ce qui vient d'être encodé");
            assert_eq!(decode, message);
            // Encodage déterministe.
            assert_eq!(encoder_message_gnmi(&message).expect("encodage"), bytes);
            // Le texte affiché d'un chemin s'analyse en le même chemin.
            for c in plan.deletions.iter().chain(plan.updates.iter().map(|m| &m.path)) {
                let reread = GnmiPath::parse(&c.to_string(), c.origin.clone());
                assert_eq!(reread.as_ref().ok(), Some(c), "{c}");
            }
        }

        // exigence: BRIEF-TEST-7, gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.3.2-MUST-1
        #[test]
        fn z05_aller_retour_protobuf_lecture_et_capacites(
            notifications in proptest::collection::vec(notification(), 0..3),
            c in capabilities(),
        ) {
            let message = MessageGnmi::ReadResponse(notifications);
            let bytes = encoder_message_gnmi(&message).expect("encodage");
            assert_eq!(
                decoder_message_gnmi(&bytes, GnmiMessageKind::ReadResponse).expect("décodage"),
                message
            );
            let message = MessageGnmi::CapacitiesResponse(c);
            let bytes = encoder_message_gnmi(&message).expect("encodage");
            assert_eq!(
                decoder_message_gnmi(&bytes, GnmiMessageKind::CapacitiesResponse).expect("décodage"),
                message
            );
        }

        // exigence: BRIEF-SIG-1, gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1
        #[test]
        fn z06_projection_ordre_et_identite(
            order in Just((0..6usize).collect::<Vec<_>>()).prop_shuffle(),
            masked in proptest::collection::vec(any::<bool>(), 6),
        ) {
            let chosen_items: Vec<usize> = order.into_iter().filter(|i| masked[*i]).collect();
            let mut e = Edition::new_value(ctx());
            let chain = |s: &str| Some(DataValue::Chain(s.to_owned()));
            for i in &chosen_items {
                match i {
                    0 => e.add(&p("/t-reseau:vlan[nom='v20']"), Some(OperationKind::Erasure), None, None),
                    1 => e.add(&p("/t-reseau:vlan[nom='v21']"), Some(OperationKind::Removal), None, None),
                    2 => {
                        e.add(&p("/t-reseau:systeme"), Some(OperationKind::Replacement), None, None)
                            .expect("racine du remplacement");
                        e.add(&p("/t-reseau:systeme/nom-hote"), None, chain("pe"), None)
                    }
                    3 => e.add(&p("/t-reseau:vlan[nom='v30']/description"), None, chain("d"), None),
                    4 => e.add(&p("/t-reseau:interfaces/interface[name='eth0']/mtu"), None, Some(DataValue::Uint16(1400)), None),
                    _ => {
                        e.add(&p("/t-reseau:vlan[nom='v31']"), Some(OperationKind::Creation), None, None)
                            .expect("racine de la création");
                        e.add(&p("/t-reseau:vlan[nom='v31']/description"), None, chain("c"), None)
                    }
                }
                .expect("édition de test");
            }
            let options = OptionsProjection::new_items(GnmiOrigin::Openconfig);
            let plan = PlanSet::from_edition(&e, &options).expect("projection");
            assert_eq!(plan, PlanSet::from_edition(&e, &options).expect("projection"));
            let oc = |elements: Vec<GnmiPathItem>| GnmiPath { origin: GnmiOrigin::Openconfig, elements };
            let vlan = |n: &str| GnmiPathItem::new("vlan").with_key("nom", n);
            let attendu_suppr: Vec<GnmiPath> = chosen_items.iter().filter_map(|i| match i {
                0 => Some(oc(vec![vlan("v20")])),
                1 => Some(oc(vec![vlan("v21")])),
                _ => None,
            }).collect();
            let attendu_maj: Vec<GnmiPath> = chosen_items.iter().filter_map(|i| match i {
                3 => Some(oc(vec![vlan("v30"), GnmiPathItem::new("description")])),
                4 => Some(oc(vec![
                    GnmiPathItem::new("interfaces"),
                    GnmiPathItem::new("interface").with_key("name", "eth0"),
                    GnmiPathItem::new("mtu"),
                ])),
                5 => Some(oc(vec![vlan("v31")])),
                _ => None,
            }).collect();
            // Suppressions et mises à jour : dans l'ordre de l'édition ; un seul remplacement au plus.
            assert_eq!(plan.deletions, attendu_suppr);
            let chemins_maj: Vec<GnmiPath> = plan.updates.iter().map(|m| m.path.clone()).collect();
            assert_eq!(chemins_maj, attendu_maj);
            assert_eq!(plan.replacements.len(), usize::from(chosen_items.contains(&2)));
            assert_eq!(plan.operation_count(), chosen_items.len());
            assert_eq!(plan.is_empty(), chosen_items.is_empty());
            // Ce qui est encodé redonne le plan (le plan affiché est ce qui part).
            let message = MessageGnmi::WriteRequest(plan);
            let bytes = encoder_message_gnmi(&message).expect("encodage");
            assert_eq!(
                decoder_message_gnmi(&bytes, GnmiMessageKind::WriteRequest).expect("décodage"),
                message
            );
        }
    }
}
