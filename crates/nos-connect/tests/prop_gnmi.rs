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

    use nos_connect::erreurs::ErreurConnexion;
    use nos_connect::gnmi::{
        CapacitesGnmi, CheminGnmi, ElementCheminGnmi, EncodageGnmi, GenreMessageGnmi, MessageGnmi,
        MiseAJourGnmi, ModeleGnmi, NotificationGnmi, OptionsProjection, OrigineGnmi, PlanSet,
        PrefixeGnmi, ScalaireGnmi, ValeurGnmi, decoder_message_gnmi, decoder_valeur_gnmi,
        encoder_message_gnmi,
    };
    use nos_data::chemin::CheminDonnees;
    use nos_data::fusion::{Edition, GenreOperation};
    use nos_data::valeur::Valeur;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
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

    fn ctx() -> Arc<ContexteYang> {
        static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        CTX.get_or_init(|| {
            let c = ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG, FormatSource::Yang)
                .expect("module de test")
                .compiler()
                .expect("compilation");
            Arc::new(c)
        })
        .clone()
    }

    fn p(texte: &str) -> CheminDonnees {
        CheminDonnees::analyser(texte).expect("chemin de test")
    }

    fn config(cas: u32) -> ProptestConfig {
        ProptestConfig {
            cases: cas,
            failure_persistence: None,
            ..ProptestConfig::default()
        }
    }

    // ------------------------------------------------------------------ stratégies

    fn origine() -> impl Strategy<Value = OrigineGnmi> {
        prop_oneof![
            Just(OrigineGnmi::Native),
            Just(OrigineGnmi::Openconfig),
            Just(OrigineGnmi::Rfc7951),
            Just(OrigineGnmi::Autre("eos_native".to_owned())),
        ]
    }

    fn element() -> impl Strategy<Value = ElementCheminGnmi> {
        (
            "[a-z][a-z0-9-]{0,8}",
            proptest::collection::btree_map("[a-z]{1,4}", r"[a-zA-Z0-9_./:\\\]-]{1,12}", 0..3),
        )
            .prop_map(|(nom, cles): (String, BTreeMap<String, String>)| {
                ElementCheminGnmi { nom, cles }
            })
    }

    fn chemin(o: OrigineGnmi) -> impl Strategy<Value = CheminGnmi> {
        proptest::collection::vec(element(), 0..5).prop_map(move |elements| CheminGnmi {
            origine: o.clone(),
            elements,
        })
    }

    fn scalaire() -> impl Strategy<Value = ScalaireGnmi> {
        prop_oneof![
            any::<String>().prop_map(ScalaireGnmi::Texte),
            any::<i64>().prop_map(ScalaireGnmi::Entier),
            any::<u64>().prop_map(ScalaireGnmi::EntierNonSigne),
            any::<bool>().prop_map(ScalaireGnmi::Booleen),
            any::<f32>()
                .prop_filter("fini", |f| f.is_finite())
                .prop_map(|f| ScalaireGnmi::Flottant(f64::from(f))),
            proptest::collection::vec(any::<u8>(), 0..16).prop_map(ScalaireGnmi::Octets),
        ]
    }

    fn valeur() -> impl Strategy<Value = ValeurGnmi> {
        prop_oneof![
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(ValeurGnmi::JsonIetf),
            proptest::collection::vec(any::<u8>(), 0..40).prop_map(ValeurGnmi::Json),
            scalaire().prop_map(ValeurGnmi::Scalaire),
            proptest::collection::vec(scalaire(), 0..4).prop_map(ValeurGnmi::Tableau),
        ]
    }

    fn mises_a_jour(o: OrigineGnmi) -> impl Strategy<Value = Vec<MiseAJourGnmi>> {
        proptest::collection::vec(
            (chemin(o), valeur()).prop_map(|(chemin, valeur)| MiseAJourGnmi { chemin, valeur }),
            0..3,
        )
    }

    fn plan() -> impl Strategy<Value = PlanSet> {
        (origine(), proptest::option::of("[a-z]{1,6}"))
            .prop_flat_map(|(o, cible)| {
                (
                    Just(cible),
                    proptest::collection::vec(chemin(o.clone()), 0..3),
                    mises_a_jour(o.clone()),
                    mises_a_jour(o),
                )
            })
            .prop_map(
                |(cible, suppressions, remplacements, mises_a_jour)| PlanSet {
                    cible,
                    suppressions,
                    remplacements,
                    mises_a_jour,
                },
            )
    }

    fn notification() -> impl Strategy<Value = NotificationGnmi> {
        (
            origine(),
            any::<bool>(),
            proptest::option::of("[a-z]{1,6}"),
            any::<i64>(),
        )
            .prop_flat_map(|(o, prefixe_porte_origine, cible, horodatage_ns)| {
                let (o_prefixe, o_chemins) = if prefixe_porte_origine {
                    (o, OrigineGnmi::Native)
                } else {
                    (OrigineGnmi::Native, o)
                };
                (
                    Just((horodatage_ns, cible)),
                    chemin(o_prefixe),
                    mises_a_jour(o_chemins.clone()),
                    proptest::collection::vec(chemin(o_chemins), 0..3),
                )
            })
            .prop_map(
                |((horodatage_ns, cible), chemin, mises_a_jour, suppressions)| NotificationGnmi {
                    horodatage_ns,
                    prefixe: PrefixeGnmi { cible, chemin },
                    mises_a_jour,
                    suppressions,
                },
            )
    }

    fn capacites() -> impl Strategy<Value = CapacitesGnmi> {
        (
            "[ -~]{0,10}",
            proptest::collection::vec(
                prop_oneof![
                    Just(EncodageGnmi::Json),
                    Just(EncodageGnmi::Octets),
                    Just(EncodageGnmi::Proto),
                    Just(EncodageGnmi::Ascii),
                    Just(EncodageGnmi::JsonIetf),
                ],
                0..5,
            ),
            proptest::collection::vec(("[ -~]{0,12}", "[ -~]{0,12}", "[ -~]{0,8}"), 0..3),
        )
            .prop_map(|(version_gnmi, encodages, modeles)| CapacitesGnmi {
                version_gnmi,
                encodages,
                modeles: modeles
                    .into_iter()
                    .map(|(nom, organisation, version)| ModeleGnmi {
                        nom,
                        organisation,
                        version,
                    })
                    .collect(),
            })
    }

    const GENRES: [GenreMessageGnmi; 5] = [
        GenreMessageGnmi::ReponseCapacites,
        GenreMessageGnmi::RequeteLecture,
        GenreMessageGnmi::ReponseLecture,
        GenreMessageGnmi::RequeteEcriture,
        GenreMessageGnmi::ReponseEcriture,
    ];

    proptest! {
        #![proptest_config(config(256))]

        // exigence: BRIEF-TEST-7, gNMI-spec-2.5-MUST-1
        #[test]
        fn z01_propriete_decodeur_proptest(octets in proptest::collection::vec(any::<u8>(), 0..2048)) {
            for genre in GENRES {
                let r = decoder_message_gnmi(&octets, genre);
                // Jamais de panique ; seule erreur permise : `ReponseGnmiInvalide`.
                assert!(
                    matches!(r, Ok(_) | Err(ErreurConnexion::ReponseGnmiInvalide { .. })),
                    "{genre:?} : {r:?}"
                );
            }
        }

        // exigence: BRIEF-TEST-7, gNMI-spec-2.2.2-MUST-1
        #[test]
        fn z02_analyse_chemin_sans_panique(texte in ".{0,6000}") {
            for o in [OrigineGnmi::Native, OrigineGnmi::Openconfig] {
                match CheminGnmi::analyser(&texte, o) {
                    Ok(c) => {
                        // Bornes de `LimitesGnmi` respectées par tout chemin accepté.
                        assert!(c.elements.len() <= 64);
                        assert!(c.elements.iter().all(|e| !e.nom.is_empty() && e.nom.len() <= 256));
                        assert!(c.elements.iter().all(|e| e.cles.values().all(|v| v.len() <= 1024)));
                    }
                    Err(e) => assert!(
                        matches!(e, ErreurConnexion::CheminGnmiInvalide { .. }),
                        "{e:?}"
                    ),
                }
            }
        }

        // exigence: BRIEF-TEST-7, gNMI-spec-2.3.1-MUST-1
        #[test]
        fn z03_decodage_valeur_sans_panique(
            octets in proptest::collection::vec(any::<u8>(), 0..512),
            v in valeur(),
        ) {
            let c = ctx();
            for chemin in [
                "/t-reseau:interfaces/interface[name='a']/mtu",
                "/t-reseau:interfaces/interface[name='a']",
                "/t-reseau:systeme",
                "/t-reseau:systeme/serveurs",
            ] {
                for candidat in [ValeurGnmi::JsonIetf(octets.clone()), v.clone()] {
                    let r = decoder_valeur_gnmi(&c, &p(chemin), &candidat);
                    assert!(
                        matches!(r, Ok(_) | Err(ErreurConnexion::ReponseGnmiInvalide { .. })),
                        "{chemin} : {r:?}"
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
            let message = MessageGnmi::RequeteEcriture(plan.clone());
            let octets = encoder_message_gnmi(&message).expect("plan représentable");
            let decode = decoder_message_gnmi(&octets, GenreMessageGnmi::RequeteEcriture)
                .expect("décodage de ce qui vient d'être encodé");
            assert_eq!(decode, message);
            // Encodage déterministe.
            assert_eq!(encoder_message_gnmi(&message).expect("encodage"), octets);
            // Le texte affiché d'un chemin s'analyse en le même chemin.
            for c in plan.suppressions.iter().chain(plan.mises_a_jour.iter().map(|m| &m.chemin)) {
                let relu = CheminGnmi::analyser(&c.to_string(), c.origine.clone());
                assert_eq!(relu.as_ref().ok(), Some(c), "{c}");
            }
        }

        // exigence: BRIEF-TEST-7, gNMI-spec-2.4.1-MUST-1, gNMI-spec-3.3.2-MUST-1
        #[test]
        fn z05_aller_retour_protobuf_lecture_et_capacites(
            notifications in proptest::collection::vec(notification(), 0..3),
            c in capacites(),
        ) {
            let message = MessageGnmi::ReponseLecture(notifications);
            let octets = encoder_message_gnmi(&message).expect("encodage");
            assert_eq!(
                decoder_message_gnmi(&octets, GenreMessageGnmi::ReponseLecture).expect("décodage"),
                message
            );
            let message = MessageGnmi::ReponseCapacites(c);
            let octets = encoder_message_gnmi(&message).expect("encodage");
            assert_eq!(
                decoder_message_gnmi(&octets, GenreMessageGnmi::ReponseCapacites).expect("décodage"),
                message
            );
        }

        // exigence: BRIEF-SIG-1, gNMI-spec-3.4-MUST-1, gNMI-spec-3.4.3-MUST-1
        #[test]
        fn z06_projection_ordre_et_identite(
            ordre in Just((0..6usize).collect::<Vec<_>>()).prop_shuffle(),
            masque in proptest::collection::vec(any::<bool>(), 6),
        ) {
            let choisis: Vec<usize> = ordre.into_iter().filter(|i| masque[*i]).collect();
            let mut e = Edition::nouvelle(ctx());
            let chaine = |s: &str| Some(Valeur::Chaine(s.to_owned()));
            for i in &choisis {
                match i {
                    0 => e.ajouter(&p("/t-reseau:vlan[nom='v20']"), Some(GenreOperation::Effacement), None, None),
                    1 => e.ajouter(&p("/t-reseau:vlan[nom='v21']"), Some(GenreOperation::Retrait), None, None),
                    2 => {
                        e.ajouter(&p("/t-reseau:systeme"), Some(GenreOperation::Remplacement), None, None)
                            .expect("racine du remplacement");
                        e.ajouter(&p("/t-reseau:systeme/nom-hote"), None, chaine("pe"), None)
                    }
                    3 => e.ajouter(&p("/t-reseau:vlan[nom='v30']/description"), None, chaine("d"), None),
                    4 => e.ajouter(&p("/t-reseau:interfaces/interface[name='eth0']/mtu"), None, Some(Valeur::Uint16(1400)), None),
                    _ => {
                        e.ajouter(&p("/t-reseau:vlan[nom='v31']"), Some(GenreOperation::Creation), None, None)
                            .expect("racine de la création");
                        e.ajouter(&p("/t-reseau:vlan[nom='v31']/description"), None, chaine("c"), None)
                    }
                }
                .expect("édition de test");
            }
            let options = OptionsProjection::nouvelles(OrigineGnmi::Openconfig);
            let plan = PlanSet::depuis_edition(&e, &options).expect("projection");
            assert_eq!(plan, PlanSet::depuis_edition(&e, &options).expect("projection"));
            let oc = |elements: Vec<ElementCheminGnmi>| CheminGnmi { origine: OrigineGnmi::Openconfig, elements };
            let vlan = |n: &str| ElementCheminGnmi::nouveau("vlan").avec_cle("nom", n);
            let attendu_suppr: Vec<CheminGnmi> = choisis.iter().filter_map(|i| match i {
                0 => Some(oc(vec![vlan("v20")])),
                1 => Some(oc(vec![vlan("v21")])),
                _ => None,
            }).collect();
            let attendu_maj: Vec<CheminGnmi> = choisis.iter().filter_map(|i| match i {
                3 => Some(oc(vec![vlan("v30"), ElementCheminGnmi::nouveau("description")])),
                4 => Some(oc(vec![
                    ElementCheminGnmi::nouveau("interfaces"),
                    ElementCheminGnmi::nouveau("interface").avec_cle("name", "eth0"),
                    ElementCheminGnmi::nouveau("mtu"),
                ])),
                5 => Some(oc(vec![vlan("v31")])),
                _ => None,
            }).collect();
            // Suppressions et mises à jour : dans l'ordre de l'édition ; un seul remplacement au plus.
            assert_eq!(plan.suppressions, attendu_suppr);
            let chemins_maj: Vec<CheminGnmi> = plan.mises_a_jour.iter().map(|m| m.chemin.clone()).collect();
            assert_eq!(chemins_maj, attendu_maj);
            assert_eq!(plan.remplacements.len(), usize::from(choisis.contains(&2)));
            assert_eq!(plan.nombre_operations(), choisis.len());
            assert_eq!(plan.est_vide(), choisis.is_empty());
            // Ce qui est encodé redonne le plan (le plan affiché est ce qui part).
            let message = MessageGnmi::RequeteEcriture(plan);
            let octets = encoder_message_gnmi(&message).expect("encodage");
            assert_eq!(
                decoder_message_gnmi(&octets, GenreMessageGnmi::RequeteEcriture).expect("décodage"),
                message
            );
        }
    }
}
