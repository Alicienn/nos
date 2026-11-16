//! Propriétés (`proptest`) de la couche OpenConfig (WP514T, contrat WP501 section 2.3).
//!
//! Les schémas YANG sont inventés et minimaux (même texte que `tests/openconfig.rs`) : aucun modèle
//! OpenConfig n'est copié. Aucun fichier `proptest-regressions/` : un cas de régression trouvé
//! devient un test ordinaire.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use nos_connect::errors::ConnectionError;
use nos_connect::openconfig::{
    Ipv4Address, CurrentFunction, Intention, IntentionBgp, IntentionInterface,
    StaticRoutingIntent, IntentionVlan, SubInterface, BgpNeighbor, apply_deviations,
    build_fragment, invert_deviations,
};
use nos_connect::profile::{
    ActionDeviation, DeviationOpenconfig, OpenconfigParameters, DeviceProfile,
};
use nos_data::validation::{OptionsValidation, validate};
use nos_yang::context::{ContextBuilder, YangContext, FormatSource};
use proptest::prelude::*;

const OC_INTERFACES: &str = r#"
module openconfig-interfaces {
  yang-version 1.1;
  namespace "urn:nos:test:oc:interfaces";
  prefix oc-if;
  container interfaces {
list interface {
  key "name";
  leaf name { type string; }
  container config {
    leaf name { type string; }
    leaf type { type string; }
    leaf mtu { type uint16 { range "68..65535"; } }
    leaf description { type string; }
    leaf enabled { type boolean; }
  }
  container hardware-port {
    container config {
      leaf mtu { type uint16 { range "68..65535"; } }
    }
  }
  container subinterfaces {
    list subinterface {
      key "index";
      leaf index { type uint32; }
      container config {
        leaf index { type uint32; }
        leaf description { type string; }
        leaf enabled { type boolean; }
      }
    }
  }
}
  }
}
"#;

const OC_IF_IP: &str = r#"
module openconfig-if-ip {
  yang-version 1.1;
  namespace "urn:nos:test:oc:if-ip";
  prefix oc-ip;
  import openconfig-interfaces { prefix oc-if; }
  augment "/oc-if:interfaces/oc-if:interface/oc-if:subinterfaces/oc-if:subinterface" {
container ipv4 {
  container addresses {
    list address {
      key "ip";
      leaf ip { type string; }
      container config {
        leaf ip { type string; }
        leaf prefix-length { type uint8 { range "1..32"; } }
      }
    }
  }
}
  }
}
"#;

const OC_IF_ETHERNET: &str = r#"
module openconfig-if-ethernet {
  yang-version 1.1;
  namespace "urn:nos:test:oc:if-ethernet";
  prefix oc-eth;
  import openconfig-interfaces { prefix oc-if; }
  augment "/oc-if:interfaces/oc-if:interface" {
container ethernet {
  container config {
    leaf port-speed { type string; }
  }
}
  }
}
"#;

const OC_VLAN: &str = r#"
module openconfig-vlan {
  yang-version 1.1;
  namespace "urn:nos:test:oc:vlan";
  prefix oc-vlan;
  import openconfig-interfaces { prefix oc-if; }
  import openconfig-if-ethernet { prefix oc-eth; }
  grouping switched-vlan-top {
container switched-vlan {
  container config {
    leaf interface-mode { type string; }
    leaf access-vlan { type uint16 { range "1..4094"; } }
    leaf native-vlan { type uint16 { range "1..4094"; } }
  }
}
  }
  augment "/oc-if:interfaces/oc-if:interface/oc-eth:ethernet" {
uses switched-vlan-top;
  }
  augment "/oc-if:interfaces/oc-if:interface" {
uses switched-vlan-top;
  }
  container vlans {
list vlan {
  key "vlan-id";
  leaf vlan-id { type uint16 { range "1..4094"; } }
  container config {
    leaf vlan-id { type uint16 { range "1..4094"; } }
    leaf name { type string; }
    leaf status { type string; }
  }
}
  }
}
"#;

const OC_NETWORK_INSTANCE: &str = r#"
module openconfig-network-instance {
  yang-version 1.1;
  namespace "urn:nos:test:oc:network-instance";
  prefix oc-ni;
  container network-instances {
list network-instance {
  key "name";
  leaf name { type string; }
  container config {
    leaf name { type string; }
    leaf type { type string; }
    leaf description { type string; }
    leaf enabled { type boolean; }
  }
  container vlans {
    list vlan {
      key "vlan-id";
      leaf vlan-id { type uint16 { range "1..4094"; } }
      container config {
        leaf vlan-id { type uint16 { range "1..4094"; } }
        leaf name { type string; }
        leaf status { type string; }
      }
    }
  }
  container protocols {
    list protocol {
      key "identifier name";
      leaf identifier { type string; }
      leaf name { type string; }
      container config {
        leaf identifier { type string; }
        leaf name { type string; }
        leaf enabled { type boolean; }
      }
      container bgp {
        container global {
          container config {
            leaf as { type uint32 { range "1..4294967295"; } }
            leaf router-id { type string; }
          }
        }
        container neighbors {
          list neighbor {
            key "neighbor-address";
            leaf neighbor-address { type string; }
            container config {
              leaf neighbor-address { type string; }
              leaf peer-as { type uint32 { range "1..4294967295"; } }
              leaf description { type string; }
              leaf enabled { type boolean; }
            }
            container afi-safis {
              list afi-safi {
                key "afi-safi-name";
                leaf afi-safi-name { type string; }
                container config {
                  leaf afi-safi-name { type string; }
                  leaf enabled { type boolean; }
                }
              }
            }
          }
        }
      }
      container static-routes {
        list static {
          key "prefix";
          leaf prefix { type string; }
          container config {
            leaf prefix { type string; }
          }
          container next-hops {
            list next-hop {
              key "index";
              leaf index { type string; }
              container config {
                leaf index { type string; }
                leaf next-hop { type string; }
              }
            }
          }
        }
      }
    }
  }
}
  }
}
"#;

const PROFILE_J1: &str = "\
name: exemple-oc
brand: exemple
model: boite-oc
family: boite
support_level: simulateur
recognition:
  - \"urn:example:oc*\"
modules:
  departure: [\"oc-conf\"]
target_datastore: running
read_filters:
  - '<oc xmlns=\"urn:example:oc\"/>'
";

const ALL_MODULES: [&str; 3] = [
    "openconfig-interfaces",
    "openconfig-vlan",
    "openconfig-network-instance",
];

fn context() -> Arc<YangContext> {
    static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
    CTX.get_or_init(|| {
        let mut c = ContextBuilder::new();
        for text in [
            OC_INTERFACES,
            OC_IF_IP,
            OC_IF_ETHERNET,
            OC_VLAN,
            OC_NETWORK_INSTANCE,
        ] {
            c = match c.add_module_text(text, FormatSource::Yang) {
                Ok(c) => c,
                Err(e) => panic!("module de test : {e}"),
            };
        }
        match c.compile() {
            Ok(ctx) => Arc::new(ctx),
            Err(e) => panic!("schéma de test : {e}"),
        }
    })
    .clone()
}

fn profile(modules: &[&str], deviations: Vec<DeviationOpenconfig>) -> DeviceProfile {
    let mut p = match DeviceProfile::from_yaml(PROFILE_J1) {
        Ok(p) => p,
        Err(e) => panic!("profil de test : {e}"),
    };
    p.extensions.openconfig = Some(OpenconfigParameters {
        modules: modules.iter().map(|m| (*m).to_owned()).collect(),
        deviations,
    });
    p
}

fn profile_complete() -> DeviceProfile {
    profile(&ALL_MODULES, Vec::new())
}

fn profile_native() -> DeviceProfile {
    match DeviceProfile::from_yaml(PROFILE_J1) {
        Ok(p) => p,
        Err(e) => panic!("profil de test : {e}"),
    }
}

// ------------------------------------------------------------------ stratégies

fn port_name() -> impl Strategy<Value = String> {
    "[A-Za-z][A-Za-z0-9/.-]{0,30}".prop_map(|s| s)
}

fn free_text() -> impl Strategy<Value = Option<String>> {
    prop::option::of("[A-Za-z0-9 ._-]{0,40}")
}

fn ipv4() -> impl Strategy<Value = Ipv4Addr> {
    any::<u32>().prop_map(Ipv4Addr::from)
}

fn ipv6() -> impl Strategy<Value = Ipv6Addr> {
    any::<u128>().prop_map(Ipv6Addr::from)
}

fn sub_interfaces() -> impl Strategy<Value = Vec<SubInterface>> {
    prop::collection::btree_map(
        0u32..1000,
        prop::option::of(
            (ipv4(), 1u8..=32).prop_map(|(address, length)| Ipv4Address { address, length }),
        ),
        0..4,
    )
    .prop_map(|m| {
        m.into_iter()
            .map(|(index_value, ipv4_address)| SubInterface {
                index_value,
                ipv4_address,
            })
            .collect()
    })
}

fn interface_valid() -> impl Strategy<Value = IntentionInterface> {
    (
        port_name(),
        free_text(),
        any::<bool>(),
        prop::option::of(68u32..=65_535),
        sub_interfaces(),
    )
        .prop_map(
            |(name, description, active, mtu, sub_interfaces)| IntentionInterface {
                name,
                description,
                active,
                mtu,
                sub_interfaces,
            },
        )
}

fn vlan_valid() -> impl Strategy<Value = IntentionVlan> {
    (
        1u16..=4094,
        prop::option::of("[A-Za-z0-9_-]{1,40}"),
        prop::collection::btree_set(port_name(), 1..4),
    )
        .prop_map(|(id, name, ports)| IntentionVlan {
            id,
            name,
            access_ports: ports.into_iter().collect(),
        })
}

fn bgp_valid() -> impl Strategy<Value = IntentionBgp> {
    (
        1u32..=u32::MAX,
        ipv4(),
        prop::collection::btree_map(
            prop_oneof![ipv4().prop_map(IpAddr::V4), ipv6().prop_map(IpAddr::V6)],
            (1u32..=u32::MAX, free_text()),
            0..4,
        ),
    )
        .prop_map(|(as_local, id_router, neighbors)| IntentionBgp {
            as_local,
            id_router,
            neighbors: neighbors
                .into_iter()
                .map(|(address, (as_remote, description))| BgpNeighbor {
                    address,
                    as_remote,
                    description,
                })
                .collect(),
        })
}

fn route_valid() -> impl Strategy<Value = StaticRoutingIntent> {
    prop_oneof![
        (ipv4(), 0u8..=32, ipv4()).prop_map(|(p, length, hop)| StaticRoutingIntent {
            path_prefix: IpAddr::V4(p),
            length,
            next_hop: IpAddr::V4(hop),
        }),
        (ipv6(), 0u8..=128, ipv6()).prop_map(|(p, length, hop)| StaticRoutingIntent {
            path_prefix: IpAddr::V6(p),
            length,
            next_hop: IpAddr::V6(hop),
        }),
    ]
}

fn intent_valid() -> impl Strategy<Value = Intention> {
    prop_oneof![
        interface_valid().prop_map(Intention::Interface),
        vlan_valid().prop_map(Intention::Vlan),
        bgp_valid().prop_map(Intention::Bgp),
        route_valid().prop_map(Intention::StaticRoute),
    ]
}

fn mtu_invalid() -> impl Strategy<Value = u32> {
    prop_oneof![0u32..68, 65_536u32..=u32::MAX]
}

fn intent_invalid() -> impl Strategy<Value = Intention> {
    prop_oneof![
        (interface_valid(), mtu_invalid()).prop_map(|(mut i, m)| {
            i.mtu = Some(m);
            Intention::Interface(i)
        }),
        (interface_valid()).prop_map(|mut i| {
            i.name = String::new();
            Intention::Interface(i)
        }),
        (vlan_valid(), prop_oneof![Just(0u16), 4095u16..=u16::MAX]).prop_map(|(mut v, id)| {
            v.id = id;
            Intention::Vlan(v)
        }),
        (bgp_valid()).prop_map(|mut b| {
            b.as_local = 0;
            Intention::Bgp(b)
        }),
        (ipv4(), 33u8..=255, ipv4()).prop_map(|(p, length, hop)| {
            Intention::StaticRoute(StaticRoutingIntent {
                path_prefix: IpAddr::V4(p),
                length,
                next_hop: IpAddr::V4(hop),
            })
        }),
        (ipv6(), 129u8..=255, ipv6()).prop_map(|(p, length, hop)| {
            Intention::StaticRoute(StaticRoutingIntent {
                path_prefix: IpAddr::V6(p),
                length,
                next_hop: IpAddr::V6(hop),
            })
        }),
        (ipv4(), 0u8..=32, ipv6()).prop_map(|(p, length, hop)| {
            Intention::StaticRoute(StaticRoutingIntent {
                path_prefix: IpAddr::V4(p),
                length,
                next_hop: IpAddr::V6(hop),
            })
        }),
    ]
}

/// Intention valide ou non, avec les valeurs limites.
fn intent_arbitrary() -> impl Strategy<Value = Intention> {
    prop_oneof![intent_valid(), intent_invalid()]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-PROD-5
    #[test]
    fn p01_propriete_intentions_valides(intention in intent_valid()) {
        let ctx = context();
        let p = profile_complete();
        prop_assert!(intention.validate().is_ok());
        let fragment = build_fragment(&ctx, &p, &intention);
        prop_assert!(fragment.is_ok(), "{:?}", fragment);
        if let Ok(tree) = fragment {
            prop_assert!(tree.size() > 0);
            prop_assert!(validate(&tree, &OptionsValidation::default()).is_ok());
            // Pure et déterministe.
            let still = build_fragment(&ctx, &p, &intention);
            prop_assert_eq!(still, Ok(tree));
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn p02_propriete_intentions_invalides(intention in intent_invalid(), native in any::<bool>()) {
        let ctx = context();
        let p = if native { profile_native() } else { profile_complete() };
        let function = intention.function().name().to_owned();
        // Jamais de panique ; une erreur typée qui nomme la fonction, avant même la prise en charge.
        let outcome = build_fragment(&ctx, &p, &intention);
        match outcome {
            Err(ConnectionError::IntentInvalid { function: f, field, reason }) => {
                prop_assert_eq!(f, function);
                prop_assert!(!field.is_empty());
                prop_assert!(!reason.is_empty());
            }
            other => prop_assert!(false, "attendu IntentionInvalide : {:?}", other),
        }
        let invalid = matches!(intention.validate(), Err(ConnectionError::IntentInvalid { .. }));
        prop_assert!(invalid);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn p03_construire_est_coherent_avec_valider(intention in intent_arbitrary()) {
        let outcome = build_fragment(&context(), &profile_complete(), &intention);
        prop_assert_eq!(outcome.is_ok(), intention.validate().is_ok());
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn p04_profil_natif_refuse_toute_intention_valide(intention in intent_valid()) {
        let outcome = build_fragment(&context(), &profile_native(), &intention);
        match outcome {
            Err(ConnectionError::UnsupportedFunction { profile, function }) => {
                prop_assert_eq!(profile, "exemple-oc".to_owned());
                prop_assert_eq!(function, intention.function().name().to_owned());
            }
            other => prop_assert!(false, "attendu FonctionNonSupportee : {:?}", other),
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn p05_deplacer_puis_inverser_redonne_le_fragment(
        mut i in interface_valid(),
        mtu in 68u32..=65_535,
    ) {
        i.mtu = Some(mtu);
        let intention = Intention::Interface(i);
        let ctx = context();
        let deviations = vec![DeviationOpenconfig {
            function: CurrentFunction::Interfaces,
            path: "/interfaces/interface/config/mtu".to_owned(),
            action: ActionDeviation::Relocate {
                to: "/interfaces/interface/hardware-port/config/mtu".to_owned(),
            },
            explanation: "écart inventé pour le test".to_owned(),
        }];
        let p = profile(&ALL_MODULES, deviations);
        let standard = build_fragment(&ctx, &profile_complete(), &intention);
        prop_assert!(standard.is_ok());
        if let Ok(standard) = standard {
            let moved = apply_deviations(&p, CurrentFunction::Interfaces, standard.clone());
            prop_assert!(moved.is_ok());
            if let Ok(moved) = moved {
                prop_assert!(moved != standard);
                let inverse = invert_deviations(&p, CurrentFunction::Interfaces, moved);
                prop_assert_eq!(inverse, Ok(standard));
            }
        }
    }
}
