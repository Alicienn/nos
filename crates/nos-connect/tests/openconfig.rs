//! Locked acceptance tests (WP514T): OpenConfig layer of `nos-connect` (interfaces, VLAN,
//! BGP, static routing), WP501 contract section 2.3 and documentation of module `openconfig`.
//!
//! No network. The OpenConfig YANG models are not loaded from their
//! repository (WP501 contract, section 8): the schemas below are
//! **invented and minimal**. They only reuse the shape of the public
//! OpenConfig paths (`/interfaces/interface/config/mtu`, `/vlans/vlan`, `/network-instances/network-instance/protocols/protocol/bgp`...), without copying any model.
//! The profiles are invented (fictitious brand `exemple`).
//!
//! Reading choices (the contracts are sometimes ambiguous):
//! - The root modules of the catalog are those of the **code** of the contract (`OpenConfigCatalog::standard`):
//!   static routing has `openconfig-network-instance` alone (the package spec also cites
//!   `openconfig-local-routing`; the contract's code prevails).
//! - Static routes follow the public OpenConfig name: list `static` under `static-routes`
//!   (the module's prose says "static-route").
//! - VLAN: standard location `/vlans/vlan[vlan-id]` (root module `openconfig-vlan`). The test schema
//!   also allows `network-instance/vlans`, and `switched-vlan` under the interface as well as under
//!   `ethernet`: the VLAN tests look up by sequence of names, not by full path.
//! - Deviation paths are schema paths without keys; a test `Relocate` keeps a
//!   common list ancestor with its target (the keys carry over): the `hardware-port/config/mtu` node
//!   of the test schema exists for this.
//! - An out-of-range `Restrict` deviation is a refusal (never a value silently trimmed); the
//!   contract does not name the error variant, the tests only require `Err`.
//! - The `a01` to `a03` tests go through the M4 editing (`Edition`), `PlanSet`, the XML codec and the
//!   gNMI codec, without a simulator: the gNMI simulator (WP511) and the EOS/Junos bank (WP519T) are
//!   not dependencies of this package.

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::{Arc, OnceLock};

    use nos_connect::errors::ConnectionError;
    use nos_connect::gnmi::{
        GnmiMessageKind, MaskedValues, MessageGnmi, OptionsProjection, GnmiOrigin, PlanSet,
        decoder_message_gnmi, encoder_message_gnmi,
    };
    use nos_connect::openconfig::{
        Ipv4Address, OpenConfigCatalog, CurrentFunction, Intention, IntentionBgp,
        IntentionInterface, StaticRoutingIntent, IntentionVlan, ProfileSupport,
        SubInterface, BgpNeighbor, apply_deviations, build_fragment, invert_deviations,
    };
    use nos_connect::profile::{
        ActionDeviation, DeviationOpenconfig, OpenconfigParameters, DeviceProfile,
    };
    use nos_data::tree::DataTree;
    use nos_data::path::DataPath;
    use nos_data::codec_xml::{DecodingOptions, EncodingOptions, decoder_xml, encoder_xml};
    use nos_data::errors::DataError;
    use nos_data::merge::{Edition, OperationKind, DefaultOperation, apply_edition};
    use nos_data::validation::{OptionsValidation, validate};
    use nos_yang::context::{ContextBuilder, YangContext, FormatSource};

    // ------------------------------------------------------------------ invented schemas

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

    const IF1: &str = "/interfaces/interface[name='Ethernet1']";
    const NOR: &str = "/network-instances/network-instance[name='DEFAULT']";
    const BGP_P: &str = "/protocols/protocol[identifier='BGP'][name='BGP']";
    const STATIC_P: &str = "/protocols/protocol[identifier='STATIC'][name='STATIC']";
    const MTU: &str = "/interfaces/interface/config/mtu";
    const DESCRIPTION: &str = "/interfaces/interface/config/description";
    const HARDWARE_MTU: &str = "/interfaces/interface/hardware-port/config/mtu";

    // ------------------------------------------------------------------ aides

    fn compile(texts: &[&str]) -> Arc<YangContext> {
        let mut c = ContextBuilder::new();
        for text in texts {
            c = c
                .add_module_text(text, FormatSource::Yang)
                .expect("module de test");
        }
        Arc::new(c.compile().expect("compilation du schéma de test"))
    }

    /// Complete schema of the four functions.
    fn context() -> Arc<YangContext> {
        static CTX: OnceLock<Arc<YangContext>> = OnceLock::new();
        CTX.get_or_init(|| {
            compile(&[
                OC_INTERFACES,
                OC_IF_IP,
                OC_IF_ETHERNET,
                OC_VLAN,
                OC_NETWORK_INSTANCE,
            ])
        })
        .clone()
    }

    fn profile(
        name: &str,
        modules: &[&str],
        deviations: Vec<DeviationOpenconfig>,
    ) -> DeviceProfile {
        let mut p = DeviceProfile::from_yaml(PROFILE_J1).expect("profil de test");
        p.name = name.to_owned();
        p.extensions.openconfig = Some(OpenconfigParameters {
            modules: modules.iter().map(|m| (*m).to_owned()).collect(),
            deviations,
        });
        p
    }

    fn profile_complete(name: &str) -> DeviceProfile {
        profile(name, &ALL_MODULES, Vec::new())
    }

    fn profile_dev(dev: Vec<DeviationOpenconfig>) -> DeviceProfile {
        profile("exemple-dev", &ALL_MODULES, dev)
    }

    /// Profile without a `openconfig` section (like Nokia SR OS).
    fn profile_without_openconfig() -> DeviceProfile {
        let mut p = DeviceProfile::from_yaml(PROFILE_J1).expect("profil de test");
        p.name = "exemple-natif".to_owned();
        p
    }

    fn deviation(
        function: CurrentFunction,
        path: &str,
        action: ActionDeviation,
    ) -> DeviationOpenconfig {
        DeviationOpenconfig {
            function,
            path: path.to_owned(),
            action,
            explanation: "écart inventé pour le test".to_owned(),
        }
    }

    fn error_of<T: std::fmt::Debug>(r: Result<T, ConnectionError>) -> ConnectionError {
        match r {
            Ok(v) => panic!("succès inattendu : {v:?}"),
            Err(e) => e,
        }
    }

    /// Removes the module prefixes (`module:name`) from a path, without touching key values
    /// (which may contain `:` or `/`), and normalizes the quotes.
    fn simplify(path: &str) -> String {
        let c: Vec<char> = path.chars().collect();
        let mut output = String::new();
        let mut citation: Option<char> = None;
        let mut i = 0;
        while i < c.len() {
            let cur_path = c[i];
            if let Some(q) = citation {
                output.push(if cur_path == q { '\'' } else { cur_path });
                if cur_path == q {
                    citation = None;
                }
                i += 1;
                continue;
            }
            match cur_path {
                '\'' | '"' => {
                    citation = Some(cur_path);
                    output.push('\'');
                    i += 1;
                }
                '/' => {
                    output.push('/');
                    i += 1;
                    let mut j = i;
                    while j < c.len() && c[j] != '/' && c[j] != '[' && c[j] != ':' {
                        j += 1;
                    }
                    if j < c.len() && c[j] == ':' {
                        i = j + 1;
                    }
                }
                _ => {
                    output.push(cur_path);
                    i += 1;
                }
            }
        }
        output
    }

    /// All the leaves of the tree: simplified path to canonical value.
    fn leaves(tree: &DataTree) -> BTreeMap<String, String> {
        let mut m = BTreeMap::new();
        for (path, view) in tree.browse() {
            if let Some(v) = view.value() {
                m.insert(simplify(&path.to_string()), v.canonical_form());
            }
        }
        m
    }

    fn with_suffix<'a>(
        m: &'a BTreeMap<String, String>,
        suffix: &str,
    ) -> Vec<(&'a String, &'a String)> {
        m.iter().filter(|(k, _)| k.ends_with(suffix)).collect()
    }

    fn join(parts: &[&str]) -> String {
        parts.concat()
    }

    fn value_of<'a>(m: &'a BTreeMap<String, String>, path: &[&str]) -> Option<&'a str> {
        m.get(&join(path)).map(String::as_str)
    }

    fn address(a: u8, b: u8, c: u8, d: u8, length: u8) -> Ipv4Address {
        Ipv4Address {
            address: Ipv4Addr::new(a, b, c, d),
            length,
        }
    }

    fn interface() -> IntentionInterface {
        IntentionInterface {
            name: "Ethernet1".to_owned(),
            description: Some("lien vers le coeur".to_owned()),
            active: true,
            mtu: Some(1500),
            sub_interfaces: vec![SubInterface {
                index_value: 0,
                ipv4_address: Some(address(10, 0, 0, 1, 24)),
            }],
        }
    }

    fn vlan() -> IntentionVlan {
        IntentionVlan {
            id: 100,
            name: Some("DMZ".to_owned()),
            access_ports: vec!["Ethernet2".to_owned()],
        }
    }

    fn neighbor(a: u8, b: u8, c: u8, d: u8, as_remote: u32) -> BgpNeighbor {
        BgpNeighbor {
            address: IpAddr::V4(Ipv4Addr::new(a, b, c, d)),
            as_remote,
            description: None,
        }
    }

    fn bgp() -> IntentionBgp {
        IntentionBgp {
            as_local: 65001,
            id_router: Ipv4Addr::new(1, 1, 1, 1),
            neighbors: vec![neighbor(10, 0, 0, 2, 65002)],
        }
    }

    fn route() -> StaticRoutingIntent {
        StaticRoutingIntent {
            path_prefix: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 0)),
            length: 24,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        }
    }

    fn four() -> [Intention; 4] {
        [
            Intention::Interface(interface()),
            Intention::Vlan(vlan()),
            Intention::Bgp(bgp()),
            Intention::StaticRoute(route()),
        ]
    }

    fn build(p: &DeviceProfile, i: &Intention) -> DataTree {
        build_fragment(&context(), p, i).expect("fragment")
    }

    /// Merge edit (no operation of its own) of the leaves of a fragment. The input keys
    /// already exist when an entry is created: `DuplicatedItem` is expected for them.
    fn revision_from(tree: &DataTree) -> Edition {
        let mut edition = Edition::new_value(tree.schema().clone());
        for (path, view) in tree.browse() {
            if let Some(v) = view.value() {
                match edition.add(&path, None, Some(v.clone()), None) {
                    Ok(()) | Err(DataError::DuplicatedItem { .. }) => {}
                    Err(e) => panic!("édition de {path} : {e}"),
                }
            }
        }
        edition
    }

    // ================================================================== catalog and support

    // exigence: BRIEF-PROD-5
    #[test]
    fn c01_catalog_common_functions() {
        let catalog = OpenConfigCatalog::standard();
        let d = catalog.descriptors();
        assert_eq!(d.len(), 4);
        let order: Vec<CurrentFunction> = d.iter().map(|x| x.function).collect();
        assert_eq!(order, CurrentFunction::all_of_them().to_vec());
        assert_eq!(
            catalog
                .descriptor(CurrentFunction::Interfaces)
                .root_modules,
            ["openconfig-interfaces"]
        );
        assert_eq!(
            catalog
                .descriptor(CurrentFunction::Vlan)
                .root_modules,
            ["openconfig-vlan"]
        );
        assert_eq!(
            catalog.descriptor(CurrentFunction::Bgp).root_modules,
            ["openconfig-network-instance"]
        );
        assert_eq!(
            catalog
                .descriptor(CurrentFunction::StaticRouting)
                .root_modules,
            ["openconfig-network-instance"]
        );
        assert!(d.iter().all(|x| !x.summary.is_empty()));
        // The catalog and the support say the same thing: a profile that declares exactly
        // the root modules of a function supports it.
        for x in d {
            let p = profile("exemple-un", x.root_modules, Vec::new());
            let socket = ProfileSupport::from_profile(&p);
            assert!(socket.takes_charge(x.function), "{:?}", x.function);
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn c02_validation_supported_by_profile() {
        let complete = ProfileSupport::from_profile(&profile_complete("exemple-complet"));
        assert_eq!(complete.profile(), "exemple-complet");
        assert_eq!(complete.functions().len(), 4);
        for f in CurrentFunction::all_of_them() {
            assert!(complete.takes_charge(f), "{f:?}");
            assert_eq!(complete.require(f), Ok(()));
        }
        // Profile without a `openconfig` section (SR OS): nothing, for the four functions.
        let native = ProfileSupport::from_profile(&profile_without_openconfig());
        assert!(native.functions().is_empty());
        for f in CurrentFunction::all_of_them() {
            assert!(!native.takes_charge(f), "{f:?}");
        }
        // Section present but without a module: nothing either.
        let empty = ProfileSupport::from_profile(&profile("exemple-vide", &[], Vec::new()));
        assert!(empty.functions().is_empty());
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn c03_names_and_intentions_of_functions() {
        let expected_all = [
            (CurrentFunction::Interfaces, "interfaces"),
            (CurrentFunction::Bgp, "bgp"),
            (CurrentFunction::Vlan, "vlan"),
            (CurrentFunction::StaticRouting, "routage-statique"),
        ];
        for (f, name) in expected_all {
            assert_eq!(f.name(), name);
            assert_eq!(CurrentFunction::from_name(name), Some(f));
        }
        assert_eq!(CurrentFunction::from_name("BGP"), None);
        assert_eq!(CurrentFunction::from_name("mpls"), None);
        assert_eq!(CurrentFunction::from_name(""), None);
        let functions: Vec<CurrentFunction> =
            four().iter().map(Intention::function).collect();
        assert_eq!(
            functions,
            [
                CurrentFunction::Interfaces,
                CurrentFunction::Vlan,
                CurrentFunction::Bgp,
                CurrentFunction::StaticRouting,
            ]
        );
        // The typical test intents are all valid.
        for i in four() {
            assert_eq!(i.validate(), Ok(()), "{:?}", i.function());
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn c04_support_partial_modules_and_deviations() {
        let only_interfaces = ProfileSupport::from_profile(&profile(
            "exemple-i",
            &["openconfig-interfaces"],
            Vec::new(),
        ));
        assert_eq!(
            only_interfaces
                .functions()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![CurrentFunction::Interfaces]
        );
        // `openconfig-network-instance` gives BGP and static routing, not the VLANs or the interfaces.
        let nor = ProfileSupport::from_profile(&profile(
            "exemple-ni",
            &["openconfig-network-instance"],
            Vec::new(),
        ));
        assert!(nor.takes_charge(CurrentFunction::Bgp));
        assert!(nor.takes_charge(CurrentFunction::StaticRouting));
        assert!(!nor.takes_charge(CurrentFunction::Vlan));
        assert!(!nor.takes_charge(CurrentFunction::Interfaces));
        // A module outside the catalog gives no function.
        let out = ProfileSupport::from_profile(&profile(
            "exemple-h",
            &["openconfig-mpls"],
            Vec::new(),
        ));
        assert!(out.functions().is_empty());
        // Deviations: filtered per function, in the order of the profile.
        let d1 = deviation(
            CurrentFunction::Vlan,
            "/vlans/vlan/config/name",
            ActionDeviation::Ignore,
        );
        let d2 = deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Restrict { min: 68, max: 9000 },
        );
        let d3 = deviation(
            CurrentFunction::Vlan,
            "/vlans/vlan/config/status",
            ActionDeviation::Fix {
                value: "ACTIVE".to_owned(),
            },
        );
        let socket = ProfileSupport::from_profile(&profile(
            "exemple-d",
            &ALL_MODULES,
            vec![d1.clone(), d2.clone(), d3.clone()],
        ));
        assert_eq!(socket.deviations_of(CurrentFunction::Vlan), vec![&d1, &d3]);
        assert_eq!(socket.deviations_of(CurrentFunction::Interfaces), vec![&d2]);
        assert!(socket.deviations_of(CurrentFunction::Bgp).is_empty());
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn c05_require_named_profile_and_function() {
        let socket = ProfileSupport::from_profile(&profile_without_openconfig());
        let e = error_of(socket.require(CurrentFunction::StaticRouting));
        assert_eq!(
            e,
            ConnectionError::UnsupportedFunction {
                profile: "exemple-natif".to_owned(),
                function: "routage-statique".to_owned(),
            }
        );
        let partial_value = ProfileSupport::from_profile(&profile(
            "exemple-i",
            &["openconfig-interfaces"],
            Vec::new(),
        ));
        assert_eq!(partial_value.require(CurrentFunction::Interfaces), Ok(()));
        assert!(matches!(
            partial_value.require(CurrentFunction::Vlan),
            Err(ConnectionError::UnsupportedFunction { ref function, .. }) if function == "vlan"
        ));
    }

    // ================================================================== fragments

    // exigence: BRIEF-PROD-5
    #[test]
    fn f01_fragment_interface() {
        let p = profile_complete("exemple-a");
        let fragment = build(&p, &Intention::Interface(interface()));
        let f = leaves(&fragment);
        assert_eq!(value_of(&f, &[IF1, "/name"]), Some("Ethernet1"));
        assert_eq!(
            value_of(&f, &[IF1, "/config/description"]),
            Some("lien vers le coeur")
        );
        assert_eq!(value_of(&f, &[IF1, "/config/enabled"]), Some("true"));
        assert_eq!(value_of(&f, &[IF1, "/config/mtu"]), Some("1500"));
        let adr = join(&[
            IF1,
            "/subinterfaces/subinterface[index='0']/ipv4/addresses/address[ip='10.0.0.1']",
        ]);
        assert_eq!(value_of(&f, &[&adr, "/config/prefix-length"]), Some("24"));
        assert_eq!(value_of(&f, &[&adr, "/ip"]), Some("10.0.0.1"));
        // Nothing from another function is written.
        assert!(f.keys().all(|k| k.starts_with("/interfaces/")), "{f:?}");
        // The value of `enabled` is always written, even a wrong one; description and MTU are absent
        // if they are not in the intent.
        let mut i = interface();
        i.active = false;
        i.description = None;
        i.mtu = None;
        let f2 = leaves(&build(&p, &Intention::Interface(i)));
        assert_eq!(value_of(&f2, &[IF1, "/config/enabled"]), Some("false"));
        assert!(!f2.contains_key(&join(&[IF1, "/config/description"])));
        assert!(!f2.contains_key(&join(&[IF1, "/config/mtu"])));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f02_fragment_vlan() {
        let p = profile_complete("exemple-a");
        let fragment = build(&p, &Intention::Vlan(vlan()));
        let f = leaves(&fragment);
        // The VLAN: key `vlan-id` = 100, name DMZ (standard location `/vlans/vlan`, see the header).
        assert_eq!(
            f.get("/vlans/vlan[vlan-id='100']/vlan-id")
                .map(String::as_str),
            Some("100")
        );
        assert_eq!(
            f.get("/vlans/vlan[vlan-id='100']/config/name")
                .map(String::as_str),
            Some("DMZ")
        );
        // The access port: under the interface, `switched-vlan` in ACCESS mode on VLAN 100.
        let port = "/interfaces/interface[name='Ethernet2']";
        let mode = with_suffix(&f, "/switched-vlan/config/interface-mode");
        assert_eq!(mode.len(), 1, "{f:?}");
        assert!(mode[0].0.starts_with(port));
        assert_eq!(mode[0].1, "ACCESS");
        let access = with_suffix(&f, "/switched-vlan/config/access-vlan");
        assert_eq!(access.len(), 1, "{f:?}");
        assert_eq!(access[0].1, "100");
        // Nothing other than the VLAN and its port: no address, no BGP.
        assert!(
            f.keys()
                .all(|k| k.starts_with("/vlans/") || k.starts_with(port)),
            "{f:?}"
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f03_fragment_bgp() {
        let p = profile_complete("exemple-a");
        let fragment = build(&p, &Intention::Bgp(bgp()));
        let f = leaves(&fragment);
        // DEFAULT network instance of type DEFAULT_INSTANCE; protocol BGP / BGP.
        assert_eq!(
            value_of(&f, &[NOR, "/config/type"]),
            Some("DEFAULT_INSTANCE")
        );
        let global = join(&[NOR, BGP_P, "/bgp/global/config"]);
        assert_eq!(value_of(&f, &[&global, "/as"]), Some("65001"));
        assert_eq!(value_of(&f, &[&global, "/router-id"]), Some("1.1.1.1"));
        let neighbor = join(&[
            NOR,
            BGP_P,
            "/bgp/neighbors/neighbor[neighbor-address='10.0.0.2']",
        ]);
        assert_eq!(value_of(&f, &[&neighbor, "/config/peer-as"]), Some("65002"));
        assert_eq!(
            value_of(&f, &[&neighbor, "/config/neighbor-address"]),
            Some("10.0.0.2")
        );
        // `afi-safi` IPV4_UNICAST enabled for an IPv4 neighbor.
        assert_eq!(
            value_of(
                &f,
                &[
                    &neighbor,
                    "/afi-safis/afi-safi[afi-safi-name='IPV4_UNICAST']/config/enabled"
                ]
            ),
            Some("true")
        );
        assert!(!f.keys().any(|k| k.contains("IPV6_UNICAST")));
        // A single neighbor.
        assert_eq!(with_suffix(&f, "/config/peer-as").len(), 1);
        // A neighbor description is written only if the intent gives one.
        assert!(!f.keys().any(|k| k.ends_with("/config/description")));
        let mut i = bgp();
        i.neighbors[0].description = Some("transit A".to_owned());
        let f2 = leaves(&build(&p, &Intention::Bgp(i)));
        assert_eq!(
            value_of(&f2, &[&neighbor, "/config/description"]),
            Some("transit A")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f04_fragment_routing_static() {
        let p = profile_complete("exemple-a");
        let fragment = build(&p, &Intention::StaticRoute(route()));
        let f = leaves(&fragment);
        assert_eq!(
            value_of(&f, &[NOR, "/config/type"]),
            Some("DEFAULT_INSTANCE")
        );
        let fixed = join(&[
            NOR,
            STATIC_P,
            "/static-routes/static[prefix='192.168.1.0/24']",
        ]);
        assert_eq!(
            value_of(&f, &[&fixed, "/prefix"]),
            Some("192.168.1.0/24")
        );
        let hop = join(&[&fixed, "/next-hops/next-hop[index='0']"]);
        assert_eq!(
            value_of(&f, &[&hop, "/config/next-hop"]),
            Some("10.0.0.254")
        );
        // No BGP in a static-routes fragment.
        assert!(!f.keys().any(|k| k.contains("/bgp/")));
        // IPv6: prefix and next hop of the same family, key `prefix` in `a:b::/n`.
        let v6 = StaticRoutingIntent {
            path_prefix: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0)),
            length: 48,
            next_hop: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0xfe)),
        };
        let f6 = leaves(&build(&p, &Intention::StaticRoute(v6)));
        let key = join(&[
            NOR,
            STATIC_P,
            "/static-routes/static[prefix='2001:db8:1::/48']",
        ]);
        assert_eq!(
            value_of(
                &f6,
                &[&key, "/next-hops/next-hop[index='0']/config/next-hop"]
            ),
            Some("2001:db8::fe")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f05_comparison_deviations_vendors() {
        // Two profiles without deviation: the name (and the "brand") change nothing.
        let a = profile_complete("exemple-alpha");
        let mut b = profile_complete("exemple-beta");
        b.brand = "autre".to_owned();
        for i in four() {
            assert_eq!(build(&a, &i), build(&b, &i), "{:?}", i.function());
        }
        // A profile where a single deviation removes the description: the two fragments differ
        // only by this leaf.
        let c = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            DESCRIPTION,
            ActionDeviation::Ignore,
        )]);
        let i = Intention::Interface(interface());
        let fa = leaves(&build(&a, &i));
        let fc = leaves(&build(&c, &i));
        let mut expected = fa.clone();
        let removes = expected.remove(&join(&[IF1, "/config/description"]));
        assert_eq!(removes.as_deref(), Some("lien vers le coeur"));
        assert_eq!(fc, expected);
        // The other three functions do not change for this profile.
        for other in [
            Intention::Vlan(vlan()),
            Intention::Bgp(bgp()),
            Intention::StaticRoute(route()),
        ] {
            assert_eq!(
                build(&a, &other),
                build(&c, &other),
                "{:?}",
                other.function()
            );
        }
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn f06_rejection_function_unsupported() {
        let native = profile_without_openconfig();
        for i in four() {
            let e = error_of(build_fragment(&context(), &native, &i));
            assert_eq!(
                e,
                ConnectionError::UnsupportedFunction {
                    profile: "exemple-natif".to_owned(),
                    function: i.function().name().to_owned(),
                }
            );
        }
        // A profile that declares only the interfaces refuses the VLAN, without fallback.
        let partial = profile("exemple-i", &["openconfig-interfaces"], Vec::new());
        assert!(
            build_fragment(&context(), &partial, &Intention::Interface(interface())).is_ok()
        );
        let e = error_of(build_fragment(
            &context(),
            &partial,
            &Intention::Vlan(vlan()),
        ));
        assert!(
            matches!(e, ConnectionError::UnsupportedFunction { ref function, .. } if function == "vlan")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f07_rejection_value_out_of_limits() {
        let p = profile_complete("exemple-a");
        // VLAN 4096: refused, with the received value and the allowed range.
        let mut v = vlan();
        v.id = 4096;
        let e = error_of(build_fragment(&context(), &p, &Intention::Vlan(v)));
        match e {
            ConnectionError::IntentInvalid {
                function,
                field,
                reason,
            } => {
                assert_eq!(function, "vlan");
                assert!(field.contains("id"), "{field}");
                assert!(reason.contains("4096"), "{reason}");
                assert!(reason.contains("4094"), "{reason}");
            }
            other => panic!("autre erreur : {other:?}"),
        }
        // MTU 100000.
        let mut i = interface();
        i.mtu = Some(100_000);
        let e = error_of(build_fragment(
            &context(),
            &p,
            &Intention::Interface(i),
        ));
        match e {
            ConnectionError::IntentInvalid {
                function,
                field,
                reason,
            } => {
                assert_eq!(function, "interfaces");
                assert!(field.contains("mtu"), "{field}");
                assert!(reason.contains("100000"), "{reason}");
                assert!(reason.contains("65535"), "{reason}");
            }
            other => panic!("autre erreur : {other:?}"),
        }
        // The bounds themselves pass.
        for id in [1u16, 4094] {
            let mut v = vlan();
            v.id = id;
            assert!(
                build_fragment(&context(), &p, &Intention::Vlan(v)).is_ok(),
                "{id}"
            );
        }
        for mtu in [68u32, 65_535] {
            let mut i = interface();
            i.mtu = Some(mtu);
            assert!(
                build_fragment(&context(), &p, &Intention::Interface(i)).is_ok(),
                "{mtu}"
            );
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f08_bgp_neighbor_ipv6_afi_safi_ipv6() {
        let p = profile_complete("exemple-a");
        let mut i = bgp();
        i.neighbors.push(BgpNeighbor {
            address: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)),
            as_remote: 65003,
            description: None,
        });
        let f = leaves(&build(&p, &Intention::Bgp(i)));
        let v6 = join(&[
            NOR,
            BGP_P,
            "/bgp/neighbors/neighbor[neighbor-address='2001:db8::2']",
        ]);
        assert_eq!(
            value_of(
                &f,
                &[
                    &v6,
                    "/afi-safis/afi-safi[afi-safi-name='IPV6_UNICAST']/config/enabled"
                ]
            ),
            Some("true")
        );
        assert!(
            !f.keys()
                .any(|k| k.starts_with(&v6) && k.contains("IPV4_UNICAST"))
        );
        let v4 = join(&[
            NOR,
            BGP_P,
            "/bgp/neighbors/neighbor[neighbor-address='10.0.0.2']",
        ]);
        assert_eq!(
            value_of(
                &f,
                &[
                    &v4,
                    "/afi-safis/afi-safi[afi-safi-name='IPV4_UNICAST']/config/enabled"
                ]
            ),
            Some("true")
        );
        assert!(
            !f.keys()
                .any(|k| k.starts_with(&v4) && k.contains("IPV6_UNICAST"))
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f09_fragment_says_wanted_neighbors_without_removing() {
        let p = profile_complete("exemple-a");
        let one = leaves(&build(&p, &Intention::Bgp(bgp())));
        let mut two_neighbors = bgp();
        two_neighbors.neighbors.push(neighbor(10, 0, 0, 3, 65003));
        let two = leaves(&build(&p, &Intention::Bgp(two_neighbors)));
        // The fragment with two neighbors contains the whole fragment with one neighbor, plus leaves.
        assert!(one.iter().all(|(k, v)| two.get(k) == Some(v)));
        assert!(two.len() > one.len());
        // Without a neighbor: the global configuration only, no neighbor leaf.
        let mut without = bgp();
        without.neighbors.clear();
        let f0 = leaves(&build(&p, &Intention::Bgp(without)));
        assert!(!f0.keys().any(|k| k.contains("/neighbors/")), "{f0:?}");
        assert_eq!(
            value_of(&f0, &[NOR, BGP_P, "/bgp/global/config/as"]),
            Some("65001")
        );
        // Sub-interfaces: same rule (only what is wanted).
        let mut without_sub = interface();
        without_sub.sub_interfaces.clear();
        let fi = leaves(&build(&p, &Intention::Interface(without_sub)));
        assert!(!fi.keys().any(|k| k.contains("subinterface")), "{fi:?}");
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f10_subinterface_index_without_address() {
        let p = profile_complete("exemple-a");
        let mut i = interface();
        i.sub_interfaces = vec![
            SubInterface {
                index_value: 0,
                ipv4_address: None,
            },
            SubInterface {
                index_value: 7,
                ipv4_address: Some(address(192, 0, 2, 9, 30)),
            },
        ];
        let f = leaves(&build(&p, &Intention::Interface(i)));
        let sous0 = join(&[IF1, "/subinterfaces/subinterface[index='0']"]);
        assert_eq!(value_of(&f, &[&sous0, "/index"]), Some("0"));
        assert!(
            !f.keys()
                .any(|k| k.starts_with(&sous0) && k.contains("/ipv4/")),
            "{f:?}"
        );
        let sous7 = join(&[IF1, "/subinterfaces/subinterface[index='7']"]);
        assert_eq!(
            value_of(
                &f,
                &[
                    &sous7,
                    "/ipv4/addresses/address[ip='192.0.2.9']/config/prefix-length"
                ]
            ),
            Some("30")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f11_build_pure_and_deterministic() {
        let p = profile_complete("exemple-a");
        for i in four() {
            let one = build(&p, &i);
            let two = build(&p, &i);
            assert_eq!(one, two, "{:?}", i.function());
            assert!(one.size() > 0);
        }
        // The fragment carries the schema of the received context.
        let ctx = context();
        let a = build_fragment(&ctx, &p, &Intention::Vlan(vlan())).expect("fragment");
        assert_eq!(a.fingerprint_schema(), ctx.fingerprint());
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f12_fragments_validated_against_schema() {
        let p = profile_complete("exemple-a");
        for i in four() {
            let fragment = build(&p, &i);
            assert!(
                validate(&fragment, &OptionsValidation::default()).is_ok(),
                "{:?}",
                i.function()
            );
        }
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn f13_invalid_intent_before_support() {
        // The contract's order: the intent is validated first, then the profile.
        let native = profile_without_openconfig();
        let mut v = vlan();
        v.id = 0;
        let e = error_of(build_fragment(
            &context(),
            &native,
            &Intention::Vlan(v),
        ));
        assert!(
            matches!(e, ConnectionError::IntentInvalid { .. }),
            "{e:?}"
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn f14_module_absent_from_context_gives_data_error() {
        // Context without `openconfig-vlan`: the schema refuses the VLAN fragment, the error is typed.
        let without_vlan = compile(&[OC_INTERFACES, OC_IF_IP, OC_NETWORK_INSTANCE]);
        let p = profile_complete("exemple-a");
        let e = error_of(build_fragment(
            &without_vlan,
            &p,
            &Intention::Vlan(vlan()),
        ));
        assert!(matches!(e, ConnectionError::Data(_)), "{e:?}");
        // Interfaces, on the other hand, are built in this context.
        assert!(build_fragment(&without_vlan, &p, &Intention::Interface(interface())).is_ok());
    }

    // ================================================================== intent validation

    // exigence: BRIEF-PROD-5
    #[test]
    fn i01_interface_out_of_range() {
        let mut empty_name = interface();
        empty_name.name = String::new();
        let mut long_name = interface();
        long_name.name = "e".repeat(256);
        let mut description_long = interface();
        description_long.description = Some("d".repeat(256));
        let mut mtu_low = interface();
        mtu_low.mtu = Some(67);
        let mut mtu_high = interface();
        mtu_high.mtu = Some(65_536);
        let mut mtu_max = interface();
        mtu_max.mtu = Some(u32::MAX);
        let mut too_many_subs = interface();
        too_many_subs.sub_interfaces = (0..4097)
            .map(|n| SubInterface {
                index_value: n,
                ipv4_address: None,
            })
            .collect();
        let bad_items = vec![
            (empty_name, "nom"),
            (long_name, "nom"),
            (description_long, "description"),
            (mtu_low, "mtu"),
            (mtu_high, "mtu"),
            (mtu_max, "mtu"),
            (too_many_subs, "sous"),
        ];
        for (i, field) in bad_items {
            match Intention::Interface(i).validate() {
                Err(ConnectionError::IntentInvalid {
                    function,
                    field: c,
                    reason,
                }) => {
                    assert_eq!(function, "interfaces");
                    assert!(c.contains(field), "{c} / {field}");
                    assert!(!reason.is_empty());
                }
                other => panic!("attendu IntentionInvalide({field}) : {other:?}"),
            }
        }
        // The valid bounds.
        let mut limit = interface();
        limit.name = "e".repeat(255);
        limit.description = Some("d".repeat(255));
        limit.mtu = Some(68);
        limit.sub_interfaces = (0..4096)
            .map(|n| SubInterface {
                index_value: n,
                ipv4_address: None,
            })
            .collect();
        assert_eq!(Intention::Interface(limit).validate(), Ok(()));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i02_vlan_out_of_range() {
        for id in [0u16, 4095, 4096, u16::MAX] {
            let mut v = vlan();
            v.id = id;
            match Intention::Vlan(v).validate() {
                Err(ConnectionError::IntentInvalid {
                    function,
                    field,
                    reason,
                }) => {
                    assert_eq!(function, "vlan");
                    assert!(field.contains("id"), "{field}");
                    assert!(reason.contains(&id.to_string()), "{reason}");
                }
                other => panic!("VLAN {id} : {other:?}"),
            }
        }
        let mut long_name = vlan();
        long_name.name = Some("n".repeat(129));
        assert!(matches!(
            Intention::Vlan(long_name).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        let mut port_empty = vlan();
        port_empty.access_ports = vec![String::new()];
        assert!(matches!(
            Intention::Vlan(port_empty).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        let mut duplicate = vlan();
        duplicate.access_ports = vec!["Ethernet2".to_owned(), "Ethernet2".to_owned()];
        assert!(matches!(
            Intention::Vlan(duplicate).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        let mut limit = vlan();
        limit.name = Some("n".repeat(128));
        limit.access_ports = vec!["Ethernet2".to_owned(), "Ethernet3".to_owned()];
        assert_eq!(Intention::Vlan(limit).validate(), Ok(()));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i03_bgp_out_of_range() {
        let mut as_null = bgp();
        as_null.as_local = 0;
        assert!(matches!(
            Intention::Bgp(as_null).validate(),
            Err(ConnectionError::IntentInvalid { ref function, ref field, .. })
                if function == "bgp" && field.contains("as")
        ));
        let mut as_remote_null = bgp();
        as_remote_null.neighbors[0].as_remote = 0;
        assert!(matches!(
            Intention::Bgp(as_remote_null).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        let mut duplicate = bgp();
        duplicate.neighbors.push(neighbor(10, 0, 0, 2, 65009));
        assert!(matches!(
            Intention::Bgp(duplicate).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        let mut too_much = bgp();
        too_much.neighbors = (0..10_001u32)
            .map(|n| BgpNeighbor {
                address: IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + n)),
                as_remote: 65_002,
                description: None,
            })
            .collect();
        assert!(matches!(
            Intention::Bgp(too_much.clone()).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        too_much.neighbors.truncate(10_000);
        assert_eq!(Intention::Bgp(too_much).validate(), Ok(()));
        let mut max = bgp();
        max.as_local = u32::MAX;
        max.neighbors[0].as_remote = u32::MAX;
        assert_eq!(Intention::Bgp(max).validate(), Ok(()));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i04_static_route_out_of_range() {
        let v4 = |length: u8| StaticRoutingIntent {
            length,
            ..route()
        };
        for length in [33u8, 64, 255] {
            assert!(
                matches!(
                    Intention::StaticRoute(v4(length)).validate(),
                    Err(ConnectionError::IntentInvalid { ref function, .. })
                        if function == "routage-statique"
                ),
                "{length}"
            );
        }
        for length in [0u8, 1, 32] {
            let mut r = v4(length);
            r.path_prefix = IpAddr::V4(Ipv4Addr::new(0, 0, 0, 0));
            assert_eq!(Intention::StaticRoute(r).validate(), Ok(()), "{length}");
        }
        let v6 = |length: u8| StaticRoutingIntent {
            path_prefix: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            length,
            next_hop: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        };
        assert_eq!(Intention::StaticRoute(v6(128)).validate(), Ok(()));
        assert_eq!(Intention::StaticRoute(v6(0)).validate(), Ok(()));
        assert!(matches!(
            Intention::StaticRoute(v6(129)).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        // Different families: refused, in both directions.
        let mixed = StaticRoutingIntent {
            next_hop: IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
            ..route()
        };
        assert!(matches!(
            Intention::StaticRoute(mixed).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
        let mixte2 = StaticRoutingIntent {
            path_prefix: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            length: 64,
            next_hop: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254)),
        };
        assert!(matches!(
            Intention::StaticRoute(mixte2).validate(),
            Err(ConnectionError::IntentInvalid { .. })
        ));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn i05_first_faulty_field_in_declaration_order() {
        // `name` (first field) and `mtu` both faulty: the error names `name`.
        let mut i = interface();
        i.name = String::new();
        i.mtu = Some(100_000);
        match Intention::Interface(i).validate() {
            Err(ConnectionError::IntentInvalid { field, .. }) => {
                assert!(field.contains("nom"), "{field}");
            }
            other => panic!("{other:?}"),
        }
        // `id` and `name` both faulty: `id` first.
        let mut v = vlan();
        v.id = 5000;
        v.name = Some("n".repeat(200));
        match Intention::Vlan(v).validate() {
            Err(ConnectionError::IntentInvalid { field, .. }) => {
                assert!(field.contains("id"), "{field}");
            }
            other => panic!("{other:?}"),
        }
        // BGP: `as_local` before the neighbors.
        let mut b = bgp();
        b.as_local = 0;
        b.neighbors[0].as_remote = 0;
        match Intention::Bgp(b).validate() {
            Err(ConnectionError::IntentInvalid { field, .. }) => {
                assert!(field.contains("as"), "{field}");
            }
            other => panic!("{other:?}"),
        }
    }

    // ================================================================== profile deviations

    // exigence: BRIEF-PROD-5
    #[test]
    fn d01_deviation_ignore_omits_node() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            DESCRIPTION,
            ActionDeviation::Ignore,
        )]);
        let i = Intention::Interface(interface());
        let with = leaves(&build(&p, &i));
        let standard = leaves(&build(&profile_complete("exemple-a"), &i));
        let mut expected = standard.clone();
        assert!(
            expected
                .remove(&join(&[IF1, "/config/description"]))
                .is_some()
        );
        assert_eq!(with, expected);
        // Node absent from the fragment: nothing to omit, the rest is unchanged.
        let mut without_description = interface();
        without_description.description = None;
        let i2 = Intention::Interface(without_description);
        assert_eq!(
            build(&p, &i2),
            build(&profile_complete("exemple-a"), &i2)
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d02_deviation_fix_imposed_value() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Fix {
                value: "9000".to_owned(),
            },
        )]);
        let f = leaves(&build(&p, &Intention::Interface(interface())));
        assert_eq!(value_of(&f, &[IF1, "/config/mtu"]), Some("9000"));
        assert_eq!(value_of(&f, &[IF1, "/config/enabled"]), Some("true"));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d03_deviation_move_changes_location() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Relocate {
                to: HARDWARE_MTU.to_owned(),
            },
        )]);
        let i = Intention::Interface(interface());
        let moved = leaves(&build(&p, &i));
        let mut expected = leaves(&build(&profile_complete("exemple-a"), &i));
        assert_eq!(
            expected.remove(&join(&[IF1, "/config/mtu"])).as_deref(),
            Some("1500")
        );
        expected.insert(
            join(&[IF1, "/hardware-port/config/mtu"]),
            "1500".to_owned(),
        );
        assert_eq!(moved, expected);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d04_deviation_restrict_refuses_out_of_range() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Restrict {
                min: 576,
                max: 1600,
            },
        )]);
        // Within range: the fragment is that of the standard profile.
        let inside = Intention::Interface(interface());
        assert_eq!(
            build(&p, &inside),
            build(&profile_complete("exemple-a"), &inside)
        );
        // Out of range: refusal, never a value silently trimmed.
        let mut high = interface();
        high.mtu = Some(9000);
        assert!(build_fragment(&context(), &p, &Intention::Interface(high)).is_err());
        let mut low = interface();
        low.mtu = Some(100);
        assert!(build_fragment(&context(), &p, &Intention::Interface(low)).is_err());
        // The bounds of the restriction pass.
        for mtu in [576u32, 1600] {
            let mut i = interface();
            i.mtu = Some(mtu);
            let f = leaves(&build(&p, &Intention::Interface(i)));
            assert_eq!(
                value_of(&f, &[IF1, "/config/mtu"]),
                Some(mtu.to_string().as_str())
            );
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d05_deviations_applied_in_profile_order() {
        let restrict = deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Restrict { min: 68, max: 1600 },
        );
        let fix = deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Fix {
                value: "9000".to_owned(),
            },
        );
        let i = Intention::Interface(interface());
        // Restrict (1500 is in range) then Fix 9000: 9000 wins.
        let p1 = profile_dev(vec![restrict.clone(), fix.clone()]);
        let f1 = leaves(&build(&p1, &i));
        assert_eq!(value_of(&f1, &[IF1, "/config/mtu"]), Some("9000"));
        // Fix 9000 then Restrict to 1600: the range sees 9000 and refuses.
        let p2 = profile_dev(vec![fix, restrict]);
        assert!(build_fragment(&context(), &p2, &i).is_err());
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d06_deviation_path_missing_from_schema() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            "/interfaces/interface/config/inexistant",
            ActionDeviation::Ignore,
        )]);
        let e = error_of(build_fragment(
            &context(),
            &p,
            &Intention::Interface(interface()),
        ));
        assert!(matches!(e, ConnectionError::Data(_)), "{e:?}");
        // A Move to a path absent from the schema: same error.
        let q = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Relocate {
                to: "/interfaces/interface/nulle-part/mtu".to_owned(),
            },
        )]);
        let e = error_of(build_fragment(
            &context(),
            &q,
            &Intention::Interface(interface()),
        ));
        assert!(matches!(e, ConnectionError::Data(_)), "{e:?}");
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn d07_deviation_of_another_function_no_effect() {
        // The deviation is declared for BGP: an interface fragment is not touched, even if the
        // path designates an interface leaf.
        let p = profile_dev(vec![deviation(
            CurrentFunction::Bgp,
            DESCRIPTION,
            ActionDeviation::Ignore,
        )]);
        let i = Intention::Interface(interface());
        assert_eq!(
            build(&p, &i),
            build(&profile_complete("exemple-a"), &i)
        );
        let fragment = build(&profile_complete("exemple-a"), &i);
        let after = apply_deviations(&p, CurrentFunction::Interfaces, fragment.clone());
        assert_eq!(after, Ok(fragment));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn d08_apply_deviations_is_build_fragment_step() {
        let p = profile_dev(vec![
            deviation(
                CurrentFunction::Interfaces,
                DESCRIPTION,
                ActionDeviation::Ignore,
            ),
            deviation(
                CurrentFunction::Interfaces,
                MTU,
                ActionDeviation::Fix {
                    value: "9000".to_owned(),
                },
            ),
        ]);
        let i = Intention::Interface(interface());
        let standard = build(&profile_complete("exemple-a"), &i);
        let step =
            apply_deviations(&p, CurrentFunction::Interfaces, standard).expect("déviations");
        assert_eq!(step, build(&p, &i));
        // Without deviation: identity.
        let without = profile_complete("exemple-b");
        let fragment = build(&without, &i);
        assert_eq!(
            apply_deviations(&without, CurrentFunction::Interfaces, fragment.clone()),
            Ok(fragment)
        );
    }

    // ================================================================== inverse on re-read

    // exigence: BRIEF-PROD-5
    #[test]
    fn r01_inverse_move_restores_node_to_its_place() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Relocate {
                to: HARDWARE_MTU.to_owned(),
            },
        )]);
        let i = Intention::Interface(interface());
        let standard = build(&profile_complete("exemple-a"), &i);
        let reread = build(&p, &i);
        assert_ne!(reread, standard);
        let inverse = invert_deviations(&p, CurrentFunction::Interfaces, reread).expect("inverse");
        assert_eq!(inverse, standard);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r02_inverse_fix_removes_fixed_value_reread() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Fix {
                value: "9000".to_owned(),
            },
        )]);
        let reread = build(&p, &Intention::Interface(interface()));
        let inverse = invert_deviations(&p, CurrentFunction::Interfaces, reread).expect("inverse");
        let f = leaves(&inverse);
        assert!(!f.contains_key(&join(&[IF1, "/config/mtu"])), "{f:?}");
        // The rest of the interface is intact.
        assert_eq!(value_of(&f, &[IF1, "/config/enabled"]), Some("true"));
        assert_eq!(
            value_of(&f, &[IF1, "/config/description"]),
            Some("lien vers le coeur")
        );
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r03_inverse_ignore_and_restrict_no_effect() {
        let ignore = deviation(
            CurrentFunction::Interfaces,
            DESCRIPTION,
            ActionDeviation::Ignore,
        );
        let restrict = deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Restrict { min: 68, max: 9000 },
        );
        let p = profile_dev(vec![ignore, restrict]);
        let reread = build(
            &profile_complete("exemple-a"),
            &Intention::Interface(interface()),
        );
        let inverse = invert_deviations(&p, CurrentFunction::Interfaces, reread.clone());
        assert_eq!(inverse, Ok(reread));
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r04_inverse_path_absent_from_schema() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            "/interfaces/interface/config/inexistant",
            ActionDeviation::Fix {
                value: "1".to_owned(),
            },
        )]);
        let reread = build(
            &profile_complete("exemple-a"),
            &Intention::Interface(interface()),
        );
        let e = error_of(invert_deviations(&p, CurrentFunction::Interfaces, reread));
        assert!(matches!(e, ConnectionError::Data(_)), "{e:?}");
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn r05_inverse_does_not_touch_other_functions() {
        let p = profile_dev(vec![deviation(
            CurrentFunction::Interfaces,
            MTU,
            ActionDeviation::Relocate {
                to: HARDWARE_MTU.to_owned(),
            },
        )]);
        // A tree re-read for the VLAN function: the interface deviation does not apply to it.
        let reread = build(&profile_complete("exemple-a"), &Intention::Vlan(vlan()));
        let inverse = invert_deviations(&p, CurrentFunction::Vlan, reread.clone());
        assert_eq!(inverse, Ok(reread));
    }

    // ================================================================== chain to the devices

    // exigence: BRIEF-PROD-5
    #[test]
    fn a01_application_multi_transport() {
        let p = profile_complete("exemple-a");
        for i in four() {
            let fragment = build(&p, &i);
            // NETCONF: the fragment goes through XML (content of `<config>`) and is re-read identically.
            let xml = encoder_xml(&fragment, &EncodingOptions::default());
            let reread = decoder_xml(&context(), xml.as_bytes(), &DecodingOptions::default())
                .expect("XML relu");
            assert_eq!(reread, fragment, "{:?}", i.function());
            // gNMI: the same data becomes `update`, nothing else, all with origin `openconfig`.
            let plan = PlanSet::from_edition(
                &revision_from(&fragment),
                &OptionsProjection::new_items(GnmiOrigin::Openconfig),
            )
            .expect("plan gNMI");
            assert!(!plan.updates.is_empty(), "{:?}", i.function());
            assert!(plan.deletions.is_empty());
            assert!(plan.replacements.is_empty());
            assert!(
                plan.updates
                    .iter()
                    .all(|m| m.path.origin == GnmiOrigin::Openconfig)
            );
        }
    }

    // exigence: BRIEF-SIG-1
    #[test]
    fn a02_schedule_equal_frames_sent() {
        let p = profile_complete("exemple-a");
        let fragment = build(&p, &Intention::Interface(interface()));
        let plan = PlanSet::from_edition(
            &revision_from(&fragment),
            &OptionsProjection::new_items(GnmiOrigin::Openconfig),
        )
        .expect("plan gNMI");
        // The encoded `SetRequest` decodes into an equal plan: what is displayed is what is sent.
        let bytes =
            encoder_message_gnmi(&MessageGnmi::WriteRequest(plan.clone())).expect("encodage");
        let decode =
            decoder_message_gnmi(&bytes, GnmiMessageKind::WriteRequest).expect("décodage");
        assert_eq!(decode, MessageGnmi::WriteRequest(plan.clone()));
        // The text of the plan: one line per operation, in send order.
        let text = plan.describe(Some(&context()), &MaskedValues::by_default());
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), plan.operation_count());
        assert!(lines.iter().all(|l| l.starts_with("update ")), "{text}");
        // NETCONF: the XML sent is re-read as the tree of the plan (same fragment).
        let xml = encoder_xml(&fragment, &EncodingOptions::default());
        let reread = decoder_xml(&context(), xml.as_bytes(), &DecodingOptions::default())
            .expect("XML relu");
        assert_eq!(reread, fragment);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn a03_deletion_fragment() {
        let p = profile_complete("exemple-a");
        let ctx = context();
        // Starting configuration: a different interface.
        let other = IntentionInterface {
            name: "Ethernet9".to_owned(),
            ..interface()
        };
        let mut departure = build(&p, &Intention::Interface(other));
        let reference = departure.clone();
        let fragment = build(&p, &Intention::Interface(interface()));
        apply_edition(
            &mut departure,
            &revision_from(&fragment),
            DefaultOperation::Merge,
        )
        .expect("ajout");
        assert_ne!(departure, reference);
        // Removal of the interface entry from the fragment: back to the starting configuration.
        let entry = DataPath::parse(
            "/openconfig-interfaces:interfaces/interface[name='Ethernet1']",
        )
        .expect("chemin");
        let mut removal = Edition::new_value(ctx);
        removal
            .add(&entry, Some(OperationKind::Removal), None, None)
            .expect("retrait");
        apply_edition(&mut departure, &removal, DefaultOperation::Merge).expect("suppression");
        assert_eq!(departure, reference);
        // gNMI: the same removal is a `delete` of the entry's path, nothing else.
        let plan = PlanSet::from_edition(
            &removal,
            &OptionsProjection::new_items(GnmiOrigin::Openconfig),
        )
        .expect("plan");
        assert_eq!(plan.deletions.len(), 1);
        assert!(plan.updates.is_empty() && plan.replacements.is_empty());
        assert_eq!(
            plan.deletions[0].to_string(),
            "openconfig:/interfaces/interface[name=Ethernet1]"
        );
    }
}
