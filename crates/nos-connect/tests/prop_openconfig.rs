//! Propriétés (`proptest`) de la couche OpenConfig (WP514T, contrat WP501 section 2.3).
//!
//! Les schémas YANG sont inventés et minimaux (même texte que `tests/openconfig.rs`) : aucun modèle
//! OpenConfig n'est copié. Aucun fichier `proptest-regressions/` : un cas de régression trouvé
//! devient un test ordinaire.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::openconfig::{
    AdresseIpv4, FonctionCourante, Intention, IntentionBgp, IntentionInterface,
    IntentionRoutageStatique, IntentionVlan, SousInterface, VoisinBgp, appliquer_deviations,
    construire_fragment, inverser_deviations,
};
use nos_connect::profil::{
    ActionDeviation, DeviationOpenconfig, ParametresOpenconfig, ProfilEquipement,
};
use nos_data::validation::{OptionsValidation, valider};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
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

const PROFIL_J1: &str = "\
nom: exemple-oc
marque: exemple
modele: boite-oc
famille: boite
niveau_support: simulateur
reconnaissance:
  - \"urn:example:oc*\"
modules:
  depart: [\"oc-conf\"]
datastore_cible: running
filtres_lecture:
  - '<oc xmlns=\"urn:example:oc\"/>'
";

const TOUS_MODULES: [&str; 3] = [
    "openconfig-interfaces",
    "openconfig-vlan",
    "openconfig-network-instance",
];

fn contexte() -> Arc<ContexteYang> {
    static CTX: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    CTX.get_or_init(|| {
        let mut c = ConstructeurContexte::nouveau();
        for texte in [
            OC_INTERFACES,
            OC_IF_IP,
            OC_IF_ETHERNET,
            OC_VLAN,
            OC_NETWORK_INSTANCE,
        ] {
            c = match c.ajouter_module_texte(texte, FormatSource::Yang) {
                Ok(c) => c,
                Err(e) => panic!("module de test : {e}"),
            };
        }
        match c.compiler() {
            Ok(ctx) => Arc::new(ctx),
            Err(e) => panic!("schéma de test : {e}"),
        }
    })
    .clone()
}

fn profil(modules: &[&str], deviations: Vec<DeviationOpenconfig>) -> ProfilEquipement {
    let mut p = match ProfilEquipement::depuis_yaml(PROFIL_J1) {
        Ok(p) => p,
        Err(e) => panic!("profil de test : {e}"),
    };
    p.extensions.openconfig = Some(ParametresOpenconfig {
        modules: modules.iter().map(|m| (*m).to_owned()).collect(),
        deviations,
    });
    p
}

fn profil_complet() -> ProfilEquipement {
    profil(&TOUS_MODULES, Vec::new())
}

fn profil_natif() -> ProfilEquipement {
    match ProfilEquipement::depuis_yaml(PROFIL_J1) {
        Ok(p) => p,
        Err(e) => panic!("profil de test : {e}"),
    }
}

// ------------------------------------------------------------------ stratégies

fn nom_port() -> impl Strategy<Value = String> {
    "[A-Za-z][A-Za-z0-9/.-]{0,30}".prop_map(|s| s)
}

fn texte_libre() -> impl Strategy<Value = Option<String>> {
    prop::option::of("[A-Za-z0-9 ._-]{0,40}")
}

fn ipv4() -> impl Strategy<Value = Ipv4Addr> {
    any::<u32>().prop_map(Ipv4Addr::from)
}

fn ipv6() -> impl Strategy<Value = Ipv6Addr> {
    any::<u128>().prop_map(Ipv6Addr::from)
}

fn sous_interfaces() -> impl Strategy<Value = Vec<SousInterface>> {
    prop::collection::btree_map(
        0u32..1000,
        prop::option::of(
            (ipv4(), 1u8..=32).prop_map(|(adresse, longueur)| AdresseIpv4 { adresse, longueur }),
        ),
        0..4,
    )
    .prop_map(|m| {
        m.into_iter()
            .map(|(indice, adresse_ipv4)| SousInterface {
                indice,
                adresse_ipv4,
            })
            .collect()
    })
}

fn interface_valide() -> impl Strategy<Value = IntentionInterface> {
    (
        nom_port(),
        texte_libre(),
        any::<bool>(),
        prop::option::of(68u32..=65_535),
        sous_interfaces(),
    )
        .prop_map(
            |(nom, description, active, mtu, sous_interfaces)| IntentionInterface {
                nom,
                description,
                active,
                mtu,
                sous_interfaces,
            },
        )
}

fn vlan_valide() -> impl Strategy<Value = IntentionVlan> {
    (
        1u16..=4094,
        prop::option::of("[A-Za-z0-9_-]{1,40}"),
        prop::collection::btree_set(nom_port(), 1..4),
    )
        .prop_map(|(id, nom, ports)| IntentionVlan {
            id,
            nom,
            ports_acces: ports.into_iter().collect(),
        })
}

fn bgp_valide() -> impl Strategy<Value = IntentionBgp> {
    (
        1u32..=u32::MAX,
        ipv4(),
        prop::collection::btree_map(
            prop_oneof![ipv4().prop_map(IpAddr::V4), ipv6().prop_map(IpAddr::V6)],
            (1u32..=u32::MAX, texte_libre()),
            0..4,
        ),
    )
        .prop_map(|(as_local, id_routeur, voisins)| IntentionBgp {
            as_local,
            id_routeur,
            voisins: voisins
                .into_iter()
                .map(|(adresse, (as_distant, description))| VoisinBgp {
                    adresse,
                    as_distant,
                    description,
                })
                .collect(),
        })
}

fn route_valide() -> impl Strategy<Value = IntentionRoutageStatique> {
    prop_oneof![
        (ipv4(), 0u8..=32, ipv4()).prop_map(|(p, longueur, saut)| IntentionRoutageStatique {
            prefixe: IpAddr::V4(p),
            longueur,
            prochain_saut: IpAddr::V4(saut),
        }),
        (ipv6(), 0u8..=128, ipv6()).prop_map(|(p, longueur, saut)| IntentionRoutageStatique {
            prefixe: IpAddr::V6(p),
            longueur,
            prochain_saut: IpAddr::V6(saut),
        }),
    ]
}

fn intention_valide() -> impl Strategy<Value = Intention> {
    prop_oneof![
        interface_valide().prop_map(Intention::Interface),
        vlan_valide().prop_map(Intention::Vlan),
        bgp_valide().prop_map(Intention::Bgp),
        route_valide().prop_map(Intention::RouteStatique),
    ]
}

fn mtu_invalide() -> impl Strategy<Value = u32> {
    prop_oneof![0u32..68, 65_536u32..=u32::MAX]
}

fn intention_invalide() -> impl Strategy<Value = Intention> {
    prop_oneof![
        (interface_valide(), mtu_invalide()).prop_map(|(mut i, m)| {
            i.mtu = Some(m);
            Intention::Interface(i)
        }),
        (interface_valide()).prop_map(|mut i| {
            i.nom = String::new();
            Intention::Interface(i)
        }),
        (vlan_valide(), prop_oneof![Just(0u16), 4095u16..=u16::MAX]).prop_map(|(mut v, id)| {
            v.id = id;
            Intention::Vlan(v)
        }),
        (bgp_valide()).prop_map(|mut b| {
            b.as_local = 0;
            Intention::Bgp(b)
        }),
        (ipv4(), 33u8..=255, ipv4()).prop_map(|(p, longueur, saut)| {
            Intention::RouteStatique(IntentionRoutageStatique {
                prefixe: IpAddr::V4(p),
                longueur,
                prochain_saut: IpAddr::V4(saut),
            })
        }),
        (ipv6(), 129u8..=255, ipv6()).prop_map(|(p, longueur, saut)| {
            Intention::RouteStatique(IntentionRoutageStatique {
                prefixe: IpAddr::V6(p),
                longueur,
                prochain_saut: IpAddr::V6(saut),
            })
        }),
        (ipv4(), 0u8..=32, ipv6()).prop_map(|(p, longueur, saut)| {
            Intention::RouteStatique(IntentionRoutageStatique {
                prefixe: IpAddr::V4(p),
                longueur,
                prochain_saut: IpAddr::V6(saut),
            })
        }),
    ]
}

/// Intention valide ou non, avec les valeurs limites.
fn intention_quelconque() -> impl Strategy<Value = Intention> {
    prop_oneof![intention_valide(), intention_invalide()]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 48,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-PROD-5
    #[test]
    fn p01_propriete_intentions_valides(intention in intention_valide()) {
        let ctx = contexte();
        let p = profil_complet();
        prop_assert!(intention.valider().is_ok());
        let fragment = construire_fragment(&ctx, &p, &intention);
        prop_assert!(fragment.is_ok(), "{:?}", fragment);
        if let Ok(arbre) = fragment {
            prop_assert!(arbre.taille() > 0);
            prop_assert!(valider(&arbre, &OptionsValidation::default()).is_ok());
            // Pure et déterministe.
            let encore = construire_fragment(&ctx, &p, &intention);
            prop_assert_eq!(encore, Ok(arbre));
        }
    }

    // exigence: BRIEF-TEST-7
    #[test]
    fn p02_propriete_intentions_invalides(intention in intention_invalide(), natif in any::<bool>()) {
        let ctx = contexte();
        let p = if natif { profil_natif() } else { profil_complet() };
        let fonction = intention.fonction().nom().to_owned();
        // Jamais de panique ; une erreur typée qui nomme la fonction, avant même la prise en charge.
        let resultat = construire_fragment(&ctx, &p, &intention);
        match resultat {
            Err(ErreurConnexion::IntentionInvalide { fonction: f, champ, raison }) => {
                prop_assert_eq!(f, fonction);
                prop_assert!(!champ.is_empty());
                prop_assert!(!raison.is_empty());
            }
            autre => prop_assert!(false, "attendu IntentionInvalide : {:?}", autre),
        }
        let invalide = matches!(intention.valider(), Err(ErreurConnexion::IntentionInvalide { .. }));
        prop_assert!(invalide);
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn p03_construire_est_coherent_avec_valider(intention in intention_quelconque()) {
        let resultat = construire_fragment(&contexte(), &profil_complet(), &intention);
        prop_assert_eq!(resultat.is_ok(), intention.valider().is_ok());
    }

    // exigence: BRIEF-PROD-6
    #[test]
    fn p04_profil_natif_refuse_toute_intention_valide(intention in intention_valide()) {
        let resultat = construire_fragment(&contexte(), &profil_natif(), &intention);
        match resultat {
            Err(ErreurConnexion::FonctionNonSupportee { profil, fonction }) => {
                prop_assert_eq!(profil, "exemple-oc".to_owned());
                prop_assert_eq!(fonction, intention.fonction().nom().to_owned());
            }
            autre => prop_assert!(false, "attendu FonctionNonSupportee : {:?}", autre),
        }
    }

    // exigence: BRIEF-PROD-5
    #[test]
    fn p05_deplacer_puis_inverser_redonne_le_fragment(
        mut i in interface_valide(),
        mtu in 68u32..=65_535,
    ) {
        i.mtu = Some(mtu);
        let intention = Intention::Interface(i);
        let ctx = contexte();
        let deviations = vec![DeviationOpenconfig {
            fonction: FonctionCourante::Interfaces,
            chemin: "/interfaces/interface/config/mtu".to_owned(),
            action: ActionDeviation::Deplacer {
                vers: "/interfaces/interface/hardware-port/config/mtu".to_owned(),
            },
            explication: "écart inventé pour le test".to_owned(),
        }];
        let p = profil(&TOUS_MODULES, deviations);
        let standard = construire_fragment(&ctx, &profil_complet(), &intention);
        prop_assert!(standard.is_ok());
        if let Ok(standard) = standard {
            let deplace = appliquer_deviations(&p, FonctionCourante::Interfaces, standard.clone());
            prop_assert!(deplace.is_ok());
            if let Ok(deplace) = deplace {
                prop_assert!(deplace != standard);
                let inverse = inverser_deviations(&p, FonctionCourante::Interfaces, deplace);
                prop_assert_eq!(inverse, Ok(standard));
            }
        }
    }
}
