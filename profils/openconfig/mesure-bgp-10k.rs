// Mesure manuelle de la construction d'un fragment BGP à la limite de 10 000 voisins.
// Ce fichier est inclus par un petit projet Cargo temporaire qui dépend de `nos-connect`,
// `nos-data` et `nos-yang`. Il n'ajoute aucune dépendance au workspace.

use std::error::Error;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;

use nos_connect::openconfig::{Intention, IntentionBgp, VoisinBgp, construire_fragment};
use nos_connect::profil::{ParametresOpenconfig, ProfilEquipement};
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const SCHEMA_BGP: &str = r#"
module openconfig-network-instance {
 yang-version 1.1;
 namespace "urn:bench:ni";
 prefix ni;
 container network-instances {
  list network-instance {
   key "name";
   leaf name { type string; }
   container config { leaf name { type string; } leaf type { type string; } }
   container protocols {
    list protocol {
     key "identifier name";
     leaf identifier { type string; }
     leaf name { type string; }
     container config { leaf identifier { type string; } leaf name { type string; } }
     container bgp {
      container global { container config { leaf as { type uint32; } leaf router-id { type string; } } }
      container neighbors {
       list neighbor {
        key "neighbor-address";
        leaf neighbor-address { type string; }
        container config { leaf neighbor-address { type string; } leaf peer-as { type uint32; } leaf description { type string; } }
        container afi-safis { list afi-safi { key "afi-safi-name"; leaf afi-safi-name { type string; } container config { leaf afi-safi-name { type string; } leaf enabled { type boolean; } } } }
       }
      }
     }
    }
   }
  }
 }
}
"#;

fn main() -> Result<(), Box<dyn Error>> {
    let mut builder = ConstructeurContexte::nouveau();
    builder = builder.ajouter_module_texte(SCHEMA_BGP, FormatSource::Yang)?;
    let context = Arc::new(builder.compiler()?);
    let mut profile = ProfilEquipement::depuis_yaml(
        "nom: bench\nmarque: example\nmodele: test\nfamille: test\nniveau_support: simulateur\nreconnaissance: [\"urn:test\"]\nmodules: {depart: [\"test\"]}\ndatastore_cible: running\nfiltres_lecture: ['<x/>']\n",
    )?;
    profile.extensions.openconfig = Some(ParametresOpenconfig {
        modules: vec!["openconfig-network-instance".into()],
        deviations: vec![],
    });
    let voisins = (1..=10_000u32)
        .map(|n| VoisinBgp {
            adresse: IpAddr::V4(Ipv4Addr::from(0x0a00_0000u32 + n)),
            as_distant: 65002,
            description: None,
        })
        .collect();
    let intention = Intention::Bgp(IntentionBgp {
        as_local: 65001,
        id_routeur: Ipv4Addr::new(1, 1, 1, 1),
        voisins,
    });

    for execution in 1..=2 {
        let debut = Instant::now();
        let arbre = construire_fragment(&context, &profile, &intention)?;
        println!(
            "run={execution} neighbors=10000 nodes={} elapsed_ms={}",
            arbre.taille(),
            debut.elapsed().as_millis()
        );
    }
    Ok(())
}
