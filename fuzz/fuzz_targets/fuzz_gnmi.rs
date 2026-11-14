#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_connect::gnmi::{
    CheminGnmi, ElementCheminGnmi, GenreMessageGnmi, MessageGnmi, MiseAJourGnmi, NotificationGnmi,
    OrigineGnmi, PrefixeGnmi, ValeurGnmi, decoder_message_gnmi, notifications_vers_arbre,
};
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const SCHEMA: &str = r#"module fuzz_gnmi {
  yang-version 1.1;
  namespace "urn:nos:fuzz:gnmi";
  prefix fg;

  container system {
    leaf hostname { type string; }
    leaf enabled { type boolean; }
    container config {
      leaf hostname { type string; }
      leaf domain-name { type string; }
    }
    list interface {
      key name;
      leaf name { type string; }
      container config {
        leaf name { type string; }
        leaf enabled { type boolean; }
        leaf mtu { type uint16; }
      }
    }
  }
}"#;

static CONTEXTE: OnceLock<Option<Arc<nos_yang::contexte::ContexteYang>>> = OnceLock::new();

// Messages protobuf valides et JSON_IETF imbriqués, conservés dans le fichier pour amorcer la
// couverture même lorsque le corpus de l'appelant est vide.
const GRAINES_PROTOBUF: &[(&[u8], GenreMessageGnmi)] = &[
    (&[], GenreMessageGnmi::ReponseCapacites),
    (&[], GenreMessageGnmi::ReponseLecture),
];
const GRAINES_JSON_IETF: &[&[u8]] = &[
    br#"{"hostname":"routeur","enabled":true}"#,
    br#"{"config":{"hostname":"edge-1","domain-name":"example.net"},"interface":[{"name":"Ethernet1","config":{"name":"Ethernet1","enabled":true,"mtu":1500}}]}"#,
];

fn contexte() -> Option<&'static Arc<nos_yang::contexte::ContexteYang>> {
    CONTEXTE
        .get_or_init(|| {
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(SCHEMA, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .map(Arc::new)
                .ok()
        })
        .as_ref()
}

fn decoder_protobuf(octets: &[u8], genre: GenreMessageGnmi) {
    let Ok(message) = decoder_message_gnmi(octets, genre) else {
        return;
    };
    if let MessageGnmi::ReponseLecture(notifications) = message
        && let Some(contexte) = contexte()
    {
        let _ = notifications_vers_arbre(contexte, &notifications);
    }
}

fn decoder_json_ietf(octets: &[u8]) {
    let Some(contexte) = contexte() else {
        return;
    };
    let chemin = CheminGnmi {
        origine: OrigineGnmi::Native,
        elements: vec![ElementCheminGnmi::nouveau("system")],
    };
    let notification = NotificationGnmi {
        prefixe: PrefixeGnmi::default(),
        mises_a_jour: vec![MiseAJourGnmi {
            chemin,
            valeur: ValeurGnmi::JsonIetf(octets.to_vec()),
        }],
        ..NotificationGnmi::default()
    };
    let _ = notifications_vers_arbre(contexte, &[notification]);
}

fuzz_target!(|data: &[u8]| {
    for (octets, genre) in GRAINES_PROTOBUF {
        decoder_protobuf(octets, *genre);
    }

    if let Some((&mode, reste)) = data.split_first() {
        let genres = [
            GenreMessageGnmi::ReponseCapacites,
            GenreMessageGnmi::RequeteLecture,
            GenreMessageGnmi::ReponseLecture,
            GenreMessageGnmi::RequeteEcriture,
            GenreMessageGnmi::ReponseEcriture,
        ];
        if mode & 1 == 0 {
            decoder_protobuf(reste, genres[usize::from(mode) % genres.len()]);
        } else {
            decoder_json_ietf(reste);
        }
    } else {
        decoder_json_ietf(data);
    }

    for graine in GRAINES_JSON_IETF {
        decoder_json_ietf(graine);
    }
});
