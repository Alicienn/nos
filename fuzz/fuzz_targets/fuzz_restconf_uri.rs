#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use nos_north::restconf::donnees::analyser_uri;
use nos_north::restconf::requete::{GenreCible, MethodeHttp};
use nos_north::restconf::requete;
use nos_yang::contexte::{ConstructeurContexte, FormatSource};

const TAILLE_MAX: usize = 16 * 1024;
const SCHEMA: &str = r#"module fuzz-restconf {
  yang-version 1.1;
  namespace "urn:nos:fuzz:restconf";
  prefix fr;
  container config {
    leaf actif { type boolean; }
    list interface {
      key nom;
      leaf nom { type string; }
      leaf mtu { type uint16; }
    }
  }
}"#;

static CONTEXTE: OnceLock<Option<Arc<nos_yang::contexte::ContexteYang>>> = OnceLock::new();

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

fn verifier(data: &[u8]) {
    let Some(schema) = contexte() else {
        return;
    };
    let borne = &data[..data.len().min(TAILLE_MAX)];
    let uri = String::from_utf8_lossy(borne);
    let _ = analyser_uri(&uri, schema, None);
    let requete = uri.split_once('?').map_or("", |(_, query)| query);
    for methode in [
        MethodeHttp::Get,
        MethodeHttp::Head,
        MethodeHttp::Post,
        MethodeHttp::Put,
        MethodeHttp::Patch,
        MethodeHttp::Delete,
        MethodeHttp::Options,
    ] {
        for genre in [GenreCible::Donnees, GenreCible::Operation, GenreCible::Decouverte] {
            let _ = requete::analyser(requete, methode, genre);
        }
    }
}

fuzz_target!(|data: &[u8]| {
    verifier(data);
});

#[cfg(test)]
mod tests {
    use super::verifier;

    #[test]
    fn visite_uri_et_requetes_valides_et_invalides() {
        verifier(b"/restconf/data/fuzz-restconf:config?depth=2&content=config");
        verifier(b"/restconf/data/fuzz-restconf:config/interface=eth0?fields=nom;mtu");
        verifier(b"%%%\xff");
        assert!(super::contexte().is_some());
    }
}
