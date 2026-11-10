#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames, encoder_trame};

fn verifier_mode(data: &[u8], mode: ModeTrames, largeur: usize) {
    let mut decodeur = DecodeurTrames::nouveau(mode);
    let mut messages = Vec::new();
    for morceau in data.chunks(largeur) {
        match decodeur.pousser(morceau) {
            Ok(mut recus) => messages.append(&mut recus),
            Err(_) => return,
        }
    }

    for message in messages {
        let trame = encoder_trame(&message, mode);
        let mut decodeur_retour = DecodeurTrames::nouveau(mode);
        let retour = decodeur_retour.pousser(&trame);
        assert!(retour.is_ok(), "une trame réencodée doit être décodable");
        let Ok(mut retour) = retour else {
            return;
        };
        assert_eq!(retour.len(), 1);
        assert_eq!(retour.pop().as_deref(), Some(message.as_slice()));
    }
}

fuzz_target!(|data: &[u8]| {
    let largeur = if data.len() >= 2 {
        (usize::from(data[0]) << 8 | usize::from(data[1])) % 64 + 1
    } else {
        1
    };
    verifier_mode(data, ModeTrames::FinDeMessage, largeur);
    verifier_mode(data, ModeTrames::Morceaux, largeur);
});
