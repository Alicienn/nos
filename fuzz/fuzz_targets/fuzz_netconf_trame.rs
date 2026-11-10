#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_connect::netconf_transport::{DecodeurTrames, ModeTrames, encoder_trame};

fn verifier_mode(data: &[u8], mode: ModeTrames, largeur: usize) {
    let mut decodeur_entier = DecodeurTrames::nouveau(mode);
    let resultat_entier = decodeur_entier.pousser(data);

    let mut decodeur_fragmente = DecodeurTrames::nouveau(mode);
    let mut resultat_fragmente = Ok(Vec::new());
    for morceau in data.chunks(largeur) {
        match decodeur_fragmente.pousser(morceau) {
            Ok(mut recus) => {
                if let Ok(messages) = &mut resultat_fragmente {
                    messages.append(&mut recus);
                }
            }
            Err(erreur) => {
                resultat_fragmente = Err(erreur);
                break;
            }
        }
    }
    assert_eq!(resultat_entier, resultat_fragmente);
    let Ok(messages) = resultat_entier else {
        return;
    };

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
