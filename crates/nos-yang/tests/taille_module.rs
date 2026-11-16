//! Tests de taille maximale des modules YANG (NSO-DEVICE-SCHEMAS-04).

use nos_yang::contexte::{ConstructeurContexte, FormatSource};
use nos_yang::erreurs::ErreurYang;

const MIO: usize = 1024 * 1024;
const MAX_MODULE: usize = 64 * MIO;

fn module_de_taille(taille: usize) -> String {
    let prefixe = "module m { namespace \"urn:m\"; prefix m; leaf a { type string; description \"";
    let suffixe = "\"; } }\n";
    assert!(taille >= prefixe.len() + suffixe.len());
    let taille_description = taille - prefixe.len() - suffixe.len();
    let mut texte = String::with_capacity(taille);
    texte.push_str(prefixe);
    texte.extend(std::iter::repeat_n('x', taille_description));
    texte.push_str(suffixe);
    assert_eq!(texte.len(), taille);
    texte
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn tm_module_de_vingt_mio_accepte() {
    let texte = module_de_taille(20 * MIO);
    let contexte = ConstructeurContexte::nouveau()
        .ajouter_module_texte(&texte, FormatSource::Yang)
        .and_then(ConstructeurContexte::compiler);
    let contexte = contexte.expect("un module YANG valide de 20 Mio doit compiler");
    assert_eq!(
        contexte.noeud("/m:a").expect("nœud /m:a présent").nom(),
        "a"
    );
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn tm_module_au_dela_de_64_mio_refuse() {
    let texte = module_de_taille(MAX_MODULE + 1);
    let resultat = ConstructeurContexte::nouveau()
        .ajouter_module_texte(&texte, FormatSource::Yang)
        .and_then(ConstructeurContexte::compiler);
    match resultat {
        Err(ErreurYang::Syntaxe { message, .. }) => {
            assert!(
                message.contains("67108864"),
                "message sans plafond attendu : {message}"
            );
        }
        autre => panic!("Syntaxe avec le plafond de 67108864 octets attendue, obtenu {autre:?}"),
    }
}

// exigence: NSO-DEVICE-SCHEMAS-04
#[test]
fn tm_module_de_64_mio_exactement_accepte_ou_refuse_sans_panique() {
    let texte = module_de_taille(MAX_MODULE);
    let resultat = ConstructeurContexte::nouveau()
        .ajouter_module_texte(&texte, FormatSource::Yang)
        .and_then(ConstructeurContexte::compiler);
    match resultat {
        Ok(contexte) => assert_eq!(
            contexte.noeud("/m:a").expect("nœud /m:a présent").nom(),
            "a"
        ),
        Err(ErreurYang::Syntaxe { message, .. }) => assert!(
            !message.contains("67108864") && !message.contains("taille maximale"),
            "le module exact ne doit pas être refusé pour sa taille : {message}"
        ),
        Err(erreur) => assert!(
            !erreur.to_string().contains("taille maximale"),
            "le module exact ne doit pas être refusé pour sa taille : {erreur}"
        ),
    }
}
