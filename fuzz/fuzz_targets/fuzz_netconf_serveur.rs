#![no_main]

use libfuzzer_sys::fuzz_target;
use nos_north::netconf_serveur::session::{LecteurTrames, VersionBase};

const TAILLE_MAX_ENTREE: usize = 1024 * 1024;
const LIMITE_MESSAGE: usize = 64 * 1024;

fn alimenter_fragmentee(data: &[u8], version: VersionBase, largeur: usize) {
    let mut lecteur = LecteurTrames::nouveau(version, LIMITE_MESSAGE);
    for morceau in data.chunks(largeur.max(1)) {
        if lecteur.alimenter(morceau).is_err() {
            break;
        }
    }
}

fn verifier(data: &[u8]) {
    let entree = &data[..data.len().min(TAILLE_MAX_ENTREE)];
    for version in [VersionBase::V1_0, VersionBase::V1_1] {
        let mut entier = LecteurTrames::nouveau(version, LIMITE_MESSAGE);
        let _ = entier.alimenter(entree);
        for largeur in [1, 2, 3, 7, 31, 128] {
            alimenter_fragmentee(entree, version, largeur);
        }
        let largeur_variable = entree.first().copied().map_or(1, usize::from).max(1);
        alimenter_fragmentee(entree, version, largeur_variable);
    }
}

fuzz_target!(|data: &[u8]| {
    verifier(data);
});

#[cfg(test)]
mod tests {
    use super::{LIMITE_MESSAGE, verifier};
    use nos_north::netconf_serveur::session::{LecteurTrames, VersionBase};

    #[test]
    fn lit_une_trame_valide_dans_les_deux_versions() {
        let mut v10 = LecteurTrames::nouveau(VersionBase::V1_0, LIMITE_MESSAGE);
        assert_eq!(v10.alimenter(b"<rpc/>]]>]]>"), Ok(vec![b"<rpc/>".to_vec()]));
        let mut v11 = LecteurTrames::nouveau(VersionBase::V1_1, LIMITE_MESSAGE);
        assert_eq!(v11.alimenter(b"\n#6\n<rpc/>\n##\n"), Ok(vec![b"<rpc/>".to_vec()]));
        verifier(b"octets incomplets");
    }
}
