//! Tests d'acceptation (WP116T) : format sur disque de `nos_store::format` (version 1).
//!
//! Les tests suivent le contrat accepté (`contrats/nos-store/store.md`, §4 : format octet par octet).
//! Le module YANG est inventé pour ces tests.
//!
//! Là où la spec WP116T et le contrat divergent, le test suit le contrat :
//! - le contrat n'expose pas d'ajout direct d'une entrée au journal d'un `Magasin` ; l'ajout d'une
//!   entrée reçue (chemin prévu pour Raft) est `EtatApplique::appliquer`, qui rend `Corrompu` pour
//!   un index différent de `dernier + 1` (trou, rejeu ou index 0), l'état restant inchangé ;
//! - le premier index vaut 1 ; `Magasin::dernier_commit` rend `None` (et non 0) pour un journal vide ;
//! - le contrat n'a pas de variante « index inattendu » ni de variante « version inconnue » séparée
//!   de `FormatInconnu { trouvee, attendue }`.
//!
//! Non couvert ici (le contrat n'offre pas de moyen de l'observer par l'API publique) : la valeur
//! `L = u32::MAX` acceptée (il faudrait écrire 4 Gio), l'état « à rouvrir » après une erreur
//! d'entrée-sortie (il faut une injection de panne), la version de format de la table `meta`.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_store::erreurs::ErreurStockage;
use nos_store::format::{
    ChangementEnregistre, CommitEnregistre, ETIQUETTE_EMPREINTE, EntreeJournal, EtatApplique,
    FournisseurSchemas, VERSION_FORMAT, decoder_arbre, decoder_config, decoder_entree,
    decoder_resume, encoder_arbre, encoder_config, encoder_entree, somme_controle,
};
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, EmpreinteSchema, FormatSource};
use proptest::prelude::*;

const T_STORE: &str = r#"
module t-store {
  yang-version 1.1; namespace "urn:nos:test:store"; prefix ts;
  container systeme {
    leaf nom-hote { type string; }
    leaf actif { type boolean; }
    container ntp { presence "ntp actif"; leaf serveur { type string; } }
  }
  list interface {
    key nom;
    leaf nom { type string; }
    leaf mtu { type uint16; }
    leaf boucle { type empty; }
    leaf-list groupes { type string; ordered-by user; }
    leaf-list etiquettes { type string; }
  }
}
"#;

const T_AUTRE: &str = r#"
module t-autre {
  yang-version 1.1; namespace "urn:nos:test:autre"; prefix tx;
  container extra { leaf valeur { type string; } }
}
"#;

fn reussi<T, E: Debug>(r: Result<T, E>, quoi: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{quoi} : {e:?}"),
    }
}

fn erreur<T: Debug, E>(r: Result<T, E>, quoi: &str) -> E {
    match r {
        Err(e) => e,
        Ok(v) => panic!("{quoi} : succès inattendu ({v:?})"),
    }
}

fn ctx() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        Arc::new(reussi(b.compiler(), "compilation de t-store"))
    }))
}

/// Contexte d'empreinte différente de `ctx()`.
fn ctx_autre() -> Arc<ContexteYang> {
    static C: OnceLock<Arc<ContexteYang>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = reussi(
            ConstructeurContexte::nouveau().ajouter_module_texte(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        let b = reussi(
            b.ajouter_module_texte(T_AUTRE, FormatSource::Yang),
            "module t-autre",
        );
        Arc::new(reussi(b.compiler(), "compilation de t-store + t-autre"))
    }))
}

/// Fournisseur qui ne connaît aucun schéma.
struct Aucun;

impl FournisseurSchemas for Aucun {
    fn schema(&self, _empreinte: EmpreinteSchema) -> Option<Arc<ContexteYang>> {
        None
    }
}

fn id(texte: &str) -> IdEquipement {
    reussi(IdEquipement::nouveau(texte), "identifiant d'équipement")
}

fn arbre(noeuds: &[(&str, Option<&str>)]) -> ArbreDonnees {
    let mut a = ArbreDonnees::nouveau(ctx());
    for (chemin, valeur) in noeuds {
        let c = reussi(CheminDonnees::analyser(chemin), chemin);
        match valeur {
            Some(texte) => reussi(a.definir_texte(&c, texte), chemin),
            None => {
                let _ = reussi(a.creer(&c), chemin);
            }
        }
    }
    a
}

fn vide() -> ArbreDonnees {
    ArbreDonnees::nouveau(ctx())
}

/// Arbre avec conteneur à présence, liste à clé, leaf-list `ordered-by user`, leaf-list système,
/// feuille `empty`.
fn arbre_riche() -> ArbreDonnees {
    arbre(&[
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:systeme/actif", Some("true")),
        ("/t-store:systeme/ntp", None),
        ("/t-store:interface[nom='eth0']/mtu", Some("1500")),
        ("/t-store:interface[nom='eth1']/boucle", None),
        ("/t-store:interface[nom='eth1']/groupes[.='b']", None),
        ("/t-store:interface[nom='eth1']/groupes[.='a']", None),
        ("/t-store:interface[nom='eth1']/etiquettes[.='z']", None),
        ("/t-store:interface[nom='eth1']/etiquettes[.='y']", None),
    ])
}

fn fiche_de(equipement: &str) -> Vec<u8> {
    format!("fiche-{equipement}").into_bytes()
}

fn config_enregistree(
    equipement: &str,
    base: Option<u64>,
    ancien: &ArbreDonnees,
    nouveau: &ArbreDonnees,
) -> ChangementEnregistre {
    ChangementEnregistre::Config {
        equipement: id(equipement),
        base: base.map(NumeroCommit),
        empreinte_schema: ctx().empreinte(),
        difference: reussi(diff(ancien, nouveau), "différence"),
    }
}

fn fiche_enregistree(equipement: &str, fiche: Option<Vec<u8>>) -> ChangementEnregistre {
    ChangementEnregistre::Fiche {
        equipement: id(equipement),
        fiche,
    }
}

fn entree(index: u64, changements: Vec<ChangementEnregistre>) -> EntreeJournal {
    EntreeJournal {
        index,
        terme: 0,
        commit: CommitEnregistre {
            auteur: "ann".to_owned(),
            message: "m".to_owned(),
            horodatage: Horodatage(1000),
            changements,
        },
    }
}

/// Entrée avec une fiche et une config, ordre d'application fixé.
fn entree_riche() -> EntreeJournal {
    entree(
        3,
        vec![
            fiche_enregistree("r2", Some(vec![1, 2, 3])),
            config_enregistree("r1", Some(2), &vide(), &arbre_riche()),
            fiche_enregistree("r1", None),
        ],
    )
}

fn encoder(e: &EntreeJournal) -> Vec<u8> {
    reussi(encoder_entree(e), "encodage d'une entrée")
}

fn decoder(octets: &[u8]) -> Result<EntreeJournal, ErreurStockage> {
    decoder_entree(octets, &ctx())
}

fn refaire_crc(octets: &mut [u8]) {
    let n = octets.len();
    let crc = somme_controle(&octets[..n - 4]);
    octets[n - 4..].copy_from_slice(&crc.to_le_bytes());
}

fn pousse_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn pousse_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn pousse_texte(v: &mut Vec<u8>, t: &str) {
    pousse_u32(v, t.len() as u32);
    v.extend_from_slice(t.as_bytes());
}

/// Octets attendus d'une entrée ne contenant qu'un changement `Fiche` (contrat §4.2, §4.3), avec la
/// position des champs utiles aux tests de corruption.
struct Attendu {
    octets: Vec<u8>,
    decalage_terme: usize,
    decalage_auteur: usize,
    decalage_equipement_entete: usize,
    decalage_balise: usize,
    decalage_option: usize,
    decalage_longueur_fiche: usize,
}

fn attendu_fiche() -> Attendu {
    let mut corps = Vec::new();
    pousse_u64(&mut corps, 7); // index
    let decalage_terme = 6 + corps.len();
    pousse_u64(&mut corps, 0); // terme
    let decalage_auteur = 6 + corps.len() + 4;
    pousse_texte(&mut corps, "ann"); // auteur
    pousse_texte(&mut corps, "m"); // message
    pousse_u64(&mut corps, 1000); // horodatage
    pousse_u32(&mut corps, 1); // equipements : un élément
    let decalage_equipement_entete = 6 + corps.len() + 4;
    pousse_texte(&mut corps, "r1");
    pousse_u32(&mut corps, 1); // changements : un élément
    let decalage_balise = 6 + corps.len();
    corps.push(0x02); // Fiche
    pousse_texte(&mut corps, "r1");
    let decalage_option = 6 + corps.len();
    corps.push(1); // fiche présente
    let decalage_longueur_fiche = 6 + corps.len();
    pousse_u32(&mut corps, 2);
    corps.extend_from_slice(&[9, 8]);
    let mut octets = Vec::new();
    octets.extend_from_slice(&1u16.to_le_bytes());
    pousse_u32(&mut octets, corps.len() as u32);
    octets.extend_from_slice(&corps);
    let crc = somme_controle(&octets);
    pousse_u32(&mut octets, crc);
    Attendu {
        octets,
        decalage_terme,
        decalage_auteur,
        decalage_equipement_entete,
        decalage_balise,
        decalage_option,
        decalage_longueur_fiche,
    }
}

fn entree_fiche_attendue() -> EntreeJournal {
    entree(7, vec![fiche_enregistree("r1", Some(vec![9, 8]))])
}

fn est_corrompu(e: &ErreurStockage) -> bool {
    matches!(e, ErreurStockage::Corrompu { .. })
}

// exigence: BRIEF-TECH-8
#[test]
fn format_somme_de_controle_vecteurs() {
    // CRC-32 ISO-HDLC (zlib), contrat §4.2.
    assert_eq!(somme_controle(b"123456789"), 0xCBF4_3926);
    assert_eq!(somme_controle(b"a"), 0xE8B7_BE43);
    assert_eq!(somme_controle(b""), 0);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_octets_exacts_version_1() {
    assert_eq!(VERSION_FORMAT, 1);
    assert_eq!(ETIQUETTE_EMPREINTE, "nos-yang-empreinte-v1");
    let attendu = attendu_fiche();
    let octets = encoder(&entree_fiche_attendue());
    assert_eq!(octets, attendu.octets);
    // L'encadrement se vérifie aussi champ par champ.
    let n = octets.len();
    assert_eq!(
        u32::from_le_bytes([octets[2], octets[3], octets[4], octets[5]]) as usize,
        n - 10
    );
    assert_eq!(
        u32::from_le_bytes([octets[n - 4], octets[n - 3], octets[n - 2], octets[n - 1]]),
        somme_controle(&octets[..n - 4])
    );
    // Et le décodage rend l'entrée d'origine.
    assert_eq!(
        reussi(decoder(&octets), "décodage"),
        entree_fiche_attendue()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_encodage_deterministe() {
    let e = entree_riche();
    assert_eq!(encoder(&e), encoder(&e));
    // Deux arbres égaux construits dans un ordre d'insertion différent (enfants d'un conteneur,
    // entrées d'une liste `ordered-by system`, leaf-list système).
    let x = arbre(&[
        ("/t-store:systeme/actif", Some("true")),
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:interface[nom='b']/mtu", Some("1")),
        ("/t-store:interface[nom='a']/mtu", Some("2")),
        ("/t-store:interface[nom='a']/etiquettes[.='z']", None),
        ("/t-store:interface[nom='a']/etiquettes[.='y']", None),
    ]);
    let y = arbre(&[
        ("/t-store:interface[nom='a']/etiquettes[.='y']", None),
        ("/t-store:interface[nom='a']/etiquettes[.='z']", None),
        ("/t-store:interface[nom='a']/mtu", Some("2")),
        ("/t-store:interface[nom='b']/mtu", Some("1")),
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:systeme/actif", Some("true")),
    ]);
    assert!(x == y, "les deux arbres sont égaux");
    assert_eq!(
        reussi(encoder_arbre(&x), "arbre x"),
        reussi(encoder_arbre(&y), "arbre y")
    );
    let ex = entree(1, vec![config_enregistree("r1", None, &vide(), &x)]);
    let ey = entree(1, vec![config_enregistree("r1", None, &vide(), &y)]);
    assert_eq!(encoder(&ex), encoder(&ey));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_ordre_significatif_ecrit_tel_quel() {
    // L'ordre des changements d'une entrée est écrit tel quel (M5) : octets différents.
    let ab = entree(
        1,
        vec![
            fiche_enregistree("r1", Some(vec![1])),
            fiche_enregistree("r2", Some(vec![2])),
        ],
    );
    let ba = entree(
        1,
        vec![
            fiche_enregistree("r2", Some(vec![2])),
            fiche_enregistree("r1", Some(vec![1])),
        ],
    );
    let (oab, oba) = (encoder(&ab), encoder(&ba));
    assert_ne!(oab, oba);
    assert_eq!(reussi(decoder(&oab), "décodage ab"), ab);
    assert_eq!(reussi(decoder(&oba), "décodage ba"), ba);
    // L'ordre d'une leaf-list `ordered-by user` est conservé par l'encodage d'un arbre.
    let ab = arbre(&[
        ("/t-store:interface[nom='e']/groupes[.='a']", None),
        ("/t-store:interface[nom='e']/groupes[.='b']", None),
    ]);
    let ba = arbre(&[
        ("/t-store:interface[nom='e']/groupes[.='b']", None),
        ("/t-store:interface[nom='e']/groupes[.='a']", None),
    ]);
    let (oab, oba) = (
        reussi(encoder_arbre(&ab), "ab"),
        reussi(encoder_arbre(&ba), "ba"),
    );
    assert_ne!(oab, oba);
    assert!(reussi(decoder_arbre(&oab, &ctx()), "décodage ab") == ab);
    assert!(reussi(decoder_arbre(&oba, &ctx()), "décodage ba") == ba);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_aller_retour() {
    let e = entree_riche();
    let octets = encoder(&e);
    let decodee = reussi(decoder(&octets), "décodage");
    assert_eq!(decodee, e);
    // Décoder puis ré-encoder redonne les mêmes octets (M5).
    assert_eq!(encoder(&decodee), octets);
    // Les changements sont rendus dans l'ordre d'écriture.
    assert_eq!(decodee.commit.changements.len(), 3);
    assert_eq!(decodee.commit.changements[0].equipement(), &id("r2"));
    assert_eq!(decodee.commit.changements[1].equipement(), &id("r1"));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_arbre_aller_retour() {
    let a = arbre_riche();
    let octets = reussi(encoder_arbre(&a), "encodage");
    let b = reussi(decoder_arbre(&octets, &ctx()), "décodage");
    assert!(a == b, "l'arbre relu doit être égal à l'arbre écrit");
    assert_eq!(reussi(encoder_arbre(&b), "ré-encodage"), octets);
    // Arbre vide.
    let octets_vide = reussi(encoder_arbre(&vide()), "encodage de l'arbre vide");
    assert!(
        reussi(
            decoder_arbre(&octets_vide, &ctx()),
            "décodage de l'arbre vide"
        ) == vide()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_arbre_octets_tronques() {
    let octets = reussi(encoder_arbre(&arbre_riche()), "encodage");
    for n in 0..octets.len() {
        let r = decoder_arbre(&octets[..n], &ctx());
        assert!(
            r.is_err(),
            "le préfixe de {n} octets sur {} doit être refusé",
            octets.len()
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn format_config_aller_retour_et_octets() {
    let a = arbre_riche();
    let empreinte = ctx().empreinte();
    let octets = reussi(encoder_config(NumeroCommit(42), empreinte, &a), "encodage");
    // Encadrement (§4.2) et début du corps (§4.7) : version u64, étiquette, 32 octets d'empreinte.
    assert_eq!(&octets[0..2], &VERSION_FORMAT.to_le_bytes());
    let n = octets.len();
    assert_eq!(
        u32::from_le_bytes([octets[2], octets[3], octets[4], octets[5]]) as usize,
        n - 10
    );
    assert_eq!(&octets[6..14], &42u64.to_le_bytes());
    let etiquette = ETIQUETTE_EMPREINTE.as_bytes();
    assert_eq!(&octets[14..18], &(etiquette.len() as u32).to_le_bytes());
    assert_eq!(&octets[18..18 + etiquette.len()], etiquette);
    let debut = 18 + etiquette.len();
    assert_eq!(&octets[debut..debut + 32], &empreinte.octets());
    assert_eq!(
        u32::from_le_bytes([octets[n - 4], octets[n - 3], octets[n - 2], octets[n - 1]]),
        somme_controle(&octets[..n - 4])
    );
    // Aller-retour.
    let config = reussi(decoder_config(&id("r1"), &octets, &ctx()), "décodage");
    assert_eq!(config.version, NumeroCommit(42));
    assert_eq!(config.empreinte_schema, empreinte);
    assert!(config.arbre == a);
    // Schéma d'empreinte différente.
    let e = erreur(
        decoder_config(&id("r1"), &octets, &ctx_autre()),
        "autre schéma",
    );
    match e {
        ErreurStockage::SchemaIncompatible {
            equipement,
            enregistree,
            demandee,
        } => {
            assert_eq!(equipement, id("r1"));
            assert_eq!(enregistree, empreinte);
            assert_eq!(demandee, ctx_autre().empreinte());
        }
        autre => panic!("SchemaIncompatible attendu, obtenu : {autre:?}"),
    }
    // Un octet altéré est détecté.
    let mut abime = octets.clone();
    abime[20] ^= 0x01;
    assert!(decoder_config(&id("r1"), &abime, &ctx()).is_err());
    // Préfixes stricts refusés.
    for n in 0..octets.len() {
        assert!(
            decoder_config(&id("r1"), &octets[..n], &ctx()).is_err(),
            "préfixe {n}"
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn format_version_en_tete() {
    let octets = encoder(&entree_riche());
    assert_eq!(&octets[0..2], &VERSION_FORMAT.to_le_bytes());
    assert_eq!(&octets[0..2], &[1u8, 0u8]);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_version_inconnue() {
    let octets = encoder(&entree_riche());
    let inconnue = VERSION_FORMAT + 1;
    // Version remplacée, somme de contrôle périmée : la version est contrôlée avant le CRC (§4.2).
    let mut v = octets.clone();
    v[0..2].copy_from_slice(&inconnue.to_le_bytes());
    for essai in [v.clone(), {
        let mut w = v.clone();
        refaire_crc(&mut w);
        w
    }] {
        match erreur(decoder(&essai), "version inconnue") {
            ErreurStockage::FormatInconnu { trouvee, attendue } => {
                assert_eq!(trouvee, inconnue);
                assert_eq!(attendue, VERSION_FORMAT);
            }
            autre => panic!("FormatInconnu attendu, obtenu : {autre:?}"),
        }
    }
    // La version est aussi contrôlée avant la longueur (ordre des contrôles du contrat).
    let mut tronque = v;
    tronque.truncate(tronque.len() - 3);
    assert!(matches!(
        erreur(decoder(&tronque), "version inconnue, octets tronqués"),
        ErreurStockage::FormatInconnu { .. }
    ));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_octets_tronques() {
    let octets = encoder(&entree_riche());
    for n in 0..octets.len() {
        let e = erreur(decoder(&octets[..n]), "préfixe strict");
        assert!(est_corrompu(&e), "préfixe de {n} octets : {e:?}");
        assert!(
            decoder_resume(&octets[..n]).is_err(),
            "résumé du préfixe de {n} octets"
        );
    }
    // Octets en trop : refusés aussi (la longueur doit coller exactement).
    let mut plus = octets.clone();
    plus.push(0);
    assert!(est_corrompu(&erreur(decoder(&plus), "octet en trop")));
    // Moins de 10 octets : `Corrompu`, même avec une version inconnue.
    let e = erreur(decoder(&[0xFF; 9]), "9 octets");
    assert!(est_corrompu(&e), "obtenu : {e:?}");
}

// exigence: BRIEF-TECH-8
#[test]
fn format_octet_altere_detecte() {
    let octets = encoder(&entree_riche());
    for i in 0..octets.len() {
        let mut abime = octets.clone();
        abime[i] ^= 0x01;
        assert!(
            decoder(&abime).is_err(),
            "l'altération de l'octet {i} doit être détectée"
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn format_champs_incoherents_refuses() {
    let a = attendu_fiche();
    // terme différent de 0 (J1).
    let mut o = a.octets.clone();
    o[a.decalage_terme] = 1;
    refaire_crc(&mut o);
    assert!(est_corrompu(&erreur(decoder(&o), "terme 1")));
    // Liste des équipements de l'en-tête différente de celle des changements.
    let mut o = a.octets.clone();
    o[a.decalage_equipement_entete + 1] = b'2';
    refaire_crc(&mut o);
    assert!(est_corrompu(&erreur(decoder(&o), "en-tête incohérent")));
    // Balise de changement inconnue.
    let mut o = a.octets.clone();
    o[a.decalage_balise] = 0x03;
    refaire_crc(&mut o);
    assert!(est_corrompu(&erreur(decoder(&o), "balise inconnue")));
    // `option` qui ne vaut ni 0 ni 1.
    let mut o = a.octets.clone();
    o[a.decalage_option] = 2;
    refaire_crc(&mut o);
    assert!(est_corrompu(&erreur(decoder(&o), "option invalide")));
    // Texte qui n'est pas de l'UTF-8.
    let mut o = a.octets.clone();
    o[a.decalage_auteur] = 0xFF;
    refaire_crc(&mut o);
    assert!(est_corrompu(&erreur(decoder(&o), "UTF-8 invalide")));
    // Longueur de champ supérieure aux octets restants : refusée sans allocation.
    let mut o = a.octets.clone();
    o[a.decalage_longueur_fiche..a.decalage_longueur_fiche + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    refaire_crc(&mut o);
    assert!(est_corrompu(&erreur(decoder(&o), "longueur démesurée")));
    // Le résumé applique les mêmes contrôles d'encadrement.
    let mut o = a.octets.clone();
    o[a.decalage_terme] = 1;
    refaire_crc(&mut o);
    assert!(decoder_resume(&o).is_err());
}

// exigence: BRIEF-TECH-8
#[test]
fn format_etiquette_empreinte_inconnue_refusee() {
    let e = entree(
        1,
        vec![config_enregistree("r1", None, &vide(), &arbre_riche())],
    );
    let mut octets = encoder(&e);
    let etiquette = ETIQUETTE_EMPREINTE.as_bytes();
    let position = octets
        .windows(etiquette.len())
        .position(|w| w == etiquette)
        .unwrap_or_else(|| panic!("l'étiquette d'empreinte doit être écrite avec l'empreinte"));
    octets[position + etiquette.len() - 1] = b'2';
    refaire_crc(&mut octets);
    let erreur = erreur(decoder(&octets), "étiquette inconnue");
    assert!(est_corrompu(&erreur), "obtenu : {erreur:?}");
}

// exigence: BRIEF-TECH-8
#[test]
fn format_encodeur_refuse_entree_incoherente() {
    // terme différent de 0.
    let mut e = entree_fiche_attendue();
    e.terme = 1;
    assert!(est_corrompu(&erreur(encoder_entree(&e), "terme 1")));
    // Empreinte écrite différente de celle de la différence.
    let mut e = entree(
        1,
        vec![ChangementEnregistre::Config {
            equipement: id("r1"),
            base: None,
            empreinte_schema: ctx_autre().empreinte(),
            difference: reussi(diff(&vide(), &arbre_riche()), "différence"),
        }],
    );
    assert!(est_corrompu(&erreur(
        encoder_entree(&e),
        "empreinte incohérente"
    )));
    e.commit.changements.clear();
    // Une entrée sans changement est valide (un commit vide est enregistré).
    let octets = encoder(&e);
    assert_eq!(reussi(decoder(&octets), "décodage"), e);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_borne_u32_fiche_hors_borne() {
    if usize::BITS < 64 {
        return;
    }
    // Un champ `octets` de `u32::MAX + 1` octets dépasse la borne (§4.1) : `EspaceInsuffisant`,
    // jamais une troncature ni un `panic!`.
    let enorme = vec![0u8; (u32::MAX as usize) + 1];
    let e = entree(1, vec![fiche_enregistree("r1", Some(enorme))]);
    let erreur = erreur(encoder_entree(&e), "fiche hors borne");
    assert!(
        matches!(erreur, ErreurStockage::EspaceInsuffisant { .. }),
        "obtenu : {erreur:?}"
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_schema_absent() {
    let e = entree(
        1,
        vec![config_enregistree("r1", None, &vide(), &arbre_riche())],
    );
    let octets = encoder(&e);
    match erreur(decoder_entree(&octets, &Aucun), "aucun schéma connu") {
        ErreurStockage::SchemaAbsent { empreinte } => assert_eq!(empreinte, ctx().empreinte()),
        autre => panic!("SchemaAbsent attendu, obtenu : {autre:?}"),
    }
    // Une entrée de fiches seules n'a pas besoin de schéma.
    let octets = encoder(&entree_fiche_attendue());
    assert_eq!(
        reussi(decoder_entree(&octets, &Aucun), "décodage"),
        entree_fiche_attendue()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_resume_sans_schema() {
    let e = entree(
        9,
        vec![
            config_enregistree("r2", None, &vide(), &arbre_riche()),
            fiche_enregistree("r2", Some(vec![1])),
            fiche_enregistree("r1", None),
        ],
    );
    let resume = reussi(decoder_resume(&encoder(&e)), "résumé");
    assert_eq!(resume.numero, NumeroCommit(9));
    assert_eq!(resume.auteur, "ann");
    assert_eq!(resume.message, "m");
    assert_eq!(resume.horodatage, Horodatage(1000));
    // Équipements touchés : triés par octets, sans doublon.
    assert_eq!(resume.equipements, vec![id("r1"), id("r2")]);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_index_premier_est_un() {
    // Première écriture validée dans une base neuve : commit 1.
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    assert_eq!(reussi(m.dernier_commit(), "dernier_commit"), None);
    let numero = reussi(
        m.valider_commit(NouveauCommit {
            auteur: "ann".to_owned(),
            message: "premier".to_owned(),
            horodatage: Horodatage(1),
            changements: vec![ChangementEquipement::Fiche {
                equipement: id("r1"),
                fiche: Some(vec![1]),
            }],
        }),
        "premier commit",
    );
    assert_eq!(numero, NumeroCommit(1));
    assert_eq!(
        reussi(m.dernier_commit(), "dernier_commit"),
        Some(NumeroCommit(1))
    );
    // Le rejeu commence à 1 : l'index 0 est refusé, l'index 1 accepté.
    let mut etat = EtatApplique::vide();
    assert_eq!(etat.dernier_index(), 0);
    let e = erreur(
        etat.appliquer(
            &entree(0, vec![fiche_enregistree("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 0",
    );
    assert!(est_corrompu(&e), "obtenu : {e:?}");
    assert_eq!(etat.dernier_index(), 0);
    assert!(etat.fiches().is_empty());
    reussi(
        etat.appliquer(
            &entree(1, vec![fiche_enregistree("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 1",
    );
    assert_eq!(etat.dernier_index(), 1);
    assert_eq!(etat.fiches().get(&id("r1")), Some(&vec![1u8]));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_index_avec_trou_refuse() {
    let mut etat = EtatApplique::vide();
    reussi(
        etat.appliquer(
            &entree(1, vec![fiche_enregistree("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 1",
    );
    // Index `dernier + 2` : refusé, état inchangé.
    let trou = entree(
        3,
        vec![
            fiche_enregistree("r1", Some(vec![7])),
            fiche_enregistree("r2", Some(vec![8])),
        ],
    );
    let e = erreur(etat.appliquer(&trou, &ctx()), "index avec un trou");
    assert!(est_corrompu(&e), "obtenu : {e:?}");
    assert_eq!(etat.dernier_index(), 1);
    assert_eq!(etat.fiches().len(), 1);
    assert_eq!(etat.fiches().get(&id("r1")), Some(&vec![1u8]));
    // L'entrée attendue est toujours acceptée ensuite.
    reussi(
        etat.appliquer(
            &entree(2, vec![fiche_enregistree("r2", Some(vec![2]))]),
            &ctx(),
        ),
        "index 2",
    );
    assert_eq!(etat.dernier_index(), 2);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_index_rejoue_refuse() {
    let mut etat = EtatApplique::vide();
    reussi(
        etat.appliquer(
            &entree(1, vec![fiche_enregistree("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 1",
    );
    reussi(
        etat.appliquer(
            &entree(2, vec![fiche_enregistree("r2", Some(vec![2]))]),
            &ctx(),
        ),
        "index 2",
    );
    // L'entrée d'index `dernier` de nouveau, avec un contenu différent : refusée, état inchangé.
    let e = erreur(
        etat.appliquer(
            &entree(2, vec![fiche_enregistree("r2", Some(vec![99]))]),
            &ctx(),
        ),
        "index rejoué",
    );
    assert!(est_corrompu(&e), "obtenu : {e:?}");
    // Un index plus ancien aussi.
    let e = erreur(
        etat.appliquer(
            &entree(1, vec![fiche_enregistree("r1", Some(vec![99]))]),
            &ctx(),
        ),
        "index ancien",
    );
    assert!(est_corrompu(&e), "obtenu : {e:?}");
    assert_eq!(etat.dernier_index(), 2);
    assert_eq!(etat.fiches().get(&id("r1")), Some(&vec![1u8]));
    assert_eq!(etat.fiches().get(&id("r2")), Some(&vec![2u8]));
}

fn nouveau_commit(changements: Vec<ChangementEquipement>, n: u64) -> NouveauCommit {
    NouveauCommit {
        auteur: "ann".to_owned(),
        message: format!("commit {n}"),
        horodatage: Horodatage(1000 + n),
        changements,
    }
}

fn initiaux(equipement: &str, config: &ArbreDonnees) -> Vec<ChangementEquipement> {
    vec![
        ChangementEquipement::Fiche {
            equipement: id(equipement),
            fiche: Some(fiche_de(equipement)),
        },
        ChangementEquipement::Config {
            equipement: id(equipement),
            base: None,
            difference: reussi(diff(&vide(), config), "différence initiale"),
        },
    ]
}

fn suite(
    equipement: &str,
    base: u64,
    ancien: &ArbreDonnees,
    nouveau: &ArbreDonnees,
) -> Vec<ChangementEquipement> {
    vec![ChangementEquipement::Config {
        equipement: id(equipement),
        base: Some(NumeroCommit(base)),
        difference: reussi(diff(ancien, nouveau), "différence"),
    }]
}

/// Rejoue `commits` (numérotés à partir de 1) dans un état vide, en passant par les octets.
fn rejouer(commits: &[NouveauCommit]) -> EtatApplique {
    let mut etat = EtatApplique::vide();
    for (i, c) in commits.iter().enumerate() {
        let e = EntreeJournal {
            index: i as u64 + 1,
            terme: 0,
            commit: CommitEnregistre::depuis_commit(c),
        };
        let octets = encoder(&e);
        let relue = reussi(decoder(&octets), "décodage d'une entrée du journal");
        assert_eq!(relue, e);
        reussi(etat.appliquer(&relue, &ctx()), "application d'une entrée");
    }
    etat
}

fn comparer(etat: &EtatApplique, m: &Magasin, equipements: &[String]) {
    assert_eq!(
        etat.dernier_index(),
        reussi(m.dernier_commit(), "dernier_commit").map_or(0, |n| n.0),
        "dernier index"
    );
    assert_eq!(
        etat.configs().len(),
        reussi(m.equipements(), "equipements").len()
    );
    for nom in equipements {
        let i = id(nom);
        let lue = reussi(m.lire_config(&i, &ctx()), "lecture de la config");
        match (etat.configs().get(&i), lue) {
            (None, None) => {}
            (Some(rejouee), Some(stockee)) => {
                assert!(rejouee.arbre == stockee.arbre, "config de {nom} différente");
                assert_eq!(rejouee.version, stockee.version, "version de {nom}");
                assert_eq!(rejouee.empreinte_schema, stockee.empreinte_schema);
            }
            _ => panic!("config de {nom} présente d'un seul côté"),
        }
        assert_eq!(
            etat.fiches().get(&i).cloned(),
            reussi(m.lire_fiche(&i), "lecture de la fiche"),
            "fiche de {nom}"
        );
    }
}

// exigence: BRIEF-TECH-8, RFC8342-5.1.3-MUST-2
#[test]
fn format_rejeu_egal_etat() {
    let r1a = arbre_riche();
    let r1b = arbre(&[("/t-store:systeme/nom-hote", Some("r1-bis"))]);
    let r2a = arbre(&[("/t-store:systeme/nom-hote", Some("r2"))]);
    let r2b = arbre(&[
        ("/t-store:systeme/nom-hote", Some("r2")),
        ("/t-store:interface[nom='x']/mtu", Some("9000")),
    ]);
    let commits = vec![
        nouveau_commit(initiaux("r1", &r1a), 1),
        nouveau_commit(initiaux("r2", &r2a), 2),
        nouveau_commit(suite("r1", 1, &r1a, &r1b), 3),
        nouveau_commit(suite("r2", 2, &r2a, &r2b), 4),
        nouveau_commit(suite("r1", 3, &r1b, &r1a), 5),
    ];
    let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
    for (i, c) in commits.iter().enumerate() {
        let numero = reussi(m.valider_commit(c.clone()), "commit");
        assert_eq!(numero, NumeroCommit(i as u64 + 1));
    }
    let etat = rejouer(&commits);
    comparer(&etat, &m, &["r1".to_owned(), "r2".to_owned()]);
    assert_eq!(etat.dernier_index(), 5);
    // Le magasin vérifie lui-même S1.
    reussi(
        m.reconstruire_depuis_journal(&ctx()),
        "reconstruction depuis le journal",
    );
    // Rejeu d'un préfixe : l'état au commit 3.
    let etat3 = rejouer(&commits[..3]);
    assert_eq!(etat3.dernier_index(), 3);
    let r1_au_3 = etat3.configs().get(&id("r1"));
    assert!(r1_au_3.is_some_and(|c| c.arbre == r1b && c.version == NumeroCommit(3)));
}

// --- propriétés -------------------------------------------------------------------------------

/// Interface : nom, mtu, boucle, groupes, étiquettes.
type SpecInterface = (String, Option<u16>, bool, Vec<String>, Vec<String>);

#[derive(Debug, Clone)]
struct Spec {
    nom_hote: Option<String>,
    actif: Option<bool>,
    ntp: Option<Option<String>>,
    interfaces: Vec<SpecInterface>,
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        proptest::option::of("[a-zA-Z0-9 _.-]{0,10}"),
        proptest::option::of(any::<bool>()),
        proptest::option::of(proptest::option::of("[a-z0-9]{0,6}")),
        proptest::collection::vec(
            (
                "[a-z][a-z0-9._-]{0,5}",
                proptest::option::of(any::<u16>()),
                any::<bool>(),
                proptest::collection::vec("[a-z]{1,3}", 0..4),
                proptest::collection::vec("[a-z]{1,3}", 0..4),
            ),
            0..4,
        ),
    )
        .prop_map(|(nom_hote, actif, ntp, interfaces)| Spec {
            nom_hote,
            actif,
            ntp,
            interfaces,
        })
}

fn arbre_de(s: &Spec) -> ArbreDonnees {
    let mut a = vide();
    let mut poser = |chemin: &str, valeur: Option<&str>| {
        let c = reussi(CheminDonnees::analyser(chemin), chemin);
        match valeur {
            Some(t) => reussi(a.definir_texte(&c, t), chemin),
            None => {
                let _ = reussi(a.creer(&c), chemin);
            }
        }
    };
    if let Some(n) = &s.nom_hote {
        poser("/t-store:systeme/nom-hote", Some(n));
    }
    if let Some(b) = s.actif {
        poser(
            "/t-store:systeme/actif",
            Some(if b { "true" } else { "false" }),
        );
    }
    match &s.ntp {
        Some(None) => poser("/t-store:systeme/ntp", None),
        Some(Some(serveur)) => poser("/t-store:systeme/ntp/serveur", Some(serveur)),
        None => {}
    }
    let mut vus = BTreeSet::new();
    for (nom, mtu, boucle, groupes, etiquettes) in &s.interfaces {
        if !vus.insert(nom.clone()) {
            continue;
        }
        let base = format!("/t-store:interface[nom='{nom}']");
        poser(&base, None);
        if let Some(m) = mtu {
            poser(&format!("{base}/mtu"), Some(&m.to_string()));
        }
        if *boucle {
            poser(&format!("{base}/boucle"), None);
        }
        for g in groupes {
            poser(&format!("{base}/groupes[.='{g}']"), None);
        }
        for t in etiquettes {
            poser(&format!("{base}/etiquettes[.='{t}']"), None);
        }
    }
    a
}

#[derive(Debug, Clone)]
enum Ch {
    Config(usize, Spec, Spec, Option<u64>),
    Fiche(usize, Option<Vec<u8>>),
}

fn changement() -> impl Strategy<Value = Ch> {
    prop_oneof![
        (
            0usize..3,
            spec(),
            spec(),
            proptest::option::of(any::<u64>())
        )
            .prop_map(|(e, a, b, base)| Ch::Config(e, a, b, base)),
        (
            0usize..3,
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..20))
        )
            .prop_map(|(e, f)| Ch::Fiche(e, f)),
    ]
}

fn changement_enregistre(c: &Ch) -> ChangementEnregistre {
    match c {
        Ch::Config(e, a, b, base) => {
            config_enregistree(&format!("r{e}"), *base, &arbre_de(a), &arbre_de(b))
        }
        Ch::Fiche(e, f) => fiche_enregistree(&format!("r{e}"), f.clone()),
    }
}

/// Opération d'écriture sur un équipement : (équipement, nouvelle config).
fn operation() -> impl Strategy<Value = (usize, Spec)> {
    (0usize..3, spec())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    // exigence: BRIEF-TEST-2, BRIEF-TECH-8
    #[test]
    fn prop_format_aller_retour(
        index in 1u64..=u64::MAX,
        auteur in "\\PC{1,12}",
        message in "\\PC{0,20}",
        horodatage in any::<u64>(),
        changements in proptest::collection::vec(changement(), 0..4),
    ) {
        let e = EntreeJournal {
            index,
            terme: 0,
            commit: CommitEnregistre {
                auteur,
                message,
                horodatage: Horodatage(horodatage),
                changements: changements.iter().map(changement_enregistre).collect(),
            },
        };
        let octets = encoder(&e);
        // Encodage stable.
        prop_assert_eq!(&octets, &encoder(&e));
        // Aller-retour.
        let relue = decoder(&octets);
        prop_assert!(relue.is_ok(), "décodage : {:?}", relue);
        let relue = relue.unwrap_or_else(|_| unreachable!());
        prop_assert_eq!(&relue, &e);
        // Décoder puis ré-encoder redonne les mêmes octets (M5).
        prop_assert_eq!(&encoder(&relue), &octets);
        // Le résumé est lisible sans schéma.
        let resume = decoder_resume(&octets);
        prop_assert!(resume.is_ok());
        let resume = resume.unwrap_or_else(|_| unreachable!());
        prop_assert_eq!(resume.numero, NumeroCommit(index));
        prop_assert_eq!(&resume.auteur, &e.commit.auteur);
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_format_decodage_sans_panique(octets in proptest::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(e) = decoder(&octets) {
            prop_assert_eq!(&encoder(&e), &octets);
        }
        let _ = decoder_resume(&octets);
        let _ = decoder_arbre(&octets, &ctx());
        let _ = decoder_config(&id("r1"), &octets, &ctx());
    }

    // exigence: BRIEF-TEST-2, BRIEF-TECH-8
    #[test]
    fn prop_format_octet_altere_detecte(
        position in any::<prop::sample::Index>(),
        masque in 1u8..=255,
    ) {
        let mut octets = encoder(&entree_riche());
        let i = position.index(octets.len());
        octets[i] ^= masque;
        prop_assert!(decoder(&octets).is_err());
    }

    // exigence: BRIEF-TEST-2, BRIEF-TECH-8
    #[test]
    fn prop_format_rejeu_egal_etat(
        n_equipements in 1usize..=3,
        operations in proptest::collection::vec(operation(), 1..=20),
    ) {
        let m = reussi(Magasin::en_memoire(), "magasin en mémoire");
        let mut courant: Vec<Option<(ArbreDonnees, u64)>> = vec![None, None, None];
        let mut commits = Vec::new();
        for (k, (e, s)) in operations.iter().enumerate() {
            let e = e % n_equipements;
            let nom = format!("r{e}");
            let nouveau = arbre_de(s);
            let changements = match &courant[e] {
                None => initiaux(&nom, &nouveau),
                Some((ancien, version)) => suite(&nom, *version, ancien, &nouveau),
            };
            let commit = nouveau_commit(changements, k as u64 + 1);
            commits.push(commit.clone());
            let numero = reussi(m.valider_commit(commit), "commit");
            prop_assert_eq!(numero, NumeroCommit(k as u64 + 1));
            courant[e] = Some((nouveau, numero.0));
        }
        let etat = rejouer(&commits);
        let noms: Vec<String> = (0..n_equipements).map(|e| format!("r{e}")).collect();
        comparer(&etat, &m, &noms);
        prop_assert!(m.reconstruire_depuis_journal(&ctx()).is_ok());
    }
}

// exigence: BRIEF-TEST-2, BRIEF-TECH-8
#[test]
fn prop_format_aller_retour_arbre() {
    // Aller-retour de l'arbre seul, sur un échantillon fixe de formes (la propriété générale sur les
    // entrées est `prop_format_aller_retour`).
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let resultat = runner.run(&spec(), |s| {
        let a = arbre_de(&s);
        let octets = encoder_arbre(&a);
        prop_assert!(octets.is_ok());
        let octets = octets.unwrap_or_else(|_| unreachable!());
        prop_assert_eq!(&octets, &reussi(encoder_arbre(&a), "second encodage"));
        let b = decoder_arbre(&octets, &ctx());
        prop_assert!(b.is_ok());
        let b = b.unwrap_or_else(|_| unreachable!());
        prop_assert!(a == b);
        Ok(())
    });
    assert!(resultat.is_ok(), "{resultat:?}");
}
