//! Tests d'acceptation (WP116T) : format sur disque de `nos_store::format` (version 1).
//!
//! Les tests suivent le contrat accepté (`contrats/nos-store/store.md`, §4 : format octet par octet).
//! Le module YANG est inventé pour ces tests.
//!
//! Là où la spec WP116T et le contrat divergent, le test suit le contrat :
//! - le contrat n'expose pas d'ajout direct d'une entrée au journal d'un `Store` ; l'ajout d'une
//!   entrée reçue (chemin prévu pour Raft) est `AppliedState::apply`, qui rend `Corrupted` pour
//!   un index différent de `last + 1` (trou, rejeu ou index 0), l'état restant inchangé ;
//! - le premier index vaut 1 ; `Store::last_commit` rend `None` (et non 0) pour un journal vide ;
//! - le contrat n'a pas de variante « index inattendu » ni de variante « version inconnue » séparée
//!   de `UnknownFormat { found_entry, expected_value }`.
//!
//! Non couvert ici (le contrat n'offre pas de moyen de l'observer par l'API publique) : la valeur
//! `L = u32::MAX` acceptée (il faudrait écrire 4 Gio), l'état « à rouvrir » après une erreur
//! d'entrée-sortie (il faut une injection de panne), la version de format de la table `meta`.

use std::collections::BTreeSet;
use std::fmt::Debug;
use std::sync::{Arc, OnceLock};

use nos_data::tree::DataTree;
use nos_data::path::DataPath;
use nos_data::diff::diff;
use nos_store::errors::StorageError;
use nos_store::format::{
    RecordedChange, RecordedCommit, FINGERPRINT_LABEL, LogEntry, AppliedState,
    SchemasProvider, VERSION_FORMAT, decode_tree, decoder_config, decode_entry,
    decode_summary, encode_tree, encoder_config, encode_entry, checksum_control,
};
use nos_store::engine::{
    DeviceChange, Timestamp, DeviceId, Store, NewCommit, CommitNumber,
};
use nos_yang::context::{ContextBuilder, YangContext, SchemaFingerprint, FormatSource};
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

const T_OTHER: &str = r#"
module t-autre {
  yang-version 1.1; namespace "urn:nos:test:autre"; prefix tx;
  container extra { leaf valeur { type string; } }
}
"#;

fn succeeded<T, E: Debug>(r: Result<T, E>, what: &str) -> T {
    match r {
        Ok(v) => v,
        Err(e) => panic!("{what} : {e:?}"),
    }
}

fn error<T: Debug, E>(r: Result<T, E>, what: &str) -> E {
    match r {
        Err(e) => e,
        Ok(v) => panic!("{what} : succès inattendu ({v:?})"),
    }
}

fn ctx() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        Arc::new(succeeded(b.compile(), "compilation de t-store"))
    }))
}

/// Contexte d'empreinte différente de `ctx()`.
fn ctx_other() -> Arc<YangContext> {
    static C: OnceLock<Arc<YangContext>> = OnceLock::new();
    Arc::clone(C.get_or_init(|| {
        let b = succeeded(
            ContextBuilder::new().add_module_text(T_STORE, FormatSource::Yang),
            "module t-store",
        );
        let b = succeeded(
            b.add_module_text(T_OTHER, FormatSource::Yang),
            "module t-autre",
        );
        Arc::new(succeeded(b.compile(), "compilation de t-store + t-autre"))
    }))
}

/// Fournisseur qui ne connaît aucun schéma.
struct NoneValue;

impl SchemasProvider for NoneValue {
    fn schema(&self, _fingerprint: SchemaFingerprint) -> Option<Arc<YangContext>> {
        None
    }
}

fn id(text: &str) -> DeviceId {
    succeeded(DeviceId::new(text), "identifiant d'équipement")
}

fn tree(nodes: &[(&str, Option<&str>)]) -> DataTree {
    let mut a = DataTree::new(ctx());
    for (path, value) in nodes {
        let c = succeeded(DataPath::parse(path), path);
        match value {
            Some(text) => succeeded(a.define_text(&c, text), path),
            None => {
                let _ = succeeded(a.create(&c), path);
            }
        }
    }
    a
}

fn empty() -> DataTree {
    DataTree::new(ctx())
}

/// Arbre avec conteneur à présence, liste à clé, leaf-list `ordered-by user`, leaf-list système,
/// feuille `empty`.
fn tree_rich() -> DataTree {
    tree(&[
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

fn record_of(device: &str) -> Vec<u8> {
    format!("fiche-{device}").into_bytes()
}

fn config_recorded(
    device: &str,
    base: Option<u64>,
    old: &DataTree,
    new: &DataTree,
) -> RecordedChange {
    RecordedChange::Config {
        device: id(device),
        base: base.map(CommitNumber),
        fingerprint_schema: ctx().fingerprint(),
        difference: succeeded(diff(old, new), "différence"),
    }
}

fn record_saved(device: &str, record: Option<Vec<u8>>) -> RecordedChange {
    RecordedChange::Record {
        device: id(device),
        record,
    }
}

fn entry(index: u64, changes: Vec<RecordedChange>) -> LogEntry {
    LogEntry {
        index,
        term: 0,
        commit: RecordedCommit {
            author: "ann".to_owned(),
            message: "m".to_owned(),
            timestamp: Timestamp(1000),
            changes,
        },
    }
}

/// Entrée avec une fiche et une config, ordre d'application fixé.
fn rich_entry() -> LogEntry {
    entry(
        3,
        vec![
            record_saved("r2", Some(vec![1, 2, 3])),
            config_recorded("r1", Some(2), &empty(), &tree_rich()),
            record_saved("r1", None),
        ],
    )
}

fn encoder(e: &LogEntry) -> Vec<u8> {
    succeeded(encode_entry(e), "encodage d'une entrée")
}

fn decoder(bytes: &[u8]) -> Result<LogEntry, StorageError> {
    decode_entry(bytes, &ctx())
}

fn redo_crc(bytes: &mut [u8]) {
    let n = bytes.len();
    let crc = checksum_control(&bytes[..n - 4]);
    bytes[n - 4..].copy_from_slice(&crc.to_le_bytes());
}

fn push_u32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_u64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}

fn push_text(v: &mut Vec<u8>, t: &str) {
    push_u32(v, t.len() as u32);
    v.extend_from_slice(t.as_bytes());
}

/// Octets attendus d'une entrée ne contenant qu'un changement `Record` (contrat §4.2, §4.3), avec la
/// position des champs utiles aux tests de corruption.
struct Expected {
    bytes: Vec<u8>,
    offset_term: usize,
    offset_author: usize,
    offset_device_header: usize,
    offset_tag: usize,
    offset_option: usize,
    offset_record_length: usize,
}

fn expected_record() -> Expected {
    let mut body = Vec::new();
    push_u64(&mut body, 7); // index
    let offset_term = 6 + body.len();
    push_u64(&mut body, 0); // terme
    let offset_author = 6 + body.len() + 4;
    push_text(&mut body, "ann"); // auteur
    push_text(&mut body, "m"); // message
    push_u64(&mut body, 1000); // horodatage
    push_u32(&mut body, 1); // equipements : un élément
    let offset_device_header = 6 + body.len() + 4;
    push_text(&mut body, "r1");
    push_u32(&mut body, 1); // changements : un élément
    let offset_tag = 6 + body.len();
    body.push(0x02); // Fiche
    push_text(&mut body, "r1");
    let offset_option = 6 + body.len();
    body.push(1); // fiche présente
    let offset_record_length = 6 + body.len();
    push_u32(&mut body, 2);
    body.extend_from_slice(&[9, 8]);
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&1u16.to_le_bytes());
    push_u32(&mut bytes, body.len() as u32);
    bytes.extend_from_slice(&body);
    let crc = checksum_control(&bytes);
    push_u32(&mut bytes, crc);
    Expected {
        bytes,
        offset_term,
        offset_author,
        offset_device_header,
        offset_tag,
        offset_option,
        offset_record_length,
    }
}

fn expected_record_entry() -> LogEntry {
    entry(7, vec![record_saved("r1", Some(vec![9, 8]))])
}

fn is_corrupted(e: &StorageError) -> bool {
    matches!(e, StorageError::Corrupted { .. })
}

// exigence: BRIEF-TECH-8
#[test]
fn format_checksum_of_vectors() {
    // CRC-32 ISO-HDLC (zlib), contrat §4.2.
    assert_eq!(checksum_control(b"123456789"), 0xCBF4_3926);
    assert_eq!(checksum_control(b"a"), 0xE8B7_BE43);
    assert_eq!(checksum_control(b""), 0);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_exact_bytes_version_1() {
    assert_eq!(VERSION_FORMAT, 1);
    assert_eq!(FINGERPRINT_LABEL, "nos-yang-empreinte-v1");
    let expected = expected_record();
    let bytes = encoder(&expected_record_entry());
    assert_eq!(bytes, expected.bytes);
    // L'encadrement se vérifie aussi champ par champ.
    let n = bytes.len();
    assert_eq!(
        u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize,
        n - 10
    );
    assert_eq!(
        u32::from_le_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]]),
        checksum_control(&bytes[..n - 4])
    );
    // Et le décodage rend l'entrée d'origine.
    assert_eq!(
        succeeded(decoder(&bytes), "décodage"),
        expected_record_entry()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_deterministic_encoding() {
    let e = rich_entry();
    assert_eq!(encoder(&e), encoder(&e));
    // Deux arbres égaux construits dans un ordre d'insertion différent (enfants d'un conteneur,
    // entrées d'une liste `ordered-by system`, leaf-list système).
    let x = tree(&[
        ("/t-store:systeme/actif", Some("true")),
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:interface[nom='b']/mtu", Some("1")),
        ("/t-store:interface[nom='a']/mtu", Some("2")),
        ("/t-store:interface[nom='a']/etiquettes[.='z']", None),
        ("/t-store:interface[nom='a']/etiquettes[.='y']", None),
    ]);
    let y = tree(&[
        ("/t-store:interface[nom='a']/etiquettes[.='y']", None),
        ("/t-store:interface[nom='a']/etiquettes[.='z']", None),
        ("/t-store:interface[nom='a']/mtu", Some("2")),
        ("/t-store:interface[nom='b']/mtu", Some("1")),
        ("/t-store:systeme/nom-hote", Some("r1")),
        ("/t-store:systeme/actif", Some("true")),
    ]);
    assert!(x == y, "les deux arbres sont égaux");
    assert_eq!(
        succeeded(encode_tree(&x), "arbre x"),
        succeeded(encode_tree(&y), "arbre y")
    );
    let example = entry(1, vec![config_recorded("r1", None, &empty(), &x)]);
    let ey = entry(1, vec![config_recorded("r1", None, &empty(), &y)]);
    assert_eq!(encoder(&example), encoder(&ey));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_significant_order_written_as_is() {
    // L'ordre des changements d'une entrée est écrit tel quel (M5) : octets différents.
    let ab = entry(
        1,
        vec![
            record_saved("r1", Some(vec![1])),
            record_saved("r2", Some(vec![2])),
        ],
    );
    let ba = entry(
        1,
        vec![
            record_saved("r2", Some(vec![2])),
            record_saved("r1", Some(vec![1])),
        ],
    );
    let (oab, oba) = (encoder(&ab), encoder(&ba));
    assert_ne!(oab, oba);
    assert_eq!(succeeded(decoder(&oab), "décodage ab"), ab);
    assert_eq!(succeeded(decoder(&oba), "décodage ba"), ba);
    // L'ordre d'une leaf-list `ordered-by user` est conservé par l'encodage d'un arbre.
    let ab = tree(&[
        ("/t-store:interface[nom='e']/groupes[.='a']", None),
        ("/t-store:interface[nom='e']/groupes[.='b']", None),
    ]);
    let ba = tree(&[
        ("/t-store:interface[nom='e']/groupes[.='b']", None),
        ("/t-store:interface[nom='e']/groupes[.='a']", None),
    ]);
    let (oab, oba) = (
        succeeded(encode_tree(&ab), "ab"),
        succeeded(encode_tree(&ba), "ba"),
    );
    assert_ne!(oab, oba);
    assert!(succeeded(decode_tree(&oab, &ctx()), "décodage ab") == ab);
    assert!(succeeded(decode_tree(&oba, &ctx()), "décodage ba") == ba);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_round_trip() {
    let e = rich_entry();
    let bytes = encoder(&e);
    let decoded = succeeded(decoder(&bytes), "décodage");
    assert_eq!(decoded, e);
    // Décoder puis ré-encoder redonne les mêmes octets (M5).
    assert_eq!(encoder(&decoded), bytes);
    // Les changements sont rendus dans l'ordre d'écriture.
    assert_eq!(decoded.commit.changes.len(), 3);
    assert_eq!(decoded.commit.changes[0].device(), &id("r2"));
    assert_eq!(decoded.commit.changes[1].device(), &id("r1"));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_tree_round_trip() {
    let a = tree_rich();
    let bytes = succeeded(encode_tree(&a), "encodage");
    let b = succeeded(decode_tree(&bytes, &ctx()), "décodage");
    assert!(a == b, "l'arbre relu doit être égal à l'arbre écrit");
    assert_eq!(succeeded(encode_tree(&b), "ré-encodage"), bytes);
    // Arbre vide.
    let empty_bytes = succeeded(encode_tree(&empty()), "encodage de l'arbre vide");
    assert!(
        succeeded(
            decode_tree(&empty_bytes, &ctx()),
            "décodage de l'arbre vide"
        ) == empty()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_tree_truncated_bytes() {
    let bytes = succeeded(encode_tree(&tree_rich()), "encodage");
    for n in 0..bytes.len() {
        let r = decode_tree(&bytes[..n], &ctx());
        assert!(
            r.is_err(),
            "le préfixe de {n} octets sur {} doit être refusé",
            bytes.len()
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn format_config_round_trip_and_bytes() {
    let a = tree_rich();
    let fingerprint = ctx().fingerprint();
    let bytes = succeeded(encoder_config(CommitNumber(42), fingerprint, &a), "encodage");
    // Encadrement (§4.2) et début du corps (§4.7) : version u64, étiquette, 32 octets d'empreinte.
    assert_eq!(&bytes[0..2], &VERSION_FORMAT.to_le_bytes());
    let n = bytes.len();
    assert_eq!(
        u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize,
        n - 10
    );
    assert_eq!(&bytes[6..14], &42u64.to_le_bytes());
    let label = FINGERPRINT_LABEL.as_bytes();
    assert_eq!(&bytes[14..18], &(label.len() as u32).to_le_bytes());
    assert_eq!(&bytes[18..18 + label.len()], label);
    let start = 18 + label.len();
    assert_eq!(&bytes[start..start + 32], &fingerprint.bytes());
    assert_eq!(
        u32::from_le_bytes([bytes[n - 4], bytes[n - 3], bytes[n - 2], bytes[n - 1]]),
        checksum_control(&bytes[..n - 4])
    );
    // Aller-retour.
    let config = succeeded(decoder_config(&id("r1"), &bytes, &ctx()), "décodage");
    assert_eq!(config.version, CommitNumber(42));
    assert_eq!(config.fingerprint_schema, fingerprint);
    assert!(config.tree == a);
    // Schéma d'empreinte différente.
    let e = error(
        decoder_config(&id("r1"), &bytes, &ctx_other()),
        "autre schéma",
    );
    match e {
        StorageError::SchemaIncompatible {
            device,
            stored,
            requested,
        } => {
            assert_eq!(device, id("r1"));
            assert_eq!(stored, fingerprint);
            assert_eq!(requested, ctx_other().fingerprint());
        }
        other => panic!("SchemaIncompatible attendu, obtenu : {other:?}"),
    }
    // Un octet altéré est détecté.
    let mut damaged = bytes.clone();
    damaged[20] ^= 0x01;
    assert!(decoder_config(&id("r1"), &damaged, &ctx()).is_err());
    // Préfixes stricts refusés.
    for n in 0..bytes.len() {
        assert!(
            decoder_config(&id("r1"), &bytes[..n], &ctx()).is_err(),
            "préfixe {n}"
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn format_version_header() {
    let bytes = encoder(&rich_entry());
    assert_eq!(&bytes[0..2], &VERSION_FORMAT.to_le_bytes());
    assert_eq!(&bytes[0..2], &[1u8, 0u8]);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_version_unknown() {
    let bytes = encoder(&rich_entry());
    let unknown_entry = VERSION_FORMAT + 1;
    // Version remplacée, somme de contrôle périmée : la version est contrôlée avant le CRC (§4.2).
    let mut v = bytes.clone();
    v[0..2].copy_from_slice(&unknown_entry.to_le_bytes());
    for attempt in [v.clone(), {
        let mut w = v.clone();
        redo_crc(&mut w);
        w
    }] {
        match error(decoder(&attempt), "version inconnue") {
            StorageError::UnknownFormat { found_entry, expected_value } => {
                assert_eq!(found_entry, unknown_entry);
                assert_eq!(expected_value, VERSION_FORMAT);
            }
            other => panic!("FormatInconnu attendu, obtenu : {other:?}"),
        }
    }
    // La version est aussi contrôlée avant la longueur (ordre des contrôles du contrat).
    let mut truncated = v;
    truncated.truncate(truncated.len() - 3);
    assert!(matches!(
        error(decoder(&truncated), "version inconnue, octets tronqués"),
        StorageError::UnknownFormat { .. }
    ));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_truncated_bytes() {
    let bytes = encoder(&rich_entry());
    for n in 0..bytes.len() {
        let e = error(decoder(&bytes[..n]), "préfixe strict");
        assert!(is_corrupted(&e), "préfixe de {n} octets : {e:?}");
        assert!(
            decode_summary(&bytes[..n]).is_err(),
            "résumé du préfixe de {n} octets"
        );
    }
    // Octets en trop : refusés aussi (la longueur doit coller exactement).
    let mut more = bytes.clone();
    more.push(0);
    assert!(is_corrupted(&error(decoder(&more), "octet en trop")));
    // Moins de 10 octets : `Corrupted`, même avec une version inconnue.
    let e = error(decoder(&[0xFF; 9]), "9 octets");
    assert!(is_corrupted(&e), "obtenu : {e:?}");
}

// exigence: BRIEF-TECH-8
#[test]
fn format_byte_altered_detected() {
    let bytes = encoder(&rich_entry());
    for i in 0..bytes.len() {
        let mut damaged = bytes.clone();
        damaged[i] ^= 0x01;
        assert!(
            decoder(&damaged).is_err(),
            "l'altération de l'octet {i} doit être détectée"
        );
    }
}

// exigence: BRIEF-TECH-8
#[test]
fn format_incoherent_fields_refused() {
    let a = expected_record();
    // terme différent de 0 (J1).
    let mut o = a.bytes.clone();
    o[a.offset_term] = 1;
    redo_crc(&mut o);
    assert!(is_corrupted(&error(decoder(&o), "terme 1")));
    // Liste des équipements de l'en-tête différente de celle des changements.
    let mut o = a.bytes.clone();
    o[a.offset_device_header + 1] = b'2';
    redo_crc(&mut o);
    assert!(is_corrupted(&error(decoder(&o), "en-tête incohérent")));
    // Balise de changement inconnue.
    let mut o = a.bytes.clone();
    o[a.offset_tag] = 0x03;
    redo_crc(&mut o);
    assert!(is_corrupted(&error(decoder(&o), "balise inconnue")));
    // `option` qui ne vaut ni 0 ni 1.
    let mut o = a.bytes.clone();
    o[a.offset_option] = 2;
    redo_crc(&mut o);
    assert!(is_corrupted(&error(decoder(&o), "option invalide")));
    // Texte qui n'est pas de l'UTF-8.
    let mut o = a.bytes.clone();
    o[a.offset_author] = 0xFF;
    redo_crc(&mut o);
    assert!(is_corrupted(&error(decoder(&o), "UTF-8 invalide")));
    // Longueur de champ supérieure aux octets restants : refusée sans allocation.
    let mut o = a.bytes.clone();
    o[a.offset_record_length..a.offset_record_length + 4]
        .copy_from_slice(&u32::MAX.to_le_bytes());
    redo_crc(&mut o);
    assert!(is_corrupted(&error(decoder(&o), "longueur démesurée")));
    // Le résumé contrôle l'encadrement et le CRC.
    let mut o = a.bytes.clone();
    let n = o.len();
    o[n - 1] ^= 0xFF;
    assert!(decode_summary(&o).is_err());
}

// exigence: BRIEF-TECH-8
#[test]
fn format_label_unknown_fingerprint_refused() {
    let e = entry(
        1,
        vec![config_recorded("r1", None, &empty(), &tree_rich())],
    );
    let mut bytes = encoder(&e);
    let label = FINGERPRINT_LABEL.as_bytes();
    let position = bytes
        .windows(label.len())
        .position(|w| w == label)
        .unwrap_or_else(|| panic!("l'étiquette d'empreinte doit être écrite avec l'empreinte"));
    bytes[position + label.len() - 1] = b'2';
    redo_crc(&mut bytes);
    let error = error(decoder(&bytes), "étiquette inconnue");
    assert!(is_corrupted(&error), "obtenu : {error:?}");
}

// exigence: BRIEF-TECH-8
#[test]
fn format_encoder_rejects_incoherent_entry() {
    // terme différent de 0.
    let mut e = expected_record_entry();
    e.term = 1;
    assert!(is_corrupted(&error(encode_entry(&e), "terme 1")));
    // Empreinte écrite différente de celle de la différence.
    let mut e = entry(
        1,
        vec![RecordedChange::Config {
            device: id("r1"),
            base: None,
            fingerprint_schema: ctx_other().fingerprint(),
            difference: succeeded(diff(&empty(), &tree_rich()), "différence"),
        }],
    );
    assert!(is_corrupted(&error(
        encode_entry(&e),
        "empreinte incohérente"
    )));
    e.commit.changes.clear();
    // Une entrée sans changement est valide (un commit vide est enregistré).
    let bytes = encoder(&e);
    assert_eq!(succeeded(decoder(&bytes), "décodage"), e);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_schema_absent() {
    let e = entry(
        1,
        vec![config_recorded("r1", None, &empty(), &tree_rich())],
    );
    let bytes = encoder(&e);
    match error(decode_entry(&bytes, &NoneValue), "aucun schéma connu") {
        StorageError::SchemaAbsent { fingerprint } => assert_eq!(fingerprint, ctx().fingerprint()),
        other => panic!("SchemaAbsent attendu, obtenu : {other:?}"),
    }
    // Une entrée de fiches seules n'a pas besoin de schéma.
    let bytes = encoder(&expected_record_entry());
    assert_eq!(
        succeeded(decode_entry(&bytes, &NoneValue), "décodage"),
        expected_record_entry()
    );
}

// exigence: BRIEF-TECH-8
#[test]
fn format_summary_without_schema() {
    let e = entry(
        9,
        vec![
            config_recorded("r2", None, &empty(), &tree_rich()),
            record_saved("r2", Some(vec![1])),
            record_saved("r1", None),
        ],
    );
    let summary = succeeded(decode_summary(&encoder(&e)), "résumé");
    assert_eq!(summary.number_value, CommitNumber(9));
    assert_eq!(summary.author, "ann");
    assert_eq!(summary.message, "m");
    assert_eq!(summary.timestamp, Timestamp(1000));
    // Équipements touchés : triés par octets, sans doublon.
    assert_eq!(summary.devices, vec![id("r1"), id("r2")]);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_index_first_is_one() {
    // Première écriture validée dans une base neuve : commit 1.
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    assert_eq!(succeeded(m.last_commit(), "dernier_commit"), None);
    let number_value = succeeded(
        m.validate_commit(NewCommit {
            author: "ann".to_owned(),
            message: "premier".to_owned(),
            timestamp: Timestamp(1),
            changes: vec![DeviceChange::Record {
                device: id("r1"),
                record: Some(vec![1]),
            }],
        }),
        "premier commit",
    );
    assert_eq!(number_value, CommitNumber(1));
    assert_eq!(
        succeeded(m.last_commit(), "dernier_commit"),
        Some(CommitNumber(1))
    );
    // Le rejeu commence à 1 : l'index 0 est refusé, l'index 1 accepté.
    let mut state = AppliedState::empty();
    assert_eq!(state.last_index(), 0);
    let e = error(
        state.apply(
            &entry(0, vec![record_saved("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 0",
    );
    assert!(is_corrupted(&e), "obtenu : {e:?}");
    assert_eq!(state.last_index(), 0);
    assert!(state.records().is_empty());
    succeeded(
        state.apply(
            &entry(1, vec![record_saved("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 1",
    );
    assert_eq!(state.last_index(), 1);
    assert_eq!(state.records().get(&id("r1")), Some(&vec![1u8]));
}

// exigence: BRIEF-TECH-8
#[test]
fn format_index_with_gap_refused() {
    let mut state = AppliedState::empty();
    succeeded(
        state.apply(
            &entry(1, vec![record_saved("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 1",
    );
    // Index `last + 2` : refusé, état inchangé.
    let gap = entry(
        3,
        vec![
            record_saved("r1", Some(vec![7])),
            record_saved("r2", Some(vec![8])),
        ],
    );
    let e = error(state.apply(&gap, &ctx()), "index avec un trou");
    assert!(is_corrupted(&e), "obtenu : {e:?}");
    assert_eq!(state.last_index(), 1);
    assert_eq!(state.records().len(), 1);
    assert_eq!(state.records().get(&id("r1")), Some(&vec![1u8]));
    // L'entrée attendue est toujours acceptée ensuite.
    succeeded(
        state.apply(
            &entry(2, vec![record_saved("r2", Some(vec![2]))]),
            &ctx(),
        ),
        "index 2",
    );
    assert_eq!(state.last_index(), 2);
}

// exigence: BRIEF-TECH-8
#[test]
fn format_index_replayed_refused() {
    let mut state = AppliedState::empty();
    succeeded(
        state.apply(
            &entry(1, vec![record_saved("r1", Some(vec![1]))]),
            &ctx(),
        ),
        "index 1",
    );
    succeeded(
        state.apply(
            &entry(2, vec![record_saved("r2", Some(vec![2]))]),
            &ctx(),
        ),
        "index 2",
    );
    // L'entrée d'index `last` de nouveau, avec un contenu différent : refusée, état inchangé.
    let e = error(
        state.apply(
            &entry(2, vec![record_saved("r2", Some(vec![99]))]),
            &ctx(),
        ),
        "index rejoué",
    );
    assert!(is_corrupted(&e), "obtenu : {e:?}");
    // Un index plus ancien aussi.
    let e = error(
        state.apply(
            &entry(1, vec![record_saved("r1", Some(vec![99]))]),
            &ctx(),
        ),
        "index ancien",
    );
    assert!(is_corrupted(&e), "obtenu : {e:?}");
    assert_eq!(state.last_index(), 2);
    assert_eq!(state.records().get(&id("r1")), Some(&vec![1u8]));
    assert_eq!(state.records().get(&id("r2")), Some(&vec![2u8]));
}

fn new_commit(changes: Vec<DeviceChange>, n: u64) -> NewCommit {
    NewCommit {
        author: "ann".to_owned(),
        message: format!("commit {n}"),
        timestamp: Timestamp(1000 + n),
        changes,
    }
}

fn initial_values(device: &str, config: &DataTree) -> Vec<DeviceChange> {
    vec![
        DeviceChange::Record {
            device: id(device),
            record: Some(record_of(device)),
        },
        DeviceChange::Config {
            device: id(device),
            base: None,
            difference: succeeded(diff(&empty(), config), "différence initiale"),
        },
    ]
}

fn sequence(
    device: &str,
    base: u64,
    old: &DataTree,
    new: &DataTree,
) -> Vec<DeviceChange> {
    vec![DeviceChange::Config {
        device: id(device),
        base: Some(CommitNumber(base)),
        difference: succeeded(diff(old, new), "différence"),
    }]
}

/// Rejoue `commits` (numérotés à partir de 1) dans un état vide, en passant par les octets.
fn replay(commits: &[NewCommit]) -> AppliedState {
    let mut state = AppliedState::empty();
    for (i, c) in commits.iter().enumerate() {
        let e = LogEntry {
            index: i as u64 + 1,
            term: 0,
            commit: RecordedCommit::from_commit(c),
        };
        let bytes = encoder(&e);
        let reread_entry = succeeded(decoder(&bytes), "décodage d'une entrée du journal");
        assert_eq!(reread_entry, e);
        succeeded(state.apply(&reread_entry, &ctx()), "application d'une entrée");
    }
    state
}

fn compare(state: &AppliedState, m: &Store, devices: &[String]) {
    assert_eq!(
        state.last_index(),
        succeeded(m.last_commit(), "dernier_commit").map_or(0, |n| n.0),
        "dernier index"
    );
    assert_eq!(
        state.configs().len(),
        succeeded(m.devices(), "equipements").len()
    );
    for name in devices {
        let i = id(name);
        let read_data = succeeded(m.read_config(&i, &ctx()), "lecture de la config");
        match (state.configs().get(&i), read_data) {
            (None, None) => {}
            (Some(rejouee), Some(stored)) => {
                assert!(rejouee.tree == stored.tree, "config de {name} différente");
                assert_eq!(rejouee.version, stored.version, "version de {name}");
                assert_eq!(rejouee.fingerprint_schema, stored.fingerprint_schema);
            }
            _ => panic!("config de {name} présente d'un seul côté"),
        }
        assert_eq!(
            state.records().get(&i).cloned(),
            succeeded(m.read_record(&i), "lecture de la fiche"),
            "fiche de {name}"
        );
    }
}

// exigence: BRIEF-TECH-8, RFC8342-5.1.3-MUST-2
#[test]
fn format_replay_equal_state() {
    let r1a = tree_rich();
    let r1b = tree(&[("/t-store:systeme/nom-hote", Some("r1-bis"))]);
    let r2a = tree(&[("/t-store:systeme/nom-hote", Some("r2"))]);
    let r2b = tree(&[
        ("/t-store:systeme/nom-hote", Some("r2")),
        ("/t-store:interface[nom='x']/mtu", Some("9000")),
    ]);
    let commits = vec![
        new_commit(initial_values("r1", &r1a), 1),
        new_commit(initial_values("r2", &r2a), 2),
        new_commit(sequence("r1", 1, &r1a, &r1b), 3),
        new_commit(sequence("r2", 2, &r2a, &r2b), 4),
        new_commit(sequence("r1", 3, &r1b, &r1a), 5),
    ];
    let m = succeeded(Store::in_memory(), "magasin en mémoire");
    for (i, c) in commits.iter().enumerate() {
        let number_value = succeeded(m.validate_commit(c.clone()), "commit");
        assert_eq!(number_value, CommitNumber(i as u64 + 1));
    }
    let state = replay(&commits);
    compare(&state, &m, &["r1".to_owned(), "r2".to_owned()]);
    assert_eq!(state.last_index(), 5);
    // Le magasin vérifie lui-même S1.
    succeeded(
        m.rebuild_from_log(&ctx()),
        "reconstruction depuis le journal",
    );
    // Rejeu d'un préfixe : l'état au commit 3.
    let etat3 = replay(&commits[..3]);
    assert_eq!(etat3.last_index(), 3);
    let r1_3 = etat3.configs().get(&id("r1"));
    assert!(r1_3.is_some_and(|c| c.tree == r1b && c.version == CommitNumber(3)));
}

// --- propriétés -------------------------------------------------------------------------------

/// Interface : nom, mtu, boucle, groupes, étiquettes.
type SpecInterface = (String, Option<u16>, bool, Vec<String>, Vec<String>);

#[derive(Debug, Clone)]
struct Spec {
    host_name: Option<String>,
    active: Option<bool>,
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
        .prop_map(|(host_name, active, ntp, interfaces)| Spec {
            host_name,
            active,
            ntp,
            interfaces,
        })
}

fn tree_of(s: &Spec) -> DataTree {
    let mut a = empty();
    let mut set = |path: &str, value: Option<&str>| {
        let c = succeeded(DataPath::parse(path), path);
        match value {
            Some(t) => succeeded(a.define_text(&c, t), path),
            None => {
                let _ = succeeded(a.create(&c), path);
            }
        }
    };
    if let Some(n) = &s.host_name {
        set("/t-store:systeme/nom-hote", Some(n));
    }
    if let Some(b) = s.active {
        set(
            "/t-store:systeme/actif",
            Some(if b { "true" } else { "false" }),
        );
    }
    match &s.ntp {
        Some(None) => set("/t-store:systeme/ntp", None),
        Some(Some(server)) => set("/t-store:systeme/ntp/serveur", Some(server)),
        None => {}
    }
    let mut seen_items = BTreeSet::new();
    for (name, mtu, iteration, groups, labels) in &s.interfaces {
        if !seen_items.insert(name.clone()) {
            continue;
        }
        let base = format!("/t-store:interface[nom='{name}']");
        set(&base, None);
        if let Some(m) = mtu {
            set(&format!("{base}/mtu"), Some(&m.to_string()));
        }
        if *iteration {
            set(&format!("{base}/boucle"), None);
        }
        for g in groups {
            set(&format!("{base}/groupes[.='{g}']"), None);
        }
        for t in labels {
            set(&format!("{base}/etiquettes[.='{t}']"), None);
        }
    }
    a
}

#[derive(Debug, Clone)]
enum Child {
    Config(usize, Spec, Spec, Option<u64>),
    Record(usize, Option<Vec<u8>>),
}

fn change() -> impl Strategy<Value = Child> {
    prop_oneof![
        (
            0usize..3,
            spec(),
            spec(),
            proptest::option::of(any::<u64>())
        )
            .prop_map(|(e, a, b, base)| Child::Config(e, a, b, base)),
        (
            0usize..3,
            proptest::option::of(proptest::collection::vec(any::<u8>(), 0..20))
        )
            .prop_map(|(e, f)| Child::Record(e, f)),
    ]
}

fn change_recorded(c: &Child) -> RecordedChange {
    match c {
        Child::Config(e, a, b, base) => {
            config_recorded(&format!("r{e}"), *base, &tree_of(a), &tree_of(b))
        }
        Child::Record(e, f) => record_saved(&format!("r{e}"), f.clone()),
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
        author in "\\PC{1,12}",
        message in "\\PC{0,20}",
        timestamp in any::<u64>(),
        changes in proptest::collection::vec(change(), 0..4),
    ) {
        let e = LogEntry {
            index,
            term: 0,
            commit: RecordedCommit {
                author,
                message,
                timestamp: Timestamp(timestamp),
                changes: changes.iter().map(change_recorded).collect(),
            },
        };
        let bytes = encoder(&e);
        // Encodage stable.
        prop_assert_eq!(&bytes, &encoder(&e));
        // Aller-retour.
        let reread_entry = decoder(&bytes);
        prop_assert!(reread_entry.is_ok(), "décodage : {:?}", reread_entry);
        let reread_entry = reread_entry.unwrap_or_else(|_| unreachable!());
        prop_assert_eq!(&reread_entry, &e);
        // Décoder puis ré-encoder redonne les mêmes octets (M5).
        prop_assert_eq!(&encoder(&reread_entry), &bytes);
        // Le résumé est lisible sans schéma.
        let summary = decode_summary(&bytes);
        prop_assert!(summary.is_ok());
        let summary = summary.unwrap_or_else(|_| unreachable!());
        prop_assert_eq!(summary.number_value, CommitNumber(index));
        prop_assert_eq!(&summary.author, &e.commit.author);
    }

    // exigence: BRIEF-TEST-2
    #[test]
    fn prop_format_decodage_sans_panique(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
        if let Ok(e) = decoder(&bytes) {
            prop_assert_eq!(&encoder(&e), &bytes);
        }
        let _ = decode_summary(&bytes);
        let _ = decode_tree(&bytes, &ctx());
        let _ = decoder_config(&id("r1"), &bytes, &ctx());
    }

    // exigence: BRIEF-TEST-2, BRIEF-TECH-8
    #[test]
    fn prop_format_octet_altere_detecte(
        position in any::<prop::sample::Index>(),
        masked in 1u8..=255,
    ) {
        let mut bytes = encoder(&rich_entry());
        let i = position.index(bytes.len());
        bytes[i] ^= masked;
        prop_assert!(decoder(&bytes).is_err());
    }

    // exigence: BRIEF-TEST-2, BRIEF-TECH-8
    #[test]
    fn prop_format_rejeu_egal_etat(
        n_equipements in 1usize..=3,
        operations in proptest::collection::vec(operation(), 1..=20),
    ) {
        let m = succeeded(Store::in_memory(), "magasin en mémoire");
        let mut current: Vec<Option<(DataTree, u64)>> = vec![None, None, None];
        let mut commits = Vec::new();
        for (k, (e, s)) in operations.iter().enumerate() {
            let e = e % n_equipements;
            let name = format!("r{e}");
            let new = tree_of(s);
            let changes = match &current[e] {
                None => initial_values(&name, &new),
                Some((old, version)) => sequence(&name, *version, old, &new),
            };
            let commit = new_commit(changes, k as u64 + 1);
            commits.push(commit.clone());
            let number_value = succeeded(m.validate_commit(commit), "commit");
            prop_assert_eq!(number_value, CommitNumber(k as u64 + 1));
            current[e] = Some((new, number_value.0));
        }
        let state = replay(&commits);
        let names: Vec<String> = (0..n_equipements).map(|e| format!("r{e}")).collect();
        compare(&state, &m, &names);
        prop_assert!(m.rebuild_from_log(&ctx()).is_ok());
    }
}

// exigence: BRIEF-TEST-2, BRIEF-TECH-8
#[test]
fn prop_format_round_trip_tree() {
    // Aller-retour de l'arbre seul, sur un échantillon fixe de formes (la propriété générale sur les
    // entrées est `prop_format_aller_retour`).
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    });
    let outcome = runner.run(&spec(), |s| {
        let a = tree_of(&s);
        let bytes = encode_tree(&a);
        prop_assert!(bytes.is_ok());
        let bytes = bytes.unwrap_or_else(|_| unreachable!());
        prop_assert_eq!(&bytes, &succeeded(encode_tree(&a), "second encodage"));
        let b = decode_tree(&bytes, &ctx());
        prop_assert!(b.is_ok());
        let b = b.unwrap_or_else(|_| unreachable!());
        prop_assert!(a == b);
        Ok(())
    });
    assert!(outcome.is_ok(), "{outcome:?}");
}
