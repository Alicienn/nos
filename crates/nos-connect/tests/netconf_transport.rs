//! Tests d'acceptation (WP118T) du transport NETCONF sur SSH : découpage des messages
//! (RFC 6242 §4), session SSH et sous-système `netconf` (§3), vérification de la clé d'hôte (§6).
//!
//! Écrits contre les signatures et la documentation du contrat `contrats/nos-connect/connect.md`
//! (aucune lecture de `src/` au-delà des signatures publiques). Là où la spec du paquet et le
//! contrat divergent, le test suit le contrat (voir `agentwork/reports/wp118t.md`).
//!
//! Équipement d'en face : le simulateur de `nos-testkit` quand le contrat de `nos-testkit` suffit
//! (clé d'hôte, `<hello>`, mot de passe, fermeture). Un faux serveur SSH (`russh`) est écrit ici
//! pour trois observations que le simulateur ne donne pas : demandes SSH reçues (sous-système,
//! shell), tentatives d'authentification, et un serveur qui n'envoie jamais son `<hello>`.
//!
//! Les mots de passe sont tirés au hasard à l'exécution ; l'édition 2024 interdit `set_var`
//! sans `unsafe` (`unsafe_code = "forbid"`), donc `Secret::new` remplace `from_env`.
//! Aucun test ne réserve de mémoire d'après une taille annoncée.

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::errors::ConnectionError;
use nos_connect::netconf_transport::{
    Authentication, SshTarget, FrameDecoder, TransportTimeouts, END_OF_MESSAGE, SshFlow,
    FrameMode, NETCONF_DEFAULT_PORT, Secret, TransportNetconf, HostVerification, encode_frame,
};
use nos_testkit::sim_netconf::{
    Authentication as AuthSim, ConfigSimulator, SimulatorHandle, Direction, Simulator,
};
use proptest::prelude::*;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELLO_CLIENT: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities></hello>"#;
const HELLO_SERVER_11: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities><session-id>4</session-id></hello>"#;
const HELLO_SERVER_10: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>5</session-id></hello>"#;
/// Empreinte bien formée (`SHA256:` et 43 caractères base64) qui n'est celle d'aucune clé du test.
const OTHER_FINGERPRINT: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MIB: usize = 1_048_576;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(outcome: Result<T, E>, context: &str) -> T {
    outcome.unwrap_or_else(|e| panic!("{context} : {e:?}"))
}

/// Nanosecondes depuis l'époque (0 si l'horloge est avant).
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Chaîne aléatoire (hexadécimale) précédée de `path_prefix`, générée à l'exécution.
fn random(path_prefix: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut output = String::from(path_prefix);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos());
        output.push_str(&format!("{:016x}", h.finish()));
    }
    output
}

/// Graine de 32 octets pour une clé d'hôte du faux serveur.
fn seed() -> [u8; 32] {
    let mut bytes = [0u8; 32];
    for (i, chunk) in bytes.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u128(nanos());
        chunk.copy_from_slice(&h.finish().to_le_bytes());
    }
    bytes
}

/// Borne la durée d'une attente : un blocage devient un échec.
async fn bound<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Attend (au plus 10 s) qu'une condition devienne vraie ; rend sa dernière valeur.
async fn wait(condition: impl Fn() -> bool) -> bool {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    condition()
}

/// Un port TCP où personne n'écoute (réservé puis libéré aussitôt).
fn port_closed() -> u16 {
    let listen = ok(std::net::TcpListener::bind(("127.0.0.1", 0)), "port libre");
    ok(listen.local_addr(), "adresse du port libre").port()
}

/// Mémoire résidente du processus, en octets (Linux seulement).
fn resident_memory() -> Option<u64> {
    let text = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = text.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

/// Coupe `bytes` aux positions données (réduites modulo la longueur) : tranches non vides.
fn slices<'a>(bytes: &'a [u8], outages: &[usize]) -> Vec<&'a [u8]> {
    let mut points: Vec<usize> = outages.iter().map(|c| c % (bytes.len() + 1)).collect();
    points.sort_unstable();
    points.dedup();
    let mut outcome = Vec::new();
    let mut start = 0;
    for p in points {
        if p > start {
            outcome.push(&bytes[start..p]);
            start = p;
        }
    }
    outcome.push(&bytes[start..]);
    outcome
}

/// Pousse tout le flux dans un décodeur neuf du mode donné.
fn decoder(mode: FrameMode, flow: &[u8]) -> Result<Vec<Vec<u8>>, ConnectionError> {
    FrameDecoder::new(mode).push(flow)
}

/// Trame de morceaux écrite à la main (sans passer par l'encodeur testé).
fn frame_chunks_by_hand(load: &[u8]) -> Vec<u8> {
    let mut flow = format!("\n#{}\n", load.len()).into_bytes();
    flow.extend_from_slice(load);
    flow.extend_from_slice(b"\n##\n");
    flow
}

/// Transport sur un flux en mémoire en mode morceaux ; le pair écrit `bytes`. Rend le résultat
/// de deux `receive` puis d'un `send` : après une trame invalide, la session est fermée.
async fn transport_receives_in_chunks(
    bytes: &[u8],
) -> (
    Result<Vec<u8>, ConnectionError>,
    Result<Vec<u8>, ConnectionError>,
    Result<(), ConnectionError>,
) {
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let timeouts = TransportTimeouts {
        connection: Duration::from_secs(5),
        response: Duration::from_secs(5),
    };
    let mut transport = TransportNetconf::on_flow(client, timeouts);
    transport.pass_chunks();
    ok(pair.write_all(bytes).await, "écriture du pair");
    let first = transport.receive().await;
    let second = transport.receive().await;
    let send = transport.send(b"<rpc/>").await;
    drop(pair);
    (first, second, send)
}

// ---------------------------------------------------------------------------------------
// Trames : encodeur et décodeur
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-4.1-MUST-1
#[tokio::test]
async fn frame_hello_end_message() {
    let output = encode_frame(HELLO_CLIENT.as_bytes(), FrameMode::EndOfMessage);
    let mut expected = HELLO_CLIENT.as_bytes().to_vec();
    expected.extend_from_slice(b"]]>]]>");
    assert_eq!(output, expected);
    assert!(output.ends_with(END_OF_MESSAGE));
    assert!(!output.starts_with(b"\n#"));

    // Sur le fil : un transport qui n'a pas basculé envoie le <hello> suivi de ]]>]]>.
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let mut transport = TransportNetconf::on_flow(client, TransportTimeouts::default());
    assert_eq!(transport.mode(), FrameMode::EndOfMessage);
    ok(
        transport.send(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let mut received = vec![0u8; expected.len()];
    ok(bound(pair.read_exact(&mut received)).await, "lecture côté pair");
    assert_eq!(received, expected);
}

// exigence: RFC6241-8.1-MUST-5
#[tokio::test]
async fn frame_toggle_chunks_if_1_1_both_sides() {
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let mut transport = TransportNetconf::on_flow(client, TransportTimeouts::default());
    assert_eq!(transport.mode(), FrameMode::EndOfMessage);

    // Les deux <hello> annoncent base:1.1 ; ils restent cadrés par ]]>]]>.
    ok(
        transport.send(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let mut received = vec![0u8; HELLO_CLIENT.len() + END_OF_MESSAGE.len()];
    ok(
        bound(pair.read_exact(&mut received)).await,
        "lecture du hello côté pair",
    );
    assert!(received.ends_with(END_OF_MESSAGE));
    ok(
        pair.write_all(&encode_frame(
            HELLO_SERVER_11.as_bytes(),
            FrameMode::EndOfMessage,
        ))
        .await,
        "hello du pair",
    );
    let hello_pair = ok(bound(transport.receive()).await, "réception du hello");
    assert_eq!(hello_pair, HELLO_SERVER_11.as_bytes());
    // Le transport seul ne bascule pas : c'est le client qui décide, après lecture des <hello>.
    assert_eq!(transport.mode(), FrameMode::EndOfMessage);

    transport.pass_chunks();
    assert_eq!(transport.mode(), FrameMode::Chunks);

    // Sens envoi : trame en morceaux.
    ok(transport.send(b"<rpc/>").await, "envoi en morceaux");
    let expected = b"\n#6\n<rpc/>\n##\n";
    let mut bytes = vec![0u8; expected.len()];
    ok(
        bound(pair.read_exact(&mut bytes)).await,
        "lecture des morceaux",
    );
    assert_eq!(bytes, expected.to_vec());

    // Sens réception : trame en morceaux.
    ok(
        pair.write_all(b"\n#12\n<rpc-reply/>\n##\n").await,
        "réponse du pair",
    );
    let response = ok(bound(transport.receive()).await, "réception en morceaux");
    assert_eq!(response, b"<rpc-reply/>".to_vec());
}

// exigence: RFC6241-8.1-MUST-5, RFC6242-4.3-MUST-1
#[tokio::test]
async fn frame_remains_end_message_if_1_0() {
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let mut transport = TransportNetconf::on_flow(client, TransportTimeouts::default());
    ok(
        transport.send(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let mut received = vec![0u8; HELLO_CLIENT.len() + END_OF_MESSAGE.len()];
    ok(bound(pair.read_exact(&mut received)).await, "lecture du hello");
    // Le distant n'annonce que base:1.0 : le client n'appelle pas passer_aux_morceaux.
    ok(
        pair.write_all(&encode_frame(
            HELLO_SERVER_10.as_bytes(),
            FrameMode::EndOfMessage,
        ))
        .await,
        "hello du pair",
    );
    let hello_pair = ok(bound(transport.receive()).await, "réception du hello");
    assert_eq!(hello_pair, HELLO_SERVER_10.as_bytes());
    assert_eq!(transport.mode(), FrameMode::EndOfMessage);

    ok(
        transport.send(b"<rpc/>").await,
        "envoi en fin de message",
    );
    let mut bytes = vec![0u8; b"<rpc/>]]>]]>".len()];
    ok(bound(pair.read_exact(&mut bytes)).await, "lecture du rpc");
    assert_eq!(bytes, b"<rpc/>]]>]]>".to_vec());

    ok(pair.write_all(b"<rpc-reply/>]]>]]>").await, "réponse");
    let response = ok(bound(transport.receive()).await, "réception du rpc-reply");
    assert_eq!(response, b"<rpc-reply/>".to_vec());
    assert_eq!(transport.mode(), FrameMode::EndOfMessage);
}

// exigence: BRIEF-TEST-3
#[test]
fn frame_chunks_exact_encoding() {
    let output = encode_frame(b"<rpc/>", FrameMode::Chunks);
    assert_eq!(output, b"\n#6\n<rpc/>\n##\n".to_vec());
}

// exigence: BRIEF-TEST-3
#[test]
fn frame_chunks_size_in_bytes() {
    // « <a>é€</a> » : 9 caractères, 12 octets UTF-8 (é = 2 octets, € = 3 octets).
    let message = "<a>é€</a>";
    assert_eq!(message.chars().count(), 9);
    assert_eq!(message.len(), 12);
    let output = encode_frame(message.as_bytes(), FrameMode::Chunks);
    let mut expected = b"\n#12\n".to_vec();
    expected.extend_from_slice(message.as_bytes());
    expected.extend_from_slice(b"\n##\n");
    assert_eq!(output, expected);
    let decode = decoder(FrameMode::Chunks, &output);
    assert_eq!(decode, Ok(vec![message.as_bytes().to_vec()]));
}

// exigence: BRIEF-TEST-3
#[test]
fn frame_chunks_multiple_chunks() {
    let decode = decoder(FrameMode::Chunks, b"\n#4\n<rpc\n#3\n/>x\n##\n");
    assert_eq!(decode, Ok(vec![b"<rpc/>x".to_vec()]));
}

// exigence: BRIEF-TEST-3
#[test]
fn frame_chunks_read_byte_by_byte() {
    let flow = b"\n#4\n<rpc\n#3\n/>x\n##\n";
    let mut decoder = FrameDecoder::new(FrameMode::Chunks);
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut before_the_end = 0usize;
    for (i, byte) in flow.iter().enumerate() {
        let output = decoder.push(&[*byte]);
        assert!(output.is_ok(), "octet {i} : {output:?}");
        let mut output = output.unwrap_or_default();
        if i + 1 < flow.len() {
            before_the_end += output.len();
        }
        messages.append(&mut output);
    }
    assert_eq!(before_the_end, 0, "aucun message avant le dernier octet");
    assert_eq!(messages, vec![b"<rpc/>x".to_vec()]);
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test]
async fn frame_chunks_initial_zero_refused() {
    let flow = b"\n#012\nabcdefghijkl\n##\n";
    let direct = decoder(FrameMode::Chunks, flow);
    assert!(matches!(direct, Err(ConnectionError::InvalidFrame { .. })));
    // Le décodeur est inutilisable après l'erreur.
    let mut decoder = FrameDecoder::new(FrameMode::Chunks);
    let first_one = decoder.push(flow);
    let following = decoder.push(b"\n#1\na\n##\n");
    assert!(matches!(
        first_one,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    assert!(matches!(
        following,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    // Côté transport : erreur typée puis canal fermé.
    let (first, second, send) = transport_receives_in_chunks(flow).await;
    assert!(matches!(
        first,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    assert!(matches!(second, Err(ConnectionError::ClosedSession)));
    assert!(matches!(send, Err(ConnectionError::ClosedSession)));
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test]
async fn frame_chunks_size_zero_refused() {
    let direct = decoder(FrameMode::Chunks, b"\n#0\n");
    assert!(matches!(direct, Err(ConnectionError::InvalidFrame { .. })));
    let with_sequence = decoder(FrameMode::Chunks, b"\n#0\n\n##\n");
    assert!(matches!(
        with_sequence,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    let (first, second, send) = transport_receives_in_chunks(b"\n#0\n").await;
    assert!(matches!(
        first,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    assert!(matches!(second, Err(ConnectionError::ClosedSession)));
    assert!(matches!(send, Err(ConnectionError::ClosedSession)));
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test]
async fn frame_chunks_size_too_large_refused() {
    // 4294967296 = 4294967295 + 1 : plus grand que la borne du format.
    let direct = decoder(FrameMode::Chunks, b"\n#4294967296\n");
    assert!(matches!(direct, Err(ConnectionError::InvalidFrame { .. })));
    // Plus de 10 chiffres.
    let eleven = decoder(FrameMode::Chunks, b"\n#99999999999\n");
    assert!(matches!(eleven, Err(ConnectionError::InvalidFrame { .. })));
    // Même en un seul appel avec des données derrière.
    let with_data = decoder(FrameMode::Chunks, b"\n#4294967296\nabcd\n##\n");
    assert!(matches!(
        with_data,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    let (first, second, send) = transport_receives_in_chunks(b"\n#4294967296\n").await;
    assert!(matches!(
        first,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    assert!(matches!(second, Err(ConnectionError::ClosedSession)));
    assert!(matches!(send, Err(ConnectionError::ClosedSession)));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn frame_chunks_invalid_character_refused() {
    let digit_then_letter = decoder(FrameMode::Chunks, b"\n#1a\n");
    assert!(matches!(
        digit_then_letter,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    let without_digit = decoder(FrameMode::Chunks, b"\n#\n");
    assert!(matches!(
        without_digit,
        Err(ConnectionError::InvalidFrame { .. })
    ));
    let without_initial_lf = decoder(FrameMode::Chunks, b"#4\n");
    assert!(matches!(
        without_initial_lf,
        Err(ConnectionError::InvalidFrame { .. })
    ));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn frame_chunks_end_without_chunk_refused() {
    let direct = decoder(FrameMode::Chunks, b"\n##\n");
    assert!(matches!(direct, Err(ConnectionError::InvalidFrame { .. })));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn frame_chunks_end_message_10_refused() {
    // Un équipement resté en NETCONF 1.0 envoie ]]>]]> à la place d'un en-tête de morceau.
    let direct = decoder(FrameMode::Chunks, b"<rpc-reply/>]]>]]>");
    assert!(matches!(direct, Err(ConnectionError::InvalidFrame { .. })));
    let only = decoder(FrameMode::Chunks, b"]]>]]>");
    assert!(matches!(only, Err(ConnectionError::InvalidFrame { .. })));
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn frame_chunks_huge_announced_without_allocation() {
    // Limite au-dessus de 4294967295 : la taille annoncée est acceptée, mais rien n'est réservé.
    let limit = usize::try_from(1u64 << 40).unwrap_or(usize::MAX);
    let prior = resident_memory();
    let start = Instant::now();
    let mut decoder = FrameDecoder::new(FrameMode::Chunks).with_limit(limit);
    let mut flow = b"\n#4294967295\n".to_vec();
    flow.extend_from_slice(b"0123456789");
    let pushed = decoder.push(&flow);
    let end = decoder.terminate();
    let duration = start.elapsed();
    assert!(matches!(pushed, Ok(ref messages) if messages.is_empty()));
    assert!(matches!(end, Err(ConnectionError::InvalidFrame { .. })));
    assert!(duration < Duration::from_secs(1), "durée : {duration:?}");
    if let (Some(prior), Some(after)) = (prior, resident_memory()) {
        let increase = after.saturating_sub(prior);
        assert!(increase < 64 * 1024 * 1024, "hausse de {increase} octets");
    }
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test]
async fn frame_message_too_big_refused() {
    let limit = MIB;
    assert_eq!(
        FrameDecoder::new(FrameMode::Chunks)
            .with_limit(limit)
            .limit(),
        limit
    );
    let exact = vec![b'a'; limit];
    let one_too_many = vec![b'a'; limit + 1];

    // Mode morceaux : limite acceptée, limite + 1 refusée.
    let accepted = FrameDecoder::new(FrameMode::Chunks)
        .with_limit(limit)
        .push(&frame_chunks_by_hand(&exact));
    assert_eq!(accepted, Ok(vec![exact.clone()]));
    let refused = FrameDecoder::new(FrameMode::Chunks)
        .with_limit(limit)
        .push(&frame_chunks_by_hand(&one_too_many));
    assert!(matches!(
        refused,
        Err(ConnectionError::MessageTooBig { limit: l }) if l == limit
    ));
    // La taille annoncée suffit, sans attendre les données.
    let announcement = FrameDecoder::new(FrameMode::Chunks)
        .with_limit(limit)
        .push(format!("\n#{}\n", limit + 1).as_bytes());
    assert!(matches!(
        announcement,
        Err(ConnectionError::MessageTooBig { limit: l }) if l == limit
    ));
    // Le cumul des morceaux d'un même message compte.
    let mut two_chunks = format!("\n#{}\n", 600_000).into_bytes();
    two_chunks.extend(vec![b'a'; 600_000]);
    two_chunks.extend_from_slice(format!("\n#{}\n", limit + 1 - 600_000).as_bytes());
    two_chunks.extend(vec![b'a'; limit + 1 - 600_000]);
    two_chunks.extend_from_slice(b"\n##\n");
    let total = FrameDecoder::new(FrameMode::Chunks)
        .with_limit(limit)
        .push(&two_chunks);
    assert!(matches!(
        total,
        Err(ConnectionError::MessageTooBig { limit: l }) if l == limit
    ));

    // Mode fin de message : même règle, sur la charge utile seulement.
    let mut flow_exact = exact.clone();
    flow_exact.extend_from_slice(END_OF_MESSAGE);
    let accepted_10 = FrameDecoder::new(FrameMode::EndOfMessage)
        .with_limit(limit)
        .push(&flow_exact);
    assert_eq!(accepted_10, Ok(vec![exact.clone()]));
    let mut flow_too_much = one_too_many.clone();
    flow_too_much.extend_from_slice(END_OF_MESSAGE);
    let refused_10 = FrameDecoder::new(FrameMode::EndOfMessage)
        .with_limit(limit)
        .push(&flow_too_much);
    assert!(matches!(
        refused_10,
        Err(ConnectionError::MessageTooBig { limit: l }) if l == limit
    ));

    // Côté transport : erreur typée puis canal fermé.
    let (client, mut pair) = tokio::io::duplex(4 * MIB);
    let timeouts = TransportTimeouts {
        connection: Duration::from_secs(5),
        response: Duration::from_secs(5),
    };
    let mut transport = TransportNetconf::on_flow(client, timeouts).with_limit(limit);
    ok(pair.write_all(&flow_too_much).await, "écriture du pair");
    let received = transport.receive().await;
    let after = transport.receive().await;
    assert!(matches!(
        received,
        Err(ConnectionError::MessageTooBig { limit: l }) if l == limit
    ));
    assert!(matches!(after, Err(ConnectionError::ClosedSession)));
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn frame_end_message_separator_cut() {
    let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
    let first_one = decoder.push(b"<a/>]]>]");
    let second = decoder.push(b"]>");
    assert_eq!(first_one, Ok(Vec::new()));
    assert_eq!(second, Ok(vec![b"<a/>".to_vec()]));

    // Quelle que soit la position de la coupure dans le séparateur.
    let flow = b"<a/>]]>]]>";
    for outage in 1..flow.len() {
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
        let mut messages = Vec::new();
        for slice in [&flow[..outage], &flow[outage..]] {
            let mut output = decoder.push(slice).unwrap_or_default();
            messages.append(&mut output);
        }
        assert_eq!(messages, vec![b"<a/>".to_vec()], "coupure à {outage}");
    }
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn frame_end_message_multiple_messages() {
    let decode = decoder(FrameMode::EndOfMessage, b"<a/>]]>]]><b/>]]>]]>");
    assert_eq!(decode, Ok(vec![b"<a/>".to_vec(), b"<b/>".to_vec()]));
}

// exigence: BRIEF-TEST-3
#[test]
fn frame_end_message_blanks_between_messages() {
    // Les blancs entre deux messages, avant le début du suivant, sont ignorés.
    let decode = decoder(
        FrameMode::EndOfMessage,
        b"<a/>]]>]]>\r\n \t<b/>]]>]]>\n<c/>]]>]]>",
    );
    assert_eq!(
        decode,
        Ok(vec![b"<a/>".to_vec(), b"<b/>".to_vec(), b"<c/>".to_vec()])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn frame_end_message_empty_message_refused() {
    let only = decoder(FrameMode::EndOfMessage, b"]]>]]>");
    assert!(matches!(only, Err(ConnectionError::InvalidFrame { .. })));
    let blanks = decoder(FrameMode::EndOfMessage, b" \r\n\t]]>]]>");
    assert!(matches!(blanks, Err(ConnectionError::InvalidFrame { .. })));
}

// exigence: RFC6241-8.1-MUST-5
#[test]
fn frame_change_mode_rereads_bytes() {
    // Un <hello> en fin de message et le message suivant en morceaux dans la même lecture.
    let mut flow = b"<hello/>]]>]]>".to_vec();
    flow.extend_from_slice(b"\n#6\n<rpc/>\n##\n");
    let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
    let fed = decoder.feed(&flow);
    assert!(fed.is_ok());
    assert_eq!(decoder.next(), Ok(Some(b"<hello/>".to_vec())));
    decoder.change_mode(FrameMode::Chunks);
    assert_eq!(decoder.mode(), FrameMode::Chunks);
    assert_eq!(decoder.next(), Ok(Some(b"<rpc/>".to_vec())));
    assert_eq!(decoder.next(), Ok(None));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn frame_change_mode_in_middle_message_refused() {
    let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
    let fed = decoder.feed(b"<hel");
    assert!(fed.is_ok());
    decoder.change_mode(FrameMode::Chunks);
    let next = decoder.next();
    assert!(matches!(
        next,
        Err(ConnectionError::InvalidFrame { .. })
    ));
}

// ---------------------------------------------------------------------------------------
// Propriétés (proptest)
// ---------------------------------------------------------------------------------------

/// Texte quelconque de 1 caractère à environ 48 Kio, avec parfois `]]>]]>` en donnée.
fn arbitrary_text() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            4 => "\\PC{1,40}",
            1 => Just("]]>]]>".to_owned()),
        ],
        1..=300,
    )
    .prop_map(|chunks| chunks.concat())
}

/// Texte quelconque sans séparateur : on filtre ensuite les messages mal cadrables.
fn text_without_separator() -> impl Strategy<Value = String> {
    prop::collection::vec("\\PC{1,40}", 1..=300).prop_map(|chunks| chunks.concat())
}

/// Octets quelconques (0 à 8 Kio) ou tirés d'un alphabet qui touche les états du décodeur.
fn hostile_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..=8192),
        prop::collection::vec(
            prop::sample::select(b"\n#0123456789]> x\r".to_vec()),
            0..=600
        ),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 64,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-3, BRIEF-TEST-2
    #[test]
    fn prop_trame_morceaux_aller_retour(
        message in arbitrary_text(),
        outages in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        let flow = encode_frame(message.as_bytes(), FrameMode::Chunks);
        let mut decoder = FrameDecoder::new(FrameMode::Chunks);
        let mut output: Vec<Vec<u8>> = Vec::new();
        for slice in slices(&flow, &outages) {
            let pushed = decoder.push(slice);
            prop_assert!(pushed.is_ok(), "erreur : {:?}", pushed);
            output.append(&mut pushed.unwrap_or_default());
        }
        prop_assert_eq!(output, vec![message.as_bytes().to_vec()]);
    }

    // exigence: RFC6242-4.3-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_trame_fin_de_message_aller_retour(
        message in text_without_separator(),
        outages in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        let bytes = message.as_bytes();
        // Un message ne se cadre que s'il ne contient pas ]]>]]> et si le séparateur ajouté
        // n'en crée pas un plus tôt (fin en « ]]> ») ; les blancs de tête sont ignorés.
        let mut avec_fin = bytes.to_vec();
        avec_fin.extend_from_slice(END_OF_MESSAGE);
        let first_one = avec_fin
            .windows(END_OF_MESSAGE.len())
            .position(|w| w == END_OF_MESSAGE);
        prop_assume!(first_one == Some(bytes.len()));
        prop_assume!(!bytes.starts_with(b" ") && !bytes.starts_with(b"\t"));
        prop_assume!(!bytes.starts_with(b"\r") && !bytes.starts_with(b"\n"));

        let flow = encode_frame(bytes, FrameMode::EndOfMessage);
        let mut decoder = FrameDecoder::new(FrameMode::EndOfMessage);
        let mut output: Vec<Vec<u8>> = Vec::new();
        for slice in slices(&flow, &outages) {
            let pushed = decoder.push(slice);
            prop_assert!(pushed.is_ok(), "erreur : {:?}", pushed);
            output.append(&mut pushed.unwrap_or_default());
        }
        prop_assert_eq!(output, vec![bytes.to_vec()]);
    }

    // exigence: RFC6242-4.2-MUST-2, BRIEF-TEST-2
    #[test]
    fn prop_trame_decodage_sans_panique(
        bytes in hostile_bytes(),
        outages in prop::collection::vec(any::<usize>(), 0..12),
        en_morceaux in any::<bool>(),
    ) {
        let mode = if en_morceaux { FrameMode::Chunks } else { FrameMode::EndOfMessage };
        let mut decoder = FrameDecoder::new(mode);
        let mut messages: Vec<Vec<u8>> = Vec::new();
        let mut error: Option<ConnectionError> = None;
        for slice in slices(&bytes, &outages) {
            match decoder.push(slice) {
                Ok(mut output) => {
                    prop_assert!(error.is_none(), "un appel réussit après une erreur");
                    messages.append(&mut output);
                }
                Err(e) => {
                    prop_assert!(
                        matches!(
                            e,
                            ConnectionError::InvalidFrame { .. }
                                | ConnectionError::MessageTooBig { .. }
                        ),
                        "erreur inattendue : {:?}", e
                    );
                    if let Some(first_one) = &error {
                        prop_assert_eq!(
                            std::mem::discriminant(first_one),
                            std::mem::discriminant(&e)
                        );
                    }
                    error = Some(e);
                }
            }
        }
        let _fin = decoder.terminate();

        // Même flux par alimenter / suivant : mêmes messages quand tout est valide.
        if error.is_none() {
            let mut other = FrameDecoder::new(mode);
            let mut messages_autre: Vec<Vec<u8>> = Vec::new();
            for slice in slices(&bytes, &outages) {
                prop_assert!(other.feed(slice).is_ok());
                loop {
                    match other.next() {
                        Ok(Some(m)) => messages_autre.push(m),
                        Ok(None) => break,
                        Err(e) => {
                            prop_assert!(false, "suivant a échoué : {:?}", e);
                            break;
                        }
                    }
                }
            }
            prop_assert_eq!(messages, messages_autre);
        }
    }
}

// ---------------------------------------------------------------------------------------
// Équipements d'en face
// ---------------------------------------------------------------------------------------

/// Simulateur `nos-testkit` avec des identifiants tirés au hasard.
struct Sim {
    handle: SimulatorHandle,
    user: String,
    password: String,
}

impl Sim {
    async fn start() -> Sim {
        let user = random("u");
        let password = random("m");
        let config = ConfigSimulator::new_value(
            &random("sim"),
            AuthSim::Password {
                user: user.clone(),
                password: password.clone(),
            },
        );
        let handle = ok(
            Simulator::start(config).await,
            "démarrage du simulateur",
        );
        Sim {
            handle,
            user,
            password,
        }
    }

    fn target(&self, verification: HostVerification) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            verification,
        );
        target.port = self.handle.address().port();
        target
    }

    fn reliable_target(&self) -> SshTarget {
        self.target(HostVerification::Fingerprint(
            self.handle.fingerprint_host_key(),
        ))
    }
}

/// Ce que le faux serveur doit faire de son `<hello>`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hello {
    /// Envoyé dès l'ouverture du sous-système.
    Immediate,
    /// Jamais envoyé.
    Never,
}

/// État partagé du faux serveur : ce qu'il a vu passer.
struct SpyStatus {
    password: String,
    hello: Hello,
    authentications: AtomicUsize,
    requests: Mutex<Vec<String>>,
    received_list: Mutex<Vec<u8>>,
}

#[derive(Clone)]
struct SpyServer {
    state: Arc<SpyStatus>,
}

struct SpySession {
    state: Arc<SpyStatus>,
}

impl russh::server::Server for SpyServer {
    type Handler = SpySession;

    fn new_client(&mut self, _address: Option<std::net::SocketAddr>) -> SpySession {
        SpySession {
            state: self.state.clone(),
        }
    }
}

impl russh::server::Handler for SpySession {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> Result<Auth, Self::Error> {
        self.state.authentications.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_password(
        &mut self,
        _user: &str,
        password: &str,
    ) -> Result<Auth, Self::Error> {
        self.state.authentications.fetch_add(1, Ordering::SeqCst);
        if password == self.state.password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        response: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        response.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut requests) = self.state.requests.lock() {
            requests.push(format!("sous-système:{name}"));
        }
        if name != "netconf" {
            session.channel_failure(channel)?;
            return Ok(());
        }
        session.channel_success(channel)?;
        if self.state.hello == Hello::Immediate {
            let frame = encode_frame(HELLO_SERVER_11.as_bytes(), FrameMode::EndOfMessage);
            session.data(channel, frame)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut requests) = self.state.requests.lock() {
            requests.push("shell".to_owned());
        }
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        _command: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut requests) = self.state.requests.lock() {
            requests.push("exec".to_owned());
        }
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut received_list) = self.state.received_list.lock() {
            received_list.extend_from_slice(data);
        }
        Ok(())
    }
}

/// Faux serveur SSH en marche ; il s'arrête quand l'objet est détruit.
struct Spy {
    port: u16,
    user: String,
    password: String,
    fingerprint: String,
    openssh_key: String,
    state: Arc<SpyStatus>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Spy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Spy {
    async fn start(hello: Hello) -> Spy {
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        use russh::keys::{HashAlg, PrivateKey};
        let listen = ok(
            tokio::net::TcpListener::bind(("127.0.0.1", 0)).await,
            "écoute du faux serveur",
        );
        let port = ok(listen.local_addr(), "adresse du faux serveur").port();
        let key = ok(
            PrivateKey::new(
                KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed())),
                "",
            ),
            "clé d'hôte du faux serveur",
        );
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let openssh_key = ok(
            key.public_key().to_openssh(),
            "clé publique au format OpenSSH",
        );
        let configuration = Arc::new(russh::server::Config {
            keys: vec![key],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let password = random("m");
        let state = Arc::new(SpyStatus {
            password: password.clone(),
            hello,
            authentications: AtomicUsize::new(0),
            requests: Mutex::new(Vec::new()),
            received_list: Mutex::new(Vec::new()),
        });
        let mut server = SpyServer { state: state.clone() };
        let task = tokio::spawn(async move {
            let _ = server.run_on_socket(configuration, &listen).await;
        });
        Spy {
            port,
            user: random("u"),
            password,
            fingerprint,
            openssh_key,
            state,
            task,
        }
    }

    fn target(&self, verification: HostVerification) -> SshTarget {
        let mut target = SshTarget::new_value(
            "127.0.0.1",
            &self.user,
            Authentication::Password(Secret::new(self.password.clone())),
            verification,
        );
        target.port = self.port;
        target
    }

    fn attempts(&self) -> usize {
        self.state.authentications.load(Ordering::SeqCst)
    }

    fn requests(&self) -> Vec<String> {
        self.state
            .requests
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    fn received_list(&self) -> Vec<u8> {
        self.state
            .received_list
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default()
    }
}

/// Connexion bornée à 60 s (un blocage devient un échec).
async fn connect(
    target: &SshTarget,
    timeouts: TransportTimeouts,
) -> Result<TransportNetconf<SshFlow>, ConnectionError> {
    bound(TransportNetconf::connect_ssh(target, timeouts)).await
}

/// Nombre de messages `<hello>` du journal du simulateur dans un sens donné.
fn hellos_from_log(sim: &SimulatorHandle, direction: Direction) -> usize {
    sim.log()
        .iter()
        .filter(|m| m.direction == direction && m.xml.contains("<hello"))
        .count()
}

// ---------------------------------------------------------------------------------------
// Session SSH
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-3-MUST-2, RFC6241-8.1-MUST-1
#[tokio::test]
async fn session_ssh_sub_system_netconf() {
    // Faux serveur : la demande SSH reçue est un sous-système « netconf », jamais un shell.
    let spy = Spy::start(Hello::Immediate).await;
    let target = spy.target(HostVerification::Fingerprint(spy.fingerprint.clone()));
    let mut transport = ok(
        connect(&target, TransportTimeouts::default()).await,
        "connexion au faux serveur",
    );
    assert_eq!(spy.requests(), vec!["sous-système:netconf".to_owned()]);
    ok(
        transport.send(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let hello = ok(bound(transport.receive()).await, "réception du hello");
    assert_eq!(hello, HELLO_SERVER_11.as_bytes());
    // Le faux serveur a reçu le <hello> du client, suivi de ]]>]]>.
    let expected = encode_frame(HELLO_CLIENT.as_bytes(), FrameMode::EndOfMessage);
    assert!(wait(|| spy.received_list() == expected).await);
    ok(transport.close().await, "fermeture");

    // Simulateur : les deux <hello> sont échangés dès l'ouverture du sous-système.
    let sim = Sim::start().await;
    let mut transport = ok(
        connect(&sim.reliable_target(), TransportTimeouts::default()).await,
        "connexion au simulateur",
    );
    ok(
        transport.send(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let hello_sim = ok(bound(transport.receive()).await, "hello du simulateur");
    assert!(String::from_utf8_lossy(&hello_sim).contains("<hello"));
    assert!(
        wait(|| hellos_from_log(&sim.handle, Direction::Received) == 1).await,
        "le simulateur n'a pas reçu le hello du client"
    );
    assert_eq!(hellos_from_log(&sim.handle, Direction::Sent), 1);
    ok(transport.close().await, "fermeture");
    sim.handle.stop().await;
}

// exigence: RFC6242-3-MUST-2
#[tokio::test]
async fn session_default_port_830() {
    let spy = Spy::start(Hello::Immediate).await;
    // Une cible neuve vise le port IANA de NETCONF sur SSH, sans connexion réelle.
    let fresh = SshTarget::new_value(
        "127.0.0.1",
        "u",
        Authentication::Password(Secret::new(random("m"))),
        HostVerification::Fingerprint(OTHER_FINGERPRINT.to_owned()),
    );
    assert_eq!(NETCONF_DEFAULT_PORT, 830);
    assert_eq!(fresh.port, 830);
    assert_eq!(fresh.address(), "127.0.0.1:830");
    // Le transport se connecte bien au port de la cible (ici celui du faux serveur).
    let target = spy.target(HostVerification::Fingerprint(spy.fingerprint.clone()));
    assert_ne!(target.port, 830);
    let transport = ok(
        connect(&target, TransportTimeouts::default()).await,
        "connexion au port choisi",
    );
    assert_eq!(spy.requests(), vec!["sous-système:netconf".to_owned()]);
    ok(transport.close().await, "fermeture");
}

// exigence: RFC6242-6-MUST-1, NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn session_host_key_expected_accepted() {
    let sim = Sim::start().await;
    let target = sim.reliable_target();
    let transport = ok(
        connect(&target, TransportTimeouts::default()).await,
        "connexion avec l'empreinte attendue",
    );
    assert_eq!(transport.name(), target.address());
    assert_eq!(transport.mode(), FrameMode::EndOfMessage);
    ok(transport.close().await, "fermeture");
    sim.handle.stop().await;
}

// exigence: RFC6242-6-MUST-1, NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn session_host_key_known_hosts_accepted() {
    let spy = Spy::start(Hello::Immediate).await;
    let path: PathBuf = std::env::temp_dir().join(random("nos-wp118t-kh-"));
    ok(
        std::fs::write(
            &path,
            format!("[127.0.0.1]:{} {}\n", spy.port, spy.openssh_key),
        ),
        "écriture du known_hosts",
    );
    let target = spy.target(HostVerification::KnownFile(path.clone()));
    let outcome = connect(&target, TransportTimeouts::default()).await;
    let _ = std::fs::remove_file(&path);
    let transport = ok(outcome, "connexion avec known_hosts");
    assert_eq!(spy.requests(), vec!["sous-système:netconf".to_owned()]);
    ok(transport.close().await, "fermeture");
}

// exigence: RFC6242-6-MUST-1
#[tokio::test]
async fn session_host_key_different_rejected() {
    let spy = Spy::start(Hello::Immediate).await;
    let target = spy.target(HostVerification::Fingerprint(OTHER_FINGERPRINT.to_owned()));
    let outcome = connect(&target, TransportTimeouts::default()).await;
    assert!(outcome.is_err());
    let error = outcome.err();
    assert!(matches!(
        error.as_ref().map(ConnectionError::cause),
        Some(ConnectionError::HostKeyRefused { fingerprint_received, fingerprint_expected, .. })
            if *fingerprint_received == spy.fingerprint
                && fingerprint_expected.as_deref() == Some(OTHER_FINGERPRINT)
    ));
    let text = error.map(|e| e.to_string()).unwrap_or_default();
    assert!(text.contains(&spy.fingerprint), "texte : {text}");
    assert!(text.contains(OTHER_FINGERPRINT), "texte : {text}");
    // Rien n'a été envoyé au serveur avant le refus : ni mot de passe, ni sous-système.
    assert_eq!(spy.attempts(), 0);
    assert!(spy.requests().is_empty());
    assert!(spy.received_list().is_empty());
}

// exigence: RFC6242-6-MUST-1
#[tokio::test]
async fn session_host_key_unknown_rejected() {
    let spy = Spy::start(Hello::Immediate).await;
    // Aucune clé connue pour cet hôte : le fichier ne parle que d'un autre hôte.
    let path: PathBuf = std::env::temp_dir().join(random("nos-wp118t-kh-"));
    ok(
        std::fs::write(&path, format!("[192.0.2.1]:830 {}\n", spy.openssh_key)),
        "écriture du known_hosts",
    );
    let target = spy.target(HostVerification::KnownFile(path.clone()));
    let outcome = connect(&target, TransportTimeouts::default()).await;
    let _ = std::fs::remove_file(&path);
    assert!(outcome.is_err());
    let error = outcome.err();
    assert!(matches!(
        error.as_ref().map(ConnectionError::cause),
        Some(ConnectionError::HostKeyRefused { fingerprint_received, fingerprint_expected: None, .. })
            if *fingerprint_received == spy.fingerprint
    ));
    assert_eq!(spy.attempts(), 0);
    assert!(spy.requests().is_empty());
}

// exigence: RFC6242-6-MUST-2
#[tokio::test]
async fn session_password_rejected() {
    let sim = Sim::start().await;
    let mut target = sim.reliable_target();
    target.authentication = Authentication::Password(Secret::new(random("faux")));
    let outcome = connect(&target, TransportTimeouts::default()).await;
    assert!(outcome.is_err());
    let error = outcome.err();
    assert!(matches!(
        error.as_ref().map(ConnectionError::cause),
        Some(ConnectionError::AuthenticationDenied { host, user })
            if *user == sim.user && host.contains("127.0.0.1")
    ));
    let text = error.map(|e| e.to_string()).unwrap_or_default();
    assert!(text.contains(&sim.user), "texte : {text}");
    assert!(text.contains("127.0.0.1"), "texte : {text}");
    assert_eq!(sim.handle.sessions_open(), 0);
    sim.handle.stop().await;
}

// exigence: BRIEF-TEST-3
#[tokio::test]
async fn session_connection_refused() {
    let port = port_closed();
    let mut target = SshTarget::new_value(
        "127.0.0.1",
        "utilisateur",
        Authentication::Password(Secret::new(random("m"))),
        HostVerification::Fingerprint(OTHER_FINGERPRINT.to_owned()),
    );
    target.port = port;
    let start = Instant::now();
    let outcome = connect(&target, TransportTimeouts::default()).await;
    let duration = start.elapsed();
    assert!(duration < Duration::from_secs(5), "durée : {duration:?}");
    assert!(outcome.is_err());
    let error = outcome.err();
    assert!(matches!(
        error.as_ref().map(ConnectionError::cause),
        Some(ConnectionError::Network { .. })
    ));
    let text = error.map(|e| e.to_string()).unwrap_or_default();
    assert!(
        text.contains(&format!("127.0.0.1:{port}")),
        "texte : {text}"
    );
}

// exigence: RFC6241-8.1-MUST-1
#[tokio::test]
async fn session_device_silent_timeout() {
    let spy = Spy::start(Hello::Never).await;
    let target = spy.target(HostVerification::Fingerprint(spy.fingerprint.clone()));
    let timeouts = TransportTimeouts {
        connection: Duration::from_secs(10),
        response: Duration::from_secs(2),
    };
    let mut transport = ok(connect(&target, timeouts).await, "connexion");
    assert_eq!(transport.timeouts(), timeouts);
    transport.current_operation("hello");
    let start = Instant::now();
    let received = bound(transport.receive()).await;
    let duration = start.elapsed();
    assert!(
        duration >= Duration::from_secs(2) && duration <= Duration::from_secs(4),
        "durée : {duration:?}"
    );
    assert!(matches!(
        received,
        Err(ConnectionError::TimeoutExceeded { ref operation, .. }) if operation == "hello"
    ));
    // Après une erreur, le transport est inutilisable.
    let after = transport.receive().await;
    assert!(matches!(after, Err(ConnectionError::ClosedSession)));
}

// exigence: BRIEF-TEST-3
#[tokio::test]
async fn session_clean_close() {
    let sim = Sim::start().await;
    let mut transport = ok(
        connect(&sim.reliable_target(), TransportTimeouts::default()).await,
        "connexion",
    );
    ok(
        transport.send(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let _ = ok(bound(transport.receive()).await, "hello du simulateur");
    assert!(
        wait(|| sim.handle.sessions_open() == 1).await,
        "le simulateur ne voit pas la session"
    );
    // `close(self)` consomme le transport : un envoi après la fermeture ne compile pas.
    let closing = transport.close().await;
    assert!(closing.is_ok(), "fermeture : {closing:?}");
    assert!(
        wait(|| sim.handle.sessions_open() == 0).await,
        "le simulateur ne voit pas la fin de session"
    );
    sim.handle.stop().await;
}

/// Tampon partagé qui reçoit les événements `tracing`.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut buffer) = self.0.lock() {
            buffer.extend_from_slice(bytes);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;

    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

// exigence: BRIEF-SEC-1
#[tokio::test]
async fn session_error_without_secret() {
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let sim = Sim::start().await;
    let wrong_password = random("secret-");
    let mut target = sim.reliable_target();
    target.authentication =
        Authentication::Password(Secret::new(wrong_password.clone()));
    let outcome = connect(&target, TransportTimeouts::default()).await;
    assert!(outcome.is_err());
    let error = outcome.err();
    assert!(matches!(
        error.as_ref().map(ConnectionError::cause),
        Some(ConnectionError::AuthenticationDenied { .. })
    ));
    let display = error.as_ref().map(|e| e.to_string()).unwrap_or_default();
    let debug = format!("{error:?}");
    let debug_target = format!("{target:?}");
    let traces = String::from_utf8_lossy(&capture.0.lock().map(|t| t.clone()).unwrap_or_default())
        .into_owned();
    assert!(!display.is_empty());
    assert!(
        !display.contains(&wrong_password),
        "Display : {display}"
    );
    assert!(!debug.contains(&wrong_password), "Debug : {debug}");
    assert!(!debug_target.contains(&wrong_password));
    assert!(!traces.contains(&wrong_password), "tracing : {traces}");
    assert!(!display.contains(&sim.password));
    assert!(!debug.contains(&sim.password));
    assert!(!traces.contains(&sim.password));
    sim.handle.stop().await;
}

// exigence: BRIEF-SEC-1
#[test]
fn secret_absent_named_variable() {
    let variable = random("NOS_WP118T_ABSENTE_").to_uppercase();
    let outcome = Secret::from_env(&variable);
    assert!(matches!(
        outcome,
        Err(ConnectionError::SecretAbsent { variable: ref v }) if *v == variable
    ));
}
