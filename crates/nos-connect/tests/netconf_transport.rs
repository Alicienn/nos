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
//! sans `unsafe` (`unsafe_code = "forbid"`), donc `Secret::nouveau` remplace `depuis_env`.
//! Aucun test ne réserve de mémoire d'après une taille annoncée.
//
// exigence-na: RFC6241-8.1-MUST-1 le traitement complet du <hello> (capacités, session-id) est dans WP119T ; ici seul l'échange des deux <hello> est observé

use std::collections::hash_map::RandomState;
use std::future::Future;
use std::hash::{BuildHasher, Hasher};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::erreurs::ErreurConnexion;
use nos_connect::netconf_transport::{
    Authentification, CibleSsh, DecodeurTrames, DelaisTransport, FIN_DE_MESSAGE, FluxSsh,
    ModeTrames, PORT_NETCONF_DEFAUT, Secret, TransportNetconf, VerificationHote, encoder_trame,
};
use nos_testkit::sim_netconf::{
    Authentification as AuthSim, ConfigSimulateur, PoigneeSimulateur, Sens, Simulateur,
};
use proptest::prelude::*;
use russh::server::{Auth, ChannelOpenHandle, Msg, Server as _, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const HELLO_CLIENT: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities></hello>"#;
const HELLO_SERVEUR_11: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities><session-id>4</session-id></hello>"#;
const HELLO_SERVEUR_10: &str = r#"<hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>5</session-id></hello>"#;
/// Empreinte bien formée (`SHA256:` et 43 caractères base64) qui n'est celle d'aucune clé du test.
const EMPREINTE_AUTRE: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const MIO: usize = 1_048_576;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect : le lint du workspace vise aussi les tests)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Nanosecondes depuis l'époque (0 si l'horloge est avant).
fn nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`, générée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let mut sortie = String::from(prefixe);
    for _ in 0..2 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos());
        sortie.push_str(&format!("{:016x}", h.finish()));
    }
    sortie
}

/// Graine de 32 octets pour une clé d'hôte du faux serveur.
fn graine() -> [u8; 32] {
    let mut octets = [0u8; 32];
    for (i, morceau) in octets.chunks_mut(8).enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_usize(i);
        h.write_u128(nanos());
        morceau.copy_from_slice(&h.finish().to_le_bytes());
    }
    octets
}

/// Borne la durée d'une attente : un blocage devient un échec.
async fn borne<T>(futur: impl Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(60), futur)
        .await
        .unwrap_or_else(|_| panic!("délai du test dépassé"))
}

/// Attend (au plus 10 s) qu'une condition devienne vraie ; rend sa dernière valeur.
async fn attendre(condition: impl Fn() -> bool) -> bool {
    let fin = Instant::now() + Duration::from_secs(10);
    while Instant::now() < fin {
        if condition() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    condition()
}

/// Un port TCP où personne n'écoute (réservé puis libéré aussitôt).
fn port_ferme() -> u16 {
    let ecoute = ok(std::net::TcpListener::bind(("127.0.0.1", 0)), "port libre");
    ok(ecoute.local_addr(), "adresse du port libre").port()
}

/// Mémoire résidente du processus, en octets (Linux seulement).
fn memoire_residente() -> Option<u64> {
    let texte = std::fs::read_to_string("/proc/self/statm").ok()?;
    let pages: u64 = texte.split_whitespace().nth(1)?.parse().ok()?;
    Some(pages * 4096)
}

/// Coupe `octets` aux positions données (réduites modulo la longueur) : tranches non vides.
fn tranches<'a>(octets: &'a [u8], coupures: &[usize]) -> Vec<&'a [u8]> {
    let mut points: Vec<usize> = coupures.iter().map(|c| c % (octets.len() + 1)).collect();
    points.sort_unstable();
    points.dedup();
    let mut resultat = Vec::new();
    let mut debut = 0;
    for p in points {
        if p > debut {
            resultat.push(&octets[debut..p]);
            debut = p;
        }
    }
    resultat.push(&octets[debut..]);
    resultat
}

/// Pousse tout le flux dans un décodeur neuf du mode donné.
fn decoder(mode: ModeTrames, flux: &[u8]) -> Result<Vec<Vec<u8>>, ErreurConnexion> {
    DecodeurTrames::nouveau(mode).pousser(flux)
}

/// Trame de morceaux écrite à la main (sans passer par l'encodeur testé).
fn trame_morceaux_a_la_main(charge: &[u8]) -> Vec<u8> {
    let mut flux = format!("\n#{}\n", charge.len()).into_bytes();
    flux.extend_from_slice(charge);
    flux.extend_from_slice(b"\n##\n");
    flux
}

/// Transport sur un flux en mémoire en mode morceaux ; le pair écrit `octets`. Rend le résultat
/// de deux `recevoir` puis d'un `envoyer` : après une trame invalide, la session est fermée.
async fn transport_recoit_en_morceaux(
    octets: &[u8],
) -> (
    Result<Vec<u8>, ErreurConnexion>,
    Result<Vec<u8>, ErreurConnexion>,
    Result<(), ErreurConnexion>,
) {
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let delais = DelaisTransport {
        connexion: Duration::from_secs(5),
        reponse: Duration::from_secs(5),
    };
    let mut transport = TransportNetconf::sur_flux(client, delais);
    transport.passer_aux_morceaux();
    ok(pair.write_all(octets).await, "écriture du pair");
    let premier = transport.recevoir().await;
    let second = transport.recevoir().await;
    let envoi = transport.envoyer(b"<rpc/>").await;
    drop(pair);
    (premier, second, envoi)
}

// ---------------------------------------------------------------------------------------
// Trames : encodeur et décodeur
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-4.1-MUST-1
#[tokio::test]
async fn trame_hello_fin_de_message() {
    let sortie = encoder_trame(HELLO_CLIENT.as_bytes(), ModeTrames::FinDeMessage);
    let mut attendu = HELLO_CLIENT.as_bytes().to_vec();
    attendu.extend_from_slice(b"]]>]]>");
    assert_eq!(sortie, attendu);
    assert!(sortie.ends_with(FIN_DE_MESSAGE));
    assert!(!sortie.starts_with(b"\n#"));

    // Sur le fil : un transport qui n'a pas basculé envoie le <hello> suivi de ]]>]]>.
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let mut transport = TransportNetconf::sur_flux(client, DelaisTransport::default());
    assert_eq!(transport.mode(), ModeTrames::FinDeMessage);
    ok(
        transport.envoyer(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let mut recu = vec![0u8; attendu.len()];
    ok(borne(pair.read_exact(&mut recu)).await, "lecture côté pair");
    assert_eq!(recu, attendu);
}

// exigence: RFC6241-8.1-MUST-5
#[tokio::test]
async fn trame_bascule_morceaux_si_1_1_des_deux_cotes() {
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let mut transport = TransportNetconf::sur_flux(client, DelaisTransport::default());
    assert_eq!(transport.mode(), ModeTrames::FinDeMessage);

    // Les deux <hello> annoncent base:1.1 ; ils restent cadrés par ]]>]]>.
    ok(
        transport.envoyer(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let mut recu = vec![0u8; HELLO_CLIENT.len() + FIN_DE_MESSAGE.len()];
    ok(
        borne(pair.read_exact(&mut recu)).await,
        "lecture du hello côté pair",
    );
    assert!(recu.ends_with(FIN_DE_MESSAGE));
    ok(
        pair.write_all(&encoder_trame(
            HELLO_SERVEUR_11.as_bytes(),
            ModeTrames::FinDeMessage,
        ))
        .await,
        "hello du pair",
    );
    let hello_pair = ok(borne(transport.recevoir()).await, "réception du hello");
    assert_eq!(hello_pair, HELLO_SERVEUR_11.as_bytes());
    // Le transport seul ne bascule pas : c'est le client qui décide, après lecture des <hello>.
    assert_eq!(transport.mode(), ModeTrames::FinDeMessage);

    transport.passer_aux_morceaux();
    assert_eq!(transport.mode(), ModeTrames::Morceaux);

    // Sens envoi : trame en morceaux.
    ok(transport.envoyer(b"<rpc/>").await, "envoi en morceaux");
    let attendu = b"\n#6\n<rpc/>\n##\n";
    let mut octets = vec![0u8; attendu.len()];
    ok(
        borne(pair.read_exact(&mut octets)).await,
        "lecture des morceaux",
    );
    assert_eq!(octets, attendu.to_vec());

    // Sens réception : trame en morceaux.
    ok(
        pair.write_all(b"\n#12\n<rpc-reply/>\n##\n").await,
        "réponse du pair",
    );
    let reponse = ok(borne(transport.recevoir()).await, "réception en morceaux");
    assert_eq!(reponse, b"<rpc-reply/>".to_vec());
}

// exigence: RFC6241-8.1-MUST-5, RFC6242-4.3-MUST-1
#[tokio::test]
async fn trame_reste_fin_de_message_si_1_0() {
    let (client, mut pair) = tokio::io::duplex(1 << 16);
    let mut transport = TransportNetconf::sur_flux(client, DelaisTransport::default());
    ok(
        transport.envoyer(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let mut recu = vec![0u8; HELLO_CLIENT.len() + FIN_DE_MESSAGE.len()];
    ok(borne(pair.read_exact(&mut recu)).await, "lecture du hello");
    // Le distant n'annonce que base:1.0 : le client n'appelle pas passer_aux_morceaux.
    ok(
        pair.write_all(&encoder_trame(
            HELLO_SERVEUR_10.as_bytes(),
            ModeTrames::FinDeMessage,
        ))
        .await,
        "hello du pair",
    );
    let hello_pair = ok(borne(transport.recevoir()).await, "réception du hello");
    assert_eq!(hello_pair, HELLO_SERVEUR_10.as_bytes());
    assert_eq!(transport.mode(), ModeTrames::FinDeMessage);

    ok(
        transport.envoyer(b"<rpc/>").await,
        "envoi en fin de message",
    );
    let mut octets = vec![0u8; b"<rpc/>]]>]]>".len()];
    ok(borne(pair.read_exact(&mut octets)).await, "lecture du rpc");
    assert_eq!(octets, b"<rpc/>]]>]]>".to_vec());

    ok(pair.write_all(b"<rpc-reply/>]]>]]>").await, "réponse");
    let reponse = ok(borne(transport.recevoir()).await, "réception du rpc-reply");
    assert_eq!(reponse, b"<rpc-reply/>".to_vec());
    assert_eq!(transport.mode(), ModeTrames::FinDeMessage);
}

// exigence: BRIEF-TEST-3
#[test]
fn trame_morceaux_encodage_exact() {
    let sortie = encoder_trame(b"<rpc/>", ModeTrames::Morceaux);
    assert_eq!(sortie, b"\n#6\n<rpc/>\n##\n".to_vec());
}

// exigence: BRIEF-TEST-3
#[test]
fn trame_morceaux_taille_en_octets() {
    // « <a>é€</a> » : 8 caractères, 12 octets UTF-8 (é = 2 octets, € = 3 octets).
    let message = "<a>é€</a>";
    assert_eq!(message.chars().count(), 8);
    assert_eq!(message.len(), 12);
    let sortie = encoder_trame(message.as_bytes(), ModeTrames::Morceaux);
    let mut attendu = b"\n#12\n".to_vec();
    attendu.extend_from_slice(message.as_bytes());
    attendu.extend_from_slice(b"\n##\n");
    assert_eq!(sortie, attendu);
    let decode = decoder(ModeTrames::Morceaux, &sortie);
    assert_eq!(decode, Ok(vec![message.as_bytes().to_vec()]));
}

// exigence: BRIEF-TEST-3
#[test]
fn trame_morceaux_plusieurs_morceaux() {
    let decode = decoder(ModeTrames::Morceaux, b"\n#4\n<rpc\n#3\n/>x\n##\n");
    assert_eq!(decode, Ok(vec![b"<rpc/>x".to_vec()]));
}

// exigence: BRIEF-TEST-3
#[test]
fn trame_morceaux_lecture_octet_par_octet() {
    let flux = b"\n#4\n<rpc\n#3\n/>x\n##\n";
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::Morceaux);
    let mut messages: Vec<Vec<u8>> = Vec::new();
    let mut avant_la_fin = 0usize;
    for (i, octet) in flux.iter().enumerate() {
        let sortie = decodeur.pousser(&[*octet]);
        assert!(sortie.is_ok(), "octet {i} : {sortie:?}");
        let mut sortie = sortie.unwrap_or_default();
        if i + 1 < flux.len() {
            avant_la_fin += sortie.len();
        }
        messages.append(&mut sortie);
    }
    assert_eq!(avant_la_fin, 0, "aucun message avant le dernier octet");
    assert_eq!(messages, vec![b"<rpc/>x".to_vec()]);
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test]
async fn trame_morceaux_zero_initial_refuse() {
    let flux = b"\n#012\nabcdefghijkl\n##\n";
    let direct = decoder(ModeTrames::Morceaux, flux);
    assert!(matches!(direct, Err(ErreurConnexion::TrameInvalide { .. })));
    // Le décodeur est inutilisable après l'erreur.
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::Morceaux);
    let premiere = decodeur.pousser(flux);
    let suivante = decodeur.pousser(b"\n#1\na\n##\n");
    assert!(matches!(
        premiere,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    assert!(matches!(
        suivante,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    // Côté transport : erreur typée puis canal fermé.
    let (premier, second, envoi) = transport_recoit_en_morceaux(flux).await;
    assert!(matches!(
        premier,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    assert!(matches!(second, Err(ErreurConnexion::SessionFermee)));
    assert!(matches!(envoi, Err(ErreurConnexion::SessionFermee)));
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test]
async fn trame_morceaux_taille_zero_refusee() {
    let direct = decoder(ModeTrames::Morceaux, b"\n#0\n");
    assert!(matches!(direct, Err(ErreurConnexion::TrameInvalide { .. })));
    let avec_suite = decoder(ModeTrames::Morceaux, b"\n#0\n\n##\n");
    assert!(matches!(
        avec_suite,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    let (premier, second, envoi) = transport_recoit_en_morceaux(b"\n#0\n").await;
    assert!(matches!(
        premier,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    assert!(matches!(second, Err(ErreurConnexion::SessionFermee)));
    assert!(matches!(envoi, Err(ErreurConnexion::SessionFermee)));
}

// exigence: RFC6242-4.2-MUST-1
#[tokio::test]
async fn trame_morceaux_taille_trop_grande_refusee() {
    // 4294967296 = 4294967295 + 1 : plus grand que la borne du format.
    let direct = decoder(ModeTrames::Morceaux, b"\n#4294967296\n");
    assert!(matches!(direct, Err(ErreurConnexion::TrameInvalide { .. })));
    // Plus de 10 chiffres.
    let onze = decoder(ModeTrames::Morceaux, b"\n#99999999999\n");
    assert!(matches!(onze, Err(ErreurConnexion::TrameInvalide { .. })));
    // Même en un seul appel avec des données derrière.
    let avec_donnees = decoder(ModeTrames::Morceaux, b"\n#4294967296\nabcd\n##\n");
    assert!(matches!(
        avec_donnees,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    let (premier, second, envoi) = transport_recoit_en_morceaux(b"\n#4294967296\n").await;
    assert!(matches!(
        premier,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    assert!(matches!(second, Err(ErreurConnexion::SessionFermee)));
    assert!(matches!(envoi, Err(ErreurConnexion::SessionFermee)));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn trame_morceaux_caractere_invalide_refuse() {
    let chiffre_puis_lettre = decoder(ModeTrames::Morceaux, b"\n#1a\n");
    assert!(matches!(
        chiffre_puis_lettre,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    let sans_chiffre = decoder(ModeTrames::Morceaux, b"\n#\n");
    assert!(matches!(
        sans_chiffre,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
    let sans_lf_initial = decoder(ModeTrames::Morceaux, b"#4\n");
    assert!(matches!(
        sans_lf_initial,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn trame_morceaux_fin_sans_morceau_refusee() {
    let direct = decoder(ModeTrames::Morceaux, b"\n##\n");
    assert!(matches!(direct, Err(ErreurConnexion::TrameInvalide { .. })));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn trame_morceaux_fin_de_message_10_refuse() {
    // Un équipement resté en NETCONF 1.0 envoie ]]>]]> à la place d'un en-tête de morceau.
    let direct = decoder(ModeTrames::Morceaux, b"<rpc-reply/>]]>]]>");
    assert!(matches!(direct, Err(ErreurConnexion::TrameInvalide { .. })));
    let seul = decoder(ModeTrames::Morceaux, b"]]>]]>");
    assert!(matches!(seul, Err(ErreurConnexion::TrameInvalide { .. })));
}

// exigence: RFC6242-4.2-MUST-2
#[test]
fn trame_morceaux_annonce_enorme_sans_allocation() {
    // Limite au-dessus de 4294967295 : la taille annoncée est acceptée, mais rien n'est réservé.
    let limite = usize::try_from(1u64 << 40).unwrap_or(usize::MAX);
    let avant = memoire_residente();
    let debut = Instant::now();
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::Morceaux).avec_limite(limite);
    let mut flux = b"\n#4294967295\n".to_vec();
    flux.extend_from_slice(b"0123456789");
    let pousse = decodeur.pousser(&flux);
    let fin = decodeur.terminer();
    let duree = debut.elapsed();
    assert!(matches!(pousse, Ok(ref messages) if messages.is_empty()));
    assert!(matches!(fin, Err(ErreurConnexion::TrameInvalide { .. })));
    assert!(duree < Duration::from_secs(1), "durée : {duree:?}");
    if let (Some(avant), Some(apres)) = (avant, memoire_residente()) {
        let hausse = apres.saturating_sub(avant);
        assert!(hausse < 64 * 1024 * 1024, "hausse de {hausse} octets");
    }
}

// exigence: RFC6242-4.2-MUST-2
#[tokio::test]
async fn trame_message_trop_grand_refuse() {
    let limite = MIO;
    assert_eq!(
        DecodeurTrames::nouveau(ModeTrames::Morceaux)
            .avec_limite(limite)
            .limite(),
        limite
    );
    let exact = vec![b'a'; limite];
    let un_de_trop = vec![b'a'; limite + 1];

    // Mode morceaux : limite acceptée, limite + 1 refusée.
    let accepte = DecodeurTrames::nouveau(ModeTrames::Morceaux)
        .avec_limite(limite)
        .pousser(&trame_morceaux_a_la_main(&exact));
    assert_eq!(accepte, Ok(vec![exact.clone()]));
    let refuse = DecodeurTrames::nouveau(ModeTrames::Morceaux)
        .avec_limite(limite)
        .pousser(&trame_morceaux_a_la_main(&un_de_trop));
    assert!(matches!(
        refuse,
        Err(ErreurConnexion::MessageTropGrand { limite: l }) if l == limite
    ));
    // La taille annoncée suffit, sans attendre les données.
    let annonce = DecodeurTrames::nouveau(ModeTrames::Morceaux)
        .avec_limite(limite)
        .pousser(format!("\n#{}\n", limite + 1).as_bytes());
    assert!(matches!(
        annonce,
        Err(ErreurConnexion::MessageTropGrand { limite: l }) if l == limite
    ));
    // Le cumul des morceaux d'un même message compte.
    let mut deux_morceaux = format!("\n#{}\n", 600_000).into_bytes();
    deux_morceaux.extend(vec![b'a'; 600_000]);
    deux_morceaux.extend_from_slice(format!("\n#{}\n", limite + 1 - 600_000).as_bytes());
    deux_morceaux.extend(vec![b'a'; limite + 1 - 600_000]);
    deux_morceaux.extend_from_slice(b"\n##\n");
    let cumul = DecodeurTrames::nouveau(ModeTrames::Morceaux)
        .avec_limite(limite)
        .pousser(&deux_morceaux);
    assert!(matches!(
        cumul,
        Err(ErreurConnexion::MessageTropGrand { limite: l }) if l == limite
    ));

    // Mode fin de message : même règle, sur la charge utile seulement.
    let mut flux_exact = exact.clone();
    flux_exact.extend_from_slice(FIN_DE_MESSAGE);
    let accepte_10 = DecodeurTrames::nouveau(ModeTrames::FinDeMessage)
        .avec_limite(limite)
        .pousser(&flux_exact);
    assert_eq!(accepte_10, Ok(vec![exact.clone()]));
    let mut flux_trop = un_de_trop.clone();
    flux_trop.extend_from_slice(FIN_DE_MESSAGE);
    let refuse_10 = DecodeurTrames::nouveau(ModeTrames::FinDeMessage)
        .avec_limite(limite)
        .pousser(&flux_trop);
    assert!(matches!(
        refuse_10,
        Err(ErreurConnexion::MessageTropGrand { limite: l }) if l == limite
    ));

    // Côté transport : erreur typée puis canal fermé.
    let (client, mut pair) = tokio::io::duplex(4 * MIO);
    let delais = DelaisTransport {
        connexion: Duration::from_secs(5),
        reponse: Duration::from_secs(5),
    };
    let mut transport = TransportNetconf::sur_flux(client, delais).avec_limite(limite);
    ok(pair.write_all(&flux_trop).await, "écriture du pair");
    let recu = transport.recevoir().await;
    let apres = transport.recevoir().await;
    assert!(matches!(
        recu,
        Err(ErreurConnexion::MessageTropGrand { limite: l }) if l == limite
    ));
    assert!(matches!(apres, Err(ErreurConnexion::SessionFermee)));
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn trame_fin_de_message_separateur_coupe() {
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    let premiere = decodeur.pousser(b"<a/>]]>]");
    let seconde = decodeur.pousser(b"]>");
    assert_eq!(premiere, Ok(Vec::new()));
    assert_eq!(seconde, Ok(vec![b"<a/>".to_vec()]));

    // Quelle que soit la position de la coupure dans le séparateur.
    let flux = b"<a/>]]>]]>";
    for coupure in 1..flux.len() {
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
        let mut messages = Vec::new();
        for tranche in [&flux[..coupure], &flux[coupure..]] {
            let mut sortie = decodeur.pousser(tranche).unwrap_or_default();
            messages.append(&mut sortie);
        }
        assert_eq!(messages, vec![b"<a/>".to_vec()], "coupure à {coupure}");
    }
}

// exigence: RFC6242-4.3-MUST-1
#[test]
fn trame_fin_de_message_plusieurs_messages() {
    let decode = decoder(ModeTrames::FinDeMessage, b"<a/>]]>]]><b/>]]>]]>");
    assert_eq!(decode, Ok(vec![b"<a/>".to_vec(), b"<b/>".to_vec()]));
}

// exigence: BRIEF-TEST-3
#[test]
fn trame_fin_de_message_blancs_entre_messages() {
    // Les blancs entre deux messages, avant le début du suivant, sont ignorés.
    let decode = decoder(
        ModeTrames::FinDeMessage,
        b"<a/>]]>]]>\r\n \t<b/>]]>]]>\n<c/>]]>]]>",
    );
    assert_eq!(
        decode,
        Ok(vec![b"<a/>".to_vec(), b"<b/>".to_vec(), b"<c/>".to_vec()])
    );
}

// exigence: BRIEF-TEST-3
#[test]
fn trame_fin_de_message_message_vide_refuse() {
    let seul = decoder(ModeTrames::FinDeMessage, b"]]>]]>");
    assert!(matches!(seul, Err(ErreurConnexion::TrameInvalide { .. })));
    let blancs = decoder(ModeTrames::FinDeMessage, b" \r\n\t]]>]]>");
    assert!(matches!(blancs, Err(ErreurConnexion::TrameInvalide { .. })));
}

// exigence: RFC6241-8.1-MUST-5
#[test]
fn trame_changer_mode_relit_octets() {
    // Un <hello> en fin de message et le message suivant en morceaux dans la même lecture.
    let mut flux = b"<hello/>]]>]]>".to_vec();
    flux.extend_from_slice(b"\n#6\n<rpc/>\n##\n");
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    let alimente = decodeur.alimenter(&flux);
    assert!(alimente.is_ok());
    assert_eq!(decodeur.suivant(), Ok(Some(b"<hello/>".to_vec())));
    decodeur.changer_mode(ModeTrames::Morceaux);
    assert_eq!(decodeur.mode(), ModeTrames::Morceaux);
    assert_eq!(decodeur.suivant(), Ok(Some(b"<rpc/>".to_vec())));
    assert_eq!(decodeur.suivant(), Ok(None));
}

// exigence: RFC6242-4.2-MUST-1
#[test]
fn trame_changer_mode_au_milieu_d_un_message_refuse() {
    let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
    let alimente = decodeur.alimenter(b"<hel");
    assert!(alimente.is_ok());
    decodeur.changer_mode(ModeTrames::Morceaux);
    let suivant = decodeur.suivant();
    assert!(matches!(
        suivant,
        Err(ErreurConnexion::TrameInvalide { .. })
    ));
}

// ---------------------------------------------------------------------------------------
// Propriétés (proptest)
// ---------------------------------------------------------------------------------------

/// Texte quelconque de 1 caractère à environ 48 Kio, avec parfois `]]>]]>` en donnée.
fn texte_quelconque() -> impl Strategy<Value = String> {
    prop::collection::vec(
        prop_oneof![
            4 => "\\PC{1,40}",
            1 => Just("]]>]]>".to_owned()),
        ],
        1..=300,
    )
    .prop_map(|morceaux| morceaux.concat())
}

/// Texte quelconque sans séparateur : on filtre ensuite les messages mal cadrables.
fn texte_sans_separateur() -> impl Strategy<Value = String> {
    prop::collection::vec("\\PC{1,40}", 1..=300).prop_map(|morceaux| morceaux.concat())
}

/// Octets quelconques (0 à 8 Kio) ou tirés d'un alphabet qui touche les états du décodeur.
fn octets_hostiles() -> impl Strategy<Value = Vec<u8>> {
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
        message in texte_quelconque(),
        coupures in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        let flux = encoder_trame(message.as_bytes(), ModeTrames::Morceaux);
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::Morceaux);
        let mut sortie: Vec<Vec<u8>> = Vec::new();
        for tranche in tranches(&flux, &coupures) {
            let pousse = decodeur.pousser(tranche);
            prop_assert!(pousse.is_ok(), "erreur : {:?}", pousse);
            sortie.append(&mut pousse.unwrap_or_default());
        }
        prop_assert_eq!(sortie, vec![message.as_bytes().to_vec()]);
    }

    // exigence: RFC6242-4.3-MUST-1, BRIEF-TEST-2
    #[test]
    fn prop_trame_fin_de_message_aller_retour(
        message in texte_sans_separateur(),
        coupures in prop::collection::vec(any::<usize>(), 0..12),
    ) {
        let octets = message.as_bytes();
        // Un message ne se cadre que s'il ne contient pas ]]>]]> et si le séparateur ajouté
        // n'en crée pas un plus tôt (fin en « ]]> ») ; les blancs de tête sont ignorés.
        let mut avec_fin = octets.to_vec();
        avec_fin.extend_from_slice(FIN_DE_MESSAGE);
        let premiere = avec_fin
            .windows(FIN_DE_MESSAGE.len())
            .position(|w| w == FIN_DE_MESSAGE);
        prop_assume!(premiere == Some(octets.len()));
        prop_assume!(!octets.starts_with(b" ") && !octets.starts_with(b"\t"));
        prop_assume!(!octets.starts_with(b"\r") && !octets.starts_with(b"\n"));

        let flux = encoder_trame(octets, ModeTrames::FinDeMessage);
        let mut decodeur = DecodeurTrames::nouveau(ModeTrames::FinDeMessage);
        let mut sortie: Vec<Vec<u8>> = Vec::new();
        for tranche in tranches(&flux, &coupures) {
            let pousse = decodeur.pousser(tranche);
            prop_assert!(pousse.is_ok(), "erreur : {:?}", pousse);
            sortie.append(&mut pousse.unwrap_or_default());
        }
        prop_assert_eq!(sortie, vec![octets.to_vec()]);
    }

    // exigence: RFC6242-4.2-MUST-2, BRIEF-TEST-2
    #[test]
    fn prop_trame_decodage_sans_panique(
        octets in octets_hostiles(),
        coupures in prop::collection::vec(any::<usize>(), 0..12),
        en_morceaux in any::<bool>(),
    ) {
        let mode = if en_morceaux { ModeTrames::Morceaux } else { ModeTrames::FinDeMessage };
        let mut decodeur = DecodeurTrames::nouveau(mode);
        let mut messages: Vec<Vec<u8>> = Vec::new();
        let mut erreur: Option<ErreurConnexion> = None;
        for tranche in tranches(&octets, &coupures) {
            match decodeur.pousser(tranche) {
                Ok(mut sortie) => {
                    prop_assert!(erreur.is_none(), "un appel réussit après une erreur");
                    messages.append(&mut sortie);
                }
                Err(e) => {
                    prop_assert!(
                        matches!(
                            e,
                            ErreurConnexion::TrameInvalide { .. }
                                | ErreurConnexion::MessageTropGrand { .. }
                        ),
                        "erreur inattendue : {:?}", e
                    );
                    if let Some(premiere) = &erreur {
                        prop_assert_eq!(
                            std::mem::discriminant(premiere),
                            std::mem::discriminant(&e)
                        );
                    }
                    erreur = Some(e);
                }
            }
        }
        let _fin = decodeur.terminer();

        // Même flux par alimenter / suivant : mêmes messages quand tout est valide.
        if erreur.is_none() {
            let mut autre = DecodeurTrames::nouveau(mode);
            let mut messages_autre: Vec<Vec<u8>> = Vec::new();
            for tranche in tranches(&octets, &coupures) {
                prop_assert!(autre.alimenter(tranche).is_ok());
                loop {
                    match autre.suivant() {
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
    poignee: PoigneeSimulateur,
    utilisateur: String,
    mot_de_passe: String,
}

impl Sim {
    async fn demarrer() -> Sim {
        let utilisateur = aleatoire("u");
        let mot_de_passe = aleatoire("m");
        let config = ConfigSimulateur::nouvelle(
            &aleatoire("sim"),
            AuthSim::MotDePasse {
                utilisateur: utilisateur.clone(),
                mot_de_passe: mot_de_passe.clone(),
            },
        );
        let poignee = ok(
            Simulateur::demarrer(config).await,
            "démarrage du simulateur",
        );
        Sim {
            poignee,
            utilisateur,
            mot_de_passe,
        }
    }

    fn cible(&self, verification: VerificationHote) -> CibleSsh {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
            verification,
        );
        cible.port = self.poignee.adresse().port();
        cible
    }

    fn cible_fiable(&self) -> CibleSsh {
        self.cible(VerificationHote::Empreinte(
            self.poignee.empreinte_cle_hote(),
        ))
    }
}

/// Ce que le faux serveur doit faire de son `<hello>`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Hello {
    /// Envoyé dès l'ouverture du sous-système.
    Immediat,
    /// Jamais envoyé.
    Jamais,
}

/// État partagé du faux serveur : ce qu'il a vu passer.
struct EtatEspion {
    mot_de_passe: String,
    hello: Hello,
    authentifications: AtomicUsize,
    demandes: Mutex<Vec<String>>,
    recus: Mutex<Vec<u8>>,
}

#[derive(Clone)]
struct ServeurEspion {
    etat: Arc<EtatEspion>,
}

struct SessionEspion {
    etat: Arc<EtatEspion>,
}

impl russh::server::Server for ServeurEspion {
    type Handler = SessionEspion;

    fn new_client(&mut self, _adresse: Option<std::net::SocketAddr>) -> SessionEspion {
        SessionEspion {
            etat: self.etat.clone(),
        }
    }
}

impl russh::server::Handler for SessionEspion {
    type Error = russh::Error;

    async fn auth_none(&mut self, _utilisateur: &str) -> Result<Auth, Self::Error> {
        self.etat.authentifications.fetch_add(1, Ordering::SeqCst);
        Ok(Auth::reject())
    }

    async fn auth_password(
        &mut self,
        _utilisateur: &str,
        mot_de_passe: &str,
    ) -> Result<Auth, Self::Error> {
        self.etat.authentifications.fetch_add(1, Ordering::SeqCst);
        if mot_de_passe == self.etat.mot_de_passe {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _canal: Channel<Msg>,
        reponse: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reponse.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        canal: ChannelId,
        nom: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut demandes) = self.etat.demandes.lock() {
            demandes.push(format!("sous-système:{nom}"));
        }
        if nom != "netconf" {
            session.channel_failure(canal)?;
            return Ok(());
        }
        session.channel_success(canal)?;
        if self.etat.hello == Hello::Immediat {
            let trame = encoder_trame(HELLO_SERVEUR_11.as_bytes(), ModeTrames::FinDeMessage);
            session.data(canal, trame)?;
        }
        Ok(())
    }

    async fn shell_request(
        &mut self,
        canal: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut demandes) = self.etat.demandes.lock() {
            demandes.push("shell".to_owned());
        }
        session.channel_failure(canal)?;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        canal: ChannelId,
        _commande: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut demandes) = self.etat.demandes.lock() {
            demandes.push("exec".to_owned());
        }
        session.channel_failure(canal)?;
        Ok(())
    }

    async fn data(
        &mut self,
        _canal: ChannelId,
        donnees: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Ok(mut recus) = self.etat.recus.lock() {
            recus.extend_from_slice(donnees);
        }
        Ok(())
    }
}

/// Faux serveur SSH en marche ; il s'arrête quand l'objet est détruit.
struct Espion {
    port: u16,
    utilisateur: String,
    mot_de_passe: String,
    empreinte: String,
    cle_openssh: String,
    etat: Arc<EtatEspion>,
    tache: tokio::task::JoinHandle<()>,
}

impl Drop for Espion {
    fn drop(&mut self) {
        self.tache.abort();
    }
}

impl Espion {
    async fn demarrer(hello: Hello) -> Espion {
        use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
        use russh::keys::{HashAlg, PrivateKey};
        let ecoute = ok(
            tokio::net::TcpListener::bind(("127.0.0.1", 0)).await,
            "écoute du faux serveur",
        );
        let port = ok(ecoute.local_addr(), "adresse du faux serveur").port();
        let cle = ok(
            PrivateKey::new(
                KeypairData::Ed25519(Ed25519Keypair::from_seed(&graine())),
                "",
            ),
            "clé d'hôte du faux serveur",
        );
        let empreinte = cle.public_key().fingerprint(HashAlg::Sha256).to_string();
        let cle_openssh = ok(
            cle.public_key().to_openssh(),
            "clé publique au format OpenSSH",
        );
        let configuration = Arc::new(russh::server::Config {
            keys: vec![cle],
            auth_rejection_time: Duration::from_millis(10),
            auth_rejection_time_initial: Some(Duration::from_millis(0)),
            ..Default::default()
        });
        let mot_de_passe = aleatoire("m");
        let etat = Arc::new(EtatEspion {
            mot_de_passe: mot_de_passe.clone(),
            hello,
            authentifications: AtomicUsize::new(0),
            demandes: Mutex::new(Vec::new()),
            recus: Mutex::new(Vec::new()),
        });
        let mut serveur = ServeurEspion { etat: etat.clone() };
        let tache = tokio::spawn(async move {
            let _ = serveur.run_on_socket(configuration, &ecoute).await;
        });
        Espion {
            port,
            utilisateur: aleatoire("u"),
            mot_de_passe,
            empreinte,
            cle_openssh,
            etat,
            tache,
        }
    }

    fn cible(&self, verification: VerificationHote) -> CibleSsh {
        let mut cible = CibleSsh::nouvelle(
            "127.0.0.1",
            &self.utilisateur,
            Authentification::MotDePasse(Secret::nouveau(self.mot_de_passe.clone())),
            verification,
        );
        cible.port = self.port;
        cible
    }

    fn tentatives(&self) -> usize {
        self.etat.authentifications.load(Ordering::SeqCst)
    }

    fn demandes(&self) -> Vec<String> {
        self.etat
            .demandes
            .lock()
            .map(|d| d.clone())
            .unwrap_or_default()
    }

    fn recus(&self) -> Vec<u8> {
        self.etat
            .recus
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default()
    }
}

/// Connexion bornée à 60 s (un blocage devient un échec).
async fn connecter(
    cible: &CibleSsh,
    delais: DelaisTransport,
) -> Result<TransportNetconf<FluxSsh>, ErreurConnexion> {
    borne(TransportNetconf::connecter_ssh(cible, delais)).await
}

/// Nombre de messages `<hello>` du journal du simulateur dans un sens donné.
fn hellos_du_journal(sim: &PoigneeSimulateur, sens: Sens) -> usize {
    sim.journal()
        .iter()
        .filter(|m| m.sens == sens && m.xml.contains("<hello"))
        .count()
}

// ---------------------------------------------------------------------------------------
// Session SSH
// ---------------------------------------------------------------------------------------

// exigence: RFC6242-3-MUST-2, RFC6241-8.1-MUST-1
#[tokio::test]
async fn session_ssh_sous_systeme_netconf() {
    // Faux serveur : la demande SSH reçue est un sous-système « netconf », jamais un shell.
    let espion = Espion::demarrer(Hello::Immediat).await;
    let cible = espion.cible(VerificationHote::Empreinte(espion.empreinte.clone()));
    let mut transport = ok(
        connecter(&cible, DelaisTransport::default()).await,
        "connexion au faux serveur",
    );
    assert_eq!(espion.demandes(), vec!["sous-système:netconf".to_owned()]);
    ok(
        transport.envoyer(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let hello = ok(borne(transport.recevoir()).await, "réception du hello");
    assert_eq!(hello, HELLO_SERVEUR_11.as_bytes());
    // Le faux serveur a reçu le <hello> du client, suivi de ]]>]]>.
    let attendu = encoder_trame(HELLO_CLIENT.as_bytes(), ModeTrames::FinDeMessage);
    assert!(attendre(|| espion.recus() == attendu).await);
    ok(transport.fermer().await, "fermeture");

    // Simulateur : les deux <hello> sont échangés dès l'ouverture du sous-système.
    let sim = Sim::demarrer().await;
    let mut transport = ok(
        connecter(&sim.cible_fiable(), DelaisTransport::default()).await,
        "connexion au simulateur",
    );
    ok(
        transport.envoyer(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let hello_sim = ok(borne(transport.recevoir()).await, "hello du simulateur");
    assert!(String::from_utf8_lossy(&hello_sim).contains("<hello"));
    assert!(
        attendre(|| hellos_du_journal(&sim.poignee, Sens::Recu) == 1).await,
        "le simulateur n'a pas reçu le hello du client"
    );
    assert_eq!(hellos_du_journal(&sim.poignee, Sens::Envoye), 1);
    ok(transport.fermer().await, "fermeture");
    sim.poignee.arreter().await;
}

// exigence: RFC6242-3-MUST-2
#[tokio::test]
async fn session_port_par_defaut_830() {
    let espion = Espion::demarrer(Hello::Immediat).await;
    // Une cible neuve vise le port IANA de NETCONF sur SSH, sans connexion réelle.
    let neuve = CibleSsh::nouvelle(
        "127.0.0.1",
        "u",
        Authentification::MotDePasse(Secret::nouveau("x".to_owned())),
        VerificationHote::Empreinte(EMPREINTE_AUTRE.to_owned()),
    );
    assert_eq!(PORT_NETCONF_DEFAUT, 830);
    assert_eq!(neuve.port, 830);
    assert_eq!(neuve.adresse(), "127.0.0.1:830");
    // Le transport se connecte bien au port de la cible (ici celui du faux serveur).
    let cible = espion.cible(VerificationHote::Empreinte(espion.empreinte.clone()));
    assert_ne!(cible.port, 830);
    let transport = ok(
        connecter(&cible, DelaisTransport::default()).await,
        "connexion au port choisi",
    );
    assert_eq!(espion.demandes(), vec!["sous-système:netconf".to_owned()]);
    ok(transport.fermer().await, "fermeture");
}

// exigence: RFC6242-6-MUST-1, NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn session_cle_hote_attendue_acceptee() {
    let sim = Sim::demarrer().await;
    let cible = sim.cible_fiable();
    let transport = ok(
        connecter(&cible, DelaisTransport::default()).await,
        "connexion avec l'empreinte attendue",
    );
    assert_eq!(transport.nom(), cible.adresse());
    assert_eq!(transport.mode(), ModeTrames::FinDeMessage);
    ok(transport.fermer().await, "fermeture");
    sim.poignee.arreter().await;
}

// exigence: RFC6242-6-MUST-1, NSO-DEVICE-HOSTKEY-03
#[tokio::test]
async fn session_cle_hote_known_hosts_acceptee() {
    let espion = Espion::demarrer(Hello::Immediat).await;
    let chemin: PathBuf = std::env::temp_dir().join(aleatoire("nos-wp118t-kh-"));
    ok(
        std::fs::write(
            &chemin,
            format!("[127.0.0.1]:{} {}\n", espion.port, espion.cle_openssh),
        ),
        "écriture du known_hosts",
    );
    let cible = espion.cible(VerificationHote::FichierConnus(chemin.clone()));
    let resultat = connecter(&cible, DelaisTransport::default()).await;
    let _ = std::fs::remove_file(&chemin);
    let transport = ok(resultat, "connexion avec known_hosts");
    assert_eq!(espion.demandes(), vec!["sous-système:netconf".to_owned()]);
    ok(transport.fermer().await, "fermeture");
}

// exigence: RFC6242-6-MUST-1
#[tokio::test]
async fn session_cle_hote_differente_refusee() {
    let espion = Espion::demarrer(Hello::Immediat).await;
    let cible = espion.cible(VerificationHote::Empreinte(EMPREINTE_AUTRE.to_owned()));
    let resultat = connecter(&cible, DelaisTransport::default()).await;
    assert!(resultat.is_err());
    let erreur = resultat.err();
    assert!(matches!(
        erreur.as_ref().map(ErreurConnexion::cause),
        Some(ErreurConnexion::CleHoteRefusee { empreinte_recue, empreinte_attendue, .. })
            if *empreinte_recue == espion.empreinte
                && empreinte_attendue.as_deref() == Some(EMPREINTE_AUTRE)
    ));
    let texte = erreur.map(|e| e.to_string()).unwrap_or_default();
    assert!(texte.contains(&espion.empreinte), "texte : {texte}");
    assert!(texte.contains(EMPREINTE_AUTRE), "texte : {texte}");
    // Rien n'a été envoyé au serveur avant le refus : ni mot de passe, ni sous-système.
    assert_eq!(espion.tentatives(), 0);
    assert!(espion.demandes().is_empty());
    assert!(espion.recus().is_empty());
}

// exigence: RFC6242-6-MUST-1
#[tokio::test]
async fn session_cle_hote_inconnue_refusee() {
    let espion = Espion::demarrer(Hello::Immediat).await;
    // Aucune clé connue pour cet hôte : le fichier ne parle que d'un autre hôte.
    let chemin: PathBuf = std::env::temp_dir().join(aleatoire("nos-wp118t-kh-"));
    ok(
        std::fs::write(&chemin, format!("[192.0.2.1]:830 {}\n", espion.cle_openssh)),
        "écriture du known_hosts",
    );
    let cible = espion.cible(VerificationHote::FichierConnus(chemin.clone()));
    let resultat = connecter(&cible, DelaisTransport::default()).await;
    let _ = std::fs::remove_file(&chemin);
    assert!(resultat.is_err());
    let erreur = resultat.err();
    assert!(matches!(
        erreur.as_ref().map(ErreurConnexion::cause),
        Some(ErreurConnexion::CleHoteRefusee { empreinte_recue, empreinte_attendue: None, .. })
            if *empreinte_recue == espion.empreinte
    ));
    assert_eq!(espion.tentatives(), 0);
    assert!(espion.demandes().is_empty());
}

// exigence: RFC6242-6-MUST-2
#[tokio::test]
async fn session_mot_de_passe_refuse() {
    let sim = Sim::demarrer().await;
    let mut cible = sim.cible_fiable();
    cible.authentification = Authentification::MotDePasse(Secret::nouveau(aleatoire("faux")));
    let resultat = connecter(&cible, DelaisTransport::default()).await;
    assert!(resultat.is_err());
    let erreur = resultat.err();
    assert!(matches!(
        erreur.as_ref().map(ErreurConnexion::cause),
        Some(ErreurConnexion::AuthentificationRefusee { hote, utilisateur })
            if *utilisateur == sim.utilisateur && hote.contains("127.0.0.1")
    ));
    let texte = erreur.map(|e| e.to_string()).unwrap_or_default();
    assert!(texte.contains(&sim.utilisateur), "texte : {texte}");
    assert!(texte.contains("127.0.0.1"), "texte : {texte}");
    assert_eq!(sim.poignee.sessions_ouvertes(), 0);
    sim.poignee.arreter().await;
}

// exigence: BRIEF-TEST-3
#[tokio::test]
async fn session_connexion_refusee() {
    let port = port_ferme();
    let mut cible = CibleSsh::nouvelle(
        "127.0.0.1",
        "utilisateur",
        Authentification::MotDePasse(Secret::nouveau(aleatoire("m"))),
        VerificationHote::Empreinte(EMPREINTE_AUTRE.to_owned()),
    );
    cible.port = port;
    let debut = Instant::now();
    let resultat = connecter(&cible, DelaisTransport::default()).await;
    let duree = debut.elapsed();
    assert!(duree < Duration::from_secs(5), "durée : {duree:?}");
    assert!(resultat.is_err());
    let erreur = resultat.err();
    assert!(matches!(
        erreur.as_ref().map(ErreurConnexion::cause),
        Some(ErreurConnexion::Reseau { .. })
    ));
    let texte = erreur.map(|e| e.to_string()).unwrap_or_default();
    assert!(
        texte.contains(&format!("127.0.0.1:{port}")),
        "texte : {texte}"
    );
}

// exigence: RFC6241-8.1-MUST-1
#[tokio::test]
async fn session_equipement_muet_delai() {
    let espion = Espion::demarrer(Hello::Jamais).await;
    let cible = espion.cible(VerificationHote::Empreinte(espion.empreinte.clone()));
    let delais = DelaisTransport {
        connexion: Duration::from_secs(10),
        reponse: Duration::from_secs(2),
    };
    let mut transport = ok(connecter(&cible, delais).await, "connexion");
    assert_eq!(transport.delais(), delais);
    transport.operation_courante("hello");
    let debut = Instant::now();
    let recu = borne(transport.recevoir()).await;
    let duree = debut.elapsed();
    assert!(
        duree >= Duration::from_secs(2) && duree <= Duration::from_secs(4),
        "durée : {duree:?}"
    );
    assert!(matches!(
        recu,
        Err(ErreurConnexion::DelaiDepasse { ref operation, .. }) if operation == "hello"
    ));
    // Après une erreur, le transport est inutilisable.
    let apres = transport.recevoir().await;
    assert!(matches!(apres, Err(ErreurConnexion::SessionFermee)));
}

// exigence: BRIEF-TEST-3
#[tokio::test]
async fn session_fermeture_propre() {
    let sim = Sim::demarrer().await;
    let mut transport = ok(
        connecter(&sim.cible_fiable(), DelaisTransport::default()).await,
        "connexion",
    );
    ok(
        transport.envoyer(HELLO_CLIENT.as_bytes()).await,
        "envoi du hello",
    );
    let _ = ok(borne(transport.recevoir()).await, "hello du simulateur");
    assert!(
        attendre(|| sim.poignee.sessions_ouvertes() == 1).await,
        "le simulateur ne voit pas la session"
    );
    // `fermer(self)` consomme le transport : un envoi après la fermeture ne compile pas.
    let fermeture = transport.fermer().await;
    assert!(fermeture.is_ok(), "fermeture : {fermeture:?}");
    assert!(
        attendre(|| sim.poignee.sessions_ouvertes() == 0).await,
        "le simulateur ne voit pas la fin de session"
    );
    sim.poignee.arreter().await;
}

/// Tampon partagé qui reçoit les événements `tracing`.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Capture {
    fn write(&mut self, octets: &[u8]) -> std::io::Result<usize> {
        if let Ok(mut tampon) = self.0.lock() {
            tampon.extend_from_slice(octets);
        }
        Ok(octets.len())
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
async fn session_erreur_sans_secret() {
    let capture = Capture::default();
    let abonne = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let _garde = tracing::subscriber::set_default(abonne);

    let sim = Sim::demarrer().await;
    let faux_mot_de_passe = aleatoire("secret-");
    let mut cible = sim.cible_fiable();
    cible.authentification =
        Authentification::MotDePasse(Secret::nouveau(faux_mot_de_passe.clone()));
    let resultat = connecter(&cible, DelaisTransport::default()).await;
    assert!(resultat.is_err());
    let erreur = resultat.err();
    assert!(matches!(
        erreur.as_ref().map(ErreurConnexion::cause),
        Some(ErreurConnexion::AuthentificationRefusee { .. })
    ));
    let affichage = erreur.as_ref().map(|e| e.to_string()).unwrap_or_default();
    let debogage = format!("{erreur:?}");
    let cible_debogage = format!("{cible:?}");
    let traces = String::from_utf8_lossy(&capture.0.lock().map(|t| t.clone()).unwrap_or_default())
        .into_owned();
    assert!(!affichage.is_empty());
    assert!(
        !affichage.contains(&faux_mot_de_passe),
        "Display : {affichage}"
    );
    assert!(!debogage.contains(&faux_mot_de_passe), "Debug : {debogage}");
    assert!(!cible_debogage.contains(&faux_mot_de_passe));
    assert!(!traces.contains(&faux_mot_de_passe), "tracing : {traces}");
    assert!(!affichage.contains(&sim.mot_de_passe));
    assert!(!debogage.contains(&sim.mot_de_passe));
    assert!(!traces.contains(&sim.mot_de_passe));
    sim.poignee.arreter().await;
}

// exigence: BRIEF-SEC-1
#[test]
fn secret_absent_nomme_la_variable() {
    let variable = aleatoire("NOS_WP118T_ABSENTE_").to_uppercase();
    let resultat = Secret::depuis_env(&variable);
    assert!(matches!(
        resultat,
        Err(ErreurConnexion::SecretAbsent { variable: ref v }) if *v == variable
    ));
}
