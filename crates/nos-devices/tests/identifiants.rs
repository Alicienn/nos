//! Tests d'acceptation (WP215T) des identifiants stockés **chiffrés** : chiffrement authentifié,
//! clé maîtresse, absence de fuite (octets du magasin, `Debug`, `Display`, traces, erreurs) et
//! intégrité.
//!
//! Écrits contre l'API publique du contrat WP203 (`crates/nos-devices/src/identifiants.rs` et
//! `inventaire.rs`), sans deviner d'API absente. Tous les secrets et toutes les clés sont tirés au
//! hasard à l'exécution : aucun vrai secret, aucune clé dans le dépôt.
//!
//! L'édition 2024 interdit `set_var` (`unsafe_code = "forbid"`) : les tests qui lisent la clé dans
//! l'environnement relancent le binaire de test sur un seul test (`--exact`) avec des variables
//! posées par `Command::env`. Le parent vérifie que l'enfant a réussi ; l'enfant porte les vraies
//! assertions.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeSet, HashSet};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use nos_devices::erreurs::ErreurEquipement;
use nos_devices::identifiants::{
    CleMaitresse, IdentifiantsChiffres, TAILLE_CLE, TAILLE_NONCE, VARIABLE_CLE_MAITRESSE,
    VARIABLE_CLE_MAITRESSE_FICHIER, chiffrer, dechiffrer,
};
use nos_devices::inventaire::{
    Equipement, Inventaire, ModificationEquipement, SourceIdentifiants, nom_equipement,
};
use nos_store::moteur::{Horodatage, IdEquipement, Magasin, OptionsMagasin};
use proptest::prelude::*;

const PROFIL: &str = "profil-wp215t";
const EMPREINTE: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const VAR_ENFANT: &str = "NOS_WP215T_ENFANT";
const VAR_CLE_HEX: &str = "NOS_WP215T_CLE_HEX";
const TAILLE_ETIQUETTE: usize = 16;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`, tirée à l'exécution.
fn aleatoire(prefixe: &str) -> String {
    let mut sortie = String::from(prefixe);
    sortie.push_str(&hex(&octets_aleatoires(16)));
    sortie
}

/// `n` octets tirés à l'exécution (pas de générateur cryptographique : ce sont des valeurs de test).
fn octets_aleatoires(n: usize) -> Vec<u8> {
    static COMPTEUR: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut sortie = Vec::with_capacity(n + 8);
    while sortie.len() < n {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(COMPTEUR.fetch_add(1, Ordering::Relaxed));
        h.write_u128(nanos);
        sortie.extend_from_slice(&h.finish().to_le_bytes());
    }
    sortie.truncate(n);
    sortie
}

fn cle_aleatoire() -> [u8; TAILLE_CLE] {
    let mut octets = [0u8; TAILLE_CLE];
    octets.copy_from_slice(&octets_aleatoires(TAILLE_CLE));
    octets
}

fn hex(octets: &[u8]) -> String {
    octets.iter().map(|o| format!("{o:02x}")).collect()
}

fn de_hex(texte: &str) -> Vec<u8> {
    (0..texte.len() / 2)
        .map(|i| {
            ok(
                u8::from_str_radix(&texte[2 * i..2 * i + 2], 16),
                "hexadécimal",
            )
        })
        .collect()
}

/// Base 64 standard (avec `=`), écrit à la main pour ne pas dépendre de l'implémentation testée.
fn base64(octets: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut sortie = String::new();
    for bloc in octets.chunks(3) {
        let b0 = u32::from(bloc[0]);
        let b1 = u32::from(*bloc.get(1).unwrap_or(&0));
        let b2 = u32::from(*bloc.get(2).unwrap_or(&0));
        let v = (b0 << 16) | (b1 << 8) | b2;
        sortie.push(char::from(ALPHABET[(v >> 18) as usize & 63]));
        sortie.push(char::from(ALPHABET[(v >> 12) as usize & 63]));
        sortie.push(if bloc.len() > 1 {
            char::from(ALPHABET[(v >> 6) as usize & 63])
        } else {
            '='
        });
        sortie.push(if bloc.len() > 2 {
            char::from(ALPHABET[v as usize & 63])
        } else {
            '='
        });
    }
    sortie
}

/// Dossier temporaire supprimé à la fin du test.
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Dossier {
        let chemin = std::env::temp_dir().join(aleatoire("nos-wp215t-id-"));
        ok(std::fs::create_dir_all(&chemin), "création du dossier");
        Dossier(chemin)
    }

    fn chemin(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dossier {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn id(nom: &str) -> IdEquipement {
    ok(nom_equipement(nom), "nom d'équipement")
}

fn profils() -> Vec<String> {
    vec![PROFIL.to_owned()]
}

fn horodatage(n: u64) -> Horodatage {
    Horodatage(1_700_000_000_000 + n)
}

fn equipement_chiffre(nom: &str, chiffres: IdentifiantsChiffres) -> Equipement {
    ok(
        Equipement::nouveau(
            nom,
            "192.0.2.10",
            PROFIL,
            SourceIdentifiants::Chiffres(chiffres),
            EMPREINTE,
        ),
        "construction de l'équipement",
    )
}

/// Vrai si les deux clés chiffrent et déchiffrent de la même façon (la clé n'a ni `Clone` ni `Eq`).
fn meme_cle(a: &CleMaitresse, b: &CleMaitresse) -> bool {
    let r1 = id("r1");
    let Ok(c) = chiffrer("u", "p", a, &r1) else {
        return false;
    };
    match dechiffrer(&c, b, &r1) {
        Ok(clair) => clair.utilisateur() == "u" && clair.mot_de_passe() == "p",
        Err(_) => false,
    }
}

// ---------------------------------------------------------------------------------------
// Processus enfant (variables d'environnement)
// ---------------------------------------------------------------------------------------

fn est_enfant(test: &str) -> bool {
    std::env::var(VAR_ENFANT).as_deref() == Ok(test)
}

/// Relance le binaire de test sur `test` seul. Les deux variables de clé héritées sont retirées ;
/// `env` pose les autres.
fn lancer_enfant(test: &str, env: &[(&str, String)]) -> Output {
    let exe = ok(std::env::current_exe(), "binaire de test");
    let mut commande = Command::new(exe);
    commande
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env_remove(VARIABLE_CLE_MAITRESSE)
        .env_remove(VARIABLE_CLE_MAITRESSE_FICHIER)
        .env(VAR_ENFANT, test);
    for (nom, valeur) in env {
        commande.env(nom, valeur);
    }
    ok(commande.output(), "lancement du test enfant")
}

/// L'enfant a réussi et a bien exécuté exactement un test (un filtre qui ne trouve rien échoue).
fn reussi(sortie: &Output) -> bool {
    sortie.status.success() && String::from_utf8_lossy(&sortie.stdout).contains("1 passed")
}

fn texte(sortie: &Output) -> String {
    format!(
        "{}\n{}",
        String::from_utf8_lossy(&sortie.stdout),
        String::from_utf8_lossy(&sortie.stderr)
    )
}

/// Dans l'enfant : la clé attendue (octets passés en hexadécimal par le parent).
fn cle_attendue() -> CleMaitresse {
    let octets = de_hex(&ok(std::env::var(VAR_CLE_HEX), "clé attendue"));
    let mut cle = [0u8; TAILLE_CLE];
    cle.copy_from_slice(&octets);
    CleMaitresse::depuis_octets(cle)
}

#[cfg(unix)]
fn poser_mode(chemin: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    ok(
        std::fs::set_permissions(chemin, std::fs::Permissions::from_mode(mode)),
        "droits du fichier de clé",
    );
}

#[cfg(not(unix))]
fn poser_mode(_chemin: &Path, _mode: u32) {}

/// Écrit un fichier de clé (droits 0600) dans un nouveau dossier ; rend le dossier et le chemin.
fn fichier_de_cle(contenu: &str) -> (Dossier, PathBuf) {
    let dossier = Dossier::nouveau();
    let fichier = dossier.chemin().join("cle");
    ok(
        std::fs::write(&fichier, contenu),
        "écriture du fichier de clé",
    );
    poser_mode(&fichier, 0o600);
    (dossier, fichier)
}

// ---------------------------------------------------------------------------------------
// Chiffrement
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-2
#[test]
fn id_chiffrer_puis_dechiffrer() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    let utilisateur = aleatoire("u");
    let mot_de_passe = aleatoire("mdp");
    let chiffres = ok(chiffrer(&utilisateur, &mot_de_passe, &cle, &r1), "chiffrer");
    // nonce ‖ (longueur u32 ‖ utilisateur ‖ longueur u32 ‖ mot de passe) ‖ étiquette
    assert_eq!(
        chiffres.octets().len(),
        TAILLE_NONCE + 4 + utilisateur.len() + 4 + mot_de_passe.len() + TAILLE_ETIQUETTE,
        "forme nonce ‖ chiffré ‖ étiquette"
    );
    let clair = ok(dechiffrer(&chiffres, &cle, &r1), "déchiffrer");
    assert_eq!(clair.utilisateur(), utilisateur);
    assert_eq!(clair.mot_de_passe(), mot_de_passe);
    // le chiffré relu depuis ses octets se déchiffre de la même façon
    let relu = IdentifiantsChiffres::depuis_octets(chiffres.octets().to_vec());
    assert_eq!(relu, chiffres);
    let clair2 = ok(dechiffrer(&relu, &cle, &r1), "déchiffrer la copie");
    assert_eq!(clair2.mot_de_passe(), mot_de_passe);
}

// exigence: NSO-DEVICE-AUTHGROUP-13
// exigence: BRIEF-SEC-2, BRIEF-SEC-5
#[test]
fn id_secret_absent_en_clair_du_magasin() {
    let cle_octets = cle_aleatoire();
    let cle = CleMaitresse::depuis_octets(cle_octets);
    let r1 = id("r1");
    let utilisateur = aleatoire("utilisateur-");
    let mot_de_passe = aleatoire("motdepasse-");
    let dossier = Dossier::nouveau();
    let fichier = dossier.chemin().join("magasin.redb");
    {
        let magasin = ok(
            Magasin::ouvrir(&fichier, OptionsMagasin::default()),
            "ouvrir",
        );
        let inventaire = Inventaire::sur(&magasin);
        let chiffres = ok(chiffrer(&utilisateur, &mot_de_passe, &cle, &r1), "chiffrer");
        ok(
            inventaire.ajouter(
                equipement_chiffre("r1", chiffres),
                &profils(),
                "alice",
                horodatage(1),
            ),
            "ajouter",
        );
        // une modification ultérieure ne laisse pas non plus le secret dans l'historique
        let m = ModificationEquipement {
            port: Some(2022),
            ..ModificationEquipement::default()
        };
        ok(
            inventaire.modifier(&r1, m, &profils(), "alice", horodatage(2)),
            "modifier",
        );
    }
    let mut interdits: Vec<(String, Vec<u8>)> = Vec::new();
    for (nom, valeur) in [
        ("utilisateur", &utilisateur),
        ("mot de passe", &mot_de_passe),
    ] {
        interdits.push((format!("{nom} UTF-8"), valeur.as_bytes().to_vec()));
        let u16le: Vec<u8> = valeur.encode_utf16().flat_map(u16::to_le_bytes).collect();
        interdits.push((format!("{nom} UTF-16 LE"), u16le));
        let u16be: Vec<u8> = valeur.encode_utf16().flat_map(u16::to_be_bytes).collect();
        interdits.push((format!("{nom} UTF-16 BE"), u16be));
    }
    interdits.push(("clé (octets)".to_owned(), cle_octets.to_vec()));
    interdits.push(("clé (base 64)".to_owned(), base64(&cle_octets).into_bytes()));
    interdits.push(("clé (hex)".to_owned(), hex(&cle_octets).into_bytes()));

    let mut total = 0usize;
    for entree in ok(std::fs::read_dir(dossier.chemin()), "lecture du dossier") {
        let chemin = ok(entree, "entrée").path();
        if !chemin.is_file() {
            continue;
        }
        let octets = ok(std::fs::read(&chemin), "lecture d'un fichier du magasin");
        total += octets.len();
        for (nom, motif) in &interdits {
            assert!(
                !octets.windows(motif.len()).any(|f| f == motif.as_slice()),
                "{nom} trouvé en clair dans {}",
                chemin.display()
            );
        }
    }
    assert!(total > 0, "le magasin contient des octets");

    // le secret est bien conservé (chiffré) : réouverture puis déchiffrement
    let magasin = ok(
        Magasin::ouvrir(&fichier, OptionsMagasin::default()),
        "rouvrir",
    );
    let relu = ok(Inventaire::sur(&magasin).obtenir(&r1), "obtenir");
    let Some(equipement) = relu else {
        panic!("r1 absent après réouverture");
    };
    let cible = ok(Inventaire::cible_ssh_avec(&equipement, &cle), "cible SSH");
    assert_eq!(cible.utilisateur, utilisateur);
}

// exigence: BRIEF-TECH-13
#[test]
fn id_deux_chiffrements_differents() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    let mut chiffres = Vec::new();
    for _ in 0..20 {
        chiffres.push(ok(chiffrer("admin", "motdepasse", &cle, &r1), "chiffrer"));
    }
    let distincts: HashSet<Vec<u8>> = chiffres.iter().map(|c| c.octets().to_vec()).collect();
    assert_eq!(distincts.len(), chiffres.len(), "chiffrés tous différents");
    let nonces: HashSet<Vec<u8>> = chiffres
        .iter()
        .map(|c| c.octets()[..TAILLE_NONCE].to_vec())
        .collect();
    assert_eq!(nonces.len(), chiffres.len(), "nonces tous différents");
    // tous se déchiffrent pourtant en la même valeur
    for c in &chiffres {
        let clair = ok(dechiffrer(c, &cle, &r1), "déchiffrer");
        assert_eq!(clair.utilisateur(), "admin");
        assert_eq!(clair.mot_de_passe(), "motdepasse");
    }
    // le texte clair n'apparaît pas tel quel dans le chiffré
    for c in &chiffres {
        assert!(
            !c.octets().windows(10).any(|f| f == b"motdepasse"),
            "mot de passe en clair dans le chiffré"
        );
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_mauvaise_cle() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let autre_octets = cle_aleatoire();
    let autre = CleMaitresse::depuis_octets(autre_octets);
    let r1 = id("r1");
    let utilisateur = aleatoire("u");
    let mot_de_passe = aleatoire("mdp");
    let chiffres = ok(chiffrer(&utilisateur, &mot_de_passe, &cle, &r1), "chiffrer");
    let erreur = match dechiffrer(&chiffres, &autre, &r1) {
        Err(e) => e,
        Ok(_) => panic!("une autre clé ne doit pas déchiffrer"),
    };
    match &erreur {
        ErreurEquipement::DechiffrementImpossible { equipement } => {
            assert_eq!(equipement, &r1, "l'erreur nomme l'équipement");
        }
        autre => panic!("DechiffrementImpossible attendue, reçu {autre:?}"),
    }
    let affichages = [erreur.to_string(), format!("{erreur:?}")];
    let interdits = [
        utilisateur,
        mot_de_passe,
        base64(&autre_octets),
        hex(&autre_octets),
        hex(chiffres.octets()),
        base64(chiffres.octets()),
        format!("{:?}", chiffres.octets()),
    ];
    for texte in &affichages {
        assert!(texte.contains("r1"), "nomme l'équipement : {texte}");
        for interdit in &interdits {
            assert!(!texte.contains(interdit.as_str()), "fuite dans : {texte}");
        }
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_chiffre_d_un_autre_equipement_refuse() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    let r2 = id("r2");
    let chiffres = ok(
        chiffrer("admin", "motdepasse", &cle, &r1),
        "chiffrer pour r1",
    );
    // pour r1 : bon
    assert!(dechiffrer(&chiffres, &cle, &r1).is_ok());
    // pour r2 : refusé, même avec la bonne clé
    match dechiffrer(&chiffres, &cle, &r2) {
        Err(ErreurEquipement::DechiffrementImpossible { equipement }) => {
            assert_eq!(equipement, r2);
        }
        autre => panic!("DechiffrementImpossible attendue, reçu {autre:?}"),
    }
    // copié dans la fiche de r2 : la lecture de la cible SSH échoue de même
    let eq2 = equipement_chiffre("r2", chiffres);
    match Inventaire::cible_ssh_avec(&eq2, &cle) {
        Err(ErreurEquipement::DechiffrementImpossible { equipement }) => {
            assert_eq!(equipement, r2);
        }
        autre => panic!("DechiffrementImpossible attendue, reçu {autre:?}"),
    }
}

// ---------------------------------------------------------------------------------------
// Clé maîtresse
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-5
#[test]
fn id_cle_absente() {
    if !est_enfant("id_cle_absente") {
        let sortie = lancer_enfant("id_cle_absente", &[]);
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    let erreur = match CleMaitresse::depuis_environnement() {
        Err(e) => e,
        Ok(_) => panic!("aucune clé ne devrait être trouvée"),
    };
    match &erreur {
        ErreurEquipement::CleMaitresseAbsente {
            equipement,
            variable,
        } => {
            assert!(equipement.is_none(), "aucun équipement visé à ce stade");
            assert_eq!(variable, VARIABLE_CLE_MAITRESSE);
        }
        autre => panic!("CleMaitresseAbsente attendue, reçu {autre:?}"),
    }
    assert!(erreur.to_string().contains(VARIABLE_CLE_MAITRESSE));
    // et l'usage d'une fiche chiffrée échoue tout de suite, en nommant l'équipement
    let eq = equipement_chiffre(
        "r1",
        IdentifiantsChiffres::depuis_octets(octets_aleatoires(48)),
    );
    match Inventaire::cible_ssh(&eq) {
        Err(ErreurEquipement::CleMaitresseAbsente { equipement, .. }) => {
            assert_eq!(equipement, Some(id("r1")));
        }
        autre => panic!("CleMaitresseAbsente attendue, reçu {autre:?}"),
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_cle_invalide() {
    let valide = cle_aleatoire();
    let rejets: Vec<(&str, String)> = vec![
        ("31 octets", base64(&octets_aleatoires(31))),
        ("33 octets", base64(&octets_aleatoires(33))),
        ("64 octets", base64(&octets_aleatoires(64))),
        ("vide", String::new()),
        ("espaces seuls", "    ".to_owned()),
        (
            "caractères hors alphabet",
            format!("{}!!!!", aleatoire("x")),
        ),
        ("espace au milieu", {
            let t = base64(&valide);
            format!("{} {}", &t[..20], &t[20..])
        }),
        ("trop de « = »", format!("{}=", base64(&valide))),
        ("hexadécimal (64 caractères)", hex(&valide)),
    ];
    for (nom, texte) in &rejets {
        match CleMaitresse::depuis_base64(texte) {
            Err(ErreurEquipement::CleMaitresseInvalide { raison }) => {
                assert!(!raison.is_empty(), "{nom} : raison vide");
                if !texte.trim().is_empty() {
                    assert!(
                        !raison.contains(texte.as_str()),
                        "{nom} : la raison recopie la valeur : {raison}"
                    );
                }
            }
            autre => panic!("{nom} : CleMaitresseInvalide attendue, reçu {autre:?}"),
        }
    }
    // l'alphabet est le standard (+ et /), pas celui des adresses (- et _)
    let plus_slash = [0xFBu8; TAILLE_CLE];
    let standard = base64(&plus_slash);
    assert!(standard.contains('+') && standard.contains('/'));
    let adresse = standard.replace('+', "-").replace('/', "_");
    assert!(
        matches!(
            CleMaitresse::depuis_base64(&adresse),
            Err(ErreurEquipement::CleMaitresseInvalide { .. })
        ),
        "alphabet des adresses refusé"
    );
    let cle_standard = ok(CleMaitresse::depuis_base64(&standard), "alphabet standard");
    assert!(meme_cle(
        &cle_standard,
        &CleMaitresse::depuis_octets(plus_slash)
    ));
    // avec ou sans « = » final : acceptées, même clé
    let attendue = CleMaitresse::depuis_octets(valide);
    let avec = base64(&valide);
    assert!(avec.ends_with('='));
    let sans = avec.trim_end_matches('=').to_owned();
    for (nom, texte) in [("avec =", &avec), ("sans =", &sans)] {
        let cle = ok(CleMaitresse::depuis_base64(texte), nom);
        assert!(meme_cle(&cle, &attendue), "{nom} : même clé");
    }
    // une autre clé n'est pas la même
    let autre = ok(
        CleMaitresse::depuis_base64(&base64(&cle_aleatoire())),
        "autre clé",
    );
    assert!(!meme_cle(&autre, &attendue));
}

// exigence: BRIEF-SEC-2
#[test]
fn id_cle_depuis_variable() {
    let octets = cle_aleatoire();
    if !est_enfant("id_cle_depuis_variable") {
        let sortie = lancer_enfant(
            "id_cle_depuis_variable",
            &[
                (VARIABLE_CLE_MAITRESSE, base64(&octets)),
                (VAR_CLE_HEX, hex(&octets)),
            ],
        );
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    let lue = ok(
        CleMaitresse::depuis_environnement(),
        "clé de l'environnement",
    );
    assert!(meme_cle(&lue, &cle_attendue()));
}

// exigence: BRIEF-SEC-2
#[test]
fn id_cle_variable_invalide_dans_l_environnement() {
    let test = "id_cle_variable_invalide_dans_l_environnement";
    if !est_enfant(test) {
        let sortie = lancer_enfant(
            test,
            &[(VARIABLE_CLE_MAITRESSE, base64(&octets_aleatoires(31)))],
        );
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    let valeur = ok(std::env::var(VARIABLE_CLE_MAITRESSE), "variable");
    match CleMaitresse::depuis_environnement() {
        Err(ErreurEquipement::CleMaitresseInvalide { raison }) => {
            assert!(!raison.contains(&valeur), "la raison recopie la valeur");
        }
        autre => panic!("CleMaitresseInvalide attendue, reçu {autre:?}"),
    }
}

// exigence: BRIEF-SEC-5
#[test]
fn id_cle_depuis_fichier() {
    let octets = cle_aleatoire();
    if !est_enfant("id_cle_depuis_fichier") {
        // saut de ligne final : ignoré
        let (_dossier, fichier) = fichier_de_cle(&format!("{}\n", base64(&octets)));
        let sortie = lancer_enfant(
            "id_cle_depuis_fichier",
            &[
                (
                    VARIABLE_CLE_MAITRESSE_FICHIER,
                    fichier.display().to_string(),
                ),
                (VAR_CLE_HEX, hex(&octets)),
            ],
        );
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    let lue = ok(CleMaitresse::depuis_environnement(), "clé du fichier");
    assert!(meme_cle(&lue, &cle_attendue()), "même clé que les octets");
    // 0400 (lecture seule pour le propriétaire) est accepté aussi
    let chemin = PathBuf::from(ok(
        std::env::var(VARIABLE_CLE_MAITRESSE_FICHIER),
        "chemin du fichier",
    ));
    poser_mode(&chemin, 0o400);
    let lue = ok(CleMaitresse::depuis_environnement(), "clé du fichier 0400");
    assert!(meme_cle(&lue, &cle_attendue()));
}

// exigence: BRIEF-SEC-5
#[cfg(unix)]
#[test]
fn id_cle_fichier_lisible_par_tous_refuse() {
    let test = "id_cle_fichier_lisible_par_tous_refuse";
    let octets = cle_aleatoire();
    if !est_enfant(test) {
        let (_dossier, fichier) = fichier_de_cle(&base64(&octets));
        let sortie = lancer_enfant(
            test,
            &[
                (
                    VARIABLE_CLE_MAITRESSE_FICHIER,
                    fichier.display().to_string(),
                ),
                (VAR_CLE_HEX, hex(&octets)),
            ],
        );
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    // droits 0600 : accepté (contrôle de départ)
    assert!(CleMaitresse::depuis_environnement().is_ok());
    let chemin = PathBuf::from(ok(
        std::env::var(VARIABLE_CLE_MAITRESSE_FICHIER),
        "chemin du fichier",
    ));
    let contenu = ok(std::fs::read_to_string(&chemin), "contenu");
    for mode in [0o640, 0o604, 0o644, 0o660, 0o666, 0o610, 0o601] {
        poser_mode(&chemin, mode);
        match CleMaitresse::depuis_environnement() {
            Err(ErreurEquipement::CleMaitresseInvalide { raison }) => {
                assert!(
                    !raison.contains(contenu.trim()),
                    "mode {mode:o} : la raison recopie la clé"
                );
            }
            autre => panic!("mode {mode:o} : CleMaitresseInvalide attendue, reçu {autre:?}"),
        }
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_cle_fichier_absent() {
    let test = "id_cle_fichier_absent";
    if !est_enfant(test) {
        let dossier = Dossier::nouveau();
        let sortie = lancer_enfant(
            test,
            &[(
                VARIABLE_CLE_MAITRESSE_FICHIER,
                dossier.chemin().join("absent").display().to_string(),
            )],
        );
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    // le fichier désigné n'existe pas : illisible, pas « absente »
    assert!(matches!(
        CleMaitresse::depuis_environnement(),
        Err(ErreurEquipement::CleMaitresseInvalide { .. })
    ));
}

// exigence: BRIEF-SEC-2
#[test]
fn id_cle_deux_sources_refusees() {
    let test = "id_cle_deux_sources_refusees";
    let octets = cle_aleatoire();
    if !est_enfant(test) {
        let (_dossier, fichier) = fichier_de_cle(&base64(&octets));
        let sortie = lancer_enfant(
            test,
            &[
                (VARIABLE_CLE_MAITRESSE, base64(&octets)),
                (
                    VARIABLE_CLE_MAITRESSE_FICHIER,
                    fichier.display().to_string(),
                ),
            ],
        );
        assert!(reussi(&sortie), "{}", texte(&sortie));
        return;
    }
    // chaque source est bonne, mais les deux ensemble sont ambiguës
    assert!(matches!(
        CleMaitresse::depuis_environnement(),
        Err(ErreurEquipement::CleMaitresseInvalide { .. })
    ));
}

// ---------------------------------------------------------------------------------------
// Aucun secret visible
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-AUTHGROUP-13
// exigence: BRIEF-SEC-2
#[test]
fn id_debug_et_display_sans_secret() {
    let cle_octets = cle_aleatoire();
    let cle = CleMaitresse::depuis_octets(cle_octets);
    let r1 = id("r1");
    let utilisateur = aleatoire("u");
    let mot_de_passe = aleatoire("mdp");
    let chiffres = ok(chiffrer(&utilisateur, &mot_de_passe, &cle, &r1), "chiffrer");
    let clair = ok(dechiffrer(&chiffres, &cle, &r1), "déchiffrer");
    let equipement = equipement_chiffre("r1", chiffres.clone());
    let modification = ModificationEquipement {
        identifiants: Some(SourceIdentifiants::Chiffres(chiffres.clone())),
        ..ModificationEquipement::default()
    };

    assert_eq!(format!("{cle:?}"), "CleMaitresse(***)");
    assert_eq!(
        format!("{chiffres:?}"),
        format!("IdentifiantsChiffres({} octets)", chiffres.octets().len())
    );
    assert_eq!(
        format!("{clair:?}"),
        "IdentifiantsEnClair { utilisateur: \"***\", mot_de_passe: \"***\" }"
    );
    assert_eq!(
        SourceIdentifiants::Chiffres(chiffres.clone()).to_string(),
        "identifiants chiffrés"
    );

    let erreur_dechiffrement = ErreurEquipement::DechiffrementImpossible {
        equipement: r1.clone(),
    };
    let sorties: Vec<(&str, String)> = vec![
        ("Debug clé", format!("{cle:?}")),
        ("Debug clé (joli)", format!("{cle:#?}")),
        ("Debug chiffré", format!("{chiffres:?}")),
        ("Debug chiffré (joli)", format!("{chiffres:#?}")),
        ("Debug clair", format!("{clair:?}")),
        ("Debug clair (joli)", format!("{clair:#?}")),
        ("Debug équipement", format!("{equipement:?}")),
        ("Debug équipement (joli)", format!("{equipement:#?}")),
        ("Display équipement", equipement.to_string()),
        ("Debug source", format!("{:?}", equipement.identifiants)),
        ("Display source", equipement.identifiants.to_string()),
        ("Debug modification", format!("{modification:?}")),
        ("Display erreur", erreur_dechiffrement.to_string()),
        ("Debug erreur", format!("{erreur_dechiffrement:?}")),
    ];
    let interdits = [
        utilisateur,
        mot_de_passe,
        base64(&cle_octets),
        hex(&cle_octets),
        format!("{cle_octets:?}"),
        hex(chiffres.octets()),
        base64(chiffres.octets()),
        format!("{:?}", chiffres.octets()),
    ];
    for (nom, sortie) in &sorties {
        assert!(!sortie.is_empty(), "{nom} : sortie vide");
        for interdit in &interdits {
            assert!(
                !sortie.contains(interdit.as_str()),
                "{nom} : valeur sensible dans la sortie : {sortie}"
            );
        }
    }
    assert!(
        sorties[4].1.contains("***"),
        "le secret en clair s'affiche en ***"
    );
}

/// Tampon partagé qui reçoit tout ce que `tracing` écrit.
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

// exigence: BRIEF-SEC-2
#[test]
fn id_traces_sans_secret() {
    let capture = Capture::default();
    let abonne = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .finish();
    let garde = tracing::subscriber::set_default(abonne);

    let cle_octets = cle_aleatoire();
    let cle = CleMaitresse::depuis_octets(cle_octets);
    let r1 = id("r1");
    let utilisateur = aleatoire("u");
    let mot_de_passe = aleatoire("mdp");
    tracing::info!("sonde-wp215t");

    let chiffres = ok(chiffrer(&utilisateur, &mot_de_passe, &cle, &r1), "chiffrer");
    let clair = ok(dechiffrer(&chiffres, &cle, &r1), "déchiffrer");
    assert_eq!(clair.mot_de_passe(), mot_de_passe);
    // un échec de déchiffrement ne journalise rien de sensible non plus
    let autre = CleMaitresse::depuis_octets(cle_aleatoire());
    assert!(dechiffrer(&chiffres, &autre, &r1).is_err());

    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let initial = ok(
        Equipement::nouveau(
            "r1",
            "192.0.2.10",
            PROFIL,
            SourceIdentifiants::Environnement {
                utilisateur: "NOS_WP215T_U".to_owned(),
                mot_de_passe: "NOS_WP215T_P".to_owned(),
            },
            EMPREINTE,
        ),
        "équipement",
    );
    ok(
        inventaire.ajouter(initial, &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let m = ModificationEquipement {
        identifiants: Some(SourceIdentifiants::Chiffres(chiffres.clone())),
        ..ModificationEquipement::default()
    };
    let commit = ok(
        inventaire.modifier(&r1, m, &profils(), "alice", horodatage(2)),
        "modifier",
    );
    assert!(commit.is_some());
    let relu = ok(inventaire.obtenir(&r1), "obtenir");
    let Some(relu) = relu else {
        panic!("r1 absent");
    };
    let cible = ok(Inventaire::cible_ssh_avec(&relu, &cle), "cible SSH");
    assert_eq!(cible.utilisateur, utilisateur);
    drop(garde);

    let traces = String::from_utf8_lossy(&capture.0.lock().map(|t| t.clone()).unwrap_or_default())
        .into_owned();
    assert!(traces.contains("sonde-wp215t"), "la capture fonctionne");
    let interdits = [
        utilisateur,
        mot_de_passe,
        base64(&cle_octets),
        hex(&cle_octets),
        format!("{cle_octets:?}"),
        hex(chiffres.octets()),
        base64(chiffres.octets()),
        format!("{:?}", chiffres.octets()),
    ];
    for interdit in &interdits {
        assert!(
            !traces.contains(interdit.as_str()),
            "valeur sensible dans les traces : {traces}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Intégrité
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SEC-2
#[test]
fn id_chiffre_modifie_erreur_d_integrite() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    let chiffres = ok(chiffrer("admin", "motdepasse", &cle, &r1), "chiffrer");
    let n = chiffres.octets().len();
    assert!(n > TAILLE_NONCE + TAILLE_ETIQUETTE);
    // un octet change, à chaque position (nonce, texte chiffré, étiquette)
    for position in 0..n {
        for masque in [0x01u8, 0x80, 0xFF] {
            let mut octets = chiffres.octets().to_vec();
            octets[position] ^= masque;
            let modifie = IdentifiantsChiffres::depuis_octets(octets);
            match dechiffrer(&modifie, &cle, &r1) {
                Err(ErreurEquipement::DechiffrementImpossible { equipement }) => {
                    assert_eq!(equipement, r1);
                }
                Err(autre) => panic!("position {position} : mauvaise erreur {autre:?}"),
                Ok(_) => panic!("position {position} : un chiffré modifié a été accepté"),
            }
        }
    }
    // un octet de plus à la fin est refusé aussi
    let mut allonge = chiffres.octets().to_vec();
    allonge.push(0);
    assert!(
        dechiffrer(&IdentifiantsChiffres::depuis_octets(allonge), &cle, &r1).is_err(),
        "octet ajouté"
    );
    // l'original reste lisible
    assert!(dechiffrer(&chiffres, &cle, &r1).is_ok());
}

// exigence: BRIEF-TEST-7
#[test]
fn id_chiffre_tronque() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    for longueur in [0usize, 1, 11, 12, 13, 27, 28] {
        let octets = octets_aleatoires(longueur);
        match dechiffrer(&IdentifiantsChiffres::depuis_octets(octets), &cle, &r1) {
            Err(ErreurEquipement::DechiffrementImpossible { equipement }) => {
                assert_eq!(equipement, r1, "longueur {longueur}");
            }
            Err(autre) => panic!("longueur {longueur} : mauvaise erreur {autre:?}"),
            Ok(_) => panic!("longueur {longueur} : un chiffré bidon a été accepté"),
        }
    }
    // un vrai chiffré coupé, à chaque longueur
    let chiffres = ok(chiffrer("admin", "motdepasse", &cle, &r1), "chiffrer");
    for coupe in 0..chiffres.octets().len() {
        let court = IdentifiantsChiffres::depuis_octets(chiffres.octets()[..coupe].to_vec());
        assert!(
            matches!(
                dechiffrer(&court, &cle, &r1),
                Err(ErreurEquipement::DechiffrementImpossible { .. })
            ),
            "coupé à {coupe} octets"
        );
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_secret_vide() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    for (utilisateur, mot_de_passe) in [("admin", ""), ("", "motdepasse"), ("", "")] {
        match chiffrer(utilisateur, mot_de_passe, &cle, &r1) {
            Err(ErreurEquipement::ModificationInvalide {
                equipement, champ, ..
            }) => {
                assert_eq!(equipement, r1);
                assert_eq!(champ, "identifiants");
            }
            autre => panic!(
                "({utilisateur:?}, {mot_de_passe:?}) : ModificationInvalide attendue, reçu {autre:?}"
            ),
        }
    }
    // borne haute : 1 024 octets acceptés, 1 025 refusés (pour chacun des deux champs)
    let limite = "a".repeat(1024);
    let trop = "a".repeat(1025);
    let c = ok(chiffrer(&limite, &limite, &cle, &r1), "1 024 octets");
    let clair = ok(dechiffrer(&c, &cle, &r1), "déchiffrer 1 024 octets");
    assert_eq!(clair.utilisateur(), limite);
    assert_eq!(clair.mot_de_passe(), limite);
    for (utilisateur, mot_de_passe) in [(&trop, &limite), (&limite, &trop)] {
        match chiffrer(utilisateur, mot_de_passe, &cle, &r1) {
            Err(ErreurEquipement::ModificationInvalide { champ, raison, .. }) => {
                assert_eq!(champ, "identifiants");
                assert!(!raison.contains(&trop), "la raison recopie le secret");
            }
            autre => panic!("1 025 octets : ModificationInvalide attendue, reçu {autre:?}"),
        }
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn id_secret_unicode() {
    let cle = CleMaitresse::depuis_octets(cle_aleatoire());
    let r1 = id("r1");
    let cas = [
        ("héloïse", "mot-de-passe-é€😀"),
        ("用户", "密码🔑"),
        ("e\u{301}", "\u{1F9D1}\u{200D}\u{1F4BB}"),
        ("a\0b", "tab\tretour\r\nfin"),
    ];
    for (utilisateur, mot_de_passe) in cas {
        let c = ok(chiffrer(utilisateur, mot_de_passe, &cle, &r1), "chiffrer");
        let clair = ok(dechiffrer(&c, &cle, &r1), "déchiffrer");
        assert_eq!(clair.utilisateur(), utilisateur);
        assert_eq!(clair.mot_de_passe(), mot_de_passe);
        assert_eq!(
            c.octets().len(),
            TAILLE_NONCE + 4 + utilisateur.len() + 4 + mot_de_passe.len() + TAILLE_ETIQUETTE,
            "longueur en octets UTF-8"
        );
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    // exigence: BRIEF-TEST-2
    #[test]
    fn id_prop_aller_retour(
        utilisateur in proptest::collection::vec(any::<char>(), 1..=200)
            .prop_map(|v| v.into_iter().collect::<String>()),
        mot_de_passe in proptest::collection::vec(any::<char>(), 1..=200)
            .prop_map(|v| v.into_iter().collect::<String>()),
        octets in proptest::array::uniform32(any::<u8>()),
        autres in proptest::array::uniform32(any::<u8>()),
    ) {
        prop_assume!(octets != autres);
        let cle = CleMaitresse::depuis_octets(octets);
        let autre = CleMaitresse::depuis_octets(autres);
        let r1 = id("r1");
        let c = chiffrer(&utilisateur, &mot_de_passe, &cle, &r1)
            .map_err(|e| TestCaseError::fail(format!("chiffrer : {e:?}")))?;
        let clair = dechiffrer(&c, &cle, &r1)
            .map_err(|e| TestCaseError::fail(format!("déchiffrer : {e:?}")))?;
        prop_assert_eq!(clair.utilisateur(), utilisateur.as_str());
        prop_assert_eq!(clair.mot_de_passe(), mot_de_passe.as_str());
        prop_assert!(
            matches!(
                dechiffrer(&c, &autre, &r1),
                Err(ErreurEquipement::DechiffrementImpossible { .. })
            ),
            "une autre clé doit échouer"
        );
        let second = chiffrer(&utilisateur, &mot_de_passe, &cle, &r1)
            .map_err(|e| TestCaseError::fail(format!("chiffrer : {e:?}")))?;
        let distincts: BTreeSet<Vec<u8>> =
            [c.octets().to_vec(), second.octets().to_vec()].into_iter().collect();
        prop_assert_eq!(distincts.len(), 2);
    }
}
