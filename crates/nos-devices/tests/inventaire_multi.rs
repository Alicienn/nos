//! Tests d'acceptation (WP215T) de l'inventaire de plusieurs équipements : modification, historique,
//! volume, concurrence, format de la fiche (tags 1 et 2) et cible SSH à identifiants chiffrés.
//!
//! Écrits contre l'API publique du contrat WP203 (`Inventaire::modifier`, `ModificationEquipement`,
//! `SourceIdentifiants::Chiffres`, `cible_ssh_avec`). Les secrets et les clés sont tirés au hasard.
//! Les tests de J1 qui n'échoueraient pas avec les squelettes (ajout, doublon, profil inconnu,
//! retrait) font aussi intervenir un équipement à identifiants chiffrés, pour rester rouges tant que
//! WP215 n'est pas écrit.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nos_connect::netconf_transport::{Authentification, VerificationHote};
use nos_data::arbre::ArbreDonnees;
use nos_data::chemin::CheminDonnees;
use nos_data::diff::diff;
use nos_devices::erreurs::ErreurEquipement;
use nos_devices::identifiants::{CleMaitresse, IdentifiantsChiffres, chiffrer};
use nos_devices::inventaire::{
    Equipement, Inventaire, ModificationEquipement, SourceIdentifiants, decoder_fiche,
    encoder_fiche, nom_equipement,
};
use nos_store::historique::FiltreJournal;
use nos_store::moteur::{
    ChangementEquipement, Horodatage, IdEquipement, Magasin, NouveauCommit, NumeroCommit,
    OptionsMagasin,
};
use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

const PROFIL: &str = "nokia-sros";
const AUTRE_PROFIL: &str = "netopeer2";
const EMPREINTE: &str = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
const MODULE_YANG: &str = r#"module nos-wp215t {
  yang-version 1.1;
  namespace "urn:nos:wp215t";
  prefix w;
  revision 2024-01-10 { description "test"; }
  container conf {
    leaf nom { type string; }
  }
}
"#;

// ---------------------------------------------------------------------------------------
// Aides générales (sans unwrap ni expect)
// ---------------------------------------------------------------------------------------

/// Déballe un `Result` en citant le contexte.
fn ok<T, E: std::fmt::Debug>(resultat: Result<T, E>, contexte: &str) -> T {
    resultat.unwrap_or_else(|e| panic!("{contexte} : {e:?}"))
}

/// Déballe un `Option` en citant le contexte.
fn present<T>(valeur: Option<T>, contexte: &str) -> T {
    valeur.unwrap_or_else(|| panic!("{contexte} : absent"))
}

/// Chaîne aléatoire (hexadécimale) précédée de `prefixe`.
fn aleatoire(prefixe: &str) -> String {
    let mut sortie = String::from(prefixe);
    for o in octets_aleatoires(16) {
        sortie.push_str(&format!("{o:02x}"));
    }
    sortie
}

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

fn cle() -> CleMaitresse {
    let mut octets = [0u8; 32];
    octets.copy_from_slice(&octets_aleatoires(32));
    CleMaitresse::depuis_octets(octets)
}

/// Dossier temporaire supprimé à la fin du test.
struct Dossier(PathBuf);

impl Dossier {
    fn nouveau() -> Dossier {
        let chemin = std::env::temp_dir().join(aleatoire("nos-wp215t-inv-"));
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

fn profils() -> Vec<String> {
    vec![PROFIL.to_owned(), AUTRE_PROFIL.to_owned()]
}

fn id(nom: &str) -> IdEquipement {
    ok(nom_equipement(nom), "nom d'équipement")
}

fn horodatage(n: u64) -> Horodatage {
    Horodatage(1_700_000_000_000 + n)
}

/// Équipement à identifiants par variables d'environnement (format J1, tag 1).
fn equipement(nom: &str) -> Equipement {
    ok(
        Equipement::nouveau(
            nom,
            "192.0.2.10",
            PROFIL,
            SourceIdentifiants::Environnement {
                utilisateur: "NOS_WP215T_UTILISATEUR".to_owned(),
                mot_de_passe: "NOS_WP215T_MOT_DE_PASSE".to_owned(),
            },
            EMPREINTE,
        ),
        "construction de l'équipement",
    )
}

/// Identifiants chiffrés pour `nom` avec `cle`.
fn chiffres(
    nom: &str,
    cle: &CleMaitresse,
    utilisateur: &str,
    mot_de_passe: &str,
) -> IdentifiantsChiffres {
    ok(
        chiffrer(utilisateur, mot_de_passe, cle, &id(nom)),
        "chiffrer",
    )
}

/// Équipement à identifiants chiffrés (tag 2).
fn equipement_chiffre(nom: &str, c: IdentifiantsChiffres) -> Equipement {
    let mut e = equipement(nom);
    e.identifiants = SourceIdentifiants::Chiffres(c);
    e
}

fn lire(inventaire: &Inventaire<'_>, nom: &str) -> Equipement {
    present(ok(inventaire.obtenir(&id(nom)), "obtenir"), nom)
}

fn fiche(magasin: &Magasin, nom: &str) -> Vec<u8> {
    present(ok(magasin.lire_fiche(&id(nom)), "lire la fiche"), nom)
}

fn schema() -> Arc<ContexteYang> {
    let constructeur = ok(
        ConstructeurContexte::nouveau().ajouter_module_texte(MODULE_YANG, FormatSource::Yang),
        "module de test",
    );
    Arc::new(ok(constructeur.compiler(), "compilation du module"))
}

/// Écrit une config d'un nœud pour `eq` directement dans le magasin ; rend le numéro du commit.
fn ecrire_config(magasin: &Magasin, schema: &Arc<ContexteYang>, eq: &IdEquipement) -> NumeroCommit {
    let vide = ArbreDonnees::nouveau(Arc::clone(schema));
    let mut plein = ArbreDonnees::nouveau(Arc::clone(schema));
    let chemin = ok(CheminDonnees::analyser("/nos-wp215t:conf/nom"), "chemin");
    ok(plein.definir_texte(&chemin, "a"), "définir le nom");
    let difference = ok(diff(&vide, &plein), "différence");
    ok(
        magasin.valider_commit(NouveauCommit {
            auteur: "test".to_owned(),
            message: "config de test".to_owned(),
            horodatage: horodatage(50),
            changements: vec![ChangementEquipement::Config {
                equipement: eq.clone(),
                base: None,
                difference,
            }],
        }),
        "commit de config",
    )
}

fn modif_hote(hote: &str) -> ModificationEquipement {
    ModificationEquipement {
        hote: Some(hote.to_owned()),
        ..ModificationEquipement::default()
    }
}

fn modif_port(port: u16) -> ModificationEquipement {
    ModificationEquipement {
        port: Some(port),
        ..ModificationEquipement::default()
    }
}

// ---------------------------------------------------------------------------------------
// Ajout, lecture (comportement de J1 conservé)
// ---------------------------------------------------------------------------------------

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_ajouter_trois_lister_trie_chercher() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let cle = cle();
    // dans le désordre ; le deuxième a des identifiants chiffrés
    ok(
        inventaire.ajouter(equipement("r3"), &profils(), "alice", horodatage(1)),
        "r3",
    );
    ok(
        inventaire.ajouter(
            equipement_chiffre("r1", chiffres("r1", &cle, "admin", "secret")),
            &profils(),
            "alice",
            horodatage(2),
        ),
        "r1",
    );
    ok(
        inventaire.ajouter(equipement("r2"), &profils(), "bob", horodatage(3)),
        "r2",
    );

    let noms: Vec<String> = ok(inventaire.lister(), "lister")
        .iter()
        .map(|e| e.id.as_str().to_owned())
        .collect();
    assert_eq!(noms, ["r1", "r2", "r3"]);
    let r1 = lire(&inventaire, "r1");
    assert_eq!(r1.id, id("r1"));
    assert!(matches!(r1.identifiants, SourceIdentifiants::Chiffres(_)));
    assert!(ok(inventaire.obtenir(&id("r9")), "obtenir").is_none());
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        Some(NumeroCommit(3))
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[test]
fn inv_nom_en_double() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let cle = cle();
    let premier = equipement_chiffre("r1", chiffres("r1", &cle, "admin", "secret"));
    ok(
        inventaire.ajouter(premier.clone(), &profils(), "alice", horodatage(1)),
        "premier",
    );
    let dernier = ok(magasin.dernier_commit(), "dernier");
    let mut second = equipement("r1");
    second.hote = "192.0.2.99".to_owned();
    match inventaire.ajouter(second, &profils(), "alice", horodatage(2)) {
        Err(ErreurEquipement::Doublon { id: doublon }) => assert_eq!(doublon.as_str(), "r1"),
        autre => panic!("Doublon attendue, reçu {autre:?}"),
    }
    assert_eq!(lire(&inventaire, "r1"), premier, "le premier est inchangé");
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), dernier);
}

// exigence: NSO-DEVICE-ARBRE-05
#[test]
fn inv_profil_inconnu() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let mut r1 = equipement("r1");
    r1.profil = "inexistant".to_owned();
    match inventaire.ajouter(r1, &profils(), "alice", horodatage(1)) {
        Err(ErreurEquipement::ProfilInconnu { profil, connus }) => {
            assert_eq!(profil, "inexistant");
            assert_eq!(connus, profils(), "l'erreur liste les profils connus");
        }
        autre => panic!("ProfilInconnu attendue, reçu {autre:?}"),
    }
    assert!(ok(inventaire.lister(), "lister").is_empty());
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), None);
    // le même équipement avec un profil connu et des identifiants chiffrés est accepté
    let cle = cle();
    ok(
        inventaire.ajouter(
            equipement_chiffre("r1", chiffres("r1", &cle, "admin", "secret")),
            &profils(),
            "alice",
            horodatage(2),
        ),
        "ajout correct",
    );
    assert_eq!(ok(inventaire.lister(), "lister").len(), 1);
}

// ---------------------------------------------------------------------------------------
// Modification
// ---------------------------------------------------------------------------------------

// exigence: BRIEF-SIG-3
#[test]
fn inv_modifier_adresse_historique() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    ok(
        inventaire.ajouter(equipement("r2"), &profils(), "alice", horodatage(2)),
        "ajouter",
    );
    let avant = ok(magasin.dernier_commit(), "dernier");
    assert_eq!(avant, Some(NumeroCommit(2)));

    let numero = ok(
        inventaire.modifier(
            &id("r1"),
            modif_hote("192.0.2.99"),
            &profils(),
            "alice",
            horodatage(10),
        ),
        "modifier",
    );
    assert_eq!(numero, Some(NumeroCommit(3)), "un seul commit de plus");
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        Some(NumeroCommit(3))
    );
    let relu = lire(&inventaire, "r1");
    assert_eq!(relu.hote, "192.0.2.99");
    assert_eq!(relu.port, 830);
    assert_eq!(relu.profil, PROFIL);
    assert_eq!(relu.empreinte_hote, EMPREINTE);
    assert_eq!(lire(&inventaire, "r2").hote, "192.0.2.10", "r2 intact");

    let filtre = FiltreJournal {
        equipement: Some(id("r1")),
        ..FiltreJournal::default()
    };
    let journal = ok(magasin.journal(&filtre), "journal");
    assert_eq!(journal.len(), 2, "ajout puis modification de r1");
    assert_eq!(journal[0].numero, NumeroCommit(3), "le plus récent d'abord");
    assert_eq!(journal[0].message, "inventaire : modification de r1");
    assert_eq!(journal[0].auteur, "alice");
    assert_eq!(journal[0].horodatage, horodatage(10));
    assert_eq!(journal[0].equipements, vec![id("r1")]);
    assert_eq!(journal[1].message, "inventaire : ajout de r1");
}

// exigence: BRIEF-SIG-3
#[test]
fn inv_modifier_plusieurs_champs_un_seul_commit() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let m = ModificationEquipement {
        hote: Some("routeur.exemple.net".to_owned()),
        port: Some(2022),
        profil: Some(AUTRE_PROFIL.to_owned()),
        empreinte_hote: Some("SHA256:autreempreinte".to_owned()),
        identifiants: None,
    };
    let numero = ok(
        inventaire.modifier(&id("r1"), m, &profils(), "bob", horodatage(2)),
        "modifier",
    );
    assert_eq!(numero, Some(NumeroCommit(2)));
    let relu = lire(&inventaire, "r1");
    assert_eq!(relu.hote, "routeur.exemple.net");
    assert_eq!(relu.port, 2022);
    assert_eq!(relu.profil, AUTRE_PROFIL);
    assert_eq!(relu.empreinte_hote, "SHA256:autreempreinte");
    assert_eq!(relu.identifiants, equipement("r1").identifiants);
}

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_modifier_equipement_inconnu() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let avant = ok(magasin.dernier_commit(), "dernier");
    for m in [modif_hote("192.0.2.99"), modif_port(0)] {
        match inventaire.modifier(&id("r9"), m, &profils(), "alice", horodatage(2)) {
            Err(ErreurEquipement::EquipementInconnu { id: inconnu }) => {
                assert_eq!(inconnu.as_str(), "r9");
            }
            autre => panic!("EquipementInconnu attendue, reçu {autre:?}"),
        }
    }
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        avant,
        "rien d'écrit"
    );
    assert!(ok(inventaire.obtenir(&id("r9")), "obtenir").is_none());
}

// exigence: NSO-DEVICE-ARBRE-03
#[test]
fn inv_modifier_champ_invalide_rien_ecrit() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let avant = ok(magasin.dernier_commit(), "dernier");
    let fiche_avant = fiche(&magasin, "r1");

    let cas: Vec<(&str, &str, ModificationEquipement)> = vec![
        ("port", "port 0", modif_port(0)),
        ("hote", "hôte vide", modif_hote("")),
        ("hote", "hôte avec espace", modif_hote("a b")),
        ("hote", "hôte avec /", modif_hote("a/b")),
        ("hote", "hôte de 256 octets", modif_hote(&"h".repeat(256))),
        (
            "empreinte_hote",
            "empreinte vide",
            ModificationEquipement {
                empreinte_hote: Some(String::new()),
                ..ModificationEquipement::default()
            },
        ),
        (
            "identifiants",
            "nom de variable vide",
            ModificationEquipement {
                identifiants: Some(SourceIdentifiants::Environnement {
                    utilisateur: String::new(),
                    mot_de_passe: "NOS_WP215T_P".to_owned(),
                }),
                ..ModificationEquipement::default()
            },
        ),
        (
            "identifiants",
            "chiffré vide",
            ModificationEquipement {
                identifiants: Some(SourceIdentifiants::Chiffres(
                    IdentifiantsChiffres::depuis_octets(Vec::new()),
                )),
                ..ModificationEquipement::default()
            },
        ),
    ];
    for (champ_attendu, nom, m) in cas {
        match inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(2)) {
            Err(ErreurEquipement::ModificationInvalide {
                equipement, champ, ..
            }) => {
                assert_eq!(equipement, id("r1"), "{nom}");
                assert_eq!(champ, champ_attendu, "{nom}");
            }
            autre => panic!("{nom} : ModificationInvalide attendue, reçu {autre:?}"),
        }
        assert_eq!(
            ok(magasin.dernier_commit(), "dernier"),
            avant,
            "{nom} : rien d'écrit"
        );
        assert_eq!(fiche(&magasin, "r1"), fiche_avant, "{nom} : fiche intacte");
    }
    // un champ invalide l'emporte sur un profil inconnu (ordre des contrôles du contrat)
    let m = ModificationEquipement {
        port: Some(0),
        profil: Some("inexistant".to_owned()),
        ..ModificationEquipement::default()
    };
    assert!(matches!(
        inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(3)),
        Err(ErreurEquipement::ModificationInvalide { .. })
    ));
    // les bornes valides passent : port 1, port 65535, hôte de 255 octets
    for m in [
        modif_port(1),
        modif_port(65535),
        modif_hote(&"h".repeat(255)),
    ] {
        assert!(
            ok(
                inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(4)),
                "borne"
            )
            .is_some()
        );
    }
}

// exigence: NSO-DEVICE-CONNECT-08
#[test]
fn inv_modifier_profil_inconnu() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let avant = ok(magasin.dernier_commit(), "dernier");
    let fiche_avant = fiche(&magasin, "r1");
    let m = ModificationEquipement {
        profil: Some("inexistant".to_owned()),
        ..ModificationEquipement::default()
    };
    match inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(2)) {
        Err(ErreurEquipement::ProfilInconnu { profil, connus }) => {
            assert_eq!(profil, "inexistant");
            assert_eq!(connus, profils());
        }
        autre => panic!("ProfilInconnu attendue, reçu {autre:?}"),
    }
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), avant);
    assert_eq!(fiche(&magasin, "r1"), fiche_avant);
    // un profil connu est accepté
    let m = ModificationEquipement {
        profil: Some(AUTRE_PROFIL.to_owned()),
        ..ModificationEquipement::default()
    };
    assert!(
        ok(
            inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(3)),
            "profil connu"
        )
        .is_some()
    );
    assert_eq!(lire(&inventaire, "r1").profil, AUTRE_PROFIL);
}

// exigence: BRIEF-SIG-3
#[test]
fn inv_modifier_sans_changement_aucun_commit() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let r1 = equipement("r1");
    ok(
        inventaire.ajouter(r1.clone(), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let dernier = ok(magasin.dernier_commit(), "dernier");
    let fiche_avant = fiche(&magasin, "r1");
    // la fiche écrite par J1 est au format de J1 : tag 1
    assert_eq!(fiche_avant, encoder_fiche(&r1));

    let identiques = ModificationEquipement {
        hote: Some(r1.hote.clone()),
        port: Some(r1.port),
        profil: Some(r1.profil.clone()),
        empreinte_hote: Some(r1.empreinte_hote.clone()),
        identifiants: Some(r1.identifiants.clone()),
    };
    for m in [
        ModificationEquipement::default(),
        modif_hote("192.0.2.10"),
        identiques,
    ] {
        let resultat = ok(
            inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(2)),
            "modifier sans effet",
        );
        assert_eq!(resultat, None);
        assert_eq!(
            ok(magasin.dernier_commit(), "dernier"),
            dernier,
            "aucun commit"
        );
        assert_eq!(
            fiche(&magasin, "r1"),
            fiche_avant,
            "fiche identique octet pour octet"
        );
    }
}

// exigence: BRIEF-SEC-2
#[test]
fn inv_modifier_conserve_capacites_et_identifiants() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let cle = cle();
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let capacites = vec![
        "urn:ietf:params:netconf:base:1.1".to_owned(),
        "urn:ietf:params:netconf:capability:candidate:1.0".to_owned(),
    ];
    ok(
        inventaire.memoriser_capacites(&id("r1"), &capacites, "alice", horodatage(2)),
        "capacités",
    );
    // identifiants chiffrés par une modification
    let c = chiffres("r1", &cle, "admin", "secret");
    let m = ModificationEquipement {
        identifiants: Some(SourceIdentifiants::Chiffres(c.clone())),
        ..ModificationEquipement::default()
    };
    assert!(
        ok(
            inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(3)),
            "chiffrer"
        )
        .is_some()
    );
    let apres_identifiants = lire(&inventaire, "r1");
    assert_eq!(
        apres_identifiants.capacites, capacites,
        "capacités conservées"
    );
    assert_eq!(
        apres_identifiants.identifiants,
        SourceIdentifiants::Chiffres(c.clone())
    );

    // une modification du port ne touche ni aux capacités ni aux identifiants
    ok(
        inventaire.modifier(
            &id("r1"),
            modif_port(2022),
            &profils(),
            "alice",
            horodatage(4),
        ),
        "port",
    );
    let relu = lire(&inventaire, "r1");
    assert_eq!(relu.port, 2022);
    assert_eq!(relu.capacites, capacites);
    match &relu.identifiants {
        SourceIdentifiants::Chiffres(relus) => {
            assert_eq!(
                relus.octets(),
                c.octets(),
                "chiffré identique (pas rechiffré)"
            );
        }
        autre => panic!("identifiants chiffrés attendus, reçu {autre}"),
    }
    // et réciproquement, remplacer les identifiants garde les capacités et le port
    let m = ModificationEquipement {
        identifiants: Some(SourceIdentifiants::Chiffres(chiffres(
            "r1",
            &cle,
            "autre",
            "motdepasse2",
        ))),
        ..ModificationEquipement::default()
    };
    ok(
        inventaire.modifier(&id("r1"), m, &profils(), "alice", horodatage(5)),
        "remplacer",
    );
    let relu2 = lire(&inventaire, "r1");
    assert_eq!(relu2.capacites, capacites);
    assert_eq!(relu2.port, 2022);
    assert_ne!(relu2.identifiants, relu.identifiants);
}

// exigence: BRIEF-SIG-3
#[test]
fn inv_retirer_config_lisible_dans_les_versions_passees() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let schema = schema();
    let inventaire = Inventaire::sur(&magasin);
    let cle = cle();
    let r1 = id("r1");
    ok(
        inventaire.ajouter(
            equipement_chiffre("r1", chiffres("r1", &cle, "admin", "secret")),
            &profils(),
            "alice",
            horodatage(1),
        ),
        "ajouter",
    );
    let version = ecrire_config(&magasin, &schema, &r1);
    let avant = present(
        ok(magasin.lire_config(&r1, &schema), "config"),
        "config avant",
    );
    assert_eq!(avant.version, version);

    let retrait = ok(inventaire.retirer(&r1, "alice", horodatage(2)), "retirer");
    assert!(retrait > version);
    assert!(ok(magasin.lire_config(&r1, &schema), "config").is_none());
    assert!(ok(inventaire.obtenir(&r1), "obtenir").is_none());
    let passee = present(
        ok(
            magasin.lire_version(&r1, version, &schema),
            "version passée",
        ),
        "version d'avant le retrait",
    );
    assert_eq!(passee.taille(), avant.arbre.taille());
    assert!(passee.taille() > 0);
}

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_reouverture_identique() {
    let dossier = Dossier::nouveau();
    let fichier = dossier.chemin().join("magasin.redb");
    let cle = cle();
    let avant = {
        let magasin = ok(
            Magasin::ouvrir(&fichier, OptionsMagasin::default()),
            "ouvrir",
        );
        let inventaire = Inventaire::sur(&magasin);
        ok(
            inventaire.ajouter(equipement("r2"), &profils(), "alice", horodatage(1)),
            "r2",
        );
        ok(
            inventaire.ajouter(
                equipement_chiffre("r1", chiffres("r1", &cle, "admin", "secret")),
                &profils(),
                "alice",
                horodatage(2),
            ),
            "r1",
        );
        ok(
            inventaire.modifier(
                &id("r2"),
                modif_port(2022),
                &profils(),
                "bob",
                horodatage(3),
            ),
            "modifier",
        );
        ok(
            inventaire.memoriser_capacites(&id("r1"), &["urn:x".to_owned()], "bob", horodatage(4)),
            "capacités",
        );
        (
            ok(inventaire.lister(), "lister"),
            fiche(&magasin, "r1"),
            ok(magasin.dernier_commit(), "dernier"),
        )
    };
    let magasin = ok(
        Magasin::ouvrir(&fichier, OptionsMagasin::default()),
        "rouvrir",
    );
    let inventaire = Inventaire::sur(&magasin);
    let apres = ok(inventaire.lister(), "lister");
    assert_eq!(apres, avant.0);
    assert_eq!(apres.len(), 2);
    assert!(matches!(
        apres[0].identifiants,
        SourceIdentifiants::Chiffres(_)
    ));
    assert_eq!(fiche(&magasin, "r1"), avant.1, "chiffré identique");
    assert_eq!(ok(magasin.dernier_commit(), "dernier"), avant.2);
}

// exigence: NSO-DEVICE-ARBRE-01
#[test]
fn inv_mille_equipements() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    let cle = cle();
    // 1 000 noms, insérés dans un ordre mélangé (7919 est premier avec 1 000)
    for i in 0..1000u64 {
        let k = (i * 7919) % 1000;
        let nom = format!("r{k:04}");
        let e = if k % 10 == 0 {
            equipement_chiffre(&nom, chiffres(&nom, &cle, "admin", "secret"))
        } else {
            equipement(&nom)
        };
        ok(
            inventaire.ajouter(e, &profils(), "alice", horodatage(i)),
            "ajouter",
        );
    }
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        Some(NumeroCommit(1000))
    );
    let liste = ok(inventaire.lister(), "lister");
    assert_eq!(liste.len(), 1000);
    for (i, e) in liste.iter().enumerate() {
        assert_eq!(e.id.as_str(), format!("r{i:04}"), "ordre trié");
    }
    let debut = Instant::now();
    for i in 0..1000 {
        let nom = format!("r{i:04}");
        assert!(ok(inventaire.obtenir(&id(&nom)), "obtenir").is_some());
    }
    assert!(
        debut.elapsed() < Duration::from_secs(5),
        "1 000 lectures en {:?}",
        debut.elapsed()
    );
}

// exigence: NSO-DEVICE-ARBRE-02
#[test]
fn inv_modifications_concurrentes_sans_perte() {
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(equipement("r1"), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    let tours = 20u16;
    for k in 0..tours {
        let barriere = Barrier::new(2);
        let hote = format!("192.0.2.{}", 100 + k);
        let port = 2000 + k;
        let (a, b) = std::thread::scope(|s| {
            let ta = s.spawn(|| {
                barriere.wait();
                inventaire
                    .modifier(
                        &id("r1"),
                        modif_hote(&hote),
                        &profils(),
                        "alice",
                        horodatage(10),
                    )
                    .map_err(Box::new)
            });
            let tb = s.spawn(|| {
                barriere.wait();
                inventaire
                    .modifier(
                        &id("r1"),
                        modif_port(port),
                        &profils(),
                        "bob",
                        horodatage(11),
                    )
                    .map_err(Box::new)
            });
            (ta.join(), tb.join())
        });
        let a = ok(ok(a, "fil A"), "modification de l'hôte");
        let b = ok(ok(b, "fil B"), "modification du port");
        assert!(a.is_some() && b.is_some(), "tour {k} : deux commits");
        let relu = lire(&inventaire, "r1");
        assert_eq!(relu.hote, hote, "tour {k} : hôte perdu");
        assert_eq!(relu.port, port, "tour {k} : port perdu");
    }
    // 1 ajout + 2 modifications par tour
    assert_eq!(
        ok(magasin.dernier_commit(), "dernier"),
        Some(NumeroCommit(1 + 2 * u64::from(tours)))
    );
}

// ---------------------------------------------------------------------------------------
// Format de la fiche
// ---------------------------------------------------------------------------------------

/// Texte au format de la fiche : longueur u32 LE puis octets.
fn texte(sortie: &mut Vec<u8>, s: &str) {
    sortie.extend_from_slice(&(s.len() as u32).to_le_bytes());
    sortie.extend_from_slice(s.as_bytes());
}

/// Décalage de l'octet de tag de la source dans la fiche de `e` (après le profil).
fn position_du_tag(e: &Equipement) -> usize {
    5 + 1 + (4 + e.id.as_str().len()) + (4 + e.hote.len()) + 2 + (4 + e.profil.len())
}

// exigence: BRIEF-SEC-2
#[test]
fn inv_fiche_chiffree_aller_retour() {
    let cle = cle();
    let utilisateur = aleatoire("utilisateur-");
    let mot_de_passe = aleatoire("motdepasse-");
    let c = chiffres("r1", &cle, &utilisateur, &mot_de_passe);
    let e = equipement_chiffre("r1", c.clone()).avec_capacites(vec!["urn:a".to_owned()]);
    let octets = encoder_fiche(&e);
    assert_eq!(ok(decoder_fiche(&e.id, &octets), "décoder"), e);
    assert_eq!(encoder_fiche(&e), octets, "encodage déterministe");
    for secret in [&utilisateur, &mot_de_passe] {
        assert!(
            !octets.windows(secret.len()).any(|f| f == secret.as_bytes()),
            "secret en clair dans la fiche"
        );
    }
    // format : magie, version 1, nom, hôte, port, profil, tag 2, longueur u32 LE, chiffré, empreinte,
    // capacités
    let mut attendu = b"NOSEQ".to_vec();
    attendu.push(1);
    texte(&mut attendu, "r1");
    texte(&mut attendu, &e.hote);
    attendu.extend_from_slice(&e.port.to_le_bytes());
    texte(&mut attendu, &e.profil);
    attendu.push(2);
    attendu.extend_from_slice(&(c.octets().len() as u32).to_le_bytes());
    attendu.extend_from_slice(c.octets());
    texte(&mut attendu, &e.empreinte_hote);
    attendu.extend_from_slice(&1u32.to_le_bytes());
    texte(&mut attendu, "urn:a");
    assert_eq!(octets, attendu);

    // une fiche sans identifiants chiffrés garde exactement le format de J1 (tag 1)
    let j1 = equipement("r1");
    let mut attendu_j1 = b"NOSEQ".to_vec();
    attendu_j1.push(1);
    texte(&mut attendu_j1, "r1");
    texte(&mut attendu_j1, &j1.hote);
    attendu_j1.extend_from_slice(&j1.port.to_le_bytes());
    texte(&mut attendu_j1, &j1.profil);
    attendu_j1.push(1);
    texte(&mut attendu_j1, "NOS_WP215T_UTILISATEUR");
    texte(&mut attendu_j1, "NOS_WP215T_MOT_DE_PASSE");
    texte(&mut attendu_j1, &j1.empreinte_hote);
    attendu_j1.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(encoder_fiche(&j1), attendu_j1);
    // et la fiche stockée par l'inventaire après un aller-retour est celle-là
    let magasin = ok(Magasin::en_memoire(), "magasin");
    let inventaire = Inventaire::sur(&magasin);
    ok(
        inventaire.ajouter(e.clone(), &profils(), "alice", horodatage(1)),
        "ajouter",
    );
    assert_eq!(fiche(&magasin, "r1"), octets);
    assert_eq!(lire(&inventaire, "r1"), e);
}

// exigence: BRIEF-TEST-7
#[test]
fn inv_fiche_tag_inconnu_refuse() {
    let cle = cle();
    let e = equipement_chiffre("r1", chiffres("r1", &cle, "admin", "secret"));
    let octets = encoder_fiche(&e);
    let r1 = id("r1");
    let refuse = |fiche: &[u8]| {
        matches!(
            decoder_fiche(&r1, fiche),
            Err(ErreurEquipement::FicheCorrompue { ref equipement, .. }) if *equipement == r1
        )
    };
    assert!(
        decoder_fiche(&r1, &octets).is_ok(),
        "la fiche de départ est valide"
    );

    let tag = position_du_tag(&e);
    assert_eq!(octets[tag], 2, "tag des identifiants chiffrés");
    for autre in [0u8, 3, 9, 255] {
        let mut m = octets.clone();
        m[tag] = autre;
        assert!(refuse(&m), "tag {autre}");
    }
    // tronquée à chaque longueur (au milieu du chiffré aussi)
    for coupe in 0..octets.len() {
        assert!(refuse(&octets[..coupe]), "tronquée à {coupe} octets");
    }
    // octets en trop
    let mut trop = octets.clone();
    trop.push(0);
    assert!(refuse(&trop), "octet en trop");
    // longueur du chiffré annoncée démesurée
    let mut enorme = octets.clone();
    enorme[tag + 1..tag + 5].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(refuse(&enorme), "longueur démesurée");
    // longueur annoncée plus petite que le chiffré : les octets restants ne forment plus une fiche
    let mut courte = octets.clone();
    let vrai = u32::from_le_bytes([
        octets[tag + 1],
        octets[tag + 2],
        octets[tag + 3],
        octets[tag + 4],
    ]);
    courte[tag + 1..tag + 5].copy_from_slice(&(vrai - 1).to_le_bytes());
    assert!(refuse(&courte), "longueur trop courte");
}

// exigence: BRIEF-SEC-2
#[test]
fn inv_cible_ssh_chiffres_sans_cle() {
    let cle = cle();
    let utilisateur = aleatoire("utilisateur-");
    let mot_de_passe = aleatoire("motdepasse-");
    let e =
        equipement_chiffre("r1", chiffres("r1", &cle, &utilisateur, &mot_de_passe)).avec_port(2022);

    match Inventaire::cible_ssh(&e) {
        Err(ErreurEquipement::CleMaitresseAbsente { equipement, .. }) => {
            assert_eq!(equipement, Some(id("r1")), "nomme l'équipement");
        }
        autre => panic!("CleMaitresseAbsente attendue, reçu {autre:?}"),
    }
    let cible = ok(Inventaire::cible_ssh_avec(&e, &cle), "cible avec la clé");
    assert_eq!(cible.hote, "192.0.2.10");
    assert_eq!(cible.port, 2022);
    assert_eq!(cible.utilisateur, utilisateur);
    match &cible.authentification {
        Authentification::MotDePasse(secret) => assert_eq!(secret.exposer(), mot_de_passe),
        autre => panic!("mot de passe attendu, reçu {autre:?}"),
    }
    match &cible.verification {
        VerificationHote::Empreinte(f) => assert_eq!(f, EMPREINTE),
        autre => panic!("empreinte attendue, reçu {autre:?}"),
    }
    let debogage = format!("{cible:?}");
    assert!(
        !debogage.contains(&mot_de_passe),
        "Debug de la cible : {debogage}"
    );
    // une autre clé ne déchiffre pas
    assert!(matches!(
        Inventaire::cible_ssh_avec(&e, &self::cle()),
        Err(ErreurEquipement::DechiffrementImpossible { .. })
    ));
}
