//! Export de la configuration dans Git (J7 ; contrat WP701 §3, corps WP719).
//!
//! Chaque commit du magasin donne **au plus un** commit Git sur une branche dédiée d'un dépôt
//! **local** (`BRIEF-SIG-3`). L'export est **asynchrone** : le commit du magasin n'attend jamais Git
//! ([`FileExportGit`]).
//!
//! # Disposition
//!
//! - `equipements/<nom>.xml` : config de l'équipement, XML canonique (`encoder_xml`, enveloppe
//!   `<config>`, indentation de 2 espaces, `\n` final) ;
//! - `services/<type>/<id>.xml` : données d'une instance de service ; `<type>` et `<id>` passent
//!   par [`encoder_composant`] ;
//! - `.nos-export` : fichier UTF-8 canonique `version=1\ncommit=<u64>\n`, inclus dans chaque
//!   commit qui modifie l'export. C'est un index vérifiable ; la vérité est la ligne `nos-commit:`
//!   du dernier commit Git.
//!
//! # Garanties
//!
//! - aucun réseau : aucun `remote`, ni `push` ni `fetch`, aucun processus `git` (crate `gix`) ;
//! - historique additif : jamais de réécriture ; un retour arrière est un nouveau commit ;
//! - aucun secret : masquage puis contrôle ([`DisposeFichiers::preparer`],
//!   [`ErreurGit::SecretDetecte`]) ;
//! - déterminisme : même [`ArbreConfig`] → mêmes octets et mêmes objets Git.
//!
//! ```
//! use nos_store::git_export::{chemin_fichier_equipement, encoder_composant};
//! use nos_store::moteur::IdEquipement;
//!
//! # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
//! assert_eq!(chemin_fichier_equipement(&IdEquipement::nouveau("pe1")?), "equipements/pe1.xml");
//! assert_eq!(encoder_composant("a/b c"), "a%2Fb%20c");
//! # Ok(()) }
//! ```

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use nos_data::arbre::ArbreDonnees;

use crate::audit::{IdentiteActeur, ReglesMasquage};
use crate::erreurs::ErreurGit;
use crate::moteur::{Horodatage, IdEquipement, NumeroCommit};

fn erreur_git(message: impl std::fmt::Display) -> ErreurGit {
    ErreurGit::Depot {
        message: format!("opération locale impossible: {message}"),
    }
}

fn chemin_invalide(chemin: &str, raison: &str) -> ErreurGit {
    ErreurGit::CheminInvalide {
        chemin: chemin.to_owned(),
        raison: raison.to_owned(),
    }
}

fn erreur_limite(champ: &str, maximum: usize) -> ErreurGit {
    ErreurGit::LimiteDepassee {
        champ: champ.to_owned(),
        maximum,
    }
}

fn chemin_sensible(chemin: &nos_data::chemin::CheminDonnees, regles: &ReglesMasquage) -> bool {
    if chemin.etapes().iter().any(|etape| {
        let nom = etape.nom.to_lowercase();
        regles
            .mots_cles
            .iter()
            .any(|mot| nom.contains(&mot.to_lowercase()))
    }) {
        return true;
    }
    regles.motifs_chemins.iter().any(|motif| {
        let attendus: Vec<_> = motif.trim_start_matches('/').split('/').collect();
        let reel = chemin.etapes();
        let mut courant = vec![false; reel.len() + 1];
        courant[0] = true;
        for attendu in attendus {
            let mut suivant = vec![false; reel.len() + 1];
            if attendu == "**" {
                suivant[0] = courant[0];
                for index in 1..=reel.len() {
                    suivant[index] = courant[index] || suivant[index - 1];
                }
            } else {
                let nom = attendu.split_once('[').map_or(attendu, |(nom, _)| nom);
                let nom = nom.rsplit(':').next().unwrap_or(nom);
                for index in 1..=reel.len() {
                    suivant[index] =
                        courant[index - 1] && (nom == "*" || nom == reel[index - 1].nom);
                }
            }
            courant = suivant;
        }
        courant[reel.len()]
    })
}

fn xml_arbre(
    arbre: &ArbreDonnees,
    masque: &ReglesMasquage,
    chemin: &str,
) -> Result<Vec<u8>, ErreurGit> {
    use nos_data::codec_xml::{Enveloppe, OptionsEncodage, encoder_xml};
    let mut copie = arbre.clone();
    let sensibles: Vec<_> = copie
        .parcourir()
        .filter_map(|(p, n)| (n.valeur().is_some() && chemin_sensible(&p, masque)).then_some(p))
        .collect();
    for p in sensibles {
        copie
            .definir_texte(&p, "***")
            .map_err(|_| ErreurGit::SecretDetecte {
                fichier: chemin.to_owned(),
            })?;
    }
    let mut xml = encoder_xml(
        &copie,
        &OptionsEncodage {
            indentation: Some(2),
            enveloppe: Some(Enveloppe::Config),
            marquer_defauts: false,
        },
    );
    xml.push('\n');
    let octets = xml.into_bytes();
    if octets.len() > FICHIER_EXPORT_MAX_OCTETS {
        return Err(erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS));
    }
    Ok(octets)
}

fn taille_xml_borne(arbre: &ArbreDonnees) -> Result<usize, ErreurGit> {
    // Estimation conservatrice effectuée avant l'allocation de la chaîne XML.
    let mut taille = 64usize;
    for (_, n) in arbre.parcourir() {
        let nom = n.nom().len();
        let base = nom
            .checked_mul(2)
            .and_then(|x| x.checked_add(8))
            .ok_or_else(|| erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS))?;
        taille = taille
            .checked_add(base)
            .ok_or_else(|| erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS))?;
        if let Some(valeur) = n.valeur() {
            use nos_data::valeur::Valeur;
            let val = match valeur {
                Valeur::Chaine(texte) | Valeur::Enumeration(texte) => texte
                    .bytes()
                    .try_fold(0usize, |acc, b| {
                        acc.checked_add(if matches!(b, b'&' | b'<' | b'>' | b'\r') {
                            5
                        } else {
                            1
                        })
                    })
                    .ok_or_else(|| erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS))?,
                Valeur::Binaire(octets) => octets
                    .len()
                    .checked_add(2)
                    .and_then(|n| n.checked_div(3))
                    .and_then(|n| n.checked_mul(4))
                    .ok_or_else(|| erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS))?,
                Valeur::Bits(bits) => bits
                    .iter()
                    .try_fold(bits.len().saturating_sub(1), |acc, s| {
                        acc.checked_add(s.len())
                    })
                    .ok_or_else(|| erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS))?,
                _ => 128,
            };
            taille = taille
                .checked_add(val)
                .ok_or_else(|| erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS))?;
        }
        if taille > FICHIER_EXPORT_MAX_OCTETS {
            return Err(erreur_limite("fichier", FICHIER_EXPORT_MAX_OCTETS));
        }
    }
    Ok(taille)
}

/// Dossier des fichiers d'équipements.
pub const DOSSIER_EQUIPEMENTS: &str = "equipements";

/// Dossier des fichiers de services.
pub const DOSSIER_SERVICES: &str = "services";

/// Fichier d'indice du dernier export.
pub const FICHIER_METADONNEES: &str = ".nos-export";

/// Branche d'export par défaut.
pub const BRANCHE_PAR_DEFAUT: &str = "nos-config";

/// Préfixe de la ligne du message qui porte le numéro de commit du magasin.
pub const LIGNE_COMMIT: &str = "nos-commit: ";

/// Préfixe de la ligne qui porte l'identifiant de transaction.
pub const LIGNE_TRANSACTION: &str = "nos-transaction: ";

/// Préfixe de la ligne qui porte l'identifiant de trace.
pub const LIGNE_TRACE: &str = "nos-trace: ";

fn extraire_numero(message: &[u8]) -> Result<Option<NumeroCommit>, ErreurGit> {
    let texte = std::str::from_utf8(message).map_err(|_| ErreurGit::Lecture {
        message: "message de commit non UTF-8".to_owned(),
    })?;
    for ligne in texte.lines() {
        if let Some(valeur) = ligne.strip_prefix(LIGNE_COMMIT) {
            return valeur
                .parse::<u64>()
                .map(NumeroCommit)
                .map(Some)
                .map_err(|_| ErreurGit::Lecture {
                    message: "numéro nos-commit invalide".to_owned(),
                });
        }
    }
    Ok(None)
}

fn lire_branche_interne(export: &ExportGit, branche: &str) -> Result<DisposeFichiers, ErreurGit> {
    let repo = gix::open(&export._config.depot).map_err(erreur_git)?;
    let reference = format!("refs/heads/{branche}");
    let Some(mut r) = repo
        .try_find_reference(reference.as_str())
        .map_err(erreur_git)?
    else {
        return Err(ErreurGit::BrancheAbsente {
            branche: branche.to_owned(),
        });
    };
    let commit = r.peel_to_commit().map_err(erreur_git)?;
    let tree = commit.tree().map_err(erreur_git)?;
    let mut sortie = DisposeFichiers::default();
    let mut total = 0usize;
    let mut pile = vec![(tree, String::new())];
    while let Some((tree, prefixe)) = pile.pop() {
        for entree in tree.decode().map_err(erreur_git)?.entries.iter() {
            let nom = std::str::from_utf8(entree.filename).map_err(|_| ErreurGit::Lecture {
                message: "nom de fichier Git non UTF-8".to_owned(),
            })?;
            let chemin = if prefixe.is_empty() {
                nom.to_owned()
            } else {
                format!("{prefixe}/{nom}")
            };
            if entree.mode.kind() == gix::objs::tree::EntryKind::Tree {
                pile.push((
                    repo.find_object(entree.oid.to_owned())
                        .map_err(erreur_git)?
                        .try_into_tree()
                        .map_err(erreur_git)?,
                    chemin,
                ));
                continue;
            }
            if chemin == FICHIER_METADONNEES {
                let blob = repo
                    .find_object(entree.oid.to_owned())
                    .map_err(erreur_git)?
                    .try_into_blob()
                    .map_err(erreur_git)?;
                let contenu = std::str::from_utf8(blob.data.as_ref())
                    .map_err(|_| chemin_invalide(&chemin, "métadonnée non UTF-8"))?;
                let canonique = contenu
                    .strip_prefix("version=1\n")
                    .and_then(|s| s.strip_prefix("commit="))
                    .and_then(|s| s.strip_suffix('\n'))
                    .and_then(|s| s.parse::<u64>().ok())
                    .map(|n| format!("version=1\ncommit={n}\n"));
                if canonique.as_deref() != Some(contenu) {
                    return Err(chemin_invalide(&chemin, "format .nos-export invalide"));
                }
                continue;
            }
            let composants: Vec<_> = chemin.split('/').collect();
            let config_valide = (composants.len() == 2
                && composants[0] == "equipements"
                && composants[1].ends_with(".xml")
                && composants[1].len() > 4)
                || (composants.len() == 3
                    && composants[0] == "services"
                    && !composants[1].is_empty()
                    && composants[2].ends_with(".xml")
                    && composants[2].len() > 4);
            if !config_valide {
                return Err(chemin_invalide(
                    &chemin,
                    "fichier hors arborescence autorisée",
                ));
            }
            if sortie.fichiers.len() >= FICHIERS_BRANCHE_MAX {
                return Err(erreur_limite("fichiers", FICHIERS_BRANCHE_MAX));
            }
            let blob = repo
                .find_object(entree.oid.to_owned())
                .map_err(erreur_git)?
                .try_into_blob()
                .map_err(erreur_git)?;
            if blob.data.len() > FICHIER_BRANCHE_MAX_OCTETS {
                return Err(erreur_limite("fichier", FICHIER_BRANCHE_MAX_OCTETS));
            }
            total = total
                .checked_add(blob.data.len())
                .ok_or_else(|| erreur_limite("total", BRANCHE_MAX_OCTETS))?;
            if total > BRANCHE_MAX_OCTETS {
                return Err(erreur_limite("total", BRANCHE_MAX_OCTETS));
            }
            sortie.fichiers.insert(chemin, blob.data.to_vec());
        }
    }
    Ok(sortie)
}

/// Longueur maximale d'un composant encodé (octets).
pub const COMPOSANT_MAX: usize = 255;

/// Nombre maximal de fichiers suivis par lecture de branche.
pub const FICHIERS_BRANCHE_MAX: usize = 20_000;

/// Taille maximale d'un fichier lu dans une branche, contrôlée avant allocation.
pub const FICHIER_BRANCHE_MAX_OCTETS: usize = 16 * 1024 * 1024;

/// Taille totale maximale d'une branche importée, contrôlée avant lecture complète.
pub const BRANCHE_MAX_OCTETS: usize = 256 * 1024 * 1024;

/// Nombre maximal de fichiers acceptés dans une préparation d'export.
pub const FICHIERS_EXPORT_MAX: usize = 20_000;

/// Taille maximale d'un fichier produit par une préparation d'export.
pub const FICHIER_EXPORT_MAX_OCTETS: usize = 16 * 1024 * 1024;

/// Taille totale maximale d'une préparation d'export.
pub const EXPORT_MAX_OCTETS: usize = 256 * 1024 * 1024;

/// Encode un composant de chemin : octets hors `[A-Za-z0-9._-]` écrits `%XX` (hexadécimal
/// majuscule). Pure. Le refus de `.`, `..`, du vide et des composants trop longs est fait par
/// [`DisposeFichiers::preparer`].
///
/// ```
/// assert_eq!(nos_store::git_export::encoder_composant("l3vpn"), "l3vpn");
/// assert_eq!(nos_store::git_export::encoder_composant("é"), "%C3%A9");
/// ```
pub fn encoder_composant(texte: &str) -> String {
    let mut sortie = String::with_capacity(texte.len());
    for o in texte.bytes() {
        if o.is_ascii_alphanumeric() || o == b'.' || o == b'_' || o == b'-' {
            sortie.push(char::from(o));
        } else {
            sortie.push_str(&format!("%{o:02X}"));
        }
    }
    sortie
}

/// Chemin relatif du fichier d'un équipement : `equipements/<nom>.xml`.
///
/// ```
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurStockage> {
/// let id = nos_store::moteur::IdEquipement::nouveau("r1")?;
/// assert_eq!(nos_store::git_export::chemin_fichier_equipement(&id), "equipements/r1.xml");
/// # Ok(()) }
/// ```
pub fn chemin_fichier_equipement(equipement: &IdEquipement) -> String {
    format!("{DOSSIER_EQUIPEMENTS}/{equipement}.xml")
}

/// Identifiant d'une instance de service.
///
/// ```
/// use nos_store::git_export::IdService;
/// let s = IdService { type_service: "l3vpn".to_owned(), instance: "v1".to_owned() };
/// assert_eq!(s.chemin_fichier(), "services/l3vpn/v1.xml");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct IdService {
    /// Type (nom du point de service).
    pub type_service: String,
    /// Clé de l'instance, en texte.
    pub instance: String,
}

impl IdService {
    /// Chemin relatif : `services/<type encodé>/<instance encodée>.xml`.
    pub fn chemin_fichier(&self) -> String {
        format!(
            "{DOSSIER_SERVICES}/{}/{}.xml",
            encoder_composant(&self.type_service),
            encoder_composant(&self.instance)
        )
    }
}

/// Contenu à exporter. `None` = retiré (le fichier est supprimé).
#[derive(Clone, Default)]
pub struct ArbreConfig {
    /// Configs d'équipements.
    pub equipements: BTreeMap<IdEquipement, Option<ArbreDonnees>>,
    /// Données d'instances de services.
    pub services: BTreeMap<IdService, Option<ArbreDonnees>>,
}

impl std::fmt::Debug for ArbreConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArbreConfig")
            .field("equipements", &self.equipements.len())
            .field("services", &self.services.len())
            .finish()
    }
}

/// Ce que donne un commit du magasin à exporter.
#[derive(Clone)]
pub struct InstantaneConfig {
    /// Commit du magasin.
    pub commit: NumeroCommit,
    /// Heure du commit (date du commit Git).
    pub horodatage: Horodatage,
    /// Identifiant de transaction, si connu.
    pub transaction: Option<String>,
    /// Identifiant de trace, si connu.
    pub trace: Option<String>,
    /// Ce qui a changé (ou tout, pour un premier export).
    pub arbre: ArbreConfig,
}

impl std::fmt::Debug for InstantaneConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InstantaneConfig")
            .field("commit", &self.commit)
            .field("horodatage", &self.horodatage)
            .field("transaction_presente", &self.transaction.is_some())
            .field("trace_presente", &self.trace.is_some())
            .field("arbre", &self.arbre)
            .finish()
    }
}

/// Fichiers exacts à écrire et à supprimer (chemins relatifs, triés).
#[derive(Clone, Default, PartialEq, Eq)]
pub struct DisposeFichiers {
    /// Fichiers écrits : chemin relatif → octets.
    pub fichiers: BTreeMap<String, Vec<u8>>,
    /// Fichiers supprimés.
    pub supprimes: BTreeSet<String>,
}

impl std::fmt::Debug for DisposeFichiers {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DisposeFichiers")
            .field("fichiers", &self.fichiers.len())
            .field("supprimes", &self.supprimes.len())
            .finish()
    }
}

impl DisposeFichiers {
    /// Calcule les fichiers : vérifie les nombres et tailles prévisibles avant sérialisation ou
    /// allocation, encode XML canonique, masque, puis contrôle qu'aucune feuille sensible n'a gardé
    /// sa valeur. Au plus [`FICHIERS_EXPORT_MAX`] fichiers, [`FICHIER_EXPORT_MAX_OCTETS`] par
    /// fichier et [`EXPORT_MAX_OCTETS`] au total. Pure et déterministe.
    ///
    /// # Erreurs
    ///
    /// `CheminInvalide` (composant vide, `.`, `..`, plus de [`COMPOSANT_MAX`] octets),
    /// `LimiteDepassee` (plafond par nombre/fichier/total avant sérialisation ou allocation),
    /// `SecretDetecte`, `Encodage`.
    ///
    /// ```no_run
    /// # use nos_store::git_export::*;
    /// # use nos_store::audit::ReglesMasquage;
    /// # fn exemple(a: &ArbreConfig) -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let d = DisposeFichiers::preparer(a, &ReglesMasquage::par_defaut())?;
    /// for chemin in d.fichiers.keys() { println!("{chemin}"); }
    /// # Ok(()) }
    /// ```
    pub fn preparer(
        arbre: &ArbreConfig,
        masquage: &ReglesMasquage,
    ) -> Result<DisposeFichiers, ErreurGit> {
        let chemins = arbre
            .equipements
            .len()
            .checked_add(arbre.services.len())
            .ok_or_else(|| erreur_limite("chemins", FICHIERS_EXPORT_MAX))?;
        if chemins > FICHIERS_EXPORT_MAX {
            return Err(erreur_limite("chemins", FICHIERS_EXPORT_MAX));
        }
        let mut estimation_totale = 0usize;
        for (id, config) in &arbre.equipements {
            let chemin = chemin_fichier_equipement(id);
            if id.as_str() == "." || id.as_str() == ".." {
                return Err(chemin_invalide(&chemin, "nom d'équipement réservé"));
            }
            if let Some(config) = config {
                estimation_totale = estimation_totale
                    .checked_add(taille_xml_borne(config)?)
                    .ok_or_else(|| erreur_limite("total", EXPORT_MAX_OCTETS))?;
            }
        }
        for (id, config) in &arbre.services {
            let chemin = id.chemin_fichier();
            for (piece, nom) in [(&id.type_service, "type"), (&id.instance, "instance")] {
                if piece.is_empty()
                    || piece == "."
                    || piece == ".."
                    || encoder_composant(piece).len() > COMPOSANT_MAX
                {
                    return Err(chemin_invalide(
                        &chemin,
                        &format!("composant de {nom} invalide"),
                    ));
                }
            }
            if let Some(config) = config {
                estimation_totale = estimation_totale
                    .checked_add(taille_xml_borne(config)?)
                    .ok_or_else(|| erreur_limite("total", EXPORT_MAX_OCTETS))?;
            }
        }
        if estimation_totale > EXPORT_MAX_OCTETS {
            return Err(erreur_limite("total", EXPORT_MAX_OCTETS));
        }
        let mut sorties = DisposeFichiers::default();
        let mut total = 0usize;
        for (id, valeur) in &arbre.equipements {
            let chemin = chemin_fichier_equipement(id);
            if id.as_str() == "." || id.as_str() == ".." {
                return Err(chemin_invalide(&chemin, "nom d'équipement réservé"));
            }
            match valeur {
                None => {
                    sorties.supprimes.insert(chemin);
                }
                Some(config) => {
                    let estimation = taille_xml_borne(config)?;
                    total = total
                        .checked_add(estimation)
                        .ok_or_else(|| erreur_limite("total", EXPORT_MAX_OCTETS))?;
                    if total > EXPORT_MAX_OCTETS {
                        return Err(erreur_limite("total", EXPORT_MAX_OCTETS));
                    }
                    let octets = xml_arbre(config, masquage, &chemin)?;
                    total = total
                        .checked_sub(estimation)
                        .and_then(|x| x.checked_add(octets.len()))
                        .ok_or_else(|| erreur_limite("total", EXPORT_MAX_OCTETS))?;
                    if total > EXPORT_MAX_OCTETS {
                        return Err(erreur_limite("total", EXPORT_MAX_OCTETS));
                    }
                    sorties.fichiers.insert(chemin, octets);
                }
            }
        }
        for (id, valeur) in &arbre.services {
            let chemin = id.chemin_fichier();
            for (piece, nom) in [(&id.type_service, "type"), (&id.instance, "instance")] {
                let code = encoder_composant(piece);
                if piece.is_empty() || piece == "." || piece == ".." || code.len() > COMPOSANT_MAX {
                    return Err(chemin_invalide(
                        &chemin,
                        &format!("composant de {nom} invalide"),
                    ));
                }
            }
            match valeur {
                None => {
                    sorties.supprimes.insert(chemin);
                }
                Some(config) => {
                    let estimation = taille_xml_borne(config)?;
                    total = total
                        .checked_add(estimation)
                        .ok_or_else(|| erreur_limite("total", EXPORT_MAX_OCTETS))?;
                    if total > EXPORT_MAX_OCTETS {
                        return Err(erreur_limite("total", EXPORT_MAX_OCTETS));
                    }
                    let octets = xml_arbre(config, masquage, &chemin)?;
                    total = total
                        .checked_sub(estimation)
                        .and_then(|x| x.checked_add(octets.len()))
                        .ok_or_else(|| erreur_limite("total", EXPORT_MAX_OCTETS))?;
                    if total > EXPORT_MAX_OCTETS {
                        return Err(erreur_limite("total", EXPORT_MAX_OCTETS));
                    }
                    sorties.fichiers.insert(chemin, octets);
                }
            }
        }
        if sorties.fichiers.len() + sorties.supprimes.len() > FICHIERS_EXPORT_MAX {
            return Err(erreur_limite("chemins", FICHIERS_EXPORT_MAX));
        }
        Ok(sorties)
    }
}

/// Réglages de l'export.
///
/// ```
/// use nos_store::git_export::ConfigExportGit;
/// let c = ConfigExportGit::nouvelle("/var/lib/nos/config-git".into());
/// assert_eq!(c.branche, "nos-config");
/// assert_eq!(c.capacite_file, 1024);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub struct ConfigExportGit {
    /// Dossier du dépôt (créé s'il n'existe pas).
    pub depot: PathBuf,
    /// Branche d'export.
    pub branche: String,
    /// Règles de masquage.
    pub masquage: ReglesMasquage,
    /// Capacité de la file (1 à 65 536).
    pub capacite_file: usize,
    /// Nom du committeur (le serveur).
    pub nom_committeur: String,
    /// Courriel du committeur.
    pub courriel_committeur: String,
}

impl std::fmt::Debug for ConfigExportGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConfigExportGit")
            .field("depot_configure", &true)
            .field("branche_configuree", &true)
            .field("masquage", &"[EXPURGE]")
            .field("capacite_file", &self.capacite_file)
            .field("identite_commit_configuree", &true)
            .finish()
    }
}

impl ConfigExportGit {
    /// Réglages par défaut pour ce dépôt.
    pub fn nouvelle(depot: PathBuf) -> ConfigExportGit {
        ConfigExportGit {
            depot,
            branche: BRANCHE_PAR_DEFAUT.to_owned(),
            masquage: ReglesMasquage::par_defaut(),
            capacite_file: 1024,
            nom_committeur: "nos-server".to_owned(),
            courriel_committeur: "nos-server@localhost".to_owned(),
        }
    }
}

/// Résultat de l'export d'un commit.
#[derive(Clone, PartialEq, Eq)]
pub struct RapportExport {
    /// Commit du magasin exporté.
    pub commit_nos: NumeroCommit,
    /// Identifiant (hexadécimal) du commit Git ; `None` : aucun fichier changé, pas de commit.
    pub commit_git: Option<String>,
    /// Fichiers écrits ou supprimés, triés.
    pub fichiers_modifies: Vec<String>,
}

impl std::fmt::Debug for RapportExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RapportExport")
            .field("commit_nos", &self.commit_nos)
            .field("commit_git_present", &self.commit_git.is_some())
            .field("fichiers_modifies", &self.fichiers_modifies.len())
            .finish()
    }
}

/// Source des commits à exporter (fournie par le serveur, au-dessus du magasin et des schémas).
pub trait SourceInstantanes: Send + Sync {
    /// Dernier commit du magasin (`None` : magasin vide).
    ///
    /// # Erreurs
    ///
    /// [`ErreurGit::Source`].
    fn dernier_commit(&self) -> Result<Option<NumeroCommit>, ErreurGit>;

    /// Contenu du commit `numero` (changements de ce commit, avec auteur et message).
    ///
    /// # Erreurs
    ///
    /// [`ErreurGit::Source`].
    fn instantane(
        &self,
        numero: NumeroCommit,
    ) -> Result<(InstantaneConfig, IdentiteActeur, String), ErreurGit>;
}

/// Observateur appelé par l'export (mesures ; les tests y simulent une écriture lente).
pub trait ObservateurExport: Send + Sync {
    /// Appelé juste avant d'écrire le commit Git de `commit`.
    fn avant_ecriture(&self, commit: NumeroCommit);
}

/// L'export synchrone. `Send + Sync`.
///
/// ```no_run
/// use nos_store::git_export::{ConfigExportGit, ExportGit};
/// # fn exemple() -> Result<(), nos_store::erreurs::ErreurGit> {
/// let export = ExportGit::nouveau(ConfigExportGit::nouvelle("/tmp/depot".into()))?;
/// println!("{:?}", export.dernier_exporte()?);
/// # Ok(()) }
/// ```
pub struct ExportGit {
    _config: ConfigExportGit,
    observateur: Option<Arc<dyn ObservateurExport>>,
}

impl std::fmt::Debug for ExportGit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExportGit")
            .field("depot_configure", &true)
            .field("branche_configuree", &true)
            .finish()
    }
}

const _: fn() = || {
    fn exige_send_sync<T: Send + Sync>() {}
    exige_send_sync::<ExportGit>();
};

impl ExportGit {
    /// Ouvre (ou crée, sans `remote`) le dépôt.
    ///
    /// # Erreurs
    ///
    /// `DepotInvalide`, `BrancheAbsente` (dépôt non vide sans la branche).
    ///
    /// ```no_run
    /// # fn exemple() -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let _e = nos_store::git_export::ExportGit::nouveau(nos_store::git_export::ConfigExportGit::nouvelle("d".into()))?;
    /// # Ok(()) }
    /// ```
    pub fn nouveau(config: ConfigExportGit) -> Result<ExportGit, ErreurGit> {
        if !(1..=65_536).contains(&config.capacite_file) {
            return Err(erreur_limite("capacite_file", 65_536));
        }
        if !config.depot.join(".git").exists() {
            fs::create_dir_all(&config.depot).map_err(erreur_git)?;
            gix::init(&config.depot).map_err(erreur_git)?;
        }
        let repo = gix::open(&config.depot).map_err(|e| ErreurGit::DepotInvalide {
            chemin: config.depot.clone(),
            raison: format!("dépôt local illisible: {e}"),
        })?;
        let refname = format!("refs/heads/{}", config.branche);
        if repo
            .try_find_reference(refname.as_str())
            .map_err(erreur_git)?
            .is_none()
        {
            let refs = repo.references().map_err(erreur_git)?;
            let mut any = false;
            for r in refs.all().map_err(erreur_git)? {
                if r.is_ok() {
                    any = true;
                    break;
                }
            }
            if any {
                return Err(ErreurGit::BrancheAbsente {
                    branche: config.branche,
                });
            }
        }
        Ok(ExportGit {
            _config: config,
            observateur: None,
        })
    }

    /// Les réglages.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) { let _ = &e.config().branche; }
    /// ```
    pub fn config(&self) -> &ConfigExportGit {
        &self._config
    }

    /// Ajoute un observateur.
    ///
    /// ```no_run
    /// # fn exemple(e: nos_store::git_export::ExportGit, o: std::sync::Arc<dyn nos_store::git_export::ObservateurExport>) {
    /// let _e = e.avec_observateur(o);
    /// # }
    /// ```
    pub fn avec_observateur(mut self, observateur: Arc<dyn ObservateurExport>) -> ExportGit {
        self.observateur = Some(observateur);
        self
    }

    /// Exporte un commit : un commit Git (auteur = `acteur.utilisateur`, date = horodatage, message
    /// puis lignes `nos-commit:`, `nos-transaction:`, `nos-trace:`). Aucun fichier changé : aucun
    /// commit Git.
    ///
    /// # Erreurs
    ///
    /// `Depot`, `Conflit`, `Ecriture`, `SecretDetecte`, `Verrouille`, `CheminInvalide`, `Encodage`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit, i: &nos_store::git_export::InstantaneConfig, a: &nos_store::audit::IdentiteActeur) -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let r = e.exporter(i, a, "deploy vpn")?;
    /// println!("{:?}", r.commit_git);
    /// # Ok(()) }
    /// ```
    pub fn exporter(
        &self,
        instantane: &InstantaneConfig,
        acteur: &IdentiteActeur,
        message: &str,
    ) -> Result<RapportExport, ErreurGit> {
        let dispose = DisposeFichiers::preparer(&instantane.arbre, &self._config.masquage)?;
        let repo = gix::open(&self._config.depot).map_err(erreur_git)?;
        let verrou = repo.git_dir().join("index.lock");
        if verrou.exists() {
            return Err(ErreurGit::Verrouille { chemin: verrou });
        }
        let reference = format!("refs/heads/{}", self._config.branche);
        let tete = repo
            .try_find_reference(reference.as_str())
            .map_err(erreur_git)?;
        let parent = match tete {
            Some(mut r) => {
                let commit = r.peel_to_commit().map_err(erreur_git)?;
                let numero = extraire_numero(commit.message_raw().map_err(erreur_git)?.as_ref())?;
                if numero.is_none() || self.dernier_exporte()? != numero {
                    return Err(ErreurGit::Conflit {
                        branche: self._config.branche.clone(),
                    });
                }
                Some(commit)
            }
            None => None,
        };
        if dispose.fichiers.is_empty() && dispose.supprimes.is_empty() {
            return Ok(RapportExport {
                commit_nos: instantane.commit,
                commit_git: None,
                fichiers_modifies: Vec::new(),
            });
        }
        if let Some(obs) = &self.observateur {
            obs.avant_ecriture(instantane.commit);
        }
        let mut editor = match &parent {
            Some(c) => c.tree().map_err(erreur_git)?.edit().map_err(erreur_git)?,
            None => repo.empty_tree().edit().map_err(erreur_git)?,
        };
        let mut fichiers_modifies = Vec::new();
        for (chemin, octets) in &dispose.fichiers {
            let blob = repo
                .write_object(gix::objs::Blob {
                    data: octets.clone(),
                })
                .map_err(erreur_git)?;
            editor
                .to_cursor()
                .upsert(
                    chemin.as_str(),
                    gix::objs::tree::EntryKind::Blob,
                    blob.detach(),
                )
                .map_err(erreur_git)?;
            fichiers_modifies.push(chemin.clone());
        }
        for chemin in &dispose.supprimes {
            if editor.to_cursor().get(chemin.as_str()).is_some() {
                editor
                    .to_cursor()
                    .remove(chemin.as_str())
                    .map_err(erreur_git)?;
                fichiers_modifies.push(chemin.clone());
            }
        }
        let contenu_meta = format!("version=1\ncommit={}\n", instantane.commit.0).into_bytes();
        let blob = repo
            .write_object(gix::objs::Blob { data: contenu_meta })
            .map_err(erreur_git)?;
        editor
            .to_cursor()
            .upsert(
                FICHIER_METADONNEES,
                gix::objs::tree::EntryKind::Blob,
                blob.detach(),
            )
            .map_err(erreur_git)?;
        fichiers_modifies.push(FICHIER_METADONNEES.to_owned());
        let tree = editor.write().map_err(erreur_git)?.detach();
        let mut texte = message.to_owned();
        if !texte.ends_with('\n') {
            texte.push('\n');
        }
        texte.push_str(&format!("{LIGNE_COMMIT}{}\n", instantane.commit.0));
        if let Some(txn) = &instantane.transaction {
            texte.push_str(&format!("{LIGNE_TRANSACTION}{txn}\n"));
        }
        if let Some(trace) = &instantane.trace {
            texte.push_str(&format!("{LIGNE_TRACE}{trace}\n"));
        }
        let timestamp = i64::try_from(instantane.horodatage.0 / 1000).unwrap_or(i64::MAX);
        use gix::bstr::ByteSlice;
        let author_time = format!("{timestamp} +0000");
        let committer_time = author_time.clone();
        let author_name = acteur.utilisateur.as_bytes().as_bstr();
        let author_email = "nos@localhost".as_bytes().as_bstr();
        let committer_name = self._config.nom_committeur.as_bytes().as_bstr();
        let committer_email = self._config.courriel_committeur.as_bytes().as_bstr();
        let author = gix::actor::SignatureRef {
            name: author_name,
            email: author_email,
            time: &author_time,
        };
        let committer = gix::actor::SignatureRef {
            name: committer_name,
            email: committer_email,
            time: &committer_time,
        };
        let parents: Vec<_> = parent.iter().map(|p| p.id().detach()).collect();
        let commit = repo
            .commit_as(committer, author, reference, texte, tree, parents)
            .map_err(|e| {
                if verrou.exists() {
                    ErreurGit::Verrouille {
                        chemin: verrou.clone(),
                    }
                } else {
                    ErreurGit::Ecriture {
                        message: format!("écriture locale du commit impossible: {e}"),
                    }
                }
            })?;
        fichiers_modifies.sort();
        Ok(RapportExport {
            commit_nos: instantane.commit,
            commit_git: Some(commit.detach().to_string()),
            fichiers_modifies,
        })
    }

    /// Derniers exports d'une branche (défaut : celle de l'export), du plus récent au plus ancien,
    /// au plus `limite`.
    ///
    /// # Erreurs
    ///
    /// `Depot`, `Lecture`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let _r = e.lister(None, 10)?;
    /// # Ok(()) }
    /// ```
    pub fn lister(
        &self,
        branche: Option<&str>,
        limite: usize,
    ) -> Result<Vec<RapportExport>, ErreurGit> {
        if limite == 0 {
            return Err(erreur_limite("limite", FICHIERS_BRANCHE_MAX));
        }
        let repo = gix::open(&self._config.depot).map_err(erreur_git)?;
        let refname = format!("refs/heads/{}", branche.unwrap_or(&self._config.branche));
        let Some(mut commit) = repo
            .try_find_reference(refname.as_str())
            .map_err(erreur_git)?
        else {
            return Ok(Vec::new());
        };
        let mut sortie = Vec::new();
        let mut commit = commit.peel_to_commit().map_err(erreur_git)?;
        loop {
            let msg = commit.message_raw().map_err(erreur_git)?;
            let Some(numero) = extraire_numero(msg.as_ref())? else {
                break;
            };
            sortie.push(RapportExport {
                commit_nos: numero,
                commit_git: Some(commit.id().to_string()),
                fichiers_modifies: Vec::new(),
            });
            if sortie.len() >= limite {
                break;
            }
            let Some(parent) = commit.parent_ids().next() else {
                break;
            };
            commit = parent
                .object()
                .map_err(erreur_git)?
                .try_into_commit()
                .map_err(erreur_git)?;
        }
        Ok(sortie)
    }

    /// Dernier commit du magasin exporté (ligne `nos-commit:` de la tête de la branche).
    ///
    /// # Erreurs
    ///
    /// `Depot`, `Lecture`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let _n = e.dernier_exporte()?;
    /// # Ok(()) }
    /// ```
    pub fn dernier_exporte(&self) -> Result<Option<NumeroCommit>, ErreurGit> {
        Ok(self.lister(None, 1)?.first().map(|r| r.commit_nos))
    }

    /// Exporte, dans l'ordre, chaque commit après [`ExportGit::dernier_exporte`] jusqu'au dernier
    /// de la source ; s'arrête à la première erreur (ni trou, ni doublon).
    ///
    /// # Erreurs
    ///
    /// Celles d'[`ExportGit::exporter`], `Source`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit, s: &dyn nos_store::git_export::SourceInstantanes) -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let r = e.rattraper(s)?;
    /// println!("{} commit(s) exporté(s)", r.len());
    /// # Ok(()) }
    /// ```
    pub fn rattraper(
        &self,
        source: &dyn SourceInstantanes,
    ) -> Result<Vec<RapportExport>, ErreurGit> {
        let dernier = source.dernier_commit()?;
        let Some(dernier) = dernier else {
            return Ok(Vec::new());
        };
        let debut = self.dernier_exporte()?.map_or(1, |n| n.0.saturating_add(1));
        if debut > dernier.0 {
            return Ok(Vec::new());
        }
        let mut resultats = Vec::new();
        for n in debut..=dernier.0 {
            let (instantane, acteur, message) = source.instantane(NumeroCommit(n))?;
            resultats.push(self.exporter(&instantane, &acteur, &message)?);
        }
        Ok(resultats)
    }

    /// Fichiers `equipements/` et `services/` d'une autre branche locale (propositions, WP720),
    /// ainsi que la métadonnée canonique `.nos-export` qui est validée et ignorée. Tout autre
    /// fichier est refusé. Les bornes s'appliquent aux seuls fichiers de configuration.
    /// Refuse avant allocation si elle contient plus de [`FICHIERS_BRANCHE_MAX`] fichiers, si un
    /// fichier dépasse [`FICHIER_BRANCHE_MAX_OCTETS`] ou si le total dépasse
    /// [`BRANCHE_MAX_OCTETS`].
    ///
    /// # Erreurs
    ///
    /// `BrancheAbsente`, `Lecture`, `CheminInvalide` (fichier hors des dossiers autorisés ou
    /// métadonnée invalide), `LimiteDepassee`.
    ///
    /// ```no_run
    /// # fn exemple(e: &nos_store::git_export::ExportGit) -> Result<(), nos_store::erreurs::ErreurGit> {
    /// let d = e.lire_branche("proposition-42")?;
    /// println!("{} fichier(s)", d.fichiers.len());
    /// # Ok(()) }
    /// ```
    pub fn lire_branche(&self, branche: &str) -> Result<DisposeFichiers, ErreurGit> {
        lire_branche_interne(self, branche)
    }
}

/// File bornée qui exporte en tâche de fond (`tokio`). `soumettre` ne bloque jamais.
///
/// ```no_run
/// # async fn exemple(e: std::sync::Arc<nos_store::git_export::ExportGit>, s: std::sync::Arc<dyn nos_store::git_export::SourceInstantanes>) -> Result<(), nos_store::erreurs::ErreurGit> {
/// use nos_store::git_export::FileExportGit;
/// let file = FileExportGit::demarrer(e, s)?;
/// file.soumettre(nos_store::moteur::NumeroCommit(7))?;
/// file.arreter().await?;
/// # Ok(()) }
/// ```
#[derive(Debug)]
pub struct FileExportGit {
    sender: tokio::sync::mpsc::Sender<Option<NumeroCommit>>,
    retard: Arc<std::sync::atomic::AtomicU64>,
    tache: tokio::task::JoinHandle<Result<(), ErreurGit>>,
}

impl FileExportGit {
    /// Lance la tâche (dans le runtime `tokio` courant) ; elle commence par `rattraper`.
    ///
    /// # Erreurs
    ///
    /// `FileArretee` (pas de runtime).
    pub fn demarrer(
        export: Arc<ExportGit>,
        source: Arc<dyn SourceInstantanes>,
    ) -> Result<FileExportGit, ErreurGit> {
        tokio::runtime::Handle::try_current().map_err(|_| ErreurGit::FileArretee)?;
        let (sender, mut receveur) =
            tokio::sync::mpsc::channel::<Option<NumeroCommit>>(export._config.capacite_file);
        let retard = Arc::new(AtomicU64::new(0));
        let retard_tache = Arc::clone(&retard);
        let tache = tokio::spawn(async move {
            let amorcage_export = Arc::clone(&export);
            let amorcage_source = Arc::clone(&source);
            tokio::task::spawn_blocking(move || {
                amorcage_export.rattraper(amorcage_source.as_ref())
            })
            .await
            .map_err(|_| ErreurGit::FileArretee)??;
            while let Some(signal) = receveur.recv().await {
                let arreter = signal.is_none();
                let export = Arc::clone(&export);
                let source = Arc::clone(&source);
                let resultat =
                    tokio::task::spawn_blocking(move || export.rattraper(source.as_ref()))
                        .await
                        .map_err(|_| ErreurGit::FileArretee)??;
                let _ = resultat;
                retard_tache.store(0, Ordering::Relaxed);
                if arreter {
                    break;
                }
            }
            Ok(())
        });
        Ok(FileExportGit {
            sender,
            retard,
            tache,
        })
    }

    /// Signale un commit à exporter, sans attendre. File pleine : le numéro est oublié et la tâche
    /// rattrapera (rien n'est perdu).
    ///
    /// # Erreurs
    ///
    /// `FileArretee`.
    pub fn soumettre(&self, commit: NumeroCommit) -> Result<(), ErreurGit> {
        match self.sender.try_send(Some(commit)) {
            Ok(()) => Ok(()),
            Err(tokio::sync::mpsc::error::TrySendError::Full(_)) => {
                self.retard.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) => Err(ErreurGit::FileArretee),
        }
    }

    /// Nombre de commits en retard (mesure `nos_git_retard_commits`).
    pub fn retard(&self) -> u64 {
        self.retard.load(Ordering::Relaxed)
    }

    /// Vide la file, rattrape, puis arrête la tâche.
    ///
    /// # Erreurs
    ///
    /// La dernière erreur d'export, ou `FileArretee`.
    pub async fn arreter(self) -> Result<(), ErreurGit> {
        self.sender
            .send(None)
            .await
            .map_err(|_| ErreurGit::FileArretee)?;
        self.tache.await.map_err(|_| ErreurGit::FileArretee)??;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;

    use nos_data::chemin::CheminDonnees;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};

    const SCHEMA_TEST: &str = r#"module git-export-unit {
      yang-version 1.1; namespace "urn:nos:test:git-export-unit"; prefix geu;
      container systeme { leaf nom-hote { type string; } leaf mot-de-passe { type string; } }
    }"#;

    fn schema_test() -> Arc<ContexteYang> {
        static SCHEMA: OnceLock<Arc<ContexteYang>> = OnceLock::new();
        Arc::clone(SCHEMA.get_or_init(|| {
            let constructeur = ConstructeurContexte::nouveau()
                .ajouter_module_texte(SCHEMA_TEST, FormatSource::Yang)
                .expect("schéma unitaire intégré valide");
            Arc::new(
                constructeur
                    .compiler()
                    .expect("compilation du schéma unitaire"),
            )
        }))
    }

    fn config_test() -> ArbreDonnees {
        config_test_avec_nom("routeur-1")
    }

    fn config_test_avec_nom(nom_hote: &str) -> ArbreDonnees {
        let mut config = ArbreDonnees::nouveau(schema_test());
        let nom = CheminDonnees::analyser("/git-export-unit:systeme/nom-hote")
            .expect("chemin YANG valide");
        let secret = CheminDonnees::analyser("/git-export-unit:systeme/mot-de-passe")
            .expect("chemin YANG valide");
        config
            .definir_texte(&nom, nom_hote)
            .expect("valeur texte valide");
        config
            .definir_texte(&secret, "mot-de-passe-secret")
            .expect("valeur secrète valide");
        config
    }

    fn acteur_test() -> IdentiteActeur {
        IdentiteActeur {
            utilisateur: "utilisateur-test".to_owned(),
            porte: crate::audit::PorteEntree::Interne,
            adresse_source: None,
            session: None,
        }
    }

    struct DepotTemporaire(PathBuf);

    impl DepotTemporaire {
        fn nouveau() -> Self {
            static PROCHAIN: AtomicU64 = AtomicU64::new(0);
            let numero = PROCHAIN.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!(
                "nos-wp719-unitaire-{}-{numero}",
                std::process::id()
            )))
        }
    }

    impl Drop for DepotTemporaire {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn instantane_test(commit: u64, nom_hote: &str) -> InstantaneConfig {
        let id = IdEquipement::nouveau("routeur-1").expect("identifiant valide");
        InstantaneConfig {
            commit: NumeroCommit(commit),
            horodatage: Horodatage(1_700_000_000_000 + commit),
            transaction: Some(format!("txn-{commit}")),
            trace: None,
            arbre: ArbreConfig {
                equipements: [(id, Some(config_test_avec_nom(nom_hote)))].into(),
                ..ArbreConfig::default()
            },
        }
    }

    struct SourceTest {
        instantanes: BTreeMap<u64, InstantaneConfig>,
    }

    impl SourceInstantanes for SourceTest {
        fn dernier_commit(&self) -> Result<Option<NumeroCommit>, ErreurGit> {
            Ok(self
                .instantanes
                .keys()
                .next_back()
                .copied()
                .map(NumeroCommit))
        }

        fn instantane(
            &self,
            numero: NumeroCommit,
        ) -> Result<(InstantaneConfig, IdentiteActeur, String), ErreurGit> {
            self.instantanes
                .get(&numero.0)
                .cloned()
                .map(|instantane| (instantane, acteur_test(), "mise à jour".to_owned()))
                .ok_or_else(|| ErreurGit::Source {
                    message: "instantané de test absent".to_owned(),
                })
        }
    }

    // exigence: BRIEF-TEST-6
    #[test]
    fn extraction_numero_commit_valide_et_invalide() {
        assert_eq!(
            extraire_numero(b"msg\nnos-commit: 42\n"),
            Ok(Some(NumeroCommit(42)))
        );
        assert_eq!(extraire_numero(b"msg sans index\n"), Ok(None));
        assert!(extraire_numero(b"nos-commit: x\n").is_err());
    }

    #[test]
    fn exporter_lister_et_lire_branche_persistes() {
        let repertoire = DepotTemporaire::nouveau();
        let export = ExportGit::nouveau(ConfigExportGit::nouvelle(repertoire.0.clone()))
            .expect("création du dépôt local");
        let rapport = export
            .exporter(
                &instantane_test(1, "routeur-1"),
                &acteur_test(),
                "premier export",
            )
            .expect("export local");

        assert!(rapport.commit_git.is_some());
        assert_eq!(
            export.dernier_exporte().expect("dernier commit"),
            Some(NumeroCommit(1))
        );
        assert_eq!(export.lister(None, 1).expect("historique").len(), 1);
        let branche = export
            .lire_branche(&export.config().branche)
            .expect("lecture branche");
        assert!(branche.fichiers.contains_key("equipements/routeur-1.xml"));
        assert!(!branche.fichiers.contains_key(FICHIER_METADONNEES));
    }

    #[test]
    fn rattraper_exporte_les_instants_dans_l_ordre() {
        let repertoire = DepotTemporaire::nouveau();
        let export = ExportGit::nouveau(ConfigExportGit::nouvelle(repertoire.0.clone()))
            .expect("création du dépôt local");
        let source = SourceTest {
            instantanes: [
                (1, instantane_test(1, "routeur-1")),
                (2, instantane_test(2, "routeur-2")),
            ]
            .into(),
        };

        let rapports = export.rattraper(&source).expect("rattrapage complet");

        assert_eq!(
            rapports.iter().map(|r| r.commit_nos).collect::<Vec<_>>(),
            [NumeroCommit(1), NumeroCommit(2)]
        );
        assert_eq!(
            export.dernier_exporte().expect("tête rattrapée"),
            Some(NumeroCommit(2))
        );
    }

    // exigence: BRIEF-SIG-3
    #[test]
    fn chemin_service_encode_les_composants_et_refuse_les_traverses() {
        let service = IdService {
            type_service: "vpn/site a".to_owned(),
            instance: "site-1".to_owned(),
        };
        assert_eq!(
            service.chemin_fichier(),
            "services/vpn%2Fsite%20a/site-1.xml"
        );
        let invalide = IdService {
            type_service: "vpn".to_owned(),
            instance: "..".to_owned(),
        };
        let arbre = ArbreConfig {
            services: [(invalide, None)].into(),
            ..ArbreConfig::default()
        };
        assert!(matches!(
            DisposeFichiers::preparer(&arbre, &ReglesMasquage::par_defaut()),
            Err(ErreurGit::CheminInvalide { .. })
        ));
    }

    // exigence: BRIEF-SEC-1
    #[test]
    fn preparer_masque_les_feuilles_sensibles_et_redige_debug() {
        let id = IdEquipement::nouveau("routeur-1").expect("identifiant valide");
        let mut arbre = ArbreConfig::default();
        arbre.equipements.insert(id, Some(config_test()));
        let sortie = DisposeFichiers::preparer(&arbre, &ReglesMasquage::par_defaut())
            .expect("préparation XML");
        let xml =
            std::str::from_utf8(&sortie.fichiers["equipements/routeur-1.xml"]).expect("XML UTF-8");
        assert!(xml.contains("***"));
        assert!(!xml.contains("mot-de-passe-secret"));
        assert!(!format!("{arbre:?}").contains("mot-de-passe-secret"));
    }

    #[test]
    fn preparer_applique_les_motifs_de_chemin() {
        let id = IdEquipement::nouveau("routeur-1").expect("identifiant valide");
        let regles = ReglesMasquage {
            mots_cles: Vec::new(),
            motifs_chemins: vec!["**/nom-hote".to_owned()],
        };
        let arbre = ArbreConfig {
            equipements: [(id, Some(config_test()))].into(),
            ..ArbreConfig::default()
        };

        let sortie = DisposeFichiers::preparer(&arbre, &regles).expect("XML préparé");
        let xml =
            std::str::from_utf8(&sortie.fichiers["equipements/routeur-1.xml"]).expect("XML UTF-8");

        assert!(xml.contains("***"));
        assert!(!xml.contains("routeur-1</"));
    }

    #[test]
    fn lister_refuse_une_limite_nulle_et_une_branche_absente_est_vide() {
        let repertoire = DepotTemporaire::nouveau();
        let export = ExportGit::nouveau(ConfigExportGit::nouvelle(repertoire.0.clone()))
            .expect("création du dépôt local");

        assert!(matches!(
            export.lister(None, 0),
            Err(ErreurGit::LimiteDepassee { .. })
        ));
        assert!(
            export
                .lister(Some("branche-inexistante"), 1)
                .expect("branche absente")
                .is_empty()
        );
        assert!(matches!(
            extraire_numero(&[0xff]),
            Err(ErreurGit::Lecture { .. })
        ));
    }

    #[test]
    fn nouveau_refuse_une_capacite_de_file_invalide() {
        let repertoire = DepotTemporaire::nouveau();
        let mut config = ConfigExportGit::nouvelle(repertoire.0.clone());
        config.capacite_file = 0;

        assert!(matches!(
            ExportGit::nouveau(config),
            Err(ErreurGit::LimiteDepassee { .. })
        ));
    }

    // exigence: BRIEF-PERF-8
    #[test]
    fn mesure_preparer_proche_du_plafond_de_chemins_et_octets() {
        use std::time::Instant;

        let chemin =
            CheminDonnees::analyser("/git-export-unit:systeme/nom-hote").expect("chemin valide");
        let mut petit = ArbreDonnees::nouveau(schema_test());
        petit.definir_texte(&chemin, "x").expect("valeur valide");
        let masque = ReglesMasquage::par_defaut();
        let petit_prepare = DisposeFichiers::preparer(
            &ArbreConfig {
                services: [(
                    IdService {
                        type_service: "mesure".to_owned(),
                        instance: "0".to_owned(),
                    },
                    Some(petit.clone()),
                )]
                .into(),
                ..ArbreConfig::default()
            },
            &masque,
        )
        .expect("préparation de calibrage");
        let overhead = petit_prepare
            .fichiers
            .values()
            .next()
            .map_or(0, |b| b.len().saturating_sub(1));
        let cible_par_fichier = EXPORT_MAX_OCTETS.saturating_sub(64 * 1024) / FICHIERS_EXPORT_MAX;
        let longueur = cible_par_fichier.saturating_sub(overhead);
        let contenu = "x".repeat(longueur);
        let mut config = ArbreDonnees::nouveau(schema_test());
        config
            .definir_texte(&chemin, &contenu)
            .expect("valeur sous la limite de la feuille");
        let mut arbre = ArbreConfig::default();
        for index in 0..FICHIERS_EXPORT_MAX {
            arbre.services.insert(
                IdService {
                    type_service: "mesure".to_owned(),
                    instance: index.to_string(),
                },
                Some(config.clone()),
            );
        }
        let debut = Instant::now();
        let fichiers =
            DisposeFichiers::preparer(&arbre, &masque).expect("préparation proche du plafond");
        let duree = debut.elapsed();
        let total: usize = fichiers.fichiers.values().map(Vec::len).sum();
        eprintln!(
            "WP719 DisposeFichiers::preparer: {} chemins, {total} octets, {duree:?}",
            fichiers.fichiers.len()
        );
        assert_eq!(fichiers.fichiers.len(), FICHIERS_EXPORT_MAX);
        assert!(total <= EXPORT_MAX_OCTETS);
        assert!(total > EXPORT_MAX_OCTETS - 128 * 1024);
    }
}
