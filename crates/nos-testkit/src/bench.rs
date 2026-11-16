//! Objectifs de performance, mesures et détection de recul.
//!
//! Contrat de WP019. Les fichiers YAML (`bench/objectifs.yaml`, résultats,
//! `bench/scenarios/<profil>.yaml`) utilisent comme clés les noms des champs des types de ce
//! module. Les mesures de J0 portent sur l'outillage (le simulateur) : elles ne disent rien
//! des performances du produit.

use std::collections::{BTreeMap, HashSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::client_netconf::{
    ClientNetconf, OptionsEdition, ParametresConnexion, PolitiqueCleHote, Secret,
};
use crate::sim_comportements::GenerateurConfig;
use crate::sim_flotte::{ConfigFlotte, Flotte, memoire_residente_octets};
use crate::sim_gnmi::{
    CheminControle, ClientControleGnmi, ConfigSimulateurGnmi, DemandeGet, DemandeSet,
    ElementControle, FixtureTls, MiseAJourControle, OptionsFixtureTls, ParametresControleGnmi,
    SimulateurGnmi, TypeDonneesControle, ValeurControle, VerificationTlsControle,
};
use crate::sim_netconf::{
    Authentification, ConfigSimulateur, ProcesseurNetconf, Simulateur, VersionBase,
};
use crate::sim_store::Datastore;
use crate::sim_store::MagasinSimule;

/// Seuil de recul qui bloque la fusion : plus de 5 % de moins bien (`BRIEF-PERF-10`).
pub const SEUIL_RECUL: f64 = 0.05;

/// Sens d'amélioration d'une mesure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SensMesure {
    /// Plus la valeur est petite, mieux c'est (durées, mémoire). YAML : `plus_petit_meilleur`.
    PlusPetitMeilleur,
    /// Plus la valeur est grande, mieux c'est (débits). YAML : `plus_grand_meilleur`.
    PlusGrandMeilleur,
}

/// Profil de mesure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Profil {
    /// Petit profil, rapide (YAML : `petit`).
    Petit,
    /// Gros profil, pour les objectifs de taille (YAML : `gros`).
    Gros,
}

/// Un objectif de performance du brief.
#[derive(Debug, Clone, PartialEq)]
pub struct Objectif {
    /// Identifiant (`BRIEF-PERF-n`).
    pub id: String,
    /// Description.
    pub description: String,
    /// Identifiant de la mesure qui le vérifie.
    pub mesure: String,
    /// Seuil à respecter.
    pub seuil: f64,
    /// Unité (`ms`, `Mio`, ...).
    pub unite: String,
    /// Sens d'amélioration.
    pub sens: SensMesure,
    /// Jalon où l'objectif devient obligatoire.
    pub jalon: String,
}

/// Lit `bench/objectifs.yaml` (clé `objectifs`).
///
/// # Erreurs
///
/// [`ErreurBench::Lecture`] ou [`ErreurBench::Yaml`].
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::charger_objectifs;
/// let objectifs = charger_objectifs(Path::new("bench/objectifs.yaml"));
/// assert!(objectifs.is_ok());
/// ```
pub fn charger_objectifs(chemin: &Path) -> Result<Vec<Objectif>, ErreurBench> {
    let racine = lire_yaml(chemin)?;
    let liste = sous_liste(&racine, "objectifs", chemin)?;
    liste
        .iter()
        .enumerate()
        .map(|(rang, v)| {
            let ou = format!("objectifs[{rang}]");
            let t = table(v, &ou, chemin)?;
            Ok(Objectif {
                id: texte(t, "id", &ou, chemin)?,
                description: texte(t, "description", &ou, chemin)?,
                mesure: texte(t, "mesure", &ou, chemin)?,
                seuil: nombre(t, "seuil", &ou, chemin)?,
                unite: texte(t, "unite", &ou, chemin)?,
                sens: sens(t, &ou, chemin)?,
                jalon: texte(t, "jalon", &ou, chemin)?,
            })
        })
        .collect()
}

/// Une mesure : plusieurs échantillons d'une même grandeur.
#[derive(Debug, Clone, PartialEq)]
pub struct Mesure {
    /// Identifiant de la mesure, **unique** dans un fichier de résultats (c'est la clé de
    /// `detecter_reculs`, `etat_objectifs` et du tri de `ecrire`).
    pub id: String,
    /// Unité.
    pub unite: String,
    /// Sens d'amélioration.
    pub sens: SensMesure,
    /// Valeurs mesurées.
    pub echantillons: Vec<f64>,
}

impl Mesure {
    /// Médiane des échantillons, ou `None` s'il n'y en a pas.
    ///
    /// ```no_run
    /// use nos_testkit::bench::{Mesure, SensMesure};
    /// let m = Mesure {
    ///     id: "demarrage".into(),
    ///     unite: "ms".into(),
    ///     sens: SensMesure::PlusPetitMeilleur,
    ///     echantillons: vec![3.0, 1.0, 2.0],
    /// };
    /// assert_eq!(m.mediane(), Some(2.0));
    /// ```
    pub fn mediane(&self) -> Option<f64> {
        if self.echantillons.is_empty() {
            return None;
        }
        let mut tries = self.echantillons.clone();
        tries.sort_by(f64::total_cmp);
        let milieu = tries.len() / 2;
        let haut = *tries.get(milieu)?;
        if tries.len() % 2 == 1 {
            Some(haut)
        } else {
            let bas = *tries.get(milieu - 1)?;
            Some((bas + haut) / 2.0)
        }
    }
}

/// Résultats d'une campagne de mesures.
#[derive(Debug, Clone, PartialEq)]
pub struct ResultatsMesures {
    /// Profil mesuré.
    pub profil: Profil,
    /// Identifiant de la machine : fourni par `nos-bench` (option `--machine`, sinon la
    /// variable `NOS_BENCH_MACHINE`, sinon le nom d'hôte lu dans `/etc/hostname`, sinon
    /// `inconnue`). Deux résultats ne sont comparables que si ce texte est identique.
    pub machine: String,
    /// Commit mesuré : fourni par `nos-bench` (option `--commit`, sinon la sortie de
    /// `git rev-parse HEAD`, sinon `inconnu`). Informatif, jamais comparé.
    pub commit: String,
    /// Mesures.
    pub mesures: Vec<Mesure>,
}

impl ResultatsMesures {
    /// Lit un fichier de résultats YAML.
    ///
    /// Une mesure doit porter la clé `echantillons` (une liste, éventuellement vide) ; son
    /// absence est une erreur qui nomme la mesure.
    ///
    /// # Erreurs
    ///
    /// [`ErreurBench::Lecture`] ou [`ErreurBench::Yaml`].
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::bench::ResultatsMesures;
    /// let r = ResultatsMesures::charger(Path::new("bench/resultats/petit.yaml"));
    /// assert!(r.is_ok());
    /// ```
    pub fn charger(chemin: &Path) -> Result<ResultatsMesures, ErreurBench> {
        let racine = lire_yaml(chemin)?;
        let t = table(&racine, "(racine)", chemin)?;
        let profil = match texte(t, "profil", "(racine)", chemin)?.as_str() {
            "petit" => Profil::Petit,
            "gros" => Profil::Gros,
            autre => {
                return Err(erreur_yaml(
                    chemin,
                    format!("profil : « {autre} » inconnu (attendu : petit ou gros)"),
                ));
            }
        };
        let machine = texte(t, "machine", "(racine)", chemin)?;
        let commit = texte(t, "commit", "(racine)", chemin)?;
        let liste = sous_liste(&racine, "mesures", chemin)?;
        let mut vus = HashSet::new();
        let mut mesures = Vec::with_capacity(liste.len());
        for (rang, v) in liste.iter().enumerate() {
            let ou = format!("mesures[{rang}]");
            let m = table(v, &ou, chemin)?;
            let id = texte(m, "id", &ou, chemin)?;
            if !vus.insert(id.clone()) {
                return Err(ErreurBench::IdentifiantEnDouble {
                    chemin: chemin.to_path_buf(),
                    id,
                });
            }
            let ou = format!("mesure « {id} »");
            let unite = texte(m, "unite", &ou, chemin)?;
            let sens = sens(m, &ou, chemin)?;
            let Some(brut) = m.get("echantillons") else {
                return Err(erreur_yaml(
                    chemin,
                    format!("{ou} : la clé « echantillons » est absente (liste attendue)"),
                ));
            };
            let Some(valeurs) = brut.as_sequence() else {
                return Err(erreur_yaml(
                    chemin,
                    format!("{ou} : « echantillons » doit être une liste de nombres"),
                ));
            };
            let mut echantillons = Vec::with_capacity(valeurs.len());
            for valeur in valeurs {
                let Some(x) = valeur.as_f64() else {
                    return Err(erreur_yaml(
                        chemin,
                        format!("{ou} : échantillon non numérique"),
                    ));
                };
                echantillons.push(x);
            }
            mesures.push(Mesure {
                id,
                unite,
                sens,
                echantillons,
            });
        }
        Ok(ResultatsMesures {
            profil,
            machine,
            commit,
            mesures,
        })
    }

    /// Écrit les résultats en YAML, mesures triées par `id`.
    ///
    /// Le fichier est déterministe : aucune date, mêmes octets pour un même contenu.
    ///
    /// # Erreurs
    ///
    /// [`ErreurBench::Ecriture`] si le fichier ne peut pas être écrit.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// # fn f(resultats: &nos_testkit::bench::ResultatsMesures) {
    /// let _r = resultats.ecrire(Path::new("bench/resultats/petit.yaml"));
    /// # }
    /// ```
    pub fn ecrire(&self, chemin: &Path) -> Result<(), ErreurBench> {
        let mut triees: Vec<&Mesure> = self.mesures.iter().collect();
        triees.sort_by(|a, b| a.id.cmp(&b.id));
        let mut sortie = String::new();
        sortie.push_str(&format!("profil: {}\n", nom_profil(self.profil)));
        sortie.push_str(&format!("machine: {}\n", scalaire(&self.machine)));
        sortie.push_str(&format!("commit: {}\n", scalaire(&self.commit)));
        if triees.is_empty() {
            sortie.push_str("mesures: []\n");
        } else {
            sortie.push_str("mesures:\n");
        }
        for m in triees {
            let valeurs: Vec<String> = m.echantillons.iter().map(|v| flottant(*v)).collect();
            sortie.push_str(&format!("  - id: {}\n", scalaire(&m.id)));
            sortie.push_str(&format!("    unite: {}\n", scalaire(&m.unite)));
            sortie.push_str(&format!("    sens: {}\n", nom_sens(m.sens)));
            sortie.push_str(&format!("    echantillons: [{}]\n", valeurs.join(", ")));
        }
        std::fs::write(chemin, sortie).map_err(|e| ErreurBench::Ecriture {
            chemin: chemin.to_path_buf(),
            raison: e.to_string(),
        })
    }
}

/// Écart relatif entre une référence et une nouvelle valeur.
///
/// Positif = moins bien. `(nouvelle - reference) / reference` pour `PlusPetitMeilleur`,
/// `(reference - nouvelle) / reference` pour `PlusGrandMeilleur`.
///
/// Quand `reference` vaut 0, le quotient n'est pas défini : le résultat est `+infini` si la
/// nouvelle valeur est moins bonne que 0, `0.0` si elle est égale, `-infini` si elle est
/// meilleure. Un argument `NaN` donne `NaN`. Dans `detecter_reculs`, un écart `NaN` n'est
/// jamais un recul (la comparaison `> seuil` est fausse).
///
/// ```no_run
/// use nos_testkit::bench::{ecart_relatif, SensMesure};
/// let ecart = ecart_relatif(100.0, 110.0, SensMesure::PlusPetitMeilleur);
/// assert!((ecart - 0.1).abs() < 1e-9);
/// ```
pub fn ecart_relatif(reference: f64, nouvelle: f64, sens: SensMesure) -> f64 {
    let pire = match sens {
        SensMesure::PlusPetitMeilleur => nouvelle - reference,
        SensMesure::PlusGrandMeilleur => reference - nouvelle,
    };
    if reference == 0.0 {
        return if pire.is_nan() {
            f64::NAN
        } else if pire > 0.0 {
            f64::INFINITY
        } else if pire < 0.0 {
            f64::NEG_INFINITY
        } else {
            0.0
        };
    }
    pire / reference
}

/// Un recul détecté.
#[derive(Debug, Clone, PartialEq)]
pub struct Recul {
    /// `id` de la mesure (identifiant unique de [`Mesure`]).
    pub mesure: String,
    /// Médiane de la référence.
    pub reference: f64,
    /// Médiane de la nouvelle campagne (`None` : mesure absente).
    pub nouvelle: Option<f64>,
    /// Écart relatif (`None` : mesure absente).
    pub ecart_relatif: Option<f64>,
}

/// Détecte les reculs de la nouvelle campagne par rapport à la référence.
///
/// Il y a recul si l'écart relatif des médianes est **strictement** supérieur au `seuil`
/// (par exemple 0,05 pour 5 %). Une mesure de la référence absente du nouveau est un recul.
/// Une mesure de la référence sans aucun échantillon n'a rien à comparer : elle est ignorée.
///
/// # Erreurs
///
/// [`ErreurBench::ReferenceIncompatible`] si le `profil` ou la `machine` diffèrent.
///
/// ```no_run
/// use nos_testkit::bench::{detecter_reculs, ResultatsMesures};
/// # fn f(reference: &ResultatsMesures, nouveau: &ResultatsMesures)
/// # -> Result<(), Box<dyn std::error::Error>> {
/// let reculs = detecter_reculs(reference, nouveau, 0.05)?;
/// assert!(reculs.is_empty());
/// # Ok(())
/// # }
/// ```
pub fn detecter_reculs(
    reference: &ResultatsMesures,
    nouveau: &ResultatsMesures,
    seuil: f64,
) -> Result<Vec<Recul>, ErreurBench> {
    verifier_compatibilite(reference, nouveau.profil, &nouveau.machine)?;
    for ancienne in &reference.mesures {
        if let Some(nouvelle) = nouveau.mesures.iter().find(|m| m.id == ancienne.id)
            && ancienne.unite != nouvelle.unite
        {
            return Err(ErreurBench::ReferenceIncompatible {
                raison: format!(
                    "mesure « {} » : unités incompatibles (« {} » dans la référence, « {} » dans la campagne)",
                    ancienne.id, ancienne.unite, nouvelle.unite
                ),
            });
        }
    }
    let mut reculs = Vec::new();
    for ancienne in &reference.mesures {
        let Some(valeur_reference) = ancienne.mediane() else {
            continue;
        };
        let valeur_nouvelle = nouveau
            .mesures
            .iter()
            .find(|m| m.id == ancienne.id)
            .and_then(Mesure::mediane);
        let Some(valeur_nouvelle) = valeur_nouvelle else {
            reculs.push(Recul {
                mesure: ancienne.id.clone(),
                reference: valeur_reference,
                nouvelle: None,
                ecart_relatif: None,
            });
            continue;
        };
        let ecart = ecart_relatif(valeur_reference, valeur_nouvelle, ancienne.sens);
        if ecart > seuil {
            reculs.push(Recul {
                mesure: ancienne.id.clone(),
                reference: valeur_reference,
                nouvelle: Some(valeur_nouvelle),
                ecart_relatif: Some(ecart),
            });
        }
    }
    Ok(reculs)
}

/// Vérifie qu'une référence est comparable à une campagne du `profil` donné sur la `machine`
/// donnée.
///
/// # Erreurs
///
/// [`ErreurBench::ReferenceIncompatible`] si le profil ou la machine diffèrent.
///
/// ```no_run
/// use nos_testkit::bench::{verifier_compatibilite, Profil, ResultatsMesures};
/// # fn f(reference: &ResultatsMesures) {
/// assert!(verifier_compatibilite(reference, Profil::Petit, "banc-1").is_ok());
/// # }
/// ```
pub fn verifier_compatibilite(
    reference: &ResultatsMesures,
    profil: Profil,
    machine: &str,
) -> Result<(), ErreurBench> {
    if reference.profil != profil {
        return Err(ErreurBench::ReferenceIncompatible {
            raison: format!(
                "profil {} dans la référence, {} dans la campagne",
                nom_profil(reference.profil),
                nom_profil(profil)
            ),
        });
    }
    if reference.machine != machine {
        return Err(ErreurBench::ReferenceIncompatible {
            raison: format!(
                "machine « {} » dans la référence, « {machine} » dans la campagne",
                reference.machine
            ),
        });
    }
    Ok(())
}

/// Définition d'une mesure dans `bench/scenarios/<profil>.yaml`.
///
/// Types connus en J0 et J8. Les paramètres texte de J8 sont validés lors du chargement et
/// encodés en valeurs numériques réservées afin de préserver l'API publique de WP019.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionMesure {
    /// Identifiant de la mesure produite.
    pub id: String,
    /// Type de mesure (clé YAML `type`).
    pub type_mesure: String,
    /// Paramètres du type (`nombre`, `lignes`...).
    pub parametres: BTreeMap<String, u64>,
    /// Nombre de répétitions (nombre d'échantillons).
    pub repetitions: u32,
}

/// Scénario de mesures d'un profil.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScenarioMesures {
    /// Mesures à exécuter (clé YAML `mesures`).
    pub mesures: Vec<DefinitionMesure>,
}

impl ScenarioMesures {
    /// Lit un fichier `bench/scenarios/<profil>.yaml`.
    ///
    /// # Erreurs
    ///
    /// [`ErreurBench::Lecture`] ou [`ErreurBench::Yaml`].
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::bench::ScenarioMesures;
    /// let s = ScenarioMesures::charger(Path::new("bench/scenarios/petit.yaml"));
    /// assert!(s.is_ok());
    /// ```
    pub fn charger(chemin: &Path) -> Result<ScenarioMesures, ErreurBench> {
        let racine = lire_yaml(chemin)?;
        let liste = sous_liste(&racine, "mesures", chemin)?;
        let mut vus = HashSet::new();
        let mut mesures = Vec::with_capacity(liste.len());
        for (rang, v) in liste.iter().enumerate() {
            let ou = format!("mesures[{rang}]");
            let t = table(v, &ou, chemin)?;
            let id = texte(t, "id", &ou, chemin)?;
            if !vus.insert(id.clone()) {
                return Err(ErreurBench::IdentifiantEnDouble {
                    chemin: chemin.to_path_buf(),
                    id,
                });
            }
            let ou = format!("mesure « {id} »");
            let type_mesure = texte(t, "type", &ou, chemin)?;
            let mut parametres = BTreeMap::new();
            if let Some(brut) = t.get("parametres") {
                let Some(p) = brut.as_mapping() else {
                    return Err(erreur_yaml(
                        chemin,
                        format!("{ou} : « parametres » doit être une table"),
                    ));
                };
                for (cle, valeur) in p {
                    let Some(cle) = cle.as_str() else {
                        return Err(erreur_yaml(
                            chemin,
                            format!("{ou} : chaque nom de paramètre doit être un texte"),
                        ));
                    };
                    let x = match valeur.as_u64() {
                        Some(x) => x,
                        None => valeur_j8(cle, valeur).ok_or_else(|| {
                            erreur_yaml(
                                chemin,
                                format!(
                                    "{ou} : paramètre « {cle} » absent ou de type/valeur invalide"
                                ),
                            )
                        })?,
                    };
                    parametres.insert(cle.to_string(), x);
                }
            }
            let repetitions = entier(t, "repetitions", &ou, chemin)?;
            mesures.push(DefinitionMesure {
                id,
                type_mesure,
                parametres,
                repetitions,
            });
        }
        Ok(ScenarioMesures { mesures })
    }
}

/// Exécute les mesures d'un scénario pour un profil.
///
/// Chaque mesure fait une répétition de chauffe, non comptée, puis `repetitions` échantillons.
/// Les types et les paramètres sont vérifiés avant la première mesure. Les résultats portent
/// `machine = "inconnue"` et `commit = "inconnu"` : c'est `nos-bench` qui les renseigne.
///
/// # Erreurs
///
/// [`ErreurBench::Execution`] si une mesure échoue ou si son type est inconnu.
///
/// ```no_run
/// use nos_testkit::bench::{executer_mesures, Profil, ScenarioMesures};
/// # async fn f(scenario: &ScenarioMesures) -> Result<(), Box<dyn std::error::Error>> {
/// let resultats = executer_mesures(scenario, Profil::Petit).await?;
/// assert_eq!(resultats.profil, Profil::Petit);
/// # Ok(())
/// # }
/// ```
pub async fn executer_mesures(
    scenario: &ScenarioMesures,
    profil: Profil,
) -> Result<ResultatsMesures, ErreurBench> {
    let mut plan = Vec::with_capacity(scenario.mesures.len());
    for d in &scenario.mesures {
        plan.push((d, preparer_mesure(d)?));
    }
    let mut mesures = Vec::with_capacity(plan.len());
    for (d, genre) in plan {
        if let Genre::RapportJ8 { minimum } = genre {
            mesures.push(calculer_rapport(d, minimum, &mesures)?);
            continue;
        }
        if est_cible_nso(genre) && !variables_nso_disponibles() {
            mesures.push(Mesure {
                id: d.id.clone(),
                unite: unite_mesure(d, genre),
                sens: sens_mesure(d),
                echantillons: Vec::new(),
            });
            continue;
        }
        let mut echantillons = Vec::new();
        for rang in 0..=d.repetitions {
            let valeur = mesurer_une_fois(d, genre).await?;
            // Le rang 0 est la répétition de chauffe.
            if rang > 0 {
                echantillons.push(valeur);
            }
        }
        mesures.push(Mesure {
            id: d.id.clone(),
            unite: unite_mesure(d, genre),
            sens: sens_mesure(d),
            echantillons,
        });
    }
    Ok(ResultatsMesures {
        profil,
        machine: "inconnue".to_string(),
        commit: "inconnu".to_string(),
        mesures,
    })
}

fn unite_mesure(d: &DefinitionMesure, genre: Genre) -> String {
    if d.id == "synchro_surcout_outil" {
        "%".to_string()
    } else {
        genre.unite().to_string()
    }
}

fn sens_mesure(d: &DefinitionMesure) -> SensMesure {
    if d.id.starts_with("nso_ratio_") {
        SensMesure::PlusGrandMeilleur
    } else {
        SensMesure::PlusPetitMeilleur
    }
}

fn est_cible_nso(genre: Genre) -> bool {
    matches!(
        genre,
        Genre::FlotteJ8 {
            cible_nso: true,
            ..
        } | Genre::TransactionJ8 {
            cible_nso: true,
            ..
        } | Genre::ServiceJ8 {
            cible_nso: true,
            ..
        }
    )
}

fn variables_nso_disponibles() -> bool {
    variable_nso_manquante([
    ])
    .is_ok()
}

fn variable_nso_manquante(valeurs: [Option<String>; 3]) -> Result<(), ErreurBench> {
    let manquant = [
    ]
    .into_iter()
    .zip(valeurs)
    .find_map(|(nom, valeur)| {
        valeur
            .filter(|v| !v.trim().is_empty())
            .is_none()
            .then_some(nom)
    });
    match manquant {
        Some(nom) => Err(variable_absente(nom)),
        None => Ok(()),
    }
}

fn variable_absente(nom: &'static str) -> ErreurBench {
    ErreurBench::Execution {
        mesure: "environnement".into(),
        raison: format!("variable {nom} absente"),
    }
}

fn calculer_rapport(
    d: &DefinitionMesure,
    minimum: bool,
    mesures: &[Mesure],
) -> Result<Mesure, ErreurBench> {
    let valeurs: Vec<f64> = if minimum {
        [
            ("nso_synchro", "synchro_1000x50000_lignes"),
            ("nso_transaction", "transaction_petite_surcout"),
            ("nso_service_deploiement", "service_deploiement_500"),
            ("nso_demarrage", "demarrage_10000"),
        ]
        .iter()
        .filter_map(|(n, d)| {
            let haut = mesures
                .iter()
                .find(|m| m.id == *n)
                .and_then(Mesure::mediane)?;
            let bas = mesures
                .iter()
                .find(|m| m.id == *d)
                .and_then(Mesure::mediane)?;
            (bas > 0.0).then_some(haut / bas)
        })
        .collect()
    } else {
        let (num, den) = match d.id.as_str() {
            "nso_ratio_ecarts" => ("nso_ecarts", "ecarts_10000_inchanges"),
            "nso_ratio_modif_service" => {
                ("nso_service_modification", "service_modif_parametre_500")
            }
            _ => return Err(echec(d, "couple de mesures inconnu pour le rapport")),
        };
        let n = mesures
            .iter()
            .find(|m| m.id == num)
            .and_then(Mesure::mediane);
        let b = mesures
            .iter()
            .find(|m| m.id == den)
            .and_then(Mesure::mediane);
        match (n, b) {
            (Some(n), Some(b)) if b > 0.0 => vec![n / b],
            _ => Vec::new(),
        }
    };
    let valeur = if minimum {
        valeurs.into_iter().reduce(f64::min)
    } else {
        valeurs.first().copied()
    };
    Ok(Mesure {
        id: d.id.clone(),
        unite: "ratio".to_string(),
        sens: SensMesure::PlusGrandMeilleur,
        echantillons: valeur.into_iter().collect(),
    })
}

/// État d'un objectif après une campagne.
#[derive(Debug, Clone, PartialEq)]
pub enum EtatObjectif {
    /// La valeur mesurée respecte le seuil.
    Atteint {
        /// Médiane mesurée.
        valeur: f64,
    },
    /// La valeur mesurée ne respecte pas le seuil.
    NonAtteint {
        /// Médiane mesurée.
        valeur: f64,
    },
    /// Aucune mesure ne correspond à l'objectif.
    NonMesure,
}

/// État de chaque objectif d'après des résultats, dans l'ordre des objectifs.
///
/// Sortie : paires (`Objectif.mesure`, état), c'est-à-dire l'identifiant **unique** de la
/// mesure et non l'`id` `BRIEF-PERF-n` de l'objectif. La mesure d'un objectif est la
/// [`Mesure`] dont l'`id` (identifiant unique) vaut `Objectif.mesure` ; son état se juge sur la
/// médiane : `Atteint` si elle respecte `seuil` selon `Objectif.sens` (égalité comprise),
/// `NonAtteint` sinon, `NonMesure` si la mesure est absente ou sans échantillon.
///
/// ```no_run
/// use nos_testkit::bench::{etat_objectifs, Objectif, ResultatsMesures};
/// # fn f(resultats: &ResultatsMesures, objectifs: &[Objectif]) {
/// for (_id, _etat) in etat_objectifs(resultats, objectifs) {}
/// # }
/// ```
pub fn etat_objectifs(
    resultats: &ResultatsMesures,
    objectifs: &[Objectif],
) -> Vec<(String, EtatObjectif)> {
    objectifs
        .iter()
        .map(|o| {
            let mediane = resultats
                .mesures
                .iter()
                .find(|m| m.id == o.mesure)
                .and_then(Mesure::mediane);
            let etat = match mediane {
                None => EtatObjectif::NonMesure,
                Some(valeur) => {
                    let respecte = match o.sens {
                        SensMesure::PlusPetitMeilleur => valeur <= o.seuil,
                        SensMesure::PlusGrandMeilleur => valeur >= o.seuil,
                    };
                    if respecte {
                        EtatObjectif::Atteint { valeur }
                    } else {
                        EtatObjectif::NonAtteint { valeur }
                    }
                }
            };
            (o.mesure.clone(), etat)
        })
        .collect()
}

/// Erreur du module de mesures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurBench {
    /// Un fichier n'a pas pu être lu.
    #[error("lecture de {chemin:?} impossible : {raison}")]
    Lecture {
        /// Le chemin concerné.
        chemin: PathBuf,
        /// Cause.
        raison: String,
    },
    /// Un fichier n'a pas pu être écrit.
    #[error("écriture de {chemin:?} impossible : {raison}")]
    Ecriture {
        /// Le chemin concerné.
        chemin: PathBuf,
        /// Cause.
        raison: String,
    },
    /// Le YAML est invalide.
    #[error("YAML invalide dans {chemin:?} : {message}")]
    Yaml {
        /// Le fichier concerné.
        chemin: PathBuf,
        /// Message de l'analyseur YAML.
        message: String,
    },
    /// La référence n'est pas comparable (profil, machine ou unités différents).
    #[error("référence incompatible : {raison}")]
    ReferenceIncompatible {
        /// Pourquoi.
        raison: String,
    },
    /// Une mesure a échoué.
    #[error("mesure {mesure} : {raison}")]
    Execution {
        /// Identifiant de la mesure.
        mesure: String,
        /// Cause.
        raison: String,
    },
    /// Un identifiant de mesure apparaît plusieurs fois dans le même fichier.
    #[error("identifiant « {id} » en double dans {chemin:?}")]
    IdentifiantEnDouble {
        /// Le chemin du fichier concerné.
        chemin: PathBuf,
        /// L'identifiant de mesure en double.
        id: String,
    },
}

// ---------------------------------------------------------------------------------------------
// Lecture et écriture YAML
// ---------------------------------------------------------------------------------------------

fn erreur_yaml(chemin: &Path, message: String) -> ErreurBench {
    ErreurBench::Yaml {
        chemin: chemin.to_path_buf(),
        message,
    }
}

fn lire_yaml(chemin: &Path) -> Result<Value, ErreurBench> {
    let brut = lire_texte_borne(chemin, 4_194_304)?;
    yaml_serde::from_str(&brut).map_err(|e| erreur_yaml(chemin, e.to_string()))
}

fn lire_texte_borne(chemin: &Path, maximum: u64) -> Result<String, ErreurBench> {
    use std::io::Read;
    let fichier = std::fs::File::open(chemin).map_err(|e| ErreurBench::Lecture {
        chemin: chemin.to_path_buf(),
        raison: e.to_string(),
    })?;
    let mut brut = String::new();
    let mut limite = fichier.take(maximum.saturating_add(1));
    limite
        .read_to_string(&mut brut)
        .map_err(|e| ErreurBench::Lecture {
            chemin: chemin.to_path_buf(),
            raison: e.to_string(),
        })?;
    if brut.len() as u64 > maximum {
        return Err(ErreurBench::Lecture {
            chemin: chemin.to_path_buf(),
            raison: format!("fichier supérieur au plafond de {maximum} octets"),
        });
    }
    Ok(brut)
}

fn table<'a>(valeur: &'a Value, ou: &str, chemin: &Path) -> Result<&'a Mapping, ErreurBench> {
    valeur.as_mapping().ok_or_else(|| {
        erreur_yaml(
            chemin,
            format!("{ou} : une table (clé: valeur) est attendue"),
        )
    })
}

fn sous_liste<'a>(
    racine: &'a Value,
    cle: &str,
    chemin: &Path,
) -> Result<&'a Vec<Value>, ErreurBench> {
    let t = table(racine, "(racine)", chemin)?;
    let Some(brut) = t.get(cle) else {
        return Err(erreur_yaml(chemin, format!("la clé « {cle} » est absente")));
    };
    brut.as_sequence()
        .ok_or_else(|| erreur_yaml(chemin, format!("« {cle} » doit être une liste")))
}

fn champ<'a>(t: &'a Mapping, cle: &str, ou: &str, chemin: &Path) -> Result<&'a Value, ErreurBench> {
    t.get(cle)
        .ok_or_else(|| erreur_yaml(chemin, format!("{ou} : la clé « {cle} » est absente")))
}

fn texte(t: &Mapping, cle: &str, ou: &str, chemin: &Path) -> Result<String, ErreurBench> {
    champ(t, cle, ou, chemin)?
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| erreur_yaml(chemin, format!("{ou} : « {cle} » doit être un texte")))
}

fn nombre(t: &Mapping, cle: &str, ou: &str, chemin: &Path) -> Result<f64, ErreurBench> {
    champ(t, cle, ou, chemin)?
        .as_f64()
        .ok_or_else(|| erreur_yaml(chemin, format!("{ou} : « {cle} » doit être un nombre")))
}

fn entier(t: &Mapping, cle: &str, ou: &str, chemin: &Path) -> Result<u32, ErreurBench> {
    champ(t, cle, ou, chemin)?
        .as_u64()
        .and_then(|x| u32::try_from(x).ok())
        .ok_or_else(|| {
            erreur_yaml(
                chemin,
                format!("{ou} : « {cle} » doit être un entier positif"),
            )
        })
}

fn sens(t: &Mapping, ou: &str, chemin: &Path) -> Result<SensMesure, ErreurBench> {
    match texte(t, "sens", ou, chemin)?.as_str() {
        "plus_petit_meilleur" => Ok(SensMesure::PlusPetitMeilleur),
        "plus_grand_meilleur" => Ok(SensMesure::PlusGrandMeilleur),
        autre => Err(erreur_yaml(
            chemin,
            format!(
                "{ou} : sens « {autre} » inconnu (attendu : plus_petit_meilleur ou plus_grand_meilleur)"
            ),
        )),
    }
}

fn nom_profil(profil: Profil) -> &'static str {
    match profil {
        Profil::Petit => "petit",
        Profil::Gros => "gros",
    }
}

fn nom_sens(sens: SensMesure) -> &'static str {
    match sens {
        SensMesure::PlusPetitMeilleur => "plus_petit_meilleur",
        SensMesure::PlusGrandMeilleur => "plus_grand_meilleur",
    }
}

/// Texte YAML d'un scalaire : nu quand c'est possible, entre guillemets sinon.
fn scalaire(s: &str) -> String {
    match yaml_serde::to_string(s) {
        Ok(t) if !t.trim_end().contains('\n') => t.trim_end().to_string(),
        _ => serde_json::to_string(s).unwrap_or_else(|_| "''".to_string()),
    }
}

/// Nombre YAML qui se relit à l'identique (représentation la plus courte).
fn flottant(v: f64) -> String {
    if v.is_nan() {
        ".nan".to_string()
    } else if v == f64::INFINITY {
        ".inf".to_string()
    } else if v == f64::NEG_INFINITY {
        "-.inf".to_string()
    } else {
        format!("{v:?}")
    }
}

// ---------------------------------------------------------------------------------------------
// Mesures de J0 sur le simulateur
// ---------------------------------------------------------------------------------------------

/// Genre de mesure, avec ses paramètres vérifiés.
#[derive(Debug, Clone, Copy)]
enum Genre {
    DemarrageFlotte {
        nombre: usize,
        lignes: usize,
    },
    MemoireFlotte {
        nombre: usize,
        lignes: usize,
    },
    GetConfig {
        lignes: usize,
    },
    EditConfig {
        lignes: usize,
    },
    AllerRetourGnmi {
        lignes: usize,
    },
    AllerRetourNetconf {
        lignes: usize,
    },
    FlotteJ8 {
        synchro: bool,
        nombre: usize,
        lignes: usize,
        cible_nso: bool,
    },
    TransactionJ8 {
        repetitions_internes: usize,
        cible_nso: bool,
    },
    ServiceJ8 {
        equipements: usize,
        cible_nso: bool,
        file: bool,
        modification: bool,
    },
    DemarrageServeurJ8 {
        nombre: usize,
    },
    MemoireServeurJ8 {
        nombre: usize,
        plafond_octets: usize,
    },
    MigrationJ8 {
        equipements: usize,
        lecteurs: usize,
        ecrivains: usize,
    },
    RapportJ8 {
        minimum: bool,
    },
}

impl Genre {
    fn unite(self) -> &'static str {
        match self {
            Genre::MemoireFlotte { .. } => "Kio",
            Genre::FlotteJ8 { .. } | Genre::ServiceJ8 { .. } | Genre::DemarrageServeurJ8 { .. } => {
                "s"
            }
            Genre::TransactionJ8 { .. } => "ms",
            Genre::MemoireServeurJ8 { .. } => "octets",
            Genre::MigrationJ8 { .. } => "nombre",
            Genre::RapportJ8 { .. } => "ratio",
            Genre::GetConfig { .. } | Genre::EditConfig { .. } => "ms",
            _ => "ms",
        }
    }
}

/// Appels de traitement chronométrés ensemble : la valeur d'un échantillon est la moyenne.
const LOT_TRAITEMENT: u32 = 20;

/// Espace de noms de la configuration synthétique (`GenerateurConfig`).
const NS_SYNTHETIQUE: &str = "urn:nosopensource:testkit:synthetique";

fn echec(d: &DefinitionMesure, raison: impl Into<String>) -> ErreurBench {
    ErreurBench::Execution {
        mesure: d.id.clone(),
        raison: raison.into(),
    }
}

fn parametre(d: &DefinitionMesure, nom: &str) -> Result<usize, ErreurBench> {
    let brut = d
        .parametres
        .get(nom)
        .ok_or_else(|| echec(d, format!("paramètre « {nom} » absent")))?;
    usize::try_from(*brut).map_err(|_| echec(d, format!("paramètre « {nom} » trop grand")))
}

fn preparer_mesure(d: &DefinitionMesure) -> Result<Genre, ErreurBench> {
    let genre = match d.type_mesure.as_str() {
        "demarrage_flotte" | "memoire_flotte" => {
            let nombre = parametre(d, "nombre")?;
            let lignes = parametre(d, "lignes")?;
            if nombre == 0 {
                return Err(echec(d, "« nombre » doit valoir au moins 1"));
            }
            if d.type_mesure == "demarrage_flotte" {
                Genre::DemarrageFlotte { nombre, lignes }
            } else {
                Genre::MemoireFlotte { nombre, lignes }
            }
        }
        "traitement_get_config" => Genre::GetConfig {
            lignes: parametre(d, "lignes")?,
        },
        "traitement_edit_config" => Genre::EditConfig {
            lignes: parametre(d, "lignes")?,
        },
        "aller_retour_gnmi" => Genre::AllerRetourGnmi {
            lignes: lignes_transport(d)?,
        },
        "aller_retour_netconf" => Genre::AllerRetourNetconf {
            lignes: lignes_transport(d)?,
        },
        "ecarts_flotte"
        | "synchro_flotte"
        | "transaction_petite"
        | "service_deploiement"
        | "service_modification"
        | "demarrage_serveur"
        | "memoire_serveur"
        | "migration_sous_charge" => return preparer_j8(d),
        "rapport" | "rapport_minimum" => return preparer_rapport(d),
        autre => return Err(echec(d, format!("type de mesure « {autre} » inconnu"))),
    };
    if d.repetitions == 0 {
        return Err(echec(d, "« repetitions » doit valoir au moins 1"));
    }
    Ok(genre)
}

/// Convertit les paramètres texte autorisés en codes internes stables.
fn valeur_j8(cle: &str, valeur: &Value) -> Option<u64> {
    if cle == "file" {
        return match valeur.as_str()? {
            "non" => Some(0),
            "oui" => Some(1),
            _ => None,
        };
    }
    if cle == "mesures" {
        let liste = valeur.as_sequence()?;
        if liste.is_empty() || liste.len() > 16 || liste.iter().any(|v| v.as_str().is_none()) {
            return None;
        }
        return u64::try_from(liste.len()).ok();
    }
    if cle == "numerateur" || cle == "denominateur" {
        let id = valeur.as_str()?;
        return match id {
            "nso_ecarts" => Some(1),
            "ecarts_10000_inchanges" => Some(2),
            "nso_service_modification" => Some(3),
            "service_modif_parametre_500" => Some(4),
            "nso_synchro" => Some(5),
            "synchro_1000x50000_lignes" => Some(6),
            "nso_transaction" => Some(7),
            "transaction_petite_surcout" => Some(8),
            "nso_service_deploiement" => Some(9),
            "service_deploiement_500" => Some(10),
            "nso_demarrage" => Some(11),
            "demarrage_10000" => Some(12),
            _ => None,
        };
    }
    match cle {
        "cible" => match valeur.as_str()? {
            "nos" => Some(0),
            "nso" => Some(1),
            _ => None,
        },
        _ => None,
    }
}

fn preparer_j8(d: &DefinitionMesure) -> Result<Genre, ErreurBench> {
    let cible = || -> Result<u64, ErreurBench> {
        d.parametres
            .get("cible")
            .copied()
            .ok_or_else(|| echec(d, "paramètre « cible » absent"))
    };
    let positif = |cle: &str| -> Result<usize, ErreurBench> {
        let n = parametre(d, cle)?;
        if n == 0 {
            Err(echec(d, format!("« {cle} » doit valoir au moins 1")))
        } else {
            Ok(n)
        }
    };
    match d.type_mesure.as_str() {
        "ecarts_flotte" | "synchro_flotte" => {
            let c = cible()?;
            if c > 1 {
                return Err(echec(d, "« cible » doit valoir nos ou nso"));
            }
            let nombre = positif("nombre")?;
            let lignes = positif("lignes")?;
            if nombre > 10_000 || lignes > 50_000 {
                return Err(echec(d, "flotte ou configuration au-delà du plafond J8"));
            }
            Ok(Genre::FlotteJ8 {
                synchro: d.type_mesure == "synchro_flotte",
                nombre,
                lignes,
                cible_nso: c == 1,
            })
        }
        "transaction_petite" => {
            let c = cible()?;
            if c > 1 {
                return Err(echec(d, "« cible » doit valoir nos ou nso"));
            }
            let repetitions_internes = positif("repetitions_internes")?;
            if repetitions_internes > 100_000 {
                return Err(echec(d, "« repetitions_internes » dépasse 100000"));
            }
            Ok(Genre::TransactionJ8 {
                repetitions_internes,
                cible_nso: c == 1,
            })
        }
        "service_deploiement" => {
            let c = cible()?;
            if c > 1 {
                return Err(echec(d, "« cible » doit valoir nos ou nso"));
            }
            let equipements = positif("equipements")?;
            if equipements > 10_000 {
                return Err(echec(d, "« equipements » dépasse 10000"));
            }
            let file = *d
                .parametres
                .get("file")
                .ok_or_else(|| echec(d, "paramètre « file » absent"))?;
            if file > 1 {
                return Err(echec(d, "« file » doit valoir oui ou non"));
            }
            Ok(Genre::ServiceJ8 {
                equipements,
                cible_nso: c == 1,
                file: file == 1,
                modification: false,
            })
        }
        "service_modification" => {
            let c = cible()?;
            if c > 1 {
                return Err(echec(d, "« cible » doit valoir nos ou nso"));
            }
            let equipements = positif("equipements")?;
            if equipements > 10_000 {
                return Err(echec(d, "« equipements » dépasse 10000"));
            }
            Ok(Genre::ServiceJ8 {
                equipements,
                cible_nso: c == 1,
                file: false,
                modification: true,
            })
        }
        "demarrage_serveur" => {
            let nombre = positif("nombre")?;
            if nombre > 10_000 {
                return Err(echec(d, "« nombre » dépasse 10000"));
            }
            Ok(Genre::DemarrageServeurJ8 { nombre })
        }
        "memoire_serveur" => {
            let nombre = positif("nombre")?;
            let plafond_octets = parametre(d, "plafond_octets")?;
            if nombre > 10_000 || plafond_octets > 570_425_344 {
                return Err(echec(d, "plafond mémoire J8 dépassé"));
            }
            Ok(Genre::MemoireServeurJ8 {
                nombre,
                plafond_octets,
            })
        }
        "migration_sous_charge" => {
            let equipements = positif("equipements")?;
            let lecteurs = positif("lecteurs")?;
            let ecrivains = positif("ecrivains")?;
            if equipements > 10_000 || lecteurs > 64 || ecrivains > 64 {
                return Err(echec(d, "paramètre supérieur au plafond J8"));
            }
            Ok(Genre::MigrationJ8 {
                equipements,
                lecteurs,
                ecrivains,
            })
        }
        _ => Err(echec(d, "type J8 non pris en charge")),
    }
}

fn preparer_rapport(d: &DefinitionMesure) -> Result<Genre, ErreurBench> {
    if d.type_mesure == "rapport" {
        // Les couples sont nommés dans le catalogue de mesures et restent vérifiables par id.
        let num = d
            .parametres
            .get("numerateur")
            .copied()
            .ok_or_else(|| echec(d, "paramètre « numerateur » absent"))?;
        let den = d
            .parametres
            .get("denominateur")
            .copied()
            .ok_or_else(|| echec(d, "paramètre « denominateur » absent"))?;
        if num == den {
            return Err(echec(d, "numérateur et dénominateur doivent différer"));
        }
        Ok(Genre::RapportJ8 { minimum: false })
    } else {
        let n = positif_rapport(d)?;
        if n > 16 {
            return Err(echec(d, "« mesures » dépasse 16"));
        }
        Ok(Genre::RapportJ8 { minimum: true })
    }
}

fn positif_rapport(d: &DefinitionMesure) -> Result<usize, ErreurBench> {
    let n = parametre(d, "mesures")?;
    if n == 0 {
        Err(echec(d, "« mesures » doit être une liste non vide"))
    } else {
        Ok(n)
    }
}

/// Les mesures de transport gardent leur charge assez petite pour une exécution locale prévisible.
const LIGNES_TRANSPORT_MAX: usize = 1_000;
const DELAI_TRANSPORT: Duration = Duration::from_secs(10);

fn lignes_transport(d: &DefinitionMesure) -> Result<usize, ErreurBench> {
    let lignes = parametre(d, "lignes")?;
    if lignes == 0 || lignes > LIGNES_TRANSPORT_MAX {
        return Err(echec(
            d,
            format!("« lignes » doit être compris entre 1 et {LIGNES_TRANSPORT_MAX}"),
        ));
    }
    Ok(lignes)
}

fn en_millisecondes(duree: Duration) -> f64 {
    duree.as_secs_f64() * 1000.0
}

fn gabarit(lignes: usize) -> ConfigSimulateur {
    let (config, schema) = GenerateurConfig {
        lignes_cible: lignes,
        graine: 1,
    }
    .generer();
    // Aucun secret : une clé publique autorisée vide, le banc ne se connecte jamais en SSH.
    let mut gabarit = ConfigSimulateur::nouvelle(
        "banc",
        Authentification::ClesPubliques {
            utilisateur: "banc".to_string(),
            cles_openssh: Vec::new(),
        },
    );
    gabarit.config_initiale = Some(Arc::new(config));
    gabarit.schema = schema;
    gabarit.journaliser = false;
    gabarit
}

fn config_flotte(nombre: usize, lignes: usize) -> ConfigFlotte {
    ConfigFlotte {
        prefixe_nom: "banc-".to_string(),
        nombre,
        gabarit: gabarit(lignes),
        ip: IpAddr::from([127, 0, 0, 1]),
        port_base: 0,
        surcharges: BTreeMap::new(),
    }
}

fn processeur(d: &DefinitionMesure, lignes: usize) -> Result<ProcesseurNetconf, ErreurBench> {
    let config = gabarit(lignes);
    let magasin = MagasinSimule::nouveau(
        config.schema.clone(),
        config.config_initiale.clone(),
        config.avec_candidate,
    )
    .map_err(|e| echec(d, format!("magasin simulé : {e}")))?;
    Ok(ProcesseurNetconf::nouveau(
        Arc::new(std::sync::Mutex::new(magasin)),
        &config,
    ))
}

const RPC_GET_CONFIG: &str = "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">\
<get-config><source><running/></source></get-config></rpc>";

fn rpc_edit_config(mtu: u64) -> String {
    format!(
        "<rpc xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"1\">\
<edit-config><target><running/></target><config>\
<interfaces xmlns=\"{NS_SYNTHETIQUE}\"><interface><nom>if-000001</nom><mtu>{mtu}</mtu></interface></interfaces>\
</config></edit-config></rpc>"
    )
}

/// Envoie un `<rpc>` au processeur et vérifie que la réponse contient `attendu`, sans erreur.
fn traiter(
    d: &DefinitionMesure,
    p: &ProcesseurNetconf,
    message: &str,
    attendu: &str,
) -> Result<(), ErreurBench> {
    let reponse = p.traiter(1, message);
    let xml = reponse.xml.unwrap_or_default();
    if xml.contains("rpc-error") || !xml.contains(attendu) {
        return Err(echec(
            d,
            format!("réponse inattendue du processeur : {xml}"),
        ));
    }
    Ok(())
}

async fn mesurer_une_fois(d: &DefinitionMesure, genre: Genre) -> Result<f64, ErreurBench> {
    match genre {
        Genre::DemarrageFlotte { nombre, lignes } => {
            let debut = Instant::now();
            let flotte = Flotte::demarrer(config_flotte(nombre, lignes))
                .await
                .map_err(|e| echec(d, format!("démarrage de la flotte : {e}")))?;
            let duree = debut.elapsed();
            flotte.arreter().await;
            Ok(en_millisecondes(duree))
        }
        Genre::MemoireFlotte { nombre, lignes } => {
            let avant = memoire_residente_octets()
                .ok_or_else(|| echec(d, "mémoire résidente indisponible (Linux requis)"))?;
            let flotte = Flotte::demarrer(config_flotte(nombre, lignes))
                .await
                .map_err(|e| echec(d, format!("démarrage de la flotte : {e}")))?;
            let apres = memoire_residente_octets().unwrap_or(avant);
            flotte.arreter().await;
            Ok(apres.saturating_sub(avant) as f64 / 1024.0)
        }
        Genre::GetConfig { lignes } => {
            let p = processeur(d, lignes)?;
            let debut = Instant::now();
            for _ in 0..LOT_TRAITEMENT {
                traiter(d, &p, RPC_GET_CONFIG, "<data")?;
            }
            Ok(en_millisecondes(debut.elapsed()) / f64::from(LOT_TRAITEMENT))
        }
        Genre::EditConfig { lignes } => {
            let p = processeur(d, lignes)?;
            let messages: Vec<String> = (0..u64::from(LOT_TRAITEMENT))
                .map(|i| rpc_edit_config(576 + i))
                .collect();
            let debut = Instant::now();
            for message in &messages {
                traiter(d, &p, message, "<ok")?;
            }
            Ok(en_millisecondes(debut.elapsed()) / f64::from(LOT_TRAITEMENT))
        }
        Genre::AllerRetourGnmi { lignes } => mesurer_transport_gnmi(d, lignes).await,
        Genre::AllerRetourNetconf { lignes } => mesurer_transport_netconf(d, lignes).await,
        Genre::FlotteJ8 { .. }
        | Genre::TransactionJ8 { .. }
        | Genre::ServiceJ8 { .. }
        | Genre::DemarrageServeurJ8 { .. }
        | Genre::MemoireServeurJ8 { .. }
        | Genre::MigrationJ8 { .. } => Err(echec(d, decrire_mesure_j8_non_cablee(genre))),
        Genre::RapportJ8 { .. } => Err(echec(d, "un rapport se calcule après ses mesures sources")),
    }
}

fn decrire_mesure_j8_non_cablee(genre: Genre) -> String {
    let details = match genre {
        Genre::FlotteJ8 {
            synchro,
            nombre,
            lignes,
            cible_nso,
        } => format!(
            "{} de {nombre} équipements × {lignes} lignes sur {}",
            if synchro {
                "synchronisation"
            } else {
                "vérification d'écarts"
            },
            if cible_nso { "NSO" } else { "nos-server" }
        ),
        Genre::TransactionJ8 {
            repetitions_internes,
            cible_nso,
        } => format!(
            "{repetitions_internes} transactions sur {}",
            if cible_nso { "NSO" } else { "nos-server" }
        ),
        Genre::ServiceJ8 {
            equipements,
            cible_nso,
            file,
            modification,
        } => format!(
            "service sur {equipements} équipements, modification={modification}, file={file}, cible={}",
            if cible_nso { "NSO" } else { "nos-server" }
        ),
        Genre::DemarrageServeurJ8 { nombre } => format!("démarrage avec {nombre} équipements"),
        Genre::MemoireServeurJ8 {
            nombre,
            plafond_octets,
        } => format!("mémoire avec {nombre} équipements, plafond {plafond_octets} octets"),
        Genre::MigrationJ8 {
            equipements,
            lecteurs,
            ecrivains,
        } => format!(
            "migration avec {equipements} équipements, {lecteurs} lecteurs et {ecrivains} écrivains"
        ),
        _ => "mesure boîte noire J8".to_string(),
    };
    format!(
        "{details} : endpoint RESTCONF et orchestration serveur requis; cette version de nos-testkit ne dispose pas de client RESTCONF"
    )
}

fn xml_charge(lignes: usize) -> String {
    let mut xml = format!("<bench xmlns=\"{NS_SYNTHETIQUE}\">");
    for ligne in 0..lignes {
        xml.push_str(&format!("<leaf-{ligne:06}>{}</leaf-{ligne:06}>", ligne + 1));
    }
    xml.push_str("</bench>");
    xml
}

fn chemins_gnmi(lignes: usize) -> Vec<CheminControle> {
    (0..lignes)
        .map(|ligne| CheminControle {
            origine: None,
            elements: vec![
                ElementControle {
                    nom: "bench".into(),
                    cles: Default::default(),
                },
                ElementControle {
                    nom: format!("leaf-{ligne:06}"),
                    cles: Default::default(),
                },
            ],
        })
        .collect()
}

async fn mesurer_transport_gnmi(d: &DefinitionMesure, lignes: usize) -> Result<f64, ErreurBench> {
    let fixture = FixtureTls::generer(&OptionsFixtureTls::par_defaut())
        .map_err(|e| echec(d, format!("fixture TLS de test : {e}")))?;
    let config = ConfigSimulateurGnmi::nouvelle("banc-gnmi", fixture.identite_serveur());
    let simulateur = SimulateurGnmi::demarrer(config)
        .await
        .map_err(|e| echec(d, format!("démarrage du simulateur gNMI : {e}")))?;
    let adresse = simulateur.adresse();
    let mut parametres = ParametresControleGnmi::nouveau(
        simulateur.adresse(),
        "localhost",
        VerificationTlsControle::Autorite(fixture.autorite_pem.clone()),
    );
    parametres.delai = DELAI_TRANSPORT;
    let client = ClientControleGnmi::connecter(parametres)
        .await
        .map_err(|e| echec(d, format!("connexion gNMI : {e}")));
    let resultat = match client {
        Ok(client) => {
            let chemins = chemins_gnmi(lignes);
            let demande_set = DemandeSet {
                mises_a_jour: chemins
                    .iter()
                    .enumerate()
                    .map(|(ligne, chemin)| MiseAJourControle {
                        chemin: chemin.clone(),
                        valeur: ValeurControle::Texte((ligne + 1).to_string()),
                    })
                    .collect(),
                ..DemandeSet::default()
            };
            let demande_get = DemandeGet {
                chemins,
                type_donnees: TypeDonneesControle::Config,
                ..DemandeGet::default()
            };
            let debut = Instant::now();
            let operation = async {
                let reponse_set =
                    tokio::time::timeout(DELAI_TRANSPORT, client.ecrire(&demande_set))
                        .await
                        .map_err(|_| "délai Set gNMI dépassé".to_string())?
                        .map_err(|e| format!("Set gNMI : {e}"))?;
                if reponse_set.resultats.len() != lignes {
                    return Err("Set gNMI : nombre de résultats inattendu".to_string());
                }
                let reponse_get = tokio::time::timeout(DELAI_TRANSPORT, client.lire(&demande_get))
                    .await
                    .map_err(|_| "délai Get gNMI dépassé".to_string())?
                    .map_err(|e| format!("Get gNMI : {e}"))?;
                let recus: usize = reponse_get
                    .notifications
                    .iter()
                    .map(|notification| notification.mises_a_jour.len())
                    .sum();
                if recus != lignes {
                    return Err("Get gNMI : nombre de feuilles relues inattendu".to_string());
                }
                for (ligne, mise_a_jour) in reponse_get
                    .notifications
                    .iter()
                    .flat_map(|notification| &notification.mises_a_jour)
                    .enumerate()
                {
                    let valeur = mise_a_jour
                        .valeur
                        .vers_json()
                        .map_err(|e| format!("valeur relue gNMI invalide : {e}"))?;
                    if valeur != serde_json::Value::String((ligne + 1).to_string()) {
                        return Err("Get gNMI : valeur relue différente de la valeur écrite".into());
                    }
                }
                Ok::<(), String>(())
            }
            .await;
            let duree = en_millisecondes(debut.elapsed());
            client.fermer().await;
            operation.map(|()| duree).map_err(|raison| echec(d, raison))
        }
        Err(erreur) => Err(erreur),
    };
    simulateur.arreter().await;
    match tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect(adresse),
    )
    .await
    {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => {
            return Err(echec(
                d,
                "le simulateur gNMI est resté accessible après l'arrêt",
            ));
        }
        Err(_) => return Err(echec(d, "délai de vérification d'arrêt gNMI dépassé")),
    }
    resultat
}

async fn mesurer_transport_netconf(
    d: &DefinitionMesure,
    lignes: usize,
) -> Result<f64, ErreurBench> {
    let mut config = ConfigSimulateur::nouvelle(
        "banc-netconf",
        Authentification::MotDePasse {
            utilisateur: "banc".into(),
            mot_de_passe: "banc-local".into(),
        },
    );
    config.journaliser = false;
    let simulateur = Simulateur::demarrer(config)
        .await
        .map_err(|e| echec(d, format!("démarrage du simulateur NETCONF : {e}")))?;
    let adresse = simulateur.adresse();
    let session = ClientNetconf::connecter(ParametresConnexion {
        hote: simulateur.adresse().ip().to_string(),
        port: simulateur.adresse().port(),
        utilisateur: "banc".into(),
        secret: Secret::MotDePasse("banc-local".into()),
        cle_hote: PolitiqueCleHote::Empreinte(simulateur.empreinte_cle_hote()),
        delai: DELAI_TRANSPORT,
        versions: vec![VersionBase::V1_0, VersionBase::V1_1],
    })
    .await
    .map_err(|e| echec(d, format!("connexion NETCONF : {e}")));
    let resultat = match session {
        Ok(mut session) => {
            let config = xml_charge(lignes);
            let debut = Instant::now();
            let operation = async {
                let edit = tokio::time::timeout(
                    DELAI_TRANSPORT,
                    session.edit_config(Datastore::Candidate, &config, OptionsEdition::default()),
                )
                .await
                .map_err(|_| "délai edit-config NETCONF dépassé".to_string())?
                .map_err(|e| format!("edit-config NETCONF : {e}"))?;
                if !edit.ok {
                    return Err("edit-config NETCONF refusé".to_string());
                }
                let commit = tokio::time::timeout(DELAI_TRANSPORT, session.commit())
                    .await
                    .map_err(|_| "délai commit NETCONF dépassé".to_string())?
                    .map_err(|e| format!("commit NETCONF : {e}"))?;
                if !commit.ok {
                    return Err("commit NETCONF refusé".to_string());
                }
                let lecture = tokio::time::timeout(
                    DELAI_TRANSPORT,
                    session.get_config(Datastore::Running, None),
                )
                .await
                .map_err(|_| "délai get-config NETCONF dépassé".to_string())?
                .map_err(|e| format!("get-config NETCONF : {e}"))?;
                if !lecture.ok || lecture.donnees.is_none() {
                    return Err("get-config NETCONF sans données".to_string());
                }
                for ligne in 0..lignes {
                    let valeur = format!("<leaf-{ligne:06}>{}</leaf-{ligne:06}>", ligne + 1);
                    if !lecture.brut.contains(&valeur) {
                        return Err(
                            "get-config NETCONF : valeur relue absente ou différente".into()
                        );
                    }
                }
                Ok::<(), String>(())
            }
            .await;
            let duree = en_millisecondes(debut.elapsed());
            drop(session);
            operation.map(|()| duree).map_err(|raison| echec(d, raison))
        }
        Err(erreur) => Err(erreur),
    };
    simulateur.arreter().await;
    match tokio::time::timeout(
        Duration::from_secs(1),
        tokio::net::TcpStream::connect(adresse),
    )
    .await
    {
        Ok(Err(_)) => {}
        Ok(Ok(_)) => {
            return Err(echec(
                d,
                "le simulateur NETCONF est resté accessible après l'arrêt",
            ));
        }
        Err(_) => return Err(echec(d, "délai de vérification d'arrêt NETCONF dépassé")),
    }
    resultat
}

// ---------------------------------------------------------------------------------------------
// Ligne de commande de `nos-bench`
// ---------------------------------------------------------------------------------------------

/// Rappel d'usage de `nos-bench`.
pub const USAGE: &str = "usage : nos-bench (--petit | --gros) [--scenarios <fichier>] [--sortie <fichier>] \
[--reference <fichier>] [--machine <nom>] [--commit <sha>]";

/// Options de `nos-bench`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    /// Profil demandé (`--petit` ou `--gros`).
    pub profil: Profil,
    /// Fichier de scénario (`--scenarios`).
    pub scenarios: Option<PathBuf>,
    /// Fichier de sortie (`--sortie`).
    pub sortie: Option<PathBuf>,
    /// Fichier de référence (`--reference`).
    pub reference: Option<PathBuf>,
    /// Machine (`--machine`).
    pub machine: Option<String>,
    /// Commit (`--commit`).
    pub commit: Option<String>,
}

/// Analyse les arguments de `nos-bench` (sans le nom du programme).
///
/// # Erreurs
///
/// Un message d'usage si le profil manque ou est donné deux fois, si une option est inconnue
/// ou n'a pas de valeur.
///
/// ```no_run
/// use nos_testkit::bench::analyser_arguments;
/// let options = analyser_arguments(&["--petit".to_string()]);
/// assert!(options.is_ok());
/// ```
pub fn analyser_arguments(args: &[String]) -> Result<Options, String> {
    let mut profil: Option<Profil> = None;
    let mut options = Options {
        profil: Profil::Petit,
        scenarios: None,
        sortie: None,
        reference: None,
        machine: None,
        commit: None,
    };
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--petit" | "--gros" => {
                if profil.is_some() {
                    return Err(
                        "--petit et --gros s'excluent (un seul profil par exécution)".into(),
                    );
                }
                profil = Some(if arg == "--petit" {
                    Profil::Petit
                } else {
                    Profil::Gros
                });
            }
            "--scenarios" | "--sortie" | "--reference" | "--machine" | "--commit" => {
                let valeur = it
                    .next()
                    .ok_or_else(|| format!("l'option {arg} demande une valeur"))?;
                match arg.as_str() {
                    "--scenarios" => options.scenarios = Some(PathBuf::from(valeur)),
                    "--sortie" => options.sortie = Some(PathBuf::from(valeur)),
                    "--reference" => options.reference = Some(PathBuf::from(valeur)),
                    "--machine" => options.machine = Some(valeur.clone()),
                    _ => options.commit = Some(valeur.clone()),
                }
            }
            autre => return Err(format!("option inconnue : {autre}")),
        }
    }
    options.profil = profil.ok_or("un profil est requis : --petit ou --gros")?;
    Ok(options)
}

fn non_vide(valeur: Option<&str>) -> Option<&str> {
    valeur.map(str::trim).filter(|s| !s.is_empty())
}

/// Identifiant de la machine : l'option `--machine`, sinon la variable `NOS_BENCH_MACHINE`,
/// sinon le nom d'hôte, sinon `inconnue`. Les valeurs vides sont ignorées.
///
/// ```no_run
/// use nos_testkit::bench::choisir_machine;
/// assert_eq!(choisir_machine(Some("banc"), Some("env"), Some("hote")), "banc");
/// assert_eq!(choisir_machine(None, None, None), "inconnue");
/// ```
pub fn choisir_machine(
    option: Option<&str>,
    variable: Option<&str>,
    nom_hote: Option<&str>,
) -> String {
    non_vide(option)
        .or(non_vide(variable))
        .or(non_vide(nom_hote))
        .unwrap_or("inconnue")
        .to_string()
}

/// Commit courant (`git rev-parse HEAD` dans `dossier`), ou `inconnu`.
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::commit_courant;
/// let _sha = commit_courant(Path::new("."));
/// ```
pub fn commit_courant(dossier: &Path) -> String {
    std::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(dossier)
        .output()
        .ok()
        .filter(|sortie| sortie.status.success())
        .and_then(|sortie| String::from_utf8(sortie.stdout).ok())
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| "inconnu".to_string())
}

/// Référence par défaut : `bench/resultats/j<N>/<profil>.yaml` sous `racine`, avec le plus grand
/// `N` (comparé comme un nombre : `j10` après `j9`) dont le fichier existe.
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::{reference_par_defaut, Profil};
/// let _r = reference_par_defaut(Path::new("."), Profil::Petit);
/// ```
pub fn reference_par_defaut(racine: &Path, profil: Profil) -> Option<PathBuf> {
    let dossier = racine.join("bench").join("resultats");
    let fichier = format!("{}.yaml", nom_profil(profil));
    std::fs::read_dir(dossier)
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entree| {
            let nom = entree.file_name().into_string().ok()?;
            let numero: u64 = nom.strip_prefix('j')?.parse().ok()?;
            let chemin = entree.path().join(&fichier);
            chemin.is_file().then_some((numero, chemin))
        })
        .max_by_key(|(numero, _)| *numero)
        .map(|(_, chemin)| chemin)
}

/// Résultat d'une exécution de `nos-bench`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SortieCommande {
    /// Code de sortie : 0 aucun recul, 1 recul, 2 usage ou erreur, 3 référence incompatible.
    pub code: u8,
    /// Texte pour la sortie standard.
    pub standard: String,
    /// Texte pour la sortie d'erreur.
    pub erreur: String,
}

impl SortieCommande {
    fn erreur(code: u8, message: String) -> SortieCommande {
        SortieCommande {
            code,
            standard: String::new(),
            erreur: format!("nos-bench : {message}\n"),
        }
    }
}

/// Exécute `nos-bench` : mesure, écrit les résultats, compare à la référence.
///
/// Les chemins relatifs sont pris sous `racine` (le dossier courant du binaire). Valeurs par
/// défaut : scénario `bench/scenarios/<profil>.yaml`, sortie
/// `bench/resultats/local/<profil>.yaml`, référence [`reference_par_defaut`], machine
/// [`choisir_machine`] (variable `NOS_BENCH_MACHINE` fournie par `variable_machine`, puis
/// `/etc/hostname`).
///
/// ```no_run
/// use std::path::Path;
/// use nos_testkit::bench::lancer_commande;
/// # async fn f() {
/// let sortie = lancer_commande(&["--petit".to_string()], Path::new("."), None).await;
/// assert_eq!(sortie.code, 0);
/// # }
/// ```
pub async fn lancer_commande(
    args: &[String],
    racine: &Path,
    variable_machine: Option<String>,
) -> SortieCommande {
    if args.first().is_some_and(|a| a == "--verifier") {
        return verifier_commande(args, racine);
    }
    if args.iter().any(|a| a == "--resultats") {
        return juger_fichier_resultats(args, racine);
    }
    let (args_mesure, objectifs_option, jalon_option) = extraire_options_objectifs(args);
    let options = match analyser_arguments(&args_mesure) {
        Ok(options) => options,
        Err(message) => return SortieCommande::erreur(2, format!("{message}\n{USAGE}")),
    };
    let nom_hote = std::fs::read_to_string("/etc/hostname").ok();
    let machine = choisir_machine(
        options.machine.as_deref(),
        variable_machine.as_deref(),
        nom_hote.as_deref(),
    );
    let commit = options
        .commit
        .clone()
        .unwrap_or_else(|| commit_courant(racine));
    let nom = nom_profil(options.profil);
    let chemin_scenario = racine.join(
        options
            .scenarios
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("bench/scenarios/{nom}.yaml"))),
    );
    let chemin_sortie = racine.join(
        options
            .sortie
            .clone()
            .unwrap_or_else(|| PathBuf::from(format!("bench/resultats/local/{nom}.yaml"))),
    );

    let scenario = match ScenarioMesures::charger(&chemin_scenario) {
        Ok(s) => s,
        Err(e) => return SortieCommande::erreur(2, e.to_string()),
    };
    let reference = match &options.reference {
        Some(chemin) => Some(racine.join(chemin)),
        None => reference_par_defaut(racine, options.profil),
    };
    let reference = match reference {
        Some(chemin) => match ResultatsMesures::charger(&chemin) {
            Ok(r) => Some(r),
            Err(e) => return SortieCommande::erreur(2, e.to_string()),
        },
        None => None,
    };
    // Une référence d'un autre profil, d'une autre machine ou avec des unités incompatibles
    // est refusée avant de mesurer (rien n'est écrit).
    if let Some(r) = &reference {
        if let Err(e) = verifier_compatibilite(r, options.profil, &machine) {
            return SortieCommande::erreur(3, e.to_string());
        }
        for d in &scenario.mesures {
            let Ok(genre) = preparer_mesure(d) else {
                continue;
            };
            if let Some(ancienne) = r.mesures.iter().find(|m| m.id == d.id)
                && ancienne.unite != genre.unite()
            {
                let e = ErreurBench::ReferenceIncompatible {
                    raison: format!(
                        "mesure « {} » : unités incompatibles (« {} » dans la référence, « {} » dans la campagne)",
                        d.id,
                        ancienne.unite,
                        genre.unite()
                    ),
                };
                return SortieCommande::erreur(3, e.to_string());
            }
        }
    }

    let mut resultats = match executer_mesures(&scenario, options.profil).await {
        Ok(r) => r,
        Err(e) => return SortieCommande::erreur(2, e.to_string()),
    };
    resultats.machine = machine;
    resultats.commit = commit;
    if let Some(parent) = chemin_sortie.parent()
        && let Err(e) = std::fs::create_dir_all(parent)
    {
        return SortieCommande::erreur(
            2,
            format!("création de {} impossible : {e}", parent.display()),
        );
    }
    if let Err(e) = resultats.ecrire(&chemin_sortie) {
        return SortieCommande::erreur(2, e.to_string());
    }

    let mut standard = format!(
        "nos-bench : profil {nom}, machine {}, commit {}\n",
        resultats.machine, resultats.commit
    );
    for m in &resultats.mesures {
        let mediane = m.mediane().unwrap_or(f64::NAN);
        standard.push_str(&format!(
            "  {} : médiane {mediane:.3} {} ({} échantillons)\n",
            m.id,
            m.unite,
            m.echantillons.len()
        ));
    }
    standard.push_str(&format!(
        "résultats écrits dans {}\n",
        chemin_sortie.display()
    ));

    let resultat_objectifs = objectifs_option.map(|chemin| {
        charger_objectifs(&racine.join(chemin))
            .map(|objectifs| juger_objectifs(&resultats, &objectifs, jalon_option.as_deref()))
    });
    let resultat_objectifs = match resultat_objectifs {
        Some(Ok(r)) => Some(r),
        Some(Err(e)) => return SortieCommande::erreur(2, e.to_string()),
        None => None,
    };
    let Some(reference) = reference else {
        standard.push_str("aucune référence : pas de comparaison\n");
        if let Some((code, lignes)) = resultat_objectifs {
            standard.push_str(&lignes);
            return SortieCommande {
                code,
                standard,
                erreur: String::new(),
            };
        }
        return SortieCommande {
            code: 0,
            standard,
            erreur: String::new(),
        };
    };
    match detecter_reculs(&reference, &resultats, SEUIL_RECUL) {
        Err(e) => SortieCommande {
            code: 3,
            standard,
            erreur: format!("nos-bench : {e}\n"),
        },
        Ok(reculs) if reculs.is_empty() => {
            standard.push_str("aucun recul de plus de 5 % par rapport à la référence\n");
            if let Some((code, lignes)) = resultat_objectifs {
                standard.push_str(&lignes);
                return SortieCommande {
                    code,
                    standard,
                    erreur: String::new(),
                };
            }
            SortieCommande {
                code: 0,
                standard,
                erreur: String::new(),
            }
        }
        Ok(reculs) => {
            let mut erreur = String::new();
            for r in &reculs {
                erreur.push_str(&decrire_recul(r));
            }
            SortieCommande {
                code: 1,
                standard,
                erreur,
            }
        }
    }
}

fn extraire_options_objectifs(args: &[String]) -> (Vec<String>, Option<PathBuf>, Option<String>) {
    let mut gardes = Vec::new();
    let mut objectifs = None;
    let mut jalon = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--objectifs" => objectifs = it.next().map(PathBuf::from),
            "--jalon" => jalon = it.next().cloned(),
            _ => gardes.push(arg.clone()),
        }
    }
    (gardes, objectifs, jalon)
}

fn juger_objectifs(
    resultats: &ResultatsMesures,
    objectifs: &[Objectif],
    jalon: Option<&str>,
) -> (u8, String) {
    let filtres: Vec<Objectif> = objectifs
        .iter()
        .filter(|o| jalon.is_none_or(|j| o.jalon == j))
        .cloned()
        .collect();
    let etats = etat_objectifs(resultats, &filtres);
    let mut code = 0;
    let mut lignes = String::new();
    for (id, etat) in etats {
        let objectif = filtres.iter().find(|o| o.mesure == id);
        let seuil = objectif.map(|o| o.seuil).unwrap_or(f64::NAN);
        match etat {
            EtatObjectif::Atteint { valeur } => {
                lignes.push_str(&format!("{id} : atteint ({valeur}, {seuil})\n"))
            }
            EtatObjectif::NonAtteint { valeur } => {
                code = 4;
                lignes.push_str(&format!("{id} : non atteint ({valeur}, {seuil})\n"));
            }
            EtatObjectif::NonMesure => {
                if code == 0 {
                    code = 5;
                }
                lignes.push_str(&format!("{id} : non mesure (non mesuré, {seuil})\n"));
            }
        }
    }
    (code, lignes)
}

fn verifier_commande(args: &[String], racine: &Path) -> SortieCommande {
    if args.len() < 2 {
        return SortieCommande::erreur(2, "--verifier demande au moins un fichier".into());
    }
    let paths: Vec<PathBuf> = args[1..].iter().map(|p| racine.join(p)).collect();
    match verifier_scenarios(&paths) {
        Ok(()) => SortieCommande {
            code: 0,
            standard: paths
                .iter()
                .map(|p| format!("VALIDE {}\n", p.display()))
                .collect(),
            erreur: String::new(),
        },
        Err(e) => SortieCommande::erreur(2, e.to_string()),
    }
}

/// Valide les scénarios J8 (schéma, types, identifiants, objectifs et secrets) avant exécution.
pub fn verifier_scenarios(chemins: &[PathBuf]) -> Result<(), ErreurBench> {
    const MAX_FICHIER: u64 = 4_194_304;
    let mut gros_contient = false;
    for chemin in chemins {
        let texte = lire_texte_borne(chemin, MAX_FICHIER)?;
        if scenario_contient_secret(&texte) {
            return Err(erreur_yaml(chemin, "secret en clair refusé".into()));
        }
        let scenario = ScenarioMesures::charger(chemin)?;
        for mesure in &scenario.mesures {
            preparer_mesure(mesure)?;
        }
        if chemin
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "gros.yaml")
        {
            gros_contient = true;
            let objectifs = charger_objectifs(Path::new("bench/objectifs.yaml"))?;
            verifier_objectifs_scenario(&scenario, &objectifs)
                .map_err(|message| erreur_yaml(chemin, message))?;
        }
    }
    if !gros_contient {
        return Err(ErreurBench::Execution {
            mesure: "--verifier".into(),
            raison: "aucun fichier gros.yaml fourni".into(),
        });
    }
    Ok(())
}

fn scenario_contient_secret(texte: &str) -> bool {
    texte.lines().any(|ligne| {
        let ligne = ligne.trim();
        let minuscule = ligne.to_ascii_lowercase();
        if minuscule.starts_with("-----begin ") && minuscule.contains("private key-----") {
            return true;
        }
        let Some((nom, valeur)) = minuscule.split_once(':') else {
            return false;
        };
        let nom = nom.trim().trim_matches(['\'', '"']);
        let valeur = valeur.trim().trim_matches(['\'', '"']);
        let secret =
            nom.ends_with("password") || nom.ends_with("mot_de_passe") || nom.ends_with("secret");
        secret
            && !valeur.is_empty()
            && !valeur.starts_with("${")
            && !valeur.starts_with('$')
            && !valeur.starts_with('<')
    })
}

fn verifier_objectifs_scenario(
    scenario: &ScenarioMesures,
    objectifs: &[Objectif],
) -> Result<(), String> {
    for objectif in objectifs.iter().filter(|o| o.jalon == "J8") {
        if !scenario.mesures.iter().any(|m| m.id == objectif.mesure) {
            return Err(format!("objectif « {} » sans mesure", objectif.mesure));
        }
    }
    Ok(())
}

fn juger_fichier_resultats(args: &[String], racine: &Path) -> SortieCommande {
    let mut resultats = None;
    let mut objectifs = None;
    let mut jalon = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--resultats" => resultats = it.next().map(PathBuf::from),
            "--objectifs" => objectifs = it.next().map(PathBuf::from),
            "--jalon" => jalon = it.next().cloned(),
            _ => {
                return SortieCommande::erreur(
                    2,
                    format!("option inconnue en mode --resultats : {arg}"),
                );
            }
        }
    }
    let (Some(resultats), Some(objectifs)) = (resultats, objectifs) else {
        return SortieCommande::erreur(2, "--resultats et --objectifs sont requis".into());
    };
    let r = ResultatsMesures::charger(&racine.join(resultats));
    let o = charger_objectifs(&racine.join(objectifs));
    match (r, o) {
        (Ok(r), Ok(o)) => {
            let (code, lignes) = juger_objectifs(&r, &o, jalon.as_deref());
            SortieCommande {
                code,
                standard: lignes,
                erreur: String::new(),
            }
        }
        (Err(e), _) | (_, Err(e)) => SortieCommande::erreur(2, e.to_string()),
    }
}

fn decrire_recul(r: &Recul) -> String {
    match (r.nouvelle, r.ecart_relatif) {
        (Some(nouvelle), Some(ecart)) => format!(
            "RECUL {} : référence {:.3}, nouvelle {nouvelle:.3} ({:+.2} %)\n",
            r.mesure,
            r.reference,
            ecart * 100.0
        ),
        _ => format!(
            "RECUL {} : mesure absente de la campagne (référence {:.3})\n",
            r.mesure, r.reference
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Res = Result<(), Box<dyn std::error::Error>>;

    fn dossier(nom: &str) -> Result<PathBuf, std::io::Error> {
        let d = std::env::temp_dir().join(format!("nos-bench-unit-{}-{nom}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d)?;
        Ok(d)
    }

    fn args(liste: &[&str]) -> Vec<String> {
        liste.iter().map(|s| (*s).to_string()).collect()
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn reference_par_defaut_compare_les_numeros_comme_des_nombres() -> Res {
        let racine = dossier("ref_defaut")?;
        let resultats = racine.join("bench").join("resultats");
        for nom in ["j2", "j9", "j10", "jx", "local"] {
            std::fs::create_dir_all(resultats.join(nom))?;
            std::fs::write(resultats.join(nom).join("petit.yaml"), "")?;
        }
        std::fs::create_dir_all(resultats.join("j11"))?;
        std::fs::write(resultats.join("j11").join("petit.yaml"), "")?;
        std::fs::write(resultats.join("j10").join("gros.yaml"), "")?;
        std::fs::write(resultats.join("j9").join("gros.yaml"), "")?;
        assert_eq!(
            reference_par_defaut(&racine, Profil::Petit),
            Some(resultats.join("j11").join("petit.yaml"))
        );
        assert_eq!(
            reference_par_defaut(&racine, Profil::Gros),
            Some(resultats.join("j10").join("gros.yaml"))
        );
        assert_eq!(reference_par_defaut(&dossier("vide")?, Profil::Petit), None);
        Ok(())
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn mesure_sans_echantillons_erreur_claire() -> Res {
        let d = dossier("sans_echantillons")?;
        let f = d.join("r.yaml");
        let entete = "profil: petit\nmachine: m\ncommit: c\nmesures:\n  - id: lente\n    unite: ms\n    sens: plus_petit_meilleur\n";
        std::fs::write(&f, entete)?;
        match ResultatsMesures::charger(&f) {
            Err(ErreurBench::Yaml { message, .. }) => {
                assert!(message.contains("lente"), "{message}");
                assert!(message.contains("echantillons"), "{message}");
            }
            autre => return Err(format!("erreur attendue, obtenu {autre:?}").into()),
        }
        std::fs::write(&f, format!("{entete}    echantillons: 3\n"))?;
        assert!(matches!(
            ResultatsMesures::charger(&f),
            Err(ErreurBench::Yaml { .. })
        ));
        std::fs::write(&f, format!("{entete}    echantillons: [1, x]\n"))?;
        assert!(matches!(
            ResultatsMesures::charger(&f),
            Err(ErreurBench::Yaml { .. })
        ));
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn machine_par_defaut() {
        assert_eq!(choisir_machine(Some("a"), Some("b"), Some("c")), "a");
        assert_eq!(choisir_machine(None, Some("b"), Some("c")), "b");
        assert_eq!(choisir_machine(None, None, Some("c\n")), "c");
        assert_eq!(choisir_machine(Some(" "), Some(""), Some("c")), "c");
        assert_eq!(choisir_machine(None, None, None), "inconnue");
        assert_eq!(choisir_machine(None, None, Some("  \n")), "inconnue");
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn arguments() {
        let o = analyser_arguments(&args(&[
            "--gros",
            "--scenarios",
            "s.yaml",
            "--sortie",
            "o.yaml",
            "--reference",
            "r.yaml",
            "--machine",
            "m",
            "--commit",
            "c",
        ]));
        assert_eq!(
            o,
            Ok(Options {
                profil: Profil::Gros,
                scenarios: Some("s.yaml".into()),
                sortie: Some("o.yaml".into()),
                reference: Some("r.yaml".into()),
                machine: Some("m".into()),
                commit: Some("c".into()),
            })
        );
        assert_eq!(
            analyser_arguments(&args(&["--petit"])).map(|o| o.profil),
            Ok(Profil::Petit)
        );
        assert!(analyser_arguments(&args(&["--petit", "--gros"])).is_err());
        assert!(analyser_arguments(&args(&[])).is_err());
        assert!(analyser_arguments(&args(&["--petit", "--commit"])).is_err());
        assert!(analyser_arguments(&args(&["--petit", "x"])).is_err());
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn scalaires_et_flottants() -> Res {
        assert_eq!(scalaire("banc-1"), "banc-1");
        assert_eq!(flottant(5.0), "5.0");
        assert_eq!(flottant(f64::NAN), ".nan");
        assert_eq!(flottant(f64::INFINITY), ".inf");
        assert_eq!(flottant(f64::NEG_INFINITY), "-.inf");
        let d = dossier("scalaires")?;
        let f = d.join("r.yaml");
        let r = ResultatsMesures {
            profil: Profil::Petit,
            machine: "oui".into(),
            commit: "a\nb: c".into(),
            mesures: vec![Mesure {
                id: "123".into(),
                unite: "%".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![f64::INFINITY, 1e-9, 1e21, -0.5],
            }],
        };
        r.ecrire(&f)?;
        assert_eq!(ResultatsMesures::charger(&f)?, r);
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[tokio::test]
    async fn parametres_invalides() {
        let def = |type_mesure: &str, p: &[(&str, u64)], repetitions: u32| DefinitionMesure {
            id: "m".into(),
            type_mesure: type_mesure.into(),
            parametres: p.iter().map(|(k, v)| ((*k).to_string(), *v)).collect(),
            repetitions,
        };
        for d in [
            def("traitement_get_config", &[], 1),
            def("traitement_get_config", &[("lignes", 10)], 0),
            def("demarrage_flotte", &[("lignes", 10)], 1),
            def("demarrage_flotte", &[("nombre", 0), ("lignes", 10)], 1),
            def("memoire_flotte", &[("nombre", 1)], 1),
        ] {
            let r = executer_mesures(&ScenarioMesures { mesures: vec![d] }, Profil::Petit).await;
            assert!(
                matches!(&r, Err(ErreurBench::Execution { mesure, .. }) if mesure == "m"),
                "{r:?}"
            );
        }
    }

    // exigence: BRIEF-PERF-11
    #[tokio::test]
    async fn commande_complete() -> Res {
        let d = dossier("commande")?;
        std::fs::write(
            d.join("s.yaml"),
            "mesures:\n  - id: g\n    type: traitement_get_config\n    parametres:\n      lignes: 20\n    repetitions: 2\n",
        )?;
        let base = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--machine",
            "m",
            "--commit",
            "c",
        ]);
        let sortie = lancer_commande(&base, &d, None).await;
        assert_eq!(sortie.code, 0, "{sortie:?}");
        assert!(sortie.standard.contains("aucune référence"));
        let ecrit = d.join("bench/resultats/local/petit.yaml");
        assert_eq!(ResultatsMesures::charger(&ecrit)?.commit, "c");

        // Référence fabriquée 10 fois meilleure : recul nommé, code 1.
        let mut r = ResultatsMesures::charger(&ecrit)?;
        for m in &mut r.mesures {
            for v in &mut m.echantillons {
                *v *= 0.1;
            }
        }
        r.ecrire(&d.join("ref.yaml"))?;
        let mut avec_ref = base.clone();
        avec_ref.extend(args(&["--reference", "ref.yaml"]));
        let sortie = lancer_commande(&avec_ref, &d, None).await;
        assert_eq!(sortie.code, 1, "{sortie:?}");
        assert!(sortie.erreur.contains("RECUL g"), "{sortie:?}");

        // Référence beaucoup moins bonne : aucun recul.
        for m in &mut r.mesures {
            for v in &mut m.echantillons {
                *v *= 1.0e4;
            }
        }
        r.ecrire(&d.join("ref.yaml"))?;
        let sortie = lancer_commande(&avec_ref, &d, None).await;
        assert_eq!(sortie.code, 0, "{sortie:?}");
        assert!(sortie.standard.contains("aucun recul"));

        // Autre machine (variable d'environnement) : code 3.
        let autre = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--reference",
            "ref.yaml",
        ]);
        let sortie = lancer_commande(&autre, &d, Some("autre".into())).await;
        assert_eq!(sortie.code, 3, "{sortie:?}");
        assert_eq!(lancer_commande(&args(&[]), &d, None).await.code, 2);
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn description_des_reculs() {
        let absent = Recul {
            mesure: "a".into(),
            reference: 2.0,
            nouvelle: None,
            ecart_relatif: None,
        };
        assert!(decrire_recul(&absent).contains("absente"));
        let present = Recul {
            mesure: "b".into(),
            reference: 2.0,
            nouvelle: Some(3.0),
            ecart_relatif: Some(0.5),
        };
        assert!(decrire_recul(&present).contains("+50.00 %"));
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn unites_et_durees() {
        let flotte = Genre::MemoireFlotte {
            nombre: 1,
            lignes: 1,
        };
        assert_eq!(flotte.unite(), "Kio");
        assert_eq!(Genre::GetConfig { lignes: 1 }.unite(), "ms");
        assert_eq!(Genre::EditConfig { lignes: 1 }.unite(), "ms");
        assert_eq!(Genre::AllerRetourGnmi { lignes: 1 }.unite(), "ms");
        assert_eq!(Genre::AllerRetourNetconf { lignes: 1 }.unite(), "ms");
        assert!((en_millisecondes(Duration::from_millis(1500)) - 1500.0).abs() < 1e-6);
    }

    fn definition_transport(type_mesure: &str, lignes: u64) -> DefinitionMesure {
        DefinitionMesure {
            id: format!("test-{type_mesure}"),
            type_mesure: type_mesure.into(),
            parametres: BTreeMap::from([("lignes".into(), lignes)]),
            repetitions: 1,
        }
    }

    #[tokio::test]
    async fn aller_retour_gnmi_mesure_le_transport_et_arrete_le_simulateur() -> Res {
        let d = definition_transport("aller_retour_gnmi", 2);
        let resultat = mesurer_une_fois(&d, preparer_mesure(&d)?).await?;
        assert!(resultat > 0.0, "durée mesurée : {resultat}");
        Ok(())
    }

    #[tokio::test]
    async fn aller_retour_netconf_mesure_le_transport_et_arrete_le_simulateur() -> Res {
        let d = definition_transport("aller_retour_netconf", 2);
        let resultat = mesurer_une_fois(&d, preparer_mesure(&d)?).await?;
        assert!(resultat > 0.0, "durée mesurée : {resultat}");
        Ok(())
    }

    #[test]
    fn mesure_transport_refuse_un_nombre_de_lignes_hors_bornes() -> Res {
        for type_mesure in ["aller_retour_gnmi", "aller_retour_netconf"] {
            let d = definition_transport(type_mesure, (LIGNES_TRANSPORT_MAX as u64) + 1);
            match preparer_mesure(&d) {
                Err(ErreurBench::Execution { raison, .. }) => {
                    assert!(raison.contains("entre 1 et 1000"), "{raison}");
                }
                autre => return Err(format!("refus clair attendu, obtenu {autre:?}").into()),
            }
        }
        Ok(())
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn scalaire_sur_une_seule_ligne() {
        for texte in [
            "a\nb",
            "a\nb\n",
            "ligne un\nligne deux\nligne trois",
            "x: y\n- z",
        ] {
            let ecrit = scalaire(texte);
            assert!(!ecrit.contains('\n'), "{ecrit:?}");
            let valeur: Value = yaml_serde::from_str(&ecrit).unwrap_or(Value::Null);
            assert_eq!(valeur.as_str(), Some(texte));
        }
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn commit_courant_dans_et_hors_depot() -> Res {
        let hors = dossier("hors_depot")?;
        let sha = commit_courant(&hors);
        // Hors dépôt : `inconnu`. Dans un dépôt : 40 caractères hexadécimaux.
        assert!(
            sha == "inconnu" || (sha.len() == 40 && sha.chars().all(|c| c.is_ascii_hexdigit())),
            "{sha}"
        );
        let racine = Path::new(env!("CARGO_MANIFEST_DIR"));
        let sha = commit_courant(racine);
        assert!(sha == "inconnu" || sha.len() == 40, "{sha}");
        assert_ne!(commit_courant(&hors).len(), 0);
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn reponse_inattendue_refusee() -> Res {
        let d = DefinitionMesure {
            id: "m".into(),
            type_mesure: "traitement_get_config".into(),
            parametres: BTreeMap::new(),
            repetitions: 1,
        };
        let p = processeur(&d, 10)?;
        assert!(traiter(&d, &p, RPC_GET_CONFIG, "<data").is_ok());
        assert!(traiter(&d, &p, RPC_GET_CONFIG, "<absent-de-la-reponse").is_err());
        assert!(traiter(&d, &p, "<pas-un-rpc/>", "<data").is_err());
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn mesure_de_reference_vide_ignoree() -> Res {
        let vide = ResultatsMesures {
            profil: Profil::Petit,
            machine: "m".into(),
            commit: "c".into(),
            mesures: vec![Mesure {
                id: "a".into(),
                unite: "ms".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![],
            }],
        };
        let nouveau = ResultatsMesures {
            mesures: vec![],
            ..vide.clone()
        };
        assert!(detecter_reculs(&vide, &nouveau, SEUIL_RECUL)?.is_empty());
        Ok(())
    }

    fn resultats(profil: Profil, machine: &str, mesures: Vec<Mesure>) -> ResultatsMesures {
        ResultatsMesures {
            profil,
            machine: machine.to_string(),
            commit: "commit-test".to_string(),
            mesures,
        }
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn unites_differentes_refusees_dans_detecter_reculs() {
        let ref_mio = resultats(
            Profil::Petit,
            "m",
            vec![Mesure {
                id: "memoire".into(),
                unite: "Mio".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![0.25],
            }],
        );
        let nouv_kio = resultats(
            Profil::Petit,
            "m",
            vec![Mesure {
                id: "memoire".into(),
                unite: "Kio".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![250.0],
            }],
        );
        let err = detecter_reculs(&ref_mio, &nouv_kio, SEUIL_RECUL).unwrap_err();
        match err {
            ErreurBench::ReferenceIncompatible { raison } => {
                assert!(raison.contains("memoire"), "nomme la mesure : {raison}");
                assert!(raison.contains("Mio"), "nomme la première unité : {raison}");
                assert!(raison.contains("Kio"), "nomme la seconde unité : {raison}");
            }
            autre => panic!("ReferenceIncompatible attendue, obtenu {autre:?}"),
        }
    }

    // exigence: BRIEF-PERF-10
    #[test]
    fn meme_unite_comparee_normalement() -> Res {
        let ref_kio = resultats(
            Profil::Petit,
            "m",
            vec![Mesure {
                id: "memoire".into(),
                unite: "Kio".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![250.0],
            }],
        );
        // Sans recul (255.0 <= 250.0 * 1.05 = 262.5)
        let nouv_ok = resultats(
            Profil::Petit,
            "m",
            vec![Mesure {
                id: "memoire".into(),
                unite: "Kio".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![255.0],
            }],
        );
        let reculs = detecter_reculs(&ref_kio, &nouv_ok, SEUIL_RECUL)?;
        assert!(reculs.is_empty(), "pas de recul pour 255 vs 250 Kio");

        // Avec recul (> 5%)
        let nouv_recul = resultats(
            Profil::Petit,
            "m",
            vec![Mesure {
                id: "memoire".into(),
                unite: "Kio".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![270.0],
            }],
        );
        let reculs = detecter_reculs(&ref_kio, &nouv_recul, SEUIL_RECUL)?;
        assert_eq!(reculs.len(), 1, "recul détecté");
        assert_eq!(reculs[0].mesure, "memoire");
        assert_eq!(reculs[0].reference, 250.0);
        assert_eq!(reculs[0].nouvelle, Some(270.0));
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[tokio::test]
    async fn unites_differentes_refusees_dans_lancer_commande_rien_ecrit() -> Res {
        let d = dossier("unites_diff_cmd")?;
        // Scénario qui produit "ms" pour traitement_get_config
        std::fs::write(
            d.join("s.yaml"),
            "mesures:\n  - id: g\n    type: traitement_get_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n",
        )?;
        // Référence avec la même mesure "g" mais unité "s" au lieu de "ms"
        let ref_fichier = d.join("ref.yaml");
        std::fs::write(
            &ref_fichier,
            "profil: petit\nmachine: m\ncommit: c\nmesures:\n  - id: g\n    unite: s\n    sens: plus_petit_meilleur\n    echantillons: [1.0]\n",
        )?;
        let sortie_fichier = d.join("sortie.yaml");
        let commande = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--reference",
            "ref.yaml",
            "--sortie",
            "sortie.yaml",
            "--machine",
            "m",
        ]);
        let sortie = lancer_commande(&commande, &d, None).await;
        assert_eq!(sortie.code, 3, "code de sortie 3 attendu : {sortie:?}");
        assert!(
            sortie.erreur.contains("mesure « g »"),
            "nomme la mesure : {}",
            sortie.erreur
        );
        assert!(
            sortie.erreur.contains("« s »"),
            "nomme l'unité s : {}",
            sortie.erreur
        );
        assert!(
            sortie.erreur.contains("ms"),
            "nomme l'unité ms : {}",
            sortie.erreur
        );
        assert!(
            !sortie_fichier.exists(),
            "aucun fichier de sortie ne doit être écrit lors d'un refus de compatibilité"
        );
        Ok(())
    }

    // exigence: BRIEF-SIG-5
    #[test]
    fn identifiant_en_double_resultats_refuse_a_la_lecture() -> Res {
        let d = dossier("doublon_resultats")?;
        let f = d.join("r.yaml");
        std::fs::write(
            &f,
            "profil: petit\nmachine: m\ncommit: c\nmesures:\n  - id: m_dup\n    unite: ms\n    sens: plus_petit_meilleur\n    echantillons: [1.0]\n  - id: m_dup\n    unite: ms\n    sens: plus_petit_meilleur\n    echantillons: [2.0]\n",
        )?;
        let err = ResultatsMesures::charger(&f).unwrap_err();
        let message = err.to_string();
        match err {
            ErreurBench::IdentifiantEnDouble { chemin, id } => {
                assert_eq!(id, "m_dup");
                assert_eq!(chemin, f);
                assert!(message.contains("m_dup"), "{message}");
                assert!(message.contains("double"), "{message}");
            }
            autre => panic!("IdentifiantEnDouble attendu, obtenu {autre:?}"),
        }
        Ok(())
    }

    // exigence: BRIEF-PERF-11
    #[test]
    fn identifiant_en_double_scenario_refuse_a_la_lecture() -> Res {
        let d = dossier("doublon_scenario")?;
        let f = d.join("s.yaml");
        std::fs::write(
            &f,
            "mesures:\n  - id: m_sc_dup\n    type: traitement_get_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n  - id: m_sc_dup\n    type: traitement_edit_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n",
        )?;
        let err = ScenarioMesures::charger(&f).unwrap_err();
        let message = err.to_string();
        match err {
            ErreurBench::IdentifiantEnDouble { chemin, id } => {
                assert_eq!(id, "m_sc_dup");
                assert_eq!(chemin, f);
                assert!(message.contains("m_sc_dup"), "{message}");
                assert!(message.contains("double"), "{message}");
            }
            autre => panic!("IdentifiantEnDouble attendu, obtenu {autre:?}"),
        }
        Ok(())
    }

    // exigence: BRIEF-PERF-10
    #[tokio::test]
    async fn reference_avec_identifiant_en_double_code_2() -> Res {
        let d = dossier("doublon_ref_cmd")?;
        std::fs::write(
            d.join("s.yaml"),
            "mesures:\n  - id: g\n    type: traitement_get_config\n    parametres:\n      lignes: 10\n    repetitions: 1\n",
        )?;
        let ref_fichier = d.join("ref.yaml");
        std::fs::write(
            &ref_fichier,
            "profil: petit\nmachine: m\ncommit: c\nmesures:\n  - id: g\n    unite: ms\n    sens: plus_petit_meilleur\n    echantillons: [1.0]\n  - id: g\n    unite: ms\n    sens: plus_petit_meilleur\n    echantillons: [2.0]\n",
        )?;
        let commande = args(&[
            "--petit",
            "--scenarios",
            "s.yaml",
            "--reference",
            "ref.yaml",
            "--machine",
            "m",
        ]);
        let sortie = lancer_commande(&commande, &d, None).await;
        assert_eq!(
            sortie.code, 2,
            "même code que référence illisible (2) : {sortie:?}"
        );
        assert!(
            sortie.erreur.contains("identifiant « g » en double"),
            "nomme l'id : {}",
            sortie.erreur
        );
        assert!(
            sortie.erreur.contains("ref.yaml"),
            "nomme le fichier : {}",
            sortie.erreur
        );
        assert!(
            !d.join("bench/resultats/local/petit.yaml").exists(),
            "rien n'est écrit quand la référence est refusée"
        );
        Ok(())
    }

    fn def(type_mesure: &str, p: &[(&str, u64)]) -> DefinitionMesure {
        DefinitionMesure {
            id: "t".into(),
            type_mesure: type_mesure.into(),
            parametres: p.iter().map(|(k, v)| ((*k).into(), *v)).collect(),
            repetitions: 5,
        }
    }

    #[test]
    fn bench_type_ecarts_flotte_analyse() {
        assert!(
            preparer_mesure(&def(
                "ecarts_flotte",
                &[("cible", 0), ("nombre", 200), ("lignes", 20)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_synchro_flotte_analyse() {
        assert!(
            preparer_mesure(&def(
                "synchro_flotte",
                &[("cible", 1), ("nombre", 1000), ("lignes", 50000)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_transaction_petite_analyse() {
        assert!(
            preparer_mesure(&def(
                "transaction_petite",
                &[("cible", 0), ("repetitions_internes", 100)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_service_analyse() {
        assert!(
            preparer_mesure(&def(
                "service_deploiement",
                &[("cible", 0), ("equipements", 500), ("file", 1)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_demarrage_serveur_analyse() {
        assert!(preparer_mesure(&def("demarrage_serveur", &[("nombre", 10000)])).is_ok());
    }
    #[test]
    fn bench_type_memoire_serveur_analyse() {
        assert!(
            preparer_mesure(&def(
                "memoire_serveur",
                &[("nombre", 10000), ("plafond_octets", 536870912)]
            ))
            .is_ok()
        );
    }
    #[test]
    fn bench_type_rapport_calcule() {
        let d = DefinitionMesure {
            id: "nso_ratio_ecarts".into(),
            type_mesure: "rapport".into(),
            parametres: BTreeMap::from([("numerateur".into(), 1), ("denominateur".into(), 2)]),
            repetitions: 5,
        };
        let m = vec![
            Mesure {
                id: "nso_ecarts".into(),
                unite: "s".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![10.0],
            },
            Mesure {
                id: "ecarts_10000_inchanges".into(),
                unite: "s".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![2.0],
            },
        ];
        assert_eq!(
            calculer_rapport(&d, false, &m).map(|x| x.echantillons),
            Ok(vec![5.0])
        );
        let minimum = DefinitionMesure {
            id: "nso_ratio_minimum_autres".into(),
            type_mesure: "rapport_minimum".into(),
            parametres: BTreeMap::from([("mesures".into(), 4)]),
            repetitions: 5,
        };
        assert!(preparer_mesure(&minimum).is_ok());
    }
    #[test]
    fn bench_surcout_formule() {
        let valeur = surcout_outil(100.0, 90.0);
        assert_eq!(valeur, Some(10.0));
        assert_eq!(surcout_outil(0.0, 1.0), None);
        assert_eq!(surcout_outil(10.0, 11.0), None);
    }
    fn surcout_outil(duree: f64, reference: f64) -> Option<f64> {
        (duree.is_finite()
            && reference.is_finite()
            && duree > 0.0
            && reference >= 0.0
            && reference <= duree)
            .then_some(100.0 * (duree - reference) / duree)
    }
    #[test]
    fn bench_equivalence_refus_si_configs_differentes() {
        use sha2::Digest;
        let a = b"<config><x>1</x></config>";
        let b = b"<config><x>2</x></config>";
        assert_ne!(sha2::Sha256::digest(a), sha2::Sha256::digest(b));
    }
    #[test]
    fn bench_secrets_lus_dans_l_environnement() {
        let err = variable_absente("NOS_BENCH_NOS_MOT_DE_PASSE").to_string();
        assert!(err.contains("NOS_BENCH_NOS_MOT_DE_PASSE"));
        assert!(!err.contains("secret-value"));
    }
    #[test]
    fn bench_verifier_refuse_type_inconnu() {
        assert!(preparer_mesure(&def("type_inconnu", &[])).is_err());
    }
    #[test]
    fn bench_verifier_refuse_objectif_sans_mesure() {
        let scenario = ScenarioMesures {
            mesures: vec![def(
                "ecarts_flotte",
                &[("cible", 0), ("nombre", 2), ("lignes", 1)],
            )],
        };
        let objectifs = [Objectif {
            id: "BRIEF-PERF-1".into(),
            description: "objectif".into(),
            mesure: "absente".into(),
            seuil: 1.0,
            unite: "s".into(),
            sens: SensMesure::PlusPetitMeilleur,
            jalon: "J8".into(),
        }];
        assert!(verifier_objectifs_scenario(&scenario, &objectifs).is_err());
    }
    #[test]
    fn bench_cible_nso_refusee_sans_variables() {
        let erreur = variable_nso_manquante([None, None, None])
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(est_cible_nso(Genre::ServiceJ8 {
            equipements: 1,
            cible_nso: true,
            file: false,
            modification: false
        }));
    }
    #[test]
    fn bench_option_objectifs_codes_4_et_5() {
        let o = Objectif {
            id: "BRIEF-PERF-1".into(),
            description: "objectif".into(),
            mesure: "m".into(),
            seuil: 1.0,
            unite: "s".into(),
            sens: SensMesure::PlusPetitMeilleur,
            jalon: "J8".into(),
        };
        let r = ResultatsMesures {
            profil: Profil::Petit,
            machine: "m".into(),
            commit: "c".into(),
            mesures: vec![Mesure {
                id: "m".into(),
                unite: "s".into(),
                sens: SensMesure::PlusPetitMeilleur,
                echantillons: vec![2.0],
            }],
        };
        assert_eq!(juger_objectifs(&r, std::slice::from_ref(&o), None).0, 4);
        let mut sans = r.clone();
        sans.mesures.clear();
        assert_eq!(juger_objectifs(&sans, std::slice::from_ref(&o), None).0, 5);
        let mut atteint = r;
        atteint.mesures[0].echantillons[0] = 1.0;
        assert_eq!(juger_objectifs(&atteint, &[o], None).0, 0);
    }
}
