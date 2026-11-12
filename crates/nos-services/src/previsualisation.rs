//! Prévisualisation d'un plan de service (contrat de WP302, corps de WP317) : `dry-run` identique à
//! l'application (`BRIEF-SIG-1`).
//!
//! Aucune fonction d'ici ne recalcule un plan : elles **mettent en forme** un `PlanService` (et, pour
//! `Natif`, le `PlanTransaction` de `nos-txn`). Formats exacts : proposition §6.
//!
//! Les valeurs sont rendues telles quelles ; le masquage des types sensibles est du ressort de J6.

use std::fmt;
use std::str::FromStr;

use nos_data::arbre::{Position, VueNoeud};
use nos_data::chemin::Predicat;
use nos_data::codec_xml::{OptionsEncodage, encoder_edition_xml};
use nos_data::diff::GenreChangement;
use nos_data::fusion::{Edition, GenreOperation, Insertion, Suppression};
use nos_txn::transaction::{PlanEquipement, PlanTransaction};

use crate::cycle::PlanService;
use crate::erreurs::ErreurService;
use crate::memoire::ModificationInstance;
use crate::template::evaluation::FournisseurSchemas;

/// Format d'une prévisualisation (`--format`). `FromStr` : `natif`, `xml`, `diff` (minuscules
/// seulement ; sinon erreur qui nomme la valeur et les trois choix).
///
/// ```no_run
/// use nos_services::previsualisation::FormatPrevisualisation;
///
/// assert_eq!("diff".parse::<FormatPrevisualisation>().ok(), Some(FormatPrevisualisation::Diff));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatPrevisualisation {
    /// Les octets exacts de `Plan::charge` de chaque équipement (opérations dans la langue de
    /// l'équipement, `NSO-TXN-DRYRUN-03`).
    Natif,
    /// Arbre XML des éditions nettes par équipement, encodé avec `Suppression::Delete` (et non les
    /// réglages propres à l'équipement).
    Xml,
    /// Lignes `-` / `+` par équipement, comme `Plan::resume`.
    Diff,
}

impl fmt::Display for FormatPrevisualisation {
    /// `natif`, `xml` ou `diff` (fonction écrite : `FormatIndisponible` s'en sert).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FormatPrevisualisation::Natif => "natif",
            FormatPrevisualisation::Xml => "xml",
            FormatPrevisualisation::Diff => "diff",
        })
    }
}

impl FromStr for FormatPrevisualisation {
    type Err = String;

    /// Voir le type.
    fn from_str(texte: &str) -> Result<FormatPrevisualisation, String> {
        match texte {
            "natif" => Ok(FormatPrevisualisation::Natif),
            "xml" => Ok(FormatPrevisualisation::Xml),
            "diff" => Ok(FormatPrevisualisation::Diff),
            _ => Err(format!(
                "format « {texte} » inconnu ; choix : natif, xml, diff"
            )),
        }
    }
}

/// Format de `get-modifications` (`--format`) : `cli` (accolades) ou `xml` (un `edit-config` par
/// équipement). `FromStr` : `cli`, `xml`.
///
/// ```no_run
/// use nos_services::previsualisation::FormatModifications;
///
/// assert_eq!("cli".parse::<FormatModifications>().ok(), Some(FormatModifications::Cli));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatModifications {
    /// Accolades, à la manière de la CLI de NSO.
    Cli,
    /// `edit-config` NETCONF.
    Xml,
}

impl fmt::Display for FormatModifications {
    /// `cli` ou `xml` (fonction écrite).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FormatModifications::Cli => "cli",
            FormatModifications::Xml => "xml",
        })
    }
}

impl FromStr for FormatModifications {
    type Err = String;

    /// Voir le type.
    fn from_str(texte: &str) -> Result<FormatModifications, String> {
        match texte {
            "cli" => Ok(FormatModifications::Cli),
            "xml" => Ok(FormatModifications::Xml),
            _ => Err(format!("format « {texte} » inconnu ; choix : cli, xml")),
        }
    }
}

/// Options de prévisualisation.
///
/// ```
/// use nos_services::previsualisation::OptionsPrevisualisation;
///
/// assert!(!OptionsPrevisualisation::default().avec_meta_donnees);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OptionsPrevisualisation {
    /// Ajoute compteurs et pointeurs arrière (`NSO-SERVICE-REFCOUNT-06`, `NSO-TXN-DRYRUN-07`) au
    /// format `Diff`.
    pub avec_meta_donnees: bool,
}

/// Met en forme un plan de service. `plan_transaction` : le plan de `nos-txn` rendu par
/// `CycleServices::planifier` pour **ce** plan ; il est obligatoire pour `Natif` quand le plan n'est pas
/// vide.
///
/// # Erreurs
///
/// `FormatIndisponible { format: Natif }` si `plan_transaction` est absent ou si une charge native
/// n'est pas en UTF-8. Une différence d'équipements entre les plans rend `Donnees` avec la cause
/// d'incohérence dans son message ; `Donnees` signale aussi une édition XML invalide. Le format
/// `Diff` compare les valeurs brutes, sans normalisation des valeurs par défaut. Les métadonnées des
/// instances supprimées ne sont pas disponibles : `PlanService` n'expose que `memoire_apres`, où ces
/// instances ont déjà été retirées.
///
/// ```no_run
/// use nos_services::previsualisation::*;
///
/// # fn exemple(plan: &nos_services::cycle::PlanService) -> Result<(), nos_services::erreurs::ErreurService> {
/// let texte = previsualiser(plan, None, FormatPrevisualisation::Diff, &OptionsPrevisualisation::default())?;
/// print!("{texte}");
/// # Ok(()) }
/// ```
pub fn previsualiser(
    plan: &PlanService,
    plan_transaction: Option<&PlanTransaction>,
    format: FormatPrevisualisation,
    options: &OptionsPrevisualisation,
) -> Result<String, ErreurService> {
    let equipements = plan.equipements_touches();
    let plans_transaction: std::collections::BTreeMap<String, &PlanEquipement> = plan_transaction
        .into_iter()
        .flat_map(|transaction| transaction.equipements.iter())
        .map(|equipement| (equipement.sequence.equipement.to_string(), equipement))
        .collect();
    if let Some(transaction) = plan_transaction {
        let equipements_transaction = transaction
            .equipements
            .iter()
            .map(|equipement| equipement.sequence.equipement.to_string())
            .collect::<std::collections::BTreeSet<_>>();
        if equipements_transaction != equipements {
            return Err(incoherence_plans(
                "les équipements diffèrent entre PlanService et PlanTransaction",
            ));
        }
    }
    let metadonnees = if format == FormatPrevisualisation::Diff && options.avec_meta_donnees {
        Some(construire_metadonnees(plan)?)
    } else {
        None
    };
    let mut sortie = String::new();
    if equipements.is_empty() {
        sortie.push_str(match format {
            FormatPrevisualisation::Xml => "<plan-service/>\n",
            FormatPrevisualisation::Natif | FormatPrevisualisation::Diff => "aucun changement\n",
        });
    } else {
        match format {
            FormatPrevisualisation::Natif => {
                if plan_transaction.is_none() {
                    return Err(ErreurService::FormatIndisponible { format });
                }
                let tous_vides = plans_transaction.values().all(|e| e.plan.est_vide());
                if tous_vides {
                    sortie.push_str("aucun changement\n");
                }
                for nom in &equipements {
                    let Some(equipement) = plans_transaction.get(nom).copied() else {
                        return Err(ErreurService::Donnees(Box::new(
                            nos_data::erreurs::ErreurDonnees::GenreIncompatible {
                                chemin: nos_data::chemin::CheminDonnees::racine(),
                                raison: format!(
                                    "incohérence de plan : l'équipement {nom} manque dans PlanTransaction"
                                ),
                            },
                        )));
                    };
                    if equipement.plan.est_vide() {
                        continue;
                    }
                    let charge = std::str::from_utf8(&equipement.plan.charge)
                        .map_err(|_| ErreurService::FormatIndisponible { format })?;
                    sortie.push_str(&format!("équipement : {nom}\n{charge}\n"));
                }
            }
            FormatPrevisualisation::Diff => {
                let mut sections = Vec::new();
                for nom in &equipements {
                    let mut section = format!("équipement : {nom}\n");
                    if let Some(equipement) = plans_transaction.get(nom).copied() {
                        section.push_str(&equipement.plan.resume());
                    } else if let Some(difference) = plan.differences().get(nom) {
                        rendre_difference(difference, &mut section)?;
                    }
                    if let Some(lignes) = metadonnees.as_ref().and_then(|table| table.get(nom)) {
                        for ligne in lignes.values() {
                            section.push_str(ligne);
                        }
                    }
                    sections.push(section);
                }
                sortie.push_str(&sections.join("\n"));
            }
            FormatPrevisualisation::Xml => {
                sortie.push_str("<plan-service>\n");
                for nom in equipements {
                    let Some(difference) = plan.differences().get(&nom) else {
                        continue;
                    };
                    let edition = difference.en_edition(Suppression::Delete);
                    let options = OptionsEncodage {
                        indentation: Some(2),
                        enveloppe: None,
                        marquer_defauts: false,
                    };
                    let xml = encoder_edition_xml(&edition, &options)
                        .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                    sortie.push_str(&format!(
                        "  <equipement nom=\"{}\">\n{}\n  </equipement>\n",
                        echapper_attribut(&nom),
                        xml
                    ));
                }
                sortie.push_str("</plan-service>\n");
            }
        }
    }
    for avertissement in plan.avertissements() {
        match avertissement {
            crate::cycle::AvertissementService::EcritureConcurrente {
                equipement,
                chemin,
                instances,
            } => {
                let pointeurs = instances
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                sortie.push_str(&format!(
                    "avertissement : écriture concurrente sur {equipement} {chemin} : {pointeurs}\n"
                ));
            }
        }
    }
    Ok(sortie)
}

fn incoherence_plans(raison: &str) -> ErreurService {
    ErreurService::Donnees(Box::new(
        nos_data::erreurs::ErreurDonnees::GenreIncompatible {
            chemin: nos_data::chemin::CheminDonnees::racine(),
            raison: format!("incohérence de plan : {raison}"),
        },
    ))
}

fn echapper_attribut(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('>', "&gt;")
        .replace('\n', "&#10;")
        .replace('\r', "&#13;")
        .replace('\t', "&#9;")
}

fn echapper_commentaire(texte: &str) -> String {
    texte.replace("--", "- -").replace(['\n', '\r'], " ")
}

fn rendre_difference(
    difference: &nos_data::diff::Difference,
    sortie: &mut String,
) -> Result<(), ErreurService> {
    let mut changements = difference.changements().iter().collect::<Vec<_>>();
    changements.sort_by(|a, b| a.chemin.cmp(&b.chemin));
    for changement in changements {
        match &changement.genre {
            GenreChangement::ValeurModifiee { avant, apres } => {
                sortie.push_str(&format!(
                    "- {} = {}\n+ {} = {}\n",
                    changement.chemin,
                    avant.canonique(),
                    changement.chemin,
                    apres.canonique()
                ));
            }
            GenreChangement::Cree { contenu, .. } => rendre_sous_arbre(contenu.vue(), '+', sortie),
            GenreChangement::Supprime { ancien, .. } => {
                rendre_sous_arbre(ancien.vue(), '-', sortie)
            }
            GenreChangement::Deplace { avant, apres } => sortie.push_str(&format!(
                "> {} : {} -> {}\n",
                changement.chemin,
                position_texte(avant, &changement.chemin)?,
                position_texte(apres, &changement.chemin)?
            )),
        }
    }
    Ok(())
}

fn rendre_sous_arbre(vue: VueNoeud<'_>, signe: char, sortie: &mut String) {
    let mut pile = vec![vue];
    let debut = sortie.len();
    while let Some(noeud) = pile.pop() {
        let enfants = noeud.enfants();
        if let Some(valeur) = noeud.valeur() {
            sortie.push_str(&format!(
                "{signe} {} = {}\n",
                noeud.chemin(),
                valeur.canonique()
            ));
        } else if enfants.is_empty() {
            sortie.push_str(&format!("{signe} {}\n", noeud.chemin()));
        }
        pile.extend(enfants.into_iter().rev());
    }
    if sortie.len() == debut {
        sortie.push_str(&format!("{signe} {}\n", vue.chemin()));
    }
}

fn position_texte(
    position: &Position,
    chemin: &nos_data::chemin::CheminDonnees,
) -> Result<String, ErreurService> {
    match position {
        Position::Premier => Ok("premier".to_owned()),
        Position::Dernier => Ok("dernier".to_owned()),
        Position::Avant(predicat) | Position::Apres(predicat) => {
            let erreur = || {
                ErreurService::Donnees(Box::new(
                    nos_data::erreurs::ErreurDonnees::GenreIncompatible {
                        chemin: chemin.clone(),
                        raison: "chemin incomplet pour rendre une position d'insertion".to_owned(),
                    },
                ))
            };
            let parent = chemin.parent().ok_or_else(erreur)?;
            let derniere = chemin.derniere_etape().ok_or_else(erreur)?;
            let nom = derniere.nom.as_str();
            let module = derniere.module.as_deref();
            let etape = nos_data::chemin::Etape::nouvelle(module, nom, predicat.clone());
            let voisin = parent.joindre(etape);
            Ok(format!(
                "{} {}",
                if matches!(position, Position::Avant(_)) {
                    "avant"
                } else {
                    "apres"
                },
                voisin
            ))
        }
    }
}

fn construire_metadonnees(
    plan: &PlanService,
) -> Result<
    std::collections::BTreeMap<
        String,
        std::collections::BTreeMap<nos_data::chemin::CheminDonnees, String>,
    >,
    ErreurService,
> {
    let instances = plan.instances_modifiees();
    let mut table = std::collections::BTreeMap::new();
    for (equipement, difference) in plan.differences() {
        let mut chemins = std::collections::BTreeSet::new();
        for changement in difference.changements() {
            let mut parent = Some(changement.chemin.clone());
            while let Some(chemin) = parent {
                parent = chemin.parent();
                chemins.insert(chemin);
            }
            if let Some(contenu) = match &changement.genre {
                GenreChangement::Cree { contenu, .. } => Some(contenu),
                GenreChangement::Supprime { ancien, .. } => Some(ancien),
                _ => None,
            } {
                let mut pile = vec![contenu.vue()];
                while let Some(noeud) = pile.pop() {
                    chemins.insert(noeud.chemin().clone());
                    pile.extend(noeud.enfants());
                }
            }
        }
        let mut index = std::collections::BTreeMap::new();
        for chemin in chemins {
            let ecrivains = plan
                .memoire_apres()
                .instances_ecrivaines(equipement, &chemin);
            if ecrivains.iter().any(|i| instances.contains(i)) {
                index.insert(chemin, ecrivains);
            }
        }
        for (chemin, ecrivains) in index {
            let ids = ecrivains
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            if let Some(compteur) = plan.memoire_apres().compteur(equipement, &chemin) {
                table
                    .entry(equipement.clone())
                    .or_insert_with(std::collections::BTreeMap::new)
                    .insert(
                        chemin.clone(),
                        format!("# {chemin} compteur {compteur} pointeurs {ids}\n"),
                    );
            }
        }
    }
    Ok(table)
}

/// Met en forme les modifications d'une instance (`get-modifications`, vue directe ou inverse selon la
/// liste donnée, qui vient de `MemoireService::modifications` ou `modifications_inverses`).
/// `schemas` donne les espaces de noms (`Xml`).
///
/// # Erreurs
///
/// `SchemaEquipementAbsent` (équipement sans schéma), `Donnees` (chemin hors schéma).
///
/// ```no_run
/// use nos_services::previsualisation::*;
///
/// # fn exemple(m: &[nos_services::memoire::ModificationInstance], s: &dyn nos_services::template::evaluation::FournisseurSchemas) -> Result<(), nos_services::erreurs::ErreurService> {
/// let texte = rendre_modifications(m, FormatModifications::Cli, s)?;
/// print!("{texte}");
/// # Ok(()) }
/// ```
pub fn rendre_modifications(
    modifications: &[ModificationInstance],
    format: FormatModifications,
    schemas: &dyn FournisseurSchemas,
) -> Result<String, ErreurService> {
    let groupes = modifications.iter().fold(
        std::collections::BTreeMap::<String, Vec<&ModificationInstance>>::new(),
        |mut groupes, modification| {
            groupes
                .entry(modification.equipement.clone())
                .or_default()
                .push(modification);
            groupes
        },
    );
    match format {
        FormatModifications::Xml => {
            let mut sortie = String::new();
            for (equipement, modifications) in groupes {
                let schema = schemas.schema(&equipement).ok_or_else(|| {
                    ErreurService::SchemaEquipementAbsent {
                        equipement: equipement.clone(),
                    }
                })?;
                let mut edition = Edition::nouvelle(schema);
                for modification in modifications {
                    let operation = match modification.operation {
                        crate::template::OperationTemplate::Fusion
                        | crate::template::OperationTemplate::SansCreation => {
                            GenreOperation::Fusion
                        }
                        crate::template::OperationTemplate::Remplacement => {
                            GenreOperation::Remplacement
                        }
                        crate::template::OperationTemplate::Creation => GenreOperation::Creation,
                        crate::template::OperationTemplate::Suppression => {
                            GenreOperation::Effacement
                        }
                    };
                    let insertion = modification.position.as_ref().map(|p| Insertion {
                        position: match p {
                            crate::template::evaluation::PositionInsertion::Premier => {
                                Position::Premier
                            }
                            crate::template::evaluation::PositionInsertion::Dernier => {
                                Position::Dernier
                            }
                            crate::template::evaluation::PositionInsertion::Avant(e) => {
                                Position::Avant(e.predicat.clone())
                            }
                            crate::template::evaluation::PositionInsertion::Apres(e) => {
                                Position::Apres(e.predicat.clone())
                            }
                        },
                    });
                    edition
                        .ajouter(
                            &modification.chemin,
                            Some(operation),
                            modification.valeur.clone(),
                            insertion,
                        )
                        .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                }
                let charge = encoder_edition_xml(&edition, &OptionsEncodage::default())
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                sortie.push_str(&format!("<!-- equipement {} -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config>{}</config></edit-config>\n", echapper_commentaire(&equipement), charge));
            }
            Ok(sortie)
        }
        FormatModifications::Cli => rendre_modifications_cli(&groupes),
    }
}

fn rendre_modifications_cli(
    groupes: &std::collections::BTreeMap<String, Vec<&ModificationInstance>>,
) -> Result<String, ErreurService> {
    if groupes.is_empty() {
        return Ok(String::new());
    }
    let mut sortie = String::from("devices {\n");
    for (equipement, modifications) in groupes {
        sortie.push_str(&format!(
            "    device {} {{\n        config {{\n",
            valeur_cli(equipement)
        ));
        let mut ouverts: Vec<nos_data::chemin::Etape> = Vec::new();
        for modification in modifications {
            let etapes = modification.chemin.etapes();
            let commun = ouverts
                .iter()
                .zip(etapes)
                .take_while(|(a, b)| *a == *b)
                .count();
            if commun >= etapes.len() && !etapes.is_empty() {
                while ouverts.len() >= etapes.len().saturating_sub(1) {
                    ouverts.pop();
                    sortie.push_str(&format!("{}}}\n", "    ".repeat(3 + ouverts.len())));
                }
                if let Some(etape) = etapes.last() {
                    rendre_feuille_cli(&mut sortie, modification, etape, 3 + ouverts.len());
                }
                continue;
            }
            while ouverts.len() > commun {
                ouverts.pop();
                sortie.push_str(&format!("{}}}\n", "    ".repeat(3 + ouverts.len())));
            }
            for (index, etape) in etapes.iter().enumerate().skip(commun) {
                let nom_noeud = match &etape.module {
                    Some(module)
                        if index == 0
                            || etapes.get(index - 1).and_then(|p| p.module.as_ref())
                                != Some(module) =>
                    {
                        format!("{module}:{}", etape.nom)
                    }
                    _ => etape.nom.clone(),
                };
                let nom = match &etape.predicat {
                    Predicat::Aucun => nom_noeud.clone(),
                    Predicat::Cles(cles) => format!(
                        "{} {}",
                        nom_noeud,
                        cles.iter()
                            .map(|(_, v)| valeur_cli(v))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                    Predicat::Valeur(v) => format!("{} {}", nom_noeud, valeur_cli(v)),
                };
                let indent = "    ".repeat(3 + ouverts.len());
                if index + 1 < etapes.len() {
                    sortie.push_str(&format!("{indent}{nom} {{\n"));
                    ouverts.push(etape.clone());
                } else {
                    rendre_ligne_cli(&mut sortie, modification, &nom, &indent);
                }
            }
        }
        while !ouverts.is_empty() {
            ouverts.pop();
            sortie.push_str(&format!("{}}}\n", "    ".repeat(3 + ouverts.len())));
        }
        sortie.push_str("        }\n    }\n");
    }
    sortie.push_str("}\n");
    Ok(sortie)
}

fn valeur_cli(valeur: &str) -> String {
    if valeur
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '\\' | '"' | ';' | '{' | '}'))
    {
        let escaped = valeur
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace(';', "\\;")
            .replace('{', "\\{")
            .replace('}', "\\}")
            .replace('\n', "\\n")
            .replace('\r', "\\r")
            .replace('\t', "\\t");
        format!("\"{escaped}\"")
    } else {
        valeur.to_owned()
    }
}

fn rendre_ligne_cli(
    sortie: &mut String,
    modification: &ModificationInstance,
    nom: &str,
    indent: &str,
) {
    let signe = if modification.operation == crate::template::OperationTemplate::Suppression {
        "- "
    } else {
        ""
    };
    let valeur = match modification.chemin.derniere_etape().map(|e| &e.predicat) {
        Some(Predicat::Valeur(v)) => Some(valeur_cli(v)),
        _ => modification
            .valeur
            .as_ref()
            .map(|v| valeur_cli(&v.canonique())),
    };
    let pos = modification
        .position
        .as_ref()
        .map(position_insertion_texte)
        .map(|p| format!(" /* position: {p} */"))
        .unwrap_or_default();
    sortie.push_str(&format!(
        "{indent}{signe}{nom}{};{pos}\n",
        valeur.map(|v| format!(" {v}")).unwrap_or_default()
    ));
}

fn rendre_feuille_cli(
    sortie: &mut String,
    modification: &ModificationInstance,
    etape: &nos_data::chemin::Etape,
    profondeur: usize,
) {
    let nom = match &etape.module {
        Some(module) => format!("{module}:{}", etape.nom),
        None => etape.nom.clone(),
    };
    let nom = match &etape.predicat {
        Predicat::Aucun => nom,
        Predicat::Cles(cles) => format!(
            "{} {}",
            nom,
            cles.iter()
                .map(|(_, v)| valeur_cli(v))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        Predicat::Valeur(v) => format!("{} {}", nom, valeur_cli(v)),
    };
    rendre_ligne_cli(sortie, modification, &nom, &"    ".repeat(profondeur));
}

fn position_insertion_texte(position: &crate::template::evaluation::PositionInsertion) -> String {
    match position {
        crate::template::evaluation::PositionInsertion::Premier => "premier".to_owned(),
        crate::template::evaluation::PositionInsertion::Dernier => "dernier".to_owned(),
        crate::template::evaluation::PositionInsertion::Avant(e) => format!(
            "avant {}",
            nos_data::chemin::CheminDonnees::racine().joindre(e.clone())
        ),
        crate::template::evaluation::PositionInsertion::Apres(e) => format!(
            "apres {}",
            nos_data::chemin::CheminDonnees::racine().joindre(e.clone())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cycle::{AvertissementService, PlanService};
    use crate::memoire::{EtatEquipements, IdInstance, MemoireService, ModificationInstance};
    use crate::template::OperationTemplate;
    use crate::template::evaluation::FournisseurSchemas;
    use nos_data::arbre::ArbreDonnees;
    use nos_data::chemin::CheminDonnees;
    use nos_data::codec_xml::{OptionsDecodage, decoder_xml};
    use nos_data::diff::diff;
    use nos_data::valeur::Valeur;
    use nos_yang::contexte::{ConstructeurContexte, ContexteYang, FormatSource};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    struct UnSchema(Arc<ContexteYang>);
    impl FournisseurSchemas for UnSchema {
        fn schema(&self, equipement: &str) -> Option<Arc<ContexteYang>> {
            (equipement == "r1").then(|| Arc::clone(&self.0))
        }
        fn profil(&self, _equipement: &str) -> Option<String> {
            None
        }
        fn equipements(&self) -> Vec<String> {
            vec!["r1".to_owned()]
        }
    }

    fn schema() -> Arc<ContexteYang> {
        Arc::new(ConstructeurContexte::nouveau()
            .ajouter_module_texte("module ex { yang-version 1.1; namespace \"urn:ex\"; prefix ex; container conf { leaf mtu { type uint16; } } }", FormatSource::Yang)
            .and_then(ConstructeurContexte::compiler)
            .unwrap_or_else(|e| panic!("schéma invalide : {e}")))
    }

    fn schema_liste() -> Arc<ContexteYang> {
        Arc::new(ConstructeurContexte::nouveau()
            .ajouter_module_texte("module ex { yang-version 1.1; namespace \"urn:ex\"; prefix ex; container conf { list item { key name; ordered-by user; leaf name { type string; } leaf value { type string; } } } }", FormatSource::Yang)
            .and_then(ConstructeurContexte::compiler)
            .unwrap_or_else(|e| panic!("schéma de liste invalide : {e}")))
    }

    fn schema_listes_imbriquees() -> Arc<ContexteYang> {
        Arc::new(ConstructeurContexte::nouveau()
            .ajouter_module_texte("module ex { yang-version 1.1; namespace \"urn:ex\"; prefix ex; container conf { list group { key id; leaf id { type string; } list item { key name; leaf name { type string; } leaf value { type string; } } } } }", FormatSource::Yang)
            .and_then(ConstructeurContexte::compiler)
            .unwrap_or_else(|e| panic!("schéma de listes imbriquées invalide : {e}")))
    }

    fn arbre(schema: &Arc<ContexteYang>, mtu: &str) -> ArbreDonnees {
        decoder_xml(
            schema,
            format!("<conf xmlns=\"urn:ex\"><mtu>{mtu}</mtu></conf>").as_bytes(),
            &OptionsDecodage::default(),
        )
        .unwrap_or_else(|e| panic!("config invalide : {e}"))
    }

    fn plan_vide(avec_avertissement: bool) -> PlanService {
        let avertissements = if avec_avertissement {
            vec![AvertissementService::EcritureConcurrente {
                equipement: "r1".to_owned(),
                chemin: CheminDonnees::racine(),
                instances: vec![IdInstance::depuis_chemin(&CheminDonnees::racine())],
            }]
        } else {
            Vec::new()
        };
        PlanService::depuis_parties(
            Vec::new(),
            BTreeMap::new(),
            EtatEquipements::new(),
            MemoireService::nouvelle(),
            false,
            avertissements,
            BTreeMap::new(),
        )
    }

    #[test]
    fn formats_sont_sensibles_a_la_casse_et_au_choix() {
        assert_eq!(
            "diff".parse::<FormatPrevisualisation>(),
            Ok(FormatPrevisualisation::Diff)
        );
        assert!("DIFF".parse::<FormatPrevisualisation>().is_err());
        assert_eq!(
            "cli".parse::<FormatModifications>(),
            Ok(FormatModifications::Cli)
        );
        assert!("json".parse::<FormatModifications>().is_err());
    }

    #[test]
    fn plan_vide_preserve_les_avertissements_dans_les_trois_formats() {
        let plan = plan_vide(true);
        let options = OptionsPrevisualisation::default();
        let attendu = "avertissement : écriture concurrente sur r1 / : /\n";
        let attendu_complet = format!("aucun changement\n{attendu}");
        assert_eq!(
            previsualiser(&plan, None, FormatPrevisualisation::Diff, &options)
                .ok()
                .as_deref(),
            Some(attendu_complet.as_str())
        );
        assert!(previsualiser(&plan, None, FormatPrevisualisation::Natif, &options).is_ok());
        assert!(previsualiser(&plan, None, FormatPrevisualisation::Xml, &options).is_ok());
        assert_eq!(
            previsualiser(
                &plan_vide(false),
                None,
                FormatPrevisualisation::Xml,
                &options
            )
            .ok()
            .as_deref(),
            Some("<plan-service/>\n")
        );
    }

    #[test]
    fn diff_et_xml_rendent_la_difference_sans_plan_transaction() {
        let schema = schema();
        let avant = arbre(&schema, "1500");
        let apres = arbre(&schema, "9000");
        let difference = diff(&avant, &apres).unwrap_or_else(|e| panic!("diff invalide : {e}"));
        let mut differences = BTreeMap::new();
        differences.insert("r1".to_owned(), difference);
        let mut cibles = EtatEquipements::new();
        cibles.insert("r1".to_owned(), apres);
        let plan = PlanService::depuis_parties(
            Vec::new(),
            differences,
            cibles,
            MemoireService::nouvelle(),
            false,
            Vec::new(),
            BTreeMap::new(),
        );
        let options = OptionsPrevisualisation {
            avec_meta_donnees: true,
        };
        let diff_texte = previsualiser(&plan, None, FormatPrevisualisation::Diff, &options)
            .unwrap_or_else(|e| panic!("diff texte : {e}"));
        assert!(diff_texte.contains("- /ex:conf/mtu = 1500\n+ /ex:conf/mtu = 9000\n"));
        let xml = previsualiser(&plan, None, FormatPrevisualisation::Xml, &options)
            .unwrap_or_else(|e| panic!("xml : {e}"));
        assert!(xml.contains("<equipement nom=\"r1\">"));
        assert!(xml.contains("<mtu") && xml.contains("9000</"), "{xml}");
        assert!(matches!(
            previsualiser(&plan, None, FormatPrevisualisation::Natif, &options),
            Err(ErreurService::FormatIndisponible { .. })
        ));
    }

    #[test]
    fn modifications_se_rendent_en_cli_et_en_xml() {
        let schema = schema();
        let fournisseur = UnSchema(Arc::clone(&schema));
        let modification = ModificationInstance {
            equipement: "r1".to_owned(),
            chemin: CheminDonnees::analyser("/ex:conf/mtu")
                .unwrap_or_else(|e| panic!("chemin invalide : {e}")),
            operation: OperationTemplate::Fusion,
            valeur: Some(Valeur::Uint16(9000)),
            valeur_origine: Some(Valeur::Uint16(1500)),
            position: None,
        };
        let cli = rendre_modifications(
            std::slice::from_ref(&modification),
            FormatModifications::Cli,
            &fournisseur,
        )
        .unwrap_or_else(|e| panic!("cli : {e}"));
        assert_eq!(
            cli,
            "devices {\n    device r1 {\n        config {\n            ex:conf {\n                mtu 9000;\n            }\n        }\n    }\n}\n"
        );
        let xml = rendre_modifications(&[modification], FormatModifications::Xml, &fournisseur)
            .unwrap_or_else(|e| panic!("xml modifications : {e}"));
        assert!(xml.contains("<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><mtu nc:operation=\"merge\">9000</mtu></conf></config></edit-config>"), "{xml}");
        assert!(!xml.contains("<config><config>"), "{xml}");
    }

    #[test]
    fn cli_fusionne_les_prefixes_et_echappe_les_valeurs() {
        let fournisseur = UnSchema(schema());
        let chemin_a =
            CheminDonnees::analyser("/ex:conf/mtu").unwrap_or_else(|e| panic!("chemin: {e}"));
        let chemin_b =
            CheminDonnees::analyser("/ex:conf/mtu").unwrap_or_else(|e| panic!("chemin: {e}"));
        let mods = ["a\\\";{\n", "b\\\";{\n"]
            .into_iter()
            .enumerate()
            .map(|(i, valeur)| ModificationInstance {
                equipement: "r1".to_owned(),
                chemin: if i == 0 {
                    chemin_a.clone()
                } else {
                    chemin_b.clone()
                },
                operation: OperationTemplate::Fusion,
                valeur: Some(Valeur::Chaine(valeur.to_owned())),
                valeur_origine: None,
                position: None,
            })
            .collect::<Vec<_>>();
        let cli = rendre_modifications(&mods, FormatModifications::Cli, &fournisseur)
            .unwrap_or_else(|e| panic!("cli: {e}"));
        assert_eq!(cli.matches("ex:conf {").count(), 1, "{cli}");
        assert!(cli.contains("\\\\\\\"\\;\\{\\n"), "{cli}");
        let attendu = "devices {\n    device r1 {\n        config {\n            ex:conf {\n                mtu \"a\\\\\\\"\\;\\{\\n\";\n                mtu \"b\\\\\\\"\\;\\{\\n\";\n            }\n        }\n    }\n}\n";
        assert_eq!(cli, attendu);
    }

    #[test]
    fn cli_preserve_ordre_et_rend_deux_listes_imbriquees_exactement() {
        let fournisseur = UnSchema(schema_listes_imbriquees());
        let modifications = [("g2", "second", "deux"), ("g1", "first", "un")]
            .into_iter()
            .map(|(groupe, nom, valeur)| ModificationInstance {
                equipement: "r1".to_owned(),
                chemin: CheminDonnees::analyser(&format!(
                    "/ex:conf/group[id='{groupe}']/item[name='{nom}']/value"
                ))
                .unwrap_or_else(|e| panic!("chemin imbriqué invalide : {e}")),
                operation: OperationTemplate::Fusion,
                valeur: Some(Valeur::Chaine(valeur.to_owned())),
                valeur_origine: None,
                position: None,
            })
            .collect::<Vec<_>>();
        let cli = rendre_modifications(&modifications, FormatModifications::Cli, &fournisseur)
            .unwrap_or_else(|e| panic!("cli listes imbriquées : {e}"));
        assert_eq!(
            cli,
            "devices {\n    device r1 {\n        config {\n            ex:conf {\n                group g2 {\n                    item second {\n                        value deux;\n                    }\n                }\n                group g1 {\n                    item first {\n                        value un;\n                    }\n                }\n            }\n        }\n    }\n}\n"
        );
    }

    #[test]
    fn cli_chemin_egal_au_prefixe_ouvert_rend_la_modification() {
        let fournisseur = UnSchema(schema_listes_imbriquees());
        let modifications = [
            ("/ex:conf/group[id='g1']/item[name='n1']/value", Some("x")),
            ("/ex:conf/group[id='g1']", None),
        ]
        .into_iter()
        .map(|(chemin, valeur)| ModificationInstance {
            equipement: "r1".to_owned(),
            chemin: CheminDonnees::analyser(chemin)
                .unwrap_or_else(|e| panic!("chemin invalide : {e}")),
            operation: OperationTemplate::Suppression,
            valeur: valeur.map(|v| Valeur::Chaine(v.to_owned())),
            valeur_origine: None,
            position: None,
        })
        .collect::<Vec<_>>();
        let cli = rendre_modifications(&modifications, FormatModifications::Cli, &fournisseur)
            .unwrap_or_else(|e| panic!("cli préfixe : {e}"));
        assert_eq!(
            cli,
            "devices {\n    device r1 {\n        config {\n            ex:conf {\n                group g1 {\n                    item n1 {\n                        - value x;\n                    }\n                }\n            }\n            - ex:group g1;\n        }\n    }\n}\n"
        );
    }

    #[test]
    fn diff_rend_un_deplacement_avec_sa_position() {
        let schema = schema_liste();
        let avant = decoder_xml(&schema, b"<conf xmlns=\"urn:ex\"><item><name>a</name><value>1</value></item><item><name>b</name><value>2</value></item></conf>", &OptionsDecodage::default()).unwrap_or_else(|e| panic!("avant: {e}"));
        let apres = decoder_xml(&schema, b"<conf xmlns=\"urn:ex\"><item><name>b</name><value>2</value></item><item><name>a</name><value>1</value></item></conf>", &OptionsDecodage::default()).unwrap_or_else(|e| panic!("après: {e}"));
        let difference = diff(&avant, &apres).unwrap_or_else(|e| panic!("diff: {e}"));
        let mut texte = String::new();
        rendre_difference(&difference, &mut texte).unwrap_or_else(|e| panic!("rendu: {e}"));
        assert!(
            texte.contains("> /ex:conf/item[name='b'] : dernier -> avant /ex:conf/item[name='a']"),
            "{texte}"
        );
    }

    #[test]
    fn xml_echappe_commentaire_et_attributs_hostiles() {
        assert_eq!(echapper_commentaire("a--b\nc\r"), "a- -b c ");
        assert_eq!(echapper_attribut("a\nb\rc\td"), "a&#10;b&#13;c&#9;d");
    }

    #[test]
    fn xml_modifications_encode_les_quatre_positions_d_insertion() {
        use crate::template::evaluation::PositionInsertion;
        let schema = UnSchema(schema_liste());
        let chemin = CheminDonnees::analyser("/ex:conf/item[name='n2']")
            .unwrap_or_else(|e| panic!("chemin: {e}"));
        let avant = CheminDonnees::analyser("/ex:conf/item[name='n1']")
            .unwrap_or_else(|e| panic!("chemin: {e}"));
        let apres = CheminDonnees::analyser("/ex:conf/item[name='n3']")
            .unwrap_or_else(|e| panic!("chemin: {e}"));
        let positions = [
            PositionInsertion::Premier,
            PositionInsertion::Dernier,
            PositionInsertion::Avant(
                avant
                    .derniere_etape()
                    .unwrap_or_else(|| panic!("étape absente"))
                    .clone(),
            ),
            PositionInsertion::Apres(
                apres
                    .derniere_etape()
                    .unwrap_or_else(|| panic!("étape absente"))
                    .clone(),
            ),
        ];
        let attendus = [
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"first\"><name>n2</name></item></conf></config></edit-config>\n",
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"last\"><name>n2</name></item></conf></config></edit-config>\n",
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"before\" yang:key=\"[name='n1']\"><name>n2</name></item></conf></config></edit-config>\n",
            "<!-- equipement r1 -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target><config><conf xmlns=\"urn:ex\" xmlns:nc=\"urn:ietf:params:xml:ns:netconf:base:1.0\" xmlns:yang=\"urn:ietf:params:xml:ns:yang:1\"><item nc:operation=\"create\" yang:insert=\"after\" yang:key=\"[name='n3']\"><name>n2</name></item></conf></config></edit-config>\n",
        ];
        for (position, attendu) in positions.into_iter().zip(attendus) {
            let modification = ModificationInstance {
                equipement: "r1".to_owned(),
                chemin: chemin.clone(),
                operation: OperationTemplate::Creation,
                valeur: None,
                valeur_origine: None,
                position: Some(position),
            };
            let xml = rendre_modifications(&[modification], FormatModifications::Xml, &schema)
                .unwrap_or_else(|e| panic!("encodage d'insertion: {e}"));
            assert_eq!(xml, attendu);
        }
        assert_eq!(valeur_cli(""), "");
    }

    #[test]
    // exigence: NSO-SERVICE-GETMODS-01
    fn format_modifications_supporte_affichage_parse_et_groupe_vide() {
        assert_eq!(FormatModifications::Cli.to_string(), "cli");
        assert_eq!(FormatModifications::Xml.to_string(), "xml");
        assert_eq!(
            "xml".parse::<FormatModifications>(),
            Ok(FormatModifications::Xml)
        );
        assert_eq!(
            rendre_modifications(&[], FormatModifications::Cli, &UnSchema(schema()))
                .ok()
                .as_deref(),
            Some("")
        );
    }

    #[test]
    // exigence: NSO-SERVICE-GETMODS-02
    fn modifications_xml_signale_un_schema_absent() {
        let modification = ModificationInstance {
            equipement: "r2".to_owned(),
            chemin: CheminDonnees::analyser("/ex:conf/mtu")
                .unwrap_or_else(|e| panic!("chemin invalide : {e}")),
            operation: OperationTemplate::Creation,
            valeur: Some(Valeur::Uint16(9000)),
            valeur_origine: None,
            position: None,
        };
        assert!(matches!(
            rendre_modifications(
                &[modification],
                FormatModifications::Xml,
                &UnSchema(schema())
            ),
            Err(ErreurService::SchemaEquipementAbsent { equipement }) if equipement == "r2"
        ));
    }
}
