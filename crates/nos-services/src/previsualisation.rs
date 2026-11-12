//! Prévisualisation d'un plan de service (contrat de WP302, corps de WP317) : `dry-run` identique à
//! l'application (`BRIEF-SIG-1`).
//!
//! Aucune fonction d'ici ne recalcule un plan : elles **mettent en forme** un `PlanService` (et, pour
//! `Natif`, le `PlanTransaction` de `nos-txn`). Formats exacts : proposition §6.

use std::fmt;
use std::str::FromStr;

use nos_data::arbre::{Position, VueNoeud};
use nos_data::chemin::Predicat;
use nos_data::codec_xml::{Enveloppe, OptionsEncodage, encoder_edition_xml};
use nos_data::diff::GenreChangement;
use nos_data::fusion::{Edition, GenreOperation, Suppression};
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
    /// Arbre XML des éditions nettes par équipement.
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
/// `FormatIndisponible { format: Natif }` si `plan_transaction` est `None` et que le plan de service
/// n'est pas vide, ou si une charge n'est pas de l'UTF-8 ; `Donnees` si l'édition d'un équipement ne
/// s'encode pas (`Xml`). Les autres formats n'échouent pas.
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
                for nom in &equipements {
                    let equipement = plans_transaction
                        .get(nom)
                        .copied()
                        .ok_or(ErreurService::FormatIndisponible { format })?;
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
                    if plan_transaction.is_some() {
                        let equipement = plans_transaction
                            .get(nom)
                            .copied()
                            .ok_or(ErreurService::FormatIndisponible { format })?;
                        section.push_str(&equipement.plan.resume());
                    } else if let Some(difference) = plan.differences().get(nom) {
                        rendre_difference(difference, &mut section);
                    }
                    if options.avec_meta_donnees {
                        rendre_metadonnees(plan, nom, &mut section);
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
                        enveloppe: Some(Enveloppe::Config),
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

fn echapper_attribut(texte: &str) -> String {
    texte
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
        .replace('>', "&gt;")
}

fn rendre_difference(difference: &nos_data::diff::Difference, sortie: &mut String) {
    for changement in difference.changements() {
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
                position_texte(avant, &changement.chemin),
                position_texte(apres, &changement.chemin)
            )),
        }
    }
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

fn position_texte(position: &Position, chemin: &nos_data::chemin::CheminDonnees) -> String {
    match position {
        Position::Premier => "premier".to_owned(),
        Position::Dernier => "dernier".to_owned(),
        Position::Avant(predicat) | Position::Apres(predicat) => {
            let Some(parent) = chemin.parent() else {
                return "dernier".to_owned();
            };
            let nom = chemin
                .derniere_etape()
                .map(|e| e.nom.as_str())
                .unwrap_or_default();
            let module = chemin.derniere_etape().and_then(|e| e.module.as_deref());
            let etape = nos_data::chemin::Etape::nouvelle(module, nom, predicat.clone());
            let voisin = parent.joindre(etape);
            format!(
                "{} {}",
                if matches!(position, Position::Avant(_)) {
                    "avant"
                } else {
                    "apres"
                },
                voisin
            )
        }
    }
}

fn rendre_metadonnees(plan: &PlanService, equipement: &str, sortie: &mut String) {
    let instances: std::collections::BTreeSet<_> =
        plan.operations().iter().map(|o| o.instance()).collect();
    let mut chemins = std::collections::BTreeSet::new();
    for instance in instances {
        if let Ok(modifications) = plan.memoire_apres().modifications(instance) {
            for modification in modifications
                .into_iter()
                .filter(|m| m.equipement == equipement)
            {
                chemins.insert(modification.chemin);
            }
        }
    }
    for chemin in chemins {
        let pointeurs = plan.memoire_apres().pointeurs_arriere(equipement, &chemin);
        if pointeurs.is_empty() {
            continue;
        }
        let ids = pointeurs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        if let Some(compteur) = plan.memoire_apres().compteur(equipement, &chemin) {
            sortie.push_str(&format!("# {chemin} compteur {compteur} pointeurs {ids}\n"));
        }
    }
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
                    edition
                        .ajouter(
                            &modification.chemin,
                            Some(operation),
                            modification.valeur.clone(),
                            None,
                        )
                        .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                }
                let charge = encoder_edition_xml(&edition, &OptionsEncodage::default())
                    .map_err(|e| ErreurService::Donnees(Box::new(e)))?;
                sortie.push_str(&format!("<!-- equipement {equipement} -->\n<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><target><running/></target>{charge}</edit-config>\n"));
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
        sortie.push_str(&format!("    device {equipement} {{\n        config {{\n"));
        for modification in modifications {
            let mut niveau = 3usize;
            for (index, etape) in modification.chemin.etapes().iter().enumerate() {
                let indentation = "    ".repeat(niveau);
                let nom_noeud = match &etape.module {
                    Some(module)
                        if index == 0
                            || modification
                                .chemin
                                .etapes()
                                .get(index.wrapping_sub(1))
                                .and_then(|p| p.module.as_ref())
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
                            .map(|(_, valeur)| valeur_cli(valeur))
                            .collect::<Vec<_>>()
                            .join(" ")
                    ),
                    Predicat::Valeur(valeur) => format!("{} {}", nom_noeud, valeur_cli(valeur)),
                };
                let final_noeud = index + 1 == modification.chemin.etapes().len();
                let prefixe = if final_noeud
                    && modification.operation == crate::template::OperationTemplate::Suppression
                {
                    "- "
                } else {
                    ""
                };
                if final_noeud {
                    if let Predicat::Valeur(valeur) = &etape.predicat {
                        sortie.push_str(&format!(
                            "{indentation}{prefixe}{nom_noeud} {};\n",
                            valeur_cli(valeur)
                        ));
                    } else if let Some(valeur) = &modification.valeur {
                        sortie.push_str(&format!(
                            "{indentation}{prefixe}{nom} {};\n",
                            valeur.canonique()
                        ));
                    } else {
                        sortie.push_str(&format!("{indentation}{prefixe}{nom};\n"));
                    }
                } else {
                    sortie.push_str(&format!("{indentation}{nom} {{\n"));
                    niveau += 1;
                }
            }
            let profondeurs = modification.chemin.profondeur().saturating_sub(1);
            for _ in 0..profondeurs {
                niveau = niveau.saturating_sub(1);
                sortie.push_str(&format!("{} }}\n", "    ".repeat(niveau)));
            }
        }
        sortie.push_str("        }\n    }\n");
    }
    sortie.push_str("}\n");
    Ok(sortie)
}

fn valeur_cli(valeur: &str) -> String {
    if valeur.chars().any(char::is_whitespace) {
        format!("\"{}\"", valeur.replace('"', "\\\""))
    } else {
        valeur.to_owned()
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
        assert!(cli.contains("mtu 9000;"));
        let xml = rendre_modifications(&[modification], FormatModifications::Xml, &fournisseur)
            .unwrap_or_else(|e| panic!("xml modifications : {e}"));
        assert!(xml.contains("<edit-config xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\">"));
        assert!(xml.contains("<mtu") && xml.contains("9000</"), "{xml}");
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
