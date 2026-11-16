//! Analyse des lignes de la CLI interactive et complétion depuis YANG (contrat de WP402, J4).
//!
//! Style **C** seul (`NSO-CLI-STYLE-01`, proche de Cisco XR) : on tape les noms des nœuds YANG séparés
//! par des espaces ; une liste est suivie de ses clés ; une feuille de sa valeur. Le style J n'est pas
//! dans J4. Les fonctions sont **pures** (aucun cœur, aucun réseau) : [`parse_line`] et
//! [`complete_now`] se testent et se fuzzent seules. Corps : WP418.
//!
//! # Grammaire (proposée, à valider)
//!
//! | Mode | Ligne | Sens |
//! |---|---|---|
//! | opérationnel | `show configuration [<path>] [\| include <t> \| exclude <t> \| count \| nomore]` | affiche `running` |
//! | opérationnel | `show configuration commit changes` | différences entre `candidate` et `running` |
//! | opérationnel | `show history [<n>]` | derniers commits |
//! | opérationnel | `configure` | passe en mode configuration |
//! | configuration | `<path> <value>` | écrit une feuille ou crée une entrée (dans `candidate`) |
//! | configuration | `no <path>` | supprime |
//! | configuration | `show [<path>]` | affiche `candidate` |
//! | configuration | `validate` | valide `candidate` |
//! | configuration | `commit [confirmed [<seconds>]] [comment <t>] [label <t>] [dry-run]` | publie |
//! | configuration | `abort` | abandonne les changements (`discard-changes`) |
//! | configuration | `rollback configuration <n>` | prépare un retour à la version `n` |
//! | configuration | `top`, `up`, `exit`, `end` | navigation et sortie du mode |
//! | les deux | `?`, `help`, `exit`, `quit` | aide, sortie |
//!
//! ```no_run
//! use nos_north::cli_interactive::analysis::{parse_line, CliContext};
//!
//! # fn exemple(schema: &nos_yang::context::YangContext) {
//! let context = CliContext::new();
//! let command = parse_line("show configuration", &context, schema, None);
//! println!("{commande:?}");
//! # }
//! ```

use nos_data::path::{DataPath, Step, Predicate};
use nos_store::engine::{DeviceId, CommitNumber};
use nos_yang::context::YangContext;
use nos_yang::schema::{NodeKind, TypeKind, NodeSchema};
use thiserror::Error;

use crate::tls::NorthboundTarget;

/// Mode de la session.
///
/// ```
/// use nos_north::cli_interactive::analysis::ModeCli;
///
/// assert_ne!(ModeCli::Operational, ModeCli::Configuration);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeCli {
    /// Mode opérationnel (invite `nos# `).
    Operational,
    /// Mode configuration (invite `nos(config)# `), sur `candidate`.
    Configuration,
}

/// Où l'on en est dans la session : mode et position dans l'arbre.
///
/// ```
/// use nos_north::cli_interactive::analysis::{CliContext, ModeCli};
///
/// assert_eq!(CliContext::new().mode, ModeCli::Operational);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CliContext {
    /// Mode courant.
    pub mode: ModeCli,
    /// Position courante (`None` : racine). Change avec les entrées de liste et les conteneurs.
    pub position: Option<NorthboundTarget>,
}

impl CliContext {
    /// Session neuve : mode opérationnel, à la racine. Fonction écrite.
    ///
    /// ```
    /// use nos_north::cli_interactive::analysis::CliContext;
    ///
    /// assert!(CliContext::new().position.is_none());
    /// ```
    pub fn new() -> CliContext {
        CliContext {
            mode: ModeCli::Operational,
            position: None,
        }
    }
}

/// Filtre de sortie après un `|`.
///
/// ```
/// use nos_north::cli_interactive::analysis::OutputFilter;
///
/// assert_eq!(OutputFilter::Tally, OutputFilter::Tally);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutputFilter {
    /// `include <text>` : garde les lignes qui contiennent le texte.
    Include(String),
    /// `exclude <text>` : retire ces lignes.
    Exclude(String),
    /// `count` : nombre de lignes.
    Tally,
    /// `nomore` : pas de pagination.
    WithoutPagination,
    /// `more` : pagination activée.
    Pagination,
    /// `display <format>` : format de sortie.
    Display(String),
    /// `include -c <n> <text>` : contexte autour des lignes retenues.
    IncludeContext(usize, String),
    /// `tab` : format tabulaire.
    Tabular,
    /// `select <expression>`.
    Select(String),
    /// `de-select <expression>`.
    Deselect(String),
}

/// Ce que `show` affiche.
///
/// ```
/// use nos_north::cli_interactive::analysis::SourceShow;
///
/// assert_ne!(SourceShow::Running, SourceShow::Differences);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceShow {
    /// `running`.
    Running,
    /// `candidate` (en mode configuration).
    Candidate,
    /// Différences entre `candidate` et `running`.
    Differences,
    /// Historique des commits.
    History,
}

/// Une commande de la CLI interactive, analysée.
///
/// ```
/// use nos_north::cli_interactive::analysis::CliCommand;
///
/// assert_eq!(CliCommand::Empty, CliCommand::Empty);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Ligne vide : rien.
    Empty,
    /// `show ...`.
    Show {
        /// Ce qui est affiché.
        source: SourceShow,
        /// Sous-arbre ; `None` : celui de la position courante.
        target: Option<NorthboundTarget>,
        /// Toutes les cibles lorsqu'une plage est utilisée dans le chemin.
        multiple_targets: Vec<NorthboundTarget>,
        /// Nombre d'entrées demandé (historique).
        limit: Option<usize>,
        /// Filtres `|`.
        filters: Vec<OutputFilter>,
    },
    /// `configure` : entre en mode configuration.
    Configure,
    /// `<path> [<value>]` en mode configuration.
    Define {
        /// Nœud écrit.
        target: NorthboundTarget,
        /// Valeur d'une feuille ; `None` pour un conteneur ou une entrée de liste.
        value: Option<String>,
    },
    /// `no <path>`.
    Delete {
        /// Nœud supprimé.
        target: NorthboundTarget,
    },
    /// `validate`.
    Validate,
    /// `commit ...`.
    Commit {
        /// `confirmed [<seconds>]`.
        confirmed: Option<u32>,
        /// `comment <text>`.
        comment: Option<String>,
        /// `label <text>`.
        label: Option<String>,
        /// `dry-run`.
        without_effect: bool,
    },
    /// `abort`.
    Abandon,
    /// `rollback configuration <n>`.
    Back(CommitNumber),
    /// `top`.
    Root,
    /// `up`.
    Mount,
    /// `exit` / `end` : quitte le mode, ou la session au mode opérationnel.
    Exit,
    /// `?` ou `help`.
    Help,
    /// Une commande d'action YANG.
    Action {
        /// Chemin de l'action.
        target: NorthboundTarget,
        /// Arguments canonisés dans l'ordre de saisie.
        arguments: Vec<(String, String)>,
    },
    /// Une écriture ou suppression sur plusieurs instances.
    MultipleTargets {
        /// Instances visées.
        targets: Vec<NorthboundTarget>,
        /// Valeur de la feuille visée, si elle existe.
        value: Option<String>,
        /// `true` pour une suppression.
        deletion: bool,
    },
}

impl std::fmt::Debug for CliCommand {
    /// Nom de la commande ; la valeur d'un `Define` (qui peut être un secret : clé, mot de passe de
    /// configuration) et les textes de `commit` ne sont jamais écrits.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliCommand::Empty => f.write_str("Vide"),
            CliCommand::Show { source, .. } => write!(f, "Show({source:?})"),
            CliCommand::Configure => f.write_str("Configurer"),
            CliCommand::Define { target, .. } => write!(f, "Definir({target:?}, valeur masquée)"),
            CliCommand::Delete { target } => write!(f, "Supprimer({target:?})"),
            CliCommand::Validate => f.write_str("Valider"),
            CliCommand::Commit { without_effect, .. } => write!(f, "Commit(sans_effet={without_effect})"),
            CliCommand::Abandon => f.write_str("Abandonner"),
            CliCommand::Back(version) => write!(f, "Retour({version:?})"),
            CliCommand::Root => f.write_str("Racine"),
            CliCommand::Mount => f.write_str("Monter"),
            CliCommand::Exit => f.write_str("Sortir"),
            CliCommand::Help => f.write_str("Aide"),
            CliCommand::Action { target, .. } => write!(f, "Action({target:?})"),
            CliCommand::MultipleTargets {
                targets,
                deletion,
                ..
            } => write!(
                f,
                "CiblesMultiples({}, suppression={deletion})",
                targets.len()
            ),
        }
    }
}

/// Erreur d'analyse d'une ligne : où, quoi, et ce qui était attendu (pour afficher `^`).
///
/// ```
/// use nos_north::cli_interactive::analysis::AnalysisError;
///
/// let e = AnalysisError { position: 3, message: "commande inconnue".to_owned(), expected_all: vec!["show".to_owned()] };
/// assert!(e.to_string().contains("position 3"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} (position {position})")]
pub struct AnalysisError {
    /// Décalage en octets du mot fautif dans la ligne.
    pub position: usize,
    /// Ce qui ne va pas, sans recopier une valeur.
    pub message: String,
    /// Mots permis à cet endroit, triés.
    pub expected_all: Vec<String>,
}

/// **Première passe**, pure et sans schéma : l'équipement dans lequel la ligne (ou la position
/// courante du `context`) entre, s'il y en a un. Sert à charger le bon schéma avant [`parse_line`]
/// ou [`complete_now`]. Corps : WP418.
///
/// # Erreurs
///
/// [`AnalysisError`] : identifiant d'équipement mal écrit.
///
/// ```no_run
/// use nos_north::cli_interactive::analysis::{targeted_device, CliContext};
///
/// let id = targeted_device("devices device r1 config", &CliContext::new());
/// assert!(id.is_ok());
/// ```
pub fn targeted_device(
    line: &str,
    context: &CliContext,
) -> Result<Option<DeviceId>, AnalysisError> {
    if let Some(position) = position_control(line) {
        return Err(error(position, "caractère de contrôle interdit", vec![]));
    }
    if comment_incomplete(line) {
        return Err(error(line.len(), "commentaire /* */ non fermé", vec![]));
    }
    let line = remove_comment(line);
    let body = first_unquoted_pipe(line)
        .map(|position| &line[..position])
        .unwrap_or(line);
    let mut ts = lex(body)?;
    // `n` est l'abréviation de `no` (seule commande qui commence par `n`) : mêmes jetons que l'analyse.
    if let Some(first) = ts.first_mut()
        && first.text == "n"
    {
        first.text = "no".to_owned();
    }
    device_from_tokens(&ts, context)
}

fn device_from_tokens(
    ts: &[Token],
    context: &CliContext,
) -> Result<Option<DeviceId>, AnalysisError> {
    // Le préfixe est aussi reconnu juste après `show` (et `do show`, source de configuration éventuelle).
    let mut i = usize::from(ts.first().is_some_and(|t| t.text == "do"));
    if ts.get(i).is_some_and(|t| t.text == "show") {
        i += 1;
        while ts.get(i).is_some_and(|t| {
            resolve_prefix(
                &t.text,
                &[
                    "running-config",
                    "configuration",
                    "candidate",
                    "full-configuration",
                ],
            )
            .is_some()
        }) {
            i += 1;
        }
    } else {
        i = 0;
    }
    let ts = ts.get(i..).unwrap_or(&[]);
    if let Some(start) = device_prefix_start(ts) {
        return DeviceId::new(&ts[start + 2].text)
            .map(Some)
            .map_err(|_| {
                error(
                    ts[start + 2].start,
                    "identifiant d'équipement invalide",
                    vec![],
                )
            });
    }
    if let Some(NorthboundTarget::Device { id, .. }) = &context.position {
        return Ok(Some(id.clone()));
    }
    Ok(None)
}

fn device_prefix_start(ts: &[Token]) -> Option<usize> {
    let start = usize::from(ts.first().is_some_and(|t| t.text == "no"));
    (ts.len() >= start + 4
        && ts[start].text == "devices"
        && ts[start + 1].text == "device"
        && ts[start + 3].text == "config")
        .then_some(start)
}

/// Analyse une ligne. Fonction pure, sans panique sur une entrée quelconque. Les mots sont comparés
/// par préfixe non ambigu (comme une CLI de style C) ; une ambiguïté est une erreur qui liste les mots
/// possibles. Le chemin est résolu en **deux passes** : [`targeted_device`] (pure, sans schéma) dit
/// si la ligne entre dans `devices device <id> config` ; l'appelant charge alors le schéma de cet
/// équipement (`Core::schema_device`) et le passe ici en `schema_device` (`None` si la ligne
/// reste dans l'arbre du serveur). Corps : WP418.
///
/// # Erreurs
///
/// [`AnalysisError`].
///
/// ```no_run
/// use nos_north::cli_interactive::analysis::{parse_line, CliCommand, CliContext};
///
/// # fn exemple(schema: &nos_yang::context::YangContext) {
/// let c = parse_line("", &CliContext::new(), schema, None);
/// assert_eq!(c, Ok(CliCommand::Empty));
/// # }
/// ```
pub fn parse_line(
    line: &str,
    context: &CliContext,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
) -> Result<CliCommand, AnalysisError> {
    parse_internal(line, context, schema_server, schema_device, false)
}
fn parse_internal(
    line: &str,
    context: &CliContext,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
    target_show: bool,
) -> Result<CliCommand, AnalysisError> {
    if line.len() >= 1_048_576 {
        return Err(error(0, "ligne trop longue (limite 1 Mio)", vec![]));
    }
    if let Some(position) = position_control(line) {
        return Err(error(position, "caractère de contrôle interdit", vec![]));
    }
    if comment_incomplete(line) {
        return Err(error(line.len(), "commentaire /* */ non fermé", vec![]));
    }
    let line = remove_comment(line);
    let (body, filters) = split_pipe(line)?;
    let mut ts = lex(body)?;
    if ts.is_empty() {
        if !filters.is_empty() {
            return Err(error(0, "un filtre exige une commande show", vec![]));
        }
        return Ok(CliCommand::Empty);
    }
    if target_show
        && ts.len() == 1
        && ["show", "do", "no", "top", "up", "commit", "validate", "end"]
            .contains(&ts[0].text.as_str())
    {
        return Err(error(
            ts[0].start,
            "commande intégrée interdite dans une cible show",
            vec![],
        ));
    }
    let commands: &[&str] = if context.mode == ModeCli::Operational {
        &["configure", "exit", "help", "quit", "show"]
    } else {
        &[
            "abort",
            "commit",
            "configure",
            "do",
            "end",
            "exit",
            "help",
            "no",
            "revert",
            "rollback",
            "show",
            "top",
            "up",
            "validate",
        ]
    };
    let first_raw_len = ts[0].raw_len;
    if !ts[0].text.is_empty() {
        let candidates = commands
            .iter()
            .filter(|word| word.starts_with(&ts[0].text))
            .copied()
            .collect::<Vec<_>>();
        let schema_position = context.position.as_ref();
        let schema_local =
            if schema_position.is_some_and(|p| matches!(p, NorthboundTarget::Device { .. })) {
                schema_device.unwrap_or(schema_server)
            } else {
                schema_server
            };
        let schema_children = schema_position
            .and_then(|p| node_position(schema_local, p.path()))
            .map(|n| n.children_data())
            .unwrap_or_else(|| schema_local.roots());
        let schema_exact = schema_children.iter().any(|n| n.name() == ts[0].text);
        if ts[0].text.len() == 1 && !schema_exact {
            let schema_matches = schema_children
                .iter()
                .filter(|n| n.name().starts_with(&ts[0].text))
                .map(|n| n.name().to_owned())
                .collect::<Vec<_>>();
            if !candidates.is_empty() && !schema_matches.is_empty() {
                let mut expected = candidates
                    .iter()
                    .map(|x| (*x).to_owned())
                    .collect::<Vec<_>>();
                expected.extend(schema_matches);
                return Err(error(ts[0].start, "préfixe ambigu", expected));
            }
        }
        if candidates.len() == 1 && !schema_exact {
            ts[0].text = candidates[0].to_owned();
        }
    }
    let word = |i: usize| ts.get(i).map(|x| x.text.as_str()).unwrap_or("");
    if target_show && ["no", "do", "show"].contains(&word(0)) {
        return Err(error(
            ts[0].start,
            "commande intégrée interdite dans une cible show",
            vec![],
        ));
    }
    let command_show = word(0) == "show" || (word(0) == "do" && word(1) == "show");
    if !filters.is_empty() && !command_show {
        return Err(error(
            ts[0].start,
            "les filtres de sortie exigent show",
            vec![],
        ));
    }
    if context.mode == ModeCli::Operational
        && ts.len() == 1
        && !word(0).is_empty()
        && "configure".starts_with(word(0))
    {
        return Ok(CliCommand::Configure);
    }
    if context.mode == ModeCli::Configuration && !target_show && word(0) == "do" {
        let rest_body = &body[ts[0].start + first_raw_len..];
        let nested = lex(rest_body)?;
        if nested.first().is_some_and(|t| t.text == "do") {
            return Err(error(ts[0].start, "do imbriqué interdit", vec![]));
        }
        let rest = &line[ts[0].start + first_raw_len..];
        let offset = ts[0].start.saturating_add(first_raw_len);
        return parse_internal(
            rest,
            &CliContext::new(),
            schema_server,
            schema_device,
            false,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        });
    }
    if !target_show && (word(0) == "?" || word(0) == "help") && ts.len() == 1 {
        return Ok(CliCommand::Help);
    }
    if !target_show && (word(0) == "exit" || word(0) == "quit" || word(0) == "end") && ts.len() == 1 {
        return Ok(CliCommand::Exit);
    }
    if word(0) == "configure" && ts.len() == 1 && context.mode == ModeCli::Operational {
        return Ok(CliCommand::Configure);
    }
    if context.mode == ModeCli::Configuration {
        match word(0) {
            "configure" => return Err(error(ts[0].start, "configure est déjà actif", vec![])),
            "top" if ts.len() == 1 && !target_show => return Ok(CliCommand::Root),
            "up" if ts.len() == 1 && !target_show => return Ok(CliCommand::Mount),
            "validate" if ts.len() == 1 && !target_show => return Ok(CliCommand::Validate),
            "abort" | "revert" if ts.len() == 1 && !target_show => {
                return Ok(CliCommand::Abandon);
            }
            "commit" if !target_show => return parse_commit(&ts),
            "rollback" if !target_show && word(1) == "configuration" && ts.len() == 3 => {
                return word(2)
                    .parse::<u64>()
                    .map(|n| CliCommand::Back(CommitNumber(n)))
                    .map_err(|_| error(ts[2].start, "numéro de commit invalide", vec![]));
            }
            "show" if !target_show => {
                return parse_show(
                    body,
                    &ts,
                    context,
                    schema_server,
                    schema_device,
                    filters,
                    SourceShow::Candidate,
                );
            }
            _ => {}
        }
    } else {
        match word(0) {
            "show" if !target_show => {
                return parse_show(
                    body,
                    &ts,
                    context,
                    schema_server,
                    schema_device,
                    filters,
                    SourceShow::Running,
                );
            }
            "configure" => {
                return Err(error(
                    ts[0].start,
                    "arguments inattendus après configure",
                    vec![],
                ));
            }
            _ => {}
        }
    }
    let mut start = 0;
    let deletion = word(0) == "no";
    if deletion {
        start = 1;
    }
    let prefix_device = device_prefix_start(&ts).is_some();
    let device_ref = device_from_tokens(&ts, context)?.or_else(|| {
        context
            .position
            .as_ref()
            .and_then(|c| c.device().cloned())
    });
    let (schema, base) = if let Some(id) = device_ref {
        let s = schema_device.ok_or_else(|| error(0, "schéma d'équipement requis", vec![]))?;
        (
            s,
            if prefix_device {
                NorthboundTarget::Device {
                    id,
                    path: DataPath::root(),
                }
            } else {
                context.position.clone().unwrap_or(NorthboundTarget::Device {
                    id,
                    path: DataPath::root(),
                })
            },
        )
    } else {
        (
            schema_server,
            context
                .position
                .clone()
                .unwrap_or_else(|| NorthboundTarget::Server(DataPath::root())),
        )
    };
    if let NorthboundTarget::Device { .. } = &base
        && schema_device.is_none()
    {
        return Err(error(0, "schéma d'équipement requis", vec![]));
    }
    let mut idx = start;
    // Préfixe d'entrée dans le serveur/équipement.
    let explicit_start = usize::from(deletion);
    let explicit_device = device_prefix_start(&ts).is_some();
    if explicit_device {
        idx = explicit_start + 4;
    }
    let base_schema = if base.path().is_root() {
        None
    } else {
        node_position(schema, base.path())
    };
    let mut current = base_schema;
    let mut path = base.path().clone();
    let mut n = 0;
    while idx < ts.len() {
        let children = if let Some(p) = current {
            p.children_data()
        } else {
            schema.roots()
        };
        let node = match resolve_word(&children, &ts[idx].text) {
            Ok(x) => x,
            Err(v) => {
                return Err(error(
                    ts[idx].start,
                    if v.len() > 1 {
                        "mot ambigu"
                    } else {
                        "mot inconnu ou inattendu"
                    },
                    v,
                ));
            }
        };
        if context.mode == ModeCli::Configuration && !node.is_config() && !target_show {
            return Err(error(
                ts[idx].start,
                "nœud en lecture seule dans le mode configuration",
                vec![],
            ));
        }
        let module = Some(node.module());
        idx += 1;
        let pred = match node.kind() {
            NodeKind::List => {
                let keys = node.keys();
                let mut vals = Vec::new();
                for key in keys {
                    if idx >= ts.len() && target_show {
                        break;
                    }
                    if idx >= ts.len() {
                        return Err(error(
                            line.len(),
                            "clé de liste manquante",
                            vec![key.name().to_owned()],
                        ));
                    }
                    let val = &ts[idx];
                    if !val.cite && (val.text.contains("..") || val.text.contains(',')) {
                        let parts = val.text.split(',').collect::<Vec<_>>();
                        if parts.len() > 100000 {
                            return Err(error(val.start, "intervalle trop grand", vec![]));
                        }
                        idx += 1;
                        if context.mode == ModeCli::Operational && word(0) != "show" {
                            return Err(error(
                                val.start,
                                "écriture par intervalle réservée au mode configuration",
                                vec![],
                            ));
                        }
                        return parse_multi(
                            RangeTarget {
                                base: base.clone(),
                                path: path.clone(),
                                show: target_show,
                                node,
                                module,
                                key: key,
                                previous_keys: vals,
                                deletion,
                                pos: val.start,
                            },
                            parts,
                            ts.get(idx..).unwrap_or(&[]),
                        );
                    }
                    vals.push((
                        key.name().to_owned(),
                        key.canonize(&val.text)
                            .map_err(|_| error(val.start, "clé de liste invalide", vec![]))?
                            .text,
                    ));
                    idx += 1;
                }
                Predicate::Keys(vals)
            }
            NodeKind::LeavesList => {
                if idx >= ts.len() && target_show {
                    Predicate::NoneValue
                } else {
                    if idx >= ts.len() {
                        return Err(error(
                            line.len(),
                            "valeur de leaf-list attendue",
                            vec!["valeur".into()],
                        ));
                    }
                    let v = if ts[idx].text == "[" {
                        idx += 1;
                        let mut values = Vec::new();
                        while idx < ts.len() && ts[idx].text != "]" {
                            values.push(ts[idx].text.clone());
                            idx += 1;
                        }
                        if idx >= ts.len() || values.is_empty() {
                            return Err(error(
                                line.len(),
                                "liste de valeurs incomplète",
                                vec!["]".into()],
                            ));
                        }
                        idx += 1;
                        values
                            .into_iter()
                            .map(|value| {
                                node.canonize(&value).map(|v| v.text).map_err(|_| {
                                    error(
                                        ts[idx.saturating_sub(1)].start,
                                        "valeur de leaf-list invalide",
                                        vec![],
                                    )
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .join(" ")
                    } else if ts[idx].text.starts_with('[') {
                        let mut values = vec![
                            ts[idx]
                                .text
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .to_owned(),
                        ];
                        idx += 1;
                        while idx < ts.len() && !ts[idx - 1].text.ends_with(']') {
                            values.push(ts[idx].text.trim_end_matches(']').to_owned());
                            idx += 1;
                        }
                        if !ts
                            .get(idx.saturating_sub(1))
                            .is_some_and(|x| x.text.ends_with(']'))
                        {
                            return Err(error(
                                line.len(),
                                "liste de valeurs incomplète",
                                vec!["]".into()],
                            ));
                        }
                        values
                            .into_iter()
                            .filter(|x| !x.is_empty())
                            .collect::<Vec<_>>()
                            .into_iter()
                            .map(|value| {
                                node.canonize(&value).map(|v| v.text).map_err(|_| {
                                    error(
                                        ts[idx.saturating_sub(1)].start,
                                        "valeur de leaf-list invalide",
                                        vec![],
                                    )
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .join(" ")
                    } else {
                        let v = node
                            .canonize(&ts[idx].text)
                            .map_err(|_| {
                                error(ts[idx].start, "valeur de leaf-list invalide", vec![])
                            })?
                            .text;
                        idx += 1;
                        v
                    };
                    Predicate::DataValue(v)
                }
            }
            _ => Predicate::NoneValue,
        };
        let mut steps = path.steps().to_vec();
        steps.push(Step::new_value(module, node.name(), pred));
        path = DataPath::from_steps(steps);
        current = Some(node);
        n += 1;
        match node.kind() {
            NodeKind::Leaf => {
                if deletion && idx >= ts.len() {
                    if context.mode == ModeCli::Operational {
                        return Err(error(
                            ts.last().map(|t| t.start).unwrap_or(0),
                            "suppression réservée au mode configuration",
                            vec![],
                        ));
                    }
                    let target = with_path(base, path);
                    return Ok(CliCommand::Delete { target });
                }
                if node.leaf_type().map(|t| t.kind()) == Some(TypeKind::Empty) {
                    if idx < ts.len() {
                        return Err(error(
                            ts[idx].start,
                            "cette feuille n'accepte pas de valeur",
                            vec![],
                        ));
                    }
                    break;
                }
                if idx >= ts.len() && target_show {
                    let target = with_path(base, path);
                    return Ok(CliCommand::Define {
                        target,
                        value: None,
                    });
                }
                if idx >= ts.len() {
                    return Err(error(
                        line.len(),
                        "valeur manquante",
                        vec![
                            format!(
                                "{:?}",
                                node.leaf_type()
                                    .map(|t| t.kind())
                                    .unwrap_or(TypeKind::Chain)
                            )
                            .to_lowercase(),
                        ],
                    ));
                }
                let val = &ts[idx];
                if val.text.chars().any(char::is_control) {
                    return Err(error(
                        val.start,
                        "valeur contenant un caractère de contrôle",
                        vec![],
                    ));
                }
                let v = node
                    .canonize(&val.text)
                    .map_err(|_| {
                        let expected = node
                            .leaf_type()
                            .map(|t| t.enumerations().into_iter().map(|x| x.0).collect())
                            .unwrap_or_default();
                        error(val.start, "valeur invalide pour le type YANG", expected)
                    })?
                    .text;
                idx += 1;
                if idx < ts.len() {
                    return Err(error(
                        ts[idx].start,
                        "mot inattendu après la valeur",
                        vec![],
                    ));
                }
                let target = with_path(base, path);
                if context.mode == ModeCli::Operational && !target_show {
                    return Err(error(
                        val.start,
                        "une affectation exige le mode configuration",
                        vec!["configure".into()],
                    ));
                }
                return Ok(if n > 0 {
                    if deletion {
                        CliCommand::Delete { target }
                    } else {
                        CliCommand::Define {
                            target,
                            value: Some(v),
                        }
                    }
                } else {
                    CliCommand::Empty
                });
            }
            NodeKind::Action => {
                if deletion {
                    return Err(error(
                        ts[idx.saturating_sub(1)].start,
                        "une action ne peut pas être supprimée",
                        vec![],
                    ));
                }
                let mut arguments = Vec::new();
                if idx < ts.len() {
                    let parent_arg = node
                        .children_data()
                        .into_iter()
                        .find(|n| n.name() == "input")
                        .unwrap_or(node);
                    while idx < ts.len() {
                        let children = parent_arg.children_data();
                        let arg = resolve_word(&children, &ts[idx].text).map_err(|att| {
                            error(ts[idx].start, "argument d'action inconnu", att)
                        })?;
                        idx += 1;
                        if idx >= ts.len() {
                            return Err(error(
                                line.len(),
                                "valeur d'argument manquante",
                                vec![arg.name().to_owned()],
                            ));
                        }
                        let value = arg
                            .canonize(&ts[idx].text)
                            .map_err(|_| {
                                error(ts[idx].start, "valeur d'argument invalide", vec![])
                            })?
                            .text;
                        arguments.push((arg.name().to_owned(), value));
                        idx += 1;
                    }
                }
                return Ok(CliCommand::Action {
                    target: with_path(base, path),
                    arguments,
                });
            }
            _ => {}
        }
    }
    if n == 0 {
        return Err(error(
            ts.get(start).map(|t| t.start).unwrap_or(0),
            "commande inconnue",
            schema
                .roots()
                .iter()
                .map(|x| x.name().to_owned())
                .collect(),
        ));
    }
    let target = with_path(base, path);
    if context.mode == ModeCli::Operational && !target_show {
        return Err(error(
            line.len(),
            "une affectation exige le mode configuration",
            vec!["configure".into()],
        ));
    }
    if deletion {
        Ok(CliCommand::Delete { target })
    } else {
        Ok(CliCommand::Define {
            target,
            value: None,
        })
    }
}

/// Genre d'une proposition de complétion.
///
/// ```
/// use nos_north::cli_interactive::analysis::ProposalKind;
///
/// assert_ne!(ProposalKind::Command, ProposalKind::Node);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProposalKind {
    /// Commande de la CLI.
    Command,
    /// Nœud YANG.
    Node,
    /// Valeur possible (énumération, booléen, `leafref`).
    DataValue,
}

/// Une proposition de complétion.
///
/// ```
/// use nos_north::cli_interactive::analysis::{ProposalKind, Proposal};
///
/// let p = Proposal { text: "interface".to_owned(), help: None, kind: ProposalKind::Node };
/// assert_eq!(p.text, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposal {
    /// Mot proposé.
    pub text: String,
    /// Courte description (`description` YANG, première phrase).
    pub help: Option<String>,
    /// Genre.
    pub kind: ProposalKind,
}

/// Propose les mots possibles à la fin de `line_before_cursor` (touche tabulation ou `?`), triés,
/// sans doublon. Depuis YANG : enfants du nœud courant, valeurs d'une énumération. Fonction pure.
/// Corps : WP418.
///
/// ```no_run
/// use nos_north::cli_interactive::analysis::{complete_now, CliContext};
///
/// # fn exemple(schema: &nos_yang::context::YangContext) {
/// let proposals = complete_now("show conf", &CliContext::new(), schema, None);
/// println!("{}", proposals.len());
/// # }
/// ```
pub fn complete_now(
    line_before_cursor: &str,
    context: &CliContext,
    schema_server: &YangContext,
    schema_device: Option<&YangContext>,
) -> Vec<Proposal> {
    if line_before_cursor.len() > 1_048_576 {
        return vec![];
    }
    if position_control(line_before_cursor).is_some() {
        return vec![];
    }
    if let Some(p) = last_pipe_unquoted(line_before_cursor) {
        {
            let path_prefix = line_before_cursor[p + 1..].trim();
            let mut available_items = vec![
                "count", "display", "exclude", "include", "more", "nomore", "tab",
            ];
            if line_before_cursor[..p].trim_start().starts_with("show") {
                available_items.extend(["select", "de-select"]);
            }
            return prop_words(
                available_items
                    .into_iter()
                    .filter(|x| x.starts_with(path_prefix))
                    .map(str::to_owned)
                    .collect(),
                "Filtre",
                ProposalKind::Command,
            );
        }
    }
    let (body, pipe) = match split_pipe(line_before_cursor) {
        Ok(x) => x,
        Err(_) => return vec![],
    };
    let help_question = body.trim_end().ends_with('?');
    let text = if help_question {
        body.trim_end().trim_end_matches('?')
    } else {
        body
    };
    let ts = match lex(text) {
        Ok(x) => x,
        Err(_) => return vec![],
    };
    if !pipe.is_empty() || body.trim_end().ends_with('|') {
        let mut v = vec![
            "count", "display", "exclude", "include", "more", "nomore", "tab",
        ];
        if ts.first().is_some_and(|t| t.text == "show") {
            v.extend(["de-select", "select"]);
        }
        return prop_words(
            v.into_iter().map(str::to_owned).collect(),
            "Filtre de sortie",
            ProposalKind::Command,
        );
    }
    let path_prefix = if help_question || text.ends_with(char::is_whitespace) {
        String::new()
    } else {
        ts.last().map(|x| x.text.clone()).unwrap_or_default()
    };
    let complete = if path_prefix.is_empty() {
        &ts[..]
    } else {
        &ts[..ts.len().saturating_sub(1)]
    };
    let mut command = Vec::new();
    if complete.is_empty() {
        command = if context.mode == ModeCli::Operational {
            vec!["configure", "exit", "help", "quit", "show"]
        } else {
            vec![
                "abort", "commit", "do", "end", "exit", "help", "no", "revert", "rollback", "show",
                "top", "up", "validate",
            ]
        };
    }
    if !command.is_empty() {
        let mut props = prop_words(
            command
                .iter()
                .map(|s| s.to_string())
                .filter(|s| s.starts_with(&path_prefix))
                .collect(),
            "Commande CLI",
            ProposalKind::Command,
        );
        if context.mode == ModeCli::Configuration {
            let roots = schema_server
                .roots()
                .into_iter()
                .filter(|n| n.is_config())
                .collect::<Vec<_>>();
            let mut counts = std::collections::BTreeMap::<&str, usize>::new();
            for n in &roots {
                *counts.entry(n.name()).or_default() += 1;
            }
            props.extend(
                roots
                    .into_iter()
                    .filter(|n| n.name().starts_with(&path_prefix))
                    .map(|n| Proposal {
                        text: if counts.get(n.name()).copied().unwrap_or(0) > 1 {
                            format!("{}:{}", n.module(), n.name())
                        } else {
                            n.name().to_owned()
                        },
                        help: description_help(n.description()),
                        kind: ProposalKind::Node,
                    }),
            );
            props.sort_by(|a, b| a.text.cmp(&b.text));
            props.dedup_by(|a, b| a.text == b.text);
        }
        return props;
    }
    let has_do = ts.first().is_some_and(|t| t.text == "do");
    if has_do && complete.len() == 1 {
        return prop_words(
            ["configure", "exit", "help", "quit", "show"]
                .into_iter()
                .filter(|x| x.starts_with(&path_prefix))
                .map(str::to_owned)
                .collect(),
            "Commande CLI",
            ProposalKind::Command,
        );
    }
    if (ts.first().is_some_and(|t| t.text == "show")
        || (has_do && ts.get(1).is_some_and(|t| t.text == "show")))
        && complete.len() == 1 + usize::from(has_do)
    {
        let choices = [
            "candidate",
            "commit",
            "configuration",
            "full-configuration",
            "history",
            "running-config",
        ];
        return prop_words(
            choices
                .into_iter()
                .filter(|x| x.starts_with(&path_prefix))
                .map(str::to_owned)
                .collect(),
            "Commande show",
            ProposalKind::Command,
        );
    }
    if ts.first().is_some_and(|t| t.text == "commit") && complete.len() == 1 {
        let choices = ["confirmed", "dry-run", "check", "comment", "label"];
        return prop_words(
            choices
                .into_iter()
                .filter(|x| x.starts_with(&path_prefix))
                .map(str::to_owned)
                .collect(),
            "Option commit",
            ProposalKind::Command,
        );
    }
    if ts.first().is_some_and(|t| t.text == "rollback") && complete.len() == 1 {
        return prop_words(
            ["configuration"]
                .into_iter()
                .filter(|x| x.starts_with(&path_prefix))
                .map(str::to_owned)
                .collect(),
            "Commande rollback",
            ProposalKind::Command,
        );
    }
    let mode_show = ts.first().is_some_and(|t| t.text == "show")
        || (has_do && ts.get(1).is_some_and(|t| t.text == "show"));
    let mut idx =
        usize::from(mode_show) + usize::from(ts.first().is_some_and(|t| t.text == "no") || has_do);
    while idx < complete.len()
        && [
            "running-config",
            "configuration",
            "candidate",
            "full-configuration",
        ]
        .contains(&complete[idx].text.as_str())
    {
        idx += 1;
    }
    let device_start = complete.get(idx..).and_then(device_prefix_start);
    let explicit_device = device_start.is_some();
    let schema = if explicit_device {
        idx += device_start.unwrap_or(0) + 4;
        let Some(s) = schema_device else {
            return vec![];
        };
        s
    } else if !has_do
        && context
            .position
            .as_ref()
            .is_some_and(|p| matches!(p, NorthboundTarget::Device { .. }))
    {
        let Some(s) = schema_device else {
            return vec![];
        };
        s
    } else {
        schema_server
    };
    let mut parent: Option<NodeSchema<'_>> = if explicit_device || has_do {
        None
    } else {
        context
            .position
            .as_ref()
            .and_then(|c| node_position(schema, c.path()))
    };
    let mut waiting_value: Option<NodeSchema<'_>> = None;
    while idx < complete.len() {
        let children = if let Some(p) = parent {
            p.children_data()
        } else {
            schema.roots()
        };
        let (node, _) = match resolve_word(&children, &complete[idx].text) {
            Ok(x) => (x, ()),
            Err(_) => return vec![],
        };
        if node.kind() == NodeKind::List {
            idx += 1;
            for _ in node.keys() {
                if idx >= complete.len() {
                    return vec![Proposal {
                        text: "<clé>".into(),
                        help: Some("Valeur de clé attendue".into()),
                        kind: ProposalKind::DataValue,
                    }];
                }
                idx += 1;
            }
        } else if node.kind() == NodeKind::Leaf {
            waiting_value = Some(node);
            idx += 1;
            if idx < complete.len() {
                idx += 1;
                waiting_value = None;
            }
        } else {
            idx += 1;
        }
        parent = Some(node);
    }
    if let Some(n) = waiting_value {
        if n.leaf_type()
            .is_some_and(|t| t.kind() == TypeKind::Empty)
        {
            return vec![];
        }
        let mut vals = if let Some(t) = n.leaf_type() {
            match t.kind() {
                TypeKind::Enumeration => t.enumerations().into_iter().map(|x| x.0).collect(),
                TypeKind::Boolean => vec!["false".into(), "true".into()],
                _ => vec![],
            }
        } else {
            vec![]
        };
        vals.sort();
        if vals.is_empty() {
            vals.push(format!(
                "<{}>",
                n.leaf_type()
                    .map(|t| format!("{:?}", t.kind()).to_lowercase())
                    .unwrap_or_else(|| "valeur".into())
            ));
        }
        return vals
            .into_iter()
            .filter(|x| x.starts_with(&path_prefix))
            .map(|text| Proposal {
                text,
                help: Some(format!(
                    "Valeur YANG : {}",
                    n.leaf_type()
                        .map(|t| format!("{:?}", t.kind()).to_lowercase())
                        .unwrap_or_default()
                )),
                kind: ProposalKind::DataValue,
            })
            .collect();
    }
    let children = if let Some(p) = parent {
        p.children_data()
    } else {
        schema.roots()
    };
    let module_unique = children
        .first()
        .map(|first| children.iter().all(|node| node.module() == first.module()))
        .unwrap_or(true);
    let mut names = std::collections::HashMap::<&str, usize>::new();
    if !module_unique {
        for node in &children {
            *names.entry(node.name()).or_default() += 1;
        }
    }
    let mut proposals = Vec::new();
    for node in children {
        if context.mode == ModeCli::Configuration && !node.is_config() {
            continue;
        }
        let name = node.name().to_owned();
        if !name.starts_with(&path_prefix) {
            continue;
        }
        let duplicate = !module_unique && names.get(name.as_str()).copied().unwrap_or(0) > 1;
        let text = if duplicate {
            format!("{}:{}", node.module(), name)
        } else {
            name
        };
        proposals.push(Proposal {
            text: text,
            help: description_help(node.description()),
            kind: ProposalKind::Node,
        });
    }
    proposals.sort_by(|a, b| a.text.cmp(&b.text));
    proposals.dedup_by(|a, b| a.text == b.text);
    proposals
}

#[derive(Clone)]
struct Token {
    text: String,
    start: usize,
    raw_len: usize,
    cite: bool,
}
fn error(position: usize, message: &str, mut expected_all: Vec<String>) -> AnalysisError {
    expected_all.sort();
    expected_all.dedup();
    AnalysisError {
        position,
        message: message.to_owned(),
        expected_all,
    }
}
fn position_control(s: &str) -> Option<usize> {
    s.char_indices().find_map(|(i, c)| {
        if c == '\n' && i > 0 && s.as_bytes()[i - 1] == b'\\' {
            None
        } else if c.is_control() {
            Some(i)
        } else {
            None
        }
    })
}
fn remove_comment(s: &str) -> &str {
    let b = s.as_bytes();
    let (mut q, mut esc) = (0u8, false);
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if esc {
            esc = false;
            i += 1;
            continue;
        }
        if c == b'\\' {
            esc = true;
            i += 1;
            continue;
        }
        if q != 0 {
            if c == q {
                q = 0;
            }
            i += 1;
            continue;
        }
        if c == b'\'' || c == b'"' {
            q = c;
            i += 1;
            continue;
        }
        if c == b'!' && (i == 0 || s[..i].chars().next_back().is_some_and(char::is_whitespace)) {
            return &s[..i];
        }
        if i + 1 < b.len() && c == b'/' && b[i + 1] == b'*' {
            let mut j = i + 2;
            while j + 1 < b.len() && !(b[j] == b'*' && b[j + 1] == b'/') {
                j += 1;
            }
            if j + 1 == b.len() {
                return &s[..i];
            }
            i = j + 2;
            continue;
        }
        i += 1;
    }
    s
}
fn comment_incomplete(s: &str) -> bool {
    let b = s.as_bytes();
    let mut i = 0;
    let mut q = 0u8;
    while i + 1 < b.len() {
        if q != 0 {
            if b[i] == q {
                q = 0;
            }
            if b[i] == b'\\' {
                i += 1;
            }
            i += 1;
            continue;
        }
        if b[i] == b'\'' || b[i] == b'"' {
            q = b[i];
            i += 1;
            continue;
        }
        if b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 >= b.len() {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}
fn lex(s: &str) -> Result<Vec<Token>, AnalysisError> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        if let Some(cur_path) = s
            .get(i..)
            .and_then(|tail| tail.chars().next())
            .filter(|cur_path| cur_path.is_whitespace())
        {
            i += cur_path.len_utf8();
            continue;
        }
        if b[i] == b'!' {
            break;
        }
        if i + 1 < b.len() && b[i] == b'/' && b[i + 1] == b'*' {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            if i + 1 < b.len() {
                i += 2;
            }
            continue;
        }
        let start = i;
        let mut v = String::new();
        let mut quote = 0u8;
        let mut cite = false;
        while i < b.len() {
            let c = b[i];
            if quote == 0
                && s.get(i..)
                    .and_then(|tail| tail.chars().next())
                    .is_some_and(char::is_whitespace)
            {
                break;
            }
            if c == b'\\' {
                i += 1;
                if i >= b.len() {
                    return Err(error(i - 1, "barre oblique inverse finale", vec![]));
                }
                let x = b[i];
                if matches!(x, b'8' | b'9') && !b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    return Err(error(i - 1, "échappement octal invalide", vec![]));
                }
                if x == b'\n' {
                    i += 1;
                    while i < b.len()
                        && s.get(i..)
                            .and_then(|tail| tail.chars().next())
                            .is_some_and(char::is_whitespace)
                    {
                        i += s
                            .get(i..)
                            .and_then(|tail| tail.chars().next())
                            .map(char::len_utf8)
                            .unwrap_or(1);
                    }
                    continue;
                }
                if x >= 0x80 {
                    if let Some(cur_path) = s.get(i..).and_then(|tail| tail.chars().next()) {
                        v.push(cur_path);
                        i += cur_path.len_utf8();
                    } else {
                        i += 1;
                    }
                    continue;
                }
                v.push(match x {
                    b'n' => '\n',
                    b't' => '\t',
                    b'0'..=b'7' => {
                        let mut n = (x - b'0') as u32;
                        for _ in 0..2 {
                            if i + 1 < b.len() && (b'0'..=b'7').contains(&b[i + 1]) {
                                i += 1;
                                n = n * 8 + (b[i] - b'0') as u32;
                            }
                        }
                        char::from_u32(n).unwrap_or('\u{fffd}')
                    }
                    _ => x as char,
                });
                i += 1;
                continue;
            }
            if quote == 0 && (c == b'\'' || c == b'"') {
                quote = c;
                cite = true;
                i += 1;
                continue;
            }
            if quote == c {
                quote = 0;
                i += 1;
                continue;
            }
            if c >= 0x80 {
                if let Some(cur_path) = s.get(i..).and_then(|tail| tail.chars().next()) {
                    v.push(cur_path);
                    i += cur_path.len_utf8();
                } else {
                    i += 1;
                }
            } else {
                v.push(c as char);
                i += 1;
            }
        }
        if quote != 0 {
            return Err(error(start, "guillemet non fermé", vec![]));
        }
        if v.chars().any(char::is_control) {
            return Err(error(start, "caractère de contrôle interdit", vec![]));
        }
        out.push(Token {
            text: v,
            start: start,
            raw_len: i.saturating_sub(start),
            cite,
        });
    }
    Ok(out)
}
fn split_pipe(s: &str) -> Result<(&str, Vec<OutputFilter>), AnalysisError> {
    let p = first_unquoted_pipe(s);
    let Some(pos) = p else {
        return Ok((s, Vec::new()));
    };
    let mut f = Vec::new();
    let rest = &s[pos + 1..];
    let parts = segments_pipe(rest);
    for (part, relative) in parts {
        let t = part.trim();
        if t.is_empty() {
            return Err(error(pos + 1 + relative, "filtre vide", vec![]));
        }
        let offset = pos + 1 + relative + part.len().saturating_sub(part.trim_start().len());
        let ft = lex(t).map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        let raw = ft.first().map(|x| x.text.as_str()).unwrap_or("");
        let v = ft.get(1).map(|x| x.text.as_str()).unwrap_or("");
        let pattern = ft.get(1).and_then(|token| {
            let end = token.start.checked_add(token.raw_len)?;
            let raw = t.get(token.start..end)?;
            Some(
                raw.strip_prefix('"')
                    .and_then(|x| x.strip_suffix('"'))
                    .or_else(|| raw.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                    .unwrap_or(raw),
            )
        });
        if ft.iter().any(|token| token.text.len() > 4096) {
            return Err(error(offset, "texte de filtre trop long", vec![]));
        }
        let known = [
            "count",
            "nomore",
            "more",
            "tab",
            "include",
            "exclude",
            "display",
            "select",
            "de-select",
        ];
        let exact = known.contains(&raw);
        let possible = known
            .iter()
            .filter(|x| x.starts_with(raw))
            .collect::<Vec<_>>();
        let k = if exact {
            raw
        } else if possible.len() == 1 {
            possible[0]
        } else {
            return Err(error(
                offset,
                "filtre inconnu ou ambigu",
                known.iter().map(|x| x.to_string()).collect(),
            ));
        };
        f.push(match k {
            "count" if ft.len() == 1 => OutputFilter::Tally,
            "nomore" if ft.len() == 1 => OutputFilter::WithoutPagination,
            "more" if ft.len() == 1 => OutputFilter::Pagination,
            "tab" if ft.len() == 1 => OutputFilter::Tabular,
            "include" if v == "-c" => {
                let n = ft
                    .get(2)
                    .and_then(|x| x.text.parse::<usize>().ok())
                    .filter(|n| *n <= 100_000)
                    .ok_or_else(|| error(offset, "contexte include invalide", vec![]))?;
                let text = ft
                    .get(3)
                    .map(|x| x.text.clone())
                    .filter(|x| !x.is_empty())
                    .ok_or_else(|| error(offset, "texte include manquant", vec![]))?;
                if ft.len() != 4 {
                    return Err(error(offset, "mots en trop après include", vec![]));
                }
                OutputFilter::IncludeContext(n, text)
            }
            "include"
                if pattern.is_some_and(|p| !p.is_empty() && regex_syntax_ok(p)) && ft.len() == 2 =>
            {
                OutputFilter::Include(pattern.unwrap_or(v).to_owned())
            }
            "exclude"
                if pattern.is_some_and(|p| !p.is_empty() && regex_syntax_ok(p)) && ft.len() == 2 =>
            {
                OutputFilter::Exclude(pattern.unwrap_or(v).to_owned())
            }
            "display" if ["json", "xml", "keypath", "xpath", "curly-braces"].contains(&v) => {
                if ft.len() != 2 {
                    return Err(error(offset, "mots en trop après display", vec![]));
                }
                OutputFilter::Display(v.to_owned())
            }
            "select" if !v.is_empty() && ft.len() == 2 => OutputFilter::Select(v.to_owned()),
            "de-select" if !v.is_empty() && ft.len() == 2 => {
                OutputFilter::Deselect(v.to_owned())
            }
            _ => {
                return Err(error(
                    offset,
                    "filtre de sortie inconnu",
                    vec![
                        "count".into(),
                        "exclude".into(),
                        "include".into(),
                        "nomore".into(),
                    ],
                ));
            }
        });
    }
    Ok((&s[..pos], f))
}
fn first_unquoted_pipe(s: &str) -> Option<usize> {
    let (mut quote, mut escaped) = (0u8, false);
    for (i, byte) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
        } else if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = byte;
        } else if byte == b'|' {
            return Some(i);
        }
    }
    None
}
fn last_pipe_unquoted(s: &str) -> Option<usize> {
    let (mut quote, mut escaped, mut found) = (0u8, false, None);
    for (i, byte) in s.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
        } else if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'\'' || byte == b'"' {
            quote = byte;
        } else if byte == b'|' {
            found = Some(i);
        }
    }
    found
}
fn segments_pipe(s: &str) -> Vec<(&str, usize)> {
    let b = s.as_bytes();
    let (mut q, mut esc, mut start) = (0u8, false, 0usize);
    let mut out = Vec::new();
    for (i, &c) in b.iter().enumerate() {
        if esc {
            esc = false;
            continue;
        }
        if c == b'\\' {
            esc = true;
            continue;
        }
        if q != 0 {
            if c == q {
                q = 0;
            }
            continue;
        }
        if c == b'\'' || c == b'"' {
            q = c;
        } else if c == b'|' {
            out.push((&s[start..i], start));
            start = i + 1;
        }
    }
    out.push((&s[start..], start));
    out
}
/// Vérification syntaxique à un seul passage. L'exécution du filtre appartient au consommateur du
/// type `OutputFilter`; les motifs sont bornés et cette validation n'utilise aucun moteur à retour arrière.
fn regex_syntax_ok(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 4096 {
        return false;
    }
    let (mut depth, mut class, mut escaped, mut atom, mut quantifier, mut lazy) =
        (0usize, false, false, false, false, false);
    for cur_path in pattern.chars() {
        if escaped {
            if matches!(cur_path, '8' | '9') {
                return false;
            }
            escaped = false;
            atom = true;
            quantifier = false;
            lazy = false;
            continue;
        }
        if cur_path == '\\' {
            escaped = true;
            continue;
        }
        if class {
            if cur_path == ']' {
                class = false;
                atom = true;
                quantifier = false;
            }
            continue;
        }
        match cur_path {
            '[' => {
                class = true;
                atom = false;
                quantifier = false;
                lazy = false;
            }
            '(' => {
                depth += 1;
                atom = false;
                quantifier = false;
            }
            ')' if depth > 0 && atom => {
                depth -= 1;
                atom = true;
                quantifier = false;
            }
            ')' if depth > 0 => {
                depth -= 1;
                atom = true;
                quantifier = false;
                lazy = false;
            }
            ')' | '|' if !atom => return false,
            '|' => {
                atom = false;
                quantifier = false;
                lazy = false;
            }
            '*' | '+' | '?' if atom && !quantifier => {
                quantifier = true;
                lazy = false;
            }
            '?' if atom && quantifier && !lazy => lazy = true,
            '*' | '+' | '?' => return false,
            _ => {
                atom = true;
                quantifier = false;
                lazy = false;
            }
        }
    }
    !escaped && !class && depth == 0 && atom
}
fn with_path(base: NorthboundTarget, path: DataPath) -> NorthboundTarget {
    match base {
        NorthboundTarget::Server(_) => NorthboundTarget::Server(path),
        NorthboundTarget::Device { id, .. } => NorthboundTarget::Device { id, path },
    }
}
fn node_position<'a>(schema: &'a YangContext, path: &DataPath) -> Option<NodeSchema<'a>> {
    let mut s = String::new();
    for e in path.steps() {
        s.push('/');
        if let Some(m) = &e.module {
            s.push_str(m);
            s.push(':');
        }
        s.push_str(&e.name);
    }
    schema.node(&s).ok()
}
fn resolve_word<'a>(nodes: &[NodeSchema<'a>], word: &str) -> Result<NodeSchema<'a>, Vec<String>> {
    let (module, local) = word
        .split_once(':')
        .map(|(a, b)| (Some(a), b))
        .unwrap_or((None, word));
    let candidates = nodes
        .iter()
        .copied()
        .filter(|n| n.name().starts_with(local) && module.map(|m| m == n.module()).unwrap_or(true))
        .collect::<Vec<_>>();
    let exact_matches = candidates
        .iter()
        .filter(|n| n.name() == local)
        .copied()
        .collect::<Vec<_>>();
    if exact_matches.len() == 1 {
        return Ok(exact_matches[0]);
    }
    if exact_matches.len() > 1 {
        return Err(exact_matches
            .iter()
            .map(|n| format!("{}:{}", n.module(), n.name()))
            .collect());
    }
    if let Some(n) = candidates
        .iter()
        .find(|n| n.name() == local && module.map(|m| m == n.module()).unwrap_or(true))
    {
        return Ok(*n);
    }
    if candidates.len() == 1 {
        return Ok(candidates[0]);
    }
    if candidates.len() > 1 {
        let modules = candidates
            .iter()
            .map(|n| n.module())
            .collect::<std::collections::BTreeSet<_>>();
        return Err(candidates
            .iter()
            .map(|n| {
                if modules.len() == 1 {
                    n.name().to_owned()
                } else {
                    format!("{}:{}", n.module(), n.name())
                }
            })
            .collect());
    }
    Err(nodes.iter().map(|n| n.name().to_owned()).collect())
}
fn resolve_prefix<'a>(word: &str, options: &'a [&'a str]) -> Option<&'a str> {
    if word.is_empty() {
        return None;
    }
    let mut candidates = options.iter().copied().filter(|word| word.starts_with(word));
    let first = candidates.next()?;
    if first == word {
        return Some(first);
    }
    if candidates.next().is_none() {
        Some(first)
    } else {
        None
    }
}
fn prop_words(words: Vec<String>, help: &str, kind: ProposalKind) -> Vec<Proposal> {
    let mut m = words;
    m.sort();
    m.dedup();
    m.into_iter()
        .map(|text| Proposal {
            text,
            help: Some(help.to_owned()),
            kind,
        })
        .collect()
}

fn description_help(description: Option<&str>) -> Option<String> {
    let description = description?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if description.is_empty() {
        return None;
    }
    let end = description
        .find('.')
        .map(|position| position + 1)
        .unwrap_or(description.len());
    Some(description[..end].to_owned())
}
fn parse_commit(ts: &[Token]) -> Result<CliCommand, AnalysisError> {
    if ts.len() == 2 && ts[1].text == "check" {
        return Ok(CliCommand::Validate);
    }
    let mut confirmed = None;
    let mut comment = None;
    let mut label = None;
    let mut without_effect = false;
    let mut seen_items = std::collections::HashSet::new();
    let mut i = 1;
    while i < ts.len() {
        match ts[i].text.as_str() {
            "confirmed" => {
                if !seen_items.insert("confirmed") {
                    return Err(error(ts[i].start, "option commit répétée", vec![]));
                }
                i += 1;
                if i < ts.len()
                    && let Ok(n) = ts[i].text.parse::<u32>()
                {
                    if n == 0 {
                        return Err(error(ts[i].start, "délai confirmed nul", vec![]));
                    }
                    confirmed = Some(n);
                    i += 1;
                }
                if confirmed.is_none() {
                    confirmed = Some(30);
                }
            }
            "dry-run" => {
                if !seen_items.insert("dry-run") {
                    return Err(error(ts[i].start, "option commit répétée", vec![]));
                }
                without_effect = true;
                i += 1;
            }
            "comment" | "label" if i + 1 < ts.len() => {
                let key = ts[i].text.as_str();
                if !seen_items.insert(key) {
                    return Err(error(ts[i].start, "option commit répétée", vec![]));
                }
                let val = ts[i + 1].text.clone();
                if key == "comment" {
                    comment = Some(val)
                } else {
                    label = Some(val)
                }
                i += 2;
            }
            _ => return Err(error(ts[i].start, "option commit inconnue", vec![])),
        }
    }
    Ok(CliCommand::Commit {
        confirmed,
        comment,
        label,
        without_effect,
    })
}
fn parse_show(
    line: &str,
    ts: &[Token],
    ctx: &CliContext,
    s: &YangContext,
    eq: Option<&YangContext>,
    f: Vec<OutputFilter>,
    src: SourceShow,
) -> Result<CliCommand, AnalysisError> {
    let mut i = 1;
    let mut source = src;
    let show_mode = ts.get(i).and_then(|x| {
        resolve_prefix(
            &x.text,
            &[
                "running-config",
                "configuration",
                "candidate",
                "full-configuration",
                "history",
                "commit",
            ],
        )
    });
    if let Some(mode) = show_mode.filter(|m| ["running-config", "configuration"].contains(m)) {
        source = if mode == "configuration" && ctx.mode == ModeCli::Configuration {
            SourceShow::Candidate
        } else {
            SourceShow::Running
        };
        i += 1;
    } else if show_mode.is_some_and(|m| ["candidate", "full-configuration"].contains(&m)) {
        source = SourceShow::Candidate;
        i += 1;
    }
    let limit = if ts
        .get(i)
        .and_then(|x| resolve_prefix(&x.text, &["history"]))
        .is_some()
    {
        source = SourceShow::History;
        i += 1;
        let value = if i < ts.len() {
            Some(
                ts[i]
                    .text
                    .parse::<usize>()
                    .map_err(|_| error(ts[i].start, "limite d'historique invalide", vec![]))?
                    .min(1000),
            )
        } else {
            Some(10)
        };
        i += usize::from(i < ts.len());
        value
    } else {
        None
    };
    if ts.get(i).is_some_and(|x| x.text == "commit")
        && ts.get(i + 1).is_some_and(|x| x.text == "changes")
    {
        source = SourceShow::Differences;
        i += 2;
    }
    let mut multiple_targets = Vec::new();
    let target = if i < ts.len() {
        let offset = ts[i].start;
        let sub_line = &line[offset..];
        let context = ctx;
        let ts_target = lex(sub_line)?;
        let prefix_device = device_prefix_start(&ts_target).is_some();
        let device_position = context
            .position
            .as_ref()
            .is_some_and(|c| matches!(c, NorthboundTarget::Device { .. }));
        let schema_target = if prefix_device || device_position {
            eq.ok_or_else(|| error(offset, "schéma d'équipement requis", vec![]))?
        } else {
            s
        };
        let target = parse_internal(
            sub_line,
            &CliContext {
                mode: ModeCli::Configuration,
                position: if prefix_device {
                    None
                } else {
                    context.position.clone()
                },
            },
            schema_target,
            eq,
            true,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        match target {
            CliCommand::Define { target, .. } | CliCommand::Delete { target } => Some(target),
            CliCommand::MultipleTargets { targets, .. } => {
                multiple_targets = targets;
                multiple_targets.first().cloned()
            }
            _ => None,
        }
    } else {
        None
    };
    if f.iter().any(|x| matches!(x, OutputFilter::Tabular)) {
        let Some(c) = &target else {
            return Err(error(
                ts.last().map(|x| x.start).unwrap_or(0),
                "tab nécessite une liste",
                vec![],
            ));
        };
        let schema = eq.unwrap_or(s);
        let kind = node_position(schema, c.path()).map(|n| n.kind());
        if kind != Some(NodeKind::List) {
            return Err(error(
                ts.last().map(|x| x.start).unwrap_or(0),
                "tab nécessite une liste",
                vec![],
            ));
        }
    }
    if ctx.mode != ModeCli::Operational
        && f.iter().any(|x| {
            matches!(
                x,
                OutputFilter::Select(_) | OutputFilter::Deselect(_)
            )
        })
    {
        return Err(error(
            ts.last().map(|x| x.start).unwrap_or(0),
            "select réservé au mode opérationnel",
            vec![],
        ));
    }
    Ok(CliCommand::Show {
        source,
        target,
        multiple_targets,
        limit,
        filters: f,
    })
}
/// Longueur maximale d'une borne d'intervalle (zéros de remplissage compris).
const WIDTH_MAX_BOUND: usize = 64;
/// Total maximal d'octets des valeurs produites par un intervalle.
const BYTES_MAX_VALUES: usize = 4 * 1024 * 1024;
/// Total maximal d'octets recopiés (clés et mots restants) sur toutes les cibles d'un intervalle.
const BYTES_MAX_COPIES: usize = 64 * 1024 * 1024;

struct RangeTarget<'a> {
    base: NorthboundTarget,
    /// Chemin déjà accumulé avant la liste (position courante comprise).
    path: DataPath,
    /// Vrai dans la cible d'un `show` : clés et valeur de feuille peuvent rester partielles.
    show: bool,
    node: NodeSchema<'a>,
    module: Option<&'a str>,
    key: NodeSchema<'a>,
    previous_keys: Vec<(String, String)>,
    deletion: bool,
    pos: usize,
}
fn parse_multi(
    spec: RangeTarget<'_>,
    parts: Vec<&str>,
    remains: &[Token],
) -> Result<CliCommand, AnalysisError> {
    let RangeTarget {
        base,
        path: parent_path,
        show,
        node,
        module,
        key,
        previous_keys,
        deletion,
        pos,
    } = spec;
    if node.keys().is_empty() {
        return Err(error(pos, "la liste ne possède pas de clé", vec![]));
    }
    let mut values = Vec::new();
    let mut total = 0usize;
    let mut bytes = 0usize;
    for part in parts {
        if part.is_empty() {
            return Err(error(pos, "intervalle mal formé", vec![]));
        }
        if let Some((a, b)) = part.split_once("..") {
            if b.contains("..") || a.is_empty() || b.is_empty() {
                return Err(error(pos, "intervalle mal formé", vec![]));
            }
            if a.len() > WIDTH_MAX_BOUND || b.len() > WIDTH_MAX_BOUND {
                return Err(error(pos, "borne d'intervalle trop longue", vec![]));
            }
            let (pa, na) = alpha_number(a);
            let (problem, count) = alpha_number(b);
            let problem = if problem.is_empty() { pa.clone() } else { problem };
            if pa != problem || na.is_none() || count.is_none() {
                return Err(error(pos, "bornes d'intervalle incompatibles", vec![]));
            }
            let (start, end) = (na.unwrap_or(0), count.unwrap_or(0));
            if end < start {
                return Err(error(pos, "intervalle inversé", vec![]));
            }
            let count = usize::try_from(end - start)
                .ok()
                .and_then(|n| n.checked_add(1))
                .unwrap_or(100001);
            total = total.checked_add(count).unwrap_or(100001);
            if total > 100000 {
                return Err(error(pos, "intervalle supérieur à 100000 valeurs", vec![]));
            }
            let value_width = a.len().max(pa.len().saturating_add(end.to_string().len()));
            bytes = bytes.saturating_add(count.saturating_mul(value_width));
            if bytes > BYTES_MAX_VALUES {
                return Err(error(pos, "intervalle trop volumineux", vec![]));
            }
            for n in start..=end {
                let width = a.len().saturating_sub(pa.len());
                values.push(format!("{pa}{n:0width$}"));
            }
        } else {
            total = total.saturating_add(1);
            if total > 100000 {
                return Err(error(pos, "intervalle supérieur à 100000 valeurs", vec![]));
            }
            bytes = bytes.saturating_add(part.len());
            if bytes > BYTES_MAX_VALUES {
                return Err(error(pos, "intervalle trop volumineux", vec![]));
            }
            values.push(part.to_owned());
        }
    }
    // Chaque cible recopie les clés précédentes et les mots restants : borne ce coût par cible.
    let by_target = previous_keys
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .chain(remains.iter().map(|t| t.text.len()))
        .fold(0usize, usize::saturating_add);
    if by_target.saturating_mul(values.len()) > BYTES_MAX_COPIES {
        return Err(error(pos, "intervalle trop volumineux", vec![]));
    }
    let mut targets = Vec::with_capacity(values.len());
    let mut value_leaf = None;
    for value in values {
        let canonical = key
            .canonize(&value)
            .map_err(|_| error(pos, "clé d'intervalle invalide", vec![]))?
            .text;
        let mut keys = previous_keys.clone();
        keys.push((key.name().to_owned(), canonical));
        let mut remaining_idx = 0usize;
        let keys_list = node.keys();
        while keys.len() < keys_list.len() {
            let Some(val) = remains.get(remaining_idx) else {
                if show {
                    break;
                }
                return Err(error(
                    pos,
                    "clé de liste manquante après l'intervalle",
                    vec![],
                ));
            };
            let key = keys_list[keys.len()];
            let canonical = key
                .canonize(&val.text)
                .map_err(|_| error(val.start, "clé de liste invalide", vec![]))?
                .text;
            keys.push((key.name().to_owned(), canonical));
            remaining_idx += 1;
        }
        let mut steps = parent_path.steps().to_vec();
        steps.push(Step::new_value(module, node.name(), Predicate::Keys(keys)));
        let mut path = DataPath::from_steps(steps);
        let mut parent = Some(node);
        let mut i = remaining_idx;
        while i < remains.len() {
            let children = parent.map(|p| p.children_data()).unwrap_or_default();
            let child = resolve_word(&children, &remains[i].text)
                .map_err(|att| error(remains[i].start, "nœud de l'intervalle inconnu", att))?;
            i += 1;
            let mut es = path.steps().to_vec();
            es.push(Step::new_value(
                Some(child.module()),
                child.name(),
                Predicate::NoneValue,
            ));
            path = DataPath::from_steps(es);
            parent = Some(child);
            if child.kind() == NodeKind::Leaf {
                if i < remains.len() {
                    let canonical = child.canonize(&remains[i].text).map_err(|_| {
                        error(remains[i].start, "valeur hors domaine du type YANG", vec![])
                    })?;
                    value_leaf = Some(canonical.text);
                    i += 1;
                } else if !show
                    && child.leaf_type().map(|t| t.kind()) != Some(TypeKind::Empty)
                {
                    return Err(error(pos, "valeur manquante après l'intervalle", vec![]));
                }
                if i < remains.len() {
                    return Err(error(
                        remains[i].start,
                        "mot inattendu après la valeur",
                        vec![],
                    ));
                }
                break;
            }
        }
        targets.push(with_path(base.clone(), path));
    }
    Ok(CliCommand::MultipleTargets {
        targets,
        value: value_leaf,
        deletion,
    })
}

fn alpha_number(s: &str) -> (String, Option<u64>) {
    let split = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    (s[..split].to_owned(), s[split..].parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::context::{ContextBuilder, FormatSource};
    use std::sync::OnceLock;

    const YANG: &str = r#"module t { yang-version 1.1; namespace "urn:t"; prefix t;
      container zone { leaf enabled { type boolean; } }
      container top {
        leaf name { type string; }
        leaf comment { type string; }
        leaf-list tags { type string; }
        leaf-list nums { type uint16; }
        list port { key "id"; leaf id { type uint32; } leaf mtu { type uint16; } }
        list link { key "src dst"; leaf src { type string; } leaf dst { type string; } leaf cost { type uint8; } }
        action restart { input { leaf delay { type uint8; } leaf other { type uint8; } } }
      }
    }"#;
    fn schema() -> &'static YangContext {
        static S: OnceLock<YangContext> = OnceLock::new();
        S.get_or_init(|| {
            ContextBuilder::new()
                .add_module_text(YANG, FormatSource::Yang)
                .and_then(ContextBuilder::compile)
                .expect("schema de test")
        })
    }
    fn cfg() -> CliContext {
        CliContext {
            mode: ModeCli::Configuration,
            position: None,
        }
    }
    fn op() -> CliContext {
        CliContext::new()
    }
    fn analysis(line: &str, ctx: &CliContext) -> Result<CliCommand, AnalysisError> {
        parse_line(line, ctx, schema(), None)
    }

    #[test]
    fn refuse_nested_do_quickly() {
        // exigence: NSO-CLI-MODE-07
        let line = "show do ".repeat(100_000);
        assert!(analysis(&line, &op()).is_err());
    }

    #[test]
    fn device_prefix_written_priority() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let mut ctx = cfg();
        ctx.position = Some(NorthboundTarget::Device {
            id: DeviceId::new("r1").expect("id"),
            path: DataPath::root(),
        });
        assert_eq!(
            targeted_device("devices device r2 config interfaces", &ctx).expect("analyse"),
            Some(DeviceId::new("r2").expect("id"))
        );
        assert_eq!(
            targeted_device("no devices device r2 config interfaces", &ctx).expect("analyse"),
            Some(DeviceId::new("r2").expect("id"))
        );
        assert_eq!(
            targeted_device("show | include devices device r1 config", &op()).expect("analyse"),
            None
        );
        assert_eq!(
            targeted_device("top devices device r2 config", &op()).expect("analyse"),
            None
        );
    }

    #[test]
    fn show_rejects_recursion_and_integrated_commands_in_target() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let line = "show ".repeat(50_000);
        let start = std::time::Instant::now();
        assert!(analysis(&line, &op()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        for target in ["show", "do show", "top", "up", "commit", "validate", "end"] {
            assert!(
                analysis(&format!("show {target}"), &op()).is_err(),
                "{target}"
            );
        }
    }

    #[test]
    fn show_preserves_device_position() {
        // exigence: NSO-CLI-MODE-05
        let id = DeviceId::new("r1").expect("id");
        let mut ctx = CliContext {
            mode: ModeCli::Configuration,
            position: Some(NorthboundTarget::Device {
                id: id.clone(),
                path: DataPath::root(),
            }),
        };
        let CliCommand::Define {
            target: position, ..
        } = parse_line("top port 1", &ctx, schema(), Some(schema())).expect("position YANG")
        else {
            panic!("position équipement attendue");
        };
        ctx.position = Some(position);
        let result = parse_line("show mtu", &ctx, schema(), Some(schema())).expect("show");
        let CliCommand::Show {
            target: Some(target), ..
        } = result
        else {
            panic!("cible show attendue");
        };
        assert!(matches!(
            &target,
            NorthboundTarget::Device { id: cible_id, .. } if cible_id == &id
        ));
        assert!(target.path().to_string().contains("mtu"));
    }

    #[test]
    fn completion_device_after_show_no_and_do_has_priority() {
        // exigence: NSO-CLI-COMPLETION-01
        for line in [
            "devices device r2 config top ",
            "show devices device r2 config top ",
            "no devices device r2 config top ",
        ] {
            let props = complete_now(line, &cfg(), schema(), Some(schema()));
            assert!(props.iter().any(|p| p.text == "name"), "{line}: {props:?}");
        }
        let mut nested = cfg();
        let CliCommand::Define { target, .. } = analysis("zone", &cfg()).expect("position YANG")
        else {
            panic!("position YANG attendue");
        };
        nested.position = Some(target);
        let after_do = complete_now("do ", &nested, schema(), None);
        for expected in ["show", "configure", "exit"] {
            assert!(after_do.iter().any(|p| p.text == expected), "{after_do:?}");
        }
        assert!(after_do.iter().all(|p| p.text != "top"), "{after_do:?}");
        assert!(
            complete_now("", &cfg(), schema(), None)
                .iter()
                .any(|p| p.text == "do")
        );
    }

    #[test]
    fn range_first_key_of_double_list_and_missing_value() {
        // exigence: NSO-CLI-INTERVALLE-02
        let parsed = analysis("top link A1..A3 B cost 5", &cfg()).expect("plage première clé");
        let CliCommand::MultipleTargets { targets, value, .. } = parsed else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(targets.len(), 3);
        assert!(targets.iter().all(|c| {
            let path = c.path().to_string();
            path.contains("src='A") && path.contains("dst='B'")
        }));
        assert_eq!(value.as_deref(), Some("5"));
        assert!(analysis("top port 1..3 mtu", &cfg()).is_err());
    }

    #[test]
    fn leaf_list_without_brackets_canonized() {
        // exigence: NSO-CLI-CONFIG-01
        let parsed = analysis("top tags abc", &cfg()).expect("leaf-list sans crochets");
        let CliCommand::Define { target, .. } = parsed else {
            panic!("affectation attendue");
        };
        assert!(target.path().to_string().contains("abc"));
        let parsed = analysis("top tags [1]", &cfg()).expect("leaf-list crochetée");
        let CliCommand::Define { target, .. } = parsed else {
            panic!("affectation attendue");
        };
        assert!(target.path().to_string().contains("1"));
    }

    fn path_t(steps: Vec<(&str, Predicate)>) -> DataPath {
        DataPath::from_steps(
            steps
                .into_iter()
                .map(|(name, predicate)| Step::new_value(Some("t"), name, predicate))
                .collect(),
        )
    }

    fn keys(values: &[(&str, &str)]) -> Predicate {
        Predicate::Keys(
            values
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    fn position_r1(path: DataPath) -> CliContext {
        let mut ctx = cfg();
        ctx.position = Some(NorthboundTarget::Device {
            id: DeviceId::new("r1").expect("id"),
            path,
        });
        ctx
    }

    fn paths(targets: &[NorthboundTarget]) -> Vec<DataPath> {
        targets.iter().map(|c| c.path().clone()).collect()
    }

    #[test]
    fn leaf_list_glued_bracket_loses_final_bracket() {
        // exigence: NSO-CLI-CONFIG-01
        for (line, name) in [("top nums [1]", "nums"), ("top tags [1]", "tags")] {
            let CliCommand::Define { target, .. } = analysis(line, &cfg()).expect(line) else {
                panic!("affectation attendue");
            };
            assert_eq!(
                target.path(),
                &path_t(vec![
                    ("top", Predicate::NoneValue),
                    (name, Predicate::DataValue("1".into()))
                ]),
                "{line}"
            );
        }
    }

    #[test]
    fn range_keeps_accumulated_path() {
        // exigence: NSO-CLI-INTERVALLE-02
        let CliCommand::MultipleTargets { targets, .. } =
            analysis("top link A1..A3 B cost 5", &cfg()).expect("plage")
        else {
            panic!("cibles multiples attendues");
        };
        let expected = (1..=3)
            .map(|n| {
                path_t(vec![
                    ("top", Predicate::NoneValue),
                    ("link", keys(&[("src", &format!("A{n}")), ("dst", "B")])),
                    ("cost", Predicate::NoneValue),
                ])
            })
            .collect::<Vec<_>>();
        assert_eq!(paths(&targets), expected);
        let line = "devices device r2 config top port 1..2 mtu 5";
        let CliCommand::MultipleTargets { targets, .. } =
            parse_line(line, &cfg(), schema(), Some(schema())).expect("plage équipement")
        else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(
            targets,
            (1..=2)
                .map(|n| NorthboundTarget::Device {
                    id: DeviceId::new("r2").expect("id"),
                    path: path_t(vec![
                        ("top", Predicate::NoneValue),
                        ("port", keys(&[("id", &n.to_string())])),
                        ("mtu", Predicate::NoneValue),
                    ]),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn show_range_keeps_path_and_accepts_partial_keys() {
        // exigence: NSO-CLI-INTERVALLE-02
        let CliCommand::Show {
            multiple_targets, ..
        } = analysis("show top port 1..3", &op()).expect("show plage")
        else {
            panic!("show attendu");
        };
        assert_eq!(
            paths(&multiple_targets),
            (1..=3)
                .map(|n| path_t(vec![
                    ("top", Predicate::NoneValue),
                    ("port", keys(&[("id", &n.to_string())])),
                ]))
                .collect::<Vec<_>>()
        );
        let CliCommand::Show {
            multiple_targets, ..
        } = analysis("show top link A1..A3", &op()).expect("clé partielle dans un show")
        else {
            panic!("show attendu");
        };
        assert_eq!(
            paths(&multiple_targets),
            (1..=3)
                .map(|n| path_t(vec![
                    ("top", Predicate::NoneValue),
                    ("link", keys(&[("src", &format!("A{n}"))])),
                ]))
                .collect::<Vec<_>>()
        );
        assert!(analysis("top link A1..A3", &cfg()).is_err());
    }

    #[test]
    fn abbreviation_no_targeted_device_written() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let ctx = position_r1(DataPath::root());
        let line = "n devices device r2 config top port 1";
        assert_eq!(
            targeted_device(line, &ctx).expect("équipement"),
            Some(DeviceId::new("r2").expect("id"))
        );
        assert_eq!(
            parse_line(line, &ctx, schema(), Some(schema())).expect("suppression"),
            CliCommand::Delete {
                target: NorthboundTarget::Device {
                    id: DeviceId::new("r2").expect("id"),
                    path: path_t(vec![
                        ("top", Predicate::NoneValue),
                        ("port", keys(&[("id", "1")])),
                    ]),
                }
            }
        );
    }

    #[test]
    fn show_rejects_no_same_followed_by_words() {
        // exigence: NSO-CLI-AFFICHAGE-04
        for line in ["show no port 1", "show no top port 1"] {
            let e = analysis(line, &op()).expect_err(line);
            assert_eq!(e.message, "commande intégrée interdite dans une cible show");
            assert_eq!(e.position, 5);
        }
    }

    #[test]
    fn prefix_written_wins_over_position_for_completion() {
        // exigence: NSO-CLI-COMPLETION-01
        let ctx = position_r1(path_t(vec![("top", Predicate::NoneValue)]));
        let props = complete_now("devices device r2 config ", &ctx, schema(), Some(schema()));
        let names = props.iter().map(|p| p.text.as_str()).collect::<Vec<_>>();
        assert_eq!(names, ["top", "zone"]);
    }

    #[test]
    fn header_device_only_with_provided_schema() {
        // exigence: NSO-CLI-PIPE-03
        let e = parse_line("devices device r2 config", &cfg(), schema(), Some(schema()))
            .expect_err("chemin manquant");
        assert_ne!(e.message, "schéma d'équipement requis");
        assert_eq!(e.message, "commande inconnue");
        assert_eq!(e.expected_all, ["top", "zone"]);
    }

    #[test]
    fn range_rejects_bounds_too_long_quickly() {
        // exigence: NSO-CLI-INTERVALLE-04
        let start = std::time::Instant::now();
        let line = format!("top port {}1..100000", "0".repeat(500_000));
        let e = analysis(&line, &cfg()).expect_err("borne trop longue");
        assert_eq!(e.message, "borne d'intervalle trop longue");
        let line = format!("top port {}1..3", "0".repeat(500_000));
        assert!(analysis(&line, &cfg()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn range_rejects_product_count_times_width_too_large() {
        // exigence: NSO-CLI-INTERVALLE-04
        let line = format!("top port {}1..100000", "0".repeat(59));
        let e = analysis(&line, &cfg()).expect_err("trop volumineux");
        assert_eq!(e.message, "intervalle trop volumineux");
        assert!(analysis("top port 1..100000", &cfg()).is_ok());
    }

    #[test]
    fn show_device_written_after_show() {
        // exigence: NSO-CLI-AFFICHAGE-04
        for line in [
            "show devices device r2 config top port 1",
            "show running-config devices device r2 config top port 1",
        ] {
            assert_eq!(
                targeted_device(line, &op()).expect("équipement"),
                Some(DeviceId::new("r2").expect("id")),
                "{line}"
            );
            let CliCommand::Show {
                target: Some(target), ..
            } = parse_line(line, &op(), schema(), Some(schema())).expect(line)
            else {
                panic!("cible show attendue");
            };
            assert_eq!(
                target,
                NorthboundTarget::Device {
                    id: DeviceId::new("r2").expect("id"),
                    path: path_t(vec![
                        ("top", Predicate::NoneValue),
                        ("port", keys(&[("id", "1")])),
                    ]),
                }
            );
        }
    }

    #[test]
    fn no_before_action_is_refused() {
        // exigence: NSO-CLI-COMMANDE-10
        assert!(analysis("no top restart", &cfg()).is_err());
    }

    #[test]
    fn do_realigns_positions_and_keeps_raw_length() {
        // exigence: NSO-CLI-MODE-07
        let line = "d show top unknown";
        let e = analysis(line, &cfg()).expect_err("nœud inconnu après do");
        assert_eq!(e.position, line.find("unknown").expect("position"));
        let token = lex(r"d\o").expect("token échappé").remove(0);
        assert_eq!(token.text, "do");
        assert_eq!(token.raw_len, 3);
    }

    #[test]
    fn abbreviation_ambiguous_command_with_yang_root() {
        // exigence: NSO-CLI-COMPLETION-01
        let e = analysis("t", &cfg()).expect_err("préfixe ambigu");
        assert_eq!(e.message, "préfixe ambigu");
        assert!(e.expected_all.iter().any(|x| x == "top"));
    }

    #[test]
    fn regex_filter_accepts_escapes_empty_groups_and_non_greedy() {
        // exigence: NSO-CLI-PIPE-08
        for expression in [r"c\+\+", "a+?", "()", "x[(]"] {
            assert!(
                analysis(&format!("show | include {expression}"), &op()).is_ok(),
                "{expression}"
            );
        }
        assert!(analysis(r"show | include \8", &op()).is_err());
        assert!(analysis(r"show | include \9", &op()).is_err());
    }

    #[test]
    fn filter_count_only_and_incomplete_device_header_refused() {
        // exigence: NSO-CLI-PIPE-03
        assert!(analysis("| count", &op()).is_err());
        let error = targeted_device("devices device r2 config", &op()).expect("équipement");
        assert_eq!(error, Some(DeviceId::new("r2").expect("id")));
        assert!(analysis("devices device r2 config", &cfg()).is_err());
    }

    #[test]
    fn range_on_second_key_keeps_first() {
        // exigence: NSO-CLI-INTERVALLE-02
        let c = analysis("top link A 1..3 cost 5", &cfg()).expect("plage");
        let CliCommand::MultipleTargets { targets, value, .. } = c else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(targets.len(), 3);
        assert!(
            targets
                .iter()
                .all(|c| c.path().to_string().contains("src='A'"))
        );
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("dst='2'"))
        );
        assert_eq!(value.as_deref(), Some("5"));
    }

    #[test]
    fn show_key_cited_preserves_punctuation_and_offset() {
        // exigence: NSO-CLI-ECHAPPEMENT-01
        let line = "show top link \"A..B,|!\" C";
        let c = analysis(line, &op()).expect("clé citée");
        let CliCommand::Show {
            target: Some(target), ..
        } = c
        else {
            panic!("cible show attendue");
        };
        let path = target.path().to_string();
        assert!(path.contains("A..B,|!"), "{path}");
        let e = analysis("show top unknown", &op()).expect_err("nœud absent");
        assert_eq!(e.position, 9);
        let filters = "show | count | include";
        let e = analysis(filters, &op()).expect_err("texte de filtre absent");
        assert_eq!(e.position, filters.find("include").expect("mot filtre"));
    }

    #[test]
    fn range_keeps_leading_zeros_and_positive_confirmation() {
        // exigence: NSO-CLI-INTERVALLE-01
        let c = analysis("top link A a01..a05 cost 5", &cfg()).expect("plage");
        let CliCommand::MultipleTargets { targets, .. } = c else {
            panic!("cibles multiples attendues");
        };
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("dst='a01'"))
        );
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("dst='a05'"))
        );
        assert!(analysis("commit confirmed 0", &cfg()).is_err());
    }

    #[test]
    fn value_canonized_present_on_multiple_targets() {
        // exigence: NSO-CLI-INTERVALLE-05
        let c = analysis("top port 1..3 mtu 01400", &cfg()).expect("plage");
        let CliCommand::MultipleTargets { targets, value, .. } = c else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(targets.len(), 3);
        assert!(
            targets
                .iter()
                .any(|c| c.path().to_string().contains("id='2'"))
        );
        assert_eq!(value.as_deref(), Some("1400"));
    }

    #[test]
    fn invalid_key_and_leaf_list_are_valid() {
        // exigence: NSO-CLI-CONFIG-01
        assert!(analysis("top port nope mtu 1", &cfg()).is_err());
        let c = analysis("top nums [ 001 2 003 ]", &cfg()).expect("leaf-list");
        let CliCommand::Define { target, .. } = c else {
            panic!("affectation attendue");
        };
        assert!(target.path().to_string().contains("1 2 3"));
        assert!(analysis("top nums [1 2", &cfg()).is_err());
    }

    #[test]
    fn checks_and_octal_escapes_refused() {
        // exigence: NSO-CLI-ECHAPPEMENT-04
        assert!(analysis("top comment abc\u{0001}def", &cfg()).is_err());
        assert!(analysis("show | include \"x\u{0001}y\"", &op()).is_err());
        let c = analysis("top comment \\888", &cfg()).expect("échappement littéral");
        let CliCommand::Define { value, .. } = c else {
            panic!("affectation attendue");
        };
        assert_eq!(value.as_deref(), Some("888"));
        assert!(analysis("top comment \\", &cfg()).is_err());
    }

    #[test]
    fn show_range_and_list_without_key_keep_targets() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let c = analysis("show top port 1..3", &op()).expect("show plage");
        let CliCommand::Show {
            multiple_targets, ..
        } = c
        else {
            panic!("show attendu");
        };
        assert_eq!(multiple_targets.len(), 3);
        let c = analysis("show top port", &op()).expect("show liste");
        let CliCommand::Show { target, .. } = c else {
            panic!("show attendu");
        };
        assert!(
            target
                .expect("cible liste")
                .path()
                .to_string()
                .contains("port")
        );
    }

    #[test]
    fn action_accepts_multiple_arguments() {
        // exigence: NSO-CLI-COMMANDE-10
        let c = analysis("top restart delay 5 other 6", &op()).expect("action");
        let CliCommand::Action { arguments, .. } = c else {
            panic!("action attendue");
        };
        assert_eq!(
            arguments,
            vec![("delay".into(), "5".into()), ("other".into(), "6".into())]
        );
    }

    #[test]
    fn comment_exclamation_only_at_start_of_word() {
        // exigence: NSO-CLI-ANNOTATION-01
        let c = analysis("top name abc!def", &cfg()).expect("valeur");
        let CliCommand::Define { value, .. } = c else {
            panic!("affectation attendue");
        };
        assert_eq!(value.as_deref(), Some("abc!def"));
    }

    #[test]
    fn abbrev_integrated_and_filters_retained() {
        // exigence: NSO-CLI-MODE-07
        assert_eq!(
            analysis("sh run", &op()).expect("show"),
            analysis("show running-config", &op()).expect("show")
        );
        assert_eq!(
            analysis("comm", &cfg()).expect("commit"),
            analysis("commit", &cfg()).expect("commit")
        );
        assert_eq!(
            analysis("val", &cfg()).expect("validate"),
            CliCommand::Validate
        );
        let CliCommand::Show { filters, .. } =
            analysis("do show configuration | include x", &cfg()).expect("do show")
        else {
            panic!("show attendu");
        };
        assert_eq!(filters, vec![OutputFilter::Include("x".into())]);
        assert!(analysis("top name x | include y", &cfg()).is_err());
        assert!(analysis("do show do show", &cfg()).is_err());
        assert!(analysis("", &op()).is_ok());
        assert!(analysis("commit comment a comment b", &cfg()).is_err());
    }

    #[test]
    fn show_preserves_path_and_completion_prefixes() {
        // exigence: NSO-CLI-COMPLETION-01
        let e = analysis("show top unrecognized", &op()).expect_err("nœud invalide");
        assert!("show top unrecognized".is_char_boundary(e.position));
        let p = complete_now("zo", &cfg(), schema(), None);
        assert!(p.iter().any(|x| x.text == "zone"));
        let p = complete_now("show conf", &op(), schema(), None);
        assert!(p.iter().any(|x| x.text == "configuration"));
        let p = complete_now("commit ", &cfg(), schema(), None);
        assert!(p.iter().any(|x| x.text == "confirmed"));
        assert!(
            complete_now("no ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.text == "top")
        );
        assert!(
            complete_now("do ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.text == "show")
        );
        assert!(
            complete_now("rollback ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.text == "configuration")
        );
        let p = complete_now("top name value ", &cfg(), schema(), None);
        assert!(p.is_empty());
        let p = complete_now("show top name \"x|y\" | in", &op(), schema(), None);
        assert_eq!(
            p.iter().map(|x| x.text.as_str()).collect::<Vec<_>>(),
            vec!["include"]
        );
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn measure_synthetic_schema_completion_50k() {
        // exigence: NSO-CLI-COMPLETION-01
        let mut yang =
            String::from("module perf { namespace \"urn:perf\"; prefix p; container root {");
        for index in 0..50_000 {
            yang.push_str(&format!("leaf n{index} {{ type string; }}"));
        }
        yang.push_str("} }");
        let schema = ContextBuilder::new()
            .add_module_text(&yang, FormatSource::Yang)
            .and_then(ContextBuilder::compile)
            .expect("schéma synthétique");
        let ctx = cfg();
        for run in 1..=2 {
            let start = std::time::Instant::now();
            let suggestions = complete_now("root ", &ctx, &schema, None);
            let elapsed = start.elapsed();
            assert_eq!(suggestions.len(), 50_000);
            eprintln!("completion_50k_run_{run}: {elapsed:?}");
        }
    }
}
