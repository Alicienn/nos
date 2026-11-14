//! Analyse des lignes de la CLI interactive et complétion depuis YANG (contrat de WP402, J4).
//!
//! Style **C** seul (`NSO-CLI-STYLE-01`, proche de Cisco XR) : on tape les noms des nœuds YANG séparés
//! par des espaces ; une liste est suivie de ses clés ; une feuille de sa valeur. Le style J n'est pas
//! dans J4. Les fonctions sont **pures** (aucun cœur, aucun réseau) : [`analyser_ligne`] et
//! [`completer`] se testent et se fuzzent seules. Corps : WP418.
//!
//! # Grammaire (proposée, à valider)
//!
//! | Mode | Ligne | Sens |
//! |---|---|---|
//! | opérationnel | `show configuration [<chemin>] [\| include <t> \| exclude <t> \| count \| nomore]` | affiche `running` |
//! | opérationnel | `show configuration commit changes` | différences entre `candidate` et `running` |
//! | opérationnel | `show history [<n>]` | derniers commits |
//! | opérationnel | `configure` | passe en mode configuration |
//! | configuration | `<chemin> <valeur>` | écrit une feuille ou crée une entrée (dans `candidate`) |
//! | configuration | `no <chemin>` | supprime |
//! | configuration | `show [<chemin>]` | affiche `candidate` |
//! | configuration | `validate` | valide `candidate` |
//! | configuration | `commit [confirmed [<secondes>]] [comment <t>] [label <t>] [dry-run]` | publie |
//! | configuration | `abort` | abandonne les changements (`discard-changes`) |
//! | configuration | `rollback configuration <n>` | prépare un retour à la version `n` |
//! | configuration | `top`, `up`, `exit`, `end` | navigation et sortie du mode |
//! | les deux | `?`, `help`, `exit`, `quit` | aide, sortie |
//!
//! ```no_run
//! use nos_north::cli_interactive::analyse::{analyser_ligne, ContexteCli};
//!
//! # fn exemple(schema: &nos_yang::contexte::ContexteYang) {
//! let contexte = ContexteCli::nouveau();
//! let commande = analyser_ligne("show configuration", &contexte, schema, None);
//! println!("{commande:?}");
//! # }
//! ```

use nos_data::chemin::{CheminDonnees, Etape, Predicat};
use nos_store::moteur::{IdEquipement, NumeroCommit};
use nos_yang::contexte::ContexteYang;
use nos_yang::schema::{GenreNoeud, GenreType, NoeudSchema};
use thiserror::Error;

use crate::tls::CibleNord;

/// Mode de la session.
///
/// ```
/// use nos_north::cli_interactive::analyse::ModeCli;
///
/// assert_ne!(ModeCli::Operationnel, ModeCli::Configuration);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeCli {
    /// Mode opérationnel (invite `nos# `).
    Operationnel,
    /// Mode configuration (invite `nos(config)# `), sur `candidate`.
    Configuration,
}

/// Où l'on en est dans la session : mode et position dans l'arbre.
///
/// ```
/// use nos_north::cli_interactive::analyse::{ContexteCli, ModeCli};
///
/// assert_eq!(ContexteCli::nouveau().mode, ModeCli::Operationnel);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContexteCli {
    /// Mode courant.
    pub mode: ModeCli,
    /// Position courante (`None` : racine). Change avec les entrées de liste et les conteneurs.
    pub position: Option<CibleNord>,
}

impl ContexteCli {
    /// Session neuve : mode opérationnel, à la racine. Fonction écrite.
    ///
    /// ```
    /// use nos_north::cli_interactive::analyse::ContexteCli;
    ///
    /// assert!(ContexteCli::nouveau().position.is_none());
    /// ```
    pub fn nouveau() -> ContexteCli {
        ContexteCli {
            mode: ModeCli::Operationnel,
            position: None,
        }
    }
}

/// Filtre de sortie après un `|`.
///
/// ```
/// use nos_north::cli_interactive::analyse::FiltreSortie;
///
/// assert_eq!(FiltreSortie::Compter, FiltreSortie::Compter);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FiltreSortie {
    /// `include <texte>` : garde les lignes qui contiennent le texte.
    Inclure(String),
    /// `exclude <texte>` : retire ces lignes.
    Exclure(String),
    /// `count` : nombre de lignes.
    Compter,
    /// `nomore` : pas de pagination.
    SansPagination,
    /// `more` : pagination activée.
    Pagination,
    /// `display <format>` : format de sortie.
    Afficher(String),
    /// `include -c <n> <texte>` : contexte autour des lignes retenues.
    InclureContexte(usize, String),
    /// `tab` : format tabulaire.
    Tabulaire,
    /// `select <expression>`.
    Selectionner(String),
    /// `de-select <expression>`.
    Deselectionner(String),
}

/// Ce que `show` affiche.
///
/// ```
/// use nos_north::cli_interactive::analyse::SourceShow;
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
    Historique,
}

/// Une commande de la CLI interactive, analysée.
///
/// ```
/// use nos_north::cli_interactive::analyse::CommandeCli;
///
/// assert_eq!(CommandeCli::Vide, CommandeCli::Vide);
/// ```
#[derive(Clone, PartialEq, Eq)]
pub enum CommandeCli {
    /// Ligne vide : rien.
    Vide,
    /// `show ...`.
    Show {
        /// Ce qui est affiché.
        source: SourceShow,
        /// Sous-arbre ; `None` : celui de la position courante.
        cible: Option<CibleNord>,
        /// Toutes les cibles lorsqu'une plage est utilisée dans le chemin.
        cibles_multiples: Vec<CibleNord>,
        /// Nombre d'entrées demandé (historique).
        limite: Option<usize>,
        /// Filtres `|`.
        filtres: Vec<FiltreSortie>,
    },
    /// `configure` : entre en mode configuration.
    Configurer,
    /// `<chemin> [<valeur>]` en mode configuration.
    Definir {
        /// Nœud écrit.
        cible: CibleNord,
        /// Valeur d'une feuille ; `None` pour un conteneur ou une entrée de liste.
        valeur: Option<String>,
    },
    /// `no <chemin>`.
    Supprimer {
        /// Nœud supprimé.
        cible: CibleNord,
    },
    /// `validate`.
    Valider,
    /// `commit ...`.
    Commit {
        /// `confirmed [<secondes>]`.
        confirme: Option<u32>,
        /// `comment <texte>`.
        commentaire: Option<String>,
        /// `label <texte>`.
        etiquette: Option<String>,
        /// `dry-run`.
        sans_effet: bool,
    },
    /// `abort`.
    Abandonner,
    /// `rollback configuration <n>`.
    Retour(NumeroCommit),
    /// `top`.
    Racine,
    /// `up`.
    Monter,
    /// `exit` / `end` : quitte le mode, ou la session au mode opérationnel.
    Sortir,
    /// `?` ou `help`.
    Aide,
    /// Une commande d'action YANG.
    Action {
        /// Chemin de l'action.
        cible: CibleNord,
        /// Arguments canonisés dans l'ordre de saisie.
        arguments: Vec<(String, String)>,
    },
    /// Une écriture ou suppression sur plusieurs instances.
    CiblesMultiples {
        /// Instances visées.
        cibles: Vec<CibleNord>,
        /// Valeur de la feuille visée, si elle existe.
        valeur: Option<String>,
        /// `true` pour une suppression.
        suppression: bool,
    },
}

impl std::fmt::Debug for CommandeCli {
    /// Nom de la commande ; la valeur d'un `Definir` (qui peut être un secret : clé, mot de passe de
    /// configuration) et les textes de `commit` ne sont jamais écrits.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CommandeCli::Vide => f.write_str("Vide"),
            CommandeCli::Show { source, .. } => write!(f, "Show({source:?})"),
            CommandeCli::Configurer => f.write_str("Configurer"),
            CommandeCli::Definir { cible, .. } => write!(f, "Definir({cible:?}, valeur masquée)"),
            CommandeCli::Supprimer { cible } => write!(f, "Supprimer({cible:?})"),
            CommandeCli::Valider => f.write_str("Valider"),
            CommandeCli::Commit { sans_effet, .. } => write!(f, "Commit(sans_effet={sans_effet})"),
            CommandeCli::Abandonner => f.write_str("Abandonner"),
            CommandeCli::Retour(version) => write!(f, "Retour({version:?})"),
            CommandeCli::Racine => f.write_str("Racine"),
            CommandeCli::Monter => f.write_str("Monter"),
            CommandeCli::Sortir => f.write_str("Sortir"),
            CommandeCli::Aide => f.write_str("Aide"),
            CommandeCli::Action { cible, .. } => write!(f, "Action({cible:?})"),
            CommandeCli::CiblesMultiples {
                cibles,
                suppression,
                ..
            } => write!(
                f,
                "CiblesMultiples({}, suppression={suppression})",
                cibles.len()
            ),
        }
    }
}

/// Erreur d'analyse d'une ligne : où, quoi, et ce qui était attendu (pour afficher `^`).
///
/// ```
/// use nos_north::cli_interactive::analyse::ErreurAnalyse;
///
/// let e = ErreurAnalyse { position: 3, message: "commande inconnue".to_owned(), attendus: vec!["show".to_owned()] };
/// assert!(e.to_string().contains("position 3"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{message} (position {position})")]
pub struct ErreurAnalyse {
    /// Décalage en octets du mot fautif dans la ligne.
    pub position: usize,
    /// Ce qui ne va pas, sans recopier une valeur.
    pub message: String,
    /// Mots permis à cet endroit, triés.
    pub attendus: Vec<String>,
}

/// **Première passe**, pure et sans schéma : l'équipement dans lequel la ligne (ou la position
/// courante du `contexte`) entre, s'il y en a un. Sert à charger le bon schéma avant [`analyser_ligne`]
/// ou [`completer`]. Corps : WP418.
///
/// # Erreurs
///
/// [`ErreurAnalyse`] : identifiant d'équipement mal écrit.
///
/// ```no_run
/// use nos_north::cli_interactive::analyse::{equipement_vise, ContexteCli};
///
/// let id = equipement_vise("devices device r1 config", &ContexteCli::nouveau());
/// assert!(id.is_ok());
/// ```
pub fn equipement_vise(
    ligne: &str,
    contexte: &ContexteCli,
) -> Result<Option<IdEquipement>, ErreurAnalyse> {
    if let Some(position) = position_controle(ligne) {
        return Err(erreur(position, "caractère de contrôle interdit", vec![]));
    }
    if comment_incomplet(ligne) {
        return Err(erreur(ligne.len(), "commentaire /* */ non fermé", vec![]));
    }
    let ligne = retirer_commentaire(ligne);
    let corps = premier_tube_non_cite(ligne)
        .map(|position| &ligne[..position])
        .unwrap_or(ligne);
    let mut ts = lex(corps)?;
    // `n` est l'abréviation de `no` (seule commande qui commence par `n`) : mêmes jetons que l'analyse.
    if let Some(premier) = ts.first_mut()
        && premier.texte == "n"
    {
        premier.texte = "no".to_owned();
    }
    equipement_depuis_jetons(&ts, contexte)
}

fn equipement_depuis_jetons(
    ts: &[Jeton],
    contexte: &ContexteCli,
) -> Result<Option<IdEquipement>, ErreurAnalyse> {
    // Le préfixe est aussi reconnu juste après `show` (et `do show`, source de configuration éventuelle).
    let mut i = usize::from(ts.first().is_some_and(|t| t.texte == "do"));
    if ts.get(i).is_some_and(|t| t.texte == "show") {
        i += 1;
        while ts.get(i).is_some_and(|t| {
            resolve_prefix(
                &t.texte,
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
    if let Some(debut) = debut_prefixe_equipement(ts) {
        return IdEquipement::nouveau(&ts[debut + 2].texte)
            .map(Some)
            .map_err(|_| {
                erreur(
                    ts[debut + 2].debut,
                    "identifiant d'équipement invalide",
                    vec![],
                )
            });
    }
    if let Some(CibleNord::Equipement { id, .. }) = &contexte.position {
        return Ok(Some(id.clone()));
    }
    Ok(None)
}

fn debut_prefixe_equipement(ts: &[Jeton]) -> Option<usize> {
    let debut = usize::from(ts.first().is_some_and(|t| t.texte == "no"));
    (ts.len() >= debut + 4
        && ts[debut].texte == "devices"
        && ts[debut + 1].texte == "device"
        && ts[debut + 3].texte == "config")
        .then_some(debut)
}

/// Analyse une ligne. Fonction pure, sans panique sur une entrée quelconque. Les mots sont comparés
/// par préfixe non ambigu (comme une CLI de style C) ; une ambiguïté est une erreur qui liste les mots
/// possibles. Le chemin est résolu en **deux passes** : [`equipement_vise`] (pure, sans schéma) dit
/// si la ligne entre dans `devices device <id> config` ; l'appelant charge alors le schéma de cet
/// équipement (`Coeur::schema_equipement`) et le passe ici en `schema_equipement` (`None` si la ligne
/// reste dans l'arbre du serveur). Corps : WP418.
///
/// # Erreurs
///
/// [`ErreurAnalyse`].
///
/// ```no_run
/// use nos_north::cli_interactive::analyse::{analyser_ligne, CommandeCli, ContexteCli};
///
/// # fn exemple(schema: &nos_yang::contexte::ContexteYang) {
/// let c = analyser_ligne("", &ContexteCli::nouveau(), schema, None);
/// assert_eq!(c, Ok(CommandeCli::Vide));
/// # }
/// ```
pub fn analyser_ligne(
    ligne: &str,
    contexte: &ContexteCli,
    schema_serveur: &ContexteYang,
    schema_equipement: Option<&ContexteYang>,
) -> Result<CommandeCli, ErreurAnalyse> {
    analyser_interne(ligne, contexte, schema_serveur, schema_equipement, false)
}
fn analyser_interne(
    ligne: &str,
    contexte: &ContexteCli,
    schema_serveur: &ContexteYang,
    schema_equipement: Option<&ContexteYang>,
    cible_show: bool,
) -> Result<CommandeCli, ErreurAnalyse> {
    if ligne.len() >= 1_048_576 {
        return Err(erreur(0, "ligne trop longue (limite 1 Mio)", vec![]));
    }
    if let Some(position) = position_controle(ligne) {
        return Err(erreur(position, "caractère de contrôle interdit", vec![]));
    }
    if comment_incomplet(ligne) {
        return Err(erreur(ligne.len(), "commentaire /* */ non fermé", vec![]));
    }
    let ligne = retirer_commentaire(ligne);
    let (corps, filtres) = split_pipe(ligne)?;
    let mut ts = lex(corps)?;
    if ts.is_empty() {
        if !filtres.is_empty() {
            return Err(erreur(0, "un filtre exige une commande show", vec![]));
        }
        return Ok(CommandeCli::Vide);
    }
    if cible_show
        && ts.len() == 1
        && ["show", "do", "no", "top", "up", "commit", "validate", "end"]
            .contains(&ts[0].texte.as_str())
    {
        return Err(erreur(
            ts[0].debut,
            "commande intégrée interdite dans une cible show",
            vec![],
        ));
    }
    let commandes: &[&str] = if contexte.mode == ModeCli::Operationnel {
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
    if !ts[0].texte.is_empty() {
        let candidates = commandes
            .iter()
            .filter(|word| word.starts_with(&ts[0].texte))
            .copied()
            .collect::<Vec<_>>();
        let schema_position = contexte.position.as_ref();
        let schema_local =
            if schema_position.is_some_and(|p| matches!(p, CibleNord::Equipement { .. })) {
                schema_equipement.unwrap_or(schema_serveur)
            } else {
                schema_serveur
            };
        let schema_enfants = schema_position
            .and_then(|p| noeud_position(schema_local, p.chemin()))
            .map(|n| n.enfants_donnees())
            .unwrap_or_else(|| schema_local.racines());
        let schema_exact = schema_enfants.iter().any(|n| n.nom() == ts[0].texte);
        if ts[0].texte.len() == 1 && !schema_exact {
            let schema_matches = schema_enfants
                .iter()
                .filter(|n| n.nom().starts_with(&ts[0].texte))
                .map(|n| n.nom().to_owned())
                .collect::<Vec<_>>();
            if !candidates.is_empty() && !schema_matches.is_empty() {
                let mut expected = candidates
                    .iter()
                    .map(|x| (*x).to_owned())
                    .collect::<Vec<_>>();
                expected.extend(schema_matches);
                return Err(erreur(ts[0].debut, "préfixe ambigu", expected));
            }
        }
        if candidates.len() == 1 && !schema_exact {
            ts[0].texte = candidates[0].to_owned();
        }
    }
    let mot = |i: usize| ts.get(i).map(|x| x.texte.as_str()).unwrap_or("");
    if cible_show && ["no", "do", "show"].contains(&mot(0)) {
        return Err(erreur(
            ts[0].debut,
            "commande intégrée interdite dans une cible show",
            vec![],
        ));
    }
    let commande_show = mot(0) == "show" || (mot(0) == "do" && mot(1) == "show");
    if !filtres.is_empty() && !commande_show {
        return Err(erreur(
            ts[0].debut,
            "les filtres de sortie exigent show",
            vec![],
        ));
    }
    if contexte.mode == ModeCli::Operationnel
        && ts.len() == 1
        && !mot(0).is_empty()
        && "configure".starts_with(mot(0))
    {
        return Ok(CommandeCli::Configurer);
    }
    if contexte.mode == ModeCli::Configuration && !cible_show && mot(0) == "do" {
        let rest_corps = &corps[ts[0].debut + first_raw_len..];
        let nested = lex(rest_corps)?;
        if nested.first().is_some_and(|t| t.texte == "do") {
            return Err(erreur(ts[0].debut, "do imbriqué interdit", vec![]));
        }
        let rest = &ligne[ts[0].debut + first_raw_len..];
        let offset = ts[0].debut.saturating_add(first_raw_len);
        return analyser_interne(
            rest,
            &ContexteCli::nouveau(),
            schema_serveur,
            schema_equipement,
            false,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        });
    }
    if !cible_show && (mot(0) == "?" || mot(0) == "help") && ts.len() == 1 {
        return Ok(CommandeCli::Aide);
    }
    if !cible_show && (mot(0) == "exit" || mot(0) == "quit" || mot(0) == "end") && ts.len() == 1 {
        return Ok(CommandeCli::Sortir);
    }
    if mot(0) == "configure" && ts.len() == 1 && contexte.mode == ModeCli::Operationnel {
        return Ok(CommandeCli::Configurer);
    }
    if contexte.mode == ModeCli::Configuration {
        match mot(0) {
            "configure" => return Err(erreur(ts[0].debut, "configure est déjà actif", vec![])),
            "top" if ts.len() == 1 && !cible_show => return Ok(CommandeCli::Racine),
            "up" if ts.len() == 1 && !cible_show => return Ok(CommandeCli::Monter),
            "validate" if ts.len() == 1 && !cible_show => return Ok(CommandeCli::Valider),
            "abort" | "revert" if ts.len() == 1 && !cible_show => {
                return Ok(CommandeCli::Abandonner);
            }
            "commit" if !cible_show => return parse_commit(&ts),
            "rollback" if !cible_show && mot(1) == "configuration" && ts.len() == 3 => {
                return mot(2)
                    .parse::<u64>()
                    .map(|n| CommandeCli::Retour(NumeroCommit(n)))
                    .map_err(|_| erreur(ts[2].debut, "numéro de commit invalide", vec![]));
            }
            "show" if !cible_show => {
                return parse_show(
                    corps,
                    &ts,
                    contexte,
                    schema_serveur,
                    schema_equipement,
                    filtres,
                    SourceShow::Candidate,
                );
            }
            _ => {}
        }
    } else {
        match mot(0) {
            "show" if !cible_show => {
                return parse_show(
                    corps,
                    &ts,
                    contexte,
                    schema_serveur,
                    schema_equipement,
                    filtres,
                    SourceShow::Running,
                );
            }
            "configure" => {
                return Err(erreur(
                    ts[0].debut,
                    "arguments inattendus après configure",
                    vec![],
                ));
            }
            _ => {}
        }
    }
    let mut debut = 0;
    let suppression = mot(0) == "no";
    if suppression {
        debut = 1;
    }
    let prefixe_equipement = debut_prefixe_equipement(&ts).is_some();
    let equip = equipement_depuis_jetons(&ts, contexte)?.or_else(|| {
        contexte
            .position
            .as_ref()
            .and_then(|c| c.equipement().cloned())
    });
    let (schema, base) = if let Some(id) = equip {
        let s = schema_equipement.ok_or_else(|| erreur(0, "schéma d'équipement requis", vec![]))?;
        (
            s,
            if prefixe_equipement {
                CibleNord::Equipement {
                    id,
                    chemin: CheminDonnees::racine(),
                }
            } else {
                contexte.position.clone().unwrap_or(CibleNord::Equipement {
                    id,
                    chemin: CheminDonnees::racine(),
                })
            },
        )
    } else {
        (
            schema_serveur,
            contexte
                .position
                .clone()
                .unwrap_or_else(|| CibleNord::Serveur(CheminDonnees::racine())),
        )
    };
    if let CibleNord::Equipement { .. } = &base
        && schema_equipement.is_none()
    {
        return Err(erreur(0, "schéma d'équipement requis", vec![]));
    }
    let mut idx = debut;
    // Préfixe d'entrée dans le serveur/équipement.
    let explicit_debut = usize::from(suppression);
    let explicit_equipement = debut_prefixe_equipement(&ts).is_some();
    if explicit_equipement {
        idx = explicit_debut + 4;
    }
    let base_schema = if base.chemin().est_racine() {
        None
    } else {
        noeud_position(schema, base.chemin())
    };
    let mut courant = base_schema;
    let mut chemin = base.chemin().clone();
    let mut n = 0;
    while idx < ts.len() {
        let enfants = if let Some(p) = courant {
            p.enfants_donnees()
        } else {
            schema.racines()
        };
        let node = match resoudre_mot(&enfants, &ts[idx].texte) {
            Ok(x) => x,
            Err(v) => {
                return Err(erreur(
                    ts[idx].debut,
                    if v.len() > 1 {
                        "mot ambigu"
                    } else {
                        "mot inconnu ou inattendu"
                    },
                    v,
                ));
            }
        };
        if contexte.mode == ModeCli::Configuration && !node.est_config() && !cible_show {
            return Err(erreur(
                ts[idx].debut,
                "nœud en lecture seule dans le mode configuration",
                vec![],
            ));
        }
        let module = Some(node.module());
        idx += 1;
        let pred = match node.genre() {
            GenreNoeud::Liste => {
                let keys = node.cles();
                let mut vals = Vec::new();
                for key in keys {
                    if idx >= ts.len() && cible_show {
                        break;
                    }
                    if idx >= ts.len() {
                        return Err(erreur(
                            ligne.len(),
                            "clé de liste manquante",
                            vec![key.nom().to_owned()],
                        ));
                    }
                    let val = &ts[idx];
                    if !val.cite && (val.texte.contains("..") || val.texte.contains(',')) {
                        let parts = val.texte.split(',').collect::<Vec<_>>();
                        if parts.len() > 100000 {
                            return Err(erreur(val.debut, "intervalle trop grand", vec![]));
                        }
                        idx += 1;
                        if contexte.mode == ModeCli::Operationnel && mot(0) != "show" {
                            return Err(erreur(
                                val.debut,
                                "écriture par intervalle réservée au mode configuration",
                                vec![],
                            ));
                        }
                        return parse_multi(
                            CiblePlage {
                                base: base.clone(),
                                chemin: chemin.clone(),
                                montrer: cible_show,
                                node,
                                module,
                                cle: key,
                                cles_precedentes: vals,
                                suppression,
                                pos: val.debut,
                            },
                            parts,
                            ts.get(idx..).unwrap_or(&[]),
                        );
                    }
                    vals.push((
                        key.nom().to_owned(),
                        key.canoniser(&val.texte)
                            .map_err(|_| erreur(val.debut, "clé de liste invalide", vec![]))?
                            .texte,
                    ));
                    idx += 1;
                }
                Predicat::Cles(vals)
            }
            GenreNoeud::ListeFeuilles => {
                if idx >= ts.len() && cible_show {
                    Predicat::Aucun
                } else {
                    if idx >= ts.len() {
                        return Err(erreur(
                            ligne.len(),
                            "valeur de leaf-list attendue",
                            vec!["valeur".into()],
                        ));
                    }
                    let v = if ts[idx].texte == "[" {
                        idx += 1;
                        let mut valeurs = Vec::new();
                        while idx < ts.len() && ts[idx].texte != "]" {
                            valeurs.push(ts[idx].texte.clone());
                            idx += 1;
                        }
                        if idx >= ts.len() || valeurs.is_empty() {
                            return Err(erreur(
                                ligne.len(),
                                "liste de valeurs incomplète",
                                vec!["]".into()],
                            ));
                        }
                        idx += 1;
                        valeurs
                            .into_iter()
                            .map(|value| {
                                node.canoniser(&value).map(|v| v.texte).map_err(|_| {
                                    erreur(
                                        ts[idx.saturating_sub(1)].debut,
                                        "valeur de leaf-list invalide",
                                        vec![],
                                    )
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .join(" ")
                    } else if ts[idx].texte.starts_with('[') {
                        let mut values = vec![
                            ts[idx]
                                .texte
                                .trim_start_matches('[')
                                .trim_end_matches(']')
                                .to_owned(),
                        ];
                        idx += 1;
                        while idx < ts.len() && !ts[idx - 1].texte.ends_with(']') {
                            values.push(ts[idx].texte.trim_end_matches(']').to_owned());
                            idx += 1;
                        }
                        if !ts
                            .get(idx.saturating_sub(1))
                            .is_some_and(|x| x.texte.ends_with(']'))
                        {
                            return Err(erreur(
                                ligne.len(),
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
                                node.canoniser(&value).map(|v| v.texte).map_err(|_| {
                                    erreur(
                                        ts[idx.saturating_sub(1)].debut,
                                        "valeur de leaf-list invalide",
                                        vec![],
                                    )
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?
                            .join(" ")
                    } else {
                        let v = node
                            .canoniser(&ts[idx].texte)
                            .map_err(|_| {
                                erreur(ts[idx].debut, "valeur de leaf-list invalide", vec![])
                            })?
                            .texte;
                        idx += 1;
                        v
                    };
                    Predicat::Valeur(v)
                }
            }
            _ => Predicat::Aucun,
        };
        let mut etapes = chemin.etapes().to_vec();
        etapes.push(Etape::nouvelle(module, node.nom(), pred));
        chemin = CheminDonnees::depuis_etapes(etapes);
        courant = Some(node);
        n += 1;
        match node.genre() {
            GenreNoeud::Feuille => {
                if suppression && idx >= ts.len() {
                    if contexte.mode == ModeCli::Operationnel {
                        return Err(erreur(
                            ts.last().map(|t| t.debut).unwrap_or(0),
                            "suppression réservée au mode configuration",
                            vec![],
                        ));
                    }
                    let cible = avec_chemin(base, chemin);
                    return Ok(CommandeCli::Supprimer { cible });
                }
                if node.type_feuille().map(|t| t.genre()) == Some(GenreType::Vide) {
                    if idx < ts.len() {
                        return Err(erreur(
                            ts[idx].debut,
                            "cette feuille n'accepte pas de valeur",
                            vec![],
                        ));
                    }
                    break;
                }
                if idx >= ts.len() && cible_show {
                    let cible = avec_chemin(base, chemin);
                    return Ok(CommandeCli::Definir {
                        cible,
                        valeur: None,
                    });
                }
                if idx >= ts.len() {
                    return Err(erreur(
                        ligne.len(),
                        "valeur manquante",
                        vec![
                            format!(
                                "{:?}",
                                node.type_feuille()
                                    .map(|t| t.genre())
                                    .unwrap_or(GenreType::Chaine)
                            )
                            .to_lowercase(),
                        ],
                    ));
                }
                let val = &ts[idx];
                if val.texte.chars().any(char::is_control) {
                    return Err(erreur(
                        val.debut,
                        "valeur contenant un caractère de contrôle",
                        vec![],
                    ));
                }
                let v = node
                    .canoniser(&val.texte)
                    .map_err(|_| {
                        let expected = node
                            .type_feuille()
                            .map(|t| t.enumerations().into_iter().map(|x| x.0).collect())
                            .unwrap_or_default();
                        erreur(val.debut, "valeur invalide pour le type YANG", expected)
                    })?
                    .texte;
                idx += 1;
                if idx < ts.len() {
                    return Err(erreur(
                        ts[idx].debut,
                        "mot inattendu après la valeur",
                        vec![],
                    ));
                }
                let cible = avec_chemin(base, chemin);
                if contexte.mode == ModeCli::Operationnel && !cible_show {
                    return Err(erreur(
                        val.debut,
                        "une affectation exige le mode configuration",
                        vec!["configure".into()],
                    ));
                }
                return Ok(if n > 0 {
                    if suppression {
                        CommandeCli::Supprimer { cible }
                    } else {
                        CommandeCli::Definir {
                            cible,
                            valeur: Some(v),
                        }
                    }
                } else {
                    CommandeCli::Vide
                });
            }
            GenreNoeud::Action => {
                if suppression {
                    return Err(erreur(
                        ts[idx.saturating_sub(1)].debut,
                        "une action ne peut pas être supprimée",
                        vec![],
                    ));
                }
                let mut arguments = Vec::new();
                if idx < ts.len() {
                    let parent_arg = node
                        .enfants_donnees()
                        .into_iter()
                        .find(|n| n.nom() == "input")
                        .unwrap_or(node);
                    while idx < ts.len() {
                        let children = parent_arg.enfants_donnees();
                        let arg = resoudre_mot(&children, &ts[idx].texte).map_err(|att| {
                            erreur(ts[idx].debut, "argument d'action inconnu", att)
                        })?;
                        idx += 1;
                        if idx >= ts.len() {
                            return Err(erreur(
                                ligne.len(),
                                "valeur d'argument manquante",
                                vec![arg.nom().to_owned()],
                            ));
                        }
                        let value = arg
                            .canoniser(&ts[idx].texte)
                            .map_err(|_| {
                                erreur(ts[idx].debut, "valeur d'argument invalide", vec![])
                            })?
                            .texte;
                        arguments.push((arg.nom().to_owned(), value));
                        idx += 1;
                    }
                }
                return Ok(CommandeCli::Action {
                    cible: avec_chemin(base, chemin),
                    arguments,
                });
            }
            _ => {}
        }
    }
    if n == 0 {
        return Err(erreur(
            ts.get(debut).map(|t| t.debut).unwrap_or(0),
            "commande inconnue",
            schema
                .racines()
                .iter()
                .map(|x| x.nom().to_owned())
                .collect(),
        ));
    }
    let cible = avec_chemin(base, chemin);
    if contexte.mode == ModeCli::Operationnel && !cible_show {
        return Err(erreur(
            ligne.len(),
            "une affectation exige le mode configuration",
            vec!["configure".into()],
        ));
    }
    if suppression {
        Ok(CommandeCli::Supprimer { cible })
    } else {
        Ok(CommandeCli::Definir {
            cible,
            valeur: None,
        })
    }
}

/// Genre d'une proposition de complétion.
///
/// ```
/// use nos_north::cli_interactive::analyse::GenreProposition;
///
/// assert_ne!(GenreProposition::Commande, GenreProposition::Noeud);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GenreProposition {
    /// Commande de la CLI.
    Commande,
    /// Nœud YANG.
    Noeud,
    /// Valeur possible (énumération, booléen, `leafref`).
    Valeur,
}

/// Une proposition de complétion.
///
/// ```
/// use nos_north::cli_interactive::analyse::{GenreProposition, Proposition};
///
/// let p = Proposition { texte: "interface".to_owned(), aide: None, genre: GenreProposition::Noeud };
/// assert_eq!(p.texte, "interface");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proposition {
    /// Mot proposé.
    pub texte: String,
    /// Courte description (`description` YANG, première phrase).
    pub aide: Option<String>,
    /// Genre.
    pub genre: GenreProposition,
}

/// Propose les mots possibles à la fin de `ligne_avant_curseur` (touche tabulation ou `?`), triés,
/// sans doublon. Depuis YANG : enfants du nœud courant, valeurs d'une énumération. Fonction pure.
/// Corps : WP418.
///
/// ```no_run
/// use nos_north::cli_interactive::analyse::{completer, ContexteCli};
///
/// # fn exemple(schema: &nos_yang::contexte::ContexteYang) {
/// let propositions = completer("show conf", &ContexteCli::nouveau(), schema, None);
/// println!("{}", propositions.len());
/// # }
/// ```
pub fn completer(
    ligne_avant_curseur: &str,
    contexte: &ContexteCli,
    schema_serveur: &ContexteYang,
    schema_equipement: Option<&ContexteYang>,
) -> Vec<Proposition> {
    if ligne_avant_curseur.len() > 1_048_576 {
        return vec![];
    }
    if position_controle(ligne_avant_curseur).is_some() {
        return vec![];
    }
    if let Some(p) = dernier_tube_non_cite(ligne_avant_curseur) {
        {
            let prefixe = ligne_avant_curseur[p + 1..].trim();
            let mut disponibles = vec![
                "count", "display", "exclude", "include", "more", "nomore", "tab",
            ];
            if ligne_avant_curseur[..p].trim_start().starts_with("show") {
                disponibles.extend(["select", "de-select"]);
            }
            return prop_mots(
                disponibles
                    .into_iter()
                    .filter(|x| x.starts_with(prefixe))
                    .map(str::to_owned)
                    .collect(),
                "Filtre",
                GenreProposition::Commande,
            );
        }
    }
    let (corps, pipe) = match split_pipe(ligne_avant_curseur) {
        Ok(x) => x,
        Err(_) => return vec![],
    };
    let aide_interrogative = corps.trim_end().ends_with('?');
    let texte = if aide_interrogative {
        corps.trim_end().trim_end_matches('?')
    } else {
        corps
    };
    let ts = match lex(texte) {
        Ok(x) => x,
        Err(_) => return vec![],
    };
    if !pipe.is_empty() || corps.trim_end().ends_with('|') {
        let mut v = vec![
            "count", "display", "exclude", "include", "more", "nomore", "tab",
        ];
        if ts.first().is_some_and(|t| t.texte == "show") {
            v.extend(["de-select", "select"]);
        }
        return prop_mots(
            v.into_iter().map(str::to_owned).collect(),
            "Filtre de sortie",
            GenreProposition::Commande,
        );
    }
    let prefixe = if aide_interrogative || texte.ends_with(char::is_whitespace) {
        String::new()
    } else {
        ts.last().map(|x| x.texte.clone()).unwrap_or_default()
    };
    let complet = if prefixe.is_empty() {
        &ts[..]
    } else {
        &ts[..ts.len().saturating_sub(1)]
    };
    let mut commande = Vec::new();
    if complet.is_empty() {
        commande = if contexte.mode == ModeCli::Operationnel {
            vec!["configure", "exit", "help", "quit", "show"]
        } else {
            vec![
                "abort", "commit", "do", "end", "exit", "help", "no", "revert", "rollback", "show",
                "top", "up", "validate",
            ]
        };
    }
    if !commande.is_empty() {
        let mut props = prop_mots(
            commande
                .iter()
                .map(|s| s.to_string())
                .filter(|s| s.starts_with(&prefixe))
                .collect(),
            "Commande CLI",
            GenreProposition::Commande,
        );
        if contexte.mode == ModeCli::Configuration {
            let roots = schema_serveur
                .racines()
                .into_iter()
                .filter(|n| n.est_config())
                .collect::<Vec<_>>();
            let mut counts = std::collections::BTreeMap::<&str, usize>::new();
            for n in &roots {
                *counts.entry(n.nom()).or_default() += 1;
            }
            props.extend(
                roots
                    .into_iter()
                    .filter(|n| n.nom().starts_with(&prefixe))
                    .map(|n| Proposition {
                        texte: if counts.get(n.nom()).copied().unwrap_or(0) > 1 {
                            format!("{}:{}", n.module(), n.nom())
                        } else {
                            n.nom().to_owned()
                        },
                        aide: description_aide(n.description()),
                        genre: GenreProposition::Noeud,
                    }),
            );
            props.sort_by(|a, b| a.texte.cmp(&b.texte));
            props.dedup_by(|a, b| a.texte == b.texte);
        }
        return props;
    }
    let has_do = ts.first().is_some_and(|t| t.texte == "do");
    if has_do && complet.len() == 1 {
        return prop_mots(
            ["configure", "exit", "help", "quit", "show"]
                .into_iter()
                .filter(|x| x.starts_with(&prefixe))
                .map(str::to_owned)
                .collect(),
            "Commande CLI",
            GenreProposition::Commande,
        );
    }
    if (ts.first().is_some_and(|t| t.texte == "show")
        || (has_do && ts.get(1).is_some_and(|t| t.texte == "show")))
        && complet.len() == 1 + usize::from(has_do)
    {
        let choices = [
            "candidate",
            "commit",
            "configuration",
            "full-configuration",
            "history",
            "running-config",
        ];
        return prop_mots(
            choices
                .into_iter()
                .filter(|x| x.starts_with(&prefixe))
                .map(str::to_owned)
                .collect(),
            "Commande show",
            GenreProposition::Commande,
        );
    }
    if ts.first().is_some_and(|t| t.texte == "commit") && complet.len() == 1 {
        let choices = ["confirmed", "dry-run", "check", "comment", "label"];
        return prop_mots(
            choices
                .into_iter()
                .filter(|x| x.starts_with(&prefixe))
                .map(str::to_owned)
                .collect(),
            "Option commit",
            GenreProposition::Commande,
        );
    }
    if ts.first().is_some_and(|t| t.texte == "rollback") && complet.len() == 1 {
        return prop_mots(
            ["configuration"]
                .into_iter()
                .filter(|x| x.starts_with(&prefixe))
                .map(str::to_owned)
                .collect(),
            "Commande rollback",
            GenreProposition::Commande,
        );
    }
    let mode_show = ts.first().is_some_and(|t| t.texte == "show")
        || (has_do && ts.get(1).is_some_and(|t| t.texte == "show"));
    let mut idx =
        usize::from(mode_show) + usize::from(ts.first().is_some_and(|t| t.texte == "no") || has_do);
    while idx < complet.len()
        && [
            "running-config",
            "configuration",
            "candidate",
            "full-configuration",
        ]
        .contains(&complet[idx].texte.as_str())
    {
        idx += 1;
    }
    let debut_equipement = complet.get(idx..).and_then(debut_prefixe_equipement);
    let explicit_equipement = debut_equipement.is_some();
    let schema = if explicit_equipement {
        idx += debut_equipement.unwrap_or(0) + 4;
        let Some(s) = schema_equipement else {
            return vec![];
        };
        s
    } else if !has_do
        && contexte
            .position
            .as_ref()
            .is_some_and(|p| matches!(p, CibleNord::Equipement { .. }))
    {
        let Some(s) = schema_equipement else {
            return vec![];
        };
        s
    } else {
        schema_serveur
    };
    let mut parent: Option<NoeudSchema<'_>> = if explicit_equipement || has_do {
        None
    } else {
        contexte
            .position
            .as_ref()
            .and_then(|c| noeud_position(schema, c.chemin()))
    };
    let mut attente_valeur: Option<NoeudSchema<'_>> = None;
    while idx < complet.len() {
        let children = if let Some(p) = parent {
            p.enfants_donnees()
        } else {
            schema.racines()
        };
        let (node, _) = match resoudre_mot(&children, &complet[idx].texte) {
            Ok(x) => (x, ()),
            Err(_) => return vec![],
        };
        if node.genre() == GenreNoeud::Liste {
            idx += 1;
            for _ in node.cles() {
                if idx >= complet.len() {
                    return vec![Proposition {
                        texte: "<clé>".into(),
                        aide: Some("Valeur de clé attendue".into()),
                        genre: GenreProposition::Valeur,
                    }];
                }
                idx += 1;
            }
        } else if node.genre() == GenreNoeud::Feuille {
            attente_valeur = Some(node);
            idx += 1;
            if idx < complet.len() {
                idx += 1;
                attente_valeur = None;
            }
        } else {
            idx += 1;
        }
        parent = Some(node);
    }
    if let Some(n) = attente_valeur {
        if n.type_feuille()
            .is_some_and(|t| t.genre() == GenreType::Vide)
        {
            return vec![];
        }
        let mut vals = if let Some(t) = n.type_feuille() {
            match t.genre() {
                GenreType::Enumeration => t.enumerations().into_iter().map(|x| x.0).collect(),
                GenreType::Booleen => vec!["false".into(), "true".into()],
                _ => vec![],
            }
        } else {
            vec![]
        };
        vals.sort();
        if vals.is_empty() {
            vals.push(format!(
                "<{}>",
                n.type_feuille()
                    .map(|t| format!("{:?}", t.genre()).to_lowercase())
                    .unwrap_or_else(|| "valeur".into())
            ));
        }
        return vals
            .into_iter()
            .filter(|x| x.starts_with(&prefixe))
            .map(|texte| Proposition {
                texte,
                aide: Some(format!(
                    "Valeur YANG : {}",
                    n.type_feuille()
                        .map(|t| format!("{:?}", t.genre()).to_lowercase())
                        .unwrap_or_default()
                )),
                genre: GenreProposition::Valeur,
            })
            .collect();
    }
    let children = if let Some(p) = parent {
        p.enfants_donnees()
    } else {
        schema.racines()
    };
    let module_unique = children
        .first()
        .map(|first| children.iter().all(|node| node.module() == first.module()))
        .unwrap_or(true);
    let mut noms = std::collections::HashMap::<&str, usize>::new();
    if !module_unique {
        for node in &children {
            *noms.entry(node.nom()).or_default() += 1;
        }
    }
    let mut propositions = Vec::new();
    for node in children {
        if contexte.mode == ModeCli::Configuration && !node.est_config() {
            continue;
        }
        let nom = node.nom().to_owned();
        if !nom.starts_with(&prefixe) {
            continue;
        }
        let duplicate = !module_unique && noms.get(nom.as_str()).copied().unwrap_or(0) > 1;
        let text = if duplicate {
            format!("{}:{}", node.module(), nom)
        } else {
            nom
        };
        propositions.push(Proposition {
            texte: text,
            aide: description_aide(node.description()),
            genre: GenreProposition::Noeud,
        });
    }
    propositions.sort_by(|a, b| a.texte.cmp(&b.texte));
    propositions.dedup_by(|a, b| a.texte == b.texte);
    propositions
}

#[derive(Clone)]
struct Jeton {
    texte: String,
    debut: usize,
    raw_len: usize,
    cite: bool,
}
fn erreur(position: usize, message: &str, mut attendus: Vec<String>) -> ErreurAnalyse {
    attendus.sort();
    attendus.dedup();
    ErreurAnalyse {
        position,
        message: message.to_owned(),
        attendus,
    }
}
fn position_controle(s: &str) -> Option<usize> {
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
fn retirer_commentaire(s: &str) -> &str {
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
fn comment_incomplet(s: &str) -> bool {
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
fn lex(s: &str) -> Result<Vec<Jeton>, ErreurAnalyse> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        if let Some(ch) = s
            .get(i..)
            .and_then(|tail| tail.chars().next())
            .filter(|ch| ch.is_whitespace())
        {
            i += ch.len_utf8();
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
                    return Err(erreur(i - 1, "barre oblique inverse finale", vec![]));
                }
                let x = b[i];
                if matches!(x, b'8' | b'9') && !b.get(i + 1).is_some_and(u8::is_ascii_digit) {
                    return Err(erreur(i - 1, "échappement octal invalide", vec![]));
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
                    if let Some(ch) = s.get(i..).and_then(|tail| tail.chars().next()) {
                        v.push(ch);
                        i += ch.len_utf8();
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
                if let Some(ch) = s.get(i..).and_then(|tail| tail.chars().next()) {
                    v.push(ch);
                    i += ch.len_utf8();
                } else {
                    i += 1;
                }
            } else {
                v.push(c as char);
                i += 1;
            }
        }
        if quote != 0 {
            return Err(erreur(start, "guillemet non fermé", vec![]));
        }
        if v.chars().any(char::is_control) {
            return Err(erreur(start, "caractère de contrôle interdit", vec![]));
        }
        out.push(Jeton {
            texte: v,
            debut: start,
            raw_len: i.saturating_sub(start),
            cite,
        });
    }
    Ok(out)
}
fn split_pipe(s: &str) -> Result<(&str, Vec<FiltreSortie>), ErreurAnalyse> {
    let p = premier_tube_non_cite(s);
    let Some(pos) = p else {
        return Ok((s, Vec::new()));
    };
    let mut f = Vec::new();
    let rest = &s[pos + 1..];
    let parts = segments_tube(rest);
    for (part, relatif) in parts {
        let t = part.trim();
        if t.is_empty() {
            return Err(erreur(pos + 1 + relatif, "filtre vide", vec![]));
        }
        let offset = pos + 1 + relatif + part.len().saturating_sub(part.trim_start().len());
        let ft = lex(t).map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        let raw = ft.first().map(|x| x.texte.as_str()).unwrap_or("");
        let v = ft.get(1).map(|x| x.texte.as_str()).unwrap_or("");
        let motif = ft.get(1).and_then(|token| {
            let end = token.debut.checked_add(token.raw_len)?;
            let raw = t.get(token.debut..end)?;
            Some(
                raw.strip_prefix('"')
                    .and_then(|x| x.strip_suffix('"'))
                    .or_else(|| raw.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                    .unwrap_or(raw),
            )
        });
        if ft.iter().any(|token| token.texte.len() > 4096) {
            return Err(erreur(offset, "texte de filtre trop long", vec![]));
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
        let possibles = known
            .iter()
            .filter(|x| x.starts_with(raw))
            .collect::<Vec<_>>();
        let k = if exact {
            raw
        } else if possibles.len() == 1 {
            possibles[0]
        } else {
            return Err(erreur(
                offset,
                "filtre inconnu ou ambigu",
                known.iter().map(|x| x.to_string()).collect(),
            ));
        };
        f.push(match k {
            "count" if ft.len() == 1 => FiltreSortie::Compter,
            "nomore" if ft.len() == 1 => FiltreSortie::SansPagination,
            "more" if ft.len() == 1 => FiltreSortie::Pagination,
            "tab" if ft.len() == 1 => FiltreSortie::Tabulaire,
            "include" if v == "-c" => {
                let n = ft
                    .get(2)
                    .and_then(|x| x.texte.parse::<usize>().ok())
                    .filter(|n| *n <= 100_000)
                    .ok_or_else(|| erreur(offset, "contexte include invalide", vec![]))?;
                let texte = ft
                    .get(3)
                    .map(|x| x.texte.clone())
                    .filter(|x| !x.is_empty())
                    .ok_or_else(|| erreur(offset, "texte include manquant", vec![]))?;
                if ft.len() != 4 {
                    return Err(erreur(offset, "mots en trop après include", vec![]));
                }
                FiltreSortie::InclureContexte(n, texte)
            }
            "include"
                if motif.is_some_and(|p| !p.is_empty() && regex_syntax_ok(p)) && ft.len() == 2 =>
            {
                FiltreSortie::Inclure(motif.unwrap_or(v).to_owned())
            }
            "exclude"
                if motif.is_some_and(|p| !p.is_empty() && regex_syntax_ok(p)) && ft.len() == 2 =>
            {
                FiltreSortie::Exclure(motif.unwrap_or(v).to_owned())
            }
            "display" if ["json", "xml", "keypath", "xpath", "curly-braces"].contains(&v) => {
                if ft.len() != 2 {
                    return Err(erreur(offset, "mots en trop après display", vec![]));
                }
                FiltreSortie::Afficher(v.to_owned())
            }
            "select" if !v.is_empty() && ft.len() == 2 => FiltreSortie::Selectionner(v.to_owned()),
            "de-select" if !v.is_empty() && ft.len() == 2 => {
                FiltreSortie::Deselectionner(v.to_owned())
            }
            _ => {
                return Err(erreur(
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
fn premier_tube_non_cite(s: &str) -> Option<usize> {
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
fn dernier_tube_non_cite(s: &str) -> Option<usize> {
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
fn segments_tube(s: &str) -> Vec<(&str, usize)> {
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
/// type `FiltreSortie`; les motifs sont bornés et cette validation n'utilise aucun moteur à retour arrière.
fn regex_syntax_ok(pattern: &str) -> bool {
    if pattern.is_empty() || pattern.len() > 4096 {
        return false;
    }
    let (mut depth, mut class, mut escaped, mut atom, mut quantifier, mut lazy) =
        (0usize, false, false, false, false, false);
    for ch in pattern.chars() {
        if escaped {
            if matches!(ch, '8' | '9') {
                return false;
            }
            escaped = false;
            atom = true;
            quantifier = false;
            lazy = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if class {
            if ch == ']' {
                class = false;
                atom = true;
                quantifier = false;
            }
            continue;
        }
        match ch {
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
fn avec_chemin(base: CibleNord, chemin: CheminDonnees) -> CibleNord {
    match base {
        CibleNord::Serveur(_) => CibleNord::Serveur(chemin),
        CibleNord::Equipement { id, .. } => CibleNord::Equipement { id, chemin },
    }
}
fn noeud_position<'a>(schema: &'a ContexteYang, chemin: &CheminDonnees) -> Option<NoeudSchema<'a>> {
    let mut s = String::new();
    for e in chemin.etapes() {
        s.push('/');
        if let Some(m) = &e.module {
            s.push_str(m);
            s.push(':');
        }
        s.push_str(&e.nom);
    }
    schema.noeud(&s).ok()
}
fn resoudre_mot<'a>(nodes: &[NoeudSchema<'a>], mot: &str) -> Result<NoeudSchema<'a>, Vec<String>> {
    let (module, local) = mot
        .split_once(':')
        .map(|(a, b)| (Some(a), b))
        .unwrap_or((None, mot));
    let candidats = nodes
        .iter()
        .copied()
        .filter(|n| n.nom().starts_with(local) && module.map(|m| m == n.module()).unwrap_or(true))
        .collect::<Vec<_>>();
    let exacts = candidats
        .iter()
        .filter(|n| n.nom() == local)
        .copied()
        .collect::<Vec<_>>();
    if exacts.len() == 1 {
        return Ok(exacts[0]);
    }
    if exacts.len() > 1 {
        return Err(exacts
            .iter()
            .map(|n| format!("{}:{}", n.module(), n.nom()))
            .collect());
    }
    if let Some(n) = candidats
        .iter()
        .find(|n| n.nom() == local && module.map(|m| m == n.module()).unwrap_or(true))
    {
        return Ok(*n);
    }
    if candidats.len() == 1 {
        return Ok(candidats[0]);
    }
    if candidats.len() > 1 {
        let modules = candidats
            .iter()
            .map(|n| n.module())
            .collect::<std::collections::BTreeSet<_>>();
        return Err(candidats
            .iter()
            .map(|n| {
                if modules.len() == 1 {
                    n.nom().to_owned()
                } else {
                    format!("{}:{}", n.module(), n.nom())
                }
            })
            .collect());
    }
    Err(nodes.iter().map(|n| n.nom().to_owned()).collect())
}
fn resolve_prefix<'a>(mot: &str, options: &'a [&'a str]) -> Option<&'a str> {
    if mot.is_empty() {
        return None;
    }
    let mut candidates = options.iter().copied().filter(|word| word.starts_with(mot));
    let first = candidates.next()?;
    if first == mot {
        return Some(first);
    }
    if candidates.next().is_none() {
        Some(first)
    } else {
        None
    }
}
fn prop_mots(mots: Vec<String>, aide: &str, genre: GenreProposition) -> Vec<Proposition> {
    let mut m = mots;
    m.sort();
    m.dedup();
    m.into_iter()
        .map(|texte| Proposition {
            texte,
            aide: Some(aide.to_owned()),
            genre,
        })
        .collect()
}

fn description_aide(description: Option<&str>) -> Option<String> {
    let description = description?
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if description.is_empty() {
        return None;
    }
    let fin = description
        .find('.')
        .map(|position| position + 1)
        .unwrap_or(description.len());
    Some(description[..fin].to_owned())
}
fn parse_commit(ts: &[Jeton]) -> Result<CommandeCli, ErreurAnalyse> {
    if ts.len() == 2 && ts[1].texte == "check" {
        return Ok(CommandeCli::Valider);
    }
    let mut confirme = None;
    let mut commentaire = None;
    let mut etiquette = None;
    let mut sans_effet = false;
    let mut vus = std::collections::HashSet::new();
    let mut i = 1;
    while i < ts.len() {
        match ts[i].texte.as_str() {
            "confirmed" => {
                if !vus.insert("confirmed") {
                    return Err(erreur(ts[i].debut, "option commit répétée", vec![]));
                }
                i += 1;
                if i < ts.len()
                    && let Ok(n) = ts[i].texte.parse::<u32>()
                {
                    if n == 0 {
                        return Err(erreur(ts[i].debut, "délai confirmed nul", vec![]));
                    }
                    confirme = Some(n);
                    i += 1;
                }
                if confirme.is_none() {
                    confirme = Some(30);
                }
            }
            "dry-run" => {
                if !vus.insert("dry-run") {
                    return Err(erreur(ts[i].debut, "option commit répétée", vec![]));
                }
                sans_effet = true;
                i += 1;
            }
            "comment" | "label" if i + 1 < ts.len() => {
                let cle = ts[i].texte.as_str();
                if !vus.insert(cle) {
                    return Err(erreur(ts[i].debut, "option commit répétée", vec![]));
                }
                let val = ts[i + 1].texte.clone();
                if cle == "comment" {
                    commentaire = Some(val)
                } else {
                    etiquette = Some(val)
                }
                i += 2;
            }
            _ => return Err(erreur(ts[i].debut, "option commit inconnue", vec![])),
        }
    }
    Ok(CommandeCli::Commit {
        confirme,
        commentaire,
        etiquette,
        sans_effet,
    })
}
fn parse_show(
    ligne: &str,
    ts: &[Jeton],
    ctx: &ContexteCli,
    s: &ContexteYang,
    eq: Option<&ContexteYang>,
    f: Vec<FiltreSortie>,
    src: SourceShow,
) -> Result<CommandeCli, ErreurAnalyse> {
    let mut i = 1;
    let mut source = src;
    let show_mode = ts.get(i).and_then(|x| {
        resolve_prefix(
            &x.texte,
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
    let limite = if ts
        .get(i)
        .and_then(|x| resolve_prefix(&x.texte, &["history"]))
        .is_some()
    {
        source = SourceShow::Historique;
        i += 1;
        let valeur = if i < ts.len() {
            Some(
                ts[i]
                    .texte
                    .parse::<usize>()
                    .map_err(|_| erreur(ts[i].debut, "limite d'historique invalide", vec![]))?
                    .min(1000),
            )
        } else {
            Some(10)
        };
        i += usize::from(i < ts.len());
        valeur
    } else {
        None
    };
    if ts.get(i).is_some_and(|x| x.texte == "commit")
        && ts.get(i + 1).is_some_and(|x| x.texte == "changes")
    {
        source = SourceShow::Differences;
        i += 2;
    }
    let mut cibles_multiples = Vec::new();
    let cible = if i < ts.len() {
        let offset = ts[i].debut;
        let sous_ligne = &ligne[offset..];
        let contexte = ctx;
        let ts_cible = lex(sous_ligne)?;
        let prefixe_equipement = debut_prefixe_equipement(&ts_cible).is_some();
        let position_equipement = contexte
            .position
            .as_ref()
            .is_some_and(|c| matches!(c, CibleNord::Equipement { .. }));
        let schema_cible = if prefixe_equipement || position_equipement {
            eq.ok_or_else(|| erreur(offset, "schéma d'équipement requis", vec![]))?
        } else {
            s
        };
        let cible = analyser_interne(
            sous_ligne,
            &ContexteCli {
                mode: ModeCli::Configuration,
                position: if prefixe_equipement {
                    None
                } else {
                    contexte.position.clone()
                },
            },
            schema_cible,
            eq,
            true,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        match cible {
            CommandeCli::Definir { cible, .. } | CommandeCli::Supprimer { cible } => Some(cible),
            CommandeCli::CiblesMultiples { cibles, .. } => {
                cibles_multiples = cibles;
                cibles_multiples.first().cloned()
            }
            _ => None,
        }
    } else {
        None
    };
    if f.iter().any(|x| matches!(x, FiltreSortie::Tabulaire)) {
        let Some(c) = &cible else {
            return Err(erreur(
                ts.last().map(|x| x.debut).unwrap_or(0),
                "tab nécessite une liste",
                vec![],
            ));
        };
        let schema = eq.unwrap_or(s);
        let genre = noeud_position(schema, c.chemin()).map(|n| n.genre());
        if genre != Some(GenreNoeud::Liste) {
            return Err(erreur(
                ts.last().map(|x| x.debut).unwrap_or(0),
                "tab nécessite une liste",
                vec![],
            ));
        }
    }
    if ctx.mode != ModeCli::Operationnel
        && f.iter().any(|x| {
            matches!(
                x,
                FiltreSortie::Selectionner(_) | FiltreSortie::Deselectionner(_)
            )
        })
    {
        return Err(erreur(
            ts.last().map(|x| x.debut).unwrap_or(0),
            "select réservé au mode opérationnel",
            vec![],
        ));
    }
    Ok(CommandeCli::Show {
        source,
        cible,
        cibles_multiples,
        limite,
        filtres: f,
    })
}
/// Longueur maximale d'une borne d'intervalle (zéros de remplissage compris).
const LARGEUR_MAX_BORNE: usize = 64;
/// Total maximal d'octets des valeurs produites par un intervalle.
const OCTETS_MAX_VALEURS: usize = 4 * 1024 * 1024;
/// Total maximal d'octets recopiés (clés et mots restants) sur toutes les cibles d'un intervalle.
const OCTETS_MAX_COPIES: usize = 64 * 1024 * 1024;

struct CiblePlage<'a> {
    base: CibleNord,
    /// Chemin déjà accumulé avant la liste (position courante comprise).
    chemin: CheminDonnees,
    /// Vrai dans la cible d'un `show` : clés et valeur de feuille peuvent rester partielles.
    montrer: bool,
    node: NoeudSchema<'a>,
    module: Option<&'a str>,
    cle: NoeudSchema<'a>,
    cles_precedentes: Vec<(String, String)>,
    suppression: bool,
    pos: usize,
}
fn parse_multi(
    spec: CiblePlage<'_>,
    parts: Vec<&str>,
    reste: &[Jeton],
) -> Result<CommandeCli, ErreurAnalyse> {
    let CiblePlage {
        base,
        chemin: chemin_parent,
        montrer,
        node,
        module,
        cle,
        cles_precedentes,
        suppression,
        pos,
    } = spec;
    if node.cles().is_empty() {
        return Err(erreur(pos, "la liste ne possède pas de clé", vec![]));
    }
    let mut valeurs = Vec::new();
    let mut total = 0usize;
    let mut octets = 0usize;
    for part in parts {
        if part.is_empty() {
            return Err(erreur(pos, "intervalle mal formé", vec![]));
        }
        if let Some((a, b)) = part.split_once("..") {
            if b.contains("..") || a.is_empty() || b.is_empty() {
                return Err(erreur(pos, "intervalle mal formé", vec![]));
            }
            if a.len() > LARGEUR_MAX_BORNE || b.len() > LARGEUR_MAX_BORNE {
                return Err(erreur(pos, "borne d'intervalle trop longue", vec![]));
            }
            let (pa, na) = alpha_num(a);
            let (pb, nb) = alpha_num(b);
            let pb = if pb.is_empty() { pa.clone() } else { pb };
            if pa != pb || na.is_none() || nb.is_none() {
                return Err(erreur(pos, "bornes d'intervalle incompatibles", vec![]));
            }
            let (debut, fin) = (na.unwrap_or(0), nb.unwrap_or(0));
            if fin < debut {
                return Err(erreur(pos, "intervalle inversé", vec![]));
            }
            let count = usize::try_from(fin - debut)
                .ok()
                .and_then(|n| n.checked_add(1))
                .unwrap_or(100001);
            total = total.checked_add(count).unwrap_or(100001);
            if total > 100000 {
                return Err(erreur(pos, "intervalle supérieur à 100000 valeurs", vec![]));
            }
            let largeur_valeur = a.len().max(pa.len().saturating_add(fin.to_string().len()));
            octets = octets.saturating_add(count.saturating_mul(largeur_valeur));
            if octets > OCTETS_MAX_VALEURS {
                return Err(erreur(pos, "intervalle trop volumineux", vec![]));
            }
            for n in debut..=fin {
                let largeur = a.len().saturating_sub(pa.len());
                valeurs.push(format!("{pa}{n:0largeur$}"));
            }
        } else {
            total = total.saturating_add(1);
            if total > 100000 {
                return Err(erreur(pos, "intervalle supérieur à 100000 valeurs", vec![]));
            }
            octets = octets.saturating_add(part.len());
            if octets > OCTETS_MAX_VALEURS {
                return Err(erreur(pos, "intervalle trop volumineux", vec![]));
            }
            valeurs.push(part.to_owned());
        }
    }
    // Chaque cible recopie les clés précédentes et les mots restants : borne ce coût par cible.
    let par_cible = cles_precedentes
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.len()))
        .chain(reste.iter().map(|t| t.texte.len()))
        .fold(0usize, usize::saturating_add);
    if par_cible.saturating_mul(valeurs.len()) > OCTETS_MAX_COPIES {
        return Err(erreur(pos, "intervalle trop volumineux", vec![]));
    }
    let mut cibles = Vec::with_capacity(valeurs.len());
    let mut valeur_feuille = None;
    for valeur in valeurs {
        let canon = cle
            .canoniser(&valeur)
            .map_err(|_| erreur(pos, "clé d'intervalle invalide", vec![]))?
            .texte;
        let mut cles = cles_precedentes.clone();
        cles.push((cle.nom().to_owned(), canon));
        let mut reste_idx = 0usize;
        let liste_cles = node.cles();
        while cles.len() < liste_cles.len() {
            let Some(val) = reste.get(reste_idx) else {
                if montrer {
                    break;
                }
                return Err(erreur(
                    pos,
                    "clé de liste manquante après l'intervalle",
                    vec![],
                ));
            };
            let key = liste_cles[cles.len()];
            let canon = key
                .canoniser(&val.texte)
                .map_err(|_| erreur(val.debut, "clé de liste invalide", vec![]))?
                .texte;
            cles.push((key.nom().to_owned(), canon));
            reste_idx += 1;
        }
        let mut etapes = chemin_parent.etapes().to_vec();
        etapes.push(Etape::nouvelle(module, node.nom(), Predicat::Cles(cles)));
        let mut chemin = CheminDonnees::depuis_etapes(etapes);
        let mut parent = Some(node);
        let mut i = reste_idx;
        while i < reste.len() {
            let enfants = parent.map(|p| p.enfants_donnees()).unwrap_or_default();
            let enfant = resoudre_mot(&enfants, &reste[i].texte)
                .map_err(|att| erreur(reste[i].debut, "nœud de l'intervalle inconnu", att))?;
            i += 1;
            let mut es = chemin.etapes().to_vec();
            es.push(Etape::nouvelle(
                Some(enfant.module()),
                enfant.nom(),
                Predicat::Aucun,
            ));
            chemin = CheminDonnees::depuis_etapes(es);
            parent = Some(enfant);
            if enfant.genre() == GenreNoeud::Feuille {
                if i < reste.len() {
                    let canon = enfant.canoniser(&reste[i].texte).map_err(|_| {
                        erreur(reste[i].debut, "valeur hors domaine du type YANG", vec![])
                    })?;
                    valeur_feuille = Some(canon.texte);
                    i += 1;
                } else if !montrer
                    && enfant.type_feuille().map(|t| t.genre()) != Some(GenreType::Vide)
                {
                    return Err(erreur(pos, "valeur manquante après l'intervalle", vec![]));
                }
                if i < reste.len() {
                    return Err(erreur(
                        reste[i].debut,
                        "mot inattendu après la valeur",
                        vec![],
                    ));
                }
                break;
            }
        }
        cibles.push(avec_chemin(base.clone(), chemin));
    }
    Ok(CommandeCli::CiblesMultiples {
        cibles,
        valeur: valeur_feuille,
        suppression,
    })
}

fn alpha_num(s: &str) -> (String, Option<u64>) {
    let split = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    (s[..split].to_owned(), s[split..].parse().ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nos_yang::contexte::{ConstructeurContexte, FormatSource};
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
    fn schema() -> &'static ContexteYang {
        static S: OnceLock<ContexteYang> = OnceLock::new();
        S.get_or_init(|| {
            ConstructeurContexte::nouveau()
                .ajouter_module_texte(YANG, FormatSource::Yang)
                .and_then(ConstructeurContexte::compiler)
                .expect("schema de test")
        })
    }
    fn cfg() -> ContexteCli {
        ContexteCli {
            mode: ModeCli::Configuration,
            position: None,
        }
    }
    fn op() -> ContexteCli {
        ContexteCli::nouveau()
    }
    fn analyse(line: &str, ctx: &ContexteCli) -> Result<CommandeCli, ErreurAnalyse> {
        analyser_ligne(line, ctx, schema(), None)
    }

    #[test]
    fn refuse_do_imbrique_rapidement() {
        // exigence: NSO-CLI-MODE-07
        let line = "show do ".repeat(100_000);
        assert!(analyse(&line, &op()).is_err());
    }

    #[test]
    fn prefixe_equipement_ecrit_prioritaire() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let mut ctx = cfg();
        ctx.position = Some(CibleNord::Equipement {
            id: IdEquipement::nouveau("r1").expect("id"),
            chemin: CheminDonnees::racine(),
        });
        assert_eq!(
            equipement_vise("devices device r2 config interfaces", &ctx).expect("analyse"),
            Some(IdEquipement::nouveau("r2").expect("id"))
        );
        assert_eq!(
            equipement_vise("no devices device r2 config interfaces", &ctx).expect("analyse"),
            Some(IdEquipement::nouveau("r2").expect("id"))
        );
        assert_eq!(
            equipement_vise("show | include devices device r1 config", &op()).expect("analyse"),
            None
        );
        assert_eq!(
            equipement_vise("top devices device r2 config", &op()).expect("analyse"),
            None
        );
    }

    #[test]
    fn show_refuse_recursion_et_commandes_integrees_dans_la_cible() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let line = "show ".repeat(50_000);
        let start = std::time::Instant::now();
        assert!(analyse(&line, &op()).is_err());
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        for target in ["show", "do show", "top", "up", "commit", "validate", "end"] {
            assert!(
                analyse(&format!("show {target}"), &op()).is_err(),
                "{target}"
            );
        }
    }

    #[test]
    fn show_conserve_la_position_de_lequipement() {
        // exigence: NSO-CLI-MODE-05
        let id = IdEquipement::nouveau("r1").expect("id");
        let mut ctx = ContexteCli {
            mode: ModeCli::Configuration,
            position: Some(CibleNord::Equipement {
                id: id.clone(),
                chemin: CheminDonnees::racine(),
            }),
        };
        let CommandeCli::Definir {
            cible: position, ..
        } = analyser_ligne("top port 1", &ctx, schema(), Some(schema())).expect("position YANG")
        else {
            panic!("position équipement attendue");
        };
        ctx.position = Some(position);
        let result = analyser_ligne("show mtu", &ctx, schema(), Some(schema())).expect("show");
        let CommandeCli::Show {
            cible: Some(cible), ..
        } = result
        else {
            panic!("cible show attendue");
        };
        assert!(matches!(
            &cible,
            CibleNord::Equipement { id: cible_id, .. } if cible_id == &id
        ));
        assert!(cible.chemin().to_string().contains("mtu"));
    }

    #[test]
    fn completion_equipement_apres_show_no_et_do_est_prioritaire() {
        // exigence: NSO-CLI-COMPLETION-01
        for line in [
            "devices device r2 config top ",
            "show devices device r2 config top ",
            "no devices device r2 config top ",
        ] {
            let props = completer(line, &cfg(), schema(), Some(schema()));
            assert!(props.iter().any(|p| p.texte == "name"), "{line}: {props:?}");
        }
        let mut nested = cfg();
        let CommandeCli::Definir { cible, .. } = analyse("zone", &cfg()).expect("position YANG")
        else {
            panic!("position YANG attendue");
        };
        nested.position = Some(cible);
        let apres_do = completer("do ", &nested, schema(), None);
        for attendu in ["show", "configure", "exit"] {
            assert!(apres_do.iter().any(|p| p.texte == attendu), "{apres_do:?}");
        }
        assert!(apres_do.iter().all(|p| p.texte != "top"), "{apres_do:?}");
        assert!(
            completer("", &cfg(), schema(), None)
                .iter()
                .any(|p| p.texte == "do")
        );
    }

    #[test]
    fn plage_premiere_cle_de_liste_double_et_valeur_absente() {
        // exigence: NSO-CLI-INTERVALLE-02
        let parsed = analyse("top link A1..A3 B cost 5", &cfg()).expect("plage première clé");
        let CommandeCli::CiblesMultiples { cibles, valeur, .. } = parsed else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(cibles.len(), 3);
        assert!(cibles.iter().all(|c| {
            let path = c.chemin().to_string();
            path.contains("src='A") && path.contains("dst='B'")
        }));
        assert_eq!(valeur.as_deref(), Some("5"));
        assert!(analyse("top port 1..3 mtu", &cfg()).is_err());
    }

    #[test]
    fn leaf_list_sans_crochets_canonisee() {
        // exigence: NSO-CLI-CONFIG-01
        let parsed = analyse("top tags abc", &cfg()).expect("leaf-list sans crochets");
        let CommandeCli::Definir { cible, .. } = parsed else {
            panic!("affectation attendue");
        };
        assert!(cible.chemin().to_string().contains("abc"));
        let parsed = analyse("top tags [1]", &cfg()).expect("leaf-list crochetée");
        let CommandeCli::Definir { cible, .. } = parsed else {
            panic!("affectation attendue");
        };
        assert!(cible.chemin().to_string().contains("1"));
    }

    fn chemin_t(etapes: Vec<(&str, Predicat)>) -> CheminDonnees {
        CheminDonnees::depuis_etapes(
            etapes
                .into_iter()
                .map(|(nom, predicat)| Etape::nouvelle(Some("t"), nom, predicat))
                .collect(),
        )
    }

    fn cles(valeurs: &[(&str, &str)]) -> Predicat {
        Predicat::Cles(
            valeurs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect(),
        )
    }

    fn position_r1(chemin: CheminDonnees) -> ContexteCli {
        let mut ctx = cfg();
        ctx.position = Some(CibleNord::Equipement {
            id: IdEquipement::nouveau("r1").expect("id"),
            chemin,
        });
        ctx
    }

    fn chemins(cibles: &[CibleNord]) -> Vec<CheminDonnees> {
        cibles.iter().map(|c| c.chemin().clone()).collect()
    }

    #[test]
    fn leaf_list_crochet_colle_perd_le_crochet_final() {
        // exigence: NSO-CLI-CONFIG-01
        for (ligne, nom) in [("top nums [1]", "nums"), ("top tags [1]", "tags")] {
            let CommandeCli::Definir { cible, .. } = analyse(ligne, &cfg()).expect(ligne) else {
                panic!("affectation attendue");
            };
            assert_eq!(
                cible.chemin(),
                &chemin_t(vec![
                    ("top", Predicat::Aucun),
                    (nom, Predicat::Valeur("1".into()))
                ]),
                "{ligne}"
            );
        }
    }

    #[test]
    fn plage_garde_le_chemin_accumule() {
        // exigence: NSO-CLI-INTERVALLE-02
        let CommandeCli::CiblesMultiples { cibles, .. } =
            analyse("top link A1..A3 B cost 5", &cfg()).expect("plage")
        else {
            panic!("cibles multiples attendues");
        };
        let attendu = (1..=3)
            .map(|n| {
                chemin_t(vec![
                    ("top", Predicat::Aucun),
                    ("link", cles(&[("src", &format!("A{n}")), ("dst", "B")])),
                    ("cost", Predicat::Aucun),
                ])
            })
            .collect::<Vec<_>>();
        assert_eq!(chemins(&cibles), attendu);
        let ligne = "devices device r2 config top port 1..2 mtu 5";
        let CommandeCli::CiblesMultiples { cibles, .. } =
            analyser_ligne(ligne, &cfg(), schema(), Some(schema())).expect("plage équipement")
        else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(
            cibles,
            (1..=2)
                .map(|n| CibleNord::Equipement {
                    id: IdEquipement::nouveau("r2").expect("id"),
                    chemin: chemin_t(vec![
                        ("top", Predicat::Aucun),
                        ("port", cles(&[("id", &n.to_string())])),
                        ("mtu", Predicat::Aucun),
                    ]),
                })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn show_plage_garde_le_chemin_et_accepte_cles_partielles() {
        // exigence: NSO-CLI-INTERVALLE-02
        let CommandeCli::Show {
            cibles_multiples, ..
        } = analyse("show top port 1..3", &op()).expect("show plage")
        else {
            panic!("show attendu");
        };
        assert_eq!(
            chemins(&cibles_multiples),
            (1..=3)
                .map(|n| chemin_t(vec![
                    ("top", Predicat::Aucun),
                    ("port", cles(&[("id", &n.to_string())])),
                ]))
                .collect::<Vec<_>>()
        );
        let CommandeCli::Show {
            cibles_multiples, ..
        } = analyse("show top link A1..A3", &op()).expect("clé partielle dans un show")
        else {
            panic!("show attendu");
        };
        assert_eq!(
            chemins(&cibles_multiples),
            (1..=3)
                .map(|n| chemin_t(vec![
                    ("top", Predicat::Aucun),
                    ("link", cles(&[("src", &format!("A{n}"))])),
                ]))
                .collect::<Vec<_>>()
        );
        assert!(analyse("top link A1..A3", &cfg()).is_err());
    }

    #[test]
    fn abreviation_de_no_vise_lequipement_ecrit() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let ctx = position_r1(CheminDonnees::racine());
        let ligne = "n devices device r2 config top port 1";
        assert_eq!(
            equipement_vise(ligne, &ctx).expect("équipement"),
            Some(IdEquipement::nouveau("r2").expect("id"))
        );
        assert_eq!(
            analyser_ligne(ligne, &ctx, schema(), Some(schema())).expect("suppression"),
            CommandeCli::Supprimer {
                cible: CibleNord::Equipement {
                    id: IdEquipement::nouveau("r2").expect("id"),
                    chemin: chemin_t(vec![
                        ("top", Predicat::Aucun),
                        ("port", cles(&[("id", "1")])),
                    ]),
                }
            }
        );
    }

    #[test]
    fn show_refuse_no_meme_suivi_de_mots() {
        // exigence: NSO-CLI-AFFICHAGE-04
        for ligne in ["show no port 1", "show no top port 1"] {
            let e = analyse(ligne, &op()).expect_err(ligne);
            assert_eq!(e.message, "commande intégrée interdite dans une cible show");
            assert_eq!(e.position, 5);
        }
    }

    #[test]
    fn prefixe_ecrit_lemporte_sur_la_position_pour_la_completion() {
        // exigence: NSO-CLI-COMPLETION-01
        let ctx = position_r1(chemin_t(vec![("top", Predicat::Aucun)]));
        let props = completer("devices device r2 config ", &ctx, schema(), Some(schema()));
        let noms = props.iter().map(|p| p.texte.as_str()).collect::<Vec<_>>();
        assert_eq!(noms, ["top", "zone"]);
    }

    #[test]
    fn entete_equipement_seul_avec_schema_fourni() {
        // exigence: NSO-CLI-PIPE-03
        let e = analyser_ligne("devices device r2 config", &cfg(), schema(), Some(schema()))
            .expect_err("chemin manquant");
        assert_ne!(e.message, "schéma d'équipement requis");
        assert_eq!(e.message, "commande inconnue");
        assert_eq!(e.attendus, ["top", "zone"]);
    }

    #[test]
    fn plage_refuse_bornes_trop_longues_rapidement() {
        // exigence: NSO-CLI-INTERVALLE-04
        let debut = std::time::Instant::now();
        let ligne = format!("top port {}1..100000", "0".repeat(500_000));
        let e = analyse(&ligne, &cfg()).expect_err("borne trop longue");
        assert_eq!(e.message, "borne d'intervalle trop longue");
        let ligne = format!("top port {}1..3", "0".repeat(500_000));
        assert!(analyse(&ligne, &cfg()).is_err());
        assert!(debut.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn plage_refuse_produit_nombre_fois_largeur_trop_grand() {
        // exigence: NSO-CLI-INTERVALLE-04
        let ligne = format!("top port {}1..100000", "0".repeat(59));
        let e = analyse(&ligne, &cfg()).expect_err("trop volumineux");
        assert_eq!(e.message, "intervalle trop volumineux");
        assert!(analyse("top port 1..100000", &cfg()).is_ok());
    }

    #[test]
    fn show_dun_equipement_ecrit_apres_show() {
        // exigence: NSO-CLI-AFFICHAGE-04
        for ligne in [
            "show devices device r2 config top port 1",
            "show running-config devices device r2 config top port 1",
        ] {
            assert_eq!(
                equipement_vise(ligne, &op()).expect("équipement"),
                Some(IdEquipement::nouveau("r2").expect("id")),
                "{ligne}"
            );
            let CommandeCli::Show {
                cible: Some(cible), ..
            } = analyser_ligne(ligne, &op(), schema(), Some(schema())).expect(ligne)
            else {
                panic!("cible show attendue");
            };
            assert_eq!(
                cible,
                CibleNord::Equipement {
                    id: IdEquipement::nouveau("r2").expect("id"),
                    chemin: chemin_t(vec![
                        ("top", Predicat::Aucun),
                        ("port", cles(&[("id", "1")])),
                    ]),
                }
            );
        }
    }

    #[test]
    fn no_devant_action_est_refuse() {
        // exigence: NSO-CLI-COMMANDE-10
        assert!(analyse("no top restart", &cfg()).is_err());
    }

    #[test]
    fn do_recale_les_positions_et_garde_la_longueur_brute() {
        // exigence: NSO-CLI-MODE-07
        let line = "d show top unknown";
        let e = analyse(line, &cfg()).expect_err("nœud inconnu après do");
        assert_eq!(e.position, line.find("unknown").expect("position"));
        let token = lex(r"d\o").expect("token échappé").remove(0);
        assert_eq!(token.texte, "do");
        assert_eq!(token.raw_len, 3);
    }

    #[test]
    fn abreviation_commande_ambigue_avec_racine_yang() {
        // exigence: NSO-CLI-COMPLETION-01
        let e = analyse("t", &cfg()).expect_err("préfixe ambigu");
        assert_eq!(e.message, "préfixe ambigu");
        assert!(e.attendus.iter().any(|x| x == "top"));
    }

    #[test]
    fn regex_filtre_accepte_echappements_groupes_vides_et_non_gourmand() {
        // exigence: NSO-CLI-PIPE-08
        for expression in [r"c\+\+", "a+?", "()", "x[(]"] {
            assert!(
                analyse(&format!("show | include {expression}"), &op()).is_ok(),
                "{expression}"
            );
        }
        assert!(analyse(r"show | include \8", &op()).is_err());
        assert!(analyse(r"show | include \9", &op()).is_err());
    }

    #[test]
    fn filtre_count_seul_et_entete_equipement_incomplet_sont_refuses() {
        // exigence: NSO-CLI-PIPE-03
        assert!(analyse("| count", &op()).is_err());
        let error = equipement_vise("devices device r2 config", &op()).expect("équipement");
        assert_eq!(error, Some(IdEquipement::nouveau("r2").expect("id")));
        assert!(analyse("devices device r2 config", &cfg()).is_err());
    }

    #[test]
    fn plage_sur_seconde_cle_garde_la_premiere() {
        // exigence: NSO-CLI-INTERVALLE-02
        let c = analyse("top link A 1..3 cost 5", &cfg()).expect("plage");
        let CommandeCli::CiblesMultiples { cibles, valeur, .. } = c else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(cibles.len(), 3);
        assert!(
            cibles
                .iter()
                .all(|c| c.chemin().to_string().contains("src='A'"))
        );
        assert!(
            cibles
                .iter()
                .any(|c| c.chemin().to_string().contains("dst='2'"))
        );
        assert_eq!(valeur.as_deref(), Some("5"));
    }

    #[test]
    fn show_cle_citee_conserve_ponctuation_et_offset() {
        // exigence: NSO-CLI-ECHAPPEMENT-01
        let line = "show top link \"A..B,|!\" C";
        let c = analyse(line, &op()).expect("clé citée");
        let CommandeCli::Show {
            cible: Some(cible), ..
        } = c
        else {
            panic!("cible show attendue");
        };
        let path = cible.chemin().to_string();
        assert!(path.contains("A..B,|!"), "{path}");
        let e = analyse("show top unknown", &op()).expect_err("nœud absent");
        assert_eq!(e.position, 9);
        let filters = "show | count | include";
        let e = analyse(filters, &op()).expect_err("texte de filtre absent");
        assert_eq!(e.position, filters.find("include").expect("mot filtre"));
    }

    #[test]
    fn plage_conserve_zeros_de_tete_et_confirmation_positive() {
        // exigence: NSO-CLI-INTERVALLE-01
        let c = analyse("top link A a01..a05 cost 5", &cfg()).expect("plage");
        let CommandeCli::CiblesMultiples { cibles, .. } = c else {
            panic!("cibles multiples attendues");
        };
        assert!(
            cibles
                .iter()
                .any(|c| c.chemin().to_string().contains("dst='a01'"))
        );
        assert!(
            cibles
                .iter()
                .any(|c| c.chemin().to_string().contains("dst='a05'"))
        );
        assert!(analyse("commit confirmed 0", &cfg()).is_err());
    }

    #[test]
    fn valeur_canonisee_presente_sur_cibles_multiples() {
        // exigence: NSO-CLI-INTERVALLE-05
        let c = analyse("top port 1..3 mtu 01400", &cfg()).expect("plage");
        let CommandeCli::CiblesMultiples { cibles, valeur, .. } = c else {
            panic!("cibles multiples attendues");
        };
        assert_eq!(cibles.len(), 3);
        assert!(
            cibles
                .iter()
                .any(|c| c.chemin().to_string().contains("id='2'"))
        );
        assert_eq!(valeur.as_deref(), Some("1400"));
    }

    #[test]
    fn cle_invalide_et_leaf_list_sont_valides() {
        // exigence: NSO-CLI-CONFIG-01
        assert!(analyse("top port nope mtu 1", &cfg()).is_err());
        let c = analyse("top nums [ 001 2 003 ]", &cfg()).expect("leaf-list");
        let CommandeCli::Definir { cible, .. } = c else {
            panic!("affectation attendue");
        };
        assert!(cible.chemin().to_string().contains("1 2 3"));
        assert!(analyse("top nums [1 2", &cfg()).is_err());
    }

    #[test]
    fn controles_et_echappements_octal_refuses() {
        // exigence: NSO-CLI-ECHAPPEMENT-04
        assert!(analyse("top comment abc\u{0001}def", &cfg()).is_err());
        assert!(analyse("show | include \"x\u{0001}y\"", &op()).is_err());
        let c = analyse("top comment \\888", &cfg()).expect("échappement littéral");
        let CommandeCli::Definir { valeur, .. } = c else {
            panic!("affectation attendue");
        };
        assert_eq!(valeur.as_deref(), Some("888"));
        assert!(analyse("top comment \\", &cfg()).is_err());
    }

    #[test]
    fn show_plage_et_liste_sans_cle_gardent_les_cibles() {
        // exigence: NSO-CLI-AFFICHAGE-04
        let c = analyse("show top port 1..3", &op()).expect("show plage");
        let CommandeCli::Show {
            cibles_multiples, ..
        } = c
        else {
            panic!("show attendu");
        };
        assert_eq!(cibles_multiples.len(), 3);
        let c = analyse("show top port", &op()).expect("show liste");
        let CommandeCli::Show { cible, .. } = c else {
            panic!("show attendu");
        };
        assert!(
            cible
                .expect("cible liste")
                .chemin()
                .to_string()
                .contains("port")
        );
    }

    #[test]
    fn action_accepte_plusieurs_arguments() {
        // exigence: NSO-CLI-COMMANDE-10
        let c = analyse("top restart delay 5 other 6", &op()).expect("action");
        let CommandeCli::Action { arguments, .. } = c else {
            panic!("action attendue");
        };
        assert_eq!(
            arguments,
            vec![("delay".into(), "5".into()), ("other".into(), "6".into())]
        );
    }

    #[test]
    fn commentaire_exclamation_seulement_en_debut_de_mot() {
        // exigence: NSO-CLI-ANNOTATION-01
        let c = analyse("top name abc!def", &cfg()).expect("valeur");
        let CommandeCli::Definir { valeur, .. } = c else {
            panic!("affectation attendue");
        };
        assert_eq!(valeur.as_deref(), Some("abc!def"));
    }

    #[test]
    fn abrev_integrees_et_filtres_do_sont_retenus() {
        // exigence: NSO-CLI-MODE-07
        assert_eq!(
            analyse("sh run", &op()).expect("show"),
            analyse("show running-config", &op()).expect("show")
        );
        assert_eq!(
            analyse("comm", &cfg()).expect("commit"),
            analyse("commit", &cfg()).expect("commit")
        );
        assert_eq!(
            analyse("val", &cfg()).expect("validate"),
            CommandeCli::Valider
        );
        let CommandeCli::Show { filtres, .. } =
            analyse("do show configuration | include x", &cfg()).expect("do show")
        else {
            panic!("show attendu");
        };
        assert_eq!(filtres, vec![FiltreSortie::Inclure("x".into())]);
        assert!(analyse("top name x | include y", &cfg()).is_err());
        assert!(analyse("do show do show", &cfg()).is_err());
        assert!(analyse("", &op()).is_ok());
        assert!(analyse("commit comment a comment b", &cfg()).is_err());
    }

    #[test]
    fn show_preserve_chemin_et_completion_prefixes() {
        // exigence: NSO-CLI-COMPLETION-01
        let e = analyse("show top unrecognized", &op()).expect_err("nœud invalide");
        assert!("show top unrecognized".is_char_boundary(e.position));
        let p = completer("zo", &cfg(), schema(), None);
        assert!(p.iter().any(|x| x.texte == "zone"));
        let p = completer("show conf", &op(), schema(), None);
        assert!(p.iter().any(|x| x.texte == "configuration"));
        let p = completer("commit ", &cfg(), schema(), None);
        assert!(p.iter().any(|x| x.texte == "confirmed"));
        assert!(
            completer("no ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.texte == "top")
        );
        assert!(
            completer("do ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.texte == "show")
        );
        assert!(
            completer("rollback ", &cfg(), schema(), None)
                .iter()
                .any(|x| x.texte == "configuration")
        );
        let p = completer("top name value ", &cfg(), schema(), None);
        assert!(p.is_empty());
        let p = completer("show top name \"x|y\" | in", &op(), schema(), None);
        assert_eq!(
            p.iter().map(|x| x.texte.as_str()).collect::<Vec<_>>(),
            vec!["include"]
        );
    }

    #[cfg(not(debug_assertions))]
    #[test]
    fn mesure_completion_schema_synthetique_50k() {
        // exigence: NSO-CLI-COMPLETION-01
        let mut yang =
            String::from("module perf { namespace \"urn:perf\"; prefix p; container root {");
        for index in 0..50_000 {
            yang.push_str(&format!("leaf n{index} {{ type string; }}"));
        }
        yang.push_str("} }");
        let schema = ConstructeurContexte::nouveau()
            .ajouter_module_texte(&yang, FormatSource::Yang)
            .and_then(ConstructeurContexte::compiler)
            .expect("schéma synthétique");
        let ctx = cfg();
        for run in 1..=2 {
            let start = std::time::Instant::now();
            let suggestions = completer("root ", &ctx, &schema, None);
            let elapsed = start.elapsed();
            assert_eq!(suggestions.len(), 50_000);
            eprintln!("completion_50k_run_{run}: {elapsed:?}");
        }
    }
}
