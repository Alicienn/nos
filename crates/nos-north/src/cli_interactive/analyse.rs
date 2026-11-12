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
    let ts = lex(ligne)?;
    if let Some(CibleNord::Equipement { id, .. }) = &contexte.position {
        return Ok(Some(id.clone()));
    }
    for w in ts.windows(4) {
        if w[0].texte == "devices" && w[1].texte == "device" && w[3].texte == "config" {
            return IdEquipement::nouveau(&w[2].texte)
                .map(Some)
                .map_err(|_| erreur(w[2].debut, "identifiant d'équipement invalide", vec![]));
        }
    }
    Ok(None)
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
    if comment_incomplet(ligne) {
        return Err(erreur(ligne.len(), "commentaire /* */ non fermé", vec![]));
    }
    let ligne = retirer_commentaire(ligne);
    let (corps, filtres) = split_pipe(ligne)?;
    let ts = lex(corps)?;
    if ts.is_empty() {
        return Ok(CommandeCli::Vide);
    }
    let mot = |i: usize| ts.get(i).map(|x| x.texte.as_str()).unwrap_or("");
    if contexte.mode == ModeCli::Operationnel && ts.len() == 1 && "configure".starts_with(mot(0)) {
        return Ok(CommandeCli::Configurer);
    }
    if contexte.mode == ModeCli::Configuration && mot(0) == "do" {
        return analyser_interne(
            &corps[ts[0].debut + ts[0].texte.len()..],
            &ContexteCli::nouveau(),
            schema_serveur,
            schema_equipement,
            false,
        );
    }
    if mot(0) == "?" || mot(0) == "help" {
        return Ok(CommandeCli::Aide);
    }
    if mot(0) == "exit" || mot(0) == "quit" || mot(0) == "end" {
        return Ok(CommandeCli::Sortir);
    }
    if mot(0) == "configure" && ts.len() == 1 && contexte.mode == ModeCli::Operationnel {
        return Ok(CommandeCli::Configurer);
    }
    if mot(0) != "show"
        && filtres.iter().any(|f| {
            matches!(
                f,
                FiltreSortie::Selectionner(_) | FiltreSortie::Deselectionner(_)
            )
        })
    {
        return Err(erreur(
            ts[0].debut,
            "select/de-select ne s'applique qu'à show",
            vec![],
        ));
    }
    if contexte.mode == ModeCli::Configuration {
        match mot(0) {
            "configure" => return Err(erreur(ts[0].debut, "configure est déjà actif", vec![])),
            "top" if ts.len() == 1 => return Ok(CommandeCli::Racine),
            "up" if ts.len() == 1 => return Ok(CommandeCli::Monter),
            "validate" if ts.len() == 1 => return Ok(CommandeCli::Valider),
            "abort" | "revert" if ts.len() == 1 => return Ok(CommandeCli::Abandonner),
            "commit" => return parse_commit(&ts),
            "rollback" if mot(1) == "configuration" && ts.len() == 3 => {
                return mot(2)
                    .parse::<u64>()
                    .map(|n| CommandeCli::Retour(NumeroCommit(n)))
                    .map_err(|_| erreur(ts[2].debut, "numéro de commit invalide", vec![]));
            }
            "show" => {
                return parse_show(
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
            "show" => {
                return parse_show(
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
    let equip = equipement_vise(corps, contexte)?.or_else(|| {
        contexte
            .position
            .as_ref()
            .and_then(|c| c.equipement().cloned())
    });
    let (schema, base) = if let Some(id) = equip {
        let s = schema_equipement.ok_or_else(|| erreur(0, "schéma d'équipement requis", vec![]))?;
        (
            s,
            CibleNord::Equipement {
                id,
                chemin: CheminDonnees::racine(),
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
    let explicit_equipement = ts.len() >= 4
        && ts[0].texte == "devices"
        && ts[1].texte == "device"
        && ts[3].texte == "config";
    if explicit_equipement {
        idx = 4;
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
                    if val.texte.contains("..") || val.texte.contains(',') {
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
                            base.clone(),
                            node,
                            module,
                            parts,
                            ts.get(idx..).unwrap_or(&[]),
                            suppression,
                            val.debut,
                        );
                    }
                    vals.push((
                        key.nom().to_owned(),
                        key.canoniser(&val.texte)
                            .map(|x| x.texte)
                            .unwrap_or_else(|_| val.texte.clone()),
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
                        valeurs.join(" ")
                    } else if ts[idx].texte.starts_with('[') {
                        let mut values = vec![ts[idx].texte.trim_start_matches('[').to_owned()];
                        idx += 1;
                        while idx < ts.len() && !ts[idx - 1].texte.ends_with(']') {
                            values.push(ts[idx].texte.trim_end_matches(']').to_owned());
                            idx += 1;
                        }
                        values
                            .into_iter()
                            .filter(|x| !x.is_empty())
                            .collect::<Vec<_>>()
                            .join(" ")
                    } else {
                        let v = ts[idx].texte.clone();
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
                let mut arguments = Vec::new();
                if idx < ts.len() {
                    let mut parent_arg = node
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
                        parent_arg = arg;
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
    if let Some(p) = ligne_avant_curseur.rfind('|') {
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
                "abort", "commit", "end", "exit", "help", "no", "revert", "rollback", "show",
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
            props.extend(roots.into_iter().map(|n| Proposition {
                texte: if counts.get(n.nom()).copied().unwrap_or(0) > 1 {
                    format!("{}:{}", n.module(), n.nom())
                } else {
                    n.nom().to_owned()
                },
                aide: Some(description(n.nom()).to_owned()),
                genre: GenreProposition::Noeud,
            }));
            props.sort_by(|a, b| a.texte.cmp(&b.texte));
            props.dedup_by(|a, b| a.texte == b.texte);
        }
        return props;
    }
    let mode_show = ts.first().is_some_and(|t| t.texte == "show");
    let mut idx = if mode_show { 1 } else { 0 };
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
    let schema = schema_equipement.unwrap_or(schema_serveur);
    let mut parent: Option<NoeudSchema<'_>> = None;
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
        let desc = description(node.nom());
        let text = if duplicate {
            format!("{}:{}", node.module(), nom)
        } else {
            nom
        };
        propositions.push(Proposition {
            texte: text,
            aide: Some(desc.to_owned()),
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
        if c == b'!' {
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
        if b[i].is_ascii_whitespace() {
            i += 1;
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
        while i < b.len() {
            let c = b[i];
            if quote == 0 && c.is_ascii_whitespace() {
                break;
            }
            if c == b'\\' {
                i += 1;
                if i >= b.len() {
                    break;
                }
                let x = b[i];
                if x == b'\n' {
                    i += 1;
                    while i < b.len() && b[i].is_ascii_whitespace() {
                        i += 1;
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
                            if i + 1 < b.len() && b[i + 1].is_ascii_digit() {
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
        out.push(Jeton {
            texte: v,
            debut: start,
        });
    }
    Ok(out)
}
fn split_pipe(s: &str) -> Result<(&str, Vec<FiltreSortie>), ErreurAnalyse> {
    let b = s.as_bytes();
    let mut q = 0;
    let mut esc = false;
    let mut p = None;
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
            p = Some(i);
            break;
        }
    }
    let Some(pos) = p else {
        return Ok((s, Vec::new()));
    };
    let mut f = Vec::new();
    let mut rest = &s[pos + 1..];
    let parts = segments_tube(rest);
    for part in parts {
        let t = part.trim();
        if t.is_empty() {
            return Err(erreur(pos + 1, "filtre vide", vec![]));
        }
        let offset = pos + 1 + part.len().saturating_sub(part.trim_start().len());
        let ft = lex(t).map_err(|mut e| {
            e.position = e.position.saturating_add(offset);
            e
        })?;
        let raw = ft.first().map(|x| x.texte.as_str()).unwrap_or("");
        let v = ft.get(1).map(|x| x.texte.as_str()).unwrap_or("");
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
                pos + 1 + part.len().saturating_sub(part.trim_start().len()),
                "filtre inconnu ou ambigu",
                known.iter().map(|x| x.to_string()).collect(),
            ));
        };
        f.push(match k {
            "count" if v.is_empty() => FiltreSortie::Compter,
            "nomore" if v.is_empty() => FiltreSortie::SansPagination,
            "more" => FiltreSortie::Pagination,
            "tab" if v.is_empty() => FiltreSortie::Tabulaire,
            "include" if v == "-c" => {
                let n = ft
                    .get(2)
                    .and_then(|x| x.texte.parse::<usize>().ok())
                    .ok_or_else(|| erreur(pos + 1, "contexte include invalide", vec![]))?;
                let texte = ft
                    .get(3)
                    .map(|x| x.texte.clone())
                    .filter(|x| !x.is_empty())
                    .ok_or_else(|| erreur(pos + 1, "texte include manquant", vec![]))?;
                FiltreSortie::InclureContexte(n, texte)
            }
            "include" if !v.is_empty() => FiltreSortie::Inclure(v.to_owned()),
            "exclude" if !v.is_empty() => FiltreSortie::Exclure(v.to_owned()),
            "display" if ["json", "xml", "keypath", "xpath", "curly-braces"].contains(&v) => {
                FiltreSortie::Afficher(v.to_owned())
            }
            "select" if !v.is_empty() => FiltreSortie::Selectionner(v.to_owned()),
            "de-select" if !v.is_empty() => FiltreSortie::Deselectionner(v.to_owned()),
            _ => {
                return Err(erreur(
                    pos + 1 + part.len().saturating_sub(part.trim_start().len()),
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
    rest = "";
    let _ = rest;
    Ok((&s[..pos], f))
}
fn segments_tube(s: &str) -> Vec<&str> {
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
            out.push(&s[start..i]);
            start = i + 1;
        }
    }
    out.push(&s[start..]);
    out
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
fn description(n: &str) -> &'static str {
    match n {
        "name" => "Nom du top.",
        "item" => "Éléments nommés.",
        "note" => "Note libre.",
        "description" => "Texte libre.",
        "actif" => "Drapeau d'activité.",
        "mode" => "Mode de marche.",
        "priorite" => "Priorité de 0 à 255.",
        "top" => "Conteneur principal.",
        _ => "Nœud YANG.",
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
fn parse_commit(ts: &[Jeton]) -> Result<CommandeCli, ErreurAnalyse> {
    if ts.len() == 2 && ts[1].texte == "check" {
        return Ok(CommandeCli::Valider);
    }
    let mut confirme = None;
    let mut commentaire = None;
    let mut etiquette = None;
    let mut sans_effet = false;
    let mut i = 1;
    while i < ts.len() {
        match ts[i].texte.as_str() {
            "confirmed" => {
                i += 1;
                if i < ts.len()
                    && let Ok(n) = ts[i].texte.parse()
                {
                    confirme = Some(n);
                    i += 1;
                }
                if confirme.is_none() {
                    confirme = Some(30);
                }
            }
            "dry-run" => {
                sans_effet = true;
                i += 1;
            }
            "comment" | "label" if i + 1 < ts.len() => {
                let cle = ts[i].texte.as_str();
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
    ts: &[Jeton],
    ctx: &ContexteCli,
    s: &ContexteYang,
    eq: Option<&ContexteYang>,
    f: Vec<FiltreSortie>,
    src: SourceShow,
) -> Result<CommandeCli, ErreurAnalyse> {
    let mut i = 1;
    let mut source = src;
    if ts
        .get(i)
        .is_some_and(|x| ["running-config", "configuration"].contains(&x.texte.as_str()))
    {
        source = if ts[i].texte == "configuration" && ctx.mode == ModeCli::Configuration {
            SourceShow::Candidate
        } else {
            SourceShow::Running
        };
        i += 1;
    } else if ts
        .get(i)
        .is_some_and(|x| ["candidate", "full-configuration"].contains(&x.texte.as_str()))
    {
        source = SourceShow::Candidate;
        i += 1;
    }
    let limite = if ts.get(i).is_some_and(|x| x.texte == "history") {
        source = SourceShow::Historique;
        i += 1;
        let valeur = if i < ts.len() {
            Some(
                ts[i]
                    .texte
                    .parse::<usize>()
                    .map_err(|_| erreur(ts[i].debut, "limite d'historique invalide", vec![]))?,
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
    let cible = if i < ts.len() {
        let mut args = ts[i..].iter().map(|x| x.texte.clone()).collect::<Vec<_>>();
        let mut parent: Option<NoeudSchema<'_>> = None;
        for index in 0..args.len() {
            let children = if let Some(n) = parent {
                n.enfants_donnees()
            } else {
                s.racines()
            };
            parent = resoudre_mot(&children, &args[index]).ok();
            if let Some(n) = parent
                && n.genre() == GenreNoeud::Liste
                && index + 1 == args.len()
            {
                let numeric = n
                    .cles()
                    .first()
                    .and_then(|k| k.type_feuille())
                    .is_some_and(|t| {
                        matches!(
                            t.genre(),
                            GenreType::Uint8
                                | GenreType::Uint16
                                | GenreType::Uint32
                                | GenreType::Uint64
                        )
                    });
                args.push(if numeric { "0" } else { "__all__" }.to_owned());
                break;
            }
        }
        let ligne = args.join(" ");
        let contexte = ctx;
        let cible = analyser_interne(
            &ligne,
            &ContexteCli {
                mode: ModeCli::Configuration,
                position: contexte.position.clone(),
            },
            s,
            eq,
            true,
        )
        .map_err(|mut e| {
            e.position = e.position.saturating_add(ts[i].debut);
            e
        })?;
        match cible {
            CommandeCli::Definir { cible, .. } | CommandeCli::Supprimer { cible } => Some(cible),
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
        let genre = CheminDonnees::analyser(&c.chemin().to_string())
            .ok()
            .and_then(|p| p.resoudre(schema).ok())
            .map(|(_, n)| n.genre());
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
        limite,
        filtres: f,
    })
}
fn parse_multi(
    base: CibleNord,
    node: NoeudSchema<'_>,
    module: Option<&str>,
    parts: Vec<&str>,
    reste: &[Jeton],
    suppression: bool,
    pos: usize,
) -> Result<CommandeCli, ErreurAnalyse> {
    let cles = node.cles();
    let Some(cle) = cles.first().copied() else {
        return Err(erreur(pos, "la liste ne possède pas de clé", vec![]));
    };
    let mut valeurs = Vec::new();
    let mut total = 0usize;
    for part in parts {
        if part.is_empty() {
            return Err(erreur(pos, "intervalle mal formé", vec![]));
        }
        if let Some((a, b)) = part.split_once("..") {
            if b.contains("..") || a.is_empty() || b.is_empty() {
                return Err(erreur(pos, "intervalle mal formé", vec![]));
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
            for n in debut..=fin {
                valeurs.push(format!("{pa}{n}"));
            }
        } else {
            total = total.saturating_add(1);
            if total > 100000 {
                return Err(erreur(pos, "intervalle supérieur à 100000 valeurs", vec![]));
            }
            valeurs.push(part.to_owned());
        }
    }
    let mut cibles = Vec::with_capacity(valeurs.len());
    for valeur in valeurs {
        let canon = cle
            .canoniser(&valeur)
            .map_err(|_| erreur(pos, "clé d'intervalle invalide", vec![]))?
            .texte;
        let mut etapes = base.chemin().etapes().to_vec();
        etapes.push(Etape::nouvelle(
            module,
            node.nom(),
            Predicat::Cles(vec![(cle.nom().to_owned(), canon)]),
        ));
        let mut chemin = CheminDonnees::depuis_etapes(etapes);
        let mut parent = Some(node);
        let mut i = 0;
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
                    enfant.canoniser(&reste[i].texte).map_err(|_| {
                        erreur(reste[i].debut, "valeur hors domaine du type YANG", vec![])
                    })?;
                    i += 1;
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
        valeur: None,
        suppression,
    })
}

fn alpha_num(s: &str) -> (String, Option<u64>) {
    let split = s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len());
    (s[..split].to_owned(), s[split..].parse().ok())
}
