//!
//! Implémentation de WP018 (contrat WP014, précisions du §14).
//!
//! Dossier de capture (format fixé) :
//!
//! - `config/<equipement>.xml` : configuration lue sur l'équipement ;
//! - `plan/<equipement>.xml` : contenu `<config>` qui sera ou a été envoyé (par exemple
//!   tiré du dry-run `native` de NSO) ;
//! - `echanges/<equipement>.yaml` : journal au format de
//!   [`crate::sim_netconf::journal_vers_yaml`] (vue **équipement** : `recu` = reçu par
//!   l'équipement).
//!
//! `config/` contient des éléments `<data>`, `plan/` des éléments `<config>` (voir
//! `crate::sim_store`).
//!
//! # Chemins des différences et appariement des frères (convention fixée)
//!
//! - Le `chemin` d'une [`Difference`] est la suite des noms locaux depuis la racine,
//!   séparés par `/`, **sans nommer la racine** (`<data>` ou `<config>`) :
//!   `/interfaces/interface[name='e2']/mtu`. C'est la syntaxe de
//!   [`Selecteur`](crate::sim_store::Selecteur), donc une règle `ignorer` s'écrit en copiant
//!   le chemin d'une différence. Une règle couvre aussi toute la sous-arborescence du nœud.
//! - Quand plusieurs frères portent le même nom, ils sont **appariés** entre `a` et `b` par
//!   la valeur de leur premier enfant feuille (identifiant présumé, comme la clé d'une liste
//!   YANG) ; le prédicat est `[<nom de ce premier enfant>='<valeur>']`. Sans enfant feuille,
//!   ils sont appariés par leur rang après tri canonique, et le prédicat est `[n]` (rang à
//!   partir de 1).
//! - Pour les échanges, le `chemin` commence par `#<rang du message>` (à partir de 1, parmi
//!   les messages comparés), par exemple `#3/get-config`.
//! - Un équipement présent d'un seul côté donne une différence au chemin `/`.
//!
//! # Choix de mise en oeuvre
//!
//! - Un attribut qui diffère a pour chemin celui de son élément suivi de `/@nom`.
//! - Pour les échanges, une règle `ignorer` s'applique au chemin **sans** le segment
//!   `#<rang>` (donc `/edit-config/...`).
//! - Sous une liste ordonnée, seuls les enfants directs du nœud désigné gardent leur ordre.
//! - Un message d'échange dont le XML est illisible est comparé comme un texte brut (aucune
//!   erreur, aucun `panic!`).

use std::borrow::Cow;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use thiserror::Error;
use yaml_serde::{Mapping, Value};

use crate::sim_netconf::{MessageJournal, Sens, journal_depuis_yaml, journal_vers_yaml};
use crate::sim_store::{ErreurXml, EtapeSelecteur, NoeudXml, Selecteur};

/// Aspect comparé.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Aspect {
    /// Configuration lue sur l'équipement.
    Config,
    /// Échanges NETCONF reçus par l'équipement.
    Echanges,
    /// Plan envoyé (contenu de `<config>`).
    Plan,
}

/// Une règle « ignorer » : toute différence sous ce chemin est écartée, avec sa justification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegleIgnorer {
    /// Sélecteur (`Selecteur`, syntaxe `/a/b[c='v']/d`).
    pub chemin: String,
    /// Pourquoi on ignore ce chemin (obligatoire).
    pub raison: String,
    /// Décision de l'humain qui accepte la différence (obligatoire).
    pub decision: String,
}

/// Règles de comparaison. Les clés YAML sont les noms des champs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReglesComparaison {
    /// Différences écartées, avec raison et décision.
    pub ignorer: Vec<RegleIgnorer>,
    /// Sélecteurs sous lesquels l'ordre des enfants compte (listes `ordered-by user`).
    pub listes_ordonnees: Vec<String>,
    /// Noms locaux d'attributs retirés avant comparaison.
    pub attributs_ignores: Vec<String>,
    /// Noms locaux d'opérations retirés des échanges comparés.
    pub operations_ignorees: Vec<String>,
}

impl Default for ReglesComparaison {
    /// Règles par défaut : `attributs_ignores` contient `message-id`, rien d'autre.
    ///
    /// ```no_run
    /// use nos_testkit::comparaison::ReglesComparaison;
    /// let regles = ReglesComparaison::default();
    /// assert_eq!(regles.attributs_ignores, vec!["message-id".to_string()]);
    /// ```
    fn default() -> ReglesComparaison {
        ReglesComparaison {
            ignorer: Vec::new(),
            listes_ordonnees: Vec::new(),
            attributs_ignores: vec!["message-id".to_string()],
            operations_ignorees: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegleBrute {
    chemin: String,
    #[serde(default)]
    raison: String,
    #[serde(default)]
    decision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReglesBrutes {
    #[serde(default)]
    ignorer: Vec<RegleBrute>,
    #[serde(default)]
    listes_ordonnees: Vec<String>,
    attributs_ignores: Option<Vec<String>>,
    #[serde(default)]
    operations_ignorees: Vec<String>,
}

impl ReglesComparaison {
    /// Lit des règles au format YAML.
    ///
    /// Une clé absente prend sa valeur par défaut (`attributs_ignores` : `message-id`).
    ///
    /// # Erreurs
    ///
    /// [`ErreurComparaison::Regles`] si le YAML est invalide, ou si une règle `ignorer` n'a
    /// ni `raison` ni `decision`.
    ///
    /// ```no_run
    /// use nos_testkit::comparaison::ReglesComparaison;
    /// let yaml = "ignorer:\n  - chemin: /data/horodatage\n    raison: varie\n    decision: accepte\n";
    /// assert!(ReglesComparaison::depuis_yaml(yaml).is_ok());
    /// ```
    pub fn depuis_yaml(texte: &str) -> Result<ReglesComparaison, ErreurComparaison> {
        let erreur = |message: String| ErreurComparaison::Regles { message };
        let brutes: Option<ReglesBrutes> =
            yaml_serde::from_str(texte).map_err(|e| erreur(e.to_string()))?;
        let Some(brutes) = brutes else {
            return Ok(ReglesComparaison::default());
        };
        let mut ignorer = Vec::with_capacity(brutes.ignorer.len());
        for regle in brutes.ignorer {
            if let Err(e) = Selecteur::analyser(&regle.chemin) {
                return Err(erreur(format!(
                    "chemin « {} » invalide : {e}",
                    regle.chemin
                )));
            }
            if regle.raison.trim().is_empty() {
                return Err(erreur(format!(
                    "la règle « {} » n'a pas de raison",
                    regle.chemin
                )));
            }
            if regle.decision.trim().is_empty() {
                return Err(erreur(format!(
                    "la règle « {} » n'a pas de décision",
                    regle.chemin
                )));
            }
            ignorer.push(RegleIgnorer {
                chemin: regle.chemin,
                raison: regle.raison,
                decision: regle.decision,
            });
        }
        for chemin in &brutes.listes_ordonnees {
            if let Err(e) = Selecteur::analyser(chemin) {
                return Err(erreur(format!(
                    "liste ordonnée « {chemin} » invalide : {e}"
                )));
            }
        }
        Ok(ReglesComparaison {
            ignorer,
            listes_ordonnees: brutes.listes_ordonnees,
            attributs_ignores: brutes
                .attributs_ignores
                .unwrap_or_else(|| ReglesComparaison::default().attributs_ignores),
            operations_ignorees: brutes.operations_ignorees,
        })
    }
}

// ---------------------------------------------------------------------------------------
// Règles préparées et canonicalisation
// ---------------------------------------------------------------------------------------

/// Règles analysées une fois pour toutes (les sélecteurs invalides sont écartés).
struct Compilees {
    ignorer: Vec<(Selecteur, String)>,
    ordonnees: Vec<Selecteur>,
    attributs: Vec<String>,
    operations: Vec<String>,
}

impl Compilees {
    fn depuis(regles: &ReglesComparaison) -> Compilees {
        Compilees {
            ignorer: regles
                .ignorer
                .iter()
                .filter_map(|r| {
                    Selecteur::analyser(&r.chemin)
                        .ok()
                        .map(|s| (s, r.raison.clone()))
                })
                .collect(),
            ordonnees: regles
                .listes_ordonnees
                .iter()
                .filter_map(|c| Selecteur::analyser(c).ok())
                .collect(),
            attributs: regles.attributs_ignores.clone(),
            operations: regles.operations_ignorees.clone(),
        }
    }

    /// Normalise sans trier les frères (l'ordre du document est gardé). Un arbre déjà
    /// normal est emprunté, pas copié.
    fn normaliser<'n>(&self, noeud: &'n NoeudXml) -> Cow<'n, NoeudXml> {
        if self.est_normal(noeud) {
            return Cow::Borrowed(noeud);
        }
        let actifs: Vec<usize> = (0..self.ordonnees.len()).collect();
        Cow::Owned(canoniser(noeud, self, &actifs, 0, false))
    }

    fn est_normal(&self, noeud: &NoeudXml) -> bool {
        noeud.texte.as_deref().is_none_or(|t| t.trim() == t)
            && noeud
                .attributs
                .iter()
                .all(|a| !self.attributs.contains(&a.nom))
            && noeud.enfants.iter().all(|c| self.est_normal(c))
    }

    fn etapes_actives(
        &self,
        actifs: &[usize],
        profondeur: usize,
        enfants: &[&NoeudXml],
    ) -> Vec<usize> {
        actifs
            .iter()
            .copied()
            .filter(|&i| {
                self.ordonnees
                    .get(i)
                    .and_then(|s| s.etapes.get(profondeur))
                    .is_some_and(|etape| enfants.iter().any(|c| correspond(etape, c)))
            })
            .collect()
    }

    fn est_ordonnee(&self, actifs: &[usize], profondeur: usize) -> bool {
        actifs.iter().any(|&i| {
            self.ordonnees
                .get(i)
                .is_some_and(|s| s.etapes.len() == profondeur)
        })
    }
}

/// Une étape de sélecteur désigne-t-elle ce nœud ?
fn correspond(etape: &EtapeSelecteur, noeud: &NoeudXml) -> bool {
    noeud.nom == etape.nom
        && etape.predicat.as_ref().is_none_or(|(cle, valeur)| {
            noeud.enfants.iter().any(|c| {
                c.nom == *cle && c.texte.as_deref().map(str::trim) == Some(valeur.as_str())
            })
        })
}

fn canoniser(
    noeud: &NoeudXml,
    regles: &Compilees,
    actifs: &[usize],
    profondeur: usize,
    trier: bool,
) -> NoeudXml {
    let ordonnee = regles.est_ordonnee(actifs, profondeur);
    let mut enfants: Vec<NoeudXml> = noeud
        .enfants
        .iter()
        .map(|c| {
            let suivants = regles.etapes_actives(actifs, profondeur, &[c]);
            canoniser(c, regles, &suivants, profondeur + 1, trier)
        })
        .collect();
    if trier && !ordonnee {
        enfants.sort_by(comparer_noeuds);
    }
    let mut attributs: Vec<_> = noeud
        .attributs
        .iter()
        .filter(|a| !regles.attributs.contains(&a.nom))
        .cloned()
        .collect();
    attributs.sort_by(|x, y| {
        (&x.espace_noms, &x.nom, &x.valeur).cmp(&(&y.espace_noms, &y.nom, &y.valeur))
    });
    NoeudXml {
        espace_noms: noeud.espace_noms.clone(),
        nom: noeud.nom.clone(),
        attributs,
        enfants,
        texte: texte_propre(noeud),
    }
}

fn texte_propre(noeud: &NoeudXml) -> Option<String> {
    noeud
        .texte
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

/// Ordre total sur des nœuds déjà canoniques.
fn comparer_noeuds(a: &NoeudXml, b: &NoeudXml) -> Ordering {
    a.espace_noms
        .cmp(&b.espace_noms)
        .then_with(|| a.nom.cmp(&b.nom))
        .then_with(|| {
            a.attributs
                .iter()
                .map(|x| (&x.espace_noms, &x.nom, &x.valeur))
                .cmp(
                    b.attributs
                        .iter()
                        .map(|x| (&x.espace_noms, &x.nom, &x.valeur)),
                )
        })
        .then_with(|| a.texte.cmp(&b.texte))
        .then_with(|| {
            for (x, y) in a.enfants.iter().zip(&b.enfants) {
                let ordre = comparer_noeuds(x, y);
                if ordre != Ordering::Equal {
                    return ordre;
                }
            }
            a.enfants.len().cmp(&b.enfants.len())
        })
}

/// Met un arbre sous forme canonique, pour comparer sans faux écarts.
///
/// Espaces de noms par URI (pas par préfixe), attributs triés, textes sans espaces autour,
/// nœuds de texte blancs retirés, frères triés sauf sous un chemin de `listes_ordonnees`,
/// attributs de `attributs_ignores` retirés.
///
/// ```no_run
/// use nos_testkit::comparaison::{canonicaliser, ReglesComparaison};
/// use nos_testkit::sim_store::NoeudXml;
/// let canonique = canonicaliser(&NoeudXml::element(None, "a"), &ReglesComparaison::default());
/// assert_eq!(canonique.nom, "a");
/// ```
pub fn canonicaliser(noeud: &NoeudXml, regles: &ReglesComparaison) -> NoeudXml {
    let compilees = Compilees::depuis(regles);
    let actifs: Vec<usize> = (0..compilees.ordonnees.len()).collect();
    canoniser(noeud, &compilees, &actifs, 0, true)
}

// ---------------------------------------------------------------------------------------
// Différences
// ---------------------------------------------------------------------------------------

/// Côté d'une comparaison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cote {
    /// La capture `a`.
    A,
    /// La capture `b`.
    B,
}

/// Nature d'une différence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Nature {
    /// Présent dans `b` seulement.
    AbsentDansA,
    /// Présent dans `a` seulement.
    AbsentDansB,
    /// Valeur de texte ou d'attribut différente.
    ValeurDifferente {
        /// Valeur côté `a`.
        a: String,
        /// Valeur côté `b`.
        b: String,
    },
    /// Mêmes éléments dans un ordre différent (sous une liste ordonnée).
    OrdreDifferent,
    /// Message en trop dans les échanges d'un côté.
    MessageEnTrop {
        /// Le côté qui a le message en trop.
        cote: Cote,
        /// Position (à partir de 0) du premier message en trop.
        index: usize,
    },
}

/// Une différence trouvée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Difference {
    /// Aspect concerné.
    pub aspect: Aspect,
    /// Nom de l'équipement.
    pub equipement: String,
    /// Chemin de la différence (`/` pour un équipement présent d'un seul côté).
    pub chemin: String,
    /// Nature de la différence.
    pub nature: Nature,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Predicat {
    Cle(String, String),
    Rang(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Segment {
    nom: String,
    predicat: Option<Predicat>,
}

fn formater_chemin(prefixe: &str, segments: &[Segment]) -> String {
    if segments.is_empty() {
        return if prefixe.is_empty() {
            "/".to_string()
        } else {
            prefixe.to_string()
        };
    }
    let mut sortie = prefixe.to_string();
    for segment in segments {
        sortie.push('/');
        sortie.push_str(&segment.nom);
        match &segment.predicat {
            None => {}
            Some(Predicat::Cle(cle, valeur)) => {
                sortie.push_str(&format!("[{cle}='{valeur}']"));
            }
            Some(Predicat::Rang(rang)) => sortie.push_str(&format!("[{rang}]")),
        }
    }
    sortie
}

/// Un sélecteur de règle couvre-t-il ce chemin (lui-même ou un ancêtre) ?
fn couvre(selecteur: &Selecteur, segments: &[Segment]) -> bool {
    selecteur.etapes.len() <= segments.len()
        && selecteur
            .etapes
            .iter()
            .zip(segments)
            .all(|(etape, segment)| {
                etape.nom == segment.nom
                    && match (&etape.predicat, &segment.predicat) {
                        (None, _) => true,
                        (Some((cle, valeur)), Some(Predicat::Cle(c, v))) => cle == c && valeur == v,
                        (Some(_), _) => false,
                    }
            })
}

fn nom_qualifie(noeud: &NoeudXml) -> String {
    match &noeud.espace_noms {
        Some(espace) => format!("{{{espace}}}{}", noeud.nom),
        None => noeud.nom.clone(),
    }
}

/// Moteur de comparaison de deux arbres déjà normalisés.
struct Moteur<'a> {
    aspect: Aspect,
    equipement: &'a str,
    regles: &'a Compilees,
    prefixe: String,
    chemin: Vec<Segment>,
    differences: Vec<Difference>,
    ignorees: Vec<(Difference, String)>,
}

type Entree<'x> = (usize, &'x NoeudXml);
type Cle<'x> = (&'x str, &'x str);

/// Entrées appariées par rang, regroupées par clé.
#[derive(Default)]
struct RangGroupes<'x> {
    index: HashMap<Option<Cle<'x>>, usize>,
    groupes: Vec<(Vec<Entree<'x>>, Vec<Entree<'x>>)>,
}

impl<'x> RangGroupes<'x> {
    fn ajouter(&mut self, cle: Option<Cle<'x>>, entree: Entree<'x>, cote_a: bool) {
        let i = match self.index.get(&cle) {
            Some(&i) => i,
            None => {
                self.groupes.push((Vec::new(), Vec::new()));
                self.index.insert(cle, self.groupes.len() - 1);
                self.groupes.len() - 1
            }
        };
        if let Some((ga, gb)) = self.groupes.get_mut(i) {
            if cote_a {
                ga.push(entree);
            } else {
                gb.push(entree);
            }
        }
    }
}

struct Groupe<'x> {
    nom: &'x str,
    a: Vec<Entree<'x>>,
    b: Vec<Entree<'x>>,
}

fn cle_de(noeud: &NoeudXml) -> Option<Cle<'_>> {
    noeud
        .enfants
        .iter()
        .find(|c| c.enfants.is_empty())
        .map(|c| (c.nom.as_str(), c.texte.as_deref().unwrap_or("")))
}

impl<'a> Moteur<'a> {
    fn nouveau(aspect: Aspect, equipement: &'a str, regles: &'a Compilees) -> Moteur<'a> {
        Moteur {
            aspect,
            equipement,
            regles,
            prefixe: String::new(),
            chemin: Vec::new(),
            differences: Vec::new(),
            ignorees: Vec::new(),
        }
    }

    fn emettre(&mut self, nature: Nature) {
        let difference = Difference {
            aspect: self.aspect,
            equipement: self.equipement.to_string(),
            chemin: formater_chemin(&self.prefixe, &self.chemin),
            nature,
        };
        let raison = self
            .regles
            .ignorer
            .iter()
            .find(|(selecteur, _)| couvre(selecteur, &self.chemin))
            .map(|(_, raison)| raison.clone());
        match raison {
            Some(raison) => self.ignorees.push((difference, raison)),
            None => self.differences.push(difference),
        }
    }

    fn avec_segment(&mut self, nom: &str, predicat: Option<Predicat>, nature: Nature) {
        self.chemin.push(Segment {
            nom: nom.to_string(),
            predicat,
        });
        self.emettre(nature);
        self.chemin.pop();
    }

    fn racine(&mut self, a: &NoeudXml, b: &NoeudXml) {
        if a.nom != b.nom || a.espace_noms != b.espace_noms {
            self.emettre(Nature::ValeurDifferente {
                a: nom_qualifie(a),
                b: nom_qualifie(b),
            });
            return;
        }
        let actifs: Vec<usize> = (0..self.regles.ordonnees.len()).collect();
        self.noeud(a, b, &actifs, 0);
    }

    fn noeud(&mut self, a: &NoeudXml, b: &NoeudXml, actifs: &[usize], profondeur: usize) {
        self.attributs(a, b);
        let (ta, tb) = (
            a.texte.as_deref().unwrap_or(""),
            b.texte.as_deref().unwrap_or(""),
        );
        if ta != tb {
            self.emettre(Nature::ValeurDifferente {
                a: ta.to_string(),
                b: tb.to_string(),
            });
        }
        self.enfants(a, b, actifs, profondeur);
    }

    fn attributs(&mut self, a: &NoeudXml, b: &NoeudXml) {
        for x in &a.attributs {
            let autre = b
                .attributs
                .iter()
                .find(|y| y.nom == x.nom && y.espace_noms == x.espace_noms);
            let nom = format!("@{}", x.nom);
            match autre {
                Some(y) if y.valeur == x.valeur => {}
                Some(y) => self.avec_segment(
                    &nom,
                    None,
                    Nature::ValeurDifferente {
                        a: x.valeur.clone(),
                        b: y.valeur.clone(),
                    },
                ),
                None => self.avec_segment(&nom, None, Nature::AbsentDansB),
            }
        }
        for y in &b.attributs {
            if !a
                .attributs
                .iter()
                .any(|x| x.nom == y.nom && x.espace_noms == y.espace_noms)
            {
                self.avec_segment(&format!("@{}", y.nom), None, Nature::AbsentDansA);
            }
        }
    }

    fn enfants(&mut self, a: &NoeudXml, b: &NoeudXml, actifs: &[usize], profondeur: usize) {
        let mut index: HashMap<(Option<&str>, &str), usize> = HashMap::new();
        let mut groupes: Vec<Groupe<'_>> = Vec::new();
        for (cote_a, enfants) in [(true, &a.enfants), (false, &b.enfants)] {
            for (i, enfant) in enfants.iter().enumerate() {
                let cle = (enfant.espace_noms.as_deref(), enfant.nom.as_str());
                let rang = *index.entry(cle).or_insert_with(|| {
                    groupes.push(Groupe {
                        nom: enfant.nom.as_str(),
                        a: Vec::new(),
                        b: Vec::new(),
                    });
                    groupes.len() - 1
                });
                if let Some(groupe) = groupes.get_mut(rang) {
                    if cote_a {
                        groupe.a.push((i, enfant));
                    } else {
                        groupe.b.push((i, enfant));
                    }
                }
            }
        }
        let mut paires: Vec<(usize, usize)> = Vec::new();
        for groupe in &groupes {
            self.groupe(groupe, actifs, profondeur, &mut paires);
        }
        if self.regles.est_ordonnee(actifs, profondeur) && !ordre_conserve(&mut paires) {
            self.emettre(Nature::OrdreDifferent);
        }
    }

    fn groupe(
        &mut self,
        groupe: &Groupe<'_>,
        actifs: &[usize],
        profondeur: usize,
        paires: &mut Vec<(usize, usize)>,
    ) {
        let nom = groupe.nom;
        if groupe.a.len() < 2 && groupe.b.len() < 2 {
            self.traiter(
                nom,
                None,
                groupe.a.first(),
                groupe.b.first(),
                actifs,
                profondeur,
                paires,
            );
            return;
        }
        // Clés dupliquées d'un côté ou de l'autre : appariées par rang.
        let cles_a: Vec<Option<Cle<'_>>> = groupe.a.iter().map(|e| cle_de(e.1)).collect();
        let cles_b: Vec<Option<Cle<'_>>> = groupe.b.iter().map(|e| cle_de(e.1)).collect();
        let mut comptes: HashMap<Cle<'_>, (usize, usize)> = HashMap::new();
        for cle in cles_a.iter().flatten() {
            comptes.entry(*cle).or_default().0 += 1;
        }
        for cle in cles_b.iter().flatten() {
            comptes.entry(*cle).or_default().1 += 1;
        }
        let unique = |cle: &Cle<'_>| comptes.get(cle).is_some_and(|&(ca, cb)| ca <= 1 && cb <= 1);
        let mut b_par_cle: HashMap<Cle<'_>, Entree<'_>> = HashMap::new();
        for (entree, cle) in groupe.b.iter().zip(&cles_b) {
            if let Some(cle) = cle.filter(|c| unique(c)) {
                b_par_cle.insert(cle, *entree);
            }
        }
        let mut utilisees: HashSet<Cle<'_>> = HashSet::new();
        let mut rangs = RangGroupes::default();
        for (entree, cle) in groupe.a.iter().zip(&cles_a) {
            match *cle {
                Some(cle) if unique(&cle) => {
                    let autre = b_par_cle.get(&cle);
                    if autre.is_some() {
                        utilisees.insert(cle);
                    }
                    if identiques(Some(entree), autre, paires) {
                        continue;
                    }
                    let predicat = Some(Predicat::Cle(cle.0.to_string(), cle.1.to_string()));
                    self.traiter(
                        nom,
                        predicat,
                        Some(entree),
                        autre,
                        actifs,
                        profondeur,
                        paires,
                    );
                }
                cle => rangs.ajouter(cle, *entree, true),
            }
        }
        for (entree, cle) in groupe.b.iter().zip(&cles_b) {
            match *cle {
                Some(cle) if unique(&cle) => {
                    if !utilisees.contains(&cle) {
                        let predicat = Some(Predicat::Cle(cle.0.to_string(), cle.1.to_string()));
                        self.traiter(
                            nom,
                            predicat,
                            None,
                            Some(entree),
                            actifs,
                            profondeur,
                            paires,
                        );
                    }
                }
                cle => rangs.ajouter(cle, *entree, false),
            }
        }
        for (mut ga, mut gb) in rangs.groupes {
            trier_canonique(&mut ga);
            trier_canonique(&mut gb);
            for rang in 0..ga.len().max(gb.len()) {
                let predicat = Some(Predicat::Rang(rang + 1));
                self.traiter(
                    nom,
                    predicat,
                    ga.get(rang),
                    gb.get(rang),
                    actifs,
                    profondeur,
                    paires,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn traiter(
        &mut self,
        nom: &str,
        predicat: Option<Predicat>,
        a: Option<&Entree<'_>>,
        b: Option<&Entree<'_>>,
        actifs: &[usize],
        profondeur: usize,
        paires: &mut Vec<(usize, usize)>,
    ) {
        match (a, b) {
            (Some(&(ia, x)), Some(&(ib, y))) => {
                paires.push((ia, ib));
                if x == y {
                    return;
                }
                self.chemin.push(Segment {
                    nom: nom.to_string(),
                    predicat,
                });
                let suivants = self.regles.etapes_actives(actifs, profondeur, &[x, y]);
                self.noeud(x, y, &suivants, profondeur + 1);
                self.chemin.pop();
            }
            (Some(_), None) => self.avec_segment(nom, predicat, Nature::AbsentDansB),
            (None, Some(_)) => self.avec_segment(nom, predicat, Nature::AbsentDansA),
            (None, None) => {}
        }
    }
}

/// Enregistre la paire et dit si les deux sous-arbres sont strictement identiques.
fn identiques(
    a: Option<&Entree<'_>>,
    b: Option<&Entree<'_>>,
    paires: &mut Vec<(usize, usize)>,
) -> bool {
    match (a, b) {
        (Some(&(ia, x)), Some(&(ib, y))) if x == y => {
            paires.push((ia, ib));
            true
        }
        _ => false,
    }
}

/// Trie des entrées par la forme canonique de leur sous-arbre.
fn trier_canonique(entrees: &mut Vec<Entree<'_>>) {
    if entrees.len() < 2 {
        return;
    }
    let vide = Compilees {
        ignorer: Vec::new(),
        ordonnees: Vec::new(),
        attributs: Vec::new(),
        operations: Vec::new(),
    };
    let mut avec_forme: Vec<(NoeudXml, Entree<'_>)> = entrees
        .iter()
        .map(|e| (canoniser(e.1, &vide, &[], 0, true), *e))
        .collect();
    avec_forme.sort_by(|x, y| comparer_noeuds(&x.0, &y.0));
    *entrees = avec_forme.into_iter().map(|(_, e)| e).collect();
}

/// Les paires gardent-elles le même ordre des deux côtés ?
fn ordre_conserve(paires: &mut [(usize, usize)]) -> bool {
    paires.sort_unstable();
    paires.windows(2).all(|w| match w {
        [x, y] => x.1 < y.1,
        _ => true,
    })
}

/// Compare deux arbres XML et liste les différences.
///
/// Les deux arbres sont canonicalisés avec `regles` ; les différences couvertes par une
/// règle `ignorer` n'apparaissent pas ici (voir [`comparer_captures`] pour les voir).
///
/// ```no_run
/// use nos_testkit::comparaison::{comparer_xml, Aspect, ReglesComparaison};
/// use nos_testkit::sim_store::NoeudXml;
/// let a = NoeudXml::element(None, "a");
/// let b = NoeudXml::element(None, "a");
/// let regles = ReglesComparaison::default();
/// assert!(comparer_xml(Aspect::Config, "sim-00001", &a, &b, &regles).is_empty());
/// ```
pub fn comparer_xml(
    aspect: Aspect,
    equipement: &str,
    a: &NoeudXml,
    b: &NoeudXml,
    regles: &ReglesComparaison,
) -> Vec<Difference> {
    let compilees = Compilees::depuis(regles);
    let mut moteur = Moteur::nouveau(aspect, equipement, &compilees);
    let (na, nb) = (compilees.normaliser(a), compilees.normaliser(b));
    moteur.racine(&na, &nb);
    moteur.differences
}

// ---------------------------------------------------------------------------------------
// Captures
// ---------------------------------------------------------------------------------------

/// Dossier de capture lu en mémoire.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Capture {
    /// Configurations lues, par équipement.
    pub config: BTreeMap<String, NoeudXml>,
    /// Plans, par équipement.
    pub plan: BTreeMap<String, NoeudXml>,
    /// Échanges, par équipement.
    pub echanges: BTreeMap<String, Vec<MessageJournal>>,
}

fn lecture(chemin: &Path, e: &std::io::Error) -> ErreurComparaison {
    ErreurComparaison::Lecture {
        chemin: chemin.to_path_buf(),
        raison: e.to_string(),
    }
}

fn ecriture(chemin: &Path, e: &std::io::Error) -> ErreurComparaison {
    ErreurComparaison::Ecriture {
        chemin: chemin.to_path_buf(),
        raison: e.to_string(),
    }
}

/// Fichiers `*.<extension>` d'un sous-dossier facultatif, triés, avec leur nom d'équipement.
fn fichiers_de(
    dossier: &Path,
    extension: &str,
) -> Result<Vec<(String, PathBuf)>, ErreurComparaison> {
    if !dossier.exists() {
        return Ok(Vec::new());
    }
    let entrees = std::fs::read_dir(dossier).map_err(|e| lecture(dossier, &e))?;
    let mut trouves = Vec::new();
    for entree in entrees {
        let entree = entree.map_err(|e| lecture(dossier, &e))?;
        let chemin = entree.path();
        if chemin.extension().and_then(|x| x.to_str()) != Some(extension) || !chemin.is_file() {
            continue;
        }
        if let Some(nom) = chemin.file_stem() {
            trouves.push((nom.to_string_lossy().into_owned(), chemin));
        }
    }
    trouves.sort();
    Ok(trouves)
}

fn lire_texte(fichier: &Path) -> Result<String, ErreurComparaison> {
    std::fs::read_to_string(fichier).map_err(|e| lecture(fichier, &e))
}

fn lire_xml(fichier: &Path) -> Result<NoeudXml, ErreurComparaison> {
    let texte = lire_texte(fichier)?;
    NoeudXml::analyser(&texte).map_err(|erreur| ErreurComparaison::Xml {
        chemin: fichier.to_path_buf(),
        erreur,
    })
}

fn creer_dossier(dossier: &Path) -> Result<(), ErreurComparaison> {
    std::fs::create_dir_all(dossier).map_err(|e| ecriture(dossier, &e))
}

/// Chemin d'un fichier de capture ; refuse un nom d'équipement qui sortirait du dossier.
fn fichier_de(
    dossier: &Path,
    sous_dossier: &str,
    equipement: &str,
    extension: &str,
) -> Result<PathBuf, ErreurComparaison> {
    let sous = dossier.join(sous_dossier);
    let sur = !equipement.is_empty()
        && equipement != "."
        && equipement != ".."
        && !equipement.contains(['/', '\\', ':', '\0']);
    if !sur {
        return Err(ErreurComparaison::Ecriture {
            chemin: sous,
            raison: format!("nom d'équipement refusé : {equipement:?}"),
        });
    }
    creer_dossier(&sous)?;
    Ok(sous.join(format!("{equipement}.{extension}")))
}

fn ecrire_texte(fichier: &Path, texte: &str) -> Result<(), ErreurComparaison> {
    std::fs::write(fichier, texte).map_err(|e| ecriture(fichier, &e))
}

impl Capture {
    /// Lit un dossier de capture (sous-dossiers `config`, `plan`, `echanges` facultatifs).
    ///
    /// # Erreurs
    ///
    /// [`ErreurComparaison::Lecture`], [`ErreurComparaison::Xml`] ou
    /// [`ErreurComparaison::Journal`].
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::comparaison::Capture;
    /// let capture = Capture::charger(Path::new("captures/nso"));
    /// assert!(capture.is_ok());
    /// ```
    pub fn charger(dossier: &Path) -> Result<Capture, ErreurComparaison> {
        if !dossier.is_dir() {
            return Err(ErreurComparaison::Lecture {
                chemin: dossier.to_path_buf(),
                raison: "dossier introuvable ou illisible".to_string(),
            });
        }
        let mut capture = Capture::default();
        for (nom, fichier) in fichiers_de(&dossier.join("config"), "xml")? {
            capture.config.insert(nom, lire_xml(&fichier)?);
        }
        for (nom, fichier) in fichiers_de(&dossier.join("plan"), "xml")? {
            capture.plan.insert(nom, lire_xml(&fichier)?);
        }
        for (nom, fichier) in fichiers_de(&dossier.join("echanges"), "yaml")? {
            let texte = lire_texte(&fichier)?;
            let journal = journal_depuis_yaml(&texte).map_err(|e| ErreurComparaison::Journal {
                chemin: fichier.clone(),
                message: e.to_string(),
            })?;
            capture.echanges.insert(nom, journal);
        }
        Ok(capture)
    }

    /// Écrit la capture dans un dossier (créé si besoin), au format décrit en tête de module.
    ///
    /// # Erreurs
    ///
    /// [`ErreurComparaison::Ecriture`] si un dossier ou un fichier ne peut pas être écrit.
    ///
    /// ```no_run
    /// use std::path::Path;
    /// use nos_testkit::comparaison::Capture;
    /// let r = Capture::default().ecrire(Path::new("captures/vide"));
    /// assert!(r.is_ok());
    /// ```
    pub fn ecrire(&self, dossier: &Path) -> Result<(), ErreurComparaison> {
        creer_dossier(dossier)?;
        for (sous_dossier, arbres) in [("config", &self.config), ("plan", &self.plan)] {
            for (nom, arbre) in arbres {
                let fichier = fichier_de(dossier, sous_dossier, nom, "xml")?;
                ecrire_texte(&fichier, &arbre.serialiser_indente())?;
            }
        }
        for (nom, journal) in &self.echanges {
            let fichier = fichier_de(dossier, "echanges", nom, "yaml")?;
            ecrire_texte(&fichier, &journal_vers_yaml(journal))?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------
// Comparaison de captures
// ---------------------------------------------------------------------------------------

fn un_seul_cote(equipement: &str, aspect: Aspect, nature: Nature) -> Difference {
    Difference {
        aspect,
        equipement: equipement.to_string(),
        chemin: "/".to_string(),
        nature,
    }
}

fn comparer_arbres(
    rapport: &mut RapportComparaison,
    regles: &Compilees,
    aspect: Aspect,
    a: &BTreeMap<String, NoeudXml>,
    b: &BTreeMap<String, NoeudXml>,
) {
    let noms: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
    for nom in noms {
        match (a.get(nom), b.get(nom)) {
            (Some(x), Some(y)) => {
                let mut moteur = Moteur::nouveau(aspect, nom, regles);
                moteur.racine(&regles.normaliser(x), &regles.normaliser(y));
                rapport.differences.extend(moteur.differences);
                rapport.ignorees.extend(moteur.ignorees);
            }
            (Some(_), None) => {
                rapport
                    .differences
                    .push(un_seul_cote(nom, aspect, Nature::AbsentDansB))
            }
            (None, Some(_)) => {
                rapport
                    .differences
                    .push(un_seul_cote(nom, aspect, Nature::AbsentDansA))
            }
            (None, None) => {}
        }
    }
}

/// Messages reçus par l'équipement, sans `<hello>` ni opérations ignorées, normalisés.
fn messages_comparables(journal: &[MessageJournal], regles: &Compilees) -> Vec<NoeudXml> {
    let mut messages = Vec::new();
    for message in journal.iter().filter(|m| m.sens == Sens::Recu) {
        let noeud = match NoeudXml::analyser(&message.xml) {
            Ok(noeud) => noeud,
            Err(_) => NoeudXml::element(None, "message-illisible").avec_texte(&message.xml),
        };
        if noeud.nom == "hello" {
            continue;
        }
        let operation_ignoree = noeud.nom == "rpc"
            && noeud
                .enfants
                .first()
                .is_some_and(|o| regles.operations.contains(&o.nom));
        if operation_ignoree {
            continue;
        }
        messages.push(regles.normaliser(&noeud).into_owned());
    }
    messages
}

fn comparer_echanges(
    rapport: &mut RapportComparaison,
    regles: &Compilees,
    a: &Capture,
    b: &Capture,
) {
    let aspect = Aspect::Echanges;
    let noms: BTreeSet<&String> = a.echanges.keys().chain(b.echanges.keys()).collect();
    for nom in noms {
        let (ja, jb) = match (a.echanges.get(nom), b.echanges.get(nom)) {
            (Some(x), Some(y)) => (x, y),
            (Some(_), None) => {
                rapport
                    .differences
                    .push(un_seul_cote(nom, aspect, Nature::AbsentDansB));
                continue;
            }
            (None, Some(_)) => {
                rapport
                    .differences
                    .push(un_seul_cote(nom, aspect, Nature::AbsentDansA));
                continue;
            }
            (None, None) => continue,
        };
        let (ma, mb) = (
            messages_comparables(ja, regles),
            messages_comparables(jb, regles),
        );
        let mut moteur = Moteur::nouveau(aspect, nom, regles);
        for (i, (x, y)) in ma.iter().zip(&mb).enumerate() {
            moteur.prefixe = format!("#{}", i + 1);
            moteur.racine(x, y);
        }
        let commun = ma.len().min(mb.len());
        if ma.len() != mb.len() {
            let cote = if ma.len() > mb.len() {
                Cote::A
            } else {
                Cote::B
            };
            moteur.prefixe = format!("#{}", commun + 1);
            moteur.chemin.clear();
            moteur.emettre(Nature::MessageEnTrop {
                cote,
                index: commun,
            });
        }
        rapport.differences.extend(moteur.differences);
        rapport.ignorees.extend(moteur.ignorees);
    }
}

/// Compare deux captures sur les aspects demandés.
///
/// Les échanges sont les messages reçus par l'équipement (`Sens::Recu`), sans le `<hello>`,
/// comparés **dans l'ordre**, après retrait des opérations de `operations_ignorees`. Seul
/// le champ `xml` de chaque message est comparé (après canonicalisation) : `octets`,
/// `session_id` et `instant_ms` sont **ignorés** (les trames 1.0 et 1.1 diffèrent). Un
/// équipement présent d'un seul côté donne une différence au chemin `/`.
///
/// ```no_run
/// use nos_testkit::comparaison::{comparer_captures, Aspect, Capture, ReglesComparaison};
/// let rapport = comparer_captures(
///     &Capture::default(),
///     &Capture::default(),
///     &ReglesComparaison::default(),
///     &[Aspect::Config, Aspect::Echanges, Aspect::Plan],
/// );
/// assert!(rapport.est_identique());
/// ```
pub fn comparer_captures(
    a: &Capture,
    b: &Capture,
    regles: &ReglesComparaison,
    aspects: &[Aspect],
) -> RapportComparaison {
    let compilees = Compilees::depuis(regles);
    let mut demandes: Vec<Aspect> = Vec::new();
    for aspect in aspects {
        if !demandes.contains(aspect) {
            demandes.push(*aspect);
        }
    }
    let mut rapport = RapportComparaison {
        aspects: demandes.clone(),
        differences: Vec::new(),
        ignorees: Vec::new(),
    };
    for aspect in demandes {
        match aspect {
            Aspect::Config => {
                comparer_arbres(&mut rapport, &compilees, aspect, &a.config, &b.config);
            }
            Aspect::Plan => comparer_arbres(&mut rapport, &compilees, aspect, &a.plan, &b.plan),
            Aspect::Echanges => comparer_echanges(&mut rapport, &compilees, a, b),
        }
    }
    rapport
}

// ---------------------------------------------------------------------------------------
// Rapport
// ---------------------------------------------------------------------------------------

/// Résultat d'une comparaison de captures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RapportComparaison {
    /// Aspects comparés.
    pub aspects: Vec<Aspect>,
    /// Différences non couvertes par une règle.
    pub differences: Vec<Difference>,
    /// Différences écartées, avec la raison de la règle qui les écarte.
    pub ignorees: Vec<(Difference, String)>,
}

fn nom_aspect(aspect: Aspect) -> &'static str {
    match aspect {
        Aspect::Config => "config",
        Aspect::Echanges => "echanges",
        Aspect::Plan => "plan",
    }
}

fn nom_cote(cote: Cote) -> &'static str {
    match cote {
        Cote::A => "a",
        Cote::B => "b",
    }
}

fn ligne(difference: &Difference) -> String {
    let detail = match &difference.nature {
        Nature::AbsentDansA => "présent dans b seulement".to_string(),
        Nature::AbsentDansB => "présent dans a seulement".to_string(),
        Nature::ValeurDifferente { a, b } => {
            format!("valeur différente : a = « {a} », b = « {b} »")
        }
        Nature::OrdreDifferent => "ordre différent".to_string(),
        Nature::MessageEnTrop { cote, index } => {
            format!("message en trop côté {} (index {index})", nom_cote(*cote))
        }
    };
    format!(
        "[{}] {} {} : {detail}",
        nom_aspect(difference.aspect),
        difference.equipement,
        difference.chemin
    )
}

fn cle(nom: &str) -> Value {
    Value::String(nom.to_string())
}

fn difference_yaml(difference: &Difference, raison: Option<&str>) -> Value {
    let mut table = Mapping::new();
    table.insert(cle("aspect"), cle(nom_aspect(difference.aspect)));
    table.insert(
        cle("equipement"),
        Value::String(difference.equipement.clone()),
    );
    table.insert(cle("chemin"), Value::String(difference.chemin.clone()));
    match &difference.nature {
        Nature::AbsentDansA => {
            table.insert(cle("nature"), cle("absent_dans_a"));
        }
        Nature::AbsentDansB => {
            table.insert(cle("nature"), cle("absent_dans_b"));
        }
        Nature::ValeurDifferente { a, b } => {
            table.insert(cle("nature"), cle("valeur_differente"));
            table.insert(cle("a"), Value::String(a.clone()));
            table.insert(cle("b"), Value::String(b.clone()));
        }
        Nature::OrdreDifferent => {
            table.insert(cle("nature"), cle("ordre_different"));
        }
        Nature::MessageEnTrop { cote, index } => {
            table.insert(cle("nature"), cle("message_en_trop"));
            table.insert(cle("cote"), cle(nom_cote(*cote)));
            table.insert(cle("index"), Value::Number((*index).into()));
        }
    }
    if let Some(raison) = raison {
        table.insert(cle("raison"), Value::String(raison.to_string()));
    }
    Value::Mapping(table)
}

impl RapportComparaison {
    /// `true` s'il n'y a aucune différence (les différences ignorées ne comptent pas).
    ///
    /// ```no_run
    /// # fn f(rapport: &nos_testkit::comparaison::RapportComparaison) {
    /// if !rapport.est_identique() {
    ///     println!("{}", rapport.texte());
    /// }
    /// # }
    /// ```
    pub fn est_identique(&self) -> bool {
        self.differences.is_empty()
    }

    /// Texte lisible : une ligne par différence, puis les différences ignorées avec leur raison.
    ///
    /// ```no_run
    /// # fn f(rapport: &nos_testkit::comparaison::RapportComparaison) {
    /// let _texte = rapport.texte();
    /// # }
    /// ```
    pub fn texte(&self) -> String {
        let aspects: Vec<&str> = self.aspects.iter().map(|a| nom_aspect(*a)).collect();
        let mut sortie = format!("Aspects comparés : {}\n", aspects.join(", "));
        if self.differences.is_empty() {
            sortie.push_str("Aucune différence.\n");
        } else {
            sortie.push_str(&format!("Différences ({}) :\n", self.differences.len()));
            for difference in &self.differences {
                sortie.push_str(&format!("  {}\n", ligne(difference)));
            }
        }
        if !self.ignorees.is_empty() {
            sortie.push_str(&format!(
                "Différences ignorées ({}) :\n",
                self.ignorees.len()
            ));
            for (difference, raison) in &self.ignorees {
                sortie.push_str(&format!("  {} -- raison : {raison}\n", ligne(difference)));
            }
        }
        sortie
    }

    /// Rapport en YAML. Clés fixées :
    ///
    /// - `identique` : booléen (`est_identique()`) ;
    /// - `aspects` : liste de `config` | `echanges` | `plan` ;
    /// - `differences` : liste de `{aspect, equipement, chemin, nature, ...}` ;
    /// - `ignorees` : même forme plus `raison`.
    ///
    /// `nature` vaut `absent_dans_a`, `absent_dans_b`, `valeur_differente` (avec les clés
    /// `a` et `b`), `ordre_different` ou `message_en_trop` (avec `cote` : `a` | `b`, et
    /// `index`).
    ///
    /// ```no_run
    /// # fn f(rapport: &nos_testkit::comparaison::RapportComparaison) {
    /// let _yaml = rapport.vers_yaml();
    /// # }
    /// ```
    pub fn vers_yaml(&self) -> String {
        let mut racine = Mapping::new();
        racine.insert(cle("identique"), Value::Bool(self.est_identique()));
        racine.insert(
            cle("aspects"),
            Value::Sequence(self.aspects.iter().map(|a| cle(nom_aspect(*a))).collect()),
        );
        racine.insert(
            cle("differences"),
            Value::Sequence(
                self.differences
                    .iter()
                    .map(|d| difference_yaml(d, None))
                    .collect(),
            ),
        );
        racine.insert(
            cle("ignorees"),
            Value::Sequence(
                self.ignorees
                    .iter()
                    .map(|(d, raison)| difference_yaml(d, Some(raison)))
                    .collect(),
            ),
        );
        yaml_serde::to_string(&Value::Mapping(racine)).unwrap_or_default()
    }
}

/// Erreur de comparaison.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ErreurComparaison {
    /// Un fichier ou un dossier n'a pas pu être lu.
    #[error("lecture de {chemin:?} impossible : {raison}")]
    Lecture {
        /// Le chemin concerné.
        chemin: PathBuf,
        /// Cause.
        raison: String,
    },
    /// Un fichier ou un dossier n'a pas pu être écrit.
    #[error("écriture de {chemin:?} impossible : {raison}")]
    Ecriture {
        /// Le chemin concerné.
        chemin: PathBuf,
        /// Cause.
        raison: String,
    },
    /// Un fichier XML est invalide.
    #[error("XML invalide dans {chemin:?} : {erreur}")]
    Xml {
        /// Le fichier concerné.
        chemin: PathBuf,
        /// L'erreur d'analyse.
        erreur: ErreurXml,
    },
    /// Les règles sont invalides.
    #[error("règles de comparaison invalides : {message}")]
    Regles {
        /// Description du problème.
        message: String,
    },
    /// Un journal d'échanges est invalide.
    #[error("journal invalide dans {chemin:?} : {message}")]
    Journal {
        /// Le fichier concerné.
        chemin: PathBuf,
        /// Description du problème.
        message: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    const EQ: &str = "sim-1";

    fn xml(texte: &str) -> NoeudXml {
        NoeudXml::analyser(texte).unwrap()
    }

    fn comparer(a: &str, b: &str) -> Vec<Difference> {
        comparer_xml(
            Aspect::Config,
            EQ,
            &xml(a),
            &xml(b),
            &ReglesComparaison::default(),
        )
    }

    fn chemins(differences: &[Difference]) -> Vec<String> {
        differences.iter().map(|d| d.chemin.clone()).collect()
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn freres_meme_premier_enfant_repli_sur_le_rang() {
        let a = "<d><l><e><n>x</n><v>1</v></e><e><n>x</n><v>2</v></e></l></d>";
        let b = "<d><l><e><n>x</n><v>1</v></e><e><n>x</n><v>3</v></e></l></d>";
        let differences = comparer(a, b);
        assert_eq!(chemins(&differences), vec!["/l/e[2]/v".to_string()]);
        assert_eq!(
            differences[0].nature,
            Nature::ValeurDifferente {
                a: "2".into(),
                b: "3".into()
            }
        );
        assert!(comparer(a, a).is_empty());
        // Entrée en trop avec la clé dupliquée.
        let c =
            "<d><l><e><n>x</n><v>1</v></e><e><n>x</n><v>2</v></e><e><n>x</n><v>9</v></e></l></d>";
        let differences = comparer(a, c);
        assert_eq!(differences.len(), 1, "{differences:?}");
        assert_eq!(differences[0].chemin, "/l/e[3]");
        assert_eq!(differences[0].nature, Nature::AbsentDansA);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn texte_vide_contre_texte_absent() {
        assert!(comparer("<d><t></t></d>", "<d><t/></d>").is_empty());
        assert!(comparer("<d><t>  </t></d>", "<d><t/></d>").is_empty());
        let differences = comparer("<d><t>x</t></d>", "<d><t/></d>");
        assert_eq!(
            differences[0].nature,
            Nature::ValeurDifferente {
                a: "x".into(),
                b: String::new()
            }
        );
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn attributs_et_racine() {
        let differences = comparer(r#"<d><t k="1" j="2"/></d>"#, r#"<d><t k="2" z="3"/></d>"#);
        let mut vus = chemins(&differences);
        vus.sort();
        assert_eq!(vus, vec!["/t/@j", "/t/@k", "/t/@z"]);
        let k = differences.iter().find(|d| d.chemin == "/t/@k").unwrap();
        assert_eq!(
            k.nature,
            Nature::ValeurDifferente {
                a: "1".into(),
                b: "2".into()
            }
        );
        let j = differences.iter().find(|d| d.chemin == "/t/@j").unwrap();
        assert_eq!(j.nature, Nature::AbsentDansB);
        let z = differences.iter().find(|d| d.chemin == "/t/@z").unwrap();
        assert_eq!(z.nature, Nature::AbsentDansA);

        let racine = comparer("<data xmlns=\"urn:a\"/>", "<config xmlns=\"urn:a\"/>");
        assert_eq!(racine.len(), 1);
        assert_eq!(racine[0].chemin, "/");
        assert_eq!(
            racine[0].nature,
            Nature::ValeurDifferente {
                a: "{urn:a}data".into(),
                b: "{urn:a}config".into()
            }
        );
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn regles_yaml_limites() {
        assert_eq!(
            ReglesComparaison::depuis_yaml(""),
            Ok(ReglesComparaison::default())
        );
        let seulement = ReglesComparaison::depuis_yaml("operations_ignorees: [get]\n").unwrap();
        assert_eq!(seulement.attributs_ignores, vec!["message-id".to_string()]);
        for invalide in [
            "inconnue: 1\n",
            "ignorer:\n  - {chemin: horloge, raison: r, decision: d}\n",
            "listes_ordonnees: [\"sans-barre\"]\n",
            "ignorer:\n  - {chemin: /a, raison: \"  \", decision: d}\n",
            "ignorer:\n  - {chemin: /a, raison: r, decision: \"\"}\n",
        ] {
            assert!(
                matches!(
                    ReglesComparaison::depuis_yaml(invalide),
                    Err(ErreurComparaison::Regles { .. })
                ),
                "{invalide}"
            );
        }
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn regle_avec_predicat() {
        let regles = ReglesComparaison {
            ignorer: vec![RegleIgnorer {
                chemin: "/l/e[n='b']".into(),
                raison: "r".into(),
                decision: "d".into(),
            }],
            ..ReglesComparaison::default()
        };
        let a = xml("<d><l><e><n>a</n><v>1</v></e><e><n>b</n><v>1</v></e></l></d>");
        let b = xml("<d><l><e><n>a</n><v>2</v></e><e><n>b</n><v>2</v></e></l></d>");
        let differences = comparer_xml(Aspect::Plan, EQ, &a, &b, &regles);
        assert_eq!(chemins(&differences), vec!["/l/e[n='a']/v".to_string()]);
        let mut ca = Capture::default();
        let mut cb = Capture::default();
        ca.plan.insert(EQ.into(), a);
        cb.plan.insert(EQ.into(), b);
        let rapport = comparer_captures(&ca, &cb, &regles, &[Aspect::Plan, Aspect::Plan]);
        assert_eq!(rapport.aspects, vec![Aspect::Plan]);
        assert_eq!(rapport.ignorees.len(), 1);
        assert_eq!(rapport.ignorees[0].0.chemin, "/l/e[n='b']/v");
        assert_eq!(rapport.ignorees[0].1, "r");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn listes_ordonnees_avec_predicat_et_absents() {
        let regles = ReglesComparaison {
            listes_ordonnees: vec!["/acl[nom='x']/regles".into()],
            ..ReglesComparaison::default()
        };
        let modele = |ordre: &[&str]| {
            let corps: String = ordre.iter().map(|r| format!("<r><i>{r}</i></r>")).collect();
            xml(&format!(
                "<d><acl><nom>x</nom><regles>{corps}</regles></acl></d>"
            ))
        };
        let reference = modele(&["1", "2", "3"]);
        let seq = |o: &[&str]| comparer_xml(Aspect::Config, EQ, &modele(o), &reference, &regles);
        assert!(seq(&["1", "2", "3"]).is_empty());
        let d = seq(&["3", "1", "2"]);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].nature, Nature::OrdreDifferent);
        assert_eq!(d[0].chemin, "/acl/regles");
        // Un absent n'est pas un changement d'ordre.
        let d = seq(&["1", "3"]);
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentDansA);
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn liste_ordonnee_seulement_au_chemin_demande() {
        let regles = ReglesComparaison {
            listes_ordonnees: vec!["/acl/regles".into()],
            ..ReglesComparaison::default()
        };
        let modele = |ordre: &[&str]| {
            let corps: String = ordre.iter().map(|r| format!("<r><i>{r}</i></r>")).collect();
            xml(&format!("<d><autre><regles>{corps}</regles></autre></d>"))
        };
        let d = comparer_xml(
            Aspect::Config,
            EQ,
            &modele(&["1", "2"]),
            &modele(&["2", "1"]),
            &regles,
        );
        assert!(d.is_empty(), "{d:?}");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn appariement_cles_et_rangs_limites() {
        let e = |n: &str, v: &str| format!("<e><n>{n}</n><v>{v}</v></e>");
        let doc = |entrees: &[String]| format!("<d><l>{}</l></d>", entrees.concat());
        // Un frère d'un côté, deux de l'autre : rien n'est perdu.
        let d = comparer(&doc(&[e("x", "1")]), &doc(&[e("x", "1"), e("y", "2")]));
        assert_eq!(chemins(&d), vec!["/l/e[n='y']".to_string()], "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentDansA);
        // Clé unique d'un côté, dupliquée de l'autre (dans les deux sens).
        let un = doc(&[e("x", "1")]);
        let deux = doc(&[e("x", "1"), e("x", "2")]);
        let d = comparer(&un, &deux);
        assert_eq!(chemins(&d), vec!["/l/e[2]".to_string()], "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentDansA);
        let d = comparer(&deux, &un);
        assert_eq!(chemins(&d), vec!["/l/e[2]".to_string()], "{d:?}");
        assert_eq!(d[0].nature, Nature::AbsentDansB);
        // Le tri canonique rend l'appariement par rang indépendant de l'ordre.
        let sans_cle = |a: &str, b: &str| {
            format!("<d><l><e><s><x>{a}</x></s></e><e><s><x>{b}</x></s></e></l></d>")
        };
        assert!(comparer(&sans_cle("2", "1"), &sans_cle("1", "2")).is_empty());
        let trois = |a: &str, b: &str, c: &str| {
            format!(
                "<d><l><e><s><x>{a}</x></s></e><e><s><x>{b}</x></s></e><e><s><x>{c}</x></s></e></l></d>"
            )
        };
        assert!(comparer(&trois("3", "1", "2"), &trois("1", "2", "3")).is_empty());
        let d = comparer(&sans_cle("2", "1"), &sans_cle("1", "3"));
        assert_eq!(chemins(&d), vec!["/l/e[2]/s/x".to_string()], "{d:?}");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn liste_ordonnee_choisie_par_predicat() {
        let regles = ReglesComparaison {
            listes_ordonnees: vec!["/acl[nom='x']/regles".into()],
            ..ReglesComparaison::default()
        };
        let acl = |nom: &str, ordre: &[&str]| {
            let corps: String = ordre.iter().map(|r| format!("<r><i>{r}</i></r>")).collect();
            format!("<acl><nom>{nom}</nom><regles>{corps}</regles></acl>")
        };
        let doc = |x: &[&str], y: &[&str]| xml(&format!("<d>{}{}</d>", acl("x", x), acl("y", y)));
        let d = comparer_xml(
            Aspect::Config,
            EQ,
            &doc(&["1", "2"], &["1", "2"]),
            &doc(&["2", "1"], &["2", "1"]),
            &regles,
        );
        assert_eq!(d.len(), 1, "{d:?}");
        assert_eq!(d[0].nature, Nature::OrdreDifferent);
        assert_eq!(d[0].chemin, "/acl[nom='x']/regles");
        // Une autre valeur de la clé, ou un autre enfant de même texte, ne suffit pas.
        let autre = xml(
            "<d><acl><nom>y</nom><regles><r><i>1</i></r><r><i>2</i></r></regles></acl><acl><autre>x</autre><regles><r><i>1</i></r><r><i>2</i></r></regles></acl></d>",
        );
        let inverse = xml(
            "<d><acl><nom>y</nom><regles><r><i>2</i></r><r><i>1</i></r></regles></acl><acl><autre>x</autre><regles><r><i>2</i></r><r><i>1</i></r></regles></acl></d>",
        );
        let d = comparer_xml(Aspect::Config, EQ, &autre, &inverse, &regles);
        assert!(d.is_empty(), "{d:?}");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn charger_ignore_les_dossiers_nommes_comme_un_fichier() {
        let dossier = std::env::temp_dir().join(format!("nos-wp018-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dossier);
        std::fs::create_dir_all(dossier.join("config").join("faux.xml")).unwrap();
        std::fs::write(dossier.join("config").join("sim-1.xml"), "<data/>").unwrap();
        std::fs::write(dossier.join("config").join("notes.txt"), "pas du xml").unwrap();
        let capture = Capture::charger(&dossier).unwrap();
        let _ = std::fs::remove_dir_all(&dossier);
        assert_eq!(
            capture.config.keys().cloned().collect::<Vec<_>>(),
            vec!["sim-1".to_string()]
        );
    }

    fn msg(sens: Sens, xml: &str) -> MessageJournal {
        MessageJournal {
            session_id: 1,
            sens,
            instant_ms: 0,
            xml: xml.to_string(),
            octets: Vec::new(),
        }
    }

    fn echanges(messages: Vec<MessageJournal>) -> Capture {
        let mut c = Capture::default();
        c.echanges.insert(EQ.into(), messages);
        c
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn echanges_illisibles_et_manquants() {
        let regles = ReglesComparaison::default();
        let aspects = [Aspect::Echanges];
        let a = echanges(vec![msg(Sens::Recu, "<rpc><lock/></rpc>")]);
        let b = echanges(vec![msg(Sens::Recu, "pas du xml <")]);
        let r = comparer_captures(&a, &b, &regles, &aspects);
        assert_eq!(r.differences.len(), 1, "{:?}", r.differences);
        assert_eq!(r.differences[0].chemin, "#1");
        // Journaux vides : identiques ; un équipement d'un seul côté.
        let vide = echanges(Vec::new());
        assert!(comparer_captures(&vide, &vide, &regles, &aspects).est_identique());
        let r = comparer_captures(&a, &Capture::default(), &regles, &aspects);
        assert_eq!(r.differences.len(), 1);
        assert_eq!(r.differences[0].chemin, "/");
        assert_eq!(r.differences[0].nature, Nature::AbsentDansB);
        let r = comparer_captures(&Capture::default(), &a, &regles, &aspects);
        assert_eq!(r.differences[0].nature, Nature::AbsentDansA);
        // Un message en trop du côté a, sur un journal vide en face.
        let r = comparer_captures(&a, &vide, &regles, &aspects);
        assert_eq!(
            r.differences[0].nature,
            Nature::MessageEnTrop {
                cote: Cote::A,
                index: 0
            }
        );
        assert_eq!(r.differences[0].chemin, "#1");
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn regle_ignorer_sur_echanges() {
        let regles = ReglesComparaison {
            ignorer: vec![RegleIgnorer {
                chemin: "/edit-config/note".into(),
                raison: "libre".into(),
                decision: "d".into(),
            }],
            ..ReglesComparaison::default()
        };
        let rpc = |n: &str| format!("<rpc><edit-config><note>{n}</note></edit-config></rpc>");
        let a = echanges(vec![msg(Sens::Recu, &rpc("1"))]);
        let b = echanges(vec![msg(Sens::Recu, &rpc("2"))]);
        let r = comparer_captures(&a, &b, &regles, &[Aspect::Echanges]);
        assert!(r.est_identique());
        assert_eq!(r.ignorees.len(), 1);
        assert_eq!(r.ignorees[0].0.chemin, "#1/edit-config/note");
    }

    // exigence: BRIEF-BANC-3
    #[test]
    fn ecrire_refuse_les_noms_dangereux() {
        let dossier = std::env::temp_dir().join(format!("nos-wp018-src-{}", std::process::id()));
        for nom in ["", ".", "..", "a/b", "a\\b", "c:x"] {
            let mut c = Capture::default();
            c.config.insert(nom.to_string(), xml("<data/>"));
            assert!(
                matches!(c.ecrire(&dossier), Err(ErreurComparaison::Ecriture { .. })),
                "{nom:?}"
            );
        }
        // Un « dossier » qui est un fichier : erreur, pas de panique.
        let fichier = dossier.join("fichier");
        std::fs::create_dir_all(&dossier).unwrap();
        std::fs::write(&fichier, "x").unwrap();
        assert!(matches!(
            Capture::default().ecrire(&fichier),
            Err(ErreurComparaison::Ecriture { .. })
        ));
        assert!(matches!(
            Capture::charger(&fichier),
            Err(ErreurComparaison::Lecture { .. })
        ));
        let _ = std::fs::remove_dir_all(&dossier);
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn rapport_texte_deterministe_et_complet() {
        let rapport = RapportComparaison {
            aspects: vec![Aspect::Echanges],
            differences: vec![
                Difference {
                    aspect: Aspect::Echanges,
                    equipement: EQ.into(),
                    chemin: "#2".into(),
                    nature: Nature::MessageEnTrop {
                        cote: Cote::B,
                        index: 1,
                    },
                },
                Difference {
                    aspect: Aspect::Echanges,
                    equipement: EQ.into(),
                    chemin: "/x".into(),
                    nature: Nature::OrdreDifferent,
                },
            ],
            ignorees: Vec::new(),
        };
        assert_eq!(
            rapport.texte(),
            "Aspects comparés : echanges\nDifférences (2) :\n  [echanges] sim-1 #2 : message en trop côté b (index 1)\n  [echanges] sim-1 /x : ordre différent\n"
        );
        let vide = RapportComparaison {
            aspects: Vec::new(),
            differences: Vec::new(),
            ignorees: Vec::new(),
        };
        assert_eq!(vide.texte(), "Aspects comparés : \nAucune différence.\n");
        assert!(vide.vers_yaml().contains("identique: true"));
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn chemin_et_couverture() {
        let segments = vec![
            Segment {
                nom: "a".into(),
                predicat: Some(Predicat::Cle("k".into(), "v".into())),
            },
            Segment {
                nom: "b".into(),
                predicat: Some(Predicat::Rang(2)),
            },
        ];
        assert_eq!(formater_chemin("", &segments), "/a[k='v']/b[2]");
        assert_eq!(formater_chemin("#3", &segments), "#3/a[k='v']/b[2]");
        assert_eq!(formater_chemin("", &[]), "/");
        assert_eq!(formater_chemin("#3", &[]), "#3");
        let sel = |t: &str| Selecteur::analyser(t).unwrap();
        assert!(couvre(&sel("/a"), &segments));
        assert!(couvre(&sel("/a[k='v']/b"), &segments));
        assert!(!couvre(&sel("/a[k='w']"), &segments));
        assert!(!couvre(&sel("/a/b[x='1']"), &segments));
        assert!(!couvre(&sel("/a/b/c"), &segments));
        assert!(!couvre(&sel("/b"), &segments));
    }

    fn grande_config(n: usize, variante: bool) -> NoeudXml {
        let mut corps = String::new();
        for i in 0..n {
            let mtu = if variante && i % 1000 == 7 {
                9000
            } else {
                1500
            };
            corps.push_str(&format!(
                "<interface><name>e{i}</name><mtu>{mtu}</mtu><description>lien {i}</description><actif>true</actif></interface>"
            ));
        }
        xml(&format!(
            "<data xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><interfaces xmlns=\"urn:t\">{corps}</interfaces></data>"
        ))
    }

    // exigence: BRIEF-TEST-5
    #[test]
    fn perf_comparer_50000_lignes() {
        // 12 500 interfaces de 4 feuilles : plus de 50 000 lignes.
        let a = grande_config(12_500, false);
        let b = grande_config(12_500, true);
        let lignes = a.serialiser_indente().lines().count();
        assert!(lignes >= 50_000, "{lignes}");
        let debut = Instant::now();
        let differences = comparer_xml(Aspect::Config, EQ, &a, &b, &ReglesComparaison::default());
        let duree = debut.elapsed();
        assert_eq!(differences.len(), 13);
        println!("perf_comparer_50000_lignes : {duree:?}");
        assert!(duree.as_secs_f64() < 2.0, "{duree:?}");
    }
}
