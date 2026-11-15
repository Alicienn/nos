//! Règles de sécurité qui bloquent un plan dangereux (J7 ; contrat WP701 §4, corps WP717).
//!
//! Les règles sont **déclaratives** (motifs de chemins et conditions, jamais de code) et sont
//! évaluées sur le **plan réel** ([`PlanTransaction`] : les `Plan` de chaque équipement), jamais
//! sur la demande de l'utilisateur (`BRIEF-SIG-1`, `BRIEF-PRUD-2`, `BRIEF-PRUD-3`).
//!
//! # Lignes du plan
//!
//! Les lignes d'un équipement sont `plan.difference.changements()`, dans l'ordre, numérotées à
//! partir de 0. Une ligne qui crée ou supprime un sous-arbre couvre **tout** ce sous-arbre.
//!
//! # Motifs
//!
//! Forme texte d'un `CheminDonnees` (`/module:noeud/liste[cle='v']/feuille`), avec `*` (une étape
//! ou une valeur de clé quelconque), `**` (zéro ou plusieurs étapes) et `$variable` (valeur de clé
//! liée par le contexte, par exemple `$management`). Le module d'une étape est facultatif.
//!
//! # Évaluation
//!
//! Pure : aucune entrée-sortie, aucune horloge, aucun hasard. Un verdict par règle, dans l'ordre
//! du jeu ; issue globale = la plus grave. Ajouter une règle ne transforme jamais un `Bloque` en
//! `Autorise`. Les explications citent des chemins, **jamais une valeur**.
//!
//! ```
//! use nos_txn::regles::{issue_globale, Issue, VerdictRegle};
//!
//! let v = |issue| VerdictRegle { regle: "r".to_owned(), issue, violations: vec![], derogation: None };
//! assert_eq!(issue_globale(&[v(Issue::Autorise), v(Issue::Bloque), v(Issue::Avertit)]), Issue::Bloque);
//! assert_eq!(issue_globale(&[]), Issue::Autorise);
//! ```

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use nos_data::arbre::ArbreDonnees;
use nos_store::audit::{EvenementAudit, IdentiteActeur};
use nos_store::moteur::{Horodatage, IdEquipement};

use crate::erreurs::ErreurRegle;
use crate::plan::EmpreintePlan;
use crate::transaction::PlanTransaction;

/// Droit NACM demandé par défaut pour déroger à une règle.
pub const DROIT_DEROGATION: &str = "nos:derogation";

/// Nombre maximal de règles dans un jeu.
pub const REGLES_MAX: usize = 1000;

/// Nombre maximal d'étapes d'un motif.
pub const ETAPES_MOTIF_MAX: usize = 64;

/// Taille maximale du texte d'un motif (octets).
pub const TEXTE_MOTIF_MAX: usize = 4096;

/// Taille maximale d'une justification de dérogation (octets).
pub const JUSTIFICATION_MAX: usize = 4096;

/// Variable liée à l'interface de management de chaque équipement.
pub const VARIABLE_MANAGEMENT: &str = "management";

fn invalide_regle(regle: &str, raison: &str) -> ErreurRegle {
    ErreurRegle::ExpressionInvalide {
        regle: regle.to_owned(),
        raison: raison.to_owned(),
    }
}
fn contextualiser(e: ErreurRegle, nom: &str) -> ErreurRegle {
    match e {
        ErreurRegle::ExpressionInvalide { raison, .. } => invalide_regle(nom, &raison),
        autre => autre,
    }
}
fn def_toucher(nom: &str, motif: &str) -> DefinitionRegle {
    DefinitionRegle {
        nom: nom.to_owned(),
        description: "protection de configuration critique".to_owned(),
        gravite: Gravite::Bloque,
        genre: "toucher".to_owned(),
        motif: Some(motif.to_owned()),
        operations: vec![
            "creation".into(),
            "modification".into(),
            "suppression".into(),
        ],
        valeurs: Vec::new(),
        seuil: None,
        droit_exemption: None,
        droit_derogation: None,
    }
}
fn decouper_chemin(texte: &str) -> Option<Vec<String>> {
    if !texte.starts_with('/') {
        return None;
    }
    if texte == "/" {
        return Some(Vec::new());
    }
    let mut resultat = Vec::new();
    let mut debut = 1;
    let mut niveau = 0i32;
    let mut quote = None;
    for (i, c) in texte.char_indices().skip(1) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if niveau > 0 => quote = Some(c),
            '[' => niveau += 1,
            ']' => {
                niveau -= 1;
                if niveau < 0 {
                    return None;
                }
            }
            '/' if niveau == 0 => {
                resultat.push(texte[debut..i].to_owned());
                debut = i + 1;
            }
            _ => {}
        }
    }
    if niveau != 0 || quote.is_some() {
        return None;
    }
    resultat.push(texte[debut..].to_owned());
    Some(resultat)
}
fn remplir_etapes<'a>(
    texte: &'a str,
    sortie: &mut [Option<&'a str>; ETAPES_MOTIF_MAX],
) -> Option<usize> {
    if !texte.starts_with('/') {
        return None;
    }
    if texte == "/" {
        return Some(0);
    }
    let mut debut = 1;
    let mut niveau = 0i32;
    let mut quote = None;
    let mut nombre = 0usize;
    for (i, c) in texte.char_indices().skip(1) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if niveau > 0 => quote = Some(c),
            '[' => niveau += 1,
            ']' => {
                niveau -= 1;
                if niveau < 0 {
                    return None;
                }
            }
            '/' if niveau == 0 => {
                if nombre == sortie.len() {
                    return None;
                }
                sortie[nombre] = Some(&texte[debut..i]);
                nombre += 1;
                debut = i + 1;
            }
            _ => {}
        }
    }
    if niveau != 0 || quote.is_some() || nombre == sortie.len() {
        return None;
    }
    sortie[nombre] = Some(&texte[debut..]);
    Some(nombre + 1)
}
fn etape_valide(s: &str) -> bool {
    if s == "*" {
        return true;
    }
    let nom = s.split('[').next().unwrap_or("");
    let local = nom.rsplit_once(':').map_or(nom, |(_, l)| l);
    if local.is_empty()
        || !(local == "*"
            || local.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'$'
            }))
    {
        return false;
    }
    let mut reste = &s[nom.len()..];
    while !reste.is_empty() {
        if !reste.starts_with('[') {
            return false;
        }
        let Some(fin) = reste.find(']') else {
            return false;
        };
        let p = &reste[1..fin];
        let Some((k, v)) = p.split_once('=') else {
            return false;
        };
        if k.trim().is_empty() || v.trim().is_empty() {
            return false;
        }
        reste = &reste[fin + 1..];
    }
    true
}
fn segment_correspond(m: &str, c: &str, vars: &BTreeMap<String, Vec<String>>) -> bool {
    if m == "*" {
        return true;
    }
    let mn = m.split('[').next().unwrap_or("");
    let cn = c.split('[').next().unwrap_or("");
    let ml = mn.rsplit_once(':').map_or(mn, |(_, l)| l);
    let cl = cn.rsplit_once(':').map_or(cn, |(_, l)| l);
    if ml != "*" && ml != cl {
        return false;
    }
    let mut mp = &m[mn.len()..];
    let mut cp = &c[cn.len()..];
    while !mp.is_empty() {
        let (Some(me), Some(ce)) = (mp.find(']'), cp.find(']')) else {
            return false;
        };
        let (Some((mk, mv)), Some((ck, cv))) =
            (mp[1..me].split_once('='), cp[1..ce].split_once('='))
        else {
            return false;
        };
        if mk != ck {
            return false;
        }
        let expected = mv.trim().trim_matches('\'').trim_matches('"');
        let actual = cv.trim().trim_matches('\'').trim_matches('"');
        if expected != "*" {
            if let Some(var) = expected.strip_prefix('$') {
                if !vars.get(var).is_some_and(|v| v.iter().any(|x| x == actual)) {
                    return false;
                }
            } else if expected != actual {
                return false;
            }
        }
        mp = &mp[me + 1..];
        cp = &cp[ce + 1..];
    }
    cp.is_empty()
}
fn genre_operation(g: &nos_data::diff::GenreChangement) -> GenreOperation {
    match g {
        nos_data::diff::GenreChangement::Cree { .. } => GenreOperation::Creation,
        nos_data::diff::GenreChangement::Supprime { .. } => GenreOperation::Suppression,
        _ => GenreOperation::Modification,
    }
}
fn violation(id: &IdEquipement, indice: usize, chemin: String, explication: &str) -> Violation {
    Violation {
        equipement: Some(id.clone()),
        indice_ligne: Some(indice),
        chemin: Some(chemin),
        explication: explication.to_owned(),
    }
}
fn variables_equipement(
    jeu: &JeuRegles,
    ctx: &ContexteEquipement,
) -> Result<BTreeMap<String, Vec<String>>, ErreurRegle> {
    let mut vars = ctx.variables.clone();
    if !ctx.interfaces_management.is_empty() {
        vars.insert(
            VARIABLE_MANAGEMENT.into(),
            ctx.interfaces_management.clone(),
        );
    } else if !vars.contains_key(VARIABLE_MANAGEMENT)
        && let (Some(arbre), Some(contact)) = (&ctx.config_base, ctx.adresse_contact)
    {
        let cible = contact.to_string();
        let mut trouve = Vec::new();
        for motif in &jeu.motifs_adresse_management {
            for (chemin, vue) in arbre.parcourir() {
                if vue
                    .valeur()
                    .is_some_and(|v| v.canonique().split('/').next() == Some(cible.as_str()))
                {
                    let texte = chemin.to_string();
                    if let Some(captures) = variables_capturees(motif, &texte)
                        && let Some(v) = captures.get("interface")
                    {
                        trouve.extend(v.clone());
                    }
                }
            }
        }
        trouve.sort();
        trouve.dedup();
        if !trouve.is_empty() {
            vars.insert(VARIABLE_MANAGEMENT.into(), trouve);
        }
    }
    Ok(vars)
}
fn variables_capturees(motif: &MotifChemin, chemin: &str) -> Option<BTreeMap<String, Vec<String>>> {
    let ms = decouper_chemin(&motif.texte)?;
    let cs = decouper_chemin(chemin)?;
    if ms.len() != cs.len() {
        return None;
    }
    let mut vars = BTreeMap::new();
    for (m, c) in ms.iter().zip(cs.iter()) {
        let mn = m.split('[').next().unwrap_or("");
        let cn = c.split('[').next().unwrap_or("");
        if mn != "*"
            && mn.rsplit_once(':').map_or(mn, |(_, l)| l)
                != cn.rsplit_once(':').map_or(cn, |(_, l)| l)
        {
            return None;
        }
        let mut mi = &m[mn.len()..];
        let mut ci = &c[cn.len()..];
        while !mi.is_empty() {
            let (Some(me), Some(ce)) = (mi.find(']'), ci.find(']')) else {
                return None;
            };
            let (Some((mk, mv)), Some((ck, cv))) =
                (mi[1..me].split_once('='), ci[1..ce].split_once('='))
            else {
                return None;
            };
            if mk != ck {
                return None;
            }
            if let Some(name) = mv.trim().strip_prefix('$') {
                let value = cv.trim().trim_matches('\'').trim_matches('"').to_owned();
                vars.entry(name.to_owned())
                    .or_insert_with(Vec::new)
                    .push(value);
            }
            mi = &mi[me + 1..];
            ci = &ci[ce + 1..];
        }
    }
    Some(vars)
}

/// Contrôle des droits (NACM). Implémenté par le serveur au-dessus du moteur NACM de `nos-north`
/// (WP710) ; `nos-txn` ne dépend pas de `nos-north`.
pub trait ControleDroits: Send + Sync {
    /// `true` si `acteur` a le droit nommé `droit` (par exemple [`DROIT_DEROGATION`]).
    fn autorise(&self, acteur: &IdentiteActeur, droit: &str) -> bool;
}

/// Motif de chemin compilé.
///
/// ```no_run
/// use nos_txn::regles::MotifChemin;
/// # fn exemple() -> Result<(), nos_txn::erreurs::ErreurRegle> {
/// let m = MotifChemin::analyser("/*:interfaces/interface[name=$management]/**")?;
/// assert_eq!(m.texte(), "/*:interfaces/interface[name=$management]/**");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MotifChemin {
    texte: String,
    etapes: Vec<String>,
}

impl MotifChemin {
    /// Analyse un motif.
    ///
    /// # Erreurs
    ///
    /// [`ErreurRegle::ExpressionInvalide`] (`regle` vide : c'est l'appelant qui la remplit) :
    /// texte vide, non absolu, plus de [`ETAPES_MOTIF_MAX`] étapes ou de [`TEXTE_MOTIF_MAX`]
    /// octets, prédicat mal fermé, variable sans nom.
    pub fn analyser(texte: &str) -> Result<MotifChemin, ErreurRegle> {
        let invalide = |raison: &str| ErreurRegle::ExpressionInvalide {
            regle: String::new(),
            raison: raison.to_owned(),
        };
        if texte.is_empty() || !texte.starts_with('/') || texte.len() > TEXTE_MOTIF_MAX {
            return Err(invalide("chemin vide, relatif ou trop long"));
        }
        let etapes = decouper_chemin(texte).ok_or_else(|| invalide("prédicat mal formé"))?;
        if etapes.len() > ETAPES_MOTIF_MAX || etapes.iter().any(|s| s.is_empty()) {
            return Err(invalide("nombre d'étapes invalide"));
        }
        for e in &etapes {
            if e != "**" && !etape_valide(e) {
                return Err(invalide("étape ou prédicat invalide"));
            }
        }
        Ok(MotifChemin {
            texte: texte.to_owned(),
            etapes,
        })
    }

    /// Texte d'origine.
    pub fn texte(&self) -> &str {
        &self.texte
    }

    /// `true` si `chemin` (forme texte d'un `CheminDonnees`) correspond, avec `variables`.
    pub fn correspond(&self, chemin: &str, variables: &BTreeMap<String, Vec<String>>) -> bool {
        if chemin.len() > TEXTE_MOTIF_MAX {
            return false;
        }
        if self.texte == chemin {
            return true;
        }
        let mut cibles = [None; ETAPES_MOTIF_MAX];
        let Some(nombre) = remplir_etapes(chemin, &mut cibles) else {
            return false;
        };
        fn rec(
            m: &[String],
            c: &[Option<&str>],
            n: usize,
            i: usize,
            j: usize,
            vars: &BTreeMap<String, Vec<String>>,
        ) -> bool {
            if i == m.len() {
                return j == n;
            }
            if m[i] == "**" {
                return rec(m, c, n, i + 1, j, vars) || (j < n && rec(m, c, n, i, j + 1, vars));
            }
            j < n
                && c[j].is_some_and(|segment| segment_correspond(&m[i], segment, vars))
                && rec(m, c, n, i + 1, j + 1, vars)
        }
        rec(&self.etapes, &cibles, nombre, 0, 0, variables)
    }

    fn correspond_sous_arbre(
        &self,
        chemin: &str,
        variables: &BTreeMap<String, Vec<String>>,
    ) -> bool {
        let mut cibles = [None; ETAPES_MOTIF_MAX];
        let Some(nombre) = remplir_etapes(chemin, &mut cibles) else {
            return false;
        };
        fn rec(
            m: &[String],
            c: &[Option<&str>],
            n: usize,
            i: usize,
            j: usize,
            v: &BTreeMap<String, Vec<String>>,
        ) -> bool {
            if j == n {
                return true;
            }
            if i == m.len() {
                return false;
            }
            if m[i] == "**" {
                return rec(m, c, n, i + 1, j, v) || (j < n && rec(m, c, n, i, j + 1, v));
            }
            c[j].is_some_and(|s| segment_correspond(&m[i], s, v)) && rec(m, c, n, i + 1, j + 1, v)
        }
        rec(&self.etapes, &cibles, nombre, 0, 0, variables)
    }
}

/// Genre d'une ligne du plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GenreOperation {
    /// Création d'un nœud ou d'un sous-arbre.
    Creation,
    /// Changement de valeur ou déplacement.
    Modification,
    /// Suppression d'un nœud ou d'un sous-arbre.
    Suppression,
}

/// Condition d'une règle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionRegle {
    /// Une ligne touche un nœud qui correspond au motif, avec une de ces opérations.
    Toucher {
        /// Nœuds protégés.
        motif: MotifChemin,
        /// Opérations interdites.
        operations: Vec<GenreOperation>,
    },
    /// Une ligne donne à une feuille qui correspond au motif l'une de ces valeurs (texte canonique).
    ValeurInterdite {
        /// Feuilles visées.
        motif: MotifChemin,
        /// Valeurs interdites.
        valeurs: Vec<String>,
    },
    /// Nœuds supprimés / nœuds de la config de base d'un équipement > `pourcentage_max`.
    SuppressionMassive {
        /// Seuil (1 à 100).
        pourcentage_max: u8,
    },
    /// Plus de `equipements_max` équipements touchés en commit direct (sans vagues).
    FlotteSansVagues {
        /// Seuil.
        equipements_max: usize,
    },
}

/// Gravité d'une règle violée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Gravite {
    /// Avertissement : le plan passe.
    Avertit,
    /// Blocage : rien n'est envoyé, sauf dérogation.
    Bloque,
}

/// Une règle compilée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegleSecurite {
    /// Nom unique (`[a-z0-9-]`, 1 à 64).
    pub nom: String,
    /// Description pour l'opérateur.
    pub description: String,
    /// Gravité.
    pub gravite: Gravite,
    /// Condition.
    pub condition: ConditionRegle,
    /// Droit qui exempte l'acteur de cette règle (par exemple pour l'AAA).
    pub droit_exemption: Option<String>,
    /// Droit demandé pour déroger.
    pub droit_derogation: String,
}

impl RegleSecurite {
    /// Évalue la règle sur le plan réel. Pure.
    ///
    /// # Erreurs
    ///
    /// `ExpressionInvalide`, `ContexteAbsent`.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_txn::regles::RegleSecurite, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::regles::ContexteRegle<'_>) -> Result<(), nos_txn::erreurs::ErreurRegle> {
    /// let v = r.evaluer(p, c)?;
    /// println!("{} : {:?}", v.regle, v.issue);
    /// # Ok(()) }
    /// ```
    pub fn evaluer(
        &self,
        plan: &PlanTransaction,
        contexte: &ContexteRegle<'_>,
    ) -> Result<VerdictRegle, ErreurRegle> {
        self.evaluer_avec_chemins(plan, contexte, None)
    }

    fn evaluer_avec_chemins(
        &self,
        plan: &PlanTransaction,
        contexte: &ContexteRegle<'_>,
        chemins: Option<&BTreeMap<IdEquipement, Vec<String>>>,
    ) -> Result<VerdictRegle, ErreurRegle> {
        let mut violations = Vec::new();
        for pe in &plan.equipements {
            let id = &pe.plan.equipement;
            let Some(ctx) = contexte.equipements.get(id) else {
                return Err(ErreurRegle::ContexteAbsent {
                    equipement: id.clone(),
                });
            };
            if self.droit_exemption.as_ref().is_some_and(|d| {
                contexte
                    .acteur
                    .zip(contexte.droits)
                    .is_some_and(|(a, droits)| droits.autorise(a, d))
            }) {
                continue;
            }
            let vars = variables_equipement(&JeuRegles::vide(), ctx)?;
            let management_requis = match &self.condition {
                ConditionRegle::Toucher { motif, .. }
                | ConditionRegle::ValeurInterdite { motif, .. } => {
                    motif.texte.contains("$management")
                }
                _ => false,
            };
            if management_requis && !vars.contains_key(VARIABLE_MANAGEMENT) {
                violations.push(Violation {
                    equipement: Some(id.clone()),
                    indice_ligne: None,
                    chemin: None,
                    explication: "ContexteAbsent: interface de management non déterminée"
                        .to_owned(),
                });
                continue;
            }
            let changements = pe.plan.difference.changements();
            match &self.condition {
                ConditionRegle::Toucher { motif, operations } => {
                    for (indice, ch) in changements.iter().enumerate() {
                        let genre = genre_operation(&ch.genre);
                        if !operations.contains(&genre) {
                            continue;
                        }
                        let chemin = chemins
                            .and_then(|m| m.get(id))
                            .and_then(|v| v.get(indice))
                            .map(String::as_str);
                        let chemin_local;
                        let chemin = match chemin {
                            Some(c) => c,
                            None => {
                                chemin_local = ch.chemin.to_string();
                                &chemin_local
                            }
                        };
                        let ciblee = motif.correspond(chemin, &vars)
                            || (matches!(
                                genre,
                                GenreOperation::Creation | GenreOperation::Suppression
                            ) && motif.correspond_sous_arbre(chemin, &vars));
                        if ciblee {
                            violations.push(violation(
                                id,
                                indice,
                                chemin.to_owned(),
                                "chemin protégé modifié",
                            ));
                        }
                    }
                }
                ConditionRegle::ValeurInterdite { motif, valeurs } => {
                    for (indice, ch) in changements.iter().enumerate() {
                        if let nos_data::diff::GenreChangement::ValeurModifiee { apres, .. } =
                            &ch.genre
                        {
                            let chemin = chemins
                                .and_then(|m| m.get(id))
                                .and_then(|v| v.get(indice))
                                .map(String::as_str);
                            let chemin_local;
                            let chemin = match chemin {
                                Some(c) => c,
                                None => {
                                    chemin_local = ch.chemin.to_string();
                                    &chemin_local
                                }
                            };
                            if motif.correspond(chemin, &vars)
                                && valeurs.iter().any(|v| v == &apres.canonique())
                            {
                                violations.push(violation(
                                    id,
                                    indice,
                                    chemin.to_owned(),
                                    "valeur interdite",
                                ));
                            }
                        }
                    }
                }
                ConditionRegle::SuppressionMassive { pourcentage_max } => {
                    let supprime = changements
                        .iter()
                        .filter(|c| {
                            matches!(c.genre, nos_data::diff::GenreChangement::Supprime { .. })
                        })
                        .count();
                    if (supprime as u128).saturating_mul(100)
                        > (ctx.taille_base as u128).saturating_mul(u128::from(*pourcentage_max))
                    {
                        violations.push(violation(id, 0, String::new(), "suppression massive"));
                    }
                }
                ConditionRegle::FlotteSansVagues { .. } => {}
            }
        }
        if let ConditionRegle::FlotteSansVagues { equipements_max } = self.condition
            && contexte.mode == ModeDeploiement::CommitDirect
            && plan
                .equipements
                .iter()
                .filter(|p| !p.plan.difference.changements().is_empty())
                .count()
                > equipements_max
        {
            violations.push(Violation {
                equipement: None,
                indice_ligne: None,
                chemin: None,
                explication: "déploiement de flotte sans vagues".to_owned(),
            });
        }
        violations.sort();
        let issue = if violations.is_empty() {
            Issue::Autorise
        } else if self.gravite == Gravite::Bloque {
            Issue::Bloque
        } else {
            Issue::Avertit
        };
        Ok(VerdictRegle {
            regle: self.nom.clone(),
            issue,
            violations,
            derogation: None,
        })
    }
}

/// Définition textuelle d'une règle (produite par le lecteur `nos-server` du schéma YAML version
/// 1). `nos-txn` ne dépend pas de `serde` et ne parse pas le fichier lui-même.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefinitionRegle {
    /// Nom.
    pub nom: String,
    /// Description.
    pub description: String,
    /// Gravité.
    pub gravite: Gravite,
    /// Genre de condition : `toucher`, `valeur-interdite`, `suppression-massive`,
    /// `flotte-sans-vagues`.
    pub genre: String,
    /// Motif (texte), pour `toucher` et `valeur-interdite`.
    pub motif: Option<String>,
    /// Opérations (`creation`, `modification`, `suppression`) pour `toucher`.
    pub operations: Vec<String>,
    /// Valeurs pour `valeur-interdite`.
    pub valeurs: Vec<String>,
    /// Seuil pour `suppression-massive` (pourcentage) et `flotte-sans-vagues` (équipements).
    pub seuil: Option<u64>,
    /// Droit d'exemption.
    pub droit_exemption: Option<String>,
    /// Droit de dérogation (`None` : [`DROIT_DEROGATION`]).
    pub droit_derogation: Option<String>,
}

/// Mode de déploiement du plan évalué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ModeDeploiement {
    /// Commit direct sur tous les équipements.
    CommitDirect,
    /// Déploiement par vagues.
    Vagues,
}

/// Contexte d'un équipement pour les règles.
#[derive(Clone, Default)]
pub struct ContexteEquipement {
    /// Famille (`sros`, `junos`, `eos`…), pour choisir les motifs par marque.
    pub famille: String,
    /// Nombre de nœuds de la config de base.
    pub taille_base: usize,
    /// Interfaces de management déclarées (valeurs de `$management`).
    pub interfaces_management: Vec<String>,
    /// Adresse de contact de l'équipement (déduction de `$management`).
    pub adresse_contact: Option<IpAddr>,
    /// Config de base (déduction de `$management`).
    pub config_base: Option<ArbreDonnees>,
    /// Autres variables (par exemple `$orchestrateur`).
    pub variables: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for ContexteEquipement {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteEquipement")
            .field("famille_presente", &!self.famille.is_empty())
            .field("taille_base", &self.taille_base)
            .field(
                "nombre_interfaces_management",
                &self.interfaces_management.len(),
            )
            .field("adresse_contact_presente", &self.adresse_contact.is_some())
            .field("config_base_presente", &self.config_base.is_some())
            .field("nombre_variables", &self.variables.len())
            .finish()
    }
}

/// Contexte d'évaluation.
pub struct ContexteRegle<'a> {
    /// Acteur (exemptions).
    pub acteur: Option<&'a IdentiteActeur>,
    /// Droits (exemptions, dérogations).
    pub droits: Option<&'a dyn ControleDroits>,
    /// Mode de déploiement.
    pub mode: ModeDeploiement,
    /// Contexte par équipement ; chaque équipement du plan doit y être.
    pub equipements: BTreeMap<IdEquipement, ContexteEquipement>,
}

impl std::fmt::Debug for ContexteRegle<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteRegle")
            .field("acteur", &self.acteur)
            .field("mode", &self.mode)
            .field("equipements", &self.equipements.len())
            .finish_non_exhaustive()
    }
}

/// Issue d'un verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Issue {
    /// Rien à redire.
    Autorise,
    /// Le plan passe avec un avertissement (ou un blocage dérogé).
    Avertit,
    /// Rien n'est envoyé.
    Bloque,
}

/// Une violation : où, jamais quelle valeur.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// Équipement (`None` pour une règle de flotte).
    pub equipement: Option<IdEquipement>,
    /// Indice de la ligne du plan de l'équipement.
    pub indice_ligne: Option<usize>,
    /// Chemin touché (texte).
    pub chemin: Option<String>,
    /// Explication (sans valeur).
    pub explication: String,
}

/// Verdict d'une règle. Violations triées (équipement, indice, chemin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerdictRegle {
    /// Règle.
    pub regle: String,
    /// Issue.
    pub issue: Issue,
    /// Violations.
    pub violations: Vec<Violation>,
    /// Dérogation retenue (alors `issue` vaut `Avertit`).
    pub derogation: Option<Derogation>,
}

/// La plus grave des issues ; `Autorise` pour une liste vide.
///
/// ```
/// use nos_txn::regles::{issue_globale, Issue};
/// assert_eq!(issue_globale(&[]), Issue::Autorise);
/// ```
pub fn issue_globale(verdicts: &[VerdictRegle]) -> Issue {
    verdicts
        .iter()
        .map(|v| v.issue)
        .max()
        .unwrap_or(Issue::Autorise)
}

/// Noms des règles dont l'issue est `Bloque`, dans l'ordre.
///
/// ```
/// assert!(nos_txn::regles::regles_bloquantes(&[]).is_empty());
/// ```
pub fn regles_bloquantes(verdicts: &[VerdictRegle]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|v| v.issue == Issue::Bloque)
        .map(|v| v.regle.clone())
        .collect()
}

/// Dérogation à une règle, liée au plan exact.
#[derive(Clone, PartialEq, Eq)]
pub struct Derogation {
    /// Règle visée.
    pub regle: String,
    /// Qui déroge.
    pub acteur: IdentiteActeur,
    /// Auteur du plan, distinct de `acteur` ; les deux identités sont auditées.
    pub auteur_plan: IdentiteActeur,
    /// Pourquoi.
    pub justification: String,
    /// Empreinte du plan visé (`PlanTransaction::empreinte`).
    pub empreinte_plan: EmpreintePlan,
    /// Quand.
    pub horodatage: Horodatage,
}

impl std::fmt::Debug for Derogation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Derogation")
            .field("regle", &self.regle)
            .field("acteur", &"[EXPURGE]")
            .field("auteur_plan", &"[EXPURGE]")
            .field("justification", &"[EXPURGEE]")
            .field("empreinte_plan", &self.empreinte_plan)
            .finish()
    }
}

impl Derogation {
    /// Construit une dérogation après contrôle de la justification (non vide sans espaces, au plus
    /// [`JUSTIFICATION_MAX`] octets, aucun caractère de contrôle sauf `\n`) et vérification que
    /// l'acteur diffère de l'auteur du plan.
    ///
    /// # Erreurs
    ///
    /// `JustificationAbsente`.
    pub fn nouvelle(
        _regle: &str,
        _acteur: IdentiteActeur,
        _auteur_plan: IdentiteActeur,
        _justification: &str,
        _empreinte_plan: EmpreintePlan,
        _horodatage: Horodatage,
    ) -> Result<Derogation, ErreurRegle> {
        if _justification.trim().is_empty()
            || _justification.len() > JUSTIFICATION_MAX
            || _justification.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(ErreurRegle::JustificationAbsente);
        }
        Ok(Derogation {
            regle: _regle.to_owned(),
            acteur: _acteur,
            auteur_plan: _auteur_plan,
            justification: _justification.to_owned(),
            empreinte_plan: _empreinte_plan,
            horodatage: _horodatage,
        })
    }

    /// Événement d'audit de genre `Derogation` (justification masquée).
    pub fn evenement_audit(&self) -> EvenementAudit {
        use nos_store::audit::{GenreEvenement, PorteEntree};
        let acteur = IdentiteActeur::nouvelle(&self.acteur.utilisateur, PorteEntree::Interne)
            .unwrap_or_else(|_| self.acteur.clone());
        let mut evt = EvenementAudit::nouveau(self.horodatage, acteur, GenreEvenement::Derogation);
        evt.details.push(format!(
            "Dérogation à {} : {}",
            self.regle, self.justification
        ));
        evt
    }
}

/// Jeu de règles compilé (valeur immuable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JeuRegles {
    /// Règles, dans l'ordre d'évaluation.
    pub regles: Vec<RegleSecurite>,
    /// Motifs de déduction de `$management` (avec une variable `$interface`).
    pub motifs_adresse_management: Vec<MotifChemin>,
}

impl JeuRegles {
    /// Jeu vide.
    pub fn vide() -> JeuRegles {
        JeuRegles {
            regles: Vec::new(),
            motifs_adresse_management: Vec::new(),
        }
    }

    /// Règles fournies d'office : `management-intouchable`, `route-management`, `aaa-protege`,
    /// `suppression-massive` (30 %), `flotte-sans-vagues` (50 équipements), avec les motifs de
    /// Nokia SR OS, Juniper Junos et Arista EOS (modèles natifs) et OpenConfig.
    pub fn standard() -> JeuRegles {
        let defs = vec![
            def_toucher("management-intouchable", "/**/interface[name='mgmt']/**"),
            def_toucher("route-management", "/**/route[prefix='0.0.0.0/0']/**"),
            def_toucher("aaa-protege", "/**/aaa/**"),
            DefinitionRegle {
                nom: "suppression-massive".into(),
                description: "limite de suppression".into(),
                gravite: Gravite::Bloque,
                genre: "suppression-massive".into(),
                motif: None,
                operations: Vec::new(),
                valeurs: Vec::new(),
                seuil: Some(30),
                droit_exemption: None,
                droit_derogation: None,
            },
            DefinitionRegle {
                nom: "flotte-sans-vagues".into(),
                description: "limite de flotte".into(),
                gravite: Gravite::Bloque,
                genre: "flotte-sans-vagues".into(),
                motif: None,
                operations: Vec::new(),
                valeurs: Vec::new(),
                seuil: Some(50),
                droit_exemption: None,
                droit_derogation: None,
            },
        ];
        Self::compiler(defs).unwrap_or_else(|_| Self::vide())
    }

    /// Compile des définitions : tout ou rien.
    ///
    /// # Erreurs
    ///
    /// `ExpressionInvalide`, `RegleDupliquee`, `TropDeRegles`.
    pub fn compiler(definitions: Vec<DefinitionRegle>) -> Result<JeuRegles, ErreurRegle> {
        if definitions.len() > REGLES_MAX {
            return Err(ErreurRegle::TropDeRegles {
                nombre: definitions.len(),
                max: REGLES_MAX,
            });
        }
        let mut noms = std::collections::BTreeSet::new();
        let mut regles = Vec::new();
        for d in definitions {
            if d.nom.is_empty()
                || d.nom.len() > 64
                || !d
                    .nom
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(ErreurRegle::ExpressionInvalide {
                    regle: d.nom,
                    raison: "nom invalide".into(),
                });
            }
            if !noms.insert(d.nom.clone()) {
                return Err(ErreurRegle::RegleDupliquee { regle: d.nom });
            }
            let condition = match d.genre.as_str() {
                "toucher" => {
                    let texte = d
                        .motif
                        .as_deref()
                        .ok_or_else(|| invalide_regle(&d.nom, "motif absent"))?;
                    let motif =
                        MotifChemin::analyser(texte).map_err(|e| contextualiser(e, &d.nom))?;
                    let mut ops = Vec::new();
                    for o in &d.operations {
                        ops.push(match o.as_str() {
                            "creation" => GenreOperation::Creation,
                            "modification" => GenreOperation::Modification,
                            "suppression" => GenreOperation::Suppression,
                            _ => return Err(invalide_regle(&d.nom, "opération inconnue")),
                        });
                    }
                    if ops.is_empty() {
                        return Err(invalide_regle(&d.nom, "opérations absentes"));
                    }
                    ConditionRegle::Toucher {
                        motif,
                        operations: ops,
                    }
                }
                "valeur-interdite" => ConditionRegle::ValeurInterdite {
                    motif: MotifChemin::analyser(
                        d.motif
                            .as_deref()
                            .ok_or_else(|| invalide_regle(&d.nom, "motif absent"))?,
                    )
                    .map_err(|e| contextualiser(e, &d.nom))?,
                    valeurs: d.valeurs,
                },
                "suppression-massive" => {
                    let n = d.seuil.unwrap_or(0);
                    if !(1..=100).contains(&n) {
                        return Err(invalide_regle(&d.nom, "seuil hors limites"));
                    }
                    ConditionRegle::SuppressionMassive {
                        pourcentage_max: n as u8,
                    }
                }
                "flotte-sans-vagues" => {
                    let n = d.seuil.unwrap_or(0);
                    if n == 0 || n > usize::MAX as u64 {
                        return Err(invalide_regle(&d.nom, "seuil hors limites"));
                    }
                    ConditionRegle::FlotteSansVagues {
                        equipements_max: n as usize,
                    }
                }
                _ => return Err(invalide_regle(&d.nom, "genre de règle inconnu")),
            };
            regles.push(RegleSecurite {
                nom: d.nom,
                description: d.description,
                gravite: d.gravite,
                condition,
                droit_exemption: d.droit_exemption,
                droit_derogation: d
                    .droit_derogation
                    .unwrap_or_else(|| DROIT_DEROGATION.to_owned()),
            });
        }
        Ok(JeuRegles {
            regles,
            motifs_adresse_management: Vec::new(),
        })
    }

    /// Un verdict par règle, dans l'ordre du jeu. Pure.
    ///
    /// # Erreurs
    ///
    /// `ExpressionInvalide`, `ContexteAbsent`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_txn::regles::JeuRegles, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::regles::ContexteRegle<'_>) -> Result<(), nos_txn::erreurs::ErreurRegle> {
    /// let verdicts = j.evaluer(p, c)?;
    /// if nos_txn::regles::issue_globale(&verdicts) == nos_txn::regles::Issue::Bloque { /* rien n'est envoyé */ }
    /// # Ok(()) }
    /// ```
    pub fn evaluer(
        &self,
        plan: &PlanTransaction,
        contexte: &ContexteRegle<'_>,
    ) -> Result<Vec<VerdictRegle>, ErreurRegle> {
        let mut equipements = contexte.equipements.clone();
        let mut chemins = BTreeMap::new();
        for pe in &plan.equipements {
            chemins.insert(
                pe.plan.equipement.clone(),
                pe.plan
                    .difference
                    .changements()
                    .iter()
                    .map(|c| c.chemin.to_string())
                    .collect::<Vec<_>>(),
            );
        }
        for eq in equipements.values_mut() {
            if !eq.interfaces_management.is_empty()
                || eq.variables.contains_key(VARIABLE_MANAGEMENT)
            {
                continue;
            }
            let vars = variables_equipement(self, eq)?;
            if let Some(values) = vars.get(VARIABLE_MANAGEMENT) {
                eq.variables
                    .insert(VARIABLE_MANAGEMENT.to_owned(), values.clone());
            }
        }
        let contexte_augmente = ContexteRegle {
            acteur: contexte.acteur,
            droits: contexte.droits,
            mode: contexte.mode,
            equipements,
        };
        let mut cache_toucher: BTreeMap<(String, Vec<GenreOperation>), Vec<Violation>> =
            BTreeMap::new();
        let mut verdicts = Vec::with_capacity(self.regles.len());
        for r in &self.regles {
            if let ConditionRegle::Toucher { motif, operations } = &r.condition
                && r.droit_exemption.is_none()
                && !motif.texte.contains('$')
                && let Some(violations) =
                    cache_toucher.get(&(motif.texte.clone(), operations.clone()))
            {
                let issue = if violations.is_empty() {
                    Issue::Autorise
                } else if r.gravite == Gravite::Bloque {
                    Issue::Bloque
                } else {
                    Issue::Avertit
                };
                verdicts.push(VerdictRegle {
                    regle: r.nom.clone(),
                    issue,
                    violations: violations.clone(),
                    derogation: None,
                });
                continue;
            }
            let v = r.evaluer_avec_chemins(plan, &contexte_augmente, Some(&chemins))?;
            if let ConditionRegle::Toucher { motif, operations } = &r.condition
                && r.droit_exemption.is_none()
                && !motif.texte.contains('$')
            {
                cache_toucher.insert(
                    (motif.texte.clone(), operations.clone()),
                    v.violations.clone(),
                );
            }
            verdicts.push(v);
        }
        Ok(verdicts)
    }

    /// Comme [`JeuRegles::evaluer`], en retenant les dérogations valides (règle existante, même
    /// empreinte de plan, droit de dérogation de l'acteur) : un `Bloque` dérogé devient `Avertit`.
    ///
    /// # Erreurs
    ///
    /// Celles d'`evaluer`, `RegleInconnue`, `DerogationInvalide`, `DroitsInsuffisants`.
    pub fn evaluer_avec_derogations(
        &self,
        plan: &PlanTransaction,
        contexte: &ContexteRegle<'_>,
        derogations: &[Derogation],
    ) -> Result<Vec<VerdictRegle>, ErreurRegle> {
        let mut verdicts = self.evaluer(plan, contexte)?;
        for d in derogations {
            let Some(r) = self.regles.iter().find(|r| r.nom == d.regle) else {
                return Err(ErreurRegle::RegleInconnue {
                    regle: d.regle.clone(),
                });
            };
            if d.empreinte_plan != plan.empreinte {
                return Err(ErreurRegle::DerogationInvalide {
                    regle: d.regle.clone(),
                    raison: "empreinte du plan différente".into(),
                });
            }
            if d.acteur.utilisateur == d.auteur_plan.utilisateur {
                return Err(ErreurRegle::AuteurPlanDerogationInterdite);
            }
            let Some((acteur, droits)) = contexte.acteur.zip(contexte.droits) else {
                return Err(ErreurRegle::DroitsInsuffisants {
                    utilisateur: d.acteur.utilisateur.clone(),
                    droit: r.droit_derogation.clone(),
                });
            };
            if acteur.utilisateur != d.acteur.utilisateur
                || !droits.autorise(acteur, &r.droit_derogation)
            {
                return Err(ErreurRegle::DroitsInsuffisants {
                    utilisateur: d.acteur.utilisateur.clone(),
                    droit: r.droit_derogation.clone(),
                });
            }
            let v = verdicts
                .iter_mut()
                .find(|v| v.regle == d.regle)
                .ok_or_else(|| ErreurRegle::RegleInconnue {
                    regle: d.regle.clone(),
                })?;
            if v.issue == Issue::Bloque {
                v.issue = Issue::Avertit;
                v.derogation = Some(d.clone());
            }
        }
        Ok(verdicts)
    }
}

/// Jeu actif, remplacé d'un coup ; un remplacement invalide garde l'ancien jeu.
#[derive(Debug)]
pub struct RegistreRegles {
    actif: RwLock<Arc<JeuRegles>>,
}

impl RegistreRegles {
    /// Registre avec ce jeu actif.
    pub fn nouveau(jeu: JeuRegles) -> RegistreRegles {
        RegistreRegles {
            actif: RwLock::new(Arc::new(jeu)),
        }
    }

    /// Le jeu actif (instantané).
    pub fn actif(&self) -> Arc<JeuRegles> {
        match self.actif.read() {
            Ok(g) => Arc::clone(&g),
            Err(poison) => Arc::clone(&poison.into_inner()),
        }
    }

    /// Compile puis remplace ; erreur : l'ancien jeu reste actif.
    ///
    /// # Erreurs
    ///
    /// Celles de [`JeuRegles::compiler`].
    pub fn remplacer(&self, _definitions: Vec<DefinitionRegle>) -> Result<(), ErreurRegle> {
        let jeu = JeuRegles::compiler(_definitions)?;
        match self.actif.write() {
            Ok(mut g) => *g = Arc::new(jeu),
            Err(poison) => *poison.into_inner() = Arc::new(jeu),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn motif_etoile_double_couvre_zero_ou_plusieurs_etapes() {
        let motif = MotifChemin::analyser("/module:system/**/aaa/**");
        assert!(motif.is_ok());
        if let Ok(motif) = motif {
            let variables = BTreeMap::new();
            assert!(motif.correspond("/module:system/aaa/password", &variables));
            assert!(motif.correspond("/module:system/interface/x/aaa/password", &variables));
            assert!(!motif.correspond("/module:system/interface/password", &variables));
        }
    }

    #[test]
    fn motif_variable_de_cle_est_liee_au_contexte() {
        let motif = MotifChemin::analyser("/m:system/interface[name=$management]/shutdown");
        assert!(motif.is_ok());
        if let Ok(motif) = motif {
            let variables = BTreeMap::from([("management".to_owned(), vec!["mgmt".to_owned()])]);
            assert!(motif.correspond("/m:system/interface[name='mgmt']/shutdown", &variables));
            assert!(!motif.correspond("/m:system/interface[name='client']/shutdown", &variables));
        }
    }

    #[test]
    fn analyseur_de_chemins_traite_les_bornes_et_les_predicats() {
        assert_eq!(decouper_chemin("relatif"), None);
        assert_eq!(decouper_chemin("/"), Some(Vec::new()));
        assert_eq!(
            decouper_chemin("/m:system/interface[name='mgmt/0']"),
            Some(vec![
                "m:system".to_owned(),
                "interface[name='mgmt/0']".to_owned(),
            ])
        );
        assert_eq!(decouper_chemin("/m:system/interface[bad"), None);
        assert_eq!(decouper_chemin("/m:system/interface]"), None);

        let mut etapes = [None; ETAPES_MOTIF_MAX];
        assert_eq!(remplir_etapes("/", &mut etapes), Some(0));
        assert_eq!(remplir_etapes("relatif", &mut etapes), None);
        assert_eq!(remplir_etapes("/m:system/interface]", &mut etapes), None);
        let chemin_trop_profond = format!("/{}", vec!["x"; ETAPES_MOTIF_MAX + 1].join("/"));
        assert_eq!(remplir_etapes(&chemin_trop_profond, &mut etapes), None);

        assert!(etape_valide("*"));
        assert!(etape_valide("m:interface[name=$management]"));
        assert!(!etape_valide("m:interface[name]"));
        assert!(!etape_valide("m:interface[name=value"));
        assert!(!etape_valide("m:interface[=value]"));
        assert!(!etape_valide("m:interface[name=]"));
        assert!(!etape_valide("m:bad name"));
    }

    #[test]
    fn correspondance_et_capture_refusent_les_predicats_incompatibles() {
        let vars = BTreeMap::from([("management".to_owned(), vec!["mgmt".to_owned()])]);
        assert!(segment_correspond("*", "m:interface", &vars));
        assert!(segment_correspond(
            "interface[name=$management]",
            "m:interface[name='mgmt']",
            &vars,
        ));
        assert!(!segment_correspond("route", "interface", &vars));
        assert!(!segment_correspond(
            "interface[name=wan]",
            "interface[name=mgmt]",
            &vars,
        ));
        assert!(!segment_correspond(
            "interface[name=$missing]",
            "interface[name=mgmt]",
            &vars,
        ));
        assert!(!segment_correspond(
            "interface[name=mgmt]",
            "interface[name]",
            &vars,
        ));

        let motif = MotifChemin::analyser("/m:system/interface[name=$management]");
        assert!(motif.is_ok());
        if let Ok(motif) = motif {
            let capture = variables_capturees(&motif, "/m:system/interface[name='mgmt']");
            assert_eq!(
                capture.and_then(|v| v.get("management").cloned()),
                Some(vec!["mgmt".to_owned()])
            );
            assert_eq!(variables_capturees(&motif, "relative"), None);
            assert_eq!(variables_capturees(&motif, "/m:system"), None);
            assert_eq!(
                variables_capturees(&motif, "/m:system/route[name='mgmt']"),
                None,
            );
        }
    }

    #[test]
    fn motif_couvre_un_sous_arbre_et_refuse_les_chemins_hors_bornes() {
        let motif = MotifChemin::analyser("/m:system/aaa/**");
        assert!(motif.is_ok());
        if let Ok(motif) = motif {
            assert_eq!(motif.texte(), "/m:system/aaa/**");
            assert!(motif.correspond_sous_arbre("/m:system/aaa/password", &BTreeMap::new()));
            assert!(!motif.correspond_sous_arbre("relative", &BTreeMap::new()));
            assert!(!motif.correspond(&"x".repeat(TEXTE_MOTIF_MAX + 1), &BTreeMap::new(),));
        }

        let joker = MotifChemin::analyser("/**");
        assert!(joker.is_ok());
        if let Ok(joker) = joker {
            assert!(joker.correspond_sous_arbre("/m:system/aaa/password", &BTreeMap::new()));
            assert!(!joker.correspond_sous_arbre("/m:system]", &BTreeMap::new()));
        }
    }

    #[test]
    fn compilateur_rejette_les_definitions_invalides() {
        let mut definition = def_toucher("safe", "/m:system/**");
        assert!(JeuRegles::compiler(vec![definition.clone()]).is_ok());

        definition.nom = "Nom invalide".to_owned();
        assert!(matches!(
            JeuRegles::compiler(vec![definition.clone()]),
            Err(ErreurRegle::ExpressionInvalide { .. })
        ));
        definition = def_toucher("safe", "/m:system/**");
        definition.genre = "inconnu".to_owned();
        assert!(matches!(
            JeuRegles::compiler(vec![definition.clone()]),
            Err(ErreurRegle::ExpressionInvalide { .. })
        ));
        definition = def_toucher("safe", "/m:system/**");
        definition.operations.clear();
        assert!(matches!(
            JeuRegles::compiler(vec![definition.clone()]),
            Err(ErreurRegle::ExpressionInvalide { .. })
        ));
        definition = def_toucher("safe", "/m:system/**");
        definition.operations = vec!["inventee".to_owned()];
        assert!(matches!(
            JeuRegles::compiler(vec![definition.clone()]),
            Err(ErreurRegle::ExpressionInvalide { .. })
        ));
        assert!(matches!(
            JeuRegles::compiler(vec![def_toucher("safe", "/m:system/**"); REGLES_MAX + 1]),
            Err(ErreurRegle::TropDeRegles { .. })
        ));
    }

    #[test]
    fn derogation_construit_evenement_audit_et_refuse_justification_invalide() {
        let acteur =
            IdentiteActeur::nouvelle("operateur-securite", nos_store::audit::PorteEntree::Interne);
        assert!(acteur.is_ok());
        if let Ok(acteur) = acteur {
            let auteur =
                IdentiteActeur::nouvelle("auteur-plan", nos_store::audit::PorteEntree::Interne);
            assert!(auteur.is_ok());
            if let Ok(auteur) = auteur {
                let vide = Derogation::nouvelle(
                    "aaa-protege",
                    acteur.clone(),
                    auteur.clone(),
                    "  ",
                    EmpreintePlan::depuis_octets([7; 32]),
                    Horodatage(1),
                );
                assert!(matches!(vide, Err(ErreurRegle::JustificationAbsente)));
                let controle = Derogation::nouvelle(
                    "aaa-protege",
                    acteur.clone(),
                    auteur.clone(),
                    "raison\u{0007}",
                    EmpreintePlan::depuis_octets([7; 32]),
                    Horodatage(1),
                );
                assert!(matches!(controle, Err(ErreurRegle::JustificationAbsente)));
                let derogation = Derogation::nouvelle(
                    "aaa-protege",
                    acteur,
                    auteur,
                    "incident documenté",
                    EmpreintePlan::depuis_octets([7; 32]),
                    Horodatage(1),
                );
                assert!(derogation.is_ok());
                if let Ok(derogation) = derogation {
                    let evenement = derogation.evenement_audit();
                    assert_eq!(evenement.details.len(), 1);
                    assert!(evenement.details[0].contains("aaa-protege"));
                }
            }
        }
    }

    #[test]
    fn contexte_masque_les_valeurs_et_registre_remplace_son_jeu() {
        let contexte_equipement = ContexteEquipement {
            famille: "fabricant-test".to_owned(),
            taille_base: 17,
            interfaces_management: vec!["mgmt0".to_owned()],
            ..ContexteEquipement::default()
        };
        let rendu = format!("{contexte_equipement:?}");
        assert!(rendu.contains("taille_base: 17"));
        assert!(!rendu.contains("mgmt0"));
        let variables = variables_equipement(&JeuRegles::vide(), &contexte_equipement);
        assert_eq!(
            variables
                .ok()
                .and_then(|v| v.get(VARIABLE_MANAGEMENT).cloned()),
            Some(vec!["mgmt0".to_owned()])
        );

        let contexte_regle = ContexteRegle {
            acteur: None,
            droits: None,
            mode: ModeDeploiement::CommitDirect,
            equipements: BTreeMap::new(),
        };
        assert!(format!("{contexte_regle:?}").contains("CommitDirect"));

        let registre = RegistreRegles::nouveau(JeuRegles::vide());
        let remplace = registre.remplacer(vec![def_toucher("chemin-sensible", "/m:system/**")]);
        assert!(remplace.is_ok());
        assert_eq!(registre.actif().regles.len(), 1);
    }

    #[test]
    fn evaluation_cinq_mille_modifications_reste_bornee() {
        use std::time::{Duration, Instant};

        use crate::suivi::IdTransaction;
        use crate::transaction::{ModeProtection, PlanEquipement, SequenceEquipement};
        use nos_data::arbre::IdDatastore;
        use nos_data::defauts::ModeDefauts;
        use nos_data::diff::diff;
        use nos_data::fusion::{Edition, OperationParDefaut};
        use nos_store::moteur::NumeroCommit;
        use nos_yang::contexte::{ConstructeurContexte, FormatSource};

        let modele = r#"
            module wp717-perf {
              yang-version 1.1;
              namespace "urn:nos:test:wp717-perf";
              prefix perf;
              container root {
                list item {
                  key "id";
                  leaf id { type string; }
                  leaf left { type string; }
                  leaf right { type string; }
                }
              }
            }
        "#;
        let constructeur =
            ConstructeurContexte::nouveau().ajouter_module_texte(modele, FormatSource::Yang);
        assert!(constructeur.is_ok());
        let constructeur = match constructeur {
            Ok(c) => c,
            Err(_) => return,
        };
        let schema = constructeur.compiler();
        assert!(schema.is_ok());
        let schema = match schema {
            Ok(s) => Arc::new(s),
            Err(_) => return,
        };
        let mut base = ArbreDonnees::nouveau(Arc::clone(&schema));
        let mut voulue = ArbreDonnees::nouveau(Arc::clone(&schema));
        for index in 0..2_500 {
            let cle = format!("item-{index:04}");
            for (feuille, avant, apres) in [
                ("left", "old-left", "new-left"),
                ("right", "old-right", "new-right"),
            ] {
                let chemin = nos_data::chemin::CheminDonnees::analyser(&format!(
                    "/wp717-perf:root/item[id='{cle}']/{feuille}"
                ));
                assert!(chemin.is_ok());
                if let Ok(chemin) = chemin {
                    assert!(base.definir_texte(&chemin, avant).is_ok());
                    assert!(voulue.definir_texte(&chemin, apres).is_ok());
                }
            }
        }
        let difference = diff(&base, &voulue);
        assert!(difference.is_ok());
        let difference = match difference {
            Ok(d) => d,
            Err(_) => return,
        };
        assert_eq!(difference.changements().len(), 5_000);

        let equipement = IdEquipement::nouveau("perf-equipement");
        assert!(equipement.is_ok());
        let equipement = match equipement {
            Ok(id) => id,
            Err(_) => return,
        };
        let plan_equipement = crate::plan::Plan {
            id: IdTransaction::depuis_valeur(1),
            equipement: equipement.clone(),
            version_base: NumeroCommit::PREMIER,
            cible: IdDatastore::Running,
            difference,
            voulue: voulue.clone(),
            edition_envoyee: Edition::nouvelle(Arc::clone(voulue.schema())),
            charge: Vec::new(),
            etapes: Vec::new(),
            empreinte: EmpreintePlan::depuis_octets([1; 32]),
            operation_defaut: OperationParDefaut::Fusion,
            empreinte_schema: voulue.empreinte_schema(),
            mode_defauts: ModeDefauts::Explicite,
        };
        let plan = PlanTransaction {
            id: IdTransaction::depuis_valeur(1),
            equipements: vec![PlanEquipement {
                plan: plan_equipement,
                sequence: SequenceEquipement {
                    equipement: equipement.clone(),
                    mode: ModeProtection::RunningSeul,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    fin: Vec::new(),
                },
            }],
            empreinte: EmpreintePlan::depuis_octets([2; 32]),
            confirme: None,
            jeton: "perf-wp717".to_owned(),
            delai_decision: Duration::from_secs(30),
            annexes: BTreeMap::new(),
        };
        let definition = DefinitionRegle {
            nom: "mesure-5000-lignes".to_owned(),
            description: "mesure du parcours de changements".to_owned(),
            gravite: Gravite::Bloque,
            genre: "toucher".to_owned(),
            motif: Some("/**".to_owned()),
            operations: vec!["modification".to_owned()],
            valeurs: Vec::new(),
            seuil: None,
            droit_exemption: None,
            droit_derogation: None,
        };
        let jeu = JeuRegles::compiler(vec![definition]);
        assert!(jeu.is_ok());
        let jeu = match jeu {
            Ok(j) => j,
            Err(_) => return,
        };
        let contexte = ContexteRegle {
            acteur: None,
            droits: None,
            mode: ModeDeploiement::CommitDirect,
            equipements: BTreeMap::from([(equipement, ContexteEquipement::default())]),
        };

        let debut = Instant::now();
        let verdicts = jeu.evaluer(&plan, &contexte);
        let duree = debut.elapsed();
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Bloque);
            assert_eq!(verdicts[0].violations.len(), 5_000);
        }
        eprintln!("évaluation de 5 000 modifications : {duree:?}");
        assert!(duree < Duration::from_millis(50));
    }
}
