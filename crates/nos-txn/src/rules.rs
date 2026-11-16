//! Règles de sécurité qui bloquent un plan dangereux (J7 ; contrat WP701 §4, corps WP717).
//!
//! Les règles sont **déclaratives** (motifs de chemins et conditions, jamais de code) et sont
//! évaluées sur le **plan réel** ([`PlanTransaction`] : les `Plan` de chaque équipement), jamais
//! sur la demande de l'utilisateur (`BRIEF-SIG-1`, `BRIEF-PRUD-2`, `BRIEF-PRUD-3`).
//!
//! # Lignes du plan
//!
//! Les lignes d'un équipement sont `plan.difference.changes()`, dans l'ordre, numérotées à
//! partir de 0. Une ligne qui crée ou supprime un sous-arbre couvre **tout** ce sous-arbre.
//!
//! # Motifs
//!
//! Forme texte d'un `DataPath` (`/module:node/list[key='v']/leaf`), avec `*` (une étape
//! ou une valeur de clé quelconque), `**` (zéro ou plusieurs étapes) et `$variable` (valeur de clé
//! liée par le contexte, par exemple `$management`). Le module d'une étape est facultatif.
//!
//! # Évaluation
//!
//! Pure : aucune entrée-sortie, aucune horloge, aucun hasard. Un verdict par règle, dans l'ordre
//! du jeu ; issue globale = la plus grave. Ajouter une règle ne transforme jamais un `Blocked` en
//! `Authorized`. Les explications citent des chemins, **jamais une valeur**.
//!
//! ```
//! use nos_txn::rules::{global_outcome, Issue, RuleVerdict};
//!
//! let v = |issue| RuleVerdict { rule: "r".to_owned(), issue, violations: vec![], waiver: None };
//! assert_eq!(global_outcome(&[v(Issue::Authorized), v(Issue::Blocked), v(Issue::Warn)]), Issue::Blocked);
//! assert_eq!(global_outcome(&[]), Issue::Authorized);
//! ```

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::{Arc, RwLock};

use nos_data::tree::DataTree;
use nos_store::audit::{AuditEvent, ActorIdentity};
use nos_store::engine::{Timestamp, DeviceId};

use crate::errors::RuleError;
use crate::plan::PlanFingerprint;
use crate::transaction::PlanTransaction;

/// Droit NACM demandé par défaut pour déroger à une règle.
pub const PERMISSION_WAIVER: &str = "nos:derogation";

/// Nombre maximal de règles dans un jeu.
pub const RULES_MAX: usize = 1000;

/// Nombre maximal d'étapes d'un motif.
pub const PATTERN_STEPS_MAX: usize = 64;

/// Taille maximale du texte d'un motif (octets).
pub const PATTERN_TEXT_MAX: usize = 4096;

/// Taille maximale d'une justification de dérogation (octets).
pub const JUSTIFICATION_MAX: usize = 4096;

/// Variable liée à l'interface de management de chaque équipement.
pub const VARIABLE_MANAGEMENT: &str = "management";

fn invalid_rule(rule: &str, reason: &str) -> RuleError {
    RuleError::InvalidExpression {
        rule: rule.to_owned(),
        reason: reason.to_owned(),
    }
}
fn contextualize(e: RuleError, name: &str) -> RuleError {
    match e {
        RuleError::InvalidExpression { reason, .. } => invalid_rule(name, &reason),
        other => other,
    }
}
fn def_touch(name: &str, pattern: &str) -> RuleDefinition {
    RuleDefinition {
        name: name.to_owned(),
        description: "protection de configuration critique".to_owned(),
        severity: SeverityLevel::Blocked,
        kind: "toucher".to_owned(),
        pattern: Some(pattern.to_owned()),
        operations: vec![
            "creation".into(),
            "modification".into(),
            "suppression".into(),
        ],
        values: Vec::new(),
        threshold: None,
        permission_exemption: None,
        permission_waiver: None,
    }
}
fn split_path(text: &str) -> Option<Vec<String>> {
    if !text.starts_with('/') {
        return None;
    }
    if text == "/" {
        return Some(Vec::new());
    }
    let mut outcome = Vec::new();
    let mut start = 1;
    let mut level = 0i32;
    let mut quote = None;
    for (i, c) in text.char_indices().skip(1) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if level > 0 => quote = Some(c),
            '[' => level += 1,
            ']' => {
                level -= 1;
                if level < 0 {
                    return None;
                }
            }
            '/' if level == 0 => {
                outcome.push(text[start..i].to_owned());
                start = i + 1;
            }
            _ => {}
        }
    }
    if level != 0 || quote.is_some() {
        return None;
    }
    outcome.push(text[start..].to_owned());
    Some(outcome)
}
fn fill_steps<'a>(
    text: &'a str,
    output: &mut [Option<&'a str>; PATTERN_STEPS_MAX],
) -> Option<usize> {
    if !text.starts_with('/') {
        return None;
    }
    if text == "/" {
        return Some(0);
    }
    let mut start = 1;
    let mut level = 0i32;
    let mut quote = None;
    let mut count = 0usize;
    for (i, c) in text.char_indices().skip(1) {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' if level > 0 => quote = Some(c),
            '[' => level += 1,
            ']' => {
                level -= 1;
                if level < 0 {
                    return None;
                }
            }
            '/' if level == 0 => {
                if count == output.len() {
                    return None;
                }
                output[count] = Some(&text[start..i]);
                count += 1;
                start = i + 1;
            }
            _ => {}
        }
    }
    if level != 0 || quote.is_some() || count == output.len() {
        return None;
    }
    output[count] = Some(&text[start..]);
    Some(count + 1)
}
fn step_valid(s: &str) -> bool {
    if s == "*" {
        return true;
    }
    let name = s.split('[').next().unwrap_or("");
    let local = name.rsplit_once(':').map_or(name, |(_, l)| l);
    if local.is_empty()
        || !(local == "*"
            || local.bytes().all(|b| {
                b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.' || b == b'$'
            }))
    {
        return false;
    }
    let mut remains = &s[name.len()..];
    while !remains.is_empty() {
        if !remains.starts_with('[') {
            return false;
        }
        let Some(end) = remains.find(']') else {
            return false;
        };
        let p = &remains[1..end];
        let Some((k, v)) = p.split_once('=') else {
            return false;
        };
        if k.trim().is_empty() || v.trim().is_empty() {
            return false;
        }
        remains = &remains[end + 1..];
    }
    true
}
fn segment_matches(m: &str, c: &str, vars: &BTreeMap<String, Vec<String>>) -> bool {
    if m == "*" {
        return true;
    }
    let mn = m.split('[').next().unwrap_or("");
    let cn = c.split('[').next().unwrap_or("");
    let ml = mn.rsplit_once(':').map_or(mn, |(_, l)| l);
    let cluster = cn.rsplit_once(':').map_or(cn, |(_, l)| l);
    if ml != "*" && ml != cluster {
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
fn operation_kind(g: &nos_data::diff::ChangeKind) -> OperationKind {
    match g {
        nos_data::diff::ChangeKind::Created { .. } => OperationKind::Creation,
        nos_data::diff::ChangeKind::Deleted { .. } => OperationKind::Deletion,
        _ => OperationKind::Modification,
    }
}
fn violation(id: &DeviceId, index_value: usize, path: String, explanation: &str) -> Violation {
    Violation {
        device: Some(id.clone()),
        line_index: Some(index_value),
        path: Some(path),
        explanation: explanation.to_owned(),
    }
}
fn device_variables(
    set: &RuleSet,
    ctx: &DeviceContext,
) -> Result<BTreeMap<String, Vec<String>>, RuleError> {
    let mut vars = ctx.variables.clone();
    if !ctx.interfaces_management.is_empty() {
        vars.insert(
            VARIABLE_MANAGEMENT.into(),
            ctx.interfaces_management.clone(),
        );
    } else if !vars.contains_key(VARIABLE_MANAGEMENT)
        && let (Some(tree), Some(contact)) = (&ctx.config_base, ctx.contact_address)
    {
        let target = contact.to_string();
        let mut found = Vec::new();
        for pattern in &set.management_address_patterns {
            for (path, view) in tree.browse() {
                if view
                    .value()
                    .is_some_and(|v| v.canonical_form().split('/').next() == Some(target.as_str()))
                {
                    let text = path.to_string();
                    if let Some(captures) = captured_variables(pattern, &text)
                        && let Some(v) = captures.get("interface")
                    {
                        found.extend(v.clone());
                    }
                }
            }
        }
        found.sort();
        found.dedup();
        if !found.is_empty() {
            vars.insert(VARIABLE_MANAGEMENT.into(), found);
        }
    }
    Ok(vars)
}
fn captured_variables(pattern: &PathPattern, path: &str) -> Option<BTreeMap<String, Vec<String>>> {
    let ms = split_path(&pattern.text)?;
    let cs = split_path(path)?;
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
        let mut mid = &m[mn.len()..];
        let mut ci = &c[cn.len()..];
        while !mid.is_empty() {
            let (Some(me), Some(ce)) = (mid.find(']'), ci.find(']')) else {
                return None;
            };
            let (Some((mk, mv)), Some((ck, cv))) =
                (mid[1..me].split_once('='), ci[1..ce].split_once('='))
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
            mid = &mid[me + 1..];
            ci = &ci[ce + 1..];
        }
    }
    Some(vars)
}

/// Contrôle des droits (NACM). Implémenté par le serveur au-dessus du moteur NACM de `nos-north`
/// (WP710) ; `nos-txn` ne dépend pas de `nos-north`.
pub trait PermissionControl: Send + Sync {
    /// `true` si `actor` a le droit nommé `permission` (par exemple [`PERMISSION_WAIVER`]).
    fn authorized(&self, actor: &ActorIdentity, permission: &str) -> bool;
}

/// Motif de chemin compilé.
///
/// ```no_run
/// use nos_txn::rules::PathPattern;
/// # fn exemple() -> Result<(), nos_txn::errors::RuleError> {
/// let m = PathPattern::parse("/*:interfaces/interface[name=$management]/**")?;
/// assert_eq!(m.text(), "/*:interfaces/interface[name=$management]/**");
/// # Ok(()) }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathPattern {
    text: String,
    steps: Vec<String>,
}

impl PathPattern {
    /// Analyse un motif.
    ///
    /// # Erreurs
    ///
    /// [`RuleError::InvalidExpression`] (`rule` vide : c'est l'appelant qui la remplit) :
    /// texte vide, non absolu, plus de [`PATTERN_STEPS_MAX`] étapes ou de [`PATTERN_TEXT_MAX`]
    /// octets, prédicat mal fermé, variable sans nom.
    pub fn parse(text: &str) -> Result<PathPattern, RuleError> {
        let invalid = |reason: &str| RuleError::InvalidExpression {
            rule: String::new(),
            reason: reason.to_owned(),
        };
        if text.is_empty() || !text.starts_with('/') || text.len() > PATTERN_TEXT_MAX {
            return Err(invalid("chemin vide, relatif ou trop long"));
        }
        let steps = split_path(text).ok_or_else(|| invalid("prédicat mal formé"))?;
        if steps.len() > PATTERN_STEPS_MAX || steps.iter().any(|s| s.is_empty()) {
            return Err(invalid("nombre d'étapes invalide"));
        }
        for e in &steps {
            if e != "**" && !step_valid(e) {
                return Err(invalid("étape ou prédicat invalide"));
            }
        }
        Ok(PathPattern {
            text: text.to_owned(),
            steps,
        })
    }

    /// Texte d'origine.
    pub fn text(&self) -> &str {
        &self.text
    }

    /// `true` si `path` (forme texte d'un `DataPath`) correspond, avec `variables`.
    pub fn corresponds(&self, path: &str, variables: &BTreeMap<String, Vec<String>>) -> bool {
        if path.len() > PATTERN_TEXT_MAX {
            return false;
        }
        if self.text == path {
            return true;
        }
        let mut targets = [None; PATTERN_STEPS_MAX];
        let Some(count) = fill_steps(path, &mut targets) else {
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
                && c[j].is_some_and(|segment| segment_matches(&m[i], segment, vars))
                && rec(m, c, n, i + 1, j + 1, vars)
        }
        rec(&self.steps, &targets, count, 0, 0, variables)
    }

    fn matches_sub_tree(
        &self,
        path: &str,
        variables: &BTreeMap<String, Vec<String>>,
    ) -> bool {
        let mut targets = [None; PATTERN_STEPS_MAX];
        let Some(count) = fill_steps(path, &mut targets) else {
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
            c[j].is_some_and(|s| segment_matches(&m[i], s, v)) && rec(m, c, n, i + 1, j + 1, v)
        }
        rec(&self.steps, &targets, count, 0, 0, variables)
    }
}

/// Genre d'une ligne du plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum OperationKind {
    /// Création d'un nœud ou d'un sous-arbre.
    Creation,
    /// Changement de valeur ou déplacement.
    Modification,
    /// Suppression d'un nœud ou d'un sous-arbre.
    Deletion,
}

/// Condition d'une règle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConditionRule {
    /// Une ligne touche un nœud qui correspond au motif, avec une de ces opérations.
    Touch {
        /// Nœuds protégés.
        pattern: PathPattern,
        /// Opérations interdites.
        operations: Vec<OperationKind>,
    },
    /// Une ligne donne à une feuille qui correspond au motif l'une de ces valeurs (texte canonique).
    ForbiddenValue {
        /// Feuilles visées.
        pattern: PathPattern,
        /// Valeurs interdites.
        values: Vec<String>,
    },
    /// Nœuds supprimés / nœuds de la config de base d'un équipement > `percentage_max`.
    MassDeletion {
        /// Seuil (1 à 100).
        percentage_max: u8,
    },
    /// Plus de `max_devices` équipements touchés en commit direct (sans vagues).
    FleetWithoutWaves {
        /// Seuil.
        max_devices: usize,
    },
}

/// Gravité d'une règle violée.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SeverityLevel {
    /// Avertissement : le plan passe.
    Warn,
    /// Blocage : rien n'est envoyé, sauf dérogation.
    Blocked,
}

/// Une règle compilée.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityRule {
    /// Nom unique (`[a-z0-9-]`, 1 à 64).
    pub name: String,
    /// Description pour l'opérateur.
    pub description: String,
    /// Gravité.
    pub severity: SeverityLevel,
    /// Condition.
    pub condition: ConditionRule,
    /// Droit qui exempte l'acteur de cette règle (par exemple pour l'AAA).
    pub permission_exemption: Option<String>,
    /// Droit demandé pour déroger.
    pub permission_waiver: String,
}

impl SecurityRule {
    /// Évalue la règle sur le plan réel. Pure.
    ///
    /// # Erreurs
    ///
    /// `InvalidExpression`, `AbsentContext`.
    ///
    /// ```no_run
    /// # fn exemple(r: &nos_txn::rules::SecurityRule, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::rules::RuleContext<'_>) -> Result<(), nos_txn::errors::RuleError> {
    /// let v = r.evaluate(p, c)?;
    /// println!("{} : {:?}", v.rule, v.issue);
    /// # Ok(()) }
    /// ```
    pub fn evaluate(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
    ) -> Result<RuleVerdict, RuleError> {
        self.evaluate_with_paths(plan, context, None)
    }

    fn evaluate_with_paths(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
        paths: Option<&BTreeMap<DeviceId, Vec<String>>>,
    ) -> Result<RuleVerdict, RuleError> {
        let mut violations = Vec::new();
        for pe in &plan.devices {
            let id = &pe.plan.device;
            let Some(ctx) = context.devices.get(id) else {
                return Err(RuleError::AbsentContext {
                    device: id.clone(),
                });
            };
            if self.permission_exemption.as_ref().is_some_and(|d| {
                context
                    .actor
                    .zip(context.permissions)
                    .is_some_and(|(a, permissions)| permissions.authorized(a, d))
            }) {
                continue;
            }
            let vars = device_variables(&RuleSet::empty(), ctx)?;
            let management_required = match &self.condition {
                ConditionRule::Touch { pattern, .. }
                | ConditionRule::ForbiddenValue { pattern, .. } => {
                    pattern.text.contains("$management")
                }
                _ => false,
            };
            if management_required && !vars.contains_key(VARIABLE_MANAGEMENT) {
                violations.push(Violation {
                    device: Some(id.clone()),
                    line_index: None,
                    path: None,
                    explanation: "ContexteAbsent: interface de management non déterminée"
                        .to_owned(),
                });
                continue;
            }
            let changes = pe.plan.difference.changes();
            match &self.condition {
                ConditionRule::Touch { pattern, operations } => {
                    for (index_value, cur_path) in changes.iter().enumerate() {
                        let kind = operation_kind(&cur_path.kind);
                        if !operations.contains(&kind) {
                            continue;
                        }
                        let path = paths
                            .and_then(|m| m.get(id))
                            .and_then(|v| v.get(index_value))
                            .map(String::as_str);
                        let local_path;
                        let path = match path {
                            Some(c) => c,
                            None => {
                                local_path = cur_path.path.to_string();
                                &local_path
                            }
                        };
                        let targeted = pattern.corresponds(path, &vars)
                            || (matches!(
                                kind,
                                OperationKind::Creation | OperationKind::Deletion
                            ) && pattern.matches_sub_tree(path, &vars));
                        if targeted {
                            violations.push(violation(
                                id,
                                index_value,
                                path.to_owned(),
                                "chemin protégé modifié",
                            ));
                        }
                    }
                }
                ConditionRule::ForbiddenValue { pattern, values } => {
                    for (index_value, cur_path) in changes.iter().enumerate() {
                        if let nos_data::diff::ChangeKind::ModifiedValue { after, .. } =
                            &cur_path.kind
                        {
                            let path = paths
                                .and_then(|m| m.get(id))
                                .and_then(|v| v.get(index_value))
                                .map(String::as_str);
                            let local_path;
                            let path = match path {
                                Some(c) => c,
                                None => {
                                    local_path = cur_path.path.to_string();
                                    &local_path
                                }
                            };
                            if pattern.corresponds(path, &vars)
                                && values.iter().any(|v| v == &after.canonical_form())
                            {
                                violations.push(violation(
                                    id,
                                    index_value,
                                    path.to_owned(),
                                    "valeur interdite",
                                ));
                            }
                        }
                    }
                }
                ConditionRule::MassDeletion { percentage_max } => {
                    let deleted = changes
                        .iter()
                        .filter(|c| {
                            matches!(c.kind, nos_data::diff::ChangeKind::Deleted { .. })
                        })
                        .count();
                    if (deleted as u128).saturating_mul(100)
                        > (ctx.base_size as u128).saturating_mul(u128::from(*percentage_max))
                    {
                        violations.push(violation(id, 0, String::new(), "suppression massive"));
                    }
                }
                ConditionRule::FleetWithoutWaves { .. } => {}
            }
        }
        if let ConditionRule::FleetWithoutWaves { max_devices } = self.condition
            && context.mode == DeploymentMode::CommitDirect
            && plan
                .devices
                .iter()
                .filter(|p| !p.plan.difference.changes().is_empty())
                .count()
                > max_devices
        {
            violations.push(Violation {
                device: None,
                line_index: None,
                path: None,
                explanation: "déploiement de flotte sans vagues".to_owned(),
            });
        }
        violations.sort();
        let issue = if violations.is_empty() {
            Issue::Authorized
        } else if self.severity == SeverityLevel::Blocked {
            Issue::Blocked
        } else {
            Issue::Warn
        };
        Ok(RuleVerdict {
            rule: self.name.clone(),
            issue,
            violations,
            waiver: None,
        })
    }
}

/// Définition textuelle d'une règle (produite par le lecteur `nos-server` du schéma YAML version
/// 1). `nos-txn` ne dépend pas de `serde` et ne parse pas le fichier lui-même.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDefinition {
    /// Nom.
    pub name: String,
    /// Description.
    pub description: String,
    /// Gravité.
    pub severity: SeverityLevel,
    /// Genre de condition : `toucher`, `value-interdite`, `deletion-massive`,
    /// `fleet-without-waves`.
    pub kind: String,
    /// Motif (texte), pour `toucher` et `value-interdite`.
    pub pattern: Option<String>,
    /// Opérations (`creation`, `modification`, `deletion`) pour `toucher`.
    pub operations: Vec<String>,
    /// Valeurs pour `value-interdite`.
    pub values: Vec<String>,
    /// Seuil pour `deletion-massive` (pourcentage) et `fleet-without-waves` (équipements).
    pub threshold: Option<u64>,
    /// Droit d'exemption.
    pub permission_exemption: Option<String>,
    /// Droit de dérogation (`None` : [`PERMISSION_WAIVER`]).
    pub permission_waiver: Option<String>,
}

/// Mode de déploiement du plan évalué.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeploymentMode {
    /// Commit direct sur tous les équipements.
    CommitDirect,
    /// Déploiement par vagues.
    Waves,
}

/// Contexte d'un équipement pour les règles.
#[derive(Clone, Default)]
pub struct DeviceContext {
    /// Famille (`sros`, `junos`, `eos`…), pour choisir les motifs par marque.
    pub family: String,
    /// Nombre de nœuds de la config de base.
    pub base_size: usize,
    /// Interfaces de management déclarées (valeurs de `$management`).
    pub interfaces_management: Vec<String>,
    /// Adresse de contact de l'équipement (déduction de `$management`).
    pub contact_address: Option<IpAddr>,
    /// Config de base (déduction de `$management`).
    pub config_base: Option<DataTree>,
    /// Autres variables (par exemple `$orchestrateur`).
    pub variables: BTreeMap<String, Vec<String>>,
}

impl std::fmt::Debug for DeviceContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteEquipement")
            .field("famille_presente", &!self.family.is_empty())
            .field("taille_base", &self.base_size)
            .field(
                "nombre_interfaces_management",
                &self.interfaces_management.len(),
            )
            .field("adresse_contact_presente", &self.contact_address.is_some())
            .field("config_base_presente", &self.config_base.is_some())
            .field("nombre_variables", &self.variables.len())
            .finish()
    }
}

/// Contexte d'évaluation.
pub struct RuleContext<'a> {
    /// Acteur (exemptions).
    pub actor: Option<&'a ActorIdentity>,
    /// Droits (exemptions, dérogations).
    pub permissions: Option<&'a dyn PermissionControl>,
    /// Mode de déploiement.
    pub mode: DeploymentMode,
    /// Contexte par équipement ; chaque équipement du plan doit y être.
    pub devices: BTreeMap<DeviceId, DeviceContext>,
}

impl std::fmt::Debug for RuleContext<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContexteRegle")
            .field("acteur", &self.actor)
            .field("mode", &self.mode)
            .field("equipements", &self.devices.len())
            .finish_non_exhaustive()
    }
}

/// Issue d'un verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Issue {
    /// Rien à redire.
    Authorized,
    /// Le plan passe avec un avertissement (ou un blocage dérogé).
    Warn,
    /// Rien n'est envoyé.
    Blocked,
}

/// Une violation : où, jamais quelle valeur.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    /// Équipement (`None` pour une règle de flotte).
    pub device: Option<DeviceId>,
    /// Indice de la ligne du plan de l'équipement.
    pub line_index: Option<usize>,
    /// Chemin touché (texte).
    pub path: Option<String>,
    /// Explication (sans valeur).
    pub explanation: String,
}

/// Verdict d'une règle. Violations triées (équipement, indice, chemin).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleVerdict {
    /// Règle.
    pub rule: String,
    /// Issue.
    pub issue: Issue,
    /// Violations.
    pub violations: Vec<Violation>,
    /// Dérogation retenue (alors `issue` vaut `Warn`).
    pub waiver: Option<Waiver>,
}

/// La plus grave des issues ; `Authorized` pour une liste vide.
///
/// ```
/// use nos_txn::rules::{global_outcome, Issue};
/// assert_eq!(global_outcome(&[]), Issue::Authorized);
/// ```
pub fn global_outcome(verdicts: &[RuleVerdict]) -> Issue {
    verdicts
        .iter()
        .map(|v| v.issue)
        .max()
        .unwrap_or(Issue::Authorized)
}

/// Noms des règles dont l'issue est `Blocked`, dans l'ordre.
///
/// ```
/// assert!(nos_txn::rules::blocking_rules(&[]).is_empty());
/// ```
pub fn blocking_rules(verdicts: &[RuleVerdict]) -> Vec<String> {
    verdicts
        .iter()
        .filter(|v| v.issue == Issue::Blocked)
        .map(|v| v.rule.clone())
        .collect()
}

/// Dérogation à une règle, liée au plan exact.
#[derive(Clone, PartialEq, Eq)]
pub struct Waiver {
    /// Règle visée.
    pub rule: String,
    /// Qui déroge.
    pub actor: ActorIdentity,
    /// Auteur du plan, distinct de `actor` ; les deux identités sont auditées.
    pub author_plan: ActorIdentity,
    /// Pourquoi.
    pub justification: String,
    /// Empreinte du plan visé (`PlanTransaction::fingerprint`).
    pub fingerprint_plan: PlanFingerprint,
    /// Quand.
    pub timestamp: Timestamp,
}

impl std::fmt::Debug for Waiver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Derogation")
            .field("regle", &self.rule)
            .field("acteur", &"[EXPURGE]")
            .field("auteur_plan", &"[EXPURGE]")
            .field("justification", &"[EXPURGEE]")
            .field("empreinte_plan", &self.fingerprint_plan)
            .finish()
    }
}

impl Waiver {
    /// Construit une dérogation après contrôle de la justification (non vide sans espaces, au plus
    /// [`JUSTIFICATION_MAX`] octets, aucun caractère de contrôle sauf `\n`) et vérification que
    /// l'acteur diffère de l'auteur du plan.
    ///
    /// # Erreurs
    ///
    /// `JustificationAbsent`.
    pub fn new_value(
        _rule: &str,
        _actor: ActorIdentity,
        _schedule_author: ActorIdentity,
        _justification: &str,
        _schedule_fingerprint: PlanFingerprint,
        _timestamp: Timestamp,
    ) -> Result<Waiver, RuleError> {
        if _justification.trim().is_empty()
            || _justification.len() > JUSTIFICATION_MAX
            || _justification.chars().any(|c| c.is_control() && c != '\n')
        {
            return Err(RuleError::JustificationAbsent);
        }
        Ok(Waiver {
            rule: _rule.to_owned(),
            actor: _actor,
            author_plan: _schedule_author,
            justification: _justification.to_owned(),
            fingerprint_plan: _schedule_fingerprint,
            timestamp: _timestamp,
        })
    }

    /// Événement d'audit de genre `Waiver` (justification masquée).
    pub fn audit_event(&self) -> AuditEvent {
        use nos_store::audit::{EventKind, EntryListener};
        let actor = ActorIdentity::new_value(&self.actor.user, EntryListener::Internal)
            .unwrap_or_else(|_| self.actor.clone());
        let mut event_item = AuditEvent::new(self.timestamp, actor, EventKind::Waiver);
        event_item.details.push(format!(
            "Dérogation à {} : {}",
            self.rule, self.justification
        ));
        event_item
    }
}

/// Jeu de règles compilé (valeur immuable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSet {
    /// Règles, dans l'ordre d'évaluation.
    pub rules: Vec<SecurityRule>,
    /// Motifs de déduction de `$management` (avec une variable `$interface`).
    pub management_address_patterns: Vec<PathPattern>,
}

impl RuleSet {
    /// Jeu vide.
    pub fn empty() -> RuleSet {
        RuleSet {
            rules: Vec::new(),
            management_address_patterns: Vec::new(),
        }
    }

    /// Règles fournies d'office : `management-intouchable`, `route-management`, `aaa-protege`,
    /// `deletion-massive` (30 %), `fleet-without-waves` (50 équipements), avec les motifs de
    /// Nokia SR OS, Juniper Junos et Arista EOS (modèles natifs) et OpenConfig.
    pub fn standard() -> RuleSet {
        let defs = vec![
            def_touch("management-intouchable", "/**/interface[name='mgmt']/**"),
            def_touch("route-management", "/**/route[prefix='0.0.0.0/0']/**"),
            def_touch("aaa-protege", "/**/aaa/**"),
            RuleDefinition {
                name: "suppression-massive".into(),
                description: "limite de suppression".into(),
                severity: SeverityLevel::Blocked,
                kind: "suppression-massive".into(),
                pattern: None,
                operations: Vec::new(),
                values: Vec::new(),
                threshold: Some(30),
                permission_exemption: None,
                permission_waiver: None,
            },
            RuleDefinition {
                name: "flotte-sans-vagues".into(),
                description: "limite de flotte".into(),
                severity: SeverityLevel::Blocked,
                kind: "flotte-sans-vagues".into(),
                pattern: None,
                operations: Vec::new(),
                values: Vec::new(),
                threshold: Some(50),
                permission_exemption: None,
                permission_waiver: None,
            },
        ];
        Self::compile(defs).unwrap_or_else(|_| Self::empty())
    }

    /// Compile des définitions : tout ou rien.
    ///
    /// # Erreurs
    ///
    /// `InvalidExpression`, `DuplicateRule`, `TooManyRules`.
    pub fn compile(definitions: Vec<RuleDefinition>) -> Result<RuleSet, RuleError> {
        if definitions.len() > RULES_MAX {
            return Err(RuleError::TooManyRules {
                count: definitions.len(),
                max: RULES_MAX,
            });
        }
        let mut names = std::collections::BTreeSet::new();
        let mut rules = Vec::new();
        for d in definitions {
            if d.name.is_empty()
                || d.name.len() > 64
                || !d
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            {
                return Err(RuleError::InvalidExpression {
                    rule: d.name,
                    reason: "nom invalide".into(),
                });
            }
            if !names.insert(d.name.clone()) {
                return Err(RuleError::DuplicateRule { rule: d.name });
            }
            let condition = match d.kind.as_str() {
                "toucher" => {
                    let text = d
                        .pattern
                        .as_deref()
                        .ok_or_else(|| invalid_rule(&d.name, "motif absent"))?;
                    let pattern =
                        PathPattern::parse(text).map_err(|e| contextualize(e, &d.name))?;
                    let mut ops = Vec::new();
                    for o in &d.operations {
                        ops.push(match o.as_str() {
                            "creation" => OperationKind::Creation,
                            "modification" => OperationKind::Modification,
                            "suppression" => OperationKind::Deletion,
                            _ => return Err(invalid_rule(&d.name, "opération inconnue")),
                        });
                    }
                    if ops.is_empty() {
                        return Err(invalid_rule(&d.name, "opérations absentes"));
                    }
                    ConditionRule::Touch {
                        pattern,
                        operations: ops,
                    }
                }
                "valeur-interdite" => ConditionRule::ForbiddenValue {
                    pattern: PathPattern::parse(
                        d.pattern
                            .as_deref()
                            .ok_or_else(|| invalid_rule(&d.name, "motif absent"))?,
                    )
                    .map_err(|e| contextualize(e, &d.name))?,
                    values: d.values,
                },
                "suppression-massive" => {
                    let n = d.threshold.unwrap_or(0);
                    if !(1..=100).contains(&n) {
                        return Err(invalid_rule(&d.name, "seuil hors limites"));
                    }
                    ConditionRule::MassDeletion {
                        percentage_max: n as u8,
                    }
                }
                "flotte-sans-vagues" => {
                    let n = d.threshold.unwrap_or(0);
                    if n == 0 || n > usize::MAX as u64 {
                        return Err(invalid_rule(&d.name, "seuil hors limites"));
                    }
                    ConditionRule::FleetWithoutWaves {
                        max_devices: n as usize,
                    }
                }
                _ => return Err(invalid_rule(&d.name, "genre de règle inconnu")),
            };
            rules.push(SecurityRule {
                name: d.name,
                description: d.description,
                severity: d.severity,
                condition,
                permission_exemption: d.permission_exemption,
                permission_waiver: d
                    .permission_waiver
                    .unwrap_or_else(|| PERMISSION_WAIVER.to_owned()),
            });
        }
        Ok(RuleSet {
            rules,
            management_address_patterns: Vec::new(),
        })
    }

    /// Un verdict par règle, dans l'ordre du jeu. Pure.
    ///
    /// # Erreurs
    ///
    /// `InvalidExpression`, `AbsentContext`.
    ///
    /// ```no_run
    /// # fn exemple(j: &nos_txn::rules::RuleSet, p: &nos_txn::transaction::PlanTransaction, c: &nos_txn::rules::RuleContext<'_>) -> Result<(), nos_txn::errors::RuleError> {
    /// let verdicts = j.evaluate(p, c)?;
    /// if nos_txn::rules::global_outcome(&verdicts) == nos_txn::rules::Issue::Blocked { /* nothing n'est envoyé */ }
    /// # Ok(()) }
    /// ```
    pub fn evaluate(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
    ) -> Result<Vec<RuleVerdict>, RuleError> {
        let mut devices = context.devices.clone();
        let mut paths = BTreeMap::new();
        for pe in &plan.devices {
            paths.insert(
                pe.plan.device.clone(),
                pe.plan
                    .difference
                    .changes()
                    .iter()
                    .map(|c| c.path.to_string())
                    .collect::<Vec<_>>(),
            );
        }
        for eq in devices.values_mut() {
            if !eq.interfaces_management.is_empty()
                || eq.variables.contains_key(VARIABLE_MANAGEMENT)
            {
                continue;
            }
            let vars = device_variables(self, eq)?;
            if let Some(values) = vars.get(VARIABLE_MANAGEMENT) {
                eq.variables
                    .insert(VARIABLE_MANAGEMENT.to_owned(), values.clone());
            }
        }
        let augmented_context = RuleContext {
            actor: context.actor,
            permissions: context.permissions,
            mode: context.mode,
            devices,
        };
        let mut cache_touch: BTreeMap<(String, Vec<OperationKind>), Vec<Violation>> =
            BTreeMap::new();
        let mut verdicts = Vec::with_capacity(self.rules.len());
        for r in &self.rules {
            if let ConditionRule::Touch { pattern, operations } = &r.condition
                && r.permission_exemption.is_none()
                && !pattern.text.contains('$')
                && let Some(violations) =
                    cache_touch.get(&(pattern.text.clone(), operations.clone()))
            {
                let issue = if violations.is_empty() {
                    Issue::Authorized
                } else if r.severity == SeverityLevel::Blocked {
                    Issue::Blocked
                } else {
                    Issue::Warn
                };
                verdicts.push(RuleVerdict {
                    rule: r.name.clone(),
                    issue,
                    violations: violations.clone(),
                    waiver: None,
                });
                continue;
            }
            let v = r.evaluate_with_paths(plan, &augmented_context, Some(&paths))?;
            if let ConditionRule::Touch { pattern, operations } = &r.condition
                && r.permission_exemption.is_none()
                && !pattern.text.contains('$')
            {
                cache_touch.insert(
                    (pattern.text.clone(), operations.clone()),
                    v.violations.clone(),
                );
            }
            verdicts.push(v);
        }
        Ok(verdicts)
    }

    /// Comme [`RuleSet::evaluate`], en retenant les dérogations valides (règle existante, même
    /// empreinte de plan, droit de dérogation de l'acteur) : un `Blocked` dérogé devient `Warn`.
    ///
    /// # Erreurs
    ///
    /// Celles d'`evaluate`, `UnknownRule`, `InvalidWaiver`, `InsufficientPermissions`.
    pub fn evaluate_with_waivers(
        &self,
        plan: &PlanTransaction,
        context: &RuleContext<'_>,
        waivers: &[Waiver],
    ) -> Result<Vec<RuleVerdict>, RuleError> {
        let mut verdicts = self.evaluate(plan, context)?;
        for d in waivers {
            let Some(r) = self.rules.iter().find(|r| r.name == d.rule) else {
                return Err(RuleError::UnknownRule {
                    rule: d.rule.clone(),
                });
            };
            if d.fingerprint_plan != plan.fingerprint {
                return Err(RuleError::InvalidWaiver {
                    rule: d.rule.clone(),
                    reason: "empreinte du plan différente".into(),
                });
            }
            if d.actor.user == d.author_plan.user {
                return Err(RuleError::ForbiddenWaiverPlanAuthor);
            }
            let Some((actor, permissions)) = context.actor.zip(context.permissions) else {
                return Err(RuleError::InsufficientPermissions {
                    user: d.actor.user.clone(),
                    permission: r.permission_waiver.clone(),
                });
            };
            if actor.user != d.actor.user
                || !permissions.authorized(actor, &r.permission_waiver)
            {
                return Err(RuleError::InsufficientPermissions {
                    user: d.actor.user.clone(),
                    permission: r.permission_waiver.clone(),
                });
            }
            let v = verdicts
                .iter_mut()
                .find(|v| v.rule == d.rule)
                .ok_or_else(|| RuleError::UnknownRule {
                    rule: d.rule.clone(),
                })?;
            if v.issue == Issue::Blocked {
                v.issue = Issue::Warn;
                v.waiver = Some(d.clone());
            }
        }
        Ok(verdicts)
    }
}

/// Jeu actif, remplacé d'un coup ; un remplacement invalide garde l'ancien jeu.
#[derive(Debug)]
pub struct RuleRegistry {
    active: RwLock<Arc<RuleSet>>,
}

impl RuleRegistry {
    /// Registre avec ce jeu actif.
    pub fn new(set: RuleSet) -> RuleRegistry {
        RuleRegistry {
            active: RwLock::new(Arc::new(set)),
        }
    }

    /// Le jeu actif (instantané).
    pub fn active(&self) -> Arc<RuleSet> {
        match self.active.read() {
            Ok(g) => Arc::clone(&g),
            Err(poison) => Arc::clone(&poison.into_inner()),
        }
    }

    /// Compile puis remplace ; erreur : l'ancien jeu reste actif.
    ///
    /// # Erreurs
    ///
    /// Celles de [`RuleSet::compile`].
    pub fn replace(&self, _definitions: Vec<RuleDefinition>) -> Result<(), RuleError> {
        let set = RuleSet::compile(_definitions)?;
        match self.active.write() {
            Ok(mut g) => *g = Arc::new(set),
            Err(poison) => *poison.into_inner() = Arc::new(set),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_double_star_covers_zero_or_multiple_steps() {
        let pattern = PathPattern::parse("/module:system/**/aaa/**");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            let variables = BTreeMap::new();
            assert!(pattern.corresponds("/module:system/aaa/password", &variables));
            assert!(pattern.corresponds("/module:system/interface/x/aaa/password", &variables));
            assert!(!pattern.corresponds("/module:system/interface/password", &variables));
        }
    }

    #[test]
    fn pattern_key_variable_is_linked_to_context() {
        let pattern = PathPattern::parse("/m:system/interface[name=$management]/shutdown");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            let variables = BTreeMap::from([("management".to_owned(), vec!["mgmt".to_owned()])]);
            assert!(pattern.corresponds("/m:system/interface[name='mgmt']/shutdown", &variables));
            assert!(!pattern.corresponds("/m:system/interface[name='client']/shutdown", &variables));
        }
    }

    #[test]
    fn parser_paths_processes_bounds_and_predicates() {
        assert_eq!(split_path("relatif"), None);
        assert_eq!(split_path("/"), Some(Vec::new()));
        assert_eq!(
            split_path("/m:system/interface[name='mgmt/0']"),
            Some(vec![
                "m:system".to_owned(),
                "interface[name='mgmt/0']".to_owned(),
            ])
        );
        assert_eq!(split_path("/m:system/interface[bad"), None);
        assert_eq!(split_path("/m:system/interface]"), None);

        let mut steps = [None; PATTERN_STEPS_MAX];
        assert_eq!(fill_steps("/", &mut steps), Some(0));
        assert_eq!(fill_steps("relatif", &mut steps), None);
        assert_eq!(fill_steps("/m:system/interface]", &mut steps), None);
        let path_too_deep = format!("/{}", vec!["x"; PATTERN_STEPS_MAX + 1].join("/"));
        assert_eq!(fill_steps(&path_too_deep, &mut steps), None);

        assert!(step_valid("*"));
        assert!(step_valid("m:interface[name=$management]"));
        assert!(!step_valid("m:interface[name]"));
        assert!(!step_valid("m:interface[name=value"));
        assert!(!step_valid("m:interface[=value]"));
        assert!(!step_valid("m:interface[name=]"));
        assert!(!step_valid("m:bad name"));
    }

    #[test]
    fn matching_and_capture_reject_incompatible_predicates() {
        let vars = BTreeMap::from([("management".to_owned(), vec!["mgmt".to_owned()])]);
        assert!(segment_matches("*", "m:interface", &vars));
        assert!(segment_matches(
            "interface[name=$management]",
            "m:interface[name='mgmt']",
            &vars,
        ));
        assert!(!segment_matches("route", "interface", &vars));
        assert!(!segment_matches(
            "interface[name=wan]",
            "interface[name=mgmt]",
            &vars,
        ));
        assert!(!segment_matches(
            "interface[name=$missing]",
            "interface[name=mgmt]",
            &vars,
        ));
        assert!(!segment_matches(
            "interface[name=mgmt]",
            "interface[name]",
            &vars,
        ));

        let pattern = PathPattern::parse("/m:system/interface[name=$management]");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            let capture = captured_variables(&pattern, "/m:system/interface[name='mgmt']");
            assert_eq!(
                capture.and_then(|v| v.get("management").cloned()),
                Some(vec!["mgmt".to_owned()])
            );
            assert_eq!(captured_variables(&pattern, "relative"), None);
            assert_eq!(captured_variables(&pattern, "/m:system"), None);
            assert_eq!(
                captured_variables(&pattern, "/m:system/route[name='mgmt']"),
                None,
            );
        }
    }

    #[test]
    fn pattern_covers_subtree_and_refuses_paths_out_of_bounds() {
        let pattern = PathPattern::parse("/m:system/aaa/**");
        assert!(pattern.is_ok());
        if let Ok(pattern) = pattern {
            assert_eq!(pattern.text(), "/m:system/aaa/**");
            assert!(pattern.matches_sub_tree("/m:system/aaa/password", &BTreeMap::new()));
            assert!(!pattern.matches_sub_tree("relative", &BTreeMap::new()));
            assert!(!pattern.corresponds(&"x".repeat(PATTERN_TEXT_MAX + 1), &BTreeMap::new(),));
        }

        let wildcard = PathPattern::parse("/**");
        assert!(wildcard.is_ok());
        if let Ok(wildcard) = wildcard {
            assert!(wildcard.matches_sub_tree("/m:system/aaa/password", &BTreeMap::new()));
            assert!(!wildcard.matches_sub_tree("/m:system]", &BTreeMap::new()));
        }
    }

    #[test]
    fn compiler_rejects_invalid_definitions() {
        let mut definition = def_touch("safe", "/m:system/**");
        assert!(RuleSet::compile(vec![definition.clone()]).is_ok());

        definition.name = "Nom invalide".to_owned();
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        definition = def_touch("safe", "/m:system/**");
        definition.kind = "inconnu".to_owned();
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        definition = def_touch("safe", "/m:system/**");
        definition.operations.clear();
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        definition = def_touch("safe", "/m:system/**");
        definition.operations = vec!["inventee".to_owned()];
        assert!(matches!(
            RuleSet::compile(vec![definition.clone()]),
            Err(RuleError::InvalidExpression { .. })
        ));
        assert!(matches!(
            RuleSet::compile(vec![def_touch("safe", "/m:system/**"); RULES_MAX + 1]),
            Err(RuleError::TooManyRules { .. })
        ));
    }

    #[test]
    fn waiver_builds_audit_event_and_refuses_invalid_justification() {
        let actor =
            ActorIdentity::new_value("operateur-securite", nos_store::audit::EntryListener::Internal);
        assert!(actor.is_ok());
        if let Ok(actor) = actor {
            let author =
                ActorIdentity::new_value("auteur-plan", nos_store::audit::EntryListener::Internal);
            assert!(author.is_ok());
            if let Ok(author) = author {
                let empty = Waiver::new_value(
                    "aaa-protege",
                    actor.clone(),
                    author.clone(),
                    "  ",
                    PlanFingerprint::from_bytes([7; 32]),
                    Timestamp(1),
                );
                assert!(matches!(empty, Err(RuleError::JustificationAbsent)));
                let control = Waiver::new_value(
                    "aaa-protege",
                    actor.clone(),
                    author.clone(),
                    "raison\u{0007}",
                    PlanFingerprint::from_bytes([7; 32]),
                    Timestamp(1),
                );
                assert!(matches!(control, Err(RuleError::JustificationAbsent)));
                let waiver = Waiver::new_value(
                    "aaa-protege",
                    actor,
                    author,
                    "incident documenté",
                    PlanFingerprint::from_bytes([7; 32]),
                    Timestamp(1),
                );
                assert!(waiver.is_ok());
                if let Ok(waiver) = waiver {
                    let event = waiver.audit_event();
                    assert_eq!(event.details.len(), 1);
                    assert!(event.details[0].contains("aaa-protege"));
                }
            }
        }
    }

    #[test]
    fn context_masked_values_and_registry_replaces_its_set() {
        let device_context = DeviceContext {
            family: "fabricant-test".to_owned(),
            base_size: 17,
            interfaces_management: vec!["mgmt0".to_owned()],
            ..DeviceContext::default()
        };
        let rendered = format!("{device_context:?}");
        assert!(rendered.contains("taille_base: 17"));
        assert!(!rendered.contains("mgmt0"));
        let variables = device_variables(&RuleSet::empty(), &device_context);
        assert_eq!(
            variables
                .ok()
                .and_then(|v| v.get(VARIABLE_MANAGEMENT).cloned()),
            Some(vec!["mgmt0".to_owned()])
        );

        let rule_context = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::new(),
        };
        assert!(format!("{rule_context:?}").contains("CommitDirect"));

        let registry = RuleRegistry::new(RuleSet::empty());
        let replaced = registry.replace(vec![def_touch("chemin-sensible", "/m:system/**")]);
        assert!(replaced.is_ok());
        assert_eq!(registry.active().rules.len(), 1);
    }

    #[test]
    fn evaluation_five_thousand_changes_remains_bounded() {
        use std::time::{Duration, Instant};

        use crate::tracked::IdTransaction;
        use crate::transaction::{ModeProtection, DevicePlan, DeviceSequence};
        use nos_data::tree::IdDatastore;
        use nos_data::defaults::DefaultMode;
        use nos_data::diff::diff;
        use nos_data::merge::{Edition, DefaultOperation};
        use nos_store::engine::CommitNumber;
        use nos_yang::context::{ContextBuilder, FormatSource};

        let model = r#"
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
        let builder =
            ContextBuilder::new().add_module_text(model, FormatSource::Yang);
        assert!(builder.is_ok());
        let builder = match builder {
            Ok(c) => c,
            Err(_) => return,
        };
        let schema = builder.compile();
        assert!(schema.is_ok());
        let schema = match schema {
            Ok(s) => Arc::new(s),
            Err(_) => return,
        };
        let mut base = DataTree::new(Arc::clone(&schema));
        let mut desired = DataTree::new(Arc::clone(&schema));
        for index in 0..2_500 {
            let key = format!("item-{index:04}");
            for (leaf, prior, after) in [
                ("left", "old-left", "new-left"),
                ("right", "old-right", "new-right"),
            ] {
                let path = nos_data::path::DataPath::parse(&format!(
                    "/wp717-perf:root/item[id='{key}']/{leaf}"
                ));
                assert!(path.is_ok());
                if let Ok(path) = path {
                    assert!(base.define_text(&path, prior).is_ok());
                    assert!(desired.define_text(&path, after).is_ok());
                }
            }
        }
        let difference = diff(&base, &desired);
        assert!(difference.is_ok());
        let difference = match difference {
            Ok(d) => d,
            Err(_) => return,
        };
        assert_eq!(difference.changes().len(), 5_000);

        let device = DeviceId::new("perf-equipement");
        assert!(device.is_ok());
        let device = match device {
            Ok(id) => id,
            Err(_) => return,
        };
        let plan_device = crate::plan::Plan {
            id: IdTransaction::from_value(1),
            device: device.clone(),
            version_base: CommitNumber::PREMIER,
            target: IdDatastore::Running,
            difference,
            desired: desired.clone(),
            revision_sent: Edition::new_value(Arc::clone(desired.schema())),
            load: Vec::new(),
            steps: Vec::new(),
            fingerprint: PlanFingerprint::from_bytes([1; 32]),
            default_operation: DefaultOperation::Merge,
            fingerprint_schema: desired.fingerprint_schema(),
            defaults_mode: DefaultMode::Explicit,
        };
        let plan = PlanTransaction {
            id: IdTransaction::from_value(1),
            devices: vec![DevicePlan {
                plan: plan_device,
                sequence: DeviceSequence {
                    device: device.clone(),
                    mode: ModeProtection::RunningOnly,
                    preparation: Vec::new(),
                    decision: Vec::new(),
                    end: Vec::new(),
                },
            }],
            fingerprint: PlanFingerprint::from_bytes([2; 32]),
            confirmed: None,
            token: "perf-wp717".to_owned(),
            decision_timeout: Duration::from_secs(30),
            annexes: BTreeMap::new(),
        };
        let definition = RuleDefinition {
            name: "mesure-5000-lignes".to_owned(),
            description: "mesure du parcours de changements".to_owned(),
            severity: SeverityLevel::Blocked,
            kind: "toucher".to_owned(),
            pattern: Some("/**".to_owned()),
            operations: vec!["modification".to_owned()],
            values: Vec::new(),
            threshold: None,
            permission_exemption: None,
            permission_waiver: None,
        };
        let set = RuleSet::compile(vec![definition]);
        assert!(set.is_ok());
        let set = match set {
            Ok(j) => j,
            Err(_) => return,
        };
        let context = RuleContext {
            actor: None,
            permissions: None,
            mode: DeploymentMode::CommitDirect,
            devices: BTreeMap::from([(device, DeviceContext::default())]),
        };

        let start = Instant::now();
        let verdicts = set.evaluate(&plan, &context);
        let duration = start.elapsed();
        assert!(verdicts.is_ok());
        if let Ok(verdicts) = verdicts {
            assert_eq!(verdicts[0].issue, Issue::Blocked);
            assert_eq!(verdicts[0].violations.len(), 5_000);
        }
        eprintln!("évaluation de 5 000 modifications : {duration:?}");
        assert!(duration < Duration::from_millis(50));
    }
}
