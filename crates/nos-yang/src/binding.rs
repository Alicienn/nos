//! Liaison avec libyang 3 : **seul fichier de la crate où `unsafe` est permis** (proposition WP101
//! §2 bis ; contrôlé par `outils/ci/surete_unsafe.py`, relecture dédiée et validation humaine).
//!
//! # Principe
//!
//! `compile()` crée un contexte libyang, charge les modules demandés (textes fournis par un
//! rappel d'import, fichiers des chemins de recherche), puis **fige** le contexte : plus de
//! rappel, plus de chemin de recherche, option `LY_CTX_DISABLE_SEARCHDIRS`. Ensuite le schéma est
//! **copié** dans une arène de données Rust ([`crate::schema::Schema`]) : aucun pointeur libyang
//! n'est conservé hors de ce fichier, sauf l'adresse (opaque) des motifs compilés, utilisée pour
//! la seule vérification des `pattern` (PCRE2 de libyang).
//!
//! # Invariants communs (référencés par les commentaires `// SÛRETÉ :`)
//!
//! - **I-ctx** : tout pointeur C manipulé ici provient du contexte libyang détenu par une valeur
//!   [`Link`] encore vivante dans l'appelant ; le contexte n'est détruit que par `Drop`.
//! - **I-fige** : après [`freeze`], aucun appel ne charge, ne parse, n'implémente ni ne modifie un
//!   module. Les lectures du schéma figé n'écrivent que dans le dictionnaire de chaînes et le
//!   journal d'erreurs du contexte, protégés par ses verrous internes.
//! - **I-copie** : les chaînes C sont copiées en `String` immédiatement ; aucune référence C ne
//!   survit à la fonction d'extraction.
//! - **I-fil** : les erreurs libyang sont lues sur le fil qui a fait l'appel, juste après lui.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::{CStr, CString, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::ptr;
use std::sync::{Mutex, Once};

use yang3::ffi;

use crate::context::Identity;
use crate::context::{
    ContextBuilder, Request, Functions, FormatSource, InfoModule, NAME_MAX_LENGTH,
    ModuleText, VersionYang, identifier_valid,
};
use crate::errors::YangError;
use crate::extensions::{
    RawTree, CompiledFrame, DefinitionExtension, CompiledExtension, RawKind, RawInstruction,
    RawModule, RawNode, TextSource, UsageExtension, check,
};
use crate::schema::{
    Bound, XPathConstraint, NodeData, TypeData, WhenData, NodeKind, TypeKind, Pattern,
    Range, Schema,
};

// ---------------------------------------------------------------------------------------------
// Enveloppes minces des appels C
// ---------------------------------------------------------------------------------------------

/// Référence vers une structure C, ou `None` si le pointeur est nul.
///
/// **Invariant d'appel** (fonction privée, non marquée `unsafe` pour alléger les appelants) : `p`
/// est nul ou vient du contexte libyang vivant (I-ctx), et la référence rendue n'est pas gardée
/// au-delà de l'extraction ou de la fonction appelante. Ne jamais l'appeler avec un pointeur qui
/// ne vient pas de libyang.
///
/// L'étendue `'a` est libre : l'appelant ne garde la référence que tant que le contexte (I-ctx)
/// vit, c'est-à-dire pendant la fonction d'extraction.
fn reference<'a, T>(p: *const T) -> Option<&'a T> {
    // SÛRETÉ : p est nul (traité par `as_ref`) ou pointe vers une structure libyang valide, alignée
    // et vivante tant que le contexte l'est (I-ctx) ; elle n'est pas modifiée pendant l'extraction
    // (I-fige).
    unsafe { p.as_ref() }
}

/// Tableau dimensionné de libyang (`LY_ARRAY`) : le nombre d'éléments (`u64`) précède le premier
/// élément. Pointeur nul : tranche vide.
///
/// **Invariant d'appel** : `array` est nul ou le premier élément d'un `LY_ARRAY` du contexte
/// vivant (I-ctx) ; jamais un pointeur de tableau ordinaire. La tranche n'est pas gardée au-delà de
/// l'extraction.
fn slice<'a, T>(array: *const T) -> &'a [T] {
    if array.is_null() {
        return &[];
    }
    // SÛRETÉ : un pointeur non nul de type LY_ARRAY est précédé d'un compteur u64 aligné alloué
    // avec le tableau (macros LY_ARRAY_COUNT de libyang) ; les `n` éléments qui suivent sont
    // initialisés et vivent autant que le contexte (I-ctx) sans être modifiés (I-fige).
    unsafe {
        let n = *(array.cast::<u64>()).sub(1);
        std::slice::from_raw_parts(array, usize::try_from(n).unwrap_or(0))
    }
}

/// Les nœuds d'une liste chaînée par `next` (premier nœud nul : liste vide).
fn chain_up(first: *const ffi::lysc_node) -> Vec<*const ffi::lysc_node> {
    let mut v = Vec::new();
    let mut current = first;
    while let Some(n) = reference(current) {
        v.push(current);
        current = n.next.cast_const();
    }
    v
}

/// Copie une chaîne C (nulle : chaîne vide).
fn chain(p: *const c_char) -> String {
    chain_opt(p).unwrap_or_default()
}

/// Copie une chaîne C (nulle : `None`).
///
/// **Invariant d'appel** : `p` est nul ou une chaîne C terminée par NUL du contexte vivant (I-ctx).
fn chain_opt(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SÛRETÉ : p est non nul et désigne une chaîne C terminée par NUL appartenant au dictionnaire
    // du contexte ou à une structure libyang vivante (I-ctx) ; elle est copiée tout de suite
    // (I-copie).
    let c = unsafe { CStr::from_ptr(p) };
    Some(c.to_string_lossy().into_owned())
}

fn call_ctx_new(options: u16) -> Result<*mut ffi::ly_ctx, u32> {
    let mut ctx: *mut ffi::ly_ctx = ptr::null_mut();
    // SÛRETÉ : `ctx` est une variable locale valide pour l'écriture ; le chemin de recherche nul
    // est permis ; libyang n'accède à rien d'autre.
    let r = unsafe { ffi::ly_ctx_new(ptr::null(), options, &mut ctx) };
    if r == ffi::LY_ERR::LY_SUCCESS && !ctx.is_null() {
        Ok(ctx)
    } else {
        Err(r)
    }
}

fn call_ctx_destroy(ctx: *mut ffi::ly_ctx) {
    // SÛRETÉ : appelé une seule fois, par `Drop` de `Link`, avec le pointeur obtenu de
    // `ly_ctx_new` ; plus aucun pointeur issu du contexte n'est utilisé après (I-ctx).
    unsafe { ffi::ly_ctx_destroy(ctx) }
}

fn call_set_searchdir(ctx: *mut ffi::ly_ctx, path: &CStr) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx), `path` est une chaîne C valide pendant l'appel (libyang
    // copie le chemin). Appelé avant `freeze` seulement (I-fige).
    unsafe { ffi::ly_ctx_set_searchdir(ctx, path.as_ptr()) }
}

fn call_unset_searchdirs(ctx: *mut ffi::ly_ctx) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; un argument nul retire tous les chemins (documentation de
    // `ly_ctx_unset_searchdir`). Ne charge rien.
    unsafe { ffi::ly_ctx_unset_searchdir(ctx, ptr::null()) }
}

fn call_set_options(ctx: *mut ffi::ly_ctx, options: u16) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; les options passées ne touchent ni PRIV_PARSED ni les
    // options d'implémentation, donc aucune recompilation n'est déclenchée.
    unsafe { ffi::ly_ctx_set_options(ctx, options) }
}

fn call_set_callback(ctx: *mut ffi::ly_ctx, callback: ffi::ly_module_imp_clb, data: *mut c_void) {
    // SÛRETÉ : ctx est valide (I-ctx) ; `data` est nul ou pointe vers le `Store` qui vit
    // jusqu'au retrait du rappel (voir `compile`), toujours fait avant sa destruction.
    unsafe { ffi::ly_ctx_set_module_imp_clb(ctx, callback, data) }
}

fn call_log_options() {
    // SÛRETÉ : ne fait que fixer l'option globale « mémoriser les erreurs, ne rien afficher » ;
    // appelé une seule fois par `Once`.
    unsafe { ffi::ly_log_options(ffi::LY_LOSTORE) };
}

fn call_load_module(
    ctx: *mut ffi::ly_ctx,
    name: &CStr,
    revision: Option<&CStr>,
    features: Option<&mut Vec<*const c_char>>,
) -> *mut ffi::lys_module {
    let rev = revision.map_or(ptr::null(), CStr::as_ptr);
    let feat = features.map_or(ptr::null_mut(), |v| v.as_mut_ptr());
    // SÛRETÉ : ctx est valide (I-ctx), `name` et `revision` sont des chaînes C valides pendant
    // l'appel, `features` est nul ou un tableau de chaînes C terminé par un pointeur nul
    // (construit par l'appelant et vivant pendant l'appel). Appelé avant `freeze` seulement.
    unsafe { ffi::ly_ctx_load_module(ctx, name.as_ptr(), rev, feat) }
}

fn call_set_implemented(m: *mut ffi::lys_module, features: &mut Vec<*const c_char>) -> u32 {
    // SÛRETÉ : m est un module du contexte vivant (I-ctx) ; le tableau de fonctionnalités est
    // terminé par un pointeur nul et vit pendant l'appel. Appelé avant `freeze` seulement.
    unsafe { ffi::lys_set_implemented(m, features.as_mut_ptr()) }
}

fn call_module_implemented(ctx: *const ffi::ly_ctx, name: &CStr) -> *mut ffi::lys_module {
    // SÛRETÉ : ctx est valide (I-ctx), `name` est une chaîne C valide ; lecture seule.
    unsafe { ffi::ly_ctx_get_module_implemented(ctx, name.as_ptr()) }
}

fn call_recent_module(ctx: *const ffi::ly_ctx, name: &CStr) -> *mut ffi::lys_module {
    // SÛRETÉ : ctx est valide (I-ctx), `name` est une chaîne C valide ; lecture seule.
    unsafe { ffi::ly_ctx_get_module_latest(ctx, name.as_ptr()) }
}

fn call_next_module(ctx: *const ffi::ly_ctx, index: &mut u32) -> *mut ffi::lys_module {
    // SÛRETÉ : ctx est valide (I-ctx), `index` est une variable locale valide ; lecture seule.
    unsafe { ffi::ly_ctx_get_module_iter(ctx, index) }
}

fn call_internal_modules(ctx: *const ffi::ly_ctx) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; lecture seule.
    unsafe { ffi::ly_ctx_internal_modules_count(ctx) }
}

fn call_err_first(ctx: *const ffi::ly_ctx) -> *const ffi::ly_err_item {
    // SÛRETÉ : ctx est valide (I-ctx) ; lit la liste d'erreurs du fil courant (I-fil).
    unsafe { ffi::ly_err_first(ctx) }
}

fn call_err_clean(ctx: *mut ffi::ly_ctx) {
    // SÛRETÉ : ctx est valide (I-ctx) ; un second argument nul efface toutes les erreurs du fil
    // courant ; plus aucune référence vers ces erreurs n'existe (elles sont copiées, I-copie).
    unsafe { ffi::ly_err_clean(ctx, ptr::null_mut()) }
}

fn call_children(n: *const ffi::lysc_node) -> *const ffi::lysc_node {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule.
    unsafe { ffi::lysc_node_child(n) }
}

fn call_actions(n: *const ffi::lysc_node) -> *const ffi::lysc_node_action {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule, nul si le genre
    // n'a pas d'actions.
    unsafe { ffi::lysc_node_actions(n) }
}

fn call_notifications(n: *const ffi::lysc_node) -> *const ffi::lysc_node_notif {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule, nul si le genre
    // n'a pas de notifications.
    unsafe { ffi::lysc_node_notifs(n) }
}

fn call_when(n: *const ffi::lysc_node) -> *mut *mut ffi::lysc_when {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule.
    unsafe { ffi::lysc_node_when(n) }
}

fn call_musts(n: *const ffi::lysc_node) -> *mut ffi::lysc_must {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule.
    unsafe { ffi::lysc_node_musts(n) }
}

fn call_leafref_target(n: *const ffi::lysc_node) -> *const ffi::lysc_node {
    // SÛRETÉ : n est une feuille compilée du contexte vivant (I-ctx) ; la fonction résout le
    // chemin du leafref dans le schéma déjà compilé sans charger de module (I-fige) ; elle ne
    // renvoie qu'un pointeur vers un nœud existant.
    unsafe { ffi::lysc_node_lref_target(n) }
}

fn call_expression(e: *const ffi::lyxp_expr) -> *const c_char {
    // SÛRETÉ : e est l'expression d'un type leafref compilé du contexte vivant (I-ctx) ; la
    // chaîne renvoyée appartient à l'expression et est copiée tout de suite (I-copie).
    unsafe { ffi::lyxp_get_expr(e) }
}

fn canonical_call(ctx: *const ffi::ly_ctx, v: *const ffi::lyd_value) -> *const c_char {
    // SÛRETÉ : ctx est valide (I-ctx), v est une valeur par défaut compilée du contexte vivant ;
    // la chaîne renvoyée appartient au dictionnaire du contexte et est copiée (I-copie).
    unsafe { ffi::lyd_value_get_canonical(ctx, v) }
}

fn call_pattern(
    ctx: *const ffi::ly_ctx,
    code: &mut *mut ffi::pcre2_code_8,
    text: &CStr,
    length: u32,
) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx), `code` est le motif précompilé par libyang (non nul, vérifié
    // par l'appelant), `text` est une chaîne C valide terminée par NUL de `length` octets ;
    // avec un motif précompilé libyang ne compile rien et n'écrit pas dans le schéma (I-fige).
    unsafe { ffi::ly_pattern_match(ctx, ptr::null(), text.as_ptr(), length, code) }
}

fn call_compile_pattern(
    ctx: *const ffi::ly_ctx,
    expression: &CStr,
    code: &mut *mut ffi::pcre2_code_8,
) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; `expression` est une chaîne C valide terminée par NUL ;
    // `code` est une variable locale valide pour l'écriture. libyang la met à nul avant de
    // compiler et ne la remplit qu'en cas de succès : après une erreur il n'y a rien à libérer.
    // Rien n'est écrit dans le schéma (I-fige) ; le journal d'erreurs n'est touché que sous le
    // verrou de `Link` (I-fil).
    unsafe { ffi::ly_pattern_compile(ctx, expression.as_ptr(), code) }
}

fn call_pattern_release(code: *mut ffi::pcre2_code_8) {
    if code.is_null() {
        return;
    }
    // SÛRETÉ : `code` est non nul et vient de `ly_pattern_compile` appelé par cette crate ; il
    // n'appartient à aucun schéma, n'a pas déjà été libéré (l'appelant le libère une seule fois,
    // après le dernier usage) et personne d'autre ne le détient.
    unsafe { ffi::pcre2_code_free_8(code) }
}

// Lectures de champs d'unions C (les unions n'ont pas de lecture sûre).

fn bound_signed(part: &ffi::lysc_range_lysc_range_part) -> (i64, i64) {
    // SÛRETÉ : pour les types signés (entiers signés, decimal64), libyang remplit les deux champs
    // `min_64` et `max_64` de l'union ; toute valeur de 64 bits est un `i64` valide.
    unsafe {
        (
            part.__bindgen_anon_1.min_64,
            part.__bindgen_anon_2.max_64,
        )
    }
}

fn bound_unsigned(part: &ffi::lysc_range_lysc_range_part) -> (u64, u64) {
    // SÛRETÉ : pour les types non signés et les longueurs, libyang remplit `min_u64` et `max_u64` ;
    // toute valeur de 64 bits est un `u64` valide.
    unsafe {
        (
            part.__bindgen_anon_1.min_u64,
            part.__bindgen_anon_2.max_u64,
        )
    }
}

fn value_enum(item: &ffi::lysc_type_bitenum_item) -> i32 {
    // SÛRETÉ : pour une énumération, libyang remplit le champ `value` de l'union ; toute valeur de
    // 32 bits est un `i32` valide.
    unsafe { item.__bindgen_anon_1.value }
}

fn position_bit(item: &ffi::lysc_type_bitenum_item) -> u32 {
    // SÛRETÉ : pour un type `bits`, libyang remplit le champ `position` de l'union ; toute valeur
    // de 32 bits est un `u32` valide.
    unsafe { item.__bindgen_anon_1.position }
}

// ---------------------------------------------------------------------------------------------
// Le contexte libyang
// ---------------------------------------------------------------------------------------------

/// Options de création : jamais le répertoire courant, pas de module YANG library, pointeurs vers
/// les nœuds parsés (pour retrouver l'ordre du texte et les noms de `typedef`).
const CONTEXT_OPTIONS: u16 = (ffi::LY_CTX_DISABLE_SEARCHDIR_CWD
    | ffi::LY_CTX_NO_YANGLIBRARY
    | ffi::LY_CTX_SET_PRIV_PARSED) as u16;

/// Propriétaire du contexte libyang. `Drop` le détruit.
pub(crate) struct Link {
    ctx: *mut ffi::ly_ctx,
    /// Sérialise les vérifications de motifs (I-ctx).
    lock: Mutex<()>,
}

// SÛRETÉ : `Link` ne contient qu'un pointeur vers le contexte, détruit seulement par `Drop`.
// Après `compile()` le contexte est figé (I-fige) : on n'y lit que le schéma compilé (avec
// `yang3::Context`, `Send + Sync` côté yang3, le même argument vaut) ; l'unique appel libyang qui
// reste possible, `ly_pattern_match`, est sérialisé par `lock`.
unsafe impl Send for Link {}

// SÛRETÉ : voir ci-dessus ; les accès partagés après `compile()` sont en lecture seule ou
// sérialisés par `lock`.
unsafe impl Sync for Link {}

impl Drop for Link {
    fn drop(&mut self) {
        call_ctx_destroy(self.ctx);
    }
}

impl Link {
    fn new_value() -> Result<Link, YangError> {
        static LOG: Once = Once::new();
        LOG.call_once(call_log_options);
        match call_ctx_new(CONTEXT_OPTIONS) {
            Ok(ctx) => Ok(Link {
                ctx,
                lock: Mutex::new(()),
            }),
            Err(code) => Err(YangError::Libyang {
                message: format!("création du contexte impossible (code {code})"),
            }),
        }
    }

    /// Vérifie `text` contre les motifs compilés à l'adresse `token` (tableau de motifs d'un type
    /// `string`). `patterns` donne le texte des expressions, dans le même ordre.
    ///
    /// **Le `token` vient du `Schema` (`TypeData::token_patterns`) du même `YangContext` que cette
    /// `Link`** : il n'est valable que tant que ce contexte vit, et ne doit jamais provenir d'un
    /// autre contexte ni d'une valeur fabriquée.
    pub(crate) fn verify_patterns(
        &self,
        token: usize,
        patterns: &[Pattern],
        text: &str,
    ) -> Result<(), String> {
        let c = CString::new(text).map_err(|_| "la valeur contient un NUL".to_owned())?;
        let length =
            u32::try_from(text.len()).map_err(|_| "la valeur est trop longue".to_owned())?;
        let guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let array = slice::<*mut ffi::lysc_pattern>(token as *const *mut ffi::lysc_pattern);
        for (i, &p) in array.iter().enumerate() {
            let Some(pattern) = reference(p) else {
                return Err("motif compilé absent".to_owned());
            };
            if pattern.code.is_null() {
                return Err("motif non compilé".to_owned());
            }
            let expression = patterns
                .get(i)
                .map_or(String::new(), |m| m.expression.clone());
            let inverse = pattern.inverted() != 0;
            let mut code = pattern.code;
            let r = call_pattern(self.ctx, &mut code, &c, length);
            let corresponds = r == ffi::LY_ERR::LY_SUCCESS;
            let refused = r == ffi::LY_ERR::LY_ENOT;
            if !corresponds && !refused {
                // libyang a pu journaliser une erreur : on l'efface (sous le verrou) pour ne pas
                // la laisser s'accumuler dans le contexte partagé.
                call_err_clean(self.ctx);
                return Err(format!(
                    "évaluation du motif « {expression} » impossible (limite de PCRE2 atteinte, code {r})"
                ));
            }
            if corresponds && inverse {
                return Err(format!(
                    "la valeur correspond au motif inversé « {expression} »"
                ));
            }
            if refused && !inverse {
                return Err(format!(
                    "la valeur ne respecte pas le motif « {expression} »"
                ));
            }
        }
        drop(guard);
        Ok(())
    }
}

impl Link {
    /// `text` correspond-il en entier à l'expression régulière XSD `expression` ? libyang ancre
    /// le motif aux deux bouts. Une expression invalide, un NUL ou une limite de PCRE2 donnent une
    /// erreur typée.
    pub(crate) fn pattern_matches(
        &self,
        expression: &str,
        text: &str,
    ) -> Result<bool, YangError> {
        let invalid = |reason: String| YangError::Libyang {
            message: format!("motif « {expression} » inutilisable : {reason}"),
        };
        let e = CString::new(expression).map_err(|_| invalid("NUL dans le motif".to_owned()))?;
        let t = CString::new(text).map_err(|_| invalid("NUL dans la valeur".to_owned()))?;
        let length =
            u32::try_from(text.len()).map_err(|_| invalid("valeur trop longue".to_owned()))?;
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Le journal d'erreurs est vidé d'abord : celle qu'on lit ensuite est bien la nôtre.
        call_err_clean(self.ctx);
        let mut code: *mut ffi::pcre2_code_8 = ptr::null_mut();
        let r = call_compile_pattern(self.ctx, &e, &mut code);
        let r = if r == ffi::LY_ERR::LY_SUCCESS {
            // Motif précompilé : libyang ne le libère pas, même en cas d'erreur de PCRE2.
            let outcome = call_pattern(self.ctx, &mut code, &t, length);
            call_pattern_release(code);
            outcome
        } else {
            r
        };
        if r == ffi::LY_ERR::LY_SUCCESS {
            return Ok(true);
        }
        if r == ffi::LY_ERR::LY_ENOT {
            return Ok(false);
        }
        let message = read_errors(self.ctx)
            .into_iter()
            .last()
            .map_or_else(|| format!("code {r}"), |x| x.message);
        Err(invalid(message))
    }
}

#[cfg(test)]
impl Link {
    /// État du contexte : `(options, count de paths de search, callback d'import présent)`.
    pub(crate) fn state(&self) -> (u16, usize, bool) {
        // SÛRETÉ : ctx est valide (I-ctx) ; lectures seules des options, de la liste des chemins
        // (tableau terminé par un pointeur nul, ou pointeur nul) et du rappel d'import.
        let (options, dirs, callback) = unsafe {
            let mut data: *mut c_void = ptr::null_mut();
            (
                ffi::ly_ctx_get_options(self.ctx),
                ffi::ly_ctx_get_searchdirs(self.ctx),
                ffi::ly_ctx_get_module_imp_clb(self.ctx, &mut data),
            )
        };
        let mut n = 0;
        if !dirs.is_null() {
            // SÛRETÉ : le tableau renvoyé est terminé par un pointeur nul ; on s'arrête dessus.
            while unsafe { !(*dirs.add(n)).is_null() } {
                n += 1;
            }
        }
        (options, n, callback.is_some())
    }
}

/// Résultat de la compilation.
pub(crate) struct Compile {
    pub modules: Vec<InfoModule>,
    pub schema: Schema,
    pub binding: Link,
}

// ---------------------------------------------------------------------------------------------
// Rappel d'import : fournit les textes donnés au constructeur
// ---------------------------------------------------------------------------------------------

/// Texte prêt à être donné à libyang.
struct StoreEntry {
    name: String,
    revision: Option<String>,
    text: CString,
    format: ffi::LYS_INFORMAT::Type,
}

/// Textes disponibles pour les `import` / `include`, avec la trace des demandes.
struct Store {
    entries: Vec<StoreEntry>,
    /// Demandes sans réponse : `(name, révision demandée)`.
    denial: RefCell<Vec<(String, Option<String>)>>,
    /// Dernier module livré depuis le chargement en cours.
    delivered: RefCell<Option<String>>,
}

impl Store {
    fn since(texts: &[ModuleText]) -> Result<Store, YangError> {
        let mut entries = Vec::with_capacity(texts.len());
        for t in texts {
            let text = CString::new(t.text.as_str()).map_err(|_| YangError::Syntax {
                module: t.name.clone(),
                line: None,
                message: "le texte contient un NUL".to_owned(),
            })?;
            entries.push(StoreEntry {
                name: t.name.clone(),
                revision: t.revision.clone(),
                text,
                format: match t.format {
                    FormatSource::Yang => ffi::LYS_INFORMAT::LYS_IN_YANG,
                    FormatSource::Yin => ffi::LYS_INFORMAT::LYS_IN_YIN,
                },
            });
        }
        Ok(Store {
            entries,
            denial: RefCell::new(Vec::new()),
            delivered: RefCell::new(None),
        })
    }

    fn reset(&self) {
        self.delivered.borrow_mut().take();
    }

    /// L'entrée demandée : révision exacte, ou la plus récente sans révision demandée.
    fn find_it(&self, name: &str, revision: Option<&str>) -> Option<&StoreEntry> {
        self.entries
            .iter()
            .filter(|e| e.name == name && (revision.is_none() || e.revision.as_deref() == revision))
            .max_by(|a, b| a.revision.cmp(&b.revision))
    }

    /// Répond à une demande de libyang ; `Some((text, format))` ou `None` si inconnue.
    fn respond(
        &self,
        name: &str,
        revision: Option<&str>,
    ) -> Option<(*const c_char, ffi::LYS_INFORMAT::Type)> {
        match self.find_it(name, revision) {
            Some(e) => {
                *self.delivered.borrow_mut() = Some(e.name.clone());
                Some((e.text.as_ptr(), e.format))
            }
            None => {
                self.denial
                    .borrow_mut()
                    .push((name.to_owned(), revision.map(str::to_owned)));
                None
            }
        }
    }
}

/// Rappel appelé par libyang pour un module ou un sous-module absent du contexte.
///
/// Aucune panique ne traverse la frontière C : le corps est dans `catch_unwind`.
extern "C" fn callback_import(
    module_name: *const c_char,
    revision_module: *const c_char,
    submodule_name: *const c_char,
    revision_sub_module: *const c_char,
    data: *mut c_void,
    format: *mut ffi::LYS_INFORMAT::Type,
    text: *mut *const c_char,
    release: *mut ffi::ly_module_imp_data_free_clb,
) -> u32 {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() || format.is_null() || text.is_null() || release.is_null() {
            return ffi::LY_ERR::LY_EINVAL;
        }
        // SÛRETÉ : `data` est le pointeur vers le `Store` posé par `compile` et retiré avant
        // sa destruction ; il est non nul (vérifié) et le magasin n'est accédé que par ce fil.
        let store: &Store = unsafe { &*data.cast::<Store>() };
        let (name, revision) = if submodule_name.is_null() {
            (chain_opt(module_name), chain_opt(revision_module))
        } else {
            (
                chain_opt(submodule_name),
                chain_opt(revision_sub_module),
            )
        };
        let Some(name) = name else {
            return ffi::LY_ERR::LY_EINVAL;
        };
        match store.respond(&name, revision.as_deref()) {
            Some((content, fmt)) => {
                // SÛRETÉ : les trois pointeurs de sortie sont non nuls (vérifié) et fournis par
                // libyang pour y écrire ; `content` pointe vers le texte du magasin, qui vit
                // jusqu'au retrait du rappel ; aucune fonction de libération n'est donnée
                // (libyang ne libère donc rien).
                unsafe {
                    *format = fmt;
                    *text = content;
                    *release = None;
                }
                ffi::LY_ERR::LY_SUCCESS
            }
            None => ffi::LY_ERR::LY_ENOTFOUND,
        }
    }));
    outcome.unwrap_or(ffi::LY_ERR::LY_EINVAL)
}

// ---------------------------------------------------------------------------------------------
// Traduction des erreurs libyang
// ---------------------------------------------------------------------------------------------

/// Une erreur libyang copiée.
#[derive(Debug, Clone)]
struct ErrorItem {
    vecode: u32,
    message: String,
    path: String,
    line: u64,
}

/// Lit (puis efface) la liste d'erreurs du contexte, la plus ancienne d'abord.
fn read_errors(ctx: *mut ffi::ly_ctx) -> Vec<ErrorItem> {
    let mut v = Vec::new();
    let mut current = call_err_first(ctx);
    while let Some(e) = reference(current) {
        v.push(ErrorItem {
            vecode: e.vecode,
            message: chain(e.msg),
            path: chain(e.schema_path),
            line: e.line,
        });
        current = e.next;
        if v.len() > 10_000 {
            break;
        }
    }
    call_err_clean(ctx);
    v
}

/// Segments entre guillemets d'un message.
fn between_quotes(message: &str) -> Vec<&str> {
    message.split('"').skip(1).step_by(2).collect()
}

/// Ce qu'on sait du chargement en cours, pour attribuer l'erreur.
struct ErrorContext<'a> {
    /// Module dont le chargement a été demandé.
    module: &'a str,
    /// Dernier texte livré à libyang pendant ce chargement.
    delivered: Option<&'a str>,
    /// Demandes de modules restées sans réponse.
    denial: &'a [(String, Option<String>)],
}

fn vecode_syntax(code: u32) -> bool {
    matches!(
        code,
        ffi::LY_VECODE::LYVE_SYNTAX
            | ffi::LY_VECODE::LYVE_SYNTAX_YANG
            | ffi::LY_VECODE::LYVE_SYNTAX_YIN
            | ffi::LY_VECODE::LYVE_SYNTAX_XML
    )
}

/// Traduit les erreurs d'un échec libyang en [`YangError`] (cause racine d'abord).
fn translate(elements: &[ErrorItem], c: &ErrorContext<'_>) -> YangError {
    for e in elements {
        let m = &e.message;
        let cites = between_quotes(m);
        if m.starts_with("Loading \"")
            && m.contains("module failed, not found")
            && let Some(name) = cites.first()
        {
            let revision = c
                .denial
                .iter()
                .rev()
                .find(|(n, _)| n == name)
                .and_then(|(_, r)| r.clone());
            return YangError::ModuleMissing {
                name: (*name).to_owned(),
                revision,
            };
        }
        if m.starts_with("Feature \"") && m.contains("not found in module") && cites.len() >= 2 {
            return YangError::UnknownFeature {
                module: cites[1].to_owned(),
                name: cites[0].to_owned(),
            };
        }
        if m.contains("belongs-to") && m.contains("does not match") {
            // Un sous-module inclus par un autre module que le sien (RFC 7950 §7.2.2).
            return YangError::Compilation {
                module: c.module.to_owned(),
                path: None,
                message: m.clone(),
            };
        }
        if m.contains("is already implemented in revision") && cites.len() >= 2 {
            let (name, new_value) = cites[0].split_once('@').unwrap_or((cites[0], ""));
            let mut revisions = vec![new_value.to_owned(), cites[1].to_owned()];
            revisions.retain(|r| !r.is_empty());
            revisions.sort();
            return YangError::RevisionConflict {
                name: name.to_owned(),
                revisions,
            };
        }
    }
    let Some(first_one) = elements.first() else {
        return YangError::Compilation {
            module: c.module.to_owned(),
            path: None,
            message: "échec de libyang sans détail".to_owned(),
        };
    };
    if let Some(e) = elements.iter().find(|e| vecode_syntax(e.vecode)) {
        return YangError::Syntax {
            module: c.delivered.unwrap_or(c.module).to_owned(),
            line: u32::try_from(e.line).ok().filter(|&l| l > 0),
            message: e.message.clone(),
        };
    }
    YangError::Compilation {
        module: c.module.to_owned(),
        path: Some(first_one.path.clone()).filter(|p| !p.is_empty()),
        message: first_one.message.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------------------------

/// Chaînes C d'une liste de fonctionnalités, terminée par un pointeur nul.
struct FeatureList {
    _strings: Vec<CString>,
    pointers: Vec<*const c_char>,
}

impl FeatureList {
    fn new_value(names: &[&str]) -> Result<FeatureList, String> {
        let mut chains = Vec::with_capacity(names.len());
        for n in names {
            chains.push(CString::new(*n).map_err(|_| (*n).to_owned())?);
        }
        let mut pointers: Vec<*const c_char> = chains.iter().map(|c| c.as_ptr()).collect();
        pointers.push(ptr::null());
        Ok(FeatureList {
            _strings: chains,
            pointers,
        })
    }
}

/// Noms de fonctionnalités à passer à libyang pour un module : `None` si rien n'est demandé.
fn requested_features(f: Option<&Functions>) -> Option<Vec<&str>> {
    let f = f?;
    if f.all_of_them {
        Some(vec!["*"])
    } else if f.names.is_empty() {
        None
    } else {
        Some(f.names.iter().map(String::as_str).collect())
    }
}

fn name_c(name: &str) -> Result<CString, YangError> {
    CString::new(name).map_err(|_| YangError::ModuleMissing {
        name: name.to_owned(),
        revision: None,
    })
}

/// Vérifie, avant tout appel C, les noms de modules et de fonctionnalités demandés.
fn validate_functions(b: &ContextBuilder) -> Result<(), YangError> {
    for (module, f) in b.functions() {
        if !identifier_valid(module) {
            return Err(YangError::ModuleMissing {
                name: module.clone(),
                revision: None,
            });
        }
        for name in &f.names {
            if name.len() > NAME_MAX_LENGTH || name.contains('\0') || name.is_empty() {
                return Err(YangError::UnknownFeature {
                    module: module.clone(),
                    name: name.clone(),
                });
            }
        }
    }
    Ok(())
}

fn add_directory(ctx: *mut ffi::ly_ctx, path: &Path) -> Result<(), YangError> {
    let io = |message: String| YangError::Io {
        path: path.to_path_buf(),
        message,
    };
    let text = path
        .to_str()
        .ok_or_else(|| io("chemin non UTF-8".to_owned()))?;
    let c = CString::new(text).map_err(|_| io("chemin contenant un NUL".to_owned()))?;
    let r = call_set_searchdir(ctx, &c);
    if r == ffi::LY_ERR::LY_SUCCESS {
        Ok(())
    } else {
        let details = read_errors(ctx);
        let message = details
            .first()
            .map_or_else(|| format!("code {r}"), |e| e.message.clone());
        Err(io(message))
    }
}

fn load_module(
    binding: &Link,
    store: &Store,
    request: &Request,
    functions: Option<&Functions>,
) -> Result<(), YangError> {
    let ctx = binding.ctx;
    call_err_clean(ctx);
    store.reset();
    let name = name_c(&request.name)?;
    let revision = match &request.revision {
        Some(r) => Some(
            CString::new(r.as_str()).map_err(|_| YangError::ModuleMissing {
                name: request.name.clone(),
                revision: request.revision.clone(),
            })?,
        ),
        None => None,
    };
    let mut list = match requested_features(functions) {
        Some(names) => Some(FeatureList::new_value(&names).map_err(|n| {
            YangError::UnknownFeature {
                module: request.name.clone(),
                name: n,
            }
        })?),
        None => None,
    };
    let m = call_load_module(
        ctx,
        &name,
        revision.as_deref(),
        list.as_mut().map(|l| &mut l.pointers),
    );
    if m.is_null() {
        let elements = read_errors(ctx);
        let delivered = store.delivered.borrow().clone();
        let denial = store.denial.borrow().clone();
        return Err(translate(
            &elements,
            &ErrorContext {
                module: &request.name,
                delivered: delivered.as_deref(),
                denial: &denial,
            },
        ));
    }
    Ok(())
}

/// Active des fonctionnalités d'un module qui n'a pas été demandé explicitement.
fn apply_functions(
    binding: &Link,
    store: &Store,
    module: &str,
    f: &Functions,
) -> Result<(), YangError> {
    let ctx = binding.ctx;
    let Some(names) = requested_features(Some(f)) else {
        return Ok(());
    };
    let name = name_c(module)?;
    let missing = || YangError::ModuleMissing {
        name: module.to_owned(),
        revision: None,
    };
    let m = call_module_implemented(ctx, &name);
    if m.is_null() {
        let recent = call_recent_module(ctx, &name);
        if recent.is_null() {
            return Err(missing());
        }
        return Err(YangError::Compilation {
            module: module.to_owned(),
            path: None,
            message: "le module est seulement importé : ses fonctionnalités ne s'activent pas"
                .to_owned(),
        });
    }
    let mut list =
        FeatureList::new_value(&names).map_err(|n| YangError::UnknownFeature {
            module: module.to_owned(),
            name: n,
        })?;
    call_err_clean(ctx);
    let r = call_set_implemented(m, &mut list.pointers);
    // LY_EEXIST : les fonctionnalités étaient déjà exactement celles demandées.
    if r != ffi::LY_ERR::LY_SUCCESS && r != ffi::LY_ERR::LY_EEXIST {
        let elements = read_errors(ctx);
        let denial = store.denial.borrow().clone();
        return Err(translate(
            &elements,
            &ErrorContext {
                module,
                delivered: None,
                denial: &denial,
            },
        ));
    }
    Ok(())
}

fn load_all(
    binding: &Link,
    b: &ContextBuilder,
    store: &Store,
) -> Result<(), YangError> {
    let functions_of = |name: &str| b.functions().iter().find(|(m, _)| m == name).map(|(_, f)| f);
    let mut requests: Vec<&Request> = b.requests().iter().collect();
    // Les modules dont on active des fonctionnalités sont chargés d'abord : un module déjà
    // implémenté par un `augment` ne peut plus recevoir ses fonctionnalités à la création.
    requests.sort_by_key(|d| requested_features(functions_of(&d.name)).is_none());
    for d in requests {
        load_module(binding, store, d, functions_of(&d.name))?;
    }
    for (module, f) in b.functions() {
        if b.requests().iter().any(|d| &d.name == module) {
            continue;
        }
        apply_functions(binding, store, module, f)?;
    }
    Ok(())
}

/// Fige le contexte : plus de rappel, plus de chemin de recherche, plus de recherche paresseuse.
fn freeze(ctx: *mut ffi::ly_ctx) -> Result<(), YangError> {
    call_set_callback(ctx, None, ptr::null_mut());
    let a = call_unset_searchdirs(ctx);
    let b = call_set_options(ctx, ffi::LY_CTX_DISABLE_SEARCHDIRS as u16);
    if a != ffi::LY_ERR::LY_SUCCESS || b != ffi::LY_ERR::LY_SUCCESS {
        return Err(YangError::Libyang {
            message: format!("impossible de figer le contexte (codes {a} et {b})"),
        });
    }
    Ok(())
}

/// Compile les demandes du constructeur et copie le schéma.
pub(crate) fn compile(b: &ContextBuilder) -> Result<Compile, YangError> {
    validate_functions(b)?;
    let binding = Link::new_value()?;
    let ctx = binding.ctx;
    for path in b.paths() {
        add_directory(ctx, path)?;
    }
    let store = Store::since(b.texts())?;
    call_set_callback(
        ctx,
        Some(callback_import),
        ptr::from_ref(&store).cast_mut().cast::<c_void>(),
    );
    let loading = load_all(&binding, b, &store);
    // Le rappel est retiré avant toute autre chose : le magasin ne doit jamais survivre à son
    // pointeur dans libyang.
    call_set_callback(ctx, None, ptr::null_mut());
    if let Err(e) = loading {
        // `InvalidExtension` passe avant `Compilation` (contrat WP301, §2.4).
        if matches!(e, YangError::Compilation { .. })
            && let Some(invalid) = control_extensions(b)
        {
            return Err(invalid);
        }
        return Err(e);
    }
    freeze(ctx)?;
    if let Some(invalid) = control_extensions(b) {
        return Err(invalid);
    }
    let (modules, schema) = extract(&binding)?;
    Ok(Compile {
        modules,
        schema,
        binding,
    })
}

// ---------------------------------------------------------------------------------------------
// Extraction : modules
// ---------------------------------------------------------------------------------------------

/// Tous les modules du contexte (pointeurs), dans l'ordre de libyang.
fn all_modules(ctx: *const ffi::ly_ctx) -> Vec<*const ffi::lys_module> {
    let mut v = Vec::new();
    let mut index = 0u32;
    loop {
        let m = call_next_module(ctx, &mut index);
        if m.is_null() {
            break;
        }
        v.push(m.cast_const());
    }
    v
}

/// Modules importés directement (module et sous-modules) par `m`.
fn imports_of(m: &ffi::lys_module) -> Vec<*const ffi::lys_module> {
    let mut v = Vec::new();
    let Some(p) = reference(m.parsed) else {
        return v;
    };
    for i in slice(p.imports) {
        v.push(i.module.cast_const());
    }
    for inc in slice(p.includes) {
        if let Some(sm) = reference(inc.submodule) {
            for i in slice(sm.imports) {
                v.push(i.module.cast_const());
            }
        }
    }
    v
}

/// Fonctionnalités actives (module et sous-modules), triées.
fn active_features(p: &ffi::lysp_module) -> Vec<String> {
    let mut v: Vec<String> = slice(p.features)
        .iter()
        .filter(|f| u32::from(f.flags) & ffi::LYS_FENABLED != 0)
        .map(|f| chain(f.name))
        .collect();
    for inc in slice(p.includes) {
        if let Some(sm) = reference(inc.submodule) {
            v.extend(
                slice(sm.features)
                    .iter()
                    .filter(|f| u32::from(f.flags) & ffi::LYS_FENABLED != 0)
                    .map(|f| chain(f.name)),
            );
        }
    }
    v.sort();
    v.dedup();
    v
}

/// Révision la plus récente d'un tableau de révisions parsées.
fn last_revision(revs: *const ffi::lysp_revision) -> Option<String> {
    slice(revs)
        .iter()
        .map(|r| chain(r.date.as_ptr()))
        .filter(|d| !d.is_empty())
        .max()
}

fn info_module(m: &ffi::lys_module) -> InfoModule {
    let implemented = m.implemented != 0;
    let parse = reference(m.parsed);
    let version = match parse.map(|p| p.version) {
        Some(2) => VersionYang::V1_1,
        _ => VersionYang::V1_0,
    };
    let mut sub_modules: Vec<(String, Option<String>)> = Vec::new();
    if let Some(p) = parse {
        for inc in slice(p.includes) {
            if let Some(sm) = reference(inc.submodule) {
                sub_modules.push((chain(sm.name), last_revision(sm.revs)));
            }
        }
    }
    sub_modules.sort();
    sub_modules.dedup();
    let active_features = match (implemented, parse) {
        (true, Some(p)) => active_features(p),
        _ => Vec::new(),
    };
    let mut deviations: Vec<String> = Vec::new();
    if implemented {
        for &d in slice(m.deviated_by) {
            if let Some(dm) = reference(d) {
                deviations.push(chain(dm.name));
            }
        }
    }
    deviations.sort();
    deviations.dedup();
    InfoModule {
        name: chain(m.name),
        revision: chain_opt(m.revision).filter(|r| !r.is_empty()),
        namespace: chain(m.ns),
        path_prefix: chain(m.prefix),
        version,
        implemented,
        active_features,
        deviations,
        sub_modules,
    }
}

/// Modules à lister : tous sauf les modules internes de libyang non importés par un module listé.
fn listed_modules(ctx: *const ffi::ly_ctx) -> Vec<*const ffi::lys_module> {
    let all = all_modules(ctx);
    let internal_items = usize::try_from(call_internal_modules(ctx)).unwrap_or(0);
    let mut lists: HashSet<usize> = HashSet::new();
    let mut stack: Vec<*const ffi::lys_module> = Vec::new();
    for (i, &m) in all.iter().enumerate() {
        if i >= internal_items {
            lists.insert(m as usize);
            stack.push(m);
        }
    }
    while let Some(m) = stack.pop() {
        let Some(module) = reference(m) else { continue };
        for target in imports_of(module) {
            if !target.is_null() && lists.insert(target as usize) {
                stack.push(target);
            }
        }
    }
    all.into_iter()
        .filter(|&m| lists.contains(&(m as usize)))
        .collect()
}

fn extract(binding: &Link) -> Result<(Vec<InfoModule>, Schema), YangError> {
    let ctx = binding.ctx.cast_const();
    let mut pairs: Vec<(InfoModule, *const ffi::lys_module)> = listed_modules(ctx)
        .into_iter()
        .filter_map(|p| reference(p).map(|m| (info_module(m), p)))
        .collect();
    pairs.sort_by(|a, b| (&a.0.name, &a.0.revision).cmp(&(&b.0.name, &b.0.revision)));
    let lists: HashSet<&str> = pairs.iter().map(|(i, _)| i.name.as_str()).collect();
    let mut extractor = Extractor::new(ctx, copy_of_tree(ctx));
    let identities = extractor.identities(&lists);
    let mut definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>> =
        BTreeMap::new();
    for (info, p) in &pairs {
        if let Some(module) = reference(*p) {
            definitions.insert(
                (info.name.clone(), info.revision.clone()),
                extractor.tree.definitions(module.parsed as usize),
            );
        }
    }
    let mut tops: Vec<u32> = Vec::new();
    for (info, p) in &pairs {
        if !info.implemented {
            continue;
        }
        let Some(module) = reference(*p) else {
            continue;
        };
        let Some(compile) = reference(module.compiled) else {
            continue;
        };
        let firsts = [
            compile.data.cast_const(),
            compile.rpcs.cast_const().cast(),
            compile.notifs.cast_const().cast(),
        ];
        for first in firsts {
            for n in chain_up(first) {
                if let Some(i) = extractor.add(n, None) {
                    tops.push(i);
                }
            }
        }
    }
    if let Some(e) = extractor.error.take() {
        return Err(e);
    }
    extractor.resolve_references();
    let Extractor {
        nodes,
        types,
        extensions,
        ..
    } = extractor;
    let modules = pairs.into_iter().map(|(i, _)| i).collect();
    let mut schema = Schema::finalize(nodes, types, &tops, identities);
    schema.set_definitions(definitions);
    schema.set_extensions(extensions);
    Ok((modules, schema))
}

// ---------------------------------------------------------------------------------------------
// Extensions YANG : copie de l'arbre parsé, textes imprimés, contrôle de forme (WP310)
// ---------------------------------------------------------------------------------------------
//
// Tout ce qui suit lit l'arbre parsé de libyang **pendant `compile()`** (invariants I-ctx,
// I-fige, I-copie) et le copie dans des structures Rust ([`RawTree`]). Les clés `usize`
// (adresses de structures libyang) ne servent que d'identité pendant `compile()` : elles ne sont
// jamais déréférencées, et rien n'en survit. Le seul `unsafe` ajouté est l'impression des modules
// parsés en texte YANG (quatre appels C, plus bas) ; la lecture des champs passe par les
// enveloppes `reference`, `slice` et `chain_opt` déjà justifiées.

/// Copie d'un énoncé de l'arbre parsé : sa famille de listes d'enfants.
struct NodeLists {
    /// Groupements déclarés sous l'énoncé.
    groupings: *const ffi::lysp_node,
    /// Enfants directs (données, actions, notifications, augments), chaque liste chaînée par `next`.
    lists: Vec<*const ffi::lysp_node>,
    /// Énoncés isolés (entrée et sortie d'une action).
    isolated: Vec<*const ffi::lysp_node>,
}

/// Les énoncés d'une liste chaînée par `next` (premier nul : liste vide).
fn chain_up_parse(first: *const ffi::lysp_node) -> Vec<*const ffi::lysp_node> {
    let mut v = Vec::new();
    let mut current = first;
    while let Some(n) = reference(current) {
        v.push(current);
        current = n.next.cast_const();
        if v.len() > 1_000_000 {
            break;
        }
    }
    v
}

/// Ce qu'un module (ou sous-module) parsé donne à copier.
struct ModuleView {
    imports: *const ffi::lysp_import,
    includes: *const ffi::lysp_include,
    extensions: *const ffi::lysp_ext,
    groupings: *const ffi::lysp_node,
    lists: [*const ffi::lysp_node; 4],
    name: String,
    path_prefix: String,
}

impl ModuleView {
    fn from_module(p: &ffi::lysp_module, name: String, path_prefix: String) -> ModuleView {
        ModuleView {
            imports: p.imports.cast_const(),
            includes: p.includes.cast_const(),
            extensions: p.extensions.cast_const(),
            groupings: p.groupings.cast::<ffi::lysp_node>().cast_const(),
            lists: [
                p.data.cast_const(),
                p.augments.cast::<ffi::lysp_node>().cast_const(),
                p.rpcs.cast::<ffi::lysp_node>().cast_const(),
                p.notifs.cast::<ffi::lysp_node>().cast_const(),
            ],
            name,
            path_prefix,
        }
    }

    fn from_sub_module(p: &ffi::lysp_submodule) -> ModuleView {
        ModuleView {
            imports: p.imports.cast_const(),
            includes: p.includes.cast_const(),
            extensions: p.extensions.cast_const(),
            groupings: p.groupings.cast::<ffi::lysp_node>().cast_const(),
            lists: [
                p.data.cast_const(),
                p.augments.cast::<ffi::lysp_node>().cast_const(),
                p.rpcs.cast::<ffi::lysp_node>().cast_const(),
                p.notifs.cast::<ffi::lysp_node>().cast_const(),
            ],
            name: chain(p.name),
            path_prefix: chain(p.prefix),
        }
    }
}

/// Profondeur maximale des sous-instructions d'une instance d'extension copiées.
const STMT_DEPTH: usize = 64;

/// Copie de l'arbre parsé de tous les modules du contexte.
struct Copier {
    tree: RawTree,
    depth: usize,
    visits: HashSet<usize>,
}

impl Copier {
    /// Sous-instructions génériques d'une instance d'extension.
    fn copy_statements(
        first: *const ffi::lysp_stmt,
        module: usize,
        depth: usize,
    ) -> Vec<RawInstruction> {
        let mut v = Vec::new();
        let mut current = first;
        while let Some(s) = reference(current) {
            if depth < STMT_DEPTH {
                v.push(RawInstruction {
                    word: chain(s.stmt),
                    argument: chain_opt(s.arg),
                    module,
                    children: Copier::copy_statements(s.child.cast_const(), module, depth + 1),
                });
            }
            current = s.next.cast_const();
        }
        v
    }

    /// Instances d'extension d'un tableau `lysp_ext_instance`, écrites dans le module `module`.
    /// Les sous-instructions d'une instance sont les instances imbriquées (libyang les range à
    /// part, dans `exts`) puis les instructions génériques (`child`) ; l'ordre entre ces deux
    /// familles n'est pas conservé, seul l'ordre à l'intérieur de chacune l'est.
    fn copy_extensions(
        tab: *const ffi::lysp_ext_instance,
        module: usize,
        depth: usize,
    ) -> Vec<RawInstruction> {
        if depth >= STMT_DEPTH {
            return Vec::new();
        }
        slice(tab)
            .iter()
            .map(|e| {
                let mut children = Copier::copy_extensions(e.exts.cast_const(), module, depth + 1);
                children.extend(Copier::copy_statements(e.child.cast_const(), module, 0));
                RawInstruction {
                    word: chain(e.name),
                    argument: chain_opt(e.argument),
                    module,
                    children,
                }
            })
            .collect()
    }

    /// Les listes d'enfants de l'énoncé `p` selon son genre.
    fn lists_of(p: *const ffi::lysp_node, nodetype: u32) -> NodeLists {
        let mut r = NodeLists {
            groupings: ptr::null(),
            lists: Vec::new(),
            isolated: Vec::new(),
        };
        match nodetype {
            ffi::LYS_CONTAINER => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_container>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.lists = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_LIST => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_list>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.lists = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_GROUPING => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_grp>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.lists = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_CHOICE => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_choice>()) {
                    r.lists = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_CASE => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_case>()) {
                    r.lists = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_AUGMENT => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_augment>()) {
                    r.lists = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_NOTIF => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_notif>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.lists = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_INPUT | ffi::LYS_OUTPUT => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_action_inout>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.lists = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_RPC | ffi::LYS_ACTION => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_action>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.isolated = vec![
                        ptr::from_ref(&c.input).cast::<ffi::lysp_node>(),
                        ptr::from_ref(&c.output).cast::<ffi::lysp_node>(),
                    ];
                }
            }
            ffi::LYS_USES => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_uses>()) {
                    r.lists = vec![c.augments.cast::<ffi::lysp_node>().cast_const()];
                }
            }
            _ => {}
        }
        r
    }

    /// Copie l'énoncé `p` et tout ce qu'il contient.
    fn copy_node(&mut self, p: *const ffi::lysp_node, parent: Option<usize>, module: usize) {
        if self.depth >= MAX_DEPTH {
            return;
        }
        let Some(base) = reference(p) else { return };
        let nodetype = u32::from(base.nodetype);
        let kind = match nodetype {
            ffi::LYS_GROUPING => RawKind::Grouping,
            ffi::LYS_USES => RawKind::Uses,
            ffi::LYS_AUGMENT => RawKind::Augment,
            _ => RawKind::Other,
        };
        let lists = Copier::lists_of(p, nodetype);
        let groupings = chain_up_parse(lists.groupings);
        let refines: Vec<(String, Vec<RawInstruction>)> = if nodetype == ffi::LYS_USES {
            reference(p.cast::<ffi::lysp_node_uses>()).map_or_else(Vec::new, |u| {
                slice(u.refines.cast_const())
                    .iter()
                    .map(|r| {
                        (
                            chain(r.nodeid),
                            Copier::copy_extensions(r.exts.cast_const(), module, 0),
                        )
                    })
                    .collect()
            })
        } else {
            Vec::new()
        };
        let key = p as usize;
        self.tree.add_node(
            key,
            RawNode {
                kind,
                // Le nom ne sert que pour résoudre un `uses` ou retrouver un `augment`.
                name: if kind == RawKind::Other {
                    String::new()
                } else {
                    chain(base.name)
                },
                parent,
                module,
                groupings: groupings.iter().map(|&g| g as usize).collect(),
                exts: Copier::copy_extensions(base.exts.cast_const(), module, 0),
                refines,
            },
        );
        self.depth += 1;
        for g in groupings {
            self.copy_node(g, Some(key), module);
        }
        for list in lists.lists {
            for n in chain_up_parse(list) {
                self.copy_node(n, Some(key), module);
            }
        }
        for n in lists.isolated {
            self.copy_node(n, Some(key), module);
        }
        self.depth -= 1;
    }

    /// Copie un module (ou sous-module) et ses sous-modules.
    fn copy_module(&mut self, key: usize, principal: usize, view: &ModuleView, ns: &str) {
        if !self.visits.insert(key) {
            return;
        }
        let imports: Vec<(String, usize)> = slice(view.imports)
            .iter()
            .filter_map(|i| {
                let m = reference(i.module.cast_const())?;
                Some((chain(i.prefix), m.parsed as usize))
            })
            .collect();
        let mut included: Vec<usize> = Vec::new();
        let mut sub_modules: Vec<(usize, ModuleView)> = Vec::new();
        for inc in slice(view.includes) {
            if let Some(sm) = reference(inc.submodule.cast_const()) {
                let k = inc.submodule as usize;
                included.push(k);
                sub_modules.push((k, ModuleView::from_sub_module(sm)));
            }
        }
        let groupings = chain_up_parse(view.groupings);
        self.tree.add_module(
            key,
            RawModule {
                name: view.name.clone(),
                path_prefix: view.path_prefix.clone(),
                namespace: ns.to_owned(),
                principal,
                imports,
                included,
                extensions: slice(view.extensions)
                    .iter()
                    .map(|e| (chain(e.name), chain_opt(e.argname)))
                    .collect(),
                groupings: groupings.iter().map(|&g| g as usize).collect(),
            },
        );
        for g in groupings {
            self.copy_node(g, None, key);
        }
        for list in view.lists {
            for n in chain_up_parse(list) {
                self.copy_node(n, None, key);
            }
        }
        for (k, sub) in &sub_modules {
            self.copy_module(*k, principal, sub, ns);
        }
    }
}

/// Copie l'arbre parsé de tous les modules du contexte (modules internes de libyang compris).
fn copy_of_tree(ctx: *const ffi::ly_ctx) -> RawTree {
    let mut copy_writer = Copier {
        tree: RawTree::default(),
        depth: 0,
        visits: HashSet::new(),
    };
    for m in all_modules(ctx) {
        let Some(module) = reference(m) else { continue };
        let Some(parse) = reference(module.parsed.cast_const()) else {
            continue;
        };
        let key = module.parsed as usize;
        let view = ModuleView::from_module(parse, chain(module.name), chain(module.prefix));
        copy_writer.copy_module(key, key, &view, &chain(module.ns));
    }
    copy_writer.tree.finish();
    copy_writer.tree
}

/// Instances d'extension venues d'un `augment`, lues sur le nœud compilé.
fn augments_compiled(n: &ffi::lysc_node) -> Vec<CompiledExtension> {
    slice(n.exts.cast_const())
        .iter()
        .filter(|e| e.parent_stmt == ffi::ly_stmt::LY_STMT_AUGMENT)
        .filter_map(|e| {
            let def = reference(e.def.cast_const())?;
            let definer = reference(def.module.cast_const())?;
            let writer = reference(e.module.cast_const())?;
            Some(CompiledExtension {
                module_write: chain(writer.name),
                module: chain(definer.name),
                name: chain(def.name),
                namespace: chain(definer.ns),
                argument: chain_opt(e.argument),
            })
        })
        .collect()
}

// --- Contrôle de forme --------------------------------------------------------------------------

/// Textes d'après la demande : textes fournis au constructeur, puis fichiers des chemins de recherche.
struct DiskSource<'a> {
    texts: &'a [ModuleText],
    paths: &'a [std::path::PathBuf],
    /// Fichiers `.yang` des chemins de recherche : `(name, révision, path)`, listés une seule fois.
    files: std::cell::OnceCell<Vec<(String, Option<String>, std::path::PathBuf)>>,
}

impl DiskSource<'_> {
    fn list_entries(&self) -> Vec<(String, Option<String>, std::path::PathBuf)> {
        let mut v = Vec::new();
        for folder in self.paths {
            let Ok(list) = std::fs::read_dir(folder) else {
                continue;
            };
            for entry in list.flatten() {
                let file = entry.file_name().to_string_lossy().into_owned();
                let Some(base) = file.strip_suffix(".yang") else {
                    continue;
                };
                let (name, revision) = match base.split_once('@') {
                    Some((n, r)) => (n.to_owned(), Some(r.to_owned())),
                    None => (base.to_owned(), None),
                };
                v.push((name, revision, entry.path()));
            }
        }
        v
    }
}

impl TextSource for DiskSource<'_> {
    fn text(&self, name: &str, revision: Option<&str>) -> Option<String> {
        let provided = self
            .texts
            .iter()
            .filter(|e| {
                e.name == name
                    && e.format == FormatSource::Yang
                    && (revision.is_none() || e.revision.as_deref() == revision)
            })
            .max_by(|a, b| a.revision.cmp(&b.revision));
        if let Some(t) = provided {
            return Some(t.text.clone());
        }
        let files = self.files.get_or_init(|| self.list_entries());
        let best = files
            .iter()
            .filter(|(n, r, _)| {
                n == name && (r.is_none() || revision.is_none() || r.as_deref() == revision)
            })
            .max_by(|a, b| a.1.cmp(&b.1));
        best.and_then(|(_, _, path)| std::fs::read_to_string(path).ok())
    }
}

/// Contrôle de forme des extensions, sur le texte de l'auteur : les textes des modules demandés et
/// de leurs imports sont relus (textes fournis, puis chemins de recherche). libyang ne donne ni le
/// sous-module ni l'instance entière dans ses messages, et il laisse passer un argument en trop ;
/// ce contrôle rend `InvalidExtension` après un chargement réussi comme après un échec de
/// libyang (il passe alors avant `Compilation`). `None` si rien n'est trouvé.
fn control_extensions(b: &ContextBuilder) -> Option<YangError> {
    let source = DiskSource {
        texts: b.texts(),
        paths: b.paths(),
        files: std::cell::OnceCell::new(),
    };
    let roots: Vec<(String, Option<String>)> = b
        .requests()
        .iter()
        .map(|d| (d.name.clone(), d.revision.clone()))
        .collect();
    check(&source, &roots, true)
}

// ---------------------------------------------------------------------------------------------
// Extraction : nœuds et types
// ---------------------------------------------------------------------------------------------

/// Genre YANG du nœud compilé.
fn node_kind(n: &ffi::lysc_node) -> Option<NodeKind> {
    let flags = u32::from(n.flags);
    Some(match u32::from(n.nodetype) {
        ffi::LYS_CONTAINER => NodeKind::Container {
            presence: flags & ffi::LYS_PRESENCE != 0,
        },
        ffi::LYS_LEAF => NodeKind::Leaf,
        ffi::LYS_LEAFLIST => NodeKind::LeavesList,
        ffi::LYS_LIST => NodeKind::List,
        ffi::LYS_CHOICE => NodeKind::Choice,
        ffi::LYS_CASE => NodeKind::Case,
        ffi::LYS_ANYDATA => NodeKind::Anydata,
        ffi::LYS_ANYXML => NodeKind::Anyxml,
        ffi::LYS_RPC => NodeKind::Rpc,
        ffi::LYS_ACTION => NodeKind::Action,
        ffi::LYS_NOTIF => NodeKind::Notification,
        ffi::LYS_INPUT => NodeKind::Entry,
        ffi::LYS_OUTPUT => NodeKind::Output,
        _ => return None,
    })
}

fn type_kind(base: &ffi::lysc_type) -> Option<TypeKind> {
    use ffi::LY_DATA_TYPE as T;
    Some(match base.basetype {
        T::LY_TYPE_INT8 => TypeKind::Int8,
        T::LY_TYPE_INT16 => TypeKind::Int16,
        T::LY_TYPE_INT32 => TypeKind::Int32,
        T::LY_TYPE_INT64 => TypeKind::Int64,
        T::LY_TYPE_UINT8 => TypeKind::Uint8,
        T::LY_TYPE_UINT16 => TypeKind::Uint16,
        T::LY_TYPE_UINT32 => TypeKind::Uint32,
        T::LY_TYPE_UINT64 => TypeKind::Uint64,
        T::LY_TYPE_STRING => TypeKind::Chain,
        T::LY_TYPE_BOOL => TypeKind::Boolean,
        T::LY_TYPE_ENUM => TypeKind::Enumeration,
        T::LY_TYPE_BITS => TypeKind::Bits,
        T::LY_TYPE_BINARY => TypeKind::Binary,
        T::LY_TYPE_LEAFREF => TypeKind::Leafref,
        T::LY_TYPE_IDENT => TypeKind::Identityref,
        T::LY_TYPE_EMPTY => TypeKind::Empty,
        T::LY_TYPE_UNION => TypeKind::Union,
        T::LY_TYPE_INST => TypeKind::InstanceIdentifier,
        T::LY_TYPE_DEC64 => {
            let dec = reference(ptr::from_ref(base).cast::<ffi::lysc_type_dec>())?;
            TypeKind::Decimal64 {
                digits: dec.fraction_digits,
            }
        }
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Expressions du modèle (`must`, `when`, `unique`, préfixes) : copiées pendant l'extraction
// ---------------------------------------------------------------------------------------------

/// Module d'écriture d'une expression et table `(préfixed, module)` de ce module.
///
/// libyang ne garde, dans le tableau `prefixes` d'une expression, que le module d'écriture (entrée
/// sans préfixe, toujours la première) et les préfixes **utilisés**. La table rendue ajoute le
/// préfixe propre du module et tous ses `import` (sous-modules compris), puis les préfixes utilisés
/// qui manquent. `fallback` sert de module d'écriture si libyang n'en donne pas.
fn table_prefixes(
    prefixes: *const ffi::lysc_prefix,
    fallback: &str,
) -> (String, Vec<(String, String)>) {
    let entries = slice(prefixes);
    let module = entries
        .iter()
        .find(|e| e.prefix.is_null())
        .and_then(|e| reference(e.mod_));
    let mut table: Vec<(String, String)> = Vec::new();
    // Les préfixes résolus par libyang d'abord : ils sont justes, sous-modules compris.
    for e in entries {
        if let (Some(path_prefix), Some(m)) = (chain_opt(e.prefix), reference(e.mod_)) {
            table.push((path_prefix, chain(m.name)));
        }
    }
    if let Some(m) = module {
        let mut others = vec![(chain(m.prefix), chain(m.name))];
        if let Some(p) = reference(m.parsed) {
            let mut imports: Vec<&ffi::lysp_import> = slice(p.imports).iter().collect();
            for inc in slice(p.includes) {
                if let Some(sm) = reference(inc.submodule) {
                    imports.extend(slice(sm.imports));
                }
            }
            for i in imports {
                if let Some(im) = reference(i.module) {
                    others.push((chain(i.prefix), chain(im.name)));
                }
            }
        }
        // Un préfixe déjà connu garde son module : la déduplication se fait sur le nom.
        for (path_prefix, name) in others {
            if !table.iter().any(|(p, _)| *p == path_prefix) {
                table.push((path_prefix, name));
            }
        }
    }
    let name = module.map_or_else(|| fallback.to_owned(), |m| chain(m.name));
    (name, table)
}

/// Copie une expression XPath de libyang (`cond`, `prefixes`) avec sa table de préfixes.
fn xpath_constraint(
    cond: *const ffi::lyxp_expr,
    prefixes: *const ffi::lysc_prefix,
    fallback: &str,
) -> XPathConstraint {
    let text = if cond.is_null() {
        String::new()
    } else {
        chain(call_expression(cond))
    };
    let (module_definition, prefixes) = table_prefixes(prefixes, fallback);
    XPathConstraint {
        text,
        prefixes,
        module_definition,
        error_message: None,
        application_label: None,
    }
}

/// Les `must` d'un nœud, dans l'ordre de déclaration (déviations comprises).
fn read_musts(n: *const ffi::lysc_node, fallback: &str) -> Vec<XPathConstraint> {
    slice(call_musts(n).cast_const())
        .iter()
        .map(|m| {
            let mut c = xpath_constraint(m.cond.cast_const(), m.prefixes.cast_const(), fallback);
            c.error_message = chain_opt(m.emsg);
            c.application_label = chain_opt(m.eapptag);
            c
        })
        .collect()
}

/// Nœud de données (`container`, `list`, `leaf`, `leaf-list`, `anydata`, `anyxml`).
fn is_data_document(n: &ffi::lysc_node) -> bool {
    node_kind(n).is_some_and(|g| {
        g.is_data_node() && !matches!(g, NodeKind::Rpc | NodeKind::Action)
    })
}

/// Nœuds de données de premier niveau portés par `n` : lui-même, ou, pour un `choice` / `case`,
/// ceux de ses cas (ordre de déclaration). `remains` borne l'imbrication.
fn data_top_level(n: *const ffi::lysc_node, remains: usize, output: &mut Vec<usize>) {
    let Some(r) = reference(n) else { return };
    if is_data_document(r) {
        output.push(n as usize);
    } else if remains > 0 && matches!(u32::from(r.nodetype), ffi::LYS_CHOICE | ffi::LYS_CASE) {
        for c in chain_up(call_children(n)) {
            data_top_level(c, remains - 1, output);
        }
    }
}

/// Premier nœud de la liste chaînée qui contient `n` (le `prev` du premier pointe sur le dernier,
/// dont `next` est nul).
fn first_sibling(n: *const ffi::lysc_node) -> *const ffi::lysc_node {
    let mut current = n;
    while let Some(r) = reference(current) {
        match reference(r.prev) {
            Some(previous) if !previous.next.is_null() => current = r.prev.cast_const(),
            _ => break,
        }
    }
    current
}

/// Chemin relatif de `leaf` sous `list` : noms des nœuds de données séparés par `/`, sans
/// préfixe, sans `choice` ni `case` (l'arbre de données n'en a pas).
fn relative_path(leaf: *const ffi::lysc_node, list: *const ffi::lysc_node) -> String {
    let mut names = Vec::new();
    let mut current = leaf;
    for _ in 0..MAX_DEPTH {
        if current == list {
            break;
        }
        let Some(n) = reference(current) else { break };
        if is_data_document(n) {
            names.push(chain(n.name));
        }
        current = n.parent.cast_const();
    }
    names.reverse();
    names.join("/")
}

/// Les clauses `unique` d'une liste, lues sur les feuilles **compilées** (les déviations sont déjà
/// appliquées ; le texte parsé que libyang garde est celui d'avant elles). Chaque chemin est rendu
/// sous la forme de [`relative_path`], donc sans préfixe.
fn read_unique(list: *const ffi::lysc_node) -> Vec<Vec<String>> {
    let Some(l) = reference(list.cast::<ffi::lysc_node_list>()) else {
        return Vec::new();
    };
    slice(l.uniques.cast_const())
        .iter()
        .map(|&clause| {
            slice(clause.cast_const())
                .iter()
                .map(|&f| relative_path(f.cast::<ffi::lysc_node>().cast_const(), list))
                .collect()
        })
        .collect()
}

fn identity_of(i: &ffi::lysc_ident) -> Identity {
    let module = reference(i.module).map_or_else(String::new, |m| chain(m.name));
    Identity::new_value(&module, &chain(i.name))
}

/// Plages `(min, max)` entières d'une restriction `range` / `length` compilée.
fn whole_ranges(range: *const ffi::lysc_range, signed: bool) -> Vec<Range> {
    let Some(r) = reference(range) else {
        return Vec::new();
    };
    slice(r.parts)
        .iter()
        .map(|p| {
            if signed {
                let (min, max) = bound_signed(p);
                Range::integers(i128::from(min), i128::from(max))
            } else {
                let (min, max) = bound_unsigned(p);
                Range::integers(i128::from(min), i128::from(max))
            }
        })
        .collect()
}

fn decimal_ranges(range: *const ffi::lysc_range, digits: u8) -> Vec<Range> {
    let Some(r) = reference(range) else {
        return Vec::new();
    };
    slice(r.parts)
        .iter()
        .map(|p| {
            let (min, max) = bound_signed(p);
            Range {
                min: Bound::Decimal {
                    mantissa: min,
                    digits,
                },
                max: Bound::Decimal {
                    mantissa: max,
                    digits,
                },
            }
        })
        .collect()
}

/// Un enfant à ordonner : pointeur, groupe (0 : module du parent), nom de groupe, genre de liste
/// (0 données, 1 actions, 2 notifications) et rang d'origine.
#[derive(Clone)]
struct Child {
    pointer: *const ffi::lysc_node,
    group: (u8, String),
    list: u8,
    origin: usize,
}

struct Extractor {
    ctx: *const ffi::ly_ctx,
    /// Arbre parsé copié (instances d'extension).
    tree: RawTree,
    /// Instances d'extension `(rank, instances)` des seuls nœuds qui en portent, par rang croissant.
    extensions: Vec<(u32, Box<[UsageExtension]>)>,
    /// Chaîne des nœuds compilés, de la racine au nœud en cours.
    stack: Vec<CompiledFrame>,
    nodes: Vec<NodeData>,
    types: Vec<TypeData>,
    types_by_ptr: HashMap<usize, u32>,
    node_by_ptr: HashMap<usize, u32>,
    /// `(nœud, target du leafref)` à résoudre à la fin.
    targets: Vec<(u32, usize)>,
    /// `(choice, case by défaut)` à résoudre à la fin.
    case_default: Vec<(u32, usize)>,
    /// `(nœud, rank du when, nœuds de données additionés)` à résoudre à la fin.
    added_items: Vec<(u32, usize, Vec<usize>)>,
    /// Nœuds de données ajoutés par un `when` partagé, calculés une fois par `when`.
    added_by_when: HashMap<usize, Vec<usize>>,
    /// Profondeur courante de nœuds et de types imbriqués.
    node_depth: usize,
    type_depth: usize,
    /// Première erreur de profondeur rencontrée.
    error: Option<YangError>,
}

/// Imbrication maximale acceptée (nœuds de schéma, types de membres d'union ou de leafref).
const MAX_DEPTH: usize = 256;

impl Extractor {
    fn new(ctx: *const ffi::ly_ctx, tree: RawTree) -> Extractor {
        Extractor {
            ctx,
            tree,
            stack: Vec::new(),
            extensions: Vec::new(),
            nodes: Vec::new(),
            types: Vec::new(),
            types_by_ptr: HashMap::new(),
            node_by_ptr: HashMap::new(),
            targets: Vec::new(),
            case_default: Vec::new(),
            added_items: Vec::new(),
            added_by_when: HashMap::new(),
            node_depth: 0,
            type_depth: 0,
            error: None,
        }
    }

    /// Identités des modules listés et leurs dérivées directes.
    fn identities(&self, lists: &HashSet<&str>) -> BTreeMap<Identity, Vec<Identity>> {
        let mut table: BTreeMap<Identity, Vec<Identity>> = BTreeMap::new();
        for m in all_modules(self.ctx) {
            let Some(module) = reference(m) else { continue };
            if !lists.contains(chain(module.name).as_str()) {
                continue;
            }
            for i in slice(module.identities) {
                let direct: Vec<Identity> = slice(i.derived)
                    .iter()
                    .filter_map(|&d| reference(d).map(identity_of))
                    .collect();
                table.insert(identity_of(i), direct);
            }
        }
        table
    }

    fn resolve_references(&mut self) {
        for (node, target) in std::mem::take(&mut self.targets) {
            let found = self.node_by_ptr.get(&target).copied();
            self.nodes[node as usize].leafref_target = found;
        }
        for (choice, case) in std::mem::take(&mut self.case_default) {
            let found = self.node_by_ptr.get(&case).copied();
            self.nodes[choice as usize].case_default = found;
        }
        for (node, rank, pointers) in std::mem::take(&mut self.added_items) {
            let mut ranks: Vec<u32> = pointers
                .iter()
                .filter_map(|p| self.node_by_ptr.get(p).copied())
                .collect();
            ranks.sort_unstable();
            ranks.dedup();
            if let Some(w) = self
                .nodes
                .get_mut(node as usize)
                .and_then(|n| n.whens.get_mut(rank))
            {
                w.added_items = ranks;
            }
        }
    }

    /// Enfants d'un nœud dans l'ordre canonique (voir `schema.rs`) : groupes, puis données,
    /// actions et notifications ; clés de liste remises à leur place dans le texte.
    fn ordered_children(
        &self,
        p: *const ffi::lysc_node,
        n: &ffi::lysc_node,
    ) -> Vec<*const ffi::lysc_node> {
        let nodetype = u32::from(n.nodetype);
        if nodetype == ffi::LYS_RPC || nodetype == ffi::LYS_ACTION {
            let Some(action) = reference(p.cast::<ffi::lysc_node_action>()) else {
                return Vec::new();
            };
            let mut v = Vec::new();
            for inout in [&action.input, &action.output] {
                let node = ptr::from_ref(inout).cast::<ffi::lysc_node>();
                let has_children = !call_children(node).is_null();
                let a_must = !call_musts(node).is_null();
                if has_children || a_must {
                    v.push(node);
                }
            }
            return v;
        }
        let module_parent = reference(n.module).map_or_else(String::new, |m| chain(m.name));
        let mut children: Vec<Child> = Vec::new();
        let lists = [
            (0u8, chain_up(call_children(p))),
            (1, chain_up(call_actions(p).cast())),
            (2, chain_up(call_notifications(p).cast())),
        ];
        for (list, nodes) in lists {
            for ptr_c in nodes {
                let origin = children.len();
                if let Some(c) = reference(ptr_c) {
                    children.push(self.child(ptr_c, c, &module_parent, list, origin));
                }
            }
        }
        children
            .sort_by(|a, b| (&a.group, a.list, a.origin).cmp(&(&b.group, b.list, b.origin)));
        if nodetype == ffi::LYS_LIST {
            Self::restore_keys(p, &mut children);
        }
        children.into_iter().map(|e| e.pointer).collect()
    }

    fn child(
        &self,
        p: *const ffi::lysc_node,
        c: &ffi::lysc_node,
        module_parent: &str,
        list: u8,
        origin: usize,
    ) -> Child {
        let module = reference(c.module).map_or_else(String::new, |m| chain(m.name));
        let group = if module == module_parent {
            (0, String::new())
        } else {
            (1, module)
        };
        Child {
            pointer: p,
            group,
            list,
            origin,
        }
    }

    /// libyang range les clés d'une liste en tête ; le contrat veut l'ordre du texte. Chaque clé
    /// retrouve sa place d'après la position de son nœud parsé parmi les enfants parsés de la
    /// liste. Rien n'est changé si une position manque.
    fn restore_keys(list: *const ffi::lysc_node, children: &mut [Child]) {
        let Some(l) = reference(list) else { return };
        let Some(pl) = reference(l.priv_.cast::<ffi::lysp_node>()) else {
            return;
        };
        if pl.nodetype != l.nodetype {
            return;
        }
        let Some(pliste) = reference(l.priv_.cast::<ffi::lysp_node_list>()) else {
            return;
        };
        let mut positions: HashMap<usize, usize> = HashMap::new();
        let mut current = pliste.child.cast_const();
        while let Some(c) = reference(current) {
            positions.insert(current as usize, positions.len());
            current = c.next.cast_const();
        }
        let position = |e: &Child| -> Option<usize> {
            let n = reference(e.pointer)?;
            positions.get(&(n.priv_ as usize)).copied()
        };
        let is_key = |e: &Child| {
            reference(e.pointer).is_some_and(|n| {
                u32::from(n.nodetype) == ffi::LYS_LEAF && u32::from(n.flags) & ffi::LYS_KEY != 0
            })
        };
        // Emplacements des enfants de données du groupe du module.
        let locations: Vec<usize> = (0..children.len())
            .filter(|&i| children[i].group.0 == 0 && children[i].list == 0)
            .collect();
        let mut keys: Vec<(usize, usize)> = Vec::new();
        let mut others: Vec<usize> = Vec::new();
        for &i in &locations {
            if is_key(&children[i]) {
                match position(&children[i]) {
                    Some(pos) => keys.push((pos, i)),
                    None => return,
                }
            } else {
                others.push(i);
            }
        }
        keys.sort_unstable();
        let mut order: Vec<usize> = others;
        for (pos, i) in keys {
            let place = order
                .iter()
                .position(|&o| position(&children[o]).is_some_and(|po| po > pos))
                .unwrap_or(order.len());
            order.insert(place, i);
        }
        let new_entries: Vec<Child> = order.iter().map(|&i| children[i].clone()).collect();
        for (&location, e) in locations.iter().zip(new_entries) {
            children[location] = e;
        }
    }

    /// Ajoute le nœud `p` et son sous-arbre (parcours préfixe : le rang est l'indice).
    fn add(&mut self, p: *const ffi::lysc_node, parent: Option<u32>) -> Option<u32> {
        if self.node_depth >= MAX_DEPTH {
            if self.error.is_none() {
                let module = reference(p)
                    .and_then(|n| reference(n.module))
                    .map_or_else(String::new, |m| chain(m.name));
                self.error = Some(YangError::Compilation {
                    module,
                    path: reference(p).map(|n| chain(n.name)),
                    message: format!(
                        "imbrication de nœuds de schéma supérieure à {MAX_DEPTH} niveaux"
                    ),
                });
            }
            return None;
        }
        self.node_depth += 1;
        let stack_size = self.stack.len();
        let r = self.add_internal(p, parent);
        self.stack.truncate(stack_size);
        self.node_depth -= 1;
        r
    }

    fn add_internal(&mut self, p: *const ffi::lysc_node, parent: Option<u32>) -> Option<u32> {
        let n = reference(p)?;
        let kind = node_kind(n)?;
        let nodetype = u32::from(n.nodetype);
        let flags = u32::from(n.flags);
        let module = reference(n.module);
        let is_leaf = nodetype == ffi::LYS_LEAF || nodetype == ffi::LYS_LEAFLIST;
        let key = nodetype == ffi::LYS_LEAF && flags & ffi::LYS_KEY != 0;
        let mut data = NodeData {
            name: chain(n.name),
            module: module.map_or_else(String::new, |m| chain(m.name)),
            ns: module.map_or_else(String::new, |m| chain(m.ns)),
            kind,
            config: flags & ffi::LYS_CONFIG_W != 0,
            key,
            parent,
            children: Vec::new(),
            keys: Vec::new(),
            ordered: (nodetype == ffi::LYS_LIST || nodetype == ffi::LYS_LEAFLIST)
                && flags & ffi::LYS_ORDBY_USER != 0,
            mandatory: matches!(
                nodetype,
                ffi::LYS_LEAF | ffi::LYS_CHOICE | ffi::LYS_ANYDATA | ffi::LYS_ANYXML
            ) && flags & ffi::LYS_MAND_TRUE != 0
                && !key,
            min: 0,
            max: None,
            defaults: Vec::new(),
            case_default: None,
            musts: read_musts(p, &module.map_or_else(String::new, |m| chain(m.name))),
            whens: Vec::new(),
            uniques: if nodetype == ffi::LYS_LIST {
                read_unique(p)
            } else {
                Vec::new()
            },
            type_: None,
            leafref_target: None,
            path: String::new(),
            description: chain_opt(n.dsc),
        };
        let (whens, added_items) = self.read_whens(p);
        data.whens = whens;
        self.stack.push(CompiledFrame {
            key: n.priv_ as usize,
            name: chain(n.name),
            implicit: nodetype == ffi::LYS_CASE && n.priv_.is_null(),
        });
        let extensions =
            self.tree
                .node_extensions(&self.stack, &data.module, &augments_compiled(n));
        let mut keys_ptr: Vec<usize> = Vec::new();
        match nodetype {
            ffi::LYS_LIST => {
                if let Some(l) = reference(p.cast::<ffi::lysc_node_list>()) {
                    data.min = l.min;
                    data.max = Some(l.max).filter(|&m| m != u32::MAX);
                }
                for c in chain_up(call_children(p)) {
                    let is_key = reference(c).is_some_and(|x| {
                        u32::from(x.nodetype) == ffi::LYS_LEAF
                            && u32::from(x.flags) & ffi::LYS_KEY != 0
                    });
                    if is_key {
                        keys_ptr.push(c as usize);
                    }
                }
            }
            ffi::LYS_LEAF => {
                if let Some(f) = reference(p.cast::<ffi::lysc_node_leaf>()) {
                    if !f.dflt.is_null() {
                        data
                            .defaults
                            .push(chain(canonical_call(self.ctx, f.dflt)));
                    }
                    data.type_ =
                        Some(self.type_idx(f.type_, self.type_parse(n), &data.module));
                }
            }
            ffi::LYS_LEAFLIST => {
                if let Some(f) = reference(p.cast::<ffi::lysc_node_leaflist>()) {
                    data.min = f.min;
                    data.max = Some(f.max).filter(|&m| m != u32::MAX);
                    for &d in slice(f.dflts) {
                        data.defaults.push(chain(canonical_call(self.ctx, d)));
                    }
                    data.type_ =
                        Some(self.type_idx(f.type_, self.type_parse(n), &data.module));
                }
            }
            _ => {}
        }
        let idx = u32::try_from(self.nodes.len()).ok()?;
        self.nodes.push(data);
        if !extensions.is_empty() {
            self.extensions.push((idx, extensions.into_boxed_slice()));
        }
        self.node_by_ptr.insert(p as usize, idx);
        for (rank, pointers) in added_items.into_iter().enumerate() {
            self.added_items.push((idx, rank, pointers));
        }
        if is_leaf {
            let target = call_leafref_target(p);
            if !target.is_null() {
                self.targets.push((idx, target as usize));
            }
        }
        if nodetype == ffi::LYS_CHOICE
            && let Some(c) = reference(p.cast::<ffi::lysc_node_choice>())
            && !c.dflt.is_null()
        {
            self.case_default.push((idx, c.dflt as usize));
        }
        let mut children = Vec::new();
        for e in self.ordered_children(p, n) {
            if let Some(i) = self.add(e, Some(idx)) {
                children.push(i);
            }
        }
        let keys: Vec<u32> = keys_ptr
            .iter()
            .filter_map(|c| self.node_by_ptr.get(c).copied())
            .collect();
        let d = &mut self.nodes[idx as usize];
        d.children = children;
        d.keys = keys;
        Some(idx)
    }

    /// Les `when` qui s'appliquent à `p` : le sien, puis ceux de ses ancêtres `choice` / `case`
    /// (jamais ceux d'un autre ancêtre). Avec, pour chacun, les nœuds de données ajoutés par
    /// l'énoncé (vides quand le `when` est écrit sur `p` lui-même).
    fn read_whens(&mut self, p: *const ffi::lysc_node) -> (Vec<WhenData>, Vec<Vec<usize>>) {
        let mut sources = vec![p];
        let mut current = p;
        while let Some(n) = reference(current) {
            let Some(parent) = reference(n.parent) else {
                break;
            };
            if !matches!(u32::from(parent.nodetype), ffi::LYS_CHOICE | ffi::LYS_CASE)
                || sources.len() > MAX_DEPTH
            {
                break;
            }
            current = n.parent.cast_const();
            sources.push(current);
        }
        let mut whens = Vec::new();
        let mut lists = Vec::new();
        for (k, &source) in sources.iter().enumerate() {
            let fallback = reference(source)
                .and_then(|n| reference(n.module))
                .map_or_else(String::new, |m| chain(m.name));
            for &w in slice(call_when(source).cast_const()) {
                let Some(r) = reference(w) else { continue };
                let own = k == 0 && ptr::eq(r.context.cast_const(), p);
                let added_items = if own {
                    Vec::new()
                } else {
                    self.added_nodes(w, source)
                };
                whens.push(WhenData {
                    constraint: xpath_constraint(r.cond, r.prefixes, &fallback),
                    parent_context: !own,
                    added_items: Vec::new(),
                });
                lists.push(added_items);
            }
        }
        (whens, lists)
    }

    /// Nœuds de données de premier niveau que le `when` partagé `w` (porté par `source`) ajoute :
    /// ceux de tous les frères de `source` qui portent le même `when`.
    fn added_nodes(
        &mut self,
        w: *const ffi::lysc_when,
        source: *const ffi::lysc_node,
    ) -> Vec<usize> {
        if let Some(already) = self.added_by_when.get(&(w as usize)) {
            return already.clone();
        }
        let mut v = Vec::new();
        for sibling in chain_up(first_sibling(source)) {
            let listener = slice(call_when(sibling).cast_const())
                .iter()
                .any(|&x| ptr::eq(x.cast_const(), w));
            if listener {
                data_top_level(sibling, MAX_DEPTH, &mut v);
            }
        }
        self.added_by_when.insert(w as usize, v.clone());
        v
    }

    /// Type écrit dans le texte (nœud parsé) d'une feuille, si le pointeur parsé est cohérent.
    fn type_parse(&self, n: &ffi::lysc_node) -> *const ffi::lysp_type {
        let Some(pn) = reference(n.priv_.cast::<ffi::lysp_node>()) else {
            return ptr::null();
        };
        if pn.nodetype != n.nodetype {
            return ptr::null();
        }
        match u32::from(n.nodetype) {
            ffi::LYS_LEAF => reference(n.priv_.cast::<ffi::lysp_node_leaf>())
                .map_or(ptr::null(), |f| ptr::from_ref(&f.type_)),
            ffi::LYS_LEAFLIST => reference(n.priv_.cast::<ffi::lysp_node_leaflist>())
                .map_or(ptr::null(), |f| ptr::from_ref(&f.type_)),
            _ => ptr::null(),
        }
    }

    /// Nom `module:typedef` du type, d'après le type parsé (préfixe résolu par les imports).
    fn typedef_name(
        simple: Option<String>,
        parse: *const ffi::lysp_type,
        module_node: &str,
    ) -> Option<String> {
        let simple = simple?;
        let module = reference(parse)
            .and_then(|point| {
                let written = chain(point.name);
                let (path_prefix, local) = match written.split_once(':') {
                    Some((p, l)) => (Some(p.to_owned()), l.to_owned()),
                    None => (None, written),
                };
                if local != simple {
                    return None;
                }
                let pmod = reference(point.pmod)?;
                let own = reference(pmod.mod_)?;
                match path_prefix {
                    None => Some(chain(own.name)),
                    Some(p) if p == chain(own.prefix) => Some(chain(own.name)),
                    Some(p) => slice(pmod.imports)
                        .iter()
                        .find(|i| chain(i.prefix) == p)
                        .map(|i| {
                            reference(i.module).map_or_else(|| chain(i.name), |m| chain(m.name))
                        }),
                }
            })
            .unwrap_or_else(|| module_node.to_owned());
        Some(format!("{module}:{simple}"))
    }

    /// Rang du type compilé `t` (créé au besoin).
    fn type_idx(
        &mut self,
        t: *const ffi::lysc_type,
        parse: *const ffi::lysp_type,
        module_node: &str,
    ) -> u32 {
        if self.type_depth >= MAX_DEPTH {
            if self.error.is_none() {
                self.error = Some(YangError::Compilation {
                    module: module_node.to_owned(),
                    path: None,
                    message: format!("imbrication de types supérieure à {MAX_DEPTH} niveaux"),
                });
            }
            return 0;
        }
        self.type_depth += 1;
        let r = self.internal_type_idx(t, parse, module_node);
        self.type_depth -= 1;
        r
    }

    fn internal_type_idx(
        &mut self,
        t: *const ffi::lysc_type,
        parse: *const ffi::lysp_type,
        module_node: &str,
    ) -> u32 {
        if let Some(&i) = self.types_by_ptr.get(&(t as usize)) {
            return i;
        }
        let idx = u32::try_from(self.types.len()).unwrap_or(u32::MAX);
        self.types.push(TypeData {
            kind: TypeKind::Chain,
            typedef: None,
            ranges: Vec::new(),
            lengths: Vec::new(),
            patterns: Vec::new(),
            token_patterns: 0,
            enums: Vec::new(),
            bits: Vec::new(),
            members: Vec::new(),
            leafref_path: None,
            leafref_context: None,
            real: None,
            bases: Vec::new(),
            requires_instance: false,
        });
        self.types_by_ptr.insert(t as usize, idx);
        let Some(base) = reference(t) else { return idx };
        let Some(kind) = type_kind(base) else {
            return idx;
        };
        let mut dt = TypeData {
            kind,
            typedef: Self::typedef_name(chain_opt(base.name), parse, module_node),
            ranges: Vec::new(),
            lengths: Vec::new(),
            patterns: Vec::new(),
            token_patterns: 0,
            enums: Vec::new(),
            bits: Vec::new(),
            members: Vec::new(),
            leafref_path: None,
            leafref_context: None,
            real: None,
            bases: Vec::new(),
            requires_instance: false,
        };
        let raw = ptr::from_ref(base);
        match kind {
            TypeKind::Int8 | TypeKind::Int16 | TypeKind::Int32 | TypeKind::Int64 => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_num>()) {
                    dt.ranges = whole_ranges(x.range, true);
                }
            }
            TypeKind::Uint8 | TypeKind::Uint16 | TypeKind::Uint32 | TypeKind::Uint64 => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_num>()) {
                    dt.ranges = whole_ranges(x.range, false);
                }
            }
            TypeKind::Decimal64 { digits } => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_dec>()) {
                    dt.ranges = decimal_ranges(x.range, digits);
                }
            }
            TypeKind::Chain => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_str>()) {
                    dt.lengths = whole_ranges(x.length, false);
                    let patterns = slice(x.patterns);
                    for &m in patterns {
                        if let Some(mc) = reference(m) {
                            dt.patterns.push(Pattern {
                                expression: chain(mc.expr),
                                inverse: mc.inverted() != 0,
                            });
                        }
                    }
                    if !patterns.is_empty() {
                        dt.token_patterns = x.patterns as usize;
                    }
                }
            }
            TypeKind::Binary => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_bin>()) {
                    dt.lengths = whole_ranges(x.length, false);
                }
            }
            TypeKind::Enumeration => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_enum>()) {
                    dt.enums = slice(x.enums)
                        .iter()
                        .map(|e| (chain(e.name), value_enum(e)))
                        .collect();
                }
            }
            TypeKind::Bits => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_bits>()) {
                    let mut bits: Vec<(String, u32)> = slice(x.bits)
                        .iter()
                        .map(|e| (chain(e.name), position_bit(e)))
                        .collect();
                    bits.sort_by_key(|(_, position)| *position);
                    dt.bits = bits;
                }
            }
            TypeKind::Leafref => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_leafref>()) {
                    dt.leafref_path = chain_opt(call_expression(x.path.cast_const()));
                    dt.leafref_context =
                        Some(table_prefixes(x.prefixes.cast_const(), module_node));
                    dt.requires_instance = x.require_instance != 0;
                    if !x.realtype.is_null() {
                        dt.real = Some(self.type_idx(x.realtype, ptr::null(), module_node));
                    }
                }
            }
            TypeKind::Identityref => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_identityref>()) {
                    dt.bases = slice(x.bases)
                        .iter()
                        .filter_map(|&b| reference(b).map(identity_of))
                        .collect();
                }
            }
            TypeKind::InstanceIdentifier => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_instanceid>()) {
                    dt.requires_instance = x.require_instance != 0;
                }
            }
            TypeKind::Union => {
                if let Some(x) = reference(raw.cast::<ffi::lysc_type_union>()) {
                    let members = slice(x.types);
                    let parses = reference(parse).map_or(&[][..], |point| slice(point.types));
                    let corresponds = parses.len() == members.len();
                    for (i, &m) in members.iter().enumerate() {
                        let pm = if corresponds {
                            ptr::from_ref(&parses[i])
                        } else {
                            ptr::null()
                        };
                        let rank = self.type_idx(m, pm, module_node);
                        dt.members.push(rank);
                    }
                }
            }
            TypeKind::Boolean | TypeKind::Empty => {}
        }
        self.types[idx as usize] = dt;
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::{ContextBuilder, FormatSource};

    fn element(vecode: u32, message: &str, line: u64) -> ErrorItem {
        ErrorItem {
            vecode,
            message: message.to_owned(),
            path: String::new(),
            line,
        }
    }

    fn context<'a>(denial: &'a [(String, Option<String>)]) -> ErrorContext<'a> {
        ErrorContext {
            module: "demande",
            delivered: None,
            denial,
        }
    }

    #[test]
    fn quotes() {
        assert_eq!(between_quotes("a \"b\" c \"d\" e"), ["b", "d"]);
        assert!(between_quotes("rien").is_empty());
        assert_eq!(between_quotes("\"seul\""), ["seul"]);
    }

    #[test]
    fn module_missing_with_requested_revision() {
        let denial = vec![
            ("autre".to_owned(), None),
            ("t".to_owned(), Some("2024-01-10".to_owned())),
        ];
        let e = element(
            ffi::LY_VECODE::LYVE_REFERENCE,
            "Loading \"t\" module failed, not found.",
            0,
        );
        assert_eq!(
            translate(&[e], &context(&denial)),
            YangError::ModuleMissing {
                name: "t".to_owned(),
                revision: Some("2024-01-10".to_owned())
            }
        );
        let e = element(
            ffi::LY_VECODE::LYVE_REFERENCE,
            "Loading \"inconnu\" module failed, not found.",
            0,
        );
        assert_eq!(
            translate(&[e], &context(&denial)),
            YangError::ModuleMissing {
                name: "inconnu".to_owned(),
                revision: None
            }
        );
    }

    #[test]
    fn unknown_feature() {
        let e = element(0, "Feature \"f\" not found in module \"m\".", 0);
        assert_eq!(
            translate(&[e], &context(&[])),
            YangError::UnknownFeature {
                module: "m".to_owned(),
                name: "f".to_owned()
            }
        );
    }

    #[test]
    fn revision_in_conflict() {
        let e = element(
            0,
            "Module \"m@2023-01-01\" is already implemented in revision \"2024-02-01\".",
            0,
        );
        assert_eq!(
            translate(&[e], &context(&[])),
            YangError::RevisionConflict {
                name: "m".to_owned(),
                revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()]
            }
        );
    }

    #[test]
    fn sub_module_of_other_module() {
        let e = element(
            ffi::LY_VECODE::LYVE_SYNTAX_YANG,
            "Submodule \"belongs-to\" value \"t\" does not match its module name \"m\".",
            5,
        );
        match translate(&[e], &context(&[])) {
            YangError::Compilation { module, path, .. } => {
                assert_eq!(module, "demande");
                assert_eq!(path, None);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn syntax_and_compilation() {
        let e = element(ffi::LY_VECODE::LYVE_SYNTAX_YANG, "Invalid keyword.", 7);
        let generic = element(0, "Parsing module \"m\" failed.", 0);
        match translate(&[e.clone(), generic.clone()], &context(&[])) {
            YangError::Syntax {
                module,
                line,
                message,
            } => {
                assert_eq!(module, "demande");
                assert_eq!(line, Some(7));
                assert_eq!(message, "Invalid keyword.");
            }
            other => panic!("{other:?}"),
        }
        let c = ErrorContext {
            module: "demande",
            delivered: Some("importe"),
            denial: &[],
        };
        match translate(&[e], &c) {
            YangError::Syntax { module, .. } => assert_eq!(module, "importe"),
            other => panic!("{other:?}"),
        }
        let mut ref_err = element(ffi::LY_VECODE::LYVE_REFERENCE, "Target not found.", 0);
        ref_err.path = "/m:x".to_owned();
        match translate(&[ref_err, generic], &context(&[])) {
            YangError::Compilation {
                module,
                path,
                message,
            } => {
                assert_eq!(module, "demande");
                assert_eq!(path.as_deref(), Some("/m:x"));
                assert_eq!(message, "Target not found.");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            translate(&[], &context(&[])),
            YangError::Compilation { .. }
        ));
        // Une ligne 0 n'est pas une ligne.
        let e = element(ffi::LY_VECODE::LYVE_SYNTAX_YIN, "x", 0);
        assert!(matches!(
            translate(&[e], &context(&[])),
            YangError::Syntax { line: None, .. }
        ));
    }

    #[test]
    fn store_responds_to_correct_revision() {
        let texts = vec![
            ModuleText {
                name: "m".to_owned(),
                revision: Some("2023-01-01".to_owned()),
                text: "a".to_owned(),
                format: FormatSource::Yang,
            },
            ModuleText {
                name: "m".to_owned(),
                revision: Some("2024-01-01".to_owned()),
                text: "b".to_owned(),
                format: FormatSource::Yin,
            },
            ModuleText {
                name: "n".to_owned(),
                revision: None,
                text: "c".to_owned(),
                format: FormatSource::Yang,
            },
        ];
        let store = Store::since(&texts).unwrap();
        let read = |name: &str, rev: Option<&str>| {
            store
                .find_it(name, rev)
                .map(|e| e.text.to_str().unwrap().to_owned())
        };
        assert_eq!(read("m", None).as_deref(), Some("b"));
        assert_eq!(read("m", Some("2023-01-01")).as_deref(), Some("a"));
        assert_eq!(read("m", Some("1999-01-01")), None);
        assert_eq!(read("n", None).as_deref(), Some("c"));
        assert_eq!(read("absent", None), None);
        assert!(store.respond("m", None).is_some());
        assert_eq!(store.delivered.borrow().as_deref(), Some("m"));
        store.reset();
        assert_eq!(store.delivered.borrow().as_deref(), None);
        assert!(store.respond("absent", Some("2020-01-01")).is_none());
        assert_eq!(
            store.denial.borrow().as_slice(),
            [("absent".to_owned(), Some("2020-01-01".to_owned()))]
        );
        let (_, format) = store.respond("m", Some("2024-01-01")).unwrap();
        assert_eq!(format, ffi::LYS_INFORMAT::LYS_IN_YIN);
    }

    #[test]
    fn requested_features_per_case() {
        assert_eq!(requested_features(None), None);
        let empty = Functions::default();
        assert_eq!(requested_features(Some(&empty)), None);
        let all_of_them = Functions {
            all_of_them: true,
            names: vec!["a".to_owned()],
        };
        assert_eq!(requested_features(Some(&all_of_them)), Some(vec!["*"]));
        let names = Functions {
            all_of_them: false,
            names: vec!["a".to_owned(), "b".to_owned()],
        };
        assert_eq!(requested_features(Some(&names)), Some(vec!["a", "b"]));
    }

    #[test]
    fn list_features_terminated_by_null() {
        let l = FeatureList::new_value(&["a", "b"]).unwrap();
        assert_eq!(l.pointers.len(), 3);
        assert!(l.pointers[2].is_null());
        assert!(FeatureList::new_value(&["a\0b"]).is_err());
    }

    #[test]
    fn slice_and_reference_null() {
        let nothing: &[u8] = slice(ptr::null::<u8>());
        assert!(nothing.is_empty());
        assert!(reference(ptr::null::<u8>()).is_none());
        assert_eq!(chain(ptr::null()), "");
        assert_eq!(chain_opt(ptr::null()), None);
    }

    // -----------------------------------------------------------------------------------------
    // Tests de bout en bout sur des modules en ligne (libyang réel).
    // -----------------------------------------------------------------------------------------

    use crate::context::{YangContext, Identity};
    use crate::schema::{NodeKind, TypeKind, NodeSchema, Range};
    use std::sync::Arc;

    const RICH: &str = r#"
module m {
  yang-version 1.1;
  namespace "urn:m";
  prefix m;
  feature f1;
  identity base-id;
  identity d1 { base base-id; }
  identity d2 { base d1; }
  typedef dbl {
    type decimal64 { fraction-digits 3; range "-5.5..5.5"; }
    default "1.5";
  }
  container c {
    leaf-list ll {
      type uint8 { range "1..5|10"; }
      default 3;
      default 4;
      max-elements 7;
    }
    leaf-list mn { type string; min-elements 2; }
    leaf d { type dbl; }
    leaf b { type binary { length "1..4"; } }
    leaf s {
      type string {
        pattern '[a-z]+';
        pattern '.*x.*' { modifier invert-match; }
      }
    }
    leaf lr { type leafref { path "../ll"; } }
    leaf u {
      type union {
        type leafref { path "../s"; }
        type int16;
      }
    }
    leaf e { type enumeration { enum a { value 5; } enum b; enum c; } }
    leaf i { type instance-identifier { require-instance false; } }
    leaf ident { type identityref { base base-id; } }
    anyxml ax;
    anydata ad;
    list l {
      key "k2 k1";
      ordered-by user;
      max-elements 3;
      leaf k1 { type string; }
      leaf other { type string; }
      leaf k2 { type string; }
    }
    choice ch {
      default short;
      leaf short { type string; }
      case alt { leaf a1 { type string; } }
    }
    notification n { leaf x { type string; } }
    action act {
      input { leaf i { type string; } }
      output { leaf o { type string; } }
    }
    leaf mand { type string; mandatory true; }
    leaf cond { when "../mand = 'x'"; type string; }
  }
  notification top-n;
  rpc r;
  rpc r2 { input { leaf a { type string; } } }
}
"#;

    fn compile_text(text: &str) -> YangContext {
        ContextBuilder::new()
            .add_module_text(text, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap()
    }

    fn node<'c>(ctx: &'c YangContext, path: &str) -> NodeSchema<'c> {
        ctx.node(path).unwrap()
    }

    fn names(v: &[NodeSchema<'_>]) -> Vec<String> {
        v.iter().map(|n| n.name().to_owned()).collect()
    }

    fn browse<'c>(n: NodeSchema<'c>, v: &mut Vec<NodeSchema<'c>>) {
        v.push(n);
        for e in n.children() {
            browse(e, v);
        }
    }

    #[test]
    fn schema_rich_numbers_and_defaults() {
        let ctx = compile_text(RICH);
        let ll = node(&ctx, "/m:c/ll");
        assert_eq!(ll.kind(), NodeKind::LeavesList);
        assert_eq!(ll.defaults(), ["3", "4"]);
        assert_eq!(ll.min_elements(), 0);
        assert_eq!(node(&ctx, "/m:c/mn").min_elements(), 2);
        assert_eq!(node(&ctx, "/m:c/mn").max_elements(), None);
        assert_eq!(ll.max_elements(), Some(7));
        assert!(!ll.ordered_by_user());
        let t = ll.leaf_type().unwrap();
        assert_eq!(t.kind(), TypeKind::Uint8);
        assert_eq!(t.ranges(), [Range::integers(1, 5), Range::integers(10, 10)]);
        let d = node(&ctx, "/m:c/d");
        assert_eq!(d.defaults(), ["1.5"]);
        let td = d.leaf_type().unwrap();
        assert_eq!(td.kind(), TypeKind::Decimal64 { digits: 3 });
        assert_eq!(td.typedef_name().as_deref(), Some("m:dbl"));
        assert_eq!(
            td.ranges(),
            [Range {
                min: crate::schema::Bound::Decimal {
                    mantissa: -5500,
                    digits: 3
                },
                max: crate::schema::Bound::Decimal {
                    mantissa: 5500,
                    digits: 3
                },
            }]
        );
        assert_eq!(d.canonize("-5.500").unwrap().text, "-5.5");
        assert!(d.canonize("5.501").is_err());
        let b = node(&ctx, "/m:c/b").leaf_type().unwrap();
        assert_eq!(b.kind(), TypeKind::Binary);
        assert_eq!(b.lengths(), [Range::integers(1, 4)]);
        let e = node(&ctx, "/m:c/e").leaf_type().unwrap();
        assert_eq!(
            e.enumerations(),
            [
                ("a".to_owned(), 5),
                ("b".to_owned(), 6),
                ("c".to_owned(), 7)
            ]
        );
        let i = node(&ctx, "/m:c/i").leaf_type().unwrap();
        assert_eq!(i.kind(), TypeKind::InstanceIdentifier);
        assert!(!i.requires_instance());
        assert_eq!(node(&ctx, "/m:c/ax").kind(), NodeKind::Anyxml);
        assert_eq!(node(&ctx, "/m:c/ad").kind(), NodeKind::Anydata);
        assert!(node(&ctx, "/m:c/mand").mandatory());
        assert!(node(&ctx, "/m:c/cond").a_condition_when());
        assert!(!node(&ctx, "/m:c/mand").a_condition_when());
    }

    #[test]
    fn schema_rich_patterns_leafref_union() {
        let ctx = compile_text(RICH);
        let s = node(&ctx, "/m:c/s");
        let patterns = s.leaf_type().unwrap().patterns();
        assert_eq!(patterns.len(), 2);
        assert_eq!(patterns[0].expression, "[a-z]+");
        assert!(!patterns[0].inverse);
        assert_eq!(patterns[1].expression, ".*x.*");
        assert!(patterns[1].inverse);
        assert_eq!(s.canonize("abc").unwrap().text, "abc");
        assert!(s.canonize("axc").is_err(), "motif inversé");
        assert!(s.canonize("ABC").is_err(), "premier motif");
        assert!(s.canonize("").is_err());
        let lr = node(&ctx, "/m:c/lr");
        let t = lr.leaf_type().unwrap();
        assert_eq!(t.leafref_path().as_deref(), Some("../ll"));
        assert_eq!(t.leafref_target(), Some(node(&ctx, "/m:c/ll")));
        let v = lr.canonize("5").unwrap();
        assert_eq!((v.text.as_str(), v.kind), ("5", TypeKind::Uint8));
        assert!(lr.canonize("11").is_err());
        let u = node(&ctx, "/m:c/u");
        let v = u.canonize("abc").unwrap();
        assert_eq!(v.kind, TypeKind::Chain);
        assert_eq!(v.union_member, Some(0));
        let v = u.canonize("123").unwrap();
        assert_eq!(v.kind, TypeKind::Int16);
        assert_eq!(v.union_member, Some(1));
        let members = u.leaf_type().unwrap().union_members();
        assert_eq!(members.len(), 2);
        assert_eq!(members[0].kind(), TypeKind::Leafref);
        assert_eq!(members[0].leafref_target(), None);
        assert_ne!(members[0], members[1]);
        assert_eq!(members[1], u.leaf_type().unwrap().union_members()[1]);
        let ident = node(&ctx, "/m:c/ident");
        assert_eq!(ident.canonize("m:d2").unwrap().text, "m:d2");
        assert_eq!(ident.canonize("d1").unwrap().text, "m:d1");
        assert!(ident.canonize("m:base-id").is_err());
        assert!(ident.canonize("m:d1:x").is_err());
    }

    #[test]
    fn schema_rich_structure() {
        let ctx = compile_text(RICH);
        let l = node(&ctx, "/m:c/l");
        assert_eq!(names(&l.keys()), ["k2", "k1"]);
        assert_eq!(names(&l.children()), ["k1", "other", "k2"]);
        assert!(l.ordered_by_user());
        assert_eq!(l.max_elements(), Some(3));
        assert!(node(&ctx, "/m:c/l/k1").is_key());
        assert!(!node(&ctx, "/m:c/l/other").is_key());
        let c = node(&ctx, "/m:c");
        let cur_path = c.children().into_iter().find(|e| e.name() == "ch").unwrap();
        assert_eq!(cur_path.kind(), NodeKind::Choice);
        assert_eq!(cur_path.case_default_value().map(|x| x.name()), Some("short"));
        assert!(!cur_path.mandatory());
        assert_eq!(names(&cur_path.children()), ["short", "alt"]);
        let short = node(&ctx, "/m:c/short");
        assert_eq!(
            short.parent_choice().map(|(a, b)| (a.name(), b.name())),
            Some(("ch", "short"))
        );
        let n = node(&ctx, "/m:c/n");
        assert_eq!(n.kind(), NodeKind::Notification);
        assert!(!n.is_config());
        assert_eq!(n.parent_data(), Some(c));
        assert_eq!(names(&n.children()), ["x"]);
        let act = node(&ctx, "/m:c/act");
        assert_eq!(act.kind(), NodeKind::Action);
        assert_eq!(names(&act.children()), ["input", "output"]);
        assert_eq!(
            node(&ctx, "/m:c/act/output/o").schema_path(),
            "/m:c/act/output/o"
        );
        // Actions et notifications viennent après les données.
        let children = names(&c.children());
        let pos = |name: &str| children.iter().position(|e| e == name).unwrap();
        assert!(pos("n") > pos("cond"));
        assert!(pos("act") > pos("cond"));
        assert!(pos("act") < pos("n"));
        // rpc sans entrée ni sortie, rpc avec entrée seule, notification de premier niveau.
        assert!(node(&ctx, "/m:r").children().is_empty());
        assert_eq!(node(&ctx, "/m:r").kind(), NodeKind::Rpc);
        assert_eq!(names(&node(&ctx, "/m:r2").children()), ["input"]);
        assert_eq!(node(&ctx, "/m:top-n").kind(), NodeKind::Notification);
        assert!(node(&ctx, "/m:top-n").children().is_empty());
        // Les racines ne contiennent ni rpc ni notification.
        let roots: Vec<String> = ctx.roots().iter().map(|r| r.schema_path()).collect();
        assert_eq!(roots, ["/m:c"]);
        // Les rpc de premier niveau sont listés à part (pas les notifications ni les actions).
        let rpcs: Vec<String> = ctx.rpcs().iter().map(|r| r.schema_path()).collect();
        assert_eq!(rpcs, ["/m:r", "/m:r2"]);
        // Rangs : parcours préfixe, données puis rpc puis notifications.
        let mut seen_items = Vec::new();
        for r in ctx.roots() {
            browse(r, &mut seen_items);
        }
        for name in ["/m:r", "/m:r2", "/m:top-n"] {
            browse(node(&ctx, name), &mut seen_items);
        }
        for (i, n) in seen_items.iter().enumerate() {
            assert_eq!(n.id().rank() as usize, i, "{}", n.schema_path());
            assert_eq!(ctx.node_by_id(n.id()), Some(*n));
        }
        let out = crate::context::SchemaNodeId::new(u32::try_from(seen_items.len()).unwrap() + 1);
        assert_eq!(ctx.node_by_id(out), None);
        // Identités.
        let base = Identity::new_value("m", "base-id");
        assert_eq!(ctx.identities_derived(&base).len(), 2);
    }

    #[test]
    fn reading_changes_nothing() {
        let ctx = compile_text(RICH);
        let prior = (ctx.modules(), ctx.fingerprint());
        for n in ["/m:c/s", "/m:c/lr", "/m:c/u", "/m:c/ident"] {
            let x = node(&ctx, n);
            let _ = x.canonize("abc");
            let _ = x.canonize("m:d1");
            let _ = x.leaf_type().map(|t| t.patterns());
        }
        assert!(ctx.node("/m:inconnu").is_err());
        assert_eq!((ctx.modules(), ctx.fingerprint()), prior);
    }

    #[test]
    fn extreme_values_without_panic() {
        let ctx = compile_text(RICH);
        let huge = "a".repeat(1024 * 1024 + 1);
        let limit = "é".repeat(100_000);
        let entries = [
            "",
            "\0",
            "a\0",
            "\u{1}",
            "é",
            "\u{10FFFF}",
            "  ",
            "-",
            "+",
            "0x",
            huge.as_str(),
            limit.as_str(),
        ];
        let mut all = Vec::new();
        for r in ctx.roots() {
            browse(r, &mut all);
        }
        for n in all {
            for e in entries {
                let _ = n.canonize(e);
            }
        }
        assert!(matches!(
            node(&ctx, "/m:c/s").canonize(&huge),
            Err(YangError::InvalidValue { .. })
        ));
    }

    #[test]
    fn patterns_in_parallel() {
        let ctx = Arc::new(compile_text(RICH));
        std::thread::scope(|s| {
            for thread in 0..8usize {
                let ctx = Arc::clone(&ctx);
                s.spawn(move || {
                    let n = ctx.node("/m:c/s").unwrap();
                    for i in 0..200usize {
                        let good = "abc".repeat(1 + (i + thread) % 5);
                        assert!(n.canonize(&good).is_ok());
                        assert!(n.canonize("ABC").is_err());
                        assert!(n.canonize("xx").is_err());
                    }
                });
            }
        });
    }

    #[test]
    fn features_on_module_implemented_by_reference() {
        let fa = "module fa { namespace \"urn:fa\"; prefix a; feature x; feature y;\n leaf lx { type string; }\n leaf ly { if-feature y; type string; } }";
        let fb = "module fb { namespace \"urn:fb\"; prefix b; import fa { prefix a; }\n leaf r { type leafref { path \"/a:lx\"; } } }";
        let base = || {
            ContextBuilder::new()
                .add_import_text(fa, FormatSource::Yang)
                .unwrap()
                .add_module_text(fb, FormatSource::Yang)
                .unwrap()
        };
        // fa est implémenté par la référence du leafref ; ses fonctionnalités s'activent.
        let ctx = base()
            .activate_features("fa", &["y"])
            .compile()
            .unwrap();
        let m = ctx.module("fa").unwrap();
        assert!(m.implemented);
        assert_eq!(m.active_features, ["y"]);
        assert!(ctx.node("/fa:ly").is_ok());
        // Nom inconnu.
        assert_eq!(
            base()
                .activate_features("fa", &["zz"])
                .compile()
                .err(),
            Some(YangError::UnknownFeature {
                module: "fa".to_owned(),
                name: "zz".to_owned()
            })
        );
        // Module absent.
        assert_eq!(
            base()
                .activate_features("absent", &["x"])
                .compile()
                .err(),
            Some(YangError::ModuleMissing {
                name: "absent".to_owned(),
                revision: None
            })
        );
        // Module seulement importé : rien ne le force à être implémenté.
        let only =
            "module fc { namespace \"urn:fc\"; prefix c; feature x; leaf l { type string; } }";
        let fd = "module fd { namespace \"urn:fd\"; prefix d; import fc { prefix c; } leaf l { type string; } }";
        let r = ContextBuilder::new()
            .add_import_text(only, FormatSource::Yang)
            .unwrap()
            .add_module_text(fd, FormatSource::Yang)
            .unwrap()
            .activate_features("fc", &["x"])
            .compile();
        assert!(matches!(r, Err(YangError::Compilation { .. })), "{r:?}");
        // Noms invalides.
        let r = base().activate_features("fa", &["a\0b"]).compile();
        assert!(matches!(r, Err(YangError::UnknownFeature { .. })));
        let r = base().activate_features("fa", &[""]).compile();
        assert!(matches!(r, Err(YangError::UnknownFeature { .. })));
        let r = base()
            .activate_features("1 mauvais", &["x"])
            .compile();
        assert!(matches!(r, Err(YangError::ModuleMissing { .. })));
    }

    #[test]
    fn import_and_submodule_from_texts() {
        let principal = "module p { namespace \"urn:p\"; prefix p;\n import t { prefix t; revision-date 2024-01-01; }\n include s;\n leaf f { type t:nom; } }";
        let t = "module t { namespace \"urn:t\"; prefix t; revision 2024-01-01; typedef nom { type string { length 1..3; } } }";
        let s = "submodule s { belongs-to p { prefix p; } leaf g { type string; } }";
        let ctx = ContextBuilder::new()
            .add_import_text(t, FormatSource::Yang)
            .unwrap()
            .add_import_text(s, FormatSource::Yang)
            .unwrap()
            .add_module_text(principal, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let names: Vec<String> = ctx.modules().into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["p", "t"]);
        assert!(!ctx.module("t").unwrap().implemented);
        assert_eq!(
            ctx.module("p").unwrap().sub_modules,
            [("s".to_owned(), None)]
        );
        let f = ctx.node("/p:f").unwrap();
        assert_eq!(
            f.leaf_type().unwrap().typedef_name().as_deref(),
            Some("t:nom")
        );
        assert!(ctx.node("/p:g").is_ok());
        assert_eq!(f.canonize("abc").unwrap().text, "abc");
        assert!(f.canonize("abcd").is_err());
    }

    #[test]
    fn module_yin_only() {
        let yin = "<module name=\"y\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n <namespace uri=\"urn:y\"/><prefix value=\"y\"/>\n <leaf name=\"f\"><type name=\"string\"/></leaf>\n</module>";
        let ctx = ContextBuilder::new()
            .add_module_text(yin, FormatSource::Yin)
            .unwrap()
            .compile()
            .unwrap();
        assert_eq!(ctx.module("y").unwrap().namespace, "urn:y");
        assert!(ctx.node("/y:f").is_ok());
    }

    #[test]
    fn internal_modules_listed_only_if_imported() {
        let without =
            compile_text("module a { namespace \"urn:a\"; prefix a; leaf f { type string; } }");
        let names: Vec<String> = without.modules().into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["a"]);
        let with = compile_text(
            "module a { namespace \"urn:a\"; prefix a; import ietf-yang-types { prefix y; } leaf f { type y:counter32; } }",
        );
        let names: Vec<String> = with.modules().into_iter().map(|m| m.name).collect();
        assert_eq!(names, ["a", "ietf-yang-types"]);
        assert_ne!(without.fingerprint(), with.fingerprint());
    }

    #[test]
    fn context_is_frozen_after_compile() {
        let folder =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contexte");
        let after = |c: ContextBuilder| {
            let ctx = c.compile().unwrap();
            ctx.binding().state()
        };
        let with_path = ContextBuilder::new()
            .search_path(&folder)
            .load_module("ex-reseau", None)
            .unwrap();
        let (options, paths, callback) = after(with_path);
        assert_eq!(paths, 0, "aucun chemin de recherche après compiler()");
        assert!(!callback, "aucun rappel d'import après compiler()");
        let expected = (ffi::LY_CTX_DISABLE_SEARCHDIRS
            | ffi::LY_CTX_DISABLE_SEARCHDIR_CWD
            | ffi::LY_CTX_NO_YANGLIBRARY
            | ffi::LY_CTX_SET_PRIV_PARSED) as u16;
        assert_eq!(options & expected, expected);
        let without_path = ContextBuilder::new()
            .add_module_text(RICH, FormatSource::Yang)
            .unwrap();
        let (options, paths, callback) = after(without_path);
        assert_eq!((paths, callback), (0, false));
        assert_eq!(options & expected, expected);
    }

    #[test]
    fn counter_libyang_arrays() {
        // Tableau synthétique : [compteur u64][éléments].
        let buffer: Vec<u64> = vec![3, 10, 20, 30];
        assert_eq!(slice(buffer[1..].as_ptr()), [10, 20, 30]);
        let empty: Vec<u64> = vec![0, 99];
        assert!(slice(empty[1..].as_ptr()).is_empty());
        // Tableau réel : trois identités compilées dans le module.
        let ctx = compile_text(
            "module ids { namespace \"urn:ids\"; prefix i; identity a; identity b; identity c; leaf f { type string; } }",
        );
        let mut found = false;
        for m in all_modules(ctx.binding().ctx) {
            let module = reference(m).unwrap();
            if chain(module.name) == "ids" {
                assert_eq!(slice(module.identities).len(), 3);
                found = true;
            }
        }
        assert!(found);
    }

    fn nested_module(name: &str, levels: usize) -> String {
        let mut text = format!("module {name} {{ namespace \"urn:{name}\"; prefix p;\n");
        for i in 0..levels {
            text.push_str(&format!("container c{i} {{\n"));
        }
        text.push_str("leaf f { type string; }\n");
        text.push_str(&"}".repeat(levels));
        text.push_str("\n}\n");
        text
    }

    #[test]
    fn nesting_too_deep_refused() {
        let text = nested_module("prof", MAX_DEPTH + 20);
        let r = ContextBuilder::new()
            .add_module_text(&text, FormatSource::Yang)
            .unwrap()
            .compile();
        match r {
            Err(YangError::Compilation {
                module, message, ..
            }) => {
                assert_eq!(module, "prof");
                assert!(message.contains("256"), "{message}");
            }
            other => panic!("{:?}", other.map(|_| ())),
        }
        // Juste sous la limite : accepté.
        let text = nested_module("prof2", MAX_DEPTH - 5);
        assert!(compile_text(&text).node("/prof2:c0").is_ok());
    }

    #[test]
    fn revision_already_implemented_by_libyang() {
        // `load_module` d'une autre révision que le texte implémenté : libyang tranche.
        let v1 = "module r { namespace \"urn:r\"; prefix r; revision 2023-01-01; leaf a { type string; } }";
        let v2 = "module r { namespace \"urn:r\"; prefix r; revision 2024-01-01; leaf a { type string; } }";
        let r = ContextBuilder::new()
            .add_import_text(v1, FormatSource::Yang)
            .unwrap()
            .add_module_text(v2, FormatSource::Yang)
            .unwrap()
            .load_module("r", Some("2023-01-01"))
            .unwrap()
            .compile();
        assert!(
            matches!(
                r,
                Err(YangError::RevisionConflict { .. }) | Err(YangError::Compilation { .. })
            ),
            "{r:?}"
        );
    }

    const MODEL_EXPR: &str = r#"
module e {
  yang-version 1.1;
  namespace "urn:e";
  prefix e;
  grouping g { leaf g1 { type string; } leaf g2 { type string; } }
  uses g { when "/e:racine > 0"; }
  leaf racine { type uint32; }
  list l {
    key k;
    leaf k { type string; }
    leaf a { type string; }
    leaf b { type string; }
    container c { leaf d { type string; } }
    unique "a b";
    unique "c/d";
  }
  rpc r {
    input { leaf x { type uint32; } must "x > 1" { error-app-tag "petit"; } }
  }
  leaf-list ll { type leafref { path "/e:racine"; } }
}
"#;

    const DEVIATION_UNIQUE: &str = r#"
module edev {
  yang-version 1.1;
  namespace "urn:edev";
  prefix ed;
  import e { prefix e; }
  deviation "/e:l" { deviate add { unique "b"; } }
}
"#;

    #[test]
    fn expressions_root_rpc_and_list_of_leaves() {
        let ctx = compile_text(MODEL_EXPR);
        // `when` d'un `uses` de premier niveau : le contexte est la racine, les deux feuilles sont
        // les nœuds ajoutés.
        let w = node(&ctx, "/e:g1").conditions_when();
        assert_eq!(w.len(), 1);
        assert!(w[0].parent_context);
        assert_eq!(w[0].added_nodes, ["/e:g1", "/e:g2"]);
        assert_eq!(w[0].constraint.module_definition, "e");
        assert_eq!(w[0].constraint.prefixes, [("e".to_owned(), "e".to_owned())]);
        assert!(node(&ctx, "/e:racine").conditions_when().is_empty());
        // `must` d'une entrée de `rpc` (le nœud `input` porte la contrainte).
        let entry = node(&ctx, "/e:r").children()[0];
        let m = entry.must_constraints();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].text, "x > 1");
        assert_eq!(m[0].application_label.as_deref(), Some("petit"));
        assert!(entry.children()[0].must_constraints().is_empty());
        // `leafref` d'une liste de feuilles.
        let t = node(&ctx, "/e:ll").leaf_type().unwrap();
        assert_eq!(t.leafref_context().map(|c| c.0), Some("e".to_owned()));
    }

    #[test]
    fn unique_written_and_unique_added_by_deviation() {
        let ctx = compile_text(MODEL_EXPR);
        assert_eq!(
            node(&ctx, "/e:l").clauses_unique(),
            [vec!["a".to_owned(), "b".to_owned()], vec!["c/d".to_owned()]]
        );
        let ctx = ContextBuilder::new()
            .add_module_text(MODEL_EXPR, FormatSource::Yang)
            .unwrap()
            .add_module_text(DEVIATION_UNIQUE, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        assert_eq!(
            node(&ctx, "/e:l").clauses_unique(),
            [
                vec!["a".to_owned(), "b".to_owned()],
                vec!["c/d".to_owned()],
                vec!["b".to_owned()]
            ]
        );
    }

    #[test]
    fn pattern_text_empty_null_and_limits() {
        let ctx = compile_text(MODEL_EXPR);
        assert_eq!(ctx.pattern_matches("a*", false, ""), Ok(true));
        assert_eq!(ctx.pattern_matches("a+", false, ""), Ok(false));
        assert_eq!(ctx.pattern_matches("a+", true, ""), Ok(true));
        assert!(ctx.pattern_matches("a", false, "a\0b").is_err());
        assert!(ctx.pattern_matches("a\0", false, "a").is_err());
        let e = ctx.pattern_matches("(", false, "a");
        assert!(matches!(e, Err(YangError::Libyang { .. })), "{e:?}");
        // Une erreur n'empêche pas l'appel suivant.
        assert_eq!(ctx.pattern_matches("[a-c]+", false, "abc"), Ok(true));
    }

    #[test]
    fn pattern_limited_pcre2_without_leak_nor_blocking() {
        let ctx = compile_text(MODEL_EXPR);
        let long = format!("{}b", "a".repeat(60));
        for _ in 0..3 {
            let e = ctx.pattern_matches("(.*a){25}", false, &long);
            assert!(matches!(e, Err(YangError::Libyang { .. })), "{e:?}");
            // L'appel suivant, correct, n'est pas gêné par l'erreur précédente.
            assert_eq!(ctx.pattern_matches("a+b", false, &long), Ok(true));
        }
    }

    #[test]
    fn unique_after_deviate_delete_through_choice() {
        let model = r#"
module u {
  yang-version 1.1;
  namespace "urn:u"; prefix u;
  list l {
    key k;
    leaf k { type string; }
    leaf a { type string; }
    leaf b { type string; }
    leaf c { type string; }
    leaf d { type string; }
    choice ch { case cs { leaf e { type string; } } }
    unique "a b";
    unique "c d";
    unique "ch/cs/e";
  }
}
"#;
        let deviation = r#"
module udev {
  yang-version 1.1;
  namespace "urn:udev"; prefix ud;
  import u { prefix u; }
  deviation "/u:l" { deviate delete { unique "a b"; } }
}
"#;
        let without = compile_text(model);
        assert_eq!(
            node(&without, "/u:l").clauses_unique(),
            [vec!["a", "b"], vec!["c", "d"], vec!["e"]]
        );
        let with = ContextBuilder::new()
            .add_module_text(model, FormatSource::Yang)
            .unwrap()
            .add_module_text(deviation, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        assert_eq!(
            node(&with, "/u:l").clauses_unique(),
            [vec!["c", "d"], vec!["e"]]
        );
    }

    #[test]
    fn prefix_of_submodule_for_another_module() {
        let other = "module aut { namespace \"urn:aut\"; prefix a; leaf v { type uint32; } }";
        let third = "module tie { namespace \"urn:tie\"; prefix t; leaf v { type uint32; } }";
        let sub = "submodule sub { belongs-to prin { prefix p; } import aut { prefix x; } \
                    leaf s { type uint32; must \"/x:v > 0\"; } }";
        let prin = "module prin { namespace \"urn:prin\"; prefix p; import tie { prefix x; } \
                    include sub; leaf m { type uint32; must \"/x:v > 0\"; } }";
        let ctx = ContextBuilder::new()
            .add_import_text(other, FormatSource::Yang)
            .unwrap()
            .add_import_text(third, FormatSource::Yang)
            .unwrap()
            .add_import_text(sub, FormatSource::Yang)
            .unwrap()
            .add_module_text(prin, FormatSource::Yang)
            .unwrap()
            .compile()
            .unwrap();
        let x_of = |path: &str| {
            let m = node(&ctx, path).must_constraints();
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].module_definition, "prin");
            let xs: Vec<&(String, String)> =
                m[0].prefixes.iter().filter(|(p, _)| p == "x").collect();
            assert_eq!(xs.len(), 1, "{:?}", m[0].prefixes);
            xs[0].1.clone()
        };
        assert_eq!(x_of("/prin:m"), "tie");
        // Écrit dans le sous-module : son `x` désigne `aut`, pas le `x` du module principal.
        assert_eq!(x_of("/prin:s"), "aut");
    }
}

#[cfg(test)]
mod tests_extensions {
    use super::*;
    use crate::context::{ContextBuilder, FormatSource};
    use crate::errors::ExtensionReason;

    fn folder(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nos-yang-wp310-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn provided(name: &str, revision: Option<&str>, text: &str, format: FormatSource) -> ModuleText {
        ModuleText {
            name: name.to_owned(),
            revision: revision.map(str::to_owned),
            text: text.to_owned(),
            format,
        }
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn source_disk_texts_provided_then_files() {
        let d = folder("source");
        for (file, content) in [
            ("m.yang", "sans-revision"),
            ("m@2020-01-01.yang", "rev-2020"),
            ("m@2021-06-01.yang", "rev-2021"),
            ("n@2020-01-01.yang", "n-2020"),
            ("lisez-moi.txt", "pas un module"),
        ] {
            std::fs::write(d.join(file), content).unwrap();
        }
        let texts = [
            provided("f", Some("2020-01-01"), "f-2020", FormatSource::Yang),
            provided("f", Some("2022-01-01"), "f-2022", FormatSource::Yang),
            provided("g", None, "<module/>", FormatSource::Yin),
        ];
        let paths = [d.clone(), d.join("absent")];
        let s = DiskSource {
            texts: &texts,
            paths: &paths,
            files: std::cell::OnceCell::new(),
        };
        // Textes fournis d'abord : la révision demandée, sinon la plus récente.
        assert_eq!(s.text("f", None).as_deref(), Some("f-2022"));
        assert_eq!(s.text("f", Some("2020-01-01")).as_deref(), Some("f-2020"));
        assert_eq!(s.text("f", Some("1999-01-01")), None);
        // Un texte YIN n'est pas du YANG : ignoré.
        assert_eq!(s.text("g", None), None);
        // Fichiers ensuite : la révision demandée, sinon la plus récente.
        assert_eq!(s.text("m", None).as_deref(), Some("rev-2021"));
        assert_eq!(
            s.text("m", Some("2020-01-01")).as_deref(),
            Some("rev-2020")
        );
        // Révision demandée absente : le fichier sans révision dans son nom la remplace.
        assert_eq!(
            s.text("m", Some("1999-01-01")).as_deref(),
            Some("sans-revision")
        );
        assert_eq!(s.text("n", Some("2020-01-01")).as_deref(), Some("n-2020"));
        assert_eq!(s.text("n", Some("1999-01-01")), None);
        assert_eq!(s.text("lisez-moi", None), None);
        assert_eq!(s.text("absent", None), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    const DEF: &str = "module d { namespace \"urn:d\"; prefix d; extension sans; }";

    fn compile(body: &str) -> Result<crate::context::YangContext, YangError> {
        let m = format!(
            "module m {{ namespace \"urn:m\"; prefix m; import d {{ prefix p; }} {body} }}"
        );
        ContextBuilder::new()
            .add_import_text(DEF, FormatSource::Yang)?
            .add_module_text(&m, FormatSource::Yang)?
            .compile()
    }

    // exigence: RFC7950-7.19-MUST-2
    #[test]
    fn extension_invalid_passes_before_compilation() {
        let compilation = "leaf l { type leafref { path \"/absent\"; } }";
        // Sans faute d'extension, l'erreur de compilation de libyang est rendue telle quelle.
        let e = compile(compilation).expect_err("compilation refusée");
        assert!(matches!(e, YangError::Compilation { .. }), "{e:?}");
        // Avec un argument en trop (que libyang accepte), `InvalidExtension` passe avant.
        let e = compile(&format!("container c {{ p:sans \"x\"; }} {compilation}"))
            .expect_err("erreur");
        assert!(
            matches!(
                &e,
                YangError::InvalidExtension { module, extension, reason, .. }
                    if module == "m" && extension == "p:sans"
                        && *reason == ExtensionReason::UnexpectedArgument
            ),
            "{e:?}"
        );
        // Une extension bien formée n'ajoute aucune erreur.
        assert!(compile("container c { p:sans; }").is_ok());
    }
}
