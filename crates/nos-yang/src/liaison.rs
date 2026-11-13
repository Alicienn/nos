//! Liaison avec libyang 3 : **seul fichier de la crate où `unsafe` est permis** (proposition WP101
//! §2 bis ; contrôlé par `outils/ci/surete_unsafe.py`, relecture dédiée et validation humaine).
//!
//! # Principe
//!
//! `compiler()` crée un contexte libyang, charge les modules demandés (textes fournis par un
//! rappel d'import, fichiers des chemins de recherche), puis **fige** le contexte : plus de
//! rappel, plus de chemin de recherche, option `LY_CTX_DISABLE_SEARCHDIRS`. Ensuite le schéma est
//! **copié** dans une arène de données Rust ([`crate::schema::Schema`]) : aucun pointeur libyang
//! n'est conservé hors de ce fichier, sauf l'adresse (opaque) des motifs compilés, utilisée pour
//! la seule vérification des `pattern` (PCRE2 de libyang).
//!
//! # Invariants communs (référencés par les commentaires `// SÛRETÉ :`)
//!
//! - **I-ctx** : tout pointeur C manipulé ici provient du contexte libyang détenu par une valeur
//!   [`Liaison`] encore vivante dans l'appelant ; le contexte n'est détruit que par `Drop`.
//! - **I-fige** : après [`figer`], aucun appel ne charge, ne parse, n'implémente ni ne modifie un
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

use crate::contexte::Identite;
use crate::contexte::{
    ConstructeurContexte, Demande, Fonctions, FormatSource, InfoModule, LONGUEUR_MAX_NOM,
    TexteModule, VersionYang, identifiant_valide,
};
use crate::erreurs::ErreurYang;
use crate::extensions::{
    ArbreBrut, CadreCompile, DefinitionExtension, ExtensionCompilee, GenreBrut, InstructionBrute,
    ModuleBrut, NoeudBrut, SourceTextes, UsageExtension, controler,
};
use crate::schema::{
    Borne, ContrainteXPath, DonneesNoeud, DonneesType, DonneesWhen, GenreNoeud, GenreType, Motif,
    Plage, Schema,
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
/// **Invariant d'appel** : `tableau` est nul ou le premier élément d'un `LY_ARRAY` du contexte
/// vivant (I-ctx) ; jamais un pointeur de tableau ordinaire. La tranche n'est pas gardée au-delà de
/// l'extraction.
fn tranche<'a, T>(tableau: *const T) -> &'a [T] {
    if tableau.is_null() {
        return &[];
    }
    // SÛRETÉ : un pointeur non nul de type LY_ARRAY est précédé d'un compteur u64 aligné alloué
    // avec le tableau (macros LY_ARRAY_COUNT de libyang) ; les `n` éléments qui suivent sont
    // initialisés et vivent autant que le contexte (I-ctx) sans être modifiés (I-fige).
    unsafe {
        let n = *(tableau.cast::<u64>()).sub(1);
        std::slice::from_raw_parts(tableau, usize::try_from(n).unwrap_or(0))
    }
}

/// Les nœuds d'une liste chaînée par `next` (premier nœud nul : liste vide).
fn chainer(premier: *const ffi::lysc_node) -> Vec<*const ffi::lysc_node> {
    let mut v = Vec::new();
    let mut courant = premier;
    while let Some(n) = reference(courant) {
        v.push(courant);
        courant = n.next.cast_const();
    }
    v
}

/// Copie une chaîne C (nulle : chaîne vide).
fn chaine(p: *const c_char) -> String {
    chaine_opt(p).unwrap_or_default()
}

/// Copie une chaîne C (nulle : `None`).
///
/// **Invariant d'appel** : `p` est nul ou une chaîne C terminée par NUL du contexte vivant (I-ctx).
fn chaine_opt(p: *const c_char) -> Option<String> {
    if p.is_null() {
        return None;
    }
    // SÛRETÉ : p est non nul et désigne une chaîne C terminée par NUL appartenant au dictionnaire
    // du contexte ou à une structure libyang vivante (I-ctx) ; elle est copiée tout de suite
    // (I-copie).
    let c = unsafe { CStr::from_ptr(p) };
    Some(c.to_string_lossy().into_owned())
}

fn appel_ctx_new(options: u16) -> Result<*mut ffi::ly_ctx, u32> {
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

fn appel_ctx_destroy(ctx: *mut ffi::ly_ctx) {
    // SÛRETÉ : appelé une seule fois, par `Drop` de `Liaison`, avec le pointeur obtenu de
    // `ly_ctx_new` ; plus aucun pointeur issu du contexte n'est utilisé après (I-ctx).
    unsafe { ffi::ly_ctx_destroy(ctx) }
}

fn appel_set_searchdir(ctx: *mut ffi::ly_ctx, chemin: &CStr) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx), `chemin` est une chaîne C valide pendant l'appel (libyang
    // copie le chemin). Appelé avant `figer` seulement (I-fige).
    unsafe { ffi::ly_ctx_set_searchdir(ctx, chemin.as_ptr()) }
}

fn appel_unset_searchdirs(ctx: *mut ffi::ly_ctx) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; un argument nul retire tous les chemins (documentation de
    // `ly_ctx_unset_searchdir`). Ne charge rien.
    unsafe { ffi::ly_ctx_unset_searchdir(ctx, ptr::null()) }
}

fn appel_set_options(ctx: *mut ffi::ly_ctx, options: u16) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; les options passées ne touchent ni PRIV_PARSED ni les
    // options d'implémentation, donc aucune recompilation n'est déclenchée.
    unsafe { ffi::ly_ctx_set_options(ctx, options) }
}

fn appel_set_rappel(ctx: *mut ffi::ly_ctx, rappel: ffi::ly_module_imp_clb, donnees: *mut c_void) {
    // SÛRETÉ : ctx est valide (I-ctx) ; `donnees` est nul ou pointe vers le `Magasin` qui vit
    // jusqu'au retrait du rappel (voir `compiler`), toujours fait avant sa destruction.
    unsafe { ffi::ly_ctx_set_module_imp_clb(ctx, rappel, donnees) }
}

fn appel_log_options() {
    // SÛRETÉ : ne fait que fixer l'option globale « mémoriser les erreurs, ne rien afficher » ;
    // appelé une seule fois par `Once`.
    unsafe { ffi::ly_log_options(ffi::LY_LOSTORE) };
}

fn appel_load_module(
    ctx: *mut ffi::ly_ctx,
    nom: &CStr,
    revision: Option<&CStr>,
    fonctionnalites: Option<&mut Vec<*const c_char>>,
) -> *mut ffi::lys_module {
    let rev = revision.map_or(ptr::null(), CStr::as_ptr);
    let feat = fonctionnalites.map_or(ptr::null_mut(), |v| v.as_mut_ptr());
    // SÛRETÉ : ctx est valide (I-ctx), `nom` et `revision` sont des chaînes C valides pendant
    // l'appel, `fonctionnalites` est nul ou un tableau de chaînes C terminé par un pointeur nul
    // (construit par l'appelant et vivant pendant l'appel). Appelé avant `figer` seulement.
    unsafe { ffi::ly_ctx_load_module(ctx, nom.as_ptr(), rev, feat) }
}

fn appel_set_implemented(m: *mut ffi::lys_module, fonctionnalites: &mut Vec<*const c_char>) -> u32 {
    // SÛRETÉ : m est un module du contexte vivant (I-ctx) ; le tableau de fonctionnalités est
    // terminé par un pointeur nul et vit pendant l'appel. Appelé avant `figer` seulement.
    unsafe { ffi::lys_set_implemented(m, fonctionnalites.as_mut_ptr()) }
}

fn appel_module_implemente(ctx: *const ffi::ly_ctx, nom: &CStr) -> *mut ffi::lys_module {
    // SÛRETÉ : ctx est valide (I-ctx), `nom` est une chaîne C valide ; lecture seule.
    unsafe { ffi::ly_ctx_get_module_implemented(ctx, nom.as_ptr()) }
}

fn appel_module_recent(ctx: *const ffi::ly_ctx, nom: &CStr) -> *mut ffi::lys_module {
    // SÛRETÉ : ctx est valide (I-ctx), `nom` est une chaîne C valide ; lecture seule.
    unsafe { ffi::ly_ctx_get_module_latest(ctx, nom.as_ptr()) }
}

fn appel_module_suivant(ctx: *const ffi::ly_ctx, index: &mut u32) -> *mut ffi::lys_module {
    // SÛRETÉ : ctx est valide (I-ctx), `index` est une variable locale valide ; lecture seule.
    unsafe { ffi::ly_ctx_get_module_iter(ctx, index) }
}

fn appel_modules_internes(ctx: *const ffi::ly_ctx) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; lecture seule.
    unsafe { ffi::ly_ctx_internal_modules_count(ctx) }
}

fn appel_err_first(ctx: *const ffi::ly_ctx) -> *const ffi::ly_err_item {
    // SÛRETÉ : ctx est valide (I-ctx) ; lit la liste d'erreurs du fil courant (I-fil).
    unsafe { ffi::ly_err_first(ctx) }
}

fn appel_err_clean(ctx: *mut ffi::ly_ctx) {
    // SÛRETÉ : ctx est valide (I-ctx) ; un second argument nul efface toutes les erreurs du fil
    // courant ; plus aucune référence vers ces erreurs n'existe (elles sont copiées, I-copie).
    unsafe { ffi::ly_err_clean(ctx, ptr::null_mut()) }
}

fn appel_enfants(n: *const ffi::lysc_node) -> *const ffi::lysc_node {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule.
    unsafe { ffi::lysc_node_child(n) }
}

fn appel_actions(n: *const ffi::lysc_node) -> *const ffi::lysc_node_action {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule, nul si le genre
    // n'a pas d'actions.
    unsafe { ffi::lysc_node_actions(n) }
}

fn appel_notifs(n: *const ffi::lysc_node) -> *const ffi::lysc_node_notif {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule, nul si le genre
    // n'a pas de notifications.
    unsafe { ffi::lysc_node_notifs(n) }
}

fn appel_when(n: *const ffi::lysc_node) -> *mut *mut ffi::lysc_when {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule.
    unsafe { ffi::lysc_node_when(n) }
}

fn appel_musts(n: *const ffi::lysc_node) -> *mut ffi::lysc_must {
    // SÛRETÉ : n est un nœud compilé du contexte vivant (I-ctx) ; lecture seule.
    unsafe { ffi::lysc_node_musts(n) }
}

fn appel_cible_leafref(n: *const ffi::lysc_node) -> *const ffi::lysc_node {
    // SÛRETÉ : n est une feuille compilée du contexte vivant (I-ctx) ; la fonction résout le
    // chemin du leafref dans le schéma déjà compilé sans charger de module (I-fige) ; elle ne
    // renvoie qu'un pointeur vers un nœud existant.
    unsafe { ffi::lysc_node_lref_target(n) }
}

fn appel_expression(e: *const ffi::lyxp_expr) -> *const c_char {
    // SÛRETÉ : e est l'expression d'un type leafref compilé du contexte vivant (I-ctx) ; la
    // chaîne renvoyée appartient à l'expression et est copiée tout de suite (I-copie).
    unsafe { ffi::lyxp_get_expr(e) }
}

fn appel_canonique(ctx: *const ffi::ly_ctx, v: *const ffi::lyd_value) -> *const c_char {
    // SÛRETÉ : ctx est valide (I-ctx), v est une valeur par défaut compilée du contexte vivant ;
    // la chaîne renvoyée appartient au dictionnaire du contexte et est copiée (I-copie).
    unsafe { ffi::lyd_value_get_canonical(ctx, v) }
}

fn appel_motif(
    ctx: *const ffi::ly_ctx,
    code: &mut *mut ffi::pcre2_code_8,
    texte: &CStr,
    longueur: u32,
) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx), `code` est le motif précompilé par libyang (non nul, vérifié
    // par l'appelant), `texte` est une chaîne C valide terminée par NUL de `longueur` octets ;
    // avec un motif précompilé libyang ne compile rien et n'écrit pas dans le schéma (I-fige).
    unsafe { ffi::ly_pattern_match(ctx, ptr::null(), texte.as_ptr(), longueur, code) }
}

fn appel_motif_compiler(
    ctx: *const ffi::ly_ctx,
    expression: &CStr,
    code: &mut *mut ffi::pcre2_code_8,
) -> u32 {
    // SÛRETÉ : ctx est valide (I-ctx) ; `expression` est une chaîne C valide terminée par NUL ;
    // `code` est une variable locale valide pour l'écriture. libyang la met à nul avant de
    // compiler et ne la remplit qu'en cas de succès : après une erreur il n'y a rien à libérer.
    // Rien n'est écrit dans le schéma (I-fige) ; le journal d'erreurs n'est touché que sous le
    // verrou de `Liaison` (I-fil).
    unsafe { ffi::ly_pattern_compile(ctx, expression.as_ptr(), code) }
}

fn appel_motif_liberer(code: *mut ffi::pcre2_code_8) {
    if code.is_null() {
        return;
    }
    // SÛRETÉ : `code` est non nul et vient de `ly_pattern_compile` appelé par cette crate ; il
    // n'appartient à aucun schéma, n'a pas déjà été libéré (l'appelant le libère une seule fois,
    // après le dernier usage) et personne d'autre ne le détient.
    unsafe { ffi::pcre2_code_free_8(code) }
}

// Lectures de champs d'unions C (les unions n'ont pas de lecture sûre).

fn borne_signee(partie: &ffi::lysc_range_lysc_range_part) -> (i64, i64) {
    // SÛRETÉ : pour les types signés (entiers signés, decimal64), libyang remplit les deux champs
    // `min_64` et `max_64` de l'union ; toute valeur de 64 bits est un `i64` valide.
    unsafe {
        (
            partie.__bindgen_anon_1.min_64,
            partie.__bindgen_anon_2.max_64,
        )
    }
}

fn borne_non_signee(partie: &ffi::lysc_range_lysc_range_part) -> (u64, u64) {
    // SÛRETÉ : pour les types non signés et les longueurs, libyang remplit `min_u64` et `max_u64` ;
    // toute valeur de 64 bits est un `u64` valide.
    unsafe {
        (
            partie.__bindgen_anon_1.min_u64,
            partie.__bindgen_anon_2.max_u64,
        )
    }
}

fn valeur_enum(item: &ffi::lysc_type_bitenum_item) -> i32 {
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
const OPTIONS_CONTEXTE: u16 = (ffi::LY_CTX_DISABLE_SEARCHDIR_CWD
    | ffi::LY_CTX_NO_YANGLIBRARY
    | ffi::LY_CTX_SET_PRIV_PARSED) as u16;

/// Propriétaire du contexte libyang. `Drop` le détruit.
pub(crate) struct Liaison {
    ctx: *mut ffi::ly_ctx,
    /// Sérialise les vérifications de motifs (I-ctx).
    verrou: Mutex<()>,
}

// SÛRETÉ : `Liaison` ne contient qu'un pointeur vers le contexte, détruit seulement par `Drop`.
// Après `compiler()` le contexte est figé (I-fige) : on n'y lit que le schéma compilé (avec
// `yang3::Context`, `Send + Sync` côté yang3, le même argument vaut) ; l'unique appel libyang qui
// reste possible, `ly_pattern_match`, est sérialisé par `verrou`.
unsafe impl Send for Liaison {}

// SÛRETÉ : voir ci-dessus ; les accès partagés après `compiler()` sont en lecture seule ou
// sérialisés par `verrou`.
unsafe impl Sync for Liaison {}

impl Drop for Liaison {
    fn drop(&mut self) {
        appel_ctx_destroy(self.ctx);
    }
}

impl Liaison {
    fn nouvelle() -> Result<Liaison, ErreurYang> {
        static JOURNAL: Once = Once::new();
        JOURNAL.call_once(appel_log_options);
        match appel_ctx_new(OPTIONS_CONTEXTE) {
            Ok(ctx) => Ok(Liaison {
                ctx,
                verrou: Mutex::new(()),
            }),
            Err(code) => Err(ErreurYang::Libyang {
                message: format!("création du contexte impossible (code {code})"),
            }),
        }
    }

    /// Vérifie `texte` contre les motifs compilés à l'adresse `jeton` (tableau de motifs d'un type
    /// `string`). `motifs` donne le texte des expressions, dans le même ordre.
    ///
    /// **Le `jeton` vient du `Schema` (`DonneesType::jeton_motifs`) du même `ContexteYang` que cette
    /// `Liaison`** : il n'est valable que tant que ce contexte vit, et ne doit jamais provenir d'un
    /// autre contexte ni d'une valeur fabriquée.
    pub(crate) fn verifier_motifs(
        &self,
        jeton: usize,
        motifs: &[Motif],
        texte: &str,
    ) -> Result<(), String> {
        let c = CString::new(texte).map_err(|_| "la valeur contient un NUL".to_owned())?;
        let longueur =
            u32::try_from(texte.len()).map_err(|_| "la valeur est trop longue".to_owned())?;
        let garde = self
            .verrou
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let tableau = tranche::<*mut ffi::lysc_pattern>(jeton as *const *mut ffi::lysc_pattern);
        for (i, &p) in tableau.iter().enumerate() {
            let Some(motif) = reference(p) else {
                return Err("motif compilé absent".to_owned());
            };
            if motif.code.is_null() {
                return Err("motif non compilé".to_owned());
            }
            let expression = motifs
                .get(i)
                .map_or(String::new(), |m| m.expression.clone());
            let inverse = motif.inverted() != 0;
            let mut code = motif.code;
            let r = appel_motif(self.ctx, &mut code, &c, longueur);
            let correspond = r == ffi::LY_ERR::LY_SUCCESS;
            let refuse = r == ffi::LY_ERR::LY_ENOT;
            if !correspond && !refuse {
                // libyang a pu journaliser une erreur : on l'efface (sous le verrou) pour ne pas
                // la laisser s'accumuler dans le contexte partagé.
                appel_err_clean(self.ctx);
                return Err(format!(
                    "évaluation du motif « {expression} » impossible (limite de PCRE2 atteinte, code {r})"
                ));
            }
            if correspond && inverse {
                return Err(format!(
                    "la valeur correspond au motif inversé « {expression} »"
                ));
            }
            if refuse && !inverse {
                return Err(format!(
                    "la valeur ne respecte pas le motif « {expression} »"
                ));
            }
        }
        drop(garde);
        Ok(())
    }
}

impl Liaison {
    /// `texte` correspond-il en entier à l'expression régulière XSD `expression` ? libyang ancre
    /// le motif aux deux bouts. Une expression invalide, un NUL ou une limite de PCRE2 donnent une
    /// erreur typée.
    pub(crate) fn motif_correspond(
        &self,
        expression: &str,
        texte: &str,
    ) -> Result<bool, ErreurYang> {
        let invalide = |raison: String| ErreurYang::Libyang {
            message: format!("motif « {expression} » inutilisable : {raison}"),
        };
        let e = CString::new(expression).map_err(|_| invalide("NUL dans le motif".to_owned()))?;
        let t = CString::new(texte).map_err(|_| invalide("NUL dans la valeur".to_owned()))?;
        let longueur =
            u32::try_from(texte.len()).map_err(|_| invalide("valeur trop longue".to_owned()))?;
        let _garde = self
            .verrou
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // Le journal d'erreurs est vidé d'abord : celle qu'on lit ensuite est bien la nôtre.
        appel_err_clean(self.ctx);
        let mut code: *mut ffi::pcre2_code_8 = ptr::null_mut();
        let r = appel_motif_compiler(self.ctx, &e, &mut code);
        let r = if r == ffi::LY_ERR::LY_SUCCESS {
            // Motif précompilé : libyang ne le libère pas, même en cas d'erreur de PCRE2.
            let resultat = appel_motif(self.ctx, &mut code, &t, longueur);
            appel_motif_liberer(code);
            resultat
        } else {
            r
        };
        if r == ffi::LY_ERR::LY_SUCCESS {
            return Ok(true);
        }
        if r == ffi::LY_ERR::LY_ENOT {
            return Ok(false);
        }
        let message = lire_erreurs(self.ctx)
            .into_iter()
            .last()
            .map_or_else(|| format!("code {r}"), |x| x.message);
        Err(invalide(message))
    }
}

#[cfg(test)]
impl Liaison {
    /// État du contexte : `(options, nombre de chemins de recherche, rappel d'import présent)`.
    pub(crate) fn etat(&self) -> (u16, usize, bool) {
        // SÛRETÉ : ctx est valide (I-ctx) ; lectures seules des options, de la liste des chemins
        // (tableau terminé par un pointeur nul, ou pointeur nul) et du rappel d'import.
        let (options, dirs, rappel) = unsafe {
            let mut donnees: *mut c_void = ptr::null_mut();
            (
                ffi::ly_ctx_get_options(self.ctx),
                ffi::ly_ctx_get_searchdirs(self.ctx),
                ffi::ly_ctx_get_module_imp_clb(self.ctx, &mut donnees),
            )
        };
        let mut n = 0;
        if !dirs.is_null() {
            // SÛRETÉ : le tableau renvoyé est terminé par un pointeur nul ; on s'arrête dessus.
            while unsafe { !(*dirs.add(n)).is_null() } {
                n += 1;
            }
        }
        (options, n, rappel.is_some())
    }
}

/// Résultat de la compilation.
pub(crate) struct Compile {
    pub modules: Vec<InfoModule>,
    pub schema: Schema,
    pub liaison: Liaison,
}

// ---------------------------------------------------------------------------------------------
// Rappel d'import : fournit les textes donnés au constructeur
// ---------------------------------------------------------------------------------------------

/// Texte prêt à être donné à libyang.
struct EntreeMagasin {
    nom: String,
    revision: Option<String>,
    texte: CString,
    format: ffi::LYS_INFORMAT::Type,
}

/// Textes disponibles pour les `import` / `include`, avec la trace des demandes.
struct Magasin {
    entrees: Vec<EntreeMagasin>,
    /// Demandes sans réponse : `(nom, révision demandée)`.
    refus: RefCell<Vec<(String, Option<String>)>>,
    /// Dernier module livré depuis le chargement en cours.
    livre: RefCell<Option<String>>,
}

impl Magasin {
    fn depuis(textes: &[TexteModule]) -> Result<Magasin, ErreurYang> {
        let mut entrees = Vec::with_capacity(textes.len());
        for t in textes {
            let texte = CString::new(t.texte.as_str()).map_err(|_| ErreurYang::Syntaxe {
                module: t.nom.clone(),
                ligne: None,
                message: "le texte contient un NUL".to_owned(),
            })?;
            entrees.push(EntreeMagasin {
                nom: t.nom.clone(),
                revision: t.revision.clone(),
                texte,
                format: match t.format {
                    FormatSource::Yang => ffi::LYS_INFORMAT::LYS_IN_YANG,
                    FormatSource::Yin => ffi::LYS_INFORMAT::LYS_IN_YIN,
                },
            });
        }
        Ok(Magasin {
            entrees,
            refus: RefCell::new(Vec::new()),
            livre: RefCell::new(None),
        })
    }

    fn reinitialiser(&self) {
        self.livre.borrow_mut().take();
    }

    /// L'entrée demandée : révision exacte, ou la plus récente sans révision demandée.
    fn chercher(&self, nom: &str, revision: Option<&str>) -> Option<&EntreeMagasin> {
        self.entrees
            .iter()
            .filter(|e| e.nom == nom && (revision.is_none() || e.revision.as_deref() == revision))
            .max_by(|a, b| a.revision.cmp(&b.revision))
    }

    /// Répond à une demande de libyang ; `Some((texte, format))` ou `None` si inconnue.
    fn repondre(
        &self,
        nom: &str,
        revision: Option<&str>,
    ) -> Option<(*const c_char, ffi::LYS_INFORMAT::Type)> {
        match self.chercher(nom, revision) {
            Some(e) => {
                *self.livre.borrow_mut() = Some(e.nom.clone());
                Some((e.texte.as_ptr(), e.format))
            }
            None => {
                self.refus
                    .borrow_mut()
                    .push((nom.to_owned(), revision.map(str::to_owned)));
                None
            }
        }
    }
}

/// Rappel appelé par libyang pour un module ou un sous-module absent du contexte.
///
/// Aucune panique ne traverse la frontière C : le corps est dans `catch_unwind`.
extern "C" fn rappel_import(
    nom_module: *const c_char,
    revision_module: *const c_char,
    nom_sous_module: *const c_char,
    revision_sous_module: *const c_char,
    donnees: *mut c_void,
    format: *mut ffi::LYS_INFORMAT::Type,
    texte: *mut *const c_char,
    liberation: *mut ffi::ly_module_imp_data_free_clb,
) -> u32 {
    let resultat = catch_unwind(AssertUnwindSafe(|| {
        if donnees.is_null() || format.is_null() || texte.is_null() || liberation.is_null() {
            return ffi::LY_ERR::LY_EINVAL;
        }
        // SÛRETÉ : `donnees` est le pointeur vers le `Magasin` posé par `compiler` et retiré avant
        // sa destruction ; il est non nul (vérifié) et le magasin n'est accédé que par ce fil.
        let magasin: &Magasin = unsafe { &*donnees.cast::<Magasin>() };
        let (nom, revision) = if nom_sous_module.is_null() {
            (chaine_opt(nom_module), chaine_opt(revision_module))
        } else {
            (
                chaine_opt(nom_sous_module),
                chaine_opt(revision_sous_module),
            )
        };
        let Some(nom) = nom else {
            return ffi::LY_ERR::LY_EINVAL;
        };
        match magasin.repondre(&nom, revision.as_deref()) {
            Some((contenu, fmt)) => {
                // SÛRETÉ : les trois pointeurs de sortie sont non nuls (vérifié) et fournis par
                // libyang pour y écrire ; `contenu` pointe vers le texte du magasin, qui vit
                // jusqu'au retrait du rappel ; aucune fonction de libération n'est donnée
                // (libyang ne libère donc rien).
                unsafe {
                    *format = fmt;
                    *texte = contenu;
                    *liberation = None;
                }
                ffi::LY_ERR::LY_SUCCESS
            }
            None => ffi::LY_ERR::LY_ENOTFOUND,
        }
    }));
    resultat.unwrap_or(ffi::LY_ERR::LY_EINVAL)
}

// ---------------------------------------------------------------------------------------------
// Traduction des erreurs libyang
// ---------------------------------------------------------------------------------------------

/// Une erreur libyang copiée.
#[derive(Debug, Clone)]
struct ElementErreur {
    vecode: u32,
    message: String,
    chemin: String,
    ligne: u64,
}

/// Lit (puis efface) la liste d'erreurs du contexte, la plus ancienne d'abord.
fn lire_erreurs(ctx: *mut ffi::ly_ctx) -> Vec<ElementErreur> {
    let mut v = Vec::new();
    let mut courant = appel_err_first(ctx);
    while let Some(e) = reference(courant) {
        v.push(ElementErreur {
            vecode: e.vecode,
            message: chaine(e.msg),
            chemin: chaine(e.schema_path),
            ligne: e.line,
        });
        courant = e.next;
        if v.len() > 10_000 {
            break;
        }
    }
    appel_err_clean(ctx);
    v
}

/// Segments entre guillemets d'un message.
fn entre_guillemets(message: &str) -> Vec<&str> {
    message.split('"').skip(1).step_by(2).collect()
}

/// Ce qu'on sait du chargement en cours, pour attribuer l'erreur.
struct ContexteErreur<'a> {
    /// Module dont le chargement a été demandé.
    module: &'a str,
    /// Dernier texte livré à libyang pendant ce chargement.
    livre: Option<&'a str>,
    /// Demandes de modules restées sans réponse.
    refus: &'a [(String, Option<String>)],
}

fn syntaxe_vecode(code: u32) -> bool {
    matches!(
        code,
        ffi::LY_VECODE::LYVE_SYNTAX
            | ffi::LY_VECODE::LYVE_SYNTAX_YANG
            | ffi::LY_VECODE::LYVE_SYNTAX_YIN
            | ffi::LY_VECODE::LYVE_SYNTAX_XML
    )
}

/// Traduit les erreurs d'un échec libyang en [`ErreurYang`] (cause racine d'abord).
fn traduire(elements: &[ElementErreur], c: &ContexteErreur<'_>) -> ErreurYang {
    for e in elements {
        let m = &e.message;
        let cites = entre_guillemets(m);
        if m.starts_with("Loading \"")
            && m.contains("module failed, not found")
            && let Some(nom) = cites.first()
        {
            let revision = c
                .refus
                .iter()
                .rev()
                .find(|(n, _)| n == nom)
                .and_then(|(_, r)| r.clone());
            return ErreurYang::ModuleIntrouvable {
                nom: (*nom).to_owned(),
                revision,
            };
        }
        if m.starts_with("Feature \"") && m.contains("not found in module") && cites.len() >= 2 {
            return ErreurYang::FonctionnaliteInconnue {
                module: cites[1].to_owned(),
                nom: cites[0].to_owned(),
            };
        }
        if m.contains("belongs-to") && m.contains("does not match") {
            // Un sous-module inclus par un autre module que le sien (RFC 7950 §7.2.2).
            return ErreurYang::Compilation {
                module: c.module.to_owned(),
                chemin: None,
                message: m.clone(),
            };
        }
        if m.contains("is already implemented in revision") && cites.len() >= 2 {
            let (nom, nouvelle) = cites[0].split_once('@').unwrap_or((cites[0], ""));
            let mut revisions = vec![nouvelle.to_owned(), cites[1].to_owned()];
            revisions.retain(|r| !r.is_empty());
            revisions.sort();
            return ErreurYang::RevisionEnConflit {
                nom: nom.to_owned(),
                revisions,
            };
        }
    }
    let Some(premiere) = elements.first() else {
        return ErreurYang::Compilation {
            module: c.module.to_owned(),
            chemin: None,
            message: "échec de libyang sans détail".to_owned(),
        };
    };
    if let Some(e) = elements.iter().find(|e| syntaxe_vecode(e.vecode)) {
        return ErreurYang::Syntaxe {
            module: c.livre.unwrap_or(c.module).to_owned(),
            ligne: u32::try_from(e.ligne).ok().filter(|&l| l > 0),
            message: e.message.clone(),
        };
    }
    ErreurYang::Compilation {
        module: c.module.to_owned(),
        chemin: Some(premiere.chemin.clone()).filter(|p| !p.is_empty()),
        message: premiere.message.clone(),
    }
}

// ---------------------------------------------------------------------------------------------
// Compilation
// ---------------------------------------------------------------------------------------------

/// Chaînes C d'une liste de fonctionnalités, terminée par un pointeur nul.
struct ListeFonctionnalites {
    _chaines: Vec<CString>,
    pointeurs: Vec<*const c_char>,
}

impl ListeFonctionnalites {
    fn nouvelle(noms: &[&str]) -> Result<ListeFonctionnalites, String> {
        let mut chaines = Vec::with_capacity(noms.len());
        for n in noms {
            chaines.push(CString::new(*n).map_err(|_| (*n).to_owned())?);
        }
        let mut pointeurs: Vec<*const c_char> = chaines.iter().map(|c| c.as_ptr()).collect();
        pointeurs.push(ptr::null());
        Ok(ListeFonctionnalites {
            _chaines: chaines,
            pointeurs,
        })
    }
}

/// Noms de fonctionnalités à passer à libyang pour un module : `None` si rien n'est demandé.
fn fonctionnalites_demandees(f: Option<&Fonctions>) -> Option<Vec<&str>> {
    let f = f?;
    if f.toutes {
        Some(vec!["*"])
    } else if f.noms.is_empty() {
        None
    } else {
        Some(f.noms.iter().map(String::as_str).collect())
    }
}

fn nom_c(nom: &str) -> Result<CString, ErreurYang> {
    CString::new(nom).map_err(|_| ErreurYang::ModuleIntrouvable {
        nom: nom.to_owned(),
        revision: None,
    })
}

/// Vérifie, avant tout appel C, les noms de modules et de fonctionnalités demandés.
fn valider_fonctions(b: &ConstructeurContexte) -> Result<(), ErreurYang> {
    for (module, f) in b.fonctions() {
        if !identifiant_valide(module) {
            return Err(ErreurYang::ModuleIntrouvable {
                nom: module.clone(),
                revision: None,
            });
        }
        for nom in &f.noms {
            if nom.len() > LONGUEUR_MAX_NOM || nom.contains('\0') || nom.is_empty() {
                return Err(ErreurYang::FonctionnaliteInconnue {
                    module: module.clone(),
                    nom: nom.clone(),
                });
            }
        }
    }
    Ok(())
}

fn ajouter_repertoire(ctx: *mut ffi::ly_ctx, chemin: &Path) -> Result<(), ErreurYang> {
    let io = |message: String| ErreurYang::Io {
        chemin: chemin.to_path_buf(),
        message,
    };
    let texte = chemin
        .to_str()
        .ok_or_else(|| io("chemin non UTF-8".to_owned()))?;
    let c = CString::new(texte).map_err(|_| io("chemin contenant un NUL".to_owned()))?;
    let r = appel_set_searchdir(ctx, &c);
    if r == ffi::LY_ERR::LY_SUCCESS {
        Ok(())
    } else {
        let details = lire_erreurs(ctx);
        let message = details
            .first()
            .map_or_else(|| format!("code {r}"), |e| e.message.clone());
        Err(io(message))
    }
}

fn charger_module(
    liaison: &Liaison,
    magasin: &Magasin,
    demande: &Demande,
    fonctions: Option<&Fonctions>,
) -> Result<(), ErreurYang> {
    let ctx = liaison.ctx;
    appel_err_clean(ctx);
    magasin.reinitialiser();
    let nom = nom_c(&demande.nom)?;
    let revision = match &demande.revision {
        Some(r) => Some(
            CString::new(r.as_str()).map_err(|_| ErreurYang::ModuleIntrouvable {
                nom: demande.nom.clone(),
                revision: demande.revision.clone(),
            })?,
        ),
        None => None,
    };
    let mut liste = match fonctionnalites_demandees(fonctions) {
        Some(noms) => Some(ListeFonctionnalites::nouvelle(&noms).map_err(|n| {
            ErreurYang::FonctionnaliteInconnue {
                module: demande.nom.clone(),
                nom: n,
            }
        })?),
        None => None,
    };
    let m = appel_load_module(
        ctx,
        &nom,
        revision.as_deref(),
        liste.as_mut().map(|l| &mut l.pointeurs),
    );
    if m.is_null() {
        let elements = lire_erreurs(ctx);
        let livre = magasin.livre.borrow().clone();
        let refus = magasin.refus.borrow().clone();
        return Err(traduire(
            &elements,
            &ContexteErreur {
                module: &demande.nom,
                livre: livre.as_deref(),
                refus: &refus,
            },
        ));
    }
    Ok(())
}

/// Active des fonctionnalités d'un module qui n'a pas été demandé explicitement.
fn appliquer_fonctions(
    liaison: &Liaison,
    magasin: &Magasin,
    module: &str,
    f: &Fonctions,
) -> Result<(), ErreurYang> {
    let ctx = liaison.ctx;
    let Some(noms) = fonctionnalites_demandees(Some(f)) else {
        return Ok(());
    };
    let nom = nom_c(module)?;
    let introuvable = || ErreurYang::ModuleIntrouvable {
        nom: module.to_owned(),
        revision: None,
    };
    let m = appel_module_implemente(ctx, &nom);
    if m.is_null() {
        let recent = appel_module_recent(ctx, &nom);
        if recent.is_null() {
            return Err(introuvable());
        }
        return Err(ErreurYang::Compilation {
            module: module.to_owned(),
            chemin: None,
            message: "le module est seulement importé : ses fonctionnalités ne s'activent pas"
                .to_owned(),
        });
    }
    let mut liste =
        ListeFonctionnalites::nouvelle(&noms).map_err(|n| ErreurYang::FonctionnaliteInconnue {
            module: module.to_owned(),
            nom: n,
        })?;
    appel_err_clean(ctx);
    let r = appel_set_implemented(m, &mut liste.pointeurs);
    // LY_EEXIST : les fonctionnalités étaient déjà exactement celles demandées.
    if r != ffi::LY_ERR::LY_SUCCESS && r != ffi::LY_ERR::LY_EEXIST {
        let elements = lire_erreurs(ctx);
        let refus = magasin.refus.borrow().clone();
        return Err(traduire(
            &elements,
            &ContexteErreur {
                module,
                livre: None,
                refus: &refus,
            },
        ));
    }
    Ok(())
}

fn charger_tout(
    liaison: &Liaison,
    b: &ConstructeurContexte,
    magasin: &Magasin,
) -> Result<(), ErreurYang> {
    let fonctions_de = |nom: &str| b.fonctions().iter().find(|(m, _)| m == nom).map(|(_, f)| f);
    let mut demandes: Vec<&Demande> = b.demandes().iter().collect();
    // Les modules dont on active des fonctionnalités sont chargés d'abord : un module déjà
    // implémenté par un `augment` ne peut plus recevoir ses fonctionnalités à la création.
    demandes.sort_by_key(|d| fonctionnalites_demandees(fonctions_de(&d.nom)).is_none());
    for d in demandes {
        charger_module(liaison, magasin, d, fonctions_de(&d.nom))?;
    }
    for (module, f) in b.fonctions() {
        if b.demandes().iter().any(|d| &d.nom == module) {
            continue;
        }
        appliquer_fonctions(liaison, magasin, module, f)?;
    }
    Ok(())
}

/// Fige le contexte : plus de rappel, plus de chemin de recherche, plus de recherche paresseuse.
fn figer(ctx: *mut ffi::ly_ctx) -> Result<(), ErreurYang> {
    appel_set_rappel(ctx, None, ptr::null_mut());
    let a = appel_unset_searchdirs(ctx);
    let b = appel_set_options(ctx, ffi::LY_CTX_DISABLE_SEARCHDIRS as u16);
    if a != ffi::LY_ERR::LY_SUCCESS || b != ffi::LY_ERR::LY_SUCCESS {
        return Err(ErreurYang::Libyang {
            message: format!("impossible de figer le contexte (codes {a} et {b})"),
        });
    }
    Ok(())
}

/// Compile les demandes du constructeur et copie le schéma.
pub(crate) fn compiler(b: &ConstructeurContexte) -> Result<Compile, ErreurYang> {
    valider_fonctions(b)?;
    let liaison = Liaison::nouvelle()?;
    let ctx = liaison.ctx;
    for chemin in b.chemins() {
        ajouter_repertoire(ctx, chemin)?;
    }
    let magasin = Magasin::depuis(b.textes())?;
    appel_set_rappel(
        ctx,
        Some(rappel_import),
        ptr::from_ref(&magasin).cast_mut().cast::<c_void>(),
    );
    let chargement = charger_tout(&liaison, b, &magasin);
    // Le rappel est retiré avant toute autre chose : le magasin ne doit jamais survivre à son
    // pointeur dans libyang.
    appel_set_rappel(ctx, None, ptr::null_mut());
    if let Err(e) = chargement {
        // `ExtensionInvalide` passe avant `Compilation` (contrat WP301, §2.4).
        if matches!(e, ErreurYang::Compilation { .. })
            && let Some(invalide) = controle_extensions(b)
        {
            return Err(invalide);
        }
        return Err(e);
    }
    figer(ctx)?;
    if let Some(invalide) = controle_extensions(b) {
        return Err(invalide);
    }
    let (modules, schema) = extraire(&liaison)?;
    Ok(Compile {
        modules,
        schema,
        liaison,
    })
}

// ---------------------------------------------------------------------------------------------
// Extraction : modules
// ---------------------------------------------------------------------------------------------

/// Tous les modules du contexte (pointeurs), dans l'ordre de libyang.
fn tous_les_modules(ctx: *const ffi::ly_ctx) -> Vec<*const ffi::lys_module> {
    let mut v = Vec::new();
    let mut index = 0u32;
    loop {
        let m = appel_module_suivant(ctx, &mut index);
        if m.is_null() {
            break;
        }
        v.push(m.cast_const());
    }
    v
}

/// Modules importés directement (module et sous-modules) par `m`.
fn imports_de(m: &ffi::lys_module) -> Vec<*const ffi::lys_module> {
    let mut v = Vec::new();
    let Some(p) = reference(m.parsed) else {
        return v;
    };
    for i in tranche(p.imports) {
        v.push(i.module.cast_const());
    }
    for inc in tranche(p.includes) {
        if let Some(sm) = reference(inc.submodule) {
            for i in tranche(sm.imports) {
                v.push(i.module.cast_const());
            }
        }
    }
    v
}

/// Fonctionnalités actives (module et sous-modules), triées.
fn fonctionnalites_actives(p: &ffi::lysp_module) -> Vec<String> {
    let mut v: Vec<String> = tranche(p.features)
        .iter()
        .filter(|f| u32::from(f.flags) & ffi::LYS_FENABLED != 0)
        .map(|f| chaine(f.name))
        .collect();
    for inc in tranche(p.includes) {
        if let Some(sm) = reference(inc.submodule) {
            v.extend(
                tranche(sm.features)
                    .iter()
                    .filter(|f| u32::from(f.flags) & ffi::LYS_FENABLED != 0)
                    .map(|f| chaine(f.name)),
            );
        }
    }
    v.sort();
    v.dedup();
    v
}

/// Révision la plus récente d'un tableau de révisions parsées.
fn derniere_revision(revs: *const ffi::lysp_revision) -> Option<String> {
    tranche(revs)
        .iter()
        .map(|r| chaine(r.date.as_ptr()))
        .filter(|d| !d.is_empty())
        .max()
}

fn info_module(m: &ffi::lys_module) -> InfoModule {
    let implemente = m.implemented != 0;
    let parse = reference(m.parsed);
    let version = match parse.map(|p| p.version) {
        Some(2) => VersionYang::V1_1,
        _ => VersionYang::V1_0,
    };
    let mut sous_modules: Vec<(String, Option<String>)> = Vec::new();
    if let Some(p) = parse {
        for inc in tranche(p.includes) {
            if let Some(sm) = reference(inc.submodule) {
                sous_modules.push((chaine(sm.name), derniere_revision(sm.revs)));
            }
        }
    }
    sous_modules.sort();
    sous_modules.dedup();
    let fonctionnalites_actives = match (implemente, parse) {
        (true, Some(p)) => fonctionnalites_actives(p),
        _ => Vec::new(),
    };
    let mut deviations: Vec<String> = Vec::new();
    if implemente {
        for &d in tranche(m.deviated_by) {
            if let Some(dm) = reference(d) {
                deviations.push(chaine(dm.name));
            }
        }
    }
    deviations.sort();
    deviations.dedup();
    InfoModule {
        nom: chaine(m.name),
        revision: chaine_opt(m.revision).filter(|r| !r.is_empty()),
        espace_de_noms: chaine(m.ns),
        prefixe: chaine(m.prefix),
        version,
        implemente,
        fonctionnalites_actives,
        deviations,
        sous_modules,
    }
}

/// Modules à lister : tous sauf les modules internes de libyang non importés par un module listé.
fn modules_listes(ctx: *const ffi::ly_ctx) -> Vec<*const ffi::lys_module> {
    let tous = tous_les_modules(ctx);
    let internes = usize::try_from(appel_modules_internes(ctx)).unwrap_or(0);
    let mut listes: HashSet<usize> = HashSet::new();
    let mut pile: Vec<*const ffi::lys_module> = Vec::new();
    for (i, &m) in tous.iter().enumerate() {
        if i >= internes {
            listes.insert(m as usize);
            pile.push(m);
        }
    }
    while let Some(m) = pile.pop() {
        let Some(module) = reference(m) else { continue };
        for cible in imports_de(module) {
            if !cible.is_null() && listes.insert(cible as usize) {
                pile.push(cible);
            }
        }
    }
    tous.into_iter()
        .filter(|&m| listes.contains(&(m as usize)))
        .collect()
}

fn extraire(liaison: &Liaison) -> Result<(Vec<InfoModule>, Schema), ErreurYang> {
    let ctx = liaison.ctx.cast_const();
    let mut couples: Vec<(InfoModule, *const ffi::lys_module)> = modules_listes(ctx)
        .into_iter()
        .filter_map(|p| reference(p).map(|m| (info_module(m), p)))
        .collect();
    couples.sort_by(|a, b| (&a.0.nom, &a.0.revision).cmp(&(&b.0.nom, &b.0.revision)));
    let listes: HashSet<&str> = couples.iter().map(|(i, _)| i.nom.as_str()).collect();
    let mut extracteur = Extracteur::nouveau(ctx, copier_arbre(ctx));
    let identites = extracteur.identites(&listes);
    let mut definitions: BTreeMap<(String, Option<String>), Vec<DefinitionExtension>> =
        BTreeMap::new();
    for (info, p) in &couples {
        if let Some(module) = reference(*p) {
            definitions.insert(
                (info.nom.clone(), info.revision.clone()),
                extracteur.arbre.definitions(module.parsed as usize),
            );
        }
    }
    let mut tops: Vec<u32> = Vec::new();
    for (info, p) in &couples {
        if !info.implemente {
            continue;
        }
        let Some(module) = reference(*p) else {
            continue;
        };
        let Some(compile) = reference(module.compiled) else {
            continue;
        };
        let premiers = [
            compile.data.cast_const(),
            compile.rpcs.cast_const().cast(),
            compile.notifs.cast_const().cast(),
        ];
        for premier in premiers {
            for n in chainer(premier) {
                if let Some(i) = extracteur.ajouter(n, None) {
                    tops.push(i);
                }
            }
        }
    }
    if let Some(e) = extracteur.erreur.take() {
        return Err(e);
    }
    extracteur.resoudre_references();
    let Extracteur {
        noeuds,
        types,
        extensions,
        ..
    } = extracteur;
    let modules = couples.into_iter().map(|(i, _)| i).collect();
    let mut schema = Schema::finaliser(noeuds, types, &tops, identites);
    schema.poser_definitions(definitions);
    schema.poser_extensions(extensions);
    Ok((modules, schema))
}

// ---------------------------------------------------------------------------------------------
// Extensions YANG : copie de l'arbre parsé, textes imprimés, contrôle de forme (WP310)
// ---------------------------------------------------------------------------------------------
//
// Tout ce qui suit lit l'arbre parsé de libyang **pendant `compiler()`** (invariants I-ctx,
// I-fige, I-copie) et le copie dans des structures Rust ([`ArbreBrut`]). Les clés `usize`
// (adresses de structures libyang) ne servent que d'identité pendant `compiler()` : elles ne sont
// jamais déréférencées, et rien n'en survit. Le seul `unsafe` ajouté est l'impression des modules
// parsés en texte YANG (quatre appels C, plus bas) ; la lecture des champs passe par les
// enveloppes `reference`, `tranche` et `chaine_opt` déjà justifiées.

/// Copie d'un énoncé de l'arbre parsé : sa famille de listes d'enfants.
struct ListesNoeud {
    /// Groupements déclarés sous l'énoncé.
    groupings: *const ffi::lysp_node,
    /// Enfants directs (données, actions, notifications, augments), chaque liste chaînée par `next`.
    listes: Vec<*const ffi::lysp_node>,
    /// Énoncés isolés (entrée et sortie d'une action).
    isoles: Vec<*const ffi::lysp_node>,
}

/// Les énoncés d'une liste chaînée par `next` (premier nul : liste vide).
fn chainer_parse(premier: *const ffi::lysp_node) -> Vec<*const ffi::lysp_node> {
    let mut v = Vec::new();
    let mut courant = premier;
    while let Some(n) = reference(courant) {
        v.push(courant);
        courant = n.next.cast_const();
        if v.len() > 1_000_000 {
            break;
        }
    }
    v
}

/// Ce qu'un module (ou sous-module) parsé donne à copier.
struct VueModule {
    imports: *const ffi::lysp_import,
    includes: *const ffi::lysp_include,
    extensions: *const ffi::lysp_ext,
    groupings: *const ffi::lysp_node,
    listes: [*const ffi::lysp_node; 4],
    nom: String,
    prefixe: String,
}

impl VueModule {
    fn depuis_module(p: &ffi::lysp_module, nom: String, prefixe: String) -> VueModule {
        VueModule {
            imports: p.imports.cast_const(),
            includes: p.includes.cast_const(),
            extensions: p.extensions.cast_const(),
            groupings: p.groupings.cast::<ffi::lysp_node>().cast_const(),
            listes: [
                p.data.cast_const(),
                p.augments.cast::<ffi::lysp_node>().cast_const(),
                p.rpcs.cast::<ffi::lysp_node>().cast_const(),
                p.notifs.cast::<ffi::lysp_node>().cast_const(),
            ],
            nom,
            prefixe,
        }
    }

    fn depuis_sous_module(p: &ffi::lysp_submodule) -> VueModule {
        VueModule {
            imports: p.imports.cast_const(),
            includes: p.includes.cast_const(),
            extensions: p.extensions.cast_const(),
            groupings: p.groupings.cast::<ffi::lysp_node>().cast_const(),
            listes: [
                p.data.cast_const(),
                p.augments.cast::<ffi::lysp_node>().cast_const(),
                p.rpcs.cast::<ffi::lysp_node>().cast_const(),
                p.notifs.cast::<ffi::lysp_node>().cast_const(),
            ],
            nom: chaine(p.name),
            prefixe: chaine(p.prefix),
        }
    }
}

/// Profondeur maximale des sous-instructions d'une instance d'extension copiées.
const PROFONDEUR_STMT: usize = 64;

/// Copie de l'arbre parsé de tous les modules du contexte.
struct Copieur {
    arbre: ArbreBrut,
    profondeur: usize,
    visites: HashSet<usize>,
}

impl Copieur {
    /// Sous-instructions génériques d'une instance d'extension.
    fn copier_stmts(
        premier: *const ffi::lysp_stmt,
        module: usize,
        profondeur: usize,
    ) -> Vec<InstructionBrute> {
        let mut v = Vec::new();
        let mut courant = premier;
        while let Some(s) = reference(courant) {
            if profondeur < PROFONDEUR_STMT {
                v.push(InstructionBrute {
                    mot: chaine(s.stmt),
                    argument: chaine_opt(s.arg),
                    module,
                    enfants: Copieur::copier_stmts(s.child.cast_const(), module, profondeur + 1),
                });
            }
            courant = s.next.cast_const();
        }
        v
    }

    /// Instances d'extension d'un tableau `lysp_ext_instance`, écrites dans le module `module`.
    /// Les sous-instructions d'une instance sont les instances imbriquées (libyang les range à
    /// part, dans `exts`) puis les instructions génériques (`child`) ; l'ordre entre ces deux
    /// familles n'est pas conservé, seul l'ordre à l'intérieur de chacune l'est.
    fn copier_exts(
        tab: *const ffi::lysp_ext_instance,
        module: usize,
        profondeur: usize,
    ) -> Vec<InstructionBrute> {
        if profondeur >= PROFONDEUR_STMT {
            return Vec::new();
        }
        tranche(tab)
            .iter()
            .map(|e| {
                let mut enfants = Copieur::copier_exts(e.exts.cast_const(), module, profondeur + 1);
                enfants.extend(Copieur::copier_stmts(e.child.cast_const(), module, 0));
                InstructionBrute {
                    mot: chaine(e.name),
                    argument: chaine_opt(e.argument),
                    module,
                    enfants,
                }
            })
            .collect()
    }

    /// Les listes d'enfants de l'énoncé `p` selon son genre.
    fn listes_de(p: *const ffi::lysp_node, nodetype: u32) -> ListesNoeud {
        let mut r = ListesNoeud {
            groupings: ptr::null(),
            listes: Vec::new(),
            isoles: Vec::new(),
        };
        match nodetype {
            ffi::LYS_CONTAINER => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_container>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.listes = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_LIST => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_list>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.listes = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_GROUPING => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_grp>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.listes = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_CHOICE => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_choice>()) {
                    r.listes = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_CASE => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_case>()) {
                    r.listes = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_AUGMENT => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_augment>()) {
                    r.listes = vec![
                        c.child.cast_const(),
                        c.actions.cast::<ffi::lysp_node>().cast_const(),
                        c.notifs.cast::<ffi::lysp_node>().cast_const(),
                    ];
                }
            }
            ffi::LYS_NOTIF => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_notif>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.listes = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_INPUT | ffi::LYS_OUTPUT => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_action_inout>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.listes = vec![c.child.cast_const()];
                }
            }
            ffi::LYS_RPC | ffi::LYS_ACTION => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_action>()) {
                    r.groupings = c.groupings.cast::<ffi::lysp_node>().cast_const();
                    r.isoles = vec![
                        ptr::from_ref(&c.input).cast::<ffi::lysp_node>(),
                        ptr::from_ref(&c.output).cast::<ffi::lysp_node>(),
                    ];
                }
            }
            ffi::LYS_USES => {
                if let Some(c) = reference(p.cast::<ffi::lysp_node_uses>()) {
                    r.listes = vec![c.augments.cast::<ffi::lysp_node>().cast_const()];
                }
            }
            _ => {}
        }
        r
    }

    /// Copie l'énoncé `p` et tout ce qu'il contient.
    fn copier_noeud(&mut self, p: *const ffi::lysp_node, parent: Option<usize>, module: usize) {
        if self.profondeur >= PROFONDEUR_MAX {
            return;
        }
        let Some(base) = reference(p) else { return };
        let nodetype = u32::from(base.nodetype);
        let genre = match nodetype {
            ffi::LYS_GROUPING => GenreBrut::Grouping,
            ffi::LYS_USES => GenreBrut::Uses,
            ffi::LYS_AUGMENT => GenreBrut::Augment,
            _ => GenreBrut::Autre,
        };
        let listes = Copieur::listes_de(p, nodetype);
        let groupings = chainer_parse(listes.groupings);
        let refines: Vec<(String, Vec<InstructionBrute>)> = if nodetype == ffi::LYS_USES {
            reference(p.cast::<ffi::lysp_node_uses>()).map_or_else(Vec::new, |u| {
                tranche(u.refines.cast_const())
                    .iter()
                    .map(|r| {
                        (
                            chaine(r.nodeid),
                            Copieur::copier_exts(r.exts.cast_const(), module, 0),
                        )
                    })
                    .collect()
            })
        } else {
            Vec::new()
        };
        let cle = p as usize;
        self.arbre.ajouter_noeud(
            cle,
            NoeudBrut {
                genre,
                // Le nom ne sert que pour résoudre un `uses` ou retrouver un `augment`.
                nom: if genre == GenreBrut::Autre {
                    String::new()
                } else {
                    chaine(base.name)
                },
                parent,
                module,
                groupings: groupings.iter().map(|&g| g as usize).collect(),
                exts: Copieur::copier_exts(base.exts.cast_const(), module, 0),
                refines,
            },
        );
        self.profondeur += 1;
        for g in groupings {
            self.copier_noeud(g, Some(cle), module);
        }
        for liste in listes.listes {
            for n in chainer_parse(liste) {
                self.copier_noeud(n, Some(cle), module);
            }
        }
        for n in listes.isoles {
            self.copier_noeud(n, Some(cle), module);
        }
        self.profondeur -= 1;
    }

    /// Copie un module (ou sous-module) et ses sous-modules.
    fn copier_module(&mut self, cle: usize, principal: usize, vue: &VueModule, ns: &str) {
        if !self.visites.insert(cle) {
            return;
        }
        let imports: Vec<(String, usize)> = tranche(vue.imports)
            .iter()
            .filter_map(|i| {
                let m = reference(i.module.cast_const())?;
                Some((chaine(i.prefix), m.parsed as usize))
            })
            .collect();
        let mut inclus: Vec<usize> = Vec::new();
        let mut sous_modules: Vec<(usize, VueModule)> = Vec::new();
        for inc in tranche(vue.includes) {
            if let Some(sm) = reference(inc.submodule.cast_const()) {
                let k = inc.submodule as usize;
                inclus.push(k);
                sous_modules.push((k, VueModule::depuis_sous_module(sm)));
            }
        }
        let groupings = chainer_parse(vue.groupings);
        self.arbre.ajouter_module(
            cle,
            ModuleBrut {
                nom: vue.nom.clone(),
                prefixe: vue.prefixe.clone(),
                espace_de_noms: ns.to_owned(),
                principal,
                imports,
                inclus,
                extensions: tranche(vue.extensions)
                    .iter()
                    .map(|e| (chaine(e.name), chaine_opt(e.argname)))
                    .collect(),
                groupings: groupings.iter().map(|&g| g as usize).collect(),
            },
        );
        for g in groupings {
            self.copier_noeud(g, None, cle);
        }
        for liste in vue.listes {
            for n in chainer_parse(liste) {
                self.copier_noeud(n, None, cle);
            }
        }
        for (k, sous) in &sous_modules {
            self.copier_module(*k, principal, sous, ns);
        }
    }
}

/// Copie l'arbre parsé de tous les modules du contexte (modules internes de libyang compris).
fn copier_arbre(ctx: *const ffi::ly_ctx) -> ArbreBrut {
    let mut copieur = Copieur {
        arbre: ArbreBrut::default(),
        profondeur: 0,
        visites: HashSet::new(),
    };
    for m in tous_les_modules(ctx) {
        let Some(module) = reference(m) else { continue };
        let Some(parse) = reference(module.parsed.cast_const()) else {
            continue;
        };
        let cle = module.parsed as usize;
        let vue = VueModule::depuis_module(parse, chaine(module.name), chaine(module.prefix));
        copieur.copier_module(cle, cle, &vue, &chaine(module.ns));
    }
    copieur.arbre.finir();
    copieur.arbre
}

/// Instances d'extension venues d'un `augment`, lues sur le nœud compilé.
fn augments_compiles(n: &ffi::lysc_node) -> Vec<ExtensionCompilee> {
    tranche(n.exts.cast_const())
        .iter()
        .filter(|e| e.parent_stmt == ffi::ly_stmt::LY_STMT_AUGMENT)
        .filter_map(|e| {
            let def = reference(e.def.cast_const())?;
            let definisseur = reference(def.module.cast_const())?;
            let ecrivain = reference(e.module.cast_const())?;
            Some(ExtensionCompilee {
                module_ecriture: chaine(ecrivain.name),
                module: chaine(definisseur.name),
                nom: chaine(def.name),
                espace_de_noms: chaine(definisseur.ns),
                argument: chaine_opt(e.argument),
            })
        })
        .collect()
}

// --- Contrôle de forme --------------------------------------------------------------------------

/// Textes d'après la demande : textes fournis au constructeur, puis fichiers des chemins de recherche.
struct SourceDisque<'a> {
    textes: &'a [TexteModule],
    chemins: &'a [std::path::PathBuf],
    /// Fichiers `.yang` des chemins de recherche : `(nom, révision, chemin)`, listés une seule fois.
    fichiers: std::cell::OnceCell<Vec<(String, Option<String>, std::path::PathBuf)>>,
}

impl SourceDisque<'_> {
    fn lister(&self) -> Vec<(String, Option<String>, std::path::PathBuf)> {
        let mut v = Vec::new();
        for dossier in self.chemins {
            let Ok(liste) = std::fs::read_dir(dossier) else {
                continue;
            };
            for entree in liste.flatten() {
                let fichier = entree.file_name().to_string_lossy().into_owned();
                let Some(base) = fichier.strip_suffix(".yang") else {
                    continue;
                };
                let (nom, revision) = match base.split_once('@') {
                    Some((n, r)) => (n.to_owned(), Some(r.to_owned())),
                    None => (base.to_owned(), None),
                };
                v.push((nom, revision, entree.path()));
            }
        }
        v
    }
}

impl SourceTextes for SourceDisque<'_> {
    fn texte(&self, nom: &str, revision: Option<&str>) -> Option<String> {
        let fourni = self
            .textes
            .iter()
            .filter(|e| {
                e.nom == nom
                    && e.format == FormatSource::Yang
                    && (revision.is_none() || e.revision.as_deref() == revision)
            })
            .max_by(|a, b| a.revision.cmp(&b.revision));
        if let Some(t) = fourni {
            return Some(t.texte.clone());
        }
        let fichiers = self.fichiers.get_or_init(|| self.lister());
        let meilleur = fichiers
            .iter()
            .filter(|(n, r, _)| {
                n == nom && (r.is_none() || revision.is_none() || r.as_deref() == revision)
            })
            .max_by(|a, b| a.1.cmp(&b.1));
        meilleur.and_then(|(_, _, chemin)| std::fs::read_to_string(chemin).ok())
    }
}

/// Contrôle de forme des extensions, sur le texte de l'auteur : les textes des modules demandés et
/// de leurs imports sont relus (textes fournis, puis chemins de recherche). libyang ne donne ni le
/// sous-module ni l'instance entière dans ses messages, et il laisse passer un argument en trop ;
/// ce contrôle rend `ExtensionInvalide` après un chargement réussi comme après un échec de
/// libyang (il passe alors avant `Compilation`). `None` si rien n'est trouvé.
fn controle_extensions(b: &ConstructeurContexte) -> Option<ErreurYang> {
    let source = SourceDisque {
        textes: b.textes(),
        chemins: b.chemins(),
        fichiers: std::cell::OnceCell::new(),
    };
    let racines: Vec<(String, Option<String>)> = b
        .demandes()
        .iter()
        .map(|d| (d.nom.clone(), d.revision.clone()))
        .collect();
    controler(&source, &racines, true)
}

// ---------------------------------------------------------------------------------------------
// Extraction : nœuds et types
// ---------------------------------------------------------------------------------------------

/// Genre YANG du nœud compilé.
fn genre_noeud(n: &ffi::lysc_node) -> Option<GenreNoeud> {
    let flags = u32::from(n.flags);
    Some(match u32::from(n.nodetype) {
        ffi::LYS_CONTAINER => GenreNoeud::Conteneur {
            presence: flags & ffi::LYS_PRESENCE != 0,
        },
        ffi::LYS_LEAF => GenreNoeud::Feuille,
        ffi::LYS_LEAFLIST => GenreNoeud::ListeFeuilles,
        ffi::LYS_LIST => GenreNoeud::Liste,
        ffi::LYS_CHOICE => GenreNoeud::Choix,
        ffi::LYS_CASE => GenreNoeud::Cas,
        ffi::LYS_ANYDATA => GenreNoeud::Anydata,
        ffi::LYS_ANYXML => GenreNoeud::Anyxml,
        ffi::LYS_RPC => GenreNoeud::Rpc,
        ffi::LYS_ACTION => GenreNoeud::Action,
        ffi::LYS_NOTIF => GenreNoeud::Notification,
        ffi::LYS_INPUT => GenreNoeud::Entree,
        ffi::LYS_OUTPUT => GenreNoeud::Sortie,
        _ => return None,
    })
}

fn genre_type(base: &ffi::lysc_type) -> Option<GenreType> {
    use ffi::LY_DATA_TYPE as T;
    Some(match base.basetype {
        T::LY_TYPE_INT8 => GenreType::Int8,
        T::LY_TYPE_INT16 => GenreType::Int16,
        T::LY_TYPE_INT32 => GenreType::Int32,
        T::LY_TYPE_INT64 => GenreType::Int64,
        T::LY_TYPE_UINT8 => GenreType::Uint8,
        T::LY_TYPE_UINT16 => GenreType::Uint16,
        T::LY_TYPE_UINT32 => GenreType::Uint32,
        T::LY_TYPE_UINT64 => GenreType::Uint64,
        T::LY_TYPE_STRING => GenreType::Chaine,
        T::LY_TYPE_BOOL => GenreType::Booleen,
        T::LY_TYPE_ENUM => GenreType::Enumeration,
        T::LY_TYPE_BITS => GenreType::Bits,
        T::LY_TYPE_BINARY => GenreType::Binaire,
        T::LY_TYPE_LEAFREF => GenreType::Leafref,
        T::LY_TYPE_IDENT => GenreType::Identityref,
        T::LY_TYPE_EMPTY => GenreType::Vide,
        T::LY_TYPE_UNION => GenreType::Union,
        T::LY_TYPE_INST => GenreType::InstanceIdentifier,
        T::LY_TYPE_DEC64 => {
            let dec = reference(ptr::from_ref(base).cast::<ffi::lysc_type_dec>())?;
            GenreType::Decimal64 {
                chiffres: dec.fraction_digits,
            }
        }
        _ => return None,
    })
}

// ---------------------------------------------------------------------------------------------
// Expressions du modèle (`must`, `when`, `unique`, préfixes) : copiées pendant l'extraction
// ---------------------------------------------------------------------------------------------

/// Module d'écriture d'une expression et table `(préfixe, module)` de ce module.
///
/// libyang ne garde, dans le tableau `prefixes` d'une expression, que le module d'écriture (entrée
/// sans préfixe, toujours la première) et les préfixes **utilisés**. La table rendue ajoute le
/// préfixe propre du module et tous ses `import` (sous-modules compris), puis les préfixes utilisés
/// qui manquent. `repli` sert de module d'écriture si libyang n'en donne pas.
fn table_prefixes(
    prefixes: *const ffi::lysc_prefix,
    repli: &str,
) -> (String, Vec<(String, String)>) {
    let entrees = tranche(prefixes);
    let module = entrees
        .iter()
        .find(|e| e.prefix.is_null())
        .and_then(|e| reference(e.mod_));
    let mut table: Vec<(String, String)> = Vec::new();
    // Les préfixes résolus par libyang d'abord : ils sont justes, sous-modules compris.
    for e in entrees {
        if let (Some(prefixe), Some(m)) = (chaine_opt(e.prefix), reference(e.mod_)) {
            table.push((prefixe, chaine(m.name)));
        }
    }
    if let Some(m) = module {
        let mut autres = vec![(chaine(m.prefix), chaine(m.name))];
        if let Some(p) = reference(m.parsed) {
            let mut imports: Vec<&ffi::lysp_import> = tranche(p.imports).iter().collect();
            for inc in tranche(p.includes) {
                if let Some(sm) = reference(inc.submodule) {
                    imports.extend(tranche(sm.imports));
                }
            }
            for i in imports {
                if let Some(im) = reference(i.module) {
                    autres.push((chaine(i.prefix), chaine(im.name)));
                }
            }
        }
        // Un préfixe déjà connu garde son module : la déduplication se fait sur le nom.
        for (prefixe, nom) in autres {
            if !table.iter().any(|(p, _)| *p == prefixe) {
                table.push((prefixe, nom));
            }
        }
    }
    let nom = module.map_or_else(|| repli.to_owned(), |m| chaine(m.name));
    (nom, table)
}

/// Copie une expression XPath de libyang (`cond`, `prefixes`) avec sa table de préfixes.
fn contrainte_xpath(
    cond: *const ffi::lyxp_expr,
    prefixes: *const ffi::lysc_prefix,
    repli: &str,
) -> ContrainteXPath {
    let texte = if cond.is_null() {
        String::new()
    } else {
        chaine(appel_expression(cond))
    };
    let (module_definition, prefixes) = table_prefixes(prefixes, repli);
    ContrainteXPath {
        texte,
        prefixes,
        module_definition,
        message_erreur: None,
        etiquette_application: None,
    }
}

/// Les `must` d'un nœud, dans l'ordre de déclaration (déviations comprises).
fn lire_musts(n: *const ffi::lysc_node, repli: &str) -> Vec<ContrainteXPath> {
    tranche(appel_musts(n).cast_const())
        .iter()
        .map(|m| {
            let mut c = contrainte_xpath(m.cond.cast_const(), m.prefixes.cast_const(), repli);
            c.message_erreur = chaine_opt(m.emsg);
            c.etiquette_application = chaine_opt(m.eapptag);
            c
        })
        .collect()
}

/// Nœud de données (`container`, `list`, `leaf`, `leaf-list`, `anydata`, `anyxml`).
fn est_donnees(n: &ffi::lysc_node) -> bool {
    genre_noeud(n).is_some_and(|g| {
        g.est_noeud_de_donnees() && !matches!(g, GenreNoeud::Rpc | GenreNoeud::Action)
    })
}

/// Nœuds de données de premier niveau portés par `n` : lui-même, ou, pour un `choice` / `case`,
/// ceux de ses cas (ordre de déclaration). `reste` borne l'imbrication.
fn donnees_de_premier_niveau(n: *const ffi::lysc_node, reste: usize, sortie: &mut Vec<usize>) {
    let Some(r) = reference(n) else { return };
    if est_donnees(r) {
        sortie.push(n as usize);
    } else if reste > 0 && matches!(u32::from(r.nodetype), ffi::LYS_CHOICE | ffi::LYS_CASE) {
        for c in chainer(appel_enfants(n)) {
            donnees_de_premier_niveau(c, reste - 1, sortie);
        }
    }
}

/// Premier nœud de la liste chaînée qui contient `n` (le `prev` du premier pointe sur le dernier,
/// dont `next` est nul).
fn premier_frere(n: *const ffi::lysc_node) -> *const ffi::lysc_node {
    let mut courant = n;
    while let Some(r) = reference(courant) {
        match reference(r.prev) {
            Some(precedent) if !precedent.next.is_null() => courant = r.prev.cast_const(),
            _ => break,
        }
    }
    courant
}

/// Chemin relatif de `feuille` sous `liste` : noms des nœuds de données séparés par `/`, sans
/// préfixe, sans `choice` ni `case` (l'arbre de données n'en a pas).
fn chemin_relatif(feuille: *const ffi::lysc_node, liste: *const ffi::lysc_node) -> String {
    let mut noms = Vec::new();
    let mut courant = feuille;
    for _ in 0..PROFONDEUR_MAX {
        if courant == liste {
            break;
        }
        let Some(n) = reference(courant) else { break };
        if est_donnees(n) {
            noms.push(chaine(n.name));
        }
        courant = n.parent.cast_const();
    }
    noms.reverse();
    noms.join("/")
}

/// Les clauses `unique` d'une liste, lues sur les feuilles **compilées** (les déviations sont déjà
/// appliquées ; le texte parsé que libyang garde est celui d'avant elles). Chaque chemin est rendu
/// sous la forme de [`chemin_relatif`], donc sans préfixe.
fn lire_uniques(liste: *const ffi::lysc_node) -> Vec<Vec<String>> {
    let Some(l) = reference(liste.cast::<ffi::lysc_node_list>()) else {
        return Vec::new();
    };
    tranche(l.uniques.cast_const())
        .iter()
        .map(|&clause| {
            tranche(clause.cast_const())
                .iter()
                .map(|&f| chemin_relatif(f.cast::<ffi::lysc_node>().cast_const(), liste))
                .collect()
        })
        .collect()
}

fn identite_de(i: &ffi::lysc_ident) -> Identite {
    let module = reference(i.module).map_or_else(String::new, |m| chaine(m.name));
    Identite::nouvelle(&module, &chaine(i.name))
}

/// Plages `(min, max)` entières d'une restriction `range` / `length` compilée.
fn plages_entieres(range: *const ffi::lysc_range, signe: bool) -> Vec<Plage> {
    let Some(r) = reference(range) else {
        return Vec::new();
    };
    tranche(r.parts)
        .iter()
        .map(|p| {
            if signe {
                let (min, max) = borne_signee(p);
                Plage::entiers(i128::from(min), i128::from(max))
            } else {
                let (min, max) = borne_non_signee(p);
                Plage::entiers(i128::from(min), i128::from(max))
            }
        })
        .collect()
}

fn plages_decimales(range: *const ffi::lysc_range, chiffres: u8) -> Vec<Plage> {
    let Some(r) = reference(range) else {
        return Vec::new();
    };
    tranche(r.parts)
        .iter()
        .map(|p| {
            let (min, max) = borne_signee(p);
            Plage {
                min: Borne::Decimal {
                    mantisse: min,
                    chiffres,
                },
                max: Borne::Decimal {
                    mantisse: max,
                    chiffres,
                },
            }
        })
        .collect()
}

/// Un enfant à ordonner : pointeur, groupe (0 : module du parent), nom de groupe, genre de liste
/// (0 données, 1 actions, 2 notifications) et rang d'origine.
#[derive(Clone)]
struct Enfant {
    pointeur: *const ffi::lysc_node,
    groupe: (u8, String),
    liste: u8,
    origine: usize,
}

struct Extracteur {
    ctx: *const ffi::ly_ctx,
    /// Arbre parsé copié (instances d'extension).
    arbre: ArbreBrut,
    /// Instances d'extension `(rang, instances)` des seuls nœuds qui en portent, par rang croissant.
    extensions: Vec<(u32, Box<[UsageExtension]>)>,
    /// Chaîne des nœuds compilés, de la racine au nœud en cours.
    pile: Vec<CadreCompile>,
    noeuds: Vec<DonneesNoeud>,
    types: Vec<DonneesType>,
    types_par_ptr: HashMap<usize, u32>,
    noeud_par_ptr: HashMap<usize, u32>,
    /// `(nœud, cible du leafref)` à résoudre à la fin.
    cibles: Vec<(u32, usize)>,
    /// `(choix, cas par défaut)` à résoudre à la fin.
    cas_defaut: Vec<(u32, usize)>,
    /// `(nœud, rang du when, nœuds de données ajoutés)` à résoudre à la fin.
    ajoutes: Vec<(u32, usize, Vec<usize>)>,
    /// Nœuds de données ajoutés par un `when` partagé, calculés une fois par `when`.
    ajoutes_par_when: HashMap<usize, Vec<usize>>,
    /// Profondeur courante de nœuds et de types imbriqués.
    profondeur_noeuds: usize,
    profondeur_types: usize,
    /// Première erreur de profondeur rencontrée.
    erreur: Option<ErreurYang>,
}

/// Imbrication maximale acceptée (nœuds de schéma, types de membres d'union ou de leafref).
const PROFONDEUR_MAX: usize = 256;

impl Extracteur {
    fn nouveau(ctx: *const ffi::ly_ctx, arbre: ArbreBrut) -> Extracteur {
        Extracteur {
            ctx,
            arbre,
            pile: Vec::new(),
            extensions: Vec::new(),
            noeuds: Vec::new(),
            types: Vec::new(),
            types_par_ptr: HashMap::new(),
            noeud_par_ptr: HashMap::new(),
            cibles: Vec::new(),
            cas_defaut: Vec::new(),
            ajoutes: Vec::new(),
            ajoutes_par_when: HashMap::new(),
            profondeur_noeuds: 0,
            profondeur_types: 0,
            erreur: None,
        }
    }

    /// Identités des modules listés et leurs dérivées directes.
    fn identites(&self, listes: &HashSet<&str>) -> BTreeMap<Identite, Vec<Identite>> {
        let mut table: BTreeMap<Identite, Vec<Identite>> = BTreeMap::new();
        for m in tous_les_modules(self.ctx) {
            let Some(module) = reference(m) else { continue };
            if !listes.contains(chaine(module.name).as_str()) {
                continue;
            }
            for i in tranche(module.identities) {
                let directes: Vec<Identite> = tranche(i.derived)
                    .iter()
                    .filter_map(|&d| reference(d).map(identite_de))
                    .collect();
                table.insert(identite_de(i), directes);
            }
        }
        table
    }

    fn resoudre_references(&mut self) {
        for (noeud, cible) in std::mem::take(&mut self.cibles) {
            let trouve = self.noeud_par_ptr.get(&cible).copied();
            self.noeuds[noeud as usize].cible_leafref = trouve;
        }
        for (choix, cas) in std::mem::take(&mut self.cas_defaut) {
            let trouve = self.noeud_par_ptr.get(&cas).copied();
            self.noeuds[choix as usize].cas_defaut = trouve;
        }
        for (noeud, rang, pointeurs) in std::mem::take(&mut self.ajoutes) {
            let mut rangs: Vec<u32> = pointeurs
                .iter()
                .filter_map(|p| self.noeud_par_ptr.get(p).copied())
                .collect();
            rangs.sort_unstable();
            rangs.dedup();
            if let Some(w) = self
                .noeuds
                .get_mut(noeud as usize)
                .and_then(|n| n.whens.get_mut(rang))
            {
                w.ajoutes = rangs;
            }
        }
    }

    /// Enfants d'un nœud dans l'ordre canonique (voir `schema.rs`) : groupes, puis données,
    /// actions et notifications ; clés de liste remises à leur place dans le texte.
    fn enfants_ordonnes(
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
                let a_enfants = !appel_enfants(node).is_null();
                let a_must = !appel_musts(node).is_null();
                if a_enfants || a_must {
                    v.push(node);
                }
            }
            return v;
        }
        let module_parent = reference(n.module).map_or_else(String::new, |m| chaine(m.name));
        let mut enfants: Vec<Enfant> = Vec::new();
        let listes = [
            (0u8, chainer(appel_enfants(p))),
            (1, chainer(appel_actions(p).cast())),
            (2, chainer(appel_notifs(p).cast())),
        ];
        for (liste, noeuds) in listes {
            for ptr_c in noeuds {
                let origine = enfants.len();
                if let Some(c) = reference(ptr_c) {
                    enfants.push(self.enfant(ptr_c, c, &module_parent, liste, origine));
                }
            }
        }
        enfants
            .sort_by(|a, b| (&a.groupe, a.liste, a.origine).cmp(&(&b.groupe, b.liste, b.origine)));
        if nodetype == ffi::LYS_LIST {
            Self::remettre_les_cles(p, &mut enfants);
        }
        enfants.into_iter().map(|e| e.pointeur).collect()
    }

    fn enfant(
        &self,
        p: *const ffi::lysc_node,
        c: &ffi::lysc_node,
        module_parent: &str,
        liste: u8,
        origine: usize,
    ) -> Enfant {
        let module = reference(c.module).map_or_else(String::new, |m| chaine(m.name));
        let groupe = if module == module_parent {
            (0, String::new())
        } else {
            (1, module)
        };
        Enfant {
            pointeur: p,
            groupe,
            liste,
            origine,
        }
    }

    /// libyang range les clés d'une liste en tête ; le contrat veut l'ordre du texte. Chaque clé
    /// retrouve sa place d'après la position de son nœud parsé parmi les enfants parsés de la
    /// liste. Rien n'est changé si une position manque.
    fn remettre_les_cles(liste: *const ffi::lysc_node, enfants: &mut [Enfant]) {
        let Some(l) = reference(liste) else { return };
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
        let mut courant = pliste.child.cast_const();
        while let Some(c) = reference(courant) {
            positions.insert(courant as usize, positions.len());
            courant = c.next.cast_const();
        }
        let position = |e: &Enfant| -> Option<usize> {
            let n = reference(e.pointeur)?;
            positions.get(&(n.priv_ as usize)).copied()
        };
        let est_cle = |e: &Enfant| {
            reference(e.pointeur).is_some_and(|n| {
                u32::from(n.nodetype) == ffi::LYS_LEAF && u32::from(n.flags) & ffi::LYS_KEY != 0
            })
        };
        // Emplacements des enfants de données du groupe du module.
        let emplacements: Vec<usize> = (0..enfants.len())
            .filter(|&i| enfants[i].groupe.0 == 0 && enfants[i].liste == 0)
            .collect();
        let mut cles: Vec<(usize, usize)> = Vec::new();
        let mut autres: Vec<usize> = Vec::new();
        for &i in &emplacements {
            if est_cle(&enfants[i]) {
                match position(&enfants[i]) {
                    Some(pos) => cles.push((pos, i)),
                    None => return,
                }
            } else {
                autres.push(i);
            }
        }
        cles.sort_unstable();
        let mut ordre: Vec<usize> = autres;
        for (pos, i) in cles {
            let place = ordre
                .iter()
                .position(|&o| position(&enfants[o]).is_some_and(|po| po > pos))
                .unwrap_or(ordre.len());
            ordre.insert(place, i);
        }
        let nouveaux: Vec<Enfant> = ordre.iter().map(|&i| enfants[i].clone()).collect();
        for (&emplacement, e) in emplacements.iter().zip(nouveaux) {
            enfants[emplacement] = e;
        }
    }

    /// Ajoute le nœud `p` et son sous-arbre (parcours préfixe : le rang est l'indice).
    fn ajouter(&mut self, p: *const ffi::lysc_node, parent: Option<u32>) -> Option<u32> {
        if self.profondeur_noeuds >= PROFONDEUR_MAX {
            if self.erreur.is_none() {
                let module = reference(p)
                    .and_then(|n| reference(n.module))
                    .map_or_else(String::new, |m| chaine(m.name));
                self.erreur = Some(ErreurYang::Compilation {
                    module,
                    chemin: reference(p).map(|n| chaine(n.name)),
                    message: format!(
                        "imbrication de nœuds de schéma supérieure à {PROFONDEUR_MAX} niveaux"
                    ),
                });
            }
            return None;
        }
        self.profondeur_noeuds += 1;
        let taille_pile = self.pile.len();
        let r = self.ajouter_interne(p, parent);
        self.pile.truncate(taille_pile);
        self.profondeur_noeuds -= 1;
        r
    }

    fn ajouter_interne(&mut self, p: *const ffi::lysc_node, parent: Option<u32>) -> Option<u32> {
        let n = reference(p)?;
        let genre = genre_noeud(n)?;
        let nodetype = u32::from(n.nodetype);
        let flags = u32::from(n.flags);
        let module = reference(n.module);
        let est_feuille = nodetype == ffi::LYS_LEAF || nodetype == ffi::LYS_LEAFLIST;
        let cle = nodetype == ffi::LYS_LEAF && flags & ffi::LYS_KEY != 0;
        let mut donnees = DonneesNoeud {
            nom: chaine(n.name),
            module: module.map_or_else(String::new, |m| chaine(m.name)),
            ns: module.map_or_else(String::new, |m| chaine(m.ns)),
            genre,
            config: flags & ffi::LYS_CONFIG_W != 0,
            cle,
            parent,
            enfants: Vec::new(),
            cles: Vec::new(),
            ordonne: (nodetype == ffi::LYS_LIST || nodetype == ffi::LYS_LEAFLIST)
                && flags & ffi::LYS_ORDBY_USER != 0,
            obligatoire: matches!(
                nodetype,
                ffi::LYS_LEAF | ffi::LYS_CHOICE | ffi::LYS_ANYDATA | ffi::LYS_ANYXML
            ) && flags & ffi::LYS_MAND_TRUE != 0
                && !cle,
            min: 0,
            max: None,
            defauts: Vec::new(),
            cas_defaut: None,
            musts: lire_musts(p, &module.map_or_else(String::new, |m| chaine(m.name))),
            whens: Vec::new(),
            uniques: if nodetype == ffi::LYS_LIST {
                lire_uniques(p)
            } else {
                Vec::new()
            },
            type_: None,
            cible_leafref: None,
            chemin: String::new(),
            description: chaine_opt(n.dsc),
        };
        let (whens, ajoutes) = self.lire_whens(p);
        donnees.whens = whens;
        self.pile.push(CadreCompile {
            cle: n.priv_ as usize,
            nom: chaine(n.name),
            implicite: nodetype == ffi::LYS_CASE && n.priv_.is_null(),
        });
        let extensions =
            self.arbre
                .extensions_du_noeud(&self.pile, &donnees.module, &augments_compiles(n));
        let mut cles_ptr: Vec<usize> = Vec::new();
        match nodetype {
            ffi::LYS_LIST => {
                if let Some(l) = reference(p.cast::<ffi::lysc_node_list>()) {
                    donnees.min = l.min;
                    donnees.max = Some(l.max).filter(|&m| m != u32::MAX);
                }
                for c in chainer(appel_enfants(p)) {
                    let est_cle = reference(c).is_some_and(|x| {
                        u32::from(x.nodetype) == ffi::LYS_LEAF
                            && u32::from(x.flags) & ffi::LYS_KEY != 0
                    });
                    if est_cle {
                        cles_ptr.push(c as usize);
                    }
                }
            }
            ffi::LYS_LEAF => {
                if let Some(f) = reference(p.cast::<ffi::lysc_node_leaf>()) {
                    if !f.dflt.is_null() {
                        donnees
                            .defauts
                            .push(chaine(appel_canonique(self.ctx, f.dflt)));
                    }
                    donnees.type_ =
                        Some(self.type_idx(f.type_, self.type_parse(n), &donnees.module));
                }
            }
            ffi::LYS_LEAFLIST => {
                if let Some(f) = reference(p.cast::<ffi::lysc_node_leaflist>()) {
                    donnees.min = f.min;
                    donnees.max = Some(f.max).filter(|&m| m != u32::MAX);
                    for &d in tranche(f.dflts) {
                        donnees.defauts.push(chaine(appel_canonique(self.ctx, d)));
                    }
                    donnees.type_ =
                        Some(self.type_idx(f.type_, self.type_parse(n), &donnees.module));
                }
            }
            _ => {}
        }
        let idx = u32::try_from(self.noeuds.len()).ok()?;
        self.noeuds.push(donnees);
        if !extensions.is_empty() {
            self.extensions.push((idx, extensions.into_boxed_slice()));
        }
        self.noeud_par_ptr.insert(p as usize, idx);
        for (rang, pointeurs) in ajoutes.into_iter().enumerate() {
            self.ajoutes.push((idx, rang, pointeurs));
        }
        if est_feuille {
            let cible = appel_cible_leafref(p);
            if !cible.is_null() {
                self.cibles.push((idx, cible as usize));
            }
        }
        if nodetype == ffi::LYS_CHOICE
            && let Some(c) = reference(p.cast::<ffi::lysc_node_choice>())
            && !c.dflt.is_null()
        {
            self.cas_defaut.push((idx, c.dflt as usize));
        }
        let mut enfants = Vec::new();
        for e in self.enfants_ordonnes(p, n) {
            if let Some(i) = self.ajouter(e, Some(idx)) {
                enfants.push(i);
            }
        }
        let cles: Vec<u32> = cles_ptr
            .iter()
            .filter_map(|c| self.noeud_par_ptr.get(c).copied())
            .collect();
        let d = &mut self.noeuds[idx as usize];
        d.enfants = enfants;
        d.cles = cles;
        Some(idx)
    }

    /// Les `when` qui s'appliquent à `p` : le sien, puis ceux de ses ancêtres `choice` / `case`
    /// (jamais ceux d'un autre ancêtre). Avec, pour chacun, les nœuds de données ajoutés par
    /// l'énoncé (vides quand le `when` est écrit sur `p` lui-même).
    fn lire_whens(&mut self, p: *const ffi::lysc_node) -> (Vec<DonneesWhen>, Vec<Vec<usize>>) {
        let mut sources = vec![p];
        let mut courant = p;
        while let Some(n) = reference(courant) {
            let Some(parent) = reference(n.parent) else {
                break;
            };
            if !matches!(u32::from(parent.nodetype), ffi::LYS_CHOICE | ffi::LYS_CASE)
                || sources.len() > PROFONDEUR_MAX
            {
                break;
            }
            courant = n.parent.cast_const();
            sources.push(courant);
        }
        let mut whens = Vec::new();
        let mut listes = Vec::new();
        for (k, &source) in sources.iter().enumerate() {
            let repli = reference(source)
                .and_then(|n| reference(n.module))
                .map_or_else(String::new, |m| chaine(m.name));
            for &w in tranche(appel_when(source).cast_const()) {
                let Some(r) = reference(w) else { continue };
                let propre = k == 0 && ptr::eq(r.context.cast_const(), p);
                let ajoutes = if propre {
                    Vec::new()
                } else {
                    self.noeuds_ajoutes(w, source)
                };
                whens.push(DonneesWhen {
                    contrainte: contrainte_xpath(r.cond, r.prefixes, &repli),
                    contexte_parent: !propre,
                    ajoutes: Vec::new(),
                });
                listes.push(ajoutes);
            }
        }
        (whens, listes)
    }

    /// Nœuds de données de premier niveau que le `when` partagé `w` (porté par `source`) ajoute :
    /// ceux de tous les frères de `source` qui portent le même `when`.
    fn noeuds_ajoutes(
        &mut self,
        w: *const ffi::lysc_when,
        source: *const ffi::lysc_node,
    ) -> Vec<usize> {
        if let Some(deja) = self.ajoutes_par_when.get(&(w as usize)) {
            return deja.clone();
        }
        let mut v = Vec::new();
        for frere in chainer(premier_frere(source)) {
            let porte = tranche(appel_when(frere).cast_const())
                .iter()
                .any(|&x| ptr::eq(x.cast_const(), w));
            if porte {
                donnees_de_premier_niveau(frere, PROFONDEUR_MAX, &mut v);
            }
        }
        self.ajoutes_par_when.insert(w as usize, v.clone());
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
    fn nom_typedef(
        simple: Option<String>,
        parse: *const ffi::lysp_type,
        module_noeud: &str,
    ) -> Option<String> {
        let simple = simple?;
        let module = reference(parse)
            .and_then(|pt| {
                let ecrit = chaine(pt.name);
                let (prefixe, local) = match ecrit.split_once(':') {
                    Some((p, l)) => (Some(p.to_owned()), l.to_owned()),
                    None => (None, ecrit),
                };
                if local != simple {
                    return None;
                }
                let pmod = reference(pt.pmod)?;
                let propre = reference(pmod.mod_)?;
                match prefixe {
                    None => Some(chaine(propre.name)),
                    Some(p) if p == chaine(propre.prefix) => Some(chaine(propre.name)),
                    Some(p) => tranche(pmod.imports)
                        .iter()
                        .find(|i| chaine(i.prefix) == p)
                        .map(|i| {
                            reference(i.module).map_or_else(|| chaine(i.name), |m| chaine(m.name))
                        }),
                }
            })
            .unwrap_or_else(|| module_noeud.to_owned());
        Some(format!("{module}:{simple}"))
    }

    /// Rang du type compilé `t` (créé au besoin).
    fn type_idx(
        &mut self,
        t: *const ffi::lysc_type,
        parse: *const ffi::lysp_type,
        module_noeud: &str,
    ) -> u32 {
        if self.profondeur_types >= PROFONDEUR_MAX {
            if self.erreur.is_none() {
                self.erreur = Some(ErreurYang::Compilation {
                    module: module_noeud.to_owned(),
                    chemin: None,
                    message: format!("imbrication de types supérieure à {PROFONDEUR_MAX} niveaux"),
                });
            }
            return 0;
        }
        self.profondeur_types += 1;
        let r = self.type_idx_interne(t, parse, module_noeud);
        self.profondeur_types -= 1;
        r
    }

    fn type_idx_interne(
        &mut self,
        t: *const ffi::lysc_type,
        parse: *const ffi::lysp_type,
        module_noeud: &str,
    ) -> u32 {
        if let Some(&i) = self.types_par_ptr.get(&(t as usize)) {
            return i;
        }
        let idx = u32::try_from(self.types.len()).unwrap_or(u32::MAX);
        self.types.push(DonneesType {
            genre: GenreType::Chaine,
            typedef: None,
            plages: Vec::new(),
            longueurs: Vec::new(),
            motifs: Vec::new(),
            jeton_motifs: 0,
            enums: Vec::new(),
            bits: Vec::new(),
            membres: Vec::new(),
            chemin_leafref: None,
            contexte_leafref: None,
            reel: None,
            bases: Vec::new(),
            exige_instance: false,
        });
        self.types_par_ptr.insert(t as usize, idx);
        let Some(base) = reference(t) else { return idx };
        let Some(genre) = genre_type(base) else {
            return idx;
        };
        let mut dt = DonneesType {
            genre,
            typedef: Self::nom_typedef(chaine_opt(base.name), parse, module_noeud),
            plages: Vec::new(),
            longueurs: Vec::new(),
            motifs: Vec::new(),
            jeton_motifs: 0,
            enums: Vec::new(),
            bits: Vec::new(),
            membres: Vec::new(),
            chemin_leafref: None,
            contexte_leafref: None,
            reel: None,
            bases: Vec::new(),
            exige_instance: false,
        };
        let brut = ptr::from_ref(base);
        match genre {
            GenreType::Int8 | GenreType::Int16 | GenreType::Int32 | GenreType::Int64 => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_num>()) {
                    dt.plages = plages_entieres(x.range, true);
                }
            }
            GenreType::Uint8 | GenreType::Uint16 | GenreType::Uint32 | GenreType::Uint64 => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_num>()) {
                    dt.plages = plages_entieres(x.range, false);
                }
            }
            GenreType::Decimal64 { chiffres } => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_dec>()) {
                    dt.plages = plages_decimales(x.range, chiffres);
                }
            }
            GenreType::Chaine => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_str>()) {
                    dt.longueurs = plages_entieres(x.length, false);
                    let motifs = tranche(x.patterns);
                    for &m in motifs {
                        if let Some(mc) = reference(m) {
                            dt.motifs.push(Motif {
                                expression: chaine(mc.expr),
                                inverse: mc.inverted() != 0,
                            });
                        }
                    }
                    if !motifs.is_empty() {
                        dt.jeton_motifs = x.patterns as usize;
                    }
                }
            }
            GenreType::Binaire => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_bin>()) {
                    dt.longueurs = plages_entieres(x.length, false);
                }
            }
            GenreType::Enumeration => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_enum>()) {
                    dt.enums = tranche(x.enums)
                        .iter()
                        .map(|e| (chaine(e.name), valeur_enum(e)))
                        .collect();
                }
            }
            GenreType::Bits => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_bits>()) {
                    let mut bits: Vec<(String, u32)> = tranche(x.bits)
                        .iter()
                        .map(|e| (chaine(e.name), position_bit(e)))
                        .collect();
                    bits.sort_by_key(|(_, position)| *position);
                    dt.bits = bits;
                }
            }
            GenreType::Leafref => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_leafref>()) {
                    dt.chemin_leafref = chaine_opt(appel_expression(x.path.cast_const()));
                    dt.contexte_leafref =
                        Some(table_prefixes(x.prefixes.cast_const(), module_noeud));
                    dt.exige_instance = x.require_instance != 0;
                    if !x.realtype.is_null() {
                        dt.reel = Some(self.type_idx(x.realtype, ptr::null(), module_noeud));
                    }
                }
            }
            GenreType::Identityref => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_identityref>()) {
                    dt.bases = tranche(x.bases)
                        .iter()
                        .filter_map(|&b| reference(b).map(identite_de))
                        .collect();
                }
            }
            GenreType::InstanceIdentifier => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_instanceid>()) {
                    dt.exige_instance = x.require_instance != 0;
                }
            }
            GenreType::Union => {
                if let Some(x) = reference(brut.cast::<ffi::lysc_type_union>()) {
                    let membres = tranche(x.types);
                    let parses = reference(parse).map_or(&[][..], |pt| tranche(pt.types));
                    let correspond = parses.len() == membres.len();
                    for (i, &m) in membres.iter().enumerate() {
                        let pm = if correspond {
                            ptr::from_ref(&parses[i])
                        } else {
                            ptr::null()
                        };
                        let rang = self.type_idx(m, pm, module_noeud);
                        dt.membres.push(rang);
                    }
                }
            }
            GenreType::Booleen | GenreType::Vide => {}
        }
        self.types[idx as usize] = dt;
        idx
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contexte::{ConstructeurContexte, FormatSource};

    fn element(vecode: u32, message: &str, ligne: u64) -> ElementErreur {
        ElementErreur {
            vecode,
            message: message.to_owned(),
            chemin: String::new(),
            ligne,
        }
    }

    fn contexte<'a>(refus: &'a [(String, Option<String>)]) -> ContexteErreur<'a> {
        ContexteErreur {
            module: "demande",
            livre: None,
            refus,
        }
    }

    #[test]
    fn guillemets() {
        assert_eq!(entre_guillemets("a \"b\" c \"d\" e"), ["b", "d"]);
        assert!(entre_guillemets("rien").is_empty());
        assert_eq!(entre_guillemets("\"seul\""), ["seul"]);
    }

    #[test]
    fn module_introuvable_avec_revision_demandee() {
        let refus = vec![
            ("autre".to_owned(), None),
            ("t".to_owned(), Some("2024-01-10".to_owned())),
        ];
        let e = element(
            ffi::LY_VECODE::LYVE_REFERENCE,
            "Loading \"t\" module failed, not found.",
            0,
        );
        assert_eq!(
            traduire(&[e], &contexte(&refus)),
            ErreurYang::ModuleIntrouvable {
                nom: "t".to_owned(),
                revision: Some("2024-01-10".to_owned())
            }
        );
        let e = element(
            ffi::LY_VECODE::LYVE_REFERENCE,
            "Loading \"inconnu\" module failed, not found.",
            0,
        );
        assert_eq!(
            traduire(&[e], &contexte(&refus)),
            ErreurYang::ModuleIntrouvable {
                nom: "inconnu".to_owned(),
                revision: None
            }
        );
    }

    #[test]
    fn fonctionnalite_inconnue() {
        let e = element(0, "Feature \"f\" not found in module \"m\".", 0);
        assert_eq!(
            traduire(&[e], &contexte(&[])),
            ErreurYang::FonctionnaliteInconnue {
                module: "m".to_owned(),
                nom: "f".to_owned()
            }
        );
    }

    #[test]
    fn revision_en_conflit() {
        let e = element(
            0,
            "Module \"m@2023-01-01\" is already implemented in revision \"2024-02-01\".",
            0,
        );
        assert_eq!(
            traduire(&[e], &contexte(&[])),
            ErreurYang::RevisionEnConflit {
                nom: "m".to_owned(),
                revisions: vec!["2023-01-01".to_owned(), "2024-02-01".to_owned()]
            }
        );
    }

    #[test]
    fn sous_module_d_un_autre_module() {
        let e = element(
            ffi::LY_VECODE::LYVE_SYNTAX_YANG,
            "Submodule \"belongs-to\" value \"t\" does not match its module name \"m\".",
            5,
        );
        match traduire(&[e], &contexte(&[])) {
            ErreurYang::Compilation { module, chemin, .. } => {
                assert_eq!(module, "demande");
                assert_eq!(chemin, None);
            }
            autre => panic!("{autre:?}"),
        }
    }

    #[test]
    fn syntaxe_et_compilation() {
        let e = element(ffi::LY_VECODE::LYVE_SYNTAX_YANG, "Invalid keyword.", 7);
        let generique = element(0, "Parsing module \"m\" failed.", 0);
        match traduire(&[e.clone(), generique.clone()], &contexte(&[])) {
            ErreurYang::Syntaxe {
                module,
                ligne,
                message,
            } => {
                assert_eq!(module, "demande");
                assert_eq!(ligne, Some(7));
                assert_eq!(message, "Invalid keyword.");
            }
            autre => panic!("{autre:?}"),
        }
        let c = ContexteErreur {
            module: "demande",
            livre: Some("importe"),
            refus: &[],
        };
        match traduire(&[e], &c) {
            ErreurYang::Syntaxe { module, .. } => assert_eq!(module, "importe"),
            autre => panic!("{autre:?}"),
        }
        let mut ref_err = element(ffi::LY_VECODE::LYVE_REFERENCE, "Target not found.", 0);
        ref_err.chemin = "/m:x".to_owned();
        match traduire(&[ref_err, generique], &contexte(&[])) {
            ErreurYang::Compilation {
                module,
                chemin,
                message,
            } => {
                assert_eq!(module, "demande");
                assert_eq!(chemin.as_deref(), Some("/m:x"));
                assert_eq!(message, "Target not found.");
            }
            autre => panic!("{autre:?}"),
        }
        assert!(matches!(
            traduire(&[], &contexte(&[])),
            ErreurYang::Compilation { .. }
        ));
        // Une ligne 0 n'est pas une ligne.
        let e = element(ffi::LY_VECODE::LYVE_SYNTAX_YIN, "x", 0);
        assert!(matches!(
            traduire(&[e], &contexte(&[])),
            ErreurYang::Syntaxe { ligne: None, .. }
        ));
    }

    #[test]
    fn magasin_repond_a_la_bonne_revision() {
        let textes = vec![
            TexteModule {
                nom: "m".to_owned(),
                revision: Some("2023-01-01".to_owned()),
                texte: "a".to_owned(),
                format: FormatSource::Yang,
            },
            TexteModule {
                nom: "m".to_owned(),
                revision: Some("2024-01-01".to_owned()),
                texte: "b".to_owned(),
                format: FormatSource::Yin,
            },
            TexteModule {
                nom: "n".to_owned(),
                revision: None,
                texte: "c".to_owned(),
                format: FormatSource::Yang,
            },
        ];
        let magasin = Magasin::depuis(&textes).unwrap();
        let lire = |nom: &str, rev: Option<&str>| {
            magasin
                .chercher(nom, rev)
                .map(|e| e.texte.to_str().unwrap().to_owned())
        };
        assert_eq!(lire("m", None).as_deref(), Some("b"));
        assert_eq!(lire("m", Some("2023-01-01")).as_deref(), Some("a"));
        assert_eq!(lire("m", Some("1999-01-01")), None);
        assert_eq!(lire("n", None).as_deref(), Some("c"));
        assert_eq!(lire("absent", None), None);
        assert!(magasin.repondre("m", None).is_some());
        assert_eq!(magasin.livre.borrow().as_deref(), Some("m"));
        magasin.reinitialiser();
        assert_eq!(magasin.livre.borrow().as_deref(), None);
        assert!(magasin.repondre("absent", Some("2020-01-01")).is_none());
        assert_eq!(
            magasin.refus.borrow().as_slice(),
            [("absent".to_owned(), Some("2020-01-01".to_owned()))]
        );
        let (_, format) = magasin.repondre("m", Some("2024-01-01")).unwrap();
        assert_eq!(format, ffi::LYS_INFORMAT::LYS_IN_YIN);
    }

    #[test]
    fn fonctionnalites_demandees_selon_le_cas() {
        assert_eq!(fonctionnalites_demandees(None), None);
        let vide = Fonctions::default();
        assert_eq!(fonctionnalites_demandees(Some(&vide)), None);
        let toutes = Fonctions {
            toutes: true,
            noms: vec!["a".to_owned()],
        };
        assert_eq!(fonctionnalites_demandees(Some(&toutes)), Some(vec!["*"]));
        let noms = Fonctions {
            toutes: false,
            noms: vec!["a".to_owned(), "b".to_owned()],
        };
        assert_eq!(fonctionnalites_demandees(Some(&noms)), Some(vec!["a", "b"]));
    }

    #[test]
    fn liste_de_fonctionnalites_terminee_par_nul() {
        let l = ListeFonctionnalites::nouvelle(&["a", "b"]).unwrap();
        assert_eq!(l.pointeurs.len(), 3);
        assert!(l.pointeurs[2].is_null());
        assert!(ListeFonctionnalites::nouvelle(&["a\0b"]).is_err());
    }

    #[test]
    fn tranche_et_reference_nuls() {
        let rien: &[u8] = tranche(ptr::null::<u8>());
        assert!(rien.is_empty());
        assert!(reference(ptr::null::<u8>()).is_none());
        assert_eq!(chaine(ptr::null()), "");
        assert_eq!(chaine_opt(ptr::null()), None);
    }

    // -----------------------------------------------------------------------------------------
    // Tests de bout en bout sur des modules en ligne (libyang réel).
    // -----------------------------------------------------------------------------------------

    use crate::contexte::{ContexteYang, Identite};
    use crate::schema::{GenreNoeud, GenreType, NoeudSchema, Plage};
    use std::sync::Arc;

    const RICHE: &str = r#"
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

    fn compiler_texte(texte: &str) -> ContexteYang {
        ConstructeurContexte::nouveau()
            .ajouter_module_texte(texte, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap()
    }

    fn noeud<'c>(ctx: &'c ContexteYang, chemin: &str) -> NoeudSchema<'c> {
        ctx.noeud(chemin).unwrap()
    }

    fn noms(v: &[NoeudSchema<'_>]) -> Vec<String> {
        v.iter().map(|n| n.nom().to_owned()).collect()
    }

    fn parcourir<'c>(n: NoeudSchema<'c>, v: &mut Vec<NoeudSchema<'c>>) {
        v.push(n);
        for e in n.enfants() {
            parcourir(e, v);
        }
    }

    #[test]
    fn schema_riche_nombres_et_defauts() {
        let ctx = compiler_texte(RICHE);
        let ll = noeud(&ctx, "/m:c/ll");
        assert_eq!(ll.genre(), GenreNoeud::ListeFeuilles);
        assert_eq!(ll.defauts(), ["3", "4"]);
        assert_eq!(ll.min_elements(), 0);
        assert_eq!(noeud(&ctx, "/m:c/mn").min_elements(), 2);
        assert_eq!(noeud(&ctx, "/m:c/mn").max_elements(), None);
        assert_eq!(ll.max_elements(), Some(7));
        assert!(!ll.ordonne_par_utilisateur());
        let t = ll.type_feuille().unwrap();
        assert_eq!(t.genre(), GenreType::Uint8);
        assert_eq!(t.plages(), [Plage::entiers(1, 5), Plage::entiers(10, 10)]);
        let d = noeud(&ctx, "/m:c/d");
        assert_eq!(d.defauts(), ["1.5"]);
        let td = d.type_feuille().unwrap();
        assert_eq!(td.genre(), GenreType::Decimal64 { chiffres: 3 });
        assert_eq!(td.nom_typedef().as_deref(), Some("m:dbl"));
        assert_eq!(
            td.plages(),
            [Plage {
                min: crate::schema::Borne::Decimal {
                    mantisse: -5500,
                    chiffres: 3
                },
                max: crate::schema::Borne::Decimal {
                    mantisse: 5500,
                    chiffres: 3
                },
            }]
        );
        assert_eq!(d.canoniser("-5.500").unwrap().texte, "-5.5");
        assert!(d.canoniser("5.501").is_err());
        let b = noeud(&ctx, "/m:c/b").type_feuille().unwrap();
        assert_eq!(b.genre(), GenreType::Binaire);
        assert_eq!(b.longueurs(), [Plage::entiers(1, 4)]);
        let e = noeud(&ctx, "/m:c/e").type_feuille().unwrap();
        assert_eq!(
            e.enumerations(),
            [
                ("a".to_owned(), 5),
                ("b".to_owned(), 6),
                ("c".to_owned(), 7)
            ]
        );
        let i = noeud(&ctx, "/m:c/i").type_feuille().unwrap();
        assert_eq!(i.genre(), GenreType::InstanceIdentifier);
        assert!(!i.exige_instance());
        assert_eq!(noeud(&ctx, "/m:c/ax").genre(), GenreNoeud::Anyxml);
        assert_eq!(noeud(&ctx, "/m:c/ad").genre(), GenreNoeud::Anydata);
        assert!(noeud(&ctx, "/m:c/mand").obligatoire());
        assert!(noeud(&ctx, "/m:c/cond").a_condition_when());
        assert!(!noeud(&ctx, "/m:c/mand").a_condition_when());
    }

    #[test]
    fn schema_riche_motifs_leafref_union() {
        let ctx = compiler_texte(RICHE);
        let s = noeud(&ctx, "/m:c/s");
        let motifs = s.type_feuille().unwrap().motifs();
        assert_eq!(motifs.len(), 2);
        assert_eq!(motifs[0].expression, "[a-z]+");
        assert!(!motifs[0].inverse);
        assert_eq!(motifs[1].expression, ".*x.*");
        assert!(motifs[1].inverse);
        assert_eq!(s.canoniser("abc").unwrap().texte, "abc");
        assert!(s.canoniser("axc").is_err(), "motif inversé");
        assert!(s.canoniser("ABC").is_err(), "premier motif");
        assert!(s.canoniser("").is_err());
        let lr = noeud(&ctx, "/m:c/lr");
        let t = lr.type_feuille().unwrap();
        assert_eq!(t.chemin_leafref().as_deref(), Some("../ll"));
        assert_eq!(t.cible_leafref(), Some(noeud(&ctx, "/m:c/ll")));
        let v = lr.canoniser("5").unwrap();
        assert_eq!((v.texte.as_str(), v.genre), ("5", GenreType::Uint8));
        assert!(lr.canoniser("11").is_err());
        let u = noeud(&ctx, "/m:c/u");
        let v = u.canoniser("abc").unwrap();
        assert_eq!(v.genre, GenreType::Chaine);
        assert_eq!(v.membre_union, Some(0));
        let v = u.canoniser("123").unwrap();
        assert_eq!(v.genre, GenreType::Int16);
        assert_eq!(v.membre_union, Some(1));
        let membres = u.type_feuille().unwrap().membres_union();
        assert_eq!(membres.len(), 2);
        assert_eq!(membres[0].genre(), GenreType::Leafref);
        assert_eq!(membres[0].cible_leafref(), None);
        assert_ne!(membres[0], membres[1]);
        assert_eq!(membres[1], u.type_feuille().unwrap().membres_union()[1]);
        let ident = noeud(&ctx, "/m:c/ident");
        assert_eq!(ident.canoniser("m:d2").unwrap().texte, "m:d2");
        assert_eq!(ident.canoniser("d1").unwrap().texte, "m:d1");
        assert!(ident.canoniser("m:base-id").is_err());
        assert!(ident.canoniser("m:d1:x").is_err());
    }

    #[test]
    fn schema_riche_structure() {
        let ctx = compiler_texte(RICHE);
        let l = noeud(&ctx, "/m:c/l");
        assert_eq!(noms(&l.cles()), ["k2", "k1"]);
        assert_eq!(noms(&l.enfants()), ["k1", "other", "k2"]);
        assert!(l.ordonne_par_utilisateur());
        assert_eq!(l.max_elements(), Some(3));
        assert!(noeud(&ctx, "/m:c/l/k1").est_cle());
        assert!(!noeud(&ctx, "/m:c/l/other").est_cle());
        let c = noeud(&ctx, "/m:c");
        let ch = c.enfants().into_iter().find(|e| e.nom() == "ch").unwrap();
        assert_eq!(ch.genre(), GenreNoeud::Choix);
        assert_eq!(ch.cas_par_defaut().map(|x| x.nom()), Some("short"));
        assert!(!ch.obligatoire());
        assert_eq!(noms(&ch.enfants()), ["short", "alt"]);
        let court = noeud(&ctx, "/m:c/short");
        assert_eq!(
            court.choix_parent().map(|(a, b)| (a.nom(), b.nom())),
            Some(("ch", "short"))
        );
        let n = noeud(&ctx, "/m:c/n");
        assert_eq!(n.genre(), GenreNoeud::Notification);
        assert!(!n.est_config());
        assert_eq!(n.parent_donnees(), Some(c));
        assert_eq!(noms(&n.enfants()), ["x"]);
        let act = noeud(&ctx, "/m:c/act");
        assert_eq!(act.genre(), GenreNoeud::Action);
        assert_eq!(noms(&act.enfants()), ["input", "output"]);
        assert_eq!(
            noeud(&ctx, "/m:c/act/output/o").chemin_schema(),
            "/m:c/act/output/o"
        );
        // Actions et notifications viennent après les données.
        let enfants = noms(&c.enfants());
        let pos = |nom: &str| enfants.iter().position(|e| e == nom).unwrap();
        assert!(pos("n") > pos("cond"));
        assert!(pos("act") > pos("cond"));
        assert!(pos("act") < pos("n"));
        // rpc sans entrée ni sortie, rpc avec entrée seule, notification de premier niveau.
        assert!(noeud(&ctx, "/m:r").enfants().is_empty());
        assert_eq!(noeud(&ctx, "/m:r").genre(), GenreNoeud::Rpc);
        assert_eq!(noms(&noeud(&ctx, "/m:r2").enfants()), ["input"]);
        assert_eq!(noeud(&ctx, "/m:top-n").genre(), GenreNoeud::Notification);
        assert!(noeud(&ctx, "/m:top-n").enfants().is_empty());
        // Les racines ne contiennent ni rpc ni notification.
        let racines: Vec<String> = ctx.racines().iter().map(|r| r.chemin_schema()).collect();
        assert_eq!(racines, ["/m:c"]);
        // Les rpc de premier niveau sont listés à part (pas les notifications ni les actions).
        let rpcs: Vec<String> = ctx.rpcs().iter().map(|r| r.chemin_schema()).collect();
        assert_eq!(rpcs, ["/m:r", "/m:r2"]);
        // Rangs : parcours préfixe, données puis rpc puis notifications.
        let mut vus = Vec::new();
        for r in ctx.racines() {
            parcourir(r, &mut vus);
        }
        for nom in ["/m:r", "/m:r2", "/m:top-n"] {
            parcourir(noeud(&ctx, nom), &mut vus);
        }
        for (i, n) in vus.iter().enumerate() {
            assert_eq!(n.id().rang() as usize, i, "{}", n.chemin_schema());
            assert_eq!(ctx.noeud_par_id(n.id()), Some(*n));
        }
        let hors = crate::contexte::IdNoeudSchema::nouveau(u32::try_from(vus.len()).unwrap() + 1);
        assert_eq!(ctx.noeud_par_id(hors), None);
        // Identités.
        let base = Identite::nouvelle("m", "base-id");
        assert_eq!(ctx.identites_derivees(&base).len(), 2);
    }

    #[test]
    fn lecture_ne_change_rien() {
        let ctx = compiler_texte(RICHE);
        let avant = (ctx.modules(), ctx.empreinte());
        for n in ["/m:c/s", "/m:c/lr", "/m:c/u", "/m:c/ident"] {
            let x = noeud(&ctx, n);
            let _ = x.canoniser("abc");
            let _ = x.canoniser("m:d1");
            let _ = x.type_feuille().map(|t| t.motifs());
        }
        assert!(ctx.noeud("/m:inconnu").is_err());
        assert_eq!((ctx.modules(), ctx.empreinte()), avant);
    }

    #[test]
    fn valeurs_extremes_sans_panique() {
        let ctx = compiler_texte(RICHE);
        let enorme = "a".repeat(1024 * 1024 + 1);
        let limite = "é".repeat(100_000);
        let entrees = [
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
            enorme.as_str(),
            limite.as_str(),
        ];
        let mut tous = Vec::new();
        for r in ctx.racines() {
            parcourir(r, &mut tous);
        }
        for n in tous {
            for e in entrees {
                let _ = n.canoniser(e);
            }
        }
        assert!(matches!(
            noeud(&ctx, "/m:c/s").canoniser(&enorme),
            Err(ErreurYang::ValeurInvalide { .. })
        ));
    }

    #[test]
    fn motifs_en_parallele() {
        let ctx = Arc::new(compiler_texte(RICHE));
        std::thread::scope(|s| {
            for fil in 0..8usize {
                let ctx = Arc::clone(&ctx);
                s.spawn(move || {
                    let n = ctx.noeud("/m:c/s").unwrap();
                    for i in 0..200usize {
                        let bon = "abc".repeat(1 + (i + fil) % 5);
                        assert!(n.canoniser(&bon).is_ok());
                        assert!(n.canoniser("ABC").is_err());
                        assert!(n.canoniser("xx").is_err());
                    }
                });
            }
        });
    }

    #[test]
    fn fonctionnalites_sur_module_implemente_par_reference() {
        let fa = "module fa { namespace \"urn:fa\"; prefix a; feature x; feature y;\n leaf lx { type string; }\n leaf ly { if-feature y; type string; } }";
        let fb = "module fb { namespace \"urn:fb\"; prefix b; import fa { prefix a; }\n leaf r { type leafref { path \"/a:lx\"; } } }";
        let base = || {
            ConstructeurContexte::nouveau()
                .ajouter_import_texte(fa, FormatSource::Yang)
                .unwrap()
                .ajouter_module_texte(fb, FormatSource::Yang)
                .unwrap()
        };
        // fa est implémenté par la référence du leafref ; ses fonctionnalités s'activent.
        let ctx = base()
            .activer_fonctionnalites("fa", &["y"])
            .compiler()
            .unwrap();
        let m = ctx.module("fa").unwrap();
        assert!(m.implemente);
        assert_eq!(m.fonctionnalites_actives, ["y"]);
        assert!(ctx.noeud("/fa:ly").is_ok());
        // Nom inconnu.
        assert_eq!(
            base()
                .activer_fonctionnalites("fa", &["zz"])
                .compiler()
                .err(),
            Some(ErreurYang::FonctionnaliteInconnue {
                module: "fa".to_owned(),
                nom: "zz".to_owned()
            })
        );
        // Module absent.
        assert_eq!(
            base()
                .activer_fonctionnalites("absent", &["x"])
                .compiler()
                .err(),
            Some(ErreurYang::ModuleIntrouvable {
                nom: "absent".to_owned(),
                revision: None
            })
        );
        // Module seulement importé : rien ne le force à être implémenté.
        let seul =
            "module fc { namespace \"urn:fc\"; prefix c; feature x; leaf l { type string; } }";
        let fd = "module fd { namespace \"urn:fd\"; prefix d; import fc { prefix c; } leaf l { type string; } }";
        let r = ConstructeurContexte::nouveau()
            .ajouter_import_texte(seul, FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(fd, FormatSource::Yang)
            .unwrap()
            .activer_fonctionnalites("fc", &["x"])
            .compiler();
        assert!(matches!(r, Err(ErreurYang::Compilation { .. })), "{r:?}");
        // Noms invalides.
        let r = base().activer_fonctionnalites("fa", &["a\0b"]).compiler();
        assert!(matches!(r, Err(ErreurYang::FonctionnaliteInconnue { .. })));
        let r = base().activer_fonctionnalites("fa", &[""]).compiler();
        assert!(matches!(r, Err(ErreurYang::FonctionnaliteInconnue { .. })));
        let r = base()
            .activer_fonctionnalites("1 mauvais", &["x"])
            .compiler();
        assert!(matches!(r, Err(ErreurYang::ModuleIntrouvable { .. })));
    }

    #[test]
    fn import_et_sous_module_depuis_des_textes() {
        let principal = "module p { namespace \"urn:p\"; prefix p;\n import t { prefix t; revision-date 2024-01-01; }\n include s;\n leaf f { type t:nom; } }";
        let t = "module t { namespace \"urn:t\"; prefix t; revision 2024-01-01; typedef nom { type string { length 1..3; } } }";
        let s = "submodule s { belongs-to p { prefix p; } leaf g { type string; } }";
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_import_texte(t, FormatSource::Yang)
            .unwrap()
            .ajouter_import_texte(s, FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(principal, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        let noms: Vec<String> = ctx.modules().into_iter().map(|m| m.nom).collect();
        assert_eq!(noms, ["p", "t"]);
        assert!(!ctx.module("t").unwrap().implemente);
        assert_eq!(
            ctx.module("p").unwrap().sous_modules,
            [("s".to_owned(), None)]
        );
        let f = ctx.noeud("/p:f").unwrap();
        assert_eq!(
            f.type_feuille().unwrap().nom_typedef().as_deref(),
            Some("t:nom")
        );
        assert!(ctx.noeud("/p:g").is_ok());
        assert_eq!(f.canoniser("abc").unwrap().texte, "abc");
        assert!(f.canoniser("abcd").is_err());
    }

    #[test]
    fn module_yin_seul() {
        let yin = "<module name=\"y\" xmlns=\"urn:ietf:params:xml:ns:yang:yin:1\">\n <namespace uri=\"urn:y\"/><prefix value=\"y\"/>\n <leaf name=\"f\"><type name=\"string\"/></leaf>\n</module>";
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_module_texte(yin, FormatSource::Yin)
            .unwrap()
            .compiler()
            .unwrap();
        assert_eq!(ctx.module("y").unwrap().espace_de_noms, "urn:y");
        assert!(ctx.noeud("/y:f").is_ok());
    }

    #[test]
    fn modules_internes_listes_seulement_si_importes() {
        let sans =
            compiler_texte("module a { namespace \"urn:a\"; prefix a; leaf f { type string; } }");
        let noms: Vec<String> = sans.modules().into_iter().map(|m| m.nom).collect();
        assert_eq!(noms, ["a"]);
        let avec = compiler_texte(
            "module a { namespace \"urn:a\"; prefix a; import ietf-yang-types { prefix y; } leaf f { type y:counter32; } }",
        );
        let noms: Vec<String> = avec.modules().into_iter().map(|m| m.nom).collect();
        assert_eq!(noms, ["a", "ietf-yang-types"]);
        assert_ne!(sans.empreinte(), avec.empreinte());
    }

    #[test]
    fn le_contexte_est_fige_apres_compiler() {
        let dossier =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/contexte");
        let apres = |c: ConstructeurContexte| {
            let ctx = c.compiler().unwrap();
            ctx.liaison().etat()
        };
        let avec_chemin = ConstructeurContexte::nouveau()
            .chemin_recherche(&dossier)
            .charger_module("ex-reseau", None)
            .unwrap();
        let (options, chemins, rappel) = apres(avec_chemin);
        assert_eq!(chemins, 0, "aucun chemin de recherche après compiler()");
        assert!(!rappel, "aucun rappel d'import après compiler()");
        let attendu = (ffi::LY_CTX_DISABLE_SEARCHDIRS
            | ffi::LY_CTX_DISABLE_SEARCHDIR_CWD
            | ffi::LY_CTX_NO_YANGLIBRARY
            | ffi::LY_CTX_SET_PRIV_PARSED) as u16;
        assert_eq!(options & attendu, attendu);
        let sans_chemin = ConstructeurContexte::nouveau()
            .ajouter_module_texte(RICHE, FormatSource::Yang)
            .unwrap();
        let (options, chemins, rappel) = apres(sans_chemin);
        assert_eq!((chemins, rappel), (0, false));
        assert_eq!(options & attendu, attendu);
    }

    #[test]
    fn compteur_des_tableaux_libyang() {
        // Tableau synthétique : [compteur u64][éléments].
        let tampon: Vec<u64> = vec![3, 10, 20, 30];
        assert_eq!(tranche(tampon[1..].as_ptr()), [10, 20, 30]);
        let vide: Vec<u64> = vec![0, 99];
        assert!(tranche(vide[1..].as_ptr()).is_empty());
        // Tableau réel : trois identités compilées dans le module.
        let ctx = compiler_texte(
            "module ids { namespace \"urn:ids\"; prefix i; identity a; identity b; identity c; leaf f { type string; } }",
        );
        let mut trouve = false;
        for m in tous_les_modules(ctx.liaison().ctx) {
            let module = reference(m).unwrap();
            if chaine(module.name) == "ids" {
                assert_eq!(tranche(module.identities).len(), 3);
                trouve = true;
            }
        }
        assert!(trouve);
    }

    fn module_imbrique(nom: &str, niveaux: usize) -> String {
        let mut texte = format!("module {nom} {{ namespace \"urn:{nom}\"; prefix p;\n");
        for i in 0..niveaux {
            texte.push_str(&format!("container c{i} {{\n"));
        }
        texte.push_str("leaf f { type string; }\n");
        texte.push_str(&"}".repeat(niveaux));
        texte.push_str("\n}\n");
        texte
    }

    #[test]
    fn imbrication_trop_profonde_refusee() {
        let texte = module_imbrique("prof", PROFONDEUR_MAX + 20);
        let r = ConstructeurContexte::nouveau()
            .ajouter_module_texte(&texte, FormatSource::Yang)
            .unwrap()
            .compiler();
        match r {
            Err(ErreurYang::Compilation {
                module, message, ..
            }) => {
                assert_eq!(module, "prof");
                assert!(message.contains("256"), "{message}");
            }
            autre => panic!("{:?}", autre.map(|_| ())),
        }
        // Juste sous la limite : accepté.
        let texte = module_imbrique("prof2", PROFONDEUR_MAX - 5);
        assert!(compiler_texte(&texte).noeud("/prof2:c0").is_ok());
    }

    #[test]
    fn revision_deja_implementee_par_libyang() {
        // `charger_module` d'une autre révision que le texte implémenté : libyang tranche.
        let v1 = "module r { namespace \"urn:r\"; prefix r; revision 2023-01-01; leaf a { type string; } }";
        let v2 = "module r { namespace \"urn:r\"; prefix r; revision 2024-01-01; leaf a { type string; } }";
        let r = ConstructeurContexte::nouveau()
            .ajouter_import_texte(v1, FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(v2, FormatSource::Yang)
            .unwrap()
            .charger_module("r", Some("2023-01-01"))
            .unwrap()
            .compiler();
        assert!(
            matches!(
                r,
                Err(ErreurYang::RevisionEnConflit { .. }) | Err(ErreurYang::Compilation { .. })
            ),
            "{r:?}"
        );
    }

    const MODELE_EXPR: &str = r#"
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
    fn expressions_racine_rpc_et_liste_de_feuilles() {
        let ctx = compiler_texte(MODELE_EXPR);
        // `when` d'un `uses` de premier niveau : le contexte est la racine, les deux feuilles sont
        // les nœuds ajoutés.
        let w = noeud(&ctx, "/e:g1").conditions_when();
        assert_eq!(w.len(), 1);
        assert!(w[0].contexte_parent);
        assert_eq!(w[0].noeuds_ajoutes, ["/e:g1", "/e:g2"]);
        assert_eq!(w[0].contrainte.module_definition, "e");
        assert_eq!(w[0].contrainte.prefixes, [("e".to_owned(), "e".to_owned())]);
        assert!(noeud(&ctx, "/e:racine").conditions_when().is_empty());
        // `must` d'une entrée de `rpc` (le nœud `input` porte la contrainte).
        let entree = noeud(&ctx, "/e:r").enfants()[0];
        let m = entree.contraintes_must();
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].texte, "x > 1");
        assert_eq!(m[0].etiquette_application.as_deref(), Some("petit"));
        assert!(entree.enfants()[0].contraintes_must().is_empty());
        // `leafref` d'une liste de feuilles.
        let t = noeud(&ctx, "/e:ll").type_feuille().unwrap();
        assert_eq!(t.contexte_leafref().map(|c| c.0), Some("e".to_owned()));
    }

    #[test]
    fn unique_ecrit_et_unique_ajoute_par_deviation() {
        let ctx = compiler_texte(MODELE_EXPR);
        assert_eq!(
            noeud(&ctx, "/e:l").clauses_unique(),
            [vec!["a".to_owned(), "b".to_owned()], vec!["c/d".to_owned()]]
        );
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_module_texte(MODELE_EXPR, FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(DEVIATION_UNIQUE, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        assert_eq!(
            noeud(&ctx, "/e:l").clauses_unique(),
            [
                vec!["a".to_owned(), "b".to_owned()],
                vec!["c/d".to_owned()],
                vec!["b".to_owned()]
            ]
        );
    }

    #[test]
    fn motif_texte_vide_nul_et_limites() {
        let ctx = compiler_texte(MODELE_EXPR);
        assert_eq!(ctx.motif_correspond("a*", false, ""), Ok(true));
        assert_eq!(ctx.motif_correspond("a+", false, ""), Ok(false));
        assert_eq!(ctx.motif_correspond("a+", true, ""), Ok(true));
        assert!(ctx.motif_correspond("a", false, "a\0b").is_err());
        assert!(ctx.motif_correspond("a\0", false, "a").is_err());
        let e = ctx.motif_correspond("(", false, "a");
        assert!(matches!(e, Err(ErreurYang::Libyang { .. })), "{e:?}");
        // Une erreur n'empêche pas l'appel suivant.
        assert_eq!(ctx.motif_correspond("[a-c]+", false, "abc"), Ok(true));
    }

    #[test]
    fn motif_limite_pcre2_sans_fuite_ni_blocage() {
        let ctx = compiler_texte(MODELE_EXPR);
        let long = format!("{}b", "a".repeat(60));
        for _ in 0..3 {
            let e = ctx.motif_correspond("(.*a){25}", false, &long);
            assert!(matches!(e, Err(ErreurYang::Libyang { .. })), "{e:?}");
            // L'appel suivant, correct, n'est pas gêné par l'erreur précédente.
            assert_eq!(ctx.motif_correspond("a+b", false, &long), Ok(true));
        }
    }

    #[test]
    fn unique_apres_deviate_delete_et_a_travers_un_choix() {
        let modele = r#"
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
        let sans = compiler_texte(modele);
        assert_eq!(
            noeud(&sans, "/u:l").clauses_unique(),
            [vec!["a", "b"], vec!["c", "d"], vec!["e"]]
        );
        let avec = ConstructeurContexte::nouveau()
            .ajouter_module_texte(modele, FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(deviation, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        assert_eq!(
            noeud(&avec, "/u:l").clauses_unique(),
            [vec!["c", "d"], vec!["e"]]
        );
    }

    #[test]
    fn prefixe_d_un_sous_module_pour_un_autre_module() {
        let autre = "module aut { namespace \"urn:aut\"; prefix a; leaf v { type uint32; } }";
        let tiers = "module tie { namespace \"urn:tie\"; prefix t; leaf v { type uint32; } }";
        let sous = "submodule sub { belongs-to prin { prefix p; } import aut { prefix x; } \
                    leaf s { type uint32; must \"/x:v > 0\"; } }";
        let prin = "module prin { namespace \"urn:prin\"; prefix p; import tie { prefix x; } \
                    include sub; leaf m { type uint32; must \"/x:v > 0\"; } }";
        let ctx = ConstructeurContexte::nouveau()
            .ajouter_import_texte(autre, FormatSource::Yang)
            .unwrap()
            .ajouter_import_texte(tiers, FormatSource::Yang)
            .unwrap()
            .ajouter_import_texte(sous, FormatSource::Yang)
            .unwrap()
            .ajouter_module_texte(prin, FormatSource::Yang)
            .unwrap()
            .compiler()
            .unwrap();
        let x_de = |chemin: &str| {
            let m = noeud(&ctx, chemin).contraintes_must();
            assert_eq!(m.len(), 1);
            assert_eq!(m[0].module_definition, "prin");
            let xs: Vec<&(String, String)> =
                m[0].prefixes.iter().filter(|(p, _)| p == "x").collect();
            assert_eq!(xs.len(), 1, "{:?}", m[0].prefixes);
            xs[0].1.clone()
        };
        assert_eq!(x_de("/prin:m"), "tie");
        // Écrit dans le sous-module : son `x` désigne `aut`, pas le `x` du module principal.
        assert_eq!(x_de("/prin:s"), "aut");
    }
}

#[cfg(test)]
mod tests_extensions {
    use super::*;
    use crate::contexte::{ConstructeurContexte, FormatSource};
    use crate::erreurs::RaisonExtension;

    fn dossier(nom: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nos-yang-wp310-{}-{nom}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn fourni(nom: &str, revision: Option<&str>, texte: &str, format: FormatSource) -> TexteModule {
        TexteModule {
            nom: nom.to_owned(),
            revision: revision.map(str::to_owned),
            texte: texte.to_owned(),
            format,
        }
    }

    // exigence: BRIEF-TEST-1
    #[test]
    fn source_disque_textes_fournis_puis_fichiers() {
        let d = dossier("source");
        for (fichier, contenu) in [
            ("m.yang", "sans-revision"),
            ("m@2020-01-01.yang", "rev-2020"),
            ("m@2021-06-01.yang", "rev-2021"),
            ("n@2020-01-01.yang", "n-2020"),
            ("lisez-moi.txt", "pas un module"),
        ] {
            std::fs::write(d.join(fichier), contenu).unwrap();
        }
        let textes = [
            fourni("f", Some("2020-01-01"), "f-2020", FormatSource::Yang),
            fourni("f", Some("2022-01-01"), "f-2022", FormatSource::Yang),
            fourni("g", None, "<module/>", FormatSource::Yin),
        ];
        let chemins = [d.clone(), d.join("absent")];
        let s = SourceDisque {
            textes: &textes,
            chemins: &chemins,
            fichiers: std::cell::OnceCell::new(),
        };
        // Textes fournis d'abord : la révision demandée, sinon la plus récente.
        assert_eq!(s.texte("f", None).as_deref(), Some("f-2022"));
        assert_eq!(s.texte("f", Some("2020-01-01")).as_deref(), Some("f-2020"));
        assert_eq!(s.texte("f", Some("1999-01-01")), None);
        // Un texte YIN n'est pas du YANG : ignoré.
        assert_eq!(s.texte("g", None), None);
        // Fichiers ensuite : la révision demandée, sinon la plus récente.
        assert_eq!(s.texte("m", None).as_deref(), Some("rev-2021"));
        assert_eq!(
            s.texte("m", Some("2020-01-01")).as_deref(),
            Some("rev-2020")
        );
        // Révision demandée absente : le fichier sans révision dans son nom la remplace.
        assert_eq!(
            s.texte("m", Some("1999-01-01")).as_deref(),
            Some("sans-revision")
        );
        assert_eq!(s.texte("n", Some("2020-01-01")).as_deref(), Some("n-2020"));
        assert_eq!(s.texte("n", Some("1999-01-01")), None);
        assert_eq!(s.texte("lisez-moi", None), None);
        assert_eq!(s.texte("absent", None), None);
        let _ = std::fs::remove_dir_all(&d);
    }

    const DEF: &str = "module d { namespace \"urn:d\"; prefix d; extension sans; }";

    fn compiler(corps: &str) -> Result<crate::contexte::ContexteYang, ErreurYang> {
        let m = format!(
            "module m {{ namespace \"urn:m\"; prefix m; import d {{ prefix p; }} {corps} }}"
        );
        ConstructeurContexte::nouveau()
            .ajouter_import_texte(DEF, FormatSource::Yang)?
            .ajouter_module_texte(&m, FormatSource::Yang)?
            .compiler()
    }

    // exigence: RFC7950-7.19-MUST-2
    #[test]
    fn extension_invalide_passe_avant_compilation() {
        let compilation = "leaf l { type leafref { path \"/absent\"; } }";
        // Sans faute d'extension, l'erreur de compilation de libyang est rendue telle quelle.
        let e = compiler(compilation).expect_err("compilation refusée");
        assert!(matches!(e, ErreurYang::Compilation { .. }), "{e:?}");
        // Avec un argument en trop (que libyang accepte), `ExtensionInvalide` passe avant.
        let e = compiler(&format!("container c {{ p:sans \"x\"; }} {compilation}"))
            .expect_err("erreur");
        assert!(
            matches!(
                &e,
                ErreurYang::ExtensionInvalide { module, extension, raison, .. }
                    if module == "m" && extension == "p:sans"
                        && *raison == RaisonExtension::ArgumentInattendu
            ),
            "{e:?}"
        );
        // Une extension bien formée n'ajoute aucune erreur.
        assert!(compiler("container c { p:sans; }").is_ok());
    }
}
