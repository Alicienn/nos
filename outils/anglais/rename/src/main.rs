use proc_macro2::{Ident, TokenTree};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use syn::visit::{self, Visit};

const USAGE: &str =
    "Usage: nos-rename <inventory|check-collisions|apply|serde-keys|rewrite-data> [options]";
const DEFAULT_ROOTS: &[&str] = &[
    "crates",
    "fuzz",
    "tests",
    "profils",
    "bench",
    "banc",
    "deploiement",
    "demo",
];

#[derive(Default)]
struct Args {
    command: String,
    root: PathBuf,
    includes: Vec<PathBuf>,
    format: String,
    out: Option<PathBuf>,
    values: HashMap<String, Vec<String>>,
    flags: HashSet<String>,
}
#[derive(Clone)]
struct Row {
    fields: Vec<String>,
}
#[derive(Clone, Serialize)]
struct Inv {
    ident: String,
    kinds: String,
    count: usize,
    files: usize,
    french: String,
    first_location: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    occurrences: Option<Vec<String>>,
}
#[derive(Default)]
struct Found {
    locations: Vec<(String, String)>,
    kinds: BTreeSet<String>,
}

fn main() {
    let code = match run() {
        Ok(n) => n,
        Err((n, e)) => {
            eprintln!("{e}");
            n
        }
    };
    std::process::exit(code);
}
fn run() -> Result<i32, (i32, String)> {
    let args = parse_args()?;
    match args.command.as_str() {
        "inventory" => inventory(&args),
        "check-collisions" => collisions(&args),
        "apply" => apply(&args),
        "serde-keys" => serde_keys(&args),
        "rewrite-data" => rewrite_data(&args),
        "-h" | "--help" => {
            println!("{USAGE}");
            Ok(0)
        }
        _ => Err((2, format!("{USAGE}\nunknown subcommand"))),
    }
}
fn parse_args() -> Result<Args, (i32, String)> {
    let mut it = env::args().skip(1);
    let command = it.next().unwrap_or_else(|| "--help".into());
    let mut a = Args {
        command,
        root: PathBuf::from("."),
        format: "tsv".into(),
        ..Args::default()
    };
    while let Some(k) = it.next() {
        if k == "-h" || k == "--help" {
            println!("{USAGE}");
            std::process::exit(0);
        }
        if k.starts_with("--") {
            match k.as_str() {
                "--root" | "--include" | "--format" | "--out" | "--lexicon" | "--glossary"
                | "--files" | "--report" | "--serde-keys" | "--serde-keys-out" | "--specs"
                | "--done" => {
                    let v = it.next().ok_or((2, format!("missing value for {k}")))?;
                    if k == "--root" {
                        a.root = v.into()
                    } else if k == "--include" {
                        a.includes.push(v.into())
                    } else if k == "--format" {
                        a.format = v
                    } else if k == "--out" {
                        a.out = Some(v.into())
                    } else if k == "--files" && a.command == "rewrite-data" {
                        a.values
                            .entry("--files-pattern".into())
                            .or_default()
                            .push(v)
                    } else {
                        a.values.entry(k).or_default().push(v)
                    }
                }
                "--only-french" | "--words" | "--paths" | "--with-occurrences" | "--dry-run"
                | "--values" => {
                    a.flags.insert(k);
                }
                _ => return Err((2, format!("unknown option {k}"))),
            }
        } else {
            a.values
                .entry("--files-pattern".into())
                .or_default()
                .push(k);
        }
    }
    if !["tsv", "json"].contains(&a.format.as_str()) {
        return Err((2, "--format must be tsv or json".into()));
    }
    Ok(a)
}
fn one<'a>(a: &'a Args, k: &str) -> Result<&'a str, (i32, String)> {
    a.values
        .get(k)
        .and_then(|v| v.first())
        .map(String::as_str)
        .ok_or((2, format!("required option {k} missing")))
}
fn output(a: &Args, bytes: &[u8]) -> Result<(), (i32, String)> {
    if let Some(p) = &a.out {
        fs::write(p, bytes).map_err(|e| (4, format!("cannot write {}: {e}", p.display())))
    } else {
        io::stdout()
            .write_all(bytes)
            .map_err(|e| (4, e.to_string()))
    }
}
fn parse_tsv(path: &Path, cols: usize) -> Result<Vec<Row>, (i32, String)> {
    let s = fs::read_to_string(path)
        .map_err(|e| (4, format!("cannot read {}: {e}", path.display())))?;
    let mut out = Vec::new();
    for (i, l) in s.lines().enumerate() {
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let fields = l
            .split('\t')
            .map(unescape)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| (2, format!("{}:{}: {e}", path.display(), i + 1)))?;
        if fields.len() != cols {
            return Err((
                2,
                format!("{}:{}: expected {cols} columns", path.display(), i + 1),
            ));
        }
        out.push(Row { fields });
    }
    Ok(out)
}
fn unescape(s: &str) -> Result<String, String> {
    let mut o = String::new();
    let mut c = s.chars();
    while let Some(x) = c.next() {
        if x == '\\' {
            match c.next() {
                Some('t') => o.push('\t'),
                Some('n') => o.push('\n'),
                Some('\\') => o.push('\\'),
                _ => return Err("invalid escape".into()),
            }
        } else {
            o.push(x)
        }
    }
    Ok(o)
}
fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('\t', "\\t")
        .replace('\n', "\\n")
}
fn tsv(rows: impl IntoIterator<Item = Vec<String>>) -> Vec<u8> {
    rows.into_iter()
        .map(|r| r.iter().map(|s| escape(s)).collect::<Vec<_>>().join("\t") + "\n")
        .collect::<String>()
        .into_bytes()
}
fn root_path(a: &Args, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        a.root.join(p)
    }
}
fn rust_files(a: &Args) -> Result<Vec<PathBuf>, (i32, String)> {
    let roots = if a.includes.is_empty() {
        if a.root.join("crates").exists() {
            DEFAULT_ROOTS
                .iter()
                .map(PathBuf::from)
                .filter(|p| a.root.join(p).exists())
                .collect::<Vec<_>>()
        } else {
            vec![PathBuf::from(".")]
        }
    } else {
        a.includes.clone()
    };
    let mut files = BTreeSet::new();
    for r in roots {
        let p = root_path(a, &r);
        if !p.exists() {
            return Err((2, format!("include path does not exist: {}", p.display())));
        }
        if p.is_file() {
            if p.extension().is_some_and(|e| e == "rs") {
                files.insert(p);
            }
            continue;
        }
        for ent in walkdir::WalkDir::new(&p)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let n = e.file_name().to_string_lossy();
                !e.file_type().is_dir()
                    || !matches!(
                        n.as_ref(),
                        "target" | ".git" | "outils" | "agentwork" | "connaissances"
                    )
            })
        {
            let ent = ent.map_err(|e| (4, e.to_string()))?;
            if ent.file_type().is_file() && ent.path().extension().is_some_and(|x| x == "rs") {
                files.insert(ent.path().to_path_buf());
            }
        }
    }
    Ok(files.into_iter().collect())
}
fn rel(a: &Args, p: &Path) -> String {
    p.strip_prefix(&a.root)
        .unwrap_or(p)
        .to_string_lossy()
        .replace('\\', "/")
}
fn ident_key(i: &Ident) -> String {
    i.to_string().trim_start_matches("r#").to_string()
}
fn collect_decl(file: &syn::File) -> HashMap<(usize, usize), String> {
    struct V(HashMap<(usize, usize), String>);
    impl<'ast> Visit<'ast> for V {
        fn visit_item_fn(&mut self, n: &'ast syn::ItemFn) {
            put(&mut self.0, &n.sig.ident, "fn");
            visit::visit_item_fn(self, n)
        }
        fn visit_impl_item_fn(&mut self, n: &'ast syn::ImplItemFn) {
            put(&mut self.0, &n.sig.ident, "method");
            visit::visit_impl_item_fn(self, n)
        }
        fn visit_trait_item_fn(&mut self, n: &'ast syn::TraitItemFn) {
            put(&mut self.0, &n.sig.ident, "method");
            visit::visit_trait_item_fn(self, n)
        }
        fn visit_item_struct(&mut self, n: &'ast syn::ItemStruct) {
            put(&mut self.0, &n.ident, "struct");
            for f in &n.fields {
                if let Some(i) = &f.ident {
                    put(&mut self.0, i, "field")
                }
            }
            visit::visit_item_struct(self, n)
        }
        fn visit_item_enum(&mut self, n: &'ast syn::ItemEnum) {
            put(&mut self.0, &n.ident, "enum");
            for v in &n.variants {
                put(&mut self.0, &v.ident, "variant");
                for f in &v.fields {
                    if let Some(i) = &f.ident {
                        put(&mut self.0, i, "field")
                    }
                }
            }
            visit::visit_item_enum(self, n)
        }
        fn visit_item_trait(&mut self, n: &'ast syn::ItemTrait) {
            put(&mut self.0, &n.ident, "trait");
            visit::visit_item_trait(self, n)
        }
        fn visit_item_type(&mut self, n: &'ast syn::ItemType) {
            put(&mut self.0, &n.ident, "type");
            visit::visit_item_type(self, n)
        }
        fn visit_item_const(&mut self, n: &'ast syn::ItemConst) {
            put(&mut self.0, &n.ident, "const");
            visit::visit_item_const(self, n)
        }
        fn visit_item_static(&mut self, n: &'ast syn::ItemStatic) {
            put(&mut self.0, &n.ident, "static");
            visit::visit_item_static(self, n)
        }
        fn visit_item_mod(&mut self, n: &'ast syn::ItemMod) {
            put(&mut self.0, &n.ident, "mod");
            visit::visit_item_mod(self, n)
        }
        fn visit_item_macro(&mut self, n: &'ast syn::ItemMacro) {
            if let Some(i) = &n.ident {
                put(&mut self.0, i, "macro")
            }
            visit::visit_item_macro(self, n)
        }
        fn visit_local(&mut self, n: &'ast syn::Local) {
            if let syn::Pat::Ident(p) = &n.pat {
                put(&mut self.0, &p.ident, "local")
            }
            visit::visit_local(self, n)
        }
        fn visit_pat_type(&mut self, n: &'ast syn::PatType) {
            if let syn::Pat::Ident(p) = n.pat.as_ref() {
                put(&mut self.0, &p.ident, "param")
            }
            visit::visit_pat_type(self, n)
        }
        fn visit_lifetime(&mut self, n: &'ast syn::Lifetime) {
            let s = n.ident.span().start();
            self.0.insert((s.line, s.column), "lifetime".into());
        }
    }
    fn put(m: &mut HashMap<(usize, usize), String>, i: &Ident, k: &str) {
        let s = i.span().start();
        m.insert((s.line, s.column), k.into());
    }
    let mut v = V(HashMap::new());
    v.visit_file(file);
    v.0
}
fn split_words(s: &str) -> Vec<String> {
    let c: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut buf = String::new();
    for (i, &ch) in c.iter().enumerate() {
        if ch == '_' || ch.is_ascii_digit() {
            if !buf.is_empty() {
                out.push(buf.to_lowercase());
                buf.clear()
            }
            continue;
        }
        let boundary = i > 0
            && ch.is_ascii_uppercase()
            && ((c[i - 1].is_ascii_lowercase())
                || (i + 1 < c.len()
                    && c[i + 1].is_ascii_lowercase()
                    && c[i - 1].is_ascii_uppercase()));
        if boundary && !buf.is_empty() {
            out.push(buf.to_lowercase());
            buf.clear()
        }
        buf.push(ch);
    }
    if !buf.is_empty() {
        out.push(buf.to_lowercase())
    }
    out
}
fn lexicon(a: &Args) -> Result<HashMap<String, (String, bool)>, (i32, String)> {
    let mut m = HashMap::new();
    if let Some(p) = a.values.get("--lexicon").and_then(|v| v.first()) {
        for r in parse_tsv(&root_path(a, Path::new(p)), 3)? {
            m.insert(
                r.fields[0].clone(),
                (
                    r.fields[1].clone(),
                    r.fields[2].split(',').any(|x| x == "same"),
                ),
            );
        }
    }
    Ok(m)
}
fn is_french(s: &str, l: &HashMap<String, (String, bool)>) -> bool {
    let lower = s.to_lowercase();
    if lower.chars().any(|c| "àâäçéèêëîïôöùûüÿœæ".contains(c)) {
        return true;
    }
    split_words(s)
        .iter()
        .any(|w| l.get(w).is_some_and(|(en, same)| en != w && !same))
}
fn inventory(a: &Args) -> Result<i32, (i32, String)> {
    let files = rust_files(a)?;
    let lex = lexicon(a)?;
    let mut all: BTreeMap<String, Found> = BTreeMap::new();
    let mut declared = HashSet::new();
    let mut occurrence_map = BTreeMap::<String, Vec<String>>::new();
    for p in &files {
        let src = fs::read_to_string(p).map_err(|e| (4, format!("{}: {e}", p.display())))?;
        let parsed = syn::parse_file(&src).map_err(|e| (3, format!("{}: {e}", p.display())))?;
        let decl = collect_decl(&parsed);
        let ts = src
            .parse::<proc_macro2::TokenStream>()
            .map_err(|e| (3, format!("{}: {e}", p.display())))?;
        let f = rel(a, p);
        fn walk(
            t: &proc_macro2::TokenStream,
            srcfile: &str,
            decl: &HashMap<(usize, usize), String>,
            all: &mut BTreeMap<String, Found>,
            declared: &mut HashSet<String>,
            oc: &mut BTreeMap<String, Vec<String>>,
        ) {
            for x in t.clone() {
                match x {
                    TokenTree::Ident(i) => {
                        let n = ident_key(&i);
                        let st = i.span().start();
                        let loc = format!("{}:{}:{}", srcfile, st.line, st.column + 1);
                        let e = all.entry(n.clone()).or_default();
                        e.locations.push((srcfile.into(), loc.clone()));
                        if let Some(k) = decl.get(&(st.line, st.column)) {
                            e.kinds.insert(k.clone());
                            declared.insert(n.clone());
                        }
                        oc.entry(n).or_default().push(loc);
                    }
                    TokenTree::Group(g) => walk(&g.stream(), srcfile, decl, all, declared, oc),
                    _ => {}
                }
            }
        }
        walk(&ts, &f, &decl, &mut all, &mut declared, &mut occurrence_map);
    }
    let mut rows = Vec::new();
    for (name, mut f) in all {
        f.locations.sort();
        let isref = !declared.contains(&name);
        if isref {
            f.kinds.insert("ref".into());
        }
        let french = if isref {
            "no"
        } else if a.values.contains_key("--lexicon") {
            if is_french(&name, &lex) { "yes" } else { "no" }
        } else {
            "unknown"
        };
        if a.flags.contains("--only-french") && french != "yes" {
            continue;
        }
        let occ = occurrence_map.remove(&name).unwrap_or_default();
        let mut file_set = BTreeSet::new();
        for (path, _) in &f.locations {
            file_set.insert(path.clone());
        }
        let kinds = f.kinds.into_iter().collect::<Vec<_>>().join(",");
        rows.push(Inv {
            ident: name.clone(),
            kinds,
            count: occ.len(),
            files: file_set.len(),
            french: french.into(),
            first_location: f.locations.first().map(|x| x.1.clone()).unwrap_or_default(),
            occurrences: a.flags.contains("--with-occurrences").then_some(occ),
        });
    }
    if a.flags.contains("--paths") {
        let mut paths = Vec::new();
        let roots = if a.includes.is_empty() {
            if a.root.join("crates").exists() {
                DEFAULT_ROOTS
                    .iter()
                    .map(PathBuf::from)
                    .filter(|p| a.root.join(p).exists())
                    .collect::<Vec<_>>()
            } else {
                vec![PathBuf::from(".")]
            }
        } else {
            a.includes.clone()
        };
        for r in roots {
            for en in walkdir::WalkDir::new(root_path(a, &r))
                .into_iter()
                .filter_entry(|e| {
                    let n = e.file_name().to_string_lossy();
                    !e.file_type().is_dir()
                        || !matches!(
                            n.as_ref(),
                            "target" | ".git" | "outils" | "agentwork" | "connaissances"
                        )
                })
            {
                let en = en.map_err(|e| (4, e.to_string()))?;
                let p = en.path();
                if p == a.root {
                    continue;
                }
                let name = p.file_name().unwrap_or_default().to_string_lossy();
                let noext = name.rsplit_once('.').map(|x| x.0).unwrap_or(&name);
                let fr = if !a.values.contains_key("--lexicon") {
                    "unknown"
                } else if is_french(noext, &lex) {
                    "yes"
                } else {
                    "no"
                };
                paths.push(vec![
                    rel(a, p),
                    if en.file_type().is_dir() {
                        "dir"
                    } else {
                        "file"
                    }
                    .into(),
                    fr.into(),
                ]);
            }
        }
        paths.sort();
        let o = tsv(paths);
        output(a, &o)?;
        return Ok(0);
    }
    if a.flags.contains("--words") {
        let mut words: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
        for r in &rows {
            for w in split_words(&r.ident) {
                let e = words.entry(w).or_default();
                e.0 += r.count;
                e.1.insert(r.ident.clone());
            }
        }
        let out = words.into_iter().map(|(w, (n, ids))| {
            vec![
                w,
                n.to_string(),
                ids.into_iter().collect::<Vec<_>>().join(","),
            ]
        });
        output(a, &tsv(out))?;
        return Ok(0);
    }
    rows.sort_by(|x, y| x.ident.cmp(&y.ident));
    if a.format == "json" {
        let data = serde_json::to_vec(&rows).map_err(|e| (4, e.to_string()))?;
        output(a, &data)?
    } else {
        let mut out = Vec::new();
        for r in rows {
            out.extend(tsv([vec![
                r.ident.clone(),
                r.kinds,
                r.count.to_string(),
                r.files.to_string(),
                r.french,
                r.first_location,
            ]]));
            if let Some(occ) = r.occurrences {
                for loc in occ {
                    out.extend(tsv([vec!["occurrence".into(), r.ident.clone(), loc]]));
                }
            }
        }
        output(a, &out)?
    }
    Ok(0)
}
fn glossary(a: &Args) -> Result<Vec<Row>, (i32, String)> {
    parse_tsv(Path::new(one(a, "--glossary")?), 3)
}
fn keyword(s: &str) -> bool {
    "as async await break const continue crate dyn else enum extern false fn for if impl in let loop match mod move mut pub ref return self Self static struct super trait true type use where while abstract become box do final macro override priv typeof unsized virtual yield try gen _".split_whitespace().any(|x| x == s) || (s.starts_with("un") && s.ends_with("safe") && s.len() == 6)
}
fn ascii_ident(s: &str) -> bool {
    let mut c = s.chars();
    c.next()
        .is_some_and(|x| x == '_' || x.is_ascii_alphabetic())
        && c.all(|x| x == '_' || x.is_ascii_alphanumeric())
}
fn case_family(s: &str) -> u8 {
    if s.contains('_') {
        if s.chars().all(|c| !c.is_ascii_lowercase() || c == '_') {
            3
        } else {
            1
        }
    } else if s.chars().next().is_some_and(char::is_uppercase) {
        2
    } else {
        1
    }
}
fn collisions(a: &Args) -> Result<i32, (i32, String)> {
    let g = glossary(a)?;
    let mut hits: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut keys = HashMap::<String, Row>::new();
    for r in &g {
        let fr = &r.fields[0];
        let en = &r.fields[1];
        if let Some(prev) = keys.get(fr) {
            hits.insert(vec![
                "C1".into(),
                fr.clone(),
                prev.fields[1].clone(),
                en.clone(),
                "glossary".into(),
                "".into(),
            ]);
        } else {
            keys.insert(fr.clone(), r.clone());
        }
        if keyword(en) || !ascii_ident(en) {
            hits.insert(vec![
                "C2".into(),
                fr.clone(),
                "".into(),
                en.clone(),
                "glossary".into(),
                "".into(),
            ]);
        }
        if case_family(fr) != case_family(en) {
            hits.insert(vec![
                "C5".into(),
                fr.clone(),
                "".into(),
                en.clone(),
                "glossary".into(),
                "".into(),
            ]);
        }
    }
    for r in &g {
        if keys.contains_key(&r.fields[1]) {
            hits.insert(vec![
                "C4".into(),
                r.fields[0].clone(),
                r.fields[1].clone(),
                r.fields[1].clone(),
                "glossary".into(),
                "".into(),
            ]);
        }
    }
    let fs = rust_files(a)?;
    for p in fs {
        let src = fs::read_to_string(&p).map_err(|e| (4, e.to_string()))?;
        let file = syn::parse_file(&src).map_err(|e| (3, format!("{}: {e}", p.display())))?;
        for item in file.items {
            if let syn::Item::Struct(st) = item {
                let scope = format!("{}::{}", rel(a, &p), st.ident);
                let names = st
                    .fields
                    .iter()
                    .filter_map(|f| f.ident.as_ref().map(ToString::to_string))
                    .collect::<Vec<_>>();
                let mut resolved = HashMap::<String, String>::new();
                for name in names {
                    let target = map_target(&g, &name);
                    if let Some(previous) = resolved.insert(target.clone(), name.clone())
                        && previous != name
                    {
                        hits.insert(vec![
                            "C3".into(),
                            previous,
                            name.clone(),
                            target.clone(),
                            scope.clone(),
                            rel(a, &p),
                        ]);
                    }
                }
            }
        }
    }
    let out = tsv(hits);
    let found = !out.is_empty();
    output(a, &out)?;
    Ok(if found { 1 } else { 0 })
}
fn map_target(rows: &[Row], name: &str) -> String {
    rows.iter()
        .find(|r| r.fields[0] == name)
        .map(|r| r.fields[1].clone())
        .unwrap_or_else(|| name.to_string())
}
fn apply(a: &Args) -> Result<i32, (i32, String)> {
    let g = glossary(a)?;
    let mut map = BTreeMap::new();
    for r in &g {
        map.insert(r.fields[0].clone(), r.fields[1].clone());
    }
    // A target that is also a source key (`fichier` → `file` while `file` → `queue`) is allowed: every token is
    // rewritten once, in a single pass, so the result does not depend on the order of the glossary.
    if map.len() != g.len()
        || g.iter()
            .any(|r| keyword(&r.fields[1]) || !ascii_ident(&r.fields[1]))
    {
        return Ok(1);
    }
    let files = rust_files(a)?;
    let mut declarations = HashSet::new();
    let mut plan: BTreeMap<PathBuf, Vec<u8>> = BTreeMap::new();
    let mut report = Vec::<Vec<String>>::new();
    let mut touched = HashSet::new();
    let mut file_moves: Vec<(PathBuf, PathBuf, String, String, String)> = Vec::new();
    // Two passes: every declaration of the workspace is known before any file is rewritten, so a use that
    // appears in a file read before the declaring file is renamed too.
    let mut sources = Vec::with_capacity(files.len());
    for p in &files {
        let src = fs::read_to_string(p).map_err(|e| (4, format!("{}: {e}", p.display())))?;
        syn::parse_file(&src).map_err(|e| (3, format!("{}: {e}", p.display())))?;
        declarations.extend(declared_names(&src, &map));
        sources.push(src);
    }
    for (p, src) in files.iter().zip(sources) {
        let transformed = transform_rust(a, p, &src, &map, &declarations, &mut report);
        if transformed != src {
            plan.insert(p.clone(), transformed.into_bytes());
            touched.insert(p.clone());
        }
    }
    for key in map.keys() {
        if !declarations.contains(key) {
            eprintln!("unused glossary key: {key}");
        }
    }
    if let Some(v) = a.values.get("--files").and_then(|x| x.first()) {
        let fpath = root_path(a, Path::new(v));
        for r in parse_tsv(&fpath, 3)? {
            let old = root_path(a, Path::new(&r.fields[0]));
            let new = root_path(a, Path::new(&r.fields[1]));
            if new.exists() {
                return Ok(1);
            }
            if old.exists() {
                let old_name = old
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let new_name = new
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let old_stem = old
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let new_stem = new
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                file_moves.push((
                    old.clone(),
                    new.clone(),
                    old_name.clone(),
                    new_name.clone(),
                    r.fields[2].clone(),
                ));
                report.push(vec![
                    rel(a, &old),
                    "path".into(),
                    r.fields[0].clone(),
                    r.fields[1].clone(),
                    "1".into(),
                ]);
                // References in source, manifests and data files are planned before any write.
                for entry in walkdir::WalkDir::new(&a.root)
                    .into_iter()
                    .filter_entry(|e| {
                        let n = e.file_name().to_string_lossy();
                        !e.file_type().is_dir()
                            || !matches!(
                                n.as_ref(),
                                "target" | ".git" | "outils" | "agentwork" | "connaissances"
                            )
                    })
                {
                    let entry = entry.map_err(|e| (4, e.to_string()))?;
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let path = entry.path();
                    if path == old || plan.contains_key(path) {
                        continue;
                    }
                    let ext = path.extension().and_then(|x| x.to_str()).unwrap_or("");
                    if !["rs", "yaml", "yml", "json", "toml", "md", "sh"].contains(&ext)
                        && path.file_name().is_none_or(|n| n != "Cargo.toml")
                    {
                        continue;
                    }
                    let Ok(mut text) = fs::read_to_string(path) else {
                        continue;
                    };
                    let before = text.clone();
                    text = text.replace(&old_name, &new_name);
                    if old_stem != old_name {
                        text = text.replace(&old_stem, &new_stem);
                    }
                    if let Some((alias_old, alias_new)) = r.fields[2].split_once("->") {
                        text = text.replace(alias_old, alias_new);
                    }
                    if text != before {
                        plan.insert(path.to_path_buf(), text.into_bytes());
                    }
                }
            }
        }
    }
    if let Some(spec) = a.values.get("--specs").and_then(|x| x.first()) {
        let dir = root_path(a, Path::new(spec));
        if dir.exists() {
            let done = a
                .values
                .get("--done")
                .and_then(|x| x.first())
                .map(|x| fs::read_to_string(root_path(a, Path::new(x))).unwrap_or_default())
                .unwrap_or_default();
            for e in walkdir::WalkDir::new(&dir)
                .into_iter()
                .filter_map(Result::ok)
                .filter(|e| e.file_type().is_file())
            {
                let path = e.path();
                if path.extension().is_some_and(|x| x == "md") {
                    let mut s = fs::read_to_string(path).map_err(|e| (4, e.to_string()))?;
                    let stem = path.file_stem().unwrap_or_default().to_string_lossy();
                    if done.lines().any(|l| l.trim() == stem) {
                        continue;
                    }
                    let old = s.clone();
                    s = rewrite_spec(&s, &map);
                    if s != old {
                        report.push(vec![
                            rel(a, path),
                            "spec".into(),
                            "".into(),
                            "".into(),
                            "1".into(),
                        ]);
                        plan.insert(path.to_path_buf(), s.into_bytes());
                    }
                }
            }
        }
    }
    for (p, b) in &plan {
        if p.exists() && !b.is_empty() {
            let s = String::from_utf8_lossy(b);
            if p.extension().is_some_and(|x| x == "rs")
                && let Err(e) = syn::parse_file(&s)
            {
                let at = e.span().start();
                return Err((
                    3,
                    format!(
                        "{}:{}:{}: rewritten Rust does not parse: {e}",
                        p.display(),
                        at.line,
                        at.column + 1
                    ),
                ));
            }
        }
    }
    let serde_output = tsv(serde_rows(a, &map)?);
    let dry = a.flags.contains("--dry-run");
    if !dry {
        let mut backups = Vec::new();
        for (p, b) in &plan {
            let old = if p.exists() {
                Some(fs::read(p).map_err(|e| (4, e.to_string()))?)
            } else {
                None
            };
            backups.push((p.clone(), old));
            if b.is_empty() {
                if p.exists() && p.is_file() {
                    fs::remove_file(p).map_err(|e| (4, e.to_string()))?
                }
            } else {
                if let Some(parent) = p.parent() {
                    fs::create_dir_all(parent).map_err(|e| (4, e.to_string()))?
                }
                fs::write(p, b).map_err(|e| (4, e.to_string()))?;
            }
        }
        for (old, new, _, _, _) in &file_moves {
            if let Some(parent) = new.parent() {
                fs::create_dir_all(parent).map_err(|e| (4, e.to_string()))?;
            }
            fs::rename(old, new).map_err(|e| {
                (
                    4,
                    format!("cannot rename {} to {}: {e}", old.display(), new.display()),
                )
            })?;
        }
        if let Some(out) = a.values.get("--report").and_then(|v| v.first()) {
            fs::write(root_path(a, Path::new(out)), tsv(report.clone()))
                .map_err(|e| (4, e.to_string()))?;
        }
    } else if a.values.get("--report").and_then(|v| v.first()).is_none() {
        output(a, &tsv(report.clone()))?;
    }
    if !dry {
        let destination =
            if let Some(out) = a.values.get("--serde-keys-out").and_then(|v| v.first()) {
                root_path(a, Path::new(out))
            } else {
                let glossary_path = Path::new(one(a, "--glossary")?);
                glossary_path
                    .parent()
                    .unwrap_or(Path::new("."))
                    .join("serde-keys.tsv")
            };
        fs::write(&destination, serde_output)
            .map_err(|e| (4, format!("cannot write {}: {e}", destination.display())))?;
    }
    Ok(0)
}
/// Declarations found by the syntax tree: items, fields, enum variants, trait and impl members, macro_rules
/// names and every pattern binding (let, parameters, match arms, closures).
struct DeclCollector<'m> {
    map: &'m BTreeMap<String, String>,
    found: HashSet<String>,
}
impl DeclCollector<'_> {
    fn add(&mut self, ident: &Ident) {
        let s = ident.to_string();
        let s = s.strip_prefix("r#").unwrap_or(&s);
        if self.map.contains_key(s) {
            self.found.insert(s.to_string());
        }
    }
}
impl<'ast> Visit<'ast> for DeclCollector<'_> {
    fn visit_signature(&mut self, n: &'ast syn::Signature) {
        self.add(&n.ident);
        visit::visit_signature(self, n);
    }
    fn visit_item_struct(&mut self, n: &'ast syn::ItemStruct) {
        self.add(&n.ident);
        visit::visit_item_struct(self, n);
    }
    fn visit_item_enum(&mut self, n: &'ast syn::ItemEnum) {
        self.add(&n.ident);
        visit::visit_item_enum(self, n);
    }
    fn visit_item_union(&mut self, n: &'ast syn::ItemUnion) {
        self.add(&n.ident);
        visit::visit_item_union(self, n);
    }
    fn visit_variant(&mut self, n: &'ast syn::Variant) {
        self.add(&n.ident);
        visit::visit_variant(self, n);
    }
    fn visit_field(&mut self, n: &'ast syn::Field) {
        if let Some(i) = &n.ident {
            self.add(i);
        }
        visit::visit_field(self, n);
    }
    fn visit_item_trait(&mut self, n: &'ast syn::ItemTrait) {
        self.add(&n.ident);
        visit::visit_item_trait(self, n);
    }
    fn visit_item_type(&mut self, n: &'ast syn::ItemType) {
        self.add(&n.ident);
        visit::visit_item_type(self, n);
    }
    fn visit_item_const(&mut self, n: &'ast syn::ItemConst) {
        self.add(&n.ident);
        visit::visit_item_const(self, n);
    }
    fn visit_item_static(&mut self, n: &'ast syn::ItemStatic) {
        self.add(&n.ident);
        visit::visit_item_static(self, n);
    }
    fn visit_item_mod(&mut self, n: &'ast syn::ItemMod) {
        self.add(&n.ident);
        visit::visit_item_mod(self, n);
    }
    fn visit_item_macro(&mut self, n: &'ast syn::ItemMacro) {
        if let Some(i) = &n.ident {
            self.add(i);
        }
        visit::visit_item_macro(self, n);
    }
    fn visit_trait_item_const(&mut self, n: &'ast syn::TraitItemConst) {
        self.add(&n.ident);
        visit::visit_trait_item_const(self, n);
    }
    fn visit_trait_item_type(&mut self, n: &'ast syn::TraitItemType) {
        self.add(&n.ident);
        visit::visit_trait_item_type(self, n);
    }
    fn visit_impl_item_const(&mut self, n: &'ast syn::ImplItemConst) {
        self.add(&n.ident);
        visit::visit_impl_item_const(self, n);
    }
    fn visit_impl_item_type(&mut self, n: &'ast syn::ImplItemType) {
        self.add(&n.ident);
        visit::visit_impl_item_type(self, n);
    }
    fn visit_type_param(&mut self, n: &'ast syn::TypeParam) {
        self.add(&n.ident);
        visit::visit_type_param(self, n);
    }
    fn visit_pat_ident(&mut self, n: &'ast syn::PatIdent) {
        self.add(&n.ident);
        visit::visit_pat_ident(self, n);
    }
}
/// Names of `map` declared in `src`: the syntax tree (see [`DeclCollector`]) plus one textual pass that keeps
/// the former rules (`fn`/`struct`/`enum`/`trait`/`type`/`const`/`static`/`mod`/`let [mut] [r#]` followed by the
/// name, or `name:` not followed by `:`), which also covers macro bodies that are not parsed.
fn declared_names(src: &str, map: &BTreeMap<String, String>) -> HashSet<String> {
    let mut c = DeclCollector {
        map,
        found: HashSet::new(),
    };
    if let Ok(file) = syn::parse_file(src) {
        c.visit_file(&file);
    }
    let mut found = c.found;
    const KW: [&str; 9] = [
        "fn", "struct", "enum", "trait", "type", "const", "static", "mod", "let",
    ];
    let b = src.as_bytes();
    // (word, gap before the word) for the last three words
    let mut prev: [(&str, &str); 3] = [("", ""); 3];
    let mut last_end = 0;
    let mut i = 0;
    while i < b.len() {
        if !is_word_byte(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && is_word_byte(b[i]) {
            i += 1;
        }
        let w = &src[start..i];
        let gap = &src[last_end..start];
        if map.contains_key(w) {
            let after_kw = gap == " " && KW.contains(&prev[0].0);
            let after_let_mut =
                gap == " " && prev[0].0 == "mut" && prev[0].1 == " " && prev[1].0 == "let";
            let after_raw = gap == "#"
                && prev[0].0 == "r"
                && prev[0].1 == " "
                && (prev[1].0 == "let" || (prev[1].0 == "mut" && prev[2].0 == "let"));
            let field = b.get(i) == Some(&b':') && b.get(i + 1) != Some(&b':');
            if after_kw || after_let_mut || after_raw || field {
                found.insert(w.to_string());
            }
        }
        prev = [(w, gap), prev[0], prev[1]];
        last_end = i;
    }
    found
}

fn transform_rust(
    a: &Args,
    path: &Path,
    src: &str,
    map: &BTreeMap<String, String>,
    decl: &HashSet<String>,
    report: &mut Vec<Vec<String>>,
) -> String {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"//") {
            let end = bytes[i..]
                .iter()
                .position(|b| *b == b'\n')
                .map(|n| i + n)
                .unwrap_or(bytes.len());
            let part = &src[i..end];
            let changed = rewrite_doc_refs(part, map);
            if changed != part {
                out.push_str(&changed);
            } else {
                out.push_str(part);
            }
            i = end;
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            let end = src[i + 2..]
                .find("*/")
                .map(|n| i + 2 + n + 2)
                .unwrap_or(bytes.len());
            let part = &src[i..end];
            out.push_str(&rewrite_doc_refs(part, map));
            i = end;
            continue;
        }
        // raw strings (`r"…"`, `r#"…"#`, `br##"…"##`): they end at `"` followed by the same number of `#`
        let token_start = i == 0 || !is_word_byte(bytes[i - 1]);
        let after_b = if bytes[i] == b'b' { i + 1 } else { i };
        if token_start && bytes.get(after_b) == Some(&b'r') {
            let mut j = after_b + 1;
            while bytes.get(j) == Some(&b'#') {
                j += 1;
            }
            if bytes.get(j) == Some(&b'"') {
                let hashes = j - after_b - 1;
                let mut closing = String::from("\"");
                closing.push_str(&"#".repeat(hashes));
                let end = src[j + 1..]
                    .find(&closing)
                    .map(|n| j + 1 + n + closing.len())
                    .unwrap_or(bytes.len());
                out.push_str(&rewrite_captures(&src[i..end], map));
                i = end;
                continue;
            }
        }
        // character literals (`'x'`, `'\n'`, `'\u{e9}'`, `b'd'`) are copied as they are; a lifetime (`'a`) is
        // not a literal and its name is handled like any identifier
        if bytes[i] == b'\'' {
            let end = if bytes.get(i + 1) == Some(&b'\\') {
                src[i + 2..]
                    .char_indices()
                    .take(12)
                    .find(|(_, c)| *c == '\'')
                    .map(|(n, _)| i + 2 + n + 1)
            } else {
                src[i + 1..]
                    .chars()
                    .next()
                    .map(|c| i + 1 + c.len_utf8())
                    .filter(|&k| bytes.get(k) == Some(&b'\''))
                    .map(|k| k + 1)
            };
            if let Some(end) = end {
                out.push_str(&src[i..end]);
                i = end;
                continue;
            }
        }
        if bytes[i] == b'"' {
            let mut end = i + 1;
            let mut escaped = false;
            while end < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[end] == b'\\' {
                    escaped = true;
                } else if bytes[end] == b'"' {
                    end += 1;
                    break;
                }
                end += 1;
            }
            let literal = &src[i..end];
            out.push_str(&rewrite_captures(literal, map));
            i = end;
            continue;
        }
        let raw =
            bytes[i..].starts_with(b"r#") && bytes.get(i + 2).is_some_and(u8::is_ascii_alphabetic);
        let begin = if raw { i + 2 } else { i };
        if bytes
            .get(begin)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            let mut end = begin + 1;
            while bytes
                .get(end)
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                end += 1
            }
            let name = &src[begin..end];
            if decl.contains(name)
                && let Some(new) = map.get(name)
            {
                if raw {
                    out.push_str("r#")
                }
                out.push_str(new);
                report.push(vec![
                    rel(a, path),
                    "ident".into(),
                    name.into(),
                    new.clone(),
                    "1".into(),
                ]);
            } else {
                out.push_str(&src[i..end]);
            }
            i = end;
            continue;
        }
        let ch = src[i..].chars().next().unwrap_or_default();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}
/// Replaces every whole word (maximal run of ASCII letters, digits and `_`) that is a glossary key, in one pass
/// (the glossary never maps to one of its own keys, so the result does not depend on replacement order).
fn rewrite_doc_refs(text: &str, map: &BTreeMap<String, String>) -> String {
    let b = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        if is_word_byte(b[i]) {
            let start = i;
            while i < b.len() && is_word_byte(b[i]) {
                i += 1;
            }
            if let Some(new) = map.get(&text[start..i]) {
                out.push_str(&text[last..start]);
                out.push_str(new);
                last = i;
            }
        } else {
            i += 1;
        }
    }
    out.push_str(&text[last..]);
    out
}
/// Renames the implicit captures of a format string (`{old}`, `{old:...}`, `{:old$}`) in one pass.
fn rewrite_captures(literal: &str, map: &BTreeMap<String, String>) -> String {
    let b = literal.as_bytes();
    let mut out = String::with_capacity(literal.len());
    let mut last = 0;
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'{' {
            i += 1;
            continue;
        }
        let width = b.get(i + 1) == Some(&b':');
        let start = if width { i + 2 } else { i + 1 };
        let mut end = start;
        while end < b.len() && is_word_byte(b[end]) {
            end += 1;
        }
        let closes = if width {
            b.get(end) == Some(&b'$') && b.get(end + 1) == Some(&b'}')
        } else {
            matches!(b.get(end), Some(b'}') | Some(b':'))
        };
        if end > start
            && closes
            && let Some(new) = map.get(&literal[start..end])
        {
            out.push_str(&literal[last..start]);
            out.push_str(new);
            last = end;
        }
        i = if end > start { end } else { i + 1 };
    }
    out.push_str(&literal[last..]);
    // `#[doc = ...]` literals carry intra-doc links in addition to format strings.
    if out.contains("doc") {
        out = rewrite_doc_refs(&out, map);
    }
    out
}

fn rewrite_spec(s: &str, map: &BTreeMap<String, String>) -> String {
    let mut active = false;
    s.lines()
        .map(|line| {
            let trim = line.trim_start();
            let selected = trim.starts_with("inputs:")
                || trim.starts_with("outputs:")
                || trim.starts_with("owns:")
                || trim.starts_with("locked_tests:")
                || trim.starts_with("done_when:")
                || trim.starts_with("-")
                || trim.starts_with("Verify:");
            let mut x = line.to_string();
            if selected || active {
                // whole words only, in one pass (a key inside a longer word must not change)
                x = rewrite_doc_refs(&x, map);
                active = selected && trim.ends_with(':');
            }
            x
        })
        .collect::<Vec<_>>()
        .join("\n")
        + if s.ends_with('\n') { "\n" } else { "" }
}
fn serde_keys(a: &Args) -> Result<i32, (i32, String)> {
    let map = glossary(a)?
        .into_iter()
        .map(|r| (r.fields[0].clone(), r.fields[1].clone()))
        .collect::<BTreeMap<_, _>>();
    output(a, &tsv(serde_rows(a, &map)?))?;
    Ok(0)
}
fn serde_rows(a: &Args, map: &BTreeMap<String, String>) -> Result<Vec<Vec<String>>, (i32, String)> {
    let mut out = Vec::new();
    for p in rust_files(a)? {
        let src = fs::read_to_string(&p).map_err(|e| (4, e.to_string()))?;
        let file = syn::parse_file(&src).map_err(|e| (3, format!("{}: {e}", p.display())))?;
        for item in file.items {
            match item {
                syn::Item::Struct(s) => {
                    let tr = serde_traits(&s.attrs);
                    if tr.is_empty() {
                        continue;
                    }
                    let style = rename_all(&s.attrs);
                    for f in s.fields {
                        if let Some(id) = f.ident {
                            serde_row(
                                &mut SerdeContext {
                                    args: a,
                                    path: &p,
                                    container: &s.ident.to_string(),
                                    traits: &tr,
                                    style: style.as_deref(),
                                    map,
                                    out: &mut out,
                                },
                                "field",
                                &id.to_string(),
                                &f.attrs,
                            )
                        }
                    }
                }
                syn::Item::Enum(e) => {
                    let tr = serde_traits(&e.attrs);
                    if tr.is_empty() {
                        continue;
                    }
                    let style = rename_all(&e.attrs);
                    for v in e.variants {
                        serde_row(
                            &mut SerdeContext {
                                args: a,
                                path: &p,
                                container: &e.ident.to_string(),
                                traits: &tr,
                                style: style.as_deref(),
                                map,
                                out: &mut out,
                            },
                            "variant",
                            &v.ident.to_string(),
                            &v.attrs,
                        )
                    }
                }
                syn::Item::Impl(i) => {
                    if let syn::Type::Path(tp) = *i.self_ty {
                        let typ = tp
                            .path
                            .segments
                            .last()
                            .map(|x| x.ident.to_string())
                            .unwrap_or_default();
                        for it in i.items {
                            if let syn::ImplItem::Fn(m) = it
                                && (m.sig.ident == "serialize" || m.sig.ident == "deserialize")
                            {
                                eprintln!("{}", typ)
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out.sort();
    Ok(out)
}
fn serde_traits(attrs: &[syn::Attribute]) -> Vec<String> {
    let mut t = BTreeSet::new();
    for at in attrs {
        if at.path().is_ident("derive") {
            let _ = at.parse_nested_meta(|m| {
                if m.path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "Serialize")
                {
                    t.insert("Serialize".to_string());
                }
                if m.path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "Deserialize")
                {
                    t.insert("Deserialize".to_string());
                }
                Ok(())
            });
        }
    }
    t.into_iter().collect()
}
fn rename_all(attrs: &[syn::Attribute]) -> Option<String> {
    for at in attrs {
        if at.path().is_ident("serde") {
            let mut found = None;
            let _ = at.parse_nested_meta(|m| {
                if m.path.is_ident("rename_all")
                    && let Ok(value) = m.value()
                    && let Ok(lit) = value.parse::<syn::LitStr>()
                {
                    found = Some(lit.value());
                }
                Ok(())
            });
            if found.is_some() {
                return found;
            }
        }
    }
    None
}

struct SerdeContext<'a> {
    args: &'a Args,
    path: &'a Path,
    container: &'a str,
    traits: &'a [String],
    style: Option<&'a str>,
    map: &'a BTreeMap<String, String>,
    out: &'a mut Vec<Vec<String>>,
}
fn serde_row(ctx: &mut SerdeContext<'_>, kind: &str, id: &str, attrs: &[syn::Attribute]) {
    let Some(new) = ctx.map.get(id) else { return };
    let mut source = "ident".to_string();
    let mut oldkey = ctx
        .style
        .map(|s| style_key(id, s))
        .unwrap_or_else(|| id.to_string());
    let mut newkey = ctx
        .style
        .map(|s| style_key(new, s))
        .unwrap_or_else(|| new.clone());
    for at in attrs {
        if at.path().is_ident("serde") {
            let mut rename = None;
            let mut alias = None;
            let _ = at.parse_nested_meta(|meta| {
                if meta.path.is_ident("rename") {
                    if let Ok(value) = meta.value()
                        && let Ok(lit) = value.parse::<syn::LitStr>()
                    {
                        rename = Some(lit.value());
                    }
                } else if meta.path.is_ident("alias")
                    && let Ok(value) = meta.value()
                    && let Ok(lit) = value.parse::<syn::LitStr>()
                {
                    alias = Some(lit.value());
                }
                Ok(())
            });
            if let Some(value) = rename {
                oldkey = value.clone();
                newkey = value.clone();
                source = format!("rename:{value}");
            } else if let Some(value) = alias {
                source = format!("alias:{value}");
            }
        }
    }
    if source == "ident"
        && let Some(s) = ctx.style
    {
        source = format!("rename_all:{s}");
    }
    ctx.out.push(vec![
        rel(ctx.args, ctx.path),
        ctx.container.into(),
        kind.into(),
        id.into(),
        new.clone(),
        oldkey,
        newkey,
        source,
        ctx.traits.join(","),
    ]);
}

fn style_key(s: &str, style: &str) -> String {
    let words = split_words(s);
    let lower = words.join("-");
    match style {
        "lowercase" => words.join("").to_lowercase(),
        "UPPERCASE" => words.join("").to_uppercase(),
        "PascalCase" => words
            .iter()
            .map(|w| {
                let mut c = w.chars();
                c.next()
                    .map(|x| x.to_uppercase().to_string() + c.as_str())
                    .unwrap_or_default()
            })
            .collect(),
        "camelCase" => {
            let p = style_key(s, "PascalCase");
            let mut c = p.chars();
            c.next()
                .map(|x| x.to_lowercase().to_string() + c.as_str())
                .unwrap_or_default()
        }
        "kebab-case" => lower,
        "SCREAMING-KEBAB-CASE" => lower.to_uppercase(),
        "SCREAMING_SNAKE_CASE" => words.join("_").to_uppercase(),
        _ => words.join("_"),
    }
}
fn rewrite_data(a: &Args) -> Result<i32, (i32, String)> {
    let keyfile = root_path(a, Path::new(one(a, "--serde-keys")?));
    let rows = parse_tsv(&keyfile, 9)?;
    let mut map = HashMap::<String, BTreeSet<String>>::new();
    let mut fixed = HashSet::new();
    for r in rows {
        let (old, new, source, kind) = (&r.fields[5], &r.fields[6], &r.fields[7], &r.fields[2]);
        if source.starts_with("rename:") && old == new {
            fixed.insert(old.clone());
        } else {
            map.entry(old.clone()).or_default().insert(new.clone());
        }
        if kind == "variant" {
            map.entry(format!("@value:{old}"))
                .or_default()
                .insert(new.clone());
        }
    }
    let mut selected = Vec::new();
    for pat in a.values.get("--files-pattern").into_iter().flatten() {
        let path = root_path(a, Path::new(pat));
        if pat.contains('*') {
            let parent = path.parent().unwrap_or(&a.root);
            if parent.exists() {
                for e in fs::read_dir(parent).map_err(|e| (4, e.to_string()))? {
                    let p = e.map_err(|e| (4, e.to_string()))?.path();
                    if p.is_file() {
                        selected.push(p)
                    }
                }
            }
        } else {
            selected.push(path)
        }
    }
    if selected.is_empty() {
        return Err((2, "rewrite-data requires --files patterns".into()));
    }
    selected.sort();
    let mut plan = Vec::new();
    let mut reports = Vec::new();
    let mut ambiguous = false;
    for p in selected {
        let ext = p.extension().and_then(|x| x.to_str()).unwrap_or("");
        if !["yaml", "yml", "json", "toml"].contains(&ext) {
            continue;
        }
        let src = fs::read_to_string(&p).map_err(|e| (4, format!("{}: {e}", p.display())))?;
        let mut lines = Vec::new();
        let mut changed = false;
        for (i, line) in src.lines().enumerate() {
            let (new, old, newval) = rewrite_data_line(
                line,
                &map,
                &fixed,
                a.flags.contains("--values"),
                &mut ambiguous,
            );
            if new != line {
                changed = true;
                reports.push(vec![
                    format!("{}:{}", rel(a, &p), i + 1),
                    if newval { "value" } else { "key" }.into(),
                    old,
                    new.split_once(':')
                        .map(|x| x.0.trim().trim_matches('"').to_string())
                        .unwrap_or_default(),
                ]);
            }
            lines.push(new)
        }
        let mut text = lines.join("\n");
        if src.ends_with('\n') {
            text.push('\n')
        }
        if changed {
            plan.push((p, text));
        }
    }
    if ambiguous {
        eprintln!("ambiguous serde key: old_key; skipped");
    }
    for (p, s) in &plan {
        fs::write(p, s).map_err(|e| (4, format!("{}: {e}", p.display())))?
    }
    if let Some(r) = a.values.get("--report").and_then(|v| v.first()) {
        fs::write(root_path(a, Path::new(r)), tsv(reports)).map_err(|e| (4, e.to_string()))?
    }
    Ok(if ambiguous { 1 } else { 0 })
}
fn rewrite_data_line(
    line: &str,
    map: &HashMap<String, BTreeSet<String>>,
    fixed: &HashSet<String>,
    values: bool,
    ambiguous: &mut bool,
) -> (String, String, bool) {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];
    if trimmed.starts_with('[')
        && let Some(end) = trimmed.find(']')
    {
        let mut inner = trimmed[1..end].to_string();
        for (key, opts) in map {
            if key.starts_with("@value:") {
                continue;
            }
            if inner.split('.').any(|part| part == key) {
                if opts.len() != 1 || fixed.contains(key) {
                    *ambiguous = true;
                    return (line.into(), key.clone(), false);
                }
                if let Some(new) = opts.first() {
                    inner = inner
                        .split('.')
                        .map(|part| if part == key { new.as_str() } else { part })
                        .collect::<Vec<_>>()
                        .join(".");
                    return (
                        format!("{indent}[{inner}]{}", &trimmed[end + 1..]),
                        key.clone(),
                        false,
                    );
                }
            }
        }
    }
    if trimmed.starts_with('{') {
        let mut result = line.to_string();
        for (key, opts) in map {
            if key.starts_with("@value:") {
                continue;
            }
            let old = format!("\"{key}\":");
            if result.contains(&old) {
                if opts.len() != 1 || fixed.contains(key) {
                    *ambiguous = true;
                    return (line.into(), key.clone(), false);
                }
                if let Some(new) = opts.first() {
                    result = result.replace(&old, &format!("\"{new}\":"));
                    return (result, key.clone(), false);
                }
            }
        }
    }
    let (key, rest, sep) = if let Some((k, v)) = trimmed.split_once(':') {
        (k.trim().trim_matches('"'), v, ":")
    } else if let Some((k, v)) = trimmed.split_once('=') {
        (k.trim().trim_matches('"'), v, "=")
    } else if trimmed.starts_with('[') {
        let end = trimmed.find(']').unwrap_or(0);
        if end > 0 {
            let inner = &trimmed[1..end];
            if let Some((_pre, k)) = inner.rsplit_once('.') {
                (k, &trimmed[end + 1..], "[")
            } else {
                (inner, &trimmed[end + 1..], "[")
            }
        } else {
            return (line.into(), String::new(), false);
        }
    } else {
        return (line.into(), String::new(), false);
    };
    if let Some(opts) = map.get(key) {
        if opts.len() > 1 || fixed.contains(key) {
            *ambiguous = true;
            return (line.into(), key.into(), false);
        }
        if let Some(new) = opts.first() {
            let replaced = if sep == "[" {
                format!("{indent}[{new}]{rest}")
            } else if sep.starts_with('[') {
                format!("{indent}{sep}{new}]{rest}")
            } else {
                let pos = trimmed.find(key).unwrap_or(0);
                format!(
                    "{indent}{}{}{}{}",
                    &trimmed[..pos],
                    new,
                    &trimmed[pos + key.len()..pos + key.len() + 1],
                    &trimmed[pos + key.len() + 1..]
                )
            };
            return (replaced, key.into(), false);
        }
    }
    if values {
        let val = rest.trim().trim_matches('"').trim_matches('\'');
        if let Some(opts) = map.get(&format!("@value:{val}"))
            && opts.len() == 1
        {
            let new = opts.first().cloned().unwrap_or_default();
            let replaced = line.replace(val, &new);
            return (replaced, val.into(), true);
        }
    }
    (line.into(), String::new(), false)
}
