//! Lecture des templates XML au format NSO.
//!
//! L'analyse conserve les positions en caractères et développe les macros avant de construire l'arbre.
use std::collections::BTreeMap;

use quick_xml::{Reader, events::Event};

use super::{
    AttributsTemplate, DefinitionMacro, ExpressionTemplate, GenreNedId, InsertionTemplate,
    InstructionTemplate, NoeudTemplate, OperationTemplate, SegmentValeur, Template, TypeRappel,
};
use crate::erreurs::{ErreurTemplate, LimiteTemplate, PositionTemplate};

const NS_CONFIG: &str = "http://tail-f.com/ns/config/1.0";
const MAX_SIZE: usize = 8 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
struct SequenceMode {
    depth: usize,
    opening: Option<usize>,
}

#[derive(Debug, Clone)]
struct Raw {
    name: String,
    attrs: Vec<(String, String)>,
    children: Vec<Tok>,
    pos: usize,
    ns: String,
}
#[derive(Debug, Clone)]
enum Tok {
    Node(Raw),
    Text(String, usize),
    Pi(String, usize),
    Cdata(String, usize),
}

impl Template {
    /// Lit un document XML de template, en conservant les positions et en développant les macros locales.
    pub fn analyser(nom: &str, source: &str) -> Result<Template, ErreurTemplate> {
        Self::analyser_avec_macros(nom, source, &[])
    }
    /// Lit un template avec les définitions de macros de templates bibliothèque.
    pub fn analyser_avec_macros(
        nom: &str,
        source: &str,
        bibliotheque: &[Template],
    ) -> Result<Template, ErreurTemplate> {
        let src = source.strip_prefix('\u{feff}').unwrap_or(source);
        let base = 0;
        if src.len() > MAX_SIZE {
            return Err(ErreurTemplate::LimiteDepassee {
                position: pos(nom, src, 0),
                limite: LimiteTemplate::Taille,
            });
        }
        if let Some(at) = macro_ouverte(src) {
            return Err(ErreurTemplate::InstructionNonFermee {
                position: pos(nom, src, at),
                instruction: "macro".into(),
            });
        }
        validate_xml(nom, src)?;
        let toks = tokenize(nom, src, base)?;
        let mut roots = Vec::new();
        let mut stack: Vec<Raw> = Vec::new();
        for t in toks {
            match t {
                Tok::Node(mut r) if r.ns.is_empty() => {
                    r.ns = stack.last().map(|x| x.ns.clone()).unwrap_or_default();
                    if let Some(x) = stack.last_mut() {
                        x.children.push(Tok::Node(r));
                    } else {
                        roots.push(r);
                    }
                }
                Tok::Text(s, p) => {
                    if let Some(x) = stack.last_mut() {
                        x.children.push(Tok::Text(s, p));
                    } else if !s.trim().is_empty() {
                        return Err(xmlerr(nom, src, p, "texte hors de la racine"));
                    }
                }
                Tok::Pi(s, p) => {
                    if let Some(x) = stack.last_mut() {
                        x.children.push(Tok::Pi(s, p));
                    }
                }
                Tok::Cdata(s, p) => {
                    if let Some(x) = stack.last_mut() {
                        x.children.push(Tok::Cdata(s, p));
                    }
                }
                Tok::Node(r) => {
                    if let Some(x) = stack.last_mut() {
                        x.children.push(Tok::Node(r));
                    } else {
                        roots.push(r);
                    }
                }
            }
        }
        let Some(root) = roots.first().cloned() else {
            return Err(ErreurTemplate::RacineInvalide {
                position: pos(nom, src, 0),
            });
        };
        if roots.len() > 1 {
            return Err(xmlerr(nom, src, roots[1].pos, "plusieurs éléments racines"));
        }
        if root.name.split(':').next_back() != Some("config-template") || root.ns != NS_CONFIG {
            return Err(ErreurTemplate::RacineInvalide {
                position: pos(nom, src, root.pos),
            });
        }
        let mut servicepoint = None;
        let mut rappel = TypeRappel::Create;
        let mut prefixes: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for (a, v) in &root.attrs {
            if a == "servicepoint" {
                if v.is_empty() {
                    return Err(attrerr(nom, src, root.pos, a, v));
                }
                servicepoint = Some(v.clone());
            } else if a == "cbtype" {
                rappel = match v.as_str() {
                    "create" => TypeRappel::Create,
                    "pre-modification" => TypeRappel::PreModification,
                    "post-modification" => TypeRappel::PostModification,
                    _ => return Err(attrerr(nom, src, root.pos, a, v)),
                };
            } else if a.starts_with("xmlns:") {
                prefix(&mut prefixes, a, v, root.pos, nom, src)?;
            } else if a != "xmlns" {
                return Err(attrerr(nom, src, root.pos, a, v));
            }
        }
        let mut defs: Vec<DefinitionMacro> = bibliotheque
            .iter()
            .flat_map(|t| t.definitions_macros())
            .collect();
        let mut macro_names = Vec::new();
        let body = extract_macros(root.children, nom, src, &mut defs, &mut macro_names)?;
        let mut deps = Vec::new();
        let expanded = expand_toks(body, &defs, nom, src, 0)?;
        let children = build_nodes(&expanded, nom, src, &mut deps, &mut prefixes, 0)?;
        let racine = NoeudTemplate::Element {
            nom: "config-template".into(),
            espace_de_noms: root.ns,
            attributs: AttributsTemplate::default(),
            enfants: children,
            position: pos(nom, src, root.pos),
        };
        Ok(Template {
            nom: nom.to_owned(),
            servicepoint,
            type_rappel: rappel,
            macros: macro_names,
            racine,
            dependances: deps,
            prefixes: prefixes.into_iter().map(|(p, (u, _))| (p, u)).collect(),
            definitions_macros: defs,
        })
    }
}

fn pos(file: &str, s: &str, byte: usize) -> PositionTemplate {
    let b = byte.min(s.len());
    let mut line = 1u32;
    let mut col = 1u32;
    let mut cr = false;
    for c in s[..s.floor_char_boundary(b)].chars() {
        match c {
            '\r' => {
                line += 1;
                col = 1;
                cr = true
            }
            '\n' => {
                if !cr {
                    line += 1;
                }
                col = 1;
                cr = false
            }
            _ => {
                col += 1;
                cr = false
            }
        }
    }
    PositionTemplate::nouvelle(file, line, col)
}
fn offset_ligne_colonne(source: &str, ligne: u32, colonne: u32) -> usize {
    let mut line = 1u32;
    let mut col = 1u32;
    let mut offset = 0usize;
    for c in source.chars() {
        if line == ligne && col == colonne {
            break;
        }
        offset += c.len_utf8();
        if c == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    offset
}
fn macro_ouverte(source: &str) -> Option<usize> {
    let mut cursor = 0usize;
    let mut ouvertes = Vec::new();
    loop {
        let ouverture = source[cursor..].find("<?macro").map(|i| cursor + i);
        let fermeture = source[cursor..].find("<?endmacro?>").map(|i| cursor + i);
        match (ouverture, fermeture) {
            (Some(o), Some(f)) if o < f => {
                ouvertes.push(o);
                cursor = o + 7;
            }
            (_, Some(f)) => {
                ouvertes.pop()?;
                cursor = f + "<?endmacro?>".len();
            }
            (Some(o), None) => {
                ouvertes.push(o);
                break;
            }
            (None, None) => break,
        }
    }
    ouvertes.first().copied()
}
fn xmlerr(n: &str, s: &str, b: usize, r: &str) -> ErreurTemplate {
    ErreurTemplate::XmlInvalide {
        position: pos(n, s, b),
        raison: r.into(),
    }
}
fn attrerr(n: &str, s: &str, b: usize, a: &str, v: &str) -> ErreurTemplate {
    ErreurTemplate::AttributInvalide {
        position: pos(n, s, b),
        nom: a.into(),
        valeur: v.into(),
    }
}
fn validate_xml(n: &str, s: &str) -> Result<(), ErreurTemplate> {
    let mut masked = s.as_bytes().to_vec();
    let mut scan = 0usize;
    while let Some(start_rel) = s[scan..].find("<?macro") {
        let start = scan + start_rel;
        let Some(open_end_rel) = s[start..].find("?>") else {
            break;
        };
        let body = start + open_end_rel + 2;
        let Some(end_rel) = s[body..].find("<?endmacro?>") else {
            break;
        };
        let end = body + end_rel;
        for byte in &mut masked[body..end] {
            if *byte != b'\n' && *byte != b'\r' {
                *byte = b' ';
            }
        }
        scan = end + "<?endmacro?>".len();
    }
    let validation = String::from_utf8(masked).unwrap_or_else(|_| s.to_owned());
    let mut r = Reader::from_str(&validation);
    r.config_mut().trim_text(false);
    r.config_mut().check_end_names = true;
    loop {
        match r.read_event() {
            Ok(Event::Eof) => return Ok(()),
            Ok(Event::DocType(_)) => return Err(xmlerr(n, s, 0, "DOCTYPE interdit")),
            Ok(_) => {}
            Err(_e) => {
                let p = r.error_position() as usize;
                return Err(xmlerr(n, s, p, "document XML mal formé"));
            }
        }
    }
}
fn tokenize(n: &str, s: &str, base: usize) -> Result<Vec<Tok>, ErreurTemplate> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    let mut stack: Vec<Raw> = Vec::new();
    let mut in_macro = false;
    while i < b.len() {
        if in_macro {
            if let Some(end_rel) = s[i..].find("<?endmacro?>") {
                let end = i + end_rel;
                if end > i {
                    let token = Tok::Text(s[i..end].to_owned(), i + base);
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(token)
                    } else {
                        out.push(token)
                    }
                }
                let closing = Tok::Pi("endmacro".into(), end + base);
                if let Some(parent) = stack.last_mut() {
                    parent.children.push(closing);
                } else {
                    out.push(closing);
                }
                i = end + "<?endmacro?>".len();
                in_macro = false;
                continue;
            }
            let token = Tok::Text(s[i..].to_owned(), i + base);
            if let Some(parent) = stack.last_mut() {
                parent.children.push(token)
            } else {
                out.push(token)
            }
            break;
        }
        if b[i] != b'<' {
            let st = i;
            while i < b.len() && b[i] != b'<' {
                i += 1;
            }
            let raw = &s[st..i];
            let val = quick_xml::escape::unescape(raw)
                .map_err(|_| xmlerr(n, s, st, "entité invalide"))?
                .into_owned();
            if let Some(x) = stack.last_mut() {
                x.children.push(Tok::Text(val, st + base));
            } else {
                out.push(Tok::Text(val, st + base));
            }
            continue;
        }
        let st = i;
        if s[i..].starts_with("<!--") {
            i = s[i + 4..]
                .find("-->")
                .map(|x| i + 4 + x + 3)
                .unwrap_or(b.len());
            continue;
        }
        if s[i..].starts_with("<![CDATA[") {
            let a = i + 9;
            let e = s[a..].find("]]>").map(|x| a + x).unwrap_or(b.len());
            if let Some(x) = stack.last_mut() {
                x.children.push(Tok::Cdata(s[a..e].to_owned(), a + base));
            }
            i = (e + 3).min(b.len());
            continue;
        }
        if s[i..].starts_with("<?") {
            let e = s[i + 2..].find("?>").map(|x| i + 2 + x).unwrap_or(b.len());
            let pi = s[i + 2..e].to_owned();
            let macro_open = pi_parts(&pi).0 == "macro";
            if !pi.starts_with("xml ") && !pi.eq_ignore_ascii_case("xml") {
                if let Some(x) = stack.last_mut() {
                    x.children.push(Tok::Pi(pi, st + base));
                } else {
                    out.push(Tok::Pi(pi, st + base));
                }
            }
            if macro_open {
                in_macro = true;
            }
            i = (e + 2).min(b.len());
            continue;
        }
        if s[i..].starts_with("<!") {
            let e = s[i..].find('>').map(|x| i + x + 1).unwrap_or(b.len());
            i = e;
            continue;
        }
        let e = find_tag_end(s, i).ok_or_else(|| xmlerr(n, s, st, "balise non terminée"))?;
        let inner = &s[i + 1..e];
        if inner.starts_with('/') {
            let r = stack
                .pop()
                .ok_or_else(|| xmlerr(n, s, st, "fermeture inattendue"))?;
            let parent_ns = stack.last().map(|x| x.ns.clone()).unwrap_or_default();
            let node = Tok::Node(r);
            if let Some(x) = stack.last_mut() {
                x.children.push(node)
            } else {
                out.push(node)
            }
            let _ = parent_ns;
        } else {
            let empty = inner.trim_end().ends_with('/');
            let text = inner.trim_end_matches('/').trim();
            let (name, attrs) = parse_tag_attrs(n, s, text, st + base)?;
            let parent_ns = stack.last().map(|x| x.ns.as_str()).unwrap_or("");
            let ns = attrs
                .iter()
                .find(|(k, _)| k == "xmlns")
                .map(|(_, v)| v.as_str())
                .unwrap_or(parent_ns)
                .to_owned();
            if stack.len() >= MAX_DEPTH {
                return Err(ErreurTemplate::LimiteDepassee {
                    position: pos(n, s, st + base),
                    limite: LimiteTemplate::Profondeur,
                });
            }
            let r = Raw {
                name,
                attrs,
                children: Vec::new(),
                pos: st + base,
                ns,
            };
            if empty {
                let node = Tok::Node(r);
                if let Some(x) = stack.last_mut() {
                    x.children.push(node)
                } else {
                    out.push(node)
                }
            } else {
                stack.push(r)
            }
        }
        i = e + 1;
    }
    if let Some(open) = stack.last() {
        return Err(xmlerr(n, s, open.pos, "élément non fermé"));
    }
    Ok(out)
}
fn find_tag_end(s: &str, start: usize) -> Option<usize> {
    let mut q = None;
    for (j, c) in s[start..].char_indices() {
        if let Some(x) = q {
            if c == x {
                q = None;
            }
        } else if c == '\'' || c == '"' {
            q = Some(c)
        } else if c == '>' {
            return Some(start + j);
        }
    }
    None
}
fn parse_tag_attrs(
    n: &str,
    s: &str,
    t: &str,
    p: usize,
) -> Result<(String, Vec<(String, String)>), ErreurTemplate> {
    let mut it = t.split_whitespace();
    let name = it.next().unwrap_or("").to_owned();
    let mut attrs = Vec::new();
    let mut rest = t.get(name.len()..).unwrap_or("").trim();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| xmlerr(n, s, p, "attribut mal formé"))?;
        let key = rest[..eq].trim().to_owned();
        rest = rest[eq + 1..].trim_start();
        let q = rest
            .chars()
            .next()
            .ok_or_else(|| xmlerr(n, s, p, "attribut mal formé"))?;
        if q != '\'' && q != '"' {
            return Err(xmlerr(n, s, p, "valeur d'attribut mal formée"));
        }
        let end = rest[1..]
            .find(q)
            .ok_or_else(|| xmlerr(n, s, p, "attribut non fermé"))?
            + 1;
        let v = quick_xml::escape::unescape(&rest[1..end])
            .map_err(|_| xmlerr(n, s, p, "entité invalide"))?
            .into_owned();
        if attrs.iter().any(|(a, _)| a == &key) {
            let second = t
                .match_indices(&key)
                .nth(1)
                .map(|(i, _)| p + 1 + i)
                .unwrap_or(p);
            return Err(xmlerr(n, s, second, "attribut en double"));
        }
        attrs.push((key, v));
        rest = rest[end + 1..].trim_start();
    }
    Ok((name, attrs))
}
fn prefix(
    m: &mut BTreeMap<String, (String, usize)>,
    a: &str,
    v: &str,
    p: usize,
    n: &str,
    s: &str,
) -> Result<(), ErreurTemplate> {
    let k = a.trim_start_matches("xmlns:");
    if let Some((old, _)) = m.get(k) {
        if old != v {
            return Err(attrerr(n, s, p, a, v));
        }
    } else {
        m.insert(k.into(), (v.into(), p));
    }
    Ok(())
}

fn pi_parts(s: &str) -> (&str, &str) {
    let t = s.trim();
    let n = t.find(char::is_whitespace).unwrap_or(t.len());
    (&t[..n], t[n..].trim())
}
fn extract_macros(
    mut ts: Vec<Tok>,
    n: &str,
    s: &str,
    defs: &mut Vec<DefinitionMacro>,
    names: &mut Vec<String>,
) -> Result<Vec<Tok>, ErreurTemplate> {
    let mut body = Vec::new();
    let head = true;
    let mut i = 0;
    while i < ts.len() {
        match &ts[i] {
            Tok::Text(t, _) if head && t.trim().is_empty() => {
                body.push(ts[i].clone());
                i += 1
            }
            Tok::Pi(p, _) if head && pi_parts(p).0 == "macro" => {
                let (name, args) = pi_parts(p);
                let (macro_name, params) = parse_macro_args(args).ok_or_else(|| {
                    exprerr(n, s, pi_pos(&ts[i]), args, "définition de macro mal formée")
                })?;
                let start = pi_pos(&ts[i]);
                i += 1;
                let begin = i;
                let mut depth = 1;
                while i < ts.len() {
                    if let Tok::Pi(x, p) = &ts[i] {
                        let (k, _) = pi_parts(x);
                        if k == "macro" {
                            return Err(ErreurTemplate::MacroImbriquee {
                                position: pos(n, s, *p),
                            });
                        }
                        if k == "endmacro" {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                    }
                    i += 1;
                }
                if depth != 0 {
                    return Err(ErreurTemplate::InstructionNonFermee {
                        position: pos(n, s, start),
                        instruction: "macro".into(),
                    });
                }
                let raw = ts[begin..i].iter().map(tok_source).collect::<String>();
                if let Some(inner) = raw.find("<?macro") {
                    let body_start = s.find(&raw).unwrap_or(start);
                    return Err(ErreurTemplate::MacroImbriquee {
                        position: pos(n, s, body_start + inner),
                    });
                }
                if defs.iter().any(|d| d.nom == macro_name) {
                    return Err(ErreurTemplate::MacroDejaDefinie {
                        position: pos(n, s, start),
                        nom: macro_name,
                    });
                }
                names.push(macro_name.clone());
                defs.push(DefinitionMacro {
                    nom: macro_name,
                    parametres: params,
                    corps: raw,
                    position: pos(n, s, start),
                });
                i += 1;
                let _ = name;
            }
            _ => {
                body.extend_from_slice(&ts[i..]);
                break;
            }
        }
    }
    ts.clear();
    Ok(body)
}
fn pi_pos(t: &Tok) -> usize {
    match t {
        Tok::Pi(_, p) => *p,
        _ => 0,
    }
}
fn tok_source(t: &Tok) -> String {
    match t {
        Tok::Text(x, _) => x.clone(),
        Tok::Pi(x, _) => format!("<?{x}?>"),
        Tok::Cdata(x, _) => format!("<![CDATA[{x}]]>"),
        Tok::Node(r) => {
            let attrs = r
                .attrs
                .iter()
                .map(|(k, v)| format!(" {k}=\"{v}\""))
                .collect::<String>();
            if r.children.is_empty() {
                format!("<{}{attrs}/>", r.name)
            } else {
                format!(
                    "<{}{attrs}>{}</{}>",
                    r.name,
                    r.children.iter().map(tok_source).collect::<String>(),
                    r.name
                )
            }
        }
    }
}
type MacroArguments = (String, Vec<(String, Option<String>)>);
fn parse_macro_args(a: &str) -> Option<MacroArguments> {
    let mut words = a.split_whitespace();
    let name = words.next()?.to_owned();
    let mut params = Vec::new();
    for w in words {
        let mut parts = w.splitn(2, '=');
        let k = parts.next()?.to_owned();
        let v = parts
            .next()
            .map(|x| x.trim_matches(&['\'', '"'][..]).to_owned());
        params.push((k, v));
    }
    Some((name, params))
}
fn expand_toks(
    ts: Vec<Tok>,
    defs: &[DefinitionMacro],
    n: &str,
    s: &str,
    depth: usize,
) -> Result<Vec<Tok>, ErreurTemplate> {
    if depth > MAX_DEPTH {
        return Err(ErreurTemplate::LimiteDepassee {
            position: pos(n, s, 0),
            limite: LimiteTemplate::Profondeur,
        });
    }
    let mut out = Vec::new();
    for t in ts {
        if let Tok::Node(mut node) = t {
            node.children = expand_toks(node.children, defs, n, s, depth)?;
            out.push(Tok::Node(node));
            continue;
        }
        if let Tok::Pi(ref p, at) = t {
            let (k, a) = pi_parts(p);
            if k == "expand" {
                let mut words = a.split_whitespace();
                let name = words.next().unwrap_or("");
                let Some(d) = defs.iter().find(|d| d.nom == name) else {
                    return Err(ErreurTemplate::MacroInconnue {
                        position: pos(n, s, at),
                        nom: name.into(),
                    });
                };
                let mut values = BTreeMap::new();
                for w in words {
                    let Some((key, val)) = w.split_once('=') else {
                        return Err(exprerr(n, s, at, a, "paramètre d'expansion mal formé"));
                    };
                    values.insert(
                        key.to_owned(),
                        val.trim_matches(&['\'', '"'][..]).to_owned(),
                    );
                }
                let mut text = d.corps.clone();
                for (key, default) in &d.parametres {
                    let value =
                        values
                            .remove(key)
                            .or_else(|| default.clone())
                            .ok_or_else(|| ErreurTemplate::MacroParametreManquant {
                                position: pos(n, s, at),
                                macro_nom: name.into(),
                                parametre: key.clone(),
                            })?;
                    text = replace_param(&text, key, &value);
                }
                if !values.is_empty() {
                    let (key, val) = values.into_iter().next().unwrap_or_default();
                    return Err(attrerr(n, s, at, &key, &val));
                }
                let body_offset = s.find(&d.corps).unwrap_or(0);
                if let Err(ErreurTemplate::XmlInvalide { position, raison }) =
                    validate_xml(n, &d.corps)
                {
                    let local_offset =
                        offset_ligne_colonne(&d.corps, position.ligne, position.colonne);
                    return Err(ErreurTemplate::DansMacro {
                        appel: pos(n, s, at),
                        source: Box::new(xmlerr(n, s, body_offset + local_offset, &raison)),
                    });
                }
                let mut made = tokenize(n, &text, 0).map_err(|e| ErreurTemplate::DansMacro {
                    appel: pos(n, s, at),
                    source: Box::new(e),
                })?;
                shift_tokens(&mut made, body_offset);
                if let Err(source) = validate_fragment_values(&made, n, s) {
                    return Err(ErreurTemplate::DansMacro {
                        appel: pos(n, s, at),
                        source: Box::new(source),
                    });
                }
                match expand_toks(made, defs, n, s, depth + 1) {
                    Ok(mut x) => {
                        rebase_element_positions(&mut x, at);
                        out.append(&mut x)
                    }
                    Err(e) => {
                        return Err(ErreurTemplate::DansMacro {
                            appel: pos(n, s, at),
                            source: Box::new(e),
                        });
                    }
                }
                continue;
            }
            if k == "macro" || k == "endmacro" {
                return Err(ErreurTemplate::InstructionInattendue {
                    position: pos(n, s, at),
                    nom: k.into(),
                });
            }
        }
        out.push(t);
    }
    Ok(out)
}
fn shift_tokens(tokens: &mut [Tok], base: usize) {
    for token in tokens {
        match token {
            Tok::Node(node) => {
                node.pos += base;
                shift_tokens(&mut node.children, base);
            }
            Tok::Text(_, p) | Tok::Pi(_, p) | Tok::Cdata(_, p) => *p += base,
        }
    }
}
fn validate_fragment_values(tokens: &[Tok], n: &str, source: &str) -> Result<(), ErreurTemplate> {
    for token in tokens {
        match token {
            Tok::Node(node) => {
                for (key, value) in &node.attrs {
                    if matches!(key.as_str(), "value" | "guard") {
                        let mut deps = Vec::new();
                        parse_value(
                            value,
                            attribute_value_pos(source, node.pos, key),
                            n,
                            source,
                            &mut deps,
                        )?;
                    }
                }
                validate_fragment_values(&node.children, n, source)?;
            }
            Tok::Text(text, p) | Tok::Cdata(text, p) => {
                let mut deps = Vec::new();
                parse_value(text, *p, n, source, &mut deps)?;
            }
            Tok::Pi(_, _) => {}
        }
    }
    Ok(())
}
fn rebase_element_positions(tokens: &mut [Tok], call: usize) {
    for token in tokens {
        if let Tok::Node(node) = token {
            node.pos = call;
            rebase_element_positions(&mut node.children, call);
        }
    }
}
fn replace_param(src: &str, k: &str, v: &str) -> String {
    let mut out = String::new();
    let mut it = src.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if c == '$' {
            let st = i + 1;
            let mut end = st;
            while let Some((j, x)) = it.peek().copied() {
                if x.is_ascii_alphanumeric() || x == '_' || x == '-' {
                    end = j + x.len_utf8();
                    it.next();
                } else {
                    break;
                }
            }
            let name = &src[st..end];
            if name == k {
                out.push_str(v);
            } else {
                out.push('$');
                out.push_str(name);
            }
        } else {
            out.push(c)
        }
    }
    out
}
fn build_nodes(
    ts: &[Tok],
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    depth: usize,
) -> Result<Vec<NoeudTemplate>, ErreurTemplate> {
    if depth > MAX_DEPTH {
        return Err(ErreurTemplate::LimiteDepassee {
            position: pos(n, s, 0),
            limite: LimiteTemplate::Profondeur,
        });
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < ts.len() {
        match &ts[i] {
            Tok::Node(r) => {
                if depth == 0 && r.name.ends_with("config-template") {
                    let kids = build_nodes(&r.children, n, s, deps, prefixes, depth + 1)?;
                    out.extend(kids);
                } else {
                    out.push(build_element(r, n, s, deps, prefixes, depth + 1)?);
                }
                i += 1
            }
            Tok::Text(t, p) => {
                if !t.trim().is_empty() {
                    let seg = parse_value(t, *p, n, s, deps)?;
                    if !seg.is_empty() {
                        out.push(NoeudTemplate::Texte {
                            segments: seg,
                            position: pos(n, s, *p),
                        });
                    }
                }
                i += 1
            }
            Tok::Cdata(t, p) => {
                let seg = parse_value(t, *p, n, s, deps)?;
                if !seg.is_empty() {
                    out.push(NoeudTemplate::Texte {
                        segments: seg,
                        position: pos(n, s, *p),
                    });
                }
                i += 1
            }
            Tok::Pi(_, _) => {
                let (nodes, next) = parse_instruction_block(ts, i, n, s, deps, prefixes, depth)?;
                out.extend(nodes);
                i = next;
            }
        }
    }
    Ok(out)
}
fn build_element(
    r: &Raw,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    depth: usize,
) -> Result<NoeudTemplate, ErreurTemplate> {
    let p = pos(n, s, r.pos);
    let mut a = AttributsTemplate::default();
    let mut insert = None;
    let mut value = None;
    let mut guard = None;
    for (key, val) in &r.attrs {
        if key == "xmlns" {
            continue;
        }
        if key.starts_with("xmlns:") {
            prefix(prefixes, key, val, r.pos, n, s)?;
            continue;
        }
        match key.as_str() {
            "tags" => {
                a.operation = Some(parse_op(val).ok_or_else(|| attrerr(n, s, r.pos, key, val))?)
            }
            "child-tags" => {
                a.operation_enfants =
                    Some(parse_op(val).ok_or_else(|| attrerr(n, s, r.pos, key, val))?)
            }
            "inherit" => {
                a.heritage = Some(match val.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(attrerr(n, s, r.pos, key, val)),
                })
            }
            "insert" => insert = Some(val.as_str()),
            "value" => value = Some(val.as_str()),
            "guard" => guard = Some(val.as_str()),
            _ => return Err(attrerr(n, s, r.pos, key, val)),
        }
    }
    if let Some(v) = value
        && !matches!(insert, Some("before" | "after"))
    {
        return Err(attrerr(n, s, r.pos, "value", v));
    }
    if matches!(insert, Some("before" | "after")) && value.is_none() {
        return Err(attrerr(n, s, r.pos, "insert", insert.unwrap_or("")));
    }
    if let Some(v) = guard
        && insert.is_none()
    {
        return Err(attrerr(n, s, r.pos, "guard", v));
    }
    a.insertion = match insert {
        None => None,
        Some("first") => Some(InsertionTemplate::Premier),
        Some("last") => Some(InsertionTemplate::Dernier),
        Some("before") => Some(InsertionTemplate::Avant(parse_value(
            value.unwrap_or(""),
            attribute_value_pos(s, r.pos, "value"),
            n,
            s,
            deps,
        )?)),
        Some("after") => Some(InsertionTemplate::Apres(parse_value(
            value.unwrap_or(""),
            attribute_value_pos(s, r.pos, "value"),
            n,
            s,
            deps,
        )?)),
        Some(v) => return Err(attrerr(n, s, r.pos, "insert", v)),
    };
    if let Some(v) = guard {
        a.garde = Some(parse_value(
            v,
            attribute_value_pos(s, r.pos, "guard"),
            n,
            s,
            deps,
        )?);
    }
    let has_el = r.children.iter().any(|t| matches!(t, Tok::Node(_)));
    let has_pi = r.children.iter().any(|t| matches!(t, Tok::Pi(_, _)));
    let text: Vec<_> = r
        .children
        .iter()
        .filter_map(|t| match t {
            Tok::Text(v, p) | Tok::Cdata(v, p) => Some((v, *p)),
            _ => None,
        })
        .collect();
    let nonblank: Vec<_> = text.iter().filter(|(x, _)| !x.trim().is_empty()).collect();
    if (has_el || has_pi) && !nonblank.is_empty() {
        if !has_el
            && has_pi
            && let Some(Tok::Pi(raw, at)) = r.children.iter().find(|t| matches!(t, Tok::Pi(_, _)))
        {
            let (kind, _) = pi_parts(raw);
            return Err(ErreurTemplate::InstructionInattendue {
                position: pos(n, s, *at),
                nom: kind.into(),
            });
        }
        let (value, start) = nonblank[0];
        let skipped = value.len() - value.trim_start().len();
        return Err(xmlerr(n, s, start + skipped, "contenu mixte"));
    }
    let children = if has_el || has_pi {
        build_nodes(&r.children, n, s, deps, prefixes, depth)?
    } else {
        let mut combined = String::new();
        let mut start = None;
        for (v, p) in text {
            if start.is_none() && !v.is_empty() {
                start = Some(p);
            }
            combined.push_str(v);
        }
        let trimmed = combined.trim_matches(|c| c == ' ' || c == '\t' || c == '\n' || c == '\r');
        if trimmed.is_empty() {
            Vec::new()
        } else {
            let off = combined.find(trimmed).unwrap_or(0);
            let p = start.unwrap_or(r.pos) + off;
            let seg = parse_value(trimmed, p, n, s, deps)?;
            vec![NoeudTemplate::Texte {
                segments: seg,
                position: pos(n, s, p),
            }]
        }
    };
    Ok(NoeudTemplate::Element {
        nom: r.name.split(':').next_back().unwrap_or(&r.name).into(),
        espace_de_noms: r.ns.clone(),
        attributs: a,
        enfants: children,
        position: p,
    })
}
fn parse_op(v: &str) -> Option<OperationTemplate> {
    Some(match v {
        "merge" => OperationTemplate::Fusion,
        "replace" => OperationTemplate::Remplacement,
        "create" => OperationTemplate::Creation,
        "nocreate" => OperationTemplate::SansCreation,
        "delete" => OperationTemplate::Suppression,
        _ => return None,
    })
}
fn attribute_value_pos(source: &str, start: usize, name: &str) -> usize {
    source
        .get(start..)
        .and_then(|tail| tail.find(name))
        .map(|offset| {
            let after = start + offset + name.len();
            let quote = source
                .get(after..)
                .and_then(|tail| tail.find(['\'', '"']))
                .unwrap_or(0);
            after + quote + 1
        })
        .unwrap_or(start)
}
fn raw_value_offset(source: &str, base: usize, decoded: &str, decoded_offset: usize) -> usize {
    let Some(prefix) = decoded.get(..decoded_offset) else {
        return base.saturating_add(decoded_offset);
    };
    let target_chars = prefix.chars().count();
    let mut raw_offset = base;
    let mut decoded_chars = 0usize;
    while decoded_chars < target_chars {
        let Some(rest) = source.get(raw_offset..) else {
            return base.saturating_add(decoded_offset);
        };
        if let Some(entity) = rest.strip_prefix('&') {
            let Some(end) = entity.find(';') else {
                return base.saturating_add(decoded_offset);
            };
            let spelling = &rest[..=end + 1];
            let Ok(value) = quick_xml::escape::unescape(spelling) else {
                return base.saturating_add(decoded_offset);
            };
            let count = value.chars().count();
            if count == 0 || decoded_chars.saturating_add(count) > target_chars {
                return base.saturating_add(decoded_offset);
            }
            decoded_chars += count;
            raw_offset += spelling.len();
        } else {
            let Some(ch) = rest.chars().next() else {
                return base.saturating_add(decoded_offset);
            };
            decoded_chars += 1;
            raw_offset += ch.len_utf8();
        }
    }
    raw_offset
}
fn parse_value(
    t: &str,
    base: usize,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
) -> Result<Vec<SegmentValeur>, ErreurTemplate> {
    let mut out = Vec::new();
    let mut at = 0;
    let mut stat = String::new();
    while let Some(rel) = t[at..].find('{') {
        let i = at + rel;
        stat.push_str(&t[at..i]);
        if !stat.is_empty() {
            out.push(SegmentValeur::Statique(std::mem::take(&mut stat)));
        }
        let expression_offset = raw_value_offset(s, base, t, i);
        let end = find_expr_end(t, i + 1)
            .ok_or_else(|| exprerr(n, s, expression_offset, &t[i..], "accolade non fermée"))?;
        let exp = t[i + 1..end].trim();
        if exp.is_empty() {
            return Err(exprerr(n, s, expression_offset, "{}", "expression vide"));
        }
        let ep = expression_offset;
        let txt = exp.to_owned();
        if !deps.contains(&txt) {
            deps.push(txt.clone());
        }
        out.push(SegmentValeur::Expression {
            texte: txt,
            position: pos(n, s, ep),
        });
        at = end + 1;
    }
    stat.push_str(&t[at..]);
    if !stat.is_empty() {
        out.push(SegmentValeur::Statique(stat));
    }
    Ok(out)
}
fn find_expr_end(t: &str, from: usize) -> Option<usize> {
    let mut quote = None;
    for (j, c) in t[from..].char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c)
        } else if c == '}' {
            return Some(from + j);
        }
    }
    None
}
fn exprerr(n: &str, s: &str, p: usize, e: &str, r: &str) -> ErreurTemplate {
    ErreurTemplate::ExpressionMalFormee {
        position: pos(n, s, p),
        expression: e.into(),
        raison: r.into(),
    }
}

fn parse_instruction_block(
    ts: &[Tok],
    start: usize,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    depth: usize,
) -> Result<(Vec<NoeudTemplate>, usize), ErreurTemplate> {
    let Tok::Pi(raw, at) = &ts[start] else {
        return Ok((Vec::new(), start + 1));
    };
    let (kind, args) = pi_parts(raw);
    let p = pos(n, s, *at);
    let argbase = at + 2 + raw.find(args).unwrap_or(raw.len());
    let err = |reason: &str| exprerr(n, s, *at, args, reason);
    let simple_name = |a: &str| -> bool {
        let mut c = a.chars();
        matches!(c.next(),Some(x) if x.is_ascii_alphabetic()||x=='_')
            && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '.' || x == '-')
    };
    let ins = match kind {
        "set" => {
            let Some((v, x)) = args.split_once('=') else {
                return Err(err("nom et = valeur attendus"));
            };
            let name = v.trim();
            if !simple_name(name) {
                return Err(err("nom de variable invalide"));
            }
            let val = parse_value(
                x.trim(),
                argbase + args.find(x).unwrap_or(0) + x.len() - x.trim_start().len(),
                n,
                s,
                deps,
            )?;
            InstructionTemplate::Set {
                nom: name.into(),
                valeur: val,
                position: p,
            }
        }
        "foreach" => InstructionTemplate::PourChaque {
            expression: instruction_expr(args, argbase, *at, n, s, deps)?,
            corps: Vec::new(),
            position: p,
        },
        "copy-tree" => InstructionTemplate::CopieArbre {
            expression: instruction_expr(args, argbase, *at, n, s, deps)?,
            position: p,
        },
        "set-root-node" => {
            let e = instruction_expr(args, argbase, *at, n, s, deps)?;
            if !deps.contains(&"/".to_owned()) {
                deps.push("/".into());
            }
            InstructionTemplate::ChangerRacine {
                expression: e,
                position: p,
            }
        }
        "set-context-node" => {
            let e = instruction_expr(args, argbase, *at, n, s, deps)?;
            if !deps.contains(&"/".to_owned()) {
                deps.push("/".into());
            }
            InstructionTemplate::ChangerContexte {
                expression: e,
                position: p,
            }
        }
        "save-context" | "switch-context" => {
            if !simple_name(args) {
                return Err(err("nom de contexte invalide"));
            }
            if kind == "save-context" {
                InstructionTemplate::SauverContexte {
                    nom: args.into(),
                    position: p,
                }
            } else {
                if !deps.contains(&"/".to_owned()) {
                    deps.push("/".into());
                }
                InstructionTemplate::BasculerContexte {
                    nom: args.into(),
                    position: p,
                }
            }
        }
        "if" => InstructionTemplate::Si {
            branches: vec![(
                vec![SegmentValeur::Expression {
                    texte: parse_expr_at(args, argbase, n, s, deps)?.texte,
                    position: parse_expr_at(args, argbase, n, s, deps)?.position,
                }],
                Vec::new(),
            )],
            sinon: None,
            position: p,
        },
        "for" => {
            let clauses = split_for(args);
            if clauses.len() != 3 || clauses[1].trim().is_empty() {
                return Err(err("for demande trois clauses et une condition"));
            }
            let init = parse_assignment(clauses[0], argbase, n, s, deps)?;
            let condition = instruction_expr(
                clauses[1],
                argbase + args.find(clauses[1]).unwrap_or(0),
                *at,
                n,
                s,
                deps,
            )?;
            let pas = parse_assignment(
                clauses[2],
                argbase + args.rfind(clauses[2]).unwrap_or(0),
                n,
                s,
                deps,
            )?;
            InstructionTemplate::Pour {
                initialisation: init,
                condition,
                pas,
                corps: Vec::new(),
                position: p,
            }
        }
        "if-ned-id" | "if-ned-id-match" => InstructionTemplate::SiNedId {
            branches: vec![(
                if kind.ends_with("match") {
                    GenreNedId::Motif
                } else {
                    GenreNedId::Identifiants
                },
                args.into(),
                Vec::new(),
            )],
            sinon: None,
            position: p,
        },
        "elif" | "else" | "end" | "endmacro" => {
            return Err(ErreurTemplate::InstructionInattendue {
                position: p,
                nom: kind.into(),
            });
        }
        "expand" => {
            return Err(ErreurTemplate::InstructionInconnue {
                position: p,
                nom: kind.into(),
            });
        }
        _ => {
            return Err(ErreurTemplate::InstructionInconnue {
                position: p,
                nom: kind.into(),
            });
        }
    };
    let mut next = start + 1;
    let mut body = Vec::new();
    let opened = matches!(
        kind,
        "if" | "foreach" | "for" | "if-ned-id" | "if-ned-id-match"
    );
    if opened {
        let (b, j) = parse_sequence(
            ts,
            &mut next,
            n,
            s,
            deps,
            prefixes,
            SequenceMode {
                depth: depth + 1,
                opening: Some(*at),
            },
        )
        .map_err(|e| match e {
            ErreurTemplate::InstructionNonFermee { position, .. } => {
                ErreurTemplate::InstructionNonFermee {
                    position,
                    instruction: kind.into(),
                }
            }
            other => other,
        })?;
        body = b;
        next = j;
    }
    let out = match ins {
        InstructionTemplate::Si {
            mut branches,
            mut sinon,
            position,
        } => {
            branches[0].1 = body;
            let mut j = next;
            loop {
                if let Some(Tok::Pi(x, ep)) = ts.get(j) {
                    let (k, a) = pi_parts(x);
                    if k == "elif" {
                        let e =
                            instruction_expr(a, ep + x.find(a).unwrap_or(0) + 2, *ep, n, s, deps)?;
                        j += 1;
                        let (b, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            deps,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )?;
                        branches.push((
                            vec![SegmentValeur::Expression {
                                texte: e.texte,
                                position: e.position,
                            }],
                            b,
                        ));
                        j = q;
                        continue;
                    }
                    if k == "else" {
                        if !a.is_empty() {
                            return Err(exprerr(n, s, *ep + 1, a, "else ne prend pas d'argument"));
                        }
                        j += 1;
                        let (b, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            deps,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )?;
                        sinon = Some(b);
                        j = q + usize::from(
                            matches!(ts.get(q), Some(Tok::Pi(end, _)) if pi_parts(end).0 == "end"),
                        );
                        break;
                    }
                }
                if matches!(ts.get(j), Some(Tok::Pi(end, _)) if pi_parts(end).0 == "end") {
                    j += 1;
                }
                break;
            }
            (
                vec![NoeudTemplate::Instruction(InstructionTemplate::Si {
                    branches,
                    sinon,
                    position,
                })],
                j + usize::from(
                    matches!(ts.get(j), Some(Tok::Pi(end, _)) if pi_parts(end).0 == "end"),
                ),
            )
        }
        InstructionTemplate::PourChaque {
            expression,
            position,
            ..
        } => (
            vec![NoeudTemplate::Instruction(
                InstructionTemplate::PourChaque {
                    expression,
                    corps: body,
                    position,
                },
            )],
            next + usize::from(
                matches!(ts.get(next), Some(Tok::Pi(end, _)) if pi_parts(end).0 == "end"),
            ),
        ),
        InstructionTemplate::Pour {
            initialisation,
            condition,
            pas,
            position,
            ..
        } => (
            vec![NoeudTemplate::Instruction(InstructionTemplate::Pour {
                initialisation,
                condition,
                pas,
                corps: body,
                position,
            })],
            next + usize::from(
                matches!(ts.get(next), Some(Tok::Pi(end, _)) if pi_parts(end).0 == "end"),
            ),
        ),
        InstructionTemplate::SiNedId {
            mut branches,
            mut sinon,
            position,
        } => {
            branches[0].2 = body;
            let mut j = next;
            loop {
                if let Some(Tok::Pi(raw, ep)) = ts.get(j) {
                    let (kind, args) = pi_parts(raw);
                    if matches!(kind, "elif-ned-id" | "elif-ned-id-match") {
                        let genre = if kind.ends_with("match") {
                            GenreNedId::Motif
                        } else {
                            GenreNedId::Identifiants
                        };
                        j += 1;
                        let (branch_body, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            deps,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )?;
                        branches.push((genre, args.to_owned(), branch_body));
                        j = q;
                        continue;
                    }
                    if kind == "else" {
                        if !args.is_empty() {
                            return Err(exprerr(n, s, *ep, args, "else ne prend pas d'argument"));
                        }
                        j += 1;
                        let (branch_body, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            deps,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )?;
                        sinon = Some(branch_body);
                        j = q;
                    }
                }
                if matches!(ts.get(j), Some(Tok::Pi(end, _)) if pi_parts(end).0 == "end") {
                    j += 1;
                }
                break;
            }
            (
                vec![NoeudTemplate::Instruction(InstructionTemplate::SiNedId {
                    branches,
                    sinon,
                    position,
                })],
                j,
            )
        }
        x => (vec![NoeudTemplate::Instruction(x)], next),
    };
    let _ = opened;
    Ok(out)
}
fn parse_sequence(
    ts: &[Tok],
    idx: &mut usize,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    mode: SequenceMode,
) -> Result<(Vec<NoeudTemplate>, usize), ErreurTemplate> {
    let mut out = Vec::new();
    while *idx < ts.len() {
        if let Tok::Pi(raw, at) = &ts[*idx] {
            let (k, args) = pi_parts(raw);
            if matches!(
                k,
                "end" | "elif" | "else" | "elif-ned-id" | "elif-ned-id-match"
            ) {
                return Ok((out, *idx));
            }
            if mode.opening.is_some() && k == "endmacro" {
                return Err(ErreurTemplate::InstructionNonFermee {
                    position: pos(n, s, mode.opening.unwrap_or(*at)),
                    instruction: "if".into(),
                });
            }
            let (mut nodes, j) =
                parse_instruction_block(ts, *idx, n, s, deps, prefixes, mode.depth)?;
            out.append(&mut nodes);
            *idx = j;
            let _ = args;
        } else {
            let mut nodes = build_nodes(&ts[*idx..*idx + 1], n, s, deps, prefixes, mode.depth)?;
            out.append(&mut nodes);
            *idx += 1;
        }
    }
    if let Some(at) = mode.opening {
        return Err(ErreurTemplate::InstructionNonFermee {
            position: pos(n, s, at),
            instruction: "if".into(),
        });
    }
    Ok((out, *idx))
}
fn parse_expr_at(
    a: &str,
    at: usize,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
) -> Result<ExpressionTemplate, ErreurTemplate> {
    let t = a.trim();
    if !t.starts_with('{') || !t.ends_with('}') || t.len() < 3 {
        return Err(exprerr(
            n,
            s,
            at,
            a,
            "une expression entre accolades est attendue",
        ));
    }
    let text = t[1..t.len() - 1].trim().to_owned();
    if text.is_empty() {
        return Err(exprerr(n, s, at, a, "expression vide"));
    }
    if !deps.contains(&text) {
        deps.push(text.clone());
    }
    let off = a.find('{').unwrap_or(0);
    Ok(ExpressionTemplate {
        texte: text,
        position: pos(n, s, at + off),
    })
}
fn instruction_expr(
    a: &str,
    argument_at: usize,
    instruction_at: usize,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
) -> Result<ExpressionTemplate, ErreurTemplate> {
    let t = a.trim();
    if !t.starts_with('{') || !t.ends_with('}') || t.len() < 3 {
        return Err(exprerr(
            n,
            s,
            instruction_at,
            a,
            "une expression entre accolades est attendue",
        ));
    }
    parse_expr_at(a, argument_at, n, s, deps)
}
fn split_for(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut braces, mut quote, mut from) = (0i32, None, 0);
    for (i, c) in s.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c)
        } else if c == '{' {
            braces += 1
        } else if c == '}' {
            braces -= 1
        } else if c == ';' && braces == 0 {
            out.push(s[from..i].trim());
            from = i + 1
        }
    }
    out.push(s[from..].trim());
    out
}
fn parse_assignment(
    a: &str,
    base: usize,
    n: &str,
    s: &str,
    deps: &mut Vec<String>,
) -> Result<Option<super::AffectationTemplate>, ErreurTemplate> {
    let a = a.trim();
    if a.is_empty() {
        return Ok(None);
    }
    let Some((name, value)) = a.split_once('=') else {
        return Err(exprerr(n, s, base, a, "affectation sans ="));
    };
    let name = name.trim();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(exprerr(n, s, base, a, "nom de variable invalide"));
    }
    Ok(Some(super::AffectationTemplate {
        nom: name.into(),
        valeur: parse_value(value.trim(), base + a.find(value).unwrap_or(0), n, s, deps)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    // exigence: BRIEF-TEST-1, NSO-TEMPLATE-MACRO-07
    #[test]
    fn positions_unicode_et_sauts_de_ligne() {
        let source = "aé\r\nb";
        let p = pos("t.xml", source, 4);
        assert_eq!((p.ligne, p.colonne), (2, 1));
    }

    // exigence: NSO-TEMPLATE-VALEUR-02
    #[test]
    fn valeur_decoupe_expression_et_statique() {
        let source = "x{/a}y";
        let mut dependances = Vec::new();
        let segments =
            parse_value(source, 0, "t.xml", source, &mut dependances).expect("valeur bien formée");
        assert_eq!(segments.len(), 3);
        assert_eq!(dependances, vec!["/a"]);
    }

    // exigence: BRIEF-TECH-4, NSO-TEMPLATE-VALEUR-02
    #[test]
    fn positions_apres_entites_comptent_la_source_brute() {
        let source = "&lt;&gt;&amp;&quot;&apos;&#47;{/x}";
        let decoded = "<>&\"'/{/x}";
        let mut dependances = Vec::new();
        let segments = parse_value(decoded, 0, "t.xml", source, &mut dependances)
            .expect("références XML valides");
        assert_eq!(segments[0], SegmentValeur::Statique("<>&\"'/".into()));
        assert!(matches!(
            &segments[1],
            SegmentValeur::Expression { texte, position }
                if texte == "/x" && (position.ligne, position.colonne) == (1, 31)
        ));
    }

    // exigence: NSO-TEMPLATE-BOUCLE-04
    #[test]
    fn clauses_for_ne_separent_pas_dans_les_litteraux() {
        let clauses = split_for("i=0; {$i < 3 and /x = ';'}; i={$i+1}");
        assert_eq!(clauses.len(), 3);
    }

    // exigence: NSO-TEMPLATE-MACRO-05
    #[test]
    fn remplacement_macro_garde_variable_non_declaree() {
        let resultat = replace_param("$x {$DEVICE}", "x", "a");
        assert_eq!(resultat, "a {$DEVICE}");
    }

    // exigence: BRIEF-TECH-4
    #[test]
    fn lecteur_xml_refuse_doctype() {
        let erreur = validate_xml("t.xml", "<!DOCTYPE a><a/>");
        assert!(matches!(erreur, Err(ErreurTemplate::XmlInvalide { .. })));
    }
}
