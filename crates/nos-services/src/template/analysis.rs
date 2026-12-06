//! Reading of XML templates in NSO format.
//!
//! The parsing keeps character positions and expands the macros before building the tree.
use std::{cell::RefCell, collections::BTreeMap};

use quick_xml::{Reader, events::Event};

use super::{
    CallbackType, DefinitionMacro, ExpressionTemplate, InsertionTemplate, InstructionTemplate,
    NedIdKind, NodeTemplate, OperationTemplate, Template, TemplateAttributes, TemplateLoadingMode,
    ValueSegment,
};
use crate::errors::{PositionTemplate, TemplateError, TemplateLimit};

const NS_CONFIG: &str = "http://tail-f.com/ns/config/1.0";
const MAX_SIZE: usize = 8 * 1024 * 1024;
const MAX_DEPTH: usize = 64;
const MAX_MACRO_DEPTH: usize = 16;
const MAX_EXPANSION_NODES: usize = 1_000_000;
type PositionCheckpoint = (usize, u32, u32);
type PositionCache = Option<(usize, usize, Vec<PositionCheckpoint>)>;
thread_local! {
    static POSITIONS: RefCell<PositionCache> = const { RefCell::new(None) };
}

struct PositionScope;
impl PositionScope {
    fn new(source: &str) -> Self {
        let mut checkpoints = vec![(0, 1, 1)];
        let (mut line, mut col, mut count, mut report) = (1u32, 1u32, 0usize, false);
        let mut chars = source.char_indices().peekable();
        while let Some((i, c)) = chars.next() {
            count += 1;
            match c {
                '\r' => {
                    line = line.saturating_add(1);
                    col = 1;
                    report = true;
                    if let Some((next, '\n')) = chars.peek().copied() {
                        chars.next();
                        count += 1;
                        checkpoints.push((next + 1, line, col));
                        report = false;
                    } else {
                        checkpoints.push((i + 1, line, col));
                    }
                }
                '\n' => {
                    if !report {
                        line = line.saturating_add(1);
                    }
                    col = 1;
                    report = false;
                    checkpoints.push((i + 1, line, col));
                }
                _ => {
                    col = col.saturating_add(1);
                    report = false;
                    if count % 64 == 0 {
                        checkpoints.push((i + c.len_utf8(), line, col));
                    }
                }
            }
        }
        POSITIONS.with(|cache| {
            *cache.borrow_mut() = Some((source.as_ptr() as usize, source.len(), checkpoints))
        });
        Self
    }
}
impl Drop for PositionScope {
    fn drop(&mut self) {
        POSITIONS.with(|cache| *cache.borrow_mut() = None);
    }
}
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
    /// Reads a template XML document, keeping positions and expanding local macros.
    pub fn parse(name: &str, source: &str) -> Result<Template, TemplateError> {
        Self::parse_with_macros(name, source, &[])
    }
    /// Reads a template with the macro definitions of library templates.
    pub fn parse_with_macros(
        name: &str,
        source: &str,
        library: &[Template],
    ) -> Result<Template, TemplateError> {
        let external_defs: Vec<DefinitionMacro> = library
            .iter()
            .flat_map(|t| t.definitions_macros())
            .collect();
        Self::parse_with_defs(name, source, &external_defs)
    }
    /// Reads all templates of a package in two passes so macros defined at the head of any
    /// template are visible to every other template of the same package, regardless of file order.
    pub fn parse_package(sources: &[(&str, &str)]) -> Result<Vec<Template>, TemplateError> {
        let mut per_template_defs: Vec<Vec<DefinitionMacro>> = Vec::with_capacity(sources.len());
        let mut seen_names: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for &(name, source) in sources {
            let own_defs = Self::extract_template_macros(name, source)?;
            for def in &own_defs {
                if !seen_names.insert(def.name.clone()) {
                    return Err(TemplateError::MacroAlreadyDefined {
                        position: def.position.clone(),
                        name: def.name.clone(),
                    });
                }
            }
            per_template_defs.push(own_defs);
        }
        let mut templates = Vec::with_capacity(sources.len());
        for (idx, &(name, source)) in sources.iter().enumerate() {
            let mut external_defs = Vec::new();
            for (other_idx, defs) in per_template_defs.iter().enumerate() {
                if other_idx != idx {
                    external_defs.extend(defs.iter().cloned());
                }
            }
            templates.push(Self::parse_with_defs(name, source, &external_defs)?);
        }
        Ok(templates)
    }

    /// Reads a package using the `template-loading-mode` declared by its package metadata.
    pub fn parse_package_with_loading_mode(
        sources: &[(&str, &str)],
        loading_mode: TemplateLoadingMode,
    ) -> Result<Vec<Template>, TemplateError> {
        let mut templates = Self::parse_package(sources)?;
        for template in &mut templates {
            template.loading_mode = loading_mode;
        }
        Ok(templates)
    }

    fn extract_template_macros(
        name: &str,
        source: &str,
    ) -> Result<Vec<DefinitionMacro>, TemplateError> {
        let src = source.strip_prefix('\u{feff}').unwrap_or(source);
        if src.len() > MAX_SIZE {
            return Err(TemplateError::LimitExceeded {
                position: pos(name, src, 0),
                limit: TemplateLimit::Size,
            });
        }
        let _positions = PositionScope::new(src);
        if let Some(at) = macro_open(src) {
            return Err(TemplateError::InstructionNotClosed {
                position: pos(name, src, at),
                instruction: "macro".into(),
            });
        }
        validate_xml(name, src)?;
        let toks = tokenize(name, src, 0)?;
        let root = extract_root_element(name, src, toks)?;
        let mut defs = Vec::new();
        let mut macro_names = Vec::new();
        let _ = extract_macros(root.children, name, src, &mut defs, &mut macro_names)?;
        Ok(defs)
    }

    fn parse_with_defs(
        name: &str,
        source: &str,
        external_defs: &[DefinitionMacro],
    ) -> Result<Template, TemplateError> {
        let src = source.strip_prefix('\u{feff}').unwrap_or(source);
        let base = 0;
        if src.len() > MAX_SIZE {
            return Err(TemplateError::LimitExceeded {
                position: pos(name, src, 0),
                limit: TemplateLimit::Size,
            });
        }
        let _positions = PositionScope::new(src);
        if let Some(at) = macro_open(src) {
            return Err(TemplateError::InstructionNotClosed {
                position: pos(name, src, at),
                instruction: "macro".into(),
            });
        }
        validate_xml(name, src)?;
        let toks = tokenize(name, src, base)?;
        let root = extract_root_element(name, src, toks)?;
        let mut servicepoint = None;
        let mut callback = CallbackType::Create;
        let mut componenttype = None;
        let mut state: Option<String> = None;
        let mut loading_mode = TemplateLoadingMode::Strict;
        let mut prefixes: BTreeMap<String, (String, usize)> = BTreeMap::new();
        for (a, v) in &root.attrs {
            if a == "servicepoint" {
                if v.is_empty() {
                    return Err(attrerr(name, src, root.pos, a, v));
                }
                servicepoint = Some(v.clone());
            } else if a == "cbtype" {
                callback = match v.as_str() {
                    "create" => CallbackType::Create,
                    "pre-modification" => CallbackType::PreModification,
                    "post-modification" => CallbackType::PostModification,
                    _ => return Err(attrerr(name, src, root.pos, a, v)),
                };
            } else if a == "componenttype" {
                if v.is_empty() {
                    return Err(attrerr(name, src, root.pos, a, v));
                }
                componenttype = Some(v.clone());
            } else if a == "state" {
                if v.is_empty() {
                    return Err(attrerr(name, src, root.pos, a, v));
                }
                state = Some(v.clone());
            } else if a == "template-loading-mode" {
                loading_mode = match v.as_str() {
                    "strict" => TemplateLoadingMode::Strict,
                    "relaxed" => TemplateLoadingMode::Relaxed,
                    _ => return Err(attrerr(name, src, root.pos, a, v)),
                };
            } else if a.starts_with("xmlns:") {
                prefix(&mut prefixes, a, v, root.pos, name, src)?;
            } else if a != "xmlns" {
                return Err(attrerr(name, src, root.pos, a, v));
            }
        }
        if let Some(ref st) = state
            && componenttype.is_none()
        {
            return Err(attrerr(name, src, root.pos, "state", st));
        }
        let mut defs: Vec<DefinitionMacro> = external_defs.to_vec();
        let external_count = defs.len();
        let mut macro_names = Vec::new();
        let body = extract_macros(root.children, name, src, &mut defs, &mut macro_names)?;
        let own_defs = defs[external_count..].to_vec();
        let mut dependency_list = Vec::new();
        let mut expansion_nodes = 0;
        let expanded = expand_toks(body, &defs, name, src, 0, false, &mut expansion_nodes)?;
        let children = build_nodes(&expanded, name, src, &mut dependency_list, &mut prefixes, 0)?;
        let root = NodeTemplate::Element {
            name: "config-template".into(),
            namespace: root.ns,
            attributes: TemplateAttributes::default(),
            children,
            position: pos(name, src, root.pos),
        };
        Ok(Template {
            name: name.to_owned(),
            servicepoint,
            callback_type: callback,
            componenttype,
            state,
            loading_mode,
            macros: macro_names,
            root,
            dependencies: dependency_list,
            prefixes: prefixes.into_iter().map(|(p, (u, _))| (p, u)).collect(),
            definitions_macros: own_defs,
        })
    }
}

fn extract_root_element(name: &str, src: &str, toks: Vec<Tok>) -> Result<Raw, TemplateError> {
    let mut root = None;
    let mut root_count = 0usize;
    let mut second_root_pos = 0usize;
    let mut stack: Vec<Raw> = Vec::new();
    for t in toks {
        match t {
            Tok::Node(mut r) if r.ns.is_empty() => {
                r.ns = stack.last().map(|x| x.ns.clone()).unwrap_or_default();
                if let Some(x) = stack.last_mut() {
                    x.children.push(Tok::Node(r));
                } else {
                    if root_count == 1 {
                        second_root_pos = r.pos;
                    }
                    root_count += 1;
                    if root.is_none() {
                        root = Some(r);
                    }
                }
            }
            Tok::Text(s, p) => {
                if let Some(x) = stack.last_mut() {
                    x.children.push(Tok::Text(s, p));
                } else if !s.trim().is_empty() {
                    return Err(xmlerr(name, src, p, "text outside the root"));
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
                    if root_count == 1 {
                        second_root_pos = r.pos;
                    }
                    root_count += 1;
                    if root.is_none() {
                        root = Some(r);
                    }
                }
            }
        }
    }
    let Some(root) = root else {
        return Err(TemplateError::InvalidRoot {
            position: pos(name, src, 0),
        });
    };
    if root_count > 1 {
        return Err(xmlerr(name, src, second_root_pos, "several root elements"));
    }
    if root.name.split(':').next_back() != Some("config-template") || root.ns != NS_CONFIG {
        return Err(TemplateError::InvalidRoot {
            position: pos(name, src, root.pos),
        });
    }
    Ok(root)
}

fn pos(file: &str, s: &str, byte: usize) -> PositionTemplate {
    let b = byte.min(s.len());
    let (line, col) = POSITIONS.with(|cache| {
        let cached = cache.borrow();
        if let Some((_, _, checkpoints)) = cached
            .as_ref()
            .filter(|(ptr, len, _)| *ptr == s.as_ptr() as usize && *len == s.len())
        {
            let index = checkpoints
                .partition_point(|(offset, _, _)| *offset <= b)
                .saturating_sub(1);
            let (start, mut line, mut col) = checkpoints[index];
            let mut report = false;
            for c in s[start..s.floor_char_boundary(b)].chars() {
                match c {
                    '\r' => {
                        line = line.saturating_add(1);
                        col = 1;
                        report = true;
                    }
                    '\n' => {
                        if !report {
                            line = line.saturating_add(1);
                        }
                        col = 1;
                        report = false;
                    }
                    _ => {
                        col = col.saturating_add(1);
                        report = false;
                    }
                }
            }
            (line, col)
        } else {
            let mut line = 1u32;
            let mut col = 1u32;
            let mut report = false;
            for c in s[..s.floor_char_boundary(b)].chars() {
                match c {
                    '\r' => {
                        line += 1;
                        col = 1;
                        report = true;
                    }
                    '\n' => {
                        if !report {
                            line += 1;
                        }
                        col = 1;
                        report = false;
                    }
                    _ => {
                        col += 1;
                        report = false;
                    }
                }
            }
            (line, col)
        }
    });
    PositionTemplate::new_value(file, line, col)
}
fn offset_line_column(source: &str, target_line: u32, column: u32) -> usize {
    let mut line = 1u32;
    let mut col = 1u32;
    let mut offset = 0usize;
    for c in source.chars() {
        if line == target_line && col == column {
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
fn macro_open(source: &str) -> Option<usize> {
    let mut cursor = 0usize;
    let mut opened_items = Vec::new();
    loop {
        let opening = source[cursor..].find("<?macro").map(|i| cursor + i);
        let closing = source[cursor..].find("<?endmacro?>").map(|i| cursor + i);
        match (opening, closing) {
            (Some(o), Some(f)) if o < f => {
                opened_items.push(o);
                cursor = o + 7;
            }
            (_, Some(f)) => {
                opened_items.pop()?;
                cursor = f + "<?endmacro?>".len();
            }
            (Some(o), None) => {
                opened_items.push(o);
                break;
            }
            (None, None) => break,
        }
    }
    opened_items.first().copied()
}
fn xmlerr(n: &str, s: &str, b: usize, r: &str) -> TemplateError {
    TemplateError::XmlInvalid {
        position: pos(n, s, b),
        reason: r.into(),
    }
}
fn attrerr(n: &str, s: &str, b: usize, a: &str, v: &str) -> TemplateError {
    TemplateError::InvalidAttribute {
        position: pos(n, s, b),
        name: a.into(),
        value: v.into(),
    }
}
fn validate_xml(n: &str, s: &str) -> Result<(), TemplateError> {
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
            Ok(Event::DocType(_)) => return Err(xmlerr(n, s, 0, "DOCTYPE forbidden")),
            Ok(_) => {}
            Err(_e) => {
                let p = r.error_position() as usize;
                return Err(xmlerr(n, s, p, "malformed XML document"));
            }
        }
    }
}
fn tokenize(n: &str, s: &str, base: usize) -> Result<Vec<Tok>, TemplateError> {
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
                .map_err(|_| xmlerr(n, s, st, "invalid entity"))?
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
        let e = find_tag_end(s, i).ok_or_else(|| xmlerr(n, s, st, "tag not terminated"))?;
        let inner = &s[i + 1..e];
        if inner.starts_with('/') {
            let r = stack
                .pop()
                .ok_or_else(|| xmlerr(n, s, st, "unexpected closing tag"))?;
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
                return Err(TemplateError::LimitExceeded {
                    position: pos(n, s, st + base),
                    limit: TemplateLimit::Depth,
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
        return Err(xmlerr(n, s, open.pos, "element not closed"));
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
) -> Result<(String, Vec<(String, String)>), TemplateError> {
    let mut it = t.split_whitespace();
    let name = it.next().unwrap_or("").to_owned();
    let mut attrs = Vec::new();
    let mut rest = t.get(name.len()..).unwrap_or("").trim();
    while !rest.is_empty() {
        let eq = rest
            .find('=')
            .ok_or_else(|| xmlerr(n, s, p, "malformed attribute"))?;
        let key = rest[..eq].trim().to_owned();
        rest = rest[eq + 1..].trim_start();
        let q = rest
            .chars()
            .next()
            .ok_or_else(|| xmlerr(n, s, p, "malformed attribute"))?;
        if q != '\'' && q != '"' {
            return Err(xmlerr(n, s, p, "malformed attribute value"));
        }
        let end = rest[1..]
            .find(q)
            .ok_or_else(|| xmlerr(n, s, p, "attribute not closed"))?
            + 1;
        let v = quick_xml::escape::unescape(&rest[1..end])
            .map_err(|_| xmlerr(n, s, p, "invalid entity"))?
            .into_owned();
        if attrs.iter().any(|(a, _)| a == &key) {
            let second = t
                .match_indices(&key)
                .nth(1)
                .map(|(i, _)| p + 1 + i)
                .unwrap_or(p);
            return Err(xmlerr(n, s, second, "duplicate attribute"));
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
) -> Result<(), TemplateError> {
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

fn normalize_ned_id_condition(
    condition: &str,
    prefixes: &BTreeMap<String, (String, usize)>,
    is_pattern: bool,
) -> String {
    if is_pattern {
        return condition.to_owned();
    }
    condition
        .split_whitespace()
        .map(|candidate| {
            let Some((prefix, name)) = candidate.split_once(':') else {
                return candidate.to_owned();
            };
            prefixes.get(prefix).map_or_else(
                || candidate.to_owned(),
                |(namespace, _)| format!("{namespace}:{name}"),
            )
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_macros(
    mut ts: Vec<Tok>,
    n: &str,
    s: &str,
    defs: &mut Vec<DefinitionMacro>,
    names: &mut Vec<String>,
) -> Result<Vec<Tok>, TemplateError> {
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
                    exprerr(n, s, pi_pos(&ts[i]), args, "malformed macro definition")
                })?;
                let start = pi_pos(&ts[i]);
                i += 1;
                let begin = i;
                let mut depth = 1;
                while i < ts.len() {
                    if let Tok::Pi(x, p) = &ts[i] {
                        let (k, _) = pi_parts(x);
                        if k == "macro" {
                            return Err(TemplateError::MacroNested {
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
                    return Err(TemplateError::InstructionNotClosed {
                        position: pos(n, s, start),
                        instruction: "macro".into(),
                    });
                }
                let raw = ts[begin..i].iter().map(tok_source).collect::<String>();
                if let Some(at) = find_nested_macro(&ts[begin..i]) {
                    return Err(TemplateError::MacroNested {
                        position: pos(n, s, at),
                    });
                }
                if defs.iter().any(|d| d.name == macro_name) {
                    return Err(TemplateError::MacroAlreadyDefined {
                        position: pos(n, s, start),
                        name: macro_name,
                    });
                }
                names.push(macro_name.clone());
                defs.push(DefinitionMacro {
                    name: macro_name,
                    parameters: params,
                    body: raw,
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
fn find_nested_macro(tokens: &[Tok]) -> Option<usize> {
    for token in tokens {
        match token {
            Tok::Pi(value, at) if pi_parts(value).0 == "macro" => return Some(*at),
            Tok::Text(value, at) => {
                if let Some(offset) = value.find("<?macro") {
                    return Some(at + offset);
                }
            }
            Tok::Node(node) => {
                if let Some(at) = find_nested_macro(&node.children) {
                    return Some(at);
                }
            }
            _ => {}
        }
    }
    None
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
    let mut words = split_quoted_words(a)?.into_iter();
    let name = words.next()?.to_owned();
    let mut params = Vec::new();
    for w in words {
        let mut parts = w.splitn(2, '=');
        let k = parts.next()?.to_owned();
        let v = parts.next().map(unquote);
        params.push((k, v));
    }
    Some((name, params))
}
fn split_quoted_words(s: &str) -> Option<Vec<String>> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    for c in s.chars() {
        if let Some(q) = quote {
            word.push(c);
            if c == q {
                quote = None;
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
            word.push(c);
        } else if c.is_whitespace() {
            if !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
        } else {
            word.push(c);
        }
    }
    if quote.is_some() {
        return None;
    }
    if !word.is_empty() {
        words.push(word);
    }
    Some(words)
}
fn unquote(s: &str) -> String {
    if s.len() >= 2
        && matches!(
            (s.as_bytes()[0], s.as_bytes()[s.len() - 1]),
            (b'\'', b'\'') | (b'"', b'"')
        )
    {
        s[1..s.len() - 1].to_owned()
    } else {
        s.to_owned()
    }
}
fn expand_toks(
    ts: Vec<Tok>,
    defs: &[DefinitionMacro],
    n: &str,
    s: &str,
    depth: usize,
    in_macro: bool,
    produced_nodes: &mut usize,
) -> Result<Vec<Tok>, TemplateError> {
    let mut out = Vec::new();
    for t in ts {
        if let Tok::Node(mut node) = t {
            let at = node.pos;
            node.children =
                expand_toks(node.children, defs, n, s, depth, in_macro, produced_nodes)?;
            if in_macro {
                *produced_nodes = produced_nodes.saturating_add(1);
                if *produced_nodes >= MAX_EXPANSION_NODES {
                    return Err(TemplateError::LimitExceeded {
                        position: pos(n, s, at),
                        limit: TemplateLimit::Expansion,
                    });
                }
            }
            out.push(Tok::Node(node));
            continue;
        }
        if let Tok::Pi(ref p, at) = t {
            let (k, a) = pi_parts(p);
            if k == "expand" {
                let mut words = split_quoted_words(a)
                    .ok_or_else(|| exprerr(n, s, at, a, "malformed expansion parameter"))?
                    .into_iter();
                let name = words.next().unwrap_or_default();
                let Some(d) = defs.iter().find(|d| d.name == name) else {
                    return Err(TemplateError::MacroUnknown {
                        position: pos(n, s, at),
                        name,
                    });
                };
                if depth >= MAX_MACRO_DEPTH {
                    return Err(TemplateError::LimitExceeded {
                        position: pos(n, s, at),
                        limit: TemplateLimit::Depth,
                    });
                }
                let mut values = BTreeMap::new();
                for w in words {
                    let Some((key, val)) = w.split_once('=') else {
                        return Err(exprerr(n, s, at, a, "malformed expansion parameter"));
                    };
                    values.insert(key.to_owned(), unquote(val));
                }
                let mut resolved = BTreeMap::new();
                for (key, default) in &d.parameters {
                    let value =
                        values
                            .remove(key)
                            .or_else(|| default.clone())
                            .ok_or_else(|| TemplateError::MacroMissingParameter {
                                position: pos(n, s, at),
                                macro_name: name.clone(),
                                parameter: key.clone(),
                            })?;
                    resolved.insert(key.as_str(), value);
                }
                if !values.is_empty() {
                    let (key, val) = values.into_iter().next().unwrap_or_default();
                    return Err(attrerr(n, s, at, &key, &val));
                }
                let text = replace_params(&d.body, &resolved);
                let same_file = d.position.file == n;
                if same_file {
                    let definition_offset =
                        offset_line_column(s, d.position.line, d.position.column);
                    let body_offset = s
                        .get(definition_offset..)
                        .and_then(|tail| tail.find("?>"))
                        .map(|end| definition_offset + end + 2)
                        .unwrap_or(definition_offset);
                    if let Err(TemplateError::XmlInvalid { position, reason }) =
                        validate_xml(n, &d.body)
                    {
                        let local_offset =
                            offset_line_column(&d.body, position.line, position.column);
                        return Err(TemplateError::InMacro {
                            call: pos(n, s, at),
                            source: Box::new(xmlerr(n, s, body_offset + local_offset, &reason)),
                        });
                    }
                    let mut made = tokenize(n, &text, 0).map_err(|e| TemplateError::InMacro {
                        call: pos(n, s, at),
                        source: Box::new(e),
                    })?;
                    shift_tokens(&mut made, body_offset);
                    if let Err(source) = validate_fragment_values(&made, n, s) {
                        return Err(TemplateError::InMacro {
                            call: pos(n, s, at),
                            source: Box::new(source),
                        });
                    }
                    match expand_toks(made, defs, n, s, depth + 1, true, produced_nodes) {
                        Ok(mut x) => {
                            rebase_element_positions(&mut x, at);
                            out.append(&mut x)
                        }
                        Err(e) => {
                            return Err(TemplateError::InMacro {
                                call: pos(n, s, at),
                                source: Box::new(e),
                            });
                        }
                    }
                } else {
                    if let Err(source) = validate_xml(&d.position.file, &d.body) {
                        return Err(TemplateError::InMacro {
                            call: pos(n, s, at),
                            source: Box::new(source),
                        });
                    }
                    let made = tokenize(&d.position.file, &text, 0).map_err(|e| {
                        TemplateError::InMacro {
                            call: pos(n, s, at),
                            source: Box::new(e),
                        }
                    })?;
                    if let Err(source) = validate_fragment_values(&made, &d.position.file, &text) {
                        return Err(TemplateError::InMacro {
                            call: pos(n, s, at),
                            source: Box::new(source),
                        });
                    }
                    match expand_toks(made, defs, n, s, depth + 1, true, produced_nodes) {
                        Ok(mut x) => {
                            rebase_element_positions(&mut x, at);
                            out.append(&mut x)
                        }
                        Err(e) => {
                            return Err(TemplateError::InMacro {
                                call: pos(n, s, at),
                                source: Box::new(e),
                            });
                        }
                    }
                }
                continue;
            }
            if k == "macro" || k == "endmacro" {
                return Err(TemplateError::UnexpectedInstruction {
                    position: pos(n, s, at),
                    name: k.into(),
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
fn validate_fragment_values(tokens: &[Tok], n: &str, source: &str) -> Result<(), TemplateError> {
    for token in tokens {
        match token {
            Tok::Node(node) => {
                for (key, value) in &node.attrs {
                    if matches!(key.as_str(), "value" | "guard") {
                        let mut dependency_list = Vec::new();
                        parse_value(
                            value,
                            attribute_value_pos(source, node.pos, key),
                            n,
                            source,
                            &mut dependency_list,
                        )?;
                    }
                }
                validate_fragment_values(&node.children, n, source)?;
            }
            Tok::Text(text, p) | Tok::Cdata(text, p) => {
                let mut dependency_list = Vec::new();
                parse_value(text, *p, n, source, &mut dependency_list)?;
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
#[cfg(test)]
fn replace_param(src: &str, name: &str, value: &str) -> String {
    let mut map = BTreeMap::new();
    map.insert(name, value.to_owned());
    replace_params(src, &map)
}

fn replace_params(src: &str, params: &BTreeMap<&str, String>) -> String {
    let mut out = String::with_capacity(src.len());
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
            if let Some(v) = params.get(name) {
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
    dependency_list: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    depth: usize,
) -> Result<Vec<NodeTemplate>, TemplateError> {
    if depth > MAX_DEPTH {
        return Err(TemplateError::LimitExceeded {
            position: ts
                .first()
                .map(|t| pos(n, s, tok_pos(t)))
                .unwrap_or_else(|| pos(n, s, 0)),
            limit: TemplateLimit::Depth,
        });
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < ts.len() {
        match &ts[i] {
            Tok::Node(r) => {
                if depth == 0 && r.name.ends_with("config-template") {
                    let kids =
                        build_nodes(&r.children, n, s, dependency_list, prefixes, depth + 1)?;
                    out.extend(kids);
                } else {
                    out.push(build_element(
                        r,
                        n,
                        s,
                        dependency_list,
                        prefixes,
                        depth + 1,
                    )?);
                }
                i += 1
            }
            Tok::Text(t, p) => {
                if !t.trim().is_empty() {
                    let seg = parse_value(t, *p, n, s, dependency_list)?;
                    if !seg.is_empty() {
                        out.push(NodeTemplate::Text {
                            segments: seg,
                            position: pos(n, s, *p),
                        });
                    }
                }
                i += 1
            }
            Tok::Cdata(t, p) => {
                let seg = parse_value(t, *p, n, s, dependency_list)?;
                if !seg.is_empty() {
                    out.push(NodeTemplate::Text {
                        segments: seg,
                        position: pos(n, s, *p),
                    });
                }
                i += 1
            }
            Tok::Pi(_, _) => {
                let (nodes, next) =
                    parse_instruction_block(ts, i, n, s, dependency_list, prefixes, depth)?;
                out.extend(nodes);
                i = next;
            }
        }
    }
    Ok(out)
}
fn tok_pos(token: &Tok) -> usize {
    match token {
        Tok::Node(node) => node.pos,
        Tok::Text(_, p) | Tok::Pi(_, p) | Tok::Cdata(_, p) => *p,
    }
}
fn build_element(
    r: &Raw,
    n: &str,
    s: &str,
    dependency_list: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    depth: usize,
) -> Result<NodeTemplate, TemplateError> {
    let p = pos(n, s, r.pos);
    let mut a = TemplateAttributes::default();
    let mut insert = None;
    let mut value = None;
    let mut guard = None;
    let mut foreach = None;
    let mut when = None;
    let mut conditional_if = None;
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
                a.operation_children =
                    Some(parse_op(val).ok_or_else(|| attrerr(n, s, r.pos, key, val))?)
            }
            "inherit" => {
                a.inheritance = Some(match val.as_str() {
                    "true" => true,
                    "false" => false,
                    _ => return Err(attrerr(n, s, r.pos, key, val)),
                })
            }
            "insert" => insert = Some(val.as_str()),
            "value" => value = Some(val.as_str()),
            "guard" => guard = Some(val.as_str()),
            "foreach" => {
                foreach = Some(parse_expr_at(
                    val,
                    attribute_value_pos(s, r.pos, key),
                    n,
                    s,
                    dependency_list,
                )?)
            }
            "when" => {
                when = Some(parse_expr_at(
                    val,
                    attribute_value_pos(s, r.pos, key),
                    n,
                    s,
                    dependency_list,
                )?)
            }
            "if" => {
                conditional_if = Some(parse_expr_at(
                    val,
                    attribute_value_pos(s, r.pos, key),
                    n,
                    s,
                    dependency_list,
                )?)
            }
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
        Some("first") => Some(InsertionTemplate::First),
        Some("last") => Some(InsertionTemplate::Last),
        Some("before") => Some(InsertionTemplate::Before(parse_value(
            value.unwrap_or(""),
            attribute_value_pos(s, r.pos, "value"),
            n,
            s,
            dependency_list,
        )?)),
        Some("after") => Some(InsertionTemplate::After(parse_value(
            value.unwrap_or(""),
            attribute_value_pos(s, r.pos, "value"),
            n,
            s,
            dependency_list,
        )?)),
        Some(v) => return Err(attrerr(n, s, r.pos, "insert", v)),
    };
    if let Some(v) = guard {
        a.guard = Some(parse_value(
            v,
            attribute_value_pos(s, r.pos, "guard"),
            n,
            s,
            dependency_list,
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
            return Err(TemplateError::UnexpectedInstruction {
                position: pos(n, s, *at),
                name: kind.into(),
            });
        }
        let (value, start) = nonblank[0];
        let skipped = value.len() - value.trim_start().len();
        return Err(xmlerr(n, s, start + skipped, "mixed content"));
    }
    let children = if has_el || has_pi {
        build_nodes(&r.children, n, s, dependency_list, prefixes, depth)?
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
            let seg = parse_value(trimmed, p, n, s, dependency_list)?;
            vec![NodeTemplate::Text {
                segments: seg,
                position: pos(n, s, p),
            }]
        }
    };
    let element = NodeTemplate::Element {
        name: r.name.split(':').next_back().unwrap_or(&r.name).into(),
        namespace: r.ns.clone(),
        attributes: a,
        children,
        position: p,
    };
    let mut node = element;
    if let Some(expression) = conditional_if {
        node = NodeTemplate::Instruction(InstructionTemplate::If {
            branches: vec![(
                vec![ValueSegment::Expression {
                    text: expression.text,
                    position: expression.position.clone(),
                }],
                vec![node],
            )],
            otherwise: None,
            position: expression.position,
        });
    }
    if let Some(expression) = when {
        node = NodeTemplate::Instruction(InstructionTemplate::If {
            branches: vec![(
                vec![ValueSegment::Expression {
                    text: expression.text,
                    position: expression.position.clone(),
                }],
                vec![node],
            )],
            otherwise: None,
            position: expression.position,
        });
    }
    if let Some(expression) = foreach {
        node = NodeTemplate::Instruction(InstructionTemplate::ForEach {
            position: expression.position.clone(),
            expression,
            body: vec![node],
        });
    }
    Ok(node)
}
fn parse_op(v: &str) -> Option<OperationTemplate> {
    Some(match v {
        "merge" => OperationTemplate::Merge,
        "replace" => OperationTemplate::Replacement,
        "create" => OperationTemplate::Creation,
        "nocreate" => OperationTemplate::WithoutCreation,
        "delete" => OperationTemplate::Deletion,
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
            let Some(cur_path) = rest.chars().next() else {
                return base.saturating_add(decoded_offset);
            };
            decoded_chars += 1;
            raw_offset += cur_path.len_utf8();
        }
    }
    raw_offset
}
fn parse_value(
    t: &str,
    base: usize,
    n: &str,
    s: &str,
    dependency_list: &mut Vec<String>,
) -> Result<Vec<ValueSegment>, TemplateError> {
    let mut out = Vec::new();
    let mut at = 0;
    let mut stat = String::new();
    while let Some(rel) = t[at..].find('{') {
        let i = at + rel;
        stat.push_str(&t[at..i]);
        if !stat.is_empty() {
            out.push(ValueSegment::Static(std::mem::take(&mut stat)));
        }
        let expression_offset = raw_value_offset(s, base, t, i);
        let end = find_expr_end(t, i + 1)
            .ok_or_else(|| exprerr(n, s, expression_offset, &t[i..], "brace not closed"))?;
        let exp = t[i + 1..end].trim();
        if exp.is_empty() {
            return Err(exprerr(n, s, expression_offset, "{}", "empty expression"));
        }
        let ep = expression_offset;
        let txt = exp.to_owned();
        if !dependency_list.contains(&txt) {
            dependency_list.push(txt.clone());
        }
        out.push(ValueSegment::Expression {
            text: txt,
            position: pos(n, s, ep),
        });
        at = end + 1;
    }
    stat.push_str(&t[at..]);
    if !stat.is_empty() {
        out.push(ValueSegment::Static(stat));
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
fn exprerr(n: &str, s: &str, p: usize, e: &str, r: &str) -> TemplateError {
    TemplateError::MalformedExpression {
        position: pos(n, s, p),
        expression: e.into(),
        reason: r.into(),
    }
}

fn parse_instruction_block(
    ts: &[Tok],
    start: usize,
    n: &str,
    s: &str,
    dependency_list: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    depth: usize,
) -> Result<(Vec<NodeTemplate>, usize), TemplateError> {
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
                return Err(err("name = value expected"));
            };
            let name = v.trim();
            if !simple_name(name) {
                return Err(err("invalid variable name"));
            }
            let val = parse_value(
                x.trim(),
                argbase + args.find(x).unwrap_or(0) + x.len() - x.trim_start().len(),
                n,
                s,
                dependency_list,
            )?;
            InstructionTemplate::Set {
                name: name.into(),
                value: val,
                position: p,
            }
        }
        "foreach" => InstructionTemplate::ForEach {
            expression: instruction_expr(args, argbase, *at, n, s, dependency_list)?,
            body: Vec::new(),
            position: p,
        },
        "copy-tree" => InstructionTemplate::TreeCopy {
            expression: instruction_expr(args, argbase, *at, n, s, dependency_list)?,
            position: p,
        },
        "set-root-node" => {
            let e = instruction_expr(args, argbase, *at, n, s, dependency_list)?;
            if !dependency_list.contains(&"/".to_owned()) {
                dependency_list.push("/".into());
            }
            InstructionTemplate::ChangeRoot {
                expression: e,
                position: p,
            }
        }
        "set-context-node" => {
            let e = instruction_expr(args, argbase, *at, n, s, dependency_list)?;
            if !dependency_list.contains(&"/".to_owned()) {
                dependency_list.push("/".into());
            }
            InstructionTemplate::ChangeContext {
                expression: e,
                position: p,
            }
        }
        "save-context" | "switch-context" => {
            if !simple_name(args) {
                return Err(err("invalid context name"));
            }
            if kind == "save-context" {
                InstructionTemplate::SaveContext {
                    name: args.into(),
                    position: p,
                }
            } else {
                if !dependency_list.contains(&"/".to_owned()) {
                    dependency_list.push("/".into());
                }
                InstructionTemplate::SwitchContext {
                    name: args.into(),
                    position: p,
                }
            }
        }
        "if" => {
            let expr = parse_expr_at(args, argbase, n, s, dependency_list)?;
            InstructionTemplate::If {
                branches: vec![(
                    vec![ValueSegment::Expression {
                        text: expr.text,
                        position: expr.position,
                    }],
                    Vec::new(),
                )],
                otherwise: None,
                position: p,
            }
        }
        "for" => {
            let clauses = split_for(args);
            if clauses.len() != 3 || clauses[1].trim().is_empty() {
                return Err(err("for takes three clauses and one condition"));
            }
            let init = parse_assignment(clauses[0], argbase, n, s, dependency_list)?;
            let condition = instruction_expr(
                clauses[1],
                argbase + args.find(clauses[1]).unwrap_or(0),
                *at,
                n,
                s,
                dependency_list,
            )?;
            let step = parse_assignment(
                clauses[2],
                argbase + args.rfind(clauses[2]).unwrap_or(0),
                n,
                s,
                dependency_list,
            )?;
            InstructionTemplate::For {
                initialization: init,
                condition,
                step,
                body: Vec::new(),
                position: p,
            }
        }
        "if-ned-id" | "if-ned-id-match" => InstructionTemplate::IfNedId {
            branches: vec![(
                if kind.ends_with("match") {
                    NedIdKind::Pattern
                } else {
                    NedIdKind::Credentials
                },
                normalize_ned_id_condition(args, prefixes, kind.ends_with("match")),
                Vec::new(),
            )],
            otherwise: None,
            position: p,
        },
        "elif" | "else" | "end" | "endmacro" | "elif-ned-id" | "elif-ned-id-match" => {
            return Err(TemplateError::UnexpectedInstruction {
                position: p,
                name: kind.into(),
            });
        }
        "expand" => {
            return Err(TemplateError::UnknownInstruction {
                position: p,
                name: kind.into(),
            });
        }
        _ => {
            return Err(TemplateError::UnknownInstruction {
                position: p,
                name: kind.into(),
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
            dependency_list,
            prefixes,
            SequenceMode {
                depth: depth + 1,
                opening: Some(*at),
            },
        )
        .map_err(|e| match e {
            TemplateError::InstructionNotClosed { position, .. } => {
                TemplateError::InstructionNotClosed {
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
        InstructionTemplate::If {
            mut branches,
            mut otherwise,
            position,
        } => {
            branches[0].1 = body;
            let mut j = next;
            loop {
                if let Some(Tok::Pi(x, ep)) = ts.get(j) {
                    let (k, a) = pi_parts(x);
                    if k == "elif" && otherwise.is_none() {
                        let e = instruction_expr(
                            a,
                            ep + x.find(a).unwrap_or(0) + 2,
                            *ep,
                            n,
                            s,
                            dependency_list,
                        )?;
                        j += 1;
                        let (b, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            dependency_list,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )
                        .map_err(|err| remap_unclosed(err, kind))?;
                        branches.push((
                            vec![ValueSegment::Expression {
                                text: e.text,
                                position: e.position,
                            }],
                            b,
                        ));
                        j = q;
                        continue;
                    }
                    if k == "else" && otherwise.is_none() {
                        if !a.is_empty() {
                            return Err(exprerr(n, s, *ep + 1, a, "else takes no argument"));
                        }
                        j += 1;
                        let (b, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            dependency_list,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )
                        .map_err(|err| remap_unclosed(err, kind))?;
                        otherwise = Some(b);
                        j = q;
                        continue;
                    }
                }
                j = consume_closing_end(ts, j, n, s, *at, kind)?;
                break;
            }
            (
                vec![NodeTemplate::Instruction(InstructionTemplate::If {
                    branches,
                    otherwise,
                    position,
                })],
                j,
            )
        }
        InstructionTemplate::ForEach {
            expression,
            position,
            ..
        } => {
            let after_end = consume_closing_end(ts, next, n, s, *at, kind)?;
            (
                vec![NodeTemplate::Instruction(InstructionTemplate::ForEach {
                    expression,
                    body,
                    position,
                })],
                after_end,
            )
        }
        InstructionTemplate::For {
            initialization,
            condition,
            step,
            position,
            ..
        } => {
            let after_end = consume_closing_end(ts, next, n, s, *at, kind)?;
            (
                vec![NodeTemplate::Instruction(InstructionTemplate::For {
                    initialization,
                    condition,
                    step,
                    body,
                    position,
                })],
                after_end,
            )
        }
        InstructionTemplate::IfNedId {
            mut branches,
            mut otherwise,
            position,
        } => {
            branches[0].2 = body;
            let mut j = next;
            loop {
                if let Some(Tok::Pi(raw, ep)) = ts.get(j) {
                    let (clause_kind, args) = pi_parts(raw);
                    if matches!(clause_kind, "elif-ned-id" | "elif-ned-id-match")
                        && otherwise.is_none()
                    {
                        let is_pattern = clause_kind.ends_with("match");
                        let ned_kind = if is_pattern {
                            NedIdKind::Pattern
                        } else {
                            NedIdKind::Credentials
                        };
                        let condition = normalize_ned_id_condition(args, prefixes, is_pattern);
                        j += 1;
                        let (branch_body, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            dependency_list,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )
                        .map_err(|err| remap_unclosed(err, kind))?;
                        branches.push((ned_kind, condition, branch_body));
                        j = q;
                        continue;
                    }
                    if clause_kind == "else" && otherwise.is_none() {
                        if !args.is_empty() {
                            return Err(exprerr(n, s, *ep, args, "else takes no argument"));
                        }
                        j += 1;
                        let (branch_body, q) = parse_sequence(
                            ts,
                            &mut j,
                            n,
                            s,
                            dependency_list,
                            prefixes,
                            SequenceMode {
                                depth: depth + 1,
                                opening: Some(*at),
                            },
                        )
                        .map_err(|err| remap_unclosed(err, kind))?;
                        otherwise = Some(branch_body);
                        j = q;
                        continue;
                    }
                }
                j = consume_closing_end(ts, j, n, s, *at, kind)?;
                break;
            }
            (
                vec![NodeTemplate::Instruction(InstructionTemplate::IfNedId {
                    branches,
                    otherwise,
                    position,
                })],
                j,
            )
        }
        x => (vec![NodeTemplate::Instruction(x)], next),
    };
    let _ = opened;
    Ok(out)
}

fn remap_unclosed(error: TemplateError, instruction: &str) -> TemplateError {
    match error {
        TemplateError::InstructionNotClosed { position, .. } => {
            TemplateError::InstructionNotClosed {
                position,
                instruction: instruction.into(),
            }
        }
        other => other,
    }
}

fn consume_closing_end(
    ts: &[Tok],
    index: usize,
    n: &str,
    s: &str,
    opening_at: usize,
    instruction: &str,
) -> Result<usize, TemplateError> {
    match ts.get(index) {
        Some(Tok::Pi(raw, _)) if pi_parts(raw).0 == "end" => Ok(index + 1),
        Some(Tok::Pi(raw, ep)) => Err(TemplateError::UnexpectedInstruction {
            position: pos(n, s, *ep),
            name: pi_parts(raw).0.to_owned(),
        }),
        _ => Err(TemplateError::InstructionNotClosed {
            position: pos(n, s, opening_at),
            instruction: instruction.to_owned(),
        }),
    }
}

#[cfg(test)]
mod edits_tests {
    use super::*;
    use std::time::Instant;

    const ROOT: &str = "<config-template xmlns=\"http://tail-f.com/ns/config/1.0\">";
    const END: &str = "</config-template>";

    fn chain_template(levels: usize, fanout: usize) -> String {
        let mut source = String::from(ROOT);
        for level in (0..levels).rev() {
            source.push_str(&format!("<?macro M{level}?>"));
            if level + 1 == levels {
                source.push_str("<leaf/>");
            } else {
                for _ in 0..fanout {
                    source.push_str(&format!("<?expand M{}?>", level + 1));
                }
            }
            source.push_str("<?endmacro?>");
        }
        source.push_str("<?expand M0?>");
        source.push_str(END);
        source
    }

    fn contains_limit(error: &TemplateError, expected_limit: TemplateLimit) -> bool {
        match error {
            TemplateError::LimitExceeded { limit, .. } => *limit == expected_limit,
            TemplateError::InMacro { source, .. } => contains_limit(source, expected_limit),
            _ => false,
        }
    }

    fn limit_position(
        error: &TemplateError,
        expected_limit: TemplateLimit,
    ) -> Option<&PositionTemplate> {
        match error {
            TemplateError::LimitExceeded { position, limit } if *limit == expected_limit => {
                Some(position)
            }
            TemplateError::InMacro { source, .. } => limit_position(source, expected_limit),
            _ => None,
        }
    }

    fn generated_elements(count: usize) -> String {
        let mut source = String::with_capacity(count.saturating_mul(30) + ROOT.len() + END.len());
        source.push_str(ROOT);
        for index in 0..count {
            source.push_str(&format!("<node>item-{index:05}</node>"));
        }
        source.push_str(END);
        source
    }

    #[test]
    fn adjacent_end_of_nested_if_closes_only_one_instruction() {
        for inner in [
            "<?if {a}?><x/><?end?>",
            "<?if {a}?><x/><?else?><y/><?end?>",
            "<?if {a}?><x/><?elif {b}?><y/><?end?>",
        ] {
            let source = format!("{ROOT}<?if {{c}}?>{inner}<z/><?end?>{END}");
            let template = Template::parse("nested.xml", &source)
                .unwrap_or_else(|e| panic!("nested if with {inner} : {e:?}"));
            let NodeTemplate::Element { children, .. } = &template.root else {
                panic!("expected root")
            };
            assert_eq!(children.len(), 1, "{inner}: one outer if only");
            let NodeTemplate::Instruction(InstructionTemplate::If { branches, .. }) = &children[0]
            else {
                panic!("expected outer if")
            };
            // inner if and the element after it both live inside the outer branch
            assert_eq!(branches[0].1.len(), 2, "{inner}");
        }
    }

    #[test]
    fn two_braced_expressions_are_rejected() {
        let source = format!("{ROOT}<?if {{a}} {{b}}?><x/><?end?>{END}");
        assert!(Template::parse("two.xml", &source).is_err());
        let source = format!("{ROOT}<?if {{a = '}}'}}?><x/><?end?>{END}");
        assert!(Template::parse("quoted.xml", &source).is_ok());
    }

    #[test]
    fn utf8_positions_crlf_and_line_end() {
        let source = "α\r\nβ\rγ\n";
        let _scope = PositionScope::new(source);
        assert_eq!(pos("p", source, "α".len()).line, 1);
        assert_eq!(pos("p", source, "α\r\nβ".len()).column, 2);
        assert_eq!(pos("p", source, "α\r\nβ\r".len()).line, 3);
    }

    #[test]
    fn parse_forty_thousand_items_in_linear_time() {
        let source = generated_elements(40_000);
        let start = Instant::now();
        let result = Template::parse("grand.xml", &source);
        let elapsed = start.elapsed();
        assert!(result.is_ok(), "template analysis: {result:?}");
        assert!(
            elapsed.as_secs() < 5,
            "analysis of 40 000 elements too slow: {elapsed:?}"
        );
    }

    #[test]
    fn expansion_limited_to_one_million_nodes() {
        let source = chain_template(7, 10);
        let result = Template::parse("expansion.xml", &source);
        assert!(result.is_err(), "expansion must fail at one million nodes");
        let Err(error) = result else { return };
        assert!(
            contains_limit(&error, TemplateLimit::Expansion),
            "error received: {error:?}"
        );
    }

    #[test]
    fn macro_depth_limited_to_sixteen_calls() {
        let source = chain_template(18, 1);
        let error =
            Template::parse("profondeur.xml", &source).expect_err("the seventeenth call must fail");
        assert!(
            contains_limit(&error, TemplateLimit::Depth),
            "error received: {error:?}"
        );
        let expected_col = source
            .rfind("<?expand M16?>")
            .map(|offset| u32::try_from(offset + 1).unwrap_or(u32::MAX));
        let position = limit_position(&error, TemplateLimit::Depth)
            .expect("the depth limit keeps its position");
        assert_eq!((position.line, Some(position.column)), (1, expected_col));
    }

    #[test]
    fn parameter_macro_guard_spaces_between_quotes() {
        let source =
            format!("{ROOT}<?macro M x?><leaf>$x</leaf><?endmacro?><?expand M x='b c'?>{END}");
        let template = Template::parse("quotes.xml", &source).expect("quoted value accepted");
        let NodeTemplate::Element { children, .. } = &template.root else {
            panic!("expected root")
        };
        let NodeTemplate::Element { children, .. } = &children[0] else {
            panic!("expected expanded element")
        };
        let NodeTemplate::Text { segments, .. } = &children[0] else {
            panic!("expected expanded text")
        };
        assert_eq!(segments, &[ValueSegment::Static("b c".to_owned())]);
    }

    #[test]
    fn measure_template_analysis_eight_mib_release() {
        let mut source = generated_elements(240_000);
        if source.len() < MAX_SIZE {
            let padding = MAX_SIZE - source.len();
            source.insert_str(source.len() - END.len(), &" ".repeat(padding));
        }
        assert_eq!(source.len(), MAX_SIZE);
        let start = Instant::now();
        let result = Template::parse("limite.xml", &source);
        let elapsed = start.elapsed();
        assert!(result.is_ok(), "analysis of 8 MiB: {result:?}");
        println!(
            "analysis only, template of {} bytes: {:?}",
            source.len(),
            elapsed
        );
    }
}
fn parse_sequence(
    ts: &[Tok],
    idx: &mut usize,
    n: &str,
    s: &str,
    dependency_list: &mut Vec<String>,
    prefixes: &mut BTreeMap<String, (String, usize)>,
    mode: SequenceMode,
) -> Result<(Vec<NodeTemplate>, usize), TemplateError> {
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
                return Err(TemplateError::InstructionNotClosed {
                    position: pos(n, s, mode.opening.unwrap_or(*at)),
                    instruction: "if".into(),
                });
            }
            let (mut nodes, j) =
                parse_instruction_block(ts, *idx, n, s, dependency_list, prefixes, mode.depth)?;
            out.append(&mut nodes);
            *idx = j;
            let _ = args;
        } else {
            let mut nodes = build_nodes(
                &ts[*idx..*idx + 1],
                n,
                s,
                dependency_list,
                prefixes,
                mode.depth,
            )?;
            out.append(&mut nodes);
            *idx += 1;
        }
    }
    if let Some(at) = mode.opening {
        return Err(TemplateError::InstructionNotClosed {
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
    dependency_list: &mut Vec<String>,
) -> Result<ExpressionTemplate, TemplateError> {
    let t = a.trim();
    if !t.starts_with('{') || !t.ends_with('}') || t.len() < 3 {
        return Err(exprerr(
            n,
            s,
            at,
            a,
            "an expression between braces is expected",
        ));
    }
    if !is_single_braced(t) {
        return Err(exprerr(
            n,
            s,
            at,
            a,
            "a single expression between braces is expected",
        ));
    }
    let text = t[1..t.len() - 1].trim().to_owned();
    if text.is_empty() {
        return Err(exprerr(n, s, at, a, "empty expression"));
    }
    if !dependency_list.contains(&text) {
        dependency_list.push(text.clone());
    }
    let off = a.find('{').unwrap_or(0);
    Ok(ExpressionTemplate {
        text,
        position: pos(n, s, at + off),
    })
}
/// True when the opening brace at the start of `t` is closed by the very last
/// character (quotes are respected), so `{a} {b}` is not one expression.
fn is_single_braced(t: &str) -> bool {
    let (mut depth, mut quote) = (0i32, None);
    for (i, c) in t.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            continue;
        }
        match c {
            '\'' | '"' => quote = Some(c),
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return i + c.len_utf8() == t.len();
                }
            }
            _ => {}
        }
    }
    false
}
fn instruction_expr(
    a: &str,
    argument_at: usize,
    instruction_at: usize,
    n: &str,
    s: &str,
    dependency_list: &mut Vec<String>,
) -> Result<ExpressionTemplate, TemplateError> {
    let t = a.trim();
    if !t.starts_with('{') || !t.ends_with('}') || t.len() < 3 {
        return Err(exprerr(
            n,
            s,
            instruction_at,
            a,
            "an expression between braces is expected",
        ));
    }
    parse_expr_at(a, argument_at, n, s, dependency_list)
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
    dependency_list: &mut Vec<String>,
) -> Result<Option<super::TemplateAssignment>, TemplateError> {
    let a = a.trim();
    if a.is_empty() {
        return Ok(None);
    }
    let Some((name, value)) = a.split_once('=') else {
        return Err(exprerr(n, s, base, a, "assignment without ="));
    };
    let name = name.trim();
    let mut chars = name.chars();
    let valid_name = matches!(chars.next(), Some(c) if c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    if !valid_name {
        return Err(exprerr(n, s, base, a, "invalid variable name"));
    }
    Ok(Some(super::TemplateAssignment {
        name: name.into(),
        value: parse_value(
            value.trim(),
            base + a.find(value).unwrap_or(0),
            n,
            s,
            dependency_list,
        )?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ned_identity_qnames_are_resolved_to_their_xml_namespace() {
        let prefixes = BTreeMap::from([(
            "id".to_owned(),
            ("http://tail-f.com/ns/ned-id/x-nc-1.0".to_owned(), 0),
        )]);
        assert_eq!(
            normalize_ned_id_condition("id:x-nc-1.0 other:y", &prefixes, false),
            "http://tail-f.com/ns/ned-id/x-nc-1.0:x-nc-1.0 other:y"
        );
        assert_eq!(
            normalize_ned_id_condition("x-nc-.*", &prefixes, true),
            "x-nc-.*"
        );
    }

    #[test]
    fn package_template_loading_mode_is_applied_to_every_template() {
        let sources = [(
            "one",
            r#"<config-template xmlns="http://tail-f.com/ns/config/1.0"/>"#,
        )];
        let templates =
            Template::parse_package_with_loading_mode(&sources, TemplateLoadingMode::Relaxed)
                .expect("package templates parse");
        assert_eq!(templates.len(), 1);
        assert_eq!(templates[0].loading_mode(), TemplateLoadingMode::Relaxed);
    }

    // exigence: BRIEF-TEST-1, NSO-TEMPLATE-MACRO-07
    #[test]
    fn unicode_positions_and_line_breaks() {
        let source = "aé\r\nb";
        let p = pos("t.xml", source, 4);
        assert_eq!((p.line, p.column), (2, 1));
    }

    // exigence: NSO-TEMPLATE-VALEUR-02
    #[test]
    fn value_split_expression_and_static() {
        let source = "x{/a}y";
        let mut dependencies = Vec::new();
        let segments =
            parse_value(source, 0, "t.xml", source, &mut dependencies).expect("well-formed value");
        assert_eq!(segments.len(), 3);
        assert_eq!(dependencies, vec!["/a"]);
    }

    // exigence: BRIEF-TECH-4, NSO-TEMPLATE-VALEUR-02
    #[test]
    fn positions_after_entities_count_raw_source() {
        let source = "&lt;&gt;&amp;&quot;&apos;&#47;{/x}";
        let decoded = "<>&\"'/{/x}";
        let mut dependencies = Vec::new();
        let segments = parse_value(decoded, 0, "t.xml", source, &mut dependencies)
            .expect("valid XML references");
        assert_eq!(segments[0], ValueSegment::Static("<>&\"'/".into()));
        assert!(matches!(
            &segments[1],
            ValueSegment::Expression { text, position }
                if text == "/x" && (position.line, position.column) == (1, 31)
        ));
    }

    // exigence: NSO-TEMPLATE-BOUCLE-04
    #[test]
    fn clauses_for_do_not_separate_in_literals() {
        let clauses = split_for("i=0; {$i < 3 and /x = ';'}; i={$i+1}");
        assert_eq!(clauses.len(), 3);
    }

    // exigence: NSO-TEMPLATE-MACRO-05
    #[test]
    fn replacement_macro_guards_undeclared_variable() {
        let outcome = replace_param("$x {$DEVICE}", "x", "a");
        assert_eq!(outcome, "a {$DEVICE}");
    }

    // exigence: BRIEF-TECH-4
    #[test]
    fn reader_xml_refuses_doctype() {
        let error = validate_xml("t.xml", "<!DOCTYPE a><a/>");
        assert!(matches!(error, Err(TemplateError::XmlInvalid { .. })));
    }

    #[test]
    fn expand_macro_substitutes_parameters_simultaneously() {
        let src = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
          <?macro swap a b?><v xmlns="urn:t">{$a}-{$b}</v><?endmacro?>
          <devices><device><name>r1</name><config><?expand swap a="$b" b="lit"?></config></device></devices>
        </config-template>"#;
        let parsed = Template::parse("swap.xml", src);
        assert!(parsed.is_ok(), "macro swap should parse: {parsed:?}");
        if let Ok(tpl) = parsed {
            assert!(tpl.dependencies().iter().any(|d| d.contains("$b")));
        }
    }

    #[test]
    fn else_and_elif_rejected_inside_foreach_and_for() {
        let bad_foreach = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
          <devices><device><name>r1</name><config><?foreach {/x}?><?else?><?end?></config></device></devices>
        </config-template>"#;
        assert!(Template::parse("bad_foreach.xml", bad_foreach).is_err());

        let bad_for = r#"<config-template xmlns="http://tail-f.com/ns/config/1.0">
          <devices><device><name>r1</name><config><?for i=0; {$i < 2}; i={$i + 1}?><?elif {true()}?><?end?></config></device></devices>
        </config-template>"#;
        assert!(Template::parse("bad_for.xml", bad_for).is_err());
    }
}
