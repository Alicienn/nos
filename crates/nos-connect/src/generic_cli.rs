//! YAML declaration of a generic CLI adapter, with no Rust code to write (WP1101 section 9, WP1124).
//!
//! A declaration describes, in YAML: the prompts and the paging of the session, the mode commands
//! (enter/exit configuration, validate, commit, abort), the device error patterns, the volatile
//! lines to ignore for the fingerprint, the `show` commands with their parser (`regex_lines`,
//! `table` or `fsm`), and the configuration templates (create, modify, delete, inverse, ordering).
//!
//! Every expression comes from a file supplied by the user. It is therefore bounded in size and
//! evaluated by a small engine of our own that runs in linear time (a Thompson/Pike machine): there
//! is no backtracking, so no expression can make the evaluation explode.
//!
//! No secret appears in an error, a plan or a `Debug` output: the values of the sensitive leaves are
//! never echoed, and device lines quoted in an error are masked with the secret patterns.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use nos_data::diff::{ChangeKind, Difference};
use nos_data::path::{DataPath, Predicate, Step};
use nos_data::tree::{DataTree, NodeView};
use nos_yang::context::YangContext;
use nos_yang::schema::NodeKind;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::errors::ConnectionError;
use crate::plugin_cli::{CliSessionRules, RollbackCapabilities};

/// Maximum size of a declaration file, in bytes (2 MiB).
const MAX_YAML_BYTES: usize = 2 * 1024 * 1024;
/// Maximum number of rules of a declaration (show, config, errors, ignore, fsm rules).
const MAX_RULES: usize = 256;
/// Maximum length of a device line given to an expression, in characters.
const MAX_LINE_CHARS: usize = rx::MAX_INPUT_CHARS;
/// Maximum length of a device message kept in an error, in characters.
const MAX_ERROR_CHARS: usize = 200;
/// Plugin name used before the declaration name is known.
const GENERIC_NAME: &str = "generic-cli";

fn plugin_err(plugin: &str, message: impl Into<String>) -> ConnectionError {
    ConnectionError::PluginCliError {
        plugin: plugin.to_owned(),
        message: message.into(),
    }
}

// ---------------------------------------------------------------------------------------------
// Linear-time regular expression engine
// ---------------------------------------------------------------------------------------------

/// Small regular expression engine (Pike VM): linear time in the text, no backtracking.
///
/// Supported: literals, `.`, classes (`[a-z]`, `[^x]`, `\d \w \s` and their negations), anchors
/// `^ $`, `\b \B`, groups `( )`, `(?: )`, `(?P<name> )`, alternation, and the repetitions
/// `* + ? {n} {n,} {n,m}` (greedy, or lazy with a trailing `?`). Back references, look-around and
/// flags are refused.
mod rx {
    /// Maximum length of an expression, in characters.
    pub const MAX_PATTERN_CHARS: usize = 4096;
    /// Maximum length of an input text, in characters (longer texts never match).
    pub const MAX_INPUT_CHARS: usize = 16 * 1024;
    const MAX_PROGRAM: usize = 8000;
    const MAX_GROUPS: usize = 64;
    const MAX_DEPTH: usize = 48;
    const MAX_REPEAT: u32 = 500;
    const LAST_CHAR: u32 = 0x10_FFFF;

    const DIGIT: [(u32, u32); 1] = [(0x30, 0x39)];
    const WORD: [(u32, u32); 4] = [(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)];
    const SPACE: [(u32, u32); 2] = [(0x09, 0x0D), (0x20, 0x20)];

    #[derive(Debug, Clone)]
    struct Class {
        negated: bool,
        ranges: Vec<(u32, u32)>,
    }

    impl Class {
        fn matches(&self, c: char) -> bool {
            let value = c as u32;
            let hit = self
                .ranges
                .iter()
                .any(|&(lo, hi)| lo <= value && value <= hi);
            hit != self.negated
        }
    }

    #[derive(Debug, Clone)]
    enum Node {
        Literal(char),
        Any,
        Class(Class),
        LineStart,
        LineEnd,
        WordBoundary,
        NotWordBoundary,
        Group(Box<Node>, Option<usize>),
        Concat(Vec<Node>),
        Alternate(Vec<Node>),
        Repeat {
            node: Box<Node>,
            min: u32,
            max: Option<u32>,
            greedy: bool,
        },
    }

    enum Escape {
        Single(char),
        Set(Vec<(u32, u32)>),
        Node(Node),
    }

    fn complement(ranges: &[(u32, u32)]) -> Vec<(u32, u32)> {
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable();
        let mut out = Vec::new();
        let mut next = 0u32;
        for (lo, hi) in sorted {
            if lo > next {
                out.push((next, lo - 1));
            }
            next = next.max(hi.saturating_add(1));
        }
        if next <= LAST_CHAR {
            out.push((next, LAST_CHAR));
        }
        out
    }

    struct Parser {
        chars: Vec<char>,
        pos: usize,
        groups: usize,
        names: Vec<(String, usize)>,
        depth: usize,
    }

    impl Parser {
        fn peek(&self) -> Option<char> {
            self.chars.get(self.pos).copied()
        }

        fn next(&mut self) -> Option<char> {
            let c = self.peek();
            if c.is_some() {
                self.pos += 1;
            }
            c
        }

        fn alternation(&mut self) -> Result<Node, String> {
            self.depth += 1;
            if self.depth > MAX_DEPTH {
                return Err("expression nested too deeply".to_owned());
            }
            let mut branches = vec![self.concat()?];
            while self.peek() == Some('|') {
                self.pos += 1;
                branches.push(self.concat()?);
            }
            self.depth -= 1;
            if branches.len() == 1
                && let Some(only) = branches.pop()
            {
                return Ok(only);
            }
            Ok(Node::Alternate(branches))
        }

        fn concat(&mut self) -> Result<Node, String> {
            let mut items = Vec::new();
            while let Some(c) = self.peek() {
                if c == '|' || c == ')' {
                    break;
                }
                let atom = self.atom()?;
                items.push(self.quantified(atom)?);
            }
            Ok(Node::Concat(items))
        }

        fn quantified(&mut self, atom: Node) -> Result<Node, String> {
            let (min, max) = match self.peek() {
                Some('*') => (0, None),
                Some('+') => (1, None),
                Some('?') => (0, Some(1)),
                Some('{') => {
                    let counted = self.counted()?;
                    return self.finish_repeat(atom, counted);
                }
                _ => return Ok(atom),
            };
            self.pos += 1;
            self.finish_repeat(atom, (min, max))
        }

        fn finish_repeat(
            &mut self,
            atom: Node,
            (min, max): (u32, Option<u32>),
        ) -> Result<Node, String> {
            if max.is_some_and(|m| m < min) {
                return Err("invalid repetition: maximum below minimum".to_owned());
            }
            let greedy = if self.peek() == Some('?') {
                self.pos += 1;
                false
            } else {
                true
            };
            if matches!(self.peek(), Some('*' | '+' | '?' | '{')) {
                return Err("repetition of a repetition".to_owned());
            }
            Ok(Node::Repeat {
                node: Box::new(atom),
                min,
                max,
                greedy,
            })
        }

        fn counted(&mut self) -> Result<(u32, Option<u32>), String> {
            self.pos += 1;
            let min = self.number()?;
            let max = if self.peek() == Some(',') {
                self.pos += 1;
                if self.peek() == Some('}') {
                    None
                } else {
                    Some(self.number()?)
                }
            } else {
                Some(min)
            };
            if self.next() != Some('}') {
                return Err("invalid counted repetition".to_owned());
            }
            Ok((min, max))
        }

        fn number(&mut self) -> Result<u32, String> {
            let mut digits = String::new();
            while let Some(c) = self.peek() {
                if c.is_ascii_digit() && digits.len() < 6 {
                    digits.push(c);
                    self.pos += 1;
                } else {
                    break;
                }
            }
            let value: u32 = digits
                .parse()
                .map_err(|_| "invalid counted repetition".to_owned())?;
            if value > MAX_REPEAT {
                return Err(format!("repetition count above {MAX_REPEAT}"));
            }
            Ok(value)
        }

        fn atom(&mut self) -> Result<Node, String> {
            let Some(c) = self.next() else {
                return Err("unexpected end of expression".to_owned());
            };
            match c {
                '(' => self.group(),
                '[' => self.class(),
                '.' => Ok(Node::Any),
                '^' => Ok(Node::LineStart),
                '$' => Ok(Node::LineEnd),
                '*' | '+' | '?' => Err("nothing to repeat".to_owned()),
                '\\' => match self.escape(true)? {
                    Escape::Single(ch) => Ok(Node::Literal(ch)),
                    Escape::Set(ranges) => Ok(Node::Class(Class {
                        negated: false,
                        ranges,
                    })),
                    Escape::Node(node) => Ok(node),
                },
                other => Ok(Node::Literal(other)),
            }
        }

        fn escape(&mut self, allow_assertions: bool) -> Result<Escape, String> {
            let Some(e) = self.next() else {
                return Err("dangling backslash".to_owned());
            };
            Ok(match e {
                'd' => Escape::Set(DIGIT.to_vec()),
                'D' => Escape::Set(complement(&DIGIT)),
                'w' => Escape::Set(WORD.to_vec()),
                'W' => Escape::Set(complement(&WORD)),
                's' => Escape::Set(SPACE.to_vec()),
                'S' => Escape::Set(complement(&SPACE)),
                'n' => Escape::Single('\n'),
                't' => Escape::Single('\t'),
                'r' => Escape::Single('\r'),
                'b' if allow_assertions => Escape::Node(Node::WordBoundary),
                'B' if allow_assertions => Escape::Node(Node::NotWordBoundary),
                other if other.is_ascii_alphanumeric() => {
                    return Err(format!("unsupported escape `\\{other}`"));
                }
                other => Escape::Single(other),
            })
        }

        fn group_name(&mut self) -> Result<String, String> {
            let mut name = String::new();
            loop {
                match self.next() {
                    Some('>') => break,
                    Some(c) if c.is_ascii_alphanumeric() || c == '_' => name.push(c),
                    _ => return Err("invalid group name".to_owned()),
                }
            }
            if name.is_empty() || name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return Err("invalid group name".to_owned());
            }
            Ok(name)
        }

        fn group(&mut self) -> Result<Node, String> {
            let mut capture = true;
            let mut name = None;
            if self.peek() == Some('?') {
                self.pos += 1;
                match self.next() {
                    Some(':') => capture = false,
                    Some('P') => {
                        if self.next() != Some('<') {
                            return Err("unsupported group syntax".to_owned());
                        }
                        name = Some(self.group_name()?);
                    }
                    Some('<') if !matches!(self.peek(), Some('=' | '!')) => {
                        name = Some(self.group_name()?);
                    }
                    _ => return Err("unsupported group syntax (flags, look-around)".to_owned()),
                }
            }
            let index = if capture {
                self.groups += 1;
                if self.groups > MAX_GROUPS {
                    return Err(format!("more than {MAX_GROUPS} groups"));
                }
                if let Some(n) = name {
                    self.names.push((n, self.groups));
                }
                Some(self.groups)
            } else {
                None
            };
            let inner = self.alternation()?;
            if self.next() != Some(')') {
                return Err("unclosed group".to_owned());
            }
            Ok(Node::Group(Box::new(inner), index))
        }

        fn class(&mut self) -> Result<Node, String> {
            let mut negated = false;
            if self.peek() == Some('^') {
                negated = true;
                self.pos += 1;
            }
            let mut ranges: Vec<(u32, u32)> = Vec::new();
            let mut first = true;
            loop {
                let Some(c) = self.next() else {
                    return Err("unclosed character class".to_owned());
                };
                if c == ']' && !first {
                    break;
                }
                first = false;
                let lo = match c {
                    '[' if self.peek() == Some(':') => {
                        return Err("POSIX classes are not supported".to_owned());
                    }
                    '\\' => match self.escape(false)? {
                        Escape::Single(ch) => ch as u32,
                        Escape::Set(set) => {
                            ranges.extend(set);
                            continue;
                        }
                        Escape::Node(_) => return Err("invalid escape in class".to_owned()),
                    },
                    other => other as u32,
                };
                let is_range = self.peek() == Some('-')
                    && self.chars.get(self.pos + 1).is_some_and(|n| *n != ']');
                if is_range {
                    self.pos += 1;
                    let Some(hc) = self.next() else {
                        return Err("unclosed character class".to_owned());
                    };
                    let hi = if hc == '\\' {
                        match self.escape(false)? {
                            Escape::Single(ch) => ch as u32,
                            _ => return Err("invalid range in class".to_owned()),
                        }
                    } else {
                        hc as u32
                    };
                    if hi < lo {
                        return Err("invalid range in class".to_owned());
                    }
                    ranges.push((lo, hi));
                } else {
                    ranges.push((lo, lo));
                }
            }
            Ok(Node::Class(Class { negated, ranges }))
        }
    }

    #[derive(Debug, Clone)]
    enum Inst {
        Literal(char),
        Any,
        Class(Class),
        Split(usize, usize),
        Jump(usize),
        Save(usize),
        LineStart,
        LineEnd,
        WordBoundary,
        NotWordBoundary,
        Match,
    }

    struct Compiler {
        prog: Vec<Inst>,
    }

    impl Compiler {
        fn emit(&mut self, inst: Inst) -> Result<usize, String> {
            if self.prog.len() >= MAX_PROGRAM {
                return Err("expression too large once expanded".to_owned());
            }
            self.prog.push(inst);
            Ok(self.prog.len() - 1)
        }

        fn patch(&mut self, at: usize, inst: Inst) {
            if let Some(slot) = self.prog.get_mut(at) {
                *slot = inst;
            }
        }

        fn node(&mut self, node: &Node) -> Result<(), String> {
            match node {
                Node::Literal(c) => {
                    self.emit(Inst::Literal(*c))?;
                }
                Node::Any => {
                    self.emit(Inst::Any)?;
                }
                Node::Class(class) => {
                    self.emit(Inst::Class(class.clone()))?;
                }
                Node::LineStart => {
                    self.emit(Inst::LineStart)?;
                }
                Node::LineEnd => {
                    self.emit(Inst::LineEnd)?;
                }
                Node::WordBoundary => {
                    self.emit(Inst::WordBoundary)?;
                }
                Node::NotWordBoundary => {
                    self.emit(Inst::NotWordBoundary)?;
                }
                Node::Group(inner, index) => match index {
                    Some(i) => {
                        self.emit(Inst::Save(2 * i))?;
                        self.node(inner)?;
                        self.emit(Inst::Save(2 * i + 1))?;
                    }
                    None => self.node(inner)?,
                },
                Node::Concat(items) => {
                    for item in items {
                        self.node(item)?;
                    }
                }
                Node::Alternate(branches) => {
                    let mut jumps = Vec::new();
                    let last = branches.len().saturating_sub(1);
                    for (i, branch) in branches.iter().enumerate() {
                        if i < last {
                            let split = self.emit(Inst::Split(0, 0))?;
                            let start = self.prog.len();
                            self.node(branch)?;
                            jumps.push(self.emit(Inst::Jump(0))?);
                            let next = self.prog.len();
                            self.patch(split, Inst::Split(start, next));
                        } else {
                            self.node(branch)?;
                        }
                    }
                    let end = self.prog.len();
                    for jump in jumps {
                        self.patch(jump, Inst::Jump(end));
                    }
                }
                Node::Repeat {
                    node,
                    min,
                    max,
                    greedy,
                } => self.repeat(node, *min, *max, *greedy)?,
            }
            Ok(())
        }

        fn split(greedy: bool, body: usize, exit: usize) -> Inst {
            if greedy {
                Inst::Split(body, exit)
            } else {
                Inst::Split(exit, body)
            }
        }

        fn repeat(
            &mut self,
            node: &Node,
            min: u32,
            max: Option<u32>,
            greedy: bool,
        ) -> Result<(), String> {
            for _ in 0..min {
                self.node(node)?;
            }
            match max {
                None => {
                    let split = self.emit(Inst::Split(0, 0))?;
                    let body = self.prog.len();
                    self.node(node)?;
                    self.emit(Inst::Jump(split))?;
                    let exit = self.prog.len();
                    self.patch(split, Self::split(greedy, body, exit));
                }
                Some(max) => {
                    let mut splits = Vec::new();
                    for _ in min..max {
                        let split = self.emit(Inst::Split(0, 0))?;
                        splits.push((split, self.prog.len()));
                        self.node(node)?;
                    }
                    let exit = self.prog.len();
                    for (split, body) in splits {
                        self.patch(split, Self::split(greedy, body, exit));
                    }
                }
            }
            Ok(())
        }
    }

    enum Frame {
        Explore(usize),
        Restore(usize, Option<usize>),
    }

    struct Threads {
        mark: Vec<usize>,
        generation: usize,
        dense: Vec<usize>,
        caps: Vec<Option<usize>>,
    }

    impl Threads {
        fn new(size: usize) -> Threads {
            Threads {
                mark: vec![0; size],
                generation: 1,
                dense: Vec::new(),
                caps: Vec::new(),
            }
        }

        fn clear(&mut self) {
            self.generation += 1;
            self.dense.clear();
            self.caps.clear();
        }
    }

    fn is_word(c: char) -> bool {
        c.is_ascii_alphanumeric() || c == '_'
    }

    fn at_boundary(text: &[char], pos: usize) -> bool {
        let before = pos > 0 && text.get(pos - 1).copied().is_some_and(is_word);
        let after = text.get(pos).copied().is_some_and(is_word);
        before != after
    }

    /// Compiled regular expression.
    #[derive(Debug, Clone)]
    pub struct Regex {
        prog: Vec<Inst>,
        groups: usize,
        names: Vec<(String, usize)>,
    }

    /// Texts captured by one match.
    #[derive(Debug, Clone)]
    pub struct Captures {
        groups: Vec<Option<String>>,
        names: Vec<(String, usize)>,
    }

    impl Captures {
        /// Text of the first participating group with this name.
        pub fn named(&self, name: &str) -> Option<&str> {
            self.names
                .iter()
                .filter(|(n, _)| n == name)
                .find_map(|(_, i)| self.groups.get(*i).and_then(|g| g.as_deref()))
        }

        /// Text of the first participating capture group (the whole match excluded).
        pub fn first_group(&self) -> Option<&str> {
            self.groups
                .iter()
                .skip(1)
                .flatten()
                .next()
                .map(String::as_str)
        }
    }

    impl Regex {
        /// Compiles an expression, or explains why it is refused.
        pub fn new(pattern: &str) -> Result<Regex, String> {
            let chars: Vec<char> = pattern.chars().collect();
            if chars.len() > MAX_PATTERN_CHARS {
                return Err(format!(
                    "expression too long ({} characters, limit {MAX_PATTERN_CHARS})",
                    chars.len()
                ));
            }
            let mut parser = Parser {
                chars,
                pos: 0,
                groups: 0,
                names: Vec::new(),
                depth: 0,
            };
            let ast = parser.alternation()?;
            if parser.pos < parser.chars.len() {
                return Err("unmatched `)`".to_owned());
            }
            let mut compiler = Compiler { prog: Vec::new() };
            compiler.emit(Inst::Save(0))?;
            compiler.node(&ast)?;
            compiler.emit(Inst::Save(1))?;
            compiler.emit(Inst::Match)?;
            Ok(Regex {
                prog: compiler.prog,
                groups: parser.groups,
                names: parser.names,
            })
        }

        /// Number of capture groups.
        pub fn group_count(&self) -> usize {
            self.groups
        }

        /// Names of the named groups, in order, without duplicates.
        pub fn group_names(&self) -> Vec<&str> {
            let mut out: Vec<&str> = Vec::new();
            for (name, _) in &self.names {
                if !out.contains(&name.as_str()) {
                    out.push(name.as_str());
                }
            }
            out
        }

        /// `true` if the expression matches somewhere in `text`.
        pub fn is_match(&self, text: &str) -> bool {
            self.captures(text).is_some()
        }

        /// Leftmost match of the expression in `text` (search, not full match).
        pub fn captures(&self, text: &str) -> Option<Captures> {
            let chars: Vec<char> = text.chars().take(MAX_INPUT_CHARS + 1).collect();
            if chars.len() > MAX_INPUT_CHARS {
                return None;
            }
            let slots = self.run(&chars)?;
            let groups = (0..=self.groups)
                .map(|g| {
                    let start = slots.get(2 * g).copied().flatten()?;
                    let end = slots.get(2 * g + 1).copied().flatten()?;
                    let part = chars.get(start..end)?;
                    Some(part.iter().collect::<String>())
                })
                .collect();
            Some(Captures {
                groups,
                names: self.names.clone(),
            })
        }

        fn run(&self, text: &[char]) -> Option<Vec<Option<usize>>> {
            let size = self.prog.len();
            let nslots = 2 * (self.groups + 1);
            let mut current = Threads::new(size);
            let mut next = Threads::new(size);
            let mut stack: Vec<Frame> = Vec::new();
            let mut slots: Vec<Option<usize>> = vec![None; nslots];
            let mut matched: Option<Vec<Option<usize>>> = None;
            for pos in 0..=text.len() {
                if matched.is_none() {
                    slots.iter_mut().for_each(|s| *s = None);
                    self.add(&mut current, &mut stack, &mut slots, 0, text, pos);
                }
                if current.dense.is_empty() {
                    if matched.is_some() {
                        break;
                    }
                    current.clear();
                    continue;
                }
                let c = text.get(pos).copied();
                next.clear();
                for (i, &pc) in current.dense.iter().enumerate() {
                    let Some(caps) = current.caps.get(i * nslots..(i + 1) * nslots) else {
                        break;
                    };
                    let advance = match self.prog.get(pc) {
                        Some(Inst::Match) => {
                            matched = Some(caps.to_vec());
                            break;
                        }
                        Some(Inst::Literal(x)) => c == Some(*x),
                        Some(Inst::Any) => c.is_some_and(|ch| ch != '\n'),
                        Some(Inst::Class(class)) => c.is_some_and(|ch| class.matches(ch)),
                        _ => false,
                    };
                    if advance {
                        slots.copy_from_slice(caps);
                        self.add(&mut next, &mut stack, &mut slots, pc + 1, text, pos + 1);
                    }
                }
                std::mem::swap(&mut current, &mut next);
            }
            matched
        }

        fn add(
            &self,
            list: &mut Threads,
            stack: &mut Vec<Frame>,
            slots: &mut [Option<usize>],
            start: usize,
            text: &[char],
            pos: usize,
        ) {
            stack.push(Frame::Explore(start));
            while let Some(frame) = stack.pop() {
                let mut pc = match frame {
                    Frame::Restore(slot, old) => {
                        if let Some(s) = slots.get_mut(slot) {
                            *s = old;
                        }
                        continue;
                    }
                    Frame::Explore(pc) => pc,
                };
                loop {
                    match list.mark.get_mut(pc) {
                        Some(mark) if *mark != list.generation => *mark = list.generation,
                        _ => break,
                    }
                    let Some(inst) = self.prog.get(pc) else {
                        break;
                    };
                    match inst {
                        Inst::Jump(target) => pc = *target,
                        Inst::Split(first, second) => {
                            stack.push(Frame::Explore(*second));
                            pc = *first;
                        }
                        Inst::Save(slot) => {
                            if let Some(s) = slots.get_mut(*slot) {
                                stack.push(Frame::Restore(*slot, *s));
                                *s = Some(pos);
                            }
                            pc += 1;
                        }
                        Inst::LineStart if pos == 0 => pc += 1,
                        Inst::LineEnd if pos == text.len() => pc += 1,
                        Inst::WordBoundary if at_boundary(text, pos) => pc += 1,
                        Inst::NotWordBoundary if !at_boundary(text, pos) => pc += 1,
                        Inst::LineStart
                        | Inst::LineEnd
                        | Inst::WordBoundary
                        | Inst::NotWordBoundary => break,
                        Inst::Literal(_) | Inst::Any | Inst::Class(_) | Inst::Match => {
                            list.dense.push(pc);
                            list.caps.extend_from_slice(slots);
                            break;
                        }
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Raw YAML structures (unknown keys are refused, the key is named in the error)
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeclaration {
    name: String,
    prompts: RawPrompts,
    #[serde(default)]
    paging: Option<RawPaging>,
    #[serde(default)]
    modes: RawModes,
    #[serde(default)]
    errors: Vec<String>,
    #[serde(default)]
    ignore: Vec<String>,
    #[serde(default)]
    show: Vec<RawShow>,
    #[serde(default)]
    config: Vec<RawConfig>,
    #[serde(default)]
    leaves: BTreeMap<String, RawLeaf>,
    #[serde(default)]
    command_timeout_ms: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPrompts {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    privileged: Option<String>,
    #[serde(default)]
    config: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPaging {
    prompt: String,
    #[serde(default = "default_send")]
    send: String,
}

fn default_send() -> String {
    " ".to_owned()
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawModes {
    #[serde(default)]
    enter_config: Vec<String>,
    #[serde(default)]
    exit_config: Vec<String>,
    #[serde(default)]
    validate: Vec<String>,
    #[serde(default)]
    commit: Vec<String>,
    #[serde(default)]
    abort: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawShow {
    path: String,
    command: String,
    parser: RawParser,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawParser {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    leaf: Option<String>,
    #[serde(default)]
    columns: Option<BTreeMap<String, String>>,
    #[serde(default)]
    template: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    path: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    create: Vec<String>,
    #[serde(default)]
    modify: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    delete: Vec<String>,
    #[serde(default)]
    inverse: Option<RawInverse>,
    #[serde(default)]
    depends_on: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInverse {
    #[serde(default)]
    create: Vec<String>,
    #[serde(default)]
    delete: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLeaf {
    #[serde(default)]
    sensitive: bool,
}

// ---------------------------------------------------------------------------------------------
// Compiled declaration
// ---------------------------------------------------------------------------------------------

/// One extracted row: leaf name to text.
type Row = BTreeMap<String, String>;

#[derive(Debug, Clone)]
enum Piece {
    Text(String),
    Var(String),
}

type Template = Vec<Piece>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineAction {
    Next,
    Continue,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecordAction {
    NoRecord,
    Record,
    Clear,
    Clearall,
}

#[derive(Debug, Clone)]
struct FsmValue {
    name: String,
    leaf: String,
    required: bool,
    filldown: bool,
}

#[derive(Debug, Clone)]
struct FsmRule {
    regex: rx::Regex,
    line_action: LineAction,
    record: RecordAction,
    next_state: Option<usize>,
}

#[derive(Debug, Clone)]
struct Fsm {
    values: Vec<FsmValue>,
    states: Vec<Vec<FsmRule>>,
    start: usize,
    has_eof: bool,
}

#[derive(Debug, Clone)]
enum Parser {
    RegexLines {
        regex: rx::Regex,
        leaf: Option<String>,
    },
    Table {
        columns: Vec<(String, String)>,
    },
    Fsm(Fsm),
}

#[derive(Debug, Clone)]
struct ShowRule {
    index: usize,
    shape: String,
    path: DataPath,
    command: String,
    parser: Parser,
}

#[derive(Debug, Clone)]
struct ConfigRule {
    shape: String,
    rank: usize,
    create: Vec<Template>,
    modify: BTreeMap<String, Vec<Template>>,
    delete: Vec<Template>,
    inverse_create: Option<Vec<Template>>,
    inverse_delete: Option<Vec<Template>>,
}

#[derive(Debug, Clone)]
struct Compiled {
    show: Vec<ShowRule>,
    config: Vec<ConfigRule>,
    errors: Vec<rx::Regex>,
    ignore: Vec<rx::Regex>,
}

/// Confirmation / rollback mode declared by a YAML CLI profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CliRollbackDeclaration {
    /// The device has a native commit/abort.
    NativeCommit,
    /// The device accepts inverse commands computed from the difference.
    InverseCommands,
    /// No rollback available.
    #[default]
    NoneValue,
}

impl From<CliRollbackDeclaration> for RollbackCapabilities {
    fn from(value: CliRollbackDeclaration) -> Self {
        match value {
            CliRollbackDeclaration::NativeCommit => RollbackCapabilities::NativeCommit,
            CliRollbackDeclaration::InverseCommands => RollbackCapabilities::InverseCommands,
            CliRollbackDeclaration::NoneValue => RollbackCapabilities::NoneValue,
        }
    }
}

/// Complete declaration loaded from a generic CLI adapter YAML file.
#[derive(Debug, Clone)]
pub struct CliDeclaration {
    /// Unique name of the CLI adapter (`[a-z0-9_-]{1,64}`).
    pub name: String,
    /// Optional pagination prompt (`--More--`).
    pub pagination_prompt: Option<String>,
    /// String sent to advance one page (`" "` by default).
    pub pagination_response: Option<String>,
    /// Maximum timeout per command in milliseconds (bounded by the core).
    pub command_timeout_ms: Option<u64>,
    /// Rollback mode.
    pub rollback: CliRollbackDeclaration,
    /// Lines entering configuration mode (`configure terminal`).
    pub enter_config: Vec<String>,
    /// Native validation lines: the `validate` lines, then the `commit` lines.
    pub commit_lines: Vec<String>,
    /// Native abandon lines (`abort` / `discard`).
    pub abort_lines: Vec<String>,
    /// Lines leaving configuration mode (`end`).
    pub exit_config: Vec<String>,
    /// Keywords preceding the value of a sensitive leaf, to mask in logs and errors.
    pub secret_patterns: Vec<String>,
    prompt: String,
    inner: Arc<Compiled>,
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn compile_rx(label: &str, pattern: &str) -> Result<rx::Regex, String> {
    rx::Regex::new(pattern).map_err(|reason| format!("{label}: {reason}"))
}

fn forbidden_char(c: char) -> bool {
    c.is_control() || c == '\u{2028}' || c == '\u{2029}'
}

fn check_line(label: &str, line: &str) -> Result<(), String> {
    if line.chars().any(forbidden_char) {
        return Err(format!(
            "{label}: a line must not contain a control character"
        ));
    }
    Ok(())
}

fn check_lines(label: &str, lines: &[String]) -> Result<(), String> {
    for (i, line) in lines.iter().enumerate() {
        check_line(&format!("{label}[{i}]"), line)?;
    }
    Ok(())
}

fn shape_of(steps: &[Step]) -> String {
    steps
        .iter()
        .map(|s| format!("{}:{}", s.module.as_deref().unwrap_or(""), s.name))
        .collect::<Vec<_>>()
        .join("/")
}

fn schema_path_of(steps: &[Step]) -> String {
    let mut out = String::new();
    let mut previous: Option<&str> = None;
    for step in steps {
        out.push('/');
        let module = step.module.as_deref();
        if module != previous
            && let Some(m) = module
        {
            out.push_str(m);
            out.push(':');
        }
        out.push_str(&step.name);
        previous = module;
    }
    out
}

/// Parses a rule path (no predicate allowed) and returns it with its shape.
fn parse_rule_path(label: &str, text: &str) -> Result<(DataPath, String), String> {
    let path = DataPath::parse(text).map_err(|_| format!("{label}: invalid path"))?;
    if path
        .steps()
        .iter()
        .any(|s| s.predicate != Predicate::NoneValue)
    {
        return Err(format!("{label}: the path must not contain a predicate"));
    }
    let shape = shape_of(path.steps());
    Ok((path, shape))
}

fn parse_template(label: &str, line: &str) -> Result<Template, String> {
    let mut pieces = Vec::new();
    let mut text = String::new();
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                text.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                text.push('}');
            }
            '{' => {
                let mut name = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(n)
                            if n.is_ascii_alphanumeric() || n == '_' || n == '-' || n == '.' =>
                        {
                            name.push(n);
                        }
                        _ => return Err(format!("{label}: malformed placeholder")),
                    }
                }
                if name.is_empty() {
                    return Err(format!("{label}: empty placeholder"));
                }
                if !text.is_empty() {
                    pieces.push(Piece::Text(std::mem::take(&mut text)));
                }
                pieces.push(Piece::Var(name));
            }
            '}' => return Err(format!("{label}: unbalanced closing brace (double it)")),
            other => text.push(other),
        }
    }
    if !text.is_empty() {
        pieces.push(Piece::Text(text));
    }
    Ok(pieces)
}

fn parse_templates(label: &str, lines: &[String]) -> Result<Vec<Template>, String> {
    lines
        .iter()
        .enumerate()
        .map(|(i, line)| {
            let item = format!("{label}[{i}]");
            check_line(&item, line)?;
            parse_template(&item, line)
        })
        .collect()
}

/// Literal end marker of a prompt expression (`^\S+#\s?$` gives `#`).
fn prompt_marker(pattern: &str) -> String {
    let mut s = pattern;
    loop {
        let mut changed = false;
        for suffix in ["$", "\\s?", "\\s*", "\\s+", " ?", " *"] {
            if let Some(rest) = s.strip_suffix(suffix) {
                s = rest;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    let mut chars = s.chars().rev();
    match (chars.next(), chars.next()) {
        (Some(last), before)
            if before != Some('\\')
                && !matches!(
                    last,
                    '\\' | '^' | '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|'
                ) =>
        {
            last.to_string()
        }
        _ => pattern.to_owned(),
    }
}

fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim_start();
    match text.split_once(char::is_whitespace) {
        Some((word, rest)) => (word, rest.trim_start()),
        None => (text, ""),
    }
}

/// Parses `Value [Required,Filldown] NAME (regex)`; returns the value and its inner expression.
fn parse_fsm_value(rest: &str) -> Result<(FsmValue, String), String> {
    let (first, remainder) = split_word(rest);
    let (options, name, regex) = if remainder.starts_with('(') {
        ("", first, remainder)
    } else {
        let (name, regex) = split_word(remainder);
        (first, name, regex)
    };
    let mut required = false;
    let mut filldown = false;
    for option in options.split(',').filter(|o| !o.is_empty()) {
        match option {
            "Required" => required = true,
            "Filldown" => filldown = true,
            other => return Err(format!("Value option `{other}` is not supported")),
        }
    }
    let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if !valid {
        return Err("invalid Value name".to_owned());
    }
    let Some(inner) = regex.strip_prefix('(').and_then(|r| r.strip_suffix(')')) else {
        return Err(format!(
            "Value {name}: the expression must be in parentheses"
        ));
    };
    Ok((
        FsmValue {
            name: name.to_owned(),
            leaf: name.to_lowercase().replace('_', "-"),
            required,
            filldown,
        },
        inner.to_owned(),
    ))
}

fn expand_fsm_pattern(pattern: &str, values: &[(FsmValue, String)]) -> Result<String, String> {
    let mut out = String::new();
    let mut chars = pattern.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                out.push(c);
                if let Some(escaped) = chars.next() {
                    out.push(escaped);
                }
            }
            '$' => match chars.peek() {
                Some('$') => {
                    chars.next();
                    out.push('$');
                }
                Some('{') => {
                    chars.next();
                    let mut name = String::new();
                    loop {
                        match chars.next() {
                            Some('}') => break,
                            Some(n) => name.push(n),
                            None => return Err("unclosed `${`".to_owned()),
                        }
                    }
                    let Some((value, regex)) = values.iter().find(|(v, _)| v.name == name) else {
                        return Err(format!("unknown Value `{name}`"));
                    };
                    out.push_str(&format!("(?P<{}>{regex})", value.name));
                }
                _ => out.push('$'),
            },
            other => out.push(other),
        }
    }
    Ok(out)
}

fn record_action(word: &str) -> Option<RecordAction> {
    match word {
        "Record" => Some(RecordAction::Record),
        "NoRecord" => Some(RecordAction::NoRecord),
        "Clear" => Some(RecordAction::Clear),
        "Clearall" => Some(RecordAction::Clearall),
        _ => None,
    }
}

fn line_action(word: &str) -> Option<LineAction> {
    match word {
        "Next" => Some(LineAction::Next),
        "Continue" => Some(LineAction::Continue),
        "Error" => Some(LineAction::Error),
        _ => None,
    }
}

/// Parses `Next.Record`, `Continue`, `Record`... into the pair of actions.
fn action_pair(word: &str) -> Option<(LineAction, RecordAction)> {
    if let Some((line, record)) = word.split_once('.') {
        return Some((line_action(line)?, record_action(record)?));
    }
    if let Some(line) = line_action(word) {
        return Some((line, RecordAction::NoRecord));
    }
    record_action(word).map(|record| (LineAction::Next, record))
}

fn parse_fsm_rule(
    text: &str,
    values: &[(FsmValue, String)],
    state_names: &[String],
) -> Result<FsmRule, String> {
    let (pattern, action) = match text.rfind(" -> ") {
        Some(i) => (text.get(..i).unwrap_or(text), text.get(i + 4..)),
        None => (text, None),
    };
    if !pattern.starts_with('^') {
        return Err("a rule must start with `^`".to_owned());
    }
    let regex = rx::Regex::new(&expand_fsm_pattern(pattern, values)?)?;
    let mut line = LineAction::Next;
    let mut record = RecordAction::NoRecord;
    let mut next_state = None;
    if let Some(action) = action {
        let words: Vec<&str> = action.split_whitespace().collect();
        let state_word = match words.as_slice() {
            [one] => match action_pair(one) {
                Some((l, r)) => {
                    line = l;
                    record = r;
                    None
                }
                None => Some(*one),
            },
            [first, state] => {
                let Some((l, r)) = action_pair(first) else {
                    return Err(format!("unknown action `{first}`"));
                };
                line = l;
                record = r;
                Some(*state)
            }
            _ => return Err("malformed rule action".to_owned()),
        };
        if let Some(state) = state_word {
            let Some(index) = state_names.iter().position(|n| n == state) else {
                return Err(format!("unknown state `{state}`"));
            };
            next_state = Some(index);
        }
    }
    if line == LineAction::Continue && next_state.is_some() {
        return Err("a Continue rule cannot change state".to_owned());
    }
    Ok(FsmRule {
        regex,
        line_action: line,
        record,
        next_state,
    })
}

fn parse_fsm(template: &str) -> Result<(Fsm, usize), String> {
    let mut values: Vec<(FsmValue, String)> = Vec::new();
    let mut states: Vec<(String, Vec<String>)> = Vec::new();
    for line in template.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if line.starts_with(char::is_whitespace) {
            match states.last_mut() {
                Some((_, rules)) => rules.push(trimmed.to_owned()),
                None => return Err("a rule appears before any state".to_owned()),
            }
        } else if let Some(rest) = trimmed.strip_prefix("Value ") {
            if !states.is_empty() {
                return Err("a Value is declared after a state".to_owned());
            }
            let (value, regex) = parse_fsm_value(rest)?;
            if values.iter().any(|(v, _)| v.name == value.name) {
                return Err(format!("Value {} is declared twice", value.name));
            }
            values.push((value, regex));
        } else {
            let valid = trimmed
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !valid || states.iter().any(|(n, _)| n == trimmed) {
                return Err("invalid or duplicate state name".to_owned());
            }
            states.push((trimmed.to_owned(), Vec::new()));
        }
    }
    let names: Vec<String> = states.iter().map(|(n, _)| n.clone()).collect();
    let Some(start) = names.iter().position(|n| n == "Start") else {
        return Err("the template has no `Start` state".to_owned());
    };
    let mut rule_count = 0;
    let mut compiled = Vec::new();
    for (name, rules) in &states {
        let mut list = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            list.push(
                parse_fsm_rule(rule, &values, &names)
                    .map_err(|e| format!("state {name}, rule {i}: {e}"))?,
            );
            rule_count += 1;
        }
        compiled.push(list);
    }
    Ok((
        Fsm {
            values: values.into_iter().map(|(v, _)| v).collect(),
            states: compiled,
            start,
            has_eof: names.iter().any(|n| n == "EOF"),
        },
        rule_count,
    ))
}

fn fsm_emit(fsm: &Fsm, values: &[String]) -> Option<Row> {
    let mut row = Row::new();
    for (def, value) in fsm.values.iter().zip(values) {
        if def.required && value.is_empty() {
            return None;
        }
        if !value.is_empty() {
            row.insert(def.leaf.clone(), value.clone());
        }
    }
    if row.is_empty() { None } else { Some(row) }
}

fn fsm_clear(fsm: &Fsm, values: &mut [String], all: bool) {
    for (def, value) in fsm.values.iter().zip(values.iter_mut()) {
        if all || !def.filldown {
            value.clear();
        }
    }
}

fn run_fsm(fsm: &Fsm, lines: &[&str]) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    let mut values = vec![String::new(); fsm.values.len()];
    let mut state = fsm.start;
    for (number, line) in lines.iter().enumerate() {
        let Some(rules) = fsm.states.get(state) else {
            break;
        };
        for rule in rules {
            let Some(caps) = rule.regex.captures(line) else {
                continue;
            };
            for (def, value) in fsm.values.iter().zip(values.iter_mut()) {
                if let Some(text) = caps.named(&def.name) {
                    *value = text.to_owned();
                }
            }
            match rule.record {
                RecordAction::Record => {
                    rows.extend(fsm_emit(fsm, &values));
                    fsm_clear(fsm, &mut values, false);
                }
                RecordAction::Clear => fsm_clear(fsm, &mut values, false),
                RecordAction::Clearall => fsm_clear(fsm, &mut values, true),
                RecordAction::NoRecord => {}
            }
            match rule.line_action {
                LineAction::Continue => continue,
                LineAction::Error => {
                    return Err(format!("the template rejected line {}", number + 1));
                }
                LineAction::Next => {
                    if let Some(next) = rule.next_state {
                        state = next;
                    }
                    break;
                }
            }
        }
    }
    if !fsm.has_eof {
        rows.extend(fsm_emit(fsm, &values));
    }
    Ok(rows)
}

/// Splits a table by the column offsets of its header.
fn run_table(columns: &[(String, String)], lines: &[&str]) -> Result<Vec<Row>, String> {
    let mut iter = lines.iter().filter(|l| !l.trim().is_empty());
    let Some(header) = iter.next() else {
        return Err("empty table".to_owned());
    };
    let header: Vec<char> = header.chars().collect();
    let mut offsets: Vec<(usize, &str)> = Vec::new();
    for (title, leaf) in columns {
        let title_chars: Vec<char> = title.chars().collect();
        let found = (0..header.len()).find(|&start| {
            let end = start + title_chars.len();
            header.get(start..end) == Some(title_chars.as_slice())
                && (start == 0 || header.get(start - 1).is_some_and(|c| c.is_whitespace()))
                && header.get(end).is_none_or(|c| c.is_whitespace())
        });
        let Some(offset) = found else {
            return Err(format!("column `{title}` not found in the table header"));
        };
        offsets.push((offset, leaf.as_str()));
    }
    offsets.sort_unstable();
    let mut rows = Vec::new();
    for line in iter {
        if line
            .chars()
            .all(|c| c == '-' || c == '=' || c.is_whitespace())
        {
            continue;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut row = Row::new();
        for (i, (start, leaf)) in offsets.iter().enumerate() {
            let end = offsets
                .get(i + 1)
                .map_or(chars.len(), |(next, _)| *next)
                .min(chars.len());
            let cell: String = chars
                .get(*start..end)
                .map(|part| part.iter().collect())
                .unwrap_or_default();
            let cell = cell.trim();
            if !cell.is_empty() {
                row.insert((*leaf).to_owned(), cell.to_owned());
            }
        }
        if !row.is_empty() {
            rows.push(row);
        }
    }
    Ok(rows)
}

fn cap_chars(text: &str, limit: usize) -> String {
    let mut out: String = text.chars().take(limit).collect();
    if text.chars().count() > limit {
        out.push_str("...");
    }
    out
}

/// Values given to the placeholders of a template.
struct Vars {
    values: BTreeMap<String, String>,
    value: Option<String>,
    value_name: String,
}

fn collect_keys(steps: &[Step], into: &mut BTreeMap<String, String>) {
    for step in steps {
        if let Predicate::Keys(pairs) = &step.predicate {
            for (key, value) in pairs {
                into.insert(key.clone(), value.clone());
            }
        }
    }
}

fn node_vars(view: &NodeView<'_>) -> Vars {
    let mut values = BTreeMap::new();
    collect_keys(view.path().steps(), &mut values);
    for child in view.children() {
        if let Some(value) = child.value() {
            values.insert(child.name().to_owned(), value.canonical_form());
        }
    }
    Vars {
        values,
        value: view.value().map(|v| v.canonical_form()),
        value_name: view.name().to_owned(),
    }
}

/// Renders one line; `None` when a placeholder has no value (the line is then left out).
fn render_line(
    plugin: &str,
    template: &[Piece],
    vars: &Vars,
) -> Result<Option<String>, ConnectionError> {
    let mut out = String::new();
    for piece in template {
        match piece {
            Piece::Text(text) => out.push_str(text),
            Piece::Var(name) => {
                let found = if name == "value" {
                    vars.value
                        .as_ref()
                        .map(|v| (v, vars.value_name.as_str()))
                        .or_else(|| vars.values.get(name).map(|v| (v, name.as_str())))
                } else {
                    vars.values.get(name).map(|v| (v, name.as_str()))
                };
                let Some((value, label)) = found else {
                    return Ok(None);
                };
                if value.chars().any(forbidden_char) {
                    return Err(plugin_err(
                        plugin,
                        format!(
                            "the value of `{label}` contains a control character or a line separator"
                        ),
                    ));
                }
                out.push_str(value);
            }
        }
    }
    Ok(Some(out))
}

fn render_lines(
    plugin: &str,
    templates: &[Template],
    vars: &Vars,
) -> Result<Vec<String>, ConnectionError> {
    let mut lines = Vec::new();
    for template in templates {
        lines.extend(render_line(plugin, template, vars)?);
    }
    Ok(lines)
}

fn secret_keyword(template: &[Piece], is_secret: &dyn Fn(&str) -> bool) -> Option<String> {
    let mut prefix = String::new();
    for piece in template {
        match piece {
            Piece::Text(text) => prefix.push_str(text),
            Piece::Var(name) if is_secret(name) => {
                let keyword = prefix.trim().to_owned();
                return if keyword.is_empty() {
                    None
                } else {
                    Some(keyword)
                };
            }
            Piece::Var(_) => prefix.push_str("..."),
        }
    }
    None
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Action {
    Create,
    Delete,
}

struct Item {
    phase: u8,
    rank: usize,
    lines: Vec<String>,
    inverse: Option<Vec<String>>,
}

impl CliDeclaration {
    /// Parses and validates a CLI declaration from YAML text.
    ///
    /// Unknown keys, invalid expressions (the error names the location, for example
    /// `show[1].parser.pattern`), dangling `depends_on`, and declarations above the limits
    /// (2 MiB, 256 rules, 4,096 characters per expression) are refused.
    pub fn from_yaml(yaml: &str) -> Result<Self, ConnectionError> {
        if yaml.len() > MAX_YAML_BYTES {
            return Err(plugin_err(
                GENERIC_NAME,
                format!(
                    "CLI declaration too large ({} bytes, limit {MAX_YAML_BYTES})",
                    yaml.len()
                ),
            ));
        }
        let raw: RawDeclaration = yaml_serde::from_str(yaml)
            .map_err(|err| plugin_err(GENERIC_NAME, format!("invalid CLI YAML: {err}")))?;
        let plugin = if valid_name(&raw.name) {
            raw.name.clone()
        } else {
            GENERIC_NAME.to_owned()
        };
        Self::build(raw).map_err(|message| plugin_err(&plugin, message))
    }

    fn build(raw: RawDeclaration) -> Result<Self, String> {
        if !valid_name(&raw.name) {
            return Err(
                "invalid name (expected 1 to 64 characters among a-z, 0-9, `_`, `-`)".to_owned(),
            );
        }
        let mut rule_count =
            raw.show.len() + raw.config.len() + raw.errors.len() + raw.ignore.len();
        if rule_count > MAX_RULES {
            return Err(format!("too many rules ({rule_count}, limit {MAX_RULES})"));
        }

        for (label, pattern) in [
            ("prompts.user", &raw.prompts.user),
            ("prompts.privileged", &raw.prompts.privileged),
            ("prompts.config", &raw.prompts.config),
        ] {
            if let Some(pattern) = pattern {
                compile_rx(label, pattern)?;
            }
        }
        let marker_source = raw
            .prompts
            .privileged
            .as_deref()
            .or(raw.prompts.config.as_deref())
            .or(raw.prompts.user.as_deref())
            .ok_or_else(|| "prompts: at least one prompt is required".to_owned())?;
        let prompt = prompt_marker(marker_source);

        let compile_all = |label: &str, patterns: &[String]| -> Result<Vec<rx::Regex>, String> {
            patterns
                .iter()
                .enumerate()
                .map(|(i, p)| compile_rx(&format!("{label}[{i}]"), p))
                .collect()
        };
        let errors = compile_all("errors", &raw.errors)?;
        let ignore = compile_all("ignore", &raw.ignore)?;

        check_lines("modes.enter_config", &raw.modes.enter_config)?;
        check_lines("modes.exit_config", &raw.modes.exit_config)?;
        check_lines("modes.validate", &raw.modes.validate)?;
        check_lines("modes.commit", &raw.modes.commit)?;
        check_lines("modes.abort", &raw.modes.abort)?;
        if let Some(paging) = &raw.paging {
            check_line("paging.prompt", &paging.prompt)?;
        }

        let mut show = Vec::new();
        let mut seen_show = BTreeSet::new();
        for (i, rule) in raw.show.iter().enumerate() {
            let label = format!("show[{i}]");
            let (path, shape) = parse_rule_path(&format!("{label}.path"), &rule.path)?;
            if !seen_show.insert(shape.clone()) {
                return Err(format!("{label}.path: duplicate show rule for this path"));
            }
            if rule.command.trim().is_empty() {
                return Err(format!("{label}.command: empty command"));
            }
            check_line(&format!("{label}.command"), &rule.command)?;
            let parser = Self::build_parser(&label, &rule.parser, &mut rule_count)?;
            show.push(ShowRule {
                index: i,
                shape,
                path,
                command: rule.command.clone(),
                parser,
            });
        }
        if rule_count > MAX_RULES {
            return Err(format!("too many rules ({rule_count}, limit {MAX_RULES})"));
        }

        let config = Self::build_config(&raw.config)?;

        let mut sensitive_names = BTreeSet::new();
        let mut sensitive_shapes = BTreeSet::new();
        for (i, (path, leaf)) in raw.leaves.iter().enumerate() {
            let (parsed, shape) = parse_rule_path(&format!("leaves[{i}]"), path)?;
            if leaf.sensitive {
                if let Some(last) = parsed.steps().last() {
                    sensitive_names.insert(last.name.clone());
                }
                sensitive_shapes.insert(shape);
            }
        }
        let secret_patterns = Self::secrets(&config, &sensitive_names, &sensitive_shapes);

        let rollback = if !raw.modes.commit.is_empty() {
            CliRollbackDeclaration::NativeCommit
        } else if config
            .iter()
            .any(|r| r.inverse_create.is_some() || r.inverse_delete.is_some())
        {
            CliRollbackDeclaration::InverseCommands
        } else {
            CliRollbackDeclaration::NoneValue
        };

        let mut commit_lines = raw.modes.validate.clone();
        commit_lines.extend(raw.modes.commit.iter().cloned());

        Ok(CliDeclaration {
            name: raw.name,
            pagination_prompt: raw.paging.as_ref().map(|p| p.prompt.clone()),
            pagination_response: raw.paging.as_ref().map(|p| p.send.clone()),
            command_timeout_ms: raw.command_timeout_ms,
            rollback,
            enter_config: raw.modes.enter_config,
            commit_lines,
            abort_lines: raw.modes.abort,
            exit_config: raw.modes.exit_config,
            secret_patterns,
            prompt,
            inner: Arc::new(Compiled {
                show,
                config,
                errors,
                ignore,
            }),
        })
    }

    fn build_parser(
        label: &str,
        raw: &RawParser,
        rule_count: &mut usize,
    ) -> Result<Parser, String> {
        let here = format!("{label}.parser");
        let refuse =
            |field: &str| format!("{here}.{field}: not valid for the `{}` parser", raw.kind);
        match raw.kind.as_str() {
            "regex_lines" => {
                if raw.columns.is_some() {
                    return Err(refuse("columns"));
                }
                if raw.template.is_some() {
                    return Err(refuse("template"));
                }
                let pattern = raw
                    .pattern
                    .as_deref()
                    .ok_or_else(|| format!("{here}.pattern: missing"))?;
                let regex = compile_rx(&format!("{here}.pattern"), pattern)?;
                if regex.group_count() == 0
                    || (raw.leaf.is_none() && regex.group_names().is_empty())
                {
                    return Err(format!(
                        "{here}.pattern: the expression needs named groups (or a group and `leaf`)"
                    ));
                }
                Ok(Parser::RegexLines {
                    regex,
                    leaf: raw.leaf.clone(),
                })
            }
            "table" => {
                if raw.pattern.is_some() {
                    return Err(refuse("pattern"));
                }
                if raw.template.is_some() {
                    return Err(refuse("template"));
                }
                if raw.leaf.is_some() {
                    return Err(refuse("leaf"));
                }
                let columns = raw
                    .columns
                    .as_ref()
                    .filter(|c| !c.is_empty())
                    .ok_or_else(|| format!("{here}.columns: missing or empty"))?;
                Ok(Parser::Table {
                    columns: columns
                        .iter()
                        .map(|(t, l)| (t.clone(), l.clone()))
                        .collect(),
                })
            }
            "fsm" => {
                if raw.pattern.is_some() {
                    return Err(refuse("pattern"));
                }
                if raw.columns.is_some() {
                    return Err(refuse("columns"));
                }
                if raw.leaf.is_some() {
                    return Err(refuse("leaf"));
                }
                let template = raw
                    .template
                    .as_deref()
                    .ok_or_else(|| format!("{here}.template: missing"))?;
                let (fsm, rules) =
                    parse_fsm(template).map_err(|e| format!("{here}.template: {e}"))?;
                *rule_count += rules;
                Ok(Parser::Fsm(fsm))
            }
            other => Err(format!(
                "{here}.type: unknown parser `{}` (expected regex_lines, table or fsm)",
                cap_chars(other, 40)
            )),
        }
    }

    fn build_config(raw: &[RawConfig]) -> Result<Vec<ConfigRule>, String> {
        let mut parsed = Vec::new();
        let mut shapes: BTreeMap<String, usize> = BTreeMap::new();
        for (i, rule) in raw.iter().enumerate() {
            let label = format!("config[{i}]");
            let (_, shape) = parse_rule_path(&format!("{label}.path"), &rule.path)?;
            if shapes.insert(shape.clone(), i).is_some() {
                return Err(format!("{label}.path: duplicate config rule for this path"));
            }
            if let Some(key) = &rule.key {
                let valid = !key.is_empty()
                    && key
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
                if !valid {
                    return Err(format!("{label}.key: invalid leaf name"));
                }
            }
            let mut modify = BTreeMap::new();
            for (leaf, lines) in &rule.modify {
                modify.insert(
                    leaf.clone(),
                    parse_templates(&format!("{label}.modify.{leaf}"), lines)?,
                );
            }
            let (inverse_create, inverse_delete) = match &rule.inverse {
                Some(inv) => (
                    Some(parse_templates(
                        &format!("{label}.inverse.create"),
                        &inv.create,
                    )?),
                    Some(parse_templates(
                        &format!("{label}.inverse.delete"),
                        &inv.delete,
                    )?),
                ),
                None => (None, None),
            };
            parsed.push(ConfigRule {
                shape,
                rank: 0,
                create: parse_templates(&format!("{label}.create"), &rule.create)?,
                modify,
                delete: parse_templates(&format!("{label}.delete"), &rule.delete)?,
                inverse_create,
                inverse_delete,
            });
        }

        // Dependencies: every path must have a rule; the order is a stable topological sort.
        let mut deps: Vec<Vec<usize>> = Vec::new();
        for (i, rule) in raw.iter().enumerate() {
            let mut list = Vec::new();
            for (j, dep) in rule.depends_on.iter().enumerate() {
                let label = format!("config[{i}].depends_on[{j}]");
                let (_, shape) = parse_rule_path(&label, dep)?;
                let Some(&target) = shapes.get(&shape) else {
                    return Err(format!(
                        "{label}: no config rule for the path {}",
                        cap_chars(dep, 120)
                    ));
                };
                list.push(target);
            }
            deps.push(list);
        }
        let mut done = vec![false; parsed.len()];
        for rank in 0..parsed.len() {
            let ready = (0..parsed.len()).find(|&i| {
                !done.get(i).copied().unwrap_or(true)
                    && deps
                        .get(i)
                        .is_some_and(|d| d.iter().all(|&t| done.get(t).copied().unwrap_or(false)))
            });
            let Some(next) = ready else {
                return Err("config: `depends_on` forms a cycle".to_owned());
            };
            if let Some(flag) = done.get_mut(next) {
                *flag = true;
            }
            if let Some(rule) = parsed.get_mut(next) {
                rule.rank = rank;
            }
        }
        Ok(parsed)
    }

    fn secrets(
        config: &[ConfigRule],
        sensitive_names: &BTreeSet<String>,
        sensitive_shapes: &BTreeSet<String>,
    ) -> Vec<String> {
        let mut found = BTreeSet::new();
        for rule in config {
            let on_leaf = sensitive_shapes.contains(&rule.shape);
            let direct =
                |name: &str| sensitive_names.contains(name) || (name == "value" && on_leaf);
            let groups = [
                Some(&rule.create),
                Some(&rule.delete),
                rule.inverse_create.as_ref(),
                rule.inverse_delete.as_ref(),
            ];
            for templates in groups.into_iter().flatten() {
                found.extend(templates.iter().filter_map(|t| secret_keyword(t, &direct)));
            }
            for (leaf, templates) in &rule.modify {
                let modified = |name: &str| {
                    sensitive_names.contains(name)
                        || (name == "value" && sensitive_names.contains(leaf))
                };
                found.extend(
                    templates
                        .iter()
                        .filter_map(|t| secret_keyword(t, &modified)),
                );
            }
        }
        found.into_iter().collect()
    }

    fn mask(&self, line: &str) -> String {
        let lower = line.to_lowercase();
        for keyword in &self.secret_patterns {
            let keyword = keyword.to_lowercase();
            if let Some(at) = lower.find(&keyword) {
                let end = at + keyword.len();
                return match line.get(..end) {
                    Some(head) => format!("{head} ***"),
                    None => "***".to_owned(),
                };
            }
        }
        line.to_owned()
    }

    /// Parses the text output of a `show` command into a [`DataTree`] validated by `schema`.
    ///
    /// A device error pattern found in `text` gives `CliCommandRefused`. A non empty line that
    /// the parser does not understand is an error naming the first such line. The values are
    /// validated by the schema: a wrong type or a leaf outside the schema is refused.
    pub fn parse_show(
        &self,
        path: &str,
        text: &str,
        schema: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError> {
        let wanted = DataPath::parse(path)
            .map_err(|_| plugin_err(&self.name, "parse_show: invalid path"))?;
        let wanted_shape = shape_of(wanted.steps());
        let Some(rule) = self.inner.show.iter().find(|r| r.shape == wanted_shape) else {
            return Err(plugin_err(
                &self.name,
                "parse_show: no show rule for this path",
            ));
        };
        let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
        if lines.iter().any(|l| l.chars().count() > MAX_LINE_CHARS) {
            return Err(plugin_err(
                &self.name,
                format!("show[{}]: a line of the output is too long", rule.index),
            ));
        }
        for line in &lines {
            if self.inner.errors.iter().any(|e| e.is_match(line)) {
                return Err(ConnectionError::CliCommandRefused {
                    plugin: self.name.clone(),
                    number_value: 1,
                    line: rule.command.clone(),
                    response: cap_chars(&self.mask(line), 512),
                });
            }
        }
        let visible: Vec<&str> = lines
            .iter()
            .copied()
            .filter(|l| !self.inner.ignore.iter().any(|i| i.is_match(l.trim())))
            .collect();
        let rows = self.rows(rule, &visible)?;
        self.build_tree(rule, &rows, schema)
    }

    fn rows(&self, rule: &ShowRule, lines: &[&str]) -> Result<Vec<Row>, ConnectionError> {
        let fail =
            |message: String| plugin_err(&self.name, format!("show[{}]: {message}", rule.index));
        match &rule.parser {
            Parser::RegexLines { regex, leaf } => {
                let mut rows = Vec::new();
                for line in lines.iter().filter(|l| !l.trim().is_empty()) {
                    let Some(caps) = regex.captures(line) else {
                        return Err(fail(format!(
                            "line not recognized by the parser: {}",
                            cap_chars(&self.mask(line), MAX_ERROR_CHARS)
                        )));
                    };
                    let mut row = Row::new();
                    match leaf {
                        Some(leaf) => {
                            let first = regex
                                .group_names()
                                .into_iter()
                                .find_map(|n| caps.named(n))
                                .or_else(|| caps.first_group());
                            if let Some(value) = first {
                                row.insert(leaf.clone(), value.to_owned());
                            }
                        }
                        None => {
                            for name in regex.group_names() {
                                if let Some(value) = caps.named(name) {
                                    row.insert(name.replace('_', "-"), value.to_owned());
                                }
                            }
                        }
                    }
                    rows.push(row);
                }
                Ok(rows)
            }
            Parser::Table { columns } => run_table(columns, lines).map_err(fail),
            Parser::Fsm(fsm) => run_fsm(fsm, lines).map_err(fail),
        }
    }

    fn build_tree(
        &self,
        rule: &ShowRule,
        rows: &[Row],
        schema: &Arc<YangContext>,
    ) -> Result<DataTree, ConnectionError> {
        let steps = rule.path.steps();
        let refused = |what: &str| {
            plugin_err(
                &self.name,
                format!(
                    "show[{}]: the schema refused {what} (path {})",
                    rule.index,
                    shape_of(steps)
                ),
            )
        };
        let node = schema
            .node(&schema_path_of(steps))
            .map_err(|_| refused("the path"))?;
        let module = steps.last().and_then(|s| s.module.clone());
        let mut tree = DataTree::new(Arc::clone(schema));
        match node.kind() {
            NodeKind::List => {
                let keys: Vec<String> = node.keys().iter().map(|k| k.name().to_owned()).collect();
                for row in rows {
                    let mut pairs = Vec::new();
                    for key in &keys {
                        let Some(value) = row.get(key) else {
                            return Err(plugin_err(
                                &self.name,
                                format!(
                                    "show[{}]: a row has no value for the key `{key}`",
                                    rule.index
                                ),
                            ));
                        };
                        pairs.push((key.clone(), value.clone()));
                    }
                    let mut entry_steps = steps.to_vec();
                    if let Some(last) = entry_steps.last_mut() {
                        last.predicate = Predicate::Keys(pairs);
                    }
                    let entry = DataPath::from_steps(entry_steps);
                    tree.create(&entry).map_err(|_| refused("a list entry"))?;
                    for (leaf, value) in row.iter().filter(|(l, _)| !keys.contains(l)) {
                        let leaf_path = entry.join(Step::simple(module.as_deref(), leaf));
                        tree.define_text(&leaf_path, value)
                            .map_err(|_| refused(&format!("the value of the leaf `{leaf}`")))?;
                    }
                }
            }
            NodeKind::Container { .. } => {
                for row in rows {
                    for (leaf, value) in row {
                        let leaf_path = rule.path.join(Step::simple(module.as_deref(), leaf));
                        tree.define_text(&leaf_path, value)
                            .map_err(|_| refused(&format!("the value of the leaf `{leaf}`")))?;
                    }
                }
            }
            NodeKind::Leaf => {
                for row in rows {
                    let sole = if row.len() == 1 {
                        row.values().next()
                    } else {
                        None
                    };
                    if let Some(value) = row.get(node.name()).or(sole) {
                        tree.define_text(&rule.path, value)
                            .map_err(|_| refused("the value of the leaf"))?;
                    }
                }
            }
            _ => return Err(refused("this kind of node")),
        }
        Ok(tree)
    }

    fn rule_with_shape(&self, steps: &[Step]) -> Option<&ConfigRule> {
        let shape = shape_of(steps);
        self.inner.config.iter().find(|r| r.shape == shape)
    }

    fn rule_above(&self, steps: &[Step]) -> Option<&ConfigRule> {
        (1..steps.len())
            .rev()
            .find_map(|k| self.rule_with_shape(steps.get(..k)?))
    }

    fn no_rule(&self, steps: &[Step], what: &str) -> ConnectionError {
        plugin_err(
            &self.name,
            format!("no config rule for {what} at {}", shape_of(steps)),
        )
    }

    fn node_item(
        &self,
        rule: &ConfigRule,
        view: &NodeView<'_>,
        action: Action,
        want_inverse: bool,
    ) -> Result<Item, ConnectionError> {
        let vars = node_vars(view);
        let (templates, inverse_templates, phase) = match action {
            Action::Create => (&rule.create, rule.inverse_create.as_ref(), 0),
            Action::Delete => (&rule.delete, rule.inverse_delete.as_ref(), 2),
        };
        let lines = render_lines(&self.name, templates, &vars)?;
        let inverse = match (want_inverse, inverse_templates) {
            (true, Some(t)) => Some(render_lines(&self.name, t, &vars)?),
            _ => None,
        };
        Ok(Item {
            phase,
            rank: rule.rank,
            lines,
            inverse,
        })
    }

    fn walk(
        &self,
        view: &NodeView<'_>,
        action: Action,
        want_inverse: bool,
        items: &mut Vec<Item>,
    ) -> Result<(), ConnectionError> {
        let path = view.path();
        let steps = path.steps();
        if let Some(rule) = self.rule_with_shape(steps) {
            items.push(self.node_item(rule, view, action, want_inverse)?);
            return Ok(());
        }
        if let Some(rule) = self.rule_above(steps) {
            if action == Action::Delete {
                return Err(self.no_rule(steps, "the deletion of a leaf"));
            }
            return self.created_inside(rule, view, items);
        }
        if matches!(view.schema().kind(), NodeKind::Leaf | NodeKind::LeavesList) {
            return Err(self.no_rule(steps, "the leaf"));
        }
        for child in view.children() {
            self.walk(&child, action, want_inverse, items)?;
        }
        Ok(())
    }

    /// New leaf inside an entry that already exists: rendered by the `modify` template of the leaf.
    fn created_inside(
        &self,
        rule: &ConfigRule,
        view: &NodeView<'_>,
        items: &mut Vec<Item>,
    ) -> Result<(), ConnectionError> {
        if !matches!(view.schema().kind(), NodeKind::Leaf | NodeKind::LeavesList) {
            for child in view.children() {
                self.created_inside(rule, &child, items)?;
            }
            return Ok(());
        }
        let path = view.path();
        let steps = path.steps();
        let Some(templates) = rule.modify.get(view.name()) else {
            return Err(self.no_rule(steps, "the new leaf"));
        };
        let mut values = BTreeMap::new();
        collect_keys(steps, &mut values);
        let vars = Vars {
            values,
            value: view.value().map(|v| v.canonical_form()),
            value_name: view.name().to_owned(),
        };
        items.push(Item {
            phase: 1,
            rank: rule.rank,
            lines: render_lines(&self.name, templates, &vars)?,
            inverse: None,
        });
        Ok(())
    }

    fn plan(&self, diff: &Difference, want_inverse: bool) -> Result<Vec<Item>, ConnectionError> {
        let mut items = Vec::new();
        for change in diff.changes() {
            match &change.kind {
                ChangeKind::Created { content, .. } => {
                    self.walk(&content.view(), Action::Create, want_inverse, &mut items)?;
                }
                ChangeKind::Deleted { old, .. } => {
                    self.walk(&old.view(), Action::Delete, want_inverse, &mut items)?;
                }
                ChangeKind::ModifiedValue { prior, after } => {
                    items.push(self.modified_item(
                        &change.path,
                        &prior.canonical_form(),
                        &after.canonical_form(),
                        want_inverse,
                    )?);
                }
                ChangeKind::Moved { .. } => {
                    return Err(plugin_err(
                        &self.name,
                        "moving an entry is not supported by the declarative CLI",
                    ));
                }
            }
        }
        items.sort_by_key(|i| {
            (
                i.phase,
                if i.phase == 2 {
                    usize::MAX - i.rank
                } else {
                    i.rank
                },
            )
        });
        items.retain(|i| !i.lines.is_empty());
        Ok(items)
    }

    fn modified_item(
        &self,
        path: &DataPath,
        prior: &str,
        after: &str,
        want_inverse: bool,
    ) -> Result<Item, ConnectionError> {
        let steps = path.steps();
        let leaf = steps.last().map(|s| s.name.clone()).unwrap_or_default();
        let (rule, templates) = if let Some(rule) = self.rule_with_shape(steps) {
            (rule, &rule.create)
        } else if let Some(rule) = self.rule_above(steps) {
            match rule.modify.get(&leaf) {
                Some(templates) => (rule, templates),
                None => return Err(self.no_rule(steps, "the modified leaf")),
            }
        } else {
            return Err(self.no_rule(steps, "the modified leaf"));
        };
        let mut values = BTreeMap::new();
        collect_keys(steps, &mut values);
        let vars_for = |value: &str| Vars {
            values: values.clone(),
            value: Some(value.to_owned()),
            value_name: leaf.clone(),
        };
        let lines = render_lines(&self.name, templates, &vars_for(after))?;
        let inverse = if want_inverse {
            Some(render_lines(&self.name, templates, &vars_for(prior))?)
        } else {
            None
        };
        Ok(Item {
            phase: 1,
            rank: rule.rank,
            lines,
            inverse,
        })
    }

    /// Generates the configuration commands matching `diff` (deterministic order).
    ///
    /// Order: creations, then modifications, then deletions; inside a phase the `depends_on`
    /// order (reversed for deletions). A value holding a control character or a line separator is
    /// refused, and never echoed. A line whose placeholder has no value (optional leaf not set)
    /// is left out.
    pub fn render_commands(&self, diff: &Difference) -> Result<Vec<String>, ConnectionError> {
        Ok(self
            .plan(diff, false)?
            .into_iter()
            .flat_map(|item| item.lines)
            .collect())
    }

    /// Generates the inverse commands undoing the `sent_lines` actually sent.
    ///
    /// Only the changes of which at least one line was sent are undone, in reverse order. The sent
    /// lines are matched in order against the commands of the plan (extra lines, such as a
    /// preamble, are tolerated).
    pub fn render_inverse(
        &self,
        diff: &Difference,
        sent_lines: &[String],
    ) -> Result<Vec<String>, ConnectionError> {
        let items = self.plan(diff, true)?;
        let mut sent_count = 0;
        let mut from = 0;
        for line in items.iter().flat_map(|i| i.lines.iter()) {
            let found = sent_lines
                .get(from..)
                .and_then(|rest| rest.iter().position(|s| s == line));
            match found {
                Some(at) => {
                    from += at + 1;
                    sent_count += 1;
                }
                None => break,
            }
        }
        let mut start = 0;
        let mut undone = Vec::new();
        for item in &items {
            if start < sent_count {
                undone.push(item);
            }
            start += item.lines.len();
        }
        let mut out = Vec::new();
        for item in undone.into_iter().rev() {
            match &item.inverse {
                Some(lines) => out.extend(lines.iter().cloned()),
                None => {
                    return Err(plugin_err(
                        &self.name,
                        "a change that was sent has no inverse template: rollback impossible",
                    ));
                }
            }
        }
        Ok(out)
    }

    /// Builds the bounded [`CliSessionRules`] for this declaration.
    ///
    /// The prompt is the literal end marker derived from the prompt expressions (for example `#`).
    pub fn session_rules(&self) -> CliSessionRules {
        let mut rules = CliSessionRules::by_default(&self.prompt);
        rules.pagination = self.pagination_prompt.clone();
        if let Some(ref response) = self.pagination_response {
            rules.pagination_response = response.clone();
        }
        if let Some(ms) = self.command_timeout_ms {
            let requested = Duration::from_millis(ms);
            if requested < rules.command_timeout && !requested.is_zero() {
                rules.command_timeout = requested;
            }
        }
        rules
    }

    /// Returns the keywords preceding the value of the sensitive leaves, used to mask logs and errors.
    pub fn secret_patterns(&self) -> Vec<String> {
        self.secret_patterns.clone()
    }

    /// Normalizes CLI output by dropping the empty and the volatile (`ignore`) lines, and computes
    /// a hexadecimal SHA-256 fingerprint.
    pub fn fingerprint_text(&self, text: &str) -> String {
        let mut hasher = Sha256::new();
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || self.inner.ignore.iter().any(|i| i.is_match(trimmed)) {
                continue;
            }
            hasher.update(trimmed.as_bytes());
            hasher.update(b"\n");
        }
        let digest = hasher.finalize();
        let mut hex = String::with_capacity(digest.len() * 2);
        for byte in digest {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }
}

#[cfg(test)]
mod tests {
    use super::rx::Regex;

    fn found(pattern: &str, text: &str) -> Option<String> {
        let regex = Regex::new(pattern).ok()?;
        regex.captures(text)?.named("g").map(str::to_owned)
    }

    #[test]
    fn engine_matches_classes_repetitions_and_alternation() {
        assert_eq!(found(r"^v (?P<g>\d{2,3})$", "v 1234"), None);
        assert_eq!(
            found(r"^v (?P<g>\d{2,3})$", "v 123"),
            Some("123".to_owned())
        );
        assert_eq!(found(r"(?P<g>a|ab)c", "xabc"), Some("ab".to_owned()));
        assert_eq!(found(r"(?P<g>a+?)", "aaa"), Some("a".to_owned()));
        assert_eq!(
            found(r"(?P<g>[^ ]+) end", "one two end"),
            Some("two".to_owned())
        );
        assert_eq!(
            found(r"\b(?P<g>\w+)\b", "  word9 "),
            Some("word9".to_owned())
        );
    }

    #[test]
    fn engine_runs_in_linear_time_on_nested_quantifiers() {
        let text = format!("{}c", "a".repeat(2000));
        assert_eq!(found(r"^(a+)+(?P<g>b)$", &text), None);
        assert_eq!(found(r"(a*)*(?P<g>c)", &text), Some("c".to_owned()));
    }

    #[test]
    fn engine_refuses_unsupported_or_oversized_expressions() {
        assert!(Regex::new(r"(?=a)").is_err());
        assert!(Regex::new(r"(a)\1").is_err());
        assert!(Regex::new("(unclosed").is_err());
        assert!(Regex::new("[abc").is_err());
        assert!(Regex::new("a)").is_err());
        assert!(Regex::new(r"((a{500}){500}){500}").is_err());
        assert!(Regex::new(&"a".repeat(5000)).is_err());
    }
}
