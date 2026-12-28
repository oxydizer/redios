//! USE-reduce dependency strings from the VDB and from signed build metadata.
//! Preserve the difference between an all-of alternative and separate alternatives.
use std::collections::BTreeSet;

use anyhow::{Result, bail, ensure};

use crate::atom::reduce_atom;

#[derive(Debug)]
enum Term {
    Word(String),
    All(Vec<Term>),
    Any(Vec<Term>),
}

impl Term {
    fn group(any: bool, children: Vec<Self>) -> Option<Self> {
        let mut flat = Vec::new();
        for child in children {
            match child {
                Self::Any(group) if any => flat.extend(group),
                Self::All(group) if !any => flat.extend(group),
                other => flat.push(other),
            }
        }
        match flat.len() {
            0 => None,
            1 => flat.pop(),
            _ if any => Some(Self::Any(flat)),
            _ => Some(Self::All(flat)),
        }
    }

    fn write(&self, words: &mut Vec<String>, top: bool) {
        match self {
            Self::Word(atom) => words.push(atom.clone()),
            Self::Any(children) | Self::All(children) => {
                if matches!(self, Self::Any(_)) {
                    words.push("||".into());
                }
                let brackets = !top || matches!(self, Self::Any(_));
                if brackets {
                    words.push("(".into());
                }
                for child in children {
                    child.write(words, false);
                }
                if brackets {
                    words.push(")".into());
                }
            }
        }
    }
}

struct Parser<'a> {
    tokens: std::str::SplitAsciiWhitespace<'a>,
    flags: &'a BTreeSet<String>,
    atom_field: bool,
    eapi: u64,
}

impl Parser<'_> {
    fn group(&mut self, depth: u32) -> Result<Vec<Term>> {
        ensure!(depth < 128, "excessive nesting in dependency expression");
        let mut terms = Vec::new();
        let mut had_terms = false;
        while let Some(token) = self.tokens.next() {
            if token == ")" {
                ensure!(
                    depth > 0 && had_terms,
                    "unexpected ')' in dependency expression"
                );
                return Ok(terms);
            }
            had_terms = true;
            let result = if token == "(" {
                Term::group(false, self.group(depth + 1)?)
            } else if token == "||" || token.ends_with('?') {
                ensure!(
                    self.tokens.next() == Some("("),
                    "expected '(' after {token}"
                );
                let children = self.group(depth + 1)?;
                if token == "||" {
                    if children.is_empty() && self.eapi >= 7 {
                        // Same unsatisfiable marker that Portage emits in binpkg indexes.
                        Some(Term::Word("__const__/empty-any-of".into()))
                    } else {
                        Term::group(true, children)
                    }
                } else {
                    let condition = &token[..token.len() - 1];
                    let flag = condition.strip_prefix('!').unwrap_or(condition);
                    ensure!(!flag.is_empty(), "empty USE condition");
                    if self.flags.contains(flag) == (flag == condition) {
                        Term::group(false, children)
                    } else {
                        None
                    }
                }
            } else if matches!(token, "^^" | "??" | "->") {
                bail!("unexpected operator {token} in dependency expression");
            } else {
                let word = if self.atom_field && token.contains('[') {
                    reduce_atom(token, self.flags).map_err(anyhow::Error::msg)?
                } else {
                    token.to_owned()
                };
                Some(Term::Word(word))
            };
            terms.extend(result);
        }
        ensure!(depth == 0, "unclosed dependency group");
        Ok(terms)
    }
}

pub(super) fn reduce(
    raw: &str,
    flags: &BTreeSet<String>,
    atom_field: bool,
    eapi: u64,
) -> Result<String> {
    let mut parser = Parser {
        tokens: raw.split_ascii_whitespace(),
        flags,
        atom_field,
        eapi,
    };
    let mut words = Vec::new();
    if let Some(root) = Term::group(false, parser.group(0)?) {
        root.write(&mut words, true);
    }
    Ok(words.join(" "))
}
