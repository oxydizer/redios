//! Gentoo dependency atoms and PMS version ordering. Numeric components stay
//! as decimal strings so a repository cannot overflow a machine integer.
use crate::model::Package;
use regex::{Captures, Regex};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet},
    sync::LazyLock,
};

static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9]+(?:\.[0-9]+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)[0-9]*)*(?:-r[0-9]+)?$")
        .unwrap()
});
static CP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9_][a-zA-Z0-9_+.\-]*/[a-zA-Z0-9_][a-zA-Z0-9_+\-]*$").unwrap()
});
static SLOT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_+.\-]*$").unwrap());
static REPO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9_\-]*$").unwrap());
static USE_DEP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([!-]?)([a-zA-Z0-9][a-zA-Z0-9_+@\-]*)(\(\+\)|\(-\))?([?=]?)$").unwrap()
});

fn cpv_parts(raw: &str) -> Option<(&str, &str)> {
    raw.rmatch_indices('-').find_map(|(pos, _)| {
        let version = &raw[pos + 1..];
        VERSION.is_match(version).then_some((&raw[..pos], version))
    })
}

fn valid_cp(cp: &str) -> bool {
    CP.is_match(cp) && cpv_parts(cp).is_none()
}

pub fn split_cpv(raw: &str) -> Result<(&str, &str), String> {
    cpv_parts(raw)
        .filter(|(cp, _)| valid_cp(cp))
        .ok_or_else(|| format!("invalid package version: {raw}"))
}

fn integer_cmp(left: &str, right: &str) -> Ordering {
    let left = left.trim_start_matches('0');
    let right = right.trim_start_matches('0');
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn suffix(s: Option<&str>) -> (i8, &str) {
    let Some(s) = s else { return (0, "") };
    let (kind, number) = s.split_at(s.find(|c: char| c.is_ascii_digit()).unwrap_or(s.len()));
    let rank = match kind {
        "alpha" => -4,
        "beta" => -3,
        "pre" => -2,
        "rc" => -1,
        "p" => 1,
        _ => unreachable!(),
    };
    (rank, number)
}

/// Compare already validated versions.
pub fn version_cmp(left: &str, right: &str) -> Ordering {
    if left == right {
        return Ordering::Equal;
    }
    let (left, lrev) = left.rsplit_once("-r").unwrap_or((left, ""));
    let (right, rrev) = right.rsplit_once("-r").unwrap_or((right, ""));
    let mut ls = left.split('_');
    let mut rs = right.split('_');
    let lbase = ls.next().unwrap();
    let rbase = rs.next().unwrap();
    let lnums = lbase.trim_end_matches(|c: char| c.is_ascii_lowercase());
    let rnums = rbase.trim_end_matches(|c: char| c.is_ascii_lowercase());
    let mut ln = lnums.split('.');
    let mut rn = rnums.split('.');
    let mut ord = integer_cmp(ln.next().unwrap(), rn.next().unwrap());
    while ord == Ordering::Equal {
        match (ln.next(), rn.next()) {
            (None, None) => break,
            (None, _) => return Ordering::Less,
            (_, None) => return Ordering::Greater,
            (Some(l), Some(r)) if l.starts_with('0') || r.starts_with('0') => {
                ord = l.trim_end_matches('0').cmp(r.trim_end_matches('0'))
            }
            (Some(l), Some(r)) => ord = integer_cmp(l, r),
        }
    }
    ord = ord.then_with(|| lbase[lnums.len()..].cmp(&rbase[rnums.len()..]));
    while ord == Ordering::Equal {
        let (l, r) = (ls.next(), rs.next());
        if l.is_none() && r.is_none() {
            break;
        }
        let (lk, lv) = suffix(l);
        let (rk, rv) = suffix(r);
        ord = lk.cmp(&rk).then_with(|| integer_cmp(lv, rv));
    }
    ord.then_with(|| integer_cmp(lrev, rrev))
}

fn glob_prefix(version: &str, pattern: &str) -> bool {
    fn strip_zeros(s: &str) -> &str {
        let stripped = s.trim_start_matches('0');
        if stripped.starts_with(|c: char| c.is_ascii_digit()) || stripped.len() == s.len() {
            stripped
        } else {
            &s[s.len() - stripped.len() - 1..]
        }
    }
    let pattern = strip_zeros(pattern);
    let Some(tail) = strip_zeros(version).strip_prefix(pattern) else {
        return false;
    };
    tail.is_empty()
        || tail.starts_with(['.', '_', '-'])
        || tail.as_bytes()[0].is_ascii_digit()
            != pattern.as_bytes().last().unwrap().is_ascii_digit()
}

#[derive(Clone, Debug)]
struct UseDep {
    flag: String,
    enabled: bool,
    default: Option<bool>,
}

#[derive(Clone, Debug)]
pub struct Atom {
    pub cp: String,
    pub blocker: bool,
    op: String,
    version: String,
    slot: Option<String>,
    subslot: Option<String>,
    repository: Option<String>,
    flags: Vec<UseDep>,
    pub text: String,
}

fn use_parts<'a>(
    token: &'a str,
    defaults: &mut BTreeMap<&'a str, Option<bool>>,
) -> Result<Captures<'a>, String> {
    let parts = USE_DEP
        .captures(token)
        .ok_or_else(|| format!("invalid USE dependency {token}"))?;
    let flag = parts.get(2).unwrap().as_str();
    let default = parts.get(3).map(|m| m.as_str() == "(+)");
    if defaults
        .insert(flag, default)
        .is_some_and(|prior| prior != default)
    {
        return Err(format!("conflicting defaults for USE flag {flag}"));
    }
    Ok(parts)
}

pub fn reduce_atom(raw: &str, parent_use: &BTreeSet<String>) -> Result<String, String> {
    let Some((base, suffix)) = raw.split_once('[') else {
        return Ok(raw.into());
    };
    let flags = suffix
        .strip_suffix(']')
        .ok_or_else(|| format!("invalid USE dependency {raw}"))?;
    let mut reduced = Vec::new();
    let mut defaults = BTreeMap::new();
    for token in flags.split(',') {
        let parts = use_parts(token, &mut defaults)?;
        let (prefix, flag, op) = (&parts[1], &parts[2], &parts[4]);
        let on = parent_use.contains(flag);
        let required = match (prefix, op) {
            ("" | "!", "?") => {
                if on == (prefix == "!") {
                    continue;
                }
                on
            }
            ("" | "!", "=") => on != (prefix == "!"),
            ("-" | "", "") => {
                reduced.push(token.to_owned());
                continue;
            }
            _ => return Err(format!("invalid USE dependency {token}")),
        };
        let default = parts.get(3).map_or("", |x| x.as_str());
        reduced.push(format!(
            "{}{flag}{default}",
            if required { "" } else { "-" }
        ));
    }
    if reduced.is_empty() {
        Ok(base.into())
    } else {
        Ok(format!("{base}[{}]", reduced.join(",")))
    }
}

impl Atom {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let invalid = || format!("invalid Gentoo dependency atom {raw:?}");
        let atom = raw
            .strip_prefix("!!")
            .or_else(|| raw.strip_prefix('!'))
            .unwrap_or(raw);
        let blocker = atom.len() != raw.len();
        let mut flags = Vec::new();
        let atom = if let Some((base, values)) = atom.split_once('[') {
            let mut defaults = BTreeMap::new();
            for token in values.strip_suffix(']').ok_or_else(invalid)?.split(',') {
                let parts = use_parts(token, &mut defaults)?;
                if &parts[1] == "!" || !parts[4].is_empty() {
                    return Err(invalid());
                }
                flags.push(UseDep {
                    flag: parts[2].into(),
                    enabled: &parts[1] != "-",
                    default: parts.get(3).map(|m| m.as_str() == "(+)"),
                });
            }
            base
        } else {
            atom
        };
        let (atom, repo) = atom
            .split_once("::")
            .map_or((atom, None), |(base, repo)| (base, Some(repo)));
        if repo.is_some_and(|r| !REPO.is_match(r)) {
            return Err(invalid());
        }
        let (atom, slot_dep) = atom
            .split_once(':')
            .map_or((atom, None), |(base, s)| (base, Some(s)));
        let (mut slot, mut subslot) = (None, None);
        if let Some(s) = slot_dep
            && s != "="
            && s != "*"
        {
            let s = s.strip_suffix('=').unwrap_or(s);
            let (s, sub) = s.split_once('/').map_or((s, None), |(s, t)| (s, Some(t)));
            if !SLOT.is_match(s) || sub.is_some_and(|s| !SLOT.is_match(s)) {
                return Err(invalid());
            }
            slot = Some(s.to_string());
            subslot = sub.map(String::from);
        }
        let mut op = [">=", "<=", "=", ">", "<", "~"]
            .into_iter()
            .find(|op| atom.starts_with(op))
            .unwrap_or("");
        let (cp, version) = if op.is_empty() {
            if !valid_cp(atom) {
                return Err(invalid());
            }
            (atom, "")
        } else {
            let cpv = &atom[op.len()..];
            let cpv = if op == "=" && cpv.ends_with('*') {
                op = "=*";
                &cpv[..cpv.len() - 1]
            } else {
                cpv
            };
            split_cpv(cpv)?
        };
        Ok(Self {
            cp: cp.into(),
            blocker,
            op: op.into(),
            version: version.into(),
            slot,
            subslot,
            repository: repo.map(String::from),
            flags,
            text: raw.into(),
        })
    }

    fn version_matches(&self, version: &str) -> bool {
        match self.op.as_str() {
            "" => true,
            "=*" => glob_prefix(version, &self.version),
            "~" => version.split("-r").next() == self.version.split("-r").next(),
            op => {
                let o = version_cmp(version, &self.version);
                match op {
                    "=" => o.is_eq(),
                    ">" => o.is_gt(),
                    ">=" => o.is_ge(),
                    "<" => o.is_lt(),
                    "<=" => o.is_le(),
                    _ => false,
                }
            }
        }
    }

    pub fn matches(&self, package: &Package, version: &str) -> bool {
        let (slot, sub) = package
            .slot
            .split_once('/')
            .unwrap_or((&package.slot, &package.slot));
        self.version_matches(version)
            && self.slot.as_ref().is_none_or(|s| s == slot)
            && self.subslot.as_ref().is_none_or(|s| s == sub)
            && self
                .repository
                .as_ref()
                .is_none_or(|r| r == &package.repository)
            && self.flags.iter().all(|flag| {
                let actual = if package.iuse.contains(&flag.flag)
                    || package.use_flags.contains(&flag.flag)
                {
                    Some(package.use_flags.contains(&flag.flag))
                } else {
                    flag.default
                };
                actual == Some(flag.enabled)
            })
    }

    pub fn matches_provided(&self, cp: &str, version: &str) -> bool {
        cp == self.cp
            && self.version_matches(version)
            && self.slot.is_none()
            && self.subslot.is_none()
            && self.repository.is_none()
            && self.flags.is_empty()
    }
}
