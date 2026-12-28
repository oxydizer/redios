//! Resolve and independently validate the complete proposed package set.
mod backend;
pub mod order;
#[cfg(test)]
mod tests;

use crate::atom::{Atom, split_cpv, version_cmp};
use crate::model::Package;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Flavour {
    pub want: Option<Vec<String>>,
    pub refuse: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub want: Vec<String>,
    pub refuse: Vec<String>,
    pub packages: BTreeMap<String, Flavour>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            want: ["wayland", "pulseaudio", "dbus"].map(String::from).into(),
            refuse: ["selinux", "hardened"].map(String::from).into(),
            packages: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Solution {
    pub selected: Vec<usize>,
    pub removed: Vec<usize>,
}

pub fn installed_roots(installed: &[Package]) -> Result<Vec<String>, String> {
    installed
        .iter()
        .map(|pkg| {
            let (cp, _) = split_cpv(&pkg.cpv)?;
            Ok(format!("{cp}:{}", primary_slot(&pkg.slot)))
        })
        .collect()
}

pub fn matches_request(atom: &Atom, pkg: &Package) -> Result<bool, String> {
    let (cp, version) = split_cpv(&pkg.cpv)?;
    Ok(atom.cp == cp && atom.matches(pkg, version))
}

pub fn root_atom(raw: &str) -> Result<Atom, String> {
    let atom = Atom::parse(raw)?;
    if atom.blocker {
        return Err(format!("a requested package cannot be a blocker: {raw}"));
    }
    Ok(atom)
}

/// Package identity uses the primary slot. A subslot change replaces the build.
pub fn primary_slot(slot: &str) -> &str {
    slot.split_once('/').map_or(slot, |(primary, _)| primary)
}

struct Entry<'a> {
    package: &'a Package,
    cp: &'a str,
    version: &'a str,
    want: usize,
    refused: Vec<&'a str>,
}

struct Universe<'a> {
    entries: Vec<Entry<'a>>,
    /// Available candidates precede installed entries. Input positions stay stable.
    available_count: usize,
    by_cp: HashMap<&'a str, Vec<usize>>,
    by_soname: HashMap<&'a str, Vec<usize>>,
    provided: HashMap<&'a str, Vec<&'a str>>,
    /// Qualified names whose installed build may move to a newer version.
    upgrade: HashSet<&'a str>,
}

impl<'a> Universe<'a> {
    fn new(
        available: impl ExactSizeIterator<Item = &'a Package>,
        installed: &'a [Package],
        provided: &'a [String],
        policy: &'a Policy,
        upgrade: &'a [String],
    ) -> Result<Self, String> {
        let mut result = Self {
            entries: Vec::with_capacity(available.len() + installed.len()),
            available_count: available.len(),
            by_cp: HashMap::new(),
            by_soname: HashMap::new(),
            provided: HashMap::new(),
            upgrade: upgrade.iter().map(String::as_str).collect(),
        };
        let mut installed_slots = HashSet::new();
        for (id, pkg) in available.chain(installed).enumerate() {
            let (cp, version) = split_cpv(&pkg.cpv)?;
            let slot = primary_slot(&pkg.slot);
            if slot.is_empty() {
                return Err(format!("missing slot on {}", pkg.cpv));
            }
            if result.installed(id) && !installed_slots.insert((cp, slot)) {
                return Err(format!("duplicate installed slot {cp}:{slot}"));
            }
            let flavour = policy.packages.get(cp);
            let wanted_flags = flavour
                .and_then(|flavour| flavour.want.as_ref())
                .unwrap_or(&policy.want);
            let refused_flags = flavour
                .and_then(|flavour| flavour.refuse.as_ref())
                .unwrap_or(&policy.refuse);
            let want = wanted_flags
                .iter()
                .filter(|flag| pkg.use_flags.contains(*flag))
                .count();
            let refused = refused_flags
                .iter()
                .filter(|flag| pkg.use_flags.contains(*flag))
                .map(String::as_str)
                .collect();
            result.entries.push(Entry {
                package: pkg,
                cp,
                version,
                want,
                refused,
            });
            result.by_cp.entry(cp).or_default().push(id);
            for soname in &pkg.provides {
                result.by_soname.entry(soname).or_default().push(id);
            }
        }
        for raw in provided {
            let (cp, version) = split_cpv(raw)?;
            result.provided.entry(cp).or_default().push(version);
        }
        Ok(result)
    }

    fn installed(&self, id: usize) -> bool {
        id >= self.available_count
    }
    fn allowed(&self, id: usize) -> bool {
        self.installed(id) || self.entries[id].refused.is_empty()
    }
    fn atom_ids<'b>(&'b self, atom: &'b Atom) -> impl Iterator<Item = usize> + 'b {
        self.by_cp
            .get(atom.cp.as_str())
            .into_iter()
            .flatten()
            .copied()
            .filter(|&id| {
                let entry = &self.entries[id];
                atom.matches(entry.package, entry.version)
            })
    }
    fn provided(&self, atom: &Atom) -> bool {
        self.provided.get(atom.cp.as_str()).is_some_and(|versions| {
            versions
                .iter()
                .any(|version| atom.matches_provided(&atom.cp, version))
        })
    }
    fn preferred(&self, left: usize, right: usize) -> Ordering {
        let left_entry = &self.entries[left];
        let right_entry = &self.entries[right];
        if left_entry.cp == right_entry.cp && self.upgrade.contains(left_entry.cp) {
            // A package being updated moves to the newest version. The installed
            // build still wins at its own version, so a rebuild by the binhost
            // never reinstalls an unchanged release.
            return version_cmp(right_entry.version, left_entry.version)
                .then_with(|| self.installed(right).cmp(&self.installed(left)))
                .then_with(|| right_entry.want.cmp(&left_entry.want))
                .then_with(|| {
                    left_entry
                        .package
                        .build_id
                        .cmp(&right_entry.package.build_id)
                })
                .then_with(|| left.cmp(&right));
        }
        self.installed(right)
            .cmp(&self.installed(left))
            .then_with(|| right_entry.want.cmp(&left_entry.want))
            .then_with(|| version_cmp(right_entry.version, left_entry.version))
            .then_with(|| {
                left_entry
                    .package
                    .build_id
                    .cmp(&right_entry.package.build_id)
            })
            .then_with(|| left.cmp(&right))
    }
}

#[derive(Debug, Clone)]
enum Expression {
    Atom(Atom),
    All(Vec<Self>),
    Any(Vec<Self>),
}

impl Expression {
    fn parse(raw: &str) -> Result<Self, String> {
        fn group<'a>(
            tokens: &mut impl Iterator<Item = &'a str>,
            depth: u8,
        ) -> Result<Vec<Expression>, String> {
            if depth > 64 {
                return Err("dependency groups exceed 64 levels".into());
            }
            let mut members = Vec::new();
            while let Some(token) = tokens.next() {
                let expr = match token {
                    ")" if depth == 0 => return Err("unexpected ')' in dependency string".into()),
                    ")" => return Ok(members),
                    "(" => Expression::All(group(tokens, depth + 1)?),
                    "||" => {
                        if tokens.next() != Some("(") {
                            return Err("expected '(' after '||'".into());
                        }
                        let choices = group(tokens, depth + 1)?;
                        if choices.is_empty() {
                            return Err("empty any-of dependency group".into());
                        }
                        Expression::Any(choices)
                    }
                    _ => Expression::Atom(Atom::parse(token)?),
                };
                members.push(expr);
            }
            if depth > 0 {
                return Err("unterminated dependency group".into());
            }
            Ok(members)
        }
        Ok(Self::All(group(&mut raw.split_ascii_whitespace(), 0)?))
    }

    fn satisfied(
        &self,
        universe: &Universe<'_>,
        present: &impl Fn(usize) -> bool,
        owner: Option<usize>,
    ) -> bool {
        match self {
            Self::Atom(atom) => {
                let found = universe.provided(atom)
                    || universe
                        .atom_ids(atom)
                        .any(|id| present(id) && !(atom.blocker && Some(id) == owner));
                found != atom.blocker
            }
            Self::Any(members) => members
                .iter()
                .any(|e| e.satisfied(universe, present, owner)),
            Self::All(members) => members
                .iter()
                .all(|e| e.satisfied(universe, present, owner)),
        }
    }

    // Report the first unsatisfied clause, preserving all choices of an any-of.
    fn missing(
        &self,
        universe: &Universe<'_>,
        present: &impl Fn(usize) -> bool,
        owner: Option<usize>,
    ) -> Option<String> {
        if let Self::All(exprs) = self {
            return exprs
                .iter()
                .find_map(|e| e.missing(universe, present, owner));
        }
        (!self.satisfied(universe, present, owner)).then(|| self.to_string())
    }

    fn collect_blocked(
        &self,
        universe: &Universe<'_>,
        present: &impl Fn(usize) -> bool,
        owner: usize,
        out: &mut HashSet<usize>,
    ) {
        match self {
            Self::Atom(atom) if atom.blocker => {
                out.extend(universe.atom_ids(atom).filter(|&id| id != owner))
            }
            Self::All(children) => {
                for child in children {
                    child.collect_blocked(universe, present, owner, out);
                }
            }
            Self::Any(children) => {
                for child in children
                    .iter()
                    .filter(|e| e.satisfied(universe, present, Some(owner)))
                {
                    child.collect_blocked(universe, present, owner, out);
                }
            }
            _ => {}
        }
    }

    // Find candidates that are the only witness for a positive requirement.
    // For alternatives only a witness needed by *every* satisfied branch is
    // indispensable. This is a cheap shortlist for the full validity check.
    fn indispensable(
        &self,
        universe: &Universe<'_>,
        present: &impl Fn(usize) -> bool,
        owner: Option<usize>,
        needed: &mut HashSet<usize>,
    ) {
        match self {
            Self::Atom(atom) if !atom.blocker && !universe.provided(atom) => {
                let mut providers = universe.atom_ids(atom).filter(|&id| present(id));
                if let Some(id) = providers.next()
                    && providers.next().is_none()
                    && Some(id) != owner
                {
                    needed.insert(id);
                }
            }
            Self::All(children) => {
                for child in children {
                    child.indispensable(universe, present, owner, needed);
                }
            }
            Self::Any(children) => {
                let mut common: Option<HashSet<usize>> = None;
                for child in children
                    .iter()
                    .filter(|e| e.satisfied(universe, present, owner))
                {
                    let mut branch = HashSet::new();
                    child.indispensable(universe, present, owner, &mut branch);
                    if let Some(shared) = &mut common {
                        shared.retain(|id| branch.contains(id));
                    } else {
                        common = Some(branch);
                    }
                    if common.as_ref().is_some_and(HashSet::is_empty) {
                        return;
                    }
                }
                needed.extend(common.into_iter().flatten());
            }
            _ => {}
        }
    }
}

impl std::fmt::Display for Expression {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Atom(atom) => f.write_str(&atom.text),
            Self::All(exprs) | Self::Any(exprs) => {
                if matches!(self, Self::Any(_)) {
                    f.write_str("|| ")?;
                }
                f.write_str("(")?;
                for e in exprs {
                    write!(f, " {e}")?;
                }
                f.write_str(" )")
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dependency {
    Runtime,
    Post,
    Install,
}

impl std::fmt::Display for Dependency {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Runtime => "RDEPEND",
            Self::Post => "PDEPEND",
            Self::Install => "IDEPEND",
        })
    }
}

fn dependencies<'a>(
    universe: &Universe<'a>,
    id: usize,
) -> impl Iterator<Item = (Dependency, &'a str)> {
    let pkg = universe.entries[id].package;
    let installing = !universe.installed(id);
    [
        (Dependency::Runtime, pkg.rdepend.as_str()),
        (Dependency::Post, pkg.pdepend.as_str()),
        (Dependency::Install, pkg.idepend.as_str()),
    ]
    .into_iter()
    .filter(move |(kind, raw)| !raw.is_empty() && (*kind != Dependency::Install || installing))
}

trait Resolver {
    fn solve(&self, universe: &Universe<'_>, roots: &[String]) -> Result<Solution, String>;
}

pub fn resolve<'a>(
    available: impl ExactSizeIterator<Item = &'a Package>,
    installed: &'a [Package],
    provided: &'a [String],
    roots: &[String],
    policy: &'a Policy,
    upgrade: &'a [String],
) -> Result<Solution, String> {
    let universe = Universe::new(available, installed, provided, policy, upgrade)?;
    let mut solution = backend::Resolvo.solve(&universe, roots)?;
    validate_set(&universe, roots, &solution, &[])?;
    prune_alternatives(&universe, roots, &mut solution)?;
    Ok(solution)
}

/// A later decision can satisfy an earlier any-of or SONAME choice a second
/// time. Trim redundant downloads, retaining the full independently checked
/// final state (including removal justifications) after every deletion.
fn prune_alternatives(
    universe: &Universe<'_>,
    roots: &[String],
    solution: &mut Solution,
) -> Result<(), String> {
    let mut present: HashSet<_> = (universe.available_count..universe.entries.len())
        .chain(solution.selected.iter().copied())
        .collect();
    for &installed_index in &solution.removed {
        present.remove(&(universe.available_count + installed_index));
    }
    let mut requirements = Vec::new();
    for raw in roots {
        requirements.push((None, Expression::Atom(root_atom(raw)?)));
    }
    for &id in &present {
        for (_, raw) in dependencies(universe, id) {
            requirements.push((Some(id), Expression::parse(raw)?));
        }
    }
    loop {
        let mut needed = HashSet::new();
        for (owner, expression) in &requirements {
            if owner.is_none_or(|id| present.contains(&id)) {
                expression.indispensable(
                    universe,
                    &|id| present.contains(&id),
                    *owner,
                    &mut needed,
                );
            }
        }
        for &consumer in &present {
            for soname in &universe.entries[consumer].package.requires {
                let mut providers = universe.by_soname[soname.as_str()]
                    .iter()
                    .copied()
                    .filter(|id| present.contains(id));
                if let Some(id) = providers.next()
                    && consumer != id
                    && providers.next().is_none()
                {
                    needed.insert(id);
                }
            }
        }
        let mut redundant: Vec<_> = solution
            .selected
            .iter()
            .copied()
            .filter(|id| !needed.contains(id))
            .collect();
        redundant.sort_by(|&left, &right| universe.preferred(right, left));
        let mut trimmed = false;
        for id in redundant {
            let position = solution.selected.binary_search(&id).unwrap();
            solution.selected.remove(position);
            if validate_set(universe, roots, solution, &[]).is_ok() {
                present.remove(&id);
                trimmed = true;
                break;
            }
            solution.selected.insert(position, id);
        }
        if !trimmed {
            return Ok(());
        }
    }
}

/// Check a concrete final state without searching or substituting candidates.
/// `requested` lists installed builds (by position in `installed`) that the
/// administrator asked to remove. A request authorizes removal where no blocker
/// or same-slot replacement does, but never excuses an unsatisfied dependency.
pub fn validate(
    available: &[Package],
    installed: &[Package],
    provided: &[String],
    roots: &[String],
    policy: &Policy,
    solution: &Solution,
    requested: &[usize],
) -> Result<(), String> {
    let universe = Universe::new(available.iter(), installed, provided, policy, &[])?;
    validate_set(&universe, roots, solution, requested)
}

fn validate_set(
    universe: &Universe<'_>,
    roots: &[String],
    solution: &Solution,
    requested: &[usize],
) -> Result<(), String> {
    let mut final_ids: HashSet<_> = (universe.available_count..universe.entries.len()).collect();
    for &installed_index in &solution.removed {
        if installed_index >= universe.entries.len() - universe.available_count
            || !final_ids.remove(&(universe.available_count + installed_index))
        {
            return Err(format!("invalid or duplicate removal {installed_index}"));
        }
    }
    for &id in &solution.selected {
        if id >= universe.available_count || !final_ids.insert(id) {
            return Err(format!("invalid or duplicate selection {id}"));
        }
        if !universe.allowed(id) {
            return Err(format!(
                "{} has refused flags {:?}",
                universe.entries[id].package.cpv, universe.entries[id].refused
            ));
        }
    }
    let present = |id| final_ids.contains(&id);
    let mut slots = HashSet::new();
    let mut blocked = HashSet::new();
    for id in 0..universe.entries.len() {
        if !present(id) {
            continue;
        }
        let entry = &universe.entries[id];
        let pkg = entry.package;
        let slot = primary_slot(&pkg.slot);
        if !slots.insert((entry.cp, slot)) {
            return Err(format!(
                "multiple builds of {}:{slot} in final VDB",
                entry.cp
            ));
        }
        for (kind, raw) in dependencies(universe, id) {
            let expr = Expression::parse(raw).map_err(|e| format!("{} {kind}: {e}", pkg.cpv))?;
            if let Some(detail) = expr.missing(universe, &present, Some(id)) {
                return Err(format!("{} {kind} is unsatisfied: {detail}", pkg.cpv));
            }
            expr.collect_blocked(universe, &present, id, &mut blocked);
        }
        for soname in &pkg.requires {
            if !universe
                .by_soname
                .get(soname.as_str())
                .is_some_and(|ids| ids.iter().copied().any(&present))
            {
                return Err(format!("{} requires missing soname {soname}", pkg.cpv));
            }
        }
    }
    for raw in roots {
        let expr = Expression::Atom(root_atom(raw)?);
        if !expr.satisfied(universe, &present, None) {
            return Err(format!("root {raw} is unsatisfied"));
        }
    }
    for &installed_index in &solution.removed {
        let id = universe.available_count + installed_index;
        let entry = &universe.entries[id];
        if !slots.contains(&(entry.cp, primary_slot(&entry.package.slot)))
            && !blocked.contains(&id)
            && !requested.contains(&installed_index)
        {
            return Err(format!(
                "no blocker or slot replacement authorizes removal of {}",
                entry.package.cpv
            ));
        }
    }
    Ok(())
}
