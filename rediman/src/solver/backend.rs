//! Resolvo package names are primary slots. Dependencies spanning several slots
//! (including SONAMEs) become unions. An any-of branch containing a conjunction
//! gets a private candidate so all of its requirements stay together.
use super::*;
use resolvo::utils::{Pool, VersionSet};
use resolvo::{
    Candidates, Condition, ConditionId, ConditionalRequirement, Dependencies, DependencyProvider,
    Interner, KnownDependencies, NameId, Problem, SolvableId, Solver, SolverCache, StringId,
    UnsolvableOrCancelled, VersionSetId, VersionSetUnionId,
};
use std::cell::{Cell, RefCell};
use std::fmt::Display;

pub(super) struct Resolvo;

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct Matches {
    label: String,
    ids: Vec<SolvableId>,
    complement: bool,
}
impl VersionSet for Matches {
    type V = usize;
}

struct Provider<'a, 'p> {
    universe: &'a Universe<'p>,
    pool: Pool<Matches>,
    ids: Vec<SolvableId>,
    by_name: RefCell<HashMap<NameId, Vec<SolvableId>>>,
    synthetic: RefCell<HashMap<SolvableId, KnownDependencies>>,
    next_group: Cell<usize>,
    // Each index into installed points to all potential blocking builds. Only
    // expand the actual witness expressions if a removal candidate is explored.
    removers: HashMap<SolvableId, (usize, Vec<usize>)>,
}

impl<'a, 'p> Provider<'a, 'p> {
    fn new(universe: &'a Universe<'p>) -> Self {
        let mut provider = Self {
            universe,
            pool: Pool::new(),
            ids: Vec::new(),
            by_name: RefCell::default(),
            synthetic: RefCell::default(),
            next_group: Cell::new(0),
            removers: HashMap::new(),
        };
        for (entry_index, entry) in universe.entries.iter().enumerate() {
            let name = provider.pool.intern_package_name(format!(
                "{}:{}",
                entry.cp,
                primary_slot(&entry.package.slot)
            ));
            let candidate = provider.pool.intern_solvable(name, entry_index);
            provider
                .by_name
                .get_mut()
                .entry(name)
                .or_default()
                .push(candidate);
            provider.ids.push(candidate);
        }

        // An installed slot can go away only with an actual blocking package
        // in the final solution. Its removal candidate is always ranked last.
        let mut blockers_by_installed: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        let mut targets_by_atom = HashMap::new();
        for owner in 0..universe.entries.len() {
            if !universe.allowed(owner) {
                continue;
            }
            for (_, raw) in dependencies(universe, owner) {
                for token in raw
                    .split_ascii_whitespace()
                    .filter(|token| token.starts_with('!'))
                {
                    let targets = targets_by_atom.entry(token).or_insert_with(|| {
                        Atom::parse(token).ok().map_or_else(Vec::new, |atom| {
                            universe
                                .atom_ids(&atom)
                                .filter(|&id| universe.installed(id))
                                .collect()
                        })
                    });
                    for &target in targets.iter().filter(|&&id| id != owner) {
                        let blockers = blockers_by_installed.entry(target).or_default();
                        if blockers.last() != Some(&owner) {
                            blockers.push(owner);
                        }
                    }
                }
            }
        }
        for (installed_index, blockers) in blockers_by_installed {
            let name = provider.solvable_name(provider.ids[installed_index]);
            let removal_candidate = provider.pool.intern_solvable(name, usize::MAX);
            provider
                .by_name
                .get_mut()
                .get_mut(&name)
                .unwrap()
                .push(removal_candidate);
            provider
                .removers
                .insert(removal_candidate, (installed_index, blockers));
        }
        provider
    }

    fn set(
        &self,
        name: NameId,
        label: &str,
        mut ids: Vec<SolvableId>,
        complement: bool,
    ) -> VersionSetId {
        ids.sort_unstable();
        self.pool.intern_version_set(
            name,
            Matches {
                label: label.into(),
                ids,
                complement,
            },
        )
    }

    fn requirement(
        &self,
        label: &str,
        ids: impl IntoIterator<Item = SolvableId>,
    ) -> ConditionalRequirement {
        let mut ids: Vec<_> = ids.into_iter().collect();
        // Resolvo concatenates the candidate lists of the union in the order
        // provided here. A consumed SONAME or unslotted atom can span names.
        if let Some(&first) = ids.first()
            && ids
                .iter()
                .any(|&id| self.solvable_name(id) != self.solvable_name(first))
        {
            ids.sort_by(|&a, &b| self.rank(a, b));
        }
        let mut sets = ids
            .chunk_by(|&a, &b| self.solvable_name(a) == self.solvable_name(b))
            .map(|group| self.set(self.solvable_name(group[0]), label, group.to_vec(), false));
        match (sets.next(), sets.next()) {
            (Some(first), Some(second)) => self
                .pool
                .intern_version_set_union(first, std::iter::once(second).chain(sets))
                .into(),
            (Some(first), None) => first.into(),
            _ => self
                .set(
                    self.pool.intern_package_name(label),
                    label,
                    Vec::new(),
                    false,
                )
                .into(),
        }
    }

    fn rank(&self, left: SolvableId, right: SolvableId) -> Ordering {
        let left_record = self.pool.resolve_solvable(left).record;
        let right_record = self.pool.resolve_solvable(right).record;
        match (left_record == usize::MAX, right_record == usize::MAX) {
            (false, false) => self.universe.preferred(left_record, right_record),
            (true, true) => left.cmp(&right),
            (left_is_synthetic, right_is_synthetic) => left_is_synthetic.cmp(&right_is_synthetic),
        }
    }

    fn proxy(&self, name: NameId, deps: KnownDependencies) -> SolvableId {
        let id = self.pool.intern_solvable(name, usize::MAX);
        self.by_name.borrow_mut().entry(name).or_default().push(id);
        self.synthetic.borrow_mut().insert(id, deps);
        id
    }

    fn group_name(&self, label: &str) -> NameId {
        // The group is private to this expansion (in particular to its owner,
        // since a self-blocker is ignored only for that candidate).
        let serial = self.next_group.get();
        self.next_group.set(serial + 1);
        self.pool
            .intern_package_name(format!("choice {serial} ({label})"))
    }

    fn compile(&self, expr: &Expression, owner: Option<usize>, deps: &mut KnownDependencies) {
        match expr {
            Expression::All(children) => {
                for child in children {
                    self.compile(child, owner, deps);
                }
            }
            Expression::Any(children) => {
                let label = expr.to_string();
                let name = self.group_name(&label);
                // Prefer branches already satisfied by the installed VDB.
                let mut choices = children.iter().collect::<Vec<_>>();
                choices.sort_by_key(|e| {
                    !e.satisfied(self.universe, &|id| self.universe.installed(id), owner)
                });
                let ids = choices
                    .into_iter()
                    .map(|branch| {
                        let mut clause = KnownDependencies::default();
                        self.compile(branch, owner, &mut clause);
                        self.proxy(name, clause)
                    })
                    .collect();
                deps.requirements
                    .push(self.set(name, &label, ids, false).into());
            }
            Expression::Atom(atom) => {
                if self.universe.provided(atom) {
                    if atom.blocker {
                        deps.requirements.push(self.requirement(
                            &format!("{} conflicts with package.provided", atom.text),
                            [],
                        ));
                    }
                    return;
                }
                let ids = self.universe.atom_ids(atom);
                if atom.blocker {
                    let mut groups = BTreeMap::<NameId, Vec<SolvableId>>::new();
                    for i in ids.filter(|&i| Some(i) != owner) {
                        let id = self.ids[i];
                        groups.entry(self.solvable_name(id)).or_default().push(id);
                    }
                    deps.constrains.extend(
                        groups
                            .into_iter()
                            .map(|(name, ids)| self.set(name, &atom.text, ids, true)),
                    );
                } else {
                    deps.requirements
                        .push(self.requirement(&atom.text, ids.map(|i| self.ids[i])));
                }
            }
        }
    }

    fn package_dependencies(&self, owner: usize) -> Result<KnownDependencies, String> {
        let mut deps = KnownDependencies::default();
        let pkg = self.universe.entries[owner].package;
        for (key, raw) in dependencies(self.universe, owner) {
            let expr = Expression::parse(raw).map_err(|e| format!("{} {key}: {e}", pkg.cpv))?;
            self.compile(&expr, Some(owner), &mut deps);
        }
        for soname in &pkg.requires {
            let ids = self
                .universe
                .by_soname
                .get(soname.as_str())
                .into_iter()
                .flatten()
                .map(|&id| self.ids[id]);
            deps.requirements.push(self.requirement(soname, ids));
        }
        Ok(deps)
    }

    /// For an alternative containing a blocker, eligibility for unmerge also
    /// requires the rest of that alternative to be satisfiable.
    fn witness(&self, expr: &Expression, old: usize) -> Option<Expression> {
        match expr {
            Expression::Atom(atom) => {
                let e = &self.universe.entries[old];
                (atom.blocker && atom.cp == e.cp && atom.matches(e.package, e.version))
                    .then(|| expr.clone())
            }
            Expression::All(parts) | Expression::Any(parts) => {
                let witnesses: Vec<_> = parts.iter().filter_map(|p| self.witness(p, old)).collect();
                if witnesses.is_empty() {
                    return None;
                }
                let witness = Expression::Any(witnesses);
                if matches!(expr, Expression::All(_)) {
                    Some(Expression::All(vec![expr.clone(), witness]))
                } else {
                    Some(witness)
                }
            }
        }
    }
    fn removal_dependencies(&self, old: usize, owners: &[usize]) -> KnownDependencies {
        let label = format!("a blocker for {}", self.universe.entries[old].package.cpv);
        let name = self.group_name(&label);
        let mut options = Vec::new();
        for &owner in owners {
            // The owner must itself be selected; requiring a private choice
            // cannot authorize removing a package on behalf of a discarded build.
            for (_, raw) in dependencies(self.universe, owner) {
                let Some(witness) = Expression::parse(raw)
                    .ok()
                    .and_then(|e| self.witness(&e, old))
                else {
                    continue;
                };
                let mut deps = KnownDependencies::default();
                deps.requirements
                    .push(self.requirement(&label, [self.ids[owner]]));
                self.compile(&witness, Some(owner), &mut deps);
                options.push(self.proxy(name, deps));
            }
        }
        KnownDependencies {
            requirements: vec![self.set(name, &label, options, false).into()],
            constrains: Vec::new(),
        }
    }
}

impl Interner for Provider<'_, '_> {
    type NameId = NameId;
    type SolvableId = SolvableId;
    fn display_solvable(&self, id: SolvableId) -> impl Display + '_ {
        let s = self.pool.resolve_solvable(id);
        if let Some(e) = self.universe.entries.get(s.record) {
            format!(
                "{} ({} build {})",
                e.package.cpv, e.package.slot, e.package.build_id
            )
        } else if let Some((old, _)) = self.removers.get(&id) {
            format!("unmerge {}", self.universe.entries[*old].package.cpv)
        } else {
            self.pool.resolve_package_name(s.name).clone()
        }
    }
    fn display_name(&self, id: NameId) -> impl Display + '_ {
        self.pool.resolve_package_name(id)
    }
    fn display_version_set(&self, id: VersionSetId) -> impl Display + '_ {
        &self.pool.resolve_version_set(id).label
    }
    fn display_string(&self, id: StringId) -> impl Display + '_ {
        self.pool.resolve_string(id)
    }
    fn version_set_name(&self, id: VersionSetId) -> NameId {
        self.pool.resolve_version_set_package_name(id)
    }
    fn solvable_name(&self, id: SolvableId) -> NameId {
        self.pool.resolve_solvable(id).name
    }
    fn version_sets_in_union(&self, id: VersionSetUnionId) -> impl Iterator<Item = VersionSetId> {
        self.pool.resolve_version_set_union(id)
    }
    fn resolve_condition(&self, id: ConditionId) -> Condition {
        self.pool.resolve_condition(id).clone()
    }
}

impl DependencyProvider for Provider<'_, '_> {
    async fn get_candidates(&self, name: NameId) -> Option<Candidates> {
        let package_candidates = self.by_name.borrow().get(&name)?.clone();
        let mut group = Candidates::default();
        for id in package_candidates {
            let entry_index = self.pool.resolve_solvable(id).record;
            if entry_index < self.universe.entries.len() && !self.universe.allowed(entry_index) {
                group.excluded.push((
                    id,
                    self.pool.intern_string(format!(
                        "refused USE flags {}",
                        self.universe.entries[entry_index].refused.join(", ")
                    )),
                ));
            }
            group.candidates.push(id);
        }
        Some(group)
    }
    async fn filter_candidates(
        &self,
        ids: &[SolvableId],
        set: VersionSetId,
        inverse: bool,
    ) -> Vec<SolvableId> {
        let set = self.pool.resolve_version_set(set);
        ids.iter()
            .copied()
            .filter(|id| set.ids.binary_search(id).is_ok() ^ set.complement ^ inverse)
            .collect()
    }
    async fn sort_candidates(&self, _: &SolverCache<Self>, ids: &mut [SolvableId]) {
        ids.sort_by(|&a, &b| self.rank(a, b));
    }
    async fn get_dependencies(&self, id: SolvableId) -> Dependencies {
        if let Some((old, owners)) = self.removers.get(&id) {
            return Dependencies::Known(self.removal_dependencies(*old, owners));
        }
        if let Some(deps) = self.synthetic.borrow().get(&id) {
            return Dependencies::Known(deps.clone());
        }
        match self.package_dependencies(self.pool.resolve_solvable(id).record) {
            Ok(deps) => Dependencies::Known(deps),
            Err(e) => Dependencies::Unknown(self.pool.intern_string(e)),
        }
    }
}

impl Resolver for Resolvo {
    fn solve(&self, universe: &Universe<'_>, roots: &[String]) -> Result<Solution, String> {
        let provider = Provider::new(universe);
        let mut deps = KnownDependencies::default();
        for raw in roots {
            provider.compile(&Expression::Atom(root_atom(raw)?), None, &mut deps);
        }
        for &old in &provider.ids[universe.available_count..] {
            let name = provider.solvable_name(old);
            let choices = provider.by_name.borrow()[&name].clone();
            deps.requirements.push(
                provider
                    .set(name, "retain installed slot", choices, false)
                    .into(),
            );
        }
        let problem = Problem::new()
            .requirements(deps.requirements)
            .constraints(deps.constrains);
        let mut solver = Solver::new(provider);
        let ids = match solver.solve(problem) {
            Ok(ids) => ids,
            Err(UnsolvableOrCancelled::Unsolvable(conflict)) => {
                return Err(conflict.display_user_friendly(&solver).to_string());
            }
            Err(UnsolvableOrCancelled::Cancelled(_)) => {
                return Err("dependency resolution cancelled".into());
            }
        };
        let selected: HashSet<_> = ids
            .into_iter()
            .map(|id| solver.provider().pool.resolve_solvable(id).record)
            .collect();
        Ok(Solution {
            selected: (0..universe.available_count)
                .filter(|id| selected.contains(id))
                .collect(),
            removed: (universe.available_count..universe.entries.len())
                .filter(|id| !selected.contains(id))
                .map(|id| id - universe.available_count)
                .collect(),
        })
    }
}
