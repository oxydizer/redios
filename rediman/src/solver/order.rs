//! Derive a deterministic merge schedule for an already validated solution.
//! IDEPEND is required at the phase boundary; RDEPEND/PDEPEND order ordinary
//! runtime edges, which can form cycles in a valid installed set.
use super::{Dependency, Expression, Policy, Universe, dependencies, primary_slot};
use crate::model::{Package, Target};
use anyhow::{Result, anyhow, ensure};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub struct Step {
    /// Index of the incoming package in the merge plan.
    pub new: usize,
    pub before: Vec<String>,
    pub after: Vec<String>,
}
pub struct Order {
    pub first: Vec<String>,
    pub steps: Vec<Step>,
}

/// Predecessors and removals for one incoming package. Only install-time
/// dependencies must hold even when runtime edges form a cycle.
#[derive(Default)]
struct PackageConstraints {
    idepend: Option<Expression>,
    ordinary: BTreeSet<usize>,
    post: BTreeSet<usize>,
    /// True for strong blockers, which must leave before setup.
    blockers: BTreeMap<String, bool>,
}

struct Constraints<'a> {
    universe: &'a Universe<'a>,
    removed: &'a BTreeSet<&'a str>,
    incoming: Vec<PackageConstraints>,
}

impl Constraints<'_> {
    fn final_id(&self, id: usize) -> bool {
        !self.universe.installed(id)
            || !self
                .removed
                .contains(self.universe.entries[id].package.cpv.as_str())
    }
    fn link(&mut self, owner: usize, kind: Dependency, candidates: impl Iterator<Item = usize>) {
        if kind == Dependency::Install {
            return;
        }
        let mut best = None;
        for id in candidates.filter(|&id| self.final_id(id)) {
            // A retained provider already satisfies this dependency.
            if self.universe.installed(id) {
                return;
            }
            if best.is_none_or(|other| self.universe.preferred(id, other).is_lt()) {
                best = Some(id);
            }
        }
        if let Some(dep) = best.filter(|&dep| dep != owner) {
            if kind == Dependency::Post {
                self.incoming[dep].post.insert(owner);
            } else {
                self.incoming[owner].ordinary.insert(dep);
            }
        }
    }

    fn record(&mut self, owner: usize, key: Dependency, expr: &Expression) -> Result<()> {
        match expr {
            Expression::All(parts) => {
                for part in parts {
                    self.record(owner, key, part)?;
                }
            }
            Expression::Any(parts) => {
                let chosen = parts
                    .iter()
                    .find(|e| {
                        e.satisfied(
                            self.universe,
                            &|id| self.universe.installed(id) && self.final_id(id),
                            Some(owner),
                        )
                    })
                    .or_else(|| {
                        parts.iter().find(|e| {
                            e.satisfied(self.universe, &|id| self.final_id(id), Some(owner))
                        })
                    })
                    .ok_or_else(|| {
                        anyhow!(
                            "no selected witness for {} {key} {expr}",
                            self.universe.entries[owner].package.cpv
                        )
                    })?;
                self.record(owner, key, chosen)?;
            }
            Expression::Atom(a) if a.blocker => {
                let old = self
                    .universe
                    .atom_ids(a)
                    .filter(|&id| !self.final_id(id))
                    .collect::<Vec<_>>();
                for id in old {
                    *self.incoming[owner]
                        .blockers
                        .entry(self.universe.entries[id].package.cpv.clone())
                        .or_default() |= a.text.starts_with("!!");
                }
            }
            Expression::Atom(a) => {
                if !self.universe.provided(a) {
                    let universe = self.universe;
                    self.link(owner, key, universe.atom_ids(a));
                }
            }
        }
        Ok(())
    }
}

impl Expression {
    /// Evaluate positives against the VDB visible at pkg_setup. A matching
    /// old provider can satisfy IDEPEND before its replacement; strong blockers
    /// are removed before entering setup and weak blockers at unmerge.
    fn at_install(
        &self,
        universe: &Universe<'_>,
        present: &impl Fn(usize) -> bool,
        final_member: &impl Fn(usize) -> bool,
        owner: usize,
    ) -> bool {
        match self {
            Self::Atom(a) if a.blocker => {
                !universe.provided(a)
                    && !universe
                        .atom_ids(a)
                        .any(|id| id != owner && final_member(id))
            }
            Self::Atom(a) => universe.provided(a) || universe.atom_ids(a).any(present),
            Self::All(xs) => xs
                .iter()
                .all(|x| x.at_install(universe, present, final_member, owner)),
            Self::Any(xs) => xs
                .iter()
                .any(|x| x.at_install(universe, present, final_member, owner)),
        }
    }
}

pub fn merge_order(
    incoming_packages: &[Package],
    target: &Target,
    remove: &[String],
    reference_rank: &[usize],
) -> Result<Order> {
    ensure!(
        incoming_packages.len() == reference_rank.len(),
        "incomplete merge preference"
    );

    let policy = Policy::default();
    let universe = Universe::new(
        incoming_packages.iter(),
        &target.installed,
        &target.provided,
        &policy,
        &[],
    )
    .map_err(anyhow::Error::msg)?;
    let removed: BTreeSet<_> = remove.iter().map(String::as_str).collect();
    let incoming_count = incoming_packages.len();
    let mut constraints = Constraints {
        universe: &universe,
        removed: &removed,
        incoming: (0..incoming_count)
            .map(|_| PackageConstraints::default())
            .collect(),
    };
    for (incoming_index, package) in incoming_packages.iter().enumerate() {
        for (key, raw) in dependencies(&universe, incoming_index) {
            let expr = Expression::parse(raw).map_err(anyhow::Error::msg)?;
            constraints.record(incoming_index, key, &expr)?;
            if key == Dependency::Install {
                constraints.incoming[incoming_index].idepend = Some(expr);
            }
        }
        for soname in &package.requires {
            if let Some(ids) = universe.by_soname.get(soname.as_str()) {
                constraints.link(incoming_index, Dependency::Runtime, ids.iter().copied());
            }
        }
        for (installed_index, old) in target.installed.iter().enumerate() {
            if !removed.contains(old.cpv.as_str()) {
                continue;
            }
            if old.cpv == package.cpv
                || (universe.entries[incoming_index].cp
                    == universe.entries[incoming_count + installed_index].cp
                    && primary_slot(&package.slot) == primary_slot(&old.slot))
            {
                constraints.incoming[incoming_index]
                    .blockers
                    .entry(old.cpv.clone())
                    .or_default();
            }
            // A strong blocker on the old side also forbids coexistence.
            for (_, raw) in dependencies(&universe, incoming_count + installed_index) {
                for token in raw.split_ascii_whitespace().filter(|s| s.starts_with("!!")) {
                    let atom = super::Atom::parse(token).map_err(anyhow::Error::msg)?;
                    if atom.cp == universe.entries[incoming_index].cp
                        && atom.matches(package, universe.entries[incoming_index].version)
                    {
                        constraints.incoming[incoming_index]
                            .blockers
                            .insert(old.cpv.clone(), true);
                    }
                }
            }
        }
    }
    let mut waiting = (0..incoming_count).collect::<BTreeSet<_>>();
    let mut pending_removals: BTreeSet<_> = remove.iter().cloned().collect();
    let assigned: BTreeSet<_> = constraints
        .incoming
        .iter()
        .flat_map(|package| package.blockers.keys().cloned())
        .collect();
    let first = pending_removals
        .difference(&assigned)
        .cloned()
        .collect::<Vec<_>>();
    let installed_ids: BTreeMap<_, _> = target
        .installed
        .iter()
        .enumerate()
        .map(|(installed_index, package)| (package.cpv.as_str(), incoming_count + installed_index))
        .collect();
    let first = consumers_first(&universe, &installed_ids, first)?;
    for old in &first {
        pending_removals.remove(old);
    }
    let mut steps = Vec::with_capacity(incoming_count);
    let mut present = (incoming_count..universe.entries.len())
        .filter(|id| !first.contains(&universe.entries[*id].package.cpv))
        .collect::<BTreeSet<_>>();
    while !waiting.is_empty() {
        let ready = waiting
            .iter()
            .copied()
            .filter(|&incoming_index| {
                let package = &constraints.incoming[incoming_index];
                package.idepend.as_ref().is_none_or(|expr| {
                    expr.at_install(
                        &universe,
                        &|id| {
                            present.contains(&id)
                                && (id < incoming_count
                                    || package.blockers.get(&universe.entries[id].package.cpv)
                                        != Some(&true))
                        },
                        &|id| constraints.final_id(id),
                        incoming_index,
                    )
                })
            })
            .min_by_key(|&incoming_index| {
                let package = &constraints.incoming[incoming_index];
                (
                    package.ordinary.intersection(&waiting).count(),
                    reference_rank[incoming_index],
                    package.post.intersection(&waiting).count(),
                )
            });
        let Some(new) = ready else {
            anyhow::bail!(
                "unorderable install-time dependency cycle among {}",
                waiting
                    .iter()
                    .map(|&incoming_index| incoming_packages[incoming_index].cpv.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        };
        let mut step = Step {
            new,
            ..Default::default()
        };
        for (old, strong) in &constraints.incoming[new].blockers {
            if pending_removals.remove(old) {
                if *strong {
                    step.before.push(old.clone());
                } else {
                    step.after.push(old.clone());
                }
            }
        }
        for cpv in step.before.iter().chain(&step.after) {
            let id = installed_ids
                .get(cpv.as_str())
                .ok_or_else(|| anyhow!("missing installed {cpv} in merge plan"))?;
            present.remove(id);
        }
        present.insert(new);
        waiting.remove(&new);
        steps.push(step);
    }
    ensure!(
        pending_removals.is_empty(),
        "unassigned old packages during merge scheduling"
    );
    Ok(Order { first, steps })
}

fn needs<'a>(expr: &'a Expression, out: &mut Vec<&'a super::Atom>) {
    match expr {
        Expression::Atom(atom) if !atom.blocker => out.push(atom),
        Expression::Atom(_) => {}
        Expression::All(parts) | Expression::Any(parts) => {
            parts.iter().for_each(|part| needs(part, out));
        }
    }
}

/// Unmerge what depends on a package before the package itself, so each removal
/// hook sees the packages that used it already gone, as Portage's qualified
/// runs did. Members of a dependency cycle fall back to name order.
fn consumers_first(
    universe: &Universe<'_>,
    ids: &BTreeMap<&str, usize>,
    leaving: Vec<String>,
) -> Result<Vec<String>> {
    let mut consumers: BTreeMap<String, BTreeSet<String>> = leaving
        .iter()
        .map(|cpv| (cpv.clone(), BTreeSet::new()))
        .collect();
    for cpv in &leaving {
        let id = *ids
            .get(cpv.as_str())
            .ok_or_else(|| anyhow!("missing installed {cpv} in removal plan"))?;
        let mut atoms = Vec::new();
        // PDEPEND says what is installed after a package, which constrains
        // neither the order of its removal nor that of its target.
        let runtime =
            Expression::parse(&universe.entries[id].package.rdepend).map_err(anyhow::Error::msg)?;
        needs(&runtime, &mut atoms);
        let mut providers: BTreeSet<usize> = atoms
            .into_iter()
            .flat_map(|atom| universe.atom_ids(atom))
            .collect();
        for soname in &universe.entries[id].package.requires {
            providers.extend(
                universe
                    .by_soname
                    .get(soname.as_str())
                    .into_iter()
                    .flatten(),
            );
        }
        for provider in providers.into_iter().filter(|&p| universe.installed(p)) {
            let needed = &universe.entries[provider].package.cpv;
            if needed != cpv
                && let Some(users) = consumers.get_mut(needed)
            {
                users.insert(cpv.clone());
            }
        }
    }
    let mut left: BTreeSet<String> = leaving.into_iter().collect();
    let mut order = Vec::with_capacity(left.len());
    while let Some(next) = left
        .iter()
        .find(|cpv| consumers[*cpv].iter().all(|user| !left.contains(user)))
        .or_else(|| left.iter().next())
        .cloned()
    {
        left.remove(&next);
        order.push(next);
    }
    Ok(order)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{pkg, post, soname, target};

    fn order(installed: Vec<Package>, leaving: &[&str]) -> Vec<String> {
        let target = target(installed, &[], &[]);
        let leaving: Vec<_> = leaving.iter().map(|s| s.to_string()).collect();
        merge_order(&[], &target, &leaving, &[]).unwrap().first
    }

    #[test]
    fn consumers_leave_before_what_they_need() {
        // Name order would remove the library first.
        let installed = vec![pkg("app/a-lib-1", ""), pkg("app/z-prog-1", "app/a-lib")];
        assert_eq!(
            order(installed, &["app/a-lib-1", "app/z-prog-1"]),
            ["app/z-prog-1", "app/a-lib-1"]
        );
    }

    #[test]
    fn a_chain_unwinds_from_its_far_end() {
        let installed = vec![
            pkg("app/a-1", ""),
            pkg("app/m-1", "app/a"),
            pkg("app/z-1", "app/m"),
        ];
        assert_eq!(
            order(installed, &["app/a-1", "app/m-1", "app/z-1"]),
            ["app/z-1", "app/m-1", "app/a-1"]
        );
    }

    #[test]
    fn a_post_dependency_orders_nothing() {
        // vim PDEPENDs on its plugin and the plugin RDEPENDs on vim: the plugin goes first.
        let installed = vec![
            post(pkg("app-editors/vim-1", ""), "app-vim/gentoo-syntax"),
            pkg("app-vim/gentoo-syntax-1", "|| ( >=app-editors/vim-1 )"),
        ];
        assert_eq!(
            order(installed, &["app-editors/vim-1", "app-vim/gentoo-syntax-1"]),
            ["app-vim/gentoo-syntax-1", "app-editors/vim-1"]
        );
    }

    #[test]
    fn a_soname_consumer_goes_before_its_provider() {
        let installed = vec![
            soname(pkg("app/a-lib-1", ""), &["libx.so.1"], &[]),
            soname(pkg("app/z-prog-1", ""), &[], &["libx.so.1"]),
        ];
        assert_eq!(
            order(installed, &["app/a-lib-1", "app/z-prog-1"]),
            ["app/z-prog-1", "app/a-lib-1"]
        );
    }

    #[test]
    fn a_cycle_falls_back_to_name_order() {
        let installed = vec![pkg("app/a-1", "app/b"), pkg("app/b-1", "app/a")];
        assert_eq!(
            order(installed, &["app/b-1", "app/a-1"]),
            ["app/a-1", "app/b-1"]
        );
    }

    #[test]
    fn packages_staying_installed_do_not_hold_up_a_removal() {
        let installed = vec![
            pkg("app/a-1", ""),
            pkg("app/b-1", "app/a"),
            pkg("app/c-1", ""),
        ];
        assert_eq!(
            order(installed, &["app/c-1", "app/a-1"]),
            ["app/a-1", "app/c-1"]
        );
    }

    #[test]
    fn install_dependencies_override_rank_and_strong_blockers_leave_before_setup() {
        let mut app = pkg("app/gui-1", "!!app/old");
        app.idepend = "app/tool".into();
        let target = target(vec![pkg("app/old-1", "")], &[], &[]);
        let plan = merge_order(
            &[app, pkg("app/tool-1", "")],
            &target,
            &["app/old-1".into()],
            &[0, 1],
        )
        .unwrap();
        assert!(plan.first.is_empty());
        let [tool, gui] = plan.steps.as_slice() else {
            panic!("expected two steps")
        };
        assert_eq!((tool.new, gui.new), (1, 0));
        assert_eq!(gui.before, ["app/old-1"]);
        assert!(gui.after.is_empty());
    }

    #[test]
    fn install_cycles_fail_even_though_runtime_cycles_are_allowed() {
        let mut packages = [pkg("app/a-1", "app/b"), pkg("app/b-1", "app/a")];
        let target = target(vec![], &[], &[]);
        assert!(merge_order(&packages, &target, &[], &[0, 1]).is_ok());
        for package in &mut packages {
            package.idepend = std::mem::take(&mut package.rdepend);
        }
        let Err(error) = merge_order(&packages, &target, &[], &[0, 1]) else {
            panic!("accepted cycle")
        };
        assert!(error.to_string().contains("install-time dependency cycle"));
    }

    #[test]
    fn a_removal_only_plan_schedules_consumers_first() {
        let target = target(
            vec![pkg("app/a-lib-1", ""), pkg("app/z-prog-1", "app/a-lib")],
            &[],
            &[],
        );
        let remove = ["app/a-lib-1".to_string(), "app/z-prog-1".to_string()];
        let plan = merge_order(&[], &target, &remove, &[]).unwrap();
        assert_eq!(plan.first, ["app/z-prog-1", "app/a-lib-1"]);
        assert!(plan.steps.is_empty());
    }
}
