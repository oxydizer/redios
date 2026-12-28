//! Human-readable plans. Keep the change kind until the final rendering step
//! so summary counts are independent of wording and column alignment.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;

use super::plural;
use crate::{
    atom::{split_cpv, version_cmp},
    lockfile::Lockfile,
    model::{Package, Target},
    ui::{self, Event},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Upgrade,
    Downgrade,
    Rebuild,
    Install,
    Remove,
    Unmerge,
    Deselect,
}

impl Kind {
    fn labels(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Upgrade => ("upgrade", "upgrade", "upgrades"),
            Self::Downgrade => ("downgrade", "downgrade", "downgrades"),
            Self::Rebuild => ("rebuild", "rebuild", "rebuilds"),
            Self::Install => ("install", "new package", "new packages"),
            Self::Remove => ("remove", "package removed", "packages removed"),
            Self::Unmerge => ("unmerge", "blocker removed", "blockers removed"),
            Self::Deselect => ("deselect", "world entry dropped", "world entries dropped"),
        }
    }
}

#[derive(Default)]
pub(super) struct Plan {
    pub(super) lines: Vec<String>,
    // Preserve the order in which each kind first appeared.
    counts: Vec<(Kind, usize)>,
}

impl Plan {
    fn push(&mut self, kind: Kind, detail: impl std::fmt::Display) {
        let (label, _, _) = kind.labels();
        self.lines.push(format!("{label:<8} {detail}"));
        match self.counts.iter_mut().find(|(key, _)| *key == kind) {
            Some((_, count)) => *count += 1,
            None => self.counts.push((kind, 1)),
        }
    }

    pub(super) fn summary(&self) -> String {
        self.counts
            .iter()
            .map(|&(kind, count)| {
                let (_, singular, multiple) = kind.labels();
                plural(count, singular, multiple)
            })
            .collect::<Vec<_>>()
            .join(", ")
    }

    pub(super) fn show(self) {
        if ui::active() {
            ui::emit(Event::Plan(self.lines));
        } else {
            for line in self.lines {
                println!("{line}");
            }
        }
    }
}

pub(super) fn installed_by_slot(target: &Target) -> Result<BTreeMap<(&str, &str), &Package>> {
    let mut by_slot = BTreeMap::new();
    for pkg in &target.installed {
        let (cp, _) = split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
        by_slot.insert((cp, crate::solver::primary_slot(&pkg.slot)), pkg);
    }
    Ok(by_slot)
}

pub(super) fn describe(lock: &Lockfile, target: &Target) -> Result<Plan> {
    let by_slot = installed_by_slot(target)?;
    let mut replaced = BTreeSet::new();
    let mut plan = Plan::default();
    for entry in &lock.package {
        let (cp, version) = split_cpv(&entry.cpv).map_err(anyhow::Error::msg)?;
        let slot = crate::solver::primary_slot(&entry.slot);
        let Some(old) = by_slot.get(&(cp, slot)) else {
            plan.push(
                Kind::Install,
                format_args!("{} ({})", entry.cpv, entry.reason),
            );
            continue;
        };
        replaced.insert(&old.cpv);
        let (_, old_version) = split_cpv(&old.cpv).map_err(anyhow::Error::msg)?;
        let kind = match version_cmp(version, old_version) {
            std::cmp::Ordering::Greater => Kind::Upgrade,
            std::cmp::Ordering::Less => Kind::Downgrade,
            std::cmp::Ordering::Equal => Kind::Rebuild,
        };
        if kind == Kind::Rebuild {
            plan.push(kind, format_args!("{cp}:{slot} {version}"));
        } else {
            plan.push(kind, format_args!("{cp}:{slot} {old_version} -> {version}"));
        }
    }
    for cpv in &lock.remove {
        if !replaced.contains(cpv) {
            let kind = if lock.unmerge.contains(cpv) {
                Kind::Remove
            } else {
                Kind::Unmerge
            };
            plan.push(kind, cpv);
        }
    }
    for atom in &lock.deselect {
        plan.push(Kind::Deselect, atom);
    }
    Ok(plan)
}
