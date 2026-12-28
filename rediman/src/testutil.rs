//! Small fixtures shared by the unit tests.
use std::collections::BTreeMap;

use crate::{
    lockfile::{Lockfile, target_hash},
    model::{Package, Target},
    solver::Policy,
};

/// An installed or available build in slot 0 with only a runtime dependency string.
pub fn pkg(cpv: &str, rdepend: &str) -> Package {
    Package {
        cpv: cpv.into(),
        slot: "0".into(),
        repository: "gentoo".into(),
        rdepend: rdepend.into(),
        build_id: 1,
        build_time: 1,
        ..Package::default()
    }
}

pub fn rebuilt(mut package: Package, build_id: u64) -> Package {
    package.build_id = build_id;
    package.build_time = build_id;
    package
}

pub fn post(mut package: Package, pdepend: &str) -> Package {
    package.pdepend = pdepend.into();
    package
}

pub fn soname(mut package: Package, provides: &[&str], requires: &[&str]) -> Package {
    package.provides = provides.iter().map(|s| s.to_string()).collect();
    package.requires = requires.iter().map(|s| s.to_string()).collect();
    package
}

/// A target whose profile is known and whose `@system` is `system`.
pub fn target(installed: Vec<Package>, world: &[&str], system: &[&str]) -> Target {
    Target {
        installed,
        world: world.iter().map(|s| s.to_string()).collect(),
        system: system.iter().map(|s| s.to_string()).collect(),
        system_known: true,
        ..Target::default()
    }
}

/// A lock with no archives for `target`, as `rediman remove` writes it.
pub fn lock_for(target: &Target, remove: &[&str], unmerge: &[&str], deselect: &[&str]) -> Lockfile {
    let list = |items: &[&str]| items.iter().map(|s| s.to_string()).collect();
    Lockfile {
        lock_version: 1,
        binhost: "https://binhost.invalid/".into(),
        index_timestamp: 0,
        index_blake2b: "0".repeat(128),
        index_repo_revisions: BTreeMap::new(),
        target_blake2b: target_hash(target).unwrap(),
        stage3_sha256: None,
        app_repo_revision: None,
        requests: Vec::new(),
        policy: Policy::default(),
        remove: list(remove),
        unmerge: list(unmerge),
        deselect: list(deselect),
        package: Vec::new(),
    }
}
