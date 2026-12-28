//! Day-to-day operations on an installed app root. Both resolve to an ordinary
//! lock and go through the same preflight, snapshot and audit as `install`.
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};

use super::{
    Flags, PreflightGuard, apply, conclude,
    plan::{describe, installed_by_slot},
};
use crate::{
    Cli, LockArgs, RemoveArgs, UpdateArgs, UpdateSource,
    atom::{Atom, split_cpv, version_cmp},
    binhost_of, create_lock, input,
    lockfile::{self, Lockfile},
    model::{Package, Target},
    resolve_index,
    rootfs::Tree,
    solver::{self, Policy},
    source::{InstallScratch, fingerprint, publish},
    transaction,
    ui::{self, Event, Operation, Stage},
};

const WORLD: &str = "var/lib/portage/world";

pub(super) fn app_root(cli: &Cli, verb: &str) -> Result<PathBuf> {
    let root = cli.root.canonicalize()?;
    ensure!(
        root == cli.root,
        "{verb} needs an absolute root mountpoint without symlinks"
    );
    Ok(root)
}

/// Installed builds named by an atom. A bare `cat/name` names every slot.
fn matching<'a>(target: &'a Target, atom: &str) -> Result<Vec<&'a Package>> {
    let parsed = Atom::parse(atom).map_err(anyhow::Error::msg)?;
    ensure!(!parsed.blocker, "{atom} is a blocker, not a package");
    let mut found = Vec::new();
    for pkg in &target.installed {
        if solver::matches_request(&parsed, pkg).map_err(anyhow::Error::msg)? {
            found.push(pkg);
        }
    }
    Ok(found)
}

// ---- update --------------------------------------------------------------

/// Qualified names that may move to a newer version.
fn upgrade_set(target: &Target, atoms: &[String]) -> Result<Vec<String>> {
    let mut names = BTreeSet::new();
    if atoms.is_empty() {
        for atom in &target.world {
            let parsed = Atom::parse(atom).map_err(anyhow::Error::msg)?;
            if !parsed.blocker && !matching(target, atom)?.is_empty() {
                names.insert(parsed.cp);
            }
        }
        ensure!(
            !names.is_empty(),
            "the world holds no installed package to update. Name the packages to update"
        );
    } else {
        for atom in atoms {
            let found = matching(target, atom)?;
            ensure!(
                !found.is_empty(),
                "{atom} is not installed. Use rediman install to add it"
            );
            for pkg in found {
                names.insert(
                    split_cpv(&pkg.cpv)
                        .map_err(anyhow::Error::msg)?
                        .0
                        .to_owned(),
                );
            }
        }
    }
    Ok(names.into_iter().collect())
}

impl UpdateSource {
    pub(super) fn plan(&self) -> LockArgs {
        LockArgs {
            atoms: Vec::new(),
            apps_list: None,
            index: self.index.clone(),
            binhost: self.binhost.clone(),
            config: self.config.clone(),
            frozen: false,
            stage3: None,
            app_repo: None,
        }
    }
}

#[derive(serde::Serialize)]
struct Upgrade<'a> {
    name: String,
    current: &'a str,
    available: &'a str,
    bytes: u64,
}

/// Report only same-slot version increases. The index is sufficient for a
/// catalog, including offline when a package archive isn't in the cache.
pub fn list_updates(cli: &Cli, source: &UpdateSource) -> Result<()> {
    let root = app_root(cli, "list-updates")?;
    // Release the app dataset before waiting for the network.
    let inputs = transaction::inspect(&root, || {
        let target = input::read_target(&root)?;
        if target.world.is_empty() {
            return Ok(None);
        }
        let binhost = binhost_of(cli, source.binhost.as_ref(), None)?;
        Ok(Some((target, binhost)))
    })?;
    let mut updates = Vec::new();
    let Some((target, binhost)) = inputs else {
        return super::print_query(&updates);
    };
    let upgrade = upgrade_set(&target, &[])?;
    let policy = source.plan().policy()?;
    let (index, _) = cli.repository(&binhost)?.index(source.index.as_deref())?;
    let (selected, _) = resolve_index(index.records.iter(), &target, &[], &upgrade, &policy)?;
    let by_slot = installed_by_slot(&target)?;
    for record in selected {
        let (cp, available) = split_cpv(&record.package.cpv).map_err(anyhow::Error::msg)?;
        let slot = solver::primary_slot(&record.package.slot);
        let Some(old) = by_slot.get(&(cp, slot)) else {
            continue;
        };
        let (_, current) = split_cpv(&old.cpv).map_err(anyhow::Error::msg)?;
        if version_cmp(available, current).is_gt() {
            updates.push(Upgrade {
                name: format!("{cp}:{slot}"),
                current,
                available,
                bytes: record.size,
            });
        }
    }
    updates.sort_by(|a, b| a.name.cmp(&b.name));
    super::print_query(&updates)
}

pub fn update(cli: &Cli, args: &UpdateArgs) -> Result<()> {
    // A pretend run only prints its plan.
    if args.pretend {
        return update_run(cli, args);
    }
    let target = cli.root.display().to_string();
    ui::guarded(cli.ui_request(), Operation::Update, &target, || {
        update_run(cli, args)
    })
}

fn update_run(cli: &Cli, args: &UpdateArgs) -> Result<()> {
    ui::emit(Event::Start(Stage::Resolve));
    let root = app_root(cli, "update")?;
    // A pretend run only reads, so it shares the lock and never takes a snapshot.
    let _shared = args
        .pretend
        .then(|| transaction::read_lock(&root))
        .transpose()?;
    let access = (!args.pretend)
        .then(|| PreflightGuard::acquire(&root, args.skip_phases, args.check))
        .transpose()?;
    let scratch = access
        .as_ref()
        .map(|_| InstallScratch::new(&root))
        .transpose()?;
    let target = input::read_target(&root)?;
    let atoms = crate::names::resolve(&args.atoms, target.installed.iter(), "not installed")?;
    let upgrade = upgrade_set(&target, &atoms)?;
    let plan = args.source.plan();
    let repo = cli.repository(&binhost_of(cli, plan.binhost.as_ref(), None)?)?;
    let repo = match &scratch {
        Some(scratch) => repo.for_install(scratch, &root)?,
        None => repo,
    };
    let lock = create_lock(cli, &plan, &target, Vec::new(), &upgrade, &repo)?;
    if lock.package.is_empty() && lock.remove.is_empty() {
        conclude("Nothing to update.".into());
        return Ok(());
    }
    let changes = describe(&lock, &target)?;
    ui::emit_with(|| Event::Done {
        stage: Stage::Resolve,
        detail: changes.summary(),
    });
    changes.show();
    let Some(access) = access else {
        if let Some(path) = &args.save_lock {
            publish(path, toml::to_string(&lock)?.as_bytes())?;
            println!("Saved the update lock to {}.", path.display());
        } else {
            println!("Pretend run: nothing was changed.");
        }
        return Ok(());
    };
    let flags = Flags {
        #[cfg(feature = "portage-bridge")]
        bridge: false,
        check_only: args.check,
        skip_phases: args.skip_phases,
        replace_unowned: args.replace_unowned,
    };
    apply(root, access, &repo, lock, target, flags)
}

// ---- remove --------------------------------------------------------------

/// A removal-only lock. Nothing is resolved or downloaded: the lock names the
/// builds to unmerge, and the same final-state validation as every install
/// proves that nothing left behind needs them.
pub(super) fn removal_lock(
    cli: &Cli,
    tree: &Tree,
    target: &Target,
    atoms: &[String],
    binhost: Option<&String>,
) -> Result<Lockfile> {
    let mut leaving = BTreeSet::new();
    for atom in atoms {
        let found = matching(target, atom)?;
        ensure!(!found.is_empty(), "{atom} is not installed");
        leaving.extend(found.iter().map(|p| p.cpv.clone()));
    }
    let (gone, kept): (Vec<_>, Vec<_>) = target
        .installed
        .iter()
        .partition(|pkg| leaving.contains(&pkg.cpv));
    // An atom in the world file leaves with the last build it names. One that
    // arrives through a package set cannot be edited, so it blocks the removal.
    let literal: BTreeSet<String> =
        String::from_utf8(tree.read_optional(Path::new(WORLD))?.unwrap_or_default())?
            .lines()
            .map(|l| l.trim().to_owned())
            .collect();
    let mut deselect = Vec::new();
    for atom in &target.world {
        let parsed = solver::root_atom(atom).map_err(anyhow::Error::msg)?;
        let names = |set: &[&Package]| -> Result<bool> {
            for pkg in set {
                if solver::matches_request(&parsed, pkg).map_err(anyhow::Error::msg)? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        if names(&gone)? && !names(&kept)? {
            ensure!(
                literal.contains(atom),
                "{atom} comes from a package set in /etc/portage/sets and still requires it. \
                 Edit the set first"
            );
            deselect.push(atom.clone());
        }
    }
    let lock = Lockfile {
        lock_version: 1,
        binhost: binhost_of(cli, binhost, None)?,
        index_timestamp: 0,
        index_blake2b: fingerprint(b""),
        index_repo_revisions: BTreeMap::new(),
        target_blake2b: lockfile::target_hash(target)?,
        stage3_sha256: None,
        app_repo_revision: None,
        requests: Vec::new(),
        policy: Policy::default(),
        remove: leaving.iter().cloned().collect(),
        unmerge: leaving.into_iter().collect(),
        deselect,
        package: Vec::new(),
    };
    lockfile::validate(&lock, target, &[]).map_err(|err| {
        err.context(format!(
            "cannot remove {}: something still installed needs it",
            atoms.join(" ")
        ))
    })?;
    Ok(lock)
}

pub fn remove(cli: &Cli, args: &RemoveArgs) -> Result<()> {
    if args.pretend {
        return remove_run(cli, args);
    }
    let target = cli.root.display().to_string();
    ui::guarded(cli.ui_request(), Operation::Remove, &target, || {
        remove_run(cli, args)
    })
}

fn remove_run(cli: &Cli, args: &RemoveArgs) -> Result<()> {
    ui::emit(Event::Start(Stage::Resolve));
    let root = app_root(cli, "remove")?;
    let _shared = args
        .pretend
        .then(|| transaction::read_lock(&root))
        .transpose()?;
    let access = (!args.pretend)
        .then(|| PreflightGuard::acquire(&root, args.skip_phases, args.check))
        .transpose()?;
    let scratch = access
        .as_ref()
        .map(|_| InstallScratch::new(&root))
        .transpose()?;
    let target = input::read_target(&root)?;
    let tree = Tree::open(&root)?;
    let atoms = crate::names::resolve(&args.atoms, target.installed.iter(), "not installed")?;
    let lock = removal_lock(cli, &tree, &target, &atoms, args.binhost.as_ref())?;
    let changes = describe(&lock, &target)?;
    ui::emit_with(|| Event::Done {
        stage: Stage::Resolve,
        detail: format!("{}; nothing that stays needs them", changes.summary()),
    });
    changes.show();
    let Some(access) = access else {
        println!("Pretend run: nothing was changed.");
        return Ok(());
    };
    // Only a package with removal hooks reads its original archive back.
    let repo = cli.repository(&lock.binhost)?;
    let repo = match &scratch {
        Some(scratch) => repo.for_install(scratch, &root)?,
        None => repo,
    };
    let flags = Flags {
        #[cfg(feature = "portage-bridge")]
        bridge: false,
        check_only: args.check,
        skip_phases: args.skip_phases,
        replace_unowned: false,
    };
    apply(root, access, &repo, lock, target, flags).with_context(|| {
        format!(
            "remove {}. A package whose removal hooks are not approved for this root \
                 needs gentoo-root emerge --unmerge",
            atoms.join(" ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        lockfile::LockedPackage,
        testutil::{pkg, target},
    };
    use clap::Parser;

    fn cli() -> Cli {
        Cli::parse_from(["rediman", "--root", "/nonexistent", "verify"])
    }

    fn locked(cpv: &str, slot: &str) -> LockedPackage {
        LockedPackage {
            cpv: cpv.into(),
            build_id: 1,
            build_time: 1,
            repository: "gentoo".into(),
            slot: slot.into(),
            chost: "x86_64-pc-linux-gnu".into(),
            path: format!("{cpv}.gpkg.tar"),
            size: 1,
            md5: "0".repeat(32),
            blake2b: "0".repeat(128),
            use_flags: Default::default(),
            reason: "dependency".into(),
        }
    }

    fn world_tree(world: &str) -> (tempfile::TempDir, Tree) {
        let dir = tempfile::tempdir().unwrap();
        let tree = Tree::open(dir.path()).unwrap();
        tree.write(Path::new(WORLD), world.as_bytes(), 0o644)
            .unwrap();
        (dir, tree)
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn plan(target: &Target, world_file: &str, atoms: &[&str]) -> Result<Lockfile> {
        let (_dir, tree) = world_tree(world_file);
        let binhost = "https://binhost.invalid/".to_string();
        removal_lock(&cli(), &tree, target, &strings(atoms), Some(&binhost))
    }

    fn failure(result: Result<Lockfile>) -> String {
        format!("{:#}", result.unwrap_err())
    }

    // ---- update ----

    #[test]
    fn updating_everything_means_the_installed_world_entries() {
        let t = target(
            vec![pkg("app/foo-1", ""), pkg("app/bar-1", "")],
            &["app/foo", "app/not-installed", ">=app/bar-1"],
            &[],
        );
        assert_eq!(upgrade_set(&t, &[]).unwrap(), ["app/bar", "app/foo"]);
    }

    #[test]
    fn updating_an_empty_world_asks_for_package_names() {
        let t = target(vec![pkg("app/foo-1", "")], &[], &[]);
        let err = upgrade_set(&t, &[]).unwrap_err().to_string();
        assert!(err.contains("Name the packages to update"), "{err}");
    }

    #[test]
    fn named_packages_must_be_installed_and_are_deduplicated() {
        let t = target(vec![pkg("app/foo-1", "")], &[], &[]);
        assert_eq!(
            upgrade_set(&t, &strings(&["app/foo", "app/foo:0"])).unwrap(),
            ["app/foo"]
        );
        let err = upgrade_set(&t, &strings(&["app/new"]))
            .unwrap_err()
            .to_string();
        assert!(err.contains("app/new is not installed"), "{err}");
    }

    #[test]
    fn the_plan_names_each_kind_of_change() {
        let t = target(
            vec![
                pkg("app/up-1", ""),
                pkg("app/down-2", ""),
                pkg("app/same-1", ""),
                pkg("app/blocked-1", ""),
                pkg("app/asked-1", ""),
            ],
            &[],
            &[],
        );
        let mut lock = crate::testutil::lock_for(
            &t,
            &[
                "app/up-1",
                "app/down-2",
                "app/same-1",
                "app/blocked-1",
                "app/asked-1",
            ],
            &["app/asked-1"],
            &["app/asked"],
        );
        lock.package = vec![
            locked("app/up-2", "0"),
            locked("app/down-1", "0"),
            locked("app/same-1", "0/1"),
            locked("app/fresh-3", "0"),
        ];
        let changes = describe(&lock, &t).unwrap();
        assert_eq!(
            changes.summary(),
            "1 upgrade, 1 downgrade, 1 rebuild, 1 new package, 1 blocker removed, 1 package removed, 1 world entry dropped"
        );
        assert_eq!(
            changes.lines,
            [
                "upgrade  app/up:0 1 -> 2",
                "downgrade app/down:0 2 -> 1",
                "rebuild  app/same:0 1",
                "install  app/fresh-3 (dependency)",
                "unmerge  app/blocked-1",
                "remove   app/asked-1",
                "deselect app/asked",
            ]
        );
    }

    #[test]
    fn a_new_slot_is_an_install_not_an_upgrade() {
        let t = target(vec![pkg("lang/py-3.12", "")], &[], &[]);
        let mut lock = crate::testutil::lock_for(&t, &[], &[], &[]);
        lock.package = vec![locked("lang/py-3.13", "3.13")];
        assert_eq!(
            describe(&lock, &t).unwrap().lines,
            ["install  lang/py-3.13 (dependency)"]
        );
    }

    // ---- remove ----

    #[test]
    fn removing_a_leaf_writes_a_removal_only_lock() {
        let t = target(vec![pkg("app/foo-1", ""), pkg("app/keep-1", "")], &[], &[]);
        let lock = plan(&t, "", &["app/foo"]).unwrap();
        assert_eq!(lock.remove, ["app/foo-1"]);
        assert_eq!(lock.unmerge, ["app/foo-1"]);
        assert!(lock.package.is_empty() && lock.requests.is_empty() && lock.deselect.is_empty());
        assert_eq!(lock.target_blake2b, lockfile::target_hash(&t).unwrap());
    }

    #[test]
    fn a_bare_atom_removes_every_slot_and_a_slot_atom_only_one() {
        let slotted = Package {
            slot: "2".into(),
            ..pkg("app/foo-2", "")
        };
        let t = target(vec![pkg("app/foo-1", ""), slotted], &[], &[]);
        assert_eq!(
            plan(&t, "", &["app/foo"]).unwrap().remove,
            ["app/foo-1", "app/foo-2"]
        );
        assert_eq!(plan(&t, "", &["app/foo:2"]).unwrap().remove, ["app/foo-2"]);
    }

    #[test]
    fn several_atoms_and_repeats_name_each_build_once() {
        let t = target(vec![pkg("app/a-1", ""), pkg("app/b-1", "")], &[], &[]);
        let lock = plan(&t, "", &["app/b", "app/a", "app/b"]).unwrap();
        assert_eq!(lock.remove, ["app/a-1", "app/b-1"]);
    }

    #[test]
    fn a_world_entry_that_only_named_the_removed_build_is_deselected() {
        let t = target(
            vec![pkg("app/foo-1", ""), pkg("app/bar-1", "")],
            &["app/foo", "app/bar"],
            &[],
        );
        let lock = plan(&t, "app/foo\napp/bar\n", &["app/foo"]).unwrap();
        assert_eq!(lock.deselect, ["app/foo"]);
    }

    #[test]
    fn a_world_entry_another_build_still_satisfies_stays() {
        let slotted = Package {
            slot: "2".into(),
            ..pkg("app/foo-2", "")
        };
        let t = target(vec![pkg("app/foo-1", ""), slotted], &["app/foo"], &[]);
        let lock = plan(&t, "app/foo\n", &["app/foo:2"]).unwrap();
        assert!(lock.deselect.is_empty(), "{:?}", lock.deselect);
    }

    #[test]
    fn a_world_entry_from_a_package_set_blocks_the_removal() {
        let t = target(vec![pkg("app/foo-1", "")], &["app/foo"], &[]);
        let text = failure(plan(&t, "", &["app/foo"]));
        assert!(
            text.contains("app/foo comes from a package set")
                && text.contains("Edit the set first"),
            "{text}"
        );
    }

    #[test]
    fn something_that_still_needs_the_package_blocks_the_removal_and_is_named() {
        let t = target(
            vec![pkg("app/user-1", "app/lib"), pkg("app/lib-1", "")],
            &["app/user"],
            &[],
        );
        let text = failure(plan(&t, "app/user\n", &["app/lib"]));
        assert!(
            text.contains("cannot remove app/lib")
                && text.contains("app/user-1 RDEPEND is unsatisfied"),
            "{text}"
        );
    }

    #[test]
    fn removing_the_consumer_and_its_library_together_is_allowed() {
        let t = target(
            vec![pkg("app/user-1", "app/lib"), pkg("app/lib-1", "")],
            &["app/user"],
            &[],
        );
        let lock = plan(&t, "app/user\n", &["app/lib", "app/user"]).unwrap();
        assert_eq!(lock.remove, ["app/lib-1", "app/user-1"]);
        assert_eq!(lock.deselect, ["app/user"]);
    }

    #[test]
    fn the_profile_is_protected() {
        let t = target(vec![pkg("sys/glibc-2", "")], &[], &["sys/glibc"]);
        let text = failure(plan(&t, "", &["sys/glibc"]));
        assert!(text.contains("root sys/glibc is unsatisfied"), "{text}");
    }

    #[test]
    fn an_uninstalled_package_and_a_blocker_are_rejected() {
        let t = target(vec![pkg("app/foo-1", "")], &[], &[]);
        assert!(failure(plan(&t, "", &["app/absent"])).contains("app/absent is not installed"));
        assert!(failure(plan(&t, "", &["!app/foo"])).contains("is a blocker"));
    }
}
