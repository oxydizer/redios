//! Hook-bearing transactions retain each old build until its removal phases
//! finish and expose each incoming build to later hooks through the real VDB.
#[cfg(feature = "portage-bridge")]
mod libraries;
mod runner;

use crate::{
    atom::split_cpv,
    gpkg::Verified,
    hooks::approval::Catalog,
    lockfile::{LockedPackage, Lockfile},
    model::{Package, Target},
    rootfs::Tree,
    solver::order::{self, Order},
    source::{Repository, fingerprint},
    vdb::Inventory,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[cfg(test)]
use crate::vdb;

const INSTALL_PHASES: [&str; 4] = ["pretend", "setup", "preinst", "postinst"];
const REMOVAL_PHASES: [&str; 2] = ["prerm", "postrm"];
const STORE: &str = "var/lib/rediman/phase-receipts";
fn receipt_path(cpv: &str) -> PathBuf {
    Path::new(STORE).join(format!("{cpv}.json"))
}

// Only packages with removal hooks need their signed original again.
// Keep it in the same transaction and ZFS snapshots as its receipt.
fn archive_path(cpv: &str) -> PathBuf {
    receipt_path(cpv).with_extension("gpkg.tar")
}

pub(super) fn provenance_hash(tree: &Tree, lock: &Lockfile) -> Result<String> {
    let mut receipts = BTreeMap::new();
    for entry in &lock.package {
        if let Some(receipt) = provenance(tree, &receipt_path(&entry.cpv))? {
            receipts.insert(&entry.cpv, receipt);
        }
    }
    Ok(fingerprint(&serde_json::to_vec(&receipts)?))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    binhost: String,
    build: LockedPackage,
    counter: u64,
    environment: String,
    contents: String,
    shim_revision: String,
}

/// A receipt authorizes execution of a saved shell environment. Require
/// ownership by root all the way from the dataset root to the receipt.
fn provenance(tree: &Tree, path: &Path) -> Result<Option<Provenance>> {
    provenance_owned_by(tree, path, 0)
}

fn provenance_owned_by(tree: &Tree, path: &Path, owner: u32) -> Result<Option<Provenance>> {
    trusted_record(tree, path, owner)?
        .map(serde_json::from_reader)
        .transpose()
        .map_err(Into::into)
}

pub(super) fn trusted_record(
    tree: &Tree,
    path: &Path,
    owner: u32,
) -> Result<Option<std::fs::File>> {
    use rustix::fs::OFlags;
    use std::os::unix::fs::MetadataExt;
    let Some(handle) = tree.physical(path, OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK)?
    else {
        return Ok(None);
    };
    let stat = handle.metadata()?;
    ensure!(
        stat.is_file() && stat.uid() == owner && stat.nlink() == 1 && stat.mode() & 0o022 == 0,
        "untrusted phase receipt at /{}",
        path.display()
    );
    receipt_directories(tree, path, owner)?;
    Ok(Some(handle))
}

pub(super) fn receipt_directories(tree: &Tree, path: &Path, owner: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    for parent in path.ancestors().skip(1) {
        let meta = tree.dir(parent)?.metadata()?;
        ensure!(
            meta.uid() == owner && meta.mode() & 0o022 == 0,
            "untrusted phase receipt directory /{}",
            parent.display()
        );
    }
    Ok(())
}

pub fn forget(tree: &Tree, cpv: &str, changed: &mut BTreeSet<PathBuf>) -> Result<()> {
    for path in [receipt_path(cpv), archive_path(cpv)] {
        if tree
            .physical(
                &path,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::NOFOLLOW,
            )?
            .is_some()
        {
            let (dir, name) = tree.parent(&path)?;
            rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty())?;
            changed.insert(path);
        }
    }
    Ok(())
}

/// A removal approval whose package no longer matches the build it was issued for.
pub struct Stale {
    pub cpv: String,
    pub reason: String,
    /// The receipt is about a different install. A shim revision mismatch is
    /// reported but kept, as it says nothing about the installed files.
    pub discard: bool,
}

fn receipted(tree: &Tree) -> Result<Vec<String>> {
    use rustix::fs::OFlags;
    let store = Path::new(STORE);
    let Some(root) = tree.physical(store, OFlags::RDONLY | OFlags::DIRECTORY)? else {
        return Ok(Vec::new());
    };
    let listing = |dir: &std::fs::File| -> Result<Vec<std::fs::DirEntry>> {
        use std::os::fd::AsRawFd;
        Ok(
            std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))?
                .collect::<std::io::Result<_>>()?,
        )
    };
    let mut cpvs = Vec::new();
    for category in listing(&root)? {
        let Some(name) = category.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !category.file_type()?.is_dir() {
            continue;
        }
        for entry in listing(&tree.dir(&store.join(&name))?)? {
            if let Some(pf) = entry
                .file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".json"))
            {
                cpvs.push(format!("{name}/{pf}"));
            }
        }
    }
    cpvs.sort();
    Ok(cpvs)
}

/// Compare every stored receipt with the VDB as an external emerge left it.
pub fn stale(tree: &Tree, inventory: &Inventory) -> Result<Vec<Stale>> {
    stale_owned_by(tree, inventory, 0)
}

fn stale_owned_by(tree: &Tree, inventory: &Inventory, owner: u32) -> Result<Vec<Stale>> {
    let mut found = Vec::new();
    for cpv in receipted(tree)? {
        let note = |reason: &str, discard: bool| Stale {
            cpv: cpv.clone(),
            reason: reason.to_owned(),
            discard,
        };
        let Some(installed) = inventory.get(&cpv) else {
            found.push(note("the package is no longer installed", true));
            continue;
        };
        let receipt = match provenance_owned_by(tree, &receipt_path(&cpv), owner) {
            Ok(Some(receipt)) => receipt,
            Ok(None) => continue,
            Err(err) => {
                found.push(Stale {
                    reason: format!("unusable receipt: {err:#}"),
                    ..note("", true)
                });
                continue;
            }
        };
        let dir = Path::new("var/db/pkg").join(&cpv);
        let saved = |name: &str| tree.read_optional(&dir.join(name)).ok().flatten();
        let digest = |name: &str| saved(name).map(|bytes| fingerprint(&bytes));
        let md5 = saved("BINPKGMD5").map(|v| String::from_utf8_lossy(&v).trim().to_owned());
        let reason = if receipt.build.cpv != cpv || receipt.counter != installed.counter {
            Some("the package was reinstalled outside rediman")
        } else if md5.as_deref() != Some(receipt.build.md5.as_str()) {
            Some("the installed artifact is not the approved one")
        } else if digest("environment.bz2").as_deref() != Some(receipt.environment.as_str()) {
            Some("the saved build environment changed")
        } else if digest("CONTENTS").as_deref() != Some(receipt.contents.as_str()) {
            Some("the recorded file list changed")
        } else {
            None
        };
        if let Some(reason) = reason {
            found.push(note(reason, true));
        } else if receipt.shim_revision != crate::hooks::sandbox::revision() {
            found.push(note("a different sandbox revision approved it", false));
        }
    }
    Ok(found)
}

/// Drop removal approvals that no longer describe what is installed. Their
/// packages' removal hooks then need the fallback emerge, as before.
pub fn prune(tree: &Tree, inventory: &Inventory, changed: &mut BTreeSet<PathBuf>) -> Result<()> {
    prune_owned_by(tree, inventory, changed, 0)
}

fn prune_owned_by(
    tree: &Tree,
    inventory: &Inventory,
    changed: &mut BTreeSet<PathBuf>,
    owner: u32,
) -> Result<()> {
    for entry in stale_owned_by(tree, inventory, owner)?
        .into_iter()
        .filter(|s| s.discard)
    {
        forget(tree, &entry.cpv, changed)?;
    }
    Ok(())
}

struct Build {
    #[cfg(feature = "portage-bridge")]
    bridge: Option<std::rc::Rc<Verified>>,
    #[cfg(feature = "portage-bridge")]
    empty_framework: bool,
    context: &'static str,
    phases: BTreeSet<String>,
    inherited_eclasses: String,
    archive_digest: String,
    environment: Vec<u8>,
}
impl Build {
    fn new(
        archive: &std::rc::Rc<Verified>,
        #[cfg(feature = "portage-bridge")] bridge: bool,
    ) -> Result<Self> {
        let phases = archive
            .metadata
            .get("DEFINED_PHASES")
            .filter(|phases| !phases.trim().is_empty())
            .context("missing usable signed DEFINED_PHASES")?;
        Ok(Self {
            #[cfg(feature = "portage-bridge")]
            bridge: bridge.then(|| archive.clone()),
            #[cfg(feature = "portage-bridge")]
            empty_framework: false,
            context: "install",
            phases: phases.split_whitespace().map(str::to_owned).collect(),
            inherited_eclasses: archive
                .vdb
                .get("INHERITED")
                .map(|bytes| std::str::from_utf8(bytes))
                .transpose()?
                .unwrap_or("")
                .to_owned(),
            archive_digest: archive.blake2b.clone(),
            environment: archive
                .vdb
                .get("environment.bz2")
                .context("missing signed build environment")?
                .clone(),
        })
    }
    fn runs(&self, phase: &str) -> bool {
        #[cfg(feature = "portage-bridge")]
        if self.bridge.is_some() && phase != "pretend" {
            // Keep paired phases together. Setup can define functions or
            // change state used by preinst. Postinst publishes the saved env.
            let pair = match phase {
                "setup" | "preinst" => ["setup", "preinst"],
                "prerm" | "postrm" => REMOVAL_PHASES,
                _ => return true,
            };
            return !self.empty_framework || self.has_any_phase(&pair);
        }
        self.phases.contains(phase)
    }
    fn retain_environment(&self) -> bool {
        // The bridge runs the Portage removal framework even for a build
        // without a declared removal function. It needs the original signed
        // inputs and the environment left by the matching postinst.
        #[cfg(feature = "portage-bridge")]
        if self.bridge.is_some() {
            return true;
        }
        self.has_any_phase(&REMOVAL_PHASES)
    }
    fn has_any_phase(&self, phases: &[&str]) -> bool {
        phases.iter().any(|phase| self.phases.contains(*phase))
    }
}

/// Fetch original archives while applications can still use the dataset. The
/// exclusive preflight checks the current receipt and VDB again before use.
pub(super) fn prepare_outgoing(tree: &Tree, lock: &Lockfile, repo: &Repository) -> Result<()> {
    for cpv in &lock.remove {
        if let Some(receipt) = provenance(tree, &receipt_path(cpv))? {
            let retained = trusted_record(tree, &archive_path(cpv), 0)?;
            let legacy = retained.is_none();
            repo.original(&receipt.build, retained).with_context(|| {
                if legacy {
                    format!(
                        "no retained archive for {cpv}; supply the original {} under --pkgdir",
                        receipt.build.path
                    )
                } else {
                    format!("prepare retained archive for {cpv}")
                }
            })?;
        }
    }
    Ok(())
}

pub struct Lifecycle {
    #[cfg(feature = "portage-bridge")]
    libraries: Option<libraries::Plan>,
    catalog: Catalog,
    incoming_builds: Vec<Build>,
    outgoing_builds: BTreeMap<String, Build>,
    order: Order,
}

impl Lifecycle {
    pub(super) fn retained_bytes(&self, lock: &Lockfile) -> Result<u64> {
        self.incoming_builds
            .iter()
            .zip(&lock.package)
            .filter(|(build, _)| build.retain_environment())
            .try_fold(0u64, |sum, (_, entry)| {
                sum.checked_add(entry.size)
                    .context("retained archive size overflow")
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn preflight(
        tree: &Tree,
        target: &Target,
        inventory: &Inventory,
        archives: &[(String, std::rc::Rc<Verified>)],
        packages: &[Package],
        lock: &Lockfile,
        repository: &Repository,
        #[cfg(feature = "portage-bridge")] bridge: bool,
    ) -> Result<Option<Self>> {
        let catalog = Catalog::load()?;
        let mut incoming_builds = Vec::new();
        #[cfg(feature = "portage-bridge")]
        let mut needs_lifecycle = bridge;
        #[cfg(not(feature = "portage-bridge"))]
        let mut needs_lifecycle = false;
        let revision = crate::hooks::sandbox::revision();
        #[cfg(feature = "portage-bridge")]
        let revision = if bridge {
            crate::hooks::bridge::revision()
        } else {
            revision
        };
        for (cpv, archive) in archives {
            let build = Build::new(
                archive,
                #[cfg(feature = "portage-bridge")]
                bridge,
            )
            .with_context(|| format!("preflight {cpv}"))?;
            needs_lifecycle |=
                build.has_any_phase(&INSTALL_PHASES) || build.has_any_phase(&REMOVAL_PHASES);
            incoming_builds.push(build);
        }
        let mut outgoing_builds = BTreeMap::new();
        for cpv in &lock.remove {
            let installed = inventory.get(cpv).context("missing replaced VDB entry")?;
            let receipt = provenance(tree, &receipt_path(cpv))?;
            let has_removal_hook = REMOVAL_PHASES
                .iter()
                .any(|phase| installed.phases.contains(*phase));
            if !has_removal_hook && receipt.is_none() {
                continue;
            }
            let provenance = receipt.with_context(|| {
                format!(
                    "{cpv} requires a removal hook but has no native phase receipt; use gentoo-root emerge"
                )
            })?;
            ensure!(
                provenance.build.cpv == *cpv
                    && provenance.counter == installed.counter
                    && provenance.shim_revision == revision,
                "stale phase receipt for {cpv}; use gentoo-root emerge"
            );
            let locked_build = &provenance.build;
            let archive = repository.prepared_package(locked_build)?;
            ensure!(
                locked_build.authenticate(&archive)? == installed.package,
                "{cpv} VDB differs from approved signed build"
            );
            let mut build = Build::new(
                &archive,
                #[cfg(feature = "portage-bridge")]
                bridge,
            )?;
            let vdb_directory = Path::new("var/db/pkg").join(cpv);
            build.environment = tree.read(&vdb_directory.join("environment.bz2"))?;
            ensure!(
                fingerprint(&build.environment) == provenance.environment
                    && fingerprint(&tree.read(&vdb_directory.join("CONTENTS"))?)
                        == provenance.contents
                    && std::str::from_utf8(&tree.read(&vdb_directory.join("BINPKGMD5"))?)?.trim()
                        == locked_build.md5
                    && build.phases == installed.phases,
                "saved merge state changed for {cpv}; use gentoo-root emerge"
            );
            build.context = "remove";
            outgoing_builds.insert(cpv.clone(), build);
            needs_lifecycle = true;
        }
        if !needs_lifecycle {
            return Ok(None);
        }
        // Optional helpers can change an eclass's behavior even across
        // otherwise independent, dependency-ready merges. Preserve their
        // relative order from the qualified Portage run when applicable.
        let context = if lock.remove.is_empty() {
            "install"
        } else if packages.len() == lock.remove.len()
            && packages
                .iter()
                .all(|package| lock.remove.contains(&package.cpv))
        {
            "reinstall"
        } else {
            "replace"
        };
        let schedule = catalog.schedule(
            incoming_builds
                .iter()
                .map(|build| build.archive_digest.as_str()),
            context,
        );
        let ranks: Vec<_> = incoming_builds
            .iter()
            .map(|build| {
                schedule
                    .and_then(|schedule| {
                        schedule
                            .iter()
                            .position(|digest| digest == &build.archive_digest)
                    })
                    .unwrap_or(0)
            })
            .collect();
        let order = order::merge_order(packages, target, &lock.remove, &ranks)?;
        for step in &order.steps {
            let incoming = &packages[step.new];
            for cpv in step.before.iter().chain(&step.after) {
                let previous = &inventory[cpv].package;
                if replacing_version(incoming, previous)?.is_some() {
                    let context = if incoming.cpv == *cpv {
                        "reinstall"
                    } else {
                        "replace"
                    };
                    incoming_builds[step.new].context = context;
                    if let Some(build) = outgoing_builds.get_mut(cpv) {
                        build.context = context;
                    }
                }
            }
        }
        #[cfg(feature = "portage-bridge")]
        if bridge {
            let libraries = libraries::Plan::new(tree, &order, inventory, packages, archives)?;
            let builds: Vec<_> = incoming_builds
                .iter()
                .map(|b| (b.environment.as_slice(), false))
                .chain(
                    outgoing_builds
                        .values()
                        .map(|b| (b.environment.as_slice(), true)),
                )
                .collect();
            let empty = crate::hooks::bridge::empty_framework(tree, &builds)?;
            for (build, can_skip) in incoming_builds
                .iter_mut()
                .chain(outgoing_builds.values_mut())
                .zip(empty)
            {
                build.empty_framework = can_skip;
            }
            return Ok(Some(Self {
                catalog,
                incoming_builds,
                outgoing_builds,
                order,
                libraries: Some(libraries),
            }));
        }
        for ((cpv, _), build) in archives.iter().zip(&incoming_builds) {
            for phase in INSTALL_PHASES {
                if build.phases.contains(phase) {
                    catalog.require(
                        cpv,
                        &build.archive_digest,
                        phase,
                        &build.inherited_eclasses,
                        build.context,
                    )?;
                }
            }
        }
        for (cpv, build) in &outgoing_builds {
            for phase in REMOVAL_PHASES {
                if build.phases.contains(phase) {
                    catalog.require(
                        cpv,
                        &build.archive_digest,
                        phase,
                        &build.inherited_eclasses,
                        build.context,
                    )?;
                }
            }
        }
        Ok(Some(Self {
            #[cfg(feature = "portage-bridge")]
            libraries: None,
            catalog,
            incoming_builds,
            outgoing_builds,
            order,
        }))
    }
}

fn replacing_version(incoming: &Package, installed: &Package) -> Result<Option<String>> {
    let (incoming_name, _) = split_cpv(&incoming.cpv).map_err(anyhow::Error::msg)?;
    let (installed_name, installed_version) =
        split_cpv(&installed.cpv).map_err(anyhow::Error::msg)?;
    Ok(((installed_name == incoming_name
        && crate::solver::primary_slot(&installed.slot)
            == crate::solver::primary_slot(&incoming.slot))
        || installed.cpv == incoming.cpv)
        .then(|| installed_version.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{lockfile::LockedPackage, testutil::pkg};

    const CPV: &str = "www-client/foo-1";
    const CONTENTS: &[u8] = b"obj /usr/bin/foo d41d8cd98f00b204e9800998ecf8427e 1\n";
    const MD5: &str = "0123456789abcdef0123456789abcdef";

    fn me() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        tree: Tree,
        inventory: Inventory,
    }

    fn receipt(cpv: &str, counter: u64, shim: &str) -> Provenance {
        Provenance {
            binhost: "https://binhost.invalid/".into(),
            build: LockedPackage {
                cpv: cpv.into(),
                build_id: 1,
                build_time: 1,
                repository: "gentoo".into(),
                slot: "0".into(),
                chost: "x86_64-pc-linux-gnu".into(),
                path: "www-client/foo/foo-1-1.gpkg.tar".into(),
                size: 1,
                md5: MD5.into(),
                blake2b: "0".repeat(128),
                use_flags: Default::default(),
                reason: "dependency".into(),
            },
            counter,
            environment: fingerprint(b"env"),
            contents: fingerprint(CONTENTS),
            shim_revision: shim.into(),
        }
    }

    /// One installed, receipted build, as a rediman transaction leaves it.
    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let tree = Tree::open(dir.path()).unwrap();
        add(&tree, CPV, 7, &crate::hooks::sandbox::revision());
        let mut inventory = Inventory::new();
        inventory.insert(CPV.into(), installed(CPV, 7));
        Fixture {
            _dir: dir,
            tree,
            inventory,
        }
    }

    fn installed(cpv: &str, counter: u64) -> vdb::Installed {
        vdb::Installed {
            contents: Default::default(),
            phases: Default::default(),
            counter,
            package: pkg(cpv, ""),
        }
    }

    fn add(tree: &Tree, cpv: &str, counter: u64, shim: &str) {
        let vdb = Path::new("var/db/pkg").join(cpv);
        tree.write(&vdb.join("environment.bz2"), b"env", 0o644)
            .unwrap();
        tree.write(&vdb.join("CONTENTS"), CONTENTS, 0o644).unwrap();
        tree.write(&vdb.join("BINPKGMD5"), format!("{MD5}\n").as_bytes(), 0o644)
            .unwrap();
        let path = receipt_path(cpv);
        tree.mkdirs(path.parent().unwrap()).unwrap();
        let saved = serde_json::to_vec(&receipt(cpv, counter, shim)).unwrap();
        tree.write(&path, &saved, 0o600).unwrap();
    }

    fn reasons(fixture: &Fixture) -> Vec<(String, String, bool)> {
        stale_owned_by(&fixture.tree, &fixture.inventory, me())
            .unwrap()
            .into_iter()
            .map(|s| (s.cpv, s.reason, s.discard))
            .collect()
    }

    fn one_reason(fixture: &Fixture) -> (String, bool) {
        let mut found = reasons(fixture);
        assert_eq!(found.len(), 1, "{found:?}");
        let (cpv, reason, discard) = found.remove(0);
        assert_eq!(cpv, CPV);
        (reason, discard)
    }

    #[test]
    fn a_receipt_matching_the_vdb_is_current() {
        assert!(reasons(&fixture()).is_empty());
    }

    #[test]
    fn a_reinstall_outside_rediman_stales_the_approval() {
        let mut f = fixture();
        f.inventory.get_mut(CPV).unwrap().counter = 8;
        let (reason, discard) = one_reason(&f);
        assert!(
            reason.contains("reinstalled outside rediman") && discard,
            "{reason}"
        );
    }

    #[test]
    fn a_changed_environment_contents_or_artifact_stales_the_approval() {
        let f = fixture();
        let vdb = Path::new("var/db/pkg").join(CPV);
        f.tree
            .write(&vdb.join("environment.bz2"), b"other", 0o644)
            .unwrap();
        assert!(one_reason(&f).0.contains("build environment changed"));
        f.tree
            .write(&vdb.join("environment.bz2"), b"env", 0o644)
            .unwrap();
        f.tree
            .write(&vdb.join("CONTENTS"), b"dir /usr\n", 0o644)
            .unwrap();
        assert!(one_reason(&f).0.contains("file list changed"));
        f.tree
            .write(&vdb.join("CONTENTS"), CONTENTS, 0o644)
            .unwrap();
        f.tree
            .write(
                &vdb.join("BINPKGMD5"),
                b"ffffffffffffffffffffffffffffffff\n",
                0o644,
            )
            .unwrap();
        assert!(one_reason(&f).0.contains("not the approved one"));
    }

    #[test]
    fn an_approval_for_an_uninstalled_package_is_stale() {
        let mut f = fixture();
        f.inventory.clear();
        let (reason, discard) = one_reason(&f);
        assert!(
            reason.contains("no longer installed") && discard,
            "{reason}"
        );
    }

    #[test]
    fn another_sandbox_revision_is_reported_but_kept() {
        let f = fixture();
        add(&f.tree, CPV, 7, "another-revision");
        let (reason, discard) = one_reason(&f);
        assert!(reason.contains("sandbox revision") && !discard, "{reason}");
    }

    #[test]
    fn a_receipt_the_expected_owner_did_not_write_is_discarded() {
        let f = fixture();
        let found = stale_owned_by(&f.tree, &f.inventory, me() + 1).unwrap();
        assert_eq!(found.len(), 1);
        assert!(found[0].reason.contains("unusable receipt") && found[0].discard);
    }

    #[test]
    fn pruning_removes_only_approvals_that_no_longer_match() {
        let mut f = fixture();
        let other = "www-client/bar-2";
        add(&f.tree, other, 3, &crate::hooks::sandbox::revision());
        f.inventory.insert(other.into(), installed(other, 99));
        let mut changed = BTreeSet::new();
        prune_owned_by(&f.tree, &f.inventory, &mut changed, me()).unwrap();
        assert!(
            f.tree
                .physical(&receipt_path(CPV), rustix::fs::OFlags::PATH)
                .unwrap()
                .is_some()
        );
        assert!(
            f.tree
                .physical(&receipt_path(other), rustix::fs::OFlags::PATH)
                .unwrap()
                .is_none()
        );
        assert_eq!(changed, BTreeSet::from([receipt_path(other)]));
    }

    #[test]
    fn pruning_keeps_an_approval_issued_by_another_sandbox_revision() {
        let f = fixture();
        add(&f.tree, CPV, 7, "another-revision");
        prune_owned_by(&f.tree, &f.inventory, &mut BTreeSet::new(), me()).unwrap();
        assert!(
            f.tree
                .physical(&receipt_path(CPV), rustix::fs::OFlags::PATH)
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn no_receipt_store_means_nothing_is_stale() {
        let dir = tempfile::tempdir().unwrap();
        let tree = Tree::open(dir.path()).unwrap();
        assert!(
            stale_owned_by(&tree, &Inventory::new(), me())
                .unwrap()
                .is_empty()
        );
    }
}
