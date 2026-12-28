use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::Read,
    path::Path,
    process::Command,
};

use anyhow::{Context, Result, anyhow, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    atom, gpkg, input,
    model::{Package, Record, Target},
    solver::{self, Policy, Solution},
    source::{Repository, fingerprint},
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Lockfile {
    pub lock_version: u32,
    pub binhost: String,
    pub index_timestamp: u64,
    pub index_blake2b: String,
    pub index_repo_revisions: BTreeMap<String, String>,
    pub target_blake2b: String,
    pub stage3_sha256: Option<String>,
    pub app_repo_revision: Option<String>,
    pub requests: Vec<String>,
    pub policy: Policy,
    pub remove: Vec<String>,
    /// Installed builds an administrator asked to remove (`rediman remove`),
    /// a subset of `remove`. Other removals need a blocker or a replacement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unmerge: Vec<String>,
    /// World-file atoms dropped together with the last installed build they named.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deselect: Vec<String>,
    pub package: Vec<LockedPackage>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LockedPackage {
    pub cpv: String,
    pub build_id: u64,
    pub build_time: u64,
    pub repository: String,
    pub slot: String,
    pub chost: String,
    pub path: String,
    pub size: u64,
    pub md5: String,
    pub blake2b: String,
    #[serde(rename = "use")]
    pub use_flags: BTreeSet<String>,
    pub reason: String,
}

impl LockedPackage {
    pub fn new(
        record: &Record,
        pkg: &Package,
        verified: &gpkg::Verified,
        requests: &[String],
    ) -> Result<Self> {
        let mut reason = String::from("dependency");
        for request in requests {
            let parsed = solver::root_atom(request).map_err(anyhow::Error::msg)?;
            if solver::matches_request(&parsed, pkg).map_err(anyhow::Error::msg)? {
                reason = request.clone();
                break;
            }
        }
        Ok(Self {
            cpv: pkg.cpv.clone(),
            build_id: pkg.build_id,
            build_time: pkg.build_time,
            repository: pkg.repository.clone(),
            slot: pkg.slot.clone(),
            path: record.path.clone(),
            chost: verified
                .metadata
                .get("CHOST")
                .context("signed CHOST missing")?
                .clone(),
            size: verified.size,
            md5: verified.md5.clone(),
            blake2b: verified.blake2b.clone(),
            use_flags: pkg.use_flags.clone(),
            reason,
        })
    }

    pub fn authenticate(&self, verified: &gpkg::Verified) -> Result<Package> {
        ensure!(
            verified.blake2b == self.blake2b,
            "frozen BLAKE2B mismatch for {}",
            self.cpv
        );
        ensure!(
            verified.metadata.get("CHOST") == Some(&self.chost),
            "frozen CHOST differs from signed {}",
            self.cpv
        );
        let pkg = input::signed_package(&verified.metadata)?;
        ensure!(
            self.cpv == pkg.cpv
                && self.build_id == pkg.build_id
                && self.build_time == pkg.build_time
                && self.repository == pkg.repository
                && self.slot == pkg.slot
                && self.use_flags == pkg.use_flags,
            "{}: lock fields disagree with signed metadata",
            self.cpv
        );
        Ok(pkg)
    }
}

impl Lockfile {
    pub fn read(path: &Path) -> Result<Self> {
        let text =
            fs::read_to_string(path).with_context(|| format!("read lock {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let lock: Self = toml::from_str(text).context("invalid rediman lockfile")?;
        ensure!(
            lock.lock_version == 1,
            "unsupported lock version {}",
            lock.lock_version
        );
        check_digest(&lock.index_blake2b, 128)?;
        check_digest(&lock.target_blake2b, 128)?;
        if let Some(hash) = &lock.stage3_sha256 {
            check_digest(hash, 64)?;
        }
        let mut paths = BTreeSet::new();
        let mut slots = BTreeSet::new();
        for entry in &lock.package {
            input::check_path(&entry.path)?;
            check_digest(&entry.blake2b, 128)?;
            check_digest(&entry.md5, 32)?;
            let (cp, _) = atom::split_cpv(&entry.cpv).map_err(anyhow::Error::msg)?;
            let slot = solver::primary_slot(&entry.slot);
            ensure!(
                !slot.is_empty() && slots.insert((cp, slot)) && paths.insert(&entry.path),
                "duplicate build, missing slot or duplicate archive in lock for {}",
                entry.cpv
            );
        }
        Ok(lock)
    }

    pub fn fetch(&self, repo: &Repository) -> Result<Vec<Package>> {
        ensure!(
            repo.base.as_str() == self.binhost,
            "binhost differs from frozen lock. Use --pkgdir for a local mirror"
        );
        self.package
            .iter()
            .map(|entry| {
                repo.package(&entry.path, entry.size, &entry.md5, |v| {
                    entry.authenticate(&v)
                })
                .with_context(|| format!("verify locked {}", entry.cpv))
            })
            .collect()
    }
}

fn check_digest(s: &str, len: usize) -> Result<()> {
    ensure!(
        s.len() == len
            && s.bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
        "invalid hexadecimal digest in lock"
    );
    Ok(())
}

pub fn target_hash(target: &Target) -> Result<String> {
    Ok(fingerprint(&serde_json::to_vec(target)?))
}

pub fn roots(target: &Target, requests: &[String]) -> Result<Vec<String>> {
    roots_without(target, requests, &[])
}

/// The profile's mandatory atoms, the world and the requests. An atom deselected
/// by a removal leaves the world; `@system` is never negotiable.
fn roots_without(target: &Target, requests: &[String], deselect: &[String]) -> Result<Vec<String>> {
    let mut roots = target.system.clone();
    if !target.system_known {
        roots.extend(solver::installed_roots(&target.installed).map_err(anyhow::Error::msg)?);
    }
    roots.extend(
        target
            .world
            .iter()
            .filter(|atom| !deselect.contains(atom))
            .cloned(),
    );
    roots.extend_from_slice(requests);
    roots.sort();
    roots.dedup();
    Ok(roots)
}

pub fn validate(lock: &Lockfile, target: &Target, packages: &[Package]) -> Result<()> {
    ensure!(
        target_hash(target)? == lock.target_blake2b,
        "installed VDB, roots or provided packages differ from lock"
    );
    if let Some(chost) = &target.chost {
        for entry in &lock.package {
            ensure!(
                &entry.chost == chost,
                "{} targets {}, but installed glibc uses {chost}",
                entry.cpv,
                entry.chost
            );
        }
    }
    let by_cpv: BTreeMap<_, _> = target
        .installed
        .iter()
        .enumerate()
        .map(|(i, p)| (&p.cpv, i))
        .collect();
    let removed: Vec<usize> = lock
        .remove
        .iter()
        .map(|cpv| {
            by_cpv
                .get(cpv)
                .copied()
                .ok_or_else(|| anyhow!("locked removal {cpv} is absent from target"))
        })
        .collect::<Result<_>>()?;
    let requested = requested_removals(lock, target, packages)?;
    let selection = Solution {
        selected: (0..packages.len()).collect(),
        removed,
    };
    solver::validate(
        packages,
        &target.installed,
        &target.provided,
        &roots_without(target, &lock.requests, &lock.deselect)?,
        &lock.policy,
        &selection,
        &requested,
    )
    .map_err(anyhow::Error::msg)
}

/// Positions in the target's installed list of the builds removed on request.
/// A request must name an installed build the lock removes, and a deselected
/// atom must name only builds that leave, so a lock cannot quietly drop a
/// world entry that a remaining package still satisfies.
fn requested_removals(
    lock: &Lockfile,
    target: &Target,
    packages: &[Package],
) -> Result<Vec<usize>> {
    let mut requested = Vec::new();
    for cpv in &lock.unmerge {
        ensure!(
            lock.remove.contains(cpv),
            "requested removal {cpv} is not among the locked removals"
        );
        requested.push(
            target
                .installed
                .iter()
                .position(|p| &p.cpv == cpv)
                .ok_or_else(|| anyhow!("requested removal {cpv} is absent from target"))?,
        );
    }
    ensure!(
        lock.unmerge.is_empty() || target.system_known,
        "the target has no profile, so @system cannot be protected during a removal"
    );
    let leaving = |pkg: &Package| lock.remove.contains(&pkg.cpv);
    for atom in &lock.deselect {
        ensure!(
            target.world.contains(atom),
            "deselected atom {atom} is not in the world"
        );
        let parsed = solver::root_atom(atom).map_err(anyhow::Error::msg)?;
        let mut named_removal = false;
        for pkg in &target.installed {
            if solver::matches_request(&parsed, pkg).map_err(anyhow::Error::msg)? {
                ensure!(
                    leaving(pkg) && lock.unmerge.contains(&pkg.cpv),
                    "{atom} still names installed {}",
                    pkg.cpv
                );
                named_removal = true;
            }
        }
        for pkg in packages {
            ensure!(
                !solver::matches_request(&parsed, pkg).map_err(anyhow::Error::msg)?,
                "{atom} would name incoming {}",
                pkg.cpv
            );
        }
        ensure!(named_removal, "{atom} names no package that is removed");
    }
    Ok(requested)
}

pub fn stage3_hash(path: &Path) -> Result<String> {
    let mut input = File::open(path).with_context(|| format!("read stage3 {}", path.display()))?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}

/// Record a real Git object, independently of the binary index header.
pub fn repo_revision(tree: &Path, packages: &[LockedPackage]) -> Result<String> {
    let head = Command::new("git")
        .arg("--no-lazy-fetch")
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .arg("-C")
        .arg(tree)
        .args(["rev-parse", "--verify", "HEAD^{commit}"])
        .output()?;
    ensure!(
        head.status.success(),
        "cannot identify Git revision of {}",
        tree.display()
    );
    let revision = String::from_utf8(head.stdout)?.trim().to_string();
    for pkg in packages {
        ensure!(
            pkg.repository == "gentoo",
            "--app-repo covers ::gentoo only, selected {}",
            pkg.repository
        );
        let (cp, _) = atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
        let (_, pf) = pkg.cpv.split_once('/').context("invalid CPV")?;
        let object = format!("{revision}:{cp}/{pf}.ebuild");
        let output = Command::new("git")
            .arg("--no-lazy-fetch")
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .arg("-C")
            .arg(tree)
            .args(["cat-file", "-t", &object])
            .output()?;
        ensure!(
            output.status.success() && output.stdout == b"blob\n",
            "{} missing from source revision {revision}",
            pkg.cpv
        );
    }
    Ok(revision)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{lock_for, pkg, target};

    fn removal(target: &Target, remove: &[&str], deselect: &[&str]) -> Result<()> {
        validate(&lock_for(target, remove, remove, deselect), target, &[])
    }

    fn message(result: Result<()>) -> String {
        format!("{:#}", result.unwrap_err())
    }

    #[test]
    fn a_lock_without_removal_requests_is_written_without_those_fields() {
        let target = target(vec![pkg("app/foo-1", "")], &[], &[]);
        let text = toml::to_string(&lock_for(&target, &[], &[], &[])).unwrap();
        assert!(
            !text.contains("unmerge") && !text.contains("deselect"),
            "{text}"
        );
        let again = Lockfile::parse(&text).unwrap();
        assert!(again.unmerge.is_empty() && again.deselect.is_empty());
        assert_eq!(toml::to_string(&again).unwrap(), text);
    }

    #[test]
    fn removal_requests_survive_a_round_trip() {
        let target = target(vec![pkg("app/foo-1", "")], &["app/foo"], &[]);
        let lock = lock_for(&target, &["app/foo-1"], &["app/foo-1"], &["app/foo"]);
        let again = Lockfile::parse(&toml::to_string(&lock).unwrap()).unwrap();
        assert_eq!(again.unmerge, ["app/foo-1"]);
        assert_eq!(again.deselect, ["app/foo"]);
    }

    #[test]
    fn a_leaf_package_can_be_removed() {
        let target = target(vec![pkg("app/foo-1", "")], &[], &[]);
        removal(&target, &["app/foo-1"], &[]).unwrap();
    }

    #[test]
    fn a_world_atom_is_dropped_with_the_package_it_names() {
        let target = target(vec![pkg("app/foo-1", "")], &["app/foo"], &[]);
        let kept = message(removal(&target, &["app/foo-1"], &[]));
        assert!(kept.contains("root app/foo is unsatisfied"), "{kept}");
        removal(&target, &["app/foo-1"], &["app/foo"]).unwrap();
    }

    #[test]
    fn a_dependent_blocks_the_removal_and_is_named() {
        let target = target(
            vec![pkg("app/user-1", "app/lib"), pkg("app/lib-1", "")],
            &["app/user"],
            &[],
        );
        let text = message(removal(&target, &["app/lib-1"], &[]));
        assert!(text.contains("app/user-1 RDEPEND is unsatisfied"), "{text}");
    }

    #[test]
    fn the_profile_cannot_be_deselected() {
        let target = target(vec![pkg("app/foo-1", "")], &["app/foo"], &["app/foo"]);
        let text = message(removal(&target, &["app/foo-1"], &["app/foo"]));
        assert!(text.contains("root app/foo is unsatisfied"), "{text}");
    }

    #[test]
    fn a_removal_request_must_be_a_locked_removal_of_an_installed_build() {
        let target = target(vec![pkg("app/foo-1", ""), pkg("app/bar-1", "")], &[], &[]);
        let stray = lock_for(&target, &["app/foo-1"], &["app/bar-1"], &[]);
        let text = message(validate(&stray, &target, &[]));
        assert!(text.contains("not among the locked removals"), "{text}");
        let absent = lock_for(&target, &["app/gone-1"], &["app/gone-1"], &[]);
        let text = message(validate(&absent, &target, &[]));
        assert!(text.contains("absent from target"), "{text}");
    }

    #[test]
    fn a_deselected_atom_must_be_in_the_world_and_name_only_removed_builds() {
        let target = target(
            vec![
                pkg("app/foo-1", ""),
                Package {
                    slot: "2".into(),
                    ..pkg("app/foo-2", "")
                },
                pkg("app/other-1", ""),
            ],
            &["app/foo", "app/other"],
            &[],
        );
        let missing = message(removal(&target, &["app/foo-1"], &["app/elsewhere"]));
        assert!(missing.contains("not in the world"), "{missing}");
        let kept = message(removal(&target, &["app/foo-1"], &["app/foo"]));
        assert!(kept.contains("still names installed app/foo-2"), "{kept}");
        let unrelated = message(removal(&target, &["app/foo-1"], &["app/other"]));
        assert!(
            unrelated.contains("still names installed app/other-1"),
            "{unrelated}"
        );
    }

    #[test]
    fn a_deselected_atom_must_name_something_that_leaves() {
        let mut target = target(vec![pkg("app/foo-1", "")], &["app/ghost"], &[]);
        target.provided = vec!["app/ghost-1".into()];
        let text = message(removal(&target, &["app/foo-1"], &["app/ghost"]));
        assert!(text.contains("names no package that is removed"), "{text}");
    }

    #[test]
    fn removal_needs_a_known_profile() {
        let mut target = target(vec![pkg("app/foo-1", "")], &[], &[]);
        target.system_known = false;
        let text = message(removal(&target, &["app/foo-1"], &[]));
        assert!(text.contains("no profile"), "{text}");
    }

    #[test]
    fn a_lock_for_another_target_state_is_refused() {
        let target = target(vec![pkg("app/foo-1", "")], &[], &[]);
        let mut lock = lock_for(&target, &["app/foo-1"], &["app/foo-1"], &[]);
        lock.target_blake2b = "1".repeat(128);
        let text = message(validate(&lock, &target, &[]));
        assert!(text.contains("differ from lock"), "{text}");
    }
}
