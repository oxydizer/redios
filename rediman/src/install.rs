//! Merge a validated frozen solution inside a ZFS package transaction.
mod browse;
pub mod hook_outputs;
mod manage;
mod plan;
pub use browse::{browse, review_digest, search};
pub mod phases;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    env,
    path::{Path, PathBuf},
    process::Command,
};

use crate::{
    Cli, InstallArgs, check_lock_options, create_lock, env_update, input,
    lockfile::{self, Lockfile},
    model::Target,
    payload,
    rootfs::Tree,
    source::{InstallScratch, fingerprint},
    transaction::{PreflightGuard, TransactionGuard},
    ui::{self, Event, Operation, Stage},
    vdb,
};

pub use manage::{list_updates, remove, update};

const RECEIPT: &str = "var/lib/rediman/last-install.json";
const APPLIED_LOCK: &str = "var/lib/rediman/rediman.lock";

#[derive(Deserialize, Serialize)]
struct Receipt {
    lock_blake2b: String,
    target_after: String,
    skipped_phases: bool,
    #[serde(default)]
    selected_vdb: String,
    /// Absent on receipts produced before per-package removal provenance.
    #[serde(default)]
    phase_provenance: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bridge_revision: Option<String>,
}

fn receipt_summary(tree: &Tree) -> Result<serde_json::Value> {
    let path = Path::new(RECEIPT);
    let file = tree
        .physical(path, rustix::fs::OFlags::PATH)?
        .context("no previous install receipt")?;
    let timestamp = file
        .metadata()?
        .modified()?
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let receipt: Receipt = serde_json::from_slice(&tree.read(path)?)?;
    let bytes = tree.read(Path::new(APPLIED_LOCK))?;
    ensure!(
        fingerprint(&bytes) == receipt.lock_blake2b,
        "applied lock differs from receipt"
    );
    let lock = Lockfile::parse(std::str::from_utf8(&bytes)?)?;
    let (first, count) = match lock.package.first() {
        Some(pkg) => (&pkg.cpv, lock.package.len()),
        None => (
            lock.remove.first().context("empty transaction")?,
            lock.remove.len(),
        ),
    };
    let detail = if count == 1 {
        first.clone()
    } else {
        format!("{first} and {} more", count - 1)
    };
    Ok(serde_json::json!({ "timestamp": timestamp, "detail": detail }))
}

// A dashboard refresh or a closed window can drop the pipe mid-response.
fn print_query(value: &impl Serialize) -> Result<()> {
    use std::io::{self, Write};
    let line = serde_json::to_string(value)?;
    match writeln!(io::stdout().lock(), "{line}") {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        result => result.map_err(Into::into),
    }
}

pub fn inventory(cli: &Cli) -> Result<()> {
    let snapshot = crate::transaction::inspect(&cli.root, || {
        let target = input::read_target(&cli.root)?;
        let mut packages = Vec::with_capacity(target.installed.len());
        for pkg in &target.installed {
            packages.push(crate::atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?);
        }
        // An absent or damaged receipt does not invalidate the installed VDB.
        let receipt = receipt_summary(&Tree::open(&cli.root)?).ok();
        Ok(serde_json::json!({ "packages": packages, "receipt": receipt }))
    })?;
    print_query(&snapshot)
}

fn selected_vdb(tree: &Tree, lock: &Lockfile) -> Result<Option<String>> {
    use blake2::{Blake2b512, Digest};
    let mut hash = Blake2b512::new();
    for pkg in &lock.package {
        let dir = Path::new("var/db/pkg").join(&pkg.cpv);
        for name in ["COUNTER", "BINPKGMD5", "CONTENTS", "environment.bz2"] {
            let Some(data) = tree.read_optional(&dir.join(name))? else {
                return Ok(None);
            };
            hash.update((data.len() as u64).to_le_bytes());
            hash.update(data);
        }
    }
    Ok(Some(hex::encode(hash.finalize())))
}

fn retry_complete(
    tree: &Tree,
    lock: &Lockfile,
    lock_hash: &str,
    target: &Target,
    skipped_phases: bool,
    bridge_revision: Option<&str>,
) -> Result<bool> {
    let Some(bytes) = tree.read_optional(Path::new(RECEIPT))? else {
        return Ok(false);
    };
    let receipt: Receipt =
        serde_json::from_slice(&bytes).context("invalid previous install receipt")?;
    if receipt.lock_blake2b != lock_hash
        || receipt.skipped_phases != skipped_phases
        || receipt.bridge_revision.as_deref() != bridge_revision
        || receipt.target_after != lockfile::target_hash(target)?
    {
        return Ok(false);
    }
    let stored = tree.read_optional(Path::new(APPLIED_LOCK))?;
    if stored.is_none_or(|s| fingerprint(&s) != lock_hash)
        || selected_vdb(tree, lock)?.as_ref() != Some(&receipt.selected_vdb)
    {
        return Ok(false);
    }
    match receipt.phase_provenance {
        Some(expected) => Ok(phases::provenance_hash(tree, lock)? == expected),
        None => Ok(true),
    }
}

pub fn run(cli: &Cli, args: &InstallArgs) -> Result<()> {
    let target = cli.root.display().to_string();
    ui::guarded(cli.ui_request(), Operation::Install, &target, || {
        install(cli, args)
    })
}

#[cfg(feature = "portage-bridge")]
pub fn bridge_apply(cli: &Cli, check: bool, remove: &[String], atoms: &[String]) -> Result<()> {
    ensure!(cli.offline, "bridge-apply requires --offline");
    ensure!(
        rustix::process::geteuid().is_root(),
        "bridge-apply requires root"
    );
    let root = manage::app_root(cli, "bridge-apply")?;
    let op = if remove.is_empty() {
        Operation::Install
    } else {
        Operation::Remove
    };
    ui::guarded(cli.ui_request(), op, &root.display().to_string(), || {
        ui::emit(Event::Start(Stage::Resolve));
        // Same disposable-only admission as developer replay. Never set skip_phases.
        let access = PreflightGuard::acquire(&root, true, check)?;
        let scratch = InstallScratch::new(&root)?;
        let target = input::read_target(&root)?;
        let (lock, repo) = if atoms.is_empty() {
            let lock = if remove.is_empty() {
                Lockfile::read(&cli.lockfile)?
            } else {
                manage::removal_lock(cli, &Tree::open(&root)?, &target, remove, None)?
            };
            let repo = cli
                .repository(&lock.binhost)?
                .for_install(&scratch, &root)?;
            (lock, repo)
        } else {
            let plan = crate::UpdateSource::default().plan();
            let repo = cli
                .repository(&crate::binhost(cli, &plan, None)?)?
                .for_install(&scratch, &root)?;
            // Reuse the private verified archive handles, never a cache path.
            let lock = create_lock(cli, &plan, &target, atoms.to_vec(), &[], &repo)?;
            (lock, repo)
        };
        ui::emit(Event::Done {
            stage: Stage::Resolve,
            detail: resolved(&lock, atoms.is_empty()),
        });
        plan::describe(&lock, &target)?.show();
        apply(
            root,
            access,
            &repo,
            lock,
            target,
            Flags {
                check_only: check,
                skip_phases: false,
                replace_unowned: false,
                bridge: true,
            },
        )
    })
}

fn install(cli: &Cli, args: &InstallArgs) -> Result<()> {
    ui::emit(Event::Start(Stage::Resolve));
    let root = cli.root.canonicalize()?;
    ensure!(
        root == cli.root,
        "install needs an absolute root mountpoint without symlinks"
    );
    let access = PreflightGuard::acquire(&root, args.skip_phases, args.check)?;
    let scratch = InstallScratch::new(&root)?;
    let target = input::read_target(&root)?;
    let requests = args.plan.requests()?;
    let locked = args.plan.frozen || (requests.is_empty() && args.plan.apps_list.is_none());
    if args.expected_review.is_some() {
        ensure!(
            !locked
                && requests.len() == 1
                && args.plan.apps_list.is_none()
                && !args.skip_phases
                && !args.replace_unowned,
            "review requires one ordinary install request"
        );
    }
    let existing = if locked {
        let lock = Lockfile::read(&cli.lockfile)?;
        check_lock_options(&args.plan, &lock, &requests)?;
        Some(lock)
    } else {
        None
    };
    let repo = cli
        .repository(&crate::binhost(cli, &args.plan, existing.as_ref())?)?
        .for_install(&scratch, &root)?;
    let from_lock = existing.is_some();
    let lock = match existing {
        Some(lock) => lock,
        None => {
            ensure!(!requests.is_empty(), "supply package atoms or --apps-list");
            create_lock(cli, &args.plan, &target, requests, &[], &repo)?
        }
    };
    ensure!(
        repo.base.as_str() == lock.binhost,
        "binhost differs from frozen lock"
    );
    ui::emit_with(|| Event::Done {
        stage: Stage::Resolve,
        detail: resolved(&lock, from_lock),
    });
    if args.check {
        plan::describe(&lock, &target)?.show();
    }
    let flags = Flags {
        #[cfg(feature = "portage-bridge")]
        bridge: false,
        check_only: args.check,
        skip_phases: args.skip_phases,
        replace_unowned: args.replace_unowned,
    };
    apply(root, access, &repo, lock, target, flags)
}

pub(super) fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn resolved(lock: &Lockfile, from_lock: bool) -> String {
    let archives = plural(lock.package.len(), "archive", "archives");
    let removals = match lock.remove.len() {
        0 => String::new(),
        n => format!(", {}", plural(n, "removal", "removals")),
    };
    let source = if from_lock {
        "from the frozen lock"
    } else {
        "resolved from the binhost"
    };
    format!("{archives}{removals} {source}")
}

fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// The last line of a finished command: on the display, or printed if there is none.
pub(super) fn conclude(summary: String) {
    if ui::active() {
        ui::emit(Event::Finish { summary });
    } else {
        println!("{summary}");
    }
}

#[derive(Clone, Copy)]
struct Flags {
    #[cfg(feature = "portage-bridge")]
    bridge: bool,
    check_only: bool,
    skip_phases: bool,
    replace_unowned: bool,
}

enum Access {
    Check(PreflightGuard),
    Write(TransactionGuard),
}

impl Access {
    fn check_space(&self, bytes: u64) -> Result<()> {
        match self {
            Self::Check(check) => check.check_space(bytes),
            Self::Write(guard) => guard.check_space(bytes),
        }
    }
}

/// Verify a complete lock under the dataset gate and merge it when writable.
fn apply(
    root: PathBuf,
    preparation: PreflightGuard,
    repo: &crate::source::Repository,
    lock: Lockfile,
    target: Target,
    flags: Flags,
) -> Result<()> {
    let tree = Tree::open(&root)?;
    let lock_hash = fingerprint(toml::to_string(&lock)?.as_bytes());
    #[cfg(feature = "portage-bridge")]
    let bridge_revision = flags.bridge.then(crate::hooks::bridge::revision);
    #[cfg(not(feature = "portage-bridge"))]
    let bridge_revision: Option<String> = None;
    if retry_complete(
        &tree,
        &lock,
        &lock_hash,
        &target,
        flags.skip_phases,
        bridge_revision.as_deref(),
    )? {
        #[cfg(feature = "portage-bridge")]
        if flags.bridge
            && lock
                .package
                .iter()
                .any(|p| p.blake2b == crate::hooks::bridge::htop::ARCHIVE)
        {
            crate::hooks::bridge::htop::apply(&tree, false)
                .context("rechecking installed htop capability")?;
        }
        conclude(format!(
            "This lock is already installed in {}.",
            root.display()
        ));
        return Ok(());
    }
    ensure!(
        lock.target_blake2b == lockfile::target_hash(&target)?,
        "target state differs from install lock"
    );
    let mut archives = Vec::with_capacity(lock.package.len());
    let mut packages = Vec::with_capacity(lock.package.len());
    ui::emit(Event::Start(Stage::Verify));
    let total = lock.package.len();
    if total > 0 {
        ui::emit(Event::Progress {
            stage: Stage::Verify,
            done: 0,
            total,
        });
    }
    for entry in &lock.package {
        let (archive, package) = repo
            .package(&entry.path, entry.size, &entry.md5, |v| {
                let package = entry.authenticate(&v)?;
                Ok((v, package))
            })
            .with_context(|| format!("preflight {}", entry.cpv))?;
        ensure!(
            archive.vdb.contains_key("environment.bz2"),
            "{}: missing signed build environment",
            entry.cpv
        );
        archives.push((entry.cpv.clone(), archive));
        packages.push(package);
        ui::emit(Event::Progress {
            stage: Stage::Verify,
            done: archives.len(),
            total,
        });
    }
    ui::emit(Event::Note(
        "checking dependencies, collisions, hooks and free space".into(),
    ));
    lockfile::validate(&lock, &target, &packages)?;
    if !flags.skip_phases {
        phases::prepare_outgoing(&tree, &lock, repo)?;
    }
    drop(tree);
    let (access, target) = if flags.check_only {
        (Access::Check(preparation), target)
    } else {
        let guard = preparation.into_transaction()?;
        let current = input::read_target(&root)?;
        ensure!(
            lock.target_blake2b == lockfile::target_hash(&current)?,
            "app root changed while preparing packages; retry to resolve the new state"
        );
        (Access::Write(guard), current)
    };
    let tree = Tree::open(&root)?;
    let inventory = vdb::inventory(&tree, &target.installed)?;
    let lifecycle = if flags.skip_phases {
        None
    } else {
        phases::Lifecycle::preflight(
            &tree,
            &target,
            &inventory,
            &archives,
            &packages,
            &lock,
            repo,
            #[cfg(feature = "portage-bridge")]
            flags.bridge,
        )?
    };
    let protect = vdb::protection(&tree)?;
    let plan = payload::preflight(
        &root,
        &archives,
        &lock.remove,
        &inventory,
        &protect,
        flags.replace_unowned,
    )?;
    let meta_bytes: u64 = archives
        .iter()
        .flat_map(|(_, v)| v.vdb.values())
        .map(|v| v.len() as u64)
        .sum();
    let retained = match &lifecycle {
        Some(lifecycle) => lifecycle.retained_bytes(&lock)?,
        None => 0,
    };
    let to_write = plan
        .required_bytes
        .checked_add(meta_bytes)
        .and_then(|n| n.checked_add(retained))
        .context("package size overflow")?;
    access.check_space(to_write)?;
    let count = archives.len();
    let removed = lock.remove.len();
    ui::emit_with(|| Event::Done {
        stage: Stage::Verify,
        detail: if count == 0 {
            format!(
                "{} checked against what stays installed",
                plural(removed, "package", "packages")
            )
        } else {
            format!(
                "{} verified, {} to write",
                plural(count, "archive", "archives"),
                human(to_write)
            )
        },
    });
    let Access::Write(guard) = access else {
        conclude(
            "Preflight passed. The app root was checked without running package hooks.".into(),
        );
        return Ok(());
    };
    let result = guard.apply(move || {
        // Approvals for builds an external emerge replaced describe nothing now.
        let mut stale = BTreeSet::new();
        phases::prune(&tree, &inventory, &mut stale)?;
        let units = if count > 0 { count } else { removed };
        let mut allowed = if let Some(lifecycle) = lifecycle {
            lifecycle.apply(
                &tree,
                &lock,
                &archives,
                &packages,
                &inventory,
                &protect,
                &plan,
                flags.replace_unowned,
            )?
        } else {
            ui::emit_with(|| Event::Progress {
                stage: Stage::Install,
                done: 0,
                total: units,
            });
            ui::emit_with(|| Event::Current {
                package: plural(units, "package", "packages"),
                phase: None,
                note: Some("merging files".into()),
            });
            let contents = plan.apply()?;
            let mut allowed = plan.allowed_paths;
            let metadata: Vec<_> = archives.iter().map(|(_, v)| &v.vdb).collect();
            allowed.extend(vdb::publish(
                &tree, &lock, &packages, &metadata, &contents, &inventory,
            )?);
            if !packages.is_empty() || !lock.remove.is_empty() {
                allowed.extend(env_update::update(&tree)?);
            }
            // An external emerge can unmerge a CPV without knowing our receipts.
            // A new hook-free (or deliberately skipped) install of that CPV
            // must invalidate any leftover provenance before it is exposed.
            for cpv in lock.remove.iter().chain(packages.iter().map(|p| &p.cpv)) {
                phases::forget(&tree, cpv, &mut allowed)?;
            }
            ui::emit_with(|| Event::Progress {
                stage: Stage::Install,
                done: units,
                total: units,
            });
            allowed
        };
        allowed.extend(stale);
        let after = input::read_target(tree.path())?;
        // Re-read Portage's actual records before accepting the transaction.
        let mut expected: Vec<_> = target
            .installed
            .into_iter()
            .filter(|p| !lock.remove.contains(&p.cpv))
            .collect();
        expected.extend(packages);
        expected.sort_by(|a, b| a.cpv.cmp(&b.cpv));
        ensure!(
            after.installed == expected,
            "published VDB differs from verified package selection"
        );
        let receipt = Receipt {
            lock_blake2b: lock_hash,
            bridge_revision,
            target_after: lockfile::target_hash(&after)?,
            skipped_phases: flags.skip_phases,
            selected_vdb: selected_vdb(&tree, &lock)?
                .context("VDB publication omitted a required record")?,
            phase_provenance: Some(phases::provenance_hash(&tree, &lock)?),
        };
        tree.write(Path::new(RECEIPT), &serde_json::to_vec(&receipt)?, 0o644)?;
        allowed.insert(PathBuf::from(RECEIPT));
        allowed.extend(tree.created_dirs());
        ui::emit_with(|| Event::Done {
            stage: Stage::Install,
            detail: if count == 0 {
                format!("{} removed", plural(removed, "package", "packages"))
            } else if removed == 0 {
                plural(count, "package", "packages")
            } else {
                format!(
                    "{}, {}",
                    plural(count, "package", "packages"),
                    plural(removed, "removal", "removals")
                )
            },
        });
        Ok(allowed)
    });
    if result.is_ok() {
        conclude(if count == 0 {
            format!(
                "Removed {} from {}.",
                plural(removed, "package", "packages"),
                root.display()
            )
        } else {
            format!(
                "Committed {} and {} in {}.",
                plural(count, "package archive", "package archives"),
                plural(removed, "removal", "removals"),
                root.display()
            )
        });
    }
    // Give the terminal back before anything else prints.
    ui::finish();
    if root == Path::new("/apps/gentoo") {
        refresh_launchers();
    }
    result?;
    Ok(())
}

fn refresh_launchers() {
    let Some(uid) = env::var("SUDO_UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .filter(|u| *u != 0)
    else {
        eprintln!(
            "Desktop entries can be refreshed as the desktop user with gentoo-run --sync-launchers"
        );
        return;
    };
    // Home-directory files remain owned and written by the invoking desktop user.
    let status = Command::new("/usr/bin/sudo")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .args([
            "-n",
            "-H",
            "-u",
            &format!("#{uid}"),
            "--",
            "/usr/bin/gentoo-run",
            "--sync-launchers",
        ])
        .status();
    if !status.is_ok_and(|s| s.success()) {
        eprintln!(
            "Desktop entries need refreshing as the desktop user with gentoo-run --sync-launchers"
        );
    }
}
