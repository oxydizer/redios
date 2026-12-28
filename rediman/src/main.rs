mod atom;
#[cfg(feature = "catalyst")]
mod catalyst;
mod env_update;
mod gentoo;
mod gpkg;
mod hooks {
    pub mod approval;
    #[cfg(feature = "portage-bridge")]
    pub mod bridge;
    #[cfg(feature = "phase-review")]
    pub mod review;
    pub mod sandbox;
}
mod input;
mod install;
mod lockfile;
mod model;
mod names;
mod payload;
mod query;
mod rootfs;
mod solver;
mod source;
mod transaction;
mod ui;
mod vdb;
mod verify;

#[cfg(test)]
mod testutil;

use std::{
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, parser::ValueSource};
use serde::Deserialize;

use lockfile::{LockedPackage, Lockfile};
use solver::Policy;
use source::{Repository, fingerprint};

#[derive(Parser)]
#[command(version, about = "Resolve and install verified Gentoo binary packages")]
struct Cli {
    /// Target root. Defaults to / on Gentoo and /apps/gentoo on RediOS.
    #[arg(
        long,
        global = true,
        default_value = "/apps/gentoo",
        hide_default_value = true
    )]
    root: PathBuf,
    /// Location of the portable package lock.
    #[arg(long, global = true, default_value = "rediman.lock")]
    lockfile: PathBuf,
    /// Verified package and index cache (defaults to the user's XDG cache).
    #[arg(long, global = true)]
    cache: Option<PathBuf>,
    /// Read archives from this local binhost mirror when absent from the cache.
    #[arg(long, global = true)]
    pkgdir: Option<PathBuf>,
    /// Permit only local inputs.
    #[arg(long, global = true)]
    offline: bool,
    /// Progress display for install, update and remove: a redrawn block on a terminal,
    /// plain lines otherwise.
    #[arg(long, global = true, value_enum, default_value_t = ui::caps::UiChoice::Auto)]
    ui: ui::caps::UiChoice,
    /// Colour in the progress display. NO_COLOR is honoured under `auto`.
    #[arg(long, global = true, value_enum, default_value_t = ui::caps::ColorChoice::Auto)]
    color: ui::caps::ColorChoice,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Choose an app root for a command on RediOS or list saved choices.
    Default {
        #[arg(long, conflicts_with_all = ["name", "provider"])]
        list: bool,
        #[arg(required_unless_present = "list")]
        name: Option<String>,
        #[arg(required_unless_present = "list", value_parser = ["arch", "debian", "gentoo", "auto"])]
        provider: Option<String>,
    },
    #[cfg(feature = "catalyst")]
    /// Read a Catalyst stage1 batch from stdin. Only --apply writes inside the builder.
    Catalyst {
        #[arg(long)]
        apply: bool,
        #[arg(long, default_value_t = 1)]
        workers: usize,
    },
    /// Internal package/version queries from the phase sandbox.
    #[command(hide = true)]
    HookQuery {
        op: String,
        #[arg(allow_hyphen_values = true, trailing_var_arg = true)]
        args: Vec<String>,
    },
    #[cfg(feature = "phase-review")]
    /// Run a qualification phase on a tagged disposable reference clone.
    ReviewPhase(hooks::review::Options),
    #[cfg(feature = "phase-review")]
    /// Identify the sandbox/shim revision for an external qualification record.
    ReviewRevision,
    #[cfg(feature = "portage-bridge")]
    /// Inspect one locked build against a disposable clone. Never merge.
    BridgeProbe {
        /// Exact category/package-version in the offline lock.
        cpv: String,
        /// Also run the declared binary pkg_setup in a read-only sandbox.
        #[arg(long)]
        setup: bool,
    },
    #[cfg(feature = "portage-bridge")]
    /// Experimental offline transaction, restricted to a tagged disposable ZFS root.
    BridgeApply {
        /// Resolve and install directly. Omit atoms to replay --lockfile.
        #[arg(conflicts_with_all = ["remove", "lockfile"])]
        atoms: Vec<String>,
        /// Plan and authenticate without executing phases or merging.
        #[arg(long)]
        check: bool,
        /// Instead of applying the lock, remove an installed atom (repeatable).
        #[arg(long, value_name = "ATOM")]
        remove: Vec<String>,
    },
    /// Resolve requests, authenticate the complete selection and write a lock.
    Lock(LockArgs),
    /// Populate or verify the cache from a lockfile.
    Fetch {
        /// Also copy every verified archive to DIR at its repository-relative
        /// path, forming a mirror that `--pkgdir` accepts.
        #[arg(long, value_name = "DIR")]
        export: Option<PathBuf>,
    },
    /// Install binary packages with Portage on Gentoo or natively in a RediOS app root.
    Install(InstallArgs),
    /// Print installed package versions and the last transaction receipt as JSON.
    #[command(visible_alias = "list")]
    Inventory,
    /// Move installed packages to the newest build the binhost offers.
    Update(UpdateArgs),
    /// List world upgrades as JSON using only the binhost index.
    #[command(visible_alias = "outdated")]
    ListUpdates(UpdateSource),
    /// Search the binary catalog by package name.
    Search {
        term: String,
        #[command(flatten)]
        source: UpdateSource,
    },
    /// Show installed builds, USE flags and dependencies.
    Info { package: String },
    /// Show the dependencies of an installed package.
    Depends { package: String },
    /// Find installed owners by exact path in the package database.
    Owns { path: PathBuf },
    /// Check the selected root, package database and Portage integration.
    Doctor,
    /// Browse available binary packages by primary slot as JSON.
    Catalog(UpdateSource),
    /// Resolve one catalog entry without fetching archives.
    PlanInstall {
        atom: String,
        #[arg(long)]
        target_hash: String,
        #[arg(long)]
        index_hash: String,
        #[command(flatten)]
        source: UpdateSource,
    },
    /// Remove installed packages, keeping everything that still needs them.
    Remove(RemoveArgs),
    /// Check installed files against the package database. Changes nothing.
    Verify(VerifyArgs),
    /// Restore an interrupted native ZFS transaction on RediOS.
    Recover,
    #[command(hide = true)]
    Access {
        #[arg(long)]
        exclusive: bool,
        #[arg(long)]
        user_session: bool,
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
    /// Print the digest of the installed state that a lock is bound to.
    #[command(hide = true)]
    TargetHash,
    /// Preview the terminal UI on a scripted transaction. Touches no root.
    #[command(hide = true)]
    UiDemo(ui::demo::DemoArgs),
    /// Print the locked selection or a single package.
    Show {
        /// Package name, qualified name or exact CPV.
        package: Option<String>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Args)]
struct InstallArgs {
    /// Require the exact transaction returned by plan-install.
    #[arg(long)]
    expected_review: Option<String>,
    #[command(flatten)]
    plan: LockArgs,
    /// Preview with Portage on Gentoo or preflight the managed app root.
    #[arg(long, visible_alias = "pretend", short = 'p')]
    check: bool,
    /// Skip merge-time phases on an explicitly marked disposable ZFS dataset.
    #[arg(long)]
    skip_phases: bool,
    /// Permit replacing unowned regular files or symlinks.
    #[arg(long)]
    replace_unowned: bool,
}

#[derive(Args)]
struct UpdateArgs {
    /// Installed names or atoms to update, e.g. firefox. Without any, every world entry.
    atoms: Vec<String>,
    /// Resolve and print the changes without installing them.
    #[arg(long, short = 'p', visible_alias = "dry-run")]
    pretend: bool,
    /// Check whether the plan can be applied without changing the app root.
    #[arg(long, conflicts_with = "pretend")]
    check: bool,
    /// Save the exact builds selected by a pretend run for frozen replay.
    #[arg(long, value_name = "FILE", requires = "pretend")]
    save_lock: Option<PathBuf>,
    #[command(flatten)]
    source: UpdateSource,
    /// Skip merge-time phases on an explicitly marked disposable ZFS dataset.
    #[arg(long)]
    skip_phases: bool,
    /// Permit replacing unowned regular files or symlinks.
    #[arg(long)]
    replace_unowned: bool,
}

#[derive(Args, Default)]
struct UpdateSource {
    /// HTTPS repository URL (defaults to the app root's Gentoo binrepo).
    #[arg(long)]
    binhost: Option<String>,
    /// Use a local plain-text Packages index.
    #[arg(long)]
    index: Option<PathBuf>,
    /// Redi configuration with a [gentoo.flavour] table.
    #[arg(long)]
    config: Option<PathBuf>,
}

#[derive(Args)]
struct RemoveArgs {
    /// Installed names or atoms to remove, e.g. firefox or www-client/firefox.
    #[arg(required = true)]
    atoms: Vec<String>,
    /// Check and print the removal without performing it.
    #[arg(long, short = 'p')]
    pretend: bool,
    /// Check whether the plan can be applied without changing the app root.
    #[arg(long, conflicts_with = "pretend")]
    check: bool,
    /// HTTPS repository holding the original archives, for packages with
    /// removal hooks (defaults to the app root's Gentoo binrepo).
    #[arg(long)]
    binhost: Option<String>,
    /// Skip merge-time phases on an explicitly marked disposable ZFS dataset.
    #[arg(long)]
    skip_phases: bool,
}

#[derive(Args)]
struct VerifyArgs {
    /// Limit the check to installed packages matching these atoms.
    atoms: Vec<String>,
    /// Also list modified configuration files, which are expected to differ.
    #[arg(long, short)]
    verbose: bool,
}

#[derive(Args)]
struct LockArgs {
    /// Package names or Gentoo atoms, e.g. firefox or www-client/firefox.
    atoms: Vec<String>,
    /// Read additional requests, one atom per line.
    #[arg(long)]
    apps_list: Option<PathBuf>,
    /// Use a local plain-text Packages index.
    #[arg(long)]
    index: Option<PathBuf>,
    /// HTTPS repository URL (defaults to the app root's Gentoo binrepo).
    #[arg(long)]
    binhost: Option<String>,
    /// Redi configuration with a [gentoo.flavour] table.
    #[arg(long)]
    config: Option<PathBuf>,
    /// Check the existing lock and target without changing the selection.
    #[arg(long)]
    frozen: bool,
    /// Record or check the SHA256 of a stage3 archive.
    #[arg(long)]
    stage3: Option<PathBuf>,
    /// Pin or check a Gentoo Git tree containing the selected ebuilds.
    #[arg(long)]
    app_repo: Option<PathBuf>,
}

#[derive(Deserialize)]
struct Config {
    gentoo: Gentoo,
}
#[derive(Deserialize)]
struct Gentoo {
    flavour: Policy,
}

impl Cli {
    fn ui_request(&self) -> ui::Request {
        ui::Request {
            ui: self.ui,
            color: self.color,
            ..ui::Request::default()
        }
    }
    fn cache_dir(&self) -> Result<PathBuf> {
        self.cache
            .clone()
            .or_else(|| {
                env::var_os("XDG_CACHE_HOME")
                    .map(PathBuf::from)
                    .map(|p| p.join("rediman"))
            })
            .or_else(|| {
                env::var_os("HOME")
                    .map(PathBuf::from)
                    .map(|p| p.join(".cache/rediman"))
            })
            .context("no cache location. Supply --cache")
    }
    fn repository(&self, binhost: &str) -> Result<Repository> {
        Repository::new(
            binhost,
            self.cache_dir()?,
            self.pkgdir.as_deref(),
            self.offline,
        )
    }
}

impl LockArgs {
    fn requests(&self) -> Result<Vec<String>> {
        let mut atoms = self.atoms.clone();
        if let Some(path) = &self.apps_list {
            let text =
                fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
            for line in text.lines() {
                let atom = line.split('#').next().unwrap_or("").trim();
                if !atom.is_empty() {
                    atoms.push(atom.to_owned());
                }
            }
        }
        atoms.sort();
        atoms.dedup();
        Ok(atoms)
    }

    fn policy(&self) -> Result<Policy> {
        if let Some(path) = &self.config {
            let cfg: Config = toml::from_str(&fs::read_to_string(path)?)
                .with_context(|| format!("parse {}", path.display()))?;
            Ok(cfg.gentoo.flavour)
        } else {
            Ok(Policy::default())
        }
    }
}

fn main() -> Result<()> {
    let matches = Cli::command().get_matches();
    let mut cli = Cli::from_arg_matches(&matches)?;
    let explicit_root = matches.value_source("root") == Some(ValueSource::CommandLine);
    if !explicit_root
        && !matches!(
            cli.command,
            Command::HookQuery { .. }
                | Command::Show { .. }
                | Command::Fetch { .. }
                | Command::UiDemo(_)
        )
        && gentoo::host()?
    {
        cli.root = "/".into();
    }
    if cli.root == std::path::Path::new("/")
        && matches!(
            cli.command,
            Command::Install(_) | Command::Update(_) | Command::Remove(_)
        )
    {
        ensure!(
            matches.value_source("lockfile") != Some(ValueSource::CommandLine),
            "Gentoo host transactions cannot replay a Rediman lockfile"
        );
        return gentoo::run(&cli);
    }
    match &cli.command {
        Command::Default {
            list,
            name,
            provider,
        } => {
            use std::os::unix::process::CommandExt;
            let mut sync = std::process::Command::new("/usr/libexec/redi-sync-shims");
            if *list {
                sync.arg("--list");
            } else if let (Some(name), Some(provider)) = (name, provider) {
                sync.args(["--default", name, provider]);
            }
            Err(sync.exec()).context("starting redi-sync-shims")
        }
        #[cfg(feature = "catalyst")]
        Command::Catalyst { apply, workers } => catalyst::run(&cli.root, *apply, *workers),
        #[cfg(feature = "phase-review")]
        Command::ReviewPhase(args) => hooks::review::run(&cli.root, args),
        #[cfg(feature = "phase-review")]
        Command::ReviewRevision => {
            println!("{}", hooks::sandbox::revision());
            Ok(())
        }
        #[cfg(feature = "portage-bridge")]
        Command::BridgeProbe { cpv, setup } => hooks::bridge::probe(&cli, cpv, *setup),
        #[cfg(feature = "portage-bridge")]
        Command::BridgeApply {
            check,
            remove,
            atoms,
        } => install::bridge_apply(&cli, *check, remove, atoms),
        Command::HookQuery { op, args } => {
            let code = match hooks::sandbox::query(op, args) {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(err) => {
                    eprintln!("rediman hook query: {err:#}");
                    2
                }
            };
            std::process::exit(code)
        }
        Command::Install(args) => install::run(&cli, args),
        Command::Search { source, term } => install::search(&cli, source, term),
        Command::Info { package } => query::package(&cli, package, false),
        Command::Depends { package } => query::package(&cli, package, true),
        Command::Owns { path } => query::owns(&cli, path),
        Command::Doctor => query::doctor(&cli),
        Command::Catalog(source) => install::browse(&cli, source, None),
        Command::PlanInstall {
            atom,
            target_hash,
            index_hash,
            source,
        } => install::browse(&cli, source, Some((atom, target_hash, index_hash))),
        Command::Inventory => install::inventory(&cli),
        Command::Update(args) => install::update(&cli, args),
        Command::ListUpdates(source) => install::list_updates(&cli, source),
        Command::Remove(args) => install::remove(&cli, args),
        Command::Verify(args) => verify::run(&cli, args),
        Command::Recover => {
            ensure!(
                cli.root != std::path::Path::new("/"),
                "recover requires a managed ZFS app root. Gentoo host changes are handled by Portage"
            );
            transaction::recover(&cli.root)?;
            println!("Recovery check complete for {}.", cli.root.display());
            Ok(())
        }
        Command::Access {
            exclusive,
            user_session,
            command,
        } => transaction::access(&cli.root, *exclusive, *user_session, command),
        Command::Lock(args) => lock(&cli, args),
        Command::Fetch { export } => {
            let lock = Lockfile::read(&cli.lockfile)?;
            let repo = cli.repository(&lock.binhost)?;
            let packages = lock.fetch(&repo)?;
            println!("Verified {} packages.", packages.len());
            if let Some(dir) = export {
                for entry in &lock.package {
                    repo.export(&entry.path, &entry.md5, dir)
                        .with_context(|| format!("export {}", entry.cpv))?;
                }
                println!(
                    "Exported {} archives to {}.",
                    lock.package.len(),
                    dir.display()
                );
            }
            Ok(())
        }
        Command::UiDemo(args) => ui::demo::run(&cli, args),
        Command::TargetHash => {
            let _guard = transaction::read_lock(&cli.root)?;
            println!(
                "{}",
                lockfile::target_hash(&input::read_target(&cli.root)?)?
            );
            Ok(())
        }
        Command::Show { package, json } => show(&cli.lockfile, package.as_deref(), *json),
    }
}

fn lock(cli: &Cli, args: &LockArgs) -> Result<()> {
    let _guard = transaction::read_lock(&cli.root)?;
    let target = input::read_target(&cli.root)?;
    let requests = args.requests()?;
    if args.frozen {
        verify_frozen(cli, args, &target, &requests)
    } else {
        let repo = cli.repository(&binhost(cli, args, None)?)?;
        ensure!(!requests.is_empty(), "supply package atoms or --apps-list");
        let lock = create_lock(cli, args, &target, requests, &[], &repo)?;
        source::publish(&cli.lockfile, toml::to_string(&lock)?.as_bytes())?;
        println!(
            "Locked {} archives and {} removals in {}.",
            lock.package.len(),
            lock.remove.len(),
            cli.lockfile.display()
        );
        Ok(())
    }
}

fn verify_frozen(
    cli: &Cli,
    args: &LockArgs,
    target: &model::Target,
    requests: &[String],
) -> Result<()> {
    let frozen = Lockfile::read(&cli.lockfile)?;
    check_lock_options(args, &frozen, requests)?;
    ensure!(
        frozen.target_blake2b == lockfile::target_hash(target)?,
        "target state differs from frozen lock"
    );
    let repo = cli.repository(args.binhost.as_deref().unwrap_or(&frozen.binhost))?;
    let packages = frozen.fetch(&repo)?;
    lockfile::validate(&frozen, &input::read_target(&cli.root)?, &packages)?;
    println!("Frozen lock verified for {} packages.", packages.len());
    Ok(())
}

fn check_lock_options(args: &LockArgs, frozen: &Lockfile, requests: &[String]) -> Result<()> {
    if !requests.is_empty() || args.apps_list.is_some() {
        ensure!(
            names::frozen(requests, &frozen.requests)? == frozen.requests,
            "requests differ from frozen lock"
        );
    }
    if args.config.is_some() {
        ensure!(
            args.policy()? == frozen.policy,
            "flavour differs from frozen lock"
        );
    }
    if let Some(index) = &args.index {
        ensure!(
            fingerprint(&fs::read(index)?) == frozen.index_blake2b,
            "Packages index differs from frozen lock"
        );
    }
    if let Some(stage3) = &args.stage3 {
        ensure!(
            Some(lockfile::stage3_hash(stage3)?) == frozen.stage3_sha256,
            "stage3 differs from frozen lock"
        );
    }
    if let Some(tree) = &args.app_repo {
        ensure!(
            Some(lockfile::repo_revision(tree, &frozen.package)?) == frozen.app_repo_revision,
            "source revision differs from frozen lock"
        );
    }
    Ok(())
}

/// Resolve the provisional index metadata. Only create_lock authenticates the
/// selected archives and constructs a lock that can be used for installation.
fn resolve_index<'a>(
    records: impl Iterator<Item = &'a model::Record>,
    target: &model::Target,
    requests: &[String],
    upgrade_names: &[String],
    policy: &Policy,
) -> Result<(Vec<&'a model::Record>, Vec<usize>)> {
    let candidates: Vec<_> = records
        .filter(|record| {
            target
                .chost
                .as_ref()
                .is_none_or(|chost| record.comparison.get("CHOST") == Some(chost))
        })
        .collect();
    // Solver IDs refer to this filtered order. Borrow the metadata in place.
    let solution = solver::resolve(
        candidates.iter().map(|record| &record.package),
        &target.installed,
        &target.provided,
        &lockfile::roots(target, requests)?,
        policy,
        upgrade_names,
    )
    .map_err(anyhow::Error::msg)?;
    let selected = solution
        .selected
        .into_iter()
        .map(|i| candidates[i])
        .collect();
    Ok((selected, solution.removed))
}

fn create_lock(
    cli: &Cli,
    args: &LockArgs,
    target: &model::Target,
    requests: Vec<String>,
    upgrade_names: &[String],
    repository: &Repository,
) -> Result<Lockfile> {
    let policy = args.policy()?;
    let (index, index_blake2b) = repository.index(args.index.as_deref())?;
    let records = index
        .records
        .iter()
        .filter(|record| repository.available(&record.path, &record.md5))
        .collect::<Vec<_>>();
    let mut requests = names::resolve(
        &requests,
        records
            .iter()
            .filter(|r| {
                target
                    .chost
                    .as_ref()
                    .is_none_or(|c| r.comparison.get("CHOST") == Some(c))
            })
            .map(|r| &r.package)
            .chain(&target.installed),
        "not available",
    )?;
    requests.sort();
    requests.dedup();
    let (selected, removed) = resolve_index(
        records.into_iter(),
        target,
        &requests,
        upgrade_names,
        &policy,
    )?;
    if let Command::Install(InstallArgs {
        expected_review: Some(expected),
        ..
    }) = &cli.command
    {
        let digest = install::review_digest(
            &requests,
            target,
            &policy,
            repository.base.as_str(),
            &index_blake2b,
            &selected,
            &removed,
        )?;
        ensure!(
            &digest == expected,
            "Install plan changed. Refresh and review again."
        );
    }
    let mut locked_packages = Vec::new();
    let mut signed_packages = Vec::new();
    let archive_count = selected.len();
    for (position, record) in selected.into_iter().enumerate() {
        let (entry, package) = repository
            .package(&record.path, record.size, &record.md5, |archive| {
                ensure!(
                    archive.sha1.eq_ignore_ascii_case(&record.sha1),
                    "SHA1 differs from index for {}",
                    record.package.cpv
                );
                let package = input::authenticate(record, &archive.metadata)?;
                let entry = LockedPackage::new(record, &package, &archive, &requests)?;
                Ok((entry, package))
            })
            .with_context(|| format!("verify {}", record.package.cpv))?;
        locked_packages.push(entry);
        signed_packages.push(package);
        ui::emit(ui::Event::Progress {
            stage: ui::Stage::Resolve,
            done: position + 1,
            total: archive_count,
        });
    }
    locked_packages.sort_by(|left, right| left.path.cmp(&right.path));
    let mut removed_builds: Vec<_> = removed
        .iter()
        .map(|&installed_index| target.installed[installed_index].cpv.clone())
        .collect();
    removed_builds.sort();
    let frozen = Lockfile {
        lock_version: 1,
        binhost: repository.base.to_string(),
        index_timestamp: index.timestamp,
        index_blake2b,
        index_repo_revisions: index.repo_revisions,
        target_blake2b: lockfile::target_hash(target)?,
        requests,
        stage3_sha256: args
            .stage3
            .as_deref()
            .map(lockfile::stage3_hash)
            .transpose()?,
        app_repo_revision: args
            .app_repo
            .as_deref()
            .map(|path| lockfile::repo_revision(path, &locked_packages))
            .transpose()?,
        policy,
        remove: removed_builds,
        unmerge: Vec::new(),
        deselect: Vec::new(),
        package: locked_packages,
    };
    // Inline bridge planning holds shared admission all the way to apply,
    // which rechecks the target under the exclusive gate before mutation.
    // Standalone lock creation can also operate on unmanaged directories.
    #[cfg(feature = "portage-bridge")]
    if matches!(&cli.command, Command::BridgeApply { .. }) {
        lockfile::validate(&frozen, target, &signed_packages)?;
        return Ok(frozen);
    }
    lockfile::validate(&frozen, &input::read_target(&cli.root)?, &signed_packages)?;
    Ok(frozen)
}

fn binhost(cli: &Cli, args: &LockArgs, frozen: Option<&Lockfile>) -> Result<String> {
    binhost_of(cli, args.binhost.as_ref(), frozen)
}

fn binhost_of(cli: &Cli, explicit: Option<&String>, frozen: Option<&Lockfile>) -> Result<String> {
    match explicit.or_else(|| frozen.map(|f| &f.binhost)) {
        Some(url) => Ok(url.clone()),
        None => input::binhost(&cli.root).context("read target binhost or supply --binhost"),
    }
}

fn show(path: &Path, filter: Option<&str>, json: bool) -> Result<()> {
    let lock = Lockfile::read(path)?;
    if json && filter.is_none() {
        println!("{}", serde_json::to_string_pretty(&lock)?);
        return Ok(());
    }
    let expanded;
    let filter = if let Some(raw) = filter.filter(|s| !s.contains('/')) {
        let mut choices = std::collections::BTreeSet::new();
        for pkg in &lock.package {
            let (cp, _) = atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
            for candidate in [cp, pkg.cpv.as_str()] {
                if candidate
                    .split_once('/')
                    .is_some_and(|(_, name)| name == raw)
                {
                    choices.insert(candidate.to_owned());
                }
            }
        }
        expanded = names::choose(raw, choices, "not in the lock")?;
        Some(expanded.as_str())
    } else {
        filter
    };
    let mut packages = Vec::new();
    for pkg in &lock.package {
        let (cp, _) = atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
        if filter.is_none_or(|s| s == pkg.cpv || s == cp) {
            packages.push(pkg);
        }
    }
    ensure!(
        filter.is_none() || !packages.is_empty(),
        "no matching locked archive"
    );
    if json {
        println!("{}", serde_json::to_string_pretty(&packages)?);
    } else {
        println!("{}\nRequests: {}", lock.binhost, lock.requests.join(" "));
        for pkg in packages {
            println!(
                "{}:{}::{}  build {}  {} bytes  {}",
                pkg.cpv, pkg.slot, pkg.repository, pkg.build_id, pkg.size, pkg.reason
            );
        }
        if filter.is_none() {
            for cpv in &lock.remove {
                println!("remove {cpv}");
            }
        }
    }
    Ok(())
}
