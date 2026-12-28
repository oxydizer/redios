//! Discover and lock the app dataset, and recover interrupted transactions.
use anyhow::{Context, Result, anyhow, bail, ensure};
use rustix::fs::{FlockOperation, Mode, OFlags, ResolveFlags, fcntl_lock, openat2, syncfs};
use rustix::io::Errno;
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};

use crate::ui;

pub(super) const STATE: &str = "org.redios:rediman-state";
const DISPOSABLE: &str = "org.redios:rediman-disposable";
pub(super) const CREATED_LOCK: &str = "org.redios:rediman-created-vdb-lock";
const VDB_FILE: &str = ".pkg.portage_lockfile";
const GATE_DIR: &str = "/run/rediman";
pub(super) const ENTER: &str = "/usr/libexec/redi-gentoo-enter";
pub(super) const APP_ROOT: &str = "/apps/gentoo";
pub(super) const ZFS: &str = "/usr/bin/zfs";
const ZFS_SUPER_MAGIC: u64 = 0x2fc12fc1;

pub(super) fn output(tool: &str, args: &[&str]) -> Result<Vec<u8>> {
    let result = Command::new(tool)
        .args(args)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .output()
        .with_context(|| format!("run {tool}"))?;
    ensure!(
        result.status.success(),
        "{} {}: {}",
        tool,
        args.join(" "),
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(result.stdout)
}

fn installed_gate() -> bool {
    output("/usr/bin/rediman", &["access", "--help"]).is_ok()
}

pub(super) fn zfs(args: &[&str]) -> Result<String> {
    Ok(String::from_utf8(output(ZFS, args)?)?.trim_end().to_owned())
}

#[derive(serde::Deserialize)]
struct Mounts {
    filesystems: Vec<Mount>,
}

#[derive(serde::Deserialize)]
struct Mount {
    target: PathBuf,
    source: String,
    fstype: String,
    fsroot: String,
}

pub(super) struct Dataset {
    pub(super) root: PathBuf,
    pub(super) name: String,
    guid: u64,
    disposable: bool,
}

fn process_gone(error: &std::io::Error) -> bool {
    error.kind() == std::io::ErrorKind::NotFound
        || error.raw_os_error() == Some(Errno::SRCH.raw_os_error())
}

// stat follows the procfs magic link to the actual root, including a bind
// mount in another mount namespace. If ptrace restrictions deny that lookup,
// use the process' own mount table when it identifies the root filesystem.
fn rooted_in(process_path: &Path, device: u64, mount_device: &str) -> Result<Option<bool>> {
    match fs::metadata(process_path.join("root")) {
        Ok(metadata) => Ok(Some(metadata.dev() == device)),
        Err(error) if process_gone(&error) => Ok(None),
        Err(cause) => {
            let table = match File::open(process_path.join("mountinfo")) {
                Ok(file) => file,
                Err(error) if process_gone(&error) => return Ok(None),
                Err(error) => {
                    return Err(error).with_context(|| {
                        format!("cannot identify {} root ({cause})", process_path.display())
                    });
                }
            };
            let mut has_root = false;
            for line in BufReader::new(table).split(b'\n') {
                let line = match line {
                    Ok(line) => line,
                    Err(error) if process_gone(&error) => return Ok(None),
                    Err(error) => return Err(error.into()),
                };
                let mut fields = line.split(|byte| *byte == b' ');
                let device_field = fields.nth(2);
                if fields.nth(1) == Some(b"/") {
                    has_root = true;
                    if device_field == Some(mount_device.as_bytes()) {
                        return Ok(Some(true));
                    }
                }
            }
            ensure!(
                has_root,
                "cannot identify {} root: {cause}",
                process_path.display()
            );
            Ok(Some(false))
        }
    }
}

impl Dataset {
    pub(super) fn inspect(root: &Path) -> Result<Self> {
        let path = root.canonicalize().context("canonicalize app root")?;
        ensure!(
            path != Path::new("/") && root == path,
            "--root must be an absolute non-host mountpoint without symlinks"
        );
        let mounts: Mounts = serde_json::from_slice(&output(
            "/usr/bin/findmnt",
            &[
                "--json",
                "--list",
                "--submounts",
                "--mountpoint",
                path.to_str().context("non-UTF8 mountpoint")?,
                "-o",
                "TARGET,SOURCE,FSTYPE,FSROOT",
            ],
        )?)
        .context("inspect app-root mounts")?;
        ensure!(
            mounts.filesystems.len() == 1,
            "app root must be its own mounted ZFS filesystem without nested mounts"
        );
        let mount = mounts.filesystems.into_iter().next().unwrap();
        ensure!(
            mount.target == path && mount.fsroot == "/" && mount.fstype == "zfs",
            "app root must be an entire ZFS filesystem"
        );
        let name = mount.source;
        ensure!(
            name.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                && name.contains('/')
                && !name.contains(['@', '#', '\n', '\t'])
                && !name.split('/').any(|s| s == "ROOT"),
            "refusing host or invalid ZFS filesystem {name}"
        );
        // A bind of the host filesystem could also show FSROOT=/.
        ensure!(
            fs::metadata(&path)?.dev() != fs::metadata("/")?.dev(),
            "refusing a mount of the host filesystem"
        );
        let production = path == Path::new(APP_ROOT) && name.ends_with("/apps/gentoo");
        let guid = if production {
            zfs(&["get", "-Hp", "-o", "value", "guid", &name])?.parse::<u64>()?
        } else {
            ensure!(
                path != Path::new(APP_ROOT) && !name.ends_with("/apps/gentoo"),
                "refusing {name} at {}: expected installed apps/gentoo or a locally marked disposable dataset",
                path.display()
            );
            // One subprocess per inspection. Keep the local source check and
            // reject mount aliases even when a property was inherited.
            let rows = zfs(&[
                "get",
                "-Hp",
                "-o",
                "property,value,source",
                &format!("guid,{DISPOSABLE},mountpoint"),
                &name,
            ])?;
            let mut guid = None;
            let mut marked = false;
            let mut mounted = false;
            for row in rows.lines() {
                let fields: Vec<_> = row.split('\t').collect();
                match fields.as_slice() {
                    ["guid", value, _] if guid.is_none() => guid = Some(value.parse::<u64>()?),
                    [DISPOSABLE, "on", "local"] if !marked => marked = true,
                    ["mountpoint", value, _] if !mounted => {
                        ensure!(
                            Path::new(value) == path,
                            "disposable dataset must be mounted at its ZFS mountpoint"
                        );
                        mounted = true;
                    }
                    [DISPOSABLE, ..] => {
                        bail!("refusing {name}: expected a locally marked disposable dataset")
                    }
                    _ => bail!("unexpected ZFS identity property for {name}"),
                }
            }
            ensure!(marked && mounted, "incomplete ZFS identity for {name}");
            guid.context("missing dataset GUID")?
        };
        let disposable = !production;
        Ok(Self {
            root: path,
            name,
            guid,
            disposable,
        })
    }

    fn gate_path(&self) -> PathBuf {
        Path::new(GATE_DIR).join(self.guid.to_string())
    }

    pub(super) fn gate(&self) -> Result<File> {
        let admin = rustix::process::geteuid().is_root();
        if admin {
            match fs::DirBuilder::new().mode(0o755).create(GATE_DIR) {
                Ok(()) => fs::set_permissions(GATE_DIR, fs::Permissions::from_mode(0o755))?,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(e) => return Err(e.into()),
            }
        }
        let dir = fs::symlink_metadata(GATE_DIR)?;
        ensure!(
            dir.is_dir() && dir.uid() == 0 && dir.mode() & 0o022 == 0,
            "untrusted transaction lock directory"
        );
        let path = self.gate_path();
        let open = || {
            OpenOptions::new()
                .read(true)
                .custom_flags(OFlags::NOFOLLOW.bits() as i32)
                .open(&path)
        };
        let file = if admin {
            match OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o644)
                .open(&path)
            {
                Ok(file) => {
                    file.set_permissions(fs::Permissions::from_mode(0o644))?;
                    file
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => open()?,
                Err(e) => return Err(e.into()),
            }
        } else {
            open()?
        };
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == 0 && meta.nlink() == 1 && meta.mode() & 0o022 == 0,
            "untrusted transaction lock file"
        );
        Ok(file)
    }

    pub(super) fn for_transaction(root: &Path, skip_phases: bool) -> Result<Self> {
        let dataset = Self::inspect(root)?;
        ensure!(
            !skip_phases || dataset.disposable,
            "--skip-phases is restricted to a locally marked disposable ZFS dataset"
        );
        Ok(dataset)
    }

    pub(super) fn check_target(&self) -> Result<()> {
        if !self.disposable {
            ensure!(
                installed_gate() && output(ENTER, &["--gate-version"])? == b"1\n",
                "install the transaction-aware Gentoo helpers and /usr/bin/rediman before writing the installed root"
            );
            let dir = File::open(&self.root)?;
            let marker: File = openat2(
                &dir,
                "etc/redi-gentoo-provisioned",
                OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )?
            .into();
            use std::io::Read;
            let mut text = String::new();
            marker.take(64).read_to_string(&mut text)?;
            ensure!(
                text.trim() == "format=1",
                "Gentoo app root is not fully provisioned"
            );
        }
        Ok(())
    }

    pub(super) fn check_space(&self, bytes: u64) -> Result<()> {
        let available =
            zfs(&["get", "-Hp", "-o", "value", "available", &self.name])?.parse::<u64>()?;
        ensure!(
            bytes <= available,
            "insufficient ZFS dataset space: need {bytes} bytes, {available} available"
        );
        Ok(())
    }

    pub(super) fn snapshot_states(&self) -> Result<Vec<(String, String)>> {
        let listing = zfs(&[
            "get",
            "-H",
            "-d",
            "1",
            "-t",
            "snapshot",
            "-s",
            "local",
            "-o",
            "name,value",
            STATE,
            &self.name,
        ])?;
        let prefix = format!("{}@", self.name);
        let mut states = Vec::new();
        for line in listing.lines() {
            let (name, state) = line
                .split_once('\t')
                .context("invalid ZFS snapshot state row")?;
            if name.starts_with(&prefix) {
                ensure!(
                    matches!(state, "pending" | "committed" | "recovered"),
                    "unknown state {state} on {name}"
                );
                states.push((name.into(), state.into()));
            }
        }
        Ok(states)
    }

    pub(super) fn pending(&self) -> Result<Option<String>> {
        let mut snapshots = self
            .snapshot_states()?
            .into_iter()
            .filter(|(_, s)| s == "pending");
        let pending = snapshots.next().map(|(n, _)| n);
        ensure!(
            snapshots.next().is_none(),
            "multiple pending transactions on {}; inspect snapshots before continuing",
            self.name
        );
        Ok(pending)
    }

    pub(super) fn set_state(&self, snap: &str, state: &str) -> Result<()> {
        zfs(&["set", &format!("{STATE}={state}"), snap])?;
        Ok(())
    }

    pub(super) fn phase_checkpoint(&self, transaction: &str) -> Result<(String, String)> {
        let guid: u64 = zfs(&["get", "-Hp", "-o", "value", "guid", transaction])?.parse()?;
        Ok((
            format!("{}@rediman-phase-{guid}", self.name),
            guid.to_string(),
        ))
    }

    // A process can die between taking the phase checkpoint and destroying it.
    // Only our reserved name AND its local link to this exact pending snapshot
    // authorize its removal. Any external snapshot still blocks plain rollback.
    fn recover_phase_checkpoint(&self, transaction: &str) -> Result<()> {
        let (expected, owner) = self.phase_checkpoint(transaction)?;
        let listing = zfs(&[
            "get",
            "-H",
            "-d",
            "1",
            "-t",
            "snapshot",
            "-s",
            "local",
            "-o",
            "name,value",
            PHASE_OWNER,
            &self.name,
        ])?;
        let owned = |name: &str, owner: &str| {
            listing
                .lines()
                .filter_map(|l| l.split_once('\t'))
                .any(|(n, v)| n == name && v == owner)
        };
        // A diff snapshot is owned by the guid of the snapshot it was taken against: the
        // checkpoint of the phase that was running, and the transaction itself for the
        // final audit. Remove them before the checkpoint they point at.
        if owned(&expected, &owner) {
            let checkpoint = zfs(&["get", "-Hp", "-o", "value", "guid", &expected])?;
            let diff = format!("{}@rediman-diff-{checkpoint}", self.name);
            if owned(&diff, &checkpoint) {
                zfs(&["destroy", &diff])?;
            }
        }
        let audit = format!("{}@rediman-diff-{owner}", self.name);
        if owned(&audit, &owner) {
            zfs(&["destroy", &audit])?;
        }
        if owned(&expected, &owner) {
            zfs(&["destroy", &expected])?;
        }
        Ok(())
    }

    pub(super) fn recover(&self) -> Result<()> {
        self.ensure_idle()?;
        let Some(snap) = self.pending()? else {
            return Ok(());
        };
        self.recover_phase_checkpoint(&snap)?;
        let txg: u64 = zfs(&["get", "-Hp", "-o", "value", "createtxg", &snap])?.parse()?;
        let history = zfs(&[
            "list",
            "-Hp",
            "-d",
            "1",
            "-t",
            "snapshot,bookmark",
            "-o",
            "name,createtxg",
            &self.name,
        ])?;
        for line in history.lines() {
            let (entry, birth) = line.split_once('\t').context("invalid ZFS history row")?;
            if entry.starts_with(&format!("{}@", self.name))
                || entry.starts_with(&format!("{}#", self.name))
            {
                ensure!(
                    birth.parse::<u64>()? <= txg,
                    "cannot recover {snap} while newer {entry} exists; the app root remains unavailable"
                );
            }
        }
        // Plain rollback also checks at the instant of the operation. Never
        // pass -r, -R or -f: later admin snapshots, bookmarks and clones survive.
        zfs(&["rollback",&snap]).with_context(|| format!("could not recover {snap}; close dataset users and inspect newer snapshots/bookmarks"))?;
        // The Portage lock is acquired before snapshotting. If we created
        // its transient directory entry, rollback has just restored it.
        if zfs(&["get", "-H", "-o", "value,source", CREATED_LOCK, &snap])? == "on\tlocal" {
            let mut lock = VdbLock::acquire(&self.root)?;
            lock.remove_on_drop = true;
            drop(lock);
            syncfs(File::open(&self.root)?)?;
        }
        self.set_state(&snap, "recovered")?;
        ui::recovered(&snap);
        Ok(())
    }

    fn ensure_idle(&self) -> Result<()> {
        // A dead admission supervisor releases its flock. Surviving chroot
        // processes still pin this dataset, so catch them before any write.
        let device = fs::metadata(&self.root)?.dev();
        let mount_device = format!(
            "{}:{}",
            rustix::fs::major(device),
            rustix::fs::minor(device)
        );
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            let name = entry.file_name();
            if !name.as_encoded_bytes().iter().all(u8::is_ascii_digit) {
                continue;
            }
            let process_path = entry.path();
            let busy = || {
                anyhow!(
                    "{} is in use by PID {}; close the Gentoo session before continuing",
                    self.name,
                    name.to_string_lossy()
                )
            };
            match rooted_in(&process_path, device, &mount_device)? {
                Some(true) => return Err(busy()),
                Some(false) => continue,
                None => (),
            }
            // Kernel threads and exiting PIDs have no fs. A thread group can
            // also outlive its main thread: inspect the remaining tasks then.
            let tasks = match fs::read_dir(process_path.join("task")) {
                Ok(tasks) => tasks,
                Err(error) if process_gone(&error) => continue,
                Err(error) => return Err(error.into()),
            };
            for task in tasks {
                let task = match task {
                    Ok(task) => task,
                    Err(error) if process_gone(&error) => continue,
                    Err(error) => return Err(error.into()),
                };
                if task.file_name() != name
                    && rooted_in(&task.path(), device, &mount_device)? == Some(true)
                {
                    return Err(busy());
                }
            }
        }
        Ok(())
    }

    pub(super) fn exclusive(&self) -> Result<File> {
        self.lock_exclusive(false)
    }

    pub(super) fn exclusive_for_apply(&self) -> Result<File> {
        use std::io::IsTerminal;
        self.lock_exclusive(std::io::stdin().is_terminal())
    }

    fn lock_exclusive(&self, wait: bool) -> Result<File> {
        ensure!(
            rustix::process::geteuid().is_root(),
            "app-root mutations and recovery require root"
        );
        let fd = self.gate()?;
        match fd.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) if wait => {
                ui::notice("Packages are ready. Close Gentoo applications to continue.".into());
                fd.lock().context("wait for exclusive Gentoo access")?;
            }
            result => result.context("app root is in use; close Gentoo applications or retry after the current administration session")?,
        }
        self.recheck()?;
        self.recover()?;
        Ok(fd)
    }

    pub(super) fn recheck(&self) -> Result<()> {
        let now = Self::inspect(&self.root)?;
        ensure!(
            now.guid == self.guid && now.name == self.name,
            "dataset changed while acquiring access"
        );
        Ok(())
    }

    pub(super) fn shared(&self) -> Result<File> {
        let admin = rustix::process::geteuid().is_root();
        // Early after boot, an unprivileged scan may need the root helper to
        // create the lock or finish a previously interrupted transaction.
        for attempt in 0..2 {
            let fd = match self.gate() {
                Ok(fd) => Some(fd),
                Err(e)
                    if !admin
                        && e.downcast_ref::<std::io::Error>()
                            .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                {
                    None
                }
                Err(e) => return Err(e),
            };
            if let Some(fd) = fd {
                fd.try_lock_shared()
                    .context("another Gentoo administration session is active")?;
                self.recheck()?;
                if self.pending()?.is_none() {
                    return Ok(fd);
                }
                drop(fd);
            }
            ensure!(attempt == 0, "app root needs recovery; run rediman recover");
            if admin {
                drop(self.exclusive()?);
            } else {
                ensure!(
                    self.root == Path::new(APP_ROOT),
                    "ask root to run rediman recover on this dataset"
                );
                ensure!(
                    Command::new("/usr/bin/sudo")
                        .args(["-n", "--", ENTER, "user", "--prepare-access"])
                        .status()?
                        .success(),
                    "cannot prepare Gentoo access"
                );
            }
        }
        unreachable!()
    }
}

pub(super) const PHASE_OWNER: &str = "org.redios:rediman-phase-owner";

pub(super) struct VdbLock {
    fd: File,
    dir: File,
    pub(super) remove_on_drop: bool,
}
impl VdbLock {
    pub(super) fn acquire(root: &Path) -> Result<Self> {
        let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_XDEV | ResolveFlags::NO_SYMLINKS;
        let dir: File = openat2(
            File::open(root)?,
            "var/db",
            OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            resolve,
        )?
        .into();
        let flags = OFlags::RDWR | OFlags::CLOEXEC | OFlags::NONBLOCK;
        let (fd, created) = match openat2(
            &dir,
            VDB_FILE,
            flags | OFlags::CREATE | OFlags::EXCL,
            Mode::from_raw_mode(0o660),
            resolve,
        ) {
            Ok(fd) => (fd, true),
            Err(Errno::EXIST) => (
                openat2(&dir, VDB_FILE, flags, Mode::empty(), resolve)?,
                false,
            ),
            Err(e) => return Err(e.into()),
        };
        let fd: File = fd.into();
        ensure!(
            fd.metadata()?.is_file() && fd.metadata()?.nlink() == 1,
            "invalid Portage VDB lock"
        );
        // Portage picks lockf on Linux, falling back to flock. Cooperate with
        // either and recheck the name after acquisition as Portage does.
        fcntl_lock(&fd, FlockOperation::NonBlockingLockExclusive).context("Portage VDB is busy")?;
        fd.try_lock().context("Portage VDB is busy")?;
        let lock = Self {
            fd,
            dir,
            remove_on_drop: created,
        };
        ensure!(lock.named(), "Portage replaced the VDB lock; retry");
        Ok(lock)
    }
    fn named(&self) -> bool {
        let Ok(meta) = self.fd.metadata() else {
            return false;
        };
        rustix::fs::statat(&self.dir, VDB_FILE, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
            .is_ok_and(|s| s.st_dev == meta.dev() && s.st_ino == meta.ino())
    }
}

impl Drop for VdbLock {
    fn drop(&mut self) {
        // Unlink under the lock. Do not close another fd to this inode first:
        // POSIX process-associated locks would be released by that close.
        if self.remove_on_drop
            && self.named()
            && let Err(e) = rustix::fs::unlinkat(&self.dir, VDB_FILE, rustix::fs::AtFlags::empty())
        {
            ui::notice(format!("Could not remove transient Portage lock: {e}"));
        }
    }
}

enum ReadSource {
    Directory(File),
    Managed(Dataset),
}

/// Inspection also participates in admission on managed datasets. An ordinary
/// directory, an unmounted stage3 fixture, a snapshot or live tmpfs uses the
/// existing shared directory lock from Phase 1.
fn read_source(root: &Path) -> Result<ReadSource> {
    let path = root
        .canonicalize()
        .with_context(|| format!("open target {}", root.display()))?;
    let file = File::open(&path)?;
    if rustix::fs::fstatfs(&file)?.f_type as u64 != ZFS_SUPER_MAGIC {
        file.try_lock_shared().context("target is busy")?;
        return Ok(ReadSource::Directory(file));
    }
    // A managed dataset may need rollback and must have no outstanding fd
    // from initial discovery while recovery unmounts it.
    drop(file);
    let mount = Command::new("/usr/bin/findmnt")
        .args(["-nro", "FSTYPE,SOURCE", "--mountpoint"])
        .arg(&path)
        .output()?;
    if mount.status.success() {
        let text = std::str::from_utf8(&mount.stdout)?;
        if let Some(name) = text.trim_end().strip_prefix("zfs ")
            && !name.contains(['@', '['])
            && ((path == Path::new(APP_ROOT) && name.ends_with("/apps/gentoo"))
                || (path != Path::new(APP_ROOT)
                    && zfs(&["get", "-H", "-o", "value,source", DISPOSABLE, name])? == "on\tlocal"))
        {
            let dataset = Dataset::inspect(&path)?;
            if dataset.disposable || installed_gate() {
                return Ok(ReadSource::Managed(dataset));
            }
            ensure!(
                dataset.pending()?.is_none(),
                "Gentoo package recovery pending; restore rediman and run rediman recover"
            );
        }
    } else {
        ensure!(
            mount.status.code() == Some(1) && mount.stderr.is_empty(),
            "cannot inspect target mount: {}",
            String::from_utf8_lossy(&mount.stderr)
        );
    }
    let file = File::open(path)?;
    file.try_lock_shared().context("target is busy")?;
    Ok(ReadSource::Directory(file))
}

pub fn read_lock(root: &Path) -> Result<File> {
    match read_source(root)? {
        ReadSource::Directory(file) => Ok(file),
        ReadSource::Managed(dataset) => dataset.shared(),
    }
}

/// A background catalog query must never bootstrap privileged access or run
/// recovery. Before the first app launch of this boot, no gate may exist yet.
/// Every writer creates it first and leaves it in place, so discard that
/// early read if the gate appeared while we were collecting metadata.
pub fn inspect<T>(root: &Path, read: impl FnOnce() -> Result<T>) -> Result<T> {
    let dataset = match read_source(root)? {
        ReadSource::Directory(_lock) => return read(),
        ReadSource::Managed(dataset) => dataset,
    };
    let path = dataset.gate_path();
    let gate = if path.try_exists()? {
        let gate = dataset.gate()?;
        gate.try_lock_shared()
            .context("another Gentoo administration session is active")?;
        Some(gate)
    } else {
        None
    };
    ensure!(
        dataset.pending()?.is_none(),
        "app root needs recovery. Run rediman recover"
    );
    let result = read()?;
    dataset.recheck()?;
    ensure!(
        gate.is_some() || !path.try_exists()?,
        "target changed during inspection"
    );
    Ok(result)
}
