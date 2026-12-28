//! Research-only Portage adapter. No package publication or policy updates.
//! A lock identifies the incoming build, while the clone can have a different
//! installed state (including an older version of that same package).
#[path = "seccomp.rs"]
mod filter;
#[path = "bridge_htop.rs"]
pub(crate) mod htop;
#[path = "workspace.rs"]
mod workspace;

use crate::{
    Cli, lockfile::Lockfile, rootfs::Tree, source::InstallScratch, transaction::PreflightGuard,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const LOG_LIMIT: u64 = 2 << 20;
const REPORT_LIMIT: u64 = 1 << 20;

pub fn probe(cli: &Cli, cpv: &str, setup: bool) -> Result<()> {
    ensure!(cli.offline, "bridge-probe requires --offline");
    ensure!(
        rustix::process::geteuid().is_root(),
        "bridge-probe requires root"
    );
    // Require local disposable marking, shared admission and no pending
    // transaction. Do not recover or create any files on the target.
    let _gate = PreflightGuard::acquire(&cli.root, true, true)?;
    let scratch = InstallScratch::new(&cli.root)?;
    let tree = Tree::open(&cli.root)?;
    let lock = Lockfile::read(&cli.lockfile)?;
    let mut matches = lock.package.iter().filter(|p| p.cpv == cpv);
    let entry = matches.next().context("CPV absent from lock")?;
    ensure!(matches.next().is_none(), "ambiguous CPV in lock");
    let repo = cli
        .repository(&lock.binhost)?
        .for_install(&scratch, tree.path())?;
    let archive = repo.package(&entry.path, entry.size, &entry.md5, |v| {
        entry.authenticate(&v)?;
        Ok(v)
    })?;
    if setup {
        ensure!(
            archive
                .metadata
                .get("DEFINED_PHASES")
                .is_some_and(|p| p.split_whitespace().any(|s| s == "setup"))
                && archive.vdb.contains_key("environment.bz2"),
            "no signed pkg_setup and environment for {cpv}"
        );
    }
    let (mut report, log) = inspect(&tree, cpv, &archive, setup)?;
    report["archive_blake2b"] = entry.blake2b.clone().into();
    report["log"] = String::from_utf8_lossy(&log).into_owned().into();
    println!("{}", serde_json::to_string_pretty(&report)?);
    ensure!(
        !setup
            || (report["setup"] == "completed"
                && report["holds"].as_array().is_some_and(Vec::is_empty)),
        "setup withheld by bridge safeguards"
    );
    Ok(())
}

use crate::gpkg::Verified;
use std::rc::Rc;

pub fn revision() -> String {
    crate::source::fingerprint(
        concat!(
            "portage-bridge-v1",
            include_str!("bridge.py"),
            include_str!("bridge.rs"),
            include_str!("bridge_htop.rs"),
            include_str!("seccomp.rs"),
            include_str!("workspace.rs")
        )
        .as_bytes(),
    )
}

fn inputs(archive: &Verified, copy: bool) -> Result<tempfile::TempDir> {
    let input = tempfile::tempdir()?;
    let dir = input.path();
    fs::write(dir.join("adapter.py"), include_bytes!("bridge.py"))?;
    let info = dir.join("metadata");
    fs::create_dir(&info)?;
    // GPKG verification only admits single-component regular metadata files.
    for (key, bytes) in &archive.vdb {
        fs::write(info.join(key), bytes)?;
    }
    if copy && archive.blake2b == htop::ARCHIVE {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("verify-setcap");
        fs::write(&path, htop::VERIFY)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o555))?;
    }
    if copy {
        io::copy(
            &mut archive.archive_reader()?,
            &mut File::create(dir.join("input.gpkg.tar"))?,
        )?;
    }
    Ok(input)
}

pub fn inspect(
    tree: &Tree,
    cpv: &str,
    archive: &Verified,
    setup: bool,
) -> Result<(serde_json::Value, Vec<u8>)> {
    let input = inputs(archive, setup)?;
    let build_id = archive.metadata["BUILD_ID"].parse::<u64>()?;
    fs::write(
        input.path().join("request.json"),
        serde_json::to_vec(&serde_json::json!({
            "cpv": cpv, "setup": setup, "md5": archive.md5, "build_id":build_id,
        }))?,
    )?;
    let context = ContextFiles::new(cpv, false)?;
    let log = context.sandbox(tree, input.path(), None)?;
    let report = context.report()?;
    ensure!(
        report["cpv"] == cpv && report["build_id"] == build_id,
        "bridge identity mismatch"
    );
    Ok((report, log))
}

/// Check the target's framework once per transaction, before executing hooks.
/// Only the Rust planner may decide whether a declared phase is required.
pub fn empty_framework(tree: &Tree, builds: &[(&[u8], bool)]) -> Result<Vec<bool>> {
    if builds.is_empty() {
        return Ok(Vec::new());
    }
    let input = tempfile::tempdir()?;
    fs::write(input.path().join("adapter.py"), include_bytes!("bridge.py"))?;
    let cpv = "sys-apps/portage-3.0.82.2-r1";
    fs::write(
        input.path().join("request.json"),
        serde_json::to_vec(&serde_json::json!({"empty_framework":builds.len(),"cpv":cpv}))?,
    )?;
    for (i, (env, removing)) in builds.iter().enumerate() {
        fs::write(input.path().join(format!("{i}.bz2")), env)?;
        if *removing {
            File::create(input.path().join(format!("{i}.remove")))?;
        }
    }
    let context = ContextFiles::new(cpv, false)?;
    context.sandbox(tree, input.path(), None)?;
    let result: Vec<bool> = serde_json::from_value(context.report()?)?;
    ensure!(
        result.len() == builds.len(),
        "incomplete framework inspection"
    );
    Ok(result)
}

/// A fresh interpreter and linkage map after every VDB generation.
pub fn registry(tree: &Tree) -> Result<serde_json::Value> {
    let input = tempfile::tempdir()?;
    fs::write(input.path().join("adapter.py"), include_bytes!("bridge.py"))?;
    let cpv = "sys-apps/portage-3.0.82.2-r1";
    fs::write(
        input.path().join("request.json"),
        serde_json::to_vec(&serde_json::json!({"registry_only":true,"cpv":cpv}))?,
    )?;
    let context = ContextFiles::new(cpv, false)?;
    context.sandbox(tree, input.path(), None)?;
    context.report()
}

pub struct Session {
    input: tempfile::TempDir,
    files: ContextFiles,
    environment: Vec<u8>,
    archive: Rc<Verified>,
    cpv: String,
    outgoing: bool,
    started: bool,
    worker: Option<Worker>,
}

impl Session {
    pub fn new(archive: Rc<Verified>, environment: &[u8], outgoing: bool) -> Result<Self> {
        let cpv = crate::input::signed_package(&archive.metadata)?.cpv;
        Ok(Self {
            input: inputs(&archive, !outgoing)?,
            files: ContextFiles::new(&cpv, outgoing)?,
            environment: environment.to_vec(),
            archive,
            cpv,
            outgoing,
            started: false,
            worker: None,
        })
    }

    pub fn environment(&self) -> Vec<u8> {
        self.environment.clone()
    }

    pub fn run(
        &mut self,
        tree: &Tree,
        phase: &str,
        image: Option<&File>,
        replacing: &[String],
        replaced_by: Option<&str>,
    ) -> Result<Vec<u8>> {
        ensure!(
            matches!(
                phase,
                "pretend" | "setup" | "preinst" | "postinst" | "prerm" | "postrm"
            ) && self.outgoing == matches!(phase, "prerm" | "postrm")
                && image.is_some() == (phase == "preinst"),
            "invalid phase handoff"
        );
        let check_cap = phase == "postinst" && self.archive.blake2b == htop::ARCHIVE;

        let request = serde_json::json!({"cpv":self.cpv,"phase":phase,"initial":!self.started,"md5":self.archive.md5,
            "replacing":replacing,"replaced_by":replaced_by});
        fs::write(
            self.input.path().join("request.json"),
            serde_json::to_vec(&request)?,
        )?;
        self.files.report.as_file().set_len(0)?;
        self.files.saved.as_file().set_len(0)?;
        // The image fd is available only to a one-shot preinst sandbox.
        // Keep the import worker scoped to this one archive and direction.
        if matches!(phase, "setup" | "prerm") {
            ensure!(self.worker.is_none(), "duplicate worker start");
            self.worker = Some(self.files.spawn(tree, self.input.path(), None, true)?);
        }
        let log = match (&mut self.worker, phase) {
            (Some(worker), "setup" | "prerm" | "postinst" | "postrm") => {
                worker.dispatch(matches!(phase, "postinst" | "postrm"))?
            }
            _ => self.files.sandbox(tree, self.input.path(), image)?,
        };
        let result = self.files.report()?;
        ensure!(
            result["phase"] == phase && result["cpv"] == self.cpv,
            "missing phase completion"
        );
        if phase == "postinst" {
            let mut saved = Vec::new();
            self.files
                .saved
                .reopen()?
                .take(LOG_LIMIT + 1)
                .read_to_end(&mut saved)?;
            ensure!(
                saved.starts_with(b"BZh") && saved.len() as u64 <= LOG_LIMIT,
                "invalid saved postinst environment"
            );
            self.environment = saved;
        }
        if check_cap {
            htop::apply(tree, false)?;
        }
        self.started = true;
        Ok(log)
    }
}

struct ContextFiles {
    work: workspace::Workspace,
    build: String,
    report: tempfile::NamedTempFile,
    saved: tempfile::NamedTempFile,
}

impl ContextFiles {
    fn new(cpv: &str, outgoing: bool) -> Result<Self> {
        crate::atom::split_cpv(cpv).map_err(anyhow::Error::msg)?;
        let prefix = if outgoing { "._unmerge_/" } else { "" };
        let build = format!("/var/tmp/portage/{prefix}{cpv}");
        let work = workspace::Workspace::new()?;
        let ipc = work.directory().join("temp/.ipc");
        fs::create_dir(&ipc)?;
        fs::create_dir(work.directory().join("temp/image"))?;
        for name in ["in", "out"] {
            rustix::fs::mkfifoat(
                rustix::fs::CWD,
                ipc.join(name),
                rustix::fs::Mode::from_raw_mode(0o600),
            )?;
        }
        Ok(Self {
            build,
            work,
            report: tempfile::NamedTempFile::new()?,
            saved: tempfile::NamedTempFile::new()?,
        })
    }
    fn report(&self) -> Result<serde_json::Value> {
        let mut bytes = Vec::new();
        self.report
            .reopen()?
            .take(REPORT_LIMIT + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= REPORT_LIMIT,
            "bridge report too large"
        );
        serde_json::from_slice(&bytes).context("invalid bridge report")
    }
    fn sandbox(&self, tree: &Tree, input: &Path, image: Option<&File>) -> Result<Vec<u8>> {
        self.spawn(tree, input, image, false)?.wait()
    }
    fn spawn(
        &self,
        tree: &Tree,
        input: &Path,
        image: Option<&File>,
        persistent: bool,
    ) -> Result<Worker> {
        use std::os::unix::fs::MetadataExt;
        let log = tempfile::tempfile()?;
        // The other writable mounts are fresh tmpfs instances and the
        // detached workspace. Reject a writable bind into the app dataset
        // even if a caller supplies a misplaced scratch file.
        let target_dev = tree.root_fd().metadata()?.dev();
        for fd in [&log, self.saved.as_file(), self.report.as_file()]
            .into_iter()
            .chain(image)
        {
            ensure!(
                fd.metadata()?.dev() != target_dev,
                "writable bridge descriptor on target dataset"
            );
        }
        let mut filter = tempfile::tempfile()?;
        filter.write_all(&filter::program()?)?;
        filter.rewind()?;
        let root = tree.root_fd().as_raw_fd();
        let policy = filter.as_raw_fd();
        let mut cmd = Command::new("/usr/bin/bwrap");
        cmd.env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log.try_clone()?)
            .args([
                "--die-with-parent",
                "--new-session",
                "--unshare-pid",
                "--unshare-net",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
                "--cap-drop",
                "ALL",
                "--cap-add",
                "CAP_CHOWN",
                "--cap-add",
                "CAP_FOWNER",
                "--cap-add",
                "CAP_DAC_OVERRIDE",
                "--ro-bind-fd",
            ])
            .arg(root.to_string())
            .arg("/");
        for path in [
            "proc",
            "dev",
            "run",
            "tmp",
            "var/tmp",
            "home",
            "root",
            "sys",
            "var/cache/edb",
        ] {
            tree.dir(Path::new(path))?;
        }
        cmd.args(["--proc", "/proc", "--remount-ro", "/proc", "--dev", "/dev"]);
        for path in ["/run", "/tmp", "/var/tmp", "/var/cache/edb"] {
            cmd.args(["--size", "268435456", "--tmpfs", path]);
        }
        for path in ["/root", "/home", "/sys", "/.zfs"] {
            if tree.path().join(&path[1..]).try_exists()? {
                cmd.args(["--tmpfs", path, "--remount-ro", path]);
            }
        }
        // The shared filter denies mknod, including mkfifo. Provide only
        // Portage's two private FIFO endpoints on a bounded anonymous tmpfs.
        let point = tempfile::tempdir()?;
        let (attachment, session) = self.work.attach(point.path())?;
        cmd.arg("--bind").arg(session.join("temp")).arg(&self.build);
        let image_fd = image.map(AsRawFd::as_raw_fd);
        if let Some(fd) = image_fd {
            cmd.arg("--bind-fd")
                .arg(fd.to_string())
                .arg(format!("{}/image", self.build));
        }
        cmd.arg("--bind")
            .arg(self.saved.path())
            .arg("/run/saved.bz2");
        if input.join("verify-setcap").is_file() {
            ensure!(
                tree.physical(Path::new("usr/bin/setcap"), rustix::fs::OFlags::PATH)?
                    .context("missing setcap")?
                    .metadata()?
                    .is_file(),
                "invalid setcap path"
            );
            cmd.args(["--ro-bind"])
                .arg(input.join("verify-setcap"))
                .arg("/usr/bin/setcap");
        }
        cmd.arg("--ro-bind")
            .arg(input)
            .arg("/run/bridge")
            .arg("--bind")
            .arg(self.report.path())
            .arg("/run/report")
            .arg("--seccomp")
            .arg(policy.to_string())
            .args([
                "--clearenv",
                "--setenv",
                "PATH",
                "/usr/sbin:/usr/bin:/sbin:/bin",
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--setenv",
                "HOME",
                "/tmp",
                "--setenv",
                "TERM",
                "dumb",
                "--setenv",
                "FEATURES",
                // bwrap already owns the isolated PID namespace. The shared
                // seccomp policy forbids a second unshare inside Portage.
                "-getbinpkg -ebuild-locks -pid-sandbox",
                "--chdir",
                "/",
                "--",
                "/usr/bin/python3.14",
                "-I",
                "-B",
                "/run/bridge/adapter.py",
            ]);
        if persistent {
            cmd.arg("--worker")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped());
        }
        let parent = std::process::id() as libc::pid_t;
        // Keep the approved native runner byte-identical. Only bwrap receives
        // the pinned mount and seccomp descriptors. No host gate or control fd.
        unsafe {
            cmd.pre_exec(move || {
                attachment.attach_in_child()?;
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                    || libc::fcntl(root, libc::F_SETFD, 0) < 0
                    || libc::fcntl(policy, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if let Some(fd) = image_fd
                    && libc::fcntl(fd, libc::F_SETFD, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                }
                for (resource, limit) in [
                    (libc::RLIMIT_CORE, 0),
                    (libc::RLIMIT_CPU, 60),
                    (libc::RLIMIT_AS, 2u64 << 30),
                    (libc::RLIMIT_FSIZE, LOG_LIMIT),
                ] {
                    let lim = libc::rlimit {
                        rlim_cur: limit,
                        rlim_max: limit,
                    };
                    if libc::setrlimit(resource, &lim) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let child = cmd.spawn().context("start isolated Portage bridge")?;
        Ok(Worker {
            child,
            log,
            _point: point,
        })
    }
}

// The only protocol bytes are a wakeup and an acknowledgement. The read-only
// request and bounded result files belong to one package session.
struct Worker {
    _point: tempfile::TempDir,
    child: Child,
    log: File,
}
impl Drop for Worker {
    fn drop(&mut self) {
        if !matches!(self.child.try_wait(), Ok(Some(_))) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl Worker {
    fn dispatch(&mut self, last: bool) -> Result<Vec<u8>> {
        self.log.set_len(0)?;
        self.log.rewind()?;
        self.child
            .stdin
            .as_mut()
            .context("worker closed")?
            .write_all(b"P")?;
        if last {
            drop(self.child.stdin.take());
        }
        let start = Instant::now();
        let mut ack = [0];
        loop {
            self.watch(start)?;
            let stdout = self
                .child
                .stdout
                .as_mut()
                .context("no worker response pipe")?;
            let mut fd = libc::pollfd {
                fd: stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: fd is a single initialized pollfd and the pipe is live.
            let ready = unsafe { libc::poll(&mut fd, 1, 20) };
            if ready < 0 {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(e.into());
            }
            if ready != 0 {
                if stdout.read(&mut ack)? != 1 || ack[0] != b'K' {
                    bail!(
                        "Portage worker failed: {:?}",
                        String::from_utf8_lossy(&self.logs()?)
                    );
                }
                break;
            }
        }
        if last { self.wait() } else { self.logs() }
    }
    fn watch(&self, start: Instant) -> Result<()> {
        ensure!(
            start.elapsed() < Duration::from_secs(90) && self.log.metadata()?.len() < LOG_LIMIT,
            "bridge time or output limit reached"
        );
        Ok(())
    }
    fn logs(&mut self) -> Result<Vec<u8>> {
        self.log.rewind()?;
        let mut bytes = Vec::new();
        (&mut self.log).take(LOG_LIMIT).read_to_end(&mut bytes)?;
        ensure!(
            (bytes.len() as u64) < LOG_LIMIT,
            "bridge output limit reached"
        );
        Ok(bytes)
    }
    fn wait(&mut self) -> Result<Vec<u8>> {
        let start = Instant::now();
        loop {
            if let Some(status) = self.child.try_wait()? {
                let bytes = self.logs()?;
                ensure!(
                    status.success(),
                    "Portage bridge failed ({status}): {:?}",
                    String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(4096)..])
                );
                return Ok(bytes);
            }
            self.watch(start)?;
            thread::sleep(Duration::from_millis(10));
        }
    }
}
