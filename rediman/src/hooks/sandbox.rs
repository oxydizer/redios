//! Execute approved binary-package phases inside this dataset's filesystem view.
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::{fd::AsRawFd, unix::process::CommandExt},
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use blake2::{Blake2b512, Digest};
use sha2::Sha256;
use tempfile::NamedTempFile;

use crate::{atom, env_update, input, model::Package, rootfs::Tree};

#[path = "seccomp.rs"]
mod filter;
#[path = "workspace.rs"]
mod workspace;
const SHIM: &[u8] = include_bytes!("shim.sh");
const LIMIT_ENV: u64 = 64 << 20;
const LIMIT_LOG: u64 = 8 << 20;
const TIMEOUT: Duration = Duration::from_secs(120);
const RUNTIME: &str = "/run/rediman";

pub fn revision() -> String {
    let mut h = Blake2b512::new();
    h.update(include_bytes!("sandbox.rs"));
    h.update(SHIM);
    // Hooks query active VDB/profile state through this exact implementation.
    h.update(include_bytes!("../atom.rs"));
    h.update(include_bytes!("../input.rs"));
    h.update(include_bytes!("../input/profile.rs"));
    h.update(include_bytes!("../input/reduce.rs"));
    h.update(include_bytes!("../model.rs"));
    h.update(include_bytes!("../env_update.rs"));
    h.update(include_bytes!("seccomp.rs"));
    h.update(include_bytes!("workspace.rs"));
    hex::encode(h.finalize())
}

// These are Portage 3.0.82.2's Bash-only EAPI, phase-helper and save routines.
const HELPERS: &[(&str, &str)] = &[
    (
        "isolated-functions.sh",
        "c5f720ee9d485f189d847b337cc8c9fbf078c1287ebb2516e1c44f3c93091d55",
    ),
    (
        "eapi.sh",
        "4124abbebe61f90195e032a663813465db077c5fce2bc5d79110d0315f2f1941",
    ),
    (
        "phase-helpers.sh",
        "d2fa64abb999ad783afafc0da570ca72871a3de7856798f5f30cb0baeb5c555d",
    ),
    (
        "version-functions.sh",
        "c59b079fb6961b0575d9d40181059da24805fa42ecbdac75ed83955ec63c962f",
    ),
    (
        "save-ebuild-env.sh",
        "1526fa1fc7782bed85ccffa1e4a25a2db5d635f36ab4a2a06bb3cb6ce50de750",
    ),
];

fn stage_helpers(tree: &Tree, directory: &Path) -> Result<()> {
    fs::create_dir(directory)?;
    for &(name, expected) in HELPERS {
        let path = Path::new("usr/lib/portage/python3.14").join(name);
        let bytes = tree.read(&path)?;
        ensure!(
            hex::encode(<Sha256 as sha2::Digest>::digest(&bytes)) == expected,
            "target Portage helper {name} differs from the qualified revision"
        );
        fs::write(directory.join(name), bytes)?;
    }
    Ok(())
}

pub struct PhaseResult {
    pub log: Vec<u8>,
    pub function_status: i32,
}

pub struct Session {
    environment_bz2: Vec<u8>,
    work: workspace::Workspace,
}

impl Session {
    pub fn new(environment_bz2: &[u8]) -> Result<Self> {
        ensure!(
            environment_bz2.starts_with(b"BZh") && environment_bz2.len() as u64 <= LIMIT_ENV,
            "invalid compressed phase environment"
        );
        Ok(Self {
            environment_bz2: environment_bz2.to_vec(),
            work: workspace::Workspace::new()?,
        })
    }

    pub fn environment(&self) -> Result<Vec<u8>> {
        Ok(self.environment_bz2.clone())
    }

    pub fn run(
        &mut self,
        tree: &Tree,
        pkg: &Package,
        phase: &str,
        image: Option<&File>,
        replacing: &[String],
        replaced_by: Option<&str>,
    ) -> Result<PhaseResult> {
        ensure!(
            matches!(
                phase,
                "pretend" | "setup" | "preinst" | "postinst" | "prerm" | "postrm"
            ),
            "invalid ebuild phase {phase}"
        );
        ensure!(
            image.is_some() == (phase == "preinst"),
            "pkg_{phase}: wrong image staging context"
        );
        let (cp, version) = atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
        let (cat, pn) = cp.split_once('/').context("invalid CP")?;
        let pf = pkg.cpv.split_once('/').unwrap().1;
        let build_dir = format!("/var/tmp/portage/{cat}/{pf}");
        // Signed inputs, the output buffers and the per-build T live in the
        // same kernel-bounded scratch tmpfs. The manager never opens hook
        // paths from T. The named attachment point has no contents on disk.
        let attach_point = tempfile::tempdir()?;
        let (attachment, session_path) = self.work.attach(attach_point.path())?;
        let ctl = tempfile::tempdir_in(self.work.directory())?;
        let control = session_path.join(ctl.path().file_name().expect("named control directory"));
        stage_helpers(tree, &ctl.path().join("portage"))?;
        fs::write(ctl.path().join("shim.sh"), SHIM)?;
        fs::write(ctl.path().join("input.bz2"), &self.environment_bz2)?;
        fs::write(
            ctl.path().join("installed.json"),
            serde_json::to_vec(&(&pkg.use_flags, input::phase_view(tree.path())?.installed))?,
        )?;
        let output = NamedTempFile::new_in(ctl.path())?;
        let completion = NamedTempFile::new_in(ctl.path())?;
        let log = tempfile::tempfile()?;
        let mut filter = tempfile::tempfile()?;
        filter.write_all(&filter::program()?)?;
        filter.rewind()?;

        // Require real mountpoints before bwrap operates on them. A recursive
        // bind of the root is safe because transaction admission rejects nested
        // mounts; do not substitute the convenience application's mount view.
        for path in [
            "dev", "proc", "run", "sys", "tmp", "var/tmp", "home", "root",
        ] {
            tree.dir(Path::new(path))?;
        }
        let mut cmd = Command::new("/usr/bin/bwrap");
        cmd.env_clear()
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(log.try_clone()?)
            .stderr(log.try_clone()?)
            .args([
                "--unshare-pid",
                "--unshare-net",
                "--unshare-ipc",
                "--unshare-uts",
                "--unshare-cgroup",
                "--hostname",
                "rediman",
                "--die-with-parent",
                "--new-session",
                "--cap-drop",
                "ALL",
            ]);
        for cap in [
            "CAP_CHOWN",
            "CAP_DAC_OVERRIDE",
            "CAP_FOWNER",
            "CAP_FSETID",
            "CAP_SETFCAP",
        ] {
            cmd.args(["--cap-add", cap]);
        }

        let mut fds = Vec::new();
        let mut mount = |cmd: &mut Command, file: File, dst: &str, readonly: bool| {
            cmd.arg(if readonly {
                "--ro-bind-fd"
            } else {
                "--bind-fd"
            })
            .arg(file.as_raw_fd().to_string())
            .arg(dst);
            fds.push(file);
        };
        mount(&mut cmd, tree.root_fd().try_clone()?, "/", false);
        for p in [
            "var/db/pkg",
            "var/lib/portage",
            "var/lib/rediman",
            "etc/portage",
            "var/cache/edb",
        ] {
            if let Some(f) = tree.physical(
                Path::new(p),
                rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::RDONLY,
            )? {
                mount(&mut cmd, f, &format!("/{p}"), true);
            }
        }
        cmd.args(["--proc", "/proc", "--remount-ro", "/proc", "--dev", "/dev"]);
        for path in ["/sys", "/home", "/root"] {
            cmd.args(["--tmpfs", path, "--remount-ro", path]);
        }
        if tree.path().join(".zfs").try_exists()? {
            cmd.args(["--tmpfs", "/.zfs", "--remount-ro", "/.zfs"]);
        }
        for path in ["/tmp", "/run", "/var/tmp"] {
            cmd.args(["--size", "268435456", "--tmpfs", path]);
        }
        let t = format!("{build_dir}/temp");
        cmd.arg("--bind").arg(session_path.join("temp")).arg(&t);
        if let Some(image) = image {
            ensure!(image.metadata()?.is_dir(), "invalid preinst image");
            mount(
                &mut cmd,
                image.try_clone()?,
                &format!("{build_dir}/image"),
                false,
            );
        }
        cmd.args(["--dir", RUNTIME]);
        for name in ["shim.sh", "input.bz2", "installed.json", "portage"] {
            cmd.arg("--ro-bind")
                .arg(control.join(name))
                .arg(format!("{RUNTIME}/{name}"));
        }
        mount(
            &mut cmd,
            File::open("/proc/self/exe")?,
            "/run/rediman/rediman",
            true,
        );
        for (file, name) in [(&output, "next.bz2"), (&completion, "completed")] {
            cmd.arg("--bind")
                .arg(control.join(file.path().file_name().expect("named output")))
                .arg(format!("{RUNTIME}/{name}"));
        }
        let mut settings = env_update::protect_settings(tree)?;
        let features = settings.entry("FEATURES".into()).or_default();
        features.remove("binpkg-ignore-signature");
        features.insert("binpkg-request-signature".into());
        let words = |key| {
            settings
                .get(key)
                .map(|v| v.iter().cloned().collect::<Vec<_>>().join(" "))
                .unwrap_or_default()
        };
        cmd.arg("--seccomp")
            .arg(filter.as_raw_fd().to_string())
            .args([
                "--clearenv",
                "--setenv",
                "LANG",
                "C",
                "--setenv",
                "LC_ALL",
                "C",
                "--setenv",
                "PATH",
                "/usr/sbin:/usr/bin:/sbin:/bin",
                "--chdir",
                "/",
                "--",
                "/bin/bash",
                "--noprofile",
                "--norc",
                "-O",
                "extglob",
                "/run/rediman/shim.sh",
            ])
            .args([
                phase,
                cat,
                pn,
                pf,
                version,
                &pkg.slot,
                &pkg.repository,
                &build_dir,
                &replacing.join(" "),
                replaced_by.unwrap_or(""),
                &pkg.use_flags.iter().cloned().collect::<Vec<_>>().join(" "),
                &pkg.iuse.iter().cloned().collect::<Vec<_>>().join(" "),
                &words("FEATURES"),
                &words("CONFIG_PROTECT"),
                &words("CONFIG_PROTECT_MASK"),
            ]);
        fds.push(filter);
        let extra: Vec<_> = fds.iter().map(AsRawFd::as_raw_fd).collect();
        // The child closes unrelated inherited descriptors at exec. bwrap
        // consumes each explicitly passed fd before invoking the target shell.
        let parent_pid = std::process::id() as libc::pid_t;
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::getppid() != parent_pid {
                    return Err(io::Error::from_raw_os_error(libc::ECANCELED));
                }
                attachment.attach_in_child()?;
                if libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) < 0
                    || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0
                {
                    return Err(io::Error::last_os_error());
                }
                for fd in &extra {
                    if libc::fcntl(*fd, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                for (kind, max) in [
                    (libc::RLIMIT_CORE, 0),
                    (libc::RLIMIT_AS, 2u64 << 30),
                    (libc::RLIMIT_FSIZE, 128 << 20),
                    (libc::RLIMIT_CPU, 90),
                ] {
                    let mut lim = libc::rlimit {
                        rlim_cur: 0,
                        rlim_max: 0,
                    };
                    if libc::getrlimit(kind, &mut lim) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    lim.rlim_max = lim.rlim_max.min(max);
                    lim.rlim_cur = lim.rlim_cur.min(lim.rlim_max);
                    if libc::setrlimit(kind, &lim) != 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
                libc::umask(0o022);
                Ok(())
            });
        }
        let mut child = cmd.spawn().context("start confined ebuild phase")?;
        let start = Instant::now();
        let status = (|| -> Result<_> {
            loop {
                if let Some(status) = child.try_wait()? {
                    return Ok(status);
                }
                if start.elapsed() > TIMEOUT || log.metadata()?.len() > LIMIT_LOG {
                    bail!("{} pkg_{phase} exceeded its time or log limit", pkg.cpv);
                }
                thread::sleep(Duration::from_millis(10));
            }
        })()
        .inspect_err(|_| {
            // This also covers OS errors during monitoring. Stop bwrap and
            // its parent-death-linked PID namespace before allowing rollback.
            let _ = child.kill();
            let _ = child.wait();
        })?;
        let mut log = log;
        log.rewind()?;
        let mut bytes = Vec::new();
        log.take(LIMIT_LOG + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= LIMIT_LOG,
            "{} pkg_{phase} exceeded its log limit",
            pkg.cpv
        );
        ensure!(
            status.success(),
            "{} pkg_{phase} failed ({status}): {}",
            pkg.cpv,
            String::from_utf8_lossy(&bytes[bytes.len().saturating_sub(8192)..])
        );
        let mut next = Vec::new();
        output
            .reopen()?
            .take(LIMIT_ENV + 1)
            .read_to_end(&mut next)?;
        ensure!(
            next.starts_with(b"BZh") && next.len() as u64 <= LIMIT_ENV,
            "{} pkg_{phase} did not complete environment publication",
            pkg.cpv
        );
        self.environment_bz2 = next;
        let mut stamp = String::new();
        completion.reopen()?.take(5).read_to_string(&mut stamp)?;
        let function_status: i32 = stamp
            .trim()
            .parse()
            .context("phase exited without completion record")?;
        ensure!(
            (0..=255).contains(&function_status),
            "invalid phase completion record"
        );
        Ok(PhaseResult {
            log: bytes,
            function_status,
        })
    }
}

/// Oracle for Bash has_version and best_version over the exact VDB visible
/// when the phase started. Each root option identifies this same app root.
pub fn query(op: &str, args: &[String]) -> Result<bool> {
    let atom = match args {
        [one] => one,
        [opt, one] if matches!(opt.as_str(), "-r" | "-b" | "-d" | "--host-root") => one,
        _ => bail!("expected one package atom for {op}"),
    };
    ensure!(
        matches!(op, "best_version" | "has_version"),
        "unknown hook query {op}"
    );
    let (built_use, installed): (BTreeSet<String>, Vec<Package>) =
        serde_json::from_reader(File::open("/run/rediman/installed.json")?)?;
    let evaluated = atom::reduce_atom(atom, &built_use).map_err(anyhow::Error::msg)?;
    let wanted = atom::Atom::parse(&evaluated).map_err(anyhow::Error::msg)?;
    ensure!(!wanted.blocker, "package query cannot use a blocker");
    let mut best = None;
    for pkg in &installed {
        let (cp, v) = atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
        if cp == wanted.cp
            && wanted.matches(pkg, v)
            && best.is_none_or(|(_, old)| atom::version_cmp(v, old).is_gt())
        {
            best = Some((&pkg.cpv, v));
        }
    }
    if op == "best_version" {
        // Portage emits an empty line with success for a missing best match.
        println!("{}", best.map(|(cpv, _)| cpv.as_str()).unwrap_or(""));
        return Ok(true);
    }
    Ok(best.is_some())
}
