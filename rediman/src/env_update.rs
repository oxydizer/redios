//! Gentoo env.d aggregation and loader-cache maintenance. All configuration is
//! parsed as data, including make.conf; no script from the target is sourced.
use anyhow::{Context, Result, bail, ensure};
use regex::Regex;
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::LazyLock;

use crate::{input, rootfs::Tree};

type Vars = BTreeMap<String, String>;
type Settings = BTreeMap<String, BTreeSet<String>>;
const SPACE: [&str; 2] = ["CONFIG_PROTECT", "CONFIG_PROTECT_MASK"];
const COLON: [&str; 12] = [
    "ADA_INCLUDE_PATH",
    "ADA_OBJECTS_PATH",
    "CLASSPATH",
    "INFODIR",
    "INFOPATH",
    "KDEDIRS",
    "LDPATH",
    "MANPATH",
    "PATH",
    "PKG_CONFIG_PATH",
    "PYTHONPATH",
    "ROOTPATH",
];

/// Read configuration files through a descriptor pinned inside the target.
/// 'source' is supported only for the Portage config reader, never env.d.
enum Statement {
    Set(String, String),
    Include(String),
}

fn statements(text: &str) -> Result<Vec<Statement>> {
    let mut words = shlex::split(text)
        .context("invalid quoting in Gentoo configuration")?
        .into_iter();
    let mut out = Vec::new();
    while let Some(mut word) = words.next() {
        if word == "source" {
            out.push(Statement::Include(
                words.next().context("source without filename")?,
            ));
            continue;
        }
        if word == "export" {
            word = words.next().context("incomplete export")?;
        }
        let (key, value) = match word.split_once('=') {
            Some((key, value)) => (key.to_owned(), value.to_owned()),
            None => {
                let next = words.next().context("expected assignment")?;
                if next == "=" {
                    (word, words.next().context("assignment without a value")?)
                } else if let Some(value) = next.strip_prefix('=') {
                    (word, value.to_owned())
                } else {
                    bail!("unsupported configuration statement {word:?}");
                }
            }
        };
        ensure!(
            key.bytes()
                .enumerate()
                .all(|(i, b)| b == b'_' || b.is_ascii_alphabetic() || i > 0 && b.is_ascii_digit())
                && !key.is_empty(),
            "invalid variable name {key:?}"
        );
        out.push(Statement::Set(key, value));
    }
    Ok(out)
}

fn open_config(tree: &Tree, path: &Path) -> Result<Option<fs::File>> {
    let mut retry = 8;
    loop {
        match openat2(
            tree.root_fd(),
            path,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
        ) {
            Ok(fd) => return Ok(Some(fd.into())),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::INTR) => continue,
            Err(Errno::AGAIN) if retry > 0 => {
                retry -= 1;
                std::thread::yield_now();
            }
            Err(e) => {
                return Err(e).with_context(|| format!("open target config {}", path.display()));
            }
        }
    }
}

fn procfd(file: &fs::File) -> PathBuf {
    format!("/proc/self/fd/{}", file.as_raw_fd()).into()
}

fn config_children(file: &fs::File, path: &Path) -> Result<Vec<PathBuf>> {
    let mut result = Vec::new();
    for entry in fs::read_dir(procfd(file))? {
        let entry = entry?;
        let name = entry.file_name();
        let s = name.to_str().context("non-UTF-8 config filename")?;
        if s.starts_with('.') || s.ends_with('~') || s.ends_with(".bak") {
            continue;
        }
        result.push(path.join(name));
    }
    result.sort();
    Ok(result)
}

fn env(tree: &Tree) -> Result<Vars> {
    let dir = Path::new("etc/env.d");
    let mut configs = Vec::new();
    let mut space: BTreeSet<String> = SPACE.map(String::from).into();
    let mut colon: BTreeSet<String> = COLON.map(String::from).into();
    if let Some(fd) = open_config(tree, dir)? {
        for path in config_children(&fd, dir)? {
            let name = path.file_name().unwrap().as_encoded_bytes();
            if name.len() < 3 || !name[..2].iter().all(u8::is_ascii_digit) {
                continue;
            }
            let Some(fd) = open_config(tree, &path)? else {
                continue;
            }; // dangling locale link
            ensure!(
                fd.metadata()?.is_file(),
                "invalid env.d entry {}",
                path.display()
            );
            let mut vars = Vars::new();
            for statement in statements(&fs::read_to_string(procfd(&fd))?)
                .with_context(|| format!("parse {}", path.display()))?
            {
                match statement {
                    Statement::Include(_) => {
                        bail!("unsupported source directive in {}", path.display())
                    }
                    Statement::Set(key, value) => {
                        ensure!(
                            !value.contains(['\0', '\n', '\r']),
                            "unrepresentable environment.d value in {}",
                            path.display()
                        );
                        vars.insert(key, value);
                    }
                }
            }
            if let Some(names) = vars.remove("SPACE_SEPARATED") {
                space.extend(names.split_whitespace().map(String::from));
            }
            if let Some(names) = vars.remove("COLON_SEPARATED") {
                colon.extend(names.split_whitespace().map(String::from));
            }
            configs.push(vars);
        }
    }
    let mut result = Vars::new();
    for key in space.iter().chain(colon.iter()) {
        let by_space = space.contains(key);
        let mut terms = Vec::new();
        for vars in &mut configs {
            if let Some(value) = vars.remove(key) {
                let parts: Vec<_> = if by_space {
                    value.split_whitespace().collect()
                } else {
                    value.split(':').collect()
                };
                for part in parts {
                    if !part.is_empty() && !terms.iter().any(|v| v == part) {
                        terms.push(part.to_owned());
                    }
                }
            }
        }
        if !terms.is_empty() {
            result.insert(key.clone(), terms.join(if by_space { " " } else { ":" }));
        }
    }
    for vars in configs {
        result.extend(vars);
    }
    Ok(result)
}

static VARIABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{([A-Za-z_][A-Za-z_0-9]*)\}|\$([A-Za-z_][A-Za-z_0-9]*)").unwrap()
});

fn expand(value: &str, vars: &Vars) -> String {
    VARIABLE
        .replace_all(value, |caps: &regex::Captures<'_>| {
            let key = caps.get(1).or_else(|| caps.get(2)).unwrap().as_str();
            vars.get(key).cloned().unwrap_or_default()
        })
        .into_owned()
}

fn apply_settings(settings: &mut Settings, vars: &Vars) -> Result<()> {
    for key in ["CONFIG_PROTECT", "CONFIG_PROTECT_MASK", "FEATURES"] {
        let Some(value) = vars.get(key) else { continue };
        ensure!(
            !value.contains(['$', '`']),
            "unsupported variable expansion in {key}"
        );
        let previous = settings.entry(key.to_owned()).or_default();
        for token in value.split_whitespace() {
            if token == "-*" {
                previous.clear();
            } else if let Some(unset) = token.strip_prefix('-') {
                previous.remove(unset);
            } else {
                previous.insert(token.into());
            }
        }
    }
    Ok(())
}

fn read_layer(
    tree: &Tree,
    path: &Path,
    known: &mut Vars,
    settings: &mut Settings,
    depth: usize,
) -> Result<()> {
    ensure!(depth < 64, "cyclic or deeply nested config includes");
    let Some(fd) = open_config(tree, path)? else {
        ensure!(depth == 0, "missing sourced config {}", path.display());
        return Ok(());
    };
    if fd.metadata()?.is_dir() {
        for child in config_children(&fd, path)? {
            read_layer(tree, &child, known, settings, depth + 1)?;
        }
        return Ok(());
    }
    ensure!(
        fd.metadata()?.is_file(),
        "invalid config file {}",
        path.display()
    );
    let mut layer = Vars::new();
    for statement in statements(&fs::read_to_string(procfd(&fd))?)
        .with_context(|| format!("parse {}", path.display()))?
    {
        match statement {
            Statement::Set(key, value) => {
                let value = expand(&value, known);
                known.insert(key.clone(), value.clone());
                layer.insert(key, value);
            }
            Statement::Include(name) => {
                apply_settings(settings, &layer)?;
                layer.clear();
                let include = expand(&name, known);
                let include = path.parent().unwrap_or(Path::new("")).join(include);
                read_layer(tree, &include, known, settings, depth + 1)?;
            }
        }
    }
    apply_settings(settings, &layer)
}

pub(super) fn protect_settings(tree: &Tree) -> Result<Settings> {
    let mut known = env(tree)?;
    let mut settings = Settings::new();
    settings.insert("CONFIG_PROTECT".into(), ["/etc".into()].into());
    apply_settings(&mut settings, &known)?;
    read_layer(
        tree,
        Path::new("usr/share/portage/config/make.globals"),
        &mut known,
        &mut settings,
        0,
    )?;
    for profile in input::profile_paths(tree.path())? {
        // A user profile can omit make.defaults.
        read_layer(
            tree,
            &profile.join("make.defaults"),
            &mut known,
            &mut settings,
            0,
        )?;
    }
    for path in ["etc/make.conf", "etc/portage/make.conf"] {
        read_layer(tree, Path::new(path), &mut known, &mut settings, 0)?;
    }
    Ok(settings)
}

fn put(
    tree: &Tree,
    path: &str,
    data: &[u8],
    mode: u32,
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let path = Path::new(path);
    if tree.read_optional(path)?.as_deref() != Some(data) {
        tree.mkdirs(path.parent().unwrap())?;
        tree.write(path, data, mode)?;
        changed.insert(path.to_owned());
    }
    Ok(())
}

pub fn update(tree: &Tree) -> Result<BTreeSet<PathBuf>> {
    let mut vars = env(tree)?;
    let mut changed = BTreeSet::new();
    let ldpaths = vars.remove("LDPATH").unwrap_or_default();
    let ldpaths: Vec<_> = ldpaths.split(':').filter(|p| !p.is_empty()).collect();
    let old = String::from_utf8(
        tree.read_optional(Path::new("etc/ld.so.conf"))?
            .unwrap_or_default(),
    )?;
    if old
        .lines()
        .map(|l| l.split('#').next().unwrap().trim())
        .filter(|l| !l.is_empty())
        .ne(ldpaths.iter().copied())
    {
        let mut conf = String::from(
            "# ld.so.conf autogenerated by env-update; make all changes to\n# contents of /etc/env.d directory.\n",
        );
        for path in ldpaths {
            conf.push_str(path);
            conf.push('\n');
        }
        put(tree, "etc/ld.so.conf", conf.as_bytes(), 0o644, &mut changed)?;
    }
    const NOTICE: &str =
        "# THIS FILE IS AUTOMATICALLY GENERATED BY env-update.\n# DO NOT EDIT THIS FILE.";
    let mut profile = format!(
        "{NOTICE} CHANGES TO STARTUP PROFILES\n# GO INTO /etc/profile NOT /etc/profile.env\n\n"
    );
    let mut csh = format!(
        "{NOTICE} CHANGES TO STARTUP PROFILES\n# GO INTO /etc/csh.cshrc NOT /etc/csh.env\n\n"
    );
    let mut systemd = format!("{NOTICE}\n\n");
    for (key, value) in vars {
        let quoted = value.replace('\'', "'\"'\"'");
        if value.starts_with('$') && !value.starts_with("${") {
            // Gentoo uses a leading dollar to request ANSI-C escapes. Preserve
            // escape pairs, quoting apostrophes and a final literal backslash.
            profile.push_str(&format!("export {key}=$'"));
            let mut chars = value[1..].chars();
            while let Some(ch) = chars.next() {
                match ch {
                    '\\' => {
                        profile.push(ch);
                        profile.push(chars.next().unwrap_or('\\'));
                    }
                    '\'' => profile.push_str("\\'"),
                    ch => profile.push(ch),
                }
            }
            profile.push_str("'\n");
        } else {
            profile.push_str(&format!("export {key}='{quoted}'\n"));
        }
        csh.push_str(&format!("setenv {key} '{quoted}'\n"));
        if !value.is_empty() {
            systemd.push_str(&format!("{key}={value}\n"));
        }
    }
    put(
        tree,
        "etc/profile.env",
        profile.as_bytes(),
        0o644,
        &mut changed,
    )?;
    put(tree, "etc/csh.env", csh.as_bytes(), 0o644, &mut changed)?;
    put(
        tree,
        "etc/environment.d/10-gentoo-env.conf",
        systemd.as_bytes(),
        0o644,
        &mut changed,
    )?;

    // -i skips *reading* the auxiliary cache. glibc still writes a new one.
    // Give the trusted host tool a read-only guest and capture both outputs
    // privately, so target symlinks cannot redirect a privileged write.
    let aux = "var/cache/ldconfig";
    tree.mkdirs(Path::new(aux))?;
    let output = tempfile::tempdir()?;
    let mut cmd = Command::new("/usr/bin/bwrap");
    cmd.current_dir(procfd(tree.root_fd())).env_clear();
    // Only the trusted host executable and its possible ELF loader/libraries
    // are needed before ldconfig enters the target. Recursively binding the
    // host root would also traverse unrelated, concurrently changing mounts.
    cmd.args(["--ro-bind", "/usr/sbin/ldconfig", "/ldconfig"]);
    for lib in ["/usr/lib", "/usr/lib64", "/lib", "/lib64"] {
        if Path::new(lib).is_dir() {
            cmd.args(["--ro-bind", lib, lib]);
        }
    }
    let result = cmd
        .args(["--tmpfs", "/tmp", "--ro-bind", ".", "/tmp/root", "--bind"])
        .arg(output.path())
        .args([
            "/tmp/root/var/cache/ldconfig",
            "--unshare-pid",
            "--die-with-parent",
            "--cap-add",
            "CAP_SYS_CHROOT",
            "--clearenv",
            "--chdir",
            "/",
            "--",
            "/ldconfig",
            "-X",
            "-i",
            "-r",
            "/tmp/root",
            "-C",
            "/var/cache/ldconfig/rediman-cache",
        ])
        .output()
        .context("launch isolated host ldconfig")?;
    ensure!(
        result.status.success(),
        "ldconfig failed ({}): {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    put(
        tree,
        "etc/ld.so.cache",
        &fs::read(output.path().join("rediman-cache"))?,
        0o644,
        &mut changed,
    )?;
    let aux_data = output.path().join("aux-cache");
    if aux_data.is_file() {
        put(
            tree,
            "var/cache/ldconfig/aux-cache",
            &fs::read(aux_data)?,
            0o600,
            &mut changed,
        )?;
    }
    Ok(changed)
}
