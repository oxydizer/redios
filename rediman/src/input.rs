//! Read-only inputs for the solver and validation of binhost claims.
mod profile;
mod reduce;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use rustix::fs::{Mode, OFlags, ResolveFlags, openat2};

use crate::atom::split_cpv;
use crate::model::{Index, Package, Record, Target};
use reduce::reduce;

type Fields = BTreeMap<String, String>;

const PACKAGE_FIELDS: &[&str] = &[
    "CATEGORY",
    "PF",
    "SLOT",
    "USE",
    "IUSE",
    "IUSE_EFFECTIVE",
    "repository",
    "RDEPEND",
    "IDEPEND",
    "PDEPEND",
    "PROVIDES",
    "REQUIRES",
    "BUILD_TIME",
    "BUILD_ID",
    "EAPI",
];
const EXTRA_FIELDS: &[&str] = &[
    "CHOST",
    "EAPI",
    "IUSE",
    "DEFINED_PHASES",
    "KEYWORDS",
    "LICENSE",
    "RESTRICT",
    "BDEPEND",
    "DEPEND",
];

fn value<'a>(fields: &'a Fields, key: &str) -> &'a str {
    fields.get(key).map_or("", String::as_str)
}

fn required<'a>(fields: &'a Fields, key: &str) -> Result<&'a str> {
    let v = value(fields, key);
    ensure!(!v.is_empty(), "missing {key}");
    Ok(v)
}

fn flags(text: &str) -> BTreeSet<String> {
    text.split_ascii_whitespace().map(str::to_owned).collect()
}

fn declared(text: &str) -> impl Iterator<Item = String> + '_ {
    text.split_ascii_whitespace()
        .map(|s| s.trim_start_matches(['+', '-']).to_owned())
}

fn implicit_flags(header: &Fields) -> BTreeSet<String> {
    let mut out = flags(value(header, "IUSE_IMPLICIT"));
    let unprefixed = flags(value(header, "USE_EXPAND_UNPREFIXED"));
    for group in value(header, "USE_EXPAND_IMPLICIT").split_ascii_whitespace() {
        let prefix = if unprefixed.contains(group) {
            String::new()
        } else {
            format!("{}_", group.to_ascii_lowercase())
        };
        for name in value(header, &format!("USE_EXPAND_VALUES_{group}")).split_ascii_whitespace() {
            out.insert(format!("{prefix}{name}"));
        }
    }
    out
}

fn sonames(text: &str) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    let mut abi = None;
    for token in text.split_ascii_whitespace() {
        if let Some(prefix) = token.strip_suffix(':') {
            ensure!(!prefix.is_empty(), "empty soname ABI in {text}");
            abi = Some(prefix);
        } else {
            let abi = abi.context("soname without an ABI prefix")?;
            names.insert(format!("{abi}:{token}"));
        }
    }
    Ok(names)
}

fn eapi(fields: &Fields) -> Result<u64> {
    let eapi = fields
        .get("EAPI")
        .map_or("0", String::as_str)
        .parse::<u64>()?;
    ensure!(eapi <= 9, "unsupported EAPI {eapi}");
    Ok(eapi)
}

fn package(cpv: &str, fields: &Fields, implicit: &BTreeSet<String>) -> Result<Package> {
    split_cpv(cpv).map_err(anyhow::Error::msg)?;
    let use_flags = flags(value(fields, "USE"));
    let mut iuse = match fields.get("IUSE_EFFECTIVE") {
        Some(effective) => flags(effective),
        None => implicit.clone(),
    };
    iuse.extend(declared(value(fields, "IUSE")));
    let eapi = eapi(fields)?;
    let dep = |key| {
        reduce(value(fields, key), &use_flags, true, eapi).with_context(|| format!("{cpv} {key}"))
    };
    let slot = value(fields, "SLOT");
    ensure!(
        !slot.is_empty()
            && slot.split('/').count() <= 2
            && slot.split('/').all(|part| !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+_.-".contains(&b))),
        "invalid SLOT {slot:?} for {cpv}"
    );
    Ok(Package {
        cpv: cpv.to_owned(),
        slot: slot.to_owned(),
        repository: value(fields, "repository").to_owned(),
        rdepend: dep("RDEPEND")?,
        pdepend: dep("PDEPEND")?,
        idepend: dep("IDEPEND")?,
        use_flags,
        iuse,
        provides: sonames(value(fields, "PROVIDES"))?,
        requires: sonames(value(fields, "REQUIRES"))?,
        build_id: fields
            .get("BUILD_ID")
            .filter(|s| !s.is_empty())
            .map_or(Ok(0), |s| s.parse())?,
        build_time: fields
            .get("BUILD_TIME")
            .filter(|s| !s.is_empty())
            .map_or(Ok(0), |s| s.parse())?,
    })
}

/// Restrict paths to literal, repository-relative GPKG names. The subset is
/// also safe to append to an HTTPS base URL without interpreting URL syntax.
pub fn check_path(path: &str) -> Result<()> {
    ensure!(
        path.ends_with(".gpkg.tar")
            && path.split('/').all(|part| !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_+.".contains(&b))),
        "invalid binhost package path {path:?}"
    );
    Ok(())
}

fn hex_field(fields: &Fields, name: &str, length: usize) -> Result<String> {
    let value = required(fields, name)?;
    ensure!(
        value.len() == length && value.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid {name}"
    );
    Ok(value.to_ascii_lowercase())
}

fn index_record(
    mut fields: Fields,
    header: &Fields,
    implicit: &BTreeSet<String>,
) -> Result<Record> {
    let path = required(&fields, "PATH")?.to_owned();
    check_path(&path)?;
    let repo = fields
        .get("REPO")
        .or_else(|| header.get("REPO"))
        .cloned()
        .unwrap_or_default();
    fields.insert("repository".into(), repo);
    fields.entry("SLOT".into()).or_insert_with(|| "0".into());
    fields.entry("EAPI".into()).or_insert_with(|| "0".into());
    fields
        .entry("CHOST".into())
        .or_insert_with(|| value(header, "CHOST").to_owned());
    // This key exists in the signed package. The index advertises IUSE plus its
    // header-level implicit flags; infer the provisional set only from those.
    fields.remove("IUSE_EFFECTIVE");
    required(&fields, "BUILD_TIME")?;
    required(&fields, "BUILD_ID")?;
    let cpv = required(&fields, "CPV")?;
    let package = package(cpv, &fields, implicit)?;
    let size = required(&fields, "SIZE")?.parse::<u64>()?;
    ensure!(size > 0, "{cpv}: empty package");
    Ok(Record {
        package,
        path,
        size,
        md5: hex_field(&fields, "MD5", 32)?,
        sha1: hex_field(&fields, "SHA1", 40)?,
        comparison: EXTRA_FIELDS
            .iter()
            .map(|&k| (k.to_owned(), value(&fields, k).to_owned()))
            .collect(),
    })
}

pub fn parse_index(text: &str) -> Result<Index> {
    let mut header = None;
    let mut implicit = BTreeSet::new();
    let mut records = Vec::new();
    let mut paths = BTreeSet::new();
    let mut stanza = Fields::new();
    for (line_no, line) in text.lines().chain(std::iter::once("")).enumerate() {
        if !line.trim().is_empty() {
            let (key, v) = line
                .split_once(':')
                .with_context(|| format!("missing ':' on index line {}", line_no + 1))?;
            ensure!(
                !key.is_empty()
                    && !key
                        .bytes()
                        .any(|b| b.is_ascii_whitespace() || b.is_ascii_control()),
                "invalid index field name on line {}",
                line_no + 1
            );
            ensure!(
                stanza.insert(key.to_owned(), v.trim().to_owned()).is_none(),
                "duplicate {key} on index line {}",
                line_no + 1
            );
        } else if !stanza.is_empty() {
            let entries = std::mem::take(&mut stanza);
            if let Some(header) = &header {
                let record = index_record(entries, header, &implicit)
                    .with_context(|| format!("binhost record ending on line {}", line_no + 1))?;
                ensure!(
                    paths.insert(record.path.clone()),
                    "ambiguous index PATH {}",
                    record.path
                );
                records.push(record);
            } else {
                ensure!(
                    entries.get("VERSION").is_none_or(|v| v == "0"),
                    "unsupported Packages index version"
                );
                implicit = implicit_flags(&entries);
                header = Some(entries);
            }
        }
    }
    let header = header.context("missing Packages header")?;
    ensure!(
        required(&header, "PACKAGES")?.parse::<usize>()? == records.len(),
        "Packages count differs from header"
    );
    let timestamp = required(&header, "TIMESTAMP")?.parse()?;
    let repo_revisions =
        serde_json::from_str(header.get("REPO_REVISIONS").map_or("{}", String::as_str))
            .context("invalid REPO_REVISIONS in Packages header")?;
    Ok(Index {
        records,
        timestamp,
        repo_revisions,
    })
}

pub fn signed_package(fields: &Fields) -> Result<Package> {
    let cpv = format!(
        "{}/{}",
        required(fields, "CATEGORY")?,
        required(fields, "PF")?
    );
    required(fields, "BUILD_ID")?;
    required(fields, "BUILD_TIME")?;
    package(&cpv, fields, &BTreeSet::new())
}

pub fn authenticate(record: &Record, fields: &Fields) -> Result<Package> {
    let signed = signed_package(fields)?;
    let mut advertised = record.package.clone();
    // Older builds can legitimately have a different implicit architecture set.
    // The final solve uses the signed effective set; explicit IUSE is compared below.
    advertised.iuse.clone_from(&signed.iuse);
    for key in EXTRA_FIELDS {
        let expected = value(&record.comparison, key);
        let actual = value(fields, key);
        let normalize = |s: &str| -> Result<String> {
            match *key {
                "LICENSE" | "RESTRICT" | "DEPEND" | "BDEPEND" => {
                    reduce(s, &signed.use_flags, key.ends_with("DEPEND"), eapi(fields)?)
                }
                "IUSE" | "DEFINED_PHASES" | "KEYWORDS" => {
                    Ok(flags(s).into_iter().collect::<Vec<_>>().join(" "))
                }
                "EAPI" if s.is_empty() => Ok("0".to_owned()),
                _ => Ok(s.to_owned()),
            }
        };
        ensure!(
            normalize(actual)? == normalize(expected)?,
            "{}: index {key} differs from signed metadata",
            signed.cpv
        );
    }
    ensure!(
        signed.cpv == advertised.cpv,
        "index CPV {} differs from signed CPV {}",
        advertised.cpv,
        signed.cpv
    );
    ensure!(
        signed == advertised,
        "{}: signed build identity, USE, slot, repository or requirements differ from index",
        signed.cpv
    );
    Ok(signed)
}

/// All lookups, including absolute symlinks and '..' in a profile's parent
/// list, use the inspected root as Linux's pathname resolution root.
struct Root(fs::File);

fn fd_path(file: &fs::File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

fn contents(file: &fs::File) -> Result<String> {
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular target metadata file"
    );
    Ok(fs::read_to_string(fd_path(file))?)
}

impl Root {
    fn new(path: &Path) -> Result<Self> {
        let root = rustix::fs::open(
            path,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .with_context(|| format!("open target {}", path.display()))?
        .into();
        Ok(Self(root))
    }

    fn open(&self, path: &Path) -> Result<Option<fs::File>> {
        use rustix::io::Errno;

        // IN_ROOT can return EAGAIN when the kernel cannot rule out a
        // concurrent rename during lookup (including a '..' in a symlink).
        let mut retries = 8;
        loop {
            match openat2(
                &self.0,
                path,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS,
            ) {
                Ok(fd) => return Ok(Some(fd.into())),
                Err(Errno::NOENT) => return Ok(None),
                Err(Errno::INTR) => continue,
                Err(Errno::AGAIN) if retries > 0 => {
                    retries -= 1;
                    std::thread::yield_now();
                }
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("open {} inside target", path.display()));
                }
            }
        }
    }

    /// Use the resolved path for profile inheritance and cycle detection.
    /// Subsequent accesses go back through openat2.
    fn path_for(&self, file: &fs::File) -> Result<PathBuf> {
        let root = fs::read_link(fd_path(&self.0))?;
        let path = fs::read_link(fd_path(file))?;
        Ok(Path::new("/").join(path.strip_prefix(root)?))
    }

    fn directories(&self, parent: &Path) -> Result<Vec<PathBuf>> {
        let dir = self
            .open(parent)?
            .with_context(|| format!("missing target directory {}", parent.display()))?;
        let mut dirs = Vec::new();
        for entry in fs::read_dir(fd_path(&dir))? {
            let entry = entry?;
            let name = entry.file_name();
            if name.as_encoded_bytes().starts_with(b".") {
                continue;
            }
            let path = parent.join(name);
            let kind = entry.file_type()?;
            let is_directory = if kind.is_symlink() {
                self.open(&path)?
                    .context("dangling VDB directory link")?
                    .metadata()?
                    .is_dir()
            } else {
                kind.is_dir()
            };
            if is_directory {
                dirs.push(path)
            }
        }
        Ok(dirs)
    }
}

pub fn profile_paths(root: &Path) -> Result<Vec<PathBuf>> {
    Ok(profile::paths(&Root::new(root)?)?.1)
}

pub fn binhost(root: &Path) -> Result<String> {
    let root = Root::new(root)?;
    let path = Path::new("/etc/portage/binrepos.conf/gentoo.conf");
    let file = root
        .open(path)?
        .context("missing gentoo.conf. Specify --binhost")?;
    let text = contents(&file)?;
    let mut gentoo = false;
    let mut uri = None;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            gentoo = line == "[gentoo]";
        } else if gentoo
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "sync-uri"
        {
            ensure!(
                uri.replace(value.trim().to_owned()).is_none(),
                "duplicate gentoo sync-uri"
            );
        }
    }
    uri.filter(|value| !value.is_empty())
        .context("missing gentoo sync-uri. Specify --binhost")
}

pub fn read_target(root: &Path) -> Result<Target> {
    read_installed(root, false)
}

/// Portage's phase queries see published entries. During binary replacement
/// its staging directory can also be present while old removal hooks run.
pub fn phase_view(root: &Path) -> Result<Target> {
    read_installed(root, true)
}

fn read_installed(root: &Path, phase_view: bool) -> Result<Target> {
    let root = Root::new(root)?;
    let vdb = Path::new("/var/db/pkg");
    let mut installed = Vec::new();
    let mut chost: Option<String> = None;
    for category in root.directories(vdb)? {
        for path in root.directories(&category)? {
            if phase_view
                && path
                    .file_name()
                    .is_some_and(|n| n.as_encoded_bytes().starts_with(b"-MERGING-"))
            {
                continue;
            }
            let cpv = path
                .strip_prefix(vdb)?
                .to_str()
                .context("non-UTF8 VDB package")?;
            let mut fields = Fields::new();
            for &key in PACKAGE_FIELDS {
                let entry = path.join(key);
                if let Some(file) = root.open(&entry)? {
                    let text =
                        contents(&file).with_context(|| format!("read VDB {}", entry.display()))?;
                    fields.insert(key.into(), text.trim().to_owned());
                }
            }
            let (cat, pf) = cpv.split_once('/').context("invalid VDB name")?;
            ensure!(
                fields.get("CATEGORY").is_none_or(|v| v == cat)
                    && fields.get("PF").is_none_or(|v| v == pf),
                "{cpv}: installed metadata identifies a different package"
            );
            if split_cpv(cpv).map_err(anyhow::Error::msg)?.0 == "sys-libs/glibc" {
                let file = root
                    .open(&path.join("CHOST"))?
                    .context("installed glibc VDB lacks CHOST")?;
                let host = contents(&file)?;
                let host = host.trim();
                ensure!(
                    !host.is_empty() && chost.as_ref().is_none_or(|c| c == host),
                    "missing or inconsistent native glibc CHOST"
                );
                chost = Some(host.to_owned());
            }
            installed.push(
                package(cpv, &fields, &BTreeSet::new())
                    .with_context(|| format!("installed package {cpv}"))?,
            );
        }
    }
    installed.sort_by(|a, b| a.cpv.cmp(&b.cpv));
    let mut target = Target {
        installed,
        chost,
        ..Default::default()
    };
    profile::read(&root, &mut target)?;
    Ok(target)
}
