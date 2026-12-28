//! Release-owned, exact-build phase approvals. App roots never supply policy.
use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use crate::{rootfs::Tree, transaction};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    #[serde(default)]
    approval: Vec<Entry>,
    #[serde(default)]
    schedule: Vec<Schedule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Schedule {
    context: String,
    reference_lock: String,
    portage_log_sha256: String,
    archive_order: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    cpv: String,
    gpkg_blake2b: String,
    phase: String,
    context: String,
    function_status: u8,
    reference_lock: String,
    shim_revision: String,
    reference_evidence: String,
    native_evidence: String,
    #[serde(default)]
    validator: Option<String>,
    #[serde(default)]
    effects: Vec<String>,
    #[serde(default)]
    image_effects: Vec<String>,
    #[serde(default)]
    needs: Vec<String>,
}

pub struct Catalog {
    entries: BTreeMap<(String, String, String), Approval>,
    revision: String,
    schedules: Vec<Schedule>,
}

pub struct Approval {
    entry: Entry,
    effects: BTreeSet<PathBuf>,
    image_effects: BTreeSet<PathBuf>,
}

fn digest(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
}

fn short_phase(phase: &str) -> Result<&str> {
    let phase = phase.strip_prefix("pkg_").unwrap_or(phase);
    ensure!(
        matches!(
            phase,
            "pretend" | "setup" | "preinst" | "postinst" | "prerm" | "postrm"
        ),
        "unsupported merge phase {phase:?}"
    );
    Ok(phase)
}

fn relative(value: &str) -> Result<&Path> {
    let raw = value
        .strip_prefix('/')
        .context("approval paths must be absolute")?;
    ensure!(
        raw.split('/').all(|s| !matches!(s, "" | "." | "..")) && !raw.chars().any(char::is_control),
        "invalid approval path {value:?}"
    );
    Ok(Path::new(raw))
}

fn paths(values: &[String]) -> Result<BTreeSet<PathBuf>> {
    let mut result = BTreeSet::new();
    for v in values {
        let path = relative(v)?;
        ensure!(
            ![
                "boot",
                "dev",
                "home",
                "proc",
                "run",
                "sys",
                "tmp",
                ".zfs",
                "etc/portage",
                "var/cache/edb",
                "var/db/pkg",
                "var/db/.pkg.portage_lockfile",
                "var/db/repos",
                "var/lib/portage",
                "var/lib/rediman",
                "var/log/rediman",
                "var/tmp/portage"
            ]
            .iter()
            .any(|part| path.starts_with(part)),
            "protected phase effect {v:?}"
        );
        ensure!(
            result.insert(path.to_owned()),
            "duplicate phase effect {v:?}"
        );
    }
    Ok(result)
}

impl Catalog {
    pub fn load() -> Result<Self> {
        Self::parse(include_str!("../../approvals/phases.toml"))
    }

    fn parse(text: &str) -> Result<Self> {
        let policy: Manifest = toml::from_str(text).context("invalid phase approval manifest")?;
        ensure!(policy.format == 1, "unsupported phase approval format");
        let mut entries = BTreeMap::new();
        for entry in policy.approval {
            let phase = short_phase(&entry.phase)?.to_owned();
            crate::atom::split_cpv(&entry.cpv).map_err(anyhow::Error::msg)?;
            ensure!(
                digest(&entry.gpkg_blake2b, 128)
                    && digest(&entry.shim_revision, 128)
                    && (digest(&entry.reference_lock, 128) || digest(&entry.reference_lock, 64))
                    && digest(&entry.reference_evidence, 64)
                    && digest(&entry.native_evidence, 64),
                "invalid phase evidence identity for {}",
                entry.cpv
            );
            if let Some(rule) = &entry.validator {
                ensure!(
                    rule == "nss-hmac-sha256-v2.1"
                        && entry.cpv == NSS_CPV
                        && entry.gpkg_blake2b == NSS_ARCHIVE
                        && matches!(phase.as_str(), "postinst" | "postrm"),
                    "unsupported output validator"
                );
            }
            ensure!(
                entry.gpkg_blake2b != NSS_ARCHIVE
                    || phase != "postinst"
                    || entry.validator.is_some(),
                "NSS postinst requires verified shlibsign outputs"
            );
            let effects = paths(&entry.effects)?;
            let image_effects = paths(&entry.image_effects)?;
            ensure!(
                phase == "preinst" || image_effects.is_empty(),
                "image effects require pkg_preinst"
            );
            for n in &entry.needs {
                relative(n.strip_suffix('?').unwrap_or(n))?;
            }
            ensure!(
                matches!(
                    entry.context.as_str(),
                    "install" | "reinstall" | "replace" | "remove"
                ),
                "invalid phase approval context"
            );
            let key = (entry.gpkg_blake2b.clone(), phase, entry.context.clone());
            ensure!(
                entries
                    .insert(
                        key,
                        Approval {
                            entry,
                            effects,
                            image_effects
                        }
                    )
                    .is_none(),
                "duplicate phase approval"
            );
        }
        let mut seen = BTreeSet::new();
        for schedule in &policy.schedule {
            let archives = schedule.archive_order.iter().collect::<BTreeSet<_>>();
            ensure!(
                matches!(
                    schedule.context.as_str(),
                    "install" | "reinstall" | "replace"
                ) && digest(&schedule.reference_lock, 128)
                    && digest(&schedule.portage_log_sha256, 64)
                    && !archives.is_empty()
                    && archives.len() == schedule.archive_order.len()
                    && archives.iter().all(|a| digest(a, 128))
                    && seen.insert((&schedule.context, &schedule.reference_lock)),
                "invalid Portage reference order"
            );
        }
        Ok(Self {
            entries,
            schedules: policy.schedule,
            revision: super::sandbox::revision(),
        })
    }

    /// A reference is a preference among steps already permitted by dependency
    /// ordering. A subset can borrow it if every covering reference agrees.
    pub fn schedule<'a>(
        &self,
        hashes: impl IntoIterator<Item = &'a str>,
        context: &str,
    ) -> Option<&[String]> {
        let requested = hashes.into_iter().collect::<BTreeSet<_>>();
        if requested.is_empty() {
            return None;
        }
        let mut matching = self
            .schedules
            .iter()
            .filter(|s| s.context == context)
            .filter_map(|s| {
                let order = s
                    .archive_order
                    .iter()
                    .map(String::as_str)
                    .filter(|h| requested.contains(h))
                    .collect::<Vec<_>>();
                (order.len() == requested.len()).then_some((s, order))
            });
        let (first, order) = matching.next()?;
        matching
            .all(|(_, other)| other == order)
            .then_some(&first.archive_order)
    }

    /// Every file an approved phase function may rewrite after the merge. A hook
    /// can regenerate another package's file (vim's helptags rewrites vim-core's
    /// doc/tags), so the owner of the path is not the package that declares it.
    #[cfg(test)]
    pub fn effects(&self) -> BTreeSet<&Path> {
        self.entries
            .values()
            .flat_map(|approval| approval.effects.iter().map(PathBuf::as_path))
            .collect()
    }

    pub fn require(
        &self,
        cpv: &str,
        archive: &str,
        phase: &str,
        inherited: &str,
        context: &str,
    ) -> Result<&Approval> {
        let phase = short_phase(phase)?;
        if let Some(eclass) = inherited.split_whitespace().find(|e| {
            matches!(
                *e,
                "mount-boot"
                    | "linux-mod"
                    | "linux-mod-r1"
                    | "dist-kernel-utils"
                    | "kernel-install"
                    | "kernel-build"
            )
        }) {
            bail!("{cpv} inherits {eclass}; use gentoo-root emerge");
        }
        let approved = self
            .entries
            .get(&(archive.to_owned(), phase.to_owned(), context.to_owned()))
            .with_context(|| {
                format!("{cpv} pkg_{phase} has no exact-build approval for {context}; use gentoo-root emerge")
            })?;
        ensure!(
            approved.entry.cpv == cpv && approved.entry.shim_revision == self.revision,
            "{cpv} pkg_{phase} approval does not match the signed package and running shim"
        );
        Ok(approved)
    }
}

impl Approval {
    pub fn function_status(&self) -> u8 {
        self.entry.function_status
    }
    pub fn permits(&self, path: &Path) -> bool {
        self.effects.contains(path)
    }
    pub fn permits_image(&self, path: &Path) -> bool {
        self.image_effects.contains(path)
    }
    pub fn run_checked(
        &self,
        root: &Path,
        image_root: Option<&Path>,
        run: impl FnOnce() -> Result<()>,
    ) -> Result<BTreeSet<PathBuf>> {
        let tree = Tree::open(root)?;
        let mut permitted = self.effects.clone();
        if let Some(image_root) = image_root {
            let stage = image_root.parent().context("missing package image stage")?;
            ensure!(
                short_phase(&self.entry.phase)? == "preinst"
                    && stage.parent() == Some(Path::new("var/tmp"))
                    && stage
                        .file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.starts_with(".rediman-preinst-"))
                    && image_root.file_name().is_some_and(|s| s == "image"),
                "unexpected package image staging root"
            );
            use std::os::unix::fs::MetadataExt;
            let dir = tree.dir(stage)?.metadata()?;
            ensure!(
                dir.uid() == 0 && dir.mode() & 0o077 == 0,
                "untrusted package image stage"
            );
            tree.dir(image_root)?;
            permitted.extend(self.image_effects.iter().map(|p| image_root.join(p)));
        } else {
            ensure!(
                self.image_effects.is_empty(),
                "approved pkg_preinst needs a staged image"
            );
        }
        let ancestors: BTreeSet<_> = permitted
            .iter()
            .flat_map(|p| p.ancestors().skip(1))
            .collect();
        let mut before = BTreeMap::new();
        for dir in ancestors {
            before.insert(dir.to_owned(), directory_state(&tree, dir)?);
        }
        let changes = transaction::phase_changes(root, run)?;
        let exact: BTreeSet<_> = changes
            .iter()
            .filter(|c| permitted.contains(&c.path))
            .map(|c| c.path.clone())
            .collect();
        let parents: BTreeSet<_> = exact.iter().flat_map(|p| p.ancestors().skip(1)).collect();
        let mut unapproved = Vec::new();
        for c in changes {
            if exact.contains(&c.path) {
                continue;
            }
            if c.modified_directory
                && parents.contains(c.path.as_path())
                && let Some(old) = before.get(&c.path)
                && old.is_some()
                && *old == directory_state(&tree, &c.path)?
            {
                continue;
            }
            unapproved.push(format!("/{}", c.path.display()));
        }
        if let Some(first) = unapproved.first() {
            let more = unapproved.len() - 1;
            bail!(
                "{} {} changed unapproved {first}{}",
                self.entry.cpv,
                self.entry.phase,
                if more == 0 {
                    String::new()
                } else {
                    format!(
                        " and {more} more: {}",
                        unapproved[1..unapproved.len().min(9)].join(", ")
                    )
                }
            );
        }
        if self.entry.validator.is_some() {
            let postinst = short_phase(&self.entry.phase)? == "postinst";
            for (name, hash) in NSS_LIBRARIES {
                let check = format!("usr/lib64/{name}.chk");
                if !postinst && !exact.contains(Path::new(&check)) {
                    continue;
                }
                let data = regular(&tree, Path::new(&check), 84)?;
                if data.is_none() && !postinst {
                    continue;
                }
                let data = data.with_context(|| format!("missing NSS sidecar /{check}"))?;
                ensure!(
                    data.len() == 84
                        && data[..12] == [0xf1, 0xc5, 2, 1, 0, 0, 0, 12, 0x80, 0, 0, 4]
                        && data[12..16] == [0, 0, 0, 32]
                        && data[48..52] == [0, 0, 0, 32],
                    "unexpected NSS v2.1 SHA256 HMAC header"
                );
                let lib = regular(
                    &tree,
                    Path::new(&format!("usr/lib64/{name}.so")),
                    1024 * 1024,
                )?
                .with_context(|| format!("missing installed NSS library {name}"))?;
                ensure!(
                    hex::encode(ring::digest::digest(&ring::digest::SHA256, &lib)) == hash,
                    "installed NSS library differs from signed GPKG: {name}"
                );
                ring::hmac::verify(
                    &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &data[16..48]),
                    &lib,
                    &data[52..84],
                )
                .map_err(|_| anyhow::anyhow!("incorrect NSS HMAC in /{check}"))?;
            }
        }
        Ok(exact.into_iter().filter(|p| self.permits(p)).collect())
    }

    pub fn check_needs(&self, tree: &Tree) -> Result<()> {
        use rustix::fs::{FileType, Mode, OFlags, ResolveFlags, fstat, openat2};
        for need in &self.entry.needs {
            let (name, optional) = need
                .strip_suffix('?')
                .map_or((need.as_str(), false), |n| (n, true));
            match openat2(
                tree.root_fd(),
                relative(name)?,
                OFlags::PATH | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::IN_ROOT | ResolveFlags::NO_XDEV | ResolveFlags::NO_MAGICLINKS,
            ) {
                Err(rustix::io::Errno::NOENT) if optional => (),
                Ok(fd) => {
                    let st = fstat(fd)?;
                    ensure!(
                        FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                            && st.st_mode & 0o111 != 0,
                        "phase helper is not executable: {name}"
                    );
                }
                Err(e) => return Err(e).with_context(|| format!("missing phase helper {name}")),
            }
        }
        Ok(())
    }
}

/// Ancestor directory mtime changes also appear in zfs diff. Check that its
/// ownership, permissions and extended attributes survived the phase unchanged.
#[derive(PartialEq, Eq)]
struct Directory {
    mode: u32,
    uid: u32,
    gid: u32,
    xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
}

fn directory_state(tree: &Tree, path: &Path) -> Result<Option<Directory>> {
    use rustix::fs::{OFlags, fgetxattr, flistxattr};
    use std::os::unix::fs::MetadataExt;
    let Some(dir) = tree.physical(path, OFlags::RDONLY | OFlags::DIRECTORY)? else {
        return Ok(None);
    };
    let stat = dir.metadata()?;
    let mut buf = vec![0; 65536];
    let mut value = vec![0; 65536];
    let mut xattrs = BTreeMap::new();
    let count = match flistxattr(&dir, &mut buf) {
        Ok(n) => n,
        Err(rustix::io::Errno::OPNOTSUPP) => 0,
        Err(e) => return Err(e.into()),
    };
    for name in buf[..count].split(|n| *n == 0).filter(|s| !s.is_empty()) {
        let n = fgetxattr(&dir, std::ffi::CString::new(name)?, &mut value)?;
        xattrs.insert(name.to_vec(), value[..n].to_vec());
    }
    Ok(Some(Directory {
        mode: stat.mode(),
        uid: stat.uid(),
        gid: stat.gid(),
        xattrs,
    }))
}

const NSS_CPV: &str = "dev-libs/nss-3.125.1";
const NSS_ARCHIVE: &str = "e70229c4cef11b12b54b5f0b731551b3fdc6b585fc7e7c258ce7d37b8a2e2c2d45768c9439d3c1781fc32b6ffeb0680e2081b20813b526d44e179de3e60a7227";
const NSS_LIBRARIES: [(&str, &str); 3] = [
    (
        "libfreebl3",
        "c76ef4cdf7de86e4dc2665da87b0309ddfbef1080602f619a49914d6e4a4b5aa",
    ),
    (
        "libnssdbm3",
        "77f5540bf32a38c8fb047294e24fc626a6241435d3ce88f9bf40812673d0eb92",
    ),
    (
        "libsoftokn3",
        "aa8805827a7cfef6557a6a986ad7f24a9dd4a2d67406182d24b25278943dad1a",
    ),
];

fn regular(tree: &Tree, path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    use rustix::fs::OFlags;
    use std::io::Read;
    let Some(file) = tree.physical(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW)?
    else {
        return Ok(None);
    };
    let stat = file.metadata()?;
    ensure!(
        stat.is_file() && stat.len() <= limit,
        "invalid NSS phase output /{}",
        path.display()
    );
    let mut buf = Vec::new();
    file.take(limit + 1).read_to_end(&mut buf)?;
    ensure!(buf.len() as u64 == stat.len(), "NSS phase output changed");
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    // This exact build was used for the independent removal capture.
    const FIREFOX: &str = "www-client/firefox-153.6.0";
    const FIREFOX_BUILD: &str = "f4e21471cb2681c117b6e0efd271f9bd208d02faf9e42434f6415949a7e593d7d2c7dd617d496cffd2dd5835f007f0399d9eaf9da1c2dc49badea9f6211e36ce";

    fn firefox_removal(catalog: &Catalog) -> BTreeSet<String> {
        // Also check the actual ISO selection in a RediOS checkout. The
        // standalone crate still checks the independently captured build.
        let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        if workspace
            .join("specs/installcd-stage1.spec")
            .try_exists()
            .unwrap()
        {
            let path = workspace.join("overlay/usr/share/redi/gentoo-chroot/rediman.lock");
            let lock = crate::lockfile::Lockfile::read(&path).unwrap();
            let package = lock
                .package
                .iter()
                .find(|pkg| pkg.cpv == FIREFOX)
                .expect("Firefox fixture missing from the shipped lock");
            assert_eq!(package.blake2b, FIREFOX_BUILD);
        }
        let approval = catalog
            .require(FIREFOX, FIREFOX_BUILD, "pkg_postrm", "", "remove")
            .unwrap_or_else(|e| panic!("{FIREFOX} pkg_postrm: {e:#}"));
        approval
            .effects
            .iter()
            .map(|p| p.display().to_string())
            .collect()
    }

    #[test]
    fn the_shipped_catalog_loads_for_the_running_shim() {
        let catalog = Catalog::load().unwrap();
        assert!(!catalog.effects().is_empty());
        assert!(
            catalog
                .entries
                .values()
                .all(|a| a.entry.shim_revision == catalog.revision)
        );
    }

    /// Re-qualified against `emerge --unmerge =www-client/firefox-153.6.0` on a root where
    /// the icon themes stay installed: Portage rewrote these four, byte-identically for
    /// the two Adwaita caches, and nothing else.
    #[test]
    fn removing_firefox_alone_is_approved_for_exactly_what_portage_touched() {
        let catalog = Catalog::load().unwrap();
        let effects = firefox_removal(&catalog);
        assert_eq!(
            effects,
            BTreeSet::from(
                [
                    "usr/share/applications/mimeinfo.cache",
                    "usr/share/icons/Adwaita/icon-theme.cache",
                    "usr/share/icons/AdwaitaLegacy/icon-theme.cache",
                    "usr/share/icons/hicolor/icon-theme.cache",
                ]
                .map(String::from)
            )
        );
    }

    #[test]
    fn a_removal_approval_belongs_to_the_exact_build_and_context() {
        let catalog = Catalog::load().unwrap();
        let build = FIREFOX_BUILD;
        // Another build of the same version or a different phase finds nothing.
        let other = "0".repeat(128);
        assert!(
            catalog
                .require(FIREFOX, &other, "pkg_postrm", "", "remove")
                .is_err()
        );
        assert!(
            catalog
                .require(FIREFOX, build, "pkg_prerm", "", "remove")
                .is_err()
        );
        assert!(
            catalog
                .require(FIREFOX, build, "pkg_postrm", "", "reinstall")
                .is_ok()
        );
        // The upgrade to 153.9.0 qualified this outgoing hook independently.
        // Removing that exact approval must not fall back to remove or reinstall.
        let mut catalog = catalog;
        let postrm = |c: &Catalog| {
            c.require(FIREFOX, build, "pkg_postrm", "", "replace")
                .is_ok()
        };
        assert!(postrm(&catalog));
        catalog
            .entries
            .remove(&(build.to_owned(), "postrm".into(), "replace".into()));
        assert!(!postrm(&catalog));
        // The approval names its package: a digest cannot be reused under another CPV.
        assert!(
            catalog
                .require(
                    "www-client/firefox-l10n-153.6.0",
                    build,
                    "pkg_postrm",
                    "",
                    "remove"
                )
                .is_err()
        );
    }

    #[test]
    fn a_hook_may_not_be_approved_to_write_protected_paths() {
        assert!(paths(&["/var/db/pkg/x".into()]).is_err());
        assert!(paths(&["/etc/portage/make.conf".into()]).is_err());
        assert!(paths(&["/var/lib/rediman/phase-receipts/x".into()]).is_err());
        assert!(paths(&["../escape".into()]).is_err());
        assert!(paths(&["/usr/share/icons/hicolor/icon-theme.cache".into()]).is_ok());
    }
}
