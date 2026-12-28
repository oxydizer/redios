//! Portage's installed package records are the ownership database on both sides
//! of a transaction. The payload planner receives root-relative logical paths.
mod selections;

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{AtFlags, Mode, fchmod, renameat, unlinkat};
use rustix::io::Errno;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use crate::{atom::split_cpv, env_update, lockfile::Lockfile, model::Package, rootfs::Tree};

use selections::{pins, selections};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Dir,
    Obj { md5: String, mtime: i64 },
    Sym { target: String, mtime: i64 },
    Fifo,
    Dev,
}

pub type Contents = BTreeMap<PathBuf, Node>;

/// Portage CONTENTS uses MD5 for file comparisons. Archive authentication
/// is handled separately by gpkg.
pub fn file_md5(mut file: fs::File) -> Result<String> {
    use md5::{Digest, Md5};
    let mut digest = Md5::new();
    std::io::copy(&mut file, &mut digest)?;
    Ok(hex::encode(digest.finalize()))
}

#[derive(Clone)]
pub struct Installed {
    pub contents: Contents,
    pub phases: BTreeSet<String>,
    pub counter: u64,
    pub package: Package,
}

pub type Inventory = BTreeMap<String, Installed>;

/// Older Portage entries stored a complete Python stat tuple for symlinks.
fn symlink_time(rest: &str) -> Result<(&str, i64)> {
    if let Some(tuple) = rest.strip_suffix(')') {
        let (entry, stat) = tuple
            .rsplit_once(" (")
            .context("invalid legacy symlink stat tuple")?;
        let fields: Vec<_> = stat.split(", ").map(|n| n.trim_end_matches('L')).collect();
        ensure!(
            fields.len() == 10
                && fields
                    .iter()
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
            "invalid legacy symlink stat tuple"
        );
        return Ok((entry, fields[8].parse()?));
    }
    let (entry, mtime) = rest.rsplit_once(' ').context("missing symlink mtime")?;
    Ok((entry, mtime.parse()?))
}

fn parse_contents(bytes: &[u8]) -> Result<Contents> {
    let mut contents = Contents::new();
    for line in std::str::from_utf8(bytes)?.lines() {
        let (kind, rest) = line.split_once(' ').context("invalid VDB CONTENTS line")?;
        let (path, node) = match kind {
            "dir" => (rest, Node::Dir),
            "fif" => (rest, Node::Fifo),
            "dev" => (rest, Node::Dev),
            "obj" => {
                let (entry, mtime) = rest.rsplit_once(' ').context("missing object mtime")?;
                let (path, md5) = entry.rsplit_once(' ').context("missing object digest")?;
                ensure!(
                    md5.len() == 32 && md5.bytes().all(|b| b.is_ascii_hexdigit()),
                    "invalid CONTENTS MD5"
                );
                (
                    path,
                    Node::Obj {
                        md5: md5.to_ascii_lowercase(),
                        mtime: mtime.parse()?,
                    },
                )
            }
            "sym" => {
                let (entry, mtime) = symlink_time(rest)?;
                // Portage's CONTENTS parser is greedy on the pathname side.
                let (path, target) = entry
                    .rsplit_once(" -> ")
                    .context("missing symlink target")?;
                ensure!(!target.is_empty(), "empty CONTENTS symlink target");
                (
                    path,
                    Node::Sym {
                        target: target.into(),
                        mtime,
                    },
                )
            }
            _ => bail!("unsupported VDB entry type {kind:?}"),
        };
        // Portage normalizes extra separators, '.' and legacy relative paths.
        // Keep every destination below the root even for damaged old records.
        let rel: PathBuf = Path::new(path.trim_start_matches('/'))
            .components()
            .filter(|p| *p != Component::CurDir)
            .collect();
        ensure!(
            !rel.as_os_str().is_empty()
                && rel.components().all(|c| matches!(c, Component::Normal(_)))
                && !path.contains(char::is_control),
            "invalid VDB CONTENTS path {path:?}"
        );
        ensure!(
            contents.insert(rel, node).is_none(),
            "duplicate VDB CONTENTS path {path:?}"
        );
    }
    // Portage treats the parents of each entry as owned directories even in
    // older CONTENTS files that omit explicit directory records.
    let mut parents = BTreeSet::new();
    for path in contents.keys() {
        for dir in path
            .ancestors()
            .skip(1)
            .take_while(|d| !d.as_os_str().is_empty())
        {
            if contents.contains_key(dir) || !parents.insert(dir.to_owned()) {
                break;
            }
        }
    }
    contents.extend(parents.into_iter().map(|path| (path, Node::Dir)));
    Ok(contents)
}

pub(crate) fn format_contents(contents: &Contents) -> Result<String> {
    use std::fmt::Write;
    let mut text = String::new();
    for (path, node) in contents {
        ensure!(
            path.components().all(|c| matches!(c, Component::Normal(_))),
            "invalid CONTENTS path"
        );
        let path = path.to_str().context("non-UTF-8 CONTENTS path")?;
        ensure!(
            !path.is_empty() && !path.contains(char::is_control),
            "invalid CONTENTS path"
        );
        match node {
            Node::Dir => writeln!(text, "dir /{path}")?,
            Node::Obj { md5, mtime } => writeln!(text, "obj /{path} {md5} {mtime}")?,
            Node::Sym { target, mtime } => {
                ensure!(
                    !target.contains(char::is_control) && !target.contains(" -> "),
                    "unrepresentable CONTENTS symlink"
                );
                writeln!(text, "sym /{path} -> {target} {mtime}")?
            }
            Node::Fifo => writeln!(text, "fif /{path}")?,
            Node::Dev => writeln!(text, "dev /{path}")?,
        }
    }
    Ok(text)
}

/// Read just one ownership record so queries can discard it before scanning
/// the next package instead of retaining a full transaction inventory.
pub fn contents_for(tree: &Tree, cpv: &str) -> Result<Contents> {
    split_cpv(cpv).map_err(anyhow::Error::msg)?;
    let path = Path::new("var/db/pkg").join(cpv).join("CONTENTS");
    parse_contents(&tree.read(&path)?).with_context(|| format!("read {cpv}/CONTENTS"))
}

pub fn inventory(tree: &Tree, installed: &[Package]) -> Result<Inventory> {
    let mut out = Inventory::new();
    for pkg in installed {
        let contents = contents_for(tree, &pkg.cpv)?;
        let dir = Path::new("var/db/pkg").join(&pkg.cpv);
        let counter = counter_value(tree.read_optional(&dir.join("COUNTER"))?.as_deref())?;
        let raw = tree
            .read_optional(&dir.join("DEFINED_PHASES"))?
            .unwrap_or_default();
        let raw = std::str::from_utf8(&raw)?.trim();
        let phases = if raw.is_empty() {
            // Portage uses "-" for a known empty set. Missing/blank metadata
            // in an old entry provides no evidence about its removal hooks.
            ["prerm".into(), "postrm".into()].into()
        } else {
            raw.split_whitespace().map(String::from).collect()
        };
        out.insert(
            pkg.cpv.clone(),
            Installed {
                contents,
                phases,
                counter,
                package: pkg.clone(),
            },
        );
    }
    Ok(out)
}

fn counter_value(bytes: Option<&[u8]>) -> Result<u64> {
    // As in vardbapi.counter_tick, fall back to the largest valid installed
    // counter when a cached or legacy per-package counter is missing/corrupt.
    let raw = bytes
        .and_then(|b| std::str::from_utf8(b).ok())
        .and_then(|s| s.lines().next())
        .map(str::trim)
        .unwrap_or("");
    let raw = raw.strip_prefix('+').unwrap_or(raw);
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Ok(0);
    }
    raw.parse().context("Portage merge counter overflow")
}

pub struct Protect {
    protect: BTreeSet<PathBuf>,
    mask: BTreeSet<PathBuf>,
    pub if_modified: bool,
}

impl Protect {
    pub fn protects(&self, path: &Path) -> bool {
        let mut current = Some(path);
        while let Some(ancestor) = current {
            if self.mask.contains(ancestor) {
                return false;
            }
            if self.protect.contains(ancestor) {
                return true;
            }
            current = ancestor.parent();
        }
        false
    }
}

#[cfg(test)]
impl Protect {
    pub fn for_test(protect: &[&str]) -> Self {
        Self {
            protect: protect.iter().map(PathBuf::from).collect(),
            mask: BTreeSet::new(),
            if_modified: false,
        }
    }
}

pub fn protection(tree: &Tree) -> Result<Protect> {
    parse_protection(&env_update::protect_settings(tree)?)
}

pub(crate) fn parse_protection(values: &BTreeMap<String, BTreeSet<String>>) -> Result<Protect> {
    let paths = |key: &str| -> Result<BTreeSet<PathBuf>> {
        values
            .get(key)
            .into_iter()
            .flatten()
            .map(|s| {
                let path = Path::new(s)
                    .strip_prefix("/")
                    .context("CONFIG_PROTECT path must be absolute")?;
                ensure!(
                    path.components().all(|c| matches!(c, Component::Normal(_))),
                    "invalid CONFIG_PROTECT path {s:?}"
                );
                Ok(path.to_owned())
            })
            .collect()
    };
    Ok(Protect {
        protect: paths("CONFIG_PROTECT")?,
        mask: paths("CONFIG_PROTECT_MASK")?,
        if_modified: values
            .get("FEATURES")
            .is_some_and(|s| s.contains("config-protect-if-modified")),
    })
}

pub fn retire(tree: &Tree, cpv: &str, changed: &mut BTreeSet<PathBuf>) -> Result<()> {
    let path = Path::new("var/db/pkg").join(cpv);
    let dir = tree.dir(&path)?;
    for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
        let entry = entry?;
        ensure!(
            !entry.file_type()?.is_dir(),
            "unexpected nested directory in VDB entry {cpv}"
        );
        unlinkat(&dir, entry.file_name(), AtFlags::empty())?;
        changed.insert(path.join(entry.file_name()));
    }
    let (parent, leaf) = tree.parent(&path)?;
    unlinkat(&parent, leaf, AtFlags::REMOVEDIR)?;
    let cat = path.parent().unwrap();
    let (vdb, name) = tree.parent(cat)?;
    match unlinkat(vdb, name, AtFlags::REMOVEDIR) {
        Ok(()) => {
            changed.insert(cat.to_owned());
        }
        Err(Errno::NOTEMPTY | Errno::EXIST) => (),
        Err(err) => return Err(err.into()),
    }
    changed.insert(path);
    Ok(())
}

fn write_changed(
    tree: &Tree,
    path: &Path,
    bytes: &[u8],
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    if tree.read_optional(path)?.as_deref() != Some(bytes) {
        tree.write(path, bytes, 0o644)?;
        changed.insert(path.to_owned());
    }
    Ok(())
}

pub fn next_counter(tree: &Tree, inventory: &Inventory) -> Result<u64> {
    let recorded = counter_value(
        tree.read_optional(Path::new("var/cache/edb/counter"))?
            .as_deref(),
    )?;
    recorded
        .max(
            inventory
                .values()
                .map(|entry| entry.counter)
                .max()
                .unwrap_or(0),
        )
        .checked_add(1)
        .context("Portage merge counter overflow")
}

pub fn publish_build(
    tree: &Tree,
    rec: &crate::lockfile::LockedPackage,
    meta: &BTreeMap<String, Vec<u8>>,
    contents: &Contents,
    counter: u64,
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    publish_entry(tree, rec, meta, contents, counter, changed)?;
    publish_counter(tree, counter, changed)
}

pub(crate) fn publish_entry(
    tree: &Tree,
    rec: &crate::lockfile::LockedPackage,
    meta: &BTreeMap<String, Vec<u8>>,
    contents: &Contents,
    counter: u64,
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let path = Path::new("var/db/pkg").join(&rec.cpv);
    let cat = path.parent().unwrap();
    tree.mkdirs(cat)?;
    let dir = tree.dir(cat)?;
    let tmp = tempfile::Builder::new()
        .prefix(".rediman-")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(format!("/proc/self/fd/{}", dir.as_raw_fd()))?;
    let stage = cat.join(tmp.path().file_name().unwrap());
    for (key, bytes) in meta {
        ensure!(
            !key.is_empty()
                && !key.starts_with('.')
                && !key.contains('/')
                && !key.contains(char::is_control)
                && !matches!(
                    key.as_str(),
                    "metadata" | "CONTENTS" | "COUNTER" | "BINPKGMD5"
                ),
            "reserved or invalid signed metadata key {key:?}"
        );
        tree.write(&stage.join(key), bytes, 0o644)?;
        changed.insert(path.join(key));
    }
    let owners = format_contents(contents)?;
    for (key, value) in [
        ("CONTENTS", owners),
        ("COUNTER", counter.to_string()),
        ("BINPKGMD5", format!("{}\n", rec.md5)),
    ] {
        tree.write(&stage.join(key), value.as_bytes(), 0o644)?;
        changed.insert(path.join(key));
    }
    fchmod(tree.dir(&stage)?, Mode::from_raw_mode(0o755))?;
    renameat(
        &dir,
        tmp.path().file_name().unwrap(),
        &dir,
        path.file_name().unwrap(),
    )?;
    // The directory now lives at <PF>. No temporary pathname survives publication.
    drop(tmp);
    changed.insert(path);
    Ok(())
}

pub(crate) fn publish_counter(
    tree: &Tree,
    counter: u64,
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    write_changed(
        tree,
        Path::new("var/cache/edb/counter"),
        counter.to_string().as_bytes(),
        changed,
    )
}

pub fn publish(
    tree: &Tree,
    lock: &Lockfile,
    packages: &[Package],
    metadata: &[&BTreeMap<String, Vec<u8>>],
    contents: &BTreeMap<String, Contents>,
    inventory: &Inventory,
) -> Result<BTreeSet<PathBuf>> {
    ensure!(
        packages.len() == metadata.len(),
        "incomplete verified VDB metadata"
    );
    let mut changed = BTreeSet::new();
    for old in &lock.remove {
        ensure!(inventory.contains_key(old), "missing old VDB entry {old}");
        retire(tree, old, &mut changed)?;
    }
    let by_cpv: BTreeMap<_, _> = lock.package.iter().map(|p| (&p.cpv, p)).collect();
    for (pkg, meta) in packages.iter().zip(metadata) {
        publish_build(
            tree,
            by_cpv.get(&pkg.cpv).context("unlocked VDB entry")?,
            meta,
            contents.get(&pkg.cpv).context("missing new CONTENTS")?,
            next_counter(tree, inventory)?,
            &mut changed,
        )?;
    }
    changed.extend(finish(tree, lock, packages, metadata, inventory)?);
    Ok(changed)
}

pub fn finish(
    tree: &Tree,
    lock: &Lockfile,
    packages: &[Package],
    metadata: &[&BTreeMap<String, Vec<u8>>],
    inventory: &Inventory,
) -> Result<BTreeSet<PathBuf>> {
    let mut changed = BTreeSet::new();
    if !packages.is_empty() || !lock.remove.is_empty() {
        for name in ["vdb_metadata.pickle", "vdb_blockers.pickle"] {
            let path = Path::new("var/cache/edb").join(name);
            let (dir, leaf) = tree.parent(&path)?;
            match unlinkat(dir, leaf, AtFlags::empty()) {
                Ok(()) => {
                    changed.insert(path);
                }
                Err(rustix::io::Errno::NOENT) => (),
                Err(e) => return Err(e.into()),
            }
        }
    }
    selections(tree, lock, packages, inventory, &mut changed)?;
    pins(tree, lock, packages, metadata, &mut changed)?;
    let lock_path = Path::new("var/lib/rediman/rediman.lock");
    tree.mkdirs(lock_path.parent().unwrap())?;
    write_changed(
        tree,
        lock_path,
        toml::to_string(lock)?.as_bytes(),
        &mut changed,
    )?;
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{lock_for, target};

    fn root(files: &[(&str, &str)]) -> (tempfile::TempDir, Tree) {
        let dir = tempfile::tempdir().unwrap();
        let tree = Tree::open(dir.path()).unwrap();
        for (path, text) in files {
            tree.write(Path::new(path), text.as_bytes(), 0o644).unwrap();
        }
        (dir, tree)
    }

    fn read(tree: &Tree, path: &str) -> String {
        String::from_utf8(tree.read(Path::new(path)).unwrap()).unwrap()
    }

    fn deselecting(tree: &Tree, atoms: &[&str]) -> BTreeSet<PathBuf> {
        let lock = lock_for(&target(Vec::new(), &[], &[]), &[], &[], atoms);
        let mut changed = BTreeSet::new();
        selections(tree, &lock, &[], &Inventory::new(), &mut changed).unwrap();
        changed
    }

    const WORLD: &str = "var/lib/portage/world";

    #[test]
    fn deselecting_drops_only_the_named_world_entries() {
        let (_dir, tree) = root(&[(WORLD, "app/a\napp/b\napp/c\n")]);
        let changed = deselecting(&tree, &["app/b"]);
        assert_eq!(read(&tree, WORLD), "app/a\napp/c\n");
        assert!(changed.contains(Path::new(WORLD)));
    }

    #[test]
    fn deselecting_tolerates_padding_and_a_missing_final_newline() {
        let (_dir, tree) = root(&[(WORLD, "app/a\n  app/b  \napp/c")]);
        deselecting(&tree, &["app/b"]);
        assert_eq!(read(&tree, WORLD), "app/a\napp/c\n");
    }

    #[test]
    fn deselecting_an_absent_entry_leaves_the_file_alone() {
        let (_dir, tree) = root(&[(WORLD, "app/a\napp/b\n")]);
        let changed = deselecting(&tree, &["app/zzz"]);
        assert_eq!(read(&tree, WORLD), "app/a\napp/b\n");
        assert!(changed.is_empty(), "{changed:?}");
    }

    #[test]
    fn deselecting_the_last_entry_leaves_an_empty_world() {
        let (_dir, tree) = root(&[(WORLD, "app/a\n")]);
        deselecting(&tree, &["app/a"]);
        assert_eq!(read(&tree, WORLD), "");
    }

    #[test]
    fn a_removal_drops_its_use_pin_and_keeps_the_rest() {
        let (_dir, tree) = root(&[(
            "etc/portage/package.use",
            "# mine\napp/mine foo\n# BEGIN rediman binary USE flags\n=app/a-1 x -y\n=app/b-1 z\n# END rediman binary USE flags\n# after\n",
        )]);
        let target = target(Vec::new(), &[], &[]);
        let lock = lock_for(&target, &["app/a-1"], &["app/a-1"], &[]);
        let mut changed = BTreeSet::new();
        pins(&tree, &lock, &[], &[], &mut changed).unwrap();
        assert_eq!(
            read(&tree, "etc/portage/package.use"),
            "# mine\napp/mine foo\n# BEGIN rediman binary USE flags\n=app/b-1 z\n# END rediman binary USE flags\n# after\n"
        );
    }

    #[test]
    fn removing_the_last_pin_removes_the_managed_block_only() {
        let (_dir, tree) = root(&[(
            "etc/portage/package.use",
            "app/mine foo\n# BEGIN rediman binary USE flags\n=app/a-1 x\n# END rediman binary USE flags\n",
        )]);
        let target = target(Vec::new(), &[], &[]);
        let lock = lock_for(&target, &["app/a-1"], &["app/a-1"], &[]);
        pins(&tree, &lock, &[], &[], &mut BTreeSet::new()).unwrap();
        assert_eq!(read(&tree, "etc/portage/package.use"), "app/mine foo\n");
    }
}
