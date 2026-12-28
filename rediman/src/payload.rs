mod fs;
mod image;
mod preinst;
pub use preinst::Stage;

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{self as rfs, AtFlags, FileType, Mode, OFlags};
use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
    fs::{self as stdfs, File},
    io::{self, Read, Seek, SeekFrom},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    gpkg::Verified,
    vdb::{Contents, Inventory, Node, Protect},
};
use fs::{Fs, fd_path, protected_state};
use image::{Entry, Kind};

#[derive(Default)]
struct Owners<'a> {
    retained: bool,
    retained_leaf: bool,
    old: Vec<&'a Node>,
    last_old: usize,
    future: bool,
}

#[derive(Clone)]
pub(crate) struct Image {
    spool: Arc<File>,
    cpv: String,
    entries: Vec<Entry>,
    destinations: Vec<Option<PathBuf>>,
}

pub struct Plan {
    root: Fs,
    images: Vec<Image>,
    // None denotes an implicit parent without an archive directory record.
    new_dirs: BTreeMap<PathBuf, Option<(usize, usize)>>,
    replacements: BTreeMap<PathBuf, Existing>,
    remove: Vec<Obsolete>,
    pub allowed_paths: BTreeSet<PathBuf>,
    pub required_bytes: u64,
}

struct Obsolete {
    path: PathBuf,
    node: Node,
    last_old: usize,
    structural: bool,
}

#[derive(PartialEq, Eq)]
struct Existing {
    device: u64,
    inode: u64,
    size: i64,
    seconds: i64,
    nanos: u64,
}

impl From<&rfs::Stat> for Existing {
    fn from(st: &rfs::Stat) -> Self {
        Self {
            device: st.st_dev,
            inode: st.st_ino,
            size: st.st_size,
            seconds: st.st_mtime,
            nanos: st.st_mtime_nsec,
        }
    }
}

fn old_match(root: &Fs, path: &Path, old: &[&Node], mtime: bool) -> Result<bool> {
    for node in old {
        if root.matches(path, node, mtime)? {
            return Ok(true);
        }
    }
    Ok(false)
}

fn config_destination(
    root: &Fs,
    physical: &Path,
    node: &Node,
    claimed: &BTreeMap<PathBuf, bool>,
    config_names: &mut BTreeSet<PathBuf>,
    owners: &BTreeMap<PathBuf, Owners<'_>>,
) -> Result<Option<PathBuf>> {
    let name = physical
        .file_name()
        .and_then(|s| s.to_str())
        .context("invalid config file")?;
    for number in 0..=9999 {
        let config = physical.with_file_name(format!("._cfg{number:04}_{name}"));
        if claimed.contains_key(&config)
            || config_names.contains(&config)
            || owners.contains_key(&config)
        {
            continue;
        }
        if root.stat(&config)?.is_none() {
            config_names.insert(config.clone());
            return Ok(Some(config));
        }
        if root.matches(&config, node, false)? {
            return Ok(None);
        }
    }
    bail!("no free config-update filename for /{}", physical.display());
}

/// Preflight also spools signed file bytes. No file in the target changes
/// until the caller has taken its pending snapshot and calls apply().
pub fn preflight(
    root: &Path,
    packages: &[(String, std::rc::Rc<Verified>)],
    removals: &[String],
    installed: &Inventory,
    protect: &Protect,
    allow_unowned: bool,
) -> Result<Plan> {
    let spool = Arc::new(tempfile::tempfile().context("create private payload staging file")?);
    let images = packages
        .iter()
        .map(|(cpv, pkg)| stage_archive(cpv, pkg, &spool))
        .collect::<Result<_>>()?;
    prepare(
        root,
        images,
        (removals, None),
        installed,
        protect,
        allow_unowned,
    )
}

pub(crate) fn stage_archive(cpv: &str, pkg: &Verified, spool: &Arc<File>) -> Result<Image> {
    for key in ["CONTENTS", "COUNTER", "BINPKGMD5", "metadata"] {
        ensure!(
            !pkg.vdb.contains_key(key),
            "{cpv} archive supplies install-time VDB field {key}"
        );
    }
    Ok(Image {
        cpv: cpv.to_owned(),
        entries: image::stage(pkg, &mut spool.as_ref()).with_context(|| format!("stage {cpv}"))?,
        spool: Arc::clone(spool),
        destinations: Vec::new(),
    })
}

#[cfg(feature = "catalyst")]
pub(crate) fn plan_batch(
    root: &Path,
    images: Vec<Image>,
    inventory: &Inventory,
    protect: &Protect,
) -> Result<Plan> {
    prepare(root, images, (&[], None), inventory, protect, false)
}

fn prepare(
    root: &Path,
    mut images: Vec<Image>,
    transition: (&[String], Option<&BTreeSet<String>>),
    installed: &Inventory,
    protect: &Protect,
    allow_unowned: bool,
) -> Result<Plan> {
    let root = Fs::open(root)?;
    let removed: BTreeMap<_, _> = transition
        .0
        .iter()
        .enumerate()
        .map(|(i, cpv)| (cpv, i))
        .collect();
    let mut owners: BTreeMap<PathBuf, Owners<'_>> = BTreeMap::new();
    for (cpv, pkg) in installed {
        for (path, node) in &pkg.contents {
            let physical = root.logical(path);
            let keep_alias =
                root.alias(path) || (matches!(node, Node::Dir) && root.alias_target(&physical));
            let owner = owners.entry(physical).or_default();
            let future =
                transition.1.is_some_and(|p| p.contains(cpv)) && !removed.contains_key(cpv);
            if (!removed.contains_key(cpv) && !future) || keep_alias {
                owner.retained = true;
                owner.retained_leaf |= !matches!(node, Node::Dir) && !root.alias(path);
            } else {
                if future {
                    owner.future = true;
                } else {
                    owner.last_old = owner.last_old.max(removed[cpv]);
                }
                owner.old.push(node)
            }
        }
    }

    let mut claimed = BTreeMap::<PathBuf, bool>::new();
    let mut dirs = BTreeMap::new();
    let mut required_bytes = 0u64;
    for (package, image) in images.iter_mut().enumerate() {
        image.destinations.clear();
        let cpv = &image.cpv;
        let entries = &image.entries;
        for (id, entry) in entries.iter().enumerate() {
            let physical = root.logical(&entry.path);
            let dir = matches!(entry.kind, Kind::Dir);
            ensure!(
                dir || (!root.alias(&entry.path) && !root.alias_target(&physical)),
                "{cpv} would replace a merged-/usr directory alias or target at /{}",
                entry.path.display()
            );
            if let Some(was_dir) = claimed.insert(physical.clone(), dir) {
                ensure!(
                    was_dir && dir,
                    "incoming package collision at /{}",
                    physical.display()
                );
            }
            if dir {
                dirs.entry(physical.clone()).or_insert(Some((package, id)));
            }
            for ancestor in physical
                .ancestors()
                .skip(1)
                .filter(|p| !p.as_os_str().is_empty())
            {
                dirs.entry(ancestor.to_owned()).or_insert(None);
            }
            if dir && dirs[&physical].is_none() {
                dirs.insert(physical, Some((package, id)));
            }
            let data = match entry.kind {
                Kind::Object { size, .. } => size,
                _ => 0,
            };
            required_bytes = required_bytes
                .checked_add(data)
                .and_then(|n| n.checked_add(4096))
                .context("package set exceeds supported size")?;
        }
    }
    let mut new_dirs = BTreeMap::new();
    let mut type_changes = BTreeSet::new();
    for (path, attributes) in &dirs {
        ensure!(
            claimed.get(path) != Some(&false),
            "package file conflicts with directory /{}",
            path.display()
        );
        ensure!(
            !owners.get(path).is_some_and(|o| o.retained_leaf),
            "a retained package owns /{} as a non-directory",
            path.display()
        );
        if path.ancestors().skip(1).any(|p| type_changes.contains(p)) {
            new_dirs.insert(path.clone(), *attributes);
            continue;
        }
        match root.stat(path)? {
            Some(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {}
            Some(_) => {
                let owner = owners.get(path).with_context(|| {
                    format!("unowned file blocks directory /{}", path.display())
                })?;
                ensure!(
                    !owner.retained && old_match(&root, path, &owner.old, true)?,
                    "retained or modified file blocks directory /{}",
                    path.display()
                );
                type_changes.insert(path.clone());
                new_dirs.insert(path.clone(), *attributes);
            }
            None => {
                new_dirs.insert(path.clone(), *attributes);
            }
        }
    }
    let mut allowed_paths = BTreeSet::new();
    let mut config_names = BTreeSet::new();
    let mut directory_to_file = BTreeSet::new();
    let mut replacements = BTreeMap::new();
    for image in &mut images {
        for entry in &image.entries {
            let logical = &entry.path;
            let path = root.logical(logical);
            let mut dest = Some(path.clone());
            if !matches!(entry.kind, Kind::Dir) {
                let owner = owners.get(&path);
                ensure!(
                    !owner.is_some_and(|o| o.retained),
                    "{} collides with a retained package at /{}",
                    image.cpv,
                    path.display()
                );
                let old = owner.map_or(&[][..], |o| o.old.as_slice());
                let stat = if path.ancestors().skip(1).any(|p| type_changes.contains(p)) {
                    None
                } else {
                    root.stat(&path)?
                };
                let cfg = protect.protects(logical)
                    && matches!(entry.node, Node::Obj { .. } | Node::Sym { .. });
                let needs_cfg = if cfg {
                    if stat.is_none() {
                        !old.is_empty()
                    } else {
                        let replace_in_place = root.matches(&path, &entry.node, false)?
                            || (protect.if_modified && old_match(&root, &path, old, false)?);
                        !replace_in_place
                    }
                } else {
                    false
                };
                if needs_cfg {
                    dest = config_destination(
                        &root,
                        &path,
                        &entry.node,
                        &claimed,
                        &mut config_names,
                        &owners,
                    )?;
                } else if let Some(st) = stat {
                    let kind = FileType::from_raw_mode(st.st_mode);
                    ensure!(
                        !old.is_empty()
                            || (allow_unowned
                                && matches!(kind, FileType::RegularFile | FileType::Symlink)),
                        "{} collides with unowned /{}",
                        image.cpv,
                        path.display()
                    );
                    if kind == FileType::Directory {
                        ensure!(
                            old.iter().any(|n| matches!(n, Node::Dir)),
                            "directory blocks /{}",
                            path.display()
                        );
                        directory_to_file.insert(path.clone());
                        type_changes.insert(path.clone());
                    } else {
                        ensure!(
                            matches!(
                                kind,
                                FileType::RegularFile | FileType::Symlink | FileType::Fifo
                            ),
                            "special file blocks /{}",
                            path.display()
                        );
                        replacements.insert(path.clone(), Existing::from(&st));
                    }
                }
            }
            if let Some(p) = &dest {
                allowed_paths.insert(p.clone());
            }
            image.destinations.push(dest);
        }
    }
    allowed_paths.extend(new_dirs.keys().cloned());
    let mut remove = Vec::new();
    let retained_leaves: BTreeSet<_> = owners
        .iter()
        .filter(|(_, o)| o.retained_leaf)
        .map(|(p, _)| p.clone())
        .collect();
    for (path, owner) in owners {
        // Another package can take over a path before its original owner is
        // unmerged. Preserve it and any descendants of a retired directory
        // that the new owner has replaced with a leaf.
        if owner.retained
            || owner.old.is_empty()
            || path
                .ancestors()
                .skip(1)
                .any(|p| retained_leaves.contains(p))
            || (owner.future && !path.ancestors().any(|p| type_changes.contains(p)))
        {
            continue;
        }
        if !type_changes.contains(&path)
            && (claimed.contains_key(&path) || dirs.contains_key(&path))
        {
            continue;
        }
        ensure!(
            !protected_state(&path),
            "old package owns reserved path /{}",
            path.display()
        );
        for node in owner.old {
            if root.matches(&path, node, true)? {
                allowed_paths.insert(path.clone());
                let structural = path.ancestors().any(|p| type_changes.contains(p));
                remove.push(Obsolete {
                    path,
                    node: node.clone(),
                    last_old: owner.last_old,
                    structural,
                });
                break;
            }
        }
    }
    // Check whole old subtrees before a directory-to-file replacement: an
    // unowned, modified or retained descendant must stay in place.
    let removable: BTreeSet<_> = remove.iter().map(|e| e.path.as_path()).collect();
    for dir in directory_to_file {
        let mut stack = vec![dir];
        while let Some(path) = stack.pop() {
            for child in stdfs::read_dir(fd_path(&root.tree.dir(&path)?))? {
                let child = child?;
                let p = path.join(child.file_name());
                ensure!(
                    removable.contains(p.as_path()),
                    "cannot replace directory containing /{}",
                    p.display()
                );
                if child.file_type()?.is_dir() {
                    stack.push(p)
                }
            }
        }
    }
    remove.sort_by_key(|e| Reverse(e.path.components().count()));
    Ok(Plan {
        root,
        images,
        new_dirs,
        replacements,
        remove,
        allowed_paths,
        required_bytes,
    })
}

impl Plan {
    pub fn for_build(
        &self,
        id: usize,
        staged: Option<Stage>,
        removals: (&[String], &BTreeSet<String>),
        inventory: &Inventory,
        protect: &Protect,
        allow_unowned: bool,
    ) -> Result<Plan> {
        let image = match staged {
            Some(stage) => stage.into_image(&self.images[id].cpv)?,
            None => self.images[id].clone(),
        };
        prepare(
            self.root.tree.path(),
            vec![image],
            (removals.0, Some(removals.1)),
            inventory,
            protect,
            allow_unowned,
        )
    }

    fn remove_where(&self, select: impl Fn(&Obsolete) -> bool) -> Result<()> {
        for old in self.remove.iter().filter(|e| select(e)) {
            if self.root.matches(&old.path, &old.node, true)? {
                self.root.remove(&old.path, matches!(old.node, Node::Dir))?;
            }
        }
        Ok(())
    }

    pub fn unmerge_files(&self, old_index: usize) -> Result<()> {
        self.remove_where(|old| !old.structural && old.last_old == old_index)
    }

    pub fn apply(&self) -> Result<BTreeMap<String, Contents>> {
        self.merge(false)
    }

    /// At merge time clear only the paths whose type must change. Keep old-only
    /// files for their package's prerm and retire them before postrm.
    pub fn merge(&self, defer_unmerge: bool) -> Result<BTreeMap<String, Contents>> {
        self.merge_with_workers(defer_unmerge, 1)
    }

    pub(crate) fn merge_with_workers(
        &self,
        defer_unmerge: bool,
        workers: usize,
    ) -> Result<BTreeMap<String, Contents>> {
        // All named staging files are held inside a private directory on the
        // destination dataset. Renames publish complete inodes and never open
        // an existing target for writing (including multiply linked files).
        let stage = tempfile::Builder::new()
            .prefix(".rediman-merge-")
            .permissions(stdfs::Permissions::from_mode(0o700))
            .tempdir_in(fd_path(self.root.tree.root_fd()))?;
        let staging = File::open(stage.path())?;
        let materialize = |pkg: usize, image: &Image| -> Result<()> {
            let mut input = File::open(fd_path(&image.spool))?;
            for (i, entry) in image.entries.iter().enumerate() {
                let name = format!("{pkg}-{i}");
                match &entry.kind {
                    Kind::Object { offset, size } => {
                        let mut out = File::from(rfs::openat(
                            &staging,
                            name.as_str(),
                            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC,
                            Mode::from_raw_mode(0o600),
                        )?);
                        input.seek(SeekFrom::Start(*offset))?;
                        ensure!(
                            io::copy(&mut (&mut input).take(*size), &mut out)? == *size,
                            "truncated staging file"
                        );
                        fs::attributes(&out, &entry.attrs)?;
                    }
                    Kind::Symlink(target) => {
                        rfs::symlinkat(target.as_str(), &staging, name.as_str())?;
                        fs::link_attributes(&staging, &name, &entry.attrs)?;
                    }
                    Kind::Fifo => {
                        rfs::mkfifoat(&staging, name.as_str(), Mode::from_raw_mode(0o600))?;
                        let fd = File::from(rfs::openat(
                            &staging,
                            name.as_str(),
                            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                            Mode::empty(),
                        )?);
                        fs::attributes(&fd, &entry.attrs)?;
                    }
                    Kind::Dir | Kind::Hardlink(_) => {}
                }
            }
            for (i, entry) in image.entries.iter().enumerate() {
                if let Kind::Hardlink(target) = entry.kind {
                    rfs::linkat(
                        &staging,
                        format!("{pkg}-{target}"),
                        &staging,
                        format!("{pkg}-{i}"),
                        AtFlags::empty(),
                    )?;
                }
            }
            Ok(())
        };
        // Each package owns a distinct set of staging names. Publication
        // below stays serial in the collision-checked order.
        if workers > 1 {
            #[cfg(feature = "catalyst")]
            crate::catalyst::parallel(&self.images, workers, materialize)?;
            #[cfg(not(feature = "catalyst"))]
            bail!("parallel staging requires the Catalyst builder");
        } else {
            for (pkg, image) in self.images.iter().enumerate() {
                materialize(pkg, image)?;
            }
        }
        self.remove_where(|e| !defer_unmerge || e.structural)?;
        for path in self.new_dirs.keys() {
            self.root.make_dir(path)?
        }
        let mut contents = BTreeMap::new();
        for (pkg, image) in self.images.iter().enumerate() {
            let mut paths = Contents::new();
            for (i, (entry, dest)) in image.entries.iter().zip(&image.destinations).enumerate() {
                if !matches!(entry.kind, Kind::Dir)
                    && let Some(dest) = dest
                {
                    let (parent, name) = self.root.tree.parent(dest)?;
                    let staged = format!("{pkg}-{i}");
                    if let Some(expected) = self.replacements.get(dest) {
                        let stat = rfs::statat(&parent, &name, AtFlags::SYMLINK_NOFOLLOW)?;
                        ensure!(
                            &Existing::from(&stat) == expected,
                            "destination changed during install: /{}",
                            dest.display()
                        );
                        rfs::renameat(&staging, staged, &parent, name).with_context(|| {
                            format!("replace {} /{}", image.cpv, dest.display())
                        })?;
                    } else {
                        // linkat never overwrites a destination that appeared
                        // after preflight. The private staging link is dropped below.
                        rfs::linkat(&staging, staged, &parent, name, AtFlags::empty())
                            .with_context(|| {
                                format!("install {} /{}", image.cpv, dest.display())
                            })?;
                    }
                }
                paths.insert(entry.path.clone(), entry.node.clone());
            }
            contents.insert(image.cpv.clone(), paths);
        }
        for (path, attr) in self.new_dirs.iter().rev() {
            let fd = self.root.tree.dir(path)?;
            match attr {
                Some((pkg, i)) => fs::attributes(&fd, &self.images[*pkg].entries[*i].attrs)?,
                None => rfs::fchmod(fd, Mode::from_raw_mode(0o755))?,
            }
        }
        stage.close()?;
        Ok(contents)
    }
}

#[cfg(feature = "portage-bridge")]
impl Plan {
    /// Transfer only an unchanged old object which this merge would otherwise
    /// unlink. Never defer a type change or a path occupied by the new image.
    pub fn defer_libraries(&mut self, keep: &Contents) -> Result<()> {
        for (path, node) in keep {
            let pos = self
                .remove
                .iter()
                .position(|o| &o.path == path && &o.node == node && !o.structural)
                .with_context(|| {
                    format!(
                        "not an exclusively owned obsolete library: /{}",
                        path.display()
                    )
                })?;
            self.remove.remove(pos);
        }
        Ok(())
    }

    pub fn check_libraries(tree: &crate::rootfs::Tree, keep: &Contents) -> Result<()> {
        let root = Fs::open(tree.path())?;
        for (path, node) in keep {
            ensure!(
                root.matches(path, node, true)?,
                "missing or changed preserved library: /{}",
                path.display()
            );
        }
        Ok(())
    }

    pub fn retire_libraries(&self, keep: &Contents) -> Result<()> {
        for (path, node) in keep {
            ensure!(
                self.root.matches(path, node, true)?,
                "preserved library changed: /{}",
                path.display()
            );
            self.root.remove(path, false)?;
        }
        Ok(())
    }
}
