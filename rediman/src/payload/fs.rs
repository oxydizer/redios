//! File descriptors keep all mutations on the selected dataset. We only
//! translate known stage3 directory aliases. All subsequent lookups forbid
//! symlinks and mount crossings, including bind mounts of the same filesystem.
use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{self as rfs, AtFlags, FileType, Gid, Mode, OFlags, Timestamps, Uid},
    io::Errno,
    time::Timespec,
};
use std::{
    collections::BTreeMap,
    fs::File,
    os::fd::AsRawFd,
    path::{Component, Path, PathBuf},
};

use super::image::Attrs;
use crate::{rootfs::Tree, vdb::Node};

pub(super) fn checked_path(path: &Path) -> Result<()> {
    let s = path.to_str().context("non-UTF8 package path")?;
    ensure!(
        !s.is_empty()
            && !s.contains(char::is_control)
            && s.split('/').all(|p| !matches!(p, "" | "." | "..")),
        "invalid package path {path:?}"
    );
    Ok(())
}

pub(super) struct Fs {
    pub tree: Tree,
    aliases: BTreeMap<PathBuf, PathBuf>,
}

impl Fs {
    pub fn open(root: &Path) -> Result<Self> {
        let mut this = Self {
            tree: Tree::open(root)?,
            aliases: BTreeMap::new(),
        };
        for (alias, expected, dest) in [
            ("usr/sbin", "bin", "usr/bin"),
            ("bin", "usr/bin", "usr/bin"),
            ("sbin", "usr/bin", "usr/bin"),
            ("lib", "usr/lib", "usr/lib"),
            ("lib32", "usr/lib32", "usr/lib32"),
            ("lib64", "usr/lib64", "usr/lib64"),
            ("libx32", "usr/libx32", "usr/libx32"),
        ] {
            let path = Path::new(alias);
            if let Some(st) = this.stat(path)?
                && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
            {
                let target = this.readlink(path)?;
                let mut physical = PathBuf::from(dest);
                if alias == "sbin" && target == "usr/sbin" {
                    physical = this.logical(Path::new("usr/sbin"));
                } else {
                    ensure!(
                        target == expected || target == format!("/{dest}"),
                        "unexpected stage3 directory alias /{alias} -> {target}"
                    );
                }
                this.tree
                    .dir(&physical)
                    .with_context(|| format!("invalid stage3 alias /{alias}"))?;
                this.aliases.insert(path.to_owned(), physical);
            }
        }
        Ok(this)
    }

    pub fn logical(&self, path: &Path) -> PathBuf {
        for (alias, physical) in &self.aliases {
            if let Ok(rest) = path.strip_prefix(alias) {
                return if rest.as_os_str().is_empty() {
                    physical.clone()
                } else {
                    physical.join(rest)
                };
            }
        }
        path.to_owned()
    }

    pub fn alias(&self, path: &Path) -> bool {
        self.aliases.contains_key(path)
    }

    pub fn alias_target(&self, path: &Path) -> bool {
        self.aliases.values().any(|dest| dest == path)
    }

    pub fn stat(&self, path: &Path) -> Result<Option<rfs::Stat>> {
        let file = self.tree.physical(path, OFlags::PATH | OFlags::NOFOLLOW)?;
        Ok(file.map(rfs::fstat).transpose()?)
    }

    fn readlink(&self, path: &Path) -> Result<String> {
        let (parent, name) = self.tree.parent(path)?;
        Ok(rfs::readlinkat(&parent, name, Vec::new())?.into_string()?)
    }

    pub fn matches(&self, path: &Path, node: &Node, mtime: bool) -> Result<bool> {
        let Some(st) = self.stat(path)? else {
            return Ok(false);
        };
        Ok(match (node, FileType::from_raw_mode(st.st_mode)) {
            (Node::Obj { md5, mtime: old }, FileType::RegularFile)
                if !mtime || *old == st.st_mtime =>
            {
                let file = self
                    .tree
                    .physical(path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW)?
                    .context("file disappeared during preflight")?;
                ensure!(
                    file.metadata()?.is_file(),
                    "type changed at /{}",
                    path.display()
                );
                crate::vdb::file_md5(file)? == *md5
            }
            (Node::Sym { target, mtime: old }, FileType::Symlink)
                if !mtime || *old == st.st_mtime =>
            {
                self.readlink(path)? == *target
            }
            (Node::Dir, FileType::Directory) | (Node::Fifo, FileType::Fifo) => true,
            _ => false,
        })
    }

    pub fn remove(&self, path: &Path, directory: bool) -> Result<()> {
        let (parent, name) = self.tree.parent(path)?;
        let flags = if directory {
            AtFlags::REMOVEDIR
        } else {
            AtFlags::empty()
        };
        match rfs::unlinkat(&parent, name, flags) {
            Ok(()) | Err(Errno::NOENT) => Ok(()),
            Err(Errno::NOTEMPTY) if directory => Ok(()),
            Err(err) => Err(err).with_context(|| format!("remove /{}", path.display())),
        }
    }

    pub fn make_dir(&self, path: &Path) -> Result<()> {
        let (parent, name) = self.tree.parent(path)?;
        rfs::mkdirat(&parent, name, Mode::from_raw_mode(0o700))
            .with_context(|| format!("create directory /{}", path.display()))
    }
}

pub(super) fn protected_state(path: &Path) -> bool {
    matches!(path.components().next(),Some(Component::Normal(n)) if n.as_encoded_bytes().starts_with(b".rediman-"))
        || [
            ".zfs",
            "var/db/pkg",
            "var/db/.pkg.portage_lockfile",
            "var/cache/edb",
            "var/lib/portage",
            "var/lib/rediman",
            "etc/portage",
            "etc/redi-gentoo-provisioned",
            "proc",
            "sys",
            "dev",
            "run",
            "boot",
        ]
        .iter()
        .any(|base| path.starts_with(base))
}

pub(super) fn fd_path(fd: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()))
}

pub(super) fn attributes(fd: &File, attrs: &Attrs) -> Result<()> {
    let stat = rfs::fstat(fd)?;
    if stat.st_uid != attrs.uid || stat.st_gid != attrs.gid {
        rfs::fchown(
            fd,
            Some(Uid::from_raw(attrs.uid)),
            Some(Gid::from_raw(attrs.gid)),
        )?;
    }
    rfs::fchmod(fd, Mode::from_raw_mode(attrs.mode))?;
    for (key, value) in &attrs.xattrs {
        rfs::fsetxattr(fd, key.as_str(), value, rfs::XattrFlags::empty())?;
    }
    rfs::futimens(fd, &times(attrs))?;
    Ok(())
}

fn times(attrs: &Attrs) -> Timestamps {
    let when = Timespec {
        tv_sec: attrs.mtime,
        tv_nsec: attrs.nsec,
    };
    Timestamps {
        last_access: when,
        last_modification: when,
    }
}

pub(super) fn link_attributes(dir: &File, name: &str, attrs: &Attrs) -> Result<()> {
    rfs::chownat(
        dir,
        name,
        Some(Uid::from_raw(attrs.uid)),
        Some(Gid::from_raw(attrs.gid)),
        AtFlags::SYMLINK_NOFOLLOW,
    )?;
    let path = fd_path(dir).join(name);
    for (key, val) in &attrs.xattrs {
        rfs::lsetxattr(&path, key.as_str(), val, rfs::XattrFlags::empty())?;
    }
    rfs::utimensat(dir, name, &times(attrs), AtFlags::SYMLINK_NOFOLLOW)?;
    Ok(())
}
