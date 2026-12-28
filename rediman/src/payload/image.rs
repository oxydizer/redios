use anyhow::{Context, Result, bail, ensure};
use md5::{Digest, Md5};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Read, Seek, Write},
    path::{Path, PathBuf},
};
use tar::Archive;

use super::fs::{checked_path, protected_state};
use crate::{gpkg::Verified, vdb::Node};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Attrs {
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub mtime: i64,
    pub nsec: i64,
    pub xattrs: BTreeMap<String, Vec<u8>>,
}

#[derive(Clone)]
pub(super) enum Kind {
    Dir,
    Object { offset: u64, size: u64 },
    Symlink(String),
    Hardlink(usize),
    Fifo,
}

#[derive(Clone)]
pub(super) struct Entry {
    pub path: PathBuf,
    pub attrs: Attrs,
    pub kind: Kind,
    pub node: Node,
}

fn image_path(bytes: &[u8]) -> Result<PathBuf> {
    let raw = std::str::from_utf8(bytes)?;
    let raw = raw.strip_suffix('/').unwrap_or(raw);
    let path = Path::new(
        raw.strip_prefix("image/")
            .context("image entry outside image/")?,
    );
    checked_path(path)?;
    ensure!(
        !protected_state(path),
        "package image uses reserved path /{}",
        path.display()
    );
    Ok(path.to_owned())
}

fn attrs<R: Read>(entry: &mut tar::Entry<'_, R>) -> Result<Attrs> {
    let h = entry.header();
    let mut a = Attrs {
        uid: u32::try_from(h.uid()?)?,
        gid: u32::try_from(h.gid()?)?,
        mode: h.mode()? & 0o7777,
        mtime: i64::try_from(h.mtime()?)?,
        nsec: 0,
        xattrs: BTreeMap::new(),
    };
    if let Some(headers) = entry.pax_extensions()? {
        for item in headers {
            let item = item?;
            let key = item.key()?;
            if let Some(name) = key.strip_prefix("SCHILY.xattr.") {
                ensure!(
                    !name.is_empty() && !name.contains('\0'),
                    "invalid xattr key"
                );
                ensure!(
                    a.xattrs
                        .insert(name.to_owned(), item.value_bytes().to_owned())
                        .is_none(),
                    "duplicate xattr {name}"
                );
            } else if key == "mtime" {
                let (sec, fraction) = item.value()?.split_once('.').unwrap_or((item.value()?, ""));
                ensure!(
                    !sec.starts_with('-') && fraction.bytes().all(|b| b.is_ascii_digit()),
                    "unsupported pax mtime"
                );
                a.mtime = sec.parse()?;
                let nanos = &fraction[..fraction.len().min(9)];
                a.nsec = if nanos.is_empty() {
                    0
                } else {
                    nanos.parse::<i64>()? * 10_i64.pow(9 - nanos.len() as u32)
                };
            } else if key == "uid" {
                a.uid = item.value()?.parse()?;
            } else if key == "gid" {
                a.gid = item.value()?.parse()?;
            } else if key.starts_with("SCHILY.acl.") || key.starts_with("LIBARCHIVE.xattr.") {
                bail!("unsupported tar attribute encoding {key}");
            }
        }
    }
    // chown interprets -1 as 'leave unchanged'.
    ensure!(
        a.uid != u32::MAX && a.gid != u32::MAX,
        "invalid archive owner"
    );
    Ok(a)
}

pub(super) fn stage(pkg: &Verified, spool: &mut (impl Write + Seek)) -> Result<Vec<Entry>> {
    stage_reader(pkg.image_reader()?, spool)
}

pub(super) fn stage_reader(
    reader: impl Read,
    spool: &mut (impl Write + Seek),
) -> Result<Vec<Entry>> {
    let mut archive = Archive::new(reader);
    let mut files = Vec::new();
    let mut names = BTreeMap::new();
    let mut pending = BTreeMap::new();
    let mut buffer = [0u8; 65536];
    for item in archive.entries()? {
        let mut item = item?;
        let raw = item.path_bytes();
        let ty = item.header().entry_type();
        if ty.is_dir() && matches!(raw.as_ref(), b"image" | b"image/") {
            continue;
        }
        let path = image_path(&raw)?;
        ensure!(
            names.insert(path.clone(), files.len()).is_none(),
            "duplicate image member /{}",
            path.display()
        );
        let a = attrs(&mut item)?;
        let (kind, node) = if ty.is_dir() {
            (Kind::Dir, Node::Dir)
        } else if ty.is_file() {
            let size = item.size();
            let offset = spool.stream_position()?;
            let mut hash = Md5::new();
            loop {
                let n = item.read(&mut buffer)?;
                if n == 0 {
                    break;
                }
                hash.update(&buffer[..n]);
                spool.write_all(&buffer[..n])?;
            }
            ensure!(
                spool.stream_position()? - offset == size,
                "truncated object /{}",
                path.display()
            );
            (
                Kind::Object { offset, size },
                Node::Obj {
                    md5: hex::encode(hash.finalize()),
                    mtime: a.mtime,
                },
            )
        } else if ty.is_symlink() {
            let target = item.link_name_bytes().context("missing symlink target")?;
            let target = std::str::from_utf8(&target)?.to_owned();
            ensure!(
                !target.is_empty()
                    && !target.contains(char::is_control)
                    && !target.contains(" -> ")
                    && !path.to_string_lossy().contains(" -> "),
                "invalid VDB symlink /{}",
                path.display()
            );
            (
                Kind::Symlink(target.clone()),
                Node::Sym {
                    target,
                    mtime: a.mtime,
                },
            )
        } else if ty.is_hard_link() {
            let target = image_path(&item.link_name_bytes().context("missing hardlink target")?)?;
            pending.insert(files.len(), target);
            (
                Kind::Hardlink(0),
                Node::Obj {
                    md5: String::new(),
                    mtime: 0,
                },
            )
        } else if ty.is_fifo() {
            (Kind::Fifo, Node::Fifo)
        } else {
            bail!("unsupported image node {:?} at /{}", ty, path.display());
        };
        files.push(Entry {
            path,
            attrs: a,
            kind,
            node,
        });
    }
    let mut tail = archive.into_inner();
    loop {
        let n = tail.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        ensure!(
            buffer[..n].iter().all(|&byte| byte == 0),
            "unexpected data after image tar"
        );
    }
    for (&id, target) in &pending {
        let mut current = *names
            .get(target)
            .with_context(|| format!("hardlink outside package: /{}", target.display()))?;
        let mut visited = BTreeSet::new();
        while let Some(next) = pending.get(&current) {
            ensure!(visited.insert(current), "cyclic package hardlinks");
            current = *names.get(next).context("missing hardlink target")?;
        }
        ensure!(
            matches!(files[current].kind, Kind::Object { .. }),
            "hardlink target must be regular"
        );
        files[id].kind = Kind::Hardlink(current);
        files[id].node = files[current].node.clone();
    }
    Ok(files)
}
