//! Preserve Portage's world file and the USE pins for installed binary builds.
use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{
    self as rfs, AtFlags, FileType, Gid, Mode, OFlags, Uid, XattrFlags, fchmod, statat,
};
use rustix::io::Errno;
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
    fs::File,
    io::Write,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
};

use crate::{
    atom::{Atom, split_cpv},
    lockfile::Lockfile,
    model::Package,
    rootfs::Tree,
};

use super::{Inventory, write_changed};

/// Editing an administrator's package.use or world file must not publish a
/// previously private config as 0644 or drop its group/ACL. Apply attributes
/// on a staging inode before exposing the new bytes, including on failure.
fn write_config(
    tree: &Tree,
    path: &Path,
    bytes: &[u8],
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let Some(handle) = tree.physical(path, OFlags::PATH)? else {
        return write_changed(tree, path, bytes, changed);
    };
    ensure!(
        handle.metadata()?.is_file(),
        "expected regular file {}",
        path.display()
    );
    let original = File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
    if tree.read(path)? == bytes {
        return Ok(());
    }
    let (parent, leaf) = tree.parent(path)?;
    let directory = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()));
    let mut staged = tempfile::NamedTempFile::new_in(&directory)?;
    staged.write_all(bytes)?;
    let attributes = rfs::fstat(&original)?;
    rfs::fchown(
        staged.as_file(),
        Some(Uid::from_raw(attributes.st_uid)),
        Some(Gid::from_raw(attributes.st_gid)),
    )?;
    fchmod(
        staged.as_file(),
        Mode::from_raw_mode(attributes.st_mode & 0o7777),
    )?;
    // Linux limits an xattr list and an individual value to 64 KiB each.
    let mut names = vec![0u8; 65536];
    let names_length = match rfs::flistxattr(&original, &mut names) {
        Ok(length) => length,
        Err(Errno::OPNOTSUPP) => 0,
        Err(error) => return Err(error.into()),
    };
    let mut has_acl = false;
    let mut value = vec![0u8; 65536];
    for name in names[..names_length]
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
    {
        has_acl |= name == b"system.posix_acl_access";
        ensure!(
            !matches!(
                name,
                b"security.ima" | b"security.evm" | b"security.capability"
            ),
            "cannot modify signed or capability-bearing {}",
            path.display()
        );
        let name = OsStr::from_bytes(name);
        let value_length = rfs::fgetxattr(&original, name, &mut value)?;
        rfs::fsetxattr(
            staged.as_file(),
            name,
            &value[..value_length],
            XattrFlags::empty(),
        )?;
    }
    if !has_acl {
        // The staged file can inherit an ACL from its parent.
        match rfs::fremovexattr(staged.as_file(), "system.posix_acl_access") {
            Ok(()) | Err(Errno::NODATA | Errno::OPNOTSUPP) => (),
            Err(error) => return Err(error.into()),
        }
    }
    staged.persist(directory.join(leaf))?;
    changed.insert(path.to_owned());
    Ok(())
}

pub(super) fn selections(
    tree: &Tree,
    lock: &Lockfile,
    incoming: &[Package],
    inventory: &Inventory,
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let world_path = Path::new("var/lib/portage/world");
    let mut world = String::from_utf8(tree.read_optional(world_path)?.unwrap_or_default())?;
    if !lock.deselect.is_empty() {
        world = world
            .lines()
            .filter(|line| !lock.deselect.iter().any(|atom| atom == line.trim()))
            .flat_map(|line| [line, "\n"])
            .collect();
    }
    let mut atoms = world
        .lines()
        .map(str::trim)
        .map(String::from)
        .collect::<BTreeSet<_>>();
    let retained = inventory
        .iter()
        .filter(|(cpv, _)| !lock.remove.contains(cpv))
        .map(|(_, installed)| &installed.package);
    let final_packages = retained.chain(incoming).collect::<Vec<_>>();
    for request in &lock.requests {
        let atom = Atom::parse(request).map_err(anyhow::Error::msg)?;
        let mut installed_slots = BTreeSet::new();
        let mut matching_slots = BTreeSet::new();
        for package in &final_packages {
            let (name, version) = split_cpv(&package.cpv).map_err(anyhow::Error::msg)?;
            if name != atom.cp {
                continue;
            }
            let slot = crate::solver::primary_slot(&package.slot);
            installed_slots.insert(slot);
            if atom.matches(package, version) {
                matching_slots.insert(slot);
            }
        }
        if matching_slots.is_empty() {
            continue;
        } // Satisfied through package.provided.
        let plain = request.split('[').next().unwrap();
        let (selector, repository_suffix) =
            plain.split_once("::").map_or((plain, ""), |(selector, _)| {
                (selector, &plain[selector.len()..])
            });
        let mut selected = atom.cp.clone();
        if selector != atom.cp
            && matching_slots.len() == 1
            && (installed_slots.len() > 1 || !matching_slots.contains("0"))
        {
            selected.push(':');
            selected.push_str(matching_slots.first().unwrap());
        }
        selected.push_str(repository_suffix);
        if atoms.insert(selected.clone()) {
            if !world.is_empty() && !world.ends_with('\n') {
                world.push('\n');
            }
            world.push_str(&selected);
            world.push('\n');
        }
    }
    write_config(tree, world_path, world.as_bytes(), changed)
}

pub(super) fn pins(
    tree: &Tree,
    lock: &Lockfile,
    packages: &[Package],
    metadata: &[&BTreeMap<String, Vec<u8>>],
    changed: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    if packages.is_empty() && lock.remove.is_empty() {
        return Ok(());
    }
    const HEADER: &str = "# BEGIN rediman binary USE flags\n";
    const FOOTER: &str = "# END rediman binary USE flags\n";
    let config = Path::new("etc/portage/package.use");
    tree.mkdirs(config.parent().unwrap())?;
    let (parent, name) = tree.parent(config)?;
    let path = match statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile => config,
        Ok(st) if FileType::from_raw_mode(st.st_mode) == FileType::Directory => {
            Path::new("etc/portage/package.use/zz-rediman")
        }
        Err(Errno::NOENT) => Path::new("etc/portage/package.use/zz-rediman"),
        Ok(_) => bail!("unexpected type for {}", config.display()),
        Err(err) => return Err(err.into()),
    };
    let old = String::from_utf8(tree.read_optional(path)?.unwrap_or_default())?;
    let (prefix, managed, suffix) = if let Some((prefix, tail)) = old.split_once(HEADER) {
        ensure!(
            prefix.is_empty() || prefix.ends_with('\n'),
            "invalid rediman section delimiter in {}",
            path.display()
        );
        let (managed, suffix) = tail
            .split_once(FOOTER)
            .context("unterminated rediman USE flags")?;
        ensure!(!suffix.contains(HEADER), "duplicate rediman USE flags");
        (prefix, managed, suffix)
    } else {
        (old.as_str(), "", "")
    };
    let mut pins = BTreeMap::new();
    for line in managed
        .lines()
        .filter(|line| !line.starts_with('#') && !line.is_empty())
    {
        let (atom, flags) = line
            .split_once(' ')
            .context("invalid managed package.use entry")?;
        pins.insert(atom.to_owned(), flags.to_owned());
    }
    for cpv in &lock.remove {
        pins.remove(&format!("={cpv}"));
    }
    for (package, build_metadata) in packages.iter().zip(metadata) {
        let declared_flags = std::str::from_utf8(
            build_metadata
                .get("IUSE")
                .map(Vec::as_slice)
                .unwrap_or_default(),
        )?
        .split_whitespace()
        .map(|flag| flag.trim_start_matches(['+', '-']))
        .collect::<BTreeSet<_>>();
        let flags = declared_flags
            .into_iter()
            .map(|flag| {
                if package.use_flags.contains(flag) {
                    flag.to_owned()
                } else {
                    format!("-{flag}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
        let atom = format!("={}", package.cpv);
        if flags.is_empty() {
            pins.remove(&atom);
        } else {
            pins.insert(atom, flags);
        }
    }
    if pins.is_empty() && managed.is_empty() {
        return Ok(());
    }
    tree.mkdirs(path.parent().unwrap())?;
    let mut text = prefix.to_owned();
    if !pins.is_empty() {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(HEADER);
        for (atom, flags) in pins {
            text.push_str(&format!("{atom} {flags}\n"));
        }
        text.push_str(FOOTER);
    }
    text.push_str(suffix);
    write_config(tree, path, text.as_bytes(), changed)
}
