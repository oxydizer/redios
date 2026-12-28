//! Target-local management files. Mutations use a pinned parent directory,
//! never traverse symlinks, and never cross into another filesystem.
use std::{
    cell::RefCell,
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File},
    os::{fd::AsRawFd, unix::fs::PermissionsExt},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, mkdirat, openat2, statat},
    io::Errno,
};

pub struct Tree {
    fd: File,
    path: PathBuf,
    created: RefCell<BTreeSet<PathBuf>>,
}

impl Tree {
    pub fn open(path: &Path) -> Result<Self> {
        let path = path.canonicalize()?;
        let fd = rustix::fs::open(
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::DIRECTORY,
            Mode::empty(),
        )?
        .into();
        Ok(Self {
            fd,
            path,
            created: RefCell::default(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn root_fd(&self) -> &File {
        &self.fd
    }
    pub fn created_dirs(&self) -> BTreeSet<PathBuf> {
        self.created.take()
    }
    pub fn physical(&self, path: &Path, flags: OFlags) -> Result<Option<File>> {
        self.lookup(
            path,
            flags,
            ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
        )
    }

    fn check(path: &Path) -> Result<()> {
        ensure!(
            path.components()
                .all(|p| matches!(p, Component::Normal(_) | Component::CurDir)),
            "expected target-relative path, got {}",
            path.display()
        );
        Ok(())
    }

    fn lookup(&self, path: &Path, flags: OFlags, resolve: ResolveFlags) -> Result<Option<File>> {
        Self::check(path)?;
        let name = if path.as_os_str().is_empty() {
            Path::new(".")
        } else {
            path
        };
        let mut retries = 8;
        loop {
            match openat2(
                &self.fd,
                name,
                flags | OFlags::CLOEXEC,
                Mode::empty(),
                resolve | ResolveFlags::NO_XDEV | ResolveFlags::NO_MAGICLINKS,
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

    pub fn read_optional(&self, path: &Path) -> Result<Option<Vec<u8>>> {
        let Some(file) = self.lookup(path, OFlags::PATH, ResolveFlags::IN_ROOT)? else {
            return Ok(None);
        };
        ensure!(
            file.metadata()?.is_file(),
            "expected regular target file {}",
            path.display()
        );
        Ok(Some(fs::read(format!(
            "/proc/self/fd/{}",
            file.as_raw_fd()
        ))?))
    }

    pub fn read(&self, path: &Path) -> Result<Vec<u8>> {
        self.read_optional(path)?
            .with_context(|| format!("missing target file {}", path.display()))
    }

    pub fn dir(&self, path: &Path) -> Result<File> {
        self.physical(path, OFlags::RDONLY | OFlags::DIRECTORY)?
            .with_context(|| format!("missing target directory {}", path.display()))
    }

    pub fn parent(&self, path: &Path) -> Result<(File, OsString)> {
        Self::check(path)?;
        let name = path
            .file_name()
            .context("expected target file name")?
            .to_owned();
        Ok((self.dir(path.parent().context("expected a parent")?)?, name))
    }

    pub fn mkdirs(&self, path: &Path) -> Result<()> {
        Self::check(path)?;
        let mut dir = self.fd.try_clone()?;
        let mut prefix = PathBuf::new();
        for component in path.components() {
            let Component::Normal(name) = component else {
                continue;
            };
            prefix.push(name);
            let created = match mkdirat(&dir, name, Mode::from_raw_mode(0o755)) {
                Ok(()) => true,
                Err(Errno::EXIST) => false,
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("create target directory {}", path.display()));
                }
            };
            dir = openat2(
                &dir,
                name,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
                ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_XDEV,
            )?
            .into();
            if created {
                dir.set_permissions(fs::Permissions::from_mode(0o755))?;
                self.created.borrow_mut().insert(prefix.clone());
            }
        }
        Ok(())
    }

    pub fn write(&self, path: &Path, data: &[u8], mode: u32) -> Result<()> {
        self.write_from(path, data, data.len() as u64, mode)
    }

    pub fn write_from(
        &self,
        path: &Path,
        mut input: impl std::io::Read,
        size: u64,
        mode: u32,
    ) -> Result<()> {
        self.mkdirs(path.parent().context("expected target file")?)?;
        let (dir, name) = self.parent(path)?;
        match statat(&dir, &name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => ensure!(
                FileType::from_raw_mode(st.st_mode) == FileType::RegularFile,
                "refusing to replace nonregular management path {}",
                path.display()
            ),
            Err(Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        let parent = PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()));
        let mut staged = tempfile::NamedTempFile::new_in(&parent)?;
        ensure!(
            std::io::copy(&mut input, staged.as_file_mut())? == size,
            "incomplete management file at {}",
            path.display()
        );
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(mode))?;
        staged.persist(parent.join(name))?;
        Ok(())
    }
}
