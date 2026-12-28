use std::{
    cell::RefCell,
    collections::BTreeMap,
    fs::{self, File},
    io::{self, Read, Seek, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    rc::Rc,
    time::Duration,
};
mod install_scratch;
pub use install_scratch::InstallScratch;

use anyhow::{Context, Result, ensure};
use blake2::{Blake2b512, Digest};
use reqwest::{Url, blocking::Client};
use tempfile::NamedTempFile;

use crate::{gpkg, input, model::Index};

const MAX_INDEX: u64 = 256 * 1024 * 1024;

pub fn fingerprint(bytes: &[u8]) -> String {
    hex::encode(Blake2b512::digest(bytes))
}

pub fn publish(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

pub struct Repository {
    pub base: Url,
    cache: PathBuf,
    scratch: Option<PathBuf>,
    prepared: Option<RefCell<BTreeMap<PathBuf, Rc<gpkg::Verified>>>>,
    mirror: Option<PathBuf>,
    offline: bool,
    http: Client,
}

impl Repository {
    pub fn new(
        binhost: &str,
        cache: PathBuf,
        mirror: Option<&Path>,
        offline: bool,
    ) -> Result<Self> {
        let mut base = Url::parse(binhost).context("invalid binhost URL")?;
        ensure!(
            base.scheme() == "https"
                && base.host_str().is_some()
                && base.username().is_empty()
                && base.password().is_none()
                && base.query().is_none()
                && base.fragment().is_none(),
            "binhost must be an HTTPS repository URL"
        );
        base.path_segments_mut()
            .expect("HTTPS URL")
            .pop_if_empty()
            .push("");
        let http = Client::builder()
            .https_only(true)
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(600))
            .build()?;
        let mirror = mirror
            .map(fs::canonicalize)
            .transpose()
            .context("open local package directory")?;
        Ok(Self {
            base,
            cache,
            scratch: None,
            prepared: None,
            mirror,
            offline,
            http,
        })
    }

    pub fn for_install(mut self, scratch: &InstallScratch, root: &Path) -> Result<Self> {
        if let Some(path) = install_scratch::writable_cache(&self.cache, root)? {
            self.cache = path;
        } else {
            self.scratch = Some(scratch.path().to_owned());
        }
        self.prepared = Some(RefCell::default());
        Ok(self)
    }

    pub fn index(&self, explicit: Option<&Path>) -> Result<(Index, String)> {
        let relative = Path::new("indexes").join(fingerprint(self.base.as_str().as_bytes()));
        let cached = self.cache.join(&relative);
        let data = if let Some(path) = explicit {
            let fd = rustix::fs::open(
                path,
                rustix::fs::OFlags::PATH | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .with_context(|| format!("open {}", path.display()))?;
            read_index(regular_input(File::from(fd))?)?
        } else if self.offline {
            let mut found = None;
            for (base, name) in [
                (self.mirror.as_deref(), Path::new("Packages")),
                (Some(self.cache.as_path()), relative.as_path()),
            ] {
                if let Some(base) = base
                    && let Some(file) = open_input(base, name)?
                {
                    found = Some(file);
                    break;
                }
            }
            read_index(found.context("no local Packages index. Supply --index or --pkgdir")?)?
        } else {
            let response = self
                .http
                .get(self.base.join("Packages")?)
                .send()?
                .error_for_status()?;
            read_index(response)?
        };
        let index = input::parse_index(&data)?;
        if explicit.is_none() && !self.offline && self.scratch.is_none() {
            publish(&cached, data.as_bytes())?;
        }
        Ok((index, fingerprint(data.as_bytes())))
    }

    fn cache_key(&self, relative: &str, md5: &str) -> PathBuf {
        let key = fingerprint(format!("{}\0{relative}\0{md5}", self.base).as_bytes());
        Path::new("archives").join(format!("{key}.gpkg.tar"))
    }

    /// Copy an archive that `package` has just verified into a mirror tree at
    /// its repository-relative path. The copy carries no trust: whatever
    /// consumes the mirror (`lock --frozen`, `install`) verifies it again.
    pub fn export(&self, relative: &str, md5: &str, dest: &Path) -> Result<()> {
        input::check_path(relative)?;
        let mut input = open_input(&self.cache, &self.cache_key(relative, md5))?
            .with_context(|| format!("{relative} is not in the package cache"))?;
        let target = dest.join(relative);
        let dir = target.parent().context("archive path has no directory")?;
        fs::create_dir_all(dir)?;
        let mut temp = NamedTempFile::new_in(dir)?;
        io::copy(&mut input, temp.as_file_mut())?;
        temp.as_file().sync_all()?;
        temp.persist(&target)?;
        Ok(())
    }

    /// A new offline plan may choose among locally available builds. Frozen
    /// replay always goes straight to the recorded artifact and verifies it.
    pub fn available(&self, relative: &str, md5: &str) -> bool {
        !self.offline
            || self
                .mirror
                .as_ref()
                .is_some_and(|p| p.join(relative).is_file())
            || self.cache.join(self.cache_key(relative, md5)).is_file()
            || self
                .prepared
                .as_ref()
                .is_some_and(|c| c.borrow().contains_key(&self.cache_key(relative, md5)))
    }

    /// Exclusive filesystem preflight must use precisely the bytes prepared
    /// under shared access, even if an external administrator replaced a receipt.
    pub fn prepared_package(
        &self,
        entry: &crate::lockfile::LockedPackage,
    ) -> Result<Rc<gpkg::Verified>> {
        let archive = self
            .prepared
            .as_ref()
            .and_then(|files| {
                files
                    .borrow()
                    .get(&self.cache_key(&entry.path, &entry.md5))
                    .cloned()
            })
            .context("original archive changed since preparation; retry the transaction")?;
        ensure!(
            archive.size == entry.size,
            "prepared archive size differs from lock"
        );
        Ok(archive)
    }

    /// Verify private, stable bytes. Publish a downloaded archive only after
    /// both the signature and the caller's index or frozen-lock checks succeed.
    pub fn package<T>(
        &self,
        relative: &str,
        size: u64,
        md5: &str,
        check: impl Fn(Rc<gpkg::Verified>) -> Result<T>,
    ) -> Result<T> {
        self.package_from(relative, size, md5, None, check)
    }

    /// Retained archives are inputs, never a substitute for verification.
    pub fn original(
        &self,
        entry: &crate::lockfile::LockedPackage,
        retained: Option<File>,
    ) -> Result<()> {
        self.package_from(&entry.path, entry.size, &entry.md5, retained, |v| {
            entry.authenticate(&v).map(|_| ())
        })
    }

    fn package_from<T>(
        &self,
        relative: &str,
        size: u64,
        md5: &str,
        retained: Option<File>,
        check: impl Fn(Rc<gpkg::Verified>) -> Result<T>,
    ) -> Result<T> {
        input::check_path(relative)?;
        ensure!(
            md5.len() == 32 && md5.bytes().all(|c| c.is_ascii_hexdigit()),
            "invalid package MD5"
        );
        let key = self.cache_key(relative, md5);
        let cached = self.cache.join(&key);
        let dir = cached.parent().expect("cache archives directory");
        let checked = |archive: Rc<gpkg::Verified>| {
            ensure!(
                archive.size == size && archive.md5.eq_ignore_ascii_case(md5),
                "{relative}: archive size or MD5 differs from the selected build"
            );
            check(archive)
        };
        if let Some(archive) = self
            .prepared
            .as_ref()
            .and_then(|c| c.borrow().get(&key).cloned())
        {
            return checked(archive);
        }
        let verify = |file: File| {
            let archive = Rc::new(gpkg::verify_file(file)?);
            let result = checked(Rc::clone(&archive))?;
            if let Some(cache) = &self.prepared {
                cache.borrow_mut().insert(key.clone(), archive);
            }
            Ok(result)
        };
        let verify_copy = |input: &mut dyn Read| {
            let mut temp = match &self.scratch {
                Some(dir) => tempfile::tempfile_in(dir)?,
                None => tempfile::tempfile()?,
            };
            copy_exact(input, &mut temp, size)?;
            verify(temp)
        };
        if let Some(mut file) = retained {
            return verify_copy(&mut file)
                .with_context(|| format!("invalid retained archive for {relative}"));
        }
        let cached_result = open_input(&self.cache, &key)
            .and_then(|file| file.map(|mut file| verify_copy(&mut file)).transpose());
        match cached_result {
            Ok(Some(result)) => return Ok(result),
            Ok(None) => (),
            Err(err) if self.offline && self.mirror.is_none() => {
                return Err(err).with_context(|| format!("invalid cached {relative}"));
            }
            Err(err) => crate::ui::notice(format!("Could not use cached {relative}: {err:#}")),
        }
        let store = |input: &mut dyn Read| {
            if self.scratch.is_some() {
                return verify_copy(input);
            }
            fs::create_dir_all(dir)?;
            let mut temp = NamedTempFile::new_in(dir)?;
            copy_exact(input, temp.as_file_mut(), size)?;
            // Keep only anonymous private bytes across the lock handoff.
            let result = if self.prepared.is_some() {
                temp.as_file_mut().rewind()?;
                verify_copy(temp.as_file_mut())?
            } else {
                verify(temp.as_file().try_clone()?)?
            };
            temp.as_file().sync_all()?;
            temp.persist(&cached)?;
            File::open(dir)?.sync_all()?;
            Ok(result)
        };
        if let Some(mirror) = &self.mirror
            && let Some(mut file) = open_input(mirror, Path::new(relative))?
        {
            return store(&mut file);
        }
        ensure!(
            !self.offline,
            "{relative} missing from offline package cache"
        );
        let mut url = self.base.clone();
        url.path_segments_mut()
            .expect("HTTPS URL")
            .pop_if_empty()
            .extend(relative.split('/'));
        store(&mut self.http.get(url).send()?.error_for_status()?)
    }
}

fn regular_input(file: File) -> Result<File> {
    ensure!(
        file.metadata()?.is_file(),
        "expected a regular repository input"
    );
    Ok(File::open(format!("/proc/self/fd/{}", file.as_raw_fd()))?)
}

/// An untrusted cache supplies bytes only. Pin the looked-up inode before
/// opening it for data, so a FIFO or device cannot block or act on the host.
fn open_input(base: &Path, name: &Path) -> Result<Option<File>> {
    use rustix::{
        fs::{self as rfs, Mode, OFlags, ResolveFlags},
        io::Errno,
    };
    let flags = OFlags::PATH | OFlags::CLOEXEC;
    let dir = match rfs::open(base, flags | OFlags::DIRECTORY, Mode::empty()) {
        Ok(dir) => dir,
        Err(Errno::NOENT) => return Ok(None),
        Err(e) => {
            return Err(e).with_context(|| format!("open repository directory {}", base.display()));
        }
    };
    let mut retries = 0;
    loop {
        match rfs::openat2(
            &dir,
            name,
            flags,
            Mode::empty(),
            ResolveFlags::BENEATH | ResolveFlags::NO_MAGICLINKS,
        ) {
            Ok(fd) => return regular_input(fd.into()).map(Some),
            Err(Errno::NOENT) => return Ok(None),
            Err(Errno::INTR) => continue,
            Err(Errno::AGAIN) if retries < 8 => {
                retries += 1;
                std::thread::yield_now();
            }
            Err(e) => return Err(e).with_context(|| format!("open repository input {name:?}")),
        }
    }
}

fn read_index(reader: impl Read) -> Result<String> {
    let mut bytes = Vec::new();
    reader.take(MAX_INDEX + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= MAX_INDEX,
        "Packages index exceeds 256 MiB"
    );
    Ok(String::from_utf8(bytes)?)
}

fn copy_exact(reader: impl Read, dest: &mut File, size: u64) -> Result<()> {
    let limit = size.checked_add(1).context("invalid package size")?;
    ensure!(
        io::copy(&mut reader.take(limit), dest)? == size,
        "package size differs from index or lock"
    );
    Ok(())
}
