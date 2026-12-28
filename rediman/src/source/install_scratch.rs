use std::{
    env, fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};

use anyhow::{Context, Result, bail};

/// Keep all transient privileged writes in one external, root-owned directory.
/// tempfile's override covers GPG keyrings, the expanded image spool and the
/// ldconfig output capture as well as repository downloads.
pub struct InstallScratch(tempfile::TempDir);

impl InstallScratch {
    pub fn new(root: &Path) -> Result<Self> {
        let dataset = fs::metadata(root)?.dev();
        let mut errors = Vec::new();
        for base in [
            env::temp_dir(),
            PathBuf::from("/var/tmp"),
            PathBuf::from("/tmp"),
        ] {
            let base = std::path::absolute(base)?;
            if !controlled_dir(&base, dataset, false, true)? {
                continue;
            }
            let dir = match tempfile::Builder::new()
                .prefix("rediman-install-")
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir_in(&base)
            {
                Ok(dir) => dir,
                Err(e) => {
                    errors.push(format!("{}: {e}", base.display()));
                    continue;
                }
            };
            tempfile::env::override_temp_dir(dir.path())
                .map_err(|_| anyhow::anyhow!("temporary directory was already overridden"))?;
            return Ok(Self(dir));
        }
        bail!(
            "no writable, root-controlled temporary directory outside the app dataset ({})",
            errors.join(", ")
        )
    }

    pub(super) fn path(&self) -> &Path {
        self.0.path()
    }
}

/// Validate the actual path that will be used for writes. Canonicalizing a
/// symlink in a user's cache could turn its chosen destination into a trusted
/// path by mistake. Missing tails are safe only below a protected directory.
fn controlled_dir(
    path: &Path,
    target_device: u64,
    create: bool,
    allow_sticky_leaf: bool,
) -> Result<bool> {
    if !path.is_absolute() || path.components().any(|p| matches!(p, Component::ParentDir)) {
        return Ok(false);
    }
    let mut walked = PathBuf::new();
    let mut sticky_parent = false;
    for part in path.components() {
        walked.push(part);
        match fs::symlink_metadata(&walked) {
            Ok(m) => {
                if !m.is_dir() || m.uid() != 0 || m.dev() == target_device {
                    return Ok(false);
                }
                let writable = m.mode() & 0o022 != 0;
                let sticky = m.mode() & 0o1000 != 0;
                if writable && (!sticky || (walked == path && !allow_sticky_leaf)) {
                    return Ok(false);
                }
                sticky_parent = writable;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !create || sticky_parent {
                    return Ok(false);
                }
                return mount_writable(walked.parent().context("missing cache parent")?);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotADirectory | io::ErrorKind::PermissionDenied
                ) =>
            {
                return Ok(false);
            }
            Err(e) => return Err(e).with_context(|| format!("inspect {}", walked.display())),
        }
    }
    mount_writable(path)
}

fn mount_writable(path: &Path) -> Result<bool> {
    let flags = rustix::fs::statvfs(path)?.f_flag;
    Ok(!flags.contains(rustix::fs::StatVfsMountFlags::RDONLY))
}
pub(super) fn writable_cache(path: &Path, root: &Path) -> Result<Option<PathBuf>> {
    let absolute = std::path::absolute(path)?;
    let dataset = fs::metadata(root)?.dev();
    for location in [
        &absolute,
        &absolute.join("archives"),
        &absolute.join("indexes"),
    ] {
        if !controlled_dir(location, dataset, true, false)? {
            return Ok(None);
        }
    }
    Ok(Some(absolute))
}
