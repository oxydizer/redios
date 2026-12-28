//! A preinst hook sees a real, private package image at D. Re-read the
//! resulting tree, including hardlinks and xattrs, before collision planning.
use super::{
    Entry, Image, Plan,
    image::{self, Attrs},
    prepare,
};
use crate::vdb::{Inventory, Protect};
use anyhow::{Context, Result, ensure};
use blake2::{Blake2b512, Digest};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File},
    io::{Read, Seek, SeekFrom},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

pub struct Stage {
    dir: tempfile::TempDir,
    image: File,
    relative: Option<PathBuf>,
    before: BTreeMap<PathBuf, State>,
    checked: Option<(File, Vec<Entry>)>,
    // TempDir is named through this pinned parent descriptor.
    _parent: File,
}

#[derive(PartialEq, Eq)]
struct State {
    attrs: Attrs,
    content: Content,
}
#[derive(PartialEq, Eq)]
enum Content {
    Dir,
    Object(String),
    Link(PathBuf),
    Symlink(String),
    Fifo,
}

impl Plan {
    pub fn stage_preinst(&self, id: usize, protect: &Protect) -> Result<Stage> {
        self.stage_in(id, protect, self.root.tree.dir(Path::new("var/tmp"))?, true)
    }

    #[cfg(feature = "portage-bridge")]
    pub fn stage_external(&self, id: usize, protect: &Protect) -> Result<Stage> {
        // InstallScratch pins tempfile's default outside the app dataset.
        // Do not allow an image bind to expose a writable part of the root.
        use std::os::unix::fs::MetadataExt;
        let parent = File::open(tempfile::env::temp_dir())?;
        ensure!(
            parent.metadata()?.dev() != self.root.tree.root_fd().metadata()?.dev(),
            "bridge image scratch must be outside the app dataset"
        );
        self.stage_in(id, protect, parent, false)
    }

    fn stage_in(&self, id: usize, protect: &Protect, parent: File, local: bool) -> Result<Stage> {
        let dir = tempfile::Builder::new()
            .prefix(".rediman-preinst-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(super::fs::fd_path(&parent))?;
        let relative = Path::new("var/tmp")
            .join(
                dir.path()
                    .file_name()
                    .context("missing staging directory name")?,
            )
            .join("image");
        let image = dir.path().join("image");
        fs::create_dir(&image)?;
        fs::set_permissions(&image, fs::Permissions::from_mode(0o755))?;
        prepare(
            &image,
            vec![self.images[id].clone()],
            (&[], None),
            &Inventory::new(),
            protect,
            false,
        )?
        .apply()?;
        let (mut spool, entries) = scan(dir.path())?;
        let before = state(&entries, &mut spool)?;
        Ok(Stage {
            dir,
            image: File::open(image)?,
            relative: local.then_some(relative),
            _parent: parent,
            before,
            checked: None,
        })
    }
}

fn scan(directory: &Path) -> Result<(File, Vec<Entry>)> {
    // Walk the private image without dereferencing symlinks. The same reader
    // that validates signed images checks every node produced by preinst.
    // Allocate before spawning so every path after spawn reaches wait().
    let mut spool = tempfile::tempfile()?;
    let mut child = Command::new("/usr/bin/tar")
        .env_clear()
        .env("LC_ALL", "C")
        .current_dir(directory)
        .args([
            "--format=pax",
            "--xattrs",
            "--xattrs-include=*",
            "--numeric-owner",
            "--sort=name",
            "--one-file-system",
            "-cf",
            "-",
            "image",
        ])
        .stdout(Stdio::piped())
        .spawn()
        .context("read preinst image with tar")?;
    let result = child
        .stdout
        .take()
        .context("missing tar output")
        .and_then(|output| image::stage_reader(output, &mut spool));
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    let entries = result?;
    ensure!(
        status.success(),
        "tar could not read complete preinst image"
    );
    Ok((spool, entries))
}

fn state(entries: &[Entry], spool: &mut File) -> Result<BTreeMap<PathBuf, State>> {
    let mut result = BTreeMap::new();
    for entry in entries {
        let content = match &entry.kind {
            image::Kind::Dir => Content::Dir,
            image::Kind::Fifo => Content::Fifo,
            image::Kind::Symlink(s) => Content::Symlink(s.clone()),
            image::Kind::Hardlink(i) => Content::Link(entries[*i].path.clone()),
            image::Kind::Object { offset, size } => {
                spool.seek(SeekFrom::Start(*offset))?;
                let mut hash = Blake2b512::new();
                std::io::copy(&mut (&mut *spool).take(*size), &mut hash)?;
                Content::Object(hex::encode(hash.finalize()))
            }
        };
        result.insert(
            entry.path.clone(),
            State {
                attrs: entry.attrs.clone(),
                content,
            },
        );
    }
    Ok(result)
}

impl Stage {
    pub fn fd(&self) -> &File {
        &self.image
    }
    pub fn relative(&self) -> Result<&Path> {
        self.relative
            .as_deref()
            .context("native phase requires a dataset-local image")
    }

    pub fn check(&mut self, permits: impl Fn(&Path) -> bool) -> Result<()> {
        let (mut spool, entries) = scan(self.dir.path())?;
        let after = state(&entries, &mut spool)?;
        let mut direct = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for path in self
            .before
            .keys()
            .chain(after.keys())
            .collect::<BTreeSet<_>>()
        {
            let (before, now) = (self.before.get(path), after.get(path));
            if before == now {
                continue;
            }
            match (before, now) {
                (Some(l), Some(r))
                    if l.content == Content::Dir
                        && r.content == Content::Dir
                        && l.attrs.mode == r.attrs.mode
                        && l.attrs.uid == r.attrs.uid
                        && l.attrs.gid == r.attrs.gid
                        && l.attrs.xattrs == r.attrs.xattrs =>
                {
                    directories.insert(path.clone());
                }
                _ => {
                    ensure!(
                        permits(path),
                        "unapproved preinst image change /{}",
                        path.display()
                    );
                    direct.insert(path.clone());
                }
            }
        }
        for path in directories {
            ensure!(
                permits(&path) || direct.iter().any(|p| p.starts_with(&path)),
                "unapproved preinst directory change /{}",
                path.display()
            );
        }
        self.checked = Some((spool, entries));
        Ok(())
    }

    pub(super) fn into_image(self, cpv: &str) -> Result<Image> {
        let (spool, entries) = self.checked.context("unverified preinst image")?;
        Ok(Image {
            spool: spool.into(),
            cpv: cpv.to_owned(),
            entries,
            destinations: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_rejects_invalid_hook_output_and_can_retry() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let image = dir.path().join("image");
        fs::create_dir(&image)?;
        let link = image.join("link");
        std::os::unix::fs::symlink("bad -> target", &link)?;
        let Err(error) = scan(dir.path()) else {
            panic!("accepted ambiguous VDB symlink")
        };
        assert!(
            error.to_string().contains("invalid VDB symlink"),
            "{error:#}"
        );

        fs::remove_file(link)?;
        fs::write(image.join("file"), b"retry")?;
        let (spool, entries) = scan(dir.path())?;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, Path::new("file"));
        assert_eq!(spool.metadata()?.len(), 5);
        Ok(())
    }
}
