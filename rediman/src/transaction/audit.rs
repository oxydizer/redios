//! Compare a transaction or package hook with its pre-mutation ZFS snapshot.
use anyhow::{Context, Result, ensure};
use rustix::fs::syncfs;
use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::File,
    os::unix::ffi::OsStringExt,
    path::{Component, Path, PathBuf},
};

use super::dataset::{Dataset, PHASE_OWNER, ZFS, output, zfs};

impl Dataset {
    pub(super) fn audit(&self, baseline: &str, allowed_paths: &BTreeSet<PathBuf>) -> Result<()> {
        let mut ancestors = BTreeSet::new();
        for path in allowed_paths {
            ensure!(
                path.components()
                    .all(|component| matches!(component, Component::Normal(_))),
                "invalid expected change {}",
                path.display()
            );
            ancestors.extend(path.ancestors().skip(1));
        }
        for change in self.changes_since(baseline)? {
            let relative_path = &change.path;
            let ancestor_changed = change.modified_directory
                && (relative_path.as_os_str().is_empty()
                    || ancestors.contains(relative_path.as_path()));
            ensure!(
                ancestor_changed || allowed_paths.contains(relative_path),
                "unexpected package transaction change: {}",
                self.root.join(relative_path).display()
            );
        }
        Ok(())
    }

    /// `zfs diff SNAP DATASET` makes libzfs take a temporary snapshot of the live dataset,
    /// and a process killed inside it leaves that snapshot behind, where recovery rightly
    /// refuses to roll back past a snapshot it cannot prove is ours. Diff against a
    /// snapshot of our own instead, named for its baseline and tied to it by a local
    /// property, which is what lets recovery remove it.
    fn diff_snapshot(&self, baseline: &str) -> Result<(String, String)> {
        let guid = zfs(&["get", "-Hp", "-o", "value", "guid", baseline])?;
        Ok((format!("{}@rediman-diff-{guid}", self.name), guid))
    }

    fn changes_since(&self, baseline: &str) -> Result<Vec<PhaseChange>> {
        let (diff_snapshot, owner) = self.diff_snapshot(baseline)?;
        zfs(&[
            "snapshot",
            "-o",
            &format!("{PHASE_OWNER}={owner}"),
            &diff_snapshot,
        ])?;
        let diff = output(ZFS, &["diff", "-FH", baseline, &diff_snapshot]);
        let cleanup = zfs(&["destroy", &diff_snapshot]);
        let diff = diff?;
        cleanup?;
        parse_diff(&self.root, &diff)
    }
}

fn parse_diff(root: &Path, diff: &[u8]) -> Result<Vec<PhaseChange>> {
    let mut changes = Vec::new();
    for line in diff
        .split(|&byte| byte == b'\n')
        .filter(|line| !line.is_empty())
    {
        let mut fields = line.split(|&byte| byte == b'\t');
        let operation = fields.next().context("invalid zfs diff row")?;
        let file_type = fields.next().context("invalid zfs diff row")?;
        let from = fields.next().context("invalid zfs diff row")?;
        // Renames affect both names. A trailing link count is not a path.
        let to = match operation {
            b"R" => Some(fields.next().context("truncated zfs diff row")?),
            b"M" | b"+" | b"-" => None,
            _ => anyhow::bail!("invalid zfs diff row"),
        };
        for name in std::iter::once(from).chain(to) {
            let path = diff_path(name)?;
            let relative_path = path
                .strip_prefix(root)
                .with_context(|| format!("unexpected ZFS diff path {}", path.display()))?;
            ensure!(
                relative_path
                    .components()
                    .all(|component| matches!(component, Component::Normal(_))),
                "invalid ZFS diff path"
            );
            changes.push(PhaseChange {
                path: relative_path.to_owned(),
                modified_directory: operation == b"M" && file_type == b"/",
            });
        }
    }
    Ok(changes)
}

pub struct PhaseChange {
    pub path: PathBuf,
    pub modified_directory: bool,
}

/// Call only inside the transaction's exclusive mutation closure. Checkpoint
/// the specific phase, so another hook's allowed paths cannot mask its writes.
pub fn phase_changes(root: &Path, run: impl FnOnce() -> Result<()>) -> Result<Vec<PhaseChange>> {
    let dataset = Dataset::inspect(root)?;
    let pending_snapshot = dataset
        .pending()?
        .context("phase requires a pending package transaction")?;
    let (checkpoint, owner) = dataset.phase_checkpoint(&pending_snapshot)?;
    zfs(&[
        "snapshot",
        "-o",
        &format!("{PHASE_OWNER}={owner}"),
        &checkpoint,
    ])?;
    let result = run().and_then(|()| {
        syncfs(File::open(root)?)?;
        dataset.changes_since(&checkpoint)
    });
    let cleanup = zfs(&["destroy", &checkpoint]);
    if let Err(err) = result {
        cleanup.with_context(|| format!("phase failed ({err:#}); checkpoint cleanup failed"))?;
        return Err(err);
    }
    cleanup?;
    result
}

// libzfs diff displays octal escapes for control characters, backslashes and
// non-ASCII bytes. Decode them after splitting the tab-delimited columns.
fn diff_path(bytes: &[u8]) -> Result<PathBuf> {
    let mut decoded = Vec::new();
    let mut encoded = bytes.iter().copied();
    while let Some(byte) = encoded.next() {
        if byte != b'\\' {
            decoded.push(byte);
            continue;
        }
        let mut value = 0u16;
        for _ in 0..4 {
            let digit = encoded
                .next()
                .filter(|byte| matches!(byte, b'0'..=b'7'))
                .context("bad zfs diff pathname escape")?;
            value = value * 8 + u16::from(digit - b'0');
        }
        decoded.push(u8::try_from(value)?);
    }
    Ok(PathBuf::from(OsString::from_vec(decoded)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn audit_tracks_both_rename_paths_and_ignores_link_counts() -> Result<()> {
        let changes = parse_diff(
            Path::new("/app"),
            b"R\tF\t/app/old\t/app/new\\0011name\nM\t/\t/app/dir\t(+1)\n",
        )?;
        let [old, new, dir] = changes.as_slice() else {
            panic!("expected three paths")
        };
        assert_eq!(old.path, Path::new("old"));
        assert_eq!(new.path, Path::new("new\tname"));
        assert_eq!(dir.path, Path::new("dir"));
        assert!(!old.modified_directory && !new.modified_directory && dir.modified_directory);
        Ok(())
    }

    #[test]
    fn invalid_or_unconfined_diff_paths_fail_the_audit() {
        for row in [
            "R\tF\t/app/old",
            "R\tF\t/app/old\t/other/new",
            "+\tF\t/app/../outside",
            "-\tF\t/app/bad\\0080",
            "?\tF\t/app/file",
        ] {
            assert!(
                parse_diff(Path::new("/app"), row.as_bytes()).is_err(),
                "{row:?}"
            );
        }
    }
}
