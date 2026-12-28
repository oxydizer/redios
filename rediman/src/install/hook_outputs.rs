//! Record audited hook output that differs from a package's CONTENTS. The VDB
//! counter identifies the owning installation even across an external emerge.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
};

use anyhow::Result;
use rustix::fs::OFlags;
use serde::{Deserialize, Serialize};

use crate::{
    rootfs::Tree,
    vdb::{Inventory, Node},
};

const RECORD: &str = "var/lib/rediman/hook-outputs.json";

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Output {
    Missing,
    File(String),
}

impl Output {
    fn read(tree: &Tree, path: &Path) -> Result<Option<Self>> {
        let Some(handle) = tree.physical(path, OFlags::PATH | OFlags::NOFOLLOW)? else {
            return Ok(Some(Self::Missing));
        };
        if !handle.metadata()?.is_file() {
            return Ok(None);
        }
        let file = File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
        Ok(Some(Self::File(crate::vdb::file_md5(file)?)))
    }
}

#[derive(Serialize, Deserialize)]
struct Observed {
    producer: String,
    archive: String,
    phase: String,
    output: Output,
    owners: BTreeMap<String, u64>,
}

#[derive(Default, Serialize, Deserialize)]
pub struct HookOutputs(BTreeMap<PathBuf, Observed>);

impl HookOutputs {
    pub fn read(tree: &Tree) -> Result<Self> {
        let path = Path::new(RECORD);
        Ok(super::phases::trusted_record(tree, path, 0)?
            .map(serde_json::from_reader)
            .transpose()?
            .unwrap_or_default())
    }

    pub(super) fn record(
        &mut self,
        tree: &Tree,
        paths: &BTreeSet<PathBuf>,
        producer: &str,
        archive: &str,
        phase: &str,
    ) -> Result<()> {
        for path in paths {
            if let Some(output) = Output::read(tree, path)? {
                self.0.insert(
                    path.clone(),
                    Observed {
                        producer: producer.into(),
                        archive: archive.into(),
                        phase: phase.into(),
                        output,
                        owners: BTreeMap::new(),
                    },
                );
            } else {
                self.0.remove(path);
            }
        }
        Ok(())
    }

    pub(super) fn publish(
        &mut self,
        tree: &Tree,
        inventory: &Inventory,
        changed: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        // Newly observed paths have no owners yet. Bind only differences that
        // verification could actually encounter to the final owning builds.
        for (path, record) in &mut self.0 {
            if record.owners.is_empty() {
                for (cpv, installed) in inventory {
                    let differs = match (installed.contents.get(path), &record.output) {
                        (Some(Node::Obj { md5, .. }), Output::File(actual)) => md5 != actual,
                        (Some(_), Output::Missing) => true,
                        _ => false,
                    };
                    if differs {
                        record.owners.insert(cpv.clone(), installed.counter);
                    }
                }
            } else {
                record.owners.retain(|cpv, counter| {
                    inventory
                        .get(cpv)
                        .is_some_and(|p| p.counter == *counter && p.contents.contains_key(path))
                });
            }
        }
        self.0.retain(|_, r| !r.owners.is_empty());
        let path = Path::new(RECORD);
        let data = serde_json::to_vec(self)?;
        if tree.read_optional(path)?.as_deref() != Some(&data) {
            tree.mkdirs(path.parent().unwrap())?;
            super::phases::receipt_directories(tree, path, 0)?;
            tree.write(path, &data, 0o644)?;
            changed.insert(path.to_owned());
        }
        Ok(())
    }

    pub fn matches(&self, path: &Path, cpv: &str, counter: u64, md5: Option<&str>) -> bool {
        self.0.get(path).is_some_and(|obs| {
            obs.owners.get(cpv) == Some(&counter)
                && match &obs.output {
                    Output::Missing => md5.is_none(),
                    Output::File(hash) => md5 == Some(hash.as_str()),
                }
        })
    }
}
