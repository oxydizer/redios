use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Metadata used to decide whether a build can remain in the final package set.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Package {
    pub cpv: String,
    pub slot: String,
    pub repository: String,
    pub use_flags: BTreeSet<String>,
    pub iuse: BTreeSet<String>,
    pub rdepend: String,
    pub pdepend: String,
    pub idepend: String,
    pub provides: BTreeSet<String>,
    pub requires: BTreeSet<String>,
    pub build_id: u64,
    pub build_time: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub package: Package,
    pub path: String,
    pub size: u64,
    pub md5: String,
    pub sha1: String,
    /// Further advertised fields checked against the signed archive during lock/fetch.
    pub comparison: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Index {
    pub records: Vec<Record>,
    pub timestamp: u64,
    pub repo_revisions: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    pub installed: Vec<Package>,
    pub chost: Option<String>,
    pub world: Vec<String>,
    pub provided: Vec<String>,
    /// Mandatory @system and @profile atoms from the active target profile.
    pub system: Vec<String>,
    pub system_known: bool,
}
