//! Conservative, transaction-local preservation for conventional ELF soname
//! links. Only Rust-validated, VDB-owned paths may be transferred or retired.
use super::{provenance, receipt_path, replacing_version};
use crate::{
    atom::split_cpv, gpkg::Verified, model::Package, rootfs::Tree, solver::order::Order,
    source::fingerprint, vdb::Inventory,
};
use crate::{
    env_update,
    hooks::bridge,
    payload, ui,
    vdb::{self, Contents, Node},
};
use anyhow::{Context, Result, ensure};
use rustix::fs::{Gid, Mode, OFlags, fchmod, fchown};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};
use std::{os::unix::fs::MetadataExt, rc::Rc};

const REGISTRY: &str = "var/lib/portage/preserved_libs_registry";
type Registry = BTreeMap<String, (String, String, Vec<String>)>;

pub(super) struct Plan {
    keep: BTreeMap<String, Contents>,
    registry: Registry,
    inherited: BTreeMap<String, Contents>,
    gid: u32,
    mode: u32,
}

impl Plan {
    pub fn new(
        tree: &Tree,
        order: &Order,
        inventory: &Inventory,
        packages: &[Package],
        archives: &[(String, Rc<Verified>)],
    ) -> Result<Self> {
        ensure!(
            inventory.contains_key("sys-apps/portage-3.0.82.2-r1"),
            "unsupported Portage version"
        );
        let path = Path::new(REGISTRY);
        let meta = tree.dir(Path::new("var/lib/portage"))?.metadata()?;
        ensure!(meta.uid() == 0, "untrusted Portage directory");
        let file = tree
            .physical(path, OFlags::PATH)?
            .context("missing preserved library registry")?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.uid() == 0 && meta.nlink() == 1 && meta.mode() & 2 == 0,
            "invalid preserved library registry"
        );
        let bytes = tree.read(path)?;
        let registry: Registry = if bytes.is_empty() {
            Registry::new()
        } else {
            serde_json::from_slice(&bytes)?
        };
        let inherited = adopt(tree, inventory, order, &registry)?;
        let mut plan = Self {
            keep: BTreeMap::new(),
            registry,
            inherited,
            gid: meta.gid(),
            mode: meta.mode() & 0o777,
        };
        let mut remaining = inventory.keys().cloned().collect::<BTreeSet<_>>();
        for old in order
            .first
            .iter()
            .chain(order.steps.iter().flat_map(|s| &s.before))
        {
            ensure!(
                inventory[old].package.provides.is_empty(),
                "early library-provider removal unsupported: {old}"
            );
        }
        for old in &order.first {
            remaining.remove(old);
        }
        // Track the provider set at each publication boundary. A correct
        // final solve cannot establish that each intermediate binary runs.
        let mut published: Vec<&Package> = Vec::new();
        let mut retained = BTreeSet::new();
        let mut retained_needs = BTreeSet::new();
        for step in &order.steps {
            for old in &step.before {
                remaining.remove(old);
            }
            let new = &packages[step.new];
            for old in &step.after {
                let prev = &inventory[old];
                let replaced = replacing_version(new, &prev.package)?;
                if let Some(version) = &replaced {
                    let (_, v) = split_cpv(&new.cpv).map_err(anyhow::Error::msg)?;
                    ensure!(
                        !crate::atom::version_cmp(v, version).is_lt(),
                        "bridge refuses downgrade of {old}"
                    );
                }
                let lost: BTreeSet<_> = prev
                    .package
                    .provides
                    .difference(&new.provides)
                    .cloned()
                    .collect();
                if lost.is_empty() {
                    continue;
                }
                ensure!(
                    replaced.is_some(),
                    "unsupported blocked library provider {old}"
                );
                let (report, _) = bridge::inspect(tree, &new.cpv, &archives[step.new].1, false)?;
                let links = &report["libraries"];
                let needed = tree.read(&Path::new("var/db/pkg").join(old).join("NEEDED.ELF.2"))?;
                let mut found = BTreeSet::new();
                for line in std::str::from_utf8(&needed)?.lines() {
                    let fields: Vec<_> = line.split(';').collect();
                    ensure!(fields.len() >= 6, "missing ELF ABI metadata for {old}");
                    let name = fields[2];
                    let soname = format!("{}:{name}", fields[5]);
                    if !lost.contains(&soname) {
                        continue;
                    }
                    ensure!(
                        found.insert(soname.clone()),
                        "ambiguous provider for {soname}"
                    );
                    let obj = Path::new(fields[1]).strip_prefix("/")?;
                    let dir = obj.parent().context("invalid library path")?;
                    ensure!(
                        [Path::new("usr/lib64"), Path::new("usr/lib")].contains(&dir)
                            && !name.contains('/')
                            && name.contains(".so."),
                        "unsupported library layout for {soname}"
                    );
                    let clients = links["consumers"][fields[1]]
                        .as_array()
                        .context("incomplete Portage linkage map")?;
                    let mut consumers = BTreeSet::new();
                    for client in clients {
                        let owners = links["consumer_owners"]
                            [client.as_str().context("invalid consumer")?]
                        .as_array()
                        .context("missing owner")?;
                        ensure!(!owners.is_empty(), "unknown library consumer");
                        for owner in owners {
                            let owner = owner.as_str().context("invalid owner")?;
                            ensure!(inventory.contains_key(owner), "unknown owner {owner}");
                            if remaining.contains(owner) && owner != old {
                                consumers.insert(owner.to_string());
                            }
                        }
                    }
                    consumers.extend(
                        remaining
                            .iter()
                            .filter(|c| {
                                *c != old && inventory[*c].package.requires.contains(&soname)
                            })
                            .cloned(),
                    );
                    if consumers.is_empty() {
                        continue;
                    }
                    ensure!(
                        consumers.iter().all(|c| order
                            .steps
                            .iter()
                            .any(|s| s.before.contains(c) || s.after.contains(c))),
                        "surviving consumer of {soname}: {consumers:?}"
                    );
                    retained.insert(soname.clone());
                    retained_needs.extend(
                        fields[4]
                            .split(',')
                            .filter(|d| !d.is_empty())
                            .map(|d| format!("{}:{d}", fields[5])),
                    );
                    let list = plan.keep.entry(new.cpv.clone()).or_default();
                    let object = prev
                        .contents
                        .get(obj)
                        .context("library missing from CONTENTS")?;
                    ensure!(matches!(object, Node::Obj { .. }), "invalid library object");
                    list.insert(obj.to_owned(), object.clone());
                    let link = dir.join(name);
                    if link != obj {
                        let sym = prev
                            .contents
                            .get(&link)
                            .context("SONAME link missing from CONTENTS")?;
                        ensure!(
                            matches!(sym, Node::Sym { target, .. } if obj.file_name() == Some(std::ffi::OsStr::new(target))),
                            "unsupported SONAME link"
                        );
                        list.insert(link, sym.clone());
                    }
                    ui::notice(format!(
                        "Preserve {soname} across {} for {}",
                        new.cpv,
                        consumers.into_iter().collect::<Vec<_>>().join(", ")
                    ));
                }
                ensure!(found == lost, "incomplete ELF records for {old}");
            }
            for old in &step.after {
                remaining.remove(old);
            }
            published.push(new);
            let mut available = retained.clone();
            for pkg in remaining
                .iter()
                .map(|p| &inventory[p].package)
                .chain(published.iter().copied())
            {
                available.extend(pkg.provides.iter().cloned());
            }
            for dependency in retained_needs
                .iter()
                .chain(published.iter().flat_map(|p| &p.requires))
            {
                ensure!(
                    available.contains(dependency),
                    "{} would leave an intermediate dependency unresolved: {dependency}",
                    new.cpv
                );
            }
        }
        Ok(plan)
    }

    pub fn defer(&self, cpv: &str, merge: &mut payload::Plan) -> Result<()> {
        if let Some(keep) = self.keep.get(cpv) {
            merge.defer_libraries(keep)?;
        }
        Ok(())
    }

    pub fn publish(
        &mut self,
        tree: &Tree,
        pkg: &Package,
        counter: u64,
        contents: &mut Contents,
        changed: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        if let Some(files) = self.keep.get(&pkg.cpv) {
            let key = format!(
                "{}:{}",
                split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?.0,
                crate::solver::primary_slot(&pkg.slot)
            );
            let mut names = Vec::new();
            for (path, node) in files {
                ensure!(
                    contents.insert(path.clone(), node.clone()).is_none(),
                    "library handoff collision"
                );
                names.push(format!("/{}", path.display()));
            }
            self.registry
                .insert(key, (pkg.cpv.clone(), counter.to_string(), names));
            self.store(tree, changed)?;
        }
        Ok(())
    }

    fn store(&self, tree: &Tree, changed: &mut BTreeSet<PathBuf>) -> Result<()> {
        let path = Path::new(REGISTRY);
        tree.write(path, &serde_json::to_vec(&self.registry)?, 0o600)?;
        let file = tree
            .physical(path, OFlags::RDONLY)?
            .context("missing registry")?;
        fchown(&file, None, Some(Gid::from_raw(self.gid)))?;
        fchmod(&file, Mode::from_raw_mode(self.mode))?;
        changed.insert(path.to_owned());
        Ok(())
    }

    pub fn finish(
        &mut self,
        tree: &Tree,
        plan: &payload::Plan,
        current: &mut Inventory,
        changed: &mut BTreeSet<PathBuf>,
    ) -> Result<()> {
        if self.keep.is_empty() && self.inherited.is_empty() {
            return Ok(());
        }
        let libs = bridge::registry(tree)?;
        ensure!(
            libs["registry"] == serde_json::to_value(&self.registry)?,
            "preserved library registry changed"
        );
        let mut retired = false;
        for (owner, files) in self.keep.iter().chain(&self.inherited) {
            let mut used = false;
            for path in files.keys() {
                let name = format!("/{}", path.display());
                let users = libs["consumers"][&name]
                    .as_array()
                    .context("missing preserved object in final linkage map")?;
                used |= !users.is_empty();
            }
            // Keep the whole provider group together when any object is live.
            if used {
                ui::notice(format!(
                    "Keeping preserved libraries still in use for {owner}"
                ));
                continue;
            }
            let pkg = current.get_mut(owner).context("missing new provider")?;
            for (path, node) in files {
                let name = format!("/{}", path.display());
                ensure!(
                    libs["consumers"][&name]
                        .as_array()
                        .is_some_and(Vec::is_empty),
                    "unresolved consumers of {name}"
                );
                ensure!(
                    pkg.contents.remove(path).as_ref() == Some(node),
                    "library changed ownership"
                );
            }
            plan.retire_libraries(files)?;
            self.registry.retain(|_, (cpv, _, _)| cpv != owner);
            retired = true;
            let dir = Path::new("var/db/pkg").join(owner);
            let bytes = vdb::format_contents(&pkg.contents)?;
            tree.write(&dir.join("CONTENTS"), bytes.as_bytes(), 0o644)?;
            let path = receipt_path(owner);
            if let Some(mut saved) = provenance(tree, &path)? {
                saved.contents = fingerprint(bytes.as_bytes());
                tree.write(&path, &serde_json::to_vec(&saved)?, 0o600)?;
                changed.insert(path);
            }
            changed.extend(files.keys().cloned());
            changed.insert(dir.join("CONTENTS"));
            ui::notice(format!(
                "Retired {} preserved paths for {owner}",
                files.len()
            ));
        }
        if retired {
            self.store(tree, changed)?;
            changed.extend(env_update::update(tree)?);
        }
        Ok(())
    }
}

/// Portage's registry is metadata, never authority to unlink a path. Require
/// a single unchanged provider and distinguish its current ELF inventory
/// from its legacy objects. Orphan and ambiguous layouts stay with Portage.
fn adopt(
    tree: &Tree,
    inventory: &Inventory,
    order: &Order,
    registry: &Registry,
) -> Result<BTreeMap<String, Contents>> {
    let mut inherited = BTreeMap::new();
    if registry.is_empty() {
        return Ok(inherited);
    }
    let mut seen = BTreeSet::new();
    for (slot, (owner, counter, paths)) in registry {
        let pkg = inventory
            .get(owner)
            .context("orphan preserved-library owner")?;
        let key = format!(
            "{}:{}",
            split_cpv(owner).map_err(anyhow::Error::msg)?.0,
            crate::solver::primary_slot(&pkg.package.slot)
        );
        ensure!(
            *slot == key && *counter == pkg.counter.to_string() && !paths.is_empty(),
            "stale preserved-library identity for {owner}"
        );
        ensure!(
            !order.first.contains(owner)
                && !order
                    .steps
                    .iter()
                    .any(|step| step.before.contains(owner) || step.after.contains(owner)),
            "cannot replace an owner with outstanding preserved libraries: {owner}"
        );
        let dir = Path::new("var/db/pkg").join(owner);
        let needed = tree.read(&dir.join("NEEDED.ELF.2"))?;
        let active = std::str::from_utf8(&needed)?;
        let mut files = Contents::new();
        for name in paths {
            let path = Path::new(name).strip_prefix("/")?;
            ensure!(
                path.to_str().is_some_and(|p| format!("/{p}") == *name
                    && !p.split('/').any(|s| matches!(s, "" | "." | "..")))
                    && matches!(
                        path.parent().and_then(Path::to_str),
                        Some("usr/lib" | "usr/lib64")
                    )
                    && path
                        .file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.contains(".so."))
                    && seen.insert(path.to_owned()),
                "unexpected preserved-library path {name}"
            );
            ensure!(
                !active
                    .lines()
                    .any(|line| line.split(';').nth(1) == Some(name.as_str())),
                "registry contains active library {name}"
            );
            let node = pkg
                .contents
                .get(path)
                .context("unowned preserved library")?;
            ensure!(
                matches!(node, Node::Obj { .. } | Node::Sym { .. })
                    && !inventory
                        .iter()
                        .any(|(p, other)| p != owner && other.contents.contains_key(path)),
                "ambiguous ownership of {name}"
            );
            files.insert(path.to_owned(), node.clone());
        }
        for (path, node) in &files {
            if let Node::Sym { target, .. } = node {
                ensure!(
                    !target.contains('/')
                        && matches!(
                            files.get(&path.with_file_name(target)),
                            Some(Node::Obj { .. })
                        ),
                    "preserved link leaves its group"
                );
            }
        }
        payload::Plan::check_libraries(tree, &files)?;
        inherited.insert(owner.clone(), files);
    }
    let report = bridge::registry(tree)?;
    ensure!(
        report["registry"] == serde_json::to_value(registry)?,
        "registry changed during inspection"
    );
    for (owner, files) in &inherited {
        for path in files.keys() {
            let name = format!("/{}", path.display());
            let soname = report["soname_by_path"][&name]
                .as_str()
                .context("unrecognized preserved ELF object")?;
            ensure!(
                !soname.is_empty()
                    && !soname.contains('/')
                    && files.contains_key(&path.with_file_name(soname))
                    && !inventory[owner]
                        .package
                        .provides
                        .iter()
                        .any(|abi| abi.split_once(':').is_some_and(|(_, s)| s == soname)),
                "invalid or still-provided preserved SONAME {soname}"
            );
        }
        ui::notice(format!(
            "Tracking {} preserved paths from {owner}",
            files.len()
        ));
    }
    Ok(inherited)
}
