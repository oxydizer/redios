//! One additive batch in a disposable Catalyst chroot. Portage owns the graph,
//! world, environment updates and every package that needs a merge phase.
use crate::{atom, gpkg, input, lockfile::LockedPackage, payload, rootfs::Tree, transaction, vdb};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io,
    os::unix::fs::MetadataExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
};

fn builder_only(root: &Path) -> Result<()> {
    let here = fs::metadata("/")?;
    let init = fs::metadata("/proc/1/root")?;
    ensure!(
        root == Path::new("/")
            && rustix::process::geteuid().is_root()
            && (here.dev(), here.ino()) != (init.dev(), init.ino())
            && std::env::current_exe()? == Path::new("/etc/portage/redi-stage1/rediman")
            && fs::read_to_string("/tmp/chroot.sh")?
                .contains(r#"run_merge --update --deep --newuse "${clst_packages}""#),
        "writes require the disposable Catalyst stage1 chroot"
    );
    Ok(())
}

// A worker owns its archive and decompression stream. Return results in
// Portage order even when smaller packages finish first.
pub(crate) fn parallel<T: Sync, R: Send>(
    items: &[T],
    workers: usize,
    job: impl Fn(usize, &T) -> Result<R> + Sync,
) -> Result<Vec<R>> {
    if workers <= 1 || items.len() <= 1 {
        return items
            .iter()
            .enumerate()
            .map(|(i, item)| job(i, item))
            .collect();
    }
    let next = AtomicUsize::new(0);
    thread::scope(|scope| {
        let mut threads = Vec::new();
        for _ in 0..workers.min(items.len()) {
            threads.push(thread::Builder::new().spawn_scoped(scope, || -> Result<_> {
                let mut output = Vec::new();
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    let value =
                        job(i, item).inspect_err(|_| next.store(items.len(), Ordering::Relaxed))?;
                    output.push((i, value));
                }
                Ok(output)
            })?);
        }
        let mut results = Vec::with_capacity(items.len());
        for worker in threads {
            results.extend(
                worker
                    .join()
                    .map_err(|_| anyhow::anyhow!("stage1 worker panicked"))??,
            );
        }
        results.sort_unstable_by_key(|(i, _)| *i);
        Ok(results.into_iter().map(|(_, r)| r).collect())
    })
}

fn private_copy(size: u64) -> Result<File> {
    // At most one compressed copy per worker. The expanded files stay
    // reclaimable in the filesystem page cache, even for large desktop apps.
    if size <= 256 * 1024 * 1024 {
        use rustix::fs::{MemfdFlags, memfd_create};
        if let Ok(fd) = memfd_create("rediman-gpkg", MemfdFlags::CLOEXEC) {
            return Ok(fd.into());
        }
    }
    Ok(tempfile::tempfile()?)
}

pub fn run(root: &Path, apply: bool, workers: usize) -> Result<()> {
    let _lock = if apply {
        builder_only(root)?;
        Some(transaction::lock_builder_vdb(root)?)
    } else {
        None
    };
    let batch: Vec<LockedPackage> = serde_json::from_reader(io::stdin().lock())?;
    ensure!(!batch.is_empty(), "empty Catalyst batch");
    let tree = Tree::open(root)?;
    let target = input::read_target(root)?;
    let inventory = vdb::inventory(&tree, &target.installed)?;
    let mut names = BTreeSet::new();
    for pkg in &target.installed {
        names.insert(atom::split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?.0);
    }
    let workers = workers.clamp(1, 8).min(batch.len());
    for entry in &batch {
        let cp = atom::split_cpv(&entry.cpv).map_err(anyhow::Error::msg)?.0;
        ensure!(
            names.insert(cp) && !cp.starts_with("acct-"),
            "not a fresh package: {cp}"
        );
        ensure!(
            target.chost.as_ref() == Some(&entry.chost),
            "wrong CHOST for {cp}"
        );
    }
    let prepared = parallel(&batch, workers, |_, entry| {
        let cp = &entry.cpv;
        // Pin a private copy before checking the digest. PKGDIR is shared
        // with other builds and can change during the merge.
        let mut src = File::open(&entry.path)?;
        ensure!(
            src.metadata()?.is_file() && src.metadata()?.len() == entry.size,
            "bad archive size for {cp}"
        );
        let mut file = private_copy(entry.size)?;
        io::copy(&mut io::Read::take(&mut src, entry.size), &mut file)?;
        let archive =
            gpkg::verify_cached(file, &entry.blake2b).with_context(|| format!("verify {cp}"))?;
        ensure!(
            archive.md5 == entry.md5 && archive.size == entry.size,
            "index mismatch for {cp}"
        );
        let pkg = entry.authenticate(&archive)?;
        let phases = archive
            .metadata
            .get("DEFINED_PHASES")
            .context("missing DEFINED_PHASES")?;
        ensure!(
            !phases.is_empty()
                && phases.split_whitespace().all(|p| matches!(
                    p,
                    "-" | "unpack"
                        | "prepare"
                        | "configure"
                        | "compile"
                        | "test"
                        | "install"
                        | "prerm"
                        | "postrm"
                        | "config"
                        | "info"
                        | "nofetch"
                )),
            "{cp} needs Portage phases: {phases}"
        );
        ensure!(
            archive.vdb.contains_key("environment.bz2"),
            "missing build environment for {cp}"
        );
        let spool = Arc::new(tempfile::tempfile()?);
        let image = payload::stage_archive(cp, &archive, &spool)?;
        Ok((pkg, archive.vdb, image))
    })?;
    let mut expected = Vec::new();
    let mut metadata = Vec::new();
    let mut images = Vec::new();
    for (pkg, meta, image) in prepared {
        expected.push(pkg);
        metadata.push(meta);
        images.push(image);
    }
    let protect = vdb::protection(&tree)?;
    let plan = payload::plan_batch(root, images, &inventory, &protect)?;
    if apply {
        let first = vdb::next_counter(&tree, &inventory)?;
        let last = first
            .checked_add(batch.len() as u64 - 1)
            .context("counter overflow")?;
        let contents = plan.merge_with_workers(false, workers)?;
        for (i, entry) in batch.iter().enumerate() {
            vdb::publish_entry(
                &tree,
                entry,
                &metadata[i],
                &contents[&entry.cpv],
                first + i as u64,
                &mut BTreeSet::new(),
            )?;
        }
        // Exclusive VDB lock, no intermediate hooks or readers.
        vdb::publish_counter(&tree, last, &mut BTreeSet::new())?;
        expected.extend(target.installed);
        expected.sort_by(|a, b| a.cpv.cmp(&b.cpv));
        ensure!(
            input::read_target(root)?.installed == expected,
            "stage1 VDB differs from selection"
        );
    }
    eprintln!(
        "rediman: {} {} stage1 builds with {workers} worker(s)",
        if apply { "merged" } else { "checked" },
        batch.len()
    );
    Ok(())
}
