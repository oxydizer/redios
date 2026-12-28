//! Run approved hooks in merge order and publish the resulting VDB records.
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use crate::{
    atom::split_cpv,
    env_update,
    gpkg::Verified,
    hooks::{approval::Catalog, sandbox},
    lockfile::Lockfile,
    model::Package,
    payload,
    rootfs::Tree,
    source::fingerprint,
    ui::{self, Event, Stage},
    vdb::{self, Inventory, Protect},
};

use super::{
    Build, Lifecycle, Provenance, archive_path, forget, receipt_directories, receipt_path,
    replacing_version,
};

enum Session {
    Native(sandbox::Session),
    #[cfg(feature = "portage-bridge")]
    Bridge(Box<crate::hooks::bridge::Session>),
}
impl Session {
    fn new(build: &Build, _outgoing: bool) -> Result<Self> {
        #[cfg(feature = "portage-bridge")]
        if let Some(archive) = &build.bridge {
            return Ok(Self::Bridge(Box::new(crate::hooks::bridge::Session::new(
                archive.clone(),
                &build.environment,
                _outgoing,
            )?)));
        }
        Ok(Self::Native(sandbox::Session::new(&build.environment)?))
    }
    fn environment(&self) -> Result<Vec<u8>> {
        match self {
            Self::Native(native) => native.environment(),
            #[cfg(feature = "portage-bridge")]
            Self::Bridge(session) => Ok(session.environment()),
        }
    }
}

struct PhaseRunner<'a> {
    tree: &'a Tree,
    catalog: &'a Catalog,
    log_directory: PathBuf,
    changed_paths: BTreeSet<PathBuf>,
    outputs: crate::install::hook_outputs::HookOutputs,
}

enum PhaseVersions<'a> {
    Installing(&'a [String]),
    Removing(Option<&'a str>),
}

impl PhaseRunner<'_> {
    fn run_phase(
        &mut self,
        package: &Package,
        build: &Build,
        session: &mut Session,
        phase: &str,
        image: Option<&payload::Stage>,
        versions: PhaseVersions<'_>,
    ) -> Result<()> {
        if !build.runs(phase) {
            return Ok(());
        }
        ui::emit_with(|| Event::Current {
            package: package.cpv.clone(),
            phase: Some(phase.to_owned()),
            note: None,
        });
        let (replacing, replaced_by) = match versions {
            PhaseVersions::Installing(versions) => (versions, None),
            PhaseVersions::Removing(version) => (&[][..], version),
        };
        let log = match session {
            #[cfg(feature = "portage-bridge")]
            Session::Bridge(session) => {
                // No writable target mount in this backend. The private
                // image is rescanned below and the transaction is audited
                // before commit. Native hooks still require phase_changes.
                session
                    .run(
                        self.tree,
                        phase,
                        image.map(payload::Stage::fd),
                        replacing,
                        replaced_by,
                    )
                    .with_context(|| format!("{} pkg_{phase}", package.cpv))?
            }
            Session::Native(session) => {
                let approval = self.catalog.require(
                    &package.cpv,
                    &build.archive_digest,
                    phase,
                    &build.inherited_eclasses,
                    build.context,
                )?;
                approval.check_needs(self.tree)?;
                let mut log = Vec::new();
                let effects = approval
                    .run_checked(
                        self.tree.path(),
                        image.map(payload::Stage::relative).transpose()?,
                        || {
                            let result = session.run(
                                self.tree,
                                package,
                                phase,
                                image.map(payload::Stage::fd),
                                replacing,
                                replaced_by,
                            )?;
                            ensure!(
                                result.function_status == i32::from(approval.function_status()),
                                "{} pkg_{phase} returned {}, expected {}: {}",
                                package.cpv,
                                result.function_status,
                                approval.function_status(),
                                String::from_utf8_lossy(&result.log)
                            );
                            log = result.log;
                            Ok(())
                        },
                    )
                    .with_context(|| {
                        let tail = &log[log.len().saturating_sub(4096)..];
                        format!(
                            "{} pkg_{phase}: {}",
                            package.cpv,
                            String::from_utf8_lossy(tail).trim_end()
                        )
                    })?;
                self.outputs.record(
                    self.tree,
                    &effects,
                    &package.cpv,
                    &build.archive_digest,
                    phase,
                )?;
                self.changed_paths.extend(effects);
                log
            }
        };
        let path = self
            .log_directory
            .join(format!("{}.pkg_{phase}.log", package.cpv));
        self.tree.write(&path, &log, 0o644)?;
        self.changed_paths.insert(path);
        ui::emit(Event::Hook);
        Ok(())
    }

    fn remove(
        &mut self,
        outgoing_cpv: &str,
        build: Option<&Build>,
        inventory: &mut Inventory,
        replaced_by: Option<&str>,
        unmerge_files: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let installed = inventory
            .get(outgoing_cpv)
            .context("missing package during unmerge")?;
        let mut session = build
            .filter(|b| b.runs("prerm") || b.runs("postrm"))
            .map(|build| Session::new(build, true))
            .transpose()?;
        if let Some((build, session)) = build.zip(session.as_mut()) {
            self.run_phase(
                &installed.package,
                build,
                session,
                "prerm",
                None,
                PhaseVersions::Removing(replaced_by),
            )?;
        }
        unmerge_files()?;
        if let Some((build, session)) = build.zip(session.as_mut()) {
            self.run_phase(
                &installed.package,
                build,
                session,
                "postrm",
                None,
                PhaseVersions::Removing(replaced_by),
            )?;
        }
        // Portage refreshes env.d and the linker cache at the end of the
        // old unmerge, before publishing its replacement and running postinst.
        if !installed.contents.is_empty() {
            self.changed_paths.extend(env_update::update(self.tree)?);
        }
        vdb::retire(self.tree, outgoing_cpv, &mut self.changed_paths)?;
        forget(self.tree, outgoing_cpv, &mut self.changed_paths)?;
        inventory.remove(outgoing_cpv);
        Ok(())
    }
}

fn replacing_versions(incoming: &Package, current_inventory: &Inventory) -> Result<Vec<String>> {
    let mut versions = Vec::new();
    for installed in current_inventory.values() {
        if let Some(version) = replacing_version(incoming, &installed.package)? {
            versions.push(version);
        }
    }
    Ok(versions)
}

impl Lifecycle {
    #[allow(clippy::too_many_arguments)]
    pub fn apply(
        self,
        tree: &Tree,
        lock: &Lockfile,
        archives: &[(String, std::rc::Rc<Verified>)],
        packages: &[Package],
        inventory: &Inventory,
        protect: &Protect,
        plan: &payload::Plan,
        allow_unowned: bool,
    ) -> Result<BTreeSet<PathBuf>> {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let log_directory =
            Path::new("var/log/rediman").join(format!("{timestamp}-{}", std::process::id()));
        #[cfg(feature = "portage-bridge")]
        let mut libraries = self.libraries;
        let mut runner = PhaseRunner {
            tree,
            catalog: &self.catalog,
            log_directory,
            changed_paths: BTreeSet::new(),
            outputs: crate::install::hook_outputs::HookOutputs::read(tree)?,
        };
        let mut current_inventory = inventory.clone();
        let mut pending_removals: BTreeSet<String> = lock.remove.iter().cloned().collect();
        // Portage runs the complete pkg_pretend pass against the initial VDB,
        // then cleans those build directories. pkg_setup starts with the
        // signed build environment rather than inheriting pretend's changes.
        for step in &self.order.steps {
            let package_index = step.new;
            let build = &self.incoming_builds[package_index];
            if build.phases.contains("pretend") {
                let mut pretend_session = Session::new(build, false)?;
                let replacing = replacing_versions(&packages[package_index], inventory)?;
                runner.run_phase(
                    &packages[package_index],
                    build,
                    &mut pretend_session,
                    "pretend",
                    None,
                    PhaseVersions::Installing(&replacing),
                )?;
            }
        }
        // One unit of progress per merged package and per removal done by itself.
        let total_operations = self.order.steps.len()
            + self.order.first.len()
            + self
                .order
                .steps
                .iter()
                .map(|step| step.before.len())
                .sum::<usize>();
        let mut completed = 0usize;
        let report_progress = |completed: usize| {
            ui::emit_with(|| Event::Progress {
                stage: Stage::Install,
                done: completed,
                total: total_operations,
            })
        };
        report_progress(0);
        let mut early_removals = self.order.first;
        for step in self.order.steps {
            let package_index = step.new;
            let package = &packages[package_index];
            let build = &self.incoming_builds[package_index];
            ui::emit_with(|| Event::Current {
                package: package.cpv.clone(),
                phase: None,
                note: Some("preparing".into()),
            });
            let (_, version) = split_cpv(&package.cpv).map_err(anyhow::Error::msg)?;
            let replacing = replacing_versions(package, &current_inventory)?;
            early_removals.extend(step.before);
            for outgoing_cpv in early_removals.drain(..) {
                let replaced_by =
                    replacing_version(package, &current_inventory[&outgoing_cpv].package)?
                        .map(|_| version);
                let removals = vec![outgoing_cpv.clone()];
                ui::emit_with(|| Event::Current {
                    package: outgoing_cpv.clone(),
                    phase: None,
                    note: Some("removing the old build".into()),
                });
                let retirement = payload::preflight(
                    tree.path(),
                    &[],
                    &removals,
                    &current_inventory,
                    protect,
                    false,
                )?;
                runner
                    .changed_paths
                    .extend(retirement.allowed_paths.iter().cloned());
                runner.remove(
                    &outgoing_cpv,
                    self.outgoing_builds.get(&outgoing_cpv),
                    &mut current_inventory,
                    replaced_by,
                    || {
                        retirement.apply()?;
                        Ok(())
                    },
                )?;
                pending_removals.remove(&outgoing_cpv);
                completed += 1;
                report_progress(completed);
            }

            let session = build.runs("setup") || build.runs("preinst") || build.runs("postinst");
            let mut session = session.then(|| Session::new(build, false)).transpose()?;
            let mut staged_image = None;
            if let Some(session) = session.as_mut() {
                runner.run_phase(
                    package,
                    build,
                    session,
                    "setup",
                    None,
                    PhaseVersions::Installing(&replacing),
                )?;
                if build.runs("preinst") {
                    let mut image = match session {
                        Session::Native(_) => plan.stage_preinst(package_index, protect)?,
                        #[cfg(feature = "portage-bridge")]
                        Session::Bridge(_) => plan.stage_external(package_index, protect)?,
                    };
                    runner.run_phase(
                        package,
                        build,
                        session,
                        "preinst",
                        Some(&image),
                        PhaseVersions::Installing(&replacing),
                    )?;
                    match session {
                        #[cfg(feature = "portage-bridge")]
                        Session::Bridge(_) => image.check(|_| false)?,
                        Session::Native(_) => {
                            let approval = self.catalog.require(
                                &package.cpv,
                                &build.archive_digest,
                                "preinst",
                                &build.inherited_eclasses,
                                build.context,
                            )?;
                            image.check(|path| approval.permits_image(path))?;
                            // Native staging changes its parent directory mtime.
                            runner.changed_paths.insert(PathBuf::from("var/tmp"));
                        }
                    }
                    staged_image = Some(image);
                }
            }
            let file_merge = plan.for_build(
                package_index,
                staged_image,
                (&step.after, &pending_removals),
                &current_inventory,
                protect,
                allow_unowned,
            )?;
            ui::emit_with(|| Event::Current {
                package: package.cpv.clone(),
                phase: None,
                note: Some("merging files".into()),
            });
            #[cfg(feature = "portage-bridge")]
            let file_merge = {
                let mut merge = file_merge;
                if let Some(libs) = &libraries {
                    libs.defer(&package.cpv, &mut merge)?;
                }
                merge
            };
            let mut merged_contents = file_merge.merge(true)?;
            let contents = merged_contents
                .remove(&package.cpv)
                .context("missing incoming CONTENTS")?;
            runner
                .changed_paths
                .extend(file_merge.allowed_paths.iter().cloned());
            for (file_index, outgoing_cpv) in step.after.iter().enumerate() {
                let replaced_by =
                    replacing_version(package, &current_inventory[outgoing_cpv].package)?
                        .map(|_| version);
                runner.remove(
                    outgoing_cpv,
                    self.outgoing_builds.get(outgoing_cpv),
                    &mut current_inventory,
                    replaced_by,
                    || file_merge.unmerge_files(file_index),
                )?;
            }

            for outgoing_cpv in &step.after {
                pending_removals.remove(outgoing_cpv);
            }
            let mut metadata = archives[package_index].1.vdb.clone();
            if let Some(session) = session.as_ref() {
                metadata.insert("environment.bz2".into(), session.environment()?);
            }
            let counter = vdb::next_counter(tree, inventory)?;
            #[cfg(feature = "portage-bridge")]
            let contents = {
                let mut files = contents;
                if let Some(libs) = &mut libraries {
                    libs.publish(
                        tree,
                        package,
                        counter,
                        &mut files,
                        &mut runner.changed_paths,
                    )?;
                }
                files
            };
            vdb::publish_build(
                tree,
                &lock.package[package_index],
                &metadata,
                &contents,
                counter,
                &mut runner.changed_paths,
            )?;
            #[cfg(feature = "portage-bridge")]
            if build.bridge.is_some() && build.archive_digest == crate::hooks::bridge::htop::ARCHIVE
            {
                ensure!(
                    matches!(
                        contents.get(Path::new("usr/bin/htop")),
                        Some(vdb::Node::Obj { .. })
                    ),
                    "missing signed htop object"
                );
                crate::hooks::bridge::htop::apply(tree, true)?;
            }
            if let Some(session) = session.as_mut()
                && build.runs("postinst")
            {
                runner.run_phase(
                    package,
                    build,
                    session,
                    "postinst",
                    None,
                    PhaseVersions::Installing(&replacing),
                )?;
                let path = Path::new("var/db/pkg")
                    .join(&package.cpv)
                    .join("environment.bz2");
                tree.write(&path, &session.environment()?, 0o644)?;
                runner.changed_paths.insert(path);
            }
            if build.retain_environment() {
                let vdb_directory = Path::new("var/db/pkg").join(&package.cpv);
                let revision = sandbox::revision();
                #[cfg(feature = "portage-bridge")]
                let revision = if libraries.is_some() {
                    crate::hooks::bridge::revision()
                } else {
                    revision
                };
                let saved = Provenance {
                    binhost: lock.binhost.clone(),
                    build: lock.package[package_index].clone(),
                    counter,
                    environment: fingerprint(&tree.read(&vdb_directory.join("environment.bz2"))?),
                    contents: fingerprint(&tree.read(&vdb_directory.join("CONTENTS"))?),
                    shim_revision: revision,
                };
                let path = receipt_path(&package.cpv);
                tree.mkdirs(
                    path.parent()
                        .expect("receipt path includes package category"),
                )?;
                receipt_directories(tree, &path, 0)?;
                let original = &archives[package_index].1;
                let retained = archive_path(&package.cpv);
                tree.write_from(&retained, original.archive_reader()?, original.size, 0o600)
                    .with_context(|| format!("retain signed archive for {}", package.cpv))?;
                runner.changed_paths.insert(retained);
                tree.write(&path, &serde_json::to_vec(&saved)?, 0o600)?;
                runner.changed_paths.insert(path);
            } else {
                forget(tree, &package.cpv, &mut runner.changed_paths)?;
            }
            if !contents.is_empty() {
                runner.changed_paths.extend(env_update::update(tree)?);
            }
            current_inventory.insert(
                package.cpv.clone(),
                vdb::Installed {
                    package: package.clone(),
                    counter,
                    phases: build.phases.clone(),
                    contents,
                },
            );
            completed += 1;
            report_progress(completed);
        }
        // In a removal-only solution there is no incoming step to drain first.
        for outgoing_cpv in early_removals {
            ui::emit_with(|| Event::Current {
                package: outgoing_cpv.clone(),
                phase: None,
                note: Some("removing files".into()),
            });
            let retirement = payload::preflight(
                tree.path(),
                &[],
                std::slice::from_ref(&outgoing_cpv),
                &current_inventory,
                protect,
                false,
            )?;
            runner
                .changed_paths
                .extend(retirement.allowed_paths.iter().cloned());
            runner.remove(
                &outgoing_cpv,
                self.outgoing_builds.get(&outgoing_cpv),
                &mut current_inventory,
                None,
                || {
                    retirement.apply()?;
                    Ok(())
                },
            )?;
            completed += 1;
            report_progress(completed);
        }
        #[cfg(feature = "portage-bridge")]
        if let Some(libs) = &mut libraries {
            libs.finish(
                tree,
                plan,
                &mut current_inventory,
                &mut runner.changed_paths,
            )?;
        }
        let metadata: Vec<_> = archives.iter().map(|(_, archive)| &archive.vdb).collect();
        runner
            .changed_paths
            .extend(vdb::finish(tree, lock, packages, &metadata, inventory)?);
        runner
            .outputs
            .publish(tree, &current_inventory, &mut runner.changed_paths)?;
        Ok(runner.changed_paths)
    }
}
