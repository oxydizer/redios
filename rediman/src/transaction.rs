//! Admit app-root users and commit package transactions under the dataset gate.
mod audit;
mod dataset;

use anyhow::{Context, Result, anyhow, bail, ensure};
use rustix::{fs::syncfs, io::Errno};
use std::{
    collections::BTreeSet,
    ffi::{OsStr, OsString},
    fs::File,
    os::unix::process::{CommandExt, ExitStatusExt},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

use crate::ui::{self, Event, Rollback, Stage};

pub use audit::phase_changes;
use dataset::{APP_ROOT, CREATED_LOCK, Dataset, ENTER, STATE, VdbLock, zfs};
pub use dataset::{inspect, read_lock};

#[cfg(feature = "catalyst")]
pub fn lock_builder_vdb(root: &Path) -> Result<impl Drop> {
    VdbLock::acquire(root)
}

const PREFIX: &str = "rediman-tx-";

pub struct TransactionGuard {
    dataset: Dataset,
    _gate: File,
    vdb_lock: Option<VdbLock>,
}

/// Share the dataset during resolution and archive preparation.
pub struct PreflightGuard {
    dataset: Dataset,
    _gate: File,
}

impl PreflightGuard {
    pub fn acquire(root: &Path, skip_phases: bool, check_only: bool) -> Result<Self> {
        let dataset = Dataset::for_transaction(root, skip_phases)?;
        let gate = if check_only {
            let gate = dataset.gate()?;
            gate.try_lock_shared()
                .context("another Gentoo administration session is active")?;
            dataset.recheck()?;
            ensure!(
                dataset.pending()?.is_none(),
                "app root needs recovery. Run rediman recover"
            );
            gate
        } else {
            ensure!(
                rustix::process::geteuid().is_root(),
                "app-root mutations require root"
            );
            dataset.shared()?
        };
        dataset.check_target()?;
        Ok(Self {
            dataset,
            _gate: gate,
        })
    }

    pub fn check_space(&self, bytes: u64) -> Result<()> {
        self.dataset.check_space(bytes)
    }

    pub fn into_transaction(self) -> Result<TransactionGuard> {
        let Self { dataset, _gate } = self;
        drop(_gate);
        // Retain the discovered dataset identity across the unlocked interval.
        let gate = dataset.exclusive_for_apply()?;
        dataset.check_target()?;
        let vdb_lock = VdbLock::acquire(&dataset.root)?;
        Ok(TransactionGuard {
            dataset,
            _gate: gate,
            vdb_lock: Some(vdb_lock),
        })
    }
}

impl TransactionGuard {
    pub fn check_space(&self, bytes: u64) -> Result<()> {
        self.dataset.check_space(bytes)
    }

    pub fn apply(mut self, mutate: impl FnOnce() -> Result<BTreeSet<PathBuf>>) -> Result<()> {
        let dataset = &self.dataset;
        dataset.recheck()?;
        let previous_snapshots = dataset.snapshot_states()?;
        ensure!(
            previous_snapshots
                .iter()
                .all(|(_, state)| state != "pending"),
            "pending snapshot appeared during preflight"
        );
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let snapshot = format!(
            "{}@{PREFIX}{timestamp}-{}",
            dataset.name,
            std::process::id()
        );
        let created_vdb_lock = if self
            .vdb_lock
            .as_ref()
            .is_some_and(|lock| lock.remove_on_drop)
        {
            "on"
        } else {
            "off"
        };
        ui::emit(Event::Start(Stage::Snapshot));
        zfs(&[
            "snapshot",
            "-o",
            &format!("{STATE}=pending"),
            "-o",
            &format!("{CREATED_LOCK}={created_vdb_lock}"),
            &snapshot,
        ])?;
        let snapshot_label = snapshot.rsplit('@').next().unwrap_or(&snapshot).to_owned();
        ui::emit_with(|| Event::Done {
            stage: Stage::Snapshot,
            detail: format!("restore point {snapshot_label}"),
        });
        ui::emit(Event::Start(Stage::Install));
        // Which stage an error belongs to, for the display only.
        let stage = std::cell::Cell::new(Stage::Install);
        let result = mutate().and_then(|allowed_paths| {
            stage.set(Stage::Audit);
            ui::emit(Event::Start(Stage::Audit));
            dataset.recheck()?;
            syncfs(File::open(&dataset.root)?)?;
            dataset.audit(&snapshot, &allowed_paths)?;
            ui::emit_with(|| Event::Done {
                stage: Stage::Audit,
                detail: "every write matches the plan and its approvals".into(),
            });
            stage.set(Stage::Commit);
            ui::emit(Event::Start(Stage::Commit));
            dataset.set_state(&snapshot, "committed")?;
            ui::emit_with(|| Event::Done {
                stage: Stage::Commit,
                detail: "restore point kept until the next transaction".into(),
            });
            Ok(())
        });
        if let Err(err) = result {
            ui::emit_with(|| {
                let (headline, detail) = ui::summarize(&err);
                Event::Fail {
                    stage: Some(stage.get()),
                    headline,
                    detail,
                    log: None,
                }
            });
            drop(self.vdb_lock.take());
            ui::rolling_back(true);
            ui::emit_with(|| {
                Event::Rollback(Rollback::Started {
                    snapshot: snapshot_label.clone(),
                })
            });
            let restored = dataset
                .recheck()
                .with_context(|| {
                    format!(
                        "transaction failed ({err:#}); mount identity changed, rollback pending"
                    )
                })
                .and_then(|()| {
                    dataset.recover().with_context(|| {
                        format!("transaction failed ({err:#}); rollback still pending")
                    })
                });
            ui::rolling_back(false);
            match &restored {
                Ok(()) => ui::emit(Event::Rollback(Rollback::Restored)),
                Err(error) => ui::emit_with(|| {
                    Event::Rollback(Rollback::Failed {
                        reason: ui::summarize(error).0,
                    })
                }),
            }
            restored?;
            return Err(err).context("Gentoo transaction failed");
        }
        // A previous committed restore point has been superseded. An external
        // hold or clone may retain it without invalidating today's commit.
        for (name, state) in previous_snapshots {
            if name.starts_with(&format!("{}@{PREFIX}", dataset.name))
                && (state == "committed" || state == "recovered")
                && let Err(err) = zfs(&["destroy", &name])
            {
                ui::notice(format!("Keeping {name}: {err:#}"));
            }
        }
        Ok(())
    }
}

pub fn recover(root: &Path) -> Result<()> {
    let dataset = Dataset::inspect(root)?;
    drop(dataset.exclusive()?);
    Ok(())
}

pub fn access(
    root: &Path,
    exclusive: bool,
    user_session: bool,
    command: &[OsString],
) -> Result<()> {
    let (program, arguments) = command.split_first().context("missing access command")?;
    let dataset = Dataset::inspect(root)?;
    let mut gate = if exclusive {
        dataset.exclusive()?
    } else {
        dataset.shared()?
    };
    if user_session {
        ensure!(
            !exclusive && rustix::process::geteuid().is_root() && root == Path::new(APP_ROOT),
            "invalid user account admission"
        );
        let account_exists = || -> Result<bool> {
            let status = Command::new(ENTER).arg("--account-exists").status()?;
            match status.code() {
                Some(0) => Ok(true),
                Some(1) => Ok(false),
                _ => bail!("cannot inspect Gentoo user account"),
            }
        };
        if !account_exists()? {
            drop(gate);
            gate = dataset.exclusive()?;
            ensure!(
                Command::new(ENTER)
                    .arg("--ensure-account")
                    .status()?
                    .success(),
                "cannot initialize Gentoo account"
            );
            drop(gate);
            gate = dataset.shared()?;
            ensure!(
                account_exists()?,
                "account changed during application admission; retry"
            );
        }
    }
    // Wait for background descendants as well. Neither a chroot-escape-capable
    // directory fd nor the flock description is inherited by an application.
    rustix::process::set_child_subreaper(Some(rustix::process::Pid::INIT))?;
    let supervisor_pid = rustix::process::getpid();
    let mut child = Command::new(OsStr::new(program));
    child.args(arguments);
    // A dying supervisor must not start a fresh chroot after the exclusive
    // side has inspected /proc. Linux clears this setting on credential drops;
    // by that stage the user command has already switched its filesystem root.
    // SAFETY: the post-fork closure only performs prctl/getppid syscalls.
    unsafe {
        child.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;
            if rustix::process::getppid() != Some(supervisor_pid) {
                return Err(Errno::SRCH.into());
            }
            Ok(())
        });
    }
    let status = child.status()?;
    loop {
        match rustix::process::wait(rustix::process::WaitOptions::empty()) {
            Ok(_) | Err(Errno::INTR) => continue,
            Err(Errno::CHILD) => break,
            Err(error) => return Err(anyhow!(error)),
        }
    }
    drop(gate);
    std::process::exit(
        status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)),
    );
}
