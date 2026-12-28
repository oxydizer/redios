//! What the package engine tells a user interface. The engine only ever *emits* these;
//! nothing here can influence a transaction.
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Install,
    Update,
    Remove,
}

impl Operation {
    pub fn word(self) -> &'static str {
        match self {
            Self::Install => "install",
            Self::Update => "update",
            Self::Remove => "remove",
        }
    }
}

/// The transaction, in the order it happens.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stage {
    Resolve,
    Verify,
    Snapshot,
    Install,
    Audit,
    Commit,
}

impl Stage {
    pub const ALL: [Stage; 6] = [
        Stage::Resolve,
        Stage::Verify,
        Stage::Snapshot,
        Stage::Install,
        Stage::Audit,
        Stage::Commit,
    ];

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Resolve => "resolve",
            Self::Verify => "verify",
            Self::Snapshot => "snapshot",
            Self::Install => "install",
            Self::Audit => "audit",
            Self::Commit => "commit",
        }
    }

    /// Title case, with the merge stage named for what the operation does.
    pub fn label(self, op: Operation) -> &'static str {
        match (self, op) {
            (Self::Resolve, _) => "Resolve",
            (Self::Verify, _) => "Verify",
            (Self::Snapshot, _) => "Snapshot",
            (Self::Install, Operation::Install) => "Install",
            (Self::Install, Operation::Update) => "Update",
            (Self::Install, Operation::Remove) => "Remove",
            (Self::Audit, _) => "Audit",
            (Self::Commit, _) => "Commit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rollback {
    /// `zfs rollback` of the pending snapshot has begun.
    Started {
        snapshot: String,
    },
    Restored,
    /// The root could not be restored and stays unavailable until `rediman recover`.
    Failed {
        reason: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Begin {
        operation: Operation,
        target: String,
        packages: usize,
    },
    Start(Stage),
    Progress {
        stage: Stage,
        done: usize,
        total: usize,
    },
    /// What the merge stage is working on right now.
    Current {
        package: String,
        phase: Option<String>,
        note: Option<String>,
    },
    /// A phase function ran. Counted, never listed.
    Hook,
    Done {
        stage: Stage,
        detail: String,
    },
    Warn(String),
    /// A line of the plan (what will be installed, replaced or removed). Plain output lists
    /// them; the terminal block shows only the stage summary.
    Plan(Vec<String>),
    /// What a stage is doing between progress ticks, shown in the footer.
    Note(String),
    Fail {
        /// The stage that failed; `None` lets the renderer take the one that was running.
        stage: Option<Stage>,
        headline: String,
        detail: Vec<String>,
        log: Option<String>,
    },
    Rollback(Rollback),
    Finish {
        summary: String,
    },
    /// Stop the renderer, whoever else still holds a handle.
    Close,
}

/// `1:02`, `12.3s`, `1:02:03`.
pub fn clock(d: Duration) -> String {
    let secs = d.as_secs();
    if secs < 60 {
        format!("{:.1}s", d.as_secs_f64())
    } else if secs < 3600 {
        format!("{}:{:02}", secs / 60, secs % 60)
    } else {
        format!("{}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
    }
}

/// Both renderers count an empty stage as complete. Widen before multiplying
/// so a byte counter near usize::MAX cannot wrap.
pub fn percent(done: usize, total: usize) -> u128 {
    (done as u128 * 100)
        .checked_div(total as u128)
        .unwrap_or(100)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_order_matches_row_indices() {
        for (index, stage) in Stage::ALL.into_iter().enumerate() {
            assert_eq!(stage.index(), index);
        }
    }

    #[test]
    fn percentages_cover_empty_and_large_stages() {
        assert_eq!(percent(0, 0), 100);
        assert_eq!(percent(1, 3), 33);
        assert_eq!(percent(usize::MAX, usize::MAX), 100);
    }
}
