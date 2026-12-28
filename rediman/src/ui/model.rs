//! The renderer's picture of a transaction, rebuilt from events alone.
use std::time::Duration;

use super::event::{Event, Operation, Rollback, Stage};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Status {
    #[default]
    Pending,
    Active,
    Done,
    Failed,
}

#[derive(Clone, Debug, Default)]
pub struct Row {
    pub status: Status,
    pub started: Duration,
    pub ended: Duration,
    pub detail: String,
    pub progress: Option<(usize, usize)>,
}

#[derive(Clone, Debug)]
pub struct Current {
    pub package: String,
    pub phase: Option<String>,
    pub note: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Failure {
    pub stage: Stage,
    pub headline: String,
    pub detail: Vec<String>,
    pub log: Option<String>,
}

#[derive(Clone, Debug)]
pub enum RollbackView {
    Running { snapshot: String },
    Restored { took: Duration },
    Failed { reason: String },
}

#[derive(Clone, Debug)]
pub struct State {
    pub operation: Operation,
    pub target: String,
    pub packages: usize,
    pub began: Option<Duration>,
    pub rows: [Row; Stage::ALL.len()],
    pub current: Option<Current>,
    pub hooks: usize,
    pub warnings: Vec<String>,
    pub note: Option<String>,
    pub failure: Option<Failure>,
    pub rollback: Option<RollbackView>,
    rollback_began: Duration,
    pub summary: Option<String>,
    /// When the run stopped: the commit, or the end of the rollback.
    pub ended: Option<Duration>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            operation: Operation::Install,
            target: String::new(),
            packages: 0,
            began: None,
            rows: Default::default(),
            current: None,
            hooks: 0,
            warnings: Vec::new(),
            note: None,
            failure: None,
            rollback: None,
            rollback_began: Duration::ZERO,
            summary: None,
            ended: None,
        }
    }
}

impl State {
    pub fn apply(&mut self, event: &Event, now: Duration) {
        match event {
            Event::Begin {
                operation,
                target,
                packages,
            } => {
                *self = Self {
                    operation: *operation,
                    target: target.clone(),
                    packages: *packages,
                    began: Some(now),
                    ..Self::default()
                };
            }
            Event::Start(stage) => {
                self.note = None;
                let row = &mut self.rows[stage.index()];
                row.status = Status::Active;
                row.started = now;
            }
            Event::Progress { stage, done, total } => {
                self.rows[stage.index()].progress = Some((*done, *total));
            }
            Event::Current {
                package,
                phase,
                note,
            } => {
                self.current = Some(Current {
                    package: package.clone(),
                    phase: phase.clone(),
                    note: note.clone(),
                });
            }
            Event::Hook => self.hooks += 1,
            Event::Done { stage, detail } => {
                self.note = None;
                let row = &mut self.rows[stage.index()];
                row.status = Status::Done;
                row.ended = now;
                row.detail = detail.clone();
                if *stage == Stage::Install {
                    self.current = None;
                }
            }
            Event::Warn(message) => self.warnings.push(message.clone()),
            Event::Note(text) => self.note = Some(text.clone()),
            Event::Plan(_) => {}
            Event::Fail {
                stage,
                headline,
                detail,
                log,
            } => {
                // An error that names no stage happened in the one that was running.
                let stage = stage
                    .or_else(|| {
                        Stage::ALL
                            .into_iter()
                            .find(|s| self.rows[s.index()].status == Status::Active)
                    })
                    .unwrap_or(Stage::Resolve);
                let row = &mut self.rows[stage.index()];
                row.status = Status::Failed;
                row.ended = now;
                self.note = None;
                self.failure = Some(Failure {
                    stage,
                    headline: headline.clone(),
                    detail: detail.clone(),
                    log: log.clone(),
                });
                if stage <= Stage::Snapshot {
                    // Nothing was written yet, so there is nothing to roll back.
                    self.ended = Some(now);
                }
            }
            Event::Rollback(r) => match r {
                Rollback::Started { snapshot } => {
                    self.rollback_began = now;
                    self.rollback = Some(RollbackView::Running {
                        snapshot: snapshot.clone(),
                    });
                }
                Rollback::Restored => {
                    self.rollback = Some(RollbackView::Restored {
                        took: now.saturating_sub(self.rollback_began),
                    });
                    self.ended = Some(now);
                }
                Rollback::Failed { reason } => {
                    self.rollback = Some(RollbackView::Failed {
                        reason: reason.clone(),
                    });
                    self.ended = Some(now);
                }
            },
            Event::Finish { summary } => {
                self.summary = Some(summary.clone());
                self.ended = Some(now);
            }
            Event::Close => {}
        }
    }

    /// Whether anything on screen moves by itself (a spinner, a clock).
    pub fn animating(&self) -> bool {
        self.began.is_some()
            && self.ended.is_none()
            && (self.rows.iter().any(|r| r.status == Status::Active)
                || matches!(self.rollback, Some(RollbackView::Running { .. }))
                || self.failure.is_some())
    }

    pub fn elapsed(&self, now: Duration) -> Duration {
        let began = self.began.unwrap_or(now);
        self.ended.unwrap_or(now).saturating_sub(began)
    }
}
