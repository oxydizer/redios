//! The same events as lines of text with no escape sequences: for scripts, logs and the
//! installer worker. Stable words (`done`, `FAILED`, `rollback done`) so a caller can grep.
use std::time::Duration;

use super::{
    event::{Event, Rollback, Stage, clock, percent},
    model::State,
};

pub struct Plain {
    decile: [Option<u128>; Stage::ALL.len()],
    closed: bool,
}

impl Plain {
    pub fn new() -> Self {
        Self {
            decile: [None; Stage::ALL.len()],
            closed: false,
        }
    }

    fn stamp(s: &State, now: Duration) -> String {
        format!("[{:>6.1}s]", s.elapsed(now).as_secs_f64())
    }

    /// Lines for `event`, which `s` has already absorbed.
    pub fn on_event(&mut self, event: &Event, s: &State, now: Duration) -> Vec<String> {
        let stamp = || Self::stamp(s, now);
        let mut out = Vec::new();
        match event {
            Event::Begin {
                operation,
                target,
                packages,
            } => {
                let n = match packages {
                    0 => String::new(),
                    1 => " (1 package)".to_owned(),
                    n => format!(" ({n} packages)"),
                };
                out.push(format!("rediman: {} {target}{n}", operation.word()));
            }
            Event::Start(stage) => out.push(format!("{} {:<8} start", stamp(), stage.key())),
            Event::Progress { stage, done, total } => {
                let pct = percent(*done, *total);
                let previous = &mut self.decile[stage.index()];
                let decile = pct / 10;
                if *previous == Some(decile) && done != total {
                    return out;
                }
                *previous = Some(decile);
                let mut line = format!("{} {:<8} {done}/{total} {pct}%", stamp(), stage.key());
                if *stage == Stage::Install
                    && let Some(c) = &s.current
                {
                    line.push_str(&format!("  {}", c.package));
                }
                out.push(line);
            }
            Event::Done { stage, detail } => {
                out.push(format!("{} {:<8} done   {detail}", stamp(), stage.key()));
            }
            Event::Warn(message) => out.push(format!("{} warning  {message}", stamp())),
            Event::Plan(lines) => {
                let timestamp = stamp();
                out.extend(lines.iter().map(|l| format!("{timestamp} plan     {l}")))
            }
            Event::Fail {
                headline,
                detail,
                log,
                ..
            } => {
                let failed = s.failure.as_ref().map_or(Stage::Resolve, |f| f.stage);
                out.push(format!("{} {:<8} FAILED {headline}", stamp(), failed.key()));
                out.extend(detail.iter().map(|d| format!("{:11}{d}", "")));
                if let Some(log) = log {
                    out.push(format!("{:11}log {log}", ""));
                }
                if failed <= Stage::Snapshot {
                    out.push(format!(
                        "{} rollback not needed; nothing was changed",
                        stamp()
                    ));
                }
            }
            Event::Rollback(Rollback::Started { snapshot }) => {
                out.push(format!("{} rollback start  {snapshot}", stamp()));
            }
            Event::Rollback(Rollback::Restored) => {
                out.push(format!(
                    "{} rollback done   the root is as it was; nothing changed",
                    stamp()
                ));
            }
            Event::Rollback(Rollback::Failed { reason }) => {
                out.push(format!("{} rollback FAILED {reason}", stamp()));
                out.push(format!(
                    "{:11}the root stays unavailable; run rediman recover",
                    ""
                ));
            }
            Event::Finish { summary } => out.push(format!("rediman: {summary}")),
            Event::Hook | Event::Current { .. } | Event::Note(_) | Event::Close => {}
        }
        if !self.closed && s.failure.is_some() && s.ended.is_some() {
            self.closed = true;
            out.push(format!("rediman: failed after {}", clock(s.elapsed(now))));
        }
        out
    }
}
