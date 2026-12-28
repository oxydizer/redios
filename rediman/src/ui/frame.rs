//! State to lines: a pure function, so a frame can be drawn, dumped or compared without a
//! terminal. Every line is built from measured pieces and never exceeds the width.
use std::time::Duration;

use super::{
    caps::Caps,
    event::{Stage, clock, percent},
    model::{RollbackView, State, Status},
    style::{self, Paint, Set},
};

const LABEL: usize = 10;
const TIME: usize = 7;

struct Line {
    text: String,
    width: usize,
}

impl Line {
    fn new() -> Self {
        Self {
            text: String::new(),
            width: 0,
        }
    }
    /// Append `painted`, which shows as `visible` cells.
    fn put(&mut self, painted: String, visible: usize) -> &mut Self {
        self.text.push_str(&painted);
        self.width += visible;
        self
    }
    fn pad_to(&mut self, width: usize) -> &mut Self {
        if self.width < width {
            self.text.push_str(&" ".repeat(width - self.width));
            self.width = width;
        }
        self
    }
}

fn cells(s: &str) -> usize {
    s.chars().count()
}

/// Shorten to `width` cells with an ellipsis.
fn fit(s: &str, width: usize, ellipsis: &str) -> String {
    if cells(s) <= width {
        return s.to_owned();
    }
    let keep = width.saturating_sub(cells(ellipsis));
    let mut out: String = s.chars().take(keep).collect();
    if width >= cells(ellipsis) {
        out.push_str(ellipsis);
    }
    out
}

/// Keep the end of `s`, which is the informative part of a path.
fn fit_tail(s: &str, width: usize, ellipsis: &str) -> String {
    let n = cells(s);
    if n <= width {
        return s.to_owned();
    }
    let keep = width.saturating_sub(cells(ellipsis));
    let tail: String = s.chars().skip(n - keep).collect();
    format!("{ellipsis}{tail}")
}

/// Break on spaces into at most `max` lines, cutting a word that is wider than a line and
/// ending the last line with an ellipsis if text is left over.
fn wrap(s: &str, width: usize, max: usize, ellipsis: &str) -> Vec<String> {
    let width = width.max(8);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    for word in s.split_whitespace() {
        let mut word = word;
        loop {
            let room = width.saturating_sub(cells(&line) + usize::from(!line.is_empty()));
            if cells(word) <= room {
                if !line.is_empty() {
                    line.push(' ');
                }
                line.push_str(word);
                break;
            }
            if line.is_empty() {
                // Longer than a whole line: cut it.
                let cut: String = word.chars().take(width).collect();
                lines.push(cut.clone());
                word = &word[cut.len()..];
                if word.is_empty() {
                    break;
                }
            } else {
                lines.push(std::mem::take(&mut line));
            }
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    if lines.len() > max {
        lines.truncate(max);
        let last = lines.pop().unwrap_or_default();
        lines.push(fit(&format!("{last} {ellipsis}"), width, ellipsis));
    }
    lines
}

/// `████████████░░░░░░░░`: whole cells, the filled part in the accent and the rest dim.
fn bar(fraction: f64, width: usize, p: &Paint, g: &Set) -> String {
    let full = ((fraction.clamp(0.0, 1.0) * width as f64).round() as usize).min(width);
    format!(
        "{}{}",
        p.accent(&g.bar_full.repeat(full)),
        p.track(&g.bar_empty.repeat(width - full))
    )
}

fn digits(n: usize) -> usize {
    n.max(1).to_string().len()
}

pub fn frame(s: &State, caps: &Caps, now: Duration) -> Vec<String> {
    let p = Paint::new(caps);
    let g = style::glyphs(caps.glyphs);
    let width = caps.width.saturating_sub(1);
    let inner = width.saturating_sub(2);
    let gutter = format!("{} ", p.accent(g.gutter));
    let mut lines: Vec<String> = Vec::new();
    let emit =
        |lines: &mut Vec<String>, l: Line| lines.push(format!("{gutter}{}", l.text.trim_end()));
    let blank = |lines: &mut Vec<String>| lines.push(gutter.trim_end().to_owned());

    // Title and target.
    let mut l = Line::new();
    l.put(p.accent("rediman"), 7);
    let version = concat!(" ", env!("CARGO_PKG_VERSION"));
    l.put(p.dim(version), cells(version));
    let op = s.operation.word();
    l.put(format!(" {} {}", p.dim(g.dot), p.bold(op)), 3 + cells(op));
    if !s.target.is_empty() {
        let room = inner.saturating_sub(l.width + 2);
        let target = fit(&s.target, room, g.ellipsis);
        let gap = inner.saturating_sub(l.width + cells(&target));
        l.put(" ".repeat(gap), gap);
        l.put(p.dim(&target), cells(&target));
    }
    emit(&mut lines, l);
    blank(&mut lines);

    let spin = g.spinner[(now.as_millis() / 90) as usize % g.spinner.len()];
    for stage in Stage::ALL {
        let row = &s.rows[stage.index()];
        let mut l = Line::new();
        let (mark, label_style): (String, fn(&Paint, &str) -> String) = match row.status {
            Status::Pending => (p.dim(g.pending), |p, t| p.dim(t)),
            Status::Active if row.progress.is_some() => (p.accent(g.active), |p, t| p.bold(t)),
            Status::Active => (p.accent(spin), |p, t| p.bold(t)),
            Status::Done => (p.ok(g.done), |_, t| t.to_owned()),
            Status::Failed => (p.red(g.failed), |p, t| p.bold(t)),
        };
        let mark_w = 1;
        l.put(mark, mark_w);
        l.put(" ".to_owned(), 1);
        let label = stage.label(s.operation);
        l.put(label_style(&p, label), cells(label));
        l.pad_to(2 + LABEL);

        let body_w = inner.saturating_sub(2 + LABEL + TIME + 1);
        match row.status {
            Status::Pending => {}
            Status::Done => {
                let d = fit(&row.detail, body_w, g.ellipsis);
                l.put(p.dim(&d), cells(&d));
            }
            Status::Active => {
                if let Some((done, total)) = row.progress {
                    let w = digits(total);
                    let counts = format!("{done:>w$}/{total}");
                    let pct = percent(done, total);
                    let tail = format!("{counts}  {pct:>3}%");
                    let bar_w = body_w.saturating_sub(cells(&tail) + 2).min(30);
                    if bar_w >= 6 {
                        let fraction = if total == 0 {
                            1.0
                        } else {
                            done as f64 / total as f64
                        };
                        l.put(bar(fraction, bar_w, &p, g), bar_w);
                        l.put("  ".to_owned(), 2);
                    }
                    let t = fit(
                        &tail,
                        body_w.saturating_sub(l.width.saturating_sub(2 + LABEL)),
                        g.ellipsis,
                    );
                    l.put(p.bold(&t), cells(&t));
                } else {
                    l.put(p.dim(g.ellipsis), cells(g.ellipsis));
                }
            }
            Status::Failed => {
                l.put(p.tag(" FAILED "), 8);
                if let Some((done, total)) = row.progress {
                    let at = format!("  at {done}/{total}");
                    l.put(p.dim(&at), cells(&at));
                }
            }
        }
        let time = match row.status {
            Status::Pending => String::new(),
            Status::Active => clock(now.saturating_sub(row.started)),
            Status::Done | Status::Failed => clock(row.ended.saturating_sub(row.started)),
        };
        if !time.is_empty() {
            let gap = (2 + LABEL + body_w + 1 + TIME).saturating_sub(l.width + cells(&time));
            l.put(" ".repeat(gap), gap);
            l.put(p.dim(&time), cells(&time));
        }
        emit(&mut lines, l);

        // What the merge is doing, directly under its row.
        if stage == Stage::Install {
            let mut l = Line::new();
            l.put(" ".repeat(2 + LABEL), 2 + LABEL);
            let busy = matches!(row.status, Status::Active | Status::Failed);
            if let (true, Some(c)) = (busy, &s.current) {
                let room = inner.saturating_sub(2 + LABEL);
                let pkg = fit(&c.package, room, g.ellipsis);
                l.put(p.bold(&pkg), cells(&pkg));
                let mut left = room.saturating_sub(cells(&pkg));
                if let Some(phase) = &c.phase
                    && left > cells(phase) + 3
                {
                    l.put(
                        format!(" {} {}", p.dim(g.dot), p.accent(phase)),
                        3 + cells(phase),
                    );
                    left -= 3 + cells(phase);
                }
                if let Some(note) = &c.note
                    && left > 4
                {
                    let n = fit(note, left - 1, g.ellipsis);
                    l.put(format!(" {}", p.dim(&n)), 1 + cells(&n));
                }
                emit(&mut lines, l);
            } else {
                blank(&mut lines);
            }
        }
    }
    blank(&mut lines);

    // The footer: progress summary, success, or failure with the rollback.
    let elapsed = clock(s.elapsed(now));
    if let Some(f) = &s.failure {
        for (i, text) in wrap(&f.headline, inner.saturating_sub(2), 2, g.ellipsis)
            .iter()
            .enumerate()
        {
            let mut l = Line::new();
            if i == 0 {
                l.put(p.red(g.failed), 1);
                l.put(" ".to_owned(), 1);
            } else {
                l.put("  ".to_owned(), 2);
            }
            l.put(p.bold(text), cells(text));
            emit(&mut lines, l);
        }
        for d in f.detail.iter().take(2) {
            let mut l = Line::new();
            l.put("  ".to_owned(), 2);
            let t = fit(d, inner.saturating_sub(2), g.ellipsis);
            l.put(p.dim(&t), cells(&t));
            emit(&mut lines, l);
        }
        let mut l = Line::new();
        match (&s.rollback, f.stage <= Stage::Snapshot) {
            (_, true) => {
                l.put(p.ok(g.done), 1);
                let t = " Nothing was changed: no snapshot had been taken yet";
                let t = fit(t, inner.saturating_sub(1), g.ellipsis);
                l.put(p.bold(&t), cells(&t));
            }
            (Some(RollbackView::Running { snapshot }), _) => {
                l.put(p.accent(spin), 1);
                let t = format!(" Rolling back to {snapshot}");
                let t = fit_tail(&t, inner.saturating_sub(1), g.ellipsis);
                l.put(p.bold(&t), cells(&t));
            }
            (Some(RollbackView::Restored { took }), _) => {
                l.put(p.ok(g.done), 1);
                l.put(p.bold(" Rolled back"), 12);
                let t = format!(
                    " {} the root is as it was; nothing changed ({})",
                    g.dot,
                    clock(*took)
                );
                let t = fit(&t, inner.saturating_sub(13), g.ellipsis);
                l.put(p.dim(&t), cells(&t));
            }
            (Some(RollbackView::Failed { .. }), _) => {
                l.put(p.red(g.failed), 1);
                l.put(" ".to_owned(), 1);
                l.put(p.tag(" ROLLBACK FAILED "), 17);
                let t = " the root stays unavailable";
                l.put(p.red(t), cells(t));
            }
            (None, _) => {
                l.put(p.dim(g.rollback), 1);
                let t = " Waiting for rollback status";
                l.put(p.dim(t), cells(t));
            }
        }
        emit(&mut lines, l);
        if let Some(RollbackView::Failed { reason }) = &s.rollback {
            for text in wrap(reason, inner.saturating_sub(2), 2, g.ellipsis) {
                let mut l = Line::new();
                l.put("  ".to_owned(), 2);
                l.put(p.red(&text), cells(&text));
                emit(&mut lines, l);
            }
            let mut l = Line::new();
            let t = "  Run `rediman recover` once the cause is cleared";
            l.put(p.dim(t), cells(t));
            emit(&mut lines, l);
        }
        if let Some(log) = &f.log {
            let mut l = Line::new();
            let path = fit_tail(log, inner.saturating_sub(6), g.ellipsis);
            l.put(p.dim("  log "), 6);
            l.put(p.dim(&path), cells(&path));
            emit(&mut lines, l);
        }
    } else if let Some(summary) = &s.summary {
        let mut l = Line::new();
        l.put(p.ok(g.done), 1);
        l.put(" ".to_owned(), 1);
        let t = fit(summary, inner.saturating_sub(2), g.ellipsis);
        l.put(p.bold(&t), cells(&t));
        emit(&mut lines, l);
    } else {
        let mut parts = vec![format!("elapsed {elapsed}")];
        if let Some(note) = &s.note {
            parts.push(note.clone());
        }
        let install = &s.rows[Stage::Install.index()];
        if let Some((done, total)) = install.progress {
            parts.push(format!("{done}/{total} packages"));
            if done >= 2 && done < total && install.status == Status::Active {
                let per = now.saturating_sub(install.started).as_secs_f64() / done as f64;
                let eta = Duration::from_secs_f64(per * (total - done) as f64);
                parts.push(format!("ETA {}", clock(eta)));
            }
        } else if s.packages > 0 {
            parts.push(format!("{} packages", s.packages));
        }
        if s.hooks > 0 {
            parts.push(format!("{} hooks", s.hooks));
        }
        let sep = format!(" {} ", g.dot);
        let t = fit(&parts.join(&sep), inner, g.ellipsis);
        let mut l = Line::new();
        l.put(p.dim(&t), cells(&t));
        emit(&mut lines, l);
    }
    // The most recent warnings, as text: a count alone hides what the user may need to act on.
    let skip = s.warnings.len().saturating_sub(3);
    for w in s.warnings.iter().skip(skip) {
        let mut l = Line::new();
        l.put(p.accent("!"), 1);
        l.put(" ".to_owned(), 1);
        let t = fit(w, inner.saturating_sub(2), g.ellipsis);
        l.put(p.dim(&t), cells(&t));
        emit(&mut lines, l);
    }
    fit_rows(lines, caps.rows.saturating_sub(1), gutter.trim_end())
}

/// A frame taller than the terminal cannot be redrawn in place. Drop the spacer lines
/// first, then the least important details.
fn fit_rows(mut lines: Vec<String>, rows: usize, blank: &str) -> Vec<String> {
    while lines.len() > rows {
        if let Some(i) = lines.iter().rposition(|l| l == blank) {
            lines.remove(i);
        } else {
            lines.pop();
        }
    }
    lines
}
