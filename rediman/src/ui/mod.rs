//! Transaction events go to one renderer thread. Only interactive prompts
//! wait for it to release the terminal. The plain renderer also serves scripts
//! and the installer, so its status words are part of the CLI contract.

pub mod caps;
pub mod demo;
pub mod event;
mod frame;
mod model;
mod plain;
pub mod style;
mod term;

use std::{
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, Sender},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use anyhow::Result;

pub use caps::{Caps, Mode, Request};
pub use event::{Event, Operation, Rollback, Stage};

enum Message {
    Event(Event),
    Pause {
        ready: Sender<()>,
        resume: mpsc::Receiver<()>,
    },
}

/// The engine's handle. Cheap to clone; every method is infallible.
#[derive(Clone)]
pub struct Reporter(Option<Sender<Message>>);

impl Reporter {
    pub fn emit(&self, event: Event) {
        if let Some(tx) = &self.0 {
            let _ = tx.send(Message::Event(event));
        }
    }
}

pub struct Ui {
    reporter: Reporter,
    thread: Option<JoinHandle<()>>,
}

impl Ui {
    /// `time_scale` stretches the clock the renderer shows: 1.0 for a real run.
    pub fn start(caps: Caps, time_scale: f64) -> Self {
        let (tx, rx) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("rediman-ui".into())
            .spawn(move || render(&rx, caps, time_scale))
            .ok();
        Self {
            reporter: Reporter(thread.is_some().then_some(tx)),
            thread,
        }
    }

    pub fn reporter(&self) -> Reporter {
        self.reporter.clone()
    }

    /// Draw the final frame, restore the terminal and stop the renderer.
    pub fn finish(mut self) {
        self.reporter.emit(Event::Close);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---- the engine's entry points ------------------------------------------------------
//
// One transaction runs per process, so the interface is process-wide and the engine's
// signatures do not change. Event delivery never waits for rendering. Only an
// explicit interactive prompt takes synchronous ownership of the terminal.

static SINK: Mutex<Option<Sender<Message>>> = Mutex::new(None);
static UI: Mutex<Option<Ui>> = Mutex::new(None);
static ACTIVE: AtomicBool = AtomicBool::new(false);
static REPORTED: AtomicBool = AtomicBool::new(false);
static ROLLING_BACK: AtomicBool = AtomicBool::new(false);

pub fn active() -> bool {
    ACTIVE.load(Ordering::Relaxed)
}

pub fn emit(event: Event) {
    if !active() {
        return;
    }
    if matches!(event, Event::Fail { .. }) {
        REPORTED.store(true, Ordering::Relaxed);
    }
    if let Ok(guard) = SINK.lock()
        && let Some(tx) = guard.as_ref()
    {
        let _ = tx.send(Message::Event(event));
    }
}

/// Like `emit`, building the event only if someone is listening.
pub fn emit_with(make: impl FnOnce() -> Event) {
    if active() {
        emit(make());
    }
}

/// Give an interactive prompt exclusive use of the terminal. Dropping the
/// resume sender on any return path releases the renderer.
pub fn with_terminal<T>(prompt: impl FnOnce() -> Result<T>) -> Result<T> {
    let tx = SINK.lock().ok().and_then(|sink| sink.clone());
    let Some(tx) = tx else { return prompt() };
    let (ready, wait) = mpsc::channel();
    let (_resume, resume) = mpsc::channel();
    tx.send(Message::Pause { ready, resume })
        .map_err(|_| anyhow::anyhow!("terminal renderer stopped"))?;
    wait.recv()?;
    prompt()
}

/// Start the interface for this command. Returns whether it is running.
pub fn start(request: Request, operation: Operation, target: &str) -> bool {
    if active() {
        return true;
    }
    let env = |k: &str| std::env::var(k).ok();
    let caps = caps::detect(request, &env, term::is_tty(), term::size());
    if caps.mode == Mode::Tty {
        term::restore_on_exit();
    }
    let ui = Ui::start(caps, 1.0);
    let Some(tx) = ui.reporter.0.clone() else {
        return false;
    };
    REPORTED.store(false, Ordering::Relaxed);
    ROLLING_BACK.store(false, Ordering::Relaxed);
    if let (Ok(mut sink), Ok(mut slot)) = (SINK.lock(), UI.lock()) {
        *sink = Some(tx);
        *slot = Some(ui);
    }
    ACTIVE.store(true, Ordering::Relaxed);
    emit(Event::Begin {
        operation,
        target: target.to_owned(),
        packages: 0,
    });
    true
}

/// Draw the last frame and give the terminal back. Safe to call twice.
pub fn finish() {
    ACTIVE.store(false, Ordering::Relaxed);
    let ui = UI.lock().ok().and_then(|mut slot| slot.take());
    if let Ok(mut sink) = SINK.lock() {
        *sink = None;
    }
    if let Some(ui) = ui {
        ui.finish();
    }
}

/// Run `body` under the interface. An error that nothing reported as a failed stage is
/// reported here, against the stage that was running.
pub fn guarded<T>(
    request: Request,
    operation: Operation,
    target: &str,
    body: impl FnOnce() -> Result<T>,
) -> Result<T> {
    start(request, operation, target);
    let result = body();
    if let Err(err) = &result {
        report_error(err);
    }
    finish();
    result
}

pub fn report_error(err: &anyhow::Error) {
    if active() && !REPORTED.load(Ordering::Relaxed) {
        let (headline, detail) = summarize(err);
        emit(Event::Fail {
            stage: None,
            headline,
            detail,
            log: None,
        });
    }
}

/// The root cause as the headline and the outermost context as a detail line, unless it
/// only repeats the start of the root cause. The full chain still goes to stderr.
pub fn summarize(err: &anyhow::Error) -> (String, Vec<String>) {
    let first = |s: String| s.lines().next().unwrap_or("").trim().to_owned();
    let root = first(err.root_cause().to_string());
    let mut detail = Vec::new();
    for cause in err.chain().take(err.chain().count().saturating_sub(1)) {
        let line = first(cause.to_string());
        if !line.is_empty()
            && !line.chars().take(24).eq(root.chars().take(24))
            && !detail.contains(&line)
            && detail.len() < 2
        {
            detail.push(line);
        }
    }
    (root, detail)
}

/// A message that would otherwise be printed in the middle of a redrawn block.
pub fn notice(message: String) {
    if active() {
        emit(Event::Warn(message));
    } else {
        eprintln!("{message}");
    }
}

/// While the engine is rolling its own transaction back it reports that itself.
pub fn rolling_back(on: bool) {
    ROLLING_BACK.store(on, Ordering::Relaxed);
}

/// A restore point was rolled back by a recovery.
pub fn recovered(snapshot: &str) {
    if !active() {
        eprintln!("Recovered {snapshot}");
    } else if !ROLLING_BACK.load(Ordering::Relaxed) {
        emit(Event::Warn(format!(
            "Recovered {snapshot} left by an interrupted transaction"
        )));
    }
}

enum Sink {
    Tty(term::Tty),
    Plain(plain::Plain),
}

fn render(rx: &mpsc::Receiver<Message>, caps: Caps, scale: f64) {
    use std::io::Write;
    let start = Instant::now();
    let now = || start.elapsed().mul_f64(scale);
    let mut state = model::State::default();
    let mut sink = match caps.mode {
        Mode::Tty => Sink::Tty(term::Tty::new(caps.sync)),
        Mode::Plain => Sink::Plain(plain::Plain::new()),
    };
    let draw = |sink: &mut Sink, state: &model::State, at: Duration| {
        if let (Sink::Tty(tty), true) = (sink, state.began.is_some()) {
            let mut caps = caps;
            if caps.follow
                && let Some((cols, rows)) = term::size()
            {
                caps.width = cols.clamp(40, 160);
                caps.rows = rows.max(8);
            }
            tty.draw(&frame::frame(state, &caps, at), caps.width);
        }
    };
    let mut last = Instant::now();
    let mut dirty = false;
    let mut closing = false;
    while !closing {
        let wait = if state.animating() {
            Duration::from_millis(80)
        } else {
            Duration::from_millis(500)
        };
        let first = match rx.recv_timeout(wait) {
            Ok(event) => Some(event),
            Err(RecvTimeoutError::Timeout) => None,
            Err(RecvTimeoutError::Disconnected) => break,
        };
        // Everything that has arrived is applied before the next draw.
        for event in first
            .into_iter()
            .chain(std::iter::from_fn(|| rx.try_recv().ok()))
        {
            let event = match event {
                Message::Event(event) => event,
                Message::Pause { ready, resume } => {
                    if let Sink::Tty(tty) = &mut sink {
                        tty.finish();
                        *tty = term::Tty::new(caps.sync);
                    }
                    let _ = ready.send(());
                    let _ = resume.recv();
                    dirty = true;
                    continue;
                }
            };
            if event == Event::Close {
                closing = true;
                break;
            }
            let at = now();
            state.apply(&event, at);
            if let Sink::Plain(plain) = &mut sink {
                let mut out = std::io::stdout().lock();
                for line in plain.on_event(&event, &state, at) {
                    let _ = writeln!(out, "{line}");
                }
                let _ = out.flush();
            }
            dirty = true;
        }
        if (dirty || state.animating()) && last.elapsed() >= Duration::from_millis(40) {
            draw(&mut sink, &state, now());
            last = Instant::now();
            dirty = false;
        }
    }
    draw(&mut sink, &state, now());
    if let Sink::Tty(tty) = &mut sink {
        tty.finish();
    }
}
