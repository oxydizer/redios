//! Writing a frame in place. One `write` per redraw, no full-screen clears, and the cursor
//! and line wrap are restored however the process ends.
use std::io::{IsTerminal, Write, stdout};

/// Show the cursor and turn line wrap back on.
pub const RESTORE: &str = "\x1b[?25h\x1b[?7h";

pub fn is_tty() -> bool {
    stdout().is_terminal()
}

/// Columns and rows of the output terminal.
pub fn size() -> Option<(usize, usize)> {
    // SAFETY: TIOCGWINSZ fills a plain struct we own.
    let ws = unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) != 0 {
            return None;
        }
        ws
    };
    (ws.ws_col > 0 && ws.ws_row > 0).then_some((ws.ws_col as usize, ws.ws_row as usize))
}

pub struct Tty {
    lines: usize,
    width: usize,
    hidden: bool,
    sync: bool,
    dead: bool,
}

impl Tty {
    pub fn new(sync: bool) -> Self {
        Self {
            lines: 0,
            width: 0,
            hidden: false,
            sync,
            dead: false,
        }
    }

    /// Replace the previous frame with `lines`.
    pub fn draw(&mut self, lines: &[String], width: usize) {
        if self.dead {
            return;
        }
        let mut buf = String::with_capacity(lines.iter().map(|l| l.len() + 8).sum::<usize>() + 64);
        if self.sync {
            buf.push_str("\x1b[?2026h");
        }
        if !self.hidden {
            // Hide the cursor and stop a too-long line from wrapping and breaking the redraw.
            buf.push_str("\x1b[?25l\x1b[?7l");
            self.hidden = true;
        }
        if self.lines > 0 {
            buf.push_str(&format!("\x1b[{}A\r", self.lines));
            if width != self.width {
                // The terminal was resized: wipe what may have been reflowed.
                buf.push_str("\x1b[J");
            }
        }
        for line in lines {
            buf.push_str("\x1b[2K");
            buf.push_str(line);
            buf.push_str("\x1b[0m\n");
        }
        // Whatever is left of a taller previous frame.
        buf.push_str("\x1b[J");
        if self.sync {
            buf.push_str("\x1b[?2026l");
        }
        let mut out = stdout().lock();
        if out
            .write_all(buf.as_bytes())
            .and_then(|()| out.flush())
            .is_err()
        {
            // The terminal went away. Stop drawing; the transaction does not care.
            self.dead = true;
        }
        self.lines = lines.len();
        self.width = width;
    }

    pub fn finish(&mut self) {
        if self.hidden {
            let mut out = stdout().lock();
            let _ = out.write_all(RESTORE.as_bytes());
            let _ = out.flush();
            self.hidden = false;
        }
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        self.finish();
    }
}

extern "C" fn restore_and_die(sig: libc::c_int) {
    // SAFETY: write, signal and raise are async-signal-safe.
    unsafe {
        libc::write(libc::STDOUT_FILENO, RESTORE.as_ptr().cast(), RESTORE.len());
        libc::signal(sig, libc::SIG_DFL);
        libc::raise(sig);
    }
}

/// Put the cursor back if the process is interrupted or panics while a frame is up. This
/// does not change what the signal does: it still ends the process, as before.
pub fn restore_on_exit() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = stdout().write_all(RESTORE.as_bytes());
        previous(info);
    }));
    for sig in [libc::SIGINT, libc::SIGTERM, libc::SIGHUP] {
        // SAFETY: installing a handler that only calls async-signal-safe functions.
        unsafe {
            libc::signal(
                sig,
                restore_and_die as extern "C" fn(libc::c_int) as libc::sighandler_t,
            );
        }
    }
}
