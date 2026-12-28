//! The RediOS look: a red accent, plain text, dim for everything secondary, and green only
//! for things that succeeded. Colour is the terminal's own palette (bright red, like
//! redinit's console), so a theme can retune it.
use super::caps::{Caps, Glyphs};

pub struct Paint {
    color: bool,
    attrs: bool,
}

const RESET: &str = "\x1b[0m";

impl Paint {
    pub fn new(caps: &Caps) -> Self {
        Self {
            color: caps.color,
            attrs: caps.attrs,
        }
    }

    fn wrap(&self, on: &str, text: &str) -> String {
        if text.is_empty() || on.is_empty() {
            text.to_owned()
        } else {
            format!("{on}{text}{RESET}")
        }
    }

    fn pick(&self, color: &'static str, attrs: &'static str) -> &'static str {
        if self.color {
            color
        } else if self.attrs {
            attrs
        } else {
            ""
        }
    }

    /// The brand accent: bold bright red, or just bold without colour.
    pub fn accent(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[1;91m", "\x1b[1m"), t)
    }
    pub fn red(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[91m", "\x1b[1m"), t)
    }
    /// Success. Without colour the glyph alone says it.
    pub fn ok(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[32m", ""), t)
    }
    pub fn bold(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[1m", "\x1b[1m"), t)
    }
    pub fn dim(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[2m", "\x1b[2m"), t)
    }
    /// The unfilled part of a bar.
    pub fn track(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[90m", "\x1b[2m"), t)
    }
    /// A label that must not be missed: white on red, or reverse video without colour.
    pub fn tag(&self, t: &str) -> String {
        self.wrap(self.pick("\x1b[1;97;41m", "\x1b[7m"), t)
    }
}

pub struct Set {
    pub gutter: &'static str,
    pub done: &'static str,
    pub active: &'static str,
    pub pending: &'static str,
    pub failed: &'static str,
    pub rollback: &'static str,
    pub dot: &'static str,
    pub ellipsis: &'static str,
    pub bar_full: &'static str,
    pub bar_empty: &'static str,
    pub spinner: &'static [&'static str],
}

const UNICODE: Set = Set {
    gutter: "┃",
    done: "✔",
    active: "▶",
    pending: "○",
    failed: "✘",
    rollback: "↺",
    dot: "·",
    ellipsis: "…",
    bar_full: "█",
    bar_empty: "░",
    spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
};

// The Linux console's font: only glyphs from CP437, which is what redinit's logo uses too.
const VT: Set = Set {
    gutter: "║",
    done: "√",
    active: "►",
    pending: "○",
    failed: "×",
    rollback: "◄",
    dot: "·",
    ellipsis: "...",
    bar_full: "█",
    bar_empty: "░",
    spinner: &["|", "/", "-", "\\"],
};

const ASCII: Set = Set {
    gutter: "|",
    done: "+",
    active: ">",
    pending: "-",
    failed: "x",
    rollback: "<",
    dot: "-",
    ellipsis: "...",
    bar_full: "#",
    bar_empty: ".",
    spinner: &["|", "/", "-", "\\"],
};

pub fn glyphs(g: Glyphs) -> &'static Set {
    match g {
        Glyphs::Unicode => &UNICODE,
        Glyphs::Vt => &VT,
        Glyphs::Ascii => &ASCII,
    }
}
