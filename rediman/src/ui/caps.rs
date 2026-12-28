//! What the terminal can show, decided once from the environment. Detection is a pure
//! function of its inputs so the same logic serves the real terminal and the previews.
use clap::ValueEnum;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum UiChoice {
    Auto,
    Tty,
    Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum ColorChoice {
    Auto,
    Always,
    Never,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum GlyphChoice {
    Auto,
    Unicode,
    /// What the Linux virtual console's font reliably has (CP437-safe).
    Vt,
    Ascii,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// A redrawn block on a terminal.
    Tty,
    /// One line per event, no escape sequences: scripts, logs, the installer.
    Plain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Glyphs {
    Unicode,
    Vt,
    Ascii,
}

#[derive(Clone, Copy, Debug)]
pub struct Request {
    pub ui: UiChoice,
    pub color: ColorChoice,
    pub glyphs: GlyphChoice,
    pub width: Option<usize>,
}

impl Default for Request {
    fn default() -> Self {
        Self {
            ui: UiChoice::Auto,
            color: ColorChoice::Auto,
            glyphs: GlyphChoice::Auto,
            width: None,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Caps {
    pub mode: Mode,
    /// Colours may be used. Off for NO_COLOR, dumb terminals and `--color never`.
    pub color: bool,
    /// Bold, dim and reverse video may be used.
    pub attrs: bool,
    pub glyphs: Glyphs,
    pub width: usize,
    pub rows: usize,
    /// The size is asked of the terminal again at every redraw, so a resize is followed.
    pub follow: bool,
    /// Synchronized-update brackets (DEC 2026) keep a redraw from tearing; terminals that
    /// do not know them ignore the sequence.
    pub sync: bool,
}

fn utf8(env: &dyn Fn(&str) -> Option<String>) -> bool {
    ["LC_ALL", "LC_CTYPE", "LANG"]
        .iter()
        .find_map(|k| env(k).filter(|v| !v.is_empty()))
        .is_some_and(|v| {
            let v = v.to_ascii_lowercase();
            v.contains("utf-8") || v.contains("utf8")
        })
}

/// `size` is (columns, rows) of the output terminal when it is one.
pub fn detect(
    req: Request,
    env: &dyn Fn(&str) -> Option<String>,
    is_tty: bool,
    size: Option<(usize, usize)>,
) -> Caps {
    let term = env("TERM").unwrap_or_default();
    let dumb = term.is_empty() || term == "dumb";
    let mode = match req.ui {
        UiChoice::Plain => Mode::Plain,
        UiChoice::Tty => Mode::Tty,
        UiChoice::Auto if is_tty && !dumb => Mode::Tty,
        UiChoice::Auto => Mode::Plain,
    };
    // https://no-color.org: present and not empty. Bold and dim are not colours.
    let no_color = env("NO_COLOR").is_some_and(|v| !v.is_empty());
    let forced = env("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0");
    let declined = env("CLICOLOR").is_some_and(|v| v == "0");
    let color = mode == Mode::Tty
        && !dumb
        && match req.color {
            ColorChoice::Always => true,
            ColorChoice::Never => false,
            ColorChoice::Auto => !no_color && !declined && (is_tty || forced),
        };
    let glyphs = match req.glyphs {
        GlyphChoice::Unicode => Glyphs::Unicode,
        GlyphChoice::Vt => Glyphs::Vt,
        GlyphChoice::Ascii => Glyphs::Ascii,
        GlyphChoice::Auto if term == "linux" => Glyphs::Vt,
        GlyphChoice::Auto if utf8(env) => Glyphs::Unicode,
        GlyphChoice::Auto => Glyphs::Ascii,
    };
    let (cols, rows) = size.unwrap_or((80, 24));
    Caps {
        mode,
        color,
        attrs: mode == Mode::Tty && !dumb,
        glyphs,
        width: req.width.unwrap_or(cols).clamp(40, 160),
        rows: rows.max(8),
        follow: req.width.is_none() && size.is_some(),
        sync: mode == Mode::Tty && term != "linux" && !dumb,
    }
}
