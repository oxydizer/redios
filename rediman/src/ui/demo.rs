//! `rediman ui-demo`: a scripted transaction through the real renderer, so the interface
//! can be seen and tuned without touching a package root. Nothing here reaches the engine.
use std::{
    thread,
    time::{Duration, Instant},
};

use anyhow::Result;
use clap::{Args, ValueEnum};

use super::{
    Ui,
    caps::{self, ColorChoice, GlyphChoice, Mode, Request, UiChoice},
    event::{Event, Operation, Rollback, Stage},
    frame,
    model::State,
    plain::Plain,
    term,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Scenario {
    /// Install the frozen Firefox selection.
    Install,
    /// Replace every build in place.
    Update,
    /// Remove Firefox.
    Remove,
    /// A hook writes outside its approval: failure, then a successful rollback.
    Failure,
    /// The same, but the rollback itself fails.
    Stuck,
}

#[derive(Args)]
pub struct DemoArgs {
    #[arg(value_enum, default_value_t = Scenario::Install)]
    scenario: Scenario,
    /// How much faster than a real run to play it.
    #[arg(long, default_value_t = 8.0)]
    speed: f64,
    #[arg(long, value_enum, default_value_t = UiChoice::Auto)]
    ui: UiChoice,
    #[arg(long, value_enum, default_value_t = ColorChoice::Auto)]
    color: ColorChoice,
    #[arg(long, value_enum, default_value_t = GlyphChoice::Auto)]
    glyphs: GlyphChoice,
    /// Draw as if the terminal were this many columns wide.
    #[arg(long)]
    width: Option<usize>,
    /// Packages to pretend about when there is no lock to read.
    #[arg(long, default_value_t = 93)]
    packages: usize,
    /// Print a few frames of the run, one after another, instead of animating.
    #[arg(long)]
    dump: bool,
}

const SAMPLE: &[&str] = &[
    "x11-base/xorg-proto-2025.1",
    "x11-misc/xkeyboard-config-2.48",
    "media-libs/libjpeg-turbo-3.1.4.1",
    "dev-libs/icu-78.3",
    "media-libs/alsa-lib-1.2.16.1",
    "x11-libs/libXau-1.0.12",
    "x11-libs/libxcb-1.17.0",
    "media-libs/mesa-26.1.8-r1",
    "media-video/ffmpeg-8.1.3",
    "dev-libs/nss-3.125.1",
    "x11-libs/cairo-1.18.4-r1",
    "media-libs/harfbuzz-12.3.2",
    "x11-libs/pango-1.57.1",
    "gnome-base/librsvg-2.62.3",
    "dev-libs/gobject-introspection-1.86.0",
    "net-print/cups-2.4.19",
    "x11-libs/gtk+-3.24.52",
    "x11-themes/hicolor-icon-theme-0.17",
    "x11-themes/adwaita-icon-theme-49.0",
    "dev-util/desktop-file-utils-0.28-r1",
    "www-client/firefox-153.6.0",
    "www-client/firefox-l10n-153.6.0",
];

fn packages(cli: &crate::Cli, want: usize) -> Vec<String> {
    if let Ok(lock) = crate::Lockfile::read(&cli.lockfile) {
        let list: Vec<String> = lock.package.into_iter().map(|p| p.cpv).collect();
        if !list.is_empty() {
            return list;
        }
    }
    (0..want)
        .map(|i| {
            let base = SAMPLE[i % SAMPLE.len()];
            if i < SAMPLE.len() {
                base.to_owned()
            } else {
                // Same names again, told apart so a long run still reads as distinct packages.
                format!("{base}-r{}", i / SAMPLE.len())
            }
        })
        .collect()
}

/// Whether a package has hooks, and which: stable per name, about half do.
fn hooks(cpv: &str) -> &'static [&'static str] {
    let h = cpv
        .bytes()
        .fold(7u32, |a, b| a.wrapping_mul(31).wrapping_add(u32::from(b)));
    match h % 8 {
        0 | 1 => &["setup", "postinst"],
        2 => &["setup", "preinst", "postinst"],
        3 => &["postinst"],
        _ => &[],
    }
}

type Script = Vec<(f64, Event)>;

fn script(scenario: Scenario, pkgs: &[String]) -> Script {
    let (operation, target) = match scenario {
        Scenario::Remove => (Operation::Remove, "apps/gentoo"),
        Scenario::Update => (Operation::Update, "apps/gentoo"),
        _ => (Operation::Install, "apps/gentoo"),
    };
    let pkgs: Vec<String> = if scenario == Scenario::Remove {
        vec!["www-client/firefox-153.6.0".into()]
    } else {
        pkgs.to_vec()
    };
    let n = pkgs.len();
    let mut s: Script = Vec::new();
    let mut t = 0.0;
    let mut at = |s: &mut Script, dt: f64, e: Event| {
        t += dt;
        s.push((t, e));
    };
    let real = !matches!(scenario, Scenario::Remove);
    at(
        &mut s,
        0.0,
        Event::Begin {
            operation,
            target: target.into(),
            packages: n,
        },
    );
    at(&mut s, 0.0, Event::Start(Stage::Resolve));
    at(
        &mut s,
        0.3,
        Event::Done {
            stage: Stage::Resolve,
            detail: if real {
                format!("{n} archives from the frozen lock")
            } else {
                "1 package, nothing else needs it".into()
            },
        },
    );
    at(&mut s, 0.0, Event::Start(Stage::Verify));
    let verify = if real { 2.6 } else { 0.4 };
    for i in 1..=n {
        at(
            &mut s,
            verify / n as f64,
            Event::Progress {
                stage: Stage::Verify,
                done: i,
                total: n,
            },
        );
    }
    at(
        &mut s,
        0.05,
        Event::Done {
            stage: Stage::Verify,
            detail: if real {
                format!("{n} signatures and digests, hooks approved")
            } else {
                "removal approved against emerge --unmerge".into()
            },
        },
    );
    at(&mut s, 0.0, Event::Start(Stage::Snapshot));
    at(
        &mut s,
        0.2,
        Event::Done {
            stage: Stage::Snapshot,
            detail: "apps/gentoo@rediman-tx-1795218036 (pending)".into(),
        },
    );
    at(&mut s, 0.0, Event::Start(Stage::Install));
    let per = if real { 0.8 } else { 2.0 };
    let fail_at = (n * 3 / 5).max(1) - 1;
    for (i, pkg) in pkgs.iter().enumerate() {
        let phases: Vec<&str> = if scenario == Scenario::Remove {
            vec!["postrm"]
        } else {
            hooks(pkg).to_vec()
        };
        at(
            &mut s,
            0.0,
            Event::Current {
                package: pkg.clone(),
                phase: None,
                note: Some("unpacking".into()),
            },
        );
        at(
            &mut s,
            per * 0.4,
            Event::Current {
                package: pkg.clone(),
                phase: None,
                note: Some("merging files".into()),
            },
        );
        for phase in &phases {
            at(
                &mut s,
                per * 0.1,
                Event::Current {
                    package: pkg.clone(),
                    phase: Some((*phase).into()),
                    note: None,
                },
            );
            at(&mut s, per * 0.2, Event::Hook);
        }
        if real && i == n / 3 {
            at(
                &mut s,
                0.0,
                Event::Warn("/etc/cups/cupsd.conf was edited: yours is kept, the new one is ._cfg0000_cupsd.conf".into()),
            );
        }
        if matches!(scenario, Scenario::Failure | Scenario::Stuck) && i == fail_at {
            at(
                &mut s,
                0.1,
                Event::Current {
                    package: pkg.clone(),
                    phase: Some("postinst".into()),
                    note: None,
                },
            );
            at(
                &mut s,
                0.6,
                Event::Fail {
                    stage: Some(Stage::Install),
                    headline: format!(
                        "{pkg} pkg_postinst changed /usr/share/icons/zz-extra/icon-theme.cache"
                    ),
                    detail: vec![
                        "That path is not in the hook's approval for this exact build.".into(),
                        "Also unapproved: /usr/share/icons/Adwaita/icon-theme.cache and 1 more"
                            .into(),
                    ],
                    log: Some(format!(
                        "/apps/gentoo/var/log/rediman/1795218036-1665/{pkg}.pkg_postinst.log"
                    )),
                },
            );
            at(
                &mut s,
                0.2,
                Event::Rollback(Rollback::Started {
                    snapshot: "apps/gentoo@rediman-tx-1795218036".into(),
                }),
            );
            if scenario == Scenario::Failure {
                at(&mut s, 0.9, Event::Rollback(Rollback::Restored));
            } else {
                at(
                    &mut s,
                    0.6,
                    Event::Rollback(Rollback::Failed {
                        reason: "newer snapshot apps/gentoo@zfs-diff-1-0 exists".into(),
                    }),
                );
            }
            return s;
        }
        at(
            &mut s,
            per * 0.1,
            Event::Progress {
                stage: Stage::Install,
                done: i + 1,
                total: n,
            },
        );
    }
    at(
        &mut s,
        0.0,
        Event::Done {
            stage: Stage::Install,
            detail: format!("{n} package{}", if n == 1 { "" } else { "s" }),
        },
    );
    at(&mut s, 0.0, Event::Start(Stage::Audit));
    at(
        &mut s,
        if real { 1.5 } else { 0.7 },
        Event::Done {
            stage: Stage::Audit,
            detail: "every write matches an approval".into(),
        },
    );
    at(&mut s, 0.0, Event::Start(Stage::Commit));
    at(
        &mut s,
        0.3,
        Event::Done {
            stage: Stage::Commit,
            detail: "restore point kept until the next transaction".into(),
        },
    );
    let total = s.last().map_or(0.0, |(t, _)| *t);
    let summary = match operation {
        Operation::Remove => format!("Removed 1 package in {total:.1}s"),
        Operation::Update => format!("Replaced {n} packages in {total:.1}s"),
        Operation::Install => format!("Installed {n} packages in {total:.1}s"),
    };
    at(&mut s, 0.0, Event::Finish { summary });
    s
}

pub fn run(cli: &crate::Cli, args: &DemoArgs) -> Result<()> {
    let env = |k: &str| std::env::var(k).ok();
    let req = Request {
        ui: args.ui,
        color: args.color,
        glyphs: args.glyphs,
        width: args.width,
    };
    let caps = caps::detect(req, &env, term::is_tty(), term::size());
    let pkgs = packages(cli, args.packages.max(1));
    let script = script(args.scenario, &pkgs);
    if args.dump {
        return dump(&script, caps);
    }
    if caps.mode == Mode::Tty {
        term::restore_on_exit();
    }
    let speed = args.speed.max(0.1);
    let ui = Ui::start(caps, speed);
    let reporter = ui.reporter();
    let start = Instant::now();
    for (at, event) in script {
        let due = Duration::from_secs_f64(at / speed);
        if let Some(wait) = due.checked_sub(start.elapsed()) {
            thread::sleep(wait);
        }
        reporter.emit(event);
    }
    thread::sleep(Duration::from_millis(250));
    ui.finish();
    Ok(())
}

/// A few frames, for reading in a terminal that cannot animate or for pasting into docs.
fn dump(script: &Script, caps: caps::Caps) -> Result<()> {
    let end = script.last().map_or(0.0, |(t, _)| *t);
    let checkpoints = [0.04, 0.12, 0.40, 0.75];
    let mut next = 0;
    let mut state = State::default();
    let mut plain = Plain::new();
    let show = |state: &State, now: Duration| {
        println!("\n--- {:.1}s ---", now.as_secs_f64());
        for line in frame::frame(state, &caps, now) {
            println!("{line}\x1b[0m");
        }
    };
    let mut last_at = Duration::ZERO;
    for (at, event) in script {
        let now = Duration::from_secs_f64(*at);
        last_at = now;
        state.apply(event, now);
        if caps.mode == Mode::Plain {
            for line in plain.on_event(event, &state, now) {
                println!("{line}");
            }
        } else if next < checkpoints.len() && *at >= end * checkpoints[next] {
            while next < checkpoints.len() && *at >= end * checkpoints[next] {
                next += 1;
            }
            show(&state, now);
        }
    }
    if caps.mode == Mode::Tty {
        show(&state, last_at);
    }
    Ok(())
}
