//! A stock Gentoo host delegates its entire live transaction to Portage.
//! Never pass a Rediman plan to emerge as though it were an exact replay.
use crate::{
    Cli, Command, solver,
    ui::caps::{ColorChoice, UiChoice},
};
use anyhow::{Context, Result, bail, ensure};
use std::{env, fs, os::unix::process::CommandExt, path::Path, process};

const EMERGE: &str = "/usr/bin/emerge";

fn gentoo_id(release: &str) -> bool {
    let mut ids = release
        .lines()
        .filter_map(|line| line.trim().strip_prefix("ID="));
    matches!(ids.next(), Some("gentoo" | "'gentoo'" | "\"gentoo\"")) && ids.next().is_none()
}

pub fn host() -> Result<bool> {
    detect(Path::new("/"))
}

fn detect(root: &Path) -> Result<bool> {
    if !root.join("etc/gentoo-release").is_file() {
        return Ok(false);
    }
    let release = match fs::read_to_string(root.join("etc/os-release")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::read_to_string(root.join("usr/lib/os-release"))?
        }
        other => other?,
    };
    // RediOS itself has ID_LIKE=gentoo. Its managed Gentoo chroot also
    // identifies as Gentoo, but must never bypass the outer dataset gate.
    Ok(gentoo_id(&release)
        && !root.join("etc/redi-gentoo-provisioned").try_exists()?
        && !root.join("usr/libexec/redi-gentoo-enter").try_exists()?)
}

fn validate_atom(raw: &str) -> Result<()> {
    // Portage accepts options, sets, package files and paths as arguments.
    // This interface accepts only a package name or dependency atom.
    ensure!(
        !matches!(raw, "system" | "world")
            && !raw.starts_with(['-', '!', '@', '/'])
            && ![".ebuild", ".tbz2", ".gpkg.tar"]
                .iter()
                .any(|ext| raw.ends_with(ext)),
        "expected a package name or atom, got {raw:?}"
    );
    if raw.contains('/') {
        solver::root_atom(raw).map_err(anyhow::Error::msg)?;
    } else {
        solver::root_atom(&format!("category/{raw}")).map_err(anyhow::Error::msg)?;
    }
    Ok(())
}

fn portage(program: &str) -> process::Command {
    let mut cmd = process::Command::new(program);
    // Never inherit ROOT, PORTAGE_CONFIGROOT, shell hooks or client-selected
    // Portage options. Use the host's own package policy and signature keys.
    cmd.current_dir("/")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env(
            "HOME",
            if rustix::process::geteuid().is_root() {
                "/root".into()
            } else {
                env::var_os("HOME").unwrap_or_default()
            },
        )
        .env("LANG", "C.UTF-8")
        .env(
            "FEATURES",
            "-binpkg-ignore-signature binpkg-request-signature",
        );
    if let Some(term) = env::var_os("TERM") {
        cmd.env("TERM", term);
    }
    cmd
}

fn query(args: &[&str]) -> Result<String> {
    let result = portage("/usr/bin/portageq")
        .args(args)
        .output()
        .context("start portageq")?;
    ensure!(
        result.status.success(),
        "portageq {} failed: {}",
        args[0],
        String::from_utf8_lossy(&result.stderr).trim()
    );
    Ok(String::from_utf8(result.stdout)?)
}

/// Ask Portage to evaluate the host profile, including repositories mounted
/// outside the root filesystem. Never run a tool from a supplied --root.
pub fn protection() -> Result<crate::vdb::Protect> {
    let settings = query(&["envvar", "CONFIG_PROTECT", "CONFIG_PROTECT_MASK"])?;
    let mut lines = settings.lines();
    let mut values = std::collections::BTreeMap::new();
    for key in ["CONFIG_PROTECT", "CONFIG_PROTECT_MASK"] {
        let line = lines
            .next()
            .context("incomplete Portage protection settings")?;
        values.insert(
            key.to_owned(),
            line.split_whitespace().map(String::from).collect(),
        );
    }
    ensure!(
        lines.next().is_none(),
        "unexpected Portage protection settings"
    );
    crate::vdb::parse_protection(&values)
}

fn command(cli: &Cli) -> Result<(process::Command, bool)> {
    ensure!(
        cli.cache.is_none() && cli.pkgdir.is_none(),
        "Gentoo transactions use Portage's PKGDIR. Use --offline for local binaries"
    );
    let mut cmd = portage(EMERGE);
    cmd.arg("--ignore-default-opts");
    if cli.ui == UiChoice::Plain {
        cmd.arg("--nospinner");
    }
    match cli.color {
        ColorChoice::Always => {
            cmd.arg("--color=y");
        }
        ColorChoice::Never => {
            cmd.arg("--color=n");
        }
        ColorChoice::Auto
            if cli.ui == UiChoice::Plain
                || env::var_os("NO_COLOR").is_some_and(|s| !s.is_empty()) =>
        {
            cmd.arg("--color=n");
        }
        ColorChoice::Auto => {}
    }
    if cli.offline {
        cmd.env("GETUTO_EXTERNAL_REFRESH", "1");
    }
    let (atoms, preview) = match &cli.command {
        Command::Install(args) => {
            let plan = &args.plan;
            ensure!(
                !plan.frozen
                    && args.expected_review.is_none()
                    && plan.stage3.is_none()
                    && plan.app_repo.is_none()
                    && plan.apps_list.is_none()
                    && plan.index.is_none()
                    && plan.config.is_none()
                    && plan.binhost.is_none()
                    && !args.replace_unowned
                    && !args.skip_phases,
                "Gentoo installs require package names and Portage policy. Frozen replay, Rediman plan options and overrides require a managed app root"
            );
            ensure!(
                !plan.atoms.is_empty(),
                "name a package to install on Gentoo"
            );
            (&plan.atoms, args.check)
        }
        Command::Update(args) => {
            ensure!(
                args.source.index.is_none()
                    && args.source.binhost.is_none()
                    && args.source.config.is_none()
                    && args.save_lock.is_none()
                    && !args.skip_phases
                    && !args.replace_unowned,
                "Gentoo updates use Portage policy and cannot save or apply a Rediman plan"
            );
            cmd.arg("--update");
            if args.atoms.is_empty() {
                cmd.arg("--deep");
            } else {
                // Updating a dependency must not promote it to a world entry.
                cmd.arg("--oneshot");
            }
            (&args.atoms, args.pretend || args.check)
        }
        Command::Remove(args) => {
            ensure!(
                !args.atoms.is_empty() && !args.skip_phases && args.binhost.is_none(),
                "Gentoo removal requires named packages without hook or binhost overrides"
            );
            // Never run a system-wide depclean or an unconditional unmerge.
            cmd.args(["--depclean", "--depclean-lib-check=y", "--getbinpkg=n"]);
            (&args.atoms, args.pretend || args.check)
        }
        _ => bail!("not a Portage operation"),
    };
    if !matches!(cli.command, Command::Remove(_)) {
        cmd.args(["--usepkgonly=y", "--binpkg-respect-use=y", "--autounmask=n"]);
        cmd.arg(if cli.offline {
            "--getbinpkg=n"
        } else {
            "--getbinpkg=y"
        });
    }
    if preview {
        cmd.arg("--pretend");
    }
    if atoms.is_empty() && matches!(cli.command, Command::Update(_)) {
        cmd.arg("@world");
    }
    for atom in atoms {
        validate_atom(atom)?;
        cmd.arg(atom);
    }
    Ok((cmd, preview))
}

pub fn run(cli: &Cli) -> Result<()> {
    ensure!(
        cli.root == Path::new("/") && host()?,
        "Portage transactions require a stock Gentoo host"
    );
    let (mut cmd, preview) = command(cli)?;
    ensure!(
        preview || rustix::process::geteuid().is_root(),
        "Gentoo package changes require root"
    );
    ensure!(
        Path::new("/var/db/pkg").is_dir(),
        "missing Gentoo package database"
    );
    // Emerge --update also accepts packages that are not installed yet.
    // Preserve Rediman's distinction between an update and a new install.
    let installed = match &cli.command {
        Command::Update(args) => &args.atoms[..],
        Command::Remove(args) => &args.atoms[..],
        _ => &[],
    };
    for atom in installed {
        ensure!(
            !query(&["match", "/", atom])?.trim().is_empty(),
            "{atom} is not installed"
        );
    }
    eprintln!(
        "rediman: using Gentoo Portage on /{}",
        if preview {
            " (preview)"
        } else {
            " (no Rediman snapshot)"
        }
    );
    Err(cmd.exec()).context("start /usr/bin/emerge")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn plan(args: &[&str]) -> Result<(process::Command, bool)> {
        let cli = Cli::try_parse_from(
            ["rediman", "--root", "/"]
                .into_iter()
                .chain(args.iter().copied()),
        )?;
        command(&cli)
    }

    #[test]
    fn derivatives_and_ambiguous_ids_are_not_stock_gentoo() {
        for id in ["gentoo", "'gentoo'", "\"gentoo\""] {
            assert!(gentoo_id(&format!("NAME=Gentoo\nID={id}\n")));
        }
        assert!(!gentoo_id("ID=redi\nID_LIKE=gentoo"));
        assert!(!gentoo_id("ID=gentoo\nID=redi"));
        assert!(!gentoo_id("NAME=Gentoo"));
    }

    #[test]
    fn a_managed_chroot_never_becomes_a_portage_host() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir(root.join("etc"))?;
        fs::write(root.join("etc/os-release"), "ID=gentoo")?;
        assert!(!detect(root)?);
        fs::write(root.join("etc/gentoo-release"), "Gentoo")?;
        assert!(detect(root)?);
        fs::write(root.join("etc/redi-gentoo-provisioned"), "format=1")?;
        assert!(!detect(root)?);
        Ok(())
    }

    #[test]
    fn offline_preview_requests_signed_binaries_and_keeps_the_atom_literal() {
        let atom = ">=media-libs/libogg-1.3:0[static-libs]";
        let (cmd, preview) = plan(&["--offline", "install", "-p", atom]).unwrap();
        assert!(preview);
        assert_eq!(cmd.get_program(), EMERGE);
        let args: Vec<_> = cmd.get_args().map(|s| s.to_str().unwrap()).collect();
        for required in [
            "--ignore-default-opts",
            "--getbinpkg=n",
            "--usepkgonly=y",
            "--binpkg-respect-use=y",
            "--pretend",
        ] {
            assert!(args.contains(&required), "{args:?}");
        }
        assert_eq!(args.last(), Some(&atom));
        assert!(cmd.get_envs().any(|(key, value)| {
            key == "FEATURES"
                && value
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .split_whitespace()
                    .any(|s| s == "binpkg-request-signature")
        }));
    }

    #[test]
    fn update_defaults_to_world_and_removal_is_scoped() {
        let (update, preview) = plan(&["update"]).unwrap();
        assert!(!preview);
        assert!(update.get_args().any(|s| s == "@world"));
        assert!(update.get_args().any(|s| s == "--usepkgonly=y"));
        let (named, _) = plan(&["update", "libogg"]).unwrap();
        assert!(named.get_args().any(|s| s == "--oneshot"));
        assert!(!named.get_args().any(|s| s == "@world"));
        let (remove, preview) = plan(&["remove", "--pretend", "libogg"]).unwrap();
        assert!(preview);
        assert!(remove.get_args().any(|s| s == "--depclean"));
        assert!(!remove.get_args().any(|s| s == "--unmerge" || s == "@world"));
        assert_eq!(remove.get_args().last().unwrap(), "libogg");
    }

    #[test]
    fn never_reinterpret_a_lock_or_an_option_as_a_host_install() {
        for bad in [
            "-C",
            "--nodeps",
            "@world",
            "system",
            "world",
            "!cat/pkg",
            "file.ebuild",
            "/tmp/file.gpkg.tar",
            "../pkg",
            "a b",
        ] {
            assert!(plan(&["install", "--", bad]).is_err(), "{bad}");
        }
        assert!(plan(&["install"]).is_err());
        assert!(plan(&["install", "--frozen", "libogg"]).is_err());
        assert!(plan(&["install", "--expected-review", "123", "libogg"]).is_err());
        assert!(plan(&["update", "--skip-phases"]).is_err());
        assert!(plan(&["remove", "--skip-phases", "libogg"]).is_err());
        assert!(plan(&["--pkgdir", "/tmp", "install", "libogg"]).is_err());
    }
}
