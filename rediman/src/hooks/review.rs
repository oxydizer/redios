//! Developer-only replay of a single build phase on a disposable ZFS clone.
//! Production binaries omit this interface. Evidence comparison and publication
//! live outside the process that executes package code.
use super::sandbox;
use crate::{gpkg, input, rootfs::Tree, source::InstallScratch, transaction::PreflightGuard};
use anyhow::{Context, Result, ensure};
use clap::Args;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct Options {
    /// Exact signed GPKG that supplied the initial build environment.
    #[arg(long)]
    archive: PathBuf,
    #[arg(long)]
    blake2b: String,
    #[arg(long)]
    phase: String,
    /// Private external file holding this replay's saved merge environment.
    #[arg(long)]
    state: PathBuf,
    /// Record the raw function return separately from dispatcher completion.
    #[arg(long)]
    function_status: PathBuf,
    /// Use the signed initial environment even if there is previous state.
    #[arg(long)]
    initial: bool,
    /// Path inside the clone to the package image for preinst.
    #[arg(long)]
    image: Option<PathBuf>,
    #[arg(long)]
    replacing: Vec<String>,
    #[arg(long)]
    replaced_by: Option<String>,
}

pub fn run(root: &Path, opts: &Options) -> Result<()> {
    let _guard = PreflightGuard::acquire(root, true, false)?.into_transaction()?;
    let _scratch = InstallScratch::new(root)?;
    let tree = Tree::open(root)?;
    let archive = gpkg::verify_file(fs::File::open(&opts.archive)?)?;
    ensure!(
        archive.blake2b == opts.blake2b,
        "archive identity differs from reference"
    );
    let pkg = input::signed_package(&archive.metadata)?;
    let phase = opts.phase.strip_prefix("pkg_").unwrap_or(&opts.phase);
    ensure!(
        matches!(
            phase,
            "setup" | "pretend" | "preinst" | "postinst" | "prerm" | "postrm"
        ) && archive
            .metadata
            .get("DEFINED_PHASES")
            .is_some_and(|p| p.split_whitespace().any(|s| s == phase)),
        "phase {} is absent from signed metadata",
        opts.phase
    );
    let parent = opts
        .state
        .parent()
        .context("external state directory required")?
        .canonicalize()?;
    ensure!(
        !parent.starts_with(root),
        "review state must be outside the clone"
    );
    let image = opts.image.as_ref().map(fs::canonicalize).transpose()?;
    if let Some(dir) = &image {
        ensure!(
            phase == "preinst" && dir.starts_with(root.join("var/tmp/portage")) && dir.is_dir(),
            "expected a preinst image in the reference build directory"
        );
    }
    let prior;
    let environment = if opts.initial {
        archive
            .vdb
            .get("environment.bz2")
            .context("signed environment missing")?
            .as_slice()
    } else {
        prior = fs::read(&opts.state).context("read prior replay environment")?;
        prior.as_slice()
    };
    let mut session = sandbox::Session::new(environment)?;
    let image = image
        .map(|dir| tree.dir(dir.strip_prefix(root)?))
        .transpose()?;
    let result = session.run(
        &tree,
        &pkg,
        phase,
        image.as_ref(),
        &opts.replacing,
        opts.replaced_by.as_deref(),
    )?;
    crate::source::publish(&opts.state, &session.environment()?)?;
    crate::source::publish(
        &opts.function_status,
        result.function_status.to_string().as_bytes(),
    )?;
    io::stdout().lock().write_all(&result.log)?;
    Ok(())
}
