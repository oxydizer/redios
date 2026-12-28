use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};

use super::{Root, contents, fd_path};
use crate::atom::{Atom, split_cpv};
use crate::model::Target;

fn lines(root: &Root, path: &Path) -> Result<Vec<String>> {
    let Some(file) = root.open(path)? else {
        return Ok(Vec::new());
    };
    let mut all = Vec::new();
    collect_config_lines(root, path, &file, &mut Vec::new(), &mut all)?;
    Ok(all)
}

fn collect_config_lines(
    root: &Root,
    path: &Path,
    file: &fs::File,
    stack: &mut Vec<PathBuf>,
    all: &mut Vec<String>,
) -> Result<()> {
    if !file.metadata()?.is_dir() {
        all.extend(config_values(
            &contents(file).with_context(|| format!("read {}", path.display()))?,
        ));
        return Ok(());
    }
    let canonical = root.path_for(file)?;
    ensure!(
        stack.len() < 64 && !stack.contains(&canonical),
        "cyclic or deeply nested target config at {}",
        path.display()
    );
    stack.push(canonical);
    let mut entries = fs::read_dir(fd_path(file))?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.file_name());
    for entry in entries {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if name.starts_with('.')
            || name.ends_with('~')
            || matches!(name.as_ref(), "CVS" | "RCS" | "SCCS")
        {
            continue;
        }
        let child = path.join(entry.file_name());
        let f = root
            .open(&child)?
            .with_context(|| format!("missing {}", child.display()))?;
        collect_config_lines(root, &child, &f, stack, all)?;
    }
    stack.pop();
    Ok(())
}

fn config_values(text: &str) -> impl Iterator<Item = String> + '_ {
    text.lines()
        .map(|line| line.split('#').next().unwrap_or("").trim())
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
}

fn apply(entries: &mut BTreeSet<String>, lines: Vec<String>) {
    for line in lines {
        if line == "-*" {
            entries.clear();
        } else if let Some(removed) = line.strip_prefix('-') {
            entries.remove(removed);
        } else {
            entries.insert(line);
        }
    }
}

fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-+.".contains(&b))
}

fn repo_root(dir: &Path) -> Option<&Path> {
    dir.ancestors()
        .find(|p| p.file_name().is_some_and(|v| v == "profiles"))
        .and_then(Path::parent)
}

fn collect_profiles(
    root: &Root,
    dir: &Path,
    stack: &mut Vec<PathBuf>,
    ordered: &mut Vec<PathBuf>,
) -> Result<()> {
    let file = root
        .open(dir)?
        .with_context(|| format!("missing target profile {}", dir.display()))?;
    ensure!(
        file.metadata()?.is_dir(),
        "expected profile directory {}",
        dir.display()
    );
    let dir = root.path_for(&file)?;
    ensure!(
        stack.len() < 128 && !stack.contains(&dir),
        "cyclic or deeply nested profile inheritance at {}",
        dir.display()
    );
    stack.push(dir.clone());
    for parent in lines(root, &dir.join("parent"))? {
        let path = if let Some((repo, subpath)) = parent.split_once(':') {
            ensure!(!subpath.starts_with('/'), "invalid profile parent {parent}");
            let base = if repo.is_empty() {
                repo_root(&dir)
                    .context("relative repository parent outside profile")?
                    .to_owned()
            } else {
                ensure!(name_ok(repo), "invalid repository name {repo}");
                Path::new("/var/db/repos").join(repo)
            };
            base.join("profiles").join(subpath)
        } else if let Ok(relative) = Path::new(&parent).strip_prefix("/") {
            Path::new("/").join(relative)
        } else {
            dir.join(parent)
        };
        collect_profiles(root, &path, stack, ordered)?;
    }
    stack.pop();
    ensure!(
        ordered.len() < 4096,
        "excessive number of inherited profiles"
    );
    ordered.push(dir);
    Ok(())
}

fn add_set(
    root: &Root,
    atom: &str,
    path: &mut Vec<String>,
    world: &mut BTreeSet<String>,
) -> Result<()> {
    let Some(name) = atom.strip_prefix('@') else {
        Atom::parse(atom).map_err(anyhow::Error::msg)?;
        world.insert(atom.to_owned());
        return Ok(());
    };
    if matches!(name, "system" | "profile") {
        return Ok(());
    }
    ensure!(name_ok(name), "unsupported Portage set {atom:?}");
    ensure!(
        !path.iter().any(|n| n == name) && path.len() < 128,
        "cyclic or deeply nested package set {atom}"
    );
    let file = Path::new("/etc/portage/sets").join(name);
    let Some(entry) = root.open(&file)? else {
        bail!("cannot resolve selected package set {atom} in target");
    };
    ensure!(
        entry.metadata()?.is_file(),
        "selected package set {} must be a file",
        file.display()
    );
    path.push(name.to_owned());
    for item in lines(root, &file)? {
        add_set(root, &item, path, world)?;
    }
    path.pop();
    Ok(())
}

pub(super) fn paths(root: &Root) -> Result<(bool, Vec<PathBuf>)> {
    let config = Path::new("/etc/portage");
    let profile = config.join("make.profile");
    let mut profiles = Vec::new();
    let known = root.open(&profile)?.is_some();
    if known {
        collect_profiles(root, &profile, &mut Vec::new(), &mut profiles)?;
    }
    if let Some(user_profile) = root.open(&config.join("profile"))? {
        profiles.push(root.path_for(&user_profile)?);
    }
    Ok((known, profiles))
}

pub(super) fn read(root: &Root, target: &mut Target) -> Result<()> {
    let (known, profiles) = paths(root)?;
    target.system_known = known;
    let mut packages = BTreeSet::new();
    let mut profile_packages = BTreeSet::new();
    let mut provided = BTreeSet::new();
    for profile in profiles {
        let entries = lines(root, &profile.join("packages"))?;
        if let Some(repo) = repo_root(&profile) {
            let layout = lines(root, &repo.join("metadata/layout.conf"))?;
            let profile_set =
                layout
                    .iter()
                    .filter_map(|line| line.split_once('='))
                    .any(|(k, v)| {
                        k.trim() == "profile-formats"
                            && v.split_ascii_whitespace().any(|f| f == "profile-set")
                    });
            if profile_set {
                apply(&mut profile_packages, entries.clone());
            }
        }
        apply(&mut packages, entries);
        let provided_lines = lines(root, &profile.join("package.provided"))?;
        if !provided_lines.is_empty() {
            let eapi = lines(root, &profile.join("eapi"))?
                .into_iter()
                .next()
                .unwrap_or_else(|| "0".into());
            ensure!(
                eapi.parse::<u64>()? <= 6,
                "{}: package.provided unsupported for profile EAPI {eapi}",
                profile.display()
            );
            apply(&mut provided, provided_lines);
        }
    }
    for cpv in &provided {
        split_cpv(cpv)
            .map_err(anyhow::Error::msg)
            .context("package.provided")?;
    }
    for atom in packages.iter().filter_map(|p| p.strip_prefix('*')).chain(
        profile_packages
            .iter()
            .filter(|p| !p.starts_with('*'))
            .map(String::as_str),
    ) {
        Atom::parse(atom)
            .map_err(anyhow::Error::msg)
            .context("profile system packages")?;
        target.system.push(atom.to_owned());
    }
    target.system.sort();
    target.system.dedup();
    target.provided = provided.into_iter().collect();
    let mut world = BTreeSet::new();
    for file in ["var/lib/portage/world", "var/lib/portage/world_sets"] {
        for atom in lines(root, Path::new(file))? {
            add_set(root, &atom, &mut Vec::new(), &mut world)
                .with_context(|| format!("reading {file}"))?;
        }
    }
    target.world = world.into_iter().collect();
    Ok(())
}
