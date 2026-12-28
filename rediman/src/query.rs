//! Read installed package metadata without starting a transaction.
use crate::{Cli, atom::split_cpv, gentoo, input, rootfs::Tree, transaction, vdb};
use anyhow::{Result, ensure};
use std::path::{Component, Path};

pub fn package(cli: &Cli, name: &str, dependencies_only: bool) -> Result<()> {
    let packages = transaction::inspect(&cli.root, || {
        let mut packages = Vec::new();
        for package in input::read_target(&cli.root)?.installed {
            let (cp, _) = split_cpv(&package.cpv).map_err(anyhow::Error::msg)?;
            if cp == name
                || package.cpv == name
                || cp.split_once('/').is_some_and(|(_, n)| n == name)
            {
                packages.push(package);
            }
        }
        Ok(packages)
    })?;
    ensure!(!packages.is_empty(), "{name} is not installed");
    for package in packages {
        println!("{}:{}::{}", package.cpv, package.slot, package.repository);
        if !dependencies_only {
            println!("BUILD_ID  {}", package.build_id);
            println!(
                "USE       {}",
                package.use_flags.into_iter().collect::<Vec<_>>().join(" ")
            );
        }
        for (kind, deps) in [
            ("RDEPEND", package.rdepend),
            ("PDEPEND", package.pdepend),
            ("IDEPEND", package.idepend),
        ] {
            if !deps.is_empty() {
                println!("{kind:<10}{deps}");
            }
        }
        for library in package.requires {
            println!("REQUIRES  {library}");
        }
    }
    Ok(())
}

pub fn owns(cli: &Cli, path: &Path) -> Result<()> {
    let path = path.strip_prefix("/").unwrap_or(path);
    ensure!(
        !path.as_os_str().is_empty()
            && path.components().all(|c| matches!(c, Component::Normal(_))),
        "supply a file path inside the target root"
    );
    let owners = transaction::inspect(&cli.root, || {
        let tree = Tree::open(&cli.root)?;
        let mut owners = Vec::new();
        for package in input::read_target(&cli.root)?.installed {
            if vdb::contents_for(&tree, &package.cpv)?.contains_key(path) {
                owners.push(package.cpv);
            }
        }
        Ok(owners)
    })?;
    ensure!(!owners.is_empty(), "no package owns /{}", path.display());
    for owner in owners {
        println!("{owner}");
    }
    Ok(())
}

pub fn doctor(cli: &Cli) -> Result<()> {
    println!("Root: {}", cli.root.display());
    if cli.root == Path::new("/") {
        ensure!(
            gentoo::host()?,
            "host is not a standalone Gentoo installation"
        );
        println!("Transactions: Gentoo Portage (binary packages only)");
        for program in ["/usr/bin/emerge", "/usr/bin/portageq"] {
            ensure!(Path::new(program).is_file(), "missing {program}");
        }
        gentoo::protection()?;
    } else {
        println!("Transactions: native (requires a managed ZFS app root)");
    }
    let count = transaction::inspect(&cli.root, || {
        Ok(input::read_target(&cli.root)?.installed.len())
    })?;
    println!("Installed packages: {count}");
    println!(
        "Rediman index: {}",
        if input::binhost(&cli.root).is_ok() {
            "configured"
        } else {
            "supply --binhost"
        }
    );
    Ok(())
}
