//! Expand CLI shorthand before the solver, world files or locks see it.
//! Dependency metadata always uses the ordinary qualified atom parser.
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, IsTerminal, Write},
};

use crate::{
    atom::{Atom, split_cpv},
    model::Package,
    ui,
};
use anyhow::{Result, bail, ensure};

fn qualified(raw: &str) -> bool {
    // A slash in a subslot (foo:0/1) does not qualify the package.
    raw.split([':', '['])
        .next()
        .unwrap_or_default()
        .contains('/')
}

pub fn resolve<'a>(
    requests: &[String],
    packages: impl Iterator<Item = &'a Package>,
    missing: &str,
) -> Result<Vec<String>> {
    if requests.iter().all(|s| qualified(s)) {
        return Ok(requests.to_vec());
    }
    let mut by_name: BTreeMap<_, Vec<_>> = BTreeMap::new();
    for pkg in packages {
        let (cp, version) = split_cpv(&pkg.cpv).map_err(anyhow::Error::msg)?;
        let (category, name) = cp.split_once('/').expect("validated category/package");
        by_name
            .entry(name)
            .or_default()
            .push((category, version, pkg));
    }
    let mut resolved = BTreeMap::new();
    let mut result = Vec::new();
    for raw in requests {
        if qualified(raw) {
            result.push(raw.clone());
            continue;
        }
        let entry = match resolved.entry(raw) {
            std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
            std::collections::btree_map::Entry::Vacant(entry) => {
                // Preserve the exact version operator, slot, repository and USE
                // constraints. Atom::matches checks those independently of cp.
                let tail = raw.trim_start_matches(['<', '>', '=', '~']);
                let op = &raw[..raw.len() - tail.len()];
                let probe = Atom::parse(&format!("{op}category/{tail}"))
                    .map_err(|_| anyhow::anyhow!("invalid package name or atom {raw:?}"))?;
                let name = &probe.cp["category/".len()..];
                let choices: BTreeSet<_> = by_name
                    .get(name)
                    .into_iter()
                    .flatten()
                    .filter(|(_, version, pkg)| probe.matches(pkg, version))
                    .map(|(category, _, _)| format!("{op}{category}/{tail}"))
                    .collect();
                entry.insert(choose(raw, choices, missing)?)
            }
        };
        result.push(entry.clone());
    }
    Ok(result)
}

/// Frozen replay can supply a missing category only. Every other part of
/// the request must exactly match the lock, without consulting a live index.
pub fn frozen(requests: &[String], locked: &[String]) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for raw in requests {
        if qualified(raw) {
            result.push(raw.clone());
            continue;
        }
        let mut choices = BTreeSet::new();
        for candidate in locked {
            let atom = Atom::parse(candidate).map_err(anyhow::Error::msg)?;
            let (category, _) = atom.cp.split_once('/').expect("validated category/package");
            if candidate.replacen(&format!("{category}/"), "", 1) == *raw {
                choices.insert(candidate.clone());
            }
        }
        result.push(choose(raw, choices, "not a request in the frozen lock")?);
    }
    result.sort();
    result.dedup();
    Ok(result)
}

pub fn choose(raw: &str, choices: BTreeSet<String>, missing: &str) -> Result<String> {
    let mut choices: Vec<_> = choices.into_iter().collect();
    ensure!(!choices.is_empty(), "{raw:?} is {missing}");
    if choices.len() == 1 {
        return Ok(choices.pop().unwrap());
    }
    let stdin = io::stdin();
    ensure!(
        stdin.is_terminal() && io::stderr().is_terminal(),
        "Multiple packages match '{raw}'. Specify a category: {}",
        choices.join(", ")
    );
    ui::with_terminal(|| {
        let mut out = io::stderr().lock();
        writeln!(out, "Multiple packages match '{raw}':\n")?;
        for (i, choice) in choices.iter().enumerate() {
            writeln!(out, "  {}. {choice}", i + 1)?;
        }
        writeln!(out)?;
        loop {
            write!(out, "Select a package [1-{}]: ", choices.len())?;
            out.flush()?;
            let mut line = String::new();
            if stdin.read_line(&mut line)? == 0 || matches!(line.trim(), "q" | "Q") {
                bail!("package selection cancelled");
            }
            if let Ok(n) = line.trim().parse::<usize>()
                && (1..=choices.len()).contains(&n)
            {
                return Ok(choices[n - 1].clone());
            }
            writeln!(out, "Enter a listed number or q to cancel.")?;
        }
    })
}
