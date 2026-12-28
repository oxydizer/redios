//! Index-only previews. No package archives or hook decisions are cached here.
use super::{manage::app_root, plan::installed_by_slot};
use crate::{
    Cli, UpdateSource,
    atom::{split_cpv, version_cmp},
    binhost_of, input, lockfile,
    model::{Record, Target},
    resolve_index,
    solver::Policy,
    source::fingerprint,
    transaction,
};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};

// Hash the complete solver inputs and outcome. On install these same records
// must subsequently authenticate and pass signed final-set validation.
pub fn review_digest(
    requests: &[String],
    target: &Target,
    policy: &Policy,
    base: &str,
    index: &str,
    selected: &[&Record],
    removed: &[usize],
) -> Result<String> {
    let mut builds = selected.to_vec();
    builds.sort_by_key(|r| &r.path);
    let mut removals = removed.to_vec();
    removals.sort_unstable();
    Ok(fingerprint(&serde_json::to_vec(&(
        "install-v1",
        requests,
        lockfile::target_hash(target)?,
        policy,
        base,
        index,
        builds,
        removals,
    ))?))
}

type Latest<'a> = BTreeMap<(&'a str, &'a str), (&'a str, u64)>;

fn latest<'a>(records: &'a [Record], target: &Target) -> Result<Latest<'a>> {
    let mut newest = BTreeMap::new();
    for r in records {
        if target
            .chost
            .as_ref()
            .is_some_and(|c| r.comparison.get("CHOST") != Some(c))
        {
            continue;
        }
        let (cp, v) = split_cpv(&r.package.cpv).map_err(anyhow::Error::msg)?;
        let row = newest
            .entry((cp, crate::solver::primary_slot(&r.package.slot)))
            .or_insert((v, r.size));
        if version_cmp(v, row.0).is_gt() {
            *row = (v, r.size)
        }
    }
    Ok(newest)
}

fn catalog_inputs(cli: &Cli, source: &UpdateSource, verb: &str) -> Result<(Target, String)> {
    let root = app_root(cli, verb)?;
    transaction::inspect(&root, || {
        Ok((
            input::read_target(&root)?,
            binhost_of(cli, source.binhost.as_ref(), None)?,
        ))
    })
}

pub fn search(cli: &Cli, source: &UpdateSource, term: &str) -> Result<()> {
    let (target, host) = catalog_inputs(cli, source, "search")?;
    let (index, _) = cli.repository(&host)?.index(source.index.as_deref())?;
    let term = term.to_ascii_lowercase();
    for ((cp, slot), (version, _)) in latest(&index.records, &target)? {
        if cp.to_ascii_lowercase().contains(&term) {
            println!("{cp}:{slot} {version}");
        }
    }
    Ok(())
}

pub fn browse(cli: &Cli, source: &UpdateSource, review: Option<(&str, &str, &str)>) -> Result<()> {
    let (target, host) = catalog_inputs(cli, source, "catalog")?;
    let target_hash = lockfile::target_hash(&target)?;
    if let Some((_, expected, _)) = review {
        ensure!(
            target_hash == expected,
            "Installed packages changed. Refresh before reviewing."
        );
    }
    let repo = cli.repository(&host)?;
    let (index, index_hash) = repo.index(source.index.as_deref())?;
    let installed = installed_by_slot(&target)?;
    let newest = latest(&index.records, &target)?;
    let Some((atom, _, expected)) = review else {
        let rows = newest
            .into_iter()
            .map(|((cp, slot), (version, bytes))| {
                let current = installed
                    .get(&(cp, slot))
                    .map(|package| &package.cpv[cp.len() + 1..]);
                json!({
                    "name": format!("{cp}:{slot}"),
                    "current": current,
                    "version": version,
                    "bytes": bytes,
                })
            })
            .collect::<Vec<_>>();
        return super::print_query(&json!({
            "source": repo.base.as_str(),
            "timestamp": index.timestamp,
            "cached": cli.offline,
            "index_hash": index_hash,
            "target_hash": target_hash,
            "rows": rows,
        }));
    };
    ensure!(
        expected == index_hash,
        "Package index changed. Refresh before reviewing."
    );
    let key = atom
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("Expected category/package:slot"))?;
    ensure!(
        newest.contains_key(&key) && !installed.contains_key(&key),
        "Choose an available, uninstalled slot"
    );
    let requests = [atom.to_owned()];
    let policy = source.plan().policy()?;
    let (selected, removed) =
        resolve_index(index.records.iter(), &target, &requests, &[], &policy)?;
    let digest = review_digest(
        &requests,
        &target,
        &policy,
        repo.base.as_str(),
        &index_hash,
        &selected,
        &removed,
    )?;
    let mut requested = None;
    let mut changes = Vec::new();
    let mut replaced = BTreeSet::new();
    let mut total = 0u64;
    for record in selected {
        let package = &record.package;
        let (cp, version) = split_cpv(&package.cpv).map_err(anyhow::Error::msg)?;
        let package_key = (cp, crate::solver::primary_slot(&package.slot));
        let old = installed.get(&package_key).map(|previous| {
            replaced.insert(&previous.cpv);
            &previous.cpv[cp.len() + 1..]
        });
        let is_requested = package_key == key;
        let kind = match old {
            None if is_requested => "Requested",
            None => "Dependency",
            Some(previous) => match version_cmp(version, previous) {
                std::cmp::Ordering::Greater => "Upgrade",
                std::cmp::Ordering::Less => "Downgrade",
                std::cmp::Ordering::Equal => "Rebuild",
            },
        };
        total = total
            .checked_add(record.size)
            .ok_or_else(|| anyhow::anyhow!("Archive size overflow"))?;
        let change = json!({
            "kind": kind,
            "name": format!("{cp}:{}", package.slot),
            "old": old,
            "version": version,
            "build": package.build_id,
            "repository": package.repository,
            "bytes": record.size,
        });
        // The solver permits one build per primary slot.
        if is_requested {
            requested = Some(change);
        } else {
            changes.push(change);
        }
    }
    changes.insert(
        0,
        requested.context("Requested package missing from solution")?,
    );
    for i in removed {
        let p = &target.installed[i];
        if !replaced.contains(&p.cpv) {
            changes.push(json!({
                "kind": "Remove",
                "name": format!("{}:{}", p.cpv, p.slot),
                "repository": p.repository,
                "build": p.build_id,
            }));
        }
    }
    super::print_query(&json!({"digest":digest,"changes":changes,"bytes":total}))
}
