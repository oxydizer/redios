//! Update preference and removal authorisation, the rules Phase 5 adds to the solver.
use super::*;
use crate::testutil::{pkg, rebuilt, soname};

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn resolve_with(
    available: &[Package],
    installed: &[Package],
    roots: &[&str],
    upgrade: &[&str],
) -> Solution {
    resolve(
        available.iter(),
        installed,
        &[],
        &names(roots),
        &Policy::default(),
        &names(upgrade),
    )
    .unwrap()
}

fn remove(
    installed: &[Package],
    roots: &[&str],
    removed: &[usize],
    requested: &[usize],
) -> Result<(), String> {
    validate(
        &[],
        installed,
        &[],
        &names(roots),
        &Policy::default(),
        &Solution {
            selected: Vec::new(),
            removed: removed.to_vec(),
        },
        requested,
    )
}

#[test]
fn an_installed_package_stays_unless_it_is_being_updated() {
    let installed = [pkg("app/foo-1", "")];
    let available = [pkg("app/foo-2", "")];
    let kept = resolve_with(&available, &installed, &["app/foo"], &[]);
    assert_eq!(kept, Solution::default());
}

#[test]
fn updating_moves_a_named_package_to_its_newest_version() {
    let installed = [pkg("app/foo-1", "")];
    let available = [pkg("app/foo-2", ""), pkg("app/foo-3", "")];
    let solved = resolve_with(&available, &installed, &["app/foo"], &["app/foo"]);
    assert_eq!(
        solved,
        Solution {
            selected: vec![1],
            removed: vec![0]
        }
    );
}

#[test]
fn a_rebuild_of_the_installed_version_is_not_an_update() {
    let installed = [pkg("app/foo-1", "")];
    let available = [rebuilt(pkg("app/foo-1", ""), 2)];
    let solved = resolve_with(&available, &installed, &["app/foo"], &["app/foo"]);
    assert_eq!(solved, Solution::default());
}

#[test]
fn updating_never_picks_a_version_older_than_the_installed_one() {
    let installed = [pkg("app/foo-2", "")];
    let available = [pkg("app/foo-1", "")];
    let solved = resolve_with(&available, &installed, &["app/foo"], &["app/foo"]);
    assert_eq!(solved, Solution::default());
}

#[test]
fn updating_leaves_dependencies_where_they_are() {
    let installed = [pkg("app/foo-1", "app/bar"), pkg("app/bar-1", "")];
    let available = [pkg("app/foo-2", "app/bar"), pkg("app/bar-2", "")];
    let solved = resolve_with(&available, &installed, &["app/foo"], &["app/foo"]);
    assert_eq!(
        solved,
        Solution {
            selected: vec![0],
            removed: vec![0]
        }
    );
}

#[test]
fn updating_moves_a_dependency_the_new_version_requires() {
    let installed = [pkg("app/foo-1", "app/bar"), pkg("app/bar-1", "")];
    let available = [pkg("app/foo-2", ">=app/bar-2"), pkg("app/bar-2", "")];
    let solved = resolve_with(&available, &installed, &["app/foo"], &["app/foo"]);
    assert_eq!(
        solved,
        Solution {
            selected: vec![0, 1],
            removed: vec![0, 1]
        }
    );
}

#[test]
fn a_package_outside_the_update_set_is_not_touched_by_a_newer_build() {
    let installed = [pkg("app/foo-1", ""), pkg("app/bar-1", "")];
    let available = [pkg("app/foo-2", ""), pkg("app/bar-2", "")];
    let solved = resolve_with(
        &available,
        &installed,
        &["app/foo", "app/bar"],
        &["app/foo"],
    );
    assert_eq!(
        solved,
        Solution {
            selected: vec![0],
            removed: vec![0]
        }
    );
}

#[test]
fn a_removal_nobody_asked_for_is_not_authorised() {
    let installed = [pkg("app/foo-1", "")];
    let err = remove(&installed, &[], &[0], &[]).unwrap_err();
    assert!(err.contains("authorizes removal of app/foo-1"), "{err}");
}

#[test]
fn a_requested_removal_is_authorised() {
    let installed = [pkg("app/foo-1", "")];
    remove(&installed, &[], &[0], &[0]).unwrap();
}

#[test]
fn a_request_does_not_excuse_a_dependent_that_still_needs_the_package() {
    let installed = [pkg("app/foo-1", "app/bar"), pkg("app/bar-1", "")];
    let err = remove(&installed, &["app/foo"], &[1], &[1]).unwrap_err();
    assert!(
        err.contains("app/foo-1 RDEPEND is unsatisfied") && err.contains("app/bar"),
        "{err}"
    );
}

#[test]
fn removing_a_package_the_profile_requires_is_refused() {
    let installed = [pkg("sys/glibc-2", "")];
    let err = remove(&installed, &["sys/glibc"], &[0], &[0]).unwrap_err();
    assert!(err.contains("root sys/glibc is unsatisfied"), "{err}");
}

#[test]
fn an_any_of_group_keeps_a_package_while_one_alternative_remains() {
    let installed = [
        pkg("app/user-1", "|| ( app/a app/b )"),
        pkg("app/a-1", ""),
        pkg("app/b-1", ""),
    ];
    remove(&installed, &["app/user"], &[1], &[1]).unwrap();
    let err = remove(&installed, &["app/user"], &[1, 2], &[1, 2]).unwrap_err();
    assert!(err.contains("app/user-1 RDEPEND is unsatisfied"), "{err}");
}

#[test]
fn a_soname_consumer_keeps_its_provider() {
    let installed = [
        soname(pkg("app/prog-1", ""), &[], &["libfoo.so.1"]),
        soname(pkg("lib/foo-1", ""), &["libfoo.so.1"], &[]),
    ];
    let err = remove(&installed, &["app/prog"], &[1], &[1]).unwrap_err();
    assert!(
        err.contains("app/prog-1 requires missing soname libfoo.so.1"),
        "{err}"
    );
}

#[test]
fn a_removal_must_name_an_installed_build_once() {
    let installed = [pkg("app/foo-1", "")];
    assert!(remove(&installed, &[], &[3], &[3]).is_err());
    assert!(remove(&installed, &[], &[0, 0], &[0]).is_err());
}
