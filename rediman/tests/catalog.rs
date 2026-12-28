//! Exercise the client-facing JSON contract without trusting or fetching archives.
use serde_json::Value;
use std::{fs, process::Command};

#[test]
fn preview_orders_the_request_first_and_refuses_stale_indexes() {
    let root = tempfile::tempdir().unwrap();
    fs::create_dir_all(root.path().join("var/db/pkg")).unwrap();
    let index = root.path().join("Packages");
    let mut packages = String::from("PACKAGES: 2\nTIMESTAMP: 42\nREPO: gentoo\n");
    // Put the dependency first in the index. The request has a subslot.
    for (name, slot, depends, size) in [("lib", "0", "", 12), ("gui", "1/2", "app/lib", 34)] {
        packages.push_str(&format!(
            "\nCPV: app/{name}-1\nSLOT: {slot}\nRDEPEND: {depends}\nPATH: app/{name}.gpkg.tar\n\
             SIZE: {size}\nBUILD_TIME: 1\nBUILD_ID: 1\nMD5: {0:032}\nSHA1: {0:040}\n",
            0
        ));
    }
    fs::write(&index, &packages).unwrap();
    let run = |verb: &str, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_rediman"))
            .arg("--root")
            .arg(root.path())
            .arg("--cache")
            .arg(root.path().join("cache"))
            .args([
                "--offline",
                verb,
                "--binhost",
                "https://example.invalid/",
                "--index",
            ])
            .arg(&index)
            .args(args)
            .output()
            .unwrap()
    };
    let search = run("search", &["GUI"]);
    assert!(search.status.success());
    assert_eq!(search.stdout, b"app/gui:1 1\n");
    let catalog = run("catalog", &[]);
    assert!(
        catalog.status.success(),
        "{}",
        String::from_utf8_lossy(&catalog.stderr)
    );
    let listing: Value = serde_json::from_slice(&catalog.stdout).unwrap();
    let args = [
        "app/gui:1",
        "--target-hash",
        listing["target_hash"].as_str().unwrap(),
        "--index-hash",
        listing["index_hash"].as_str().unwrap(),
    ];
    let preview = run("plan-install", &args);
    assert!(
        preview.status.success(),
        "{}",
        String::from_utf8_lossy(&preview.stderr)
    );
    let plan: Value = serde_json::from_slice(&preview.stdout).unwrap();
    assert_eq!(plan["bytes"], 46);
    assert_eq!(plan["changes"].as_array().unwrap().len(), 2);
    assert_eq!(plan["changes"][0]["kind"], "Requested");
    assert_eq!(plan["changes"][0]["name"], "app/gui:1/2");
    assert_eq!(plan["changes"][1]["kind"], "Dependency");
    assert_eq!(plan["changes"][1]["name"], "app/lib:0");

    fs::write(&index, packages.replace("SIZE: 34", "SIZE: 35")).unwrap();
    let stale = run("plan-install", &args);
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("Package index changed"));
    assert!(!root.path().join("cache").exists());
}

#[test]
fn installed_queries_use_only_the_explicit_root() {
    let root = tempfile::tempdir().unwrap();
    let entry = root.path().join("var/db/pkg/app/demo-2");
    fs::create_dir_all(&entry).unwrap();
    for (field, value) in [
        ("SLOT", "1/2"),
        ("EAPI", "8"),
        ("repository", "gentoo"),
        ("RDEPEND", "app/lib"),
        (
            "CONTENTS",
            "obj /usr/bin/demo d41d8cd98f00b204e9800998ecf8427e 1\n",
        ),
    ] {
        fs::write(entry.join(field), value).unwrap();
    }
    for (args, expected) in [
        (vec!["info", "demo"], "app/demo-2:1/2::gentoo"),
        (vec!["depends", "app/demo"], "app/lib"),
        (vec!["owns", "/usr/bin/demo"], "app/demo-2"),
        (vec!["doctor"], "Installed packages: 1"),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_rediman"))
            .args(args)
            .arg("--root")
            .arg(root.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains(expected));
    }
}
