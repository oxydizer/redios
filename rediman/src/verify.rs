//! Compare what is on disk with what the package database says is installed.
//! Nothing here writes to the root: it shares the dataset lock and reads
//! through descriptors that cannot leave the root, like every other reader.
use std::{collections::BTreeSet, fs::File, path::Path};

use anyhow::{Result, bail};
#[cfg(test)]
use md5::{Digest, Md5};
use rustix::{
    fs::{AtFlags, FileType, Mode, OFlags, ResolveFlags, openat, openat2, readlinkat, statat},
    io::Errno,
};

use crate::{
    Cli, VerifyArgs, input,
    install::hook_outputs::HookOutputs,
    install::phases,
    lockfile::Lockfile,
    rootfs::Tree,
    solver, transaction,
    vdb::{self, Node, Protect},
};

const APPLIED_LOCK: &str = "var/lib/rediman/rediman.lock";

enum Finding {
    /// A recorded file differs from its package.
    Problem(&'static str, String),
    /// Configuration is meant to change, so a difference is only a note.
    Config(&'static str),
    /// An approved phase function rewrites this file after the merge.
    Hook(&'static str),
}

fn confined(root: &File, path: &Path, flags: OFlags) -> Result<Option<File>> {
    match openat2(
        root,
        path,
        flags | OFlags::CLOEXEC,
        Mode::empty(),
        ResolveFlags::IN_ROOT | ResolveFlags::NO_MAGICLINKS | ResolveFlags::NO_XDEV,
    ) {
        Ok(fd) => Ok(Some(fd.into())),
        Err(Errno::NOENT | Errno::NOTDIR) => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn kind(mode: u32) -> &'static str {
    match FileType::from_raw_mode(mode) {
        FileType::RegularFile => "a file",
        FileType::Directory => "a directory",
        FileType::Symlink => "a symlink",
        FileType::Fifo => "a fifo",
        FileType::BlockDevice | FileType::CharacterDevice => "a device",
        _ => "something else",
    }
}

#[cfg(test)]
fn inspect(
    root: &File,
    path: &Path,
    node: &Node,
    protect: &Protect,
    hook: &BTreeSet<&Path>,
) -> Result<Option<Finding>> {
    inspect_output(root, path, node, protect, |_| hook.contains(path))
}

fn inspect_output(
    root: &File,
    path: &Path,
    node: &Node,
    protect: &Protect,
    observed: impl Fn(Option<&str>) -> bool,
) -> Result<Option<Finding>> {
    let config = protect.protects(path);
    // Configuration and hook output are expected to change. Anything else is damage.
    let differs = |label: &'static str, what: &'static str, md5: Option<&str>| {
        if config {
            Finding::Config(what)
        } else if observed(md5) {
            Finding::Hook(what)
        } else {
            Finding::Problem(label, String::new())
        }
    };
    let missing = || Ok(Some(differs("MISSING", "deleted", None)));
    if matches!(node, Node::Dir) {
        // A directory entry may be a merged-/usr alias, which resolves inside the root.
        let Some(dir) = confined(root, path, OFlags::PATH)? else {
            return missing();
        };
        let mode = rustix::fs::fstat(&dir)?.st_mode;
        return Ok(
            (FileType::from_raw_mode(mode) != FileType::Directory).then(|| {
                Finding::Problem(
                    "TYPE",
                    format!("expected a directory, found {}", kind(mode)),
                )
            }),
        );
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let leaf = path.file_name().expect("CONTENTS paths name a file");
    let Some(parent) = confined(root, parent, OFlags::PATH | OFlags::DIRECTORY)? else {
        return missing();
    };
    let stat = match statat(&parent, leaf, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat) => stat,
        Err(Errno::NOENT) => return missing(),
        Err(err) => return Err(err.into()),
    };
    let found = FileType::from_raw_mode(stat.st_mode);
    let wrong = |expected: &str| {
        Ok(Some(Finding::Problem(
            "TYPE",
            format!("expected {expected}, found {}", kind(stat.st_mode)),
        )))
    };
    match node {
        Node::Obj { md5, .. } => {
            if found != FileType::RegularFile {
                return wrong("a file");
            }
            let file = openat(
                &parent,
                leaf,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let actual = vdb::file_md5(file.into())?;
            if &actual == md5 {
                return Ok(None);
            }
            Ok(Some(differs("MD5-DIGEST", "modified", Some(&actual))))
        }
        Node::Sym { target, .. } => {
            if found != FileType::Symlink {
                return wrong("a symlink");
            }
            let actual = readlinkat(&parent, leaf, Vec::new())?;
            Ok((actual.to_bytes() != target.as_bytes()).then(|| {
                Finding::Problem(
                    "SYM-TARGET",
                    format!("points to {}, expected {target}", actual.to_string_lossy()),
                )
            }))
        }
        Node::Fifo => {
            if found == FileType::Fifo {
                Ok(None)
            } else {
                wrong("a fifo")
            }
        }
        Node::Dev => {
            if matches!(found, FileType::BlockDevice | FileType::CharacterDevice) {
                Ok(None)
            } else {
                wrong("a device")
            }
        }
        Node::Dir => unreachable!("handled above"),
    }
}

pub fn run(cli: &Cli, args: &VerifyArgs) -> Result<()> {
    let _guard = transaction::read_lock(&cli.root)?;
    let target = input::read_target(&cli.root)?;
    let tree = Tree::open(&cli.root)?;
    let inventory = vdb::inventory(&tree, &target.installed)?;
    let protect = if cli.root == Path::new("/") && crate::gentoo::host()? {
        crate::gentoo::protection()?
    } else {
        vdb::protection(&tree)?
    };

    let mut chosen = BTreeSet::new();
    if args.atoms.is_empty() {
        chosen.extend(inventory.keys().cloned());
    } else {
        for atom in &crate::names::resolve(&args.atoms, target.installed.iter(), "not installed")? {
            let parsed = solver::root_atom(atom).map_err(anyhow::Error::msg)?;
            let mut matched = false;
            for pkg in &target.installed {
                if solver::matches_request(&parsed, pkg).map_err(anyhow::Error::msg)? {
                    matched = true;
                    chosen.insert(pkg.cpv.clone());
                }
            }
            if !matched {
                bail!("{atom} is not installed");
            }
        }
    }

    let outputs = HookOutputs::read(&tree)?;
    let (mut files, mut problems, mut config, mut hooks) = (0usize, 0usize, 0usize, 0usize);
    for cpv in &chosen {
        // BINPKGMD5 only selects an extra read-only check. Granting the
        // capability requires a verified GPKG and the pinned binary SHA256.
        #[cfg(feature = "portage-bridge")]
        if cpv == "sys-process/htop-3.5.3"
            && tree
                .read_optional(&Path::new("var/db/pkg").join(cpv).join("BINPKGMD5"))?
                .is_some_and(|bytes| {
                    String::from_utf8_lossy(&bytes).trim() == "c23aacfb15898d1da14fab3fbdea77af"
                })
            && let Err(error) = crate::hooks::bridge::htop::apply(&tree, false)
        {
            problems += 1;
            println!("CAPABILITY {cpv}  /usr/bin/htop {error:#}");
        }
        for (path, node) in &inventory[cpv].contents {
            files += 1;
            match inspect_output(tree.root_fd(), path, node, &protect, |actual| {
                outputs.matches(path, cpv, inventory[cpv].counter, actual)
            })? {
                None => {}
                Some(Finding::Problem(label, detail)) => {
                    problems += 1;
                    println!("{label:<10} {cpv}  /{} {detail}", path.display());
                }
                Some(Finding::Config(what)) => {
                    config += 1;
                    if args.verbose {
                        println!("CONFIG     {cpv}  /{} {what}", path.display());
                    }
                }
                Some(Finding::Hook(what)) => {
                    hooks += 1;
                    if args.verbose {
                        println!("HOOK       {cpv}  /{} {what}", path.display());
                    }
                }
            }
        }
    }
    println!(
        "Checked {} packages and {files} files: {problems} problems, \
         {config} configuration files changed, {hooks} rewritten by approved hooks.",
        chosen.len()
    );

    // Anything below here says how far the database has drifted from rediman's
    // own records, which only matters to the next rediman transaction.
    if args.atoms.is_empty() {
        for stale in phases::stale(&tree, &inventory)? {
            println!(
                "NOTE       removal approval for {} is {}: {}",
                stale.cpv,
                if stale.discard {
                    "discarded by the next transaction"
                } else {
                    "kept but unusable"
                },
                stale.reason
            );
        }
        if let Some(bytes) = tree.read_optional(Path::new(APPLIED_LOCK))? {
            let lock = Lockfile::parse(std::str::from_utf8(&bytes)?)?;
            let drifted: Vec<&str> = lock
                .package
                .iter()
                .filter(|entry| {
                    let md5 = tree
                        .read_optional(&Path::new("var/db/pkg").join(&entry.cpv).join("BINPKGMD5"))
                        .ok()
                        .flatten();
                    md5.is_none_or(|m| String::from_utf8_lossy(&m).trim() != entry.md5)
                })
                .map(|entry| entry.cpv.as_str())
                .collect();
            if !drifted.is_empty() {
                println!(
                    "NOTE       {} of {} packages in the applied lock changed outside rediman{}{}",
                    drifted.len(),
                    lock.package.len(),
                    if args.verbose { ": " } else { "" },
                    if args.verbose {
                        drifted.join(" ")
                    } else {
                        String::new()
                    }
                );
            }
        }
    }
    if problems > 0 {
        bail!("{problems} problems found");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    struct Root {
        dir: tempfile::TempDir,
        fd: File,
    }

    fn root() -> Root {
        let dir = tempfile::tempdir().unwrap();
        let fd = File::open(dir.path()).unwrap();
        Root { dir, fd }
    }

    impl Root {
        fn put(&self, path: &str, data: &[u8]) {
            let full = self.dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            fs::write(full, data).unwrap();
        }
        fn link(&self, path: &str, target: &str) {
            let full = self.dir.path().join(path);
            fs::create_dir_all(full.parent().unwrap()).unwrap();
            symlink(target, full).unwrap();
        }
        fn dir(&self, path: &str) {
            fs::create_dir_all(self.dir.path().join(path)).unwrap();
        }
    }

    fn obj(data: &[u8]) -> Node {
        Node::Obj {
            md5: hex::encode(Md5::digest(data)),
            mtime: 0,
        }
    }

    fn sym(target: &str) -> Node {
        Node::Sym {
            target: target.into(),
            mtime: 0,
        }
    }

    fn verdict(root: &Root, path: &str, node: &Node, config: &[&str], hooks: &[&str]) -> String {
        let hooks: BTreeSet<&Path> = hooks.iter().map(Path::new).collect();
        let protect = Protect::for_test(config);
        match inspect(&root.fd, Path::new(path), node, &protect, &hooks).unwrap() {
            None => "ok".into(),
            Some(Finding::Problem(label, detail)) => format!("{label} {detail}").trim().into(),
            Some(Finding::Config(what)) => format!("CONFIG {what}"),
            Some(Finding::Hook(what)) => format!("HOOK {what}"),
        }
    }

    fn plain(root: &Root, path: &str, node: &Node) -> String {
        verdict(root, path, node, &[], &[])
    }

    #[test]
    fn an_intact_file_symlink_and_directory_pass() {
        let r = root();
        r.put("usr/bin/tool", b"binary");
        r.link("usr/bin/alias", "tool");
        assert_eq!(plain(&r, "usr/bin/tool", &obj(b"binary")), "ok");
        assert_eq!(plain(&r, "usr/bin/alias", &sym("tool")), "ok");
        assert_eq!(plain(&r, "usr/bin", &Node::Dir), "ok");
    }

    #[test]
    fn changed_content_is_reported_as_a_digest_mismatch() {
        let r = root();
        r.put("usr/bin/tool", b"tampered");
        assert_eq!(plain(&r, "usr/bin/tool", &obj(b"binary")), "MD5-DIGEST");
    }

    #[test]
    fn a_missing_file_symlink_or_directory_is_reported() {
        let r = root();
        r.dir("usr/bin");
        assert_eq!(plain(&r, "usr/bin/tool", &obj(b"x")), "MISSING");
        assert_eq!(plain(&r, "usr/bin/alias", &sym("tool")), "MISSING");
        assert_eq!(plain(&r, "usr/share", &Node::Dir), "MISSING");
        assert_eq!(plain(&r, "gone/tool", &obj(b"x")), "MISSING");
    }

    #[test]
    fn a_file_that_changed_type_is_reported_without_following_it() {
        let r = root();
        r.put("usr/real", b"binary");
        r.link("usr/bin/tool", "../real");
        r.dir("usr/bin/dirtool");
        assert_eq!(
            plain(&r, "usr/bin/tool", &obj(b"binary")),
            "TYPE expected a file, found a symlink"
        );
        assert_eq!(
            plain(&r, "usr/bin/dirtool", &obj(b"binary")),
            "TYPE expected a file, found a directory"
        );
        r.put("usr/bin/plain", b"x");
        assert_eq!(
            plain(&r, "usr/bin/plain", &sym("x")),
            "TYPE expected a symlink, found a file"
        );
        assert_eq!(
            plain(&r, "usr/bin/plain", &Node::Dir),
            "TYPE expected a directory, found a file"
        );
    }

    #[test]
    fn a_retargeted_symlink_names_both_targets() {
        let r = root();
        r.link("usr/lib/libz.so", "libz.so.9");
        assert_eq!(
            plain(&r, "usr/lib/libz.so", &sym("libz.so.1")),
            "SYM-TARGET points to libz.so.9, expected libz.so.1"
        );
    }

    #[test]
    fn fifos_and_devices_must_keep_their_type() {
        let r = root();
        r.dir("run");
        let fifo = std::ffi::CString::new(r.dir.path().join("run/pipe").to_str().unwrap()).unwrap();
        // SAFETY: a valid NUL-terminated path in a directory this test owns.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert_eq!(plain(&r, "run/pipe", &Node::Fifo), "ok");
        assert_eq!(
            plain(&r, "run/pipe", &Node::Dev),
            "TYPE expected a device, found a fifo"
        );
        r.put("run/file", b"x");
        assert_eq!(
            plain(&r, "run/file", &Node::Fifo),
            "TYPE expected a fifo, found a file"
        );
    }

    #[test]
    fn protected_configuration_may_change_without_failing() {
        let r = root();
        r.put("etc/app.conf", b"edited by the administrator");
        let original = obj(b"shipped");
        assert_eq!(
            verdict(&r, "etc/app.conf", &original, &["etc"], &[]),
            "CONFIG modified"
        );
        assert_eq!(
            verdict(&r, "etc/missing.conf", &original, &["etc"], &[]),
            "CONFIG deleted"
        );
        // Outside CONFIG_PROTECT the same difference is damage.
        assert_eq!(plain(&r, "etc/app.conf", &original), "MD5-DIGEST");
    }

    #[test]
    fn a_declared_hook_effect_may_differ_but_a_type_change_never_may() {
        let r = root();
        r.put("usr/share/icons/hicolor/icon-theme.cache", b"regenerated");
        let shipped = obj(b"as shipped");
        let path = "usr/share/icons/hicolor/icon-theme.cache";
        assert_eq!(verdict(&r, path, &shipped, &[], &[path]), "HOOK modified");
        assert_eq!(
            verdict(
                &r,
                "usr/share/icons/gone.cache",
                &shipped,
                &[],
                &["usr/share/icons/gone.cache"]
            ),
            "HOOK deleted"
        );
        // An undeclared path is damage, and a declared one that became a symlink still is.
        assert_eq!(
            verdict(&r, path, &shipped, &[], &["usr/share/other"]),
            "MD5-DIGEST"
        );
        r.link("usr/share/icons/linked.cache", "hicolor/icon-theme.cache");
        assert!(
            verdict(
                &r,
                "usr/share/icons/linked.cache",
                &shipped,
                &[],
                &["usr/share/icons/linked.cache"]
            )
            .starts_with("TYPE")
        );
    }

    #[test]
    fn merged_usr_aliases_resolve_inside_the_root() {
        let r = root();
        r.put("usr/lib/libx.so", b"lib");
        r.link("lib", "usr/lib");
        assert_eq!(plain(&r, "lib/libx.so", &obj(b"lib")), "ok");
        assert_eq!(plain(&r, "lib", &Node::Dir), "ok");
    }

    #[test]
    fn symlinks_cannot_lead_the_check_out_of_the_root() {
        let r = root();
        r.put("etc/inside", b"inside");
        // An absolute link means the root's own /, and '..' stops at the root.
        r.link("escape", "/");
        r.link("up", "../../../../..");
        assert_eq!(plain(&r, "escape/etc/inside", &obj(b"inside")), "ok");
        assert_eq!(plain(&r, "up/etc/inside", &obj(b"inside")), "ok");
        assert_eq!(plain(&r, "escape/etc/hostname", &obj(b"x")), "MISSING");
    }

    // ---- the whole command over a synthetic root ----

    fn package_root() -> Root {
        let r = root();
        r.put("usr/bin/foo", b"foo");
        r.link("usr/bin/bar", "foo");
        let md5 = hex::encode(Md5::digest(b"foo"));
        let contents = format!(
            "dir /usr\ndir /usr/bin\nobj /usr/bin/foo {md5} 1\nsym /usr/bin/bar -> foo 1\n"
        );
        for (cpv, extra) in [("app/foo-1", contents.as_str()), ("app/idle-1", "")] {
            let (cat, pf) = cpv.split_once('/').unwrap();
            let dir = format!("var/db/pkg/{cat}/{pf}");
            r.put(&format!("{dir}/SLOT"), b"0\n");
            r.put(&format!("{dir}/EAPI"), b"8\n");
            r.put(&format!("{dir}/CATEGORY"), format!("{cat}\n").as_bytes());
            r.put(&format!("{dir}/PF"), format!("{pf}\n").as_bytes());
            r.put(&format!("{dir}/repository"), b"gentoo\n");
            r.put(&format!("{dir}/CONTENTS"), extra.as_bytes());
            r.put(&format!("{dir}/COUNTER"), b"1\n");
        }
        r
    }

    fn verify_root(r: &Root, atoms: &[&str]) -> Result<()> {
        let root = r.dir.path().to_str().unwrap();
        let cli = <Cli as clap::Parser>::parse_from(["rediman", "--root", root, "verify"]);
        let args = VerifyArgs {
            atoms: atoms.iter().map(|s| s.to_string()).collect(),
            verbose: false,
        };
        run(&cli, &args)
    }

    #[test]
    fn verify_passes_an_intact_root_and_fails_a_damaged_one() {
        let r = package_root();
        verify_root(&r, &[]).unwrap();
        r.put("usr/bin/foo", b"damaged");
        let err = verify_root(&r, &[]).unwrap_err().to_string();
        assert!(err.contains("1 problems found"), "{err}");
    }

    #[test]
    fn verify_can_be_limited_to_named_packages() {
        let r = package_root();
        r.put("usr/bin/foo", b"damaged");
        verify_root(&r, &["app/idle"]).unwrap();
        assert!(verify_root(&r, &["app/foo"]).is_err());
        let err = verify_root(&r, &["app/absent"]).unwrap_err().to_string();
        assert!(err.contains("app/absent is not installed"), "{err}");
    }

    #[test]
    fn verify_does_not_write_to_the_root() {
        let r = package_root();
        let before = snapshot(r.dir.path());
        verify_root(&r, &[]).unwrap();
        assert_eq!(snapshot(r.dir.path()), before);
    }

    fn snapshot(dir: &Path) -> Vec<(PathBuf, u64, std::time::SystemTime)> {
        let mut found = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(path) = stack.pop() {
            for entry in fs::read_dir(&path).unwrap() {
                let entry = entry.unwrap();
                let meta = fs::symlink_metadata(entry.path()).unwrap();
                if meta.is_dir() {
                    stack.push(entry.path());
                }
                found.push((entry.path(), meta.len(), meta.modified().unwrap()));
            }
        }
        found.sort();
        found
    }
}
