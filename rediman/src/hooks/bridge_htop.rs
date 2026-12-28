//! One measured file capability. No executable name, capability mask or
//! destination supplied by the worker is ever accepted by the supervisor.
use crate::rootfs::Tree;
use anyhow::{Context, Result, ensure};
use rustix::fs::{OFlags, XattrFlags, fgetxattr, fsetxattr};
use sha2::{Digest, Sha256};
use std::{io::Read, os::unix::fs::MetadataExt, path::Path};

pub const ARCHIVE: &str = "89ee4282ca0f7c27c4085b2e195f24dfed794b903ef8d78d04864ee64cd5d14555586289b0d4e7119b9df1342793faa31abeec9cac260dcd6828daeb3d9fe905";
const BINARY: &str = "221437a792500faefb496d5362296a5a31c1704047f0e2b7f354db41d4b1ded5";
// Linux VFS_CAP_REVISION_2, effective flag, CAP_SYS_PTRACE permitted.
const CAP: [u8; 20] = [1, 0, 0, 2, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

pub fn apply(tree: &Tree, install: bool) -> Result<()> {
    let fd = tree
        .physical(
            Path::new("usr/bin/htop"),
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK,
        )?
        .context("missing htop executable")?;
    let st = fd.metadata()?;
    ensure!(
        st.is_file()
            && st.uid() == 0
            && st.gid() == 0
            && st.mode() & 0o7777 == 0o755
            && st.nlink() == 1
            && st.len() == 355648,
        "invalid htop executable metadata"
    );
    let mut bytes = Vec::new();
    (&fd).take(355649).read_to_end(&mut bytes)?;
    ensure!(
        hex::encode(Sha256::digest(bytes)) == BINARY,
        "htop executable differs from the reviewed binary"
    );
    if install {
        fsetxattr(&fd, "security.capability", &CAP, XattrFlags::CREATE)
            .context("apply reviewed htop capability")?;
    }
    let mut bytes = [0u8; 20];
    let len = fgetxattr(&fd, "security.capability", &mut bytes)?;
    ensure!(len == CAP.len() && bytes == CAP, "htop capability mismatch");
    Ok(())
}

// Both fcaps calls become read-only verification. A different argument or a
// missing xattr fails the real phase. The worker never gets CAP_SETFCAP.
pub const VERIFY: &str = r#"#!/usr/bin/python3.14 -I
import os, sys
args = sys.argv[1:]
if args[:1] == ["-v"]:
    args = args[1:]
if args != ["cap_sys_ptrace=ep", "/usr/bin/htop"]:
    raise SystemExit(1)
if os.getxattr("/usr/bin/htop", "security.capability", follow_symlinks=False).hex() != "0100000200000800000000000000000000000000":
    raise SystemExit(1)
"#;
