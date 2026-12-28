//! An anonymous tmpfs retains package T between phases. The parent holds a
//! detached mount fd; only the short-lived bwrap child's private namespace
//! ever attaches it to a pathname. The last session/child releases the pages.
use anyhow::{Context, Result, anyhow};
use std::{
    ffi::{CStr, CString},
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::ffi::OsStrExt,
    },
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
};

static ACTIVE: Mutex<Weak<File>> = Mutex::new(Weak::new());

fn check(result: libc::c_long) -> io::Result<libc::c_long> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn tmpfs() -> Result<File> {
    // Linux mount UAPI from linux/mount.h. Keeping this mount detached avoids
    // adding an installation-specific mount to the caller's mount namespace.
    const FSCONFIG_SET_STRING: u32 = 1;
    const FSCONFIG_CMD_CREATE: u32 = 6;
    unsafe {
        let context =
            File::from_raw_fd(
                check(libc::syscall(libc::SYS_fsopen, c"tmpfs".as_ptr(), 1u32))? as RawFd,
            );
        for (name, value) in [
            (c"size", c"256m"),
            (c"nr_inodes", c"32768"),
            (c"mode", c"0700"),
        ] {
            check(libc::syscall(
                libc::SYS_fsconfig,
                context.as_raw_fd(),
                FSCONFIG_SET_STRING,
                name.as_ptr(),
                value.as_ptr(),
                0,
            ))?;
        }
        check(libc::syscall(
            libc::SYS_fsconfig,
            context.as_raw_fd(),
            FSCONFIG_CMD_CREATE,
            std::ptr::null::<u8>(),
            std::ptr::null::<u8>(),
            0,
        ))?;
        let flags = libc::MOUNT_ATTR_NOSUID | libc::MOUNT_ATTR_NODEV;
        Ok(File::from_raw_fd(check(libc::syscall(
            libc::SYS_fsmount,
            context.as_raw_fd(),
            1u32,
            flags,
        ))? as RawFd))
    }
}

pub(super) struct Workspace {
    // Drop this directory while the mount fd in its /proc/self/fd path lives.
    session: tempfile::TempDir,
    mount: Arc<File>,
}

impl Workspace {
    pub fn new() -> Result<Self> {
        let mut shared = ACTIVE
            .lock()
            .map_err(|_| anyhow!("hook workspace lock poisoned"))?;
        let mount = match shared.upgrade() {
            Some(active) => active,
            None => {
                let active = Arc::new(tmpfs().context("allocate bounded anonymous hook tmpfs")?);
                *shared = Arc::downgrade(&active);
                active
            }
        };
        let session = tempfile::tempdir_in(format!("/proc/self/fd/{}", mount.as_raw_fd()))?;
        fs::create_dir(session.path().join("temp"))?;
        Ok(Self { session, mount })
    }

    pub fn directory(&self) -> &Path {
        self.session.path()
    }
    pub fn attach(&self, scratch: &Path) -> Result<(Attachment, PathBuf)> {
        let path = CString::new(scratch.as_os_str().as_bytes())?;
        let session = scratch.join(self.session.path().file_name().expect("named session"));
        Ok((
            Attachment {
                fd: self.mount.as_raw_fd(),
                path,
            },
            session,
        ))
    }
}

pub(super) struct Attachment {
    fd: RawFd,
    path: CString,
}

impl Attachment {
    // Executed between fork and exec. Only mount syscalls and errno handling
    // are permitted here. The caller keeps the source fd and path alive.
    pub fn attach_in_child(&self) -> io::Result<()> {
        const OPEN_TREE_CLONE: u32 = 1;
        const MOVE_MOUNT_F_EMPTY_PATH: u32 = 4;
        let empty: &CStr = c"";
        unsafe {
            check(libc::unshare(libc::CLONE_NEWNS).into())?;
            check(
                libc::mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    libc::MS_PRIVATE | libc::MS_REC,
                    std::ptr::null(),
                )
                .into(),
            )?;
            let branch = check(libc::syscall(
                libc::SYS_open_tree,
                self.fd,
                empty.as_ptr(),
                OPEN_TREE_CLONE | libc::O_CLOEXEC as u32 | libc::AT_EMPTY_PATH as u32,
            ))? as RawFd;
            let result = check(libc::syscall(
                libc::SYS_move_mount,
                branch,
                empty.as_ptr(),
                libc::AT_FDCWD,
                self.path.as_ptr(),
                MOVE_MOUNT_F_EMPTY_PATH,
            ));
            libc::close(branch);
            result?;
        }
        Ok(())
    }
}
