//! a-guarded-peer-is-never-opened (D m/96016, ergon:F/peer-check-on-removable-volume): a peer that runs from a volume
//! outside the boot volume group is refused before anything reads its file.
//!
//! Every product of ours is placed on the boot volume: the daemons in fabricd's instances, and the CLIs in
//! `~/.anemnez/bin`. What runs from another volume is a build or a test binary, so where it runs from already says it
//! isn't ours. Judging its signature would open its file, and on a removable volume that open raises a Files and
//! Folders prompt for the judging daemon (MB16, 2026-12-14). So the peer's path is taken from the kernel by its audit
//! token, and matched by text against the mount table, read without touching any path on it (`getfsstat`,
//! `MNT_NOWAIT`). No open, no stat, no static code. The path only ever lowers standing, never raises it, so a lie about
//! it gains nothing.

use super::IdentityError;

/// The refusal of a peer that runs from outside the boot volume group.
pub(super) const PEER_ON_ANOTHER_VOLUME: &str = "peer-on-another-volume";

/// Where a peer runs from, as the kernel says it: its executable's path, and every mount point the kernel lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Placed {
    pub path: String,
    pub mounts: Vec<String>,
}

/// The mount `path` lies on: the longest mount point that is `path` itself or a directory above it, by text. None
/// when no mount covers it (a relative path, or no mounts read). Pure.
pub(super) fn mount_of<'a>(path: &str, mounts: &'a [String]) -> Option<&'a str> {
    if !path.starts_with('/') {
        return None;
    }
    let under = |m: &str| m == "/" || path == m || path.strip_prefix(m).is_some_and(|rest| rest.starts_with('/'));
    mounts.iter().map(String::as_str).filter(|m| under(m)).max_by_key(|m| m.len())
}

/// Whether a mount point is one of the boot volume group's: the system volume at `/`, or one of its group's at
/// `/System/Volumes/...` (Data, Preboot, VM, …). Pure.
fn boot_group(mount: &str) -> bool {
    mount == "/" || mount.starts_with("/System/Volumes/")
}

/// Whether a peer placed as `placed` may be judged at all: Ok on the boot volume group, else refused before its file
/// is read. Pure.
///
/// # Errors
/// Unmet, [`PEER_ON_ANOTHER_VOLUME`], naming its mount: it runs from another volume, so it isn't ours. Unread when its
/// path lies on no mount the kernel lists, so nothing was judged.
pub(super) fn guard(placed: &Placed) -> Result<(), IdentityError> {
    match mount_of(&placed.path, &placed.mounts) {
        Some(mount) if boot_group(mount) => Ok(()),
        Some(mount) => Err(IdentityError::Unmet(format!(
            "{PEER_ON_ANOTHER_VOLUME}: runs from {mount}: no product of ours is placed there"
        ))),
        None => Err(IdentityError::Unread(format!(
            "its path {:?} lies on no mount the kernel lists, so where it runs from is unknown",
            placed.path
        ))),
    }
}

/// The kernel's word on where a peer runs from: `proc_pidpath_audittoken` for its path, `getfsstat` with `MNT_NOWAIT`
/// for the mount table. Neither opens or stats a path on any volume.
#[cfg(target_os = "macos")]
pub(super) mod mac {
    use super::Placed;

    /// `PROC_PIDPATHINFO_MAXSIZE` (4 × `MAXPATHLEN`).
    const PATH_MAX_SIZE: usize = 4 * 1024;

    unsafe extern "C" {
        fn proc_pidpath_audittoken(token: *const u8, buffer: *mut libc::c_void, size: u32) -> libc::c_int;
    }

    /// Where the process `token` names runs from.
    ///
    /// # Errors
    /// The kernel gives no path for it (gone, or the token isn't 32 bytes), or the mount table can't be read.
    pub(in crate::identity) fn placed(token: &[u8]) -> Result<Placed, String> {
        Ok(Placed { path: path_of(token)?, mounts: mounts()? })
    }

    fn path_of(token: &[u8]) -> Result<String, String> {
        if token.len() != 32 {
            return Err("an audit token is 32 bytes".to_owned());
        }
        let mut buf = vec![0u8; PATH_MAX_SIZE];
        let size = u32::try_from(buf.len()).map_err(|e| e.to_string())?;
        // SAFETY: `token` is a 32-byte audit_token_t, and `buf` is writable for `size` bytes.
        let len = unsafe { proc_pidpath_audittoken(token.as_ptr(), buf.as_mut_ptr().cast(), size) };
        let len = usize::try_from(len)
            .ok()
            .filter(|l| *l > 0 && *l <= buf.len())
            .ok_or_else(|| format!("its path can't be read from the kernel: {}", std::io::Error::last_os_error()))?;
        buf.truncate(len);
        String::from_utf8(buf).map_err(|_| "its path isn't UTF-8".to_owned())
    }

    /// Every mount point, from the kernel's table as it stands (`MNT_NOWAIT`: no file system is asked).
    fn mounts() -> Result<Vec<String>, String> {
        let read = |buf: *mut libc::statfs, bytes: libc::c_int| {
            // SAFETY: `buf` is null with `bytes` 0 (a count), or writable for `bytes` bytes of statfs.
            unsafe { libc::getfsstat(buf, bytes, libc::MNT_NOWAIT) }
        };
        let count = usize::try_from(read(std::ptr::null_mut(), 0))
            .map_err(|_| format!("the mount table can't be read: {}", std::io::Error::last_os_error()))?;
        // Room for mounts made between the count and the read.
        // SAFETY: statfs is plain data, valid all zero.
        let mut table: Vec<libc::statfs> = vec![unsafe { std::mem::zeroed() }; count + 8];
        let bytes =
            libc::c_int::try_from(table.len() * std::mem::size_of::<libc::statfs>()).map_err(|e| e.to_string())?;
        let read = usize::try_from(read(table.as_mut_ptr(), bytes))
            .map_err(|_| format!("the mount table can't be read: {}", std::io::Error::last_os_error()))?;
        table.truncate(read);
        Ok(table
            .iter()
            .map(|fs| {
                // SAFETY: f_mntonname is a NUL-terminated C string within its array, as getfsstat fills it.
                unsafe { std::ffi::CStr::from_ptr(fs.f_mntonname.as_ptr()) }.to_string_lossy().into_owned()
            })
            .collect())
    }
}

#[cfg(test)]
#[path = "identity_placed_tests.rs"]
mod tests;
