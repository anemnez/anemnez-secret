//! a-guarded-peer-is-never-opened (D m/96016, ergon:F/peer-check-on-removable-volume): a peer that runs from a volume
//! outside the boot volume group is refused before anything reads its file.
//!
//! Every product of ours is placed on the boot volume: the daemons in fabricd's instances, and the CLIs in
//! `~/.anemnez/bin`. What runs from another volume is a build or a test binary, so where it runs from already says it
//! isn't ours. Judging its signature would open its file, and on a removable volume that open raises a Files and
//! Folders prompt for the judging daemon (MB16, 2026-12-14). So the peer's path is taken from the kernel by its audit
//! token, and matched by text against the mount table, read without touching any path on it (`getfsstat`,
//! `MNT_NOWAIT`). Its mount is in the boot volume group when the kernel says it comes from the same disk as `/`
//! (`f_mntfromname`, whole disk), never by its mount point's text: an autofs map or a disk mounted under
//! `/System/Volumes/Data` comes from elsewhere (I's should on n-guarded-peer). No open, no stat, no static code. The path only ever lowers standing, never raises it, so a lie about
//! it gains nothing.

use super::IdentityError;

/// The refusal of a peer that runs from outside the boot volume group.
pub(super) const PEER_ON_ANOTHER_VOLUME: &str = "peer-on-another-volume";

/// One mount, as the kernel lists it: where it is mounted (`f_mntonname`) and what it comes from (`f_mntfromname`,
/// `/dev/disk3s5`, or `map auto_home` for an autofs map).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Mount {
    pub on: String,
    pub from: String,
}

/// Where a peer runs from, as the kernel says it: its executable's path, and every mount the kernel lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Placed {
    pub path: String,
    pub mounts: Vec<Mount>,
}

/// The mount `path` lies on: the longest mount point that is `path` itself or a directory above it, by text. None
/// when no mount covers it (a relative path, or no mounts read). Pure.
pub(super) fn mount_of<'a>(path: &str, mounts: &'a [Mount]) -> Option<&'a Mount> {
    if !path.starts_with('/') {
        return None;
    }
    let under = |m: &str| m == "/" || path == m || path.strip_prefix(m).is_some_and(|rest| rest.starts_with('/'));
    mounts.iter().filter(|m| under(&m.on)).max_by_key(|m| m.on.len())
}

/// The whole disk a device names: `/dev/disk3` for `/dev/disk3s1s1` or `/dev/disk3s5`. None for what isn't a disk
/// (an autofs map, devfs, a network share). Pure.
fn whole_disk(from: &str) -> Option<&str> {
    let rest = from.strip_prefix("/dev/disk")?;
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    (digits > 0).then(|| &from[.."/dev/disk".len() + digits])
}

/// Whether `mount` is in the boot volume group: it comes from the same whole disk as the mount at `/`, by what the
/// kernel says each comes from, never by where it is mounted. Pure.
fn boot_group(mount: &Mount, mounts: &[Mount]) -> bool {
    let root = mounts.iter().find(|m| m.on == "/").and_then(|m| whole_disk(&m.from));
    root.is_some_and(|root| whole_disk(&mount.from) == Some(root))
}

/// Whether a peer placed as `placed` may be judged at all: Ok on the boot volume group, else refused before its file
/// is read. Pure.
///
/// # Errors
/// Unmet, [`PEER_ON_ANOTHER_VOLUME`], naming its mount and its path: it runs from another volume, so it isn't ours.
/// Unread when its path lies on no mount the kernel lists, so nothing was judged.
pub(super) fn guard(placed: &Placed) -> Result<(), IdentityError> {
    match mount_of(&placed.path, &placed.mounts) {
        Some(mount) if boot_group(mount, &placed.mounts) => Ok(()),
        Some(mount) => Err(IdentityError::Unmet(format!(
            "{PEER_ON_ANOTHER_VOLUME}: runs from {} ({}, on {}): no product of ours is placed there",
            mount.on, placed.path, mount.from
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
    use super::{Mount, Placed};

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
        // An audit_token_t is eight u32s: copied into one, so the kernel reads it aligned (I's nit).
        let mut words = [0u32; 8];
        for (word, bytes) in words.iter_mut().zip(token.as_chunks::<4>().0) {
            *word = u32::from_ne_bytes(*bytes);
        }
        let mut buf = vec![0u8; PATH_MAX_SIZE];
        let size = u32::try_from(buf.len()).map_err(|e| e.to_string())?;
        // SAFETY: `words` is an aligned audit_token_t, and `buf` is writable for `size` bytes.
        let len = unsafe { proc_pidpath_audittoken(words.as_ptr().cast(), buf.as_mut_ptr().cast(), size) };
        let len = usize::try_from(len)
            .ok()
            .filter(|l| *l > 0 && *l <= buf.len())
            .ok_or_else(|| format!("its path can't be read from the kernel: {}", std::io::Error::last_os_error()))?;
        buf.truncate(len);
        String::from_utf8(buf).map_err(|_| "its path isn't UTF-8".to_owned())
    }

    /// Every mount, from the kernel's table as it stands (`MNT_NOWAIT`: no file system is asked).
    fn mounts() -> Result<Vec<Mount>, String> {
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
        Ok(table.iter().map(|fs| Mount { on: text(&fs.f_mntonname), from: text(&fs.f_mntfromname) }).collect())
    }

    /// A C string held in a fixed array, read only up to its NUL and never past the array (I's nit).
    fn text(field: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = field.iter().map(|c| c.to_ne_bytes()[0]).collect();
        std::ffi::CStr::from_bytes_until_nul(&bytes)
            .map_or_else(|_| String::from_utf8_lossy(&bytes).into_owned(), |s| s.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
#[path = "identity_placed_tests.rs"]
mod tests;
