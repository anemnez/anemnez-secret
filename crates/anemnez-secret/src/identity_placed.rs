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

/// One mount, as the kernel lists it: the boot-volume judge's (anemnez-boot-volume, one judge with Fabric's placement).
pub(super) use anemnez_boot_volume::Mount;

/// Where a peer runs from, as the kernel says it: its executable's path, and every mount the kernel lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Placed {
    pub path: String,
    pub mounts: Vec<Mount>,
}

/// Whether a peer placed as `placed` may be judged at all: Ok on the boot volume group, else refused before its file
/// is read. Pure.
///
/// # Errors
/// Unmet, [`PEER_ON_ANOTHER_VOLUME`], naming its mount and its path: it runs from another volume, so it isn't ours.
/// Unread when its path lies on no mount the kernel lists, so nothing was judged.
pub(super) fn guard(placed: &Placed) -> Result<(), IdentityError> {
    match anemnez_boot_volume::placement(&placed.path, &placed.mounts) {
        anemnez_boot_volume::Placement::Boot(_) => Ok(()),
        anemnez_boot_volume::Placement::Elsewhere(mount) => Err(IdentityError::Unmet(format!(
            "{PEER_ON_ANOTHER_VOLUME}: runs from {} ({}, on {}): no product of ours is placed there",
            mount.on, placed.path, mount.from
        ))),
        anemnez_boot_volume::Placement::Unmounted => Err(IdentityError::Unread(format!(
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

    /// Every mount, from the kernel's table as it stands, by the one judge's read.
    fn mounts() -> Result<Vec<Mount>, String> {
        anemnez_boot_volume::kernel_mounts()?.ok_or_else(|| "no mount table on this system".to_owned())
    }
}

#[cfg(test)]
#[path = "identity_placed_tests.rs"]
mod tests;
