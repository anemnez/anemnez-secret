//! Whether a path lies on the boot volume group, judged from the kernel's mount table without touching any path on it
//! (D m/96016; one judge for anemnez-secret's guarded peer and Fabric's placement, G's should `one-judge`, F m/100033).
//!
//! The mount a path lies on is the longest mount point the kernel lists that is the path or a directory above it, by
//! text. That mount is in the boot volume group when the kernel says it comes from the same whole disk as the mount at
//! `/` (`f_mntfromname`), never by its mount point's text: an autofs map or a disk mounted under
//! `/System/Volumes/Data` comes from elsewhere, and a volume of the boot disk mounted anywhere (`/nix`) is in it. So
//! the boundary is the boot disk's container: any APFS volume in it, including one an admin adds and mounts under
//! `/Volumes`, is in the group (G's nit on n-guarded-peer). With no root in the table, nothing is.
//!
//! The table is read with `getfsstat` and `MNT_NOWAIT`, so no file system is asked and no removable volume is touched:
//! reading where a peer runs from never raises a Files and Folders prompt (MB16, 2026-12-14).

/// One mount, as the kernel lists it: where it is mounted (`f_mntonname`) and what it comes from (`f_mntfromname`:
/// `/dev/disk3s5`, or `map auto_home` for an autofs map).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// Where it is mounted.
    pub on: String,
    /// What it comes from.
    pub from: String,
}

impl Mount {
    /// A mount `on` a point, coming `from` a device.
    #[must_use]
    pub fn new(on: impl Into<String>, from: impl Into<String>) -> Mount {
        Mount { on: on.into(), from: from.into() }
    }
}

/// Where a path lies, judged against a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Placement<'a> {
    /// On the boot volume group, on this mount.
    Boot(&'a Mount),
    /// On another volume: this mount.
    Elsewhere(&'a Mount),
    /// On no mount the table lists (a relative path, or an empty table), or the table holds no root to judge the group
    /// by (a short read): where it lies is unknown, never "elsewhere" (G's nit no-root-is-unknown).
    Unmounted,
}

/// The mount `path` lies on: the longest mount point that is `path` itself or a directory above it, by text. None
/// when no mount covers it (a relative path, or no mounts read). Pure.
#[must_use]
pub fn mount_of<'a>(path: &str, mounts: &'a [Mount]) -> Option<&'a Mount> {
    if !path.starts_with('/') {
        return None;
    }
    let under = |m: &str| m == "/" || path == m || path.strip_prefix(m).is_some_and(|rest| rest.starts_with('/'));
    mounts.iter().filter(|m| under(&m.on)).max_by_key(|m| m.on.len())
}

/// The whole disk a device names: `/dev/disk3` for `/dev/disk3s1s1` or `/dev/disk3s5`. None for what isn't a disk (an
/// autofs map, devfs, a network share). Pure.
#[must_use]
pub fn whole_disk(from: &str) -> Option<&str> {
    let rest = from.strip_prefix("/dev/disk")?;
    let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
    (digits > 0).then(|| &from[.."/dev/disk".len() + digits])
}

/// Whether `mount` is in the boot volume group: it comes from the same whole disk as the mount at `/`, by what the
/// kernel says each comes from, never by where it is mounted. Pure.
#[must_use]
pub fn on_boot_group(mount: &Mount, mounts: &[Mount]) -> bool {
    let root = mounts.iter().find(|m| m.on == "/").and_then(|m| whole_disk(&m.from));
    root.is_some_and(|root| whole_disk(&mount.from) == Some(root))
}

/// Where `path` lies by `mounts`: on the boot volume group, on another volume, or unknown (on no mount listed, or a
/// table with no root, so the group can't be judged). Pure.
#[must_use]
pub fn placement<'a>(path: &str, mounts: &'a [Mount]) -> Placement<'a> {
    if !mounts.iter().any(|m| m.on == "/") {
        return Placement::Unmounted;
    }
    match mount_of(path, mounts) {
        Some(mount) if on_boot_group(mount, mounts) => Placement::Boot(mount),
        Some(mount) => Placement::Elsewhere(mount),
        None => Placement::Unmounted,
    }
}

/// The kernel's mount table as it stands (`getfsstat`, `MNT_NOWAIT`: no file system is asked). None off macOS, where
/// there is no boot volume group to hold.
///
/// # Errors
/// The table can't be read.
pub fn kernel_mounts() -> Result<Option<Vec<Mount>>, String> {
    #[cfg(target_os = "macos")]
    {
        mac::mounts().map(Some)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(None)
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use super::Mount;

    /// Every mount, from the kernel's table as it stands.
    pub(super) fn mounts() -> Result<Vec<Mount>, String> {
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

    /// A C string held in a fixed array, read only up to its NUL and never past the array.
    fn text(field: &[libc::c_char]) -> String {
        let bytes: Vec<u8> = field.iter().map(|c| c.to_ne_bytes()[0]).collect();
        std::ffi::CStr::from_bytes_until_nul(&bytes)
            .map_or_else(|_| String::from_utf8_lossy(&bytes).into_owned(), |s| s.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
