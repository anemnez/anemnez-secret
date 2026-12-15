//! The judge, on MB16's table as it stood (2026-12-15), and on the kernel's own.

use super::*;

/// MB16's table: the boot disk is disk3; disk1 is the iBoot system container; disk5 is AIML; an autofs map sits under
/// Data.
fn mounts() -> Vec<Mount> {
    [
        ("/", "/dev/disk3s1s1"),
        ("/System/Volumes/Data", "/dev/disk3s5"),
        ("/System/Volumes/Preboot", "/dev/disk3s2"),
        ("/System/Volumes/xarts", "/dev/disk1s2"),
        ("/System/Volumes/Data/home", "map auto_home"),
        ("/System/Volumes/Data/mnt", "/dev/disk30s1"),
        ("/nix", "/dev/disk3s7"),
        ("/Volumes/AIML", "/dev/disk5s1"),
        ("/Volumes/Untitled", "/dev/disk7s1"),
    ]
    .map(|(on, from)| Mount::new(on, from))
    .to_vec()
}

fn on(path: &str, mounts: &[Mount]) -> Option<String> {
    mount_of(path, mounts).map(|m| m.on.clone())
}

/// A path lies on the longest mount above it, matched at a path boundary, never a mount whose name it only begins with.
#[test]
fn a_path_lies_on_the_longest_mount_above_it_at_a_boundary() {
    let mounts = mounts();
    let at = |path| on(path, &mounts);
    assert_eq!(at("/Volumes/AIML/anemnez/build/target/debug/t").as_deref(), Some("/Volumes/AIML"));
    assert_eq!(at("/Volumes/AIML").as_deref(), Some("/Volumes/AIML"));
    assert_eq!(at("/Volumes/AIMLx/t").as_deref(), Some("/"), "a mount it only begins with isn't its mount");
    assert_eq!(at("/System/Volumes/Data/Users/x/t").as_deref(), Some("/System/Volumes/Data"));
    assert_eq!(at("/Users/x/.anemnez/bin/stoa").as_deref(), Some("/"));
    assert_eq!(at("relative/t"), None);
    assert_eq!(on("/Users/x/t", &[]), None);
}

/// The group is what each mount comes from, never where it is mounted: under `/System/Volumes/` an autofs map, a disk
/// mounted below Data and the iBoot container are each elsewhere, and a volume of the boot disk mounted anywhere
/// (`/nix`) is in it. Red with the group decided by mount-point text.
#[test]
fn the_boot_group_is_what_a_mount_comes_from_never_where_it_is_mounted() {
    let mounts = mounts();
    for boot in ["/Users/x/.anemnez/bin/stoa", "/System/Volumes/Data/Users/x/t", "/private/var/t", "/nix/store/x/p"] {
        assert!(matches!(placement(boot, &mounts), Placement::Boot(_)), "{boot}");
    }
    for elsewhere in [
        "/System/Volumes/Data/home/x/peer",
        "/System/Volumes/Data/mnt/peer",
        "/System/Volumes/xarts/p",
        "/Volumes/AIML/anemnez/build/t",
        "/Volumes/Untitled/peer",
    ] {
        assert!(matches!(placement(elsewhere, &mounts), Placement::Elsewhere(_)), "{elsewhere}");
    }
    assert_eq!(placement("relative/t", &mounts), Placement::Unmounted);
    assert_eq!(whole_disk("/dev/disk3s1s1"), Some("/dev/disk3"));
    assert_eq!(whole_disk("/dev/disk30s1"), Some("/dev/disk30"));
    assert_eq!(whole_disk("map auto_home"), None);
    assert_eq!(whole_disk("/dev/disk"), None);
}

/// The kernel's own table, read without asking any file system, holds the root and places it on the boot group.
#[cfg(target_os = "macos")]
#[test]
fn the_kernels_table_holds_the_root_on_the_boot_group() {
    let mounts = kernel_mounts().expect("the table reads").expect("macOS has one");
    assert!(matches!(placement("/", &mounts), Placement::Boot(_)), "{mounts:?}");
}

/// A table with no root (a short read that still returned rows) can't judge the group, so every path's place is
/// unknown, never "elsewhere": each consumer says it unread, not a wrong reason (G's nit no-root-is-unknown). Red with
/// the rootless table judged, which says Elsewhere.
#[test]
fn a_table_with_no_root_leaves_every_place_unknown() {
    let rootless: Vec<Mount> = mounts().into_iter().filter(|m| m.on != "/").collect();
    for path in ["/System/Volumes/Data/Users/x/t", "/Volumes/AIML/t", "/Users/x/t"] {
        assert_eq!(placement(path, &rootless), Placement::Unmounted, "{path}");
    }
}
