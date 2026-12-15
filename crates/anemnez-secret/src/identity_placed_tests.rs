//! a-guarded-peer-is-never-opened (D m/96016): where a peer runs from is read from the kernel, and a peer outside the
//! boot volume group is refused before anything reads its file.

use super::*;

/// This host's table as MB16 had it (2026-12-15): the boot disk is disk3; disk1 is the iBoot system container; disk5
/// is AIML; an autofs map sits under Data.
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
    .map(|(on, from)| Mount { on: on.to_owned(), from: from.to_owned() })
    .to_vec()
}

fn on(path: &str, mounts: &[Mount]) -> Option<String> {
    mount_of(path, mounts).map(|m| m.on.clone())
}

fn placed(path: &str) -> Placed {
    Placed { path: path.to_owned(), mounts: mounts() }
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

/// The boot volume group passes; any other volume is Unmet by name, naming its mount; a path on no mount is Unread.
#[test]
fn a_peer_off_the_boot_volume_group_is_refused_naming_its_mount() {
    for boot in ["/Users/x/.anemnez/bin/stoa", "/System/Volumes/Data/Users/x/t", "/private/var/folders/t/peer"] {
        assert_eq!(guard(&placed(boot)), Ok(()), "{boot}");
    }
    let refused = guard(&placed("/Volumes/AIML/anemnez/build/target/debug/deps/t-1")).expect_err("on AIML");
    assert_eq!(
        refused,
        IdentityError::Unmet(format!(
            "{PEER_ON_ANOTHER_VOLUME}: runs from /Volumes/AIML (/Volumes/AIML/anemnez/build/target/debug/deps/t-1, on \
             /dev/disk5s1): no product of ours is placed there"
        ))
    );
    let image = guard(&placed("/Volumes/Untitled/peer")).expect_err("on a disk image");
    assert!(image.why().contains("runs from /Volumes/Untitled"), "{image}");
    assert!(matches!(guard(&Placed { path: "/t".into(), mounts: vec![] }), Err(IdentityError::Unread(_))));
}

/// The group is what each mount comes from, never where it is mounted: under `/System/Volumes/` an autofs map, a disk
/// mounted below Data and the iBoot container are each refused, and a volume of the boot disk mounted anywhere (`/nix`)
/// passes. With no root in the table, nothing passes. Red with the group decided by mount-point text.
#[test]
fn the_boot_group_is_what_a_mount_comes_from_never_where_it_is_mounted() {
    for elsewhere in ["/System/Volumes/Data/home/x/peer", "/System/Volumes/Data/mnt/peer", "/System/Volumes/xarts/p"] {
        let refused = guard(&placed(elsewhere)).expect_err(elsewhere);
        assert!(matches!(&refused, IdentityError::Unmet(why) if why.starts_with(PEER_ON_ANOTHER_VOLUME)), "{refused}");
    }
    assert_eq!(guard(&placed("/nix/store/x/bin/peer")), Ok(()), "a volume of the boot disk");
    let rootless: Vec<Mount> = mounts().into_iter().filter(|m| m.on != "/").collect();
    let path = "/System/Volumes/Data/Users/x/t";
    assert!(guard(&Placed { path: path.into(), mounts: rootless }).is_err(), "no root: nothing is the boot group");
    assert_eq!(whole_disk("/dev/disk3s1s1"), Some("/dev/disk3"));
    assert_eq!(whole_disk("/dev/disk30s1"), Some("/dev/disk30"));
    assert_eq!(whole_disk("map auto_home"), None);
    assert_eq!(whole_disk("/dev/disk"), None);
}

/// The judgment reads where a peer runs from first, and a peer off the boot volume group is refused there: nothing
/// after it is reached (its code isn't found, its signature isn't read). The same token placed on the boot volume
/// goes on to look for its code, which a made-up token names none of, so it's Unread: the guard alone refused.
#[cfg(target_os = "macos")]
#[test]
fn a_guarded_peer_is_refused_before_its_code_is_looked_for() {
    use crate::identity::running::{Held, Kernel, Running};
    struct At(&'static str);
    impl Kernel for At {
        fn running(&self, _: &[u8]) -> Result<Running, String> {
            panic!("the kernel's status is never read for a guarded peer")
        }
        fn held(&self, _: &[u8], _: &str) -> Result<Held, IdentityError> {
            panic!("its signature is never read for a guarded peer")
        }
        fn placed(&self, _: &[u8]) -> Result<Placed, String> {
            Ok(Placed { path: self.0.to_owned(), mounts: mounts() })
        }
    }
    let token = [0u8; 32];
    let guarded = crate::identity::judged_peer(&token, &At("/Volumes/Untitled/peer")).expect_err("guarded");
    assert!(
        matches!(&guarded, IdentityError::Unmet(why) if why.starts_with(PEER_ON_ANOTHER_VOLUME)),
        "refused where it runs from: {guarded:?}"
    );
    let boot = crate::identity::judged_peer(&token, &At("/Users/x/peer")).expect_err("no such process");
    assert!(matches!(boot, IdentityError::Unread(_)), "on the boot volume it goes on to its code: {boot:?}");
}

/// A socket pair whose peer is this test binary, its audit token, and where the kernel says it runs from.
#[cfg(target_os = "macos")]
fn ours() -> ((std::os::unix::net::UnixStream, std::os::unix::net::UnixStream), Vec<u8>, Placed) {
    use crate::identity::running::Kernel as _;
    use std::os::fd::AsFd;
    let pair = std::os::unix::net::UnixStream::pair().expect("a pair");
    let token = crate::identity::audit_token(pair.0.as_fd()).expect("our audit token");
    let at = crate::identity::running::Mac.placed(&token).expect("the kernel says where we run");
    (pair, token, at)
}

/// The kernel's word, for real: this test binary's own audit token names its own executable, and the mount table
/// holds `/`. Whether it's refused is where cargo built it, and the judgment says exactly what the guard says.
#[cfg(target_os = "macos")]
#[test]
fn the_kernel_names_a_peers_path_and_the_mount_table_without_opening_either() {
    let (_pair, token, at) = ours();
    let exe = std::env::current_exe().expect("our path").canonicalize().expect("canonical");
    assert_eq!(std::path::Path::new(&at.path), exe, "the kernel's path is our executable's");
    assert!(at.mounts.iter().any(|m| m.on == "/"), "the mount table holds the root: {:?}", at.mounts);
    let judged =
        crate::identity::judged_peer(&token, &crate::identity::running::Mac).expect_err("an ad hoc test binary");
    match guard(&at) {
        Ok(()) => assert!(judged.why().contains("not Apple-anchored"), "on the boot volume, judged: {judged}"),
        Err(refused) => assert_eq!(judged, refused, "off it, refused where it runs from"),
    }
}

/// Every reader of a process's code is guarded, not the peer judgment alone (I's must the-claim-is-what-the-code-holds):
/// [`crate::identity::code_of_pid`] and [`crate::identity::signature_of_peer`] say what the guard says for this test
/// binary, refused where it runs from when it was built off the boot group (a build volume), and past the guard
/// otherwise. Red with either reaching its code unguarded, where the binary is off the boot group.
#[cfg(target_os = "macos")]
#[test]
fn every_reader_of_a_process_code_is_guarded() {
    use std::os::fd::AsFd;
    let ((ours, _theirs), _token, at) = ours();
    let by_pid = crate::identity::code_of_pid(std::process::id().cast_signed()).map(|_| ());
    let by_peer = crate::identity::signature_of_peer(ours.as_fd(), "anchor apple").map(|_| ());
    match guard(&at) {
        Err(refused) => {
            assert_eq!(by_pid, Err(refused.why().to_owned()), "code_of_pid, off the boot group");
            assert_eq!(by_peer, Err(refused.why().to_owned()), "signature_of_peer, off the boot group");
        }
        Ok(()) => {
            for said in [by_pid, by_peer].into_iter().filter_map(Result::err) {
                assert!(!said.starts_with(PEER_ON_ANOTHER_VOLUME), "on the boot group, past the guard: {said}");
            }
        }
    }
}
