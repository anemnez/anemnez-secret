//! a-guarded-peer-is-never-opened (D m/96016): where a peer runs from is read from the kernel, and a peer outside the
//! boot volume group is refused before anything reads its file.

use super::*;

fn mounts() -> Vec<String> {
    ["/", "/System/Volumes/Data", "/System/Volumes/Preboot", "/Volumes/AIML", "/Volumes/Untitled"]
        .map(str::to_owned)
        .to_vec()
}

fn placed(path: &str) -> Placed {
    Placed { path: path.to_owned(), mounts: mounts() }
}

/// A path lies on the longest mount above it, matched at a path boundary, never a mount whose name it only begins with.
#[test]
fn a_path_lies_on_the_longest_mount_above_it_at_a_boundary() {
    let mounts = mounts();
    assert_eq!(mount_of("/Volumes/AIML/anemnez/build/target/debug/t", &mounts), Some("/Volumes/AIML"));
    assert_eq!(mount_of("/Volumes/AIML", &mounts), Some("/Volumes/AIML"));
    assert_eq!(mount_of("/Volumes/AIMLx/t", &mounts), Some("/"), "a mount it only begins with isn't its mount");
    assert_eq!(mount_of("/System/Volumes/Data/Users/x/t", &mounts), Some("/System/Volumes/Data"));
    assert_eq!(mount_of("/Users/x/.anemnez/bin/stoa", &mounts), Some("/"));
    assert_eq!(mount_of("relative/t", &mounts), None);
    assert_eq!(mount_of("/Users/x/t", &[]), None);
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
            "{PEER_ON_ANOTHER_VOLUME}: runs from /Volumes/AIML: no product of ours is placed there"
        ))
    );
    let image = guard(&placed("/Volumes/Untitled/peer")).expect_err("on a disk image");
    assert!(image.why().contains("runs from /Volumes/Untitled"), "{image}");
    assert!(matches!(guard(&Placed { path: "/t".into(), mounts: vec![] }), Err(IdentityError::Unread(_))));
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

/// The kernel's word, for real: this test binary's own audit token names its own executable, and the mount table
/// holds `/`. Whether it's refused is where cargo built it, and the judgment says exactly what the guard says.
#[cfg(target_os = "macos")]
#[test]
fn the_kernel_names_a_peers_path_and_the_mount_table_without_opening_either() {
    use crate::identity::running::Kernel as _;
    use std::os::fd::AsFd;
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let token = crate::identity::audit_token(ours.as_fd()).expect("our audit token");
    let at = crate::identity::running::Mac.placed(&token).expect("the kernel says where we run");
    let exe = std::env::current_exe().expect("our path").canonicalize().expect("canonical");
    assert_eq!(std::path::Path::new(&at.path), exe, "the kernel's path is our executable's");
    assert!(at.mounts.iter().any(|m| m == "/"), "the mount table holds the root: {:?}", at.mounts);
    let judged =
        crate::identity::judged_peer(&token, &crate::identity::running::Mac).expect_err("an ad hoc test binary");
    match guard(&at) {
        Ok(()) => assert!(judged.why().contains("not Apple-anchored"), "on the boot volume, judged: {judged}"),
        Err(refused) => assert_eq!(judged, refused, "off it, refused where it runs from"),
    }
}
