//! The peer reads, through the kernel on a real socket pair: each names this process, which is at both ends.

use std::os::fd::AsFd;

/// The whole token is the kernel's eight words, and its pid word is the process at the other end: here, this one.
#[cfg(target_os = "macos")]
#[test]
fn a_peers_token_is_eight_words_naming_that_process() {
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let words = super::audit_token_words(ours.as_fd()).expect("a connected socket has a peer token");
    assert_eq!(super::audit_token(ours.as_fd()).expect("its bytes").len(), 32, "eight u32s");
    let me = i32::try_from(std::process::id()).expect("a pid");
    assert_eq!((words[5] as i32, super::peer_pid(ours.as_fd())), (me, Ok(me)), "word 5 is the pid");
}

/// The euid read is the user the peer runs as (here our own), the read a uid wall stands on.
#[test]
fn a_peers_euid_is_the_user_it_runs_as() {
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    // SAFETY: geteuid has no preconditions.
    assert_eq!(super::peer_euid(ours.as_fd()), Ok(unsafe { libc::geteuid() }));
}

/// A descriptor that isn't a connected local socket answers no uid: an error, never a uid a wall would admit.
#[test]
fn no_connected_peer_reads_no_uid() {
    let file = tempfile_free_fd();
    let said = super::peer_euid(file.as_fd()).expect_err("a plain file has no peer");
    assert!(said.contains("its peer's uid cannot be read"), "{said}");
}

/// A plain file's descriptor, made without a dependency: the leaf takes libc alone, its rows included.
fn tempfile_free_fd() -> std::fs::File {
    std::fs::File::open("/dev/null").expect("/dev/null opens")
}
