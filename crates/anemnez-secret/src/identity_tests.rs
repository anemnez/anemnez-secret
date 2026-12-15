/// G m/15989: the signer is decided by requirement, a team id believed only under the generic anchor.
#[test]
fn a_signer_is_decided_by_requirement_never_by_a_field_alone() {
    use super::{Signer, signer};
    assert_eq!(signer(true, true, None), Signer::Apple, "anchor apple: a platform binary");
    assert_eq!(signer(true, true, Some("X".into())), Signer::Apple, "anchor apple wins over a team field");
    assert_eq!(signer(false, true, Some("ABCDE12345".into())), Signer::Team("ABCDE12345".into()));
    assert_eq!(signer(false, false, Some("ABCDE12345".into())), Signer::AdHoc, "a team field under no anchor");
    assert_eq!(signer(false, true, None), Signer::AdHoc, "the generic anchor naming no team");
    assert_eq!(signer(false, true, Some(String::new())), Signer::AdHoc, "an empty team");
    assert_eq!(signer(false, false, None), Signer::AdHoc);
}

/// G m/15989: a spawned Apple binary reads as Apple by its identifier; once it has exited, its pid is Err, never
/// another process's identity.
#[cfg(target_os = "macos")]
#[test]
fn a_running_apple_binary_reads_as_apple_and_an_exited_pid_is_err() {
    use super::{Signer, code_of_pid};
    let mut sleep = std::process::Command::new("/bin/sleep").arg("30").spawn().expect("spawn sleep");
    let pid = i32::try_from(sleep.id()).expect("a pid");
    let read = code_of_pid(pid);
    drop(sleep.kill());
    drop(sleep.wait());
    let read = read.expect("sleep's code identity");
    assert_eq!(read.process.pid, pid, "the process read is the one asked");
    assert_eq!((read.identifier.as_str(), read.signer), ("com.apple.sleep", Signer::Apple));
    assert!(code_of_pid(pid).is_err(), "an exited pid is Err");
}

/// A file's identity is its signature's (B, D direct 11-23): an Apple binary reads as Apple, and so does its copy,
/// byte for byte, in a directory of the test's own, since the signature travels with the bytes and not the path.
#[cfg(target_os = "macos")]
#[test]
fn a_files_code_identity_is_its_signatures_and_a_copy_keeps_it() {
    use super::{FileIdentity, Signer, code_of_path};
    let apple = FileIdentity { identifier: "com.apple.sleep".into(), signer: Signer::Apple };
    assert_eq!(code_of_path(std::path::Path::new("/bin/sleep")), Ok(apple.clone()));
    let dir = tempfile::tempdir().expect("a temp dir");
    let copy = dir.path().join("sleep");
    std::fs::copy("/bin/sleep", &copy).expect("copy sleep");
    assert_eq!(code_of_path(&copy), Ok(apple), "the copy proves as the original");
}

/// A copy whose bytes changed is no identity, and neither is a file that isn't code or a path with nothing there:
/// each is Err, the direction a guard refuses on.
#[cfg(target_os = "macos")]
#[test]
fn a_changed_copy_a_non_code_file_and_a_missing_path_are_err() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let changed = dir.path().join("sleep");
    let mut bytes = std::fs::read("/bin/sleep").expect("read sleep");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&changed, &bytes).expect("write the changed copy");
    assert!(super::code_of_path(&changed).is_err(), "a changed byte breaks the signature");
    let text = dir.path().join("note.txt");
    std::fs::write(&text, "not code").expect("write a text file");
    assert!(super::code_of_path(&text).is_err(), "a text file is not code");
    assert!(super::code_of_path(&dir.path().join("absent")).is_err(), "nothing there is Err");
}

/// This test binary on disk reads as the linker signed it: ad hoc, never Apple or a team.
#[cfg(target_os = "macos")]
#[test]
fn this_test_binary_on_disk_reads_as_ad_hoc() {
    let me = std::env::current_exe().expect("this test binary's path");
    let read = super::code_of_path(&me).expect("its code identity");
    assert!(!read.identifier.is_empty());
    assert_eq!(read.signer, super::Signer::AdHoc, "{read:?}");
}

/// This test process reads too: its own identifier, signed ad hoc by the linker, never Apple or a team. Built off the
/// boot volume group (a build volume), it is refused where it runs from before its code is read
/// (a-guarded-peer-is-never-opened, `every_reader_of_a_process_code_is_guarded`), so there it says that and no more.
#[cfg(target_os = "macos")]
#[test]
fn this_test_process_reads_as_ad_hoc() {
    let me = i32::try_from(std::process::id()).expect("a pid");
    let read = match super::code_of_pid(me) {
        Err(refused) if refused.starts_with(super::placed::PEER_ON_ANOTHER_VOLUME) => return,
        read => read.expect("this process's code identity"),
    };
    assert!(!read.identifier.is_empty());
    assert_eq!(read.signer, super::Signer::AdHoc, "{read:?}");
    assert_eq!(Some(read.process), super::current(me), "the same process current() names: pid and pidversion");
}

/// House rule 3 (E m/25965, D m/25968): the cache's time is its handed-in clock's, so a row drives it with no
/// sleep. A verified verdict is served from the cache until just before its ttl and checked again at it; a lasting
/// refusal clears at its own, shorter ttl.
#[test]
fn a_verdicts_age_is_read_on_its_handed_in_clock() {
    use std::cell::Cell;
    let manual = anemnez_clock::ManualClock::new();
    let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().expect("a runtime");
    let v =
        super::Verdicts::on(manual.clock(), std::time::Duration::from_secs(600), std::time::Duration::from_secs(60), 8);
    let checks = Cell::new(0);
    let ok = || {
        checks.set(checks.get() + 1);
        Ok(super::Identity { identifier: "ai.anemnez.x".into(), team: "T".into() })
    };
    let refused = || {
        checks.set(checks.get() + 1);
        Err(super::IdentityError::Unmet("its signature names no identifier".to_owned()))
    };
    let _ = v.get_or_check(b"a", ok);
    rt.block_on(manual.advance(std::time::Duration::from_secs(599)));
    let _ = v.get_or_check(b"a", ok);
    assert_eq!(checks.get(), 1, "fresh until its ttl, by the clock");
    rt.block_on(manual.advance(std::time::Duration::from_secs(1)));
    let _ = v.get_or_check(b"a", ok);
    assert_eq!(checks.get(), 2, "at its ttl it is checked again");
    let _ = v.get_or_check(b"b", refused);
    rt.block_on(manual.advance(std::time::Duration::from_secs(59)));
    let _ = v.get_or_check(b"b", refused);
    assert_eq!(checks.get(), 3, "a lasting refusal is kept until its own ttl");
    rt.block_on(manual.advance(std::time::Duration::from_secs(1)));
    let _ = v.get_or_check(b"b", refused);
    assert_eq!(checks.get(), 4, "and checked again at it");
}

/// (D, 2026-11-06) a verdict is checked once per process: a verified identity and a refusal the
/// signature gives are cached per audit token; a transient failure is never cached; another token
/// is another check; a stale verdict is checked again; and the cache keeps to its cap.
#[test]
fn a_process_is_checked_once_and_only_lasting_verdicts_are_kept() {
    use std::cell::Cell;
    let v = super::Verdicts::on(
        anemnez_clock::Clock::system(),
        std::time::Duration::from_secs(600),
        std::time::Duration::from_secs(60),
        2,
    );
    let runs = Cell::new(0);
    let ok = || {
        runs.set(runs.get() + 1);
        Ok(super::Identity { team: "TEAM".into(), identifier: "ai.anemnez.x".into() })
    };
    assert!(v.get_or_check(b"tok-a", ok).is_ok());
    assert!(v.get_or_check(b"tok-a", ok).is_ok());
    assert_eq!(runs.get(), 1, "verified: checked once");
    let refused = || {
        runs.set(runs.get() + 1);
        Err(super::IdentityError::Unmet("ai.anemnez.x does not run with the hardened runtime".to_owned()))
    };
    assert!(v.get_or_check(b"tok-b", refused).is_err());
    assert!(v.get_or_check(b"tok-b", refused).is_err());
    assert_eq!(runs.get(), 2, "a lasting refusal: checked once");
    let transient = || {
        runs.set(runs.get() + 1);
        Err(super::IdentityError::Unread("its running code cannot be found (OSStatus -67068)".to_owned()))
    };
    let _ = v.get_or_check(b"tok-c", transient);
    let _ = v.get_or_check(b"tok-c", transient);
    assert_eq!(runs.get(), 4, "a transient failure: never cached");
    let swaps = Cell::new(0);
    let swapped = || {
        swaps.set(swaps.get() + 1);
        Err(super::invalid(super::STATIC_CODE_CHANGED))
    };
    let _ = v.get_or_check(b"tok-s", swapped);
    let _ = v.get_or_check(b"tok-s", swapped);
    assert_eq!(swaps.get(), 2, "a binary swapped mid-upgrade: never cached (D m/50377)");
    // D m/50391: the variant decides, never the words. An Unread worded as a signature's refusal is never kept,
    // and an Unmet in words no list holds is: a phrase-reading classifier gets both wrong.
    let worded = || {
        swaps.set(swaps.get() + 1);
        Err(super::IdentityError::Unread("ai.anemnez.x does not run with the hardened runtime".to_owned()))
    };
    let _ = v.get_or_check(b"tok-w", worded);
    let _ = v.get_or_check(b"tok-w", worded);
    assert_eq!(swaps.get(), 4, "Unread, whatever its words: never cached");
    let plain = || {
        swaps.set(swaps.get() + 1);
        Err(super::IdentityError::Unmet("refused".to_owned()))
    };
    let _ = v.get_or_check(b"tok-p", plain);
    let _ = v.get_or_check(b"tok-p", plain);
    assert_eq!(swaps.get(), 5, "Unmet, whatever its words: checked once");
    assert!(v.lock().len() <= 2, "the cap holds: {}", v.lock().len());
    let stale =
        super::Verdicts::on(anemnez_clock::Clock::system(), std::time::Duration::ZERO, std::time::Duration::ZERO, 8);
    let _ = stale.get_or_check(b"tok-d", ok);
    let _ = stale.get_or_check(b"tok-d", ok);
    assert_eq!(runs.get(), 6, "a stale verdict is checked again");
    // D, 2026-11-06: a refusal clears sooner than a verified identity (a binary mid-swap).
    let short = super::Verdicts::on(
        anemnez_clock::Clock::system(),
        std::time::Duration::from_secs(600),
        std::time::Duration::ZERO,
        8,
    );
    let _ = short.get_or_check(b"tok-e", ok);
    let _ = short.get_or_check(b"tok-e", ok);
    assert_eq!(runs.get(), 7, "verified: still held");
    let _ = short.get_or_check(b"tok-f", refused);
    let _ = short.get_or_check(b"tok-f", refused);
    assert_eq!(runs.get(), 9, "refused: re-checked once its shorter time is up");
}

use super::*;

// A team-shaped stand-in for the house, apart from the "ABCDE12345" the rows pose as another team (E m/33193).
const TEAM: &str = "QRSTU67890";

fn signature(identifier: &str, flags: u32, entitlements: &[&str]) -> Signature {
    Signature {
        team: TEAM.to_owned(),
        identifier: identifier.to_owned(),
        flags,
        entitlements: entitlements.iter().map(|e| (*e).to_owned()).collect(),
    }
}

fn id(team: &str, identifier: &str) -> Identity {
    Identity { team: team.into(), identifier: identifier.into() }
}

/// Only an untamperable signature is an identity: the hardened runtime, and none of the three
/// entitlements that let another process change what it runs.
#[test]
fn only_a_hardened_untamperable_signature_is_an_identity() {
    let herald = id(TEAM, "ai.anemnez.herald");
    assert_eq!(judge(signature("ai.anemnez.herald", HARDENED_RUNTIME, &[])), Ok(herald.clone()));
    assert!(judge(signature("ai.anemnez.herald", 0, &[])).expect_err("soft").contains("hardened runtime"));
    for entitlement in TAMPERING {
        let open = judge(signature("ai.anemnez.herald", HARDENED_RUNTIME, &[entitlement])).expect_err("open");
        assert!(open.contains(entitlement), "{open}");
    }
    let harmless = signature("ai.anemnez.herald", HARDENED_RUNTIME, &["com.apple.security.network.client"]);
    assert_eq!(judge(harmless), Ok(herald));
}

/// The table decides, never a constant: the Anemnez rule admits a trusted team's product to what it
/// owns; another team, or the same name from another team, only reads until a person scopes it to
/// exactly one segment.
#[test]
fn the_trust_table_admits_an_owner_and_a_scoped_entry_and_nothing_else() {
    let table = TrustTable::anemnez(TEAM);
    let herald = id(TEAM, "ai.anemnez.herald");
    assert_eq!(table.admits(&herald, "herald", Some("herald")), Ok(()));
    assert!(
        table.admits(&herald, "artichoke", Some("artichoke")).expect_err("foreign").contains("belongs to artichoke")
    );
    assert!(table.admits(&herald, "nobody", None).expect_err("unowned").contains("no product here owns"));
    let posing = id("ABCDE12345", "ai.anemnez.herald");
    assert!(table.admits(&posing, "herald", Some("herald")).expect_err("posing").contains("no team this host trusts"));
    let theirs = id("ABCDE12345", "com.example.telegram");
    assert!(table.admits(&theirs, "telegram", None).is_err(), "read-only by default");
    let mut entries = table.entries().to_vec();
    entries.push(Trusted::Scoped {
        team: "ABCDE12345".into(),
        identifier: "com.example.telegram".into(),
        segment: "telegram".into(),
    });
    let scoped = TrustTable::new(entries);
    assert_eq!(scoped.admits(&theirs, "telegram", None), Ok(()));
    assert!(scoped.admits(&theirs, "herald", Some("herald")).is_err(), "only its one segment");
    assert!(!scoped.is_anemnez(&theirs) && scoped.is_anemnez(&herald));
    assert!(TrustTable::default().admits(&herald, "herald", Some("herald")).is_err(), "an empty table admits nobody");
}

/// The real Security calls on a running Apple binary: it passes the strict Apple-anchored check and
/// only then is its signature read, which names no team (a platform binary), so it is no identity. A
/// requirement it does not meet stops it before anything is read.
#[cfg(target_os = "macos")]
#[test]
fn a_running_codes_signature_is_read_only_after_it_is_validated() {
    let mut child = std::process::Command::new("/bin/sleep").arg("5").spawn().expect("sleep");
    let pid = i32::try_from(child.id()).expect("pid");
    let code = macos::guest_by_pid(pid).expect("its code");
    let anchored = macos::check(&code, APPLE_ANCHORED);
    let unmet = macos::check(&code, "identifier \"ai.anemnez.herald\"");
    drop(child.kill());
    drop(child.wait());
    assert!(anchored.expect_err("no team").contains("names no team"), "validated, then read");
    assert!(unmet.expect_err("unmet").contains("not Apple-anchored and strictly valid"));
}

/// `own()` reads this process's own code through the same strict check: the test binary is linker-signed
/// ad hoc, so it is no identity, and a product's default trust can never come from such a build.
#[cfg(target_os = "macos")]
#[test]
fn a_process_knows_its_own_identity_by_the_same_check() {
    let mine = own().expect_err("an ad hoc test binary");
    assert!(mine.contains("not Apple-anchored"), "{mine}");
}

/// `own_requirement()` is this build's designated requirement: the running process satisfies it, and it is the
/// text `codesign -d -r-` names for the same binary, so a key made under it (custody's `made_by`) matches what a
/// product that read it through `codesign` wrote before this read had its home here.
#[cfg(target_os = "macos")]
#[test]
fn a_process_reads_its_own_designated_requirement() {
    let mine = own_requirement().expect("an ad hoc test binary still has a designated requirement");
    assert!(!mine.is_empty());
    assert_eq!(macos::self_satisfies(&mine), Ok(true), "this process satisfies its own requirement");
    let me = std::env::current_exe().expect("this binary");
    let out = std::process::Command::new("/usr/bin/codesign").args(["-d", "-r-"]).arg(&me).output().expect("codesign");
    let said = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    let theirs = said
        .lines()
        .find_map(|l| l.trim().trim_start_matches("# ").strip_prefix("designated => ").map(str::to_owned))
        .expect("codesign names a designated requirement");
    assert_eq!(mine, theirs, "the same text codesign prints");
}

/// D m/24146: ANEMNEZ_TEAM is the house's real signer. A placed, team-signed build on this host (any instance
/// Fabric placed, named by ANEMNEZ_SIGNED_BINARY) is strictly valid, Apple-anchored and signed by exactly this team,
/// so if the house's team ever changes this goes red first. By hand, where a signed build exists: the gate's own
/// test binaries are ad hoc, and a proof never reads the host's live Fabric.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "reads a placed, team-signed binary: run by hand with ANEMNEZ_SIGNED_BINARY set"]
fn the_house_team_is_the_team_that_signs_a_placed_build() {
    let binary = std::env::var("ANEMNEZ_SIGNED_BINARY").expect("ANEMNEZ_SIGNED_BINARY names a placed binary");
    let out = std::process::Command::new("/usr/bin/codesign").args(["-dv", &binary]).output().expect("codesign");
    let said = String::from_utf8_lossy(&out.stderr);
    let team = said.lines().find_map(|l| l.strip_prefix("TeamIdentifier=")).expect("a team-signed binary");
    assert_eq!(team, ANEMNEZ_TEAM, "the house's team signs its placed builds");
    assert_eq!(TrustTable::house().entries(), TrustTable::anemnez(ANEMNEZ_TEAM).entries());
}

/// The token a daemon hands Agora's WhoIs: the kernel's 32 bytes, naming the process at the other
/// end (here this test binary, so its pid word is this process's).
#[cfg(target_os = "macos")]
#[test]
fn a_peers_audit_token_is_the_kernels_32_bytes_naming_that_process() {
    use std::os::fd::AsFd;
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let token = audit_token(ours.as_fd()).expect("a connected socket has a peer token");
    assert_eq!(token.len(), 32, "an audit_token_t is eight u32s");
    assert_eq!(peer_pid(ours.as_fd()), Ok(i32::try_from(std::process::id()).unwrap()));
}

/// A connection's peer, judged, is exactly the process using it: here this process, now, and its
/// pid, pidversion and euid are the raw token's words 5, 7 and 1 (moved from anemnez-service
/// product::peer, SHARED.md).
#[cfg(target_os = "macos")]
#[test]
fn a_peer_is_the_process_using_the_socket_and_its_words_say_so() {
    use std::os::fd::AsFd;
    let (a, _b) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let me = peer(a.as_fd()).expect("its peer");
    assert_eq!(me.pid, std::process::id() as i32);
    assert_eq!(current(me.pid), Some(me), "the same pid and pidversion, read live");
    assert!(me.is(me.pid));
    let words = audit_token_words(a.as_fd()).expect("its whole token");
    assert_eq!((words[5] as i32, words[7] as i32), (me.pid, me.pidversion));
    // SAFETY: geteuid has no preconditions.
    assert_eq!(words[1], unsafe { libc::geteuid() }, "word 1 is the effective user");
}

/// A token carries the whole audit token it was read from, so a reader hands on that one read, never a token
/// rebuilt from its pid and pidversion (M m/19189); which process it is stays its pid and pidversion alone.
#[cfg(target_os = "macos")]
#[test]
fn a_peers_token_carries_the_words_it_was_read_from() {
    use std::os::fd::AsFd;
    let (a, _b) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let me = peer(a.as_fd()).expect("its peer");
    let words = audit_token_words(a.as_fd()).expect("its whole token");
    assert_eq!(me.words, words, "the read's own words");
    assert_ne!(me.words[1], 0, "never a rebuilt token with the user left zero");
    let rebuilt = Token { words: [0; 8], ..me };
    assert_eq!(rebuilt, me, "the same process, whatever words it carries");
    let code = code_of_pid(me.pid).map(|c| c.process.words);
    if let Ok(read) = code {
        assert_eq!(read[5], words[5], "code_of_pid's token carries its own read too");
    }
}

/// A child that connects for itself is its own token, never its parent's; once it is gone its
/// token is no one.
#[cfg(target_os = "macos")]
#[test]
fn a_child_that_connects_is_not_its_parent() {
    use std::os::fd::AsFd;
    use std::process::{Command, Stdio};
    let dir = tempfile::tempdir().expect("scratch");
    let path = dir.path().join("c.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("listen");
    let mut child = Command::new("/usr/bin/nc")
        .arg("-U")
        .arg(&path)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .expect("nc");
    let (stream, _) = listener.accept().expect("the child connects");
    let them = peer(stream.as_fd()).expect("its peer");
    let parent = current(std::process::id() as i32).expect("this process");
    assert_eq!(them.pid, child.id() as i32, "the child, by pid");
    assert_ne!(them, parent, "never its parent");
    assert!(them.is(child.id() as i32), "and the child, exactly, while it runs");
    child.kill().expect("the child is stopped");
    child.wait().expect("the child ends");
    drop(stream);
    assert!(!them.is(child.id() as i32), "a pid no process runs is no one");
}

/// Another user's process is never read, so it is never matched.
#[cfg(target_os = "macos")]
#[test]
fn another_users_process_is_none() {
    assert_eq!(current(1), None, "launchd runs as root");
}

/// The audit-token path, for real: a socket pair inside this test, so the peer is this test binary,
/// which is linker-signed ad hoc and so is no identity. Its audit token is read and its code found.
#[cfg(target_os = "macos")]
#[test]
fn a_peers_audit_token_finds_its_code_and_an_ad_hoc_peer_is_no_identity() {
    use std::os::fd::AsFd;
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let found = of_peer(ours.as_fd()).expect_err("an ad hoc test binary");
    // Built off the boot volume group (a build volume), it's refused where it runs from, before its code is read.
    assert!(
        found.contains("not Apple-anchored") || found.starts_with("peer-on-another-volume: "),
        "the token was read and the peer judged: {found}"
    );
}

/// A peer whose signature was read and judged is Unmet, by the variant; one that couldn't be read (here no socket
/// at all, so no audit token) is Unread. Each keeps of_peer's words (H m/50346).
#[cfg(target_os = "macos")]
#[test]
fn a_judged_peer_is_unmet_and_an_unread_one_is_unread() {
    use std::os::fd::AsFd;
    let (ours, _theirs) = std::os::unix::net::UnixStream::pair().expect("a pair");
    let judged = of_peer_judged(ours.as_fd()).expect_err("an ad hoc test binary");
    assert!(matches!(judged, IdentityError::Unmet(_)), "{judged:?}");
    assert_eq!(judged.why(), of_peer(ours.as_fd()).unwrap_err());
    let file = std::fs::File::open("/dev/null").expect("/dev/null");
    let unread = of_peer_judged(file.as_fd()).expect_err("not a socket");
    assert!(matches!(unread, IdentityError::Unread(_)), "{unread:?}");
    assert!(unread.to_string().contains("its audit token cannot be read"), "{unread}");
    let verdicts = Verdicts::on(
        anemnez_clock::ManualClock::new().clock(),
        std::time::Duration::from_secs(60),
        std::time::Duration::from_secs(5),
        8,
    );
    assert!(matches!(of_peer_cached_judged(&verdicts, ours.as_fd()), Err(IdentityError::Unmet(_))));
    assert!(matches!(of_peer_cached_judged(&verdicts, file.as_fd()), Err(IdentityError::Unread(_))));
}

/// Every refusal the signature itself gives is Unmet, and what only says the peer couldn't be read is Unread,
/// each decided where it refuses (D m/50391): a failed validity by its OSStatus, a signature's judgment by
/// [`judged`]. The one line Verdicts caches by, and the words stay of_peer's.
#[test]
fn each_refusal_is_sorted_by_whether_the_signature_gave_it() {
    for status in [-67050, -67062] {
        let refused = super::invalid(status);
        assert!(matches!(refused, IdentityError::Unmet(_)), "{refused:?}");
        assert!(refused.why().contains(&format!("OSStatus {status}")), "{refused}");
    }
    let swapped = super::invalid(super::STATIC_CODE_CHANGED);
    assert!(matches!(swapped, IdentityError::Unread(_)), "{swapped:?}");
    assert!(swapped.why().contains("changed under it"), "{swapped}");
    for refusal in [
        judged(signature("ai.anemnez.x", 0, &[])),
        judged(signature("ai.anemnez.x", HARDENED_RUNTIME, &["com.apple.security.get-task-allow"])),
    ] {
        assert!(matches!(refusal, Err(IdentityError::Unmet(_))), "{refusal:?}");
    }
}

/// D m/67489: a launched binary's cdhash read running is the one read from its file, a copy keeps it, and a
/// different binary's differs; an exited pid and a changed copy are Err.
#[cfg(target_os = "macos")]
#[test]
fn a_running_codes_cdhash_is_its_files_and_another_binarys_differs() {
    use super::{cdhash_of_pid, cdhashes_of_path};
    let on_disk = cdhashes_of_path(std::path::Path::new("/bin/sleep")).expect("sleep's cdhashes");
    for one in &on_disk {
        assert_eq!(one.len(), 40, "{one}");
        assert!(one.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{one}");
    }
    assert!(on_disk.windows(2).all(|w| w[0] < w[1]), "sorted, each once: {on_disk:?}");
    let mut sleep = std::process::Command::new("/bin/sleep").arg("30").spawn().expect("spawn sleep");
    let pid = i32::try_from(sleep.id()).expect("a pid");
    let read = cdhash_of_pid(pid);
    drop(sleep.kill());
    drop(sleep.wait());
    let (running, process) = read.expect("the running sleep's cdhash");
    assert_eq!(process.pid, pid, "the process read is the one asked");
    assert!(on_disk.contains(&running), "what runs is one of the file's slices: {running} in {on_disk:?}");
    assert!(cdhash_of_pid(pid).is_err(), "an exited pid is Err");
    let other = cdhashes_of_path(std::path::Path::new("/bin/cat")).expect("cat's cdhashes");
    assert!(other.iter().all(|c| !on_disk.contains(c)), "another binary shares no cdhash");
    let dir = tempfile::tempdir().expect("a temp dir");
    let copy = dir.path().join("sleep");
    std::fs::copy("/bin/sleep", &copy).expect("copy sleep");
    assert_eq!(cdhashes_of_path(&copy), Ok(on_disk), "a copy keeps its cdhashes");
    let mut bytes = std::fs::read("/bin/sleep").expect("read sleep");
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    std::fs::write(&copy, &bytes).expect("write the changed copy");
    assert!(cdhashes_of_path(&copy).is_err(), "a changed byte is Err, never a cdhash");
}

/// Every slice of a universal binary is read, each its own cdhash, and they're the ones codesign names per slice:
/// /bin/sleep's arm64e slice, the one that runs on Apple silicon, is among them though a slice-less read misses it.
#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
#[test]
fn a_universal_binary_is_one_cdhash_per_slice() {
    let all = super::cdhashes_of_path(std::path::Path::new("/bin/sleep")).expect("sleep's cdhashes");
    let head = super::read_head(std::path::Path::new("/bin/sleep")).expect("sleep's head");
    let slices = super::fat_slices(&head).expect("a fat header").expect("sleep is universal");
    assert_eq!(all.len(), slices.len(), "one cdhash per slice: {all:?} for {slices:?}");
}

/// An app bundle's cdhashes are its main executable's slices: what a launch by bundle runs.
#[cfg(target_os = "macos")]
#[test]
fn a_bundles_cdhashes_are_its_main_executables() {
    let app = std::path::Path::new("/System/Applications/Calculator.app");
    let bundle = super::cdhashes_of_path(app).expect("Calculator's cdhashes");
    assert!(!bundle.is_empty());
    let main = super::cdhashes_of_path(&app.join("Contents/MacOS/Calculator")).expect("its executable's");
    assert_eq!(bundle, main);
}

/// A cdhash is 20 bytes, in lowercase hex; a longer (a full sha256) or shorter answer is Err, never truncated.
#[test]
fn a_cdhash_is_twenty_bytes_in_lowercase_hex() {
    let twenty: Vec<u8> = (0..20).collect();
    assert_eq!(super::cdhash_hex(&twenty).as_deref(), Ok("000102030405060708090a0b0c0d0e0f10111213"));
    assert!(super::cdhash_hex(&[0; 32]).is_err());
    assert!(super::cdhash_hex(&[0; 19]).is_err());
    assert!(super::cdhash_hex(&[]).is_err());
}

/// A fat header's shapes: thin is None; 32- and 64-bit headers name their slices; none, too many or cut short is
/// Err.
#[test]
fn a_fat_header_names_its_slices_or_is_refused() {
    use super::fat_slices;
    let fat = |magic: u32, entry: usize, slices: &[(i32, i32)], n: u32| {
        let mut b = magic.to_be_bytes().to_vec();
        b.extend(n.to_be_bytes());
        for (cpu, sub) in slices {
            let mut e = vec![0u8; entry];
            e[..4].copy_from_slice(&cpu.to_be_bytes());
            e[4..8].copy_from_slice(&sub.to_be_bytes());
            b.extend(e);
        }
        b
    };
    let two = [(0x0100_000c, 2), (0x0100_0007, 3)];
    assert_eq!(fat_slices(&[0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0]), Ok(None), "a thin Mach-O");
    assert_eq!(fat_slices(&fat(0xcafe_babe, 20, &two, 2)), Ok(Some(two.to_vec())));
    assert_eq!(fat_slices(&fat(0xcafe_babf, 32, &two, 2)), Ok(Some(two.to_vec())));
    assert!(fat_slices(&fat(0xcafe_babe, 20, &[], 0)).is_err(), "no slice");
    assert!(fat_slices(&fat(0xcafe_babe, 20, &two, 99)).is_err(), "too many");
    let many = [(0x0100_000c, 2); 33];
    assert!(fat_slices(&fat(0xcafe_babe, 20, &many, 33)).is_err(), "33 slices, each there, is past the bound");
    assert_eq!(fat_slices(&fat(0xcafe_babe, 20, &many[..32], 32)), Ok(Some(many[..32].to_vec())), "32 is in it");
    assert!(fat_slices(&fat(0xcafe_babe, 20, &two, 3)).is_err(), "fewer than it names");
}

/// N's and D's shoulds (m/67906/7): a running code's cdhash is the kernel's, and only while the kernel holds it
/// CS_VALID; anything else is refused by name, never answered.
#[test]
fn a_running_cdhash_is_the_kernels_only_while_it_is_valid() {
    use super::running::{CS_HARD, CS_VALID, Running};
    let twenty: Vec<u8> = (0..20).collect();
    let ok = Running { status: CS_VALID, cdhash: twenty.clone() };
    assert_eq!(super::running_cdhash(&ok).as_deref(), Ok("000102030405060708090a0b0c0d0e0f10111213"));
    let invalid = super::running_cdhash(&Running { status: CS_HARD, cdhash: twenty });
    assert!(invalid.as_ref().is_err_and(|e| e.starts_with("running-code-not-valid")), "{invalid:?}");
    assert!(super::running_cdhash(&Running { status: CS_VALID, cdhash: Vec::new() }).is_err(), "no cdhash is Err");
}

/// N's should [what-runs-is-the-kernels] (m/67907): a file replaced under a running process (an upgrade's rename) leaves
/// its running cdhash readable, and still the one it was launched from, since it's the kernel's, never the file's.
#[cfg(target_os = "macos")]
#[test]
fn a_running_cdhash_survives_its_file_replaced_under_it() {
    use super::{cdhash_of_pid, cdhashes_of_path};
    let dir = tempfile::tempdir().expect("a temp dir");
    let bin = dir.path().join("sleep");
    std::fs::copy("/bin/sleep", &bin).expect("copy sleep");
    // Re-signed ad hoc: a platform binary moved out of its path is stopped by its launch constraint.
    let signed = std::process::Command::new("/usr/bin/codesign").args(["-f", "-s", "-"]).arg(&bin).output();
    assert!(signed.as_ref().is_ok_and(|o| o.status.success()), "codesign: {signed:?}");
    let launched = cdhashes_of_path(&bin).expect("its cdhashes");
    // posix_spawn maps the image before it returns, so the rename below replaces the path, never what runs.
    let mut child = std::process::Command::new(&bin).arg("30").spawn().expect("spawn the copy");
    let pid = i32::try_from(child.id()).expect("a pid");
    let other = dir.path().join("cat");
    std::fs::copy("/bin/cat", &other).expect("copy cat");
    std::fs::rename(&other, &bin).expect("replace the file under it");
    let read = cdhash_of_pid(pid);
    drop(child.kill());
    drop(child.wait());
    let (running, _) = read.expect("the kernel's cdhash, its file replaced");
    assert!(launched.contains(&running), "still what was launched: {running} in {launched:?}");
}
