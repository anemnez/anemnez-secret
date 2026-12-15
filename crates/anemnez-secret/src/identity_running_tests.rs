//! a-replaced-binary-is-judged-as-the-code-that-runs: the gate and the admission, with the kernel handed in (D m/67362).

use super::*;

const TEAM: &str = "ABCDE12345";

struct Stand {
    status: u32,
    cdhash: Vec<u8>,
    held: Result<Held, IdentityError>,
}

impl Kernel for Stand {
    fn running(&self, _: &[u8]) -> Result<Running, String> {
        Ok(Running { status: self.status, cdhash: self.cdhash.clone() })
    }
    fn held(&self, _: &[u8], _: &str) -> Result<Held, IdentityError> {
        self.held.clone()
    }
    fn placed(&self, _: &[u8]) -> Result<crate::identity::placed::Placed, String> {
        use crate::identity::placed::{Mount, Placed};
        let root = Mount { on: "/".into(), from: "/dev/disk3s1s1".into() };
        Ok(Placed { path: "/Users/x/.anemnez/bin/peer".into(), mounts: vec![root] })
    }
}

fn signature(team: &str) -> Signature {
    Signature { team: team.into(), identifier: "ai.anemnez.peer".into(), flags: 0x1_0000, entitlements: vec![] }
}

fn stand(status: u32, held: Result<Held, IdentityError>) -> Stand {
    Stand { status, cdhash: vec![7; 20], held }
}

const KILL_ON_INVALID: u32 = CS_VALID | CS_HARD | CS_KILL;

/// A binary replaced under a running peer is admitted as the code that runs: the kernel's status holds CS_VALID with
/// CS_HARD and CS_KILL, and its own signature, cdhash the kernel's, says who it is.
#[test]
fn a_binary_replaced_under_a_running_peer_is_admitted_as_the_code_that_runs() {
    let kernel = stand(KILL_ON_INVALID, Ok(Held { signature: signature(TEAM), cdhash: vec![7; 20] }));
    let (signature, cdhash) = admit(&kernel, &[0; 32], "anchor apple generic").expect("admitted");
    assert_eq!((signature.team.as_str(), signature.identifier.as_str()), (TEAM, "ai.anemnez.peer"));
    assert_eq!(cdhash, vec![7; 20]);
}

/// A status without CS_KILL (or CS_HARD, or CS_VALID) is refused by name, peer-not-kill-on-invalid, whatever its
/// signature says: a process that may run an invalid page is never judged by what runs.
#[test]
fn a_status_without_kill_on_invalid_is_refused_by_name() {
    for status in [CS_VALID | CS_HARD, CS_VALID | CS_KILL, CS_HARD | CS_KILL, 0] {
        let kernel = stand(status, Ok(Held { signature: signature(TEAM), cdhash: vec![7; 20] }));
        let refused = admit(&kernel, &[0; 32], "anchor apple generic").expect_err("refused");
        assert!(
            matches!(&refused, IdentityError::Unmet(w) if w.starts_with("peer-not-kill-on-invalid")),
            "{refused:?}"
        );
    }
}

/// The running code's own signature must meet the requirement (another team's, or none, is the requirement's
/// verdict, Unmet) and be the one it runs under: a cdhash other than the kernel's is refused.
#[test]
fn a_running_code_failing_the_requirement_or_not_its_own_is_refused() {
    let unmet = IdentityError::Unmet("its running signature is not Apple-anchored and valid (OSStatus -67050)".into());
    let other_team = stand(KILL_ON_INVALID, Err(unmet.clone()));
    assert_eq!(admit(&other_team, &[0; 32], "anchor apple generic"), Err(unmet));
    let not_its_own = stand(KILL_ON_INVALID, Ok(Held { signature: signature(TEAM), cdhash: vec![9; 20] }));
    let refused = admit(&not_its_own, &[0; 32], "anchor apple generic").expect_err("refused");
    assert!(matches!(&refused, IdentityError::Unmet(w) if w.starts_with("running-signature-not-its-own")));
}

/// By hand on a Mac (CLAUDE.md: a real check is one `#[ignore]` row), the-file-decides-nothing (D m/67369): a
/// team-signed, hardened prova, named by `ANEMNEZ_SECRET_RUNNING_PEER`, is copied out and run, and its file is then
/// replaced in place by each binary `ANEMNEZ_SECRET_REPLACEMENTS` names (`:`-separated: another identifier, another
/// team, a universal binary), and last removed outright. Each time strict validity fails with errSecCSStaticCodeChanged
/// (or the file is gone), and the verdict is the running code's own, the same every time: never the file's.
/// `ANEMNEZ_SECRET_RUNNING_PEER=$(which prova) ANEMNEZ_SECRET_REPLACEMENTS=$(which horai):/bin/cat:<another team's>
/// cargo test -p anemnez-secret replaced_binary_on_this_mac -- --ignored`.
#[cfg(target_os = "macos")]
#[test]
#[ignore = "needs a team-signed, hardened prova named by ANEMNEZ_SECRET_RUNNING_PEER"]
fn a_replaced_binary_on_this_mac_is_admitted_as_what_runs() {
    let source = std::env::var("ANEMNEZ_SECRET_RUNNING_PEER").expect("ANEMNEZ_SECRET_RUNNING_PEER names a prova");
    let replacements = std::env::var("ANEMNEZ_SECRET_REPLACEMENTS").unwrap_or_else(|_| "/bin/cat".into());
    let mut verdicts = Vec::new();
    for replacement in replacements.split(':').map(Some).chain([None]) {
        let dir = tempfile::tempdir().expect("a temp dir");
        let at = dir.path().join("peer");
        std::fs::copy(&source, &at).expect("copy the peer");
        // Running is an event, never a timer: the peer says so on its stdout before it waits.
        let mut child = std::process::Command::new(&at)
            .args(["eval", "io.stdout:write(\"up\\n\"); io.stdout:flush(); os.execute(\"/bin/sleep 20\")"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("run it");
        let pid = i32::try_from(child.id()).expect("a pid");
        let mut up = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.as_mut().expect("its stdout")), &mut up)
            .expect("it says it is up");
        assert_eq!(up.trim(), "up", "the peer runs");
        match replacement {
            Some(replacement) => {
                let next = dir.path().join("next");
                std::fs::copy(replacement, &next).expect("copy a replacement");
                std::fs::rename(&next, &at).expect("replace it in place");
            }
            None => std::fs::remove_file(&at).expect("remove it"),
        }
        let words = crate::identity::task_audit_token(pid).expect("its audit token");
        let token: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let status = crate::identity::macos::guest_by_audit(&token)
            .map_err(IdentityError::Unread)
            .and_then(|code| crate::identity::macos::status_against(&code, crate::identity::APPLE_ANCHORED));
        let running = Mac.running(&token);
        let judged = crate::identity::judged_peer(&token, &Mac);
        let _ = child.kill();
        let _ = child.wait();
        let running = running.expect("the kernel's status");
        super::gate(running.status).expect("a team-signed, hardened build runs kill-on-invalid");
        eprintln!("{}: strict {status:?}, judged {judged:?}", replacement.unwrap_or("removed"));
        verdicts.push((replacement.unwrap_or("removed").to_owned(), status, judged));
    }
    // Where the path opens (errSecCSStaticCodeChanged alone), the verdict is the running code's, whatever the file
    // now is. Where the file makes another status (a bundle's Info.plist slot, errSecCSInfoPlistFailed) or is gone
    // (its running code isn't found), the path stays shut and the peer is refused: never admitted as the file.
    for (replacement, status, judged) in &verdicts {
        match judged {
            Ok(identity) => {
                assert_eq!(identity.identifier, "ai.anemnez.prova", "{replacement}: what runs, never the file")
            }
            Err(_) => assert_ne!(
                status,
                &Ok(crate::identity::STATIC_CODE_CHANGED),
                "{replacement}: the path opened but refused"
            ),
        }
    }
    let changed = verdicts.iter().filter(|(_, status, _)| status == &Ok(crate::identity::STATIC_CODE_CHANGED)).count();
    assert!(changed > 0, "no replacement opened the path: nothing was proven");
    let removed = &verdicts.last().expect("the removal").2;
    assert!(removed.is_err(), "a removed file is never admitted");
}

/// The blob of the superblob `signature` whose index names `slot` (its offset and length), if any.
#[cfg(target_os = "macos")]
fn slot_in(signature: &[u8], slot: u32) -> Option<std::ops::Range<usize>> {
    let word = |at: usize| u32::from_be_bytes(signature[at..at + 4].try_into().expect("four bytes")) as usize;
    (0..word(8)).find_map(|i| {
        let (kind, at) = (word(12 + 8 * i), word(16 + 8 * i));
        (kind == slot as usize).then(|| at..at + word(at + 4))
    })
}

/// entitlements-from-what-runs (D m/67457): judged() reads a peer's entitlements from its running signature, so an
/// entitlement must be one its code directory hashes. On this Mac, an Apple binary with entitlements runs, and the
/// kernel's own signature for it, attached to its file, reads its entitlements; the same signature with one byte of
/// either entitlements blob (the XML or the DER form) altered is refused, never read as other entitlements.
#[cfg(target_os = "macos")]
#[test]
fn an_altered_entitlement_in_the_running_signature_is_refused() {
    const XML: u32 = 5;
    const DER: u32 = 7;
    let dir = tempfile::tempdir().expect("a temp dir");
    // `aa extract` reads its archive from stdin, so it runs until its stdin closes: no timer.
    let mut child = std::process::Command::new("/usr/bin/aa")
        .args(["extract", "-d"])
        .arg(dir.path())
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("run aa");
    let pid = i32::try_from(child.id()).expect("a pid");
    // Its signature is the kernel's once it has exec'd: asked until the kernel names this program, bounded.
    let read = (0..2000).find_map(|_| {
        let words = crate::identity::task_audit_token(pid)?;
        let token: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
        let path = super::mac::path_of(&token).ok()?;
        (path == std::path::Path::new("/usr/bin/aa")).then(|| (path, super::mac::kernel_signature(&token)))
    });
    drop(child.stdin.take());
    let _ = child.wait();
    let (path, signature) = read.expect("aa ran within the bound");
    let signature = signature.expect("the kernel's signature");
    let read = |signature: &[u8]| {
        super::mac::checked(&path, signature, crate::identity::APPLE_ANCHORED)
            .and_then(|file| crate::identity::macos::signing_of(&file))
    };
    let own = read(&signature).expect("its own signature");
    assert!(!own.entitlements.is_empty(), "aa carries entitlements: {own:?}");
    let mut altered_any = false;
    for slot in [XML, DER] {
        let Some(range) = slot_in(&signature, slot) else { continue };
        let body = &signature[range.clone()];
        let at = body.windows(9).position(|w| w == b"com.apple").expect("an entitlement named com.apple");
        let mut altered = signature.clone();
        altered[range.start + at] = b'd';
        let read = read(&altered);
        eprintln!("slot {slot}: {read:?}");
        assert!(read.is_err(), "slot {slot}: an altered entitlement was read: {read:?}");
        altered_any = true;
    }
    assert!(altered_any, "aa's signature carries no entitlements blob to alter");
}
