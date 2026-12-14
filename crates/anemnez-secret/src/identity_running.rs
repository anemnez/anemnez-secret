//! A peer whose file on disk changed under it, judged as the code that runs (D's ruling m/67362, M m/67360;
//! `docs/specs/SECRET.md#a-replaced-binary-is-judged-as-the-code-that-runs`).
//!
//! Strict validity of a running code also checks its file, so a binary replaced under a running peer (a moment of an
//! upgrade) fails with `errSecCSStaticCodeChanged` though nothing that runs has changed. On that status alone
//! ([`super::STATIC_CODE_CHANGED`]) the peer is judged by what the kernel holds for its audit token:
//! - its status, read by value, must hold CS_VALID with CS_HARD and CS_KILL, so a page that ever fails kills it;
//!   missing any is refused by name, `peer-not-kill-on-invalid` ([`gate`]);
//! - its own signature, the one the kernel holds, is checked against the same requirement, never the replaced file,
//!   and its code directory hash must be the kernel's (`running-signature-not-its-own`) ([`admit`]);
//! - identifier, team, flags and entitlements then come from that signature, and the same `judged` decides.
//!
//! The kernel is reached through [`Kernel`], so the gate's rows hand in a status no test could force.

use super::{IdentityError, Signature};

/// The code directory's hashes match what runs (`CS_VALID`).
pub(super) const CS_VALID: u32 = 0x0000_0001;
/// The process won't load an invalid page (`CS_HARD`).
pub(super) const CS_HARD: u32 = 0x0000_0100;
/// The process is killed if it ever becomes invalid (`CS_KILL`).
pub(super) const CS_KILL: u32 = 0x0000_0200;

/// What the kernel holds for a running code's status, read for one audit token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Running {
    /// Its code-signing status flags.
    pub status: u32,
    /// The code directory hash it runs under.
    pub cdhash: Vec<u8>,
}

/// The running code's own signature, the kernel's copy, after it met the requirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Held {
    pub signature: Signature,
    /// The code directory hash that signature names.
    pub cdhash: Vec<u8>,
}

/// Where a running code's facts are read: the kernel on macOS, a stand-in in the rows.
pub(super) trait Kernel {
    /// Its status and cdhash. Err when it can't be read (gone, an OS error): nothing judged.
    fn running(&self, token: &[u8]) -> Result<Running, String>;
    /// Its own signature checked against `requirement`, by the call's own verdict.
    fn held(&self, token: &[u8], requirement: &str) -> Result<Held, IdentityError>;
    /// Where it runs from: its path and the mount table, neither read by opening a path (D m/96016). Err when the
    /// kernel can't say: nothing judged.
    fn placed(&self, token: &[u8]) -> Result<crate::identity::placed::Placed, String>;
}

/// The status a running code must hold to be judged by what runs: valid, and killed rather than run invalid.
///
/// # Errors
/// `peer-not-kill-on-invalid`, Unmet: the kernel's own verdict on this process.
pub(super) fn gate(status: u32) -> Result<(), IdentityError> {
    let need = CS_VALID | CS_HARD | CS_KILL;
    if status & need == need {
        return Ok(());
    }
    Err(IdentityError::Unmet(format!(
        "peer-not-kill-on-invalid: its running code's status {status:#x} lacks CS_VALID, CS_HARD or CS_KILL, so a file \
         replaced under it can't be judged by what runs"
    )))
}

/// A peer whose file changed under it, judged by `kernel` as the code that runs: the signature `judged` then decides,
/// and the cdhash it runs under.
///
/// # Errors
/// Unread when the kernel can't be read; Unmet when the status fails [`gate`], the signature fails `requirement`, or
/// the signature isn't the one it runs under.
pub(super) fn admit(
    kernel: &impl Kernel,
    token: &[u8],
    requirement: &str,
) -> Result<(Signature, Vec<u8>), IdentityError> {
    let running = kernel.running(token).map_err(IdentityError::Unread)?;
    gate(running.status)?;
    let held = kernel.held(token, requirement)?;
    if running.cdhash.is_empty() || held.cdhash != running.cdhash {
        return Err(IdentityError::Unmet(
            "running-signature-not-its-own: the signature read isn't the one its code runs under".to_owned(),
        ));
    }
    Ok((held.signature, running.cdhash))
}

/// Said once per running build admitted this way (D's should, said-once): an upgrade that leaves old processes running
/// is seen, never repeated per call.
pub(super) fn say_admitted(identity: &super::Identity, cdhash: &[u8]) {
    static SAID: std::sync::Mutex<Vec<(String, Vec<u8>)>> = std::sync::Mutex::new(Vec::new());
    let key = (identity.identifier.clone(), cdhash.to_vec());
    let mut said = SAID.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if said.contains(&key) {
        return;
    }
    said.push(key);
    let cdhash: String = cdhash.iter().map(|b| format!("{b:02x}")).collect();
    tracing::info!(
        identifier = %identity.identifier,
        team = %identity.team,
        cdhash,
        "admitted-file-replaced: a peer whose file changed under it was judged as the code that runs"
    );
}

/// The kernel's facts for an audit token (`csops_audittoken`), and its own copy of the running code's signature checked
/// against the requirement as a detached signature over the code's static view, its pages left to the kernel.
#[cfg(target_os = "macos")]
pub(super) struct Mac;

#[cfg(target_os = "macos")]
mod mac {
    use core_foundation::base::{CFRelease, TCFType};
    use core_foundation::data::CFData;
    use core_foundation::string::CFString;
    use security_framework_sys::code_signing::{
        SecRequirementCreateWithString, SecRequirementRef, SecStaticCodeCheckValidity, SecStaticCodeRef,
    };

    use super::{Held, Running};
    use crate::identity::IdentityError;

    const CS_OPS_STATUS: u32 = 0;
    const CS_OPS_CDHASH: u32 = 5;
    const CS_OPS_BLOB: u32 = 10;
    /// kSecCSBasicValidateOnly (kSecCSDoNotValidateExecutable 1 << 1 | kSecCSDoNotValidateResources 1 << 2, as
    /// SecStaticCode.h says them): the signature, its certificate chain and the requirement, never the file's pages or
    /// resources, which are the replaced file's and are the kernel's to hold (CS_VALID with CS_KILL). Not
    /// kSecCSStrictValidate: it checks the file's own format against the signature, so a replaced file always fails it
    /// (errSecCSSignatureInvalid), and the file is exactly what this path doesn't trust.
    const SIGNATURE_ONLY: u32 = (1 << 1) | (1 << 2);

    unsafe extern "C" {
        fn csops_audittoken(
            pid: libc::pid_t,
            ops: u32,
            useraddr: *mut libc::c_void,
            size: usize,
            token: *const u8,
        ) -> i32;
        fn SecCodeSetDetachedSignature(
            code: SecStaticCodeRef,
            signature: core_foundation::data::CFDataRef,
            flags: u32,
        ) -> i32;
        fn SecCodeCopyPath(code: SecStaticCodeRef, flags: u32, path: *mut core_foundation::url::CFURLRef) -> i32;
    }

    /// The pid an audit token names (its sixth word), for csops, which takes both and checks they agree.
    fn pid_of(token: &[u8]) -> Result<libc::pid_t, String> {
        let word = token.get(20..24).ok_or("an audit token is 32 bytes")?;
        Ok(libc::pid_t::from_ne_bytes(word.try_into().map_err(|_| "an audit token is 32 bytes")?))
    }

    fn ops(token: &[u8], op: u32, buf: &mut [u8]) -> Result<(), std::io::Error> {
        let pid = pid_of(token).map_err(std::io::Error::other)?;
        if token.len() != 32 {
            return Err(std::io::Error::other("an audit token is 32 bytes"));
        }
        // SAFETY: `buf` is writable for its length, and `token` is a 32-byte audit_token_t.
        let rc = unsafe { csops_audittoken(pid, op, buf.as_mut_ptr().cast(), buf.len(), token.as_ptr()) };
        if rc == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    /// A csops blob (a big-endian length at bytes 4..8): asked once for its header, then whole.
    fn blob(token: &[u8], op: u32) -> Result<Vec<u8>, String> {
        let mut head = [0u8; 8];
        match ops(token, op, &mut head) {
            Ok(()) => return Ok(head.to_vec()),
            Err(e) if e.raw_os_error() == Some(libc::ERANGE) => {}
            Err(e) => return Err(format!("its signature can't be read from the kernel: {e}")),
        }
        let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
        if !(8..=64 << 20).contains(&len) {
            return Err(format!("the kernel named a signature of {len} bytes"));
        }
        let mut whole = vec![0u8; len];
        ops(token, op, &mut whole).map_err(|e| format!("its signature can't be read from the kernel: {e}"))?;
        // The answer is padded past its blob: keep exactly the length the blob says of itself (bytes 4..8).
        let said = u32::from_be_bytes([whole[4], whole[5], whole[6], whole[7]]) as usize;
        if !(8..=whole.len()).contains(&said) {
            return Err(format!("the kernel's signature says {said} bytes of {}", whole.len()));
        }
        whole.truncate(said);
        Ok(whole)
    }

    pub(super) fn running(token: &[u8]) -> Result<Running, String> {
        let mut status = [0u8; 4];
        ops(token, CS_OPS_STATUS, &mut status).map_err(|e| format!("its status can't be read from the kernel: {e}"))?;
        let mut cdhash = [0u8; 20];
        ops(token, CS_OPS_CDHASH, &mut cdhash).map_err(|e| format!("its cdhash can't be read from the kernel: {e}"))?;
        Ok(Running { status: u32::from_ne_bytes(status), cdhash: cdhash.to_vec() })
    }

    pub(super) fn held(token: &[u8], requirement: &str) -> Result<Held, IdentityError> {
        let signature = blob(token, CS_OPS_BLOB).map_err(IdentityError::Unread)?;
        attached(&path_of(token)?, &signature, requirement)
    }

    /// The kernel's signature for an audit token, as it hands it: for the rows that alter one.
    #[cfg(test)]
    pub(in crate::identity) fn kernel_signature(token: &[u8]) -> Result<Vec<u8>, String> {
        blob(token, CS_OPS_BLOB)
    }

    /// Where the running code an audit token names was loaded from.
    pub(in crate::identity) fn path_of(token: &[u8]) -> Result<std::path::PathBuf, IdentityError> {
        let code = crate::identity::macos::guest_by_audit(token).map_err(IdentityError::Unread)?;
        let mut url: core_foundation::url::CFURLRef = std::ptr::null();
        // SAFETY: a valid running code ref (accepted as a static code); `url` is +1 on success.
        let status = unsafe { SecCodeCopyPath(code_ref(&code), 0, &mut url) };
        if status != 0 || url.is_null() {
            return Err(IdentityError::Unread(format!("its path can't be read (OSStatus {status})")));
        }
        // SAFETY: a +1 URL, owned from here.
        let url = unsafe { core_foundation::url::CFURL::wrap_under_create_rule(url) };
        url.to_path().ok_or_else(|| IdentityError::Unread("its path is not a file path".to_owned()))
    }

    /// `signature` attached as the detached signature of the file at `path` and checked against `requirement`
    /// ([`SIGNATURE_ONLY`]), then what it says. Every component read from it (entitlements among them) is the one its
    /// code directory hashes, or the read fails: a row alters one to show it.
    pub(in crate::identity) fn attached(
        path: &std::path::Path,
        signature: &[u8],
        requirement: &str,
    ) -> Result<Held, IdentityError> {
        let (signature, cdhash) = crate::identity::macos::signature_of(&checked(path, signature, requirement)?)?;
        Ok(Held { signature, cdhash })
    }

    /// The file at `path` with `signature` attached, once it met `requirement` ([`SIGNATURE_ONLY`]).
    pub(in crate::identity) fn checked(
        path: &std::path::Path,
        signature: &[u8],
        requirement: &str,
    ) -> Result<crate::identity::macos::File, IdentityError> {
        let file = crate::identity::macos::static_at(path).map_err(IdentityError::Unread)?;
        let data = CFData::from_buffer(signature);
        // SAFETY: a valid static code ref and a CFData the call retains.
        let status = unsafe { SecCodeSetDetachedSignature(file_ref(&file), data.as_concrete_TypeRef(), 0) };
        if status != 0 {
            return Err(IdentityError::Unread(format!("its running signature can't be attached (OSStatus {status})")));
        }
        let text = CFString::new(requirement);
        let mut req: SecRequirementRef = std::ptr::null_mut();
        // SAFETY: a well-formed requirement string; `req` is +1 on success.
        let status = unsafe { SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut req) };
        if status != 0 || req.is_null() {
            return Err(IdentityError::Unread(format!("the requirement does not parse (OSStatus {status})")));
        }
        // SAFETY: a valid static code ref and requirement.
        let status = unsafe { SecStaticCodeCheckValidity(file_ref(&file), SIGNATURE_ONLY, req) };
        // SAFETY: ours (+1), released once.
        unsafe { CFRelease(req.cast()) };
        if status != 0 {
            return Err(IdentityError::Unmet(format!(
                "its running signature is not Apple-anchored and valid (OSStatus {status})"
            )));
        }
        Ok(file)
    }

    fn code_ref(code: &crate::identity::macos::Code) -> SecStaticCodeRef {
        use crate::identity::macos::Signed as _;
        code.static_ref()
    }

    fn file_ref(file: &crate::identity::macos::File) -> SecStaticCodeRef {
        use crate::identity::macos::Signed as _;
        file.static_ref()
    }
}

#[cfg(target_os = "macos")]
impl Kernel for Mac {
    fn running(&self, token: &[u8]) -> Result<Running, String> {
        mac::running(token)
    }
    fn held(&self, token: &[u8], requirement: &str) -> Result<Held, IdentityError> {
        mac::held(token, requirement)
    }
    fn placed(&self, token: &[u8]) -> Result<crate::identity::placed::Placed, String> {
        crate::identity::placed::mac::placed(token)
    }
}

#[cfg(test)]
#[path = "identity_running_tests.rs"]
mod tests;
