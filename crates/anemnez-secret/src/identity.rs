//! A caller is known by its code signature, judged in one place (`docs/specs/SECRET.md`
//! `#a-caller-is-known-by-its-code-signature`; moved from fabric's step 0, `fabricd/src/writers.rs`).
//!
//! The code behind a local connection is found by the socket's audit token (`LOCAL_PEERTOKEN`), never by a
//! pid, which can be reused. It must be Apple-anchored and strictly valid (`SecCodeCheckValidity` with
//! `kSecCSStrictValidate`), run with the hardened runtime, and carry none of the entitlements that would let
//! another process change what it runs. Only then are its team and signing identifier read, so a caller can
//! never name itself. Which identities may do what is a [`TrustTable`]: data, never a constant in a
//! decision (fabric `ACCESS.md#no-decision-names-a-publisher`). A product's default trust is its own team,
//! read from its own signature by [`own`], never from a file another process could edit.
//!
//! **Every check here BLOCKS, and may take seconds**: a strict validation re-hashes the binary. Never
//! call [`of_peer`], [`of_peer_cached`], [`signature_of_peer`] or [`own`] on an async worker: run them
//! through `spawn_blocking` or a small bounded pool, so a burst of connections queues instead of
//! taking the threads other work needs (D, 2026-11-06: the swarm's quorum losses were raft starved by
//! these checks on its runtime). The crate stays synchronous on purpose; callers wrap it.
//!
//! [`Verdicts`] caches a check per process: keyed by the peer's full audit token (its pid and
//! pidversion, which changes on every exec), so a reconnecting process is checked once, and a reused
//! pid or an exec'd process never meets a stale verdict. It caches by [`IdentityError`]'s variant, decided where
//! each check refuses, never from the words: a verified identity and an Unmet refusal are kept, an Unread one never.
//!
//! A verdict vouches for the process the audit token named when it was read (a live read of whoever
//! holds the socket's peer pid then, not a record of the connector: [`audit_token_words`]), not for
//! whoever later holds the socket.
//! A verified process that passes its connection on (`SCM_RIGHTS`, or an fd inherited without CLOEXEC;
//! std and tokio sockets are CLOEXEC) lends its identity to the receiver, so a product never passes its
//! connection on.

/// The hardened runtime's code-signing flag (`CS_RUNTIME`).
pub const HARDENED_RUNTIME: u32 = 0x10000;

/// Entitlements that let another process change what a signed one runs (a debugger, injected libraries,
/// `DYLD_*` variables): a verified caller carries none of them.
pub const TAMPERING: [&str; 3] = [
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
];

/// The requirement a verified caller's code meets: Apple-anchored, any team. Which teams are trusted is
/// the table's. A certificate a host made itself, an ad hoc signature or none at all fails it.
pub const APPLE_ANCHORED: &str = "anchor apple generic";

/// Who a verified caller is: read from its signature after the checks passed.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Identity {
    pub team: String,
    pub identifier: String,
}

/// What a signature that met the requirement says, before [`judge`] decides whether it is untamperable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub team: String,
    pub identifier: String,
    pub flags: u32,
    pub entitlements: Vec<String>,
}

/// Whether a signature that met the requirement belongs to an untamperable caller: the hardened runtime
/// and none of [`TAMPERING`]. Err says why not.
pub fn judge(signature: Signature) -> Result<Identity, String> {
    judged(signature).map_err(|e| e.to_string())
}

/// [`judge`], typed where it decides: every refusal is the signature's own verdict, so [`IdentityError::Unmet`].
fn judged(signature: Signature) -> Result<Identity, IdentityError> {
    if signature.flags & HARDENED_RUNTIME == 0 {
        return Err(IdentityError::Unmet(format!("{} does not run with the hardened runtime", signature.identifier)));
    }
    if let Some(entitlement) = signature.entitlements.iter().find(|e| TAMPERING.contains(&e.as_str())) {
        return Err(IdentityError::Unmet(format!("{} carries {entitlement}", signature.identifier)));
    }
    Ok(Identity { team: signature.team, identifier: signature.identifier })
}

/// The identity of the process at the other end of a local (unix) socket, or why it has none.
/// BLOCKS, possibly for seconds: never on an async worker (see the module docs).
#[cfg(target_os = "macos")]
pub fn of_peer(socket: std::os::fd::BorrowedFd<'_>) -> Result<Identity, String> {
    of_peer_judged(socket).map_err(|e| e.to_string())
}

#[cfg(not(target_os = "macos"))]
pub fn of_peer(_: std::os::fd::BorrowedFd<'_>) -> Result<Identity, String> {
    Err("this OS has no code signatures to read".to_owned())
}

/// Why a peer has no [`Identity`], typed so a reader decides on the variant, never on the words (rule 5; H m/50346).
/// The words are [`of_peer`]'s, unchanged, and [`IdentityError::why`] or `Display` gives them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityError {
    /// Nothing was judged: the peer couldn't be read (gone between connect and read, its audit token or running
    /// code not found, an OS error). Unclear, never a refusal: ask again.
    Unread(String),
    /// Its signature was read and judged: not Apple-anchored and strictly valid, not hardened, tampering
    /// entitlements, or naming no identifier or team. Not ours, for the life of that process.
    Unmet(String),
}

impl IdentityError {
    /// The words, as [`of_peer`] says them.
    #[must_use]
    pub fn why(&self) -> &str {
        match self {
            Self::Unread(why) | Self::Unmet(why) => why,
        }
    }
}

impl std::fmt::Display for IdentityError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.why())
    }
}

impl std::error::Error for IdentityError {}

/// [`of_peer`], typed: [`IdentityError::Unread`] when nothing was judged, [`IdentityError::Unmet`] when the
/// signature was, each said where it is decided (D m/50391), never sorted from the words. This is the one check;
/// `of_peer` is its words, and retires once readers have moved here. BLOCKS, possibly for seconds: never on an async
/// worker (see the module docs).
///
/// # Errors
/// Why the peer has no identity, by variant.
#[cfg(target_os = "macos")]
pub fn of_peer_judged(socket: std::os::fd::BorrowedFd<'_>) -> Result<Identity, IdentityError> {
    let token = audit_token(socket).map_err(IdentityError::Unread)?;
    judged_peer(&token, &running::Mac)
}

/// The one judgment of a peer by its audit token: refused, before its file is read, if it runs from outside the boot
/// volume group ([`placed::guard`]); else strictly valid against [`APPLE_ANCHORED`] and judged; or, on
/// [`STATIC_CODE_CHANGED`] alone (a file replaced under it), judged as the code that runs by `kernel` (D m/67362).
#[cfg(target_os = "macos")]
fn judged_peer(token: &[u8], kernel: &impl running::Kernel) -> Result<Identity, IdentityError> {
    // Where it runs from, before anything reads its file (D's must a-guarded-peer-is-never-opened, m/96016).
    placed::guard(&kernel.placed(token).map_err(IdentityError::Unread)?)?;
    let code = macos::guest_by_audit(token).map_err(IdentityError::Unread)?;
    match macos::status_against(&code, APPLE_ANCHORED)? {
        0 => judged(macos::signature_of(&code)?.0),
        STATIC_CODE_CHANGED => {
            let (signature, cdhash) = running::admit(kernel, token, APPLE_ANCHORED)?;
            let identity = judged(signature)?;
            running::say_admitted(&identity, &cdhash);
            Ok(identity)
        }
        status => Err(invalid(status)),
    }
}

/// [`of_peer`], typed. With no code signatures on this OS, no peer can be ours: a judgment, so Unmet.
///
/// # Errors
/// Always [`IdentityError::Unmet`].
#[cfg(not(target_os = "macos"))]
pub fn of_peer_judged(socket: std::os::fd::BorrowedFd<'_>) -> Result<Identity, IdentityError> {
    of_peer(socket).map_err(IdentityError::Unmet)
}

/// This process's own identity, by the same strict check (`SecCodeCopySelf`): what a product's default
/// trust is built on ("my own team"), so it never names a publisher and never reads one from config.
/// BLOCKS, possibly for seconds: never on an async worker (see the module docs).
#[cfg(target_os = "macos")]
pub fn own() -> Result<Identity, String> {
    judge(macos::check(&macos::guest_self()?, APPLE_ANCHORED)?)
}

#[cfg(not(target_os = "macos"))]
pub fn own() -> Result<Identity, String> {
    Err("this OS has no code signatures to read".to_owned())
}

/// The house's team: the one Apple team every Anemnez build is signed by (D m/24146), from its one home, anemnez-trust
/// (rule 2; D m/32487). A build judging itself can't read "my team" from its own signature and call that trust
/// (circular), so a check that means "our team" compares against this.
pub use anemnez_trust::ANEMNEZ_TEAM;

/// This process's own designated requirement, as text (`codesign -d -r-`'s `designated =>` line): what a key this
/// build makes in custody admits (`signer::adopt`'s `made_by`). Read through the Security framework from the running
/// code (`SecCodeCopySelf`, strictly valid first, then `SecCodeCopyDesignatedRequirement`), so no product runs
/// `codesign` for it or keeps a copy of this read (rule 2). BLOCKS, possibly for seconds: never on an async worker.
///
/// # Errors
/// The running code can't be found, isn't strictly valid, or names no requirement, by OSStatus.
#[cfg(target_os = "macos")]
pub fn own_requirement() -> Result<String, String> {
    macos::designated_requirement(&macos::guest_self()?)
}

#[cfg(not(target_os = "macos"))]
pub fn own_requirement() -> Result<String, String> {
    Err("this OS has no code signatures to read".to_owned())
}

/// `errSecCSStaticCodeChanged`: the code on disk no longer matches what is running, a binary swapped under a running
/// process (a moment of an upgrade), never the signature's verdict.
const STATIC_CODE_CHANGED: i32 = -67034;

/// Why a code that failed strict validity against its requirement has no identity, by its OSStatus, decided here by
/// the status and never by the words (D m/50391). A swapped binary is Unread and never cached: caching it would
/// refuse a peer that is about to be valid (D m/50377). Every other failure is the signature's verdict, Unmet.
fn invalid(status: i32) -> IdentityError {
    if status == STATIC_CODE_CHANGED {
        IdentityError::Unread(format!(
            "its code on disk changed under it, as in an upgrade, so it was not judged (OSStatus {status})"
        ))
    } else {
        IdentityError::Unmet(format!("its code is not Apple-anchored and strictly valid (OSStatus {status})"))
    }
}

/// One cached verdict: when it was checked, and what the check said.
type Held = std::collections::HashMap<Vec<u8>, (anemnez_clock::Mono, Result<Identity, IdentityError>)>;

/// Checks per process, keyed by the full audit token (see the module docs). The lock is never held while a check
/// runs. Its time is the handed-in `clock`'s (house rule 3), never read from the process, so a row drives it.
pub struct Verdicts {
    clock: anemnez_clock::Clock,
    /// How long a verified identity is kept.
    ttl: std::time::Duration,
    /// How long a refusal is kept: shorter, since a running process can fail strict validity briefly
    /// while its binary on disk is being replaced (an upgrade), and that must clear quickly (D,
    /// 2026-11-06).
    refused_ttl: std::time::Duration,
    cap: usize,
    held: std::sync::Mutex<Held>,
}

impl Verdicts {
    /// A cache on `clock` that keeps a verified identity for `ttl`, a refusal for `refused_ttl`, and at most `cap`
    /// verdicts (say 10 min, 60 s and 1024). The host hands in its one clock (house rule 3).
    #[must_use]
    pub fn on(
        clock: anemnez_clock::Clock,
        ttl: std::time::Duration,
        refused_ttl: std::time::Duration,
        cap: usize,
    ) -> Self {
        Self { clock, ttl, refused_ttl, cap, held: std::sync::Mutex::default() }
    }

    /// The verdict for `token`: the cached one while it is fresh, else `check`'s, cached unless it is
    /// [`IdentityError::Unread`]: a verified identity and a refusal the signature gave are kept, by the variant.
    /// The crate's own: a caller asks through [`of_peer_cached`] or [`of_peer_cached_judged`], so its closure's type
    /// is never a public surface (E m/52878).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn get_or_check(
        &self,
        token: &[u8],
        check: impl FnOnce() -> Result<Identity, IdentityError>,
    ) -> Result<Identity, IdentityError> {
        let now = self.clock.now_mono();
        if let Some((at, verdict)) = self.lock().get(token)
            && self.fresh(verdict, *at, now)
        {
            return verdict.clone();
        }
        let verdict = check();
        if !matches!(verdict, Err(IdentityError::Unread(_))) {
            let mut held = self.lock();
            if held.len() >= self.cap {
                held.retain(|_, (at, verdict)| self.fresh(verdict, *at, now));
                if held.len() >= self.cap
                    && let Some(oldest) = held.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone())
                {
                    held.remove(&oldest);
                }
            }
            held.insert(token.to_vec(), (now, verdict.clone()));
        }
        verdict
    }

    /// Whether a verdict checked at `at` still holds at `now`: a verified one for `ttl`, a refusal for
    /// the shorter `refused_ttl`.
    fn fresh(
        &self,
        verdict: &Result<Identity, IdentityError>,
        at: anemnez_clock::Mono,
        now: anemnez_clock::Mono,
    ) -> bool {
        let ttl = if verdict.is_ok() { self.ttl } else { self.refused_ttl };
        now.saturating_since(at) < ttl
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

/// [`of_peer`] through `verdicts`: the audit token is read per connection (cheap), and the code-signing
/// check runs only on a miss. BLOCKS on a miss, possibly for seconds.
#[cfg(target_os = "macos")]
pub fn of_peer_cached(verdicts: &Verdicts, socket: std::os::fd::BorrowedFd<'_>) -> Result<Identity, String> {
    of_peer_cached_judged(verdicts, socket).map_err(|e| e.to_string())
}

/// [`of_peer_cached`], typed as [`of_peer_judged`] is. BLOCKS on a miss, possibly for seconds.
///
/// # Errors
/// Why the peer has no identity, by variant.
#[cfg(target_os = "macos")]
pub fn of_peer_cached_judged(
    verdicts: &Verdicts,
    socket: std::os::fd::BorrowedFd<'_>,
) -> Result<Identity, IdentityError> {
    let token = audit_token(socket).map_err(IdentityError::Unread)?;
    verdicts.get_or_check(&token, || judged_peer(&token, &running::Mac))
}

/// A local socket's peer's whole audit token (`audit_token_t`'s eight words: auid, euid, egid, ruid,
/// rgid, pid, asid, pidversion): the ONE `LOCAL_PEERTOKEN` read every product calls (anemnez-service
/// docs/specs/SHARED.md; anemnez-service `product::peer` re-exports it). Cheap: one getsockopt, no
/// signature check. A short answer is an error, never a zero-filled token.
///
/// It is a LIVE read, not a record made at connect (H, 2026-11-09, measured): the kernel builds it from
/// whatever process holds the socket's peer pid NOW, the last process to use the socket. After the
/// connector execs it names the new image (a new pidversion), and a forked child writing on an
/// inherited connection can be the one named. Read it at accept and keep what you read. What it proves is
/// "the process using this socket now, by its holder's choice" (agora AGORA.md
/// #what-a-peers-audit-token-proves); nothing authorizes on it alone before the PROC_PIDFDSOCKETINFO
/// socket match.
#[cfg(target_os = "macos")]
pub fn audit_token_words(socket: std::os::fd::BorrowedFd<'_>) -> Result<[u32; 8], String> {
    use std::os::fd::AsRawFd;
    let mut token = [0u32; 8];
    let mut len = std::mem::size_of_val(&token) as libc::socklen_t;
    // SAFETY: a valid socket fd, and a buffer of `len` bytes (an audit_token_t) for getsockopt to fill.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERTOKEN,
            token.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(format!("its audit token cannot be read: {}", std::io::Error::last_os_error()));
    }
    if len as usize != std::mem::size_of_val(&token) {
        return Err(format!("LOCAL_PEERTOKEN answered {len} bytes, not an audit token"));
    }
    Ok(token)
}

/// [`audit_token_words`] as the kernel's 32 bytes, for a daemon that hands its peer's token to Agora's
/// `WhoIs` (agora-client), which names a process by this token and never by a pid (LADON.md §5b).
#[cfg(target_os = "macos")]
pub fn audit_token(socket: std::os::fd::BorrowedFd<'_>) -> Result<Vec<u8>, String> {
    Ok(audit_token_words(socket)?.iter().flat_map(|w| w.to_ne_bytes()).collect())
}

/// A process, exactly: its pid and the version of that pid (a pid reused, or an exec, is another version). It
/// carries the whole audit token it was read from (`words`), so a reader hands on the one read, never a token
/// rebuilt from the pair (M m/19189: anemnez-extension's `Peer.token`, for Agora's `WhoIs`); the word layout stays
/// this crate's. Two tokens are the same process when their pid and pidversion agree: `words` is what that read
/// returned, never part of which process it is.
#[derive(Clone, Copy, Debug)]
pub struct Token {
    pub pid: i32,
    pub pidversion: i32,
    pub words: [u32; 8],
}

impl PartialEq for Token {
    fn eq(&self, other: &Self) -> bool {
        (self.pid, self.pidversion) == (other.pid, other.pidversion)
    }
}

impl Eq for Token {}

impl std::hash::Hash for Token {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        (self.pid, self.pidversion).hash(state);
    }
}

#[cfg(target_os = "macos")]
impl Token {
    /// Whether this is the process that runs as `pid` now, as this process's own user (see [`current`]).
    pub fn is(&self, pid: i32) -> bool {
        current(pid).is_some_and(|now| now == *self)
    }

    /// The token's process, or None unless it runs as this process's effective user.
    fn from_words(t: &[u32; 8]) -> Option<Self> {
        // audit_token_to_euid, _pid and _pidversion (bsm/libbsm.h): words 1, 5 and 7.
        // SAFETY: geteuid has no preconditions.
        (t[1] == unsafe { libc::geteuid() }).then(|| Self { pid: t[5] as i32, pidversion: t[7] as i32, words: *t })
    }
}

/// The peer of `socket`, judged: the process holding its peer pid now (a live read, see
/// [`audit_token_words`]), refused unless it runs as this process's effective user.
#[cfg(target_os = "macos")]
pub fn peer(socket: std::os::fd::BorrowedFd<'_>) -> Result<Token, String> {
    Token::from_words(&audit_token_words(socket)?).ok_or_else(|| "the peer runs as another user".to_owned())
}

/// The process running as `pid` now, or `None` when there is none or it belongs to another user
/// (`task_name_for_pid`, then `TASK_AUDIT_TOKEN`).
#[cfg(target_os = "macos")]
pub fn current(pid: i32) -> Option<Token> {
    task_audit_token(pid).and_then(|words| Token::from_words(&words))
}

/// The audit token of the process running as `pid` now, by value (`task_name_for_pid`, then `TASK_AUDIT_TOKEN`), or
/// `None` when there is none or this process may not name it (another user's).
#[cfg(target_os = "macos")]
fn task_audit_token(pid: i32) -> Option<[u32; 8]> {
    /// `TASK_AUDIT_TOKEN` and its count (mach/task_info.h); libc does not carry them.
    const TASK_AUDIT_TOKEN: libc::c_uint = 15;
    const TASK_AUDIT_TOKEN_COUNT: libc::mach_msg_type_number_t = 8;
    unsafe extern "C" {
        /// This task's own port: what the `mach_task_self()` macro reads.
        static mach_task_self_: libc::mach_port_t;
        fn task_name_for_pid(target: libc::mach_port_t, pid: libc::c_int, name: *mut libc::mach_port_t) -> libc::c_int;
        fn mach_port_deallocate(task: libc::mach_port_t, name: libc::mach_port_t) -> libc::c_int;
    }
    let mut name: libc::mach_port_t = 0;
    // SAFETY: plain mach calls on this task's own port; `name` is released below once it was granted.
    unsafe {
        let me = mach_task_self_;
        if task_name_for_pid(me, pid, &mut name) != 0 {
            return None;
        }
        let mut token = [0u32; 8];
        let mut count = TASK_AUDIT_TOKEN_COUNT;
        let rc = libc::task_info(name, TASK_AUDIT_TOKEN, token.as_mut_ptr().cast(), &mut count);
        mach_port_deallocate(me, name);
        // A short answer is no token, never a zero-filled one.
        if rc != 0 || count != TASK_AUDIT_TOKEN_COUNT {
            return None;
        }
        Some(token)
    }
}

/// Who signed a running code, as [`code_of_pid`] decides it by requirement (G m/15989).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Signer {
    /// It satisfies `anchor apple`: Apple's own code, a platform binary.
    Apple,
    /// It satisfies `anchor apple generic` and names this verified team id.
    Team(String),
    /// Valid, but under neither anchor: ad hoc, or a certificate a host made itself.
    AdHoc,
}

/// A running process's code identity, verified from its audit token (never its pid alone, never its Info.plist): its
/// signing identifier and who signed it, and the process it was read from, exactly, so a caller can hold the same
/// process from the read to its act (G m/16009): a pid reused, or an exec, is another [`Token`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CodeIdentity {
    pub identifier: String,
    pub signer: Signer,
    /// The process read: its pid and pidversion, from the same audit token the code was found by.
    pub process: Token,
}

/// Who signed a code, from what the Security calls answered: whether it satisfies `anchor apple`, whether it satisfies
/// `anchor apple generic`, and the team id its signing information names. Pure, so each case has a row. A team id is
/// believed only under the generic anchor; anything else valid is [`Signer::AdHoc`].
#[must_use]
pub fn signer(apple: bool, apple_generic: bool, team: Option<String>) -> Signer {
    match (apple, apple_generic, team) {
        (true, _, _) => Signer::Apple,
        (false, true, Some(team)) if !team.is_empty() => Signer::Team(team),
        _ => Signer::AdHoc,
    }
}

/// The code identity of the process running as `pid` now (G m/15989; miniond's consent floor, I m/15971): its audit
/// token read by value and held to `pid`, the running code that token names (`kSecGuestAttributeAudit`, never the pid
/// alone), validated strictly with no flag loosened, and its [`Signer`] decided by requirement. Err when there is no
/// such process, when it isn't this process's to name (another user's, as SecurityAgent may be), or when its code
/// isn't valid: a caller that guards with it refuses on Err, the safe direction.
/// BLOCKS, possibly for seconds: never on an async worker (see the module docs).
///
/// # Errors
/// Why the code identity couldn't be read, in words.
#[cfg(target_os = "macos")]
pub fn code_of_pid(pid: i32) -> Result<CodeIdentity, String> {
    let (token, process) = token_of_pid(pid)?;
    code_of_token(&token, process, &running::Mac)
}

/// [`code_of_pid`]'s read of the code `token` names, guarded through `kernel`: the seam its row plants a place in.
#[cfg(target_os = "macos")]
fn code_of_token(token: &[u8], process: Token, kernel: &impl running::Kernel) -> Result<CodeIdentity, String> {
    let code = guarded_guest(token, kernel)?;
    let (identifier, apple, generic, team) = macos::code_identity(&code)?;
    Ok(CodeIdentity { identifier, signer: signer(apple, generic, team), process })
}

/// The audit token of the process running as `pid` now, read by value and held to `pid`, as bytes, and the process it
/// names: the one way [`code_of_pid`] and [`cdhash_of_pid`] reach a running code.
#[cfg(target_os = "macos")]
fn token_of_pid(pid: i32) -> Result<(Vec<u8>, Token), String> {
    let words =
        task_audit_token(pid).ok_or_else(|| format!("pid {pid}: no audit token (gone, or not ours to name)"))?;
    // audit_token_to_pid (bsm/libbsm.h): word 5. The token read must be the pid asked, by value.
    let named = i32::try_from(words[5]).map_err(|_| format!("pid {pid}: its audit token names no pid"))?;
    if named != pid {
        return Err(format!("pid {pid}: its audit token names pid {named}"));
    }
    let token: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
    // audit_token_to_pidversion: word 7, from the same token.
    Ok((token, Token { pid, pidversion: words[7] as i32, words }))
}

/// Off macOS there is no code identity to read.
///
/// # Errors
/// Always.
#[cfg(not(target_os = "macos"))]
pub fn code_of_pid(_: i32) -> Result<CodeIdentity, String> {
    Err("code identity is read only on macOS".to_owned())
}

/// A code file's identity, read from its signature on disk: its signing identifier and who signed it. No process is
/// named, since none runs it yet.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    pub identifier: String,
    pub signer: Signer,
}

/// The code identity of the file at `path`, read as [`code_of_pid`] reads a running process's (B, D direct 11-23): its
/// static code validated strictly with no flag loosened, every architecture and any nested code included
/// (`kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode`), and its [`Signer`] decided by
/// requirement. Nothing is read from its signature before that passes. Err when there is no file, when it isn't code,
/// or when its signature doesn't hold, so a caller that guards with it refuses on Err, the safe direction.
///
/// A path names whatever is there when it's read, so a pass here says nothing about what runs later. A caller that
/// runs the file proves a copy, runs that same copy, and checks the running child with [`code_of_pid`] before its
/// first write. That last check is the guard. A 0700 store keeps out other users, not other processes of this user,
/// and agents run as this user, so the copy can still be swapped between this check and the exec (D, m/28608).
/// BLOCKS, possibly for seconds on a large binary: never on an async worker (see the module docs).
///
/// # Errors
/// Why the code identity couldn't be read, in words.
#[cfg(target_os = "macos")]
pub fn code_of_path(path: &std::path::Path) -> Result<FileIdentity, String> {
    let code = macos::static_at(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (identifier, apple, generic, team) =
        macos::code_identity(&code).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(FileIdentity { identifier, signer: signer(apple, generic, team) })
}

/// Off macOS there is no code identity to read.
///
/// # Errors
/// Always.
#[cfg(not(target_os = "macos"))]
pub fn code_of_path(_: &std::path::Path) -> Result<FileIdentity, String> {
    Err("code identity is read only on macOS".to_owned())
}

/// The cdhash of the code running as `pid` now (D m/67489, a launch grant's [check-before-and-after]): 40 lowercase
/// hex digits, the code directory hash the kernel loaded (`CS_OPS_CDHASH`), read by `pid`'s audit token with its status
/// in the same window, and the process it was read from, so a caller stops exactly that one on a mismatch. What runs is
/// the kernel's (N, D m/67906/7): the file is never read, so a file replaced under a running process changes nothing
/// here, and the kernel refuses a token whose pidversion is no longer the process's. BLOCKS: never on an async worker.
///
/// # Errors
/// Why it couldn't be read, in words: `running-code-not-valid` when the kernel no longer holds it valid. A caller that
/// guards with it refuses on Err.
#[cfg(target_os = "macos")]
pub fn cdhash_of_pid(pid: i32) -> Result<(String, Token), String> {
    use running::Kernel as _;
    let (token, process) = token_of_pid(pid)?;
    let read = running::Mac.running(&token).map_err(|e| format!("pid {pid}: {e}"))?;
    Ok((running_cdhash(&read).map_err(|e| format!("pid {pid}: {e}"))?, process))
}

/// Off macOS there is no code to read.
///
/// # Errors
/// Always.
#[cfg(not(target_os = "macos"))]
pub fn cdhash_of_pid(_: i32) -> Result<(String, Token), String> {
    Err("code identity is read only on macOS".to_owned())
}

/// What the kernel holds for a running code, as its cdhash: only while its status says `CS_VALID`. Pure, so each case
/// has a row.
fn running_cdhash(read: &running::Running) -> Result<String, String> {
    if read.status & running::CS_VALID == 0 {
        return Err(format!(
            "running-code-not-valid: the kernel's status {:#x} for its running code lacks CS_VALID",
            read.status
        ));
    }
    cdhash_hex(&read.cdhash)
}

/// The cdhashes of the code file (or bundle) at `path` now: one per architecture slice of its main executable, each
/// slice validated strictly and then read from its signing information, sorted and each once, 40 lowercase hex digits
/// apiece. A universal binary is many codes, and which slice runs is the kernel's choice (on Apple silicon
/// /bin/sleep's slice-less read is arm64e.x1, while arm64e is what runs), so what a launch may run is this set, and the
/// running code's [`cdhash_of_pid`] must be one of it (D m/67489). A path names whatever is there when it's read: a
/// caller that launches it checks the running process after. BLOCKS: never on an async worker.
///
/// # Errors
/// Why they couldn't be read, in words: a slice that doesn't validate fails the whole read.
#[cfg(target_os = "macos")]
pub fn cdhashes_of_path(path: &std::path::Path) -> Result<Vec<String>, String> {
    let at = |e: String| format!("{}: {e}", path.display());
    let code = macos::static_at(path).map_err(at)?;
    let whole = macos::signing_valid(&code).map_err(at)?;
    let main = whole.main_executable.ok_or_else(|| at("its signature names no main executable".to_owned()))?;
    let head = read_head(&main).map_err(|e| format!("{}: {e}", main.display()))?;
    let mut out = Vec::new();
    match fat_slices(&head)? {
        None => out.push(cdhash_hex(&whole.cdhash).map_err(at)?),
        Some(slices) => {
            for (cpu, sub) in slices {
                let slice = macos::static_slice(path, cpu, sub).map_err(at)?;
                let read = macos::signing_valid(&slice).map_err(|e| at(format!("slice {cpu}/{sub:#x}: {e}")))?;
                out.push(cdhash_hex(&read.cdhash).map_err(at)?);
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Off macOS there is no code to read.
///
/// # Errors
/// Always.
#[cfg(not(target_os = "macos"))]
pub fn cdhashes_of_path(_: &std::path::Path) -> Result<Vec<String>, String> {
    Err("code identity is read only on macOS".to_owned())
}

/// The first bytes of a file, enough for a fat header of [`FAT_MAX`] slices.
#[cfg(target_os = "macos")]
fn read_head(path: &std::path::Path) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut head = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(8 + 32 * FAT_MAX as u64).read_to_end(&mut head))
        .map_err(|e| e.to_string())?;
    Ok(head)
}

/// A cdhash's bytes as lowercase hex: exactly 20 (the code directory's hash, truncated), anything else Err.
///
/// # Errors
/// Bytes of any other length.
pub fn cdhash_hex(bytes: &[u8]) -> Result<String, String> {
    if bytes.len() != 20 {
        return Err(format!("its cdhash is {} bytes, where a cdhash is 20", bytes.len()));
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// The most slices a fat header may name before it is refused as malformed.
const FAT_MAX: usize = 32;

/// A Mach-O fat header's slices, as (cputype, cpusubtype), or None for a file that isn't fat (a thin Mach-O). Pure,
/// so each shape has a row: big-endian `FAT_MAGIC` (20-byte entries) and `FAT_MAGIC_64` (32-byte entries).
///
/// # Errors
/// A fat header that names no slice, more than [`FAT_MAX`], or more than its bytes hold.
pub fn fat_slices(head: &[u8]) -> Result<Option<Vec<(i32, i32)>>, String> {
    let word = |at: usize| head.get(at..at + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]));
    let entry = match word(0) {
        Some(0xcafe_babe) => 20,
        Some(0xcafe_babf) => 32,
        _ => return Ok(None),
    };
    let n = word(4).ok_or("a fat header cut short")? as usize;
    if n == 0 || n > FAT_MAX {
        return Err(format!("a fat header naming {n} slices, where one names 1 to {FAT_MAX}"));
    }
    (0..n)
        .map(|i| {
            let at = 8 + i * entry;
            match (word(at), word(at + 4)) {
                (Some(cpu), Some(sub)) => Ok((cpu as i32, sub as i32)),
                _ => Err(format!("a fat header naming {n} slices holds fewer")),
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(Some)
}

/// The pid in a local socket's peer's audit token (its sixth word), read live (see [`audit_token_words`]):
/// the process using the socket now, so a holder can require the one child it started (retrust).
#[cfg(target_os = "macos")]
pub fn peer_pid(socket: std::os::fd::BorrowedFd<'_>) -> Result<i32, String> {
    let token = audit_token(socket)?;
    let word = token.get(20..24).ok_or_else(|| "its audit token is too short to name a pid".to_owned())?;
    Ok(i32::from_ne_bytes([word[0], word[1], word[2], word[3]]))
}

/// The signature of the code behind a local socket's peer, if it meets `requirement`.
#[cfg(target_os = "macos")]
pub fn signature_of_peer(socket: std::os::fd::BorrowedFd<'_>, requirement: &str) -> Result<Signature, String> {
    signature_of_token(&audit_token(socket)?, requirement, &running::Mac)
}

/// [`signature_of_peer`]'s check of the code `token` names, guarded through `kernel`: the seam its row plants a place in.
#[cfg(target_os = "macos")]
fn signature_of_token(token: &[u8], requirement: &str, kernel: &impl running::Kernel) -> Result<Signature, String> {
    macos::check(&guarded_guest(token, kernel)?, requirement)
}

/// The running code `token` names, found only once where it runs from is in the boot volume group ([`placed::guard`]):
/// the one way every reader of a process's code but [`judged_peer`] reaches it, so none opens a file on another volume
/// (I's must the-claim-is-what-the-code-holds). Where it runs from is `kernel`'s word ([`running::Mac`] in the product),
/// as [`judged_peer`]'s is, so a row plants a place off the boot group on any host (I's nit guarded-guest-seam).
///
/// # Errors
/// Refused where it runs from, in its words, or its code not found.
#[cfg(target_os = "macos")]
fn guarded_guest(token: &[u8], kernel: &impl running::Kernel) -> Result<macos::Code, String> {
    placed::guard(&kernel.placed(token)?).map_err(|refused| refused.why().to_owned())?;
    macos::guest_by_audit(token)
}

/// One row of a host's trust table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Trusted {
    /// The Anemnez rule for one team: its `ai.anemnez.<product>` writes what that product owns (who owns
    /// what is the caller's to say: [`TrustTable::admits`]'s `owner`).
    Anemnez { team: String },
    /// One other team's process, scoped to exactly one segment. Added by a person, never by code.
    Scoped { team: String, identifier: String, segment: String },
}

/// Who a host trusts, and with what: data a person can change, never a constant in a decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrustTable {
    entries: Vec<Trusted>,
}

/// Every Anemnez signing identifier starts so: `ai.anemnez.<product>`.
pub const ANEMNEZ_PREFIX: &str = "ai.anemnez.";

impl TrustTable {
    pub fn new(entries: Vec<Trusted>) -> Self {
        Self { entries }
    }

    /// The default data: the Anemnez rule for `team` and nothing else (the User's interim policy, 2026-11-05:
    /// Anemnez-managed apps only). Where the team comes from (a host's trust policy) is the caller's.
    pub fn anemnez(team: &str) -> Self {
        Self::new(vec![Trusted::Anemnez { team: team.to_owned() }])
    }

    /// The house's own trust: the Anemnez rule for [`ANEMNEZ_TEAM`], never a team read from the caller's own
    /// signature.
    pub fn house() -> Self {
        Self::anemnez(ANEMNEZ_TEAM)
    }

    pub fn entries(&self) -> &[Trusted] {
        &self.entries
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Whether `who` is under the Anemnez rule here (its team has an [`Trusted::Anemnez`] row).
    pub fn is_anemnez(&self, who: &Identity) -> bool {
        self.entries.iter().any(|t| matches!(t, Trusted::Anemnez { team } if *team == who.team))
    }

    /// Whether `who` may write `segment`, whose owner under the Anemnez rule is the product `owner` (None
    /// when no product owns it). A scoped row admits exactly its one segment; the Anemnez rule admits
    /// `ai.anemnez.<owner>` of a trusted team; nothing else is admitted. Err says why not.
    pub fn admits(&self, who: &Identity, segment: &str, owner: Option<&str>) -> Result<(), String> {
        let scoped = self.entries.iter().any(|t| {
            matches!(t, Trusted::Scoped { team, identifier, segment: s }
                if *team == who.team && *identifier == who.identifier && s == segment)
        });
        if scoped {
            return Ok(());
        }
        let Identity { team, identifier } = who;
        if !self.is_anemnez(who) {
            return Err(format!(
                "{identifier} (team {team}) is no team this host trusts to write, so it may only read"
            ));
        }
        match owner {
            Some(product) if identifier.strip_prefix(ANEMNEZ_PREFIX) == Some(product) => Ok(()),
            Some(product) => {
                Err(format!("'{segment}' belongs to {product} ({ANEMNEZ_PREFIX}{product}), not {identifier}"))
            }
            None => Err(format!("no product here owns '{segment}', so {identifier} may not write it")),
        }
    }
}

#[path = "identity_placed.rs"]
mod placed;
#[path = "identity_running.rs"]
mod running;

#[cfg(target_os = "macos")]
mod macos {
    use super::IdentityError;
    use core_foundation::base::{CFRelease, CFType, CFTypeRef, TCFType};
    use core_foundation::data::CFData;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::number::CFNumber;
    use core_foundation::string::CFString;
    use security_framework_sys::code_signing::{
        SecCodeCheckValidity, SecCodeCopyGuestWithAttributes, SecCodeRef, SecRequirementCreateWithString,
        SecRequirementRef, SecStaticCodeCheckValidity, SecStaticCodeCreateWithPath, SecStaticCodeRef,
        kSecCSCheckAllArchitectures, kSecCSCheckNestedCode, kSecCSStrictValidate, kSecGuestAttributeAudit,
    };

    // Security.framework, not in security-framework-sys: the signing information of a (running) code and its
    // designated requirement. A requirement's text is crate::access's, its one declaration.
    unsafe extern "C" {
        fn SecCodeCopySigningInformation(code: CFTypeRef, flags: u32, information: *mut CFDictionaryRef) -> i32;
        fn SecCodeCopyDesignatedRequirement(code: CFTypeRef, flags: u32, requirement: *mut SecRequirementRef) -> i32;
    }

    /// `code`'s designated requirement, as text: strictly valid first (no requirement, no flag loosened), and nothing
    /// read from its signature before that passes.
    pub(super) fn designated_requirement(code: &impl Signed) -> Result<String, String> {
        let status = validity(code, None)?;
        if status != 0 {
            return Err(format!("its code is not strictly valid (OSStatus {status})"));
        }
        let mut requirement: SecRequirementRef = std::ptr::null_mut();
        // SAFETY: a valid code ref (a SecCode is accepted where a SecStaticCode is); `requirement` is +1 on success.
        let status = unsafe { SecCodeCopyDesignatedRequirement(code.static_ref().cast(), 0, &mut requirement) };
        if status != 0 || requirement.is_null() {
            return Err(format!("its designated requirement cannot be read (OSStatus {status})"));
        }
        let text = crate::access::printed(requirement.cast());
        // SAFETY: ours (+1), released once.
        unsafe { CFRelease(requirement.cast()) };
        text.map_err(|status| format!("its designated requirement has no text (OSStatus {status})"))
    }

    /// Whether this process's running code satisfies `requirement`: for the requirement read's own row.
    #[cfg(test)]
    pub(super) fn self_satisfies(requirement: &str) -> Result<bool, String> {
        satisfies(&guest_self()?, requirement)
    }
    /// kSecCSSigningInformation | kSecCSRequirementInformation | kSecCSDynamicInformation.
    const INFORMATION: u32 = (1 << 1) | (1 << 2) | (1 << 3);

    /// A running code (a `SecCode`), owned (+1), released on drop.
    pub(super) struct Code(SecCodeRef);

    /// A file's static code (a `SecStaticCode`), owned (+1), released on drop. A type of its own, so a question only
    /// a running code answers (a guest, a pid, dynamic validity) can't be asked of a file: the compiler holds that line.
    pub(super) struct File(SecStaticCodeRef);

    impl Drop for File {
        fn drop(&mut self) {
            // SAFETY: ours (+1), released once.
            unsafe { CFRelease(self.0.cast()) };
        }
    }

    /// What a running code and a file share: their static view (signing information, the designated requirement), and
    /// strict validity, each by the call for its kind.
    pub(super) trait Signed {
        /// The code as a `SecStaticCode`, for the calls that take one: a `SecCode` is accepted where one is.
        fn static_ref(&self) -> SecStaticCodeRef;
        /// Strict validity against `req` (null: validity alone), with no flag loosened, as its OSStatus.
        fn check_validity(&self, req: SecRequirementRef) -> i32;
    }

    impl Signed for Code {
        fn static_ref(&self) -> SecStaticCodeRef {
            self.0.cast()
        }
        fn check_validity(&self, req: SecRequirementRef) -> i32 {
            // SAFETY: a valid running code ref; `req` is valid or null (validity alone).
            unsafe { SecCodeCheckValidity(self.0, kSecCSStrictValidate, req) }
        }
    }

    impl Signed for File {
        fn static_ref(&self) -> SecStaticCodeRef {
            self.0
        }
        fn check_validity(&self, req: SecRequirementRef) -> i32 {
            // A file is checked whole: every architecture it carries and any code nested in it, none skipped.
            // SAFETY: a valid static code ref; `req` is valid or null (validity alone).
            unsafe {
                SecStaticCodeCheckValidity(
                    self.0,
                    kSecCSStrictValidate | kSecCSCheckAllArchitectures | kSecCSCheckNestedCode,
                    req,
                )
            }
        }
    }

    impl Drop for Code {
        fn drop(&mut self) {
            // SAFETY: ours (+1), released once.
            unsafe { CFRelease(self.0.cast()) };
        }
    }

    fn guest(attribute: CFString, value: CFType) -> Result<Code, String> {
        let attrs = CFDictionary::from_CFType_pairs(&[(attribute.as_CFType(), value)]);
        let mut code: SecCodeRef = std::ptr::null_mut();
        // SAFETY: a null host (the system) and a well-formed attribute dictionary; `code` is +1 on success.
        let status =
            unsafe { SecCodeCopyGuestWithAttributes(std::ptr::null_mut(), attrs.as_concrete_TypeRef(), 0, &mut code) };
        if status != 0 || code.is_null() {
            return Err(format!("its running code cannot be found (OSStatus {status})"));
        }
        Ok(Code(code))
    }

    /// This process's own running code.
    pub(super) fn guest_self() -> Result<Code, String> {
        let mut code: SecCodeRef = std::ptr::null_mut();
        // SAFETY: default flags; `code` is +1 on success.
        let status = unsafe { security_framework_sys::code_signing::SecCodeCopySelf(0, &mut code) };
        if status != 0 || code.is_null() {
            return Err(format!("its own running code cannot be found (OSStatus {status})"));
        }
        Ok(Code(code))
    }

    /// The static code of the file at `path`: the file read when it's validated, not when this returns.
    pub(super) fn static_at(path: &std::path::Path) -> Result<File, String> {
        let url = core_foundation::url::CFURL::from_path(path, false).ok_or("its path is not a file URL")?;
        let mut code: SecStaticCodeRef = std::ptr::null_mut();
        // SAFETY: a valid file URL and default flags; `code` is +1 on success.
        let status = unsafe { SecStaticCodeCreateWithPath(url.as_concrete_TypeRef(), 0, &mut code) };
        if status != 0 || code.is_null() {
            return Err(format!("it is not code that can be read (OSStatus {status})"));
        }
        Ok(File(code))
    }

    unsafe extern "C" {
        fn SecStaticCodeCreateWithPathAndAttributes(
            path: core_foundation::url::CFURLRef,
            flags: u32,
            attributes: CFDictionaryRef,
            code: *mut SecStaticCodeRef,
        ) -> i32;
        static kSecCodeAttributeArchitecture: core_foundation::string::CFStringRef;
        static kSecCodeAttributeSubarchitecture: core_foundation::string::CFStringRef;
    }

    /// The static code of one architecture slice of the code at `path` (cputype and cpusubtype, as its fat header names
    /// them), owned.
    pub(super) fn static_slice(path: &std::path::Path, cpu: i32, sub: i32) -> Result<File, String> {
        let url = core_foundation::url::CFURL::from_path(path, false).ok_or("its path is not a file URL")?;
        // SAFETY: static CFString constants from Security.framework.
        let (arch, subarch) = unsafe {
            (
                CFString::wrap_under_get_rule(kSecCodeAttributeArchitecture),
                CFString::wrap_under_get_rule(kSecCodeAttributeSubarchitecture),
            )
        };
        let attributes = CFDictionary::from_CFType_pairs(&[
            (arch, CFNumber::from(cpu).as_CFType()),
            (subarch, CFNumber::from(sub).as_CFType()),
        ]);
        let mut code: SecStaticCodeRef = std::ptr::null_mut();
        // SAFETY: a valid file URL and dictionary; `code` is +1 on success.
        let status = unsafe {
            SecStaticCodeCreateWithPathAndAttributes(
                url.as_concrete_TypeRef(),
                0,
                attributes.as_concrete_TypeRef(),
                &mut code,
            )
        };
        if status != 0 || code.is_null() {
            return Err(format!("its slice {cpu}/{sub:#x} is not code that can be read (OSStatus {status})"));
        }
        Ok(File(code))
    }

    /// [`signing_of`] once strict validity passed (no requirement, no flag loosened): what a file's cdhash and main
    /// executable are read from, nothing before the check.
    pub(super) fn signing_valid(code: &impl Signed) -> Result<Signing, String> {
        let status = validity(code, None)?;
        if status != 0 {
            return Err(format!("its code is not strictly valid (OSStatus {status})"));
        }
        signing_of(code).map_err(|e| e.why().to_owned())
    }

    /// The running code an audit token names.
    pub(super) fn guest_by_audit(token: &[u8]) -> Result<Code, String> {
        // SAFETY: a static CFString constant.
        let key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributeAudit) };
        guest(key, CFData::from_buffer(token).as_CFType())
    }

    /// The running code a pid names: for tests only, which have no other process's audit token at hand.
    #[cfg(test)]
    pub(super) fn guest_by_pid(pid: i32) -> Result<Code, String> {
        use security_framework_sys::code_signing::kSecGuestAttributePid;
        // SAFETY: a static CFString constant.
        let key = unsafe { CFString::wrap_under_get_rule(kSecGuestAttributePid) };
        guest(key, CFNumber::from(pid).as_CFType())
    }

    /// `SecCodeCheckValidity` with `kSecCSStrictValidate` (no flag loosened) against `requirement`, or validity alone
    /// when `None`: its OSStatus, for each caller to word. Err only when the requirement doesn't parse.
    fn validity(code: &impl Signed, requirement: Option<&str>) -> Result<i32, String> {
        let mut req: SecRequirementRef = std::ptr::null_mut();
        if let Some(requirement) = requirement {
            let text = CFString::new(requirement);
            // SAFETY: a well-formed requirement string; `req` is +1 on success.
            let status = unsafe { SecRequirementCreateWithString(text.as_concrete_TypeRef(), 0, &mut req) };
            if status != 0 || req.is_null() {
                return Err(format!("the requirement does not parse (OSStatus {status})"));
            }
        }
        let status = code.check_validity(req);
        if !req.is_null() {
            // SAFETY: ours (+1), released once.
            unsafe { CFRelease(req.cast()) };
        }
        Ok(status)
    }

    /// `errSecCSReqFailed`: the code is valid but doesn't satisfy the requirement.
    const REQ_FAILED: i32 = -67050;

    /// Whether `code` (already strictly valid) satisfies `requirement`: Ok(false) only for errSecCSReqFailed, every
    /// other failure an Err.
    fn satisfies(code: &impl Signed, requirement: &str) -> Result<bool, String> {
        match validity(code, Some(requirement))? {
            0 => Ok(true),
            REQ_FAILED => Ok(false),
            other => Err(format!("its code is not strictly valid (OSStatus {other})")),
        }
    }

    /// A running code's identifier, whether it satisfies `anchor apple` and `anchor apple generic`, and the team id
    /// its signing information names: validated strictly first (no requirement, no flag loosened), and nothing read
    /// from its signature before that passes.
    pub(super) fn code_identity(code: &impl Signed) -> Result<(String, bool, bool, Option<String>), String> {
        let status = validity(code, None)?;
        if status != 0 {
            return Err(format!("its code is not strictly valid (OSStatus {status})"));
        }
        let apple = satisfies(code, "anchor apple")?;
        let generic = satisfies(code, super::APPLE_ANCHORED)?;
        let mut info: CFDictionaryRef = std::ptr::null();
        // SAFETY: a valid code ref (a SecCode is accepted where a SecStaticCode is); `info` is +1 on success.
        let status = unsafe { SecCodeCopySigningInformation(code.static_ref().cast(), INFORMATION, &mut info) };
        if status != 0 || info.is_null() {
            return Err(format!("its signing information cannot be read (OSStatus {status})"));
        }
        // SAFETY: a +1 dictionary, owned from here.
        let info: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(info) };
        let text = |key: &str| {
            info.find(CFString::new(key))
                .map(|v| v.clone())
                .and_then(|v| v.downcast::<CFString>())
                .map(|s| s.to_string())
        };
        let identifier = text("identifier").ok_or("its signature names no identifier")?;
        Ok((identifier, apple, generic, text("teamid")))
    }

    /// Whether `code` meets `requirement`, validated strictly, and what its signature then says. Nothing is
    /// read from the signature before the check passes.
    pub(super) fn check(code: &impl Signed, requirement: &str) -> Result<super::Signature, String> {
        check_judged(code, requirement).map_err(|e| e.to_string())
    }

    /// [`check`], typed where each refusal is decided: a requirement that doesn't parse or signing information
    /// that can't be read judged nothing (Unread); a failed validity is by its status ([`super::invalid`]); a
    /// signature naming no identifier or team is its own verdict (Unmet).
    pub(super) fn check_judged(code: &impl Signed, requirement: &str) -> Result<super::Signature, IdentityError> {
        let status = validity(code, Some(requirement)).map_err(IdentityError::Unread)?;
        if status != 0 {
            return Err(super::invalid(status));
        }
        signature_of(code).map(|(signature, _)| signature)
    }

    /// The validity status of `code` against `requirement` (strict, no flag loosened), so a caller can open a path on
    /// one status by value ([`super::STATIC_CODE_CHANGED`]) before any words are made.
    pub(super) fn status_against(code: &impl Signed, requirement: &str) -> Result<i32, IdentityError> {
        validity(code, Some(requirement)).map_err(IdentityError::Unread)
    }

    /// What `code`'s signature says, and the code directory hash it names: read only after a check passed.
    pub(super) fn signature_of(code: &impl Signed) -> Result<(super::Signature, Vec<u8>), IdentityError> {
        let read = signing_of(code)?;
        let unmet = |why: &str| IdentityError::Unmet(why.to_owned());
        let identifier = read.identifier.ok_or_else(|| unmet("its signature names no identifier"))?;
        let team = read.team.ok_or_else(|| unmet("its signature names no team"))?;
        Ok((super::Signature { team, identifier, flags: read.flags, entitlements: read.entitlements }, read.cdhash))
    }

    /// What a signature says, each field as read: [`signature_of`] then decides which it needs.
    #[derive(Debug)]
    pub(super) struct Signing {
        pub identifier: Option<String>,
        pub team: Option<String>,
        pub flags: u32,
        pub entitlements: Vec<String>,
        pub cdhash: Vec<u8>,
        /// The main executable it names (a bundle's, or the file itself).
        pub main_executable: Option<std::path::PathBuf>,
    }

    /// `code`'s signing information, as [`Signing`]: read only after a check passed.
    pub(super) fn signing_of(code: &impl Signed) -> Result<Signing, IdentityError> {
        let mut info: CFDictionaryRef = std::ptr::null();
        // SAFETY: a valid code ref (a SecCode is accepted where a SecStaticCode is); `info` is +1 on success.
        let status = unsafe { SecCodeCopySigningInformation(code.static_ref().cast(), INFORMATION, &mut info) };
        if status != 0 || info.is_null() {
            return Err(IdentityError::Unread(format!("its signing information cannot be read (OSStatus {status})")));
        }
        // SAFETY: a +1 dictionary, owned from here.
        let info: CFDictionary<CFString, CFType> = unsafe { CFDictionary::wrap_under_create_rule(info) };
        let get = |key: &str| info.find(CFString::new(key)).map(|v| v.clone());
        let text = |key: &str| get(key).and_then(|v| v.downcast::<CFString>()).map(|s| s.to_string());
        let (identifier, team) = (text("identifier"), text("teamid"));
        let flags = get("flags")
            .and_then(|v| v.downcast::<CFNumber>())
            .and_then(|n| n.to_i64())
            .and_then(|n| u32::try_from(n).ok())
            .unwrap_or(0);
        let entitlements = get("entitlements-dict")
            .and_then(|v| v.downcast::<CFDictionary>())
            .map(|d| {
                let (keys, _) = d.get_keys_and_values();
                keys.into_iter()
                    // SAFETY: the keys of an entitlements dictionary are CFStrings, borrowed from it.
                    .map(|k| unsafe { CFString::wrap_under_get_rule(k.cast()) }.to_string())
                    .collect()
            })
            .unwrap_or_default();
        let cdhash = get("unique").and_then(|v| v.downcast::<CFData>()).map(|d| d.bytes().to_vec()).unwrap_or_default();
        let main_executable =
            get("main-executable").and_then(|v| v.downcast::<core_foundation::url::CFURL>()).and_then(|u| u.to_path());
        Ok(Signing { identifier, team, flags, entitlements, cdhash, main_executable })
    }
}

#[cfg(test)]
#[path = "identity_tests.rs"]
mod tests;
