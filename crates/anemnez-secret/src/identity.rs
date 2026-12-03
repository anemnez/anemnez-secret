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

/// The one judgment of a peer by its audit token: strictly valid against [`APPLE_ANCHORED`] and judged; or, on
/// [`STATIC_CODE_CHANGED`] alone (a file replaced under it), judged as the code that runs by `kernel` (D m/67362).
#[cfg(target_os = "macos")]
fn judged_peer(token: &[u8], kernel: &impl running::Kernel) -> Result<Identity, IdentityError> {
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
    let words =
        task_audit_token(pid).ok_or_else(|| format!("pid {pid}: no audit token (gone, or not ours to name)"))?;
    // audit_token_to_pid (bsm/libbsm.h): word 5. The token read must be the pid asked, by value.
    let named = i32::try_from(words[5]).map_err(|_| format!("pid {pid}: its audit token names no pid"))?;
    if named != pid {
        return Err(format!("pid {pid}: its audit token names pid {named}"));
    }
    let token: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
    let code = macos::guest_by_audit(&token)?;
    let (identifier, apple, generic, team) = macos::code_identity(&code)?;
    // audit_token_to_pidversion: word 7, from the same token.
    let process = Token { pid, pidversion: words[7] as i32, words };
    Ok(CodeIdentity { identifier, signer: signer(apple, generic, team), process })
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
    macos::check(&macos::guest_by_audit(&audit_token(socket)?)?, requirement)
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
        Ok(Signing { identifier, team, flags, entitlements, cdhash })
    }
}

#[cfg(test)]
mod tests {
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

    /// This test process reads too: its own identifier, signed ad hoc by the linker, never Apple or a team.
    #[cfg(target_os = "macos")]
    #[test]
    fn this_test_process_reads_as_ad_hoc() {
        let me = i32::try_from(std::process::id()).expect("a pid");
        let read = super::code_of_pid(me).expect("this process's code identity");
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
        let v = super::Verdicts::on(
            manual.clock(),
            std::time::Duration::from_secs(600),
            std::time::Duration::from_secs(60),
            8,
        );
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
        let stale = super::Verdicts::on(
            anemnez_clock::Clock::system(),
            std::time::Duration::ZERO,
            std::time::Duration::ZERO,
            8,
        );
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
            table
                .admits(&herald, "artichoke", Some("artichoke"))
                .expect_err("foreign")
                .contains("belongs to artichoke")
        );
        assert!(table.admits(&herald, "nobody", None).expect_err("unowned").contains("no product here owns"));
        let posing = id("ABCDE12345", "ai.anemnez.herald");
        assert!(
            table.admits(&posing, "herald", Some("herald")).expect_err("posing").contains("no team this host trusts")
        );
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
        assert!(
            TrustTable::default().admits(&herald, "herald", Some("herald")).is_err(),
            "an empty table admits nobody"
        );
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
        let out =
            std::process::Command::new("/usr/bin/codesign").args(["-d", "-r-"]).arg(&me).output().expect("codesign");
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
        assert!(found.contains("not Apple-anchored"), "the token was read and the code checked: {found}");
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
}
