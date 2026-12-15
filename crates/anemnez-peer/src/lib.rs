//! Who is on the other end of a local socket, read from the kernel (ergon:N/peer-reads-leaf, E m/96728): the peer's
//! audit token, its pid and its effective uid. libc alone, so a client every product links (anemnez-swarm-client's uid
//! wall) reads its server without anemnez-secret's trust and signing tree. anemnez-secret re-exports each read from
//! `identity`, so there is one implementation (rule 2), and what a token proves is said there.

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

/// The pid in a local socket's peer's audit token (its sixth word), read live (see [`audit_token_words`]):
/// the process using the socket now, so a holder can require the one child it started (retrust).
#[cfg(target_os = "macos")]
pub fn peer_pid(socket: std::os::fd::BorrowedFd<'_>) -> Result<i32, String> {
    let token = audit_token(socket)?;
    let word = token.get(20..24).ok_or_else(|| "its audit token is too short to name a pid".to_owned())?;
    Ok(i32::from_ne_bytes([word[0], word[1], word[2], word[3]]))
}

/// A local socket's peer's effective uid, as the kernel holds it: `getpeereid` on macOS, `SO_PEERCRED` on Linux. The
/// one read behind a uid wall (anemnez-swarm-client's `server_is`: a server that isn't our own user is refused). An
/// unreadable answer is an error, never a uid, so a wall built on it refuses.
///
/// # Errors
/// The kernel didn't answer: not a connected local socket, or the read failed.
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
pub fn peer_euid(socket: std::os::fd::BorrowedFd<'_>) -> Result<u32, String> {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid): (libc::uid_t, libc::gid_t) = (0, 0);
    // SAFETY: a valid fd, and two out-parameters of the types getpeereid writes.
    if unsafe { libc::getpeereid(socket.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(format!("its peer's uid cannot be read: {}", std::io::Error::last_os_error()));
    }
    Ok(uid)
}

/// A local socket's peer's effective uid (see the macOS form).
///
/// # Errors
/// The kernel didn't answer: not a connected local socket, or the read failed.
#[cfg(target_os = "linux")]
pub fn peer_euid(socket: std::os::fd::BorrowedFd<'_>) -> Result<u32, String> {
    use std::os::fd::AsRawFd;
    let mut cred = libc::ucred { pid: 0, uid: 0, gid: 0 };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: a valid fd, and a buffer of `len` bytes (a ucred) for getsockopt to fill.
    let rc = unsafe {
        libc::getsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut cred).cast(), &mut len)
    };
    if rc != 0 {
        return Err(format!("its peer's uid cannot be read: {}", std::io::Error::last_os_error()));
    }
    if len as usize != std::mem::size_of::<libc::ucred>() {
        return Err(format!("SO_PEERCRED answered {len} bytes, not a ucred"));
    }
    Ok(cred.uid)
}

#[cfg(test)]
#[path = "lib_tests.rs"]
mod tests;
