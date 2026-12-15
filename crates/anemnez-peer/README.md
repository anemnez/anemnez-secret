# anemnez-peer

Who is on the other end of a local socket, read from the kernel:

- `audit_token_words` / `audit_token`: the peer's whole audit token (macOS `LOCAL_PEERTOKEN`), read live;
- `peer_pid`: the pid in that token;
- `peer_euid`: the peer's effective uid (`getpeereid` on macOS, `SO_PEERCRED` on Linux), the read a uid wall stands on.

Its one dependency is libc, so a client every product links (anemnez-swarm-client's uid wall) can read its server
without anemnez-secret's trust and signing tree. `anemnez_secret::identity` re-exports each read, so there is one
implementation. What a token proves, and how a caller's code is judged, are anemnez-secret's: see its SECRET.md §3.
