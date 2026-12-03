//! What ladond's Sign refuses, by name (`docs/specs/SECRET.md#a-sign-refusal-is-one-of-five-names`; LADON §5c): the
//! closed list a caller classifies by, so a product (anemnez-connector-host's token host, K m/67331) maps a refused
//! Sign to its own Refused once, from these constants, and never spells a name a second time (rule 2). Every other
//! answer, an unreadable signing key included, is transient: asked again, never a refusal.

/// The caller holds no `jwt` grant on the reference.
pub const NO_JWT_GRANT: &str = "no-jwt-grant";
/// The reference names a value that isn't a signing key.
pub const NOT_A_SIGNING_KEY: &str = "not-a-signing-key";
/// The key still has a `value` grant outstanding, so it isn't signed with (a-signing-key-never-takes-a-value-grant).
pub const VALUE_GRANT_OUTSTANDING: &str = "value-grant-outstanding";
/// This host holds no sealed copy of the key; the refusal names the hosts that do.
pub const NOT_HELD_HERE: &str = "not-held-here";
/// The caller isn't a product on its own plane: an agent's call, or one carried from another host.
pub const CALLER_NOT_A_PRODUCT: &str = "caller-not-a-product";

/// Every name Sign refuses by, and nothing else.
pub const REFUSALS: [&str; 5] =
    [NO_JWT_GRANT, NOT_A_SIGNING_KEY, VALUE_GRANT_OUTSTANDING, NOT_HELD_HERE, CALLER_NOT_A_PRODUCT];

/// Whether `name`, the leading name of a Sign's answer, is a refusal: one of [`REFUSALS`]. Anything else is
/// transient.
#[must_use]
pub fn is_refusal(name: &str) -> bool {
    REFUSALS.contains(&name)
}

#[cfg(test)]
#[path = "sign_tests.rs"]
mod tests;
