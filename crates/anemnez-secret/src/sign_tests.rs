//! a-sign-refusal-is-one-of-five-names: the list is closed, each name is a refusal, and anything else is transient.

use super::*;

/// The five names are refusals, spelled as LADON §5c says them; an unreadable key, an unknown name and the empty name
/// are not.
#[test]
fn a_sign_refusal_is_one_of_five_names() {
    assert_eq!(
        REFUSALS,
        ["no-jwt-grant", "not-a-signing-key", "value-grant-outstanding", "not-held-here", "caller-not-a-product"]
    );
    assert!(REFUSALS.iter().all(|n| is_refusal(n)));
    for transient in ["signing-keys-unreadable", "unclear", "", "NO-JWT-GRANT", "no-jwt-grant "] {
        assert!(!is_refusal(transient), "{transient:?} is transient");
    }
}
