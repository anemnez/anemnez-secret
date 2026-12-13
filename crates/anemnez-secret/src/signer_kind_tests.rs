//! A key's kind (ergon:J/node-key-custody; N m/89212): a P-256 key made, held and read back by the same adopt path as
//! an Ed25519 one, its kind written at make and read back, an item with no kind read as Ed25519, and a kind other than
//! the one asked for, or one this build doesn't know, refused by name.

use super::tests::{ME, OTHER, item, keychain};
use super::{Adopted, Kind, SignerError, adopt, adopt_p256, held, held_p256};
use crate::Secret;

/// A P-256 key is made once, then held, never remade, and its signature verifies under the public half it hands out:
/// the 65-byte uncompressed point, a DER signature, as TLS carries them.
#[test]
fn a_p256_key_is_made_once_then_held_and_signs_as_its_public_half_says() {
    use p256::ecdsa::signature::Verifier as _;
    let (_dir, k, _) = keychain();
    let it = item("node-a");
    let (made, how) = adopt_p256(&k, &it, ME).expect("made");
    assert_eq!(how, Adopted::Made);
    let (again, how) = adopt_p256(&k, &it, ME).expect("held");
    assert_eq!(how, Adopted::Held);
    assert_eq!(again.public_bytes(), made.public_bytes(), "the same key, not a new one");
    assert_eq!(made.public_bytes().len(), 65, "an uncompressed SEC1 point");
    let message = b"a node's handshake";
    let public = p256::ecdsa::VerifyingKey::from_sec1_bytes(&made.public_bytes()).expect("a P-256 point");
    let signature = p256::ecdsa::Signature::from_der(&again.sign_der(message)).expect("DER");
    assert!(public.verify(message, &signature).is_ok(), "signed by the held key");
    let read = held_p256(&k, &it, ME).expect("read").expect("held");
    assert_eq!(read.0.public_bytes(), made.public_bytes(), "a read finds the same key and makes none");
}

/// The kind is written at make: a P-256 item's value says `p256:`, an Ed25519 item's stays bare hex as every item
/// before kinds, so a 0.1 reader still reads it. Red with Ed25519 written as `ed25519:<hex>`.
#[test]
fn a_kind_is_written_at_make_and_ed25519_stays_as_before() {
    let (_dir, k, _) = keychain();
    adopt_p256(&k, &item("node-p"), ME).expect("made");
    adopt(&k, &item("node-e"), ME).expect("made");
    let value = |node: &str| {
        let secret = k.get(&item(node)).expect("held");
        secret.expose(|v| String::from_utf8(v.to_vec()).expect("text"))
    };
    assert!(value("node-p").starts_with("p256:"), "the kind is noted");
    let ed = value("node-e");
    assert!(!ed.contains(':') && ed.trim().len() == 64, "bare hex, as before kinds");
}

/// An item made before kinds carries none and reads as Ed25519 (schema 1, rule 8): `held` reads it, and `held_p256`
/// refuses it as another kind, naming both. Red with a kindless value read as P-256.
#[test]
fn an_item_with_no_kind_reads_as_ed25519() {
    let (_dir, k, _) = keychain();
    let it = item("node-a");
    k.add(&it, &Secret::new(b"11".repeat(32)), ME).expect("a pre-kind item");
    assert!(matches!(held(&k, &it, ME), Ok(Some((_, Adopted::Held)))), "read as Ed25519");
    let got = held_p256(&k, &it, ME);
    assert!(matches!(&got, Err(SignerError::WrongKind { held: Kind::Ed25519, asked: Kind::P256, .. })), "{got:?}");
    let said = got.err().map(|e| e.to_string()).unwrap_or_default();
    assert!(said.starts_with("key-kind-mismatch:") && !said.contains("1111"), "{said}");
}

/// A held kind other than the one asked for is refused, never read as the other, and nothing is made beside it:
/// a P-256 item asked for as Ed25519 keeps its key. Red with the kind check dropped (the scalar read as the other).
#[test]
fn a_key_of_another_kind_is_refused_and_never_replaced() {
    let (_dir, k, _) = keychain();
    let it = item("node-a");
    let (made, _) = adopt_p256(&k, &it, ME).expect("made");
    let got = adopt(&k, &it, ME);
    assert!(matches!(&got, Err(SignerError::WrongKind { held: Kind::P256, asked: Kind::Ed25519, .. })), "{got:?}");
    let (kept, how) = adopt_p256(&k, &it, ME).expect("still held");
    assert_eq!((kept.public_bytes(), how), (made.public_bytes(), Adopted::Held), "the P-256 key stands");
}

/// A kind word this build doesn't know (a newer build's) is refused by name, never read as Ed25519.
#[test]
fn an_unknown_kind_is_refused_by_name() {
    let (_dir, k, _) = keychain();
    let it = item("node-a");
    let value = format!("x448:{}", "11".repeat(32));
    k.add(&it, &Secret::new(value.into_bytes()), ME).expect("a newer build's item");
    let got = adopt(&k, &it, ME);
    assert!(matches!(&got, Err(SignerError::UnknownKind { word, .. }) if word == "x448"), "{got:?}");
    assert!(got.err().map(|e| e.to_string()).unwrap_or_default().starts_with("key-kind-unknown:"));
}

/// A P-256 item another build made is refused naming its maker, as an Ed25519 one is: the kind changes nothing of
/// whose a key is.
#[test]
fn another_builds_p256_item_is_refused_naming_it() {
    let (_dir, k, _) = keychain();
    let it = item("node-a");
    let value = format!("p256:{}", "11".repeat(32));
    k.add(&it, &Secret::new(value.into_bytes()), OTHER).expect("another build's item");
    let got = adopt_p256(&k, &it, ME);
    assert!(matches!(&got, Err(SignerError::AnotherBuilds { maker: Some(m), .. }) if m == OTHER), "{got:?}");
}
