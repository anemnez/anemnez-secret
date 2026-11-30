//! A secret's value, never printed (`docs/specs/SECRET.md#a-secret-never-prints`).
//!
//! `Secret` is the only type that holds a value. It is not `Clone`, not `Serialize`, and its `Debug`
//! and `Display` print a fixed placeholder, so a value that reaches a log line, an error, a status
//! answer or a test failure says nothing. Its bytes are overwritten when it is dropped. The one way to
//! read it is [`Secret::expose`], at the edge that injects it.

/// What every printing of a secret says. It is also the marker a log or trace layer refuses a field by (Q's ask,
/// ergon:Q/otlp-layers; OTLP.md §6): `tracing::Value` is sealed, so a field reaches a layer only as its printed form,
/// and a `Secret` recorded any way (`?secret`, `%secret`, or inside another type's `Debug`) prints this. A layer asks
/// [`marks_a_secret`] of each recorded field, never matches the text itself (rule 2).
pub const REDACTED: &str = "‹secret›";

/// Whether a field's recorded text carries a secret: it holds [`REDACTED`] anywhere, so a struct that prints a
/// `Secret` among its fields is caught as well as the secret alone. A layer refuses the whole field, never trims it.
#[must_use]
pub fn marks_a_secret(recorded: &str) -> bool {
    recorded.contains(REDACTED)
}

/// A secret's value.
pub struct Secret(Vec<u8>);

impl Secret {
    /// A value, taken over (the caller's copy is moved in, never copied).
    pub fn new(value: Vec<u8>) -> Self {
        Self(value)
    }

    /// Use the value at the edge that injects it. It is lent for the call, never handed out.
    pub fn expose<T>(&self, use_it: impl FnOnce(&[u8]) -> T) -> T {
        use_it(&self.0)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

impl std::fmt::Display for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(REDACTED)
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: a valid, aligned, exclusively borrowed byte of this vector.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::{REDACTED, Secret, marks_a_secret};

    /// Each field an event records, as a layer's visitor sees it: by name, its printed form.
    #[derive(Default)]
    struct Seen(std::sync::Mutex<Vec<(String, String)>>);

    impl tracing::field::Visit for &Seen {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((field.name().into(), format!("{value:?}")));
        }
    }

    /// Q's ask (ergon:Q/otlp-layers, OTLP.md §6): a layer refuses a field by the marker a secret type records, never by
    /// its name. Recorded by Debug, by Display, or inside another type's Debug, each secret field is marked; a field
    /// with no secret is not. Red with marks_a_secret answering false.
    #[test]
    fn a_layer_finds_a_secret_by_what_its_type_records() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Credential {
            user: &'static str,
            token: Secret,
        }
        let seen = std::sync::Arc::new(Seen::default());
        let layer = {
            let seen = seen.clone();
            crate::test_events::Events(move |event: &tracing::Event<'_>| event.record(&mut &*seen))
        };
        tracing::subscriber::with_default(layer, || {
            let pat = Secret::new(b"github_pat_SECRET".to_vec());
            let held = Credential { user: "jim", token: Secret::new(b"ghp_SECRET".to_vec()) };
            tracing::info!(debug = ?pat, display = %pat, nested = ?held, plain = "no secret here", "a call");
        });
        let fields = seen.0.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        let marked = |name: &str| {
            let (_, text) =
                fields.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("{name} recorded: {fields:?}"));
            assert!(!text.contains("SECRET"), "{name} never prints the value: {text}");
            marks_a_secret(text)
        };
        assert!(marked("debug"), "?secret is marked");
        assert!(marked("display"), "%secret is marked");
        assert!(marked("nested"), "a secret inside another type's Debug is marked");
        assert!(!marked("plain"), "a field with no secret is not");
    }

    /// `SECRET.md#a-secret-never-prints`: printed any way, a secret says nothing.
    #[test]
    fn a_secret_printed_any_way_says_nothing() {
        let value = "github_pat_11AAAAA0123456789abcdefSECRET";
        let secret = Secret::new(value.as_bytes().to_vec());
        for printed in
            [format!("{secret}"), format!("{secret:?}"), format!("{secret:#?}"), format!("{:?}", Some(&secret))]
        {
            assert!(!printed.contains("SECRET") && !printed.contains("github_pat_"), "{printed}");
            assert!(printed.contains(REDACTED), "{printed}");
        }
        assert_eq!(secret.expose(|v| v.to_vec()), value.as_bytes(), "the edge still gets the value");
    }
}
