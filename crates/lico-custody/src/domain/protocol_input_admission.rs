//! Fail-closed Protocol Line admission at the native custody layer.
//!
//! Uses only Layer 1 (`cordinary` pure zero-I/O protocol kernel) — never
//! imports `cordinary-client` or any network/async transport crate.

use core::fmt;

use cordinary::artifact::AuthorityBundle;
pub use cordinary::artifact::VerifiedProtocolLine;
use cordinary::error::Error;

/// Stable code reported for every refused authority artifact.
pub const AUTHORIZATION_REQUIRED: &str = "authorization_required";

/// One explicitly supplied, read-only authority artifact.
#[derive(Clone, Copy, Debug)]
pub struct AuthorityInput<'a> {
    bytes: &'a [u8],
}

impl<'a> AuthorityInput<'a> {
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Admit the fixed Candidate via Layer 1 `cordinary::artifact::AuthorityBundle`,
    /// or refuse fail-closed with [`AUTHORIZATION_REQUIRED`].
    pub fn admit(self) -> Result<VerifiedProtocolLine, AdmissionRefusal> {
        AuthorityBundle::new(self.bytes)
            .admit()
            .map_err(AdmissionRefusal::new)
    }
}

/// Refused authority artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AdmissionRefusal {
    cause: Error,
}

impl AdmissionRefusal {
    const fn new(cause: Error) -> Self {
        Self { cause }
    }

    #[must_use]
    pub const fn code(self) -> &'static str {
        AUTHORIZATION_REQUIRED
    }

    #[must_use]
    pub const fn cause(self) -> Error {
        self.cause
    }
}

impl fmt::Display for AdmissionRefusal {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", AUTHORIZATION_REQUIRED, self.cause)
    }
}

impl std::error::Error for AdmissionRefusal {}

#[cfg(test)]
mod tests {
    use super::{AUTHORIZATION_REQUIRED, AuthorityInput};

    #[test]
    fn native_admission_fails_closed_without_the_fixed_artifact() {
        let refused = AuthorityInput::new(b"")
            .admit()
            .expect_err("an empty input is not the fixed Candidate");
        assert_eq!(refused.code(), AUTHORIZATION_REQUIRED);
    }

    #[test]
    fn native_admission_does_not_invent_a_protocol_line() {
        let candidate = br#"{"artifactVersion":"cordinary.bundle.v1","wireId":"cordinary.protocol-line.v1","generation":1,"lifecycle":"Candidate","definitionStatus":"COMPLETE","sessionEligible":true,"publicationEligible":false,"digestAlgorithm":"sha256","sources":{},"digest":"0000000000000000000000000000000000000000000000000000000000000000"}"#;
        let refused = AuthorityInput::new(candidate)
            .admit()
            .expect_err("a self-declared bundle is not the fixed Candidate");
        assert_eq!(refused.code(), AUTHORIZATION_REQUIRED);
    }
}
