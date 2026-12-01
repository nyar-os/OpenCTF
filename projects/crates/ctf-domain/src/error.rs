//! Stable failure surface of the OpenCTF product.
//!
//! Every public operation returns [`Result`], and every failure carries a code
//! that callers can compare instead of parsing prose. The code stays the same
//! when the message is reworded or translated.
//!
//! The format and solver crates surface the upstream inspection error; it is
//! converted losslessly here, so `binary/parse`, `binary/range`,
//! `binary/unsupported` and `binary/io` keep one wire meaning across the
//! product. Every code is one [`ErrorCode`] variant, so no product call site can
//! invent a spelling; the wire form is fixed by [`ErrorCode::as_str`] and
//! documented in `documentation/architecture.md`.

use std::fmt;

use data_binary_inspect::InspectError;

/// Result of one product operation.
pub type Result<T> = std::result::Result<T, CtfError>;

/// Stable machine code carried by one [`CtfError`].
///
/// The variants are the complete published code set. [`Self::as_str`] is the
/// only place a spelling is written, so a new code is a deliberate change here
/// rather than a free string at a call site.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    /// The file is not a decodable container.
    Parse,
    /// An offset or length is outside the file.
    Range,
    /// The format or architecture is recognised but not implemented.
    Unsupported,
    /// Reading, writing or an unexpected failure.
    Io,
    /// The session handle is closed or unknown.
    HandleInvalid,
    /// The addon is absent or the route is declared unsupported.
    CapabilityNotImplemented,
}

impl ErrorCode {
    /// The stable wire spelling, such as `binary/parse`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Parse => "binary/parse",
            Self::Range => "binary/range",
            Self::Unsupported => "binary/unsupported",
            Self::Io => "binary/io",
            Self::HandleInvalid => "handle/invalid",
            Self::CapabilityNotImplemented => "capability/not-implemented",
        }
    }
}

/// Stable failure with a comparable code and a human-readable message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CtfError {
    code: ErrorCode,
    message: String,
}

impl CtfError {
    /// Builds a failure from one closed code variant and a message.
    ///
    /// Private by design: call sites pick a fixed factory, so they cannot pair a
    /// legal code with an unrelated failure reason.
    fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self { code, message: message.into() }
    }

    /// A recognised container could not be decoded.
    pub fn parse(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Parse, message)
    }

    /// An offset, length or handle falls outside what the file provides.
    pub fn range(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Range, message)
    }

    /// The file or feature is not supported by this build.
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Unsupported, message)
    }

    /// The file could not be read or written.
    pub fn io(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Io, message)
    }

    /// The session handle is closed or unknown.
    pub fn handle_invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::HandleInvalid, message)
    }

    /// The addon is absent or the route is declared unsupported.
    pub fn capability_not_implemented(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::CapabilityNotImplemented, message)
    }

    /// The stable code, such as `binary/parse`.
    pub fn code(&self) -> &'static str {
        self.code.as_str()
    }

    /// The human-readable message without the code prefix.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl fmt::Display for CtfError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.code(), self.message)
    }
}

impl std::error::Error for CtfError {}

impl From<InspectError> for CtfError {
    fn from(error: InspectError) -> Self {
        let code = match &error {
            InspectError::Io(_) => ErrorCode::Io,
            InspectError::Parse(_) => ErrorCode::Parse,
            InspectError::Unsupported(_) => ErrorCode::Unsupported,
            InspectError::Range(_) => ErrorCode::Range,
        };
        Self::new(code, error.message().to_string())
    }
}

impl From<std::io::Error> for CtfError {
    fn from(error: std::io::Error) -> Self {
        Self::io(error.to_string())
    }
}
