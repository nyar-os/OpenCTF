//! Stable error contract: every published code keeps its literal spelling, the
//! message stays without a prefix, and the upstream inspection error converts
//! without inventing a new code.

use data_binary_inspect::InspectError;
use open_ctf_domain::{CtfError, ErrorCode};

#[test]
fn fixed_factories_keep_the_published_codes() {
    assert_eq!(CtfError::parse("bad container").code(), "binary/parse");
    assert_eq!(CtfError::range("outside the file").code(), "binary/range");
    assert_eq!(CtfError::unsupported("not implemented").code(), "binary/unsupported");
    assert_eq!(CtfError::io("disk failure").code(), "binary/io");
    assert_eq!(CtfError::handle_invalid("no live binary").code(), "handle/invalid");
    assert_eq!(CtfError::capability_not_implemented("no addon").code(), "capability/not-implemented");
}

#[test]
fn code_variants_pin_every_published_spelling() {
    assert_eq!(ErrorCode::Parse.as_str(), "binary/parse");
    assert_eq!(ErrorCode::Range.as_str(), "binary/range");
    assert_eq!(ErrorCode::Unsupported.as_str(), "binary/unsupported");
    assert_eq!(ErrorCode::Io.as_str(), "binary/io");
    assert_eq!(ErrorCode::HandleInvalid.as_str(), "handle/invalid");
    assert_eq!(ErrorCode::CapabilityNotImplemented.as_str(), "capability/not-implemented");
}

#[test]
fn display_keeps_the_code_prefix_and_message_keeps_the_text() {
    let error = CtfError::parse("bad header");
    assert_eq!(error.message(), "bad header");
    assert_eq!(error.to_string(), "binary/parse: bad header");
}

#[test]
fn upstream_failures_convert_without_changing_the_code() {
    let cases = [
        (InspectError::Io("io".to_string()), "binary/io", "io"),
        (InspectError::Parse("parse".to_string()), "binary/parse", "parse"),
        (InspectError::Unsupported("unsupported".to_string()), "binary/unsupported", "unsupported"),
        (InspectError::Range("range".to_string()), "binary/range", "range"),
    ];
    for (upstream, code, message) in cases {
        let error = CtfError::from(upstream);
        assert_eq!(error.code(), code);
        assert_eq!(error.message(), message);
    }
}
