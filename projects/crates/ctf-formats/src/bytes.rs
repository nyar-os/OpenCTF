//! Byte helpers shared by the format projections.
//!
//! Envelope sniffing and spaced-hex previews are not format policy: `inflate`
//! and `overlay` ask the same zlib question and print the same preview, so the
//! one implementation lives here.

/// Whether the bytes carry a zlib header (deflate, valid check bits).
pub(crate) fn looks_like_zlib(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && bytes[0] & 0x0f == 8 && bytes[0] >> 4 <= 7 && u16::from_be_bytes([bytes[0], bytes[1]]) % 31 == 0
}

/// Renders bytes as lowercase spaced hex.
pub(crate) fn spaced_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect::<Vec<_>>().join(" ")
}
