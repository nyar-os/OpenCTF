//! Encoded string extraction over the opened bytes.
//!
//! The scanners belong to `data-binary-inspect`; this module keeps the product
//! encoding switch (`ascii`, `utf16le`, `both`), the paging policy and the
//! per-hit encoding tag. UTF-16LE support targets ASCII text stored with a zero
//! high byte, which is what Windows binaries commonly embed; it is not a general
//! Unicode decoder.

use data_binary_inspect::{
    BinarySession,
    text::{TextMode, TextRuns, runs},
};
use serde::{Deserialize, Serialize};

use crate::Result;

/// Minimum run length used when the caller does not ask for one.
const DEFAULT_MIN_LENGTH: usize = 4;
/// Hit limit used when the caller does not ask for one.
const DEFAULT_LIMIT: usize = 100;
/// Hard cap on the number of hits that can be returned.
const MAX_LIMIT: usize = 10_000;
/// Hard cap on the number of hits returned by an uncapped (`all`) scan.
const MAX_ALL_LIMIT: usize = 2_000_000;

/// Byte encoding used to decode string runs.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StringEncoding {
    /// Contiguous printable ASCII bytes.
    #[default]
    Ascii,
    /// Printable ASCII code units stored with a zero high byte.
    Utf16Le,
    /// Both scanners merged and ordered by file offset.
    Both,
}

impl StringEncoding {
    /// Stable lower-case name used in reports and on the command line.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16le",
            Self::Both => "both",
        }
    }
}

fn default_min_length() -> usize {
    DEFAULT_MIN_LENGTH
}

fn default_limit() -> usize {
    DEFAULT_LIMIT
}

/// Inputs of one [`crate::OpenCtf::strings_encoded`] call.
///
/// Serialized as JSON with camelCase keys, so `{ "minLength": 4, "encoding": "both" }`
/// is the wire form the addon and the TypeScript client both use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringsOptions {
    /// Minimum number of characters in a run; values below one are treated as one.
    #[serde(default = "default_min_length")]
    pub min_length: usize,
    /// Maximum number of hits to return; capped at 10 000 unless `all` is set.
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// Number of leading hits to drop before the limit is applied.
    #[serde(default)]
    pub skip: usize,
    /// Bypass the 10 000 cap and return up to 2 000 000 hits.
    #[serde(default)]
    pub all: bool,
    /// Encoding scanned for.
    #[serde(default)]
    pub encoding: StringEncoding,
}

impl Default for StringsOptions {
    fn default() -> Self {
        Self { min_length: DEFAULT_MIN_LENGTH, limit: DEFAULT_LIMIT, skip: 0, all: false, encoding: StringEncoding::Ascii }
    }
}

/// One decoded string run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedStringHit {
    /// File offset where the run starts.
    pub offset: u64,
    /// Run length in bytes.
    pub length: u64,
    /// Encoding that produced this hit.
    pub encoding: StringEncoding,
    /// Decoded text.
    pub value: String,
}

/// Bounded result of one encoded string scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncodedStringsReport {
    /// Requested encoding.
    pub encoding: StringEncoding,
    /// Minimum run length that was applied.
    pub min_length: usize,
    /// Hit limit that was applied.
    pub limit: usize,
    /// Number of leading hits that were dropped before the limit.
    pub skip: usize,
    /// Whether the scan ran uncapped up to the `all` hard limit.
    pub all: bool,
    /// Hits that survived the skip and the limit.
    pub hits: Vec<EncodedStringHit>,
    /// Number of hits before the skip and the limit were applied.
    pub total: usize,
    /// Whether the skip or the limit removed hits.
    pub truncated: bool,
}

/// One lazy printable-run stream plus the label its hits report.
struct Stream<'a> {
    encoding: StringEncoding,
    runs: std::iter::Peekable<TextRuns<'a>>,
}

/// Opens the lazy streams one [`StringEncoding`] reads.
///
/// UTF-16LE is read from a window starting at `offset`, so offset `0` and `1`
/// cover the two byte alignments a wide string can start on. Stream order is the
/// tie-break for runs that share an offset, matching the previous `(offset,
/// encoding)` sort.
fn streams<'a>(bytes: &'a [u8], min_length: usize, encoding: StringEncoding) -> Result<Vec<Stream<'a>>> {
    let mut streams = Vec::with_capacity(3);
    if matches!(encoding, StringEncoding::Ascii | StringEncoding::Both) {
        streams.push(Stream {
            encoding: StringEncoding::Ascii,
            runs: runs(bytes, TextMode::Ascii, min_length, 0, None)?.peekable(),
        });
    }
    if matches!(encoding, StringEncoding::Utf16Le | StringEncoding::Both) {
        streams.push(Stream {
            encoding: StringEncoding::Utf16Le,
            runs: runs(bytes, TextMode::Utf16Le, min_length, 0, None)?.peekable(),
        });
        if bytes.len() > 1 {
            streams.push(Stream {
                encoding: StringEncoding::Utf16Le,
                runs: runs(bytes, TextMode::Utf16Le, min_length, 1, Some(bytes.len() as u64 - 1))?.peekable(),
            });
        }
    }
    Ok(streams)
}

/// Scans one session with the requested encoding.
///
/// Each stream emits runs in increasing offset order, so merging the lazy
/// iterators by offset is equivalent to sorting their union. Every run is
/// counted for the exact `total`, but only the hits between `skip` and
/// `skip + limit` decode their text, so paging a large file allocates only the
/// requested page.
pub(crate) fn scan(session: &BinarySession, options: &StringsOptions) -> Result<EncodedStringsReport> {
    let bytes = session.read(0, session.size())?;
    let min_length = options.min_length.max(1);
    let limit = if options.all { MAX_ALL_LIMIT } else { options.limit.min(MAX_LIMIT) };

    let mut streams = streams(bytes, min_length, options.encoding)?;
    let mut hits = Vec::with_capacity(limit.min(DEFAULT_LIMIT));
    let mut total = 0usize;
    loop {
        let mut next: Option<(usize, u64)> = None;
        for (index, stream) in streams.iter_mut().enumerate() {
            if let Some(run) = stream.runs.peek() {
                let offset = run.offset();
                if next.is_none_or(|(_, best)| offset < best) {
                    next = Some((index, offset));
                }
            }
        }
        let Some((index, _)) = next
        else {
            break;
        };
        let run = streams[index].runs.next().expect("the peeked run exists");
        if total >= options.skip && hits.len() < limit {
            hits.push(EncodedStringHit {
                offset: run.offset(),
                length: run.length(),
                encoding: streams[index].encoding,
                value: run.decode(),
            });
        }
        total += 1;
    }

    let skip = options.skip.min(total);
    let truncated = skip > 0 || total > skip + hits.len();

    Ok(EncodedStringsReport { encoding: options.encoding, min_length, limit, skip, all: options.all, hits, total, truncated })
}
