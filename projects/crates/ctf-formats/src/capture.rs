//! Shared `pcap` and `pcapng` capture reader.
//!
//! `pcap` and `wifi` read the same container: one magic, one global header and
//! a stream of timestamped frames. Endian decoding, magic selection, the record
//! and block walk, the frame cap and the truncation rules live here once. Each
//! projection keeps only its own frame policy: `pcap` rejects `pcapng` and
//! dissects Ethernet/IP, `wifi` accepts both containers and decodes 802.11.

use data_binary_inspect::BinarySession;

use crate::{CtfError, Result};

/// Maximum bytes accepted in one captured frame.
pub(crate) const MAX_CAPTURED_BYTES: u32 = 16 * 1024 * 1024;

/// Which capture container was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Classic `pcap` with per-record headers.
    Pcap,
    /// `pcapng` with section headers and blocks.
    Pcapng,
}

impl Kind {
    /// Container name used by the reports.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::Pcapng => "pcapng",
        }
    }
}

/// Byte order of the container records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Endian {
    /// Little-endian records.
    Little,
    /// Big-endian records.
    Big,
}

impl Endian {
    /// Reads one little- or big-endian `u16`.
    pub(crate) fn u16(self, bytes: &[u8]) -> u16 {
        match self {
            Self::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
            Self::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
        }
    }

    /// Reads one little- or big-endian `u32`.
    pub(crate) fn u32(self, bytes: &[u8]) -> u32 {
        match self {
            Self::Little => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            Self::Big => u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        }
    }
}

/// Timestamp fraction unit of classic `pcap`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// Fractions are microseconds.
    Micro,
    /// Fractions are nanoseconds.
    Nano,
}

impl Resolution {
    /// Resolution name used by the reports.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Micro => "us",
            Self::Nano => "ns",
        }
    }
}

/// Which containers one caller accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Accept {
    /// Only classic `pcap`; a `pcapng` section is rejected.
    PcapOnly,
    /// Both classic `pcap` and `pcapng`.
    PcapOrPcapng,
}

/// Facts shared by every capture walk.
pub(crate) struct Walk {
    /// Container that was opened.
    pub(crate) kind: Kind,
    /// Byte order of the records.
    pub(crate) endian: Endian,
    /// Timestamp fraction unit; micro for `pcapng`.
    pub(crate) resolution: Resolution,
    /// Declared `major.minor` version; empty for `pcapng`.
    pub(crate) version: String,
    /// Declared snapshot length; zero for `pcapng`.
    pub(crate) snaplen: u32,
    /// Link type of the first interface.
    pub(crate) link_type: u32,
    /// Frames decoded.
    pub(crate) frames: usize,
    /// Sum of captured frame lengths.
    pub(crate) bytes: u64,
    /// Unix timestamp of the first decoded frame.
    pub(crate) first_timestamp: Option<f64>,
    /// Unix timestamp of the last decoded frame.
    pub(crate) last_timestamp: Option<f64>,
    /// Whether a limit or a malformed record stopped the walk.
    pub(crate) truncated: bool,
}

/// Visits one decoded frame. Arguments are the link type, the frame head, the
/// captured length and the Unix timestamp.
type Visit<'a> = &'a mut dyn FnMut(u32, &[u8], u64, f64);

/// Walks one capture container and returns the facts every projection shares.
///
/// `head_limit` bounds the bytes handed to `visit`; the declared captured
/// length is still reported. A malformed block stops the walk with
/// `truncated` set instead of guessing the remaining records.
pub(crate) fn walk(
    session: &BinarySession,
    start: u64,
    size: u64,
    limit: usize,
    head_limit: u64,
    accept: Accept,
    visit: Visit<'_>,
) -> Result<Walk> {
    let magic = session.read(start, 4)?;
    let mut output = Walk {
        kind: Kind::Pcap,
        endian: Endian::Little,
        resolution: Resolution::Micro,
        version: String::new(),
        snaplen: 0,
        link_type: 0,
        frames: 0,
        bytes: 0,
        first_timestamp: None,
        last_timestamp: None,
        truncated: false,
    };
    match [magic[0], magic[1], magic[2], magic[3]] {
        [0x0a, 0x0d, 0x0d, 0x0a] => {
            if accept == Accept::PcapOnly {
                return Err(CtfError::parse("pcapng sections are not decoded; only classic pcap is supported"));
            }
            output.kind = Kind::Pcapng;
            walk_pcapng(session, start, size, limit, head_limit, &mut output, visit)?;
        }
        [0xd4, 0xc3, 0xb2, 0xa1] => {
            output.endian = Endian::Little;
            walk_pcap(session, start, size, limit, head_limit, &mut output, visit)?;
        }
        [0xa1, 0xb2, 0xc3, 0xd4] => {
            output.endian = Endian::Big;
            walk_pcap(session, start, size, limit, head_limit, &mut output, visit)?;
        }
        [0x4d, 0x3c, 0xb2, 0xa1] => {
            output.endian = Endian::Little;
            output.resolution = Resolution::Nano;
            walk_pcap(session, start, size, limit, head_limit, &mut output, visit)?;
        }
        [0xa1, 0xb2, 0x3c, 0x4d] => {
            output.endian = Endian::Big;
            output.resolution = Resolution::Nano;
            walk_pcap(session, start, size, limit, head_limit, &mut output, visit)?;
        }
        _ => {
            let message = match accept {
                Accept::PcapOnly => "the range does not start with a pcap magic",
                Accept::PcapOrPcapng => "the range does not start with a pcap or pcapng header",
            };
            return Err(CtfError::parse(message));
        }
    }
    Ok(output)
}

fn record(walk: &mut Walk, link_type: u32, frame: &[u8], total: u64, timestamp: f64, visit: Visit<'_>) {
    walk.frames += 1;
    walk.bytes += total;
    walk.first_timestamp.get_or_insert(timestamp);
    walk.last_timestamp = Some(timestamp);
    visit(link_type, frame, total, timestamp);
}

fn walk_pcap(
    session: &BinarySession,
    start: u64,
    size: u64,
    limit: usize,
    head_limit: u64,
    walk: &mut Walk,
    visit: Visit<'_>,
) -> Result<()> {
    let header = session.read(start + 4, 20)?;
    walk.version = format!("{}.{}", walk.endian.u16(&header[0..2]), walk.endian.u16(&header[2..4]));
    walk.snaplen = walk.endian.u32(&header[12..16]);
    walk.link_type = walk.endian.u32(&header[16..20]);
    let divisor = match walk.resolution {
        Resolution::Micro => 1_000_000.0,
        Resolution::Nano => 1_000_000_000.0,
    };
    let link_type = walk.link_type;
    let mut cursor = start + 24;
    while cursor + 16 <= size {
        if walk.frames >= limit {
            walk.truncated = cursor < size;
            break;
        }
        let header_bytes = session.read(cursor, 16)?;
        let seconds = walk.endian.u32(&header_bytes[0..4]);
        let fraction = walk.endian.u32(&header_bytes[4..8]);
        let captured = walk.endian.u32(&header_bytes[8..12]);
        if captured > MAX_CAPTURED_BYTES {
            walk.truncated = true;
            break;
        }
        let data_start = cursor + 16;
        let data_end = match data_start.checked_add(u64::from(captured)) {
            Some(end) if end <= size => end,
            _ => {
                walk.truncated = true;
                break;
            }
        };
        let head = session.read(data_start, u64::from(captured).min(head_limit))?;
        let timestamp = f64::from(seconds) + f64::from(fraction) / divisor;
        record(walk, link_type, head, u64::from(captured), timestamp, visit);
        cursor = data_end;
    }
    if cursor + 16 > size && cursor < size {
        walk.truncated = true;
    }
    Ok(())
}

fn walk_pcapng(
    session: &BinarySession,
    start: u64,
    size: u64,
    limit: usize,
    head_limit: u64,
    walk: &mut Walk,
    visit: Visit<'_>,
) -> Result<()> {
    let mut cursor = start;
    let mut endian: Option<Endian> = None;
    let mut interfaces: Vec<u32> = Vec::new();
    while cursor + 12 <= size {
        if walk.frames >= limit {
            walk.truncated = cursor < size;
            break;
        }
        let magic = session.read(cursor, 4)?;
        if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
            let bom = session.read(cursor + 8, 4)?;
            endian = match [bom[0], bom[1], bom[2], bom[3]] {
                [0x4d, 0x3c, 0x2b, 0x1a] => Some(Endian::Little),
                [0x1a, 0x2b, 0x3c, 0x4d] => Some(Endian::Big),
                _ => return Err(CtfError::parse("the pcapng byte-order magic is unknown")),
            };
            interfaces.clear();
        }
        let Some(order) = endian else {
            return Err(CtfError::parse("a pcapng packet block appears before the section header"));
        };
        walk.endian = order;
        let head = session.read(cursor, 8)?;
        let block_type = order.u32(&head[0..4]);
        let total = u64::from(order.u32(&head[4..8]));
        if total < 12 || total % 4 != 0 {
            walk.truncated = true;
            break;
        }
        let block_end = match cursor.checked_add(total) {
            Some(end) if end <= size => end,
            _ => {
                walk.truncated = true;
                break;
            }
        };
        match block_type {
            0x0a0d_0d0a => {}
            1 => {
                let body = session.read(cursor + 8, total - 12)?;
                if body.len() < 8 {
                    walk.truncated = true;
                    break;
                }
                let link_type = u32::from(order.u16(&body[0..2]));
                if interfaces.is_empty() {
                    walk.link_type = link_type;
                }
                interfaces.push(link_type);
            }
            6 => {
                let body = session.read(cursor + 8, total - 12)?;
                if body.len() < 20 {
                    walk.truncated = true;
                    break;
                }
                let interface_id = order.u32(&body[0..4]) as usize;
                let seconds = u64::from(order.u32(&body[4..8]));
                let sub = u64::from(order.u32(&body[8..12]));
                let captured = order.u32(&body[12..16]);
                if captured > MAX_CAPTURED_BYTES {
                    walk.truncated = true;
                    break;
                }
                let data_end = 20usize + captured as usize;
                if data_end > body.len() {
                    walk.truncated = true;
                    break;
                }
                let link_type = interfaces.get(interface_id).copied().unwrap_or(u32::MAX);
                let timestamp = ((seconds << 32) | sub) as f64 / 1_000_000.0;
                let frame = &body[20..data_end];
                let head = &frame[..frame.len().min(head_limit as usize)];
                record(walk, link_type, head, u64::from(captured), timestamp, visit);
            }
            3 => {
                let body = session.read(cursor + 8, total - 12)?;
                if body.len() < 4 {
                    walk.truncated = true;
                    break;
                }
                let original = order.u32(&body[0..4]) as usize;
                let data = &body[4..];
                let take = original.min(data.len());
                let sample = &data[..take];
                let head = &sample[..sample.len().min(head_limit as usize)];
                let link_type = interfaces.first().copied().unwrap_or(u32::MAX);
                record(walk, link_type, head, u64::from(original as u32), 0.0, visit);
            }
            _ => {}
        }
        cursor = block_end;
    }
    if cursor + 12 > size && cursor < size {
        walk.truncated = true;
    }
    Ok(())
}
