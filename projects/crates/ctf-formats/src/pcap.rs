//! Classic `pcap` capture summaries.
//!
//! The global header and per-packet records are decoded statically. Ethernet,
//! raw IPv4/IPv6 and Linux cooked captures are walked far enough to count
//! protocols and endpoints; payloads are never reassembled and `pcapng`
//! sections are rejected instead of guessed.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, Ipv6Addr},
};

use data_binary_inspect::BinarySession;
use serde::{Deserialize, Serialize};

use crate::{
    CtfError, Result,
    capture::{self, Accept},
};

/// Default cap on scanned packets.
const DEFAULT_PACKET_LIMIT: usize = 100_000;

/// Hard cap on scanned packets.
const MAX_PACKET_LIMIT: usize = 1_000_000;

/// Maximum bytes read from one packet for header decoding.
const PACKET_HEAD_LIMIT: u64 = 160;

/// Cap on aggregated protocol names.
const MAX_PROTOCOLS: usize = 64;

/// Cap on aggregated endpoints.
const MAX_ENDPOINTS: usize = 32;

/// Inputs of one `OpenCtf::pcap` call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PcapOptions {
    /// File offset of the pcap magic; defaults to zero.
    #[serde(default)]
    pub offset: Option<u64>,
    /// Cap on scanned packets; clamped to one million.
    #[serde(default = "default_packet_limit")]
    pub limit: usize,
}

impl Default for PcapOptions {
    fn default() -> Self {
        Self { offset: None, limit: default_packet_limit() }
    }
}

/// One protocol counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapProtocol {
    /// Protocol label, such as `tcp` or `ethertype-0806`.
    pub name: String,
    /// Packets attributed to this label.
    pub packets: usize,
}

/// One endpoint counter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PcapEndpoint {
    /// `address:port` seen as a TCP or UDP sender or receiver.
    pub address: String,
    /// Packets involving this endpoint.
    pub packets: usize,
}

/// Result of one pcap summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PcapReport {
    /// Capture format; always `pcap`.
    pub format: String,
    /// Byte order of the record headers.
    pub endianness: String,
    /// Timestamp fraction unit: `us` or `ns`.
    pub timestamp_resolution: String,
    /// Declared `major.minor` version.
    pub version: String,
    /// Declared snapshot length.
    pub snaplen: u32,
    /// Link type number.
    pub link_type: u32,
    /// Link type name.
    pub link_name: String,
    /// Records decoded.
    pub packet_count: usize,
    /// Sum of captured record lengths.
    pub captured_bytes: u64,
    /// Unix timestamp of the first decoded record.
    pub first_timestamp: Option<f64>,
    /// Unix timestamp of the last decoded record.
    pub last_timestamp: Option<f64>,
    /// Protocol counters, highest first.
    pub protocols: Vec<PcapProtocol>,
    /// Endpoint counters, highest first.
    pub endpoints: Vec<PcapEndpoint>,
    /// Whether a limit or a malformed record stopped the walk.
    pub truncated: bool,
}

fn default_packet_limit() -> usize {
    DEFAULT_PACKET_LIMIT
}

/// Summarizes one classic pcap capture.
pub fn analyze(session: &BinarySession, options: &PcapOptions) -> Result<PcapReport> {
    let size = session.size();
    let start = options.offset.unwrap_or(0);
    if start.checked_add(24).is_none_or(|end| end > size) {
        return Err(CtfError::parse("the range is too short to hold a pcap header"));
    }
    let limit = options.limit.clamp(1, MAX_PACKET_LIMIT);
    let mut protocols: BTreeMap<String, usize> = BTreeMap::new();
    let mut endpoints: BTreeMap<String, usize> = BTreeMap::new();
    let walk = capture::walk(
        session,
        start,
        size,
        limit,
        PACKET_HEAD_LIMIT,
        Accept::PcapOnly,
        &mut |link_type, head, _total, _timestamp| {
            dissect(link_type, head, &mut protocols, &mut endpoints);
        },
    )?;

    let mut report = PcapReport {
        format: walk.kind.as_str().to_string(),
        endianness: match walk.endian {
            capture::Endian::Little => "little".to_string(),
            capture::Endian::Big => "big".to_string(),
        },
        timestamp_resolution: walk.resolution.as_str().to_string(),
        version: walk.version,
        snaplen: walk.snaplen,
        link_type: walk.link_type,
        link_name: link_name(walk.link_type).to_string(),
        packet_count: walk.frames,
        captured_bytes: walk.bytes,
        first_timestamp: walk.first_timestamp,
        last_timestamp: walk.last_timestamp,
        protocols: Vec::new(),
        endpoints: Vec::new(),
        truncated: walk.truncated,
    };
    report.protocols =
        ranked(protocols, MAX_PROTOCOLS).into_iter().map(|(name, packets)| PcapProtocol { name, packets }).collect();
    report.endpoints =
        ranked(endpoints, MAX_ENDPOINTS).into_iter().map(|(address, packets)| PcapEndpoint { address, packets }).collect();
    Ok(report)
}

fn link_name(link_type: u32) -> &'static str {
    match link_type {
        0 => "null",
        1 => "ethernet",
        101 => "raw-ip",
        113 => "linux-sll",
        228 => "ipv4",
        229 => "ipv6",
        _ => "unknown",
    }
}

fn ranked(map: BTreeMap<String, usize>, limit: usize) -> Vec<(String, usize)> {
    let mut entries: Vec<(String, usize)> = map.into_iter().collect();
    entries.sort_by(|left, right| right.1.cmp(&left.1).then_with(|| left.0.cmp(&right.0)));
    entries.truncate(limit);
    entries
}

fn dissect(link_type: u32, data: &[u8], protocols: &mut BTreeMap<String, usize>, endpoints: &mut BTreeMap<String, usize>) {
    match link_type {
        1 => ethernet(data, protocols, endpoints),
        101 | 228 => ipv4(data, protocols, endpoints),
        229 => ipv6(data, protocols, endpoints),
        other => bump(protocols, &format!("linktype-{other}")),
    }
}

fn ethernet(data: &[u8], protocols: &mut BTreeMap<String, usize>, endpoints: &mut BTreeMap<String, usize>) {
    if data.len() < 14 {
        bump(protocols, "truncated-ethernet");
        return;
    }
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut payload = &data[14..];
    if ethertype == 0x8100 && payload.len() >= 4 {
        ethertype = u16::from_be_bytes([payload[2], payload[3]]);
        payload = &payload[4..];
    }
    match ethertype {
        0x0800 => ipv4(payload, protocols, endpoints),
        0x86dd => ipv6(payload, protocols, endpoints),
        0x0806 => bump(protocols, "arp"),
        other => bump(protocols, &format!("ethertype-{other:04x}")),
    }
}

fn ipv4(data: &[u8], protocols: &mut BTreeMap<String, usize>, endpoints: &mut BTreeMap<String, usize>) {
    if data.len() < 20 {
        bump(protocols, "truncated-ipv4");
        return;
    }
    let header_length = usize::from(data[0] & 0x0f) * 4;
    if header_length < 20 || data.len() < header_length {
        bump(protocols, "truncated-ipv4");
        return;
    }
    let source = Ipv4Addr::new(data[12], data[13], data[14], data[15]).to_string();
    let destination = Ipv4Addr::new(data[16], data[17], data[18], data[19]).to_string();
    let payload = &data[header_length..];
    match data[9] {
        6 => tcp(payload, &source, &destination, protocols, endpoints),
        17 => udp(payload, &source, &destination, protocols, endpoints),
        1 => bump(protocols, "icmp"),
        other => bump(protocols, &format!("ip-proto-{other}")),
    }
}

fn ipv6(data: &[u8], protocols: &mut BTreeMap<String, usize>, endpoints: &mut BTreeMap<String, usize>) {
    if data.len() < 40 {
        bump(protocols, "truncated-ipv6");
        return;
    }
    let mut source = [0u8; 16];
    source.copy_from_slice(&data[8..24]);
    let mut destination = [0u8; 16];
    destination.copy_from_slice(&data[24..40]);
    let source = format!("[{}]", Ipv6Addr::from(source));
    let destination = format!("[{}]", Ipv6Addr::from(destination));
    let payload = &data[40..];
    match data[6] {
        6 => tcp(payload, &source, &destination, protocols, endpoints),
        17 => udp(payload, &source, &destination, protocols, endpoints),
        58 => bump(protocols, "icmpv6"),
        other => bump(protocols, &format!("ipv6-next-{other}")),
    }
}

fn tcp(
    payload: &[u8],
    source: &str,
    destination: &str,
    protocols: &mut BTreeMap<String, usize>,
    endpoints: &mut BTreeMap<String, usize>,
) {
    bump(protocols, "tcp");
    transport(payload, source, destination, endpoints);
}

fn udp(
    payload: &[u8],
    source: &str,
    destination: &str,
    protocols: &mut BTreeMap<String, usize>,
    endpoints: &mut BTreeMap<String, usize>,
) {
    bump(protocols, "udp");
    transport(payload, source, destination, endpoints);
}

fn transport(payload: &[u8], source: &str, destination: &str, endpoints: &mut BTreeMap<String, usize>) {
    if payload.len() < 4 {
        bump(endpoints, &format!("{source}:?"));
        return;
    }
    let source_port = u16::from_be_bytes([payload[0], payload[1]]);
    let destination_port = u16::from_be_bytes([payload[2], payload[3]]);
    bump(endpoints, &format!("{source}:{source_port}"));
    bump(endpoints, &format!("{destination}:{destination_port}"));
}

fn bump(map: &mut BTreeMap<String, usize>, key: &str) {
    *map.entry(key.to_string()).or_insert(0) += 1;
}
