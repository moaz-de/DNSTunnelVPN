use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use bytes::{BufMut, BytesMut};
use data_encoding::BASE32_NOPAD;
use flate2::{read::ZlibDecoder, write::ZlibEncoder, Compression};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::time::{Duration, Instant};
use thiserror::Error;

pub const PROTO_VERSION: u8 = 0x01;
pub const FRAME_HEADER_LEN: usize = 10;

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameType {
    HandshakeInit = 0x01,
    HandshakeResp = 0x02,
    Data = 0x03,
    Poll = 0x04,
    Close = 0x05,
    DataMore = 0x06,
}

impl TryFrom<u8> for FrameType {
    type Error = ProtoError;
    fn try_from(v: u8) -> Result<Self, Self::Error> {
        match v {
            0x01 => Ok(Self::HandshakeInit),
            0x02 => Ok(Self::HandshakeResp),
            0x03 => Ok(Self::Data),
            0x04 => Ok(Self::Poll),
            0x05 => Ok(Self::Close),
            0x06 => Ok(Self::DataMore),
            _ => Err(ProtoError::InvalidFrameType(v)),
        }
    }
}

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("frame too short")]
    Truncated,
    #[error("unsupported version: {0}")]
    UnsupportedVersion(u8),
    #[error("invalid frame type: {0}")]
    InvalidFrameType(u8),
    #[error("qname does not match tunnel domain")]
    DomainMismatch,
    #[error("base32 decode failed")]
    Base32Error,
    #[error("base64url decode failed")]
    Base64Error,
    #[error("invalid fragment metadata")]
    InvalidFragment,
}

#[derive(Debug, Clone)]
pub struct TunnelFrame {
    pub version: u8,
    pub frame_type: FrameType,
    pub session_id: u32,
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl TunnelFrame {
    pub fn header_bytes(&self) -> [u8; FRAME_HEADER_LEN] {
        let mut h = [0u8; FRAME_HEADER_LEN];
        h[0] = self.version;
        h[1] = self.frame_type as u8;
        h[2..6].copy_from_slice(&self.session_id.to_be_bytes());
        h[6..10].copy_from_slice(&self.seq.to_be_bytes());
        h
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.header_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(data: &[u8]) -> Result<Self, ProtoError> {
        if data.len() < FRAME_HEADER_LEN {
            return Err(ProtoError::Truncated);
        }
        let version = data[0];
        if version != PROTO_VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        let frame_type = FrameType::try_from(data[1])?;
        let session_id = u32::from_be_bytes([data[2], data[3], data[4], data[5]]);
        let seq = u32::from_be_bytes([data[6], data[7], data[8], data[9]]);
        let payload = data[FRAME_HEADER_LEN..].to_vec();
        Ok(Self {
            version,
            frame_type,
            session_id,
            seq,
            payload,
        })
    }
}

/// Encode binary frame into Base32 DNS QNAME labels under `tunnel_domain`.
/// Example: `<b32_chunk1>.<b32_chunk2>.<nonce_hex>.t.example.com`
pub fn encode_qname(frame_bytes: &[u8], nonce_hex: &str, tunnel_domain: &str) -> String {
    let b32 = BASE32_NOPAD.encode(frame_bytes).to_lowercase();
    let mut parts: Vec<&str> = b32
        .as_bytes()
        .chunks(60)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    parts.push(nonce_hex);
    let mut qname = parts.join(".");
    qname.push('.');
    qname.push_str(tunnel_domain.trim_end_matches('.'));
    qname
}

/// Extract binary frame from QNAME labels by stripping `tunnel_domain` and the trailing cache-buster nonce label.
pub fn decode_qname(qname_labels: &[String], tunnel_domain: &str) -> Result<Vec<u8>, ProtoError> {
    let domain_labels: Vec<&str> = tunnel_domain
        .trim_end_matches('.')
        .split('.')
        .filter(|s| !s.is_empty())
        .collect();

    // Need at least 1 data label + 1 nonce label + domain_labels
    if qname_labels.len() < domain_labels.len() + 2 {
        return Err(ProtoError::DomainMismatch);
    }

    let split_idx = qname_labels.len() - domain_labels.len();
    for (a, b) in qname_labels[split_idx..].iter().zip(domain_labels.iter()) {
        if !a.eq_ignore_ascii_case(b) {
            return Err(ProtoError::DomainMismatch);
        }
    }

    // Last label before domain is the cache-buster nonce; preceding labels are Base32 data
    let data_labels = &qname_labels[..split_idx - 1];
    let joined: String = data_labels
        .iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();
    BASE32_NOPAD
        .decode(joined.as_bytes())
        .map_err(|_| ProtoError::Base32Error)
}

pub fn encode_txt_payload(frame_bytes: &[u8]) -> Vec<u8> {
    URL_SAFE_NO_PAD.encode(frame_bytes).into_bytes()
}

pub fn decode_txt_payload(txt_bytes: &[u8]) -> Result<Vec<u8>, ProtoError> {
    URL_SAFE_NO_PAD
        .decode(txt_bytes)
        .map_err(|_| ProtoError::Base64Error)
}

/// Inner decrypted data payload header (16 bytes):
/// `[data_seq: u32][ack_seq: u32][ack_bits: u32][pkt_id: u16][frag_idx: u8][frag_total: u8][data...]`
pub const INNER_HDR_LEN: usize = 16;

#[derive(Debug, Clone)]
pub struct PollAck {
    pub ack_seq: u32,
    pub ack_bits: u32,
}

impl PollAck {
    pub fn encode(&self) -> [u8; 8] {
        let mut out = [0u8; 8];
        out[0..4].copy_from_slice(&self.ack_seq.to_be_bytes());
        out[4..8].copy_from_slice(&self.ack_bits.to_be_bytes());
        out
    }

    pub fn decode(buf: &[u8]) -> Option<Self> {
        if buf.len() < 8 {
            return None;
        }
        Some(Self {
            ack_seq: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            ack_bits: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        })
    }
}

#[derive(Debug, Clone)]
pub struct InnerSegment {
    pub data_seq: u32,
    pub ack_seq: u32,
    pub ack_bits: u32,
    pub pkt_id: u16,
    pub frag_idx: u8,
    pub frag_total: u8,
    pub data: Vec<u8>,
}

impl InnerSegment {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(INNER_HDR_LEN + self.data.len());
        out.put_u32(self.data_seq);
        out.put_u32(self.ack_seq);
        out.put_u32(self.ack_bits);
        out.put_u16(self.pkt_id);
        out.put_u8(self.frag_idx);
        out.put_u8(self.frag_total);
        out.put_slice(&self.data);
        out.to_vec()
    }

    pub fn decode(buf: &[u8]) -> Result<Self, ProtoError> {
        if buf.len() < INNER_HDR_LEN {
            return Err(ProtoError::Truncated);
        }
        let data_seq = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
        let ack_seq = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let ack_bits = u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]);
        let pkt_id = u16::from_be_bytes([buf[12], buf[13]]);
        let frag_idx = buf[14];
        let frag_total = buf[15];
        if frag_total == 0 || frag_idx >= frag_total {
            return Err(ProtoError::InvalidFragment);
        }
        Ok(Self {
            data_seq,
            ack_seq,
            ack_bits,
            pkt_id,
            frag_idx,
            frag_total,
            data: buf[INNER_HDR_LEN..].to_vec(),
        })
    }
}

/// Tracks received `data_seq` values (1..N) to produce `(cum_ack, sack_bits)` and deduplicate retransmissions.
pub struct RxAckTracker {
    pub cum_ack: u32,
    pub sack_bits: u32,
}

impl RxAckTracker {
    pub fn new() -> Self {
        Self {
            cum_ack: 0,
            sack_bits: 0,
        }
    }

    /// Returns `true` if `seq` is new and should be delivered, `false` if duplicate/too old.
    pub fn mark_received(&mut self, seq: u32) -> bool {
        if seq == 0 || seq <= self.cum_ack {
            return false;
        }
        let mut diff = seq - self.cum_ack;
        if diff > 32 {
            // Slide window forward so stale lost packets never lock up newer traffic
            let advance = diff - 32;
            if advance >= 32 {
                self.cum_ack = seq - 32;
                self.sack_bits = 0;
            } else {
                self.cum_ack += advance;
                self.sack_bits >>= advance;
            }
            diff = seq - self.cum_ack;
        }
        let bit = 1u32 << (diff - 1);
        if (self.sack_bits & bit) != 0 {
            return false;
        }
        self.sack_bits |= bit;
        while (self.sack_bits & 1) != 0 {
            self.cum_ack += 1;
            self.sack_bits >>= 1;
        }
        true
    }
}

/// Fragment a raw IPv4 packet into `InnerSegment`s of at most `max_frag_data` bytes each.
pub fn fragment_packet(pkt_id: u16, packet: &[u8], max_frag_data: usize) -> Vec<InnerSegment> {
    if packet.is_empty() {
        return vec![];
    }
    let chunks: Vec<&[u8]> = packet.chunks(max_frag_data.max(1)).collect();
    let total = chunks.len() as u8;
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, c)| InnerSegment {
            data_seq: 0,
            ack_seq: 0,
            ack_bits: 0,
            pkt_id,
            frag_idx: i as u8,
            frag_total: total,
            data: c.to_vec(),
        })
        .collect()
}

/// Reassembles fragmented IPv4 packets per session, evicting stale incomplete packets.
pub struct Reassembler {
    pending: HashMap<u16, PendingPacket>,
}

struct PendingPacket {
    total: u8,
    received: u8,
    parts: Vec<Option<Vec<u8>>>,
    created_at: Instant,
}

impl Reassembler {
    pub fn new() -> Self {
        Self {
            pending: HashMap::new(),
        }
    }

    pub fn push(&mut self, seg: InnerSegment) -> Option<Vec<u8>> {
        // Evict stale entries older than 5s
        let now = Instant::now();
        self.pending
            .retain(|_, v| now.duration_since(v.created_at) < Duration::from_secs(5));

        if seg.frag_total == 1 {
            return Some(seg.data);
        }

        let entry = self.pending.entry(seg.pkt_id).or_insert_with(|| PendingPacket {
            total: seg.frag_total,
            received: 0,
            parts: vec![None; seg.frag_total as usize],
            created_at: now,
        });

        if entry.total != seg.frag_total {
            return None;
        }
        let idx = seg.frag_idx as usize;
        if idx < entry.parts.len() && entry.parts[idx].is_none() {
            entry.parts[idx] = Some(seg.data);
            entry.received += 1;
        }

        if entry.received == entry.total {
            let completed = self.pending.remove(&seg.pkt_id)?;
            let mut full = Vec::new();
            for p in completed.parts.into_iter().flatten() {
                full.extend_from_slice(&p);
            }
            return Some(full);
        }
        None
    }
}

/// Compress an IPv4 packet with zlib if it shrinks, prefixed with a 1-byte flag (0x00=raw, 0x01=zlib).
pub fn compress_packet(pkt: &[u8]) -> Vec<u8> {
    let mut enc = ZlibEncoder::new(Vec::with_capacity(pkt.len()), Compression::fast());
    if enc.write_all(pkt).is_ok() {
        if let Ok(compressed) = enc.finish() {
            if compressed.len() < pkt.len() {
                let mut out = Vec::with_capacity(1 + compressed.len());
                out.push(0x01);
                out.extend_from_slice(&compressed);
                return out;
            }
        }
    }
    let mut out = Vec::with_capacity(1 + pkt.len());
    out.push(0x00);
    out.extend_from_slice(pkt);
    out
}

/// Decompress a packet prefixed with 0x00 (raw) or 0x01 (zlib).
pub fn decompress_packet(buf: &[u8]) -> Option<Vec<u8>> {
    let (&flag, body) = buf.split_first()?;
    match flag {
        0x00 => Some(body.to_vec()),
        0x01 => {
            let mut dec = ZlibDecoder::new(body);
            let mut out = Vec::with_capacity(body.len() * 2);
            dec.read_to_end(&mut out).ok()?;
            Some(out)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qname_case_insensitive_roundtrip() {
        let frame = TunnelFrame {
            version: PROTO_VERSION,
            frame_type: FrameType::Data,
            session_id: 0x11223344,
            seq: 42,
            payload: b"hello-dns-tunnel".to_vec(),
        };
        let qname = encode_qname(&frame.encode(), "deadbeef", "t.example.com");
        // Simulate recursive resolver randomizing case
        let labels: Vec<String> = qname.split('.').map(|s| s.to_ascii_uppercase()).collect();
        let decoded_bytes = decode_qname(&labels, "t.example.com").expect("decode qname");
        let decoded = TunnelFrame::decode(&decoded_bytes).expect("decode frame");
        assert_eq!(decoded.session_id, 0x11223344);
        assert_eq!(decoded.seq, 42);
        assert_eq!(decoded.payload, b"hello-dns-tunnel");
    }

    #[test]
    fn fragmentation_and_reassembly() {
        let original: Vec<u8> = (0..1280).map(|i| (i % 251) as u8).collect();
        let frags = fragment_packet(7, &original, 80);
        assert_eq!(frags.len(), 16);

        let mut reassembler = Reassembler::new();
        let mut out = None;
        // Deliver out of order
        for f in frags.into_iter().rev() {
            out = reassembler.push(f);
        }
        assert_eq!(out.expect("reassembled"), original);
    }

    #[test]
    fn rx_ack_tracker_selective_ack() {
        let mut rx = RxAckTracker::new();
        assert!(rx.mark_received(1));
        assert_eq!((rx.cum_ack, rx.sack_bits), (1, 0));
        assert!(rx.mark_received(3)); // out of order
        assert_eq!((rx.cum_ack, rx.sack_bits), (1, 0b10));
        assert!(!rx.mark_received(3)); // duplicate
        assert!(rx.mark_received(2)); // fills gap -> advances to 3!
        assert_eq!((rx.cum_ack, rx.sack_bits), (3, 0));
        // Jump >32 ahead: must slide window and accept rather than deadlocking
        assert!(rx.mark_received(50));
        assert_eq!(rx.cum_ack, 18);
    }

    #[test]
    fn compress_and_decompress_roundtrip() {
        let repetitive = vec![b'A'; 500];
        let packed = compress_packet(&repetitive);
        assert_eq!(packed[0], 0x01);
        assert!(packed.len() < 100);
        assert_eq!(decompress_packet(&packed).unwrap(), repetitive);

        let random_like: Vec<u8> = (0..32).map(|i| (i * 73 + 19) as u8).collect();
        let packed_raw = compress_packet(&random_like);
        assert_eq!(packed_raw[0], 0x00);
        assert_eq!(decompress_packet(&packed_raw).unwrap(), random_like);
    }
}
