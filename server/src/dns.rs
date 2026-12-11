use bytes::{BufMut, BytesMut};
use thiserror::Error;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_TXT: u16 = 16;
pub const QTYPE_OPT: u16 = 41;
pub const QCLASS_IN: u16 = 1;

#[derive(Debug, Error)]
pub enum DnsError {
    #[error("packet too short")]
    Truncated,
    #[error("invalid DNS name encoding")]
    InvalidName,
    #[error("unsupported or missing question")]
    NoQuestion,
}

#[derive(Debug, Clone)]
pub struct DnsQuery {
    pub id: u16,
    pub flags: u16,
    pub qname_raw: Vec<u8>,
    pub qname_labels: Vec<String>,
    pub qtype: u16,
    pub qclass: u16,
    pub edns_udp_size: u16,
    pub opt_rdata: Vec<u8>,
}

impl DnsQuery {
    /// Parse an incoming RFC 1035 DNS query packet (UDP).
    pub fn parse(buf: &[u8]) -> Result<Self, DnsError> {
        if buf.len() < 12 {
            return Err(DnsError::Truncated);
        }
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
        let arcount = u16::from_be_bytes([buf[10], buf[11]]);

        if qdcount == 0 {
            return Err(DnsError::NoQuestion);
        }

        let mut pos = 12;
        let (qname_labels, next_pos) = read_name(buf, pos)?;
        let qname_raw = buf[pos..next_pos].to_vec();
        pos = next_pos;

        if pos + 4 > buf.len() {
            return Err(DnsError::Truncated);
        }
        let qtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let qclass = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]);
        pos += 4;

        // Check additional section for EDNS0 OPT record
        let mut edns_udp_size = 512u16;
        let mut opt_rdata = Vec::new();
        if arcount > 0 {
            // Best-effort scan for OPT RR
            for _ in 0..arcount {
                if pos >= buf.len() {
                    break;
                }
                let Ok((_, after_name)) = read_name(buf, pos) else {
                    break;
                };
                if after_name + 10 > buf.len() {
                    break;
                }
                let rr_type = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
                let rr_class = u16::from_be_bytes([buf[after_name + 2], buf[after_name + 3]]);
                let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
                if rr_type == QTYPE_OPT {
                    edns_udp_size = rr_class.max(512).min(4096);
                    let rdata_start = after_name + 10;
                    if rdata_start + rdlen <= buf.len() && rdlen > 0 {
                        opt_rdata = buf[rdata_start..rdata_start + rdlen].to_vec();
                    }
                }
                pos = after_name + 10 + rdlen;
            }
        }

        Ok(Self {
            id,
            flags,
            qname_raw,
            qname_labels,
            qtype,
            qclass,
            edns_udp_size,
            opt_rdata,
        })
    }

    /// Build a DNS TXT response with TTL=0. Splits payload into <=255-byte TXT character-strings.
    pub fn build_txt_response(&self, payload: &[u8]) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(64 + self.qname_raw.len() + payload.len());
        // Header: ID, QR=1, AA=1, RD copied, RCODE=0
        out.put_u16(self.id);
        let rd = self.flags & 0x0100;
        let resp_flags = 0x8400 | rd; // QR=1, AA=1
        out.put_u16(resp_flags);
        out.put_u16(1); // QDCOUNT = 1
        out.put_u16(if payload.is_empty() { 0 } else { 1 }); // ANCOUNT
        out.put_u16(0); // NSCOUNT
        out.put_u16(1); // ARCOUNT = 1 (EDNS0 OPT)

        // Question section
        out.put_slice(&self.qname_raw);
        out.put_u16(self.qtype);
        out.put_u16(self.qclass);

        // Answer section (TXT RR)
        if !payload.is_empty() {
            out.put_u16(0xC00C); // Name pointer to offset 12
            out.put_u16(QTYPE_TXT);
            out.put_u16(QCLASS_IN);
            out.put_u32(0); // TTL = 0 (never cache)

            // RDATA: sequence of <1-byte len><bytes> chunks (max 255 each)
            let chunks: Vec<&[u8]> = payload.chunks(255).collect();
            let rdlen: usize = chunks.iter().map(|c| 1 + c.len()).sum();
            out.put_u16(rdlen as u16);
            for chunk in chunks {
                out.put_u8(chunk.len() as u8);
                out.put_slice(chunk);
            }
        }

        // Additional section: EDNS0 OPT RR (root ".", type 41, UDP size 1232)
        out.put_u8(0); // root label
        out.put_u16(QTYPE_OPT);
        out.put_u16(1232); // UDP payload size
        out.put_u32(0); // extended RCODE & flags
        out.put_u16(0); // RDLEN = 0

        out.to_vec()
    }

    /// Build an NXDOMAIN or SERVFAIL response.
    pub fn build_error_response(&self, rcode: u8) -> Vec<u8> {
        let mut out = BytesMut::with_capacity(32 + self.qname_raw.len());
        out.put_u16(self.id);
        let rd = self.flags & 0x0100;
        out.put_u16(0x8400 | rd | (rcode as u16 & 0x0F));
        out.put_u16(1);
        out.put_u16(0);
        out.put_u16(0);
        out.put_u16(0);
        out.put_slice(&self.qname_raw);
        out.put_u16(self.qtype);
        out.put_u16(self.qclass);
        out.to_vec()
    }
}

fn read_name(buf: &[u8], start: usize) -> Result<(Vec<String>, usize), DnsError> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumps = 0;
    let mut end_pos = None;

    loop {
        if pos >= buf.len() {
            return Err(DnsError::Truncated);
        }
        let len = buf[pos];
        if len == 0 {
            if end_pos.is_none() {
                end_pos = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err(DnsError::Truncated);
            }
            if end_pos.is_none() {
                end_pos = Some(pos + 2);
            }
            let offset = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            pos = offset;
            jumps += 1;
            if jumps > 10 {
                return Err(DnsError::InvalidName);
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(DnsError::InvalidName);
        }
        let l = len as usize;
        pos += 1;
        if pos + l > buf.len() {
            return Err(DnsError::Truncated);
        }
        let label = std::str::from_utf8(&buf[pos..pos + l])
            .map_err(|_| DnsError::InvalidName)?
            .to_string();
        labels.push(label);
        pos += l;
    }

    Ok((labels, end_pos.unwrap_or(pos)))
}

/// Extract TXT record payload bytes from a DNS TXT response (used in tests & client verification).
pub fn parse_txt_response(buf: &[u8]) -> Result<Vec<u8>, DnsError> {
    if buf.len() < 12 {
        return Err(DnsError::Truncated);
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let ancount = u16::from_be_bytes([buf[6], buf[7]]);
    let mut pos = 12;
    for _ in 0..qdcount {
        let (_, next) = read_name(buf, pos)?;
        pos = next + 4;
    }
    let mut txt_data = Vec::new();
    for _ in 0..ancount {
        let (_, next) = read_name(buf, pos)?;
        pos = next;
        if pos + 10 > buf.len() {
            return Err(DnsError::Truncated);
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let rdlen = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlen > buf.len() {
            return Err(DnsError::Truncated);
        }
        if rtype == QTYPE_TXT {
            let end = pos + rdlen;
            while pos < end {
                let slen = buf[pos] as usize;
                pos += 1;
                if pos + slen > end {
                    return Err(DnsError::Truncated);
                }
                txt_data.extend_from_slice(&buf[pos..pos + slen]);
                pos += slen;
            }
        } else {
            pos += rdlen;
        }
    }
    Ok(txt_data)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn build_test_query(id: u16, qname: &str, qtype: u16) -> Vec<u8> {
        let mut out = BytesMut::new();
        out.put_u16(id);
        out.put_u16(0x0100); // RD=1
        out.put_u16(1);
        out.put_u16(0);
        out.put_u16(0);
        out.put_u16(0);
        for label in qname.split('.').filter(|s| !s.is_empty()) {
            out.put_u8(label.len() as u8);
            out.put_slice(label.as_bytes());
        }
        out.put_u8(0);
        out.put_u16(qtype);
        out.put_u16(QCLASS_IN);
        out.to_vec()
    }

    #[test]
    fn roundtrip_txt_query_response() {
        let raw_q = build_test_query(0xABCD, "abc123.t.example.com", QTYPE_TXT);
        let parsed = DnsQuery::parse(&raw_q).expect("valid query");
        assert_eq!(parsed.id, 0xABCD);
        assert_eq!(parsed.qtype, QTYPE_TXT);
        assert_eq!(parsed.qname_labels, vec!["abc123", "t", "example", "com"]);

        let payload = vec![b'X'; 400]; // tests >255 byte multi-chunk TXT
        let resp = parsed.build_txt_response(&payload);
        let extracted = parse_txt_response(&resp).expect("valid txt response");
        assert_eq!(extracted, payload);
    }
}
