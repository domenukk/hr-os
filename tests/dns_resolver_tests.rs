//! RFC 1035 DNS Resolver & Microkernel Networking Unit Tests

pub const DNS_FLAG_TC: u16 = 0x0200; // RFC 1035 Section 4.1.1: Truncation Flag

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsHeader {
    pub txid: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl DnsHeader {
    pub fn new_query(txid: u16) -> Self {
        Self {
            txid,
            flags: 0x0100, // Standard query, recursion desired
            qdcount: 1,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        }
    }

    /// Check if the TC (Truncation) flag bit (0x0200) is set.
    pub fn is_truncated(&self) -> bool {
        (self.flags & DNS_FLAG_TC) != 0
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(12);
        buf.extend_from_slice(&self.txid.to_be_bytes());
        buf.extend_from_slice(&self.flags.to_be_bytes());
        buf.extend_from_slice(&self.qdcount.to_be_bytes());
        buf.extend_from_slice(&self.ancount.to_be_bytes());
        buf.extend_from_slice(&self.nscount.to_be_bytes());
        buf.extend_from_slice(&self.arcount.to_be_bytes());
        buf
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 12 {
            return None;
        }
        Some(Self {
            txid: u16::from_be_bytes([buf[0], buf[1]]),
            flags: u16::from_be_bytes([buf[2], buf[3]]),
            qdcount: u16::from_be_bytes([buf[4], buf[5]]),
            ancount: u16::from_be_bytes([buf[6], buf[7]]),
            nscount: u16::from_be_bytes([buf[8], buf[9]]),
            arcount: u16::from_be_bytes([buf[10], buf[11]]),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsTransport {
    Udp { port: u16 },
    Tcp { port: u16 },
}

/// Determine transport protocol for DNS query/response.
/// RFC 1035 Section 4.2.1 / RFC 7766: If the TC (Truncation) bit (0x0200) is set in the DNS header,
/// the resolver MUST fall back from UDP to TCP port 53.
pub fn select_dns_transport(header: &DnsHeader) -> DnsTransport {
    if header.is_truncated() {
        DnsTransport::Tcp { port: 53 }
    } else {
        DnsTransport::Udp { port: 53 }
    }
}

/// Encode ASCII domain name into length-prefixed DNS wire labels.
pub fn encode_dns_qname(hostname: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in hostname.split('.') {
        if part.is_empty() {
            continue;
        }
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.push(0x00); // Terminal length byte
    out
}

/// Decode length-prefixed DNS wire labels to string.
pub fn decode_dns_qname(buf: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut hops = 0;
    let mut final_offset = offset;
    let mut followed_pointer = false;

    loop {
        if offset >= buf.len() || hops > 10 {
            return None;
        }
        let len = buf[offset];
        if len == 0 {
            if !followed_pointer {
                final_offset = offset + 1;
            }
            break;
        }
        if len & 0xC0 == 0xC0 {
            if offset + 1 >= buf.len() {
                return None;
            }
            let ptr_offset = (((len & 0x3F) as usize) << 8) | (buf[offset + 1] as usize);
            // RFC 1035 Section 4.1.4: compression pointers must jump backwards to strictly lower offsets
            // (ptr_offset < current_offset) to prevent pointer loops.
            let current_offset = offset;
            if ptr_offset >= current_offset {
                return None;
            }
            if !followed_pointer {
                final_offset = offset + 2;
                followed_pointer = true;
            }
            offset = ptr_offset;
            hops += 1;
            continue;
        }
        offset += 1;
        if offset + (len as usize) > buf.len() {
            return None;
        }
        let label = match std::str::from_utf8(&buf[offset..offset + (len as usize)]) {
            Ok(s) => s,
            Err(err) => {
                eprintln!("invalid UTF-8 in DNS label: {err}");
                return None;
            }
        };
        labels.push(label.to_string());
        offset += len as usize;
        if !followed_pointer {
            final_offset = offset;
        }
    }
    Some((labels.join("."), final_offset))
}

#[test]
fn test_dns_header_serialization_roundtrip() {
    let hdr = DnsHeader::new_query(0x42AD);
    let bytes = hdr.serialize();
    assert_eq!(bytes.len(), 12);
    let parsed = DnsHeader::parse(&bytes).expect("DNS header parse failed");
    assert_eq!(parsed, hdr);
    assert_eq!(parsed.qdcount, 1);
    assert_eq!(parsed.flags, 0x0100);
}

#[test]
fn test_qname_label_encoding() {
    let qname = encode_dns_qname("api.hr-os.org");
    assert_eq!(
        qname,
        vec![3, b'a', b'p', b'i', 5, b'h', b'r', b'-', b'o', b's', 3, b'o', b'r', b'g', 0]
    );
}

#[test]
fn test_qname_label_decoding() {
    let encoded = vec![
        3, b'a', b'p', b'i', 5, b'h', b'r', b'-', b'o', b's', 3, b'o', b'r', b'g', 0,
    ];
    let (domain, next_off) = decode_dns_qname(&encoded, 0).expect("decode qname failed");
    assert_eq!(domain, "api.hr-os.org");
    assert_eq!(next_off, encoded.len());
}

#[test]
fn test_dns_compressed_pointer_resolution() {
    let mut buf = vec![3, b'c', b'o', b'm', 0];
    let ptr_start = buf.len();
    buf.extend_from_slice(&[7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0xC0, 0x00]);

    let (cname, _) =
        decode_dns_qname(&buf, ptr_start).expect("compression pointer resolution failed");
    assert_eq!(cname, "example.com");
}

#[test]
fn test_dns_pointer_loop_protection() {
    let buf = vec![0xC0, 0x00];
    let res = decode_dns_qname(&buf, 0);
    assert!(
        res.is_none(),
        "circular compression pointer must be rejected"
    );
}

#[test]
fn test_dns_forward_pointer_rejection() {
    // Pointer offset 0x0A points forward past current position 0x00
    let buf = vec![
        0xC0, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 3, b'c', b'o', b'm', 0,
    ];
    let res = decode_dns_qname(&buf, 0);
    assert!(
        res.is_none(),
        "forward compression pointer must be rejected per RFC 1035"
    );
}

#[test]
fn test_dns_tc_truncation_detection() {
    let mut hdr = DnsHeader::new_query(0x1234);
    assert!(!hdr.is_truncated());
    assert_eq!(select_dns_transport(&hdr), DnsTransport::Udp { port: 53 });

    // Set TC bit (0x0200)
    hdr.flags |= DNS_FLAG_TC;
    assert!(hdr.is_truncated());
    assert_eq!(select_dns_transport(&hdr), DnsTransport::Tcp { port: 53 });
}

#[test]
fn test_dns_tc_truncation_tcp_fallback_wire() {
    let mut hdr = DnsHeader::new_query(0xABCD);
    hdr.flags = 0x8200; // Response bit set (0x8000) + TC bit set (0x0200)
    let wire = hdr.serialize();

    let parsed = DnsHeader::parse(&wire).expect("DNS header parse failed");
    assert!(parsed.is_truncated());
    let transport = select_dns_transport(&parsed);
    assert_eq!(transport, DnsTransport::Tcp { port: 53 });
}

#[test]
fn test_dns_pointer_strictly_lower_offset_assertion() {
    // Current offset is 5, pointer points to 5 (self-loop: ptr_offset == current_offset)
    let buf_self = vec![0, 0, 0, 0, 0, 0xC0, 0x05];
    assert!(decode_dns_qname(&buf_self, 5).is_none());

    // Current offset is 5, pointer points to 6 (forward: ptr_offset > current_offset)
    let buf_fwd = vec![0, 0, 0, 0, 0, 0xC0, 0x06, 0];
    assert!(decode_dns_qname(&buf_fwd, 5).is_none());

    // Current offset is 5, pointer points to 0 (backward: ptr_offset < current_offset)
    let buf_valid = vec![3, b'o', b'r', b'g', 0, 0xC0, 0x00];
    let (domain, _) =
        decode_dns_qname(&buf_valid, 5).expect("strictly lower pointer should succeed");
    assert_eq!(domain, "org");
}
