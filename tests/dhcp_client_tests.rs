//! RFC 2131 DHCP / BOOTP Client Wire Protocol & Lease Management Unit Tests

pub const DHCP_MAGIC_COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];

pub const OPT_SUBNET_MASK: u8 = 1;
pub const OPT_ROUTER: u8 = 3;
pub const OPT_DNS_SERVER: u8 = 6;
pub const OPT_REQUESTED_IP: u8 = 50;
pub const OPT_LEASE_TIME: u8 = 51;
pub const OPT_OPTION_OVERLOAD: u8 = 52; // RFC 2131 Section 4.1 Option 52
pub const OPT_MSG_TYPE: u8 = 53;
pub const OPT_SERVER_ID: u8 = 54;
pub const OPT_PARAM_REQ_LIST: u8 = 55;
pub const OPT_END: u8 = 255;

pub const DHCP_DISCOVER: u8 = 1;
pub const DHCP_OFFER: u8 = 2;
pub const DHCP_REQUEST: u8 = 3;
pub const DHCP_ACK: u8 = 5;

pub fn is_ipv4_option(tag: u8) -> bool {
    matches!(
        tag,
        OPT_SUBNET_MASK | OPT_ROUTER | OPT_DNS_SERVER | OPT_REQUESTED_IP | OPT_SERVER_ID
    )
}

pub fn validate_dhcp_option_length(tag: u8, len: usize) -> bool {
    if is_ipv4_option(tag) {
        // RFC 2131: IPv4 address options must have lengths that are non-zero multiples of 4 (4 bytes per IPv4 address)
        len > 0 && len.is_multiple_of(4)
    } else {
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpLease {
    pub assigned_ip: [u8; 4],
    pub subnet_mask: [u8; 4],
    pub router_ip: [u8; 4],
    pub dns_server_ip: [u8; 4],
    pub lease_seconds: u32,
    pub server_id: [u8; 4],
}

#[derive(Debug, Clone)]
pub struct DhcpPacket {
    pub op: u8,    // 1 = request, 2 = reply
    pub htype: u8, // 1 = 10Mb Ethernet
    pub hlen: u8,  // 6 bytes MAC
    pub hops: u8,
    pub xid: u32,
    pub secs: u16,
    pub flags: u16, // 0x8000 = broadcast
    pub ciaddr: [u8; 4],
    pub yiaddr: [u8; 4],
    pub siaddr: [u8; 4],
    pub giaddr: [u8; 4],
    pub chaddr: [u8; 16],
    pub options: Vec<(u8, Vec<u8>)>,
}

impl DhcpPacket {
    pub fn new_discover(xid: u32, mac: &[u8; 6]) -> Self {
        let mut chaddr = [0u8; 16];
        chaddr[..6].copy_from_slice(mac);

        Self {
            op: 1,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: 0x8000, // broadcast request
            ciaddr: [0, 0, 0, 0],
            yiaddr: [0, 0, 0, 0],
            siaddr: [0, 0, 0, 0],
            giaddr: [0, 0, 0, 0],
            chaddr,
            options: vec![
                (OPT_MSG_TYPE, vec![DHCP_DISCOVER]),
                (
                    OPT_PARAM_REQ_LIST,
                    vec![OPT_SUBNET_MASK, OPT_ROUTER, OPT_DNS_SERVER],
                ),
            ],
        }
    }

    pub fn new_request(xid: u32, mac: &[u8; 6], requested_ip: [u8; 4], server_id: [u8; 4]) -> Self {
        let mut chaddr = [0u8; 16];
        chaddr[..6].copy_from_slice(mac);

        Self {
            op: 1,
            htype: 1,
            hlen: 6,
            hops: 0,
            xid,
            secs: 0,
            flags: 0x8000,
            ciaddr: [0, 0, 0, 0],
            yiaddr: [0, 0, 0, 0],
            siaddr: [0, 0, 0, 0],
            giaddr: [0, 0, 0, 0],
            chaddr,
            options: vec![
                (OPT_MSG_TYPE, vec![DHCP_REQUEST]),
                (OPT_REQUESTED_IP, requested_ip.to_vec()),
                (OPT_SERVER_ID, server_id.to_vec()),
            ],
        }
    }

    pub fn serialize(&self) -> Vec<u8> {
        let mut buf = vec![0u8; 236];
        buf[0] = self.op;
        buf[1] = self.htype;
        buf[2] = self.hlen;
        buf[3] = self.hops;
        buf[4..8].copy_from_slice(&self.xid.to_be_bytes());
        buf[8..10].copy_from_slice(&self.secs.to_be_bytes());
        buf[10..12].copy_from_slice(&self.flags.to_be_bytes());
        buf[12..16].copy_from_slice(&self.ciaddr);
        buf[16..20].copy_from_slice(&self.yiaddr);
        buf[20..24].copy_from_slice(&self.siaddr);
        buf[24..28].copy_from_slice(&self.giaddr);
        buf[28..44].copy_from_slice(&self.chaddr);
        // Next 192 bytes sname + file are zeros

        // Append Magic Cookie
        buf.extend_from_slice(&DHCP_MAGIC_COOKIE);

        // Serialize TLV Options
        for (tag, val) in &self.options {
            buf.push(*tag);
            buf.push(val.len() as u8);
            buf.extend_from_slice(val);
        }
        buf.push(OPT_END);
        buf
    }

    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 240 {
            return None;
        }
        let op = buf[0];
        let htype = buf[1];
        let hlen = buf[2];
        let hops = buf[3];
        let xid = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let secs = u16::from_be_bytes([buf[8], buf[9]]);
        let flags = u16::from_be_bytes([buf[10], buf[11]]);

        let mut ciaddr = [0u8; 4];
        ciaddr.copy_from_slice(&buf[12..16]);
        let mut yiaddr = [0u8; 4];
        yiaddr.copy_from_slice(&buf[16..20]);
        let mut siaddr = [0u8; 4];
        siaddr.copy_from_slice(&buf[20..24]);
        let mut giaddr = [0u8; 4];
        giaddr.copy_from_slice(&buf[24..28]);
        let mut chaddr = [0u8; 16];
        chaddr.copy_from_slice(&buf[28..44]);

        // Check magic cookie at offset 236
        if buf[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }

        let mut options = Vec::new();
        let mut idx = 240;
        let mut overload_val: Option<u8> = None;
        while idx < buf.len() {
            let tag = buf[idx];
            idx += 1;
            if tag == OPT_END {
                break;
            }
            if tag == 0 {
                // Padding byte
                continue;
            }
            if idx >= buf.len() {
                return None;
            }
            let len = buf[idx] as usize;
            idx += 1;
            if idx + len > buf.len() {
                return None;
            }
            if !validate_dhcp_option_length(tag, len) {
                return None;
            }
            let val = buf[idx..idx + len].to_vec();
            if tag == OPT_OPTION_OVERLOAD && !val.is_empty() {
                overload_val = Some(val[0]);
            }
            options.push((tag, val));
            idx += len;
        }

        // RFC 2131 Section 4.1 Option 52 overload decoding
        if let Some(ov) = overload_val {
            let mut parse_buf = |slice: &[u8]| -> bool {
                let mut sub_idx = 0;
                while sub_idx < slice.len() {
                    let tag = slice[sub_idx];
                    sub_idx += 1;
                    if tag == OPT_END {
                        break;
                    }
                    if tag == 0 {
                        continue;
                    }
                    if sub_idx >= slice.len() {
                        return false;
                    }
                    let len = slice[sub_idx] as usize;
                    sub_idx += 1;
                    if sub_idx + len > slice.len() {
                        return false;
                    }
                    if !validate_dhcp_option_length(tag, len) {
                        return false;
                    }
                    // RFC 2131 mandate: Option 52 must not appear inside sname or file buffer
                    if tag != OPT_OPTION_OVERLOAD {
                        options.push((tag, slice[sub_idx..sub_idx + len].to_vec()));
                    }
                    sub_idx += len;
                }
                true
            };
            if (ov == 1 || ov == 3) && !parse_buf(&buf[108..236]) {
                return None;
            }
            if (ov == 2 || ov == 3) && !parse_buf(&buf[44..108]) {
                return None;
            }
        }

        Some(Self {
            op,
            htype,
            hlen,
            hops,
            xid,
            secs,
            flags,
            ciaddr,
            yiaddr,
            siaddr,
            giaddr,
            chaddr,
            options,
        })
    }

    pub fn get_option(&self, tag: u8) -> Option<&[u8]> {
        self.options
            .iter()
            .find(|(t, _)| *t == tag)
            .map(|(_, v)| v.as_slice())
    }

    pub fn parse_lease(&self) -> Option<DhcpLease> {
        let msg_type = self.get_option(OPT_MSG_TYPE)?;
        if msg_type.first()? != &DHCP_OFFER && msg_type.first()? != &DHCP_ACK {
            return None;
        }

        let mask_bytes = self.get_option(OPT_SUBNET_MASK)?;
        let mut subnet_mask = [0u8; 4];
        if mask_bytes.len() >= 4 {
            subnet_mask.copy_from_slice(&mask_bytes[..4]);
        }

        let router_bytes = self.get_option(OPT_ROUTER)?;
        let mut router_ip = [0u8; 4];
        if router_bytes.len() >= 4 {
            router_ip.copy_from_slice(&router_bytes[..4]);
        }

        let dns_bytes = self.get_option(OPT_DNS_SERVER)?;
        let mut dns_server_ip = [0u8; 4];
        if dns_bytes.len() >= 4 {
            dns_server_ip.copy_from_slice(&dns_bytes[..4]);
        }

        let lease_time = match self.get_option(OPT_LEASE_TIME) {
            Some(b) if b.len() >= 4 => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            _ => 86400, // default 24h
        };

        let mut server_id = self.siaddr;
        if let Some(srv_opt) = self.get_option(OPT_SERVER_ID) {
            if srv_opt.len() >= 4 {
                server_id.copy_from_slice(&srv_opt[..4]);
            }
        }

        Some(DhcpLease {
            assigned_ip: self.yiaddr,
            subnet_mask,
            router_ip,
            dns_server_ip,
            lease_seconds: lease_time,
            server_id,
        })
    }
}

#[test]
fn test_dhcp_discover_serialization() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let pkt = DhcpPacket::new_discover(0xDEADBEEF, &mac);
    let bytes = pkt.serialize();

    assert!(bytes.len() >= 240);
    let parsed = DhcpPacket::parse(&bytes).expect("DHCPDISCOVER parse failed");
    assert_eq!(parsed.op, 1);
    assert_eq!(parsed.xid, 0xDEADBEEF);
    assert_eq!(&parsed.chaddr[..6], &mac);
    let msg_type = parsed.get_option(OPT_MSG_TYPE).expect("missing msg type");
    assert_eq!(msg_type, &[DHCP_DISCOVER]);
}

#[test]
fn test_dhcp_offer_parsing_and_lease_extraction() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let mut offer = DhcpPacket::new_discover(0x12345678, &mac);
    offer.op = 2; // BOOTREPLY
    offer.yiaddr = [10, 0, 2, 15];
    offer.siaddr = [10, 0, 2, 2];
    offer.options = vec![
        (OPT_MSG_TYPE, vec![DHCP_OFFER]),
        (OPT_SUBNET_MASK, vec![255, 255, 255, 0]),
        (OPT_ROUTER, vec![10, 0, 2, 2]),
        (OPT_DNS_SERVER, vec![10, 0, 2, 3]),
        (OPT_LEASE_TIME, vec![0, 1, 0, 0]), // 65536 secs
        (OPT_SERVER_ID, vec![10, 0, 2, 2]),
    ];

    let wire_bytes = offer.serialize();
    let parsed_packet = DhcpPacket::parse(&wire_bytes).expect("DHCPOFFER parse failed");
    let lease = parsed_packet
        .parse_lease()
        .expect("lease extraction failed");

    assert_eq!(lease.assigned_ip, [10, 0, 2, 15]);
    assert_eq!(lease.subnet_mask, [255, 255, 255, 0]);
    assert_eq!(lease.router_ip, [10, 0, 2, 2]);
    assert_eq!(lease.dns_server_ip, [10, 0, 2, 3]);
    assert_eq!(lease.lease_seconds, 65536);
    assert_eq!(lease.server_id, [10, 0, 2, 2]);
}

#[test]
fn test_dhcp_request_generation() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let req = DhcpPacket::new_request(0x12345678, &mac, [10, 0, 2, 15], [10, 0, 2, 2]);
    let wire = req.serialize();
    let parsed = DhcpPacket::parse(&wire).expect("DHCPREQUEST parse failed");

    assert_eq!(parsed.get_option(OPT_MSG_TYPE).unwrap(), &[DHCP_REQUEST]);
    assert_eq!(
        parsed.get_option(OPT_REQUESTED_IP).unwrap(),
        &[10, 0, 2, 15]
    );
    assert_eq!(parsed.get_option(OPT_SERVER_ID).unwrap(), &[10, 0, 2, 2]);
}

#[test]
fn test_dhcp_option_52_overload_parsing() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let mut pkt = DhcpPacket::new_discover(0x77777777, &mac);
    pkt.op = 2;
    pkt.yiaddr = [192, 168, 1, 100];
    // Option 52 overload flag value 3 = both file and sname contain additional options
    pkt.options = vec![
        (OPT_MSG_TYPE, vec![DHCP_ACK]),
        (OPT_OPTION_OVERLOAD, vec![3]),
        (OPT_ROUTER, vec![192, 168, 1, 1]),
        (OPT_LEASE_TIME, vec![0, 0, 14, 16]), // 3600s
    ];

    let mut wire = pkt.serialize();
    // Inject OPT_SUBNET_MASK into sname buffer (offset 44)
    wire[44] = OPT_SUBNET_MASK;
    wire[45] = 4;
    wire[46..50].copy_from_slice(&[255, 255, 255, 0]);
    wire[50] = OPT_END;

    // Inject OPT_DNS_SERVER into file buffer (offset 108)
    wire[108] = OPT_DNS_SERVER;
    wire[109] = 4;
    wire[110..114].copy_from_slice(&[192, 168, 1, 1]);
    wire[114] = OPT_END;

    let parsed = DhcpPacket::parse(&wire).expect("overloaded DHCP packet parse failed");
    let lease = parsed.parse_lease().expect("lease parse failed");

    assert_eq!(lease.assigned_ip, [192, 168, 1, 100]);
    assert_eq!(lease.subnet_mask, [255, 255, 255, 0]);
    assert_eq!(lease.dns_server_ip, [192, 168, 1, 1]);
}

#[test]
fn test_dhcp_option_52_file_only_overload() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let mut pkt = DhcpPacket::new_discover(0x88888888, &mac);
    pkt.op = 2;
    pkt.yiaddr = [10, 0, 0, 50];
    pkt.options = vec![
        (OPT_MSG_TYPE, vec![DHCP_ACK]),
        (OPT_OPTION_OVERLOAD, vec![1]), // File block only (128 bytes at 108)
        (OPT_SUBNET_MASK, vec![255, 255, 0, 0]),
    ];

    let mut wire = pkt.serialize();
    // Inject OPT_ROUTER into file buffer (offset 108)
    wire[108] = OPT_ROUTER;
    wire[109] = 4;
    wire[110..114].copy_from_slice(&[10, 0, 0, 1]);
    wire[114] = OPT_END;

    // Inject fake option into sname buffer (offset 44) which should be ignored because ov=1
    wire[44] = OPT_DNS_SERVER;
    wire[45] = 4;
    wire[46..50].copy_from_slice(&[8, 8, 8, 8]);
    wire[50] = OPT_END;

    let parsed = DhcpPacket::parse(&wire).expect("file-only overload packet parse failed");
    assert_eq!(parsed.get_option(OPT_ROUTER).unwrap(), &[10, 0, 0, 1]);
    assert!(
        parsed.get_option(OPT_DNS_SERVER).is_none(),
        "sname option must be ignored when ov=1"
    );
}

#[test]
fn test_dhcp_option_52_sname_only_overload() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let mut pkt = DhcpPacket::new_discover(0x99999999, &mac);
    pkt.op = 2;
    pkt.yiaddr = [10, 0, 0, 60];
    pkt.options = vec![
        (OPT_MSG_TYPE, vec![DHCP_ACK]),
        (OPT_OPTION_OVERLOAD, vec![2]), // Sname block only (64 bytes at 44)
        (OPT_SUBNET_MASK, vec![255, 255, 0, 0]),
    ];

    let mut wire = pkt.serialize();
    // Inject OPT_DNS_SERVER into sname buffer (offset 44)
    wire[44] = OPT_DNS_SERVER;
    wire[45] = 4;
    wire[46..50].copy_from_slice(&[1, 1, 1, 1]);
    wire[50] = OPT_END;

    // Inject fake option into file buffer (offset 108) which should be ignored because ov=2
    wire[108] = OPT_ROUTER;
    wire[109] = 4;
    wire[110..114].copy_from_slice(&[10, 0, 0, 1]);
    wire[114] = OPT_END;

    let parsed = DhcpPacket::parse(&wire).expect("sname-only overload packet parse failed");
    assert_eq!(parsed.get_option(OPT_DNS_SERVER).unwrap(), &[1, 1, 1, 1]);
    assert!(
        parsed.get_option(OPT_ROUTER).is_none(),
        "file option must be ignored when ov=2"
    );
}

#[test]
fn test_dhcp_invalid_ipv4_option_length_rejection() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let mut pkt = DhcpPacket::new_discover(0xAAAAAA, &mac);
    pkt.op = 2;
    // OPT_SUBNET_MASK with invalid length 3 (len % 4 != 0)
    pkt.options = vec![
        (OPT_MSG_TYPE, vec![DHCP_ACK]),
        (OPT_SUBNET_MASK, vec![255, 255, 0]),
    ];

    let wire = pkt.serialize();
    let res = DhcpPacket::parse(&wire);
    assert!(
        res.is_none(),
        "Option with length % 4 != 0 for IPv4 must be rejected"
    );
}

#[test]
fn test_dhcp_valid_multiple_dns_servers_ipv4_option() {
    let mac = [0x52, 0x2D, 0x00, 0x12, 0x34, 0x56];
    let mut pkt = DhcpPacket::new_discover(0xBBBBBB, &mac);
    pkt.op = 2;
    // OPT_DNS_SERVER with length 8 (2 IPv4 servers: 8 % 4 == 0)
    pkt.options = vec![
        (OPT_MSG_TYPE, vec![DHCP_ACK]),
        (OPT_DNS_SERVER, vec![8, 8, 8, 8, 1, 1, 1, 1]),
    ];

    let wire = pkt.serialize();
    let parsed = DhcpPacket::parse(&wire).expect("Multiple IPv4 address option must be valid");
    let dns_opt = parsed.get_option(OPT_DNS_SERVER).unwrap();
    assert_eq!(dns_opt.len(), 8);
}
