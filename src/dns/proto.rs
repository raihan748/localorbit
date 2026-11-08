use std::net::{Ipv4Addr, Ipv6Addr};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordType {
    A = 1,
    CNAME = 5,
    TXT = 16,
    AAAA = 28,
    Unknown = 0,
}

impl From<u16> for RecordType {
    fn from(val: u16) -> Self {
        match val {
            1 => RecordType::A,
            5 => RecordType::CNAME,
            16 => RecordType::TXT,
            28 => RecordType::AAAA,
            _ => RecordType::Unknown,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    pub name: String,
    pub qtype: RecordType,
    pub qclass: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsRecordData {
    A(Ipv4Addr),
    AAAA(Ipv6Addr),
    CNAME(String),
    TXT(String),
    Raw(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub rtype: RecordType,
    pub class: u16,
    pub ttl: u32,
    pub rdata: DnsRecordData,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsPacket {
    pub id: u16,
    pub is_response: bool,
    pub opcode: u8,
    pub authoritative: bool,
    pub truncated: bool,
    pub recursion_desired: bool,
    pub recursion_available: bool,
    pub rcode: u8, // 0 = NoError, 3 = NXDomain
    pub questions: Vec<DnsQuestion>,
    pub answers: Vec<DnsRecord>,
}

impl DnsPacket {
    pub fn new_response(id: u16, rd: bool) -> Self {
        Self {
            id,
            is_response: true,
            opcode: 0,
            authoritative: true,
            truncated: false,
            recursion_desired: rd,
            recursion_available: true,
            rcode: 0,
            questions: Vec::new(),
            answers: Vec::new(),
        }
    }

    pub fn parse(bytes: &[u8]) -> anyhow::Result<Self> {
        if bytes.len() < 12 {
            anyhow::bail!("DNS packet too short: {} bytes", bytes.len());
        }

        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let flags = u16::from_be_bytes([bytes[2], bytes[3]]);

        let is_response = (flags & 0x8000) != 0;
        let opcode = ((flags >> 11) & 0x0F) as u8;
        let authoritative = (flags & 0x0400) != 0;
        let truncated = (flags & 0x0200) != 0;
        let recursion_desired = (flags & 0x0100) != 0;
        let recursion_available = (flags & 0x0080) != 0;
        let rcode = (flags & 0x000F) as u8;

        let qdcount = u16::from_be_bytes([bytes[4], bytes[5]]);
        let ancount = u16::from_be_bytes([bytes[6], bytes[7]]);

        let mut cursor = 12;
        let mut questions = Vec::with_capacity(qdcount as usize);

        for _ in 0..qdcount {
            let (name, next_cursor) = read_qname(bytes, cursor)?;
            cursor = next_cursor;
            if cursor + 4 > bytes.len() {
                anyhow::bail!("Packet truncated in question section");
            }
            let qtype = RecordType::from(u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]));
            let qclass = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]);
            cursor += 4;
            questions.push(DnsQuestion { name, qtype, qclass });
        }

        let mut answers = Vec::with_capacity(ancount as usize);
        for _ in 0..ancount {
            let (name, next_cursor) = read_qname(bytes, cursor)?;
            cursor = next_cursor;
            if cursor + 10 > bytes.len() {
                break;
            }
            let rtype = RecordType::from(u16::from_be_bytes([bytes[cursor], bytes[cursor + 1]]));
            let class = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]);
            let ttl = u32::from_be_bytes([bytes[cursor + 4], bytes[cursor + 5], bytes[cursor + 6], bytes[cursor + 7]]);
            let rdlen = u16::from_be_bytes([bytes[cursor + 8], bytes[cursor + 9]]) as usize;
            cursor += 10;

            if cursor + rdlen > bytes.len() {
                break;
            }

            let rdata_bytes = &bytes[cursor..cursor + rdlen];
            cursor += rdlen;

            let rdata = match rtype {
                RecordType::A if rdlen == 4 => {
                    DnsRecordData::A(Ipv4Addr::new(rdata_bytes[0], rdata_bytes[1], rdata_bytes[2], rdata_bytes[3]))
                }
                RecordType::AAAA if rdlen == 16 => {
                    let mut b = [0u8; 16];
                    b.copy_from_slice(rdata_bytes);
                    DnsRecordData::AAAA(Ipv6Addr::from(b))
                }
                _ => DnsRecordData::Raw(rdata_bytes.to_vec()),
            };

            answers.push(DnsRecord { name, rtype, class, ttl, rdata });
        }

        Ok(Self {
            id,
            is_response,
            opcode,
            authoritative,
            truncated,
            recursion_desired,
            recursion_available,
            rcode,
            questions,
            answers,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = Vec::with_capacity(512);

        // 1. Header (12 bytes)
        buf.extend_from_slice(&self.id.to_be_bytes());

        let mut flags: u16 = 0;
        if self.is_response { flags |= 0x8000; }
        flags |= ((self.opcode & 0x0F) as u16) << 11;
        if self.authoritative { flags |= 0x0400; }
        if self.truncated { flags |= 0x0200; }
        if self.recursion_desired { flags |= 0x0100; }
        if self.recursion_available { flags |= 0x0080; }
        flags |= (self.rcode & 0x0F) as u16;

        buf.extend_from_slice(&flags.to_be_bytes());
        buf.extend_from_slice(&(self.questions.len() as u16).to_be_bytes());
        buf.extend_from_slice(&(self.answers.len() as u16).to_be_bytes());
        buf.extend_from_slice(&0u16.to_be_bytes()); // NSCount
        buf.extend_from_slice(&0u16.to_be_bytes()); // ARCount

        // 2. Questions
        for q in &self.questions {
            encode_qname(&mut buf, &q.name);
            buf.extend_from_slice(&(q.qtype as u16).to_be_bytes());
            buf.extend_from_slice(&q.qclass.to_be_bytes());
        }

        // 3. Answers
        for a in &self.answers {
            encode_qname(&mut buf, &a.name);
            buf.extend_from_slice(&(a.rtype as u16).to_be_bytes());
            buf.extend_from_slice(&a.class.to_be_bytes());
            buf.extend_from_slice(&a.ttl.to_be_bytes());

            match &a.rdata {
                DnsRecordData::A(ip) => {
                    buf.extend_from_slice(&4u16.to_be_bytes());
                    buf.extend_from_slice(&ip.octets());
                }
                DnsRecordData::AAAA(ip) => {
                    buf.extend_from_slice(&16u16.to_be_bytes());
                    buf.extend_from_slice(&ip.octets());
                }
                DnsRecordData::CNAME(cname) => {
                    let mut temp = Vec::new();
                    encode_qname(&mut temp, cname);
                    buf.extend_from_slice(&(temp.len() as u16).to_be_bytes());
                    buf.extend_from_slice(&temp);
                }
                DnsRecordData::TXT(txt) => {
                    let bytes = txt.as_bytes();
                    let len = bytes.len() as u8;
                    buf.extend_from_slice(&(bytes.len() as u16 + 1).to_be_bytes());
                    buf.push(len);
                    buf.extend_from_slice(bytes);
                }
                DnsRecordData::Raw(data) => {
                    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
                    buf.extend_from_slice(data);
                }
            }
        }

        buf
    }
}

fn encode_qname(buf: &mut Vec<u8>, name: &str) {
    let clean = name.trim_matches('.');
    if clean.is_empty() {
        buf.push(0);
        return;
    }
    for label in clean.split('.') {
        buf.push(label.len() as u8);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0);
}

fn read_qname(bytes: &[u8], mut cursor: usize) -> anyhow::Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut original_cursor = cursor;

    loop {
        if cursor >= bytes.len() {
            anyhow::bail!("Unexpected EOF reading domain name");
        }
        let len = bytes[cursor] as usize;

        // Pointer compression check (0xC0)
        if (len & 0xC0) == 0xC0 {
            if cursor + 1 >= bytes.len() {
                anyhow::bail!("Unexpected EOF in pointer compression");
            }
            let pointer_offset = (((len & 0x3F) << 8) | (bytes[cursor + 1] as usize)) as usize;
            if !jumped {
                original_cursor = cursor + 2;
                jumped = true;
            }
            cursor = pointer_offset;
            continue;
        }

        if len == 0 {
            cursor += 1;
            break;
        }

        cursor += 1;
        if cursor + len > bytes.len() {
            anyhow::bail!("Label exceeds packet bounds");
        }
        let label = std::str::from_utf8(&bytes[cursor..cursor + len])
            .map_err(|_| anyhow::anyhow!("Invalid UTF-8 in DNS label"))?;
        labels.push(label.to_string());
        cursor += len;
    }

    let result_cursor = if jumped { original_cursor } else { cursor };
    Ok((labels.join("."), result_cursor))
}
