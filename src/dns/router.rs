use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::Duration;
use crate::dns::proto::{DnsPacket, DnsRecord, DnsRecordData, RecordType};

#[derive(Debug, Clone)]
pub struct DnsRule {
    pub pattern: String,
    pub target_ip: Ipv4Addr,
    pub ttl: u32,
}

#[derive(Debug, Clone)]
pub struct DnsRouter {
    pub rules: Vec<DnsRule>,
    pub upstream: Option<SocketAddr>,
}

impl DnsRouter {
    pub fn new(upstream: Option<SocketAddr>) -> Self {
        Self {
            rules: Vec::new(),
            upstream,
        }
    }

    pub fn add_rule(&mut self, pattern: &str, target_ip: Ipv4Addr, ttl: u32) {
        self.rules.push(DnsRule {
            pattern: pattern.to_lowercase(),
            target_ip,
            ttl,
        });
    }

    pub fn resolve_query(&self, query: &DnsPacket) -> anyhow::Result<DnsPacket> {
        let mut response = DnsPacket::new_response(query.id, query.recursion_desired);
        response.questions = query.questions.clone();

        if query.questions.is_empty() {
            response.rcode = 1; // Format error
            return Ok(response);
        }

        let question = &query.questions[0];
        let qname_lower = question.name.to_lowercase();

        // 1. Check local rules
        if let Some(rule) = self.find_matching_rule(&qname_lower) {
            if question.qtype == RecordType::A || question.qtype == RecordType::Unknown {
                response.answers.push(DnsRecord {
                    name: question.name.clone(),
                    rtype: RecordType::A,
                    class: 1, // IN
                    ttl: rule.ttl,
                    rdata: DnsRecordData::A(rule.target_ip),
                });
                response.rcode = 0; // NoError
                return Ok(response);
            }
        }

        // 2. Check upstream recursion if available
        if let Some(upstream_addr) = self.upstream {
            if let Ok(upstream_resp) = forward_to_upstream(query, upstream_addr) {
                return Ok(upstream_resp);
            }
        }

        // 3. Not found: NXDOMAIN
        response.rcode = 3; // NXDomain
        Ok(response)
    }

    pub fn find_matching_rule(&self, domain: &str) -> Option<&DnsRule> {
        let dom = domain.trim_matches('.');
        for rule in &self.rules {
            let pat = rule.pattern.trim_matches('.');
            if pat.starts_with("*.") {
                let suffix = &pat[2..]; // e.g. "test" from "*.test"
                if dom == suffix || dom.ends_with(&format!(".{}", suffix)) {
                    return Some(rule);
                }
            } else if pat == dom {
                return Some(rule);
            }
        }
        None
    }
}

fn forward_to_upstream(query: &DnsPacket, upstream: SocketAddr) -> anyhow::Result<DnsPacket> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    socket.set_read_timeout(Some(Duration::from_millis(1500)))?;

    let wire = query.encode();
    socket.send_to(&wire, upstream)?;

    let mut buf = [0u8; 1024];
    let (amt, _) = socket.recv_from(&mut buf)?;

    let resp = DnsPacket::parse(&buf[..amt])?;
    Ok(resp)
}
