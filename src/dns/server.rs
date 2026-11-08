use std::net::{SocketAddr, UdpSocket};
use std::time::Instant;
use colored::*;
use crate::dns::proto::{DnsPacket, DnsRecordData};
use crate::dns::router::DnsRouter;

pub struct DnsServer {
    pub bind_addr: SocketAddr,
    pub router: DnsRouter,
}

impl DnsServer {
    pub fn new(bind_addr: SocketAddr, router: DnsRouter) -> Self {
        Self { bind_addr, router }
    }

    pub fn run(&self, max_queries: Option<usize>) -> anyhow::Result<()> {
        let socket = UdpSocket::bind(self.bind_addr)
            .map_err(|e| anyhow::anyhow!("Failed to bind DNS UDP socket on {}: {}", self.bind_addr, e))?;

        println!("\n{}", "================================================================================".cyan().bold());
        println!("  LOCALORBIT DNS RESOLVER RUNNING ON {}", self.bind_addr.to_string().yellow().bold());
        println!("  Configured Rules : {} local wildcard/exact rules", self.router.rules.len().to_string().green());
        if let Some(up) = self.router.upstream {
            println!("  Upstream DNS     : {}", up.to_string().cyan());
        } else {
            println!("  Upstream DNS     : None (Local rules only)");
        }
        println!("{}\n", "================================================================================".cyan().bold());
        println!("{:<12} {:<18} {:<8} {:<24} {:<16} {:<10}", "Timestamp", "Client IP", "Type", "Domain", "Resolved IP", "Latency");
        println!("{}", "-".repeat(90));

        let mut buf = [0u8; 1024];
        let mut count = 0;

        loop {
            if let Some(max) = max_queries {
                if count >= max {
                    break;
                }
            }

            let (amt, client_addr) = socket.recv_from(&mut buf)?;
            let start = Instant::now();
            count += 1;

            if let Ok(query) = DnsPacket::parse(&buf[..amt]) {
                if let Ok(response) = self.router.resolve_query(&query) {
                    let resp_wire = response.encode();
                    let _ = socket.send_to(&resp_wire, client_addr);

                    let elapsed = start.elapsed();
                    let qname = query.questions.get(0).map(|q| q.name.as_str()).unwrap_or("N/A");
                    let qtype = query.questions.get(0).map(|q| format!("{:?}", q.qtype)).unwrap_or_else(|| "N/A".to_string());

                    let resolved_ip = if let Some(ans) = response.answers.get(0) {
                        match &ans.rdata {
                            DnsRecordData::A(ip) => ip.to_string(),
                            _ => "OTHER".to_string(),
                        }
                    } else if response.rcode == 3 {
                        "NXDOMAIN".to_string()
                    } else {
                        "NODATA".to_string()
                    };

                    let status_colored = if resolved_ip == "NXDOMAIN" {
                        resolved_ip.red()
                    } else {
                        resolved_ip.green()
                    };

                    let now = chrono_free_timestamp();
                    println!(
                        "{:<12} {:<18} {:<8} {:<24} {:<16} {:<10}",
                        now,
                        client_addr.ip().to_string().bright_black(),
                        qtype.cyan(),
                        qname.bold(),
                        status_colored,
                        format!("{:.2}µs", elapsed.as_micros()).bright_black()
                    );
                }
            }
        }

        Ok(())
    }
}

fn chrono_free_timestamp() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
    let secs = now % 86400;
    let hours = secs / 3600;
    let mins = (secs % 3600) / 60;
    let s = secs % 60;
    format!("{:02}:{:02}:{:02} UTC", hours, mins, s)
}
