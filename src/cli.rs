use clap::{Parser, Subcommand};
use colored::*;
use std::net::{Ipv4Addr, SocketAddr};
use crate::dns::proto::{DnsPacket, DnsQuestion, DnsRecordData, RecordType};
use crate::dns::router::DnsRouter;
use crate::dns::server::DnsServer;

#[derive(Parser, Debug)]
#[command(
    name = "localorbit",
    author = "SMK Telkom Developer <dev@smktelkom-mks.sch.id>",
    version = "0.1.0",
    about = "Zero-Config Local Wildcard DNS & Lab Resolver for NetDevOps & Microservices"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start the local DNS resolver daemon
    Serve {
        /// UDP socket address to bind (e.g. 127.0.0.1:5353 or 0.0.0.0:53)
        #[arg(short, long, default_value = "127.0.0.1:5353")]
        bind: String,

        /// DNS routing rules in format PATTERN=IP (e.g. --rule "*.test=127.0.0.1" --rule "api.local=10.0.0.5")
        #[arg(short, long)]
        rule: Vec<String>,

        /// Upstream fallback DNS server (e.g. 1.1.1.1:53 or 8.8.8.8:53)
        #[arg(short, long)]
        upstream: Option<String>,
    },

    /// Directly resolve a domain against configured local rules without running the server
    Resolve {
        /// Domain name to query (e.g. auth.api.test or gateway.local)
        domain: String,

        /// DNS routing rules in format PATTERN=IP
        #[arg(short, long)]
        rule: Vec<String>,

        /// Output raw JSON
        #[arg(long)]
        json: bool,
    },

    /// Print sample declarative localorbit.json configuration template
    Config,
}

pub fn handle_serve(bind_str: &str, rule_strs: &[String], upstream_str: Option<&str>) -> anyhow::Result<()> {
    let bind_addr: SocketAddr = bind_str.parse()
        .map_err(|e| anyhow::anyhow!("Invalid bind address '{}': {}", bind_str, e))?;

    let upstream_addr = match upstream_str {
        Some(s) => Some(s.parse::<SocketAddr>()
            .map_err(|e| anyhow::anyhow!("Invalid upstream DNS address '{}': {}", s, e))?),
        None => None,
    };

    let mut router = DnsRouter::new(upstream_addr);

    // If no rules supplied, provide helpful defaults for dev
    if rule_strs.is_empty() {
        router.add_rule("*.test", Ipv4Addr::new(127, 0, 0, 1), 60);
        router.add_rule("*.local", Ipv4Addr::new(127, 0, 0, 1), 60);
        router.add_rule("*.lab", Ipv4Addr::new(192, 168, 10, 1), 60);
    } else {
        for r in rule_strs {
            let (pat, ip) = parse_rule_arg(r)?;
            router.add_rule(&pat, ip, 60);
        }
    }

    let server = DnsServer::new(bind_addr, router);
    server.run(None)?;
    Ok(())
}

pub fn handle_resolve(domain: &str, rule_strs: &[String], json: bool) -> anyhow::Result<()> {
    let mut router = DnsRouter::new(None);
    if rule_strs.is_empty() {
        router.add_rule("*.test", Ipv4Addr::new(127, 0, 0, 1), 60);
        router.add_rule("*.local", Ipv4Addr::new(127, 0, 0, 1), 60);
        router.add_rule("*.lab", Ipv4Addr::new(192, 168, 10, 1), 60);
    } else {
        for r in rule_strs {
            let (pat, ip) = parse_rule_arg(r)?;
            router.add_rule(&pat, ip, 60);
        }
    }

    let mut query = DnsPacket::new_response(0x1234, true);
    query.is_response = false;
    query.questions.push(DnsQuestion {
        name: domain.to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let resp = router.resolve_query(&query)?;

    if json {
        println!("{}", serde_json::to_string_pretty(&resp)?);
        return Ok(());
    }

    println!("\n{}", "=========================================================".cyan().bold());
    println!("  LOCALORBIT RESOLUTION: {}", domain.yellow().bold());
    println!("{}\n", "=========================================================".cyan().bold());

    if resp.rcode == 0 && !resp.answers.is_empty() {
        for ans in &resp.answers {
            if let DnsRecordData::A(ip) = &ans.rdata {
                println!("  Status  : {}", "NOERROR (Resolved)".green().bold());
                println!("  Type    : A (IPv4)");
                println!("  Target  : {}", ip.to_string().cyan().bold());
                println!("  TTL     : {} seconds", ans.ttl);
            }
        }
    } else {
        println!("  Status  : {}", "NXDOMAIN (Not Found)".red().bold());
        println!("  Reason  : No matching wildcard or exact domain rule");
    }
    println!();

    Ok(())
}

pub fn handle_config() {
    let sample = r#"{
  "bind": "127.0.0.1:5353",
  "upstream": "1.1.1.1:53",
  "rules": [
    { "pattern": "*.test", "ip": "127.0.0.1", "ttl": 60 },
    { "pattern": "*.local", "ip": "127.0.0.1", "ttl": 60 },
    { "pattern": "api.gateway.lab", "ip": "192.168.10.1", "ttl": 300 },
    { "pattern": "*.k8s.smk", "ip": "10.244.0.1", "ttl": 60 }
  ]
}"#;
    println!("{}", sample);
}

fn parse_rule_arg(rule_str: &str) -> anyhow::Result<(String, Ipv4Addr)> {
    let parts: Vec<&str> = rule_str.split('=').collect();
    if parts.len() != 2 {
        anyhow::bail!("Invalid rule format '{}'. Expected PATTERN=IP (e.g. *.test=127.0.0.1)", rule_str);
    }
    let pat = parts[0].trim().to_string();
    let ip: Ipv4Addr = parts[1].trim().parse()
        .map_err(|e| anyhow::anyhow!("Invalid IPv4 in rule '{}': {}", rule_str, e))?;
    Ok((pat, ip))
}
