use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::thread;
use std::time::Duration;
use localorbit::dns::proto::{DnsPacket, DnsQuestion, DnsRecordData, RecordType};
use localorbit::dns::router::DnsRouter;
use localorbit::dns::server::DnsServer;

#[test]
fn test_wildcard_matching() {
    let mut router = DnsRouter::new(None);
    router.add_rule("*.test", Ipv4Addr::new(127, 0, 0, 1), 60);
    router.add_rule("*.api.local", Ipv4Addr::new(10, 0, 0, 5), 120);
    router.add_rule("single.domain.org", Ipv4Addr::new(192, 168, 1, 99), 300);

    // Wildcard matches
    assert!(router.find_matching_rule("app.test").is_some());
    assert!(router.find_matching_rule("sub.app.test").is_some());
    assert_eq!(router.find_matching_rule("app.test").unwrap().target_ip, Ipv4Addr::new(127, 0, 0, 1));

    assert!(router.find_matching_rule("users.api.local").is_some());
    assert_eq!(router.find_matching_rule("users.api.local").unwrap().target_ip, Ipv4Addr::new(10, 0, 0, 5));

    // Exact match
    assert!(router.find_matching_rule("single.domain.org").is_some());
    assert_eq!(router.find_matching_rule("single.domain.org").unwrap().target_ip, Ipv4Addr::new(192, 168, 1, 99));

    // Non-matching
    assert!(router.find_matching_rule("other.domain.org").is_none());
    assert!(router.find_matching_rule("google.com").is_none());
}

#[test]
fn test_dns_packet_encode_decode_roundtrip() {
    let mut query = DnsPacket::new_response(0x4321, false);
    query.is_response = false;
    query.questions.push(DnsQuestion {
        name: "microservice.dev.local".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let wire = query.encode();
    assert!(wire.len() > 12);

    let parsed = DnsPacket::parse(&wire).unwrap();
    assert_eq!(parsed.id, 0x4321);
    assert_eq!(parsed.questions.len(), 1);
    assert_eq!(parsed.questions[0].name, "microservice.dev.local");
    assert_eq!(parsed.questions[0].qtype, RecordType::A);
}

#[test]
fn test_router_resolution() {
    let mut router = DnsRouter::new(None);
    router.add_rule("*.cluster.lab", Ipv4Addr::new(10, 244, 0, 1), 60);

    let mut query = DnsPacket::new_response(0x9999, true);
    query.is_response = false;
    query.questions.push(DnsQuestion {
        name: "frontend.cluster.lab".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let resp = router.resolve_query(&query).unwrap();
    assert_eq!(resp.id, 0x9999);
    assert_eq!(resp.rcode, 0); // NoError
    assert_eq!(resp.answers.len(), 1);

    if let DnsRecordData::A(ip) = resp.answers[0].rdata {
        assert_eq!(ip, Ipv4Addr::new(10, 244, 0, 1));
    } else {
        panic!("Expected A record in response");
    }
}

#[test]
fn test_router_nxdomain() {
    let router = DnsRouter::new(None);

    let mut query = DnsPacket::new_response(0x1111, true);
    query.is_response = false;
    query.questions.push(DnsQuestion {
        name: "notfound.invalid".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let resp = router.resolve_query(&query).unwrap();
    assert_eq!(resp.rcode, 3); // NXDomain
    assert_eq!(resp.answers.len(), 0);
}

#[test]
fn test_udp_server_loopback_resolution() {
    let bind_addr: SocketAddr = "127.0.0.1:25353".parse().unwrap();
    let mut router = DnsRouter::new(None);
    router.add_rule("*.loopback.test", Ipv4Addr::new(127, 0, 0, 100), 30);

    let server = DnsServer::new(bind_addr, router);

    // Spawn server in thread to handle 1 query
    thread::spawn(move || {
        let _ = server.run(Some(1));
    });

    // Give server a few milliseconds to bind
    thread::sleep(Duration::from_millis(50));

    // Send query from client socket
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

    let mut query = DnsPacket::new_response(0x7777, true);
    query.is_response = false;
    query.questions.push(DnsQuestion {
        name: "api.loopback.test".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    client.send_to(&query.encode(), bind_addr).unwrap();

    let mut buf = [0u8; 512];
    let (amt, _) = client.recv_from(&mut buf).unwrap();

    let resp = DnsPacket::parse(&buf[..amt]).unwrap();
    assert_eq!(resp.id, 0x7777);
    assert_eq!(resp.rcode, 0);
    assert_eq!(resp.answers.len(), 1);

    if let DnsRecordData::A(ip) = resp.answers[0].rdata {
        assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 100));
    } else {
        panic!("Expected A record in response");
    }
}


#[test]
fn test_case_insensitive_domain_resolution() {
    let mut router = DnsRouter::new(None);
    router.add_rule("*.TEST", Ipv4Addr::new(127, 0, 0, 1), 60);

    let mut query = DnsPacket::new_response(0x1234, false);
    query.is_response = false;
    query.questions.push(DnsQuestion {
        name: "MyAwEsOmEaPp.TeSt".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let resp = router.resolve_query(&query).unwrap();
    assert_eq!(resp.rcode, 0);
    assert_eq!(resp.answers.len(), 1);
}

#[test]
fn test_specific_subdomain_rule_priority() {
    let mut router = DnsRouter::new(None);
    // Specific rule added first
    router.add_rule("*.api.test", Ipv4Addr::new(10, 0, 0, 50), 60);
    router.add_rule("*.test", Ipv4Addr::new(127, 0, 0, 1), 60);

    let mut query1 = DnsPacket::new_response(0x111, false);
    query1.is_response = false;
    query1.questions.push(DnsQuestion {
        name: "auth.api.test".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let resp1 = router.resolve_query(&query1).unwrap();
    if let DnsRecordData::A(ip) = resp1.answers[0].rdata {
        assert_eq!(ip, Ipv4Addr::new(10, 0, 0, 50));
    } else {
        panic!("Expected A record");
    }

    let mut query2 = DnsPacket::new_response(0x222, false);
    query2.is_response = false;
    query2.questions.push(DnsQuestion {
        name: "frontend.test".to_string(),
        qtype: RecordType::A,
        qclass: 1,
    });

    let resp2 = router.resolve_query(&query2).unwrap();
    if let DnsRecordData::A(ip) = resp2.answers[0].rdata {
        assert_eq!(ip, Ipv4Addr::new(127, 0, 0, 1));
    } else {
        panic!("Expected A record");
    }
}

#[test]
fn test_empty_questions_error_code() {
    let router = DnsRouter::new(None);
    let mut query = DnsPacket::new_response(0x999, false);
    query.is_response = false;
    // No questions added

    let resp = router.resolve_query(&query).unwrap();
    assert_eq!(resp.rcode, 1); // Format error
}
