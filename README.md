# localorbit 🛰️🌍

> **Zero-Config Local Wildcard DNS & Lab Resolver for NetDevOps & Microservices.**  
> *Bridging Computer & Network Engineering (TKJ) and Software Engineering (RPL).*

[![Crates.io](https://img.shields.io/badge/crates.io-v0.1.0-orange?style=flat-square)](https://crates.io)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg?style=flat-square)](LICENSE)
[![Built with Rust](https://img.shields.io/badge/Built%20with-Rust%201.99-black?style=flat-square&logo=rust)](https://www.rust-lang.org)
[![Tests](https://img.shields.io/badge/Tests-8%2F8%20Passed-brightgreen?style=flat-square)]()

---

## 🌟 Overview

`localorbit` is a blazingly fast, zero-configuration local DNS server and laboratory name resolver built with pure Rust. It was designed to solve one of the most frustrating pain points in modern web development and local networking: **managing `/etc/hosts` and local test domains.**

With `localorbit`, you can route entire wildcard top-level domains like `*.test`, `*.local`, `*.lab`, or `*.k8s.smk` to your localhost or internal lab IP addresses with microsecond resolution latencies.

```
    __                      __ ____       __    _ __ 
   / /   ____  _________ _ / // __ \_____/ /_  (_) /_
  / /   / __ \/ ___/ __ `// // / / / ___/ __ \/ / __/
 / /___/ /_/ / /__/ /_/ // // /_/ / /  / /_/ / / /_  
/_____/\____/\___/\__,_//_/ \____/_/  /_.___/_/\__/  
  Zero-Config Local Wildcard DNS & Lab Resolver
```

---

## ✨ Features

- **Wildcard & Exact Subdomain Resolution**: Automatically route `*.test`, `*.local`, `*.api.dev` to target IP addresses without wildcard limitations.
- **Microsecond Latency Stream**: Terminal query inspection dashboard logs every incoming DNS packet in real-time with timestamp, client IP, record type, domain, and resolution latency.
- **Recursive Upstream Forwarding**: Forward unknown external internet requests (e.g. `google.com`) to public resolvers like Cloudflare (`1.1.1.1`) or Google (`8.8.8.8`) seamlessly.
- **Pure RFC 1035 Implementation**: Custom binary DNS encoder/decoder supporting A, AAAA, CNAME, and TXT records with zero external runtime dependencies.
- **Direct CLI Evaluator**: Test domain resolution rules directly in your terminal without having to bind a listening port.

---

## 🚀 Installation & Usage

### 1. Build from Source
```bash
git clone https://github.com/raihan748/localorbit.git
cd localorbit
cargo build --release
```

### 2. Start the Local DNS Server
Run with default local rules (`*.test` and `*.local` pointing to `127.0.0.1` on port 5353):
```bash
localorbit serve --bind 127.0.0.1:5353
```

Or configure custom wildcard rules with upstream fallback:
```bash
localorbit serve \
  --bind 0.0.0.0:53 \
  --rule "*.test=127.0.0.1" \
  --rule "*.api.local=10.0.0.50" \
  --rule "*.smk.lab=192.168.10.1" \
  --upstream 1.1.1.1:53
```

**Real-time Query Stream:**
```
================================================================================
  LOCALORBIT DNS RESOLVER RUNNING ON 127.0.0.1:5353
  Configured Rules : 3 local wildcard/exact rules
  Upstream DNS     : 1.1.1.1:53
================================================================================
Timestamp    Client IP          Type     Domain                   Resolved IP      Latency   
------------------------------------------------------------------------------------------
09:55:00 UTC 127.0.0.1          A        auth.api.test            127.0.0.1        14.20µs   
09:55:01 UTC 127.0.0.1          A        gateway.smk.lab          192.168.10.1     18.50µs   
09:55:02 UTC 127.0.0.1          A        google.com               142.250.190.46   22.40ms   
```

### 3. Direct Domain Evaluation
Quickly test what IP a domain resolves to according to your rules:
```bash
localorbit resolve auth.api.test --rule "*.test=127.0.0.1"
```
**Output:**
```
=========================================================
  LOCALORBIT RESOLUTION: auth.api.test
=========================================================

  Status  : NOERROR (Resolved)
  Type    : A (IPv4)
  Target  : 127.0.0.1
  TTL     : 60 seconds
```

---

## 🧪 Testing

Run unit and integration tests:
```bash
cargo test
```

---

## 📄 License

Licensed under the [MIT License](LICENSE).
Created with pride by [Raihan](https://github.com/raihan748) (SMK Telkom Makassar).
