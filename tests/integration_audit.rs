// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors

//! Integration, golden, error-handling, SOCKS5, client-audit, and multi-target tests
//! running strictly against synthetic local loopback mock endpoints.

use std::net::SocketAddr;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use num_bigint::BigUint;
use ssh_audit_rs::audit::config::AuditConfig;
use ssh_audit_rs::audit::multi::audit_targets;
use ssh_audit_rs::audit::runner::audit_session;
use ssh_audit_rs::error::exitcodes;
use ssh_audit_rs::protocol::buffer::{ReadBuf, WriteBuf};
use ssh_audit_rs::protocol::kex::{Ssh2Kex, Ssh2KexParty};
use ssh_audit_rs::protocol::msg;
use ssh_audit_rs::protocol::packet::{decode_packet_slice, encode_packet};
use ssh_audit_rs::report::output_buffer::OutputBuffer;
use ssh_audit_rs::transport::stream::SshSession;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_ssh-audit")
}

/// Builds a deterministic synthetic SSH public key blob (NOT a real/private key).
fn synthetic_rsa_pub_blob(bits: usize) -> Vec<u8> {
    let mut w = WriteBuf::new();
    w.write_str("ssh-rsa").unwrap();
    w.write_string(&[0x01, 0x00, 0x01]).unwrap();
    let n_bytes = bits / 8;
    let mut modulus = Vec::with_capacity(n_bytes + 1);
    modulus.push(0x00); // RFC 4251 leading sign byte
    modulus.push(0x81);
    modulus.resize(n_bytes + 1, 0x5a);
    w.write_string(&modulus).unwrap();
    w.into_bytes()
}

fn synthetic_ed25519_pub_blob() -> Vec<u8> {
    let mut w = WriteBuf::new();
    w.write_str("ssh-ed25519").unwrap();
    w.write_string(&[0x42u8; 32]).unwrap();
    w.into_bytes()
}

fn synthetic_ecdsa_p256_pub_blob() -> Vec<u8> {
    let mut w = WriteBuf::new();
    w.write_str("ecdsa-sha2-nistp256").unwrap();
    w.write_str("nistp256").unwrap();
    let mut q = vec![0x04];
    q.resize(65, 0x33);
    w.write_string(&q).unwrap();
    w.into_bytes()
}

fn synthetic_rsa_cert_blob(host_bits: usize, ca_type: &str, ca_bits: usize) -> Vec<u8> {
    let mut ca = WriteBuf::new();
    if ca_type == "ssh-ed25519" {
        ca.write_str("ssh-ed25519").unwrap();
        ca.write_string(&[0x24u8; 32]).unwrap();
    } else if ca_type == "ecdsa-sha2-nistp256" {
        ca.write_str("ecdsa-sha2-nistp256").unwrap();
        ca.write_str("nistp256").unwrap();
        let mut q = vec![0x04];
        q.resize(65, 0x77);
        ca.write_string(&q).unwrap();
    } else {
        ca.write_str("ssh-rsa").unwrap();
        ca.write_string(&[0x01, 0x00, 0x01]).unwrap();
        let mut m = vec![0x00, 0x91];
        m.resize(ca_bits / 8 + 1, 0x22);
        ca.write_string(&m).unwrap();
    }

    let mut cert = WriteBuf::new();
    cert.write_str("ssh-rsa-cert-v01@openssh.com").unwrap();
    cert.write_string(&[0x11u8; 32]).unwrap(); // nonce
    cert.write_string(&[0x01, 0x00, 0x01]).unwrap(); // e
    let mut n = vec![0x00, 0xa1];
    n.resize(host_bits / 8 + 1, 0x44);
    cert.write_string(&n).unwrap();
    cert.write_bytes(&42u64.to_be_bytes());
    cert.write_u32(2); // SSH2_CERT_TYPE_HOST
    cert.write_str("synthetic-host-cert").unwrap();
    cert.write_str("").unwrap();
    cert.write_bytes(&0u64.to_be_bytes());
    cert.write_bytes(&u64::MAX.to_be_bytes());
    cert.write_string(&[]).unwrap();
    cert.write_string(&[]).unwrap();
    cert.write_string(&[]).unwrap();
    cert.write_string(ca.as_slice()).unwrap();
    cert.write_string(&[0x99u8; 16]).unwrap();
    cert.into_bytes()
}

/// Builds a synthetic DH modulus `p` of exact `bits` length (`2^(bits-1) + 1`).
fn synthetic_dh_prime(bits: u32) -> BigUint {
    (BigUint::from(1u8) << (bits - 1)) | BigUint::from(1u8)
}

#[derive(Clone)]
struct MockServerProfile {
    pre_banner: Vec<String>,
    banner: String,
    kex_algs: Vec<String>,
    key_algs: Vec<String>,
    c2s_enc: Vec<String>,
    s2c_enc: Vec<String>,
    c2s_mac: Vec<String>,
    s2c_mac: Vec<String>,
    compression: Vec<String>,
    rsa_bits: usize,
    cert_ca_type: Option<(String, usize)>,
    /// Available DH GEX modulus bit sizes; if OpenSSH fallback behavior is desired, returns 2048 for 2048:2048:2048.
    gex_moduli: Vec<u32>,
    send_debug_before_reply: usize,
}

impl MockServerProfile {
    fn kexinit_packet(&self) -> Vec<u8> {
        let cli = Ssh2KexParty {
            encryption: self.c2s_enc.clone(),
            mac: self.c2s_mac.clone(),
            compression: self.compression.clone(),
            languages: vec![String::new()],
        };
        let srv = Ssh2KexParty {
            encryption: self.s2c_enc.clone(),
            mac: self.s2c_mac.clone(),
            compression: self.compression.clone(),
            languages: vec![String::new()],
        };
        let kex = Ssh2Kex::new(
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
            self.kex_algs.clone(),
            self.key_algs.clone(),
            cli,
            srv,
            false,
            0,
        );
        let mut w = WriteBuf::new();
        w.write_u8(msg::MSG_KEXINIT);
        kex.write(&mut w).unwrap();
        encode_packet(w.as_slice()).unwrap()
    }

    fn hostkey_blob(&self, requested: &str) -> Vec<u8> {
        match requested {
            "ssh-ed25519" => synthetic_ed25519_pub_blob(),
            "ecdsa-sha2-nistp256" => synthetic_ecdsa_p256_pub_blob(),
            "ssh-rsa-cert-v01@openssh.com"
            | "rsa-sha2-256-cert-v01@openssh.com"
            | "rsa-sha2-512-cert-v01@openssh.com" => {
                let (ca_t, ca_b) = self
                    .cert_ca_type
                    .clone()
                    .unwrap_or_else(|| ("ssh-ed25519".to_owned(), 256));
                synthetic_rsa_cert_blob(self.rsa_bits, &ca_t, ca_b)
            }
            _ => synthetic_rsa_pub_blob(self.rsa_bits),
        }
    }

    fn choose_gex(&self, min_b: u32, pref_b: u32, max_b: u32) -> Option<u32> {
        let mut candidates: Vec<u32> = self
            .gex_moduli
            .iter()
            .copied()
            .filter(|&m| m >= min_b && m <= max_b)
            .collect();
        if candidates.is_empty() {
            return None;
        }
        candidates.sort_by_key(|&m| (m.abs_diff(pref_b), std::cmp::Reverse(m)));
        candidates.first().copied()
    }
}

async fn read_one_ssh_packet(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Option<(u8, Vec<u8>)> {
    let mut chunk = [0u8; 4096];
    loop {
        if let Ok((ty, body, consumed)) = decode_packet_slice(buf) {
            let owned = body.to_vec();
            buf.drain(..consumed);
            return Some((ty, owned));
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn spawn_mock_ssh_server(profile: MockServerProfile) -> (SocketAddr, watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let profile = Arc::new(profile);

    tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                res = listener.accept() => match res {
                    Ok(v) => v,
                    Err(_) => break,
                },
                _ = stop_rx.changed() => break,
            };
            let (mut sock, _) = accepted;
            let prof = Arc::clone(&profile);
            tokio::spawn(async move {
                let mut rbuf = Vec::new();
                // Send pre-banner header lines and SSH identification banner.
                for hdr in &prof.pre_banner {
                    let _ = sock.write_all(format!("{hdr}\r\n").as_bytes()).await;
                }
                let _ = sock
                    .write_all(format!("{}\r\n", prof.banner).as_bytes())
                    .await;
                let _ = sock.flush().await;

                // Read client banner line.
                let mut tmp = [0u8; 1024];
                loop {
                    if let Some(pos) = rbuf.iter().position(|&b| b == b'\n') {
                        rbuf.drain(..=pos);
                        break;
                    }
                    match sock.read(&mut tmp).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => rbuf.extend_from_slice(&tmp[..n]),
                    }
                }

                // Send server KEXINIT.
                if sock.write_all(&prof.kexinit_packet()).await.is_err() {
                    return;
                }
                let _ = sock.flush().await;

                // Read client KEXINIT.
                let Some((msg::MSG_KEXINIT, c_kex_bytes)) =
                    read_one_ssh_packet(&mut sock, &mut rbuf).await
                else {
                    return;
                };
                let Ok(c_kex) = Ssh2Kex::parse(&c_kex_bytes) else {
                    return;
                };
                let chosen_hk = c_kex
                    .key_algorithms
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "ssh-rsa".to_owned());

                // Read optional follow-up KEX message (KEXDH_INIT or GEX_REQUEST).
                let Some((next_ty, next_body)) = read_one_ssh_packet(&mut sock, &mut rbuf).await
                else {
                    return;
                };

                if next_ty == msg::MSG_KEXDH_GEX_REQUEST {
                    let mut r = ReadBuf::new(&next_body);
                    let (Ok(min_b), Ok(pref_b), Ok(max_b)) =
                        (r.read_u32(), r.read_u32(), r.read_u32())
                    else {
                        return;
                    };
                    let Some(chosen_bits) = prof.choose_gex(min_b, pref_b, max_b) else {
                        return;
                    };
                    let p = synthetic_dh_prime(chosen_bits);
                    let g = BigUint::from(2u8);
                    let mut gw = WriteBuf::new();
                    gw.write_u8(msg::MSG_KEXDH_GEX_GROUP);
                    gw.write_mpint_unsigned(&p).unwrap();
                    gw.write_mpint_unsigned(&g).unwrap();
                    if sock
                        .write_all(&encode_packet(gw.as_slice()).unwrap())
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let _ = sock.flush().await;

                    if let Some((msg::MSG_KEXDH_GEX_INIT, _)) =
                        read_one_ssh_packet(&mut sock, &mut rbuf).await
                    {
                        for _ in 0..prof.send_debug_before_reply {
                            let dbg = encode_packet(&[msg::MSG_DEBUG, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                                .unwrap();
                            let _ = sock.write_all(&dbg).await;
                        }
                        let mut rw = WriteBuf::new();
                        rw.write_u8(msg::MSG_KEXDH_GEX_REPLY);
                        rw.write_string(&prof.hostkey_blob(&chosen_hk)).unwrap();
                        rw.write_string(&[0x05]).unwrap();
                        rw.write_string(&[0x06]).unwrap();
                        let _ = sock.write_all(&encode_packet(rw.as_slice()).unwrap()).await;
                        let _ = sock.flush().await;
                    }
                } else if next_ty == msg::MSG_KEXDH_INIT {
                    for _ in 0..prof.send_debug_before_reply {
                        let dbg = encode_packet(&[msg::MSG_DEBUG, 0]).unwrap();
                        let _ = sock.write_all(&dbg).await;
                    }
                    let mut rw = WriteBuf::new();
                    rw.write_u8(msg::MSG_KEXDH_REPLY);
                    rw.write_string(&prof.hostkey_blob(&chosen_hk)).unwrap();
                    rw.write_string(&[0x05; 32]).unwrap();
                    rw.write_string(&[0x06; 32]).unwrap();
                    let _ = sock.write_all(&encode_packet(rw.as_slice()).unwrap()).await;
                    let _ = sock.flush().await;
                }
            });
        }
    });

    (addr, stop_tx)
}

fn pq_clean_profile() -> MockServerProfile {
    MockServerProfile {
        pre_banner: Vec::new(),
        banner: "SSH-2.0-OpenSSH_10.3".to_owned(),
        kex_algs: vec![
            "mlkem768x25519-sha256".to_owned(),
            "sntrup761x25519-sha512".to_owned(),
            "sntrup761x25519-sha512@openssh.com".to_owned(),
            "ext-info-s".to_owned(),
            "kex-strict-s-v00@openssh.com".to_owned(),
        ],
        key_algs: vec!["ssh-ed25519".to_owned()],
        c2s_enc: vec![
            "chacha20-poly1305@openssh.com".to_owned(),
            "aes256-gcm@openssh.com".to_owned(),
            "aes256-ctr".to_owned(),
        ],
        s2c_enc: vec![
            "chacha20-poly1305@openssh.com".to_owned(),
            "aes256-gcm@openssh.com".to_owned(),
            "aes256-ctr".to_owned(),
        ],
        c2s_mac: vec![
            "hmac-sha2-512-etm@openssh.com".to_owned(),
            "hmac-sha2-256-etm@openssh.com".to_owned(),
            "umac-128-etm@openssh.com".to_owned(),
        ],
        s2c_mac: vec![
            "hmac-sha2-512-etm@openssh.com".to_owned(),
            "hmac-sha2-256-etm@openssh.com".to_owned(),
            "umac-128-etm@openssh.com".to_owned(),
        ],
        compression: vec!["none".to_owned()],
        rsa_bits: 4096,
        cert_ca_type: None,
        gex_moduli: Vec::new(),
        send_debug_before_reply: 0,
    }
}

fn legacy_openssh_8_profile() -> MockServerProfile {
    MockServerProfile {
        pre_banner: vec!["Authorized access only.".to_owned()],
        banner: "SSH-2.0-OpenSSH_8.0".to_owned(),
        kex_algs: vec![
            "curve25519-sha256".to_owned(),
            "diffie-hellman-group-exchange-sha256".to_owned(),
            "diffie-hellman-group14-sha1".to_owned(),
            "ecdh-sha2-nistp256".to_owned(),
        ],
        key_algs: vec![
            "rsa-sha2-512".to_owned(),
            "rsa-sha2-256".to_owned(),
            "ssh-rsa".to_owned(),
            "ssh-ed25519".to_owned(),
            "ecdsa-sha2-nistp256".to_owned(),
            "ssh-rsa-cert-v01@openssh.com".to_owned(),
        ],
        c2s_enc: vec![
            "chacha20-poly1305@openssh.com".to_owned(),
            "aes256-gcm@openssh.com".to_owned(),
            "aes128-cbc".to_owned(),
        ],
        s2c_enc: vec![
            "chacha20-poly1305@openssh.com".to_owned(),
            "aes256-gcm@openssh.com".to_owned(),
            "aes128-cbc".to_owned(),
        ],
        c2s_mac: vec![
            "hmac-sha2-256-etm@openssh.com".to_owned(),
            "hmac-sha1".to_owned(),
        ],
        s2c_mac: vec![
            "hmac-sha2-256-etm@openssh.com".to_owned(),
            "hmac-sha1".to_owned(),
        ],
        compression: vec!["none".to_owned(), "zlib@openssh.com".to_owned()],
        rsa_bits: 3072,
        cert_ca_type: Some(("ecdsa-sha2-nistp256".to_owned(), 256)),
        gex_moduli: vec![2048, 4096],
        send_debug_before_reply: 2,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_audit_clean_pq_server_returns_good_and_strict_kex_note() {
    let (addr, stop) = spawn_mock_ssh_server(pq_clean_profile()).await;

    let out = Command::new(bin_path())
        .args(["-n", "-jj", &format!("127.0.0.1:{}", addr.port())])
        .output()
        .unwrap();
    let _ = stop.send(true);

    assert_eq!(out.status.code(), Some(exitcodes::GOOD));
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("\n    \"banner\": {"));
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(v["banner"]["raw"], "SSH-2.0-OpenSSH_10.3");
    assert_eq!(v["target"], format!("127.0.0.1:{}", addr.port()));
    assert_eq!(v["cves"], serde_json::json!([]));
    let notes = v["additional_notes"].as_array().unwrap();
    assert_eq!(notes.len(), 1);
    assert!(notes[0].as_str().unwrap().contains("CVE-2023-48795"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_audit_openssh_8_hostkeys_certs_gex_fallback_and_terrapin() {
    let (addr, stop) = spawn_mock_ssh_server(legacy_openssh_8_profile()).await;

    let out = Command::new(bin_path())
        .args(["-n", "-jj", &format!("127.0.0.1:{}", addr.port())])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(exitcodes::FAILURE));

    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    // OpenSSH <= 9.9 GEX fallback second pass should update 2048 -> 4096!
    let gex_entry = v["kex"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["algorithm"] == "diffie-hellman-group-exchange-sha256")
        .unwrap();
    assert_eq!(gex_entry["keysize"], 4096);
    assert!(
        gex_entry["notes"]["info"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().contains("GEX fallback mechanism"))
    );

    // Host key certificate CA check
    let cert_entry = v["key"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["algorithm"] == "ssh-rsa-cert-v01@openssh.com")
        .unwrap();
    assert_eq!(cert_entry["keysize"], 3072);
    assert_eq!(cert_entry["ca_algorithm"], "ecdsa-sha2-nistp256");
    assert_eq!(cert_entry["casize"], 256);

    // Terrapin warnings without strict KEX marker
    let chacha = v["enc"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["algorithm"] == "chacha20-poly1305@openssh.com")
        .unwrap();
    assert!(
        chacha["notes"]["warn"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s.as_str().unwrap().contains("Terrapin"))
    );

    // Granular --gex-test
    let gex_out = Command::new(bin_path())
        .args([
            "-n",
            "-j",
            "--gex-test=1024,2048,4096",
            &format!("127.0.0.1:{}", addr.port()),
        ])
        .output()
        .unwrap();
    let _ = stop.send(true);
    assert_eq!(gex_out.status.code(), Some(exitcodes::GOOD));
    let gv: serde_json::Value = serde_json::from_slice(&gex_out.stdout).unwrap();
    assert_eq!(
        gv["dh-gex-modulus-size"]["diffie-hellman-group-exchange-sha256"],
        serde_json::json!([2048, 4096])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn make_policy_and_verify_roundtrip_plus_existing_file_error() {
    let (addr, stop) = spawn_mock_ssh_server(pq_clean_profile()).await;
    let tmp = TempDir::new().unwrap();
    let pol_path = tmp.path().join("custom.txt");
    let pol_str = pol_path.to_str().unwrap();

    // Generate policy
    let make_out = Command::new(bin_path())
        .args(["-M", pol_str, &format!("127.0.0.1:{}", addr.port())])
        .output()
        .unwrap();
    assert_eq!(make_out.status.code(), Some(exitcodes::GOOD));
    assert!(String::from_utf8_lossy(&make_out.stdout).contains("Wrote policy to"));

    // Attempting to overwrite must fail gracefully without destroying file
    let dup_out = Command::new(bin_path())
        .args(["-M", pol_str, &format!("127.0.0.1:{}", addr.port())])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&dup_out.stdout).contains("file already exists"));

    // Evaluate against generated policy -> pass
    let eval_out = Command::new(bin_path())
        .args([
            "-n",
            "-j",
            "-P",
            pol_str,
            &format!("127.0.0.1:{}", addr.port()),
        ])
        .output()
        .unwrap();
    assert_eq!(eval_out.status.code(), Some(exitcodes::GOOD));
    let ev: serde_json::Value = serde_json::from_slice(&eval_out.stdout).unwrap();
    assert_eq!(ev["passed"], true);
    assert_eq!(ev["port"], addr.port());

    // Evaluate against mismatched built-in policy -> fail (exit code 3)
    let bad_out = Command::new(bin_path())
        .args([
            "-n",
            "-j",
            "-P",
            "Hardened Debian 12 (version 1)",
            &format!("127.0.0.1:{}", addr.port()),
        ])
        .output()
        .unwrap();
    let _ = stop.send(true);
    assert_eq!(bad_out.status.code(), Some(exitcodes::FAILURE));
    let bv: serde_json::Value = serde_json::from_slice(&bad_out.stdout).unwrap();
    assert_eq!(bv["passed"], false);
    assert_eq!(bv["warnings"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn socks5_proxy_audit_succeeds_over_loopback() {
    let (ssh_addr, stop_ssh) = spawn_mock_ssh_server(pq_clean_profile()).await;

    // Minimal local loopback RFC 1928 no-auth SOCKS5 proxy forwarding to ssh_addr.
    let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = proxy_listener.local_addr().unwrap();
    let (stop_proxy, mut stop_rx) = watch::channel(false);

    tokio::spawn(async move {
        loop {
            let (mut client, _) = tokio::select! {
                r = proxy_listener.accept() => match r { Ok(v) => v, Err(_) => break },
                _ = stop_rx.changed() => break,
            };
            tokio::spawn(async move {
                let mut greet = [0u8; 3];
                if client.read_exact(&mut greet).await.is_err() || greet[0] != 5 {
                    return;
                }
                let _ = client.write_all(&[5, 0]).await;
                let mut req_hdr = [0u8; 4];
                if client.read_exact(&mut req_hdr).await.is_err() || req_hdr[1] != 1 {
                    return;
                }
                let target_host = match req_hdr[3] {
                    1 => {
                        let mut ip = [0u8; 4];
                        if client.read_exact(&mut ip).await.is_err() {
                            return;
                        }
                        std::net::Ipv4Addr::from(ip).to_string()
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        if client.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut d = vec![0u8; usize::from(l[0])];
                        if client.read_exact(&mut d).await.is_err() {
                            return;
                        }
                        String::from_utf8_lossy(&d).into_owned()
                    }
                    _ => return,
                };
                let mut port_b = [0u8; 2];
                if client.read_exact(&mut port_b).await.is_err() {
                    return;
                }
                let port = u16::from_be_bytes(port_b);
                let Ok(mut upstream) = TcpStream::connect((target_host.as_str(), port)).await
                else {
                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                let _ = client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });

    let out = Command::new(bin_path())
        .args([
            "-n",
            "-j",
            "--socks5",
            &format!("127.0.0.1:{}", proxy_addr.port()),
            &format!("127.0.0.1:{}", ssh_addr.port()),
        ])
        .output()
        .unwrap();
    let _ = stop_proxy.send(true);
    let _ = stop_ssh.send(true);

    assert_eq!(out.status.code(), Some(exitcodes::GOOD));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["banner"]["raw"], "SSH-2.0-OpenSSH_10.3");
}

#[tokio::test]
async fn client_audit_captures_mock_ssh_client_proposal() {
    // Pick an ephemeral free port, drop listener, and immediately launch `ssh-audit -c -p <port>`.
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let child = Command::new(bin_path())
        .args(["-c", "-p", &port.to_string(), "-t", "5", "-n", "-j"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();

    // Retry briefly until listener binds.
    let mut sock = None;
    for _ in 0..40 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", port)).await {
            sock = Some(s);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut sock = sock.expect("client audit listener did not start in time");
    let prof = pq_clean_profile();
    let mut cli_kex = prof.clone();
    cli_kex.banner = "SSH-2.0-PuTTY_Release_0.81".to_owned();
    cli_kex.kex_algs = vec![
        "mlkem768x25519-sha256".to_owned(),
        "kex-strict-c-v00@openssh.com".to_owned(),
    ];
    sock.write_all(format!("{}\r\n", cli_kex.banner).as_bytes())
        .await
        .unwrap();
    sock.write_all(&cli_kex.kexinit_packet()).await.unwrap();
    sock.flush().await.unwrap();

    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(exitcodes::GOOD));
    let v: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(v["banner"]["raw"], "SSH-2.0-PuTTY_Release_0.81");
    assert!(v["client_ip"].as_str().is_some());
    assert!(v.get("target").is_none());
}

#[tokio::test]
async fn multi_target_and_cancellation_work() {
    let (addr_good, stop1) = spawn_mock_ssh_server(pq_clean_profile()).await;
    let (addr_fail, stop2) = spawn_mock_ssh_server(legacy_openssh_8_profile()).await;

    let mut cfg = AuditConfig {
        json: true,
        colors: false,
        threads: 2,
        target_list: vec![
            format!("127.0.0.1:{}", addr_good.port()),
            format!("127.0.0.1:{}", addr_fail.port()),
        ],
        ..AuditConfig::default()
    };
    let (_tx, rx) = watch::channel(false);
    let (code, text) = audit_targets(&cfg, rx).await;
    assert_eq!(code, exitcodes::FAILURE);
    let arr: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(arr.as_array().unwrap().len(), 2);

    // Pre-cancelled run completes immediately with CONNECTION_ERROR.
    cfg.json = false;
    let (tx_cancel, rx_cancel) = watch::channel(true);
    let _ = tx_cancel;
    let (ccode, ctext) = audit_targets(&cfg, rx_cancel).await;
    assert_eq!(ccode, exitcodes::CONNECTION_ERROR);
    assert!(ctext.contains("cancelled"));

    let _ = stop1.send(true);
    let _ = stop2.send(true);
}

#[tokio::test]
async fn duplex_error_cases_match_upstream_without_panics() {
    // 1. Plaintext "Protocol major versions differ." after SSH-1.3 banner
    let (client, mut server) = tokio::io::duplex(1024);
    server
        .write_all(b"SSH-1.3-ssh-audit-test\r\nProtocol major versions differ.\n")
        .await
        .unwrap();
    drop(server);

    let cfg = AuditConfig {
        host: "localhost".to_owned(),
        colors: false,
        batch: true,
        ..AuditConfig::default()
    };
    let mut out = OutputBuffer::new(true);
    let (_tx, mut rx) = watch::channel(false);
    let code = audit_session(
        &mut out,
        &cfg,
        SshSession::from_stream(Box::new(client), Duration::from_secs(2)),
        None,
        false,
        false,
        &mut rx,
    )
    .await;
    assert_eq!(code, exitcodes::CONNECTION_ERROR);
    let rendered = out.take_buffer();
    assert!(rendered.contains("SSH v1 enabled"));
    assert!(rendered.contains("major versions differ"));

    // 2. Non-UTF8 trailing bytes after banner
    let (client, mut server) = tokio::io::duplex(1024);
    server
        .write_all(b"SSH-2.0-ssh-audit-test\r\n\x81\xff\n")
        .await
        .unwrap();
    drop(server);
    let mut out = OutputBuffer::new(true);
    let code = audit_session(
        &mut out,
        &cfg,
        SshSession::from_stream(Box::new(client), Duration::from_secs(2)),
        None,
        false,
        false,
        &mut rx,
    )
    .await;
    assert_eq!(code, exitcodes::CONNECTION_ERROR);
    assert!(out.take_buffer().contains("\\x81\\xff"));

    // 3. Binary oversized packet length (0x7f000000) rejected without huge allocation
    let (client, mut server) = tokio::io::duplex(1024);
    server
        .write_all(b"SSH-2.0-ssh-audit-test\r\n\x7f\x00\x00\x00\x04")
        .await
        .unwrap();
    drop(server);
    let mut out = OutputBuffer::new(true);
    let code = audit_session(
        &mut out,
        &cfg,
        SshSession::from_stream(Box::new(client), Duration::from_secs(2)),
        None,
        false,
        false,
        &mut rx,
    )
    .await;
    assert_eq!(code, exitcodes::CONNECTION_ERROR);
    assert!(out.take_buffer().contains("exceeds maximum allowed"));

    // 4. Non-ASCII banner warning
    let (client, mut server) = tokio::io::duplex(1024);
    server
        .write_all(b"SSH-2.0-ssh-audit-test\xc3\xbc\r\n")
        .await
        .unwrap();
    drop(server);
    let mut out = OutputBuffer::new(true);
    let _ = audit_session(
        &mut out,
        &cfg,
        SshSession::from_stream(Box::new(client), Duration::from_secs(2)),
        None,
        false,
        false,
        &mut rx,
    )
    .await;
    let rendered = out.take_buffer();
    assert!(rendered.contains("SSH-2.0-ssh-audit-test?"));
    assert!(rendered.contains("non-printable ASCII"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asymmetric_c2s_cipher_adds_note_and_raises_severity() {
    let mut prof = pq_clean_profile();
    prof.c2s_enc.push("arcfour".to_owned());
    let (addr, stop) = spawn_mock_ssh_server(prof).await;

    let out = Command::new(bin_path())
        .args(["-n", "-j", &format!("127.0.0.1:{}", addr.port())])
        .output()
        .unwrap();
    let _ = stop.send(true);

    assert_eq!(out.status.code(), Some(exitcodes::FAILURE));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(v["additional_notes"].as_array().unwrap().iter().any(|n| {
        n.as_str()
            .unwrap()
            .contains("Asymmetric directional algorithms")
    }));
}

#[test]
fn offline_cli_commands_and_unsupported_flags() {
    // --dheat must fail with non-zero code and stderr message
    let dheat = Command::new(bin_path())
        .args(["--dheat=10", "127.0.0.1"])
        .output()
        .unwrap();
    assert!(!dheat.status.success());
    assert!(String::from_utf8_lossy(&dheat.stderr).contains("intentionally unsupported"));

    // --conn-rate-test must fail with non-zero code and stderr message
    let crt = Command::new(bin_path())
        .args(["--conn-rate-test=4", "127.0.0.1"])
        .output()
        .unwrap();
    assert!(!crt.status.success());
    assert!(String::from_utf8_lossy(&crt.stderr).contains("intentionally unsupported"));

    // -L, --list-hardening-guides, --get-hardening-guide, --lookup, -m
    let lp = Command::new(bin_path())
        .args(["-L", "-n"])
        .output()
        .unwrap();
    assert_eq!(lp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&lp.stdout).contains("Hardened OpenSSH Server v10.4"));

    let lhg = Command::new(bin_path())
        .args(["--list-hardening-guides", "-n"])
        .output()
        .unwrap();
    assert_eq!(lhg.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&lhg.stdout).contains("Ubuntu 24.04 Server"));

    let ghg = Command::new(bin_path())
        .args(["--get-hardening-guide", "Debian 13 Server", "-n"])
        .output()
        .unwrap();
    assert_eq!(ghg.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&ghg.stdout).contains("Hardening guide for Debian 13 Server"));

    let lkp = Command::new(bin_path())
        .args(["--lookup=mlkem768x25519-sha256", "-n"])
        .output()
        .unwrap();
    assert_eq!(lkp.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&lkp.stdout).contains("post-quantum"));

    let man = Command::new(bin_path())
        .args(["-m"])
        .env("NO_COLOR", "1")
        .output()
        .unwrap();
    assert_eq!(man.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&man.stdout).contains("SSH-AUDIT(1)"));
}
