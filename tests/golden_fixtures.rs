// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors

//! Deterministic golden-snapshot tests using pure synthetic in-memory SSHv2 transcripts
//! (no network sockets, no external Python, no real host keys).

use ssh_audit_rs::algorithms::db::AlgorithmDb;
use ssh_audit_rs::audit::config::AuditConfig;
use ssh_audit_rs::error::exitcodes;
use ssh_audit_rs::protocol::banner::Banner;
use ssh_audit_rs::protocol::buffer::WriteBuf;
use ssh_audit_rs::protocol::kex::{HostKeyInfo, Ssh2Kex, Ssh2KexParty};
use ssh_audit_rs::report::output_buffer::OutputBuffer;
use ssh_audit_rs::report::text::render_audit_output;

fn make_synthetic_ed25519_blob() -> Vec<u8> {
    let mut w = WriteBuf::new();
    w.write_str("ssh-ed25519").unwrap();
    w.write_string(&[0x11u8; 32]).unwrap();
    w.into_bytes()
}

fn make_tinyssh_kex() -> Ssh2Kex {
    let party = Ssh2KexParty {
        encryption: vec!["chacha20-poly1305@openssh.com".to_owned()],
        mac: vec!["hmac-sha2-256".to_owned()],
        compression: vec!["none".to_owned()],
        languages: vec![String::new()],
    };
    let mut kex = Ssh2Kex::new(
        [0u8; 16],
        vec![
            "sntrup4591761x25519-sha512@tinyssh.org".to_owned(),
            "curve25519-sha256".to_owned(),
            "curve25519-sha256@libssh.org".to_owned(),
        ],
        vec!["ssh-ed25519".to_owned()],
        party.clone(),
        party,
        false,
        0,
    );
    kex.set_host_key(
        "ssh-ed25519",
        HostKeyInfo {
            raw_hostkey_bytes: make_synthetic_ed25519_blob(),
            hostkey_size: 256,
            ca_key_type: String::new(),
            ca_key_size: 0,
        },
    );
    kex
}

#[test]
fn golden_tinyssh_text_snapshot_is_stable() {
    let banner = Banner::parse("SSH-2.0-tinyssh_20190101").unwrap();
    let kex = make_tinyssh_kex();
    let mut db = AlgorithmDb::new_for_audit().unwrap();
    let cfg = AuditConfig {
        host: "example.invalid".to_owned(),
        port: 22,
        colors: false,
        ..AuditConfig::default()
    };
    let mut out = OutputBuffer::new(true);
    out.use_colors = false;

    let code = render_audit_output(
        &mut out,
        &cfg,
        &mut db,
        Some(&banner),
        &[],
        None,
        Some(&kex),
        false,
    );
    assert_eq!(code, exitcodes::WARNING);

    let expected = include_str!("fixtures/tinyssh_synthetic.txt").replace("\r\n", "\n");
    let actual = format!("{}\n", out.take_buffer());
    assert_eq!(actual, expected);
}

#[test]
fn golden_tinyssh_json_schema_and_values() {
    let banner = Banner::parse("SSH-2.0-tinyssh_20190101").unwrap();
    let kex = make_tinyssh_kex();
    let mut db = AlgorithmDb::new_for_audit().unwrap();
    let cfg = AuditConfig {
        host: "example.invalid".to_owned(),
        port: 2222,
        colors: false,
        json: true,
        json_print_indent: true,
        ..AuditConfig::default()
    };
    let mut out = OutputBuffer::new(true);
    out.use_colors = false;
    out.json = true;

    let code = render_audit_output(
        &mut out,
        &cfg,
        &mut db,
        Some(&banner),
        &[],
        None,
        Some(&kex),
        false,
    );
    assert_eq!(code, exitcodes::WARNING);

    let expected_json: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/tinyssh_synthetic.json")).unwrap();
    let actual_text = out.take_buffer();
    let actual_json: serde_json::Value = serde_json::from_str(&actual_text).unwrap();
    assert_eq!(actual_json, expected_json);
    assert!(actual_text.contains("\n    \"cves\": []"));
}

#[test]
fn golden_build_struct_many_host_keys_regression() {
    // Mirrors upstream test_build_struct.py::test_prevent_runtime_error_regression
    let party = Ssh2KexParty {
        encryption: Vec::new(),
        mac: Vec::new(),
        compression: vec!["none".to_owned()],
        languages: Vec::new(),
    };
    let mut kex = Ssh2Kex::new(
        [1u8; 16],
        Vec::new(),
        Vec::new(),
        party.clone(),
        party,
        false,
        0,
    );
    for name in [
        "ssh-rsa", "ssh-rsa1", "ssh-rsa2", "ssh-rsa3", "ssh-rsa4", "ssh-rsa5", "ssh-rsa6",
        "ssh-rsa7", "ssh-rsa8",
    ] {
        kex.set_host_key(
            name,
            HostKeyInfo {
                raw_hostkey_bytes: b"\x00\x00\x00\x07ssh-rsa\x00\x00\x00".to_vec(),
                hostkey_size: 1024,
                ca_key_type: String::new(),
                ca_key_size: 0,
            },
        );
    }
    let db = AlgorithmDb::master().unwrap();
    let report =
        ssh_audit_rs::report::json::build_audit_json(&ssh_audit_rs::report::json::AuditJsonInput {
            target_host_and_port: "localhost:22",
            db,
            banner: None,
            kex: Some(&kex),
            client_host: None,
            software: None,
            suppress_list: &[],
            additional_notes: &[],
        });
    assert_eq!(report.fingerprints.as_ref().unwrap().len(), 18);
}

#[test]
fn golden_ipv6_loopback_target_formatting_and_gss_json() {
    let banner = Banner::parse("SSH-2.0-OpenSSH_7.3").unwrap();
    let party = Ssh2KexParty {
        encryption: vec!["aes256-gcm@openssh.com".to_owned()],
        mac: vec!["hmac-sha2-512-etm@openssh.com".to_owned()],
        compression: vec!["none".to_owned()],
        languages: vec![String::new()],
    };
    let kex = Ssh2Kex::new(
        [0u8; 16],
        vec!["gss-gex-sha1-dZuIebMjgUqaxvbF7hDbAw==".to_owned()],
        vec!["ssh-ed25519".to_owned()],
        party.clone(),
        party,
        false,
        0,
    );
    let mut db = AlgorithmDb::new_for_audit().unwrap();
    let cfg = AuditConfig {
        host: "::1".to_owned(),
        port: 2222,
        colors: false,
        json: true,
        ..AuditConfig::default()
    };
    let mut out = OutputBuffer::new(true);
    let code = render_audit_output(
        &mut out,
        &cfg,
        &mut db,
        Some(&banner),
        &[],
        None,
        Some(&kex),
        true,
    );
    assert_eq!(code, exitcodes::FAILURE);
    let v: serde_json::Value = serde_json::from_str(&out.take_buffer()).unwrap();
    let fail_notes = v["kex"][0]["notes"]["fail"].as_array().unwrap();
    assert!(
        fail_notes
            .iter()
            .any(|n| n.as_str().unwrap().contains("SHA-1"))
    );
}
