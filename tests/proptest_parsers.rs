// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors

//! Property-based / fuzz-style tests ensuring untrusted wire and text inputs never panic.

use proptest::prelude::*;
use ssh_audit_rs::audit::gex::GexTestSpec;
use ssh_audit_rs::policy::Policy;
use ssh_audit_rs::protocol::banner::Banner;
use ssh_audit_rs::protocol::buffer::{ReadBuf, WriteBuf};
use ssh_audit_rs::protocol::dh::GexGroup;
use ssh_audit_rs::protocol::hostkey::{parse_hostkey_blob, parse_kex_reply};
use ssh_audit_rs::protocol::kex::{Ssh2Kex, Ssh2KexParty};
use ssh_audit_rs::protocol::packet::{
    decode_packet_slice, encode_packet, format_unexpected_bytes, validate_packet_header,
};
use ssh_audit_rs::protocol::software::Software;
use ssh_audit_rs::transport::target::{parse_host_and_port, parse_socks5_proxy};

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn fuzz_readbuf_and_packet_never_panic(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        let mut r = ReadBuf::new(&data);
        let _ = r.read_u8();
        let _ = r.read_bool();
        let _ = r.read_u32();
        let _ = r.read_string();
        let _ = r.read_name_list();
        let _ = r.read_mpint_unsigned(2048);

        let _ = decode_packet_slice(&data);
        let _ = format_unexpected_bytes(&data);
    }

    #[test]
    fn fuzz_validate_packet_header(packet_len in any::<u32>(), padding_len in any::<u8>()) {
        if let Ok((payload_len, pad_len)) = validate_packet_header(packet_len, padding_len) {
            prop_assert!(payload_len >= 1);
            prop_assert_eq!((4 + 1 + payload_len + pad_len) % 8, 0);
            prop_assert!(packet_len <= ssh_audit_rs::protocol::limits::MAX_PACKET_LEN);
        }
    }

    #[test]
    fn packet_encode_decode_roundtrip(
        msg_type in any::<u8>(),
        body in prop::collection::vec(any::<u8>(), 0..4096),
    ) {
        let mut payload = Vec::with_capacity(1 + body.len());
        payload.push(msg_type);
        payload.extend_from_slice(&body);
        let framed = encode_packet(&payload).unwrap();
        prop_assert_eq!(framed.len() % 8, 0);
        let (decoded_type, decoded_body, consumed) = decode_packet_slice(&framed).unwrap();
        prop_assert_eq!(decoded_type, msg_type);
        prop_assert_eq!(decoded_body, body.as_slice());
        prop_assert_eq!(consumed, framed.len());
    }

    #[test]
    fn fuzz_kex_hostkey_and_gex_parsers_never_panic(data in prop::collection::vec(any::<u8>(), 0..4096)) {
        let _ = Ssh2Kex::parse(&data);
        let _ = GexGroup::parse(&data);
        let _ = parse_kex_reply(&data, true);
        let _ = parse_kex_reply(&data, false);
        let _ = parse_hostkey_blob(&data);
    }

    #[test]
    fn kex_roundtrip_preserves_fields(
        cookie in any::<[u8; 16]>(),
        kex_algs in prop::collection::vec("[a-z0-9@._-]{1,24}", 1..8),
        key_algs in prop::collection::vec("[a-z0-9@._-]{1,24}", 1..8),
        c_enc in prop::collection::vec("[a-z0-9@._-]{1,24}", 1..6),
        s_enc in prop::collection::vec("[a-z0-9@._-]{1,24}", 1..6),
        c_mac in prop::collection::vec("[a-z0-9@._-]{1,24}", 1..6),
        s_mac in prop::collection::vec("[a-z0-9@._-]{1,24}", 1..6),
        follows in any::<bool>(),
        unused in any::<u32>(),
    ) {
        let kex = Ssh2Kex::new(
            cookie,
            kex_algs,
            key_algs,
            Ssh2KexParty {
                encryption: c_enc,
                mac: c_mac,
                compression: vec!["none".to_owned()],
                languages: vec![String::new()],
            },
            Ssh2KexParty {
                encryption: s_enc,
                mac: s_mac,
                compression: vec!["none".to_owned()],
                languages: vec![String::new()],
            },
            follows,
            unused,
        );
        let mut w = WriteBuf::new();
        kex.write(&mut w).unwrap();
        let parsed = Ssh2Kex::parse(w.as_slice()).unwrap();
        prop_assert_eq!(parsed, kex);
    }

    #[test]
    fn fuzz_banner_and_software_never_panic(s in ".*") {
        if let Some(b) = Banner::parse(&s) {
            let _ = b.to_string();
            let _ = b.repr_string();
            if let Some(sw) = Software::parse(&b) {
                let _ = sw.display(true);
                let _ = sw.display(false);
                let _ = sw.compare_version(Some(&s));
                let _ = sw.compare_version(None);
                let _ = sw.compare_software(&sw);
            }
        }
    }

    #[test]
    fn fuzz_policy_gex_and_target_parsers_never_panic(s in ".*") {
        let _ = Policy::from_str_data(&s);
        let _ = GexTestSpec::parse(&s);
        let _ = parse_host_and_port(&s, 22);
        let _ = parse_socks5_proxy(&s);
    }
}
