// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2025 Joe Testa (jtesta@positronsecurity.com)

//! Safe, bounded Diffie-Hellman Group Exchange (`RFC 4419`) modulus size checks.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use regex::Regex;
use tokio::sync::watch;

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::audit::hostkey::TWO2K_MODULUS_WARNING;
use crate::error::{AuditError, exitcodes};
use crate::protocol::banner::Banner;
use crate::protocol::dh::{GexGroup, build_gex_request_payload};
use crate::protocol::kex::Ssh2Kex;
use crate::protocol::limits::MAX_GEX_TEST_PROBES;
use crate::protocol::msg;
use crate::protocol::software::{Software, product};
use crate::report::json::format_json_value;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::stream::PacketRead;
use crate::transport::{ConnectOptions, connect_session, format_connect_exception};

const GEX_ALGS: [&str; 2] = [
    "diffie-hellman-group-exchange-sha1",
    "diffie-hellman-group-exchange-sha256",
];

const STANDARD_GEX_BITS: [u32; 7] = [512, 768, 1024, 1536, 2048, 3072, 4096];

/// Parsed and safety-bounded `--gex-test` specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GexTestSpec {
    /// Single modulus size list (from `x,y,...` or expanded `x-y[:step]`).
    SingleSizes(Vec<u32>),
    /// Explicit `(min, pref, max)` triples (from `min1:pref1:max1,...`).
    Triples(Vec<(u32, u32, u32)>),
}

impl GexTestSpec {
    /// Parses and validates a `-g`/`--gex-test` specification string.
    ///
    /// Enforces [`MAX_GEX_TEST_PROBES`] (256) to prevent accidental request flooding.
    pub fn parse(raw: &str) -> Result<Self, AuditError> {
        static RX_RANGE: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_LIST: OnceLock<Option<Regex>> = OnceLock::new();
        static RX_TRIPLES: OnceLock<Option<Regex>> = OnceLock::new();

        let rx_range = RX_RANGE
            .get_or_init(|| Regex::new(r"^(\d+)-(\d+)(?::(\d+))?$").ok())
            .as_ref();
        let rx_list = RX_LIST
            .get_or_init(|| Regex::new(r"^\d+(?:,\d+)*$").ok())
            .as_ref();
        let rx_triples = RX_TRIPLES
            .get_or_init(|| Regex::new(r"^\d+:\d+:\d+(?:,\d+:\d+:\d+)*$").ok())
            .as_ref();

        if let Some(caps) = rx_range.and_then(|r| r.captures(raw)) {
            let left: u32 = caps
                .get(1)
                .and_then(|m| m.as_str().parse().ok())
                .ok_or_else(|| AuditError::InvalidConfig(format!("{raw} is not valid")))?;
            let right: u32 = caps
                .get(2)
                .and_then(|m| m.as_str().parse().ok())
                .ok_or_else(|| AuditError::InvalidConfig(format!("{raw} is not valid")))?;
            let step: u32 = match caps.get(3) {
                Some(m) => m
                    .as_str()
                    .parse()
                    .map_err(|_| AuditError::InvalidConfig(format!("{raw} is not valid")))?,
                None => 1,
            };
            if step == 0 {
                return Err(AuditError::InvalidConfig(
                    "the step field cannot be 0 or less: 0".to_owned(),
                ));
            }
            let diff = left.abs_diff(right);
            let count = (u64::from(diff) / u64::from(step)) + 1;
            if count > MAX_GEX_TEST_PROBES as u64 {
                return Err(AuditError::InvalidConfig(format!(
                    "gex-test range requests {count} probes, exceeding the safe limit of {MAX_GEX_TEST_PROBES} (increase step or narrow range)"
                )));
            }
            let mut values = Vec::with_capacity(count as usize);
            let mut cur = left;
            if left <= right {
                loop {
                    values.push(cur);
                    match cur.checked_add(step) {
                        Some(next) if next <= right => cur = next,
                        _ => break,
                    }
                }
            } else {
                loop {
                    values.push(cur);
                    match cur.checked_sub(step) {
                        Some(next) if next >= right => cur = next,
                        _ => break,
                    }
                }
            }
            return Ok(Self::SingleSizes(values));
        }

        if rx_list.is_some_and(|r| r.is_match(raw)) {
            let parts: Vec<&str> = raw.split(',').collect();
            if parts.len() > MAX_GEX_TEST_PROBES {
                return Err(AuditError::InvalidConfig(format!(
                    "gex-test list contains {} probes, exceeding the safe limit of {MAX_GEX_TEST_PROBES}",
                    parts.len()
                )));
            }
            let mut values = Vec::with_capacity(parts.len());
            for p in parts {
                let v = p
                    .parse::<u32>()
                    .map_err(|_| AuditError::InvalidConfig(format!("{raw} is not valid")))?;
                values.push(v);
            }
            return Ok(Self::SingleSizes(values));
        }

        if rx_triples.is_some_and(|r| r.is_match(raw)) {
            let parts: Vec<&str> = raw.split(',').collect();
            if parts.len() > MAX_GEX_TEST_PROBES {
                return Err(AuditError::InvalidConfig(format!(
                    "gex-test list contains {} probes, exceeding the safe limit of {MAX_GEX_TEST_PROBES}",
                    parts.len()
                )));
            }
            let mut triples = Vec::with_capacity(parts.len());
            for p in parts {
                let nums: Vec<&str> = p.split(':').collect();
                if nums.len() != 3 {
                    return Err(AuditError::InvalidConfig(format!("{raw} is not valid")));
                }
                let min_b = nums[0]
                    .parse::<u32>()
                    .map_err(|_| AuditError::InvalidConfig(format!("{raw} is not valid")))?;
                let pref_b = nums[1]
                    .parse::<u32>()
                    .map_err(|_| AuditError::InvalidConfig(format!("{raw} is not valid")))?;
                let max_b = nums[2]
                    .parse::<u32>()
                    .map_err(|_| AuditError::InvalidConfig(format!("{raw} is not valid")))?;
                triples.push((min_b, pref_b, max_b));
            }
            return Ok(Self::Triples(triples));
        }

        Err(AuditError::InvalidConfig(format!("{raw} is not valid")))
    }
}

/// Outcome of a single DH GEX modulus probe.
enum GexProbeOutcome {
    ModulusBits(u32),
    RejectedOrInvalid,
    ReconnectFailed,
}

#[derive(Debug, Clone, Copy)]
struct GexBounds {
    min: u32,
    pref: u32,
    max: u32,
}

async fn send_gex_probe(
    out: &mut OutputBuffer,
    opts: &ConnectOptions,
    server_kex: &Ssh2Kex,
    gex_alg: &str,
    bounds: GexBounds,
    cancel: &mut watch::Receiver<bool>,
) -> Result<GexProbeOutcome, AuditError> {
    let GexBounds {
        min: min_bits,
        pref: pref_bits,
        max: max_bits,
    } = bounds;
    let mut session = match connect_session(opts, out, cancel).await {
        Ok(s) => s,
        Err(AuditError::Cancelled) => return Err(AuditError::Cancelled),
        Err(e) => {
            out.v(&format_connect_exception(&e), true);
            out.d(
                &format!(
                    "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): reconnection failed."
                ),
                true,
            );
            return Ok(GexProbeOutcome::ReconnectFailed);
        }
    };

    let (_, _, banner_err) = session.get_banner(out, cancel).await?;
    if let Some(err_str) = banner_err {
        out.v(&err_str, true);
        session.close().await;
        return Ok(GexProbeOutcome::ReconnectFailed);
    }

    if let Err(e) = session
        .send_custom_kexinit(
            out,
            vec![gex_alg.to_owned()],
            server_kex.key_algorithms.clone(),
            server_kex.server.clone(),
            cancel,
        )
        .await
    {
        if matches!(e, AuditError::Cancelled) {
            return Err(e);
        }
        out.v(
            &format!("Failed to send KEXINIT during GEX test: {e}"),
            true,
        );
        session.close().await;
        return Ok(GexProbeOutcome::ReconnectFailed);
    }

    let kex_ok = match session.read_packet(cancel).await {
        PacketRead::Packet(_, payload) => Ssh2Kex::parse(&payload).is_ok(),
        PacketRead::Cancelled => return Err(AuditError::Cancelled),
        PacketRead::StreamError(_) | PacketRead::ProtocolViolation(_) => false,
    };
    if !kex_ok {
        out.v("Failed to parse server's kex.", true);
        session.close().await;
        return Ok(GexProbeOutcome::ReconnectFailed);
    }

    let req = build_gex_request_payload(min_bits, pref_bits, max_bits);
    if let Err(e) = session.send_packet(&req, cancel).await {
        if matches!(e, AuditError::Cancelled) {
            return Err(e);
        }
        session.close().await;
        return Ok(GexProbeOutcome::RejectedOrInvalid);
    }

    let group_payload = match session.read_packet_skip_debug(cancel).await {
        PacketRead::Packet(msg::MSG_KEXDH_GEX_GROUP, payload) => payload,
        PacketRead::Cancelled => return Err(AuditError::Cancelled),
        PacketRead::Packet(other, _) => {
            out.d(
                &format!(
                    "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): expected MSG_KEXDH_GEX_GROUP, got {other}"
                ),
                true,
            );
            session.close().await;
            return Ok(GexProbeOutcome::RejectedOrInvalid);
        }
        PacketRead::StreamError(e) => {
            out.d(
                &format!(
                    "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): stream error: {e}"
                ),
                true,
            );
            session.close().await;
            return Ok(GexProbeOutcome::RejectedOrInvalid);
        }
        PacketRead::ProtocolViolation(e) => {
            out.d(
                &format!(
                    "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): protocol error: {e}"
                ),
                true,
            );
            session.close().await;
            return Ok(GexProbeOutcome::RejectedOrInvalid);
        }
    };

    let group = match GexGroup::parse(&group_payload) {
        Ok(g) => g,
        Err(e) => {
            out.d(
                &format!(
                    "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): invalid DH group: {e}"
                ),
                true,
            );
            session.close().await;
            return Ok(GexProbeOutcome::RejectedOrInvalid);
        }
    };

    let bits = group.modulus_bits();
    // Complete GEX_INIT -> GEX_REPLY to confirm the server actually accepts the group (matching upstream).
    if let Ok(init_payload) = group.build_init_payload() {
        if session.send_packet(&init_payload, cancel).await.is_ok() {
            match session.read_packet_skip_debug(cancel).await {
                PacketRead::Packet(ty, _)
                    if ty == msg::MSG_KEXDH_REPLY || ty == msg::MSG_KEXDH_GEX_REPLY =>
                {
                    out.d(
                        &format!(
                            "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): received modulus size: {bits}"
                        ),
                        true,
                    );
                    session.close().await;
                    return Ok(GexProbeOutcome::ModulusBits(bits));
                }
                PacketRead::StreamError(_) => {
                    // Upstream recv_reply returns None on EOF without raising, leaving self.__p set!
                    out.d(
                        &format!(
                            "GEXTest._send_init({gex_alg}, {min_bits}, {pref_bits}, {max_bits}): received modulus size: {bits}"
                        ),
                        true,
                    );
                    session.close().await;
                    return Ok(GexProbeOutcome::ModulusBits(bits));
                }
                PacketRead::Cancelled => return Err(AuditError::Cancelled),
                _ => {}
            }
        }
    }

    session.close().await;
    Ok(GexProbeOutcome::RejectedOrInvalid)
}

/// Runs the standard DH group-exchange minimum modulus check matching upstream `GEXTest.run`.
pub async fn run_gex_test(
    out: &mut OutputBuffer,
    opts: &ConnectOptions,
    banner: Option<&Banner>,
    server_kex: &mut Ssh2Kex,
    db: &mut AlgorithmDb,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), AuditError> {
    for gex_alg in GEX_ALGS {
        if *cancel.borrow() {
            return Err(AuditError::Cancelled);
        }
        if !server_kex.kex_algorithms.iter().any(|k| k == gex_alg) {
            continue;
        }

        out.d(
            &format!(
                "Preparing to perform DH group exchange using {gex_alg} with min, pref and max modulus sizes of 512 bits, 1024 bits and 1536 bits..."
            ),
            true,
        );

        let mut smallest: i64 = match send_gex_probe(
            out,
            opts,
            server_kex,
            gex_alg,
            GexBounds {
                min: 512,
                pref: 1024,
                max: 1536,
            },
            cancel,
        )
        .await?
        {
            GexProbeOutcome::ModulusBits(b) => i64::from(b),
            GexProbeOutcome::RejectedOrInvalid => -1,
            GexProbeOutcome::ReconnectFailed => break,
        };

        let mut reconnect_failed = false;
        for bits in STANDARD_GEX_BITS {
            if smallest > 0 && i64::from(bits) >= smallest {
                break;
            }
            match send_gex_probe(
                out,
                opts,
                server_kex,
                gex_alg,
                GexBounds {
                    min: bits,
                    pref: bits,
                    max: bits,
                },
                cancel,
            )
            .await?
            {
                GexProbeOutcome::ModulusBits(b) => {
                    smallest = i64::from(b);
                    reconnect_failed = false;
                }
                GexProbeOutcome::RejectedOrInvalid => {
                    smallest = -1;
                    reconnect_failed = false;
                }
                GexProbeOutcome::ReconnectFailed => {
                    smallest = -1;
                    reconnect_failed = true;
                }
            }
        }

        let software = banner.and_then(Software::parse);
        let has_openssh_fallback = software.as_ref().is_some_and(|sw| {
            sw.product == product::OPENSSH
                && sw
                    .version
                    .parse::<f64>()
                    .ok()
                    .is_some_and(|v| v.is_finite() && v <= 9.9)
        });
        if has_openssh_fallback {
            if let Some(ref sw) = software {
                out.d(
                    &format!("Found version of OpenSSH that includes GEX fallback mechanism: {sw}"),
                    false,
                );
            }
        }

        let mut openssh_test_updated = false;
        if smallest == 2048 && has_openssh_fallback {
            out.d(
                "First pass found a minimum GEX modulus of 2048 against OpenSSH server.  Performing a second pass to get a more accurate result...",
                false,
            );
            smallest = match send_gex_probe(
                out,
                opts,
                server_kex,
                gex_alg,
                GexBounds {
                    min: 2048,
                    pref: 3072,
                    max: 4096,
                },
                cancel,
            )
            .await?
            {
                GexProbeOutcome::ModulusBits(b) => i64::from(b),
                GexProbeOutcome::RejectedOrInvalid | GexProbeOutcome::ReconnectFailed => -1,
            };
            out.d(
                &format!("Modulus size returned by server during second pass: {smallest} bits"),
                true,
            );
            openssh_test_updated = smallest > 0 && smallest != 2048;
        }

        if smallest > 0 {
            let mod_u32 = u32::try_from(smallest).unwrap_or(u32::MAX);
            server_kex.set_dh_modulus_size(gex_alg, mod_u32);

            if mod_u32 < 2048 {
                db.replace_fail(
                    AlgCategory::Kex,
                    gex_alg,
                    vec![format!("using small {mod_u32}-bit modulus")],
                );
            } else if mod_u32 < 3072 {
                db.push_warn_unique(AlgCategory::Kex, gex_alg, TWO2K_MODULUS_WARNING);
            }

            if openssh_test_updated {
                let note = format!(
                    "OpenSSH's GEX fallback mechanism was triggered during testing. Very old SSH clients will still be able to create connections using a 2048-bit modulus, though modern clients will use {mod_u32}. This can only be disabled by recompiling the code (see https://github.com/openssh/openssh-portable/blob/V_9_4/dh.c#L477)."
                );
                db.push_info_unique(AlgCategory::Kex, gex_alg, &note);
            }
        }

        if reconnect_failed {
            break;
        }
    }

    Ok(())
}

/// Runs the user-specified granular `-g`/`--gex-test` check and formats output.
pub async fn run_granular_gex_test(
    out: &mut OutputBuffer,
    opts: &ConnectOptions,
    server_kex: &Ssh2Kex,
    spec: &GexTestSpec,
    json_output: bool,
    json_indent: bool,
    cancel: &mut watch::Receiver<bool>,
) -> Result<i32, AuditError> {
    let mut mod_dict: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    let probes: Vec<(u32, u32, u32)> = match spec {
        GexTestSpec::SingleSizes(sizes) => {
            let joined = sizes
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            out.v(
                &format!(
                    "A separate test will be performed against each of the following modulus sizes: {joined}."
                ),
                true,
            );
            sizes.iter().map(|&b| (b, b, b)).collect()
        }
        GexTestSpec::Triples(triples) => {
            let joined = triples
                .iter()
                .map(|(a, b, c)| format!("{a}:{b}:{c}"))
                .collect::<Vec<_>>()
                .join(", ");
            out.v(
                &format!(
                    "A separate test will be performed against each of the following sets of 'min:pref:max' modulus sizes: {joined}"
                ),
                true,
            );
            triples.clone()
        }
    };

    for (min_b, pref_b, max_b) in probes {
        out.d("Starting modulus_size_test...", false);
        out.d(&format!("Bits Min:  {min_b}"), false);
        out.d(&format!("Bits Pref: {pref_b}"), false);
        out.d(&format!("Bits Max:  {max_b}"), false);

        for gex_alg in GEX_ALGS {
            if !server_kex.kex_algorithms.iter().any(|k| k == gex_alg) {
                out.d(
                    &format!("Server does not support the algorithm \"{gex_alg}\"."),
                    true,
                );
                continue;
            }
            out.d(
                &format!(
                    "Preparing to perform DH group exchange using {gex_alg} with min, pref and max modulus sizes of {min_b} bits, {pref_b} bits and {max_b} bits..."
                ),
                true,
            );

            match send_gex_probe(
                out,
                opts,
                server_kex,
                gex_alg,
                GexBounds {
                    min: min_b,
                    pref: pref_b,
                    max: max_b,
                },
                cancel,
            )
            .await?
            {
                GexProbeOutcome::ReconnectFailed => {
                    out.fail("Reconnect failed.", true, false, false);
                    return Ok(exitcodes::FAILURE);
                }
                GexProbeOutcome::ModulusBits(bits) if bits > 0 => {
                    let entry = mod_dict.entry(gex_alg.to_owned()).or_default();
                    if !entry.contains(&bits) {
                        entry.push(bits);
                    }
                }
                GexProbeOutcome::ModulusBits(_) | GexProbeOutcome::RejectedOrInvalid => {}
            }
        }
    }

    if !mod_dict.is_empty() {
        if json_output {
            let mut wrapper: BTreeMap<&str, &BTreeMap<String, Vec<u32>>> = BTreeMap::new();
            wrapper.insert("dh-gex-modulus-size", &mod_dict);
            if let Ok(s) = format_json_value(&wrapper, json_indent) {
                out.info(&s, true, false);
            }
        } else {
            out.head("# diffie-hellman group exchange modulus size", true);
            let max_key_len = mod_dict.keys().map(String::len).max().unwrap_or(0);
            for (alg, vals) in &mod_dict {
                let pad = " ".repeat((max_key_len - alg.len()) + 1);
                let joined = vals
                    .iter()
                    .map(u32::to_string)
                    .collect::<Vec<_>>()
                    .join(", ");
                out.info(&format!("{alg}{pad}--> {joined}"), true, false);
            }
        }
    }

    Ok(exitcodes::GOOD)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_gex_specs_and_enforces_safety_cap() {
        assert_eq!(
            GexTestSpec::parse("2000,3000,4000").unwrap(),
            GexTestSpec::SingleSizes(vec![2000, 3000, 4000])
        );
        assert_eq!(
            GexTestSpec::parse("2048:3072:5000,1024:2048:4096").unwrap(),
            GexTestSpec::Triples(vec![(2048, 3072, 5000), (1024, 2048, 4096)])
        );
        assert_eq!(
            GexTestSpec::parse("0-3072:1024").unwrap(),
            GexTestSpec::SingleSizes(vec![0, 1024, 2048, 3072])
        );
        assert_eq!(
            GexTestSpec::parse("4096-2048:1024").unwrap(),
            GexTestSpec::SingleSizes(vec![4096, 3072, 2048])
        );
        assert!(GexTestSpec::parse("1000-2000:0").is_err());
        assert!(GexTestSpec::parse("0-5000:1").is_err());
        assert!(GexTestSpec::parse("bad-input").is_err());
    }
}
