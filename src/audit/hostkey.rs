// The MIT License (MIT)
// Copyright (C) 2026 ssh-audit-rs contributors
// Copyright (C) 2017-2024 Joe Testa (jtesta@positronsecurity.com)

//! Safe host key extraction, modulus size auditing, and CA key auditing (`HostKeyTest`).

use std::collections::HashSet;

use tokio::sync::watch;

use crate::algorithms::db::{AlgCategory, AlgorithmDb};
use crate::error::AuditError;
use crate::protocol::dh::{GexGroup, KexMethod, build_gex_request_payload};
use crate::protocol::hostkey::parse_kex_reply;
use crate::protocol::kex::{HostKeyInfo, Ssh2Kex};
use crate::protocol::msg;
use crate::report::output_buffer::OutputBuffer;
use crate::transport::stream::{PacketRead, SshSession};
use crate::transport::{ConnectOptions, connect_session, format_connect_exception};

/// RSA host key algorithm family sharing the same underlying host key.
pub const RSA_FAMILY: [&str; 3] = ["ssh-rsa", "rsa-sha2-256", "rsa-sha2-512"];

/// Warning for 2048-bit RSA/DH moduli.
pub const TWO2K_MODULUS_WARNING: &str =
    "2048-bit modulus only provides 112-bits of symmetric strength";

/// Warning for 224-bit ECC moduli.
pub const SMALL_ECC_MODULUS_WARNING: &str =
    "224-bit ECC modulus only provides 112-bits of symmetric strength";

const CA_BACKDOORED_CURVE_FAIL: &str = "CA key uses elliptic curves that are suspected as being backdoored by the U.S. National Security Agency";

struct HostKeySpec {
    name: &'static str,
    is_cert: bool,
}

/// Ordered list of host key types probed against SSHv2 servers (matches upstream `HostKeyTest.HOST_KEY_TYPES`).
const HOST_KEY_TYPES: [HostKeySpec; 17] = [
    HostKeySpec {
        name: "ssh-rsa",
        is_cert: false,
    },
    HostKeySpec {
        name: "rsa-sha2-256",
        is_cert: false,
    },
    HostKeySpec {
        name: "rsa-sha2-512",
        is_cert: false,
    },
    HostKeySpec {
        name: "ssh-rsa-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "rsa-sha2-256-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "rsa-sha2-512-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "ssh-ed25519",
        is_cert: false,
    },
    HostKeySpec {
        name: "ssh-ed25519-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "ssh-ed448",
        is_cert: false,
    },
    HostKeySpec {
        name: "ecdsa-sha2-nistp256",
        is_cert: false,
    },
    HostKeySpec {
        name: "ecdsa-sha2-nistp384",
        is_cert: false,
    },
    HostKeySpec {
        name: "ecdsa-sha2-nistp521",
        is_cert: false,
    },
    HostKeySpec {
        name: "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        is_cert: true,
    },
    HostKeySpec {
        name: "ssh-dss",
        is_cert: false,
    },
    HostKeySpec {
        name: "ssh-dss-cert-v01@openssh.com",
        is_cert: true,
    },
];

/// Returns `true` if `alg` is one of the standard RSA non-certificate algorithms.
#[must_use]
pub fn is_rsa_family(alg: &str) -> bool {
    RSA_FAMILY.contains(&alg)
}

/// Probes each supported host key type offered by the server and annotates `db` and `server_kex`.
pub async fn run_hostkey_test(
    out: &mut OutputBuffer,
    opts: &ConnectOptions,
    server_kex: &mut Ssh2Kex,
    db: &mut AlgorithmDb,
    cancel: &mut watch::Receiver<bool>,
) -> Result<(), AuditError> {
    let selected = server_kex
        .kex_algorithms
        .iter()
        .find_map(|alg| KexMethod::from_algorithm_name(alg).map(|method| (alg.clone(), method)));

    let Some((kex_str, method)) = selected else {
        return Ok(());
    };

    let mut parsed_types: HashSet<&'static str> = HashSet::new();

    for spec in &HOST_KEY_TYPES {
        if *cancel.borrow() {
            return Err(AuditError::Cancelled);
        }
        if parsed_types.contains(spec.name) {
            continue;
        }
        if !server_kex.key_algorithms.iter().any(|k| k == spec.name) {
            continue;
        }

        out.d(
            &format!("Preparing to obtain {} host key...", spec.name),
            true,
        );

        let mut session = match connect_session(opts, out, cancel).await {
            Ok(s) => s,
            Err(AuditError::Cancelled) => return Err(AuditError::Cancelled),
            Err(e) => {
                out.v(&format_connect_exception(&e), true);
                return Ok(());
            }
        };

        let (_, _, banner_err) = session.get_banner(out, cancel).await?;
        if let Some(err_str) = banner_err {
            out.v(&err_str, true);
            session.close().await;
            return Ok(());
        }

        if let Err(e) = session
            .send_custom_kexinit(
                out,
                vec![kex_str.clone()],
                vec![spec.name.to_owned()],
                server_kex.server.clone(),
                cancel,
            )
            .await
        {
            if matches!(e, AuditError::Cancelled) {
                return Err(e);
            }
            out.v(&format!("Failed to send KEXINIT: {e}"), true);
            session.close().await;
            return Ok(());
        }

        // Read and validate the server's KEXINIT reply.
        let kexinit_ok = match session.read_packet(cancel).await {
            PacketRead::Packet(_, payload) => Ssh2Kex::parse(&payload).is_ok(),
            PacketRead::Cancelled => return Err(AuditError::Cancelled),
            PacketRead::StreamError(e) => {
                out.d(
                    &format!("Stream error reading KEXINIT during host key test: {e}"),
                    true,
                );
                false
            }
            PacketRead::ProtocolViolation(e) => {
                out.d(
                    &format!("Protocol error reading KEXINIT during host key test: {e}"),
                    true,
                );
                false
            }
        };
        if !kexinit_ok {
            let mut msg_str = "Failed to parse server's kex.".to_owned();
            if !out.debug {
                msg_str.push_str("  Re-run in debug mode to see details.");
            }
            out.v(&msg_str, true);
            session.close().await;
            return Ok(());
        }

        let probe_res = probe_single_hostkey(&mut session, method, out, cancel).await;
        session.close().await;

        let (raw_bytes, hostkey_size, ca_key_type, ca_key_size) = match probe_res {
            Ok(Some(info)) => (
                info.raw_blob,
                info.hostkey_size_bits,
                info.ca_key_type,
                info.ca_key_size_bits,
            ),
            Ok(None) => (Vec::new(), 0, String::new(), 0),
            Err(AuditError::Cancelled) => return Err(AuditError::Cancelled),
            Err(e) => {
                let mut msg_str = "Failed to parse server's host key.".to_owned();
                if !out.debug {
                    msg_str.push_str("  Re-run in debug mode to see details.");
                }
                out.v(&msg_str, true);
                out.d(&format!("Host key probe detail: {e}"), true);
                continue;
            }
        };

        out.d(
            &format!(
                "Hostkey type: [{}]; hostkey size: {}; CA type: [{}]; CA modulus size: {}",
                spec.name, hostkey_size, ca_key_type, ca_key_size
            ),
            true,
        );
        if out.debug {
            let hex: String = raw_bytes.iter().map(|b| format!("{b:02x}")).collect();
            out.d(
                &format!("Raw hostkey bytes ({}): [{hex}]", raw_bytes.len()),
                true,
            );
        }

        let info = HostKeyInfo {
            raw_hostkey_bytes: raw_bytes,
            hostkey_size,
            ca_key_type: ca_key_type.clone(),
            ca_key_size,
        };
        record_host_key(out, server_kex, spec.name, info.clone());
        if !spec.is_cert && is_rsa_family(spec.name) {
            for rsa_type in RSA_FAMILY {
                record_host_key(out, server_kex, rsa_type, info.clone());
            }
        }

        let (fail_comments, warn_comments) = evaluate_hostkey_sizes(
            spec.name,
            spec.is_cert,
            hostkey_size,
            &ca_key_type,
            ca_key_size,
        );

        if is_rsa_family(spec.name) {
            for rsa_type in RSA_FAMILY {
                parsed_types.insert(rsa_type);
                db.extend_fail(AlgCategory::Key, rsa_type, &fail_comments);
                db.extend_warn(AlgCategory::Key, rsa_type, &warn_comments);
            }
        } else {
            parsed_types.insert(spec.name);
            db.extend_fail(AlgCategory::Key, spec.name, &fail_comments);
            db.extend_warn(AlgCategory::Key, spec.name, &warn_comments);
        }
    }

    Ok(())
}

fn record_host_key(
    out: &mut OutputBuffer,
    server_kex: &mut Ssh2Kex,
    key_type: &str,
    info: HostKeyInfo,
) {
    let hk_size = info.hostkey_size;
    let ca_type = info.ca_key_type.clone();
    let ca_size = info.ca_key_size;
    if !server_kex.set_host_key(key_type, info) {
        if let Some(existing) = server_kex.host_keys().get(key_type) {
            out.d(
                &format!(
                    "WARNING: called set_host_key() multiple times with the same host key type ({key_type})!  Existing info: {}, {:?}, {}; Duplicate (ignored) info: {}, {:?}, {}",
                    existing.hostkey_size,
                    existing.ca_key_type,
                    existing.ca_key_size,
                    hk_size,
                    ca_type,
                    ca_size,
                ),
                false,
            );
        }
    }
}

async fn probe_single_hostkey(
    session: &mut SshSession,
    method: KexMethod,
    out: &mut OutputBuffer,
    cancel: &mut watch::Receiver<bool>,
) -> Result<Option<crate::protocol::hostkey::ParsedHostKey>, AuditError> {
    if method.is_group_exchange() {
        let req = build_gex_request_payload(1024, 2048, 8192);
        session.send_packet(&req, cancel).await?;
        let group_payload = match session.read_packet_skip_debug(cancel).await {
            PacketRead::Packet(msg::MSG_KEXDH_GEX_GROUP, payload) => payload,
            PacketRead::Packet(other, _) => {
                return Err(AuditError::Protocol(
                    crate::error::ProtocolError::KexExchange(format!(
                        "Expected MSG_KEXDH_GEX_GROUP ({}), but got {other} instead.",
                        msg::MSG_KEXDH_GEX_GROUP
                    )),
                ));
            }
            PacketRead::StreamError(e) => {
                return Err(AuditError::Protocol(
                    crate::error::ProtocolError::KexExchange(e),
                ));
            }
            PacketRead::ProtocolViolation(e) => return Err(AuditError::Protocol(e)),
            PacketRead::Cancelled => return Err(AuditError::Cancelled),
        };
        let group = GexGroup::parse(&group_payload)?;
        let init = group.build_init_payload()?;
        session.send_packet(&init, cancel).await?;
    } else {
        let init = method.build_direct_init_payload()?;
        session.send_packet(&init, cancel).await?;
    }

    match session.read_packet_skip_debug(cancel).await {
        PacketRead::Packet(ty, payload)
            if ty == msg::MSG_KEXDH_REPLY || ty == msg::MSG_KEXDH_GEX_REPLY =>
        {
            let parsed = parse_kex_reply(&payload, true)?;
            Ok(Some(parsed))
        }
        PacketRead::Packet(other, _) => Err(AuditError::Protocol(
            crate::error::ProtocolError::KexExchange(format!(
                "Expected MSG_KEXDH_REPLY ({}) or MSG_KEXDH_GEX_REPLY ({}), but got {other} instead.",
                msg::MSG_KEXDH_REPLY,
                msg::MSG_KEXDH_GEX_REPLY,
            )),
        )),
        PacketRead::StreamError(_) => {
            out.d("KexDH.recv_reply(): received stream error / EOF.", false);
            Ok(None)
        }
        PacketRead::ProtocolViolation(e) => Err(AuditError::Protocol(e)),
        PacketRead::Cancelled => Err(AuditError::Cancelled),
    }
}

/// Evaluates host key and CA key bit sizes according to upstream `HostKeyTest` rules.
#[must_use]
pub fn evaluate_hostkey_sizes(
    host_key_type: &str,
    is_cert: bool,
    hostkey_size: u32,
    ca_key_type: &str,
    ca_key_size: u32,
) -> (Vec<String>, Vec<String>) {
    let mut fails = Vec::new();
    let mut warns = Vec::new();

    if hostkey_size == 0 && ca_key_size == 0 {
        return (fails, warns);
    }

    let is_ecc_host = host_key_type.starts_with("ssh-ed25519")
        || host_key_type.starts_with("ssh-ed448")
        || host_key_type.starts_with("ecdsa-sha2-nistp");
    let (hk_min_good, hk_min_warn, hk_warn_str) = if is_ecc_host {
        (256, 224, SMALL_ECC_MODULUS_WARNING)
    } else {
        (3072, 2048, TWO2K_MODULUS_WARNING)
    };

    let is_ecc_ca = ca_key_type.starts_with("ssh-ed25519")
        || ca_key_type.starts_with("ssh-ed448")
        || ca_key_type.starts_with("ecdsa-sha2-nistp");
    let (ca_min_good, ca_min_warn, ca_warn_str) = if is_ecc_ca {
        (256, 224, SMALL_ECC_MODULUS_WARNING)
    } else {
        (3072, 2048, TWO2K_MODULUS_WARNING)
    };

    if !is_cert && hostkey_size < hk_min_good && host_key_type != "ssh-dss" {
        if hostkey_size < hk_min_warn {
            fails.push(format!("using small {hostkey_size}-bit modulus"));
        } else if !warns.iter().any(|w| w == hk_warn_str) {
            warns.push(hk_warn_str.to_owned());
        }
    } else if is_cert
        && (hostkey_size < hk_min_good || (ca_key_size > 0 && ca_key_size < ca_min_good))
    {
        if hostkey_size < hk_min_warn {
            fails.push(format!("using small {hostkey_size}-bit hostkey modulus"));
        } else if hostkey_size < hk_min_good && !warns.iter().any(|w| w == hk_warn_str) {
            warns.push(hk_warn_str.to_owned());
        }

        if ca_key_size > 0 && ca_key_size < ca_min_warn {
            fails.push(format!("using small {ca_key_size}-bit CA key modulus"));
        } else if ca_key_size > 0
            && ca_key_size < ca_min_good
            && !warns.iter().any(|w| w == ca_warn_str)
        {
            warns.push(ca_warn_str.to_owned());
        }
    }

    if ca_key_type.starts_with("ecdsa-sha2-nistp") {
        fails.push(CA_BACKDOORED_CURVE_FAIL.to_owned());
    }

    (fails, warns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsa_and_ed448_size_thresholds() {
        let (f, w) = evaluate_hostkey_sizes("ssh-rsa", false, 1024, "", 0);
        assert_eq!(f, vec!["using small 1024-bit modulus"]);
        assert!(w.is_empty());

        let (f, w) = evaluate_hostkey_sizes("rsa-sha2-256", false, 2048, "", 0);
        assert!(f.is_empty());
        assert_eq!(w, vec![TWO2K_MODULUS_WARNING]);

        let (f, w) = evaluate_hostkey_sizes("rsa-sha2-256", false, 3072, "", 0);
        assert!(f.is_empty());
        assert!(w.is_empty());

        let (f, w) = evaluate_hostkey_sizes("ssh-ed448", false, 448, "", 0);
        assert!(f.is_empty());
        assert!(w.is_empty());

        let (f, _) = evaluate_hostkey_sizes(
            "ssh-ed25519-cert-v01@openssh.com",
            true,
            256,
            "ecdsa-sha2-nistp256",
            256,
        );
        assert_eq!(f, vec![CA_BACKDOORED_CURVE_FAIL]);
    }
}
