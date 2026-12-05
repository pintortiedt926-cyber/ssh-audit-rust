#!/usr/bin/env python3
# The MIT License (MIT)
# Copyright (C) 2026 ssh-audit-rs contributors
"""Differential test suite comparing ssh-audit-rs against upstream Python ssh-audit v3.9.0.

All network tests execute exclusively against ephemeral local loopback mock servers
and (when available) the local OpenSSH `ssh` client. Rate tests are disabled in the
Python baseline via `--skip-rate-test`.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import pathlib
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any


def _pack_string(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _pack_list(items: list[str]) -> bytes:
    return _pack_string(",".join(items).encode("utf-8"))


def _pack_mpint_pos(n: int) -> bytes:
    if n == 0:
        return _pack_string(b"")
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return _pack_string(raw)


def _frame_packet(payload: bytes) -> bytes:
    pad = -(len(payload) + 5) % 8
    if pad < 4:
        pad += 8
    plen = len(payload) + pad + 1
    return struct.pack(">IB", plen, pad) + payload + (b"\x00" * pad)


def _recv_exact(conn: socket.socket, n: int) -> bytes | None:
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def _recv_packet(conn: socket.socket) -> tuple[int, bytes] | None:
    hdr = _recv_exact(conn, 5)
    if hdr is None:
        return None
    plen, pad = struct.unpack(">IB", hdr)
    rest = _recv_exact(conn, plen - 1)
    if rest is None:
        return None
    payload = rest[: plen - 1 - pad]
    return payload[0], payload[1:]


def _synthetic_rsa_blob(bits: int) -> bytes:
    n_bytes = bits // 8
    modulus = b"\x00\x81" + (b"\x5a" * (n_bytes - 1))
    return _pack_string(b"ssh-rsa") + _pack_string(b"\x01\x00\x01") + _pack_string(modulus)


def _synthetic_ed25519_blob() -> bytes:
    return _pack_string(b"ssh-ed25519") + _pack_string(b"\x42" * 32)


def _synthetic_ecdsa_blob() -> bytes:
    return (
        _pack_string(b"ecdsa-sha2-nistp256")
        + _pack_string(b"nistp256")
        + _pack_string(b"\x04" + b"\x33" * 64)
    )


def _synthetic_rsa_cert_blob(host_bits: int, ca_type: str, ca_bits: int) -> bytes:
    if ca_type == "ssh-ed25519":
        ca = _pack_string(b"ssh-ed25519") + _pack_string(b"\x24" * 32)
    elif ca_type == "ecdsa-sha2-nistp256":
        ca = (
            _pack_string(b"ecdsa-sha2-nistp256")
            + _pack_string(b"nistp256")
            + _pack_string(b"\x04" + b"\x77" * 64)
        )
    else:
        ca_mod = b"\x00\x91" + (b"\x22" * (ca_bits // 8 - 1))
        ca = _pack_string(b"ssh-rsa") + _pack_string(b"\x01\x00\x01") + _pack_string(ca_mod)

    host_mod = b"\x00\xa1" + (b"\x44" * (host_bits // 8 - 1))
    return (
        _pack_string(b"ssh-rsa-cert-v01@openssh.com")
        + _pack_string(b"\x11" * 32)
        + _pack_string(b"\x01\x00\x01")
        + _pack_string(host_mod)
        + struct.pack(">QI", 42, 2)
        + _pack_string(b"synthetic-cert")
        + _pack_string(b"")
        + struct.pack(">QQ", 0, (1 << 64) - 1)
        + _pack_string(b"")
        + _pack_string(b"")
        + _pack_string(b"")
        + _pack_string(ca)
        + _pack_string(b"\x99" * 16)
    )


class LoopbackSshMock:
    def __init__(self, profile: dict[str, Any]) -> None:
        self.profile = profile
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _kexinit_pkt(self) -> bytes:
        p = self.profile
        payload = (
            bytes([20])
            + bytes(range(16))
            + _pack_list(p["kex"])
            + _pack_list(p["key"])
            + _pack_list(p["enc"])
            + _pack_list(p["enc"])
            + _pack_list(p["mac"])
            + _pack_list(p["mac"])
            + _pack_list(p["comp"])
            + _pack_list(p["comp"])
            + _pack_list([""])
            + _pack_list([""])
            + b"\x00"
            + struct.pack(">I", 0)
        )
        return _frame_packet(payload)

    def _handle(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            for hdr in self.profile.get("header", []):
                conn.sendall((hdr + "\r\n").encode("utf-8"))
            conn.sendall((self.profile["banner"] + "\r\n").encode("utf-8"))

            # Read client banner line
            line = bytearray()
            while not line.endswith(b"\n"):
                ch = conn.recv(1)
                if not ch:
                    return
                line.extend(ch)

            conn.sendall(self._kexinit_pkt())
            pkt = _recv_packet(conn)
            if pkt is None or pkt[0] != 20:
                return
            body = pkt[1]
            # Parse first offered host key algorithm from client KEXINIT
            pos = 16
            kex_len = struct.unpack(">I", body[pos : pos + 4])[0]
            pos += 4 + kex_len
            hk_len = struct.unpack(">I", body[pos : pos + 4])[0]
            hk_list = body[pos + 4 : pos + 4 + hk_len].decode("utf-8", "replace").split(",")
            chosen_hk = hk_list[0] if hk_list else "ssh-rsa"

            nxt = _recv_packet(conn)
            if nxt is None:
                return
            nty, nbody = nxt
            rsa_bits = self.profile.get("rsa_bits", 3072)
            ca_spec = self.profile.get("ca")

            def get_blob(h: str) -> bytes:
                if h == "ssh-ed25519":
                    return _synthetic_ed25519_blob()
                if h == "ecdsa-sha2-nistp256":
                    return _synthetic_ecdsa_blob()
                if "cert-v01" in h:
                    ct, cb = ca_spec if ca_spec else ("ssh-ed25519", 256)
                    return _synthetic_rsa_cert_blob(rsa_bits, ct, cb)
                return _synthetic_rsa_blob(rsa_bits)

            if nty == 34:  # GEX_REQUEST
                min_b, pref_b, max_b = struct.unpack(">III", nbody[:12])
                moduli = [m for m in self.profile.get("gex_moduli", []) if min_b <= m <= max_b]
                if not moduli:
                    return
                chosen = min(moduli, key=lambda m: (abs(m - pref_b), -m))
                p_int = (1 << (chosen - 1)) | 1
                grp = bytes([31]) + _pack_mpint_pos(p_int) + _pack_mpint_pos(2)
                conn.sendall(_frame_packet(grp))
                ginit = _recv_packet(conn)
                if ginit and ginit[0] == 32:
                    rep = (
                        bytes([33])
                        + _pack_string(get_blob(chosen_hk))
                        + _pack_string(b"\x05")
                        + _pack_string(b"\x06")
                    )
                    conn.sendall(_frame_packet(rep))
            elif nty == 30:  # KEXDH_INIT
                rep = (
                    bytes([31])
                    + _pack_string(get_blob(chosen_hk))
                    + _pack_string(b"\x05" * 32)
                    + _pack_string(b"\x06" * 32)
                )
                conn.sendall(_frame_packet(rep))
        except OSError:
            pass
        finally:
            conn.close()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def close(self) -> None:
        self._stop.set()
        self.sock.close()
        self._thread.join(timeout=2.0)


def run_cmd(cmd: list[str], env: dict[str, str]) -> tuple[int, str, str]:
    proc = subprocess.run(cmd, env=env, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20)
    return proc.returncode, proc.stdout, proc.stderr


def show_diff(label: str, expected: str, actual: str) -> None:
    print(f"--- DIFF ({label}) ---")
    for line in difflib.unified_diff(
        expected.splitlines(), actual.splitlines(), fromfile="python-v3.9.0", tofile="rust", lineterm=""
    ):
        print(line)


def main() -> int:
    parser = argparse.ArgumentParser(description="Differential tests against upstream ssh-audit v3.9.0")
    parser.add_argument("--upstream", required=True, type=pathlib.Path)
    parser.add_argument("--rust-bin", required=True, type=pathlib.Path)
    args = parser.parse_args()

    py_env = os.environ.copy()
    py_env["PYTHONPATH"] = str(args.upstream / "src")
    py_env["NO_COLOR"] = "1"
    py_env["PYTHONIOENCODING"] = "utf-8"

    rs_env = os.environ.copy()
    rs_env["NO_COLOR"] = "1"

    def run_pair(cli_args: list[str], add_skip_rate_to_py: bool = True) -> tuple[tuple[int, str, str], tuple[int, str, str]]:
        py_args = [sys.executable, "-m", "ssh_audit", *cli_args]
        if add_skip_rate_to_py and "--skip-rate-test" not in cli_args:
            py_args.insert(3, "--skip-rate-test")
        rs_args = [str(args.rust_bin), *cli_args]
        return run_cmd(py_args, py_env), run_cmd(rs_args, rs_env)

    profiles: dict[str, dict[str, Any]] = {
        "openssh_10_3_pq_clean": {
            "banner": "SSH-2.0-OpenSSH_10.3",
            "kex": [
                "mlkem768x25519-sha256",
                "sntrup761x25519-sha512",
                "sntrup761x25519-sha512@openssh.com",
                "ext-info-s",
                "kex-strict-s-v00@openssh.com",
            ],
            "key": ["ssh-ed25519"],
            "enc": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes256-ctr"],
            "mac": [
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "umac-128-etm@openssh.com",
            ],
            "comp": ["none"],
        },
        "openssh_8_0_legacy": {
            "header": ["Notice: synthetic test server"],
            "banner": "SSH-2.0-OpenSSH_8.0",
            "kex": [
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ecdh-sha2-nistp256",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group16-sha512",
                "diffie-hellman-group14-sha256",
                "diffie-hellman-group14-sha1",
            ],
            "key": [
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ssh-rsa",
                "ecdsa-sha2-nistp256",
                "ssh-ed25519",
                "ssh-rsa-cert-v01@openssh.com",
            ],
            "enc": [
                "chacha20-poly1305@openssh.com",
                "aes128-ctr",
                "aes192-ctr",
                "aes256-ctr",
                "aes128-gcm@openssh.com",
                "aes256-gcm@openssh.com",
                "aes128-cbc",
            ],
            "mac": [
                "umac-64-etm@openssh.com",
                "umac-128-etm@openssh.com",
                "hmac-sha2-256-etm@openssh.com",
                "hmac-sha2-512-etm@openssh.com",
                "hmac-sha1-etm@openssh.com",
                "hmac-sha2-256",
                "hmac-sha1",
            ],
            "comp": ["none", "zlib@openssh.com"],
            "rsa_bits": 3072,
            "ca": ("ecdsa-sha2-nistp256", 256),
            "gex_moduli": [2048, 4096],
        },
        "openssh_9_8_warn_only": {
            "banner": "SSH-2.0-OpenSSH_9.8p1",
            "kex": [
                "sntrup761x25519-sha512@openssh.com",
                "curve25519-sha256",
                "diffie-hellman-group-exchange-sha256",
                "kex-strict-s-v00@openssh.com",
            ],
            "key": ["rsa-sha2-512", "rsa-sha2-256", "ssh-ed25519"],
            "enc": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com", "aes256-ctr"],
            "mac": ["hmac-sha2-512-etm@openssh.com", "hmac-sha2-256-etm@openssh.com"],
            "comp": ["none"],
            "rsa_bits": 2048,
            "gex_moduli": [2048],
        },
        "dropbear_2019_78": {
            "banner": "SSH-2.0-dropbear_2019.78",
            "kex": ["curve25519-sha256", "diffie-hellman-group14-sha256", "diffie-hellman-group1-sha1"],
            "key": ["ssh-rsa"],
            "enc": ["aes128-ctr", "aes256-ctr", "3des-cbc"],
            "mac": ["hmac-sha1", "hmac-sha2-256"],
            "comp": ["none", "zlib@openssh.com"],
            "rsa_bits": 1024,
        },
        "unknown_algs_and_ssh199": {
            "banner": "SSH-1.99-CustomSSH_1.0",
            "kex": ["custom-kex@example.test"],
            "key": ["custom-key@example.test"],
            "enc": ["aes256-gcm@openssh.com"],
            "mac": ["hmac-sha2-256-etm@openssh.com"],
            "comp": ["none"],
        },
        "gss_kex_text": {
            "banner": "SSH-2.0-OpenSSH_7.3",
            "kex": [
                "gss-gex-sha1-dZuIebMjgUqaxvbF7hDbAw==",
                "gss-group14-sha256-dZuIebMjgUqaxvbF7hDbAw==",
                "gss-curve448-sha512-XXX",
            ],
            "key": ["ssh-ed25519"],
            "enc": ["aes256-gcm@openssh.com"],
            "mac": ["hmac-sha2-512-etm@openssh.com"],
            "comp": ["none"],
        },
    }

    mocks = {name: LoopbackSshMock(prof) for name, prof in profiles.items()}
    passed = 0
    failed = 0

    def check_exact(name: str, cli_args: list[str], mode: str = "text", add_skip: bool = True) -> None:
        nonlocal passed, failed
        (prc, pout, perr), (rrc, rout, rerr) = run_pair(cli_args, add_skip)
        ok = prc == rrc
        if not ok:
            print(f"[FAIL] {name}: exit code python={prc} vs rust={rrc}")
            if perr or rerr:
                print(f"  py stderr: {perr!r}\n  rs stderr: {rerr!r}")
            failed += 1
            return
        if mode == "json":
            try:
                pj = json.loads(pout)
                rj = json.loads(rout)
            except json.JSONDecodeError as exc:
                print(f"[FAIL] {name}: invalid JSON: {exc}\npy={pout[:300]!r}\nrs={rout[:300]!r}")
                failed += 1
                return
            if pj != rj:
                print(f"[FAIL] {name}: JSON mismatch")
                show_diff(name, json.dumps(pj, indent=2, sort_keys=True), json.dumps(rj, indent=2, sort_keys=True))
                failed += 1
                return
            if pout != rout:
                print(f"[WARN] {name}: JSON equal semantically, minor formatting delta")
        elif mode == "json_array_unordered":
            pj = sorted(json.loads(pout), key=lambda x: x.get("target", ""))
            rj = sorted(json.loads(rout), key=lambda x: x.get("target", ""))
            if pj != rj:
                print(f"[FAIL] {name}: JSON array mismatch")
                show_diff(name, json.dumps(pj, indent=2, sort_keys=True), json.dumps(rj, indent=2, sort_keys=True))
                failed += 1
                return
        elif mode == "text":
            if pout != rout:
                print(f"[FAIL] {name}: text mismatch")
                show_diff(name, pout, rout)
                failed += 1
                return
        print(f"[PASS] {name} (exit={rrc})")
        passed += 1

    try:
        # 1. Offline modes
        check_exact("list_policies", ["-L", "-n"], add_skip=False)
        check_exact("list_policies_verbose", ["-L", "-v", "-n"], add_skip=False)
        check_exact("list_hardening_guides", ["--list-hardening-guides", "-n"], add_skip=False)
        check_exact("list_hardening_guides_verbose", ["--list-hardening-guides", "-v", "-n"], add_skip=False)
        check_exact("get_hardening_guide_latest", ["--get-hardening-guide", "Debian 13 Server", "-n"], add_skip=False)
        check_exact("get_hardening_guide_versioned", ["--get-hardening-guide", "Amazon Linux 2023 Server (version 3)", "-n"], add_skip=False)
        check_exact("get_hardening_guide_invalid", ["--get-hardening-guide", "NoSuchOS Server", "-n"], add_skip=False)
        check_exact("lookup_single_per_cat_plus_unknown", ["--lookup=curve25519-sha256,ssh-rsa,hmac-sha2-512-etm@openssh.com,aes256-gcm@openssh.com,chacha", "-n"], add_skip=False)
        check_exact("lookup_good", ["--lookup=mlkem768x25519-sha256", "-n"], add_skip=False)

        # 2. Server audits: text, verbose, batch, levels, compact JSON, pretty JSON (-jj)
        for pname, mock in mocks.items():
            target = f"127.0.0.1:{mock.port}"
            check_exact(f"server_{pname}_text", ["-n", target], mode="text")
            check_exact(f"server_{pname}_verbose", ["-n", "-v", target], mode="text")
            check_exact(f"server_{pname}_batch", ["-n", "-b", target], mode="text")
            check_exact(f"server_{pname}_batch_verbose", ["-n", "-bv", target], mode="text")
            check_exact(f"server_{pname}_level_warn", ["-n", "-l", "warn", target], mode="text")
            check_exact(f"server_{pname}_level_fail", ["-n", "-l", "fail", target], mode="text")
            if pname != "gss_kex_text":
                # Note: upstream v3.9.0 omits GSS wildcard lookup in JSON fetch_notes (documented in COMPATIBILITY.md).
                check_exact(f"server_{pname}_json", ["-j", target], mode="json")
                check_exact(f"server_{pname}_json_pretty", ["-jj", target], mode="json")

        # 3. Granular --gex-test (text and JSON)
        o8 = f"127.0.0.1:{mocks['openssh_8_0_legacy'].port}"
        check_exact("gex_test_list_text", ["-n", "--gex-test=1024,2048,4096", o8], mode="text")
        check_exact("gex_test_list_json", ["-jj", "--gex-test=1024,2048,4096", o8], mode="json")
        check_exact("gex_test_triples_json", ["-j", "--gex-test=1024:2048:2048,2048:4096:4096", o8], mode="json")
        check_exact("gex_test_range_desc_json", ["-j", "--gex-test=4096-2048:2048", o8], mode="json")

        # 4. Built-in & custom policies + -M make-policy
        with tempfile.TemporaryDirectory() as td:
            td_path = pathlib.Path(td)
            py_pol = td_path / "py_policy.txt"
            rs_pol = td_path / "rs_policy.txt"
            pq_target = f"127.0.0.1:{mocks['openssh_10_3_pq_clean'].port}"

            run_cmd([sys.executable, "-m", "ssh_audit", "--skip-rate-test", "-M", str(py_pol), pq_target], py_env)
            run_cmd([str(args.rust_bin), "-M", str(rs_pol), pq_target], rs_env)
            if py_pol.read_text(encoding="utf-8") == rs_pol.read_text(encoding="utf-8"):
                print("[PASS] make_policy_exact_match (exit=0)")
                passed += 1
            else:
                print("[FAIL] make_policy_exact_match")
                show_diff("make_policy", py_pol.read_text(encoding="utf-8"), rs_pol.read_text(encoding="utf-8"))
                failed += 1

            check_exact("policy_custom_pass_text", ["-n", "-P", str(py_pol), pq_target], mode="text")
            check_exact("policy_custom_pass_json", ["-jj", "-P", str(py_pol), pq_target], mode="json")
            check_exact("policy_builtin_fail_text", ["-n", "-P", "Hardened OpenSSH Server v8.0 (version 4)", o8], mode="text")
            check_exact("policy_builtin_fail_json", ["-jj", "-P", "Hardened OpenSSH Server v8.0 (version 4)", o8], mode="json")
            check_exact("policy_builtin_outdated_text", ["-n", "-P", "Hardened Debian 12 (version 1)", o8], mode="text")
            check_exact("policy_builtin_outdated_json", ["-jj", "-P", "Hardened Debian 12 (version 1)", o8], mode="json")

            # Custom policy with subset & reordering + allow_larger_keys
            subset_pol = td_path / "subset.txt"
            subset_pol.write_text(
                'name = "Subset Check"\nversion = 2\n'
                'allow_algorithm_subset_and_reordering = true\n'
                'allow_larger_keys = true\n'
                'host keys = ssh-ed25519, rsa-sha2-512\n'
                'key exchanges = kex-strict-s-v00@openssh.com, mlkem768x25519-sha256, sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com, ext-info-s\n'
                'ciphers = aes256-ctr, aes256-gcm@openssh.com, chacha20-poly1305@openssh.com\n'
                'macs = umac-128-etm@openssh.com, hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com\n',
                encoding="utf-8",
            )
            check_exact("policy_subset_pass_json", ["-jj", "-P", str(subset_pol), pq_target], mode="json")
            check_exact("policy_subset_fail_text", ["-n", "-P", str(subset_pol), o8], mode="text")

            # Deprecated policy directives (hostkey_size_*, cakey_size_*, dh_modulus_size_*)
            legacy_pol = td_path / "legacy.txt"
            legacy_pol.write_text(
                'name = "Legacy Directives"\nversion = 1\n'
                'hostkey_size_ssh-rsa = 3072\n'
                'hostkey_size_ssh-rsa-cert-v01@openssh.com = 3072\n'
                'cakey_size_ssh-rsa-cert-v01@openssh.com = 4096\n'
                'dh_modulus_size_diffie-hellman-group-exchange-sha256 = 3072\n',
                encoding="utf-8",
            )
            check_exact("policy_deprecated_directives_json", ["-jj", "-P", str(legacy_pol), o8], mode="json")

            # 5. Multi-target (-T) JSON array comparison (order normalized because threads finish concurrently)
            targets_file = td_path / "targets.txt"
            targets_file.write_text(
                f"127.0.0.1:{mocks['openssh_10_3_pq_clean'].port}\n"
                f"127.0.0.1:{mocks['openssh_9_8_warn_only'].port}\n"
                f"127.0.0.1:{mocks['dropbear_2019_78'].port}\n",
                encoding="utf-8",
            )
            check_exact("multi_target_json", ["-j", "-T", str(targets_file), "--threads", "3"], mode="json_array_unordered")

        # 6. Local OpenSSH client audit differential test (if ssh binary is installed)
        ssh_exe = shutil.which("ssh")
        if ssh_exe:
            def run_client_audit(cmd_prefix: list[str], env: dict[str, str]) -> tuple[int, dict[str, Any]]:
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
                probe.close()
                proc = subprocess.Popen(
                    [*cmd_prefix, "-c", "-p", str(port), "-t", "5", "-n", "-j"],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                time.sleep(0.35)
                try:
                    subprocess.run(
                        [
                            ssh_exe,
                            "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=" + os.devnull,
                            "-o", "BatchMode=yes",
                            "-o", "ConnectTimeout=3",
                            "-p", str(port),
                            "audit@127.0.0.1",
                        ],
                        capture_output=True,
                        timeout=6,
                    )
                except subprocess.TimeoutExpired:
                    pass
                out, _ = proc.communicate(timeout=10)
                return proc.returncode, json.loads(out)

            prc, pj = run_client_audit([sys.executable, "-m", "ssh_audit"], py_env)
            rrc, rj = run_client_audit([str(args.rust_bin)], rs_env)
            if prc == rrc and pj == rj:
                print(f"[PASS] local_openssh_client_audit_json (exit={rrc}, banner={rj['banner']['raw']})")
                passed += 1
            else:
                print(f"[FAIL] local_openssh_client_audit_json (py={prc}, rs={rrc})")
                show_diff("client_audit", json.dumps(pj, indent=2, sort_keys=True), json.dumps(rj, indent=2, sort_keys=True))
                failed += 1

            def run_client_audit_text(cmd_prefix: list[str], env: dict[str, str]) -> tuple[int, str]:
                probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
                probe.close()
                proc = subprocess.Popen(
                    [*cmd_prefix, "-c", "-p", str(port), "-t", "5", "-n"],
                    env=env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    encoding="utf-8",
                )
                time.sleep(0.35)
                try:
                    subprocess.run(
                        [
                            ssh_exe,
                            "-o", "StrictHostKeyChecking=no",
                            "-o", "UserKnownHostsFile=" + os.devnull,
                            "-o", "BatchMode=yes",
                            "-o", "ConnectTimeout=3",
                            "-p", str(port),
                            "audit@127.0.0.1",
                        ],
                        capture_output=True,
                        timeout=6,
                    )
                except subprocess.TimeoutExpired:
                    pass
                out, _ = proc.communicate(timeout=10)
                return proc.returncode, out

            ptrc, ptout = run_client_audit_text([sys.executable, "-m", "ssh_audit"], py_env)
            rtrc, rtout = run_client_audit_text([str(args.rust_bin)], rs_env)
            if ptrc == rtrc and ptout == rtout:
                print(f"[PASS] local_openssh_client_audit_text (exit={rtrc})")
                passed += 1
            else:
                print(f"[FAIL] local_openssh_client_audit_text (py={ptrc}, rs={rtrc})")
                show_diff("client_audit_text", ptout, rtout)
                failed += 1
        else:
            print("[SKIP] local ssh client not installed")

    finally:
        for m in mocks.values():
            m.close()

    print(f"\nSUMMARY: {passed} passed, {failed} failed")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
