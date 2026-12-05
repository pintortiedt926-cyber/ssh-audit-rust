#!/usr/bin/env python3
# The MIT License (MIT)
# Copyright (C) 2026 ssh-audit-rs contributors
"""Local loopback latency and peak working-set benchmark: ssh-audit-rs vs upstream Python v3.9.0."""

from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import os
import pathlib
import statistics
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from diff_test import LoopbackSshMock  # noqa: E402


class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.wintypes.DWORD),
        ("PageFaultCount", ctypes.wintypes.DWORD),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def run_measured(cmd: list[str], env: dict[str, str]) -> tuple[float, int | None]:
    """Runs command and returns `(elapsed_ms, peak_rss_bytes_or_none)`."""
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    proc.wait(timeout=30)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    peak_bytes: int | None = None

    if sys.platform == "win32":
        try:
            psapi = ctypes.windll.psapi
            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            # Access exited process handle before Popen closes it via Wait/del.
            if psapi.GetProcessMemoryInfo(int(proc._handle), ctypes.byref(counters), counters.cb):
                peak_bytes = int(counters.PeakWorkingSetSize)
        except Exception:
            peak_bytes = None
    return elapsed_ms, peak_bytes


def bench_case(
    name: str,
    py_cmd: list[str],
    rs_cmd: list[str],
    py_env: dict[str, str],
    rs_env: dict[str, str],
    iters: int,
) -> dict[str, object]:
    # One warmup each
    run_measured(py_cmd, py_env)
    run_measured(rs_cmd, rs_env)

    py_times, py_mem = [], []
    rs_times, rs_mem = [], []
    for _ in range(iters):
        pt, pm = run_measured(py_cmd, py_env)
        rt, rm = run_measured(rs_cmd, rs_env)
        py_times.append(pt)
        rs_times.append(rt)
        if pm is not None:
            py_mem.append(pm / (1024 * 1024))
        if rm is not None:
            rs_mem.append(rm / (1024 * 1024))

    py_med = statistics.median(py_times)
    rs_med = statistics.median(rs_times)
    py_rss = statistics.median(py_mem) if py_mem else None
    rs_rss = statistics.median(rs_mem) if rs_mem else None
    ratio = py_med / rs_med if rs_med > 0 else 0.0

    rss_str = (
        f"py_rss={py_rss:.2f} MiB, rs_rss={rs_rss:.2f} MiB"
        if py_rss is not None and rs_rss is not None
        else "rss=n/a"
    )
    print(
        f"{name:28s} iters={iters:2d}  "
        f"py_med={py_med:7.2f} ms  rs_med={rs_med:6.2f} ms  ratio={ratio:5.2f}x  {rss_str}"
    )
    return {
        "name": name,
        "iters": iters,
        "py_med_ms": round(py_med, 2),
        "rs_med_ms": round(rs_med, 2),
        "ratio": round(ratio, 2),
        "py_rss_mib": round(py_rss, 2) if py_rss is not None else None,
        "rs_rss_mib": round(rs_rss, 2) if rs_rss is not None else None,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark ssh-audit-rs vs upstream Python v3.9.0")
    parser.add_argument("--upstream", required=True, type=pathlib.Path)
    parser.add_argument("--rust-bin", required=True, type=pathlib.Path)
    args = parser.parse_args()

    py_env = os.environ.copy()
    py_env["PYTHONPATH"] = str(args.upstream / "src")
    py_env["NO_COLOR"] = "1"
    rs_env = os.environ.copy()
    rs_env["NO_COLOR"] = "1"

    pq_mock = LoopbackSshMock(
        {
            "banner": "SSH-2.0-OpenSSH_10.3",
            "kex": ["mlkem768x25519-sha256", "kex-strict-s-v00@openssh.com"],
            "key": ["ssh-ed25519"],
            "enc": ["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"],
            "mac": ["hmac-sha2-512-etm@openssh.com"],
            "comp": ["none"],
        }
    )
    legacy_mock = LoopbackSshMock(
        {
            "banner": "SSH-2.0-OpenSSH_8.0",
            "kex": [
                "curve25519-sha256",
                "diffie-hellman-group-exchange-sha256",
                "diffie-hellman-group14-sha1",
            ],
            "key": ["rsa-sha2-512", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256"],
            "enc": ["chacha20-poly1305@openssh.com", "aes256-ctr", "aes128-cbc"],
            "mac": ["hmac-sha2-256-etm@openssh.com", "hmac-sha1"],
            "comp": ["none", "zlib@openssh.com"],
            "rsa_bits": 3072,
            "gex_moduli": [2048, 4096],
        }
    )

    try:
        with tempfile.TemporaryDirectory() as td:
            tf = pathlib.Path(td) / "targets.txt"
            tf.write_text(
                "\n".join([f"127.0.0.1:{pq_mock.port}"] * 12) + "\n",
                encoding="utf-8",
            )
            py = [sys.executable, "-m", "ssh_audit"]
            rs = [str(args.rust_bin)]
            bench_case("offline_lookup", [*py, "--lookup=curve25519-sha256,ssh-rsa", "-n"], [*rs, "--lookup=curve25519-sha256,ssh-rsa", "-n"], py_env, rs_env, 15)
            bench_case("offline_list_policies_v", [*py, "-L", "-v", "-n"], [*rs, "-L", "-v", "-n"], py_env, rs_env, 15)
            bench_case("audit_pq_clean_json", [*py, "--skip-rate-test", "-j", f"127.0.0.1:{pq_mock.port}"], [*rs, "-j", f"127.0.0.1:{pq_mock.port}"], py_env, rs_env, 15)
            bench_case("audit_legacy_hk_gex_json", [*py, "--skip-rate-test", "-j", f"127.0.0.1:{legacy_mock.port}"], [*rs, "-j", f"127.0.0.1:{legacy_mock.port}"], py_env, rs_env, 8)
            bench_case("multi_target_12x_t6_json", [*py, "--skip-rate-test", "-j", "-T", str(tf), "--threads", "6"], [*rs, "-j", "-T", str(tf), "--threads", "6"], py_env, rs_env, 8)
    finally:
        pq_mock.close()
        legacy_mock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
