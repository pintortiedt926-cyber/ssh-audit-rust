# Benchmarks — Python `ssh-audit v3.9.0` vs Rust `v0.1.0`

## Methodology & Test Environment

- **Tool**: `scripts/bench_compare.py`
- **Host OS**: Windows `x86_64`
- **Implementations compared**:
  - **Python reference**: `jtesta/ssh-audit` `v3.9.0` (commit `dbf8b696331925ce7d4dbf72cb93faf3968397aa`) on `Python 3.12.10`, run with `--skip-rate-test`
  - **Rust**: `ssh-audit-rs` `v0.1.0`, built with `rustc 1.99.0` (`stable-x86_64-pc-windows-gnu`), `[profile.release]`: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = "symbols"`, `panic = "abort"`, with `--remap-path-prefix`
- **Metrics**:
  - **Latency**: median wall-clock end-to-end process execution time (`ms`)
  - **Memory**: median Win32 `PeakWorkingSetSize` (`MiB`) per spawned process
- **Endpoints**: identical local loopback mock SSH servers (no remote/public network traffic).

> [!NOTE]
> Loopback benchmarks isolate startup, parsing, database evaluation, cryptographic probing, and output formatting overhead. Against remote SSH hosts over WAN links, total runtime is dominated by network round-trip time (RTT).

---

## 1. Latency & Peak RAM Comparison

| Scenario | Iterations | Python Median (ms) | Rust Median (ms) | Speedup | Python Peak RSS (MiB) | Rust Peak RSS (MiB) | RAM Ratio |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `offline_lookup` | 15 | 88.92 | **5.49** | **16.19×** | 21.65 | **5.99** | **3.61× less** |
| `offline_list_policies_v` | 15 | 87.30 | **5.41** | **16.14×** | 21.39 | **6.09** | **3.51× less** |
| `audit_pq_clean_json` | 15 | 108.09 | **9.23** | **11.71×** | 22.18 | **7.95** | **2.79× less** |
| `audit_legacy_hk_gex_json` | 8 | 313.73 | **78.51** | **4.00×** | 22.21 | **8.10** | **2.74× less** |
| `multi_target_12x_t6_json` | 8 | 116.35 | **12.31** | **9.45×** | 23.21 | **10.98** | **2.11× less** |

*Note:* Speedup values are reported from unrounded elapsed measurements produced by `scripts/bench_compare.py`.

### Why Each Scenario Scales Differently

- **Offline commands (`~16×` faster, `~3.5–3.6×` less RAM):** Rust eliminates Python interpreter startup and module import overhead (`~85 ms`, `~21 MiB` baseline).
- **Single PQ-clean audit (`11.71×` faster):** Single SSHv2 handshake and `KEXINIT` evaluation on loopback completes in `< 10 ms`.
- **Legacy audit with host keys & DH GEX (`4.00×` faster):** Dominated by multi-connection host key probing and arbitrary-precision modular arithmetic (`num-bigint` DH group exchange) plus mock server response handling.
- **Multi-target audit (`12` targets, `--threads 6`, `9.45×` faster):** Async `tokio` tasks bounded by `tokio::sync::Semaphore` overlap socket I/O cleanly with ~`11 MiB` peak RSS.

---

## 2. Binary Footprint & Embedded Data

| Artifact (`x86_64-pc-windows-gnu`) | Size | Notes |
| :--- | ---: | :--- |
| `ssh-audit.exe` (stripped release binary) | **3,766,272 B (3.59 MiB)** | No external files, no UPX compression |
| Release `.zip` archive | **~1.45 MiB** | Exact checksums published in `SHA256SUMS.txt` |

Embedded compile-time assets inside `ssh-audit.exe`:

| Asset | Uncompressed Size | Contents |
| :--- | ---: | :--- |
| `data/ssh2_kexdb.json` | 84,500 B | 373 algorithms (`114 kex`, `96 key`, `98 enc`, `65 mac`) |
| `data/builtin_policies.json` | 127,169 B | 60 built-in server & client policies |
| `data/hardening_guides.json` | 60,660 B | 11 platforms, 33 versioned guides |
| `data/manual.txt` | 14,315 B | Pre-rendered 80-column manual page |
| `jiff-tzdb` (Windows bundle) | ~0.5 MiB *(compiled)* | Platform timezone database (`jiff 1.1.0`, replacing unmaintained `chrono`) |

---

## 3. Verified Runtime Dynamic Libraries (`Windows x86_64`)

Inspected via `objdump -p target/release/ssh-audit.exe`:

- `bcryptprimitives.dll`
- `kernel32.dll`
- `ntdll.dll`
- `ws2_32.dll`
- `api-ms-win-core-synch-l1-2-0.dll`
- `api-ms-win-crt-{environment,heap,locale,math,private,runtime,stdio,string}-l1-1-0.dll`

Zero dependencies on Python, OpenSSL, `libssh`, or third-party MinGW runtime DLLs (`libgcc`/`libwinpthread`).

---

## 4. Reproducing Locally

```bash
python3 scripts/bench_compare.py \
  --upstream /path/to/ssh-audit-upstream \
  --rust-bin target/release/ssh-audit
```
