# Limitations, Safety Boundaries & Dependency Inventory

## 1. Intentionally Excluded Features (Safety Boundaries)

`ssh-audit-rs` is scoped strictly to defensive configuration auditing of authorized SSH servers and clients. The following upstream features are **not** ported:

- **`--dheat`**: Continuous DHEat DoS attack mode (`CVE-2002-20001`). Rejected on `stderr` with exit code `-1` (`255` on POSIX).
- **`--conn-rate-test`**: Active TCP connection-rate stress test. Rejected on `stderr` with exit code `-1` (`255` on POSIX).
- **Default connection rate test (`DHEat.dh_rate_test`)**: Never runs automatically during standard audits (behavior matches running upstream with `--skip-rate-test`; `--skip-rate-test` is accepted as a compatible no-op).
- **SSHv1 protocol support**: Removed in upstream `jtesta/ssh-audit v3.9.0` itself. Legacy `SSH-1.*` identification banners are still detected and flagged identically to `v3.9.0`.

### Hard Safety Caps on Untrusted Input

| Limit | Value | Purpose |
| :--- | ---: | :--- |
| Max binary SSH packet | `256 KiB` | Prevents oversized frame allocation |
| Max banner / header line | `8,192 B` | Bounds line buffering on hostile servers |
| Max pre-banner header lines | `1,024` | Prevents infinite pre-banner text streams |
| Max name-list items | `4,096` | Bounds `SSH_MSG_KEXINIT` algorithm vectors |
| Max skipped `SSH_MSG_DEBUG` | `64` | Prevents infinite debug-message loops |
| Max DH `p` / `g` byte length | `2,048 B` (`16,384` bits) | Bounds modular arithmetic cost |
| Max `--gex-test` probes | `256` | Prevents accidental probe flooding |
| Max `--targets` file size | `16 MiB` | Bounds batch target ingestion |
| Max custom policy file size | `4 MiB` | Bounds policy parser memory |
| Max `--threads` concurrency | `1,024` | Prevents unbounded task spawning |

---

## 2. Platform Verification & Runtime Gaps

Verified via local Windows `x86_64` (`stable-x86_64-pc-windows-gnu`, `rustc 1.99.0`) and GitHub Actions CI (`ubuntu-latest`, `macos-latest` ARM64, `windows-latest` MSVC, MSRV `1.85.0`, static-pie `x86_64-unknown-linux-musl`). The following have **not** yet been executed natively on target hardware or against live daemons:

- `aarch64-unknown-linux-musl` static binary (cross-compiled in `.github/workflows/release.yml`, not executed on ARM64 Linux hardware)
- `x86_64-apple-darwin` binary (cross-compiled in `.github/workflows/release.yml`, not executed on Intel macOS hardware)
- Live Unix domain socket (`unix://`, `AF_UNIX`) runtime connection test on Linux/macOS (compiles cleanly on Linux/macOS CI; Windows returns an explicit unsupported-OS error)
- Live local `sshd` and Dropbear server daemon audits (verified against mock TCP endpoints, loopback SOCKS5 proxy, and real `OpenSSH_for_Windows_9.5` `ssh.exe` client)

---

## 3. Documented Upstream `v3.9.0` Behavioral Differences

1. **`-46` / `-64` ordering**: Rust preserves exact `-46` (`[4, 6]`) and `-64` (`[6, 4]`) precedence; upstream `v3.9.0` lost `-64` order after moving to `argparse`.
2. **Client audit timeout (`-c`)**: Rust enforces a listen timeout only when `-t`/`--timeout` is explicitly passed on the CLI.
3. **GSSAPI wildcard KEX (`gss-...-*`)**: Normalized in both text and JSON (`fetch_notes`); upstream omitted normalization in JSON.
4. **`ssh-ed448` key size thresholds**: Evaluated using ECC thresholds (`256`/`224`) instead of upstream's RSA thresholds (`3072`/`2048`).
5. **Custom policy optional host keys**: Filtered before subset verification when `allow_hostkey_subset_and_reordering = true`.
6. **Deprecated `cakey_size_*` directive**: Reads the matching key type's `hostkey_size` instead of reusing a loop variable.
7. **Asymmetric `c2s` / `s2c` proposals**: When `client-to-server` and `server-to-client` ciphers or MACs differ, Rust emits an explicit `additional_notes` entry and includes `c2s` severity in the exit code (zero difference when symmetric).
8. **`--socks5` port `65535`**: Accepted as valid (upstream rejected `>= 65535`).
9. **Multi-target JSON ordering (`-T`)**: JSON array entries reflect concurrent task completion order (non-deterministic across runs).
10. **Built-in manual (`-m`)**: Embedded in all builds and platforms; rendered without external `man`/`groff`.
11. **`--lookup` ordering**: Deterministic DB insertion order within each category instead of Python `set` iteration order.
12. **X25519 ephemeral keys**: Generated via `x25519-dalek 3.0.0` (`StaticSecret` / `PublicKey`) instead of raw random bytes.
13. **Binary size trade-off**: Replacing unmaintained `chrono` (`RUSTSEC-2026-0543`) with `jiff 1.1.0` adds the bundled Windows `jiff-tzdb` database (~0.5 MiB), bringing `ssh-audit.exe` to `3.59 MiB` (`~1.45 MiB` zipped).

---

## 4. Rust Implementation & Dependency Security Inventory

- The crate is implemented in Rust without `unsafe` blocks, and denies `clippy::unwrap_used`, `clippy::expect_used`, and `clippy::panic` in production code.
- `cargo audit --deny warnings` (`cargo-audit v0.23.0`, 1,617 RustSec advisories): **`0` vulnerabilities, `0` warnings**.
- Per-audit isolated `AlgorithmDb` clone eliminates shared global mutable state (replacing upstream's thread-local `DB_PER_THREAD`).

### Direct & Key Cryptographic Crates (`Cargo.lock`)

| Crate | Locked Version | License | Role |
| :--- | :--- | :--- | :--- |
| `tokio` | `1.54.1` | `MIT` | Async TCP/Unix I/O, timers, semaphores, `Ctrl+C` cancellation |
| `clap` | `4.6.10` | `MIT OR Apache-2.0` | CLI flag parsing and help rendering |
| `serde` / `serde_json` | `1.0.229` / `1.0.154` | `MIT OR Apache-2.0` | Embedded dataset loading & JSON report formatting |
| `x25519-dalek` | `3.0.0` | `BSD-3-Clause` | X25519 ephemeral key exchange (`curve25519-dalek 5.1.0`) |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | SHA-256 host key fingerprints |
| `md-5` | `0.10.6` | `MIT OR Apache-2.0` | Legacy MD5 host key fingerprints for `-v` display only |
| `num-bigint` | `0.4.8` | `MIT OR Apache-2.0` | DH / DH GEX arbitrary-precision modular exponentiation |
| `getrandom` | `0.4.3` | `MIT OR Apache-2.0` | OS CSPRNG for cookies and ephemeral DH/X25519 keys |
| `jiff` | `1.1.0` | `Unlicense OR MIT` | System-timezone timestamps for policy generation (`-M`) |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | Software version, banner, and `--gex-test` matching |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | Fingerprint & blob encoding |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | Internationalized domain name (IDNA) resolution |
| `socket2` | `0.6.5` | `MIT OR Apache-2.0` | Dual-stack TCP listener tuning (`IPV6_V6ONLY`) |
| `thiserror` | `2.0.21` | `MIT OR Apache-2.0` | Typed library error definitions |
| `enable-ansi-support` | `0.3.1` | `MIT` | Windows VT100 ANSI color initialization (`cfg(windows)`) |
| `proptest` *(dev)* | `1.11.0` | `MIT OR Apache-2.0` | Property-based testing of untrusted parsers |
| `tempfile` *(dev)* | `3.27.0` | `MIT OR Apache-2.0` | Isolated temp directories in integration tests |

### License Summary (`122` External Crates in `Cargo.lock`)

All external packages use permissive licenses (`0` copyleft-only crates, `0` manual-review items):

- `58`: `MIT OR Apache-2.0`
- `18`: `Unicode-3.0`
- `10`: `Apache-2.0 OR MIT`
- `9`: `MIT`
- `7`: `Unlicense OR MIT`
- `5`: `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`
- `5`: `MIT/Apache-2.0`
- `3`: `BSD-3-Clause`
- `2`: `BSD-2-Clause OR Apache-2.0 OR MIT`
- `2`: `MIT OR Apache-2.0 OR LGPL-2.1-or-later`
- `1`: `(MIT OR Apache-2.0) AND Unicode-3.0`
- `1`: `Apache-2.0 / MIT`
- `1`: `MIT OR Apache-2.0 OR BSD-1-Clause`
