# ssh-audit-rs — Rust Port of `ssh-audit`

[![Downloads](https://img.shields.io/github/downloads/pintortiedt926-cyber/ssh-audit-rust/total?label=Downloads&color=green)](https://github.com/pintortiedt926-cyber/ssh-audit-rust/releases)

**English** | [Русский](README.ru.md)

Standalone native **SSH server and client configuration auditor** (`ssh-audit` / `ssh-audit.exe` + `ssh_audit_rs` library crate), rewritten from Python into **Rust** with zero runtime dependencies on Python, external `ssh`, or system OpenSSL.

Compatible with `jtesta/ssh-audit` CLI options, text/batch/verbose output, compact and pretty JSON schemas, built-in and custom policies, hardening guides, offline algorithm lookup, SOCKS5 proxying, client audits, and exit codes — while keeping every algorithm record, policy, hardening guide, and manual page compiled directly into the binary.

- Behavioral upstream reference: [jtesta/ssh-audit](https://github.com/jtesta/ssh-audit) (`v3.9.0`, commit `dbf8b696`, MIT License)
- Embedded datasets & attribution: [UPSTREAM.md](UPSTREAM.md)

> **Disclaimer:** `ssh-audit-rs` is an independent port and is **not** an official project or release of `jtesta/ssh-audit`. Intended strictly for defensive auditing of SSH servers and clients you are authorized to inspect. Original MIT license and copyright notices are preserved in [LICENSE](LICENSE).

---

## Python vs Rust Comparison (Local Loopback Benchmarks)

Measured on Windows `x86_64` against identical local loopback mock SSH endpoints (`Python 3.12.10` running `jtesta/ssh-audit v3.9.0 --skip-rate-test` vs stripped release `ssh-audit.exe`, `rustc 1.99.0`, median wall-clock latency and Win32 `PeakWorkingSetSize` RAM).

| Scenario / Metric | Upstream Python (`v3.9.0`) | Rust (`v0.1.0`) | Gain |
| :--- | ---: | ---: | :--- |
| **Offline lookup (`--lookup`, 15 runs)** | 88.92 ms | **5.49 ms** | **16.19× faster** |
| **Offline lookup — peak RAM** | 21.65 MiB | **5.99 MiB** | **3.61× less RAM** |
| **List policies verbose (`-L -v`, 15 runs)** | 87.30 ms | **5.41 ms** | **16.14× faster** |
| **List policies verbose — peak RAM** | 21.39 MiB | **6.09 MiB** | **3.51× less RAM** |
| **Single server audit, PQ clean (`-j`, 15 runs)** | 108.09 ms | **9.23 ms** | **11.71× faster** |
| **Single server audit, PQ clean — peak RAM** | 22.18 MiB | **7.95 MiB** | **2.79× less RAM** |
| **Legacy server audit + host keys + DH GEX (`-j`, 8 runs)** | 313.73 ms | **78.51 ms** | **4.00× faster** |
| **Legacy server audit — peak RAM** | 22.21 MiB | **8.10 MiB** | **2.74× less RAM** |
| **Multi-target audit (`12` targets, `--threads 6`, `-j`, 8 runs)** | 116.35 ms | **12.31 ms** | **9.45× faster** |
| **Multi-target audit — peak RAM** | 23.21 MiB | **10.98 MiB** | **2.11× less RAM** |
| **Runtime dependencies** | Python 3.x interpreter | **None** *(OS/UCRT libs only)* | Single binary |
| **Standalone binary (`x86_64-pc-windows-gnu`, stripped)** | — | **3.59 MiB** *(3,766,272 B)* | ~1.45 MiB `.zip` |
| **Differential test suite (`scripts/diff_test.py`)** | Reference | **72 / 72 PASS** | Parity (`0` deltas) |

> **Why ~3.59 MiB uncompressed:** the single executable embeds all 373 SSHv2 algorithm definitions, 60 built-in policies, 33 versioned hardening guides, the pre-rendered manual page, and the `jiff` platform timezone database (`jiff-tzdb` on Windows) with no external files or UPX packing required. On remote networks, total audit time is dominated by network RTT rather than local CPU overhead.

---

## Supported Platforms & Build Targets

| Target Triple | Archive | Linkage / Runtime | Verification Status |
| :--- | :---: | :--- | :--- |
| `x86_64-pc-windows-gnu` | `.zip` | Windows OS / UCRT DLLs only | **Verified locally** (`60` Rust + `72` diff tests, `OpenSSH_for_Windows_9.5` client) |
| `x86_64-pc-windows-msvc` | `.zip` | Windows OS / MSVC CRT | **Verified in CI** (`windows-latest`: `60` tests + release smoke check) |
| `x86_64-unknown-linux-musl` | `.tar.gz` | Static `musl` (`static-pie linked`) | **Verified in CI** (`ubuntu-latest`: tests, release build, `ldd` static check, `--version`) |
| `aarch64-unknown-linux-musl` | `.tar.gz` | Static `musl` (`+crt-static`) | Cross-compiled in release workflow *(not run on ARM64 Linux hardware)* |
| `aarch64-apple-darwin` | `.tar.gz` | Native macOS system libs | **Verified in CI** (`macos-latest`: `60` tests + release smoke check) |
| `x86_64-apple-darwin` | `.tar.gz` | Native macOS system libs | Built in release workflow *(not run on Intel macOS hardware)* |

- **MSRV:** Rust `1.85.0` (Edition `2024`, **verified in CI** with `cargo check --locked --all-targets --all-features`; tested locally with `rustc 1.99.0`).
- **Unix domain sockets (`unix://`):** compiled on `#[cfg(unix)]` targets; on Windows, `unix://` returns an explicit unsupported-platform error.

---

## Installation & Quick Start

### From Source (Cargo)

```bash
cargo install --locked --path .
```

### Prebuilt Archives (GitHub Releases)

When downloading a release archive from the **Releases** page, verify it against `SHA256SUMS.txt` before running:

```bash
sha256sum -c SHA256SUMS.txt
```

PowerShell:

```powershell
Get-FileHash .\ssh-audit-rs-*.zip -Algorithm SHA256
```

Verify the installed binary version:

```bash
ssh-audit --version
# ssh-audit-rs 0.1.0 (upstream baseline v3.9.0)
```

---

## Usage & Examples

### Server Audits (Local & Authorized Targets)

```bash
ssh-audit localhost
ssh-audit 127.0.0.1:2222
ssh-audit [::1]:2222
ssh-audit -46 localhost                         # Prefer IPv4, fall back to IPv6
ssh-audit -64 localhost                         # Prefer IPv6, fall back to IPv4
ssh-audit unix:///run/ssh-unix-local/socket     # Unix platforms only
ssh-audit --socks5 127.0.0.1:1080 127.0.0.1:2222
```

### Output Formats & Filtering

```bash
ssh-audit -b localhost           # Batch mode (no headers or blank lines)
ssh-audit -v localhost           # Verbose (line prefixes, MD5 & ECDSA/DSS fingerprints)
ssh-audit -n localhost           # Disable ANSI colors (also auto-disabled via NO_COLOR)
ssh-audit -l warn localhost      # Warnings and failures only
ssh-audit -l fail localhost      # Failures only
ssh-audit -j localhost           # Compact JSON (Python json.dumps separators)
ssh-audit -jj localhost          # Pretty-printed JSON (4-space indent)
```

### Client Configuration Audit (`-c`)

Listens on dual-stack TCP port `2222` by default (use `-p` to override, `-t` to enforce a listen timeout):

```bash
ssh-audit -c -p 2222 -t 15
# In another local terminal:
ssh -o StrictHostKeyChecking=no -p 2222 audit@127.0.0.1
```

### Policies (`-L`, `-P`, `-M`)

```bash
ssh-audit -L                                              # Latest built-in policies
ssh-audit -L -v                                           # All versions & changelogs
ssh-audit -M custom_policy.txt 127.0.0.1:2222             # Generate policy (never overwrites)
ssh-audit -P custom_policy.txt 127.0.0.1:2222             # Audit against custom policy
ssh-audit -P "Hardened OpenSSH Server v10.4 (version 1)" 127.0.0.1:2222
```

### Multi-Target Audit (`-T`) & Bounded DH GEX Probes (`-g`)

```bash
ssh-audit -T targets.txt -p 2222 --threads 16
ssh-audit -j -T targets.txt --threads 8

ssh-audit --gex-test=2048,3072,4096 127.0.0.1:2222
ssh-audit --gex-test=2048:3072:4096 127.0.0.1:2222
ssh-audit --gex-test=2048-4096:1024 127.0.0.1:2222
```

### Offline Lookup, Hardening Guides & Built-in Manual

```bash
ssh-audit --lookup=mlkem768x25519-sha256,curve25519-sha256,ssh-rsa
ssh-audit --list-hardening-guides
ssh-audit --list-hardening-guides -v
ssh-audit --get-hardening-guide "Debian 13 Server"
ssh-audit -m
```

### Exit Codes

| Code | Constant | Meaning |
| :---: | :--- | :--- |
| `0` | `GOOD` | No warnings or failures (or policy check passed) |
| `1` | `CONNECTION_ERROR` | Connection, DNS, timeout, cancellation, or SSH framing error |
| `2` | `WARNING` | At least one algorithm warning was found |
| `3` | `FAILURE` | At least one algorithm failure (or policy failure / `--lookup` miss) |
| `-1` (`255`) | `UNKNOWN_ERROR` | CLI usage error, invalid policy/config, or intentionally excluded option |

---

## Security & Known Differences

- **Pure Rust implementation:** no `unsafe` blocks in library or binary; `unwrap()`, `expect()`, and `panic!()` are denied in production code. Zero telemetry, zero external C/OpenSSL bindings.
- **Bounds-checked SSHv2 wire parser:** preserves raw `SSH_MSG_KEXINIT` algorithm lists (including weak, obsolete, and unknown entries) with strict caps checked before allocation: `256 KiB` packet, `8,192 B` banner line, `1,024` pre-banner header lines, `4,096` name-list entries, `64` skipped `SSH_MSG_DEBUG` packets, `16,384`-bit (`2,048 B`) DH `p`/`g`, `16 MiB` targets file, `4 MiB` policy file, and `1,024` max `--threads`.
- **Intentionally excluded DoS / active rate-test features:**
  - `--dheat` and `--conn-rate-test` fail explicitly on `stderr` with exit code `-1` (`255` on POSIX) and never simulate success.
  - The automatic default connection rate test (`DHEat.dh_rate_test`) is never executed (matches upstream `--skip-rate-test`; `--skip-rate-test` is accepted as a compatible no-op).
  - `--gex-test` is capped at `256` probes per run.
- **Correctness refinements vs upstream `v3.9.0`:**
  - Exact `-46` / `-64` address-family precedence preserved (upstream `v3.9.0` lost `-64` ordering).
  - GSSAPI wildcard normalization (`gss-...-*`) applied consistently in both text and JSON output.
  - `ssh-ed448` checked with ECC modulus thresholds (`256`/`224`) instead of RSA `3072`/`2048`.
  - Custom policies honor `optional host keys` when `allow_hostkey_subset_and_reordering = true`.
  - Deprecated `cakey_size_*` reads the matching key type's `hostkey_size`.
  - Asymmetric `c2s` vs `s2c` cipher/MAC proposals emit an explicit `additional_notes` entry and affect exit-code severity (zero difference when symmetric).
  - `--socks5` accepts port `65535`; `-c` listen timeout applies only when `-t`/`--timeout` is explicitly passed; `-m`/`--manual` is embedded in all builds; extra `--version` long flag added.

Full details are documented in [docs/LIMITATIONS.md](docs/LIMITATIONS.md) and [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md).

---

## Building from Source

### Host Checks & Tests

```bash
cargo fmt --all -- --check
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo audit --deny warnings
```

### Release Build with Reproducible Path Stripping

Unix / macOS:

```bash
RUSTFLAGS="--remap-path-prefix=${PWD}=. --remap-path-prefix=${HOME}/.cargo=/cargo --remap-path-prefix=${HOME}/.rustup=/rustup" \
  cargo build --locked --release
```

Windows PowerShell:

```powershell
$env:RUSTFLAGS = "--remap-path-prefix=${PWD}=. --remap-path-prefix=${env:USERPROFILE}\.cargo=/cargo --remap-path-prefix=${env:USERPROFILE}\.rustup=/rustup"
cargo build --locked --release
```

### Static Linux Binary (`musl`)

```bash
rustup target add x86_64-unknown-linux-musl
RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --locked --release --target x86_64-unknown-linux-musl
```

### Updating Embedded Upstream Data & Running Differential Tests

```bash
git clone --depth 1 --branch v3.9.0 https://github.com/jtesta/ssh-audit.git /path/to/ssh-audit-upstream

# Regenerate embedded JSON datasets and manual page
python3 scripts/sync_upstream_data.py \
  --upstream /path/to/ssh-audit-upstream \
  --out data \
  --man-out docs/ssh-audit.1

# Differential test suite (72 loopback cases vs Python v3.9.0 --skip-rate-test)
python3 scripts/diff_test.py \
  --upstream /path/to/ssh-audit-upstream \
  --rust-bin target/release/ssh-audit

# Local latency & peak RAM benchmark
python3 scripts/bench_compare.py \
  --upstream /path/to/ssh-audit-upstream \
  --rust-bin target/release/ssh-audit
```

---

## Documentation & Reports

- [CLI & Protocol Compatibility Matrix](docs/COMPATIBILITY.md)
- [Testing Report (unit, golden, integration, proptest, 72 differential tests)](docs/TESTING.md)
- [Detailed Benchmarks (Python vs Rust, binary size, runtime DLLs)](docs/BENCHMARKS.md)
- [Limitations, Safety Boundaries & Dependency Inventory](docs/LIMITATIONS.md)
- [Upstream Baseline & Attribution](UPSTREAM.md)

## License

MIT License — see [LICENSE](LICENSE) and [UPSTREAM.md](UPSTREAM.md).
