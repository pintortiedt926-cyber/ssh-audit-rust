# `ssh-audit` Python → Rust Compatibility Matrix

## Pinned Reference Release

- **Upstream Python source (`jtesta/ssh-audit`)**: `v3.9.0` (published `2026-07-04T21:32:58Z`)
  - Annotated tag SHA: `c5fe4ec4ecee900a306e476db2ff9a001771877d`
  - Commit SHA: `dbf8b696331925ce7d4dbf72cb93faf3968397aa`
  - License: MIT (see [LICENSE](../LICENSE) and [UPSTREAM.md](../UPSTREAM.md))
- **Locally verified platform**: Windows `x86_64` (`stable-x86_64-pc-windows-gnu`, `rustc 1.99.0`, `Python 3.12.10`, `OpenSSH_for_Windows_9.5p2`)

> [!NOTE]
> Authoritative source of truth is the actual Python implementation in `src/ssh_audit/` at the pinned commit above, verified side-by-side via `scripts/diff_test.py` (with `--skip-rate-test` passed to Python).

## Status Legend

- `PASS` — implemented in Rust and verified by unit, integration, golden, and/or differential tests
- `PARTIAL` — implemented with a platform or documented scope limitation (see [LIMITATIONS.md](LIMITATIONS.md))
- `EXCLUDED` — intentionally unsupported for safety / anti-DoS boundaries

---

## 1. CLI Flags

| Option | Upstream `v3.9.0` Behavior | Rust Module(s) | Verification | Status | Known Differences |
| :--- | :--- | :--- | :--- | :---: | :--- |
| `host` | Target `HOST`, `HOST:PORT`, `IPv6`, `[IPv6]:PORT`, `unix:///path` | `src/cli.rs`, `src/transport/target.rs` | `target::tests`, `integration_audit`, `diff_test.py` | `PASS` | On Windows `unix://` returns an explicit unsupported-OS error |
| `-h`, `--help` | Print short usage summary, exit `0` | `src/cli.rs` (`clap`) | `cli::tests` | `PASS` | Help layout formatted by `clap` |
| `--version` | Not present in upstream `v3.9.0` | `src/cli.rs` | Release CLI smoke check | `PASS` | Added long flag (no `-V` conflict); prints port version and baseline `v3.9.0` |
| `-4`, `--ipv4` | Use IPv4; precedence with `-6` (`-46` / `-64`) | `src/cli.rs`, `src/transport/` | `cli::tests::parses_ip_precedence_and_combined_flags`, `target::tests` | `PASS` | Exact `-46` (`[4, 6]`) and `-64` (`[6, 4]`) ordering preserved (upstream lost `-64` after `argparse` migration) |
| `-6`, `--ipv6` | Use IPv6; precedence with `-4` (`-46` / `-64`) | `src/cli.rs`, `src/transport/` | `cli::tests::parses_ip_precedence_and_combined_flags`, `target::tests` | `PASS` | See `-4` |
| `-b`, `--batch` | Omit headers and blank lines (no longer implies `-v` in `v3.9.0`) | `src/report/output_buffer.rs` | `output_buffer::tests`, `diff_test.py` (`*_batch`, `*_batch_verbose`) | `PASS` | Byte-for-byte parity |
| `-c`, `--client-audit` | Dual-stack TCP listener on port `2222` (or `-p`) to audit SSH client | `src/transport/listener.rs`, `src/audit/runner.rs` | `integration_audit`, `diff_test.py` (`local_openssh_client_audit_*`) | `PASS` | Verified against `OpenSSH_for_Windows_9.5` `ssh.exe`; listen timeout applies only when `-t` is explicitly set |
| `-d`, `--debug` | Enable debug output (implies verbose `out.v` messages) | `src/report/output_buffer.rs` | `cli::tests` | `PASS` | Python tracebacks replaced with structured error messages |
| `-g`, `--gex-test` | Granular DH GEX probe (`x,y`, `min:pref:max,...`, `x-y[:step]`) | `src/audit/gex.rs`, `src/cli.rs` | `gex::tests`, `integration_audit`, `diff_test.py` (`gex_test_*`) | `PASS` | Safety cap: max `256` probes per invocation |
| `-j`, `--json` | JSON output; `-jj` enables 4-space indentation (`sort_keys=True`) | `src/report/json.rs` | `golden_fixtures`, `integration_audit`, `diff_test.py` (`*_json*`) | `PASS` | Compact (`", "`, `": "`) and 4-space pretty JSON match Python `json.dumps` |
| `-l`, `--level` | Minimum output level: `info`, `warn`, `fail` (default: `info`) | `src/report/output_buffer.rs` | `output_buffer::tests`, `diff_test.py` (`*_level_warn`, `*_level_fail`) | `PASS` | Byte-for-byte parity |
| `-L`, `--list-policies` | List built-in policies; with `-v`, include all versions and changelogs | `src/policy/builtin.rs`, `src/report/policy.rs` | `builtin::tests`, `diff_test.py` (`list_policies*`) | `PASS` | Byte-for-byte parity |
| `-M`, `--make-policy` | Generate custom policy from live audit (refuses to overwrite existing file) | `src/policy/mod.rs`, `src/audit/runner.rs` | `policy_create_matches_upstream_sha256_exactly`, `diff_test.py` | `PASS` | Exact SHA-256 match (`3862e56ea60c1ecba6dffbf724216c4391b6fe00a790b0075617477d4addf761`) |
| `-m`, `--manual` | Print built-in man page (strips ANSI with `-n` / `NO_COLOR`) | `src/report/manual.rs`, `data/manual.txt` | `offline_cli_commands_and_unsupported_flags` | `PASS` | Embedded in every build; rendered without external `man` / `groff` |
| `-n`, `--no-colors` | Disable ANSI colors (also auto-disabled when `NO_COLOR` is set) | `src/cli.rs`, `src/report/output_buffer.rs` | `cli::tests`, `output_buffer::tests`, `diff_test.py` | `PASS` | — |
| `-P`, `--policy` | Evaluate target against built-in policy name or file path | `src/policy/`, `src/report/policy.rs` | `integration_audit`, `diff_test.py` (`policy_*`) | `PASS` | Byte-for-byte parity |
| `-p`, `--port` | Server TCP port (or listen port with `-c`, or default port with `-T`) | `src/cli.rs` | `cli::tests`, `integration_audit`, `diff_test.py` | `PASS` | — |
| `-T`, `--targets` | File with one target per line | `src/cli.rs`, `src/audit/multi.rs` | `multi_target_and_cancellation_work`, `diff_test.py` (`multi_target_json`) | `PASS` | Input file size cap: `16 MiB` |
| `-t`, `--timeout` | Connect and read timeout in seconds (default: `5`) | `src/cli.rs`, `src/transport/` | `cli::tests`, `integration_audit` | `PASS` | Positive float/int up to `86400`; tracks explicit CLI flag presence |
| `-v`, `--verbose` | Verbose output (line prefixes, MD5 & ECDSA/DSS fingerprints, changelogs) | `src/report/` | `diff_test.py` (`*_verbose`) | `PASS` | Byte-for-byte parity |
| `--get-hardening-guide` | Print built-in hardening guide for a platform | `src/algorithms/guides.rs` | `guides::tests`, `diff_test.py` (`get_hardening_guide_*`) | `PASS` | Byte-for-byte parity |
| `--list-hardening-guides` | List built-in hardening guides; with `-v`, versions, dates & changelogs | `src/algorithms/guides.rs` | `guides::tests`, `diff_test.py` (`list_hardening_guides*`) | `PASS` | Byte-for-byte parity |
| `--lookup` | Offline comma-separated algorithm lookup + case-insensitive similar names | `src/algorithms/lookup.rs` | `offline_cli_commands_and_unsupported_flags`, `diff_test.py` (`lookup_*`) | `PASS` | Deterministic intra-category ordering (DB insertion order instead of Python `set`) |
| `--skip-rate-test` | Skip active connection rate test | `src/cli.rs` | `cli::tests::accepts_skip_rate_test_and_client_default_port` | `PASS` | Accepted as compatible no-op; active rate test is never executed |
| `--socks5` | Connect through SOCKS5 proxy `host:port` (RFC 1928, no-auth) | `src/transport/socks5.rs` | `target::tests`, `socks5_proxy_audit_succeeds_over_loopback` | `PASS` | Accepts port `65535` (upstream rejected `>= 65535`) |
| `--threads` | Concurrency limit for `-T` (default: `32`) | `src/cli.rs`, `src/audit/multi.rs` | `multi_target_and_cancellation_work`, `diff_test.py` | `PASS` | Enforced via `tokio::sync::Semaphore`; upper bound `1,024` |
| `--dheat` | Continuous DHEat DoS attack (`CVE-2002-20001`) | `src/cli.rs` (explicit refusal) | `cli::tests`, `offline_cli_commands_and_unsupported_flags` | `EXCLUDED` | Prints error to `stderr` and exits `-1` (`255` POSIX) |
| `--conn-rate-test` | Active TCP connection-rate stress test | `src/cli.rs` (explicit refusal) | `cli::tests`, `offline_cli_commands_and_unsupported_flags` | `EXCLUDED` | Prints error to `stderr` and exits `-1` (`255` POSIX) |
| Default DH rate test | Automatically opens up to 38 TCP connections in 1.5 s when DH KEX offered | Not implemented | `diff_test.py` (reference run with `--skip-rate-test`) | `EXCLUDED` | Omitted by design to avoid unsolicited connection bursts |

---

## 2. Protocol & Functional Capabilities

| Feature | Upstream `v3.9.0` Behavior | Rust Module(s) | Verification | Status | Known Differences |
| :--- | :--- | :--- | :--- | :---: | :--- |
| SSHv2 banner & pre-banner headers | Parse `SSH-x.y-software comments`, multi-protocol banners, non-printable ASCII | `src/protocol/banner.rs`, `src/transport/stream.rs` | `banner::tests`, `proptest_parsers`, `duplex_error_cases`, `diff_test.py` | `PASS` | Bounds: `8,192 B` per line, `1,024` pre-banner lines |
| Software & OS fingerprinting | OpenSSH, Dropbear, libssh, RomSShell, HP iLO, Cisco, TinySSH, PuTTY, LANcom; NetBSD, FreeBSD, Windows | `src/protocol/software.rs` | `software::tests`, `proptest_parsers`, `diff_test.py` | `PASS` | — |
| SSHv1 handling | Removed in upstream `v3.9.0`; `SSH-1.*` banners still flagged in `# general` and `# security` | `src/report/text.rs` | `duplex_error_cases`, `diff_test.py` (`unknown_algs_and_ssh199`) | `PASS` | Matches `v3.9.0` |
| `SSH_MSG_KEXINIT` parsing | 16-byte cookie, `kex`, `key`, `c2s`/`s2c` (`enc`, `mac`, `compression`, `languages`), `follows`, `reserved` | `src/protocol/kex.rs` | `proptest_parsers`, `integration_audit`, `diff_test.py` | `PASS` | Bounds: `256 KiB` packet, `4,096` items per name-list |
| `c2s` vs `s2c` directions | Selects `client` under `-c` and `server` otherwise for primary report | `src/protocol/kex.rs`, `src/report/text.rs` | `asymmetric_c2s_cipher_adds_note_and_raises_severity`, `diff_test.py` | `PASS` | Identical when symmetric; when asymmetric, adds an `additional_notes` entry and factors `c2s` severity into exit code |
| GSSAPI wildcard KEX (`gss-*-*`) | Normalized to `gss-...-*` in text output (omitted from JSON in upstream) | `src/algorithms/db.rs` | `db::tests`, `golden_fixtures`, `diff_test.py` | `PASS` | Applied consistently in both text and JSON (`fetch_notes`) |
| `SSH2_KexDB` algorithm DB | `114 kex`, `96 key`, `98 enc`, `65 mac` (373 total), PQ warnings, severities, version history | `data/ssh2_kexdb.json`, `src/algorithms/` | `db::tests`, `diff_test.py` | `PASS` | Reproducibly exported by `scripts/sync_upstream_data.py` |
| Compatibility (`timeframe`) | Estimates OpenSSH and Dropbear version ranges (skipped in `-c`) | `src/algorithms/timeframe.rs` | `timeframe::tests`, `diff_test.py` | `PASS` | — |
| Recommendations (`add`/`del`/`chg`) | Version-aware; suppresses cert/sk/ext-info/kex-strict and Terrapin-disabled entries | `src/algorithms/recommend.rs` | `golden_fixtures`, `diff_test.py` | `PASS` | — |
| Terrapin (`CVE-2023-48795`) | Evaluates `kex-strict-[cs]-v00@openssh.com`, `chacha20-poly1305*`, and `CBC + *-etm@openssh.com` | `src/audit/post_process.rs` | `integration_audit`, `diff_test.py` | `PASS` | — |
| `HostKeyTest` | Public keys & certs (RSA, Ed25519, Ed448, ECDSA NIST, DSS), CA keys, key sizes, SHA-256 & MD5 fingerprints | `src/audit/hostkey.rs`, `src/protocol/hostkey.rs`, `src/protocol/dh.rs` | `hostkey::tests`, `proptest_parsers`, `integration_audit`, `diff_test.py` | `PASS` | `ssh-ed448` uses ECC thresholds (`256`/`224`); X25519 uses `x25519-dalek 3.0`; cap `64` `MSG_DEBUG` skips |
| `GEXTest` (standard) | Minimum DH GEX modulus estimation + 2nd pass for OpenSSH `<= 9.9` fallback | `src/audit/gex.rs` | `integration_audit`, `diff_test.py` | `PASS` | DH `p`/`g` length capped at `2,048 B` (`16,384` bits) |
| `GEXTest` (`-g`/`--gex-test`) | Lists, `min:pref:max` triples, ascending/descending `x-y[:step]` ranges | `src/audit/gex.rs` | `gex::tests`, `integration_audit`, `diff_test.py` | `PASS` | Capped at `256` probes per run |
| Built-in policies (`60`) | Loading, outdated-version warning, server/client separation | `data/builtin_policies.json`, `src/policy/builtin.rs` | `builtin::tests`, `diff_test.py` | `PASS` | — |
| Custom policies | Parsing, validation, `optional host keys`, subset/reordering flags, `allow_larger_keys`, deprecated directives, `-M` generation | `src/policy/` | `evaluate::tests`, `proptest_parsers`, `integration_audit`, `diff_test.py` | `PASS` | Honors `optional host keys` with `allow_hostkey_subset_and_reordering = true`; fixes `cakey_size_*` lookup; `4 MiB` file cap |
| Hardening guides (`11` platforms, `33` entries) | Listing, changelogs, platform text output | `data/hardening_guides.json`, `src/algorithms/guides.rs` | `guides::tests`, `diff_test.py` | `PASS` | Byte-for-byte parity |
| Built-in manual page | `-m`/`--manual`, ANSI stripped when colors disabled | `data/manual.txt`, `docs/ssh-audit.1`, `src/report/manual.rs` | `offline_cli_commands_and_unsupported_flags` | `PASS` | Embedded on all platforms and builds |
| Unix domain sockets (`unix://`) | Connects to `AF_UNIX` stream socket | `src/transport/mod.rs` (`#[cfg(unix)]`) | `target::tests` (parsing + Windows error path) | `PARTIAL` | `#[cfg(unix)]` implemented, not runtime-tested on Linux/macOS locally yet |
| Multi-target audit (`-T`) | Concurrent audits, `---` text separator, JSON array, highest exit code | `src/audit/multi.rs` | `multi_target_and_cancellation_work`, `diff_test.py` | `PASS` | Adds `Ctrl+C` cancellation via `tokio::sync::watch` |
| Exit codes | `0` GOOD, `1` CONNECTION_ERROR, `2` WARNING, `3` FAILURE, `-1` (`255`) UNKNOWN_ERROR | `src/error.rs`, `src/main.rs` | `cli::tests`, `integration_audit`, `diff_test.py` | `PASS` | — |
| `NO_COLOR` & ANSI colors | POSIX `31/32/33/36`, Windows `91/92/93/96`; disabled by `-n` or `NO_COLOR` | `src/report/output_buffer.rs` | `output_buffer::tests`, `cli::tests`, `diff_test.py` | `PASS` | Enables Windows console VT mode via `enable-ansi-support` |
