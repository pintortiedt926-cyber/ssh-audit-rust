# Upstream Baseline

`ssh-audit-rs` is an independent native Rust port derived from the upstream Python
`ssh-audit` project. It is **not** an official release of `jtesta/ssh-audit`.

## Pinned Release

| Field | Value |
| --- | --- |
| Repository | <https://github.com/jtesta/ssh-audit> |
| License | MIT (<https://github.com/jtesta/ssh-audit/blob/master/LICENSE>) |
| Release tag | `v3.9.0` |
| Annotated tag SHA | `c5fe4ec4ecee900a306e476db2ff9a001771877d` |
| Commit SHA | `dbf8b696331925ce7d4dbf72cb93faf3968397aa` |
| Published date | `2026-07-04T21:32:58Z` |
| Impersonated SSH banner | `SSH-2.0-OpenSSH_10.3` |

## Embedded Data Inventory

All data files in `data/` are exported verbatim from the pinned upstream tag and
embedded into the compiled binary at build time (no network access is required at runtime):

- `data/ssh2_kexdb.json` — derived from `src/ssh_audit/ssh2_kexdb.py`:
  - `kex`: 114 algorithms
  - `key`: 96 algorithms
  - `enc`: 98 algorithms
  - `mac`: 65 algorithms
  - Total: 373 algorithm records with version history, fail/warn/info ratings, and post-quantum warnings.
- `data/builtin_policies.json` — derived from `src/ssh_audit/builtin_policies.py`:
  - 60 built-in server and client policies with changelogs, host key size expectations, DH modulus expectations, optional host keys, and subset/reordering flags.
- `data/hardening_guides.json` — derived from `src/ssh_audit/hardening_guides.py`:
  - 11 platforms, 33 versioned server and client guide entries.
- `data/manual.txt` and `docs/ssh-audit.1` — derived from `ssh-audit.1`.

## Upstream Attribution

Original Python `ssh-audit` copyright holders:
- Joe Testa (`jtesta@positronsecurity.com`), 2017–2026
- Andris Raugulis (`moo@arthepsy.eu`), 2017
- Adam Russell, 2021 (man page packaging helper and CLI contributions)

See `LICENSE` for the full MIT license text.

## Updating Upstream Data

To refresh embedded datasets against a newer upstream tag or local clone:

```bash
git clone --depth 1 --branch v3.9.0 https://github.com/jtesta/ssh-audit.git /path/to/ssh-audit-upstream
python3 scripts/sync_upstream_data.py --upstream /path/to/ssh-audit-upstream --out data --man-out docs/ssh-audit.1
cargo test --locked --all-features
```

After updating:
1. Verify record counts and update `UPSTREAM.md` with the new tag, tag SHA, commit SHA, and publish date.
2. Re-run `scripts/diff_test.py` against the updated upstream checkout.
3. Update `docs/COMPATIBILITY.md` if new CLI flags, output fields, or protocol checks were introduced.
