# Embedded Upstream Data

Files in this directory are exported verbatim from the pinned release of
<https://github.com/jtesta/ssh-audit> (`v3.9.0`, commit
`dbf8b696331925ce7d4dbf72cb93faf3968397aa`) under the MIT License
(Copyright 2017–2026 Joe Testa; Copyright 2017 Andris Raugulis).

- `ssh2_kexdb.json` — SSHv2 algorithm security database (`kex`, `key`, `enc`, `mac`).
- `builtin_policies.json` — official built-in server and client policies.
- `hardening_guides.json` — built-in OS hardening guides and changelogs.
- `manual.txt` — pre-rendered 80-column text of `ssh-audit.1` used by `-m`/`--manual`.

Do not edit these files manually; regenerate them with `scripts/sync_upstream_data.py`.
See `UPSTREAM.md` for details.
