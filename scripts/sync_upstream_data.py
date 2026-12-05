#!/usr/bin/env python3
# The MIT License (MIT)
# Copyright (C) 2026 ssh-audit-rs contributors
# Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)
# Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)
"""Reproducibly export embedded JSON datasets and manual page from upstream ssh-audit."""

from __future__ import annotations

import argparse
import importlib
import json
import pathlib
import re
import shutil
import subprocess
import sys
import textwrap
from typing import Any


def _git_output(repo: pathlib.Path, *args: str) -> str:
    try:
        out = subprocess.check_output(
            ["git", "-C", str(repo), *args],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return out.strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown"


def _unescape_roff(text: str) -> str:
    text = text.replace(r"\fB", "").replace(r"\fI", "").replace(r"\fP", "").replace(r"\fR", "")
    text = text.replace(r"\-", "-")
    text = text.replace(r"\ ", " ")
    text = text.replace(r"\&", "")
    text = text.replace("\u2010", "-")
    return text


def render_man_page(roff_text: str, width: int = 80) -> str:
    """Render ssh-audit.1 roff source into clean plain text without external man/groff."""
    out: list[str] = []
    title = "SSH-AUDIT(1)"
    date_str = ""
    indent = 0
    in_nofill = False
    expect_tp_term = False
    tp_body = False
    para_buf: list[str] = []

    def flush_para() -> None:
        nonlocal para_buf
        if not para_buf:
            return
        raw = " ".join(s.strip() for s in para_buf if s.strip())
        para_buf = []
        if not raw:
            return
        cur_indent = " " * indent
        wrapped = textwrap.fill(
            raw,
            width=width,
            initial_indent=cur_indent,
            subsequent_indent=cur_indent,
            break_long_words=False,
            break_on_hyphens=False,
        )
        out.append(wrapped)

    lines = roff_text.splitlines()
    for line in lines:
        if line.startswith(".TH "):
            parts = re.findall(r'"([^"]*)"|(\S+)', line[4:])
            tokens = [a or b for a, b in parts]
            if len(tokens) >= 2:
                title = f"{tokens[0]}({tokens[1]})"
            if len(tokens) >= 3:
                date_str = tokens[2]
            header_mid = "General Commands Manual"
            pad = max(1, (width - len(title) * 2 - len(header_mid)) // 2)
            right_pad = max(1, width - len(title) * 2 - len(header_mid) - pad)
            out.append(f"{title}{' ' * pad}{header_mid}{' ' * right_pad}{title}")
            out.append("")
            continue

        if line.startswith(".SH "):
            flush_para()
            tp_body = False
            expect_tp_term = False
            indent = 0
            heading = _unescape_roff(line[4:].strip().strip('"'))
            if out and out[-1] != "":
                out.append("")
            out.append(heading)
            indent = 7
            continue

        if line.startswith(".TP"):
            flush_para()
            if out and out[-1] != "":
                out.append("")
            expect_tp_term = True
            tp_body = False
            indent = 7
            continue

        if line in (".PP", ".LP"):
            flush_para()
            tp_body = False
            expect_tp_term = False
            indent = 7
            if out and out[-1] != "":
                out.append("")
            continue

        if line == ".br":
            flush_para()
            if expect_tp_term:
                expect_tp_term = False
                tp_body = True
                indent = 14
            continue

        if line == ".RS":
            flush_para()
            indent += 7
            continue

        if line == ".RE":
            flush_para()
            indent = max(7, indent - 7)
            continue

        if line == ".nf":
            flush_para()
            in_nofill = True
            continue

        if line == ".fi":
            in_nofill = False
            continue

        if line.startswith(".B "):
            text = _unescape_roff(line[3:].strip())
            if expect_tp_term:
                out.append(f"{' ' * 7}{text}")
                expect_tp_term = False
                tp_body = True
                indent = 14
            else:
                para_buf.append(text)
            continue

        if line.startswith(".RI "):
            parts = re.findall(r'"([^"]*)"|(\S+)', line[4:])
            text = _unescape_roff("".join(a or b for a, b in parts))
            para_buf.append(text)
            continue

        if line.startswith(".\\" + '"') or line.startswith('.\''):
            continue

        cleaned = _unescape_roff(line)
        if in_nofill:
            out.append(f"{' ' * indent}{cleaned}" if cleaned else "")
            continue

        if cleaned == "":
            flush_para()
            if out and out[-1] != "":
                out.append("")
            continue

        if expect_tp_term:
            out.append(f"{' ' * 7}{cleaned.strip()}")
            expect_tp_term = False
            tp_body = True
            indent = 14
        elif tp_body and (cleaned.startswith("  ") or cleaned.startswith("\t")):
            flush_para()
            out.append(f"{' ' * indent}{cleaned}")
        else:
            para_buf.append(cleaned)

    flush_para()
    if date_str:
        out.append("")
        pad = max(1, (width - len(title) - len(date_str)) // 2)
        right_pad = max(1, width - len(title) - len(date_str) - pad)
        out.append(f"{' ' * pad}{date_str}{' ' * right_pad}{title}")

    note = (
        "NOTE: ssh-audit-rs is an independent native Rust port of jtesta/ssh-audit.\n"
        "Active load-generation and DoS options (--dheat, --conn-rate-test, and the\n"
        "default connection rate test) are intentionally disabled and unsupported.\n\n"
    )
    return note + "\n".join(out).rstrip() + "\n"


def export_data(upstream_dir: pathlib.Path, out_dir: pathlib.Path, man_out: pathlib.Path | None) -> None:
    src_dir = upstream_dir / "src"
    if not (src_dir / "ssh_audit" / "ssh2_kexdb.py").is_file():
        raise SystemExit(f"Upstream ssh-audit source not found under: {src_dir}")

    sys.path.insert(0, str(src_dir))
    globals_mod = importlib.import_module("ssh_audit.globals")
    kexdb_mod = importlib.import_module("ssh_audit.ssh2_kexdb")
    policies_mod = importlib.import_module("ssh_audit.builtin_policies")
    guides_mod = importlib.import_module("ssh_audit.hardening_guides")

    version = str(globals_mod.VERSION)
    commit_sha = _git_output(upstream_dir, "rev-parse", "HEAD")

    meta = {
        "source_repository": "https://github.com/jtesta/ssh-audit",
        "license": "MIT",
        "copyright": [
            "Copyright (C) 2017-2026 Joe Testa (jtesta@positronsecurity.com)",
            "Copyright (C) 2017 Andris Raugulis (moo@arthepsy.eu)",
        ],
        "upstream_version": version,
        "upstream_commit": commit_sha,
    }

    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. SSH2_KexDB (preserve insertion order via arrays of entries)
    master_db: dict[str, dict[str, list[list[str | None]]]] = kexdb_mod.SSH2_KexDB.MASTER_DB
    categories: dict[str, list[dict[str, Any]]] = {}
    for cat in ("kex", "key", "enc", "mac"):
        entries: list[dict[str, Any]] = []
        for name, desc in master_db[cat].items():
            versions = list(desc[0]) if len(desc) >= 1 else []
            fail = [x for x in desc[1] if x is not None] if len(desc) >= 2 else []
            warn = [x for x in desc[2] if x is not None] if len(desc) >= 3 else []
            info = [x for x in desc[3] if x is not None] if len(desc) >= 4 else []
            entries.append(
                {
                    "name": name,
                    "versions": versions,
                    "fail": fail,
                    "warn": warn,
                    "info": info,
                }
            )
        categories[cat] = entries

    kexdb_payload = {
        "metadata": meta,
        "fail_unknown": kexdb_mod.SSH2_KexDB.FAIL_UNKNOWN,
        "kex": categories["kex"],
        "key": categories["key"],
        "enc": categories["enc"],
        "mac": categories["mac"],
    }
    (out_dir / "ssh2_kexdb.json").write_text(
        json.dumps(kexdb_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    # 2. Built-in policies (preserve insertion order)
    builtin_policies: dict[str, dict[str, Any]] = policies_mod.BUILTIN_POLICIES
    policy_list: list[dict[str, Any]] = []
    for full_name, p in builtin_policies.items():
        hk_sizes = p.get("hostkey_sizes")
        normalized_hk: dict[str, dict[str, Any]] | None = None
        if hk_sizes is not None:
            normalized_hk = {}
            for k in sorted(hk_sizes.keys()):
                v = hk_sizes[k]
                entry: dict[str, Any] = {"hostkey_size": int(v["hostkey_size"])}
                if "ca_key_type" in v:
                    entry["ca_key_type"] = str(v["ca_key_type"])
                if "ca_key_size" in v:
                    entry["ca_key_size"] = int(v["ca_key_size"])
                normalized_hk[k] = entry

        dh_sizes = p.get("dh_modulus_sizes")
        normalized_dh = (
            {k: int(dh_sizes[k]) for k in sorted(dh_sizes.keys())}
            if dh_sizes is not None
            else None
        )

        policy_list.append(
            {
                "full_name": full_name,
                "version": str(p["version"]),
                "changelog": str(p["changelog"]),
                "banner": p["banner"],
                "compressions": p["compressions"],
                "host_keys": p["host_keys"],
                "optional_host_keys": p["optional_host_keys"],
                "kex": p["kex"],
                "ciphers": p["ciphers"],
                "macs": p["macs"],
                "hostkey_sizes": normalized_hk,
                "dh_modulus_sizes": normalized_dh,
                "allow_hostkey_subset_and_reordering": bool(
                    p.get("allow_hostkey_subset_and_reordering", False)
                ),
                "allow_algorithm_subset_and_reordering": bool(
                    p.get("allow_algorithm_subset_and_reordering", False)
                ),
                "allow_larger_keys": bool(p.get("allow_larger_keys", False)),
                "server_policy": bool(p["server_policy"]),
            }
        )

    policies_payload = {
        "metadata": meta,
        "policies": policy_list,
    }
    (out_dir / "builtin_policies.json").write_text(
        json.dumps(policies_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    # 3. Hardening guides
    raw_guides: dict[str, list[dict[str, Any]]] = guides_mod.Hardening_Guides.HARDENING_GUIDES
    platforms_list: list[dict[str, Any]] = []
    for platform, guides in raw_guides.items():
        platforms_list.append(
            {
                "platform": platform,
                "guides": [
                    {
                        "server_guide": bool(g["server_guide"]),
                        "version": int(g["version"]),
                        "version_date": str(g["version_date"]),
                        "change_log": str(g["change_log"]),
                        "notes": str(g["notes"]),
                        "commands": [
                            {
                                "heading": str(c["heading"]),
                                "comment": str(c["comment"]),
                                "command": str(c["command"]),
                            }
                            for c in g["commands"]
                        ],
                    }
                    for g in guides
                ],
            }
        )

    guides_payload = {
        "metadata": meta,
        "platforms": platforms_list,
    }
    (out_dir / "hardening_guides.json").write_text(
        json.dumps(guides_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    # 4. Man page
    man_src = upstream_dir / "ssh-audit.1"
    if not man_src.is_file():
        raise SystemExit(f"Upstream man page not found: {man_src}")
    roff = man_src.read_text(encoding="utf-8")
    (out_dir / "manual.txt").write_text(
        render_man_page(roff),
        encoding="utf-8",
        newline="\n",
    )
    if man_out is not None:
        man_out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(man_src, man_out)

    print(
        f"Exported upstream {version} ({commit_sha}): "
        f"kex={len(categories['kex'])}, key={len(categories['key'])}, "
        f"enc={len(categories['enc'])}, mac={len(categories['mac'])}, "
        f"policies={len(policy_list)}, guide_platforms={len(platforms_list)}, "
        f"guide_entries={sum(len(p['guides']) for p in platforms_list)}"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Export upstream ssh-audit datasets to JSON.")
    parser.add_argument("--upstream", required=True, type=pathlib.Path, help="Path to upstream ssh-audit repo")
    parser.add_argument("--out", default=pathlib.Path("data"), type=pathlib.Path, help="Output data directory")
    parser.add_argument("--man-out", default=pathlib.Path("docs/ssh-audit.1"), type=pathlib.Path, help="Output roff man page path")
    args = parser.parse_args()
    export_data(args.upstream, args.out, args.man_out)


if __name__ == "__main__":
    main()
