#!/usr/bin/env python3
"""Check whether SSH connections will actually use post-quantum key exchange.

`ssh -Q kex` only lists what a binary *can* do. What goes on the wire is the
effective KexAlgorithms list (`ssh -G <host>` for clients, `sshd -T` for
servers) and, ultimately, the negotiated algorithm in `ssh -v` output.
pq-ssh-check reads those dumps and gives one verdict per host:

  PQ-FIRST             a post-quantum kex is first in the effective list
  PQ-NOT-FIRST         PQ is offered, but a classical kex is listed first
  CLASSICAL-ONLY       no post-quantum kex in the effective list
  PQ-NEGOTIATED        a live `ssh -v` log negotiated a PQ kex
  CLASSICAL-NEGOTIATED a live log negotiated a classical kex (recorded
                       traffic is exposed to harvest-now-decrypt-later)
  UNKNOWN              no kex information found in the input

Post-quantum kex names follow OpenSSH's pq.html: mlkem768x25519-sha256
(9.9+, default since 10.0) and sntrup761x25519-sha512@openssh.com
(9.0+ default), plus the ML-KEM hybrid draft names used by other stacks.
Stdlib only, offline: it never opens a network connection.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

PQ_KEX = {
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512@openssh.com",
    "sntrup761x25519-sha512",
    "mlkem768nistp256-sha256",
    "mlkem1024nistp384-sha384",
    "mlkem768nistp256-sha256@openssh.com",
}

KEX_LINE_RE = re.compile(r"^\s*kexalgorithms[\s=]+(\S+)", re.I | re.M)
WARN_LINE_RE = re.compile(r"^\s*warnweakcrypto[\s=]+(.+)$", re.I | re.M)
NEGOTIATED_RE = re.compile(r"kex:\s*algorithm:\s*(\S+)")
VERSION_RE = re.compile(r"OpenSSH[_ ](\d+)\.(\d+)")


@dataclass
class HostResult:
    source: str
    verdict: str
    first_kex: str
    pq_offered: list[str]
    negotiated: str
    warning_silenced: bool
    openssh_version: str
    advice: str


def parse_dump(text: str, source: str) -> HostResult:
    kex_list: list[str] = []
    m = KEX_LINE_RE.search(text)
    if m:
        kex_list = [k.strip() for k in m.group(1).split(",") if k.strip()]
    negotiated = ""
    m = NEGOTIATED_RE.search(text)
    if m:
        negotiated = m.group(1).strip()
    silenced = False
    m = WARN_LINE_RE.search(text)
    if m and "no-pq-kex" in m.group(1):
        silenced = True
    version = ""
    m = VERSION_RE.search(text)
    if m:
        version = f"{m.group(1)}.{m.group(2)}"

    pq_offered = [k for k in kex_list if k in PQ_KEX]
    first = kex_list[0] if kex_list else ""

    if negotiated:
        if negotiated in PQ_KEX:
            verdict, advice = "PQ-NEGOTIATED", "live connection used a post-quantum kex"
        else:
            verdict = "CLASSICAL-NEGOTIATED"
            advice = "upgrade the server to OpenSSH 9.0+ (sntrup761) or 9.9+ (mlkem768)"
    elif kex_list:
        if first in PQ_KEX:
            verdict, advice = "PQ-FIRST", "post-quantum kex is offered first"
        elif pq_offered:
            verdict = "PQ-NOT-FIRST"
            advice = "move the PQ kex to the front of KexAlgorithms; the peer may pick the classical one first"
        else:
            verdict = "CLASSICAL-ONLY"
            advice = "no PQ kex offered: upgrade OpenSSH or check KexAlgorithms has not disabled it"
    else:
        verdict = "UNKNOWN"
        advice = "no kex data: capture `ssh -G <host>`, `sshd -T`, or an `ssh -v` log"

    if silenced and verdict in ("CLASSICAL-ONLY", "CLASSICAL-NEGOTIATED"):
        advice += "; WarnWeakCrypto no-pq-kex is silencing the warning for this host"

    return HostResult(source, verdict, first, pq_offered, negotiated, silenced, version, advice)


BLOCKING = {"CLASSICAL-ONLY", "CLASSICAL-NEGOTIATED"}


def format_results(results: list[HostResult]) -> str:
    lines = [f"pq-ssh-check  {len(results)} host dump(s)"]
    lines.append(f"{'Source':<26} {'Verdict':<22} First / negotiated kex")
    lines.append("-" * 78)
    for r in results:
        shown = r.negotiated or r.first_kex or "-"
        lines.append(f"{Path(r.source).name:<26} {r.verdict:<22} {shown}")
        extra = []
        if r.pq_offered:
            extra.append("PQ offered: " + ", ".join(r.pq_offered))
        if r.openssh_version:
            extra.append(f"OpenSSH {r.openssh_version}")
        if r.warning_silenced:
            extra.append("warning silenced (WarnWeakCrypto no-pq-kex)")
        if extra:
            lines.append("    " + "; ".join(extra))
        lines.append(f"    -> {r.advice}")
    blocked = [r for r in results if r.verdict in BLOCKING]
    if blocked:
        lines.append(f"\n{len(blocked)} host(s) are classical-only: recorded traffic can be decrypted later. Fix those first.")
    else:
        lines.append("\nNo classical-only hosts found.")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check effective SSH kex lists for post-quantum readiness.")
    parser.add_argument("paths", nargs="*", help="ssh -G / sshd -T dumps, ssh_config files, or ssh -v logs")
    parser.add_argument("--demo", action="store_true", help="scan the bundled example dumps")
    parser.add_argument("--json", action="store_true", help="emit JSON")
    args = parser.parse_args(argv)

    if args.demo:
        base = Path(__file__).resolve().parent / "examples"
        files = sorted(base.glob("*.txt")) + sorted(base.glob("*.log"))
    else:
        if not args.paths:
            parser.error("give at least one dump file, or use --demo")
        files = []
        for p in args.paths:
            path = Path(p)
            if path.is_dir():
                files.extend(sorted(path.glob("*.txt")) + sorted(path.glob("*.log")))
            else:
                files.append(path)
    if not files:
        print("no input files found", file=sys.stderr)
        return 2

    results = []
    for f in files:
        if not f.exists():
            print(f"not found: {f}", file=sys.stderr)
            return 2
        results.append(parse_dump(f.read_text(encoding="utf-8", errors="replace"), str(f)))

    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        print(format_results(results))
    return 1 if any(r.verdict in BLOCKING for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
