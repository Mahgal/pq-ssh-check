# pq-ssh-check

![pq-ssh-check demo](demo.png)

**Find the SSH hosts whose recorded traffic a future quantum computer can decrypt.** pq-ssh-check reads the effective key-exchange list your hosts actually offer — `ssh -G <host>` dumps, `sshd -T` output, config files, or `ssh -v` logs — and gives one verdict per host in **0.0741 s** (median of 7 `--demo` runs, measured 2026-12-03). Stdlib only, offline: it never opens a connection.

## Why now

On 2026-12-02 the NSA told everyone to move to post-quantum cryptography now (Hacker News' top story that day), because traffic recorded today can be decrypted later — harvest now, decrypt later. OpenSSH has offered post-quantum key agreement by default since 9.0 (`sntrup761x25519-sha512`), and `mlkem768x25519-sha256` became the default in 10.0; 10.1 even warns on classical connections. But "my binary supports it" is not "my connection uses it": `ssh -Q kex` lists capability, while the effective `KexAlgorithms` list is what goes on the wire — and old config lines, appliance SSH stacks, and silenced warnings (`WarnWeakCrypto no-pq-kex`) quietly keep hosts classical. This tool checks the list that matters.

## Quick start (30 seconds, zero setup)

```bash
git clone https://github.com/Mahgal/pq-ssh-check.git
cd pq-ssh-check
python3 pq_ssh_check.py --demo                       # bundled host dumps
ssh -G myhost > myhost.txt && python3 pq_ssh_check.py myhost.txt
sudo sshd -T > server.txt && python3 pq_ssh_check.py server.txt
ssh -v myhost 2> live.log && python3 pq_ssh_check.py live.log   # negotiated kex
```

## What it shows

Real output of `python3 pq_ssh_check.py --demo` (captured verbatim to `demo.txt`):

```text
pq-ssh-check  4 host dump(s)
Source                     Verdict                First / negotiated kex
------------------------------------------------------------------------------
legacy-server.txt          CLASSICAL-ONLY         curve25519-sha256
    -> no PQ kex offered: upgrade OpenSSH or check KexAlgorithms has not disabled it
modern-client.txt          PQ-FIRST               mlkem768x25519-sha256
    PQ offered: mlkem768x25519-sha256, sntrup761x25519-sha512@openssh.com
    -> post-quantum kex is offered first
silenced-host.txt          CLASSICAL-ONLY         curve25519-sha256
    warning silenced (WarnWeakCrypto no-pq-kex)
    -> no PQ kex offered: upgrade OpenSSH or check KexAlgorithms has not disabled it; WarnWeakCrypto no-pq-kex is silencing the warning for this host
live-negotiated.log        PQ-NEGOTIATED          mlkem768x25519-sha256
    OpenSSH 10.2
    -> live connection used a post-quantum kex

2 host(s) are classical-only: recorded traffic can be decrypted later. Fix those first.
```

Before: a fleet where "we run OpenSSH 10" is assumed to mean post-quantum everywhere. After: each host classified as PQ-FIRST, PQ-NOT-FIRST (PQ offered but a classical kex listed first, so the peer may pick classical), CLASSICAL-ONLY, or by the kex a live log actually negotiated — plus a flag when someone silenced the 10.1 warning instead of fixing the host.

Exit codes: `0` when no classical-only host is found, `1` when any host is CLASSICAL-ONLY or CLASSICAL-NEGOTIATED (the demo exits 1 by design), `2` on missing input. Add `--json` for machine-readable output.

Honest boundary: this checks key *exchange*, which is what protects recorded sessions. Host-key signatures are a separate migration (a quantum attacker who can forge signatures matters for future connections, not recorded ones), and a PQ-FIRST verdict on the client list does not prove the server accepted it — feed it an `ssh -v` log for the negotiated truth.

## Tests

```bash
python3 tests/test_pq_ssh_check.py   # 15/15, stdlib only
```

Covers every verdict, the `@openssh.com` sntrup name, ML-KEM draft names, config-style `KexAlgorithms` lines, silenced warnings, version extraction, JSON output, and exit codes.

## License

MIT
