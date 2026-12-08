# Shareaper

Linux SMB share hunter with a self-contained HTML report.

Windows already has good tooling for finding SMB shares and spotting the ones
that hand out too much access. On Linux the collectors are there (MANSPIDER,
snaffler-ng, NetExec), but nothing pulls their output into a single report you
can actually sit down and read. Shareaper covers that last part. It enumerates
shares, walks them, sorts files Snaffler-style, scores the risk, and writes the
whole thing into one offline HTML dashboard.

```
  ____  _
 / ___|| |__   __ _ _ __ ___  __ _ _ __   ___ _ __
 \___ \| '_ \ / _` | '__/ _ \/ _` | '_ \ / _ \ '__|
  ___) | | | | (_| | | |  __/ (_| | |_) |  __/ |
 |____/|_| |_|\__,_|_|  \___|\__,_| .__/ \___|_|
                                  |_|
```

---

## Features

- **Two modes, one workflow**
  - **No credentials:** anonymous/null session and `guest`, to see which shares
    and files an unauthenticated user can already read.
  - **With credentials:** password, **pass-the-hash** (`-H`), or **Kerberos**
    (`-k`), with full recursive crawling.
- **Access analysis:** per share, it checks readable / writable /
  default-vs-custom. A non-default share that your identity can read, or write
  to, is the thing worth looking at.
- **Host discovery, three ways:** a built-in TCP/445 sweep, **NetExec** (`nxc`)
  as a backend, or every domain-joined machine straight from AD over **LDAP**
  (`--from-ldap`).
- **File-type and content triage:** name/extension rules (private keys, KeePass,
  `web.config`, `unattend.xml`, cloud creds, backups, scripts and so on) plus
  content regexes (connection strings, hardcoded passwords) that run on small
  text-like files.
- **Secret detection:** provider rules (GitHub, GitLab, AWS, GCP, Slack, Stripe,
  SendGrid, Twilio, npm, PyPI, Azure, JWT, private keys) plus a Shannon-entropy
  check for generic `key = "<random blob>"` assignments. Matched secrets are
  masked, so the dashboard and JSON never carry the raw value.
- **Risk scoring:** per share and per host, across four levels (critical, high,
  medium, low).
- **Dashboard:** KPI tiles, findings by severity, shares by access, top risky
  hosts, a host-by-share risk **heatmap**, plus **findings** and **shares**
  tables you can filter and sort. One file, no external resources, dark/light.
  Exports to JSON and CSV.
- **JSON output:** machine-readable results for pipelines (`--json`).

## Install

```bash
pip install impacket            # core dependency
pip install -e .                # install the `shareaper` CLI
# or just run it in place:
python3 -m shareaper --help
```

Requires Python 3.9+.

> **`pip install -e .` fails** with *"build backend is missing the
> `build_editable` hook"*? Your `pip`/`setuptools` is too old for PEP 660
> editable installs, which is common on pentest boxes. Upgrade and retry:
>
> ```bash
> python3 -m pip install --upgrade pip setuptools wheel
> python3 -m pip install -e .
> ```
>
> Can't upgrade? Do a plain `python3 -m pip install .` (no live-edit), or just
> run it in place with `python3 -m shareaper --help`, no install needed.

## Usage

```bash
# No credentials (null + guest), full report
shareaper 10.0.0.0/24 -o report.html

# Authenticated (password)
shareaper 10.0.0.0/24 -d CORP -u jdoe -p 'Passw0rd!' -o report.html

# Pass-the-hash, also probe write access
shareaper targets.txt -d CORP -u svc -H :31d6cfe0d16ae931b73c59d7e0c089c0 --test-write

# Kerberos (uses KRB5CCNAME, or -p/-H + --dc-ip)
shareaper dc01.corp.local -k -d CORP -u jdoe --dc-ip 10.0.0.1

# Discover + enumerate the whole domain from AD (LDAP), probe via NetExec
shareaper --from-ldap -d CORP -u jdoe -p 'Passw0rd!' --dc-ip 10.0.0.1 \
          --discover netexec -o report.html

# Just see the dashboard with built-in demo data
shareaper --demo -o demo.html
```

### Host discovery

| Mode | Flag | Needs |
|------|------|-------|
| TCP/445 sweep (default) | `--discover tcp` | nothing |
| NetExec backend | `--discover netexec` | `nxc`/`netexec` on `PATH` |
| Skip liveness | `--discover none` (or `--no-ping`) | nothing |
| Enumerate from AD | `--from-ldap` | `-d` + creds + a DC (`--dc-ip` or a target) |

`--from-ldap` pulls every `computer` object's `dNSHostName` from the DC. Narrow
it with `--ldap-os "Server"`, and include tombstoned accounts with
`--include-disabled`.

### Targets

Space/comma-separated, or a file with one target per line, passed as
`targets.txt` or `@targets.txt` (both work; `#` starts a comment). Each token
may be:
`10.0.0.5`, `10.0.0.0/24`, `10.0.0.1-10.0.0.50`, `10.0.0.1-50`, or a hostname.

### Key options

| Flag | Meaning |
|------|---------|
| `-u/-p/-d` | username / password / domain |
| `-H [LM:]NT` | NTLM hash (pass-the-hash) |
| `-k`, `--aes`, `--dc-ip` | Kerberos auth |
| `--guest` | authenticate as guest instead of null session |
| `--test-write` | probe write access (intrusive: creates a temp dir) |
| `--no-content` | name/extension rules only, no file reads |
| `--no-entropy` | keep provider secret rules, drop the entropy heuristic |
| `--discover {tcp,netexec,none}` | host liveness backend |
| `--from-ldap`, `--ldap-os`, `--include-disabled` | AD discovery via LDAP |
| `--max-depth / --max-files / --max-size` | crawl limits |
| `--walk-default` | also crawl `C$`, `ADMIN$`, ... |
| `-t/--threads` | concurrent hosts (default 16) |
| `-o`, `--json` | HTML and JSON outputs |

## How it works

```
targets ──▶ discovery (TCP/445) ──▶ per-host SMB session (impacket)
         └▶ list shares ─▶ access check (read / write*)
                        └▶ recursive crawl ─▶ rules (name + content)
                                           └▶ findings ─▶ risk scoring
                                                        └▶ HTML dashboard + JSON
```

Project layout:

| Module | Responsibility |
|--------|----------------|
| `discovery.py` | target expansion + TCP/445 liveness |
| `ldap_discovery.py` | enumerate AD computer objects over LDAP |
| `netexec_discovery.py` | NetExec (`nxc`) host-discovery backend |
| `smb.py` | impacket wrapper: auth, share list, read/write test, file I/O |
| `rules.py` | name + content triage rules (Snaffler-inspired) |
| `secrets.py` | secret rules + entropy (masks values) |
| `crawler.py` | per-host orchestration and share walking |
| `scoring.py` | risk model for shares and hosts |
| `report.py` | self-contained HTML dashboard generator |
| `cli.py` | command-line interface |

## Tests

```bash
pip install pytest && pytest            # or: python3 tests/test_core.py via any runner
```

The suite runs without impacket or network access (rules, scoring, target
expansion, dashboard rendering).

## Authorized use only

Shareaper is for **authorized** security testing, red-team engagements, CTFs and
defensive assessments. Enumerating and reading file shares is intrusive, so only
run it against systems you own or have **explicit written permission** to test.
`--test-write` creates (and tries to remove) a temporary directory on writable
shares; use it only when your rules of engagement allow it.

## Roadmap

- Share ACL/DACL parsing when credentialed (effective-permissions view)
- Diffing two scans / timeline view in the dashboard
- Kerberos ccache auto-detection from `KRB5CCNAME`

## Prior art / inspiration

[PowerHuntShares](https://github.com/NetSPI/PowerHuntShares) · Snaffler /
snaffler-ng · MANSPIDER · NetExec.
