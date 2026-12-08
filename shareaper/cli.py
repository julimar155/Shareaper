"""Shareaper command-line interface."""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import sys
import time
from dataclasses import asdict

from . import __version__
from .crawler import CrawlConfig, crawl_host
from .discovery import expand_targets, filter_alive
from .models import HostResult, ScanMeta, ScanResult
from .report import write_report
from .smb import Credential, SmbUnavailable

BANNER = r"""
  ____  _
 / ___|| |__   __ _ _ __ ___  __ _ _ __   ___ _ __
 \___ \| '_ \ / _` | '__/ _ \/ _` | '_ \ / _ \ '__|
  ___) | | | | (_| | | |  __/ (_| | |_) |  __/ |
 |____/|_| |_|\__,_|_|  \___|\__,_| .__/ \___|_|
                                  |_|
  Linux-native SMB share hunter  ::  v%s
""" % __version__


def _eprint(*a, **k):
    print(*a, file=sys.stderr, **k)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="shareaper",
        description="Hunt SMB shares on Linux and render a rich HTML dashboard.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  # no credentials (null + guest), full report
  shareaper 10.0.0.0/24 -o report.html

  # authenticated with password
  shareaper 10.0.0.0/24 -d CORP -u jdoe -p 'Passw0rd!' -o report.html

  # pass-the-hash, test write access too
  shareaper targets.txt -d CORP -u svc -H :aad3b4...:31d6cf... --test-write

  # just see the dashboard with demo data
  shareaper --demo -o demo.html
""")
    p.add_argument("targets", nargs="*",
                   help="IP / CIDR / range / hostname / @file (space or comma separated)")

    auth = p.add_argument_group("authentication (omit all for anonymous/null session)")
    auth.add_argument("-u", "--user", default="", help="username")
    auth.add_argument("-p", "--password", default="", help="password")
    auth.add_argument("-d", "--domain", default="", help="domain / workgroup")
    auth.add_argument("-H", "--hash", default="", metavar="[LM:]NT",
                      help="NTLM hash for pass-the-hash")
    auth.add_argument("--guest", action="store_true",
                      help="authenticate as guest instead of a null session")
    auth.add_argument("-k", "--kerberos", action="store_true",
                      help="use Kerberos auth (needs KRB5CCNAME or -p/-H)")
    auth.add_argument("--aes", default="", help="AES key for Kerberos")
    auth.add_argument("--dc-ip", default="", help="KDC / domain controller IP")

    scan = p.add_argument_group("scanning")
    scan.add_argument("--port", type=int, default=445)
    scan.add_argument("--timeout", type=int, default=8, help="SMB timeout (s)")
    scan.add_argument("-t", "--threads", type=int, default=16,
                      help="concurrent hosts (default 16)")
    scan.add_argument("--discover", choices=["tcp", "netexec", "none"],
                      default="tcp",
                      help="host liveness method: built-in TCP/445 (default), "
                           "NetExec (nxc), or none")
    scan.add_argument("--no-ping", action="store_true",
                      help="alias for --discover none")
    scan.add_argument("--ping-timeout", type=float, default=2.0)

    disc = p.add_argument_group("Active Directory discovery (LDAP)")
    disc.add_argument("--from-ldap", action="store_true",
                      help="enumerate target hosts from AD computer objects "
                           "(needs -d, credentials and a DC via --dc-ip or a target)")
    disc.add_argument("--ldap-os", default="",
                      help="only keep computers whose OS contains this string")
    disc.add_argument("--include-disabled", action="store_true",
                      help="include disabled computer accounts from LDAP")

    crawl = p.add_argument_group("crawl & triage")
    crawl.add_argument("--max-depth", type=int, default=6)
    crawl.add_argument("--max-files", type=int, default=25000,
                       help="max files walked per share")
    crawl.add_argument("--max-size", type=int, default=1_000_000,
                       help="max file size (bytes) to read for content rules")
    crawl.add_argument("--no-content", action="store_true",
                       help="disable content inspection (name/extension rules only)")
    crawl.add_argument("--no-entropy", action="store_true",
                       help="disable entropy-based secret detection (keeps provider rules)")
    crawl.add_argument("--test-write", action="store_true",
                       help="probe write access (intrusive: creates a temp dir)")
    crawl.add_argument("--walk-default", action="store_true",
                       help="also crawl default shares (C$, ADMIN$, ...)")

    out = p.add_argument_group("output")
    out.add_argument("-o", "--output", default="shareaper-report.html",
                     help="HTML dashboard path (default: shareaper-report.html)")
    out.add_argument("--json", dest="json_out", default="",
                     help="also write raw results as JSON")
    out.add_argument("-q", "--quiet", action="store_true")

    p.add_argument("--demo", action="store_true",
                   help="generate a dashboard from built-in demo data and exit")
    p.add_argument("--version", action="version", version=f"Shareaper {__version__}")
    return p


def _make_cred(args) -> Credential:
    lm, nt = Credential.parse_hash(args.hash)
    user = args.user
    if args.guest and not user:
        user = "guest"
    return Credential(
        username=user, password=args.password, domain=args.domain,
        lmhash=lm, nthash=nt, kerberos=args.kerberos,
        aeskey=args.aes, kdc_host=args.dc_ip,
    )


def run(argv=None) -> int:
    args = build_parser().parse_args(argv)
    log = (lambda *a: None) if args.quiet else _eprint

    if args.demo:
        from .sample_data import demo_scan
        scan = demo_scan()
        write_report(scan, args.output)
        log(f"[+] Demo dashboard written to {args.output}")
        if args.json_out:
            _write_json(scan, args.json_out)
        return 0

    if not args.targets and not args.from_ldap:
        build_parser().print_help()
        return 2

    log(BANNER)
    cred = _make_cred(args)
    cfg = CrawlConfig(
        max_depth=args.max_depth, max_files_per_share=args.max_files,
        content_scan=not args.no_content, entropy=not args.no_entropy,
        max_content_size=args.max_size,
        test_write=args.test_write, walk_default_shares=args.walk_default,
    )

    hosts = expand_targets(args.targets) if args.targets else []
    if hosts:
        log(f"[*] {len(hosts)} target host(s) after expansion")

    # --- Active Directory discovery via LDAP ---
    if args.from_ldap:
        dc = args.dc_ip or (hosts[0] if hosts else "")
        if not dc:
            _eprint("[!] --from-ldap needs a DC via --dc-ip or a target host")
            return 2
        if cred.is_anonymous:
            _eprint("[!] --from-ldap needs credentials (-u/-p, -H, or -k)")
            return 2
        log(f"[*] Enumerating AD computers via LDAP on {dc} ...")
        try:
            from .ldap_discovery import enumerate_computers
            comps = enumerate_computers(
                dc, cred, only_enabled=not args.include_disabled,
                os_filter=args.ldap_os or None,
            )
        except Exception as exc:
            _eprint(f"[!] LDAP discovery failed: {exc}")
            return 3
        log(f"[*] {len(comps)} computer object(s) from AD")
        for c in comps:
            if c.host not in hosts:
                hosts.append(c.host)

    if not hosts:
        log("[!] No targets. Exiting.")
        return 1

    # --- host liveness ---
    method = "none" if args.no_ping else args.discover
    if method == "tcp":
        log(f"[*] Probing TCP/{args.port} ...")
        hosts = filter_alive(hosts, port=args.port, timeout=args.ping_timeout)
        log(f"[*] {len(hosts)} host(s) with {args.port} open")
    elif method == "netexec":
        log("[*] Discovering responsive hosts via NetExec ...")
        try:
            from .netexec_discovery import discover_ips
            hosts = discover_ips(hosts, cred=cred)
        except FileNotFoundError as exc:
            _eprint(f"[!] {exc}")
            _eprint("[*] Falling back to built-in TCP/445 probe")
            hosts = filter_alive(hosts, port=args.port, timeout=args.ping_timeout)
        log(f"[*] {len(hosts)} responsive host(s)")

    if not hosts:
        log("[!] No reachable hosts. Exiting.")
        return 1

    started = time.time()
    results: list[HostResult] = []

    def _done(host: str, sr):
        if sr.type == "DISK" and (sr.readable or sr.findings):
            lvl = sr.risk_level
            tag = f"[{lvl}]" if lvl != "none" else ""
            log(f"    {host:<16} {sr.name:<20} "
                f"{'RW' if sr.writable else ('R' if sr.readable else '-'):<3} "
                f"{len(sr.findings)} findings {tag}")

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
            futs = {
                pool.submit(crawl_host, h, cred, cfg, args.port, args.timeout, _done): h
                for h in hosts
            }
            for fut in concurrent.futures.as_completed(futs):
                host = futs[fut]
                try:
                    res = fut.result()
                except SmbUnavailable as exc:
                    _eprint(f"[!] {exc}")
                    return 3
                except Exception as exc:
                    res = HostResult(host=host, port_open=True, error=str(exc))
                results.append(res)
                if res.error:
                    log(f"[!] {host} {res.error}")
                else:
                    log(f"[+] {host} done "
                        f"({len([s for s in res.shares if s.type=='DISK'])} shares, "
                        f"risk={res.risk_level})")
    except KeyboardInterrupt:
        _eprint("\n[!] Interrupted, writing partial report ...")

    finished = time.time()

    # --- auth summary: make "did the creds work?" obvious ---
    if not cred.is_anonymous and results:
        login_fail = [r for r in results
                      if r.error and r.error.startswith("login failed")]
        other_err = [r for r in results
                     if r.error and not r.error.startswith("login failed")]
        auth_ok = [r for r in results if not r.error]
        log(f"[*] Auth ({cred.auth_label}): {len(auth_ok)} ok, "
            f"{len(login_fail)} login failed, {len(other_err)} other error(s)")
        if auth_ok and not login_fail:
            pass  # creds accepted everywhere we connected
        elif login_fail and not auth_ok:
            _eprint("[!] Every host rejected these credentials. Check -u / -p / "
                    "-d (domain), e.g. NETBIOS vs FQDN, or escape the password.")
        elif login_fail:
            ex = login_fail[0].error.split(":", 1)[-1].strip()
            _eprint(f"[!] {len(login_fail)} host(s) rejected the credentials "
                    f"(e.g. {ex}); {len(auth_ok)} accepted them.")

    results.sort(key=lambda h: h.risk_score, reverse=True)

    meta = ScanMeta(
        version=__version__, started=started, finished=finished,
        mode="auth" if not cred.is_anonymous else "unauth",
        auth_summary=_auth_summary(cred),
        targets=" ".join(args.targets),
        command="shareaper " + " ".join(argv or sys.argv[1:]),
        write_tested=args.test_write, content_scanned=not args.no_content,
    )
    scan = ScanResult(meta=meta, hosts=results)

    write_report(scan, args.output)
    log(f"\n[+] Dashboard: {args.output}")
    if args.json_out:
        _write_json(scan, args.json_out)
        log(f"[+] JSON:      {args.json_out}")

    total_f = sum(len(s.findings) for h in results for s in h.shares)
    crit = sum(1 for h in results for s in h.shares for f in s.findings
               if f.severity == "critical")
    log(f"[+] {len(results)} hosts, {total_f} findings ({crit} critical) "
        f"in {finished - started:.1f}s")
    return 0


def _auth_summary(cred: Credential) -> str:
    if cred.is_anonymous:
        return "anonymous / null session"
    label = cred.auth_label
    who = f"{cred.domain}\\{cred.username}" if cred.domain else cred.username
    return f"{who} ({label})"


def _write_json(scan: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(scan.to_dict(), fh, indent=2, default=str)


def main() -> None:
    sys.exit(run())


if __name__ == "__main__":
    main()
