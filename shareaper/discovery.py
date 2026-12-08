"""Target expansion and SMB liveness checks.

No external dependencies: a plain threaded TCP connect to 445 is enough to
decide whether a host is worth handing to the SMB layer.
"""

from __future__ import annotations

import concurrent.futures
import ipaddress
import os
import socket
from typing import Iterable


def expand_targets(specs: Iterable[str]) -> list[str]:
    """Expand a mix of IPs, CIDRs, ranges, hostnames and @files into hosts.

    Accepted forms per token:
      * ``10.0.0.5``              - single address
      * ``10.0.0.0/24``           - CIDR
      * ``10.0.0.1-10.0.0.50``    - inclusive range
      * ``10.0.0.1-50``           - short range (last octet)
      * ``dc01.corp.local``       - hostname (kept as-is)
      * ``@targets.txt``          - read one token per non-empty line
    """
    out: list[str] = []
    seen: set[str] = set()

    def add(h: str) -> None:
        if h and h not in seen:
            seen.add(h)
            out.append(h)

    def read_file(path: str) -> None:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if line:
                    tokens.append(line)

    tokens: list[str] = []
    for spec in specs:
        spec = spec.strip()
        if not spec:
            continue
        # Explicit @file, or a bare token that is actually a file on disk
        # (so both `shareaper targets.txt` and `shareaper @targets.txt` work).
        if spec.startswith("@"):
            read_file(spec[1:])
        elif os.path.isfile(spec):
            read_file(spec)
        else:
            tokens.extend(t for t in spec.replace(",", " ").split() if t)

    for tok in tokens:
        try:
            if "/" in tok:
                for ip in ipaddress.ip_network(tok, strict=False).hosts():
                    add(str(ip))
                continue
            if "-" in tok and _looks_like_range(tok):
                for ip in _expand_range(tok):
                    add(ip)
                continue
            # single IP or hostname
            add(tok)
        except ValueError:
            # Not parseable as a network -> treat as a hostname.
            add(tok)
    return out


def _looks_like_range(tok: str) -> bool:
    left = tok.split("-", 1)[0]
    try:
        ipaddress.ip_address(left)
        return True
    except ValueError:
        return False


def _expand_range(tok: str) -> list[str]:
    left, right = tok.split("-", 1)
    start = ipaddress.ip_address(left)
    if "." not in right:  # short form: last octet only
        base = str(start).rsplit(".", 1)[0]
        right = f"{base}.{right}"
    end = ipaddress.ip_address(right)
    if int(end) < int(start):
        start, end = end, start
    return [str(ipaddress.ip_address(i)) for i in range(int(start), int(end) + 1)]


def port_open(host: str, port: int = 445, timeout: float = 2.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except (OSError, socket.timeout):
        return False


def filter_alive(hosts: list[str], port: int = 445, timeout: float = 2.0,
                 workers: int = 64, on_result=None) -> list[str]:
    """Return the subset of hosts with ``port`` open, probed concurrently."""
    alive: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {pool.submit(port_open, h, port, timeout): h for h in hosts}
        for fut in concurrent.futures.as_completed(futs):
            host = futs[fut]
            ok = False
            try:
                ok = fut.result()
            except Exception:
                ok = False
            if on_result:
                on_result(host, ok)
            if ok:
                alive.append(host)
    return alive
