"""Use NetExec (nxc) as an alternative host-discovery backend.

Shells out to ``nxc smb <targets>`` and parses the hosts that responded, so
Shareaper can lean on NetExec's mature SMB probing instead of its own TCP/445
check. NetExec itself is never required - if the binary is missing the caller
falls back to the built-in prober.
"""

from __future__ import annotations

import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Optional

# NetExec/CME line:  SMB  10.10.10.5  445  DC01  [*] Windows ...
_LINE = re.compile(
    r"^SMB\s+(?P<ip>\S+)\s+(?P<port>\d+)\s+(?P<name>\S+)\s+(?P<rest>.*)$"
)
_SIGNING = re.compile(r"signing:\s*(True|False)", re.I)


@dataclass
class NxcHost:
    ip: str
    name: Optional[str] = None
    signing: Optional[bool] = None
    banner: str = ""


def netexec_binary() -> Optional[str]:
    for name in ("nxc", "netexec", "crackmapexec"):
        path = shutil.which(name)
        if path:
            return path
    return None


def discover(targets: list[str], cred=None, timeout: int = 600,
             extra_args: Optional[list[str]] = None) -> list[NxcHost]:
    """Run NetExec SMB enumeration over ``targets`` and parse responders.

    ``cred`` is an optional :class:`~shareaper.smb.Credential`; when given its
    auth is passed to NetExec so signing/host facts come back authenticated.
    Raises ``FileNotFoundError`` if no NetExec binary is present.
    """
    binary = netexec_binary()
    if not binary:
        raise FileNotFoundError(
            "NetExec not found. Install it (pipx install netexec) or drop --discover netexec."
        )

    cmd = [binary, "smb", *targets]
    if cred is not None and not cred.is_anonymous:
        if cred.username:
            cmd += ["-u", cred.username]
        if cred.nthash:
            cmd += ["-H", cred.nthash]
        elif cred.password:
            cmd += ["-p", cred.password]
        if cred.domain:
            cmd += ["-d", cred.domain]
        if getattr(cred, "kerberos", False):
            cmd += ["-k"]
    if extra_args:
        cmd += extra_args

    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    out = (proc.stdout or "") + "\n" + (proc.stderr or "")

    hosts: dict[str, NxcHost] = {}
    for raw in out.splitlines():
        # NetExec colourises; strip ANSI escapes before matching.
        line = re.sub(r"\x1b\[[0-9;]*m", "", raw).strip()
        m = _LINE.match(line)
        if not m:
            continue
        ip = m.group("ip")
        rest = m.group("rest")
        sig = _SIGNING.search(rest)
        h = hosts.get(ip) or NxcHost(ip=ip)
        h.name = m.group("name") if m.group("name") not in (".", "-") else h.name
        if sig:
            h.signing = sig.group(1).lower() == "true"
        if not h.banner:
            h.banner = rest
        hosts[ip] = h
    return list(hosts.values())


def discover_ips(targets: list[str], cred=None, timeout: int = 600) -> list[str]:
    return [h.ip for h in discover(targets, cred=cred, timeout=timeout)]
