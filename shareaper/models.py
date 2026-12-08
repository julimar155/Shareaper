"""Data model for a Shareaper scan.

Everything is a plain dataclass so a full scan serialises to JSON with
``dataclasses.asdict`` and feeds straight into the dashboard generator.
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Optional

# Severity ladder, inspired by Snaffler's Black/Red/Yellow/Green triage.
SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
SEVERITIES = ["critical", "high", "medium", "low"]


def worst(a: str, b: str) -> str:
    """Return the higher of two severity labels."""
    return a if SEVERITY_ORDER.get(a, 0) >= SEVERITY_ORDER.get(b, 0) else b


@dataclass
class Finding:
    """A single interesting file (by name/path or by content)."""

    rule_id: str
    rule_name: str
    severity: str           # critical | high | medium | low
    category: str           # e.g. "private-key", "credentials", "config"
    path: str               # path relative to the share, backslash-separated
    size: int               # bytes
    triage: str             # "name" (matched on filename/path) or "content"
    reasons: list[str] = field(default_factory=list)  # human-readable hits
    mtime: Optional[int] = None  # epoch seconds, if known

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ShareResult:
    name: str
    remark: str = ""
    type: str = "DISK"           # DISK | IPC | PRINT | DEVICE | UNKNOWN
    is_default: bool = False     # ADMIN$, C$, IPC$, PRINT$, ...
    readable: bool = False       # could list the root
    writable: Optional[bool] = None   # None = not tested
    listable: bool = False       # tree connect succeeded
    files_seen: int = 0
    dirs_seen: int = 0
    bytes_seen: int = 0
    truncated: bool = False      # crawl hit a limit before finishing
    error: Optional[str] = None
    findings: list[Finding] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "none"     # critical | high | medium | low | none

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class HostResult:
    host: str
    hostname: Optional[str] = None
    port_open: bool = False
    smb_signing: Optional[bool] = None   # True = required (good), False = not required
    os: Optional[str] = None
    domain: Optional[str] = None
    auth_used: str = "none"      # none | guest | creds | hash | kerberos
    error: Optional[str] = None
    shares: list[ShareResult] = field(default_factory=list)
    risk_score: int = 0
    risk_level: str = "none"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanMeta:
    tool: str = "Shareaper"
    version: str = "0.1.0"
    started: float = 0.0
    finished: float = 0.0
    mode: str = "unauth"         # unauth | auth
    auth_summary: str = "anonymous / guest"
    targets: str = ""
    operator: str = ""
    command: str = ""
    write_tested: bool = False
    content_scanned: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanResult:
    meta: ScanMeta
    hosts: list[HostResult] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"meta": self.meta.to_dict(), "hosts": [h.to_dict() for h in self.hosts]}
