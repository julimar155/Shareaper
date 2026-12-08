"""Per-host orchestration: connect, enumerate shares, walk, triage.

This module turns one :class:`~shareaper.smb.SmbSession` into one
:class:`~shareaper.models.HostResult`.
"""

from __future__ import annotations

import ntpath
from dataclasses import dataclass, field

from . import rules
from .models import HostResult, ShareResult
from .scoring import score_host
from .smb import Credential, SmbSession, SmbUnavailable


@dataclass
class CrawlConfig:
    max_depth: int = 6
    max_files_per_share: int = 25000
    content_scan: bool = True
    entropy: bool = True                   # entropy-based secret detection
    max_content_size: int = 1_000_000      # bytes read per file for content rules
    content_head: int = 65536              # bytes actually decoded
    test_write: bool = False
    skip_shares: set[str] = field(default_factory=lambda: {"IPC$", "PRINT$"})
    skip_dirs: set[str] = field(default_factory=lambda: {
        "winsxs", "servicing", "$recycle.bin", "system volume information",
    })
    walk_default_shares: bool = False       # crawl C$/ADMIN$ etc.? usually noisy


def _decode(data: bytes) -> str:
    for enc in ("utf-8", "latin-1"):
        try:
            return data.decode(enc, errors="ignore")
        except Exception:
            continue
    return ""


def crawl_host(host: str, cred: Credential, cfg: CrawlConfig,
               port: int = 445, timeout: int = 8,
               on_share=None) -> HostResult:
    """Scan one host. Never raises for network issues - errors land on the result."""
    result = HostResult(host=host, port_open=True, auth_used=cred.auth_label)
    try:
        session = SmbSession(host, cred, port=port, timeout=timeout)
    except SmbUnavailable:
        raise
    try:
        session.connect()
    except Exception as exc:
        result.error = f"login failed: {exc}"
        return result

    try:
        info = session.server_info()
        result.hostname = info.get("hostname")
        result.os = info.get("os")
        result.domain = info.get("domain")
        result.smb_signing = info.get("signing")

        try:
            shares = session.list_shares()
        except Exception as exc:
            result.error = f"share enumeration failed: {exc}"
            return result

        for sinfo in shares:
            sr = ShareResult(
                name=sinfo.name, remark=sinfo.remark, type=sinfo.type,
                is_default=sinfo.is_default,
            )
            if sinfo.type != "DISK":
                result.shares.append(sr)
                if on_share:
                    on_share(host, sr)
                continue

            sr.listable = True
            sr.readable = session.can_read(sinfo.name)

            if cfg.test_write and sr.readable:
                sr.writable = session.can_write(sinfo.name)

            crawl_this = sr.readable and (
                cfg.walk_default_shares or not sr.is_default
            ) and sinfo.name.upper() not in {s.upper() for s in cfg.skip_shares}

            if crawl_this:
                try:
                    _walk_share(session, sinfo.name, sr, cfg)
                except Exception as exc:
                    sr.error = f"walk error: {exc}"

            result.shares.append(sr)
            if on_share:
                on_share(host, sr)
    finally:
        session.close()

    return score_host(result)


def _walk_share(session: SmbSession, share: str, sr: ShareResult,
                cfg: CrawlConfig) -> None:
    stack: list[tuple[str, int]] = [("", 0)]
    while stack:
        reldir, depth = stack.pop()
        try:
            entries = session.list_path(share, reldir)
        except Exception:
            continue

        for ent in entries:
            name = ent.get_longname()
            if name in (".", ".."):
                continue
            relpath = ntpath.join(reldir, name) if reldir else name

            if ent.is_directory():
                sr.dirs_seen += 1
                if name.lower() in cfg.skip_dirs:
                    continue
                if depth < cfg.max_depth:
                    stack.append((relpath, depth + 1))
                continue

            # It's a file.
            sr.files_seen += 1
            if sr.files_seen > cfg.max_files_per_share:
                sr.truncated = True
                return
            try:
                size = ent.get_filesize()
            except Exception:
                size = 0
            sr.bytes_seen += max(0, size)
            try:
                mtime = int(ent.get_mtime_epoch())
            except Exception:
                mtime = None

            content = None
            if cfg.content_scan and rules.wants_content(name, size, cfg.max_content_size):
                try:
                    raw = session.read_head(share, relpath, cfg.content_head)
                    content = _decode(raw)
                except Exception:
                    content = None

            for finding in rules.build_findings(name, relpath, size, mtime,
                                                content, use_entropy=cfg.entropy):
                sr.findings.append(finding)
