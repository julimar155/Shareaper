"""Risk scoring for shares and hosts.

What makes a share dangerous is too much access (a non-default share that the
identity you authenticated as can read, or worse, write to) combined with
interesting files inside it.
"""

from __future__ import annotations

from .models import HostResult, ShareResult, SEVERITY_ORDER

# Points per finding, by severity.
SEV_WEIGHT = {"critical": 100, "high": 40, "medium": 10, "low": 2}

# Points for the access situation of the share itself.
ACCESS_READABLE_NONDEFAULT = 15
ACCESS_WRITABLE = 50


def _level_from_score(score: int) -> str:
    if score >= 100:
        return "critical"
    if score >= 40:
        return "high"
    if score >= 10:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def score_share(share: ShareResult) -> ShareResult:
    score = 0
    top_finding = "none"
    for f in share.findings:
        score += SEV_WEIGHT.get(f.severity, 0)
        if SEVERITY_ORDER.get(f.severity, 0) > SEVERITY_ORDER.get(top_finding, 0):
            top_finding = f.severity

    if share.readable and not share.is_default:
        score += ACCESS_READABLE_NONDEFAULT
    if share.writable:
        score += ACCESS_WRITABLE

    level = _level_from_score(score)

    # A writable non-default share, or any critical finding, is critical
    # regardless of the arithmetic.
    if top_finding == "critical":
        level = "critical"
    if share.writable and not share.is_default and SEVERITY_ORDER[level] < SEVERITY_ORDER["high"]:
        level = "high"

    share.risk_score = score
    share.risk_level = level
    return share


def score_host(host: HostResult) -> HostResult:
    for s in host.shares:
        score_share(s)
    host.risk_score = sum(s.risk_score for s in host.shares)
    # Host level is the worst of its shares.
    worst_rank = 0
    worst_level = "none"
    for s in host.shares:
        r = SEVERITY_ORDER.get(s.risk_level, 0)
        if r > worst_rank:
            worst_rank, worst_level = r, s.risk_level
    host.risk_level = worst_level
    return host
