"""gitleaks-style secret detection for file contents.

Two layers:

* **provider rules** - high-precision regexes for well-known token shapes
  (GitHub, AWS, GCP, Slack, Stripe, JWT, private keys, ...). Low false-positive.
* **entropy heuristic** - catches generic ``key = "<long random blob>"``
  assignments that no provider rule knows about.

Matched secrets are **masked** before they leave this module, so the dashboard
and JSON never carry the raw credential.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def mask(secret: str) -> str:
    """Redact a secret, keeping just enough to recognise it."""
    s = secret.strip().strip("'\"")
    if len(s) <= 8:
        return s[0] + "*" * (len(s) - 1) if s else ""
    return f"{s[:4]}…{s[-2:]} ({len(s)} chars)"


@dataclass
class SecretRule:
    id: str
    name: str
    severity: str
    pattern: str
    group: int = 0            # capture group holding the secret itself
    _rx: Optional[re.Pattern] = field(default=None, repr=False)

    def compile(self) -> "SecretRule":
        self._rx = re.compile(self.pattern)
        return self

    def find(self, text: str) -> Optional[str]:
        m = self._rx.search(text)
        if not m:
            return None
        try:
            return m.group(self.group)
        except (IndexError, re.error):
            return m.group(0)


# High-precision provider rules (shapes are distinctive enough to stand alone).
SECRET_RULES: list[SecretRule] = [
    SecretRule("gh-pat", "GitHub personal access token", "critical",
               r"ghp_[A-Za-z0-9]{36}"),
    SecretRule("gh-oauth", "GitHub OAuth token", "critical", r"gho_[A-Za-z0-9]{36}"),
    SecretRule("gh-fine", "GitHub fine-grained token", "critical",
               r"github_pat_[A-Za-z0-9_]{82}"),
    SecretRule("gitlab-pat", "GitLab personal access token", "critical",
               r"glpat-[A-Za-z0-9\-_]{20}"),
    SecretRule("slack-token", "Slack token", "critical",
               r"xox[baprs]-[A-Za-z0-9-]{10,48}"),
    SecretRule("slack-webhook", "Slack webhook URL", "high",
               r"https://hooks\.slack\.com/services/T[A-Za-z0-9_/+-]{20,}"),
    SecretRule("google-api", "Google API key", "high", r"AIza[0-9A-Za-z\-_]{35}"),
    SecretRule("gcp-sa-key", "GCP service-account key id", "critical",
               r'"private_key_id"\s*:\s*"([a-f0-9]{40})"', group=1),
    SecretRule("aws-akid", "AWS access key id", "critical",
               r"(?:AKIA|ASIA|AGPA|AIDA)[0-9A-Z]{16}"),
    SecretRule("aws-secret", "AWS secret access key (assignment)", "critical",
               r"aws_secret_access_key\s*[:=]\s*['\"]?([A-Za-z0-9/+]{40})", group=1),
    SecretRule("stripe-live", "Stripe live secret key", "critical",
               r"sk_live_[0-9a-zA-Z]{24,}"),
    SecretRule("stripe-rk", "Stripe restricted key", "high",
               r"rk_live_[0-9a-zA-Z]{24,}"),
    SecretRule("sendgrid", "SendGrid API key", "critical",
               r"SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}"),
    SecretRule("twilio-sk", "Twilio API key", "high", r"SK[0-9a-fA-F]{32}"),
    SecretRule("npm-token", "npm access token", "critical", r"npm_[A-Za-z0-9]{36}"),
    SecretRule("pypi-token", "PyPI upload token", "critical",
               r"pypi-AgEIcHlwaS[A-Za-z0-9\-_]{50,}"),
    SecretRule("azure-storage", "Azure storage account key", "critical",
               r"AccountKey=([A-Za-z0-9+/]{86}==)", group=1),
    SecretRule("jwt", "JSON Web Token", "medium",
               r"eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"),
    SecretRule("priv-key", "Private key block", "critical",
               r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    SecretRule("pkcs12", "PKCS#12 / PFX header (base64)", "high",
               r"MII[A-Za-z0-9+/]{40,}"),
]

for _r in SECRET_RULES:
    _r.compile()

# Entropy heuristic: "<keyword> = <long blob>".
_ENTROPY_ASSIGN = re.compile(
    r"(?P<key>[A-Za-z0-9_\-]*(?:key|token|secret|passwd|password|api|auth|cred)[A-Za-z0-9_\-]*)"
    r"\s*[:=]\s*['\"]?(?P<val>[A-Za-z0-9+/=_\-]{20,120})",
    re.I,
)
_ENTROPY_MIN = 3.8     # bits/char; base64-ish random blobs sit well above this
_ENTROPY_MIN_LEN = 20


@dataclass
class SecretHit:
    rule_id: str
    name: str
    severity: str
    masked: str


def scan_secrets(text: str, use_entropy: bool = True) -> list[SecretHit]:
    hits: list[SecretHit] = []
    seen: set[tuple[str, str]] = set()

    for rule in SECRET_RULES:
        raw = rule.find(text)
        if raw is None:
            continue
        key = (rule.id, raw[:12])
        if key in seen:
            continue
        seen.add(key)
        masked = "present" if rule.id == "priv-key" else mask(raw)
        hits.append(SecretHit(rule.id, rule.name, rule.severity, masked))

    if use_entropy:
        for m in _ENTROPY_ASSIGN.finditer(text):
            val = m.group("val")
            if len(val) < _ENTROPY_MIN_LEN:
                continue
            if shannon_entropy(val) < _ENTROPY_MIN:
                continue
            # Skip if a provider rule already covers this blob.
            if any(h.masked != "present" and val[:4] in h.masked for h in hits):
                continue
            key = ("entropy", val[:12])
            if key in seen:
                continue
            seen.add(key)
            hits.append(SecretHit(
                "entropy", f"High-entropy value assigned to '{m.group('key')}'",
                "medium", mask(val),
            ))
    return hits
