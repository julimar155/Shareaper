"""Triage rules: decide which files are interesting and how loud to be.

Two kinds of signal, both Snaffler-inspired:

* **name rules** - match on filename / extension / path. Cheap; always run.
* **content rules** - regexes run against the first N bytes of text-like files.
  Only run when content scanning is enabled and the file is small enough.

A rule never downloads anything by itself; the crawler decides whether a file
is worth reading based on :func:`wants_content`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .models import Finding, worst


@dataclass
class NameRule:
    id: str
    name: str
    severity: str
    category: str
    exts: tuple[str, ...] = ()           # matched against the file extension
    name_res: tuple[str, ...] = ()       # regex against the bare filename
    path_res: tuple[str, ...] = ()       # regex against the full relative path
    _compiled_name: list = field(default_factory=list, repr=False)
    _compiled_path: list = field(default_factory=list, repr=False)

    def compile(self) -> "NameRule":
        self._compiled_name = [re.compile(r, re.I) for r in self.name_res]
        self._compiled_path = [re.compile(r, re.I) for r in self.path_res]
        return self

    def match(self, filename: str, relpath: str, ext: str) -> Optional[str]:
        if ext and ext in self.exts:
            return f"extension .{ext}"
        for rx in self._compiled_name:
            if rx.search(filename):
                return f"name ~ /{rx.pattern}/"
        for rx in self._compiled_path:
            if rx.search(relpath):
                return f"path ~ /{rx.pattern}/"
        return None


@dataclass
class ContentRule:
    id: str
    name: str
    severity: str
    category: str
    pattern: str
    _rx: Optional[re.Pattern] = field(default=None, repr=False)

    def compile(self) -> "ContentRule":
        self._rx = re.compile(self.pattern, re.I)
        return self

    def search(self, text: str) -> Optional[str]:
        m = self._rx.search(text)
        if not m:
            return None
        snippet = m.group(0)
        if len(snippet) > 80:
            snippet = snippet[:77] + "..."
        return snippet


# --------------------------------------------------------------------------- #
# Name rules - ordered roughly by how much we care.
# --------------------------------------------------------------------------- #
NAME_RULES: list[NameRule] = [
    NameRule("key-private", "Private key material", "critical", "private-key",
             exts=("pem", "key", "ppk", "pfx", "p12", "pkcs12", "jks", "keystore"),
             name_res=(r"^id_(rsa|dsa|ecdsa|ed25519)$", r"\.asc$")),
    NameRule("keepass", "KeePass database", "critical", "password-vault",
             exts=("kdbx", "kdb")),
    NameRule("cloud-creds", "Cloud / CLI credentials", "critical", "credentials",
             name_res=(r"^credentials$", r"^\.npmrc$", r"^\.pypirc$",
                       r"^\.git-credentials$", r"^\.dockercfg$", r"^config\.json$"),
             path_res=(r"\.aws\\credentials", r"\.azure\\", r"\.kube\\config",
                       r"\.ssh\\")),
    NameRule("win-unattend", "Windows provisioning secrets", "high", "credentials",
             name_res=(r"^unattend\.xml$", r"^autounattend\.xml$",
                       r"^sysprep\.(inf|xml)$", r"^vnc\.ini$")),
    NameRule("web-config", "Web app config (may hold conn strings)", "high", "config",
             name_res=(r"^web\.config$", r"^app\.config$", r"^wp-config\.php$",
                       r"^settings\.py$", r"^application\.properties$",
                       r"^\.env(\.|$)")),
    NameRule("vpn-rdp", "Remote access profile", "high", "remote-access",
             exts=("ovpn", "rdp", "rdg")),
    NameRule("backup", "Backup / database dump", "medium", "backup",
             exts=("bak", "bkf", "vhd", "vhdx", "vmdk", "mdf", "ldf",
                   "dmp", "dump", "sql", "sqlite", "db", "old", "tmp")),
    NameRule("script", "Script (often embeds secrets)", "medium", "script",
             exts=("ps1", "psm1", "bat", "cmd", "vbs", "sh", "pl", "py")),
    NameRule("config-generic", "Generic config file", "low", "config",
             exts=("config", "conf", "ini", "cfg", "yml", "yaml",
                   "json", "xml", "properties", "toml")),
    NameRule("office", "Office / PDF document", "low", "document",
             exts=("doc", "docx", "xls", "xlsx", "xlsm", "ppt", "pptx",
                   "pdf", "csv", "one", "vsd")),
    NameRule("interesting-name", "Suggestive filename", "medium", "naming",
             name_res=(r"passw?(or)?ds?", r"secret", r"creds?", r"private",
                       r"confidential", r"backup", r"api[_-]?key", r"token")),
]

# --------------------------------------------------------------------------- #
# Content rules - run against decoded text of small text-like files.
# --------------------------------------------------------------------------- #
CONTENT_RULES: list[ContentRule] = [
    ContentRule("c-privkey", "Embedded private key", "critical", "private-key",
                r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
    ContentRule("c-aws", "AWS access key id", "critical", "credentials",
                r"AKIA[0-9A-Z]{16}"),
    ContentRule("c-connstr", "Database connection string", "high", "credentials",
                r"(?:Data Source|Server|Host)=[^;]+;(?:[^;]*;)*?Password=[^;'\"]+"),
    ContentRule("c-pwd-assign", "Hardcoded password assignment", "high", "credentials",
                r"(?:password|passwd|pwd)\s*[:=]\s*['\"]?[^\s'\";]{4,}"),
    ContentRule("c-conn-pwd", "connectionString with password", "high", "credentials",
                r"connectionstring[^\n]{0,120}?password"),
    ContentRule("c-bearer", "Bearer / API token", "medium", "credentials",
                r"(?:bearer\s+[a-z0-9._\-]{16,}|api[_-]?key\s*[:=]\s*['\"]?[a-z0-9]{16,})"),
    ContentRule("c-priv-cred", "Credential keyword in text", "low", "credentials",
                r"\b(?:username|user id|login)\b[^\n]{0,60}\b(?:password|passwd)\b"),
]

# Compile once at import.
for _r in NAME_RULES:
    _r.compile()
for _c in CONTENT_RULES:
    _c.compile()

# Extensions worth reading when content scanning is on.
TEXT_EXTS = {
    "txt", "text", "log", "md", "csv", "config", "conf", "ini", "cfg",
    "yml", "yaml", "json", "xml", "properties", "toml", "env",
    "ps1", "psm1", "bat", "cmd", "vbs", "sh", "pl", "py", "php",
    "js", "ts", "java", "cs", "rb", "go", "sql", "html", "htm", "pem", "key",
}
TEXT_EXTS_NONE = {""}  # dotfiles like ".env" sometimes carry no "extension"


def ext_of(filename: str) -> str:
    base = filename.rsplit("\\", 1)[-1]
    if "." not in base or base.startswith(".") and base.count(".") == 1:
        # ".env" -> treat the trailing part as the ext
        if base.startswith(".") and base.count(".") == 1:
            return base[1:].lower()
        return ""
    return base.rsplit(".", 1)[-1].lower()


def match_name(filename: str, relpath: str) -> Optional[tuple[NameRule, str]]:
    """Return the most severe name rule that matches, with the reason.

    Ties on severity are broken by rule order (NAME_RULES is most-interesting
    first), so the first match at the top severity wins.
    """
    from .models import SEVERITY_ORDER

    ext = ext_of(filename)
    best: Optional[tuple[NameRule, str]] = None
    best_rank = -1
    for rule in NAME_RULES:
        reason = rule.match(filename, relpath, ext)
        if reason is None:
            continue
        rank = SEVERITY_ORDER.get(rule.severity, 0)
        if rank > best_rank:
            best, best_rank = (rule, reason), rank
    return best


def wants_content(filename: str, size: int, max_size: int) -> bool:
    """Should the crawler download this file to run content rules?"""
    if size <= 0 or size > max_size:
        return False
    ext = ext_of(filename)
    return ext in TEXT_EXTS or ext in TEXT_EXTS_NONE


def scan_content(text: str) -> list[ContentRule]:
    """Return every content rule that fires on the given text."""
    hits = []
    for rule in CONTENT_RULES:
        snippet = rule.search(text)
        if snippet is not None:
            hits.append((rule, snippet))
    return hits


def build_findings(filename: str, relpath: str, size: int,
                   mtime: Optional[int], content: Optional[str],
                   use_entropy: bool = True) -> list[Finding]:
    """Combine name + content + secret signals for one file into Findings."""
    from .secrets import scan_secrets

    findings: list[Finding] = []

    nm = match_name(filename, relpath)
    if nm is not None:
        rule, reason = nm
        findings.append(Finding(
            rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
            category=rule.category, path=relpath, size=size, triage="name",
            reasons=[reason], mtime=mtime,
        ))

    if content:
        for rule, snippet in scan_content(content):
            findings.append(Finding(
                rule_id=rule.id, rule_name=rule.name, severity=rule.severity,
                category=rule.category, path=relpath, size=size, triage="content",
                reasons=[f"matched: {snippet}"], mtime=mtime,
            ))

        for hit in scan_secrets(content, use_entropy=use_entropy):
            findings.append(Finding(
                rule_id="secret-" + hit.rule_id, rule_name=hit.name,
                severity=hit.severity, category="secret", path=relpath,
                size=size, triage="secret", reasons=[f"secret: {hit.masked}"],
                mtime=mtime,
            ))

    return findings
