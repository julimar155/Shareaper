"""Synthetic scan result for demos and for eyeballing the dashboard offline.

Everything here is fabricated test data - clearly labelled as such so it never
masquerades as a real engagement result.
"""

from __future__ import annotations

import time

from .models import Finding, HostResult, ScanMeta, ScanResult, ShareResult
from .scoring import score_host


def _f(rule_id, rule, sev, cat, path, size, triage="name", reasons=None):
    return Finding(rule_id=rule_id, rule_name=rule, severity=sev, category=cat,
                   path=path, size=size, triage=triage,
                   reasons=reasons or ["(demo data)"])


def demo_scan() -> ScanResult:
    now = time.time()
    meta = ScanMeta(
        started=now - 184, finished=now, mode="unauth",
        auth_summary="anonymous + guest (DEMO DATA)",
        targets="10.10.20.0/24 (demo)", operator="demo",
        command="shareaper --demo", content_scanned=True,
    )

    hosts: list[HostResult] = []

    h1 = HostResult(host="10.10.20.10", hostname="FS01", os="Windows Server 2019",
                    domain="CORP", auth_used="guest", smb_signing=False, port_open=True)
    h1.shares = [
        ShareResult(name="IPC$", type="IPC", is_default=True, listable=True),
        ShareResult(name="C$", type="DISK", is_default=True, readable=False),
        ShareResult(name="Finance", type="DISK", remark="Finance dept",
                    readable=True, writable=False, listable=True,
                    files_seen=842, dirs_seen=57, bytes_seen=734003200, findings=[
                        _f("web-config", "Web app config (may hold conn strings)", "high",
                           "config", "apps\\billing\\web.config", 4211, "name"),
                        _f("c-connstr", "Database connection string", "high", "credentials",
                           "apps\\billing\\web.config", 4211, "content",
                           ["matched: Server=sql01;Database=bill;Password=Sup3rS..."]),
                        _f("backup", "Backup / database dump", "medium", "backup",
                           "archive\\payroll_2023.bak", 2411724800),
                        _f("office", "Office / PDF document", "low", "document",
                           "reports\\q4-summary.xlsx", 88211),
                    ]),
        ShareResult(name="IT-Share", type="DISK", remark="IT scratch",
                    readable=True, writable=True, listable=True,
                    files_seen=1290, dirs_seen=140, bytes_seen=1288490188, findings=[
                        _f("key-private", "Private key material", "critical", "private-key",
                           "certs\\wildcard_corp.pfx", 3920),
                        _f("script", "Script (often embeds secrets)", "medium", "script",
                           "scripts\\map_drives.ps1", 2048),
                        _f("c-pwd-assign", "Hardcoded password assignment", "high",
                           "credentials", "scripts\\map_drives.ps1", 2048, "content",
                           ["matched: $password = 'Autumn2024!'"]),
                        _f("secret-gh-pat", "GitHub personal access token", "critical",
                           "secret", "dev\\.env", 512, "secret",
                           ["secret: ghp_…yA (40 chars)"]),
                        _f("secret-entropy", "High-entropy value assigned to 'API_KEY'",
                           "medium", "secret", "dev\\.env", 512, "secret",
                           ["secret: 9f3c…2b (48 chars)"]),
                    ]),
    ]
    hosts.append(score_host(h1))

    h2 = HostResult(host="10.10.20.11", hostname="DC01", os="Windows Server 2022",
                    domain="CORP", auth_used="guest", smb_signing=True, port_open=True)
    h2.shares = [
        ShareResult(name="IPC$", type="IPC", is_default=True, listable=True),
        ShareResult(name="NETLOGON", type="DISK", remark="Logon scripts",
                    readable=True, listable=True, files_seen=12, dirs_seen=1, findings=[
                        _f("script", "Script (often embeds secrets)", "medium", "script",
                           "logon.bat", 740),
                        _f("c-pwd-assign", "Hardcoded password assignment", "high",
                           "credentials", "logon.bat", 740, "content",
                           ["matched: net use P: /user:svc_backup Backup#2022"]),
                    ]),
        ShareResult(name="SYSVOL", type="DISK", readable=True, listable=True,
                    files_seen=61, dirs_seen=9, findings=[
                        _f("win-unattend", "Windows provisioning secrets", "high",
                           "credentials", "CORP\\Policies\\{GUID}\\Machine\\unattend.xml", 5120),
                    ]),
    ]
    hosts.append(score_host(h2))

    h3 = HostResult(host="10.10.20.25", hostname="BACKUP02", os="Windows Server 2016",
                    domain="CORP", auth_used="none", smb_signing=False, port_open=True)
    h3.shares = [
        ShareResult(name="IPC$", type="IPC", is_default=True, listable=True),
        ShareResult(name="Backups", type="DISK", remark="nightly",
                    readable=True, writable=True, listable=True,
                    files_seen=503, dirs_seen=22, bytes_seen=53687091200, findings=[
                        _f("keepass", "KeePass database", "critical", "password-vault",
                           "admins\\itops.kdbx", 20480),
                        _f("backup", "Backup / database dump", "medium", "backup",
                           "sql\\crm_full.bak", 32212254720),
                        _f("cloud-creds", "Cloud / CLI credentials", "critical", "credentials",
                           "profiles\\svc-deploy\\.aws\\credentials", 310, "name"),
                        _f("secret-aws-akid", "AWS access key id", "critical", "secret",
                           "profiles\\svc-deploy\\.aws\\credentials", 310, "secret",
                           ["secret: AKIA…7E (20 chars)"]),
                    ]),
        ShareResult(name="Public", type="DISK", readable=True, writable=False,
                    listable=True, files_seen=77, dirs_seen=6, bytes_seen=10485760),
    ]
    hosts.append(score_host(h3))

    h4 = HostResult(host="10.10.20.40", hostname="WKS-DEV07", os="Windows 11",
                    domain="CORP", auth_used="none", smb_signing=False, port_open=True)
    h4.shares = [ShareResult(name="IPC$", type="IPC", is_default=True, listable=True),
                 ShareResult(name="C$", type="DISK", is_default=True, readable=False)]
    hosts.append(score_host(h4))

    h5 = HostResult(host="10.10.20.50", port_open=True, error="login failed: STATUS_ACCESS_DENIED")
    hosts.append(score_host(h5))

    return ScanResult(meta=meta, hosts=hosts)
