"""Smoke tests that run without impacket or any network."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from shareaper import rules                     # noqa: E402
from shareaper.discovery import expand_targets  # noqa: E402
from shareaper.report import build_dashboard    # noqa: E402
from shareaper.sample_data import demo_scan     # noqa: E402
from shareaper.scoring import score_share       # noqa: E402
from shareaper.models import ShareResult, Finding  # noqa: E402
from shareaper import secrets as sx             # noqa: E402
from shareaper.ldap_discovery import base_dn_from_domain  # noqa: E402
from shareaper import netexec_discovery as nxc  # noqa: E402


def test_expand_cidr():
    hosts = expand_targets(["10.0.0.0/30"])
    assert hosts == ["10.0.0.1", "10.0.0.2"]


def test_expand_range_short():
    hosts = expand_targets(["192.168.1.10-12"])
    assert hosts == ["192.168.1.10", "192.168.1.11", "192.168.1.12"]


def test_name_rule_private_key():
    out = rules.match_name("id_rsa", "home\\bob\\.ssh\\id_rsa")
    assert out and out[0].severity == "critical"


def test_content_rule_aws():
    hits = rules.scan_content("aws_access_key_id = AKIAIOSFODNN7EXAMPLE")
    assert any(r.id == "c-aws" for r, _ in hits)


def test_wants_content_respects_size():
    assert rules.wants_content("web.config", 500, 1_000_000)
    assert not rules.wants_content("web.config", 2_000_000, 1_000_000)
    assert not rules.wants_content("movie.iso", 500, 1_000_000)


def test_scoring_writable_nondefault_is_high():
    s = ShareResult(name="Data", type="DISK", readable=True, writable=True)
    score_share(s)
    assert s.risk_level in ("high", "critical")


def test_scoring_critical_finding():
    s = ShareResult(name="Data", type="DISK", readable=True, findings=[
        Finding("keepass", "KeePass", "critical", "password-vault", "a.kdbx", 10, "name")
    ])
    score_share(s)
    assert s.risk_level == "critical"


def test_dashboard_builds():
    html = build_dashboard(demo_scan())
    assert "<!DOCTYPE html>" in html
    assert "Shareaper" in html
    assert "application/json" in html
    assert len(html) > 10000


def test_secret_provider_github():
    raw = "ghp_" + "a" * 36
    hits = sx.scan_secrets("TOKEN=" + raw)
    gh = next(h for h in hits if h.rule_id == "gh-pat")
    assert raw not in gh.masked   # full token never exposed
    assert "…" in gh.masked       # but masked form is recognisable


def test_secret_masking_hides_value():
    raw = "ghp_" + "b" * 36
    assert raw not in sx.scan_secrets(f"x={raw}")[0].masked


def test_secret_entropy_catches_blob():
    high = "api_key = 'aZ9f3Kd82LpQ0wXyRt7Vb4Nm6Cs1Hg5Je0Uo2Ai'"
    assert any(h.rule_id == "entropy" for h in sx.scan_secrets(high))
    low = "api_key = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaa'"  # low entropy -> ignored
    assert not any(h.rule_id == "entropy" for h in sx.scan_secrets(low))


def test_secret_private_key_not_leaked():
    hits = sx.scan_secrets("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n")
    pk = next(h for h in hits if h.rule_id == "priv-key")
    assert pk.masked == "present"


def test_build_findings_tags_secret_category():
    fs = rules.build_findings(".env", "app\\.env", 100, None,
                              "AWS=AKIAIOSFODNN7EXAMPLE")
    assert any(f.category == "secret" and f.triage == "secret" for f in fs)


def test_ldap_base_dn():
    assert base_dn_from_domain("corp.local") == "DC=corp,DC=local"
    assert base_dn_from_domain("a.b.c") == "DC=a,DC=b,DC=c"


def test_netexec_line_parsing():
    sample = (
        "SMB  10.0.0.5  445  DC01  [*] Windows Server 2022 (signing:True) (SMBv1:False)\n"
        "SMB  10.0.0.6  445  FS01  [*] Windows 10 (signing:False)\n"
        "garbage line that should be ignored\n"
    )
    hosts = {}
    import re
    for line in sample.splitlines():
        m = nxc._LINE.match(line.strip())
        if m:
            hosts[m.group("ip")] = m.group("name")
    assert hosts == {"10.0.0.5": "DC01", "10.0.0.6": "FS01"}
