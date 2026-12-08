"""Discover target hosts from Active Directory over LDAP.

Enumerates ``computer`` objects on a domain controller and returns their
``dNSHostName`` (falling back to ``<sAMAccountName minus $>.<domain>``), so a
credentialed run can target every domain-joined machine without a CIDR sweep.

impacket is imported lazily; without it this module raises
:class:`~shareaper.smb.SmbUnavailable`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .smb import Credential, SmbUnavailable


@dataclass
class LdapComputer:
    host: str
    os: Optional[str] = None
    enabled: bool = True


def _require_ldap():
    try:
        from impacket.ldap import ldap, ldapasn1
        return ldap, ldapasn1
    except ImportError as exc:  # pragma: no cover
        raise SmbUnavailable(
            "impacket is required for LDAP discovery. Install it with:\n"
            "    pip install impacket"
        ) from exc


def base_dn_from_domain(domain: str) -> str:
    return ",".join(f"DC={part}" for part in domain.split(".") if part)


# userAccountControl bit for a disabled account.
_UAC_DISABLED = 0x0002


def enumerate_computers(dc_host: str, cred: Credential,
                        only_enabled: bool = True,
                        os_filter: Optional[str] = None) -> list[LdapComputer]:
    """Return computer objects from AD. ``dc_host`` is the DC IP/FQDN."""
    ldap, ldapasn1 = _require_ldap()

    if not cred.domain:
        raise ValueError("LDAP discovery needs a domain (-d)")
    base_dn = base_dn_from_domain(cred.domain)

    conn = None
    last_err = None
    for scheme in ("ldap", "ldaps"):
        try:
            conn = ldap.LDAPConnection(f"{scheme}://{dc_host}", base_dn, dc_host)
            if cred.kerberos:
                conn.kerberosLogin(cred.username, cred.password, cred.domain,
                                   cred.lmhash, cred.nthash, cred.aeskey,
                                   kdcHost=cred.kdc_host or dc_host)
            else:
                conn.login(cred.username, cred.password, cred.domain,
                           cred.lmhash, cred.nthash)
            break
        except Exception as exc:  # try the next scheme
            last_err = exc
            conn = None
    if conn is None:
        raise RuntimeError(f"LDAP bind failed: {last_err}")

    search_filter = "(objectCategory=computer)"
    attributes = ["dNSHostName", "sAMAccountName", "operatingSystem",
                  "userAccountControl"]
    try:
        paged = ldap.SimplePagedResultsControl(size=1000)
        resp = conn.search(searchFilter=search_filter, attributes=attributes,
                           sizeLimit=0, searchControls=[paged])
    except ldap.LDAPSearchError as exc:
        # sizeLimitExceeded still carries partial answers on some DCs.
        if "sizeLimitExceeded" in str(exc):
            resp = exc.getAnswers()  # type: ignore[attr-defined]
        else:
            raise

    computers: list[LdapComputer] = []
    for item in resp:
        if not isinstance(item, ldapasn1.SearchResultEntry):
            continue
        dns = sam = os_name = None
        uac = 0
        for attr in item["attributes"]:
            name = str(attr["type"])
            vals = attr["vals"]
            if not len(vals):
                continue
            val = str(vals[0])
            if name == "dNSHostName":
                dns = val
            elif name == "sAMAccountName":
                sam = val
            elif name == "operatingSystem":
                os_name = val
            elif name == "userAccountControl":
                try:
                    uac = int(val)
                except ValueError:
                    uac = 0

        enabled = not (uac & _UAC_DISABLED)
        if only_enabled and not enabled:
            continue
        if os_filter and (not os_name or os_filter.lower() not in os_name.lower()):
            continue

        host = dns
        if not host and sam:
            host = f"{sam.rstrip('$')}.{cred.domain}"
        if host:
            computers.append(LdapComputer(host=host, os=os_name, enabled=enabled))

    # De-dup, preserve order.
    seen, out = set(), []
    for c in computers:
        if c.host.lower() not in seen:
            seen.add(c.host.lower())
            out.append(c)
    return out
