"""Registry of available collectors.

A new collector becomes part of the platform by being added here (and implementing the
`Collector` interface). The discovery-plan generator (SMPLSGHT-16) and the pipeline read
from this registry.
"""

from __future__ import annotations

from collectors.base import Collector
from collectors.certificate_transparency import CertificateTransparencyCollector
from collectors.dns_records import DNSRecordsCollector
from collectors.email_security import EmailSecurityCollector
from collectors.historical_records import HistoricalRecordsCollector
from collectors.passive_dns import PassiveDnsCollector
from collectors.securitytrails import SecurityTrailsCollector
from collectors.shodan import ShodanDnsCollector
from collectors.subdomain_takeover import SubdomainTakeoverCollector
from collectors.tech_fingerprint import TechnologyFingerprintCollector
from collectors.urlscan import UrlscanCollector
from collectors.whois_rdap import WhoisRdapCollector


def default_collectors() -> list[Collector]:
    """Instantiate the enabled collectors — all passive.

    The first group is keyless (always runs); the Phase-7 group is key-gated and SKIPs
    cleanly until a tenant configures the matching provider key (the runner turns a missing
    key into SKIPPED, never a failure). Their keys surface via `required_secret_names`.
    """
    return [
        # Keyless passive sources (MVP + Phase 2).
        DNSRecordsCollector(),
        CertificateTransparencyCollector(),
        PassiveDnsCollector(),
        WhoisRdapCollector(),
        HistoricalRecordsCollector(),
        TechnologyFingerprintCollector(),
        EmailSecurityCollector(),
        # Keyed passive providers (Phase 7) — skipped until their key is configured.
        ShodanDnsCollector(),
        SecurityTrailsCollector(),
        UrlscanCollector(),
    ]


def enrichment_collectors() -> list[Collector]:
    """Dependent collectors that run in a second pass, after subdomains are discovered.

    They receive the discovered subdomains via `context.scope["subdomains"]`, so they are
    kept out of `default_collectors` (and the discovery plan) — they have nothing to do
    until the first pass produces subdomains.
    """
    return [SubdomainTakeoverCollector()]


def required_secret_names(collectors: list[Collector] | None = None) -> list[str]:
    """The sorted, de-duplicated provider keys the given (or default) collectors may need.

    Drives the secrets manager (SMPLSGHT-11): these are the names an admin can configure
    and whose presence decides whether a key-gated collector runs or is skipped.
    """
    names: set[str] = set()
    for c in collectors or default_collectors():
        names.update(c.required_keys)
    return sorted(names)
