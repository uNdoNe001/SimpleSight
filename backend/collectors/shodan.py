"""Shodan DNS-domain collector (Phase 7 · SMPLSGHT-75).

Reads Shodan's DNS-database view of a domain — the subdomains and DNS records Shodan has
already observed — and emits in-scope subdomains and IP addresses. Passive: it queries
Shodan's own dataset over their API and never probes the target. Keyed: requires a tenant
`shodan_api_key`; without it the runner SKIPs the collector (the investigation is unaffected).

Nothing is invented — every asset corresponds to a record Shodan returned, wrapped in
provenance so it can be traced back.
"""

from __future__ import annotations

import httpx

from collectors.base import (
    CollectionContext,
    Collector,
    CollectorOutcome,
    CollectorResult,
    CollectorRun,
    Provenance,
)
from collectors.scope import clean_host

SHODAN_DNS_URL = "https://api.shodan.io/dns/domain/{domain}"


class ShodanDnsCollector(Collector):
    name = "shodan"
    description = "Resolves subdomains and IPs from Shodan's DNS database (needs a Shodan API key)."
    required_keys = ("shodan_api_key",)
    passive = True

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(
            timeout=30.0, follow_redirects=True, headers={"User-Agent": "SimpleSight"}
        )

    def collect(self, context: CollectionContext) -> CollectorRun:
        apex = context.target.strip().lower().rstrip(".")
        key = context.config.get("shodan_api_key")
        context.throttle("shodan")
        try:
            resp = self._client.get(SHODAN_DNS_URL.format(domain=apex), params={"key": key})
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status in (401, 403):
                return CollectorRun(outcome=CollectorOutcome.FAILED,
                                    reason="shodan: invalid or unauthorized API key")
            return CollectorRun(outcome=CollectorOutcome.FAILED, reason=f"shodan: HTTP {status}")
        except Exception as exc:  # noqa: BLE001 - contain any client/parse failure
            return CollectorRun(outcome=CollectorOutcome.FAILED,
                                reason=f"shodan: {type(exc).__name__}")

        results: list[CollectorResult] = []
        seen: set = set()

        for sub in data.get("subdomains", []) or []:
            host = clean_host(f"{sub}.{apex}" if sub else apex, apex)
            if host is None or host in seen:
                continue
            seen.add(host)
            results.append(CollectorResult(
                asset_type="subdomain" if host != apex else "domain",
                value=host,
                provenance=Provenance.now(source="shodan", confidence=0.8),
                attributes={"discovered_via": "shodan_dns"},
            ))

        for rec in data.get("data", []) or []:
            rtype = str(rec.get("type", "")).upper()
            value = str(rec.get("value", "")).strip()
            if rtype not in ("A", "AAAA") or not value:
                continue
            sub = str(rec.get("subdomain", "")).strip()
            host = clean_host(f"{sub}.{apex}" if sub else apex, apex) or apex
            ip_key = ("ip", value)
            if ip_key in seen:
                continue
            seen.add(ip_key)
            results.append(CollectorResult(
                asset_type="ip_address",
                value=value,
                provenance=Provenance.now(source="shodan", confidence=0.8),
                attributes={"record_type": rtype, "host": host, "discovered_via": "shodan_dns"},
            ))

        return CollectorRun(outcome=CollectorOutcome.SUCCESS, results=results)
