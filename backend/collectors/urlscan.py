"""urlscan.io collector (Phase 7 · SMPLSGHT-77).

Searches urlscan.io's archive of public website scans for the target domain and emits the
in-scope hosts, servers (as technology signals), and IP addresses those scans recorded.
Passive (reads an existing public-scan archive, submits no scan) and keyed: requires a tenant
`urlscan_api_key`; without it the runner SKIPs it. Every asset maps to a returned scan result,
wrapped in provenance — nothing is invented. Server strings are low-confidence technology
hints (a self-reported header), left for downstream classification.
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

URLSCAN_SEARCH_URL = "https://urlscan.io/api/v1/search/"


class UrlscanCollector(Collector):
    name = "urlscan"
    description = "Finds related hosts, servers and IPs from urlscan.io public scans (needs a urlscan.io API key)."
    required_keys = ("urlscan_api_key",)
    passive = True

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(
            timeout=30.0, follow_redirects=True, headers={"User-Agent": "SimpleSight"}
        )

    def collect(self, context: CollectionContext) -> CollectorRun:
        apex = context.target.strip().lower().rstrip(".")
        key = context.config.get("urlscan_api_key")
        context.throttle("urlscan")
        try:
            resp = self._client.get(
                URLSCAN_SEARCH_URL,
                params={"q": f"domain:{apex}", "size": 100},
                headers={"API-Key": key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status in (401, 403):
                return CollectorRun(outcome=CollectorOutcome.FAILED,
                                    reason="urlscan: invalid or unauthorized API key")
            return CollectorRun(outcome=CollectorOutcome.FAILED, reason=f"urlscan: HTTP {status}")
        except Exception as exc:  # noqa: BLE001 - contain any client/parse failure
            return CollectorRun(outcome=CollectorOutcome.FAILED,
                                reason=f"urlscan: {type(exc).__name__}")

        results: list[CollectorResult] = []
        seen: set = set()
        for item in data.get("results", []) or []:
            page = item.get("page", {}) or {}

            # Only trust a result whose page host is in scope; otherwise its server/IP belong
            # to unrelated infrastructure the scan happened to touch, so drop the whole item.
            host = clean_host(str(page.get("domain", "")), apex)
            if host is None:
                continue
            if host not in seen:
                seen.add(host)
                results.append(CollectorResult(
                    asset_type="subdomain" if host != apex else "domain",
                    value=host,
                    provenance=Provenance.now(source="urlscan", confidence=0.7),
                    attributes={"discovered_via": "urlscan", "scan_url": page.get("url")},
                ))

            server = str(page.get("server", "") or "").strip()
            if server:
                tech_key = ("tech", server.lower())
                if tech_key not in seen:
                    seen.add(tech_key)
                    results.append(CollectorResult(
                        asset_type="technology",
                        value=server,
                        provenance=Provenance.now(source="urlscan", confidence=0.6),
                        attributes={"discovered_via": "urlscan", "signal": "server_header"},
                    ))

            ip = str(page.get("ip", "") or "").strip()
            if ip:
                ip_key = ("ip", ip)
                if ip_key not in seen:
                    seen.add(ip_key)
                    results.append(CollectorResult(
                        asset_type="ip_address",
                        value=ip,
                        provenance=Provenance.now(source="urlscan", confidence=0.7),
                        attributes={"discovered_via": "urlscan"},
                    ))

        return CollectorRun(outcome=CollectorOutcome.SUCCESS, results=results)
