"""SecurityTrails subdomains collector (Phase 7 · SMPLSGHT-76).

Enumerates a domain's subdomains from SecurityTrails' passive-DNS dataset. Passive (their
dataset, no probing) and keyed: requires a tenant `securitytrails_api_key`; without it the
runner SKIPs it. Each subdomain SecurityTrails returns becomes one in-scope asset with
provenance — nothing is invented.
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

SECURITYTRAILS_URL = "https://api.securitytrails.com/v1/domain/{domain}/subdomains"


class SecurityTrailsCollector(Collector):
    name = "securitytrails"
    description = (
        "Enumerates subdomains from SecurityTrails passive DNS (needs a SecurityTrails API key)."
    )
    required_keys = ("securitytrails_api_key",)
    passive = True

    def __init__(self, client: httpx.Client | None = None) -> None:
        self._client = client or httpx.Client(
            timeout=30.0, follow_redirects=True, headers={"User-Agent": "SimpleSight"}
        )

    def collect(self, context: CollectionContext) -> CollectorRun:
        apex = context.target.strip().lower().rstrip(".")
        key = context.config.get("securitytrails_api_key")
        context.throttle("securitytrails")
        try:
            resp = self._client.get(
                SECURITYTRAILS_URL.format(domain=apex),
                params={"children_only": "false"},
                headers={"APIKEY": key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json()
        except httpx.HTTPStatusError as exc:
            status = exc.response.status_code if exc.response is not None else None
            if status in (401, 403):
                return CollectorRun(outcome=CollectorOutcome.FAILED,
                                    reason="securitytrails: invalid or unauthorized API key")
            return CollectorRun(outcome=CollectorOutcome.FAILED,
                                reason=f"securitytrails: HTTP {status}")
        except Exception as exc:  # noqa: BLE001 - contain any client/parse failure
            return CollectorRun(outcome=CollectorOutcome.FAILED,
                                reason=f"securitytrails: {type(exc).__name__}")

        results: list[CollectorResult] = []
        seen: set[str] = set()
        for sub in data.get("subdomains", []) or []:
            host = clean_host(f"{sub}.{apex}", apex)
            if host is None or host in seen:
                continue
            seen.add(host)
            results.append(CollectorResult(
                asset_type="subdomain",
                value=host,
                provenance=Provenance.now(source="securitytrails", confidence=0.75),
                attributes={"discovered_via": "securitytrails"},
            ))
        return CollectorRun(outcome=CollectorOutcome.SUCCESS, results=results)
