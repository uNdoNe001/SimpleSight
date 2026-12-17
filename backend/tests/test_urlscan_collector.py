"""urlscan.io collector (SMPLSGHT-77), with a fake HTTP client — no network, no key."""

from __future__ import annotations

import httpx

from collectors.base import CollectionContext, CollectorOutcome
from collectors.urlscan import URLSCAN_SEARCH_URL, UrlscanCollector

CTX = CollectionContext(target="example.com", config={"urlscan_api_key": "k"})


class _Resp:
    def __init__(self, *, json_data=None, status=200):
        self._json = json_data
        self.status_code = status

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            req = httpx.Request("GET", "https://urlscan.io")
            raise httpx.HTTPStatusError(
                "err", request=req, response=httpx.Response(self.status_code, request=req)
            )


class FakeClient:
    def __init__(self, resp):
        self._resp = resp

    def get(self, url, params=None, headers=None):
        if isinstance(self._resp, Exception):
            raise self._resp
        return self._resp


def test_emits_host_server_and_ip_for_in_scope_results_only():
    resp = _Resp(json_data={"results": [
        {"page": {"domain": "www.example.com", "url": "https://www.example.com/",
                  "server": "nginx", "ip": "1.2.3.4"}},
        {"page": {"domain": "cdn.other.com", "server": "cloudflare", "ip": "9.9.9.9"}},  # OOS
    ]})
    run = UrlscanCollector(client=FakeClient(resp)).collect(CTX)
    assert run.outcome is CollectorOutcome.SUCCESS
    by_type = {}
    for r in run.results:
        by_type.setdefault(r.asset_type, set()).add(r.value)
    assert by_type.get("subdomain") == {"www.example.com"}
    assert by_type.get("technology") == {"nginx"}
    assert by_type.get("ip_address") == {"1.2.3.4"}
    # the out-of-scope result contributed nothing — not even its server/IP
    assert "cloudflare" not in by_type.get("technology", set())
    assert "9.9.9.9" not in by_type.get("ip_address", set())


def test_invalid_key_is_clean_failure():
    run = UrlscanCollector(client=FakeClient(_Resp(status=401))).collect(CTX)
    assert run.outcome is CollectorOutcome.FAILED
    assert "API key" in run.reason


def test_empty_results_is_success():
    run = UrlscanCollector(client=FakeClient(_Resp(json_data={"results": []}))).collect(CTX)
    assert run.outcome is CollectorOutcome.SUCCESS
    assert run.results == []


def test_url_is_the_urlscan_endpoint():
    assert "urlscan.io" in URLSCAN_SEARCH_URL
