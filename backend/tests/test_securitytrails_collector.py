"""SecurityTrails subdomains collector (SMPLSGHT-76), with a fake HTTP client — no network."""

from __future__ import annotations

import httpx

from collectors.base import CollectionContext, CollectorOutcome
from collectors.securitytrails import SECURITYTRAILS_URL, SecurityTrailsCollector

CTX = CollectionContext(target="example.com", config={"securitytrails_api_key": "k"})


class _Resp:
    def __init__(self, *, json_data=None, status=200):
        self._json = json_data
        self.status_code = status

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            req = httpx.Request("GET", "https://api.securitytrails.com")
            raise httpx.HTTPStatusError(
                "err", request=req, response=httpx.Response(self.status_code, request=req)
            )


class FakeClient:
    def __init__(self, resp):
        self._resp = resp
        self.last_headers = None

    def get(self, url, params=None, headers=None):
        self.last_headers = headers
        if isinstance(self._resp, Exception):
            raise self._resp
        return self._resp


def test_emits_subdomains_and_sends_key_header():
    client = FakeClient(_Resp(json_data={"subdomains": ["www", "api", "api"], "subdomain_count": 3}))
    run = SecurityTrailsCollector(client=client).collect(CTX)
    assert run.outcome is CollectorOutcome.SUCCESS
    assert {r.value for r in run.results} == {"www.example.com", "api.example.com"}  # deduped
    assert all(r.asset_type == "subdomain" for r in run.results)
    assert client.last_headers["APIKEY"] == "k"  # key goes in the header, not the URL


def test_invalid_key_is_clean_failure():
    run = SecurityTrailsCollector(client=FakeClient(_Resp(status=403))).collect(CTX)
    assert run.outcome is CollectorOutcome.FAILED
    assert "API key" in run.reason


def test_empty_response_is_success_with_no_assets():
    run = SecurityTrailsCollector(client=FakeClient(_Resp(json_data={"subdomains": []}))).collect(CTX)
    assert run.outcome is CollectorOutcome.SUCCESS
    assert run.results == []


def test_url_is_the_securitytrails_endpoint():
    assert "api.securitytrails.com" in SECURITYTRAILS_URL
