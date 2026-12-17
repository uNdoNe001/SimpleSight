"""Shodan DNS-domain collector (SMPLSGHT-75), with a fake HTTP client — no network, no key."""

from __future__ import annotations

import httpx

from collectors.base import CollectionContext, CollectorOutcome
from collectors.shodan import SHODAN_DNS_URL, ShodanDnsCollector

CTX = CollectionContext(target="example.com", config={"shodan_api_key": "k"})


class _Resp:
    def __init__(self, *, json_data=None, status=200):
        self._json = json_data
        self.status_code = status

    def json(self):
        return self._json

    def raise_for_status(self):
        if self.status_code >= 400:
            req = httpx.Request("GET", "https://api.shodan.io")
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


def test_emits_subdomains_and_ips_in_scope():
    resp = _Resp(json_data={
        "domain": "example.com",
        "subdomains": ["www", "api", "mail"],
        "data": [
            {"subdomain": "www", "type": "A", "value": "1.2.3.4"},
            {"subdomain": "", "type": "MX", "value": "mail.example.com"},  # not A/AAAA -> skip
            {"subdomain": "ipv6", "type": "AAAA", "value": "2606:4700::1"},
        ],
    })
    run = ShodanDnsCollector(client=FakeClient(resp)).collect(CTX)
    assert run.outcome is CollectorOutcome.SUCCESS
    subs = {r.value for r in run.results if r.asset_type == "subdomain"}
    ips = {r.value for r in run.results if r.asset_type == "ip_address"}
    assert subs == {"www.example.com", "api.example.com", "mail.example.com"}
    assert ips == {"1.2.3.4", "2606:4700::1"}


def test_invalid_key_is_clean_failure():
    run = ShodanDnsCollector(client=FakeClient(_Resp(status=401))).collect(CTX)
    assert run.outcome is CollectorOutcome.FAILED
    assert "API key" in run.reason
    assert run.results == []


def test_empty_response_is_success_with_no_assets():
    run = ShodanDnsCollector(client=FakeClient(_Resp(json_data={}))).collect(CTX)
    assert run.outcome is CollectorOutcome.SUCCESS
    assert run.results == []


def test_url_is_the_shodan_endpoint():
    assert "api.shodan.io" in SHODAN_DNS_URL
