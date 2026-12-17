"""Keyed collectors are wired into the registry and SKIP cleanly without keys (SMPLSGHT-78)."""

from __future__ import annotations

from collectors.base import CollectionContext, CollectorOutcome
from collectors.registry import default_collectors, required_secret_names
from collectors.runner import run_collector

KEYED = {
    "shodan": "shodan_api_key",
    "securitytrails": "securitytrails_api_key",
    "urlscan": "urlscan_api_key",
}


def test_keyed_providers_surface_their_secret_names():
    names = required_secret_names()
    for key in KEYED.values():
        assert key in names, key


def test_keyed_providers_are_registered_and_passive():
    by_name = {c.name: c for c in default_collectors()}
    for name, key in KEYED.items():
        assert name in by_name, name
        c = by_name[name]
        assert c.required_keys == (key,)
        assert c.passive is True
        assert c.description  # shown in the discovery plan


def test_missing_key_skips_without_touching_the_network():
    # No key in config -> the runner returns SKIPPED before collect() runs, so a real HTTP
    # client would never be created or called. The investigation is unaffected (not FAILED).
    ctx = CollectionContext(target="example.com")  # empty config
    by_name = {c.name: c for c in default_collectors()}
    for name, key in KEYED.items():
        nr = run_collector(by_name[name], ctx)
        assert nr.run.outcome is CollectorOutcome.SKIPPED, name
        assert key in nr.run.reason
