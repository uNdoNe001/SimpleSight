"""Shared scope helpers for collectors (Phase 7).

Keyed providers return hostnames of varying quality; this keeps only those that are the
target apex or a subdomain of it, so an out-of-scope result from a shared dataset can never
enter an investigation.
"""

from __future__ import annotations


def clean_host(raw: str, apex: str) -> str | None:
    """Normalize a hostname and keep it only if it is `apex` or a subdomain of it.

    Lower-cases, strips a trailing dot and a leading wildcard label, and rejects anything with
    whitespace. Returns None when the host is empty or out of scope.
    """
    host = (raw or "").strip().lower().rstrip(".").removeprefix("*.")
    if not host or " " in host:
        return None
    if host == apex or host.endswith("." + apex):
        return host
    return None
