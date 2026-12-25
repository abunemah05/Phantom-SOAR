"""Interpret hostname verification results reported by an alert source."""

import re
from typing import Optional


def tls_hostname_result(payload: dict) -> Optional[str]:
    """Return a hostname result from explicit telemetry, including conflicting reports."""
    observations = set()
    for fields in (payload, payload.get("data")):
        if isinstance(fields, dict) and "tls_hostname_match" in fields:
            value = fields["tls_hostname_match"]
            if isinstance(value, bool):
                observations.add("yes" if value else "no")
            else:
                observations.add(value if isinstance(value, str) else "")

    full_log = payload.get("full_log")
    if isinstance(full_log, str):
        observations.update(re.findall(r"(?<!\S)tls_hostname_match=(\S*)", full_log))

    if not observations:
        return None
    if observations == {"yes"}:
        return "match"
    if observations == {"no"}:
        return "mismatch"
    return "inconclusive"
