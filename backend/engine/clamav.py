"""Normalize reported clamscan status without inferring an alert verdict."""
import re
from typing import Optional


def scan_result(payload: dict) -> Optional[str]:
    """Accept explicit exit fields from the alert, Wazuh data, or a key=value log."""
    codes = []
    for fields in (payload, payload.get("data")):
        if isinstance(fields, dict) and "clamav_exit" in fields:
            value = fields["clamav_exit"]
            codes.append(str(value) if type(value) in (str, int) else "")
    log = payload.get("full_log")
    if isinstance(log, str):
        codes.extend(re.findall(r"(?<!\S)clamav_exit=(\S*)", log))
    if not codes:
        return None
    if len(set(codes)) != 1:
        return "inconclusive"
    return {"0": "no_detection", "1": "detection", "2": "scan_error"}.get(codes[0], "inconclusive")
