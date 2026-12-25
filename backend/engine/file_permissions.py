"""Evaluate POSIX permissions reported with the owner-only policy."""

import re
from typing import Optional


def file_permission_result(payload: dict) -> Optional[str]:
    """Compare reported octal permission bits with an explicit owner-only policy."""
    modes = set()
    policies = set()
    for fields in (payload, payload.get("data")):
        if isinstance(fields, dict):
            if "file_mode" in fields:
                value = fields["file_mode"]
                modes.add(str(value) if type(value) in (int, str) else "")
            if "policy" in fields:
                value = fields["policy"]
                policies.add(value if isinstance(value, str) else "")

    log = payload.get("full_log")
    if isinstance(log, str):
        modes.update(re.findall(r"(?<!\S)file_mode=(\S*)", log))
        policies.update(re.findall(r"(?<!\S)policy=(\S*)", log))

    if "owner-only" not in policies:
        return None
    if len(policies) != 1 or len(modes) != 1:
        return "inconclusive"

    mode = next(iter(modes))
    if not re.fullmatch(r"[0-7]{1,4}", mode):
        return "inconclusive"
    return "violation" if int(mode, 8) & 0o077 else "compliant"
