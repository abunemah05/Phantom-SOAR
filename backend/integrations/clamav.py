"""Pure interpretation of ClamAV process results.

Phantom SOAR does not invoke ClamAV.  The separate offline audit/classifier harness
can use this small boundary helper so the documented clamscan exit contract is not
collapsed into a boolean: 0 is clean, 1 is a detection, and every other exit is an
inconclusive scanner error.  No command is started and no file is read here.
"""
from dataclasses import asdict, dataclass
from typing import Any, Dict, Optional


@dataclass(frozen=True)
class ClamAVStatus:
    status: str
    decisive: bool
    detected: Optional[bool]
    exit_code: Optional[int]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def interpret_clamscan_exit(exit_code: Optional[int]) -> ClamAVStatus:
    """Return a non-ambiguous status for a completed or failed clamscan process."""
    if exit_code == 0:
        return ClamAVStatus("clean", True, False, 0, "ClamAV completed and reported no detection.")
    if exit_code == 1:
        return ClamAVStatus("detected", True, True, 1, "ClamAV completed and reported a detection.")
    if exit_code is None:
        return ClamAVStatus("error", False, None, None, "ClamAV did not return an exit status.")
    return ClamAVStatus(
        "error", False, None, int(exit_code),
        f"ClamAV failed with exit code {int(exit_code)}; the sample status is inconclusive.",
    )
