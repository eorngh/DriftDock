"""Public report v1. Findings come from fixed messages and safe indexes."""

from collections import Counter
from dataclasses import asdict, dataclass

from . import __version__

EXIT = {"pass": 0, "block": 1, "unknown": 2, "invalid": 2}
SCOPE = ("Checks cover supplied evidence only. DriftDock does not authenticate signatures, "
         "verify key lineage or establish production readiness.")


RECHECK = ("An input changed or could not be rechecked. Wait for writes to finish, "
           "use stable copies of the inputs and rerun the full audit.")


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    status: str
    evidence: str
    reason: str
    action: str = ""
    ref: str = ""

    def public(self):
        row = asdict(self)
        if self.status in ("pass", "info"):
            row.pop("action")
        if not self.ref:
            row.pop("ref")
        return row


def report(checks=(), *, delta=None, error=None):
    # Discard partial work on invalid input before publishing findings or counts.
    rows = [] if error else [item.public() for item in checks]
    counts = Counter(row["status"] for row in rows)
    if error:
        status = "invalid"
    elif counts["block"]:
        status = "block"
    elif counts["unknown"] or not counts["pass"]:
        status = "unknown"
    else:
        status = "pass"
    result = {
        "report_schema": 1, "version": __version__, "status": status, "exit_code": EXIT[status],
        "counts": {key: counts[key] for key in ("block", "unknown", "pass", "info")},
        "scope": SCOPE, "checks": rows,
    }
    if error:
        result["error"] = (dict(error, action=RECHECK)
                           if error["code"] == "evidence_unstable" else error)
    elif delta is not None:
        result["web_delta"] = delta
    return result
