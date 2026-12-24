"""Orchestrate checks. The only extra file reads require explicit opt-in."""

from .android import android
from .reader import Invalid, artifact_sha256, load_manifest
from .result import Check, report
from .schema import validate
from .shared import compare_web, handoff, optional_operations, required


def artifacts(candidate, path, inspect):
    items = candidate.get("artifacts", [])
    if inspect and not items:
        raise Invalid("no_artifacts")
    if len(items) == 2 and items[0]["sha256"].lower() == items[1]["sha256"].lower():
        signers = [candidate[item["role"]]["signer"] for item in items]
        if all(signers) and signers[0].lower() != signers[1].lower():
            yield Check("files.identity", "Conflicting signers", "block", "Declared digests",
                        "The same file digest is attributed to different single signers.",
                        "Collect the upload and distribution records for the correct files.")
    for item in items:
        role = item["role"]
        if inspect:
            matches = artifact_sha256(path, item["path"]) == item["sha256"].lower()
            state = "pass" if matches else "block"
            reason = ("The local bytes match the supplied SHA-256 digest." if matches else
                      "The local bytes differ from the supplied SHA-256 digest.")
            source = "Local byte inspection"
            action = "Reconcile the file with its expected digest."
        else:
            state, source = "unknown", "Inspection disabled"
            reason = "A local digest was requested but the file was not read."
            action = "Review the manifest and files before opting in with --inspect."
        yield Check("files." + role, role.capitalize() + " file", state, source, reason, action)


def audit(path: str, inspect: bool = False) -> dict:
    try:
        data = load_manifest(path)
        validate(data)
        policy, current, candidate = data["policy"], data["current"], data["candidate"]
        rows, delta = compare_web(policy, current, candidate)
        return report([
            *android(policy, current, candidate),
            *rows,
            *required(policy, current, candidate),
            optional_operations(policy, current, candidate),
            *handoff(candidate),
            *artifacts(candidate, path, inspect),
        ], delta=delta)
    except Invalid as exc:
        error = {"code": exc.code}
        if hasattr(exc, "field"):
            error["field"] = exc.field
        return report(error=error)
