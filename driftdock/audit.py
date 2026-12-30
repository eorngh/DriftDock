"""Orchestrate checks. The only extra file reads require explicit opt-in."""

from .android import android
from .reader import Invalid, ReadSet, artifact_sha256, load_manifest
from .result import Check, report
from .schema import SchemaError, validate
from .shared import compare_web, handoff, optional_operations, required


def _read_digests(items, path, reads):
    observed = []
    # Pin both paths before hashing either file. A later file may change first.
    try:
        for index, item in enumerate(items):
            reads.expect_artifact(path, item["path"], f"candidate.artifacts[{index}].path")
        for index, item in enumerate(items):
            observed.append(artifact_sha256(path, item["path"], reads=reads))
    except Invalid as exc:
        raise SchemaError(f"candidate.artifacts[{index}].path", exc.code) from None
    return observed


def artifacts(candidate, path, inspect, reads):
    items = candidate.get("artifacts", [])
    if inspect and not items:
        raise Invalid("no_artifacts")
    expected = [item["sha256"].lower() for item in items]
    if len(items) == 2 and expected[0] == expected[1]:
        signers = [candidate[item["role"]]["signer"] for item in items]
        if all(signers) and signers[0].lower() != signers[1].lower():
            yield Check("files.identity", "Conflicting signers", "block", "Declared digests",
                        "The same file digest is attributed to different single signers.",
                        "Collect the upload and distribution records for the correct files.",
                        "candidate.artifacts[0].sha256 / candidate.artifacts[1].sha256")
    # Only a reciprocal match explains both mismatches. Never reassign roles.
    observed = _read_digests(items, path, reads) if inspect else []
    crossed = len(items) == 2 and expected[0] != expected[1] and observed == expected[::-1]
    for index, item in enumerate(items):
        role = item["role"]
        slot = f"candidate.artifacts[{index}]"
        if inspect:
            matches = observed[index] == expected[index]
            state = "pass" if matches else "block"
            reason = ("The local bytes match the supplied SHA-256 digest." if matches else
                      "The local bytes differ from the supplied SHA-256 digest.")
            source = "Local byte inspection"
            action = "Check the selected file and independently confirm its expected SHA-256."
            if crossed:
                peer = 1 - index
                reason += (f" This file matches the {items[peer]['role']} digest at "
                           f"candidate.artifacts[{peer}].sha256. The reverse match also holds.")
                action = ("The paths or digest entries may be reversed. Check both against "
                          "the original upload and device records.")
            ref = "" if matches else f"{slot}.path / {slot}.sha256"
        else:
            state, source = "unknown", "Inspection disabled"
            reason = "A local digest was requested but the file was not read."
            action = "Review the manifest and files before opting in with --inspect."
            ref = slot + ".path"
        yield Check("files." + role, role.capitalize() + " file", state, source, reason, action, ref)


def audit(path: str, inspect: bool = False) -> dict:
    try:
        reads = ReadSet()
        data = load_manifest(path, reads=reads)
        validate(data)
        policy, current, candidate = data["policy"], data["current"], data["candidate"]
        rows, delta = compare_web(policy, current, candidate)
        result = report([
            *android(policy, current, candidate),
            *rows,
            *required(policy, current, candidate),
            optional_operations(policy, current, candidate),
            *handoff(candidate),
            *artifacts(candidate, path, inspect, reads),
        ], delta=delta)
        reads.recheck()
        return result
    except Invalid as exc:
        error = {"code": exc.code}
        if hasattr(exc, "field"):
            error["field"] = exc.field
        return report(error=error)
