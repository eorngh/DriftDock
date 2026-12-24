"""Compare observed inventories with the dependencies of both client generations."""

from .result import Check

HANDOFF = {
    "older_clients": ("Older clients", "Run the oldest supported shell against the candidate site and API."),
    "cache": ("Cache handoff", "Exercise an old controlled tab, reload and offline recovery."),
    "rollback": ("Rollback", "Rehearse restoring the previous site and compatible backend together."),
}


def handoff(candidate):
    for gate, (name, action) in HANDOFF.items():
        state = candidate.get("handoff", {}).get(gate, "unknown")
        status, reason = {
            "confirmed": ("pass", "The team reports a successful check for this candidate."),
            "failed": ("block", "The supplied check failed for the shared origin."),
            "unknown": ("unknown", "No successful check was supplied for the shared origin."),
        }[state]
        yield Check("handoff." + gate, name, status, "Team declaration", reason,
                    action, "candidate.handoff." + gate)


def web_delta(before, after):
    common = before.keys() & after.keys()
    unmatched = before.keys() ^ after.keys()
    same = changed = mixed = incomplete = 0
    for path in common:
        old, new = before[path], after[path]
        if not all(f["sha256"] and f["representation"] for f in (old, new)):
            incomplete += 1
        elif old["representation"] != new["representation"]:
            mixed += 1
        elif old["sha256"].lower() == new["sha256"].lower():
            same += 1
        else:
            changed += 1
    for path in unmatched:
        item = before.get(path) or after[path]
        if not item["sha256"] or not item["representation"]:
            incomplete += 1
    return {"same": same, "changed": changed, "current_only": len(before) - len(common),
            "candidate_only": len(after) - len(common), "mixed": mixed, "incomplete": incomplete}


def first_hash_gap(before, after):
    """Use array positions, never path names or unordered set iteration, for diagnostics."""
    previous = {path: i for i, path in enumerate(before)}
    for i, (path, item) in enumerate(after.items()):
        ref = f"candidate.web.files[{i}]"
        if not item["sha256"] or not item["representation"]:
            return ref
        if path in before and item["representation"] != before[path]["representation"]:
            return f"current.web.files[{previous[path]}] / {ref}"
    for i, item in enumerate(before.values()):
        if not item["sha256"] or not item["representation"]:
            return f"current.web.files[{i}]"
    return ""


def compare_web(policy, current, candidate):
    old, new = current["web"], candidate["web"]
    origins = (old["origin"], new["origin"])
    if any(origin and origin != policy["origin"] for origin in origins):
        state, reason = "block", "An observed web origin differs from the expected origin."
    elif not all(origins):
        state, reason = "unknown", "Both observed origins are needed for a same-site comparison."
    else:
        state, reason = "pass", "Both observations use the expected shared HTTPS origin."
    rows = [Check("web.origin", "Shared origin", state, "Declared origins", reason,
                  "Check both origins against the policy before comparing paths.")]
    if state != "pass":
        return rows, None

    files = [{f["path"]: f for f in web["files"]} for web in (old, new)]
    delta = web_delta(*files)
    complete = old["complete"] and new["complete"]
    rows.append(Check("web.coverage", "Inventory coverage", "pass" if complete else "unknown",
                      "Declared manifests",
                      "Both file inventories are marked complete." if complete else
                      "At least one inventory is partial. Counts describe observed paths only.",
                      "Collect all file pages for both versions."))
    gaps = []
    if delta["mixed"]:
        gaps.append("Raw and gzip SHA-256 values cannot be compared across representations.")
    if delta["incomplete"]:
        gaps.append("Some paths lack a digest or a representation.")
    rows.append(Check("web.hashes", "Hash comparability", "unknown" if gaps else "pass",
                      "Declared SHA-256",
                      " ".join(gaps) or "Each common path uses comparable representations.",
                      "Supply SHA-256 over the same representation on both sides.",
                      first_hash_gap(*files) if gaps else ""))
    rows.append(Check("web.delta", "Observed file changes", "info", "Path comparison",
                      f'{delta["changed"]} changed, {delta["current_only"]} current only, '
                      f'{delta["candidate_only"]} candidate only and {delta["same"]} unchanged. '
                      "Optional bundle names may change without losing a feature."))
    return rows, delta


def dependencies(policy, current, category):
    """Return each required dependency once, with a stable, non-sensitive source index."""
    seen = set()
    for owner, source, items in (
        ("legacy", "current.legacy." + category, current["legacy"][category]),
        ("policy", "policy.required_" + category, policy["required_" + category]),
    ):
        for index, name in enumerate(items):
            if name not in seen:
                seen.add(name)
                yield name, owner, index, f"{source}[{index}]"


def required(policy, current, candidate):
    # Baseline checks cover only older clients. Candidate checks cover the union.
    for side, data in (("current", current), ("candidate", candidate)):
        web, server = data["web"], data["server"]
        present = {item["path"] for item in web["files"]}
        absent = set(web.get("missing", []))
        operations = {op["id"]: op["status"] for op in server["operations"]}
        for category in ("paths", "operations"):
            for name, owner, index, ref in dependencies(policy, current, category):
                if side == "current" and owner != "legacy":
                    continue
                title = "Older client" if owner == "legacy" else "Release policy"
                if category == "paths":
                    group, noun, evidence = "web", "path", "File inventory"
                    if web["origin"] != policy["origin"]:
                        state, reason = "unknown", "The inventory is not tied to the expected origin."
                    elif name in present:
                        state, reason = "pass", "The required path is present."
                    elif name in absent or web["complete"]:
                        state, reason = "block", "The required path is missing."
                    else:
                        state, reason = "unknown", "The partial inventory cannot establish absence."
                    action = "Locate the referenced path and verify it on the expected origin."
                else:
                    group, noun, evidence = "server", "operation", "Server inventory"
                    observed = operations.get(name, "missing" if server["complete"] else "unknown")
                    state, reason = {
                        "compatible": ("pass", "The required operation is marked compatible."),
                        "missing": ("block", "The required operation is missing."),
                        "incompatible": ("block", "The operation no longer satisfies the required contract."),
                        "unknown": ("unknown", "Compatibility is unconfirmed. An incomplete list cannot prove absence."),
                    }[observed]
                    action = "Verify the referenced contract with the client that still calls it."
                    if side == "candidate" and state == "block":
                        action = "Restore a compatible operation or adapter and retest the affected client."
                yield Check(f"{group}.{side}.{owner}.{index}",
                            f"{title} {noun} {index + 1} · {side}", state, evidence, reason, action, ref)


def optional_operations(policy, current, candidate):
    required_ids = {row[0] for row in dependencies(policy, current, "operations")}
    before = {item["id"] for item in current["server"]["operations"] if item["status"] == "compatible"}
    server = candidate["server"]
    observed = {item["id"]: item["status"] for item in server["operations"]}
    missing = {key for key, state in observed.items() if state in ("missing", "incompatible")}
    if server["complete"]:
        missing.update(before - observed.keys())
    count = len(missing - required_ids)
    coverage = "complete" if server["complete"] else "partial"
    return Check("server.optional", "Other operations", "info", "Server inventory",
                 f"The candidate list is {coverage}. {count} non-required operations are "
                 "missing or incompatible. Only required contracts affect the result.")
