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


def mixed_representations(old, new):
    return {old["representation"], new["representation"]} == {"raw", "gzip"}


def web_delta(before, after):
    common = before.keys() & after.keys()
    unmatched = before.keys() ^ after.keys()
    same = changed = mixed = incomplete = 0
    for path in common:
        old, new = before[path], after[path]
        # A known raw/gzip disagreement survives a missing digest.
        missing = not all(f["sha256"] and f["representation"] for f in (old, new))
        different = mixed_representations(old, new)
        incomplete += int(missing)
        mixed += int(different)
        if missing or different:
            continue
        if old["sha256"].lower() == new["sha256"].lower():
            same += 1
        else:
            changed += 1
    for path in unmatched:
        item = before.get(path) or after[path]
        if not item["sha256"] or not item["representation"]:
            incomplete += 1
    delta = {"same": same, "changed": changed, "current_only": len(before) - len(common),
             "candidate_only": len(after) - len(common), "mixed": mixed, "incomplete": incomplete}
    if mixed or incomplete:
        # Cause counts overlap and may include one-sided paths. Count shared paths directly.
        delta["uncompared"] = len(common) - same - changed
    return delta


def hash_gap_refs(before, after):
    """Keep the first example of each cause in encounter order, using indexes only."""
    refs = {}

    def record_missing(item, ref):
        for field in ("sha256", "representation"):
            if item[field] is None:
                refs.setdefault("incomplete", f"{ref}.{field}")
                return

    previous = {path: i for i, path in enumerate(before)}
    for i, (path, item) in enumerate(after.items()):
        ref = f"candidate.web.files[{i}]"
        if path in before:
            other = f"current.web.files[{previous[path]}]"
            if mixed_representations(before[path], item):
                refs.setdefault("mixed", f"{other} / {ref}")
            record_missing(before[path], other)
        record_missing(item, ref)
        if len(refs) == 2:
            return refs
    for path, i in previous.items():
        if path not in after:
            record_missing(before[path], f"current.web.files[{i}]")
    return refs


def hash_check(before, after, delta):
    key, title, evidence = "web.hashes", "Hash comparability", "Declared SHA-256"
    mixed, incomplete = delta["mixed"], delta["incomplete"]
    if not (mixed or incomplete):
        return Check(key, title, "pass", evidence, "Each common path uses comparable representations.")

    refs = hash_gap_refs(before, after)
    first = next(iter(refs.values()))
    reasons, actions = [], []
    if mixed:
        noun = "path" if mixed == 1 else "paths"
        reasons.append(f"Raw and gzip SHA-256 values cannot be compared on {mixed} {noun}.")
        pair = "this pair" if first == refs["mixed"] else refs["mixed"]
        actions.append(f"Use the same byte representation for {pair}.")
    if incomplete:
        verb = "path lacks" if incomplete == 1 else "paths lack"
        reasons.append(f"{incomplete} {verb} a digest or a representation.")
        field = "the indicated field" if first == refs["incomplete"] else refs["incomplete"]
        actions.append(f"Supply the missing value in {field}.")
    if mixed and incomplete:
        reasons.append("A path can count in both groups.")
    uncompared = delta["uncompared"]
    if uncompared:
        noun = "path" if uncompared == 1 else "paths"
        reasons.append(f"{uncompared} shared {noun} could not be compared.")
    else:
        reasons.append("Only one-sided paths lack hash evidence.")
    return Check(key, title, "unknown", evidence, " ".join(reasons), " ".join(actions), first)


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
    rows.append(hash_check(*files, delta))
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
        operations = {op["id"]: (i, op["status"]) for i, op in enumerate(server["operations"])}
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
                    # A listed status and an inference from coverage can have the same verdict.
                    slot, observed = operations.get(
                        name, (None, "missing" if server["complete"] else "unknown")
                    )
                    state, reason = {
                        "compatible": ("pass", "The required operation is marked compatible."),
                        "missing": ("block", "The required operation is missing."),
                        "incompatible": ("block", "The operation no longer satisfies the required contract."),
                        "unknown": ("unknown", "Compatibility is unconfirmed. An incomplete list cannot prove absence."),
                    }[observed]
                    action = "Verify the referenced contract with the client that still calls it."
                    if slot is not None and observed == "unknown":
                        reason = "The operation is listed, but its compatibility is marked unknown."
                        action = ("Test the listed operation with the affected client and record "
                                  "the verified compatibility status.")
                        ref += f" / {side}.server.operations[{slot}].status"
                    elif slot is None and observed == "missing":
                        reason = "The required operation is absent from an inventory marked complete."
                        action = ("Check the scope and completeness of the inventory. If the operation "
                                  "is missing, restore compatibility and retest the affected client.")
                        ref += f" / {side}.server.complete"
                    elif side == "candidate" and state == "block":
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
