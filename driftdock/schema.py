"""Closed v1 input contract. Only constants and array indexes enter diagnostics."""

import re

from ._label import printable_label
from .reader import Invalid, validate_relative

CERT = re.compile("[0-9a-fA-F]{64}")
PACKAGE = re.compile(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+")
HOST_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
ORIGIN = re.compile(rf"https://(?:{HOST_LABEL}\.)+[a-z](?:[a-z0-9-]{{0,61}}[a-z0-9])?")
OPERATION = re.compile(r"[A-Za-z][A-Za-z0-9._-]{0,95}")
WEB_PATH = re.compile(r"(?:/[A-Za-z0-9._~-]+)+")
OP_STATES = ("compatible", "missing", "incompatible", "unknown")
ATTESTATIONS = ("confirmed", "failed", "unknown")
GATES = ("older_clients", "cache", "rollback")


class SchemaError(Invalid):
    def __init__(self, field: str, code: str = "invalid_schema"):
        self.field = field
        super().__init__(code)


def require(condition: bool, field: str, code: str = "invalid_schema") -> None:
    if not condition:
        raise SchemaError(field, code)


def shape(value, field, required: str, optional: str = "") -> None:
    keys = required.split()
    require(isinstance(value, dict), field)
    for key in keys:
        require(key in value, f"{field}.{key}", "missing_field")
    require(not value.keys() - set(keys + optional.split()), field, "unexpected_field")


def matches(value, pattern, field, limit=255) -> None:
    require(isinstance(value, str) and len(value) <= limit and pattern.fullmatch(value), field)


def version(value, field, minimum=1) -> None:
    if value is not None:
        require(type(value) is int and minimum <= value <= 2_147_483_647, field)


def binary(value, field) -> None:
    shape(value, field, "package version_code signer source")
    require(value["source"] in ("manual", "external_tool"), field + ".source")
    version(value["version_code"], field + ".version_code")
    for key, pattern in (("package", PACKAGE), ("signer", CERT)):
        if value[key] is not None:
            matches(value[key], pattern, field + "." + key)


def array(items, field, limit=512):
    require(isinstance(items, list) and len(items) <= limit, field)
    for i, item in enumerate(items):
        yield item, f"{field}[{i}]"


def unique(seen, value, field):
    require(value not in seen, field, "duplicate_identity")
    seen.add(value)


def web_path(path, field):
    matches(path, WEB_PATH, field, 512)
    require(not {"..", "."}.intersection(path.split("/")), field)


def contract(data, field, prefix=""):
    for name in ("paths", "operations"):
        key = prefix + name
        seen = set()
        for value, at in array(data[key], field + "." + key, 64):
            if name == "paths":
                web_path(value, at)
            else:
                matches(value, OPERATION, at)
            unique(seen, value, at)


def inventory(web, server, side):
    field = side + ".web"
    shape(web, field, "origin complete files", "missing")
    if web["origin"] is not None:
        matches(web["origin"], ORIGIN, field + ".origin", 261)
    require(type(web["complete"]) is bool, field + ".complete")
    seen = set()
    for item, at in array(web["files"], field + ".files"):
        shape(item, at, "path representation sha256")
        web_path(item["path"], at + ".path")
        unique(seen, item["path"], at + ".path")
        require(item["representation"] in ("raw", "gzip", None), at + ".representation")
        if item["sha256"] is not None:
            matches(item["sha256"], CERT, at + ".sha256")
    for path, at in array(web.get("missing", []), field + ".missing"):
        web_path(path, at)
        unique(seen, path, at)

    field = side + ".server"
    shape(server, field, "complete operations")
    require(type(server["complete"]) is bool, field + ".complete")
    seen = set()
    for op, at in array(server["operations"], field + ".operations"):
        shape(op, at, "id status")
        matches(op["id"], OPERATION, at + ".id")
        unique(seen, op["id"], at + ".id")
        require(op["status"] in OP_STATES, at + ".status")


def extras(candidate):
    handoff = candidate.get("handoff", {})
    shape(handoff, "candidate.handoff", "", " ".join(GATES))
    for key in GATES:
        require(handoff.get(key, "unknown") in ATTESTATIONS, "candidate.handoff." + key)
    if "lineage" in candidate:
        value = candidate["lineage"]
        shape(value, "candidate.lineage", "from to verified")
        for key in ("from", "to"):
            matches(value[key], CERT, "candidate.lineage." + key)
        require(type(value["verified"]) is bool, "candidate.lineage.verified")
        require(value["from"].lower() != value["to"].lower(),
                "candidate.lineage.to", "duplicate_identity")

    roles, paths = set(), set()
    for item, at in array(candidate.get("artifacts", []), "candidate.artifacts", 2):
        shape(item, at, "role path sha256")
        require(item["role"] in ("device", "upload"), at + ".role")
        unique(roles, item["role"], at + ".role")
        try:
            validate_relative(item["path"])
        except Invalid as exc:
            raise SchemaError(at + ".path", exc.code) from None
        unique(paths, item["path"].lower(), at + ".path")
        matches(item["sha256"], CERT, at + ".sha256")


def validate(manifest: dict) -> None:
    shape(manifest, "$", "schema policy current candidate", "label")
    require(type(manifest["schema"]) is int and manifest["schema"] == 1,
            "schema", "unsupported_schema")
    label = manifest.get("label", "")
    require(isinstance(label, str) and len(label) <= 120 and printable_label(label), "label")

    policy = manifest["policy"]
    shape(policy, "policy", "package origin upload_cert app_cert required_paths required_operations")
    matches(policy["package"], PACKAGE, "policy.package")
    matches(policy["origin"], ORIGIN, "policy.origin", 261)
    for key in ("upload_cert", "app_cert"):
        matches(policy[key], CERT, "policy." + key)
    contract(policy, "policy", "required_")
    require(bool(policy["required_paths"]), "policy.required_paths")

    current, candidate = manifest["current"], manifest["candidate"]
    shape(current, "current", "highest_play_code device legacy web server")
    shape(candidate, "candidate", "upload device web server", "lineage handoff artifacts")
    shape(current["legacy"], "current.legacy", "paths operations")
    contract(current["legacy"], "current.legacy")
    version(current["highest_play_code"], "current.highest_play_code", 0)
    require((current["highest_play_code"] or 0) <= 2_100_000_000, "current.highest_play_code")
    binary(candidate["upload"], "candidate.upload")
    for side in ("current", "candidate"):
        data = manifest[side]
        binary(data["device"], side + ".device")
        inventory(data["web"], data["server"], side)
    extras(candidate)
