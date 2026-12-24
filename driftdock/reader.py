"""Bounded reads under a trusted, stationary working directory.

POSIX opens each parent relative to the previous descriptor. Windows checks
every component for reparse points and compares the open handle with lstat.
On either platform, don't let other processes edit the tree during an audit.
"""

from contextlib import ExitStack
import hashlib
import json
import math
import os
import re
import stat
from typing import Iterator


MAX_MANIFEST = 256 * 1024
MAX_ARTIFACT = 128 * 1024 * 1024
MAX_DEPTH = 16
MAX_NODES = 16_384
_NAME = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,79}")
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.ASCII | re.I)


class Invalid(ValueError):
    """Only a fixed reason code may cross the CLI boundary."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def validate_relative(path: str) -> None:
    """Validate portable forward-slash paths without resolving or opening them."""
    if not isinstance(path, str) or len(path) > 240:
        raise Invalid("invalid_path")
    for name in path.split("/"):
        if (
            not _NAME.fullmatch(name)
            or name.endswith(".")
            or _DEVICE.fullmatch(name.partition(".")[0])
        ):
            raise Invalid("invalid_path")


def _manifest_parts(path: str) -> list[str]:
    if os.name == "nt" and isinstance(path, str):
        path = path.replace("\\", "/")
    validate_relative(path)
    return path.split("/")


if os.name == "nt":
    # os.lstat can follow reparse types other than name surrogates.
    import ctypes
    from ctypes import wintypes

    _attributes = ctypes.WinDLL("kernel32", use_last_error=True).GetFileAttributesW
    _attributes.argtypes = [wintypes.LPCWSTR]
    _attributes.restype = wintypes.DWORD


def _leaf(parts: list[str], stack: ExitStack) -> tuple[str, int | None, int]:
    if os.name == "nt":
        name = ""
        for component in parts:
            name = os.path.join(name, component)
            attrs = _attributes(name)
            if attrs == 0xFFFFFFFF:
                raise OSError
            if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise Invalid("invalid_path")
        return name, None, os.O_RDONLY | os.O_BINARY

    if not hasattr(os, "O_NOFOLLOW") or not hasattr(os, "O_DIRECTORY"):
        raise Invalid("invalid_path")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    parent = None
    for component in parts[:-1]:
        if not stat.S_ISDIR(os.stat(component, dir_fd=parent, follow_symlinks=False).st_mode):
            raise Invalid("invalid_path")
        parent = os.open(component, flags | os.O_DIRECTORY, dir_fd=parent)
        stack.callback(os.close, parent)
    return parts[-1], parent, flags


def _chunks(parts: list[str], limit: int, error: str) -> Iterator[bytes]:
    try:
        with ExitStack() as stack:
            name, parent, flags = _leaf(parts, stack)
            before = os.stat(name, dir_fd=parent, follow_symlinks=False)
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise Invalid("invalid_path")
            if before.st_size > limit:
                raise Invalid("input_limit")
            fd = os.open(name, flags, dir_fd=parent)
            stack.callback(os.close, fd)
            opened = os.fstat(fd)
            if not os.path.samestat(before, opened) or opened.st_nlink != 1:
                raise Invalid("invalid_path")
            remaining = before.st_size
            while remaining:
                block = os.read(fd, min(remaining, 64 * 1024))
                if not block:
                    raise Invalid(error)
                remaining -= len(block)
                yield block
            after = os.fstat(fd)
            if (
                before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or after.st_nlink != 1
            ):
                raise Invalid(error)
    except (OSError, NotImplementedError):
        raise Invalid(error) from None


def _pairs(items: list[tuple]) -> dict:
    result = {}
    for key, value in items:
        if key in result:
            raise Invalid("invalid_json")
        result[key] = value
    return result


def _real(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise Invalid("invalid_json")
    return value


def _integer(token: str) -> int:
    if len(token) > 20:
        raise Invalid("input_limit")
    value = int(token)
    if not -(2**63) <= value < 2**63:
        raise Invalid("input_limit")
    return value


def _check_depth(text: str) -> None:
    """Bound nesting *before* invoking the recursive JSON decoder."""
    quoted = escaped = False
    depth = 0
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char in "[{":
            depth += 1
            if depth > MAX_DEPTH:
                raise Invalid("input_limit")
        elif not quoted and char in "]}":
            depth -= 1
            if depth < 0:
                raise Invalid("invalid_json")


def _check_tree(root: dict) -> None:
    """Check value count and escaped surrogate code points."""
    pending = [root]
    count = 1
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            value.encode("utf-8")
        elif isinstance(value, (dict, list)):
            count += len(value)
            if count > MAX_NODES:
                raise Invalid("input_limit")
            if isinstance(value, dict):
                for key in value:
                    key.encode("utf-8")
                value = value.values()
            pending.extend(value)


def load_manifest(path: str) -> dict:
    raw = b"".join(_chunks(_manifest_parts(path), MAX_MANIFEST, "manifest_unreadable"))
    try:
        text = raw.decode("utf-8")
        _check_depth(text)
        root = json.loads(
            text, object_pairs_hook=_pairs, parse_float=_real, parse_constant=_real,
            parse_int=_integer,
        )
        if not isinstance(root, dict):
            raise Invalid("invalid_json")
        _check_tree(root)
        return root
    except Invalid:
        raise
    except RecursionError:
        raise Invalid("input_limit") from None
    except (ValueError, OverflowError):
        raise Invalid("invalid_json") from None


def artifact_sha256(manifest_path: str, relative_path: str) -> str:
    """Hash the exact local bytes, without inspecting signatures or archives."""
    parts = _manifest_parts(manifest_path)
    validate_relative(relative_path)
    digest = hashlib.sha256()
    for block in _chunks(parts[:-1] + relative_path.split("/"), MAX_ARTIFACT,
                         "artifact_unreadable"):
        digest.update(block)
    return digest.hexdigest()
