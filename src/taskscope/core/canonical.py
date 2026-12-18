"""Deterministic canonical JSON serialization, hashing, and strict type equality."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
from dataclasses import fields, is_dataclass
from typing import Any, Sequence

ABSENT_HASH = "ABSENT"


def typed_equal(a: Any, b: Any) -> bool:
    """Compare two values with strict type equality (True != 1, False != 0)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, (list, tuple)):
        if len(a) != len(b):
            return False
        return all(typed_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, dict):
        if a.keys() != b.keys():
            return False
        return all(typed_equal(a[k], b[k]) for k in a)
    if isinstance(a, float):
        if math.isnan(a) or math.isnan(b):
            return False
        return a == b
    return a == b


def is_blank(value: Any, blank_values: tuple[Any, ...]) -> bool:
    """Return True if value matches any configured blank sentinel using strict typed equality."""
    return any(typed_equal(value, bv) for bv in blank_values)


def normalize_for_json(obj: Any) -> Any:
    """Convert supported Python objects into a deterministic JSON-serializable structure."""
    if obj is None or isinstance(obj, (bool, int, str)):
        return obj
    if isinstance(obj, float):
        if math.isnan(obj) or math.isinf(obj):
            raise ValueError(f"Non-finite float not allowed in canonical JSON: {obj!r}")
        return obj
    if isinstance(obj, (bytes, bytearray, memoryview)):
        raw = bytes(obj)
        return {"__bytes_b64__": base64.b64encode(raw).decode("ascii")}
    if hasattr(obj, "to_canonical_dict") and callable(obj.to_canonical_dict):
        return normalize_for_json(obj.to_canonical_dict())
    if is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: normalize_for_json(getattr(obj, f.name)) for f in fields(obj)}
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError(f"Canonical JSON requires string dict keys, got {type(k).__name__}")
            out[k] = normalize_for_json(v)
        return out
    if isinstance(obj, (list, tuple)):
        return [normalize_for_json(item) for item in obj]
    if isinstance(obj, (set, frozenset)):
        normalized_items = [normalize_for_json(item) for item in obj]
        return sorted(
            normalized_items,
            key=lambda x: json.dumps(x, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False),
        )
    raise TypeError(f"Unsupported type for canonical JSON: {type(obj).__name__}")


def canonical_dumps(obj: Any) -> str:
    """Serialize obj into a deterministic canonical JSON string."""
    normalized = normalize_for_json(obj)
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_bytes(obj: Any) -> bytes:
    """Serialize obj into UTF-8 canonical JSON bytes."""
    return canonical_dumps(obj).encode("utf-8")


def denormalize_from_json(obj: Any) -> Any:
    """Recursively decode canonical JSON structures (including __bytes_b64__) back to Python objects."""
    if isinstance(obj, dict):
        if len(obj) == 1 and "__bytes_b64__" in obj and isinstance(obj["__bytes_b64__"], str):
            return base64.b64decode(obj["__bytes_b64__"].encode("ascii"))
        return {k: denormalize_from_json(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [denormalize_from_json(item) for item in obj]
    return obj


def sha256_canonical(obj: Any) -> str:
    """Return lowercase 64-char hex SHA-256 of canonical JSON representation."""
    return hashlib.sha256(canonical_bytes(obj)).hexdigest()


def hmac_sha256_canonical(secret: bytes, obj: Any) -> str:
    """Return lowercase 64-char hex HMAC-SHA256 of canonical JSON representation."""
    return hmac.new(secret, canonical_bytes(obj), hashlib.sha256).hexdigest()


def encode_entity_id(pk_values: Sequence[Any]) -> str:
    """Encode a primary key tuple into a stable canonical string ID."""
    if len(pk_values) == 1:
        val = pk_values[0]
        if isinstance(val, str):
            return val
        if isinstance(val, int) and not isinstance(val, bool):
            return str(val)
    return canonical_dumps(list(pk_values))


def make_entity_key(adapter: str, resource: str, entity_id: str) -> str:
    """Build a canonical EntityKey from adapter, resource_id, and entity_id."""
    return f"{adapter}:{resource}#{entity_id}"
