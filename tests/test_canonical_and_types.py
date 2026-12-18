"""Tests for canonical JSON serialization, hashing, and strict type equality."""

from __future__ import annotations

import math

import pytest

from taskscope.core.canonical import (
    canonical_dumps,
    encode_entity_id,
    hmac_sha256_canonical,
    is_blank,
    make_entity_key,
    sha256_canonical,
    typed_equal,
)


def test_typed_equal_distinguishes_bool_and_int() -> None:
    assert typed_equal(True, True)
    assert typed_equal(1, 1)
    assert not typed_equal(True, 1)
    assert not typed_equal(False, 0)
    assert not typed_equal(1, 1.0)
    assert typed_equal({"a": [1, True]}, {"a": [1, True]})
    assert not typed_equal({"a": [1, True]}, {"a": [1, 1]})


def test_is_blank_strict_types() -> None:
    blanks = (None, "")
    assert is_blank(None, blanks)
    assert is_blank("", blanks)
    assert not is_blank(0, blanks)
    assert not is_blank(False, blanks)
    assert not is_blank("0", blanks)


def test_canonical_dumps_determinism_and_bytes() -> None:
    a = {"b": 2, "a": [1, b"hi"], "s": frozenset({"y", "x"})}
    b = {"s": frozenset({"x", "y"}), "a": [1, b"hi"], "b": 2}
    assert canonical_dumps(a) == canonical_dumps(b)
    assert sha256_canonical(a) == sha256_canonical(b)
    assert hmac_sha256_canonical(b"secret", a) == hmac_sha256_canonical(b"secret", b)


def test_canonical_rejects_nan_and_non_string_keys() -> None:
    with pytest.raises(ValueError):
        canonical_dumps({"x": math.nan})
    with pytest.raises(ValueError):
        canonical_dumps({"x": math.inf})
    with pytest.raises(TypeError):
        canonical_dumps({1: "bad"})  # type: ignore[dict-item]


def test_entity_id_and_key_encoding() -> None:
    assert encode_entity_id((42,)) == "42"
    assert encode_entity_id(("abc",)) == "abc"
    assert encode_entity_id((True,)) == "[true]"
    assert encode_entity_id(("org1", 9)) == '["org1",9]'
    assert make_entity_key("sqlite", "tasks", "42") == "sqlite:tasks#42"
