"""Zero-dependency strict YAML 1.2 Core Schema mapping parser and canonical emitter."""

from __future__ import annotations

import json
import math
from typing import Any


def _strip_comment_outside_quotes(line: str) -> str:
    """Strip # comments only when outside single or double quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(line):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == "#" and (idx == 0 or line[idx - 1].isspace()):
                return line[:idx].rstrip()
    return line.rstrip()


def _check_unsafe_yaml_tokens(text: str) -> None:
    stripped = text.strip()
    if stripped.startswith("---"):
        # Allow a single leading document start marker only
        rest = stripped[3:].lstrip()
        if "\n---" in rest:
            raise ValueError("Multi-document YAML streams are not supported")


def _reject_unsafe_scalar_prefix(raw: str) -> None:
    if not raw:
        return
    if raw[0] in ("&", "*", "!"):
        raise ValueError(f"Unsupported YAML feature in value: {raw!r}")
    if raw == "<<":
        raise ValueError("YAML merge keys ('<<') are not supported")


def _split_top_level_comma(inner: str) -> list[str]:
    items: list[str] = []
    cur: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if in_double:
            cur.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            cur.append(ch)
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
                cur.append(ch)
            elif ch == "'":
                in_single = True
                cur.append(ch)
            elif ch == "[":
                depth += 1
                cur.append(ch)
            elif ch == "]":
                depth -= 1
                cur.append(ch)
            elif ch == "," and depth == 0:
                items.append("".join(cur).strip())
                cur = []
            else:
                cur.append(ch)
    tail = "".join(cur).strip()
    if tail:
        items.append(tail)
    return items


def _parse_scalar(raw: str) -> Any:
    s = raw.strip()
    if s == "" or s in ("null", "Null", "NULL", "~"):
        return None
    _reject_unsafe_scalar_prefix(s)

    if s.startswith('"'):
        if not s.endswith('"') or len(s) < 2:
            raise ValueError(f"Unterminated double-quoted string: {raw!r}")
        return json.loads(s)

    if s.startswith("'"):
        if not s.endswith("'") or len(s) < 2:
            raise ValueError(f"Unterminated single-quoted string: {raw!r}")
        return s[1:-1].replace("''", "'")

    if s.startswith("[") and s.endswith("]"):
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in _split_top_level_comma(inner)]

    # YAML 1.2 Core Schema booleans ONLY (no yes/no/on/off Norway-bug coercion)
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False

    # Integers
    try:
        if s.startswith(("0x", "0X")):
            return int(s, 16)
        if s.startswith(("0o", "0O")):
            return int(s, 8)
        if all(c.isdigit() or c in "+-" for c in s) and (s.isdigit() or (s[0] in "+-" and s[1:].isdigit())):
            return int(s, 10)
    except ValueError:
        pass

    # Floats (reject NaN/Inf)
    lower = s.lower()
    if lower in (".nan", ".inf", "+.inf", "-.inf", "nan", "inf", "+inf", "-inf"):
        raise ValueError(f"Non-finite float not allowed in YAML: {s!r}")
    if any(c in s for c in (".", "e", "E")):
        try:
            fval = float(s)
            if math.isnan(fval) or math.isinf(fval):
                raise ValueError(f"Non-finite float not allowed in YAML: {s!r}")
            return fval
        except ValueError:
            pass

    return s


def _split_key_value(content: str) -> tuple[str, str]:
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(content):
        if in_double:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_double = False
        elif in_single:
            if ch == "'":
                in_single = False
        else:
            if ch == '"':
                in_double = True
            elif ch == "'":
                in_single = True
            elif ch == ":" and (idx + 1 == len(content) or content[idx + 1].isspace()):
                key_raw = content[:idx].strip()
                val_raw = content[idx + 1 :].strip()
                if not key_raw:
                    raise ValueError(f"Empty YAML key in line: {content!r}")
                _reject_unsafe_scalar_prefix(key_raw)
                if key_raw == "<<":
                    raise ValueError("YAML merge keys ('<<') are not supported")
                if (key_raw.startswith('"') and key_raw.endswith('"')) or (
                    key_raw.startswith("'") and key_raw.endswith("'")
                ):
                    key = str(_parse_scalar(key_raw))
                else:
                    key = key_raw
                return key, val_raw
    raise ValueError(f"Expected 'key: value' mapping entry, got: {content!r}")


def parse_yaml(text: str) -> dict[str, Any]:
    """Parse a strict YAML 1.2 Core Schema mapping into a Python dict."""
    _check_unsafe_yaml_tokens(text)
    raw_lines = text.splitlines()
    tokens: list[tuple[int, str]] = []
    for lineno, raw_line in enumerate(raw_lines, start=1):
        leading = len(raw_line) - len(raw_line.lstrip(" "))
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip())]:
            raise ValueError(f"Tabs are not allowed in YAML indentation (line {lineno})")
        cleaned = _strip_comment_outside_quotes(raw_line)
        if not cleaned.strip():
            continue
        stripped = cleaned.strip()
        if stripped == "---":
            if not tokens:
                continue
            raise ValueError(f"Multi-document YAML streams are not supported (line {lineno})")
        if stripped == "...":
            break
        tokens.append((leading, stripped))

    if not tokens:
        return {}

    def _parse_block(idx: int, expected_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return {}, idx
        indent, first = tokens[idx]
        if first.startswith("- ") or first == "-":
            items: list[Any] = []
            while idx < len(tokens):
                cur_indent, line = tokens[idx]
                if cur_indent < expected_indent:
                    break
                if cur_indent != expected_indent or not (line.startswith("- ") or line == "-"):
                    break
                item_raw = line[1:].strip()
                if not item_raw:
                    nxt, idx = _parse_block(idx + 1, expected_indent + 2)
                    items.append(nxt)
                else:
                    items.append(_parse_scalar(item_raw))
                    idx += 1
            return items, idx

        mapping: dict[str, Any] = {}
        while idx < len(tokens):
            cur_indent, line = tokens[idx]
            if cur_indent < expected_indent:
                break
            if cur_indent > expected_indent:
                raise ValueError(f"Unexpected indentation at: {line!r}")
            if line.startswith("- ") or line == "-":
                break
            key, val_raw = _split_key_value(line)
            if val_raw == "":
                if idx + 1 < len(tokens) and tokens[idx + 1][0] > cur_indent:
                    child_indent = tokens[idx + 1][0]
                    child_val, idx = _parse_block(idx + 1, child_indent)
                    mapping[key] = child_val
                else:
                    mapping[key] = None
                    idx += 1
            else:
                mapping[key] = _parse_scalar(val_raw)
                idx += 1
        return mapping, idx

    root, next_idx = _parse_block(0, tokens[0][0])
    if next_idx != len(tokens):
        raise ValueError(f"Trailing unparsed YAML at token {next_idx}")
    if not isinstance(root, dict):
        raise ValueError("YAML root must be a mapping object")
    return root


def _format_scalar(val: Any) -> str:
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, float):
        if math.isnan(val) or math.isinf(val):
            raise ValueError(f"Non-finite float not allowed in YAML: {val!r}")
        return repr(val)
    if isinstance(val, str):
        # Quote strings that could be misparsed as bool/null/number or contain special chars
        if (
            val == ""
            or val in ("true", "True", "TRUE", "false", "False", "FALSE", "null", "Null", "NULL", "~")
            or any(c in val for c in (":", "#", "\n", "\r", '"', "'", "[", "]", "{", "}", "&", "*", "!"))
            or val[0].isspace()
            or val[-1].isspace()
        ):
            return json.dumps(val, ensure_ascii=False)
        try:
            float(val)
            return json.dumps(val, ensure_ascii=False)
        except ValueError:
            return val
    raise TypeError(f"Unsupported YAML scalar type: {type(val).__name__}")


def _emit_mapping(doc: dict[str, Any], indent: int) -> list[str]:
    lines: list[str] = []
    pad = " " * indent
    for key in sorted(doc.keys()):
        val = doc[key]
        k_str = key if (key and all(c.isalnum() or c in "_-" for c in key)) else json.dumps(key, ensure_ascii=False)
        if isinstance(val, dict):
            if not val:
                lines.append(f"{pad}{k_str}: null")
            else:
                lines.append(f"{pad}{k_str}:")
                lines.extend(_emit_mapping(val, indent + 2))
        elif isinstance(val, list):
            if not val:
                lines.append(f"{pad}{k_str}: []")
            else:
                lines.append(f"{pad}{k_str}:")
                for item in val:
                    if isinstance(item, dict):
                        raise TypeError("Nested dicts inside YAML lists are not supported in safe YAML subset")
                    lines.append(f"{pad}  - {_format_scalar(item)}")
        else:
            lines.append(f"{pad}{k_str}: {_format_scalar(val)}")
    return lines


def dump_yaml(doc: dict[str, Any]) -> str:
    """Emit a deterministic sorted-key 2-space indented YAML string."""
    if not isinstance(doc, dict):
        raise TypeError("dump_yaml requires a dict root")
    if not doc:
        return "{}\n" if False else ""
    return "\n".join(_emit_mapping(doc, 0)) + "\n"
