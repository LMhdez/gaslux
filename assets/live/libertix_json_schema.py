#!/usr/bin/env python3
"""Validate Libertix runtime documents against their versioned JSON schemas."""

from __future__ import annotations

import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ModuleNotFoundError:  # pragma: no cover - e.g. Fedora/Nobara live Python
    Draft202012Validator = None  # type: ignore[assignment]
    FormatChecker = None  # type: ignore[assignment]

MODULE_DIRECTORY = Path(__file__).resolve().parent
SCHEMA_DIRECTORIES = (
    MODULE_DIRECTORY / "schemas",
    MODULE_DIRECTORY.parents[1] / "schemas",
)


def _schema_path(schema_name: str) -> Path:
    for directory in SCHEMA_DIRECTORIES:
        candidate = directory / schema_name
        if candidate.is_file():
            return candidate
    searched = ", ".join(str(directory) for directory in SCHEMA_DIRECTORIES)
    raise FileNotFoundError(f"cannot find {schema_name}; searched: {searched}")


@lru_cache(maxsize=2)
def _load_schema(schema_name: str) -> dict[str, Any]:
    return json.loads(_schema_path(schema_name).read_text(encoding="utf-8"))


@lru_cache(maxsize=2)
def _validator(schema_name: str) -> Draft202012Validator:
    schema = _load_schema(schema_name)
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def _resolve_ref(ref: str, root: dict[str, Any]) -> dict[str, Any]:
    node: Any = root
    for part in ref.lstrip("#/").split("/"):
        node = node[part]
    return node


def _validate_node(value: Any, schema: dict[str, Any], root: dict[str, Any], loc: str) -> None:
    if "$ref" in schema:
        _validate_node(value, _resolve_ref(schema["$ref"], root), root, loc)
    if "const" in schema and value != schema["const"]:
        raise ValueError(f"{loc}: expected constant {schema['const']!r}")
    if "enum" in schema and value not in schema["enum"]:
        raise ValueError(f"{loc}: {value!r} is not one of {schema['enum']!r}")
    expected_type = schema.get("type")
    if expected_type == "object" or (
        expected_type is None and isinstance(value, dict) and ("properties" in schema or "required" in schema)
    ):
        if not isinstance(value, dict):
            raise ValueError(f"{loc}: expected object")
        for req in schema.get("required", ()):
            if req not in value:
                raise ValueError(f"{loc}: {req!r} is a required property")
        props = schema.get("properties", {})
        if schema.get("additionalProperties") is False:
            extra = set(value) - set(props)
            if extra:
                raise ValueError(f"{loc}: unexpected properties {sorted(extra)!r}")
        for k, sub in props.items():
            if k in value:
                _validate_node(value[k], sub, root, f"{loc}.{k}" if loc != "document" else k)
    elif expected_type == "array":
        if not isinstance(value, list):
            raise ValueError(f"{loc}: expected array")
        if "items" in schema:
            for idx, item in enumerate(value):
                _validate_node(item, schema["items"], root, f"{loc}[{idx}]")
    elif expected_type == "string":
        if not isinstance(value, str):
            raise ValueError(f"{loc}: expected string")
        if "minLength" in schema and len(value) < schema["minLength"]:
            raise ValueError(f"{loc}: string shorter than {schema['minLength']}")
        if "pattern" in schema and re.search(schema["pattern"], value) is None:
            raise ValueError(f"{loc}: {value!r} does not match {schema['pattern']!r}")
    elif expected_type == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{loc}: expected integer")
        if "minimum" in schema and value < schema["minimum"]:
            raise ValueError(f"{loc}: below minimum {schema['minimum']}")
    elif expected_type == "boolean":
        if not isinstance(value, bool):
            raise ValueError(f"{loc}: expected boolean")
    elif expected_type == "null":
        if value is not None:
            raise ValueError(f"{loc}: expected null")

    if "oneOf" in schema:
        matches = 0
        for sub in schema["oneOf"]:
            try:
                _validate_node(value, sub, root, loc)
                matches += 1
            except ValueError:
                pass
        if matches != 1:
            raise ValueError(f"{loc}: failed oneOf constraint")
    if "if" in schema and "then" in schema:
        matched = True
        try:
            _validate_node(value, schema["if"], root, loc)
        except ValueError:
            matched = False
        if matched:
            _validate_node(value, schema["then"], root, loc)
    for sub in schema.get("allOf", ()):
        _validate_node(value, sub, root, loc)


def validate_json_schema(schema_name: str, value: Any) -> None:
    """Raise ValueError with the first stable validation error, if any."""
    if Draft202012Validator is None:
        schema = _load_schema(schema_name)
        _validate_node(value, schema, schema, "document")
        return

    errors = sorted(
        _validator(schema_name).iter_errors(value),
        key=lambda error: tuple(str(part) for part in error.absolute_path),
    )
    if not errors:
        return

    error = errors[0]
    location = ".".join(str(part) for part in error.absolute_path) or "document"
    raise ValueError(f"{location}: {error.message}")
