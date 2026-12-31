"""
Validation of tool input schemas, which come from servers we do not control.

A schema that cannot be used to check arguments must stop calls, not wave them
through. `schema_defect()` decides that when a tool is discovered, and
`argument_problem()` refuses the call if checking fails for any reason.

Two things a hostile schema could do are ruled out here: `$ref` may only point
inside the schema itself (so validation never fetches a URL), and patterns are
matched with a time limit, and references followed only so many times (so one
cannot stall the gateway).
"""
from __future__ import annotations

import json
from contextvars import ContextVar
from functools import lru_cache

import jsonschema
import regex
from jsonschema import Draft202012Validator, validators
from referencing import Registry

from ..audit.redaction import safe_error

MAX_SCHEMA_BYTES = 64 * 1024
MAX_DEPTH = 32
PATTERN_TIMEOUT = 0.1
MAX_REFERENCES = 2000
UNUSABLE = "its input schema cannot be used to check arguments"


class UnusableSchema(ValueError):
    pass


def _matches(pattern: str, text: str) -> bool:
    try:
        return regex.search(pattern, text, timeout=PATTERN_TIMEOUT) is not None
    except TimeoutError as exc:
        raise UnusableSchema("a pattern takes too long to match") from exc


def _pattern(validator, pattern, instance, schema):
    if validator.is_type(instance, "string") and not _matches(pattern, instance):
        yield jsonschema.ValidationError("does not match the required pattern")


def _pattern_properties(validator, patterns, instance, schema):
    if validator.is_type(instance, "object"):
        for pattern, subschema in patterns.items():
            for key, value in instance.items():
                if _matches(pattern, key):
                    yield from validator.descend(value, subschema, path=key, schema_path=pattern)


def _additional_properties(validator, allowed, instance, schema):
    if not validator.is_type(instance, "object"):
        return
    known, patterns = schema.get("properties", {}), schema.get("patternProperties", {})
    for key, value in instance.items():
        if key in known or any(_matches(p, key) for p in patterns):
            continue
        if validator.is_type(allowed, "object"):
            yield from validator.descend(value, allowed, path=key)
        elif allowed is False:
            yield jsonschema.ValidationError(f"unexpected argument {key!r}")


_references: ContextVar[int] = ContextVar("references", default=0)


def _ref(validator, ref, instance, schema):
    followed = _references.get() + 1
    if followed > MAX_REFERENCES:
        raise UnusableSchema("its references multiply")
    _references.set(followed)
    yield from Draft202012Validator.VALIDATORS["$ref"](validator, ref, instance, schema)


Validator = validators.extend(
    Draft202012Validator,
    {"$ref": _ref, "pattern": _pattern, "patternProperties": _pattern_properties, "additionalProperties": _additional_properties},
)
_NO_FETCHING = Registry()


def _validator(schema: dict):
    _references.set(0)
    return Validator(schema, registry=_NO_FETCHING)


def _resolves(root: dict, ref: str) -> bool:
    if ref == "#":
        return True
    if not ref.startswith("#/"):
        return False
    node = root
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            return False
        node = node[part]
    return isinstance(node, (dict, bool))


def _walk(node, root: dict, depth: int = 0) -> str | None:
    if depth > MAX_DEPTH:
        return "it is nested too deeply"
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("$ref", "$dynamicRef") and isinstance(value, str) and not _resolves(root, value):
                return "it refers to something outside itself"
            if key in ("$id", "$anchor", "$dynamicAnchor") and depth and isinstance(value, str):
                return f"it uses {key}, which is not supported"
            if key == "pattern" and isinstance(value, str) and not _compiles(value):
                return "it has an invalid pattern"
            if key == "patternProperties" and isinstance(value, dict) and not all(map(_compiles, value)):
                return "it has an invalid pattern"
            if problem := _walk(value, root, depth + 1):
                return problem
    elif isinstance(node, list):
        for value in node:
            if problem := _walk(value, root, depth + 1):
                return problem
    return None


def _compiles(pattern: str) -> bool:
    try:
        regex.compile(pattern)
        return True
    except (regex.error, ValueError, OverflowError):
        return False


def schema_defect(schema) -> str | None:
    """Why this schema cannot be relied on, or None when it can."""
    try:
        return _defect(json.dumps(schema, sort_keys=True))
    except (TypeError, ValueError, RecursionError):
        return "it is not valid JSON"


@lru_cache(maxsize=1024)
def _defect(text: str) -> str | None:
    if len(text) > MAX_SCHEMA_BYTES:
        return "it is too large"
    schema = json.loads(text)
    if not isinstance(schema, dict) or schema.get("type") != "object":
        return "it does not describe an object"
    try:
        if problem := _walk(schema, schema):
            return problem
        if '"unevaluatedProperties"' in text and '"patternProperties"' in text:
            return "it combines unevaluatedProperties with patternProperties, which is not supported"
        Draft202012Validator.check_schema(schema)
        list(_validator(schema).iter_errors({}))
    except jsonschema.SchemaError as exc:
        return safe_error(f"it is not valid JSON Schema: {exc.message}", 200)
    except Exception as exc:  # noqa: BLE001 - anything unexpected means unusable
        return safe_error(f"it cannot be evaluated ({type(exc).__name__})", 200)
    return None


def argument_problem(schema, arguments: dict) -> str | None:
    """Why these arguments must be refused, or None when they are valid. Never fails open."""
    if schema_defect(schema):
        return UNUSABLE
    try:
        error = jsonschema.exceptions.best_match(_validator(schema).iter_errors(arguments))
    except Exception:  # noqa: BLE001
        return UNUSABLE
    if error is None:
        return None
    where = ".".join(str(p) for p in error.absolute_path)
    return safe_error(f"invalid arguments{f' at {where}' if where else ''}: {error.message}", 300)
