"""A safe subset of the Sigma rule format, evaluated against events. No code is executed."""

from __future__ import annotations

import fnmatch
import logging
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .models import Event, Finding, Kind, Severity

log = logging.getLogger(__name__)
MAX_RULE_BYTES = 256 * 1024
_CATEGORIES = {"process_creation": Kind.PROCESS_START, "network_connection": Kind.NETWORK_CONNECT,
               "file_event": Kind.FILE_NEW}
_FIELDS = {"commandline": "cmdline", "image": "name", "parentimage": "parent",
           "destinationip": "ip", "destinationport": "port", "targetfilename": "path"}
_LEVELS = {"informational": Severity.LOW, "low": Severity.LOW, "medium": Severity.MEDIUM,
           "high": Severity.HIGH, "critical": Severity.CRITICAL}
Test = Callable[[Event], bool]


class SigmaError(ValueError):
    """The rule uses something outside the supported subset."""


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    description: str
    severity: Severity
    technique: str
    kind: Kind | None
    matches: Test


def _field_test(key: str, expected: Any) -> Test:
    name, *mods = key.split("|")
    unknown = set(mods) - {"contains", "startswith", "endswith", "all"}
    if unknown:
        raise SigmaError(f"Unsupported modifier: {', '.join(sorted(unknown))}")
    field = _FIELDS.get(name.lower(), name.lower())
    values = [str(v).lower() for v in (expected if isinstance(expected, list) else [expected])]

    def one(actual: str, value: str) -> bool:
        if "contains" in mods:
            return value in actual
        if "startswith" in mods:
            return actual.startswith(value)
        if "endswith" in mods:
            return actual.endswith(value)
        return fnmatch.fnmatchcase(actual, value)

    combine = all if "all" in mods else any

    def test(event: Event) -> bool:
        actual = str(event.data.get(field, "")).lower()
        return combine(one(actual, value) for value in values)

    return test


def _selection(body: Any) -> Test:
    if isinstance(body, list):  # a list of maps means any of them
        options = [_selection(item) for item in body]
        return lambda e: any(option(e) for option in options)
    if not isinstance(body, dict):
        raise SigmaError("Keyword selections are not supported")
    tests = [_field_test(k, v) for k, v in body.items()]
    return lambda e: all(test(e) for test in tests)


_TOKEN = re.compile(r"\s*(\(|\)|[\w*]+|[^\s])")


def _condition(text: str, named: dict[str, Test]) -> Test:
    tokens: list[str] = []
    for match in _TOKEN.finditer(text):
        tok = match.group(1)
        if tok not in ("(", ")") and not re.fullmatch(r"[\w*]+", tok):
            raise SigmaError(f"Unsupported operator in condition: {tok!r}")
        tokens.append(tok)
    if not tokens:
        raise SigmaError("Empty condition")
    position = 0

    def peek() -> str:
        return tokens[position].lower() if position < len(tokens) else ""

    def peek_raw() -> str:
        return tokens[position] if position < len(tokens) else ""

    def take() -> str:
        nonlocal position
        token = peek_raw()
        position += 1
        return token

    def expr() -> Test:
        left = term()
        while peek() == "or":
            take()
            left = (lambda a, b: lambda e: a(e) or b(e))(left, term())
        return left

    def term() -> Test:
        left = factor()
        while peek() == "and":
            take()
            left = (lambda a, b: lambda e: a(e) and b(e))(left, factor())
        return left

    def factor() -> Test:
        token = take()
        low = token.lower()
        if low == "not":  # nosec B105
            inner = factor()
            return lambda e: not inner(e)
        if token == "(":  # nosec B105
            inner = expr()
            if take() != ")":
                raise SigmaError("Unbalanced brackets")
            return inner
        if low in ("1", "all") and peek() == "of":
            take()
            pattern = take()
            pattern = "*" if pattern.lower() == "them" else pattern
            group = [t for n, t in named.items() if fnmatch.fnmatchcase(n, pattern)]
            if not group:
                raise SigmaError(f"No selection matches {pattern}")
            combine = any if low == "1" else all  # nosec B105
            return lambda e: combine(t(e) for t in group)
        if token in named:
            return named[token]
        raise SigmaError(f"Unknown name in condition: {token!r}")

    result = expr()
    if position != len(tokens):
        raise SigmaError("Unexpected text in condition")
    return result


def parse_rule(doc: dict[str, Any]) -> Rule:
    detection = dict(doc.get("detection") or {})
    condition = str(detection.pop("condition", ""))
    if not condition or not doc.get("title"):
        raise SigmaError("A rule needs a title and a condition")
    named = {name: _selection(body) for name, body in detection.items()}
    tags = [str(t) for t in doc.get("tags") or []]
    technique = next((t.removeprefix("attack.").upper() for t in tags
                      if t.lower().startswith("attack.t")), "")
    category = (doc.get("logsource") or {}).get("category")
    return Rule(str(doc.get("id") or doc["title"]), str(doc["title"])[:200],
                str(doc.get("description", ""))[:500],
                _LEVELS.get(str(doc.get("level", "medium")), Severity.MEDIUM), technique,
                _CATEGORIES.get(category), _condition(condition, named))


def load_rules(*folders: Path) -> tuple[list[Rule], list[str]]:
    """Load every *.yml file. A broken rule is reported and skipped."""
    rules: list[Rule] = []
    errors: list[str] = []
    for folder in folders:
        for path in sorted(folder.glob("*.yml")) if folder.is_dir() else []:
            try:
                if path.stat().st_size > MAX_RULE_BYTES:
                    raise SigmaError("File is too large")
                for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
                    if doc:
                        rules.append(parse_rule(doc))
            except (SigmaError, yaml.YAMLError, OSError, AttributeError, TypeError) as error:
                errors.append(f"{path.name}: {error}")
                log.warning("Skipped Sigma rule file %s: %s", path.name, error)
    return rules, errors


def match(rules: list[Rule], event: Event) -> list[Finding]:
    pid = str(event.data.get("pid", ""))
    return [Finding(
        f"sigma:{rule.id}", rule.title, rule.severity, rule.technique or "-",
        str(event.data.get("name") or event.data.get("process") or "system"),
        rule.description or f"Sigma rule matched: {event.summary[:200]}",
        "Confirm that you ran this. If not, stop the process and investigate.",
        {"type": "stop_process", "target": pid} if pid and event.kind is Kind.PROCESS_START else None,
    ) for rule in rules if (rule.kind is None or rule.kind is event.kind) and rule.matches(event)]
