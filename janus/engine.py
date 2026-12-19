"""Declarative YAML Policy-as-Code evaluation engine."""

from __future__ import annotations

import re
from datetime import date
from typing import Any

from .config import JanusConfig
from .models import Finding, PolicyRule, Resource, ScanResult, Waiver

_MISSING = object()


def _resolve_field(data: dict[str, Any], field_path: str) -> Any:
    """Resolve dot-separated path into nested dictionaries."""
    current: Any = data
    for part in field_path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            return _MISSING
    return current


def _evaluate_leaf(attributes: dict[str, Any], cond: dict[str, Any]) -> bool:
    field = str(cond["field"])
    op = str(cond["op"])
    expected = cond.get("value")
    actual = _resolve_field(attributes, field)

    if op == "exists":
        return (actual is not _MISSING and actual is not None) is bool(expected)

    if op == "is_empty":
        is_empty = (
            actual is _MISSING or actual is None or actual == "" or actual == [] or actual == {}
        )
        return is_empty is bool(expected)

    if actual is _MISSING:
        return op in ("not_equals", "not_in", "not_matches", "not_contains")

    if op == "equals":
        return bool(actual == expected)
    if op == "not_equals":
        return bool(actual != expected)
    if op == "in":
        return isinstance(expected, list) and actual in expected
    if op == "not_in":
        return isinstance(expected, list) and actual not in expected
    if op == "contains":
        if isinstance(actual, (list, tuple, set)):
            return expected in actual
        if isinstance(actual, str) and expected is not None:
            return str(expected) in actual
        return False
    if op == "not_contains":
        if isinstance(actual, (list, tuple, set)):
            return expected not in actual
        if isinstance(actual, str) and expected is not None:
            return str(expected) not in actual
        return True
    if op == "any_in":
        if isinstance(actual, (list, tuple, set)) and isinstance(expected, list):
            return any(item in expected for item in actual)
        return False
    if op == "matches":
        if not isinstance(actual, str) or expected is None:
            return False
        return re.search(str(expected), actual, flags=re.IGNORECASE | re.MULTILINE) is not None
    if op == "not_matches":
        if not isinstance(actual, str) or expected is None:
            return True
        return re.search(str(expected), actual, flags=re.IGNORECASE | re.MULTILINE) is None
    if op == "any_matches":
        if not isinstance(actual, list) or expected is None:
            return False
        pattern = re.compile(str(expected), flags=re.IGNORECASE | re.MULTILINE)
        return any(isinstance(item, str) and pattern.search(item) is not None for item in actual)

    raise ValueError(f"Unsupported policy operator: '{op}'")


def evaluate_match(attributes: dict[str, Any], match_spec: dict[str, Any]) -> bool:
    """Evaluate a declarative match tree (all_of / any_of / not / leaf)."""
    if "all_of" in match_spec:
        return all(evaluate_match(attributes, sub) for sub in match_spec["all_of"])
    if "any_of" in match_spec:
        return any(evaluate_match(attributes, sub) for sub in match_spec["any_of"])
    if "not" in match_spec:
        return not evaluate_match(attributes, match_spec["not"])
    return _evaluate_leaf(attributes, match_spec)


def evaluate_resources(
    target: str,
    files_scanned: int,
    resources: list[Resource],
    rules: list[PolicyRule],
    config: JanusConfig,
    parse_errors: list[str] | None = None,
    today: date | None = None,
) -> ScanResult:
    """Evaluate all loaded policy rules against extracted resources."""
    active_waivers, expired_waivers = config.active_and_expired_waivers(today=today)
    expiring_soon = config.expiring_soon_waivers(active_waivers, today=today)
    matched_waivers: set[Waiver] = set()

    rules_by_type: dict[str, list[PolicyRule]] = {}
    for rule in rules:
        rules_by_type.setdefault(rule.resource_type, []).append(rule)

    findings: list[Finding] = []
    for res in resources:
        for rule in rules_by_type.get(res.resource_type, ()):
            if evaluate_match(res.attributes, rule.match):
                waiver = config.match_waiver(rule.id, res.file_path, active_waivers)
                if waiver is not None:
                    matched_waivers.add(waiver)
                findings.append(
                    Finding(
                        rule_id=rule.id,
                        title=rule.title,
                        description=rule.description,
                        severity=rule.severity,
                        pack=rule.pack,
                        frameworks=rule.frameworks,
                        file_path=res.file_path,
                        line=res.line,
                        resource_name=res.name,
                        remediation=rule.remediation,
                        waived=waiver is not None,
                        waiver_reason=waiver.reason if waiver else None,
                        references=rule.references,
                    )
                )

    findings.sort(key=lambda f: (-int(f.severity), f.file_path, f.line, f.rule_id))
    unused_waivers = [w for w in active_waivers if w not in matched_waivers]

    return ScanResult(
        target=target,
        files_scanned=files_scanned,
        resources_evaluated=len(resources),
        rules_loaded=len(rules),
        findings=findings,
        expired_waivers=expired_waivers,
        expiring_soon_waivers=expiring_soon,
        unused_waivers=unused_waivers,
        parse_errors=list(parse_errors or ()),
    )
