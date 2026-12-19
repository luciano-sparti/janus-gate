"""YAML policy pack loader and schema validator (built-in + custom packs)."""

from __future__ import annotations

import re
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .models import PolicyRule, Severity

SUPPORTED_OPERATORS: frozenset[str] = frozenset(
    {
        "exists",
        "is_empty",
        "equals",
        "not_equals",
        "in",
        "not_in",
        "contains",
        "not_contains",
        "any_in",
        "matches",
        "not_matches",
        "any_matches",
    }
)

KNOWN_RESOURCE_TYPES: frozenset[str] = frozenset(
    {
        "gha.workflow",
        "gha.job",
        "gha.step",
        "docker.stage",
        "docker.from",
        "docker.env",
        "docker.run",
        "docker.add",
        "docker.expose",
        "compose.service",
        "k8s.pod",
        "k8s.container",
        "k8s.rbac",
        "tf.aws_iam_policy",
        "tf.aws_security_group",
        "tf.aws_s3_bucket",
        "tf.aws_s3_public_access_block",
        "tf.aws_ebs_volume",
        "tf.aws_db_instance",
        "tf.aws_cloudtrail",
        "tf.aws_instance",
        "tf.aws_kms_key",
    }
)


def validate_match_spec(match_spec: Any, rule_id: str) -> None:
    """Recursively validate a rule's declarative match tree, operators, and regexes."""
    if not isinstance(match_spec, dict) or not match_spec:
        raise ValueError(f"Rule '{rule_id}' match block must be a non-empty mapping.")

    if "all_of" in match_spec:
        sub = match_spec["all_of"]
        if not isinstance(sub, list) or not sub:
            raise ValueError(f"Rule '{rule_id}' 'all_of' must be a non-empty list.")
        for item in sub:
            validate_match_spec(item, rule_id)
        return
    if "any_of" in match_spec:
        sub = match_spec["any_of"]
        if not isinstance(sub, list) or not sub:
            raise ValueError(f"Rule '{rule_id}' 'any_of' must be a non-empty list.")
        for item in sub:
            validate_match_spec(item, rule_id)
        return
    if "not" in match_spec:
        validate_match_spec(match_spec["not"], rule_id)
        return

    field = match_spec.get("field")
    op = match_spec.get("op")
    if not isinstance(field, str) or not field.strip():
        raise ValueError(f"Rule '{rule_id}' leaf condition missing non-empty 'field'.")
    if not isinstance(op, str) or op not in SUPPORTED_OPERATORS:
        valid = ", ".join(sorted(SUPPORTED_OPERATORS))
        raise ValueError(
            f"Rule '{rule_id}' uses unsupported operator '{op}'; expected one of: {valid}"
        )
    if op in ("matches", "not_matches", "any_matches"):
        val = match_spec.get("value")
        if val is None or not isinstance(val, str):
            raise ValueError(f"Rule '{rule_id}' operator '{op}' requires a string regex 'value'.")
        try:
            re.compile(val)
        except re.error as exc:
            raise ValueError(f"Rule '{rule_id}' has invalid regex '{val}': {exc}") from exc


def _parse_rule(raw: dict[str, Any], default_pack: str) -> PolicyRule:
    required = ("id", "title", "severity", "resource_type", "match")
    for key in required:
        if key not in raw:
            raise ValueError(f"Policy rule missing required field '{key}': {raw}")

    rule_id = str(raw["id"]).strip()
    if not rule_id:
        raise ValueError("Policy rule 'id' must not be empty.")
    match = raw["match"]
    validate_match_spec(match, rule_id)

    return PolicyRule(
        id=rule_id,
        title=str(raw["title"]),
        description=str(raw.get("description", raw["title"])),
        severity=Severity.from_str(str(raw["severity"])),
        pack=str(raw.get("pack", default_pack)),
        resource_type=str(raw["resource_type"]),
        frameworks=tuple(str(f) for f in raw.get("frameworks", [])),
        remediation=str(raw.get("remediation", "")),
        match=dict(match),
        references=tuple(str(r) for r in raw.get("references", [])),
    )


def _load_yaml_document(content: str, fallback_pack: str) -> list[PolicyRule]:
    data = yaml.safe_load(content)
    if not isinstance(data, dict):
        return []
    pack = str(data.get("pack", fallback_pack))
    rules_raw = data.get("rules", [])
    if not isinstance(rules_raw, list):
        raise ValueError(f"Expected 'rules' list in policy pack '{pack}'")
    return [_parse_rule(item, pack) for item in rules_raw if isinstance(item, dict)]


def list_builtin_packs() -> tuple[str, ...]:
    """Return sorted names of all built-in policy packs."""
    packs: set[str] = set()
    policy_pkg = resources.files("janus.policies")
    for entry in sorted(policy_pkg.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith((".yaml", ".yml")):
            continue
        for rule in _load_yaml_document(entry.read_text(encoding="utf-8"), entry.name):
            packs.add(rule.pack)
    return tuple(sorted(packs))


def load_policies(
    enabled_packs: tuple[str, ...] | None = None,
    custom_dir: Path | None = None,
) -> list[PolicyRule]:
    """Load built-in YAML policy packs plus optional custom YAML rules."""
    all_builtin: list[PolicyRule] = []
    available_packs: set[str] = set()

    policy_pkg = resources.files("janus.policies")
    for entry in sorted(policy_pkg.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith((".yaml", ".yml")):
            continue
        pack_rules = _load_yaml_document(entry.read_text(encoding="utf-8"), entry.name)
        for rule in pack_rules:
            available_packs.add(rule.pack)
            all_builtin.append(rule)

    custom_rules: list[PolicyRule] = []
    if custom_dir is not None:
        if not custom_dir.is_dir():
            raise ValueError(f"Custom policies directory not found: {custom_dir}")
        for path in sorted(custom_dir.rglob("*.y*ml")):
            if path.suffix.lower() not in (".yaml", ".yml"):
                continue
            pack_rules = _load_yaml_document(path.read_text(encoding="utf-8"), "custom")
            for rule in pack_rules:
                available_packs.add(rule.pack)
                custom_rules.append(rule)

    if enabled_packs is not None:
        unknown = [p for p in enabled_packs if p not in available_packs]
        if unknown:
            valid = ", ".join(sorted(available_packs))
            raise ValueError(
                f"Unknown policy pack(s): {', '.join(unknown)}. Available packs: {valid}"
            )

    rules: list[PolicyRule] = []
    seen_ids: set[str] = set()
    for rule in all_builtin:
        if enabled_packs is not None and rule.pack not in enabled_packs:
            continue
        if rule.id not in seen_ids:
            rules.append(rule)
            seen_ids.add(rule.id)

    for rule in custom_rules:
        if rule.id not in seen_ids:
            rules.append(rule)
            seen_ids.add(rule.id)

    return rules


def validate_custom_policies(custom_dir: Path) -> tuple[int, list[str]]:
    """Validate all YAML policy files in `custom_dir`, returning (rule_count, errors)."""
    if not custom_dir.is_dir():
        return 0, [f"Custom policies directory does not exist: {custom_dir}"]

    errors: list[str] = []
    seen_ids: set[str] = set()
    builtin_ids = {r.id for r in load_policies()}
    count = 0

    for path in sorted(custom_dir.rglob("*.y*ml")):
        if path.suffix.lower() not in (".yaml", ".yml"):
            continue
        try:
            pack_rules = _load_yaml_document(path.read_text(encoding="utf-8"), "custom")
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{path}: {exc}")
            continue

        for rule in pack_rules:
            count += 1
            if rule.id in seen_ids or rule.id in builtin_ids:
                errors.append(f"{path}: duplicate rule id '{rule.id}'")
            seen_ids.add(rule.id)
            if rule.resource_type not in KNOWN_RESOURCE_TYPES:
                errors.append(
                    f"{path}: rule '{rule.id}' targets unknown resource_type '{rule.resource_type}'"
                )

    return count, errors
