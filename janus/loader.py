"""YAML policy pack loader (built-in packs + user-supplied custom policies)."""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from .models import PolicyRule, Severity


def _parse_rule(raw: dict[str, Any], default_pack: str) -> PolicyRule:
    required = ("id", "title", "severity", "resource_type", "match")
    for key in required:
        if key not in raw:
            raise ValueError(f"Policy rule missing required field '{key}': {raw}")

    return PolicyRule(
        id=str(raw["id"]),
        title=str(raw["title"]),
        description=str(raw.get("description", raw["title"])),
        severity=Severity.from_str(str(raw["severity"])),
        pack=str(raw.get("pack", default_pack)),
        resource_type=str(raw["resource_type"]),
        frameworks=tuple(str(f) for f in raw.get("frameworks", [])),
        remediation=str(raw.get("remediation", "")),
        match=dict(raw["match"]),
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


def load_policies(
    enabled_packs: tuple[str, ...] | None = None,
    custom_dir: Path | None = None,
) -> list[PolicyRule]:
    """Load built-in YAML policy packs plus optional custom YAML rules."""
    rules: list[PolicyRule] = []
    seen_ids: set[str] = set()

    policy_pkg = resources.files("janus.policies")
    for entry in sorted(policy_pkg.iterdir(), key=lambda p: p.name):
        if not entry.name.endswith((".yaml", ".yml")):
            continue
        pack_rules = _load_yaml_document(entry.read_text(encoding="utf-8"), entry.name)
        for rule in pack_rules:
            if enabled_packs is not None and rule.pack not in enabled_packs:
                continue
            if rule.id not in seen_ids:
                rules.append(rule)
                seen_ids.add(rule.id)

    if custom_dir is not None and custom_dir.is_dir():
        for path in sorted(custom_dir.rglob("*.y*ml")):
            if path.suffix.lower() not in (".yaml", ".yml"):
                continue
            pack_rules = _load_yaml_document(path.read_text(encoding="utf-8"), "custom")
            for rule in pack_rules:
                if rule.id not in seen_ids:
                    rules.append(rule)
                    seen_ids.add(rule.id)

    return rules
