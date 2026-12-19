"""Native SARIF 2.1.0 reporter for GitHub Security -> Code Scanning."""

from __future__ import annotations

import json
from typing import Any

from .. import __version__
from ..models import PolicyRule, ScanResult, Severity

_SECURITY_SCORE: dict[Severity, str] = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
}


def render_sarif(result: ScanResult, rules: list[PolicyRule]) -> str:
    """Render findings (with SARIF 2.1.0 suppressions for waived items) into valid SARIF 2.1.0."""
    rule_index = {rule.id: rule for rule in rules}

    sarif_rules: list[dict[str, Any]] = []
    for rule in rules:
        md_parts = [
            f"**{rule.title}**",
            rule.description,
            f"**Remediation:** {rule.remediation}",
            f"**Frameworks:** {', '.join(rule.frameworks)}",
        ]
        if rule.references:
            refs_md = "\n".join(f"- {ref}" for ref in rule.references)
            md_parts.append(f"**References:**\n{refs_md}")

        rule_obj: dict[str, Any] = {
            "id": rule.id,
            "name": rule.id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "help": {
                "text": rule.remediation or rule.description,
                "markdown": "\n\n".join(md_parts),
            },
            "defaultConfiguration": {"level": rule.severity.sarif_level},
            "properties": {
                "tags": ["security", rule.pack, *rule.frameworks],
                "security-severity": _SECURITY_SCORE[rule.severity],
                "precision": "high",
            },
        }
        if rule.references:
            rule_obj["helpUri"] = rule.references[0]
        sarif_rules.append(rule_obj)

    sarif_results: list[dict[str, Any]] = []
    for f in result.findings:
        if f.rule_id not in rule_index:
            continue
        item: dict[str, Any] = {
            "ruleId": f.rule_id,
            "level": f.severity.sarif_level,
            "message": {"text": f"{f.title} ({f.resource_name}). Fix: {f.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.file_path},
                        "region": {"startLine": max(f.line, 1)},
                    }
                }
            ],
        }
        if f.waived:
            item["suppressions"] = [
                {
                    "kind": "inSource",
                    "status": "accepted",
                    "justification": f.waiver_reason or "Waived in .janus.yaml",
                }
            ]
        sarif_results.append(item)

    sarif_doc: dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Janus",
                        "informationUri": "https://github.com/luciano-sparti/janus-gate",
                        "version": __version__,
                        "rules": sarif_rules,
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)
