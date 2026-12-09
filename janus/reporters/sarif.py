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
    """Render active findings into a valid SARIF 2.1.0 document."""
    rule_index = {rule.id: rule for rule in rules}

    sarif_rules: list[dict[str, Any]] = []
    for rule in rules:
        sarif_rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.title},
                "fullDescription": {"text": rule.description},
                "help": {
                    "text": rule.remediation or rule.description,
                    "markdown": (
                        f"**{rule.title}**\n\n{rule.description}\n\n"
                        f"**Remediation:** {rule.remediation}\n\n"
                        f"**Frameworks:** {', '.join(rule.frameworks)}"
                    ),
                },
                "defaultConfiguration": {"level": rule.severity.sarif_level},
                "properties": {
                    "tags": ["security", rule.pack, *rule.frameworks],
                    "security-severity": _SECURITY_SCORE[rule.severity],
                    "precision": "high",
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for f in result.active_findings:
        if f.rule_id not in rule_index:
            continue
        sarif_results.append(
            {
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
        )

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
