"""Structured JSON reporter for SIEM/pipeline ingestion."""

from __future__ import annotations

import json
from typing import Any

from .. import __version__
from ..models import ScanResult, Severity


def render_json(
    result: ScanResult,
    fail_on: Severity,
    fail_on_expired_waivers: bool = True,
) -> str:
    """Serialize a ScanResult into deterministic indented JSON."""
    payload: dict[str, Any] = {
        "tool": {"name": "janus", "version": __version__},
        "target": result.target,
        "gate": {
            "fail_on": fail_on.label,
            "passed": result.passed(fail_on, fail_on_expired_waivers=fail_on_expired_waivers),
        },
        "summary": {
            "files_scanned": result.files_scanned,
            "resources_evaluated": result.resources_evaluated,
            "rules_loaded": result.rules_loaded,
            "active_findings": len(result.active_findings),
            "waived_findings": len(result.waived_findings),
            "expired_waivers": len(result.expired_waivers),
            "expiring_soon_waivers": len(result.expiring_soon_waivers),
            "unused_waivers": len(result.unused_waivers),
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "title": f.title,
                "description": f.description,
                "severity": f.severity.label,
                "pack": f.pack,
                "frameworks": list(f.frameworks),
                "file_path": f.file_path,
                "line": f.line,
                "resource_name": f.resource_name,
                "remediation": f.remediation,
                "references": list(f.references),
                "waived": f.waived,
                "waiver_reason": f.waiver_reason,
            }
            for f in result.findings
        ],
        "expired_waivers": [
            {
                "rule_id": w.rule_id,
                "path": w.path,
                "expires": w.expires,
                "reason": w.reason,
            }
            for w in result.expired_waivers
        ],
        "expiring_soon_waivers": [
            {
                "rule_id": w.rule_id,
                "path": w.path,
                "expires": w.expires,
                "reason": w.reason,
            }
            for w in result.expiring_soon_waivers
        ],
        "unused_waivers": [
            {
                "rule_id": w.rule_id,
                "path": w.path,
                "expires": w.expires,
                "reason": w.reason,
            }
            for w in result.unused_waivers
        ],
        "parse_errors": result.parse_errors,
    }
    return json.dumps(payload, indent=2)
