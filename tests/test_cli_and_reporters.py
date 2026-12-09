"""Tests for .janus.yaml config, expiring waivers, custom YAML policies, SARIF, and CLI."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

from janus.cli import main
from janus.config import load_config
from janus.engine import evaluate_resources
from janus.loader import load_policies
from janus.models import Severity
from janus.parsers import scan_path
from janus.reporters import render_json, render_sarif


def test_waivers_and_expiration(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nUSER 1000\n", encoding="utf-8")
    cfg_file = tmp_path / ".janus.yaml"
    cfg_file.write_text(
        """
fail_on: medium
ignore:
  - id: JNS-DOCKER-002
    path: Dockerfile
    reason: "Pinned in follow-up ticket"
    expires: "2027-01-01"
  - id: JNS-DOCKER-006
    path: Dockerfile
    reason: "Expired waiver"
    expires: "2025-01-01"
""",
        encoding="utf-8",
    )

    cfg = load_config(config_path=cfg_file)
    rules = load_policies(enabled_packs=("cis-docker",))
    files, resources, errors = scan_path(tmp_path, cfg.exclude)

    res = evaluate_resources(
        str(tmp_path), files, resources, rules, cfg, errors, today=date(2026, 12, 9)
    )
    assert len(res.waived_findings) == 1
    assert res.waived_findings[0].rule_id == "JNS-DOCKER-002"
    assert len(res.expired_waivers) == 1
    assert res.expired_waivers[0].rule_id == "JNS-DOCKER-006"
    assert not res.passed(Severity.MEDIUM, fail_on_expired_waivers=True)
    assert res.passed(Severity.MEDIUM, fail_on_expired_waivers=False)


def test_custom_yaml_policy_and_sarif_output(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20\nUSER 1000\nHEALTHCHECK CMD true\n", encoding="utf-8"
    )
    policies_dir = tmp_path / "custom-policies"
    policies_dir.mkdir()
    (policies_dir / "org.yaml").write_text(
        """
pack: org-custom
rules:
  - id: ORG-DOCKER-001
    title: Disallow alpine base image
    severity: high
    resource_type: docker.from
    frameworks: ["ORG-SEC-1"]
    remediation: "Use approved distroless or debian-slim base image."
    match:
      field: image
      op: matches
      value: "^alpine:"
""",
        encoding="utf-8",
    )

    sarif_file = tmp_path / "out.sarif"
    exit_code = main(
        [
            "gate",
            str(tmp_path),
            "--policies-dir",
            str(policies_dir),
            "--format",
            "sarif",
            "--output",
            str(sarif_file),
        ]
    )
    assert exit_code == 1
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert any(r["ruleId"] == "ORG-DOCKER-001" for r in results)


def test_cli_json_and_init_and_rules(tmp_path: Path) -> None:
    cfg_out = tmp_path / ".janus.yaml"
    assert main(["init", "--output", str(cfg_out)]) == 0
    assert cfg_out.is_file()
    # Second init without --force refuses to overwrite
    assert main(["init", "--output", str(cfg_out)]) == 2

    # Clean repo passes gate
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016\n"
        "USER 65532\nHEALTHCHECK CMD true\n",
        encoding="utf-8",
    )
    json_out = tmp_path / "report.json"
    assert main(["gate", str(tmp_path), "--format", "json", "--output", str(json_out)]) == 0
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["gate"]["passed"] is True
    assert report["summary"]["active_findings"] == 0

    # render helpers smoke check
    assert render_json is not None and render_sarif is not None
    assert main(["rules"]) == 0
