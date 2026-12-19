"""Tests for .janus.yaml config, waiver governance, validate, SARIF suppressions, Markdown, and CLI."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

from janus.cli import main
from janus.config import load_config
from janus.engine import evaluate_resources
from janus.loader import load_policies
from janus.models import Severity
from janus.parsers import scan_path
from janus.reporters import render_json, render_markdown, render_sarif


def test_waivers_expiration_expiring_soon_and_unused(tmp_path: Path) -> None:
    (tmp_path / "Dockerfile").write_text("FROM python:latest\nUSER 1000\n", encoding="utf-8")
    cfg_file = tmp_path / ".janus.yaml"
    cfg_file.write_text(
        """
fail_on: medium
waiver_warn_days: 30
ignore:
  - id: JNS-DOCKER-002
    path: Dockerfile
    reason: "Pinned in follow-up ticket"
    expires: "2026-12-20"
  - id: JNS-DOCKER-006
    path: Dockerfile
    reason: "Expired waiver"
    expires: "2025-01-01"
  - id: JNS-DOCKER-009
    path: Dockerfile
    reason: "Unused waiver"
    expires: "2027-06-01"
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
    assert len(res.expiring_soon_waivers) == 1
    assert res.expiring_soon_waivers[0].rule_id == "JNS-DOCKER-002"
    assert len(res.unused_waivers) == 1
    assert res.unused_waivers[0].rule_id == "JNS-DOCKER-009"
    assert not res.passed(Severity.MEDIUM, fail_on_expired_waivers=True)
    assert res.passed(Severity.MEDIUM, fail_on_expired_waivers=False)

    # SARIF 2.1.0 emits suppressions for waived findings and helpUri from references
    sarif = json.loads(render_sarif(res, rules))
    suppressed = [r for r in sarif["runs"][0]["results"] if r.get("suppressions")]
    assert len(suppressed) == 1
    assert suppressed[0]["ruleId"] == "JNS-DOCKER-002"
    assert suppressed[0]["suppressions"][0]["justification"] == "Pinned in follow-up ticket"
    assert any("helpUri" in r for r in sarif["runs"][0]["tool"]["driver"]["rules"])

    # Markdown report includes expiring-soon and unused waiver sections
    md = render_markdown(res, Severity.MEDIUM)
    assert "Waivers Expiring Soon" in md
    assert "Unused waivers (1)" in md


def test_strict_waiver_governance_requires_expiry_and_reason(tmp_path: Path) -> None:
    cfg_file = tmp_path / ".janus.yaml"
    cfg_file.write_text(
        """
require_waiver_expiry: true
require_waiver_reason: true
ignore:
  - id: JNS-DOCKER-006
    path: Dockerfile
""",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="missing required 'expires'"):
        load_config(config_path=cfg_file)


def test_glob_excludes_and_custom_yaml_policy_and_sarif_output(tmp_path: Path) -> None:
    legacy_dir = tmp_path / "infra" / "legacy"
    legacy_dir.mkdir(parents=True)
    (legacy_dir / "Dockerfile").write_text("FROM alpine:latest\n", encoding="utf-8")

    (tmp_path / "Dockerfile").write_text(
        "FROM alpine:3.20\nUSER 1000\nHEALTHCHECK CMD true\n", encoding="utf-8"
    )
    (tmp_path / ".janus.yaml").write_text(
        "fail_on: high\nexclude:\n  - infra/legacy/**\n", encoding="utf-8"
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

    sarif_file = tmp_path / "nested" / "out.sarif"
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
    # Legacy directory should have been excluded by glob pattern
    assert not any(
        "infra/legacy" in r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        for r in results
    )


def test_validate_unknown_pack_markdown_and_github_summary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_out = tmp_path / ".janus.yaml"
    assert main(["init", "--output", str(cfg_out)]) == 0
    assert cfg_out.is_file()
    assert main(["init", "--output", str(cfg_out)]) == 2
    assert main(["validate", "--config", str(cfg_out)]) == 0

    # Bad custom policy regex fails validate with exit code 2
    bad_policies = tmp_path / "bad-policies"
    bad_policies.mkdir()
    (bad_policies / "broken.yaml").write_text(
        """
pack: broken
rules:
  - id: BAD-001
    title: Broken regex
    severity: high
    resource_type: docker.from
    match:
      field: image
      op: matches
      value: "[unclosed"
""",
        encoding="utf-8",
    )
    assert main(["validate", "--config", str(cfg_out), "--policies-dir", str(bad_policies)]) == 2

    # Unknown pack fails gate with exit code 2 (not false-green 0!)
    assert main(["gate", str(tmp_path), "--pack", "nonexistent-pack"]) == 2

    # Clean repo passes gate + writes Markdown to --markdown-out and $GITHUB_STEP_SUMMARY
    (tmp_path / "Dockerfile").write_text(
        "FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016\n"
        "USER 65532\nHEALTHCHECK CMD true\n",
        encoding="utf-8",
    )
    summary_file = tmp_path / "step_summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary_file))

    json_out = tmp_path / "reports" / "report.json"
    md_out = tmp_path / "reports" / "summary.md"
    # Also verify empty string flags (as passed by action.yml when optional inputs are blank)
    rc = main(
        [
            "gate",
            str(tmp_path),
            "--config",
            "",
            "--fail-on",
            "",
            "--sarif-out",
            "",
            "--format",
            "json",
            "--output",
            str(json_out),
            "--markdown-out",
            str(md_out),
            "--github-summary",
        ]
    )
    assert rc == 0
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["gate"]["passed"] is True
    assert report["summary"]["active_findings"] == 0
    assert report["summary"]["rules_loaded"] == 45
    assert "PASS — Gate Open" in md_out.read_text(encoding="utf-8")
    assert "PASS — Gate Open" in summary_file.read_text(encoding="utf-8")

    assert render_json is not None and render_sarif is not None
    assert main(["rules"]) == 0
