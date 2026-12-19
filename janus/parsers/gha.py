"""GitHub Actions workflow parser (.github/workflows/*.yml)."""

from __future__ import annotations

import re
from typing import Any

import yaml

from ..models import Resource

_SHA_PIN_RE = re.compile(r"@[0-9a-f]{40}$")
_DOCKER_SHA_PIN_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|discussion|head_commit|commits)"
    r"[^}]*\}\}",
    re.IGNORECASE,
)
_TOJSON_SECRETS_RE = re.compile(r"toJSON\s*\(\s*secrets\s*\)", re.IGNORECASE)


def _find_line(lines: list[str], needle: str, start: int = 0) -> int:
    for idx in range(start, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return start + 1 if start < len(lines) else 1


def _extract_triggers(on_field: Any) -> list[str]:
    if isinstance(on_field, str):
        return [on_field]
    if isinstance(on_field, list):
        return [str(x) for x in on_field]
    if isinstance(on_field, dict):
        return [str(k) for k in on_field]
    return []


def _uses_self_hosted_runner(runs_on: Any) -> bool:
    if isinstance(runs_on, str):
        return "self-hosted" in runs_on.lower()
    if isinstance(runs_on, list):
        return any("self-hosted" in str(item).lower() for item in runs_on)
    if isinstance(runs_on, dict):
        labels = runs_on.get("labels", [])
        return _uses_self_hosted_runner(labels)
    return False


def parse_gha(content: str, file_path: str) -> list[Resource]:
    """Parse a GitHub Actions YAML workflow into normalized Janus resources."""
    data = yaml.safe_load(content)
    if not isinstance(data, dict):
        return []

    # PyYAML 1.1 parses bare `on:` as boolean True
    on_raw = data.get("on", data.get(True))
    jobs = data.get("jobs")
    if on_raw is None or not isinstance(jobs, dict):
        return []

    lines = content.splitlines()
    triggers = _extract_triggers(on_raw)
    top_perms = data.get("permissions")
    has_top_permissions = "permissions" in data and top_perms is not None
    top_perms_str = str(top_perms) if isinstance(top_perms, str) else ""

    resources: list[Resource] = [
        Resource(
            resource_type="gha.workflow",
            name=str(data.get("name", file_path)),
            file_path=file_path,
            line=1,
            attributes={
                "triggers": triggers,
                "has_top_permissions": has_top_permissions,
                "permissions_value": top_perms_str,
                "has_pull_request_target": "pull_request_target" in triggers,
            },
        )
    ]

    job_cursor = 0
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_line = _find_line(lines, f"{job_id}:", job_cursor)
        job_cursor = max(job_line - 1, job_cursor)
        job_perms = job.get("permissions")
        job_perms_str = str(job_perms) if isinstance(job_perms, str) else ""
        steps = job.get("steps")
        if not isinstance(steps, list):
            steps = []

        uses_pr_head_checkout = False
        step_cursor = max(job_line - 1, 0)
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or step.get("uses") or f"{job_id}.step[{idx}]")
            uses = str(step.get("uses", "")).strip()
            run_cmd = str(step.get("run", ""))
            with_raw = step.get("with")
            with_cfg: dict[str, Any] = with_raw if isinstance(with_raw, dict) else {}
            env_raw = step.get("env")
            env_str = str(env_raw) if env_raw is not None else ""

            step_line = (
                _find_line(lines, uses, step_cursor)
                if uses
                else _find_line(lines, step_name, step_cursor)
            )
            step_cursor = max(step_line, step_cursor)

            is_local = uses.startswith("./")
            is_docker_action = uses.startswith("docker://")
            is_third_party_or_remote = bool(uses) and not is_local and not is_docker_action
            is_sha_pinned = bool(_SHA_PIN_RE.search(uses)) if is_third_party_or_remote else True
            is_docker_pinned = bool(_DOCKER_SHA_PIN_RE.search(uses)) if is_docker_action else True
            is_checkout = uses.startswith("actions/checkout@")
            persist_creds = with_cfg.get("persist-credentials", True)
            checkout_ref = str(with_cfg.get("ref", ""))
            if is_checkout and ("pull_request.head" in checkout_ref or "head_ref" in checkout_ref):
                uses_pr_head_checkout = True

            exposes_all_secrets = bool(
                _TOJSON_SECRETS_RE.search(run_cmd)
                or _TOJSON_SECRETS_RE.search(env_str)
                or _TOJSON_SECRETS_RE.search(str(with_cfg))
            )

            resources.append(
                Resource(
                    resource_type="gha.step",
                    name=f"{job_id}/{step_name}",
                    file_path=file_path,
                    line=step_line,
                    attributes={
                        "job_id": str(job_id),
                        "uses": uses,
                        "is_remote_action": is_third_party_or_remote,
                        "is_sha_pinned": is_sha_pinned,
                        "is_docker_action": is_docker_action,
                        "is_docker_pinned": is_docker_pinned,
                        "is_checkout": is_checkout,
                        "persist_credentials": bool(persist_creds),
                        "run": run_cmd,
                        "has_untrusted_interpolation": bool(_UNTRUSTED_EXPR_RE.search(run_cmd)),
                        "exposes_all_secrets": exposes_all_secrets,
                    },
                )
            )

        resources.append(
            Resource(
                resource_type="gha.job",
                name=str(job_id),
                file_path=file_path,
                line=job_line,
                attributes={
                    "permissions_value": job_perms_str,
                    "has_pull_request_target": "pull_request_target" in triggers,
                    "checks_out_pr_head": uses_pr_head_checkout,
                    "uses_self_hosted_runner": _uses_self_hosted_runner(job.get("runs-on")),
                },
            )
        )

    return resources
