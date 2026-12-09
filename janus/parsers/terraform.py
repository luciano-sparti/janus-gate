"""Terraform HCL2 (.tf) parser via python-hcl2."""

from __future__ import annotations

import io
import json
import re
from typing import Any

import hcl2

from ..models import Resource

_SENSITIVE_PORTS = {22, 3389}
_WILDCARD_IAM_RE = re.compile(r'"(Action|Resource)"\s*:\s*("(\*|[^"]+:\*)"|\[\s*"\*"\s*\])')


def _find_resource_line(lines: list[str], tf_type: str, tf_name: str) -> int:
    pattern = re.compile(rf'^\s*resource\s+"{re.escape(tf_type)}"\s+"{re.escape(tf_name)}"')
    for idx, line in enumerate(lines, start=1):
        if pattern.search(line):
            return idx
    return 1


def _policy_has_wildcard(policy_val: Any) -> bool:
    if isinstance(policy_val, str):
        stripped = policy_val.strip()
        try:
            parsed = json.loads(stripped)
            return _policy_has_wildcard(parsed)
        except json.JSONDecodeError:
            return bool(_WILDCARD_IAM_RE.search(stripped))
    if isinstance(policy_val, dict):
        stmts = policy_val.get("Statement", policy_val.get("statement", []))
        if isinstance(stmts, dict):
            stmts = [stmts]
        if isinstance(stmts, list):
            for stmt in stmts:
                if not isinstance(stmt, dict):
                    continue
                effect = str(stmt.get("Effect", stmt.get("effect", "Allow"))).lower()
                if effect != "allow":
                    continue
                for key in ("Action", "action", "Resource", "resource"):
                    val = stmt.get(key)
                    if val == "*" or (isinstance(val, list) and "*" in val):
                        return True
    return False


def _sg_exposes_sensitive_port(ingress_blocks: Any) -> bool:
    if isinstance(ingress_blocks, dict):
        ingress_blocks = [ingress_blocks]
    if not isinstance(ingress_blocks, list):
        return False
    for rule in ingress_blocks:
        if not isinstance(rule, dict):
            continue
        cidrs = rule.get("cidr_blocks", [])
        ipv6_cidrs = rule.get("ipv6_cidr_blocks", [])
        is_world_open = (isinstance(cidrs, list) and "0.0.0.0/0" in cidrs) or (
            isinstance(ipv6_cidrs, list) and "::/0" in ipv6_cidrs
        )
        if not is_world_open:
            continue
        try:
            from_p = int(rule.get("from_port", 0))
            to_p = int(rule.get("to_port", 0))
        except (TypeError, ValueError):
            continue
        if (from_p == 0 and to_p == 0) or any(from_p <= port <= to_p for port in _SENSITIVE_PORTS):
            return True
    return False


def _unquote_hcl(value: Any) -> Any:
    """Recursively normalize python-hcl2 v8 quoted string literals and keys."""
    if isinstance(value, str):
        if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
            inner = value[1:-1]
            return inner.replace('\\"', '"').replace("\\\\", "\\")
        return value
    if isinstance(value, list):
        return [_unquote_hcl(item) for item in value]
    if isinstance(value, dict):
        return {
            _unquote_hcl(k) if isinstance(k, str) else k: _unquote_hcl(v) for k, v in value.items()
        }
    return value


def parse_terraform(content: str, file_path: str) -> list[Resource]:
    """Parse a Terraform .tf file into normalized AWS Terraform resources."""
    parsed = _unquote_hcl(hcl2.load(io.StringIO(content)))
    if not isinstance(parsed, dict):
        return []

    lines = content.splitlines()
    resources: list[Resource] = []
    tf_resources = parsed.get("resource", [])
    if not isinstance(tf_resources, list):
        return []

    for block in tf_resources:
        if not isinstance(block, dict):
            continue
        for tf_type, instances in block.items():
            if not isinstance(instances, dict):
                continue
            for tf_name, body in instances.items():
                if not isinstance(body, dict):
                    continue
                line = _find_resource_line(lines, str(tf_type), str(tf_name))
                full_name = f"{tf_type}.{tf_name}"

                if tf_type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"):
                    policy_val = body.get("policy")
                    resources.append(
                        Resource(
                            resource_type="tf.aws_iam_policy",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "has_wildcard": _policy_has_wildcard(policy_val),
                            },
                        )
                    )
                elif tf_type == "aws_security_group":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_security_group",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "exposes_admin_port_to_world": _sg_exposes_sensitive_port(
                                    body.get("ingress", [])
                                ),
                            },
                        )
                    )
                elif tf_type in ("aws_s3_bucket", "aws_s3_bucket_acl"):
                    acl = str(body.get("acl", "private")).lower()
                    resources.append(
                        Resource(
                            resource_type="tf.aws_s3_bucket",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "acl": acl,
                                "is_public_acl": acl in ("public-read", "public-read-write"),
                            },
                        )
                    )
                elif tf_type == "aws_ebs_volume":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_ebs_volume",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "encrypted": body.get("encrypted") is True,
                            },
                        )
                    )
                elif tf_type == "aws_db_instance":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_db_instance",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "publicly_accessible": body.get("publicly_accessible") is True,
                                "storage_encrypted": body.get("storage_encrypted") is True,
                            },
                        )
                    )
                elif tf_type == "aws_cloudtrail":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_cloudtrail",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "enable_log_file_validation": body.get("enable_log_file_validation")
                                is True,
                                "has_kms_key": bool(body.get("kms_key_id")),
                            },
                        )
                    )

    return resources
