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


def _find_block_line(lines: list[str], keyword: str, tf_type: str, tf_name: str) -> int:
    pattern = re.compile(
        rf'^\s*{re.escape(keyword)}\s+"{re.escape(tf_type)}"\s+"{re.escape(tf_name)}"'
    )
    for idx, line in enumerate(lines, start=1):
        if pattern.search(line):
            return idx
    return 1


def _is_wildcard_iam_token(val: Any) -> bool:
    if isinstance(val, str):
        s = val.strip()
        return s == "*" or s.endswith(":*")
    if isinstance(val, list):
        return any(_is_wildcard_iam_token(item) for item in val)
    return False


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
                for key in ("Action", "action", "actions", "Resource", "resource", "resources"):
                    if _is_wildcard_iam_token(stmt.get(key)):
                        return True
    return False


def _rule_exposes_sensitive_port(rule: dict[str, Any]) -> bool:
    cidrs = rule.get("cidr_blocks", [])
    ipv6_cidrs = rule.get("ipv6_cidr_blocks", [])
    cidr_v4 = rule.get("cidr_ipv4")
    cidr_v6 = rule.get("cidr_ipv6")
    is_world_open = (
        (isinstance(cidrs, list) and "0.0.0.0/0" in cidrs)
        or (isinstance(ipv6_cidrs, list) and "::/0" in ipv6_cidrs)
        or cidr_v4 == "0.0.0.0/0"
        or cidr_v6 == "::/0"
    )
    if not is_world_open:
        return False

    proto = str(rule.get("protocol", rule.get("ip_protocol", ""))).strip().lower()
    if proto in ("-1", "all"):
        return True

    try:
        from_p = int(rule.get("from_port", 0))
        to_p = int(rule.get("to_port", 0))
    except (TypeError, ValueError):
        return False
    return (
        (from_p <= 0 and to_p <= 0)
        or (from_p == -1 or to_p == -1)
        or any(from_p <= port <= to_p for port in _SENSITIVE_PORTS)
    )


def _sg_exposes_sensitive_port(ingress_blocks: Any) -> bool:
    if isinstance(ingress_blocks, dict):
        ingress_blocks = [ingress_blocks]
    if not isinstance(ingress_blocks, list):
        return False
    return any(
        isinstance(rule, dict) and _rule_exposes_sensitive_port(rule) for rule in ingress_blocks
    )


def _instance_requires_imdsv2(body: dict[str, Any]) -> bool:
    meta = body.get("metadata_options")
    if isinstance(meta, list):
        meta = meta[0] if meta else None
    if not isinstance(meta, dict):
        return False
    return str(meta.get("http_tokens", "")).strip().lower() == "required"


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

    # 1. Data sources (e.g., data "aws_iam_policy_document")
    tf_data = parsed.get("data", [])
    if isinstance(tf_data, list):
        for block in tf_data:
            if not isinstance(block, dict):
                continue
            for tf_type, instances in block.items():
                if tf_type != "aws_iam_policy_document" or not isinstance(instances, dict):
                    continue
                for tf_name, body in instances.items():
                    if not isinstance(body, dict):
                        continue
                    line = _find_block_line(lines, "data", str(tf_type), str(tf_name))
                    resources.append(
                        Resource(
                            resource_type="tf.aws_iam_policy",
                            name=f"data.{tf_type}.{tf_name}",
                            file_path=file_path,
                            line=line,
                            attributes={"has_wildcard": _policy_has_wildcard(body)},
                        )
                    )

    # 2. Managed resources
    tf_resources = parsed.get("resource", [])
    if not isinstance(tf_resources, list):
        return resources

    for block in tf_resources:
        if not isinstance(block, dict):
            continue
        for tf_type, instances in block.items():
            if not isinstance(instances, dict):
                continue
            for tf_name, body in instances.items():
                if not isinstance(body, dict):
                    continue
                line = _find_block_line(lines, "resource", str(tf_type), str(tf_name))
                full_name = f"{tf_type}.{tf_name}"

                if tf_type in ("aws_iam_policy", "aws_iam_role_policy", "aws_iam_user_policy"):
                    policy_val = body.get("policy")
                    resources.append(
                        Resource(
                            resource_type="tf.aws_iam_policy",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={"has_wildcard": _policy_has_wildcard(policy_val)},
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
                elif tf_type == "aws_security_group_rule":
                    if str(body.get("type", "")).strip().lower() == "ingress":
                        resources.append(
                            Resource(
                                resource_type="tf.aws_security_group",
                                name=full_name,
                                file_path=file_path,
                                line=line,
                                attributes={
                                    "exposes_admin_port_to_world": _rule_exposes_sensitive_port(
                                        body
                                    ),
                                },
                            )
                        )
                elif tf_type == "aws_vpc_security_group_ingress_rule":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_security_group",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "exposes_admin_port_to_world": _rule_exposes_sensitive_port(body),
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
                elif tf_type == "aws_s3_bucket_public_access_block":
                    blocks_all = (
                        body.get("block_public_acls") is True
                        and body.get("block_public_policy") is True
                        and body.get("ignore_public_acls") is True
                        and body.get("restrict_public_buckets") is True
                    )
                    resources.append(
                        Resource(
                            resource_type="tf.aws_s3_public_access_block",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={"blocks_all_public_access": blocks_all},
                        )
                    )
                elif tf_type == "aws_ebs_volume":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_ebs_volume",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={"encrypted": body.get("encrypted") is True},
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
                elif tf_type == "aws_instance":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_instance",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={"requires_imdsv2": _instance_requires_imdsv2(body)},
                        )
                    )
                elif tf_type == "aws_kms_key":
                    resources.append(
                        Resource(
                            resource_type="tf.aws_kms_key",
                            name=full_name,
                            file_path=file_path,
                            line=line,
                            attributes={
                                "enable_key_rotation": body.get("enable_key_rotation") is True,
                            },
                        )
                    )

    return resources
