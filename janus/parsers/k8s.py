"""Kubernetes multi-document YAML manifest parser."""

from __future__ import annotations

from typing import Any

import yaml

from ..models import Resource

_WORKLOAD_KINDS = {
    "Pod",
    "Deployment",
    "DaemonSet",
    "StatefulSet",
    "ReplicaSet",
    "Job",
    "CronJob",
}
_RBAC_KINDS = {"Role", "ClusterRole"}


def _find_line(lines: list[str], needle: str, start: int = 0) -> int:
    for idx in range(start, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return 1


def _extract_pod_spec(kind: str, doc: dict[str, Any]) -> dict[str, Any] | None:
    spec = doc.get("spec")
    if not isinstance(spec, dict):
        return None
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        job_tpl = spec.get("jobTemplate")
        if isinstance(job_tpl, dict):
            spec = job_tpl.get("spec")
            if not isinstance(spec, dict):
                return None
    tpl = spec.get("template")
    if isinstance(tpl, dict) and isinstance(tpl.get("spec"), dict):
        return tpl["spec"]
    return None


def parse_k8s(content: str, file_path: str) -> list[Resource]:
    """Parse Kubernetes YAML manifests into pod, container, and RBAC resources."""
    docs = list(yaml.safe_load_all(content))
    lines = content.splitlines()
    resources: list[Resource] = []

    for doc in docs:
        if not isinstance(doc, dict):
            continue
        api_version = doc.get("apiVersion")
        kind = doc.get("kind")
        if not isinstance(api_version, str) or not isinstance(kind, str):
            continue

        meta_raw = doc.get("metadata")
        meta: dict[str, Any] = meta_raw if isinstance(meta_raw, dict) else {}
        obj_name = str(meta.get("name", "unnamed"))
        base_line = _find_line(lines, f"name: {obj_name}")

        if kind in _WORKLOAD_KINDS:
            pod_spec = _extract_pod_spec(kind, doc)
            if not pod_spec:
                continue
            pod_sec_raw = pod_spec.get("securityContext")
            pod_sec: dict[str, Any] = pod_sec_raw if isinstance(pod_sec_raw, dict) else {}
            host_ns = bool(
                pod_spec.get("hostNetwork") or pod_spec.get("hostPID") or pod_spec.get("hostIPC")
            )
            resources.append(
                Resource(
                    resource_type="k8s.pod",
                    name=f"{kind}/{obj_name}",
                    file_path=file_path,
                    line=base_line,
                    attributes={
                        "kind": kind,
                        "host_namespace_shared": host_ns,
                        "hostNetwork": bool(pod_spec.get("hostNetwork")),
                        "hostPID": bool(pod_spec.get("hostPID")),
                        "hostIPC": bool(pod_spec.get("hostIPC")),
                    },
                )
            )

            containers: list[Any] = []
            for key in ("containers", "initContainers", "ephemeralContainers"):
                val = pod_spec.get(key)
                if isinstance(val, list):
                    containers.extend(val)

            pod_run_as_non_root = pod_sec.get("runAsNonRoot")
            for ctr in containers:
                if not isinstance(ctr, dict):
                    continue
                cname = str(ctr.get("name", "container"))
                cline = _find_line(lines, f"name: {cname}", max(base_line - 1, 0))
                sec_raw = ctr.get("securityContext")
                sec: dict[str, Any] = sec_raw if isinstance(sec_raw, dict) else {}
                res_raw = ctr.get("resources")
                res_cfg: dict[str, Any] = res_raw if isinstance(res_raw, dict) else {}
                limits_raw = res_cfg.get("limits")
                limits: dict[str, Any] = limits_raw if isinstance(limits_raw, dict) else {}

                privileged = bool(sec.get("privileged", False))
                run_as_non_root = sec.get("runAsNonRoot", pod_run_as_non_root)
                allow_priv_esc = sec.get("allowPrivilegeEscalation", True)
                has_limits = bool(limits.get("cpu")) and bool(limits.get("memory"))

                resources.append(
                    Resource(
                        resource_type="k8s.container",
                        name=f"{kind}/{obj_name}/{cname}",
                        file_path=file_path,
                        line=cline,
                        attributes={
                            "privileged": privileged,
                            "run_as_non_root": run_as_non_root is True,
                            "allow_privilege_escalation": allow_priv_esc is not False,
                            "has_resource_limits": has_limits,
                        },
                    )
                )

        elif kind in _RBAC_KINDS:
            rules = doc.get("rules")
            if not isinstance(rules, list):
                continue
            has_wildcard = False
            for r in rules:
                if not isinstance(r, dict):
                    continue
                verbs = r.get("verbs", [])
                res_list = r.get("resources", [])
                if (isinstance(verbs, list) and "*" in verbs) or (
                    isinstance(res_list, list) and "*" in res_list
                ):
                    has_wildcard = True
                    break
            resources.append(
                Resource(
                    resource_type="k8s.rbac",
                    name=f"{kind}/{obj_name}",
                    file_path=file_path,
                    line=base_line,
                    attributes={
                        "kind": kind,
                        "has_wildcard_permissions": has_wildcard,
                    },
                )
            )

    return resources
