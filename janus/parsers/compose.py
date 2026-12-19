"""Docker Compose YAML parser (docker-compose*.yml, compose*.yml)."""

from __future__ import annotations

import re
from typing import Any

import yaml

from ..models import Resource

_SECRET_KEY_RE = re.compile(
    r"(^|_)(PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|TOKEN|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)($|_)",
    re.IGNORECASE,
)
_SHA_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
_DANGEROUS_CAPS = {
    "ALL",
    "SYS_ADMIN",
    "NET_ADMIN",
    "SYS_PTRACE",
    "DAC_OVERRIDE",
    "SYS_MODULE",
    "SYS_RAWIO",
}


def _find_line(lines: list[str], needle: str, start: int = 0) -> int:
    for idx in range(start, len(lines)):
        if needle in lines[idx]:
            return idx + 1
    return 1


def _is_unpinned_image(image: str) -> bool:
    image = image.strip()
    if not image or image.startswith("$") or image.lower() == "scratch":
        return False
    if _SHA_DIGEST_RE.search(image):
        return False
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return True
    tag = last_segment.rsplit(":", 1)[1].lower()
    return tag == "latest"


def _has_docker_socket(volumes: Any) -> bool:
    if not isinstance(volumes, list):
        return False
    for vol in volumes:
        if isinstance(vol, str) and "docker.sock" in vol.lower():
            return True
        if isinstance(vol, dict):
            src = str(vol.get("source", "")).lower()
            tgt = str(vol.get("target", "")).lower()
            if "docker.sock" in src or "docker.sock" in tgt:
                return True
    return False


def _has_hardcoded_secret_env(environment: Any) -> bool:
    pairs: list[tuple[str, str]] = []
    if isinstance(environment, dict):
        for k, v in environment.items():
            pairs.append((str(k), "" if v is None else str(v)))
    elif isinstance(environment, list):
        for item in environment:
            if isinstance(item, str) and "=" in item:
                k, v = item.split("=", 1)
                pairs.append((k.strip(), v.strip().strip("\"'")))

    return any(_SECRET_KEY_RE.search(key) and val and not val.startswith("$") for key, val in pairs)


def _has_dangerous_caps(cap_add: Any) -> bool:
    if not isinstance(cap_add, list):
        return False
    for cap in cap_add:
        normalized = str(cap).strip().upper().removeprefix("CAP_")
        if normalized in _DANGEROUS_CAPS:
            return True
    return False


def parse_compose(content: str, file_path: str) -> list[Resource]:
    """Parse a Docker Compose YAML file into normalized compose.service resources."""
    data = yaml.safe_load(content)
    if not isinstance(data, dict):
        return []
    services = data.get("services")
    if not isinstance(services, dict):
        return []

    lines = content.splitlines()
    services_line = _find_line(lines, "services:")
    cursor = max(services_line - 1, 0)
    resources: list[Resource] = []

    for svc_name, svc in services.items():
        if not isinstance(svc, dict):
            continue
        svc_str = str(svc_name)
        line = _find_line(lines, f"{svc_str}:", cursor)
        cursor = max(line - 1, cursor)

        image = str(svc.get("image", "")).strip()
        net_mode = str(svc.get("network_mode", "")).strip().lower()
        pid_mode = str(svc.get("pid", "")).strip().lower()
        ipc_mode = str(svc.get("ipc", "")).strip().lower()
        user_raw = str(svc.get("user", "")).strip().lower()
        user_part = user_raw.split(":", 1)[0] if user_raw else ""

        resources.append(
            Resource(
                resource_type="compose.service",
                name=svc_str,
                file_path=file_path,
                line=line,
                attributes={
                    "image": image,
                    "privileged": svc.get("privileged") is True,
                    "mounts_docker_socket": _has_docker_socket(svc.get("volumes")),
                    "uses_host_namespace": (
                        net_mode == "host" or pid_mode == "host" or ipc_mode == "host"
                    ),
                    "is_unpinned_latest": _is_unpinned_image(image),
                    "has_hardcoded_secret_env": _has_hardcoded_secret_env(svc.get("environment")),
                    "has_dangerous_capabilities": _has_dangerous_caps(svc.get("cap_add")),
                    "runs_as_root": user_part in ("root", "0"),
                },
            )
        )

    return resources
