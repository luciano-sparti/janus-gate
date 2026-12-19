"""Dockerfile parser producing stage-level and instruction-level resources."""

from __future__ import annotations

import re

from ..models import Resource

_SECRET_KEY_RE = re.compile(
    r"(^|_)(PASSWORD|PASSWD|SECRET|API_KEY|APIKEY|TOKEN|PRIVATE_KEY|ACCESS_KEY|AUTH_KEY)($|_)",
    re.IGNORECASE,
)
_PIPE_SHELL_RE = re.compile(r"\b(curl|wget)\b[^|]*\|\s*(sudo\s+)?(ba|da|z|a)?sh\b", re.IGNORECASE)
_CHMOD_777_RE = re.compile(
    r"\bchmod\b[^\n;&|]*(\s-[a-zA-Z]+\s+)*\b(0?777|a\+rwx|\+rwx)\b", re.IGNORECASE
)
_SUDO_RE = re.compile(r"(^|[;&|\s])sudo\s+", re.IGNORECASE)
_REMOTE_URL_RE = re.compile(r"^https?://", re.IGNORECASE)
_SHA_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$", re.IGNORECASE)
_ADMIN_PORTS = {22, 23, 3389}


def _join_logical_lines(content: str) -> list[tuple[int, str]]:
    """Join backslash-continued Dockerfile lines while keeping starting line numbers."""
    logical: list[tuple[int, str]] = []
    buf = ""
    start_line = 1
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not buf:
            if not stripped or stripped.startswith("#"):
                continue
            start_line = lineno
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical.append((start_line, buf.strip()))
            buf = ""
    if buf:
        logical.append((start_line, buf.strip()))
    return logical


def _parse_from_image(arg: str, known_stages: set[str]) -> tuple[str, bool]:
    """Return (image_ref, is_unpinned_latest), respecting prior stage aliases and registry ports."""
    tokens = [t for t in arg.split() if not t.startswith("--")]
    image = tokens[0] if tokens else ""
    if not image or image.lower() == "scratch" or image.lower() in known_stages:
        return image, False
    if _SHA_DIGEST_RE.search(image):
        return image, False
    # Inspect only after the last '/' so registry ports (localhost:5000/app) are not treated as tags
    last_segment = image.rsplit("/", 1)[-1]
    if ":" not in last_segment:
        return image, True
    tag = last_segment.rsplit(":", 1)[1].lower()
    return image, tag == "latest"


def _is_root_user(user_spec: str) -> bool:
    user_part = user_spec.strip().split(":", 1)[0].lower()
    return user_part in ("", "root", "0")


def _extract_env_arg_keys(instruction: str, rest: str) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    if "=" in rest:
        for token in rest.split():
            if "=" in token:
                k, v = token.split("=", 1)
                pairs.append((k.strip(), v.strip().strip("\"'")))
    else:
        parts = rest.split(None, 1)
        if parts:
            key = parts[0].strip()
            val = parts[1].strip().strip("\"'") if len(parts) > 1 else ""
            if instruction == "ENV" or val:
                pairs.append((key, val))
    return pairs


def parse_dockerfile(content: str, file_path: str) -> list[Resource]:
    """Parse a Dockerfile into stage and instruction resources."""
    logical = _join_logical_lines(content)
    if not logical:
        return []

    resources: list[Resource] = []
    known_stages: set[str] = set()
    stage_idx = 0
    stage_line = 1
    stage_name = "final"
    stage_user = "root"
    stage_has_healthcheck = False
    has_any_from = False

    def flush_stage(is_final: bool) -> None:
        if not has_any_from:
            return
        resources.append(
            Resource(
                resource_type="docker.stage",
                name=stage_name,
                file_path=file_path,
                line=stage_line,
                attributes={
                    "is_final": is_final,
                    "user": stage_user,
                    "runs_as_root": _is_root_user(stage_user),
                    "has_healthcheck": stage_has_healthcheck,
                },
            )
        )

    for lineno, line in logical:
        parts = line.split(None, 1)
        if not parts:
            continue
        instr = parts[0].upper()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if instr == "FROM":
            if has_any_from:
                flush_stage(is_final=False)
            has_any_from = True
            stage_idx += 1
            stage_line = lineno
            stage_user = "root"
            stage_has_healthcheck = False

            as_match = re.search(r"\bAS\s+([A-Za-z0-9._-]+)", rest, flags=re.IGNORECASE)
            stage_name = as_match.group(1) if as_match else f"stage-{stage_idx}"
            image_ref, is_unpinned_latest = _parse_from_image(rest, known_stages)
            if as_match:
                known_stages.add(stage_name.lower())

            resources.append(
                Resource(
                    resource_type="docker.from",
                    name=f"{stage_name} ({image_ref})",
                    file_path=file_path,
                    line=lineno,
                    attributes={
                        "stage": stage_name,
                        "image": image_ref,
                        "is_unpinned_latest": is_unpinned_latest,
                    },
                )
            )
        elif instr == "USER":
            stage_user = rest.split()[0] if rest else "root"
        elif instr == "HEALTHCHECK":
            stage_has_healthcheck = not rest.upper().startswith("NONE")
        elif instr in ("ENV", "ARG"):
            for key, val in _extract_env_arg_keys(instr, rest):
                has_secret_name = bool(_SECRET_KEY_RE.search(key))
                has_non_empty_value = bool(val) and not val.startswith("$")
                resources.append(
                    Resource(
                        resource_type="docker.env",
                        name=f"{instr} {key}",
                        file_path=file_path,
                        line=lineno,
                        attributes={
                            "instruction": instr,
                            "key": key,
                            "has_secret_name": has_secret_name,
                            "has_hardcoded_value": has_non_empty_value,
                        },
                    )
                )
        elif instr == "RUN":
            resources.append(
                Resource(
                    resource_type="docker.run",
                    name=f"RUN (line {lineno})",
                    file_path=file_path,
                    line=lineno,
                    attributes={
                        "command": rest,
                        "pipes_remote_to_shell": bool(_PIPE_SHELL_RE.search(rest)),
                        "uses_chmod_777": bool(_CHMOD_777_RE.search(rest)),
                        "uses_sudo": bool(_SUDO_RE.search(rest)),
                    },
                )
            )
        elif instr == "ADD":
            tokens = [t for t in rest.split() if not t.startswith("--")]
            src = tokens[0] if tokens else ""
            resources.append(
                Resource(
                    resource_type="docker.add",
                    name=f"ADD {src}",
                    file_path=file_path,
                    line=lineno,
                    attributes={
                        "source": src,
                        "uses_remote_url": bool(_REMOTE_URL_RE.match(src)),
                    },
                )
            )
        elif instr == "EXPOSE":
            for tok in rest.split():
                port_part = tok.split("/", 1)[0]
                try:
                    port = int(port_part)
                except ValueError:
                    continue
                resources.append(
                    Resource(
                        resource_type="docker.expose",
                        name=f"EXPOSE {tok}",
                        file_path=file_path,
                        line=lineno,
                        attributes={
                            "port": port,
                            "is_admin_port": port in _ADMIN_PORTS,
                        },
                    )
                )

    flush_stage(is_final=True)
    return resources
