"""Target file discovery and parser dispatch for Janus."""

from __future__ import annotations

from fnmatch import fnmatch
from pathlib import Path

from ..models import Resource
from .compose import parse_compose
from .dockerfile import parse_dockerfile
from .gha import parse_gha
from .k8s import parse_k8s
from .terraform import parse_terraform


def _is_excluded(rel_path: Path, excludes: tuple[str, ...]) -> bool:
    rel_str = rel_path.as_posix().lstrip("./")
    for pattern in excludes:
        pat = pattern.replace("\\", "/").lstrip("./")
        if not pat:
            continue
        if pat in rel_path.parts:
            return True
        if fnmatch(rel_str, pat):
            return True
        trimmed = pat.rstrip("/")
        if trimmed and (rel_str == trimmed or rel_str.startswith(trimmed + "/")):
            return True
    return False


_NON_DOCKERFILE_SUFFIXES = {
    ".py",
    ".rs",
    ".go",
    ".js",
    ".ts",
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
}


def _is_compose_filename(name: str) -> bool:
    if not name.endswith((".yml", ".yaml")):
        return False
    return (
        name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml")
        or name.startswith("docker-compose.")
        or name.startswith("compose.")
    )


def _classify_file(path: Path) -> str | None:
    parts = [p.lower() for p in path.parts]
    name = path.name.lower()

    if (
        name == "dockerfile"
        or name.endswith(".dockerfile")
        or (name.startswith("dockerfile.") and path.suffix.lower() not in _NON_DOCKERFILE_SUFFIXES)
    ):
        return "dockerfile"
    if path.suffix.lower() == ".tf":
        return "terraform"
    if (
        len(parts) >= 3
        and parts[-3] == ".github"
        and parts[-2] == "workflows"
        and name.endswith((".yml", ".yaml"))
    ):
        return "gha"
    if _is_compose_filename(name):
        return "compose"
    if name.endswith((".yml", ".yaml")) and not name.startswith(".janus"):
        return "k8s"
    return None


def scan_path(target: Path, excludes: tuple[str, ...]) -> tuple[int, list[Resource], list[str]]:
    """Discover supported files under target and parse them into resources."""
    root = target if target.is_dir() else target.parent
    candidates = [target] if target.is_file() else sorted(target.rglob("*"))

    files_scanned = 0
    resources: list[Resource] = []
    errors: list[str] = []

    for path in candidates:
        if not path.is_file():
            continue
        rel = path.relative_to(root) if path.is_relative_to(root) else path
        if target.is_dir() and _is_excluded(rel, excludes):
            continue

        # Classify against full resolved path so single-file/direct-dir GHA scans work
        kind = _classify_file(path)
        if kind is None:
            continue

        rel_str = rel.as_posix()
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
            if kind == "dockerfile":
                extracted = parse_dockerfile(content, rel_str)
            elif kind == "terraform":
                extracted = parse_terraform(content, rel_str)
            elif kind == "gha":
                extracted = parse_gha(content, rel_str)
            elif kind == "compose":
                extracted = parse_compose(content, rel_str)
                if not extracted:
                    continue
            else:
                extracted = parse_k8s(content, rel_str)
                if not extracted:
                    # Ignore non-Kubernetes YAML files silently
                    continue
            files_scanned += 1
            resources.extend(extracted)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{rel_str}: {exc}")

    return files_scanned, resources, errors
