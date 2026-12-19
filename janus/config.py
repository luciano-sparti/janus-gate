"""Configuration loader for .janus.yaml with expiring waiver governance."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

import yaml

from .models import Severity, Waiver

DEFAULT_PACKS: tuple[str, ...] = ("owasp-cicd", "cis-docker", "cis-k8s", "cis-compose", "aws-tf")
DEFAULT_EXCLUDES: tuple[str, ...] = (
    ".git",
    ".venv",
    ".audit-venv",
    "node_modules",
    "target",
    "dist",
    "build",
    "__pycache__",
)


@dataclass
class JanusConfig:
    """Runtime configuration parsed from .janus.yaml and CLI flags."""

    fail_on: Severity = Severity.HIGH
    packs: tuple[str, ...] = DEFAULT_PACKS
    custom_policies_dir: str | None = None
    exclude: tuple[str, ...] = DEFAULT_EXCLUDES
    waivers: list[Waiver] = field(default_factory=list)
    fail_on_expired_waivers: bool = True
    require_waiver_expiry: bool = False
    require_waiver_reason: bool = False
    waiver_warn_days: int = 14

    def active_and_expired_waivers(
        self, today: date | None = None
    ) -> tuple[list[Waiver], list[Waiver]]:
        """Partition configured waivers into still-active and expired."""
        ref_date = today or date.today()
        active: list[Waiver] = []
        expired: list[Waiver] = []
        for waiver in self.waivers:
            if waiver.expires:
                exp = date.fromisoformat(waiver.expires)
                if exp < ref_date:
                    expired.append(waiver)
                    continue
            active.append(waiver)
        return active, expired

    def expiring_soon_waivers(
        self, active_waivers: list[Waiver], today: date | None = None
    ) -> list[Waiver]:
        """Return active waivers expiring within `waiver_warn_days`."""
        if self.waiver_warn_days <= 0:
            return []
        ref_date = today or date.today()
        soon: list[Waiver] = []
        for waiver in active_waivers:
            if not waiver.expires:
                continue
            exp = date.fromisoformat(waiver.expires)
            days_left = (exp - ref_date).days
            if 0 <= days_left <= self.waiver_warn_days:
                soon.append(waiver)
        return soon

    def match_waiver(
        self, rule_id: str, file_path: str, active_waivers: list[Waiver]
    ) -> Waiver | None:
        """Return matching active waiver for a rule and relative path, if any."""
        norm_path = file_path.replace("\\", "/").lstrip("./")
        for waiver in active_waivers:
            if waiver.rule_id != rule_id:
                continue
            pattern = waiver.path.replace("\\", "/").lstrip("./")
            if pattern == "*" or fnmatch(norm_path, pattern):
                return waiver
        return None


def _parse_waiver(
    raw: dict[str, Any],
    *,
    require_expiry: bool = False,
    require_reason: bool = False,
) -> Waiver:
    rule_id = str(raw.get("id", "")).strip()
    if not rule_id:
        raise ValueError("Every entry under 'ignore' in .janus.yaml must specify 'id'.")
    expires_raw = raw.get("expires")
    expires: str | None = None
    if expires_raw is not None:
        expires = (
            expires_raw.isoformat() if isinstance(expires_raw, date) else str(expires_raw).strip()
        )
        # Validate ISO date format eagerly
        date.fromisoformat(expires)
    elif require_expiry:
        raise ValueError(
            f"Waiver for '{rule_id}' is missing required 'expires' ISO date "
            "(require_waiver_expiry: true)."
        )

    reason = str(raw.get("reason", "")).strip()
    if require_reason and not reason:
        raise ValueError(
            f"Waiver for '{rule_id}' is missing required 'reason' (require_waiver_reason: true)."
        )

    return Waiver(
        rule_id=rule_id,
        path=str(raw.get("path", "*")).strip() or "*",
        reason=reason,
        expires=expires,
    )


def load_config(config_path: Path | None = None, root: Path | None = None) -> JanusConfig:
    """Load .janus.yaml if present, falling back to strict defaults."""
    resolved: Path | None = config_path
    if resolved is None and root is not None:
        for candidate in (".janus.yaml", ".janus.yml"):
            p = root / candidate
            if p.is_file():
                resolved = p
                break

    if resolved is None:
        return JanusConfig()
    if not resolved.is_file():
        if config_path is not None:
            raise ValueError(f"Configuration file not found: {config_path}")
        return JanusConfig()

    raw = yaml.safe_load(resolved.read_text(encoding="utf-8"))
    if raw is None:
        return JanusConfig()
    if not isinstance(raw, dict):
        raise ValueError(f"Expected YAML mapping in {resolved}")

    fail_on = Severity.from_str(str(raw.get("fail_on", "high")))
    packs_raw = raw.get("packs")
    if packs_raw is None:
        packs = DEFAULT_PACKS
    elif isinstance(packs_raw, list):
        packs = tuple(str(p).strip() for p in packs_raw if str(p).strip())
    else:
        raise ValueError("'packs' in .janus.yaml must be a list of pack names.")

    exclude_raw = raw.get("exclude")
    if isinstance(exclude_raw, list):
        exclude = tuple(dict.fromkeys((*DEFAULT_EXCLUDES, *(str(e) for e in exclude_raw))))
    elif exclude_raw is None:
        exclude = DEFAULT_EXCLUDES
    else:
        raise ValueError("'exclude' in .janus.yaml must be a list of paths or glob patterns.")

    custom_dir = raw.get("custom_policies_dir")
    custom_policies_dir = str(custom_dir) if custom_dir else None

    fail_on_expired = bool(raw.get("fail_on_expired_waivers", True))
    require_expiry = bool(raw.get("require_waiver_expiry", False))
    require_reason = bool(raw.get("require_waiver_reason", False))

    warn_days_raw = raw.get("waiver_warn_days", 14)
    try:
        waiver_warn_days = int(warn_days_raw)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"'waiver_warn_days' must be an integer, got: {warn_days_raw!r}") from exc
    if waiver_warn_days < 0:
        raise ValueError("'waiver_warn_days' must be >= 0.")

    waivers_raw = raw.get("ignore", [])
    if not isinstance(waivers_raw, list):
        raise ValueError("'ignore' in .janus.yaml must be a list of waiver objects.")
    waivers: list[Waiver] = []
    for item in waivers_raw:
        if not isinstance(item, dict):
            raise ValueError("Each entry under 'ignore' in .janus.yaml must be a mapping.")
        waivers.append(
            _parse_waiver(item, require_expiry=require_expiry, require_reason=require_reason)
        )

    return JanusConfig(
        fail_on=fail_on,
        packs=packs,
        custom_policies_dir=custom_policies_dir,
        exclude=exclude,
        waivers=waivers,
        fail_on_expired_waivers=fail_on_expired,
        require_waiver_expiry=require_expiry,
        require_waiver_reason=require_reason,
        waiver_warn_days=waiver_warn_days,
    )
