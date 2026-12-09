"""Command-line interface for Janus — Policy-as-Code & CI/CD Security Gate."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from . import __version__
from .config import load_config
from .engine import evaluate_resources
from .loader import load_policies
from .models import Severity
from .parsers import scan_path
from .reporters import render_json, render_sarif, render_terminal

_SAMPLE_CONFIG = """# Janus Policy-as-Code & CI/CD Security Gate configuration
fail_on: high  # low | medium | high | critical
fail_on_expired_waivers: true

packs:
  - owasp-cicd
  - cis-docker
  - cis-k8s
  - aws-tf

# Optional directory containing custom YAML rule packs
# custom_policies_dir: ./policies

# Time-bounded, justified exceptions (expired waivers fail the gate!)
ignore: []
#   - id: JNS-DOCKER-006
#     path: Dockerfile
#     reason: "Short-lived CLI container does not expose a daemon port"
#     expires: "2027-12-31"
"""


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="janus",
        description=(
            "Janus — Policy-as-Code & CI/CD Security Gate. Nothing crosses the pipeline unchecked."
        ),
    )
    parser.add_argument("--version", action="version", version=f"janus {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    for cmd_name, help_text in (
        ("gate", "Evaluate policies and exit non-zero when threshold or expired waivers fail"),
        ("scan", "Alias for 'gate' — evaluate policies across a repository or path"),
    ):
        p = sub.add_parser(cmd_name, help=help_text)
        p.add_argument(
            "target", nargs="?", default=".", help="File or directory to scan (default: .)"
        )
        p.add_argument("-c", "--config", type=Path, default=None, help="Path to .janus.yaml")
        p.add_argument(
            "--fail-on",
            choices=["low", "medium", "high", "critical"],
            default=None,
            help="Override minimum severity that blocks the gate",
        )
        p.add_argument(
            "--pack",
            action="append",
            dest="packs",
            default=None,
            help="Enable specific policy pack(s) (repeatable)",
        )
        p.add_argument(
            "--policies-dir",
            type=Path,
            default=None,
            help="Directory containing additional custom YAML policy files",
        )
        p.add_argument(
            "-f",
            "--format",
            choices=["terminal", "json", "sarif"],
            default="terminal",
            help="Output format (default: terminal)",
        )
        p.add_argument(
            "-o",
            "--output",
            type=Path,
            default=None,
            help="Write report output to a file path",
        )
        p.add_argument(
            "--sarif-out",
            type=Path,
            default=None,
            help="Additionally write a SARIF 2.1.0 file while printing terminal summary",
        )

    p_rules = sub.add_parser("rules", help="List loaded security & compliance policy rules")
    p_rules.add_argument("--pack", action="append", dest="packs", default=None)
    p_rules.add_argument("--policies-dir", type=Path, default=None)

    p_init = sub.add_parser("init", help="Create a starter .janus.yaml configuration file")
    p_init.add_argument("-o", "--output", type=Path, default=Path(".janus.yaml"))
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config file")

    return parser


def _cmd_gate(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: target path does not exist: {args.target}", file=sys.stderr)
        return 2

    root = target if target.is_dir() else target.parent
    config = load_config(config_path=args.config, root=root)

    fail_on = Severity.from_str(args.fail_on) if args.fail_on else config.fail_on
    enabled_packs = tuple(args.packs) if args.packs else config.packs
    custom_dir = args.policies_dir
    if custom_dir is None and config.custom_policies_dir:
        custom_dir = (root / config.custom_policies_dir).resolve()

    rules = load_policies(enabled_packs=enabled_packs, custom_dir=custom_dir)
    files_scanned, resources, parse_errors = scan_path(target, config.exclude)
    result = evaluate_resources(
        target=str(args.target),
        files_scanned=files_scanned,
        resources=resources,
        rules=rules,
        config=config,
        parse_errors=parse_errors,
    )

    if args.sarif_out:
        sarif_content = render_sarif(result, rules)
        args.sarif_out.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_out.write_text(sarif_content, encoding="utf-8")

    if args.format == "json":
        text = render_json(result, fail_on, config.fail_on_expired_waivers)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
        else:
            print(text)
    elif args.format == "sarif":
        text = render_sarif(result, rules)
        if args.output:
            args.output.write_text(text, encoding="utf-8")
        else:
            print(text)
    else:
        render_terminal(result, fail_on, config.fail_on_expired_waivers)

    return 0 if result.passed(fail_on, config.fail_on_expired_waivers) else 1


def _cmd_rules(args: argparse.Namespace) -> int:
    enabled_packs = tuple(args.packs) if args.packs else None
    rules = load_policies(enabled_packs=enabled_packs, custom_dir=args.policies_dir)
    table = Table(title=f"Janus Policy Rules ({len(rules)})", header_style="bold magenta")
    table.add_column("ID", style="bold")
    table.add_column("Severity")
    table.add_column("Pack", style="cyan")
    table.add_column("Target", style="dim")
    table.add_column("Title")
    table.add_column("Frameworks", style="dim")

    for r in rules:
        table.add_row(
            r.id,
            r.severity.name,
            r.pack,
            r.resource_type,
            r.title,
            ", ".join(r.frameworks),
        )
    Console().print(table)
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    out: Path = args.output
    if out.exists() and not args.force:
        print(f"Refusing to overwrite existing {out} (pass --force to replace).", file=sys.stderr)
        return 2
    out.write_text(_SAMPLE_CONFIG, encoding="utf-8")
    print(f"Created {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command in ("gate", "scan"):
        return _cmd_gate(args)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "init":
        return _cmd_init(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
