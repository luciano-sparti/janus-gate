"""Command-line interface for Janus — Policy-as-Code & CI/CD Security Gate."""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from . import __version__
from .config import load_config
from .engine import evaluate_resources
from .loader import load_policies, validate_custom_policies
from .models import Severity
from .parsers import scan_path
from .reporters import render_json, render_markdown, render_sarif, render_terminal

_SAMPLE_CONFIG = """# Janus Policy-as-Code & CI/CD Security Gate configuration
fail_on: high  # low | medium | high | critical
fail_on_expired_waivers: true
require_waiver_expiry: true
require_waiver_reason: true
waiver_warn_days: 14

packs:
  - owasp-cicd
  - cis-docker
  - cis-k8s
  - cis-compose
  - aws-tf

# Optional directory containing custom YAML rule packs
# custom_policies_dir: ./policies

# Glob patterns or directory names to exclude from scanning
# exclude:
#   - tests
#   - infra/legacy/**

# Time-bounded, justified exceptions (expired waivers fail the gate!)
ignore: []
#   - id: JNS-DOCKER-006
#     path: Dockerfile
#     reason: "Short-lived CLI container does not expose a daemon port"
#     expires: "2027-12-31"
"""


def _write_text_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _non_empty_path(raw: str | None) -> Path | None:
    if raw is None or not raw.strip():
        return None
    return Path(raw.strip())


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
        p.add_argument("-c", "--config", type=str, default=None, help="Path to .janus.yaml")
        p.add_argument(
            "--fail-on",
            type=str,
            default=None,
            help="Override minimum severity that blocks the gate (low, medium, high, critical)",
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
            type=str,
            default=None,
            help="Directory containing additional custom YAML policy files",
        )
        p.add_argument(
            "-f",
            "--format",
            choices=["terminal", "json", "sarif", "markdown"],
            default="terminal",
            help="Output format (default: terminal)",
        )
        p.add_argument(
            "-o",
            "--output",
            type=str,
            default=None,
            help="Write report output to a file path",
        )
        p.add_argument(
            "--sarif-out",
            type=str,
            default=None,
            help="Additionally write a SARIF 2.1.0 file while printing primary output",
        )
        p.add_argument(
            "--markdown-out",
            type=str,
            default=None,
            help="Additionally write a GitHub-Flavored Markdown summary file",
        )
        p.add_argument(
            "--github-summary",
            action="store_true",
            help="Append Markdown summary to $GITHUB_STEP_SUMMARY when running in GitHub Actions",
        )

    p_rules = sub.add_parser("rules", help="List loaded security & compliance policy rules")
    p_rules.add_argument("--pack", action="append", dest="packs", default=None)
    p_rules.add_argument("--policies-dir", type=Path, default=None)

    p_val = sub.add_parser("validate", help="Validate .janus.yaml and custom YAML policy packs")
    p_val.add_argument("-c", "--config", type=Path, default=None, help="Path to .janus.yaml")
    p_val.add_argument(
        "--policies-dir",
        type=Path,
        default=None,
        help="Optional directory of custom YAML policy packs to validate",
    )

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
    config_path = _non_empty_path(args.config)
    policies_dir_arg = _non_empty_path(args.policies_dir)
    output_path = _non_empty_path(args.output)
    sarif_out = _non_empty_path(args.sarif_out)
    markdown_out = _non_empty_path(args.markdown_out)
    fail_on_raw = (args.fail_on or "").strip()

    try:
        config = load_config(config_path=config_path, root=root)
        fail_on = Severity.from_str(fail_on_raw) if fail_on_raw else config.fail_on

        cli_packs: list[str] = []
        if args.packs:
            for item in args.packs:
                for part in str(item).split(","):
                    cleaned = part.strip()
                    if cleaned:
                        cli_packs.append(cleaned)
        enabled_packs = tuple(cli_packs) if cli_packs else config.packs

        custom_dir = policies_dir_arg
        if custom_dir is None and config.custom_policies_dir:
            custom_dir = (root / config.custom_policies_dir).resolve()

        rules = load_policies(enabled_packs=enabled_packs, custom_dir=custom_dir)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    files_scanned, resources, parse_errors = scan_path(target, config.exclude)
    result = evaluate_resources(
        target=str(args.target),
        files_scanned=files_scanned,
        resources=resources,
        rules=rules,
        config=config,
        parse_errors=parse_errors,
    )

    if sarif_out is not None:
        _write_text_file(sarif_out, render_sarif(result, rules))

    md_text: str | None = None
    if markdown_out is not None or args.github_summary or args.format == "markdown":
        md_text = render_markdown(result, fail_on, config.fail_on_expired_waivers)

    if markdown_out is not None and md_text is not None:
        _write_text_file(markdown_out, md_text)

    if args.github_summary and md_text is not None:
        summary_env = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
        if summary_env:
            summary_path = Path(summary_env)
            summary_path.parent.mkdir(parents=True, exist_ok=True)
            with summary_path.open("a", encoding="utf-8") as fh:
                fh.write(md_text)

    if args.format == "json":
        text = render_json(result, fail_on, config.fail_on_expired_waivers)
        if output_path is not None:
            _write_text_file(output_path, text)
        else:
            print(text)
    elif args.format == "sarif":
        text = render_sarif(result, rules)
        if output_path is not None:
            _write_text_file(output_path, text)
        else:
            print(text)
    elif args.format == "markdown":
        assert md_text is not None
        if output_path is not None:
            _write_text_file(output_path, md_text)
        else:
            print(md_text, end="")
    else:
        if output_path is not None:
            output_path.parent.mkdir(parents=True, exist_ok=True)
            with output_path.open("w", encoding="utf-8") as fh:
                file_console = Console(file=fh, force_terminal=False, width=120)
                render_terminal(
                    result, fail_on, config.fail_on_expired_waivers, console=file_console
                )
        else:
            render_terminal(result, fail_on, config.fail_on_expired_waivers)

    return 0 if result.passed(fail_on, config.fail_on_expired_waivers) else 1


def _cmd_rules(args: argparse.Namespace) -> int:
    enabled_packs = tuple(args.packs) if args.packs else None
    try:
        rules = load_policies(enabled_packs=enabled_packs, custom_dir=args.policies_dir)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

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


def _cmd_validate(args: argparse.Namespace) -> int:
    root = Path.cwd()
    errors: list[str] = []

    try:
        config = load_config(config_path=args.config, root=root)
    except Exception as exc:  # noqa: BLE001
        print(f"Configuration validation failed: {exc}", file=sys.stderr)
        return 2

    custom_dir = args.policies_dir
    if custom_dir is None and config.custom_policies_dir:
        custom_dir = (root / config.custom_policies_dir).resolve()

    custom_count = 0
    if custom_dir is not None:
        custom_count, custom_errors = validate_custom_policies(custom_dir)
        errors.extend(custom_errors)

    try:
        rules = load_policies(
            enabled_packs=config.packs,
            custom_dir=custom_dir if (custom_dir and custom_dir.is_dir()) else None,
        )
    except ValueError as exc:
        errors.append(str(exc))
        rules = []

    _, expired = config.active_and_expired_waivers()
    for w in expired:
        errors.append(f"Expired waiver in config: {w.rule_id} ({w.path}) expired on {w.expires}")

    if errors:
        print("Janus validation failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 2

    print(
        f"✓ Janus configuration valid — packs: {', '.join(config.packs)} "
        f"({len(rules)} active rules, {custom_count} custom, {len(config.waivers)} waiver(s))."
    )
    return 0


def _cmd_init(args: argparse.Namespace) -> int:
    out: Path = args.output
    if out.exists() and not args.force:
        print(f"Refusing to overwrite existing {out} (pass --force to replace).", file=sys.stderr)
        return 2
    _write_text_file(out, _SAMPLE_CONFIG)
    print(f"Created {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command in ("gate", "scan"):
        return _cmd_gate(args)
    if args.command == "rules":
        return _cmd_rules(args)
    if args.command == "validate":
        return _cmd_validate(args)
    if args.command == "init":
        return _cmd_init(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
