"""Atheris fuzz target for Janus IaC and CI/CD parsers."""

from __future__ import annotations

import sys

import atheris

with atheris.instrument_imports():
    from janus.parsers.dockerfile import parse_dockerfile
    from janus.parsers.gha import parse_gha
    from janus.parsers.k8s import parse_k8s
    from janus.parsers.terraform import parse_terraform


def _fuzz_one_input(data: bytes) -> None:
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return
    for parser, name in (
        (parse_dockerfile, "Dockerfile"),
        (parse_gha, ".github/workflows/ci.yml"),
        (parse_k8s, "deploy.yaml"),
        (parse_terraform, "main.tf"),
    ):
        try:
            parser(text, name)
        except Exception:
            pass


def main() -> None:
    atheris.Setup(sys.argv, _fuzz_one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
