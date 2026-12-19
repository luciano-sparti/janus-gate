```
     ██╗ █████╗ ███╗   ██╗██╗   ██╗███████╗
     ██║██╔══██╗████╗  ██║██║   ██║██╔════╝
     ██║███████║██╔██╗ ██║██║   ██║███████╗
██   ██║██╔══██║██║╚██╗██║██║   ██║╚════██║
╚█████╔╝██║  ██║██║ ╚████║╚██████╔╝███████║
 ╚════╝ ╚═╝  ╚═╝╚═╝  ╚═══╝ ╚═════╝ ╚══════╝
```

<div align="center">

### Policy-as-Code & CI/CD Security Gate for GitHub Actions, Dockerfiles, Docker Compose, Kubernetes, and Terraform.

[![CI](https://github.com/luciano-sparti/janus-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/luciano-sparti/janus-gate/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/luciano-sparti/janus-gate/badge)](https://scorecard.dev/viewer/?uri=github.com/luciano-sparti/janus-gate)
[![Python: 3.10+](https://img.shields.io/badge/Python-3.10%2B-blue.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Built with Rich](https://img.shields.io/badge/CLI-Rich-magenta.svg)](https://rich.readthedocs.io/)
[![Container: GHCR](https://img.shields.io/badge/Container-GHCR-2496ED.svg?logo=docker&logoColor=white)](https://github.com/luciano-sparti/janus-gate/pkgs/container/janus-gate)
[![Output: SARIF 2.1.0](https://img.shields.io/badge/Output-SARIF%202.1.0-purple.svg)](https://sarifweb.azurewebsites.net/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Support: Ko-fi](https://img.shields.io/badge/Support-Ko--fi-F16061?logo=ko-fi&logoColor=white)](https://ko-fi.com/lucianosp)

<br/>

```
╭───────────────────────────────────────────────────────────────╮
│ Janus v0.2.0 — Policy-as-Code & CI/CD Security Gate           │
│ Target: .  |  Files: 5  |  Resources: 81  |  Rules: 45        │
│ Findings: CRITICAL 0 · HIGH 0 · MEDIUM 0 · LOW 0 · WAIVED 0   │
│ Gate Threshold: HIGH  |  Verdict: PASS — Gate Open            │
╰───────────────────────────────────────────────────────────────╯
```

> *Nothing crosses the pipeline unchecked.*

> **A note on the name.** In Roman mythology, **Janus** is the two-faced god of gates, passages, and transitions — looking backward to the past and forward to the future simultaneously.  
> Janus brings that same discipline to modern DevSecOps: inspecting what is committed (*IaC, containers, workflows*) before it crosses the merge gate into production.

<br/>

[Overview](#-overview) • [Why Janus](#-why-janus) • [Built-in Policy Packs](#-built-in-policy-packs) • [Architecture](#-architecture) • [Quick Start](#-quick-start) • [Configuration](#%EF%B8%8F-configuration-janusyaml) • [Testing](#-testing--verification) • [Supply Chain](#-supply-chain--release-verification)

</div>

---

## 🏛️ Overview

**Janus** is a lightweight, container-first **Policy-as-Code & CI/CD Security Gate** built in Python with a declarative YAML policy engine, designed to run identically on a developer's laptop, inside a `--read-only` hardened Docker container, or as a native GitHub Action.

Instead of turning compliance into a yearly spreadsheet fire drill, Janus evaluates **GitHub Actions workflows**, **Dockerfiles**, **Kubernetes manifests**, and **AWS Terraform** on every pull request — emitting native **SARIF 2.1.0** directly into GitHub's **Security → Code Scanning** tab and enforcing **time-bounded expiring waivers** so temporary exceptions never silently become permanent risk.

---

## 💡 Why Janus?

| Capability | Janus | Ad-Hoc Linters | Heavy SaaS Scanners |
| :--- | :--- | :--- | :--- |
| **Unified Policy Engine** | **Single declarative YAML engine** across GHA, Docker, K8s & Terraform | 4+ separate tools with incompatible configs | Proprietary query languages / SaaS lock-in |
| **Expiring Waivers** | **First-class `.janus.yaml` waivers** with mandatory ISO expiry dates & reasons | Inline `# nosec` comments that live forever | Dashboard suppressions detached from Git |
| **CI/CD Native** | **Hardened non-root GHCR container**, reusable `action.yml`, native **SARIF 2.1.0** | Manual glue scripts per pipeline | Requires external SaaS tokens & egress |
| **Zero-Code Custom Rules** | Drop any `.yaml` rule pack into `custom_policies_dir` | Requires writing Python/Go plugins | Paid enterprise tier |
| **Local-First & Offline** | Runs 100% locally with zero telemetry or cloud accounts | Varies | Requires cloud connectivity |

---

## 🛡️ Built-in Policy Packs

Janus ships with **45 high-signal declarative YAML rules** across 5 packs, mapped directly to **OWASP CI/CD Top 10**, **CIS Benchmarks**, **SOC2**, **SLSA**, and **NSA/CISA Kubernetes Hardening**:

| Pack | Rules | Target | Key Checks |
| :--- | :---: | :--- | :--- |
| **`owasp-cicd`** | `JNS-GHA-001`..`010` | `.github/workflows/*.yml` | Unpinned third-party & `docker://` actions, missing top-level `permissions`, workflow & job `write-all` tokens, `pull_request_target` head checkout, untrusted `${{ github.event.* }}` script injection, `persist-credentials`, self-hosted runners, `toJSON(secrets)` |
| **`cis-docker`** | `JNS-DOCKER-001`..`009` | `Dockerfile*` | Root final stage (`USER`), `:latest`/untagged `FROM`, hardcoded secrets in `ENV`/`ARG`, `curl \| bash`, remote `ADD`, missing `HEALTHCHECK`, `chmod 777`, `EXPOSE 22/23/3389`, `sudo` in `RUN` |
| **`cis-compose`** | `JNS-COMPOSE-001`..`006` | `docker-compose*.yml`, `compose*.yml` | `privileged: true`, host `/var/run/docker.sock` mount, host network/PID/IPC namespaces, `:latest`/untagged images, hardcoded `environment` secrets, dangerous `cap_add` |
| **`cis-k8s`** | `JNS-K8S-001`..`011` | Kubernetes YAML | `privileged: true`, missing `runAsNonRoot: true`, `allowPrivilegeEscalation`, `hostNetwork`/`hostPID`/`hostIPC`, missing CPU/memory limits, wildcard RBAC (`*`), `readOnlyRootFilesystem`, `capabilities.drop: ["ALL"]`, `hostPath` volumes, `:latest` images, `automountServiceAccountToken` |
| **`aws-tf`** | `JNS-TF-001`..`009` | Terraform `*.tf` (HCL2) | Wildcard IAM (`*` / `service:*` across resources & `data "aws_iam_policy_document"`), open SSH/RDP/all-ports SGs & standalone rules, public S3 ACLs, incomplete S3 Public Access Block, unencrypted EBS, public/unencrypted RDS, weak CloudTrail, EC2 IMDSv2, KMS key rotation |

List every active rule and framework mapping anytime with:

```bash
janus rules
```

---

## 🏗️ Architecture

```
  Repository / IaC Tree
  ├── .github/workflows/*.yml  ──►  gha.py        ─┐
  ├── Dockerfile*              ──►  dockerfile.py  ├──► Normalized Resource IR
  ├── k8s/*.yaml               ──►  k8s.py         │            │
  └── infra/*.tf               ──►  terraform.py  ─┘            ▼
                                                     ┌─────────────────────┐
  Built-in YAML Packs + custom_policies_dir ────────►│  Declarative Policy │
  .janus.yaml (thresholds + expiring waivers) ──────►│  Engine (engine.py) │
                                                     └──────────┬──────────┘
                                                                │
                          ┌────────────────────┬────────────────┴────────────────┐
                          ▼                    ▼                                 ▼
                    Rich Terminal          JSON Report                      SARIF 2.1.0
                  (Developer UX)         (SIEM / CI Logs)            (GitHub Code Scanning)
```

---

## 🚀 Quick Start

### 1. Run via Hardened Docker Container (Recommended)

Zero local Python setup required — runs as non-root UID `65532` with a `--read-only` root filesystem:

```bash
docker run --rm --read-only \
  -v "$PWD:/workspace:ro" \
  ghcr.io/luciano-sparti/janus-gate:latest gate /workspace
```

### 2. Run Locally via Python CLI

```bash
pip install .

janus init                                # generates a starter .janus.yaml
janus validate                            # validates .janus.yaml & custom policy packs
janus rules                               # lists all 45 built-in rules & framework mappings
janus gate .                              # evaluates repo (exit 1 if threshold or waiver fails)
janus gate . --sarif-out janus.sarif      # Rich terminal summary + SARIF 2.1.0 (with suppressions)
janus gate . --format markdown            # GitHub-Flavored Markdown summary (or --github-summary)
janus gate . --format json                # machine-readable JSON output
```

### 3. Drop into GitHub Actions (with Code Scanning & Step Summary)

```yaml
- name: Janus Policy-as-Code Gate
  uses: luciano-sparti/janus-gate@v0.2.0
  with:
    target: "."
    fail-on: "high"
    sarif-out: "janus.sarif"

- name: Upload SARIF to GitHub Code Scanning
  if: always()
  uses: github/codeql-action/upload-sarif@819595899d1cfe1cc8699600736abce75d59edb3 # v4
  with:
    sarif_file: janus.sarif
```

---

## ⚙️ Configuration (`.janus.yaml`)

```yaml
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

# Optional directory containing custom organization YAML policy packs
# custom_policies_dir: ./policies

# Directory names or glob patterns to exclude from scanning
# exclude:
#   - tests
#   - infra/legacy/**

# Time-bounded, justified exceptions — expired waivers fail the gate!
ignore:
  - id: JNS-DOCKER-006
    path: Dockerfile.cli
    reason: "Short-lived CLI container does not run a daemon"
    expires: "2027-06-01"
```

### Writing Custom YAML Rules (Zero Python Required)

Drop any `.yaml` file into `custom_policies_dir`:

```yaml
pack: org-custom
rules:
  - id: ORG-DOCKER-001
    title: Disallow Alpine base images
    severity: high
    resource_type: docker.from
    frameworks: ["ORG-SEC-01"]
    remediation: "Use an approved debian-slim or distroless base image pinned by digest."
    match:
      field: image
      op: matches
      value: "^alpine:"
```

---

## 🧪 Testing & Verification

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run unit, parser, waiver, SARIF & CLI tests
pytest -v

# Lint, format & type check
ruff check janus tests
ruff format --check janus tests
mypy janus

# Dogfood: gate Janus's own Dockerfile & GitHub Actions workflows
janus gate .
```

---

## 🔗 Supply Chain & Release Verification

Every tagged release (`v*.*.*`) runs in hardened GitHub Actions runners (SHA-pinned actions, least-privilege tokens, `pip-audit`, Gitleaks, Trivy container scan, CodeQL SAST, and Janus self-gating) and publishes verifiable supply-chain artifacts:

- **Signed GHCR Container Image** (`ghcr.io/luciano-sparti/janus-gate`) — keyless **Sigstore Cosign** signature + OCI **SLSA Build Provenance** + **SPDX SBOM**
- **Signed Release Artifacts** — `SHA256SUMS`, `.sigstore.json` bundles, `.intoto.jsonl` SLSA provenance, and `.spdx.json` SBOM
- **Continuous OpenSSF Scorecard** monitoring

```bash
# 1. Verify signed GHCR container image
cosign verify \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp "^https://github.com/luciano-sparti/janus-gate/.github/workflows/release.yml@refs/tags/v" \
  ghcr.io/luciano-sparti/janus-gate:v0.2.0

# 2. Verify GitHub SLSA build provenance on wheel/sdist
gh attestation verify janus_gate-*.whl --owner luciano-sparti
```

To report a security issue, see [SECURITY.md](SECURITY.md).

---

## ☕ Support

If **Janus** helps harden your pipelines, catch misconfigurations before merge, or streamline compliance-as-code, consider [buying me a coffee on Ko-fi](https://ko-fi.com/lucianosp) — it directly supports ongoing open-source security tooling! 🙏

---

## 📄 License

Distributed under the **MIT License**. See [LICENSE](LICENSE) for full details.

---

<div align="center">
  <sub>Built with ❤️ and hardened Python by <a href="https://github.com/luciano-sparti">Luciano Sparti</a></sub>
</div>
