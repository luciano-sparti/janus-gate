"""Tests for all 5 Janus parsers (GHA, Dockerfile, Compose, Kubernetes, Terraform)."""

from __future__ import annotations

from pathlib import Path

from janus.config import JanusConfig
from janus.engine import evaluate_resources
from janus.loader import load_policies
from janus.parsers import scan_path
from janus.parsers.compose import parse_compose
from janus.parsers.dockerfile import parse_dockerfile
from janus.parsers.gha import parse_gha
from janus.parsers.k8s import parse_k8s
from janus.parsers.terraform import parse_terraform


def _rule_ids(resources, packs):
    rules = load_policies(enabled_packs=packs)
    res = evaluate_resources("test", 1, resources, rules, JanusConfig(packs=packs))
    return {f.rule_id for f in res.active_findings}


def test_gha_detects_all_owasp_cicd_violations() -> None:
    vulnerable_gha = """
name: Insecure CI
on:
  pull_request_target:
permissions: write-all
jobs:
  build:
    runs-on: self-hosted
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: docker://alpine:3.20
      - name: Print PR title
        run: echo "${{ github.event.pull_request.title }}" && echo "${{ toJSON(secrets) }}"
"""
    no_perms_gha = """
name: No Perms
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
"""
    ids = _rule_ids(parse_gha(vulnerable_gha, ".github/workflows/bad.yml"), ("owasp-cicd",))
    assert ids == {
        "JNS-GHA-001",
        "JNS-GHA-003",
        "JNS-GHA-004",
        "JNS-GHA-005",
        "JNS-GHA-006",
        "JNS-GHA-007",
        "JNS-GHA-008",
        "JNS-GHA-009",
        "JNS-GHA-010",
    }

    ids2 = _rule_ids(parse_gha(no_perms_gha, ".github/workflows/noperms.yml"), ("owasp-cicd",))
    assert ids2 == {"JNS-GHA-002"}


def test_gha_clean_workflow_passes() -> None:
    clean_gha = """
name: Hardened CI
on: [push]
permissions: {}
jobs:
  test:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          persist-credentials: false
      - uses: docker://ghcr.io/org/tool@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
      - name: Safe echo
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
"""
    assert _rule_ids(parse_gha(clean_gha, ".github/workflows/ci.yml"), ("owasp-cicd",)) == set()


def test_single_file_gha_scan_works(tmp_path: Path) -> None:
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    wf = wf_dir / "ci.yml"
    wf.write_text(
        "name: Bad\non: [push]\njobs:\n  t:\n    runs-on: ubuntu-latest\n"
        "    steps:\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )
    files, resources, errors = scan_path(wf, ())
    assert files == 1
    assert not errors
    ids = _rule_ids(resources, ("owasp-cicd",))
    assert {"JNS-GHA-001", "JNS-GHA-002", "JNS-GHA-006"} <= ids


def test_dockerfile_detects_all_cis_violations() -> None:
    bad_docker = """
FROM localhost:5000/myimage
ENV API_SECRET=supersecretvalue123
ADD https://example.com/tool.tar.gz /tmp/
RUN curl -fsSL https://example.com/install.sh | bash
RUN chmod 777 /tmp/app && sudo id
EXPOSE 22
USER 0:65532
CMD ["python", "app.py"]
"""
    ids = _rule_ids(parse_dockerfile(bad_docker, "Dockerfile"), ("cis-docker",))
    assert ids == {
        "JNS-DOCKER-001",
        "JNS-DOCKER-002",
        "JNS-DOCKER-003",
        "JNS-DOCKER-004",
        "JNS-DOCKER-005",
        "JNS-DOCKER-006",
        "JNS-DOCKER-007",
        "JNS-DOCKER-008",
        "JNS-DOCKER-009",
    }


def test_dockerfile_hardened_and_multistage_alias_passes() -> None:
    good_docker = """
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder
COPY app.py /app/app.py
FROM builder AS runtime
USER 65532:65532
EXPOSE 8080
HEALTHCHECK CMD ["python", "--version"]
ENTRYPOINT ["python", "/app/app.py"]
"""
    assert _rule_ids(parse_dockerfile(good_docker, "Dockerfile"), ("cis-docker",)) == set()


def test_compose_detects_all_cis_violations_and_hardened_passes() -> None:
    bad_compose = """
services:
  api:
    image: nginx:latest
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      - DB_PASSWORD=supersecret
    cap_add:
      - SYS_ADMIN
"""
    ids = _rule_ids(parse_compose(bad_compose, "docker-compose.yml"), ("cis-compose",))
    assert ids == {
        "JNS-COMPOSE-001",
        "JNS-COMPOSE-002",
        "JNS-COMPOSE-003",
        "JNS-COMPOSE-004",
        "JNS-COMPOSE-005",
        "JNS-COMPOSE-006",
    }

    good_compose = """
services:
  api:
    image: ghcr.io/org/api@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
    user: "65532:65532"
    environment:
      APP_MODE: production
      DB_PASSWORD: "${DB_PASSWORD}"
"""
    assert _rule_ids(parse_compose(good_compose, "docker-compose.yml"), ("cis-compose",)) == set()


def test_k8s_detects_all_cis_violations() -> None:
    bad_k8s = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: node-fs
          hostPath:
            path: /var/log
      containers:
        - name: app
          image: nginx:latest
          securityContext:
            privileged: true
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: admin-ish
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: ["*"]
"""
    ids = _rule_ids(parse_k8s(bad_k8s, "k8s/deploy.yaml"), ("cis-k8s",))
    assert ids == {
        "JNS-K8S-001",
        "JNS-K8S-002",
        "JNS-K8S-003",
        "JNS-K8S-004",
        "JNS-K8S-005",
        "JNS-K8S-006",
        "JNS-K8S-007",
        "JNS-K8S-008",
        "JNS-K8S-009",
        "JNS-K8S-010",
        "JNS-K8S-011",
    }


def test_k8s_hardened_passes() -> None:
    good_k8s = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
      containers:
        - name: app
          image: ghcr.io/org/app@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
"""
    assert _rule_ids(parse_k8s(good_k8s, "k8s/deploy.yaml"), ("cis-k8s",)) == set()


def test_terraform_detects_all_aws_violations() -> None:
    bad_tf = """
data "aws_iam_policy_document" "service_star" {
  statement {
    effect    = "Allow"
    actions   = ["iam:*"]
    resources = ["arn:aws:iam::123456789012:role/*"]
  }
}

resource "aws_iam_policy" "admin" {
  name   = "bad-policy"
  policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"s3:*\\",\\"Resource\\":\\"arn:aws:s3:::bucket/*\\"}]}"
}

resource "aws_security_group" "all_ports" {
  name = "open-all"
  ingress {
    from_port   = -1
    to_port     = -1
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "standalone_ssh" {
  cidr_ipv4   = "0.0.0.0/0"
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
}

resource "aws_s3_bucket" "public" {
  bucket = "open-data"
  acl    = "public-read"
}

resource "aws_s3_bucket_public_access_block" "partial" {
  bucket                  = "open-data"
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_volume" "plain" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = false
}

resource "aws_db_instance" "exposed" {
  allocated_storage   = 20
  publicly_accessible = true
  storage_encrypted   = false
}

resource "aws_cloudtrail" "weak" {
  name                       = "trail"
  s3_bucket_name             = "logs"
  enable_log_file_validation = false
}

resource "aws_instance" "imds1" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}

resource "aws_kms_key" "no_rot" {
  description         = "No rotation"
  enable_key_rotation = false
}
"""
    resources = parse_terraform(bad_tf, "infra/main.tf")
    ids = _rule_ids(resources, ("aws-tf",))
    assert ids == {
        "JNS-TF-001",
        "JNS-TF-002",
        "JNS-TF-003",
        "JNS-TF-004",
        "JNS-TF-005",
        "JNS-TF-006",
        "JNS-TF-007",
        "JNS-TF-008",
        "JNS-TF-009",
    }
    # Both data source + resource IAM policies and both SG blocks should be detected
    iam_names = [r.name for r in resources if r.resource_type == "tf.aws_iam_policy"]
    assert "data.aws_iam_policy_document.service_star" in iam_names
    assert "aws_iam_policy.admin" in iam_names


def test_terraform_hardened_passes() -> None:
    good_tf = """
resource "aws_iam_policy" "scoped" {
  name   = "scoped"
  policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":[\\"s3:GetObject\\"],\\"Resource\\":\\"arn:aws:s3:::my-bucket/*\\"}]}"
}

resource "aws_security_group" "vpn" {
  name = "vpn-only"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["10.0.0.0/8"]
  }
}

resource "aws_s3_bucket" "private" {
  bucket = "private-data"
  acl    = "private"
}

resource "aws_s3_bucket_public_access_block" "locked" {
  bucket                  = "private-data"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_volume" "enc" {
  availability_zone = "us-east-1a"
  size              = 40
  encrypted         = true
}

resource "aws_db_instance" "locked" {
  allocated_storage   = 20
  publicly_accessible = false
  storage_encrypted   = true
}

resource "aws_cloudtrail" "strong" {
  name                       = "trail"
  s3_bucket_name             = "logs"
  enable_log_file_validation = true
  kms_key_id                 = "arn:aws:kms:us-east-1:123456789012:key/abc"
}

resource "aws_instance" "imdsv2" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_kms_key" "rotated" {
  description         = "Rotated key"
  enable_key_rotation = true
}
"""
    assert _rule_ids(parse_terraform(good_tf, "infra/main.tf"), ("aws-tf",)) == set()
