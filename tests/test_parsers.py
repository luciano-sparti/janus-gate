"""Tests for all 4 Janus parsers (GHA, Dockerfile, Kubernetes, Terraform)."""

from __future__ import annotations

from janus.config import JanusConfig
from janus.engine import evaluate_resources
from janus.loader import load_policies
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
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - name: Print PR title
        run: echo "${{ github.event.pull_request.title }}"
"""
    # Also check missing permissions on a second workflow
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
    assert {"JNS-GHA-001", "JNS-GHA-003", "JNS-GHA-004", "JNS-GHA-005", "JNS-GHA-006"} <= ids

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
      - name: Safe echo
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
"""
    assert _rule_ids(parse_gha(clean_gha, ".github/workflows/ci.yml"), ("owasp-cicd",)) == set()


def test_dockerfile_detects_all_cis_violations() -> None:
    bad_docker = """
FROM python:latest
ENV API_SECRET=supersecretvalue123
ADD https://example.com/tool.tar.gz /tmp/
RUN curl -fsSL https://example.com/install.sh | bash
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
    }


def test_dockerfile_hardened_passes() -> None:
    good_docker = """
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY app.py /app/app.py
USER 65532:65532
HEALTHCHECK CMD ["python", "--version"]
ENTRYPOINT ["python", "/app/app.py"]
"""
    assert _rule_ids(parse_dockerfile(good_docker, "Dockerfile"), ("cis-docker",)) == set()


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
      containers:
        - name: app
          image: nginx:1.27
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
      securityContext:
        runAsNonRoot: true
      containers:
        - name: app
          image: ghcr.io/org/app@sha256:abcdef
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
          resources:
            limits:
              cpu: "500m"
              memory: "256Mi"
"""
    assert _rule_ids(parse_k8s(good_k8s, "k8s/deploy.yaml"), ("cis-k8s",)) == set()


def test_terraform_detects_all_aws_violations() -> None:
    bad_tf = """
resource "aws_iam_policy" "admin" {
  name   = "bad-policy"
  policy = "{\\"Statement\\":[{\\"Effect\\":\\"Allow\\",\\"Action\\":\\"*\\",\\"Resource\\":\\"*\\"}]}"
}

resource "aws_security_group" "ssh" {
  name = "open-ssh"
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_s3_bucket" "public" {
  bucket = "open-data"
  acl    = "public-read"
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
"""
    ids = _rule_ids(parse_terraform(bad_tf, "infra/main.tf"), ("aws-tf",))
    assert ids == {
        "JNS-TF-001",
        "JNS-TF-002",
        "JNS-TF-003",
        "JNS-TF-004",
        "JNS-TF-005",
        "JNS-TF-006",
    }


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
"""
    assert _rule_ids(parse_terraform(good_tf, "infra/main.tf"), ("aws-tf",)) == set()
