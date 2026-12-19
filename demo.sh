#!/usr/bin/env bash
set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
BOLD='\033[1m'
NC='\033[0m'

echo -e "${CYAN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}${BOLD}🛡️  JANUS POLICY-AS-CODE & CI/CD SECURITY GATE DEMO (v0.2.0)${NC}"
echo -e "${CYAN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}\n"

# 1. Locate janus CLI
echo -e "${YELLOW}[Step 1/8] Locating Janus CLI...${NC}"
JANUS_BIN=""
if [ -x "./.venv/bin/janus" ]; then
    JANUS_BIN="./.venv/bin/janus"
elif command -v janus &>/dev/null; then
    JANUS_BIN=$(command -v janus)
else
    echo -e "${RED}✗ Could not find 'janus'. Install with 'pip install -e .' or create ./.venv.${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓ Using:${NC} ${CYAN}$JANUS_BIN${NC} ($($JANUS_BIN --version))"

DEMO_DIR=$(mktemp -d /tmp/janus_demo_XXXXXX)
cleanup() { rm -rf "$DEMO_DIR"; }
trap cleanup EXIT

VULN_DIR="$DEMO_DIR/vulnerable-app"
HARDENED_DIR="$DEMO_DIR/hardened-app"
CUSTOM_POLICIES="$DEMO_DIR/org-policies"
mkdir -p "$VULN_DIR/.github/workflows" "$VULN_DIR/k8s" "$VULN_DIR/infra" \
         "$HARDENED_DIR/.github/workflows" "$HARDENED_DIR/k8s" "$HARDENED_DIR/infra" \
         "$CUSTOM_POLICIES"

# 2. List built-in policy packs & rules
echo -e "\n${YELLOW}[Step 2/8] Listing Built-in Policy Packs (5 packs, 45 rules)...${NC}"
RULES_OUT=$($JANUS_BIN rules)
printf '%s\n' "$RULES_OUT" | awk 'NR<=18'
echo -e "  ${CYAN}... (run 'janus rules' to view all rules)${NC}"

# 3. Create starter config + custom org YAML policy pack + run `janus validate`
echo -e "\n${YELLOW}[Step 3/8] Initializing .janus.yaml, adding custom org rule & running 'janus validate'...${NC}"
$JANUS_BIN init --output "$DEMO_DIR/.janus.yaml"

cat <<'EOF' > "$CUSTOM_POLICIES/org_rules.yaml"
pack: org-custom
rules:
  - id: ORG-DOCKER-001
    title: Disallow Alpine base images in regulated services
    severity: high
    resource_type: docker.from
    frameworks: ["ORG-SEC-01"]
    remediation: "Use an approved debian-slim or distroless image pinned by digest."
    references:
      - "https://github.com/GoogleContainerTools/distroless"
    match:
      field: image
      op: matches
      value: "^alpine:"
EOF

$JANUS_BIN validate --config "$DEMO_DIR/.janus.yaml" --policies-dir "$CUSTOM_POLICIES"

# 4. Populate a vulnerable multi-stack repository (GHA + Dockerfile + Compose + K8s + Terraform)
echo -e "\n${YELLOW}[Step 4/8] Creating vulnerable multi-stack fixtures (GHA, Dockerfile, Compose, K8s, Terraform)...${NC}"
cat <<'EOF' > "$VULN_DIR/.github/workflows/ci.yml"
name: Vulnerable CI
on: [pull_request_target]
jobs:
  deploy:
    runs-on: self-hosted
    permissions: write-all
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: docker://alpine:3.20
      - name: Unsafe script
        run: echo "${{ github.event.pull_request.title }}" && echo "${{ toJSON(secrets) }}"
EOF

cat <<'EOF' > "$VULN_DIR/Dockerfile"
FROM alpine:3.20
ENV API_SECRET=hardcoded_demo_token_123
RUN chmod 777 /tmp && sudo id
EXPOSE 22
CMD ["sh"]
EOF

cat <<'EOF' > "$VULN_DIR/docker-compose.yml"
services:
  api:
    image: nginx:latest
    privileged: true
    network_mode: host
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
    environment:
      DB_PASSWORD: plaintext_password
    cap_add:
      - SYS_ADMIN
EOF

cat <<'EOF' > "$VULN_DIR/k8s/deploy.yaml"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: insecure-web
spec:
  template:
    spec:
      hostNetwork: true
      volumes:
        - name: host-root
          hostPath:
            path: /
      containers:
        - name: web
          image: nginx:latest
          securityContext:
            privileged: true
EOF

cat <<'EOF' > "$VULN_DIR/infra/main.tf"
data "aws_iam_policy_document" "wide" {
  statement {
    effect    = "Allow"
    actions   = ["s3:*"]
    resources = ["*"]
  }
}

resource "aws_vpc_security_group_ingress_rule" "open_ssh" {
  cidr_ipv4   = "0.0.0.0/0"
  from_port   = 22
  to_port     = 22
  ip_protocol = "tcp"
}

resource "aws_instance" "app" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
}

resource "aws_kms_key" "data" {
  description         = "App key"
  enable_key_rotation = false
}
EOF

# Configure active + expiring-soon waivers on the vulnerable repo
cat <<'EOF' > "$VULN_DIR/.janus.yaml"
fail_on: high
fail_on_expired_waivers: true
waiver_warn_days: 30
packs:
  - owasp-cicd
  - cis-docker
  - cis-compose
  - cis-k8s
  - aws-tf
ignore:
  - id: JNS-DOCKER-006
    path: Dockerfile
    reason: "Demo short-lived container"
    expires: "2027-12-31"
  - id: JNS-TF-006
    path: infra/main.tf
    reason: "Unused waiver demonstration"
    expires: "2027-12-31"
EOF

# 5. Gate vulnerable repo & emit Terminal + SARIF 2.1.0 + Markdown + JSON
echo -e "\n${YELLOW}[Step 5/8] Gating vulnerable repository (expecting exit 1) & generating SARIF / Markdown / JSON...${NC}"
set +e
$JANUS_BIN gate "$VULN_DIR" \
    --policies-dir "$CUSTOM_POLICIES" \
    --sarif-out "$DEMO_DIR/reports/janus.sarif" \
    --markdown-out "$DEMO_DIR/reports/summary.md"
VULN_EXIT=$?
set -e
if [ "$VULN_EXIT" -ne 1 ]; then
    echo -e "${RED}✗ Expected vulnerable repo gate to fail with exit 1, got $VULN_EXIT${NC}"
    exit 1
fi
echo -e "  ${GREEN}✓ Gate properly blocked vulnerable repo (exit 1)!${NC}"

set +e
$JANUS_BIN gate "$VULN_DIR" --policies-dir "$CUSTOM_POLICIES" --format json --output "$DEMO_DIR/reports/report.json"
set -e
echo -e "  ${CYAN}Generated reports:${NC}"
ls -lh "$DEMO_DIR/reports/"

# 6. Inspect Markdown summary preview & SARIF suppression
echo -e "\n${YELLOW}[Step 6/8] Previewing GitHub-Flavored Markdown Summary & SARIF 2.1.0 Suppression...${NC}"
awk 'NR<=14' "$DEMO_DIR/reports/summary.md"
python3 -c "
import json, pathlib
sarif = json.loads(pathlib.Path('$DEMO_DIR/reports/janus.sarif').read_text())
suppressed = [r for r in sarif['runs'][0]['results'] if r.get('suppressions')]
print(f'  SARIF 2.1.0 valid: version={sarif[\"version\"]}, total_results={len(sarif[\"runs\"][0][\"results\"])}, suppressed={len(suppressed)}')
assert sarif['version'] == '2.1.0' and len(suppressed) >= 1
"

# 7. Gate a hardened multi-stack repository (expecting exit 0)
echo -e "\n${YELLOW}[Step 7/8] Gating hardened multi-stack repository (expecting exit 0 — Gate Open)...${NC}"
cat <<'EOF' > "$HARDENED_DIR/.github/workflows/ci.yml"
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
EOF

cat <<'EOF' > "$HARDENED_DIR/Dockerfile"
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016 AS builder
COPY . /src
FROM builder AS runtime
USER 65532:65532
HEALTHCHECK CMD ["python", "--version"]
CMD ["python", "--version"]
EOF

cat <<'EOF' > "$HARDENED_DIR/docker-compose.yml"
services:
  api:
    image: ghcr.io/org/api@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
    user: "65532:65532"
    environment:
      APP_ENV: production
      DB_PASSWORD: "${DB_PASSWORD}"
EOF

cat <<'EOF' > "$HARDENED_DIR/k8s/deploy.yaml"
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-web
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
      containers:
        - name: web
          image: ghcr.io/org/web@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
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
EOF

cat <<'EOF' > "$HARDENED_DIR/infra/main.tf"
resource "aws_s3_bucket_public_access_block" "locked" {
  bucket                  = "prod-bucket"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_instance" "app" {
  ami           = "ami-12345678"
  instance_type = "t3.micro"
  metadata_options {
    http_tokens = "required"
  }
}

resource "aws_kms_key" "data" {
  description         = "App key"
  enable_key_rotation = true
}
EOF

$JANUS_BIN gate "$HARDENED_DIR" --fail-on low

# 8. Dogfood: gate Janus's own repository
echo -e "\n${YELLOW}[Step 8/8] Dogfooding: Gating Janus's own repository...${NC}"
$JANUS_BIN validate
$JANUS_BIN gate .

echo -e "\n${GREEN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}"
echo -e "  ${GREEN}${BOLD}✓ ALL 8 JANUS v0.2.0 DEMO STEPS PASSED!${NC}"
echo -e "${GREEN}${BOLD}═════════════════════════════════════════════════════════════════════════${NC}"
