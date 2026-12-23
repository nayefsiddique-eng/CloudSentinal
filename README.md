<p align="center">
  <img src="assets/branding/banner.svg" alt="CLOUDSENTINEL — CLOUD SECURITY POSTURE" width="100%"/>
</p>

<p align="center">
  <a href="#problem-statement">Problem</a> ·
  <a href="#proposed-solution">Solution</a> ·
  <a href="#core-capabilities">Capabilities</a> ·
  <a href="#system-architecture">Architecture</a> ·
  <a href="#installation">Installation</a> ·
  <a href="#testing--evaluation">Testing</a> ·
  <a href="#security-considerations">Security</a>
</p>

---

**CLOUDSENTINEL** — AI-assisted AWS posture auditing with 3-tier safety-gated remediation.

## Working Product Showcase

<p align="center">
  <img src="assets/demos/demo.gif" alt="CLOUDSENTINEL Live Demonstration" width="92%"/>
</p>

| Api Docs | Mobile |
| :---: | :---: |
| ![Api Docs](assets/screenshots/api-docs.png) | ![Mobile](assets/screenshots/mobile.png) |

| Overview |
| :---: |
| ![Overview](assets/screenshots/overview.png) |

---

## Problem Statement

Cloud misconfigurations across IAM, S3, EC2, CloudTrail, and Lambda expose critical assets, while blind auto-remediation risks breaking production workloads.

## Proposed Solution

CloudSentinel audits 5 core AWS services via paginated `boto3` scanners and enforces an authoritative 3-tier safety gate (`AUTO_ALLOWED`, `APPROVAL_REQUIRED`, `NEVER_AUTO`) with pre-fix state snapshots and automatic rollback on verification failure.

---

## Core Capabilities

- 17 security rules across Amazon S3, IAM, EC2, CloudTrail, and AWS Lambda
- Authoritative 3-tier remediation safety gate enforced at both API and React UI layers
- PBKDF2-HMAC-SHA256 (`100k` iterations), `HttpOnly` sessions, and Double-Submit `X-CSRF-Token`
- Explainable risk scoring with deterministic structured fallback when LLM providers are offline

---

## System Architecture

<p align="center">
  <img src="docs/architecture/system-architecture.svg" alt="CLOUDSENTINEL System Architecture" width="100%"/>
</p>

```mermaid
flowchart LR
  UI[React 19 Console] -->|Cookie + X-CSRF-Token| API[FastAPI Auth Gate]
  API --> Scan[17 AWS Boto3 Rules]
  Scan --> Gate[3-Tier Safety Gate]
  Gate --> Exec[Snapshot -> Fix -> Re-scan]
```

---

## Technology Stack

Python 3.11+, FastAPI, boto3, SQLAlchemy, React 19, Vite 8, Pytest

---

## Installation

```bash
git clone https://github.com/nayefsiddique-eng/CloudSentinal.git
cd CloudSentinal
pip install -r requirements.txt
AWS_MOCK=true uvicorn backend.main:app --reload --port 8000
# Frontend: cd frontend && npm install && npm run dev
```

See [`.env.example`](.env.example) for required environment variables and [`CONTRIBUTING.md`](CONTRIBUTING.md) for development guidelines.

## API & Interactive Documentation

When running locally, interactive OpenAPI / Swagger documentation is served at `http://127.0.0.1:8000/docs`.

---

## Testing & Evaluation

- **Automated Suite:** `72/72` `pytest` tests passing (`25` scanner rule tests, `11` AI pipeline tests, `36` safety-gate, CSRF, rate-limit, and DB resilience tests).
- **Run:** `pytest tests/ -v` and `python evaluation/evaluate.py`.

---

## Security Considerations

Use read-only `SecurityAudit` / `ViewOnlyAccess` IAM policies for scanning. Production mode refuses startup if `CLOUDSENTINEL_API_KEY` is missing or wildcard CORS (`*`) is paired with credentials.

See [`SECURITY.md`](SECURITY.md) for vulnerability reporting and disclosure practices.

## Known Limitations

In-memory session store targets single-instance deployments; horizontal scaling requires Redis or an OIDC identity provider.

## Roadmap

- Multi-account AWS Organizations delegation
- Terraform/CDK drift correlation before remediation
