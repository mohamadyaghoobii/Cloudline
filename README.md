# Cloudline

Cloudline is a lightweight cloud posture review module for AWS, Azure, and GCP inventory snapshots. It helps DevOps, SRE, cloud security, and DevSecOps teams spot risky exposure patterns before cloud drift becomes a production incident.

![Cloudline dashboard](docs/images/cloudline-dashboard.svg)

## What it does

Cloudline reviews JSON or YAML cloud inventory exports and highlights posture issues such as public ingress, broad IAM, public storage, public databases, missing encryption, missing logging, and missing ownership metadata.

It is designed as a standalone product and as the eighth module in a larger DevOps and DevSecOps platform ecosystem alongside OpsDeck, Podscope, Dockyard, Gatehouse, Stacklint, Tracepack, and Signalbook.

## Current capabilities

- AWS, Azure, GCP, and generic JSON/YAML inventory review
- Public network exposure checks
- Sensitive port exposure checks
- Public storage checks
- Public database checks
- Broad IAM checks
- Missing encryption checks
- Missing logging checks
- Missing ownership tags checks
- Transparent score and grade model
- Severity and category breakdowns
- Example inventories
- FastAPI backend
- Next.js frontend
- Docker Compose setup

## What it is not yet

Cloudline does not connect directly to AWS, Azure, or GCP accounts yet. It analyzes inventory snapshots supplied by the user. Direct cloud connectors, drift tracking, and authenticated posture collection are roadmap items.

## Architecture

![Cloudline flow](docs/images/cloudline-flow.svg)

```text
User inventory
  ↓
Next.js interface
  ↓
FastAPI API
  ↓
Parser and normalizer
  ↓
Cloud posture rules
  ↓
Score, findings, remediation, JSON result
```

## Repository structure

```text
cloudline
├── apps/api
│   ├── app/api/routes.py
│   ├── app/services/parser.py
│   ├── app/services/rules.py
│   ├── app/services/analyzer.py
│   └── tests/test_api.py
├── apps/web
│   ├── app/page.tsx
│   ├── components
│   └── lib/api.ts
├── docs/images
├── docker-compose.yml
└── README.md
```

## Quick start with Docker Compose

```bash
docker compose up --build
```

Open:

```text
http://localhost:3000
```

API:

```text
http://localhost:8000
```

## Backend manual setup

```bash
cd apps/api
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

On Windows PowerShell:

```powershell
cd apps\api
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

## Frontend manual setup

```bash
cd apps/web
npm install
npm run dev
```

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check |
| GET | `/ready` | Readiness check |
| GET | `/api/rules` | List posture rules |
| GET | `/api/examples` | List demo inventories |
| POST | `/api/analyze` | Analyze an inventory snapshot |

## Example API usage

```bash
curl -X POST http://localhost:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{"content":"{\"provider\":\"aws\",\"resources\":[]}","input_type":"aws_inventory"}'
```

## Rule categories

- Network Exposure
- IAM & Permissions
- Storage
- Database
- Encryption
- Logging & Monitoring
- Cost & Hygiene

## Scoring model

Cloudline starts at 100 and subtracts weighted penalties based on severity and confidence:

| Severity | Base penalty |
|---|---:|
| critical | 22 |
| high | 14 |
| medium | 8 |
| low | 3 |
| info | 0 |

The final score is capped between 0 and 100 and translated into a grade.

## Integration plan with OpsDeck

Cloudline returns a stable JSON response with resources, findings, severity counts, category counts, score, grade, and remediation. That response can later be ingested by OpsDeck as a run result.

## Roadmap

- Direct AWS inventory collector
- Direct Azure inventory collector
- Direct GCP inventory collector
- Drift comparison between snapshots
- Cloud account baselines
- Pull request comments for IaC changes
- Object storage for raw inventories and reports
- AI-assisted risk summaries with safe redaction
- Report export through the reporting module

## Security notes

Cloudline should be used only for cloud accounts and inventories you are authorized to assess. Do not upload sensitive production exports to untrusted deployments. If AI features are added later, sensitive identifiers and secrets should be redacted before any provider call.
