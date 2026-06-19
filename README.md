# Cloudline

**Lightweight cloud posture review for AWS, Azure, and GCP inventory snapshots.**

Cloudline reads an exported cloud inventory (JSON or YAML) and tells you where your posture is weak —
public exposure, risky IAM, public storage and databases, weak encryption, missing logging, missing
backups, and missing operational guardrails — with severity, remediation, safer configuration examples,
and a transparent risk score. No cloud credentials required.

![Cloudline dashboard](docs/images/cloudline-dashboard.png)

It is built for DevOps, Platform Engineering, SRE, Cloud Security, AppSec, and DevSecOps teams who want a
fast, developer-friendly second opinion on cloud configuration **before** drift turns into an incident —
without standing up a heavy CSPM platform.

Cloudline is the eighth module in a larger DevOps/DevSecOps platform ecosystem alongside OpsDeck Core,
Podscope, Dockyard, Gatehouse, Stacklint, Tracepack, and Signalbook. It runs standalone today and is
designed to plug back into OpsDeck as the cloud posture lens.

---

## Why it exists

Most teams already export cloud inventory from Terraform state, `aws`/`az`/`gcloud` CLIs, Steampipe,
Prowler, ScoutSuite, or CloudQuery. Cloudline turns those snapshots into a clear, prioritized posture
review in seconds — readable by engineers, not just security specialists. It deliberately stays small:
inventory in, findings out.

## What it detects

| Category | Examples |
|---|---|
| **Network Exposure** | `0.0.0.0/0` ingress, sensitive ports (22, 3389, 5432, 3306, 6379, 9200, 27017, 1433, 1521), public IPs, internet-facing load balancers, default networks |
| **IAM & Permissions** | wildcard actions/resources, `AdministratorAccess`, broad assume-role, Azure Owner/Contributor at broad scope, GCP primitive roles, `allUsers` bindings |
| **Storage Exposure** | public S3 / blob / GCS, missing block-public-access, missing uniform bucket access |
| **Database Exposure** | public RDS / Azure SQL / Cloud SQL, missing deletion protection |
| **Compute** | IMDSv1 allowed, public instances |
| **Encryption** | missing encryption at rest across storage, disks, and databases |
| **Logging & Monitoring** | CloudTrail disabled, missing diagnostics, missing access/audit logs |
| **Backup & Recovery** | no backup retention, no versioning, no soft delete |
| **Secrets** | secret-like values embedded in inventory metadata |
| **Tags & Ownership** | missing owner / team / environment tags |
| **Maintainability** | production resources without guardrails, missing region/account metadata |

Over 40 rules ship today across AWS, Azure, GCP, and a provider-agnostic generic mode.

## Architecture

![Cloudline architecture](docs/images/cloudline-architecture.svg)

![Cloudline workflow](docs/images/cloudline-flow.svg)

Cloudline never connects to a cloud account. It analyzes inventory snapshots you supply, which keeps it
safe to run anywhere and easy to drop into CI.

## Repository structure

```text
cloudline
├── apps/api                     # FastAPI backend
│   ├── app/main.py              # app + CORS
│   ├── app/api/routes.py        # HTTP endpoints
│   ├── app/schemas.py           # typed request/response/finding models
│   ├── app/services/parser.py   # parse, provider detection, normalization
│   ├── app/services/rules/      # modular rule engine (aws, azure, gcp, generic, common)
│   ├── app/services/scoring.py  # transparent scoring model
│   ├── app/services/analyzer.py # orchestration
│   ├── app/services/ai/         # optional AI abstraction (off by default)
│   ├── app/data/examples/       # demo inventory snapshots
│   └── tests/                   # pytest: api, parser, scoring, per-provider rules
├── apps/web                     # Next.js dashboard
│   ├── app/page.tsx             # analyze experience
│   ├── components/              # dashboard, findings, exposure, assistant
│   └── e2e/                     # Playwright end-to-end tests
├── docs/images/                 # screenshot + SVG diagrams
└── docker-compose.yml
```

## Quick start with Docker Compose

```bash
docker compose up --build
```

- Web UI: http://localhost:3000
- API: http://localhost:8000
- API docs (Swagger): http://localhost:8000/docs

## Backend manual setup

```bash
cd apps/api
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn app.main:app --reload --port 8000
```

## Frontend manual setup

```bash
cd apps/web
npm install
npm run dev                        # http://localhost:3000
```

## API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | Liveness check |
| GET | `/ready` | Readiness check |
| GET | `/api/rules` | List posture rules |
| GET | `/api/examples` | List demo inventories |
| POST | `/api/analyze` | Analyze an inventory snapshot |
| POST | `/api/ai/summarize` | Posture narrative (optional AI layer) |
| POST | `/api/ai/remediate` | Remediation notes / ticket / PR text |

### `POST /api/analyze`

Request fields: `content` (required), `input_type` (`auto` \| `json` \| `yaml`),
`provider` (`auto` \| `aws` \| `azure` \| `gcp` \| `generic`), `account_label`, `environment`,
`strict_mode`, `enabled_categories`.

Returns: `score`, `grade`, `summary`, `provider_detected`, `resources`, `exposed_resources`,
`findings`, `severity_counts`, `category_counts`, `score_card`, `recommended_next_steps`.

### Example

```bash
curl -X POST http://localhost:8000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "provider": "auto",
    "content": "{\"provider\":\"aws\",\"resources\":[{\"type\":\"aws_s3_bucket\",\"name\":\"demo\",\"public_access\":true,\"encrypted\":false}]}"
  }'
```

## Inventory format

Cloudline accepts a list of resources or an object with a `resources` array. Each resource is a flexible
object; common keys (`type`, `name`, `region`, `tags`, `public_access`, `encrypted`, `cidr_blocks`, …)
are understood, and the raw object is always available to the rules.

```yaml
provider: aws
account: "111122223333"
resources:
  - type: aws_security_group_rule
    name: ssh-from-anywhere
    from_port: 22
    to_port: 22
    cidr_blocks: ["0.0.0.0/0"]
  - type: aws_s3_bucket
    name: public-artifacts
    public_access: true
    encrypted: false
    tags: { owner: platform, environment: prod }
```

Ten ready-to-run samples live in [`apps/api/app/data/examples`](apps/api/app/data/examples) and are
available from the **Sample inventories** chips in the UI.

## Scoring model

Cloudline starts every inventory at **100** and subtracts a confidence-weighted penalty per finding:

| Severity | Base penalty |
|---|---:|
| critical | 22 |
| high | 14 |
| medium | 8 |
| low | 3 |
| info | 1 |

`penalty = base × confidence`. The score is clamped to `0–100` and mapped to a grade
(A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 55, else F). Every result includes a `score_card` with the line-by-line
explanation, resources analyzed, exposed resources, and checks run / passed / failed — so the number is
never a black box.

## AI features (optional)

The AI layer is **off by default** (`AI_PROVIDER=none`) and the deterministic analyzer is fully
functional without it. When disabled, `/api/ai/*` still works through a local, key-free narrator that
turns the structured result into readable summaries, remediation notes, tickets, and PR text.

The abstraction is provider-shaped (`openai` / `anthropic` / `local`) so a real model can be wired in
later via `AI_PROVIDER` and `AI_API_KEY`. Sensitive identifiers (account IDs, ARNs, IPs, emails,
subscription IDs) are redacted before any text leaves the service. No API keys are stored in this repo.

## Testing

Backend:

```bash
cd apps/api
pip install -r requirements-dev.txt
pytest
```

Frontend:

```bash
cd apps/web
npm run lint
npm run typecheck
npm run build
```

End-to-end (Playwright):

```bash
cd apps/web
npm run e2e:install     # one-time browser download
npm run e2e             # boots API + web and runs the flows
```

E2E covers: load risky AWS sample → run → score and findings appear → remediation visible → hardened
sample yields fewer findings → Azure provider detection → GCP findings → assistant narrative.

## Integration with OpsDeck

Cloudline returns a stable, versioned JSON contract (`schema_version`) covering the run, the normalized
resource inventory, and the finding schema. OpsDeck can ingest an analysis result directly as a run
record. The shape is intentionally flat and stable so connectors stay simple.

## Roadmap

- Direct AWS / Azure / GCP inventory collectors (read-only)
- Posture drift comparison between snapshots and team baselines
- GitHub PR comments for cloud inventory changes (review gate)
- Blast-radius and internet-exposure path mapping
- Connectors for Security Hub, Defender for Cloud, Security Command Center, Steampipe, Prowler, CloudQuery
- Executive cloud risk reports and remediation ticket export
- Optional authenticated AI summaries with redaction

## Security notes

Only analyze inventories you are authorized to assess. Cloudline never needs cloud credentials. Demo
files use clearly fake account IDs and documentation-only reserved IP ranges (`203.0.113.0/24`,
RFC 1918). If you enable the AI layer, identifiers are redacted before any external call — review the
redaction list for your own sensitive fields first.

## Contributing

1. Add or adjust a rule in `apps/api/app/services/rules/<provider>.py` using the `@rule(...)` decorator.
2. Add a focused test in `apps/api/tests/test_rules_<provider>.py`.
3. Run `pytest` and `npm run build`. Keep findings actionable: every rule ships impact, remediation, and a
   safer example.

## License

Released under the MIT License.
