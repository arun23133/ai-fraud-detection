# AI Fraud Detection Engine

A fintech fraud detection engine in **pure Python (stdlib only, zero dependencies)** that scores
every transaction in real time with a **deterministic rules engine** plus **statistical anomaly
detection**, and explains every point of the risk score. Flagged transactions become **alert
cases** for analyst review; blocklists/allowlists, analytics, a REST API, a web demo UI and a
CLI are built in.

> Demo data in this repo is fictional and labelled as such. This is an educational/reference
> implementation of fraud-scoring patterns, not a certified payments risk product.

## The problem

Card and UPI fraud is a race: a stolen credential is tested with small transactions, then drained
in minutes — often from a new device, a new country, at 3 a.m., into gift cards or crypto.
Black-box ML scores catch some of this but are hard to explain to regulators, analysts and
customers ("why was my payment blocked?"). Production risk engines therefore combine:

1. **Rules** for known attack patterns (velocity, impossible travel, blocklists) — fast,
   deterministic, auditable.
2. **Behavioural statistics** per account (is this amount normal *for this customer*?) — catches
   novel attacks without labelled training data.
3. **Explainable decisions** — every score decomposes into named reasons an analyst can act on.
4. **Case management** — flagged transactions need a workflow, not just a log line.

That is exactly what this engine implements, in a small, readable, fully tested codebase.

## Features

| Area | What is implemented |
|---|---|
| Ingestion | Single + batch transaction assessment with strict validation (amount, geo ranges, ISO-8601 timestamps) |
| Rules engine | 11 rules: blocklist, velocity count, velocity amount, large amount, impossible travel (haversine speed), new device, shared device across accounts, high-risk merchant category, unusual hour, round amount, new country |
| Anomaly scoring | Per-account mean/std/z-score amount anomaly with ratio-to-mean, graded points, "insufficient history" handling |
| Risk scoring | Explainable 0–100 score, configurable review/block thresholds, reasons sorted by impact with human-readable detail |
| Lists | Blocklist/allowlist by account, device, IP or merchant; allowlist caps score but never overrides a blocklist hit |
| Case management | Auto-created alert cases for review/block, status workflow (open → investigating → resolved/dismissed), assignee + analyst notes |
| Analytics | Decision mix, flag/block rates, average risk, flagged amount, top rules, top accounts, cases by status |
| API | REST JSON API on stdlib `http.server` (threaded), typed errors, body-size limit, structured logging |
| Web demo UI | Dashboard: stats, live transaction assessment form, case queue with actions, analytics |
| CLI | `demo`, `serve`, `assess`, `analytics`, `cases`, `account` |
| Persistence | Thread-safe JSON store with atomic replace; in-memory mode for tests |

## How scoring works

Each rule that fires adds points with an explanation; the anomaly module adds graded points by
z-score (≥1.5σ → 8, ≥2σ → 15, ≥3σ → 25, ≥5σ → 35). The total is capped at 100 and mapped to a
decision: **allow** (< 40), **review** (40–74), **block** (≥ 75) by default — both thresholds
are configurable. Example explanation for one blocked transaction:

```json
{"risk_score": 85, "decision": "block", "reasons": [
  {"rule": "amount_anomaly", "points": 35, "detail": "amount is 148.0x the account mean (608), z-score ..."},
  {"rule": "large_amount", "points": 20, "detail": "amount 90,000 >= 50,000"},
  {"rule": "high_risk_category", "points": 15, "detail": "merchant category crypto is high-risk"},
  {"rule": "unusual_hour", "points": 10, "detail": "large transaction at 02:00"},
  {"rule": "round_amount", "points": 5, "detail": "suspiciously round amount"}]}
```

## Architecture

```
fraud_engine/
  models.py     Transaction, AlertCase dataclasses
  rules.py      11 pure-function rules + haversine geo maths
  anomaly.py    per-account statistical anomaly scoring + profile
  service.py    FraudService — ingestion, scoring, cases, lists, analytics
  store.py      thread-safe atomic JSON persistence
  server.py     REST API + static web UI (stdlib http.server)
  cli.py        argparse CLI
  demo_data.py  labelled fictional seed: normal history + 4 attack patterns
  web/index.html vanilla-JS demo dashboard (no build step)
tests/          50 unittest tests (rules, anomaly, cases, lists, API, persistence)
examples/       runnable demo + sample transactions
```

Rules are pure functions of `(transaction, account_history, lists)`, so each is unit-tested in
isolation and new rules drop in without touching the service. Errors are typed
(`ValidationError` 422, `NotFoundError` 404, `ConflictError` 409).

## Quickstart

Requires Python 3.10+. No dependencies to install.

```bash
git clone https://github.com/arun23133/ai-fraud-detection.git && cd ai-fraud-detection

# 1) Seed labelled demo data: normal history + anomaly / impossible-travel /
#    velocity / blocklist attacks, then print flagged txns + analytics
python -m fraud_engine --data /tmp/fraud-demo.json demo

# 2) Run the API + web demo UI
python -m fraud_engine --data /tmp/fraud-demo.json serve --seed-demo --port 8766
# open http://127.0.0.1:8766

# 3) Assess one transaction from the CLI
python -m fraud_engine --data /tmp/fraud-demo.json assess '{"account_id":"demo-acct-1001","amount":75000,"merchant_category":"crypto"}'

# 4) Run the tests
python -m unittest discover -s tests -v
```

Real output from step 1:

```
Flagged demo transactions:
  score= 85 decision=block  reasons=amount_anomaly, large_amount, high_risk_category, unusual_hour, round_amount
  score=100 decision=block  reasons=impossible_travel, velocity_amount, new_country, new_device, high_risk_category, unusual_hour
  score= 45 decision=review reasons=velocity_count, high_risk_category
  score=100 decision=block  reasons=blocklist, new_device

Analytics: {"transactions": 17, "decisions": {"allow": 13, "block": 3, "review": 1},
  "flag_rate": 0.2353, "block_rate": 0.1765, "avg_risk_score": 23.82, ...}
Open cases: 4
```

## API reference

| Method | Path | Description |
|---|---|---|
| GET | `/health`, `/api/analytics` | Analytics summary |
| POST | `/api/transactions` | Assess + record one transaction |
| POST | `/api/transactions/batch` | Assess a JSON array of transactions |
| GET | `/api/transactions` | Recent transactions |
| GET | `/api/cases?status=open` | Alert cases, highest risk first |
| GET | `/api/cases/{id}` | One case |
| POST | `/api/cases/{id}/update` | Status / assignee / note |
| GET/POST/DELETE | `/api/lists` | Blocklist & allowlist management |
| GET | `/api/accounts/{id}` | Account profile + its cases |

```bash
curl -s -X POST localhost:8766/api/transactions -H 'Content-Type: application/json' \
  -d '{"account_id":"acct-1","amount":90000,"merchant_category":"crypto","device_id":"dev-x","country":"GB"}'
```

## Configuration

| Env var | Default | Purpose |
|---|---|---|
| `FRAUD_HOST` / `FRAUD_PORT` | `127.0.0.1` / `8766` | API bind address |
| `FRAUD_DATA` | `data/fraud.json` | JSON persistence file |
| `FRAUD_REVIEW_THRESHOLD` | `40` | Score at/above which a transaction goes to review |
| `FRAUD_BLOCK_THRESHOLD` | `75` | Score at/above which a transaction is blocked |

Docker (local demo only — see Limitations): `docker build -t fraud-engine . && docker run -p 127.0.0.1:8766:8766 fraud-engine`

## Limitations (honest)

- **No authentication, TLS or rate limiting.** The API can read cases
  and change blocklists; bind it to localhost (the default) and never
  publish it on an untrusted network. The Docker image binds
  `0.0.0.0` inside the container, so publish it as
  `-p 127.0.0.1:8766:8766` as above.
- Rules + statistics, not a trained ML model: no labelled-data
  precision/recall is claimed. Thresholds and rule weights are
  starting points to tune per portfolio.
- Timestamps without a timezone offset are interpreted as UTC.
- JSON-file persistence suits demo/single-instance use, not
  multi-writer production traffic.

## Roadmap

- [ ] Labelled-feedback loop: analyst decisions tune rule weights (precision/recall per rule)
- [ ] Gradient-boosted model behind the same explainability interface (SHAP-style reasons)
- [ ] Streaming ingestion (Kafka-style consumer) and Redis-backed velocity counters
- [ ] Device fingerprinting + IP reputation enrichment
- [ ] Per-merchant and per-segment baselines, not just per-account
- [ ] Case SLA timers, assignment queues and escalation

## Author

Built by **Arun Patil** — Web3/blockchain & fintech. MIT licensed; see `LICENSE` and `CONTRIBUTING.md`.
