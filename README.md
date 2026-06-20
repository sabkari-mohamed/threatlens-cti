# ThreatLens

![Python](https://img.shields.io/badge/Python-3.8%2B-blue)
![scikit-learn](https://img.shields.io/badge/ML-scikit--learn-orange)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![STIX](https://img.shields.io/badge/export-STIX%202.1%20%7C%20MISP-9cf)
![Tests](https://img.shields.io/badge/tests-73%20passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-green)
![Author](https://img.shields.io/badge/author-Mohamed%20SABKARI-blue)

**ThreatLens** is a Cyber Threat Intelligence (CTI) **IOC enrichment and risk
scoring** platform. Feed it indicators of compromise (IPs, domains, URLs,
hashes, emails); it enriches them across **six** public threat-intel sources
**concurrently**, produces an **explainable** risk score, maps findings to
**MITRE ATT&CK**, and exports analyst- and machine-ready output: terminal,
JSON, an interactive HTML dashboard, SIEM-ready CSV, **STIX 2.1**, and **MISP**.
An optional **ML model** scores IOC risk from extracted features and explains
which signals drove each prediction.

> For authorized defensive / threat-intel / educational use only. See
> [DISCLAIMER.md](DISCLAIMER.md).

---

## Data sources

| Source | What it adds | Key |
|--------|--------------|-----|
| **VirusTotal v3** | Multi-engine verdicts, reputation, categories | required |
| **AbuseIPDB** | IP abuse confidence, reports, geo/ISP | required (IPs) |
| **AlienVault OTX** | Related pulses, malware families, adversaries | required |
| **abuse.ch ThreatFox** | Malware/threat attribution, C2 mapping | none |
| **abuse.ch URLhaus** | Malware-distribution URLs/hosts/payloads | none |
| **abuse.ch MalwareBazaar** | Malware-sample attribution by hash | none |
| **WHOIS / DNS** | Domain age, NRD flag, A/MX/NS, pivots | none |

Missing a key? That source **skips gracefully** with a yellow warning — the run
never crashes. Three of the sources need no key at all.

## Features

- **Six-source enrichment, run concurrently** — a thread pool fans out lookups
  with a live progress bar (`--workers`).
- **Explainable scoring** — every point added carries a human-readable reason
  (`reasons[]`); analysts can audit *why* an IOC scored the way it did.
- **ML risk model + explainability** — a scikit-learn classifier scores risk
  and reports the **top contributing features** per prediction. Training prints
  ROC-AUC, PR-AUC, 5-fold cross-validation, feature importances, and writes a
  JSON **model card**.
- **MITRE ATT&CK mapping** — enrichment signals → techniques (e.g. ThreatFox
  `botnet_cc` → **T1071**, URLhaus hit → **T1105**, phishing → **T1566**).
- **Interoperable exports** — **STIX 2.1** bundles (indicators + attack-patterns
  + relationships) and **MISP** events, plus JSON, SIEM-ready CSV, and an
  interactive dark HTML dashboard (donut chart, source coverage, live
  search/filter/sort).
- **Resilient HTTP layer** — retries with backoff on 429/5xx, per-host rate
  limiting, and an **SQLite response cache** so repeat runs are instant and
  don't burn API quota.
- **Analyst-friendly input** — auto-detects IOC types and **refangs** defanged
  input (`hxxp://evil[.]com` → `http://evil.com`), dedupes, file or inline list.
- **Tested** — 65 offline tests cover parsing, every enricher (mocked), scoring,
  ATT&CK, exporters, cache/HTTP client, and the ML scorer.

## Installation

```bash
git clone <repo-url> threatlens && cd threatlens
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
# or: pip install -e .   (installs a `threatlens` command)

cp config/config.example.ini config/config.ini       # then add your keys, or:
export VT_API_KEY=...  ABUSEIPDB_API_KEY=...  OTX_API_KEY=...
```

### Free API keys

- VirusTotal: https://www.virustotal.com/gui/my-apikey
- AbuseIPDB: https://www.abuseipdb.com/account/api
- AlienVault OTX: https://otx.alienvault.com/api
- abuse.ch (optional Auth-Key for higher limits): https://auth.abuse.ch/

## Usage

```bash
# Enrich a file of IOCs with every source, all report formats
python threatlens.py --input data/sample_iocs.txt

# Inline IOCs, HTML report only
python threatlens.py --input 8.8.8.8,example.com --report html

# 16 concurrent workers, export STIX + MISP only
python threatlens.py --input iocs.txt --workers 16 --report stix,misp

# Full run with the ML scorer and every report
python threatlens.py --input iocs.txt --ml --report all

# Train the ML model on bundled synthetic data, then exit
python threatlens.py --train

# Launch the web UI (http://127.0.0.1:5000)
python threatlens.py --serve
```

## Web app

A Flask UI wraps the same pipeline: paste or upload IOCs, pick sources, toggle
ML, and get an interactive dashboard with one-click downloads (JSON / CSV / HTML
/ STIX / MISP). There's also a JSON API.

```bash
python threatlens.py --serve --host 127.0.0.1 --port 5000
# or:  python -m web.app --port 8000
```

```bash
# JSON API
curl -s localhost:5000/api/scan -H 'Content-Type: application/json' \
  -d '{"iocs": ["8.8.8.8", "example.com"], "modules": ["virustotal","otx"], "ml": false}'
```

| Route | Method | Purpose |
|-------|--------|---------|
| `/` | GET | scan form |
| `/scan` | POST | run a scan, redirect to results |
| `/results/<id>` | GET | dashboard + download links |
| `/report/<id>/<file>` | GET | serve/download a report (`?dl=1`) |
| `/api/scan` | POST | JSON in/out |
| `/health` | GET | liveness probe |

> Bind to localhost for single-analyst use. The app only sends IOCs to *fixed*
> threat-intel endpoints (never arbitrary URLs); put it behind auth/TLS before
> exposing it. Path traversal on report downloads is blocked; uploads are capped.

### CLI flags

| Flag | Description | Default |
|------|-------------|---------|
| `--input` | IOC file path **or** comma-separated list (required unless `--train`) | — |
| `--modules` | `virustotal,abuseipdb,otx,threatfox,urlhaus,malwarebazaar,passive,all` | `all` |
| `--report` | `terminal,json,html,csv,stix,misp,all` | `all` |
| `--ml` | also run the ML scorer | off |
| `--workers` | concurrent enrichment workers | `8` |
| `--rate-interval` | min seconds between calls to the same host | `0` |
| `--cache-ttl` / `--no-cache` / `--clear-cache` | response-cache controls | 24h / on |
| `--min-export-score` | min score for an IOC to appear in STIX/MISP | `50` |
| `--output-dir` | report output directory | `./output` |
| `--config` | path to `config.ini` | `config/config.ini` |
| `--verbose` / `--quiet` | logging verbosity | info |
| `--train` | train the ML model and exit | — |

## Scoring model

Rule-based, capped at 100, with verdict bands:

| Score | Verdict |
|-------|---------|
| 0–24 | Clean |
| 25–49 | Low |
| 50–74 | Suspicious |
| 75–100 | Malicious |

Example weights: VT malicious ≥ 5 engines `+40`, AbuseIPDB confidence ≥ 75%
`+30`, ThreatFox hit `+40`, URLhaus hit `+40`, MalwareBazaar hit `+50`, OTX
pulses `+15`, newly registered domain `+15`. Every applied weight is recorded
in `reasons[]`.

## ML model

`ml/train.py` ships a **synthetic, clearly-labeled demo dataset generator** so
the pipeline runs offline with no external data:

```bash
python ml/train.py --samples 3000 --seed 42
```

It trains a **RandomForest** and a **LogisticRegression**, reports test
accuracy/precision/recall/F1, **ROC-AUC**, **PR-AUC**, and **5-fold CV F1**,
prints feature importances, saves the best model to `ml/model.pkl`, and writes
`ml/model_card.json`. At inference the scorer adds `ml_top_factors` — the
features that drove each prediction.

Typical run (synthetic data, ~18% class overlap injected so it isn't trivially
separable): **F1 ≈ 0.90, ROC-AUC ≈ 0.98, CV-F1 ≈ 0.91 ± 0.01**.

> The bundled dataset is **synthetic/demo** data for reproducibility — retrain
> on a real labeled corpus before operational use.

## Output

Reports land in `./output/`:

- `threatlens_report.json` — full structured run object
- `threatlens_report.csv` — flat, one row per IOC, SIEM/sheet import
- `threatlens_report.html` — interactive dark dashboard
- `threatlens_stix.json` — STIX 2.1 bundle (TIP import)
- `threatlens_misp.json` — MISP event (MISP import)

## Testing

```bash
pytest -q            # 65 tests, fully offline (enrichers are mocked)
make demo            # train + sample scan, end-to-end smoke test
```

## Docker

```bash
docker build -t threatlens .
docker run --rm -e VT_API_KEY=$VT_API_KEY \
  -v "$PWD/output:/app/output" threatlens --input 8.8.8.8 --report json
```

## Project layout

```
threatlens/
├── threatlens.py        # CLI entry point (concurrency, logging, caching, --serve)
├── modules/             # ioc_parser, http_client, cache, 6 enrichers,
│                        #   scorer, ml_scorer, attack_mapper, aggregator,
│                        #   reporter, exporter (STIX/MISP)
├── ml/                  # features.py, train.py, model.pkl, model_card.json
├── web/                 # Flask app (app.py, templates/, static/)
├── templates/           # report.html (interactive dark dashboard)
├── tests/               # 73 offline tests
├── config/  data/  output/
├── pyproject.toml  Dockerfile  Makefile  .github/workflows/ci.yml
```

## Related projects

ThreatLens pairs with **ReconKit** (recon/attack-surface mapping) and
**SentinelLab** (blue-team detection engineering) for an end-to-end
recon → detection → intel workflow.

## Author

**Mohamed SABKARI**

## License

MIT © Mohamed SABKARI. See [DISCLAIMER.md](DISCLAIMER.md) for authorized-use
terms and source credits (VirusTotal, AbuseIPDB, AlienVault OTX, abuse.ch
ThreatFox / URLhaus / MalwareBazaar, MITRE ATT&CK, STIX, MISP).
