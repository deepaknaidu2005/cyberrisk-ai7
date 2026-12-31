# CyberRisk AI

**Cybersecurity Risk Assessment, Threat Classification, and Anomaly Detection Platform**

CyberRisk AI is a modular full-stack security operations prototype built with Flask, SQLite, Scikit-learn, XGBoost, Scapy, and Chart.js.

> **Terminology & Scope Notice:** CyberRisk AI does **not** claim to predict future cyberattacks with certainty. It performs **threat classification** (Random Forest & XGBoost on known flow profiles), **anomaly detection** (Isolation Forest fit on baseline normal traffic), **risk assessment**, and **suspicious activity monitoring**. Live network monitoring is strictly limited to authorized traffic visible to your own computer's selected network interface.

---

## Architecture

```
cyberrisk-ai/
├── run.py                          # Application entry point
├── requirements.txt                # Python dependencies
├── data/
│   ├── cicids2017/                 # Drop official CICIDS2017 CSV files here
│   ├── reports/                    # Generated HTML/CSV/JSON reports
│   └── cyberrisk.db                # SQLite database (auto-initialized)
├── models/                         # Joblib artifacts, schema & metrics JSON
├── logs/                           # Rotating operational logs
├── backend/
│   ├── config.py                   # Centralized settings & thresholds
│   ├── logger.py                   # Structured rotating logger
│   ├── auth.py                     # Session auth & PBKDF2 password hashing
│   ├── database.py                 # Thread-safe SQLite layer (WAL mode)
│   ├── risk_engine.py              # Risk level & posture scoring engine
│   ├── ml/
│   │   ├── feature_mapping.py      # CICIDS2017 canonical schema & strict validator
│   │   ├── train_pipeline.py       # Full training/evaluation pipeline
│   │   └── predictor.py            # Runtime inference with mismatch guard
│   ├── monitoring/
│   │   ├── interfaces.py           # Local interface enumeration (Scapy/psutil)
│   │   ├── flow_aggregator.py      # Bidirectional 5-tuple flow tracker
│   │   ├── capture_manager.py      # Thread-safe authorized live capture
│   │   └── demo_simulator.py       # Clearly tagged DEMO DATA generator
│   ├── reports/
│   │   └── report_generator.py     # HTML/CSV/JSON exporter from SQLite
│   └── api/
│       ├── app.py                  # Flask app factory & page routes
│       └── routes.py               # REST API endpoints
└── frontend/
    ├── templates/                  # Login + 7 SOC console pages
    └── static/                     # Enterprise dark CSS, JS modules, local Chart.js
```

---

## Quick Start

### 1. Create virtual environment & install dependencies

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### 2. Train ML models

**Option A — Official CICIDS2017 dataset (recommended):**
1. Download one or more CICIDS2017 CSV files (`MachineLearningCVE` / `GeneratedLabelledFlows`).
2. Place them inside `data/cicids2017/`.
3. Run:
   ```powershell
   python -m backend.ml.train_pipeline
   ```

To train on **all** raw numeric columns (which intentionally demonstrates the strict live-capture feature-mismatch guard):
```powershell
python -m backend.ml.train_pipeline --feature-set all
```

**Option B — Explicit synthetic validation profile (when CSVs are not yet downloaded):**
```powershell
python -m backend.ml.train_pipeline --demo-synthetic
```
Every artifact and dashboard view clearly labels this model as `SYNTHETIC DEMO — NOT REAL CICIDS2017`.

### 3. Run the application

```powershell
python run.py
```
Open `http://127.0.0.1:5000` in your browser.

Default local prototype credentials (override via `CYBERRISK_ADMIN_PASSWORD`):
- **Username:** `admin`
- **Password:** `CyberRisk@2025`

> **Windows Live Capture:** Ensure [Npcap](https://npcap.com/) is installed and launch the terminal as **Administrator** when using the Live Network Monitoring page to capture packets from your host interface.

---

## Key Engineering Safeguards

1. **Zero Data Leakage:** Stratified train/test split happens strictly *before* fitting `SimpleImputer` / `RobustScaler`. Isolation Forest is trained exclusively on `BENIGN` training flows.
2. **Strict Feature-Mapping & Validation Layer:** `backend/ml/feature_mapping.py` enforces exact canonical feature names, order, and finite numeric integrity. If a model expects features that live capture cannot supply, inference is **blocked** (`feature_mismatch`) and displayed honestly rather than silently imputing zeros.
3. **Live vs. DEMO DATA Separation:** Every database record carries `data_source` (`'live'` or `'demo'`). Top-bar filters let you view *All Sources*, *Live Only*, or *Demo Data Only*, and Demo Data can be cleared in one click.
4. **Offline vs. Live ML Separation:** The ML Models page keeps held-out dataset evaluation metrics strictly separate from live inference statistics (since live traffic has no ground-truth labels).
5. **Measured Anomaly Labeling:** Statistical anomalies flagged only by Isolation Forest are assigned `Low Risk` or `Medium Risk` as *"Anomalous Traffic (Unclassified)"* — never automatically labeled as confirmed cyberattacks.

---

## REST API Endpoints

- `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/dashboard/summary?source=all|live|demo`
- `GET /api/monitoring/interfaces`, `GET /api/monitoring/status`
- `POST /api/monitoring/start`, `POST /api/monitoring/stop`
- `GET /api/threats`, `GET /api/threats/<id>`, `PATCH /api/threats/<id>/status`
- `GET /api/traffic/analysis?source=all|live|demo`
- `GET /api/models/performance`, `POST /api/models/predict`, `POST /api/models/retrain`
- `GET /api/alerts`, `PATCH /api/alerts/<id>`
- `GET /api/reports`, `POST /api/reports/generate`, `GET /api/reports/<uid>/download`
- `POST /api/demo/seed`, `DELETE /api/demo/clear`
