"""Centralized configuration for CyberRisk AI."""
from __future__ import annotations

import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
CICIDS_DIR = DATA_DIR / "cicids2017"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = DATA_DIR / "reports"
LOGS_DIR = BASE_DIR / "logs"
DB_PATH = Path(os.environ.get("CYBERRISK_DB_PATH", str(DATA_DIR / "cyberrisk.db")))

FRONTEND_DIR = BASE_DIR / "frontend"
TEMPLATES_DIR = FRONTEND_DIR / "templates"
STATIC_DIR = FRONTEND_DIR / "static"

for _directory in (DATA_DIR, CICIDS_DIR, MODELS_DIR, REPORTS_DIR, LOGS_DIR):
    _directory.mkdir(parents=True, exist_ok=True)


def _load_or_create_secret_key() -> str:
    env_key = os.environ.get("CYBERRISK_SECRET_KEY")
    if env_key:
        return env_key
    key_file = DATA_DIR / ".secret_key"
    if key_file.exists():
        stored = key_file.read_text(encoding="utf-8").strip()
        if stored:
            return stored
    generated = secrets.token_hex(32)
    key_file.write_text(generated, encoding="utf-8")
    return generated


class Config:
    APP_NAME = "CyberRisk AI"
    APP_TAGLINE = "Predictive Cybersecurity Risk Assessment & Threat Classification"
    VERSION = "1.0.0"

    SECRET_KEY = _load_or_create_secret_key()
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = os.environ.get("CYBERRISK_SECURE_COOKIES", "false").lower() == "true"

    HOST = os.environ.get("CYBERRISK_HOST", "127.0.0.1")
    PORT = int(os.environ.get("CYBERRISK_PORT", "5000"))
    DEBUG = os.environ.get("CYBERRISK_DEBUG", "false").lower() == "true"

    DEFAULT_ADMIN_USER = os.environ.get("CYBERRISK_ADMIN_USER", "admin")
    DEFAULT_ADMIN_PASSWORD = os.environ.get("CYBERRISK_ADMIN_PASSWORD", "CyberRisk@2025")

    DB_PATH = DB_PATH
    CICIDS_DIR = CICIDS_DIR
    MODELS_DIR = MODELS_DIR
    REPORTS_DIR = REPORTS_DIR
    LOGS_DIR = LOGS_DIR

    # Live capture limits (authorized local host monitoring)
    FLOW_IDLE_TIMEOUT_SEC = float(os.environ.get("CYBERRISK_FLOW_IDLE_TIMEOUT", "5.0"))
    FLOW_ACTIVE_TIMEOUT_SEC = float(os.environ.get("CYBERRISK_FLOW_ACTIVE_TIMEOUT", "15.0"))
    CAPTURE_MAX_ACTIVE_FLOWS = int(os.environ.get("CYBERRISK_MAX_ACTIVE_FLOWS", "5000"))

    # ML model filenames
    RF_MODEL_PATH = MODELS_DIR / "random_forest.joblib"
    XGB_MODEL_PATH = MODELS_DIR / "xgboost_model.joblib"
    ISO_MODEL_PATH = MODELS_DIR / "isolation_forest.joblib"
    PREPROCESSOR_PATH = MODELS_DIR / "preprocessor.joblib"
    LABEL_ENCODER_PATH = MODELS_DIR / "label_encoder.joblib"
    FEATURE_SCHEMA_PATH = MODELS_DIR / "feature_schema.json"
    METRICS_PATH = MODELS_DIR / "evaluation_metrics.json"

    # Risk level definitions
    RISK_LEVELS = ("Normal", "Low Risk", "Medium Risk", "High Risk", "Critical")
    INVESTIGATION_STATUSES = ("Open", "Under Review", "Confirmed", "False Positive", "Resolved")
