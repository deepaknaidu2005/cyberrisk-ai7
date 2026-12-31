"""Runtime ML inference engine with strict feature-schema validation.

Loads Random Forest, XGBoost, Isolation Forest, preprocessing pipeline,
label encoder, and feature schema metadata persisted via Joblib.
"""
from __future__ import annotations

import json
import threading
from typing import Any

import joblib
import numpy as np

from backend.config import Config
from backend.logger import get_logger
from backend.ml.feature_mapping import (
    check_schema_compatibility,
    ordered_matrix,
    validate_features_for_inference,
)
from backend.risk_engine import assess_risk

logger = get_logger("ml.predictor")


class ModelPredictor:
    """Thread-safe wrapper around CyberRisk AI trained models."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.loaded = False
        self.load_error: str | None = None
        self.rf_model: Any = None
        self.xgb_model: Any = None
        self.iso_model: Any = None
        self.preprocessor: Any = None
        self.label_encoder: Any = None
        self.schema: dict[str, Any] = {}
        self.metrics: dict[str, Any] = {}
        self.expected_features: list[str] = []
        self.class_names: list[str] = []
        self.iso_bounds: dict[str, float] = {"p05": -0.15, "p99": 0.15}
        self.reload()

    def reload(self) -> bool:
        with self._lock:
            self.loaded = False
            self.load_error = None
            required = [
                Config.RF_MODEL_PATH,
                Config.XGB_MODEL_PATH,
                Config.ISO_MODEL_PATH,
                Config.PREPROCESSOR_PATH,
                Config.LABEL_ENCODER_PATH,
                Config.FEATURE_SCHEMA_PATH,
            ]
            missing = [p.name for p in required if not p.exists()]
            if missing:
                self.load_error = f"Model artifacts not found: {', '.join(missing)}. Run training pipeline first."
                logger.warning(self.load_error)
                return False

            try:
                self.rf_model = joblib.load(Config.RF_MODEL_PATH)
                self.xgb_model = joblib.load(Config.XGB_MODEL_PATH)
                self.iso_model = joblib.load(Config.ISO_MODEL_PATH)
                self.preprocessor = joblib.load(Config.PREPROCESSOR_PATH)
                self.label_encoder = joblib.load(Config.LABEL_ENCODER_PATH)
                self.schema = json.loads(Config.FEATURE_SCHEMA_PATH.read_text(encoding="utf-8"))
                self.expected_features = list(self.schema.get("feature_names", []))
                self.class_names = list(self.schema.get("class_names", []))
                self.iso_bounds = self.schema.get("iso_score_bounds", {"p05": -0.15, "p99": 0.15})

                if Config.METRICS_PATH.exists():
                    self.metrics = json.loads(Config.METRICS_PATH.read_text(encoding="utf-8"))
                else:
                    self.metrics = {}

                self.loaded = True
                logger.info(
                    "Loaded ML models (%s) with %d features and %d classes",
                    self.schema.get("data_origin", "unknown"),
                    len(self.expected_features),
                    len(self.class_names),
                )
                return True
            except Exception as exc:  # noqa: BLE001
                self.load_error = f"Failed to load ML artifacts: {exc}"
                logger.exception(self.load_error)
                return False

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            compat = (
                check_schema_compatibility(self.expected_features)
                if self.expected_features
                else {
                    "compatible": False,
                    "status": "models_missing",
                    "expected_count": 0,
                    "matched_count": 0,
                    "missing_features": [],
                    "summary": self.load_error or "Models not trained yet.",
                    "feature_matrix": [],
                }
            )
            return {
                "loaded": self.loaded,
                "error": self.load_error,
                "data_origin": self.schema.get("data_origin"),
                "data_origin_label": self.schema.get("data_origin_label"),
                "trained_at": self.schema.get("trained_at"),
                "feature_count": len(self.expected_features),
                "feature_set_mode": self.schema.get("feature_set_mode"),
                "classes": self.class_names,
                "models": {
                    "random_forest": "Ready" if self.loaded else "Unavailable",
                    "xgboost": "Ready" if self.loaded else "Unavailable",
                    "isolation_forest": "Ready" if self.loaded else "Unavailable",
                },
                "live_compatibility": compat,
            }

    def get_metrics(self) -> dict[str, Any] | None:
        with self._lock:
            if not self.metrics and Config.METRICS_PATH.exists():
                self.metrics = json.loads(Config.METRICS_PATH.read_text(encoding="utf-8"))
            return self.metrics or None

    def _normalize_anomaly_score(self, raw_score: float) -> float:
        lo = float(self.iso_bounds.get("p05", -0.15))
        hi = float(self.iso_bounds.get("p99", 0.15))
        if hi <= lo:
            return 50.0 if raw_score > 0 else 10.0
        scaled = (raw_score - lo) / (hi - lo) * 100.0
        return round(float(max(0.0, min(100.0, scaled))), 1)

    def predict_flow(self, feature_dict: dict[str, Any]) -> dict[str, Any]:
        """Validate features and run RF, XGBoost, and Isolation Forest inference."""
        with self._lock:
            if not self.loaded:
                risk = assess_risk("BENIGN", None, None, None, inference_status="models_unavailable")
                return {
                    "inference_status": "models_unavailable",
                    "mismatch_reason": self.load_error or "Models are not loaded.",
                    "status_label": risk.status_label,
                    "predicted_category": risk.category,
                    "rf_prediction": None,
                    "rf_confidence": None,
                    "xgb_prediction": None,
                    "xgb_confidence": None,
                    "models_agree": None,
                    "is_anomaly": None,
                    "anomaly_score": None,
                    "risk_level": risk.risk_level,
                    "risk_score": risk.risk_score,
                    "should_alert": False,
                    "description": self.load_error or risk.description,
                    "model_data_origin": None,
                }

            validation = validate_features_for_inference(feature_dict, self.expected_features)
            if not validation.compatible:
                risk = assess_risk("BENIGN", None, None, None, inference_status="feature_mismatch")
                return {
                    "inference_status": "feature_mismatch",
                    "mismatch_reason": validation.reason,
                    "missing_features": validation.missing_features,
                    "invalid_features": validation.invalid_features,
                    "status_label": risk.status_label,
                    "predicted_category": risk.category,
                    "rf_prediction": None,
                    "rf_confidence": None,
                    "xgb_prediction": None,
                    "xgb_confidence": None,
                    "models_agree": None,
                    "is_anomaly": None,
                    "anomaly_score": None,
                    "risk_level": risk.risk_level,
                    "risk_score": risk.risk_score,
                    "should_alert": False,
                    "description": f"{risk.description} Details: {validation.reason}",
                    "model_data_origin": self.schema.get("data_origin"),
                }

            X_raw = ordered_matrix(validation.ordered_values)
            X_scaled = self.preprocessor.transform(X_raw)

            # Random Forest
            rf_proba = self.rf_model.predict_proba(X_scaled)[0]
            rf_idx = int(np.argmax(rf_proba))
            rf_label = str(self.label_encoder.inverse_transform([rf_idx])[0])
            rf_conf = round(float(rf_proba[rf_idx]), 4)

            # XGBoost
            xgb_proba = self.xgb_model.predict_proba(X_scaled)[0]
            xgb_idx = int(np.argmax(xgb_proba))
            xgb_label = str(self.label_encoder.inverse_transform([xgb_idx])[0])
            xgb_conf = round(float(xgb_proba[xgb_idx]), 4)

            # Isolation Forest
            iso_pred = int(self.iso_model.predict(X_scaled)[0])
            is_anomaly = iso_pred == -1
            iso_raw = float(-self.iso_model.decision_function(X_scaled)[0])
            anom_score_norm = self._normalize_anomaly_score(iso_raw)

            # Ensemble consensus
            models_agree = rf_label == xgb_label
            if models_agree:
                final_label = rf_label
                final_conf = round((rf_conf + xgb_conf) / 2.0, 4)
            else:
                # Prefer the higher-confidence supervised prediction, flag disagreement
                if xgb_conf >= rf_conf:
                    final_label, final_conf = xgb_label, xgb_conf
                else:
                    final_label, final_conf = rf_label, rf_conf

            risk = assess_risk(
                predicted_label=final_label,
                model_confidence=final_conf,
                is_anomaly=is_anomaly,
                anomaly_score_norm=anom_score_norm,
                inference_status="completed",
                models_agree=models_agree,
            )

            return {
                "inference_status": "completed",
                "mismatch_reason": None,
                "status_label": risk.status_label,
                "predicted_category": risk.category,
                "rf_prediction": rf_label,
                "rf_confidence": rf_conf,
                "xgb_prediction": xgb_label,
                "xgb_confidence": xgb_conf,
                "models_agree": models_agree,
                "is_anomaly": is_anomaly,
                "anomaly_score": anom_score_norm,
                "risk_level": risk.risk_level,
                "risk_score": risk.risk_score,
                "should_alert": risk.should_alert,
                "description": risk.description,
                "model_data_origin": self.schema.get("data_origin"),
            }
