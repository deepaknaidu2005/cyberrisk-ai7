"""REST API endpoints for CyberRisk AI."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from flask import Blueprint, current_app, jsonify, request, send_file, session

from backend.auth import authenticate_user, login_required
from backend.config import Config
from backend.logger import get_logger
from backend.ml.train_pipeline import train_and_evaluate
from backend.monitoring.demo_simulator import seed_demo_scenario
from backend.monitoring.interfaces import list_network_interfaces
from backend.reports.report_generator import generate_security_report

logger = get_logger("api.routes")
api_bp = Blueprint("api", __name__, url_prefix="/api")


def _parse_source_filter(raw: str | None) -> str | None:
    if not raw or raw.lower() == "all":
        return None
    if raw.lower() in ("live", "demo"):
        return raw.lower()
    return None


def _services() -> tuple[Any, Any, Any]:
    return (
        current_app.extensions["db"],
        current_app.extensions["predictor"],
        current_app.extensions["capture"],
    )


# ── Authentication ───────────────────────────────────────────────────────────
@api_bp.post("/auth/login")
def api_login():
    db, _, _ = _services()
    data = request.get_json(silent=True) or {}
    username = str(data.get("username", "")).strip()
    password = str(data.get("password", ""))
    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    user = authenticate_user(db, username, password)
    if not user:
        logger.warning("Failed login attempt for username='%s'", username)
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["full_name"] = user["full_name"]
    session["role"] = user["role"]
    logger.info("User '%s' signed in", user["username"])
    return jsonify({"authenticated": True, "user": user})


@api_bp.post("/auth/logout")
def api_logout():
    username = session.get("username", "unknown")
    session.clear()
    logger.info("User '%s' signed out", username)
    return jsonify({"authenticated": False})


@api_bp.get("/auth/me")
def api_me():
    if "user_id" not in session:
        return jsonify({"authenticated": False, "user": None}), 401
    return jsonify({
        "authenticated": True,
        "user": {
            "id": session["user_id"],
            "username": session["username"],
            "full_name": session["full_name"],
            "role": session["role"],
        },
    })


# ── Dashboard Summary ────────────────────────────────────────────────────────
@api_bp.get("/dashboard/summary")
@login_required
def api_dashboard_summary():
    db, predictor, capture = _services()
    source = _parse_source_filter(request.args.get("source"))
    summary = db.get_dashboard_summary(source)
    summary["model_status"] = predictor.get_status()
    summary["capture_status"] = {
        "running": capture.get_status()["running"],
        "interface_display": capture.get_status()["interface_display"],
        "packets_captured": capture.get_status()["packets_captured"],
        "flows_analyzed": capture.get_status()["flows_analyzed"],
    }
    return jsonify(summary)


# ── Live Monitoring ──────────────────────────────────────────────────────────
@api_bp.get("/monitoring/interfaces")
@login_required
def api_monitoring_interfaces():
    return jsonify(list_network_interfaces())


@api_bp.get("/monitoring/status")
@login_required
def api_monitoring_status():
    db, predictor, capture = _services()
    status = capture.get_status()
    status["sessions"] = db.list_sessions(limit=15)
    status["model_status"] = predictor.get_status()
    return jsonify(status)


@api_bp.post("/monitoring/start")
@login_required
def api_monitoring_start():
    _, _, capture = _services()
    data = request.get_json(silent=True) or {}
    interface_id = str(data.get("interface_id", "")).strip()
    interface_display = data.get("interface_display")
    if not interface_id:
        return jsonify({"error": "Please select a network interface first."}), 400
    if not data.get("authorized", False):
        return jsonify({"error": "Please confirm you are authorized to monitor this local interface."}), 400

    result = capture.start(interface_id=interface_id, interface_display=interface_display)
    if not result.get("started"):
        return jsonify(result), 400
    return jsonify(result)


@api_bp.post("/monitoring/stop")
@login_required
def api_monitoring_stop():
    _, _, capture = _services()
    result = capture.stop()
    if not result.get("stopped"):
        return jsonify(result), 400
    return jsonify(result)


# ── Threats & Detections ─────────────────────────────────────────────────────
@api_bp.get("/threats")
@login_required
def api_threats_list():
    db, _, _ = _services()
    source = _parse_source_filter(request.args.get("source"))
    limit = min(250, max(1, request.args.get("limit", default=80, type=int)))
    offset = max(0, request.args.get("offset", default=0, type=int))
    data = db.list_detections(
        data_source=source,
        risk_level=request.args.get("risk_level"),
        status_label=request.args.get("status_label"),
        category=request.args.get("category"),
        investigation_status=request.args.get("investigation_status"),
        search=request.args.get("search"),
        limit=limit,
        offset=offset,
    )
    return jsonify(data)


@api_bp.get("/threats/<int:detection_id>")
@login_required
def api_threat_detail(detection_id: int):
    db, _, _ = _services()
    detail = db.get_detection_detail(detection_id)
    if not detail:
        return jsonify({"error": "Detection record not found."}), 404
    return jsonify(detail)


@api_bp.patch("/threats/<int:detection_id>/status")
@login_required
def api_threat_update_status(detection_id: int):
    db, _, _ = _services()
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("investigation_status", "")).strip()
    if new_status not in Config.INVESTIGATION_STATUSES:
        return jsonify({"error": f"Invalid status. Allowed: {Config.INVESTIGATION_STATUSES}"}), 400
    ok = db.update_detection_status(detection_id, new_status)
    if not ok:
        return jsonify({"error": "Detection record not found."}), 404
    return jsonify({"updated": True, "detection_id": detection_id, "investigation_status": new_status})


# ── Traffic Analysis ─────────────────────────────────────────────────────────
@api_bp.get("/traffic/analysis")
@login_required
def api_traffic_analysis():
    db, _, _ = _services()
    source = _parse_source_filter(request.args.get("source"))
    return jsonify(db.get_traffic_analytics(source))


# ── ML Model Performance & Prediction ────────────────────────────────────────
@api_bp.get("/models/performance")
@login_required
def api_models_performance():
    db, predictor, _ = _services()
    cicids_csvs = sorted(p.name for p in Config.CICIDS_DIR.glob("*.csv"))
    return jsonify({
        "status": predictor.get_status(),
        "offline_evaluation": predictor.get_metrics(),
        "live_monitoring_results": db.get_live_inference_stats("live"),
        "demo_inference_results": db.get_live_inference_stats("demo"),
        "cicids_csv_files": cicids_csvs,
    })


@api_bp.post("/models/predict")
@login_required
def api_models_predict():
    _, predictor, _ = _services()
    data = request.get_json(silent=True) or {}
    features = data.get("features")
    if not isinstance(features, dict) or not features:
        return jsonify({"error": "Provide a non-empty 'features' JSON object."}), 400
    result = predictor.predict_flow(features)
    return jsonify(result)


@api_bp.post("/models/retrain")
@login_required
def api_models_retrain():
    _, predictor, _ = _services()
    data = request.get_json(silent=True) or {}
    mode = str(data.get("mode", "real")).lower()
    feature_set = str(data.get("feature_set", "live_compatible"))
    if feature_set not in ("live_compatible", "all"):
        return jsonify({"error": "Invalid feature_set. Use 'live_compatible' or 'all'."}), 400

    try:
        metrics = train_and_evaluate(
            demo_synthetic=(mode == "synthetic_demo"),
            feature_set=feature_set,
        )
        predictor.reload()
        return jsonify({"retrained": True, "metrics": metrics, "status": predictor.get_status()})
    except FileNotFoundError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:  # noqa: BLE001
        logger.exception("Model retraining failed")
        return jsonify({"error": f"Retraining failed: {exc}"}), 500


# ── Security Alerts ──────────────────────────────────────────────────────────
@api_bp.get("/alerts")
@login_required
def api_alerts_list():
    db, _, _ = _services()
    source = _parse_source_filter(request.args.get("source"))
    limit = min(250, max(1, request.args.get("limit", default=120, type=int)))
    data = db.list_alerts(
        data_source=source,
        risk_level=request.args.get("risk_level"),
        status=request.args.get("status"),
        search=request.args.get("search"),
        limit=limit,
    )
    return jsonify(data)


@api_bp.patch("/alerts/<int:alert_id>")
@login_required
def api_alert_update(alert_id: int):
    db, _, _ = _services()
    data = request.get_json(silent=True) or {}
    new_status = str(data.get("investigation_status", "")).strip()
    if new_status not in Config.INVESTIGATION_STATUSES:
        return jsonify({"error": f"Invalid status. Allowed: {Config.INVESTIGATION_STATUSES}"}), 400
    notes = data.get("analyst_notes")
    if notes is not None:
        notes = str(notes)[:1500]
    updated = db.update_alert(
        alert_id=alert_id,
        investigation_status=new_status,
        analyst_notes=notes,
        reviewed_by=session.get("username", "admin"),
    )
    if not updated:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"updated": True, "alert": updated})


# ── Reports ──────────────────────────────────────────────────────────────────
@api_bp.get("/reports")
@login_required
def api_reports_list():
    db, _, _ = _services()
    return jsonify({"items": db.list_reports()})


@api_bp.post("/reports/generate")
@login_required
def api_reports_generate():
    db, predictor, _ = _services()
    data = request.get_json(silent=True) or {}
    fmt = str(data.get("format", "html")).lower()
    source = str(data.get("source", "all")).lower()
    title = str(data.get("title", "")).strip()[:140] or None
    try:
        record = generate_security_report(
            db=db,
            predictor=predictor,
            fmt=fmt,
            data_source=source,
            title=title,
            generated_by=session.get("username", "admin"),
        )
        return jsonify({"generated": True, "report": record})
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400
    except Exception as exc:  # noqa: BLE001
        logger.exception("Report generation failed")
        return jsonify({"error": f"Report generation failed: {exc}"}), 500


@api_bp.get("/reports/<report_uid>/download")
@login_required
def api_reports_download(report_uid: str):
    db, _, _ = _services()
    rec = db.get_report(report_uid)
    if not rec:
        return jsonify({"error": "Report not found."}), 404
    path = Path(rec["file_path"]).resolve()
    if Config.REPORTS_DIR.resolve() not in path.parents or not path.exists():
        return jsonify({"error": "Report file is no longer available on disk."}), 404
    return send_file(path, as_attachment=True, download_name=path.name)


# ── Demo Mode Controls ───────────────────────────────────────────────────────
@api_bp.post("/demo/seed")
@login_required
def api_demo_seed():
    db, predictor, _ = _services()
    data = request.get_json(silent=True) or {}
    count = int(data.get("count", 85))
    result = seed_demo_scenario(db, predictor, count=count)
    return jsonify({"seeded": True, **result})


@api_bp.delete("/demo/clear")
@login_required
def api_demo_clear():
    db, _, _ = _services()
    deleted = db.clear_demo_data()
    logger.info("Cleared DEMO DATA: %s", deleted)
    return jsonify({"cleared": True, **deleted})
