"""Flask application factory and HTML page routing for CyberRisk AI."""
from __future__ import annotations

from flask import Flask, jsonify, redirect, render_template, session, url_for

from backend.api.routes import api_bp
from backend.auth import ensure_default_admin, login_required
from backend.config import STATIC_DIR, TEMPLATES_DIR, Config
from backend.database import Database
from backend.logger import get_logger
from backend.ml.predictor import ModelPredictor
from backend.monitoring.capture_manager import CaptureManager

logger = get_logger("app")


def create_app() -> Flask:
    app = Flask(
        __name__,
        template_folder=str(TEMPLATES_DIR),
        static_folder=str(STATIC_DIR),
        static_url_path="/static",
    )
    app.config.from_object(Config)

    db = Database()
    db.close_stale_sessions()
    ensure_default_admin(db)
    predictor = ModelPredictor()
    capture = CaptureManager(db, predictor)

    app.extensions["db"] = db
    app.extensions["predictor"] = predictor
    app.extensions["capture"] = capture

    app.register_blueprint(api_bp)

    @app.after_request
    def _security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        return response

    @app.context_processor
    def _inject_globals():
        return {
            "app_name": Config.APP_NAME,
            "app_version": Config.VERSION,
            "current_user": {
                "username": session.get("username"),
                "full_name": session.get("full_name"),
                "role": session.get("role"),
            }
            if "user_id" in session
            else None,
        }

    # ── Page Routes ──────────────────────────────────────────────────────────
    @app.get("/login")
    def login_page():
        if "user_id" in session:
            return redirect(url_for("dashboard_page"))
        return render_template("login.html", default_user=Config.DEFAULT_ADMIN_USER)

    @app.get("/")
    @login_required
    def dashboard_page():
        return render_template("dashboard.html", active_page="dashboard", page_title="Security Overview")

    @app.get("/monitoring")
    @login_required
    def monitoring_page():
        return render_template("monitoring.html", active_page="monitoring", page_title="Live Network Monitoring")

    @app.get("/threats")
    @login_required
    def threats_page():
        return render_template("threats.html", active_page="threats", page_title="Threat Detection")

    @app.get("/traffic")
    @login_required
    def traffic_page():
        return render_template("traffic.html", active_page="traffic", page_title="Traffic Analysis")

    @app.get("/models")
    @login_required
    def models_page():
        return render_template("models.html", active_page="models", page_title="ML Model Performance")

    @app.get("/alerts")
    @login_required
    def alerts_page():
        return render_template("alerts.html", active_page="alerts", page_title="Security Alerts")

    @app.get("/reports")
    @login_required
    def reports_page():
        return render_template("reports.html", active_page="reports", page_title="Security Reports")

    @app.errorhandler(404)
    def _not_found(_err):
        return jsonify({"error": "Resource not found"}), 404

    @app.errorhandler(500)
    def _server_error(err):
        logger.exception("Unhandled server error: %s", err)
        return jsonify({"error": "Internal server error"}), 500

    logger.info("CyberRisk AI application initialized successfully.")
    return app
