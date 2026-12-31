"""SQLite persistence layer for CyberRisk AI.

Tables:
- users: local analyst login accounts (hashed passwords)
- monitoring_sessions: live capture & demo sessions
- traffic_flows: captured/recorded bidirectional network-flow summaries
- detections: ML classification, anomaly detection & risk assessment outputs
- alerts: actionable security alerts linked to detections
- reports: metadata for generated downloadable reports

Every operational row carries data_source ('live' | 'demo') so live data
and demo data are never silently mixed.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from backend.config import Config
from backend.logger import get_logger
from backend.risk_engine import overall_posture_from_counts

logger = get_logger("database")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    full_name TEXT NOT NULL,
    role TEXT NOT NULL,
    created_at TEXT NOT NULL,
    last_login_at TEXT
);

CREATE TABLE IF NOT EXISTS monitoring_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_uid TEXT UNIQUE NOT NULL,
    interface_name TEXT NOT NULL,
    interface_display TEXT NOT NULL,
    data_source TEXT NOT NULL CHECK (data_source IN ('live', 'demo')),
    status TEXT NOT NULL CHECK (status IN ('running', 'stopped', 'error')),
    started_at TEXT NOT NULL,
    ended_at TEXT,
    packets_captured INTEGER NOT NULL DEFAULT 0,
    flows_analyzed INTEGER NOT NULL DEFAULT 0,
    alerts_generated INTEGER NOT NULL DEFAULT 0,
    feature_compatibility TEXT NOT NULL DEFAULT 'unknown',
    notes TEXT
);

CREATE TABLE IF NOT EXISTS traffic_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_uid TEXT UNIQUE NOT NULL,
    session_id INTEGER REFERENCES monitoring_sessions(id) ON DELETE SET NULL,
    timestamp TEXT NOT NULL,
    data_source TEXT NOT NULL CHECK (data_source IN ('live', 'demo')),
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    protocol_num INTEGER NOT NULL,
    flow_duration_ms REAL NOT NULL,
    fwd_packets INTEGER NOT NULL,
    bwd_packets INTEGER NOT NULL,
    total_packets INTEGER NOT NULL,
    fwd_bytes INTEGER NOT NULL,
    bwd_bytes INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    bytes_per_sec REAL NOT NULL,
    packets_per_sec REAL NOT NULL,
    packet_len_mean REAL NOT NULL,
    features_json TEXT
);

CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id INTEGER NOT NULL REFERENCES traffic_flows(id) ON DELETE CASCADE,
    session_id INTEGER REFERENCES monitoring_sessions(id) ON DELETE SET NULL,
    timestamp TEXT NOT NULL,
    data_source TEXT NOT NULL CHECK (data_source IN ('live', 'demo')),
    status_label TEXT NOT NULL,
    predicted_category TEXT NOT NULL,
    rf_prediction TEXT,
    rf_confidence REAL,
    xgb_prediction TEXT,
    xgb_confidence REAL,
    models_agree INTEGER,
    is_anomaly INTEGER,
    anomaly_score REAL,
    risk_level TEXT NOT NULL,
    risk_score REAL NOT NULL,
    inference_status TEXT NOT NULL,
    mismatch_reason TEXT,
    investigation_status TEXT NOT NULL DEFAULT 'Open',
    model_data_origin TEXT,
    description TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_uid TEXT UNIQUE NOT NULL,
    detection_id INTEGER REFERENCES detections(id) ON DELETE CASCADE,
    flow_id INTEGER REFERENCES traffic_flows(id) ON DELETE CASCADE,
    data_source TEXT NOT NULL CHECK (data_source IN ('live', 'demo')),
    detected_at TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    risk_score REAL NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    dst_port INTEGER,
    protocol TEXT,
    description TEXT NOT NULL,
    investigation_status TEXT NOT NULL DEFAULT 'Open',
    analyst_notes TEXT,
    reviewed_at TEXT,
    reviewed_by TEXT
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    report_uid TEXT UNIQUE NOT NULL,
    title TEXT NOT NULL,
    format TEXT NOT NULL,
    data_source_filter TEXT NOT NULL,
    file_path TEXT NOT NULL,
    file_size_bytes INTEGER NOT NULL DEFAULT 0,
    total_flows INTEGER NOT NULL DEFAULT 0,
    total_alerts INTEGER NOT NULL DEFAULT 0,
    generated_at TEXT NOT NULL,
    generated_by TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_flows_ts ON traffic_flows(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_flows_source ON traffic_flows(data_source);
CREATE INDEX IF NOT EXISTS idx_detections_ts ON detections(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_detections_source ON detections(data_source);
CREATE INDEX IF NOT EXISTS idx_detections_risk ON detections(risk_level);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(investigation_status);
CREATE INDEX IF NOT EXISTS idx_alerts_source ON alerts(data_source);
"""


def _source_clause(data_source: str | None, column: str = "data_source") -> tuple[str, list[Any]]:
    if data_source in ("live", "demo"):
        return f" AND {column} = ?", [data_source]
    return "", []


class Database:
    """Thread-safe SQLite database wrapper."""

    def __init__(self, db_path: Path | None = None) -> None:
        self.db_path = Path(db_path or Config.DB_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self.init_schema()

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_schema(self) -> None:
        with self._lock, self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
        logger.info("SQLite schema ready at %s", self.db_path)

    # ── Users ────────────────────────────────────────────────────────────────
    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def create_user(self, username: str, password_hash: str, full_name: str, role: str) -> int:
        with self._lock, self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO users (username, password_hash, full_name, role, created_at)
                   VALUES (?, ?, ?, ?, ?)""",
                (username, password_hash, full_name, role, utc_now_iso()),
            )
            return int(cur.lastrowid)

    def update_last_login(self, user_id: int) -> None:
        with self._lock, self.connect() as conn:
            conn.execute("UPDATE users SET last_login_at = ? WHERE id = ?", (utc_now_iso(), user_id))

    # ── Sessions ─────────────────────────────────────────────────────────────
    def create_session(
        self,
        interface_name: str,
        interface_display: str,
        data_source: str,
        feature_compatibility: str = "unknown",
        notes: str | None = None,
    ) -> dict[str, Any]:
        uid = f"SES-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO monitoring_sessions
                   (session_uid, interface_name, interface_display, data_source, status,
                    started_at, feature_compatibility, notes)
                   VALUES (?, ?, ?, ?, 'running', ?, ?, ?)""",
                (uid, interface_name, interface_display, data_source, now, feature_compatibility, notes),
            )
            row = conn.execute("SELECT * FROM monitoring_sessions WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def update_session_counters(
        self,
        session_id: int,
        packets_captured: int,
        flows_analyzed: int,
        alerts_generated: int,
        feature_compatibility: str | None = None,
    ) -> None:
        with self._lock, self.connect() as conn:
            if feature_compatibility is not None:
                conn.execute(
                    """UPDATE monitoring_sessions
                       SET packets_captured = ?, flows_analyzed = ?, alerts_generated = ?,
                           feature_compatibility = ?
                       WHERE id = ?""",
                    (packets_captured, flows_analyzed, alerts_generated, feature_compatibility, session_id),
                )
            else:
                conn.execute(
                    """UPDATE monitoring_sessions
                       SET packets_captured = ?, flows_analyzed = ?, alerts_generated = ?
                       WHERE id = ?""",
                    (packets_captured, flows_analyzed, alerts_generated, session_id),
                )

    def close_session(
        self,
        session_id: int,
        status: str = "stopped",
        notes: str | None = None,
        packets_captured: int | None = None,
        flows_analyzed: int | None = None,
        alerts_generated: int | None = None,
    ) -> None:
        with self._lock, self.connect() as conn:
            row = conn.execute("SELECT * FROM monitoring_sessions WHERE id = ?", (session_id,)).fetchone()
            if not row:
                return
            conn.execute(
                """UPDATE monitoring_sessions
                   SET status = ?, ended_at = ?, notes = ?,
                       packets_captured = ?, flows_analyzed = ?, alerts_generated = ?
                   WHERE id = ?""",
                (
                    status,
                    utc_now_iso(),
                    notes if notes is not None else row["notes"],
                    packets_captured if packets_captured is not None else row["packets_captured"],
                    flows_analyzed if flows_analyzed is not None else row["flows_analyzed"],
                    alerts_generated if alerts_generated is not None else row["alerts_generated"],
                    session_id,
                ),
            )

    def close_stale_sessions(self) -> None:
        with self._lock, self.connect() as conn:
            conn.execute(
                """UPDATE monitoring_sessions
                   SET status = 'stopped', ended_at = ?, notes = COALESCE(notes, '') || ' [closed on restart]'
                   WHERE status = 'running'""",
                (utc_now_iso(),),
            )

    def list_sessions(self, data_source: str | None = None, limit: int = 25) -> list[dict[str, Any]]:
        clause, params = _source_clause(data_source)
        with self.connect() as conn:
            rows = conn.execute(
                f"""SELECT * FROM monitoring_sessions
                    WHERE 1=1 {clause}
                    ORDER BY id DESC LIMIT ?""",
                (*params, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    # ── Ingestion (Flow + Detection + Optional Alert) ────────────────────────
    def record_flow_detection(
        self,
        flow: dict[str, Any],
        detection: dict[str, Any],
        alert: dict[str, Any] | None = None,
        session_id: int | None = None,
    ) -> dict[str, Any]:
        flow_uid = flow.get("flow_uid") or f"FLW-{uuid.uuid4().hex[:10].upper()}"
        ts = flow.get("timestamp") or utc_now_iso()
        data_source = flow.get("data_source", "live")
        features_raw = flow.get("features_json")
        features_str = json.dumps(features_raw) if isinstance(features_raw, dict) else features_raw

        with self._lock, self.connect() as conn:
            fcur = conn.execute(
                """INSERT INTO traffic_flows (
                    flow_uid, session_id, timestamp, data_source,
                    src_ip, dst_ip, src_port, dst_port, protocol, protocol_num,
                    flow_duration_ms, fwd_packets, bwd_packets, total_packets,
                    fwd_bytes, bwd_bytes, total_bytes, bytes_per_sec, packets_per_sec,
                    packet_len_mean, features_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    flow_uid,
                    session_id,
                    ts,
                    data_source,
                    str(flow["src_ip"]),
                    str(flow["dst_ip"]),
                    int(flow["src_port"]),
                    int(flow["dst_port"]),
                    str(flow["protocol"]),
                    int(flow.get("protocol_num", 6)),
                    round(float(flow.get("flow_duration_ms", 0.0)), 3),
                    int(flow.get("fwd_packets", 0)),
                    int(flow.get("bwd_packets", 0)),
                    int(flow.get("total_packets", 0)),
                    int(flow.get("fwd_bytes", 0)),
                    int(flow.get("bwd_bytes", 0)),
                    int(flow.get("total_bytes", 0)),
                    round(float(flow.get("bytes_per_sec", 0.0)), 2),
                    round(float(flow.get("packets_per_sec", 0.0)), 2),
                    round(float(flow.get("packet_len_mean", 0.0)), 2),
                    features_str,
                ),
            )
            flow_id = int(fcur.lastrowid)

            dcur = conn.execute(
                """INSERT INTO detections (
                    flow_id, session_id, timestamp, data_source, status_label,
                    predicted_category, rf_prediction, rf_confidence,
                    xgb_prediction, xgb_confidence, models_agree,
                    is_anomaly, anomaly_score, risk_level, risk_score,
                    inference_status, mismatch_reason, investigation_status,
                    model_data_origin, description
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    flow_id,
                    session_id,
                    ts,
                    data_source,
                    detection["status_label"],
                    detection["predicted_category"],
                    detection.get("rf_prediction"),
                    detection.get("rf_confidence"),
                    detection.get("xgb_prediction"),
                    detection.get("xgb_confidence"),
                    None if detection.get("models_agree") is None else int(bool(detection["models_agree"])),
                    None if detection.get("is_anomaly") is None else int(bool(detection["is_anomaly"])),
                    detection.get("anomaly_score"),
                    detection["risk_level"],
                    round(float(detection["risk_score"]), 1),
                    detection.get("inference_status", "completed"),
                    detection.get("mismatch_reason"),
                    detection.get("investigation_status", "Open" if detection["status_label"] == "Suspicious" else "Resolved"),
                    detection.get("model_data_origin"),
                    detection.get("description", ""),
                ),
            )
            detection_id = int(dcur.lastrowid)

            alert_uid = None
            if alert is not None:
                alert_uid = f"ALT-{uuid.uuid4().hex[:8].upper()}"
                conn.execute(
                    """INSERT INTO alerts (
                        alert_uid, detection_id, flow_id, data_source, detected_at,
                        threat_category, risk_level, risk_score,
                        src_ip, dst_ip, dst_port, protocol, description, investigation_status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open')""",
                    (
                        alert_uid,
                        detection_id,
                        flow_id,
                        data_source,
                        ts,
                        alert["threat_category"],
                        alert["risk_level"],
                        round(float(alert["risk_score"]), 1),
                        str(flow["src_ip"]),
                        str(flow["dst_ip"]),
                        int(flow["dst_port"]),
                        str(flow["protocol"]),
                        alert["description"],
                    ),
                )

            return {"flow_id": flow_id, "flow_uid": flow_uid, "detection_id": detection_id, "alert_uid": alert_uid}

    # ── Dashboard Analytics ──────────────────────────────────────────────────
    def get_dashboard_summary(self, data_source: str | None = None) -> dict[str, Any]:
        clause_d, params_d = _source_clause(data_source, "d.data_source")
        clause_a, params_a = _source_clause(data_source, "data_source")

        with self.connect() as conn:
            totals = conn.execute(
                f"""SELECT
                        COUNT(*) AS total_flows,
                        SUM(CASE WHEN d.status_label = 'Normal' THEN 1 ELSE 0 END) AS normal_flows,
                        SUM(CASE WHEN d.status_label = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_flows,
                        SUM(CASE WHEN d.status_label = 'Unanalyzed' THEN 1 ELSE 0 END) AS unanalyzed_flows,
                        SUM(CASE WHEN d.is_anomaly = 1 THEN 1 ELSE 0 END) AS anomaly_count
                    FROM detections d
                    WHERE 1=1 {clause_d}""",
                params_d,
            ).fetchone()

            risk_rows = conn.execute(
                f"""SELECT d.risk_level, COUNT(*) AS cnt
                    FROM detections d
                    WHERE 1=1 {clause_d}
                    GROUP BY d.risk_level""",
                params_d,
            ).fetchall()
            risk_counts = {lvl: 0 for lvl in Config.RISK_LEVELS}
            for r in risk_rows:
                risk_counts[r["risk_level"]] = int(r["cnt"])

            cat_rows = conn.execute(
                f"""SELECT d.predicted_category, COUNT(*) AS cnt
                    FROM detections d
                    WHERE 1=1 {clause_d}
                    GROUP BY d.predicted_category
                    ORDER BY cnt DESC LIMIT 10""",
                params_d,
            ).fetchall()

            # Time series bucketed by minute (last 30 buckets)
            series_rows = conn.execute(
                f"""SELECT
                        substr(d.timestamp, 1, 16) || ':00Z' AS bucket,
                        SUM(CASE WHEN d.status_label = 'Normal' THEN 1 ELSE 0 END) AS normal_cnt,
                        SUM(CASE WHEN d.status_label = 'Suspicious' THEN 1 ELSE 0 END) AS suspicious_cnt,
                        SUM(CASE WHEN d.is_anomaly = 1 THEN 1 ELSE 0 END) AS anomaly_cnt,
                        COUNT(*) AS total_cnt
                    FROM detections d
                    WHERE 1=1 {clause_d}
                    GROUP BY bucket
                    ORDER BY bucket DESC LIMIT 24""",
                params_d,
            ).fetchall()
            series = [dict(r) for r in reversed(series_rows)]

            open_alerts = conn.execute(
                f"""SELECT COUNT(*) AS cnt FROM alerts
                    WHERE investigation_status IN ('Open', 'Under Review') {clause_a}""",
                params_a,
            ).fetchone()["cnt"]

            recent_alerts = conn.execute(
                f"""SELECT * FROM alerts
                    WHERE 1=1 {clause_a}
                    ORDER BY id DESC LIMIT 8""",
                params_a,
            ).fetchall()

            source_counts_rows = conn.execute(
                "SELECT data_source, COUNT(*) AS cnt FROM detections GROUP BY data_source"
            ).fetchall()
            source_counts = {"live": 0, "demo": 0}
            for r in source_counts_rows:
                source_counts[r["data_source"]] = int(r["cnt"])

            total_flows = int(totals["total_flows"] or 0)
            posture = overall_posture_from_counts(risk_counts, total_flows)

            return {
                "data_source_filter": data_source or "all",
                "source_counts": source_counts,
                "kpis": {
                    "total_flows": total_flows,
                    "normal_traffic": int(totals["normal_flows"] or 0),
                    "suspicious_traffic": int(totals["suspicious_flows"] or 0),
                    "unanalyzed_traffic": int(totals["unanalyzed_flows"] or 0),
                    "anomaly_count": int(totals["anomaly_count"] or 0),
                    "open_alerts": int(open_alerts or 0),
                },
                "risk_posture": posture,
                "risk_distribution": risk_counts,
                "threat_categories": [
                    {"category": r["predicted_category"], "count": int(r["cnt"])} for r in cat_rows
                ],
                "timeline": series,
                "recent_alerts": [dict(r) for r in recent_alerts],
            }

    # ── Threats / Detections Listing ─────────────────────────────────────────
    def list_detections(
        self,
        data_source: str | None = None,
        risk_level: str | None = None,
        status_label: str | None = None,
        category: str | None = None,
        investigation_status: str | None = None,
        search: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        where = ["1=1"]
        params: list[Any] = []

        if data_source in ("live", "demo"):
            where.append("d.data_source = ?")
            params.append(data_source)
        if risk_level and risk_level != "all":
            where.append("d.risk_level = ?")
            params.append(risk_level)
        if status_label and status_label != "all":
            where.append("d.status_label = ?")
            params.append(status_label)
        if category and category != "all":
            where.append("d.predicted_category = ?")
            params.append(category)
        if investigation_status and investigation_status != "all":
            where.append("d.investigation_status = ?")
            params.append(investigation_status)
        if search:
            q = f"%{search.strip()}%"
            where.append("(f.src_ip LIKE ? OR f.dst_ip LIKE ? OR d.predicted_category LIKE ? OR f.flow_uid LIKE ?)")
            params.extend([q, q, q, q])

        where_sql = " AND ".join(where)
        with self.connect() as conn:
            total = conn.execute(
                f"""SELECT COUNT(*) AS cnt
                    FROM detections d JOIN traffic_flows f ON f.id = d.flow_id
                    WHERE {where_sql}""",
                params,
            ).fetchone()["cnt"]

            rows = conn.execute(
                f"""SELECT
                        d.*, f.flow_uid, f.src_ip, f.dst_ip, f.src_port, f.dst_port,
                        f.protocol, f.flow_duration_ms, f.total_packets, f.total_bytes,
                        f.bytes_per_sec, f.packets_per_sec, f.fwd_packets, f.bwd_packets
                    FROM detections d
                    JOIN traffic_flows f ON f.id = d.flow_id
                    WHERE {where_sql}
                    ORDER BY d.id DESC
                    LIMIT ? OFFSET ?""",
                (*params, limit, offset),
            ).fetchall()

            return {"total": int(total), "items": [dict(r) for r in rows]}

    def update_detection_status(self, detection_id: int, new_status: str) -> bool:
        with self._lock, self.connect() as conn:
            cur = conn.execute(
                "UPDATE detections SET investigation_status = ? WHERE id = ?",
                (new_status, detection_id),
            )
            conn.execute(
                "UPDATE alerts SET investigation_status = ?, reviewed_at = ? WHERE detection_id = ?",
                (new_status, utc_now_iso(), detection_id),
            )
            return cur.rowcount > 0

    def get_detection_detail(self, detection_id: int) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute(
                """SELECT
                        d.*, f.flow_uid, f.src_ip, f.dst_ip, f.src_port, f.dst_port,
                        f.protocol, f.flow_duration_ms, f.fwd_packets, f.bwd_packets,
                        f.total_packets, f.fwd_bytes, f.bwd_bytes, f.total_bytes,
                        f.bytes_per_sec, f.packets_per_sec, f.packet_len_mean, f.features_json
                    FROM detections d
                    JOIN traffic_flows f ON f.id = d.flow_id
                    WHERE d.id = ?""",
                (detection_id,),
            ).fetchone()
            if not row:
                return None
            item = dict(row)
            if item.get("features_json"):
                try:
                    item["features"] = json.loads(item["features_json"])
                except json.JSONDecodeError:
                    item["features"] = None
            else:
                item["features"] = None
            item.pop("features_json", None)
            return item

    # ── Traffic Analysis ─────────────────────────────────────────────────────
    def get_traffic_analytics(self, data_source: str | None = None) -> dict[str, Any]:
        clause, params = _source_clause(data_source, "data_source")
        with self.connect() as conn:
            stats = conn.execute(
                f"""SELECT
                        COUNT(*) AS total_flows,
                        COALESCE(SUM(total_packets), 0) AS total_packets,
                        COALESCE(SUM(total_bytes), 0) AS total_bytes,
                        COALESCE(SUM(fwd_bytes), 0) AS fwd_bytes,
                        COALESCE(SUM(bwd_bytes), 0) AS bwd_bytes,
                        COALESCE(AVG(flow_duration_ms), 0) AS avg_duration_ms,
                        COALESCE(AVG(bytes_per_sec), 0) AS avg_bytes_per_sec,
                        COALESCE(AVG(packets_per_sec), 0) AS avg_packets_per_sec,
                        COALESCE(AVG(packet_len_mean), 0) AS avg_packet_len
                    FROM traffic_flows
                    WHERE 1=1 {clause}""",
                params,
            ).fetchone()

            protocols = conn.execute(
                f"""SELECT protocol, COUNT(*) AS flows, SUM(total_bytes) AS bytes, SUM(total_packets) AS packets
                    FROM traffic_flows
                    WHERE 1=1 {clause}
                    GROUP BY protocol ORDER BY flows DESC""",
                params,
            ).fetchall()

            dst_ports = conn.execute(
                f"""SELECT dst_port AS port, COUNT(*) AS flows, SUM(total_bytes) AS bytes
                    FROM traffic_flows
                    WHERE 1=1 {clause}
                    GROUP BY dst_port ORDER BY flows DESC LIMIT 12""",
                params,
            ).fetchall()

            src_ports = conn.execute(
                f"""SELECT src_port AS port, COUNT(*) AS flows, SUM(total_bytes) AS bytes
                    FROM traffic_flows
                    WHERE 1=1 {clause}
                    GROUP BY src_port ORDER BY flows DESC LIMIT 10""",
                params,
            ).fetchall()

            top_talkers = conn.execute(
                f"""SELECT src_ip AS ip, COUNT(*) AS flows, SUM(total_bytes) AS bytes, SUM(total_packets) AS packets
                    FROM traffic_flows
                    WHERE 1=1 {clause}
                    GROUP BY src_ip ORDER BY bytes DESC LIMIT 10""",
                params,
            ).fetchall()

            trends = conn.execute(
                f"""SELECT
                        substr(timestamp, 1, 16) || ':00Z' AS bucket,
                        SUM(total_bytes) AS bytes,
                        SUM(total_packets) AS packets,
                        COUNT(*) AS flows
                    FROM traffic_flows
                    WHERE 1=1 {clause}
                    GROUP BY bucket ORDER BY bucket DESC LIMIT 24""",
                params,
            ).fetchall()

            recent_flows = conn.execute(
                f"""SELECT f.flow_uid, f.timestamp, f.data_source, f.src_ip, f.dst_ip,
                           f.src_port, f.dst_port, f.protocol, f.flow_duration_ms,
                           f.total_packets, f.total_bytes, f.bytes_per_sec, d.risk_level,
                           d.predicted_category
                    FROM traffic_flows f
                    LEFT JOIN detections d ON d.flow_id = f.id
                    WHERE 1=1 {_source_clause(data_source, 'f.data_source')[0]}
                    ORDER BY f.id DESC LIMIT 40""",
                params,
            ).fetchall()

            return {
                "summary": dict(stats),
                "protocols": [dict(r) for r in protocols],
                "destination_ports": [dict(r) for r in dst_ports],
                "source_ports": [dict(r) for r in src_ports],
                "top_sources": [dict(r) for r in top_talkers],
                "trends": [dict(r) for r in reversed(trends)],
                "recent_flows": [dict(r) for r in recent_flows],
            }

    # ── Live vs Offline Model Monitoring Comparison ──────────────────────────
    def get_live_inference_stats(self, data_source: str = "live") -> dict[str, Any]:
        clause, params = _source_clause(data_source, "data_source")
        with self.connect() as conn:
            row = conn.execute(
                f"""SELECT
                        COUNT(*) AS total,
                        SUM(CASE WHEN inference_status = 'completed' THEN 1 ELSE 0 END) AS completed,
                        SUM(CASE WHEN inference_status != 'completed' THEN 1 ELSE 0 END) AS skipped_mismatch,
                        SUM(CASE WHEN models_agree = 1 THEN 1 ELSE 0 END) AS agreed,
                        SUM(CASE WHEN models_agree = 0 THEN 1 ELSE 0 END) AS disagreed,
                        SUM(CASE WHEN is_anomaly = 1 THEN 1 ELSE 0 END) AS anomalies,
                        AVG(CASE WHEN rf_confidence IS NOT NULL THEN rf_confidence END) AS avg_rf_conf,
                        AVG(CASE WHEN xgb_confidence IS NOT NULL THEN xgb_confidence END) AS avg_xgb_conf
                    FROM detections
                    WHERE 1=1 {clause}""",
                params,
            ).fetchone()
            cat_rows = conn.execute(
                f"""SELECT predicted_category, COUNT(*) AS cnt
                    FROM detections
                    WHERE 1=1 {clause}
                    GROUP BY predicted_category ORDER BY cnt DESC""",
                params,
            ).fetchall()
            data = dict(row)
            data["categories"] = [{"category": r["predicted_category"], "count": int(r["cnt"])} for r in cat_rows]
            return data

    # ── Alerts ───────────────────────────────────────────────────────────────
    def list_alerts(
        self,
        data_source: str | None = None,
        risk_level: str | None = None,
        status: str | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        where = ["1=1"]
        params: list[Any] = []
        if data_source in ("live", "demo"):
            where.append("data_source = ?")
            params.append(data_source)
        if risk_level and risk_level != "all":
            where.append("risk_level = ?")
            params.append(risk_level)
        if status and status != "all":
            where.append("investigation_status = ?")
            params.append(status)
        if search:
            q = f"%{search.strip()}%"
            where.append("(alert_uid LIKE ? OR threat_category LIKE ? OR description LIKE ? OR src_ip LIKE ? OR dst_ip LIKE ?)")
            params.extend([q, q, q, q, q])

        where_sql = " AND ".join(where)
        with self.connect() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS cnt FROM alerts WHERE {where_sql}", params).fetchone()["cnt"]
            rows = conn.execute(
                f"SELECT * FROM alerts WHERE {where_sql} ORDER BY id DESC LIMIT ?",
                (*params, limit),
            ).fetchall()

            status_counts = conn.execute(
                f"""SELECT investigation_status, COUNT(*) AS cnt FROM alerts
                    WHERE 1=1 {_source_clause(data_source)[0]}
                    GROUP BY investigation_status""",
                _source_clause(data_source)[1],
            ).fetchall()
            counts = {s: 0 for s in Config.INVESTIGATION_STATUSES}
            for r in status_counts:
                counts[r["investigation_status"]] = int(r["cnt"])

            return {"total": int(total), "status_counts": counts, "items": [dict(r) for r in rows]}

    def update_alert(
        self,
        alert_id: int,
        investigation_status: str,
        analyst_notes: str | None = None,
        reviewed_by: str = "admin",
    ) -> dict[str, Any] | None:
        with self._lock, self.connect() as conn:
            existing = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            if not existing:
                return None
            notes = analyst_notes if analyst_notes is not None else existing["analyst_notes"]
            now = utc_now_iso()
            conn.execute(
                """UPDATE alerts
                   SET investigation_status = ?, analyst_notes = ?, reviewed_at = ?, reviewed_by = ?
                   WHERE id = ?""",
                (investigation_status, notes, now, reviewed_by, alert_id),
            )
            if existing["detection_id"]:
                conn.execute(
                    "UPDATE detections SET investigation_status = ? WHERE id = ?",
                    (investigation_status, existing["detection_id"]),
                )
            updated = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
            return dict(updated)

    # ── Reports ──────────────────────────────────────────────────────────────
    def create_report_record(
        self,
        title: str,
        fmt: str,
        data_source_filter: str,
        file_path: str,
        file_size_bytes: int,
        total_flows: int,
        total_alerts: int,
        generated_by: str,
    ) -> dict[str, Any]:
        uid = f"RPT-{uuid.uuid4().hex[:8].upper()}"
        now = utc_now_iso()
        with self._lock, self.connect() as conn:
            cur = conn.execute(
                """INSERT INTO reports
                   (report_uid, title, format, data_source_filter, file_path, file_size_bytes,
                    total_flows, total_alerts, generated_at, generated_by)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (uid, title, fmt, data_source_filter, file_path, file_size_bytes, total_flows, total_alerts, now, generated_by),
            )
            row = conn.execute("SELECT * FROM reports WHERE id = ?", (cur.lastrowid,)).fetchone()
            return dict(row)

    def list_reports(self, limit: int = 50) -> list[dict[str, Any]]:
        with self.connect() as conn:
            rows = conn.execute("SELECT * FROM reports ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def get_report(self, report_uid: str) -> dict[str, Any] | None:
        with self.connect() as conn:
            row = conn.execute("SELECT * FROM reports WHERE report_uid = ?", (report_uid,)).fetchone()
            return dict(row) if row else None

    # ── Demo Data Management ─────────────────────────────────────────────────
    def clear_demo_data(self) -> dict[str, int]:
        with self._lock, self.connect() as conn:
            alerts_del = conn.execute("DELETE FROM alerts WHERE data_source = 'demo'").rowcount
            det_del = conn.execute("DELETE FROM detections WHERE data_source = 'demo'").rowcount
            flows_del = conn.execute("DELETE FROM traffic_flows WHERE data_source = 'demo'").rowcount
            ses_del = conn.execute("DELETE FROM monitoring_sessions WHERE data_source = 'demo'").rowcount
            return {
                "alerts_deleted": alerts_del,
                "detections_deleted": det_del,
                "flows_deleted": flows_del,
                "sessions_deleted": ses_del,
            }
