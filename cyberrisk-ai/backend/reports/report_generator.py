"""Security report generator producing downloadable HTML, CSV, and JSON reports from SQLite."""
from __future__ import annotations

import csv
import html
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from backend.config import Config
from backend.database import Database
from backend.ml.predictor import ModelPredictor


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_security_report(
    db: Database,
    predictor: ModelPredictor,
    fmt: str = "html",
    data_source: str = "all",
    title: str | None = None,
    generated_by: str = "admin",
) -> dict[str, Any]:
    """Generate a report strictly from stored SQLite records and offline ML metrics."""
    fmt = fmt.lower()
    if fmt not in ("html", "csv", "json"):
        raise ValueError("Unsupported report format. Use 'html', 'csv', or 'json'.")
    if data_source not in ("all", "live", "demo"):
        data_source = "all"

    ds_arg = None if data_source == "all" else data_source
    summary = db.get_dashboard_summary(ds_arg)
    traffic = db.get_traffic_analytics(ds_arg)
    alerts_data = db.list_alerts(data_source=ds_arg, limit=250)
    detections_data = db.list_detections(data_source=ds_arg, limit=250)
    model_status = predictor.get_status()
    offline_metrics = predictor.get_metrics()

    report_title = (title or "").strip() or f"CyberRisk AI Security Assessment ({data_source.upper()})"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    file_name = f"cyberrisk_report_{data_source}_{stamp}_{uuid.uuid4().hex[:6]}.{fmt}"
    file_path = Config.REPORTS_DIR / file_name

    if fmt == "json":
        payload = {
            "report_title": report_title,
            "generated_at": _utc_now(),
            "generated_by": generated_by,
            "data_source_filter": data_source,
            "terminology_note": (
                "CyberRisk AI performs threat classification, anomaly detection, and risk assessment. "
                "It does not predict future attacks with certainty."
            ),
            "summary": summary,
            "traffic_summary": traffic["summary"],
            "protocols": traffic["protocols"],
            "model_status": model_status,
            "offline_evaluation_metrics": offline_metrics,
            "alerts": alerts_data["items"],
            "recent_detections": detections_data["items"],
        }
        file_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    elif fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow([
            "Flow UID", "Timestamp", "Data Source", "Src IP", "Dst IP", "Src Port", "Dst Port",
            "Protocol", "Total Packets", "Total Bytes", "Status", "Predicted Category",
            "RF Prediction", "RF Confidence", "XGB Prediction", "XGB Confidence",
            "Is Anomaly", "Anomaly Score", "Risk Level", "Risk Score", "Inference Status",
            "Investigation Status",
        ])
        for row in detections_data["items"]:
            writer.writerow([
                row.get("flow_uid"), row.get("timestamp"), row.get("data_source"),
                row.get("src_ip"), row.get("dst_ip"), row.get("src_port"), row.get("dst_port"),
                row.get("protocol"), row.get("total_packets"), row.get("total_bytes"),
                row.get("status_label"), row.get("predicted_category"),
                row.get("rf_prediction"), row.get("rf_confidence"),
                row.get("xgb_prediction"), row.get("xgb_confidence"),
                row.get("is_anomaly"), row.get("anomaly_score"),
                row.get("risk_level"), row.get("risk_score"),
                row.get("inference_status"), row.get("investigation_status"),
            ])
        file_path.write_text(buf.getvalue(), encoding="utf-8")

    else:  # html
        file_path.write_text(
            _render_html_report(report_title, data_source, generated_by, summary, traffic, alerts_data["items"], model_status, offline_metrics),
            encoding="utf-8",
        )

    size_bytes = file_path.stat().st_size
    record = db.create_report_record(
        title=report_title,
        fmt=fmt,
        data_source_filter=data_source,
        file_path=str(file_path),
        file_size_bytes=size_bytes,
        total_flows=summary["kpis"]["total_flows"],
        total_alerts=alerts_data["total"],
        generated_by=generated_by,
    )
    return record


def _render_html_report(
    title: str,
    data_source: str,
    generated_by: str,
    summary: dict[str, Any],
    traffic: dict[str, Any],
    alerts: list[dict[str, Any]],
    model_status: dict[str, Any],
    offline_metrics: dict[str, Any] | None,
) -> str:
    esc = html.escape
    kpis = summary["kpis"]
    posture = summary["risk_posture"]
    t_sum = traffic["summary"]

    source_badge = {
        "live": "LIVE MONITORING DATA",
        "demo": "DEMO DATA (SIMULATED)",
        "all": "ALL SOURCES (LIVE + DEMO SEPARATED)",
    }.get(data_source, data_source.upper())

    alert_rows = "".join(
        f"<tr><td>{esc(str(a['alert_uid']))}</td><td>{esc(str(a['detected_at']))}</td>"
        f"<td>{esc(str(a['data_source']).upper())}</td><td>{esc(str(a['threat_category']))}</td>"
        f"<td><span class='badge badge-{esc(str(a['risk_level']).lower().replace(' ', '-'))}'>{esc(str(a['risk_level']))}</span></td>"
        f"<td>{esc(str(a['src_ip']))} → {esc(str(a['dst_ip']))}:{esc(str(a['dst_port']))}</td>"
        f"<td>{esc(str(a['investigation_status']))}</td></tr>"
        for a in alerts[:50]
    ) or "<tr><td colspan='7' style='text-align:center;color:#94A3B8'>No security alerts recorded for this source filter.</td></tr>"

    cat_rows = "".join(
        f"<tr><td>{esc(str(c['category']))}</td><td>{c['count']}</td></tr>"
        for c in summary["threat_categories"]
    ) or "<tr><td colspan='2' style='color:#94A3B8'>No flow classifications stored yet.</td></tr>"

    model_rows = ""
    if offline_metrics and "models" in offline_metrics:
        rf = offline_metrics["models"]["random_forest"]
        xgb = offline_metrics["models"]["xgboost"]
        iso = offline_metrics["models"]["isolation_forest"]
        model_rows = (
            f"<tr><td>Random Forest</td><td>{rf['accuracy']:.4f}</td><td>{rf['precision_weighted']:.4f}</td>"
            f"<td>{rf['recall_weighted']:.4f}</td><td>{rf['f1_weighted']:.4f}</td></tr>"
            f"<tr><td>XGBoost</td><td>{xgb['accuracy']:.4f}</td><td>{xgb['precision_weighted']:.4f}</td>"
            f"<td>{xgb['recall_weighted']:.4f}</td><td>{xgb['f1_weighted']:.4f}</td></tr>"
            f"<tr><td>Isolation Forest (Anomaly)</td><td>{iso['accuracy']:.4f}</td><td>{iso['precision']:.4f}</td>"
            f"<td>{iso['recall']:.4f}</td><td>{iso['f1_score']:.4f} (AUC {iso['roc_auc']:.4f})</td></tr>"
        )
    else:
        model_rows = "<tr><td colspan='5'>Offline model evaluation metrics unavailable.</td></tr>"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>{esc(title)}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Inter, sans-serif; background:#0B1220; color:#F8FAFC; margin:0; padding:32px; line-height:1.5; }}
  .container {{ max-width: 1080px; margin: 0 auto; }}
  header {{ border-bottom: 1px solid #243249; padding-bottom: 20px; margin-bottom: 24px; display:flex; justify-content:space-between; align-items:flex-end; }}
  h1 {{ margin:0 0 6px 0; font-size:24px; }}
  h2 {{ font-size:15px; text-transform:uppercase; letter-spacing:0.06em; color:#94A3B8; margin:28px 0 12px; border-bottom:1px solid #1E293B; padding-bottom:6px; }}
  .meta {{ font-size:12px; color:#94A3B8; }}
  .pill {{ display:inline-block; padding:4px 10px; border-radius:4px; background:#172235; border:1px solid #3B82F6; color:#93C5FD; font-size:11px; font-weight:600; }}
  .grid {{ display:grid; grid-template-columns: repeat(4, 1fr); gap:14px; }}
  .card {{ background:#172235; border:1px solid #243249; border-radius:8px; padding:16px; }}
  .card .label {{ font-size:11px; color:#94A3B8; text-transform:uppercase; letter-spacing:0.05em; }}
  .card .value {{ font-size:26px; font-weight:700; margin-top:6px; font-variant-numeric:tabular-nums; }}
  table {{ width:100%; border-collapse:collapse; background:#172235; border:1px solid #243249; border-radius:8px; overflow:hidden; font-size:12px; }}
  th, td {{ padding:10px 12px; text-align:left; border-bottom:1px solid #1F2D42; }}
  th {{ background:#111827; color:#94A3B8; font-weight:600; }}
  .badge {{ padding:2px 8px; border-radius:4px; font-size:11px; font-weight:600; }}
  .badge-normal {{ background:rgba(20,184,166,0.16); color:#5EEAD4; }}
  .badge-low-risk {{ background:rgba(59,130,246,0.16); color:#93C5FD; }}
  .badge-medium-risk {{ background:rgba(245,158,11,0.18); color:#FCD34D; }}
  .badge-high-risk, .badge-critical {{ background:rgba(239,68,68,0.18); color:#FCA5A5; }}
  .notice {{ background:#111827; border-left:3px solid #F59E0B; padding:12px 14px; font-size:12px; color:#CBD5E1; margin-top:16px; }}
  footer {{ margin-top:32px; padding-top:14px; border-top:1px solid #243249; font-size:11px; color:#64748B; }}
</style>
</head>
<body>
<div class="container">
  <header>
    <div>
      <h1>{esc(title)}</h1>
      <div class="meta">Generated: {esc(_utc_now())} &nbsp;|&nbsp; Analyst: {esc(generated_by)} &nbsp;|&nbsp; Risk Posture: <strong>{esc(str(posture['status']))}</strong></div>
    </div>
    <span class="pill">{esc(source_badge)}</span>
  </header>

  <div class="grid">
    <div class="card"><div class="label">Flows Analyzed</div><div class="value">{kpis['total_flows']}</div></div>
    <div class="card"><div class="label">Normal Traffic</div><div class="value" style="color:#14B8A6">{kpis['normal_traffic']}</div></div>
    <div class="card"><div class="label">Suspicious Traffic</div><div class="value" style="color:#F59E0B">{kpis['suspicious_traffic']}</div></div>
    <div class="card"><div class="label">Anomalies Flagged</div><div class="value" style="color:#EF4444">{kpis['anomaly_count']}</div></div>
  </div>

  <div class="notice">
    <strong>Methodology Note:</strong> CyberRisk AI performs threat classification, anomaly detection, and risk assessment using stored network-flow records. It does not claim to predict future attacks with certainty, and statistical anomalies are not automatically treated as confirmed cyberattacks.
  </div>

  <h2>Traffic &amp; Flow Summary</h2>
  <table>
    <tr><th>Total Packets</th><th>Total Bytes</th><th>Avg Flow Duration</th><th>Avg Packet Size</th><th>Open Alerts</th></tr>
    <tr>
      <td>{int(t_sum.get('total_packets', 0)):,}</td>
      <td>{int(t_sum.get('total_bytes', 0)):,} B</td>
      <td>{float(t_sum.get('avg_duration_ms', 0)):.2f} ms</td>
      <td>{float(t_sum.get('avg_packet_len', 0)):.1f} B</td>
      <td>{kpis['open_alerts']}</td>
    </tr>
  </table>

  <h2>Detected Threat Category Distribution</h2>
  <table>
    <tr><th>Category</th><th>Flow Count</th></tr>
    {cat_rows}
  </table>

  <h2>Offline Model Evaluation Reference (Not Live Performance)</h2>
  <p class="meta">Training Data Origin: <strong>{esc(str(model_status.get('data_origin_label') or 'Unknown'))}</strong> &nbsp;|&nbsp; Features: {model_status.get('feature_count', 0)}</p>
  <table>
    <tr><th>Model</th><th>Accuracy</th><th>Precision</th><th>Recall</th><th>F1-Score</th></tr>
    {model_rows}
  </table>

  <h2>Security Alerts (Top 50)</h2>
  <table>
    <tr><th>Alert ID</th><th>Detected At</th><th>Source</th><th>Category</th><th>Risk Level</th><th>Endpoint</th><th>Status</th></tr>
    {alert_rows}
  </table>

  <footer>
    CyberRisk AI v{esc(Config.VERSION)} — Generated strictly from stored SQLite application records.
  </footer>
</div>
</body>
</html>"""
