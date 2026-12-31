"""Clearly separated DEMO DATA generator for interface demonstration.

Every flow, detection, alert, and session created here is explicitly stamped
with data_source='demo' and is NEVER presented as live network traffic.
Features pass through the real trained ML predictor (RF, XGBoost, Isolation Forest)
and real Risk Engine — no hardcoded fake predictions!
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.database import Database
from backend.logger import get_logger
from backend.ml.predictor import ModelPredictor

logger = get_logger("monitoring.demo")

_INTERNAL_HOSTS = [
    "192.168.1.14",
    "192.168.1.22",
    "192.168.1.35",
    "192.168.1.48",
    "10.0.4.18",
    "10.0.4.29",
]

_EXTERNAL_BENIGN = ["142.250.190.78", "104.18.21.226", "1.1.1.1", "8.8.8.8", "151.101.1.140", "13.107.42.14"]
_EXTERNAL_SUSPICIOUS = ["185.220.101.44", "45.155.205.233", "91.240.118.172", "198.51.100.77", "203.0.113.54"]


def _build_demo_flow(profile: str, ts_iso: str, rng: random.Random) -> dict[str, Any]:
    src = rng.choice(_INTERNAL_HOSTS)
    dst = rng.choice(_EXTERNAL_BENIGN)
    proto_num = 6
    proto = "TCP"
    src_port = rng.randint(49152, 65000)

    if profile == "BENIGN":
        dst_port = rng.choice([443, 80, 53, 8080, 123])
        if dst_port in (53, 123):
            proto_num, proto = 17, "UDP"
        dur_us = rng.uniform(22000, 380000)
        fwd_p = rng.randint(5, 24)
        bwd_p = rng.randint(4, 28)
        fwd_mean = rng.uniform(55, 190)
        bwd_mean = rng.uniform(110, 620)
        iat_mean = rng.uniform(6000, 38000)
        syn, rst, fin, psh, ack = 1, 0, 1, rng.randint(1, 4), rng.randint(4, 18)
    elif profile == "PortScan":
        src = rng.choice(_EXTERNAL_SUSPICIOUS)
        dst = rng.choice(_INTERNAL_HOSTS)
        dst_port = rng.choice([21, 22, 23, 25, 135, 139, 445, 3306, 3389, 8080])
        dur_us = rng.uniform(200, 5200)
        fwd_p = rng.randint(1, 2)
        bwd_p = rng.randint(0, 1)
        fwd_mean = rng.uniform(0, 40)
        bwd_mean = rng.uniform(0, 20) if bwd_p else 0.0
        iat_mean = rng.uniform(90, 1800)
        syn, rst, fin, psh, ack = 1, 1, 0, 0, 0
    elif profile == "DoS Hulk":
        src = rng.choice(_EXTERNAL_SUSPICIOUS)
        dst = rng.choice(_INTERNAL_HOSTS)
        dst_port = rng.choice([80, 443])
        dur_us = rng.uniform(250000, 1900000)
        fwd_p = rng.randint(14, 38)
        bwd_p = rng.randint(8, 24)
        fwd_mean = rng.uniform(260, 580)
        bwd_mean = rng.uniform(1150, 2800)
        iat_mean = rng.uniform(28000, 180000)
        syn, rst, fin, psh, ack = 1, 0, 1, rng.randint(2, 5), rng.randint(8, 20)
    elif profile == "DDoS":
        src = rng.choice(_EXTERNAL_SUSPICIOUS)
        dst = rng.choice(_INTERNAL_HOSTS)
        dst_port = rng.choice([80, 443])
        dur_us = rng.uniform(140000, 1350000)
        fwd_p = rng.randint(36, 95)
        bwd_p = rng.randint(0, 5)
        fwd_mean = rng.uniform(24, 78)
        bwd_mean = rng.uniform(0, 180) if bwd_p else 0.0
        iat_mean = rng.uniform(2000, 24000)
        syn, rst, fin, psh, ack = 3, 1, 0, 0, 2
    elif profile == "SSH-Patator":
        src = rng.choice(_EXTERNAL_SUSPICIOUS)
        dst = rng.choice(_INTERNAL_HOSTS)
        dst_port = 22
        dur_us = rng.uniform(420000, 1350000)
        fwd_p = rng.randint(15, 29)
        bwd_p = rng.randint(14, 28)
        fwd_mean = rng.uniform(80, 170)
        bwd_mean = rng.uniform(100, 210)
        iat_mean = rng.uniform(22000, 82000)
        syn, rst, fin, psh, ack = 1, 0, 1, rng.randint(7, 13), rng.randint(14, 24)
    elif profile == "Bot":
        src = rng.choice(_INTERNAL_HOSTS)
        dst = rng.choice(_EXTERNAL_SUSPICIOUS)
        dst_port = rng.choice([6667, 8080, 8443])
        dur_us = rng.uniform(35000, 195000)
        fwd_p = rng.randint(4, 9)
        bwd_p = rng.randint(2, 6)
        fwd_mean = rng.uniform(55, 115)
        bwd_mean = rng.uniform(45, 140)
        iat_mean = rng.uniform(14000, 44000)
        syn, rst, fin, psh, ack = 1, 1, 1, 2, 5
    else:  # Web Attack - Brute Force
        src = rng.choice(_EXTERNAL_SUSPICIOUS)
        dst = rng.choice(_INTERNAL_HOSTS)
        dst_port = rng.choice([80, 8080, 443])
        dur_us = rng.uniform(90000, 520000)
        fwd_p = rng.randint(7, 16)
        bwd_p = rng.randint(6, 14)
        fwd_mean = rng.uniform(155, 380)
        bwd_mean = rng.uniform(180, 490)
        iat_mean = rng.uniform(12000, 62000)
        syn, rst, fin, psh, ack = 1, 0, 1, 4, 9

    dur_sec = max(dur_us / 1_000_000.0, 1e-4)
    fwd_bytes = int(round(fwd_mean * fwd_p))
    bwd_bytes = int(round(bwd_mean * bwd_p))
    total_p = fwd_p + bwd_p
    total_b = fwd_bytes + bwd_bytes
    iat_std = iat_mean * rng.uniform(0.35, 1.1)

    features = {
        "Destination Port": float(dst_port),
        "Protocol": float(proto_num),
        "Flow Duration": round(dur_us, 2),
        "Total Fwd Packets": float(fwd_p),
        "Total Backward Packets": float(bwd_p),
        "Total Length of Fwd Packets": float(fwd_bytes),
        "Total Length of Bwd Packets": float(bwd_bytes),
        "Fwd Packet Length Max": round(fwd_mean * rng.uniform(1.15, 1.8), 2),
        "Fwd Packet Length Min": round(fwd_mean * rng.uniform(0.25, 0.75), 2),
        "Fwd Packet Length Mean": round(fwd_mean, 2),
        "Bwd Packet Length Max": round(bwd_mean * rng.uniform(1.15, 1.9), 2) if bwd_p else 0.0,
        "Bwd Packet Length Min": round(bwd_mean * rng.uniform(0.2, 0.7), 2) if bwd_p else 0.0,
        "Bwd Packet Length Mean": round(bwd_mean, 2),
        "Flow Bytes/s": round(total_b / dur_sec, 2),
        "Flow Packets/s": round(total_p / dur_sec, 2),
        "Flow IAT Mean": round(iat_mean, 2),
        "Flow IAT Std": round(iat_std, 2),
        "Flow IAT Max": round(iat_mean + iat_std * 1.4, 2),
        "Flow IAT Min": round(max(1.0, iat_mean * 0.15), 2),
        "FIN Flag Count": float(fin if proto_num == 6 else 0),
        "SYN Flag Count": float(syn if proto_num == 6 else 0),
        "RST Flag Count": float(rst if proto_num == 6 else 0),
        "PSH Flag Count": float(psh if proto_num == 6 else 0),
        "ACK Flag Count": float(ack if proto_num == 6 else 0),
        "Average Packet Size": round(total_b / max(1, total_p), 2),
        "Down/Up Ratio": round(bwd_p / max(1, fwd_p), 3),
    }

    return {
        "timestamp": ts_iso,
        "data_source": "demo",
        "src_ip": src,
        "dst_ip": dst,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": proto,
        "protocol_num": proto_num,
        "flow_duration_ms": round(dur_us / 1000.0, 3),
        "fwd_packets": fwd_p,
        "bwd_packets": bwd_p,
        "total_packets": total_p,
        "fwd_bytes": fwd_bytes,
        "bwd_bytes": bwd_bytes,
        "total_bytes": total_b,
        "bytes_per_sec": round(total_b / dur_sec, 2),
        "packets_per_sec": round(total_p / dur_sec, 2),
        "packet_len_mean": round(total_b / max(1, total_p), 2),
        "features_json": features,
    }


def seed_demo_scenario(db: Database, predictor: ModelPredictor, count: int = 85) -> dict[str, Any]:
    """Generate a realistic batch of DEMO DATA flows and run real ML inference on them."""
    rng = random.Random()
    count = max(10, min(300, int(count)))

    session = db.create_session(
        interface_name="DEMO-SIMULATOR",
        interface_display="DEMO MODE (Simulated Traffic — Not Live Capture)",
        data_source="demo",
        feature_compatibility=predictor.get_status().get("live_compatibility", {}).get("status", "unknown"),
        notes="Explicitly generated DEMO DATA scenario for UI walkthrough",
    )

    weights = [
        ("BENIGN", 0.56),
        ("PortScan", 0.12),
        ("DoS Hulk", 0.08),
        ("DDoS", 0.07),
        ("SSH-Patator", 0.06),
        ("Bot", 0.05),
        ("Web Attack - Brute Force", 0.06),
    ]
    profiles = [w[0] for w in weights]
    probs = [w[1] for w in weights]

    now = datetime.now(timezone.utc)
    alerts_created = 0
    total_packets = 0

    for i in range(count):
        # Spread across the last 20 minutes for realistic timeline trends
        minutes_ago = (count - i) / max(1, count) * 20.0
        ts_iso = (now - timedelta(minutes=minutes_ago, seconds=rng.randint(0, 40))).strftime("%Y-%m-%dT%H:%M:%SZ")
        profile = rng.choices(profiles, weights=probs, k=1)[0]
        flow_rec = _build_demo_flow(profile, ts_iso, rng)
        pred = predictor.predict_flow(flow_rec["features_json"])

        alert_payload = None
        if pred.get("should_alert"):
            alert_payload = {
                "threat_category": pred["predicted_category"],
                "risk_level": pred["risk_level"],
                "risk_score": pred["risk_score"],
                "description": f"[DEMO DATA] {pred['description']}",
            }

        res = db.record_flow_detection(flow_rec, pred, alert=alert_payload, session_id=session["id"])
        total_packets += flow_rec["total_packets"]
        if res["alert_uid"]:
            alerts_created += 1

    db.close_session(
        session["id"],
        status="stopped",
        notes=f"Completed DEMO DATA batch ({count} flows, {alerts_created} alerts)",
        packets_captured=total_packets,
        flows_analyzed=count,
        alerts_generated=alerts_created,
    )
    logger.info("Generated DEMO DATA scenario: %d flows, %d alerts", count, alerts_created)
    return {
        "session_uid": session["session_uid"],
        "flows_generated": count,
        "alerts_generated": alerts_created,
        "packets_simulated": total_packets,
        "data_source": "demo",
    }
