"""Canonical CICIDS2017 feature schema, alias mapping, and strict validation layer.

Key engineering safeguard:
- CICIDS2017 CSV files contain 78+ CICFlowMeter features, many with leading whitespace
  or subtly inconsistent naming across files.
- A lightweight live Scapy flow aggregator can accurately compute a core subset of
  bidirectional flow features (LIVE_COMPATIBLE_FEATURES).
- If a model is trained on features NOT supplied by live capture (e.g., all 78 raw
  CICIDS2017 columns), validate_features_for_inference() REFUSES to silently impute
  zeros or run mismatched inference. It returns an explicit mismatch report so the UI
  can warn the analyst honestly.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any

import numpy as np

# 24 core CICIDS2017 bidirectional flow features genuinely computable from live packets
LIVE_COMPATIBLE_FEATURES: list[str] = [
    "Destination Port",
    "Protocol",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "Average Packet Size",
    "Down/Up Ratio",
]

# Feature units/descriptions for UI documentation
FEATURE_METADATA: dict[str, dict[str, str]] = {
    "Destination Port": {"unit": "port", "source": "TCP/UDP header", "desc": "Target service port number"},
    "Protocol": {"unit": "IANA#", "source": "IP header", "desc": "IP protocol number (6=TCP, 17=UDP, 1=ICMP)"},
    "Flow Duration": {"unit": "µs", "source": "Packet timestamps", "desc": "Total bidirectional flow duration in microseconds"},
    "Total Fwd Packets": {"unit": "pkts", "source": "Flow tracker", "desc": "Packets sent from initiator to responder"},
    "Total Backward Packets": {"unit": "pkts", "source": "Flow tracker", "desc": "Packets sent from responder to initiator"},
    "Total Length of Fwd Packets": {"unit": "bytes", "source": "IP payload len", "desc": "Total bytes in forward direction"},
    "Total Length of Bwd Packets": {"unit": "bytes", "source": "IP payload len", "desc": "Total bytes in backward direction"},
    "Fwd Packet Length Max": {"unit": "bytes", "source": "Packet sizes", "desc": "Largest forward packet length"},
    "Fwd Packet Length Min": {"unit": "bytes", "source": "Packet sizes", "desc": "Smallest forward packet length"},
    "Fwd Packet Length Mean": {"unit": "bytes", "source": "Packet sizes", "desc": "Average forward packet length"},
    "Bwd Packet Length Max": {"unit": "bytes", "source": "Packet sizes", "desc": "Largest backward packet length"},
    "Bwd Packet Length Min": {"unit": "bytes", "source": "Packet sizes", "desc": "Smallest backward packet length"},
    "Bwd Packet Length Mean": {"unit": "bytes", "source": "Packet sizes", "desc": "Average backward packet length"},
    "Flow Bytes/s": {"unit": "B/s", "source": "Derived", "desc": "Throughput in bytes per second"},
    "Flow Packets/s": {"unit": "pkt/s", "source": "Derived", "desc": "Packet rate per second"},
    "Flow IAT Mean": {"unit": "µs", "source": "Inter-arrival", "desc": "Mean time between consecutive packets"},
    "Flow IAT Std": {"unit": "µs", "source": "Inter-arrival", "desc": "Std deviation of packet inter-arrival times"},
    "Flow IAT Max": {"unit": "µs", "source": "Inter-arrival", "desc": "Maximum packet inter-arrival time"},
    "Flow IAT Min": {"unit": "µs", "source": "Inter-arrival", "desc": "Minimum packet inter-arrival time"},
    "FIN Flag Count": {"unit": "count", "source": "TCP flags", "desc": "Number of packets with FIN flag set"},
    "SYN Flag Count": {"unit": "count", "source": "TCP flags", "desc": "Number of packets with SYN flag set"},
    "RST Flag Count": {"unit": "count", "source": "TCP flags", "desc": "Number of packets with RST flag set"},
    "PSH Flag Count": {"unit": "count", "source": "TCP flags", "desc": "Number of packets with PSH flag set"},
    "ACK Flag Count": {"unit": "count", "source": "TCP flags", "desc": "Number of packets with ACK flag set"},
    "Average Packet Size": {"unit": "bytes", "source": "Derived", "desc": "Mean size across all packets in flow"},
    "Down/Up Ratio": {"unit": "ratio", "source": "Derived", "desc": "Backward packets divided by forward packets"},
}

# Known CICIDS2017 CSV header aliases (normalized lowercase -> canonical)
_ALIAS_MAP: dict[str, str] = {
    "dst port": "Destination Port",
    "destination port": "Destination Port",
    "protocol": "Protocol",
    "flow duration": "Flow Duration",
    "tot fwd pkts": "Total Fwd Packets",
    "total fwd packets": "Total Fwd Packets",
    "tot bwd pkts": "Total Backward Packets",
    "total backward packets": "Total Backward Packets",
    "totlen fwd pkts": "Total Length of Fwd Packets",
    "total length of fwd packets": "Total Length of Fwd Packets",
    "totlen bwd pkts": "Total Length of Bwd Packets",
    "total length of bwd packets": "Total Length of Bwd Packets",
    "fwd pkt len max": "Fwd Packet Length Max",
    "fwd packet length max": "Fwd Packet Length Max",
    "fwd pkt len min": "Fwd Packet Length Min",
    "fwd packet length min": "Fwd Packet Length Min",
    "fwd pkt len mean": "Fwd Packet Length Mean",
    "fwd packet length mean": "Fwd Packet Length Mean",
    "bwd pkt len max": "Bwd Packet Length Max",
    "bwd packet length max": "Bwd Packet Length Max",
    "bwd pkt len min": "Bwd Packet Length Min",
    "bwd packet length min": "Bwd Packet Length Min",
    "bwd pkt len mean": "Bwd Packet Length Mean",
    "bwd packet length mean": "Bwd Packet Length Mean",
    "flow byts/s": "Flow Bytes/s",
    "flow bytes/s": "Flow Bytes/s",
    "flow pkts/s": "Flow Packets/s",
    "flow packets/s": "Flow Packets/s",
    "flow iat mean": "Flow IAT Mean",
    "flow iat std": "Flow IAT Std",
    "flow iat max": "Flow IAT Max",
    "flow iat min": "Flow IAT Min",
    "fin flag cnt": "FIN Flag Count",
    "fin flag count": "FIN Flag Count",
    "syn flag cnt": "SYN Flag Count",
    "syn flag count": "SYN Flag Count",
    "rst flag cnt": "RST Flag Count",
    "rst flag count": "RST Flag Count",
    "psh flag cnt": "PSH Flag Count",
    "psh flag count": "PSH Flag Count",
    "ack flag cnt": "ACK Flag Count",
    "ack flag count": "ACK Flag Count",
    "pkt size avg": "Average Packet Size",
    "average packet size": "Average Packet Size",
    "down/up ratio": "Down/Up Ratio",
    "label": "Label",
}

# Normalize strange Unicode hyphens/encoding quirks found in CICIDS2017 CSVs
LABEL_NORMALIZATION: dict[str, str] = {
    "benign": "BENIGN",
    "portscan": "PortScan",
    "ddos": "DDoS",
    "dos hulk": "DoS Hulk",
    "dos goldeneye": "DoS GoldenEye",
    "dos slowloris": "DoS Slowloris",
    "dos slowhttptest": "DoS Slowhttptest",
    "ftp-patator": "FTP-Patator",
    "ssh-patator": "SSH-Patator",
    "bot": "Bot",
    "infiltration": "Infiltration",
    "heartbleed": "Heartbleed",
    "web attack \x96 brute force": "Web Attack - Brute Force",
    "web attack \u2013 brute force": "Web Attack - Brute Force",
    "web attack - brute force": "Web Attack - Brute Force",
    "web attack \x96 xss": "Web Attack - XSS",
    "web attack \u2013 xss": "Web Attack - XSS",
    "web attack - xss": "Web Attack - XSS",
    "web attack \x96 sql injection": "Web Attack - Sql Injection",
    "web attack \u2013 sql injection": "Web Attack - Sql Injection",
    "web attack - sql injection": "Web Attack - Sql Injection",
}


def canonicalize_column_name(col: str) -> str:
    cleaned = " ".join(str(col).replace("\ufeff", "").strip().split())
    return _ALIAS_MAP.get(cleaned.lower(), cleaned)


def canonicalize_label(raw_label: str) -> str:
    cleaned = " ".join(str(raw_label).replace("\ufffd", "-").strip().split())
    lowered = cleaned.lower()
    if lowered in LABEL_NORMALIZATION:
        return LABEL_NORMALIZATION[lowered]
    if "web attack" in lowered:
        if "brute" in lowered:
            return "Web Attack - Brute Force"
        if "xss" in lowered:
            return "Web Attack - XSS"
        if "sql" in lowered:
            return "Web Attack - Sql Injection"
    return cleaned


@dataclass
class ValidationResult:
    compatible: bool
    status: str  # 'compatible' | 'incompatible'
    missing_features: list[str] = field(default_factory=list)
    invalid_features: list[str] = field(default_factory=list)
    extra_features: list[str] = field(default_factory=list)
    ordered_values: list[float] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "compatible": self.compatible,
            "status": self.status,
            "missing_features": self.missing_features,
            "invalid_features": self.invalid_features,
            "extra_features": self.extra_features,
            "reason": self.reason,
        }


def check_schema_compatibility(expected_features: list[str], provided_features: list[str] | None = None) -> dict[str, Any]:
    """Compare a model's expected feature schema against live-capture capabilities."""
    live_set = set(provided_features if provided_features is not None else LIVE_COMPATIBLE_FEATURES)
    expected_set = set(expected_features)

    missing = [f for f in expected_features if f not in live_set]
    matched = [f for f in expected_features if f in live_set]
    extra = sorted(live_set - expected_set)

    compatible = len(missing) == 0 and len(expected_features) > 0
    if compatible:
        summary = f"All {len(expected_features)} model features map directly to live flow capture outputs."
    else:
        summary = (
            f"Feature mismatch: live capture does not supply {len(missing)} of {len(expected_features)} "
            f"required model features. Live inference is blocked to prevent inaccurate predictions."
        )

    return {
        "compatible": compatible,
        "status": "compatible" if compatible else "incompatible_schema",
        "expected_count": len(expected_features),
        "matched_count": len(matched),
        "missing_features": missing,
        "matched_features": matched,
        "extra_live_features": extra,
        "summary": summary,
        "feature_matrix": [
            {
                "name": feat,
                "available_live": feat in live_set,
                "unit": FEATURE_METADATA.get(feat, {}).get("unit", "num"),
                "source": FEATURE_METADATA.get(feat, {}).get("source", "Dataset CSV"),
                "description": FEATURE_METADATA.get(feat, {}).get("desc", "Extended CICIDS2017 feature"),
            }
            for feat in expected_features
        ],
    }


def validate_features_for_inference(
    feature_dict: dict[str, Any],
    expected_features: list[str],
) -> ValidationResult:
    """Strictly validate and order a single flow's features prior to ML inference."""
    if not expected_features:
        return ValidationResult(
            compatible=False,
            status="incompatible",
            reason="Active model schema is empty or unavailable.",
        )

    # Canonicalize incoming keys safely
    normalized: dict[str, Any] = {canonicalize_column_name(k): v for k, v in feature_dict.items()}
    missing: list[str] = []
    invalid: list[str] = []
    ordered: list[float] = []

    for feat in expected_features:
        if feat not in normalized or normalized[feat] is None:
            missing.append(feat)
            continue
        raw_val = normalized[feat]
        try:
            fval = float(raw_val)
        except (TypeError, ValueError):
            invalid.append(f"{feat} (non-numeric: {raw_val!r})")
            continue
        if not math.isfinite(fval):
            invalid.append(f"{feat} (non-finite: {raw_val!r})")
            continue
        if feat in ("Flow Duration", "Total Fwd Packets", "Total Backward Packets", "Flow Bytes/s", "Flow Packets/s") and fval < 0:
            invalid.append(f"{feat} (negative: {fval})")
            continue
        ordered.append(fval)

    extra = sorted(set(normalized.keys()) - set(expected_features))

    if missing or invalid:
        parts = []
        if missing:
            parts.append(f"Missing {len(missing)} required feature(s): {', '.join(missing[:5])}")
        if invalid:
            parts.append(f"Invalid {len(invalid)} feature value(s): {', '.join(invalid[:4])}")
        return ValidationResult(
            compatible=False,
            status="incompatible",
            missing_features=missing,
            invalid_features=invalid,
            extra_features=extra,
            reason="; ".join(parts),
        )

    return ValidationResult(
        compatible=True,
        status="compatible",
        extra_features=extra,
        ordered_values=ordered,
        reason="Validated exact feature names, order, and numeric integrity.",
    )


def ordered_matrix(ordered_values: list[float]) -> np.ndarray:
    return np.asarray([ordered_values], dtype=np.float64)
