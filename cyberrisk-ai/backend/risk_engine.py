"""Risk assessment engine converting ML outputs into understandable SOC risk levels.

Uses accurate security terminology:
- Threat classification (known pattern matching via supervised models)
- Anomaly detection (statistical deviation via Isolation Forest)
- Never labels every anomaly as a confirmed cyberattack.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

# Baseline severity weights per recognized CICIDS2017 category (0..100)
CATEGORY_SEVERITY: dict[str, int] = {
    "BENIGN": 0,
    "PortScan": 45,
    "Bot": 70,
    "FTP-Patator": 62,
    "SSH-Patator": 65,
    "Brute Force": 65,
    "Web Attack - Brute Force": 68,
    "Web Attack - XSS": 72,
    "Web Attack - Sql Injection": 85,
    "Web Attack": 72,
    "Infiltration": 88,
    "Heartbleed": 90,
    "DoS Slowloris": 74,
    "DoS Slowhttptest": 74,
    "DoS Hulk": 78,
    "DoS GoldenEye": 76,
    "DDoS": 86,
    "DoS / DDoS": 80,
    "Anomalous Traffic (Unclassified)": 40,
    "Unknown (Feature Mismatch)": 0,
}

CATEGORY_DESCRIPTIONS: dict[str, str] = {
    "BENIGN": "Traffic matches baseline normal flow characteristics.",
    "PortScan": "Rapid probing across multiple destination ports detected in flow pattern; may indicate reconnaissance activity.",
    "DoS Hulk": "High-rate HTTP request pattern resembling resource-exhaustion denial-of-service behavior.",
    "DoS GoldenEye": "Elevated concurrent HTTP keep-alive activity resembling GoldenEye DoS patterns.",
    "DoS Slowloris": "Long-lived slow HTTP connection pattern consistent with Slowloris-style exhaustion.",
    "DoS Slowhttptest": "Abnormally slow HTTP header/body transfer pattern requiring availability review.",
    "DDoS": "Sustained high-volume packet flood pattern consistent with distributed denial-of-service traffic.",
    "FTP-Patator": "Repeated short authentication attempts targeting FTP service.",
    "SSH-Patator": "Repeated short connection attempts targeting SSH service; review for brute-force activity.",
    "Bot": "Periodic outbound flow signature resembling automated command-and-control beaconing.",
    "Web Attack - Brute Force": "Repeated web authentication requests indicating potential credential stuffing or brute force.",
    "Web Attack - XSS": "HTTP flow characteristics resembling cross-site scripting probe patterns.",
    "Web Attack - Sql Injection": "HTTP flow characteristics matching known SQL injection traffic signatures.",
    "Infiltration": "Unusual lateral or outbound data transfer pattern resembling post-compromise activity.",
    "Heartbleed": "Abnormal TLS heartbeat-sized flow pattern resembling CVE-2014-0160 probing.",
    "Anomalous Traffic (Unclassified)": (
        "Statistical deviation detected by Isolation Forest without a confirmed attack signature. "
        "Treated as suspicious activity requiring analyst review, not a confirmed cyberattack."
    ),
}


@dataclass(frozen=True)
class RiskAssessment:
    risk_level: str
    risk_score: float
    is_suspicious: bool
    status_label: str
    category: str
    description: str
    should_alert: bool


def assess_risk(
    predicted_label: str,
    model_confidence: Optional[float],
    is_anomaly: Optional[bool],
    anomaly_score_norm: Optional[float],
    inference_status: str = "completed",
    models_agree: bool = True,
) -> RiskAssessment:
    """Compute risk level, numeric score (0-100), and alert recommendation."""
    if inference_status != "completed":
        return RiskAssessment(
            risk_level="Normal",
            risk_score=0.0,
            is_suspicious=False,
            status_label="Unanalyzed",
            category="Unknown (Feature Mismatch)",
            description=(
                "Live ML inference was skipped because captured flow features did not match "
                "the active model schema. No automated risk classification was performed."
            ),
            should_alert=False,
        )

    conf = float(model_confidence) if model_confidence is not None else 0.0
    anom_score = float(anomaly_score_norm) if anomaly_score_norm is not None else 0.0
    anom_flag = bool(is_anomaly)
    normalized_label = (predicted_label or "BENIGN").strip()

    # Case 1: Supervised models classify as BENIGN
    if normalized_label.upper() == "BENIGN":
        if anom_flag:
            # Never call every anomaly a confirmed attack!
            score = round(min(69.0, 28.0 + anom_score * 0.40), 1)
            if score >= 55.0:
                level = "Medium Risk"
                should_alert = True
            else:
                level = "Low Risk"
                should_alert = False
            return RiskAssessment(
                risk_level=level,
                risk_score=score,
                is_suspicious=True,
                status_label="Suspicious",
                category="Anomalous Traffic (Unclassified)",
                description=CATEGORY_DESCRIPTIONS["Anomalous Traffic (Unclassified)"],
                should_alert=should_alert,
            )

        score = round(min(22.0, anom_score * 0.25), 1)
        return RiskAssessment(
            risk_level="Normal",
            risk_score=score,
            is_suspicious=False,
            status_label="Normal",
            category="BENIGN",
            description=CATEGORY_DESCRIPTIONS["BENIGN"],
            should_alert=False,
        )

    # Case 2: Supervised model classifies a known suspicious/threat category
    base_sev = CATEGORY_SEVERITY.get(normalized_label, 65)
    agreement_bonus = 6.0 if models_agree else -8.0
    anomaly_bonus = 10.0 if anom_flag else 0.0
    score = base_sev * (0.65 + 0.35 * max(0.0, min(1.0, conf))) + anomaly_bonus + agreement_bonus
    score = round(max(15.0, min(100.0, score)), 1)

    if score >= 85.0:
        level = "Critical"
    elif score >= 68.0:
        level = "High Risk"
    elif score >= 45.0:
        level = "Medium Risk"
    else:
        level = "Low Risk"

    base_desc = CATEGORY_DESCRIPTIONS.get(
        normalized_label,
        f"Flow pattern matched '{normalized_label}' classification profile; analyst verification recommended.",
    )
    consensus_note = (
        " Random Forest and XGBoost classifications align."
        if models_agree
        else " Note: supervised models disagreed on exact label; review recommended."
    )
    if anom_flag:
        consensus_note += " Isolation Forest also flagged statistical deviation."

    return RiskAssessment(
        risk_level=level,
        risk_score=score,
        is_suspicious=True,
        status_label="Suspicious",
        category=normalized_label,
        description=base_desc + consensus_note,
        should_alert=level in ("Medium Risk", "High Risk", "Critical"),
    )


def overall_posture_from_counts(level_counts: dict[str, int], total_flows: int) -> dict[str, object]:
    """Summarize current system risk posture from stored detection counts."""
    if total_flows == 0:
        return {
            "status": "No Data",
            "score": 0,
            "summary": "No flows analyzed yet for the selected data source.",
        }

    critical = level_counts.get("Critical", 0)
    high = level_counts.get("High Risk", 0)
    medium = level_counts.get("Medium Risk", 0)
    low = level_counts.get("Low Risk", 0)

    weighted = (critical * 100 + high * 75 + medium * 45 + low * 18) / max(1, total_flows)
    # Escalate posture gently if absolute critical/high alerts exist
    score = min(100, round(weighted * 2.4 + (12 if critical > 0 else 0) + (6 if high > 0 else 0)))

    if critical >= 3 or score >= 75:
        status = "Critical"
        summary = f"{critical} critical and {high} high-risk flows detected requiring immediate analyst review."
    elif critical >= 1 or high >= 3 or score >= 50:
        status = "High Risk"
        summary = f"Elevated suspicious activity observed ({high} high-risk, {critical} critical)."
    elif high >= 1 or medium >= 3 or score >= 25:
        status = "Medium Risk"
        summary = f"Moderate suspicious or anomalous patterns detected ({medium} medium-risk flows)."
    elif low >= 1 or score >= 8:
        status = "Low Risk"
        summary = "Minor anomalous activity observed; overall posture remains controlled."
    else:
        status = "Normal"
        summary = "Traffic profile aligns with baseline normal activity."

    return {"status": status, "score": score, "summary": summary}
