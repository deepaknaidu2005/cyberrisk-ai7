"""Thread-safe Scapy live capture manager (authorized local host monitoring only)."""
from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any

from backend.config import Config
from backend.database import Database
from backend.logger import get_logger
from backend.ml.predictor import ModelPredictor
from backend.monitoring.flow_aggregator import FlowAggregator, PacketMeta
from backend.monitoring.interfaces import list_network_interfaces

logger = get_logger("monitoring.capture")


class CaptureManager:
    """Manages authorized live packet capture, flow aggregation, and ML inference."""

    def __init__(self, db: Database, predictor: ModelPredictor) -> None:
        self.db = db
        self.predictor = predictor
        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._capture_thread: threading.Thread | None = None
        self._flush_thread: threading.Thread | None = None

        self._running = False
        self._session: dict[str, Any] | None = None
        self._interface_id: str | None = None
        self._interface_display: str | None = None
        self._last_error: str | None = None
        self._started_at_monotonic: float = 0.0

        self._packets_captured = 0
        self._flows_analyzed = 0
        self._alerts_generated = 0
        self._mismatched_flows = 0

        self._aggregator = FlowAggregator(
            idle_timeout_sec=Config.FLOW_IDLE_TIMEOUT_SEC,
            active_timeout_sec=Config.FLOW_ACTIVE_TIMEOUT_SEC,
            max_active_flows=Config.CAPTURE_MAX_ACTIVE_FLOWS,
        )
        self._recent_events: deque[dict[str, Any]] = deque(maxlen=40)

    def get_status(self) -> dict[str, Any]:
        with self._lock:
            model_status = self.predictor.get_status()
            compat = model_status.get("live_compatibility", {})
            uptime = round(time.monotonic() - self._started_at_monotonic, 1) if self._running else 0.0
            return {
                "running": self._running,
                "interface_id": self._interface_id,
                "interface_display": self._interface_display,
                "session_uid": self._session["session_uid"] if self._session else None,
                "session_id": self._session["id"] if self._session else None,
                "uptime_sec": uptime,
                "packets_captured": self._packets_captured,
                "active_flows": self._aggregator.active_count,
                "flows_analyzed": self._flows_analyzed,
                "alerts_generated": self._alerts_generated,
                "mismatched_flows": self._mismatched_flows,
                "feature_compatibility": compat.get("status", "unknown"),
                "feature_compatibility_summary": compat.get("summary", ""),
                "last_error": self._last_error,
                "recent_flows": list(self._recent_events),
                "scope_notice": (
                    "Authorized local capture only: inspects network metadata visible to this computer's selected interface."
                ),
            }

    def start(self, interface_id: str, interface_display: str | None = None) -> dict[str, Any]:
        with self._lock:
            if self._running:
                return {"started": False, "error": "Live capture is already running.", "status": self.get_status()}

            # Validate requested interface exists locally
            iface_info = list_network_interfaces()
            valid_ids = {i["id"]: i["name"] for i in iface_info["interfaces"]}
            if interface_id not in valid_ids:
                return {
                    "started": False,
                    "error": f"Selected interface '{interface_id}' is not available on this host.",
                    "status": self.get_status(),
                }
            if not iface_info["scapy_available"]:
                return {
                    "started": False,
                    "error": iface_info.get("error") or "Scapy is not installed; live capture unavailable.",
                    "status": self.get_status(),
                }

            display_name = interface_display or valid_ids[interface_id]
            model_status = self.predictor.get_status()
            compat_status = model_status.get("live_compatibility", {}).get("status", "unknown")

            self._stop_event.clear()
            self._last_error = None
            self._packets_captured = 0
            self._flows_analyzed = 0
            self._alerts_generated = 0
            self._mismatched_flows = 0
            self._recent_events.clear()
            self._aggregator = FlowAggregator(
                idle_timeout_sec=Config.FLOW_IDLE_TIMEOUT_SEC,
                active_timeout_sec=Config.FLOW_ACTIVE_TIMEOUT_SEC,
                max_active_flows=Config.CAPTURE_MAX_ACTIVE_FLOWS,
            )

            self._interface_id = interface_id
            self._interface_display = display_name
            self._session = self.db.create_session(
                interface_name=interface_id,
                interface_display=display_name,
                data_source="live",
                feature_compatibility=compat_status,
                notes="Authorized local host interface monitoring",
            )
            self._running = True
            self._started_at_monotonic = time.monotonic()

            self._capture_thread = threading.Thread(
                target=self._run_sniff_loop, args=(interface_id,), daemon=True, name="cyberrisk-capture"
            )
            self._flush_thread = threading.Thread(
                target=self._run_flush_loop, daemon=True, name="cyberrisk-flush"
            )
            self._capture_thread.start()
            self._flush_thread.start()
            logger.info("Started live capture on interface '%s' (%s)", display_name, self._session["session_uid"])
            return {"started": True, "status": self.get_status()}

    def stop(self) -> dict[str, Any]:
        with self._lock:
            if not self._running:
                return {"stopped": False, "error": "Live capture is not running.", "status": self.get_status()}
            self._stop_event.set()
            session = self._session

        # Join threads briefly outside lock
        if self._capture_thread and self._capture_thread.is_alive():
            self._capture_thread.join(timeout=3.0)
        if self._flush_thread and self._flush_thread.is_alive():
            self._flush_thread.join(timeout=2.0)

        # Final flush of remaining active flows
        remaining = self._aggregator.flush_all()
        for flow_rec in remaining:
            self._process_completed_flow(flow_rec)

        with self._lock:
            self._running = False
            if session:
                self.db.close_session(
                    session["id"],
                    status="error" if self._last_error else "stopped",
                    notes=self._last_error or "Stopped by analyst",
                    packets_captured=self._packets_captured,
                    flows_analyzed=self._flows_analyzed,
                    alerts_generated=self._alerts_generated,
                )
            logger.info(
                "Stopped live capture (%s) | pkts=%d flows=%d alerts=%d",
                session["session_uid"] if session else "?",
                self._packets_captured,
                self._flows_analyzed,
                self._alerts_generated,
            )
            return {"stopped": True, "status": self.get_status()}

    def _run_sniff_loop(self, interface_id: str) -> None:
        try:
            from scapy.all import ICMP, IP, IPv6, TCP, UDP, sniff  # type: ignore

            def _handle_packet(pkt: Any) -> None:
                if self._stop_event.is_set():
                    return
                src_ip = dst_ip = ""
                proto_num = 0
                src_port = dst_port = 0
                tcp_flags = 0

                if IP in pkt:
                    ip_layer = pkt[IP]
                    src_ip = str(ip_layer.src)
                    dst_ip = str(ip_layer.dst)
                    proto_num = int(ip_layer.proto)
                elif IPv6 in pkt:
                    ip6 = pkt[IPv6]
                    src_ip = str(ip6.src)
                    dst_ip = str(ip6.dst)
                    proto_num = int(ip6.nh)
                else:
                    return

                if TCP in pkt:
                    src_port = int(pkt[TCP].sport)
                    dst_port = int(pkt[TCP].dport)
                    tcp_flags = int(pkt[TCP].flags)
                    proto_num = 6
                elif UDP in pkt:
                    src_port = int(pkt[UDP].sport)
                    dst_port = int(pkt[UDP].dport)
                    proto_num = 17
                elif ICMP in pkt:
                    proto_num = 1

                meta = PacketMeta(
                    timestamp=float(getattr(pkt, "time", time.time())),
                    src_ip=src_ip,
                    dst_ip=dst_ip,
                    src_port=src_port,
                    dst_port=dst_port,
                    protocol_num=proto_num,
                    length=int(len(pkt)),
                    tcp_flags=tcp_flags,
                )
                with self._lock:
                    self._packets_captured += 1

                completed = self._aggregator.ingest(meta)
                if completed is not None:
                    self._process_completed_flow(completed)

            sniff(
                iface=interface_id,
                prn=_handle_packet,
                store=False,
                stop_filter=lambda _: self._stop_event.is_set(),
                timeout=None,
            )
        except PermissionError as exc:
            msg = (
                "Insufficient permissions to capture live packets. On Windows ensure Npcap is installed "
                f"and run CyberRisk AI as Administrator. ({exc})"
            )
            self._handle_capture_error(msg)
        except Exception as exc:  # noqa: BLE001
            msg = (
                f"Live capture error on interface '{interface_id}': {exc}. "
                "Verify Npcap is installed and you have capture privileges on this host."
            )
            self._handle_capture_error(msg)

    def _handle_capture_error(self, message: str) -> None:
        logger.error(message)
        with self._lock:
            self._last_error = message
            self._running = False
            self._stop_event.set()
            if self._session:
                self.db.close_session(
                    self._session["id"],
                    status="error",
                    notes=message,
                    packets_captured=self._packets_captured,
                    flows_analyzed=self._flows_analyzed,
                    alerts_generated=self._alerts_generated,
                )

    def _run_flush_loop(self) -> None:
        while not self._stop_event.wait(timeout=2.0):
            expired = self._aggregator.flush_expired()
            for flow_rec in expired:
                self._process_completed_flow(flow_rec)
            with self._lock:
                if self._session and self._running:
                    self.db.update_session_counters(
                        self._session["id"],
                        self._packets_captured,
                        self._flows_analyzed,
                        self._alerts_generated,
                    )

    def _process_completed_flow(self, flow_rec: dict[str, Any]) -> None:
        try:
            pred = self.predictor.predict_flow(flow_rec["features_json"])
            alert_payload = None
            if pred.get("should_alert"):
                alert_payload = {
                    "threat_category": pred["predicted_category"],
                    "risk_level": pred["risk_level"],
                    "risk_score": pred["risk_score"],
                    "description": pred["description"],
                }

            session_id = self._session["id"] if self._session else None
            stored = self.db.record_flow_detection(flow_rec, pred, alert=alert_payload, session_id=session_id)

            with self._lock:
                self._flows_analyzed += 1
                if pred.get("inference_status") != "completed":
                    self._mismatched_flows += 1
                if stored["alert_uid"]:
                    self._alerts_generated += 1

                self._recent_events.appendleft(
                    {
                        "flow_uid": stored["flow_uid"],
                        "timestamp": flow_rec["timestamp"],
                        "src_ip": flow_rec["src_ip"],
                        "dst_ip": flow_rec["dst_ip"],
                        "dst_port": flow_rec["dst_port"],
                        "protocol": flow_rec["protocol"],
                        "total_packets": flow_rec["total_packets"],
                        "total_bytes": flow_rec["total_bytes"],
                        "predicted_category": pred["predicted_category"],
                        "risk_level": pred["risk_level"],
                        "risk_score": pred["risk_score"],
                        "anomaly_score": pred["anomaly_score"],
                        "inference_status": pred["inference_status"],
                        "data_source": "live",
                    }
                )
        except Exception as exc:  # noqa: BLE001
            logger.exception("Failed to analyze/store captured flow: %s", exc)
