"""Bidirectional network flow aggregator converting packet metadata to CICIDS2017-compatible features."""
from __future__ import annotations

import math
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

PROTOCOL_MAP = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
}


@dataclass
class PacketMeta:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol_num: int
    length: int
    tcp_flags: int = 0


@dataclass
class _FlowState:
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol_num: int
    start_ts: float
    last_ts: float
    fwd_lengths: list[int] = field(default_factory=list)
    bwd_lengths: list[int] = field(default_factory=list)
    packet_times: list[float] = field(default_factory=list)
    fin_count: int = 0
    syn_count: int = 0
    rst_count: int = 0
    psh_count: int = 0
    ack_count: int = 0

    def add_packet(self, pkt: PacketMeta, is_forward: bool) -> None:
        self.last_ts = max(self.last_ts, pkt.timestamp)
        self.packet_times.append(pkt.timestamp)
        if is_forward:
            self.fwd_lengths.append(pkt.length)
        else:
            self.bwd_lengths.append(pkt.length)

        if pkt.protocol_num == 6:
            flags = pkt.tcp_flags
            if flags & 0x01:
                self.fin_count += 1
            if flags & 0x02:
                self.syn_count += 1
            if flags & 0x04:
                self.rst_count += 1
            if flags & 0x08:
                self.psh_count += 1
            if flags & 0x10:
                self.ack_count += 1

    def finalize(self) -> dict[str, Any]:
        duration_sec = max(self.last_ts - self.start_ts, 1e-4)
        duration_us = duration_sec * 1_000_000.0
        duration_ms = duration_sec * 1_000.0

        fwd_pkts = len(self.fwd_lengths)
        bwd_pkts = len(self.bwd_lengths)
        total_pkts = fwd_pkts + bwd_pkts

        fwd_bytes = int(sum(self.fwd_lengths))
        bwd_bytes = int(sum(self.bwd_lengths))
        total_bytes = fwd_bytes + bwd_bytes

        fwd_max = float(max(self.fwd_lengths)) if fwd_pkts else 0.0
        fwd_min = float(min(self.fwd_lengths)) if fwd_pkts else 0.0
        fwd_mean = float(fwd_bytes / fwd_pkts) if fwd_pkts else 0.0

        bwd_max = float(max(self.bwd_lengths)) if bwd_pkts else 0.0
        bwd_min = float(min(self.bwd_lengths)) if bwd_pkts else 0.0
        bwd_mean = float(bwd_bytes / bwd_pkts) if bwd_pkts else 0.0

        # Inter-arrival times (in microseconds)
        sorted_times = sorted(self.packet_times)
        iats_us = [
            (sorted_times[i] - sorted_times[i - 1]) * 1_000_000.0
            for i in range(1, len(sorted_times))
        ]
        if iats_us:
            iat_mean = sum(iats_us) / len(iats_us)
            iat_var = sum((x - iat_mean) ** 2 for x in iats_us) / len(iats_us)
            iat_std = math.sqrt(max(0.0, iat_var))
            iat_max = max(iats_us)
            iat_min = min(iats_us)
        else:
            iat_mean = iat_std = iat_max = iat_min = 0.0

        bytes_per_sec = float(total_bytes / duration_sec)
        packets_per_sec = float(total_pkts / duration_sec)
        avg_pkt_size = float(total_bytes / total_pkts) if total_pkts else 0.0
        down_up_ratio = float(bwd_pkts / fwd_pkts) if fwd_pkts else 0.0

        protocol_name = PROTOCOL_MAP.get(self.protocol_num, f"IP-{self.protocol_num}")
        ts_iso = datetime.fromtimestamp(self.last_ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

        # Exact canonical CICIDS2017 feature mapping
        features = {
            "Destination Port": float(self.dst_port),
            "Protocol": float(self.protocol_num),
            "Flow Duration": round(duration_us, 2),
            "Total Fwd Packets": float(fwd_pkts),
            "Total Backward Packets": float(bwd_pkts),
            "Total Length of Fwd Packets": float(fwd_bytes),
            "Total Length of Bwd Packets": float(bwd_bytes),
            "Fwd Packet Length Max": round(fwd_max, 2),
            "Fwd Packet Length Min": round(fwd_min, 2),
            "Fwd Packet Length Mean": round(fwd_mean, 2),
            "Bwd Packet Length Max": round(bwd_max, 2),
            "Bwd Packet Length Min": round(bwd_min, 2),
            "Bwd Packet Length Mean": round(bwd_mean, 2),
            "Flow Bytes/s": round(bytes_per_sec, 2),
            "Flow Packets/s": round(packets_per_sec, 2),
            "Flow IAT Mean": round(iat_mean, 2),
            "Flow IAT Std": round(iat_std, 2),
            "Flow IAT Max": round(iat_max, 2),
            "Flow IAT Min": round(iat_min, 2),
            "FIN Flag Count": float(self.fin_count),
            "SYN Flag Count": float(self.syn_count),
            "RST Flag Count": float(self.rst_count),
            "PSH Flag Count": float(self.psh_count),
            "ACK Flag Count": float(self.ack_count),
            "Average Packet Size": round(avg_pkt_size, 2),
            "Down/Up Ratio": round(down_up_ratio, 3),
        }

        return {
            "timestamp": ts_iso,
            "data_source": "live",
            "src_ip": self.src_ip,
            "dst_ip": self.dst_ip,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "protocol": protocol_name,
            "protocol_num": self.protocol_num,
            "flow_duration_ms": round(duration_ms, 3),
            "fwd_packets": fwd_pkts,
            "bwd_packets": bwd_pkts,
            "total_packets": total_pkts,
            "fwd_bytes": fwd_bytes,
            "bwd_bytes": bwd_bytes,
            "total_bytes": total_bytes,
            "bytes_per_sec": round(bytes_per_sec, 2),
            "packets_per_sec": round(packets_per_sec, 2),
            "packet_len_mean": round(avg_pkt_size, 2),
            "features_json": features,
        }


class FlowAggregator:
    """Thread-safe bidirectional 5-tuple flow tracker."""

    def __init__(
        self,
        idle_timeout_sec: float = 5.0,
        active_timeout_sec: float = 15.0,
        max_active_flows: int = 5000,
    ) -> None:
        self.idle_timeout_sec = idle_timeout_sec
        self.active_timeout_sec = active_timeout_sec
        self.max_active_flows = max_active_flows
        self._lock = threading.Lock()
        self._flows: dict[tuple[str, str, int, int, int], _FlowState] = {}
        self._reverse_keys: dict[tuple[str, str, int, int, int], tuple[str, str, int, int, int]] = {}

    def ingest(self, pkt: PacketMeta) -> dict[str, Any] | None:
        """Add a packet; return finalized flow record if terminated (FIN/RST) or aged out."""
        fwd_key = (pkt.src_ip, pkt.dst_ip, pkt.src_port, pkt.dst_port, pkt.protocol_num)
        rev_key = (pkt.dst_ip, pkt.src_ip, pkt.dst_port, pkt.src_port, pkt.protocol_num)
        completed: dict[str, Any] | None = None

        with self._lock:
            if fwd_key in self._flows:
                state = self._flows[fwd_key]
                state.add_packet(pkt, is_forward=True)
                canonical_key = fwd_key
            elif rev_key in self._flows:
                state = self._flows[rev_key]
                state.add_packet(pkt, is_forward=False)
                canonical_key = rev_key
            else:
                if len(self._flows) >= self.max_active_flows:
                    # Evict oldest flow gracefully
                    oldest_key = min(self._flows, key=lambda k: self._flows[k].last_ts)
                    evicted = self._flows.pop(oldest_key)
                    completed = evicted.finalize()

                state = _FlowState(
                    src_ip=pkt.src_ip,
                    dst_ip=pkt.dst_ip,
                    src_port=pkt.src_port,
                    dst_port=pkt.dst_port,
                    protocol_num=pkt.protocol_num,
                    start_ts=pkt.timestamp,
                    last_ts=pkt.timestamp,
                )
                state.add_packet(pkt, is_forward=True)
                self._flows[fwd_key] = state
                canonical_key = fwd_key

            # Flush immediately if TCP connection closed/reset with at least 2 packets or long active duration
            is_tcp_close = pkt.protocol_num == 6 and (pkt.tcp_flags & 0x05) != 0 and (len(state.fwd_lengths) + len(state.bwd_lengths)) >= 2
            is_active_expired = (pkt.timestamp - state.start_ts) >= self.active_timeout_sec
            if (is_tcp_close or is_active_expired) and completed is None:
                self._flows.pop(canonical_key, None)
                completed = state.finalize()

        return completed

    def flush_expired(self, now: float | None = None) -> list[dict[str, Any]]:
        ts = now if now is not None else time.time()
        expired: list[dict[str, Any]] = []
        with self._lock:
            for key in list(self._flows.keys()):
                st = self._flows[key]
                if (ts - st.last_ts) >= self.idle_timeout_sec or (ts - st.start_ts) >= self.active_timeout_sec:
                    expired.append(self._flows.pop(key).finalize())
        return expired

    def flush_all(self) -> list[dict[str, Any]]:
        with self._lock:
            records = [st.finalize() for st in self._flows.values()]
            self._flows.clear()
        return records

    @property
    def active_count(self) -> int:
        with self._lock:
            return len(self._flows)
