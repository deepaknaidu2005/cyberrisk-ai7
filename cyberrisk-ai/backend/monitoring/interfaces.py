"""Enumerate local network interfaces safely using Scapy and psutil."""
from __future__ import annotations

import socket
from typing import Any

from backend.logger import get_logger

logger = get_logger("monitoring.interfaces")


def list_network_interfaces() -> dict[str, Any]:
    """Return available local interfaces with capture-readiness diagnostics."""
    interfaces: list[dict[str, Any]] = []
    scapy_available = False
    npcap_detected = False
    error_note: str | None = None

    # First check psutil stats for friendly status and IP addresses
    psutil_stats: dict[str, Any] = {}
    psutil_addrs: dict[str, list[str]] = {}
    try:
        import psutil

        psutil_stats = psutil.net_if_stats()
        for name, addrs in psutil.net_if_addrs().items():
            ipv4_list = [a.address for a in addrs if a.family == socket.AF_INET]
            if ipv4_list:
                psutil_addrs[name] = ipv4_list
    except Exception as exc:  # noqa: BLE001
        logger.debug("psutil interface inspection skipped: %s", exc)

    try:
        from scapy.all import conf, get_if_list  # type: ignore

        scapy_available = True
        try:
            npcap_detected = bool(getattr(conf, "use_pcap", False))
        except Exception:  # noqa: BLE001
            npcap_detected = False

        if hasattr(conf, "ifaces") and conf.ifaces:
            seen: set[str] = set()
            for iface_id, iface_obj in conf.ifaces.items():
                raw_name = str(getattr(iface_obj, "network_name", None) or iface_id)
                if raw_name in seen:
                    continue
                seen.add(raw_name)
                friendly = str(
                    getattr(iface_obj, "description", None)
                    or getattr(iface_obj, "name", None)
                    or raw_name
                )
                ip_addr = str(getattr(iface_obj, "ip", "") or "")
                mac_addr = str(getattr(iface_obj, "mac", "") or "")

                # Match psutil stats by name/description substring
                is_up = True
                speed_mbps = None
                for p_name, p_stat in psutil_stats.items():
                    if p_name.lower() in friendly.lower() or p_name.lower() in str(getattr(iface_obj, "name", "")).lower():
                        is_up = bool(p_stat.isup)
                        speed_mbps = int(p_stat.speed) if p_stat.speed else None
                        if not ip_addr and p_name in psutil_addrs:
                            ip_addr = psutil_addrs[p_name][0]
                        break

                is_loopback = (
                    "loopback" in friendly.lower()
                    or ip_addr.startswith("127.")
                    or raw_name.lower().startswith("lo")
                )
                interfaces.append(
                    {
                        "id": raw_name,
                        "name": friendly,
                        "ip": ip_addr or "No IPv4",
                        "mac": mac_addr or "—",
                        "is_up": is_up,
                        "speed_mbps": speed_mbps,
                        "is_loopback": is_loopback,
                        "has_ip": bool(ip_addr and ip_addr != "0.0.0.0"),
                    }
                )
        else:
            for raw_name in get_if_list():
                interfaces.append(
                    {
                        "id": raw_name,
                        "name": raw_name,
                        "ip": psutil_addrs.get(raw_name, ["No IPv4"])[0],
                        "mac": "—",
                        "is_up": True,
                        "speed_mbps": None,
                        "is_loopback": "lo" in raw_name.lower(),
                        "has_ip": raw_name in psutil_addrs,
                    }
                )
    except Exception as exc:  # noqa: BLE001
        error_note = f"Scapy live capture library unavailable: {exc}"
        logger.warning(error_note)
        # Fallback listing via psutil so UI remains honest and informative
        for p_name, p_stat in psutil_stats.items():
            ip_val = psutil_addrs.get(p_name, ["No IPv4"])[0]
            interfaces.append(
                {
                    "id": p_name,
                    "name": p_name,
                    "ip": ip_val,
                    "mac": "—",
                    "is_up": bool(p_stat.isup),
                    "speed_mbps": int(p_stat.speed) if p_stat.speed else None,
                    "is_loopback": "loopback" in p_name.lower() or ip_val.startswith("127."),
                    "has_ip": p_name in psutil_addrs,
                }
            )

    # Sort: active non-loopback interfaces with IPv4 first
    interfaces.sort(
        key=lambda i: (
            not i["is_up"],
            i["is_loopback"],
            not i["has_ip"],
            i["name"].lower(),
        )
    )

    return {
        "interfaces": interfaces,
        "scapy_available": scapy_available,
        "npcap_detected": npcap_detected,
        "scope_notice": (
            "Monitoring is strictly limited to authorized traffic visible to this host's selected interface. "
            "It cannot inspect other devices' private traffic on a Wi-Fi network."
        ),
        "error": error_note,
    }
