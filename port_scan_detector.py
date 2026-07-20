#!/usr/bin/env python3
"""
Passive TCP port scan detector.

Watches TCP SYN traffic and flags

Requires root/CAP_NET_RAW to sniff. Requires scapy (`pip install scapy`).
"""

from scapy.all import IP, TCP, sniff
from collections import defaultdict
from datetime import datetime
import argparse
import logging
import os
import sys
import time


class PortScanDetector:

    def __init__(
        self,
        interface,
        time_window=10,
        port_threshold=10,
        host_threshold=10,
        cooldown=60,
        log_file="port_scan_alerts.log",
        ignore_ips=None,
    ):
        self.interface = interface
        self.time_window = time_window
        self.port_threshold = port_threshold
        self.host_threshold = host_threshold
        self.cooldown = cooldown
        self.ignore_ips = set(ignore_ips or [])

        # source_ip -> {port: last_seen_timestamp}
        # source_ip -> {host: last_seen_timestamp}
        # Using dicts (not plain sets) is what lets us prune by recency
        # instead of only clearing on alert.
        self.source_ports = defaultdict(dict)
        self.source_hosts = defaultdict(dict)

        # source_ip -> alert bookkeeping
        self.alert_stats = defaultdict(
            lambda: {"count": 0, "first_seen": None, "last_seen": None, "last_alert": 0}
        )

        self._setup_logging(log_file)

    # ==================================================
    # Logging
    # ==================================================

    def _setup_logging(self, log_file):
        self.logger = logging.getLogger("PortScanDetector")
        self.logger.setLevel(logging.INFO)
        self.logger.handlers.clear()

        formatter = logging.Formatter(
            "%(asctime)s [%(levelname)s] %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = logging.FileHandler(log_file)
        file_handler.setFormatter(formatter)
        self.logger.addHandler(file_handler)

        stdout_handler = logging.StreamHandler(sys.stdout)
        stdout_handler.setFormatter(formatter)
        self.logger.addHandler(stdout_handler)

    # ==================================================
    # Pruning — this is the piece that makes time_window real
    # ==================================================

    def _prune(self, tracker, source_ip, current_time):
        """Drop entries older than time_window and return the surviving dict."""
        items = tracker[source_ip]
        fresh = {
            key: seen for key, seen in items.items()
            if current_time - seen <= self.time_window
        }
        tracker[source_ip] = fresh
        return fresh

    # ==================================================
    # Alert tracking / cooldown
    # ==================================================

    def _track_alert(self, source_ip):
        current_time = time.time()
        stats = self.alert_stats[source_ip]

        stats["count"] += 1
        stats["last_seen"] = datetime.now().isoformat()
        if stats["first_seen"] is None:
            stats["first_seen"] = datetime.now().isoformat()

        if current_time - stats["last_alert"] < self.cooldown:
            return False

        stats["last_alert"] = current_time
        return True

    def _alert(self, scan_type, source_ip, details):
        if not self._track_alert(source_ip):
            return

        stats = self.alert_stats[source_ip]

        message = f"""
{'=' * 70}
[!] PORT SCAN DETECTED
{'=' * 70}

Scan Type:  {scan_type}
Source IP:  {source_ip}

{details}

Alert Statistics:
    Alert Count: {stats['count']}
    First Seen:  {stats['first_seen']}
    Last Seen:   {stats['last_seen']}

{'=' * 70}
"""
        self.logger.warning(message)

    # ==================================================
    # Packet processing
    # ==================================================

    def process_packet(self, packet):

        if not packet.haslayer(IP) or not packet.haslayer(TCP):
            return

        ip_layer = packet[IP]
        tcp_layer = packet[TCP]

        # SYN set, ACK clear => connection-initiation packet only.
        # This excludes SYN-ACK replies and ordinary established traffic.
        if not (tcp_layer.flags & 0x02):
            return
        if tcp_layer.flags & 0x10:
            return

        source_ip = ip_layer.src
        destination_ip = ip_layer.dst
        destination_port = tcp_layer.dport

        if source_ip in self.ignore_ips:
            return

        current_time = time.time()

        # Record this packet's contribution
        self.source_ports[source_ip][destination_port] = current_time
        self.source_hosts[source_ip][destination_ip] = current_time

        # Prune everything older than time_window BEFORE counting,
        # so counts reflect activity within the window only.
        fresh_ports = self._prune(self.source_ports, source_ip, current_time)
        fresh_hosts = self._prune(self.source_hosts, source_ip, current_time)

        port_count = len(fresh_ports)
        host_count = len(fresh_hosts)

        # --------------------------------------------------
        # Vertical scan: one source -> many ports
        # --------------------------------------------------
        if port_count >= self.port_threshold:
            ports = sorted(fresh_ports.keys())
            self._alert(
                scan_type="VERTICAL PORT SCAN",
                source_ip=source_ip,
                details=(
                    f"Target Host:       {destination_ip}\n"
                    f"Unique Ports:      {port_count}\n"
                    f"Ports:             {ports}\n"
                    f"Time Window:       {self.time_window} seconds"
                ),
            )
            # Reset so we don't re-alert every packet during the cooldown,
            # while still respecting the cooldown itself for the log message.
            self.source_ports[source_ip].clear()

        # --------------------------------------------------
        # Horizontal scan: one source -> many hosts
        # --------------------------------------------------
        if host_count >= self.host_threshold:
            hosts = sorted(fresh_hosts.keys())
            self._alert(
                scan_type="HORIZONTAL PORT SCAN",
                source_ip=source_ip,
                details=(
                    f"Destination Port:  {destination_port}\n"
                    f"Unique Hosts:      {host_count}\n"
                    f"Hosts:             {hosts}\n"
                    f"Time Window:       {self.time_window} seconds"
                ),
            )
            self.source_hosts[source_ip].clear()

    # ==================================================
    # Start monitoring
    # ==================================================

    def start(self):
        self.logger.info("Starting port scan detector")
        self.logger.info(f"Interface: {self.interface}")
        self.logger.info(f"Time window: {self.time_window}s")
        self.logger.info(f"Port threshold: {self.port_threshold}")
        self.logger.info(f"Host threshold: {self.host_threshold}")
        self.logger.info(f"Cooldown: {self.cooldown}s")
        if self.ignore_ips:
            self.logger.info(f"Ignoring: {', '.join(sorted(self.ignore_ips))}")
        self.logger.info("Monitoring TCP SYN packets...")

        sniff(
            iface=self.interface,
            filter="tcp",
            prn=self.process_packet,
            store=False,
        )


def main():
    parser = argparse.ArgumentParser(description="Passive TCP port scan detector")

    parser.add_argument("-i", "--interface", required=True, help="Network interface, e.g. eth0")
    parser.add_argument("--window", type=int, default=10, help="Detection time window in seconds")
    parser.add_argument("--port-threshold", type=int, default=10,
                         help="Unique ports (within window) to trigger a vertical scan alert")
    parser.add_argument("--host-threshold", type=int, default=10,
                         help="Unique hosts (within window) to trigger a horizontal scan alert")
    parser.add_argument("--cooldown", type=int, default=60, help="Alert cooldown per source IP, in seconds")
    parser.add_argument("-l", "--log", default="port_scan_alerts.log", help="Alert log file")
    parser.add_argument("--ignore", nargs="*", default=[], help="Source IPs to exclude from detection (e.g. known scanners/monitors)")

    args = parser.parse_args()

    if os.geteuid() != 0:
        print("[!] This tool needs raw socket access. Try running with sudo.")
        sys.exit(1)

    detector = PortScanDetector(
        interface=args.interface,
        time_window=args.window,
        port_threshold=args.port_threshold,
        host_threshold=args.host_threshold,
        cooldown=args.cooldown,
        log_file=args.log,
        ignore_ips=args.ignore,
    )

    try:
        detector.start()
    except KeyboardInterrupt:
        print("\n[*] Detector stopped.")
    except OSError as e:
        print(f"[!] Failed to start capture on '{args.interface}': {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()