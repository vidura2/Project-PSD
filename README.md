# Port Scan Detector

A passive TCP port scan detector built on [Scapy](https://scapy.net/). It watches TCP SYN traffic on a network interface and raises alerts for:

- **Vertical scans** — one source IP hitting many ports on a host, within a configurable time window
- **Horizontal scans** — one source IP hitting many hosts on a network, within a configurable time window

Detection windows are tracked with per-item timestamps, so "unique ports/hosts" genuinely reflects activity in the last `N` seconds — not a lifetime cumulative count.

## Features

- Vertical and horizontal scan detection with independent thresholds
- Real sliding time window (pruned per-packet, not just cleared on alert)
- Per-source alert cooldown to prevent log flooding during an active scan
- Alerts logged to both stdout and a rotating-friendly log file
- IP allowlist (`--ignore`) for known scanners/monitoring hosts

## Requirements

- Python 3.8+
- [Scapy](https://scapy.net/)
- Root / `CAP_NET_RAW` (required to sniff raw packets)

```bash
pip install scapy
```

## Installation

```bash
git clone <this-repo-url>
cd <this-repo>
pip install -r requirements.txt   # or: pip install scapy
```

## Usage

```bash
sudo python3 port_scan_detector.py -i <interface> [options]
```

### Example

```bash
sudo python3 port_scan_detector.py -i eth0 --window 10 --port-threshold 10 --host-threshold 10
```

### Options

| Flag | Default | Description |
|---|---|---|
| `-i, --interface` | *(required)* | Network interface to sniff, e.g. `eth0`, `wlan0` |
| `--window` | `10` | Detection time window in seconds |
| `--port-threshold` | `10` | Unique ports (within window) that trigger a vertical scan alert |
| `--host-threshold` | `10` | Unique hosts (within window) that trigger a horizontal scan alert |
| `--cooldown` | `60` | Minimum seconds between repeated alerts for the same source IP |
| `-l, --log` | `port_scan_alerts.log` | Path to the alert log file |
| `--ignore` | *(none)* | Space-separated list of source IPs to exclude from detection |

Stop the detector with `Ctrl+C`.

## Network Visibility

This tool only sees traffic that physically reaches the interface it's bound to. On a switched network, that means it will see traffic to/from the host it's running on — **not** scans between other hosts on the network — unless you set it up for broader visibility:

- **Single host:** run it on the host you want to protect. It sees scans targeting that machine only.
- **Gateway/router:** run it on the router. It sees scans that cross the gateway (e.g. external → internal).
- **Network-wide:** configure a SPAN/mirror port (or a network tap) on your switch to copy traffic to the interface this tool monitors. Scapy enables promiscuous mode by default, so once mirrored traffic arrives at the NIC, it will be captured.
- **Distributed:** run an instance on multiple hosts and aggregate the log files centrally.

## Limitations

- IPv4 only — TCP-over-IPv6 traffic is not inspected.
- No allowlisting of common false-positive patterns (e.g. CDN/edge server fan-out) beyond the manual `--ignore` list.
- Passive detection only — this tool does not block or respond to scans, it logs and alerts.
- Effectiveness depends entirely on network placement (see above); it cannot detect what it never receives.

## Disclaimer

This is a defensive monitoring tool intended for use on networks and systems you own or are authorized to monitor. Running packet capture on networks without authorization may violate local laws or acceptable-use policies — make sure you have permission before deploying it.

## License

MIT (or your preferred license — update this section as needed).