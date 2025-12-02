# WatchTower – Python Network Intrusion Detection System (IDS)

WatchTower is a lightweight, real-time **Network Intrusion Detection System (IDS)** written in Python.
It monitors live network traffic, analyses packet behaviour, and detects suspicious patterns such as:

- SYN flood–like activity  
- Port scanning attempts  
- ARP spoofing (possible Man-in-the-Middle)  
- High-volume abnormal behaviour

It is designed for learning, defensive cybersecurity practice, and lightweight monitoring on Linux systems (e.g. Kali).

---

## Features

### 🛡️ Real-Time Packet Capture
- Uses **Scapy** to sniff packets directly from the network interface.
- Shows live packet summaries with timestamps using **rich** for coloured terminal output.

### 🔍 Detection Modules

- **SYN Flood Detection**  
  Tracks SYN packets per source IP within a rolling time window.

- **Port Scan Detection**  
  Tracks unique destination ports contacted by a single IP to spot scan behaviour.

- **ARP Spoofing Detection**  
  Monitors IP → MAC mappings and alerts if a single IP suddenly maps to different MAC addresses.

- **Sliding Time-Window Analysis**  
  Adjustable thresholds and time windows for more or less aggressive detection.

### 🧾 Structured Alert Logging

All alerts are written to:

```text
logs/watchtower_alerts.jsonl
