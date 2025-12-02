from collections import defaultdict
from datetime import datetime, timezone, timedelta
from rich.console import Console
from scapy.layers.inet import TCP, IP
from scapy.layers.l2 import ARP
from .logger import log_alert

console = Console()

class ThreatDetector:
    def __init__(self):
        self.syn_timestamps = defaultdict(list)
        self.port_history = defaultdict(set)

        self.arp_table = {}

        self.window_seconds = 10
        self.syn_threshold = 50
        self.portscan_threshold = 20

        self.last_cleanup = datetime.now(timezone.utc)

    def _cleanup_old(self):
        now = datetime.now(timezone.utc)
        if (now - self.last_cleanup).seconds < self.window_seconds:
            return
        
        self.last_cleanup = now
        cutoff = now - timedelta(seconds=self.window_seconds)

        for src, times in list(self.syn_timestamps.items()):
            new_times = [t for t in times if t > cutoff]
            if new_times:
                self.syn_timestamps[src] = new_times
            else:
                del self.syn_timestamps[src]


    def analyse(self, packet):
        self._cleanup_old()

        if packet.haslayer(TCP) and packet.haslayer(IP):
            self._handle_tcp(packet)

        if packet.haslayer(ARP):
            self._handle_arp(packet)

    
    def _handle_tcp(self, packet):
        ip_layer = packet[IP]
        tcp_layer = packet[TCP]

        src_ip = ip_layer.src
        dst_port = tcp_layer.dport
        flags = tcp_layer.flags

        if flags & 0x02:
            now = datetime.now(timezone.utc)
            self.syn_timestamps[src_ip].append(now)
            self.port_history[src_ip].add(dst_port)

            if len(self.syn_timestamps[src_ip]) > self.syn_threshold:
                msg = f"ALERT: Possible SYN flood from {src_ip}"
                console.print(f"[bold red]{msg}[/bold red]")
                log_alert("syn_flood", {
                    "ip": src_ip,
                    "syn_count_window": len(self.syn_timestamps[src_ip]),
                    "window_seconds": self.window_seconds,
                })

            if len(self.port_history[src_ip]) > self.portscan_threshold:
                msg = f"ALERT: Possible port scan from {src_ip} (ports seen : {len(self.port_history[src_ip])})"
                console.print(f"[bold yellow]{msg}[/bold yellow]")
                log_alert("port_scan", {
                    "ip": src_ip,
                    "unique_ports_window": len(self.port_history[src_ip]),
                    "window_seconds": self.window_seconds,
                })



    def _handle_arp(self, packet):
        ip = packet.psrc
        mac = packet.hwsrc

        if ip in self.arp_table and self.arp_table[ip] != mac:
            msg = f"ARP SPOOFING SUSPECTED for {ip}: {self.arp_table[ip]} -> {mac}"
            console.print(f"[bold red]{msg}[/bold red]")
            log_alert("arp_spoofing", {
                "ip": ip,
                "old_mac": self.arp_table[ip],
                "new_mac": mac,
            })

            self.arp_table[ip] = mac          