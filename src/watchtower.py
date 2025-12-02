from datetime import datetime
from rich.console import Console
from scapy.all import sniff
from .detectors import ThreatDetector

console = Console()
detector = ThreatDetector()


def packet_handler(packet):
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    console.print(f"[cyan]{timestamp}[/cyan] [blue]Packet:[/blue] {packet.summary()}")
    detector.analyse(packet)


def start(interface=None):
    console.print("[bold green]WatchTower started. Monitoring traffic...[/bold green]")
    sniff(iface=interface, prn=packet_handler, store=False)


if __name__ == "__main__":
    start()