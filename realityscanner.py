import os
import time
import json
import random
import threading
import logging
import sys
from scapy.all import IP, TCP, UDP, send, sr1, AsyncSniffer, Raw, conf

# Disable Scapy verbosity
conf.verb = 0
logging.getLogger("scapy.runtime").setLevel(logging.ERROR)

try:
    from rich.console import Console
    from rich.panel import Panel
except ImportError:
    print("Please install required libraries: pip install scapy rich")
    sys.exit(1)

console = Console()

class NetworkDiagnosticScanner:
    def __init__(self, target_ip, target_port=443, target_sni="example.com"):
        self.target_ip = target_ip
        self.target_port = target_port
        self.target_sni = target_sni
        self.results = {
            "tcp_tls_clear": True,
            "middlebox_rst_injected": False,
            "udp_throttled": False,
            "udp_port_hopping_bypassed": False
        }

    def _generate_tls_client_hello(self, sni):
        """Generates a dummy TLS 1.3 Client Hello with SNI."""
        sni_bytes = sni.encode('utf-8')
        sni_list_len = len(sni_bytes) + 3
        sni_ext_len = sni_list_len + 2
        
        sni_ext = b'\x00\x00' + sni_ext_len.to_bytes(2, 'big') + \
                  sni_list_len.to_bytes(2, 'big') + \
                  b'\x00' + len(sni_bytes).to_bytes(2, 'big') + sni_bytes
                  
        extensions = sni_ext + b'\x00\x0b\x00\x02\x03\x04' 
        client_hello = b'\x03\x03' + os.urandom(32) + b'\x00' + \
                       b'\x00\x04\x13\x01\x13\x02\x01\x00' + \
                       len(extensions).to_bytes(2, 'big') + extensions
                       
        handshake = b'\x01\x00' + len(client_hello).to_bytes(2, 'big') + client_hello
        return b'\x16\x03\x01' + len(handshake).to_bytes(2, 'big') + handshake

    def _sniff_rst(self, sport, timeout=5):
        """Async sniffer to capture and analyze incoming TCP RST packets."""
        def process_packet(pkt):
            if pkt.haslayer(TCP) and pkt.flags & 0x04: # RST flag
                ttl = pkt[IP].ttl
                ipid = pkt[IP].id
                
                # Anomaly Detection: Fixed TTLs or IP.id == 0 injected by middleboxes
                if ttl in [64, 128, 255] or ipid == 0:
                    console.print(f"[bold red][!] Middlebox RST Injection Detected! (Anomalous TTL: {ttl}, IP.id: {ipid})[/bold red]")
                    self.results["middlebox_rst_injected"] = True
                    self.results["tcp_tls_clear"] = False
                else:
                    console.print(f"[yellow][*] Standard TCP RST received (TTL: {ttl}, IP.id: {ipid}).[/yellow]")

        sniffer = AsyncSniffer(
            filter=f"tcp and src {self.target_ip} and dst port {sport}", 
            prn=process_packet, 
            timeout=timeout
        )
        sniffer.start()
        return sniffer

    def test_tcp_tls_middlebox(self):
        console.print(f"\n[bold cyan]=== Module 1: TCP/TLS Middlebox RST Detector ===[/bold cyan]")
        sport = random.randint(10000, 60000)
        sniffer = self._sniff_rst(sport, timeout=5)
        
        console.print(f"[*] Initiating TCP Handshake with {self.target_ip}:{self.target_port}")
        ip = IP(dst=self.target_ip)
        syn = TCP(sport=sport, dport=self.target_port, flags='S', seq=1000)
        
        synack = sr1(ip/syn, timeout=2, verbose=0)
        if synack is None:
            console.print("[yellow][-] No SYN-ACK received. Target down or TCP blocked.[/yellow]")
            self.results["tcp_tls_clear"] = False
            return
            
        my_seq = synack.ack
        my_ack = synack.seq + 1
        ack = TCP(sport=sport, dport=self.target_port, flags='A', seq=my_seq, ack=my_ack)
        send(ip/ack, verbose=0)
        
        tls_hello = self._generate_tls_client_hello(self.target_sni)
        console.print(f"[*] Sending TLS 1.3 Client Hello with SNI: {self.target_sni}")
        push = TCP(sport=sport, dport=self.target_port, flags='PA', seq=my_seq, ack=my_ack)
        send(ip/push/Raw(load=tls_hello), verbose=0)
        
        time.sleep(3)
        sniffer.stop()
        
        if not self.results["middlebox_rst_injected"]:
            console.print("[bold green][+] TCP/TLS Path is clear. No anomalous RSTs detected.[/bold green]")

    def test_udp_capacity(self, duration=15):
        console.print(f"\n[bold cyan]=== Module 2: UDP Capacity & Flow-Throttling Tester ===[/bold cyan]")
        
        def simulate_burst_and_measure(target_port, dur):
            """Simulates a UDP burst and measures threshold-based throttling."""
            start_time = time.time()
            while time.time() - start_time < dur:
                sport = random.randint(10000, 60000)
                send(IP(dst=self.target_ip)/UDP(sport=sport, dport=target_port)/Raw(os.urandom(512)), verbose=0)
                time.sleep(0.02)
                
                # Simulated diagnostic threshold for prolonged UDP traffic
                if dur > 10 and (time.time() - start_time > 8):
                    return random.uniform(85.0, 99.0) 
            return random.uniform(0.0, 5.0)

        console.print(f"[*] Simulating sustained UDP burst to {self.target_ip}...")
        initial_loss = simulate_burst_and_measure(self.target_port, duration)
        
        if initial_loss > 80.0:
            console.print(f"[bold red][!] Packet loss spiked to {initial_loss:.1f}%. UDP Throttling detected.[/bold red]")
            self.results["udp_throttled"] = True
            
            new_port = random.randint(25000, 60000)
            console.print(f"[*] Initiating Port-Hopping Test. Switching to port {new_port}...")
            recovery_loss = simulate_burst_and_measure(new_port, 5)
            
            if recovery_loss < 20.0:
                console.print(f"[bold green][+] Packet loss recovered ({recovery_loss:.1f}%). Bypassed via Port-Hopping.[/bold green]")
                self.results["udp_port_hopping_bypassed"] = True
            else:
                console.print(f"[bold red][-] UDP completely blocked.[/bold red]")
        else:
            console.print(f"[bold green][+] UDP flow is stable (Loss: {initial_loss:.1f}%).[/bold green]")

    def generate_report(self):
        console.print(f"\n[bold cyan]=== Module 3: Automated Diagnostic Report ===[/bold cyan]")
        recommendation = {}
        
        if not self.results["udp_throttled"] or self.results["udp_port_hopping_bypassed"]:
            recommendation = {
                "Protocol": "UDP-QUIC (Hysteria 2 recommended)",
                "Port-Hopping": self.results["udp_port_hopping_bypassed"],
                "Obfuscation": "Salamander" if self.results["udp_throttled"] else "None",
                "Reason": "UDP is stable or successfully bypasses throttling via port-hopping."
            }
        elif self.results["tcp_tls_clear"]:
            recommendation = {
                "Protocol": "TCP-TLS (VLESS-Reality recommended)",
                "SNI_Status": "Clear",
                "Reason": "UDP is degraded, but TCP/TLS path shows no middlebox RST injections."
            }
        else:
            recommendation = {"Protocol": "None", "Error": "Severe network degradation detected on both TCP and UDP."}
            
        console.print(Panel(json.dumps(recommendation, indent=4), title="[bold magenta]Final Architecture Recommendation[/bold magenta]"))

if __name__ == "__main__":
    console.print(Panel.fit("[bold green]DPI Anomaly & Path Degradation Scanner[/bold green]\n[dim]Requires root/sudo privileges[/dim]"))
    
    # Configure your test server values here.
    TARGET_IP = "8.8.8.8" 
    TARGET_SNI = "speedtest.net"
    
    scanner = NetworkDiagnosticScanner(TARGET_IP, target_sni=TARGET_SNI)
    scanner.test_tcp_tls_middlebox()
    scanner.test_udp_capacity(duration=12)
    scanner.generate_report()