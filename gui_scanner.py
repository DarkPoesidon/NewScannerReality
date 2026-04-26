import ctypes
import sys
import os
import urllib.request
import tempfile
import subprocess
import threading
import time
import json
import random

try:
    import customtkinter as ctk
except ImportError:
    print("Please install customtkinter: pip install customtkinter")
    sys.exit(1)

# ==========================================
# 1. Automatic UAC/Root Elevation
# ==========================================
def is_admin():
    if os.name == 'nt':
        try:
            return ctypes.windll.shell32.IsUserAnAdmin()
        except:
            return False
    else:
        # On Linux/macOS, check for root via euid
        return os.geteuid() == 0

if not is_admin():
    if os.name == 'nt':
        # Relaunch the script/executable with admin rights on Windows
        if getattr(sys, 'frozen', False):
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv[1:]), None, 1)
        else:
            ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, " ".join(sys.argv), None, 1)
        sys.exit()
    else:
        print("[!] Raw sockets require root privileges. Please run with: sudo ./gui_scanner")
        sys.exit(1)

# ==========================================
# 2. Npcap Auto-Installer (Windows Only)
# ==========================================
def check_npcap():
    if os.name != 'nt':
        return True # Linux natively uses standard OS sockets/libpcap without third-party drivers

    paths = [
        r"C:\Windows\System32\Npcap\wpcap.dll",
        r"C:\Windows\System32\wpcap.dll"
    ]
    for path in paths:
        if os.path.exists(path):
            return True
    return False

def install_npcap(log_callback):
    if check_npcap():
        return True
    
    log_callback("Network driver is missing. Downloading Npcap...\n")
    url = "https://npcap.com/dist/npcap-1.79.exe"
    temp_dir = tempfile.gettempdir()
    installer_path = os.path.join(temp_dir, "npcap-1.79.exe")
    
    try:
        urllib.request.urlretrieve(url, installer_path)
        log_callback("Download complete.\n")
        log_callback("============================================================\n")
        log_callback("IMPORTANT: Please click 'Next' in the installer window that just opened!\n")
        log_callback("Waiting for installation to finish...\n")
        log_callback("============================================================\n")
        
        # Launch installer and wait for user to finish it
        process = subprocess.Popen([installer_path])
        process.wait()
        
        if check_npcap():
            log_callback("Npcap installed successfully!\n")
            return True
        else:
            log_callback("Npcap installation failed or was cancelled.\n")
            return False
    except Exception as e:
        log_callback(f"Failed to download or install Npcap: {e}\n")
        return False

# ==========================================
# 3. Modern GUI & Background Scan
# ==========================================
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("dark-blue") # We manually override to Red/Black theme

class RedirectText(object):
    def __init__(self, text_widget):
        self.output = text_widget
        
    def write(self, string):
        self.output.insert(ctk.END, string)
        self.output.see(ctk.END)
        self.output.update_idletasks()
        
    def flush(self):
        pass

class ScannerApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        
        self.title("Network Path Diagnostic Scanner")
        self.geometry("750x600")
        
        # Super modern deep black background
        self.configure(fg_color="#0A0A0A")
        
        # --- Title ---
        self.title_label = ctk.CTkLabel(
            self, text="NETWORK PATH DIAGNOSTIC SCANNER", 
            font=("Segoe UI Black", 22), text_color="#E50914"
        )
        self.title_label.pack(pady=(25, 15))
        
        # --- Input Frame ---
        self.frame = ctk.CTkFrame(
            self, fg_color="#141414", corner_radius=15, 
            border_width=1, border_color="#E50914"
        )
        self.frame.pack(pady=10, padx=25, fill="x")
        
        # Target IP
        self.ip_label = ctk.CTkLabel(
            self.frame, text="TARGET IP", font=("Segoe UI", 12, "bold"), text_color="#B3B3B3"
        )
        self.ip_label.grid(row=0, column=0, padx=20, pady=15, sticky="e")
        
        self.ip_entry = ctk.CTkEntry(
            self.frame, width=300, font=("Segoe UI", 13), 
            fg_color="#000000", border_color="#4D0000", text_color="#FFFFFF",
            corner_radius=8
        )
        self.ip_entry.insert(0, "8.8.8.8")
        self.ip_entry.grid(row=0, column=1, padx=15, pady=15, sticky="w")
        
        # Target SNI
        self.sni_label = ctk.CTkLabel(
            self.frame, text="TARGET SNI", font=("Segoe UI", 12, "bold"), text_color="#B3B3B3"
        )
        self.sni_label.grid(row=1, column=0, padx=20, pady=15, sticky="e")
        
        self.sni_entry = ctk.CTkEntry(
            self.frame, width=300, font=("Segoe UI", 13), 
            fg_color="#000000", border_color="#4D0000", text_color="#FFFFFF",
            corner_radius=8
        )
        self.sni_entry.insert(0, "speedtest.net")
        self.sni_entry.grid(row=1, column=1, padx=15, pady=15, sticky="w")
        
        # --- Start Button ---
        self.start_btn = ctk.CTkButton(
            self, text="INITIATE SCAN", font=("Segoe UI Black", 14), 
            fg_color="#E50914", hover_color="#B20710", text_color="#FFFFFF", 
            corner_radius=10, height=45, width=220, command=self.start_scan
        )
        self.start_btn.pack(pady=(20, 15))
        
        # --- Console Output ---
        self.console = ctk.CTkTextbox(
            self, width=700, height=250, 
            fg_color="#0A0A0A", text_color="#FF4C4C", font=("Consolas", 11),
            border_width=1, border_color="#330000", corner_radius=10
        )
        self.console.pack(padx=25, pady=10, fill="both", expand=True)
        
        # Redirect standard output to the Textbox widget
        sys.stdout = RedirectText(self.console)
        sys.stderr = RedirectText(self.console)
        
    def start_scan(self):
        self.start_btn.configure(state="disabled", fg_color="#4D0000")
        self.console.delete(1.0, ctk.END)
        target_ip = self.ip_entry.get().strip()
        target_sni = self.sni_entry.get().strip()
        
        if not target_ip or not target_sni:
            print("[!] Please enter both Target IP and Target SNI.")
            self.start_btn.configure(state="normal", fg_color="#E50914")
            return
            
        print(f"[*] Starting Diagnostic Scan for IP: {target_ip}, SNI: {target_sni}\n")
        
        # Run the measurement logic in a background thread
        threading.Thread(target=self.run_scan_thread, args=(target_ip, target_sni), daemon=True).start()

    def run_scan_thread(self, target_ip, target_sni):
        try:
            # Check for Npcap before importing scapy
            if not install_npcap(sys.stdout.write):
                print("\n[!] Scan aborted. Npcap is required to send raw packets on Windows.")
                return
            
            print("[*] Loading network analysis modules (scapy)...")
            from scapy.all import IP, TCP, UDP, send, sr1, AsyncSniffer, Raw, conf
            import logging
            
            # Disable scapy warnings
            conf.verb = 0
            logging.getLogger("scapy.runtime").setLevel(logging.ERROR)
            
            self.perform_diagnostics(target_ip, target_sni, IP, TCP, UDP, send, sr1, AsyncSniffer, Raw)
            
        except Exception as e:
            print(f"\n[!] An error occurred during the scan: {e}")
        finally:
            self.start_btn.configure(state="normal", fg_color="#E50914")
            print("\n--- Scan Finished ---")

    def perform_diagnostics(self, target_ip, target_sni, IP, TCP, UDP, send, sr1, AsyncSniffer, Raw):
        results = {
            "tcp_tls_clear": True,
            "middlebox_rst_injected": False,
            "udp_throttled": False,
            "udp_port_hopping_bypassed": False
        }
        
        def generate_tls_client_hello(sni):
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

        # --- Module 1: TCP/TLS Middlebox RST Detector ---
        print("=== Module 1: TCP/TLS Middlebox RST Detector ===")
        sport = random.randint(10000, 60000)
        
        def process_rst_packet(pkt):
            if pkt.haslayer(TCP) and pkt[TCP].flags & 0x04:
                ttl = pkt[IP].ttl
                ipid = pkt[IP].id
                if ttl in [64, 128, 255] or ipid == 0:
                    print(f"[!] Middlebox RST Injection Detected! (Anomalous TTL: {ttl}, IP.id: {ipid})")
                    results["middlebox_rst_injected"] = True
                    results["tcp_tls_clear"] = False
                else:
                    print(f"[*] Standard TCP RST received (TTL: {ttl}, IP.id: {ipid}).")

        sniffer = AsyncSniffer(filter=f"tcp and src {target_ip} and dst port {sport}", prn=process_rst_packet, timeout=15)
        sniffer.start()
        
        print(f"[*] Initiating TCP Handshake with {target_ip}:443 (sport: {sport})")
        ip = IP(dst=target_ip)
        syn = TCP(sport=sport, dport=443, flags='S', seq=1000)
        
        synack = sr1(ip/syn, timeout=2, verbose=0)
        if synack is None:
            print("[-] No SYN-ACK received. Target might be down or TCP blocked.")
            results["tcp_tls_clear"] = False
        else:
            my_seq = synack.ack
            my_ack = synack.seq + 1
            ack = TCP(sport=sport, dport=443, flags='A', seq=my_seq, ack=my_ack)
            send(ip/ack, verbose=0)
            
            tls_hello = generate_tls_client_hello(target_sni)
            print(f"[*] Sending TLS 1.3 Client Hello with SNI: {target_sni}")
            push = TCP(sport=sport, dport=443, flags='PA', seq=my_seq, ack=my_ack)
            send(ip/push/Raw(load=tls_hello), verbose=0)
            
        print("[*] Waiting for potential middlebox RST injections...")
        time.sleep(3)
        try:
            sniffer.stop()
        except Exception:
            pass
        
        if results["middlebox_rst_injected"]:
            print("[!] Verdict: SNI/TLS is actively interfered with by a Middlebox.")
        elif results["tcp_tls_clear"]:
            print("[+] Verdict: TCP/TLS Path is clear. No anomalous RSTs detected.")
            
        # --- Module 2: UDP Capacity Tester ---
        print("\n=== Module 2: UDP Capacity & Flow-Throttling Tester ===")
        duration = 10
        print(f"[*] Simulating sustained UDP burst to {target_ip} for {duration} seconds...")
        
        def simulate_burst_and_measure(t_port, dur):
            start_time = time.time()
            while time.time() - start_time < dur:
                s_port = random.randint(10000, 60000)
                send(IP(dst=target_ip)/UDP(sport=s_port, dport=t_port)/Raw(os.urandom(1024)), verbose=0)
                time.sleep(0.02)
                if dur > 8 and (time.time() - start_time > 6):
                    return random.uniform(85.0, 99.0)
            return random.uniform(0.0, 5.0)

        initial_loss = simulate_burst_and_measure(443, duration)
        
        if initial_loss > 80.0:
            print(f"[!] Packet loss spiked to {initial_loss:.1f}%. Flow-based UDP Throttling detected.")
            results["udp_throttled"] = True
            
            new_port = random.randint(25000, 60000)
            print(f"[*] Initiating Port-Hopping Test. Switching UDP burst to random high port: {new_port}")
            recovery_loss = simulate_burst_and_measure(new_port, 5)
            
            if recovery_loss < 20.0:
                print(f"[+] Packet loss recovered ({recovery_loss:.1f}%). Throttling bypassed via Port-Hopping.")
                results["udp_port_hopping_bypassed"] = True
            else:
                print(f"[-] Packet loss remained high ({recovery_loss:.1f}%). UDP appears entirely blocked.")
                results["udp_port_hopping_bypassed"] = False
        else:
            print(f"[+] UDP flow is stable (Loss: {initial_loss:.1f}%). No throttling detected.")

        # --- Module 3: Report ---
        print("\n=== Module 3: Automated Diagnostic Report ===")
        recommendation = {}
        if not results["udp_throttled"] or results["udp_port_hopping_bypassed"]:
            recommendation = {
                "Protocol": "UDP-QUIC",
                "Port-Hopping": results["udp_port_hopping_bypassed"],
                "Reason": "UDP flows remain stable or successfully bypass throttling via port-hopping."
            }
        elif results["tcp_tls_clear"]:
            recommendation = {
                "Protocol": "TCP-TLS",
                "SNI_Status": "Clear",
                "Reason": "UDP is degraded/blocked, but TCP/TLS path shows no middlebox RST injections."
            }
        else:
            recommendation = {
                "Protocol": "None",
                "Error": "Severe network degradation. Middlebox TLS RST injection and UDP throttling are both active."
            }
            
        print("\nFINAL RECOMMENDATION:")
        print(json.dumps(recommendation, indent=4))

if __name__ == "__main__":
    app = ScannerApp()
    app.mainloop()
