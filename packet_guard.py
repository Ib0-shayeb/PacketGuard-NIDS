from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time
import logging

# CONFIGURATION
INTERFACE = "lo"  # Change to "lo" if testing locally
TIME_WINDOW = 10
THRESHOLD = 15

# SETUP LOGGING (Forensics standard)
logging.basicConfig(filename='nids_alerts.log', level=logging.INFO, 
                    format='%(asctime)s - %(message)s')

# State tracking
ip_counts = defaultdict(int)
start_time = time.time()

def detect_scan(packet):
    global start_time, ip_counts
    
    # Reset window
    if time.time() - start_time > TIME_WINDOW:
        ip_counts.clear()
        start_time = time.time()

    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip_src = packet[IP].src
        # Scapy represents flags as a combined object. 
        # We convert it to a string to check specifically.
        # F=Fin, S=Syn, R=Rst, P=Push, A=Ack, U=Urg, E=Ece, C=Cwr
        flags = packet[TCP].flags
        
        attack_type = None

        # 1. DETECT NULL SCAN (No flags set)
        if flags == 0: 
            attack_type = "NULL Scan"
        
        # 2. DETECT XMAS SCAN (FIN, PSH, URG set)
        # Represents "0x29" in hex. 
        elif flags == "FPU": 
            attack_type = "XMAS Scan"
            
        # 3. DETECT SYN SCAN (Only SYN set)
        elif flags == "S":
            attack_type = "SYN Scan"

        # If we found a suspicious signature
        if attack_type:
            # We track "Bad Packets" per IP, regardless of type
            ip_counts[ip_src] += 1
            
            # XMAS and NULL are rare/illegal. Alert immediately or on low threshold.
            # SYN is common, so we wait for the threshold.
            if attack_type in ["XMAS Scan", "NULL Scan"] or ip_counts[ip_src] > THRESHOLD:
                alert_msg = f"ALERT: {attack_type} detected from {ip_src} (Count: {ip_counts[ip_src]})"
                
                # Print to console (Real-time)
                print(f"[!] {alert_msg}")
                
                # Write to disk (Forensics)
                logging.info(alert_msg)
                
                # Reset to avoid log spam
                if ip_counts[ip_src] > THRESHOLD:
                    ip_counts[ip_src] = 0

if __name__ == "__main__":
    print(f"[*] Starting PacketGuard Advanced NIDS...")
    print(f"[*] Interface: {INTERFACE}")
    print(f"[*] Logs saved to: nids_alerts.log")
    
    try:
        sniff(iface=INTERFACE, prn=detect_scan, store=0)
    except KeyboardInterrupt:
        print("\n[*] Stopping NIDS.")