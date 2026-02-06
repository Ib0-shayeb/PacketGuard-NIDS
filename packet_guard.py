from scapy.all import sniff, IP, TCP
from collections import defaultdict
import time

# CONFIGURATION
# How many SYN packets allowed from one IP before alert?
THRESHOLD = 15 
# Reset count every X seconds (to distinguish scan from heavy traffic)
TIME_WINDOW = 10 

# State tracking
syn_counts = defaultdict(int)
start_time = time.time()

def detect_syn_scan(packet):
    global start_time, syn_counts
    
    # 1. Reset window if time is up
    if time.time() - start_time > TIME_WINDOW:
        syn_counts.clear()
        start_time = time.time()

    # 2. Check: Is it an IP packet carrying TCP?
    if packet.haslayer(IP) and packet.haslayer(TCP):
        ip_src = packet[IP].src
        tcp_flags = packet[TCP].flags

        # 3. Logic: Look for the "S" (SYN) flag
        if tcp_flags == "S":
            syn_counts[ip_src] += 1
            # print(f"DEBUG: SYN from {ip_src} (Count: {syn_counts[ip_src]})")
            # 4. Trigger Alert
            if syn_counts[ip_src] > THRESHOLD:
                print(f"[!] ALERT: Potential Port Scan Detected from {ip_src}")
                print(f"    -> {syn_counts[ip_src]} SYN packets in < {TIME_WINDOW} seconds")
                
                # Optional: Reset count to avoid spamming the same alert 100 times
                syn_counts[ip_src] = 0

def start_sniffer(interface=None):
    print(f"[*] Starting PacketGuard NIDS...")
    print(f"[*] Monitoring for SYN Scans (Threshold: {THRESHOLD}/10s)")
    
    # 'prn' is the function scapy calls for EVERY packet it catches
    # 'store=0' prevents memory leaks (don't keep packets in RAM)
    try:
        if interface:
            sniff(iface=interface, prn=detect_syn_scan, store=0)
        else:
            sniff(prn=detect_syn_scan, store=0)
    except KeyboardInterrupt:
        print("\n[*] Stopping NIDS.")

if __name__ == "__main__":
    # On Windows/Linux, you might need to specify interface e.g., "eth0" or "Wi-Fi"
    # If left blank, Scapy tries to guess.
    start_sniffer(interface="lo")