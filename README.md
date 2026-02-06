# PacketGuard - Network Intrusion Detection System (NIDS)

PacketGuard is a lightweight, signature-based Intrusion Detection System (NIDS) written in Python. It utilizes raw socket manipulation (via Scapy) to analyze live network traffic and detect common reconnaissance attacks used by adversaries, including Stealth TCP scans.

## 🚀 Capabilities

* **Real-Time Packet Sniffing:** Monitors incoming and outgoing traffic on a specified network interface (Wi-Fi/Ethernet).
* **Signature Detection:** Identifies malicious TCP flag patterns:
    * **SYN Flood/Scan:** Detects rapid synchronization requests indicating open port scanning.
    * **NULL Scan:** Identifies packets with no flags set (a common method to bypass firewalls).
    * **XMAS Scan:** Detects packets with FIN, PSH, and URG flags set (illegal state used for OS fingerprinting).
* **Forensic Logging:** Automatically records timestamped alerts to `nids_alerts.log` for post-incident analysis.

## 🛠️ Technology Stack

* **Python 3.x**
* **Scapy:** For packet dissection and flag analysis.
* **Logging:** For persistent alert storage.

## ⚙️ Installation

1.  Clone the repository:
    ```bash
    git clone [https://github.com/YourUsername/PacketGuard-NIDS.git](https://github.com/YourUsername/PacketGuard-NIDS.git)
    cd PacketGuard-NIDS
    ```

2.  Create a virtual environment & install dependencies:
    ```bash
    python -m venv venv
    source venv/bin/activate
    pip install -r requirements.txt
    ```

## 💻 Usage

**Note:** Sniffing network traffic requires Root/Administrator privileges.

1.  **Configure the Interface:**
    Open `packet_guard.py` and ensure the `INTERFACE` variable matches your active network card (e.g., `wlo1`, `eth0`, or `lo`).

2.  **Run the NIDS:**
    ```bash
    sudo ./venv/bin/python packet_guard.py
    ```

3.  **Simulate an Attack (for testing):**
    From a separate terminal (or machine), run a stealth scan against your IP:
    ```bash
    # Test XMAS Scan Detection
    sudo nmap -sX -p 80 <YOUR_IP_ADDRESS>
    ```

