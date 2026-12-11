# Network Sniffer using Python and Scapy

A Python-based Network Sniffer that captures and analyzes network packets in real time. It identifies network protocols, tracks source and destination IP addresses, monitors TCP/UDP ports, detects possible SYN scanning activity, and generates PCAP and JSON reports.

## Features

- **Real-Time Packet Capture:** Captures network packets using Scapy.
- **Protocol Identification:** Identifies TCP, UDP, DNS, ICMP, ARP, IPv4, and IPv6 traffic.
- **IP Address Tracking:** Tracks source and destination IP addresses.
- **Port Analysis:** Monitors TCP and UDP source and destination ports.
- **DNS Analysis:** Identifies DNS queries and responses.
- **SYN Scan Detection:** Detects a possible SYN scan based on multiple unique destination ports from a source IP.
- **Payload Preview:** Displays a limited preview of packet payload data.
- **Traffic Summary:** Displays protocol distribution, top IP addresses, and destination ports.
- **PCAP Export:** Saves captured packets for further analysis in Wireshark.
- **JSON Report:** Exports packet details and analysis results in JSON format.

## Technologies Used

- Python
- Scapy
- Npcap
- Wireshark
- JSON

## Project Structure

```text
CodeAlpha_NetworkSniffer45/
│
├── main.py
├── test_syn.py
├── requirements.txt
├── README.md
├── .gitignore
├── capture.pcap
└── traffic_report.json
```

## Installation and Setup

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR_USERNAME/Network-Sniffer.git
cd Network-Sniffer
```

### 2. Create a Virtual Environment

```bash
py -m venv .venv
```

### 3. Activate the Virtual Environment

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 4. Install Dependencies

```bash
pip install -r requirements.txt
```

### 5. Install Npcap

Install Npcap on Windows to enable packet capturing.

Official website: https://npcap.com/

## How to Run

Start packet capture:

```bash
py main.py
```

Capture a specific number of packets:

```bash
py main.py -c 100
```

Capture TCP traffic only:

```bash
py main.py -f tcp
```

Capture UDP traffic only:

```bash
py main.py -f udp
```

Stop continuous capture using:

```text
CTRL + C
```

## Output Files

The application generates:

| File | Description |
|---|---|
| `capture.pcap` | Captured network packets |
| `traffic_report.json` | Detailed packet analysis report |

The PCAP file can be opened using Wireshark for deeper packet inspection.

## SYN Scan Detection

The project includes a basic SYN scan detection mechanism.

It tracks TCP SYN-only packets and counts unique destination ports for each source IP address. When the count reaches 15 unique ports, the application generates a security alert.

This is a heuristic detection method and does not independently confirm malicious activity.

## Testing

Run the local SYN detection test:

```bash
py test_syn.py
```

The test creates synthetic TCP SYN packets locally without transmitting them over the network.

## Learning Outcomes

Through this project, I gained practical experience in:

- Network packet analysis.
- TCP/IP and UDP protocols.
- DNS traffic inspection.
- Python network programming.
- Basic network security monitoring.
- Packet capture and analysis using Wireshark.
- Exporting network traffic reports.

## Disclaimer

This project is developed for educational purposes and authorized network monitoring only. Capture network traffic only on systems and networks where you have permission.

## Author

Santhosh Kumar Maddi

Cybersecurity Student | Python Developer

GitHub: https://github.commaddisanthoshkumar1/-prog