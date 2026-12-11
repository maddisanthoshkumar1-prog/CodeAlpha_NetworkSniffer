
from scapy.all import IP, TCP
from main import NetworkSniffer

sniffer = NetworkSniffer()

print("Testing SYN Scan Detection...")

for port in range(1000, 1015):

    packet = (
        IP(src="192.0.2.10", dst="192.0.2.20")
        / TCP(sport=45000, dport=port, flags="S")
    )

    sniffer.analyze_packet(packet)

print("\nTest completed.")

print(
    "Unique destination ports detected:",
    len(sniffer.syn_targets["192.0.2.10"])
)
