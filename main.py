
import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timezone

from scapy.all import (
    sniff,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    ARP,
    DNS,
    DNSQR,
    Raw,
    wrpcap,
    get_if_list,
)


class NetworkSniffer:

    def __init__(self):
        self.syn_targets = {}
        self.packets = []
        self.packet_records = []
        self.protocol_count = Counter()
        self.source_ips = Counter()
        self.destination_ips = Counter()
        self.destination_ports = Counter()
        self.packet_number = 0

    # Identify packet protocol
    def get_protocol(self, packet):

        if ARP in packet:
            return "ARP"

        elif DNS in packet:
            return "DNS"

        elif TCP in packet:
            return "TCP"

        elif UDP in packet:
            return "UDP"

        elif ICMP in packet:
            return "ICMP"

        elif IPv6 in packet:
            return "IPv6"

        elif IP in packet:
            return "IP"

        return "OTHER"

    # Extract payload preview
    def get_payload(self, packet):

        if Raw in packet:
            data = bytes(packet[Raw].load[:48])
            return data.decode("utf-8", errors="replace")

        return ""

    # Analyze captured packets
    def analyze_packet(self, packet):

        self.packet_number += 1

        protocol = self.get_protocol(packet)
        self.protocol_count[protocol] += 1

        record = {
            "packet_number": self.packet_number,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "protocol": protocol,
            "source_ip": "Unknown",
            "destination_ip": "Unknown",
            "source_port": None,
            "destination_port": None,
            "payload_preview": ""
        }

        # IPv4 analysis
        if IP in packet:

            record["source_ip"] = packet[IP].src
            record["destination_ip"] = packet[IP].dst

            self.source_ips[packet[IP].src] += 1
            self.destination_ips[packet[IP].dst] += 1

        # IPv6 analysis
        elif IPv6 in packet:

            record["source_ip"] = packet[IPv6].src
            record["destination_ip"] = packet[IPv6].dst

        # TCP analysis
        if TCP in packet:

            record["source_port"] = packet[TCP].sport
            record["destination_port"] = packet[TCP].dport
            record["tcp_flags"] = str(packet[TCP].flags)

            self.destination_ports[packet[TCP].dport] += 1

            # SYN Scan Detection
            if IP in packet and int(packet[TCP].flags) == 0x02:

                source_ip = packet[IP].src
                destination_port = packet[TCP].dport

                if source_ip not in self.syn_targets:
                    self.syn_targets[source_ip] = set()

                self.syn_targets[source_ip].add(destination_port)

                if len(self.syn_targets[source_ip]) == 15:

                    print(
                        "\n[SECURITY ALERT] Possible SYN Scan Detected!"
                        f"\nSource IP: {source_ip}"
                        f"\nUnique Destination Ports: "
                        f"{len(self.syn_targets[source_ip])}\n"
                    )

        # UDP analysis
        elif UDP in packet:

            record["source_port"] = packet[UDP].sport
            record["destination_port"] = packet[UDP].dport

            self.destination_ports[packet[UDP].dport] += 1

        # ICMP analysis
        if ICMP in packet:

            record["icmp_type"] = packet[ICMP].type
            record["icmp_code"] = packet[ICMP].code

        # ARP analysis
        if ARP in packet:

            record["source_ip"] = packet[ARP].psrc
            record["destination_ip"] = packet[ARP].pdst

        # DNS analysis
        if DNS in packet and packet[DNS].qd:

            try:
                if packet[DNSQR]:
                    record["dns_query"] = packet[DNSQR].qname.decode(
                        errors="replace"
                    )

            except Exception:
                pass

        # Payload preview
        record["payload_preview"] = self.get_payload(packet)

        # Store packet and record
        self.packets.append(packet)
        self.packet_records.append(record)

        # Display packet details
        print(
            f"[{self.packet_number:04}] "
            f"{protocol:5} | "
            f"{record['source_ip']} -> "
            f"{record['destination_ip']} | "
            f"Port: {record['source_port']} -> "
            f"{record['destination_port']}"
        )

    # Display traffic summary
    def show_summary(self):

        print("\n" + "=" * 55)
        print("          NETWORK TRAFFIC SUMMARY")
        print("=" * 55)

        print(f"\nTotal Packets Captured: {self.packet_number}")

        print("\nProtocol Distribution:")

        for protocol, count in self.protocol_count.most_common():
            print(f"{protocol}: {count}")

        print("\nTop Source IP Addresses:")

        for ip, count in self.source_ips.most_common(5):
            print(f"{ip}: {count} packets")

        print("\nTop Destination IP Addresses:")

        for ip, count in self.destination_ips.most_common(5):
            print(f"{ip}: {count} packets")

        print("\nTop Destination Ports:")

        for port, count in self.destination_ports.most_common(5):
            print(f"{port}: {count} packets")

        print("=" * 55)

    # Save packets as PCAP
    def save_pcap(self, filename):

        if self.packets:

            wrpcap(filename, self.packets)
            print(f"\nPCAP file saved: {filename}")

        else:
            print("\nNo packets available to save.")

    # Save analysis as JSON
    def save_json(self, filename):

        report = {
            "total_packets": self.packet_number,
            "protocol_distribution": dict(self.protocol_count),
            "packets": self.packet_records
        }

        with open(filename, "w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(f"JSON report saved: {filename}")


# Main function
def main():

    parser = argparse.ArgumentParser(
        description="Python Network Sniffer using Scapy"
    )

    parser.add_argument(
        "-i", "--interface",
        help="Network interface to capture packets from"
    )

    parser.add_argument(
        "-c", "--count",
        type=int,
        default=50,
        help="Number of packets to capture (default: 50)"
    )

    parser.add_argument(
        "-f", "--filter",
        default="",
        help="BPF capture filter, for example: tcp or udp"
    )

    parser.add_argument(
        "-o", "--output",
        default="capture.pcap",
        help="PCAP output filename"
    )

    parser.add_argument(
        "--json",
        default="traffic_report.json",
        help="JSON report filename"
    )

    args = parser.parse_args()

    sniffer = NetworkSniffer()

    print("\n======================================")
    print("       PYTHON NETWORK SNIFFER")
    print("======================================")

    print("\nAvailable Network Interfaces:")

    for interface in get_if_list():
        print(f" - {interface}")

    print("\nStarting packet capture...")
    print("Press CTRL + C to stop.\n")

    try:

        sniff(
            iface=args.interface,
            filter=args.filter if args.filter else None,
            prn=sniffer.analyze_packet,
            count=args.count,
            store=False
        )

    except KeyboardInterrupt:

        print("\nCapture stopped by user.")

    except Exception as error:

        print(f"\nError: {error}")
        print("Check interface name, Npcap installation and permissions.")
        sys.exit(1)

    finally:

        sniffer.show_summary()
        sniffer.save_pcap(args.output)
        sniffer.save_json(args.json)


if __name__ == "__main__":
    main()
