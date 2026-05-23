# packet sniffing function importation from scapy
from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP         # import protocol layers
# dns packets and records importation
from scapy.layers.dns import DNS, DNSQR
from collections import defaultdict                # smarter dictionary
import pandas as pd                                # pandas
import time  # time


# VARIABLES INITIALIZATION

dns_counter = defaultdict(int)
dns_first_seen = {}
dns_unique_domains = defaultdict(set)
dns_failed_queries = defaultdict(int)

DNS_WINDOW = 10
DNS_SUSPICIOUS_RATE = 2
DNS_THREAT_RATE = 4

packet_sniffed = 0
ip_counter = defaultdict(int)
ip_first_seen = {}

alert_registry = {}  # key → entry

# registers alert in "alert registry" : entry count, alert type, last and first seen


def _register_alert(name: str, alert_type: str):
    now = time.time()
    if name in alert_registry:
        entry = alert_registry[name]
        entry["count"] += 1
        entry["last_seen"] = now
        if alert_type == "THREAT":
            entry["type"] = "THREAT"
    else:
        alert_registry[name] = {
            "name":       name,
            "type":       alert_type,
            "count":      1,
            "first_seen": now,
            "last_seen":  now,
        }

   # used later to print the alerts summary
   # loop goes through all the alert type, prints the numbers of suspecious and threat alerts


def _print_alert_registry():
    threats = [e for e in alert_registry.values() if e["type"] == "THREAT"]
    suspicious = [e for e in alert_registry.values() if e["type"]
                  == "SUSPICIOUS"]

    if not threats and not suspicious:
        print("  (none)")
        return

    if threats:
        print("  [THREATS]")
        for e in threats:
            print(f"    {e['name']:<40} occurrences: {e['count']}")

    if suspicious:
        print("  [SUSPICIOUS]")
        for e in suspicious:
            print(f"    {e['name']:<40} occurrences: {e['count']}")


# Load blacklist
try:
    df = pd.read_excel("blacklisted domains.xlsx")
    blacklist = set(df["domain"].str.lower())
    print(f"Loaded {len(blacklist)} blacklisted domains")
except Exception:
    blacklist = set()
    print("No blacklist file found, continuing without it")

WHITELIST_SUFFIXES = [
    "microsoft.com", "windows.com", "windowsupdate.com",
    "microsoftonline.com", "azure.com", "msftncsi.com", "msedge.net",
    "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
    "googlecast._tcp.local", "_googlecast._tcp.local",
    "apple.com", "icloud.com", "mzstatic.com",
    "amazonaws.com", "amazon.com", "cloudfront.net",
    "cloudflare.com", "cloudflare-dns.com", "1.1.1.1", "local",
]

# domain automatically set as safe


def isWhitelist(domain):
    return any(domain.endswith(suffix) for suffix in WHITELIST_SUFFIXES)

    # MAIN FUNCTION


def process_packet(packet):
    global packet_sniffed, ip_counter, ip_first_seen
    # GLOBAL VARIABLES
    global dns_counter, dns_first_seen, dns_unique_domains, dns_failed_queries

    packet_sniffed += 1

    src_ip = None
    current_time = time.time()
    domain = None

    # IP layer

    if packet.haslayer(IP):

        ip_layer = packet[IP]         # extracts IP header
        src_ip = ip_layer.src         # IP sender (source)

        # PRINTS CAPTURED PACKET

        print("\n--- Packet Captured ---")
        print(f"Source IP      : {ip_layer.src}")
        print(f"Destination IP : {ip_layer.dst}")
        print(f"Protocol       : {ip_layer.proto}")

        if packet.haslayer(TCP):
            print("Protocol Type  : TCP")
        elif packet.haslayer(UDP):
            print("Protocol Type  : UDP")

        print(f"Packet Length  : {len(packet)} bytes")

        # UPDATES FIRST SEEN IF THIS IS NOT THE FIRST ENTRY FROM THE SAME SOURCE IP

        if src_ip not in ip_first_seen:
            ip_first_seen[src_ip] = current_time

        ip_counter[src_ip] += 1
        elapsed = current_time - ip_first_seen[src_ip]
        rate = ip_counter[src_ip] / max(elapsed, 1)

        # First IDS layer : rate check possible DDOS or scan if rate is too high

        if rate > 20:
            _register_alert(src_ip, "THREAT")
            print(f"Threat Level (IP) : THREAT")
        elif rate > 10:
            _register_alert(src_ip, "SUSPICIOUS")
            print(f"Threat Level (IP) : SUSPICIOUS")
        else:
            print(f"Threat Level (IP) : SAFE")

    # DNS layer
    if packet.haslayer(DNS) and packet.haslayer(DNSQR):
        domain = packet[DNSQR].qname.decode().rstrip(".").lower()
        print(f"\nDNS Query: {domain}")

      # DNS check and count

        if src_ip is not None:
            if src_ip not in dns_first_seen:
                dns_first_seen[src_ip] = current_time

            dns_counter[src_ip] += 1
            elapsed = current_time - dns_first_seen[src_ip]
            dns_rate = dns_counter[src_ip] / max(elapsed, 1)

            if elapsed > DNS_WINDOW:
                dns_counter[src_ip] = 0
                dns_first_seen[src_ip] = current_time
                dns_unique_domains[src_ip].clear()
                dns_failed_queries[src_ip] = 0

            dns_unique_domains[src_ip].add(domain)
            unique_count = len(dns_unique_domains[src_ip])

           # Second IDS : check the DNS rate from the same IP and categorize it

            if (dns_rate > DNS_THREAT_RATE or
                    unique_count > 15 or
                    dns_failed_queries[src_ip] > 5):
                _register_alert(src_ip, "THREAT")
                print("DNS Threat Level : THREAT")
            elif (dns_rate > DNS_SUSPICIOUS_RATE or
                    unique_count > 7 or
                    dns_failed_queries[src_ip] > 2):
                _register_alert(src_ip, "SUSPICIOUS")
                print("DNS Threat Level : SUSPICIOUS")
            else:
                print("DNS Threat Level : SAFE")

    # Whitelist / Blacklist
    if domain is not None:
        if isWhitelist(domain):
            print(f"[ok] {domain} — whitelisted")
        elif any(domain.endswith(bad) for bad in blacklist):
            print(f"[!!] {domain} — BLACKLISTED")
            _register_alert(domain, "THREAT")
        else:
            print(f"[?]  {domain} — unknown")


# Entry point (starts sniffing...)

print("Starting Packet Sniffer...")

try:
    sniff(prn=process_packet, store=False, count=350)
except KeyboardInterrupt:
    print("\nSniffing interrupted by user")
except Exception as e:
    print(f"\nError: {e}")
finally:
    print(f"\nTotal packets captured: {packet_sniffed}")

    print("\nFINAL ALERT REGISTRY ")
    _print_alert_registry()