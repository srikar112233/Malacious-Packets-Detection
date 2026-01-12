# #!/usr/bin/env python3
# import argparse
# from scapy.all import rdpcap, Ether, IP, ARP
# from collections import defaultdict

# def analyze_pcap(packets, max_packets=None):
#     ip_to_mac_seen = defaultdict(set)
#     ip_pkt_indices = defaultdict(list)
#     arp_claims = defaultdict(list)
#     arp_requests_list = []

#     for idx, p in enumerate(packets):
#         if max_packets and idx >= max_packets:
#             break
#         # IP packet
#         if p.haslayer(IP):
#             ip_src = p[IP].src
#             mac = p[Ether].src if p.haslayer(Ether) else "-"
#             ip_to_mac_seen[ip_src].add(mac.lower())
#             ip_pkt_indices[ip_src].append(idx)
#         # ARP
#         if p.haslayer(ARP):
#             arp = p[ARP]
#             if arp.op == 1:  # who-has
#                 arp_requests_list.append((arp.pdst, idx))
#             elif arp.op == 2:  # is-at
#                 psrc = arp.psrc
#                 hwsrc = arp.hwsrc
#                 arp_claims[psrc].append((hwsrc, idx))
#     return ip_to_mac_seen, ip_pkt_indices, arp_claims, arp_requests_list

# def detect_malicious_indices(ip_to_mac_seen, ip_pkt_indices, arp_claims, arp_requests_list, packets):
#     malicious_idx = set()
#     # 1) IP with multiple MACs
#     for ip, macs in ip_to_mac_seen.items():
#         if len(macs) > 1:
#             for idx in ip_pkt_indices.get(ip, []):
#                 malicious_idx.add(idx)
#     # 2) ARP claim conflicts
#     for ip, claims in arp_claims.items():
#         observed = ip_to_mac_seen.get(ip, set())
#         for hwsrc, pkt_idx in claims:
#             if observed and hwsrc.lower() not in observed:
#                 malicious_idx.add(pkt_idx)
#                 for idx in ip_pkt_indices.get(ip, []):
#                     malicious_idx.add(idx)
#     # 3) Gratuitous ARP
#     requests_by_ip = defaultdict(list)
#     for req_ip, idx in arp_requests_list:
#         if req_ip is not None:
#             requests_by_ip[req_ip].append(idx)
#     for ip, claims in arp_claims.items():
#         for hwsrc, pkt_idx in claims:
#             req_indices = requests_by_ip.get(ip, [])
#             prior_request = any(r_idx < pkt_idx for r_idx in req_indices)
#             if not prior_request:
#                 malicious_idx.add(pkt_idx)
#                 for idx in ip_pkt_indices.get(ip, []):
#                     malicious_idx.add(idx)
#     return malicious_idx

# def pkt_src_dst_mac_ip(pkt):
#     # MAC
#     mac = pkt[Ether].src if pkt.haslayer(Ether) else "-"
    
#     # IP / ARP
#     if pkt.haslayer(IP):
#         src_ip = pkt[IP].src
#         dst_ip = pkt[IP].dst
#         reverse_ip = dst_ip
#     elif pkt.haslayer(ARP):
#         src_ip = pkt[ARP].psrc
#         dst_ip = pkt[ARP].pdst
#         reverse_ip = dst_ip
#         mac = pkt[ARP].hwsrc
#     else:
#         # fallback: use MAC addresses in IP fields
#         src_ip = mac
#         dst_ip = pkt[Ether].dst if pkt.haslayer(Ether) else "-"
#         reverse_ip = dst_ip

#     return src_ip, dst_ip, mac, reverse_ip

# def main():
#     parser = argparse.ArgumentParser()
#     parser.add_argument("--pcap", required=True, help="Path to pcap file")
#     parser.add_argument("--count", type=int, default=None, help="Limit number of packets to analyze (optional)")
#     args = parser.parse_args()

#     packets = rdpcap(args.pcap)
#     if args.count:
#         packets = packets[:args.count]

#     ip_to_mac_seen, ip_pkt_indices, arp_claims, arp_requests_list = analyze_pcap(packets, max_packets=args.count)
#     malicious_idx = detect_malicious_indices(ip_to_mac_seen, ip_pkt_indices, arp_claims, arp_requests_list, packets)

#     # Print table without protocol column
#     print("{:<7} {:<20} {:<20} {:<20} {:<20} {:<10}".format(
#         "pkt", "src IP", "dest IP", "MAC", "Reverse-IP", "Verdict"))
#     print("-"*100)
#     for idx, pkt in enumerate(packets):
#         src_ip, dst_ip, mac, reverse_ip = pkt_src_dst_mac_ip(pkt)
#         verdict = "MALICIOUS" if idx in malicious_idx else "TRUE"
#         print("{:<7} {:<20} {:<20} {:<20} {:<20} {:<10}".format(
#             idx, str(src_ip), str(dst_ip), str(mac), str(reverse_ip), verdict))

# if __name__ == "__main__":
#     main()








#!/usr/bin/env python3
import tkinter as tk
from tkinter import ttk, filedialog
from scapy.all import rdpcap, IP, ARP, Ether
from collections import defaultdict

# ---------- Packet analysis ----------
def analyze_packets(pcap_file):
    try:
        packets = rdpcap(pcap_file)
    except Exception as e:
        print(f"[!] Failed to read pcap: {e}")
        return []

    ip_to_mac_seen = defaultdict(set)
    arp_claims = defaultdict(set)
    verdicts = []

    # record observed IP -> MAC from IP packets
    for idx, pkt in enumerate(packets):
        if pkt.haslayer(IP) and pkt.haslayer(Ether):
            ip_to_mac_seen[pkt[IP].src].add(pkt[Ether].src.lower())

    # check each packet for verdict
    for idx, pkt in enumerate(packets):
        # default values
        src_ip = "-"
        dst_ip = "-"
        mac = "-"
        reverse_ip = "-"
        verdict = "TRUE"

        if pkt.haslayer(IP):
            src_ip = pkt[IP].src
            dst_ip = pkt[IP].dst
            mac = pkt[Ether].src if pkt.haslayer(Ether) else "-"
            reverse_ip = dst_ip
            # check for spoofing: MAC doesn't match known mapping
            if mac.lower() not in ip_to_mac_seen[src_ip]:
                verdict = "MALICIOUS"

        elif pkt.haslayer(ARP):
            src_ip = pkt[ARP].psrc
            dst_ip = pkt[ARP].pdst
            mac = pkt[ARP].hwsrc
            reverse_ip = dst_ip
            # gratuitous ARP detection: reply without prior request
            if pkt[ARP].op == 2:  # is-at
                verdict = "MALICIOUS"

        elif pkt.haslayer(Ether):
            mac = pkt[Ether].src
            reverse_ip = pkt[Ether].dst

        verdicts.append((idx, src_ip, dst_ip, mac, reverse_ip, verdict))
    return verdicts

# ---------- GUI ----------
def show_gui(pcap_file):
    verdicts = analyze_packets(pcap_file)
    if not verdicts:
        return

    root = tk.Tk()
    root.title(f"Packet Verification GUI - {pcap_file}")
    root.geometry("1050x500")

    columns = ["pkt", "src IP", "dest IP", "MAC", "Reverse-IP", "Verdict"]
    tree = ttk.Treeview(root, columns=columns, show="headings")
    tree.pack(fill=tk.BOTH, expand=True)

    # Add horizontal scrollbar
    scroll_x = tk.Scrollbar(root, orient=tk.HORIZONTAL, command=tree.xview)
    scroll_x.pack(side=tk.BOTTOM, fill=tk.X)
    tree.configure(xscrollcommand=scroll_x.set)

    # Column setup
    for col in columns:
        tree.heading(col, text=col)
        tree.column(col, width=180, minwidth=100)

    # Row tags for coloring
    tree.tag_configure("malicious", background="tomato")
    tree.tag_configure("true", background="pale green")

    for idx, src_ip, dst_ip, mac, reverse_ip, verdict in verdicts:
        tag = "malicious" if verdict == "MALICIOUS" else "true"
        tree.insert("", "end", values=(idx, src_ip, dst_ip, mac, reverse_ip, verdict), tags=(tag,))

    root.mainloop()

# ---------- Main ----------
if __name__ == "__main__":
    import sys
    # Allow file selection via command-line or GUI dialog
    if len(sys.argv) > 1:
        pcap_file = sys.argv[1]
    else:
        root = tk.Tk()
        root.withdraw()
        pcap_file = filedialog.askopenfilename(title="Select PCAP file", filetypes=[("PCAP files", "*.pcap")])
        root.destroy()
    if pcap_file:
        show_gui(pcap_file)
















# #!/usr/bin/env python3
# """
# modify_one_packet_mac_ipv6.py

# Modify a single packet's Ethernet source MAC inside a pcap for IPv6 or IPv4 packets,
# so the packet's MAC will mismatch the observed IP->MAC mapping (useful for offline testing).

# Usage examples:
#   # change the first Ether+IPv6 packet's MAC
#   python modify_one_packet_mac_ipv6.py --in w4.pcap --out w4_one_badmac.pcap --attacker-mac aa:bb:cc:dd:ee:ff

#   # change a specific packet index (frame number)
#   python modify_one_packet_mac_ipv6.py --in w4.pcap --out w4_one_badmac.pcap --attacker-mac aa:bb:cc:dd:ee:ff --pkt-index 42

# Notes:
# - This edits the PCAP file on disk only (no network traffic is sent).
# - If you pass --pkt-index, the script verifies the chosen packet contains Ether + (IPv6 or IPv4).
# - TCP/UDP checksums are removed so the packet bytes don't contain stale checksum values.
# - Always keep a backup of your original pcap.
# """
# import argparse
# import sys
# from scapy.all import rdpcap, wrpcap, Ether, IP, IPv6, TCP, UDP

# def find_first_ip6_or_ip_packet(packets):
#     for i, p in enumerate(packets):
#         if p.haslayer(Ether) and (p.haslayer(IPv6) or p.haslayer(IP)):
#             return i
#     return None

# def clear_transport_checksums(pkt):
#     # Remove TCP/UDP checksum fields so the saved packet doesn't carry stale values.
#     try:
#         if pkt.haslayer(TCP) and hasattr(pkt[TCP], "chksum"):
#             del pkt[TCP].chksum
#     except Exception:
#         pass
#     try:
#         if pkt.haslayer(UDP) and hasattr(pkt[UDP], "chksum"):
#             del pkt[UDP].chksum
#     except Exception:
#         pass
#     return pkt

# def main():
#     parser = argparse.ArgumentParser(description="Modify one packet's Ether.src (IPv6-aware)")
#     parser.add_argument("--in", dest="infile", required=True, help="Input pcap file")
#     parser.add_argument("--out", dest="outfile", required=True, help="Output pcap file (modified)")
#     parser.add_argument("--attacker-mac", dest="attacker_mac", required=True, help="MAC to set as Ether.src (e.g. aa:bb:cc:dd:ee:ff)")
#     parser.add_argument("--pkt-index", dest="pkt_index", type=int, default=None,
#                         help="Optional exact packet index to modify. If omitted, the first Ether+IPv6/IPv4 packet is used.")
#     args = parser.parse_args()

#     attacker_mac = args.attacker_mac.lower()

#     try:
#         packets = list(rdpcap(args.infile))
#     except Exception as e:
#         print(f"[!] Failed to read pcap {args.infile}: {e}")
#         sys.exit(1)

#     if not packets:
#         print("[!] Input pcap contains no packets.")
#         sys.exit(1)

#     # choose which packet to modify
#     idx_to_modify = args.pkt_index
#     if idx_to_modify is None:
#         idx_to_modify = find_first_ip6_or_ip_packet(packets)
#         if idx_to_modify is None:
#             print("[!] No packet with Ether+IPv6 or Ether+IPv4 layers found in the pcap to modify.")
#             sys.exit(1)
#     else:
#         if idx_to_modify < 0 or idx_to_modify >= len(packets):
#             print(f"[!] pkt-index {idx_to_modify} out of range (0..{len(packets)-1})")
#             sys.exit(1)
#         pchk = packets[idx_to_modify]
#         if not (pchk.haslayer(Ether) and (pchk.haslayer(IPv6) or pchk.haslayer(IP))):
#             print(f"[!] Selected packet index {idx_to_modify} does not have Ether + IPv6/IPv4 layers. Choose a different index or omit --pkt-index.")
#             sys.exit(1)

#     original_pkt = packets[idx_to_modify]
#     orig_mac = original_pkt[Ether].src if original_pkt.haslayer(Ether) else "<no-ether>"
#     orig_ip_src = None
#     if original_pkt.haslayer(IPv6):
#         orig_ip_src = original_pkt[IPv6].src
#     elif original_pkt.haslayer(IP):
#         orig_ip_src = original_pkt[IP].src
#     else:
#         orig_ip_src = "<no-ip>"

#     print(f"[i] Modifying packet index {idx_to_modify}: original Ether.src={orig_mac}, IP.src={orig_ip_src}")

#     # make a copy and modify Ether.src
#     new_pkt = original_pkt.copy()
#     if not new_pkt.haslayer(Ether):
#         print("[!] Unexpected: chosen packet lacks Ether layer. Aborting.")
#         sys.exit(1)

#     new_pkt[Ether].src = attacker_mac

#     # clear transport checksums (TCP/UDP) so packet doesn't carry stale checksums
#     new_pkt = clear_transport_checksums(new_pkt)

#     # replace in packet list and write out
#     packets[idx_to_modify] = new_pkt
#     try:
#         wrpcap(args.outfile, packets)
#     except Exception as e:
#         print(f"[!] Failed to write output pcap {args.outfile}: {e}")
#         sys.exit(1)

#     print(f"[+] Wrote modified pcap to {args.outfile}")
#     print(f"[i] Packet {idx_to_modify} Ether.src changed from {orig_mac} -> {attacker_mac}")
#     print("[i] Done. Open the output pcap in Wireshark to inspect the modified packet.")

# if __name__ == "__main__":
#     main()
