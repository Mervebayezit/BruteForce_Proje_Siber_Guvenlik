import subprocess
import csv
import os

SCENARIOS = [
    ("D1", "baseline", 1),
    ("D2", "baseline", 4),
    ("D3", "baseline", 16),
    ("D4", "ratelimit", 1),
    ("D5", "ratelimit", 4),
    ("D6", "ratelimit", 16),
    ("D7", "dynamic-block", 1),
    ("D8", "dynamic-block", 4),
    ("D9", "dynamic-block", 16),
]

def run_tshark(pcap_file, display_filter):
    cmd = ["tshark", "-r", pcap_file, "-Y", display_filter, "-T", "fields", "-e", "frame.number"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    lines = [l for l in res.stdout.strip().split("\n") if l]
    return len(lines)

def get_pcap_stats(pcap_file):
    cmd = ["tshark", "-r", pcap_file, "-Y", "tcp.port == 5000", "-T", "fields", "-e", "frame.time_relative", "-e", "frame.len"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    lines = [l.split("\t") for l in res.stdout.strip().split("\n") if "\t" in l]
    if not lines:
        return 0, 0, 0.0, 0.0
    times = [float(x[0]) for x in lines]
    lengths = [int(x[1]) for x in lines]
    duration = max(times) - min(times) if len(times) > 1 else 0.001
    total_pkts = len(lines)
    total_bytes = sum(lengths)
    pps = total_pkts / duration if duration > 0 else 0
    return total_pkts, total_bytes, round(duration, 4), round(pps, 2)

rows = []
for exp_id, mode, threads in SCENARIOS:
    fname = f"{exp_id}.pcapng"
    if not os.path.exists(fname):
        print(f"UYARI: {fname} bulunamadı!")
        continue
    total_pkts, total_bytes, dur, pps = get_pcap_stats(fname)
    syn_cnt = run_tshark(fname, "tcp.port == 5000 and tcp.flags.syn == 1 and tcp.flags.ack == 0")
    rst_cnt = run_tshark(fname, "tcp.port == 5000 and tcp.flags.reset == 1")
    retrans_cnt = run_tshark(fname, "tcp.port == 5000 and tcp.analysis.retransmission")
    rows.append([exp_id, mode, threads, total_pkts, total_bytes, dur, pps, syn_cnt, rst_cnt, retrans_cnt])
    print(f"{exp_id} analiz edildi -> Paket: {total_pkts} | PPS: {pps} | SYN: {syn_cnt} | RST: {rst_cnt} | Retrans: {retrans_cnt}")

with open("wireshark_metrikleri.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["Deney_ID", "Savunma_Modu", "Thread", "Toplam_Paket", "Toplam_Bayt", "Yakalama_Suresi_sn", "PPS", "TCP_SYN", "TCP_RST", "TCP_Retransmission"])
    w.writerows(rows)

print("\nTamamlandı! 'wireshark_metrikleri.csv' oluşturuldu.")
