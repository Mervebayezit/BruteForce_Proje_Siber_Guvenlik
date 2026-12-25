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
REPETITIONS = 10


def run_tshark_count(pcap_file, display_filter):
    cmd = ["tshark", "-r", pcap_file, "-Y", display_filter, "-T", "fields", "-e", "frame.number"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    lines = [l for l in res.stdout.strip().split("\n") if l]
    return len(lines)


def get_pcap_stats(pcap_file):
    cmd = ["tshark", "-r", pcap_file, "-Y", "tcp.port == 5000", "-T", "fields", "-e", "frame.time_relative", "-e", "frame.len"]
    res = subprocess.run(cmd, capture_output=True, text=True)
    lines = [l.split("\t") for l in res.stdout.strip().split("\n") if "\t" in l]
    if not lines:
        return 0, 0, 0.0, 0.0, 0.0
    times = [float(x[0]) for x in lines]
    lengths = [int(x[1]) for x in lines]
    duration = max(times) - min(times) if len(times) > 1 else 0.001
    total_pkts = len(lines)
    total_bytes = sum(lengths)
    total_kb_dec = round(total_bytes / 1000.0, 3)
    pps = total_pkts / duration if duration > 0 else 0.0
    return total_pkts, total_bytes, total_kb_dec, round(duration, 4), round(pps, 2)


if __name__ == "__main__":
    rows = []
    missing_files = []

    for exp_id, mode, threads in SCENARIOS:
        for rep in range(1, REPETITIONS + 1):
            run_id = f"{exp_id}_R{rep:02d}"
            fname = f"{run_id}.pcapng"
            if not os.path.exists(fname):
                missing_files.append(fname)
                continue
            total_pkts, total_bytes, total_kb_dec, dur, pps = get_pcap_stats(fname)
            syn_cnt = run_tshark_count(fname, "tcp.port == 5000 and tcp.flags.syn == 1 and tcp.flags.ack == 0")
            rst_cnt = run_tshark_count(fname, "tcp.port == 5000 and tcp.flags.reset == 1")
            retrans_cnt = run_tshark_count(fname, "tcp.port == 5000 and tcp.analysis.retransmission")
            rows.append([run_id, exp_id, rep, mode, threads, total_pkts, total_bytes, total_kb_dec, dur, pps, syn_cnt, rst_cnt, retrans_cnt])

    if rows:
        with open("wireshark_kosu_metrikleri.csv", "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow([
                "run_id", "exp_id", "repetition", "defense_mode", "concurrency_threads",
                "total_packets", "total_bytes", "total_kb_decimal", "capture_duration_s",
                "pps", "tcp_syn", "tcp_rst", "tcp_retransmission"
            ])
            w.writerows(rows)
        print(f"Tamamlandı! {len(rows)} koşu için 'wireshark_kosu_metrikleri.csv' güncellendi.")
    else:
        print("Hiç koşuya ait 'Dxx_Ryy.pcapng' dosyası bulunamadı.")

    if missing_files:
        print(f"Eksik PCAPNG kayıtları ({len(missing_files)} adet): {', '.join(missing_files[:10])}{'...' if len(missing_files) > 10 else ''}")
