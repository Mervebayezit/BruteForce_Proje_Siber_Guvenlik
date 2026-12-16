import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches

# 1. Güncel (Rev 2) Deney Veri Setlerini Yükle ve Birleştir (90 Koşu, 21.600 İstek)
df_kosu = pd.read_csv("kosu_ozetleri.csv")
df_kaynak = pd.read_csv("sunucu_kaynak.csv")
df_ag = pd.read_csv("wireshark_kosu_metrikleri.csv")

df = (
    df_kosu
    .merge(df_kaynak[["run_id", "cpu_process_pct", "rss_peak_mb"]], on="run_id")
    .merge(df_ag[["run_id", "total_packets", "pps", "tcp_syn", "tcp_rst", "tcp_retransmission"]], on="run_id")
)

# %95 Güven Aralığı katsayısı (t_0.975, df=9 -> 2.2622)
T_CRIT = 2.2622


def mean_ci95(series):
    n = len(series)
    m = series.mean()
    se = series.std(ddof=1) / np.sqrt(n)
    return m, T_CRIT * se


plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "font.size": 10,
    "axes.titlesize": 11.5,
    "axes.labelsize": 10.5,
    "legend.fontsize": 9,
})

modes = ["baseline", "ratelimit", "dynamic-block"]
mode_labels = [
    "Savunmasız (Baseline)",
    "Hız Sınırlama (Rate-Limit)",
    "Dinamik IP Engelleme (Dyn-Block)",
]
colors = ["#1f49a3", "#d96b00", "#0b7a53"]
threads = [1, 4, 16]
x = np.arange(len(threads))
width = 0.25

# ==============================================================================
# ŞEKİL 1: İki Düğümlü Deney Ortamı ve Ölçüm Mimarisi
# ==============================================================================
fig, ax = plt.subplots(figsize=(11.5, 5.2))
ax.set_xlim(0, 11.5)
ax.set_ylim(0, 5.2)
ax.axis("off")

# Sol Kutu: İstemci Düğümü
client_outer = mpatches.FancyBboxPatch(
    (0.3, 0.35), 4.1, 4.5, boxstyle="round,pad=0.12",
    facecolor="#eef3fb", edgecolor="#1f49a3", linewidth=1.8
)
ax.add_patch(client_outer)
ax.text(2.35, 4.5, "İstemci Düğümü (Kali Linux 2026.2)", ha="center", va="center", fontsize=11, fontweight="bold", color="#143275")
ax.text(2.35, 4.15, "Oracle VirtualBox (Bridged Adapter) · eth0", ha="center", va="center", fontsize=9, color="#333333")

c_box1 = mpatches.FancyBboxPatch(
    (0.55, 2.3), 3.6, 1.55, boxstyle="round,pad=0.08",
    facecolor="white", edgecolor="#1f49a3", linewidth=1.0
)
ax.add_patch(c_box1)
ax.text(2.35, 3.6, "benchmark.py (ThreadPoolExecutor)", ha="center", va="center", fontsize=9.8, fontweight="bold")
ax.text(2.35, 3.25, "• Saldırgan (192.168.1.51): N=200 POST (k=1, 4, 16)", ha="center", va="center", fontsize=8.3)
ax.text(2.35, 2.93, "• Meşru Ayrı IP (192.168.1.52): N=20 HTTP 200 Testi", ha="center", va="center", fontsize=8.3)
ax.text(2.35, 2.61, "• Meşru Ortak IP (192.168.1.51): N=20 NAT Çakışma Testi", ha="center", va="center", fontsize=8.3)

c_box2 = mpatches.FancyBboxPatch(
    (0.55, 0.6), 3.6, 1.45, boxstyle="round,pad=0.08",
    facecolor="white", edgecolor="#1f49a3", linewidth=1.0
)
ax.add_patch(c_box2)
ax.text(2.35, 1.8, "Paket Yakalama ve Ayrıştırma Hattı", ha="center", va="center", fontsize=9.8, fontweight="bold")
ax.text(2.35, 1.45, "• Wireshark / tshark (tcp.port == 5000)", ha="center", va="center", fontsize=8.3)
ax.text(2.35, 1.13, "• 90 Bağımsız PCAPNG Kaydı (D1_R01..D9_R10)", ha="center", va="center", fontsize=8.3)
ax.text(2.35, 0.81, "• pcap_analiz.py → PPS, KB, SYN, RST, Retrans.", ha="center", va="center", fontsize=8.3)

# Sağ Kutu: Hedef Sunucu
server_outer = mpatches.FancyBboxPatch(
    (7.1, 0.35), 4.1, 4.5, boxstyle="round,pad=0.12",
    facecolor="#edf8f3", edgecolor="#0b7a53", linewidth=1.8
)
ax.add_patch(server_outer)
ax.text(9.15, 4.5, "Hedef Sunucu (Windows 11 Host)", ha="center", va="center", fontsize=11, fontweight="bold", color="#08573b")
ax.text(9.15, 4.15, "IP: 192.168.1.24:5000 · Python 3.14", ha="center", va="center", fontsize=9, color="#333333")

s_box1 = mpatches.FancyBboxPatch(
    (7.35, 2.3), 3.6, 1.55, boxstyle="round,pad=0.08",
    facecolor="white", edgecolor="#0b7a53", linewidth=1.0
)
ax.add_patch(s_box1)
ax.text(9.15, 3.6, "Flask 3.1.3 / Werkzeug 3.1.9 WSGI", ha="center", va="center", fontsize=9.8, fontweight="bold")
ax.text(9.15, 3.25, "• /login/baseline  |  /login/ratelimit", ha="center", va="center", fontsize=8.3)
ax.text(9.15, 2.93, "• /login/dynamic-block  |  /reset", ha="center", va="center", fontsize=8.3)
ax.text(9.15, 2.61, "• /metrics/start & /stop (psutil CPU/RSS)", ha="center", va="center", fontsize=8.3)

s_box2 = mpatches.FancyBboxPatch(
    (7.35, 0.6), 3.6, 1.45, boxstyle="round,pad=0.08",
    facecolor="white", edgecolor="#0b7a53", linewidth=1.0
)
ax.add_patch(s_box2)
ax.text(9.15, 1.8, "Katman 7 Savunma ve Eşzamanlılık Kilitleri", ha="center", va="center", fontsize=9.8, fontweight="bold")
ax.text(9.15, 1.45, "• threading.Lock ile Atomik Sayaç Güncellemesi", ha="center", va="center", fontsize=8.3)
ax.text(9.15, 1.13, "• Sliding Window (M=5 / 10 sn → HTTP 429)", ha="center", va="center", fontsize=8.3)
ax.text(9.15, 0.81, "• Dynamic Block (4 Hata → 5. İstek HTTP 403)", ha="center", va="center", fontsize=8.3)

# Orta Oklar ve Ağ Kutusu
ax.annotate("", xy=(6.95, 3.4), xytext=(4.55, 3.4), arrowprops=dict(arrowstyle="->", lw=2.2, color="#b2182b"))
ax.text(5.75, 3.72, "HTTP POST /login/*\n(90 Koşu · 21.600 İstek)", ha="center", va="center", fontsize=8.8, fontweight="bold", color="#b2182b")

ax.annotate("", xy=(4.55, 2.35), xytext=(6.95, 2.35), arrowprops=dict(arrowstyle="->", lw=2.2, color="#0b7a53"))
ax.text(5.75, 2.02, "HTTP 200 / 401 / 429 / 403\n+ TCP ACK / FIN-ACK", ha="center", va="center", fontsize=8.8, fontweight="bold", color="#0b7a53")

lan_box = mpatches.FancyBboxPatch(
    (4.65, 0.6), 2.2, 1.05, boxstyle="round,pad=0.06",
    facecolor="#fff8e6", edgecolor="#d96b00", linewidth=1.1
)
ax.add_patch(lan_box)
ax.text(5.75, 1.3, "İzole LAN (192.168.1.0/24)", ha="center", va="center", fontsize=8.8, fontweight="bold", color="#7a3e00")
ax.text(5.75, 0.92, "R=10 Tekrar / Senaryo\nBağlantı Hatası = 0", ha="center", va="center", fontsize=8, color="#7a3e00")

plt.tight_layout()
plt.savefig("sekil1_mimari.png", dpi=300)
plt.close()

# ==============================================================================
# ŞEKİL 2: İstemci HTTP Yanıt Süresi (Ort. ± %95 GA ve P95)
# ==============================================================================
fig, ax = plt.subplots(figsize=(9.5, 5.2))
for i, (m, label, c) in enumerate(zip(modes, mode_labels, colors)):
    means, cis, p95s = [], [], []
    for t in threads:
        sub = df[(df["defense_mode"] == m) & (df["concurrency_threads"] == t)]
        mu, ci = mean_ci95(sub["attack_mean_ms"])
        means.append(mu)
        cis.append(ci)
        p95s.append(sub["attack_p95_ms"].mean())

    pos = x + (i - 1) * width
    ax.bar(pos, means, width, yerr=cis, capsize=4, label=label, color=c, edgecolor="black", linewidth=0.8)
    ax.scatter(
        pos, p95s, color="#d62728", marker="D", s=55, zorder=5,
        label="P95 Yanıt Süresi (ms)" if i == 0 else "_nolegend_"
    )
    for px, mu, ci, p95 in zip(pos, means, cis, p95s):
        if mu >= 15:
            ax.text(px, mu * 0.48, f"{mu:.1f}\nms", ha="center", va="center", color="white", fontweight="bold", fontsize=8.5)
        else:
            ax.text(px, mu + ci + 0.4, f"{mu:.1f}", ha="center", va="bottom", color="black", fontweight="bold", fontsize=8.5)
        ax.text(px, p95 + 2.3, f"P95:{p95:.1f}", ha="center", va="bottom", color="#b2182b", fontweight="bold", fontsize=8)

ax.set_title("Eşzamanlılık ve Savunma Politikasına Göre HTTP Yanıt Süresi (Ort. ± %95 GA ve P95, n=10)", fontweight="bold")
ax.set_ylabel("İstemci HTTP Yanıt Süresi (ms)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(["1 Thread (D1, D4, D7)", "4 Thread (D2, D5, D8)", "16 Thread (D3, D6, D9)"], fontweight="bold")
ax.set_ylim(0, 102)
ax.legend(loc="upper left")
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil2_yanit_suresi.png", dpi=300)
plt.close()

# ==============================================================================
# ŞEKİL 3: Saldırı İstek İşleme Hızı (RPS, Ort. ± %95 GA)
# ==============================================================================
fig, ax = plt.subplots(figsize=(9.5, 5.2))
for i, (m, label, c) in enumerate(zip(modes, mode_labels, colors)):
    means, cis = [], []
    for t in threads:
        sub = df[(df["defense_mode"] == m) & (df["concurrency_threads"] == t)]
        mu, ci = mean_ci95(sub["attack_rps"])
        means.append(mu)
        cis.append(ci)
    pos = x + (i - 1) * width
    ax.bar(pos, means, width, yerr=cis, capsize=4, label=label, color=c, edgecolor="black", linewidth=0.8)
    for px, mu, ci in zip(pos, means, cis):
        ax.text(px, mu + ci + 8, f"{mu:.1f}", ha="center", va="bottom", fontweight="bold", fontsize=8.5)

ax.set_title("Eşzamanlılık ve Savunma Politikasına Göre Saldırı İstek Hızı (Ort. ± %95 GA, n=10)", fontweight="bold")
ax.set_ylabel("Saldırı İstek İşleme Hızı (RPS - İstek/sn)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(["1 Thread (D1, D4, D7)", "4 Thread (D2, D5, D8)", "16 Thread (D3, D6, D9)"], fontweight="bold")
ax.set_ylim(0, 495)
ax.legend(loc="upper left")
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil3_rps_karsilastirma.png", dpi=300)
plt.close()

# ==============================================================================
# ŞEKİL 4: HTTP Durum Kodu ve Doğrulama Atlatma Dağılımı (D1-D9)
# ==============================================================================
fig, ax = plt.subplots(figsize=(10.5, 5.2))
exp_ids = [f"D{i}" for i in range(1, 10)]
x_e = np.arange(len(exp_ids))

v401 = [df[df["exp_id"] == e]["c_401"].mean() for e in exp_ids]
v429 = [df[df["exp_id"] == e]["c_429"].mean() for e in exp_ids]
v403_t = [df[df["exp_id"] == e]["c_403_trigger"].mean() for e in exp_ids]
v403_b = [df[df["exp_id"] == e]["c_403_blocked"].mean() for e in exp_ids]

ax.bar(x_e, v401, width=0.55, label="HTTP 401 (Arka Uç Parola Kontrolü)", color="#df267e", edgecolor="black", linewidth=0.7)
ax.bar(x_e, v429, width=0.55, bottom=v401, label="HTTP 429 (Hız Sınırı Erken Reddi)", color="#f09c00", edgecolor="black", linewidth=0.7)
ax.bar(x_e, v403_t, width=0.55, bottom=np.array(v401) + np.array(v429), label="HTTP 403 Tetikleyici (Eşik Aşımı)", color="#1072b8", edgecolor="black", linewidth=0.7)
ax.bar(x_e, v403_b, width=0.55, bottom=np.array(v401) + np.array(v429) + np.array(v403_t), label="HTTP 403 Kara Liste (Doğrulama Atlandı)", color="#139c4c", edgecolor="black", linewidth=0.7)

for idx, e in enumerate(exp_ids):
    if v401[idx] == 200:
        ax.text(idx, 100, "200\n(%100)\n401", ha="center", va="center", color="white", fontweight="bold", fontsize=8.5)
    elif v429[idx] > 0:
        ax.text(idx, 102, f"{int(v429[idx])}\n(%97,5)\n429\n[401=5]", ha="center", va="center", color="black", fontweight="bold", fontsize=8)
    else:
        lbl = f"{v403_b[idx]:.1f}\n(%{v403_b[idx]/2:.1f})\n403\n[401=4\nT={v403_t[idx]:.1f}]"
        ax.text(idx, 102, lbl, ha="center", va="center", color="white", fontweight="bold", fontsize=7.8)

xtick_lbls = [
    "D1\nBase k=1", "D2\nBase k=4", "D3\nBase k=16",
    "D4\nRate k=1", "D5\nRate k=4", "D6\nRate k=16",
    "D7\nDyn k=1", "D8\nDyn k=4", "D9\nDyn k=16"
]
ax.set_title("Senaryolara Göre Saldırı İsteklerinin HTTP Durum Kodu ve Doğrulama Atlatma Dağılımı (n=10)", fontweight="bold")
ax.set_ylabel("Ortalama İstek Sayısı (N = 200 Saldırı İsteği / Koşu)", fontweight="bold")
ax.set_xticks(x_e)
ax.set_xticklabels(xtick_lbls, fontweight="bold")
ax.set_ylim(0, 245)
ax.legend(loc="upper center", ncol=2)
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil4_http_durum_kodlari.png", dpi=300)
plt.close()

# ==============================================================================
# ŞEKİL 5: Wireshark Paket Yoğunluğu (PPS, Ort. ± %95 GA)
# ==============================================================================
fig, ax = plt.subplots(figsize=(9.5, 5.2))
markers = ["o", "s", "^"]
offsets = {
    ("baseline", 0): (0, 14), ("baseline", 1): (0, 14), ("baseline", 2): (0, 14),
    ("ratelimit", 0): (0, -22), ("ratelimit", 1): (0, -22), ("ratelimit", 2): (0, -22),
    ("dynamic-block", 0): (0, 14), ("dynamic-block", 1): (0, 18), ("dynamic-block", 2): (0, 14),
}
for m, label, c, mk in zip(modes, mode_labels, colors, markers):
    means, cis = [], []
    for t in threads:
        sub = df[(df["defense_mode"] == m) & (df["concurrency_threads"] == t)]
        mu, ci = mean_ci95(sub["pps"])
        means.append(mu)
        cis.append(ci)
    ax.errorbar(x, means, yerr=cis, marker=mk, linewidth=2.4, markersize=8, capsize=5, label=label, color=c)
    for xi, (mu, ci) in enumerate(zip(means, cis)):
        dx, dy = offsets[(m, xi)]
        y_anchor = mu + ci if dy > 0 else mu - ci
        ax.annotate(
            f"{mu:.1f}", (xi, y_anchor), textcoords="offset points",
            xytext=(dx, dy * 0.45), ha="center", fontweight="bold", color=c, fontsize=8.8
        )

ax.set_title("Wireshark (tcp.port==5000) Paket Yoğunluğu (PPS, Ort. ± %95 GA, n=10; Toplam ~3.401 Paket/Koşu)", fontweight="bold")
ax.set_ylabel("İletim Katmanı Paket Yoğunluğu (PPS - Paket/sn)", fontweight="bold")
ax.set_xticks(x)
ax.set_xticklabels(["1 Thread (D1, D4, D7)", "4 Thread (D2, D5, D8)", "16 Thread (D3, D6, D9)"], fontweight="bold")
ax.set_ylim(1850, 3550)
ax.legend(loc="upper left")
ax.grid(True, linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil5_pps_yogunluk.png", dpi=300)
plt.close()

# ==============================================================================
# ŞEKİL 6: Sunucu Süreci CPU ve Tepe Bellek Tüketimi (psutil)
# ==============================================================================
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.8))
short_leg = ["Baseline", "Rate-Limit", "Dyn-Block"]

for i, (m, label, c) in enumerate(zip(modes, short_leg, colors)):
    cpu_m, cpu_ci, rss_m, rss_ci = [], [], [], []
    for t in threads:
        sub = df[(df["defense_mode"] == m) & (df["concurrency_threads"] == t)]
        m_c, ci_c = mean_ci95(sub["cpu_process_pct"])
        m_r, ci_r = mean_ci95(sub["rss_peak_mb"])
        cpu_m.append(m_c)
        cpu_ci.append(ci_c)
        rss_m.append(m_r)
        rss_ci.append(ci_r)

    pos = x + (i - 1) * width
    ax1.bar(pos, cpu_m, width, yerr=cpu_ci, capsize=3.5, label=label, color=c, edgecolor="black", linewidth=0.7)
    for px, mu, ci in zip(pos, cpu_m, cpu_ci):
        ax1.text(px, mu + ci + 1.8, f"{mu:.1f}%", ha="center", va="bottom", fontweight="bold", fontsize=8)

    ax2.bar(pos, rss_m, width, yerr=rss_ci, capsize=3.5, label=label, color=c, edgecolor="black", linewidth=0.7)
    for px, mu, ci in zip(pos, rss_m, rss_ci):
        ax2.text(px, mu + ci + 1.2, f"{mu:.1f}", ha="center", va="bottom", fontweight="bold", fontsize=8)

ax1.set_title("(a) Flask Süreci İşlemci Kullanımı (Ort. ± %95 GA)", fontweight="bold")
ax1.set_ylabel("Sunucu Süreci CPU Kullanımı (%)", fontweight="bold")
ax1.set_xticks(x)
ax1.set_xticklabels(["1 Thread", "4 Thread", "16 Thread"], fontweight="bold")
ax1.set_ylim(0, 132)
ax1.legend(loc="upper left")
ax1.grid(axis="y", linestyle="--", alpha=0.5)

ax2.set_title("(b) Flask Süreci Tepe Bellek Tüketimi (Ort. ± %95 GA)", fontweight="bold")
ax2.set_ylabel("En Yüksek Fiziksel Bellek - Peak RSS (MB)", fontweight="bold")
ax2.set_xticks(x)
ax2.set_xticklabels(["1 Thread", "4 Thread", "16 Thread"], fontweight="bold")
ax2.set_ylim(0, 86)
ax2.legend(loc="upper left")
ax2.grid(axis="y", linestyle="--", alpha=0.5)

plt.tight_layout()
plt.savefig("sekil6_sunucu_cpu_rss.png", dpi=300)
plt.close()

# ==============================================================================
# ŞEKİL 7: Meşru Kullanıcı QoS ve Katmanlar Arası PPS-Yanıt Süresi İlişkisi
# ==============================================================================
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12.2, 5.0))

x_m = np.arange(len(modes))
dist_rates = [df[df["defense_mode"] == m]["legit_distinct_success_rate"].mean() for m in modes]
shar_rates = [df[df["defense_mode"] == m]["legit_shared_success_rate"].mean() for m in modes]

ax1.bar(x_m - 0.18, dist_rates, width=0.35, label="Ayrı IP Meşru Kullanıcı (192.168.1.52)", color="#1b5be0", edgecolor="black", linewidth=0.7)
ax1.bar(x_m + 0.18, shar_rates, width=0.35, label="Ortak IP/NAT Meşru Kullanıcı (192.168.1.51)", color="#d62728", edgecolor="black", linewidth=0.7)

for px, val in zip(x_m - 0.18, dist_rates):
    ax1.text(px, val + 3, f"%{int(val)}", ha="center", va="bottom", fontweight="bold", color="#143275", fontsize=9)
for px, val in zip(x_m + 0.18, shar_rates):
    ax1.text(px, val + 3, f"%{int(val)}", ha="center", va="bottom", fontweight="bold", color="#991b1b", fontsize=9)

ax1.set_title("(a) Meşru Kullanıcı Hizmet Kalitesi ve Yanlış Engelleme (n=30/mod)", fontsize=10.8, fontweight="bold")
ax1.set_ylabel("Meşru Kullanıcı HTTP 200 Başarı Oranı (%)", fontweight="bold")
ax1.set_xticks(x_m)
ax1.set_xticklabels(["Savunmasız\n(Baseline)", "Hız Sınırlama\n(Rate-Limit)", "Dinamik Engel\n(Dyn-Block)"], fontweight="bold")
ax1.set_ylim(0, 126)
ax1.legend(loc="upper right", fontsize=8.2)
ax1.grid(axis="y", linestyle="--", alpha=0.5)

scatter_labels = {
    "baseline": "Baseline (D1–D3)",
    "ratelimit": "Rate-Limit (D4–D6)",
    "dynamic-block": "Dyn-Block (D7–D9)",
}
scatter_markers = {"baseline": "o", "ratelimit": "s", "dynamic-block": "^"}
ann_offsets = {
    "D1": (28, -12), "D2": (0, -18), "D3": (38, 6),
    "D4": (-14, 12), "D5": (-18, 12), "D6": (26, 12),
    "D7": (32, -4), "D8": (28, -12), "D9": (28, -12),
}

for m, c in zip(modes, colors):
    sub_m = df[df["defense_mode"] == m]
    pps_x, pps_err, lat_y, lat_err, eids = [], [], [], [], []
    for e in sorted(sub_m["exp_id"].unique()):
        se = sub_m[sub_m["exp_id"] == e]
        mx, ex = mean_ci95(se["pps"])
        my, ey = mean_ci95(se["attack_mean_ms"])
        pps_x.append(mx)
        pps_err.append(ex)
        lat_y.append(my)
        lat_err.append(ey)
        eids.append(e)

    ax2.errorbar(
        pps_x, lat_y, xerr=pps_err, yerr=lat_err, fmt=scatter_markers[m],
        color=c, markersize=8.5, capsize=3.5, elinewidth=1.2, label=scatter_labels[m], zorder=4
    )
    for eid, px, py in zip(eids, pps_x, lat_y):
        ax2.annotate(
            f"{eid} ({py:.1f}ms)", (px, py), textcoords="offset points",
            xytext=ann_offsets[eid], ha="center", fontweight="bold", fontsize=8
        )

ax2.set_title("(b) Katmanlar Arası PPS – Yanıt Süresi İlişkisi (Ort. ± %95 GA)", fontsize=10.8, fontweight="bold")
ax2.set_xlabel("İletim Katmanı Paket Yoğunluğu (PPS)", fontweight="bold")
ax2.set_ylabel("İstemci HTTP Yanıt Süresi (ms)", fontweight="bold")
ax2.set_xlim(1950, 3420)
ax2.set_ylim(0, 82)
ax2.legend(loc="upper right", fontsize=8.5)
ax2.grid(True, linestyle="--", alpha=0.5)

plt.tight_layout(w_pad=2.2)
plt.savefig("sekil7_qos_ve_korelasyon.png", dpi=300)
plt.close()

print("BAŞARILI: Güncel (Rev 2) 7 adet IEEE şekli 300 DPI çözünürlükte üretildi!")
