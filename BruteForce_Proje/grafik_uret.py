import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
import numpy as np

df_app = pd.read_csv("deney_ozeti.csv")
df_net = pd.read_csv("wireshark_metrikleri.csv")
df = pd.merge(df_app, df_net, on=["Deney_ID", "Savunma_Modu", "Thread"])

plt.rcParams.update({
    "font.family": "serif",
    "font.size": 10,
    "axes.titlesize": 11,
    "axes.labelsize": 10,
    "legend.fontsize": 9
})

modes = ["baseline", "ratelimit", "dynamic-block"]
mode_labels = ["Savunmasiz (Baseline)", "Hiz Sinirlama (Rate-Limit)", "Dinamik Engelleme (IP Block)"]
colors = ["#2b5c8f", "#d95f02", "#1b9e77"]
threads = [1, 4, 16]
x = np.arange(len(threads))
width = 0.25

# SEKIL 1: Iki Dugumlu Deney Ortami Mimarisi
fig, ax = plt.subplots(figsize=(9.5, 4.3))
ax.set_xlim(0, 10.6)
ax.set_ylim(0, 5)
ax.axis("off")

client_outer = mpatches.FancyBboxPatch((0.25, 0.4), 3.6, 4.2, boxstyle="round,pad=0.1", facecolor="#eef4fa", edgecolor="#2b5c8f", linewidth=1.8)
ax.add_patch(client_outer)
ax.text(2.05, 4.25, "Saldiri Istemcisi (Kali Linux 2026.2)", ha="center", va="center", fontsize=10, fontweight="bold", color="#1d3f63")
ax.text(2.05, 3.88, "IP: 192.168.1.51 | VirtualBox Bridged", ha="center", va="center", fontsize=8.5, color="#333333")

c_box1 = mpatches.FancyBboxPatch((0.5, 2.3), 3.1, 1.25, boxstyle="round,pad=0.06", facecolor="white", edgecolor="#2b5c8f", linewidth=1)
ax.add_patch(c_box1)
ax.text(2.05, 3.22, "benchmark.py (Python 3.12)", ha="center", va="center", fontsize=9, fontweight="bold")
ax.text(2.05, 2.85, "ThreadPoolExecutor (k = 1, 4, 16)", ha="center", va="center", fontsize=8)
ax.text(2.05, 2.52, "N = 200 HTTP POST /login Istegi", ha="center", va="center", fontsize=8)

c_box2 = mpatches.FancyBboxPatch((0.5, 0.7), 3.1, 1.3, boxstyle="round,pad=0.06", facecolor="white", edgecolor="#2b5c8f", linewidth=1)
ax.add_patch(c_box2)
ax.text(2.05, 1.7, "Paket Yakalama & Analiz Hatti", ha="center", va="center", fontsize=9, fontweight="bold")
ax.text(2.05, 1.35, "Wireshark / tshark (eth0)", ha="center", va="center", fontsize=8)
ax.text(2.05, 1.05, "Filtre: tcp.port == 5000", ha="center", va="center", fontsize=8)
ax.text(2.05, 0.80, "pcap_analiz.py -> PPS, SYN, RST", ha="center", va="center", fontsize=8)

server_outer = mpatches.FancyBboxPatch((6.75, 0.4), 3.6, 4.2, boxstyle="round,pad=0.1", facecolor="#eef8f3", edgecolor="#1b9e77", linewidth=1.8)
ax.add_patch(server_outer)
ax.text(8.55, 4.25, "Hedef Sunucu (Windows 11 Host)", ha="center", va="center", fontsize=10, fontweight="bold", color="#126b50")
ax.text(8.55, 3.88, "IP: 192.168.1.24:5000 | Python 3.14", ha="center", va="center", fontsize=8.5, color="#333333")

s_box1 = mpatches.FancyBboxPatch((7.0, 2.3), 3.1, 1.25, boxstyle="round,pad=0.06", facecolor="white", edgecolor="#1b9e77", linewidth=1)
ax.add_patch(s_box1)
ax.text(8.55, 3.22, "Flask / Werkzeug 3.1.9 WSGI", ha="center", va="center", fontsize=9, fontweight="bold")
ax.text(8.55, 2.85, "/login/baseline | /login/ratelimit", ha="center", va="center", fontsize=8)
ax.text(8.55, 2.52, "/login/dynamic-block | /reset", ha="center", va="center", fontsize=8)

s_box2 = mpatches.FancyBboxPatch((7.0, 0.7), 3.1, 1.3, boxstyle="round,pad=0.06", facecolor="white", edgecolor="#1b9e77", linewidth=1)
ax.add_patch(s_box2)
ax.text(8.55, 1.7, "Uygulama Katmani Savunma Mantigi", ha="center", va="center", fontsize=9, fontweight="bold")
ax.text(8.55, 1.35, "• Sliding Window (M=5 / 10 sn -> 429)", ha="center", va="center", fontsize=8)
ax.text(8.55, 1.05, "• Dynamic IP Block (Esik=4 -> 403)", ha="center", va="center", fontsize=8)
ax.text(8.55, 0.80, "• Arka Uc Parola Dogrulama (-> 401)", ha="center", va="center", fontsize=8)

ax.annotate("", xy=(6.6, 3.05), xytext=(4.0, 3.05), arrowprops=dict(arrowstyle="->", lw=2, color="#b2182b"))
ax.text(5.3, 3.35, "HTTP POST /login/*\n(3-Way TCP Handshake)", ha="center", va="center", fontsize=8.5, fontweight="bold", color="#b2182b")

ax.annotate("", xy=(4.0, 2.05), xytext=(6.6, 2.05), arrowprops=dict(arrowstyle="->", lw=2, color="#1b7837"))
ax.text(5.3, 1.72, "HTTP 401 / 429 / 403\n+ TCP ACK / FIN / RST", ha="center", va="center", fontsize=8.5, fontweight="bold", color="#1b7837")

lan_box = mpatches.FancyBboxPatch((4.2, 0.55), 2.2, 0.65, boxstyle="round,pad=0.05", facecolor="#fff8dc", edgecolor="#d95f02", linewidth=1)
ax.add_patch(lan_box)
ax.text(5.3, 0.88, "Izole LAN (192.168.1.0/24)\nPaket Kaybi = %0 (Retrans = 0)", ha="center", va="center", fontsize=8, color="#663c00")

plt.tight_layout()
plt.savefig("sekil1_mimari.png", dpi=300)
plt.close()

# SEKIL 2: Ortalama RTT (ms)
fig, ax = plt.subplots(figsize=(6.5, 4))
for i, (m, label, c) in enumerate(zip(modes, mode_labels, colors)):
    vals = [df[(df["Savunma_Modu"] == m) & (df["Thread"] == t)]["Ort_RTT_ms"].values[0] for t in threads]
    bars = ax.bar(x + (i - 1) * width, vals, width, label=label, color=c, edgecolor="black", linewidth=0.6)
    ax.bar_label(bars, fmt="%.1f", padding=2, fontsize=8)
ax.set_title("Eszamanlilik ve Savunma Moduna Gore Ortalama Yanit Suresi (RTT)")
ax.set_xlabel("Eszamanli Baglanti Sayisi (Thread)")
ax.set_ylabel("Ortalama RTT (ms)")
ax.set_xticks(x)
ax.set_xticklabels(["1 Thread", "4 Thread", "16 Thread"])
ax.set_ylim(0, 28.5)
ax.legend(loc="upper left")
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil2_rtt_karsilastirma.png", dpi=300)
plt.close()

# SEKIL 3: Istek Isleme Hizi (RPS)
fig, ax = plt.subplots(figsize=(6.5, 4))
for i, (m, label, c) in enumerate(zip(modes, mode_labels, colors)):
    vals = [df[(df["Savunma_Modu"] == m) & (df["Thread"] == t)]["Istek_Hizi_rps"].values[0] for t in threads]
    bars = ax.bar(x + (i - 1) * width, vals, width, label=label, color=c, edgecolor="black", linewidth=0.6)
    ax.bar_label(bars, fmt="%.1f", padding=2, fontsize=8)
ax.set_title("Eszamanlilik ve Savunma Moduna Gore Istek Hizi (RPS)")
ax.set_xlabel("Eszamanli Baglanti Sayisi (Thread)")
ax.set_ylabel("Istek Isleme Hizi (RPS - Istek/sn)")
ax.set_xticks(x)
ax.set_xticklabels(["1 Thread", "4 Thread", "16 Thread"])
ax.set_ylim(0, 800)
ax.legend(loc="upper left")
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil3_rps_karsilastirma.png", dpi=300)
plt.close()

# SEKIL 4: HTTP Durum Kodu Dagilimi
fig, ax = plt.subplots(figsize=(6.5, 4))
x_m = np.arange(len(modes))
mode_labels_2l = ["Savunmasiz\n(Baseline)", "Hiz Sinirlama\n(Rate-Limit)", "Dinamik Engelleme\n(IP Block)"]
c401 = [df[df["Savunma_Modu"] == m]["HTTP_401"].mean() for m in modes]
c429 = [df[df["Savunma_Modu"] == m]["HTTP_429"].mean() for m in modes]
c403 = [df[df["Savunma_Modu"] == m]["HTTP_403"].mean() for m in modes]
ax.bar(x_m, c401, width=0.45, label="HTTP 401 (Dogrulama Islendi)", color="#e7298a", edgecolor="black", linewidth=0.6)
ax.bar(x_m, c429, width=0.45, bottom=c401, label="HTTP 429 (Hiz Siniri Reddi)", color="#e6ab02", edgecolor="black", linewidth=0.6)
ax.bar(x_m, c403, width=0.45, bottom=np.array(c401)+np.array(c429), label="HTTP 403 (IP Engelleme Reddi)", color="#66a61e", edgecolor="black", linewidth=0.6)
ax.set_title("Savunma Mekanizmalarina Gore HTTP Yanit Kodu Dagilimi (N=200)")
ax.set_ylabel("Istek Sayisi")
ax.set_xticks(x_m)
ax.set_xticklabels(mode_labels_2l)
ax.set_ylim(0, 250)
ax.legend(loc="upper right")
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil4_http_durum_kodlari.png", dpi=300)
plt.close()

# SEKIL 5: Paket Yogunlugu (PPS)
fig, ax = plt.subplots(figsize=(6.5, 4))
custom_offsets = {
    ("baseline", 1): (0, 8), ("baseline", 4): (-14, 8), ("baseline", 16): (0, 8),
    ("ratelimit", 1): (-16, 6), ("ratelimit", 4): (16, 8), ("ratelimit", 16): (-18, -4),
    ("dynamic-block", 1): (14, -13), ("dynamic-block", 4): (0, -15), ("dynamic-block", 16): (0, -15)
}
for m, label, c, marker in zip(modes, mode_labels, colors, ["o", "s", "^"]):
    vals = [df[(df["Savunma_Modu"] == m) & (df["Thread"] == t)]["PPS"].values[0] for t in threads]
    ax.plot(threads, vals, marker=marker, linewidth=2, markersize=7, label=label, color=c)
    for tx, ty in zip(threads, vals):
        ax.annotate(f"{int(ty)}", (tx, ty), textcoords="offset points", xytext=custom_offsets[(m, tx)], ha="center", fontsize=8)
ax.set_title("Ag Trafigi Paket Yogunlugu (PPS) Degisimi")
ax.set_xlabel("Eszamanli Baglanti Sayisi (Thread)")
ax.set_ylabel("Saniyedeki Paket Sayisi (PPS)")
ax.set_xticks(threads)
ax.set_xticklabels(["1 Thread", "4 Thread", "16 Thread"])
ax.set_ylim(1800, 3450)
ax.legend(loc="upper left")
ax.grid(True, linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil5_pps_yogunluk.png", dpi=300)
plt.close()

# SEKIL 6: TCP RST Paket Sayisi
fig, ax = plt.subplots(figsize=(6.5, 4))
for i, (m, label, c) in enumerate(zip(modes, mode_labels, colors)):
    vals = [df[(df["Savunma_Modu"] == m) & (df["Thread"] == t)]["TCP_RST"].values[0] for t in threads]
    bars = ax.bar(x + (i - 1) * width, vals, width, label=label, color=c, edgecolor="black", linewidth=0.6)
    ax.bar_label(bars, padding=2, fontsize=8)
ax.set_title("Eszamanlilik ve Savunma Moduna Gore TCP RST Paket Sayilari")
ax.set_xlabel("Eszamanli Baglanti Sayisi (Thread)")
ax.set_ylabel("Yakalanan TCP RST Paket Sayisi")
ax.set_xticks(x)
ax.set_xticklabels(["1 Thread", "4 Thread", "16 Thread"])
ax.set_ylim(0, 420)
ax.legend(loc="upper right")
ax.grid(axis="y", linestyle="--", alpha=0.5)
plt.tight_layout()
plt.savefig("sekil6_tcp_rst.png", dpi=300)
plt.close()

# SEKIL 7: Katmanlar Arasi Korelasyon (PPS ve RTT Iliskisi)
fig, ax = plt.subplots(figsize=(6.8, 4.2))
markers = {"baseline": "o", "ratelimit": "s", "dynamic-block": "^"}
short_names = {"baseline": "Savunmasiz (Baseline: D1-D3)", "ratelimit": "Hiz Sinirlama (Rate-Limit: D4-D6)", "dynamic-block": "Dinamik Engelleme (Dyn-Block: D7-D9)"}
label_offsets = {
    "D1": (0, 10), "D2": (18, -14), "D3": (-12, -16),
    "D4": (-12, -16), "D5": (18, 8), "D6": (-42, -2),
    "D7": (12, 10), "D8": (-38, 6), "D9": (-16, 10)
}
for m, c in zip(modes, colors):
    sub = df[df["Savunma_Modu"] == m]
    ax.scatter(sub["PPS"], sub["Ort_RTT_ms"], s=95, color=c, marker=markers[m], edgecolor="black", linewidth=0.9, label=short_names[m], zorder=4)
    for _, row in sub.iterrows():
        did = row["Deney_ID"]
        rtt_val = row["Ort_RTT_ms"]
        rtt_str = f"{rtt_val:.1f}" if did == "D4" else f"{rtt_val:.2f}"
        ax.annotate(f"{did} ({rtt_str} ms)", (row["PPS"], rtt_val), textcoords="offset points",
                    xytext=label_offsets[did], ha="center", fontsize=8.5, fontweight="bold")

ax.set_title("Paket Yogunlugu (PPS) ve Uygulama Gecikmesi (RTT) Iliskisi", fontweight="bold")
ax.set_xlabel("Iletim Katmani Paket Yogunlugu (PPS)")
ax.set_ylabel("Uygulama Katmani Ortalama RTT (ms)")
ax.set_xlim(1920, 3320)
ax.set_ylim(0, 28.5)
ax.legend(loc="upper left")
ax.grid(True, linestyle="--", alpha=0.5, zorder=1)
plt.tight_layout()
plt.savefig("sekil7_pps_rtt_korelasyon.png", dpi=300)
plt.close()

print("BASARILI: Makaledeki 7 adet IEEE sekli eksiksiz olusturuldu!")
