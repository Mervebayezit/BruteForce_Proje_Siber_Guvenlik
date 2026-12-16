import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from scipy import stats

plt.rcParams["figure.dpi"] = 180
plt.rcParams["axes.grid"] = True
plt.rcParams["grid.alpha"] = 0.25

MODE_ORDER = ["baseline", "ratelimit", "dynamic-block"]
MODE_LABELS = {
    "baseline": "Baseline (Mod 1)",
    "ratelimit": "Rate Limit (Mod 2)",
    "dynamic-block": "Dynamic Block (Mod 3)",
}
MODE_COLORS = {
    "baseline": "#3B6E8C",
    "ratelimit": "#D97724",
    "dynamic-block": "#B83A2D",
}
THREAD_ORDER = [1, 4, 16]


def ci95_halfwidth(values: np.ndarray) -> float:
    n = len(values)
    if n < 2:
        return 0.0
    sd = float(np.std(values, ddof=1))
    se = sd / np.sqrt(n)
    t_crit = float(stats.t.ppf(0.975, df=n - 1))
    return float(t_crit * se)


def load_datasets():
    kosu = pd.read_csv("kosu_ozetleri.csv")
    kaynak = pd.read_csv("sunucu_kaynak.csv")
    ham = pd.read_csv("ham_istekler.csv")
    merged = kosu.merge(
        kaynak[["run_id", "cpu_process_pct", "rss_peak_mb", "elapsed_s"]],
        on="run_id",
        how="left",
    )
    return merged, ham


def fig1_mimari(out_path="sekil1_mimari.png"):
    fig, ax = plt.subplots(figsize=(9, 4.2))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5)
    ax.axis("off")

    boxes = [
        (0.4, 1.5, 2.4, 2.0, "#EBF2F7", "#2B5B84", "İstemci / Deney Koşucu\n(benchmark.py)\n• D1–D9 (3×3 matris)\n• n = 10 bağımsız tekrar\n• 200 saldırı + 40 meşru"),
        (3.8, 1.5, 2.6, 2.0, "#FDF3E7", "#C86D19", "Flask Uç Noktaları\n(server.py)\n• /login/baseline\n• /login/ratelimit\n• /login/dynamic-block"),
        (7.2, 2.75, 2.4, 1.4, "#EDF6EE", "#2E7D32", "İstatistik & Görsel\n(istatistik_analiz.py)\n• %95 GA, 2-Yönlü ANOVA\n• Kruskal-Wallis & η²"),
        (7.2, 0.85, 2.4, 1.4, "#F6ECEB", "#9E2A2B", "Ağ & Kaynak Telemetri\n• Wireshark / tshark\n• psutil CPU (%) & RAM"),
    ]

    for x, y, w, h, fc, ec, txt in boxes:
        rect = mpatches.FancyBboxPatch(
            (x, y), w, h,
            boxstyle="round,pad=0.06,rounding_size=0.12",
            facecolor=fc, edgecolor=ec, linewidth=1.6,
        )
        ax.add_patch(rect)
        ax.text(x + w / 2, y + h / 2, txt, ha="center", va="center", fontsize=8.5, color="#1F2937")

    arrow_kw = dict(arrowstyle="-|>", lw=1.6, color="#374151", mutation_scale=12)
    ax.annotate("", xy=(3.75, 2.5), xytext=(2.85, 2.5), arrowprops=arrow_kw)
    ax.text(3.3, 2.75, "HTTP POST\n(JSON + IP)", ha="center", va="bottom", fontsize=7.5, color="#374151")

    ax.annotate("", xy=(7.15, 3.45), xytext=(6.45, 2.85), arrowprops=arrow_kw)
    ax.annotate("", xy=(7.15, 1.55), xytext=(6.45, 2.15), arrowprops=arrow_kw)

    ax.text(5.0, 4.55, "Deneysel Benchmark ve Katmanlar Arası Doğrulama Mimarisi (n = 90 Koşu)",
            ha="center", va="center", fontsize=10.5, fontweight="bold", color="#111827")
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def fig2_yanit_suresi(df: pd.DataFrame, out_path="sekil2_yanit_suresi.png"):
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.4))

    x = np.arange(len(THREAD_ORDER))
    width = 0.25
    for idx, mode in enumerate(MODE_ORDER):
        means, cis = [], []
        for t in THREAD_ORDER:
            vals = df[(df["defense_mode"] == mode) & (df["concurrency_threads"] == t)]["attack_mean_ms"].to_numpy()
            means.append(float(np.mean(vals)))
            cis.append(ci95_halfwidth(vals))
        offset = (idx - 1) * width
        axes[0].bar(
            x + offset, means, width=width, yerr=cis, capsize=3,
            color=MODE_COLORS[mode], label=MODE_LABELS[mode], alpha=0.9,
        )
    axes[0].set_xticks(x)
    axes[0].set_xticklabels([f"{t} Thread" for t in THREAD_ORDER])
    axes[0].set_ylabel("İstemci HTTP Yanıt Süresi Ort. (ms)")
    axes[0].set_title("Saldırı Ortalama HTTP Yanıt Süresi (%95 GA, n=10/koşul)")
    axes[0].legend(fontsize=8)

    for idx, mode in enumerate(MODE_ORDER):
        means, cis = [], []
        for t in THREAD_ORDER:
            vals = df[(df["defense_mode"] == mode) & (df["concurrency_threads"] == t)]["attack_p95_ms"].to_numpy()
            means.append(float(np.mean(vals)))
            cis.append(ci95_halfwidth(vals))
        offset = (idx - 1) * width
        axes[1].bar(
            x + offset, means, width=width, yerr=cis, capsize=3,
            color=MODE_COLORS[mode], label=MODE_LABELS[mode], alpha=0.9,
        )
    axes[1].set_xticks(x)
    axes[1].set_xticklabels([f"{t} Thread" for t in THREAD_ORDER])
    axes[1].set_ylabel("İstemci HTTP Yanıt Süresi P95 (ms)")
    axes[1].set_title("Saldırı P95 HTTP Yanıt Süresi (%95 GA, n=10/koşul)")
    axes[1].legend(fontsize=8)

    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def fig3_rps_karsilastirma(df: pd.DataFrame, out_path="sekil3_rps_karsilastirma.png"):
    fig, ax = plt.subplots(figsize=(7.5, 4.3))
    x = np.arange(len(THREAD_ORDER))
    width = 0.25

    for idx, mode in enumerate(MODE_ORDER):
        means, cis = [], []
        for t in THREAD_ORDER:
            vals = df[(df["defense_mode"] == mode) & (df["concurrency_threads"] == t)]["attack_rps"].to_numpy()
            means.append(float(np.mean(vals)))
            cis.append(ci95_halfwidth(vals))
        offset = (idx - 1) * width
        ax.bar(
            x + offset, means, width=width, yerr=cis, capsize=3,
            color=MODE_COLORS[mode], label=MODE_LABELS[mode], alpha=0.9,
        )

    ax.set_xticks(x)
    ax.set_xticklabels([f"{t} Eşzamanlı Thread" for t in THREAD_ORDER])
    ax.set_ylabel("Saldırı İstek Hızı — RPS (istek/sn)")
    ax.set_title("Savunma Modu ve Eşzamanlılığa Göre RPS (%95 GA, n=90 toplam)")
    ax.legend(fontsize=8.5)
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def fig4_http_durum_kodlari(df: pd.DataFrame, out_path="sekil4_http_durum_kodlari.png"):
    fig, ax = plt.subplots(figsize=(8.5, 4.3))
    grp = df.groupby(["exp_id", "defense_mode"], sort=False)[["c_401", "c_429", "c_403_trigger", "c_403_blocked"]].mean()
    x = np.arange(len(grp))

    c401 = grp["c_401"].to_numpy()
    c429 = grp["c_429"].to_numpy()
    c403t = grp["c_403_trigger"].to_numpy()
    c403b = grp["c_403_blocked"].to_numpy()

    ax.bar(x, c401, label="HTTP 401 (Yetkisiz)", color="#4A7C9B")
    ax.bar(x, c429, bottom=c401, label="HTTP 429 (Hız Sınırı)", color="#E08E26")
    ax.bar(x, c403t, bottom=c401 + c429, label="HTTP 403 Tetikleyici (5. Hata)", color="#C0392B")
    ax.bar(x, c403b, bottom=c401 + c429 + c403t, label="HTTP 403 Engellenen", color="#7B241C")

    ax.set_xticks(x)
    ax.set_xticklabels([f"{idx[0]}\n({idx[1][:4]})" for idx in grp.index], fontsize=8)
    ax.set_ylabel("Koşu Başına Ortalama İstek Sayısı (200 Saldırı İsteği)")
    ax.set_title("Senaryolara Göre HTTP Durum Kodu Dağılımı (n=10 tekrar/senaryo)")
    ax.legend(fontsize=8, ncol=2)
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def fig5_pps_yogunluk(df: pd.DataFrame, out_path="sekil5_pps_yogunluk.png"):
    fig, ax = plt.subplots(figsize=(7.5, 4.2))
    data_by_mode = [df[df["defense_mode"] == m]["attack_duration_s"].to_numpy() for m in MODE_ORDER]
    bp = ax.boxplot(data_by_mode, tick_labels=[MODE_LABELS[m] for m in MODE_ORDER], patch_artist=True)
    for patch, mode in zip(bp["boxes"], MODE_ORDER):
        patch.set_facecolor(MODE_COLORS[mode])
        patch.set_alpha(0.75)
    ax.set_ylabel("200 Saldırı İsteği Tamamlanma Süresi (sn)")
    ax.set_title("Savunma Modlarına Göre Saldırı Turu Süre Dağılımı (n=30/mod)")
    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def fig6_sunucu_cpu_rss(df: pd.DataFrame, out_path="sekil6_sunucu_cpu_rss.png"):
    fig, axes = plt.subplots(1, 2, figsize=(10.5, 4.2))

    cpu_means, cpu_cis = [], []
    rss_means, rss_cis = [], []
    for mode in MODE_ORDER:
        c_vals = df[df["defense_mode"] == mode]["cpu_process_pct"].dropna().to_numpy()
        r_vals = df[df["defense_mode"] == mode]["rss_peak_mb"].dropna().to_numpy()
        cpu_means.append(float(np.mean(c_vals)))
        cpu_cis.append(ci95_halfwidth(c_vals))
        rss_means.append(float(np.mean(r_vals)))
        rss_cis.append(ci95_halfwidth(r_vals))

    x = np.arange(len(MODE_ORDER))
    colors = [MODE_COLORS[m] for m in MODE_ORDER]

    axes[0].bar(x, cpu_means, yerr=cpu_cis, capsize=4, color=colors, alpha=0.88)
    axes[0].set_xticks(x)
    axes[0].set_xticklabels([MODE_LABELS[m] for m in MODE_ORDER], fontsize=8)
    axes[0].set_ylabel("psutil Süreç CPU Kullanımı (%)")
    axes[0].set_title("Sunucu CPU Kullanımı (%95 GA, n=30/mod)")

    axes[1].bar(x, rss_means, yerr=rss_cis, capsize=4, color=colors, alpha=0.88)
    axes[1].set_xticks(x)
    axes[1].set_xticklabels([MODE_LABELS[m] for m in MODE_ORDER], fontsize=8)
    axes[1].set_ylabel("Tepe RSS Bellek (MB)")
    axes[1].set_title("Sunucu Tepe RSS Bellek (%95 GA, n=30/mod)")

    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def fig7_qos_ve_korelasyon(df: pd.DataFrame, out_path="sekil7_qos_ve_korelasyon.png"):
    fig, axes = plt.subplots(1, 2, figsize=(10.8, 4.2))

    x = np.arange(len(MODE_ORDER))
    w = 0.34
    dist_fp = [df[df["defense_mode"] == m]["legit_distinct_fp_rate"].mean() for m in MODE_ORDER]
    shar_fp = [df[df["defense_mode"] == m]["legit_shared_fp_rate"].mean() for m in MODE_ORDER]

    axes[0].bar(x - w / 2, dist_fp, width=w, label="Ayrı IP Meşru FP (%)", color="#2E7D32")
    axes[0].bar(x + w / 2, shar_fp, width=w, label="Ortak IP Meşru FP (%)", color="#B83A2D")
    axes[0].set_xticks(x)
    axes[0].set_xticklabels([MODE_LABELS[m] for m in MODE_ORDER], fontsize=8)
    axes[0].set_ylabel("Yanlış Engelleme Oranı — FP (%)")
    axes[0].set_ylim(0, 112)
    axes[0].set_title("Saldırı Sonrası Meşru Kullanıcı FP Oranı")
    axes[0].legend(fontsize=8)

    for mode in MODE_ORDER:
        sub = df[df["defense_mode"] == mode]
        axes[1].scatter(
            sub["attack_rps"], sub["attack_p95_ms"],
            color=MODE_COLORS[mode], label=MODE_LABELS[mode], alpha=0.75, s=32,
        )
    axes[1].set_xlabel("Saldırı İstek Hızı — RPS (istek/sn)")
    axes[1].set_ylabel("Saldırı P95 HTTP Yanıt Süresi (ms)")
    axes[1].set_title("RPS ile P95 Yanıt Süresi İlişkisi (n=90)")
    axes[1].legend(fontsize=8)

    plt.tight_layout()
    plt.savefig(out_path, dpi=180)
    plt.close(fig)


def main():
    merged, _ = load_datasets()
    fig1_mimari()
    fig2_yanit_suresi(merged)
    fig3_rps_karsilastirma(merged)
    fig4_http_durum_kodlari(merged)
    fig5_pps_yogunluk(merged)
    fig6_sunucu_cpu_rss(merged)
    fig7_qos_ve_korelasyon(merged)
    print("7 grafik başarıyla üretildi: sekil1_mimari.png .. sekil7_qos_ve_korelasyon.png")


if __name__ == "__main__":
    main()