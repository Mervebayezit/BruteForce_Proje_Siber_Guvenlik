import csv
import math
import numpy as np
import pandas as pd
from scipy import stats


def ci95_t(series: pd.Series):
    s = pd.to_numeric(series, errors="coerce").dropna()
    n = len(s)
    if n < 2:
        val = float(s.iloc[0]) if n == 1 else float("nan")
        return val, val, 0.0
    mean = float(s.mean())
    sd = float(s.std(ddof=1))
    se = sd / math.sqrt(n)
    t_crit = float(stats.t.ppf(0.975, df=n - 1))
    margin = t_crit * se
    return round(mean - margin, 4), round(mean + margin, 4), round(margin, 4)


def p99_val(series: pd.Series) -> float:
    s = pd.to_numeric(series, errors="coerce").dropna()
    if s.empty:
        return float("nan")
    return round(float(np.percentile(s, 99)), 4)


def two_way_anova_and_effect_sizes(df: pd.DataFrame, dv: str):
    """Dengeli 2-faktörlü ANOVA (defense_mode * concurrency_threads) ve kısmi eta-kare."""
    sub = df[["defense_mode", "concurrency_threads", dv]].dropna().copy()
    sub[dv] = pd.to_numeric(sub[dv], errors="coerce")
    sub = sub.dropna()

    grand_mean = sub[dv].mean()
    n_total = len(sub)

    ss_total = float(((sub[dv] - grand_mean) ** 2).sum())

    # Faktör A: defense_mode
    grp_a = sub.groupby("defense_mode")[dv]
    ss_a = float(sum(len(g) * ((g.mean() - grand_mean) ** 2) for _, g in grp_a))
    df_a = grp_a.ngroups - 1

    # Faktör B: concurrency_threads
    grp_b = sub.groupby("concurrency_threads")[dv]
    ss_b = float(sum(len(g) * ((g.mean() - grand_mean) ** 2) for _, g in grp_b))
    df_b = grp_b.ngroups - 1

    # Hücre ortalamaları ve etkileşim (A x B)
    cell_means = sub.groupby(["defense_mode", "concurrency_threads"])[dv].agg(["count", "mean"])
    ss_cells = float(sum(row["count"] * ((row["mean"] - grand_mean) ** 2) for _, row in cell_means.iterrows()))
    ss_ab = max(0.0, ss_cells - ss_a - ss_b)
    df_ab = max(1, df_a * df_b)

    # Hata (within-cell)
    ss_err = max(0.0, ss_total - ss_cells)
    df_err = max(1, n_total - len(cell_means))

    ms_a = ss_a / max(df_a, 1)
    ms_b = ss_b / max(df_b, 1)
    ms_ab = ss_ab / max(df_ab, 1)

    zero_var = ss_err <= 1e-12

    if zero_var:
        f_a = f_b = f_ab = None
        p_a_str = p_b_str = p_ab_str = "N/A (sabit/sıfır varyans)"
        eta_a = eta_b = eta_ab = None
        sw_p_val = None
        lev_p_val = None
    else:
        ms_err = ss_err / df_err
        f_a = round(ms_a / ms_err, 4)
        f_b = round(ms_b / ms_err, 4)
        f_ab = round(ms_ab / ms_err, 4)

        p_a_str = f"{float(stats.f.sf(f_a, df_a, df_err)):.6e}"
        p_b_str = f"{float(stats.f.sf(f_b, df_b, df_err)):.6e}"
        p_ab_str = f"{float(stats.f.sf(f_ab, df_ab, df_err)):.6e}"

        def partial_eta_sq(ss_effect: float) -> float:
            denom = ss_effect + ss_err
            return round(ss_effect / denom, 4) if denom > 0 else 0.0

        eta_a = partial_eta_sq(ss_a)
        eta_b = partial_eta_sq(ss_b)
        eta_ab = partial_eta_sq(ss_ab)

        # Normallik ve varyans homojenliği kontrolleri
        residuals = []
        for (_, _), grp in sub.groupby(["defense_mode", "concurrency_threads"]):
            vals = grp[dv].to_numpy()
            residuals.extend(vals - vals.mean())
        residuals = np.array(residuals)

        _, sw_p = stats.shapiro(residuals) if len(residuals) >= 3 else (float("nan"), float("nan"))
        cell_groups = [grp[dv].to_numpy() for _, grp in sub.groupby(["defense_mode", "concurrency_threads"]) if len(grp) >= 2]
        _, lev_p = stats.levene(*cell_groups) if len(cell_groups) >= 2 else (float("nan"), float("nan"))

        sw_p_val = round(float(sw_p), 4) if not math.isnan(sw_p) else None
        lev_p_val = round(float(lev_p), 4) if not math.isnan(lev_p) else None

    # Kruskal-Wallis alternatif (savunma modları arasında)
    mode_groups = [grp[dv].to_numpy() for _, grp in sub.groupby("defense_mode")]
    _, kw_p = stats.kruskal(*mode_groups) if len(mode_groups) >= 2 else (float("nan"), float("nan"))
    kw_p_str = f"{kw_p:.6e}" if not math.isnan(kw_p) else None

    return [
        {
            "metric": dv,
            "effect": "defense_mode",
            "df_effect": df_a,
            "df_error": df_err,
            "ss_effect": round(ss_a, 4),
            "ms_effect": round(ms_a, 4),
            "f_stat": f_a,
            "p_value": p_a_str,
            "partial_eta_sq": eta_a,
            "shapiro_resid_p": sw_p_val,
            "levene_p": lev_p_val,
            "kruskal_p_by_mode": kw_p_str,
        },
        {
            "metric": dv,
            "effect": "concurrency_threads",
            "df_effect": df_b,
            "df_error": df_err,
            "ss_effect": round(ss_b, 4),
            "ms_effect": round(ms_b, 4),
            "f_stat": f_b,
            "p_value": p_b_str,
            "partial_eta_sq": eta_b,
            "shapiro_resid_p": sw_p_val,
            "levene_p": lev_p_val,
            "kruskal_p_by_mode": kw_p_str,
        },
        {
            "metric": dv,
            "effect": "interaction_mode_x_threads",
            "df_effect": df_ab,
            "df_error": df_err,
            "ss_effect": round(ss_ab, 4),
            "ms_effect": round(ms_ab, 4),
            "f_stat": f_ab,
            "p_value": p_ab_str,
            "partial_eta_sq": eta_ab,
            "shapiro_resid_p": sw_p_val,
            "levene_p": lev_p_val,
            "kruskal_p_by_mode": kw_p_str,
        },
    ]


def main():
    kosu = pd.read_csv("kosu_ozetleri.csv")
    kaynak = pd.read_csv("sunucu_kaynak.csv")

    merged = kosu.merge(
        kaynak[["run_id", "cpu_process_pct", "rss_peak_mb", "elapsed_s"]],
        on="run_id",
        how="left",
    )

    # 1. Senaryo bazında betimsel istatistik ve %95 GA
    cond_rows = []
    for (exp_id, mode, threads), grp in merged.groupby(["exp_id", "defense_mode", "concurrency_threads"], sort=False):
        for col in [
            "attack_rps",
            "attack_mean_ms",
            "attack_median_ms",
            "attack_std_ms",
            "attack_p95_ms",
            "attack_p99_ms",
            "legit_distinct_success_rate",
            "legit_distinct_fp_rate",
            "legit_shared_success_rate",
            "legit_shared_fp_rate",
            "cpu_process_pct",
            "rss_peak_mb",
        ]:
            if col not in grp.columns:
                continue
            vals = pd.to_numeric(grp[col], errors="coerce").dropna()
            ci_low, ci_high, ci_margin = ci95_t(vals)
            cond_rows.append({
                "exp_id": exp_id,
                "defense_mode": mode,
                "concurrency_threads": threads,
                "n_runs": len(vals),
                "metric": col,
                "mean": round(float(vals.mean()), 4),
                "median": round(float(vals.median()), 4),
                "std": round(float(vals.std(ddof=1)), 4) if len(vals) > 1 else 0.0,
                "p95": round(float(np.percentile(vals, 95)), 4),
                "p99": p99_val(vals),
                "ci95_low": ci_low,
                "ci95_high": ci_high,
                "ci95_margin": ci_margin,
            })

    cond_df = pd.DataFrame(cond_rows)
    cond_df.to_csv("istatistik_ozet_kosullar.csv", index=False, encoding="utf-8")

    # 2. İki faktörlü ANOVA ve etki büyüklükleri
    anova_rows = []
    for dv in [
        "attack_rps",
        "attack_mean_ms",
        "attack_p95_ms",
        "legit_distinct_fp_rate",
        "legit_shared_fp_rate",
        "cpu_process_pct",
    ]:
        if dv in merged.columns:
            anova_rows.extend(two_way_anova_and_effect_sizes(merged, dv))

    anova_df = pd.DataFrame(anova_rows)
    anova_df.to_csv("istatistik_anova_etki.csv", index=False, encoding="utf-8")

    # 3. Özet metin raporu
    lines = [
        "=== İSTATİSTİKSEL ANALİZ RAPORU (BAĞIMSIZ TEKRARLAR) ===",
        f"Toplam koşu sayısı (n): {len(merged)}",
        f"Senaryo sayısı: {merged['exp_id'].nunique()} | Tekrar/koşul: {merged.groupby('exp_id').size().mode().iloc[0]}",
        "",
        "--- Savunma Modu Bazında Ortalama Metrikler ---",
    ]
    for mode, mgrp in merged.groupby("defense_mode", sort=False):
        lines.append(
            f"{mode}: RPS={mgrp['attack_rps'].mean():.2f}, "
            f"MeanLat={mgrp['attack_mean_ms'].mean():.3f} ms, "
            f"P95Lat={mgrp['attack_p95_ms'].mean():.3f} ms, "
            f"DistinctFP={mgrp['legit_distinct_fp_rate'].mean():.1f}%, "
            f"SharedFP={mgrp['legit_shared_fp_rate'].mean():.1f}%, "
            f"CPU={mgrp['cpu_process_pct'].mean():.2f}%"
        )

    lines.append("")
    lines.append("--- İki Faktörlü ANOVA & Kısmi Eta-Kare ---")
    lines.append(
        "Not: Normallik/homojenlik sağlanmadığında Kruskal-Wallis yalnızca savunma modları arası farkı gösterir; "
        "etkileşim testini içermez. Sabit (sıfır varyanslı) oranlarda ANOVA uygulanmaz."
    )
    for _, r in anova_df.iterrows():
        lines.append(
            f"{r['metric']} | {r['effect']}: F({r['df_effect']},{r['df_error']})={r['f_stat']}, "
            f"p={r['p_value']}, partial_eta_sq={r['partial_eta_sq']}, "
            f"Shapiro_p={r['shapiro_resid_p']}, Levene_p={r['levene_p']}, KW_p={r['kruskal_p_by_mode']}"
        )

    with open("istatistik_raporu.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print("Tamamlandı! Üretilen dosyalar: istatistik_ozet_kosullar.csv, istatistik_anova_etki.csv, istatistik_raporu.txt")


if __name__ == "__main__":
    main()
