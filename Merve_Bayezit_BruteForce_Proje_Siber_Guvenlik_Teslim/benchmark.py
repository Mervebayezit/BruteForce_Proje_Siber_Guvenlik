import csv
import http.client
import json
import os
import shutil
import statistics
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.parse import urlparse

SERVER_URL = "http://192.168.1.23:5000"
ATTACK_REQUESTS = 200
LEGIT_REQUESTS = 20
REPETITIONS = 10

ATTACK_IP = "192.168.1.51"
LEGIT_DISTINCT_IP = "192.168.1.52"
LEGIT_SHARED_IP = ATTACK_IP

PCAP_DIR = "pcaps"
TSHARK_IFACE = "eth0"  # Kali'de genelde eth0; Windows'ta tshark -D çıktısına göre değiştir
TSHARK_FILTER = "tcp port 5000"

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

_PARSED_SERVER = urlparse(SERVER_URL)
_HOST = _PARSED_SERVER.hostname
_PORT = _PARSED_SERVER.port or 80
_TLS = threading.local()
_ALL_CONNS = []
_CONNS_LOCK = threading.Lock()


def _get_conn():
    conn = getattr(_TLS, "conn", None)
    if conn is None:
        conn = http.client.HTTPConnection(_HOST, _PORT, timeout=10)
        _TLS.conn = conn
        with _CONNS_LOCK:
            _ALL_CONNS.append(conn)
    return conn


def _reset_conn():
    conn = getattr(_TLS, "conn", None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
        _TLS.conn = None
        with _CONNS_LOCK:
            if conn in _ALL_CONNS:
                _ALL_CONNS.remove(conn)


def _close_all_conns():
    with _CONNS_LOCK:
        for conn in list(_ALL_CONNS):
            try:
                conn.close()
            except Exception:
                pass
        _ALL_CONNS.clear()
    _TLS.conn = None


def _is_port_exhausted(exc: BaseException) -> bool:
    return isinstance(exc, OSError) and getattr(exc, "winerror", None) == 10048


def _classify_error(exc: BaseException) -> str:
    if _is_port_exhausted(exc):
        return "port_exhausted"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, OSError):
        return f"os_error_{getattr(exc, 'errno', 'unknown')}"
    return type(exc).__name__


def _call_endpoint(path: str, method: str = "POST"):
    for attempt in range(6):
        try:
            conn = _get_conn()
            conn.request(
                method,
                path,
                body=b"{}",
                headers={"Content-Type": "application/json", "Connection": "keep-alive"},
            )
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, json.loads(raw) if raw else {}
        except Exception as exc:
            _reset_conn()
            if attempt == 5:
                raise
            sleep_s = 0.4 * (attempt + 1) if _is_port_exhausted(exc) else 0.1 * (attempt + 1)
            time.sleep(sleep_s)


def send_http_request(endpoint, username, password, client_ip=ATTACK_IP, tracker=None):
    path = f"/login/{endpoint}"
    payload = json.dumps({
        "username": username,
        "password": password,
        "client_ip": client_ip,
    }).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-Forwarded-For": client_ip,
        "Connection": "keep-alive",
    }

    if tracker is not None:
        tracker.enter()

    t0 = time.perf_counter()
    code = 0
    server_status = "client_error"
    auth_checked = False
    error_kind = "none"

    try:
        for attempt in range(4):
            try:
                conn = _get_conn()
                conn.request("POST", path, body=payload, headers=headers)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", errors="replace")
                code = resp.status
                error_kind = "none"
                try:
                    body_json = json.loads(raw) if raw else {}
                except json.JSONDecodeError:
                    body_json = {}
                server_status = str(body_json.get("status", f"http_{code}"))
                auth_checked = bool(body_json.get("auth_checked", code in (200, 401)))
                break
            except Exception as exc:
                _reset_conn()
                code = 0
                server_status = "client_error"
                auth_checked = False
                error_kind = _classify_error(exc)
                if attempt < 3:
                    sleep_s = 0.25 * (attempt + 1) if _is_port_exhausted(exc) else 0.05
                    time.sleep(sleep_s)
    finally:
        if tracker is not None:
            tracker.exit()

    http_resp_ms = (time.perf_counter() - t0) * 1000.0
    return {
        "code": code,
        "lat_ms": round(http_resp_ms, 3),
        "server_status": server_status,
        "auth_checked": auth_checked,
        "error_kind": error_kind,
    }


class ConcurrencyTracker:
    def __init__(self):
        self._lock = threading.Lock()
        self.active = 0
        self.max_active = 0
        self.samples = []

    def enter(self):
        with self._lock:
            self.active += 1
            if self.active > self.max_active:
                self.max_active = self.active
            self.samples.append(self.active)

    def exit(self):
        with self._lock:
            self.active -= 1

    def mean_active(self):
        return round(statistics.mean(self.samples), 3) if self.samples else 0.0


def percentile(data, p):
    if not data:
        return 0.0
    s = sorted(data)
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def _summarize_legit(results):
    total = len(results)
    ok_200 = sum(1 for r in results if r["code"] == 200)
    def_403_429 = sum(1 for r in results if r["code"] in (403, 429))
    conn_0 = sum(1 for r in results if r["code"] == 0)
    lats = [r["lat_ms"] for r in results]
    return {
        "success_rate": round((ok_200 / total) * 100.0, 1) if total else 0.0,
        "defense_fp_rate": round((def_403_429 / total) * 100.0, 1) if total else 0.0,
        "conn_err_rate": round((conn_0 / total) * 100.0, 1) if total else 0.0,
        "conn_err_count": conn_0,
        "mean_ms": round(statistics.mean(lats), 3) if lats else 0.0,
        "p95_ms": round(percentile(lats, 95), 3) if lats else 0.0,
    }


def _start_tshark(pcap_path: str):
    tshark_bin = shutil.which("tshark")
    if not tshark_bin:
        return None
    return subprocess.Popen(
        [tshark_bin, "-i", TSHARK_IFACE, "-f", TSHARK_FILTER, "-w", pcap_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _stop_tshark(proc):
    if proc is None:
        return
    time.sleep(0.25)
    proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def run_single_repetition(exp_id, rep_idx, endpoint, threads):
    run_id = f"{exp_id}_R{rep_idx:02d}"
    utc_start = datetime.now(timezone.utc).isoformat()

    os.makedirs(PCAP_DIR, exist_ok=True)
    pcap_rel = f"{PCAP_DIR}/{run_id}.pcapng"

    _, reset_info = _call_endpoint("/reset", method="POST")
    trust_xff = bool(reset_info.get("trust_x_forwarded_for", False))

    tshark_proc = _start_tshark(pcap_rel)
    if tshark_proc is not None:
        time.sleep(0.4)

    _call_endpoint("/metrics/start", method="POST")
    time.sleep(0.15)

    tracker = ConcurrencyTracker()
    start_time = time.perf_counter()

    try:
        # Her koşu kendi bağımsız işçi havuzunda (max_workers=threads) çalışır
        with ThreadPoolExecutor(max_workers=threads, thread_name_prefix=f"{run_id}_w") as executor:
            futures = [
                executor.submit(send_http_request, endpoint, "admin", f"wrong_pass_{i}", ATTACK_IP, tracker)
                for i in range(ATTACK_REQUESTS)
            ]
            attack_results = [fut.result() for fut in futures]

        attack_duration = time.perf_counter() - start_time

        legit_distinct = [
            send_http_request(endpoint, "admin", "LabTest_2026!", LEGIT_DISTINCT_IP)
            for _ in range(LEGIT_REQUESTS)
        ]
        legit_shared = [
            send_http_request(endpoint, "admin", "LabTest_2026!", LEGIT_SHARED_IP)
            for _ in range(LEGIT_REQUESTS)
        ]

        _, srv_metrics = _call_endpoint("/metrics/stop", method="POST")
    finally:
        _stop_tshark(tshark_proc)

    utc_end = datetime.now(timezone.utc).isoformat()

    codes = [r["code"] for r in attack_results]
    latencies = [r["lat_ms"] for r in attack_results]
    statuses = [r["server_status"] for r in attack_results]

    c_401 = codes.count(401)
    c_429 = codes.count(429)
    c_403 = codes.count(403)
    c_0 = codes.count(0)
    c_403_trig = statuses.count("ip_blocked_triggered")
    c_403_blk = statuses.count("forbidden_ip_blocked")
    auth_checked_cnt = sum(1 for r in attack_results if r["auth_checked"])
    auth_bypassed_cnt = ATTACK_REQUESTS - auth_checked_cnt - c_0

    ld = _summarize_legit(legit_distinct)
    ls = _summarize_legit(legit_shared)

    summary = {
        "run_id": run_id,
        "exp_id": exp_id,
        "repetition": rep_idx,
        "defense_mode": endpoint,
        "concurrency_threads": threads,
        "observed_max_workers": tracker.max_active,
        "observed_mean_workers": tracker.mean_active(),
        "trust_x_forwarded_for": trust_xff,
        "attack_duration_s": round(attack_duration, 4),
        "attack_rps": round(ATTACK_REQUESTS / max(attack_duration, 1e-6), 2),
        "attack_mean_ms": round(statistics.mean(latencies), 3),
        "attack_median_ms": round(statistics.median(latencies), 3),
        "attack_std_ms": round(statistics.stdev(latencies), 3) if len(latencies) > 1 else 0.0,
        "attack_p95_ms": round(percentile(latencies, 95), 3),
        "attack_p99_ms": round(percentile(latencies, 99), 3),
        "c_401": c_401,
        "c_429": c_429,
        "c_403": c_403,
        "c_0_conn_err": c_0,
        "c_403_trigger": c_403_trig,
        "c_403_blocked": c_403_blk,
        "auth_checked_count": auth_checked_cnt,
        "auth_bypassed_count": auth_bypassed_cnt,
        "legit_distinct_success_rate": ld["success_rate"],
        "legit_distinct_fp_rate": ld["defense_fp_rate"],
        "legit_distinct_conn_err_rate": ld["conn_err_rate"],
        "legit_distinct_mean_ms": ld["mean_ms"],
        "legit_distinct_p95_ms": ld["p95_ms"],
        "legit_shared_success_rate": ls["success_rate"],
        "legit_shared_fp_rate": ls["defense_fp_rate"],
        "legit_shared_conn_err_rate": ls["conn_err_rate"],
        "legit_shared_mean_ms": ls["mean_ms"],
    }

    req_rows = []
    for traffic_type, ip_val, items in [
        ("attack", ATTACK_IP, attack_results),
        ("legit_distinct", LEGIT_DISTINCT_IP, legit_distinct),
        ("legit_shared", LEGIT_SHARED_IP, legit_shared),
    ]:
        for idx, r in enumerate(items):
            req_rows.append([
                run_id, exp_id, rep_idx, endpoint, threads, traffic_type,
                idx, ip_val, r["code"], r["lat_ms"], r["server_status"],
                int(r["auth_checked"]), r["error_kind"],
            ])

    res_row = [
        run_id, exp_id, rep_idx, endpoint, threads,
        srv_metrics.get("elapsed_s", 0.0),
        srv_metrics.get("cpu_process_pct", 0.0),
        srv_metrics.get("rss_start_mb", 0.0),
        srv_metrics.get("rss_end_mb", 0.0),
        srv_metrics.get("rss_peak_mb", 0.0),
    ]

    manifest_row = [
        run_id, exp_id, rep_idx, endpoint, threads, tracker.max_active,
        trust_xff, utc_start, utc_end, round(attack_duration, 4),
        srv_metrics.get("elapsed_s", 0.0), pcap_rel,
    ]

    return summary, req_rows, res_row, manifest_row


def main():
    summaries = []
    all_req_rows = []
    all_res_rows = []
    manifest_rows = []

    total_runs = len(SCENARIOS) * REPETITIONS
    current = 0

    try:
        for exp_id, mode, threads in SCENARIOS:
            for rep_idx in range(1, REPETITIONS + 1):
                current += 1
                print(f"[{current}/{total_runs}] Çalıştırılıyor: {exp_id}_R{rep_idx:02d} ({mode}, threads={threads})")
                summary, req_rows, res_row, manifest_row = run_single_repetition(exp_id, rep_idx, mode, threads)
                assert summary["observed_max_workers"] <= threads, (
                    f"Kapasite ihlali: {summary['run_id']} beklenen={threads}, gözlenen={summary['observed_max_workers']}"
                )
                summaries.append(summary)
                all_req_rows.extend(req_rows)
                all_res_rows.append(res_row)
                manifest_rows.append(manifest_row)
    finally:
        _close_all_conns()

    with open("kosu_ozetleri.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=list(summaries[0].keys()))
        writer.writeheader()
        writer.writerows(summaries)

    with open("ham_istekler.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "run_id", "exp_id", "repetition", "defense_mode", "concurrency_threads",
            "traffic_type", "request_idx", "client_ip", "status_code", "http_resp_ms",
            "server_status", "auth_checked", "error_kind",
        ])
        writer.writerows(all_req_rows)

    with open("sunucu_kaynak.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "run_id", "exp_id", "repetition", "defense_mode", "concurrency_threads",
            "elapsed_s", "cpu_process_pct", "rss_start_mb", "rss_end_mb", "rss_peak_mb",
        ])
        writer.writerows(all_res_rows)

    with open("run_manifest.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "run_id", "exp_id", "repetition", "defense_mode", "concurrency_threads",
            "observed_max_workers", "trust_x_forwarded_for", "utc_start", "utc_end",
            "attack_duration_s", "server_elapsed_s", "pcapng_file",
        ])
        writer.writerows(manifest_rows)

    print("90 koşu tamamlandı; CSV, run_manifest.csv ve pcaps/*.pcapng oluşturuldu.")


if __name__ == "__main__":
    main()
```[cite: 8]
