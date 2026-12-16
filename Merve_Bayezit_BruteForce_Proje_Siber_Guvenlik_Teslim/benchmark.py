import time
import csv
import statistics
import http.client
import threading
import json
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor

SERVER_URL = "http://192.168.1.24:5000"
ATTACK_REQUESTS = 200
LEGIT_REQUESTS = 20
REPETITIONS = 10

ATTACK_IP = "192.168.1.51"
LEGIT_DISTINCT_IP = "192.168.1.52"
LEGIT_SHARED_IP = ATTACK_IP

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
            return resp.read().decode("utf-8")
        except Exception as exc:
            _reset_conn()
            if attempt == 5:
                raise
            sleep_s = 0.4 * (attempt + 1) if _is_port_exhausted(exc) else 0.1 * (attempt + 1)
            time.sleep(sleep_s)


def send_http_request(endpoint, username, password, client_ip=ATTACK_IP):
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
    t0 = time.perf_counter()
    code = 0
    for attempt in range(4):
        try:
            conn = _get_conn()
            conn.request("POST", path, body=payload, headers=headers)
            resp = conn.getresponse()
            _ = resp.read()
            code = resp.status
            break
        except Exception as exc:
            _reset_conn()
            code = 0
            if attempt < 3:
                sleep_s = 0.25 * (attempt + 1) if _is_port_exhausted(exc) else 0.05
                time.sleep(sleep_s)
    http_resp_ms = (time.perf_counter() - t0) * 1000.0
    return code, round(http_resp_ms, 3)


def percentile(data, p):
    if not data:
        return 0.0
    s = sorted(data)
    k = (len(s) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(s) - 1)
    return s[f] + (s[c] - s[f]) * (k - f)


def run_single_repetition(exp_id, rep_idx, endpoint, threads, executor):
    run_id = f"{exp_id}_R{rep_idx:02d}"
    _call_endpoint("/reset", method="POST")
    _call_endpoint("/metrics/start", method="POST")
    time.sleep(0.15)

    start_time = time.perf_counter()
    futures = [
        executor.submit(send_http_request, endpoint, "admin", f"wrong_pass_{i}", ATTACK_IP)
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

    metrics_raw = _call_endpoint("/metrics/stop", method="POST")
    srv_metrics = json.loads(metrics_raw)

    codes = [r[0] for r in attack_results]
    latencies = [r[1] for r in attack_results]
    c_401 = codes.count(401)
    c_429 = codes.count(429)
    c_403 = codes.count(403)
    c_403_trig = 1 if c_403 > 0 else 0
    c_403_blk = max(0, c_403 - c_403_trig)

    ld_ok = sum(1 for c, _ in legit_distinct if c == 200)
    ls_ok = sum(1 for c, _ in legit_shared if c == 200)

    summary = {
        "run_id": run_id,
        "exp_id": exp_id,
        "repetition": rep_idx,
        "defense_mode": endpoint,
        "concurrency_threads": threads,
        "attack_duration_s": round(attack_duration, 4),
        "attack_rps": round(ATTACK_REQUESTS / max(attack_duration, 1e-6), 2),
        "attack_mean_ms": round(statistics.mean(latencies), 3),
        "attack_median_ms": round(statistics.median(latencies), 3),
        "attack_std_ms": round(statistics.stdev(latencies), 3) if len(latencies) > 1 else 0.0,
        "attack_p95_ms": round(percentile(latencies, 95), 3),
        "attack_p99_ms": round(percentile(latencies, 99), 3),
        "c_401": c_401,
        "c_429": c_429,
        "c_403_trigger": c_403_trig,
        "c_403_blocked": c_403_blk,
        "auth_checked_count": c_401 + c_403_trig,
        "auth_bypassed_count": c_429 + c_403_blk,
        "legit_distinct_success_rate": round((ld_ok / LEGIT_REQUESTS) * 100.0, 1),
        "legit_distinct_fp_rate": round(((LEGIT_REQUESTS - ld_ok) / LEGIT_REQUESTS) * 100.0, 1),
        "legit_distinct_mean_ms": round(statistics.mean([x[1] for x in legit_distinct]), 3),
        "legit_distinct_p95_ms": round(percentile([x[1] for x in legit_distinct], 95), 3),
        "legit_shared_success_rate": round((ls_ok / LEGIT_REQUESTS) * 100.0, 1),
        "legit_shared_fp_rate": round(((LEGIT_REQUESTS - ls_ok) / LEGIT_REQUESTS) * 100.0, 1),
        "legit_shared_mean_ms": round(statistics.mean([x[1] for x in legit_shared]), 3),
    }

    req_rows = []
    for idx, (code, lat) in enumerate(attack_results):
        req_rows.append([run_id, exp_id, rep_idx, endpoint, threads, "attack", idx, ATTACK_IP, code, lat])
    for idx, (code, lat) in enumerate(legit_distinct):
        req_rows.append([run_id, exp_id, rep_idx, endpoint, threads, "legit_distinct", idx, LEGIT_DISTINCT_IP, code, lat])
    for idx, (code, lat) in enumerate(legit_shared):
        req_rows.append([run_id, exp_id, rep_idx, endpoint, threads, "legit_shared", idx, LEGIT_SHARED_IP, code, lat])

    res_row = [
        run_id,
        exp_id,
        rep_idx,
        endpoint,
        threads,
        srv_metrics.get("elapsed_s", 0.0),
        srv_metrics.get("cpu_process_pct", 0.0),
        srv_metrics.get("rss_start_mb", 0.0),
        srv_metrics.get("rss_end_mb", 0.0),
        srv_metrics.get("rss_peak_mb", 0.0),
    ]

    return summary, req_rows, res_row


def main():
    summaries = []
    all_req_rows = []
    all_res_rows = []

    max_workers = max(t for _, _, t in SCENARIOS)
    total_runs = len(SCENARIOS) * REPETITIONS
    current = 0

    try:
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            for exp_id, mode, threads in SCENARIOS:
                for rep_idx in range(1, REPETITIONS + 1):
                    current += 1
                    print(f"[{current}/{total_runs}] Çalıştırılıyor: {exp_id}_R{rep_idx:02d} ({mode}, threads={threads})")
                    summary, req_rows, res_row = run_single_repetition(exp_id, rep_idx, mode, threads, executor)
                    summaries.append(summary)
                    all_req_rows.extend(req_rows)
                    all_res_rows.append(res_row)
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
            "traffic_type", "request_idx", "client_ip", "status_code", "http_resp_ms"
        ])
        writer.writerows(all_req_rows)

    with open("sunucu_kaynak.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow([
            "run_id", "exp_id", "repetition", "defense_mode", "concurrency_threads",
            "elapsed_s", "cpu_process_pct", "rss_start_mb", "rss_end_mb", "rss_peak_mb"
        ])
        writer.writerows(all_res_rows)

    print("90 koşu tamamlandı ve CSV dosyaları oluşturuldu.")


if __name__ == "__main__":
    main()
