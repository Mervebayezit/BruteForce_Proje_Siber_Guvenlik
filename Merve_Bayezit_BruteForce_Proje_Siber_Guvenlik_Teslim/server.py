import os
import time
import threading
import psutil
from collections import defaultdict
from flask import Flask, request, jsonify

app = Flask(__name__)

# Deney amaçlı sentetik kimlik bilgisi
VALID_CREDENTIALS = {"admin": "LabTest_2026!"}

# Kontrollü test ortamı için X-Forwarded-For güven ayarı
TRUST_X_FORWARDED_FOR = os.environ.get("TRUST_X_FORWARDED_FOR", "0").lower() in ("1", "true", "yes")

# Eşzamanlı erişim güvenliği için kilit (Race condition önlemi)
state_lock = threading.Lock()

# Durum takibi için bellek içi yapılar
request_timestamps = defaultdict(list)
failed_attempts = defaultdict(int)
blocked_ips = {}

# Varsayılan savunma yapılandırma parametreleri
DEFAULT_RATE_LIMIT_MAX_REQ = 5     # 10 saniyede izin verilen maksimum istek
DEFAULT_RATE_LIMIT_WINDOW = 10.0   # Saniye cinsinden kayan zaman penceresi
DEFAULT_MAX_FAILED_ATTEMPTS = 5    # 4 adet 401 sonrası 5. hatalı istekte engel tetiklenir
DEFAULT_BLOCK_DURATION = 60.0      # Saniye cinsinden IP engelleme süresi

config = {
    "rate_limit_max_req": DEFAULT_RATE_LIMIT_MAX_REQ,
    "rate_limit_window": DEFAULT_RATE_LIMIT_WINDOW,
    "max_failed_attempts": DEFAULT_MAX_FAILED_ATTEMPTS,
    "block_duration": DEFAULT_BLOCK_DURATION,
}

# Sunucu süreç (CPU/RAM) ölçüm değişkenleri
process = psutil.Process()
metrics_state = {
    "active": False,
    "t_start": 0.0,
    "cpu_start": None,
    "rss_start_mb": 0.0,
    "rss_peak_mb": 0.0,
    "sampler_thread": None,
}


def get_client_ip() -> str:
    if TRUST_X_FORWARDED_FOR:
        xff = request.headers.get("X-Forwarded-For", "").strip()
        if xff:
            first_ip = xff.split(",")[0].strip()
            if first_ip:
                return first_ip
    return request.remote_addr or "unknown"


def _sample_memory():
    while metrics_state["active"]:
        try:
            rss_mb = process.memory_info().rss / (1024 * 1024)
            if rss_mb > metrics_state["rss_peak_mb"]:
                metrics_state["rss_peak_mb"] = rss_mb
        except Exception:
            pass
        time.sleep(0.05)


def check_credentials(username: str, password: str) -> bool:
    return VALID_CREDENTIALS.get(username) == password


@app.route("/reset", methods=["POST", "GET"])
def reset_state():
    """Her deney koşusu öncesinde sunucu sayaçlarını ve engelleri sıfırlar."""
    body = request.get_json(silent=True) or {}
    with state_lock:
        request_timestamps.clear()
        failed_attempts.clear()
        blocked_ips.clear()
        config["rate_limit_max_req"] = int(body.get("rate_limit_max_req", DEFAULT_RATE_LIMIT_MAX_REQ))
        config["rate_limit_window"] = float(body.get("rate_limit_window", DEFAULT_RATE_LIMIT_WINDOW))
        config["max_failed_attempts"] = int(body.get("max_failed_attempts", DEFAULT_MAX_FAILED_ATTEMPTS))
        config["block_duration"] = float(body.get("block_duration", DEFAULT_BLOCK_DURATION))
    return jsonify({
        "status": "reset_ok",
        "config": config,
        "trust_x_forwarded_for": TRUST_X_FORWARDED_FOR,
    }), 200


@app.route("/metrics/start", methods=["POST"])
def start_metrics():
    """Deney koşusu süresince Flask sürecinin gerçek CPU ve RAM kullanımını ölçmeye başlar."""
    rss_now = process.memory_info().rss / (1024 * 1024)
    metrics_state["active"] = True
    metrics_state["t_start"] = time.perf_counter()
    metrics_state["cpu_start"] = process.cpu_times()
    metrics_state["rss_start_mb"] = rss_now
    metrics_state["rss_peak_mb"] = rss_now
    t = threading.Thread(target=_sample_memory, daemon=True)
    metrics_state["sampler_thread"] = t
    t.start()
    return jsonify({"status": "metrics_started"}), 200


@app.route("/metrics/stop", methods=["POST"])
def stop_metrics():
    """Ölçümü durdurur ve ölçülen CPU (%) ile RAM (MB) değerlerini döndürür."""
    metrics_state["active"] = False
    if metrics_state["sampler_thread"] is not None:
        metrics_state["sampler_thread"].join(timeout=0.5)
    t_end = time.perf_counter()
    cpu_end = process.cpu_times()
    rss_end = process.memory_info().rss / (1024 * 1024)
    elapsed = max(t_end - metrics_state["t_start"], 1e-6)

    cpu_start = metrics_state["cpu_start"]
    cpu_user_delta = cpu_end.user - cpu_start.user
    cpu_sys_delta = cpu_end.system - cpu_start.system
    cpu_pct = ((cpu_user_delta + cpu_sys_delta) / elapsed) * 100.0
    peak_mb = max(metrics_state["rss_peak_mb"], rss_end)

    return jsonify({
        "elapsed_s": round(elapsed, 4),
        "cpu_process_pct": round(cpu_pct, 2),
        "rss_start_mb": round(metrics_state["rss_start_mb"], 2),
        "rss_end_mb": round(rss_end, 2),
        "rss_peak_mb": round(peak_mb, 2),
    }), 200


@app.route("/login/baseline", methods=["POST"])
def login_baseline():
    """Mod 1: Savunmasız temel uç nokta (Tüm istekler doğrulama katmanına girer)."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    if check_credentials(username, password):
        return jsonify({"status": "success", "mode": "baseline", "auth_checked": True}), 200
    return jsonify({"status": "unauthorized", "mode": "baseline", "auth_checked": True}), 401


@app.route("/login/ratelimit", methods=["POST"])
def login_ratelimit():
    """Mod 2: Kayan zaman penceresi (Sliding Window) tabanlı hız sınırlama."""
    client_ip = get_client_ip()
    now = time.time()

    with state_lock:
        window = config["rate_limit_window"]
        max_req = config["rate_limit_max_req"]
        request_timestamps[client_ip] = [
            ts for ts in request_timestamps[client_ip] if now - ts < window
        ]
        if len(request_timestamps[client_ip]) >= max_req:
            return jsonify({
                "status": "too_many_requests",
                "mode": "ratelimit",
                "auth_checked": False
            }), 429
        request_timestamps[client_ip].append(now)

    data = request.get_json(silent=True) or {}
    if check_credentials(data.get("username", ""), data.get("password", "")):
        return jsonify({"status": "success", "mode": "ratelimit", "auth_checked": True}), 200
    return jsonify({"status": "unauthorized", "mode": "ratelimit", "auth_checked": True}), 401


@app.route("/login/dynamic-block", methods=["POST"])
def login_dynamic_block():
    """Mod 3: 4 hatalı deneme (401) sonrası 5. hatalı denemede geçici IP engelleme (403)."""
    client_ip = get_client_ip()
    now = time.time()

    with state_lock:
        if client_ip in blocked_ips:
            if now < blocked_ips[client_ip]:
                return jsonify({
                    "status": "forbidden_ip_blocked",
                    "mode": "dynamic-block",
                    "auth_checked": False
                }), 403
            else:
                del blocked_ips[client_ip]
                failed_attempts[client_ip] = 0

    data = request.get_json(silent=True) or {}
    is_valid = check_credentials(data.get("username", ""), data.get("password", ""))

    with state_lock:
        if is_valid:
            failed_attempts[client_ip] = 0
            return jsonify({"status": "success", "mode": "dynamic-block", "auth_checked": True}), 200

        failed_attempts[client_ip] += 1
        if failed_attempts[client_ip] >= config["max_failed_attempts"]:
            blocked_ips[client_ip] = now + config["block_duration"]
            return jsonify({
                "status": "ip_blocked_triggered",
                "mode": "dynamic-block",
                "auth_checked": True
            }), 403

    return jsonify({"status": "unauthorized", "mode": "dynamic-block", "auth_checked": True}), 401


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, threaded=True)
