import time
from collections import defaultdict
from flask import Flask, request, jsonify

app = Flask(__name__)

# Deney amaçlı sabit doğrulama bilgisi
VALID_CREDENTIALS = {"admin": "LabTest_2026!"}

# Durum takibi için bellek içi yapılar
request_timestamps = defaultdict(list)
failed_attempts = defaultdict(int)
blocked_ips = {}

# Yapılandırma parametreleri
RATE_LIMIT_MAX_REQ = 5       # 10 saniyede izin verilen maksimum istek
RATE_LIMIT_WINDOW = 10       # Saniye cinsinden zaman penceresi
MAX_FAILED_ATTEMPTS = 5      # Engelleme öncesi izin verilen hatalı deneme
BLOCK_DURATION = 60          # Saniye cinsinden IP engelleme süresi


def check_credentials(username, password):
    return VALID_CREDENTIALS.get(username) == password


@app.route("/reset", methods=["POST", "GET"])
def reset_state():
    """Her yeni deneyden önce sunucu hafızasını (engellenen IP ve sayaçları) temizler."""
    request_timestamps.clear()
    failed_attempts.clear()
    blocked_ips.clear()
    return jsonify({"status": "reset_ok"}), 200


@app.route("/login/baseline", methods=["POST"])
def login_baseline():
    """Mod 1: Savunmasız (Temel) uç nokta."""
    data = request.get_json(silent=True) or {}
    username = data.get("username", "")
    password = data.get("password", "")

    if check_credentials(username, password):
        return jsonify({"status": "success", "mode": "baseline"}), 200
    return jsonify({"status": "unauthorized", "mode": "baseline"}), 401


@app.route("/login/ratelimit", methods=["POST"])
def login_ratelimit():
    """Mod 2: Kayan zaman penceresi (Sliding Window) tabanlı hız sınırlama."""
    client_ip = request.remote_addr
    now = time.time()

    request_timestamps[client_ip] = [
        ts for ts in request_timestamps[client_ip] if now - ts < RATE_LIMIT_WINDOW
    ]

    if len(request_timestamps[client_ip]) >= RATE_LIMIT_MAX_REQ:
        return jsonify({"status": "too_many_requests", "mode": "ratelimit"}), 429

    request_timestamps[client_ip].append(now)

    data = request.get_json(silent=True) or {}
    if check_credentials(data.get("username", ""), data.get("password", "")):
        return jsonify({"status": "success", "mode": "ratelimit"}), 200
    return jsonify({"status": "unauthorized", "mode": "ratelimit"}), 401


@app.route("/login/dynamic-block", methods=["POST"])
def login_dynamic_block():
    """Mod 3: Ardışık hatalı denemelerde geçici IP engelleme (Fail2Ban mantığı)."""
    client_ip = request.remote_addr
    now = time.time()

    if client_ip in blocked_ips:
        if now < blocked_ips[client_ip]:
            return jsonify({"status": "forbidden_ip_blocked", "mode": "dynamic-block"}), 403
        else:
            del blocked_ips[client_ip]
            failed_attempts[client_ip] = 0

    data = request.get_json(silent=True) or {}
    if check_credentials(data.get("username", ""), data.get("password", "")):
        failed_attempts[client_ip] = 0
        return jsonify({"status": "success", "mode": "dynamic-block"}), 200

    failed_attempts[client_ip] += 1
    if failed_attempts[client_ip] >= MAX_FAILED_ATTEMPTS:
        blocked_ips[client_ip] = now + BLOCK_DURATION
        return jsonify({"status": "ip_blocked_triggered", "mode": "dynamic-block"}), 403

    return jsonify({"status": "unauthorized", "mode": "dynamic-block"}), 401


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, threaded=True)