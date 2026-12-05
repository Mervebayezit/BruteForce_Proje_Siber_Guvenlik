import time
import csv
import urllib.request
import urllib.error
import json
from concurrent.futures import ThreadPoolExecutor

SERVER_URL = "http://192.168.1.24:5000"
TOTAL_REQUESTS = 200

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

def send_request(endpoint, idx):
    url = f"{SERVER_URL}/login/{endpoint}"
    payload = json.dumps({"username": "admin", "password": f"test_pass_{idx}"}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            code = resp.getcode()
    except urllib.error.HTTPError as e:
        code = e.code
    except Exception:
        code = 0
    rtt_ms = (time.perf_counter() - t0) * 1000
    return code, rtt_ms

def run_experiment(exp_id, endpoint, threads):
    # Sunucu durumunu sıfırla
    urllib.request.urlopen(f"{SERVER_URL}/reset")
    time.sleep(0.5)

    print(f"\n>>> [{exp_id}] Mod: {endpoint} | Thread: {threads} başlatılıyor...")
    start_time = time.perf_counter()
    
    with ThreadPoolExecutor(max_workers=threads) as executor:
        results = list(executor.map(lambda i: send_request(endpoint, i), range(TOTAL_REQUESTS)))
    
    total_duration = time.perf_counter() - start_time
    codes = [r[0] for r in results]
    rtts = [r[1] for r in results]

    c_401 = codes.count(401)
    c_429 = codes.count(429)
    c_403 = codes.count(403)
    c_err = codes.count(0)
    avg_rtt = sum(rtts) / len(rtts)
    req_per_sec = TOTAL_REQUESTS / total_duration

    print(f"    Süre: {total_duration:.2f}s | Hız: {req_per_sec:.1f} req/s | Ort. RTT: {avg_rtt:.2f} ms")
    print(f"    Yanıtlar -> 401: {c_401}, 429: {c_429}, 403: {c_403}, Hata: {c_err}")

    return [exp_id, endpoint, threads, TOTAL_REQUESTS, round(total_duration, 4), round(req_per_sec, 2), round(avg_rtt, 2), c_401, c_429, c_403, c_err]

if __name__ == "__main__":
    summary_rows = []
    for exp_id, endpoint, threads in SCENARIOS:
        input(f"\n[HAZIRLIK] Wireshark'ta {exp_id}.pcapng kaydını başlat (veya önceki kaydı durdurup yenisini başlat) ve ENTER'a bas...")
        row = run_experiment(exp_id, endpoint, threads)
        summary_rows.append(row)
        print(f"[TAMAMLANDI] Wireshark kaydını durdur ve '{exp_id}.pcapng' olarak kaydet!")

    with open("deney_ozeti.csv", "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["Deney_ID", "Savunma_Modu", "Thread", "Toplam_Istek", "Sure_sn", "Istek_Hizi_rps", "Ort_RTT_ms", "HTTP_401", "HTTP_429", "HTTP_403", "Baglanti_Hatasi"])
        writer.writerows(summary_rows)
    print("\nTüm deneyler bitti! 'deney_ozeti.csv' oluşturuldu.")
