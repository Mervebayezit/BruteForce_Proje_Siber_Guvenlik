import time
from concurrent.futures import ThreadPoolExecutor
from server import app


def post_json(client, path, payload, remote_addr="10.0.0.10"):
    return client.post(
        path,
        json=payload,
        environ_base={"REMOTE_ADDR": remote_addr},
    )


def test_baseline_behavior():
    client = app.test_client()
    client.post("/reset")

    ok = post_json(client, "/login/baseline", {"username": "admin", "password": "LabTest_2026!"})
    assert ok.status_code == 200
    assert ok.get_json()["auth_checked"] is True

    for i in range(10):
        res = post_json(client, "/login/baseline", {"username": "admin", "password": f"wrong_{i}"})
        assert res.status_code == 401
        assert res.get_json()["auth_checked"] is True


def test_ratelimit_threshold_and_window_recovery():
    client = app.test_client()
    client.post("/reset", json={"rate_limit_max_req": 5, "rate_limit_window": 0.4})

    # İlk 5 istek pencere içinde işlenir (HTTP 401)
    for i in range(5):
        res = post_json(client, "/login/ratelimit", {"username": "admin", "password": f"bad_{i}"}, "10.0.0.20")
        assert res.status_code == 401
        assert res.get_json()["auth_checked"] is True

    # 6. ve 7. istek hız sınırına takılır (HTTP 429, parola kontrolü yapılmaz)
    for i in range(2):
        res = post_json(client, "/login/ratelimit", {"username": "admin", "password": "LabTest_2026!"}, "10.0.0.20")
        assert res.status_code == 429
        assert res.get_json()["auth_checked"] is False

    # Pencere süresi (0.4 sn) dolduktan sonra normal hizmete dönüş
    time.sleep(0.45)
    recovered = post_json(client, "/login/ratelimit", {"username": "admin", "password": "LabTest_2026!"}, "10.0.0.20")
    assert recovered.status_code == 200
    assert recovered.get_json()["status"] == "success"


def test_dynamic_block_threshold_and_unblock_recovery():
    client = app.test_client()
    client.post("/reset", json={"max_failed_attempts": 5, "block_duration": 0.4})

    # İlk 4 hatalı istek HTTP 401 döndürür
    for i in range(4):
        res = post_json(client, "/login/dynamic-block", {"username": "admin", "password": f"bad_{i}"}, "10.0.0.30")
        assert res.status_code == 401
        assert res.get_json()["auth_checked"] is True

    # 5. hatalı istek engellemeyi tetikler (HTTP 403, ip_blocked_triggered)
    fifth = post_json(client, "/login/dynamic-block", {"username": "admin", "password": "bad_4"}, "10.0.0.30")
    assert fifth.status_code == 403
    assert fifth.get_json()["status"] == "ip_blocked_triggered"
    assert fifth.get_json()["auth_checked"] is True

    # 6. istek doğru parola gönderse bile parola kontrolüne girmeden HTTP 403 alır
    sixth = post_json(client, "/login/dynamic-block", {"username": "admin", "password": "LabTest_2026!"}, "10.0.0.30")
    assert sixth.status_code == 403
    assert sixth.get_json()["status"] == "forbidden_ip_blocked"
    assert sixth.get_json()["auth_checked"] is False

    # Engelleme süresi (0.4 sn) dolduğunda normal hizmete dönüş
    time.sleep(0.45)
    unblocked = post_json(client, "/login/dynamic-block", {"username": "admin", "password": "LabTest_2026!"}, "10.0.0.30")
    assert unblocked.status_code == 200
    assert unblocked.get_json()["status"] == "success"


def test_concurrent_thread_safety_dynamic_block():
    """16 eşzamanlı iş parçacığı altında sayaç tutarlılığı (yarış durumu yok) doğrulaması."""
    client = app.test_client()
    client.post("/reset", json={"max_failed_attempts": 5, "block_duration": 30.0})

    def worker(idx):
        local_client = app.test_client()
        res = post_json(local_client, "/login/dynamic-block", {"username": "admin", "password": f"p_{idx}"}, "10.0.0.40")
        return res.status_code, res.get_json()

    with ThreadPoolExecutor(max_workers=16) as pool:
        outcomes = list(pool.map(worker, range(16)))

    codes = [c for c, _ in outcomes]
    statuses = [j["status"] for _, j in outcomes]
    checked = [j["auth_checked"] for _, j in outcomes]

    assert codes.count(401) == 4
    assert statuses.count("ip_blocked_triggered") == 1
    assert statuses.count("forbidden_ip_blocked") == 11
    assert checked.count(True) == 5
    assert checked.count(False) == 11


def test_legitimate_user_isolation_by_ip():
    """Saldırgan IP engellendiğinde farklı IP'li meşru kullanıcı etkilenmez; aynı IP'li kullanıcı engellenir."""
    client = app.test_client()
    client.post("/reset")

    for i in range(5):
        post_json(client, "/login/dynamic-block", {"username": "admin", "password": f"bad_{i}"}, "10.0.0.50")

    # Farklı IP'li meşru kullanıcı başarılı giriş yapar
    distinct_user = post_json(client, "/login/dynamic-block", {"username": "admin", "password": "LabTest_2026!"}, "10.0.0.51")
    assert distinct_user.status_code == 200

    # Saldırganla aynı IP/NAT arkasındaki meşru kullanıcı yanlış engellenir (False Positive)
    shared_ip_user = post_json(client, "/login/dynamic-block", {"username": "admin", "password": "LabTest_2026!"}, "10.0.0.50")
    assert shared_ip_user.status_code == 403
if __name__ == "__main__":
    tests = [obj for name, obj in list(globals().items()) if name.startswith("test_") and callable(obj)]
    for fn in tests:
        fn()
        print(f"PASS: {fn.__name__}")
    print(f"Toplam {len(tests)}/{len(tests)} test başarılı.")
