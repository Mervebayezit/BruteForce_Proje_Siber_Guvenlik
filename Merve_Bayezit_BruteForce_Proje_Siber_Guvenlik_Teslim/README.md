# Kaba Kuvvet (Brute Force) Saldırıları ve Uygulama Katmanı Savunma Mekanizmalarının Deneysel Analizi

**Hazırlayan:** Merve Bayezit (`2322120082`)  
**Kurum:** İstanbul Esenyurt Üniversitesi — Mühendislik ve Mimarlık Fakültesi, Bilgisayar Mühendisliği Bölümü  
**İletişim:** Mervenurbyzt7@gmail.com  

---

## 1. Proje Özeti

Bu depo; web tabanlı kimlik doğrulama uç noktalarına (`/login`) yöneltilen otomatik kaba kuvvet (brute force) saldırılarında **eşzamanlı bağlantı düzeyinin** ($k \in \{1, 4, 16\}$ iş parçacığı) ve **uygulama katmanı (Katman 7) savunma politikalarının** uygulama katmanı performans metrikleri (RPS, istemci tarafından gözlemlenen HTTP yanıt süresi, P95/P99, HTTP durum kodları ve `HTTP 0` bağlantı hataları), meşru kullanıcı QoS'u ile sunucu süreç kaynakları (`psutil` CPU % ve Peak RSS bellek) üzerindeki etkilerini **90 bağımsız deney koşusu** ($3 \times 3 \times 10$ tekrar) üzerinden inceleyen deneysel test düzeneğini, ham verileri, birim testlerini ve bilimsel bildiri çıktılarını içermektedir. Bu depo aynı zamanda `Merve_Bayezit_IEEE_Makale.docx` ve `Kaynak_Dogrulama_Tablosu.docx` belgeleriyle (`[1]`–`[27]` arası doğrulanmış 27 kaynak) birebir uyumlu deneysel çıktıları ve istatistiksel raporları içermektedir.

---

## 2. Deney Ortamı, Sürümler ve Topoloji

| Bileşen | Rol | IP Adresi / Port | Donanım & Yazılım Sürümleri |
| :--- | :--- | :--- | :--- |
| **İstemci / Deney Koşucu** | Yük Üreteci (`benchmark.py`) | Hedef: `192.168.1.23:5000` (laboratuvar IP) | Kali Linux / Python `.venv`, koşu başına `ThreadPoolExecutor`, `run_manifest.csv` ve `/tmp/pcaps/*.pcapng` |
| **Hedef Sunucu** | Kimlik Doğrulama Uygulaması (`server.py`) | `0.0.0.0:5000` (`TRUST_X_FORWARDED_FOR=0`) | Flask, Werkzeug, `psutil`, JSON yanıt gövdesinden `status` ve `auth_checked` telemetrisi |

**Not (Kaynak IP İzolasyonu):** `TRUST_X_FORWARDED_FOR=0` koşumunda sunucu başlık tabanlı IP ayrımına güvenmediğinden ortak IP yanlış engelleme oranı (`SharedFP`) aktif savunmalarda `%100,0` olarak gerçekleşmiştir. Ayrı IP yanlış engelleme oranı (`DistinctFP`) ise `ratelimit` modunda `%95,2`, `dynamic-block` modunda `%94,7` ve `baseline` modunda `%0,0` olarak ölçülmüştür.

### Savunma Politikaları (`3 × 3 × 10 = 90` Bağımsız Koşu: D1–D9)

* **Savunmasız Mod (`baseline` — D1, D2, D3):** Hız sınırlama veya IP engelleme uygulanmaz; 200 saldırı isteğinin tamamı doğrulama katmanına girer (`HTTP 401`).
* **Kayan Pencere Hız Sınırlama (`ratelimit` — D4, D5, D6):** Kayan zaman penceresi içinde eşik aşımında `HTTP 429` döner.
* **Dinamik IP Engelleme (`dynamic-block` — D7, D8, D9):** Eşik sonrası `HTTP 403` (`ip_blocked_triggered` / `forbidden_ip_blocked`) döner; tetikleyici ve engellenen istekler JSON yanıt gövdesinden kaydedilir.

---

## 3. Temel Deneysel Bulgular (90 Bağımsız Koşu · 25.12.2026 Sürümü)

* **Mod Bazlı Ortalama Metrikler:**
  * `baseline`: **484,62 RPS**, ort. **11,310 ms**, P95 **14,595 ms**, `DistinctFP` **%0,0**, `SharedFP` **%0,0**, süreç CPU **%73,00**.
  * `ratelimit`: **303,99 RPS**, ort. **19,958 ms**, P95 **25,261 ms**, `DistinctFP` **%95,2**, `SharedFP` **%100,0**, süreç CPU **%101,54**.
  * `dynamic-block`: **302,21 RPS**, ort. **19,827 ms**, P95 **25,113 ms**, `DistinctFP` **%94,7**, `SharedFP` **%100,0**, süreç CPU **%103,21**.
* **Bağlantı Hatası (`HTTP 0`):** Güncel 90 koşuluk veri setinde `D7_R05` dahil olmak üzere bağlantı hatası (`HTTP 0`) yoktur; eski `22 Aralık` raporundaki `D7_R05` hata vakası yeni koşuda tekrarlanmamıştır.
* **İstatistik Notu:** `legit_shared_fp_rate` sabit/sıfır varyanslı olduğu için ANOVA `F` değeri `nan` ve `p = N/A (sabit/sıfır varyans)` olarak raporlanır; normallik/homojenlik sapmalarında Kruskal-Wallis ve deterministik oranlar esas alınır. Süreç CPU yüzdeleri çok iş parçacıklı/çekirdekli süreç ölçümüdür.

---

## 4. Depo ve Dosya Yapısı

```text
BruteForce_Proje_Siber_Guvenlik/
├── server.py                            # Flask kimlik doğrulama sunucusu, psutil telemetrisi ve /reset bayrağı
├── benchmark.py                         # Koşu başına ThreadPoolExecutor, JSON 403 ayrımı ve PCAPNG kaydı
├── test_defenses.py                     # Savunma doğruluğu ve eşzamanlılık birim testleri (5/5 PASS)
├── pcap_analiz.py                       # Dxx_Ryy.pcapng kayıtlarını ayrıştıran ağ analiz betiği
├── istatistik_analiz.py                 # %95 GA, 2-faktörlü ANOVA, sıfır-varyans kontrolü ve Kruskal-Wallis betiği
├── grafik_uret.py                       # sekil1_mimari.png .. sekil7_qos_ve_korelasyon.png üretim betiği
├── requirements.txt                     # Python bağımlılık listesi
├── run_manifest.csv                     # 90 koşunun PCAPNG eşleme manifesti
├── kosu_ozetleri.csv                    # 90 koşunun güncel uygulama katmanı ve QoS özetleri
├── ham_istekler.csv                     # İstek bazlı ham ölçüm kayıtları (status, auth_checked, error_kind)
├── sunucu_kaynak.csv                    # 90 koşunun Flask süreci CPU (%) ve RSS (MB) telemetrisi
├── wireshark_kosu_metrikleri.csv        # 90 koşunun ağ katmanı paket, bayt, PPS ve TCP metrikleri
├── istatistik_ozet_kosullar.csv         # Senaryo bazlı betimsel istatistik ve %95 GA tablosu
├── istatistik_anova_etki.csv            # ANOVA, kısmi eta-kare ve varsayım kontrol çıktıları
└── istatistik_raporu.txt                # Özet istatistik raporu ve varsayım notları
