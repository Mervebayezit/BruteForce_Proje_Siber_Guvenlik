# Kaba Kuvvet (Brute Force) Saldırıları ve Uygulama Katmanı Savunma Mekanizmalarının Deneysel Analizi

**Hazırlayan:** Merve Bayezit (`2322120082`)  
**Kurum:** İstanbul Esenyurt Üniversitesi — Mühendislik ve Mimarlık Fakültesi, Bilgisayar Mühendisliği Bölümü  
**İletişim:** Mervenurbyzt7@gmail.com  

---

## 1. Proje Özeti

Bu depo; web tabanlı kimlik doğrulama uç noktalarına (`/login`) yöneltilen otomatik kaba kuvvet (brute force) saldırılarında **eşzamanlı bağlantı düzeyinin** ($k \in \{1, 4, 16\}$ iş parçacığı) ve **uygulama katmanı (Katman 7) savunma politikalarının** hem uygulama katmanı performans metrikleri (RPS, istemci tarafından gözlemlenen HTTP yanıt süresi, P95/P99 ve HTTP durum kodları) hem de sunucu süreç kaynakları (`psutil` CPU % ve Peak RSS bellek) ile iletim katmanı ağ trafiği dinamikleri (PPS, veri hacmi, TCP SYN, TCP RST, Retransmission) üzerindeki etkilerini **90 bağımsız deney koşusu** ($3 \times 3 \times 10$ tekrar) üzerinden inceleyen deneysel test düzeneğini, ham verileri, birim testlerini ve bilimsel bildiri çıktılarını içermektedir.

---

## 2. Deney Ortamı, Sürümler ve Topoloji

Deneyler, dış ağ gürültüsünden tamamen izole edilmiş iki düğümlü sanallaştırılmış bir yerel alan ağı (`192.168.1.0/24`) üzerinde yürütülmüştür:

| Bileşen | Rol | IP Adresi / Port | Donanım & Yazılım Sürümleri |
| :--- | :--- | :--- | :--- |
| **Saldırı ve QoS İstemcisi** | Yük Üreteci & Paket Yakalayıcı | `192.168.1.51` (Saldırgan / NAT) & `192.168.1.52` (Ayrı IP) | Kali Linux 2026.2 (Oracle VirtualBox Bridged Adapter), Python 3.12 (`ThreadPoolExecutor`), Wireshark / `tshark` |
| **Hedef Sunucu** | Kimlik Doğrulama Uygulaması | `192.168.1.24:5000` | Windows 11 Pro Host, Python 3.14.5, Flask 3.1.3, Werkzeug 3.1.9, `psutil` 7.2.2, `pytest` 9.2.0 |

### Savunma Politikaları (`3 × 3 × 10 = 90` Bağımsız Koşu: D1–D9)

* **Savunmasız Mod (`baseline` — D1, D2, D3):** Hız sınırlama veya IP engelleme uygulanmaz; 200 saldırı isteğinin tamamı arka uç kimlik doğrulama katmanına ulaşır (`HTTP 401`).
* **Kayan Pencere Hız Sınırlama (`ratelimit` — D4, D5, D6):** Aynı kaynak IP adresinden $T_w = 10$ saniyelik kayan zaman penceresi içinde en fazla $M = 5$ isteğe izin verilir (`HTTP 401`); eşik aşımında kalan 195 istek erken aşamada reddedilir (`HTTP 429`).
* **Dinamik IP Engelleme (`dynamic-block` — D7, D8, D9):** Ardışık $E_{\max} = 4$ başarısız deneme (`HTTP 401`) sonrasında 5. hatalı istekte engel tetiklenir (`HTTP 403` tetikleyici) ve takip eden istekler $T_{\text{engel}} = 60$ saniye boyunca parola kontrolü yapılmaksızın kara listeden engellenir (`HTTP 403`).

---

## 3. Temel Deneysel Bulgular (90 Bağımsız Koşu · 21.600 İstek · 306.132 Ağ Paketi)

Aşağıdaki değerler her senaryo için $N = 10$ bağımsız tekrarın ortalamalarını özetlemektedir (her koşuda 200 saldırı + 20 ayrı IP meşru + 20 ortak NAT IP meşru olmak üzere 240 istek gönderilmiştir):

| Senaryo | Savunma Modu | Thread ($k$) | Saldırı RPS | Ort. HTTP Yanıt (ms) | P95 Yanıt (ms) | HTTP 401 / 429 / 403 | Ort. Paket / Koşu | PPS (Paket/sn) | Sunucu CPU (%) | Peak RSS (MB) |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **D1** | Baseline | 1 | 230,8 | 6,3 | 10,3 | 200 / 0 / 0 | 3.402,0 | 2.456,4 | %78,6 | 56,8 |
| **D2** | Baseline | 4 | 339,3 | 11,7 | 18,0 | 200 / 0 / 0 | 3.401,6 | 3.175,3 | %86,2 | 54,5 |
| **D3** | Baseline | 16 | 397,7 | 37,5 | 48,6 | 200 / 0 / 0 | 3.400,0 | 2.785,4 | %75,1 | 55,8 |
| **D4** | Rate-Limit | 1 | 184,9 | 8,4 | 12,6 | 5 / 195 / 0 | 3.401,5 | 2.143,1 | %87,5 | 61,7 |
| **D5** | Rate-Limit | 4 | 221,0 | 18,9 | 26,6 | 5 / 195 / 0 | 3.401,4 | 2.408,4 | %104,0 | 65,7 |
| **D6** | Rate-Limit | 16 | 224,2 | 66,7 | 86,5 | 5 / 195 / 0 | 3.401,6 | 2.135,8 | %85,4 | 63,2 |
| **D7** | Dyn-Block | 1 | 187,6 | 8,3 | 12,6 | 4 / 0 / 1+195 | 3.402,0 | 2.213,6 | %91,5 | 59,1 |
| **D8** | Dyn-Block | 4 | 226,4 | 18,4 | 26,2 | 4 / 0 / 1+195 | 3.401,7 | 2.417,6 | %97,0 | 63,8 |
| **D9** | Dyn-Block | 16 | 232,4 | 64,8 | 79,6 | 4 / 0 / 1,2+194,8 | 3.401,4 | 2.230,3 | %90,7 | 63,6 |

* **Eşzamanlılık ve Kuyruklama Etkisi:** İş parçacığı sayısının 1'den 16'ya çıkarılması, izole ağda sıfır gözlenen yeniden iletim (`tcp_retransmission = 0`) olmasına rağmen soket kabul kuyruğu beklemesi ve Python GIL / `threading.Lock` eşzamanlama maliyeti nedeniyle istemci tarafından gözlemlenen ortalama HTTP yanıt süresini Baseline modunda **5,91 kat** (`6,34 ms` $\rightarrow$ `37,48 ms`), Dynamic-Block modunda ise **7,84 kat** (`8,27 ms` $\rightarrow$ `64,84 ms`) yükseltmiştir.
* **Katman 7 Yapısal Sınırı:** Dynamic-Block $k=16$ koşulunda saldırı isteklerinin **%97,4**'ünü (`194,8/200`) erken reddetmesine rağmen tüm TCP üç yollu el sıkışmaları tamamlandığı için iletim katmanı paket yoğunluğu (PPS) yalnızca **%19,9** (`2.785,4` $\rightarrow$ `2.230,3 PPS`) azalmıştır.
* **Hizmet Kalitesi (QoS) ve NAT Çakışması:** Dynamic-Block ayrı IP altındaki meşru kullanıcılar için **%100,0** HTTP 200 erişilebilirliği korurken, saldırganla aynı dış IP'yi paylaşan kurumsal NAT kullanıcılarında **%100,0** yanlış engelleme (false positive) üretmiştir.

---

## 4. Depo ve Dosya Yapısı

```text
BruteForce_Proje_Siber_Guvenlik/
├── server.py                            # Flask / Werkzeug kimlik doğrulama sunucusu ve psutil telemetrisi
├── benchmark.py                         # 90 bağımsız koşuluk (3x3x10) saldırı ve meşru kullanıcı QoS istemcisi
├── test_defenses.py                     # Pytest savunma doğruluğu ve 16-thread eşzamanlılık birim testleri (5/5)
├── pcap_analiz.py                       # Wireshark/tshark .pcapng kayıtlarını ayrıştıran ağ analiz betiği
├── grafik_uret.py                       # CSV verilerinden 300 DPI çözünürlüklü 7 adet IEEE şekli üreten betik
├── ham_istekler.csv                     # 21.600 tekil HTTP isteğine ait anonimleştirilmiş ham ölçüm kaydı
├── kosu_ozetleri.csv                    # 90 koşunun uygulama katmanı ve QoS özet istatistikleri
├── wireshark_kosu_metrikleri.csv        # 90 koşunun iletim katmanı paket, veri hacmi ve TCP bayrak metrikleri
├── sunucu_kaynak.csv                    # 90 koşunun ölçülen Flask süreci CPU (%) ve Peak RSS (MB) değerleri
├── veri_sozlugu.csv                     # Tüm CSV sütunlarının birim, tip ve yöntem tanımlarını içeren sözlük
├── D1.pcapng ... D9.pcapng              # Deney senaryolarına ait örnek Wireshark paket yakalama kayıtları
├── sekil1_mimari.png ... sekil7_*.png   # 300 DPI çözünürlüklü bilimsel analiz grafikleri
├── Merve_Bayezit_IEEE_Makale.docx       # Çift sütunlu IEEE formatında düzenlenebilir bildiri kaynağı
├── Merve_Bayezit_IEEE_Makale.pdf        # Çift sütunlu IEEE formatında nihai bilimsel bildiri
├── Merve_Bayezit_Sunum.pptx             # Proje savunma ve bulgu sunumu
├── Makale_CSV_Tutarlilik_Tablosu.docx   # Makale tabloları ile kaynak CSV verilerinin birebir doğrulama raporu
├── Kaynak_Dogrulama_Tablosu.docx        # 28 akademik kaynağın DOI/RFC doğrulama ve literatür karşılaştırma tablosu
└── Revizyon_Yanit_Raporu.docx           # Danışman geri bildirim maddelerine verilen yanıtlar ve kanıt konumları
```

---

## 5. Kurulum ve Tekrarlanabilir Çalıştırma Adımları

### Adım 1: Bağımlılıkların Kurulumu ve Savunma Birim Testleri

```bash
pip install flask==3.1.3 psutil==7.2.2 pytest==9.2.0 pandas numpy matplotlib python-docx
pytest -v test_defenses.py
```

### Adım 2: Hedef Sunucunun Başlatılması (Windows 11)

```bash
py server.py
```

### Adım 3: Ağ Yakalama, Deney Koşuları ve Grafik Üretimi

```bash
python3 benchmark.py
python3 pcap_analiz.py
py grafik_uret.py
```
