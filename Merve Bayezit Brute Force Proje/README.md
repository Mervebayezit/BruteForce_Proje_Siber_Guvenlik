# Kaba Kuvvet (Brute Force) Saldırıları ve Uygulama Katmanı Savunma Mekanizmalarının Deneysel Analizi

**Hazırlayan:** Merve Bayezit (`2322120082`)\
**Kurum:** İstanbul Esenyurt Üniversitesi — Mühendislik ve Mimarlık Fakültesi, Bilgisayar Mühendisliği Bölümü\
**İletişim:** Mervenurbyzt7@gmail.com

---

## 1. Proje Özeti

Bu depo; web tabanlı kimlik doğrulama uç noktalarına (`/login`) yöneltilen otomatik kaba kuvvet (brute force) saldırılarında **eşzamanlı bağlantı düzeyinin** ($k \in \{1, 4, 16\}$ iş parçacığı) ve **uygulama katmanı (Katman 7) savunma mimarilerinin** hem uygulama katmanı performans metrikleri (RPS, RTT, HTTP durum kodları) hem de iletim katmanı ağ trafiği dinamikleri (PPS, TCP SYN, TCP RST, Retransmission) üzerindeki etkilerini inceleyen deneysel test düzeneğini, ham paket yakalama kayıtlarını ve bilimsel bildiri çıktılarını içermektedir.

---

## 2. Deney Ortamı ve Topoloji

Deneyler, dış ağ gürültüsünden tamamen izole edilmiş iki düğümlü sanallaştırılmış bir yerel alan ağı (`192.168.1.0/24`) üzerinde yürütülmüştür:

| Bileşen | Rol | IP Adresi / Port | Donanım & Yazılım Yapılandırması |
| :--- | :--- | :--- | :--- |
| **Saldırı İstemcisi** | Yük Üreteci & Paket Yakalayıcı | `192.168.1.51` (`eth0`) | Kali Linux 2026.2 (Oracle VirtualBox Bridged Adapter), Python 3.12 (`ThreadPoolExecutor`), Wireshark / `tshark` |
| **Hedef Sunucu** | Kimlik Doğrulama Uygulaması | `192.168.1.24:5000` | Windows 11 Host, Python 3.14, Flask / Werkzeug 3.1.9 WSGI Sunucusu |

### Savunma Politikaları (`3 × 3` Tam Faktöriyel Tasarım: D1–D9)

* **Savunmasız Mod (`baseline` — D1, D2, D3):** Herhangi bir hız sınırlama veya IP engelleme uygulanmaz; tüm denemeler arka uç parola doğrulama katmanına ulaşır (`HTTP 401`).
* **Kayan Pencere Hız Sınırlama (`ratelimit` — D4, D5, D6):** Aynı kaynak IP adresinden $T_w = 10$ saniyelik kayan zaman penceresi içinde en fazla $M = 5$ isteğe izin verilir; eşik aşımında istekler erken aşamada reddedilir (`HTTP 429`).
* **Dinamik IP Engelleme (`dynamic-block` — D7, D8, D9):** Ardışık $E_{\max} = 4$ başarısız kimlik doğrulama denemesinin ardından istemci IP adresi bellek içi kara listeye alınır ve müteakip tüm istekler parola kontrolü yapılmaksızın engellenir (`HTTP 403`).

---

## 3. Temel Deneysel Bulgular (1.800 İstek · 23.884 Ağ Paketi)

| Senaryo | Savunma Modu | Thread ($k$) | Süre (sn) | İstek Hızı (RPS) | Ort. RTT (ms) | HTTP 401 | HTTP 429 / 403 | Paket Sayısı | PPS | TCP SYN | TCP RST |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **D1** | Baseline | 1 | 0,611 | 327,3 | 2,95 | 200 | 0 | 2.586 | 2.316,5 | 201 | 371 |
| **D2** | Baseline | 4 | 0,353 | 566,0 | 6,54 | 200 | 0 | 2.609 | 2.880,5 | 201 | 200 |
| **D3** | Baseline | 16 | 0,315 | 634,3 | 20,92 | 200 | 0 | 2.605 | 3.155,7 | 201 | 207 |
| **D4** | Rate-Limit | 1 | 0,844 | 237,0 | 4,10 | 5 | 195 (429) | 2.805 | 2.067,0 | 201 | 16 |
| **D5** | Rate-Limit | 4 | 0,388 | 516,0 | 7,51 | 5 | 195 (429) | 2.583 | 2.885,2 | 201 | 176 |
| **D6** | Rate-Limit | 16 | 0,329 | 608,5 | 23,27 | 5 | 195 (429) | 2.550 | 3.056,1 | 201 | 255 |
| **D7** | Dyn-Block | 1 | 0,827 | 241,7 | 4,02 | 4 | 196 (403) | 2.767 | 2.073,2 | 201 | 81 |
| **D8** | Dyn-Block | 4 | 0,392 | 510,6 | 7,46 | 4 | 196 (403) | 2.595 | 2.826,3 | 201 | 218 |
| **D9** | Dyn-Block | 16 | 0,351 | 570,7 | 24,92 | 4 | 196 (403) | 2.584 | 3.009,7 | 201 | 217 |

* **Eşzamanlılık ve Kuyruklama Etkisi:** İş parçacığı sayısının 1'den 16'ya çıkarılması, izole ağda sıfır paket kaybı (`Retransmission = 0`) olmasına rağmen sunucu soket kabul kuyruğundaki birikme nedeniyle ortalama gidiş-dönüş süresini (RTT) Baseline modunda **7,09 kat** (`2,95 ms` $\rightarrow$ `20,92 ms`) artırmıştır.
* **Uygulama Katmanı Savunma Etkinliği:** Hız sınırlama (`HTTP 429`) yetkisiz denemelerin **%97,5**'ini (`195/200`), dinamik IP engelleme (`HTTP 403`) ise **%98,0**'ını (`196/200`) arka uç parola doğrulama katmanına ulaşmadan bertaraf etmiştir.
* **Katman 7 Yapısal Sınırı ve TCP RST Artışı:** Uygulama katmanı savunmaları tüm üç yollu TCP el sıkışmalarını (`SYN = 201`) tamamladığı için yüksek eşzamanlılıkta ($k=16$) `3.000 PPS` üzeri paket trafiği devam etmiş ve erken soket kapanışları nedeniyle `TCP RST` paketlerinde keskin artışlar gözlemlenmiştir.

---

## 4. Depo ve Dosya Yapısı

```text
BruteForce_Proje_Siber_Guvenlik/
├── server.py                         # Flask / Werkzeug hedef kimlik doğrulama sunucusu
├── benchmark.py                      # Çok iş parçacıklı (k=1, 4, 16) HTTP POST saldırı istemcisi
├── pcap_analiz.py                    # Wireshark/tshark .pcapng dosyalarını ayrıştıran ağ analiz betiği
├── grafik_uret.py                    # CSV verilerinden 300 DPI çözünürlüklü 7 adet IEEE şekli üreten betik
├── kosu_ozetleri.csv                 # Uygulama katmanı performans ve HTTP durum kodu veri seti
├── wireshark_kosu_metrikleri.csv     # İletim katmanı paket yoğunluğu ve TCP bayrak metrikleri
├── sunucu_kaynak.csv                 # Sunucu süreci CPU ve bellek (RSS) kullanım ölçümleri
├── D1.pcapng ... D9.pcapng           # Her deney senaryosuna ait ham Wireshark paket kayıtları
├── sekil1_mimari.png ... sekil7_*.png# 300 DPI çözünürlüklü bilimsel analiz grafikleri
├── Merve_Bayezit_IEEE_Makale.docx    # Çift sütunlu IEEE formatında düzenlenebilir bildiri kaynağı
├── Merve_Bayezit_IEEE_Makale.pdf     # Çift sütunlu IEEE formatında nihai bilimsel bildiri
└── Merve_Bayezit_Sunum.pptx          # Proje savunma ve bulgu sunumu
```

---

## 5. Kurulum ve Tekrarlanabilir Çalıştırma Adımları

### Adım 1: Hedef Sunucunun Başlatılması (Windows 11)

```bash
pip install flask pandas matplotlib python-docx
py server.py
```

### Adım 2: Ağ Yakalama ve Yük Testinin Yürütülmesi (Kali Linux)

1. `eth0` ağ arayüzünde `tcp.port == 5000` yakalama filtresiyle Wireshark veya `tshark` kaydını başlatın.
2. Tüm D1–D9 senaryolarını çalıştırmak için istemci betiğini yürütün:

```bash
python3 benchmark.py
```

### Adım 3: Paket Analizi ve IEEE Grafiklerinin Üretilmesi

```bash
python3 pcap_analiz.py
py grafik_uret.py
```