# Kaba Kuvvet (Brute Force) Saldırıları ve Kimlik Doğrulama Savunma Mekanizmalarının Deneysel Analizi

**Hazırlayan:** Merve Bayezit (2322120082)  
**Bölüm:** Bilgisayar Mühendisliği, İstanbul Esenyurt Üniversitesi  

## 1. Proje Özeti
Bu depo; farklı eşzamanlı bağlantı düzeyleri (1, 4 ve 16 thread) ile üç farklı kimlik doğrulama savunma mimarisinin (Baseline, Rate-Limiting, Dynamic IP Blocking) uygulama katmanı yanıt süreleri (RTT, RPS) ve iletim katmanı paket dinamikleri (PPS, TCP SYN, TCP RST) üzerindeki etkilerini ölçen deney düzeneğini ve ham verilerini içermektedir.

## 2. Dosya Yapısı
* server.py: Windows hedef makinesinde çalışan Flask tabanlı kimlik doğrulama sunucusu.
* benchmark.py: Kali Linux saldırı istemcisinden 9 senaryo (D1-D9) boyunca 200'er HTTP POST isteği gönderen test aracı.
* pcap_analiz.py: D1.pcapng-D9.pcapng dosyalarından tshark kullanarak ağ metriklerini çıkaran analiz betiği.
* grafik_uret.py: CSV dosyalarını birleştirerek 300 DPI çözünürlüklü IEEE makale grafiklerini (sekil1-sekil4) üreten betik.
* D1.pcapng - D9.pcapng: Her senaryoya ait ham Wireshark paket yakalama kayıtları.
* deney_ozeti.csv & wireshark_metrikleri.csv: Ölçülen uygulama ve ağ katmanı deney sonuçları.
* Merve_Bayezit_IEEE_Makale.docx: Çift sütunlu IEEE formatında hazırlanmış bilimsel bildiri.

## 3. Kurulum ve Çalıştırma Adımları
1. Windows hedef makinesinde: pip install flask pandas matplotlib python-docx && py server.py
2. Kali Linux istemcisinde Wireshark ile eth0 arayüzünü tcp.port == 5000 filtresiyle başlatın ve python3 benchmark.py çalıştırın.
3. Ağ metriklerini çıkarmak için: python3 pcap_analiz.py
4. Grafikleri üretmek için: py grafik_uret.py
