# Metasploit Yapılandırma Hatalarının Analizi ve Çevrimdışı Tutarlılık Kontrolü

## Proje Özeti
Bu proje, **Metasploit Framework** yapılandırmalarında sık yapılan parametre hatalarını **%100 çevrimdışı (offline)** olarak analiz etmek, yanlış parametrelerin sızma testi sonuçlarına etkisini (yanlış negatif, çalıştırma hatası, kapsam ihlali, hedef kararsızlığı vb.) sistematik biçimde ortaya koymak ve otomatik bir **tutarlılık kontrol motoru** geliştirmek amacıyla hazırlanmıştır.

> **Güvenlik ve Etik Notu:** Proje hiçbir canlı ağ taraması, sömürü (exploitation) veya ağ bağlantısı gerçekleştirmez. Yalnızca rehber örnek yapılandırma ekranları (`.rc`, `show options` `.txt` çıktıları) ve sentetik olarak oluşturulmuş yapılandırma kayıtları (`.json`) üzerinde statik doğrulama yapar.

---

## Proje Dizin Yapısı

```text
metasploit-config-analyzer/
├── data/
│   ├── reference_configs/             # Rehberdeki geçerli örnek yapılandırmalar (.rc, .json)
│   └── synthetic_faulty_records/      # Sentetik hatalı kayıtlar (.json, .rc, show options .txt)
├── docs/
│   └── analiz_raporu_rehber.md        # Akademik/teknik proje raporu ve hata taksonomisi
├── reports/                           # Üretilen Markdown, HTML ve JSON analiz raporları
├── src/
│   └── msf_config_analyzer/
│       ├── models.py                  # Veri modelleri (ConfigRecord, ValidationFinding, Severity, ImpactCategory)
│       ├── parser.py                  # .rc, .json ve msfconsole `show options` ekran ayrıştırıcıları
│       ├── rules.py                   # 14 kategoride çevrimdışı tutarlılık kontrol kuralları
│       ├── analyzer.py                # Kural yürütme, puanlama ve toplu istatistik motoru
│       ├── reporter.py                # Konsol, Markdown, JSON ve çevrimdışı etkileşimli HTML rapor üreteci
│       └── cli.py                     # Komut satırı arayüzü
├── tests/
│   └── test_analyzer.py               # Tüm kuralları, ayrıştırıcıları ve raporlamayı kapsayan birim testler
└── run_demo.py                        # Tek komutla tüm veri setini analiz eden demo betiği
```

---

## Tasarlanan Tutarlılık Kontrol Kuralları

| Kural Kodu | Kural Adı | Önem | Test Sonucuna Temel Etkisi |
| :--- | :--- | :--- | :--- |
| `MSF-R01A/B/C` | Eksik Modül / `RHOSTS` / `LHOST` | KRİTİK | Modül başlatılamaz (`OptionValidateError`) |
| `MSF-R02` | Geçersiz `RHOSTS` IP/CIDR/Alan Adı Biçimi | KRİTİK | Hedef çözümlenemez, 0 host taranır |
| `MSF-R03` | `RPORT`/`LPORT` Port Aralığı İhlali (1-65535) | KRİTİK | Soket veya dinleyici başlatılamaz |
| `MSF-R04A/B` | Geçersiz veya Loopback (`127.0.0.1`/`0.0.0.0`) `LHOST` | KRİTİK | **Yanlış Negatif (False Negative):** Ters bağlantı geri dönemez |
| `MSF-R05` | Özel IP `LHOST` – Genel IP `RHOSTS` NAT Tutarsızlığı | YÜKSEK | Yönlendirme eksikliği nedeniyle oturum zaman aşımı |
| `MSF-R06A/B` | `LPORT`–`RPORT` Çakışması / Ayrıcalıklı Port | YÜKSEK / ORTA | Dinleyici soketi bağlanamaz (`Address already in use`) |
| `MSF-R07A/B` | `SSL` – Port (`443`/`80`) Tutarsızlığı | YÜKSEK | TLS el sıkışması başarısız olur veya Yanlış Negatif oluşur |
| `MSF-R08A/B` | `PAYLOAD` – Hedef İşletim Sistemi / Mimari Tutarsızlığı | KRİTİK / YÜKSEK | Hedef servisin çökmesi (DoS) veya başarısız oturum |
| `MSF-R09` | Bind Payload ile Gereksiz `LHOST` Kullanımı | DÜŞÜK | Yapılandırma karmaşası ve hata ayıklama zorluğu |
| `MSF-R10` | Yetkili Test Kapsamı Dışı Hedef (`Out-of-Scope`) | KRİTİK | Yetkisiz sistem testi riski ve kapsam ihlali |
| `MSF-R11A-D` | Aşırı `THREADS` (>64) / Hatalı `ConnectTimeout` | YÜKSEK / ORTA | Paket kaybı, IDS engellemesi veya anlık zaman aşımı |
| `MSF-R12` | `/` ile Başlamayan `TARGETURI` | ORTA | HTTP 404/400 nedeniyle Yanlış Negatif |
| `MSF-R13` | `auxiliary/*` Modüle `PAYLOAD` Atanması | ORTA | Parametrenin yoksayılması, hatalı senaryo kurgusu |
| `MSF-R14` | Varsayılan (`default`) Workspace Kullanımı | DÜŞÜK | Farklı test bulgularının birbirine karışması |

---

## Kurulum ve Kullanım

Proje yalnızca **Python 3.10+ standart kütüphanesi** kullanır; harici paket kurulumu gerektirmez.

### 1. Hızlı Demo (Tüm Rehber ve Sentetik Kayıtları Analiz Et)
```powershell
python run_demo.py
```

### 2. Komut Satırı (CLI) ile Özel Dosya veya Klasör Analizi
```powershell
$env:PYTHONPATH="src"
python -m msf_config_analyzer data/ -o reports --scope 10.10.0.0/16 192.168.56.0/24
```

### 3. Birim Testlerini Çalıştırma
```powershell
python -m unittest discover -s tests -v
```

---

## Üretilen Çıktılar
Çalıştırma sonrasında `reports/` klasöründe 3 dosya oluşur:
1. `reports/analiz_raporu.html` — Filtrelenebilir, çevrimdışı çalışan görsel analiz raporu.
2. `reports/analiz_raporu.md` — Proje sunumu ve dokümantasyon için Markdown raporu.
3. `reports/analiz_sonuclari.json` — Makine tarafından okunabilir yapılandırılmış bulgu çıktısı.
