# Metasploit Yapılandırma Hataları ve Tutarlılık Analizi Raporu

> **Oluşturulma Zamanı:** 2026-12-07 21:07:41  
> **Çalışma Modu:** %100 Çevrimdışı (Statik Yapılandırma ve Sentetik Kayıt Analizi)

## 1. Yönetici Özeti

| Metrik | Değer |
| :--- | ---: |
| İncelenen Toplam Yapılandırma Kaydı | **20** |
| Tutarlı (Hatasız) Kayıt Sayısı | **4** |
| Hatalı / Tutarsız Kayıt Sayısı | **16** |
| Tespit Edilen Toplam Bulgu | **35** |
| Ortalama Tutarlılık Puanı | **69.0 / 100** |

## 2. Test Sonuçlarına Etki Dağılımı

| Etki Kategorisi | Bulgu Sayısı |
| :--- | ---: |
| Test Çalıştırma Hatası (Fail) | 11 |
| Yanlış Negatif Riski (False Negative) | 10 |
| Sonuç Güvenilirliği ve Performans Kaybı | 6 |
| Hedef Sistem Kararsızlığı / Çökme | 4 |
| Kapsam ve Yetki İhlali Riski | 2 |
| Kayıt ve Raporlama Bütünlüğü | 2 |

## 3. En Sık Karşılaşılan Yapılandırma Hataları

| Kural | Tekrar Sayısı |
| :--- | ---: |
| `MSF-R06B - Ayrıcalıklı / Yaygın Servis Portunun LPORT Olarak Seçilmesi` | 3 |
| `MSF-R08A - Payload – Hedef İşletim Sistemi Tutarsızlığı` | 3 |
| `MSF-R12 - Hatalı TARGETURI Ön Eğik Çizgi Biçimi` | 3 |
| `MSF-R03 - Port Aralığı İhlali` | 2 |
| `MSF-R05 - Ağ / NAT Yönlendirme Tutarsızlığı` | 2 |
| `MSF-R10 - Yetkili Test Kapsamı Dışı Hedef (Out-of-Scope)` | 2 |
| `MSF-R14 - Varsayılan (default) Workspace Kullanımı` | 2 |
| `MSF-R04B - Erişilemez LHOST (Loopback/0.0.0.0)` | 2 |
| `MSF-R07A - HTTPS Portunda SSL Devre Dışı` | 2 |
| `MSF-R11B - Aşırı Yüksek THREADS Yapılandırması` | 2 |
| `MSF-R13 - Auxiliary Modüle Payload Atanması` | 2 |
| `MSF-R11A - Geçersiz THREADS Değeri` | 1 |
| `MSF-R11C - Geçersiz ConnectTimeout Değeri` | 1 |
| `MSF-R01B - Eksik Zorunlu RHOSTS Parametresi` | 1 |
| `MSF-R02 - Geçersiz RHOSTS Biçimi` | 1 |
| `MSF-R07B - Düz HTTP Portunda SSL Etkin` | 1 |
| `MSF-R08B - Payload – Hedef Mimari Tutarsızlığı` | 1 |
| `MSF-R11D - Aşırı Uzun ConnectTimeout Değeri` | 1 |
| `MSF-R09 - Bind Payload İle Gereksiz LHOST Kullanımı` | 1 |
| `MSF-R01C - Reverse Payload İçin Eksik LHOST` | 1 |
| `MSF-R06A - Aynı Makinede LPORT ve RPORT Çakışması` | 1 |

## 4. Kayıt Bazlı Detaylı Analiz

### `RC-01_HTTP_SCANNER_VALID` — Örnek Rehber Yapılandırması 01: Geçerli HTTP Başlık Tarayıcısı (Auxiliary)

- **Modül:** `auxiliary/scanner/http/http_version`
- **Kaynak Türü:** `resource_script`
- **Durum:** `TUTARLI` | **Tutarlılık Puanı:** `100/100`

> Tutarlılık ihlali tespit edilmedi. Yapılandırma rehber standartlarına uygundur.

### `RC-02_SMB_AUDIT_VALID` — Örnek Rehber Yapılandırması 02: Geçerli SMB Sürüm Denetimi

- **Modül:** `auxiliary/scanner/smb/smb_version`
- **Kaynak Türü:** `resource_script`
- **Durum:** `TUTARLI` | **Tutarlılık Puanı:** `100/100`

> Tutarlılık ihlali tespit edilmedi. Yapılandırma rehber standartlarına uygundur.

### `REF-003` — Rehber Örneği - Tutarlı Linux Laboratuvar Yapılandırması

- **Modül:** `exploit/linux/http/sample_lab_service`
- **Kaynak Türü:** `guide_example`
- **Durum:** `TUTARLI` | **Tutarlılık Puanı:** `100/100`

> Tutarlılık ihlali tespit edilmedi. Yapılandırma rehber standartlarına uygundur.

### `RC-FAULTY_BATCH` — Sentetik Hatalı Kaynak Betiği (Resource Script) - Çoklu Yapılandırma Hataları

- **Modül:** `exploit/unix/webapp/sample_cms_rce`
- **Kaynak Türü:** `resource_script`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `0/100`

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R03` | **KRITIK** | `RPORT` | `70000` | Soket bağlantısı veya dinleyici oluşturulamaz; test çalışma zamanında hata verir. | RPORT için 1 ile 65535 arasında geçerli bir tamsayı port numarası girin. |
| `MSF-R05` | **YUKSEK** | `LHOST` | `LHOST=192.168.56.10 -> RHOSTS=203.0.113.45` | Dış ağdaki hedef özel LHOST adresine yönlenemez; oturum zaman aşımına uğrar (Yanlış Negatif). | Hedefle aynı yönlendirilebilir ağdaki bir IP kullanın veya ReverseListenerBindAddress yapılandırın. |
| `MSF-R06B` | **ORTA** | `LPORT` | `443` | Yetkisiz kullanıcıda port bağlama hatası veya yerel servislerle çakışma yaşanabilir. | Özel bir çıkış filtresi testi gerekmiyorsa 1024-65535 aralığında boş bir port kullanın. |
| `MSF-R08A` | **KRITIK** | `PAYLOAD` | `windows/x64/meterpreter/reverse_tcp (Hedef: linux)` | Payload hedef sistemde yürütülemez; bellek bozulması veya hedef servisin çökmesi (DoS) riski doğar. | Hedef işletim sistemine uygun bir 'linux/...' payload seçin. |
| `MSF-R10` | **KRITIK** | `RHOSTS` | `203.0.113.45` | Yetkisiz sistemlere tarama/test trafiği gönderilmesi riski; hukuki/etik ihlal ve test verisinin kirlenmesi. | RHOSTS değerini yalnızca yetkilendirilmiş laboratuvar alt ağlarıyla sınırlandırın. |
| `MSF-R11A` | **YUKSEK** | `THREADS` | `-4` | Tarayıcı iş parçacığı havuzu başlatılamaz veya tarama kararsız davranır. | THREADS için 1 ile 64 arasında (önerilen: 4-16) bir değer belirleyin. |
| `MSF-R12` | **ORTA** | `TARGETURI` | `login.php` | Bozuk HTTP istek satırı veya 404 yanıtı üretilir; hedef uygulama yolu taranamaz (Yanlış Negatif). | TARGETURI değerini '/login.php' şeklinde düzeltin. |
| `MSF-R14` | **DUSUK** | `WORKSPACE` | `default` | Farklı test oturumlarına ait host/servis bulguları birbirine karışır; raporlama bütünlüğü zedelenir. | Her proje/test kapsamı için ayrı bir çalışma alanı oluşturun (`workspace -a lab_proje`). |

### `SCR-FAULTY_SHOW_OPTIONS_01` — Rehber/Ekran Çıktısı: faulty_show_options_01.txt

- **Modül:** `exploit/windows/smb/ms17_010_eternalblue`
- **Kaynak Türü:** `show_options_screen`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `40/100`

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R04B` | **KRITIK** | `LHOST` | `127.0.0.1` | Yanlış Negatif (False Negative): Hedef zafiyetli olsa dahi oturum geri dönmez ve zafiyet yokmuş gibi görünür. | LHOST değerini hedef alt ağdan erişilebilen test makinesi IP'si ile değiştirin. |
| `MSF-R08A` | **KRITIK** | `PAYLOAD` | `linux/x86/meterpreter/reverse_tcp (Hedef: windows)` | Payload hedef sistemde yürütülemez; bellek bozulması veya hedef servisin çökmesi (DoS) riski doğar. | Hedef işletim sistemine uygun bir 'windows/...' payload seçin. |

### `SCR-FAULTY_SHOW_OPTIONS_02` — Rehber/Ekran Çıktısı: faulty_show_options_02.txt

- **Modül:** `auxiliary/scanner/http/dir_scanner`
- **Kaynak Türü:** `show_options_screen`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `12/100`

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R06B` | **ORTA** | `LPORT` | `80` | Yetkisiz kullanıcıda port bağlama hatası veya yerel servislerle çakışma yaşanabilir. | Özel bir çıkış filtresi testi gerekmiyorsa 1024-65535 aralığında boş bir port kullanın. |
| `MSF-R07A` | **YUKSEK** | `SSL` | `SSL=false, RPORT=443` | Sunucuya şifresiz HTTP isteği gider; sunucu bağlantıyı reddeder ve Yanlış Negatif oluşur. | RPORT=443 için `set SSL true` yapılandırmasını etkinleştirin. |
| `MSF-R11B` | **ORTA** | `THREADS` | `256` | Ağ tıkanıklığı, paket kaybı, hedef serviste yavaşlama ve IDS/IPS engellemesi nedeniyle eksik/tutarsız sonuçlar. | Güvenilir ve tekrarlanabilir sonuçlar için THREADS değerini 8-32 aralığına düşürün. |
| `MSF-R11C` | **YUKSEK** | `ConnectTimeout` | `0` | Bağlantılar anında zaman aşımına uğrar; açık portlar kapalı görünür (Yanlış Negatif). | ConnectTimeout değerini ağ gecikmesine uygun şekilde 5-15 saniye aralığında ayarlayın. |
| `MSF-R12` | **ORTA** | `TARGETURI` | `admin/panel` | Bozuk HTTP istek satırı veya 404 yanıtı üretilir; hedef uygulama yolu taranamaz (Yanlış Negatif). | TARGETURI değerini '/admin/panel' şeklinde düzeltin. |
| `MSF-R13` | **ORTA** | `PAYLOAD` | `windows/x64/meterpreter/reverse_tcp` | Payload tamamen yoksayılır; yapılandırma şablonunda kopyala-yapıştır hatası veya yanlış modül seçimi olduğunu gösterir. | Auxiliary modüllerde PAYLOAD/LHOST/LPORT ayarlarını temizleyin (`unset PAYLOAD`). |

### `SYN-001` — Sağlıklı HTTPS Tarama Yapılandırması (Referans)

- **Modül:** `auxiliary/scanner/http/ssl_version`
- **Kaynak Türü:** `synthetic_baseline`
- **Durum:** `TUTARLI` | **Tutarlılık Puanı:** `100/100`
- **Gözlemlenen / Simüle Test Sonucu:** PASS - Servis başarıyla doğrulandı

> Tutarlılık ihlali tespit edilmedi. Yapılandırma rehber standartlarına uygundur.

### `SYN-002` — Eksik Zorunlu RHOSTS Parametresi

- **Modül:** `auxiliary/scanner/ssh/ssh_version`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `70/100`
- **Gözlemlenen / Simüle Test Sonucu:** FAIL - Modül başlatılamadı (OptionValidateError)

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R01B` | **KRITIK** | `RHOSTS` | `<tanımsız>` | Modül OptionValidateError hatası ile durur; test hiç başlatılamaz. | Yetkili test kapsamı içinde geçerli bir RHOSTS IP veya CIDR değeri atayın. |

### `SYN-003` — Geçersiz IP ve CIDR Biçimi

- **Modül:** `auxiliary/scanner/portscan/tcp`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `70/100`
- **Gözlemlenen / Simüle Test Sonucu:** FAIL - Hedef çözümlenemedi, 0 host tarandı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R02` | **KRITIK** | `RHOSTS` | `192.168.56.300/33` | Hedef çözümlenemez; tarama 0 hedefle tamamlanır veya sözdizimi hatasıyla sonlanır. | IPv4/IPv6 adresini (örn. 192.168.56.10) veya geçerli CIDR maskesini (/0-/32) düzeltin. |

### `SYN-004` — LHOST Loopback (127.0.0.1) Hatası

- **Modül:** `exploit/linux/http/sample_web_vuln`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `70/100`
- **Gözlemlenen / Simüle Test Sonucu:** FALSE_NEGATIVE - Zafiyet tetiklendi ancak ters bağlantı kurulamadığı için raporlanmadı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R04B` | **KRITIK** | `LHOST` | `127.0.0.1` | Yanlış Negatif (False Negative): Hedef zafiyetli olsa dahi oturum geri dönmez ve zafiyet yokmuş gibi görünür. | LHOST değerini hedef alt ağdan erişilebilen test makinesi IP'si ile değiştirin. |

### `SYN-005` — SSL ve Port (443 üzerinde SSL=false) Tutarsızlığı

- **Modül:** `auxiliary/scanner/http/http_login`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `80/100`
- **Gözlemlenen / Simüle Test Sonucu:** FALSE_NEGATIVE - HTTPS sunucusuna düz HTTP gönderildi, yanıt alınamadı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R07A` | **YUKSEK** | `SSL` | `SSL=false, RPORT=443` | Sunucuya şifresiz HTTP isteği gider; sunucu bağlantıyı reddeder ve Yanlış Negatif oluşur. | RPORT=443 için `set SSL true` yapılandırmasını etkinleştirin. |

### `SYN-006` — SSL=true ile Düz HTTP Portu (80) Tutarsızlığı

- **Modül:** `auxiliary/scanner/http/title`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `80/100`
- **Gözlemlenen / Simüle Test Sonucu:** FAIL - TLS el sıkışması (handshake) başarısız

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R07B` | **YUKSEK** | `SSL` | `SSL=true, RPORT=80` | TLS el sıkışması (handshake) başarısız olur; hedef servis erişilemez görünür. | Hedef 80 portunda TLS sunmuyorsa `set SSL false` yapın. |

### `SYN-007` — Payload Platform ve Mimari Tutarsızlığı (Linux hedefe Windows x86 payload)

- **Modül:** `exploit/linux/misc/sample_daemon`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `50/100`
- **Gözlemlenen / Simüle Test Sonucu:** CRASH / FAIL - Hedef servis beklenmedik şekilde çöktü, oturum açılmadı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R08A` | **KRITIK** | `PAYLOAD` | `windows/x86/meterpreter/reverse_tcp (Hedef: linux)` | Payload hedef sistemde yürütülemez; bellek bozulması veya hedef servisin çökmesi (DoS) riski doğar. | Hedef işletim sistemine uygun bir 'linux/...' payload seçin. |
| `MSF-R08B` | **YUKSEK** | `PAYLOAD` | `windows/x86/meterpreter/reverse_tcp (Hedef mimari: x64)` | Mimari uyumsuzluğu nedeniyle oturum başlatılamaz veya hedef süreç çökebilir. | Hedef mimariyle eşleşen 'x64' tabanlı bir payload seçin. |

### `SYN-008` — Kapsam Dışı Hedef IP (Yetkisiz Genel IP) ve NAT Tutarsızlığı

- **Modül:** `exploit/multi/http/sample_api`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `50/100`
- **Gözlemlenen / Simüle Test Sonucu:** SCOPE_VIOLATION - Yetkisiz dış hedefe istek riski ve NAT nedeniyle erişilemeyen LHOST

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R05` | **YUKSEK** | `LHOST` | `LHOST=192.168.56.5 -> RHOSTS=198.51.100.77` | Dış ağdaki hedef özel LHOST adresine yönlenemez; oturum zaman aşımına uğrar (Yanlış Negatif). | Hedefle aynı yönlendirilebilir ağdaki bir IP kullanın veya ReverseListenerBindAddress yapılandırın. |
| `MSF-R10` | **KRITIK** | `RHOSTS` | `198.51.100.77` | Yetkisiz sistemlere tarama/test trafiği gönderilmesi riski; hukuki/etik ihlal ve test verisinin kirlenmesi. | RHOSTS değerini yalnızca yetkilendirilmiş laboratuvar alt ağlarıyla sınırlandırın. |

### `SYN-009` — Aşırı THREADS (200) ve Hatalı Zaman Aşımı (ConnectTimeout=300)

- **Modül:** `auxiliary/scanner/http/files_dir`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `UYARILI` | **Tutarlılık Puanı:** `83/100`
- **Gözlemlenen / Simüle Test Sonucu:** UNRELIABLE - Paket kaybı ve IDS engellemesi nedeniyle eksik sonuç

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R11B` | **ORTA** | `THREADS` | `200` | Ağ tıkanıklığı, paket kaybı, hedef serviste yavaşlama ve IDS/IPS engellemesi nedeniyle eksik/tutarsız sonuçlar. | Güvenilir ve tekrarlanabilir sonuçlar için THREADS değerini 8-32 aralığına düşürün. |
| `MSF-R11D` | **DUSUK** | `ConnectTimeout` | `300` | Yanıt vermeyen hedeflerde test süresi aşırı uzar ve otomasyon akışları tıkanır. | ConnectTimeout değerini 5-30 saniye aralığına indirin. |

### `SYN-010` — Port Aralığı Dışı RPORT ve Ayrıcalıklı LPORT Çakışması

- **Modül:** `exploit/windows/http/sample_iis`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `58/100`
- **Gözlemlenen / Simüle Test Sonucu:** FAIL - Geçersiz hedef portu ve yerel port çakışması

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R03` | **KRITIK** | `RPORT` | `65540` | Soket bağlantısı veya dinleyici oluşturulamaz; test çalışma zamanında hata verir. | RPORT için 1 ile 65535 arasında geçerli bir tamsayı port numarası girin. |
| `MSF-R06B` | **ORTA** | `LPORT` | `22` | Yetkisiz kullanıcıda port bağlama hatası veya yerel servislerle çakışma yaşanabilir. | Özel bir çıkış filtresi testi gerekmiyorsa 1024-65535 aralığında boş bir port kullanın. |

### `SYN-011` — Bind Payload ile Gereksiz LHOST ve Eksik TARGETURI Ön Eğik Çizgisi

- **Modül:** `exploit/linux/http/sample_portal`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `UYARILI` | **Tutarlılık Puanı:** `83/100`
- **Gözlemlenen / Simüle Test Sonucu:** FALSE_NEGATIVE - HTTP 404 nedeniyle hedef yol bulunamadı; LHOST parametresi etkisiz kaldı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R09` | **DUSUK** | `LHOST` | `PAYLOAD=linux/x64/shell/bind_tcp, LHOST=10.10.15.2` | Parametre yoksayılır; operatörün bağlantı yönünü yanlış anladığına işaret eder ve hata ayıklamayı zorlaştırır. | Bind payload kullanıyorsanız LHOST'u kaldırın (`unset LHOST`) veya reverse payload seçin. |
| `MSF-R12` | **ORTA** | `TARGETURI` | `portal/index.php` | Bozuk HTTP istek satırı veya 404 yanıtı üretilir; hedef uygulama yolu taranamaz (Yanlış Negatif). | TARGETURI değerini '/portal/index.php' şeklinde düzeltin. |

### `SYN-012` — Reverse Payload Seçili Ancak LHOST Eksik ve Varsayılan Workspace

- **Modül:** `exploit/windows/smb/sample_smb_lab`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `65/100`
- **Gözlemlenen / Simüle Test Sonucu:** FAIL - Dinleyici IP eksik; bulgular default workspace içine karıştı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R01C` | **KRITIK** | `LHOST` | `<tanımsız>` | Dinleyici (handler) başlatılamaz veya hedef geri bağlantı kuramaz; test başarısız olur. | Hedefin erişebileceği test makinesi arayüz IP adresini LHOST olarak tanımlayın. |
| `MSF-R14` | **DUSUK** | `WORKSPACE` | `default` | Farklı test oturumlarına ait host/servis bulguları birbirine karışır; raporlama bütünlüğü zedelenir. | Her proje/test kapsamı için ayrı bir çalışma alanı oluşturun (`workspace -a lab_proje`). |

### `SYN-013` — Auxiliary Modüle Payload Atanması

- **Modül:** `auxiliary/scanner/ftp/ftp_version`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `UYARILI` | **Tutarlılık Puanı:** `88/100`
- **Gözlemlenen / Simüle Test Sonucu:** WARNING - Payload yoksayıldı, test senaryosu beklendiği gibi çalışmadı

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R13` | **ORTA** | `PAYLOAD` | `linux/x64/meterpreter/reverse_tcp` | Payload tamamen yoksayılır; yapılandırma şablonunda kopyala-yapıştır hatası veya yanlış modül seçimi olduğunu gösterir. | Auxiliary modüllerde PAYLOAD/LHOST/LPORT ayarlarını temizleyin (`unset PAYLOAD`). |

### `SYN-014` — LPORT ve RPORT Aynı Değerde (Yerel Test Çakışması)

- **Modül:** `exploit/linux/http/sample_local_lab`
- **Kaynak Türü:** `synthetic_faulty`
- **Durum:** `KRITIK_HATALI` | **Tutarlılık Puanı:** `80/100`
- **Gözlemlenen / Simüle Test Sonucu:** FAIL - Aynı makinede LPORT=RPORT soket bağlama hatası

| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `MSF-R06A` | **YUKSEK** | `LPORT` | `8080` | Dinleyici soketi 'Address already in use' hatası verir ve oturum yakalanamaz. | LPORT için hedef servisten farklı boş bir yüksek port (örn. 4444 veya 5555) seçin. |
