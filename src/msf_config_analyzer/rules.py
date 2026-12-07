"""Metasploit çevrimdışı yapılandırma tutarlılık kuralları."""

from __future__ import annotations

import ipaddress
import re
from typing import Callable

from .models import ConfigRecord, ImpactCategory, Severity, ValidationFinding

RuleFunc = Callable[[ConfigRecord], list[ValidationFinding]]

WELL_KNOWN_PRIVILEGED_PORTS = {21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3389}
HTTPS_PORTS = {443, 8443, 9443}
PLAIN_HTTP_PORTS = {80, 8080, 8000}


def _parse_int(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value)
    except ValueError:
        return None


def _parse_bool(value: str | None) -> bool | None:
    if value is None:
        return None
    low = value.lower()
    if low in {"true", "1", "yes"}:
        return True
    if low in {"false", "0", "no"}:
        return False
    return None


def _extract_ip_or_network(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(raw, strict=False)
    except ValueError:
        return None


def _is_valid_hostname(raw: str) -> bool:
    if len(raw) > 253 or "." not in raw:
        return False
    if re.fullmatch(r"[0-9./]+", raw):
        return False
    labels = raw.split(".")
    return all(re.fullmatch(r"[A-Za-z0-9-]{1,63}", lbl) for lbl in labels)


def rule_missing_required_params(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 01: Zorunlu temel parametrelerin (module, RHOSTS, RPORT, LHOST) varlığını kontrol eder."""
    findings: list[ValidationFinding] = []
    if not record.module:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R01A",
                rule_name="Eksik Modül Tanımı",
                severity=Severity.CRITICAL,
                parameter="MODULE",
                observed_value="<boş>",
                message="Yapılandırma kaydında aktif bir Metasploit modülü tanımlanmamış.",
                test_impact="Test çerçevesi hangi modülü çalıştıracağını bilemez; yürütme tamamen başarısız olur.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation="`use <modül_yolu>` ile geçerli bir modül seçin.",
            )
        )

    rhosts = record.get_option("RHOSTS") or record.get_option("RHOST")
    if not rhosts:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R01B",
                rule_name="Eksik Zorunlu RHOSTS Parametresi",
                severity=Severity.CRITICAL,
                parameter="RHOSTS",
                observed_value="<tanımsız>",
                message="Hedef adresini belirten zorunlu RHOSTS parametresi eksik.",
                test_impact="Modül OptionValidateError hatası ile durur; test hiç başlatılamaz.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation="Yetkili test kapsamı içinde geçerli bir RHOSTS IP veya CIDR değeri atayın.",
            )
        )

    payload = (record.get_option("PAYLOAD") or "").lower()
    lhost = record.get_option("LHOST")
    if "reverse" in payload and not lhost:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R01C",
                rule_name="Reverse Payload İçin Eksik LHOST",
                severity=Severity.CRITICAL,
                parameter="LHOST",
                observed_value="<tanımsız>",
                message=f"Reverse payload ({payload}) seçili olmasına rağmen LHOST belirtilmemiş.",
                test_impact="Dinleyici (handler) başlatılamaz veya hedef geri bağlantı kuramaz; test başarısız olur.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation="Hedefin erişebileceği test makinesi arayüz IP adresini LHOST olarak tanımlayın.",
            )
        )
    return findings


def rule_rhosts_syntax(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 02: RHOSTS IP / CIDR / hostname biçim doğrulaması."""
    rhosts = record.get_option("RHOSTS") or record.get_option("RHOST")
    if not rhosts:
        return []

    findings: list[ValidationFinding] = []
    tokens = [t.strip() for t in re.split(r"[\s,]+", rhosts) if t.strip()]
    for token in tokens:
        if _extract_ip_or_network(token) is None and not _is_valid_hostname(token):
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R02",
                    rule_name="Geçersiz RHOSTS Biçimi",
                    severity=Severity.CRITICAL,
                    parameter="RHOSTS",
                    observed_value=token,
                    message=f"RHOSTS değeri ('{token}') geçerli bir IP, CIDR alt ağı veya alan adı değil.",
                    test_impact="Hedef çözümlenemez; tarama 0 hedefle tamamlanır veya sözdizimi hatasıyla sonlanır.",
                    impact_category=ImpactCategory.EXECUTION_FAILURE,
                    recommendation="IPv4/IPv6 adresini (örn. 192.168.56.10) veya geçerli CIDR maskesini (/0-/32) düzeltin.",
                )
            )
    return findings


def rule_port_range(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 03: RPORT ve LPORT değerlerinin 1-65535 aralığında olduğunu doğrular."""
    findings: list[ValidationFinding] = []
    for param in ("RPORT", "LPORT"):
        raw = record.get_option(param)
        if raw is None:
            continue
        val = _parse_int(raw)
        if val is None or not (1 <= val <= 65535):
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R03",
                    rule_name="Port Aralığı İhlali",
                    severity=Severity.CRITICAL,
                    parameter=param,
                    observed_value=raw,
                    message=f"{param} değeri ('{raw}') geçerli TCP/UDP port aralığının (1-65535) dışında.",
                    test_impact="Soket bağlantısı veya dinleyici oluşturulamaz; test çalışma zamanında hata verir.",
                    impact_category=ImpactCategory.EXECUTION_FAILURE,
                    recommendation=f"{param} için 1 ile 65535 arasında geçerli bir tamsayı port numarası girin.",
                )
            )
    return findings


def rule_unreachable_lhost(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 04: Uzak hedefe karşı LHOST olarak loopback/belirsiz adres kullanımını tespit eder."""
    lhost = record.get_option("LHOST")
    rhosts = record.get_option("RHOSTS") or record.get_option("RHOST")
    if not lhost:
        return []

    lnet = _extract_ip_or_network(lhost)
    if lnet is None:
        return [
            ValidationFinding(
                rule_id="MSF-R04A",
                rule_name="Geçersiz LHOST Adresi",
                severity=Severity.HIGH,
                parameter="LHOST",
                observed_value=lhost,
                message=f"LHOST ('{lhost}') geçerli bir IP adresi olarak ayrıştırılamadı.",
                test_impact="Dinleyici doğru ağ arayüzüne bağlanamaz; ters bağlantı kurulamaz.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation="Geçerli bir yerel arayüz IP adresi belirleyin.",
            )
        ]

    lip = lnet.network_address
    rnet = _extract_ip_or_network(rhosts.split(",")[0].strip()) if rhosts else None
    r_is_loopback = rnet.network_address.is_loopback if rnet else False

    if (lip.is_loopback or lip.is_unspecified) and not r_is_loopback:
        return [
            ValidationFinding(
                rule_id="MSF-R04B",
                rule_name="Erişilemez LHOST (Loopback/0.0.0.0)",
                severity=Severity.CRITICAL,
                parameter="LHOST",
                observed_value=lhost,
                message=f"Uzak hedef ({rhosts}) için LHOST='{lhost}' kullanılmış; hedef bu adrese geri dönemez.",
                test_impact="Yanlış Negatif (False Negative): Hedef zafiyetli olsa dahi oturum geri dönmez ve zafiyet yokmuş gibi görünür.",
                impact_category=ImpactCategory.FALSE_NEGATIVE,
                recommendation="LHOST değerini hedef alt ağdan erişilebilen test makinesi IP'si ile değiştirin.",
            )
        ]
    return []


RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_rfc1918(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return net.version == 4 and any(net.subnet_of(priv) for priv in RFC1918_NETWORKS)


def rule_nat_subnet_mismatch(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 05: Özel (RFC1918) LHOST ile dış/genel (non-RFC1918) RHOSTS arasındaki NAT tutarsızlığı."""
    lhost = record.get_option("LHOST")
    rhosts = record.get_option("RHOSTS") or record.get_option("RHOST")
    payload = (record.get_option("PAYLOAD") or "").lower()
    if not lhost or not rhosts or "reverse" not in payload:
        return []

    lnet = _extract_ip_or_network(lhost)
    rnet = _extract_ip_or_network(rhosts.split(",")[0].strip())
    if not lnet or not rnet:
        return []

    has_nat_override = bool(record.get_option("ReverseListenerBindAddress"))
    r_is_external = (
        not _is_rfc1918(rnet)
        and not rnet.network_address.is_loopback
        and not rnet.network_address.is_link_local
    )
    if _is_rfc1918(lnet) and r_is_external and not has_nat_override:
        return [
            ValidationFinding(
                rule_id="MSF-R05",
                rule_name="Ağ / NAT Yönlendirme Tutarsızlığı",
                severity=Severity.HIGH,
                parameter="LHOST",
                observed_value=f"LHOST={lhost} -> RHOSTS={rhosts}",
                message="Özel ağ (RFC1918) LHOST adresi, dış/genel RHOSTS hedefi ile NAT yapılandırması olmadan eşleştirilmiş.",
                test_impact="Dış ağdaki hedef özel LHOST adresine yönlenemez; oturum zaman aşımına uğrar (Yanlış Negatif).",
                impact_category=ImpactCategory.FALSE_NEGATIVE,
                recommendation="Hedefle aynı yönlendirilebilir ağdaki bir IP kullanın veya ReverseListenerBindAddress yapılandırın.",
            )
        ]
    return []


def rule_lport_conflict_or_privileged(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 06: LPORT ile RPORT çakışması veya ayrıcalıklı/yaygın servis portu kullanımı."""
    findings: list[ValidationFinding] = []
    lport = _parse_int(record.get_option("LPORT"))
    rport = _parse_int(record.get_option("RPORT"))
    lhost = record.get_option("LHOST")
    rhosts = record.get_option("RHOSTS") or record.get_option("RHOST")

    if lport is None or not (1 <= lport <= 65535):
        return findings

    if rport is not None and lport == rport and lhost and rhosts and lhost == rhosts:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R06A",
                rule_name="Aynı Makinede LPORT ve RPORT Çakışması",
                severity=Severity.HIGH,
                parameter="LPORT",
                observed_value=str(lport),
                message=f"LHOST ve RHOSTS aynı ({lhost}) iken LPORT ve RPORT aynı portta ({lport}) çakışıyor.",
                test_impact="Dinleyici soketi 'Address already in use' hatası verir ve oturum yakalanamaz.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation="LPORT için hedef servisten farklı boş bir yüksek port (örn. 4444 veya 5555) seçin.",
            )
        )

    if lport in WELL_KNOWN_PRIVILEGED_PORTS:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R06B",
                rule_name="Ayrıcalıklı / Yaygın Servis Portunun LPORT Olarak Seçilmesi",
                severity=Severity.MEDIUM,
                parameter="LPORT",
                observed_value=str(lport),
                message=f"LPORT={lport} yaygın bir sistem servis portudur (SSH/HTTP/HTTPS vb.).",
                test_impact="Yetkisiz kullanıcıda port bağlama hatası veya yerel servislerle çakışma yaşanabilir.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation="Özel bir çıkış filtresi testi gerekmiyorsa 1024-65535 aralığında boş bir port kullanın.",
            )
        )
    return findings


def rule_ssl_port_consistency(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 07: SSL parametresi ile HTTP/HTTPS port numarası arasındaki tutarlılık."""
    rport = _parse_int(record.get_option("RPORT"))
    ssl_val = _parse_bool(record.get_option("SSL"))
    if rport is None or ssl_val is None:
        return []

    findings: list[ValidationFinding] = []
    if rport in HTTPS_PORTS and ssl_val is False:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R07A",
                rule_name="HTTPS Portunda SSL Devre Dışı",
                severity=Severity.HIGH,
                parameter="SSL",
                observed_value=f"SSL=false, RPORT={rport}",
                message=f"Standart HTTPS portu ({rport}) kullanılırken SSL=false ayarlanmış.",
                test_impact="Sunucuya şifresiz HTTP isteği gider; sunucu bağlantıyı reddeder ve Yanlış Negatif oluşur.",
                impact_category=ImpactCategory.FALSE_NEGATIVE,
                recommendation=f"RPORT={rport} için `set SSL true` yapılandırmasını etkinleştirin.",
            )
        )
    elif rport in PLAIN_HTTP_PORTS and ssl_val is True:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R07B",
                rule_name="Düz HTTP Portunda SSL Etkin",
                severity=Severity.HIGH,
                parameter="SSL",
                observed_value=f"SSL=true, RPORT={rport}",
                message=f"Standart düz HTTP portu ({rport}) üzerinde SSL=true etkinleştirilmiş.",
                test_impact="TLS el sıkışması (handshake) başarısız olur; hedef servis erişilemez görünür.",
                impact_category=ImpactCategory.EXECUTION_FAILURE,
                recommendation=f"Hedef {rport} portunda TLS sunmuyorsa `set SSL false` yapın.",
            )
        )
    return findings


def rule_payload_platform_arch_mismatch(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 08: Modül/hedef platformu ve mimarisi ile seçili payload arasındaki tutarlılık."""
    payload = (record.get_option("PAYLOAD") or "").lower()
    module = record.module.lower()
    if not payload or not module:
        return []

    findings: list[ValidationFinding] = []

    # Platform belirleme
    expected_os = (record.target_os or "").lower()
    if not expected_os:
        if "/windows/" in module:
            expected_os = "windows"
        elif "/linux/" in module or "/unix/" in module:
            expected_os = "linux"

    payload_os = ""
    if payload.startswith("windows/"):
        payload_os = "windows"
    elif payload.startswith(("linux/", "unix/", "cmd/unix/")):
        payload_os = "linux"

    if expected_os and payload_os and expected_os != payload_os:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R08A",
                rule_name="Payload – Hedef İşletim Sistemi Tutarsızlığı",
                severity=Severity.CRITICAL,
                parameter="PAYLOAD",
                observed_value=f"{payload} (Hedef: {expected_os})",
                message=f"Hedef/modül işletim sistemi '{expected_os}' iken '{payload_os}' tabanlı payload seçilmiş.",
                test_impact="Payload hedef sistemde yürütülemez; bellek bozulması veya hedef servisin çökmesi (DoS) riski doğar.",
                impact_category=ImpactCategory.TARGET_INSTABILITY,
                recommendation=f"Hedef işletim sistemine uygun bir '{expected_os}/...' payload seçin.",
            )
        )

    # Mimari kontrolü
    expected_arch = (record.target_arch or "").lower()
    payload_arch = ""
    if "/x64/" in payload:
        payload_arch = "x64"
    elif "/x86/" in payload:
        payload_arch = "x86"

    if expected_arch and payload_arch and expected_arch != payload_arch:
        findings.append(
            ValidationFinding(
                rule_id="MSF-R08B",
                rule_name="Payload – Hedef Mimari Tutarsızlığı",
                severity=Severity.HIGH,
                parameter="PAYLOAD",
                observed_value=f"{payload} (Hedef mimari: {expected_arch})",
                message=f"Hedef mimari '{expected_arch}' iken payload mimarisi '{payload_arch}' olarak yapılandırılmış.",
                test_impact="Mimari uyumsuzluğu nedeniyle oturum başlatılamaz veya hedef süreç çökebilir.",
                impact_category=ImpactCategory.TARGET_INSTABILITY,
                recommendation=f"Hedef mimariyle eşleşen '{expected_arch}' tabanlı bir payload seçin.",
            )
        )
    return findings


def rule_payload_direction_consistency(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 09: Bind payload seçiliyken gereksiz LHOST tanımlanması."""
    payload = (record.get_option("PAYLOAD") or "").lower()
    lhost = record.get_option("LHOST")
    if "bind" in payload and lhost:
        return [
            ValidationFinding(
                rule_id="MSF-R09",
                rule_name="Bind Payload İle Gereksiz LHOST Kullanımı",
                severity=Severity.LOW,
                parameter="LHOST",
                observed_value=f"PAYLOAD={payload}, LHOST={lhost}",
                message="Bind türü payload seçilmiş ancak yalnızca reverse bağlantılarda kullanılan LHOST tanımlanmış.",
                test_impact="Parametre yoksayılır; operatörün bağlantı yönünü yanlış anladığına işaret eder ve hata ayıklamayı zorlaştırır.",
                impact_category=ImpactCategory.RELIABILITY_DEGRADATION,
                recommendation="Bind payload kullanıyorsanız LHOST'u kaldırın (`unset LHOST`) veya reverse payload seçin.",
            )
        ]
    return []


def rule_authorized_scope(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 10: RHOSTS değerinin yetkili test/laboratuvar kapsamı içinde olması."""
    rhosts = record.get_option("RHOSTS") or record.get_option("RHOST")
    if not rhosts or not record.authorized_scope:
        return []

    allowed_nets = [
        net for raw in record.authorized_scope if (net := _extract_ip_or_network(raw)) is not None
    ]
    if not allowed_nets:
        return []

    findings: list[ValidationFinding] = []
    tokens = [t.strip() for t in re.split(r"[\s,]+", rhosts) if t.strip()]
    for token in tokens:
        target_net = _extract_ip_or_network(token)
        if target_net is None:
            continue
        in_scope = any(
            target_net.version == allowed.version and target_net.subnet_of(allowed)
            for allowed in allowed_nets
        )
        if not in_scope:
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R10",
                    rule_name="Yetkili Test Kapsamı Dışı Hedef (Out-of-Scope)",
                    severity=Severity.CRITICAL,
                    parameter="RHOSTS",
                    observed_value=token,
                    message=f"Hedef '{token}', izin verilen test kapsamı ({', '.join(record.authorized_scope)}) dışında.",
                    test_impact="Yetkisiz sistemlere tarama/test trafiği gönderilmesi riski; hukuki/etik ihlal ve test verisinin kirlenmesi.",
                    impact_category=ImpactCategory.SCOPE_VIOLATION,
                    recommendation="RHOSTS değerini yalnızca yetkilendirilmiş laboratuvar alt ağlarıyla sınırlandırın.",
                )
            )
    return findings


def rule_threads_and_timeout(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 11: THREADS ve ConnectTimeout değerlerinin makul sınırlar içinde olması."""
    findings: list[ValidationFinding] = []

    raw_threads = record.get_option("THREADS")
    if raw_threads is not None:
        threads = _parse_int(raw_threads)
        if threads is None or threads <= 0:
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R11A",
                    rule_name="Geçersiz THREADS Değeri",
                    severity=Severity.HIGH,
                    parameter="THREADS",
                    observed_value=raw_threads,
                    message=f"THREADS değeri ('{raw_threads}') pozitif bir tamsayı olmalıdır.",
                    test_impact="Tarayıcı iş parçacığı havuzu başlatılamaz veya tarama kararsız davranır.",
                    impact_category=ImpactCategory.EXECUTION_FAILURE,
                    recommendation="THREADS için 1 ile 64 arasında (önerilen: 4-16) bir değer belirleyin.",
                )
            )
        elif threads > 64:
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R11B",
                    rule_name="Aşırı Yüksek THREADS Yapılandırması",
                    severity=Severity.MEDIUM,
                    parameter="THREADS",
                    observed_value=raw_threads,
                    message=f"THREADS={threads} değeri güvenli eşik (64) üzerinde.",
                    test_impact="Ağ tıkanıklığı, paket kaybı, hedef serviste yavaşlama ve IDS/IPS engellemesi nedeniyle eksik/tutarsız sonuçlar.",
                    impact_category=ImpactCategory.RELIABILITY_DEGRADATION,
                    recommendation="Güvenilir ve tekrarlanabilir sonuçlar için THREADS değerini 8-32 aralığına düşürün.",
                )
            )

    raw_timeout = record.get_option("ConnectTimeout")
    if raw_timeout is not None:
        timeout = _parse_int(raw_timeout)
        if timeout is None or timeout <= 0:
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R11C",
                    rule_name="Geçersiz ConnectTimeout Değeri",
                    severity=Severity.HIGH,
                    parameter="ConnectTimeout",
                    observed_value=raw_timeout,
                    message=f"ConnectTimeout ('{raw_timeout}') sıfır veya negatif olamaz.",
                    test_impact="Bağlantılar anında zaman aşımına uğrar; açık portlar kapalı görünür (Yanlış Negatif).",
                    impact_category=ImpactCategory.FALSE_NEGATIVE,
                    recommendation="ConnectTimeout değerini ağ gecikmesine uygun şekilde 5-15 saniye aralığında ayarlayın.",
                )
            )
        elif timeout > 120:
            findings.append(
                ValidationFinding(
                    rule_id="MSF-R11D",
                    rule_name="Aşırı Uzun ConnectTimeout Değeri",
                    severity=Severity.LOW,
                    parameter="ConnectTimeout",
                    observed_value=raw_timeout,
                    message=f"ConnectTimeout={timeout} saniye gereğinden fazla uzun.",
                    test_impact="Yanıt vermeyen hedeflerde test süresi aşırı uzar ve otomasyon akışları tıkanır.",
                    impact_category=ImpactCategory.RELIABILITY_DEGRADATION,
                    recommendation="ConnectTimeout değerini 5-30 saniye aralığına indirin.",
                )
            )
    return findings


def rule_targeturi_format(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 12: HTTP modüllerinde TARGETURI parametresinin '/' ile başlaması."""
    targeturi = record.get_option("TARGETURI")
    if targeturi is None or targeturi == "":
        return []
    if not targeturi.startswith("/"):
        return [
            ValidationFinding(
                rule_id="MSF-R12",
                rule_name="Hatalı TARGETURI Ön Eğik Çizgi Biçimi",
                severity=Severity.MEDIUM,
                parameter="TARGETURI",
                observed_value=targeturi,
                message=f"TARGETURI ('{targeturi}') '/' karakteri ile başlamıyor.",
                test_impact="Bozuk HTTP istek satırı veya 404 yanıtı üretilir; hedef uygulama yolu taranamaz (Yanlış Negatif).",
                impact_category=ImpactCategory.FALSE_NEGATIVE,
                recommendation=f"TARGETURI değerini '/{targeturi}' şeklinde düzeltin.",
            )
        ]
    return []


def rule_auxiliary_with_payload(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 13: Auxiliary (tarama/yardımcı) modüle PAYLOAD atanması."""
    module = record.module.lower()
    payload = record.get_option("PAYLOAD")
    if module.startswith("auxiliary/") and payload:
        return [
            ValidationFinding(
                rule_id="MSF-R13",
                rule_name="Auxiliary Modüle Payload Atanması",
                severity=Severity.MEDIUM,
                parameter="PAYLOAD",
                observed_value=payload,
                message=f"'{record.module}' bir auxiliary (tarama/yardımcı) modülüdür; PAYLOAD ('{payload}') kullanmaz.",
                test_impact="Payload tamamen yoksayılır; yapılandırma şablonunda kopyala-yapıştır hatası veya yanlış modül seçimi olduğunu gösterir.",
                impact_category=ImpactCategory.RELIABILITY_DEGRADATION,
                recommendation="Auxiliary modüllerde PAYLOAD/LHOST/LPORT ayarlarını temizleyin (`unset PAYLOAD`).",
            )
        ]
    return []


def rule_workspace_hygiene(record: ConfigRecord) -> list[ValidationFinding]:
    """Kural 14: Çalışma alanı (WORKSPACE) izolasyonu kontrolü."""
    ws = record.get_option("WORKSPACE")
    if ws is not None and ws.lower() == "default":
        return [
            ValidationFinding(
                rule_id="MSF-R14",
                rule_name="Varsayılan (default) Workspace Kullanımı",
                severity=Severity.LOW,
                parameter="WORKSPACE",
                observed_value="default",
                message="Test kayıtları izole bir çalışma alanı yerine 'default' workspace içinde tutuluyor.",
                test_impact="Farklı test oturumlarına ait host/servis bulguları birbirine karışır; raporlama bütünlüğü zedelenir.",
                impact_category=ImpactCategory.REPORTING_INTEGRITY,
                recommendation="Her proje/test kapsamı için ayrı bir çalışma alanı oluşturun (`workspace -a lab_proje`).",
            )
        ]
    return []


ALL_RULES: list[RuleFunc] = [
    rule_missing_required_params,
    rule_rhosts_syntax,
    rule_port_range,
    rule_unreachable_lhost,
    rule_nat_subnet_mismatch,
    rule_lport_conflict_or_privileged,
    rule_ssl_port_consistency,
    rule_payload_platform_arch_mismatch,
    rule_payload_direction_consistency,
    rule_authorized_scope,
    rule_threads_and_timeout,
    rule_targeturi_format,
    rule_auxiliary_with_payload,
    rule_workspace_hygiene,
]
