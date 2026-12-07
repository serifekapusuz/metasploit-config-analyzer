"""Veri modelleri: Yapılandırma kayıtları, bulgular ve analiz sonuçları."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Tutarlılık bulgusu önem derecesi."""

    CRITICAL = "KRITIK"
    HIGH = "YUKSEK"
    MEDIUM = "ORTA"
    LOW = "DUSUK"
    INFO = "BILGI"

    @property
    def penalty(self) -> int:
        """Tutarlılık puanından düşülecek ceza puanı."""
        return {
            Severity.CRITICAL: 30,
            Severity.HIGH: 20,
            Severity.MEDIUM: 12,
            Severity.LOW: 5,
            Severity.INFO: 0,
        }[self]


class ImpactCategory(str, Enum):
    """Yapılandırma hatasının test sonuçlarına etki kategorisi."""

    EXECUTION_FAILURE = "Test Çalıştırma Hatası (Fail)"
    FALSE_NEGATIVE = "Yanlış Negatif Riski (False Negative)"
    SCOPE_VIOLATION = "Kapsam ve Yetki İhlali Riski"
    TARGET_INSTABILITY = "Hedef Sistem Kararsızlığı / Çökme"
    RELIABILITY_DEGRADATION = "Sonuç Güvenilirliği ve Performans Kaybı"
    REPORTING_INTEGRITY = "Kayıt ve Raporlama Bütünlüğü"


@dataclass
class ConfigRecord:
    """Çevrimdışı analiz edilecek tek bir Metasploit yapılandırma kaydı."""

    record_id: str
    title: str
    module: str
    options: dict[str, str] = field(default_factory=dict)
    source: str = "unknown"
    source_file: str = ""
    target_os: str | None = None
    target_arch: str | None = None
    authorized_scope: list[str] = field(default_factory=list)
    simulated_test_outcome: str | None = None

    def get_option(self, key: str, default: str | None = None) -> str | None:
        """Büyük/küçük harf duyarsız parametre okuma."""
        key_upper = key.upper()
        for k, v in self.options.items():
            if k.upper() == key_upper:
                return v.strip() if isinstance(v, str) else str(v)
        return default


@dataclass
class ValidationFinding:
    """Bir tutarlılık kuralının ürettiği tekil hata/uyarı bulgusu."""

    rule_id: str
    rule_name: str
    severity: Severity
    parameter: str
    observed_value: str
    message: str
    test_impact: str
    impact_category: ImpactCategory
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "parameter": self.parameter,
            "observed_value": self.observed_value,
            "message": self.message,
            "test_impact": self.test_impact,
            "impact_category": self.impact_category.value,
            "recommendation": self.recommendation,
        }


@dataclass
class RecordAnalysisResult:
    """Tek bir yapılandırma kaydının tutarlılık analizi sonucu."""

    record: ConfigRecord
    findings: list[ValidationFinding] = field(default_factory=list)
    consistency_score: int = 100
    status: str = "TUTARLI"

    def to_dict(self) -> dict[str, Any]:
        return {
            "record_id": self.record.record_id,
            "title": self.record.title,
            "module": self.record.module,
            "source": self.record.source,
            "source_file": self.record.source_file,
            "simulated_test_outcome": self.record.simulated_test_outcome,
            "consistency_score": self.consistency_score,
            "status": self.status,
            "finding_count": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass
class AnalysisSummary:
    """Tüm veri setinin toplu analiz özeti."""

    total_records: int
    consistent_records: int
    inconsistent_records: int
    average_score: float
    total_findings: int
    severity_counts: dict[str, int]
    rule_counts: dict[str, int]
    impact_counts: dict[str, int]
    results: list[RecordAnalysisResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "total_records": self.total_records,
            "consistent_records": self.consistent_records,
            "inconsistent_records": self.inconsistent_records,
            "average_score": round(self.average_score, 2),
            "total_findings": self.total_findings,
            "severity_counts": self.severity_counts,
            "rule_counts": self.rule_counts,
            "impact_counts": self.impact_counts,
            "results": [r.to_dict() for r in self.results],
        }
