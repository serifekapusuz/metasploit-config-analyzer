"""Tutarlılık analiz motoru: Kuralları çalıştırır, puanlar ve istatistikleri toplar."""

from __future__ import annotations

from collections import Counter

from .models import (
    AnalysisSummary,
    ConfigRecord,
    RecordAnalysisResult,
    Severity,
    ValidationFinding,
)
from .rules import ALL_RULES, RuleFunc


class ConfigAnalyzer:
    """Metasploit yapılandırma kayıtlarını çevrimdışı analiz eden tutarlılık motoru."""

    def __init__(self, rules: list[RuleFunc] | None = None) -> None:
        self.rules = rules if rules is not None else list(ALL_RULES)

    def analyze_record(self, record: ConfigRecord) -> RecordAnalysisResult:
        """Tek bir yapılandırma kaydını tüm tutarlılık kurallarından geçirir."""
        findings: list[ValidationFinding] = []
        for rule in self.rules:
            findings.extend(rule(record))

        total_penalty = sum(f.severity.penalty for f in findings)
        score = max(0, 100 - total_penalty)

        if not findings:
            status = "TUTARLI"
        elif any(f.severity in {Severity.CRITICAL, Severity.HIGH} for f in findings):
            status = "KRITIK_HATALI"
        else:
            status = "UYARILI"

        return RecordAnalysisResult(
            record=record,
            findings=findings,
            consistency_score=score,
            status=status,
        )

    def analyze_batch(self, records: list[ConfigRecord]) -> AnalysisSummary:
        """Birden fazla yapılandırma kaydını analiz eder ve özet istatistikler üretir."""
        results = [self.analyze_record(rec) for rec in records]

        severity_counter: Counter[str] = Counter()
        rule_counter: Counter[str] = Counter()
        impact_counter: Counter[str] = Counter()

        for res in results:
            for finding in res.findings:
                severity_counter[finding.severity.value] += 1
                rule_counter[f"{finding.rule_id} - {finding.rule_name}"] += 1
                impact_counter[finding.impact_category.value] += 1

        total_records = len(results)
        consistent = sum(1 for r in results if not r.findings)
        inconsistent = total_records - consistent
        avg_score = sum(r.consistency_score for r in results) / total_records if total_records else 100.0

        return AnalysisSummary(
            total_records=total_records,
            consistent_records=consistent,
            inconsistent_records=inconsistent,
            average_score=avg_score,
            total_findings=sum(len(r.findings) for r in results),
            severity_counts=dict(severity_counter),
            rule_counts=dict(rule_counter.most_common()),
            impact_counts=dict(impact_counter.most_common()),
            results=results,
        )
