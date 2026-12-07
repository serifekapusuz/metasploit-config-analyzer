"""Rapor üreteci: Konsol, Markdown, JSON ve çevrimdışı etkileşimli HTML raporları."""

from __future__ import annotations

import html
import json
from datetime import datetime
from pathlib import Path

from .models import AnalysisSummary, Severity


def render_console_summary(summary: AnalysisSummary) -> str:
    """Terminal için okunabilir özet çıktı oluşturur."""
    lines = [
        "=" * 78,
        " METASPLOIT ÇEVRİMDIŞI YAPILANDIRMA TUTARLILIK ANALİZİ ÖZETİ",
        "=" * 78,
        f" Toplam İncelenen Kayıt   : {summary.total_records}",
        f" Tutarlı (Hatasız) Kayıt  : {summary.consistent_records}",
        f" Hatalı / Uyarılı Kayıt   : {summary.inconsistent_records}",
        f" Toplam Tespit Edilen Bulgu: {summary.total_findings}",
        f" Ortalama Tutarlılık Puanı: {summary.average_score:.1f} / 100",
        "-" * 78,
        " Önem Derecesine Göre Dağılım:",
    ]
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        count = summary.severity_counts.get(sev.value, 0)
        lines.append(f"   - {sev.value:<8}: {count}")

    lines.append("-" * 78)
    lines.append(" Test Sonuçlarına Etki Kategorileri:")
    for impact, count in summary.impact_counts.items():
        lines.append(f"   - {impact}: {count}")

    lines.append("-" * 78)
    lines.append(" Kayıt Bazlı Özet:")
    for res in summary.results:
        lines.append(
            f"   [{res.status:<13}] {res.record.record_id:<24} "
            f"Puan: {res.consistency_score:>3}/100 | Bulgu: {len(res.findings):>2} | {res.record.title}"
        )
    lines.append("=" * 78)
    return "\n".join(lines)


def render_markdown_report(summary: AnalysisSummary) -> str:
    """Akademik/teknik sunuma uygun Markdown analiz raporu üretir."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "# Metasploit Yapılandırma Hataları ve Tutarlılık Analizi Raporu",
        "",
        f"> **Oluşturulma Zamanı:** {now}  ",
        "> **Çalışma Modu:** %100 Çevrimdışı (Statik Yapılandırma ve Sentetik Kayıt Analizi)",
        "",
        "## 1. Yönetici Özeti",
        "",
        "| Metrik | Değer |",
        "| :--- | ---: |",
        f"| İncelenen Toplam Yapılandırma Kaydı | **{summary.total_records}** |",
        f"| Tutarlı (Hatasız) Kayıt Sayısı | **{summary.consistent_records}** |",
        f"| Hatalı / Tutarsız Kayıt Sayısı | **{summary.inconsistent_records}** |",
        f"| Tespit Edilen Toplam Bulgu | **{summary.total_findings}** |",
        f"| Ortalama Tutarlılık Puanı | **{summary.average_score:.1f} / 100** |",
        "",
        "## 2. Test Sonuçlarına Etki Dağılımı",
        "",
        "| Etki Kategorisi | Bulgu Sayısı |",
        "| :--- | ---: |",
    ]
    for impact, count in summary.impact_counts.items():
        lines.append(f"| {impact} | {count} |")

    lines.extend(
        [
            "",
            "## 3. En Sık Karşılaşılan Yapılandırma Hataları",
            "",
            "| Kural | Tekrar Sayısı |",
            "| :--- | ---: |",
        ]
    )
    for rule_label, count in summary.rule_counts.items():
        lines.append(f"| `{rule_label}` | {count} |")

    lines.extend(
        [
            "",
            "## 4. Kayıt Bazlı Detaylı Analiz",
            "",
        ]
    )

    for res in summary.results:
        rec = res.record
        lines.append(f"### `{rec.record_id}` — {rec.title}")
        lines.append("")
        lines.append(f"- **Modül:** `{rec.module or '<tanımsız>'}`")
        lines.append(f"- **Kaynak Türü:** `{rec.source}`")
        lines.append(f"- **Durum:** `{res.status}` | **Tutarlılık Puanı:** `{res.consistency_score}/100`")
        if rec.simulated_test_outcome:
            lines.append(f"- **Gözlemlenen / Simüle Test Sonucu:** {rec.simulated_test_outcome}")
        lines.append("")

        if not res.findings:
            lines.append("> Tutarlılık ihlali tespit edilmedi. Yapılandırma rehber standartlarına uygundur.")
            lines.append("")
            continue

        lines.append("| Kural | Önem | Parametre | Gözlenen Değer | Test Sonucuna Etkisi | Öneri |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for f in res.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.value}** | `{f.parameter}` | "
                f"`{f.observed_value}` | {f.test_impact} | {f.recommendation} |"
            )
        lines.append("")

    return "\n".join(lines)


def render_html_report(summary: AnalysisSummary) -> str:
    """Harici bağımlılık olmadan çalışan çevrimdışı etkileşimli HTML raporu üretir."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sev_colors = {
        "KRITIK": "#dc2626",
        "YUKSEK": "#ea580c",
        "ORTA": "#d97706",
        "DUSUK": "#2563eb",
        "BILGI": "#64748b",
    }

    impact_bars = []
    max_impact = max(summary.impact_counts.values(), default=1)
    for impact, count in summary.impact_counts.items():
        pct = int((count / max_impact) * 100)
        impact_bars.append(
            f"""
            <div class="bar-row">
              <div class="bar-label">{html.escape(impact)}</div>
              <div class="bar-track"><div class="bar-fill" style="width:{pct}%"></div></div>
              <div class="bar-val">{count}</div>
            </div>
            """
        )

    record_cards = []
    for res in summary.results:
        rec = res.record
        badge_cls = (
            "badge-ok"
            if res.status == "TUTARLI"
            else ("badge-crit" if res.status == "KRITIK_HATALI" else "badge-warn")
        )
        findings_html = ""
        if not res.findings:
            findings_html = '<p class="ok-msg">Tüm çevrimdışı tutarlılık kontrollerinden geçti.</p>'
        else:
            rows = []
            for f in res.findings:
                color = sev_colors.get(f.severity.value, "#475569")
                rows.append(
                    f"""
                    <tr>
                      <td><code>{html.escape(f.rule_id)}</code></td>
                      <td><span class="sev" style="background:{color}">{html.escape(f.severity.value)}</span></td>
                      <td><code>{html.escape(f.parameter)}</code></td>
                      <td><code>{html.escape(f.observed_value)}</code></td>
                      <td>{html.escape(f.test_impact)}</td>
                      <td>{html.escape(f.recommendation)}</td>
                    </tr>
                    """
                )
            findings_html = f"""
            <table>
              <thead>
                <tr>
                  <th>Kural</th><th>Önem</th><th>Parametre</th><th>Değer</th><th>Test Sonucuna Etki</th><th>Düzeltme Önerisi</th>
                </tr>
              </thead>
              <tbody>{"".join(rows)}</tbody>
            </table>
            """

        outcome_line = (
            f'<div class="meta"><strong>Simüle Test Sonucu:</strong> {html.escape(rec.simulated_test_outcome)}</div>'
            if rec.simulated_test_outcome
            else ""
        )

        record_cards.append(
            f"""
            <section class="card record-card" data-status="{html.escape(res.status)}">
              <div class="card-head">
                <div>
                  <h3><code>{html.escape(rec.record_id)}</code> — {html.escape(rec.title)}</h3>
                  <div class="meta">Modül: <code>{html.escape(rec.module or "<tanımsız>")}</code> | Kaynak: <code>{html.escape(rec.source)}</code></div>
                  {outcome_line}
                </div>
                <div class="score-box">
                  <span class="badge {badge_cls}">{html.escape(res.status)}</span>
                  <div class="score">{res.consistency_score}<span>/100</span></div>
                </div>
              </div>
              {findings_html}
            </section>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Metasploit Yapılandırma Tutarlılık Analizi</title>
  <style>
    :root {{ --bg:#0f172a; --card:#1e293b; --text:#e2e8f0; --muted:#94a3b8; --border:#334155; --accent:#38bdf8; }}
    * {{ box-sizing: border-box; }}
    body {{ margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
    .container {{ max-width: 1200px; margin: 0 auto; padding: 28px 20px 60px; }}
    header {{ margin-bottom: 24px; border-bottom: 1px solid var(--border); padding-bottom: 16px; }}
    header h1 {{ margin: 0 0 6px; font-size: 1.75rem; color: #f8fafc; }}
    .sub {{ color: var(--muted); font-size: 0.92rem; }}
    .grid {{ display:grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 14px; margin-bottom: 24px; }}
    .kpi {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 16px; }}
    .kpi .label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; letter-spacing: .04em; }}
    .kpi .val {{ font-size: 1.8rem; font-weight: 700; margin-top: 4px; color: var(--accent); }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px; margin-bottom: 16px; }}
    .bar-row {{ display:grid; grid-template-columns: 280px 1fr 42px; align-items:center; gap:12px; margin:8px 0; font-size:0.9rem; }}
    .bar-track {{ background:#0f172a; border-radius:999px; height:12px; overflow:hidden; }}
    .bar-fill {{ background: linear-gradient(90deg, #0284c7, #38bdf8); height:100%; }}
    .bar-val {{ text-align:right; font-weight:600; }}
    .filters {{ display:flex; gap:8px; margin: 20px 0 14px; flex-wrap:wrap; }}
    .filters button {{ background:#1e293b; color:var(--text); border:1px solid var(--border); padding:8px 14px; border-radius:8px; cursor:pointer; font-weight:600; }}
    .filters button.active {{ background:#0284c7; border-color:#38bdf8; }}
    .card-head {{ display:flex; justify-content:space-between; align-items:flex-start; gap:12px; margin-bottom:12px; }}
    .card-head h3 {{ margin:0 0 4px; font-size:1.08rem; }}
    .meta {{ color:var(--muted); font-size:0.86rem; margin-top:2px; }}
    .score-box {{ text-align:right; min-width:120px; }}
    .score {{ font-size:1.45rem; font-weight:700; margin-top:4px; }}
    .score span {{ font-size:0.85rem; color:var(--muted); }}
    .badge {{ display:inline-block; padding:3px 10px; border-radius:999px; font-size:0.75rem; font-weight:700; }}
    .badge-ok {{ background:#15803d; color:#f0fdf4; }}
    .badge-crit {{ background:#b91c1c; color:#fef2f2; }}
    .badge-warn {{ background:#b45309; color:#fffbeb; }}
    .sev {{ display:inline-block; padding:2px 8px; border-radius:6px; font-size:0.74rem; font-weight:700; color:#fff; }}
    table {{ width:100%; border-collapse:collapse; font-size:0.86rem; margin-top:8px; }}
    th, td {{ border-top:1px solid var(--border); padding:9px 8px; text-align:left; vertical-align:top; }}
    th {{ color:var(--muted); font-weight:600; }}
    code {{ background:#0f172a; padding:2px 5px; border-radius:4px; font-size:0.84em; color:#7dd3fc; }}
    .ok-msg {{ color:#4ade80; margin:6px 0 0; font-size:0.9rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Metasploit Yapılandırma Hataları ve Tutarlılık Analizi</h1>
      <div class="sub">Çevrimdışı Statik Analiz Raporu &bull; Oluşturulma: {now}</div>
    </header>

    <div class="grid">
      <div class="kpi"><div class="label">Toplam Kayıt</div><div class="val">{summary.total_records}</div></div>
      <div class="kpi"><div class="label">Tutarlı Kayıt</div><div class="val" style="color:#4ade80">{summary.consistent_records}</div></div>
      <div class="kpi"><div class="label">Hatalı / Uyarılı</div><div class="val" style="color:#f87171">{summary.inconsistent_records}</div></div>
      <div class="kpi"><div class="label">Toplam Bulgu</div><div class="val" style="color:#fbbf24">{summary.total_findings}</div></div>
      <div class="kpi"><div class="label">Ortalama Puan</div><div class="val">{summary.average_score:.1f}/100</div></div>
    </div>

    <section class="card">
      <h2 style="margin-top:0; font-size:1.15rem;">Test Sonuçlarına Etki Kategorileri</h2>
      {"".join(impact_bars)}
    </section>

    <div class="filters">
      <button class="active" onclick="filterCards('ALL', this)">Tümü ({summary.total_records})</button>
      <button onclick="filterCards('KRITIK_HATALI', this)">Kritik Hatalı</button>
      <button onclick="filterCards('UYARILI', this)">Uyarılı</button>
      <button onclick="filterCards('TUTARLI', this)">Tutarlı</button>
    </div>

    {"".join(record_cards)}
  </div>
  <script>
    function filterCards(status, btn) {{
      document.querySelectorAll('.filters button').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
      document.querySelectorAll('.record-card').forEach(card => {{
        card.style.display = (status === 'ALL' || card.dataset.status === status) ? 'block' : 'none';
      }});
    }}
  </script>
</body>
</html>
"""


def write_all_reports(summary: AnalysisSummary, output_dir: Path) -> dict[str, Path]:
    """JSON, Markdown ve HTML raporlarını hedef dizine yazar."""
    output_dir.mkdir(parents=True, exist_ok=True)

    json_path = output_dir / "analiz_sonuclari.json"
    md_path = output_dir / "analiz_raporu.md"
    html_path = output_dir / "analiz_raporu.html"

    json_path.write_text(
        json.dumps(summary.to_dict(), ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    md_path.write_text(render_markdown_report(summary), encoding="utf-8")
    html_path.write_text(render_html_report(summary), encoding="utf-8")

    return {"json": json_path, "markdown": md_path, "html": html_path}
