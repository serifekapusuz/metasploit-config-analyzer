"""Komut satırı arayüzü (CLI) — Metasploit çevrimdışı yapılandırma analiz aracı."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .analyzer import ConfigAnalyzer
from .parser import DEFAULT_AUTHORIZED_SCOPE, load_configs_from_path
from .reporter import render_console_summary, write_all_reports


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="msf-config-analyzer",
        description=(
            "Metasploit yapılandırma dosyalarını (.rc, .json, show options .txt) "
            "çevrimdışı analiz eder ve tutarlılık raporu üretir."
        ),
    )
    parser.add_argument(
        "input_path",
        type=Path,
        help="Analiz edilecek yapılandırma dosyası veya klasörü (örn. data/)",
    )
    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("reports"),
        help="Markdown, HTML ve JSON raporlarının kaydedileceği klasör (varsayılan: reports)",
    )
    parser.add_argument(
        "--scope",
        nargs="+",
        default=DEFAULT_AUTHORIZED_SCOPE,
        help="Yetkili laboratuvar IP/CIDR kapsamı (varsayılan: 10.10.0.0/16 192.168.56.0/24)",
    )
    parser.add_argument(
        "--no-files",
        action="store_true",
        help="Rapor dosyası yazmadan yalnızca konsol özeti göster",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if not args.input_path.exists():
        print(f"[HATA] Girdi yolu bulunamadı: {args.input_path}", file=sys.stderr)
        return 1

    records = load_configs_from_path(args.input_path, default_scope=args.scope)
    if not records:
        print(f"[UYARI] '{args.input_path}' altında desteklenen yapılandırma kaydı bulunamadı.")
        return 1

    analyzer = ConfigAnalyzer()
    summary = analyzer.analyze_batch(records)

    print(render_console_summary(summary))

    if not args.no_files:
        written = write_all_reports(summary, args.output_dir)
        print("\nOluşturulan rapor dosyaları:")
        for kind, path in written.items():
            print(f"  - {kind.upper():<8}: {path.resolve()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
