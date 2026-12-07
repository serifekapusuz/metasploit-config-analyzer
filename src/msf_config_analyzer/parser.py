"""Çevrimdışı Metasploit yapılandırma ayrıştırıcıları (.json, .rc, show options .txt)."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import ConfigRecord

DEFAULT_AUTHORIZED_SCOPE = ["10.10.0.0/16", "192.168.56.0/24"]


def parse_json_file(file_path: Path, default_scope: list[str] | None = None) -> list[ConfigRecord]:
    """Tekli veya çoklu kayıt içeren JSON yapılandırma dosyasını ayrıştırır."""
    raw = json.loads(file_path.read_text(encoding="utf-8"))
    scope_fallback = default_scope or DEFAULT_AUTHORIZED_SCOPE

    if "records" in raw and isinstance(raw["records"], list):
        dataset_scope = raw.get("authorized_scope", scope_fallback)
        records: list[ConfigRecord] = []
        for idx, item in enumerate(raw["records"], start=1):
            records.append(
                ConfigRecord(
                    record_id=item.get("record_id", f"{file_path.stem}-{idx:03d}"),
                    title=item.get("title", f"Kayıt {idx}"),
                    module=item.get("module", ""),
                    options={str(k): str(v) for k, v in item.get("options", {}).items()},
                    source=item.get("source", "json_dataset"),
                    source_file=str(file_path),
                    target_os=item.get("target_os"),
                    target_arch=item.get("target_arch"),
                    authorized_scope=item.get("authorized_scope", dataset_scope),
                    simulated_test_outcome=item.get("simulated_test_outcome"),
                )
            )
        return records

    return [
        ConfigRecord(
            record_id=raw.get("record_id", file_path.stem),
            title=raw.get("title", file_path.stem),
            module=raw.get("module", ""),
            options={str(k): str(v) for k, v in raw.get("options", {}).items()},
            source=raw.get("source", "json_record"),
            source_file=str(file_path),
            target_os=raw.get("target_os"),
            target_arch=raw.get("target_arch"),
            authorized_scope=raw.get("authorized_scope", scope_fallback),
            simulated_test_outcome=raw.get("simulated_test_outcome"),
        )
    ]


def parse_rc_file(file_path: Path, default_scope: list[str] | None = None) -> list[ConfigRecord]:
    """Metasploit resource (.rc) betik dosyasını çevrimdışı ayrıştırır."""
    lines = file_path.read_text(encoding="utf-8").splitlines()
    scope = default_scope or DEFAULT_AUTHORIZED_SCOPE

    module = ""
    options: dict[str, str] = {}
    workspace: str | None = None
    title = file_path.stem

    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            if title == file_path.stem and len(stripped) > 2:
                title = stripped.lstrip("#").strip()
            continue

        ws_match = re.match(r"^workspace\s+(?:-[a-zA-Z]\s+)?(\S+)", stripped, re.IGNORECASE)
        if ws_match:
            workspace = ws_match.group(1)
            options["WORKSPACE"] = workspace
            continue

        use_match = re.match(r"^use\s+(\S+)", stripped, re.IGNORECASE)
        if use_match:
            module = use_match.group(1)
            continue

        set_match = re.match(r"^setg?\s+(\S+)\s+(.+)$", stripped, re.IGNORECASE)
        if set_match:
            key, val = set_match.group(1), set_match.group(2).strip().strip('"').strip("'")
            options[key] = val
            continue

    return [
        ConfigRecord(
            record_id=f"RC-{file_path.stem.upper()}",
            title=title,
            module=module,
            options=options,
            source="resource_script",
            source_file=str(file_path),
            authorized_scope=list(scope),
        )
    ]


def parse_show_options_text(
    file_path: Path, default_scope: list[str] | None = None
) -> list[ConfigRecord]:
    """msfconsole `show options` ekran çıktısını çevrimdışı ayrıştırır."""
    text = file_path.read_text(encoding="utf-8")
    scope = default_scope or DEFAULT_AUTHORIZED_SCOPE

    module = ""
    options: dict[str, str] = {}

    mod_match = re.search(r"Module options\s+\(([^)]+)\):", text, re.IGNORECASE)
    if mod_match:
        module = mod_match.group(1).strip()

    payload_match = re.search(r"Payload options\s+\(([^)]+)\):", text, re.IGNORECASE)
    if payload_match:
        options["PAYLOAD"] = payload_match.group(1).strip()

    # Tablo satırlarını ayrıştır: Name  Current Setting  Required  Description
    row_pattern = re.compile(
        r"^\s{2,}([A-Za-z0-9_]+)\s+(.*?)\s+(yes|no)\s+.+$",
        re.IGNORECASE,
    )
    for line in text.splitlines():
        if line.strip().startswith("Name") or line.strip().startswith("----"):
            continue
        match = row_pattern.match(line)
        if match:
            name = match.group(1).strip()
            current_val = match.group(2).strip()
            if current_val:
                options[name] = current_val

    return [
        ConfigRecord(
            record_id=f"SCR-{file_path.stem.upper()}",
            title=f"Rehber/Ekran Çıktısı: {file_path.name}",
            module=module,
            options=options,
            source="show_options_screen",
            source_file=str(file_path),
            authorized_scope=list(scope),
        )
    ]


def load_configs_from_path(
    target_path: Path, default_scope: list[str] | None = None
) -> list[ConfigRecord]:
    """Bir dosya veya dizin altındaki tüm desteklenen yapılandırma dosyalarını yükler."""
    records: list[ConfigRecord] = []

    if target_path.is_file():
        files = [target_path]
    else:
        files = sorted(
            p
            for p in target_path.rglob("*")
            if p.is_file() and p.suffix.lower() in {".json", ".rc", ".txt"}
        )

    for file_path in files:
        suffix = file_path.suffix.lower()
        if suffix == ".json":
            records.extend(parse_json_file(file_path, default_scope=default_scope))
        elif suffix == ".rc":
            records.extend(parse_rc_file(file_path, default_scope=default_scope))
        elif suffix == ".txt":
            records.extend(parse_show_options_text(file_path, default_scope=default_scope))

    return records
