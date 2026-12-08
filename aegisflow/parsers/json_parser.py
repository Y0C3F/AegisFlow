"""JSON and NDJSON flow export parser."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from aegisflow.parsers.normalization import NormalizedFlow
from aegisflow.parsers.record_mapper import normalize_raw_record


def parse_json_content(
    content: str,
    column_map: dict[str, str] | None = None,
    data_source: str = "json",
) -> tuple[list[NormalizedFlow], list[dict[str, Any]]]:
    """Parse JSON array, wrapped object (`flows`/`records`/`data`), or NDJSON."""
    stripped = content.lstrip("\ufeff").strip()
    if not stripped:
        return [], [{"row": 0, "error": "Empty JSON payload"}]

    raw_records: list[Any] = []
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, list):
            raw_records = loaded
        elif isinstance(loaded, dict):
            for key in ("flows", "records", "data", "items"):
                if isinstance(loaded.get(key), list):
                    raw_records = loaded[key]
                    break
            else:
                raw_records = [loaded]
        else:
            return [], [{"row": 0, "error": "JSON root must be an array or object"}]
    except json.JSONDecodeError:
        for line_no, line in enumerate(stripped.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw_records.append(json.loads(line))
            except json.JSONDecodeError as exc:
                return [], [{"row": line_no, "error": f"Invalid JSON line: {exc}"}]

    flows: list[NormalizedFlow] = []
    errors: list[dict[str, Any]] = []
    for idx, rec in enumerate(raw_records, start=1):
        if not isinstance(rec, dict):
            errors.append({"row": idx, "error": "Record must be a JSON object"})
            continue
        try:
            flows.append(normalize_raw_record(rec, data_source=data_source, column_map=column_map))
        except Exception as exc:
            errors.append({"row": idx, "error": str(exc)})
    return flows, errors


def parse_json_file(
    file_path: str | Path,
    column_map: dict[str, str] | None = None,
    data_source: str = "json",
) -> tuple[list[NormalizedFlow], list[dict[str, Any]]]:
    """Read and parse a JSON/NDJSON flow file from disk."""
    text = Path(file_path).read_text(encoding="utf-8", errors="replace")
    return parse_json_content(text, column_map=column_map, data_source=data_source)
