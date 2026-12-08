"""CSV flow export parser supporting vendor-configurable column mappings."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Any

from aegisflow.parsers.normalization import NormalizedFlow
from aegisflow.parsers.record_mapper import normalize_raw_record


def parse_csv_content(
    content: str,
    column_map: dict[str, str] | None = None,
    data_source: str = "csv",
) -> tuple[list[NormalizedFlow], list[dict[str, Any]]]:
    """Parse CSV text into NormalizedFlow records and structured row errors."""
    flows: list[NormalizedFlow] = []
    errors: list[dict[str, Any]] = []
    reader = csv.DictReader(io.StringIO(content.lstrip("\ufeff")))
    if not reader.fieldnames:
        return [], [{"row": 0, "error": "CSV file has no header row"}]

    for idx, row in enumerate(reader, start=2):
        if not any(v is not None and str(v).strip() != "" for v in row.values()):
            continue
        try:
            flows.append(normalize_raw_record(row, data_source=data_source, column_map=column_map))
        except Exception as exc:
            errors.append({"row": idx, "error": str(exc)})
    return flows, errors


def parse_csv_file(
    file_path: str | Path,
    column_map: dict[str, str] | None = None,
    data_source: str = "csv",
) -> tuple[list[NormalizedFlow], list[dict[str, Any]]]:
    """Read and parse a CSV flow file from disk."""
    text = Path(file_path).read_text(encoding="utf-8", errors="replace")
    return parse_csv_content(text, column_map=column_map, data_source=data_source)
