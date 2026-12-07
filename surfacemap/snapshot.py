"""Reading and writing snapshot files."""

from __future__ import annotations

import json
from pathlib import Path

from .scan import SCHEMA


def write_snapshot(path: Path, snapshot: dict) -> None:
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(snapshot, fh, indent=1, ensure_ascii=False)
        fh.write("\n")


def load_snapshot(path) -> dict:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or data.get("tool") != "surfacemap":
        raise ValueError(f"{path} is not a surfacemap snapshot")
    if data.get("schema") != SCHEMA:
        raise ValueError(f"{path} has schema {data.get('schema')}, expected {SCHEMA}")
    return data
