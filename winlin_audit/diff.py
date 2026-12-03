from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class DriftItem:
    check_id: str
    previous: str
    current: str


def compare_reports(baseline: dict[str, Any], current: dict[str, Any]) -> list[DriftItem]:
    old_map = {f["check_id"]: f["status"] for f in baseline.get("findings", [])}
    new_map = {f["check_id"]: f["status"] for f in current.get("findings", [])}
    drifts: list[DriftItem] = []
    for cid in sorted(set(old_map) | set(new_map)):
        prev = old_map.get(cid, "MISSING")
        curr = new_map.get(cid, "MISSING")
        if prev != curr:
            drifts.append(DriftItem(cid, prev, curr))
    return drifts
