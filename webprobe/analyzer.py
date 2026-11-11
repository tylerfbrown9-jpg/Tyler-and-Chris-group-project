"""Scan-to-scan comparison: classify findings as new, fixed, or unchanged
relative to a previous scan's JSON output."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from webprobe.models import Finding, InputKind, InputPoint, Severity


@dataclass
class ScanDiff:
    new: list[dict]
    fixed: list[dict]
    unchanged: list[dict]

    def summary(self) -> str:
        return (
            f"{len(self.new)} new, {len(self.fixed)} fixed, "
            f"{len(self.unchanged)} unchanged since the previous scan"
        )


def _fingerprint(f: dict) -> tuple:
    ip = f["input_point"]
    return (f["module"], ip["url"], ip["kind"], ip["name"], ip["method"])


def diff_scans(previous_json_path: str, current_findings: list[Finding]) -> ScanDiff:
    previous = json.loads(Path(previous_json_path).read_text(encoding="utf-8"))
    previous_findings = previous.get("findings", [])
    previous_by_fp = {_fingerprint(f): f for f in previous_findings}

    current_by_fp = {}
    for f in current_findings:
        current_by_fp[f.fingerprint()] = f

    new = [f for fp, f in current_by_fp.items() if fp not in previous_by_fp]
    unchanged = [f for fp, f in current_by_fp.items() if fp in previous_by_fp]
    fixed = [f for fp, f in previous_by_fp.items() if fp not in current_by_fp]

    def _as_dict(f):
        return f if isinstance(f, dict) else {
            "module": f.module, "title": f.title, "severity": str(f.severity),
            "input_point": {"url": f.input_point.url, "kind": f.input_point.kind.value,
                             "name": f.input_point.name, "method": f.input_point.method},
        }

    return ScanDiff(
        new=[_as_dict(f) for f in new],
        fixed=[_as_dict(f) for f in fixed],
        unchanged=[_as_dict(f) for f in unchanged],
    )
