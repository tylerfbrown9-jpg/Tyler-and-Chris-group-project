"""Builds JSON and HTML reports from a ScanResult."""

from __future__ import annotations

import json
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from webprobe.models import ScanResult, Severity

_TEMPLATE_DIR = Path(__file__).parent / "templates"

_SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _finding_to_dict(f) -> dict:
    return {
        "module": f.module,
        "title": f.title,
        "severity": f.severity.name,
        "owasp_category": f.owasp_category,
        "description": f.description,
        "remediation": f.remediation,
        "confidence": f.confidence,
        "cwe": f.cwe,
        "ai_explanation": f.ai_explanation,
        "input_point": {
            "url": f.input_point.url,
            "kind": f.input_point.kind.value,
            "name": f.input_point.name,
            "method": f.input_point.method,
            "action": f.input_point.action,
        },
        "evidence": [
            {
                "request_summary": e.request_summary,
                "response_summary": e.response_summary,
                "payload": e.payload,
            }
            for e in f.evidence
        ],
    }


def result_to_dict(result: ScanResult) -> dict:
    return {
        "target": result.target,
        "started_at": result.started_at,
        "finished_at": result.finished_at,
        "requests_made": result.requests_made,
        "pages_crawled": len(result.pages),
        "severity_counts": {s.name: c for s, c in result.findings_by_severity().items()},
        "findings": [_finding_to_dict(f) for f in sorted(
            result.findings, key=lambda f: _SEVERITY_ORDER.index(f.severity)
        )],
    }


def write_json_report(result: ScanResult, output_dir: str, filename: str) -> str:
    out_path = Path(output_dir) / filename
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(result_to_dict(result), indent=2), encoding="utf-8")
    return str(out_path)


def write_html_report(result: ScanResult, output_dir: str, filename: str) -> str:
    # Always escape. Findings carry attack payloads and text copied from the
    # target (headers, Location values), so unescaped output would run that
    # code in the browser of whoever opens the report.
    # REVIEW-NOTE [fix 2]: changed autoescape to True. Before, select_autoescape(["html"]) did not
    # REVIEW-NOTE [fix 2]: match the name "report.html.j2", so escaping was silently off and opening
    # REVIEW-NOTE [fix 2]: a report ran the XSS payloads it contained.
    env = Environment(
        loader=FileSystemLoader(str(_TEMPLATE_DIR)),
        autoescape=True,
    )
    template = env.get_template("report.html.j2")
    data = result_to_dict(result)
    html = template.render(**data)

    out_path = Path(output_dir) / filename
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(html, encoding="utf-8")
    return str(out_path)
