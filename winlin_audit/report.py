from __future__ import annotations

import html
import json
from winlin_audit.models import AuditReport


def render_table(report: AuditReport) -> str:
    lines = [
        f"=== winlin-audit | {report.hostname} ({report.platform}) | Score: {report.score}/100 ===",
        f"Timestamp: {report.timestamp_utc}",
        f"{'ID':<16} {'SEV':<10} {'STATUS':<8} TITLE",
        "-" * 72,
    ]
    for f in report.findings:
        lines.append(f"{f.check_id:<16} {f.severity.value:<10} {f.status.value:<8} {f.title}")
    lines.append("-" * 72)
    s = report.summary()
    lines.append(f"Summary: PASS={s['PASS']} FAIL={s['FAIL']} WARN={s['WARN']} SKIP={s['SKIP']}")
    return "\n".join(lines) + "\n"


def render_json(report: AuditReport) -> str:
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_markdown(report: AuditReport) -> str:
    lines = [
        f"# Security Audit Report — `{report.hostname}`",
        "",
        f"- **Platform:** `{report.platform}`",
        f"- **Timestamp (UTC):** `{report.timestamp_utc}`",
        f"- **Hardening Score:** **{report.score}/100**",
        "",
        "| Check ID | Severity | Status | Title | Evidence |",
        "|---|---|---|---|---|",
    ]
    for f in report.findings:
        lines.append(
            f"| `{f.check_id}` | {f.severity.value} | **{f.status.value}** | {f.title} | `{f.evidence}` |"
        )
    return "\n".join(lines) + "\n"


def render_html(report: AuditReport) -> str:
    rows = []
    for f in report.findings:
        rows.append(
            f"<tr><td><code>{html.escape(f.check_id)}</code></td>"
            f"<td>{html.escape(f.severity.value)}</td>"
            f"<td><b>{html.escape(f.status.value)}</b></td>"
            f"<td>{html.escape(f.title)}</td>"
            f"<td><code>{html.escape(f.evidence)}</code></td></tr>"
        )
    return (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>winlin-audit - {html.escape(report.hostname)}</title>"
        "<style>body{font-family:system-ui,sans-serif;background:#0d1117;color:#c9d1d9;padding:24px}"
        "table{border-collapse:collapse;width:100%}th,td{border:1px solid #30363d;padding:8px;text-align:left}"
        "th{background:#161b22}</style></head><body>"
        f"<h1>winlin-audit: {html.escape(report.hostname)} ({report.score}/100)</h1>"
        "<table><thead><tr><th>ID</th><th>Severity</th><th>Status</th><th>Title</th><th>Evidence</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table></body></html>\n"
    )
