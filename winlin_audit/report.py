from __future__ import annotations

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
