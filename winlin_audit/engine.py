from __future__ import annotations

import platform
import socket
from datetime import datetime, timezone
from winlin_audit.checks import (
    linux_cron,
    linux_firewall,
    linux_perms,
    linux_ssh,
    linux_sysctl,
    windows_policy,
    windows_rdp,
    windows_sec,
)
from winlin_audit.models import AuditReport, Finding


def run_audit(target_os: str | None = None) -> AuditReport:
    detected = (target_os or platform.system()).lower()
    findings: list[Finding] = []

    if detected == "windows":
        findings.extend(windows_sec.run_check())
        findings.extend(windows_policy.run_check())
        findings.extend(windows_rdp.run_check())
    else:
        findings.extend(linux_ssh.run_check())
        findings.extend(linux_sysctl.run_check())
        findings.extend(linux_firewall.run_check())
        findings.extend(linux_perms.run_check())
        findings.extend(linux_cron.run_check())

    return AuditReport(
        hostname=socket.gethostname(),
        platform=detected,
        timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        findings=findings,
    )
