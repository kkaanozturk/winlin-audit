from __future__ import annotations

from pathlib import Path
from winlin_audit.models import Finding, Severity, Status

EXPECTED_SYSCTL: list[tuple[str, str, str, Severity, str]] = [
    ("LIN-SYS-001", "kernel.randomize_va_space", "2", Severity.HIGH, "Enable full ASLR (2)."),
    ("LIN-SYS-002", "net.ipv4.tcp_syncookies", "1", Severity.MEDIUM, "Enable TCP SYN cookies."),
    ("LIN-SYS-003", "net.ipv4.ip_forward", "0", Severity.MEDIUM, "Disable IPv4 forwarding on non-router hosts."),
    ("LIN-SYS-004", "net.ipv4.conf.all.accept_redirects", "0", Severity.MEDIUM, "Disable ICMP redirects."),
    ("LIN-SYS-005", "kernel.kptr_restrict", "2", Severity.LOW, "Restrict kernel pointer exposure in /proc."),
]


def evaluate_sysctl_map(values: dict[str, str]) -> list[Finding]:
    findings: list[Finding] = []
    for cid, key, expected, sev, rem in EXPECTED_SYSCTL:
        actual = values.get(key)
        if actual is None:
            findings.append(Finding(cid, f"Sysctl {key}", "linux", sev, Status.SKIP, "not readable", rem))
        elif actual.strip() == expected:
            findings.append(Finding(cid, f"Sysctl {key}", "linux", sev, Status.PASS, f"{key}={actual}", rem))
        else:
            findings.append(Finding(cid, f"Sysctl {key}", "linux", sev, Status.FAIL, f"{key}={actual} (expected {expected})", rem))
    return findings


def run_check() -> list[Finding]:
    values: dict[str, str] = {}
    for _, key, _, _, _ in EXPECTED_SYSCTL:
        p = Path("/proc/sys") / key.replace(".", "/")
        if p.exists():
            try:
                values[key] = p.read_text(encoding="utf-8").strip()
            except OSError:
                pass
    return evaluate_sysctl_map(values)
