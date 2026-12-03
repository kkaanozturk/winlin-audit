from __future__ import annotations

from winlin_audit.models import Finding, Severity, Status
from winlin_audit.runner import run_cmd


def evaluate_execution_policy(policy: str) -> Finding:
    cleaned = policy.strip()
    safe = cleaned in ("Restricted", "AllSigned", "RemoteSigned")
    return Finding(
        "WIN-PS-001",
        "PowerShell Execution Policy Hardened",
        "windows",
        Severity.MEDIUM,
        Status.PASS if safe else Status.WARN,
        f"ExecutionPolicy={cleaned}",
        "Use RemoteSigned or AllSigned instead of Bypass/Unrestricted."
    )


def evaluate_smbv1(raw: str) -> Finding:
    disabled = raw.strip().lower() in ("false", "0", "")
    return Finding(
        "WIN-SMB-001",
        "SMBv1 Protocol Disabled",
        "windows",
        Severity.CRITICAL,
        Status.PASS if disabled else Status.FAIL,
        f"EnableSMB1Protocol={raw.strip() or 'False'}",
        "Disable SMBv1: Set-SmbServerConfiguration -EnableSMB1Protocol $false"
    )


def run_check() -> list[Finding]:
    findings: list[Finding] = []
    ps = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", "Get-ExecutionPolicy"])
    if ps.ok and ps.stdout:
        findings.append(evaluate_execution_policy(ps.stdout))

    smb = run_cmd([
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        "(Get-SmbServerConfiguration -ErrorAction SilentlyContinue).EnableSMB1Protocol"
    ])
    if smb.ok:
        findings.append(evaluate_smbv1(smb.stdout))
    return findings
