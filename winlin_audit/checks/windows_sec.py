from __future__ import annotations

from winlin_audit.models import Finding, Severity, Status
from winlin_audit.runner import run_cmd


def evaluate_firewall_profiles(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    for line in raw.splitlines():
        if "=" not in line:
            continue
        name, val = [x.strip() for x in line.split("=", 1)]
        enabled = val.lower() in ("true", "1")
        findings.append(Finding(
            f"WIN-FW-{name.upper()}",
            f"Windows Firewall ({name}) Enabled",
            "windows",
            Severity.HIGH,
            Status.PASS if enabled else Status.FAIL,
            f"{name} Enabled={val}",
            f"Enable profile: Set-NetFirewallProfile -Profile {name} -Enabled True"
        ))
    return findings


def evaluate_defender_status(raw: str) -> Finding:
    enabled = "true" in raw.lower()
    return Finding(
        "WIN-DEF-001",
        "Microsoft Defender Real-Time Protection",
        "windows",
        Severity.CRITICAL,
        Status.PASS if enabled else Status.FAIL,
        f"RealTimeProtectionEnabled={raw.strip() or 'unknown'}",
        "Enable Defender real-time monitoring via Windows Security or Set-MpPreference."
    )


def run_check() -> list[Finding]:
    findings: list[Finding] = []
    fw = run_cmd([
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        'Get-NetFirewallProfile | ForEach-Object { "$($_.Name)=$($_.Enabled)" }'
    ])
    if fw.ok and fw.stdout:
        findings.extend(evaluate_firewall_profiles(fw.stdout))
    else:
        findings.append(Finding(
            "WIN-FW-000", "Windows Firewall Query", "windows",
            Severity.HIGH, Status.SKIP, fw.stderr or "query failed",
            "Run audit in a Windows PowerShell session."
        ))

    def_res = run_cmd([
        "powershell", "-NoProfile", "-NonInteractive", "-Command",
        "(Get-MpComputerStatus).RealTimeProtectionEnabled"
    ])
    if def_res.ok and def_res.stdout:
        findings.append(evaluate_defender_status(def_res.stdout))
    else:
        findings.append(Finding(
            "WIN-DEF-001", "Microsoft Defender Real-Time Protection", "windows",
            Severity.CRITICAL, Status.SKIP, def_res.stderr or "unavailable",
            "Verify Defender status manually."
        ))

    return findings
