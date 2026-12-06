from __future__ import annotations

from winlin_audit.models import Finding, Severity, Status
from winlin_audit.runner import run_cmd


def evaluate_rdp_nla(rdp_disabled: str, nla_required: str) -> Finding:
    if rdp_disabled.strip() == "1":
        return Finding(
            "WIN-RDP-001", "RDP Disabled or NLA Enforced", "windows",
            Severity.HIGH, Status.PASS, "fDenyTSConnections=1 (RDP disabled)",
            "Keep RDP disabled when not required."
        )
    ok = nla_required.strip() == "1"
    return Finding(
        "WIN-RDP-001", "RDP Disabled or NLA Enforced", "windows",
        Severity.HIGH, Status.PASS if ok else Status.FAIL,
        f"fDenyTSConnections={rdp_disabled.strip()}, UserAuthentication={nla_required.strip()}",
        "Enable NLA for Remote Desktop connections."
    )


def run_check() -> list[Finding]:
    cmd = (
        r"$ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue; "
        r"$nla = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -ErrorAction SilentlyContinue; "
        '"$($ts.fDenyTSConnections),$($nla.UserAuthentication)"'
    )
    res = run_cmd(["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd])
    if res.ok and "," in res.stdout:
        a, b = res.stdout.split(",", 1)
        return [evaluate_rdp_nla(a, b)]
    return []
