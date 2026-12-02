from __future__ import annotations

from winlin_audit.models import Finding, Severity, Status
from winlin_audit.runner import run_cmd


def evaluate_ufw_output(raw: str) -> Finding:
    lower = raw.lower()
    if "status: active" in lower:
        return Finding(
            "LIN-FW-001", "UFW Firewall Active", "linux",
            Severity.HIGH, Status.PASS, "UFW status: active",
            "Keep UFW enabled with default deny incoming policy."
        )
    return Finding(
        "LIN-FW-001", "UFW Firewall Active", "linux",
        Severity.HIGH, Status.FAIL, raw.splitlines()[0] if raw else "UFW inactive or missing",
        "Enable UFW: 'sudo ufw default deny incoming && sudo ufw enable'."
    )


def run_check() -> list[Finding]:
    res = run_cmd(["ufw", "status"])
    if res.returncode == 127:
        nft = run_cmd(["nft", "list", "ruleset"])
        if nft.ok and nft.stdout:
            return [Finding(
                "LIN-FW-001", "Host Firewall Active (nftables)", "linux",
                Severity.HIGH, Status.PASS, "nftables ruleset loaded",
                "Review nftables rules periodically."
            )]
        return [Finding(
            "LIN-FW-001", "Host Firewall Active", "linux",
            Severity.HIGH, Status.WARN, "neither ufw nor active nftables detected",
            "Install and configure ufw or nftables."
        )]
    return [evaluate_ufw_output(res.stdout)]
