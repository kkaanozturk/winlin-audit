from __future__ import annotations

from pathlib import Path
from winlin_audit.models import Finding, Severity, Status


def parse_sshd_config(raw: str) -> dict[str, str]:
    opts: dict[str, str] = {}
    for line in raw.splitlines():
        cleaned = line.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        parts = cleaned.split(None, 1)
        if len(parts) == 2:
            opts[parts[0].lower()] = parts[1].strip().lower()
    return opts


def evaluate_sshd_config(raw: str) -> list[Finding]:
    opts = parse_sshd_config(raw)
    findings: list[Finding] = []

    permit_root = opts.get("permitrootlogin", "prohibit-password")
    findings.append(Finding(
        "LIN-SSH-001", "SSH Root Login Disabled", "linux",
        Severity.HIGH, Status.PASS if permit_root == "no" else Status.FAIL,
        f"PermitRootLogin={permit_root}",
        "Set 'PermitRootLogin no' in /etc/ssh/sshd_config and reload sshd."
    ))

    pass_auth = opts.get("passwordauthentication", "yes")
    findings.append(Finding(
        "LIN-SSH-002", "SSH Password Authentication Disabled", "linux",
        Severity.HIGH, Status.PASS if pass_auth == "no" else Status.FAIL,
        f"PasswordAuthentication={pass_auth}",
        "Disable PasswordAuthentication and enforce SSH keys."
    ))

    empty_pw = opts.get("permitemptypasswords", "no")
    findings.append(Finding(
        "LIN-SSH-003", "SSH Empty Passwords Prohibited", "linux",
        Severity.CRITICAL, Status.PASS if empty_pw == "no" else Status.FAIL,
        f"PermitEmptyPasswords={empty_pw}",
        "Ensure 'PermitEmptyPasswords no' in /etc/ssh/sshd_config."
    ))

    max_tries = int(opts.get("maxauthtries", "6")) if opts.get("maxauthtries", "6").isdigit() else 6
    findings.append(Finding(
        "LIN-SSH-004", "SSH MaxAuthTries Hardened", "linux",
        Severity.MEDIUM, Status.PASS if max_tries <= 4 else Status.WARN,
        f"MaxAuthTries={max_tries}",
        "Set 'MaxAuthTries 4' or lower in /etc/ssh/sshd_config."
    ))

    x11 = opts.get("x11forwarding", "no")
    findings.append(Finding(
        "LIN-SSH-005", "SSH X11 Forwarding Disabled", "linux",
        Severity.LOW, Status.PASS if x11 == "no" else Status.WARN,
        f"X11Forwarding={x11}",
        "Set 'X11Forwarding no' unless GUI forwarding is explicitly required."
    ))

    return findings


def run_check(path: Path = Path("/etc/ssh/sshd_config")) -> list[Finding]:
    if not path.exists():
        return [Finding(
            "LIN-SSH-000", "SSHD Config Presence", "linux",
            Severity.INFO, Status.SKIP, f"{path} not found",
            "OpenSSH server does not appear to be installed."
        )]
    return evaluate_sshd_config(path.read_text(encoding="utf-8", errors="ignore"))
