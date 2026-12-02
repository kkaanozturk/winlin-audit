from __future__ import annotations

import os
import stat
from pathlib import Path
from winlin_audit.models import Finding, Severity, Status

TARGETS = [
    ("LIN-PRM-001", "/etc/passwd", 0o644, Severity.HIGH),
    ("LIN-PRM-002", "/etc/shadow", 0o640, Severity.CRITICAL),
    ("LIN-PRM-003", "/etc/ssh/sshd_config", 0o600, Severity.MEDIUM),
]


def evaluate_mode(check_id: str, path_str: str, mode: int, max_mode: int, severity: Severity) -> Finding:
    perm = stat.S_IMODE(mode)
    ok = (perm & ~max_mode) == 0
    return Finding(
        check_id,
        f"File permissions on {path_str}",
        "linux",
        severity,
        Status.PASS if ok else Status.FAIL,
        f"mode={oct(perm)} (max allowed {oct(max_mode)})",
        f"Run 'chmod {oct(max_mode)[2:]} {path_str}'."
    )


def run_check() -> list[Finding]:
    out: list[Finding] = []
    for cid, p_str, max_mode, sev in TARGETS:
        p = Path(p_str)
        if not p.exists():
            out.append(Finding(cid, f"File permissions on {p_str}", "linux", sev, Status.SKIP, "file missing", "N/A"))
            continue
        out.append(evaluate_mode(cid, p_str, os.stat(p).st_mode, max_mode, sev))
    return out
