from __future__ import annotations

import os
import stat
from pathlib import Path
from winlin_audit.models import Finding, Severity, Status

CRON_PATHS = ["/etc/crontab", "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly"]


def check_cron_mode(path_str: str, mode: int) -> Finding:
    perm = stat.S_IMODE(mode)
    world_writable = bool(perm & 0o002)
    return Finding(
        f"LIN-CRON-{abs(hash(path_str)) % 1000:03d}",
        f"Cron path not world-writable ({path_str})",
        "linux",
        Severity.HIGH,
        Status.FAIL if world_writable else Status.PASS,
        f"mode={oct(perm)}",
        f"Remove world-write bit: chmod o-w {path_str}"
    )


def run_check() -> list[Finding]:
    out: list[Finding] = []
    for p_str in CRON_PATHS:
        p = Path(p_str)
        if p.exists():
            out.append(check_cron_mode(p_str, os.stat(p).st_mode))
    return out
