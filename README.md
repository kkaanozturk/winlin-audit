# winlin-audit

Zero-dependency cross-platform (**Linux** & **Windows**) security baseline and hardening auditor written in Python.

## Features

- **Linux Checks:** SSH daemon hardening (`PermitRootLogin`, `PasswordAuthentication`, `PermitEmptyPasswords`, `MaxAuthTries`, `X11Forwarding`), kernel `sysctl` hardening (ASLR, SYN cookies, redirects, `kptr_restrict`), UFW/nftables firewall status, and sensitive file permissions.
- **Windows Checks:** Firewall profiles (Domain/Private/Public), Microsoft Defender real-time protection, SMBv1 status, and PowerShell `ExecutionPolicy`.
- **Hardening Score (0–100):** Weighted severity scoring with `--min-score` CI gate.
- **Drift Detection:** Compare current host state against a saved JSON baseline (`--baseline`).
- **Multiple Formats:** Terminal table, JSON, Markdown, and dark-theme HTML reports.

## Quick Start

```bash
# Run directly with Python 3.10+
python -m winlin_audit

# Generate HTML report and enforce minimum score
python -m winlin_audit --format html --output audit.html --min-score 80

# Compare against a previous JSON baseline
python -m winlin_audit --format json --baseline baseline.json
```

## Run Tests

```bash
python -m unittest discover -s tests -v
```

## License

MIT
