import unittest
from winlin_audit.checks.linux_firewall import evaluate_ufw_output
from winlin_audit.checks.linux_perms import evaluate_mode
from winlin_audit.checks.linux_ssh import evaluate_sshd_config
from winlin_audit.checks.linux_sysctl import evaluate_sysctl_map
from winlin_audit.models import Severity, Status


class LinuxChecksTest(unittest.TestCase):
    def test_hardened_sshd_passes(self):
        cfg = "PermitRootLogin no\nPasswordAuthentication no\nPermitEmptyPasswords no\nMaxAuthTries 3\nX11Forwarding no\n"
        findings = evaluate_sshd_config(cfg)
        self.assertTrue(all(f.status == Status.PASS for f in findings))

    def test_weak_sshd_fails(self):
        cfg = "PermitRootLogin yes\nPasswordAuthentication yes\nPermitEmptyPasswords yes\n"
        findings = evaluate_sshd_config(cfg)
        failed_ids = {f.check_id for f in findings if f.status == Status.FAIL}
        self.assertIn("LIN-SSH-001", failed_ids)
        self.assertIn("LIN-SSH-002", failed_ids)
        self.assertIn("LIN-SSH-003", failed_ids)

    def test_sysctl_evaluation(self):
        findings = evaluate_sysctl_map({
            "kernel.randomize_va_space": "2",
            "net.ipv4.tcp_syncookies": "0",
        })
        by_id = {f.check_id: f.status for f in findings}
        self.assertEqual(by_id["LIN-SYS-001"], Status.PASS)
        self.assertEqual(by_id["LIN-SYS-002"], Status.FAIL)
        self.assertEqual(by_id["LIN-SYS-003"], Status.SKIP)

    def test_ufw_parser(self):
        self.assertEqual(evaluate_ufw_output("Status: active").status, Status.PASS)
        self.assertEqual(evaluate_ufw_output("Status: inactive").status, Status.FAIL)

    def test_file_permissions(self):
        ok = evaluate_mode("LIN-PRM-002", "/etc/shadow", 0o100640, 0o640, Severity.CRITICAL)
        bad = evaluate_mode("LIN-PRM-002", "/etc/shadow", 0o100644, 0o640, Severity.CRITICAL)
        self.assertEqual(ok.status, Status.PASS)
        self.assertEqual(bad.status, Status.FAIL)


if __name__ == "__main__":
    unittest.main()
