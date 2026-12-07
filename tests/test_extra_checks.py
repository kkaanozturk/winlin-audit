import unittest
from winlin_audit.checks.linux_cron import check_cron_mode
from winlin_audit.checks.windows_rdp import evaluate_rdp_nla
from winlin_audit.models import Status


class ExtraChecksTest(unittest.TestCase):
    def test_cron_world_writable_fails(self):
        self.assertEqual(check_cron_mode("/etc/crontab", 0o100644).status, Status.PASS)
        self.assertEqual(check_cron_mode("/etc/crontab", 0o100666).status, Status.FAIL)

    def test_rdp_nla(self):
        self.assertEqual(evaluate_rdp_nla("1", "0").status, Status.PASS)
        self.assertEqual(evaluate_rdp_nla("0", "1").status, Status.PASS)
        self.assertEqual(evaluate_rdp_nla("0", "0").status, Status.FAIL)


if __name__ == "__main__":
    unittest.main()
