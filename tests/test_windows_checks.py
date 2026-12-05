import unittest
from winlin_audit.checks.windows_policy import evaluate_execution_policy, evaluate_smbv1
from winlin_audit.checks.windows_sec import evaluate_defender_status, evaluate_firewall_profiles
from winlin_audit.models import Status


class WindowsChecksTest(unittest.TestCase):
    def test_firewall_profiles(self):
        out = evaluate_firewall_profiles("Domain=True\nPrivate=True\nPublic=False\n")
        by_id = {f.check_id: f.status for f in out}
        self.assertEqual(by_id["WIN-FW-DOMAIN"], Status.PASS)
        self.assertEqual(by_id["WIN-FW-PUBLIC"], Status.FAIL)

    def test_defender_status(self):
        self.assertEqual(evaluate_defender_status("True").status, Status.PASS)
        self.assertEqual(evaluate_defender_status("False").status, Status.FAIL)

    def test_execution_policy_and_smbv1(self):
        self.assertEqual(evaluate_execution_policy("RemoteSigned").status, Status.PASS)
        self.assertEqual(evaluate_execution_policy("Bypass").status, Status.WARN)
        self.assertEqual(evaluate_smbv1("False").status, Status.PASS)
        self.assertEqual(evaluate_smbv1("True").status, Status.FAIL)


if __name__ == "__main__":
    unittest.main()
