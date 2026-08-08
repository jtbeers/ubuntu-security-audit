import unittest
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from audit import SecurityAuditor

class TestSecurityAuditor(unittest.TestCase):
    def setUp(self):
        self.auditor = SecurityAuditor(verbose=True)

    def test_audit_runs_without_exceptions(self):
        summary = self.auditor.run_all()
        self.assertIn("score", summary)
        self.assertIn("grade", summary)
        self.assertIn("findings", summary)

if __name__ == "__main__":
    unittest.main()
