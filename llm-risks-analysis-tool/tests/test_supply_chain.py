import unittest

from agent_threat_model import analyze_supply_chain, build_report


class SupplyChainAnalysisTests(unittest.TestCase):
    def test_requirements_range_and_direct_url_are_reviewed(self):
        findings = analyze_supply_chain(
            "MODEL = 'example-model'\n",
            "requirements.txt",
            "Flask>=3.0,<4.0\ncustom @ https://packages.example.invalid/custom.whl\n",
        )
        statuses = [item["status"] for item in findings]
        self.assertIn("Version range or non-exact constraint", statuses)
        self.assertIn("Direct URL, VCS, or local-path reference", statuses)
        self.assertIn("No package hashes detected", statuses)

    def test_endpoint_scope_and_tls_are_reported(self):
        findings = analyze_supply_chain(
            'LOCAL_URL = "http://localhost:11434/api/chat"\n'
            'REMOTE_URL = "http://inference.example.invalid/api"\n'
        )
        statuses = [item["status"] for item in findings]
        self.assertIn("Loopback HTTP endpoint", statuses)
        self.assertTrue(any(status.startswith("Cleartext HTTP endpoint") for status in statuses))

    def test_remote_code_and_unpinned_model_revision_are_reported(self):
        findings = analyze_supply_chain(
            'model = AutoModel.from_pretrained("org/model", trust_remote_code=True)\n'
        )
        statuses = [item["status"] for item in findings]
        self.assertIn("No pinned revision is visible", statuses)
        self.assertIn("trust_remote_code=True", statuses)


class BuildReportTests(unittest.TestCase):
    def test_build_report_has_cli_json_shape(self):
        report = build_report('MODEL = "demo"\n', "agent.py")
        self.assertEqual(set(report), {"file", "findings", "supply_chain"})
        self.assertEqual(report["file"], "agent.py")
        self.assertEqual(len(report["findings"]), 10)
        self.assertTrue(report["supply_chain"])


if __name__ == "__main__":
    unittest.main()
