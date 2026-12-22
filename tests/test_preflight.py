import json, sys, tempfile, unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))
from preflight import check_config, FAIL, PASS

GOOD = {"project": "t", "role": "miner", "netuid": 1, "network": "test",
        "axon_port": 18091, "external_ip": "203.0.113.10",
        "process_manager": "pm2", "log_rotation": True, "min_disk_gb": 1}

class PreflightTests(unittest.TestCase):
    def statuses(self, cfg):
        return {c.id: c.status for c in check_config(cfg, Path(".")).checks}

    def test_good_config_ready(self):
        rep = check_config(dict(GOOD), Path("."))
        self.assertNotEqual(rep.verdict, "NOT READY")
        self.assertGreaterEqual(rep.score, 80)

    def test_loopback_external_ip_fails(self):
        self.assertEqual(self.statuses({**GOOD, "external_ip": "127.0.0.1"})["external_ip"], FAIL)

    def test_secret_in_config_fails(self):
        self.assertEqual(self.statuses({**GOOD, "seed_phrase": "x"})["secrets"], FAIL)

    def test_privileged_port_fails(self):
        self.assertEqual(self.statuses({**GOOD, "axon_port": 80})["axon_port"], FAIL)

    def test_bad_netuid_fails(self):
        self.assertEqual(self.statuses({**GOOD, "netuid": "one"})["role"], FAIL)

    def test_wallet_dir_world_readable_fails(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d).chmod(0o755)
            self.assertEqual(self.statuses({**GOOD, "wallet_dir": d})["wallet"], FAIL)

    def test_wallet_dir_owner_only_passes(self):
        with tempfile.TemporaryDirectory() as d:
            Path(d).chmod(0o700)
            self.assertEqual(self.statuses({**GOOD, "wallet_dir": d})["wallet"], PASS)

    def test_json_report_shape(self):
        d = check_config(dict(GOOD), Path(".")).to_dict()
        json.dumps(d)  # serializable
        self.assertIn("score", d); self.assertIn("verdict", d)

if __name__ == "__main__":
    unittest.main()
