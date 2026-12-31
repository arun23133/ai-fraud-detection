"""QA-audit regressions: validation, timestamps, anomaly floor, batch atomicity."""
import tempfile
import unittest
from pathlib import Path

from fraud_engine import FraudService
from fraud_engine.config import Config
from fraud_engine.demo_data import seed_demo
from fraud_engine.errors import ValidationError
from fraud_engine.store import JsonStore


class TestQaAudit(unittest.TestCase):
    def test_non_finite_and_bool_amounts_rejected(self):
        svc = FraudService()
        for amount in ("nan", "inf", "-inf", True, float("nan")):
            with self.assertRaises(ValidationError):
                svc.assess({"account_id": "a", "amount": amount})
        with self.assertRaises(ValidationError):
            svc.assess("not-a-dict")
        with self.assertRaises(ValidationError):
            svc.assess({"account_id": ["a"], "amount": 10})
        with self.assertRaises(ValidationError):
            svc.assess({"account_id": "a", "amount": 10, "lat": 10})  # lon missing

    def test_naive_timestamp_assumed_utc_not_crash(self):
        svc = FraudService()
        svc.assess({"account_id": "a", "amount": 100,
                    "ts": "2026-01-01T10:00:00+00:00"})
        result = svc.assess({"account_id": "a", "amount": 100,
                             "ts": "2026-01-01T10:05:00"})  # naive
        self.assertIn("decision", result)

    def test_constant_history_tiny_uptick_not_anomaly(self):
        svc = FraudService()
        for i in range(6):
            svc.assess({"account_id": "a", "amount": 10000,
                        "ts": f"2026-01-0{i + 1}T10:00:00+00:00"})
        result = svc.assess({"account_id": "a", "amount": 10005,
                             "ts": "2026-01-10T10:00:00+00:00"})
        self.assertNotIn("amount_anomaly",
                         [r["rule"] for r in result["reasons"]])

    def test_batch_validates_all_before_recording_any(self):
        svc = FraudService()
        with self.assertRaises(ValidationError):
            svc.assess_batch([{"account_id": "a", "amount": 10},
                              {"account_id": "b", "amount": -1}])
        self.assertEqual(svc.analytics()["transactions"], 0)

    def test_list_remove_reports_truthfully_and_validates(self):
        svc = FraudService()
        self.assertFalse(
            svc.remove_from_list("blocklist", "ip", "1.1.1.1")["removed"])
        with self.assertRaises(ValidationError):
            svc.remove_from_list("greylist", "ip", "1.1.1.1")
        with self.assertRaises(ValidationError):
            svc.add_to_list("blocklist", "ip", ["1.1.1.1"])

    def test_returned_records_are_copies(self):
        svc = FraudService()
        svc.add_to_list("blocklist", "ip", "1.2.3.4")
        result = svc.assess({"account_id": "a", "amount": 10, "ip": "1.2.3.4"})
        result["transaction"]["account_id"] = "tampered"
        cases = svc.list_cases()
        cases[0]["status"] = "tampered"
        self.assertEqual(svc.list_cases()[0]["status"], "open")
        self.assertEqual(svc.recent_transactions()[0]["account_id"], "a")

    def test_threshold_and_config_validation(self):
        with self.assertRaises(ValidationError):
            FraudService(review_threshold=80, block_threshold=40)
        with self.assertRaises(ValueError):
            Config(port=70000)
        with self.assertRaises(ValueError):
            Config(review_threshold=90, block_threshold=10)

    def test_corrupt_store_is_clear_error_and_reseed_is_idempotent(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "fraud.json"
            path.write_text("{not json")
            with self.assertRaises(ValueError):
                JsonStore(str(path))
        svc = FraudService()
        first = seed_demo(svc)
        second = seed_demo(svc)
        self.assertFalse(first["already_seeded"])
        self.assertTrue(second["already_seeded"])
        self.assertEqual(second["analytics"]["transactions"], 17)

    def test_case_update_idempotent_status(self):
        svc = FraudService()
        svc.add_to_list("blocklist", "ip", "1.2.3.4")
        cid = svc.assess({"account_id": "a", "amount": 10,
                          "ip": "1.2.3.4"})["case_id"]
        svc.update_case(cid, {"status": "investigating"})
        again = svc.update_case(cid, {"status": "investigating"})
        self.assertEqual(again["status"], "investigating")


if __name__ == "__main__":
    unittest.main()
