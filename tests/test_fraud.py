import tempfile, unittest
from pathlib import Path
from fraud_engine import FraudService, anomaly_score, haversine_km
from fraud_engine.demo_data import seed_demo
from fraud_engine.errors import ValidationError, NotFoundError, ConflictError
from fraud_engine.store import JsonStore

def history(svc,acct="acct-1",n=8,amount=500):
    for i in range(n):
        svc.assess({"account_id":acct,"amount":amount+i*10,"device_id":"dev-A","country":"IN",
                    "lat":15.8497,"lon":74.4977,"ts":f"2026-12-{10+i:02d}T10:00:00+00:00"})
class TestValidation(unittest.TestCase):
    def test_missing_account(self):
        with self.assertRaises(ValidationError): FraudService().assess({"amount":100})
    def test_nonpositive_amount(self):
        with self.assertRaises(ValidationError): FraudService().assess({"account_id":"a","amount":0})
    def test_bad_lat(self):
        with self.assertRaises(ValidationError): FraudService().assess({"account_id":"a","amount":1,"lat":999})
    def test_bad_ts(self):
        with self.assertRaises(ValidationError): FraudService().assess({"account_id":"a","amount":1,"ts":"yesterday"})
    def test_normal_txn_allowed(self):
        svc=FraudService(); history(svc)
        r=svc.assess({"account_id":"acct-1","amount":520,"device_id":"dev-A","country":"IN","ts":"2026-12-20T11:00:00+00:00"})
        self.assertEqual(r["decision"],"allow")
class TestRules(unittest.TestCase):
    def test_blocklist_blocks(self):
        svc=FraudService(); svc.add_to_list("blocklist","device_id","bad-dev")
        r=svc.assess({"account_id":"a","amount":100,"device_id":"bad-dev"})
        self.assertEqual(r["decision"],"block"); self.assertEqual(r["risk_score"],100)
    def test_allowlist_caps_score(self):
        svc=FraudService(); history(svc); svc.add_to_list("allowlist","account_id","acct-1")
        r=svc.assess({"account_id":"acct-1","amount":90000,"merchant_category":"crypto","device_id":"dev-A","ts":"2026-12-20T12:00:00+00:00"})
        self.assertLessEqual(r["risk_score"],10); self.assertEqual(r["decision"],"allow")
    def test_allowlist_does_not_override_blocklist(self):
        svc=FraudService(); svc.add_to_list("allowlist","account_id","a"); svc.add_to_list("blocklist","device_id","bad")
        r=svc.assess({"account_id":"a","amount":100,"device_id":"bad"})
        self.assertEqual(r["decision"],"block")
    def test_velocity_count(self):
        svc=FraudService()
        last=None
        for i in range(7):
            last=svc.assess({"account_id":"v","amount":100,"ts":f"2026-12-20T10:0{i}:00+00:00"})
        self.assertIn("velocity_count",[x["rule"] for x in last["reasons"]])
    def test_velocity_amount(self):
        svc=FraudService(); svc.assess({"account_id":"v","amount":60000,"ts":"2026-12-20T10:00:00+00:00"})
        r=svc.assess({"account_id":"v","amount":60000,"ts":"2026-12-20T10:30:00+00:00"})
        self.assertIn("velocity_amount",[x["rule"] for x in r["reasons"]])
    def test_impossible_travel(self):
        svc=FraudService(); history(svc)
        r=svc.assess({"account_id":"acct-1","amount":1000,"device_id":"dev-A","country":"GB",
                      "lat":51.5074,"lon":-0.1278,"ts":"2026-12-17T10:30:00+00:00"})
        self.assertIn("impossible_travel",[x["rule"] for x in r["reasons"]])
    def test_plausible_travel_not_flagged(self):
        svc=FraudService(); history(svc)
        r=svc.assess({"account_id":"acct-1","amount":500,"device_id":"dev-A","country":"IN",
                      "lat":19.0760,"lon":72.8777,"ts":"2026-12-19T10:00:00+00:00"})
        self.assertNotIn("impossible_travel",[x["rule"] for x in r["reasons"]])
    def test_new_device_and_country(self):
        svc=FraudService(); history(svc)
        r=svc.assess({"account_id":"acct-1","amount":500,"device_id":"dev-NEW","country":"AE","ts":"2026-12-20T10:00:00+00:00"})
        rules=[x["rule"] for x in r["reasons"]]; self.assertIn("new_device",rules); self.assertIn("new_country",rules)
    def test_high_risk_category(self):
        r=FraudService().assess({"account_id":"a","amount":100,"merchant_category":"gambling"})
        self.assertIn("high_risk_category",[x["rule"] for x in r["reasons"]])
    def test_shared_device_across_accounts(self):
        svc=FraudService()
        for acct in ["a1","a2"]:
            svc.assess({"account_id":acct,"amount":100,"device_id":"shared-dev","ts":"2026-12-20T10:00:00+00:00"})
        r=svc.assess({"account_id":"a3","amount":100,"device_id":"shared-dev","ts":"2026-12-20T10:05:00+00:00"})
        self.assertIn("device_shared",[x["rule"] for x in r["reasons"]])
    def test_haversine_known_distance(self):
        # Belagavi -> Bengaluru is roughly 460 km
        d=haversine_km(15.8497,74.4977,12.9716,77.5946); self.assertTrue(400<d<520)
class TestAnomaly(unittest.TestCase):
    def test_insufficient_history(self):
        r=anomaly_score({"amount":100000},[{"amount":100}]*3); self.assertEqual(r["points"],0)
    def test_extreme_amount_high_z(self):
        hist=[{"amount":500+i*10} for i in range(10)]
        r=anomaly_score({"amount":50000},hist); self.assertEqual(r["points"],35); self.assertGreater(r["z_score"],5)
    def test_normal_amount_no_points(self):
        hist=[{"amount":500+i*10} for i in range(10)]
        self.assertEqual(anomaly_score({"amount":540},hist)["points"],0)
    def test_explanations_present(self):
        svc=FraudService(); history(svc)
        r=svc.assess({"account_id":"acct-1","amount":90000,"merchant_category":"crypto","device_id":"dev-A","ts":"2026-12-20T02:00:00+00:00"})
        self.assertTrue(all(x["detail"] for x in r["reasons"])); self.assertIn(r["decision"],("review","block"))
class TestCasesAndAnalytics(unittest.TestCase):
    def test_case_created_for_flagged(self):
        svc=FraudService(); svc.add_to_list("blocklist","ip","1.2.3.4")
        r=svc.assess({"account_id":"a","amount":100,"ip":"1.2.3.4"})
        self.assertIn("case_id",r); self.assertEqual(len(svc.list_cases("open")),1)
    def test_no_case_for_allowed(self):
        svc=FraudService(); svc.assess({"account_id":"a","amount":100})
        self.assertEqual(svc.list_cases(),[])
    def test_case_lifecycle(self):
        svc=FraudService(); svc.add_to_list("blocklist","ip","1.2.3.4")
        cid=svc.assess({"account_id":"a","amount":100,"ip":"1.2.3.4"})["case_id"]
        svc.update_case(cid,{"status":"investigating","assignee":"analyst-1","note":"checking"})
        c=svc.update_case(cid,{"status":"resolved"})
        self.assertEqual(c["status"],"resolved"); self.assertEqual(len(c["notes"]),1)
    def test_case_invalid_transition(self):
        svc=FraudService(); svc.add_to_list("blocklist","ip","1.2.3.4")
        cid=svc.assess({"account_id":"a","amount":100,"ip":"1.2.3.4"})["case_id"]
        svc.update_case(cid,{"status":"resolved"})
        with self.assertRaises(ConflictError): svc.update_case(cid,{"status":"open"})
    def test_case_not_found(self):
        with self.assertRaises(NotFoundError): FraudService().get_case("case_nope")
    def test_analytics_shape(self):
        svc=FraudService(); seed_demo(svc); a=svc.analytics()
        self.assertGreater(a["transactions"],10); self.assertGreater(a["flag_rate"],0)
        self.assertTrue(a["top_rules"])
    def test_batch_assessment(self):
        svc=FraudService()
        out=svc.assess_batch([{"account_id":"a","amount":10},{"account_id":"b","amount":20}])
        self.assertEqual(len(out),2)
    def test_account_profile(self):
        svc=FraudService(); history(svc); v=svc.account_view("acct-1")
        self.assertEqual(v["profile"]["transactions"],8); self.assertIn("dev-A",v["profile"]["devices"])
    def test_list_validation(self):
        with self.assertRaises(ValidationError): FraudService().add_to_list("greylist","ip","1.1.1.1")
    def test_remove_from_list(self):
        svc=FraudService(); svc.add_to_list("blocklist","ip","9.9.9.9"); svc.remove_from_list("blocklist","ip","9.9.9.9")
        self.assertEqual(svc.assess({"account_id":"a","amount":10,"ip":"9.9.9.9"})["decision"],"allow")
class TestPersistenceDemo(unittest.TestCase):
    def test_persistence_round_trip(self):
        with tempfile.TemporaryDirectory() as td:
            path=str(Path(td)/"fraud.json")
            svc=FraudService(JsonStore(path)); seed_demo(svc)
            svc2=FraudService(JsonStore(path))
            self.assertEqual(svc2.analytics()["transactions"],svc.analytics()["transactions"])
            self.assertTrue(svc2.list_cases())
    def test_demo_flags_attacks(self):
        svc=FraudService(); out=seed_demo(svc)
        decisions=[f["decision"] for f in out["flagged"]]
        self.assertIn("block",decisions)
    def test_custom_thresholds(self):
        svc=FraudService(review_threshold=10,block_threshold=20)
        r=svc.assess({"account_id":"a","amount":100,"merchant_category":"crypto"})
        self.assertEqual(r["decision"],"review")
if __name__=="__main__": unittest.main()
