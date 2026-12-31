import json, threading, unittest, urllib.request, urllib.error
from http.server import ThreadingHTTPServer
from fraud_engine import FraudService
from fraud_engine.config import Config
from fraud_engine.demo_data import seed_demo
from fraud_engine.server import make_handler
class TestApi(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.svc=FraudService(); seed_demo(cls.svc)
        cls.httpd=ThreadingHTTPServer(("127.0.0.1",0),make_handler(cls.svc,Config()))
        cls.port=cls.httpd.server_address[1]
        threading.Thread(target=cls.httpd.serve_forever,daemon=True).start()
    @classmethod
    def tearDownClass(cls): cls.httpd.shutdown()
    def req(self,method,path,body=None):
        data=json.dumps(body).encode() if body is not None else None
        r=urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",data=data,method=method,headers={"Content-Type":"application/json"})
        try:
            with urllib.request.urlopen(r,timeout=5) as resp: return resp.status,json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as e: return e.code,json.loads(e.read() or b"{}")
    def test_health(self):
        code,body=self.req("GET","/health"); self.assertEqual(code,200); self.assertEqual(body["status"],"ok")
    def test_assess_endpoint(self):
        code,body=self.req("POST","/api/transactions",{"account_id":"demo-acct-1001","amount":500,"device_id":"demo-device-A"})
        self.assertEqual(code,201); self.assertIn("risk_score",body)
    def test_validation_error(self):
        code,body=self.req("POST","/api/transactions",{"amount":5}); self.assertEqual(code,422)
    def test_cases_endpoint(self):
        code,body=self.req("GET","/api/cases"); self.assertEqual(code,200); self.assertTrue(body)
    def test_analytics_endpoint(self):
        code,body=self.req("GET","/api/analytics"); self.assertIn("flag_rate",body)
    def test_blocklist_endpoint(self):
        code,_=self.req("POST","/api/lists",{"list":"blocklist","field":"ip","value":"5.5.5.5"}); self.assertEqual(code,201)
        code,body=self.req("POST","/api/transactions",{"account_id":"z","amount":10,"ip":"5.5.5.5"})
        self.assertEqual(body["decision"],"block")
    def test_case_update_endpoint(self):
        _,cases=self.req("GET","/api/cases?status=open")
        code,body=self.req("POST",f"/api/cases/{cases[0]['id']}/update",{"status":"investigating","assignee":"a1"})
        self.assertEqual(code,200); self.assertEqual(body["status"],"investigating")
    def test_not_found(self):
        code,_=self.req("GET","/api/cases/case_nope"); self.assertEqual(code,404)
if __name__=="__main__": unittest.main()
