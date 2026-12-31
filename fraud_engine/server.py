import json, logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse
from .config import Config
from .errors import FraudError, ValidationError
from .service import FraudService
from .store import JsonStore
log=logging.getLogger("fraud_engine.server")
WEB=Path(__file__).parent/"web"/"index.html"
def make_handler(svc,config):
    class Handler(BaseHTTPRequestHandler):
        server_version="FraudEngine/1.0"
        def log_message(self,fmt,*args): log.info("%s - %s",self.address_string(),fmt%args)
        def _send(self,code,body,ctype="application/json"):
            raw=body if isinstance(body,bytes) else json.dumps(body).encode()
            self.send_response(code); self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(raw)))
            self.send_header("X-Content-Type-Options","nosniff"); self.send_header("Cache-Control","no-store"); self.end_headers(); self.wfile.write(raw)
        def _body(self):
            try: n=int(self.headers.get("Content-Length") or 0)
            except ValueError: raise ValidationError("invalid Content-Length")
            if n<0 or n>config.max_body_bytes: raise ValidationError("request body too large")
            if n==0: return {}
            try: return json.loads(self.rfile.read(n))
            except json.JSONDecodeError: raise ValidationError("body must be valid JSON")
        def do_GET(self):
            u=urlparse(self.path); path=u.path.rstrip("/") or "/"; q=parse_qs(u.query)
            try:
                if path=="/": return self._send(200,WEB.read_bytes(),"text/html; charset=utf-8")
                if path=="/health": return self._send(200,{"status":"ok",**svc.analytics()})
                if path=="/api/analytics": return self._send(200,svc.analytics())
                if path=="/api/cases": return self._send(200,svc.list_cases(q.get("status",[None])[0]))
                if path=="/api/lists": return self._send(200,svc.lists())
                if path=="/api/transactions": return self._send(200,svc.recent_transactions(200))
                parts=[unquote(x) for x in path.split("/")]
                if len(parts)==4 and parts[1:3]==["api","cases"]: return self._send(200,svc.get_case(parts[3]))
                if len(parts)==4 and parts[1:3]==["api","accounts"]: return self._send(200,svc.account_view(parts[3]))
                return self._send(404,{"error":"not found","path":path})
            except FraudError as e: return self._send(e.status,{"error":str(e)})
            except Exception: log.exception("unhandled"); return self._send(500,{"error":"internal error"})
        def do_POST(self):
            path=urlparse(self.path).path.rstrip("/") or "/"
            try:
                d=self._body(); parts=[unquote(x) for x in path.split("/")]
                if path in ("/api/transactions","/api/lists") and not isinstance(d,dict): raise ValidationError("request body must be a JSON object")
                if path=="/api/transactions": return self._send(201,svc.assess(d))
                if path=="/api/transactions/batch":
                    items=d if isinstance(d,list) else d.get("transactions") if isinstance(d,dict) else None
                    return self._send(201,svc.assess_batch(items))
                if path=="/api/lists": return self._send(201,svc.add_to_list(d.get("list"),d.get("field"),d.get("value")))
                if len(parts)==5 and parts[1:3]==["api","cases"] and parts[4]=="update":
                    return self._send(200,svc.update_case(parts[3],d))
                return self._send(404,{"error":"not found","path":path})
            except FraudError as e: return self._send(e.status,{"error":str(e)})
            except Exception: log.exception("unhandled"); return self._send(500,{"error":"internal error"})
        def do_DELETE(self):
            path=urlparse(self.path).path.rstrip("/") or "/"
            try:
                d=self._body()
                if not isinstance(d,dict): raise ValidationError("request body must be a JSON object")
                if path=="/api/lists": return self._send(200,svc.remove_from_list(d.get("list"),d.get("field"),d.get("value")))
                return self._send(404,{"error":"not found","path":path})
            except FraudError as e: return self._send(e.status,{"error":str(e)})
            except Exception: log.exception("unhandled"); return self._send(500,{"error":"internal error"})
    return Handler
def serve(config=None,seed=False):
    config=config or Config.from_env()
    svc=FraudService(JsonStore(config.data_path),config.review_threshold,config.block_threshold)
    if seed:
        from .demo_data import seed_demo; print("Demo seed:",json.dumps(seed_demo(svc)["analytics"]))
    httpd=ThreadingHTTPServer((config.host,config.port),make_handler(svc,config))
    print(f"Fraud detection engine on http://{config.host}:{config.port}  (Ctrl+C to stop)")
    try: httpd.serve_forever()
    except KeyboardInterrupt: pass
    finally: httpd.server_close()
