"""Run the fraud engine over labelled DEMO (fictional) transactions.
Usage: python examples/demo.py"""
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from fraud_engine import FraudService
from fraud_engine.demo_data import seed_demo
svc = FraudService()
out = seed_demo(svc)
for f in out["flagged"]:
    print(f"score={f['score']:>3} decision={f['decision']:<6} reasons={', '.join(f['reasons'])}")
print(json.dumps(out["analytics"], indent=2))
