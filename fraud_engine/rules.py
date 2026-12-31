"""Deterministic rules engine. Each rule returns a RuleHit dict or None.
Rules are pure functions of (txn, account_history, lists) so they are unit-testable
and every point of risk score is explainable."""
import math
from datetime import datetime, timezone
HIGH_RISK_CATEGORIES={"crypto","gambling","gift_cards","money_transfer","electronics_resale"}
def parse_ts(v):
    """Parse an ISO-8601 timestamp. Naive values are assumed UTC so that
    aware/naive mixes can never crash rule arithmetic."""
    if not isinstance(v, str) or not v.strip():
        raise ValueError("timestamp must be an ISO-8601 string")
    text = v.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
def haversine_km(lat1,lon1,lat2,lon2):
    for lat in (lat1, lat2):
        if not math.isfinite(lat) or not -90 <= lat <= 90:
            raise ValueError("latitude out of range")
    for lon in (lon1, lon2):
        if not math.isfinite(lon) or not -180 <= lon <= 180:
            raise ValueError("longitude out of range")
    r=6371.0; p1,p2=math.radians(lat1),math.radians(lat2)
    dp=math.radians(lat2-lat1); dl=math.radians(lon2-lon1)
    a=math.sin(dp/2)**2+math.cos(p1)*math.cos(p2)*math.sin(dl/2)**2
    return 2*r*math.asin(math.sqrt(min(1.0, a)))
def hit(rule,points,detail): return {"rule":rule,"points":points,"detail":detail}

def rule_blocklist(txn,history,blocklist,allowlist):
    for field in ("account_id","device_id","ip","merchant"):
        if txn.get(field) and txn[field] in blocklist.get(field,set()):
            return hit("blocklist",100,f"{field} {txn[field]} is blocklisted")
    return None
def rule_velocity_count(txn,history,blocklist,allowlist,window_min=10,limit=5):
    ts=parse_ts(txn["ts"]); recent=[h for h in history if 0<=(ts-parse_ts(h["ts"])).total_seconds()<=window_min*60]
    if len(recent)>=limit: return hit("velocity_count",30,f"{len(recent)+1} transactions in {window_min} minutes (limit {limit})")
    return None
def rule_velocity_amount(txn,history,blocklist,allowlist,window_min=60,limit=100000):
    ts=parse_ts(txn["ts"]); total=txn["amount"]+sum(h["amount"] for h in history if 0<=(ts-parse_ts(h["ts"])).total_seconds()<=window_min*60)
    if total>limit: return hit("velocity_amount",25,f"{total:,.0f} spent in {window_min} minutes (limit {limit:,})")
    return None
def rule_large_amount(txn,history,blocklist,allowlist,threshold=50000):
    if txn["amount"]>=threshold: return hit("large_amount",20,f"amount {txn['amount']:,.0f} >= {threshold:,}")
    return None
def rule_impossible_travel(txn,history,blocklist,allowlist,max_kmh=900):
    if txn.get("lat") is None or txn.get("lon") is None or not history: return None
    ts=parse_ts(txn["ts"])
    earlier=[h for h in history if parse_ts(h["ts"])<=ts]
    if not earlier: return None
    prev=max(earlier,key=lambda h:parse_ts(h["ts"]))
    if prev.get("lat") is None or prev.get("lon") is None: return None
    hours=(ts-parse_ts(prev["ts"])).total_seconds()/3600
    dist=haversine_km(prev["lat"],prev["lon"],txn["lat"],txn["lon"])
    if hours==0 and dist>50: return hit("impossible_travel",40,f"{dist:,.0f} km from previous transaction at the same time")
    if hours>0 and dist/hours>max_kmh:
        return hit("impossible_travel",40,f"{dist:,.0f} km in {hours:.2f}h = {dist/hours:,.0f} km/h (max plausible {max_kmh})")
    return None
def rule_new_device(txn,history,blocklist,allowlist):
    if not txn.get("device_id") or not history: return None
    known={h.get("device_id") for h in history if h.get("device_id")}
    if known and txn["device_id"] not in known:
        return hit("new_device",15,f"device {txn['device_id']} never seen for this account")
    return None
def rule_device_velocity(txn,history,blocklist,allowlist,all_txns=None,limit=3):
    """Same device used by many distinct accounts -> account-takeover / mule signal."""
    if not txn.get("device_id") or not all_txns: return None
    accounts={t["account_id"] for t in all_txns if t.get("device_id")==txn["device_id"]} | {txn["account_id"]}
    if len(accounts)>=limit: return hit("device_shared",30,f"device used by {len(accounts)} distinct accounts")
    return None
def rule_high_risk_category(txn,history,blocklist,allowlist):
    if txn.get("merchant_category") in HIGH_RISK_CATEGORIES:
        return hit("high_risk_category",15,f"merchant category {txn['merchant_category']} is high-risk")
    return None
def rule_unusual_hour(txn,history,blocklist,allowlist):
    hour=parse_ts(txn["ts"]).hour
    if 1<=hour<=4 and txn["amount"]>=5000:
        return hit("unusual_hour",10,f"large transaction at {hour:02d}:00 local/UTC hour")
    return None
def rule_round_amount(txn,history,blocklist,allowlist):
    if txn["amount"]>=10000 and txn["amount"]%10000==0:
        return hit("round_amount",5,"suspiciously round amount (possible testing/structuring)")
    return None
def rule_new_country(txn,history,blocklist,allowlist):
    if not history: return None
    known={h.get("country") for h in history}
    if txn.get("country") and known and txn["country"] not in known:
        return hit("new_country",20,f"first transaction from {txn['country']} (known: {sorted(known)})")
    return None
RULES=[rule_blocklist,rule_velocity_count,rule_velocity_amount,rule_large_amount,
       rule_impossible_travel,rule_new_device,rule_high_risk_category,
       rule_unusual_hour,rule_round_amount,rule_new_country]
