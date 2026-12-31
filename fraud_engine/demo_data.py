"""Seed labelled DEMO data (fictional): a normal account history, then attacks
that should trigger velocity / impossible-travel / anomaly / blocklist rules."""
def seed_demo(svc):
    if any(t["account_id"] == "demo-acct-1001"
           for t in svc.store.data["transactions"]):
        return {"analytics": svc.analytics(), "flagged": [],
                "already_seeded": True}
    base={"account_id":"demo-acct-1001","device_id":"demo-device-A","country":"IN",
          "lat":15.8497,"lon":74.4977,"merchant":"Demo Groceries","merchant_category":"groceries"}
    # 8 normal transactions over previous days (Belagavi coordinates, demo)
    for i,amt in enumerate([420,650,380,910,540,720,460,830]):
        svc.assess({**base,"amount":amt,"ts":f"2026-12-{10+i:02d}T10:15:00+00:00"})
    results=[]
    # 1) amount anomaly + large + round + high-risk category
    results.append(svc.assess({**base,"amount":90000,"merchant":"Demo Crypto Exchange",
        "merchant_category":"crypto","ts":"2026-12-20T02:30:00+00:00"}))
    # 2) impossible travel: Belagavi -> London minutes later, new device/country
    results.append(svc.assess({**base,"amount":45000,"device_id":"demo-device-UNKNOWN","country":"GB",
        "lat":51.5074,"lon":-0.1278,"merchant":"Demo Electronics","merchant_category":"electronics_resale",
        "ts":"2026-12-20T02:45:00+00:00"}))
    # 3) velocity burst
    for i in range(6):
        results.append(svc.assess({**base,"amount":1999,"merchant":"Demo Gift Cards",
            "merchant_category":"gift_cards","ts":f"2026-12-21T10:0{i}:00+00:00"}))
    svc.add_to_list("blocklist","device_id","demo-device-BLOCKED")
    results.append(svc.assess({**base,"amount":500,"device_id":"demo-device-BLOCKED","ts":"2026-12-21T12:00:00+00:00"}))
    return {"analytics":svc.analytics(),"already_seeded":False,
            "flagged":[{"score":r["risk_score"],"decision":r["decision"],
                        "reasons":[x["rule"] for x in r["reasons"]]} for r in results if r["decision"]!="allow"]}
