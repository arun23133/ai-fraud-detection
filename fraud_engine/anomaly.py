"""Statistical anomaly scoring against the account's own history.
Transparent statistics (mean/std/z-score) instead of a black-box model:
every score ships with the numbers behind it."""
import math, statistics
def anomaly_score(txn,history):
    amounts=[h["amount"] for h in history]
    if len(amounts)<5:
        return {"points":0,"z_score":None,"detail":f"insufficient history ({len(amounts)} txns, need 5) for anomaly scoring"}
    mean=statistics.fmean(amounts)
    # Floor the spread at 5% of the mean: with a constant history a trivial
    # 0.05% uptick must not become a 5-sigma "anomaly".
    stdev=max(statistics.pstdev(amounts), abs(mean)*0.05, 1.0)
    z=(txn["amount"]-mean)/stdev
    if z>=5: points=35
    elif z>=3: points=25
    elif z>=2: points=15
    elif z>=1.5: points=8
    else: points=0
    ratio=txn["amount"]/mean if mean else 0
    return {"points":points,"z_score":round(z,2),"mean_amount":round(mean,2),"stdev":round(stdev,2),
            "ratio_to_mean":round(ratio,2),
            "detail":f"amount is {ratio:.1f}x the account mean ({mean:,.0f}), z-score {z:.2f}"}
def account_profile(history):
    amounts=[h["amount"] for h in history]
    if not amounts: return {"transactions":0}
    return {"transactions":len(amounts),"total_spent":round(sum(amounts),2),
            "mean_amount":round(statistics.fmean(amounts),2),
            "median_amount":round(statistics.median(amounts),2),
            "max_amount":max(amounts),
            "devices":sorted({h["device_id"] for h in history if h.get("device_id")}),
            "countries":sorted({h["country"] for h in history if h.get("country")}),
            "merchants":sorted({h["merchant"] for h in history if h.get("merchant")})}
