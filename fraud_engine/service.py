"""FraudService: ingestion, explainable scoring, cases, lists, analytics.

Scoring is deterministic: named rules plus per-account statistical
anomaly points, capped at 100. An allowlist hit caps the score at 10
but never overrides a blocklist hit. All public methods are safe to
call from the threaded HTTP server: state access is serialised on the
store lock and returned structures are copies, so callers cannot mutate
stored records.
"""
import copy
import logging
import math
from collections import Counter

from .anomaly import account_profile, anomaly_score
from .errors import ConflictError, NotFoundError, ValidationError
from .models import AlertCase, Transaction, now_iso
from .rules import RULES, parse_ts, rule_device_velocity
from .store import JsonStore

log = logging.getLogger("fraud_engine")
LIST_FIELDS = ("account_id", "device_id", "ip", "merchant")
CASE_TRANSITIONS = {
    "open": {"investigating", "resolved", "dismissed"},
    "investigating": {"resolved", "dismissed", "open"},
    "resolved": set(),
    "dismissed": set(),
}
_STRING_FIELDS = ("currency", "merchant", "merchant_category", "channel",
                  "device_id", "ip", "country")
MAX_BATCH = 1000


def _require_str(value, field):
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{field} must be a non-empty string")
    return value.strip()


class FraudService:
    def __init__(self, store=None, review_threshold=40, block_threshold=75):
        for name, value in (("review_threshold", review_threshold),
                            ("block_threshold", block_threshold)):
            if isinstance(value, bool) or not isinstance(value, int) \
                    or not 0 <= value <= 100:
                raise ValidationError(f"{name} must be an integer between 0 and 100")
        if review_threshold >= block_threshold:
            raise ValidationError("review_threshold must be below block_threshold")
        self.store = store or JsonStore()
        self.review = review_threshold
        self.block = block_threshold

    # lists --------------------------------------------------------------
    def _list(self, name):
        return {k: set(v) for k, v in self.store.data[name].items()}

    @staticmethod
    def _validate_list_args(name, field, value):
        if name not in ("blocklist", "allowlist"):
            raise ValidationError("list must be blocklist or allowlist")
        if field not in LIST_FIELDS:
            raise ValidationError(f"field must be one of {LIST_FIELDS}")
        return _require_str(value, "value")

    def add_to_list(self, name, field, value):
        value = self._validate_list_args(name, field, value)
        with self.store.lock:
            values = self.store.data[name].setdefault(field, [])
            if value not in values:
                values.append(value)
            self.store.save()
        return {"list": name, "field": field, "value": value}

    def remove_from_list(self, name, field, value):
        value = self._validate_list_args(name, field, value)
        with self.store.lock:
            values = self.store.data[name].get(field, [])
            removed = value in values
            if removed:
                values.remove(value)
            self.store.save()
        return {"list": name, "field": field, "value": value, "removed": removed}

    def lists(self):
        with self.store.lock:
            return copy.deepcopy({"blocklist": self.store.data["blocklist"],
                                  "allowlist": self.store.data["allowlist"]})

    def _allowlisted(self, txn):
        allowlist = self._list("allowlist")
        return any(txn.get(f) and txn[f] in allowlist.get(f, set())
                   for f in LIST_FIELDS)

    # ingestion + scoring --------------------------------------------------
    def validate_txn(self, d):
        """Validate one transaction payload; returns the numeric amount."""
        if not isinstance(d, dict):
            raise ValidationError("transaction must be a JSON object")
        _require_str(d.get("account_id"), "account_id")
        if d.get("amount") in (None, "") or isinstance(d.get("amount"), bool):
            raise ValidationError("amount must be a number")
        try:
            amount = float(d["amount"])
        except (TypeError, ValueError):
            raise ValidationError("amount must be a number") from None
        if not math.isfinite(amount) or amount <= 0:
            raise ValidationError("amount must be a positive finite number")
        for field in _STRING_FIELDS:
            if d.get(field) is not None and not isinstance(d[field], str):
                raise ValidationError(f"{field} must be a string")
        for field, lo, hi in (("lat", -90, 90), ("lon", -180, 180)):
            if d.get(field) is not None:
                if isinstance(d[field], bool):
                    raise ValidationError(f"{field} must be a number")
                try:
                    value = float(d[field])
                except (TypeError, ValueError):
                    raise ValidationError(f"{field} must be a number") from None
                if not math.isfinite(value) or not lo <= value <= hi:
                    raise ValidationError(f"{field} out of range")
        if (d.get("lat") is None) != (d.get("lon") is None):
            raise ValidationError("lat and lon must be supplied together")
        if d.get("ts"):
            try:
                parse_ts(d["ts"])
            except (ValueError, TypeError):
                raise ValidationError("ts must be ISO-8601") from None
        return amount

    def assess(self, d, record=True):
        """Score a transaction: allow|review|block with full explanations.

        When ``record`` is true the transaction, assessment and any alert
        case persist. History is read and the result recorded under one
        lock, so concurrent assessments cannot bypass velocity rules.
        """
        amount = self.validate_txn(d)
        with self.store.lock:
            txn = Transaction(
                account_id=d["account_id"].strip(), amount=amount,
                currency=(d.get("currency") or "INR").strip().upper(),
                merchant=(d.get("merchant") or "unknown").strip(),
                merchant_category=(d.get("merchant_category") or "retail").strip().lower(),
                channel=(d.get("channel") or "card").strip().lower(),
                device_id=(d.get("device_id") or "").strip(),
                ip=(d.get("ip") or "").strip(),
                country=(d.get("country") or "IN").strip().upper(),
                lat=float(d["lat"]) if d.get("lat") is not None else None,
                lon=float(d["lon"]) if d.get("lon") is not None else None,
                ts=d.get("ts") or now_iso(),
            ).to_dict()
            history = [t for t in self.store.data["transactions"]
                       if t["account_id"] == txn["account_id"]]
            blocklist, allowlist = self._list("blocklist"), self._list("allowlist")
            hits = []
            for rule in RULES:
                hit = rule(txn, history, blocklist, allowlist)
                if hit:
                    hits.append(hit)
            shared = rule_device_velocity(
                txn, history, blocklist, allowlist,
                all_txns=self.store.data["transactions"])
            if shared:
                hits.append(shared)
            anomaly = anomaly_score(txn, history)
            if anomaly["points"]:
                hits.append({"rule": "amount_anomaly", "points": anomaly["points"],
                             "detail": anomaly["detail"]})
            score = min(100, sum(h["points"] for h in hits))
            blocked_by_list = any(h["rule"] == "blocklist" for h in hits)
            if self._allowlisted(txn) and not blocked_by_list:
                score = min(score, 10)
                hits.append({"rule": "allowlist", "points": 0,
                             "detail": "allowlisted entity: score capped at 10"})
            decision = ("block" if score >= self.block
                        else "review" if score >= self.review else "allow")
            result = {"transaction": txn, "risk_score": score,
                      "decision": decision,
                      "reasons": sorted(hits, key=lambda h: -h["points"]),
                      "anomaly": anomaly,
                      "thresholds": {"review": self.review, "block": self.block},
                      "assessed_at": now_iso()}
            if record:
                self.store.data["transactions"].append(copy.deepcopy(txn))
                self.store.data["assessments"].append({
                    **{k: copy.deepcopy(result[k]) for k in
                       ("risk_score", "decision", "reasons", "assessed_at")},
                    "transaction_id": txn["id"],
                    "account_id": txn["account_id"], "amount": amount})
                if decision in ("review", "block"):
                    case = AlertCase(transaction_id=txn["id"],
                                     account_id=txn["account_id"],
                                     risk_score=score, decision=decision,
                                     reasons=copy.deepcopy(result["reasons"]))
                    self.store.data["cases"][case.id] = case.to_dict()
                    result["case_id"] = case.id
                self.store.save()
            log.info("txn %s account=%s amount=%s score=%s decision=%s",
                     txn["id"], txn["account_id"], amount, score, decision)
            return result

    def assess_batch(self, items):
        if not isinstance(items, list):
            raise ValidationError("expected a JSON array of transactions")
        if len(items) > MAX_BATCH:
            raise ValidationError(f"batch too large (max {MAX_BATCH})")
        for item in items:  # validate all first: no partial batch on error
            self.validate_txn(item)
        return [self.assess(item) for item in items]

    def recent_transactions(self, limit=200):
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise ValidationError("limit must be a non-negative integer")
        with self.store.lock:
            rows = self.store.data["transactions"][-limit:] if limit else []
            return copy.deepcopy(rows)

    # cases ----------------------------------------------------------------
    def list_cases(self, status=None):
        if status is not None and status not in CASE_TRANSITIONS:
            raise ValidationError(
                f"status must be one of {sorted(CASE_TRANSITIONS)}")
        with self.store.lock:
            cases = list(self.store.data["cases"].values())
            if status:
                cases = [c for c in cases if c["status"] == status]
            return copy.deepcopy(sorted(cases, key=lambda c: -c["risk_score"]))

    def get_case(self, case_id):
        with self.store.lock:
            case = self.store.data["cases"].get(case_id)
            if not case:
                raise NotFoundError(f"case not found: {case_id}")
            return copy.deepcopy(case)

    def update_case(self, case_id, d):
        if not isinstance(d, dict):
            raise ValidationError("case update must be a JSON object")
        for field in ("assignee", "note", "by"):
            if d.get(field) is not None and not isinstance(d[field], str):
                raise ValidationError(f"{field} must be a string")
        if d.get("status") is not None and not isinstance(d["status"], str):
            raise ValidationError("status must be a string")
        with self.store.lock:
            case = self.store.data["cases"].get(case_id)
            if not case:
                raise NotFoundError(f"case not found: {case_id}")
            if d.get("status") and d["status"] != case["status"]:
                if d["status"] not in CASE_TRANSITIONS.get(case["status"], set()):
                    raise ConflictError(
                        f"invalid case transition {case['status']} -> {d['status']}")
                case["status"] = d["status"]
            if d.get("assignee") is not None:
                case["assignee"] = d["assignee"].strip()
            if d.get("note"):
                case["notes"].append({"ts": now_iso(), "note": d["note"],
                                      "by": d.get("by") or "analyst"})
            case["updated_at"] = now_iso()
            self.store.save()
            return copy.deepcopy(case)

    # analytics --------------------------------------------------------------
    def analytics(self):
        with self.store.lock:
            assessments = self.store.data["assessments"]
            txns = self.store.data["transactions"]
            decisions = Counter(x["decision"] for x in assessments)
            rule_hits = Counter(r["rule"] for x in assessments
                                for r in x["reasons"] if r["points"] > 0)
            by_account = Counter(t["account_id"] for t in txns)
            flagged = [x for x in assessments if x["decision"] != "allow"]
            total = len(assessments)
            return {
                "transactions": len(txns),
                "decisions": dict(decisions),
                "flag_rate": round(len(flagged) / total, 4) if total else 0,
                "block_rate": round(decisions.get("block", 0) / total, 4) if total else 0,
                "avg_risk_score": (round(sum(x["risk_score"] for x in assessments) / total, 2)
                                   if total else 0),
                "total_amount": round(sum(t["amount"] for t in txns), 2),
                "flagged_amount": round(sum(x["amount"] for x in flagged), 2),
                "top_rules": rule_hits.most_common(10),
                "top_accounts": by_account.most_common(10),
                "cases_by_status": dict(Counter(
                    c["status"] for c in self.store.data["cases"].values())),
            }

    def account_view(self, account_id):
        account_id = _require_str(account_id, "account_id")
        with self.store.lock:
            history = [t for t in self.store.data["transactions"]
                       if t["account_id"] == account_id]
            return {"account_id": account_id,
                    "profile": account_profile(history),
                    "cases": copy.deepcopy(
                        [c for c in self.store.data["cases"].values()
                         if c["account_id"] == account_id])}
