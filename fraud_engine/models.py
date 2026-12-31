from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import uuid
def now_iso(): return datetime.now(timezone.utc).isoformat()
def new_id(p): return f"{p}_{uuid.uuid4().hex[:12]}"
@dataclass
class Transaction:
    account_id:str; amount:float; currency:str="INR"; merchant:str="unknown"; merchant_category:str="retail"
    channel:str="card"; device_id:str=""; ip:str=""; country:str="IN"; lat:float|None=None; lon:float|None=None
    id:str=field(default_factory=lambda:new_id("txn")); ts:str=field(default_factory=now_iso)
    def to_dict(self): return asdict(self)
@dataclass
class AlertCase:
    transaction_id:str; account_id:str; risk_score:int; decision:str; reasons:list
    id:str=field(default_factory=lambda:new_id("case")); status:str="open"; assignee:str=""
    notes:list=field(default_factory=list); created_at:str=field(default_factory=now_iso); updated_at:str=field(default_factory=now_iso)
    def to_dict(self): return asdict(self)
