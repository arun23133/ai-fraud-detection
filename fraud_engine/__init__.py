"""AI fraud detection engine (stdlib only): rules + statistical anomaly scoring."""
from .service import FraudService
from .anomaly import anomaly_score, account_profile
from .rules import haversine_km
__version__="1.0.0"
__all__=["FraudService","anomaly_score","account_profile","haversine_km","__version__"]
