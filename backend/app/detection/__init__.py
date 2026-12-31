"""Explainable transaction and account risk ensemble."""
from .account_behavior import analyze as account_behavior
from .fraud_patterns import analyze as fraud_patterns
from .transaction_anomaly import analyze as transaction_anomaly
from .velocity import analyze as velocity

MODULES = (transaction_anomaly, account_behavior, velocity, fraud_patterns)
WEIGHTS = {"transaction_anomaly": 0.30, "account_behavior": 0.30, "velocity": 0.20, "fraud_patterns": 0.20}


def analyze_transaction(transaction, history):
    results = [module(transaction, history) for module in MODULES]
    probability = round(sum(result["probability"] * WEIGHTS[result["id"]] for result in results))
    # Independent agreement between modules slightly raises confidence in a shared signal.
    positive = sum(result["probability"] >= 60 for result in results)
    probability = min(99, probability + max(0, positive - 1) * 2)
    probability = max(1, min(99, probability))
    confidence = round(sum(result["confidence"] * WEIGHTS[result["id"]] for result in results))
    return {
        "fraud_probability": probability,
        "confidence": confidence,
        "modules": results,
        "reasons": [signal for result in results for signal in result["signals"]],
        "method": "four-module explainable ensemble",
        "calibration": "heuristic estimate; requires labeled outcomes for statistical calibration",
    }
