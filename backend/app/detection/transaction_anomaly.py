from .common import module_result


def analyze(transaction, history):
    amount = max(0, float(transaction.get("amount", 0) or 0))
    probability = 5
    signals = []
    if amount >= 10000: probability += 56; signals.append("Very high transaction amount")
    elif amount >= 5000: probability += 42; signals.append("High transaction amount")
    elif amount >= 2000: probability += 24; signals.append("Amount is above the elevated-value threshold")
    elif amount >= 1000: probability += 10
    if transaction.get("international"):
        probability += 18; signals.append("Cross-border transaction")
    channel = str(transaction.get("channel", "")).lower()
    if channel in ("online", "card-not-present", "mobile"):
        probability += 8
    if transaction.get("device_new"):
        probability += 18; signals.append("Device is new for this transaction")
    return module_result("transaction_anomaly", "Transaction anomaly", probability, 78, signals)
