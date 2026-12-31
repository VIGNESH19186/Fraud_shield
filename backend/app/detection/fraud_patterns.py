from .common import customer_history, module_result


def analyze(transaction, history):
    probability = 6
    signals = []
    amount = max(0, float(transaction.get("amount", 0) or 0))
    if transaction.get("international") and transaction.get("device_new"):
        probability += 34; signals.append("Cross-border activity from a new device")
    if transaction.get("device_new") and amount >= 1000:
        probability += 26; signals.append("New device combined with elevated transaction amount")
    if transaction.get("international") and amount >= 2000:
        probability += 25; signals.append("High-value cross-border activity")
    prior = customer_history(transaction, history)
    merchant = str(transaction.get("merchant", "")).strip().lower()
    if merchant and sum(str(row.get("merchant", "")).strip().lower() == merchant for row in prior) >= 3:
        probability += 12; signals.append("Repeated activity at this merchant for the account")
    return module_result("fraud_patterns", "Fraud pattern matching", probability, 72, signals)
