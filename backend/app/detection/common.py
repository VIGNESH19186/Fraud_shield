def module_result(module_id, name, probability, confidence, signals):
    return {
        "id": module_id,
        "name": name,
        "probability": max(1, min(99, round(probability))),
        "confidence": max(1, min(99, round(confidence))),
        "signals": signals or ["No notable risk signal from this module"],
    }


def customer_history(transaction, history):
    customer = str(transaction.get("customer_id", "")).strip().lower()
    return [row for row in history if customer and str(row.get("customer_id", "")).strip().lower() == customer]
