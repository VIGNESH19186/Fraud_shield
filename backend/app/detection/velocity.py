from datetime import datetime, timedelta, timezone
from .common import customer_history, module_result


def _recent(row, minutes=60):
    try:
        value = datetime.fromisoformat(str(row.get("created_at", "")).replace("Z", "+00:00"))
        if value.tzinfo is None: value = value.replace(tzinfo=timezone.utc)
        return value >= datetime.now(timezone.utc) - timedelta(minutes=minutes)
    except (ValueError, TypeError):
        return False


def analyze(transaction, history):
    prior = customer_history(transaction, history)
    recent = sum(_recent(row) for row in prior)
    supplied = max(0, int(transaction.get("velocity_count", 0) or 0))
    count = max(recent, supplied)
    probability = 4
    signals = []
    if count >= 10: probability += 70; signals.append(f"Very high account velocity: {count} transactions in the recent window")
    elif count >= 5: probability += 50; signals.append(f"High account velocity: {count} transactions in the recent window")
    elif count >= 3: probability += 24; signals.append(f"Elevated account velocity: {count} transactions in the recent window")
    if transaction.get("velocity_count") is not None and supplied > recent:
        signals.append("Velocity includes the count supplied with this assessment")
    return module_result("velocity", "Velocity analysis", probability, 82 if prior or supplied else 62, signals)
