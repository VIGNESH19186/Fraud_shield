from .common import customer_history, module_result


def analyze(transaction, history):
    prior = customer_history(transaction, history)
    probability = 8
    signals = []
    amount = max(0, float(transaction.get("amount", 0) or 0))
    declared_average = transaction.get("account_avg_amount")
    baseline = float(declared_average) if declared_average not in (None, "") else (
        sum(float(row.get("amount", 0) or 0) for row in prior) / len(prior) if prior else None
    )
    if baseline and amount > max(500, baseline * 3):
        probability += 48; signals.append("Amount is more than three times the account baseline")
    elif baseline and amount > max(250, baseline * 1.8):
        probability += 23; signals.append("Amount is above the account's usual range")
    age = transaction.get("account_age_days")
    if age not in (None, ""):
        age = int(age)
        if age < 7: probability += 22; signals.append("Account is less than one week old")
        elif age < 30: probability += 10; signals.append("Account is less than one month old")
    if prior and transaction.get("account_country"):
        countries = {str(row.get("account_country", "")).upper() for row in prior if row.get("account_country")}
        country = str(transaction["account_country"]).upper()
        if countries and country not in countries:
            probability += 18; signals.append("Account country differs from prior activity")
    if not prior and baseline is None and age in (None, ""):
        signals.append("No account history supplied; account baseline is limited")
    return module_result("account_behavior", "Account behavior", probability, 66 if not prior else 84, signals)
