from fastapi import FastAPI

app = FastAPI(title="FraudShield fraud engine")


@app.get("/health")
def health():
    return {"status": "ok"}
