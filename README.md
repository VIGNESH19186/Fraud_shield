# FraudShield

FraudShield is a transaction risk operations workspace built with React, Flask, MongoDB, and a FastAPI fraud engine. It includes an analyst console, four-module transaction scoring, complaint intake with evidence uploads, alert triage, investigation records, and CSV exports.

## Run with Docker

Copy `.env.example` to `.env`, set a private `SECRET_KEY`, then run:

```sh
docker compose up --build
```

- Web app: http://localhost:5173
- Flask API: http://localhost:5000/api/health
- Fraud engine: http://localhost:8000/docs

The API loads settings from the project `.env` when running locally. Local runs connect to MongoDB at `127.0.0.1:27017`; `docker compose` overrides this with the internal MongoDB service address. If MongoDB is unavailable, the API falls back to a durable SQLite store. The health response reports which store is active. Start MongoDB with `docker compose up -d mongo` before running Flask locally.

## Local development

Backend (Python 3.12+):

```sh
python -m pip install -r backend/requirements.txt
MONGO_URI=mongodb://localhost:27017/fraudshield SECRET_KEY='use-a-long-random-secret' PORT=5001 python backend/run.py
```

Frontend (Node 20+):

```sh
cd frontend
npm install
npm run dev
```

The local Vite proxy targets `http://127.0.0.1:5001`; Docker Compose targets the backend service on port 5000. Set `BACKEND_URL` to override the Vite target.

## API overview

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | API and storage status |
| `POST` | `/api/auth/register` | Create an analyst account |
| `POST` | `/api/auth/login` | Sign in and receive a signed bearer token |
| `GET` | `/api/auth/me` | Read the signed-in account |
| `GET` | `/api/dashboard` | Dashboard counts and recent activity |
| `GET`, `POST` | `/api/transactions` | Search transactions or score and save one |
| `GET` | `/api/transactions/<transaction_id>` | Read a transaction and its risk explanation |
| `POST` | `/api/score` | Score a transaction without saving it |
| `GET`, `PATCH` | `/api/alerts` | List alerts and update their review status |
| `GET`, `POST` | `/api/investigations` | List and create investigation cases (signed-in staff session required) |
| `PATCH` | `/api/investigations/<case_id>` | Update investigation status and its linked complaint status |
| `POST` | `/api/complaints` | Register a complaint with multipart evidence |
| `GET` | `/api/complaints/track?reference=...&email=...` | Let a reporter check their complaint status and history |
| `GET` | `/api/complaints` | Staff complaint queue (signed-in account required) |
| `PATCH` | `/api/complaints/<complaint_id>` | Staff status update (signed-in account required) |
| `GET` | `/api/complaints/<complaint_id>/evidence` | Download proof using reporter email or signed-in staff session |
| `GET` | `/api/patterns` | Summarize current detection pattern matches |
| `GET` | `/api/reports/transactions.csv` | Download transaction records as CSV |
| `GET` | `/api/reports/complaints.csv` | Download complaint reports as CSV |
| `GET` | `/api/reports/investigations.csv` | Download investigation cases as CSV |
| `GET` | `/api/profile`, `/api/settings` | Account profile and scoring thresholds |

Risk bands follow the project specification: Low 0–29, Medium 30–59, High 60–79, and Critical 80–100. `/api/score` combines four explainable detection modules: transaction anomalies, account behavior, transaction velocity, and fraud pattern matching. Each returns a probability estimate, confidence score, and signals; the weighted ensemble is returned as `fraud_probability`. These scores are heuristic estimates and need labeled outcomes to become statistically calibrated probabilities.

Complaint submissions require a positive transaction amount and automatically create a linked investigation case. Complaint and investigation status changes are synchronized. Reporters can check a case with its complaint reference and submission email; signed-in staff can review the queue and update status. The Reports page downloads transaction, complaint, and investigation CSV files from the connected database store without requiring a staff session.

## Deployment notes

Set `SECRET_KEY` to a high-entropy secret before exposing the service. Authentication passwords are hashed and bearer tokens expire after 12 hours. MongoDB should be private to the application network, and production deployments should terminate TLS at a trusted ingress. The current FastAPI service remains an optional health-checked integration point; transaction scoring is served directly by Flask so the workspace works end to end without a network call between services.
