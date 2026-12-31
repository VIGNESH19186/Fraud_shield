"""FraudShield API application factory and lightweight persistence layer."""
from __future__ import annotations

import csv
import html
import io
import json
import math
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import datetime, timezone
from functools import wraps

from flask import Flask, Response, g, jsonify, request, send_file
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from werkzeug.security import check_password_hash, generate_password_hash
from werkzeug.utils import secure_filename
from .detection import analyze_transaction


def now_iso():
    return datetime.now(timezone.utc).isoformat()


def load_project_env(path):
    """Load simple KEY=VALUE settings without replacing shell-provided values."""
    try:
        with open(path, encoding="utf-8-sig") as env_file:
            for line in env_file:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key, value = key.strip(), value.strip()
                if value[:1] in ("'", '"') and value[-1:] == value[:1]:
                    value = value[1:-1]
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass


class Store:
    """Prefer MongoDB; use a durable local SQLite store when MongoDB is unavailable."""
    def __init__(self, uri):
        self.db = None
        self.sql = None
        self.lock = threading.RLock()
        self.key_fields = {"users": "id", "transactions": "transaction_id", "alerts": "id", "investigations": "id", "complaints": "id", "audit_logs": "id"}
        self.memory = {name: [] for name in ("users", "transactions", "alerts", "investigations", "complaints", "audit_logs")}
        if uri:
            try:
                from pymongo import MongoClient
                client = MongoClient(uri, serverSelectionTimeoutMS=1200)
                client.admin.command("ping")
                default_db = client.get_default_database()
                self.db = default_db if default_db is not None else client["fraudshield"]
                self.db.users.create_index("email", unique=True)
                self.db.transactions.create_index("transaction_id", unique=True)
            except Exception:
                self.db = None
        if self.db is None:
            root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
            path = os.getenv("SQLITE_PATH", os.path.join(root, "database", "local_store", "fraudshield.sqlite3"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            self.sql = sqlite3.connect(path, timeout=20, check_same_thread=False)
            with self.lock:
                self.sql.execute("CREATE TABLE IF NOT EXISTS documents (collection TEXT NOT NULL, item_key TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY (collection, item_key))")
                self.sql.commit()

    @property
    def persistent(self):
        return self.db is not None or self.sql is not None

    @property
    def storage(self):
        return "mongodb" if self.db is not None else "sqlite" if self.sql is not None else "local-memory"

    def all(self, name):
        if self.db is not None: return list(self.db[name].find({}, {"_id": 0}))
        if self.sql is not None:
            with self.lock:
                rows = self.sql.execute("SELECT payload FROM documents WHERE collection = ?", (name,)).fetchall()
            return [json.loads(row[0]) for row in rows]
        return list(self.memory[name])

    def insert(self, name, item):
        if self.db is not None:
            try:
                self.db[name].insert_one(item)
            except Exception as exc:
                # MongoDB enforces the unique email index created in __init__.
                if name == "users" and "duplicate key" in str(exc).lower():
                    raise ValueError("An account with this email already exists") from exc
                raise
        elif self.sql is not None:
            key = str(item.get(self.key_fields[name], ""))
            with self.lock:
                try:
                    if name == "users":
                        # BEGIN IMMEDIATE serializes this email check with inserts from
                        # other SQLite connections, including other gunicorn workers.
                        self.sql.execute("BEGIN IMMEDIATE")
                        existing = self.sql.execute(
                            "SELECT 1 FROM documents WHERE collection = 'users' AND json_extract(payload, '$.email') = ? LIMIT 1",
                            (item.get("email"),),
                        ).fetchone()
                        if existing:
                            raise ValueError("An account with this email already exists")
                    self.sql.execute("INSERT INTO documents (collection, item_key, payload) VALUES (?, ?, ?)", (name, key, json.dumps(item)))
                    self.sql.commit()
                except Exception:
                    self.sql.rollback()
                    raise
        else:
            with self.lock:
                if name == "users" and any(row.get("email") == item.get("email") for row in self.memory[name]):
                    raise ValueError("An account with this email already exists")
                self.memory[name].append(item)
        return item

    def replace(self, name, key, value, item):
        if self.db is not None:
            self.db[name].replace_one({key: value}, item, upsert=True)
        elif self.sql is not None:
            item_key = str(item.get(self.key_fields[name], value))
            with self.lock:
                self.sql.execute("INSERT INTO documents (collection, item_key, payload) VALUES (?, ?, ?) ON CONFLICT(collection, item_key) DO UPDATE SET payload = excluded.payload", (name, item_key, json.dumps(item)))
                self.sql.commit()
        else:
            rows = self.memory[name]
            for index, row in enumerate(rows):
                if row.get(key) == value:
                    rows[index] = item
                    return item
            rows.append(item)
        return item


def risk_level(score):
    return "Critical" if score >= 80 else "High" if score >= 60 else "Medium" if score >= 30 else "Low"


def clean_signal_input(data):
    clean = dict(data)
    try:
        clean["amount"] = float(clean.get("amount", 0) or 0)
        clean["velocity_count"] = int(clean.get("velocity_count", 0) or 0)
        age = clean.get("account_age_days")
        average = clean.get("account_avg_amount")
        clean["account_age_days"] = None if age in (None, "") else int(age)
        clean["account_avg_amount"] = None if average in (None, "") else float(average)
    except (ValueError, TypeError, OverflowError):
        raise ValueError("Amount, velocity, and account history fields must be valid numbers")
    if not math.isfinite(clean["amount"]) or clean["amount"] < 0:
        raise ValueError("amount must be a finite, non-negative number")
    if clean["velocity_count"] < 0:
        raise ValueError("velocity_count cannot be negative")
    if clean["account_age_days"] is not None and not 0 <= clean["account_age_days"] <= 36500:
        raise ValueError("account_age_days must be between 0 and 36500")
    if clean["account_avg_amount"] is not None and (not math.isfinite(clean["account_avg_amount"]) or clean["account_avg_amount"] < 0):
        raise ValueError("account_avg_amount must be a finite, non-negative number")
    for field in ("international", "device_new"):
        value = clean.get(field, False)
        if isinstance(value, bool):
            clean[field] = value
        elif isinstance(value, int) and value in (0, 1):
            clean[field] = bool(value)
        elif isinstance(value, str) and value.strip().lower() in ("true", "false"):
            clean[field] = value.strip().lower() == "true"
        else:
            raise ValueError(f"{field} must be a boolean")
    return clean


def request_object():
    """Return a JSON object, or None when the request body is not an object."""
    data = request.get_json(silent=True)
    return data if isinstance(data, dict) else None


def score_transaction(tx, history):
    analysis = analyze_transaction(tx, history)
    score = analysis["fraud_probability"]
    return score, risk_level(score), analysis["reasons"]


def create_app(test_config=None):
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    load_project_env(os.path.join(project_root, ".env"))
    app = Flask(__name__)
    app.config.update(SECRET_KEY=os.getenv("SECRET_KEY", "local-development-secret-change-me"), TOKEN_MAX_AGE=43200, MAX_CONTENT_LENGTH=12 * 1024 * 1024)
    if test_config: app.config.update(test_config)
    store = Store(os.getenv("MONGO_URI", ""))
    evidence_dir = os.getenv("EVIDENCE_DIR", os.path.join(project_root, "exports", "evidence"))
    os.makedirs(evidence_dir, exist_ok=True)
    allowed_evidence = {"pdf", "png", "jpg", "jpeg", "webp", "txt", "docx"}
    allowed_origins = {origin.strip() for origin in os.getenv("CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if origin.strip()}
    app.extensions["fraudshield_store"] = store
    serializer = URLSafeTimedSerializer(app.config["SECRET_KEY"], salt="fraudshield-auth")

    @app.after_request
    def cors(response):
        origin = request.headers.get("Origin")
        if origin in allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
        response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PATCH, OPTIONS"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        return response

    @app.before_request
    def preflight():
        if request.method == "OPTIONS": return ("", 204)

    def token_user():
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "): return None
        try: return serializer.loads(header[7:], max_age=app.config["TOKEN_MAX_AGE"])
        except (BadSignature, SignatureExpired): return None

    def auth_required(fn):
        @wraps(fn)
        def wrapped(*args, **kwargs):
            g.user = token_user()
            if not g.user: return jsonify(error="Authentication required"), 401
            return fn(*args, **kwargs)
        return wrapped

    def record_audit(action, details):
        store.insert("audit_logs", {"id": secrets.token_hex(8), "action": action, "details": details, "created_at": now_iso()})

    @app.get("/api/health")
    def health():
        return jsonify(status="ok", service="FraudShield API", storage=store.storage, timestamp=now_iso())

    @app.post("/api/auth/register")
    def register():
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        email = str(data.get("email", "")).strip().lower()
        password = str(data.get("password", ""))
        name = str(data.get("name", "")).strip()
        if not email or "@" not in email or len(email) > 254: return jsonify(error="Enter a valid email address"), 400
        if len(password) < 10: return jsonify(error="Password must contain at least 10 characters"), 400
        user = {"id": secrets.token_hex(12), "email": email, "name": name or email.split("@")[0], "password_hash": generate_password_hash(password), "role": "analyst", "created_at": now_iso()}
        try:
            store.insert("users", user)
        except ValueError:
            return jsonify(error="An account with this email already exists"), 409
        record_audit("user.registered", email)
        return jsonify(token=serializer.dumps(user["id"]), user={k: user[k] for k in ("id", "email", "name", "role")}), 201

    @app.post("/api/auth/login")
    def login():
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        email = str(data.get("email", "")).strip().lower()
        user = next((u for u in store.all("users") if u.get("email") == email), None)
        if not user or not check_password_hash(user.get("password_hash", ""), str(data.get("password", ""))):
            return jsonify(error="Email or password is incorrect"), 401
        record_audit("user.login", email)
        return jsonify(token=serializer.dumps(user["id"]), user={k: user[k] for k in ("id", "email", "name", "role")})

    @app.get("/api/auth/me")
    @auth_required
    def me():
        user = next((u for u in store.all("users") if u.get("id") == g.user), None)
        return (jsonify({k: user[k] for k in ("id", "email", "name", "role")}) if user else (jsonify(error="User not found"), 404))

    @app.get("/api/transactions")
    def transactions():
        rows = store.all("transactions")
        query = request.args.get("q", "").lower()
        risk = request.args.get("risk", "").lower()
        if query: rows = [x for x in rows if query in " ".join(str(x.get(k, "")) for k in ("transaction_id", "customer_id", "merchant", "description")).lower()]
        if risk: rows = [x for x in rows if x.get("risk_level", "").lower() == risk]
        rows.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        try: limit = min(250, max(1, int(request.args.get("limit", 100))))
        except ValueError: return jsonify(error="limit must be an integer"), 400
        return jsonify(items=rows[:limit], total=len(rows))

    @app.post("/api/transactions")
    def create_transaction():
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        try: data = clean_signal_input(data); amount = data["amount"]
        except ValueError as exc: return jsonify(error=str(exc)), 400
        if amount <= 0 or amount > 100000000: return jsonify(error="amount must be between 0 and 100,000,000"), 400
        customer = str(data.get("customer_id", "")).strip()
        if not customer: return jsonify(error="customer_id is required"), 400
        existing = store.all("transactions")
        tx = {"transaction_id": str(data.get("transaction_id") or "TX-" + secrets.token_hex(5).upper()), "customer_id": customer, "merchant": str(data.get("merchant", "Unknown merchant"))[:120], "amount": round(amount, 2), "currency": str(data.get("currency", "USD"))[:3].upper(), "channel": str(data.get("channel", "online"))[:32], "international": data["international"], "device_new": data["device_new"], "velocity_count": data["velocity_count"], "account_age_days": data.get("account_age_days"), "account_avg_amount": data.get("account_avg_amount"), "account_country": str(data.get("account_country", ""))[:2].upper(), "description": str(data.get("description", ""))[:500], "created_at": now_iso()}
        if any(x.get("transaction_id") == tx["transaction_id"] for x in existing): return jsonify(error="transaction_id already exists"), 409
        analysis = analyze_transaction(tx, existing)
        score, level, reasons = analysis["fraud_probability"], risk_level(analysis["fraud_probability"]), analysis["reasons"]
        tx.update(risk_score=score, fraud_probability=score, risk_level=level, risk_reasons=reasons, risk_analysis=analysis, status="flagged" if score >= 60 else "approved")
        store.insert("transactions", tx)
        if score >= 60:
            store.insert("alerts", {"id": secrets.token_hex(8), "transaction_id": tx["transaction_id"], "customer_id": customer, "merchant": tx["merchant"], "amount": amount, "risk_score": score, "risk_level": level, "reasons": reasons, "status": "open", "created_at": tx["created_at"]})
        record_audit("transaction.scored", tx["transaction_id"])
        return jsonify(tx), 201

    @app.get("/api/transactions/<transaction_id>")
    def transaction_detail(transaction_id):
        tx = next((x for x in store.all("transactions") if x.get("transaction_id") == transaction_id), None)
        return (jsonify(tx) if tx else (jsonify(error="Transaction not found"), 404))

    @app.post("/api/score")
    def score_endpoint():
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        try: data = clean_signal_input(data)
        except ValueError as exc: return jsonify(error=str(exc)), 400
        analysis = analyze_transaction(data, store.all("transactions"))
        score = analysis["fraud_probability"]
        return jsonify({**analysis, "risk_score": score, "risk_level": risk_level(score)})

    @app.get("/api/alerts")
    def alerts():
        rows = store.all("alerts")
        status = request.args.get("status", "").lower()
        if status: rows = [x for x in rows if x.get("status", "").lower() == status]
        rows.sort(key=lambda x: x.get("created_at", ""), reverse=True)
        return jsonify(items=rows, total=len(rows))

    @app.patch("/api/alerts/<alert_id>")
    def update_alert(alert_id):
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        status = data.get("status")
        if status not in ("open", "reviewing", "resolved", "dismissed"): return jsonify(error="Invalid alert status"), 400
        rows = store.all("alerts")
        alert = next((x for x in rows if x.get("id") == alert_id), None)
        if not alert: return jsonify(error="Alert not found"), 404
        alert.update(status=status, updated_at=now_iso())
        store.replace("alerts", "id", alert_id, alert)
        record_audit("alert.updated", alert_id + ":" + status)
        return jsonify(alert)

    @app.get("/api/investigations")
    @auth_required
    def investigations(): return jsonify(items=store.all("investigations"))

    @app.post("/api/investigations")
    @auth_required
    def create_investigation():
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        title, transaction_id = str(data.get("title", "")).strip(), str(data.get("transaction_id", "")).strip()
        if not title: return jsonify(error="title is required"), 400
        case = {"id": "CASE-" + secrets.token_hex(4).upper(), "title": title[:160], "transaction_id": transaction_id, "owner": str(data.get("owner", "Unassigned"))[:100], "priority": data.get("priority", "medium") if data.get("priority") in ("low", "medium", "high", "critical") else "medium", "status": "open", "notes": str(data.get("notes", ""))[:3000], "created_at": now_iso()}
        store.insert("investigations", case)
        record_audit("investigation.created", case["id"])
        return jsonify(case), 201

    @app.patch("/api/investigations/<case_id>")
    @auth_required
    def update_investigation(case_id):
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        allowed = {"status": ("open", "in_review", "resolved"), "priority": ("low", "medium", "high", "critical")}
        for field, values in allowed.items():
            if field in data and data[field] not in values:
                return jsonify(error=f"Invalid investigation {field}"), 400
        rows = store.all("investigations")
        case = next((x for x in rows if x.get("id") == case_id), None)
        if not case: return jsonify(error="Investigation not found"), 404
        for field in ("status", "priority", "owner", "notes"):
            if field in data:
                case[field] = str(data[field])[:3000]
        case["updated_at"] = now_iso()
        store.replace("investigations", "id", case_id, case)
        linked_complaint_id = case.get("complaint_id")
        if linked_complaint_id and "status" in data:
            complaint = next((row for row in store.all("complaints") if row.get("id") == linked_complaint_id), None)
            if complaint:
                mapped_status = {"open": "submitted", "in_review": "under_review", "resolved": "resolved"}[case["status"]]
                complaint["status"] = mapped_status
                complaint.setdefault("status_history", []).append({"status": mapped_status, "at": now_iso(), "note": "Updated from the linked investigation"})
                complaint["updated_at"] = now_iso()
                store.replace("complaints", "id", linked_complaint_id, complaint)
        record_audit("investigation.updated", case_id)
        return jsonify(case)

    @app.get("/api/complaints")
    @auth_required
    def complaints():
        rows = store.all("complaints")
        rows.sort(key=lambda row: row.get("created_at", ""), reverse=True)
        return jsonify(items=rows, total=len(rows))

    @app.get("/api/complaints/track")
    def track_complaint():
        reference = request.args.get("reference", "").strip().upper()
        email = request.args.get("email", "").strip().lower()
        if not reference or not email:
            return jsonify(error="Complaint reference and reporter email are required"), 400
        complaint = next((row for row in store.all("complaints") if row.get("id", "").upper() == reference and row.get("reporter_email", "").lower() == email), None)
        if not complaint: return jsonify(error="No complaint matches that reference and email"), 404
        return jsonify({key: complaint.get(key) for key in ("id", "title", "category", "transaction_id", "status", "status_history", "created_at", "updated_at")})

    @app.post("/api/complaints")
    def create_complaint():
        data = request.form
        title = data.get("title", "").strip()
        description = data.get("description", "").strip()
        reporter_email = data.get("reporter_email", "").strip().lower()
        if len(title) < 4: return jsonify(error="Enter a complaint title with at least 4 characters"), 400
        if len(description) < 20: return jsonify(error="Describe what happened in at least 20 characters"), 400
        if not reporter_email or "@" not in reporter_email or len(reporter_email) > 254:
            return jsonify(error="Enter a valid email address for case updates"), 400
        try: amount = float(data.get("amount", ""))
        except (ValueError, TypeError): return jsonify(error="A valid transaction amount is required"), 400
        if not math.isfinite(amount) or amount <= 0 or amount > 100000000:
            return jsonify(error="Amount must be greater than 0 and at most 100,000,000"), 400
        evidence = request.files.get("evidence")
        evidence_info = None
        if evidence and evidence.filename:
            original = secure_filename(evidence.filename)
            extension = original.rsplit(".", 1)[-1].lower() if "." in original else ""
            if extension not in allowed_evidence:
                return jsonify(error="Evidence must be a PDF, image, text file, or DOCX document"), 415
            content = evidence.stream.read(10 * 1024 * 1024 + 1)
            if len(content) > 10 * 1024 * 1024:
                return jsonify(error="Evidence files must be 10 MB or smaller"), 413
            if not content:
                return jsonify(error="The selected evidence file is empty"), 400
            evidence_id = uuid.uuid4().hex
            stored_name = f"{evidence_id}.{extension}"
            with open(os.path.join(evidence_dir, stored_name), "wb") as output:
                output.write(content)
            evidence_info = {"id": evidence_id, "filename": original[:180], "size": len(content), "extension": extension}
        complaint_id = "CMP-" + secrets.token_hex(6).upper()
        investigation_id = "CASE-" + secrets.token_hex(4).upper()
        investigation = {
            "id": investigation_id,
            "complaint_id": complaint_id,
            "title": title[:160],
            "transaction_id": data.get("transaction_id", "").strip()[:100],
            "owner": "Unassigned",
            "priority": "high" if amount >= 5000 else "medium",
            "status": "open",
            "notes": description[:3000],
            "created_at": now_iso(),
        }
        complaint = {
            "id": complaint_id,
            "investigation_id": investigation_id,
            "title": title[:160],
            "description": description[:8000],
            "category": data.get("category", "other")[:40],
            "reporter_email": reporter_email,
            "customer_id": data.get("customer_id", "").strip()[:100],
            "transaction_id": data.get("transaction_id", "").strip()[:100],
            "amount": round(amount, 2),
            "evidence": evidence_info,
            "status": "submitted",
            "status_history": [{"status": "submitted", "at": now_iso(), "note": "Complaint received"}],
            "created_at": now_iso(),
        }
        store.insert("investigations", investigation)
        store.insert("complaints", complaint)
        record_audit("complaint.created", complaint["id"])
        return jsonify(complaint), 201

    @app.patch("/api/complaints/<complaint_id>")
    @auth_required
    def update_complaint(complaint_id):
        data = request_object()
        if data is None: return jsonify(error="Request body must be a JSON object"), 400
        status = data.get("status")
        allowed_statuses = ("submitted", "under_review", "evidence_requested", "resolved", "rejected")
        if status not in allowed_statuses: return jsonify(error="Invalid complaint status"), 400
        rows = store.all("complaints")
        complaint = next((row for row in rows if row.get("id") == complaint_id), None)
        if not complaint: return jsonify(error="Complaint not found"), 404
        note = str(data.get("note", "")).strip()[:500]
        complaint["status"] = status
        complaint.setdefault("status_history", []).append({"status": status, "at": now_iso(), "note": note})
        complaint["updated_at"] = now_iso()
        store.replace("complaints", "id", complaint_id, complaint)
        investigation = next((row for row in store.all("investigations") if row.get("complaint_id") == complaint_id), None)
        if investigation:
            investigation["status"] = "resolved" if status in ("resolved", "rejected") else "in_review" if status in ("under_review", "evidence_requested") else "open"
            investigation["updated_at"] = now_iso()
            store.replace("investigations", "id", investigation["id"], investigation)
        record_audit("complaint.status_updated", complaint_id + ":" + status)
        return jsonify(complaint)

    @app.get("/api/complaints/<complaint_id>/evidence")
    def complaint_evidence(complaint_id):
        complaint = next((row for row in store.all("complaints") if row.get("id") == complaint_id), None)
        evidence = complaint.get("evidence") if complaint else None
        if not evidence: return jsonify(error="Evidence not found"), 404
        authorized_user = token_user()
        reporter_email = request.args.get("email", "").strip().lower()
        if not authorized_user and (not reporter_email or reporter_email != complaint.get("reporter_email", "").lower()):
            return jsonify(error="Sign in as staff or provide the reporter email to download this evidence"), 401
        path = os.path.join(evidence_dir, evidence["id"] + "." + evidence["extension"])
        if not os.path.isfile(path): return jsonify(error="Evidence file is unavailable"), 404
        return send_file(path, as_attachment=True, download_name=evidence["filename"], conditional=True)

    @app.get("/api/patterns")
    def patterns():
        rows = store.all("transactions")
        high = [x for x in rows if x.get("risk_score", 0) >= 60]
        international = [x for x in rows if x.get("international")]
        velocity = [x for x in rows if x.get("velocity_count", 0) >= 5]
        return jsonify(items=[
            {"id": "amount-spike", "name": "High value activity", "description": "Transactions with elevated amounts", "count": sum(x.get("amount", 0) >= 2000 for x in rows), "severity": "high"},
            {"id": "cross-border", "name": "Cross-border activity", "description": "International transactions under review", "count": len(international), "severity": "medium"},
            {"id": "rapid-fire", "name": "Rapid transaction velocity", "description": "Customers with five or more recent attempts", "count": len(velocity), "severity": "critical"},
            {"id": "risk-cluster", "name": "Elevated risk cluster", "description": "Transactions with a risk score of 60 or above", "count": len(high), "severity": "high"},
        ])

    @app.get("/api/dashboard")
    def dashboard():
        txs, als, cases = store.all("transactions"), store.all("alerts"), store.all("investigations")
        return jsonify(metrics={"transactions":len(txs),"flagged":sum(x.get("risk_score",0)>=60 for x in txs),"open_alerts":sum(x.get("status")=="open" for x in als),"investigations":sum(x.get("status")=="open" for x in cases),"volume":round(sum(x.get("amount",0) for x in txs),2)},transactions=sorted(txs,key=lambda x:x.get("created_at",""),reverse=True)[:8],alerts=sorted(als,key=lambda x:x.get("created_at",""),reverse=True)[:5])

    @app.get("/api/reports")
    def reports_page():
        txs = store.all("transactions")
        flagged = sum(x.get("risk_score", 0) >= 60 for x in txs)
        volume = sum(x.get("amount", 0) or 0 for x in txs)
        rows = "".join(
            "<tr>" + "".join(f"<td>{html.escape(str(tx.get(key, '')))}</td>" for key in ("transaction_id", "customer_id", "merchant", "amount", "risk_score", "status", "created_at")) + "</tr>"
            for tx in sorted(txs, key=lambda item: item.get("created_at", ""), reverse=True)
        )
        if not rows:
            rows = '<tr><td class="empty" colspan="7">No transactions have been recorded yet.</td></tr>'
        page = f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>FraudShield | Reports</title>
<style>
*{{box-sizing:border-box}}body{{margin:0;background:#f4f7fb;color:#172235;font:15px/1.5 Inter,Segoe UI,Arial,sans-serif}}main{{max-width:1180px;margin:0 auto;padding:48px 28px}}a{{color:#fff;background:#1769e0;padding:12px 18px;border-radius:9px;text-decoration:none;font-weight:650}}.top{{display:flex;justify-content:space-between;align-items:center;gap:20px}}.downloads{{display:flex;flex-wrap:wrap;gap:10px}}.eyebrow{{color:#536b88;font-size:12px;font-weight:700;letter-spacing:.12em}}h1{{margin:8px 0;font-size:32px}}p{{color:#65758b;margin:0}}.stats{{display:grid;grid-template-columns:repeat(3,1fr);gap:16px;margin:30px 0}}.stat,.table-card{{background:white;border:1px solid #e1e8f0;border-radius:14px;padding:20px}}.stat span,.stat small{{display:block;color:#65758b}}.stat strong{{display:block;font-size:27px;margin:8px 0}}.table-card{{overflow:auto}}table{{width:100%;border-collapse:collapse;margin-top:14px;text-align:left}}th,td{{padding:12px 10px;border-bottom:1px solid #e8edf3;white-space:nowrap}}th{{color:#65758b;font-size:12px;text-transform:uppercase}}.empty{{text-align:center;color:#65758b;padding:22px}}@media(max-width:650px){{main{{padding:28px 16px}}.top{{align-items:flex-start;flex-direction:column}}.stats{{grid-template-columns:1fr}}}}
</style></head><body><main><div class="top"><div><div class="eyebrow">OPERATIONAL INSIGHTS</div><h1>Reports and exports</h1><p>Database records and downloadable CSV files.</p></div><div class="downloads"><a href="/api/reports/transactions.csv">Download transactions CSV</a><a href="/api/reports/complaints.csv">Download complaints CSV</a><a href="/api/reports/investigations.csv">Download investigations CSV</a></div></div>
<section class="stats"><article class="stat"><span>Transactions</span><strong>{len(txs):,}</strong><small>Recorded transactions</small></article><article class="stat"><span>Flagged</span><strong>{flagged:,}</strong><small>Risk score 60 or above</small></article><article class="stat"><span>Processed volume</span><strong>${volume:,.2f}</strong><small>All recorded activity</small></article></section>
<section class="table-card"><h2>Transaction activity</h2><p>Most recent transactions first.</p><table><thead><tr><th>Transaction ID</th><th>Customer</th><th>Merchant</th><th>Amount</th><th>Risk score</th><th>Status</th><th>Created</th></tr></thead><tbody>{rows}</tbody></table></section>
</main></body></html>'''
        return Response(page, mimetype="text/html")

    @app.get("/api/reports/transactions.csv")
    def export_transactions():
        output = io.StringIO(newline=""); writer = csv.DictWriter(output, fieldnames=["transaction_id","customer_id","merchant","amount","currency","risk_score","risk_level","status","created_at"], extrasaction="ignore")
        writer.writeheader()
        rows = store.all("transactions")
        rows.sort(key=lambda row: row.get("created_at", ""), reverse=True)
        for tx in rows: writer.writerow({k:tx.get(k,"") for k in writer.fieldnames})
        return Response(output.getvalue(), content_type="text/csv; charset=utf-8", headers={"Content-Disposition":"attachment; filename=fraudshield-transactions.csv", "Cache-Control":"no-store"})

    @app.get("/api/reports/complaints.csv")
    def export_complaints():
        output = io.StringIO(newline="")
        fields = ["id", "investigation_id", "title", "category", "reporter_email", "customer_id", "transaction_id", "amount", "status", "created_at", "updated_at"]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for complaint in store.all("complaints"):
            writer.writerow({key: complaint.get(key, "") for key in fields})
        return Response(output.getvalue(), content_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=fraudshield-complaints.csv", "Cache-Control":"no-store"})

    @app.get("/api/reports/investigations.csv")
    def export_investigations():
        output = io.StringIO(newline="")
        fields = ["id", "complaint_id", "title", "transaction_id", "owner", "priority", "status", "created_at", "updated_at"]
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.writeheader()
        for case in store.all("investigations"):
            writer.writerow({key: case.get(key, "") for key in fields})
        return Response(output.getvalue(), content_type="text/csv; charset=utf-8", headers={"Content-Disposition": "attachment; filename=fraudshield-investigations.csv", "Cache-Control":"no-store"})

    @app.get("/api/profile")
    @auth_required
    def profile():
        user = next((u for u in store.all("users") if u.get("id") == g.user), None)
        return jsonify({k:user[k] for k in ("id","email","name","role")}) if user else (jsonify(error="User not found"),404)

    @app.get("/api/settings")
    def settings(): return jsonify(risk_bands={"low":[0,29],"medium":[30,59],"high":[60,79],"critical":[80,100]},storage=store.storage,auth_enabled=True,api_version="1.0")

    @app.get("/api/database/summary")
    def database_summary():
        collections = ("users", "transactions", "alerts", "investigations", "complaints", "audit_logs")
        return jsonify(storage=store.storage, collections={name: len(store.all(name)) for name in collections})

    return app
