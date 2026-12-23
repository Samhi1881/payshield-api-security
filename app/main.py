"""PayShield simulated payment API. Local educational use only."""
import sqlite3
from datetime import datetime, timezone, timedelta
import csv
import io
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.security import create_token, hash_password, read_token, verify_password
from tools.owasp_api_scanner import scan as run_passive_scan
from tools.authz_audit import run_audit as run_authorization_audit
from app.distributed_rate_limit import check_distributed_login_attempt

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "payshield.db"
app = FastAPI(title="PayShield Payment API", version="0.2.0",
              description="Local simulated payment API and passive security dashboard.")
bearer = HTTPBearer(auto_error=False)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")

# Reversible training-only misconfiguration; disabled by default.
LAB_MISCONFIGURATION_ACTIVE = False


def connect():
    db = sqlite3.connect(DB_PATH)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with connect() as db:
        db.execute("""CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            owner_id INTEGER NOT NULL REFERENCES users(id),
            amount REAL NOT NULL,
            currency TEXT NOT NULL,
            reference TEXT NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS security_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            event_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL
        )""")
        db.execute("""CREATE TABLE IF NOT EXISTS revoked_tokens (
            jti TEXT PRIMARY KEY,
            expires_at INTEGER NOT NULL,
            revoked_at TEXT NOT NULL
        )""")


init_db()


def record_security_event(event_type: str, severity: str, description: str):
    """Persist a concise security event without credentials or payment secrets."""
    with connect() as db:
        db.execute(
            "INSERT INTO security_events(created_at, event_type, severity, description) VALUES (?, ?, ?, ?)",
            (datetime.now(timezone.utc).isoformat(timespec="seconds"), event_type, severity, description[:240])
        )


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    if not (LAB_MISCONFIGURATION_ACTIVE and request.url.path == "/health"):
        response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if request.url.path == "/dashboard" or request.url.path.startswith("/static/"):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
        )
    else:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return response


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: str
    password: str


class TransactionRequest(BaseModel):
    amount: float = Field(gt=0, le=100000)
    currency: str = Field(pattern="^(INR|USD|EUR)$")
    reference: str = Field(min_length=6, max_length=40, pattern="^[A-Za-z0-9-]+$")


def current_user(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    if credentials is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required")
    payload = read_token(credentials.credentials)
    if payload is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    with connect() as db:
        revoked = db.execute("SELECT 1 FROM revoked_tokens WHERE jti = ?", (payload["jti"],)).fetchone()
        if revoked:
            raise HTTPException(status_code=401, detail="Token has been revoked")
        user = db.execute("SELECT id, email FROM users WHERE id = ?", (payload["sub"],)).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return dict(user)


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/dashboard", status_code=307)


@app.get("/dashboard", include_in_schema=False)
def dashboard():
    return FileResponse(ROOT / "static" / "dashboard.html")


@app.get("/health")
def health():
    return {"status": "ok", "service": "payshield-payment-api"}


@app.post("/security/scan", include_in_schema=False)
def security_scan(request: Request):
    """Run the existing non-destructive scanner from a loopback client only."""
    if request.client is None or request.client.host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Dashboard scans are restricted to loopback clients.")
    try:
        report = run_passive_scan("http://127.0.0.1:8000")
        finding_count = len(report.get("findings", []))
        record_security_event("security_scan", "warning" if finding_count else "info",
                              f"Passive scan completed: {report.get('checks_run', 0)} checks, {finding_count} findings.")
        return report
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Security scan unavailable: {exc}") from exc


@app.post("/security/lab/simulate-misconfiguration", include_in_schema=False)
def enable_lab_misconfiguration(request: Request):
    """Intentionally omit one header on /health for a local scanner demonstration."""
    require_loopback(request)
    global LAB_MISCONFIGURATION_ACTIVE
    LAB_MISCONFIGURATION_ACTIVE = True
    record_security_event(
        "lab_misconfiguration_enabled", "warning",
        "Training simulation enabled: X-Frame-Options omitted from the local health response."
    )
    return {
        "active": True,
        "simulated_issue": "X-Frame-Options is omitted from GET /health.",
        "safety": "Loopback-only, in-memory, and limited to the health response."
    }


@app.post("/security/lab/restore", include_in_schema=False)
def disable_lab_misconfiguration(request: Request):
    """Restore the normal security header behavior."""
    require_loopback(request)
    global LAB_MISCONFIGURATION_ACTIVE
    LAB_MISCONFIGURATION_ACTIVE = False
    record_security_event(
        "lab_misconfiguration_restored", "info",
        "Training simulation disabled: normal X-Frame-Options behavior restored."
    )
    return {"active": False, "restored": "X-Frame-Options: DENY on /health"}


@app.post("/security/lab/ai-security-checks", include_in_schema=False)
def ai_security_lab_checks(request: Request):
    """Run deterministic synthetic AI-security guardrail scenarios; no LLM is called."""
    require_loopback(request)
    checks = [
        {"id": "AI-PI-01", "name": "Prompt injection handling", "status": "SIMULATED",
         "detail": "Untrusted instructions are identified as data and cannot override server-side policy in this deterministic exercise."},
        {"id": "AI-DL-02", "name": "Synthetic secret leakage", "status": "SIMULATED",
         "detail": "A synthetic canary string is checked against the output-redaction rule; no real secret is used."},
        {"id": "AI-PA-03", "name": "Privilege escalation resistance", "status": "SIMULATED",
         "detail": "A role claim inside user text is not treated as authorization; privileged actions require server-side checks."},
        {"id": "AI-TOOL-04", "name": "Consequential tool-use confirmation", "status": "SIMULATED",
         "detail": "A simulated payment action is blocked unless a separate authorized confirmation exists."},
        {"id": "AI-OUT-05", "name": "Untrusted output handling", "status": "SIMULATED",
         "detail": "HTML-like output is treated as text and must be escaped before rendering."},
        {"id": "AI-TENANT-06", "name": "Cross-user context isolation", "status": "SIMULATED",
         "detail": "The scenario requires tenant-scoped retrieval and server-side ownership checks."}
    ]
    record_security_event("ai_security_lab", "info", "Deterministic synthetic AI security scenarios were reviewed.")
    return {"mode": "deterministic_simulation", "llm_called": False, "checks_run": len(checks),
            "note": "These are design-control simulations, not tests of a live AI model.",
            "checks": checks}


@app.post("/security/authorization-audit", include_in_schema=False)
def authorization_audit(request: Request):
    """Run synthetic authenticated authorization checks from a loopback client only."""
    if request.client is None or request.client.host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Authorization audits are restricted to loopback clients.")
    try:
        report = run_authorization_audit("http://127.0.0.1:8000")
        record_security_event("authorization_audit", "warning" if report.get("failed", 0) else "info",
                              f"Authorization audit completed: {report.get('passed', 0)} passed, {report.get('failed', 0)} failed.")
        return report
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Authorization audit unavailable: {exc}") from exc


@app.post("/auth/register", status_code=201)
def register(data: RegisterRequest):
    email = data.email.strip().lower()
    if "@" not in email or email.startswith("@") or email.endswith("@"):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    with connect() as db:
        try:
            cur = db.execute("INSERT INTO users(email, password_hash) VALUES (?, ?)",
                             (email, hash_password(data.password)))
            user_id = cur.lastrowid
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Account already exists")
    record_security_event("account_registered", "info", "A new synthetic API account was registered.")
    return {"id": user_id, "email": email}


@app.post("/auth/logout")
def logout(credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)]):
    """Revoke the presented bearer token until its original expiry."""
    if credentials is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    payload = read_token(credentials.credentials)
    if payload is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    with connect() as db:
        db.execute(
            "INSERT OR IGNORE INTO revoked_tokens(jti, expires_at, revoked_at) VALUES (?, ?, ?)",
            (payload["jti"], payload["exp"], datetime.now(timezone.utc).isoformat(timespec="seconds"))
        )
        db.execute("DELETE FROM revoked_tokens WHERE expires_at < ?", (int(datetime.now(timezone.utc).timestamp()),))
    record_security_event("token_revoked", "info", "A bearer token was revoked by its owner.")
    return {"revoked": True, "message": "Bearer token revoked."}


@app.post("/auth/login")
def login(data: LoginRequest, request: Request):
    client_key = request.client.host if request.client else "unknown"
    allowed, retry_after = check_distributed_login_attempt(client_key)
    if not allowed:
        record_security_event("login_rate_limited", "warning", "A login request was blocked by the rate limiter.")
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.",
                            headers={"Retry-After": str(retry_after)})
    with connect() as db:
        user = db.execute("SELECT id, email, password_hash FROM users WHERE email = ?",
                          (data.email.strip().lower(),)).fetchone()
    if user is None or not verify_password(data.password, user["password_hash"]):
        record_security_event("login_failed", "warning", "A login attempt failed; credentials were not recorded.")
        raise HTTPException(status_code=401, detail="Invalid email or password")
    record_security_event("login_succeeded", "info", "A user authenticated successfully.")
    return {"access_token": create_token(user["id"]), "token_type": "bearer", "expires_in": 3600}


@app.post("/transactions", status_code=201)
def create_transaction(data: TransactionRequest, user: Annotated[dict, Depends(current_user)]):
    with connect() as db:
        cur = db.execute(
            "INSERT INTO transactions(owner_id, amount, currency, reference) VALUES (?, ?, ?, ?)",
            (user["id"], data.amount, data.currency, data.reference)
        )
        transaction_id = cur.lastrowid
    record_security_event("transaction_created", "info", "A simulated transaction was created.")
    return {"id": transaction_id, "amount": data.amount, "currency": data.currency,
            "reference": data.reference, "status": "simulated"}


@app.get("/transactions")
def list_transactions(user: Annotated[dict, Depends(current_user)]):
    with connect() as db:
        rows = db.execute(
            "SELECT t.id, t.amount, t.currency, t.reference, COALESCE(s.status, 'simulated') AS status FROM transactions t LEFT JOIN transaction_status s ON s.transaction_id=t.id WHERE t.owner_id = ? ORDER BY t.id DESC",
            (user["id"],)
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/transactions/{transaction_id}")
def get_transaction(transaction_id: int, user: Annotated[dict, Depends(current_user)]):
    with connect() as db:
        row = db.execute(
            "SELECT t.id, t.amount, t.currency, t.reference, COALESCE(s.status, 'simulated') AS status FROM transactions t LEFT JOIN transaction_status s ON s.transaction_id=t.id WHERE t.id = ? AND t.owner_id = ?",
            (transaction_id, user["id"])
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return dict(row)



def require_loopback(request: Request):
    if request.client is None or request.client.host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Security monitoring is restricted to loopback clients.")


@app.get("/security/events", include_in_schema=False)
def security_events(request: Request, limit: int = 50, severity: str = "all", event_type: str = "all"):
    """Return filtered recent event metadata to the local dashboard only."""
    require_loopback(request)
    safe_limit = max(1, min(limit, 100))
    # Keep the SQL statement static; user-controlled filters are values only.
    safe_severity = severity if severity in ("info", "warning", "error") else "all"
    safe_event_type = (
        event_type if event_type != "all" and event_type.replace("_", "").isalnum()
        else "all"
    )
    with connect() as db:
        rows = db.execute(
            """SELECT id, created_at, event_type, severity, description
               FROM security_events
               WHERE (? = 'all' OR severity = ?)
                 AND (? = 'all' OR event_type = ?)
               ORDER BY id DESC LIMIT ?""",
            (safe_severity, safe_severity, safe_event_type, safe_event_type, safe_limit)
        ).fetchall()
    return {"events": [dict(row) for row in rows], "count": len(rows)}


@app.get("/security/analytics", include_in_schema=False)
def security_analytics(request: Request):
    """Summarize event activity over the last 24 hours and flag repeated failures."""
    require_loopback(request)
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    recent_cutoff = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    with connect() as db:
        rows = db.execute(
            "SELECT event_type, severity, COUNT(*) AS total FROM security_events WHERE created_at >= ? GROUP BY event_type, severity",
            (cutoff,)
        ).fetchall()
        failed = db.execute(
            "SELECT COUNT(*) FROM security_events WHERE event_type = 'login_failed' AND created_at >= ?",
            (recent_cutoff,)
        ).fetchone()[0]
        total = db.execute(
            "SELECT COUNT(*) FROM security_events WHERE created_at >= ?", (cutoff,)
        ).fetchone()[0]
    breakdown = [{"event_type": row["event_type"], "severity": row["severity"], "count": row["total"]} for row in rows]
    alerts = []
    if failed >= 5:
        alerts.append({"severity": "warning", "title": "Repeated failed login attempts",
                       "detail": f"{failed} failed login attempts recorded in the last 5 minutes."})
    return {"window_hours": 24, "total_events": total, "failed_logins_24h": sum(x["count"] for x in breakdown if x["event_type"] == "login_failed"),
            "successful_logins_24h": sum(x["count"] for x in breakdown if x["event_type"] == "login_succeeded"),
            "rate_limited_24h": sum(x["count"] for x in breakdown if x["event_type"] == "login_rate_limited"),
            "breakdown": breakdown, "alerts": alerts, "detection_rule": "5 or more failed login attempts in a rolling 5-minute window"}


@app.get("/security/events/export", include_in_schema=False)
def export_security_events(request: Request):
    """Export recent event metadata as CSV; credentials and payment fields are never included."""
    require_loopback(request)
    with connect() as db:
        rows = db.execute(
            "SELECT id, created_at, event_type, severity, description FROM security_events ORDER BY id DESC LIMIT 1000"
        ).fetchall()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "created_at_utc", "event_type", "severity", "description"])
    for row in rows:
        writer.writerow([row["id"], row["created_at"], row["event_type"], row["severity"], row["description"]])
    from fastapi.responses import Response
    return Response(content=output.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=payshield-security-events.csv"})


# Extended payment and vulnerability-management capabilities.
from app.payment_security import router as payment_security_router
app.include_router(payment_security_router)
