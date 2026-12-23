"""PayShield simulated payment API. Local educational use only."""
import sqlite3
from pathlib import Path
from typing import Annotated

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

from app.security import create_token, hash_password, read_token, verify_password
from tools.owasp_api_scanner import scan as run_passive_scan
from tools.authz_audit import run_audit as run_authorization_audit
from app.rate_limit import check_login_attempt

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = ROOT / "payshield.db"
app = FastAPI(title="PayShield Payment API", version="0.2.0",
              description="Local simulated payment API and passive security dashboard.")
bearer = HTTPBearer(auto_error=False)
app.mount("/static", StaticFiles(directory=ROOT / "static"), name="static")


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


init_db()


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store"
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
        user = db.execute("SELECT id, email FROM users WHERE id = ?", (payload["sub"],)).fetchone()
    if user is None:
        raise HTTPException(status_code=401, detail="User not found")
    return dict(user)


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
        return run_passive_scan("http://127.0.0.1:8000")
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"Security scan unavailable: {exc}") from exc


@app.post("/security/authorization-audit", include_in_schema=False)
def authorization_audit(request: Request):
    """Run synthetic authenticated authorization checks from a loopback client only."""
    if request.client is None or request.client.host not in ("127.0.0.1", "::1", "localhost"):
        raise HTTPException(status_code=403, detail="Authorization audits are restricted to loopback clients.")
    try:
        return run_authorization_audit("http://127.0.0.1:8000")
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
    return {"id": user_id, "email": email}


@app.post("/auth/login")
def login(data: LoginRequest, request: Request):
    client_key = request.client.host if request.client else "unknown"
    allowed, retry_after = check_login_attempt(client_key)
    if not allowed:
        raise HTTPException(status_code=429, detail="Too many login attempts. Try again later.",
                            headers={"Retry-After": str(retry_after)})
    with connect() as db:
        user = db.execute("SELECT id, email, password_hash FROM users WHERE email = ?",
                          (data.email.strip().lower(),)).fetchone()
    if user is None or not verify_password(data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    return {"access_token": create_token(user["id"]), "token_type": "bearer", "expires_in": 3600}


@app.post("/transactions", status_code=201)
def create_transaction(data: TransactionRequest, user: Annotated[dict, Depends(current_user)]):
    with connect() as db:
        cur = db.execute(
            "INSERT INTO transactions(owner_id, amount, currency, reference) VALUES (?, ?, ?, ?)",
            (user["id"], data.amount, data.currency, data.reference)
        )
        transaction_id = cur.lastrowid
    return {"id": transaction_id, "amount": data.amount, "currency": data.currency,
            "reference": data.reference, "status": "simulated"}


@app.get("/transactions")
def list_transactions(user: Annotated[dict, Depends(current_user)]):
    with connect() as db:
        rows = db.execute(
            "SELECT id, amount, currency, reference FROM transactions WHERE owner_id = ? ORDER BY id DESC",
            (user["id"],)
        ).fetchall()
    return [dict(row) for row in rows]


@app.get("/transactions/{transaction_id}")
def get_transaction(transaction_id: int, user: Annotated[dict, Depends(current_user)]):
    with connect() as db:
        row = db.execute(
            "SELECT id, amount, currency, reference FROM transactions WHERE id = ? AND owner_id = ?",
            (transaction_id, user["id"])
        ).fetchone()
    if row is None:
        raise HTTPException(status_code=404, detail="Transaction not found")
    return dict(row)
