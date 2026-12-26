# PassGate Kit - Python (FastAPI) RESTful verification service.
# Server-side password hash verification, PBKDF2/HMAC session-token issuing, and a per-IP rate limiter.
# Made by Farbod Yekta.
"""
Run:
    pip install -r requirements.txt
    uvicorn main:app --reload --port 8000

Environment:
    PASSGATE_TOKEN_SECRET   HMAC secret for session tokens (set a long random value in production)
    PASSGATE_RATE_LIMIT     max verification attempts per IP per window (default 10)
    PASSGATE_RATE_WINDOW    window in seconds (default 60)
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from collections import defaultdict, deque
from typing import Deque, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

TOKEN_SECRET = os.environ.get("PASSGATE_TOKEN_SECRET", "change-me-in-production").encode()
RATE_LIMIT = int(os.environ.get("PASSGATE_RATE_LIMIT", "10"))
RATE_WINDOW = int(os.environ.get("PASSGATE_RATE_WINDOW", "60"))

app = FastAPI(title="PassGate Kit Verification API", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_hits: Dict[str, Deque[float]] = defaultdict(deque)
_lock = threading.Lock()


def rate_limit(request: Request) -> None:
    ip = request.client.host if request.client else "unknown"
    now = time.time()
    with _lock:
        q = _hits[ip]
        while q and now - q[0] > RATE_WINDOW:
            q.popleft()
        if len(q) >= RATE_LIMIT:
            retry = int(RATE_WINDOW - (now - q[0])) + 1
            raise HTTPException(status_code=429, detail="Too many attempts", headers={"Retry-After": str(retry)})
        q.append(now)


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def derive(secret: str, salt_hex: str, iterations: int) -> str:
    return hashlib.pbkdf2_hmac("sha256", secret.encode(), bytes.fromhex(salt_hex), iterations, dklen=32).hex()


def salted_sha256(secret: str, salt_hex: str) -> str:
    return hashlib.sha256(bytes.fromhex(salt_hex) + secret.encode()).hexdigest()


def check_credential(secret: str, cred: "Credential") -> bool:
    if cred.algorithm == "sha256":
        actual = salted_sha256(secret, cred.salt)
    else:
        actual = derive(secret, cred.salt, cred.iterations or 150000)
    return hmac.compare_digest(actual, cred.hash.lower())


def sign_token(claims: dict, ttl: int) -> str:
    now = int(time.time())
    payload = dict(claims, iat=now, exp=now + ttl)
    header = b64u(json.dumps({"alg": "HS256", "typ": "PGK"}, separators=(",", ":")).encode())
    body = b64u(json.dumps(payload, separators=(",", ":")).encode())
    signing_input = f"{header}.{body}".encode()
    sig = b64u(hmac.new(TOKEN_SECRET, signing_input, hashlib.sha256).digest())
    return f"{header}.{body}.{sig}"


def read_token(token: str) -> dict:
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("malformed")
    expected = b64u(hmac.new(TOKEN_SECRET, f"{parts[0]}.{parts[1]}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, parts[2]):
        raise ValueError("bad-signature")
    claims = json.loads(b64u_decode(parts[1]))
    if int(claims.get("exp", 0)) < int(time.time()):
        raise ValueError("expired")
    return claims


class Credential(BaseModel):
    algorithm: str = Field("pbkdf2", pattern="^(pbkdf2|sha256)$")
    salt: str
    hash: str
    iterations: Optional[int] = 150000


class RoleCredential(BaseModel):
    role: str
    credential: Credential


class HashRequest(BaseModel):
    secret: str
    iterations: int = 150000
    algorithm: str = Field("pbkdf2", pattern="^(pbkdf2|sha256)$")


class VerifyRequest(BaseModel):
    secret: str
    credential: Optional[Credential] = None
    roles: Optional[List[RoleCredential]] = None
    issue_token: bool = False
    ttl_seconds: int = 1800


class TokenRequest(BaseModel):
    token: str


@app.get("/api/health")
def health():
    return {"ok": True, "service": "passgate-kit-python", "version": "1.0.0"}


@app.post("/api/hash")
def make_hash(body: HashRequest):
    """Create a salted credential record to store instead of the plain password."""
    salt = secrets.token_hex(16)
    if body.algorithm == "sha256":
        return {"algorithm": "sha256", "salt": salt, "hash": salted_sha256(body.secret, salt)}
    return {"algorithm": "pbkdf2", "salt": salt, "iterations": body.iterations, "hash": derive(body.secret, salt, body.iterations)}


@app.post("/api/verify")
def verify(body: VerifyRequest, request: Request):
    """Verify a password/PIN (Level 2) or a role license key (Level 3). Optionally issue a session token."""
    rate_limit(request)
    role = None
    ok = False
    if body.roles:
        for rc in body.roles:
            if check_credential(body.secret, rc.credential):
                ok, role = True, rc.role
                break
    elif body.credential:
        ok = check_credential(body.secret, body.credential)
    else:
        raise HTTPException(status_code=422, detail="Provide credential or roles")
    out = {"ok": ok}
    if role:
        out["role"] = role
    if ok and body.issue_token:
        out["token"] = sign_token({"role": role or "member"}, body.ttl_seconds)
        out["expires_in"] = body.ttl_seconds
    return out


@app.post("/api/token")
def token(body: TokenRequest, request: Request):
    """Validate an HMAC-SHA-256 session token and return its claims."""
    rate_limit(request)
    try:
        return {"ok": True, "claims": read_token(body.token)}
    except ValueError as e:
        return {"ok": False, "reason": str(e)}
