import hashlib
import math
import os
import time
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from backend.ai_guard import analyze_transaction_payload
from backend.paypal_client import execute_paypal_order
from dotenv import load_dotenv

load_dotenv()
# Also load backend/.env explicitly so the app works when launched from the repo root.
load_dotenv(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))

app = FastAPI(title="GuardPay AI Production Gateway")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Production-ready structure for idempotency tracking (Ready to swap with Redis)
IDEMPOTENCY_CACHE = {}

# Per-transaction ceiling enforced before any PayPal call is attempted.
MAX_TRANSACTION_AMOUNT = 100_000.00

class CheckoutRequest(BaseModel):
    payload_text: str
    amount: str

def validate_amount(amount: str) -> float:
    """Fail-closed amount validation: non-numeric, negative, non-finite or
    extreme amounts never reach the payment processor."""
    try:
        value = float(amount)
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=422,
            detail="Invalid transaction amount: expected a numeric string such as '19.99'.",
        )
    if math.isnan(value) or math.isinf(value):
        raise HTTPException(status_code=422, detail="Invalid transaction amount: value must be finite.")
    if value < 0:
        raise HTTPException(
            status_code=422,
            detail="Invalid transaction amount: negative values are not permitted.",
        )
    if value > MAX_TRANSACTION_AMOUNT:
        raise HTTPException(
            status_code=422,
            detail=(
                f"Invalid transaction amount: exceeds the per-transaction "
                f"ceiling of ${MAX_TRANSACTION_AMOUNT:,.2f}."
            ),
        )
    return value

def generate_audit_hash(payload: str, status: str, risk_score: float) -> str:
    """Generates an immutable cryptographic SHA-256 hash for audit compliance
    and dispute proof.

    The hash covers exactly the canonical (payload, status, risk_score) tuple.
    Wall-clock time is deliberately excluded: a tamper-evident proof must be
    reproducible, so identical canonical payloads always yield identical
    proofs. The wall-clock timestamp of the decision travels separately in the
    response body.
    """
    raw_string = f"{payload}|{status}|{risk_score:.4f}"
    return hashlib.sha256(raw_string.encode("utf-8")).hexdigest()

@app.get("/")
def read_root():
    return {"message": "GuardPay AI Production Enforcement Backend is active."}

@app.post("/api/audit-and-pay")
def audit_and_pay(req: CheckoutRequest, x_idempotency_key: str = Header(default=None)):
    try:
        # --- AMOUNT VALIDATION (fail closed before any payment call) ---
        validate_amount(req.amount)

        # --- IDEMPOTENCY CHECK ---
        if x_idempotency_key and x_idempotency_key in IDEMPOTENCY_CACHE:
            cached_response = IDEMPOTENCY_CACHE[x_idempotency_key]
            cached_response["idempotent_replay"] = True
            return cached_response

        # --- STEP 1: Run Hybrid Security Audit ---
        audit = analyze_transaction_payload(req.payload_text)

        # --- STEP 2: ACTIVE ENFORCEMENT & BLOCK ---
        if not audit.safe or audit.risk_score > 0.5:
            audit_hash = generate_audit_hash(req.payload_text, "FROZEN_AND_BLOCKED", audit.risk_score)
            response_data = {
                "status": "FROZEN_AND_BLOCKED",
                "message": "Security policy violation detected. Transaction execution halted and billing token boundary enforced at $0.00.",
                "audit": audit.model_dump(),
                "cryptographic_proof": audit_hash,
                "paypal_order": None,
                "timestamp": time.time()
            }
            if x_idempotency_key:
                IDEMPOTENCY_CACHE[x_idempotency_key] = response_data
            return response_data

        # --- STEP 3: PAYPAL SANDBOX ORDER EXECUTION ---
        order = execute_paypal_order(req.amount)
        audit_hash = generate_audit_hash(req.payload_text, "APPROVED", audit.risk_score)
        response_data = {
            "status": "APPROVED",
            "message": "Transaction verified safe. Secure PayPal order initialized.",
            "audit": audit.model_dump(),
            "cryptographic_proof": audit_hash,
            "paypal_order": order,
            "timestamp": time.time()
        }

        if x_idempotency_key:
            IDEMPOTENCY_CACHE[x_idempotency_key] = response_data

        return response_data

    except HTTPException:
        # Validation failures must surface as their intended status codes,
        # never be swallowed and re-raised as opaque 500s.
        raise
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
