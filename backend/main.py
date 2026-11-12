import time
import hashlib
from fastapi import FastAPI, HTTPException, Header
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from backend.ai_guard import analyze_transaction_payload
from backend.paypal_client import create_paypal_order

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

class CheckoutRequest(BaseModel):
    payload_text: str
    amount: str

def generate_audit_hash(payload: str, status: str, risk_score: float) -> str:
    """Generates an immutable cryptographic SHA-256 hash for audit compliance and dispute proof."""
    raw_string = f"{payload}-{status}-{risk_score}-{time.time()}"
    return hashlib.sha256(raw_string.encode('utf-8')).hexdigest()

@app.get("/")
def read_root():
    return {"message": "GuardPay AI Production Enforcement Backend is active."}

@app.post("/api/audit-and-pay")
def audit_and_pay(req: CheckoutRequest, x_idempotency_key: str = Header(default=None)):
    try:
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
        order = create_paypal_order(req.amount)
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

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))