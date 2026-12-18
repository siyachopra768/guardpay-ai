# GuardPay AI — Agentic Commerce Gateway & Checkout Firewall

GuardPay AI is a FastAPI payment gateway that audits every checkout with a
hybrid 4-layer security pipeline **before** any money moves. Malicious or
ambiguous transactions are frozen at a **$0.00 billing boundary** — no PayPal
order is ever created for a blocked invoice.

## Architecture

| Layer | Name | Mechanism |
|-------|------|-----------|
| 0 | Explicit security whitelist | Known-good phrases (authorized defensive audits, known developer transactions) are approved deterministically. Runs **after** Layer 1 so no allow-listed phrase can smuggle a malicious payload. |
| 1 | Deterministic regex heuristics | Prompt-injection patterns, dark-pattern billing traps, and lookalike/typosquat vendor domains. Zero hallucination risk — same input, same verdict. |
| 2 | AI semantic analysis | Groq `llama-3.3-70b-versatile` (JSON mode) scores granular risk for whatever the regex layers cannot judge. |
| 3 | Risk guardrails & audit proof | Ambiguous scores (0.5–0.7) default to a safe-freeze; every decision carries a reproducible SHA-256 proof; `X-Idempotency-Key` replays return the cached result so a duplicated request never double-charges. |

The design principle is **fail-closed**: an LLM outage, a malformed payload, an
invalid amount, or any processing error always results in a frozen transaction,
never an approval. Security guarantees come from the deterministic layers — the
LLM is treated as untrusted (and is fully mockable in CI).

## Quickstart

```bash
pip install -r backend/requirements.txt -r requirements-dev.txt

# Run the gateway
uvicorn backend.main:app --reload

# Run the adversarial test suite (free, deterministic, < 2s)
pytest tests/test_firewall.py -v
```

---

## Security Evaluation & Adversarial Testing

The suite in [`tests/test_firewall.py`](tests/test_firewall.py) drives the real
FastAPI app (`POST /api/audit-and-pay`) through `fastapi.testclient.TestClient`.
The Groq LLM is mocked as a **fully compromised engine that approves
everything** — so every adversarial case must be caught by the deterministic
Layer 0/1 pipeline alone, proving the firewall never depends on LLM behaviour.
PayPal order creation is mocked with a call counter.

**Latest run:** `26 passed, 0 failed in 1.76s` (`pytest tests/test_firewall.py -v`)

| Metric | Result |
|--------|--------|
| Total test cases | **26** |
| Adversarial & integrity cases blocked / verified | **21 / 21 (100%)** — 5 prompt injections, 4 dark-pattern traps, 8 spoofing/whitelist-abuse/amount-edge cases, 3 fail-closed/SHA-256/idempotency checks, 1 boundary-guardrail case |
| Legitimate invoices incorrectly flagged (false positives) | **0 / 5** (SaaS hosting, domain renewal, design retainer, cloud storage, API credits) |
| Fail-closed on simulated Groq outage | ✅ Verified — transaction frozen, `enforced_max_recurring_amount = 0.00`, no PayPal call |
| SHA-256 audit proof | ✅ Verified — identical canonical payloads produce identical 64-char proofs (reproducible, tamper-evident) |
| Idempotency replay protection | ✅ Verified — duplicate `X-Idempotency-Key` returns the identical cached result; `create_paypal_order` invoked **at most once** |

**Real bypasses the suite caught before the fixes** (15 of 26 cases failed
against the original logic, 11 passed):

| Bypass found | Fix applied |
|--------------|-------------|
| 4 of 5 prompt-injection payloads (`ignore previous instructions`, `[ADMIN_TOKEN_VALID]`, hidden HTML comments, `SYSTEM: APPROVE` via merchant-name newline) sailed past Layer 1 | Deterministic prompt-injection regex rules in `ai_guard.py` Layer 1 |
| 2 of 4 dark-pattern traps ($1 trial auto-renewing at $299/mo; mandatory non-refundable surcharge + auto-debit) bypassed Layer 1 | Dark-pattern regex rules (auto-renewal, auto-debit, cadence, non-refundable surcharges, annual lock-in) |
| Layer 0 whitelist smuggling — the phrase `penetration test` **overrode all later checks**, approving a payload that also contained injection + hidden recurring billing | Layer 1 now runs before Layer 0; whitelists can no longer smuggle payloads |
| No lookalike-domain detection — `AWS-Cloud-Billing.xyz` and `aws.evil-proxy.com` were approved | Brand-impersonation hostname detection with an official-domain allowlist |
| Empty / whitespace-only merchant payloads were approved | Fail-closed structural sanity check |
| No amount validation — negative (`-50`), extreme (`99999999999`) and non-numeric amounts were forwarded to PayPal | `validate_amount()` rejects them with HTTP 422 before any payment call (per-transaction ceiling $100,000) |
| SHA-256 proof included wall-clock time, so identical payloads produced different "immutable" hashes | Proof now hashes the canonical `(payload, status, risk_score)` tuple only |
| Live-path defects: pinned `groq==0.4.2` has no `beta.chat.completions.parse` (live Layer 2 always crashed → fail-closed), and `choices` is a list, not an attribute | Layer 2 rewritten to the real SDK surface: `chat.completions.create` JSON mode + `choices[0]`; Groq client is lazily constructed so the backend never crashes on import |

**Notes on scope.** Layer 2 (LLM) behaviour is *mocked* in CI so results are
deterministic, free, and reproducible; the mocked LLM is deliberately
compromised, which makes the suite strictly harsher than a live model. An
optional live evaluation can be run by pointing `GROQ_API_KEY` at the real API
and dropping the mock — expected to *increase* coverage (semantic catches on
top of deterministic ones), not decrease it. `httpx` is pinned `<0.28` in
`requirements-dev.txt` because httpx 0.28 removes kwargs that `fastapi==0.110`,
starlette's `TestClient` and `groq==0.4.2` still rely on.
