# Step-by-Step Walkthrough: `agent-pay-proxy` v2

## 1. Request Authorization Lifecycle (`POST /v1/authorize` & MCP `pay_invoice`)
1. **Transport Freshness (HTTP):** Rejects requests with timestamp drift > 30s (`400 Bad Request`).
2. **Ed25519 Verification:** Verifies signature and expiration (`401 Unauthorized`).
3. **Instant Revocation Check (Redis):** Checks `revoked:mandate:{mandate_id}` (`403 Forbidden` if revoked; `503` fail-closed if Redis is down).
4. **Synchronous Multi-Rail Policy Engine:** Enforces `currency`, `intent_hash`, `allowed_mccs`, `allowed_merchants`, `rail`, `funding_token`, `vendor_account_hash`, `invoice_id`, and `standing_auth_ref`.
   * Single-use token over limit -> `403 Forbidden`.
   * Standing mandate over limit -> `202 Accepted` (`APPROVAL_REQUIRED`).
5. **PostgreSQL Idempotency Lock:** Returns cached response (`X-Idempotent-Replay: true`) on retries, `409 Conflict` on in-flight duplicates or single-use `jti` reuse, and `503` if Postgres is down.
6. **Redis Atomic Lock / Cumulative Spend:**
   * Single-use token: `SET NX jti:{id}`.
   * Standing mandate: Lua `ReserveCumulativeSpend` (returns `202 APPROVAL_REQUIRED` if cumulative spend exceeds `max_amount_minor`).
7. **Generic Processor Execution & Audit:** Invokes `CallPSP` (rolling back Redis spend on `502` error), marks idempotency `AUTHORIZED`, and appends an `ALLOW` (`settlement_status = 'SUBMITTED'`) record to `dispute_audit_log`.

## 2. Over-Limit Exception Workflow
1. Agent receives `202 Accepted` with `{"status": "APPROVAL_REQUIRED", ...}`.
2. Human approver submits `POST /v1/approvals/mint` with the exact `invoice_id` and `amount_minor`.
3. Proxy mints a strictly single-use, invoice-pinned Ed25519 token (`StandingAuthRef == ""`).
4. Agent retries `pay_invoice` / `POST /v1/authorize` with the override token.

## 3. Async Settlement Reconciliation
1. Downstream payment rail sends `POST /v1/webhooks/settlement` signed with `X-Webhook-Signature` (HMAC-SHA256).
2. `WebhookHandler` verifies the signature and transitions the matching `psp_reference` in `dispute_audit_log` from `SUBMITTED` -> `SETTLED` or `RETURNED`.
