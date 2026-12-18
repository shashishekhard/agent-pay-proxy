# Architecture Decision Record: `agent-pay-proxy` (v2 — Processor-Agnostic & MCP-Native)

## Context & Threat Model
Autonomous AI agents executing B2B and B2C payments introduce threat vectors traditional checkouts do not mitigate:
1. **Prompt Injection & Destination Hijacking:** A compromised agent alters amounts, rails, or vendor settlement accounts (`vendor_account_hash`).
2. **Split-Payment Bypasses:** On standing mandates, an agent fires concurrent sub-limit invoices to breach the cumulative budget.
3. **Hallucinated Retries:** LLM tool-calling loops issue duplicate requests concurrently or after network timeouts.
4. **Credential Exposure & Vendor Lock-In:** Exposing raw payment credentials or coupling authorization logic to a single processor expands PCI/NACHA scope and creates operational lock-in.

## Core Design Invariants
* **100% Processor-Agnostic Execution:** The proxy never hardcodes a specific processor. Downstream rails (`ACH`, `WIRE`, `FEDNOW`, `SEPA`, `CARD`, etc.) plug into `Handler.CallPSP` and report async settlement via `POST /v1/webhooks/settlement`.
* **Zero-Trust Ed25519 Capabilities:** Agents receive scoped tokens binding `max_amount_minor`, `currency`, `allowed_mccs`, `allowed_merchants`, `intent_hash`, `rail`, `funding_token`, `vendor_account_hash`, `invoice_id`, and `standing_auth_ref`.
* **Dual Transport (HTTP + Official MCP SDK):** `internal/mcpserver` wraps `proxy.Handler` using `github.com/modelcontextprotocol/go-sdk/mcp`, exposing `pay_invoice` and `check_mandate_status` over Streamable HTTP (`/mcp`) or stdio (`--stdio`) with zero duplicated policy logic.
* **Fail-Closed Control Plane:** If Redis or PostgreSQL is unreachable at any gate (revocation, idempotency, replay lock, or cumulative spend), the proxy aborts with `503 Service Unavailable`.
* **Atomic Spend & Revocation (Redis Lua):**
  * Single-use tokens use atomic `SET jti:{id} "consumed" NX EX {ttl}` + partial unique index `WHERE is_standing = FALSE`.
  * Standing mandates use an atomic Lua script (`ReserveCumulativeSpend`) so concurrent invoices can never exceed `max_amount_minor`, with automatic rollback (`ReleaseCumulativeSpend`) if the downstream rail fails.
  * Instant revocation (`revoked:mandate:{id}`) is checked before every authorization.
* **Human-in-the-Loop Over-Limit Escalation:** When a standing mandate's budget is exceeded, the proxy returns `202 Accepted` with `status: "APPROVAL_REQUIRED"` and an `approval_request_id`. Approvers mint a single-use, invoice-pinned override token via `POST /v1/approvals/mint`.
* **Immutable Audit Ledger with Scoped Settlement Transitions:** PostgreSQL `BEFORE UPDATE OR DELETE` trigger blocks all deletions and financial-field mutations, permitting *only* `settlement_status` transitions from `SUBMITTED` -> `SETTLED` or `RETURNED`.
