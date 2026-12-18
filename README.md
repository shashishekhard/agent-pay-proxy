# Agentic Payment Authorization Proxy (`agent-pay-proxy` v2)

A **100% processor-agnostic**, fail-closed, zero-trust payment authorization proxy for autonomous AI agents. Supports both HTTP and **Model Context Protocol (MCP)** transports, multi-rail B2B & B2C claims, atomic Redis cumulative spend tracking & instant revocation, over-limit exception approvals, and async settlement webhooks.

## Key Capabilities
1. **MCP Server Wrapper (`/mcp` & `--stdio`):** Built on `github.com/modelcontextprotocol/go-sdk/mcp`, exposing `pay_invoice` and `check_mandate_status` tools directly to AI agents.
2. **Redis Cumulative Spend & Instant Revocation:** Atomic Lua script (`ReserveCumulativeSpend`) prevents split-payment bypasses on standing mandates under concurrency; `RevokeMandate` kills compromised mandates immediately.
3. **Generic B2B / Multi-Rail Claims:** `ScopedClaims` and `IntentMandate` validate `rail`, `funding_token`, `vendor_account_hash`, `invoice_id`, and `standing_auth_ref` without hardcoding any specific processor.
4. **Async Settlement Webhooks (`POST /v1/webhooks/settlement`):** Generic HMAC-authenticated callback handler transitioning `dispute_audit_log` records from `SUBMITTED` -> `SETTLED` or `RETURNED` while keeping all financial/intent fields strictly immutable.
5. **Over-Limit Exception & Approval Stub (`POST /v1/approvals/mint`):** Returns structured `202 APPROVAL_REQUIRED` when a standing mandate limit is exceeded, and lets a human approver mint a strictly single-use, invoice-pinned Ed25519 mandate.

## Quickstart with Docker Desktop (Recommended)

```bash
# 1. Start PostgreSQL (auto-migrated) and Redis
docker compose down -v
docker compose up -d postgres redis

# 2. Run all unit, MCP, and concurrency/chaos tests with -race inside Docker
docker compose --profile test run --rm tester

# 3. Build and start the full stack (Proxy + MCP HTTP + Postgres + Redis)
docker compose up --build -d

# 4. Verify readiness
curl http://localhost:8080/readyz
```

## Endpoints
| Method & Path | Purpose |
| :--- | :--- |
| `POST /v1/authorize` | Fail-closed payment authorization gate |
| `POST /v1/tokens` | Mint single-use or standing Ed25519 capability tokens |
| `POST /v1/approvals/mint` | Mint a single-use, invoice-pinned override token for over-limit exceptions |
| `POST /v1/mandates/{mandate_id}/revoke` | Instantly revoke a standing or single-use mandate in Redis |
| `POST /v1/webhooks/settlement` | Generic async settlement callback (`SUBMITTED` -> `SETTLED` / `RETURNED`) |
| `POST /mcp` | Streamable HTTP MCP server (`pay_invoice`, `check_mandate_status`) |
| `GET /readyz` / `GET /healthz` / `GET /metrics` | Kubernetes probes and Prometheus telemetry |

## Documentation
* `ARCHITECTURE.md` — Architecture Decision Record (ADR) & Multi-Rail Security Model
* `WALKTHROUGH.md` — End-to-End Request, MCP, Approval, and Settlement Lifecycle
* `COST_PROPOSAL.md` — Cloud Pilot vs. Production HA Cost Breakdown
