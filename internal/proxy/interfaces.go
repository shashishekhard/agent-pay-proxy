package proxy

import (
	"context"
	"net/http"
	"time"

	"agent-pay-proxy/internal/store"
)

// ReplayStore abstracts atomic replay locks, standing-mandate cumulative spend, and instant revocation.
type ReplayStore interface {
	SetNX(ctx context.Context, key string, value any, expiration time.Duration) (bool, error)
	IsMandateRevoked(ctx context.Context, mandateID string) (bool, error)
	RevokeMandate(ctx context.Context, mandateID string, ttl time.Duration) error
	ReserveCumulativeSpend(ctx context.Context, mandateID string, amountMinor, limitMinor int64, ttl time.Duration) (newTotal int64, allowed bool, err error)
	ReleaseCumulativeSpend(ctx context.Context, mandateID string, amountMinor int64) error
	GetCumulativeSpend(ctx context.Context, mandateID string) (int64, error)
}

// LedgerStore abstracts PostgreSQL idempotency locks, immutable audit logging, and async settlement updates.
type LedgerStore interface {
	TryLockIdempotency(ctx context.Context, key, jti, mandateID string, isStanding bool, agentID, intentHash string) (*store.IdempotencyRecord, bool, error)
	CompleteIdempotency(ctx context.Context, key, status string, httpStatus int, body []byte) error
	AppendAudit(ctx context.Context, ev store.AuditEvent) error
	UpdateSettlementStatus(ctx context.Context, pspRef, status, reason string) error
}

// WebhookAuthenticator verifies signatures on incoming async settlement webhooks in a processor-agnostic way.
type WebhookAuthenticator interface {
	Verify(r *http.Request, body []byte) error
}
