package store

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrTokenAlreadyConsumed = errors.New("token already consumed")
	ErrAuditRecordNotFound  = errors.New("audit record not found or already finalized")
)

type IdempotencyRecord struct {
	Key          string
	Status       string
	HTTPStatus   int
	ResponseBody []byte
}

type AuditEvent struct {
	JTI               string
	MandateID         string
	AgentID           string
	UserID            string
	IntentHash        string
	MerchantID        string
	MCC               string
	AmountMinor       int64
	Currency          string
	Rail              string
	FundingToken      string
	VendorAccountHash string
	InvoiceID         string
	StandingAuthRef   string
	Verdict           string
	Reason            string
	PSPReference      string
	SettlementStatus  string // N/A, SUBMITTED, SETTLED, RETURNED
	SettlementReason  string
}

type PostgresStore struct {
	Pool *pgxpool.Pool
}

func NewPostgresStore(pool *pgxpool.Pool) *PostgresStore {
	return &PostgresStore{Pool: pool}
}

func (s *PostgresStore) TryLockIdempotency(ctx context.Context, key, jti, mandateID string, isStanding bool, agentID, intentHash string) (*IdempotencyRecord, bool, error) {
	tag, err := s.Pool.Exec(ctx, `
		INSERT INTO idempotency_records (idempotency_key, jti, mandate_id, is_standing, agent_id, intent_hash, status)
		VALUES ($1, $2, $3, $4, $5, $6, 'PENDING')
		ON CONFLICT (idempotency_key) DO NOTHING
	`, key, jti, mandateID, isStanding, agentID, intentHash)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return nil, false, ErrTokenAlreadyConsumed
		}
		return nil, false, err
	}
	if tag.RowsAffected() == 1 {
		return nil, true, nil
	}

	var rec IdempotencyRecord
	rec.Key = key
	err = s.Pool.QueryRow(ctx, `
		SELECT status, COALESCE(http_status, 0), COALESCE(response_body, '{}'::jsonb)
		FROM idempotency_records
		WHERE idempotency_key = $1
	`, key).Scan(&rec.Status, &rec.HTTPStatus, &rec.ResponseBody)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, false, errors.New("idempotency race condition")
		}
		return nil, false, err
	}
	return &rec, false, nil
}

func (s *PostgresStore) CompleteIdempotency(ctx context.Context, key, status string, httpStatus int, body []byte) error {
	_, err := s.Pool.Exec(ctx, `
		UPDATE idempotency_records
		SET status = $2, http_status = $3, response_body = $4, updated_at = NOW()
		WHERE idempotency_key = $1
	`, key, status, httpStatus, body)
	return err
}

func (s *PostgresStore) AppendAudit(ctx context.Context, ev AuditEvent) error {
	settlementStatus := ev.SettlementStatus
	if settlementStatus == "" {
		if ev.Verdict == "ALLOW" {
			settlementStatus = "SUBMITTED"
		} else {
			settlementStatus = "N/A"
		}
	}
	_, err := s.Pool.Exec(ctx, `
		INSERT INTO dispute_audit_log (
			jti, mandate_id, agent_id, user_id, intent_hash, merchant_id, mcc,
			amount_minor, currency, rail, funding_token, vendor_account_hash,
			invoice_id, standing_auth_ref, verdict, reason, psp_reference,
			settlement_status, settlement_reason
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19)
	`, ev.JTI, ev.MandateID, ev.AgentID, ev.UserID, ev.IntentHash, ev.MerchantID, ev.MCC,
		ev.AmountMinor, ev.Currency, ev.Rail, ev.FundingToken, ev.VendorAccountHash,
		ev.InvoiceID, ev.StandingAuthRef, ev.Verdict, ev.Reason, ev.PSPReference,
		settlementStatus, ev.SettlementReason)
	return err
}

// UpdateSettlementStatus transitions a SUBMITTED audit event to SETTLED or RETURNED.
func (s *PostgresStore) UpdateSettlementStatus(ctx context.Context, pspRef, status, reason string) error {
	if status != "SETTLED" && status != "RETURNED" {
		return errors.New("invalid settlement status: must be SETTLED or RETURNED")
	}
	tag, err := s.Pool.Exec(ctx, `
		UPDATE dispute_audit_log
		SET settlement_status = $2, settlement_reason = $3, settled_at = NOW()
		WHERE psp_reference = $1 AND settlement_status = 'SUBMITTED'
	`, pspRef, status, reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrAuditRecordNotFound
	}
	return nil
}
