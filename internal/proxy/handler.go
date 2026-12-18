package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
	"strconv"
	"time"

	"agent-pay-proxy/internal/store"
	"agent-pay-proxy/internal/token"
)

// PaymentRequest is a generic, processor-agnostic payment execution request.
type PaymentRequest struct {
	MerchantID        string `json:"merchant_id"`
	MCC               string `json:"mcc"`
	AmountMinor       int64  `json:"amount_minor"`
	Currency          string `json:"currency"`
	IntentHash        string `json:"intent_hash"`
	Rail              string `json:"rail,omitempty"`
	FundingToken      string `json:"funding_token,omitempty"`
	VendorAccountHash string `json:"vendor_account_hash,omitempty"`
	InvoiceID         string `json:"invoice_id,omitempty"`
	StandingAuthRef   string `json:"standing_auth_ref,omitempty"`
}

// ApprovalRequiredResponse is returned when an invoice exceeds a standing mandate's single or cumulative limit.
type ApprovalRequiredResponse struct {
	Status               string `json:"status"`
	Reason               string `json:"reason"`
	ApprovalRequestID    string `json:"approval_request_id"`
	MandateID            string `json:"mandate_id"`
	InvoiceID            string `json:"invoice_id,omitempty"`
	RequestedAmountMinor int64  `json:"requested_amount_minor"`
	RemainingLimitMinor  int64  `json:"remaining_limit_minor"`
	Currency             string `json:"currency"`
	ApprovalEndpoint     string `json:"approval_endpoint"`
}

// AuthorizeResult is the structured outcome shared by the HTTP handler and MCP server wrapper.
type AuthorizeResult struct {
	HTTPStatus       int
	IdempotentReplay bool
	Body             []byte
}

// MandateStatus represents live status for a standing or single-use mandate.
type MandateStatus struct {
	MandateID       string `json:"mandate_id"`
	Standing        bool   `json:"standing"`
	Active          bool   `json:"active"`
	Revoked         bool   `json:"revoked"`
	Currency        string `json:"currency"`
	Rail            string `json:"rail,omitempty"`
	MaxAmountMinor  int64  `json:"max_amount_minor"`
	SpentMinor      int64  `json:"spent_minor"`
	RemainingMinor  int64  `json:"remaining_minor"`
	ExpiresAt       int64  `json:"expires_at"`
	StandingAuthRef string `json:"standing_auth_ref,omitempty"`
}

type Handler struct {
	Redis   ReplayStore
	Store   LedgerStore
	Tokens  *token.Manager
	CallPSP func(ctx context.Context, req PaymentRequest) (string, error)
}

func (h *Handler) Authorize(w http.ResponseWriter, r *http.Request) {
	tsHeader := r.Header.Get("X-Request-Timestamp")
	ts, err := strconv.ParseInt(tsHeader, 10, 64)
	if err != nil || math.Abs(float64(time.Now().Unix()-ts)) > 30 {
		AuthDecisions.WithLabelValues("DENY_TIMESTAMP").Inc()
		http.Error(w, "invalid or expired request timestamp", http.StatusBadRequest)
		return
	}

	idemKey := r.Header.Get("Idempotency-Key")
	if idemKey == "" {
		http.Error(w, "missing Idempotency-Key header", http.StatusBadRequest)
		return
	}

	rawToken := r.Header.Get("X-Agent-Token")
	var req PaymentRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "malformed json payload", http.StatusBadRequest)
		return
	}

	res := h.AuthorizePayment(r.Context(), rawToken, idemKey, req)
	w.Header().Set("Content-Type", "application/json")
	if res.IdempotentReplay {
		w.Header().Set("X-Idempotent-Replay", "true")
	}
	w.WriteHeader(res.HTTPStatus)
	w.Write(res.Body)
}

// AuthorizePayment runs the full fail-closed authorization pipeline and is invoked by both HTTP and MCP transports.
func (h *Handler) AuthorizePayment(ctx context.Context, rawToken, idemKey string, req PaymentRequest) AuthorizeResult {
	start := time.Now()

	if idemKey == "" {
		return jsonResult(http.StatusBadRequest, map[string]string{"error": "missing Idempotency-Key"})
	}

	claims, err := h.Tokens.Verify(rawToken)
	if err != nil {
		AuthDecisions.WithLabelValues("DENY_TOKEN").Inc()
		return jsonResult(http.StatusUnauthorized, map[string]string{"error": "unauthorized: " + err.Error()})
	}

	mandateID := claims.EffectiveMandateID()

	// Instant revocation check (fail-closed if Redis is down)
	revoked, err := h.Redis.IsMandateRevoked(ctx, mandateID)
	if err != nil {
		DependencyErrors.WithLabelValues("redis").Inc()
		AuthDecisions.WithLabelValues("FAIL_CLOSED").Inc()
		return jsonResult(http.StatusServiceUnavailable, map[string]string{"error": "revocation store unavailable"})
	}
	if revoked {
		_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "DENY_REVOKED", "mandate has been revoked", "", "N/A"))
		AuthDecisions.WithLabelValues("DENY_REVOKED").Inc()
		AuthDuration.WithLabelValues("DENY_REVOKED").Observe(time.Since(start).Seconds())
		return jsonResult(http.StatusForbidden, map[string]string{"error": "mandate revoked", "mandate_id": mandateID})
	}

	// Policy evaluation (non-amount checks first, then amount check)
	if reason := evaluateNonAmountPolicy(claims, req); reason != "" {
		_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "DENY_POLICY", reason, "", "N/A"))
		AuthDecisions.WithLabelValues("DENY_POLICY").Inc()
		AuthDuration.WithLabelValues("DENY_POLICY").Observe(time.Since(start).Seconds())
		return jsonResult(http.StatusForbidden, map[string]string{"error": "policy violation: " + reason})
	}

	if req.AmountMinor <= 0 {
		_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "DENY_POLICY", "amount must be positive", "", "N/A"))
		AuthDecisions.WithLabelValues("DENY_POLICY").Inc()
		return jsonResult(http.StatusForbidden, map[string]string{"error": "policy violation: amount must be positive"})
	}

	if req.AmountMinor > claims.MaxAmountMinor {
		if claims.IsStanding() {
			spent, sErr := h.Redis.GetCumulativeSpend(ctx, mandateID)
			if sErr != nil {
				DependencyErrors.WithLabelValues("redis").Inc()
				AuthDecisions.WithLabelValues("FAIL_CLOSED").Inc()
				return jsonResult(http.StatusServiceUnavailable, map[string]string{"error": "spend ledger unavailable"})
			}
			remaining := claims.MaxAmountMinor - spent
			if remaining < 0 {
				remaining = 0
			}
			return h.approvalRequiredResult(ctx, start, claims, req, "invoice exceeds standing mandate limit", remaining)
		}
		_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "DENY_POLICY", "amount exceeds token scope", "", "N/A"))
		AuthDecisions.WithLabelValues("DENY_POLICY").Inc()
		AuthDuration.WithLabelValues("DENY_POLICY").Observe(time.Since(start).Seconds())
		return jsonResult(http.StatusForbidden, map[string]string{"error": "policy violation: amount exceeds token scope"})
	}

	// PostgreSQL idempotency state machine
	existing, locked, err := h.Store.TryLockIdempotency(ctx, idemKey, claims.JTI, mandateID, claims.IsStanding(), claims.Sub, claims.IntentHash)
	if err != nil {
		if errors.Is(err, store.ErrTokenAlreadyConsumed) {
			_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "DENY_REPLAY", "token already consumed", "", "N/A"))
			AuthDecisions.WithLabelValues("DENY_REPLAY").Inc()
			AuthDuration.WithLabelValues("DENY_REPLAY").Observe(time.Since(start).Seconds())
			return jsonResult(http.StatusConflict, map[string]string{"error": "token already consumed"})
		}
		DependencyErrors.WithLabelValues("postgres").Inc()
		AuthDecisions.WithLabelValues("FAIL_CLOSED").Inc()
		return jsonResult(http.StatusServiceUnavailable, map[string]string{"error": "idempotency store unavailable"})
	}
	if !locked {
		if existing.Status == "PENDING" {
			return jsonResult(http.StatusConflict, map[string]string{"error": "request with this idempotency key is currently in flight"})
		}
		return AuthorizeResult{
			HTTPStatus:       existing.HTTPStatus,
			IdempotentReplay: true,
			Body:             existing.ResponseBody,
		}
	}

	ttl := time.Until(time.Unix(claims.Exp, 0)) + 30*time.Second
	if ttl < time.Minute {
		ttl = time.Minute
	}

	// Spend / replay lock in Redis
	spendReserved := false
	if claims.IsStanding() {
		currentTotal, allowed, err := h.Redis.ReserveCumulativeSpend(ctx, mandateID, req.AmountMinor, claims.MaxAmountMinor, ttl)
		if err != nil {
			DependencyErrors.WithLabelValues("redis").Inc()
			AuthDecisions.WithLabelValues("FAIL_CLOSED").Inc()
			body := mustJSON(map[string]string{"error": "spend protection unavailable"})
			_ = h.Store.CompleteIdempotency(ctx, idemKey, "FAILED", http.StatusServiceUnavailable, body)
			return AuthorizeResult{HTTPStatus: http.StatusServiceUnavailable, Body: body}
		}
		if !allowed {
			remaining := claims.MaxAmountMinor - currentTotal
			if remaining < 0 {
				remaining = 0
			}
			res := h.approvalRequiredResult(ctx, start, claims, req, "cumulative spend limit exceeded", remaining)
			_ = h.Store.CompleteIdempotency(ctx, idemKey, "APPROVAL_REQUIRED", res.HTTPStatus, res.Body)
			return res
		}
		spendReserved = true
	} else {
		acquired, err := h.Redis.SetNX(ctx, "jti:"+claims.JTI, "consumed", ttl)
		if err != nil {
			DependencyErrors.WithLabelValues("redis").Inc()
			AuthDecisions.WithLabelValues("FAIL_CLOSED").Inc()
			body := mustJSON(map[string]string{"error": "replay store unavailable"})
			_ = h.Store.CompleteIdempotency(ctx, idemKey, "FAILED", http.StatusServiceUnavailable, body)
			return AuthorizeResult{HTTPStatus: http.StatusServiceUnavailable, Body: body}
		}
		if !acquired {
			body := mustJSON(map[string]string{"error": "token already consumed"})
			_ = h.Store.CompleteIdempotency(ctx, idemKey, "FAILED", http.StatusConflict, body)
			_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "DENY_REPLAY", "token already consumed", "", "N/A"))
			AuthDecisions.WithLabelValues("DENY_REPLAY").Inc()
			AuthDuration.WithLabelValues("DENY_REPLAY").Observe(time.Since(start).Seconds())
			return AuthorizeResult{HTTPStatus: http.StatusConflict, Body: body}
		}
	}

	// Execute downstream processor / rail
	pspRef, err := h.CallPSP(ctx, req)
	if err != nil {
		if spendReserved {
			_ = h.Redis.ReleaseCumulativeSpend(ctx, mandateID, req.AmountMinor)
		}
		DependencyErrors.WithLabelValues("processor").Inc()
		body := mustJSON(map[string]string{"error": "upstream payment processor error"})
		_ = h.Store.CompleteIdempotency(ctx, idemKey, "FAILED", http.StatusBadGateway, body)
		return AuthorizeResult{HTTPStatus: http.StatusBadGateway, Body: body}
	}

	respBody := mustJSON(map[string]any{
		"status":            "AUTHORIZED",
		"settlement_status": "SUBMITTED",
		"psp_reference":     pspRef,
		"jti":               claims.JTI,
		"mandate_id":        mandateID,
		"rail":              req.Rail,
		"invoice_id":        req.InvoiceID,
	})

	_ = h.Store.CompleteIdempotency(ctx, idemKey, "AUTHORIZED", http.StatusOK, respBody)
	_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "ALLOW", "ok", pspRef, "SUBMITTED"))
	AuthDecisions.WithLabelValues("ALLOW").Inc()
	AuthDuration.WithLabelValues("ALLOW").Observe(time.Since(start).Seconds())

	return AuthorizeResult{HTTPStatus: http.StatusOK, Body: respBody}
}

// CheckMandateStatus verifies the token and queries Redis for live revocation and cumulative spend.
func (h *Handler) CheckMandateStatus(ctx context.Context, rawToken string) (*MandateStatus, error) {
	claims, err := h.Tokens.Verify(rawToken)
	if err != nil {
		return nil, err
	}
	mandateID := claims.EffectiveMandateID()

	revoked, err := h.Redis.IsMandateRevoked(ctx, mandateID)
	if err != nil {
		return nil, fmt.Errorf("revocation store unavailable: %w", err)
	}

	var spent int64
	if claims.IsStanding() {
		spent, err = h.Redis.GetCumulativeSpend(ctx, mandateID)
		if err != nil {
			return nil, fmt.Errorf("spend store unavailable: %w", err)
		}
	}

	remaining := claims.MaxAmountMinor - spent
	if remaining < 0 {
		remaining = 0
	}

	return &MandateStatus{
		MandateID:       mandateID,
		Standing:        claims.IsStanding(),
		Active:          !revoked && time.Now().Unix() <= claims.Exp,
		Revoked:         revoked,
		Currency:        claims.Currency,
		Rail:            claims.Rail,
		MaxAmountMinor:  claims.MaxAmountMinor,
		SpentMinor:      spent,
		RemainingMinor:  remaining,
		ExpiresAt:       claims.Exp,
		StandingAuthRef: claims.StandingAuthRef,
	}, nil
}

func (h *Handler) approvalRequiredResult(ctx context.Context, start time.Time, claims *token.ScopedClaims, req PaymentRequest, reason string, remaining int64) AuthorizeResult {
	mandateID := claims.EffectiveMandateID()
	aprID := fmt.Sprintf("apr_%d", time.Now().UnixNano())
	_ = h.Store.AppendAudit(ctx, buildAudit(claims, req, "APPROVAL_REQUIRED", reason, "", "N/A"))
	AuthDecisions.WithLabelValues("APPROVAL_REQUIRED").Inc()
	AuthDuration.WithLabelValues("APPROVAL_REQUIRED").Observe(time.Since(start).Seconds())

	resp := ApprovalRequiredResponse{
		Status:               "APPROVAL_REQUIRED",
		Reason:               reason,
		ApprovalRequestID:    aprID,
		MandateID:            mandateID,
		InvoiceID:            req.InvoiceID,
		RequestedAmountMinor: req.AmountMinor,
		RemainingLimitMinor:  remaining,
		Currency:             req.Currency,
		ApprovalEndpoint:     "/v1/approvals/mint",
	}
	return jsonResult(http.StatusAccepted, resp)
}

func evaluateNonAmountPolicy(c *token.ScopedClaims, r PaymentRequest) string {
	if r.Currency != c.Currency {
		return "currency mismatch"
	}
	if r.IntentHash != c.IntentHash {
		return "intent hash mismatch (possible prompt injection)"
	}
	if len(c.AllowedMCCs) > 0 && !slices.Contains(c.AllowedMCCs, r.MCC) {
		return "merchant category code not permitted"
	}
	if len(c.AllowedMerchants) > 0 && !slices.Contains(c.AllowedMerchants, r.MerchantID) {
		return "merchant not permitted"
	}
	if c.Rail != "" && r.Rail != c.Rail {
		return "payment rail mismatch"
	}
	if c.FundingToken != "" && r.FundingToken != c.FundingToken {
		return "funding_token mismatch"
	}
	if c.VendorAccountHash != "" && r.VendorAccountHash != c.VendorAccountHash {
		return "vendor_account_hash mismatch"
	}
	if c.InvoiceID != "" && r.InvoiceID != c.InvoiceID {
		return "invoice_id mismatch"
	}
	if c.StandingAuthRef != "" && r.StandingAuthRef != "" && r.StandingAuthRef != c.StandingAuthRef {
		return "standing_auth_ref mismatch"
	}
	return ""
}

func buildAudit(c *token.ScopedClaims, r PaymentRequest, verdict, reason, pspRef, settlementStatus string) store.AuditEvent {
	return store.AuditEvent{
		JTI:               c.JTI,
		MandateID:         c.EffectiveMandateID(),
		AgentID:           c.Sub,
		UserID:            c.UserID,
		IntentHash:        r.IntentHash,
		MerchantID:        r.MerchantID,
		MCC:               r.MCC,
		AmountMinor:       r.AmountMinor,
		Currency:          r.Currency,
		Rail:              r.Rail,
		FundingToken:      r.FundingToken,
		VendorAccountHash: r.VendorAccountHash,
		InvoiceID:         r.InvoiceID,
		StandingAuthRef:   c.StandingAuthRef,
		Verdict:           verdict,
		Reason:            reason,
		PSPReference:      pspRef,
		SettlementStatus:  settlementStatus,
	}
}

func mustJSON(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func jsonResult(status int, v any) AuthorizeResult {
	return AuthorizeResult{
		HTTPStatus: status,
		Body:       mustJSON(v),
	}
}
