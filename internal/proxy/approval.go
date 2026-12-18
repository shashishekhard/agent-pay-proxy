package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"agent-pay-proxy/internal/token"
)

// ApprovalMintRequest is submitted by a human approver / treasury workflow to mint
// a single-use, invoice-pinned Ed25519 mandate for an over-limit exception.
type ApprovalMintRequest struct {
	AgentID           string `json:"agent_id"`
	UserID            string `json:"user_id"`
	ApproverID        string `json:"approver_id"`
	MerchantID        string `json:"merchant_id"`
	MCC               string `json:"mcc"`
	AmountMinor       int64  `json:"amount_minor"`
	Currency          string `json:"currency"`
	IntentHash        string `json:"intent_hash"`
	Rail              string `json:"rail,omitempty"`
	FundingToken      string `json:"funding_token,omitempty"`
	VendorAccountHash string `json:"vendor_account_hash,omitempty"`
	InvoiceID         string `json:"invoice_id"`
	TTLSeconds        int64  `json:"ttl_seconds,omitempty"`
}

// ApproveOverLimit mints a strictly single-use, invoice-pinned Ed25519 mandate.
func (h *Handler) ApproveOverLimit(w http.ResponseWriter, r *http.Request) {
	var req ApprovalMintRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid approval request payload", http.StatusBadRequest)
		return
	}
	if req.InvoiceID == "" || req.AmountMinor <= 0 || req.Currency == "" || req.MerchantID == "" || req.IntentHash == "" {
		http.Error(w, "invoice_id, amount_minor, currency, merchant_id, and intent_hash are required", http.StatusBadRequest)
		return
	}

	ttl := req.TTLSeconds
	if ttl <= 0 || ttl > 900 {
		ttl = 300
	}
	now := time.Now().Unix()
	jti := fmt.Sprintf("tok_apr_%s_%d", req.InvoiceID, time.Now().UnixNano())

	claims := token.ScopedClaims{
		JTI:               jti,
		MandateID:         jti,
		Sub:               req.AgentID,
		UserID:            req.UserID,
		Iat:               now,
		Exp:               now + ttl,
		MaxAmountMinor:    req.AmountMinor,
		Currency:          req.Currency,
		AllowedMCCs:       []string{req.MCC},
		AllowedMerchants:  []string{req.MerchantID},
		IntentHash:        req.IntentHash,
		Rail:              req.Rail,
		FundingToken:      req.FundingToken,
		VendorAccountHash: req.VendorAccountHash,
		InvoiceID:         req.InvoiceID,
		// StandingAuthRef intentionally left empty so this approval is strictly single-use.
	}

	raw, err := h.Tokens.Mint(claims)
	if err != nil {
		http.Error(w, "failed to mint approval mandate", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"status":       "APPROVED",
		"jti":          jti,
		"invoice_id":   req.InvoiceID,
		"amount_minor": req.AmountMinor,
		"expires_at":   claims.Exp,
		"token":        raw,
	})
}
