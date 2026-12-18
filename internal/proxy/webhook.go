package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"agent-pay-proxy/internal/store"
)

// SettlementWebhookEvent is a generic, processor-agnostic async settlement notification.
type SettlementWebhookEvent struct {
	PSPReference string `json:"psp_reference"`
	Status       string `json:"status"` // SETTLED or RETURNED
	Reason       string `json:"reason,omitempty"`
}

// HMACWebhookAuthenticator validates HMAC-SHA256 webhook signatures in X-Webhook-Signature.
type HMACWebhookAuthenticator struct {
	Secret []byte
}

func (a *HMACWebhookAuthenticator) Verify(r *http.Request, body []byte) error {
	if len(a.Secret) == 0 {
		return nil
	}
	sigHex := r.Header.Get("X-Webhook-Signature")
	if sigHex == "" {
		return errors.New("missing X-Webhook-Signature header")
	}
	provided, err := hex.DecodeString(sigHex)
	if err != nil {
		return errors.New("invalid signature hex encoding")
	}
	mac := hmac.New(sha256.New, a.Secret)
	mac.Write(body)
	expected := mac.Sum(nil)
	if !hmac.Equal(provided, expected) {
		return errors.New("webhook signature mismatch")
	}
	return nil
}

// WebhookHandler processes generic async settlement callbacks to transition SUBMITTED -> SETTLED or RETURNED.
type WebhookHandler struct {
	Store LedgerStore
	Auth  WebhookAuthenticator
}

func (wh *WebhookHandler) HandleSettlement(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "failed to read webhook body", http.StatusBadRequest)
		return
	}

	if wh.Auth != nil {
		if err := wh.Auth.Verify(r, body); err != nil {
			http.Error(w, "unauthorized webhook: "+err.Error(), http.StatusUnauthorized)
			return
		}
	}

	var ev SettlementWebhookEvent
	if err := json.Unmarshal(body, &ev); err != nil {
		http.Error(w, "malformed webhook json", http.StatusBadRequest)
		return
	}
	if ev.PSPReference == "" || (ev.Status != "SETTLED" && ev.Status != "RETURNED") {
		http.Error(w, "psp_reference and status (SETTLED or RETURNED) are required", http.StatusBadRequest)
		return
	}

	if err := wh.Store.UpdateSettlementStatus(r.Context(), ev.PSPReference, ev.Status, ev.Reason); err != nil {
		if errors.Is(err, store.ErrAuditRecordNotFound) {
			http.Error(w, "audit record not found or already finalized", http.StatusNotFound)
			return
		}
		DependencyErrors.WithLabelValues("postgres").Inc()
		http.Error(w, "failed to update settlement status", http.StatusServiceUnavailable)
		return
	}

	SettlementEvents.WithLabelValues(ev.Status).Inc()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"status":            "updated",
		"psp_reference":     ev.PSPReference,
		"settlement_status": ev.Status,
	})
}
