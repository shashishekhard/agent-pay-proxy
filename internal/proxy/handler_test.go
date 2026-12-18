package proxy_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agent-pay-proxy/internal/mocks"
	"agent-pay-proxy/internal/proxy"
	"agent-pay-proxy/internal/token"
)

func newMockSuite(t *testing.T) (*proxy.Handler, *token.Manager, *mocks.MockReplayStore, *mocks.MockLedgerStore, *mocks.MockPSP) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	tokMgr := token.NewManager(pub, priv)
	replay := mocks.NewMockReplayStore()
	ledger := mocks.NewMockLedgerStore()
	psp := &mocks.MockPSP{}

	h := &proxy.Handler{
		Redis:   replay,
		Store:   ledger,
		Tokens:  tokMgr,
		CallPSP: psp.Authorize,
	}
	return h, tokMgr, replay, ledger, psp
}

func mintValidToken(t *testing.T, mgr *token.Manager, jti string) string {
	t.Helper()
	raw, err := mgr.Mint(token.ScopedClaims{
		JTI:               jti,
		Sub:               "agent_test_v1",
		UserID:            "usr_42",
		Iat:               time.Now().Unix(),
		Exp:               time.Now().Unix() + 300,
		MaxAmountMinor:    5000,
		Currency:          "USD",
		AllowedMCCs:       []string{"5812"},
		IntentHash:        "sha256:valid_cart",
		Rail:              "ACH",
		FundingToken:      "ftok_treasury_1",
		VendorAccountHash: "sha256:vendor_acct_1",
		InvoiceID:         "inv_1001",
	})
	if err != nil {
		t.Fatalf("mint failed: %v", err)
	}
	return raw
}

func validPayload() []byte {
	b, _ := json.Marshal(proxy.PaymentRequest{
		MerchantID:        "vendor_1",
		MCC:               "5812",
		AmountMinor:       2500,
		Currency:          "USD",
		IntentHash:        "sha256:valid_cart",
		Rail:              "ACH",
		FundingToken:      "ftok_treasury_1",
		VendorAccountHash: "sha256:vendor_acct_1",
		InvoiceID:         "inv_1001",
	})
	return b
}

func TestFailClosedWhenRedisDown(t *testing.T) {
	h, tokMgr, replay, _, psp := newMockSuite(t)
	replay.SimulateDown.Store(true)

	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(validPayload()))
	req.Header.Set("X-Agent-Token", mintValidToken(t, tokMgr, "tok_redis_down"))
	req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("Idempotency-Key", "idem_redis_down")

	rr := httptest.NewRecorder()
	h.Authorize(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when Redis is down, got %d", rr.Code)
	}
	if psp.CallCount.Load() != 0 {
		t.Fatalf("expected 0 processor calls during fail-closed outage, got %d", psp.CallCount.Load())
	}
}

func TestFailClosedWhenPostgresDown(t *testing.T) {
	h, tokMgr, _, ledger, psp := newMockSuite(t)
	ledger.SimulateDown.Store(true)

	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(validPayload()))
	req.Header.Set("X-Agent-Token", mintValidToken(t, tokMgr, "tok_pg_down"))
	req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("Idempotency-Key", "idem_pg_down")

	rr := httptest.NewRecorder()
	h.Authorize(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when Postgres is down, got %d", rr.Code)
	}
	if psp.CallCount.Load() != 0 {
		t.Fatalf("expected 0 processor calls during fail-closed outage, got %d", psp.CallCount.Load())
	}
}

func TestUpstreamPSPFailureMarksIdempotencyFailed(t *testing.T) {
	h, tokMgr, _, _, psp := newMockSuite(t)
	psp.FailNext.Store(true)

	rawTok := mintValidToken(t, tokMgr, "tok_psp_fail")
	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(validPayload()))
	req.Header.Set("X-Agent-Token", rawTok)
	req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("Idempotency-Key", "idem_psp_fail")

	rr := httptest.NewRecorder()
	h.Authorize(rr, req)

	if rr.Code != http.StatusBadGateway {
		t.Fatalf("expected 502 Bad Gateway on processor error, got %d", rr.Code)
	}

	req2 := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(validPayload()))
	req2.Header.Set("X-Agent-Token", rawTok)
	req2.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req2.Header.Set("Idempotency-Key", "idem_psp_fail")

	rr2 := httptest.NewRecorder()
	h.Authorize(rr2, req2)

	if rr2.Code != http.StatusBadGateway || rr2.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected cached 502 replay, got status=%d header=%q", rr2.Code, rr2.Header().Get("X-Idempotent-Replay"))
	}
	if psp.CallCount.Load() != 1 {
		t.Fatalf("expected exactly 1 processor call, got %d", psp.CallCount.Load())
	}
}

func TestRejectsStaleRequestTimestamp(t *testing.T) {
	h, tokMgr, _, _, psp := newMockSuite(t)

	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(validPayload()))
	req.Header.Set("X-Agent-Token", mintValidToken(t, tokMgr, "tok_stale"))
	req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix()-60, 10))
	req.Header.Set("Idempotency-Key", "idem_stale")

	rr := httptest.NewRecorder()
	h.Authorize(rr, req)

	if rr.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for stale timestamp, got %d", rr.Code)
	}
	if psp.CallCount.Load() != 0 {
		t.Fatalf("expected 0 processor calls, got %d", psp.CallCount.Load())
	}
}

func TestGenericB2BMultiRailValidation(t *testing.T) {
	h, tokMgr, _, _, psp := newMockSuite(t)
	rawTok := mintValidToken(t, tokMgr, "tok_b2b_rail")

	// Tampered vendor_account_hash should be rejected
	badPayload, _ := json.Marshal(proxy.PaymentRequest{
		MerchantID:        "vendor_1",
		MCC:               "5812",
		AmountMinor:       2500,
		Currency:          "USD",
		IntentHash:        "sha256:valid_cart",
		Rail:              "ACH",
		FundingToken:      "ftok_treasury_1",
		VendorAccountHash: "sha256:attacker_acct",
		InvoiceID:         "inv_1001",
	})

	res := h.AuthorizePayment(context.Background(), rawTok, "idem_bad_vendor", mustDecode(badPayload))
	if res.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected 403 for mismatched vendor_account_hash, got %d", res.HTTPStatus)
	}
	if psp.CallCount.Load() != 0 {
		t.Fatalf("expected 0 processor calls, got %d", psp.CallCount.Load())
	}
}

func TestStandingMandateConcurrentCumulativeSpendLimit(t *testing.T) {
	h, tokMgr, _, _, psp := newMockSuite(t)

	// Standing mandate with $100.00 (10000 minor) cumulative cap
	rawTok, err := tokMgr.Mint(token.ScopedClaims{
		JTI:               "tok_standing_1",
		MandateID:         "mnd_b2b_standing_1",
		Sub:               "agent_ap_bot",
		UserID:            "cfo_1",
		Iat:               time.Now().Unix(),
		Exp:               time.Now().Unix() + 600,
		MaxAmountMinor:    10000,
		Currency:          "USD",
		AllowedMCCs:       []string{"7372"},
		IntentHash:        "sha256:q4_saas_budget",
		Rail:              "ACH",
		FundingToken:      "ftok_corp_ach",
		VendorAccountHash: "sha256:cloud_vendor",
		StandingAuthRef:   "SAuth-2026-Q4",
	})
	if err != nil {
		t.Fatalf("mint failed: %v", err)
	}

	// Fire 20 concurrent $30.00 (3000 minor) invoices: only 3 ($90.00) fit under $100.00!
	const workers = 20
	var wg sync.WaitGroup
	var okCount, approvalReqCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			res := h.AuthorizePayment(context.Background(), rawTok, fmt.Sprintf("idem_split_%d", id), proxy.PaymentRequest{
				MerchantID:        "vendor_cloud",
				MCC:               "7372",
				AmountMinor:       3000,
				Currency:          "USD",
				IntentHash:        "sha256:q4_saas_budget",
				Rail:              "ACH",
				FundingToken:      "ftok_corp_ach",
				VendorAccountHash: "sha256:cloud_vendor",
				InvoiceID:         fmt.Sprintf("inv_%d", id),
				StandingAuthRef:   "SAuth-2026-Q4",
			})
			switch res.HTTPStatus {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusAccepted:
				approvalReqCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != 3 || psp.CallCount.Load() != 3 {
		t.Fatalf("expected exactly 3 approved payments ($90 <= $100), got ok=%d psp=%d", okCount.Load(), psp.CallCount.Load())
	}
	if approvalReqCount.Load() != workers-3 {
		t.Fatalf("expected %d APPROVAL_REQUIRED responses, got %d", workers-3, approvalReqCount.Load())
	}
}

func TestInstantMandateRevocation(t *testing.T) {
	h, tokMgr, replay, _, psp := newMockSuite(t)

	rawTok, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:             "tok_rev_1",
		MandateID:       "mnd_revoke_me",
		Sub:             "agent_ap_bot",
		UserID:          "cfo_1",
		Iat:             time.Now().Unix(),
		Exp:             time.Now().Unix() + 600,
		MaxAmountMinor:  10000,
		Currency:        "USD",
		AllowedMCCs:     []string{"7372"},
		IntentHash:      "sha256:budget",
		StandingAuthRef: "SAuth-Rev",
	})

	if err := replay.RevokeMandate(context.Background(), "mnd_revoke_me", time.Hour); err != nil {
		t.Fatalf("revoke failed: %v", err)
	}

	res := h.AuthorizePayment(context.Background(), rawTok, "idem_rev_1", proxy.PaymentRequest{
		MerchantID:      "vendor_1",
		MCC:             "7372",
		AmountMinor:     1000,
		Currency:        "USD",
		IntentHash:      "sha256:budget",
		StandingAuthRef: "SAuth-Rev",
	})
	if res.HTTPStatus != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for revoked mandate, got %d", res.HTTPStatus)
	}
	if psp.CallCount.Load() != 0 {
		t.Fatalf("expected 0 processor calls for revoked mandate")
	}
}

func TestOverLimitApprovalStubMintsSingleUseInvoicePinnedMandate(t *testing.T) {
	h, tokMgr, _, _, psp := newMockSuite(t)

	// 1. Standing mandate capped at $50.00
	standingTok, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:             "tok_stand_cap",
		MandateID:       "mnd_cap_50",
		Sub:             "agent_ap",
		UserID:          "cfo_1",
		Iat:             time.Now().Unix(),
		Exp:             time.Now().Unix() + 600,
		MaxAmountMinor:  5000,
		Currency:        "USD",
		AllowedMCCs:     []string{"7372"},
		IntentHash:      "sha256:inv_big",
		Rail:            "WIRE",
		StandingAuthRef: "SAuth-50",
	})

	// 2. Invoice for $80.00 triggers APPROVAL_REQUIRED
	overReq := proxy.PaymentRequest{
		MerchantID:      "vendor_big",
		MCC:             "7372",
		AmountMinor:     8000,
		Currency:        "USD",
		IntentHash:      "sha256:inv_big",
		Rail:            "WIRE",
		InvoiceID:       "INV-999",
		StandingAuthRef: "SAuth-50",
	}
	res := h.AuthorizePayment(context.Background(), standingTok, "idem_over_1", overReq)
	if res.HTTPStatus != http.StatusAccepted {
		t.Fatalf("expected 202 APPROVAL_REQUIRED, got %d (%s)", res.HTTPStatus, string(res.Body))
	}

	var apr proxy.ApprovalRequiredResponse
	if err := json.Unmarshal(res.Body, &apr); err != nil || apr.Status != "APPROVAL_REQUIRED" {
		t.Fatalf("expected APPROVAL_REQUIRED payload, got %s", string(res.Body))
	}

	// 3. Human approver calls /v1/approvals/mint to issue single-use, invoice-pinned token
	mintBody, _ := json.Marshal(proxy.ApprovalMintRequest{
		AgentID:     "agent_ap",
		UserID:      "cfo_1",
		ApproverID:  "vp_finance",
		MerchantID:  "vendor_big",
		MCC:         "7372",
		AmountMinor: 8000,
		Currency:    "USD",
		IntentHash:  "sha256:inv_big",
		Rail:        "WIRE",
		InvoiceID:   "INV-999",
	})
	aprReq := httptest.NewRequest(http.MethodPost, "/v1/approvals/mint", bytes.NewReader(mintBody))
	aprRec := httptest.NewRecorder()
	h.ApproveOverLimit(aprRec, aprReq)
	if aprRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 Created from approval stub, got %d", aprRec.Code)
	}

	var minted struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(aprRec.Body.Bytes(), &minted)

	// 4. Execute with the newly minted single-use invoice-pinned token
	res2 := h.AuthorizePayment(context.Background(), minted.Token, "idem_over_approved", overReq)
	if res2.HTTPStatus != http.StatusOK {
		t.Fatalf("expected 200 OK with approved token, got %d (%s)", res2.HTTPStatus, string(res2.Body))
	}
	if psp.CallCount.Load() != 1 {
		t.Fatalf("expected 1 processor call, got %d", psp.CallCount.Load())
	}

	// 5. Reusing that approval token on another idempotency key must fail with 409 Conflict
	res3 := h.AuthorizePayment(context.Background(), minted.Token, "idem_over_replay", overReq)
	if res3.HTTPStatus != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on single-use approval replay, got %d", res3.HTTPStatus)
	}
}

func TestAsyncSettlementWebhookTransitionsAuditEvent(t *testing.T) {
	h, tokMgr, _, ledger, _ := newMockSuite(t)
	rawTok := mintValidToken(t, tokMgr, "tok_settle_1")

	res := h.AuthorizePayment(context.Background(), rawTok, "idem_settle_1", mustDecode(validPayload()))
	if res.HTTPStatus != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d", res.HTTPStatus)
	}
	var authResp struct {
		PSPReference string `json:"psp_reference"`
	}
	_ = json.Unmarshal(res.Body, &authResp)

	secret := []byte("super_secret_webhook_key")
	wh := &proxy.WebhookHandler{
		Store: ledger,
		Auth:  &proxy.HMACWebhookAuthenticator{Secret: secret},
	}

	hookPayload, _ := json.Marshal(proxy.SettlementWebhookEvent{
		PSPReference: authResp.PSPReference,
		Status:       "SETTLED",
		Reason:       "ach_batch_cleared",
	})
	mac := hmac.New(sha256.New, secret)
	mac.Write(hookPayload)
	sig := hex.EncodeToString(mac.Sum(nil))

	req := httptest.NewRequest(http.MethodPost, "/v1/webhooks/settlement", bytes.NewReader(hookPayload))
	req.Header.Set("X-Webhook-Signature", sig)
	rr := httptest.NewRecorder()
	wh.HandleSettlement(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from settlement webhook, got %d (%s)", rr.Code, rr.Body.String())
	}
	if len(ledger.Audits) == 0 || ledger.Audits[len(ledger.Audits)-1].SettlementStatus != "SETTLED" {
		t.Fatalf("expected audit status SETTLED, got %+v", ledger.Audits)
	}

	// Second transition attempt (SETTLED -> RETURNED) must fail with 404 (already finalized)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/webhooks/settlement", bytes.NewReader(hookPayload))
	req2.Header.Set("X-Webhook-Signature", sig)
	rr2 := httptest.NewRecorder()
	wh.HandleSettlement(rr2, req2)
	if rr2.Code != http.StatusNotFound {
		t.Fatalf("expected 404 on already finalized settlement, got %d", rr2.Code)
	}
}

func mustDecode(b []byte) proxy.PaymentRequest {
	var r proxy.PaymentRequest
	_ = json.Unmarshal(b, &r)
	return r
}
