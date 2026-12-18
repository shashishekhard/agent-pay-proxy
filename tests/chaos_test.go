package tests

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"agent-pay-proxy/internal/proxy"
	"agent-pay-proxy/internal/store"
	"agent-pay-proxy/internal/token"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/redis/go-redis/v9"
)

func setupTestHandler(t *testing.T, pspCalls *atomic.Int32) (*proxy.Handler, *token.Manager, *store.PostgresStore) {
	t.Helper()
	ctx := context.Background()

	pgURL := os.Getenv("DATABASE_URL")
	if pgURL == "" {
		pgURL = "postgres://proxy:proxy_dev_password@localhost:5432/agent_pay?sslmode=disable"
	}
	redisAddr := os.Getenv("REDIS_ADDR")
	if redisAddr == "" {
		redisAddr = "localhost:6379"
	}

	pool, err := pgxpool.New(ctx, pgURL)
	if err != nil {
		t.Fatalf("postgres unavailable (run docker compose up -d): %v", err)
	}
	rdb := redis.NewClient(&redis.Options{Addr: redisAddr})
	if err := rdb.Ping(ctx).Err(); err != nil {
		t.Fatalf("redis unavailable (run docker compose up -d): %v", err)
	}

	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tokMgr := token.NewManager(pub, priv)
	pgStore := store.NewPostgresStore(pool)

	h := &proxy.Handler{
		Redis:  &store.RedisReplayAdapter{Client: rdb},
		Store:  pgStore,
		Tokens: tokMgr,
		CallPSP: func(ctx context.Context, req proxy.PaymentRequest) (string, error) {
			pspCalls.Add(1)
			return fmt.Sprintf("proc_ref_%d", time.Now().UnixNano()), nil
		},
	}
	return h, tokMgr, pgStore
}

func TestConcurrencyStormSingleUseToken(t *testing.T) {
	var pspCalls atomic.Int32
	h, tokMgr, _ := setupTestHandler(t, &pspCalls)

	jti := fmt.Sprintf("tok_storm_%d", time.Now().UnixNano())
	rawToken, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:            jti,
		Sub:            "agent_shopping_v1",
		UserID:         "usr_123",
		Iat:            time.Now().Unix(),
		Exp:            time.Now().Unix() + 300,
		MaxAmountMinor: 5000,
		Currency:       "USD",
		AllowedMCCs:    []string{"5812"},
		IntentHash:     "sha256:cart_abc",
	})

	payload, _ := json.Marshal(proxy.PaymentRequest{
		MerchantID:  "vendor_1",
		MCC:         "5812",
		AmountMinor: 4500,
		Currency:    "USD",
		IntentHash:  "sha256:cart_abc",
	})

	const workers = 50
	var wg sync.WaitGroup
	var okCount, conflictCount atomic.Int32

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(payload))
			req.Header.Set("X-Agent-Token", rawToken)
			req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
			req.Header.Set("Idempotency-Key", fmt.Sprintf("%s_req_%d", jti, id))

			rr := httptest.NewRecorder()
			h.Authorize(rr, req)

			switch rr.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusConflict:
				conflictCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != 1 || pspCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 success and 1 processor call; got ok=%d, pspCalls=%d", okCount.Load(), pspCalls.Load())
	}
	if conflictCount.Load() != workers-1 {
		t.Fatalf("expected %d conflicts; got %d", workers-1, conflictCount.Load())
	}
}

func TestConcurrencyStormStandingMandateCumulativeSpend(t *testing.T) {
	var pspCalls atomic.Int32
	h, tokMgr, _ := setupTestHandler(t, &pspCalls)

	mandateID := fmt.Sprintf("mnd_storm_%d", time.Now().UnixNano())
	rawToken, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:               mandateID,
		MandateID:         mandateID,
		Sub:               "agent_b2b_ap",
		UserID:            "treasury_1",
		Iat:               time.Now().Unix(),
		Exp:               time.Now().Unix() + 300,
		MaxAmountMinor:    10000, // $100.00 cap
		Currency:          "USD",
		AllowedMCCs:       []string{"7372"},
		IntentHash:        "sha256:b2b_standing",
		Rail:              "ACH",
		FundingToken:      "ftok_b2b_1",
		VendorAccountHash: "sha256:vendor_dest",
		StandingAuthRef:   "SAuth-Storm",
	})

	const workers = 30
	var wg sync.WaitGroup
	var okCount, approvalCount atomic.Int32

	// 30 concurrent $25.00 invoices -> exactly 4 ($100.00) must succeed, 26 must return 202 APPROVAL_REQUIRED
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			payload, _ := json.Marshal(proxy.PaymentRequest{
				MerchantID:        "vendor_saas",
				MCC:               "7372",
				AmountMinor:       2500,
				Currency:          "USD",
				IntentHash:        "sha256:b2b_standing",
				Rail:              "ACH",
				FundingToken:      "ftok_b2b_1",
				VendorAccountHash: "sha256:vendor_dest",
				InvoiceID:         fmt.Sprintf("INV-%d", id),
				StandingAuthRef:   "SAuth-Storm",
			})
			req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(payload))
			req.Header.Set("X-Agent-Token", rawToken)
			req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
			req.Header.Set("Idempotency-Key", fmt.Sprintf("%s_inv_%d", mandateID, id))

			rr := httptest.NewRecorder()
			h.Authorize(rr, req)

			switch rr.Code {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusAccepted:
				approvalCount.Add(1)
			}
		}(i)
	}
	wg.Wait()

	if okCount.Load() != 4 || pspCalls.Load() != 4 {
		t.Fatalf("expected exactly 4 successes ($100 cap) and 4 processor calls; got ok=%d, pspCalls=%d", okCount.Load(), pspCalls.Load())
	}
	if approvalCount.Load() != workers-4 {
		t.Fatalf("expected %d APPROVAL_REQUIRED responses; got %d", workers-4, approvalCount.Load())
	}
}

func TestHallucinatedUpsellBlocked(t *testing.T) {
	var pspCalls atomic.Int32
	h, tokMgr, _ := setupTestHandler(t, &pspCalls)

	rawToken, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:            fmt.Sprintf("tok_upsell_%d", time.Now().UnixNano()),
		Sub:            "agent_shopping_v1",
		UserID:         "usr_123",
		Iat:            time.Now().Unix(),
		Exp:            time.Now().Unix() + 300,
		MaxAmountMinor: 5000,
		Currency:       "USD",
		AllowedMCCs:    []string{"5812"},
		IntentHash:     "sha256:cart_abc",
	})

	payload, _ := json.Marshal(proxy.PaymentRequest{
		MerchantID:  "vendor_1",
		MCC:         "5812",
		AmountMinor: 5001,
		Currency:    "USD",
		IntentHash:  "sha256:cart_abc",
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(payload))
	req.Header.Set("X-Agent-Token", rawToken)
	req.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req.Header.Set("Idempotency-Key", fmt.Sprintf("idem_upsell_%d", time.Now().UnixNano()))

	rr := httptest.NewRecorder()
	h.Authorize(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden, got %d", rr.Code)
	}
	if pspCalls.Load() != 0 {
		t.Fatalf("expected 0 processor calls on policy violation, got %d", pspCalls.Load())
	}
}

func TestIdempotentRetryReturnsCachedResult(t *testing.T) {
	var pspCalls atomic.Int32
	h, tokMgr, _ := setupTestHandler(t, &pspCalls)

	jti := fmt.Sprintf("tok_idem_%d", time.Now().UnixNano())
	idemKey := fmt.Sprintf("idem_key_%d", time.Now().UnixNano())

	rawToken, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:            jti,
		Sub:            "agent_shopping_v1",
		UserID:         "usr_123",
		Iat:            time.Now().Unix(),
		Exp:            time.Now().Unix() + 300,
		MaxAmountMinor: 5000,
		Currency:       "USD",
		AllowedMCCs:    []string{"5812"},
		IntentHash:     "sha256:cart_abc",
	})

	payload, _ := json.Marshal(proxy.PaymentRequest{
		MerchantID:  "vendor_1",
		MCC:         "5812",
		AmountMinor: 3000,
		Currency:    "USD",
		IntentHash:  "sha256:cart_abc",
	})

	req1 := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(payload))
	req1.Header.Set("X-Agent-Token", rawToken)
	req1.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req1.Header.Set("Idempotency-Key", idemKey)
	rr1 := httptest.NewRecorder()
	h.Authorize(rr1, req1)

	req2 := httptest.NewRequest(http.MethodPost, "/v1/authorize", bytes.NewReader(payload))
	req2.Header.Set("X-Agent-Token", rawToken)
	req2.Header.Set("X-Request-Timestamp", strconv.FormatInt(time.Now().Unix(), 10))
	req2.Header.Set("Idempotency-Key", idemKey)
	rr2 := httptest.NewRecorder()
	h.Authorize(rr2, req2)

	if rr1.Code != http.StatusOK || rr2.Code != http.StatusOK {
		t.Fatalf("expected 200 on both calls; got %d and %d", rr1.Code, rr2.Code)
	}
	if rr2.Header().Get("X-Idempotent-Replay") != "true" {
		t.Fatalf("expected X-Idempotent-Replay header on second call")
	}
	if pspCalls.Load() != 1 {
		t.Fatalf("expected exactly 1 processor call across retries, got %d", pspCalls.Load())
	}
}

func TestPostgresSettlementWebhookTransition(t *testing.T) {
	var pspCalls atomic.Int32
	h, tokMgr, pgStore := setupTestHandler(t, &pspCalls)

	jti := fmt.Sprintf("tok_wh_%d", time.Now().UnixNano())
	rawToken, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:            jti,
		Sub:            "agent_ap",
		UserID:         "usr_1",
		Iat:            time.Now().Unix(),
		Exp:            time.Now().Unix() + 300,
		MaxAmountMinor: 5000,
		Currency:       "USD",
		AllowedMCCs:    []string{"7372"},
		IntentHash:     "sha256:wh_test",
		Rail:           "ACH",
		InvoiceID:      "INV-WH-1",
	})

	res := h.AuthorizePayment(context.Background(), rawToken, "idem_"+jti, proxy.PaymentRequest{
		MerchantID:  "vendor_wh",
		MCC:         "7372",
		AmountMinor: 1500,
		Currency:    "USD",
		IntentHash:  "sha256:wh_test",
		Rail:        "ACH",
		InvoiceID:   "INV-WH-1",
	})
	if res.HTTPStatus != http.StatusOK {
		t.Fatalf("expected 200 OK, got %d (%s)", res.HTTPStatus, string(res.Body))
	}
	var out struct {
		PSPReference string `json:"psp_reference"`
	}
	_ = json.Unmarshal(res.Body, &out)

	wh := &proxy.WebhookHandler{Store: pgStore}
	body, _ := json.Marshal(proxy.SettlementWebhookEvent{
		PSPReference: out.PSPReference,
		Status:       "SETTLED",
		Reason:       "cleared",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/webhooks/settlement", bytes.NewReader(body))
	rr := httptest.NewRecorder()
	wh.HandleSettlement(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from Postgres settlement update, got %d (%s)", rr.Code, rr.Body.String())
	}
}
