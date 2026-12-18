package mcpserver_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"agent-pay-proxy/internal/mcpserver"
	"agent-pay-proxy/internal/mocks"
	"agent-pay-proxy/internal/proxy"
	"agent-pay-proxy/internal/token"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestMCPToolsPayInvoiceAndCheckMandateStatus(t *testing.T) {
	ctx := context.Background()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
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

	srv := mcpserver.NewServer(h)
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)

	t1, t2 := mcp.NewInMemoryTransports()
	serverSession, err := srv.Connect(ctx, t1, nil)
	if err != nil {
		t.Fatalf("server connect failed: %v", err)
	}
	defer serverSession.Close()

	clientSession, err := client.Connect(ctx, t2, nil)
	if err != nil {
		t.Fatalf("client connect failed: %v", err)
	}
	defer clientSession.Close()

	rawTok, _ := tokMgr.Mint(token.ScopedClaims{
		JTI:               "tok_mcp_1",
		MandateID:         "mnd_mcp_standing",
		Sub:               "agent_mcp",
		UserID:            "usr_mcp",
		Iat:               time.Now().Unix(),
		Exp:               time.Now().Unix() + 600,
		MaxAmountMinor:    10000,
		Currency:          "USD",
		AllowedMCCs:       []string{"7372"},
		IntentHash:        "sha256:mcp_budget",
		Rail:              "ACH",
		FundingToken:      "ftok_1",
		VendorAccountHash: "sha256:vendor_1",
		StandingAuthRef:   "SAuth-MCP",
	})

	// 1. Call pay_invoice for $40.00
	payRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "pay_invoice",
		Arguments: map[string]any{
			"token":               rawTok,
			"idempotency_key":     "idem_mcp_1",
			"merchant_id":         "vendor_1",
			"mcc":                 "7372",
			"amount_minor":        4000,
			"currency":            "USD",
			"intent_hash":         "sha256:mcp_budget",
			"rail":                "ACH",
			"funding_token":       "ftok_1",
			"vendor_account_hash": "sha256:vendor_1",
			"invoice_id":          "INV-MCP-1",
			"standing_auth_ref":   "SAuth-MCP",
		},
	})
	if err != nil {
		t.Fatalf("pay_invoice tool call failed: %v", err)
	}
	if payRes.IsError {
		t.Fatalf("expected success from pay_invoice, got error result: %+v", payRes)
	}
	if psp.CallCount.Load() != 1 {
		t.Fatalf("expected 1 processor call, got %d", psp.CallCount.Load())
	}

	// 2. Call check_mandate_status and verify remaining spend is $60.00 (6000 minor)
	statusRes, err := clientSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "check_mandate_status",
		Arguments: map[string]any{
			"token": rawTok,
		},
	})
	if err != nil {
		t.Fatalf("check_mandate_status failed: %v", err)
	}
	tc, ok := statusRes.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected TextContent")
	}
	var st proxy.MandateStatus
	if err := json.Unmarshal([]byte(tc.Text), &st); err != nil {
		t.Fatalf("unmarshal mandate status failed: %v", err)
	}
	if !st.Active || st.Revoked || st.SpentMinor != 4000 || st.RemainingMinor != 6000 {
		t.Fatalf("unexpected mandate status: %+v", st)
	}
}
