package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"

	"agent-pay-proxy/internal/proxy"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// PayInvoiceInput defines the MCP tool parameters for pay_invoice.
type PayInvoiceInput struct {
	Token             string `json:"token" jsonschema:"Ed25519-signed scoped capability token"`
	IdempotencyKey    string `json:"idempotency_key" jsonschema:"Unique idempotency key for safe retries"`
	MerchantID        string `json:"merchant_id" jsonschema:"Target merchant or vendor identifier"`
	MCC               string `json:"mcc" jsonschema:"4-digit Merchant Category Code"`
	AmountMinor       int64  `json:"amount_minor" jsonschema:"Payment amount in minor currency units (e.g. cents)"`
	Currency          string `json:"currency" jsonschema:"ISO-4217 3-letter currency code"`
	IntentHash        string `json:"intent_hash" jsonschema:"SHA-256 hash binding the request to user-approved intent"`
	Rail              string `json:"rail,omitempty" jsonschema:"Payment rail (e.g. ACH, WIRE, FEDNOW, SEPA, CARD)"`
	FundingToken      string `json:"funding_token,omitempty" jsonschema:"Vaulted funding source reference"`
	VendorAccountHash string `json:"vendor_account_hash,omitempty" jsonschema:"SHA-256 hash of approved vendor settlement account"`
	InvoiceID         string `json:"invoice_id,omitempty" jsonschema:"Invoice identifier being paid"`
	StandingAuthRef   string `json:"standing_auth_ref,omitempty" jsonschema:"Standing authorization reference if using a standing mandate"`
}

// PayInvoiceOutput is returned to the MCP client after authorization.
type PayInvoiceOutput struct {
	HTTPStatus       int            `json:"http_status"`
	IdempotentReplay bool           `json:"idempotent_replay"`
	Response         map[string]any `json:"response"`
}

// CheckMandateStatusInput defines the MCP tool parameters for check_mandate_status.
type CheckMandateStatusInput struct {
	Token string `json:"token" jsonschema:"Ed25519-signed capability token to inspect"`
}

// NewServer wraps proxy.Handler in an official MCP server exposing pay_invoice and check_mandate_status.
func NewServer(h *proxy.Handler) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "agent-pay-proxy",
		Version: "2.0.0",
	}, nil)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "pay_invoice",
		Description: "Authorize and execute a B2B or B2C invoice payment through the fail-closed agent-pay-proxy.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in PayInvoiceInput) (*mcp.CallToolResult, PayInvoiceOutput, error) {
		res := h.AuthorizePayment(ctx, in.Token, in.IdempotencyKey, proxy.PaymentRequest{
			MerchantID:        in.MerchantID,
			MCC:               in.MCC,
			AmountMinor:       in.AmountMinor,
			Currency:          in.Currency,
			IntentHash:        in.IntentHash,
			Rail:              in.Rail,
			FundingToken:      in.FundingToken,
			VendorAccountHash: in.VendorAccountHash,
			InvoiceID:         in.InvoiceID,
			StandingAuthRef:   in.StandingAuthRef,
		})

		var parsed map[string]any
		if err := json.Unmarshal(res.Body, &parsed); err != nil {
			parsed = map[string]any{"raw": string(res.Body)}
		}

		out := PayInvoiceOutput{
			HTTPStatus:       res.HTTPStatus,
			IdempotentReplay: res.IdempotentReplay,
			Response:         parsed,
		}
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: string(res.Body)},
			},
		}, out, nil
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "check_mandate_status",
		Description: "Check whether a spending mandate is active, revoked, or expired, and inspect remaining cumulative spend.",
	}, func(ctx context.Context, _ *mcp.CallToolRequest, in CheckMandateStatusInput) (*mcp.CallToolResult, proxy.MandateStatus, error) {
		st, err := h.CheckMandateStatus(ctx, in.Token)
		if err != nil {
			return nil, proxy.MandateStatus{}, fmt.Errorf("mandate status check failed: %w", err)
		}
		raw, _ := json.Marshal(st)
		return &mcp.CallToolResult{
			Content: []mcp.Content{
				&mcp.TextContent{Text: string(raw)},
			},
		}, *st, nil
	})

	return server
}
