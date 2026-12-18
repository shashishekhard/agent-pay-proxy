package token

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// ScopedClaims represents a short-lived or standing Ed25519-signed capability token.
// It is 100% processor-agnostic and supports multi-rail B2B and B2C payment scopes.
type ScopedClaims struct {
	JTI              string   `json:"jti"`
	MandateID        string   `json:"mandate_id,omitempty"`
	Sub              string   `json:"sub"` // agent_id
	UserID           string   `json:"uid"`
	Iat              int64    `json:"iat"`
	Exp              int64    `json:"exp"`
	MaxAmountMinor   int64    `json:"max_amount_minor"`
	Currency         string   `json:"currency"`
	AllowedMCCs      []string `json:"allowed_mccs"`
	AllowedMerchants []string `json:"allowed_merchants,omitempty"`
	IntentHash       string   `json:"intent_hash"`

	// Generic B2B / Multi-Rail claims
	Rail              string `json:"rail,omitempty"`
	FundingToken      string `json:"funding_token,omitempty"`
	VendorAccountHash string `json:"vendor_account_hash,omitempty"`
	InvoiceID         string `json:"invoice_id,omitempty"`
	StandingAuthRef   string `json:"standing_auth_ref,omitempty"`
}

// EffectiveMandateID returns MandateID if present, falling back to JTI.
func (c *ScopedClaims) EffectiveMandateID() string {
	if c.MandateID != "" {
		return c.MandateID
	}
	return c.JTI
}

// IsStanding reports whether this token represents a multi-use standing mandate.
func (c *ScopedClaims) IsStanding() bool {
	return c.StandingAuthRef != ""
}

type Manager struct {
	priv ed25519.PrivateKey
	pub  ed25519.PublicKey
}

func NewManager(pub ed25519.PublicKey, priv ed25519.PrivateKey) *Manager {
	return &Manager{pub: pub, priv: priv}
}

func (m *Manager) Mint(claims ScopedClaims) (string, error) {
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	sig := ed25519.Sign(m.priv, []byte(encodedPayload))
	encodedSig := base64.RawURLEncoding.EncodeToString(sig)
	return encodedPayload + "." + encodedSig, nil
}

func (m *Manager) Verify(rawToken string) (*ScopedClaims, error) {
	parts := strings.Split(rawToken, ".")
	if len(parts) != 2 {
		return nil, errors.New("malformed token format")
	}

	encodedPayload, encodedSig := parts[0], parts[1]
	sig, err := base64.RawURLEncoding.DecodeString(encodedSig)
	if err != nil {
		return nil, errors.New("invalid signature encoding")
	}

	if !ed25519.Verify(m.pub, []byte(encodedPayload), sig) {
		return nil, errors.New("invalid cryptographic signature")
	}

	payload, err := base64.RawURLEncoding.DecodeString(encodedPayload)
	if err != nil {
		return nil, errors.New("invalid payload encoding")
	}

	var claims ScopedClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("invalid claims json")
	}

	if time.Now().Unix() > claims.Exp {
		return nil, errors.New("token expired")
	}

	return &claims, nil
}
